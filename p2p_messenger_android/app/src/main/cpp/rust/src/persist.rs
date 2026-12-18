//! Sealed local blobs, ratchet and skipped-key persistence, durable retries.

use super::*;

/// Rows per restore page: about 0.7 s of resends on a Redmi Note 9S (100 rows held the lock 3.3 s).
const DURABLE_RESTORE_PAGE: usize = 20;

impl P2PCore {

    /// Persists `self.ratchets[peer_device_fingerprint]` (if present) to disk, encrypted. It repeats the AEAD pattern of `persist_skipped_key`
    /// exactly, with the same `skipped_key_encryption_key` and the same framing.
    /// If `skipped_key_encryption_key` is not loaded yet (Kotlin has not called `setSkippedKeyEncryptionKey`), the call is silently skipped.
    /// Like archiving, this is best-effort and never blocks messaging (the in-memory state is already current).
    /// Seals with `skipped_key_encryption_key` (12-byte nonce prefix + ChaCha20-Poly1305), the same key and framing as
    /// `persist_ratchet_state` / `persist_skipped_key`.
    ///
    /// This key is used because the `setSkippedKeyEncryptionKey` JNI call runs `load_servers_from_db` right AFTER it fills the field,
    /// so the key is certainly available when the queue is read from disk. `history_key` cannot be used here: Kotlin loads it
    /// later, after SkippedKeyManager.
    pub(crate) fn seal_local_blob(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let (ciphertext, nonce_bytes) = seal_with(&self.skipped_key_encryption_key?, plaintext)?;
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Some(out)
    }

    /// The inverse of `seal_local_blob`. `None` (no key, damaged, or never sealed): the caller drops the bytes and never uses them as plaintext.
    pub(crate) fn open_local_blob(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        if sealed.len() <= 12 {
            return None;
        }
        let key = self.skipped_key_encryption_key?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).ok()?;
        cipher.decrypt(Nonce::from_slice(&sealed[..12]), &sealed[12..]).ok()
    }

    /// Sets `synchronous=FULL` and verifies it by reading the pragma back
    /// (2 = FULL, 3 = EXTRA, both sync at commit). `false` if the pragma
    /// could not be applied or read back as FULL: a durable caller must
    /// then refuse to write, or a power loss could roll the send chain
    /// back and reuse a key and nonce.
    fn set_synchronous_full_verified(conn: &rusqlite::Connection) -> bool {
        if let Err(e) = conn.pragma_update(None, "synchronous", "FULL") {
            error!("PRAGMA synchronous=FULL could not be applied: {}", e);
            return false;
        }
        match conn.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0)) {
            Ok(2 | 3) => true,
            Ok(v) => { error!("PRAGMA synchronous read-back is {}, not FULL", v); false }
            Err(e) => { error!("PRAGMA synchronous could not be read back: {}", e); false }
        }
    }

    /// Restores the connection default (FULL, set at DB open in `db.rs`).
    /// Best-effort: the write that mattered already committed under FULL,
    /// and the next durable write re-verifies FULL before writing.
    fn restore_synchronous_full(conn: &rusqlite::Connection) {
        let _ = conn.pragma_update(None, "synchronous", "FULL");
    }

    /// `false`: the write failed (disk full, SQLITE_BUSY). A sender must not publish then: after a restart the same message key and nonce
    /// would be used again. With no DB or no key it returns `true`, because there is nothing to fall behind.
    /// `durable`: the commit is synced (FULL). Needed whenever the send chain may have moved (a send, a rotation, a new session).
    /// A plain receive moves only the receive side: a lost commit there only means a redelivered packet decrypts again.
    pub(crate) fn persist_ratchet_state(&self, peer_device_fingerprint: &str, durable: bool) -> bool {
        let state = match self.ratchets.get(peer_device_fingerprint) {
            Some(s) => s,
            None => return true,
        };
        let enc_key = match &self.skipped_key_encryption_key {
            Some(k) => *k,
            None => return true,
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return true,
        };

        let persistable = state.to_persistable();
        // Root, chain and ratchet secret keys are wiped when dropped.
        // `ciborium_bytes_secret`: sized once, no reallocating copy, wiped on drop.
        let plaintext = match ciborium_bytes_secret(&persistable) {
            Ok(b) => b,
            Err(e) => { error!("Ratchet state could not be serialized: {}", e); return false; }
        };

        let Some((encrypted, nonce_bytes)) = seal_with(&enc_key, plaintext.as_slice()) else {
            error!("Ratchet state could not be encrypted");
            return false;
        };

        // With WAL and synchronous=NORMAL, a commit that returned can still be lost on power loss. The send chain would then roll back,
        // and the next message would reuse a key and nonce. This commit must be synced (FULL: the WAL is synced at commit), so a failed
        // FULL pragma (verified by read-back) refuses the write. The database as a whole now opens with FULL (see `db.rs`); the restore
        // returns to that default and is benign-best-effort. Inside an open transaction the pragma is left alone.
        let durable = durable && conn.is_autocommit();
        if durable && !Self::set_synchronous_full_verified(conn) {
            return false;
        }
        let written = conn.execute(
            "INSERT OR REPLACE INTO ratchet_states (peer_device_fingerprint, encrypted_state, nonce, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![peer_device_fingerprint, encrypted, nonce_bytes.to_vec(), current_time_ms() as i64],
        );
        if durable {
            Self::restore_synchronous_full(conn);
        }
        if let Err(e) = &written {
            error!("Ratchet state could not be written ({}): {}", crate::log_id(&peer_device_fingerprint), e);
        }
        written.is_ok()
    }

    /// Runs `write` (several statements) as one transaction, synced at commit when `durable` (see `persist_ratchet_state`). `write` returns
    /// `false` to roll everything back. Inside an open transaction it simply runs.
    pub(crate) fn in_synced_transaction(&self, durable: bool, write: impl FnOnce(&Self) -> bool) -> bool {
        let Some(conn) = &self.db else { return write(self) };
        if !conn.is_autocommit() {
            return write(self);
        }
        if durable && !Self::set_synchronous_full_verified(conn) {
            return false;
        }
        let ok = match conn.unchecked_transaction() {
            Ok(tx) => write(self) && tx.commit().is_ok(),
            Err(e) => {
                error!("Ratchet state transaction could not start: {}", e);
                false
            }
        };
        if durable {
            Self::restore_synchronous_full(conn);
        }
        ok
    }

    /// `persist_ratchet_state` plus the removal of the peer's skipped-key rows, in one transaction. After a rotation or a new
    /// session the rows belong to the replaced chain: a stop between two separate writes loaded them as keys of the new chain.
    pub(crate) fn persist_ratchet_state_replacing_skipped(&self, peer_device_fingerprint: &str) -> bool {
        self.persist_ratchet_state_replacing_skipped_with_inbox(peer_device_fingerprint, None)
    }

    /// `persist_ratchet_state_replacing_skipped`, plus (when `inbox` is given) one durable-inbox
    /// row in the SAME synced transaction: `(peer_fp, sender_identity_id, message_id, source,
    /// header_sent_at_ms, decrypted payload)`. The rotation persist is the receive path's first
    /// durable point, so a rotated packet's payload is durable from there on; the later receive
    /// persist re-inserts the same row (`INSERT OR IGNORE`), which is a no-op duplicate.
    pub(crate) fn persist_ratchet_state_replacing_skipped_with_inbox(
        &self,
        peer_device_fingerprint: &str,
        inbox: Option<(&str, &str, &str, Option<PeerId>, u64, &[u8])>,
    ) -> bool {
        self.in_synced_transaction(true, |core| {
            let ok = core.persist_ratchet_state(peer_device_fingerprint, true);
            if ok {
                core.clear_persisted_skipped_keys(peer_device_fingerprint);
                if let Some((peer_fp, sender_identity_id, message_id, source, header_sent_at_ms, payload)) = inbox {
                    return core.insert_durable_inbox(peer_fp, sender_identity_id, message_id, source, header_sent_at_ms, payload);
                }
            }
            ok
        })
    }

    /// The durable inbox holds decrypted payloads whose ratchet key is already spent but whose
    /// dispatch (archive + side effects) has not completed: a crash between the ratchet persist
    /// and dispatch would otherwise lose the packet (the sender's byte-identical retry can no
    /// longer decrypt; only `ask_resend` regen remains). Created lazily here, in whichever
    /// transaction first needs it; `db.rs` is not touched.
    /// Columns: routing metadata for `dispatch_received_content` as known at the decrypt point
    /// (`source` PeerId as text, header `sent_at_ms` — the signed send time for FileOffer and
    /// SiblingEcho is recomputed from it at replay, exactly as on the live path), the payload
    /// sealed like `pending_durable_retries`, and a persisted `attempts` counter so replay
    /// poisoning is bounded across restarts, not per process.
    pub(crate) fn ensure_durable_inbox_table(&self) -> bool {
        let Some(conn) = &self.db else { return true };
        match conn.execute(
            "CREATE TABLE IF NOT EXISTS durable_inbox (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 peer_fp TEXT NOT NULL,
                 sender_identity_id TEXT NOT NULL,
                 message_id TEXT NOT NULL,
                 source_peer_id TEXT,
                 header_sent_at_ms INTEGER NOT NULL,
                 payload_cbor BLOB NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 UNIQUE (peer_fp, message_id)
             )",
            [],
        ) {
            Ok(_) => true,
            Err(e) => { error!("Durable inbox table could not be created: {}", e); false }
        }
    }

    /// Inserts one inbox row (`INSERT OR IGNORE`: the rotated path and the later receive persist
    /// of the same packet both call this, and a replay after a crash-before-delete re-inserts
    /// nothing). Runs on the caller's transaction when one is open, so the row commits or rolls
    /// back with the ratchet state. `true` when there is no DB at all (nothing can be durable,
    /// the pre-inbox behaviour) or the row is in. `false` (missing seal key, SQL error) must
    /// roll the caller's transaction back: the caller restores the ratchet snapshot and the
    /// sender's retry decrypts again.
    pub(crate) fn insert_durable_inbox(
        &self,
        peer_fp: &str,
        sender_identity_id: &str,
        message_id: &str,
        source: Option<PeerId>,
        header_sent_at_ms: u64,
        payload: &[u8],
    ) -> bool {
        let Some(conn) = &self.db else { return true };
        if !self.ensure_durable_inbox_table() {
            return false;
        }
        let Some(sealed) = self.seal_local_blob(payload) else {
            error!("Durable inbox row could not be sealed (no encryption key)");
            return false;
        };
        match conn.execute(
            "INSERT OR IGNORE INTO durable_inbox
                 (peer_fp, sender_identity_id, message_id, source_peer_id, header_sent_at_ms, payload_cbor, attempts, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![peer_fp, sender_identity_id, message_id,
                    source.map(|p| p.to_string()), header_sent_at_ms as i64, sealed, current_time_ms() as i64],
        ) {
            Ok(_) => true,
            Err(e) => {
                error!("Durable inbox row could not be written ({}): {}", crate::log_id(message_id), e);
                false
            }
        }
    }

    /// Removes the live packet's inbox row (by its natural key): after dispatch succeeded, after
    /// a parse failure was acked as permanent, or on replay dead-letter. Absent table: no-op.
    pub(crate) fn delete_durable_inbox(&self, peer_fp: &str, message_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM durable_inbox WHERE peer_fp = ?1 AND message_id = ?2",
                params![peer_fp, message_id],
            );
        }
    }

    pub(crate) fn delete_durable_inbox_row(&self, id: i64) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM durable_inbox WHERE id = ?1", params![id]);
        }
    }

    pub(crate) fn set_durable_inbox_attempts(&self, id: i64, attempts: i64) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("UPDATE durable_inbox SET attempts = ?1 WHERE id = ?2", params![attempts, id]);
        }
    }

    /// Oldest-first rows for replay: `(id, peer_fp, sender_identity_id, message_id,
    /// source_peer_id text, header_sent_at_ms, sealed payload, attempts)`. The payload is still
    /// sealed; the caller opens it (a row that does not open is kept, like the durable-retry
    /// twin, in case the seal key hiccuped). Empty when there is no DB or no table yet.
    pub(crate) fn load_durable_inbox(&self, limit: i64) -> Vec<(i64, String, String, String, Option<String>, u64, Vec<u8>, i64)> {
        if !self.ensure_durable_inbox_table() {
            return Vec::new();
        }
        let Some(conn) = &self.db else { return Vec::new() };
        let mut stmt = match conn.prepare(
            "SELECT id, peer_fp, sender_identity_id, message_id, source_peer_id, header_sent_at_ms, payload_cbor, attempts
             FROM durable_inbox ORDER BY id ASC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![limit], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                row.get::<_, String>(3)?, row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)? as u64, row.get::<_, Vec<u8>>(6)?, row.get::<_, i64>(7)?))
        });
        match rows {
            Ok(rows) => rows.flatten().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Restores ALL ratchet sessions stored in the DB into `self.ratchets`, at app start (after `skipped_key_encryption_key` is loaded;
    /// see the JNI `setSkippedKeyEncryptionKey`). This lets conversations continue after a process restart (app update, background kill)
    /// without a new handshake.
    /// Loads the persisted sessions and opens the send gate (`ratchets_loaded`).
    /// Called once the skipped-key / ratchet storage key has arrived: loads everything sealed with it. One implementation for JNI and `api.rs`
    /// (they had drifted apart). A second call with the same key does nothing: a reload would roll live sessions back to their stored state.
    pub(crate) fn install_skipped_key(&mut self, key: [u8; 32]) {
        if self.skipped_key_encryption_key == Some(key) && self.ratchets_loaded {
            return;
        }
        // Probe before swapping the active key: if stored ratchet rows exist
        // and the candidate key opens none of them, it is the wrong key.
        // Swapping it in would make every later load fail against rows the
        // previous (good) key could still open. The send gate stays shut.
        let probe_failed = {
            let mut failed = false;
            if let Some(conn) = &self.db {
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT encrypted_state, nonce FROM ratchet_states",
                ) {
                    if let Ok(rows) = stmt.query_map([], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    }) {
                        let (mut saw, mut opened) = (false, false);
                        for row in rows.flatten() {
                            let (encrypted, nonce) = row;
                            if nonce.len() != 12 { continue; }
                            saw = true;
                            if open_with(&key, &encrypted, &nonce).is_some() { opened = true; break; }
                        }
                        failed = saw && !opened;
                    }
                }
            }
            failed
        };
        if probe_failed {
            error!("Skipped-key candidate opens no ratchet row: active key unchanged, send gate closed");
            self.ratchets_loaded = false;
            return;
        }
        self.skipped_key_encryption_key = Some(key);
        self.load_ratchet_states_from_db();
        self.load_pending_durable_retries_from_db();
        self.load_pending_group_messages_from_db();
        self.requeue_unresolved_group_syncs();
        self.load_servers_from_db();
    }

    /// Prepares every local-blob re-seal for the SQLCipher rekey migration
    /// (`db.rs` `rekey_with`): rows sealed with `old_key` (the legacy raw
    /// master, which Batch 1 used for both the DB and the skipped cache) are
    /// re-sealed with `new_key` (the derived skipped-cache key). Read-only:
    /// it collects UPDATEs, the caller applies them in one transaction AFTER
    /// `PRAGMA rekey`, and rekeys back if applying fails. A row that does not
    /// open with `old_key` is left untouched and counted skipped: it was
    /// already unreadable under the old key (loaders drop or keep it exactly
    /// as before), so the migration is never worse for it. One exception is
    /// aborted before anything is touched: stored ratchet rows exist but
    /// none opens with `old_key` — that means the caller passed the wrong
    /// old key, and migrating would seal nothing while stranding the rest.
    pub(crate) fn collect_reseal_ops(&self, old_key: &[u8; 32], new_key: &[u8; 32]) -> Result<Vec<(String, Vec<rusqlite::types::Value>)>, String> {
        use rusqlite::types::Value;
        let Some(conn) = &self.db else { return Err("No database".to_string()) };
        let mut ops: Vec<(String, Vec<Value>)> = Vec::new();
        let (mut opened, mut skipped) = (0usize, 0usize);
        // Separate-nonce tables (`seal_with` + a nonce column).
        let sep = |ops: &mut Vec<(String, Vec<Value>)>, opened: &mut usize, skipped: &mut usize,
                   sql: &str, mut params: Vec<Value>, ct: &[u8], nonce: &[u8]| {
            match reseal_separate(old_key, new_key, ct, nonce) {
                Some((nct, nnonce)) => { params.push(Value::Blob(nct)); params.push(Value::Blob(nnonce)); ops.push((sql.to_string(), params)); *opened += 1; }
                None => *skipped += 1,
            }
        };
        // Prefix tables (`seal_local_blob`: nonce || ciphertext in one column).
        let pfx = |ops: &mut Vec<(String, Vec<Value>)>, opened: &mut usize, skipped: &mut usize,
                   sql: &str, params: Vec<Value>, blob: &[u8]| {
            match reseal_prefix(old_key, new_key, blob) {
                Some(sealed) => { let mut params = params; params.push(Value::Blob(sealed)); ops.push((sql.to_string(), params)); *opened += 1; }
                None => *skipped += 1,
            }
        };

        // Ratchet sessions come first: `install_skipped_key` probes them, so
        // they are the sanity check on the old key (see the doc comment).
        let (ratchet_rows, ratchet_opened) = {
            let rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT peer_device_fingerprint, encrypted_state, nonce FROM ratchet_states").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            let total = rows.len();
            let before = opened;
            for (fp, ct, nonce) in &rows {
                if nonce.len() == 12 {
                    sep(&mut ops, &mut opened, &mut skipped, "UPDATE ratchet_states SET encrypted_state = ?2, nonce = ?3 WHERE peer_device_fingerprint = ?1", vec![Value::Text(fp.clone())], ct, nonce);
                }
            }
            (total, opened - before)
        };
        if ratchet_rows > 0 && ratchet_opened == 0 {
            return Err("Old skipped key opens no ratchet row: migration aborted, database untouched".to_string());
        }

        // Skipped-message keys.
        {
            let rows: Vec<(String, i64, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT peer_device_fingerprint, message_number, encrypted_key, nonce FROM skipped_message_keys").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (fp, num, ct, nonce) in &rows {
                sep(&mut ops, &mut opened, &mut skipped, "UPDATE skipped_message_keys SET encrypted_key = ?3, nonce = ?4 WHERE peer_device_fingerprint = ?1 AND message_number = ?2", vec![Value::Text(fp.clone()), Value::Integer(*num)], ct, nonce);
            }
        }

        // Attachment file keys and sticker file keys (`wrap_file_key`).
        for (sql_sel, sql_upd) in [
            ("SELECT file_id, encrypted_file_key, key_nonce FROM files WHERE length(encrypted_file_key) > 0", "UPDATE files SET encrypted_file_key = ?2, key_nonce = ?3 WHERE file_id = ?1"),
            ("SELECT id, encrypted_key, key_nonce FROM stickers WHERE length(encrypted_key) > 0", "UPDATE stickers SET encrypted_key = ?2, key_nonce = ?3 WHERE id = ?1"),
        ] {
            let rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare(sql_sel).map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (id, ct, nonce) in &rows {
                sep(&mut ops, &mut opened, &mut skipped, sql_upd, vec![Value::Text(id.clone())], ct, nonce);
            }
        }

        // Scheduled capsules: a server copy's key, or a local copy's content.
        {
            let rows: Vec<(String, Vec<u8>, Vec<u8>, Vec<u8>, i64)> = {
                let mut stmt = conn.prepare("SELECT capsule_id, envelope, enc_key, nonce, local FROM scheduled_out").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (capsule_id, envelope, enc_key, nonce, local) in &rows {
                if *local == 1 {
                    sep(&mut ops, &mut opened, &mut skipped, "UPDATE scheduled_out SET envelope = ?2, nonce = ?3 WHERE capsule_id = ?1", vec![Value::Text(capsule_id.clone())], envelope, nonce);
                } else if !enc_key.is_empty() {
                    sep(&mut ops, &mut opened, &mut skipped, "UPDATE scheduled_out SET enc_key = ?2, nonce = ?3 WHERE capsule_id = ?1", vec![Value::Text(capsule_id.clone())], enc_key, nonce);
                }
            }
        }
        // Scheduled keys held for senders, and cancel secrets of deposited copies.
        {
            let rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT capsule_id, enc_key, nonce FROM scheduled_keys WHERE length(enc_key) > 0").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (capsule_id, ct, nonce) in &rows {
                sep(&mut ops, &mut opened, &mut skipped, "UPDATE scheduled_keys SET enc_key = ?2, nonce = ?3 WHERE capsule_id = ?1", vec![Value::Text(capsule_id.clone())], ct, nonce);
            }
        }
        {
            let rows: Vec<(String, String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT capsule_id, server_id, cancel_enc, nonce FROM scheduled_loc").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (capsule_id, server_id, ct, nonce) in &rows {
                sep(&mut ops, &mut opened, &mut skipped, "UPDATE scheduled_loc SET cancel_enc = ?3, nonce = ?4 WHERE capsule_id = ?1 AND server_id = ?2", vec![Value::Text(capsule_id.clone()), Value::Text(server_id.clone())], ct, nonce);
            }
        }

        // Prefix-sealed queues. `sent_cbor` is nullable and sealed separately.
        {
            let rows: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = {
                let mut stmt = conn.prepare("SELECT message_id, content_cbor, sent_cbor FROM pending_durable_retries").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Option<Vec<u8>>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (id, content, sent) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE pending_durable_retries SET content_cbor = ?2 WHERE message_id = ?1", vec![Value::Text(id.clone())], content);
                if let Some(sent) = sent {
                    if !sent.is_empty() {
                        pfx(&mut ops, &mut opened, &mut skipped, "UPDATE pending_durable_retries SET sent_cbor = ?2 WHERE message_id = ?1", vec![Value::Text(id.clone())], sent);
                    }
                }
            }
        }
        for (sql_sel, sql_upd) in [
            ("SELECT id, content_cbor FROM pending_group_messages", "UPDATE pending_group_messages SET content_cbor = ?2 WHERE id = ?1"),
            ("SELECT id, sealed FROM own_prekeys", "UPDATE own_prekeys SET sealed = ?2 WHERE id = ?1"),
        ] {
            let rows: Vec<(i64, Vec<u8>)> = {
                let mut stmt = conn.prepare(sql_sel).map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (id, blob) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, sql_upd, vec![Value::Integer(*id)], blob);
            }
        }
        // The durable inbox table is created lazily; absent is not an error.
        if let Ok(mut stmt) = conn.prepare("SELECT id, payload_cbor FROM durable_inbox") {
            let rows: Vec<(i64, Vec<u8>)> = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
                .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
            for (id, blob) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE durable_inbox SET payload_cbor = ?2 WHERE id = ?1", vec![Value::Integer(*id)], blob);
            }
        }
        {
            let rows: Vec<(i64, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT id, new_text FROM pending_sibling_ops WHERE new_text IS NOT NULL").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (id, blob) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE pending_sibling_ops SET new_text = ?2 WHERE id = ?1", vec![Value::Integer(*id)], blob);
            }
        }

        // Server records: enrollment secrets and token (`persist_server`).
        // NULL/empty means never enrolled under that field; skipped, as the
        // loader reads it as empty.
        {
            let rows: Vec<(String, Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)> = {
                let mut stmt = conn.prepare("SELECT server_id, enroll_sk, CAST(token AS BLOB), enroll_sk_pq, enroll_libp2p_sk FROM servers").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Option<Vec<u8>>>(3)?, r.get::<_, Option<Vec<u8>>>(4)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (server_id, enroll_sk, token, pq, libp2p) in &rows {
                let pk = vec![Value::Text(server_id.clone())];
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE servers SET enroll_sk = ?2 WHERE server_id = ?1", pk.clone(), enroll_sk);
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE servers SET token = ?2 WHERE server_id = ?1", pk.clone(), token);
                for (col, blob) in [("enroll_sk_pq", pq), ("enroll_libp2p_sk", libp2p)] {
                    if let Some(blob) = blob {
                        if !blob.is_empty() {
                            pfx(&mut ops, &mut opened, &mut skipped, &format!("UPDATE servers SET {col} = ?2 WHERE server_id = ?1"), pk.clone(), blob);
                        }
                    }
                }
            }
        }
        // Server archive queue rows.
        {
            let rows: Vec<(String, String, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT conv_key, record_id, plaintext FROM server_archive_queue").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (conv_key, record_id, blob) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE server_archive_queue SET plaintext = ?3 WHERE conv_key = ?1 AND record_id = ?2", vec![Value::Text(conv_key.clone()), Value::Text(record_id.clone())], blob);
            }
        }
        // Blob upload secrets. A legacy RAW row (never sealed) is provably
        // the secret for its file exactly as the loader accepts it; seal it
        // as-is. Anything else neither opens nor proves raw: left, counted.
        {
            let rows: Vec<(String, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT file_id, upload_secret FROM server_blob_uploads WHERE length(upload_secret) > 0").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (file_id, secret) in &rows {
                match reseal_prefix(old_key, new_key, secret) {
                    Some(sealed) => { ops.push(("UPDATE server_blob_uploads SET upload_secret = ?2 WHERE file_id = ?1".to_string(), vec![Value::Text(file_id.clone()), Value::Blob(sealed)])); opened += 1; }
                    None if secret.len() == server_proto::BLOB_UPLOAD_SECRET_LEN
                        && server_proto::blob_id_for_upload_secret(secret).as_deref() == Some(file_id.as_str()) => {
                        match seal_prefix_with(new_key, secret) {
                            Some(sealed) => { ops.push(("UPDATE server_blob_uploads SET upload_secret = ?2 WHERE file_id = ?1".to_string(), vec![Value::Text(file_id.clone()), Value::Blob(sealed)])); opened += 1; }
                            None => skipped += 1,
                        }
                    }
                    None => skipped += 1,
                }
            }
        }
        // Whiteboard stroke points.
        {
            let rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT board, stroke_id, points FROM wb_strokes").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (board, stroke_id, blob) in &rows {
                pfx(&mut ops, &mut opened, &mut skipped, "UPDATE wb_strokes SET points = ?3 WHERE board = ?1 AND stroke_id = ?2", vec![Value::Text(board.clone()), Value::Blob(stroke_id.clone())], blob);
            }
        }
        // Sealed `app_meta` values are stored hex-encoded (`pgs:*`, archive
        // key markers). Sweep generically: a value that hex-decodes and
        // opens with the old key is re-sealed; anything else (plain JSON,
        // numbers, other keys' formats) is left exactly as it was.
        {
            let rows: Vec<(String, String)> = {
                let mut stmt = conn.prepare("SELECT k, v FROM app_meta").map_err(|e| e.to_string())?;
                let x = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?; x
            };
            for (k, v) in &rows {
                if let Ok(raw) = hex::decode(v) {
                    if let Some(plain) = open_prefix_with(old_key, &raw) {
                        if let Some(sealed) = seal_prefix_with(new_key, &plain) {
                            ops.push(("UPDATE app_meta SET v = ?2 WHERE k = ?1".to_string(), vec![Value::Text(k.clone()), Value::Text(hex::encode(sealed))]));
                            opened += 1;
                        }
                    }
                }
            }
        }

        info!("Rekey re-seal collected: {} updates ({} opened, {} skipped)", ops.len(), opened, skipped);
        Ok(ops)
    }

    pub(crate) fn load_ratchet_states_from_db(&mut self) {
        let (rows, unopened) = self.load_ratchet_states_from_db_inner();
        // If stored sessions exist and none of them opens, the key is wrong: the gate stays shut. Otherwise the next send would replace them
        // one by one. A single bad row among good ones is dropped, as before.
        if rows > 0 && unopened == rows {
            error!("No session state could be decrypted ({} rows): wrong key, send gate closed", rows);
            self.attachment_events.push(serde_json::json!({"type": "session_load_failed", "rows": rows}).to_string());
            self.ratchets_loaded = false;
            return;
        }
        if self.skipped_key_encryption_key.is_some() && self.db.is_some() {
            self.ratchets_loaded = true;
        }
    }

    /// (rows tried with the key, rows that did not open).
    pub(crate) fn load_ratchet_states_from_db_inner(&mut self) -> (usize, usize) {
        let enc_key = match &self.skipped_key_encryption_key {
            Some(k) => *k,
            None => return (0, 0),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return (0, 0),
        };

        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        let cipher = match ChaCha20Poly1305::new_from_slice(&enc_key) {
            Ok(c) => c,
            Err(_) => return (0, 0),
        };

        let mut stmt = match conn.prepare(
            "SELECT peer_device_fingerprint, encrypted_state, nonce FROM ratchet_states"
        ) {
            Ok(s) => s,
            Err(_) => return (0, 0),
        };

        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?))
        });

        let mut loaded: Vec<(String, DeviceRatchetState)> = Vec::new();
        let (mut read, mut unopened) = (0usize, 0usize);
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                let (peer_fp, encrypted, nonce_bytes) = row;
                // A corrupt nonce says nothing about the key: such a row is not counted either way.
                if nonce_bytes.len() != 12 {
                    error!("Ratchet state has a corrupt nonce ({}), skipping", crate::log_id(&peer_fp));
                    continue;
                }
                read += 1;
                let nonce = Nonce::from_slice(&nonce_bytes);
                let plaintext = match cipher.decrypt(nonce, encrypted.as_slice()) {
                    Ok(p) => zeroize::Zeroizing::new(p),
                    Err(_) => { unopened += 1; error!("Ratchet state could not be decrypted ({}), skipping", crate::log_id(&peer_fp)); continue; }
                };
                let persistable: ratchet::SerializableRatchetState = match ciborium::from_reader(plaintext.as_slice()) {
                    Ok(p) => p,
                    Err(e) => { error!("Ratchet state could not be parsed ({}): {}", crate::log_id(&peer_fp), e); continue; }
                };
                let skipped_keys = self.load_skipped_keys_from_db(&peer_fp);
                match DeviceRatchetState::from_persistable(persistable, skipped_keys) {
                    Ok(mut state) => {
                        state.expire_old_recv(current_time_ms());
                        loaded.push((peer_fp, state))
                    }
                    Err(e) => error!("Ratchet state could not be rebuilt ({}): {}", crate::log_id(&peer_fp), e),
                }
            }
        }
        for (peer_fp, state) in loaded {
            self.ratchets.insert(peer_fp, state);
        }
        (read, unopened)
    }

    /// Pending Edit / Delete / GroupUpdate messages and other outgoing control packets are written to the existing encrypted
    /// SQLite DB, so a full process kill (the OS killing the app, not just being backgrounded) does not lose them. Ratchet state lives in the same DB too.
    /// Only entries with `regen_content` set (see that field's docs) are written here.
    ///
    /// Note: `Text` is in `regen_content`, so it is protected against process death too.
    /// Multi-device control messages (SiblingEcho / DeviceSync / DeviceAddNotice, and others) are also written here, so a restart keeps the pending sibling sync queue.
    /// `original_sent_at`: the moment the message FIRST entered the queue, not `current_time_ms()`. The column is read back by
    /// `load_pending_durable_retries_from_db` as `original_sent_at`, so the `TEXT_RETRY_GIVE_UP_MS` window (7 days) counts from the first queueing,
    /// across app starts and `regen` refreshes. A message to a peer that no longer exists is given up after that window, and the user is told "not delivered".
    /// `sent`: the envelope already published and the chain stamp it was encrypted under. A restart then offers the same bytes again
    /// instead of re-encrypting and re-signing every row (see `load_pending_durable_retries_from_db`).
    pub(crate) fn persist_durable_retry(&self, message_id: &str, peer_device_fingerprint: &str, content: &MessageContent, original_sent_at: u64, sent: Option<(&NetworkEnvelope, &str)>) {
        let conn = match &self.db { Some(c) => c, None => return };
        // Sealed like `server_archive_queue`: the row is ciphertext on disk.
        let content_cbor = match ciborium_bytes(content).map(|b| self.seal_local_blob(&b)) {
            Ok(Some(b)) => b,
            Ok(None) => { error!("Persistent retry record could not be serialized: no encryption key"); return; }
            Err(e) => { error!("Persistent retry record could not be serialized: {}", e); return; }
        };
        let sent_cbor: Option<Vec<u8>> = sent.and_then(|s| ciborium_bytes(&s).ok()).and_then(|b| self.seal_local_blob(&b));
        if let Err(e) = conn.execute(
            "INSERT OR REPLACE INTO pending_durable_retries (message_id, peer_device_fingerprint, content_cbor, created_at, local_message_id, sent_cbor)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![message_id, peer_device_fingerprint, content_cbor, original_sent_at as i64, group_row_id(content), sent_cbor],
        ) {
            // The memory copy still retries. Only a process death loses it.
            error!("Persistent retry record could not be written ({}): {}", message_id, e);
        }
    }

    /// See `persist_durable_retry`. When an entry is acked (Ack), or is refreshed and saved again under a NEW message_id, the OLD row must also be
    /// removed. Otherwise the next process start resends both the old and the new record (a DOUBLE SEND). So this must be called at every point
    /// where an entry is removed from or replaced in `awaiting_confirmation`.
    pub(crate) fn remove_durable_retry(&self, message_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM pending_durable_retries WHERE message_id = ?1", params![message_id]);
        }
    }

    /// See `remove_durable_retry`. When a device or contact is removed entirely (see the `awaiting_confirmation.retain` call sites),
    /// ALL durable rows for that device are cleared too.
    pub(crate) fn remove_durable_retries_for_peer(&mut self, peer_device_fingerprint: &str) {
        let mut ids: Vec<String> = Vec::new();
        if let Some(conn) = &self.db {
            if let Ok(mut stmt) = conn.prepare("SELECT message_id FROM pending_durable_retries WHERE peer_device_fingerprint = ?1") {
                if let Ok(rows) = stmt.query_map(params![peer_device_fingerprint], |r| r.get::<_, String>(0)) {
                    ids.extend(rows.flatten());
                }
            }
            let _ = conn.execute("DELETE FROM pending_durable_retries WHERE peer_device_fingerprint = ?1", params![peer_device_fingerprint]);
        }
        // Nothing retries them any more.
        self.fail_orphaned_sends(&ids);
    }

    /// Our 1:1 messages whose retry was dropped without an Ack. A row left `pending` showed the clock icon forever, with no event.
    /// It is set to `error`, and the screen is told. `sent` and `error` rows stay.
    pub(crate) fn fail_orphaned_sends(&mut self, message_ids: &[String]) {
        for id in message_ids {
            let Some(conn) = &self.db else { return };
            let peer: Option<String> = conn.query_row(
                "SELECT peer_device_fingerprint FROM messages WHERE message_id = ?1 AND direction = 'sent' AND status = 'pending'
                   AND (group_id IS NULL OR group_id = '')",
                params![id], |r| r.get(0),
            ).ok();
            let Some(peer) = peer else { continue };
            self.set_message_status(id, MessageSendStatus::Failed);
            self.attachment_events.push(serde_json::json!({
                "type": "status", "peer": self.canonical_peer_key(&peer), "message_id": id, "status": "error"
            }).to_string());
        }
    }

    /// See the `pending_group_messages` field docs. Every message queued for a member is also written to the persistent DB, as one row per message.
    /// Several rows per member is normal. They are kept in ORDER by the `id` column.
    pub(crate) fn persist_pending_group_message(&self, group_id: &str, member_identity_id: &str, content: &MessageContent) {
        let conn = match &self.db { Some(c) => c, None => return };
        // Sealed like `server_archive_queue`: the row is ciphertext on disk.
        let content_cbor = match ciborium_bytes(content).map(|b| self.seal_local_blob(&b)) {
            Ok(Some(b)) => b,
            Ok(None) => { error!("Persistent group message queue record could not be serialized: no encryption key"); return; }
            Err(e) => { error!("Persistent group message queue record could not be serialized: {}", e); return; }
        };
        if let Err(e) = conn.execute(
            "INSERT INTO pending_group_messages (group_id, member_identity_id, content_cbor, created_at, local_message_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![group_id, member_identity_id, content_cbor, current_time_ms() as i64, group_row_id(content)],
        ) {
            error!("Persistent group message queue record could not be written (group={}): {}", group_id, e);
        }
    }

    /// See `persist_pending_group_message`. When the in-memory queue exceeds `MAX_PENDING_GROUP_MESSAGES_PER_MEMBER` and drops its oldest entry,
    /// the OLDEST row for that member/group on disk is also dropped (same order, `id ASC`), keeping the two in sync.
    pub(crate) fn remove_oldest_persisted_pending_group_message(&self, group_id: &str, member_identity_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM pending_group_messages WHERE id = (
                    SELECT id FROM pending_group_messages
                    WHERE group_id = ?1 AND member_identity_id = ?2
                    ORDER BY id ASC LIMIT 1
                 )",
                params![group_id, member_identity_id],
            );
        }
    }

    /// See `persist_pending_group_message`. When a member is resolved and the queue is fully drained (see `group_sync_sweep`), ALL remaining
    /// durable rows for that member/group are cleared.
    pub(crate) fn remove_persisted_pending_group_messages(&self, group_id: &str, member_identity_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM pending_group_messages WHERE group_id = ?1 AND member_identity_id = ?2",
                params![group_id, member_identity_id],
            );
        }
    }

    /// See `remove_persisted_pending_group_messages`. When a group is removed entirely (see `remove_group_locally`), ALL durable rows
    /// for that group are cleared too.
    pub(crate) fn remove_persisted_pending_group_messages_for_group(&self, group_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM pending_group_messages WHERE group_id = ?1", params![group_id]);
        }
    }

    /// Called at app start, at the same point as `load_pending_durable_retries_from_db`. It restores every queued group message still on disk into
    /// the in-memory `pending_group_messages`, in ORDER (`id ASC`). The queue survives process death.
    pub(crate) fn load_pending_group_messages_from_db(&mut self) {
        // Rows are sealed with this key. Without it they failed to parse as CBOR and were deleted: the whole queue, silently.
        if self.skipped_key_encryption_key.is_none() {
            return;
        }
        let mut loaded: Vec<(String, String, Vec<u8>, i64)> = Vec::new();
        {
            let conn = match &self.db { Some(c) => c, None => return };
            let mut stmt = match conn.prepare(
                "SELECT group_id, member_identity_id, content_cbor, id FROM pending_group_messages ORDER BY id ASC"
            ) {
                Ok(s) => s,
                Err(_) => return,
            };
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, i64>(3)?))
            });
            if let Ok(rows) = rows {
                for row in rows.flatten() {
                    loaded.push(row);
                }
            }
        }
        if loaded.is_empty() {
            return;
        }
        let mut count = 0usize;
        for (group_id, member_identity_id, content_cbor, row_id) in loaded {
            // A row that does not open (wrong or stale key) is kept, as in the durable-retry twin. Only opened bytes that do not parse are dropped.
            let Some(plain) = self.open_local_blob(&content_cbor) else { continue };
            let content: MessageContent = match ciborium::from_reader(plain.as_slice()) {
                Ok(c) => c,
                Err(e) => {
                    // Dropped like the durable-retry twin. If left in place, it would be read again on every start, and the "oldest row" eviction
                    // would then remove it instead of the entry evicted from memory.
                    error!("Persistent group message queue record could not be parsed, dropping row: {}", e);
                    if let Some(conn) = &self.db {
                        let _ = conn.execute("DELETE FROM pending_group_messages WHERE id = ?1", params![row_id]);
                    }
                    continue;
                }
            };
            self.pending_group_messages.entry((group_id, member_identity_id)).or_default().push(content);
            count += 1;
        }
        info!("Restored {} entries from persistent group message queue", count);
    }

    /// Called at app start, at exactly the same moment as the ratchet states (see the JNI `setSkippedKeyEncryptionKey`. Without ratchets we
    /// cannot encrypt or send anyway). It reads every durable retry row left on disk and resends EACH ONE as a fresh packet
    /// (`send_message_content`: new message_id, new ratchet step). The old row is deleted FIRST (see `remove_durable_retry`, to prevent a double
    /// send). `send_message_content` then writes its own NEW row again through `publish_with_ack_tracking`.
    /// `pending_group_syncs` is memory only. After a restart, the current state is signed again (`sign_group_resync`) for each member of a group
    /// we founded whose device is still unknown. `group_sync_sweep` delivers it once the device resolves.
    pub(crate) fn requeue_unresolved_group_syncs(&mut self) {
        // The Delete / removal notices kept by `send_group_update_to_member`.
        let kept: Vec<(String, String)> = self.db.as_ref().and_then(|c| {
            let mut stmt = c.prepare("SELECT k, v FROM app_meta WHERE k >= 'pgs:' AND k < 'pgs;'").ok()?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).ok()?;
            Some(rows.flatten().collect())
        }).unwrap_or_default();
        for (k, v) in kept {
            // "<first queued ms>:<sealed hex>" (`send_group_update_to_member`).
            let (since, sealed_hex) = v.split_once(':').and_then(|(t, h)| t.parse::<u64>().ok().map(|t| (t, h))).unwrap_or((0, v.as_str()));
            if current_time_ms().saturating_sub(since) > TEXT_RETRY_GIVE_UP_MS {
                self.meta_del(&k);
                continue;
            }
            let update = hex::decode(sealed_hex).ok()
                .and_then(|b| self.open_local_blob(&b))
                .and_then(|p| ciborium::from_reader::<GroupUpdate, _>(p.as_slice()).ok());
            let member = k.rsplit(':').next().unwrap_or("").to_string();
            // A row that does not open (wrong key passed once) is kept.
            if self.deleted_identities.contains(&member) {
                self.meta_del(&k);
            } else if let Some(u) = update {
                self.pending_group_syncs.insert((u.group_id.clone(), member), u);
            }
        }
        let (Ok(own_fp), Some(own_identity_id)) = (self.get_active_own_device_fingerprint(), self.my_identity_id()) else { return };
        // Checked once, and reported, instead of silently returning inside the loop.
        if !self.own_device_keys.contains_key(&own_fp) {
            error!("Group syncs could not be requeued: no own device keys");
            return;
        }
        let founded: Vec<Group> = self.groups.values()
            .filter(|g| g.founder_identity_id == own_identity_id && g.version > 0)
            .cloned()
            .collect();
        for group in founded {
            for member in group.other_members(&own_identity_id) {
                if !self.active_devices_for_identity(&member).is_empty() || self.deleted_identities.contains(&member) {
                    continue;
                }
                if let Ok(update) = self.sign_group_resync(&group) {
                    self.pending_group_syncs.insert((group.group_id.clone(), member), update);
                }
            }
        }
    }

    pub(crate) fn load_pending_durable_retries_from_db(&mut self) {
        // Page through the whole table in this one call: a page's rows land in
        // `awaiting_confirmation` (or in `tried` when the send failed), so the
        // next page's filter skips them and reaches rows behind the first 1000
        // without waiting for the next process start.
        // Restarts the pass (rows tried so far are tried again). `durable_restore_step` does the work.
        // The table is scanned here once per pass: through SQLCipher a full scan of a few thousand rows costs most of a second, and a
        // scan per page made every page hold the core lock for over 2 s.
        if self.skipped_key_encryption_key.is_none() {
            return;
        }
        let mut expired: Vec<String> = Vec::new();
        let mut heads: Vec<(String, String, u64)> = Vec::new();
        {
            let Some(conn) = &self.db else { return };
            // Expired rows first. Past the 7-day give-up, nothing retries them, and they were read again on every start.
            let cutoff = current_time_ms().saturating_sub(TEXT_RETRY_GIVE_UP_MS) as i64;
            // Read the keys of every row (small), oldest first. A page then takes the oldest rows that would really be sent now.
            if let Ok(mut stmt) = conn.prepare(
                "SELECT message_id, peer_device_fingerprint, created_at FROM pending_durable_retries ORDER BY created_at"
            ) {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
                }) {
                    for (id, fp, created) in rows.flatten() {
                        if created < cutoff { expired.push(id) } else { heads.push((id, fp, created as u64)) }
                    }
                }
            }
            if !expired.is_empty() {
                if let Err(e) = conn.execute("DELETE FROM pending_durable_retries WHERE created_at < ?1", params![cutoff]) {
                    error!("Expired persistent retry records could not be deleted: {}", e);
                }
            }
        }
        // Their messages are marked failed. An expired entry still in memory is failed by the age arm of the retry loop.
        expired.retain(|id| !self.awaiting_confirmation.contains_key(id));
        self.fail_orphaned_sends(&expired);
        self.durable_restore = Some((std::collections::HashSet::new(), heads));
        self.durable_restore_step();
    }

    /// One page of the pending restore. Resending re-encrypts and re-signs each row (several ms each), so a whole queue at once
    /// held the core lock long enough to leave the chat list blank after unlock.
    pub(crate) fn durable_restore_step(&mut self) {
        let Some((mut tried, heads)) = self.durable_restore.take() else { return };
        if self.load_pending_durable_retries_page(&mut tried, &heads) >= DURABLE_RESTORE_PAGE {
            self.durable_restore = Some((tried, heads));
        }
    }

    /// One page (at most `DURABLE_RESTORE_PAGE` rows) of `load_pending_durable_retries_from_db`;
    /// returns how many rows it attempted, so the caller knows to page again.
    fn load_pending_durable_retries_page(&mut self, tried: &mut std::collections::HashSet<String>, heads: &[(String, String, u64)]) -> usize {
        // The DB read lives in its own block: the calls below borrow all of `self`, so the `conn` borrow must end first.
        if self.skipped_key_encryption_key.is_none() {
            return 0;
        }
        let mut loaded: Vec<(String, String, Vec<u8>, u64, Option<Vec<u8>>)> = Vec::new();
        let mut picked = 0;
        {
            let conn = match &self.db { Some(c) => c, None => return 0 };
            // Rows attempted in this pass (`tried`) are skipped. A row deleted since the scan finds no blob and is skipped too.
            for (message_id, peer_fp, created_at) in heads.iter()
                .filter(|(id, fp, _)| !tried.contains(id) && !self.awaiting_confirmation.contains_key(id) && self.device_recently_seen(fp))
                .take(DURABLE_RESTORE_PAGE)
                .collect::<Vec<_>>()
            {
                picked += 1;
                tried.insert(message_id.clone());
                let blob: Option<(Vec<u8>, Option<Vec<u8>>)> = conn.query_row(
                    "SELECT content_cbor, sent_cbor FROM pending_durable_retries WHERE message_id = ?1",
                    params![message_id], |r| Ok((r.get(0)?, r.get(1)?)),
                ).ok();
                if let Some((blob, sent)) = blob {
                    loaded.push((message_id.clone(), peer_fp.clone(), blob, *created_at, sent));
                }
            }
        }
        if loaded.is_empty() {
            return picked;
        }
        let attempted = picked;
        info!("Restoring {} entries from persistent retry queue", loaded.len());
        for (message_id, peer_fp, content_cbor, created_at, sent_cbor) in loaded {
            tried.insert(message_id.clone());
            // CRITICAL (delivery guarantee): the row is NOT deleted here, and not before the resend either ("a fresh send
            // will replace it anyway"). If `send_message_content_inner` returns `Err` ("No ratchet session", "Missing own keys", "No identity",
            // all quite likely right after launch), the replacement never happens. Neither the disk row nor the in-memory `awaiting_confirmation` entry
            // remained, and the message was lost PERMANENTLY. The error log said "the normal retry loop will take over", but there was nothing left
            // for it to take over. Preventing exactly this scenario is why the table exists.
            //
            // No delete is needed. `persist_durable_retry` uses `INSERT OR REPLACE`, so on success the row is refreshed under the same primary key.
            // On the error path it stays in place and is retried on the next start.
            if self.awaiting_confirmation.contains_key(&message_id) {
                continue;
            }
            // See `STALE_PEER_RETRY_HORIZON_MS`. On a real device (tablet + Redmi), hundreds of rows were resent to ghost sibling devices on every start.
            // That caused a visible startup delay, and the queue never shrank. The row is still NOT deleted (see the note above). It is only skipped
            // in this pass.
            // Same test as the reload trigger (`last_seen == 0` is not stale).
            if !self.device_recently_seen(&peer_fp) {
                continue;
            }
            // A decrypt failure (a wrong key passed once, or a keychain hiccup) is not a corrupt row. Keep it for the next load.
            let Some(plain) = self.open_local_blob(&content_cbor) else {
                warn!("Durable retry row {} could not be decrypted, kept", message_id);
                continue;
            };
            let content: MessageContent = match ciborium::from_reader(plain.as_slice()) {
                Ok(c) => c,
                Err(e) => {
                    // A corrupt row is NOT retried (it would fail the same way on every start). Deleting it is the only case that should delete a row.
                    error!("Persistent retry record could not be parsed, dropping row ({}): {}", message_id, e);
                    self.remove_durable_retry(&message_id);
                    continue;
                }
            };
            if matches!(content, MessageContent::SiblingEcho { .. })
                && current_time_ms().saturating_sub(created_at as u64) > SIBLING_ECHO_GIVE_UP_MS
            {
                self.remove_durable_retry(&message_id);
                continue;
            }
            // A parked group copy is resent only while the device's identity is still a member. A removed member would otherwise get it forever.
            let group_id = match &content {
                MessageContent::Text { group_id: Some(g), .. }
                | MessageContent::Edit { group_id: Some(g), .. }
                | MessageContent::Delete { group_id: Some(g), .. }
                | MessageContent::Reaction { group_id: Some(g), .. } => Some(g.clone()),
                _ => None,
            };
            if let Some(gid) = group_id {
                let member = self.known_remote_devices.get(&peer_fp)
                    .map_or(true, |d| self.groups.get(&gid).map_or(false, |g| g.is_member(&d.identity_id)));
                if !member {
                    info!("Durable retry row {} dropped: device left group {}", message_id, gid);
                    self.remove_durable_retry(&message_id);
                    continue;
                }
            }
            // Re-queued messages keep their original `message_id` and first-queued time (`original_sent_at`). A new id would leave the archived bubble on the old id,
            // so Ack and status events never reached it, and `init_db` turned 'pending' into 'error' at startup. Receivers also dedup on the same id.
            let known = self.known_remote_devices.contains_key(&peer_fp);
            // A message older than `ACK_RETRY_MAX_MS` restores at that interval. Do not restart it at 15 s after every process kill.
            let interval = (current_time_ms().saturating_sub(created_at) > ACK_RETRY_MAX_MS).then_some(ACK_RETRY_MAX_MS);
            // The envelope already published, still on the current chain: it goes back into the queue as it is, due now, and
            // `retry_unconfirmed_messages` offers it at its normal pace. No ratchet step, no signature, no new server copy.
            let sent: Option<(NetworkEnvelope, String)> = sent_cbor.as_deref()
                .and_then(|b| self.open_local_blob(b))
                .and_then(|p| ciborium::from_reader(p.as_slice()).ok());
            if let Some((envelope, stamp)) = sent {
                if !stamp.is_empty() && stamp == self.chain_stamp_for(&peer_fp) {
                    let now = current_time_ms();
                    let retry_interval_ms = interval.unwrap_or(ACK_RETRY_INITIAL_MS);
                    self.awaiting_confirmation.insert(message_id.clone(), PendingConfirmation {
                        suspect_probed: false,
                        direct_delivered: false,
                        chain_stamp: stamp,
                        peer_device_fingerprint: peer_fp,
                        envelope,
                        next_retry_at: now,
                        retry_interval_ms,
                        first_sent_at: now,
                        original_sent_at: created_at,
                        last_attempt_at: now,
                        regen_content: Some(content),
                    });
                    continue;
                }
            }
            if let Err(e) = self.send_message_content_inner(
                peer_fp, &content, None,
                Some(message_id.clone()), Some(created_at), interval,
            ) {
                error!("Resend from persistent queue temporarily failed (normal retry loop will take over): {}", e);
                // A device that is gone never gets it, and the row would stay forever.
                if !known {
                    self.remove_durable_retry(&message_id);
                    self.fail_orphaned_sends(std::slice::from_ref(&message_id));
                }
            }
        }
        attempted
    }
}

/// Re-seals one separate-nonce blob (`seal_with` framing) from `old_key` to
/// `new_key`, for `collect_reseal_ops`. `None`: does not open with `old_key`.
fn reseal_separate(old_key: &[u8; 32], new_key: &[u8; 32], ciphertext: &[u8], nonce: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let plain = open_with(old_key, ciphertext, nonce)?;
    let (encrypted, new_nonce) = seal_with(new_key, &plain)?;
    Some((encrypted, new_nonce.to_vec()))
}

/// `seal_local_blob` framing with an explicit key: nonce (12 bytes) prefix.
fn seal_prefix_with(key: &[u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    let (ciphertext, nonce) = seal_with(key, plaintext)?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Some(out)
}

fn open_prefix_with(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() <= 12 {
        return None;
    }
    open_with(key, &sealed[12..], &sealed[..12])
}

/// Re-seals one prefix-framed blob from `old_key` to `new_key`.
fn reseal_prefix(old_key: &[u8; 32], new_key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    let plain = open_prefix_with(old_key, sealed)?;
    seal_prefix_with(new_key, &plain)
}
