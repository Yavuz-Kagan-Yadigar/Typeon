//! Scheduled messages, held by the recipient device's server until due.
//!
//! The ratchet rotates every few minutes and keeps one old receive chain, so a packet made now could not be read a
//! day later. For each target device the sender instead makes a random key, sends it now over the ratchet
//! (`MessageContent::ScheduledKey`, retried like a text), and deposits the content sealed with that key
//! (`NetworkEnvelope::Capsule`) in the device's session mailbox with `Deposit.not_before_ms`. The server keeps it out
//! of the mailbox until then. The device opens it with the key and takes the content as if the sender had sent it at
//! that time. The sender's own device does not need to be on at the due time.
//!
//! The user picks a time for a chat (`arm_schedule`); while it is set, every text and attachment sent in that chat
//! is scheduled instead of sent (`send_message`, `send_group_message_with_status`, `finish_outgoing_file`,
//! `finish_outgoing_group_file` ask `armed_schedule`). A copy goes to each device of the contact (or of every group
//! member) and to this device's siblings (as a `SiblingEcho`). A device that lists no inbound server gets a local copy
//! instead: this device keeps the content (`scheduled_out.local`) and sends it through the normal send path at the due
//! time (`send_due_local_scheduled`, every poll turn; Android also sets an alarm for `next_local_scheduled_ms`). A local
//! copy needs this device running at (or after) the due time.
//! Before the due time, a delete withdraws the copies and an edit withdraws the old
//! copies first, then seals and deposits the new text (a failed new deposit leaves
//! the message cancelled, never sending the stale text).
//!
//! Everything lives in the DB (`scheduled_out`, `scheduled_loc`, `scheduled_keys`), so a restart loses nothing: an
//! undeposited capsule is deposited at the next server sweep and a cancel still finds where each copy sits.

use super::*;
use rand::RngCore;
use zeroize::Zeroize;

/// Kept this long after the due time: keys (a copy from a second server opens and is dropped as a repeat) and the
/// sender's deposit rows (a deposit that did not go through is tried again until then).
const SCHEDULED_KEEP_MS: u64 = 7 * 24 * 3600 * 1000;

/// Keys not yet due one sender device may have waiting here (its own cap is 32 per mailbox).
pub(crate) const MAX_SCHEDULED_KEYS_PER_PEER: i64 = 64;

/// All keys one sender device may have here, past-due ones (kept `SCHEDULED_KEEP_MS`) included. Bounds what a contact
/// can make this device store.
const MAX_SCHEDULED_KEYS_KEPT_PER_PEER: i64 = 1024;

/// Earliest due time accepted: a scheduled message due sooner is just a message.
pub(crate) const MIN_SCHEDULE_AHEAD_MS: u64 = 60_000;

/// Refusal window before the due time for an edit or cancel: inside it the
/// server may already release (clock skew) and a cancel sent now may be
/// processed after the release, so the change is refused outright.
/// Withdraw-first (owner decision) made the old 120 s window unnecessary:
/// an edit withdraws the old copies BEFORE depositing the new ones, so no
/// deposit round-trip has to be spanned — only skew plus the cancel's own
/// flight. A deposit still in flight is not a reason to refuse either:
/// `cancel_server_deposit` flags it cancelled and the `ScheduledCancel`
/// tombstones the key, so even a copy that lands after the withdraw never
/// opens. 30 s covers skew and cancel flight with margin.
const LAST_CHANGE_MS: u64 = 30_000;

/// `(target device, copy id, content)`: one capsule.
type Target = (String, String, MessageContent);

fn schedule_key(peer_fp: &str, group_id: &str) -> String {
    if group_id.is_empty() { peer_fp.to_string() } else { format!("g:{}", group_id) }
}

/// Puts `new_text` in a scheduled text (or its sibling echo). `false` for any other content.
fn set_scheduled_text(content: &mut MessageContent, new_text: &str) -> bool {
    match content {
        MessageContent::Text { text, .. } | MessageContent::SiblingEcho { body: SiblingEchoBody::Text { text, .. }, .. } => {
            *text = new_text.to_string();
            true
        }
        _ => false,
    }
}

impl P2PCore {
    /// Sets (or with `at_ms` 0 clears) the time every message sent in this chat is scheduled for.
    /// Persisted in `app_meta` (`sched_armed:<chat key>` = due time) so a restart keeps the arm; a
    /// past-due entry is dropped on reload and never fires.
    pub(crate) fn arm_schedule(&mut self, peer_fp: &str, group_id: &str, at_ms: u64) -> Result<(), String> {
        let key = schedule_key(peer_fp, group_id);
        if at_ms == 0 {
            if let Some(conn) = &self.db {
                let _ = conn.execute("DELETE FROM app_meta WHERE k = ?1", params![format!("sched_armed:{key}")]);
            }
            self.schedule_armed.remove(&key);
            return Ok(());
        }
        self.check_schedule_time(at_ms)?;
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO app_meta (k, v) VALUES (?1, ?2)",
                params![format!("sched_armed:{key}"), at_ms.to_string()],
            );
        }
        self.schedule_armed.insert(key, at_ms);
        Ok(())
    }

    /// A device a capsule can go to: it lists an inbound server and we have a session with it.
    fn scheduled_reachable(&self, fp: &str) -> bool {
        self.peer_inbound_servers(fp).map_or(false, |s| !s.is_empty()) && self.ratchets.contains_key(fp)
    }

    pub(crate) fn armed_schedule(&mut self, peer_fp: &str, group_id: &str) -> Option<u64> {
        let key = schedule_key(peer_fp, group_id);
        if let Some(at) = self.schedule_armed.get(&key).copied() {
            return Some(at);
        }
        // Reload at first use after a restart (the arm is persisted in
        // `app_meta`): a past-due entry is dropped, never fired late.
        let row: Option<String> = self.db.as_ref().and_then(|conn| {
            conn.query_row("SELECT v FROM app_meta WHERE k = ?1", params![format!("sched_armed:{key}")], |r| r.get::<_, String>(0)).ok()
        });
        let at: u64 = row.and_then(|v| v.parse().ok())?;
        if at <= current_time_ms() {
            if let Some(conn) = &self.db {
                let _ = conn.execute("DELETE FROM app_meta WHERE k = ?1", params![format!("sched_armed:{key}")]);
            }
            return None;
        }
        self.schedule_armed.insert(key, at);
        Some(at)
    }

    /// Schedules a 1:1 text for `deliver_at_ms` (wall-clock ms). Returns the bubble id; the archive row has status
    /// "scheduled" and `sent_at_ms` = the due time.
    pub(crate) fn schedule_message(&mut self, peer_fp: String, text: String, reply_to_message_id: Option<String>, reply_to_preview: Option<String>, expire_secs: Option<u32>, deliver_at_ms: u64) -> Result<String, String> {
        let peer_identity = self.known_remote_devices.get(&peer_fp).map(|d| d.identity_id.clone()).ok_or("Unknown contact")?;
        if self.deleted_identities.contains(&peer_identity) {
            return Err("This contact deleted their account".to_string());
        }
        self.check_schedule_time(deliver_at_ms)?;
        let conv_id = uuid::Uuid::new_v4().to_string();
        let content = MessageContent::Text {
            group_id: None, text: text.clone(), group_message_local_id: Some(conv_id.clone()), sent_at_ms: deliver_at_ms,
            reply_to_message_id: reply_to_message_id.clone(), reply_to_preview: reply_to_preview.clone(), reply_to_sender_identity_id: None,
            mentions: Vec::new(), expire_secs,
        };
        let echo = SiblingEchoBody::Text {
            message_id: conv_id.clone(), text: text.clone(), sent_at_ms: deliver_at_ms,
            reply_to_message_id: reply_to_message_id.clone(), reply_to_preview: reply_to_preview.clone(), reply_to_sender_identity_id: None, expire_secs,
        };
        self.archive_message_exp(&peer_fp, "sent", text.as_bytes(), Some(&conv_id), Some("scheduled"), reply_to_message_id.as_deref(), reply_to_preview.as_deref(), deliver_at_ms, expire_secs)?;
        if let Err(e) = self.schedule_content(&conv_id, None, &peer_fp, content, echo, deliver_at_ms) {
            self.drop_scheduled_row(&conv_id, None);
            return Err(e);
        }
        Ok(conv_id)
    }

    /// Group counterpart of `schedule_message`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn schedule_group_message(&mut self, group_id: String, text: String, reply_to_message_id: Option<String>, reply_to_preview: Option<String>, reply_to_sender_identity_id: Option<String>, mentions: Vec<String>, expire_secs: Option<u32>, deliver_at_ms: u64) -> Result<String, String> {
        self.check_schedule_time(deliver_at_ms)?;
        let own_identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        let group = self.groups.get(&group_id).cloned_group()?;
        if !group.is_member(&own_identity_id) {
            return Err("You are not a group member".to_string());
        }
        let id_rest = format!("-{}", uuid::Uuid::new_v4());
        let local_id = format!("{}{}", hex::encode(group_msg_tag(&group_id, &own_identity_id, &id_rest)), id_rest);
        let content = MessageContent::Text {
            group_id: Some(group_id.clone()), text: text.clone(), group_message_local_id: Some(local_id.clone()), sent_at_ms: deliver_at_ms,
            reply_to_message_id: reply_to_message_id.clone(), reply_to_preview: reply_to_preview.clone(),
            reply_to_sender_identity_id: reply_to_sender_identity_id.clone(),
            mentions: filter_mentions(&group, Some(&own_identity_id), mentions), expire_secs,
        };
        let echo = SiblingEchoBody::Text {
            message_id: local_id.clone(), text: text.clone(), sent_at_ms: deliver_at_ms,
            reply_to_message_id: reply_to_message_id.clone(), reply_to_preview: reply_to_preview.clone(),
            reply_to_sender_identity_id: reply_to_sender_identity_id.clone(), expire_secs,
        };
        self.archive_group_message_exp(&group_id, &own_identity_id, "sent", text.as_bytes(), Some(&local_id), reply_to_message_id.as_deref(), reply_to_preview.as_deref(), reply_to_sender_identity_id.as_deref(), deliver_at_ms, None, expire_secs)
            .map_err(|e| format!("Could not save message: {}", e))?;
        if let Err(e) = self.schedule_content(&local_id, Some(&group_id), "", content, echo, deliver_at_ms) {
            self.drop_scheduled_row(&local_id, Some(&group_id));
            return Err(e);
        }
        Ok(local_id)
    }

    /// An attachment whose `files` row and offer are made (`finish_outgoing_file` / `finish_outgoing_group_file`):
    /// scheduled instead of sent. On error the caller drops the row and the `.enc`.
    pub(crate) fn schedule_file(&mut self, file_id: &str, group_id: Option<&str>, chat_fp: &str, offer: MessageContent, deliver_at_ms: u64) -> Result<(), String> {
        self.check_schedule_time(deliver_at_ms)?;
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "UPDATE files SET send_status = 'scheduled', sent_at_ms = ?1 WHERE file_id = ?2 AND direction = 'sent'",
                params![deliver_at_ms as i64, file_id],
            );
        }
        let echo = SiblingEchoBody::File { offer: Box::new(offer.clone()) };
        self.schedule_content(file_id, group_id, chat_fp, offer, echo, deliver_at_ms)
    }

    fn check_schedule_time(&self, deliver_at_ms: u64) -> Result<(), String> {
        let now = current_time_ms();
        if deliver_at_ms < now + MIN_SCHEDULE_AHEAD_MS {
            return Err("Pick a time at least a minute from now".to_string());
        }
        if deliver_at_ms > now + server_proto::MAX_SCHEDULE_AHEAD_MS {
            return Err("Pick a time within 30 days".to_string());
        }
        if self.skipped_key_encryption_key.is_none() {
            return Err("Storage keys not loaded yet".to_string());
        }
        Ok(())
    }

    /// The capsules of one scheduled message: one per device of the contact (`chat_fp`) or of every other group member,
    /// and an echo for each of my siblings.
    fn schedule_content(&mut self, bubble_id: &str, group_id: Option<&str>, chat_fp: &str, content: MessageContent, echo: SiblingEchoBody, deliver_at_ms: u64) -> Result<(), String> {
        let mut targets: Vec<Target> = Vec::new();
        match group_id {
            None => {
                for fp in self.fanout_targets(chat_fp) {
                    // The device the chat is keyed by takes the bubble id as its packet id (as `send_message`); the others get their own.
                    let copy_id = if fp == chat_fp { bubble_id.to_string() } else { uuid::Uuid::new_v4().to_string() };
                    targets.push((fp, copy_id, content.clone()));
                }
            }
            Some(gid) => {
                let own_identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
                let group = self.groups.get(gid).cloned_group()?;
                for member in group.other_members(&own_identity_id) {
                    if self.deleted_identities.contains(&member) {
                        continue;
                    }
                    for fp in self.active_devices_for_identity(&member) {
                        targets.push((fp, uuid::Uuid::new_v4().to_string(), content.clone()));
                    }
                }
            }
        }
        if targets.is_empty() {
            return Err("No device in this chat can get this message".to_string());
        }
        // The server holds at most `MAX_SCHEDULED_PER_MAILBOX` capsules per box; one more would be refused. Local copies
        // have no cap.
        if let Some(conn) = &self.db {
            let now = current_time_ms() as i64;
            for (fp, _, _) in targets.iter().filter(|(fp, _, _)| self.scheduled_reachable(fp)) {
                let pending: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM scheduled_out WHERE target_fp = ?1 AND superseded = 0 AND local = 0 AND deliver_at > ?2",
                    params![fp, now], |r| r.get(0),
                ).unwrap_or(0);
                if pending >= server_proto::MAX_SCHEDULED_PER_MAILBOX {
                    return Err("You cannot schedule more messages to this chat until some are delivered".to_string());
                }
            }
        }
        let conversation_identity_id = match group_id {
            None => self.known_remote_devices.get(chat_fp).map(|d| d.identity_id.clone()),
            Some(_) => None,
        };
        let echo = MessageContent::SiblingEcho { conversation_identity_id, group_id: group_id.map(str::to_string), body: echo };
        let siblings: Vec<Target> = self.sibling_active_devices().into_iter().map(|fp| (fp, uuid::Uuid::new_v4().to_string(), echo.clone())).collect();
        self.finish_schedule(bubble_id, group_id, chat_fp, targets, siblings, deliver_at_ms, true)
    }

    /// Seals and deposits the capsules, and sends their keys. A target device without an inbound server gets a local
    /// copy (`allow_local`) or is left out (an edit: it keeps its old copy). Nothing left: nothing is written, it fails.
    #[allow(clippy::too_many_arguments)]
    fn finish_schedule(&mut self, bubble_id: &str, group_id: Option<&str>, chat_fp: &str, mut targets: Vec<Target>, siblings: Vec<Target>, deliver_at_ms: u64, allow_local: bool) -> Result<(), String> {
        targets.extend(siblings);
        if !allow_local {
            targets.retain(|(fp, _, _)| self.scheduled_reachable(fp));
        }
        if targets.is_empty() {
            return Err("No device in this chat can get this message".to_string());
        }
        let targets: Vec<(Target, bool)> = targets.into_iter().map(|t| { let r = self.scheduled_reachable(&t.0); (t, r) }).collect();
        // The archive clamps a send time to now; the bubble sits at its due time. A disappearing one counts from
        // that time too, so it stays (and can be changed) until it goes out.
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "UPDATE messages SET status = 'scheduled', sent_at_ms = ?1, expire_at_ms = ?1 + expire_secs * 1000
                 WHERE message_id = ?2 AND direction = 'sent' AND COALESCE(group_id, '') = ?3",
                params![deliver_at_ms as i64, bubble_id, group_id.unwrap_or("")],
            );
            let _ = conn.execute(
                "UPDATE files SET expire_at_ms = ?1 + expire_secs * 1000 WHERE file_id = ?2 AND direction = 'sent' AND expire_secs > 0",
                params![deliver_at_ms as i64, bubble_id],
            );
        }
        let enc_key = self.skipped_key_encryption_key.ok_or("Storage keys not loaded yet")?;
        // Every copy is sealed and written before any key goes out: a failure leaves no copy behind.
        let seal = |conn: Option<&rusqlite::Connection>, fp: &str, copy_id: String, content: &MessageContent, reachable: bool| -> Result<(String, Option<MessageContent>), String> {
            if !reachable {
                let row_id = uuid::Uuid::new_v4().to_string();
                let (sealed, nonce) = seal_with(&enc_key, &ciborium_bytes(content)?).ok_or("Key encryption failed")?;
                if let Some(conn) = conn {
                    conn.execute(
                        "INSERT INTO scheduled_out (capsule_id, bubble_id, group_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, deposited, local)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, x'', ?8, ?9, 0, 1)",
                        params![row_id, bubble_id, group_id, chat_fp, fp, copy_id, sealed, nonce.to_vec(), deliver_at_ms as i64],
                    ).map_err(|e| e.to_string())?;
                }
                return Ok((row_id, None));
            }
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut key[..]);
            let capsule_id = uuid::Uuid::new_v4().to_string();
            let body = server_seal::seal_capsule(&key[..], &capsule_id, &ciborium_bytes(content)?)?;
            // `message_id` only names the deposit here (server dedup and cancel); the receiver takes the id from the key.
            let envelope = NetworkEnvelope::Capsule(packet::Capsule { capsule_id: capsule_id.clone(), message_id: capsule_id.clone(), body });
            let (enc, nonce) = seal_with(&enc_key, &*key).ok_or("Key encryption failed")?;
            if let Some(conn) = conn {
                conn.execute(
                    "INSERT INTO scheduled_out (capsule_id, bubble_id, group_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, deposited)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                    params![capsule_id, bubble_id, group_id, chat_fp, fp, copy_id, ciborium_bytes(&envelope)?, enc, nonce.to_vec(), deliver_at_ms as i64],
                ).map_err(|e| e.to_string())?;
            }
            Ok((capsule_id.clone(), Some(MessageContent::ScheduledKey { capsule_id, key: key.to_vec(), message_id: copy_id, deliver_at_ms })))
        };
        let mut notices: Vec<(String, String, Option<MessageContent>)> = Vec::new();
        for ((fp, copy_id, content), reachable) in targets {
            match seal(self.db.as_ref(), &fp, copy_id, &content, reachable) {
                Ok((capsule_id, notice)) => notices.push((capsule_id, fp, notice)),
                Err(e) => {
                    if let Some(conn) = &self.db {
                        for (capsule_id, _, _) in &notices {
                            let _ = conn.execute("DELETE FROM scheduled_out WHERE capsule_id = ?1", params![capsule_id]);
                        }
                    }
                    return Err(e);
                }
            }
        }
        for (capsule_id, fp, notice) in notices {
            let Some(notice) = notice else { continue };
            match self.send_message_content(fp.clone(), &notice, None) {
                // Flagged so the deposit retry does not send it again; without
                // the flag the retry re-sends the key BEFORE depositing, so a
                // capsule never sits on a server its receiver cannot open.
                Ok(_) => self.meta_put(&format!("skn:{capsule_id}"), "1"),
                Err(e) => warn!("Scheduled message key could not be sent ({}): {}", crate::log_id(&fp), e),
            }
        }
        // A new message goes out now, refused ones with it.
        self.capsule_retry_at = 0;
        self.retry_scheduled_deposits();
        Ok(())
    }

    fn drop_scheduled_row(&mut self, bubble_id: &str, group_id: Option<&str>) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM messages WHERE message_id = ?1 AND direction = 'sent' AND status = 'scheduled' AND COALESCE(group_id, '') = ?2",
                params![bubble_id, group_id.unwrap_or("")],
            );
        }
    }

    /// Deposits every capsule not on a server yet. Called after scheduling and at each server sweep. Rows past
    /// `SCHEDULED_KEEP_MS` go.
    pub(crate) fn retry_scheduled_deposits(&mut self) {
        let Some(enc_key) = self.skipped_key_encryption_key else { return };
        if mono_ms() < self.capsule_retry_at {
            return;
        }
        let now = current_time_ms();
        let cutoff = now.saturating_sub(SCHEDULED_KEEP_MS) as i64;
        // A message none of whose copies reached a server is never sent: its bubble fails before its rows go.
        let lost: Vec<(String, Option<String>, String)> = self.db.as_ref().and_then(|conn| {
            let mut st = conn.prepare(
                "SELECT bubble_id, group_id, chat_fp FROM scheduled_out WHERE deliver_at < ?1 AND superseded = 0
                 GROUP BY bubble_id HAVING MAX(deposited) = 0",
            ).ok()?;
            let rows = st.query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()?;
            Some(rows.flatten().collect())
        }).unwrap_or_default();
        for (bubble_id, group_id, chat_fp) in lost {
            let changed = self.db.as_ref().map_or(0, |c| {
                c.execute("UPDATE messages SET status = 'error' WHERE message_id = ?1 AND direction = 'sent' AND status = 'scheduled'", params![bubble_id]).unwrap_or(0)
                    + c.execute("UPDATE files SET send_status = 'error' WHERE file_id = ?1 AND direction = 'sent' AND send_status = 'scheduled'", params![bubble_id]).unwrap_or(0)
            });
            if changed > 0 {
                let mut ev = serde_json::json!({"type": "status", "peer": self.canonical_peer_key(&chat_fp), "message_id": bubble_id, "status": "error"});
                if let Some(gid) = group_id {
                    ev["group_id"] = serde_json::Value::String(gid);
                }
                self.attachment_events.push(ev.to_string());
            }
        }
        let rows: Vec<(String, String, String, Vec<u8>, Vec<u8>, Vec<u8>, i64)> = match &self.db {
            Some(conn) => {
                let _ = conn.execute("DELETE FROM scheduled_out WHERE deliver_at < ?1", params![cutoff]);
                let _ = conn.execute("DELETE FROM scheduled_keys WHERE deliver_at < ?1", params![cutoff]);
                let _ = conn.execute("DELETE FROM scheduled_loc WHERE capsule_id NOT IN (SELECT capsule_id FROM scheduled_out)", []);
                // A `wc:` marker whose rows both went (acked elsewhere, or the
                // edit-failure delete) would otherwise leak forever.
                let wc_capsules: Vec<String> = conn.prepare("SELECT k FROM app_meta WHERE k LIKE 'wc:%'")
                    .and_then(|mut st| st.query_map([], |r| r.get::<_, String>(0)).map(|rows| rows.flatten().collect()))
                    .unwrap_or_default();
                for key in wc_capsules {
                    let Some(capsule_id) = key.strip_prefix("wc:") else { continue };
                    let in_loc = conn.query_row("SELECT 1 FROM scheduled_loc WHERE capsule_id = ?1 LIMIT 1", params![capsule_id], |_| Ok(())).is_ok();
                    let in_out = conn.query_row("SELECT 1 FROM scheduled_out WHERE capsule_id = ?1 LIMIT 1", params![capsule_id], |_| Ok(())).is_ok();
                    if !in_loc && !in_out {
                        self.meta_del(&key);
                    }
                }
                let Ok(mut st) = conn.prepare("SELECT capsule_id, target_fp, copy_id, envelope, enc_key, nonce, deliver_at FROM scheduled_out WHERE deposited = 0 AND superseded = 0 AND local = 0") else { return };
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default()
            }
            None => return,
        };
        for (capsule_id, target_fp, copy_id, envelope, enc, nonce, deliver_at) in rows {
            if self.capsule_in_flight(&capsule_id) {
                continue;
            }
            let Ok(envelope) = NetworkEnvelope::from_cbor(&envelope) else { continue };
            let Some(mut key) = open_with(&enc_key, &enc, &nonce) else { continue };
            // The key notice goes before the deposit (see `finish_schedule`):
            // unqueued, the capsule stays undeposited and is retried next sweep.
            let flag = format!("skn:{capsule_id}");
            if self.meta_str(&flag).is_none() {
                let notice = MessageContent::ScheduledKey {
                    capsule_id: capsule_id.clone(),
                    key: key.clone(),
                    message_id: copy_id,
                    deliver_at_ms: deliver_at.max(0) as u64,
                };
                match self.send_message_content(target_fp.clone(), &notice, None) {
                    Ok(_) => self.meta_put(&flag, "1"),
                    Err(e) => {
                        warn!("Scheduled message key could not be sent ({}): {}", crate::log_id(&target_fp), e);
                        key.zeroize();
                        continue;
                    }
                }
            }
            self.deposit_capsule(&target_fp, &key, &envelope, deliver_at.max(0) as u64);
            key.zeroize();
        }
    }

    /// Capsule ids of my scheduled messages not due yet: their server locations are kept for a cancel.
    pub(crate) fn scheduled_capsules(&self) -> Vec<String> {
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut st) = conn.prepare("SELECT capsule_id FROM scheduled_out WHERE deliver_at > ?1 AND local = 0") else { return Vec::new() };
        st.query_map(params![current_time_ms() as i64], |r| r.get(0)).map(|rows| rows.flatten().collect()).unwrap_or_default()
    }

    /// The server took a capsule (`Deposited` at `seq` in `mailbox`): no more tries, and where it sits is written
    /// down, so a cancel after a restart can still withdraw it.
    pub(crate) fn note_capsule_deposited(&mut self, capsule_id: &str, server_id: &str, mailbox: &str, seq: u64, cancel: &crate::server_client::CancelSecret) {
        let (Some(conn), Some(enc_key)) = (&self.db, self.skipped_key_encryption_key) else { return };
        self.meta_del(&format!("skn:{capsule_id}"));
        let _ = conn.execute("UPDATE scheduled_out SET deposited = 1 WHERE capsule_id = ?1", params![capsule_id]);
        if let Some((enc, nonce)) = seal_with(&enc_key, cancel.bytes()) {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO scheduled_loc (capsule_id, server_id, mailbox, seq, cancel_enc, nonce) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![capsule_id, server_id, mailbox, seq as i64, enc, nonce.to_vec()],
            );
        }
        let bubble: Option<String> = conn.query_row("SELECT bubble_id FROM scheduled_out WHERE capsule_id = ?1", params![capsule_id], |r| r.get(0)).ok();
        if let Some(bubble_id) = bubble {
            self.withdraw_superseded(&bubble_id);
        }
    }

    /// Legacy superseded copies (edit used to withdraw per target device once that
    /// device's new copy was on a server). Edits withdraw first now, so this only
    /// drains rows an older build marked `superseded = 1`.
    pub(crate) fn withdraw_superseded(&mut self, bubble_id: &str) {
        let old: Vec<(String, String)> = self.db.as_ref().and_then(|c| {
            let mut st = c.prepare(
                "SELECT capsule_id, target_fp FROM scheduled_out o WHERE bubble_id = ?1 AND superseded = 1 AND NOT EXISTS
                 (SELECT 1 FROM scheduled_out n WHERE n.bubble_id = o.bubble_id AND n.target_fp = o.target_fp AND n.superseded = 0 AND n.deposited = 0)",
            ).ok()?;
            let rows = st.query_map(params![bubble_id], |r| Ok((r.get(0)?, r.get(1)?))).ok()?;
            Some(rows.flatten().collect())
        }).unwrap_or_default();
        if !old.is_empty() {
            self.withdraw_capsules(&old);
        }
    }

    /// `bubble_id` is a scheduled message of mine still open to change.
    pub(crate) fn scheduled_pending(&self, bubble_id: &str) -> bool {
        self.db.as_ref().map_or(false, |c| c.query_row(
            // `superseded = 1`: a withdrawn copy kept only until its server
            // cancel is acked (`withdraw_capsules`), not a pending message.
            "SELECT 1 FROM scheduled_out WHERE bubble_id = ?1 AND superseded = 0 AND deliver_at > ?2 LIMIT 1",
            params![bubble_id, (current_time_ms() + LAST_CHANGE_MS) as i64],
            |_| Ok(()),
        ).is_ok())
    }

    /// Withdraws capsules: each server copy is cancelled (its location from `scheduled_loc`, so this works after a
    /// restart), each target drops its key (a copy the server releases anyway never opens) and the rows go.
    fn withdraw_capsules(&mut self, capsules: &[(String, String)]) {
        let enc_key = self.skipped_key_encryption_key;
        for (capsule_id, target_fp) in capsules {
            // A local copy never left this device: dropping the row is all.
            let local = self.db.as_ref().map_or(false, |c| c.query_row(
                "SELECT local FROM scheduled_out WHERE capsule_id = ?1", params![capsule_id], |r| r.get::<_, i64>(0),
            ).map_or(false, |v| v == 1));
            if local {
                if let Some(conn) = &self.db {
                    let _ = conn.execute("DELETE FROM scheduled_out WHERE capsule_id = ?1", params![capsule_id]);
                }
                continue;
            }
            let locs: Vec<(String, String, i64, Vec<u8>, Vec<u8>)> = self.db.as_ref().and_then(|c| {
                let mut st = c.prepare("SELECT server_id, mailbox, seq, cancel_enc, nonce FROM scheduled_loc WHERE capsule_id = ?1").ok()?;
                let rows = st.query_map(params![capsule_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).ok()?;
                Some(rows.flatten().collect())
            }).unwrap_or_default();
            // Only a successfully queued cancel makes the withdraw durable-holding
            // below worthwhile; an undecryptable location falls back to deleting.
            let mut queued = false;
            for (server_id, mailbox, seq, enc, nonce) in locs {
                let Some(secret) = enc_key.and_then(|k| open_with(&k, &enc, &nonce)) else { continue };
                let Ok(secret) = <[u8; 32]>::try_from(secret.as_slice()) else { continue };
                self.server_deposit_locations
                    .entry((server_id, format!("{}|{}", mailbox, capsule_id)))
                    .or_insert(crate::server_client::DepositLocation { mailbox, seq: seq.max(0) as u64, cancel: crate::server_client::CancelSecret::new(secret), cancelling: true });
                queued = true;
            }
            self.cancel_server_deposit(capsule_id);
            let notice = MessageContent::ScheduledCancel { capsule_id: capsule_id.clone() };
            if let Err(e) = self.send_message_content(target_fp.clone(), &notice, None) {
                warn!("Scheduled message cancel could not be sent ({}): {}", crate::log_id(target_fp), e);
            }
            if queued {
                // Durable withdraw: the server cancel above is in-memory only until
                // acked, so keep `scheduled_out` (which also keeps `scheduled_loc`
                // alive past the sweep cleanup, and `deposited = 1` stops any
                // re-deposit) plus the durable `wc:` marker. The Cancel ack in
                // connection.rs deletes both rows and the marker; a restart
                // reloads the locations from them (`restore_cancelling_locations`).
                self.meta_put(&format!("wc:{capsule_id}"), "1");
                // Superseded from the user's side now: kept only to carry the
                // cancel to its ack, so outbox/edit paths (superseded = 0)
                // must not resurrect the cancelled bubble.
                if let Some(conn) = &self.db {
                    let _ = conn.execute("UPDATE scheduled_out SET superseded = 1 WHERE capsule_id = ?1", params![capsule_id]);
                }
            } else if let Some(conn) = &self.db {
                let _ = conn.execute("DELETE FROM scheduled_out WHERE capsule_id = ?1", params![capsule_id]);
                let _ = conn.execute("DELETE FROM scheduled_loc WHERE capsule_id = ?1", params![capsule_id]);
            }
        }
    }

    /// Reloads the locations of withdrawn-but-unacked capsules (`scheduled_loc`
    /// rows whose capsule carries the durable `wc:` marker, see
    /// `withdraw_capsules`) into `server_deposit_locations` as cancelling, so a
    /// restart resumes the server cancels instead of losing them and leaving the
    /// copies on the servers until they expire. Idempotent (`or_insert`): called
    /// on every server sweep, where `resend_cancels` picks the entries up.
    pub(crate) fn restore_cancelling_locations(&mut self) {
        let Some(enc_key) = self.skipped_key_encryption_key else { return };
        let locs: Vec<(String, String, String, i64, Vec<u8>, Vec<u8>)> = self.db.as_ref().and_then(|c| {
            let mut st = c.prepare("SELECT capsule_id, server_id, mailbox, seq, cancel_enc, nonce FROM scheduled_loc").ok()?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).ok()?;
            Some(rows.flatten().collect())
        }).unwrap_or_default();
        for (capsule_id, server_id, mailbox, seq, enc, nonce) in locs {
            if self.meta_str(&format!("wc:{capsule_id}")).as_deref() != Some("1") {
                continue;
            }
            let Some(secret) = open_with(&enc_key, &enc, &nonce) else { continue };
            let Ok(secret) = <[u8; 32]>::try_from(secret.as_slice()) else { continue };
            self.server_deposit_locations
                .entry((server_id, format!("{}|{}", mailbox, capsule_id)))
                .or_insert(crate::server_client::DepositLocation { mailbox, seq: seq.max(0) as u64, cancel: crate::server_client::CancelSecret::new(secret), cancelling: true });
        }
    }

    /// Cancels a scheduled message not due yet: its copies are withdrawn first
    /// (same withdraw-first order as `edit_scheduled`) and the bubble (text or
    /// attachment) goes. `false` when there is nothing to cancel (or the
    /// refusal window already passed).
    pub(crate) fn cancel_scheduled(&mut self, bubble_id: &str) -> bool {
        if !self.scheduled_pending(bubble_id) {
            return false;
        }
        let rows: Vec<(String, String, Option<String>, String)> = match &self.db {
            Some(conn) => {
                let Ok(mut st) = conn.prepare("SELECT capsule_id, target_fp, group_id, chat_fp FROM scheduled_out WHERE bubble_id = ?1") else { return false };
                st.query_map(params![bubble_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default()
            }
            None => return false,
        };
        let Some((_, _, group_id, chat_fp)) = rows.first().cloned() else { return false };
        let capsules: Vec<(String, String)> = rows.into_iter().map(|(c, t, _, _)| (c, t)).collect();
        self.withdraw_capsules(&capsules);
        self.purge_attachment_if_exists(bubble_id);
        self.discard_outgoing_file(bubble_id);
        self.apply_delete_to_archive(group_id.as_deref(), &chat_fp, bubble_id);
        self.drop_scheduled_row(bubble_id, group_id.as_deref());
        true
    }

    /// Changes the text of a scheduled text not due yet, withdraw-first (owner
    /// decision): every old server copy is withdrawn first (server cancel +
    /// key tombstone), then every copy is sealed again with the new text under
    /// a new key and deposited. If a new copy cannot be made, the message
    /// stays cancelled — the old text is never sent stale at the due time.
    /// A target unreachable for the new deposit simply gets no copy.
    pub(crate) fn edit_scheduled(&mut self, bubble_id: &str, new_text: &str) -> Result<(), String> {
        if !self.scheduled_pending(bubble_id) {
            return Err("Too late to change this message".to_string());
        }
        let enc_key = self.skipped_key_encryption_key.ok_or("Storage keys not loaded yet")?;
        #[allow(clippy::type_complexity)]
        let rows: Vec<(String, Option<String>, String, String, String, Vec<u8>, Vec<u8>, Vec<u8>, i64, i64)> = {
            let conn = self.db.as_ref().ok_or("No database")?;
            let mut st = conn.prepare("SELECT capsule_id, group_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, local FROM scheduled_out WHERE bubble_id = ?1 AND superseded = 0")
                .map_err(|e| e.to_string())?;
            let rows = st.query_map(params![bubble_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)))
                .map_err(|e| e.to_string())?;
            rows.flatten().collect()
        };
        let Some((_, group_id, chat_fp, _, _, _, _, _, deliver_at, _)) = rows.first().cloned() else { return Err("Too late to change this message".to_string()) };
        let (mut targets, mut siblings, mut old, mut locals) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (capsule_id, _, _, target_fp, copy_id, envelope, enc, nonce, _, local) in rows {
            if local == 1 {
                // Kept here: sealed again in place, written once the capsules (if any) went through.
                let raw = zeroize::Zeroizing::new(open_with(&enc_key, &envelope, &nonce).ok_or("Scheduled message unreadable")?);
                let mut content = MessageContent::from_cbor(&raw).map_err(|e| e.to_string())?;
                if !set_scheduled_text(&mut content, new_text) {
                    return Err("Only a text can be changed".to_string());
                }
                let (sealed, nonce) = seal_with(&enc_key, &ciborium_bytes(&content)?).ok_or("Key encryption failed")?;
                locals.push((capsule_id, sealed, nonce));
                continue;
            }
            let key = zeroize::Zeroizing::new(open_with(&enc_key, &enc, &nonce).ok_or("Scheduled message key unreadable")?);
            let Ok(NetworkEnvelope::Capsule(c)) = NetworkEnvelope::from_cbor(&envelope) else { return Err("Scheduled message unreadable".to_string()) };
            let mut content = MessageContent::from_cbor(&server_seal::open_capsule(&key, &c.capsule_id, &c.body)?).map_err(|e| e.to_string())?;
            if !set_scheduled_text(&mut content, new_text) {
                return Err("Only a text can be changed".to_string());
            }
            let sibling = matches!(content, MessageContent::SiblingEcho { .. });
            if sibling {
                siblings.push((target_fp.clone(), copy_id, content));
            } else {
                targets.push((target_fp.clone(), copy_id, content));
            }
            old.push((capsule_id, target_fp));
        }
        let deliver_at = deliver_at.max(0) as u64;
        // Withdraw-first (owner decision): the old copies come off the servers
        // and lose their keys BEFORE the new ones are deposited, so the stale
        // text can never go out at the due time — not even if this device is
        // off afterwards. If the new deposit then fails, the message stays
        // cancelled (below) instead of reverting to the old text.
        if !old.is_empty() {
            self.withdraw_capsules(&old);
            if let Err(e) = self.finish_schedule(bubble_id, group_id.as_deref(), &chat_fp, targets, siblings, deliver_at, false) {
                // No new copies could be made and the old ones are already
                // withdrawn: cancel the bubble outright (remaining local rows
                // go too), so it reads as cancelled, never as the old text
                // resurrecting at the due time.
                // Withdrawn copies (`superseded = 1`, `wc:` marker) stay until
                // their server cancel is acked: deleting them dropped the
                // durable cancel (a restart left the copies on the servers).
                if let Some(conn) = &self.db {
                    let _ = conn.execute("DELETE FROM scheduled_out WHERE bubble_id = ?1 AND superseded = 0", params![bubble_id]);
                }
                self.purge_attachment_if_exists(bubble_id);
                self.apply_delete_to_archive(group_id.as_deref(), &chat_fp, bubble_id);
                self.drop_scheduled_row(bubble_id, group_id.as_deref());
                return Err(e);
            }
        }
        if let Some(conn) = &self.db {
            for (row_id, sealed, nonce) in &locals {
                let _ = conn.execute("UPDATE scheduled_out SET envelope = ?1, nonce = ?2 WHERE capsule_id = ?3", params![sealed, nonce.to_vec(), row_id]);
            }
        }
        if let Some((blob, nonce)) = self.history_key.and_then(|k| seal_with(&k, new_text.as_bytes())) {
            if let Some(conn) = &self.db {
                let _ = conn.execute(
                    "UPDATE messages SET encrypted_blob = ?1, nonce = ?2 WHERE message_id = ?3 AND direction = 'sent' AND COALESCE(group_id, '') = ?4",
                    params![blob, nonce.to_vec(), bubble_id, group_id.as_deref().unwrap_or("")],
                );
            }
        }
        Ok(())
    }

    /// The earliest due time of a local copy not sent yet (wall-clock ms), 0 = none. Android sets its alarm for it.
    pub(crate) fn next_local_scheduled_ms(&self) -> u64 {
        self.db.as_ref()
            .and_then(|c| c.query_row(
                "SELECT MIN(deliver_at) FROM scheduled_out WHERE local = 1 AND deposited = 0 AND superseded = 0", [], |r| r.get::<_, Option<i64>>(0),
            ).ok().flatten())
            .map_or(0, |at| at.max(1) as u64)
    }

    /// Sends the local copies that are due, through the normal send path (live, or queued and retried like any
    /// message). Every poll turn; after a restart or an unlock the overdue ones go at the first turn. The row stays
    /// (`deposited` = 1) so the Ack still finds its bubble (`scheduled_acked`).
    pub(crate) fn send_due_local_scheduled(&mut self) {
        let next = self.next_local_scheduled_ms();
        if next == 0 || next > current_time_ms() || !self.ratchets_loaded {
            return;
        }
        let Some(enc_key) = self.skipped_key_encryption_key else { return };
        let rows: Vec<(String, String, String, Vec<u8>, Vec<u8>, String, i64, Option<String>, String)> = self.db.as_ref().and_then(|c| {
            let mut st = c.prepare(
                "SELECT capsule_id, target_fp, copy_id, envelope, nonce, bubble_id, deliver_at, group_id, chat_fp FROM scheduled_out
                 WHERE local = 1 AND deposited = 0 AND superseded = 0 AND deliver_at <= ?1",
            ).ok()?;
            let rows = st.query_map(params![current_time_ms() as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))).ok()?;
            Some(rows.flatten().collect())
        }).unwrap_or_default();
        let now = current_time_ms() as i64;
        for (row_id, target_fp, copy_id, sealed, nonce, bubble_id, deliver_at, group_id, chat_fp) in rows {
            // Throttle: a capsule whose last attempt failed is not retried
            // every poll turn, only once its retry time has passed.
            if self.scheduled_retry_at.get(&row_id).copied().unwrap_or(0) > mono_ms() {
                continue;
            }
            let content = open_with(&enc_key, &sealed, &nonce).map(zeroize::Zeroizing::new).and_then(|raw| MessageContent::from_cbor(&raw).ok());
            let unreadable = content.is_none();
            let sent = match content {
                None => {
                    warn!("Local scheduled message unreadable, dropped");
                    Err(())
                }
                Some(content) => self.send_message_content_inner(target_fp.clone(), &content, None, Some(copy_id), None, None)
                    .map(|_| ())
                    .map_err(|e| warn!("Local scheduled message could not be sent ({}): {}", crate::log_id(&target_fp), e)),
            };
            // Marked only once sent; a copy that keeps failing is retried for an hour, then its bubble fails.
            let give_up = sent.is_err() && (unreadable || deliver_at < now - 3600 * 1000);
            if sent.is_err() && !give_up {
                self.scheduled_retry_at.insert(row_id.clone(), mono_ms() + 60_000);
                continue;
            }
            // Sent (or given up and deposited below): no retry pending.
            self.scheduled_retry_at.remove(&row_id);
            if let Some(conn) = &self.db {
                let _ = conn.execute("UPDATE scheduled_out SET deposited = 1 WHERE capsule_id = ?1", params![row_id]);
                if give_up {
                    let changed = conn.execute("UPDATE messages SET status = 'error' WHERE message_id = ?1 AND direction = 'sent' AND status = 'scheduled'", params![bubble_id]).unwrap_or(0)
                        + conn.execute("UPDATE files SET send_status = 'error' WHERE file_id = ?1 AND direction = 'sent' AND send_status = 'scheduled'", params![bubble_id]).unwrap_or(0);
                    if changed > 0 {
                        let mut ev = serde_json::json!({"type": "status", "peer": self.canonical_peer_key(&chat_fp), "message_id": bubble_id, "status": "error"});
                        if let Some(gid) = group_id {
                            ev["group_id"] = serde_json::Value::String(gid);
                        }
                        self.attachment_events.push(ev.to_string());
                    }
                    continue;
                }
                // Once out, the bubble sits (and shows its time) at the due time, as `scheduled_acked` does.
                let _ = conn.execute(
                    "UPDATE messages SET timestamp = COALESCE(sent_at_ms, timestamp) WHERE message_id = ?1 AND direction = 'sent' AND status = 'scheduled'",
                    params![bubble_id],
                );
                let _ = conn.execute(
                    "UPDATE files SET created_at = COALESCE(NULLIF(sent_at_ms, 0), created_at) WHERE file_id = ?1 AND direction = 'sent' AND send_status = 'scheduled'",
                    params![bubble_id],
                );
            }
        }
    }

    /// A `ScheduledKey` from `peer_fp` (authenticated by the ratchet): kept until the capsule comes.
    /// false: not kept for now (storage not ready, or too many waiting from this sender), so the notice is not acked
    /// and its sender sends it again.
    pub(crate) fn store_capsule_key(&mut self, peer_fp: &str, capsule_id: &str, key: &[u8], message_id: &str, deliver_at_ms: u64) -> bool {
        let Some(enc_key) = self.skipped_key_encryption_key else { return false };
        let now = current_time_ms();
        if key.len() != 32 || capsule_id.is_empty() || capsule_id.len() > 64
            || !capsule_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || message_id.is_empty() || message_id.len() > 128
            || deliver_at_ms > now + server_proto::MAX_SCHEDULE_AHEAD_MS + 24 * 3600 * 1000
        {
            warn!("Scheduled message key refused ({})", crate::log_id(peer_fp));
            return true;
        }
        let Some(conn) = &self.db else { return false };
        let _ = conn.execute("DELETE FROM scheduled_keys WHERE deliver_at < ?1", params![now.saturating_sub(SCHEDULED_KEEP_MS) as i64]);
        // A repeat of a notice already kept (or cancelled) is not counted against the caps.
        let (pending, held): (i64, i64) = conn
            .query_row(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM scheduled_keys WHERE capsule_id = ?2) THEN 0
                   ELSE (SELECT COUNT(*) FROM scheduled_keys WHERE peer_fp = ?1 AND length(enc_key) > 0 AND deliver_at > ?3) END,
                 CASE WHEN EXISTS (SELECT 1 FROM scheduled_keys WHERE capsule_id = ?2) THEN 0
                   ELSE (SELECT COUNT(*) FROM scheduled_keys WHERE peer_fp = ?1 AND length(enc_key) > 0) END",
                params![peer_fp, capsule_id, now as i64], |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((i64::MAX, i64::MAX));
        if pending >= MAX_SCHEDULED_KEYS_PER_PEER || held >= MAX_SCHEDULED_KEYS_KEPT_PER_PEER {
            warn!("Too many scheduled messages waiting from {}, key not kept yet", crate::log_id(peer_fp));
            return false;
        }
        let Some((enc, nonce)) = seal_with(&enc_key, key) else { return false };
        // OR IGNORE: a repeat of the notice must not move the key to another sender or id, nor bring back a cancelled one.
        conn.execute(
            "INSERT OR IGNORE INTO scheduled_keys (capsule_id, peer_fp, message_id, enc_key, nonce, deliver_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![capsule_id, peer_fp, message_id, enc, nonce.to_vec(), deliver_at_ms as i64],
        ).is_ok()
    }

    /// A `ScheduledCancel`: the key is replaced by an empty tombstone (kept `SCHEDULED_KEEP_MS`), so a copy the server
    /// releases anyway is dropped instead of waiting for a key, and a late repeat of the key notice cannot bring it back.
    pub(crate) fn drop_capsule_key(&mut self, peer_fp: &str, capsule_id: &str) {
        if capsule_id.is_empty() || capsule_id.len() > 64
            || !capsule_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return;
        }
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "INSERT INTO scheduled_keys (capsule_id, peer_fp, message_id, enc_key, nonce, deliver_at) VALUES (?1, ?2, '', x'', x'', ?3)
                 ON CONFLICT(capsule_id) DO UPDATE SET enc_key = x'', nonce = x'' WHERE peer_fp = excluded.peer_fp",
                params![capsule_id, peer_fp, current_time_ms() as i64],
            );
        }
    }

    /// Every capsule key from `peer_fp`, to open a server item its session's root keys do not open.
    pub(crate) fn capsule_keys_for(&self, peer_fp: &str) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
        let (Some(enc_key), Some(conn)) = (self.skipped_key_encryption_key, &self.db) else { return Vec::new() };
        let Ok(mut st) = conn.prepare("SELECT enc_key, nonce FROM scheduled_keys WHERE peer_fp = ?1 AND length(enc_key) > 0") else { return Vec::new() };
        st.query_map(params![peer_fp], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map(|rows| rows.flatten().filter_map(|(enc, nonce)| open_with(&enc_key, &enc, &nonce).map(zeroize::Zeroizing::new)).collect())
            .unwrap_or_default()
    }

    /// A capsule, from the server or anywhere: opened with the key its sender sent ahead, and taken as that sender's
    /// message. Sender and id come from the key's record. No key yet: an error, so the server item is held and fetched
    /// again (the key may still be on its way). A cancelled one is dropped.
    pub(crate) fn receive_capsule(&mut self, capsule: packet::Capsule) -> Result<Option<String>, String> {
        let (Some(enc_key), Some(conn)) = (self.skipped_key_encryption_key, &self.db) else { return Err("Storage keys not loaded".to_string()) };
        let row: Option<(String, String, Vec<u8>, Vec<u8>, i64)> = conn
            .query_row(
                "SELECT peer_fp, message_id, enc_key, nonce, deliver_at FROM scheduled_keys WHERE capsule_id = ?1",
                params![capsule.capsule_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .ok();
        let Some((peer_fp, message_id, enc, nonce, deliver_at)) = row else {
            return Err("No key for this scheduled message (yet)".to_string());
        };
        if enc.is_empty() {
            info!("Cancelled scheduled message dropped (from {})", crate::log_id(&peer_fp));
            return Ok(None);
        }
        // Not due yet: hold it (Err makes the caller fetch it again later)
        // instead of delivering early — a server or relay that releases a
        // capsule ahead of its `deliver_at` must not move the schedule.
        if deliver_at > current_time_ms() as i64 {
            return Err("Scheduled message not due yet".to_string());
        }
        let key = zeroize::Zeroizing::new(open_with(&enc_key, &enc, &nonce).ok_or("Scheduled message key unreadable")?);
        let raw = server_seal::open_capsule(&key, &capsule.capsule_id, &capsule.body)?;
        let mut content = MessageContent::from_cbor(&raw).map_err(|e| e.to_string())?;
        let allowed = matches!(
            &content,
            MessageContent::Text { .. }
                | MessageContent::FileOffer { .. }
                | MessageContent::SiblingEcho { body: SiblingEchoBody::Text { .. } | SiblingEchoBody::File { .. }, .. }
        );
        if !allowed {
            return Err("Scheduled message of a kind that cannot be scheduled".to_string());
        }
        let sender = self.known_remote_devices.get(&peer_fp).cloned().ok_or("Unknown sender device")?;
        if !sender.is_active || self.is_blocked(&sender.identity_id) || self.is_blocked_device(&peer_fp) {
            return Ok(None);
        }
        let signed_sent_at_ms = match &content {
            MessageContent::Text { sent_at_ms, .. } => *sent_at_ms,
            _ => deliver_at.max(0) as u64,
        };
        clamp_received_times(&mut content, current_time_ms());
        info!("Scheduled message opened (from {})", crate::log_id(&peer_fp));
        self.dispatch_received_content(None, peer_fp, sender.identity_id, message_id, content, signed_sent_at_ms).map(Some)
    }

    /// An Ack of a capsule copy (its `copy_id`), from the device it went to. A contact device's Ack marks the bubble
    /// delivered, as `apply_incoming_ack` does for a text or file. `None`: not a scheduled copy.
    pub(crate) fn scheduled_acked(&mut self, peer_fp: &str, copy_id: &str) -> Option<serde_json::Value> {
        let (bubble_id, group_id): (String, Option<String>) = self.db.as_ref()?.query_row(
            "SELECT bubble_id, group_id FROM scheduled_out WHERE copy_id = ?1 AND target_fp = ?2",
            params![copy_id, peer_fp],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).ok()?;
        let from_peer = self.known_remote_devices.get(peer_fp)
            .map_or(true, |d| self.my_identity_id().as_deref() != Some(d.identity_id.as_str()));
        if !from_peer {
            return Some(serde_json::json!({"type": "noop"}));
        }
        self.note_delivered(&bubble_id, peer_fp);
        let changed = self.db.as_ref().map_or(false, |c| {
            // The row was written at scheduling time; once out, it sits (and shows its time) at the due time.
            let text = c.execute(
                "UPDATE messages SET status = 'delivered', timestamp = COALESCE(sent_at_ms, timestamp)
                 WHERE message_id = ?1 AND direction = 'sent' AND status != 'delivered'",
                params![bubble_id],
            ).unwrap_or(0);
            let file = c.execute(
                "UPDATE files SET send_status = 'delivered', created_at = COALESCE(NULLIF(sent_at_ms, 0), created_at) WHERE file_id = ?1 AND direction = 'sent' AND COALESCE(send_status, '') != 'delivered'",
                params![bubble_id],
            ).unwrap_or(0);
            text + file > 0
        });
        if !changed {
            return Some(serde_json::json!({"type": "noop"}));
        }
        let peer = if group_id.is_some() { peer_fp.to_string() } else { self.canonical_peer_key(peer_fp) };
        let mut ev = serde_json::json!({ "type": "status", "peer": peer, "message_id": bubble_id, "status": MessageSendStatus::Delivered.as_str() });
        if let Some(gid) = group_id {
            ev["group_id"] = serde_json::Value::String(gid);
        }
        Some(ev)
    }
}
