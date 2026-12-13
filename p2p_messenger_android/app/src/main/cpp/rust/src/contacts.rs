//! Contacts, blocking, device alerts, profile, account/contact deletion and wipe.

use super::*;

impl P2PCore {

    /// Writes a contact to the `contacts` table, so the contact list survives a restart (including app updates).
    /// Called from every mutation point (register_contact_from_pairing, evaluate_sender_device, accept_pending_device_alert).
    pub(crate) fn persist_contact(&self, contact: &Contact) {
        if let Err(e) = self.try_persist_contact(contact) {
            error!("Could not save contact: {}", e);
        }
    }

    pub(crate) fn try_persist_contact(&self, contact: &Contact) -> Result<(), String> {
        let conn = match &self.db {
            Some(c) => c,
            None => return Ok(()),
        };
        let known_devices_json = serde_json::to_string(&contact.known_devices).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO contacts (contact_id, display_name, trusted_identity_id, known_devices_json, last_device_change, avatar_jpeg, added_via_group, added_via_introduction, added_via_introduction_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                contact.contact_id, contact.display_name, contact.trusted_identity_id,
                known_devices_json, contact.last_device_change.map(|v| v as i64), contact.avatar_jpeg,
                contact.added_via_group as i32, contact.added_via_introduction as i32, contact.added_via_introduction_id,
            ],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// On startup, restores all contacts stored in the DB into `self.contacts` / `self.identity_to_contact`.
    pub(crate) fn load_contacts_from_db(&mut self) {
        let conn = match &self.db {
            Some(c) => c,
            None => return,
        };
        let mut stmt = match conn.prepare(
            "SELECT contact_id, display_name, trusted_identity_id, known_devices_json, last_device_change, avatar_jpeg, added_via_group, added_via_introduction, added_via_introduction_id FROM contacts ORDER BY rowid"
        ) {
            Ok(s) => s,
            Err(e) => { log::error!("contacts could not be loaded: {e}"); return }
        };
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                // A NULL here (no value stored) counts as directly added (false).
                row.get::<_, Option<i64>>(6)?.unwrap_or(0) != 0,
                // A NULL here (no value stored) counts as not intro-created (false).
                row.get::<_, Option<i64>>(7)?.unwrap_or(0) != 0,
                // A NULL here (no value stored) counts as no creating introduction.
                row.get::<_, Option<String>>(8)?.unwrap_or_default(),
            ))
        });
        let mut loaded = Vec::new();
        if let Ok(rows) = rows {
            for row in rows {
                // A row that does not load is left alone on disk and logged.
                // Loaded with an empty device list it was written back that
                // way by the next `persist_contact`.
                let (contact_id, display_name, trusted_identity_id, known_devices_json, last_device_change, avatar_jpeg, added_via_group, added_via_introduction, added_via_introduction_id) = match row {
                    Ok(r) => r,
                    Err(e) => { error!("Could not read contact row, skipped: {}", e); continue; }
                };
                let known_devices: Vec<contact::KnownDevice> = match serde_json::from_str(&known_devices_json) {
                    Ok(d) => d,
                    Err(e) => { error!("Could not read device list of contact {}, skipped: {}", contact_id, e); continue; }
                };
                // Validated on load: a stored row may not have passed the write-path checks.
                if !is_fingerprint_hex(&trusted_identity_id) {
                    error!("Contact {} registered with invalid identity, skipped", contact_id);
                    continue;
                }
                let display_name = sanitize_display_name(&display_name).unwrap_or_default();
                loaded.push(Contact {
                    contact_id,
                    display_name,
                    trusted_identity_id,
                    known_devices,
                    last_device_change: last_device_change.map(|v| v as u64),
                    avatar_jpeg,
                    added_via_group,
                    added_via_introduction,
                    added_via_introduction_id,
                });
            }
        }
        for contact in loaded {
            // Two rows for one identity: the older row stays the contact.
            if self.identity_to_contact.contains_key(&contact.trusted_identity_id) {
                warn!("Contact {} is a second row for the same identity, not loaded", contact.contact_id);
                continue;
            }
            self.identity_to_contact.insert(contact.trusted_identity_id.clone(), contact.contact_id.clone());
            self.contacts.insert(contact.contact_id.clone(), contact);
        }
    }

    /// Writes a known remote device to `remote_devices`. Its PUBLIC keys are not secret, so no encryption is needed. Signature verification and
    /// re-handshakes depend on these records, so they must survive a restart; otherwise even messaging an existing contact needs a new IdentityExchange.
    pub(crate) fn persist_remote_device(&self, device: &DeviceRecord) {
        if let Err(e) = self.try_persist_remote_device(device) {
            error!("Could not write device record: {}", e);
        }
    }

    pub(crate) fn try_persist_remote_device(&self, device: &DeviceRecord) -> Result<(), String> {
        let conn = match &self.db {
            Some(c) => c,
            None => return Ok(()),
        };
        conn.execute(
            "INSERT OR REPLACE INTO remote_devices
             (device_fingerprint, identity_id, sign_pk_ed25519, sign_pk_mldsa, kem_pk_x25519, kem_pk_mlkem,
              device_name, is_active, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                device.device_fingerprint, device.identity_id,
                device.sign_pubkey_ed25519, device.sign_pubkey_mldsa,
                device.kem_pubkey_x25519, device.kem_pubkey_mlkem,
                device.device_name, device.is_active as i32, device.last_seen as i64,
            ],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) fn load_remote_devices_from_db(&mut self) {
        let conn = match &self.db {
            Some(c) => c,
            None => return,
        };
        let mut stmt = match conn.prepare(
            "SELECT device_fingerprint, identity_id, sign_pk_ed25519, sign_pk_mldsa, kem_pk_x25519, kem_pk_mlkem,
                    device_name, is_active, last_seen FROM remote_devices"
        ) {
            Ok(s) => s,
            Err(e) => { log::error!("remote_devices could not be loaded: {e}"); return }
        };
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?, row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?, row.get::<_, Vec<u8>>(5)?,
                row.get::<_, String>(6)?, row.get::<_, i32>(7)?, row.get::<_, i64>(8)?,
            ))
        });
        let mut loaded = Vec::new();
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                let (fp, identity_id, sign_pk_ed, sign_pk_mldsa, kem_pk_x, kem_pk_mlkem, device_name, is_active, last_seen) = row;
                loaded.push(DeviceRecord {
                    device_fingerprint: fp,
                    identity_id,
                    sign_pubkey_ed25519: sign_pk_ed,
                    sign_pubkey_mldsa: sign_pk_mldsa,
                    kem_pubkey_x25519: kem_pk_x,
                    kem_pubkey_mlkem: kem_pk_mlkem,
                    device_name,
                    is_active: is_active != 0,
                    last_seen: last_seen as u64,
                });
            }
        }
        for device in loaded {
            self.known_remote_devices.insert(device.device_fingerprint.clone(), device);
        }
    }

    // ---------------------------------------------------------------
    // Section 2: TOFU and device-change detection
    // ---------------------------------------------------------------

    /// Applies the decision tree (`check_incoming_device`) to the sending device of an incoming packet.
    /// `has_valid_signed_device_add` and `pairing_proved_at` (`pairing_proof_issued_at`) are computed by the caller.
    pub(crate) fn evaluate_sender_device(&mut self, identity_id: &str, device_fingerprint: &str, has_valid_signed_device_add: bool, device_name_hint: &str, pairing_proved_at: Option<u64>) -> DeviceCheckOutcome {
        let contact_id = self.identity_to_contact.get(identity_id).cloned();
        let contact = contact_id.as_ref().and_then(|id| self.contacts.get(id));
        let outcome = check_incoming_device(contact, device_fingerprint, has_valid_signed_device_add);

        let now = current_time_ms();
        match outcome {
            DeviceCheckOutcome::NewContactTofu => {
                // Deleted on this device: only a code issued after the
                // deletion brings the contact back, the peer reading ours or
                // the user here scanning or typing theirs (`pair_with_code`).
                // The peer still has us and sends its IdentityExchange on every
                // reconnect, which would otherwise recreate the contact within seconds.
                let removed_at = self.contact_removed_at(identity_id);
                // Taken before the removed marker is cleared below.
                let gen = self.contact_next_gen(identity_id);
                if let Some(removed_at) = removed_at {
                    if pairing_proved_at.map_or(true, |at| at <= removed_at) {
                        info!("TOFU rejected: {} is a contact deleted on this device", crate::log_id(&identity_id));
                        return DeviceCheckOutcome::UnverifiedNewDeviceAlert;
                    }
                }
                // see `pairing_proof_issued_at`: only a device that read a code
                // this device shows becomes a contact.
                if pairing_proved_at.is_none() {
                    info!("TOFU rejected: sender has not read this device's code ({})", crate::log_id(&identity_id));
                    return DeviceCheckOutcome::UnverifiedNewDeviceAlert;
                }
                // See `MAX_CONTACTS`: protection against Sybil/flood, especially for TOFU records created by one-sided `IdentityExchange` packets that need no user action.
                if self.contacts.len() >= MAX_CONTACTS {
                    warn!(
                        "TOFU rejected: contacts table at limit ({} >= {}), identity {} not added",
                        self.contacts.len(), MAX_CONTACTS, crate::log_id(&identity_id)
                    );
                    // the sender read our code, the user here waits
                    // for a contact that never comes: say why.
                    self.attachment_events.push(serde_json::json!({
                        "type": "pairing_failed", "reason": "contact_limit"
                    }).to_string());
                    // "Blocked", without an alert. Returning `NewContactTofu`
                    // let the caller store the device record anyway, so
                    // `remote_devices` grew without limit under a flood.
                    return DeviceCheckOutcome::UnverifiedNewDeviceAlert;
                } else if let Err(e) = self.register_contact_from_pairing(identity_id.to_string(), device_fingerprint.to_string(), device_name_hint.to_string()) {
                    warn!("TOFU reddedildi: {}", e);
                    return DeviceCheckOutcome::UnverifiedNewDeviceAlert;
                }
                if removed_at.is_some() {
                    if let Some(conn) = &self.db {
                        let _ = conn.execute("DELETE FROM removed_contacts WHERE identity_id = ?1", params![identity_id]);
                    }
                }
                // The sender read our code: a pairing, carried to siblings (`SyncedContact.added_at_ms`).
                self.note_contact_added(identity_id, gen);
            }
            DeviceCheckOutcome::NewDeviceViaSignedAdd => {
                if let Some(cid) = &contact_id {
                    if let Some(c) = self.contacts.get_mut(cid) {
                        c.add_device_via_signed_chain(device_fingerprint.to_string(), now);
                    }
                    if let Some(c) = self.contacts.get(cid) {
                        self.persist_contact(c);
                    }
                }
                // Only an information notice is shown here, not an alarm.
                info!("Identity {} added a new device: {}", crate::log_id(&identity_id), crate::log_id(&device_fingerprint));
            }
            DeviceCheckOutcome::UnverifiedNewDeviceAlert => {
                // Listed but not Active: the user rejected or revoked this
                // device (or its owner did). It stays blocked and does not
                // prompt again; each repeated prompt made an "accept" by
                // mistake more likely.
                if contact.map_or(false, |c| c.find_device(device_fingerprint).is_some()) {
                    return outcome;
                }
                let display_name = contact_id
                    .as_ref()
                    .and_then(|cid| self.contacts.get(cid))
                    .map(|c| c.display_name.clone())
                    .unwrap_or_else(|| identity_id.to_string());
                let known_codes: Vec<String> = contact_id
                    .as_ref()
                    .and_then(|cid| self.contacts.get(cid))
                    .map(|c| c.known_devices.iter()
                        .filter_map(|d| hex::decode(&d.device_fingerprint).ok())
                        .map(|raw| identity::format_short_code(&raw))
                        .collect())
                    .unwrap_or_default();
                let new_code = hex::decode(device_fingerprint)
                    .map(|raw| identity::format_short_code(&raw))
                    .unwrap_or_else(|_| device_fingerprint.to_string());

                // See `MAX_PENDING_DEVICE_ALERTS`. Updating an existing alert for the same fingerprint is always allowed (it does not add to the alert count). Only a
                // brand-new fingerprint is silently dropped when the cap is full. The packet stays BLOCKED as the decision tree requires (only no alert is shown in the UI).
                // Per identity too: unsigned claims with made-up keys cost the sender nothing, and 200 of them against one contact used up the whole cap, so a real
                // alert for another contact was lost.
                let for_this_identity = self.pending_device_alerts.values().filter(|a| a.identity_id == identity_id).count();
                if self.pending_device_alerts.contains_key(device_fingerprint)
                    || (self.pending_device_alerts.len() < MAX_PENDING_DEVICE_ALERTS && for_this_identity < 3)
                {
                    // The alert is shown in the UI, not only stored. It is written to `pending_device_alerts` and also sent to the event stream. Both UIs show it as a popup or notification and ask accept or reject.
                    let is_new = !self.pending_device_alerts.contains_key(device_fingerprint);
                    self.pending_device_alerts.insert(device_fingerprint.to_string(), DeviceAlertInfo {
                        contact_display_name: display_name.clone(),
                        identity_id: identity_id.to_string(),
                        new_device_fingerprint: device_fingerprint.to_string(),
                        known_device_short_codes: known_codes,
                        new_device_short_code: new_code.clone(),
                    });
                    if is_new {
                        self.attachment_events.push(serde_json::json!({
                            "type": "device_alert",
                            "identity_id": identity_id,
                            "contact_display_name": display_name,
                            "device_fingerprint": device_fingerprint,
                            "device_short_code": new_code,
                        }).to_string());
                        self.persist_device_alerts();
                    }
                } else {
                    warn!(
                        "pending_device_alerts at limit ({} >= {}), new alert for identity {} dropped (packet still stays blocked)",
                        self.pending_device_alerts.len(), MAX_PENDING_DEVICE_ALERTS, crate::log_id(&identity_id)
                    );
                }
                // BLOCK: new messages are neither sent nor received. The packet is not processed from or to this device. It waits in `pending_device_alerts` until the user accepts or rejects it in the UI.
            }
            DeviceCheckOutcome::KnownActive => {}
        }
        outcome
    }

    pub(crate) fn load_blocked_from_db(&mut self) {
        let Some(conn) = &self.db else { return };
        if let Ok(mut stmt) = conn.prepare("SELECT identity_id FROM deleted_identities") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                self.deleted_identities = rows.flatten().collect();
            }
        }
        let Ok(mut stmt) = conn.prepare("SELECT identity_id FROM blocked_identities") else { return };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else { return };
        self.blocked_identities = rows.flatten().collect();
        if !self.blocked_identities.is_empty() {
            info!("{} blocked identities loaded", self.blocked_identities.len());
        }
    }

    /// See `blocked_identities`. Blocking targets the contact, not the device.
    pub(crate) fn is_blocked(&self, identity_id: &str) -> bool {
        self.blocked_identities.contains(identity_id)
    }

    /// Looks up the identity for a device fingerprint and checks whether it is blocked. Used on the incoming packet path.
    pub(crate) fn is_blocked_device(&self, device_fingerprint: &str) -> bool {
        match self.known_remote_devices.get(device_fingerprint) {
            Some(d) => self.is_blocked(&d.identity_id),
            None => false,
        }
    }

    /// Blocks a contact: sessions and queues to all of its devices are deleted, pending "new device" alerts are cleared, and it is never connected to again.
    /// The difference from `delete_contact` is that the block SURVIVES deleting the contact.
    /// The user's block: also made on my other devices (`SiblingEchoBody::Blocked`), where the person's messages and calls kept arriving.
    pub(crate) fn block_identity(&mut self, identity_id: &str) -> Result<(), String> {
        self.block_identity_local(identity_id)?;
        self.send_to_siblings(SiblingEchoBody::Blocked { identity_id: identity_id.to_string(), blocked: true });
        Ok(())
    }

    /// `block_identity` on this device only (a sibling's block).
    pub(crate) fn block_identity_local(&mut self, identity_id: &str) -> Result<(), String> {
        if self.my_identity_id().as_deref() == Some(identity_id) {
            return Err("You cannot block your own identity".to_string());
        }
        // Disk first: a block that is gone after a restart must not look done.
        if let Some(conn) = &self.db {
            conn.execute(
                "INSERT OR REPLACE INTO blocked_identities (identity_id, blocked_at) VALUES (?1, ?2)",
                params![identity_id, current_time_ms() as i64],
            ).map_err(|e| format!("Could not save block: {}", e))?;
        }
        self.blocked_identities.insert(identity_id.to_string());
        let fps: Vec<String> = self.known_remote_devices.values()
            .filter(|d| d.identity_id == identity_id)
            .map(|d| d.device_fingerprint.clone())
            .collect();
        // The addresses are kept: an unblock re-handshakes (`unblock_identity_local`) and has
        // nothing to dial without them. A blocked device is not dialed (`reconnect_sweep`) and
        // its packets are dropped (`is_blocked`).
        // The PeerId binding too: without it the device's inbound connection reads as a stranger's and
        // is closed after 2 min, so the unblock handshake had no path at all.
        let addrs: Vec<(String, Option<String>, Option<String>, Option<libp2p::PeerId>)> = fps.iter()
            .map(|fp| (fp.clone(), self.device_last_addr.get(fp).cloned(), self.device_onion_addr.get(fp).cloned(),
                       self.device_to_peer_id.get(fp).copied()))
            .collect();
        for fp in &fps {
            // Session, topic subscription, queues, downloads and the live connection.
            self.drop_device_sessions(fp);
        }
        for (fp, last, onion, pid) in addrs {
            if let Some(a) = last { self.remember_device_addr(&fp, &a); }
            if let Some(a) = onion { self.remember_onion_addr(&fp, &a); }
            if let Some(pid) = pid { self.device_to_peer_id.insert(fp, pid); }
        }
        self.pending_device_alerts.retain(|_, a| a.identity_id != identity_id);
        self.persist_device_alerts();
        // Group queues are keyed by IDENTITY, not by device, so the device loop above does not catch them.
        self.pending_group_messages.retain(|(_, member), _| member != identity_id);
        self.pending_group_syncs.retain(|(_, member), _| member != identity_id);
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM pending_group_messages WHERE member_identity_id = ?1",
                params![identity_id],
            );
            // Persisted lasting group updates for this member (`pgs:<group>:<member>`).
            let _ = conn.execute(
                "DELETE FROM app_meta WHERE k LIKE '%:' || ?1",
                params![identity_id],
            );
        }
        warn!("Identity BLOCKED: {} ({} devices)", crate::log_id(&identity_id), fps.len());
        Ok(())
    }

    /// Lifts a block. Deliberately called only from a face-to-face re-pairing (`register_contact_from_pairing`, i.e. QR or manual code) and on the user's explicit
    /// request. No packet from the network can reach this function.
    /// Also lifted on my other devices.
    pub(crate) fn unblock_identity(&mut self, identity_id: &str) {
        // On a linked device it would not hold: the primary ignores the echo and syncs the block back.
        if self.own_device_add.is_some() {
            return;
        }
        if self.unblock_identity_local(identity_id) {
            self.send_to_siblings(SiblingEchoBody::Blocked { identity_id: identity_id.to_string(), blocked: false });
        }
    }

    /// `unblock_identity` on this device only. `true` if a block was lifted.
    pub(crate) fn unblock_identity_local(&mut self, identity_id: &str) -> bool {
        if self.blocked_identities.contains(identity_id) {
            // Disk first: lifted only in memory, the block came back on restart.
            if let Some(conn) = &self.db {
                if let Err(e) = conn.execute("DELETE FROM blocked_identities WHERE identity_id = ?1", params![identity_id]) {
                    error!("Could not remove identity block: {}", e);
                    return false;
                }
            }
            self.blocked_identities.remove(identity_id);
            info!("Identity block removed: {}", crate::log_id(&identity_id));
            // The block dropped the sessions. Without a new handshake here
            // the peer's packets were only buffered until the user opened
            // the chat.
            let fps: Vec<String> = self.identity_to_contact.get(identity_id)
                .and_then(|cid| self.contacts.get(cid))
                .map(|c| c.known_devices.iter()
                    .filter(|d| d.status == contact::KnownDeviceStatus::Active)
                    .map(|d| d.device_fingerprint.clone()).collect())
                .unwrap_or_default();
            // A rename or photo change made during the block was not sent to them (`contact_device_targets`): send the current profile now.
            let content = MessageContent::ProfileUpdate { avatar_jpeg: self.get_own_avatar(), display_name: self.own_display_name() };
            for fp in fps {
                let _ = self.ensure_handshake(&fp);
                if let Err(e) = self.send_message_content(fp.clone(), &content, None) {
                    error!("ProfileUpdate after unblock could not be sent ({}): {}", crate::log_id(&fp), e);
                }
            }
            return true;
        }
        false
    }

    pub(crate) fn list_blocked_identities(&self) -> Vec<String> {
        self.blocked_identities.iter().cloned().collect()
    }

    // ---------------------------------------------------------------
    // Message requests: a first-contact sender who proved it read a code
    // this device shows, but is not (yet) a contact, is HELD here instead
    // of being auto-created as a contact. The user accepts (pairing
    // completes as if their IdentityExchange had run the TOFU path),
    // blocks, or ignores. QR-scan-initiated pairing (`pair_with_code`)
    // never comes here: scanning is the implicit accept. Table created
    // lazily here; no db.rs change.
    // ---------------------------------------------------------------

    pub(crate) fn ensure_message_request_table(&self) {
        if let Some(conn) = &self.db {
            // avatar_jpeg: added after the table first shipped; ALTER on a
            // table that already has it errors and is ignored.
            let _ = conn.execute("ALTER TABLE message_requests ADD COLUMN avatar_jpeg BLOB", []);
            let _ = conn.execute(
                "CREATE TABLE IF NOT EXISTS message_requests (
                     identity_id TEXT PRIMARY KEY,
                     device_fingerprint TEXT NOT NULL,
                     display_name TEXT NOT NULL DEFAULT '',
                     reach TEXT NOT NULL DEFAULT '',
                     first_message_preview TEXT,
                     pairing_nonce TEXT,
                     requested_at_ms INTEGER NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     pairing_issued_at INTEGER NOT NULL DEFAULT 0,
                     avatar_jpeg BLOB
                 )",
                [],
            );
        }
    }

    /// Requests older than this are dropped (lazy prune on list/accept).
    pub(crate) fn prune_message_requests(&self) {
        self.ensure_message_request_table();
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM message_requests WHERE expires_at_ms <= ?1",
                params![current_time_ms() as i64],
            );
        }
    }

    /// Holds a first-contact request. Returns true when it is new (an event
    /// was emitted). A repeat from the same identity refreshes name/reach/
    /// nonce but keeps the original requested_at. Refused when blocked or
    /// the inbox is full (64).
    pub(crate) fn hold_message_request(&mut self, identity_id: &str, device_fingerprint: &str,
                                       display_name: &str, reach: &str,
                                       first_message_preview: Option<String>,
                                       pairing_nonce: Option<&[u8]>,
                                       pairing_issued_at: u64,
                                       avatar_jpeg: Option<&[u8]>) -> bool {
        if self.is_blocked(identity_id) || !is_fingerprint_hex(identity_id) || !is_fingerprint_hex(device_fingerprint) {
            return false;
        }
        self.prune_message_requests();
        let now = current_time_ms();
        let expires = now.saturating_add(7 * 24 * 60 * 60 * 1000);
        let name = sanitize_display_name(display_name).unwrap_or_default();
        let nonce_hex = pairing_nonce.map(hex::encode);
        let Some(conn) = &self.db else { return false };
        let exists: bool = conn.query_row(
            "SELECT 1 FROM message_requests WHERE identity_id = ?1", params![identity_id], |_| Ok(true),
        ).unwrap_or(false);
        if !exists {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM message_requests", [], |r| r.get(0)).unwrap_or(0);
            if count >= 64 { return false; }
        }
        if conn.execute(
            "INSERT INTO message_requests (identity_id, device_fingerprint, display_name, reach,
             first_message_preview, pairing_nonce, requested_at_ms, expires_at_ms, pairing_issued_at, avatar_jpeg)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(identity_id) DO UPDATE SET
               device_fingerprint = excluded.device_fingerprint,
               display_name = excluded.display_name,
               reach = excluded.reach,
               pairing_nonce = COALESCE(excluded.pairing_nonce, message_requests.pairing_nonce),
               pairing_issued_at = excluded.pairing_issued_at,
               avatar_jpeg = COALESCE(excluded.avatar_jpeg, message_requests.avatar_jpeg)",
            params![identity_id, device_fingerprint, name, reach, first_message_preview, nonce_hex,
                    now as i64, expires as i64, pairing_issued_at as i64, avatar_jpeg],
        ).is_err() {
            return false;
        }
        if !exists {
            self.attachment_events.push(serde_json::json!({
                "type": "message_request",
                "identity_id": identity_id,
                "device_fingerprint": device_fingerprint,
                "display_name": name,
                "reach": reach,
                "first_message_preview": first_message_preview,
                "requested_at_ms": now,
                "expires_at_ms": expires,
            }).to_string());
        }
        !exists
    }

    /// Pending message requests as JSON strings (one object per row), oldest
    /// first. Expired rows are pruned here.
    pub(crate) fn list_message_requests(&self) -> Vec<String> {
        self.prune_message_requests();
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare(
            "SELECT identity_id, device_fingerprint, display_name, reach, first_message_preview,
                    requested_at_ms, expires_at_ms, avatar_jpeg FROM message_requests ORDER BY requested_at_ms",
        ) else { return Vec::new() };
        let rows = stmt.query_map([], |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?,
            r.get::<_, i64>(5)?, r.get::<_, i64>(6)?, r.get::<_, Option<Vec<u8>>>(7)?,
        )));
        rows.map(|rows| rows.flatten().map(|(id, fp, name, reach, preview, req, exp, avatar)| {
            serde_json::json!({
                "type": "message_request", "identity_id": id, "device_fingerprint": fp,
                "display_name": name, "reach": reach, "first_message_preview": preview,
                "avatar_hex": avatar.as_ref().map(|a| hex::encode(a)),
                "requested_at_ms": req.max(0) as u64, "expires_at_ms": exp.max(0) as u64,
            }).to_string()
        }).collect()).unwrap_or_default()
    }

    /// Pending message-request count for UI badges: same ensure+prune as
    /// `list_message_requests`, but a COUNT(*) instead of hexing every avatar.
    pub(crate) fn count_message_requests(&self) -> usize {
        self.ensure_message_request_table();
        self.prune_message_requests();
        let Some(conn) = &self.db else { return 0 };
        conn.query_row("SELECT COUNT(*) FROM message_requests", [], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as usize).unwrap_or(0)
    }

    fn load_message_request(&self, identity_id: &str) -> Option<(String, String, Option<Vec<u8>>)> {
        self.ensure_message_request_table();
        let conn = self.db.as_ref()?;
        conn.query_row(
            "SELECT device_fingerprint, display_name, pairing_nonce FROM message_requests WHERE identity_id = ?1",
            params![identity_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
        ).ok().map(|(fp, name, nonce)| (fp, name, nonce.and_then(|v| hex::decode(v).ok())))
    }

    fn delete_message_request(&self, identity_id: &str) {
        self.ensure_message_request_table();
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM message_requests WHERE identity_id = ?1", params![identity_id]);
        }
    }

    /// Accepts a held request: creates the contact through the same
    /// `register_contact_from_pairing` the TOFU path used, marks the code
    /// ours-bound, subscribes the pairing mailbox and sends our
    /// IdentityExchange fresh. The peer replies (now `KnownActive`), the
    /// handshake runs from the pairing tail in `process_identity_exchange`,
    /// and any early packets buffered for the device replay then (or now,
    /// when a session already exists).
    pub(crate) fn accept_message_request(&mut self, identity_id: &str) -> Result<(), String> {
        self.prune_message_requests();
        if self.is_blocked(identity_id) {
            return Err("Identity is blocked".to_string());
        }
        let (fp, name, nonce) = self.load_message_request(identity_id)
            .ok_or("No pending message request for this identity")?;
        let gen = self.contact_next_gen(identity_id);
        self.register_contact_from_pairing(identity_id.to_string(), fp.clone(), name)?;
        self.delete_message_request(identity_id);
        self.meta_del(&format!("cunp:{}", identity_id));
        if let Some(nonce) = &nonce {
            if nonce.len() == 16 {
                self.put_pairing_secret("pk", &fp, nonce);
                self.bind_pairing_nonce(nonce, identity_id);
            }
        }
        self.note_contact_added(identity_id, gen);
        self.subscribe_pairing_mailbox(&fp);
        if let Err(e) = self.send_identity_exchange_fresh(&fp) {
            error!("IdentityExchange send temporarily failed (will retry): {}", e);
        }
        self.sync_to_siblings();
        if self.ratchets.contains_key(&fp) {
            self.replay_early_packets(&fp);
        }
        Ok(())
    }

    /// Blocks the requester and drops the request.
    pub(crate) fn block_message_request(&mut self, identity_id: &str) -> Result<(), String> {
        self.delete_message_request(identity_id);
        self.block_identity_local(identity_id)
    }

    /// Drops the request without blocking; the sender may re-request.
    pub(crate) fn ignore_message_request(&mut self, identity_id: &str) -> bool {
        let existed = self.load_message_request(identity_id).is_some();
        self.delete_message_request(identity_id);
        existed
    }

    /// Contacts made from a scanned code whose device never proved it belongs to the identity (`cunp:<identity>` =
    /// expiry, written by `pair_with_code`): removed once the pairing window is over. A crafted code (someone's
    /// public identity id with another device's fingerprint) left a contact whose only device was the stranger's,
    /// and the real person's code was refused from then on.
    pub(crate) fn sweep_unproved_contacts(&mut self) {
        let now = current_time_ms();
        let rows: Vec<(String, String)> = self.db.as_ref()
            .and_then(|c| c.prepare("SELECT k, v FROM app_meta WHERE k LIKE 'cunp:%'").ok())
            .map(|mut st| st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map(|rows| rows.flatten().collect()).unwrap_or_default())
            .unwrap_or_default();
        for (k, v) in rows {
            if v.parse::<u64>().map_or(false, |until| until > now) { continue; }
            self.meta_del(&k);
            let identity_id = k.trim_start_matches("cunp:").to_string();
            if self.known_remote_devices.values().any(|d| d.identity_id == identity_id) { continue; }
            self.drop_unproved_contact(&identity_id, "no_answer");
        }
    }

    /// Removes a contact made from a code whose device never proved it, and tells the UI why
    /// (`pairing_failed`: "no_answer" after the window, "code_refused" when the code's device refused the code).
    pub(crate) fn drop_unproved_contact(&mut self, identity_id: &str, reason: &str) {
        let Some(cid) = self.identity_to_contact.get(identity_id).cloned() else { return };
        info!("Contact from a code never proved its device, removed ({}): {}", reason, crate::log_id(&identity_id));
        let name = self.contacts.get(&cid).map(|c| c.display_name.clone()).unwrap_or_default();
        match self.delete_contact_local(&cid, 0) {
            // Kept (still a group member): no removal happened here, so no
            // removal events and the removed marker stays untouched.
            Ok(false) => warn!("Unproved contact {} kept: still a group member, not removed", crate::log_id(&identity_id)),
            Ok(true) => {
                // The user typed or scanned a code and waited: say it failed.
                self.attachment_events.push(serde_json::json!({
                    "type": "pairing_failed", "reason": reason, "display_name": name
                }).to_string());
                // Not a removal by the user: the person's own pairing must still work.
                if let Some(conn) = &self.db {
                    let _ = conn.execute("DELETE FROM removed_contacts WHERE identity_id = ?1", params![identity_id]);
                }
                self.attachment_events.push(serde_json::json!({"type": "device_change", "identity_id": identity_id}).to_string());
            }
            Err(e) => warn!("Could not remove unproved contact: {}", e),
        }
    }

    /// The device a code of ours named refused that code (`NetworkEnvelope::CodeRefused`). Taken only over a direct
    /// connection from the PeerId in that code's address, for a contact from a code still in its pairing window
    /// (`cunp:`) whose device never sent its IdentityExchange: nobody else can remove a contact with it.
    pub(crate) fn on_code_refused(&mut self, source: Option<PeerId>, fp: &str) {
        let Some(pid) = source else { return };
        if self.known_remote_devices.contains_key(fp) {
            return;
        }
        let code_peer = [self.device_last_addr.get(fp), self.device_onion_addr.get(fp)].into_iter().flatten()
            .filter_map(|a| a.parse::<Multiaddr>().ok().and_then(|m| extract_peer_id(&m)))
            .any(|p| p == pid);
        if !code_peer {
            warn!("CodeRefused not from the code's device, ignored");
            return;
        }
        let Some(identity_id) = self.contacts.values()
            .find(|c| c.find_device(fp).is_some_and(|d| d.status == contact::KnownDeviceStatus::Active))
            .map(|c| c.trusted_identity_id.clone()) else { return };
        let key = format!("cunp:{}", identity_id);
        if self.meta_u64(&key) <= current_time_ms() {
            return;
        }
        self.meta_del(&key);
        self.drop_unproved_contact(&identity_id, "code_refused");
    }

    /// Tells the device on `source` that the code it read is not honoured here (see `on_code_refused`). Direct only,
    /// at most once a minute per peer: a refused stranger cannot use this device to send traffic elsewhere.
    pub(crate) fn send_code_refused(&mut self, source: Option<PeerId>) {
        let Some(pid) = source.filter(|p| !self.is_server_peer(p)) else { return };
        if !self.swarm.as_ref().is_some_and(|s| s.is_connected(&pid)) {
            return;
        }
        let Ok(own_fp) = self.get_active_own_device_fingerprint() else { return };
        let now = current_time_ms();
        let key = format!("refused:{}", pid);
        if self.last_identity_exchange_reply.get(&key).is_some_and(|t| now.saturating_sub(*t) < 60_000) {
            return;
        }
        self.last_identity_exchange_reply.retain(|_, t| now.saturating_sub(*t) < 10 * 60_000);
        self.last_identity_exchange_reply.insert(key, now);
        let Ok(bytes) = ciborium_bytes(&NetworkEnvelope::CodeRefused { device_fingerprint: own_fp }) else { return };
        if let Some(swarm) = &mut self.swarm {
            swarm.behaviour_mut().envelopes.send_request(&pid, EnvelopeRequest { bytes });
        }
    }

    /// Called when the user taps "Re-verify and accept" on the alert screen.
    pub(crate) fn accept_pending_device_alert(&mut self, device_fingerprint: &str) -> Result<(), String> {
        let identity_id = self.pending_device_alerts.get(device_fingerprint)
            .ok_or("No pending alert for this device")?.identity_id.clone();
        // The alert is removed only once the contact is found: an error
        // must leave it for the user to answer again.
        let contact_id = self.identity_to_contact.get(&identity_id).cloned()
            .ok_or("Unknown contact")?;
        // Persist the activation first (on a clone); only then swap it in
        // and drop the alert. A persist failure leaves the alert for the
        // user to answer again and no half-activated device in memory.
        let mut updated = self.contacts.get(&contact_id).cloned()
            .ok_or("Unknown contact")?;
        updated.add_device_unverified(device_fingerprint.to_string(), current_time_ms());
        self.try_persist_contact(&updated)?;
        self.contacts.insert(contact_id.clone(), updated);
        self.pending_device_alerts.remove(device_fingerprint);
        self.persist_device_alerts();
        // Description section 2.2/2.3: verification is at identity level, and
        // accepting an unchained new device resets it (re-verify flow); a
        // signed DeviceAdd does NOT reset it (that path never lands here).
        self.reset_verified(&identity_id);
        self.rekey_archive_to_canonical(&identity_id);
        // The IdentityExchange that raised the alert was dropped before its
        // keys were stored, so there is no `known_remote_devices` record and
        // the accepted device could neither send nor receive. Ask again, as a
        // pairing does: the peer answers our IdentityExchange with its own,
        // which passes as `KnownActive`.
        self.subscribe_pairing_mailbox(device_fingerprint);
        if let Err(e) = self.send_identity_exchange_fresh(device_fingerprint) {
            error!("IdentityExchange send temporarily failed (will retry): {}", e);
        }
        Ok(())
    }

    /// Called when the user taps "Reject". My other devices refuse the device too.
    pub(crate) fn reject_pending_device_alert(&mut self, device_fingerprint: &str) {
        let Some(identity_id) = self.pending_device_alerts.get(device_fingerprint).map(|a| a.identity_id.clone()) else { return };
        self.reject_pending_device_alert_local(device_fingerprint);
        self.send_to_siblings(SiblingEchoBody::ContactDeviceRevoked { identity_id, device_fingerprint: device_fingerprint.to_string() });
    }

    pub(crate) fn reject_pending_device_alert_local(&mut self, device_fingerprint: &str) {
        let Some(alert) = self.pending_device_alerts.remove(device_fingerprint) else { return };
        self.persist_device_alerts();
        // Remembered as a revoked entry of the contact, so the next
        // IdentityExchange of the device does not raise the alert again
        // (`evaluate_sender_device`). Scanning its code still brings it back.
        let Some(cid) = self.identity_to_contact.get(&alert.identity_id).cloned() else { return };
        if let Some(c) = self.contacts.get_mut(&cid) {
            if c.find_device(device_fingerprint).is_none() {
                let now = current_time_ms();
                c.add_device_unverified(device_fingerprint.to_string(), now);
                c.revoke_device(device_fingerprint, now);
                let c = c.clone();
                self.persist_contact(&c);
            }
        }
    }

    pub(crate) fn list_pending_device_alerts(&self) -> Vec<DeviceAlertInfo> {
        self.pending_device_alerts.values().cloned().collect()
    }

    /// "Re-verify and accept" for an unsigned new device (Description
    /// section 2.2): the alert's identity must match, the existing accept
    /// path adds the device, and identity verification is reset.
    pub(crate) fn accept_alert_device(&mut self, identity_id: &str, device_fingerprint: &str) -> Result<(), String> {
        let alert_identity = self.pending_device_alerts.get(device_fingerprint)
            .map(|a| a.identity_id.clone())
            .ok_or("No pending alert for this device")?;
        if alert_identity != identity_id {
            return Err("Pending alert is for a different identity".to_string());
        }
        self.accept_pending_device_alert(device_fingerprint)?;
        self.reset_verified(identity_id);
        self.attachment_events.push(serde_json::json!({
            "type": "device_change", "identity_id": identity_id,
        }).to_string());
        Ok(())
    }

    // ---------------------------------------------------------------
    // Identity verification (Description section 2.3): at identity level,
    // not per device. `verified_<identity_id>` in app_meta.
    // ---------------------------------------------------------------

    /// The safety number for an identity: the section 1.2 short code
    /// (eight groups of five digits from the identity id's first 16 bytes),
    /// for comparing face to face or by voice. Distinct from
    /// `contact_safety_code`, which is derived from the canonical *device*
    /// fingerprint.
    pub(crate) fn safety_number_for(&self, identity_id: &str) -> Result<String, String> {
        let raw = hex::decode(identity_id).map_err(|_| "Bad identity_id".to_string())?;
        Ok(identity::format_short_code(&raw))
    }

    pub(crate) fn is_verified(&self, identity_id: &str) -> bool {
        self.meta_str(&format!("verified_{}", identity_id)).as_deref() == Some("1")
    }

    /// Marks the identity verified (the user compared safety numbers out of
    /// band). Also clears the group-vouch "not verified face to face" mark.
    pub(crate) fn mark_verified(&mut self, identity_id: &str) -> Result<(), String> {
        if !is_fingerprint_hex(identity_id) {
            return Err("Bad identity_id".to_string());
        }
        self.meta_put(&format!("verified_{}", identity_id), "1");
        if let Some(cid) = self.identity_to_contact.get(identity_id).cloned() {
            self.trust_contact(&cid)?;
        }
        Ok(())
    }

    pub(crate) fn reset_verified(&self, identity_id: &str) {
        self.meta_del(&format!("verified_{}", identity_id));
    }

    /// Known contacts for the UI's chat-picker list. Each contact includes that identity's active device fingerprint (the canonical one, see `canonical_device_for_identity`). The chat screen passes this fingerprint to `sendMessage` as the target.
    /// A contact met through a group is marked in the UI as "added via group, not verified face to face", because the founder vouched for its keys instead of a scanned code. The user can clear this mark after verifying the person another way (safety number in person or by phone). It affects only display, not encryption.
    /// The SAFETY CODE of a contact is what gets compared. It is derived from the fingerprint of the contact's canonical device, which is the SHA3-256 of four public keys (see `compute_fingerprint`). A matching code proves both sides saw the same keys, and the "mark as verified" action rests on that.
    /// The code is needed because keys of contacts met through a group come from the founder. A malicious founder could hand over its own key as another person's. Only comparing the code over a separate channel tells that apart.
    pub(crate) fn contact_safety_code(&self, identity_id: &str) -> Option<String> {
        let fp = self.canonical_device_for_identity(identity_id)?;
        let raw = hex::decode(&fp).ok()?;
        Some(identity::format_short_code(&raw))
    }

    pub(crate) fn trust_contact(&mut self, contact_id: &str) -> Result<(), String> {
        let contact = self.contacts.get_mut(contact_id).ok_or("Contact not found")?;
        if !contact.added_via_group {
            return Ok(());
        }
        contact.added_via_group = false;
        let snapshot = contact.clone();
        self.persist_contact(&snapshot);
        info!("Full trust granted to contact: {}", crate::log_id(&snapshot.trusted_identity_id));
        Ok(())
    }

    pub(crate) fn list_contacts(&self) -> Vec<ContactSummary> {
        self.contacts.values().map(|c| ContactSummary {
            contact_id: c.contact_id.clone(),
            display_name: c.display_name.clone(),
            identity_id: c.trusted_identity_id.clone(),
            // Multi-device: a STABLE canonical device, so that a contact's chat and archive merge under ONE key even when the contact has several devices (see
            // `canonical_device_for_identity`). `resolve_*` (order depends on HashMap, so unstable) should not be used here, so that an incoming message stays
            // consistent with the archive key.
            active_device_fingerprint: self.canonical_device_for_identity(&c.trusted_identity_id),
            avatar_hex: c.avatar_jpeg.as_ref().map(|a| hex::encode(a)),
            added_via_group: c.added_via_group,
            account_deleted: self.deleted_identities.contains(&c.trusted_identity_id),
        }).collect()
    }

    /// Returns our own profile picture (if any), so the settings screen can show the current picture.
    pub(crate) fn get_own_avatar(&self) -> Option<Vec<u8>> {
        let conn = self.db.as_ref()?;
        let identity_id = self.identity.as_ref()?.identity_id.clone();
        conn.query_row(
            "SELECT avatar_jpeg FROM identities WHERE id = ?1",
            params![identity_id],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        ).ok().flatten()
    }

    /// This device's account name, as contacts see us.
    /// The name lives in `own_devices.device_name` in the data model (the identity record has NO separate "account name" field, see `identity::Identity`).
    /// Instead of inventing a new field, the existing one is used: the other side already names the contact from the first `IdentityExchange.device_name`, so the
    /// "account name" in this code base was ALREADY this field.
    pub(crate) fn own_display_name(&self) -> Option<String> {
        let fp = self.get_active_own_device_fingerprint().ok()?;
        self.own_devices.get(&fp).and_then(|d| sanitize_display_name(&d.device_name))
    }

    /// Writes the account name LOCALLY to all of my own device records. It does NOT publish. `set_display_name` (when the user changes it) and `import_sync_payload`
    /// (when a sibling device changes it) share this. The second must not publish, or two devices would trigger each other forever.
    pub(crate) fn adopt_own_device_name(&mut self, name: &str) {
        let my_id = match self.my_identity_id() { Some(id) => id, None => return };
        for rec in self.own_devices.values_mut() {
            if rec.identity_id == my_id {
                rec.device_name = name.to_string();
            }
        }
        if let Some(identity) = self.identity.as_mut() {
            for dev in identity.devices.iter_mut() {
                dev.device_name = name.to_string();
            }
        }
        // The `known_remote_devices` copies on sibling devices must carry the same name too, since the contact list and pending-message screens read it from here.
        let sibling_fps: Vec<String> = self.known_remote_devices.values()
            .filter(|d| d.identity_id == my_id && d.device_name != name)
            .map(|d| d.device_fingerprint.clone())
            .collect();
        for fp in sibling_fps {
            if let Some(rec) = self.known_remote_devices.get_mut(&fp) {
                rec.device_name = name.to_string();
                let rec = rec.clone();
                self.persist_remote_device(&rec);
            }
        }
        if let Some(conn) = &self.db {
            if let Err(e) = conn.execute(
                "UPDATE own_devices SET device_name = ?1 WHERE identity_id = ?2",
                params![name, my_id],
            ) {
                error!("Could not write account name: {}", e);
            }
        }
    }

    /// Changes the account name and automatically notifies EVERY known contact of the change.
    /// There is no central directory, so the notice goes out with the same fan-out pattern as the avatar (`set_own_profile_picture`): to each
    /// contact's each active device, over the ratchet, as a message awaiting delivery confirmation. A contact that is offline receives the change
    /// when it returns, so it is not lost.
    /// `sync_to_siblings` is also called, so my own secondary devices learn this device's new name (`SyncedDevice.device_name`).
    /// Called before the account is deleted: sends `AccountDeleted` to all contacts (including those met through a group) and to sibling devices,
    /// and hands the founder role to a remaining member in groups I founded. Returns the number of devices the notice was sent to. Deleting the
    /// local data is the UI's job (see `account_deletion_pending`).
    pub(crate) fn delete_account(&mut self) -> Result<usize, String> {
        let own_fp = self.get_active_own_device_fingerprint()?;
        let own_id = self.my_identity_id().ok_or("No identity")?;
        // The others take `AccountDeleted` from the first device only.
        if own_fp != own_id {
            return Err("Only the primary device can delete the account".to_string());
        }

        let founded: Vec<(String, Option<String>)> = self.groups.values()
            .filter(|g| g.founder_identity_id == own_id)
            .map(|g| {
                let heir = g.other_members(&own_id).into_iter()
                    .find(|m| !self.deleted_identities.contains(m));
                (g.group_id.clone(), heir)
            })
            .collect();
        for (gid, heir) in founded {
            if let Some(heir) = heir {
                if let Err(e) = self.transfer_group_founder(&gid, &heir) {
                    error!("Account deletion: could not transfer group rights ({}): {}", gid, e);
                }
            }
        }

        // Sealed history would otherwise stay on the servers until its TTL.
        // Best effort: an unreachable server keeps it, deletion goes on.
        let server_ids: Vec<String> = self.servers.iter().map(|s| s.server_id.clone()).collect();
        for sid in server_ids {
            self.purge_server_archive(&sid);
        }

        let content = MessageContent::AccountDeleted { deleted_at_ms: current_time_ms() };
        let mut targets: Vec<String> = self.contact_device_targets().into_iter()
            .filter(|fp| self.known_remote_devices.get(fp).map_or(true, |d| !self.deleted_identities.contains(&d.identity_id)))
            .collect();
        targets.extend(self.sibling_active_devices());
        targets.sort();
        targets.dedup();
        let mut sent = 0;
        for fp in targets {
            match self.send_message_content(fp.clone(), &content, None) {
                Ok(_) => sent += 1,
                Err(e) => error!("Account deletion notice could not be sent ({}): {}", crate::log_id(&fp), e),
            }
        }
        Ok(sent)
    }

    /// The number of `AccountDeleted` sends not yet confirmed. The UI waits for this to reach zero (or for an upper time limit) before deleting local data.
    pub(crate) fn account_deletion_pending(&self) -> usize {
        self.awaiting_confirmation.values()
            .filter(|p| matches!(p.regen_content, Some(MessageContent::AccountDeleted { .. })))
            .count()
    }

    /// Applies a contact's `AccountDeleted` notice: marks the identity as permanently deleted, clears the pending queues to it, and removes it from groups I founded.
    /// Returns the affected group ids.
    pub(crate) fn apply_account_deleted(&mut self, identity_id: &str) -> Vec<String> {
        self.deleted_identities.insert(identity_id.to_string());
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO deleted_identities (identity_id, deleted_at) VALUES (?1, ?2)",
                params![identity_id, current_time_ms() as i64],
            );
            let _ = conn.execute(
                "DELETE FROM pending_group_messages WHERE member_identity_id = ?1",
                params![identity_id],
            );
        }
        let fps = self.active_devices_for_identity(identity_id);
        for fp in &fps {
            self.awaiting_confirmation.retain(|_, p| &p.peer_device_fingerprint != fp);
            self.remove_durable_retries_for_peer(fp);
            self.pending_envelopes.retain(|q| &q.target != fp);
        }
        self.pending_group_messages.retain(|(_, member), _| member != identity_id);
        self.pending_group_syncs.retain(|(_, member), _| member != identity_id);

        let own_id = self.my_identity_id().unwrap_or_default();
        let groups: Vec<(String, bool)> = self.groups.values()
            .filter(|g| g.is_member(identity_id))
            .map(|g| (g.group_id.clone(), g.founder_identity_id == own_id))
            .collect();
        for (gid, i_am_founder) in &groups {
            if *i_am_founder {
                if let Err(e) = self.remove_from_group(gid, identity_id, false) {
                    error!("Could not remove deleted-account member from group ({}): {}", gid, e);
                }
            }
        }
        groups.into_iter().map(|(gid, _)| gid).collect()
    }

    pub(crate) fn set_display_name(&mut self, name: &str) -> Result<(), String> {
        let name = sanitize_display_name(name)
            .ok_or_else(|| "Invalid: account name cannot be empty".to_string())?;
        // If there is no identity (first launch not finished), there is no record to write the name to: `adopt_own_device_name` would silently do nothing, and the
        // user would see "changed" without knowing it did not.
        self.get_active_own_device_fingerprint()?;
        // The name belongs to the IDENTITY, not to one device: the other side names the contact by `identity_id` (see the `ProfileUpdate` handler). If my two devices
        // kept different names, the name my contacts see would keep flipping depending on which device spoke last. Renaming on the phone and changing a photo on the
        // laptop would silently switch the name back to "Laptop". So a rename updates the records of ALL my devices. It is carried to sibling devices with
        // `sync_to_siblings` (see the sibling loop in `import_sync_payload`, where the name is adopted).
        self.adopt_own_device_name(&name);
        // see `import_sync_payload`: a sibling takes the name only from a
        // sync that is newer than its own last rename.
        self.meta_put("name_changed_at", &current_time_ms().to_string());

        // See packet.rs `ProfileUpdate`: a FULL snapshot, the avatar goes too. Otherwise a name change would delete our photo on the other side.
        let content = MessageContent::ProfileUpdate {
            avatar_jpeg: self.get_own_avatar(),
            display_name: Some(name),
        };
        // The same filter as `set_own_profile_picture`: there is no point sending to revoked devices, since the other side rejects them anyway.
        let peer_fps = self.contact_device_targets();
        for fp in peer_fps {
            if let Err(e) = self.send_message_content(fp.clone(), &content, None) {
                error!("Could not announce name change ({}): {}", crate::log_id(&fp), e);
            }
        }
        self.sync_to_siblings();
        Ok(())
    }

    /// Sets or removes our own profile picture (`avatar_jpeg: None`) and sends a new `MessageContent::ProfileUpdate` to EVERY known contact (one by one, since there
    /// is no central directory in P2P). See the packet.rs note. This is triggered only when the user changes the picture, not automatically on every connection (spam prevention).
    pub(crate) fn set_own_profile_picture(&mut self, avatar_jpeg: Option<Vec<u8>>) -> Result<(), String> {
        // See `MAX_AVATAR_BYTES`. An avatar over the limit cannot be published (`MessageTooLarge`, PERMANENT), and the user would never learn why.
        if let Some(a) = &avatar_jpeg {
            if a.len() > MAX_AVATAR_BYTES {
                return Err(format!(
                    "Profile photo too large ({} KB) — at most {} KB allowed",
                    a.len() / 1024, MAX_AVATAR_BYTES / 1024
                ));
            }
        }
        let identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        if let Some(conn) = &self.db {
            conn.execute(
                "UPDATE identities SET avatar_jpeg = ?1 WHERE id = ?2",
                params![avatar_jpeg, identity_id],
            ).map_err(|e| e.to_string())?;
        }
        // `ProfileUpdate` is a FULL snapshot (see the packet.rs note): it has to carry the name too. Otherwise a photo change would leave the name "never announced" on the other side.
        let content = MessageContent::ProfileUpdate { avatar_jpeg, display_name: self.own_display_name() };
        // My other devices store it too (see the `ProfileUpdate` arm): a
        // rename on a sibling sends the photo that sibling holds, and with a
        // stale copy every contact got the old photo back.
        let siblings = self.sibling_active_devices();
        // There was NO `status == Active` filter, so revoked devices also got profile updates. The other side already rejects a revoked sender in `receive_message`, but we
        // should not waste the encryption and 7 days of retries either.
        let peer_fps = self.contact_device_targets();
        for fp in peer_fps {
            if let Err(e) = self.send_message_content(fp.clone(), &content, None) {
                error!("ProfileUpdate could not be sent ({}): {}", crate::log_id(&fp), e);
            }
        }
        for fp in siblings {
            let _ = self.send_message_content(fp, &content, None);
        }
        Ok(())
    }

    /// See the `MessageContent::AddressAnnounce` docs in packet.rs. Same fan-out pattern as `set_own_profile_picture`: sends our CURRENT
    /// `get_node_address()` to EVERY known contact. It exists because a device on the same LAN as a Tor-enabled peer that switches to mobile
    /// data could not reach anyone afterwards. If there is no address yet (no listen address reported), it is a silent no-op. Callers: once after
    /// `start_network` (with the current address), when Tor reaches Ready (see the `tor_was_ready` comparison in `poll_events`), and on a network
    /// change notice (see `reconnect_all_known_now`). All three call this one function.
    pub(crate) fn announce_address_to_all_contacts(&mut self) {
        let addr = match self.get_node_address() {
            Some(a) => a,
            None => return,
        };
        // The address is the stable onion and PeerId: it does not change with the network. It is sent only when the address actually changed,
        // or once a day to a device that missed it, since every send is a signed packet (and a server deposit) to every contact device.
        let now = current_time_ms();
        let last = self.meta_str("last_announced_addr");
        let unchanged = last.as_deref().and_then(|v| v.rsplit_once('|')).map_or(false, |(a, t)| {
            a == addr && t.parse::<u64>().map_or(false, |t| now.saturating_sub(t) < ADDRESS_REANNOUNCE_MS)
        });
        if unchanged {
            return;
        }
        self.meta_put("last_announced_addr", &format!("{}|{}", addr, now));
        let content = MessageContent::AddressAnnounce { multiaddr: addr };
        // Active devices only, as in `set_own_profile_picture`: a revoked
        // device has no session, so this send started a new handshake with it
        // and gave it our current addresses.
        let peer_fps = self.contact_device_targets();
        for fp in peer_fps {
            if let Err(e) = self.send_message_content(fp.clone(), &content, None) {
                error!("AddressAnnounce could not be sent ({}): {}", crate::log_id(&fp), e);
            }
        }
    }

    /// Clear chat (the soft option, requested by the user): deletes only the local message and attachment history (including the `.enc` blobs on disk). The pairing and
    /// ratchet session are KEPT, the contact stays in the list, and the chat starts empty. See `delete_contact` (the hard option).
    pub(crate) fn clear_chat_history(&mut self, contact_id: &str) -> Result<(), String> {
        if self.groups.contains_key(contact_id) {
            return self.clear_group_history(contact_id);
        }
        let contact = self.contacts.get(contact_id).ok_or("Contact not found")?.clone();
        // No history answer or sibling backfill may bring the rows back.
        self.raise_history_floor(&contact.trusted_identity_id, current_time_ms());
        // same device set as `delete_contact` (inactive records too).
        let fingerprints = self.contact_fingerprints_all(&contact);
        self.delete_chat_attachments(&fingerprints);
        // One transaction: a crash half-way left reactions/seen rows of
        // messages that were gone.
        if let Some(conn) = &self.db {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            for fp in &fingerprints {
                for sql in [
                    // Their reaction and seen rows hold the peer's identity id.
                    "DELETE FROM message_reactions WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM message_seen WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM message_delivered WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM messages WHERE peer_device_fingerprint = ?1",
                    "DELETE FROM files WHERE peer_device_fingerprint = ?1 AND group_id IS NULL",
                ] {
                    tx.execute(sql, params![fp]).map_err(|e| e.to_string())?;
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        self.wb_delete_board(None, Some(&contact.trusted_identity_id));
        Ok(())
    }

    /// `clear_chat_history` for a group: this device's copy only, the group
    /// and its members stay.
    pub(crate) fn clear_group_history(&mut self, group_id: &str) -> Result<(), String> {
        // No history answer or sibling backfill may bring the rows back
        // (see `history_floor`; a group id never collides with an identity id).
        self.raise_history_floor(group_id, current_time_ms());
        let file_ids: Vec<String> = self.db.as_ref().and_then(|conn| {
            let mut stmt = conn.prepare("SELECT file_id FROM files WHERE group_id = ?1").ok()?;
            let rows = stmt.query_map(params![group_id], |r| r.get(0)).ok()?.flatten().collect();
            Some(rows)
        }).unwrap_or_default();
        if let Some(conn) = &self.db {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            for sql in [
                "DELETE FROM message_reactions WHERE message_id IN (SELECT message_id FROM messages WHERE group_id = ?1)",
                "DELETE FROM message_seen WHERE message_id IN (SELECT message_id FROM messages WHERE group_id = ?1)",
                "DELETE FROM message_delivered WHERE message_id IN (SELECT message_id FROM messages WHERE group_id = ?1)",
                // Reactions and seen marks on attachments, before their rows go.
                "DELETE FROM message_reactions WHERE message_id IN (SELECT file_id FROM files WHERE group_id = ?1)",
                "DELETE FROM message_seen WHERE message_id IN (SELECT file_id FROM files WHERE group_id = ?1)",
                "DELETE FROM message_delivered WHERE message_id IN (SELECT file_id FROM files WHERE group_id = ?1)",
                "DELETE FROM messages WHERE group_id = ?1",
            ] {
                tx.execute(sql, params![group_id]).map_err(|e| e.to_string())?;
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        for file_id in &file_ids {
            self.delete_attachment_file(file_id);
        }
        self.wb_delete_board(Some(group_id), None);
        Ok(())
    }

    /// Every device fingerprint a contact's chat can be stored under: its
    /// listed devices and the inactive records `import_sync_payload` keeps.
    pub(crate) fn contact_fingerprints_all(&self, contact: &Contact) -> Vec<String> {
        let mut fps: Vec<String> = contact.known_devices.iter().map(|d| d.device_fingerprint.clone()).collect();
        fps.extend(self.known_remote_devices.values()
            .filter(|d| d.identity_id == contact.trusted_identity_id)
            .map(|d| d.device_fingerprint.clone()));
        fps.sort();
        fps.dedup();
        fps
    }

    /// the 1:1 attachments of these devices go completely — `.enc` blob,
    /// the decrypted `plain_cache` copy, a running transfer, the row
    /// (`delete_attachment_file`). `group_id IS NULL`: a group file offer is
    /// stored under the sending member's fingerprint and must stay.
    pub(crate) fn delete_chat_attachments(&mut self, fingerprints: &[String]) {
        let mut file_ids: Vec<String> = Vec::new();
        if let Some(conn) = &self.db {
            for fp in fingerprints {
                if let Ok(mut stmt) = conn.prepare("SELECT file_id FROM files WHERE peer_device_fingerprint = ?1 AND group_id IS NULL") {
                    if let Ok(rows) = stmt.query_map(params![fp], |r| r.get::<_, String>(0)) {
                        file_ids.extend(rows.flatten());
                    }
                }
            }
        }
        for file_id in &file_ids {
            // Reactions and seen marks of an attachment are keyed by its file
            // id, not a `messages` row.
            if let Some(conn) = &self.db {
                let _ = conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", params![file_id]);
                let _ = conn.execute("DELETE FROM message_seen WHERE message_id = ?1", params![file_id]);
                let _ = conn.execute("DELETE FROM message_delivered WHERE message_id = ?1", params![file_id]);
            }
            self.delete_attachment_file(file_id);
        }
    }

    /// Delete contact (the hard option requested by the user, with a double confirmation in the UI): deletes EVERYTHING, including the pairing and ratchet session.
    /// Chatting again requires a fresh QR or manual pairing. See `clear_chat_history` (the soft option, which only deletes history).
    /// `sync`: also delete it on my other devices (`SiblingEchoBody::ContactRemoved`).
    pub(crate) fn delete_contact(&mut self, contact_id: &str, sync: bool) -> Result<(), String> {
        let identity_id = self.contacts.get(contact_id).ok_or("Contact not found")?.trusted_identity_id.clone();
        // A generation, not a time (`contact_next_gen`).
        let removed_at_ms = self.contact_next_gen(&identity_id);
        let deleted = self.delete_contact_local(contact_id, removed_at_ms)?;
        if sync && deleted {
            self.send_to_siblings(SiblingEchoBody::ContactRemoved { identity_id, removed_at_ms });
        }
        Ok(())
    }

    /// `removed_at`: the removal generation (`contact_next_gen`), made here or on the sibling that sent the delete.
    /// `true`: the contact was deleted. `false`: kept (still a group
    /// member, see below) — callers must not treat it as a removal.
    pub(crate) fn delete_contact_local(&mut self, contact_id: &str, removed_at: u64) -> Result<bool, String> {
        let contact = self.contacts.get(contact_id).ok_or("Contact not found")?.clone();
        // see the `hfloor:` filter in the HistorySyncResponse arm.
        self.raise_history_floor(&contact.trusted_identity_id, current_time_ms());
        // Still a member of one of our groups: the device records, keys and
        // sessions stay. Without them group messages to and from this member
        // were dropped ("Unknown sender device") and a founder handover it
        // signed could not be verified. The 1:1 chat goes and the entry falls
        // back to what any group member is: vouched by the group, unverified.
        if self.groups.values().any(|g| g.is_member(&contact.trusted_identity_id)) {
            self.clear_chat_history(contact_id)?;
            self.purge_conv_archive(&contact.trusted_identity_id);
            if let Some(c) = self.contacts.get_mut(contact_id) {
                c.added_via_group = true;
            }
            if let Some(c) = self.contacts.get(contact_id) {
                self.persist_contact(c);
            }
            return Ok(false);
        }
        let fingerprints = self.contact_fingerprints_all(&contact);
        // before the transaction (the cache path needs the file row).
        self.delete_chat_attachments(&fingerprints);

        // Disk first, in one transaction, and memory only after the commit.
        // Without it a kill half-way left the contact row (deleted last) with
        // no device records and no session: listed, and unusable until the
        // user paired again.
        if let Some(conn) = &self.db {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            // see `contact_removed_locally`.
            Self::mark_contact_removed(&tx, &contact.trusted_identity_id, removed_at).map_err(|e| e.to_string())?;
            for fp in &fingerprints {
                for sql in [
                    "DELETE FROM message_reactions WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM message_seen WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM message_delivered WHERE message_id IN (SELECT message_id FROM messages WHERE peer_device_fingerprint = ?1)",
                    "DELETE FROM messages WHERE peer_device_fingerprint = ?1",
                    "DELETE FROM files WHERE peer_device_fingerprint = ?1 AND group_id IS NULL",
                    "DELETE FROM ratchet_states WHERE peer_device_fingerprint = ?1",
                    "DELETE FROM skipped_message_keys WHERE peer_device_fingerprint = ?1",
                    "DELETE FROM device_addrs WHERE device_fingerprint = ?1",
                    "DELETE FROM device_onion_addrs WHERE device_fingerprint = ?1",
                    "DELETE FROM remote_devices WHERE device_fingerprint = ?1",
                    // Its first-contact mailbox secrets: the mailbox made
                    // only from them is no longer registered.
                    // Also its kept DeviceAdd and handshake replay marks.
                    "DELETE FROM app_meta WHERE k = 'pn:' || ?1 OR k = 'pk:' || ?1 OR k = 'pt:' || ?1 OR k LIKE 'gf:' || ?1 || ':%' OR k LIKE 'gfs:' || ?1 || ':%' OR k = 'da:' || ?1 OR k = 'hs:' || ?1 OR k = 'vah:' || ?1",
                ] {
                    tx.execute(sql, params![fp]).map_err(|e| e.to_string())?;
                }
            }
            // Its read boundary (`rsr:<identity>`, see `dispatch_received_content_inner`).
            tx.execute("DELETE FROM app_meta WHERE k = 'rsr:' || ?1", params![contact.trusted_identity_id]).map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM contacts WHERE contact_id = ?1", params![contact_id]).map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
        }
        // the sealed 1:1 archive would otherwise stay on the history
        // server for its TTL.
        self.purge_conv_archive(&contact.trusted_identity_id);

        self.contacts.remove(contact_id);
        self.identity_to_contact.remove(&contact.trusted_identity_id);
        self.wb_delete_board(None, Some(&contact.trusted_identity_id));
        for fp in &fingerprints {
            // Also closes the live connection and drops what is queued for the
            // device: a queued IdentityExchange, answered by the peer, would
            // bring the deleted contact back by TOFU within seconds.
            self.drop_device_sessions(fp);
            // The trusted keys go too: pairing again must start from a code.
            self.known_remote_devices.remove(fp);
            // Otherwise the reply to a re-pairing within a minute is suppressed.
            self.last_identity_exchange_reply.remove(fp);
        }
        // An alert of the deleted contact could still be shown and accepted.
        self.pending_device_alerts.retain(|_, a| a.identity_id != contact.trusted_identity_id);
        self.persist_device_alerts();
        self.lan_direct_forget(&contact.trusted_identity_id, &fingerprints);
        Ok(true)
    }

    /// Revokes ONE device of a contact by setting `Contact::revoke_device` and `DeviceRecord.is_active`. It runs the same cleanup steps as `delete_contact`, but keeps the contact and its history. It stops all traffic to and from this device fingerprint (checked via `is_active` in `receive_message` and `process_handshake_init`). Other devices of the same contact are not affected.
    /// The user's revoke: my other devices stop trusting the device too (`SiblingEchoBody::ContactDeviceRevoked`).
    pub(crate) fn revoke_contact_device(&mut self, contact_id: &str, device_fingerprint: &str) -> Result<(), String> {
        // A linked device cannot revoke: undoing it needs pairing in person.
        if Some(self.get_active_own_device_fingerprint()?) != self.my_identity_id() {
            return Err("Only the primary device can do this".to_string());
        }
        self.revoke_contact_device_local(contact_id, device_fingerprint)?;
        let identity_id = self.contacts.get(contact_id).map(|c| c.trusted_identity_id.clone()).unwrap_or_default();
        self.send_to_siblings(SiblingEchoBody::ContactDeviceRevoked { identity_id, device_fingerprint: device_fingerprint.to_string() });
        Ok(())
    }

    /// A sibling revoked or rejected this contact device: the same here, for whatever state the device has on this side.
    pub(crate) fn apply_sibling_device_revoke(&mut self, identity_id: &str, device_fingerprint: &str) -> Result<(), String> {
        if self.pending_device_alerts.get(device_fingerprint).map_or(false, |a| a.identity_id == identity_id) {
            self.reject_pending_device_alert_local(device_fingerprint);
            return Ok(());
        }
        let Some(cid) = self.identity_to_contact.get(identity_id).cloned() else { return Ok(()) };
        let status = self.contacts.get(&cid).and_then(|c| c.find_device(device_fingerprint)).map(|d| d.status.clone());
        match status {
            Some(contact::KnownDeviceStatus::Revoked) => Ok(()),
            Some(_) => self.revoke_contact_device_local(&cid, device_fingerprint),
            None => {
                // Not seen here yet: remembered revoked, as a rejected alert is.
                if let Some(c) = self.contacts.get_mut(&cid) {
                    let now = current_time_ms();
                    c.add_device_unverified(device_fingerprint.to_string(), now);
                    c.revoke_device(device_fingerprint, now);
                }
                if let Some(c) = self.contacts.get(&cid) { self.persist_contact(c); }
                Ok(())
            }
        }
    }

    pub(crate) fn revoke_contact_device_local(&mut self, contact_id: &str, device_fingerprint: &str) -> Result<(), String> {
        let mut contact = self.contacts.get(contact_id).cloned().ok_or("Contact not found")?;
        // Everything below acts on the fingerprint alone: for a device of
        // someone else (even one of our own siblings) it would deactivate the
        // record and delete the session.
        if contact.find_device(device_fingerprint).is_none() {
            return Err("This device does not belong to this contact".to_string());
        }
        contact.revoke_device(device_fingerprint, current_time_ms());
        let record = self.known_remote_devices.get(device_fingerprint).cloned().map(|mut r| {
            r.is_active = false;
            r
        });
        // disk first, both rows in one transaction; memory only after.
        if let Some(conn) = &self.db {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            self.try_persist_contact(&contact)?;
            if let Some(r) = &record {
                self.try_persist_remote_device(r)?;
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        self.contacts.insert(contact_id.to_string(), contact);
        if let Some(r) = record {
            self.known_remote_devices.insert(device_fingerprint.to_string(), r);
        }

        self.drop_device_sessions(device_fingerprint);
        let identity_id = self.contacts.get(contact_id).map(|c| c.trusted_identity_id.clone()).unwrap_or_default();
        self.rekey_archive_to_canonical(&identity_id);
        Ok(())
    }

    /// Everything that still talks to one device: its session, the queued and
    /// retried packets, its addresses, its downloads, the live connection.
    /// The device record stays; the caller marks it inactive or deletes it.
    pub(crate) fn drop_device_sessions(&mut self, fp: &str) {
        self.drop_device_sessions_keep_link(fp, true);
    }

    /// `disconnect` false: the connection stays up for `REVOKE_DISCONNECT_DELAY_MS`
    /// (see `revoke_own_linked_device`).
    pub(crate) fn drop_device_sessions_keep_link(&mut self, fp: &str, disconnect: bool) {
        if self.peer_prekeys.remove(fp).is_some() {
            if let Some(conn) = &self.db {
                let _ = conn.execute("DELETE FROM peer_prekeys WHERE device_fingerprint = ?1", params![fp]);
            }
        }
        self.ratchets.remove(fp);
        if let Some(peer_id) = self.device_to_peer_id.remove(fp) {
            // No more circuits or reservations through it.
            self.known_relay_peers.remove(&peer_id);
            if disconnect {
                if let Some(swarm) = &mut self.swarm {
                    let _ = swarm.disconnect_peer_id(peer_id);
                }
            } else {
                self.revoked_disconnects.push((peer_id, mono_ms() + REVOKE_DISCONNECT_DELAY_MS));
            }
        }
        self.device_last_addr.remove(fp);
        self.device_onion_addr.remove(fp);
        // `recent_handshake_sigs` stays: with the session gone nothing else
        // stops a captured init (valid for 7 days) from being accepted again,
        // e.g. after a block and unblock. Entries age out on the next init.
        self.clear_persisted_skipped_keys(fp);
        self.awaiting_confirmation.retain(|_, pc| pc.peer_device_fingerprint != fp);
        self.remove_durable_retries_for_peer(fp);
        self.active_downloads.retain(|_, d| d.peer_device_fingerprint != fp);
        // Queued envelopes for it are dropped too.
        self.pending_envelopes.retain(|q| q.target != fp);
        self.early_packets.remove(fp);
        self.early_handshakes.remove(fp);
        // Its buffered edits/deletes too: they would apply once their target arrives.
        self.pending_edits_deletes.retain(|_, b| { b.retain(|e| e.1 != fp); !b.is_empty() });
        self.unknown_group_held.retain(|_, b| { b.retain(|e| e.2 != fp); !b.is_empty() });
        self.undecryptable_from.remove(fp);
        self.last_handshake_redo.remove(fp);
        self.reconnect_backoff.remove(fp);
        // "Retry" on a group bubble must not send to it again.
        for (_, devices) in self.group_failed_copies.values_mut() {
            devices.retain(|d| d != fp);
        }
        if let Some(conn) = &self.db {
            for table_key in [
                "ratchet_states WHERE peer_device_fingerprint", "skipped_message_keys WHERE peer_device_fingerprint",
                "device_addrs WHERE device_fingerprint", "device_onion_addrs WHERE device_fingerprint",
            ] {
                let _ = conn.execute(&format!("DELETE FROM {} = ?1", table_key), params![fp]);
            }
        }
    }

    /// A chat is archived under the contact's canonical device (`canonical_device_for_identity`). When that device changes (it was revoked, or an older one came back),
    /// the rows move with it, so the chat keeps its history under the new fingerprint.
    /// ponytail: message rows only. Attachment rows (`files`) stay under the device that offered them. Move them too if the attachment list of such a chat matters.
    pub(crate) fn rekey_archive_to_canonical(&self, identity_id: &str) {
        let Some(canon) = self.canonical_device_for_identity(identity_id) else { return };
        let Some(contact) = self.identity_to_contact.get(identity_id).and_then(|cid| self.contacts.get(cid)) else { return };
        let Some(conn) = &self.db else { return };
        // Also the identity's devices outside the contact list: `canonical_device_for_identity`
        // can pick among those (by fingerprint only), so their rows move too.
        let mut fps: Vec<&str> = contact.known_devices.iter().map(|d| d.device_fingerprint.as_str()).collect();
        fps.extend(self.known_remote_devices.values().filter(|d| d.identity_id == identity_id).map(|d| d.device_fingerprint.as_str()));
        fps.sort_unstable();
        fps.dedup();
        for fp in fps.into_iter().filter(|fp| *fp != canon) {
            // A row whose id the canonical device already holds would hit the
            // (scope, message_id) unique index and silently stay behind,
            // splitting the chat. Drop that duplicate first (the canonical
            // copy is the one the chat shows), then move the rest.
            let dropped = conn.execute(
                "DELETE FROM messages
                 WHERE peer_device_fingerprint = ?1 AND (group_id IS NULL OR group_id = '')
                   AND message_id IS NOT NULL
                   AND EXISTS (SELECT 1 FROM messages m2
                               WHERE m2.peer_device_fingerprint = ?2 AND (m2.group_id IS NULL OR m2.group_id = '')
                                 AND m2.message_id = messages.message_id)",
                params![fp, canon],
            );
            match dropped {
                Ok(0) => {}
                Ok(n) => warn!("rekey_archive_to_canonical: dropped {} duplicate row(s) for {} (canonical copy kept)", n, crate::log_id(fp)),
                Err(e) => warn!("rekey_archive_to_canonical: duplicate drop for {} failed: {}", crate::log_id(fp), e),
            }
            if let Err(e) = conn.execute(
                "UPDATE messages SET peer_device_fingerprint = ?1
                 WHERE peer_device_fingerprint = ?2 AND (group_id IS NULL OR group_id = '')",
                params![canon, fp],
            ) {
                warn!("rekey_archive_to_canonical: moving rows for {} failed: {}", crate::log_id(fp), e);
            }
        }
    }

    /// A relay address the user adds by hand in Settings, one they trust or run themselves (for example a VPS with a fixed IP, or a device with node mode on). This is the only way two strangers with no shared relay history can pair across different networks for the first time. Organic discovery (identify, QR sharing, `known_relay_peers`) needs a relay already known on the network. See SECURITY.md, "Cross-network connectivity".
    pub(crate) fn add_known_relay_address(&mut self, multiaddr: &str) -> Result<(), String> {
        let addr: Multiaddr = multiaddr.trim().parse().map_err(|_| "Invalid multiaddr".to_string())?;
        let peer_id = extract_peer_id(&addr).ok_or("Invalid address: must end with /p2p/<peer_id>")?;
        if let Some(swarm) = &mut self.swarm {
            swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
        }
        self.record_known_relay(peer_id, addr);
        Ok(())
    }

    /// For the Groups tab list. See the `GroupSummary` note.
    pub(crate) fn list_groups(&self) -> Vec<GroupSummary> {
        let own_identity_id = self.identity.as_ref().map(|i| i.identity_id.clone()).unwrap_or_default();
        self.groups.values().map(|g| GroupSummary {
            group_id: g.group_id.clone(),
            name: g.name.clone(),
            founder_identity_id: g.founder_identity_id.clone(),
            is_founder: g.founder_identity_id == own_identity_id,
            member_identity_ids: g.member_identity_ids(),
            avatar_hex: g.avatar_jpeg.as_ref().map(|a| hex::encode(a)),
        }).collect()
    }

    // ---------------------------------------------------------------
    // Section 3: hybrid KEM and Double Ratchet
    // ---------------------------------------------------------------

    /// Lets ChatActivity know when to hide its "connecting..." indicator: whether a ratchet session exists.
    pub(crate) fn has_active_session(&self, peer_device_fingerprint: &str) -> bool {
        self.ratchets.contains_key(peer_device_fingerprint)
    }

    /// The REAL live connection status. Unlike `has_active_session` (which only answers "has a ratchet session been set up?". It stays true
    /// forever once set up, and is a cryptographic state independent of the network connection), this function checks the `Swarm`'s OWN live
    /// connection table (`is_connected`). Returns `false` if there is no record for the device in
    /// `device_to_peer_id` (no packet from that device has been received during this process).
    pub(crate) fn is_peer_connected(&self, peer_device_fingerprint: &str) -> bool {
        let peer_id = match self.device_to_peer_id.get(peer_device_fingerprint) {
            Some(pid) => pid,
            None => return false,
        };
        if self.swarm.as_ref().map_or(false, |s| s.is_connected(peer_id)) {
            return true;
        }
        // Presence grace (see `peer_went_offline_at`): a peer whose last connection closed moments
        // ago and is being redialed still reads online. Display/call-signalling only -- the send
        // paths check `swarm.is_connected` themselves and are unaffected.
        self.peer_went_offline_at.get(peer_id)
            .is_some_and(|t| mono_ms().saturating_sub(*t) < PRESENCE_GRACE_MS)
    }

    /// Members of a group with a live connection to any of their devices (see `is_peer_connected`). Our own identity counts as online.
    pub(crate) fn group_online_members(&self, group_id: &str) -> Vec<String> {
        let Some(g) = self.groups.get(group_id) else { return Vec::new() };
        let own = self.identity.as_ref().map(|i| i.identity_id.as_str()).unwrap_or("");
        g.member_identity_ids().into_iter().filter(|id| id == own || self.known_remote_devices.values()
            .any(|d| d.identity_id == *id && self.is_peer_connected(&d.device_fingerprint))).collect()
    }
}

impl P2PCore {

    /// Called when this device is revoked by its OWN identity (`apply_device_revoke_notice`). Deletes ALL local state: DB tables, extra files on disk, and in-memory
    /// state (INCLUDING the PRIVATE KEYS; `DeviceKeys` zeroizes on Drop). After the delete, the core returns to an "identity-less" (fresh install) state. With no
    /// identity or keys, the send and receive paths are naturally inert, so no separate "locked" flag is needed (that would create a stuck-state risk, and the user
    /// must be able to create a new identity in the same process). IMPORTANT: the PERSISTENT copy of the private keys is NOT in the core, it is in the UI's
    /// Keystore/vault (see `load_secret_bundle`). The UI deletes it on its side when it gets the `self_revoked` event, and returns to onboarding.
    /// One identity per database. When the DB holds another identity than the one about to be installed, its whole local state goes first: history, contacts, groups,
    /// sessions, server records, attachment files. The storage keys the client loaded at start stay, since they belong to the device and not to the identity, so no restart is needed.
    pub(crate) fn wipe_other_identity(&mut self, identity_id: &str) {
        let other = self.db.as_ref().map_or(false, |c| {
            c.query_row("SELECT 1 FROM identities WHERE id != ?1", params![identity_id], |_| Ok(())).is_ok()
        });
        if !other {
            return;
        }
        let (history_key, skipped_key) = (self.history_key, self.skipped_key_encryption_key);
        self.wipe_all_local_state();
        self.history_key = history_key;
        self.skipped_key_encryption_key = skipped_key;
    }

    pub(crate) fn wipe_all_local_state(&mut self) {
        self.revoked_disconnects.clear();
        self.sticker_parts.clear();
        // Drops the call (and its media keys) without signalling anyone.
        self.call = None;
        self.first_contact_cache.take();
        self.last_call_end = None;
        call::drop_media();
        call::clear_call_statics();
        crate::server_client::clear_session_mailbox_memo();
        if let Some(conn) = &self.db {
            for table in [
                "identities", "own_devices", "contacts", "groups", "messages",
                "skipped_message_keys", "remote_devices", "ratchet_states", "files",
                "device_addrs", "device_onion_addrs", "pending_durable_retries",
                "pending_group_messages", "app_meta", "pending_sibling_ops", "acked_packets",
                // The server tables were NOT in the list. The `servers` row carries `enroll_sk`/`enroll_sk_pq`, the PRIVATE signing keys for our registration on the server.
                // `server_archive_queue` carries message bodies. On a remotely revoked device both were left on disk.
                "servers", "server_cursors", "server_archive_queue", "server_blob_uploads", "peer_inbound_servers", "file_server_locations",
                "server_archived_convs", "server_archive_revs",
                // The block list is also local state of this device. The blocks of a deleted identity must not be left behind.
                "blocked_identities", "deleted_identities", "removed_contacts", "removed_groups",
                "wb_strokes", "wb_tombstones", "wb_page_sigs", "own_prekeys", "peer_prekeys",
                // They hold other people's identity ids (who reacted, who saw).
                "message_reactions", "message_seen", "message_delivered", "scheduled_keys", "scheduled_out", "scheduled_loc", "stickers", "sibling_journal",
                // Folder names are the user's own words.
                "sticker_folders", "sticker_folder_items", "drafts",
                // Held first-contact requests and undelivered decrypted packets:
                // both carry sender identities (and payloads) that must not
                // survive a panic wipe / remote device revoke.
                "message_requests", "durable_inbox",
            ] {
                let _ = conn.execute(&format!("DELETE FROM {}", table), []);
            }
            // `secure_delete` clears the pages of the main file; earlier page
            // images stayed in the WAL file until the next checkpoint.
            if let Err(e) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())) {
                warn!("WAL checkpoint after wipe failed: {}", e);
            }
        }
        if let Ok(dir) = self.attachments_dir() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        if let Ok(dir) = self.stickers_dir() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        // Memory: including the private keys and session secrets. `own_device_keys` (DeviceKeys) and the ratchet states zeroize on Drop.
        self.identity = None;
        self.own_devices.clear();
        self.own_device_keys.clear();
        self.own_device_add = None;
        self.known_remote_devices.clear();
        self.contacts.clear();
        self.identity_to_contact.clear();
        // Empty gate, LAN direct listeners and connections closed (no contact is left).
        self.lan_direct_refresh();
        self.ratchets.clear();
        self.groups.clear();
        self.awaiting_confirmation.clear();
        self.pending_group_messages.clear();
        self.wb_outbox.clear();
        self.wb_reply_at.clear();
        self.pending_group_syncs.clear();
        self.pending_edits_deletes.clear();
        self.unknown_group_held.clear();
        self.pending_envelopes.clear();
        self.early_packets.clear();
        self.early_handshakes.clear();
        self.group_failed_copies.clear();
        self.history_answered_at.clear();
        self.history_sent_bytes.clear();
        self.history_answered_by.clear();
        self.chunk_rate_limiter.clear();
        self.chunk_bytes_served.clear();
        self.recent_inbound_digests.clear();
        self.sibling_backfill_since.clear();
        self.sibling_push_from = None;
        self.sibling_refresh_at.clear();
        self.recently_acked.clear();
        self.outbound_acks.clear();
        self.ack_batches_inflight.clear();
        self.envelopes_inflight.clear();
        self.pairing_mailbox_subs.clear();
        self.pairing_reply_peer.clear();
        self.verified_device_adds.clear();
        self.active_downloads.clear();
        self.auto_resumed_downloads.clear();
        self.message_status.clear();
        self.last_handshake_redo.clear();
        self.undecryptable_from.clear();
        self.link_request_open_until = 0;
        self.link_request_nonce.clear();
        self.link_consent_peer = None;
        self.pending_link_nonce.clear();
        self.own_prekeys.clear();
        self.own_prekeys_loaded = false;
        self.peer_prekeys.clear();
        self.id0_inits.clear();
        self.outstanding_history_requests.clear();
        self.sibling_fetch_open.clear();
        self.history_fetch_pages.clear();
        self.handshake_failure_notified.clear();
        // The server state and the root archive key must be cleared too. Otherwise a revoked device keeps acting as a registered server client for as long as the process lives.
        self.servers.clear();
        self.server_rt.clear();
        self.server_inflight.clear();
        self.server_cursors.clear();
        self.server_unknown_mailboxes.clear();
        self.server_unknown_streak.clear();
        self.server_archive_queue.clear();
        self.server_blob_uploads.clear();
        self.server_deposited.clear();
        self.server_deposit_locations.clear();
        self.schedule_armed.clear();
        self.anon_conns.clear();
        self.enrol_conns.clear();
        self.deposit_backoff.clear();
        self.inbound_servers_due = None;
        self.lazy_deposits.clear();
        self.unproven_fails.clear();
        self.deferred_incoming.clear();
        self.download_request_ids.clear();

        // The device-revoke cleanup clears the memory side too, including the following. Two of them are direct KEY MATERIAL:
        // * `pending_secret_bundle`: the block with the device's RAW private keys (it may be waiting to be handed to Kotlin). Leaving it in memory on a remotely
        //   revoked device is what the delete must prevent.
        // * `skipped_key_encryption_key`: the key that decrypts ratchet states, skipped message keys, file keys and the server archive queue. Like `history_key`,
        //   it is cleared.
        // The rest leaked identity and contact pairing data: which fingerprint we saw at which network address, from whom and when we received a handshake, and which
        // contacts we were waiting on alerts for.
        {
            // Wiped, not only dropped: these are the raw device secrets and
            // the keys that open everything stored.
            use zeroize::Zeroize;
            self.pending_secret_bundle.zeroize();
            self.skipped_key_encryption_key.zeroize();
            self.history_key.zeroize();
            self.archive_root_key.zeroize();
        }
        self.history_key = None;
        self.archive_root_key = None;
        zeroize::Zeroize::zeroize(&mut self.pending_secret_bundle);
        self.pending_secret_bundle = None;
        self.skipped_key_encryption_key = None;
        // The gate shuts with the key: sessions made before a new
        // key is installed would not be stored.
        self.ratchets_loaded = false;
        self.peer_onion_addr.clear();
        self.pending_device_alerts.clear();
        self.last_identity_exchange_reply.clear();
        self.recent_handshake_sigs.clear();
        self.device_to_peer_id.clear();
        self.peer_id_to_addr.clear();
        self.device_last_addr.clear();
        self.device_onion_addr.clear();
        self.reconnect_backoff.clear();
        self.fast_reconnect_fps.clear();
        self.keepalive_state.clear();
        self.peer_went_offline_at.clear();
        self.scheduled_retry_at.clear();
        self.message_rate_limiter.clear();
        self.server_mail_rate = (0, 0);
        self.unknown_peer_rate = (0, 0);
        self.bulk_health.clear();
        self.extra_conns.clear();
        self.bulk_dials.clear();
        self.deferred_swarm_events.clear();
        self.attachment_events.clear();
        self.blocked_identities.clear();
        self.deleted_identities.clear();
        self.own_mailbox_topic_fp = None;
        self.pending_link_target = None;
        self.pending_link_started_at = 0;
    }
}
