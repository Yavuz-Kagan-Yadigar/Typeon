//! Scheduled messages, held by the recipient device's server until due.
//!
//! The ratchet rotates every few minutes and keeps one old receive chain, so a packet made now could not be read a
//! day later. For each target device the sender instead makes a random key, sends it now over the ratchet
//! (`MessageContent::ScheduledKey`, retried like a text), and deposits the content sealed with that key
//! (`NetworkEnvelope::Capsule`) in the device's session mailbox with `Deposit.not_before_ms`. The server keeps it out
//! of the mailbox until then. The device opens it with the key and takes the content as if the sender had sent it at
//! that time. The sender's own device does not need to be on at the due time.
//!
//! Text only. A copy goes to each device of the contact (or of every group member) and to this device's siblings
//! (as a `SiblingEcho`). A device that lists no inbound server cannot get one.

use super::*;
use rand::RngCore;
use zeroize::Zeroize;

/// Kept this long after the due time: keys (a copy from a second server opens and is dropped as a repeat) and the
/// sender's deposit rows (a deposit that did not go through is tried again until then).
const SCHEDULED_KEEP_MS: u64 = 7 * 24 * 3600 * 1000;

/// Keys one sender device may have waiting here. Bounds what a contact can make this device store.
const MAX_SCHEDULED_KEYS_PER_PEER: i64 = 64;

/// Earliest due time accepted: a scheduled message due sooner is just a message.
pub(crate) const MIN_SCHEDULE_AHEAD_MS: u64 = 60_000;

impl P2PCore {
    /// Schedules a 1:1 text for `deliver_at_ms` (wall-clock ms). Returns the bubble id; the archive row has status
    /// "scheduled" and `sent_at_ms` = the due time.
    pub(crate) fn schedule_message(&mut self, peer_fp: String, text: String, deliver_at_ms: u64) -> Result<String, String> {
        let peer_identity = self.known_remote_devices.get(&peer_fp).map(|d| d.identity_id.clone()).ok_or("Unknown contact")?;
        if self.deleted_identities.contains(&peer_identity) {
            return Err("This contact deleted their account".to_string());
        }
        self.check_schedule_time(deliver_at_ms)?;
        let conv_id = uuid::Uuid::new_v4().to_string();
        let content = MessageContent::Text {
            group_id: None, text: text.clone(), group_message_local_id: Some(conv_id.clone()), sent_at_ms: deliver_at_ms,
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        };
        // The contact's device that the chat is keyed by takes the bubble id as its packet id (as `send_message`); the others get their own.
        let mut targets: Vec<(String, String, MessageContent)> = Vec::new();
        for fp in self.fanout_targets(&peer_fp) {
            let copy_id = if fp == peer_fp { conv_id.clone() } else { uuid::Uuid::new_v4().to_string() };
            targets.push((fp, copy_id, content.clone()));
        }
        let echo = MessageContent::SiblingEcho {
            conversation_identity_id: Some(peer_identity),
            group_id: None,
            body: SiblingEchoBody::Text {
                message_id: conv_id.clone(), text: text.clone(), sent_at_ms: deliver_at_ms,
                reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, expire_secs: None,
            },
        };
        self.archive_message_exp(&peer_fp, "sent", text.as_bytes(), Some(&conv_id), Some("scheduled"), None, None, deliver_at_ms, None)?;
        self.finish_schedule(&conv_id, None, &peer_fp, targets, echo, deliver_at_ms)?;
        Ok(conv_id)
    }

    /// Group counterpart of `schedule_message`.
    pub(crate) fn schedule_group_message(&mut self, group_id: String, text: String, deliver_at_ms: u64) -> Result<String, String> {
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
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        };
        let mut targets: Vec<(String, String, MessageContent)> = Vec::new();
        for member in group.other_members(&own_identity_id) {
            if self.deleted_identities.contains(&member) {
                continue;
            }
            for fp in self.active_devices_for_identity(&member) {
                targets.push((fp, uuid::Uuid::new_v4().to_string(), content.clone()));
            }
        }
        let echo = MessageContent::SiblingEcho {
            conversation_identity_id: None,
            group_id: Some(group_id.clone()),
            body: SiblingEchoBody::Text {
                message_id: local_id.clone(), text: text.clone(), sent_at_ms: deliver_at_ms,
                reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, expire_secs: None,
            },
        };
        self.archive_group_message_exp(&group_id, &own_identity_id, "sent", text.as_bytes(), Some(&local_id), None, None, None, deliver_at_ms, None, None)
            .map_err(|e| format!("Could not save message: {}", e))?;
        self.finish_schedule(&local_id, Some(&group_id), "", targets, echo, deliver_at_ms)?;
        Ok(local_id)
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

    /// Common tail of `schedule_message` / `schedule_group_message`: the archive row is written. Makes the capsules
    /// (one per target device, with a sibling echo for each of my other devices), sends the keys and deposits. A target
    /// device without an inbound server is left out; when that leaves no contact device, the row goes and it fails.
    fn finish_schedule(
        &mut self,
        bubble_id: &str,
        group_id: Option<&str>,
        chat_fp: &str,
        mut targets: Vec<(String, String, MessageContent)>,
        echo: MessageContent,
        deliver_at_ms: u64,
    ) -> Result<(), String> {
        // The archive clamps a send time to now; the bubble sits at its due time.
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "UPDATE messages SET sent_at_ms = ?1 WHERE message_id = ?2 AND direction = 'sent' AND status = 'scheduled'",
                params![deliver_at_ms as i64, bubble_id],
            );
        }
        let has_server = |core: &P2PCore, fp: &str| core.peer_inbound_servers(fp).map_or(false, |s| !s.is_empty()) && core.ratchets.contains_key(fp);
        targets.retain(|(fp, _, _)| has_server(self, fp));
        if targets.is_empty() {
            self.drop_scheduled_row(bubble_id, group_id);
            return Err("This contact has no server, so a message cannot wait there. Scheduled messages need the recipient to use a server.".to_string());
        }
        for fp in self.sibling_active_devices() {
            if has_server(self, &fp) {
                targets.push((fp, uuid::Uuid::new_v4().to_string(), echo.clone()));
            }
        }
        let enc_key = self.skipped_key_encryption_key.ok_or("Storage keys not loaded yet")?;
        for (fp, copy_id, content) in targets {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            let capsule_id = uuid::Uuid::new_v4().to_string();
            let body = server_seal::seal_capsule(&key, &capsule_id, &ciborium_bytes(&content)?)?;
            let envelope = NetworkEnvelope::Capsule(packet::Capsule { capsule_id: capsule_id.clone(), message_id: bubble_id.to_string(), body });
            let (enc, nonce) = seal_with(&enc_key, &key).ok_or("Key encryption failed")?;
            if let Some(conn) = &self.db {
                conn.execute(
                    "INSERT INTO scheduled_out (capsule_id, bubble_id, group_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, deposited)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)",
                    params![capsule_id, bubble_id, group_id, chat_fp, fp, copy_id, ciborium_bytes(&envelope)?, enc, nonce.to_vec(), deliver_at_ms as i64],
                ).map_err(|e| e.to_string())?;
            }
            let notice = MessageContent::ScheduledKey { capsule_id, key: key.to_vec(), message_id: copy_id, deliver_at_ms };
            key.zeroize();
            if let Err(e) = self.send_message_content(fp.clone(), &notice, None) {
                warn!("Scheduled message key could not be sent ({}): {}", crate::log_id(&fp), e);
            }
        }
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
        let now = current_time_ms();
        let rows: Vec<(String, String, Vec<u8>, Vec<u8>, Vec<u8>, i64)> = match &self.db {
            Some(conn) => {
                let _ = conn.execute("DELETE FROM scheduled_out WHERE deliver_at < ?1", params![now.saturating_sub(SCHEDULED_KEEP_MS) as i64]);
                let Ok(mut st) = conn.prepare("SELECT capsule_id, target_fp, envelope, enc_key, nonce, deliver_at FROM scheduled_out WHERE deposited = 0") else { return };
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default()
            }
            None => return,
        };
        for (capsule_id, target_fp, envelope, enc, nonce, deliver_at) in rows {
            if self.capsule_in_flight(&capsule_id) {
                continue;
            }
            let Ok(envelope) = NetworkEnvelope::from_cbor(&envelope) else { continue };
            let Some(mut key) = open_with(&enc_key, &enc, &nonce) else { continue };
            self.deposit_capsule(&target_fp, &key, &envelope, deliver_at.max(0) as u64);
            key.zeroize();
        }
    }

    /// Bubble ids of my scheduled messages not due yet.
    pub(crate) fn scheduled_bubbles(&self) -> Vec<String> {
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut st) = conn.prepare("SELECT DISTINCT bubble_id FROM scheduled_out WHERE deliver_at > ?1") else { return Vec::new() };
        st.query_map(params![current_time_ms() as i64], |r| r.get(0)).map(|rows| rows.flatten().collect()).unwrap_or_default()
    }

    /// The server took a capsule (`Deposited`): no more tries.
    pub(crate) fn note_capsule_deposited(&mut self, capsule_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("UPDATE scheduled_out SET deposited = 1 WHERE capsule_id = ?1", params![capsule_id]);
        }
    }

    /// Cancels a scheduled message not due yet: the server copies are withdrawn, every target drops its key (so a copy
    /// the server releases anyway never opens) and the row goes. `false` when there is nothing to cancel.
    pub(crate) fn cancel_scheduled(&mut self, bubble_id: &str) -> bool {
        let now = current_time_ms() as i64;
        let rows: Vec<(String, String, Option<String>, String)> = match &self.db {
            Some(conn) => {
                let Ok(mut st) = conn.prepare("SELECT capsule_id, target_fp, group_id, chat_fp FROM scheduled_out WHERE bubble_id = ?1 AND deliver_at > ?2") else { return false };
                st.query_map(params![bubble_id, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .map(|rows| rows.flatten().collect())
                    .unwrap_or_default()
            }
            None => return false,
        };
        let Some((_, _, group_id, chat_fp)) = rows.first().cloned() else { return false };
        self.cancel_server_deposit(bubble_id);
        for (capsule_id, target_fp, _, _) in &rows {
            let notice = MessageContent::ScheduledCancel { capsule_id: capsule_id.clone() };
            if let Err(e) = self.send_message_content(target_fp.clone(), &notice, None) {
                warn!("Scheduled message cancel could not be sent ({}): {}", crate::log_id(target_fp), e);
            }
        }
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM scheduled_out WHERE bubble_id = ?1", params![bubble_id]);
        }
        self.apply_delete_to_archive(group_id.as_deref(), &chat_fp, bubble_id);
        self.drop_scheduled_row(bubble_id, group_id.as_deref());
        true
    }

    /// A `ScheduledKey` from `peer_fp` (authenticated by the ratchet): kept until the capsule comes.
    pub(crate) fn store_capsule_key(&mut self, peer_fp: &str, capsule_id: &str, key: &[u8], message_id: &str, deliver_at_ms: u64) {
        let Some(enc_key) = self.skipped_key_encryption_key else { return };
        let now = current_time_ms();
        if key.len() != 32 || capsule_id.len() > 64 || message_id.is_empty() || message_id.len() > 128
            || deliver_at_ms > now + server_proto::MAX_SCHEDULE_AHEAD_MS + 24 * 3600 * 1000
        {
            warn!("Scheduled message key refused ({})", crate::log_id(peer_fp));
            return;
        }
        let Some(conn) = &self.db else { return };
        let _ = conn.execute("DELETE FROM scheduled_keys WHERE deliver_at < ?1", params![now.saturating_sub(SCHEDULED_KEEP_MS) as i64]);
        let held: i64 = conn
            .query_row("SELECT COUNT(*) FROM scheduled_keys WHERE peer_fp = ?1", params![peer_fp], |r| r.get(0))
            .unwrap_or(i64::MAX);
        if held >= MAX_SCHEDULED_KEYS_PER_PEER {
            warn!("Too many scheduled messages waiting from {}, key dropped", crate::log_id(peer_fp));
            return;
        }
        let Some((enc, nonce)) = seal_with(&enc_key, key) else { return };
        // OR IGNORE: a repeat of the notice must not move the key to another sender or id.
        let _ = conn.execute(
            "INSERT OR IGNORE INTO scheduled_keys (capsule_id, peer_fp, message_id, enc_key, nonce, deliver_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![capsule_id, peer_fp, message_id, enc, nonce.to_vec(), deliver_at_ms as i64],
        );
    }

    pub(crate) fn drop_capsule_key(&mut self, peer_fp: &str, capsule_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM scheduled_keys WHERE capsule_id = ?1 AND peer_fp = ?2", params![capsule_id, peer_fp]);
        }
    }

    /// Every capsule key from `peer_fp`, to open a server item its session's root keys do not open.
    pub(crate) fn capsule_keys_for(&self, peer_fp: &str) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
        let (Some(enc_key), Some(conn)) = (self.skipped_key_encryption_key, &self.db) else { return Vec::new() };
        let Ok(mut st) = conn.prepare("SELECT enc_key, nonce FROM scheduled_keys WHERE peer_fp = ?1") else { return Vec::new() };
        st.query_map(params![peer_fp], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map(|rows| rows.flatten().filter_map(|(enc, nonce)| open_with(&enc_key, &enc, &nonce).map(zeroize::Zeroizing::new)).collect())
            .unwrap_or_default()
    }

    /// A capsule, from the server or anywhere: opened with the key its sender sent ahead, and taken as that sender's
    /// message. Sender and id come from the key's record. No key yet: an error, so the server item is held and fetched
    /// again (the key may still be on its way).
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
        let key = zeroize::Zeroizing::new(open_with(&enc_key, &enc, &nonce).ok_or("Scheduled message key unreadable")?);
        let raw = server_seal::open_capsule(&key, &capsule.capsule_id, &capsule.body)?;
        let mut content = MessageContent::from_cbor(&raw).map_err(|e| e.to_string())?;
        let allowed = matches!(&content, MessageContent::Text { .. } | MessageContent::SiblingEcho { body: SiblingEchoBody::Text { .. }, .. });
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
    /// delivered, as `apply_incoming_ack` does for a text. `None`: not a scheduled copy.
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
        let changed = self.db.as_ref().map_or(false, |c| c.execute(
            // The row was written at scheduling time; once out, it sits (and shows its time) at the due time.
            "UPDATE messages SET status = 'delivered', timestamp = COALESCE(sent_at_ms, timestamp)
             WHERE message_id = ?1 AND direction = 'sent' AND status != 'delivered'",
            params![bubble_id],
        ).map_or(false, |n| n > 0));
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
