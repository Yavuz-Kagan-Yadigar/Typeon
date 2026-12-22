//! `receive_message` and the dispatch of decrypted content.

use super::*;
use crate::pairing::{IntroConsentRecord, IntroIncomingRecord, IntroOutRecord, IntroRequestRecord};

/// An introduction expiry the peer set past one TTL (+1 h clock skew): the
/// stored record would outlive the lazy prune (`prune_intro_states`) forever.
fn intro_expiry_too_far(expires_at_ms: u64) -> bool {
    expires_at_ms > current_time_ms().saturating_add(crate::pairing::INTRO_TTL_MS + 60 * 60 * 1000)
}

/// Rollback for a decrypt whose persist failed. A packet whose header carries no rotation
/// ciphertext cannot rotate (rotation needs the announcement), so the common path takes the
/// cheap `RecvSnapshot` (see ratchet.rs: no clone of the own/peer KEM keys or the skipped map).
/// A packet carrying one may rotate by applying it — that mutates root/chains/peer keys — so
/// it keeps the full clone, taken only for those packets.
enum RecvRollback {
    Full(DeviceRatchetState),
    Cheap(ratchet::RecvSnapshot),
}

impl P2PCore {

    /// The send time as the author sent it, before clamping (see the live call site).
    /// A file offer has no send time of its own: the header's (AEAD-bound) is the order key.
    pub(crate) fn signed_sent_at_of(content: &MessageContent, header_sent_at_ms: u64) -> u64 {
        match content {
            MessageContent::Text { sent_at_ms, .. } => *sent_at_ms,
            MessageContent::FileOffer { .. } | MessageContent::SiblingEcho { .. } => header_sent_at_ms,
            _ => 0,
        }
    }

    /// `carrier`: `carrier_is_sender` for this packet, worked out by the caller. The packet has no signature, so its header is
    /// only a claim until it decrypts: `Some(false)` is dropped before any ratchet work, an unproven direct carrier (`None`)
    /// gets a few failed decrypts per window, and only a proven one (`Some(true)`) can count toward a session reset.
    pub(crate) fn receive_message(&mut self, source: Option<PeerId>, packet: &MessagePacket, carrier: Option<bool>) -> Result<String, String> {
        let sender = self.known_remote_devices.get(&packet.header.sender_device_fingerprint).cloned()
            .ok_or_else(|| format!("Unknown sender device {}", crate::log_id(&packet.header.sender_device_fingerprint)))?;
        // Same sender-identity check as in `process_handshake_init`.
        if !sender.is_active {
            self.answer_revoked_sibling(&sender.device_fingerprint, source);
            return Err("Sender device has been revoked".to_string());
        }

        // Decryption (below) only proves that the `sender` DEVICE's session made this packet. It does not prove that `sender_identity_id` in
        // the header belongs to that device. The device-to-identity link is recorded at pairing (TOFU, `DeviceRecord.identity_id`). If the header value
        // is not checked against it, a paired device could write another person's identity_id and impersonate that person in group messages
        // (see the group_message arm), or redirect a `ProfileUpdate` to another contact and overwrite that contact's avatar (see the
        // ProfileUpdate arm, which trusted this field through `identity_to_contact`). A mismatch rejects the whole packet.
        if packet.header.sender_identity_id != sender.identity_id {
            return Err("sender_identity_id does not match the sender device's stored identity".to_string());
        }
        // No packet signature (deniability): the ratchet AEAD below, with the raw header as associated data, is the sender
        // authentication. A packet that does not open was not made by this session, whatever its header says.
        // Before it: a forged packet costs a state clone and, with a forged rotation or a far message number, KEM decaps and
        // skip-ahead steps. A carrier proven to be someone else is dropped here. Server item: Ok, so the server copy goes
        // (fetching it again cannot change the mailbox it came from). Direct: Err, so the dedup forgets it soon.
        if carrier == Some(false) {
            if source.is_some() {
                return Err("Packet from a carrier that is not its sender device, not decrypted".to_string());
            }
            return Ok(serde_json::json!({"type": "noop"}).to_string());
        }
        if carrier.is_none() {
            if let Some(pid) = source {
                if self.unproven_fails_blocked(&pid) {
                    return Err("Too many undecryptable packets from this carrier, not decrypted".to_string());
                }
            }
        }

        // Ratchet rotation sync: if the sender triggered a DH/KEM rotation with this message (`rotation_kyber_ciphertext` is set),
        // call `apply_rotation` to derive the same new keys on our side. If empty (normal message, no rotation), nothing is done.
        // `ratchet_pubkey` is sent with every message but only changes on rotation, so ignoring it otherwise is safe.
        // The ratchet applies the rotation only if the packet then decrypts on the new chain (see `decrypt` in ratchet.rs). The header is
        // not bound to the recipient: if a rotated packet sent to B were replayed to C, applying the rotation first would break C's session.
        // The state is written at once when the packet's rotation was applied.
        let rotated;
        // Rollback copy: if the advanced state cannot be saved, memory goes
        // back to it and the packet fails (no archive, no Ack), so the
        // sender's retry decrypts again instead of being lost. Cheap snapshot
        // unless the packet carries a rotation ciphertext (see `RecvRollback`).
        let mut rollback: Option<RecvRollback>;
        let decrypted = {
            let state = self.ratchets.get_mut(&packet.header.sender_device_fingerprint)
                .ok_or("No ratchet session for sender")?;
            rollback = Some(if packet.header.rotation_kyber_ciphertext.is_some() {
                RecvRollback::Full(state.clone())
            } else {
                RecvRollback::Cheap(state.snapshot_recv())
            });
            let new_peer_keys = packet.header.rotation_kyber_ciphertext.as_ref()
                .and_then(|_| RatchetPublicKeys::from_bytes(&packet.header.ratchet_pubkey).ok());
            let rotation = new_peer_keys.as_ref().zip(packet.header.rotation_kyber_ciphertext.as_deref());
            let result = state.decrypt(&packet.ciphertext, packet.header.message_number, rotation, current_time_ms(), packet.header.raw());
            rotated = result.as_ref().map_or(false, |(_, changes)| changes.rotated);
            result
        };
        if rotated {
            // The previous root key is kept, because the sender may still send on it. It is dropped at the next rotation.
            // Skipped keys of the old chain move into the state (`old_recv`). New keys derived by this decryption are written to the table
            // below. State first: the table rows are written only once the state holding them is on disk.
            // The decrypted payload joins the same synced transaction: from here on the
            // packet is durable even if the process dies before dispatch below. The later
            // receive persist re-inserts the same row (`INSERT OR IGNORE`).
            let inbox = decrypted.as_ref().ok().map(|(payload, _)| {
                (packet.header.sender_device_fingerprint.as_str(), packet.header.sender_identity_id.as_str(),
                 packet.header.message_id.as_str(), source, packet.header.sent_at_ms, payload.as_slice())
            });
            if !self.persist_ratchet_state_replacing_skipped_with_inbox(&packet.header.sender_device_fingerprint, inbox) {
                if let Some(RecvRollback::Full(s)) = rollback.take() {
                    self.ratchets.insert(packet.header.sender_device_fingerprint.clone(), s);
                } else {
                    // Unreachable: a rotation needs the ciphertext, which selects `Full`
                    // above. Kept loud rather than silently wrong.
                    warn!("Rotated packet persist failed without a full rollback snapshot (peer={})", crate::log_id(&packet.header.sender_device_fingerprint));
                }
                return Err("Ratchet state could not be saved".to_string());
            }
            // The rotated state is on disk now: a later failure must not roll
            // memory back behind it.
            rollback = None;
            // Pending packets encrypted under the old chain are resent at once on the fresh chain, except the one this packet answers:
            // that one is closed below, and resending it would make the peer answer it a second time.
            let answered = decrypted.as_ref().ok().and_then(|(p, _)| answered_pending_id(p.as_slice()));
            let prev = self.regen_skip_id.clone();
            if answered.is_some() {
                self.regen_skip_id = answered;
            }
            self.regen_pending_for_peer(&packet.header.sender_device_fingerprint);
            self.regen_skip_id = prev;
        }
        let (payload_bytes, skipped_changes) = match decrypted {
            Ok(v) => v,
            Err(e) => {
                // Observed on two phones: an ack deadlock. Repeated `Message N not found in skipped-key cache (already decrypted, or evicted)`
                // errors in both directions for minutes. The loop: the SAME envelope arrives twice (normal here, since the direct path and the server
                // both carry it). The first copy is decrypted, archived and acked. The second copy arrives after
                // the chain has moved on and the skipped key for that message number is already consumed, so it cannot be decrypted. Without
                // decryption, `message_id` cannot be read, so the packet cannot be deduplicated, so no Ack is sent. The sender keeps retrying the
                // same envelope, which never decrypts, so the state stays locked. The lock only breaks when `MAX_UNCONFIRMED_AGE_MS` (~25 min)
                // passes and `regen_content` produces a fresh ciphertext. Both phones spent those 25 minutes on signature checks and radio traffic.
                // Breaking the lock does not need decryption. `MessagePacketHeader` travels in clear and carries `message_id`. It is NOT
                // authenticated here (no signature, and the AEAD failed), so anyone could name an id: the only effect is an Ack, rate-limited
                // in `reack_if_already_handled`, for a message the archive really holds from that device.
                // Deliberately narrow: an Ack is sent only when the archive really holds the message. If the key was truly lost (cache overflow
                // or rotation), the message is not in the archive, no Ack is sent, and the existing behaviour (retry with fresh encryption after
                // 25 min) stays. An undelivered message is never acked by mistake.
                if self.reack_if_already_handled(source, &packet.header) {
                    info!(
                        "Undecryptable packet already processed (id={}) — duplicate delivery (Ack re-sent only on a direct copy)",
                        packet.header.message_id
                    );
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // A number already consumed on the current chain is an old or
                // duplicate packet (e.g. resent after an app restart, when
                // `recently_acked` is empty again), not a sign of diverged sessions.
                // Nor is a packet made before this session was set up or last
                // rotated (`sent_at_ms`, a claim until it decrypts): a captured old packet,
                // replayed three times, made us drop the live session, again
                // every two minutes.
                // Only when the carrier is proven to be the sender: the header is unauthenticated, and a stranger (or a contact replaying
                // a packet it got) could otherwise reset our session with any device by sending it garbage under that device's name.
                if carrier.is_none() {
                    if let Some(pid) = source {
                        self.note_unproven_fail(pid);
                    }
                }
                let session_since = self.ratchets.get(&packet.header.sender_device_fingerprint).map_or(0, |s| s.last_rotation);
                if carrier == Some(true) && !matches!(e, ratchet::RatchetError::KeyNotFound(_)) && packet.header.sent_at_ms >= session_since {
                    self.note_undecryptable(&packet.header.sender_device_fingerprint);
                }
                // A spent key and no record of the packet: it was taken once without an Ack (or lost in a crash before it was stored).
                // The sender re-encrypts it on request; it ignores ids it no longer holds. A packet older than any retry is not asked for.
                // Proven carrier only: the header is a claim, and each request is a packet sent (the sender's own copies come
                // from its PeerId or its session mailbox, both proven, and a replayed early packet keeps the flag it was buffered with).
                if carrier == Some(true) && matches!(e, ratchet::RatchetError::KeyNotFound(_))
                    && current_time_ms().saturating_sub(packet.header.sent_at_ms) < TEXT_RETRY_GIVE_UP_MS
                {
                    self.ask_resend(&packet.header.sender_device_fingerprint, &packet.header.message_id);
                }
                return Err(e.to_string());
            }
        };
        // The connection is mapped only now. A packet that decrypts proves who WROTE it, not who DELIVERED it. Any contact holding an old
        // packet of this device could replay it to get its own PeerId mapped here, then take our direct sends to the device and fake AckBatch
        // receipts. A replayed or cross-addressed packet never decrypts.
        self.record_peer_id_if_known(source, &packet.header.sender_device_fingerprint);
        self.undecryptable_from.remove(&packet.header.sender_device_fingerprint);
        let state = self.ratchets.get_mut(&packet.header.sender_device_fingerprint)
            .ok_or("No ratchet session for sender")?;
        // If we triggered the rotation (`pending_rotation_ct`, ratchet.rs), a packet that decrypts on the NEW chain from the peer proves the
        // peer applied the rotation, so the announcement does not need to be added to every packet. A packet of the chain before the rotation
        // (`old_chain`) proves nothing: the peer sent it before it knew.
        // The peer has left the chain the last rotation replaced: keep only the keys of its packets still missing there.
        if !skipped_changes.old_chain {
            state.close_old_recv(packet.header.prev_chain_length);
        }
        if !skipped_changes.old_chain && state.pending_rotation_ct.take().is_some() {
            info!(
                "Rotation applied by peer (peer={}) — stopping announcement repeats",
                crate::log_id(&packet.header.sender_device_fingerprint)
            );
        }
        // Write skipped-key changes to disk (encrypted with the Keystore). Before the ratchet state: a crash in between must not leave the
        // advanced counter on disk without the keys it skipped.
        // `decrypt` advances ck_recv/recv_message_number on every call, so keep the disk copy current. If the write fails, memory is rolled
        // back and the packet fails: the retry must still find the key it needs. One transaction: up to 1000 new keys were one
        // autocommit insert each.
        let fp = packet.header.sender_device_fingerprint.clone();
        // The decrypted payload is written to the durable inbox in this same
        // synced transaction as the ratchet state (and the skipped keys): either
        // both are on disk or neither is, and dispatch (below) runs only after
        // the commit. A crash after the commit replays the inbox row on the
        // next start instead of losing a packet whose key is spent.
        let inbox_row = (
            packet.header.sender_device_fingerprint.as_str(),
            packet.header.sender_identity_id.as_str(),
            packet.header.message_id.as_str(),
            source,
            packet.header.sent_at_ms,
            payload_bytes.as_slice(),
        );
        let saved = if skipped_changes.added.is_empty() {
            // Durable: the receive counter this packet spent is synced before
            // dispatch archives anything, together with the inbox row above.
            self.in_synced_transaction(true, |core| {
                core.persist_ratchet_state(&fp, true)
                    && core.insert_durable_inbox(inbox_row.0, inbox_row.1, inbox_row.2, inbox_row.3, inbox_row.4, inbox_row.5)
            })
        } else {
            self.in_synced_transaction(true, |core| {
                for (msg_num, key) in &skipped_changes.added {
                    if let Err(e) = core.persist_skipped_key(&fp, *msg_num, key) {
                        error!("Could not write skipped key to disk: {}", e);
                        return false;
                    }
                }
                core.persist_ratchet_state(&fp, true)
                    && core.insert_durable_inbox(inbox_row.0, inbox_row.1, inbox_row.2, inbox_row.3, inbox_row.4, inbox_row.5)
            })
        };
        if !saved {
            match rollback.take() {
                Some(RecvRollback::Full(s)) => {
                    self.ratchets.insert(packet.header.sender_device_fingerprint.clone(), s);
                }
                Some(RecvRollback::Cheap(snap)) => {
                    if let Some(state) = self.ratchets.get_mut(&packet.header.sender_device_fingerprint) {
                        state.restore_recv(snap, &skipped_changes);
                    }
                }
                None => {}
            }
            return Err("Ratchet state could not be saved".to_string());
        }
        drop(rollback);
        // Used keys go only after the state that no longer needs them is on disk.
        for msg_num in &skipped_changes.used {
            self.delete_persisted_skipped_key(&packet.header.sender_device_fingerprint, *msg_num);
        }
        // Only now: for a stale device this resends its parked rows, and any
        // send before the state above was on disk could be rolled back to
        // the rollback snapshot, reusing the message keys it spent.
        self.touch_device_seen(&packet.header.sender_device_fingerprint);

        let peer_fp = packet.header.sender_device_fingerprint.clone();
        let sender_identity_id = packet.header.sender_identity_id.clone();
        let message_id = packet.header.message_id.clone();
        // Parsed only after the ratchet is on disk. A variant this version
        // does not know is acked: a retry can never parse either.
        let content: MessageContent = match MessageContent::from_cbor(payload_bytes.as_slice()) {
            Ok(c) => c,
            Err(e) => {
                warn!("Could not parse packet content (id={}): {}", message_id, e);
                // Permanent: a retry can never parse either. The inbox row (written
                // above, before the parse) is dropped so replay does not retry it.
                self.delete_durable_inbox(&peer_fp, &message_id);
                self.send_ack(&peer_fp, &message_id);
                return Ok(serde_json::json!({"type": "noop"}).to_string());
            }
        };
        let mut content = content;
        // The send time as the author sent it, before clamping.
        // A file offer has no send time of its own: the header's (AEAD-bound) is the order key of its bubble.
        let signed_sent_at_ms = Self::signed_sent_at_of(&content, packet.header.sent_at_ms);
        clamp_received_times(&mut content, current_time_ms());
        // The ratchet state and the inbox row are durable now (same transaction,
        // above); dispatch has not archived yet. A crash in between replays the
        // inbox row on the next start (`replay_durable_inbox` in poll.rs) instead
        // of spending the key with nothing stored. The row is deleted only after
        // dispatch succeeds; a dispatch error keeps it for replay and also asks
        // the sender for a fresh copy (`ask_resend`, the pre-inbox fallback,
        // still useful when replay poisons out). Replay after a crash between
        // a successful dispatch and this delete re-runs dispatch: the archive
        // writes are `INSERT OR IGNORE` and the Text/group arms dedup on the
        // message id before writing, so it does not double-archive.
        let ask_fp = peer_fp.clone();
        let ask_id = message_id.clone();
        let result = self.dispatch_received_content(source, peer_fp, sender_identity_id, message_id, content, signed_sent_at_ms);
        if result.is_err() {
            self.ask_resend(&ask_fp, &ask_id);
        } else {
            self.delete_durable_inbox(&ask_fp, &ask_id);
        }
        result
    }

    /// The decrypted content of a received packet, acted on. Content for a
    /// group we do not hold yet (its GroupUpdate may still be on the way) is
    /// held in memory (`unknown_group_held`) instead of being archived, and
    /// goes through here again, membership checked, once the group is known.
    pub(crate) fn dispatch_received_content(&mut self, source: Option<PeerId>, peer_fp: String, sender_identity_id: String, message_id: String, content: MessageContent, signed_sent_at_ms: u64) -> Result<String, String> {
        let held_gid = match &content {
            MessageContent::Text { group_id: Some(g), .. }
            | MessageContent::FileOffer { group_id: Some(g), .. }
            | MessageContent::Reaction { group_id: Some(g), .. } => Some(g.clone()),
            _ => None,
        };
        if let Some(gid) = held_gid.filter(|g| !self.groups.contains_key(g)) {
            if is_group_id(&gid) && !self.group_removed_locally(&gid) {
                // No Ack: dropped here (cap, age, restart), the sender's retry
                // brings it again.
                let now = current_time_ms();
                self.unknown_group_held.retain(|_, b| {
                    b.retain(|e| now.saturating_sub(e.0) <= UNKNOWN_GROUP_HOLD_TTL_MS);
                    !b.is_empty()
                });
                let room = self.unknown_group_held.contains_key(&gid) || self.unknown_group_held.len() < UNKNOWN_GROUP_HOLD_GROUPS;
                let buf = self.unknown_group_held.get(&gid);
                let dup = buf.map_or(false, |b| b.iter().any(|e| e.4 == message_id));
                let full = buf.map_or(false, |b| b.len() >= UNKNOWN_GROUP_HOLD_PER_GROUP);
                // Per sender and in bytes too, as `buffer_edit_or_delete`: one
                // contact with invented group ids held all slots and up to
                // ~1 GiB of text.
                let held_bytes = |c: &MessageContent| match c {
                    MessageContent::Text { text, .. } => text.len(),
                    MessageContent::FileOffer { preview_jpeg, caption, .. } => preview_jpeg.as_ref().map_or(0, |p| p.len()) + caption.len(),
                    _ => 0,
                };
                let all = self.unknown_group_held.values().flatten();
                let sender_full = all.clone().filter(|e| e.2 == peer_fp).count() >= UNKNOWN_GROUP_HOLD_PER_GROUP;
                let bytes_full = all.map(|e| held_bytes(&e.5)).sum::<usize>() + held_bytes(&content) > 16 * 1024 * 1024;
                if room && !dup && !full && !sender_full && !bytes_full {
                    self.unknown_group_held.entry(gid).or_default()
                        .push((now, source, peer_fp, sender_identity_id, message_id, content, signed_sent_at_ms));
                }
            } else if is_group_id(&gid) {
                // A group removed here: final until a GroupUpdate adds us
                // again. Acked, as for a contact removed here, or the sender
                // retried it for 7 days.
                self.send_ack(&peer_fp, &message_id);
            }
            return Ok(serde_json::json!({"type": "noop"}).to_string());
        }
        let result = self.dispatch_received_content_inner(source, peer_fp, sender_identity_id, message_id, content, signed_sent_at_ms);
        self.replay_unknown_group_held();
        result
    }

    /// See `MessageContent::ResendRequest`: `message_id` from `peer_fp` was decrypted but not taken, so its key is spent and a
    /// byte-identical retry cannot decrypt again. Fire-and-forget, like an Ack.
    /// Failed decrypts from a direct carrier not yet tied to the device it names (`carrier_is_sender` = `None`): after
    /// `UNPROVEN_FAIL_MAX` in `UNPROVEN_FAIL_WINDOW_MS`, its packets are dropped before decrypt until the window ends.
    /// Checked on access, no timer. A real sender is proven after its first good packet (`record_peer_id_if_known`).
    pub(crate) fn unproven_fails_blocked(&self, pid: &PeerId) -> bool {
        self.unproven_fails.get(pid).map_or(false, |(since, n)| {
            *n >= UNPROVEN_FAIL_MAX && current_time_ms().saturating_sub(*since) < UNPROVEN_FAIL_WINDOW_MS
        })
    }

    pub(crate) fn note_unproven_fail(&mut self, pid: PeerId) {
        let now = current_time_ms();
        if self.unproven_fails.len() >= UNPROVEN_FAIL_PEERS && !self.unproven_fails.contains_key(&pid) {
            self.unproven_fails.retain(|_, (since, _)| now.saturating_sub(*since) < UNPROVEN_FAIL_WINDOW_MS);
            // Full of live entries (many throw-away PeerIds): the new one is not tracked. Clearing the map would also
            // unblock the PeerIds already over the limit. Per-PeerId limits cannot stop a Sybil flood anyway.
            if self.unproven_fails.len() >= UNPROVEN_FAIL_PEERS {
                return;
            }
        }
        let e = self.unproven_fails.entry(pid).or_insert((now, 0));
        if now.saturating_sub(e.0) >= UNPROVEN_FAIL_WINDOW_MS {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
    }

    pub(crate) fn ask_resend(&mut self, peer_fp: &str, message_id: &str) {
        // Throttle per (peer identity, message): the sender retries a packet
        // until its retry limit, and each retry used to cost a fresh packet
        // here, ping-ponging until that limit. Same window/cap pattern as
        // the DeviceAddNotice resend_asked site below.
        let now = mono_ms();
        let identity = self.identity_id_for_device(peer_fp).unwrap_or_else(|| peer_fp.to_string());
        let key = format!("{}:{}", identity, message_id);
        if self.resend_asked.get(&key).map_or(false, |at| now.saturating_sub(*at) < 3_600_000) {
            return;
        }
        if self.resend_asked.len() >= 256 {
            self.resend_asked.retain(|_, at| now.saturating_sub(*at) < 3_600_000);
        }
        self.resend_asked.insert(key, now);
        let content = MessageContent::ResendRequest { target_message_id: message_id.to_string() };
        if let Err(e) = self.send_message_content(peer_fp.to_string(), &content, None) {
            warn!("Resend request could not be sent: {}", e);
        }
    }

    /// Replays the held content of every group that is known now (see
    /// `dispatch_received_content`). Each entry is checked like a live one:
    /// a sender that is not a member is refused.
    pub(crate) fn replay_unknown_group_held(&mut self) {
        let ready: Vec<String> = self.unknown_group_held.keys().filter(|g| self.groups.contains_key(*g)).cloned().collect();
        for gid in ready {
            let Some(buf) = self.unknown_group_held.remove(&gid) else { continue };
            for (_, source, peer_fp, sender_identity_id, message_id, content, signed_sent_at_ms) in buf {
                match self.dispatch_received_content(source, peer_fp, sender_identity_id, message_id, content, signed_sent_at_ms) {
                    Ok(event) => self.attachment_events.push(event),
                    Err(e) => warn!("Could not process held group packet (group={}): {}", gid, e),
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // Introductions (see pairing.rs). Each handler returns the poll event;
    // the arm has already sent the Ack.
    // ---------------------------------------------------------------

    fn handle_introduction_request(&mut self, peer_fp: &str, sender_identity_id: &str,
                                   intro_id: String, b_identity_id: String, b_name: String,
                                   b_reach: Vec<String>, expires_at_ms: u64,
                                   sig_ed: Vec<u8>, sig_pq: Vec<u8>) -> serde_json::Value {
        let noop = || serde_json::json!({"type": "noop"});
        let my_id = match self.my_identity_id() { Some(id) => id, None => return noop() };
        // Only an existing contact may introduce.
        if !self.identity_to_contact.contains_key(sender_identity_id) || sender_identity_id == my_id {
            return noop();
        }
        if expires_at_ms <= current_time_ms() || !is_fingerprint_hex(&b_identity_id) || intro_expiry_too_far(expires_at_ms) {
            return noop();
        }
        let input = packet::intro_request_signing_input(&intro_id, &b_identity_id, &b_name, &b_reach, expires_at_ms as i64);
        if self.verify_intro_with_peer(peer_fp, &input, &sig_ed, &sig_pq).is_err() {
            warn!("IntroductionRequest signature invalid, ignored");
            return noop();
        }
        if !self.intro_rate_allow(sender_identity_id) {
            warn!("IntroductionRequest over the daily cap for this introducer, dropped");
            return noop();
        }
        let key = format!("intro_pending:{}", intro_id);
        if self.intro_meta_get::<IntroRequestRecord>(&key).is_some() {
            return noop();
        }
        let from_name = self.identity_to_contact.get(sender_identity_id)
            .and_then(|cid| self.contacts.get(cid))
            .map(|c| c.display_name.clone()).unwrap_or_default();
        let rec = IntroRequestRecord {
            intro_id: intro_id.clone(),
            a_identity_id: sender_identity_id.to_string(),
            a_device_fp: peer_fp.to_string(),
            b_identity_id: b_identity_id.clone(),
            b_name: b_name.clone(),
            b_reach,
            expires_at_ms,
            created_at_ms: current_time_ms(),
        };
        self.intro_meta_put(&key, &rec);
        serde_json::json!({
            "type": "introduction_request", "intro_id": intro_id,
            "from_identity_id": sender_identity_id, "from_name": from_name,
            "b_name": b_name, "b_identity_id": b_identity_id,
            "expires_at_ms": expires_at_ms,
        })
    }

    fn handle_introduction_consent(&mut self, peer_fp: &str, sender_identity_id: &str,
                                   intro_id: String, c_identity_id: String, c_name: String,
                                   c_reach: Vec<String>, drop_box_id: String, drop_deposit_secret: Vec<u8>,
                                   c_eph_x25519_pub: Vec<u8>, c_avatar: Option<Vec<u8>>, expires_at_ms: u64,
                                   sig_ed: Vec<u8>, sig_pq: Vec<u8>) -> serde_json::Value {
        let noop = || serde_json::json!({"type": "noop"});
        if sender_identity_id != c_identity_id || expires_at_ms <= current_time_ms() || intro_expiry_too_far(expires_at_ms) {
            return noop();
        }
        let input = packet::intro_consent_signing_input(&intro_id, &c_identity_id, &c_name, &c_reach, &drop_box_id, &drop_deposit_secret, &c_eph_x25519_pub, c_avatar.as_deref(), expires_at_ms as i64);
        if self.verify_intro_with_peer(peer_fp, &input, &sig_ed, &sig_pq).is_err() {
            warn!("IntroductionConsent signature invalid, ignored");
            return noop();
        }
        // A consent answers an IntroductionRequest WE sent: without the
        // outstanding `intro_out` record it is unsolicited junk (and storing
        // it would let any known device grow app_meta without bound, one
        // record per invented intro id). The record is written before the
        // request goes out can be answered (same core lock), so a legitimate
        // reply always finds it.
        let Some(out) = self.intro_meta_get::<IntroOutRecord>(&format!("intro_out:{}", intro_id)) else {
            return noop();
        };
        if out.c_identity_id != c_identity_id {
            return noop();
        }
        let b_identity_id = out.b_identity_id;
        self.intro_meta_put(&format!("intro_consent:{}", intro_id), &IntroConsentRecord {
            intro_id: intro_id.clone(),
            c_avatar,
            b_identity_id,
            c_identity_id: c_identity_id.clone(),
            c_name: c_name.clone(),
            c_reach,
            drop_box_id,
            drop_deposit_secret,
            c_eph_x25519_pub,
            expires_at_ms,
            created_at_ms: current_time_ms(),
            sig_ed,
            sig_pq,
        });
        // Forward to B at once: no frontend consumes the poll event below
        // to trigger delivery, so it must happen here. A failure leaves
        // the stored record for `deliver_pending_introduction_consents`.
        if let Err(e) = self.deliver_introduction_to_b(&intro_id) {
            warn!("Introduction consent stored but not yet delivered to B: {}", e);
        }
        serde_json::json!({
            "type": "introduction_consent", "intro_id": intro_id,
            "c_name": c_name, "c_identity_id": c_identity_id,
        })
    }

    fn handle_introduction(&mut self, peer_fp: &str, sender_identity_id: &str,
                           intro_id: String, c_identity_id: String, c_name: String,
                           c_reach: Vec<String>, drop_box_id: String, drop_deposit_secret: Vec<u8>,
                           c_eph_x25519_pub: Vec<u8>, c_avatar: Option<Vec<u8>>, expires_at_ms: u64,
                           c_sig_ed: Vec<u8>, c_sig_pq: Vec<u8>,
                           introducer_identity_id: String) -> serde_json::Value {
        let noop = || serde_json::json!({"type": "noop"});
        let _ = peer_fp;
        // Only a known introducer contact may deliver an introduction. C's
        // signature cannot be checked yet (B has no C keys); it is verified
        // after C's IdentityExchange lands (verify_pending_introductions_for).
        if !self.identity_to_contact.contains_key(&introducer_identity_id)
            || introducer_identity_id != sender_identity_id
            || expires_at_ms <= current_time_ms()
            || intro_expiry_too_far(expires_at_ms)
            || !is_fingerprint_hex(&c_identity_id)
        {
            return noop();
        }
        let key = format!("intro_incoming:{}", intro_id);
        // Handled already (declined, verified, failed): a second copy (the
        // introducer's sibling delivering the same synced consent) must not
        // bring the row back.
        if self.intro_meta_get::<IntroIncomingRecord>(&key).is_some()
            || self.meta_str(&format!("intro_deleted:{}", key)).is_some()
        {
            return noop();
        }
        // No signature can be checked yet, so the daily cap is the bound on
        // stored pending introductions (and UI events) per introducer.
        if !self.intro_rate_allow_incoming(&introducer_identity_id) {
            warn!("Introduction over the daily cap for this introducer, dropped");
            return noop();
        }
        self.prune_intro_states();
        self.intro_meta_put(&key, &IntroIncomingRecord {
            intro_id: intro_id.clone(),
            c_avatar,
            introducer_identity_id: introducer_identity_id.clone(),
            c_identity_id: c_identity_id.clone(),
            c_name: c_name.clone(),
            c_reach,
            drop_box_id,
            drop_deposit_secret,
            c_eph_x25519_pub,
            expires_at_ms,
            created_at_ms: current_time_ms(),
            c_sig_ed,
            c_sig_pq,
            accepted_at_ms: 0,
            verified: false,
        });
        let from_name = self.identity_to_contact.get(&introducer_identity_id)
            .and_then(|cid| self.contacts.get(cid))
            .map(|c| c.display_name.clone()).unwrap_or_default();
        serde_json::json!({
            "type": "introduction_incoming", "intro_id": intro_id,
            "from_identity_id": introducer_identity_id, "from_name": from_name,
            "c_name": c_name, "c_identity_id": c_identity_id,
            "expires_at_ms": expires_at_ms,
        })
    }

    fn handle_introduction_decline(&mut self, peer_fp: &str, sender_identity_id: &str,
                                   intro_id: String, sig_ed: Vec<u8>, sig_pq: Vec<u8>) -> serde_json::Value {
        let noop = || serde_json::json!({"type": "noop"});
        let input = packet::intro_decline_signing_input(&intro_id);
        if self.verify_intro_with_peer(peer_fp, &input, &sig_ed, &sig_pq).is_err() {
            warn!("IntroductionDecline signature invalid, ignored");
            return noop();
        }
        // A decline answers our outstanding request: without the `intro_out`
        // record it is junk, and recording every invented id would grow
        // app_meta without bound.
        // Only C, the contact the request went to, may decline it.
        if self.intro_meta_get::<IntroOutRecord>(&format!("intro_out:{}", intro_id))
            .map_or(true, |o| o.c_identity_id != sender_identity_id)
        {
            return noop();
        }
        self.meta_put(&format!("intro_declined:{}", intro_id), &current_time_ms().to_string());
        if let Some(mut rec) = self.intro_meta_get::<IntroOutRecord>(&format!("intro_out:{}", intro_id)) {
            rec.declined_at_ms = current_time_ms();
            self.intro_meta_put(&format!("intro_out:{}", intro_id), &rec);
        }
        serde_json::json!({"type": "introduction_declined", "intro_id": intro_id})
    }

    pub(crate) fn dispatch_received_content_inner(&mut self, source: Option<PeerId>, peer_fp: String, sender_identity_id: String, message_id: String, content: MessageContent, signed_sent_at_ms: u64) -> Result<String, String> {
        // Multi-device: the sender may have several devices. The local chat/archive key is merged under that person's stable canonical device
        // (see `canonical_peer_key`). Replies such as ACK/Seen still go to the real sender `peer_fp` (over the ratchet with that device). Only the
        // local archive key and the "peer" field sent to the UI are canonicalised. For single-device contacts `chat_key == peer_fp` (no change).
        let chat_key = self.canonical_peer_key(&peer_fp);
        // A call-only group carries calls and its own membership updates only:
        // anything else in it (text, files, reactions, whiteboard...) is
        // acknowledged, so the sender stops resending it, and dropped.
        let in_group = match &content {
            MessageContent::Text { group_id: Some(g), .. }
            | MessageContent::Reaction { group_id: Some(g), .. }
            | MessageContent::Edit { group_id: Some(g), .. }
            | MessageContent::Delete { group_id: Some(g), .. }
            | MessageContent::HistorySyncRequest { group_id: Some(g), .. }
            | MessageContent::HistorySyncResponse { group_id: Some(g), .. }
            | MessageContent::FileOffer { group_id: Some(g), .. }
            | MessageContent::TypingIndicator { group_id: Some(g), .. }
            | MessageContent::ReadStateSync { group_id: Some(g), .. }
            | MessageContent::SiblingEcho { group_id: Some(g), .. }
            | MessageContent::SiblingHistoryRequest { group_id: Some(g), .. }
            | MessageContent::WbOps { group_id: Some(g), .. }
            | MessageContent::WbDigest { group_id: Some(g), .. }
            | MessageContent::WbPageRequest { group_id: Some(g), .. }
            | MessageContent::WbPage { group_id: Some(g), .. } => Some(g),
            _ => None,
        };
        if in_group.map_or(false, |g| self.groups.get(g).map_or(false, |g| g.hidden)) {
            self.send_ack(&peer_fp, &message_id);
            return Ok(serde_json::json!({"type": "noop"}).to_string());
        }
        // The stored `sent_at_ms` is clamped to our clock. With our clock behind
        // the sender's, a read boundary built from it stays below their newest
        // messages; `sync_read_state` uses this unclamped maximum (sender clock).
        let raw_floor_key = match &content {
            // A group this device holds only: any other id would leave one meta row per made-up group.
            MessageContent::Text { group_id: Some(g), .. } | MessageContent::FileOffer { group_id: Some(g), .. } => {
                self.groups.contains_key(g).then(|| format!("rsr:{}:{}", g, sender_identity_id))
            }
            MessageContent::Text { group_id: None, .. } | MessageContent::FileOffer { group_id: None, .. } => Some(format!("rsr:{}", sender_identity_id)),
            _ => None,
        };
        if let Some(k) = raw_floor_key {
            // A day ahead at most: a peer cannot push the boundary arbitrarily far.
            let raw = signed_sent_at_ms.min(current_time_ms() + 24 * 3600 * 1000);
            if raw > self.meta_u64(&k) {
                self.meta_put(&k, &raw.to_string());
            }
        }

        // Every line that `pollNetwork` returns to the Kotlin side is a JSON event tagged `{"type":...}`, not plain text (see
        // P2PService/ChatActivity). This carries edit/delete through the same String channel (without changing the JNI signature) and tells
        // the UI WHICH peer a message belongs to. Without it, with several chats open, each incoming message would go to
        // whichever ChatActivity was open, not to the right one.
        let event = match content {
            MessageContent::Text { group_id: None, text, group_message_local_id, sent_at_ms, reply_to_message_id, reply_to_preview, expire_secs, .. } => {
                let expire_secs = packet::disappear_secs(expire_secs);
                // Multi-device: a STABLE conversation id. `group_message_local_id` if present (the SAME in all fan-out copies from the sender),
                // otherwise (older sender) the id in the packet header. Archive, UI, edit, delete and seen all use this. ACK uses the packet's
                // OWN `message_id` (per-device delivery).
                let display_id = group_message_local_id.clone().unwrap_or_else(|| message_id.clone());
                // Double archive: the SAME logical message can arrive twice. The `regen_content` refresh sends a FRESH (decryptable) ciphertext
                // with the SAME id after a lost Ack, and the persistent queue resends after a restart. This arm dedups on the id,
                // so a repeat does not make a second archive row. Ack is still sent: that is
                // the only way the sender's retry stops.
                info!("Text received: id={} source={}", display_id.chars().take(8).collect::<String>(), if source.is_some() { "p2p" } else { "server" });
                if self.message_exists_in_chat(&display_id, None, &chat_key) {
                    self.ack_text_packet(&peer_fp, &message_id, Some(&display_id));
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // The id is already used in another 1:1 chat: the row could not be stored, so it is neither stored nor acked.
                if self.one_to_one_id_taken_elsewhere(&display_id, &sender_identity_id) {
                    warn!("1:1 message id already used in another chat, not stored: {}", crate::log_id(&display_id));
                    // Permanent reject: a retry can never be stored, so Ack (Reaction pattern) instead of retrying for days.
                    self.send_ack(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // See the same note in send_message_content. Each device keeps its own history encrypted locally, regardless of node mode.
                // The Ack is sent only if the archive write was made PERMANENT. Otherwise (a transient failure such as a full disk or DB error)
                // the sender would be told "received, no retry" while the message is stored nowhere. Without an Ack, the sender's
                // `awaiting_confirmation` mechanism (see its docs) retries automatically.
                let archived_at = current_time_ms() as i64;
                match self.archive_message_exp(&chat_key, "received", text.as_bytes(), Some(&display_id), None, reply_to_message_id.as_deref(), reply_to_preview.as_deref(), sent_at_ms, expire_secs) {
                    Ok(()) => {
                        self.note_sibling_push(archived_at);
                        self.ack_text_packet(&peer_fp, &message_id, Some(&display_id));
                        // See `pending_edits_deletes`. If an Edit/Delete for this message arrived BEFORE the Text (messages can arrive out of order),
                        // apply it now.
                        self.replay_buffered_edits_deletes(&display_id);
                    }
                    Err(e) => {
                        // No event either: the UI would show a message that is
                        // gone on reload, and show it again when the retry lands.
                        error!("Could not archive message, Ack deferred (sender will retry): {}", e);
                        self.ask_resend(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                }
                // `sent_at_ms` is the send time on the SENDER's device. The receiving side can show both the local receive time and the real send
                // time, e.g. "10:42 (sent at: 10:41)" (see ChatActivity/SimpleChatAdapter). 0 = old or unknown version; the Kotlin side then skips
                // the bracketed display (see the `sent_at_ms` note in packet.rs).
                // Reply field (WhatsApp-style): see the `MessageContent::Text.reply_to_message_id` docs in packet.rs. The live event carries it
                // too, so an open screen draws the message correctly at once, without waiting for an archive write or reload.
                serde_json::json!({
                    "type": "message", "peer": chat_key, "message_id": display_id, "text": text, "sent_at_ms": sent_at_ms,
                    "reply_to_message_id": reply_to_message_id, "reply_to_preview": reply_to_preview,
                    "expire_secs": expire_secs, "expire_at_ms": expire_secs.map(|s| first_expiry("received", s))
                })
            }
            MessageContent::Text { group_id: Some(gid), text, group_message_local_id, sent_at_ms, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, mentions, expire_secs } => {
                let expire_secs = packet::disappear_secs(expire_secs);
                // Group integration: this is one pairwise fan-out copy of a group message. It carries `group_id` AND the sender's `identity_id`
                // (required in a group, unlike 1:1, since several people are in it), so GroupChatActivity can route it to the right chat.
                // `group_message_local_id` is the id Kotlin must send back when marking a message "seen" (see Seen). `message_id` means nothing to
                // the sender (see packet.rs). Only this shared id is common across the N copies.
                // `group_message_local_id` is the same across all N copies, so it is the archive id instead of `message_id`, and the "seen" match
                // after a reload still works.
                // Same dedup as the 1:1 Text arm: `group_message_local_id` is stable across fan-out copies and repeats, so it
                // is the dedup key. Without it (older sender) no dedup is possible. Ack is still sent.
                // See `sender_may_post_to_group`. A removed member (or someone with no link to the group) could get a message this far: it went
                // into the archive and looked like a legitimate group message. No Ack is sent here: a member that is legitimately added will have
                // its retry accepted once the `GroupUpdate` reaches us.
                if !self.sender_may_post_to_group(&gid, &sender_identity_id) {
                    warn!(
                        "Group message REJECTED: sender is not a member of this group (group={}, sender={})",
                        gid, crate::log_id(&sender_identity_id)
                    );
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // The id must carry the sender's author tag (`group_msg_tag`):
                // then no other member can hold it, and a row already under
                // it is this sender's own copy (a duplicate).
                if !group_message_local_id.as_deref().map_or(false, |id| group_msg_id_bound(&gid, &sender_identity_id, id)) {
                    warn!(
                        "Group message refused: id not bound to its author (group={}, sender={})",
                        gid, crate::log_id(&sender_identity_id)
                    );
                    // Permanent reject: Ack (Reaction pattern); only the non-member reject above keeps ask_resend.
                    self.send_ack(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                let (reply_to_message_id, reply_to_preview, reply_to_sender_identity_id) =
                    if group_reply_bound(&gid, reply_to_message_id.as_deref(), reply_to_sender_identity_id.as_deref()) {
                        (reply_to_message_id, reply_to_preview, reply_to_sender_identity_id)
                    } else {
                        (None, None, None)
                    };
                let already_archived = group_message_local_id.as_deref()
                    .map(|id| self.message_exists_in_chat(id, Some(gid.as_str()), ""))
                    .unwrap_or(false);
                if already_archived {
                    // The author's own copy (its pairwise session): a copy another member relayed earlier is verified now. Its
                    // text and its edited/deleted flags (the relayer's word) are replaced. No live event: an open chat shows the
                    // change at its next load.
                    if let Some(mid) = group_message_local_id.as_deref() {
                        self.verify_group_row(&gid, mid, Some((&text, false)));
                    }
                    self.ack_text_packet(&peer_fp, &message_id, group_message_local_id.as_deref());
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                let archived_at = current_time_ms() as i64;
                let archived_ok = self.archive_group_message_exp(&gid, &sender_identity_id, "received", text.as_bytes(), group_message_local_id.as_deref(), reply_to_message_id.as_deref(), reply_to_preview.as_deref(), reply_to_sender_identity_id.as_deref(), sent_at_ms, None, expire_secs).is_ok();
                if archived_ok {
                    self.note_sibling_push(archived_at);
                }
                let mentions_me = self.group_mentions_me(&gid, &sender_identity_id, mentions);
                if archived_ok && mentions_me {
                    if let (Some(conn), Some(mid)) = (&self.db, group_message_local_id.as_deref()) {
                        let _ = conn.execute("UPDATE messages SET mentions_me = 1 WHERE group_id = ?1 AND message_id = ?2", params![gid, mid]);
                    }
                }
                // Group text messages get an Ack too, the SAME mechanism as everything else (see `needs_delivery_confirmation`).
                // Without it, the sender's `awaiting_confirmation` retry loop could never fire for groups, and a member briefly
                // unreachable (sleep, background, a short NAT or network change) would lose messages silently.
                // The Ack is sent only if the archive write was made permanent (see the same note in the 1:1 Text arm). Otherwise the sender's
                // retry carries on.
                if archived_ok {
                    self.ack_text_packet(&peer_fp, &message_id, group_message_local_id.as_deref());
                    // See `pending_edits_deletes`. If an Edit/Delete for this group Text arrived BEFORE it, apply it now. In a group context
                    // `target_message_id` is the `group_message_local_id` (see the edit_group_message/delete_group_message note). Without it (older
                    // sender) nothing could have been buffered, so this is skipped.
                    if let Some(local_id) = &group_message_local_id {
                        self.replay_buffered_edits_deletes(local_id);
                    }
                } else {
                    error!("Could not archive group message, Ack deferred (sender will retry)");
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                serde_json::json!({
                    "type": "group_message", "group_id": gid, "peer": peer_fp,
                    "sender_identity_id": sender_identity_id,
                    "message_id": message_id, "text": text,
                    "group_message_local_id": group_message_local_id,
                    "sent_at_ms": sent_at_ms,
                    "reply_to_message_id": reply_to_message_id, "reply_to_preview": reply_to_preview,
                    "reply_to_sender_identity_id": reply_to_sender_identity_id,
                    "mentions_me": mentions_me,
                    "expire_secs": expire_secs, "expire_at_ms": expire_secs.map(|s| first_expiry("received", s))
                })
            }
            MessageContent::Edit { target_message_id, new_text, group_id, edited_at_ms } => {
                // Messages can arrive out of order, so an Edit can arrive before the Text it targets. The target row is then absent from the archive, which is not the same as belonging to someone else. Such an Edit is buffered (see `pending_edits_deletes`). Otherwise `message_owned_by_sender` would find no target, reject the packet permanently, and the Text would never get the edit.
                if self.edit_target_in_chat(&target_message_id, group_id.as_deref(), &peer_fp) {
                    self.apply_edit_or_delete_content(&peer_fp, &sender_identity_id, &message_id,
                        MessageContent::Edit { target_message_id, new_text, group_id, edited_at_ms })
                } else {
                    self.buffer_edit_or_delete(&target_message_id, &peer_fp, &sender_identity_id, &message_id,
                        MessageContent::Edit { target_message_id: target_message_id.clone(), new_text, group_id, edited_at_ms });
                    serde_json::json!({"type": "noop"})
                }
            }
            MessageContent::Delete { target_message_id, group_id } => {
                // See the Edit arm above.
                if self.edit_target_in_chat(&target_message_id, group_id.as_deref(), &peer_fp) {
                    self.apply_edit_or_delete_content(&peer_fp, &sender_identity_id, &message_id,
                        MessageContent::Delete { target_message_id, group_id })
                } else {
                    self.buffer_edit_or_delete(&target_message_id, &peer_fp, &sender_identity_id, &message_id,
                        MessageContent::Delete { target_message_id: target_message_id.clone(), group_id });
                    serde_json::json!({"type": "noop"})
                }
            }
            MessageContent::Reaction { target_message_id, emoji, group_id, reacted_at_ms } => {
                // `Reaction` is in `needs_delivery_confirmation`: the sender retries it for 7 days until acked. It is acked once written or
                // rejected for good. It is NOT acked when the write failed (the retry brings it back), nor from a non-member of a known group (as
                // with group Text: a member we do not know of yet is taken once its GroupUpdate arrives).
                // See `sender_may_post_to_group`. Same gap as group Text/FileOffer; reactions are archived too (reactions table).
                if let Some(gid) = &group_id {
                    if !self.sender_may_post_to_group(gid, &sender_identity_id) {
                        warn!(
                            "Group reaction REJECTED: sender is not a member of this group (group={}, sender={})",
                            gid, crate::log_id(&sender_identity_id)
                        );
                        self.ask_resend(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                }
                // The target must be a message of the chat the reaction names:
                // `group_id: None` skipped the membership check above, and any
                // contact could react on a group message whose id it knew.
                if emoji.len() > 64 || !self.reaction_fits_chat(&target_message_id, group_id.as_deref(), &sender_identity_id) {
                    warn!("Reaction REJECTED: target not in this chat or emoji too long (sender={})", crate::log_id(&sender_identity_id));
                    self.send_ack(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                if !self.apply_reaction(&target_message_id, &sender_identity_id, &emoji, reacted_at_ms) {
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                self.send_ack(&peer_fp, &message_id);
                self.requeue_archive_row(group_id.as_deref(), &chat_key, &target_message_id);
                let summary = self.reactions_summary(&target_message_id);
                match &group_id {
                    Some(gid) => serde_json::json!({
                        "type": "reaction", "group_id": gid,
                        "message_id": target_message_id, "reactions": summary
                    }),
                    None => serde_json::json!({
                        "type": "reaction", "peer": chat_key,
                        "message_id": target_message_id, "reactions": summary
                    }),
                }
            }
            MessageContent::HistorySyncRequest { limit, before_timestamp, group_id, after_timestamp, have } => {
                // `load_message_history`/`load_group_message_history` return an empty list when `history_key` was never loaded or the archive is empty, so no separate `node_mode_enabled` check is needed. This is a control packet, not a user message, so it is not written to our archive (archive_plaintext: None, see send_message_content).
                // The `limit` in the request comes from the other side. Row count and total text bytes are capped, so the reply stays under the 1 MB envelope cap (`MAX_ENVELOPE_BYTES`). The cut-off part is fetched later with a paging request (before_timestamp).
                // Group history goes only to someone who is a member now. Otherwise anyone who knew the `group_id`, such as a removed member, could page through the history, including messages sent after their removal.
                if let Some(gid) = &group_id {
                    if !self.groups.get(gid).map_or(false, |g| g.is_member(&sender_identity_id)) {
                        warn!("Group history request REJECTED: sender is not a member (group={}, sender={})", gid, crate::log_id(&sender_identity_id));
                        // Ack: the request is in `needs_delivery_confirmation`, and no reply will come, otherwise the sender would retry for days.
                        self.send_ack(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                }
                // One answer per device per 2 s (a page is asked for by a
                // scroll). Each answer is up to 512 KiB, tracked and retried
                // until acknowledged: a few hundred requests from a peer that
                // never acks held hundreds of MB.
                // A shed request is NOT acked and does not restart the window:
                // the requester's retry gets the answer a little later.
                let now = current_time_ms();
                if self.history_answered_at.len() > 1000 {
                    self.history_answered_at.retain(|_, t| now.saturating_sub(*t) < 2_000);
                }
                // Two slots: one press may send two windows at once (`press_windows`).
                let slot = [peer_fp.clone(), format!("{}#2", peer_fp)].into_iter()
                    .find(|k| self.history_answered_at.get(k).map_or(true, |t| now.saturating_sub(*t) >= 2_000));
                let Some(slot) = slot else {
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                };
                // and at most HISTORY_SYNC_BYTES_PER_WINDOW of rows per
                // device per minute, shed the same way.
                const HISTORY_SYNC_WINDOW_MS: u64 = 60_000;
                const HISTORY_SYNC_BYTES_PER_WINDOW: usize = 2 * 1024 * 1024;
                if self.history_sent_bytes.len() > 1000 {
                    self.history_sent_bytes.retain(|_, (start, _)| now.saturating_sub(*start) < HISTORY_SYNC_WINDOW_MS);
                }
                if self.history_sent_bytes.get(&peer_fp).map_or(false, |(start, sent)| now.saturating_sub(*start) < HISTORY_SYNC_WINDOW_MS && *sent >= HISTORY_SYNC_BYTES_PER_WINDOW) {
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                self.history_answered_at.insert(slot.clone(), now);
                let limit = limit.min(HISTORY_SYNC_MAX_MESSAGES);
                // Our 1:1 archive is under the CANONICAL device key (see `canonical_peer_key` and the Text arm). A request from a
                // non-canonical device of the requester must also find the same chat history.
                // A "Fetch older history" press gets only rows sent in its window `[after, before)` that the requester does not hold (`have`). The chat-open sync
                // (no `before_timestamp`) is unchanged. A group member gets history from at most one day before it was added (its latest add,
                // `GroupMember.added_at`, our local time of that update), never older. Our own other devices get everything. A missing or zero
                // `added_at` counts as now.
                const GROUP_HISTORY_BEFORE_JOIN_MS: u64 = 24 * 60 * 60 * 1000;
                let history_floor: Option<u64> = group_id.as_ref().and_then(|gid| {
                    if self.my_identity_id().as_deref() == Some(sender_identity_id.as_str()) {
                        return None;
                    }
                    let added = self.groups.get(gid)
                        .and_then(|g| g.members.iter().find(|m| m.identity_id == sender_identity_id))
                        .map(|m| m.added_at)
                        .filter(|t| *t > 0)
                        .unwrap_or(now);
                    Some(added.saturating_sub(GROUP_HISTORY_BEFORE_JOIN_MS))
                });
                // A press window may run up to now (`press_windows`): any length, since the rows the requester holds
                // (`have`) are skipped by id before anything is decrypted, so one answer scans at most
                // `have.len() + limit + 1` ids. Without a start it is one window long.
                let window = before_timestamp.map(|b| {
                    let after = after_timestamp.unwrap_or(b.saturating_sub(HISTORY_FETCH_WINDOW_MS as i64));
                    (b, history_floor.map_or(after, |f| after.max(f as i64)))
                });
                let mut have = have;
                have.truncate(HISTORY_FETCH_HELD_MAX);
                have.sort_unstable();
                let (mut history, cut) = match (&group_id, window) {
                    (gid, Some((before, after))) => self.load_history_gap_page(&chat_key, gid.as_deref(), limit, before, after, &have),
                    (Some(gid), None) => (self.load_group_message_history_opt(gid, limit, None, false), false),
                    (None, None) => (self.load_message_history_opt(&chat_key, limit, None, false), false),
                };
                // Rows count as pre-join if we got them before the floor OR
                // their author sent them before it (a row we fetched late).
                if let Some(f) = history_floor {
                    history.retain(|m| m.timestamp >= f && (m.sent_at_ms == 0 || m.sent_at_ms >= f));
                }
                let loaded = history.len();
                // `history` is oldest first and the requester pages backwards
                // from the oldest row it gets, so the budget must cut the OLD
                // end: walk from the newest. The newest row is always sent, or
                // one oversized row would end the paging for good.
                let mut text_budget: usize = HISTORY_SYNC_MAX_TEXT_BYTES;
                let mut first = true;
                // Reactions: only the requester's and mine (the only ones it
                // takes), and they count toward the budget too.
                let own_id = self.my_identity_id().unwrap_or_default();
                let mut kept: Vec<(ArchivedMessage, Vec<(String, String, u64)>)> = history.into_iter().rev()
                    .map(|m| {
                        let r = m.message_id.as_deref().map(|id| self.reactions_of(id, [sender_identity_id.as_str(), own_id.as_str()])).unwrap_or_default();
                        (m, r)
                    })
                    .take_while(|(m, r)| {
                        let cost = m.text.len()
                            + r.iter().map(|(who, emoji, _)| who.len() + emoji.len() + 16).sum::<usize>();
                        let is_first = std::mem::take(&mut first);
                        if cost > text_budget && !is_first {
                            return false;
                        }
                        text_budget = text_budget.saturating_sub(cost);
                        true
                    })
                    .collect();
                kept.reverse();
                // Rows of the window were cut: the requester asks for the rest.
                // `cut`: the page stopped before the window's end; a page the filter emptied has no row to page from.
                let more = window.is_some() && !kept.is_empty() && (cut || kept.len() < loaded);
                let messages: Vec<SyncedMessage> = kept.into_iter()
                    .map(|(m, reactions)| SyncedMessage {
                        reactions,
                        direction: m.direction, text: m.text, timestamp: m.timestamp,
                        sender_identity_id: m.sender_identity_id, message_id: m.message_id,
                        sent_at_ms: m.sent_at_ms, is_deleted: m.is_deleted, is_edited: m.is_edited,
                    })
                    .collect();
                // `request_id` carries the REQUEST's own `message_id`, so the requester can match this reply to its `awaiting_confirmation` entry
                // and take it out of the retry queue (see packet.rs).
                let response = MessageContent::HistorySyncResponse {
                    request_id: message_id.clone(), messages, group_id: group_id.clone(), more,
                };
                if let Err(e) = self.send_message_content(peer_fp.clone(), &response, None) {
                    error!("HistorySyncResponse could not be sent: {}", e);
                    // nothing went out, the window is not used up.
                    self.history_answered_at.remove(&slot);
                } else {
                    let used = HISTORY_SYNC_MAX_TEXT_BYTES - text_budget;
                    let entry = self.history_sent_bytes.entry(peer_fp.clone()).or_insert((now, 0));
                    if now.saturating_sub(entry.0) >= HISTORY_SYNC_WINDOW_MS {
                        *entry = (now, 0);
                    }
                    entry.1 += used;
                }
                // No client handles this event, and none needs to: the other side asking for history is not something the user has to see.
                // Logged for diagnostics, and emitted to the stream as `noop`.
                info!("History sync requested (peer={}, group={:?})", crate::log_id(&peer_fp), group_id);
                serde_json::json!({"type": "noop"})
            }
            MessageContent::HistorySyncResponse { request_id, messages, group_id, more } => {
                // A group request is open to every member, but each answers once.
                let answered_before = self.history_answered_by.get(&request_id).is_some_and(|s| s.contains(&sender_identity_id));
                let solicited = !answered_before && match self.outstanding_history_requests.get(&request_id) {
                    Some((target_identity, req_group, _, _)) if *req_group == group_id => match &group_id {
                        Some(gid) => self.groups.get(gid).map_or(false, |g| g.is_member(&sender_identity_id)),
                        None => target_identity.as_deref() == Some(sender_identity_id.as_str()),
                    },
                    _ => false,
                };
                if !solicited {
                    // The Ack is still sent: otherwise the responder would retry for nothing.
                    self.send_ack(&peer_fp, &message_id);
                    // A member answering its own request again (it got a
                    // resent copy) is handled already, not unsolicited.
                    if answered_before {
                        debug!("HistorySyncResponse already taken from this member (peer={}, request_id={})", crate::log_id(&peer_fp), request_id);
                    } else {
                        warn!("Unsolicited HistorySyncResponse REJECTED (peer={}, request_id={})", crate::log_id(&peer_fp), request_id);
                    }
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // The request is closed and the response acked only AFTER the
                // rows are on disk (see the end of this arm): a failed write
                // leaves both open, the responder's retry is still solicited.
                // An archive write failure sets this.
                let mut write_failed = false;
                // No more rows than could be asked for. In 1:1 only the
                // peer's own messages: nothing proves who wrote a row, and
                // every row the peer marked "received" became a message WE
                // sent, backdated, on all our devices. Our own messages come
                // back from a sibling or from our server archive.
                let mut messages = messages;
                messages.truncate(HISTORY_SYNC_MAX_MESSAGES as usize);
                // reactions ride along; applied at the end, only on the rows
                // that passed the filters below (see `apply_synced_reactions`).
                let mut reactions: HashMap<String, Vec<(String, String, u64)>> = HashMap::new();
                for m in messages.iter_mut() {
                    if let Some(mid) = m.message_id.clone() {
                        let mut r = std::mem::take(&mut m.reactions);
                        r.truncate(64);
                        reactions.insert(mid, r);
                    }
                }
                let floor_key = group_id.clone().unwrap_or_else(|| sender_identity_id.clone());
                let press = self.filter_history_reply(&request_id, group_id.as_deref(), &sender_identity_id, &mut messages);
                // Send time of the oldest row written (a press lowers the floor to it).
                let mut oldest_written: Option<u64> = None;
                // `group_id` is the one we asked with (`solicited`); the page
                // kind comes from our request (`press`), never the
                // responder's word. A group answer went down the 1:1 arm
                // below: unfiltered, unsigned rows, archived into our 1:1
                // chat as sent by us.
                let mut event = if group_id.is_some() || press.is_some() {
                    // Infinite scroll: this is an OLDER PAGE reply. The usual "newer than the latest timestamp" threshold would work in the WRONG
                    // direction here (this paging deliberately fetches older messages), so a `message_id` existence check is used instead.
                    match &group_id {
                        Some(gid) => {
                            let own_identity_id = self.identity.as_ref().map(|i| i.identity_id.clone());
                            let merged: Vec<serde_json::Value> = messages.into_iter().filter_map(|mut m| {
                                // For "sent", the sender is the RESPONDER itself (already known from the packet header, `sender_identity_id`).
                                // For "received", the real sender is taken from the responder's own archive (see the SyncedMessage note in packet.rs).
                                let actual_sender = if m.direction == "sent" {
                                    Some(sender_identity_id.clone())
                                } else {
                                    m.sender_identity_id.clone()
                                };
                                let our_direction = if actual_sender == own_identity_id { "sent" } else { "received" };
                                // Rows carry no signature (deniability). A row the responder wrote itself came over its own session and is
                                // verified. Any other row is the responder's word: it is taken, marked "relayed by <responder>, unverified"
                                // (`relayed_by`), until the author's own copy arrives (`verify_group_row`).
                                let by_author = m.direction == "sent";
                                let author = actual_sender.clone().unwrap_or_default();
                                if m.is_deleted {
                                    m.text.clear();
                                }
                                // A row without an id cannot be deduped: it was
                                // never archived, but shown again on every page.
                                let Some(mid) = m.message_id.clone() else { return None };
                                // The id must carry its author's tag
                                // (`group_msg_tag`): no other member can then
                                // have taken it, so a row already under it is
                                // this author's and a duplicate.
                                if !group_msg_id_bound(gid, &author, &mid) {
                                    warn!("Group history row skipped: identity not bound to author (group={}, author={})", gid, crate::log_id(&author));
                                    return None;
                                }
                                // The author must be a member (the bound id alone is a
                                // public hash any member can mint for a non-member):
                                // otherwise a member injects rows under a non-member's
                                // (or a fabricated member's) identity.
                                if !self.groups.get(gid).map_or(false, |g| g.is_member(&author)) {
                                    warn!("Group history row skipped: author is not a member (group={}, author={})", gid, crate::log_id(&author));
                                    return None;
                                }
                                // Our own rows come from our devices and our server archive, never on another member's word.
                                if !by_author && our_direction == "sent" {
                                    warn!("Group history row skipped: another member relayed a row as ours (group={})", gid);
                                    return None;
                                }
                                let relayed_by = (!by_author).then(|| sender_identity_id.clone());
                                // A held row: a relayed copy never changes it. The author's own copy deletes it, or verifies a relayed copy
                                // (its text wins).
                                if self.message_exists_in_chat(&mid, Some(gid.as_str()), "") {
                                    if by_author {
                                        let local = self.group_row_text(gid, &mid);
                                        if m.is_deleted && local.as_ref().map_or(false, |(_, deleted, _)| !*deleted) {
                                            self.apply_delete_to_archive(Some(gid.as_str()), "", &mid);
                                        }
                                        self.verify_group_row(gid, &mid, (!m.is_deleted).then_some((m.text.as_str(), m.is_edited)));
                                    }
                                    let (text, deleted, edited) = self.group_row_text(gid, &mid)?;
                                    return Some(serde_json::json!({
                                        "direction": our_direction, "text": text, "timestamp": m.timestamp, "sent_at_ms": m.sent_at_ms,
                                        "sender_identity_id": actual_sender, "reactions": self.reactions_summary(&mid), "message_id": mid, "is_deleted": deleted, "is_edited": edited,
                                        "relayed_by": self.group_row_relayed_by(gid, &mid)
                                    }));
                                }
                                {
                                    // NOTE: `SyncedMessage` (see packet.rs) does not carry reply info. Messages that arrive via history
                                    // sync are archived without a reply preview (a known, accepted scope limit).
                                    // Not shown when it is not on disk: it would vanish on reload.
                                    if let Err(e) = self.archive_group_message(gid, &author, our_direction, m.text.as_bytes(), Some(&mid), None, None, None, m.sent_at_ms, relayed_by.as_deref()) {
                                        error!("Could not archive group history row: {}", e);
                                        write_failed = true;
                                        return None;
                                    }
                                    self.backdate_archived(Some(gid.as_str()), "", m.message_id.as_deref(), m.timestamp);
                                    let at = if m.sent_at_ms != 0 { m.sent_at_ms } else { m.timestamp };
                                    oldest_written = Some(oldest_written.map_or(at, |o| o.min(at)));
                                    // We do not have this row, so it is archived fresh. If the responder marked it deleted, we mark it deleted
                                    // too. Otherwise a deleted message comes back on this device (e.g. a newly added secondary device, or an old
                                    // page we never had) as if it had never been deleted.
                                    self.apply_synced_message_flags(Some(gid), "", &m);
                                }
                                Some(serde_json::json!({
                                    "direction": our_direction, "text": m.text, "timestamp": m.timestamp, "sent_at_ms": m.sent_at_ms,
                                    "sender_identity_id": actual_sender, "reactions": m.message_id.as_deref().map(|id| self.reactions_summary(id)).unwrap_or_default(), "message_id": m.message_id, "is_deleted": m.is_deleted, "is_edited": m.is_edited,
                                    "relayed_by": relayed_by
                                }))
                            }).collect();
                            serde_json::json!({"type": "older_group_history", "group_id": gid, "messages": merged})
                        }
                        None => {
                            let merged: Vec<serde_json::Value> = messages.into_iter().filter_map(|m| {
                                let our_direction = if m.direction == "sent" { "received" } else { "sent" };
                                // See the group arm: id-less rows are skipped.
                                let mid = m.message_id.as_deref()?;
                                if !self.message_exists_in_chat(mid, None, &chat_key) {
                                    // See the same note in archive_group_message above (SyncedMessage does not carry reply info yet).
                                    // Archive under the CANONICAL chat key (same as the live Text arm). If `peer_fp` is not
                                    // canonical, the rows landed in a separate chat the UI never reads.
                                    if let Err(e) = self.archive_message(&chat_key, our_direction, m.text.as_bytes(), Some(mid), None, None, None, m.sent_at_ms) {
                                        error!("Could not archive history row: {}", e);
                                        write_failed = true;
                                        return None;
                                    }
                                    self.backdate_archived(None, &chat_key, Some(mid), m.timestamp);
                                    self.mark_synced(&chat_key, Some(mid));
                                    let at = if m.sent_at_ms != 0 { m.sent_at_ms } else { m.timestamp };
                                    oldest_written = Some(oldest_written.map_or(at, |o| o.min(at)));
                                    // See the group arm above: mirror the responder's deleted flag on this first archive too.
                                    self.apply_synced_message_flags(None, &chat_key, &m);
                                }
                                Some(serde_json::json!({"direction": our_direction, "text": m.text, "timestamp": m.timestamp, "sent_at_ms": m.sent_at_ms, "reactions": m.message_id.as_deref().map(|id| self.reactions_summary(id)).unwrap_or_default(), "message_id": m.message_id, "is_deleted": m.is_deleted, "is_edited": m.is_edited, "via_sync": self.is_synced(&chat_key, m.message_id.as_deref())}))
                            }).collect();
                            serde_json::json!({"type": "older_history", "peer": chat_key, "messages": merged})
                        }
                    }
                } else {
                    // Chat-open sync. The `messages` direction came from the RESPONDER's point of view (the node
                    // holding the archive). It must be flipped for our screen: their "sent" is our "received", and their "received" is our "sent".
                    // Every device (node or not, see send_message_content and the live Text arm above) archives its own live traffic locally.
                    // Here, `latest_archived_timestamp` writes ONLY the messages we do NOT yet have (newer ones). Otherwise each chat open
                    // (sync is always attempted) would add the same rows again as duplicates.
                    // The threshold, the archive and the event all use the CANONICAL chat key (see the pagination arm's note).
                    let already_have_since = self.latest_archived_timestamp(&chat_key);
                    let flipped: Vec<serde_json::Value> = messages.into_iter().filter_map(|m| {
                        let our_direction = if m.direction == "sent" { "received" } else { "sent" };
                        // `message_id`, when present, is used both for dedup and for the permanent record, as in the pagination path
                        // (`before_timestamp.is_some()`), so a later sync can dedup these rows (see `message_exists_with_id`).
                        let already_exists = m.message_id.as_deref()
                            .map(|mid| self.message_exists_in_chat(mid, None, &chat_key))
                            .unwrap_or(false);
                        // The clock test is only for rows without an id. With an
                        // id, `already_exists` decides: the test dropped exactly
                        // the gap messages (older than our newest row).
                        let is_new = !already_exists
                            && (m.message_id.is_some() || already_have_since.map(|t| m.timestamp > t as u64).unwrap_or(true));
                        if is_new {
                            if let Err(e) = self.archive_message(&chat_key, our_direction, m.text.as_bytes(), m.message_id.as_deref(), None, None, None, m.sent_at_ms) {
                                error!("Could not archive history row: {}", e);
                                write_failed = true;
                                return None;
                            }
                            self.backdate_archived(None, &chat_key, m.message_id.as_deref(), m.timestamp);
                            self.mark_synced(&chat_key, m.message_id.as_deref());
                            // We do not have this row, so it is archived fresh. If the responder marked it deleted, it is marked deleted here too.
                            self.apply_synced_message_flags(None, &chat_key, &m);
                        }
                        Some(serde_json::json!({"direction": our_direction, "text": m.text, "timestamp": m.timestamp, "sent_at_ms": m.sent_at_ms, "reactions": m.message_id.as_deref().map(|id| self.reactions_summary(id)).unwrap_or_default(), "message_id": m.message_id, "is_deleted": m.is_deleted, "is_edited": m.is_edited, "via_sync": self.is_synced(&chat_key, m.message_id.as_deref())}))
                    }).collect();
                    serde_json::json!({"type": "history_sync", "peer": chat_key, "messages": flipped})
                };
                self.apply_synced_reactions(&mut event, &reactions, group_id.as_deref(), &sender_identity_id);
                if let Some(((_, after), oldest)) = press {
                    // The user fetched rows back: from the oldest one written
                    // on they are not "cleared" any more.
                    if let Some(o) = oldest_written {
                        self.lower_history_floor(&floor_key, o);
                    }
                    // The responder cut its page: ask it for the older rest of
                    // the window (`HISTORY_FETCH_MAX_PAGES`).
                    // `o + 1`: rows sent in the same ms as `o` may be the
                    // ones cut; rows asked for twice dedup by id. Not sent
                    // (budget out, or the budget was lost in a restart): the
                    // next press asks for the rest.
                    if let (true, Some(o), false) = (more, oldest, write_failed) {
                        if o > after {
                            let sent = self.take_fetch_page(&floor_key) && {
                                // The rows held now, the ones just written too.
                                let have = self.held_tags(&chat_key, group_id.as_deref(), o + 1, after, HISTORY_FETCH_HELD_MAX)
                                    .into_iter().map(|(t, _)| t).collect();
                                let content = MessageContent::HistorySyncRequest {
                                    limit: HISTORY_SYNC_MAX_MESSAGES, before_timestamp: Some(o + 1), group_id: group_id.clone(), after_timestamp: Some(after), have,
                                };
                                self.send_message_content(peer_fp.clone(), &content, None).is_ok()
                            };
                            if !sent { self.reopen_fetch_cursor(&floor_key, o as u64 + 1) }
                        }
                    }
                }
                if write_failed {
                    // No Ack: the responder retries; rows already written dedup by id.
                    return Ok(event.to_string());
                }
                self.awaiting_confirmation.remove(&request_id);
                self.remove_durable_retry(&request_id);
                // 1:1: one answer per request. The entry is removed, so the same peer cannot answer it again and again.
                // Group: the same request goes to every member, so it stays
                // open for the others (rows dedup by id; the stale sweep in
                // `send_message_content` drops it after TEXT_RETRY_GIVE_UP_MS).
                if group_id.is_none() {
                    self.forget_history_request(&request_id);
                } else {
                    self.history_answered_by.entry(request_id.clone()).or_default().insert(sender_identity_id.clone());
                }
                // The responder sends its answer once; this Ack is harmless.
                self.send_ack(&peer_fp, &message_id);
                event
            }
            MessageContent::FileOffer {
                group_id, file_id, file_name, mime_type, total_size, file_key, sha256_hex,
                preview_jpeg, duration_ms, chunk_size, chunk_hashes,
                caption, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, sticker, sticker_origin, expire_secs, view_once,
                server_blobs,
            } => {
                let (view_once, expire_secs) = view_once_terms(view_once, &mime_type, sticker, expire_secs);
                let preview_jpeg = preview_jpeg.filter(|_| !view_once);
                // See `sender_may_post_to_group`. Same gap as the group Text arm, and worse here: an accepted offer starts an AUTOMATIC download in
                // node mode, so an unauthorised sender got direct access to the recipient's disk and bandwidth.
                if let Some(gid) = &group_id {
                    if !self.sender_may_post_to_group(gid, &sender_identity_id) {
                        warn!(
                            "Group file offer REJECTED: sender is not a member of this group (group={}, sender={})",
                            gid, crate::log_id(&sender_identity_id)
                        );
                        self.ask_resend(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                    // The file id is the group message id: it must carry the
                    // sender's author tag, as a Text id does (`group_msg_tag`).
                    if !group_msg_id_bound(gid, &sender_identity_id, &file_id) {
                        warn!(
                            "Group file offer refused: id not bound to its author (group={}, sender={})",
                            gid, crate::log_id(&sender_identity_id)
                        );
                        // Permanent reject: Ack (Reaction pattern); the non-member reject above keeps ask_resend.
                        self.send_ack(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                }
                let reply_ok = group_id.as_deref().map_or(true, |g| group_reply_bound(g, reply_to_message_id.as_deref(), reply_to_sender_identity_id.as_deref()));
                let (reply_to_message_id, reply_to_preview, reply_to_sender_identity_id) =
                    if reply_ok { (reply_to_message_id, reply_to_preview, reply_to_sender_identity_id) } else { (None, None, None) };
                let mut ev = self.receive_file_offer(
                    &peer_fp, &sender_identity_id, group_id, &file_id, &file_name, &mime_type,
                    total_size, &file_key, &sha256_hex, &preview_jpeg, duration_ms, chunk_size, &chunk_hashes,
                    &caption, reply_to_message_id.as_deref(), reply_to_preview.as_deref(),
                    reply_to_sender_identity_id.as_deref(), sticker, sticker_origin.as_deref(), signed_sent_at_ms,
                );
                if ev["type"] == "file_offer" {
                    self.store_file_server_blobs(&file_id, &server_blobs);
                    self.stamp_file_expiry(&mut ev, &file_id, "received", expire_secs);
                    if view_once {
                        self.stamp_view_once(&mut ev, &file_id);
                    }
                }
                // "noop" with no row = the row could not be written (key or DB
                // not ready): no Ack, the sender offers again. Every other
                // outcome is final (stored, duplicate, rejected).
                if ev["type"] != "noop" || self.file_row_exists(&file_id) {
                    self.send_ack(&peer_fp, &message_id);
                } else {
                    self.ask_resend(&peer_fp, &message_id);
                }
                ev
            }
            MessageContent::Ack { target_message_id } => {
                // The peer received a Text/Edit/Delete/HistorySyncRequest we sent. We can stop retrying that packet (see `awaiting_confirmation`).
                // `target_message_id` here is the acked packet's own id. For a `Text` it equals the UI bubble id, but for Edit/Delete it is a separate,
                // random packet id, not the message being edited/deleted. Look up `regen_content` (the original content) before removing, so the
                // emitted event can carry the real target id.
                // Check that the acked packet really was queued for THIS peer. Otherwise any peer could cancel a pending packet bound for another
                // peer with a forged Ack using a known or guessed `message_id` (missing session binding).
                match self.apply_incoming_ack(&peer_fp, &target_message_id) {
                    Some(ev) => ev,
                    None => return Ok(serde_json::json!({"type": "noop"}).to_string()),
                }
            }
            MessageContent::ResendRequest { target_message_id } => {
                self.regen_on_request(&peer_fp, &target_message_id);
                serde_json::json!({"type": "noop"})
            }
            MessageContent::Seen { target_message_id, group_message_local_id } => {
                // See packet.rs `Seen`. This is a read receipt, not delivery (Ack). It is not acked itself (same endless-loop reasoning as Ack).
                // Seen is persisted here. The JSON below is only the live event while the chat screen is OPEN, so a "seen" arriving while the app was in the background or the screen off was lost for good (see the `message_seen`
                // table docs). The `message_id` column means the same as in the Ack path: `group_message_local_id` for group messages,
                // `target_message_id` for 1:1 (see `load_message_history`/`load_group_message_history`).
                let seen_key = group_message_local_id.clone().unwrap_or_else(|| target_message_id.clone());
                if !self.may_mark_seen(&seen_key, &sender_identity_id) {
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                self.apply_seen_receipt(&seen_key, &sender_identity_id, current_time_ms());
                // So the seen state reaches the server archive as well. The
                // packet names no group: the row does.
                let seen_group: Option<String> = self.db.as_ref().and_then(|c| {
                    c.query_row("SELECT group_id FROM messages WHERE message_id = ?1", params![seen_key], |r| r.get::<_, Option<String>>(0)).ok().flatten()
                });
                self.requeue_archive_row(seen_group.as_deref(), &chat_key, &seen_key);
                serde_json::json!({
                    "type": "seen", "peer": chat_key,
                    "sender_identity_id": sender_identity_id,
                    "message_id": target_message_id,
                    "group_message_local_id": group_message_local_id
                })
            }
            MessageContent::Call { call_id, action, group_id, video, media_key, stream_id, sent_at_ms, participants, screen_share } => {
                self.handle_call_signal(&peer_fp, &sender_identity_id, call_id, action, group_id, video, media_key, stream_id, sent_at_ms, participants, screen_share)
            }
            // Whiteboard — see `whiteboard`. Only the digest is acked (it is
            // the one reliable packet); the handlers check who may touch
            // which board.
            MessageContent::WbOps { group_id, conversation_identity_id, strokes, erased, sigs } => {
                self.wb_on_ops(&peer_fp, group_id, conversation_identity_id, strokes, erased, sigs)
            }
            MessageContent::WbDigest { group_id, conversation_identity_id, pages } => {
                self.send_ack(&peer_fp, &message_id);
                self.wb_on_digest(&peer_fp, group_id, conversation_identity_id, pages)
            }
            MessageContent::WbPageRequest { group_id, conversation_identity_id, pages } => {
                self.wb_on_page_request(&peer_fp, group_id, conversation_identity_id, pages)
            }
            MessageContent::WbPage { group_id, conversation_identity_id, page, authors, strokes, tombstones, sigs } => {
                self.wb_on_page(&peer_fp, group_id, conversation_identity_id, page, authors, strokes, tombstones, sigs)
            }
            MessageContent::TypingIndicator { is_typing, group_id } => {
                if group_id.as_ref().map_or(false, |gid| !self.sender_may_post_to_group(gid, &sender_identity_id)) {
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                // Deliberately: not archived, no Ack sent (see
                // packet.rs note): the value goes stale within seconds, so retry/ack traffic is pointless.
                // `sender_identity_id` identifies which member is typing (needed for groups).
                match &group_id {
                    Some(gid) => serde_json::json!({
                        "type": "typing", "group_id": gid, "peer": peer_fp,
                        "sender_identity_id": sender_identity_id, "is_typing": is_typing
                    }),
                    None => serde_json::json!({
                        "type": "typing", "peer": chat_key,
                        "sender_identity_id": sender_identity_id, "is_typing": is_typing
                    }),
                }
            }
            MessageContent::ProfileUpdate { avatar_jpeg, display_name } => {
                // See `MAX_AVATAR_BYTES`. Incoming avatars are capped too, so the other side cannot write any number of bytes into each
                // contact row. A too-big avatar is acked at once on purpose (deliberate ack-first: a retry can never make it smaller,
                // only the avatar is ignored; the stored one stays and the name in the same packet is still taken). Every other
                // ProfileUpdate is acked only after the avatar DB write / persist_contact below succeeded; on failure ask_resend.
                let avatar_too_big = avatar_jpeg.as_ref().map_or(false, |a| a.len() > MAX_AVATAR_BYTES);
                if avatar_too_big {
                    warn!(
                        "ProfileUpdate avatar too large ({} bytes), ignored (sender: {})",
                        avatar_jpeg.as_ref().map_or(0, |a| a.len()), crate::log_id(&peer_fp)
                    );
                    self.send_ack(&peer_fp, &message_id);
                }
                // The contact's display name follows the peer's name when it changes. `None` means the packet carries no name (an older version), and the current name is kept. An empty or control-character name is ignored (see `sanitize_display_name`).
                // From one of my own devices, the packet means MY photo changed (`set_own_profile_picture`). The name travels with DeviceSync.
                if self.my_identity_id().as_deref() == Some(sender_identity_id.as_str()) {
                    if !avatar_too_big {
                        // No DB: nothing to write, same convention as try_persist_contact.
                        let saved = match &self.db {
                            Some(conn) => match conn.execute(
                                "UPDATE identities SET avatar_jpeg = ?1 WHERE id = ?2",
                                params![avatar_jpeg, sender_identity_id],
                            ) {
                                Ok(_) => true,
                                Err(e) => {
                                    error!("Could not save profile photo: {}", e);
                                    false
                                }
                            },
                            None => true,
                        };
                        if !saved {
                            self.ask_resend(&peer_fp, &message_id);
                            return Ok(serde_json::json!({"type": "noop"}).to_string());
                        }
                        self.send_ack(&peer_fp, &message_id);
                    }
                    // Not "noop": an open Settings screen must redraw my own picture (it only read it when it was created).
                    return Ok(serde_json::json!({"type": "own_profile_changed"}).to_string());
                }
                let new_name = display_name.as_deref().and_then(sanitize_display_name);
                let mut renamed_from: Option<String> = None;
                let mut shown_avatar = if avatar_too_big { None } else { avatar_jpeg.clone() };
                if let Some(cid) = self.identity_to_contact.get(&sender_identity_id).cloned() {
                    if let Some(c) = self.contacts.get_mut(&cid) {
                        if avatar_too_big {
                            shown_avatar = c.avatar_jpeg.clone();
                        } else {
                            c.avatar_jpeg = avatar_jpeg.clone();
                        }
                        if let Some(n) = &new_name {
                            if &c.display_name != n {
                                renamed_from = Some(c.display_name.clone());
                                c.display_name = n.clone();
                            }
                        }
                    }
                    let mut persist_ok = true;
                    if let Some(c) = self.contacts.get(&cid) {
                        if let Err(e) = self.try_persist_contact(c) {
                            error!("Could not save contact: {}", e);
                            persist_ok = false;
                        }
                    }
                    if !persist_ok {
                        if !avatar_too_big {
                            self.ask_resend(&peer_fp, &message_id);
                            return Ok(serde_json::json!({"type": "noop"}).to_string());
                        }
                    } else if !avatar_too_big {
                        self.send_ack(&peer_fp, &message_id);
                    }
                } else if !avatar_too_big {
                    // No contact row to write: not acked, the sender retries (throttled in ask_resend).
                    self.ask_resend(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                serde_json::json!({
                    "type": "profile_update", "peer": chat_key,
                    "avatar_hex": shown_avatar.as_ref().map(|a| hex::encode(a)),
                    // The UI can show that the name really changed, so both the old and new name are passed (the same name being re-announced is
                    // normal: every photo change carries this packet too).
                    "display_name": new_name,
                    "previous_display_name": renamed_from
                })
            }
            MessageContent::GroupUpdate(update) => {
                // Only from its signer or one of my own devices. Every member keeps every founder-signed update it got, and could
                // replay an old one to a device that holds neither the group nor its `removed_groups` row (re-creating a group we
                // left with its old members, rolling back the picture, resetting a member's join time). Acked: final.
                let group_id = update.group_id.clone();
                if sender_identity_id != update.signed_by && self.my_identity_id().as_deref() != Some(sender_identity_id.as_str()) {
                    warn!("GroupUpdate refused: not sent by its signer (group={}, sender={})", group_id, crate::log_id(&sender_identity_id));
                    self.send_ack(&peer_fp, &message_id);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                match self.process_group_update(&update) {
                    Ok(()) => {
                        self.send_ack(&peer_fp, &message_id);
                        self.give_founder_contact_secret(&update, &sender_identity_id, &peer_fp);
                        self.replay_parked_invites(&group_id);
                        serde_json::json!({"type": "group_updated", "peer": peer_fp, "group_id": group_id})
                    }
                    Err(e) => {
                        error!("Could not process GroupUpdate: {}", e);
                        // Only an unknown signer can be cured by a later packet.
                        // Every other error is final: without the Ack the
                        // sender resent the same update for 7 days.
                        if e != "Unknown signer device" {
                            self.send_ack(&peer_fp, &message_id);
                        } else {
                            self.ask_resend(&peer_fp, &message_id);
                        }
                        serde_json::json!({"type": "group_update_failed", "peer": peer_fp, "group_id": group_id, "error": e})
                    }
                }
            }
            MessageContent::GroupSyncRequest { group_id } => {
                // A member (or one of my own other devices) lacks devices of the group: the founder re-sends the whole state to it, at most every
                // 10 minutes per member.
                self.send_ack(&peer_fp, &message_id);
                let me = self.my_identity_id().unwrap_or_default();
                let group = self.groups.get(&group_id)
                    .filter(|g| g.founder_identity_id == me && g.is_member(&sender_identity_id))
                    .cloned();
                let key = format!("gsq:{}:{}", group_id, sender_identity_id);
                let now = current_time_ms();
                if let Some(g) = group {
                    if now.saturating_sub(self.meta_u64(&key)) >= 10 * 60 * 1000 {
                        match self.sign_group_resync(&g) {
                            Ok(update) => {
                                self.meta_put(&key, &now.to_string());
                                self.send_group_update_to_member(&group_id, &sender_identity_id, &update);
                            }
                            Err(e) => warn!("Could not answer GroupSyncRequest: {}", e),
                        }
                    }
                }
                serde_json::json!({"type": "noop"})
            }
            MessageContent::LeaveGroupRequest { group_id } => {
                // See `leave_group`. We act on this request only if we really are this group's founder (`remove_from_group` checks that itself, so a
                // device that is not the founder and gets it by mistake rejects it silently and the group state stays intact). The Ack is sent in
                // EVERY case: the leaving member's request has at least reached US, so `awaiting_confirmation` can stop retrying (even if we cannot
                // process it, e.g. we are not this group's founder, retrying would not help).
                self.send_ack(&peer_fp, &message_id);
                // The request goes to every founder device. Only the root acts at once; another founder device waits for the
                // root's Remove (`group_sync_sweep` acts if it does not come), so one leave is not fanned out once per device.
                let on_root = self.get_active_own_device_fingerprint().ok() == self.my_identity_id();
                if !on_root && self.defer_leave_request(&group_id, &sender_identity_id) {
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                if let Err(e) = self.remove_from_group(&group_id, &sender_identity_id, false) {
                    error!("Could not process LeaveGroupRequest (group={}, leaving={}): {}", group_id, crate::log_id(&sender_identity_id), e);
                    return Ok(serde_json::json!({"type": "noop"}).to_string());
                }
                serde_json::json!({"type": "member_left", "group_id": group_id, "identity_id": sender_identity_id})
            }
            MessageContent::InboundServers { version, servers } => {
                // Where this device reads mail: our deposits for it go only there (`deposit_targets`).
                self.store_peer_inbound_servers(&peer_fp, version, &servers);
                self.send_ack(&peer_fp, &message_id);
                serde_json::json!({"type": "noop"})
            }
            MessageContent::ScheduledKey { capsule_id, key, message_id: copy_id, deliver_at_ms } => {
                if self.store_capsule_key(&peer_fp, &capsule_id, &key, &copy_id, deliver_at_ms) {
                    self.send_ack(&peer_fp, &message_id);
                }
                serde_json::json!({"type": "noop"})
            }
            MessageContent::LanDirect { version, on, addrs } => {
                self.on_lan_direct(&peer_fp, version, on, addrs);
                self.send_ack(&peer_fp, &message_id);
                serde_json::json!({"type": "noop"})
            }
            MessageContent::ScheduledCancel { capsule_id } => {
                self.drop_capsule_key(&peer_fp, &capsule_id);
                self.send_ack(&peer_fp, &message_id);
                serde_json::json!({"type": "noop"})
            }
            MessageContent::AddressAnnounce { multiaddr } => {
                // See packet.rs `AddressAnnounce`. This is a full multiaddr (`.../p2p/<peer_id>` included), in the form `remember_device_addr` expects
                // (it also writes `.onion` to `device_onion_addr`). No Ack is sent and nothing is archived, for the same reason as `TypingIndicator`:
                // this is a snapshot of "my best current address", and the sender re-sends it periodically when Tor becomes ready or the network
                // changes (see callers of `announce_address_to_all_contacts`). Endless ack waiting has no value here.
                // Only the sender's own onion address: a contact must not point us at a stranger to dial again and again. A PeerId other than the
                // one we know for the device (or any, when none is known) counts only when the device delivered this itself over that PeerId's
                // connection (a restored device has a new one).
                let announced = multiaddr.parse::<Multiaddr>().ok()
                    .filter(is_onion_multiaddr)
                    .and_then(|m| extract_peer_id(&m));
                let own_pid = announced.filter(|pid| {
                    self.device_to_peer_id.get(&peer_fp).map_or(false, |known| known == pid) || source == Some(*pid)
                });
                if own_pid.is_some() {
                    self.remember_device_addr(&peer_fp, &multiaddr);
                } else {
                    warn!("AddressAnnounce ignored (not onion or a different PeerId): {}", crate::log_id(&peer_fp));
                }
                serde_json::json!({"type": "address_announce", "peer": peer_fp})
            }
            // Multi-device: the primary accepted this (secondary) device into its identity. `peer_fp` = sender = primary.
            MessageContent::DeviceLinkGrant { identity_id, device_add, sync, nonce } => {
                // Acked only once the grant is adopted. A failure here must not
                // ack, or the primary would take a refused grant as "linked".
                match self.adopt_device_link(&peer_fp, &identity_id, &device_add, &sync, &nonce) {
                    Ok(linked) => {
                        self.send_ack(&peer_fp, &message_id);
                        if linked { serde_json::json!({"type": "device_linked", "identity_id": identity_id}) } else { serde_json::json!({"type": "noop"}) }
                    }
                    Err(e) => {
                        error!("DeviceLinkGrant not accepted: {}", e);
                        // Past the link window no retry can be adopted (a new
                        // QR has a new nonce). Not acked: the primary takes
                        // the Ack as "linked" (`finish_device_link`), and a
                        // refused grant acked made this device a ghost sibling
                        // that every contact fanned out to. The grant's
                        // retries end at the 7-day limit.
                        if current_time_ms() <= self.link_request_open_until {
                            self.ask_resend(&peer_fp, &message_id);
                        }
                        serde_json::json!({"type": "noop"})
                    }
                }
            }
            // Multi-device: a new device was added to an identity. Verify the signature with that identity's known active device.
            MessageContent::DeviceAddNotice { device_add, device } => {
                match self.apply_device_add_notice(&device_add, &device, &sender_identity_id) {
                    Ok(()) => {
                        self.send_ack(&peer_fp, &message_id);
                        serde_json::json!({"type": "device_change", "identity_id": device_add.identity_id})
                    }
                    Err(e) => {
                        error!("DeviceAddNotice rejected: {}", e);
                        // Only a signer not known yet can be cured by a later packet; every other error is final.
                        // Once an hour per packet at most: each resend is a new encryption, and the request and answer
                        // would ping-pong until the packet's 7-day limit.
                        if e == "Signing (actor) device unknown" {
                            let now = mono_ms();
                            if self.resend_asked.get(&message_id).map_or(true, |at| now.saturating_sub(*at) >= 3_600_000) {
                                if self.resend_asked.len() >= 256 {
                                    self.resend_asked.retain(|_, at| now.saturating_sub(*at) < 3_600_000);
                                }
                                self.resend_asked.insert(message_id.clone(), now);
                                self.ask_resend(&peer_fp, &message_id);
                            }
                        } else {
                            self.send_ack(&peer_fp, &message_id);
                        }
                        serde_json::json!({"type": "noop"})
                    }
                }
            }
            // Multi-device: signed device revocation.
            MessageContent::DeviceRevokeNotice(revoke) => {
                // The Ack is sent FIRST: after a self-revoke wipes the ratchet we can no longer produce an Ack, but the device starting the revoke
                // should still learn that this device got the notice.
                self.send_ack(&peer_fp, &message_id);
                match self.apply_device_revoke_notice(&revoke, &peer_fp) {
                    // This device's OWN revocation: local state is fully wiped. The UI must, on receiving this, also delete the Keystore/vault secret
                    // and return to onboarding (see `wipe_all_local_state`). `self_revoked` is already queued by `apply_device_revoke_notice`.
                    Ok(true) => serde_json::json!({"type": "noop"}),
                    Ok(false) => serde_json::json!({"type": "device_change", "identity_id": revoke.identity_id}),
                    Err(e) => { error!("DeviceRevokeNotice rejected: {}", e); serde_json::json!({"type": "noop"}) }
                }
            }
            // Multi-device: delta sync from a sibling device. Accept ONLY if the sender is one of my own identity's devices.
            MessageContent::DeviceSync(sync) => {
                self.send_ack(&peer_fp, &message_id);
                let my_id_now = self.my_identity_id();
                let from_sibling = self.known_remote_devices.get(&peer_fp)
                    .map(|d| my_id_now.as_deref() == Some(d.identity_id.as_str()))
                    .unwrap_or(false);
                if from_sibling {
                    // If the sibling device gave us the root archive key (ARK), adopt it. Without it the history on the server cannot be DECRYPTED on
                    // this device. If we already have an ARK, do NOT touch it: two devices may have been set up at the same time and generated
                    // different keys, and silently overwriting it would make the old archive unreadable. The primary's key replaces ours (it rotates
                    // the key when it revokes a device); see `adopt_archive_key`.
                    if let Some(ark) = &sync.archive_root_key {
                        let had_key = self.archive_root_key.is_some();
                        if self.adopt_archive_key(ark, my_id_now.as_deref() == Some(peer_fp.as_str())) {
                            info!("Root archive key received from sibling device");
                            // Rows written before the first key came were never
                            // queued. Not after a rotation: the primary uploads
                            // the history again, this device does not.
                            if !had_key && self.servers.iter().any(|s| s.store_history) {
                                self.backfill_server_archive();
                            }
                        }
                    }
                    // See `import_sync_payload_from`: on the root, a secondary's payload does not rewrite groups.
                    let trusted = my_id_now.as_deref() == Some(peer_fp.as_str())
                        || self.get_active_own_device_fingerprint().ok() != my_id_now;
                    let learned = self.import_sync_payload_from(&sync, trusted);
                    // Introduce ourselves to newly learned contacts (so they know this device too), handing them our keys reliably.
                    let own_dev = self.own_synced_device();
                    let own_da = self.own_device_add.clone();
                    for id in &learned {
                        for fp in self.active_devices_for_identity(id) {
                            let _ = self.send_identity_exchange(&fp);
                            if let (Some(da), Some(dev)) = (own_da.clone(), own_dev.clone()) {
                                let _ = self.send_message_content(fp, &MessageContent::DeviceAddNotice { device_add: da, device: dev }, None);
                            }
                        }
                    }
                    serde_json::json!({"type": "sync"})
                } else {
                    serde_json::json!({"type": "noop"})
                }
            }
            // Multi-device: "read" sync from a sibling.
            MessageContent::ReadStateSync { conversation_identity_id, group_id, read_at_ms, read_floors } => {
                // Ack UNCONDITIONALLY (see the DeviceSync arm, same pattern): this is reliably delivered, and there is no point endlessly
                // re-checking a rejected sync. A small hint message: if it is lost, the chat just shows as unread on the other device, which is
                // better than endless traffic.
                self.send_ack(&peer_fp, &message_id);
                let my_id_now = self.my_identity_id();
                let from_sibling = self.known_remote_devices.get(&peer_fp)
                    .map(|d| my_id_now.as_deref() == Some(d.identity_id.as_str()))
                    .unwrap_or(false);
                if from_sibling {
                    // Translate to the local chat key: group -> "group:<id>", 1:1 -> the contact's canonical device (the chat key on this device).
                    // Kotlin applies this to ReadStatePrefs.
                    let conversation = if let Some(gid) = &group_id {
                        format!("group:{}", gid)
                    } else if let Some(id) = conversation_identity_id {
                        self.canonical_device_for_identity(&id).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    if conversation.is_empty() {
                        serde_json::json!({"type": "noop"})
                    } else {
                        // The sibling's clock may be off: map its per-sender floors to local receive times.
                        let read_at = self.sibling_read_at_local(group_id.as_deref(), &conversation, &read_floors)
                            .unwrap_or(read_at_ms);
                        serde_json::json!({"type": "read_state_sync", "conversation": conversation, "read_at": read_at})
                    }
                } else {
                    // A read watermark from the other side is a bulk seen receipt, with the sender as the reader. See `apply_incoming_read_watermark`.
                    let viewer = self.known_remote_devices.get(&peer_fp).map(|d| d.identity_id.clone());
                    match viewer {
                        Some(viewer_id) => {
                            let affected = self.apply_incoming_read_watermark(
                                &peer_fp, group_id.as_deref(), &viewer_id, read_at_ms,
                            );
                            if affected.is_empty() {
                                serde_json::json!({"type": "noop"})
                            } else {
                                // Seen state reaches the server archive once per
                                // batch, on its newest message (oldest first).
                                if let Some(newest) = affected.last() {
                                    self.requeue_archive_row(group_id.as_deref(), &chat_key, newest);
                                }
                                serde_json::json!({
                                    "type": "seen_bulk",
                                    "peer": peer_fp,
                                    // For 1:1 use `null` (not an empty string): the ChatActivity listener treats an event with `!isNull("group_id")`
                                    // as a group event and drops it.
                                    "group_id": group_id.clone(),
                                    "viewer_identity_id": viewer_id,
                                    "up_to_ms": read_at_ms,
                                    "message_ids": affected,
                                })
                            }
                        }
                        None => serde_json::json!({"type": "noop"}),
                    }
                }
            }
            // Multi-device: a message/edit/delete sent from my other device, shown here too as "sent".
            MessageContent::SiblingEcho { conversation_identity_id, group_id, body } => {
                let my_id_now = self.my_identity_id();
                let from_sibling = self.known_remote_devices.get(&peer_fp)
                    .map(|d| my_id_now.as_deref() == Some(d.identity_id.as_str()))
                    .unwrap_or(false);
                if !from_sibling {
                    // Dropped, but acked: unacked, the sender resent it for its whole retry window.
                    self.send_ack(&peer_fp, &message_id);
                    serde_json::json!({"type": "noop"})
                } else {
                    let own_id = my_id_now.clone().unwrap_or_default();
                    // Local chat key for 1:1 (the canonical device on this device). My own identity: Saved messages.
                    let chat_key = conversation_identity_id.as_ref()
                        .and_then(|id| if Some(id) == my_id_now.as_ref() { Some(SAVED_CHAT.to_string()) } else { self.canonical_device_for_identity(id) });
                    // A contact deleted on this device only: there is nowhere
                    // to store the echo, ever. Unacked, the sibling sent each
                    // one again for 7 days.
                    if group_id.is_none() && chat_key.is_none()
                        && conversation_identity_id.as_deref().map_or(false, |id| self.contact_removed_locally(id))
                    {
                        self.send_ack(&peer_fp, &message_id);
                        return Ok(serde_json::json!({"type": "noop"}).to_string());
                    }
                    // Acked after the body is handled, and not at all when it
                    // could not be stored (contact not synced, archive error):
                    // the sibling then sends again.
                    let mut ack = true;
                    let ev = match body {
                        SiblingEchoBody::Text { message_id: mid, text, sent_at_ms, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, expire_secs } => {
                            let expire_secs = packet::disappear_secs(expire_secs);
                            // Same dedup as the 1:1 and group Text arms: a sibling's `regen_content` refresh or restart resend can
                            // bring the same echo a second time. The Ack is sent below (`ack`).
                            // In this chat: with the global check, a member who saw the id could send any text under it first, and the echo was dropped as a duplicate.
                            let dup = match (&group_id, &chat_key) {
                                (Some(gid), _) => self.message_exists_in_chat(&mid, Some(gid.as_str()), ""),
                                (None, Some(ck)) => self.message_exists_in_chat(&mid, None, ck),
                                _ => false,
                            };
                            // A group left on this device gets no new rows. A group not held yet (its DeviceSync may still be on the way)
                            // is not acked: the sibling sends it again.
                            let unknown_group = group_id.as_ref().filter(|gid| !self.groups.contains_key(*gid));
                            if dup || unknown_group.map_or(false, |gid| self.group_removed_locally(gid)) {
                                serde_json::json!({"type": "noop"})
                            } else if unknown_group.is_some() {
                                ack = false;
                                serde_json::json!({"type": "noop"})
                            } else if let Some(gid) = &group_id {
                                ack = self.archive_group_message_exp(gid, &own_id, "sent", text.as_bytes(), Some(&mid),
                                    reply_to_message_id.as_deref(), reply_to_preview.as_deref(), reply_to_sender_identity_id.as_deref(), sent_at_ms, None, expire_secs).is_ok();
                                serde_json::json!({
                                    "type": "sibling_group_message", "group_id": gid, "message_id": mid,
                                    "text": text, "sent_at_ms": sent_at_ms, "sender_identity_id": own_id,
                                    "reply_to_message_id": reply_to_message_id, "reply_to_preview": reply_to_preview,
                                    "reply_to_sender_identity_id": reply_to_sender_identity_id,
                                    "expire_secs": expire_secs, "expire_at_ms": expire_secs.map(|s| first_expiry("sent", s))
                                })
                            } else if let Some(ck) = &chat_key {
                                ack = self.archive_message_exp(ck, "sent", text.as_bytes(), Some(&mid),
                                    Some(MessageSendStatus::Sent.as_str()), reply_to_message_id.as_deref(), reply_to_preview.as_deref(), sent_at_ms, expire_secs).is_ok();
                                serde_json::json!({
                                    "type": "sibling_message", "peer": ck, "message_id": mid, "text": text,
                                    "sent_at_ms": sent_at_ms, "reply_to_message_id": reply_to_message_id,
                                    "reply_to_preview": reply_to_preview,
                                    "expire_secs": expire_secs, "expire_at_ms": expire_secs.map(|s| first_expiry("sent", s))
                                })
                            } else {
                                ack = false;
                                serde_json::json!({"type": "noop"})
                            }
                        }
                        SiblingEchoBody::Edit { target_message_id, new_text, edited_at_ms } => {
                            if !self.edit_or_delete_target_exists(&target_message_id) {
                                // Stored and acked; applied when the message comes.
                                ack = self.remember_sibling_op(&target_message_id, Some(&new_text), edited_at_ms);
                                serde_json::json!({"type": "noop"})
                            } else if !self.own_sent_target(group_id.as_deref(), chat_key.as_deref().unwrap_or(""), &target_message_id) {
                                warn!("Sibling Edit ignored: target is not a message we sent ({})", target_message_id);
                                serde_json::json!({"type": "noop"})
                            } else if let Some(gid) = &group_id {
                                // None: not stored (no key or DB yet), so not acked; Some(false): stale or no row, no event.
                                match self.apply_edit_to_archive(Some(gid), "", &target_message_id, &new_text, edited_at_ms) {
                                    Some(true) => serde_json::json!({"type": "group_edit", "group_id": gid, "message_id": target_message_id, "text": new_text, "disappearing": self.message_disappears(&target_message_id)}),
                                    r => { ack = r.is_some(); serde_json::json!({"type": "noop"}) }
                                }
                            } else if let Some(ck) = &chat_key {
                                match self.apply_edit_to_archive(None, ck, &target_message_id, &new_text, edited_at_ms) {
                                    Some(true) => serde_json::json!({"type": "edit", "peer": ck, "message_id": target_message_id, "text": new_text, "disappearing": self.message_disappears(&target_message_id)}),
                                    r => { ack = r.is_some(); serde_json::json!({"type": "noop"}) }
                                }
                            } else {
                                serde_json::json!({"type": "noop"})
                            }
                        }
                        SiblingEchoBody::Reaction { target_message_id, emoji, reacted_at_ms } => {
                            // The echo is MY reaction, so the reacting identity is `own_id` (my own), not the sibling device's id (both are the same identity).
                            // Same checks as the contact arm; a 1:1 row's chat is the conversation identity, not mine.
                            let chat_identity = if group_id.is_some() { own_id.as_str() } else { conversation_identity_id.as_deref().unwrap_or("") };
                            if emoji.len() > 64 || !self.reaction_fits_chat(&target_message_id, group_id.as_deref(), chat_identity) {
                                warn!("Sibling reaction ignored: target not in this chat or emoji too long");
                                serde_json::json!({"type": "noop"})
                            } else if !self.apply_reaction(&target_message_id, &own_id, &emoji, reacted_at_ms) {
                                ack = false; // write failed: the sibling sends it again
                                serde_json::json!({"type": "noop"})
                            } else if let Some(gid) = &group_id {
                                let summary = self.reactions_summary(&target_message_id);
                                serde_json::json!({"type": "reaction", "group_id": gid, "message_id": target_message_id, "reactions": summary})
                            } else if let Some(ck) = &chat_key {
                                let summary = self.reactions_summary(&target_message_id);
                                serde_json::json!({"type": "reaction", "peer": ck, "message_id": target_message_id, "reactions": summary})
                            } else {
                                serde_json::json!({"type": "noop"})
                            }
                        }
                        SiblingEchoBody::File { offer } => match *offer {
                            MessageContent::FileOffer {
                                file_id, file_name, mime_type, total_size, file_key, sha256_hex,
                                preview_jpeg, duration_ms, chunk_size, chunk_hashes,
                                caption, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, sticker, sticker_origin, expire_secs, view_once,
                                server_blobs, ..
                            } => {
                                let (view_once, expire_secs) = view_once_terms(view_once, &mime_type, sticker, expire_secs);
                                let preview_jpeg = preview_jpeg.filter(|_| !view_once);
                                // The same echo a second time (regen/restart): if the row exists, leave it alone. `receive_file_offer`'s INSERT OR REPLACE
                                // would reset a completed download.
                                let exists = self.db.as_ref().map_or(false, |c| {
                                    c.query_row("SELECT 1 FROM files WHERE file_id = ?1", params![file_id], |_| Ok(())).is_ok()
                                });
                                if exists || self.take_pending_sibling_delete(&file_id) {
                                    serde_json::json!({"type": "noop"})
                                } else if group_id.is_none() && chat_key.is_none() {
                                    ack = false;
                                    serde_json::json!({"type": "noop"})
                                } else {
                                    let mut ev = self.receive_file_offer(
                                        &peer_fp, &own_id, group_id.clone(), &file_id, &file_name, &mime_type,
                                        total_size, &file_key, &sha256_hex, &preview_jpeg, duration_ms, chunk_size, &chunk_hashes,
                                        &caption, reply_to_message_id.as_deref(), reply_to_preview.as_deref(),
                                        reply_to_sender_identity_id.as_deref(), sticker, sticker_origin.as_deref(), signed_sent_at_ms,
                                    );
                                    if ev["type"] == "file_offer" {
                                        self.store_file_server_blobs(&file_id, &server_blobs);
                                        // The row is my outgoing offer. In a group the source sibling stays as is. In 1:1 the column is the chat key (so the
                                        // file is listed in the right chat), and on re-download `download_file` adds the siblings as candidates.
                                        let peer_col = if group_id.is_some() { peer_fp.clone() } else { chat_key.clone().unwrap_or_default() };
                                        if let Some(conn) = &self.db {
                                            let _ = conn.execute(
                                                "UPDATE files SET direction = 'sent', peer_device_fingerprint = ?1 WHERE file_id = ?2",
                                                params![peer_col, file_id],
                                            );
                                        }
                                        ev["type"] = "sibling_file".into();
                                        ev["peer"] = peer_col.into();
                                        self.stamp_file_expiry(&mut ev, &file_id, "sent", expire_secs);
                                        if view_once {
                                            self.stamp_view_once(&mut ev, &file_id);
                                        }
                                    } else if ev["type"] == "noop" {
                                        ack = false; // row not written, see `receive_file_offer`
                                    }
                                    ev
                                }
                            }
                            _ => serde_json::json!({"type": "noop"}),
                        },
                        SiblingEchoBody::Sticker { jxl, origin, id, part, parts } => 'sticker: {
                            // A part of a big sticker: kept until all are here.
                            let jxl = if parts > 1 {
                                match self.add_sticker_part(&id, part, parts, jxl) {
                                    Ok(Some(whole)) => whole,
                                    Ok(None) => break 'sticker serde_json::json!({"type": "noop"}),
                                    Err(e) => {
                                        warn!("Sibling sticker chunk dropped: {}", e);
                                        break 'sticker serde_json::json!({"type": "noop"});
                                    }
                                }
                            } else {
                                jxl
                            };
                            // Not a sticker at all: final (acked). Anything else
                            // (keys not loaded, disk, DB): sent again.
                            let mut not_a_sticker = false;
                            let stored = self.attachments_dir().and_then(|dir| {
                                let tmp = dir.join("plain_cache").join(format!(".sticker-{}.jxl", uuid::Uuid::new_v4()));
                                let r = std::fs::write(&tmp, &jxl).map_err(|e| e.to_string()).and_then(|()| {
                                    let r = self.store_sticker(&tmp, false, origin.as_deref());
                                    not_a_sticker = r.is_err() && attachments::sticker_check(&tmp).is_err();
                                    r
                                });
                                let _ = std::fs::remove_file(&tmp);
                                r
                            });
                            match stored {
                                Ok(id) => serde_json::json!({"type": "stickers_changed", "added": id}),
                                Err(e) => {
                                    warn!("Could not store sibling sticker: {}", e);
                                    ack = not_a_sticker;
                                    serde_json::json!({"type": "noop"})
                                }
                            }
                        }
                        SiblingEchoBody::StickersRequest { have } => {
                            // Only the root device answers (a desktop's request
                            // reaches every sibling). Off the core lock: one
                            // decrypt + send per sticker, the lock taken each time.
                            // One sending thread per sibling: a burst of requests must not start one each.
                            static SENDING_TO: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
                            let busy = SENDING_TO.lock().map_or(true, |mut s| {
                                let busy = s.contains(&peer_fp);
                                if !busy {
                                    s.push(peer_fp.clone());
                                }
                                busy
                            });
                            if busy {
                                info!("Sticker request from sibling {}: already sending", crate::log_id(&peer_fp));
                            } else if self.own_device_add.is_none() {
                                let have: std::collections::HashSet<String> = have.into_iter().collect();
                                let ids: Vec<String> = self.sticker_ids().into_iter().filter(|id| !have.contains(id)).collect();
                                info!("Sticker request from sibling {}: sending {}", crate::log_id(&peer_fp), ids.len());
                                let to = peer_fp.clone();
                                // Cleared by a drop guard, so a panic in the thread does not leave the sibling marked busy until restart.
                                struct Clear(String);
                                impl Drop for Clear {
                                    fn drop(&mut self) {
                                        if let Ok(mut s) = SENDING_TO.lock() {
                                            s.retain(|f| f != &self.0);
                                        }
                                    }
                                }
                                let clear = Clear(to.clone());
                                let spawned = std::thread::Builder::new().spawn(move || {
                                    let _clear = clear;
                                    let _guard = crate::RUNTIME.enter();
                                    for id in ids {
                                        crate::core_lock().send_sticker_to_sibling(&to, &id);
                                    }
                                });
                                if let Err(e) = spawned {
                                    // The closure, and the guard in it, is dropped with the error.
                                    warn!("Sticker sender thread could not start: {}", e);
                                }
                            } else if let Ok(mut s) = SENDING_TO.lock() {
                                s.retain(|f| f != &peer_fp);
                            }
                            serde_json::json!({"type": "noop"})
                        }
                        SiblingEchoBody::StickerRemoved { ids } => match self.delete_stickers(&ids, false) {
                            Ok(()) => serde_json::json!({"type": "stickers_changed", "removed": ids}),
                            Err(e) => {
                                warn!("Could not delete sibling sticker: {}", e);
                                // A bad id is final; a DB error is sent again (deleting the rest twice is harmless).
                                ack = ids.iter().any(|id| self.sticker_enc_path(id).is_err());
                                serde_json::json!({"type": "noop"})
                            }
                        },
                        SiblingEchoBody::ContactRemoved { identity_id, removed_at_ms } => {
                            // A generation (`contact_next_gen`), not a time.
                            let removed_at = removed_at_ms;
                            // The root takes a removal from itself only: any linked device (a stolen one too) wiped
                            // the root's chats, keys and sessions of every contact, which only pairing in person restores.
                            let on_root = self.get_active_own_device_fingerprint().ok() == my_id_now;
                            if on_root && my_id_now.as_deref() != Some(peer_fp.as_str()) {
                                info!("Contact removal from a linked device not applied on the primary: {}", crate::log_id(&identity_id));
                                serde_json::json!({"type": "noop"})
                            } else if self.contact_added_at(&identity_id) >= removed_at {
                                // Paired again after that delete, or without knowing of it (here or on a sibling): the pairing wins.
                                serde_json::json!({"type": "noop"})
                            } else {
                                match self.identity_to_contact.get(&identity_id).cloned() {
                                    Some(cid) => match self.delete_contact_local(&cid, removed_at) {
                                        // `false`: kept (still a group member) — not a removal, so no
                                        // device_change; the chat clearing inside is the only effect.
                                        Ok(true) => serde_json::json!({"type": "device_change", "identity_id": identity_id}),
                                        Ok(false) => serde_json::json!({"type": "noop"}),
                                        Err(e) => {
                                            warn!("Could not delete sibling contact: {}", e);
                                            ack = false; // DB error: the sibling sends again.
                                            serde_json::json!({"type": "noop"})
                                        }
                                    },
                                    // Not held here: the marker still stops an older roster copy from creating it.
                                    None => {
                                        if let Some(conn) = &self.db {
                                            let _ = Self::mark_contact_removed(conn, &identity_id, removed_at);
                                        }
                                        serde_json::json!({"type": "noop"})
                                    }
                                }
                            }
                        }
                        SiblingEchoBody::Blocked { identity_id, blocked } => {
                            if !is_fingerprint_hex(&identity_id) || Some(&identity_id) == my_id_now.as_ref() {
                                serde_json::json!({"type": "noop"})
                            } else if !blocked
                                && self.get_active_own_device_fingerprint().ok() == my_id_now
                                && my_id_now.as_deref() != Some(peer_fp.as_str())
                            {
                                // The root lifts a block only when the user does it here.
                                info!("Unblock from a linked device not applied on the primary: {}", crate::log_id(&identity_id));
                                serde_json::json!({"type": "noop"})
                            } else if blocked {
                                if let Err(e) = self.block_identity_local(&identity_id) {
                                    warn!("Could not apply sibling block: {}", e);
                                    ack = false; // DB error: the sibling sends again.
                                }
                                serde_json::json!({"type": "device_change", "identity_id": identity_id})
                            } else {
                                self.unblock_identity_local(&identity_id);
                                serde_json::json!({"type": "device_change", "identity_id": identity_id})
                            }
                        }
                        // The root takes a contact device revoke from itself only (as for `ContactRemoved`): undoing it needs pairing in person.
                        SiblingEchoBody::ContactDeviceRevoked { identity_id, .. }
                            if self.get_active_own_device_fingerprint().ok() == my_id_now && my_id_now.as_deref() != Some(peer_fp.as_str()) =>
                        {
                            info!("Contact device revoke from a linked device not applied on the primary: {}", crate::log_id(&identity_id));
                            serde_json::json!({"type": "noop"})
                        }
                        SiblingEchoBody::ContactDeviceRevoked { identity_id, device_fingerprint } => {
                            match self.apply_sibling_device_revoke(&identity_id, &device_fingerprint) {
                                Ok(()) => serde_json::json!({"type": "device_change", "identity_id": identity_id}),
                                Err(e) => {
                                    warn!("Could not apply sibling device revoke: {}", e);
                                    ack = false;
                                    serde_json::json!({"type": "noop"})
                                }
                            }
                        }
                        SiblingEchoBody::DeviceLeaving => {
                            // A device may remove only itself: the target is the authenticated sender, never a field.
                            let on_root = self.own_device_add.is_none()
                                && self.get_active_own_device_fingerprint().ok() == my_id_now;
                            if on_root && my_id_now.as_deref() != Some(peer_fp.as_str()) {
                                info!("Linked device {} is leaving: revoking it", crate::log_id(&peer_fp));
                                if let Err(e) = self.revoke_own_linked_device(&peer_fp) {
                                    warn!("Could not revoke the leaving device: {}", e);
                                }
                                serde_json::json!({"type": "device_change", "identity_id": own_id})
                            } else {
                                serde_json::json!({"type": "noop"})
                            }
                        }
                        // Panic wipe: only a linked device takes it, and only from the identity's primary device.
                        SiblingEchoBody::RemoteWipe => {
                            if self.own_device_add.is_some() && my_id_now.as_deref() == Some(peer_fp.as_str()) {
                                warn!("Remote wipe from the primary device: erasing all local state");
                                self.send_ack(&peer_fp, &message_id);
                                self.flush_outbound_acks();
                                self.wipe_all_local_state();
                                self.attachment_events.push(serde_json::json!({"type": "remote_wipe"}).to_string());
                                return Ok(serde_json::json!({"type": "noop"}).to_string());
                            }
                            warn!("Remote wipe not from the primary device, ignored (sender={})", crate::log_id(&peer_fp));
                            serde_json::json!({"type": "noop"})
                        }
                        // The root leaves a group on its own request only (as for `ContactRemoved`); a secondary follows the root.
                        SiblingEchoBody::GroupLeft => match &group_id {
                            _ if self.get_active_own_device_fingerprint().ok() == my_id_now && my_id_now.as_deref() != Some(peer_fp.as_str()) => {
                                info!("Group leave from a linked device not applied on the primary");
                                serde_json::json!({"type": "noop"})
                            }
                            Some(gid) if self.groups.contains_key(gid) => {
                                self.remove_group_locally(gid);
                                serde_json::json!({"type": "group_updated", "group_id": gid})
                            }
                            _ => serde_json::json!({"type": "noop"}),
                        },
                        SiblingEchoBody::Delete { target_message_id } => {
                            // Deleting a message on the primary also removes the attached file from disk (see `delete_message`/`delete_group_message`,
                            // the same call). The sibling-echo arm does the same, so the secondary device does not keep the file on disk.
                            if !self.edit_or_delete_target_exists(&target_message_id) {
                                ack = self.remember_sibling_op(&target_message_id, None, 0);
                                serde_json::json!({"type": "noop"})
                            } else if !self.own_sent_target(group_id.as_deref(), chat_key.as_deref().unwrap_or(""), &target_message_id) {
                                warn!("Sibling Delete ignored: target is not a message we sent ({})", target_message_id);
                                serde_json::json!({"type": "noop"})
                            } else {
                                self.purge_attachment_if_exists(&target_message_id);
                                if let Some(gid) = &group_id {
                                    self.apply_delete_to_archive(Some(gid), "", &target_message_id);
                                    serde_json::json!({"type": "group_delete", "group_id": gid, "message_id": target_message_id})
                                } else if let Some(ck) = &chat_key {
                                    self.apply_delete_to_archive(None, ck, &target_message_id);
                                    serde_json::json!({"type": "delete", "peer": ck, "message_id": target_message_id})
                                } else {
                                    serde_json::json!({"type": "noop"})
                                }
                            }
                        }
                    };
                    if ack {
                        self.send_ack(&peer_fp, &message_id);
                    } else {
                        self.ask_resend(&peer_fp, &message_id);
                    }
                    ev
                }
            }
            // Multi-device: history back-fill request from a sibling.
            MessageContent::FirstContactSecret { secret, group_id } => {
                self.send_ack(&peer_fp, &message_id);
                // Kept only by the founder of that group: only it forwards the secret.
                let me = self.my_identity_id().unwrap_or_default();
                let founder_of = self.groups.get(&group_id)
                    .map_or(false, |g| g.founder_identity_id == me && g.is_member(&sender_identity_id));
                if secret.len() == 16 && founder_of {
                    self.meta_put(&format!("gf:{}:{}", peer_fp, group_id), &hex::encode(&secret));
                }
                serde_json::json!({"type": "noop"})
            }
            MessageContent::AccountDeleted { .. } => {
                self.send_ack(&peer_fp, &message_id);
                let my_id_now = self.my_identity_id();
                let from_sibling = my_id_now.as_deref() == Some(sender_identity_id.as_str());
                // Only the identity's first device deletes the account (see
                // `verify_device_auth`): a stolen secondary wiped the others,
                // and made every contact drop the identity.
                if peer_fp != sender_identity_id {
                    warn!("AccountDeleted did not come from primary device, ignored (peer={})", crate::log_id(&peer_fp));
                    serde_json::json!({"type": "noop"})
                } else if from_sibling {
                    // The account was deleted from one of my other devices: this device is deleted too (the UI cleans up files and restarts with `self_revoked`).
                    warn!("Account deleted from sibling device (peer={}) — wiping local state", crate::log_id(&peer_fp));
                    self.wipe_all_local_state();
                    serde_json::json!({"type": "self_revoked"})
                } else {
                    let display_name = self.identity_to_contact.get(&sender_identity_id)
                        .and_then(|cid| self.contacts.get(cid))
                        .map(|c| c.display_name.clone())
                        .unwrap_or_default();
                    let group_ids = self.apply_account_deleted(&sender_identity_id);
                    info!("Contact deleted their account: {} ({} groups)", crate::log_id(&sender_identity_id), group_ids.len());
                    serde_json::json!({
                        "type": "account_deleted", "peer": chat_key,
                        "identity_id": sender_identity_id,
                        "display_name": display_name,
                        "group_ids": group_ids,
                    })
                }
            }
            MessageContent::SiblingHistoryRequest { per_conversation_limit, conversation_identity_id, group_id, before_timestamp, since_timestamp, after_timestamp, ops_since } => {
                // The Ack is sent for every history request. A lost request is covered by the periodic re-trigger
                // (`SIBLING_BACKFILL_INTERVAL_MS`, 30 min, see `request_sibling_backfill`). Same reasoning as
                // `LeaveGroupRequest`: the Ack is sent in EVERY case, the request has at least reached US, and the sender's `awaiting_confirmation`
                // retry can stop (even if no reply can be produced or sent, e.g. the sender is no longer a real sibling).
                self.send_ack(&peer_fp, &message_id);
                let my_id_now = self.my_identity_id();
                let from_sibling = self.known_remote_devices.get(&peer_fp)
                    .map(|d| my_id_now.as_deref() == Some(d.identity_id.as_str()))
                    .unwrap_or(false);
                if from_sibling {
                    // A "Fetch older history" window: one window, at most 30 days.
                    let window = before_timestamp.zip(after_timestamp)
                        .map(|(b, a)| (b, a.max(b.saturating_sub(HISTORY_FETCH_WINDOW_MS as i64))));
                    let limit = per_conversation_limit.min(if window.is_some() { HISTORY_SYNC_MAX_MESSAGES } else { SIBLING_BACKFILL_PER_CONVERSATION });
                    // The automatic backfill: after its first answer it carries a watermark, answered up to a time over
                    // all chats (`build_sibling_backfill`), plus the journal operations the sibling missed.
                    let backfill = conversation_identity_id.is_none() && group_id.is_none() && window.is_none();
                    let (entries, mut more, covered_to) = match since_timestamp.filter(|_| backfill) {
                        Some(since) => {
                            let (entries, covered, cut) = self.build_sibling_backfill(since);
                            (entries, cut, Some(covered))
                        }
                        None => {
                            let (entries, more) = self.build_sibling_history_response(limit, conversation_identity_id.as_deref(), group_id.as_deref(), before_timestamp, since_timestamp, window);
                            (entries, more, None)
                        }
                    };
                    let ops_seq = if backfill {
                        let (seq, ops_cut) = self.replay_sibling_journal(&peer_fp, ops_since);
                        more |= ops_cut;
                        Some(seq)
                    } else {
                        None
                    };
                    // The echo is the request's own window, not the clamped one.
                    let resp = MessageContent::SiblingHistoryResponse { entries, window: before_timestamp.zip(after_timestamp), more, covered_to, ops_seq };
                    if let Err(e) = self.send_message_content(peer_fp.clone(), &resp, None) {
                        error!("SiblingHistoryResponse could not be sent: {}", e);
                    }
                }
                serde_json::json!({"type": "noop"})
            }
            // Multi-device: history sent by a sibling; archive it.
            MessageContent::SiblingHistoryResponse { entries, window, more, covered_to, ops_seq } => {
                let my_id_now = self.my_identity_id();
                let from_sibling = self.known_remote_devices.get(&peer_fp)
                    .map(|d| my_id_now.as_deref() == Some(d.identity_id.as_str()))
                    .unwrap_or(false);
                if !from_sibling {
                    serde_json::json!({"type": "noop"})
                } else {
                    // Sibling backfill has no paging: `request_older_sibling_history` sends a request narrowed to ONE chat, so the reply (if any) also
                    // contains entries from that ONE chat. Detect that and, if a chat is open on screen, shape the reply the SAME way as
                    // `older_history`/`older_group_history` so it merges right away (Kotlin/Linux already know these two event types, so no new
                    // consumer is needed). The general "history_backfilled" notice is sent for the automatic/broad `request_sibling_backfill`
                    // reply (several or mixed chats).
                    let single_group: Option<String> = {
                        let gids: std::collections::HashSet<&str> = entries.iter().filter_map(|e| e.group_id.as_deref()).collect();
                        if gids.len() == 1 && entries.iter().all(|e| e.group_id.is_some()) {
                            gids.into_iter().next().map(|s| s.to_string())
                        } else {
                            None
                        }
                    };
                    let single_conversation: Option<String> = if single_group.is_none() {
                        let ids: std::collections::HashSet<&str> = entries.iter().filter_map(|e| e.conversation_identity_id.as_deref()).collect();
                        if ids.len() == 1 && entries.iter().all(|e| e.conversation_identity_id.is_some()) {
                            ids.into_iter().next().map(|s| s.to_string())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    // NOTE: `SiblingHistoryEntry` does not carry a separate local receive time (unlike `ArchivedMessage.timestamp`). `sent_at_ms` is
                    // already the "effective" value that `load_message_history` produces with `COALESCE(NULLIF(sent_at_ms,0), timestamp)`, so it can
                    // safely be used for the `timestamp` field too.
                    info!("Sibling history from {}: {} rows (window={})", crate::log_id(&peer_fp), entries.len(), window.is_some());
                    let (merged, press_chat) = self.apply_sibling_reply(&peer_fp, window, more, entries);
                    // Decided by the request, not by the shape of the answer:
                    // a reply with no window and no press chat that arrives while
                    // a backfill request is open, is the unscoped backfill,
                    // also when all its rows belong to one chat.
                    // A sibling push (`flush_sibling_push`) carries no `ops_seq`: it must not move the watermark.
                    let backfill = window.is_none() && press_chat.is_none() && ops_seq.is_some()
                        && self.sibling_backfill_since.get(&peer_fp).map_or(false, |s| s.0 > 0);
                    // A press answer is about its chat, empty or not.
                    let (single_group, single_conversation) = match press_chat {
                        Some(c) if self.groups.contains_key(&c) => (Some(c), None),
                        Some(c) => (None, Some(c)),
                        None if backfill => (None, None),
                        None => (single_group, single_conversation),
                    };
                    // an answer to the unscoped backfill (an empty one
                    // too) moves this sibling's watermark; a cut one asks for the rest.
                    if backfill {
                        self.note_sibling_backfill_answer(&peer_fp, covered_to, ops_seq, more);
                    }
                    if let Some(gid) = single_group {
                        serde_json::json!({"type": "older_group_history", "group_id": gid, "messages": merged})
                    } else if let Some(id) = single_conversation {
                        match self.canonical_device_for_identity(&id) {
                            Some(ck) => serde_json::json!({"type": "older_history", "peer": ck, "messages": merged}),
                            None => serde_json::json!({"type": "history_backfilled"}),
                        }
                    } else {
                        serde_json::json!({"type": "history_backfilled"})
                    }
                }
            }
            MessageContent::IntroductionRequest { intro_id, b_identity_id, b_name, b_reach, expires_at_ms, sig_ed, sig_pq } => {
                self.send_ack(&peer_fp, &message_id);
                self.handle_introduction_request(&peer_fp, &sender_identity_id, intro_id, b_identity_id, b_name, b_reach, expires_at_ms.max(0) as u64, sig_ed, sig_pq)
            }
            MessageContent::IntroductionConsent { intro_id, c_identity_id, c_name, c_reach, drop_box_id, drop_deposit_secret, c_eph_x25519_pub, c_avatar, expires_at_ms, sig_ed, sig_pq } => {
                self.send_ack(&peer_fp, &message_id);
                self.handle_introduction_consent(&peer_fp, &sender_identity_id, intro_id, c_identity_id, c_name, c_reach, drop_box_id, drop_deposit_secret, c_eph_x25519_pub, c_avatar, expires_at_ms.max(0) as u64, sig_ed, sig_pq)
            }
            MessageContent::Introduction { intro_id, c_identity_id, c_name, c_reach, drop_box_id, drop_deposit_secret, c_eph_x25519_pub, c_avatar, expires_at_ms, c_sig_ed, c_sig_pq, introducer_identity_id } => {
                self.send_ack(&peer_fp, &message_id);
                self.handle_introduction(&peer_fp, &sender_identity_id, intro_id, c_identity_id, c_name, c_reach, drop_box_id, drop_deposit_secret, c_eph_x25519_pub, c_avatar, expires_at_ms.max(0) as u64, c_sig_ed, c_sig_pq, introducer_identity_id)
            }
            MessageContent::IntroductionDecline { intro_id, sig_ed, sig_pq } => {
                self.send_ack(&peer_fp, &message_id);
                self.handle_introduction_decline(&peer_fp, &sender_identity_id, intro_id, sig_ed, sig_pq)
            }
        };
        Ok(event.to_string())
    }
}
