//! Call signalling: invites, accept, end, sweep and the call state for the UI.

use super::*;

pub(super) fn noop() -> serde_json::Value {
    serde_json::json!({"type": "noop"})
}

pub(super) static LAST_CALL_SIG: Mutex<String> = Mutex::new(String::new());

/// `(device, call id, message id)` of the last Invite sent per device and call: a re-invite withdraws the
/// previous server copy, so a device that was offline finds one Invite, not one per re-invite.
pub(super) static LAST_INVITES: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

/// A group Invite that came before the `GroupUpdate` that makes us a member
/// (a new call-only group: both are sent at once, on two paths). Replayed by
/// `replay_parked_invites` once the group is here; every check runs again then.
pub(super) struct ParkedInvite {
    group_id: String,
    peer_fp: String,
    sender_identity_id: String,
    call_id: String,
    video: bool,
    media_key: Zeroizing<Vec<u8>>,
    stream_id: Vec<u8>,
    sent_at_ms: u64,
    participants: Vec<String>,
    screen_share: bool,
}

/// Call-only groups one founder keeps; the oldest goes first (see `call_group_for`).
const MAX_CALL_GROUPS: usize = 16;

/// A call-only group the founder made but never rang is deleted after this
/// (a restart forgets `CALL_GROUPS_RUNG`; a call screen that never placed it).
const CALL_GROUP_UNUSED_MS: u64 = 10 * 60 * 1000;
/// A member drops a call group itself this long after it came, when not in its
/// call: the founder deletes it after the call, but that delete can be lost
/// (founder offline), and the strangers the group brought would stay.
const CALL_GROUP_MEMBER_MAX_MS: u64 = 60 * 60 * 1000;

/// Call-only groups rung from this device: deleted once that call is over here.
pub(super) static CALL_GROUPS_RUNG: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// A founder's `Delete` of a call-only group that came while this device is
/// still in its call: applied once the call is over here (the others talk on).
pub(super) static DEFERRED_GROUP_DELETES: Mutex<Vec<crate::packet::GroupUpdate>> = Mutex::new(Vec::new());

/// At most this many parked Invites; each also expires with `INVITE_MAX_AGE_MS`.
const MAX_PARKED_INVITES: usize = 8;

pub(super) static PARKED_INVITES: Mutex<Vec<ParkedInvite>> = Mutex::new(Vec::new());

/// Call ids we mint are `Uuid::new_v4().to_string()` (36 chars, hyphenated).
/// Anything else (empty included, which would always win a lexicographic
/// glare tie-break) is not a call id we could have minted.
fn valid_call_id(call_id: &str) -> bool {
    call_id.len() == 36
        && matches!((call_id.as_bytes().get(8), call_id.as_bytes().get(13), call_id.as_bytes().get(18), call_id.as_bytes().get(23)), (Some(b'-'), Some(b'-'), Some(b'-'), Some(b'-')))
        && call_id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && uuid::Uuid::parse_str(call_id).is_ok()
}

/// Glare tie-break both sides compute identically: hash the sorted pair of
/// call ids and the sorted pair of device fingerprints; the hash picks
/// whether the lower or the higher call id wins. Deterministic, symmetric,
/// and not steerable by minting an id like "" or "0000...".
fn glare_ours_wins(ours: &str, theirs: &str, own_fp: &str, peer_fp: &str) -> bool {
    use sha2::Digest as _;
    let (lo, hi) = if ours <= theirs { (ours, theirs) } else { (theirs, ours) };
    let (f1, f2) = if own_fp <= peer_fp { (own_fp, peer_fp) } else { (peer_fp, own_fp) };
    let h = sha2::Sha256::new_with_prefix(lo.as_bytes()).chain_update(b"\0").chain_update(hi.as_bytes()).chain_update(b"\0").chain_update(f1.as_bytes()).chain_update(b"\0").chain_update(f2.as_bytes()).finalize();
    if h[0] & 1 == 0 { ours == lo } else { ours == hi }
}

impl P2PCore {
    pub(crate) fn start_call(&mut self, peer_fp: String, video: bool) -> Result<String, String> {
        if self.call.is_some() {
            return Err("A call is already in progress".to_string());
        }
        // Ring every active device of the contact. The chat key (`canonical_peer_key`) is one device, which may be an old, dead device, so ringing only that one can leave
        // the call unanswered. The first device to answer wins (see the Accept arm).
        let invited: Vec<String> = self.fanout_targets(&peer_fp).into_iter().filter(|fp| self.ratchets.contains_key(fp)).collect();
        if invited.is_empty() {
            return Err("No session with this contact".to_string());
        }
        let call_id = uuid::Uuid::new_v4().to_string();
        let s = CallSession::new(call_id.clone(), None, video, CallPhase::Outgoing, peer_fp, invited);
        media_start(&s.my_key, s.my_sid);
        self.call = Some(s);
        self.call_broadcast(CallAction::Invite);
        info!("Call started: {} video={}", &call_id[..8], video);
        Ok(call_id)
    }

    pub(crate) fn start_group_call(&mut self, group_id: String, video: bool) -> Result<String, String> {
        // A call already running in this group: join it, never start a second one.
        if let Some(s) = self.call.as_ref().filter(|s| s.phase == CallPhase::Incoming && s.group_id.as_deref() == Some(group_id.as_str())) {
            let id = s.call_id.clone();
            self.accept_call()?;
            return Ok(id);
        }
        if self.call.is_some() {
            return Err("A call is already in progress".to_string());
        }
        let offer = group_offers().remove(&group_id).filter(|o| o.at.elapsed() < Duration::from_millis(OFFER_TTL_MS));
        if let Some(o) = offer {
            let invited = self.group_invited(&group_id, &o.peer_fp, o.participants.clone());
            let mut s = CallSession::new(o.call_id.clone(), Some(group_id.clone()), o.video, CallPhase::Incoming, o.peer_fp.clone(), invited);
            s.screen_share = o.screen_share;
            s.keys.insert(o.peer_fp.clone(), (o.media_key.clone(), o.stream_id.clone()));
            s.joined.insert(o.peer_fp.clone());
            let id = o.call_id.clone();
            // Kept: after leaving, "Attend" shows again.
            group_offers().insert(group_id, o);
            self.call = Some(s);
            self.accept_call()?;
            info!("Joined group call {}", id.chars().take(8).collect::<String>());
            return Ok(id);
        }
        let invited = self.group_call_devices(&group_id)?;
        if invited.is_empty() {
            return Err("No members to call".to_string());
        }
        let call_id = uuid::Uuid::new_v4().to_string();
        if self.groups.get(&group_id).map_or(false, |g| g.hidden) {
            CALL_GROUPS_RUNG.lock().unwrap_or_else(|p| p.into_inner()).push(group_id.clone());
        }
        let s = CallSession::new(call_id.clone(), Some(group_id), video, CallPhase::Outgoing, String::new(), invited);
        media_start(&s.my_key, s.my_sid);
        self.call = Some(s);
        self.call_broadcast(CallAction::Invite);
        // My other devices never get an Invite of it: no "Attend" there either.
        self.silence_siblings(CallAction::Joined);
        info!("Group call started: {} video={}", &call_id[..8], video);
        Ok(call_id)
    }

    /// The call-only (hidden) group for a "new call" with several contacts:
    /// the one made before for exactly these contacts, else a new one named
    /// `name`. Members need no acceptance (a founder's Add makes the group
    /// on their side). The caller then rings it with `start_group_call`.
    pub(crate) fn call_group_for(&mut self, identity_ids: Vec<String>, name: &str) -> Result<String, String> {
        let me = self.my_identity_id().ok_or("No identity")?;
        let mut ids: Vec<String> = identity_ids.into_iter().filter(|id| *id != me).collect();
        ids.sort();
        ids.dedup();
        if ids.len() < 2 {
            return Err("Pick at least two contacts".to_string());
        }
        if let Some(id) = ids.iter().find(|id| !self.identity_to_contact.contains_key(id.as_str())) {
            return Err(format!("Not a contact: {}", crate::log_id(id)));
        }
        let same = |g: &crate::group::Group| {
            let mut m = g.other_members(&me);
            m.sort();
            g.hidden && g.founder_identity_id == me && m == ids
        };
        if let Some(g) = self.groups.values().find(|g| same(g)) {
            return Ok(g.group_id.clone());
        }
        // Keep the newest call groups only: each counts against the held-group caps.
        let mut mine: Vec<(u64, String)> = self.groups.values()
            .filter(|g| g.hidden && g.founder_identity_id == me)
            .map(|g| (g.created_at, g.group_id.clone()))
            .collect();
        mine.sort();
        while mine.len() >= MAX_CALL_GROUPS {
            let (_, old) = mine.remove(0);
            if let Err(e) = self.delete_group(&old) {
                warn!("Old call group not deleted: {}", e);
                break;
            }
        }
        let mut name: String = name.trim().chars().take(64).collect();
        if name.is_empty() {
            name = "Call".to_string();
        }
        let gid = self.create_group(name)?;
        if let Some(g) = self.groups.get_mut(&gid) {
            g.hidden = true;
        }
        self.persist_group_or_rollback(&gid, None)?;
        for id in &ids {
            if let Err(e) = self.invite_to_group(&gid, id) {
                let _ = self.delete_group(&gid);
                return Err(e);
            }
        }
        Ok(gid)
    }

    pub(crate) fn accept_call(&mut self) -> Result<(), String> {
        let s = self.call.as_mut().ok_or("No call")?;
        if s.phase != CallPhase::Incoming {
            return Err("No call to answer".to_string());
        }
        s.phase = CallPhase::Active;
        s.connected_at = current_time_ms();
        s.connected = Some(Instant::now());
        media_start(&s.my_key, s.my_sid);
        for fp in &s.joined {
            if let Some((k, sid)) = s.keys.get(fp) {
                media_add_remote(fp, k, sid);
            }
        }
        // Register the relay addresses now (see `relay_listen_keys`).
        self.server_sweep_at = 0;
        self.call_broadcast(CallAction::Accept);
        // A group call: siblings also hide its "Attend"; a 1:1 call they only stop ringing.
        let joined = if self.call.as_ref().map_or(false, |s| s.group_id.is_some()) { CallAction::Joined } else { CallAction::Busy };
        self.silence_siblings(joined);
        Ok(())
    }

    /// Answered or rejected here: my other devices that ring for the same
    /// call stop (see the sibling check in the Reject/Busy/Hangup arm).
    fn silence_siblings(&mut self, action: CallAction) {
        let Some((cid, gid, video, ss)) = self.call.as_ref().map(|s| (s.call_id.clone(), s.group_id.clone(), s.video, s.my_screen_share)) else { return };
        for fp in self.sibling_active_devices() {
            self.send_call_signal(&fp, &cid, gid.clone(), video, action, None, Vec::new(), ss);
        }
    }

    /// This device's screen-share flag for `call_id`'s signals (false when we
    /// hold no such session: a Busy/Hangup reply about a call we do not have).
    fn my_screen_share_for(&self, call_id: &str) -> bool {
        self.call.as_ref().filter(|s| s.call_id == call_id).map_or(false, |s| s.my_screen_share)
    }

    /// Chat key for `record_call_history`: `group:<id>`, else `id:<identity>`
    /// so a revoked device does not orphan the contact's history.
    fn call_history_chat_key(&self, s: &CallSession) -> String {
        match &s.group_id {
            Some(gid) => format!("group:{}", gid),
            None => self.call_history_peer_key(&s.peer_fp),
        }
    }

    pub(crate) fn call_history_peer_key(&self, peer_fp: &str) -> String {
        match self.known_remote_devices.get(peer_fp) {
            Some(d) => format!("id:{}", d.identity_id),
            None => self.canonical_peer_key(peer_fp),
        }
    }

    /// Local screen-share toggle: records the flag on the session and tells
    /// every joined device (invited ones while still ringing) with an `Accept`
    /// signal, the only flag-carrying action that is idempotent for a peer
    /// already in the call (same key ⇒ no Accept reply loop). The peer records
    /// it as its `screen_share` view; `call_state_json` reports both flags.
    pub(crate) fn set_call_screen_share(&mut self, sharing: bool) -> Result<(), String> {
        // Still ringing here: the flag goes out as an `Accept`, which the caller
        // would take as the answer. Nothing to share before the call is answered.
        if self.call.as_ref().map_or(false, |s| s.phase == CallPhase::Incoming) {
            return Err("Call not answered".to_string());
        }
        let Some(mut s) = self.call.take() else { return Err("No call".to_string()) };
        s.my_screen_share = sharing;
        // Outgoing: `screen_share` mirrors my own flag; incoming it is the
        // caller's, which only their signals may change.
        if s.host_is_me {
            s.screen_share = sharing;
        }
        media_set_source_kind(if sharing { SourceKind::Screen } else { SourceKind::Camera });
        let mut to: Vec<String> = s.joined.iter().cloned().collect();
        if to.is_empty() {
            to = s.invited.clone();
        }
        // `call_signal` with Accept carries our pair key, so the peer's Accept
        // arm accepts it (idempotent: same key, no reply) and records the flag.
        for fp in &to {
            self.call_signal(fp, &s, CallAction::Accept);
        }
        self.call = Some(s);
        Ok(())
    }

    /// Toggle host mute-all (`CallAction::MuteAll`). Only the host/initiator
    /// may send it (see the handler); a non-host gets an error and nothing is
    /// sent. JNI (parent batch):
    /// `Java_com_p2p_messenger_P2PLib_callMuteAll(callId) -> boolean`.
    pub(crate) fn send_mute_all(&mut self, call_id: &str) -> Result<(), String> {
        let Some(s) = self.call.as_mut().filter(|s| s.call_id == call_id) else { return Err("No such call".to_string()) };
        if !s.host_is_me {
            return Err("Only the call host can mute all".to_string());
        }
        s.muted_all = !s.muted_all;
        let (gid, video, ss, mut to) = (s.group_id.clone(), s.video, s.my_screen_share, s.joined.iter().cloned().collect::<Vec<String>>());
        if to.is_empty() {
            to = s.invited.clone();
        }
        for fp in &to {
            self.send_call_signal(fp, call_id, gid.clone(), video, CallAction::MuteAll, None, Vec::new(), ss);
        }
        Ok(())
    }

    /// Reject while ringing, hang up otherwise.
    pub(crate) fn end_call(&mut self) {
        self.end_call_with("local");
    }

    /// `end_call`, with the reason `call_state_json` reports afterwards.
    pub(super) fn end_call_with(&mut self, reason: &str) {
        match self.call.as_ref().map(|s| (s.phase, s.group_id.is_some())) {
            Some((CallPhase::Incoming, _)) => self.silence_siblings(CallAction::Busy),
            // Left a group call: my other devices show its "Attend" again.
            Some((CallPhase::Active | CallPhase::Outgoing, true)) => self.silence_siblings(CallAction::Hangup),
            _ => {}
        }
        let Some(s) = self.call.take() else { return };
        // Structured call-history row (see `archive::record_call_history`):
        // a connected call that ended here, or an outgoing call never answered.
        // Missed *incoming* calls are recorded in `log_missed_call` instead.
        {
            let now = current_time_ms();
            let hist = match (s.phase, reason) {
                (CallPhase::Active, _) => Some(("ended", if s.connected_at > 0 { now.saturating_sub(s.connected_at) } else { now.saturating_sub(s.started_at) })),
                // Hung up or timed out before anyone answered.
                (CallPhase::Outgoing, _) => Some(("no_answer", 0)),
                // I rejected it while it rang.
                (CallPhase::Incoming, "local") => Some(("declined", 0)),
                _ => None,
            };
            if let Some((kind, dur)) = hist {
                let chat_key = self.call_history_chat_key(&s);
                self.record_call_history(&chat_key, &s.call_id, kind, dur, s.video, s.host_is_me);
            }
        }
        let (action, to) = if s.phase == CallPhase::Incoming {
            (CallAction::Reject, vec![s.peer_fp.clone()])
        } else {
            (CallAction::Hangup, s.invited.clone())
        };
        for fp in to {
            self.call_signal(&fp, &s, action);
        }
        media_stop();
        // Left a group call that goes on: "Attend" shows at once, from the
        // keys of someone still in it, not after the next re-invite reaches us.
        if let (Some(gid), "local", CallPhase::Active) = (&s.group_id, reason, s.phase) {
            if s.joined.is_empty() {
                self.group_call_ended(&s);
            } else if let Some((fp, (key, sid))) = s.keys.iter().find(|(fp, _)| s.joined.contains(*fp)) {
                group_offers().insert(gid.clone(), GroupOffer {
                    call_id: s.call_id.clone(), video: s.video, screen_share: s.screen_share, peer_fp: fp.clone(),
                    media_key: key.clone(), stream_id: sid.clone(),
                    participants: s.invited.clone(), at: Instant::now(),
                });
                self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
            }
        }
        // A group call keeps re-inviting every device not in it; `last_call_end`
        // holds only the latest call, so the next call's end would let it ring again.
        if s.group_id.is_some() {
            never_ring_again(&s.call_id);
        }
        self.last_call_end = Some((s.call_id, reason.to_string()));
    }

    /// The last participant of a group call is gone: every member device drops
    /// its "Attend" (`CallAction::Ended`), mine too.
    fn group_call_ended(&mut self, s: &CallSession) {
        let Some(gid) = s.group_id.clone() else { return };
        // Same devices the re-invite reaches (`call_sweep_inner`): every one that may hold an offer.
        let mut to = s.invited.clone();
        for fp in self.group_call_devices(&gid).unwrap_or_default() {
            if !to.contains(&fp) {
                to.push(fp);
            }
        }
        for fp in to {
            self.send_call_signal(&fp, &s.call_id, Some(gid.clone()), s.video, CallAction::Ended, None, Vec::new(), s.my_screen_share);
        }
        // Over for good: a late Accept of it gets a Hangup (see the Accept arm).
        remember_ended(&s.call_id, ENDED);
        if group_offers().remove(&gid).is_some() {
            self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
        }
    }

    /// What `groupCallOffer` reports for [group_id].
    pub(crate) fn group_call_offer(&self, group_id: &str) -> i32 {
        let offers = group_offers();
        let Some(o) = offers.get(group_id).filter(|o| o.at.elapsed() < Duration::from_millis(OFFER_TTL_MS)) else { return 0 };
        if self.call.as_ref().map_or(false, |s| s.call_id == o.call_id && s.phase != CallPhase::Incoming) {
            return 0;
        }
        if sibling_in_call(&o.call_id) {
            return 0;
        }
        if o.video { 2 } else { 1 }
    }

    /// Devices a group call we did not start signals to: every member's
    /// recently seen device, plus the devices the caller rang that are active
    /// devices of a member here, plus the caller; never mine.
    fn group_invited(&self, gid: &str, caller: &str, participants: Vec<String>) -> Vec<String> {
        let mut invited = self.group_call_devices(gid).unwrap_or_default();
        let own = self.get_active_own_device_fingerprint().unwrap_or_default();
        let me = self.my_identity_id().unwrap_or_default();
        let member_devices: HashSet<String> = self.groups.get(gid)
            .map(|g| g.other_members(&me).iter().flat_map(|id| self.active_devices_for_identity(id)).collect())
            .unwrap_or_default();
        for fp in participants.into_iter().take(MAX_INVITE_PARTICIPANTS) {
            if fp != own && member_devices.contains(&fp) && !invited.contains(&fp) {
                invited.push(fp);
            }
        }
        if !invited.iter().any(|f| f == caller) {
            invited.push(caller.to_string());
        }
        invited
    }

    pub(super) fn group_call_devices(&self, group_id: &str) -> Result<Vec<String>, String> {
        let me = self.my_identity_id().ok_or("No identity")?;
        let group = self.groups.get(group_id).cloned_group()?;
        // All devices of every member (see `start_call` for why not one).
        Ok(group
            .other_members(&me)
            .iter()
            .flat_map(|id| self.active_devices_for_identity(id))
            .filter(|fp| self.device_recently_seen(fp))
            .collect())
    }

    pub(super) fn call_broadcast(&mut self, action: CallAction) {
        let Some(s) = self.call.take() else { return };
        for fp in &s.invited {
            self.call_signal(fp, &s, action);
        }
        self.call = Some(s);
    }

    pub(super) fn call_signal(&mut self, fp: &str, s: &CallSession, action: CallAction) {
        let with_keys = matches!(action, CallAction::Invite | CallAction::Accept);
        let keys = with_keys.then(|| (pair_key(&s.my_key, fp).to_vec(), s.my_sid.to_vec()));
        // a group invite names everyone rung, so callees connect to each
        // other even when each thinks the other is stale.
        let participants = if action == CallAction::Invite && s.group_id.is_some() { s.invited.clone() } else { Vec::new() };
        self.send_call_signal(fp, &s.call_id, s.group_id.clone(), s.video, action, keys, participants, s.my_screen_share);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_call_signal(&mut self, fp: &str, call_id: &str, group_id: Option<String>, video: bool, action: CallAction, keys: Option<(Vec<u8>, Vec<u8>)>, participants: Vec<String>, screen_share: bool) {
        let (media_key, stream_id) = keys.unwrap_or_default();
        let content = MessageContent::Call {
            call_id: call_id.to_string(),
            action,
            group_id,
            video,
            media_key,
            stream_id,
            sent_at_ms: current_time_ms(),
            participants,
            screen_share,
        };
        self.call_signal_sending = true;
        let sent = self.send_message_content(fp.to_string(), &content, None);
        self.call_signal_sending = false;
        match sent {
            Err(e) => warn!("Call signal could not be sent ({:?} -> {}): {}", action, &fp[..8.min(fp.len())], e),
            Ok((message_id, _)) if action == CallAction::Invite => {
                let prev = LAST_INVITES.lock().ok().and_then(|mut last| {
                    let prev = last.iter().position(|(f, c, _)| f == fp && c == call_id).map(|i| last.remove(i).2);
                    // ponytail: 64 entries, the oldest dropped; enough for the devices of a few calls.
                    if last.len() >= 64 {
                        last.remove(0);
                    }
                    last.push((fp.to_string(), call_id.to_string(), message_id));
                    prev
                });
                if let Some(prev) = prev {
                    self.cancel_server_deposit(&prev);
                }
            }
            Ok(_) => {}
        }
    }

    /// `update` (a founder's Delete of a call-only group) is held while this
    /// device is in that group's call. True when held.
    pub(crate) fn defer_call_group_delete(&self, update: &crate::packet::GroupUpdate) -> bool {
        if self.call.as_ref().and_then(|s| s.group_id.as_deref()) != Some(update.group_id.as_str()) {
            return false;
        }
        let mut d = DEFERRED_GROUP_DELETES.lock().unwrap_or_else(|p| p.into_inner());
        if !d.iter().any(|u| u.group_id == update.group_id) {
            d.push(update.clone());
        }
        true
    }

    /// Call-only groups end with their call: the founder deletes its group
    /// for everyone once its own call in it is over; a member applies a
    /// `Delete` that came during its call afterwards.
    pub(super) fn sweep_call_groups(&mut self) {
        let in_call = self.call.as_ref().and_then(|s| s.group_id.clone());
        let deferred: Vec<crate::packet::GroupUpdate> = {
            let mut d = DEFERRED_GROUP_DELETES.lock().unwrap_or_else(|p| p.into_inner());
            let (now, later): (Vec<_>, Vec<_>) = std::mem::take(&mut *d).into_iter().partition(|u| in_call.as_deref() != Some(u.group_id.as_str()));
            *d = later;
            now
        };
        for u in deferred {
            if let Err(e) = self.process_group_update(&u) {
                warn!("Deferred call group delete failed: {}", e);
            }
        }
        let Some(me) = self.my_identity_id() else { return };
        let now = current_time_ms();
        let rung: Vec<String> = CALL_GROUPS_RUNG.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let done: Vec<String> = self.groups.values()
            .filter(|g| g.hidden && g.founder_identity_id == me && in_call.as_deref() != Some(g.group_id.as_str()))
            .filter(|g| rung.contains(&g.group_id) || now.saturating_sub(g.created_at) > CALL_GROUP_UNUSED_MS)
            .map(|g| g.group_id.clone())
            .collect();
        for gid in done {
            CALL_GROUPS_RUNG.lock().unwrap_or_else(|p| p.into_inner()).retain(|g| *g != gid);
            match self.delete_group(&gid) {
                Ok(()) => info!("Call group deleted after its call"),
                Err(e) => warn!("Call group not deleted: {}", e),
            }
        }
        let stale: Vec<String> = self.groups.values()
            .filter(|g| g.hidden && g.founder_identity_id != me && in_call.as_deref() != Some(g.group_id.as_str()))
            .filter(|g| now.saturating_sub(g.created_at) > CALL_GROUP_MEMBER_MAX_MS)
            .map(|g| g.group_id.clone())
            .collect();
        for gid in stale {
            info!("Call group dropped: no delete from its founder");
            self.remove_group_locally(&gid);
        }
    }

    /// Runs the Invites parked for `group_id` (see `ParkedInvite`) now that
    /// the group is held; their UI events go out with the next poll.
    pub(crate) fn replay_parked_invites(&mut self, group_id: &str) {
        let mine: Vec<ParkedInvite> = {
            let mut parked = PARKED_INVITES.lock().unwrap_or_else(|p| p.into_inner());
            let (mine, rest): (Vec<ParkedInvite>, Vec<ParkedInvite>) = std::mem::take(&mut *parked).into_iter().partition(|p| p.group_id == group_id);
            *parked = rest;
            mine
        };
        for p in mine {
            let ev = self.handle_call_signal(
                &p.peer_fp, &p.sender_identity_id, p.call_id, CallAction::Invite, Some(p.group_id), p.video,
                p.media_key.to_vec(), p.stream_id, p.sent_at_ms, p.participants, p.screen_share,
            );
            if ev.get("type").and_then(|t| t.as_str()) != Some("noop") {
                self.attachment_events.push(ev.to_string());
            }
        }
    }

    /// `receive_message` arm for `MessageContent::Call`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_call_signal(
        &mut self,
        peer_fp: &str,
        sender_identity_id: &str,
        call_id: String,
        action: CallAction,
        group_id: Option<String>,
        video: bool,
        media_key: Vec<u8>,
        stream_id: Vec<u8>,
        sent_at_ms: u64,
        participants: Vec<String>,
        screen_share: bool,
    ) -> serde_json::Value {
        let now = current_time_ms();
        let keys_ok = media_key.len() == 32 && stream_id.len() == 8;
        let is_member = |core: &P2PCore, gid: &str| {
            core.groups.get(gid).map_or(false, |g| g.members.iter().any(|m| m.identity_id == sender_identity_id))
        };
        // `call_id` is the peer's string: only the hyphenated UUID shape we
        // mint is a call id (an empty one would win every glare tie-break).
        // Never byte-slice it (a multi-byte char at the cut panics).
        if !valid_call_id(&call_id) {
            return noop();
        }
        // A blocked contact never rings, answers, or rejoins a call here --
        // rechecked per signal, not only at packet level / call start.
        if self.is_blocked(sender_identity_id) {
            return noop();
        }
        info!("Arama sinyali: {:?} arama={} kimden={}", action, call_id.chars().take(8).collect::<String>(), peer_fp.chars().take(8).collect::<String>());
        match action {
            CallAction::Invite => {
                // ponytail: the age compares two devices' clocks, so a caller
                // more than a minute behind never rings and one ahead can ring
                // late. A clock-free age needs the time the server held the item;
                // `MailItem.deposited_at_ms` is the server's clock, which this
                // device cannot compare with its own.
                // Not from the future either: a `sent_at_ms` far ahead passed
                // the age test for good, and a held invite rang whenever it
                // was delivered.
                if !keys_ok || sent_at_ms == 0 || now.abs_diff(sent_at_ms) > INVITE_MAX_AGE_MS {
                    return noop();
                }
                // 1:1 rings only from a contact (a group co-member with a
                // pairwise session is not one).
                if group_id.is_none() && !self.identity_to_contact.contains_key(sender_identity_id) {
                    return noop();
                }
                if let Some(gid) = &group_id {
                    if !is_member(self, gid) {
                        if !self.groups.contains_key(gid) {
                            let mut parked = PARKED_INVITES.lock().unwrap_or_else(|p| p.into_inner());
                            parked.retain(|p| now.abs_diff(p.sent_at_ms) <= INVITE_MAX_AGE_MS && p.call_id != call_id);
                            if parked.len() >= MAX_PARKED_INVITES {
                                parked.remove(0);
                            }
                            parked.push(ParkedInvite {
                                group_id: gid.clone(), peer_fp: peer_fp.to_string(), sender_identity_id: sender_identity_id.to_string(),
                                call_id, video, media_key: Zeroizing::new(media_key), stream_id, sent_at_ms, participants, screen_share,
                            });
                        }
                        return noop();
                    }
                    // An Invite after the call's `Ended` brings "Attend" back (the
                    // Ended may have come from a participant that only lost sight of
                    // the others), but never rings: see the `early_hangup` check below.
                    let offer = GroupOffer {
                        call_id: call_id.clone(), video, screen_share, peer_fp: peer_fp.to_string(),
                        media_key: Zeroizing::new(media_key.clone()), stream_id: stream_id.clone(),
                        participants: participants.clone(), at: Instant::now(),
                    };
                    let changed = group_offers().insert(gid.clone(), offer).map_or(true, |old| old.call_id != call_id);
                    if changed {
                        self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
                    }
                    // An Invite of the group call I am in: its sender lost me.
                    if self.call.as_ref().map_or(false, |s| s.call_id == call_id && s.phase == CallPhase::Active && s.group_id.as_deref() == Some(gid.as_str())) {
                        return self.rejoin_group_peer(peer_fp, media_key, stream_id);
                    }
                    // My other device is in it: never ring here. The re-Invite
                    // refreshes the entry, so a long call stays suppressed
                    // while the sibling is alive (and only then).
                    if sibling_in_call(&call_id) {
                        sibling_remember(&call_id);
                        return noop();
                    }
                }
                // The call already ended here (its offer is kept above); also a Hangup that overtook its
                // Invite (two envelopes, two paths).
                let (caller_hung_up, early_hangup) = EARLY_HANGUP
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .filter(|(id, _)| *id == call_id)
                    .fold((false, false), |(c, e), (_, fp)| (c || fp == peer_fp, e || fp == peer_fp || fp.is_empty() || fp == ENDED));
                if caller_hung_up {
                    if let Some(gid) = &group_id {
                        group_offers().remove(gid);
                    }
                }
                if early_hangup || self.last_call_end.as_ref().map_or(false, |(id, _)| *id == call_id) {
                    return noop();
                }
                let current = self.call.as_ref().map(|s| {
                    let glare = s.phase == CallPhase::Outgoing
                        && s.group_id.is_none()
                        && group_id.is_none()
                        && s.invited.iter().any(|f| f == peer_fp);
                    // The device ringing us called again: it cancelled the old
                    // call and that Hangup is late or lost.
                    let redial = s.phase == CallPhase::Incoming && s.peer_fp == peer_fp;
                    (s.call_id.clone(), glare, redial)
                });
                if let Some((ours, glare, redial)) = current {
                    if ours == call_id {
                        return noop();
                    }
                    if redial {
                        self.call = None;
                        self.last_call_end = Some((ours, "remote".to_string()));
                    } else if !glare {
                        let ss = self.my_screen_share_for(&call_id);
                        self.send_call_signal(peer_fp, &call_id, group_id, video, CallAction::Busy, None, Vec::new(), ss);
                        return noop();
                    } else {
                        // Both called each other at once. Busy from both ended
                        // both calls; instead one call wins on both sides
                        // (see `glare_ours_wins`): its caller ignores the
                        // other Invite, the other side drops its own call
                        // and rings for this one.
                        let own_fp = self.get_active_own_device_fingerprint().unwrap_or_default();
                        if glare_ours_wins(&ours, &call_id, &own_fp, peer_fp) {
                            return noop();
                        }
                        self.end_call();
                    }
                }
                let invited = match &group_id {
                    Some(gid) => self.group_invited(gid, peer_fp, participants),
                    None => vec![peer_fp.to_string()],
                };
                let mut s = CallSession::new(call_id.clone(), group_id.clone(), video, CallPhase::Incoming, peer_fp.to_string(), invited);
                s.screen_share = screen_share;
                s.keys.insert(peer_fp.to_string(), (Zeroizing::new(media_key), stream_id));
                s.joined.insert(peer_fp.to_string());
                self.call = Some(s);
                let name = self.call_title();
                serde_json::json!({
                    "type": "call", "action": "invite", "call_id": call_id,
                    "peer": self.canonical_peer_key(peer_fp), "group_id": group_id,
                    "video": video, "name": name, "screen_share": screen_share,
                })
            }
            CallAction::Accept => {
                if !keys_ok {
                    return noop();
                }
                if !self.call.as_ref().map_or(false, |s| s.call_id == call_id) {
                    // Joined (from an old offer, or answered late) a call that is
                    // over here: tell the joiner, or it sits in an empty call until
                    // the lost-media timeout. Only when the call is known to be
                    // over, not merely left by this device.
                    let over = match &group_id {
                        None => self.last_call_end.as_ref().map_or(false, |(id, _)| *id == call_id),
                        Some(_) => call_known_over(&call_id),
                    };
                    if over {
                        let ss = self.my_screen_share_for(&call_id);
                        self.send_call_signal(peer_fp, &call_id, group_id, video, CallAction::Hangup, None, Vec::new(), ss);
                    }
                    return noop();
                }
                let group = self.call.as_ref().and_then(|s| s.group_id.clone());
                let member = group.as_deref().map_or(false, |gid| is_member(self, gid));
                // Membership is rechecked now, even for an already-invited
                // device: it may have left/been removed since the Invite.
                if group.is_some() && !member {
                    return noop();
                }
                let Some(s) = self.call.as_mut() else { return noop() };
                if s.retired.contains(&stream_id) {
                    return noop();
                }
                if !s.invited.iter().any(|f| f == peer_fp) {
                    if !member {
                        return noop();
                    }
                    s.invited.push(peer_fp.to_string());
                }
                let was_active = s.phase == CallPhase::Active;
                let new_key = s.keys.insert(peer_fp.to_string(), (Zeroizing::new(media_key.clone()), stream_id.clone())).is_none();
                s.joined.insert(peer_fp.to_string());
                // The packet's screen-share flag is this sender's current sharing state.
                s.screen_share = screen_share;
                // Group: a joiner we never sent our key to (it was missing
                // from our invited list, or its Accept reached us before the
                // Invite did on its side) would hear nothing from us. Answer a
                // first-seen key once; the reply carries a known key back, so
                // it stops there.
                let reply = (was_active && new_key && s.group_id.is_some())
                    .then(|| (s.call_id.clone(), s.group_id.clone(), s.video, s.my_screen_share, (pair_key(&s.my_key, peer_fp).to_vec(), s.my_sid.to_vec())));
                let mut stop_ringing = Vec::new();
                if s.phase == CallPhase::Outgoing {
                    s.phase = CallPhase::Active;
                    s.connected_at = now;
                    s.connected = Some(Instant::now());
                    // 1:1 rang several devices of one person: answered on
                    // this one, silence the others.
                    if s.group_id.is_none() {
                        stop_ringing = s.invited.iter().filter(|f| *f != peer_fp).cloned().collect();
                        s.invited = vec![peer_fp.to_string()];
                        s.peer_fp = peer_fp.to_string();
                    }
                }
                if s.phase == CallPhase::Active {
                    media_add_remote(peer_fp, &media_key, &stream_id);
                    self.server_sweep_at = 0;
                }
                if !stop_ringing.is_empty() {
                    let (cid, video, ss) = (s.call_id.clone(), s.video, s.my_screen_share);
                    // Busy, not Hangup: a Hangup there means "the caller gave
                    // up" and logged a false missed call.
                    for fp in stop_ringing {
                        self.send_call_signal(&fp, &cid, None, video, CallAction::Busy, None, Vec::new(), ss);
                    }
                }
                if let Some((cid, gid, video, ss, keys)) = reply {
                    self.send_call_signal(peer_fp, &cid, gid, video, CallAction::Accept, Some(keys), Vec::new(), ss);
                }
                serde_json::json!({"type": "call", "action": "accept", "call_id": call_id, "peer": self.canonical_peer_key(peer_fp)})
            }
            CallAction::Ended => {
                let Some(gid) = group_id.filter(|g| is_member(self, g)) else { return noop() };
                // Only from a device known to be in the call: the one whose
                // Invite we hold, or one in the call that rings here. Any other
                // member could stop every ring of a running call.
                let (ringing, from_ringing) = self
                    .call
                    .as_ref()
                    .filter(|s| s.call_id == call_id && s.phase == CallPhase::Incoming && s.group_id.as_deref() == Some(gid.as_str()))
                    .map_or((false, false), |s| (true, s.peer_fp == peer_fp || s.joined.contains(peer_fp)));
                let from_offer = group_offers().get(&gid).map_or(false, |o| o.call_id == call_id && o.peer_fp == peer_fp);
                if !from_offer && !from_ringing {
                    return noop();
                }
                remember_ended(&call_id, ENDED);
                sibling_forget(&call_id);
                let gone = group_offers().get(&gid).map_or(false, |o| o.call_id == call_id);
                if gone {
                    group_offers().remove(&gid);
                    self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
                }
                // Still ringing here for the call that just ended: stop.
                if ringing {
                    self.call = None;
                    self.last_call_end = Some((call_id.clone(), "remote".to_string()));
                    return serde_json::json!({
                        "type": "call", "action": "hangup", "call_id": call_id,
                        "peer": self.canonical_peer_key(peer_fp), "ended": true, "missed": false,
                    });
                }
                noop()
            }
            CallAction::MuteAll => {
                // Host-only toggle: the initiator (outgoing: me, so a sibling
                // device of mine; incoming: the ringing device). Anyone else
                // is ignored, so no participant can mute the call for others.
                let from_me = self.my_identity_id().as_deref() == Some(sender_identity_id);
                let Some(s) = self.call.as_mut().filter(|s| s.call_id == call_id) else { return noop() };
                let is_host = if s.host_is_me { from_me } else { s.host_fp == peer_fp };
                if !is_host {
                    return noop();
                }
                s.muted_all = !s.muted_all;
                let muted_all = s.muted_all;
                s.screen_share = screen_share;
                serde_json::json!({
                    "type": "call", "action": "mute_all", "call_id": call_id,
                    "peer": self.canonical_peer_key(peer_fp), "fp": peer_fp,
                    "muted_all": muted_all, "screen_share": screen_share,
                })
            }
            CallAction::Reject | CallAction::Busy | CallAction::Hangup | CallAction::Joined => {
                let from_me = self.my_identity_id().as_deref() == Some(sender_identity_id);
                if action == CallAction::Joined && !from_me {
                    return noop();
                }
                // The device that kept the offer alive left. The call may go
                // on without it: the next inviter (`is_call_inviter`) renews
                // the offer within the grace, else it expires then.
                if let (CallAction::Hangup, Some(gid)) = (action, &group_id) {
                    if let Some(o) = group_offers().get_mut(gid).filter(|o| o.call_id == call_id && o.peer_fp == peer_fp) {
                        if let Some(short) = Instant::now().checked_sub(Duration::from_millis(OFFER_TTL_MS - OFFER_HANGUP_GRACE_MS)) {
                            o.at = o.at.min(short);
                        }
                    }
                }
                // My other device answered or rejected this call: stop ringing
                // here, nothing to tell anyone. Never ends a call I am in.
                if from_me {
                    if let Some(gid) = &group_id {
                        let changed = {
                            let had = sibling_in_call(&call_id);
                            if action == CallAction::Joined {
                                sibling_remember(&call_id);
                            } else if action == CallAction::Hangup && had {
                                sibling_forget(&call_id);
                            }
                            had != sibling_in_call(&call_id)
                        };
                        if changed {
                            self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
                        }
                    }
                    if !self.call.as_ref().map_or(true, |s| s.call_id == call_id) {
                        return noop();
                    }
                    if self.call.as_ref().map_or(false, |s| s.phase != CallPhase::Incoming) {
                        return noop();
                    }
                    if self.call.take().is_none() {
                        // Invite not here yet: it must not ring later. "" = any sender.
                        remember_ended(&call_id, "");
                        return noop();
                    }
                    // A group call keeps re-inviting: `last_call_end` alone is
                    // replaced by the next call that ends here.
                    if group_id.is_some() {
                        never_ring_again(&call_id);
                    }
                    self.last_call_end = Some((call_id.clone(), "elsewhere".to_string()));
                    return serde_json::json!({
                        "type": "call", "action": "busy", "call_id": call_id,
                        "peer": self.canonical_peer_key(peer_fp), "ended": true, "missed": false,
                    });
                }
                let Some(s) = self.call.as_mut() else {
                    // Cancelled before its Invite got here: see the Invite arm.
                    // Only a plausible Hangup is remembered: a known caller
                    // (contact, or current group member / a sender named by
                    // the group offer) whose Hangup is recent enough that
                    // its Invite could still ring. Anything else is noise
                    // that must not evict validated `Ended`/`""` entries.
                    if action == CallAction::Hangup && sent_at_ms != 0 && now.abs_diff(sent_at_ms) <= INVITE_MAX_AGE_MS {
                        let known = self.identity_to_contact.contains_key(sender_identity_id)
                            || self.known_remote_devices.contains_key(peer_fp)
                            || group_id.as_deref().map_or(false, |gid| is_member(self, gid) || group_offers().get(gid).map_or(false, |o| o.call_id == call_id));
                        if known {
                            remember_ended(&call_id, peer_fp);
                        }
                    }
                    return noop();
                };
                if s.call_id != call_id {
                    return noop();
                }
                let was_invited = s.invited.iter().any(|f| f == peer_fp);
                if let Some((_, sid)) = s.keys.remove(peer_fp) {
                    s.retired.insert(sid);
                }
                s.joined.remove(peer_fp);
                media_remove_remote(peer_fp);
                // A group member that left is not rung again (`call_sweep_inner`).
                if action != CallAction::Hangup || s.group_id.is_some() {
                    s.invited.retain(|f| f != peer_fp);
                }
                let over = match (&s.group_id, s.phase) {
                    // 1:1 rings every device of the contact: one that is busy
                    // leaves the others ringing, a Reject is the person's answer.
                    (None, CallPhase::Outgoing) => was_invited && (action != CallAction::Busy || s.invited.is_empty()),
                    // Only the device we talk to (or that rang us) ends it,
                    // not another device of the same contact.
                    (None, _) => s.peer_fp == peer_fp,
                    // The ring ends when the caller gives up before we answer.
                    // Others already talking: keep ringing, we can still join.
                    (Some(_), CallPhase::Incoming) => s.peer_fp == peer_fp && s.joined.is_empty(),
                    (Some(_), CallPhase::Outgoing) => s.invited.is_empty(),
                    (Some(_), CallPhase::Active) => s.joined.is_empty(),
                };
                // The caller gave up while it rang here.
                let missed = over && action == CallAction::Hangup && s.phase == CallPhase::Incoming && s.group_id.is_none();
                // A group ring that ended before I joined.
                let missed_group = over && s.phase == CallPhase::Incoming && s.group_id.is_some();
                if over {
                    if let Some(s) = self.call.take() {
                        // Devices still ringing for this call hear from nobody
                        // else that it is over.
                        if s.phase != CallPhase::Incoming {
                            // A 1:1 call answered (rejected) on one device: the
                            // others did not miss it.
                            let stop = if s.group_id.is_none() { CallAction::Busy } else { CallAction::Hangup };
                            for fp in s.invited.iter().filter(|f| *f != peer_fp) {
                                self.call_signal(fp, &s, stop);
                            }
                        }
                        // Everyone else left: I was the last one. Tell all members.
                        if s.phase == CallPhase::Active && s.group_id.is_some() {
                            self.group_call_ended(&s);
                        }
                        if s.phase == CallPhase::Active {
                            let dur = if s.connected_at > 0 { now.saturating_sub(s.connected_at) } else { now.saturating_sub(s.started_at) };
                            let chat_key = self.call_history_chat_key(&s);
                            self.record_call_history(&chat_key, &s.call_id, "ended", dur, s.video, s.host_is_me);
                        }
                    }
                    media_stop();
                    let reason = match action {
                        CallAction::Reject => "rejected",
                        CallAction::Busy => "busy",
                        _ => "remote",
                    };
                    self.last_call_end = Some((call_id.clone(), reason.to_string()));
                }
                if missed {
                    self.log_missed_call(peer_fp, &call_id, video);
                }
                if missed_group {
                    if let Some(gid) = group_id.as_deref() {
                        self.record_call_history(&format!("group:{}", gid), &call_id, "missed", 0, video, false);
                    }
                }
                serde_json::json!({
                    "type": "call", "action": format!("{:?}", action).to_lowercase(),
                    "call_id": call_id, "peer": self.canonical_peer_key(peer_fp), "ended": over, "missed": missed,
                })
            }
        }
    }

    /// An Invite of the group call I am in, from a device in it that lost me
    /// (it dropped me as silent, or my Accept never reached it): take its key
    /// and answer with mine, so both sides hear each other again.
    fn rejoin_group_peer(&mut self, peer_fp: &str, media_key: Vec<u8>, stream_id: Vec<u8>) -> serde_json::Value {
        // Recheck against current state, even for a device already in the
        // call: blocked or removed members do not rejoin through an Invite.
        let identity = self.known_remote_devices.get(peer_fp).map(|d| d.identity_id.clone());
        let Some(identity) = identity else { return noop() };
        if self.is_blocked(&identity) {
            return noop();
        }
        let Some(s) = self.call.as_mut() else { return noop() };
        let Some(gid) = s.group_id.clone() else { return noop() };
        if !self.groups.get(&gid).map_or(false, |g| g.members.iter().any(|m| m.identity_id == identity)) {
            return noop();
        }
        if s.retired.contains(&stream_id) {
            return noop();
        }
        if !s.invited.iter().any(|f| f == peer_fp) {
            s.invited.push(peer_fp.to_string());
        }
        media_add_remote(peer_fp, &media_key, &stream_id);
        s.keys.insert(peer_fp.to_string(), (Zeroizing::new(media_key), stream_id));
        s.joined.insert(peer_fp.to_string());
        let (cid, gid, video, ss) = (s.call_id.clone(), s.group_id.clone(), s.video, s.my_screen_share);
        let keys = (pair_key(&s.my_key, peer_fp).to_vec(), s.my_sid.to_vec());
        self.server_sweep_at = 0;
        self.send_call_signal(peer_fp, &cid, gid, video, CallAction::Accept, Some(keys), Vec::new(), ss);
        noop()
    }

    /// The callee's trace of a 1:1 call it missed: a row in the chat, under
    /// the chat key (the caller may be a non-canonical device of the
    /// contact), for the Hangup and for the local ring timeout.
    pub(crate) fn log_missed_call(&mut self, peer_fp: &str, call_id: &str, video: bool) {
        let chat_key = self.canonical_peer_key(peer_fp);
        let id = uuid::Uuid::new_v4().to_string();
        let _ = self.archive_message(&chat_key, "received", "\u{1F4DE} Missed call".as_bytes(), Some(&id), None, None, None, crate::current_time_ms());
        let hist_key = self.call_history_peer_key(peer_fp);
        self.record_call_history(&hist_key, call_id, "missed", 0, video, false);
    }

    /// Ring timeouts + link upkeep. Every poll turn; cheap when idle.
    pub(crate) fn call_sweep(&mut self) {
        self.call_sweep_inner();
        let expired: Vec<String> = {
            let mut offers = group_offers();
            let gone: Vec<String> = offers.iter().filter(|(_, o)| o.at.elapsed() >= Duration::from_millis(OFFER_TTL_MS)).map(|(g, _)| g.clone()).collect();
            for g in &gone {
                offers.remove(g);
            }
            gone
        };
        for gid in expired {
            self.attachment_events.push(serde_json::json!({"type": "group_call_offer", "group_id": gid}).to_string());
        }
        // a `call_state` event whenever phase/participants change, so
        // the UI need not poll for transitions (the timer/media stats still
        // come from `callState`).
        let sig = match &self.call {
            Some(s) => {
                let mut j: Vec<&String> = s.joined.iter().collect();
                j.sort();
                format!("{}|{:?}|{:?}|{}|{}|{}", s.call_id, s.phase, j, s.invited.len(), s.muted_all, s.screen_share)
            }
            None => format!("idle|{:?}", self.last_call_end),
        };
        let mut last = LAST_CALL_SIG.lock().unwrap_or_else(|p| p.into_inner());
        if *last != sig {
            *last = sig;
            drop(last);
            let mut v: serde_json::Value = serde_json::from_str(&self.call_state_json()).unwrap_or_default();
            v["type"] = serde_json::json!("call_state");
            self.attachment_events.push(v.to_string());
        }
    }

    pub(super) fn call_sweep_inner(&mut self) {
        self.sweep_call_groups();
        if let Some(s) = &self.call {
            // the group caller rings members not in the call again, so a
            // device that comes online late still rings (the first Invite
            // is too old by then). Ringing devices drop the repeat (same id).
            // Growing, bounded schedule (30 s, 60 s, 120 s, 240 s, …; see
            // `reinvite_interval_ms`): cancellable because it only runs while
            // this device holds the Active group session as its inviter — a
            // Hangup/Ended that ends the session stops it, and after
            // `REINVITE_MAX_MS` it stops for good (`reinvite_done`).
            let reinvite = s.phase == CallPhase::Active && s.group_id.is_some() && !s.reinvite_done
                && !call_known_over(&s.call_id)
                && s.started.elapsed() <= Duration::from_millis(REINVITE_MAX_MS)
                && s.last_invite.elapsed() > Duration::from_millis(reinvite_interval_ms(s.reinvite_count))
                && self.is_call_inviter(s);
            if reinvite {
                let mut s = self.call.take().expect("checked above");
                s.last_invite = Instant::now();
                s.reinvite_count += 1;
                if s.started.elapsed() > Duration::from_millis(REINVITE_MAX_MS) {
                    s.reinvite_done = true;
                }
                // Also members that rejected or left: it no longer rings
                // there (`last_call_end`), it keeps their "Attend" alive.
                let mut to: Vec<String> = s.invited.clone();
                for fp in s.group_id.as_deref().and_then(|g| self.group_call_devices(g).ok()).unwrap_or_default() {
                    if !to.contains(&fp) {
                        to.push(fp);
                    }
                }
                for fp in to.iter().filter(|f| !s.joined.contains(*f)) {
                    self.call_signal(fp, &s, CallAction::Invite);
                }
                self.call = Some(s);
            }
        }
        // A participant removed from the group, or blocked, while the call
        // runs: membership was checked only at Invite/Accept.
        let not_allowed: Vec<String> = match &self.call {
            Some(s) => s.joined.iter().chain(s.invited.iter()).filter(|fp| {
                let Some(id) = self.known_remote_devices.get(*fp).map(|d| d.identity_id.clone()) else { return false };
                self.is_blocked(&id) || s.group_id.as_ref().map_or(false, |g| {
                    !self.groups.get(g).map_or(false, |g| g.member_identity_ids().contains(&id))
                })
            }).cloned().collect(),
            None => Vec::new(),
        };
        if !not_allowed.is_empty() {
            if self.call.as_ref().map_or(false, |s| s.group_id.is_none()) {
                info!("Call: peer blocked, ending call");
                self.end_call_with("remote");
                return;
            }
            if let Some(s) = self.call.as_mut() {
                for fp in &not_allowed {
                    s.joined.remove(fp);
                    s.invited.retain(|f| f != fp);
                    media_remove_remote(fp);
                }
            }
        }
        // Group call: a participant silent that long (phone died, no Hangup)
        // leaves, or every frame went on being sealed and sent to it for the
        // rest of the call. Its state packets alone arrive every second.
        // A device that never sent anything counts from when it was added.
        // It gets an Invite of the call: a device still in it answers with
        // an Accept (`rejoin_group_peer`), so a path that stalled for a while
        // does not split the call for good.
        // ponytail: a device whose signals arrive but whose media never does
        // cycles drop -> Invite -> Accept every 30 s; fine at that rate.
        let gone: Vec<String> = match self.call.as_mut().filter(|s| s.phase == CallPhase::Active && s.group_id.is_some()) {
            Some(s) => {
                let lost = Duration::from_millis(MEDIA_LOST_MS);
                let gone: Vec<String> = s.joined.iter().filter(|fp| media_rx_age(fp).map_or(false, |a| a > lost)).cloned().collect();
                for fp in &gone {
                    info!("Call: removed participant silent for {} s", MEDIA_LOST_MS / 1000);
                    s.joined.remove(fp);
                    media_remove_remote(fp);
                }
                gone
            }
            None => Vec::new(),
        };
        if !gone.is_empty() {
            let s = self.call.take().expect("checked above");
            for fp in &gone {
                self.call_signal(fp, &s, CallAction::Invite);
            }
            self.call = Some(s);
        }
        let Some(s) = &self.call else { return };
        let now = current_time_ms();
        let ringing_too_long = s.started.elapsed() > Duration::from_millis(RING_TIMEOUT_MS);
        match s.phase {
            CallPhase::Outgoing if ringing_too_long => {
                info!("Call was not answered");
                self.end_call_with("no_answer");
                return;
            }
            CallPhase::Incoming if ringing_too_long => {
                let s = self.call.take().expect("checked above");
                // Our ring timed out first (the caller's Hangup is late or
                // never comes): the same trace as that Hangup.
                if s.group_id.is_none() {
                    let (cid, v) = (s.call_id.clone(), s.video);
                    self.log_missed_call(&s.peer_fp.clone(), &cid, v);
                    self.attachment_events.push(serde_json::json!({
                        "type": "call", "action": "hangup", "call_id": s.call_id,
                        "peer": self.canonical_peer_key(&s.peer_fp), "ended": true, "missed": true,
                    }).to_string());
                }
                if let Some(gid) = s.group_id.as_deref() {
                    never_ring_again(&s.call_id);
                    self.record_call_history(&format!("group:{}", gid), &s.call_id, "missed", 0, s.video, false);
                }
                self.last_call_end = Some((s.call_id, "missed".to_string()));
                return;
            }
            CallPhase::Incoming => return,
            CallPhase::Active => {
                let quiet = s.connected.map(|c| {
                    s.joined.iter().filter_map(|fp| media_rx_age(fp)).chain([c.elapsed()]).min().unwrap_or_default()
                });
                if quiet.map_or(false, |q| q > Duration::from_millis(MEDIA_LOST_MS)) {
                    info!("Arama koptu: {} sn boyunca kimseden medya gelmedi", MEDIA_LOST_MS / 1000);
                    self.end_call_with("lost");
                    return;
                }
            }
            _ => {}
        }
        let Some(control) = &self.stream_control else { return };
        // Test knob, debug APK (`debug-hooks`) or debug build only: a `call_force_relay`
        // file in the app files dir sends all media through the server even when a
        // direct link exists.
        let force_relay = (cfg!(debug_assertions) || cfg!(feature = "debug-hooks"))
            && self
            .app_files_dir
            .as_ref()
            .map_or(false, |d| std::path::Path::new(d).join("call_force_relay").exists());
        let peers: Vec<(String, Option<PeerId>, Option<Vec<PeerId>>)> = s
            .joined
            .iter()
            .map(|fp| {
                let p = self
                    .device_to_peer_id
                    .get(fp)
                    .copied()
                    .filter(|p| !force_relay && self.swarm.as_ref().map_or(false, |sw| sw.is_connected(p)));
                // Relay only through servers the device reads at.
                let inbound = self.peer_inbound_servers(fp).map(|l| l.iter().filter_map(|s| s.parse().ok()).collect());
                (fp.clone(), p, inbound)
            })
            .collect();
        if now.saturating_sub(self.call_stats_logged_at) >= 5_000 {
            self.call_stats_logged_at = now;
            info!("Call media: {}", media_stats());
        }
        media_supervise(control, peers, self.ready_server_controls());
    }

    /// One participant of a group call re-invites the absent members: the
    /// lowest device fingerprint in it. When the caller leaves, the next one
    /// takes over, so the call stays visible ("Attend") while anyone is in it.
    fn is_call_inviter(&self, s: &CallSession) -> bool {
        let Ok(own) = self.get_active_own_device_fingerprint() else { return false };
        s.joined.iter().all(|fp| own < *fp)
    }

    pub(super) fn call_title(&self) -> String {
        let Some(s) = &self.call else { return String::new() };
        match &s.group_id {
            Some(gid) => self.groups.get(gid).map(|g| if g.hidden { self.call_group_title(g) } else { g.name.clone() })
                .unwrap_or_else(|| gid.chars().take(8).collect()),
            None => self.device_display_name(&s.peer_fp),
        }
    }

    /// A call-only group's title on this device: the other members' names
    /// (the stored name is the founder's view, which leaves the founder out).
    pub(crate) fn call_group_title(&self, g: &crate::group::Group) -> String {
        let me = self.my_identity_id().unwrap_or_default();
        g.other_members(&me).iter().map(|id| {
            self.identity_to_contact.get(id).and_then(|cid| self.contacts.get(cid)).map(|c| c.display_name.clone())
                .or_else(|| self.known_remote_devices.values().find(|d| d.identity_id == *id).map(|d| d.device_name.clone()))
                .unwrap_or_else(|| id.chars().take(8).collect())
        }).collect::<Vec<_>>().join(", ")
    }

    pub(super) fn device_display_name(&self, fp: &str) -> String {
        self.known_remote_devices
            .get(fp)
            .and_then(|d| self.identity_to_contact.get(&d.identity_id))
            .and_then(|cid| self.contacts.get(cid))
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| fp.chars().take(8).collect())
    }

    pub(crate) fn call_state_json(&self) -> String {
        let Some(s) = &self.call else {
            let (last_call_id, reason) = self.last_call_end.clone().unwrap_or_default();
            return serde_json::json!({"state": "idle", "last_call_id": last_call_id, "reason": reason}).to_string();
        };
        let mut fps: Vec<&String> = s.invited.iter().collect();
        fps.extend(s.joined.iter().filter(|f| !s.invited.contains(f)));
        let participants: Vec<serde_json::Value> = fps
            .into_iter()
            .map(|fp| serde_json::json!({
                "fp": fp,
                "peer": self.canonical_peer_key(fp),
                "name": self.device_display_name(fp),
                "joined": s.joined.contains(fp),
                "slot": media_slot_of(fp),
                "last_rx_ms": media_last_rx(fp),
                "muted": media_flags_of(fp).0,
                "video_off": media_flags_of(fp).1,
                "screen_share": media_screen_sharing_of(fp),
                "direct": self.device_to_peer_id.get(fp).map_or(false, |p| self.swarm.as_ref().map_or(false, |sw| sw.is_connected(p))),
            }))
            .collect();
        let phase = match s.phase {
            CallPhase::Outgoing => "outgoing",
            CallPhase::Incoming => "incoming",
            CallPhase::Active => "active",
        };
        serde_json::json!({
            "state": phase, "call_id": s.call_id, "group_id": s.group_id, "video": s.video,
            "peer": if s.peer_fp.is_empty() { String::new() } else { self.canonical_peer_key(&s.peer_fp) },
            "peer_identity": self.known_remote_devices.get(&s.peer_fp).map(|d| d.identity_id.clone()).unwrap_or_default(),
            "name": self.call_title(), "started_at": s.started_at, "connected_at": s.connected_at,
            "now": current_time_ms(), "participants": participants, "media": media_stats(),
            "screen_share": s.screen_share, "my_screen_share": s.my_screen_share,
            "muted_all": s.muted_all, "host_is_me": s.host_is_me,
        })
        .to_string()
    }
}

/// An Invite of `call_id` from anyone no longer rings here ("" = any sender in
/// `EARLY_HANGUP`); its "Attend" offer is still kept.
fn never_ring_again(call_id: &str) {
    remember_ended(call_id, "");
}

/// Entries of `EARLY_HANGUP`: the oldest goes first, a repeat is not stored
/// twice. Large enough that the Hangups of one busy group call do not push
/// out a call declined here.
const ENDED_MEMORY: usize = 256;

fn remember_ended(call_id: &str, sender: &str) {
    let mut early = EARLY_HANGUP.lock().unwrap_or_else(|p| p.into_inner());
    if early.iter().any(|(id, fp)| id == call_id && fp == sender) {
        return;
    }
    if early.len() >= ENDED_MEMORY {
        // Two buckets in one deque: entries from a validated sender ("" =
        // us / never-ring-again, `ENDED` = a call known over) outlive
        // unvalidated early Hangups (a peer fingerprint), which go first.
        let victim = early.iter().position(|(_, fp)| fp != ENDED && !fp.is_empty()).unwrap_or(0);
        early.remove(victim);
    }
    early.push_back((call_id.to_string(), sender.to_string()));
}

/// The group call is over (its `Ended` arrived, or this device sent it).
fn call_known_over(call_id: &str) -> bool {
    EARLY_HANGUP.lock().unwrap_or_else(|p| p.into_inner()).iter().any(|(id, fp)| id == call_id && fp == ENDED)
}
