use super::*;

#[test]
fn packet_round_trip_and_tamper() {
    let key = [7u8; 32];
    let sid = [1, 2, 3, 4, 5, 6, 7, 8];
    let p = seal_packet(&key, &sid, 42, 2, b"frame");
    let (s, seq) = packet_header(&p).unwrap();
    assert_eq!((s, seq), (sid, 42));
    assert_eq!(&open_packet(&key, &sid, seq, &p).unwrap()[5..], b"frame");
    let mut bad = p.clone();
    bad[10] ^= 1; // header is AAD
    let (s2, seq2) = packet_header(&bad).unwrap();
    assert!(open_packet(&key, &s2, seq2, &bad).is_none());
    assert!(open_packet(&[8u8; 32], &sid, seq, &p).is_none());
}

#[test]
fn every_receiver_gets_its_own_key() {
    let master = [7u8; 32];
    assert_eq!(*pair_key(&master, "bob"), *pair_key(&master, "bob"));
    assert_ne!(*pair_key(&master, "bob"), *pair_key(&master, "carol"));
    assert_ne!(*pair_key(&master, "bob"), master);
    // What we seal for bob opens with bob's key only.
    let sid = [1u8; 8];
    let p = seal_packet(&pair_key(&master, "bob"), &sid, 1, 1, b"x");
    assert!(open_packet(&pair_key(&master, "bob"), &sid, 1, &p).is_some());
    assert!(open_packet(&pair_key(&master, "carol"), &sid, 1, &p).is_none());
}

#[test]
fn frame_round_trip() {
    let f = encode_frame(b"mb_1", b"data");
    let (mb, d) = futures::executor::block_on(read_frame(&mut futures::io::Cursor::new(f))).unwrap();
    assert_eq!((mb.as_slice(), d.as_slice()), (&b"mb_1"[..], &b"data"[..]));
}

#[test]
fn replay_window() {
    let mut r = Remote::new("", 0, [0; 32], [0; 8]);
    assert!(r.is_new(5));
    r.record(5);
    assert!(!r.is_new(5));
    assert!(r.is_new(4)); // late but unseen
    r.record(200);
    assert!(!r.is_new(100)); // too old
    // Late packets down to 237 (63 behind 300) must not push 300 out of the window.
    r.record(300);
    for seq in 237..300 {
        assert!(r.is_new(seq));
        r.record(seq);
    }
    r.record(301);
    assert!(!r.is_new(300) && !r.is_new(237) && !r.is_new(236));
}

#[test]
fn send_recv_through_the_static() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    media().floors.clear();
    media_start(&[3u8; 32], [9u8; 8]);
    // Talk to ourselves: our own stream id as a remote.
    media_add_remote("self", &[3u8; 32], &[9u8; 8]);
    let packet = seal_packet(&[3u8; 32], &[9u8; 8], 1, 1, b"opus");
    media_on_packet(&packet);
    media_on_packet(&packet); // duplicate dropped
    assert_eq!(media_recv(0).unwrap(), b"\x01\x00opus");
    assert!(media_recv(0).is_none());
    // A receiver reporting 700 ms of queue on our stream is congestion.
    let mut report = [9u8; 8].to_vec();
    report.extend_from_slice(&700u16.to_be_bytes());
    report.push(1); // keyframe please
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 5, KIND_REPORT, &report));
    assert!(media_recv(0).is_none(), "reports never reach Kotlin");
    assert_eq!(media_backlog(), 7);
    assert!(media_take_keyframe_request());
    assert!(!media_take_keyframe_request());
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 6, KIND_STATE, &[1]));
    assert_eq!(media_flags_of("self"), (true, false));
    assert!(media_recv(0).is_none(), "state never reaches Kotlin");
    // A second device claiming the same stream id does not lock the first
    // out: the key decides.
    media_add_remote("thief", &[4u8; 32], &[9u8; 8]);
    // The relay address of a direction comes from that direction's key.
    assert!(relay_listen_keys().contains(&vec![3u8; 32]));
    let m = media();
    assert_ne!(*m.targets["self"].key, *m.targets["thief"].key);
    drop(m);
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 7, 1, b"mine"));
    assert_eq!(media_recv(0).unwrap(), b"\x01\x00mine");
    // A re-key keeps the slot.
    media_add_remote("self", &[5u8; 32], &[8u8; 8]);
    assert_eq!(media_slot_of("self"), Some(0));
    media_stop();
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 2, 1, b"x"));
    assert!(media_recv(0).is_none());
}

#[test]
fn one_late_frame_is_not_a_standing_queue() {
    let mut r = Remote::new("", 0, [0; 32], [0; 8]);
    for d in [100.0, 100.0, 900.0, 700.0, 100.0] {
        r.record_delay(d);
    }
    // A keyframe burst inside the window: the window minimum sees no queue.
    assert_eq!(r.take_queue_ms(), 0);
    for d in [600.0, 650.0, 620.0] {
        r.record_delay(d);
    }
    // Every packet of the window late: that is a queue.
    assert_eq!(r.take_queue_ms(), 500);
    // Empty window: the last value stands.
    assert_eq!(r.take_queue_ms(), 500);
    // The path stays at 600 ms: after two base windows that is the new base.
    r.rotate_base();
    r.record_delay(600.0);
    assert_eq!(r.take_queue_ms(), 500);
    r.rotate_base();
    r.record_delay(600.0);
    assert_eq!(r.take_queue_ms(), 0);
}

#[test]
fn a_rejoin_keeps_the_replay_floor_of_the_same_key() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    media().floors.clear();
    let (key, sid) = ([6u8; 32], [5u8; 8]);
    media_start(&[1u8; 32], [2u8; 8]);
    media_add_remote("peer", &key, &sid);
    for seq in 1..=10 {
        media_on_packet(&seal_packet(&key, &sid, seq, 1, b"a"));
    }
    while media_recv(0).is_some() {}
    // Leave and join again: the peer goes on with the same key and stream id.
    media_stop();
    media_start(&[3u8; 32], [4u8; 8]);
    media_add_remote("peer", &key, &sid);
    media_on_packet(&seal_packet(&key, &sid, 7, 1, b"old"));
    assert!(media_recv(0).is_none(), "a recorded packet is not new after a rejoin");
    media_on_packet(&seal_packet(&key, &sid, 11, 1, b"new"));
    assert_eq!(media_recv(0).unwrap(), b"\x01\x00new");
    // Removing the remote keeps its floor too.
    media_remove_remote("peer");
    media_add_remote("peer", &key, &sid);
    media_on_packet(&seal_packet(&key, &sid, 11, 1, b"again"));
    assert!(media_recv(0).is_none());
    media_stop();
}

#[test]
fn one_reporter_does_not_set_the_shared_encoder() {
    let mut m = Media::default();
    let now = current_time_ms();
    m.reports.insert("a".into(), (100, now));
    assert_eq!(reported_queue(&m), 100);
    m.reports.insert("b".into(), (65_000, now));
    m.reports.insert("c".into(), (200, now));
    assert_eq!(reported_queue(&m), 200, "the median, not the worst");
    m.reports.insert("d".into(), (65_000, now - REPORT_TTL_MS));
    assert_eq!(reported_queue(&m), 200, "stale reports do not count");
}

/// Counts what `pump_writes` hands to the stream: one entry per flush.
#[derive(Default)]
struct Flushes { pending: usize, done: Vec<usize> }
impl futures::AsyncWrite for Flushes {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        self.pending += b.len();
        std::task::Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.pending > 0 { let n = std::mem::take(&mut self.pending); self.done.push(n); }
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_close(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// `Flushes` behind a lock, so a test can watch flushes while the pump runs.
struct SharedFlushes(std::sync::Arc<std::sync::Mutex<Flushes>>);
impl futures::AsyncWrite for SharedFlushes {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        std::pin::Pin::new(&mut *g).poll_write(cx, b)
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        std::pin::Pin::new(&mut *g).poll_flush(cx)
    }
    fn poll_close(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        std::pin::Pin::new(&mut *g).poll_close(cx)
    }
}

#[test]
fn pump_fills_tor_cells() {
    assert_eq!(cell_waste(468), 0);
    assert_eq!(cell_waste(100), 368);
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt.block_on(async {
        // Three small packets queued together leave in one flush, not three half-empty cells.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        for _ in 0..3 { tx.send(vec![0u8; 100]).await.unwrap(); }
        drop(tx);
        let mut w = Flushes::default();
        pump_writes(&mut w, rx).await;
        assert_eq!(w.done, vec![300]);
        // A lone packet waits at most COALESCE_MS, then goes: paused clock,
        // no real sleep. The flush must land at ~COALESCE_MS with the
        // channel still open (not on close).
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Flushes::default()));
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(vec![0u8; 100]).await.unwrap();
        let t = tokio::time::Instant::now();
        let h = tokio::spawn(pump_writes(SharedFlushes(shared.clone()), rx));
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(COALESCE_MS - 1)).await;
        assert!(shared.lock().unwrap().done.is_empty(), "not flushed before COALESCE_MS");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let done = shared.lock().unwrap().done.clone();
        assert_eq!(done, vec![100], "flushed at COALESCE_MS, channel still open");
        let elapsed = t.elapsed();
        assert!(elapsed >= std::time::Duration::from_millis(COALESCE_MS) && elapsed <= std::time::Duration::from_millis(COALESCE_MS + 100), "flush lands near COALESCE_MS, took {elapsed:?}");
        drop(tx);
        h.await.unwrap();
    });
}

/// A relay copy is its own per server: box, stream id and bytes differ, and the receiver opens it only as a copy
/// from that server.
#[test]
fn relay_copies_are_scoped_per_server() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (key, sid) = ([7u8; 32], [6u8; 8]);
    let (s1, s2) = (PeerId::random(), PeerId::random());
    let box_at = |s: &PeerId| crate::server_client::key_bound_mailbox_id(&relay_key(&key, s)[..]).unwrap();
    assert_ne!(box_at(&s1), box_at(&s2));
    assert_ne!(box_at(&s1), crate::server_client::key_bound_mailbox_id(&key).unwrap());
    assert_ne!(relay_sid(&sid, &s1), relay_sid(&sid, &s2));
    media().floors.clear();
    media_start(&[1u8; 32], [2u8; 8]);
    media_add_remote("peer", &key, &sid);
    let copy = seal_packet(&relay_key(&key, &s1), &relay_sid(&sid, &s1), 1, 1, b"r1");
    media_on_packet_via(&copy, Some(s2));
    assert!(media_recv(0).is_none(), "not a copy from the other server");
    media_on_packet(&copy);
    assert!(media_recv(0).is_none(), "not a direct packet");
    media_on_packet_via(&copy, Some(s1));
    assert_eq!(media_recv(0).unwrap(), b"\x01\x00r1");
    media_stop();
}

/// Our copy goes to the relay the receiver reports, not to the one its frames reach us by.
#[test]
fn relay_via_follows_the_receivers_report() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (s1, s2) = (PeerId::random(), PeerId::random());
    media().floors.clear();
    media_start(&[3u8; 32], [9u8; 8]);
    media_add_remote("self", &[3u8; 32], &[9u8; 8]);
    {
        let mut m = media();
        for s in [s1, s2] {
            let (tx, _rx) = tokio::sync::mpsc::channel(1);
            std::mem::forget(_rx);
            m.relays.insert(s, Link { tx, id: 0 });
        }
    }
    // A frame from the peer through s1 does not choose s1 for our direction.
    let k = relay_key(&[3u8; 32], &s1);
    media_on_packet_via(&seal_packet(&k, &relay_sid(&[9u8; 8], &s1), 1, 1, b"a"), Some(s1));
    assert!(media().targets["self"].relay_via.is_none());
    // Its report names s2.
    let mut report = [9u8; 8].to_vec();
    report.extend_from_slice(&0u16.to_be_bytes());
    report.push(0);
    report.extend_from_slice(&relay_tag(&s2));
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 2, KIND_REPORT, &report));
    assert_eq!(media().targets["self"].relay_via.map(|(s, _)| s), Some(s2));
    // A report naming none: every relay again.
    report.truncate(11);
    media_on_packet(&seal_packet(&[3u8; 32], &[9u8; 8], 3, KIND_REPORT, &report));
    assert!(media().targets["self"].relay_via.is_none());
    media_stop();
}

#[test]
fn oversized_mailbox_and_frame_are_rejected() {
    // mailbox_len > 128.
    let mut bad_mb = 129u16.to_be_bytes().to_vec();
    bad_mb.extend_from_slice(&[0u8; 64]);
    assert!(futures::executor::block_on(read_frame(&mut futures::io::Cursor::new(bad_mb))).is_err());
    // Declared frame length above MAX_FRAME (mailbox empty).
    let mut bad_frame = 0u16.to_be_bytes().to_vec();
    bad_frame.extend_from_slice(&((MAX_FRAME + 1) as u32).to_be_bytes());
    assert!(futures::executor::block_on(read_frame(&mut futures::io::Cursor::new(bad_frame))).is_err());
}

#[test]
fn short_packets_are_rejected_without_panicking() {
    assert!(packet_header(&[]).is_none());
    assert!(packet_header(&[1u8; 16]).is_none());
    assert!(packet_header(&[1u8; HEADER_LEN + 1 + TAG_LEN - 1]).is_none());
    let mut bad_ver = seal_packet(&[1u8; 32], &[1u8; 8], 1, 1, b"x");
    bad_ver[0] = 2;
    assert!(packet_header(&bad_ver).is_none());
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    media().floors.clear();
    media_start(&[3u8; 32], [9u8; 8]);
    media_add_remote("self", &[3u8; 32], &[9u8; 8]);
    media_on_packet(&[]);
    media_on_packet(&[1u8; 10]);
    media_on_packet(&bad_ver);
    assert!(media_recv(0).is_none());
    media_stop();
}

/// (me, other fingerprint, other identity) with `other` registered as a contact.
fn signalling_pair() -> (P2PCore, String, String) {
    let mut me = P2PCore::new();
    let mut other = P2PCore::new();
    me.generate_identity("me".into()).unwrap();
    let other_fp = other.generate_identity("o".into()).unwrap().0;
    let other_id = other.my_identity_id().unwrap();
    me.known_remote_devices.insert(other_fp.clone(), other.own_devices[&other_fp].clone());
    me.register_contact_from_pairing(other_id.clone(), other_fp.clone(), "Other".to_string()).unwrap();
    (me, other_fp, other_id)
}

fn uuid_seed(n: u8) -> String {
    format!("123e4567-e89b-12d3-a456-4266141740{n:02x}")
}

#[test]
fn bad_media_key_or_stream_id_lengths_do_not_ring_or_join() {
    use crate::packet::CallAction;
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (mut me, fp, id) = signalling_pair();
    let now = current_time_ms();
    for (key_len, sid_len) in [(31, 8), (33, 8), (32, 7), (32, 9), (0, 0)] {
        let call_id = uuid_seed(0xa0 + key_len as u8);
        let ev = me.handle_call_signal(&fp, &id, call_id, CallAction::Invite, None, false, vec![1; key_len], vec![2; sid_len], now, Vec::new(), false);
        assert_eq!(ev["type"], "noop", "key={key_len} sid={sid_len}");
        assert!(me.call.is_none(), "key={key_len} sid={sid_len}");
    }
    // Blocked contact: a well-formed Invite still does not ring.
    me.blocked_identities.insert(id.clone());
    let ev = me.handle_call_signal(&fp, &id, uuid_seed(0xb0), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], now, Vec::new(), false);
    assert_eq!(ev["type"], "noop");
    assert!(me.call.is_none(), "blocked caller must not ring");
    me.blocked_identities.remove(&id);
    // Empty / non-UUID call ids never ring, even well-formed otherwise.
    for bad_id in ["", "short", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"] {
        let ev = me.handle_call_signal(&fp, &id, bad_id.into(), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], now, Vec::new(), false);
        assert_eq!(ev["type"], "noop", "{bad_id:?}");
        assert!(me.call.is_none(), "{bad_id:?}");
    }
    // A valid Invite rings; a bad-key Accept does not join it.
    let call_id = uuid_seed(0xb1);
    let ev = me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], now, Vec::new(), false);
    assert_eq!(ev["action"], "invite");
    assert!(me.call.is_some());
    let ev = me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Accept, None, false, vec![3; 16], vec![4; 8], now, Vec::new(), false);
    assert_eq!(ev["type"], "noop");
    assert!(media_slot_of(&fp).is_none(), "bad-key Accept must not add a media remote");
    assert_ne!(*me.call.as_ref().unwrap().keys[&fp].0, vec![3u8; 16], "bad-key Accept must not store its key");
    media_stop();
}

#[test]
fn stale_invite_does_not_ring() {
    use crate::packet::CallAction;
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (mut me, fp, id) = signalling_pair();
    let now = current_time_ms();
    // A wide margin: the core reads its own clock later, so `+ 1` ms in the
    // future fell back inside the window on a loaded machine and rang.
    let margin = 60_000;
    for sent in [now - INVITE_MAX_AGE_MS - margin, now + INVITE_MAX_AGE_MS + margin, 0] {
        let ev = me.handle_call_signal(&fp, &id, uuid_seed(0xc0), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], sent, Vec::new(), false);
        assert_eq!(ev["type"], "noop", "sent={sent}");
        assert!(me.call.is_none(), "sent={sent}");
    }
    media_stop();
}

#[test]
fn replayed_accept_after_hangup_is_ignored() {
    use crate::packet::CallAction;
    let _serial = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (mut me, fp, id) = signalling_pair();
    let now = current_time_ms();
    let call_id = uuid_seed(0xd0);
    me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], now, Vec::new(), false);
    assert!(me.call.is_some());
    me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Hangup, None, false, Vec::new(), Vec::new(), now, Vec::new(), false);
    assert!(me.call.is_none());
    // Replayed Accept for the hung-up call: no join, no ring, no panic.
    let ev = me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Accept, None, false, vec![3; 32], vec![4; 8], now, Vec::new(), false);
    assert_eq!(ev["type"], "noop");
    assert!(me.call.is_none());
    // Hangup arriving before its Invite (known contact, recent): the Invite
    // that follows still does not ring, and its Accept is ignored too.
    let call_id = uuid_seed(0xd1);
    me.last_call_end = None;
    me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Hangup, None, false, Vec::new(), Vec::new(), now, Vec::new(), false);
    let ev = me.handle_call_signal(&fp, &id, call_id.clone(), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], now, Vec::new(), false);
    assert_eq!(ev["type"], "noop", "early Hangup suppresses its Invite");
    assert!(me.call.is_none());
    let ev = me.handle_call_signal(&fp, &id, call_id, CallAction::Accept, None, false, vec![3; 32], vec![4; 8], now, Vec::new(), false);
    assert_eq!(ev["type"], "noop");
    assert!(me.call.is_none());
    media_stop();
}

/// A call-only group ends with its call: the founder deletes it once its own
/// call is over; a member still in the call applies that Delete only after
/// its call ends, and then forgets the stranger the group introduced (the
/// founder, a contact from before, stays).
#[test]
fn call_group_is_deleted_after_the_call() {
    use crate::packet::GroupChange;
    let (mut founder, mut member, mut stranger) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
    // On disk: the group's contacts are noted in `app_meta`.
    let dir = std::env::temp_dir().join(format!("typeon-callgrp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    member.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
    member.history_key = Some([2u8; 32]);
    member.skipped_key_encryption_key = Some([3u8; 32]);
    let f_id = founder.generate_identity("f".into()).unwrap().0;
    let m_id = member.generate_identity("m".into()).unwrap().0;
    let s_id = stranger.generate_identity("s".into()).unwrap().0;
    for (who, id) in [(&member, &m_id), (&stranger, &s_id)] {
        founder.known_remote_devices.insert(id.clone(), who.own_devices[id].clone());
        founder.register_contact_from_pairing(id.clone(), id.clone(), "x".into()).unwrap();
    }
    member.known_remote_devices.insert(f_id.clone(), founder.own_devices[&f_id].clone());
    member.register_contact_from_pairing(f_id.clone(), f_id.clone(), "f".into()).unwrap();
    let gid = founder.create_group("f, m, s".into()).unwrap();
    founder.groups.get_mut(&gid).unwrap().hidden = true;
    founder.invite_to_group(&gid, &s_id).unwrap();
    let add = founder.sign_group_change_with(&founder.groups[&gid].clone(), &GroupChange::Add(m_id.clone()), true).unwrap();
    founder.invite_to_group(&gid, &m_id).unwrap();
    // An older call group with the same stranger comes in first (its updates
    // were queued), and is deleted while this one still holds the stranger.
    let old = founder.create_group("old".into()).unwrap();
    founder.groups.get_mut(&old).unwrap().hidden = true;
    founder.invite_to_group(&old, &s_id).unwrap();
    let old_add = founder.sign_group_change_with(&founder.groups[&old].clone(), &GroupChange::Add(m_id.clone()), true).unwrap();
    founder.invite_to_group(&old, &m_id).unwrap();
    member.process_group_update(&old_add).unwrap();
    member.process_group_update(&add).unwrap();
    assert!(member.groups[&gid].hidden);
    assert!(member.identity_to_contact.contains_key(&s_id), "the group introduces the stranger");
    let old_delete = founder.sign_group_change(&founder.groups[&old].clone(), &GroupChange::Delete).unwrap();
    member.process_group_update(&old_delete).unwrap();
    assert!(!member.groups.contains_key(&old));
    assert!(member.identity_to_contact.contains_key(&s_id), "still in the other call group");
    // A call group whose Delete never comes: the member drops it an hour on.
    let lost = founder.create_group("lost".into()).unwrap();
    founder.groups.get_mut(&lost).unwrap().hidden = true;
    founder.invite_to_group(&lost, &s_id).unwrap();
    let lost_add = founder.sign_group_change_with(&founder.groups[&lost].clone(), &GroupChange::Add(m_id.clone()), true).unwrap();
    member.process_group_update(&lost_add).unwrap();
    member.sweep_call_groups();
    assert!(member.groups.contains_key(&lost), "young call group kept");
    member.groups.get_mut(&lost).unwrap().created_at -= 2 * 60 * 60 * 1000;
    member.sweep_call_groups();
    assert!(!member.groups.contains_key(&lost), "stale call group dropped");
    assert!(member.groups.contains_key(&gid), "the live one stays");
    assert!(member.identity_to_contact.contains_key(&s_id), "still in the live call group");

    // The member is still in the call when the founder's Delete arrives.
    member.call = Some(CallSession::new(uuid_seed(0x51), Some(gid.clone()), false, CallPhase::Active, f_id.clone(), vec![f_id.clone()]));
    let delete = founder.sign_group_change(&founder.groups[&gid].clone(), &GroupChange::Delete).unwrap();
    signalling::CALL_GROUPS_RUNG.lock().unwrap().push(gid.clone());
    founder.sweep_call_groups();
    assert!(!founder.groups.contains_key(&gid), "founder deletes after its call");

    member.process_group_update(&delete).unwrap();
    assert!(member.groups.contains_key(&gid), "kept while the member talks on");
    assert!(member.identity_to_contact.contains_key(&s_id));
    member.call = None;
    member.sweep_call_groups();
    assert!(!member.groups.contains_key(&gid), "deleted once the member's call is over");
    assert!(!member.identity_to_contact.contains_key(&s_id), "stranger forgotten");
    assert!(!member.known_remote_devices.contains_key(&s_id), "stranger's device forgotten");
    assert!(member.identity_to_contact.contains_key(&f_id), "contact from before kept");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Only calls and membership updates count in a call-only group: a text sent
/// into one is acknowledged and dropped.
#[test]
fn call_group_drops_everything_but_calls() {
    let (mut me, other_fp, other_id) = signalling_pair();
    let gid = crate::P2PCore::group_id_for_founder(&other_id, "0123456789abcdef");
    let mut g = crate::group::Group::new(gid.clone(), "x".into(), other_id.clone(), 1);
    g.sync_members(&[other_id.clone(), me.my_identity_id().unwrap()], 1);
    g.hidden = true;
    me.groups.insert(gid.clone(), g);
    let text = crate::packet::MessageContent::Text {
        group_id: Some(gid.clone()), text: "hi".into(), group_message_local_id: Some("l1".into()), sent_at_ms: crate::current_time_ms(),
        reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
    };
    let ev = me.dispatch_received_content_inner(None, other_fp, other_id, "m1".into(), text, crate::current_time_ms()).unwrap();
    assert!(ev.contains("noop"), "{ev}");
}

/// A founder's vouch says where a member reads mail: a stranger's first
/// contact goes there, not only to our own servers, and the member's own
/// `InboundServers` later replaces the founder's word.
#[test]
fn a_vouch_names_where_a_stranger_reads_mail() {
    use crate::packet::GroupChange;
    const ADDR: &str = "/dns/jnkan6ii7ps6ezftgq5b6r5g4z7o35wwnzxci3znh3lumlpoknijzsyd.onion/tcp/42612/p2p/12D3KooWGu8phafwgsjmqj7osALwa7xfa83sgczdXC3Bn89FLkza";
    let dir = std::env::temp_dir().join(format!("typeon-vouchsrv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (mut founder, mut member, mut stranger) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
    member.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
    member.history_key = Some([2u8; 32]);
    member.skipped_key_encryption_key = Some([3u8; 32]);
    let f_id = founder.generate_identity("f".into()).unwrap().0;
    let m_id = member.generate_identity("m".into()).unwrap().0;
    let s_id = stranger.generate_identity("s".into()).unwrap().0;
    founder.known_remote_devices.insert(s_id.clone(), stranger.own_devices[&s_id].clone());
    member.known_remote_devices.insert(f_id.clone(), founder.own_devices[&f_id].clone());

    let gid = crate::P2PCore::group_id_for_founder(&f_id, "0123456789abcdef");
    let mut devs = founder.collect_vouched_member_devices(&gid, &[s_id.clone()]);
    devs[0].inbound_servers = vec![ADDR.to_string()];
    // The stranger's own signed prekey rides along, so the first handshake to it is not an id-0 init it refuses.
    let sdir = dir.join("s");
    std::fs::create_dir_all(&sdir).unwrap();
    stranger.init_db(sdir.to_str().unwrap(), &[4u8; 32]).unwrap();
    stranger.skipped_key_encryption_key = Some([5u8; 32]);
    let pk = stranger.current_own_prekey().unwrap();
    devs[0].prekey = Some(pk.clone());
    let members = vec![f_id.clone(), m_id.clone(), s_id.clone()];
    let u = crate::util::sign_group_update(&gid, 1, &GroupChange::Add(m_id.clone()), "g", true, &members, &devs, &[],
        &f_id, &f_id, &founder.own_device_keys[&f_id], &[]).unwrap();
    member.process_group_update(&u).unwrap();
    assert_eq!(member.peer_inbound_server_addrs(&s_id), vec![ADDR.to_string()]);
    assert_eq!(member.peer_prekeys.get(&s_id).map(|p| p.id), Some(pk.id));
    let sid = "12D3KooWGu8phafwgsjmqj7osALwa7xfa83sgczdXC3Bn89FLkza".to_string();
    assert!(member.deposit_targets(&s_id).contains(&sid), "first contact goes where the stranger reads mail");

    // The device's own announcement wins over the vouch, and a later vouch does not undo it.
    member.store_peer_inbound_servers(&s_id, 5, &[]);
    assert!(member.peer_inbound_server_addrs(&s_id).is_empty());
    member.store_peer_inbound_servers(&s_id, 0, &[ADDR.to_string()]);
    assert!(member.peer_inbound_server_addrs(&s_id).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
