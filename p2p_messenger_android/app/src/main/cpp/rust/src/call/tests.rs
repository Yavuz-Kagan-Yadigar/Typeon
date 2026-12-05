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

#[test]
fn pump_fills_tor_cells() {
    assert_eq!(cell_waste(468), 0);
    assert_eq!(cell_waste(100), 368);
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    rt.block_on(async {
        // Three small packets queued together leave in one flush, not three half-empty cells.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        for _ in 0..3 { tx.send(vec![0u8; 100]).await.unwrap(); }
        drop(tx);
        let mut w = Flushes::default();
        pump_writes(&mut w, rx).await;
        assert_eq!(w.done, vec![300]);
        // A lone packet waits at most COALESCE_MS, then goes.
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(vec![0u8; 100]).await.unwrap();
        let t = tokio::time::Instant::now();
        let h = tokio::spawn(async move { let mut w = Flushes::default(); pump_writes(&mut w, rx).await; w.done });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        drop(tx);
        let done = h.await.unwrap();
        assert_eq!(done, vec![100]);
        assert!(t.elapsed() >= std::time::Duration::from_millis(200));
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
