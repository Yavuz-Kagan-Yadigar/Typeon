use super::*;
use crate::packet::IdentityExchange;

fn core_with_meta() -> P2PCore {
    let mut core = P2PCore::new();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE app_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)").unwrap();
    core.db = Some(conn);
    // Archive-key rows are sealed (`seal_local_blob`) or not written at all:
    // without a sealing key the seal tests would see nothing stored.
    core.skipped_key_encryption_key = Some([3u8; 32]);
    core
}

#[test]
fn archive_key_rotation_is_durable_and_resumable() {
    let mut core = core_with_meta();
    assert!(!core.set_archive_root_key(&[1u8; 33]));
    assert!(core.set_archive_root_key(&[1u8; 32]));
    core.rotate_archive_root_key();
    let new = core.archive_root_key.unwrap();
    assert_ne!(new, [1u8; 32]);
    // Sync and backfill ran. The old buckets wait for the server.
    assert_eq!(core.meta_str("ark_todo"), None);
    assert_eq!(core.sealed_meta_string("ark_purge"), Some(hex::encode([1u8; 32])));
    // The client restarts with the key file it did not rewrite.
    assert!(core.set_archive_root_key(&[1u8; 32]));
    assert_eq!(core.archive_root_key, Some(new));
    // Once it loads the new key, the copy in the DB is removed.
    assert!(core.set_archive_root_key(&new));
    assert_eq!(core.meta_str("ark"), None);
    // The purge is confirmed only for the keys it covered.
    let peer = PeerId::random();
    core.send_archive_purge(peer, "s".into(), "other".into(), Vec::new());
    assert!(core.sealed_meta_string("ark_purge").is_some());
    core.send_archive_purge(peer, "s".into(), hex::encode([1u8; 32]), Vec::new());
    assert_eq!(core.sealed_meta_string("ark_purge"), None);
}

#[test]
fn only_the_primary_replaces_the_archive_key_and_never_with_a_retired_one() {
    let mut core = core_with_meta();
    assert!(core.adopt_archive_key(&[1u8; 32], false), "none yet: any sibling");
    assert!(!core.adopt_archive_key(&[2u8; 32], false));
    assert!(core.adopt_archive_key(&[2u8; 32], true));
    assert!(!core.adopt_archive_key(&[1u8; 32], true), "an older sync must not bring the old key back");
    assert_eq!(core.archive_root_key, Some([2u8; 32]));
    assert_eq!(core.sealed_meta_string("ark_purge"), Some(hex::encode([1u8; 32])), "the old buckets are purged");
    assert_eq!(core.meta_str("ark_todo"), None, "a secondary does not backfill");
}

#[test]
fn an_older_archive_revision_is_refused() {
    let mut core = P2PCore::new();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE server_archive_revs (conv_key TEXT NOT NULL, record_id TEXT NOT NULL, rev INTEGER NOT NULL, PRIMARY KEY (conv_key, record_id))",
    )
    .unwrap();
    core.db = Some(conn);
    assert!(core.note_archive_rev("c", "m", 5));
    assert!(core.note_archive_rev("c", "m", 5));
    assert!(!core.note_archive_rev("c", "m", 4), "rollback");
    assert!(core.note_archive_rev("c", "m", 6));
    assert!(!core.note_archive_rev("c", "m", 5));
    assert!(core.note_archive_rev("other", "m", 1), "the id is the peer's choice: scoped to the chat");
}

fn core_with_archive_queue() -> P2PCore {
    let mut core = core_with_meta();
    P2PCore::init_server_tables(core.db.as_ref().unwrap());
    core.skipped_key_encryption_key = Some([3u8; 32]);
    core.archive_root_key = Some([4u8; 32]);
    core.servers.push(ServerRecord {
        server_id: "s".into(), address: String::new(), name: String::new(), enroll_sk: Vec::new(), enroll_sk_pq: Vec::new(),
        enroll_libp2p_sk: enrol_conn::new_enrol_secret(),
        enrollment_id: None, token: String::new(), route_messages: true, store_history: true, added_at: 0,
    });
    core
}

/// The revision on the wire is no finer than the hour, and each upload of one record is one above the last.
#[test]
fn archive_revisions_are_coarse_and_rise_per_record() {
    let core = core_with_archive_queue();
    let first = core.next_archive_rev("c", "m");
    assert_eq!(first % 3_600_000, 0);
    assert!(first + 3_600_000 > current_time_ms());
    assert!(core.note_archive_rev("c", "m", first));
    assert_eq!(core.next_archive_rev("c", "m"), first + 1);
    // Another device uploaded the original in a later hour: our edit still goes above it.
    assert!(core.note_archive_rev("c", "m", first + 7_200_000));
    assert_eq!(core.next_archive_rev("c", "m"), first + 7_200_001);
    assert_eq!(core.next_archive_rev("other", "m"), first);
}

/// The same message id in two conversations makes two queue entries; neither replaces the other.
#[test]
fn archive_queue_is_keyed_by_conversation_and_record() {
    let mut core = core_with_archive_queue();
    core.queue_archive_record("g", "m", 1, b"group".to_vec());
    core.queue_archive_record("c", "m", 1, b"chat".to_vec());
    assert_eq!(core.server_archive_queue.len(), 2);
    let rows: i64 = core.db.as_ref().unwrap().query_row("SELECT COUNT(*) FROM server_archive_queue", [], |r| r.get(0)).unwrap();
    assert_eq!(rows, 2);
    // An edit of the group row replaces only the group row, with a higher revision.
    let old = core.server_archive_queue[0].rev;
    core.queue_archive_record("g", "m", 1, b"edited".to_vec());
    assert_eq!(core.server_archive_queue.len(), 2);
    let g = core.server_archive_queue.iter().find(|e| e.conv_key == "g").unwrap();
    assert_eq!((g.rev, g.plaintext.as_slice()), (old + 1, b"edited".as_slice()));
    let c_rev = core.server_archive_queue.iter().find(|e| e.conv_key == "c").unwrap().rev;
    core.drop_archive_records(&[("c".into(), "m".into(), c_rev)]);
    assert_eq!(core.server_archive_queue.len(), 1);
    assert_eq!(core.server_archive_queue[0].conv_key, "g");
}

/// Once a server's proof budget for the window is used up, nothing more is signed or sent for it until the window ends.
#[test]
fn mailbox_proofs_per_server_are_bounded_per_window() {
    let mut core = core_with_archive_queue();
    core.servers[0].enrollment_id = Some(vec![1]);
    core.server_rt.insert("s".into(), ServerRuntime { proof_window: (mono_ms(), MAX_MAILBOX_PROOFS_PER_WINDOW), ..Default::default() });
    core.send_register("s", PeerId::random(), vec!["x".into()], Vec::new(), &["x".to_string()]);
    assert!(core.server_inflight.is_empty());
    assert_eq!(core.server_rt["s"].proof_window.1, MAX_MAILBOX_PROOFS_PER_WINDOW);
    // The window is over: the budget starts again.
    core.server_rt.get_mut("s").unwrap().proof_window.0 = 0;
    core.send_register("s", PeerId::random(), vec!["x".into()], Vec::new(), &["x".to_string()]);
    assert_eq!(core.server_rt["s"].proof_window.1, 0, "x is not our mailbox: nothing signed");
}

/// A batch with nothing that opens leaves the fetch counted as empty and triggers no immediate refetch.
#[test]
fn a_batch_of_junk_counts_as_empty() {
    let mut core = core_with_archive_queue();
    core.server_rt.insert("s".into(), ServerRuntime { fetch_due_at: 123, ..Default::default() });
    core.server_sweep_at = 7;
    let items = (1..=3).map(|seq| server_proto::MailItem { mailbox_id: "mb_junk".into(), seq, deposited_at_ms: 0, sealed: vec![0; 64] }).collect();
    let mut incoming = Vec::new();
    core.handle_server_response(ServerInflight::Fetch { server_id: "s".into() }, ServerResponse::Batch { items, more: true }, &mut incoming);
    assert!(incoming.is_empty());
    assert!(core.server_rt["s"].last_fetch_empty);
    assert_eq!((core.server_rt["s"].fetch_due_at, core.server_sweep_at), (123, 7));
}

#[test]
fn archive_ids_and_location_keys() {
    let a = archive_wire_id(&[1u8; 32], "c", "m");
    assert_eq!(a, archive_wire_id(&[1u8; 32], "c", "m"));
    assert_ne!(a, archive_wire_id(&[2u8; 32], "c", "m"), "two identities must not share an id");
    assert_ne!(a, "m");
    assert_eq!(location_message_id("mbox|msg-1"), "msg-1");
    assert_eq!(location_message_id("raw:abcd"), "raw:abcd");
}

fn ident() -> NetworkEnvelope {
    NetworkEnvelope::IdentityExchange(IdentityExchange {
        identity_id: "id".into(),
        device_fingerprint: "fp".into(),
        device_name: "dev".into(),
        sign_pubkey_ed25519: vec![1, 2, 3],
        sign_pubkey_mldsa: vec![4],
        kem_pubkey_x25519: vec![5],
        kem_pubkey_mlkem: vec![6],
        device_add: None,
        revokes: Vec::new(),
        device_add_signer: None,
        pairing_proof: Vec::new(),
        link_consent: Vec::new(),
        link_consent_pq: Vec::new(),
        prekey: None,
        avatar_jpeg: None,
        timestamp: 0,
        signature: Vec::new(),
        signature_pq: Vec::new(),
    })
}

/// Root cause: envelopes that were NOT `Message` had no dedup key, so `already_deposited` always returned `false`. The `pending_envelopes` queue
/// then re-deposited the SAME handshake to the server on every poll turn. Within hours the depositor's quota filled up, and all server delivery
/// of that device locked up.
#[test]
fn non_message_envelopes_have_a_stable_dedup_key() {
    let env = ident();
    let bytes = b"ayni-baytlar";
    assert_eq!(
        deposit_dedup_key(&env, bytes),
        deposit_dedup_key(&env, bytes),
        "same envelope must yield the same key, otherwise deduplication never works"
    );
    assert_ne!(
        deposit_dedup_key(&env, bytes),
        deposit_dedup_key(&env, b"baska-baytlar"),
        "different envelopes must yield different keys, otherwise a real envelope gets swallowed"
    );
    assert!(deposit_dedup_key(&env, bytes).starts_with("raw:"));
}

#[test]
fn a_mailbox_that_keeps_failing_loses_its_grace_until_a_hold_clears() {
    let mut core = P2PCore::new();
    core.server_rt.insert("s".into(), ServerRuntime::default());
    let t0 = 1_000_000;
    // First failing item: held for the grace period, then passed (strike 1, 2).
    assert!(core.hold_server_item("s", "mb", 1, t0));
    assert!(!core.hold_server_item("s", "mb", 1, t0 + SERVER_HOLD_GRACE_MS));
    assert!(core.hold_server_item("s", "mb", 2, t0 + SERVER_HOLD_GRACE_MS));
    assert!(!core.hold_server_item("s", "mb", 2, t0 + 2 * SERVER_HOLD_GRACE_MS));
    // Two strikes: the next failure is passed at once.
    assert!(!core.hold_server_item("s", "mb", 3, t0 + 2 * SERVER_HOLD_GRACE_MS));
    // Another mailbox keeps its grace.
    assert!(core.hold_server_item("s", "other", 1, t0));
    // A hold the cursor went past (the item was processed) resets the strikes.
    core.server_rt.get_mut("s").unwrap().held.insert("mb".into(), (4, t0));
    core.server_cursors.insert(("s".into(), "mb".into()), 4);
    core.commit_server_fetches();
    assert!(core.hold_server_item("s", "mb", 5, t0 + 3 * SERVER_HOLD_GRACE_MS));
}

/// A non-urgent packet is held from the server path (no own anonymous circuit) only in radio-saver mode and only for
/// `LAZY_DEPOSIT_HOLD_MS`. With the screen in use, and for other packets, nothing is held.
#[test]
fn a_lazy_deposit_is_held_only_within_its_bound() {
    use crate::packet::{MessagePacket, MessagePacketHeader};
    let mut core = P2PCore::new();
    let packet = |id: &str| NetworkEnvelope::Message(MessagePacket {
        header: crate::packet::SignedHeader::new(MessagePacketHeader {
            sender_identity_id: String::new(), sender_device_fingerprint: String::new(), message_id: id.into(),
            ratchet_pubkey: Vec::new(), message_number: 0, prev_chain_length: 0, rotation_kyber_ciphertext: None, sent_at_ms: 0,
        }).unwrap(),
        ciphertext: Vec::new(),
    });
    core.note_lazy_deposit("seen");
    assert!(!core.lazy_deposit_held(&packet("seen")), "screen in use: nothing is held");
    core.power_save = true;
    core.radio_window_open = false;
    assert!(core.radio_saver());
    assert!(core.lazy_deposit_held(&packet("seen")), "saver: held within its bound");
    assert!(!core.lazy_deposit_held(&packet("text")), "an urgent packet is never held");
    core.lazy_deposits.insert("old".into(), mono_ms().saturating_sub(crate::LAZY_DEPOSIT_HOLD_MS));
    assert!(!core.lazy_deposit_held(&packet("old")), "past its hold it goes");
}

/// Two ends of one session: the box each derives for a server is the same, and another server gets another box.
fn session_pair() -> (P2PCore, P2PCore) {
    use crate::ratchet::{mlkem_generate, DeviceRatchetState};
    let x_secret = x25519_dalek::StaticSecret::random();
    let (kyber_secret, kyber_ek) = mlkem_generate();
    let (init, kyber_ct, init_kyber_pub) = DeviceRatchetState::initiate(
        x25519_dalek::PublicKey::from(&x_secret).as_bytes(), &ml_kem::KeyExport::to_bytes(&kyber_ek), 1,
    ).unwrap();
    let init_x_pub = x25519_dalek::PublicKey::from(&init.own_x25519_secret);
    let resp = DeviceRatchetState::respond(x_secret, kyber_secret, init_x_pub.as_bytes(), &init_kyber_pub, &kyber_ct, 1).unwrap();
    let (mut a, mut b) = (P2PCore::new(), P2PCore::new());
    a.own_mailbox_topic_fp = Some("a".repeat(64));
    b.own_mailbox_topic_fp = Some("b".repeat(64));
    a.ratchets.insert("b".repeat(64), init);
    b.ratchets.insert("a".repeat(64), resp);
    (a, b)
}

#[test]
fn session_boxes_are_scoped_per_server_and_match_on_both_ends() {
    let (a, b) = session_pair();
    let (s1, s2) = (PeerId::random().to_string(), PeerId::random().to_string());
    let (scope1, scope2) = (server_scope(&s1).unwrap(), server_scope(&s2).unwrap());
    let a_in = a.session_mailbox(&"b".repeat(64), true, &scope1).unwrap();
    let b_out = b.session_mailbox(&"a".repeat(64), false, &scope1).unwrap();
    assert_eq!(a_in, b_out, "the sender finds the reader's box at the same server");
    let a_in2 = a.session_mailbox(&"b".repeat(64), true, &scope2).unwrap();
    assert_ne!(a_in.0, a_in2.0, "another server, another box id");
    assert_ne!(a_in.1, a_in2.1, "another server, another box secret");
    assert_ne!(
        server_seal::deposit_secret(&a_in.1, &a_in.0).unwrap(),
        server_seal::deposit_secret(&a_in2.1, &a_in2.0).unwrap(),
        "another server, another deposit secret"
    );
    let ids1: HashSet<String> = a.own_server_mailboxes(&s1).into_keys().collect();
    let ids2: HashSet<String> = a.own_server_mailboxes(&s2).into_keys().collect();
    assert!(ids1.contains(&a_in.0) && ids2.contains(&a_in2.0));
    assert!(ids1.is_disjoint(&ids2), "no id is registered at two servers");
}

#[test]
fn first_contact_deposits_are_sealed_per_server() {
    let core = P2PCore::new();
    let (scope1, scope2) = (PeerId::random().to_bytes(), PeerId::random().to_bytes());
    let fp = "c".repeat(64);
    let env = ident();
    let (m1, d1, s1) = core.seal_for_server(&fp, &env, b"payload", Some(&[7u8; 16]), &scope1).unwrap();
    let (m2, d2, s2) = core.seal_for_server(&fp, &env, b"payload", Some(&[7u8; 16]), &scope2).unwrap();
    assert_ne!(m1, m2);
    assert_ne!(d1, d2);
    assert_ne!(s1, s2);
    assert_eq!(s1.len(), s2.len(), "the padded size class is the same");
}

/// Purge secrets go only to the server that holds history, never to a routing-only one.
#[test]
fn purge_secrets_go_only_to_history_servers() {
    let mut core = core_with_archive_queue();
    let routing = PeerId::random().to_string();
    core.servers.push(ServerRecord { server_id: routing.clone(), store_history: false, ..core.servers[0].clone() });
    assert_eq!(core.purge_targets(), vec!["s".to_string()]);
    core.servers[0].store_history = false;
    assert!(core.purge_targets().is_empty());
}

fn onion_addr(peer: &PeerId) -> String {
    format!("/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/{}", peer)
}

/// Each device's list is kept apart, an older version never replaces a newer one, and a deposit goes only to the
/// servers the device listed.
#[test]
fn inbound_servers_are_stored_per_device_and_deposits_go_only_there() {
    let mut core = core_with_archive_queue();
    let (s1, s2, own) = (PeerId::random(), PeerId::random(), PeerId::random());
    core.servers[0].server_id = own.to_string();
    core.server_rt.insert(own.to_string(), ServerRuntime { connected: true, enrolled: true, ..Default::default() });
    core.store_peer_inbound_servers("dev1", 5, &[onion_addr(&s1)]);
    core.store_peer_inbound_servers("dev2", 5, &[onion_addr(&s2), "/ip4/1.2.3.4/tcp/1/p2p/x".into()]);
    core.store_peer_inbound_servers("dev1", 4, &[onion_addr(&s2)]);
    assert_eq!(core.peer_inbound_servers("dev1"), Some(vec![s1.to_string()]), "an older list is ignored");
    assert_eq!(core.peer_inbound_servers("dev2"), Some(vec![s2.to_string()]), "clearnet addresses are dropped");
    assert_eq!(core.deposit_targets("dev1", false), vec![s1.to_string()], "our own server is not used for dev1");
    assert_eq!(core.server_address(&s1.to_string()), Some(onion_addr(&s1)));
    // Another contact names a wrong onion for s1: both addresses are dialed, the shared one first.
    let wrong = format!("/dns/aqkn5hbkyhrfhlov4f4kw6qdxhiq5cialeyas7ggtowwnvebvh65mgyd.onion/tcp/4001/p2p/{}", s1);
    core.store_peer_inbound_servers("dev4", 1, &[wrong.clone()]);
    core.store_peer_inbound_servers("dev5", 1, &[onion_addr(&s1)]);
    assert_eq!(core.server_address(&s1.to_string()), Some(format!("{},{}", onion_addr(&s1), wrong)));
    // A device that never listed any: our own routing servers. A first contact never uses a list.
    assert_eq!(core.deposit_targets("dev3", false), vec![own.to_string()]);
    assert_eq!(core.deposit_targets("dev1", true), vec![own.to_string()]);
    core.back_off_server_deposits(&s1.to_string());
    assert!(core.deposit_targets("dev1", false).is_empty(), "a server in backoff gets nothing");
}

/// A file offer names each routing server with its own blob id, and the receiver asks each server only for that id.
#[test]
fn file_offers_carry_a_blob_id_per_server() {
    let mut core = core_with_archive_queue();
    core.history_key = Some([5u8; 32]);
    let (a, b) = (PeerId::random(), PeerId::random());
    core.servers[0].server_id = a.to_string();
    core.servers[0].address = onion_addr(&a);
    let second = ServerRecord { server_id: b.to_string(), address: onion_addr(&b), ..core.servers[0].clone() };
    core.servers.push(second);
    let file_key = [6u8; 32];
    let secret = core.blob_upload_secret(&file_key, &[9u8; 8]).unwrap();
    let file_id = server_proto::blob_id_for_upload_secret(&secret).unwrap();
    let blobs = core.offer_server_blobs(&file_id, &file_key);
    assert_eq!(blobs.len(), 2);
    assert_ne!(blobs[0].1, blobs[1].1);
    assert!(blobs.iter().all(|(_, id)| *id != file_id), "no server sees the file id");
    let at_a = P2PCore::server_upload_secret(&secret, &a.to_string()).unwrap();
    assert_eq!(server_proto::blob_id_for_upload_secret(&at_a), Some(blobs[0].1.clone()), "upload and offer agree");
    core.store_file_server_blobs(&file_id, &blobs);
    assert_eq!(core.file_server_blob(&file_id, &b), Some(blobs[1].1.clone()));
    assert_eq!(core.file_server_peers(&file_id).len(), 2);
}

/// Each server gets its own libp2p key: a PeerId of its own, kept across a restart, and filled in for a row that
/// has none.
#[test]
fn the_enrol_keypair_is_per_server_and_persists() {
    let mut core = core_with_archive_queue();
    let main = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
    let (a, b) = (PeerId::random().to_string(), PeerId::random().to_string());
    core.servers[0].server_id = a.clone();
    let second = ServerRecord { server_id: b.clone(), enroll_libp2p_sk: Vec::new(), ..core.servers[0].clone() };
    core.servers.push(second);
    for rec in core.servers.clone() {
        core.persist_server(&rec).unwrap();
    }
    core.load_servers_from_db();
    let (pa, pb) = (core.enrol_peer_id(&a).unwrap(), core.enrol_peer_id(&b).unwrap());
    assert_ne!(pa, pb, "a key of its own for the row that had none");
    assert_ne!(pa, main);
    core.servers.clear();
    core.load_servers_from_db();
    assert_eq!(core.enrol_peer_id(&a), Some(pa), "kept across a restart");
    assert_eq!(core.enrol_peer_id(&b), Some(pb));
}

/// The `Enroll` signature binds this server's own PeerId for us, never the main swarm's (there is none here).
#[test]
fn enroll_never_carries_the_main_peer_id() {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let mut core = core_with_archive_queue();
    let server = PeerId::random().to_string();
    let signing = SigningKey::from_bytes(&[8u8; 32]);
    let signing_pq: MlDsaSigningKey<MlDsa87> = MlDsaGenerate::generate();
    core.servers[0].server_id = server.clone();
    core.servers[0].enroll_sk = signing.to_bytes().to_vec();
    core.servers[0].enroll_sk_pq = signing_pq.to_bytes().to_vec();
    core.servers[0].token = "0102".into();
    assert!(core.swarm.is_none());
    let (req, _) = core.enrollment_request(&server, b"challenge").expect("built from the enrollment key alone");
    let ServerRequest::Enroll { invite_token, enroll_pk, enroll_pk_pq, ts_ms, sig, .. } = req else { panic!("not Enroll") };
    let me = core.enrol_peer_id(&server).unwrap().to_string();
    let input = |peer: &str| server_proto::enroll_signing_input(SERVER_PROTOCOL_VERSION, &server, peer, &invite_token, &enroll_pk, &enroll_pk_pq, b"challenge", ts_ms);
    let key = VerifyingKey::from_bytes(&enroll_pk.as_slice().try_into().unwrap()).unwrap();
    let sig = Signature::from_slice(&sig).unwrap();
    assert!(key.verify(&input(&me), &sig).is_ok());
    assert!(key.verify(&input(&PeerId::random().to_string()), &sig).is_err());
}

/// Archive buckets, wire ids and purge secrets are each server's own.
#[test]
fn archive_ids_are_scoped_per_server() {
    let core = core_with_archive_queue();
    let (a, b) = (PeerId::random().to_string(), PeerId::random().to_string());
    let (ka, kb) = (core.server_ark(&a).unwrap(), core.server_ark(&b).unwrap());
    assert_ne!(ka, kb);
    assert_ne!(ka, core.archive_root_key.unwrap());
    assert_eq!(core.server_ark(&a), Some(ka), "the same on every device that holds the root key");
    assert_ne!(archive_wire_id(&ka, "c", "m"), archive_wire_id(&kb, "c", "m"));
    assert_ne!(archive_purge_secrets(&ka, "c", 1), archive_purge_secrets(&kb, "c", 1));
}

/// Before a purge, a record under the replaced key is queued again (to be sealed under the current key). A record that
/// does not open under that key is not.
#[test]
fn old_key_archive_records_are_carried_to_the_new_key() {
    let mut core = core_with_archive_queue();
    let old = [9u8; 32];
    let archived: crate::ArchivedMessage = serde_json::from_value(serde_json::json!({
        "direction": "received", "text": "pruned", "timestamp": 1000, "sent_at_ms": 1000, "status": null,
        "sender_identity_id": null, "message_id": "m1", "reply_to_message_id": null, "reply_to_preview": null,
        "reply_to_sender_identity_id": null, "is_deleted": false, "is_edited": false,
    })).unwrap();
    let cbor = crate::ciborium_bytes(&archived).unwrap();
    let wire = archive_wire_id(&old, "c", "m1");
    let rec = |key: &[u8; 32]| ArchiveRecord {
        record_id: wire.clone(), rev: 5, sent_at_ms: 0,
        sealed: server_seal::seal_archive_record(key, "c", &wire, 5, "b", 0, &cbor).unwrap(),
    };
    core.carry_old_archive(&old, "c", "b", vec![rec(&[8u8; 32])]);
    assert!(core.server_archive_queue.is_empty(), "a record of another key is not carried");
    core.carry_old_archive(&old, "c", "b", vec![rec(&old)]);
    assert_eq!(core.server_archive_queue.len(), 1);
    assert_eq!(core.server_archive_queue[0].record_id, "m1");
    assert_eq!(core.server_archive_queue[0].plaintext, cbor);
}

/// A cancel the server refuses for good (malformed, unsupported) settles: kept, it was resent every sweep forever.
/// A rate limit keeps it for the retry.
#[test]
fn a_permanently_refused_cancel_settles_and_a_rate_limited_one_stays() {
    let mut core = P2PCore::new();
    let loc = || DepositLocation { mailbox: "mb".into(), seq: 1, cancel: CancelSecret::new([7u8; 32]), cancelling: true };
    let key = ("s".to_string(), "mb|m1".to_string());
    core.server_deposit_locations.insert(key.clone(), loc());
    core.handle_server_error(ServerInflight::Cancel { server_id: key.0.clone(), key: key.1.clone() }, ServerErrorCode::RateLimited);
    assert!(core.server_deposit_locations.contains_key(&key), "rate limited: retried later");
    core.handle_server_error(ServerInflight::Cancel { server_id: key.0.clone(), key: key.1.clone() }, ServerErrorCode::BadDirection);
    assert!(!core.server_deposit_locations.contains_key(&key), "permanent refusal: given up");
}
