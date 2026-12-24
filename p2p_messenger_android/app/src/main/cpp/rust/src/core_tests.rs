//! Crate-level tests, many of them scanning the core source (see `CORE_SRC`).

use super::*;
/// Checks in the source text that `wipe_all_local_state` skips NO field.
/// Why this test exists: the wipe is easy to leave incomplete (server tables, key material and the contact pairing maps). Adding a new field and forgetting to add it to the wipe is a SILENT bug: a remotely revoked device keeps its data, and
/// nobody notices. This test requires that every field of `P2PCore` appears either in the wipe body, or in the justified exemption list below.
#[cfg(test)]
mod wipe_coverage_tests {
    /// Fields that carry NO identity or contact information, so they need no deleting.
    /// Each one is either plain configuration, a timer, or runtime state that is correct by construction after a rebuild.
    const EXEMPT: &[&str] = &[
        "db",  // connection itself. Tables are emptied with SQL.
        "swarm",  // network stack. Carries no identity.
        "tor", "tor_enabled", "tor_was_ready",
        "own_listen_addrs",  // our OWN addresses
        "node_mode_enabled", "history_storage_limit_bytes", "power_save",
        "metered", "radio_window_at", "radio_window_open", "tor_dormant", "tor_wake_at", "resync_since", // network state / timers
        "app_files_dir",
        "known_relay_peers",  // public relay addresses
        "relay_listeners",  // swarm listener ids. Rebuilt together with the network.
        "fast_reconnect_until",  // timers
        "peer_conns",  // connection ids. Rebuilt together with the network.
        "conn_rank",                     // same, per connection id
        "lan_listeners",                 // swarm listener ids, rebuilt with the network
        "lan_gate",                      // emptied by `lan_direct_refresh` in the wipe (no contact left)
        "unknown_inbound",               // same, per connection id
        "server_rpc_timeouts",           // connection health counter
        "advertised_onion",              // our own address; rebuilt with the network
        "ratchets_loaded",               // load gate. The wipe resets it too, but it holds no identity data
        "server_sweep_at", "blob_rtt_sum", "blob_rtt_count", "archive_merging", "merge_newest", "resend_asked", "capsule_retry_at",
        "last_reconnect_sweep_at", "last_pending_flush_at", "last_sibling_backfill_at",
        "last_network_change_at", "network_change_pending", "last_unconfirmed_retry_at",
        "last_sibling_roster_sync_at", "last_group_sync_sweep_at", "durable_reload_at",
        "last_storage_sweep_at",
        // Only "when did we last prune": carries no identity. The map itself (`recent_inbound_digests`) is cleared in `wipe_all_local_state`.
        "last_inbound_dedup_prune_at",
        "stream_control",                // swarm handle, rebuilt with the network
        "call_stats_logged_at",          // log timer
        "call_signal_sending",           // transient send flag
        "regen_skip_id",                 // transient, set during one send
    ];

    #[test]
    fn every_field_is_wiped_or_explicitly_exempt() {
        let src = crate::CORE_SRC;
        // Walk the struct body LINE BY LINE. A `}` inside a doc comment must not end the scan early,
        // so only a line that is a lone `}` counts as the closing brace.
        let mut fields = Vec::new();
        let mut inside = false;
        for line in src.lines() {
            if !inside {
                if line.trim_start().starts_with("struct P2PCore {") {
                    inside = true;
                }
                continue;
            }
            if line == "}" {
                break;
            }
            // A field with a trailing comment still counts.
            let t = line.trim_start().split("//").next().unwrap_or("").trim_end();
            if t.is_empty() || !t.ends_with(',') {
                continue;
            }
            if let Some((name, _)) = t.split_once(':') {
                let name = name.trim();
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit())
                {
                    fields.push(name.to_string());
                }
            }
        }
        assert!(fields.len() > 50, "field parsing broken: {} fields found", fields.len());

        // Two traps at once:
        //   1) Doc comments in the file mention this name, so a plain search would first hit one of them.
        //   2) This test's own source is inside the file read by `include_str!`. If the needle were written
        //      out plainly here, `find` would hit this test's own string first. So the needle is built from parts.
        let needle = format!("    pub(crate) fn wipe_all_{}(&mut self)", "local_state");
        let wstart = src.find(&needle).expect("wipe tanimi bulunamadi");
        let wbody = &src[wstart..];
        let wend = wbody.find("\n    }\n").expect("wipe sonu bulunamadi");
        let wbody = &wbody[..wend];

        // Cheap strengthening: a mention in a comment line is not a wipe.
        let wcode: Vec<&str> = wbody.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        let mut missing = Vec::new();
        for f in &fields {
            if EXEMPT.contains(&f.as_str()) {
                continue;
            }
            // The field must appear as `self.<field>` on a code line. The `self.` prefix is required so that it does not match
            // SQL table names. (This was hit once: `device_onion_addr` was thought wiped because it occurs inside
            // the SQL name `device_onion_addrs`.)
            if !wcode.iter().any(|l| l.contains(&format!("self.{}", f))) {
                missing.push(f.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "wipe_all_local_state su alanlari atliyor: {:?}\n             Ya temizleyin ya da gerekcesiyle EXEMPT listesine ekleyin.",
            missing
        );
    }

    /// The same check for SQL tables: `message_reactions` and `message_seen`
    /// (other people's identity ids) were created and never added to the wipe.
    #[test]
    fn every_table_is_wiped() {
        let lib = crate::CORE_SRC;
        let needle = format!("    pub(crate) fn wipe_all_{}(&mut self)", "local_state");
        let wbody = &lib[lib.find(&needle).expect("wipe tanimi bulunamadi")..];
        let wbody = &wbody[..wbody.find("\n    }\n").expect("wipe sonu bulunamadi")];
        // Cheap strengthening: table names in comment lines do not count.
        let wcode: Vec<&str> = wbody.lines().filter(|l| !l.trim_start().starts_with("//")).collect();
        // Built from parts: see the trap described in the test above.
        let marker = ["CREATE TABLE IF NOT", " EXISTS "].concat();
        let mut missing = Vec::new();
        for src in [
            lib,
            include_str!("server_client/mod.rs"),
            include_str!("server_client/connection.rs"),
            include_str!("server_client/mailbox.rs"),
            include_str!("server_client/archive.rs"),
            include_str!("server_client/blobs.rs"),
            include_str!("whiteboard.rs"),
        ] {
            for part in src.split(marker.as_str()).skip(1) {
                let table: String = part.chars().take_while(|c| c.is_ascii_lowercase() || *c == '_').collect();
                if !table.is_empty() && !wcode.iter().any(|l| l.contains(&format!("\"{}\"", table))) {
                    missing.push(table);
                }
            }
        }
        assert!(missing.is_empty(), "wipe_all_local_state su tablolari atliyor: {:?}", missing);
    }
}

#[cfg(test)]
mod review_oct2026_tests {
    use super::*;

    #[test]
    fn display_name_drops_bidi_and_trims_before_the_length_cut() {
        assert_eq!(sanitize_display_name("ali\u{202E}ce\u{200B}").as_deref(), Some("alice"));
        assert_eq!(sanitize_display_name(" \u{2066}\n "), None);
        let padded = format!("   {}", "x".repeat(60));
        assert_eq!(sanitize_display_name(&padded).map(|n| n.chars().count()), Some(MAX_DISPLAY_NAME_CHARS));

        // A trailing "-null" (peer-side null interpolation) never displays.
        assert_eq!(sanitize_display_name("sdf-null").as_deref(), Some("sdf"));
        assert_eq!(sanitize_display_name("sdf-NULL").as_deref(), Some("sdf"));
        assert_eq!(sanitize_display_name("null").as_deref(), Some("null"));
    }

    #[test]
    fn a_received_time_is_never_in_the_future() {
        let mut content = MessageContent::Text {
            text: "t".into(), group_id: None, group_message_local_id: None, sent_at_ms: 5_000,
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        };
        clamp_received_times(&mut content, 1_000);
        assert!(matches!(content, MessageContent::Text { sent_at_ms: 1_000, .. }));
        clamp_received_times(&mut content, 9_000);
        assert!(matches!(content, MessageContent::Text { sent_at_ms: 1_000, .. }), "an older time stays");
    }

    #[test]
    fn deleting_a_queued_message_withdraws_its_unsent_copies() {
        let mut core = P2PCore::new();
        let packet = MessagePacket {
            header: crate::packet::SignedHeader::new(MessagePacketHeader {
                sender_identity_id: String::new(), sender_device_fingerprint: String::new(), message_id: String::new(),
                ratchet_pubkey: Vec::new(), message_number: 0, prev_chain_length: 0, rotation_kyber_ciphertext: None, sent_at_ms: 0,
            }).unwrap(),
            ciphertext: Vec::new(),
        };
        let text = |conv: &str| MessageContent::Text {
            text: "t".into(), group_id: None, group_message_local_id: Some(conv.into()), sent_at_ms: 0,
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        };
        let echo = |mid: &str| MessageContent::SiblingEcho {
            conversation_identity_id: None, group_id: None,
            body: SiblingEchoBody::Text { message_id: mid.into(), text: "t".into(), sent_at_ms: 0, reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, expire_secs: None },
        };
        for (id, content) in [("conv", text("conv")), ("copy", text("conv")), ("echo", echo("conv")), ("other", text("keep"))] {
            core.awaiting_confirmation.insert(id.into(), PendingConfirmation {
                suspect_probed: false, direct_delivered: false, chain_stamp: String::new(), peer_device_fingerprint: String::new(),
                envelope: NetworkEnvelope::Message(packet.clone()), next_retry_at: 0, retry_interval_ms: 0,
                first_sent_at: 0, original_sent_at: 0, last_attempt_at: 0, regen_content: Some(content),
            });
        }
        core.withdraw_unsent("conv");
        let left: Vec<&String> = core.awaiting_confirmation.keys().collect();
        assert_eq!(left, vec!["other"]);
    }

    /// A copy of an already handled message is a duplicate either way, but
    /// only a direct copy is acked again; a server copy is not.
    #[test]
    fn a_server_copy_of_a_handled_message_is_not_acked_again() {
        let mut core = P2PCore::new();
        let header = MessagePacketHeader {
            sender_identity_id: String::new(), sender_device_fingerprint: "fp".into(), message_id: "m1".into(),
            ratchet_pubkey: Vec::new(), message_number: 0, prev_chain_length: 0, rotation_kyber_ciphertext: None, sent_at_ms: 0,
        };
        core.recently_acked.insert("m1".into(), ("fp".into(), current_time_ms() - 10_000));
        assert!(core.reack_if_already_handled(None, &header));
        assert!(core.outbound_acks.is_empty());
        assert!(core.reack_if_already_handled(Some(PeerId::random()), &header));
        assert_eq!(core.outbound_acks.get("fp").map(|q| q.len()), Some(1));
    }

    #[test]
    fn a_short_recovery_passphrase_is_refused() {
        let err = P2PCore::new().export_recovery("elevenchars".to_string()).unwrap_err();
        assert!(err.contains("12"), "{err}");
        let err = P2PCore::new().export_recovery("twelve chars".to_string()).unwrap_err();
        assert!(!err.contains("12"), "long enough: fails later, for the missing identity ({err})");
    }

    #[test]
    fn recovery_file_with_a_huge_argon2_cost_is_rejected() {
        let file = ciborium_bytes(&RecoveryFile {
            kdf: "argon2id".into(), argon2_m_cost: u32::MAX, argon2_t_cost: 2, argon2_p_cost: 1,
            ciphertext: Vec::new(), nonce: Vec::new(), salt: vec![1, 2, 3, 4, 5, 6, 7, 8],
        }).unwrap();
        let err = P2PCore::new().import_recovery(&file, "x", "n".to_string()).unwrap_err();
        assert!(err.contains("Argon2 parameters"), "{err}");
    }

    #[test]
    fn pairing_rejects_malformed_and_own_codes() {
        let mut core = P2PCore::new();
        let id = "a".repeat(64);
        let fp = "b".repeat(64);
        assert!(core.register_contact_from_pairing("not-hex".into(), fp.clone(), "x".into()).is_err());
        assert!(core.register_contact_from_pairing(id.clone(), "short".into(), "x".into()).is_err());
        core.register_contact_from_pairing(id.clone(), fp.clone(), "Ali\u{202E}".into()).unwrap();
        // Same first 16 characters, another identity: a second contact, not a replacement.
        let twin = format!("{}{}", "a".repeat(16), "c".repeat(48));
        core.register_contact_from_pairing(twin.clone(), "d".repeat(64), "Eve".into()).unwrap();
        assert_eq!(core.contacts.len(), 2);
        let first = &core.contacts[&core.identity_to_contact[&id]];
        assert_eq!(first.trusted_identity_id, id);
        assert_eq!(first.display_name, "Ali");
        assert!(first.is_known_active(&fp));
    }

    #[test]
    fn scanned_code_cannot_add_a_device_to_a_known_contact() {
        let mut core = P2PCore::new();
        let (id, fp, other) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        core.register_contact_from_pairing(id.clone(), fp.clone(), "Bob".into()).unwrap();
        // A known identity with a device it does not list.
        assert!(core.register_contact_from_pairing(id.clone(), other.clone(), "Mallory".into()).is_err());
        // The uppercase form of a known id is not a second contact.
        assert!(core.register_contact_from_pairing(id.to_uppercase(), other.clone(), "x".into()).is_err());
        assert_eq!(core.contacts.len(), 1);
        let cid = core.identity_to_contact[&id].clone();
        // Revoked by the user: scanning again brings it back. Revoked by its owner: never.
        core.contacts.get_mut(&cid).unwrap().revoke_device(&fp, 1);
        core.register_contact_from_pairing(id.clone(), fp.clone(), "Bob".into()).unwrap();
        assert!(core.contacts[&cid].is_known_active(&fp));
        core.contacts.get_mut(&cid).unwrap().revoke_device_by_owner(&fp, 2);
        assert!(core.register_contact_from_pairing(id.clone(), fp.clone(), "Bob".into()).is_err());
        assert!(!core.contacts[&cid].is_known_active(&fp));
    }

    #[test]
    fn device_add_signature_is_not_a_device_revoke() {
        assert_ne!(
            P2PCore::device_auth_signing_bytes("id", "subject", "actor", false),
            P2PCore::device_auth_signing_bytes("id", "subject", "actor", true),
        );
    }

    #[test]
    fn rejected_device_alert_is_not_raised_again() {
        let mut core = P2PCore::new();
        let (id, fp, other) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        core.register_contact_from_pairing(id.clone(), fp, "Bob".into()).unwrap();
        assert_eq!(core.evaluate_sender_device(&id, &other, false, "x", None), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        assert_eq!(core.pending_device_alerts.len(), 1);
        core.reject_pending_device_alert(&other);
        core.attachment_events.clear();
        assert_eq!(core.evaluate_sender_device(&id, &other, false, "x", None), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        assert!(core.pending_device_alerts.is_empty() && core.attachment_events.is_empty());
    }

    #[test]
    fn stranger_becomes_a_contact_only_with_the_nonce_of_a_shown_code() {
        let mut core = P2PCore::new();
        let (id, fp) = ("a".repeat(64), "b".repeat(64));
        assert_eq!(core.evaluate_sender_device(&id, &fp, false, "x", None), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        assert!(core.contacts.is_empty() && core.pending_device_alerts.is_empty());
        assert_eq!(core.evaluate_sender_device(&id, &fp, false, "x", Some(current_time_ms())), DeviceCheckOutcome::NewContactTofu);
        assert_eq!(core.contacts.len(), 1);
    }

    #[test]
    fn pairing_proof_needs_the_issued_nonce_and_the_senders_own_fingerprint() {
        let mut me = P2PCore::new();
        let peer_fp = "b".repeat(64);
        // The peer read the link code `me` shows (that nonce is in memory).
        me.link_request_nonce = vec![7; 16];
        me.link_request_open_until = current_time_ms() + 60_000;
        let with = |pairing_proof: Vec<u8>| IdentityExchange {
            identity_id: peer_fp.clone(),
            device_fingerprint: peer_fp.clone(),
            device_name: "P".into(),
            sign_pubkey_ed25519: Vec::new(),
            sign_pubkey_mldsa: Vec::new(),
            kem_pubkey_x25519: Vec::new(),
            kem_pubkey_mlkem: Vec::new(),
            device_add: None,
            revokes: Vec::new(),
            device_add_signer: None,
            pairing_proof,
            link_consent: Vec::new(),
            link_consent_pq: Vec::new(),
            prekey: None,
            avatar_jpeg: None,
            timestamp: 0,
            signature: Vec::new(),
            signature_pq: Vec::new(),
        };
        // No proof, another nonce, the right nonce taken over by another device.
        assert!(me.pairing_proof_issued_at(&with(Vec::new())).is_none());
        assert!(me.pairing_proof_issued_at(&with(packet::pairing_nonce_proof(&[8; 16], &peer_fp))).is_none());
        assert!(me.pairing_proof_issued_at(&with(packet::pairing_nonce_proof(&[7; 16], &"c".repeat(64)))).is_none());
        let good = with(packet::pairing_nonce_proof(&[7; 16], &peer_fp));
        assert!(me.pairing_proof_issued_at(&good).is_some());
        // A device with a contact already: the link code makes no further one.
        assert_eq!(me.evaluate_sender_device(&"d".repeat(64), &"e".repeat(64), false, "x", Some(current_time_ms())), DeviceCheckOutcome::NewContactTofu);
        assert!(me.pairing_proof_issued_at(&good).is_none());
        // The code is not shown.
        me.link_request_open_until = 0;
        assert!(me.pairing_proof_issued_at(&good).is_none());
    }

    #[test]
    fn identity_claim_of_a_secondary_needs_the_root_signed_add() {
        let (mut primary, mut secondary) = (P2PCore::new(), P2PCore::new());
        let (root_id, _) = primary.generate_identity("P".into()).unwrap();
        let (sec_fp, _) = secondary.generate_identity("S".into()).unwrap();
        let rec = secondary.own_devices[&sec_fp].clone();
        let (consent, consent_pq) = secondary.sign_link_consent(&root_id).unwrap();
        let mut ix = IdentityExchange {
            identity_id: root_id.clone(),
            device_fingerprint: sec_fp.clone(),
            device_name: "S".into(),
            sign_pubkey_ed25519: rec.sign_pubkey_ed25519,
            sign_pubkey_mldsa: rec.sign_pubkey_mldsa,
            kem_pubkey_x25519: rec.kem_pubkey_x25519,
            kem_pubkey_mlkem: rec.kem_pubkey_mlkem,
            device_add: Some(primary.sign_device_add(&sec_fp, &consent, &consent_pq).unwrap()),
            revokes: Vec::new(),
            device_add_signer: primary.own_synced_device(),
            pairing_proof: Vec::new(),
            link_consent: Vec::new(),
            link_consent_pq: Vec::new(),
            prekey: None,
            avatar_jpeg: None,
            timestamp: 0,
            signature: Vec::new(),
            signature_pq: Vec::new(),
        };
        let mut stranger = P2PCore::new();
        let (stranger_fp, _) = stranger.generate_identity("X".into()).unwrap();
        ix.timestamp = current_time_ms();
        let keys = &secondary.own_device_keys[&sec_fp];
        let to_sign = packet::identity_exchange_signing_input(
            &ix.identity_id, &ix.device_fingerprint, &ix.device_name, &ix.pairing_proof, &stranger_fp, ix.timestamp, &ix.revokes,
            &packet::identity_exchange_extras_digest(&ix),
        );
        let sig_classical: Ed25519Signature = keys.sign_sk_ed25519.sign(&to_sign);
        let sig_pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&to_sign);
        ix.signature = sig_classical.to_bytes().to_vec();
        ix.signature_pq = sig_pq.encode().to_vec();
        // Both signatures are deterministic: a resent IdentityExchange stays
        // byte-identical, which the server deposit dedup relies on.
        let again: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&to_sign);
        assert_eq!(again.encode().to_vec(), ix.signature_pq);
        assert!(P2PCore::identity_proved_by_root(&ix));
        // The first device's signature alone, and with the consent of a
        // device other than the added one (here: its own).
        let (root_c, root_c_pq) = primary.sign_link_consent(&root_id).unwrap();
        for (c, c_pq) in [(Vec::new(), Vec::new()), (root_c, root_c_pq)] {
            let squat = IdentityExchange { device_add: Some(primary.sign_device_add(&sec_fp, &c, &c_pq).unwrap()), ..ix.clone() };
            assert!(!P2PCore::identity_proved_by_root(&squat));
        }
        // A stranger accepts it only with the proof, and never a bare claim.
        stranger.link_request_open_until = current_time_ms() + 60_000; // pairing open
        let mut bare = IdentityExchange { device_add: None, device_add_signer: None, ..ix.clone() };
        // Signed again: the signature covers `device_add` (extras digest), so the bare claim must carry its own.
        let bare_input = packet::identity_exchange_signing_input(
            &bare.identity_id, &bare.device_fingerprint, &bare.device_name, &bare.pairing_proof, &stranger_fp, bare.timestamp, &bare.revokes,
            &packet::identity_exchange_extras_digest(&bare),
        );
        let bare_sig: Ed25519Signature = keys.sign_sk_ed25519.sign(&bare_input);
        let bare_sig_pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&bare_input);
        bare.signature = bare_sig.to_bytes().to_vec();
        bare.signature_pq = bare_sig_pq.encode().to_vec();
        let refused = stranger.process_identity_exchange(None, &bare).unwrap_err();
        assert!(!refused.contains("signature"), "refused for the claim, not the signature: {refused}");
        // The device signs its name and identity: a relay cannot change them,
        // and an unsigned packet (no signature field) is refused.
        for forged in [
            IdentityExchange { device_name: "Mallory".into(), ..ix.clone() },
            IdentityExchange { identity_id: sec_fp.clone(), ..ix.clone() },
            IdentityExchange { signature: Vec::new(), signature_pq: Vec::new(), ..ix.clone() },
            // signed for another recipient, or at another time.
            IdentityExchange { timestamp: ix.timestamp - 1, ..ix.clone() },
        ] {
            assert!(stranger.process_identity_exchange(None, &forged).unwrap_err().contains("signature"));
        }
        // addressed to the stranger, so another device refuses it; and
        // one older than the window is refused before the signature.
        let mut other = P2PCore::new();
        other.generate_identity("O".into()).unwrap();
        other.link_request_open_until = current_time_ms() + 60_000;
        assert!(other.process_identity_exchange(None, &ix).unwrap_err().contains("signature"));
        let old = IdentityExchange { timestamp: ix.timestamp - HANDSHAKE_MAX_AGE_MS - 1, ..ix.clone() };
        assert!(stranger.process_identity_exchange(None, &old).unwrap_err().contains("window"));
        // The secondary's own keys as "signer": they do not hash to the identity id.
        let own = IdentityExchange { device_add_signer: secondary.own_synced_device(), ..ix.clone() };
        assert!(stranger.process_identity_exchange(None, &own).is_err());
        assert!(stranger.contacts.is_empty());
        // An add for another device does not carry over.
        ix.device_add = Some(primary.sign_device_add(&"c".repeat(64), &consent, &consent_pq).unwrap());
        assert!(!P2PCore::identity_proved_by_root(&ix));
    }

    /// A linked device that logs out is revoked by the root; it can only name itself.
    #[test]
    fn a_leaving_linked_device_is_revoked_on_the_root() {
        let (mut primary, mut secondary) = (P2PCore::new(), P2PCore::new());
        let (root_id, _) = primary.generate_identity("P".into()).unwrap();
        let (sec_fp, _) = secondary.generate_identity("S".into()).unwrap();
        let mut sec = secondary.own_devices[&sec_fp].clone();
        sec.identity_id = root_id.clone();
        sec.is_active = true;
        primary.known_remote_devices.insert(sec_fp.clone(), sec);
        let leaving = || MessageContent::SiblingEcho { conversation_identity_id: None, group_id: None, body: SiblingEchoBody::DeviceLeaving };
        // Not a sibling: ignored.
        let stranger = "c".repeat(64);
        primary.dispatch_received_content(None, stranger.clone(), stranger, "m0".into(), leaving(), 0).unwrap();
        assert!(primary.known_remote_devices[&sec_fp].is_active);
        primary.dispatch_received_content(None, sec_fp.clone(), root_id.clone(), "m1".into(), leaving(), 0).unwrap();
        assert!(!primary.known_remote_devices[&sec_fp].is_active);
    }

    /// A linked device wipes itself on `RemoteWipe` from the primary device only; never from another linked device.
    #[test]
    fn remote_wipe_is_taken_only_from_the_primary() {
        let (mut primary, mut secondary, mut third) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
        let (root_id, _) = primary.generate_identity("P".into()).unwrap();
        let (sec_fp, _) = secondary.generate_identity("S".into()).unwrap();
        let (third_fp, _) = third.generate_identity("T".into()).unwrap();
        secondary.identity.as_mut().unwrap().identity_id = root_id.clone();
        secondary.own_device_add = Some(primary.sign_device_add(&sec_fp, &[], &[]).unwrap());
        for (fp, rec) in [(root_id.clone(), primary.own_devices[&root_id].clone()), (third_fp.clone(), third.own_devices[&third_fp].clone())] {
            let mut rec = rec;
            rec.identity_id = root_id.clone();
            rec.is_active = true;
            secondary.known_remote_devices.insert(fp, rec);
        }
        let wipe = || MessageContent::SiblingEcho { conversation_identity_id: None, group_id: None, body: SiblingEchoBody::RemoteWipe };
        // Another linked device of the same identity: ignored.
        secondary.dispatch_received_content(None, third_fp.clone(), root_id.clone(), "m0".into(), wipe(), 0).unwrap();
        assert_eq!(secondary.my_identity_id().as_deref(), Some(root_id.as_str()));
        assert!(!secondary.attachment_events.iter().any(|e| e.contains("remote_wipe")));
        // The primary: wiped, and the UI is told.
        secondary.dispatch_received_content(None, root_id.clone(), root_id.clone(), "m1".into(), wipe(), 0).unwrap();
        assert!(secondary.my_identity_id().is_none());
        assert!(secondary.attachment_events.iter().any(|e| e.contains("remote_wipe")));
        // The primary itself never takes one (it has no `own_device_add`).
        let mut rec = third.own_devices[&third_fp].clone();
        rec.identity_id = root_id.clone();
        rec.is_active = true;
        primary.known_remote_devices.insert(third_fp.clone(), rec);
        primary.dispatch_received_content(None, third_fp.clone(), root_id.clone(), "m2".into(), wipe(), 0).unwrap();
        assert!(primary.my_identity_id().is_some());
    }

    /// Only the root device may sign a device add or revoke. Any other active device must be rejected, including a revoke of the first device.
    #[test]
    fn only_the_first_device_adds_and_revokes() {
        let (mut primary, mut secondary, mut me) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
        let (root_id, _) = primary.generate_identity("P".into()).unwrap();
        let (sec_fp, _) = secondary.generate_identity("S".into()).unwrap();
        me.known_remote_devices.insert(root_id.clone(), primary.own_devices[&root_id].clone());
        let mut sec = secondary.own_devices[&sec_fp].clone();
        sec.identity_id = root_id.clone();
        me.known_remote_devices.insert(sec_fp.clone(), sec);

        let add = primary.sign_device_add(&sec_fp, &[], &[]).unwrap();
        assert!(me.verify_device_auth(&add.identity_id, &add.new_device_fingerprint, &add.added_by, &add.signature, &add.signature_pq, false).is_ok());
        let revoke = primary.sign_device_revoke(&sec_fp).unwrap();
        assert!(me.verify_device_auth(&revoke.identity_id, &revoke.revoked_device_fingerprint, &revoke.revoked_by, &revoke.signature, &revoke.signature_pq, true).is_ok());

        // The root's valid revoke of a device held under another identity.
        me.known_remote_devices.get_mut(&sec_fp).unwrap().identity_id = "d".repeat(64);
        assert!(me.verify_device_auth(&revoke.identity_id, &revoke.revoked_device_fingerprint, &revoke.revoked_by, &revoke.signature, &revoke.signature_pq, true).is_err());

        // The secondary, with valid signatures of its own: revoking the first
        // device, and adding a third one.
        let keys = &secondary.own_device_keys[&sec_fp];
        for (subject, is_revoke) in [(root_id.clone(), true), ("c".repeat(64), false)] {
            let msg = P2PCore::device_auth_signing_bytes(&root_id, &subject, &sec_fp, is_revoke);
            let sig_c: Ed25519Signature = keys.sign_sk_ed25519.sign(&msg);
            let sig_pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&msg);
            assert!(me.verify_device_auth(&root_id, &subject, &sec_fp, &sig_c.to_bytes().to_vec(), &sig_pq.encode().to_vec(), is_revoke).is_err());
        }
    }

    /// A call-only group arrives hidden, stays out of `list_groups`, and the
    /// flag is signed: flipping it fails verification.
    #[test]
    fn hidden_call_group_is_signed_and_not_listed() {
        let mut cores: Vec<P2PCore> = (0..2).map(|_| P2PCore::new()).collect();
        let ids: Vec<String> = cores.iter_mut().enumerate()
            .map(|(i, c)| c.generate_identity(format!("h{i}")).unwrap().0).collect();
        let rec = cores[0].own_devices[&ids[0]].clone();
        cores[1].known_remote_devices.insert(rec.device_fingerprint.clone(), rec);
        let gid = P2PCore::group_id_for_founder(&ids[0], "0123456789abcdef");
        let mut g = Group::new(gid.clone(), "A, B".into(), ids[0].clone(), 1);
        g.hidden = true;
        let add = cores[0].sign_group_change(&g, &GroupChange::Add(ids[1].clone())).unwrap();
        assert!(add.hidden);
        let mut flipped = add.clone();
        flipped.hidden = false;
        assert!(cores[1].process_group_update(&flipped).is_err());
        cores[1].process_group_update(&add).unwrap();
        assert!(cores[1].groups[&gid].hidden);
        assert!(cores[1].list_groups().is_empty());
    }

    /// The founder's own handover update must be accepted by every receiver. Otherwise the group is left without a working founder.
    #[test]
    fn founder_handover_is_accepted_and_heals_a_member_that_missed_it() {
        let mut cores: Vec<P2PCore> = (0..4).map(|_| P2PCore::new()).collect();
        let ids: Vec<String> = cores.iter_mut().enumerate()
            .map(|(i, c)| c.generate_identity(format!("d{i}")).unwrap().0).collect();
        // Everybody knows everybody's device.
        let recs: Vec<DeviceRecord> = cores.iter().zip(&ids).map(|(c, id)| c.own_devices[id].clone()).collect();
        for (i, c) in cores.iter_mut().enumerate() {
            for (j, r) in recs.iter().enumerate() {
                if i != j { c.known_remote_devices.insert(r.device_fingerprint.clone(), r.clone()); }
            }
        }
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), ids[0].clone(), 1);
        g.sync_members(&ids, 1);
        g.version = 1;
        for c in cores.iter_mut() { c.groups.insert(gid.clone(), g.clone()); }

        // A (0) hands over to B (1); C (2) gets the update, D (3) misses it.
        cores[0].transfer_group_founder(&gid, &ids[1]).unwrap();
        let mut pre = g.clone();
        pre.founder_chain = cores[0].groups[&gid].founder_chain.clone();
        let handover = cores[0].sign_group_change(&pre, &GroupChange::TransferFounder(ids[1].clone())).unwrap();
        for i in [1, 2] {
            cores[i].process_group_update(&handover).unwrap();
            assert_eq!(cores[i].groups[&gid].founder_identity_id, ids[1], "core {i}");
            assert_eq!(cores[i].groups[&gid].version, 2);
        }
        // B's next update carries the chain: D follows it.
        let next = cores[1].sign_group_change(&cores[1].groups[&gid].clone(), &GroupChange::AvatarUpdate(None)).unwrap();
        cores[3].process_group_update(&next).unwrap();
        assert_eq!(cores[3].groups[&gid].founder_identity_id, ids[1]);
        // A forged chain entry signed by a plain member is not stored.
        assert!(cores[3].groups[&gid].founder_chain.iter().all(|t| t.from_identity == ids[0]));
    }

    /// Covers three fixes: two updates of one version end the same on every member; an update carries only new devices; secrets are per group.
    #[test]
    fn same_version_updates_converge_and_carry_only_new_devices() {
        let base = std::env::temp_dir().join(format!("typeon-tie-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut cores: Vec<P2PCore> = (0..4).map(|i| {
            let d = base.join(i.to_string());
            std::fs::create_dir_all(&d).unwrap();
            let mut c = P2PCore::new();
            c.init_db(d.to_str().unwrap(), &[1u8; 32]).unwrap();
            c
        }).collect();
        let ids: Vec<String> = cores.iter_mut().enumerate()
            .map(|(i, c)| c.generate_identity(format!("d{i}")).unwrap().0).collect();
        let recs: Vec<DeviceRecord> = cores.iter().zip(&ids).map(|(c, id)| c.own_devices[id].clone()).collect();
        for (i, c) in cores.iter_mut().enumerate() {
            for (j, r) in recs.iter().enumerate() {
                if i != j { c.known_remote_devices.insert(r.device_fingerprint.clone(), r.clone()); }
            }
        }
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), ids[0].clone(), 1);
        g.sync_members(&ids, 1);
        g.version = 1;
        for c in cores.iter_mut() { c.groups.insert(gid.clone(), g.clone()); }

        // Two version-2 updates of the founder identity (two founder devices).
        let u1 = cores[0].sign_group_change(&g, &GroupChange::Remove(ids[3].clone())).unwrap();
        let u2 = cores[0].sign_group_change(&g, &GroupChange::AvatarUpdate(None)).unwrap();
        assert_eq!(u1.member_devices.len(), 3, "first update: every device");
        // Signing no longer marks devices sent (`gvd:` is written at handoff,
        // `note_vouched_sent`), so a second signed update re-offers them all.
        // u2 is an Avatar update on the original 4-member group (u1 removed
        // ids[3], hence 3 above), so all 4 devices are re-offered.
        assert_eq!(u2.member_devices.len(), 4, "re-offered until a handoff records them sent");
        cores[0].note_vouched_sent(&gid, &u1.member_devices);
        // u1 recorded only its 3 post-removal devices as sent; the 4th
        // (ids[3]'s, absent from u1) is the one not sent yet.
        assert_eq!(cores[0].sign_group_change(&g, &GroupChange::AvatarUpdate(None)).unwrap().member_devices.len(), 1, "then only the one not sent yet");
        assert_eq!(cores[0].sign_group_resync(&g).unwrap().member_devices.len(), 4, "a resync carries all");
        for (i, order) in [(1, [&u1, &u2]), (2, [&u2, &u1])] {
            for u in order { cores[i].process_group_update(u).unwrap(); }
            cores[i].process_group_update(order[0]).unwrap();
        }
        let members = |c: &P2PCore| { let mut m = c.groups[&gid].member_identity_ids(); m.sort(); m };
        assert_eq!(members(&cores[1]), members(&cores[2]));
        assert_eq!(cores[1].groups[&gid].version, 2);
        assert_eq!(cores[2].groups[&gid].version, 2);

        // one first-contact secret per group, registered while in it.
        let other = "group-fedcba9876543210";
        assert_ne!(cores[1].own_group_contact_secret(&gid), cores[1].own_group_contact_secret(other));
        assert!(cores[1].first_contact_secrets().contains(&cores[1].own_group_contact_secret(&gid)));
        assert!(!cores[1].first_contact_secrets().contains(&cores[1].own_group_contact_secret(other)));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn deleting_a_contact_keeps_the_keys_of_a_group_member() {
        let mut cores: Vec<P2PCore> = (0..3).map(|_| P2PCore::new()).collect();
        let ids: Vec<String> = cores.iter_mut().enumerate()
            .map(|(i, c)| c.generate_identity(format!("d{i}")).unwrap().0).collect();
        let recs: Vec<DeviceRecord> = cores.iter().zip(&ids).map(|(c, id)| c.own_devices[id].clone()).collect();
        for (i, c) in cores.iter_mut().enumerate() {
            for (j, r) in recs.iter().enumerate() {
                if i != j { c.known_remote_devices.insert(r.device_fingerprint.clone(), r.clone()); }
            }
        }
        // B (1) founded the group; C (2) has B as a contact and deletes it.
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), ids[1].clone(), 1);
        g.sync_members(&ids, 1);
        g.version = 1;
        for c in cores.iter_mut() { c.groups.insert(gid.clone(), g.clone()); }
        cores[2].register_contact_from_pairing(ids[1].clone(), ids[1].clone(), "b".into()).unwrap();
        let cid = cores[2].identity_to_contact[&ids[1]].clone();
        cores[2].delete_contact(&cid, false).unwrap();
        assert!(cores[2].known_remote_devices.contains_key(&ids[1]));
        assert!(cores[2].contacts[&cid].added_via_group);

        // B hands the group to A: C still has the keys to verify it.
        cores[1].transfer_group_founder(&gid, &ids[0]).unwrap();
        let mut pre = g.clone();
        pre.founder_chain = cores[1].groups[&gid].founder_chain.clone();
        let handover = cores[1].sign_group_change(&pre, &GroupChange::TransferFounder(ids[0].clone())).unwrap();
        cores[2].process_group_update(&handover).unwrap();
        assert_eq!(cores[2].groups[&gid].founder_identity_id, ids[0]);

        // No shared group left: the delete takes the keys too.
        cores[2].groups.clear();
        cores[2].delete_contact(&cid, false).unwrap();
        assert!(!cores[2].known_remote_devices.contains_key(&ids[1]));
        assert!(cores[2].contacts.is_empty());
    }

    #[test]
    fn vouched_device_must_be_bound_to_its_identity() {
        let (mut primary, mut secondary, mut me) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
        let (root_id, _) = primary.generate_identity("P".into()).unwrap();
        let (sec_fp, _) = secondary.generate_identity("S".into()).unwrap();
        let rec = secondary.own_devices[&sec_fp].clone();
        // "This key is that identity's", on the founder's word alone.
        let claim = GroupMemberDevice {
            identity_id: root_id.clone(),
            device_fingerprint: sec_fp.clone(),
            device_name: "S".into(),
            sign_pubkey_ed25519: rec.sign_pubkey_ed25519,
            sign_pubkey_mldsa: rec.sign_pubkey_mldsa,
            kem_pubkey_x25519: rec.kem_pubkey_x25519,
            kem_pubkey_mlkem: rec.kem_pubkey_mlkem,
            last_addr: None,
            first_contact_secret: Vec::new(),
            inbound_servers: Vec::new(),
            prekey: None,
        };
        me.adopt_vouched_member_devices(&[claim.clone()], &[]);
        assert!(me.contacts.is_empty() && me.known_remote_devices.is_empty());
        let proof = packet::DeviceAddProof {
            device_add: primary.sign_device_add(&sec_fp, &[], &[]).unwrap(),
            signer: primary.own_synced_device().unwrap(),
        };
        // Signed by the first device only: any identity could claim the key.
        me.adopt_vouched_member_devices(&[claim.clone()], &[proof.clone()]);
        assert!(me.contacts.is_empty() && me.known_remote_devices.is_empty());
        let (consent, consent_pq) = secondary.sign_link_consent(&root_id).unwrap();
        let proof = packet::DeviceAddProof {
            device_add: primary.sign_device_add(&sec_fp, &consent, &consent_pq).unwrap(),
            ..proof
        };
        me.adopt_vouched_member_devices(&[claim], &[proof]);
        assert_eq!(me.known_remote_devices[&sec_fp].identity_id, root_id);
        assert_eq!(me.contacts.len(), 1);
    }

    #[test]
    fn sync_payload_is_cut_into_parts() {
        let mut core = P2PCore::new();
        for i in 0..150 {
            let (id, fp) = (format!("{:064x}", i), format!("{:064x}", 1000 + i));
            core.register_contact_from_pairing(id.clone(), fp.clone(), "c".into()).unwrap();
            core.known_remote_devices.insert(fp.clone(), DeviceRecord {
                device_fingerprint: fp, identity_id: id,
                sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
                device_name: String::new(), is_active: true, last_seen: 0,
            });
        }
        let parts = core.build_sync_payloads();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.iter().map(|p| p.contacts.len()).sum::<usize>(), 150);
        assert!(parts.iter().all(|p| p.contacts.iter().map(|c| c.devices.len()).sum::<usize>() <= 100));
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    fn core_on_disk(dir: &std::path::Path) -> P2PCore {
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.history_key = Some([2u8; 32]);
        core.skipped_key_encryption_key = Some([3u8; 32]);
        core
    }

    /// A 1:1 id held in another person's chat is taken; in the sender's own chat (any of its devices) it is a duplicate.
    #[test]
    fn a_one_to_one_id_in_another_chat_is_taken() {
        let dir = std::env::temp_dir().join(format!("typeon-idclash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let dev = |fp: &str, id: &str| DeviceRecord {
            device_fingerprint: fp.into(), identity_id: id.into(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        };
        core.known_remote_devices.insert("xa".into(), dev("xa", "X"));
        core.known_remote_devices.insert("xb".into(), dev("xb", "X"));
        core.known_remote_devices.insert("ya".into(), dev("ya", "Y"));
        core.archive_message("xa", "received", b"t", Some("m1"), None, None, None, 1).unwrap();
        assert!(core.one_to_one_id_taken_elsewhere("m1", "Y"));
        assert!(!core.one_to_one_id_taken_elsewhere("m1", "X"));
        assert!(!core.one_to_one_id_taken_elsewhere("m2", "Y"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A contact deleted here comes back when it reads a code this device
    /// issued after the deletion, not with an older one.
    #[test]
    fn deleted_contact_returns_only_through_a_newer_code() {
        let dir = std::env::temp_dir().join(format!("typeon-removed-pair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let (id, fp) = ("a".repeat(64), "b".repeat(64));
        let removed = current_time_ms();
        P2PCore::mark_contact_removed(core.db.as_ref().unwrap(), &id, removed).unwrap();
        assert_eq!(core.evaluate_sender_device(&id, &fp, false, "x", None), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        assert_eq!(core.evaluate_sender_device(&id, &fp, false, "x", Some(removed - 1)), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        assert!(core.contacts.is_empty());
        assert_eq!(core.evaluate_sender_device(&id, &fp, false, "x", Some(removed + 1)), DeviceCheckOutcome::NewContactTofu);
        assert_eq!(core.contacts.len(), 1);
        assert!(!core.contact_removed_locally(&id));
        assert!(core.contact_added_at(&id) > removed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new code drops the oldest unused one past `MAX_UNUSED_PAIRING_NONCES`;
    /// a code already bound to its reader stays.
    #[test]
    fn unused_pairing_codes_are_capped_oldest_first() {
        let dir = std::env::temp_dir().join(format!("typeon-nonce-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = core_on_disk(&dir);
        // Old enough that the next code does not reuse the newest.
        let until = current_time_ms() + PAIRING_WINDOW_MS - PAIRING_NONCE_REUSE_MS - 60_000;
        let mut rows = vec![format!("{}:{}:{}", hex::encode([0xbbu8; 16]), until, "a".repeat(64))];
        rows.extend((0..MAX_UNUSED_PAIRING_NONCES as u8).map(|i| format!("{}:{}", hex::encode([i; 16]), until + i as u64)));
        core.meta_put("pairing_nonces", &rows.join(","));
        let fresh = core.issue_pairing_nonce().unwrap();
        let left = core.pairing_nonce_entries();
        assert_eq!(left.iter().filter(|e| e.2.is_none()).count(), MAX_UNUSED_PAIRING_NONCES);
        assert!(left.iter().any(|e| e.0 == [0xbbu8; 16]));
        assert!(!left.iter().any(|e| e.0 == [0u8; 16]));
        assert!(left.iter().any(|e| e.0 == [1u8; 16]) && left.iter().any(|e| e.0 == fresh));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_group_room_fails_closed() {
        let gid = "group-0123456789abcdef";
        assert!(!P2PCore::new().unknown_group_has_room(gid), "no DB: no room");
        let dir = std::env::temp_dir().join(format!("typeon-gidroom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = core_on_disk(&dir);
        assert!(core.unknown_group_has_room(gid));
        core.db.as_ref().unwrap().execute_batch("DROP TABLE groups").unwrap();
        assert!(!core.unknown_group_has_room(gid), "query error: no room");
    }

    /// A sibling's read floors are on the senders' clocks: only covered rows count, mapped to local receive time.
    #[test]
    fn sibling_read_floors_map_to_local_receive_time() {
        let dir = std::env::temp_dir().join(format!("typeon-readfloor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = core_on_disk(&dir);
        core.db.as_ref().unwrap().execute_batch(
            "INSERT INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, group_id, sender_identity_id, sent_at_ms) VALUES
               ('', 'received', x'00', x'00', 5000, 'g', 'a', 1000),
               ('', 'received', x'00', x'00', 6000, 'g', 'b', 2000),
               ('', 'received', x'00', x'00', 7000, 'g', 'a', 3000);
             INSERT INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, sent_at_ms) VALUES
               ('p', 'received', x'00', x'00', 10, 9000000000000000);").unwrap();
        let f = |v: &[(&str, u64)]| v.iter().map(|(a, b)| (a.to_string(), *b)).collect::<Vec<_>>();
        // a's newest (arrived at 7000) is not covered: read up to b's row only.
        assert_eq!(core.sibling_read_at_local(Some("g"), "", &f(&[("a", 1000), ("b", 2000)])), Some(6000));
        // Everything covered: now, whatever the reader's clock said.
        assert!(core.sibling_read_at_local(Some("g"), "", &f(&[("a", 3000), ("b", 2000)])).unwrap() > 7000);
        assert_eq!(core.sibling_read_at_local(Some("g"), "", &f(&[("c", u64::MAX)])), None);
        assert_eq!(core.sibling_read_at_local(Some("g"), "", &[]), None);
        // 1:1 sender clock far ahead: still covered by its own floor.
        assert!(core.sibling_read_at_local(None, "p", &f(&[("x", 9000000000000000)])).is_some());
        assert_eq!(core.sibling_read_at_local(None, "p", &f(&[("x", 8999999999999999)])), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// duplicates from an older build are merged at start, then the
    /// UNIQUE index makes a second archive of one id a no-op.
    #[test]
    fn message_ids_are_deduped_and_unique() {
        let dir = std::env::temp_dir().join(format!("typeon-dedupe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        {
            let c = core.db.as_ref().unwrap();
            c.execute_batch("DROP INDEX idx_messages_msgid_unique;
                INSERT INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, message_id) VALUES ('p', 'sent', x'00', x'00', 1, 'd');
                INSERT INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, message_id, is_deleted) VALUES ('p', 'sent', x'00', x'00', 2, 'd', 1);
                INSERT INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, message_id, group_id) VALUES ('', 'sent', x'00', x'00', 3, 'd', 'g');").unwrap();
        }
        core.db = None;
        let mut core = core_on_disk(&dir);
        let count = |core: &P2PCore| core.db.as_ref().unwrap()
            .query_row("SELECT COUNT(*), MAX(is_deleted) FROM messages WHERE message_id = 'd' AND group_id IS NULL", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).unwrap();
        assert_eq!(count(&core), (1, 1), "the deleted copy is kept");
        core.archive_message("p", "sent", b"x", Some("d"), Some("sent"), None, None, 5).unwrap();
        assert_eq!(count(&core).0, 1);
        let groups: i64 = core.db.as_ref().unwrap().query_row("SELECT COUNT(*) FROM messages WHERE message_id = 'd' AND group_id = 'g'", [], |r| r.get(0)).unwrap();
        assert_eq!(groups, 1, "another scope keeps its own row");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_recovery_file_brings_back_contacts_and_chats() {
        let base = std::env::temp_dir().join(format!("typeon-recovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (da, db, dp) = (base.join("a"), base.join("b"), base.join("peer"));
        for d in [&da, &db, &dp] { std::fs::create_dir_all(d).unwrap(); }
        let mut a = core_on_disk(&da);
        let mut peer = core_on_disk(&dp);
        a.generate_identity("a".into()).unwrap();
        let pid = peer.generate_identity("p".into()).unwrap().0;
        let rec = peer.own_devices[&pid].clone();
        a.known_remote_devices.insert(rec.device_fingerprint.clone(), rec.clone());
        a.persist_remote_device(&rec);
        a.register_contact_from_pairing(pid.clone(), pid.clone(), "p".into()).unwrap();
        a.archive_message(&pid, "sent", b"hello", Some("m1"), Some("sent"), None, None, 5).unwrap();
        a.archive_message(&pid, "received", b"hi back", Some("m2"), None, Some("m1"), Some("hello"), 6).unwrap();

        let file = a.export_recovery("long enough passphrase".into()).unwrap();
        let mut b = core_on_disk(&db);
        b.import_recovery(&file, "long enough passphrase", "b".into()).unwrap();
        assert!(b.identity_to_contact.contains_key(&pid), "contact restored");
        let rows = b.load_message_history_opt(&pid, 10, None, false);
        let texts: Vec<&str> = rows.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts, ["hello", "hi back"]);
        assert_eq!(rows[1].direction, "received");
        assert_eq!(rows[1].reply_to_message_id.as_deref(), Some("m1"));

        // Over the size cap only the newest rows go in.
        a.archive_message(&pid, "sent", b"third", Some("m3"), Some("sent"), None, None, 7).unwrap();
        a.backdate_archived(None, &pid, Some("m1"), 1);
        a.backdate_archived(None, &pid, Some("m2"), 2);
        a.backdate_archived(None, &pid, Some("m3"), 3);
        let mut data = a.recovery_data();
        data.keep_newest(2);
        let kept: Vec<&str> = data.chats.iter().flat_map(|(_, _, r)| r.iter().map(|m| m.text.as_str())).collect();
        assert_eq!(kept, ["hi back", "third"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// a history page may not forge, freeze or erase my reactions, nor
    /// react on rows the filters dropped.
    #[test]
    fn synced_reactions_only_for_kept_rows_and_never_in_my_name() {
        let dir = std::env::temp_dir().join(format!("typeon-syncreact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let me = core.generate_identity("me".into()).unwrap().0;
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), me.clone(), 1));
        for id in ["m1", "m2", "m3", "m4"] {
            core.archive_group_message(&gid, "peer", "received", b"x", Some(id), None, None, None, 1, None).unwrap();
        }
        assert!(core.apply_reaction("m3", &me, "A", 10));
        let r = |who: &str, emoji: &str, at: u64| (who.to_string(), emoji.to_string(), at);
        let reactions: HashMap<String, Vec<(String, String, u64)>> = [
            ("m1".to_string(), vec![r("peer", "P", 5), r("other", "Q", 5), r(&me, "", 5)]),
            ("m2".to_string(), vec![r(&me, "B", u64::MAX)]),
            ("m3".to_string(), vec![r(&me, "C", 20)]),
            ("m4".to_string(), vec![r("peer", "D", 5)]),
        ].into_iter().collect();
        let mut event = serde_json::json!({"messages": [{"message_id": "m1"}, {"message_id": "m2"}, {"message_id": "m3"}]});
        core.apply_synced_reactions(&mut event, &reactions, Some(gid.as_str()), "peer");
        let all = |id: &str| -> Vec<(String, String)> {
            let c = core.db.as_ref().unwrap();
            let mut st = c.prepare("SELECT reactor_identity_id, emoji FROM message_reactions WHERE message_id = ?1 ORDER BY reactor_identity_id").unwrap();
            st.query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
        };
        assert_eq!(all("m1"), vec![("peer".to_string(), "P".to_string())], "responder's own only; my erase refused");
        assert!(all("m2").is_empty(), "stamp in the future");
        assert_eq!(all("m3"), vec![(me.clone(), "A".to_string())], "mine never replaced");
        assert!(all("m4").is_empty(), "row not kept by the filters");
        assert_eq!(event["messages"][0]["reactions"], "P");
        let mut event = serde_json::json!({"messages": [{"message_id": "m2"}]});
        let ok: HashMap<String, Vec<(String, String, u64)>> = [("m2".to_string(), vec![r(&me, "B", 5)])].into_iter().collect();
        core.apply_synced_reactions(&mut event, &ok, Some(gid.as_str()), "peer");
        assert!(all("m2").is_empty(), "a contact's answer never adds a reaction in my name");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// @mentions: only my own id flags the message, and ids of non-members
    /// are dropped.
    #[test]
    fn mentions_me_only_for_own_id_and_members() {
        let dir = std::env::temp_dir().join(format!("typeon-mention-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let me = core.generate_identity("me".into()).unwrap().0;
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), "peer".into(), 1);
        g.members.push(group::GroupMember { identity_id: me.clone(), added_at: 1, added_by: "peer".into() });
        assert_eq!(filter_mentions(&g, None, vec!["stranger".into(), me.clone(), me.clone(), "peer".into()]), vec![me.clone(), "peer".to_string()]);
        assert_eq!(filter_mentions(&g, Some("peer"), vec!["peer".into()]), Vec::<String>::new(), "sender dropped");
        core.groups.insert(gid.clone(), g);
        assert!(core.group_mentions_me(&gid, "peer", vec!["peer".into(), me.clone()]));
        assert!(!core.group_mentions_me(&gid, "peer", vec!["peer".into(), "stranger".into()]));
        assert!(!core.group_mentions_me("group-ffffffffffffffff", "peer", vec![me.clone()]), "unknown group");
        // @everyone: the sentinel passes the send-side filter (sender still
        // dropped from an explicit list, the sentinel itself is kept) and
        // mentions every member except the sender.
        assert_eq!(filter_mentions(core.groups.get(&gid).unwrap(), Some("peer"), vec!["@everyone".into(), me.clone()]), vec!["@everyone".to_string(), me.clone()]);
        assert!(core.group_mentions_me(&gid, "peer", vec!["@everyone".into()]));
        assert!(core.group_mentions_me(&gid, "peer", vec!["@EVERYONE".into()]), "case-insensitive sentinel");
        assert!(!core.group_mentions_me(&gid, &me, vec!["@everyone".into()]), "own message never mentions me");
        core.groups.get_mut(&gid).unwrap().members.retain(|m| m.identity_id != me);
        assert!(!core.group_mentions_me(&gid, "peer", vec![me.clone()]), "not a member any more");
        assert!(!core.group_mentions_me(&gid, "peer", vec!["@everyone".into()]), "@everyone does not reach non-members");
        // The sentinel survives the 32-id cap wherever it sits in the list.
        let mut full: Vec<String> = (0..40).map(|i| format!("id-{i}")).collect();
        full.push("@everyone".to_string());
        let capped = cap_mentions(full);
        assert_eq!(capped.len(), 32);
        assert!(capped.iter().any(|id| id == "@everyone"), "sentinel kept at the end of a full list");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cleared group's rows (and the reactions on its files) stay gone:
    /// a sibling's automatic backfill of older rows is refused by the floor.
    /// Only the sibling's answer that echoes an open press window brings
    /// them back, once, and the floor goes down to the oldest row written.
    #[test]
    fn cleared_group_history_does_not_come_back() {
        let dir = std::env::temp_dir().join(format!("typeon-gclear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        core.archive_group_message(&gid, "x", "received", b"old", Some("m1"), None, None, None, 1, None).unwrap();
        core.db.as_ref().unwrap().execute_batch(&format!(
            "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex, encrypted_file_key, key_nonce, status, created_at, group_id)
             VALUES ('f1', 'p', 'received', 'a.jpg', 'image/jpeg', 9, '', x'00', x'00', 'complete', 1, '{gid}');")).unwrap();
        assert!(core.apply_reaction("f1", "x", "A", 1));
        core.clear_group_history(&gid).unwrap();
        let reactions: i64 = core.db.as_ref().unwrap().query_row("SELECT COUNT(*) FROM message_reactions", [], |r| r.get(0)).unwrap();
        assert_eq!(reactions, 0, "file reactions go too");
        let entry = |id: &str, at: u64| SiblingHistoryEntry {
            conversation_identity_id: None, group_id: Some(gid.clone()), direction: "received".into(), text: "t".into(),
            message_id: id.into(), sender_identity_id: Some("x".into()), reply_to_message_id: None, reply_to_preview: None,
            reply_to_sender_identity_id: None, sent_at_ms: at, relayed_by: None, file: None, reactions: Vec::new(), is_deleted: false, is_edited: false,
        };
        core.apply_sibling_history("", vec![entry("m1", 1), entry("m2", current_time_ms() + 1_000)], false);
        assert!(!core.message_exists_in_chat("m1", Some(gid.as_str()), ""), "cleared row stays gone");
        assert!(core.message_exists_in_chat("m2", Some(gid.as_str()), ""), "a newer row still arrives");
        // A tombstone: written deleted where the row is missing, never deletes a row held here.
        let tomb = |id: &str| SiblingHistoryEntry { text: String::new(), is_deleted: true, ..entry(id, current_time_ms() + 1_000) };
        core.apply_sibling_history("", vec![tomb("m6"), tomb("m2")], false);
        let deleted = |id: &str| core.db.as_ref().unwrap()
            .query_row("SELECT is_deleted FROM messages WHERE message_id = ?1", params![id], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((deleted("m6"), deleted("m2")), (1, 0));
        // No window, or a window no press of ours opened to this sibling: automatic.
        core.sibling_fetch_open.insert(("sib".into(), 1_000, 0), (gid.clone(), current_time_ms()));
        for (from, window) in [("sib", None), ("sib", Some((2_000, 0))), ("other", Some((1_000, 0)))] {
            let (_, chat) = core.apply_sibling_reply(from, window, false, vec![entry("m1", 1)]);
            assert!(chat.is_none());
            assert!(!core.message_exists_in_chat("m1", Some(gid.as_str()), ""), "{from} {window:?}: floor holds");
        }
        // The echo of the open press: rows inside its window come back.
        let (rows, chat) = core.apply_sibling_reply("sib", Some((1_000, 0)), false, vec![entry("m1", 1), entry("m3", 1_000)]);
        assert_eq!(chat.as_deref(), Some(gid.as_str()));
        assert_eq!(rows.len(), 1, "a row at the window's end is outside it");
        assert!(core.message_exists_in_chat("m1", Some(gid.as_str()), ""), "fetched back by the user");
        assert_eq!(core.history_floor(&gid), 1, "floor lowered to the oldest row written");
        // Consumed: the same echo again is automatic.
        assert!(core.sibling_fetch_open.is_empty());
        core.apply_sibling_reply("sib", Some((1_000, 0)), false, vec![entry("m4", 2)]);
        assert!(core.message_exists_in_chat("m4", Some(gid.as_str()), ""), "above the lowered floor anyway");
        core.apply_sibling_reply("sib", Some((1_000, 0)), false, vec![entry("m5", 0)]);
        assert!(!core.message_exists_in_chat("m5", Some(gid.as_str()), ""), "no open press, floor holds");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sibling's history answer carries attachments and reactions: the
    /// file row arrives with its date and voice length, and a reaction lands
    /// on a text row the requester already had.
    #[test]
    fn sibling_history_carries_files_and_reactions() {
        let gid = "group-0123456789abcdef".to_string();
        let mk = |name: &str| {
            let dir = std::env::temp_dir().join(format!("typeon-sibfile-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("attachments")).unwrap();
            let mut core = core_on_disk(&dir);
            core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
            core.archive_group_message(&gid, "x", "received", b"hi", Some("m1"), None, None, None, 5, None).unwrap();
            core
        };
        let (a, mut b) = (mk("a"), mk("b"));
        let (key, nonce) = a.wrap_file_key(&[7u8; 32]).unwrap();
        a.db.as_ref().unwrap().execute(
            "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex,
               encrypted_file_key, key_nonce, status, created_at, group_id, sender_identity_id, chunk_hashes, duration_ms)
             VALUES ('f1', 'p', 'received', 'v.ogg', 'audio/ogg', 9, ?1, ?2, ?3, 'complete', 42, ?4, 'x', ?5, 9000)",
            params!["ab".repeat(32), key, nonce, gid, vec![0u8; attachments::chunk_hashes_len(1)]],
        ).unwrap();
        assert!(a.apply_reaction("m1", "x", "A", 3));
        assert!(a.apply_reaction("f1", "x", "B", 4));
        let (entries, _) = a.build_sibling_history_response(50, None, Some(&gid), None, None, None);
        b.apply_sibling_history("sib", entries, false);
        let row: (String, i64, Option<i64>) = b.db.as_ref().unwrap().query_row(
            "SELECT direction, created_at, duration_ms FROM files WHERE file_id = 'f1'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(row, ("received".to_string(), 42, Some(9000)));
        assert_eq!(b.reactions_summary("m1"), "A");
        assert_eq!(b.reactions_summary("f1"), "B");
    }

    /// A press pages back from its cursor. Attachments and reactions of rows
    /// already here (an earlier press brought their text) still come.
    #[test]
    fn sibling_press_brings_newer_files_and_reactions() {
        let gid = "group-0123456789abcdef".to_string();
        let mk = |name: &str| {
            let dir = std::env::temp_dir().join(format!("typeon-sibnewer-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("attachments")).unwrap();
            let mut core = core_on_disk(&dir);
            core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
            core.archive_group_message(&gid, "x", "received", b"hi", Some("m1"), None, None, None, 5_000, None).unwrap();
            core
        };
        let (a, mut b) = (mk("a"), mk("b"));
        let (key, nonce) = a.wrap_file_key(&[7u8; 32]).unwrap();
        a.db.as_ref().unwrap().execute(
            "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex,
               encrypted_file_key, key_nonce, status, created_at, group_id, sender_identity_id, chunk_hashes, duration_ms)
             VALUES ('f1', 'p', 'received', 'v.ogg', 'audio/ogg', 9, ?1, ?2, ?3, 'complete', 6000, ?4, 'x', ?5, 9000)",
            params!["ab".repeat(32), key, nonce, gid, vec![0u8; attachments::chunk_hashes_len(1)]],
        ).unwrap();
        assert!(a.apply_reaction("m1", "x", "A", 3));
        // B's cursor is already below both rows: the window [0, 1000).
        let (before, after) = (1_000i64, 0i64);
        let (entries, more) = a.build_sibling_history_response(200, None, Some(&gid), Some(before), None, Some((before, after)));
        assert!(entries.iter().all(|e| e.text.is_empty()), "no text past the window");
        b.sibling_fetch_open.insert(("sib".into(), before, after), (gid.clone(), current_time_ms()));
        let (merged, chat) = b.apply_sibling_reply("sib", Some((before, after)), more, entries);
        assert_eq!(chat.as_deref(), Some(gid.as_str()));
        assert!(merged.is_empty(), "no empty bubbles");
        assert_eq!(b.reactions_summary("m1"), "A");
        let n: i64 = b.db.as_ref().unwrap().query_row("SELECT COUNT(*) FROM files WHERE file_id = 'f1'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
        let n: i64 = b.db.as_ref().unwrap().query_row("SELECT COUNT(*) FROM messages WHERE group_id = ?1", params![gid], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "a reaction carrier writes no row");
    }

    /// A cleared 1:1 chat's rows stay gone: a sibling's automatic backfill
    /// and the peer's chat-open sync are refused by the floor. The peer's
    /// answer to the user's "Fetch older history" press keeps exactly its
    /// window, below the floor too; a clear forgets the press, so its late
    /// answer is refused.
    #[test]
    fn disappearing_rows_count_from_read_and_go() {
        let dir = std::env::temp_dir().join(format!("typeon-disappear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let now = current_time_ms();
        core.archive_message_exp("p", "received", b"a", Some("r1"), None, None, None, now - 5_000, Some(60)).unwrap();
        core.archive_message("p", "received", b"q", Some("r2"), None, Some("r1"), Some("a"), now - 4_000).unwrap();
        core.archive_message_exp("p", "sent", b"s", Some("s1"), Some("sent"), None, None, now, Some(60)).unwrap();
        let at = |core: &P2PCore, id: &str| core.db.as_ref().unwrap()
            .query_row("SELECT expire_at_ms FROM messages WHERE message_id = ?1", params![id], |r| r.get::<_, Option<i64>>(0)).unwrap();
        let cap = (now + packet::DISAPPEAR_UNREAD_SECS as u64 * 1000) as i64;
        assert!(at(&core, "r1").unwrap() >= cap, "unread: holds the cap");
        assert!(at(&core, "r1").unwrap() < cap + 60_000, "unread cap is 1 day, not the 4-week maximum");
        assert!(at(&core, "s1").unwrap() <= (current_time_ms() + 60_000) as i64, "my own copy counts from the send");
        core.start_expiry(None, ["p", "p"]);
        let started = at(&core, "r1").unwrap();
        assert!(started <= (current_time_ms() + 60_000) as i64);
        core.start_expiry(None, ["p", "p"]);
        assert_eq!(at(&core, "r1").unwrap(), started, "a later read never extends it");
        assert!(core.load_message_history("p", 50, None).iter().any(|m| m.message_id.as_deref() == Some("r1") && m.expire_secs == Some(60)));
        assert!(!core.load_message_history_opt("p", 50, None, false).iter().any(|m| m.expire_secs.is_some()), "never in a history answer");

        core.db.as_ref().unwrap().execute("UPDATE messages SET expire_at_ms = 1 WHERE message_id = 'r1'", []).unwrap();
        core.expire_due();
        let h = core.load_message_history("p", 50, None);
        assert!(!h.iter().any(|m| m.message_id.as_deref() == Some("r1")), "gone, not a deleted placeholder");
        assert!(h.iter().any(|m| m.message_id.as_deref() == Some("r2") && m.reply_to_preview.is_none()), "the quote loses its text");
        assert!(h.iter().any(|m| m.message_id.as_deref() == Some("s1")), "the other row stays");
        assert_eq!(at(&core, "r1"), None, "off the sweep index");
        core.archive_message_exp("p", "received", b"a", Some("r1"), None, None, None, now, Some(60)).unwrap();
        assert!(!core.load_message_history("p", 50, None).iter().any(|m| m.message_id.as_deref() == Some("r1")), "a late copy stays gone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disappearing_mode_and_files_go_in_steps() {
        let dir = std::env::temp_dir().join(format!("typeon-disappear-f-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        let mut core = core_on_disk(&dir);
        core.set_disappear_mode("p", "", 3600);
        assert_eq!(core.disappear_mode("p", ""), Some(3600));
        assert_eq!(core.disappear_mode("", "g"), None, "per chat");
        core.set_disappear_mode("p", "", 0);
        assert_eq!(core.disappear_mode("p", ""), None, "0 turns it off");

        let now = current_time_ms() as i64;
        for (id, direction) in [("fs", "sent"), ("fr", "received")] {
            core.db.as_ref().unwrap().execute(
                "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex, encrypted_file_key, key_nonce, status, created_at)
                 VALUES (?1, 'p', ?2, 'a.jpg', 'image/jpeg', 1, '', x'00', x'00', 'complete', ?3)",
                params![id, direction, now],
            ).unwrap();
            core.set_file_expiry(id, direction, Some(30));
        }
        let listed = |core: &P2PCore| core.list_attachments("p").into_iter().map(|a| a.file_id).collect::<Vec<_>>();
        assert_eq!(listed(&core).len(), 2);
        core.start_expiry(None, ["p", "p"]);
        core.db.as_ref().unwrap().execute("UPDATE files SET expire_at_ms = 1", []).unwrap();
        core.expire_due();
        assert!(listed(&core).is_empty(), "both off the screen");
        let row = |core: &P2PCore, id: &str| core.db.as_ref().unwrap().query_row(
            "SELECT status, expire_secs, expire_at_ms FROM files WHERE file_id = ?1", params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<u32>>(1)?, r.get::<_, Option<i64>>(2)?))).unwrap();
        let (status, secs, at) = row(&core, "fs");
        assert_eq!((status.as_str(), secs), ("complete", Some(0)), "my copy stays served for an offline receiver");
        assert!(at.unwrap() > now, "until the unread cap");
        assert_eq!(row(&core, "fr"), ("expired".to_string(), Some(30), None), "a received one goes at once, as a tombstone");
        core.db.as_ref().unwrap().execute("UPDATE files SET expire_at_ms = 1 WHERE file_id = 'fs'", []).unwrap();
        core.expire_due();
        assert_eq!(row(&core, "fs").0, "expired", "at the cap my copy goes too");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_timer_waits_for_download_and_view_once_goes_on_close() {
        let dir = std::env::temp_dir().join(format!("typeon-viewonce-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        let mut core = core_on_disk(&dir);
        assert_eq!(view_once_terms(true, "image/jpeg", false, None), (true, Some(packet::DISAPPEAR_UNREAD_SECS)));
        assert_eq!(view_once_terms(true, "application/pdf", false, Some(30)), (false, Some(30)), "photos and videos only");
        assert_eq!(view_once_terms(true, "image/jxl", true, None), (false, None), "never a sticker");

        let now = current_time_ms() as i64;
        for (id, status) in [("dl", "downloading"), ("done", "complete"), ("once", "complete")] {
            core.db.as_ref().unwrap().execute(
                "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex, encrypted_file_key, key_nonce, status, created_at)
                 VALUES (?1, 'p', 'received', 'a.jpg', 'image/jpeg', 1, '', x'00', x'00', ?2, ?3)",
                params![id, status, now],
            ).unwrap();
            core.set_file_expiry(id, "received", Some(30));
        }
        core.stamp_view_once(&mut serde_json::Value::Null, "once");
        let at = |core: &P2PCore, id: &str| core.db.as_ref().unwrap().query_row(
            "SELECT expire_at_ms FROM files WHERE file_id = ?1", params![id], |r| r.get::<_, Option<i64>>(0)).unwrap();
        let cap = now + packet::DISAPPEAR_UNREAD_SECS as i64 * 1000;
        core.start_expiry(None, ["p", "p"]);
        assert!(at(&core, "dl").unwrap() >= cap, "a download in progress keeps the unread cap");
        assert!(at(&core, "once").unwrap() >= cap, "a view-once file does not count down on screen");
        assert!(at(&core, "done").unwrap() <= current_time_ms() as i64 + 30_000, "a downloaded one counts down");

        core.view_once_opened("once", false);
        assert!(at(&core, "once").unwrap() <= current_time_ms() as i64 + 3_600_000, "opening it caps it");
        core.view_once_opened("once", true);
        let status: String = core.db.as_ref().unwrap().query_row("SELECT status FROM files WHERE file_id = 'once'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "expired", "closing its viewer ends it");
        let left = core.list_attachments("p").into_iter().find(|a| a.file_id == "once").expect("the opened row stays listed");
        assert!(left.view_once_opened && left.expire_secs.is_none(), "as an opened row, without a timer");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleared_chat_history_does_not_come_back() {
        let dir = std::env::temp_dir().join(format!("typeon-cclear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        let mut core = core_on_disk(&dir);
        let mut c = Contact::new("c1".into(), "Alice".into(), "id1".into());
        c.add_device_unverified("dev1".into(), 1);
        core.contacts.insert("c1".into(), c);
        core.identity_to_contact.insert("id1".into(), "c1".into());
        core.archive_message("dev1", "received", b"old", Some("m1"), None, None, None, 1).unwrap();
        core.clear_chat_history("c1").unwrap();
        assert!(!core.message_exists_in_chat("m1", None, "dev1"));
        let entry = |id: &str, at: u64| SiblingHistoryEntry {
            conversation_identity_id: Some("id1".into()), group_id: None, direction: "received".into(), text: "t".into(),
            message_id: id.into(), sender_identity_id: None, reply_to_message_id: None, reply_to_preview: None,
            reply_to_sender_identity_id: None, sent_at_ms: at, relayed_by: None, file: None, reactions: Vec::new(), is_deleted: false, is_edited: false,
        };
        core.apply_sibling_history("", vec![entry("m1", 1), entry("m2", current_time_ms() + 1_000)], false);
        assert!(!core.message_exists_in_chat("m1", None, "dev1"), "cleared row stays gone");
        assert!(core.message_exists_in_chat("m2", None, "dev1"), "a newer row still arrives");

        let floor = core.history_floor("id1");
        let day = 24 * 60 * 60 * 1000;
        let synced = |id: &str, at: u64| SyncedMessage {
            direction: "sent".into(), text: "t".into(), timestamp: at, sender_identity_id: None,
            message_id: Some(id.into()), sent_at_ms: at, is_deleted: false, is_edited: false,
            reactions: Vec::new(),
        };
        let page = || vec![synced("old", floor - 100 * day), synced("a", floor - 40 * day), synced("b", floor - 20 * day), synced("new", floor + 1)];
        // Chat-open sync (no cursor) and a reply to no request of ours: floor holds.
        core.outstanding_history_requests.insert("auto".into(), (Some("id1".into()), None, current_time_ms(), None));
        for id in ["auto", "unknown"] {
            let mut rows = page();
            assert_eq!(core.filter_history_reply(id, None, "id1", &mut rows), None);
            let ids: Vec<_> = rows.iter().map(|m| m.message_id.clone().unwrap()).collect();
            assert_eq!(ids, ["new"], "{id}: only rows above the floor");
        }
        // The press [floor - 30d, floor): only rows sent inside the window.
        let (before, after) = (floor as i64, (floor - 30 * day) as i64);
        core.outstanding_history_requests.insert("press".into(), (Some("id1".into()), None, current_time_ms(), Some((before, after))));
        let mut rows = page();
        let press = core.filter_history_reply("press", None, "id1", &mut rows);
        let ids: Vec<_> = rows.iter().map(|m| m.message_id.clone().unwrap()).collect();
        assert_eq!(ids, ["b"]);
        assert_eq!(press, Some(((before, after), Some((floor - 20 * day) as i64))));
        core.lower_history_floor("id1", floor - 20 * day);
        assert_eq!(core.history_floor("id1"), floor - 20 * day, "fetched rows are not cleared any more");
        core.lower_history_floor("id1", floor);
        assert_eq!(core.history_floor("id1"), floor - 20 * day, "lowering never raises");
        // A clear forgets the open press: its late answer is unsolicited.
        // The new floor is "now": in the same millisecond as the first clear
        // the `floor + 1` row of `page()` would still be at or above it.
        std::thread::sleep(std::time::Duration::from_millis(2));
        core.clear_chat_history("c1").unwrap();
        assert!(!core.outstanding_history_requests.contains_key("press"));
        assert!(core.outstanding_history_requests.contains_key("auto"), "a chat-open sync stays");
        let mut rows = page();
        assert_eq!(core.filter_history_reply("press", None, "id1", &mut rows), None);
        assert!(rows.is_empty(), "nothing below the new floor");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// "Delete older than" removes old rows and the reactions on old files,
    /// and raises (never lowers) the history floor to the cut-off.
    #[test]
    fn pruned_chat_rows_go_and_raise_the_floor() {
        let dir = std::env::temp_dir().join(format!("typeon-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        core.archive_group_message(&gid, "x", "received", b"old", Some("m1"), None, None, None, 100, None).unwrap();
        core.archive_group_message(&gid, "x", "received", b"new", Some("m2"), None, None, None, 300, None).unwrap();
        core.db.as_ref().unwrap().execute_batch(&format!(
            "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex, encrypted_file_key, key_nonce, status, created_at, group_id)
             VALUES ('f1', 'p', 'received', 'a.jpg', 'image/jpeg', 9, '', x'00', x'00', 'complete', 100, '{gid}');")).unwrap();
        assert!(core.apply_reaction("f1", "x", "A", 1));
        core.prune_chat_before("group", &gid, 200).unwrap();
        assert!(!core.message_exists_in_chat("m1", Some(gid.as_str()), ""));
        assert!(core.message_exists_in_chat("m2", Some(gid.as_str()), ""));
        let left: i64 = core.db.as_ref().unwrap().query_row(
            "SELECT (SELECT COUNT(*) FROM message_reactions) + (SELECT COUNT(*) FROM files)", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "old file and its reactions go");
        assert_eq!(core.history_floor(&gid), 200);
        core.prune_chat_before("group", &gid, 150).unwrap();
        assert_eq!(core.history_floor(&gid), 200, "never lowered by a prune");
        // The automatic backfill keeps the pruned row out; the user's press brings it back.
        let entry = SiblingHistoryEntry {
            conversation_identity_id: None, group_id: Some(gid.clone()), direction: "received".into(), text: "old".into(),
            message_id: "m1".into(), sender_identity_id: Some("x".into()), reply_to_message_id: None, reply_to_preview: None,
            reply_to_sender_identity_id: None, sent_at_ms: 100, relayed_by: None, file: None, reactions: Vec::new(), is_deleted: false, is_edited: false,
        };
        core.apply_sibling_history("", vec![entry.clone()], false);
        assert!(!core.message_exists_in_chat("m1", Some(gid.as_str()), ""));
        // A prune forgets the press opened before it.
        core.sibling_fetch_open.insert(("sib".into(), 200, 0), (gid.clone(), current_time_ms()));
        core.prune_chat_before("group", &gid, 150).unwrap();
        core.apply_sibling_reply("sib", Some((200, 0)), false, vec![entry.clone()]);
        assert!(!core.message_exists_in_chat("m1", Some(gid.as_str()), ""), "late answer after the prune");
        core.sibling_fetch_open.insert(("sib".into(), 200, 0), (gid.clone(), current_time_ms()));
        core.apply_sibling_reply("sib", Some((200, 0)), false, vec![entry]);
        assert!(core.message_exists_in_chat("m1", Some(gid.as_str()), ""), "pruned row fetched back");
        assert_eq!(core.history_floor(&gid), 100, "floor down to the row written, not the window start");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The responder's "Fetch older history" page: the rows sent inside the
    /// requested window, by send time, not by arrival.
    #[test]
    fn history_fetch_page_is_the_requested_window() {
        let dir = std::env::temp_dir().join(format!("typeon-fetchpage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        let day: u64 = 24 * 60 * 60 * 1000;
        let now = 1_000 * day;
        for (id, d) in [("o1", 300u64), ("o2", 330), ("o3", 340), ("o4", 365), ("n1", 930), ("n2", 950)] {
            core.archive_group_message(&gid, "x", "received", b"t", Some(id), None, None, None, d * day, None).unwrap();
            core.archive_message("p", "received", b"t", Some(&format!("p{id}")), None, None, None, d * day).unwrap();
        }
        // Arrival is later than sending: the page goes by send time.
        core.db.as_ref().unwrap().execute("UPDATE messages SET timestamp = ?1", params![now as i64]).unwrap();
        let ids = |rows: Vec<ArchivedMessage>| rows.into_iter().map(|m| m.message_id.unwrap()).collect::<Vec<_>>();
        let g = |before: u64, after: u64| ids(core.load_history_fetch_page("", Some(&gid), 200, before as i64, after as i64));
        assert_eq!(g(now, now - 70 * day), ["n1", "n2"]);
        assert!(g(930 * day, 900 * day).is_empty(), "an empty month is empty, no gap skipping");
        assert_eq!(g(366 * day, 336 * day), ["o3", "o4"]);
        assert_eq!(g(340 * day, 330 * day), ["o2"], "start inclusive, end exclusive");
        assert_eq!(ids(core.load_history_fetch_page("p", None, 1, 366 * day as i64, 300 * day as i64)), ["po4"], "the newest rows of a capped window");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A press asks for its month AND up to now, with the ids held here: the
    /// peer returns a gap newer than the oldest local row, never a held row.
    #[test]
    fn history_press_fills_gaps_and_skips_held_rows() {
        let base = std::env::temp_dir().join(format!("typeon-gapfill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (dm, dr) = (base.join("me"), base.join("peer"));
        for d in [&dm, &dr] { std::fs::create_dir_all(d).unwrap(); }
        let (mut me, mut peer) = (core_on_disk(&dm), core_on_disk(&dr));
        let gid = "group-0123456789abcdef".to_string();
        for c in [&mut me, &mut peer] {
            c.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "x".into(), 1));
        }
        let day: u64 = 24 * 60 * 60 * 1000;
        for (id, d) in [("old", 300u64), ("new", 950)] {
            me.archive_group_message(&gid, "x", "received", b"t", Some(id), None, None, None, d * day, None).unwrap();
        }
        me.archive_message("p", "received", b"t", Some("pa"), None, None, None, 300 * day).unwrap();
        for (id, d) in [("pre", 100u64), ("month", 280), ("old", 300), ("g1", 600), ("g2", 700), ("new", 950)] {
            peer.archive_group_message(&gid, "x", "received", b"t", Some(id), None, None, None, d * day, None).unwrap();
        }
        for (id, d) in [("pa", 300u64), ("pb", 600)] {
            peer.archive_message("p", "sent", b"t", Some(id), None, None, None, d * day).unwrap();
        }
        let (cursor, after) = ((300 * day) as i64, (270 * day) as i64);
        let windows = me.press_windows("", Some(&gid), cursor, after);
        assert_eq!(windows.len(), 1, "few held rows: one window");
        let (before, w_after, mut have) = windows.into_iter().next().unwrap();
        assert_eq!((before, w_after), (i64::MAX, after), "the month and on up to now");
        have.sort_unstable();
        assert_eq!(have.len(), 2);
        let ids = |rows: Vec<ArchivedMessage>| rows.into_iter().map(|m| m.message_id.unwrap()).collect::<Vec<_>>();
        let (page, cut) = peer.load_history_gap_page("", Some(&gid), 200, before, w_after, &have);
        assert_eq!(ids(page), ["month", "g1", "g2"], "the month and the gap, no held row");
        assert!(!cut);
        let (page, cut) = peer.load_history_gap_page("", Some(&gid), 2, before, w_after, &have);
        assert_eq!(ids(page), ["g1", "g2"], "the newest missing rows first");
        assert!(cut, "the rest is asked for next");
        // The follow-up below the oldest row sent, g1 now held too.
        let mut have2 = have.clone();
        have2.push(crate::archive::held_tag("g1"));
        have2.sort_unstable();
        let (page, cut) = peer.load_history_gap_page("", Some(&gid), 2, (600 * day) as i64 + 1, w_after, &have2);
        assert_eq!(ids(page), ["month"]);
        assert!(!cut);
        // 1:1 the same way.
        let (b, a, mut have) = me.press_windows("p", None, cursor, after).remove(0);
        have.sort_unstable();
        assert_eq!(ids(peer.load_history_gap_page("p", None, 200, b, a, &have).0), ["pb"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The answer to a press (window up to now) brings cleared rows back, and a
    /// row relayed by a member that did not write it is marked as relayed.
    #[test]
    fn history_press_answer_restores_cleared_and_marks_relayed() {
        let dir = std::env::temp_dir().join(format!("typeon-gaprelay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut me = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), "R".into(), 1);
        g.members.push(crate::group::GroupMember { identity_id: "A".into(), added_at: 1, added_by: "R".into() });
        me.groups.insert(gid.clone(), g);
        let day: u64 = 24 * 60 * 60 * 1000;
        me.raise_history_floor(&gid, 500 * day);
        let bound = |author: &str, rest: &str| format!("{}{}", hex::encode(crate::util::group_msg_tag(&gid, author, rest)), rest);
        let (by_r, by_a) = (bound("R", "-r1"), bound("A", "-a1"));
        let row = |direction: &str, id: &str, sender: Option<&str>, at: u64| SyncedMessage {
            direction: direction.into(), text: "t".into(), timestamp: at, sender_identity_id: sender.map(Into::into),
            message_id: Some(id.into()), sent_at_ms: at, is_deleted: false, is_edited: false, reactions: Vec::new(),
        };
        let answer = || MessageContent::HistorySyncResponse {
            request_id: "req".into(), group_id: Some(gid.clone()), more: false,
            messages: vec![row("sent", &by_r, None, 280 * day), row("received", &by_a, Some("A"), 600 * day)],
        };
        // Not a press (chat-open sync): the cleared row stays out.
        me.outstanding_history_requests.insert("req".into(), (None, Some(gid.clone()), current_time_ms(), None));
        me.dispatch_received_content(None, "d".repeat(64), "R".into(), "resp0".into(), answer(), 0).unwrap();
        assert!(!me.message_exists_in_chat(&by_r, Some(gid.as_str()), ""), "below the floor without a press");
        me.history_answered_by.clear();
        me.outstanding_history_requests.insert("req".into(), (None, Some(gid.clone()), current_time_ms(), Some((i64::MAX, (270 * day) as i64))));
        me.dispatch_received_content(None, "d".repeat(64), "R".into(), "resp1".into(), answer(), 0).unwrap();
        assert!(me.message_exists_in_chat(&by_r, Some(gid.as_str()), ""), "a cleared row comes back on a press");
        assert!(me.message_exists_in_chat(&by_a, Some(gid.as_str()), ""), "the gap row");
        assert_eq!(me.group_row_relayed_by(&gid, &by_r), None, "the author's own copy is verified");
        assert_eq!(me.group_row_relayed_by(&gid, &by_a).as_deref(), Some("R"), "relayed by a non-author");
        assert!(me.history_floor(&gid) <= 280 * day, "the floor goes down to the row written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A relayer's edited or deleted flag does not survive the author's own copy: its text and flags are replaced, so a
    /// forged "edited" text is not shown as the author's, and a forged deletion does not hide the message.
    #[test]
    fn author_copy_replaces_a_relayed_rows_flags() {
        let dir = std::env::temp_dir().join(format!("typeon-relayflags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut me = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        me.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "R".into(), 1));
        let (edited, deleted, real_edit) = ("m-edited", "m-deleted", "m-real-edit");
        for id in [edited, deleted, real_edit] {
            me.archive_group_message(&gid, "A", "received", b"forged", Some(id), None, None, None, 5, Some("M")).unwrap();
        }
        me.mark_synced_message_edited(Some(&gid), "", edited);
        me.apply_delete_to_archive(Some(&gid), "", deleted);
        for id in [edited, deleted] {
            me.verify_group_row(&gid, id, Some(("real", false)));
            assert_eq!(me.group_row_text(&gid, id), Some(("real".to_string(), false, false)), "{id}");
            assert_eq!(me.group_row_relayed_by(&gid, id), None);
        }
        // The author's own Edit clears the marker: its late original copy then leaves the edited text alone.
        me.verify_group_row(&gid, real_edit, None);
        me.verify_group_row(&gid, real_edit, Some(("original", false)));
        assert_eq!(me.group_row_text(&gid, real_edit).map(|(t, ..)| t).as_deref(), Some("forged"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Calls tab list: every chat's history in one array, newest first,
    /// tagged with its chat key and group id.
    #[test]
    fn call_history_all_merges_chats_newest_first() {
        let dir = std::env::temp_dir().join(format!("typeon-callhist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        core.record_call_history("peerfp", "c1", "ended", 1000, false, true);
        std::thread::sleep(std::time::Duration::from_millis(5));
        core.record_call_history("group:g1", "c2", "missed", 0, true, false);
        let all: Vec<serde_json::Value> = serde_json::from_str(&core.call_history_all_json()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["call_id"], "c2");
        assert_eq!(all[0]["group_id"], "g1");
        assert_eq!(all[1]["chat_key"], "peerfp");
        assert_eq!(all[1]["outgoing"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A device that said it is going offline (keepalive `bye`) is not
    /// dialed, even forced, for `RECONNECT_BACKOFF_MAX_MS`; then once per
    /// that interval until its connection clears the park mark.
    #[test]
    fn parked_device_is_not_dialed() {
        let dir = std::env::temp_dir().join(format!("typeon-parked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let fp = "ab".repeat(32);
        let pid = libp2p::PeerId::random();
        core.device_last_addr.insert(fp.clone(), format!("/ip4/127.0.0.1/tcp/1/p2p/{pid}"));
        core.meta_put(&format!("parked:{fp}"), &current_time_ms().to_string());
        assert!(!core.try_reconnect_device(&fp, false));
        assert!(!core.try_reconnect_device(&fp, true));
        // Parked long ago: one dial, then parked again from now. There is no
        // swarm in this core, so the return ("a dial really started") stays
        // false; the gate passing is observable instead: the park is
        // refreshed to now and a backoff entry is recorded for the attempt.
        let old = current_time_ms() - RECONNECT_BACKOFF_MAX_MS - 1_000;
        core.meta_put(&format!("parked:{fp}"), &old.to_string());
        assert!(!core.try_reconnect_device(&fp, true), "no swarm: no dial started");
        let reparks_at = core.meta_u64(&format!("parked:{fp}"));
        assert!(reparks_at > old + RECONNECT_BACKOFF_MAX_MS / 2, "expired park: re-parked from now ({reparks_at} vs {old})");
        assert!(core.reconnect_backoff.contains_key(&fp), "expired park: dial attempted once");
        assert!(!core.try_reconnect_device(&fp, true), "re-parked after the dial");
        assert_eq!(core.meta_u64(&format!("parked:{fp}")), reparks_at, "fresh park is not refreshed again");
        core.meta_del(&format!("parked:{fp}"));
        core.reconnect_backoff.remove(&fp);
        assert!(!core.try_reconnect_device(&fp, true), "still no swarm to dial");
        assert!(core.reconnect_backoff.contains_key(&fp), "unparked: dial attempted again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One press = one fixed window back from the chat's cursor. The first
    /// cursor ignores 1970 and bad-clock rows, a stored one wins over rows
    /// that arrive later. A press that reaches no source returns an error and
    /// keeps the cursor. A clear or prune resets it.
    #[test]
    fn history_fetch_cursor_moves_one_window_per_press() {
        let dir = std::env::temp_dir().join(format!("typeon-fetchcursor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        let day: u64 = 24 * 60 * 60 * 1000;
        let w = HISTORY_FETCH_WINDOW_MS;
        let now = current_time_ms();
        let key = format!("hfetch:{gid}");
        let cursor = |core: &P2PCore| core.meta_str(&key).and_then(|v| v.parse::<u64>().ok());
        let next = |core: &P2PCore| core.history_fetch_cursor(&gid, "", Some(&gid));
        // An empty chat starts at now. No member, sibling or server: nothing
        // goes out, so the month is not consumed.
        assert!(next(&core).abs_diff(now) < 60_000);
        assert_eq!(error_code(&core.fetch_server_history(&gid, true, 0).unwrap_err()), "NETWORK");
        assert_eq!(cursor(&core), None);
        assert!(!core.history_fetch_pages.contains_key(&gid));
        // Rows: the oldest real one 10 days back; a 1970 row and a bad-clock
        // row 400 days back (both arrived now) do not count.
        for (id, sent) in [("a", now - 10 * day), ("b", now - 2 * day), ("z", 1), ("bad", now - 400 * day)] {
            core.archive_group_message(&gid, "x", "received", b"t", Some(id), None, None, None, sent, None).unwrap();
        }
        assert_eq!(next(&core), now - 10 * day);
        // A press that went out stored its window start; a backdated row
        // arriving later cannot pin it.
        let first = now - 10 * day - w;
        core.meta_put(&key, &first.to_string());
        core.archive_group_message(&gid, "x", "received", b"t", Some("backdated"), None, None, None, 5, None).unwrap();
        assert_eq!(next(&core), first);
        assert!(core.fetch_server_history(&gid, true, now).is_err());
        assert_eq!(cursor(&core), Some(first), "nothing sent: cursor kept");
        core.clear_group_history(&gid).unwrap();
        assert_eq!(cursor(&core), None, "a clear resets the cursor");
        core.meta_put(&key, &first.to_string());
        core.prune_chat_before("group", &gid, (now - 5 * day) as i64).unwrap();
        assert_eq!(cursor(&core), None, "a prune resets the cursor");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sibling's cut press page whose follow-up cannot be sent (no
    /// connected sibling, budget out, or the press was lost in a restart)
    /// puts the cursor back up, so the next press asks for the rest. The
    /// follow-up window ends at `o + 1`: rows in the same ms as `o` count.
    #[test]
    fn unsent_follow_up_reopens_the_fetch_cursor() {
        let dir = std::env::temp_dir().join(format!("typeon-fetchreopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        let key = format!("hfetch:{gid}");
        let cursor = |core: &P2PCore| core.meta_str(&key).and_then(|v| v.parse::<u64>().ok());
        let entry = |id: &str, at: u64| SiblingHistoryEntry {
            conversation_identity_id: None, group_id: Some(gid.clone()), direction: "received".into(), text: "t".into(),
            message_id: id.into(), sender_identity_id: Some("x".into()), reply_to_message_id: None, reply_to_preview: None,
            reply_to_sender_identity_id: None, sent_at_ms: at, relayed_by: None, file: None, reactions: Vec::new(), is_deleted: false, is_edited: false,
        };
        // Press [100, 1000), cursor at 100. A cut page down to 500, budget
        // left but no sibling connected: cursor back up to 501.
        core.meta_put(&key, "100");
        core.history_fetch_pages.insert(gid.clone(), HISTORY_FETCH_MAX_PAGES);
        core.sibling_fetch_open.insert(("sib".into(), 1_000, 100), (gid.clone(), current_time_ms()));
        core.apply_sibling_reply("sib", Some((1_000, 100)), true, vec![entry("m1", 500), entry("m2", 900)]);
        assert_eq!(cursor(&core), Some(501));
        // Budget out (or lost in a restart): the same.
        core.meta_put(&key, "100");
        core.history_fetch_pages.clear();
        core.sibling_fetch_open.insert(("sib".into(), 1_000, 100), (gid.clone(), current_time_ms()));
        core.apply_sibling_reply("sib", Some((1_000, 100)), true, vec![entry("m3", 400)]);
        assert_eq!(cursor(&core), Some(401));
        // The page reached the window start: nothing left, cursor stays.
        core.meta_put(&key, "100");
        core.sibling_fetch_open.insert(("sib".into(), 1_000, 100), (gid.clone(), current_time_ms()));
        core.apply_sibling_reply("sib", Some((1_000, 100)), true, vec![entry("m4", 100)]);
        assert_eq!(cursor(&core), Some(100));
        // The echo of a press this device forgot (restart): the whole window again.
        core.apply_sibling_reply("sib", Some((1_000, 100)), false, vec![entry("m5", 300)]);
        assert_eq!(cursor(&core), Some(1_000));
        // Never lowered, and no cursor (cleared chat) stays none.
        core.apply_sibling_reply("sib", Some((600, 100)), false, vec![entry("m6", 300)]);
        assert_eq!(cursor(&core), Some(1_000));
        core.meta_del(&key);
        core.apply_sibling_reply("sib", Some((600, 100)), false, vec![entry("m7", 300)]);
        assert_eq!(cursor(&core), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// the preview is the newest by sent time even when 60 older-sent
    /// rows arrived after it (history sync).
    #[test]
    fn chat_preview_is_newest_sent_however_far_back_it_arrived() {
        let dir = std::env::temp_dir().join(format!("typeon-preview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), "me".into(), 1));
        core.archive_group_message(&gid, "x", "received", b"new", Some("n"), None, None, None, 5_000, None).unwrap();
        for i in 0..60 {
            core.archive_group_message(&gid, "x", "received", b"old", Some(&format!("o{i}")), None, None, None, 10 + i, None).unwrap();
        }
        core.db.as_ref().unwrap().execute("UPDATE messages SET timestamp = id", []).unwrap();
        let p = core.chat_list_previews();
        assert_eq!(p["groups"][&gid]["message"]["text"], "new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_usage_counts_local_copies_and_removal_keeps_the_row() {
        let dir = std::env::temp_dir().join(format!("typeon-storage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments")).unwrap();
        std::fs::create_dir_all(dir.join("stickers")).unwrap();
        let mut core = core_on_disk(&dir);
        core.db.as_ref().unwrap().execute_batch(
            "INSERT INTO files (file_id, peer_device_fingerprint, direction, file_name, mime_type, total_size, sha256_hex, encrypted_file_key, key_nonce, status, created_at, duration_ms, group_id)
             VALUES ('img', 'p', 'received', 'a.jpg', 'image/jpeg', 9, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', x'00', x'00', 'complete', 1, NULL, 'g'),
                    ('voc', 'p', 'received', 'v.ogg', 'audio/ogg', 9, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', x'00', x'00', 'complete', 2, 500, 'g'),
                    ('gone', 'p', 'received', 'b.jpg', 'image/jpeg', 9, '', x'00', x'00', 'offered', 3, NULL, 'g'),
                    ('mine', 'p', 'sent', 'c.jpg', 'image/jpeg', 9, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', x'00', x'00', 'complete', 4, NULL, 'g');").unwrap();
        std::fs::create_dir_all(dir.join("attachments/plain_cache")).unwrap();
        for h in ["a", "b"] {
            std::fs::write(dir.join(format!("attachments/plain_cache/anim-{}.gif", h.repeat(64))), [0u8; 1]).unwrap();
            std::fs::write(dir.join(format!("attachments/plain_cache/first-{}.png", h.repeat(64))), [0u8; 1]).unwrap();
        }
        std::fs::write(dir.join("attachments/mine.enc"), [0u8; 50]).unwrap();
        std::fs::write(dir.join("attachments/img.enc"), [0u8; 100]).unwrap();
        std::fs::write(dir.join("attachments/voc.enc"), [0u8; 30]).unwrap();
        std::fs::write(dir.join("stickers/s.enc"), [0u8; 7]).unwrap();
        let u = core.storage_usage();
        assert_eq!((u["attachments_bytes"].as_u64(), u["voice_bytes"].as_u64(), u["stickers_bytes"].as_u64()), (Some(150), Some(30), Some(7)));
        assert_eq!((u["chats"][0]["bytes"].as_u64(), u["chats"][0]["count"].as_u64()), (Some(130), Some(2)), "no local copy / sent: not counted");
        assert!(core.remove_local_attachment("mine").is_err(), "my sent file is the only source");
        assert!(dir.join("attachments/mine.enc").exists());

        core.remove_local_attachment("img").unwrap();
        assert!(!dir.join("attachments/img.enc").exists());
        let status: String = core.db.as_ref().unwrap().query_row("SELECT status FROM files WHERE file_id = 'img'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "offered");
        assert_eq!(core.storage_usage()["chats"][0]["bytes"].as_u64(), Some(30));
        assert!(core.remove_local_attachment("nope").is_err());
        // Hash-named conversions: gone with the last copy, kept while shared.
        let cache = |h: &str| dir.join(format!("attachments/plain_cache/anim-{}.gif", h.repeat(64)));
        assert!(!cache("a").exists() && !dir.join(format!("attachments/plain_cache/first-{}.png", "a".repeat(64))).exists());
        core.remove_local_attachment("voc").unwrap();
        assert!(cache("b").exists(), "'mine' has the same content");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn big_sticker_parts_round_trip() {
        let dir = std::env::temp_dir().join(format!("typeon-stk-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let whole: Vec<u8> = (0..STICKER_SYNC_MAX_BYTES * 2 + 5).map(|i| i as u8).collect();
        let id = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&whole));
        let bodies = crate::storage::sticker_echo_parts(&id, &whole, None);
        assert_eq!(bodies.len(), 3);
        let mut got = None;
        for body in bodies.into_iter().rev() {
            let SiblingEchoBody::Sticker { jxl, id, part, parts, .. } = body else { panic!() };
            got = core.add_sticker_part(&id, part, parts, jxl).unwrap();
        }
        assert_eq!(got.as_deref(), Some(&whole[..]), "out-of-order parts put back together");
        assert!(core.add_sticker_part(&id, 0, 2, vec![1]).unwrap().is_none());
        assert!(core.add_sticker_part(&id, 1, 2, vec![2]).is_err(), "wrong hash refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sticker_offer_with_known_origin_completes_locally() {
        let dir = std::env::temp_dir().join(format!("typeon-stk-origin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("attachments/plain_cache")).unwrap();
        let mut core = core_on_disk(&dir);
        let jxl = dir.join("s.jxl");
        let mut frame = vec![200u8; 8 * 8 * 4];
        attachments::encode_jxl_sticker(std::slice::from_mut(&mut frame), 8, 8, &[], false, &jxl).unwrap();
        let wa = format!("wa:{}", "ab".repeat(32));
        let id = core.store_sticker(&jxl, false, Some(&wa)).unwrap();
        assert_eq!(core.store_sticker(&jxl, false, Some(&wa)).unwrap(), id, "same origin kept once");
        let plain = std::fs::read(&jxl).unwrap();
        assert_eq!(id, hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&plain)));

        let key = [9u8; 32];
        let offer = |core: &mut P2PCore, fid: &str, sha: &str, origin: &str| {
            core.receive_file_offer("peer", "ident", None, fid, "s.jxl", "image/jxl", 5, &key, sha, &None, None, Some(attachments::FILE_CHUNK_SIZE_V2 as u32), &[0u8; 32], "", None, None, None, true, Some(origin), 0);
        };
        let status = |core: &P2PCore, fid: &str| -> String {
            core.db.as_ref().unwrap().query_row("SELECT status FROM files WHERE file_id = ?1", params![fid], |r| r.get(0)).unwrap()
        };
        let jid = format!("jxl:{id}");
        offer(&mut core, "known", &id, &jid);
        let (status_known, sha, total, origin): (String, String, i64, Option<String>) = core.db.as_ref().unwrap().query_row(
            "SELECT status, sha256_hex, total_size, sticker_origin FROM files WHERE file_id = 'known'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
        assert_eq!((status_known.as_str(), total as usize, origin.as_deref()), ("complete", plain.len(), Some(jid.as_str())));
        assert_eq!(sha, id);
        assert!(core.active_downloads.is_empty());
        assert!(core.attachment_events.iter().any(|e| e.contains("file_complete") && e.contains("known")));
        let (k, sha, enc, _) = core.begin_attachment_decrypt("known").unwrap();
        let out = dir.join("out.jxl");
        attachments::decrypt_file_from_disk_with(&enc, &out, &k, &sha, attachments::FILE_CHUNK_SIZE_V2).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), plain);

        // A peer-claimed `wa:` id, or a `jxl:` id not matching the offer's
        // hash, is not trusted: no local copy is made.
        offer(&mut core, "wa", &"0".repeat(64), &wa);
        assert_ne!(status(&core, "wa"), "complete");
        offer(&mut core, "lie", &"0".repeat(64), &jid);
        assert_ne!(status(&core, "lie"), "complete");
        assert!(!dir.join("attachments/lie.enc").exists());
        // An earlier received attachment is not a source either.
        offer(&mut core, "other", &"1".repeat(64), &format!("jxl:{}", "1".repeat(64)));
        assert_ne!(status(&core, "other"), "complete");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sticker_conversion_survives_plain_cache_purge_encrypted() {
        let dir = std::env::temp_dir().join(format!("typeon-stk-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let jxl = dir.join("s.jxl");
        let mut frame = vec![120u8; 8 * 8 * 4];
        attachments::encode_jxl_sticker(std::slice::from_mut(&mut frame), 8, 8, &[], false, &jxl).unwrap();
        let id = core.store_sticker(&jxl, false, None).unwrap();
        let key = core.sticker_file_key(&id).unwrap();
        let plain = dir.join("attachments/plain_cache");
        let out = plain.join(format!("first-{id}.png"));
        let cache = dir.join("attachments/sticker_cache");

        // Convert once (as `sticker_first_frame_unlocked` does) and keep it.
        assert!(!restore_conversion(&out, "sticker-first", &id, &key));
        let tmp = core.decrypt_sticker_to_tmp(&id).unwrap();
        attachments::convert_cached(&tmp, &out, attachments::jxl_to_png).unwrap();
        std::fs::remove_file(&tmp).unwrap();
        keep_conversion(&out, "sticker-first", &id, &key);
        let png = std::fs::read(&out).unwrap();
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
        let stored = std::fs::read(&conversion_cache_files(&cache, &id, |_| true)[0]).unwrap();
        assert!(!stored.starts_with(b"\x89PNG"), "stored encrypted");

        // AppLock purge: served from the encrypted copy, same bytes.
        std::fs::remove_dir_all(&plain).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        assert!(!restore_conversion(&out, "sticker-png", &id, &key), "per kind");
        assert!(restore_conversion(&out, "sticker-first", &id, &key));
        assert_eq!(std::fs::read(&out).unwrap(), png);

        // Deleting the sticker removes its cache; a wipe removes the directory.
        std::fs::remove_file(&out).unwrap();
        assert!(!restore_conversion(&out, "sticker-first", &id, &[7u8; 32]), "another key does not open it");
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0, "an unreadable copy is dropped");
        std::fs::write(&out, &png).unwrap();
        keep_conversion(&out, "sticker-first", &id, &key);
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
        core.delete_sticker(&id, false).unwrap();
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
        core.wipe_all_local_state();
        assert!(!cache.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Behavioral complement to the `wipe_coverage_tests` source scans: after
    /// a wipe on a core that actually holds an identity, keys, a contact, a
    /// group and a message, none of them remain in memory or in the DB.
    #[test]
    fn wipe_leaves_no_identity_keys_contacts_groups_or_messages() {
        let dir = std::env::temp_dir().join(format!("typeon-wipebeh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        let me = core.generate_identity("me".into()).unwrap().0;
        assert!(!core.own_device_keys.is_empty() && core.identity.is_some());
        let (peer_id, peer_fp) = ("a".repeat(64), "b".repeat(64));
        core.register_contact_from_pairing(peer_id.clone(), peer_fp.clone(), "Bob".into()).unwrap();
        core.known_remote_devices.insert(peer_fp.clone(), DeviceRecord {
            device_fingerprint: peer_fp.clone(), identity_id: peer_id.clone(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        });
        let gid = "group-0123456789abcdef".to_string();
        core.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), me.clone(), 1));
        core.archive_message(&peer_fp, "received", b"hi", Some("m1"), None, None, None, 1).unwrap();
        assert!(!core.contacts.is_empty() && !core.groups.is_empty());

        core.wipe_all_local_state();

        assert!(core.identity.is_none(), "identity gone");
        assert!(core.own_device_keys.is_empty() && core.own_devices.is_empty(), "no own keys left");
        assert!(core.contacts.is_empty() && core.identity_to_contact.is_empty(), "no contacts left");
        assert!(core.known_remote_devices.is_empty() && core.groups.is_empty(), "no devices or groups left");
        assert!(core.history_key.is_none() && core.skipped_key_encryption_key.is_none(), "storage keys gone");
        assert!(core.pending_device_alerts.is_empty());
        let counts: (i64, i64, i64) = core.db.as_ref().unwrap().query_row(
            "SELECT (SELECT COUNT(*) FROM contacts), (SELECT COUNT(*) FROM groups), (SELECT COUNT(*) FROM messages)",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(counts, (0, 0, 0), "DB rows gone too");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Accepting an unchained new device resets the identity-level verified
    /// mark (`verified_<id>` in app_meta): the behavioral half of the
    /// re-verify flow, on a DB-backed core.
    #[test]
    fn accepting_a_device_alert_resets_identity_verification() {
        let dir = std::env::temp_dir().join(format!("typeon-verifyreset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = core_on_disk(&dir);
        core.generate_identity("me".into()).unwrap();
        let (id, fp, other) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        core.register_contact_from_pairing(id.clone(), fp.clone(), "Bob".into()).unwrap();
        assert_eq!(core.evaluate_sender_device(&id, &other, false, "x", None), DeviceCheckOutcome::UnverifiedNewDeviceAlert);
        core.mark_verified(&id).unwrap();
        assert!(core.is_verified(&id), "verified before acceptance");

        core.accept_pending_device_alert(&other).unwrap();

        assert!(!core.is_verified(&id), "acceptance resets verified_<id>");
        assert!(core.meta_str(&format!("verified_{id}")).is_none());
        assert!(core.pending_device_alerts.is_empty());
        let cid = core.identity_to_contact[&id].clone();
        assert!(core.contacts[&cid].is_known_active(&other), "accepted device is active on the contact");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod path_safety_tests {
    use super::{is_safe_file_id, safe_extension};

    /// `FileOffer.file_id` comes from the remote peer and becomes a file path. When these checks pass,
    /// `enc_path_for` cannot leave the directory.
    #[test]
    fn traversal_shaped_file_ids_are_rejected() {
        assert!(!is_safe_file_id("../identity_secret"));
        assert!(!is_safe_file_id("../../history_key"));
        assert!(!is_safe_file_id("a/b"));
        assert!(!is_safe_file_id("a\\b"));
        assert!(!is_safe_file_id(".."));
        assert!(!is_safe_file_id(""));
        assert!(!is_safe_file_id(&"x".repeat(129)));
    }

    /// Our own ids (UUIDs) must pass. Otherwise every file attachment would break.
    #[test]
    fn our_own_uuids_still_pass() {
        assert!(is_safe_file_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_safe_file_id("bl_abc123"));
    }

    /// The plaintext cache path is built as `{file_id}{ext}`, and `ext` comes from the remote peer's file name.
    #[test]
    fn extensions_cannot_carry_path_separators() {
        assert_eq!(safe_extension("photo.jpg"), ".jpg");
        assert_eq!(safe_extension("x./../../y"), "");
        assert_eq!(safe_extension("no-dot"), "");
        assert_eq!(safe_extension("weird."), "");
        assert_eq!(safe_extension("a.verylongextensionname"), "");
    }
}

#[cfg(test)]
mod delivery_ack_coverage_tests {
    /// Every content type that requires confirmation must trigger an Ack path on receipt. A receive arm without `send_ack` would make the sender retry for up to 7 days.
    /// The test scans the source (like `wipe_coverage_tests`, because `P2PCore` cannot be built here). Each arm calls `send_ack(` directly or is on the exemption list
    /// (another path provides the Ack).
    #[test]
    fn reaction_receive_arm_sends_an_ack() {
        let src = crate::CORE_SRC;

        // The `Reaction` arm of `receive_message` is destructured in a specific pattern. The send side writes its fields with `:`
        // (`let content = MessageContent::Reaction {\n  target_...:`), while the receive arm uses `, ` on one line. The pattern is built
        // from fragments so that this test block does not contain the pattern itself and confuse its own `find`.
        let arm_pat = ["MessageContent::Reaction { target_message_id,",
                       " emoji, group_id, reacted_at_ms } =>"].concat();
        let arm_start = src.find(&arm_pat)
            .expect("Reaction receive arm not found — did the destructure change?");
        let after = &src[arm_start + arm_pat.len()..];
        let arm_end = after.find("MessageContent::").unwrap_or(after.len());
        let arm_body = &after[..arm_end];

        assert!(
            arm_body.contains("self.send_ack("),
            "receive_message's `Reaction` arm does not call `send_ack`. `Reaction` \
             is on the `needs_delivery_confirmation` list, so the sender retries it \
             until confirmed (7 days) + writes it to `pending_durable_retries` — even if a \
             reaction is applied on the receiver, it hangs on the sender forever \
             (see the 2026-09-07 two-device test finding)."
        );
    }
}

#[cfg(test)]
mod keepalive_wire_tests {
    use super::*;

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        let mut b = Vec::new();
        ciborium::into_writer(v, &mut b).unwrap();
        b
    }

    /// The quiet hint survives the wire, present or not.
    #[test]
    fn keepalive_response_round_trips() {
        let plain: KeepAliveResponse = ciborium::from_reader(cbor(&KeepAliveResponse { quiet_ms: None }).as_slice()).unwrap();
        assert_eq!(plain.quiet_ms, None);
        let hinted: KeepAliveResponse = ciborium::from_reader(cbor(&KeepAliveResponse { quiet_ms: Some(240_000) }).as_slice()).unwrap();
        assert_eq!(hinted.quiet_ms, Some(240_000));
        // Both answers fit the 64-byte response cap of their codecs.
        assert!(cbor(&KeepAliveResponse { quiet_ms: Some(u64::MAX) }).len() <= 64);
        assert!(cbor(&AckBatchResponse).len() <= 64);
    }
}

#[cfg(test)]
mod fanout_staleness_tests {
    use super::*;

    fn dev(fp: &str, last_seen: u64) -> DeviceRecord {
        DeviceRecord {
            device_fingerprint: fp.into(), identity_id: "id".into(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen,
        }
    }

    /// `last_seen` must be refreshed, so the device filter for invites does not drop live devices.
    #[test]
    fn stale_devices_are_skipped_but_never_everyone() {
        let mut core = P2PCore::new();
        let old = current_time_ms() - STALE_PEER_RETRY_HORIZON_MS - 1;
        core.known_remote_devices.insert("dead".into(), dev("dead", old));
        core.known_remote_devices.insert("live".into(), dev("live", old));
        let mut all = core.fanout_targets("dead");
        all.sort();
        assert_eq!(all, vec!["dead".to_string(), "live".to_string()], "all stale: everyone, not just the primary");
        core.touch_device_seen("live");
        assert_eq!(core.fanout_targets("dead"), vec!["live".to_string()], "a packet from live makes dead skippable");
        for d in core.known_remote_devices.values_mut() { d.is_active = false; }
        assert!(core.fanout_targets("dead").is_empty(), "every device revoked: nobody");
    }

    /// A group "Fetch older history" asks every live device of a member, not
    /// only the smallest fingerprint (an offline linked desktop hid the phone).
    #[test]
    fn group_history_asks_every_device_of_a_member() {
        let mut core = P2PCore::new();
        let now = current_time_ms();
        core.known_remote_devices.insert("a-desktop".into(), dev("a-desktop", now));
        core.known_remote_devices.insert("b-phone".into(), dev("b-phone", now));
        let mut t = core.history_targets_for_identity("id");
        t.sort();
        assert_eq!(t, vec!["a-desktop".to_string(), "b-phone".to_string()]);
        assert!(core.history_targets_for_identity("nobody").is_empty());
    }
}

#[cfg(test)]
mod unknown_inbound_tests {
    use super::{unknown_inbound_to_close, MAX_UNKNOWN_INBOUND, UNKNOWN_INBOUND_GRACE_MS};
    #[test]
    fn unknown_peers_hold_16_slots_for_2_minutes() {
        let now = 10 * UNKNOWN_INBOUND_GRACE_MS;
        // 20 fresh connections, ids in order of arrival: the 4 oldest go.
        let fresh: Vec<(u64, u64)> = (0..20).map(|i| (i, now - 1000 + i)).collect();
        let mut closed = unknown_inbound_to_close(fresh, now);
        closed.sort();
        assert_eq!(closed, vec![0, 1, 2, 3]);
        assert_eq!(MAX_UNKNOWN_INBOUND, 16);
        // One that outlived the grace time goes, the one inside it stays.
        let old = vec![(1u64, now - UNKNOWN_INBOUND_GRACE_MS - 1), (2, now - UNKNOWN_INBOUND_GRACE_MS)];
        assert_eq!(unknown_inbound_to_close(old, now), vec![1]);
    }
}

#[cfg(test)]
mod conn_path_rank_tests {
    use super::conn_path_rank;
    #[test]
    fn onion_beats_clearnet_and_relay() {
        let r = |s: &str| conn_path_rank(&s.parse().unwrap());
        let peer = "12D3KooWKyUGW1BQhQRTn6gGcidXMotu34zMsfodWjAZD6ebL1Uv";
        // A direct LAN path (LAN direct) ranks above onion; a public clearnet one is the lowest (0).
        assert_eq!(r(&format!("/ip4/192.168.1.103/tcp/42611/p2p/{peer}")), 2);
        assert_eq!(r(&format!("/ip4/8.8.8.8/tcp/42611/p2p/{peer}")), 0);
        assert_eq!(r(&format!("/dns/abc.onion/tcp/42611/p2p/{peer}")), 1);
        assert_eq!(r("/ip4/127.0.0.1/tcp/47420"), 1); // inbound over our onion service
        assert_eq!(r(&format!("/dns/abc.onion/tcp/42612/p2p/{peer}/p2p-circuit/p2p/{peer}")), 0);
        assert_eq!(r(&format!("/p2p/{peer}")), 0); // inbound relayed
    }

    #[test]
    fn onion3_is_an_onion_address() {
        use super::is_onion_multiaddr;
        let a: libp2p::Multiaddr = "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:1234".parse().unwrap();
        assert!(is_onion_multiaddr(&a));
        assert!(is_onion_multiaddr(&"/dns/abc.onion/tcp/1".parse().unwrap()));
        assert!(!is_onion_multiaddr(&"/ip4/10.0.0.1/tcp/1".parse().unwrap()));
        let peer = "12D3KooWKyUGW1BQhQRTn6gGcidXMotu34zMsfodWjAZD6ebL1Uv";
        let relay = "12D3KooWMYisTLof89ck4L5WmcZEQwDpZ1z85fzrBuxbf3k9pySd";
        let circuit: libp2p::Multiaddr = format!("/dns/s.onion/tcp/42612/p2p/{relay}/p2p-circuit/p2p/{peer}").parse().unwrap();
        assert!(!is_onion_multiaddr(&circuit), "a relay circuit is not the device's onion");
    }

    #[test]
    fn extract_peer_id_takes_the_circuit_target() {
        let relay = "12D3KooWMYisTLof89ck4L5WmcZEQwDpZ1z85fzrBuxbf3k9pySd";
        let peer = "12D3KooWKyUGW1BQhQRTn6gGcidXMotu34zMsfodWjAZD6ebL1Uv";
        let a: libp2p::Multiaddr = format!("/dns/x.onion/tcp/42612/p2p/{relay}/p2p-circuit/p2p/{peer}").parse().unwrap();
        assert_eq!(super::extract_peer_id(&a).unwrap().to_string(), peer);
    }
}

#[cfg(test)]
mod at_rest_tests {
    use super::*;

    #[test]
    fn peer_prekey_needs_the_device_signature_and_does_not_go_back() {
        let (mut a, mut b) = (P2PCore::new(), P2PCore::new());
        let (b_fp, _) = b.generate_identity("B".into()).unwrap();
        let device = b.own_devices[&b_fp].clone();
        let make = |id: u64| {
            let keys = &b.own_device_keys[&b_fp];
            let (x, m) = (vec![9u8; 32], device.kem_pubkey_mlkem.clone());
            let input = packet::prekey_signing_input(&b_fp, id, &x, &m);
            let c: Ed25519Signature = keys.sign_sk_ed25519.sign(&input);
            let pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&input);
            SignedPrekey {
                id, kem_pubkey_x25519: x, kem_pubkey_mlkem: m,
                signature: c.to_bytes().to_vec(), signature_pq: pq.encode().to_vec(),
            }
        };
        a.store_peer_prekey(&b_fp, &make(20), &device, false);
        assert_eq!(a.peer_prekeys[&b_fp].id, 20);
        // An older one from a replayed packet does not replace it...
        a.store_peer_prekey(&b_fp, &make(10), &device, false);
        assert_eq!(a.peer_prekeys[&b_fp].id, 20);
        // one from an accepted HandshakeInit does.
        a.store_peer_prekey(&b_fp, &make(10), &device, true);
        assert_eq!(a.peer_prekeys[&b_fp].id, 10);
        // Keys the device did not sign are refused.
        let mut forged = make(30);
        forged.kem_pubkey_x25519 = vec![1u8; 32];
        a.store_peer_prekey(&b_fp, &forged, &device, true);
        assert_eq!(a.peer_prekeys[&b_fp].id, 10);
        // The ids are in what a HandshakeInit signs.
        assert_ne!(handshake_signing_input(b"x", b"k", b"c", 1, "r", 0, 0), handshake_signing_input(b"x", b"k", b"c", 1, "r", 7, 0));
        assert_ne!(handshake_signing_input(b"x", b"k", b"c", 1, "r", 0, 0), handshake_signing_input(b"x", b"k", b"c", 1, "r", 0, 7));
        // Without the storage key (and a database) no prekey is handed out:
        // its secret could not be kept.
        assert!(b.current_own_prekey().is_none());
    }

    #[test]
    fn duplicate_contact_rows_keep_the_one_with_the_most_devices() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE contacts (contact_id TEXT PRIMARY KEY, display_name TEXT, trusted_identity_id TEXT,
                known_devices_json TEXT, last_device_change INTEGER, avatar_jpeg BLOB);
             INSERT INTO contacts VALUES ('one', 'a', 'idA', '[1]', 9, NULL);
             INSERT INTO contacts VALUES ('two', 'a', 'idA', '[1,2]', 1, NULL);
             INSERT INTO contacts VALUES ('bad', 'a', 'idA', 'not json', 99, NULL);
             INSERT INTO contacts VALUES ('solo', 'b', 'idB', '[]', 0, NULL);",
        ).unwrap();
        conn.execute_batch(CONTACTS_ONE_ROW_PER_IDENTITY_SQL).unwrap();
        let left: Vec<String> = conn.prepare("SELECT contact_id FROM contacts ORDER BY contact_id").unwrap()
            .query_map([], |r| r.get(0)).unwrap().flatten().collect();
        assert_eq!(left, ["solo", "two"]);
        // And from now on the database refuses a second row.
        assert!(conn.execute("INSERT INTO contacts VALUES ('three', 'a', 'idA', '[]', 0, NULL)", []).is_err());
    }

    /// The automatic sibling backfill ends a cut answer at a time over all
    /// chats and the next answer starts there: a busy chat loses no rows.
    #[test]
    fn sibling_backfill_pages_by_time_without_holes() {
        let base = std::env::temp_dir().join(format!("typeon-backfill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut cores: Vec<P2PCore> = (0..2).map(|i| {
            let d = base.join(i.to_string());
            std::fs::create_dir_all(&d).unwrap();
            let mut c = P2PCore::new();
            c.init_db(d.to_str().unwrap(), &[1u8; 32]).unwrap();
            c
        }).collect();
        let m = cores[1].generate_identity("m".into()).unwrap().0;
        let rec = cores[1].own_devices[&m].clone();
        cores[0].generate_identity("me".into()).unwrap();
        cores[0].known_remote_devices.insert(m.clone(), rec);
        cores[0].history_key = Some([2u8; 32]);
        for i in 0..450 {
            cores[0].archive_message(&m, "received", format!("t{i}").as_bytes(), Some(&format!("id{i}")), None, None, None, 1).unwrap();
        }
        cores[0].db.as_ref().unwrap().execute("UPDATE messages SET timestamp = 1000 + id", []).unwrap();
        let (first, covered, cut) = cores[0].build_sibling_backfill(1);
        assert!(cut);
        assert_eq!(first.len(), SIBLING_BACKFILL_MAX_ENTRIES);
        let (rest, _, cut) = cores[0].build_sibling_backfill(covered);
        assert!(!cut);
        let ids: std::collections::HashSet<String> = first.iter().chain(&rest).map(|e| e.message_id.clone()).collect();
        assert_eq!(ids.len(), 450);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn queued_content_is_sealed_and_legacy_rows_still_load() {
        let mut core = P2PCore::new();
        core.skipped_key_encryption_key = Some([5u8; 32]);
        let plain = ciborium_bytes(&MessageContent::Text {
            text: "secret-marker".into(), group_id: None, group_message_local_id: None, sent_at_ms: 1,
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        }).unwrap();
        let sealed = core.seal_local_blob(&plain).unwrap();
        assert!(!sealed.windows(13).any(|w| w == b"secret-marker"));
        assert_eq!(core.open_local_blob(&sealed).unwrap(), plain);
        assert!(core.open_local_blob(&plain).is_none(), "plaintext row does not open");
        let src = crate::CORE_SRC;
        for f in ["fn persist_durable_retry(", "fn persist_pending_group_message("] {
            let body = &src[src.find(f).unwrap()..];
            assert!(body[..body.find("\n    }").unwrap()].contains("seal_local_blob"), "{f} must seal");
        }
    }
}

#[cfg(test)]
mod peer_mapping_tests {
    fn body(src: &str, start: &str) -> String {
        let at = src.find(start).expect("fn not found");
        let body = &src[at..];
        let body = &body[..body[1..].find("\n    }\n").map_or(body.len(), |i| i + 1)];
        // Cheap strengthening: a needle that appears only on a whole-line
        // comment or on a line that is a pure string literal does not count
        // as the call being made.
        body.lines()
            .filter(|l| {
                let t = l.trim();
                let t = t.trim_end_matches(',').trim_end();
                !(t.starts_with("//") || (t.len() >= 2 && t.starts_with('"') && t.ends_with('"')))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// See `record_peer_id_if_known`'s callers: an unsigned IdentityExchange or
    /// a not-yet-decrypted packet must never map a device to the sender's PeerId.
    #[test]
    fn device_is_mapped_only_after_proof() {
        let src = crate::CORE_SRC;
        let call = ["self.record_peer_id_if_known", "(source"].concat();
        assert!(!body(src, &["fn process_identity_", "exchange(&mut self"].concat()).contains(call.as_str()));
        let recv = body(src, &["fn receive_", "message(&mut self, source"].concat());
        let decrypt = recv.find("state.decrypt(").expect("decrypt call");
        assert!(recv.find(call.as_str()).expect("mapping call") > decrypt, "map only after the packet decrypted");
    }
}

#[cfg(test)]
mod repair_identity_exchange_tests {
    /// A contact re-added within 12 hours sends an IdentityExchange byte-identical to the previous one, which the server's dedup would swallow.
    /// A pairing the user starts must clear that dedup (`send_identity_exchange_fresh`). So must the reply to a peer that (re)added us (`process_identity_exchange`, `!we_initiated`).
    #[test]
    fn pairing_paths_send_a_fresh_identity_exchange() {
        let src = crate::CORE_SRC;
        let fresh_call = ["self.send_identity_exchange", "_fresh("].concat();
        for start in [["fn pair_with_code", "(&mut self"], ["fn approve_device_link", "(&mut self"]] {
            let at = src.find(&start.concat()).expect("pairing fn not found");
            let body = &src[at..src.floor_char_boundary((at + 20000).min(src.len()))];
            let body = &body[..body[1..].find("\n    }\n").map_or(body.len(), |i| i + 1)];
            // Cheap strengthening: a needle that appears only on a whole-line
            // comment or on a line that is a pure string literal does not count.
            let body: String = body
                .lines()
                .filter(|l| {
                    let t = l.trim().trim_end_matches(',').trim_end();
                    !(t.starts_with("//") || (t.len() >= 2 && t.starts_with('"') && t.ends_with('"')))
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(body.contains(fresh_call.as_str()), "{} must use send_identity_exchange_fresh", start[0]);
        }
    }
}

#[cfg(test)]
mod authz_coverage_tests {
    /// Each of the arms below leaked data or allowed identity takeover without an authority check.
    /// `P2PCore` cannot be built here, so the source is scanned (see `wipe_coverage_tests`).
    fn body_of(src: &str, start_parts: &[&str], len: usize) -> String {
        let pat = start_parts.concat();
        let at = src.find(&pat).unwrap_or_else(|| panic!("not found: {pat}"));
        let end = (at + len).min(src.len());
        // Cheap strengthening: drop whole-line comments and pure string
        // literal lines so a guard named only in a comment or a string does
        // not satisfy the scan.
        src[at..src.floor_char_boundary(end)]
            .lines()
            .filter(|l| {
                let t = l.trim().trim_end_matches(',').trim_end();
                !(t.starts_with("//") || (t.len() >= 2 && t.starts_with('"') && t.ends_with('"')))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn sensitive_arms_keep_their_guards() {
        let src = crate::CORE_SRC;
        let cases: &[(&[&str], usize, &str)] = &[
            (&["MessageContent::HistorySyncRequest { limit,", " before_timestamp, group_id, after_timestamp, have } =>"], 5000, "is_member(&sender_identity_id)"),
            (&["MessageContent::HistorySyncResponse { request_id,", " messages, group_id, more } =>"], 4000, "outstanding_history_requests.get("),
            (&["MessageContent::HistorySyncResponse { request_id,", " messages, group_id, more } =>"], 4000, "history_answered_by.get("),
            (&["fn adopt_device_link", "(&mut self"], 5000, "link_request_open_until"),
            // Without a signed DeviceAdd the identity claim must be bound to
            // the device, and nobody may claim my own identity.
            (&["fn process_identity_exchange", "(&mut self"], 20000, "!Self::identity_proved_by_root(exchange)"),
            (&["fn process_identity_exchange", "(&mut self"], 20000, "if my_id.as_deref() == Some(exchange.identity_id.as_str()) {"),
            (&["MessageContent::Seen { target_message_id,", " group_message_local_id } =>"], 5000, "may_mark_seen("),
            (&["fn process_handshake_init", "(&mut self"], 5000, "&recipient_fp,"),
            (&["fn remove_from_group", "(&mut self"], 1500, "is_member(member_identity_id)"),
            (&["fn verify_founder_transfer", "(&self"], 1500, "!signer.is_active"),
            (&["fn heal_founder_chain", "(&self"], 1500, "t.version > floor"),
            (&["MessageContent::Reaction { target_message_id,", " emoji, group_id, reacted_at_ms } =>"], 3000, "reaction_fits_chat("),
            (&["fn apply_edit_or_delete_content", "(&mut self"], 1500, "ex_member"),
        ];
        for (start, len, guard) in cases {
            assert!(
                body_of(src, start, *len).contains(guard),
                "{:?} arm has no `{}` authority check",
                start.concat(),
                guard
            );
        }
    }

    /// `touch_device_seen` may send (parked rows of a
    /// stale device). Before the decrypted state is on disk, a failed write
    /// rolled memory back behind those sends and the next message reused
    /// their message keys.
    #[test]
    fn receive_sends_nothing_before_the_ratchet_is_saved() {
        let src = crate::CORE_SRC;
        let body = body_of(src, &["fn receive_message", "(&mut self"], 40000);
        // The clone snapshot became the cheap `RecvSnapshot` path: the
        // rollback is dropped once the synced transaction commits the
        // ratchet state (and the durable-inbox row).
        let saved = body.find("drop(rollback);").expect("drop(rollback) not found");
        let persist = body.find("self.in_synced_transaction(true,").expect("in_synced_transaction persist not found");
        let touch = body.find(&["self.touch_device_seen", "(&packet.header"].concat()).expect("touch_device_seen not found");
        let dispatch = body.find("self.dispatch_received_content(source,").expect("dispatch_received_content call not found");
        assert!(persist < saved, "ratchet persist does not precede the rollback drop");
        assert!(touch > saved, "touch_device_seen runs before the ratchet state is saved");
        assert!(persist < dispatch, "dispatch runs before the ratchet state is saved");
        assert!(saved < dispatch && touch < dispatch, "a send runs before the ratchet state is saved");
    }
}

#[cfg(test)]
mod review5_tests {
    use super::*;

    fn core_on_disk(name: &str) -> (P2PCore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("typeon-r5-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.history_key = Some([2u8; 32]);
        core.skipped_key_encryption_key = Some([3u8; 32]);
        (core, dir)
    }

    /// An edit or delete of a row in a group not held yet (its GroupUpdate
    /// is still on the way) is applied, like the Text it targets; in a group
    /// we left it is not.
    #[test]
    fn group_edit_in_a_group_not_held_yet_is_applied() {
        let (mut core, dir) = core_on_disk("edit");
        let gid = "group-0123456789abcdef";
        let author = "ab".repeat(32);
        let m1 = format!("{}-1", hex::encode(group_msg_tag(gid, &author, "-1")));
        core.archive_group_message(gid, &author, "received", b"old", Some(&m1), None, None, None, 5, None).unwrap();
        // Another member may not edit it: the id carries the author's tag.
        let other = MessageContent::Edit { target_message_id: m1.clone(), new_text: "x".into(), group_id: Some(gid.into()), edited_at_ms: 9 };
        assert_eq!(core.apply_edit_or_delete_content("fp", &"cd".repeat(32), "p0", other)["type"], "noop");
        let edit = MessageContent::Edit { target_message_id: m1.clone(), new_text: "new".into(), group_id: Some(gid.into()), edited_at_ms: 10 };
        assert_eq!(core.apply_edit_or_delete_content("fp", &author, "p1", edit)["type"], "group_edit");
        core.remove_group_locally(gid);
        let delete = MessageContent::Delete { target_message_id: m1, group_id: Some(gid.into()) };
        assert_eq!(core.apply_edit_or_delete_content("fp", &author, "p2", delete)["type"], "noop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stored introduction consent is forwarded to B by the sweep (and
    /// its outgoing record consumed); a consent for a B with no active
    /// device stays stored for a later retry.
    #[test]
    fn stored_introduction_consent_is_delivered_to_b() {
        use crate::pairing::{IntroConsentRecord, IntroOutRecord, INTRO_TTL_MS};
        let (mut a, dir) = core_on_disk("introdeliver");
        a.generate_identity("a".into()).unwrap();
        a.ratchets_loaded = true;
        let (mut b, bdir) = core_on_disk("introdeliver-b");
        let b_id = b.generate_identity("b".into()).unwrap().0;
        let b_rec = b.own_devices[&b_id].clone();
        a.known_remote_devices.insert(b_rec.device_fingerprint.clone(), b_rec);
        a.register_contact_from_pairing(b_id.clone(), b_id.clone(), "b".into()).unwrap();
        let now = current_time_ms();
        let exp = now + INTRO_TTL_MS;
        let mk = |id: &str, b_id: &str| IntroConsentRecord {
            intro_id: id.into(), c_avatar: None, b_identity_id: b_id.into(),
            c_identity_id: "cd".repeat(32), c_name: "c".into(), c_reach: vec![],
            drop_box_id: "mb_x".into(), drop_deposit_secret: vec![7u8; 32],
            c_eph_x25519_pub: vec![9u8; 32], expires_at_ms: exp, created_at_ms: now,
            sig_ed: vec![], sig_pq: vec![],
        };
        a.intro_meta_put("intro_consent:intro-ok", &mk("intro-ok", &b_id));
        a.intro_meta_put("intro_out:intro-ok", &IntroOutRecord {
            intro_id: "intro-ok".into(), b_name: "b".into(), b_identity_id: b_id.clone(),
            c_identity_id: "cd".repeat(32), expires_at_ms: exp, created_at_ms: now, declined_at_ms: 0,
        });
        a.intro_meta_put("intro_consent:intro-lost", &mk("intro-lost", &"ef".repeat(32)));

        a.deliver_pending_introduction_consents();

        assert!(a.intro_meta_get::<IntroConsentRecord>("intro_consent:intro-ok").is_none(), "delivered consent consumed");
        assert!(a.intro_meta_get::<IntroOutRecord>("intro_out:intro-ok").is_none(), "outgoing record consumed");
        assert!(a.intro_meta_get::<IntroConsentRecord>("intro_consent:intro-lost").is_some(), "undeliverable consent stays stored");
        drop(a);
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&bdir);
    }

    /// Sending an introduction request archives the local share-contact
    /// card (marker row) in the introducer's chat with C.
    #[test]
    fn send_introduction_request_archives_share_card() {
        let (mut a, dir) = core_on_disk("introcard");
        a.generate_identity("a".into()).unwrap();
        a.ratchets_loaded = true;
        let (mut c, cdir) = core_on_disk("introcard-c");
        let c_id = c.generate_identity("c".into()).unwrap().0;
        let c_rec = c.own_devices[&c_id].clone();
        a.known_remote_devices.insert(c_rec.device_fingerprint.clone(), c_rec);
        a.register_contact_from_pairing(c_id.clone(), c_id.clone(), "c".into()).unwrap();
        let b_id = "ab".repeat(32);
        let intro_id = a.send_introduction_request(&c_id, &b_id, "Bee", &[]).unwrap();
        let rows = a.load_message_history_opt(&c_id, 10, None, false);
        assert!(
            rows.iter().any(|r| r.text.starts_with("\u{0001}typeon-intro-card:") && r.text.contains(&intro_id)),
            "share card archived in the A-C chat: {:?}",
            rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>()
        );
        drop(a);
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&cdir);
    }

    /// An accepted incoming introduction leaves the inbox listing and the
    /// pill count at once (its record remains only for verification).
    #[test]
    fn accepted_introduction_incoming_is_not_listed_or_counted() {
        use crate::pairing::{IntroIncomingRecord, INTRO_TTL_MS};
        let (mut a, dir) = core_on_disk("introaccepted");
        a.generate_identity("a".into()).unwrap();
        let now = current_time_ms();
        let rec = |id: &str, accepted_at_ms: u64| IntroIncomingRecord {
            intro_id: id.into(), c_avatar: None,
            introducer_identity_id: "cd".repeat(32), c_identity_id: "ef".repeat(32),
            c_name: "cee".into(), c_reach: vec![], drop_box_id: "mb_y".into(),
            drop_deposit_secret: vec![3u8; 32], c_eph_x25519_pub: vec![4u8; 32],
            expires_at_ms: now + INTRO_TTL_MS, created_at_ms: now,
            c_sig_ed: vec![], c_sig_pq: vec![], accepted_at_ms, verified: false,
        };
        a.intro_meta_put("intro_incoming:intro-pending", &rec("intro-pending", 0));
        a.intro_meta_put("intro_incoming:intro-done", &rec("intro-done", now));
        let listed = a.list_introduction_incoming();
        assert_eq!(listed.len(), 1, "only the unaccepted row is listed: {:?}", listed);
        assert!(listed[0].contains("intro-pending"), "pending row listed: {}", listed[0]);
        assert_eq!(a.count_introduction_incoming(), 1, "pill count matches the listing");
        drop(a);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A group file id (the server blob id) carries its author's tag, so
    /// members can check who may offer it.
    #[test]
    fn group_file_id_carries_the_author_tag() {
        let rest = server_proto::blob_id_hash_hex(&[1u8; 16]);
        let mut secret = group_msg_tag("g", "a", &rest).to_vec();
        secret.extend_from_slice(&[1u8; 16]);
        let id = server_proto::blob_id_for_upload_secret(&secret).unwrap();
        // another file of the same author shows another tag.
        assert_ne!(group_msg_tag("g", "a", &rest), group_msg_tag("g", "a", &server_proto::blob_id_hash_hex(&[2u8; 16])));
        assert!(group_msg_id_bound("g", "a", &id));
        assert!(!group_msg_id_bound("g", "b", &id));
        assert!(!group_msg_id_bound("h", "a", &id));
        assert!(!group_msg_id_bound("g", "a", &hex::encode(group_msg_tag("g", "a", ""))), "tag alone is no id");
        assert!(!group_reply_bound("g", Some(&id), Some("b")));
        assert!(group_reply_bound("g", Some(&id), None));
    }

    /// A 1:1 row is owned by the identity whose chat it is in, not by any
    /// sender that names that chat key.
    #[test]
    fn one_to_one_ownership_needs_the_chat_identity() {
        let (mut core, dir) = core_on_disk("own");
        let (mut p, dp) = core_on_disk("own-p");
        let (mut q, dq) = core_on_disk("own-q");
        let pid = p.generate_identity("p".into()).unwrap().0;
        let qid = q.generate_identity("q".into()).unwrap().0;
        for rec in [p.own_devices[&pid].clone(), q.own_devices[&qid].clone()] {
            core.known_remote_devices.insert(rec.device_fingerprint.clone(), rec);
        }
        core.archive_message(&pid, "received", b"hi", Some("m1"), None, None, None, 5).unwrap();
        assert!(core.message_owned_by_sender(None, &pid, &pid, "m1"));
        assert!(!core.message_owned_by_sender(None, &pid, &qid, "m1"));
        for d in [dir, dp, dq] { let _ = std::fs::remove_dir_all(&d); }
    }

    /// The packet a rotation arrives with may be the answer to a pending
    /// one: that one is not resent on the new chain.
    #[test]
    fn a_history_answer_names_the_request_it_closes() {
        let answer = MessageContent::HistorySyncResponse { request_id: "r1".into(), messages: vec![], group_id: Some("g".into()), more: false };
        assert_eq!(answered_pending_id(&ciborium_bytes(&answer).unwrap()).as_deref(), Some("r1"));
        let ack = MessageContent::Ack { target_message_id: "t1".into() };
        assert_eq!(answered_pending_id(&ciborium_bytes(&ack).unwrap()).as_deref(), Some("t1"));
        let typing = MessageContent::TypingIndicator { is_typing: true, group_id: None };
        assert_eq!(answered_pending_id(&ciborium_bytes(&typing).unwrap()), None);
    }
}

#[cfg(test)]
mod fable_review_tests {
    use super::*;

    /// a second failing item of the same mailbox waits behind
    /// the first and does not restart its hold timer.
    #[test]
    fn two_failing_server_items_do_not_reset_each_other() {
        let mut core = P2PCore::new();
        core.server_rt.insert("s".into(), Default::default());
        let t0 = 1_000_000;
        assert!(core.hold_server_item("s", "mb", 5, t0));
        assert!(core.hold_server_item("s", "mb", 7, t0 + 10));
        let late = t0 + crate::server_client::SERVER_HOLD_GRACE_MS + 1;
        assert!(!core.hold_server_item("s", "mb", 5, late));
        assert!(core.server_rt["s"].passed.contains(&("mb".to_string(), 5)));
        // The next item starts its own timer now.
        assert!(core.hold_server_item("s", "mb", 7, late));
    }

    /// a code naming a known Active device lifts no block and
    /// stores no address.
    #[test]
    fn code_for_a_known_device_changes_nothing() {
        let mut core = P2PCore::new();
        let (id, fp) = ("a".repeat(64), "b".repeat(64));
        core.register_contact_from_pairing(id.clone(), fp.clone(), "Bob".into()).unwrap();
        core.block_identity(&id).unwrap();
        let addr = "/dns/x.onion/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
        core.pair_with_code(id.clone(), fp.clone(), "Eve", addr, &[7u8; 16]).unwrap();
        assert!(core.is_blocked(&id));
        assert!(!core.device_last_addr.contains_key(&fp));
        let cid = core.identity_to_contact[&id].clone();
        assert_eq!(core.contacts[&cid].display_name, "Bob");
    }

    /// A contact typed from a code stays a redial target until its device's IdentityExchange arrives (the first
    /// dial often fails on a cold Tor, and an adder without a server has no other path), and not after.
    #[test]
    fn a_code_contact_is_redialed_until_its_device_answers() {
        let dir = std::env::temp_dir().join(format!("typeon-pairtarget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        let (id, fp) = ("a".repeat(64), "b".repeat(64));
        let addr = "/dns/x.onion/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
        core.pair_with_code(id.clone(), fp.clone(), "Maya", addr, &[7u8; 16]).unwrap();
        assert!(core.pairing_mailbox_subs.is_empty(), "no swarm: only the stored pairing window counts");
        assert_eq!(core.pending_pairing_targets(), vec![fp.clone()]);
        // The window is over: no more dials.
        core.meta_put(&format!("cunp:{}", id), "1");
        assert!(core.pending_pairing_targets().is_empty());
        core.meta_put(&format!("cunp:{}", id), &(current_time_ms() + 60_000).to_string());
        // Its IdentityExchange arrived (device record stored): done.
        core.known_remote_devices.insert(fp.clone(), DeviceRecord {
            device_fingerprint: fp.clone(), identity_id: id.clone(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        });
        assert!(core.pending_pairing_targets().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `CodeRefused` removes a contact typed from a code only when it comes from the PeerId in that code, while the
    /// contact is unproved and its pairing window open; anyone else's is ignored.
    #[test]
    fn code_refused_is_taken_only_from_the_codes_device() {
        let dir = std::env::temp_dir().join(format!("typeon-coderefused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        let (id, fp) = ("a".repeat(64), "b".repeat(64));
        let maya = PeerId::random();
        let addr = format!("/dns/x.onion/tcp/1/p2p/{maya}");
        core.pair_with_code(id.clone(), fp.clone(), "Maya", &addr, &[7u8; 16]).unwrap();
        let refused = |core: &P2PCore| core.attachment_events.iter().any(|e| e.contains("code_refused"));
        // A third party, or no direct connection: nothing.
        core.on_code_refused(Some(PeerId::random()), &fp);
        core.on_code_refused(None, &fp);
        assert!(core.identity_to_contact.contains_key(&id) && !refused(&core));
        // The code's device: the half-made contact goes, and the UI is told.
        core.on_code_refused(Some(maya), &fp);
        assert!(!core.identity_to_contact.contains_key(&id));
        assert!(refused(&core));
        // A proved contact (its device record exists) is never removed by it.
        core.attachment_events.clear();
        core.pair_with_code(id.clone(), fp.clone(), "Maya", &addr, &[8u8; 16]).unwrap();
        core.known_remote_devices.insert(fp.clone(), DeviceRecord {
            device_fingerprint: fp.clone(), identity_id: id.clone(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        });
        core.on_code_refused(Some(maya), &fp);
        assert!(core.identity_to_contact.contains_key(&id) && !refused(&core));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// stored sessions that all fail to open (wrong key) keep
    /// the send gate shut; the right key opens it.
    #[test]
    fn wrong_storage_key_keeps_the_send_gate_shut() {
        let dir = std::env::temp_dir().join(format!("typeon-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.db.as_ref().unwrap().execute(
            "INSERT INTO ratchet_states (peer_device_fingerprint, encrypted_state, nonce, updated_at) VALUES ('p', x'00112233445566778899aabbccddeeff', x'000000000000000000000000', 1)",
            [],
        ).unwrap();
        core.install_skipped_key([9u8; 32]);
        assert!(!core.ratchets_loaded);
        core.db.as_ref().unwrap().execute("DELETE FROM ratchet_states", []).unwrap();
        core.install_skipped_key([9u8; 32]);
        assert!(core.ratchets_loaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Call history: a group ring the caller gives up on is "missed", a ring
    /// I reject is "declined".
    #[test]
    fn group_missed_and_declined_calls_are_recorded() {
        use crate::packet::CallAction;
        let _serial = crate::call::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("typeon-callhist-group-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut me = P2PCore::new();
        me.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        me.history_key = Some([2u8; 32]);
        me.skipped_key_encryption_key = Some([3u8; 32]);
        let mut other = P2PCore::new();
        me.generate_identity("me".into()).unwrap();
        let other_fp = other.generate_identity("o".into()).unwrap().0;
        let my_id = me.my_identity_id().unwrap();
        let other_id = other.my_identity_id().unwrap();
        me.known_remote_devices.insert(other_fp.clone(), other.own_devices[&other_fp].clone());
        let gid = "group-missed-0123456789".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), other_id.clone(), 1);
        g.sync_members(&[other_id.clone(), my_id.clone()], 1);
        me.groups.insert(gid.clone(), g);
        let kinds = |core: &P2PCore| -> Vec<String> {
            let all: Vec<serde_json::Value> = serde_json::from_str(&core.call_history_all_json()).unwrap();
            all.iter().map(|e| e["kind"].as_str().unwrap_or("").to_string()).collect()
        };
        let c1 = "123e4567-e89b-12d3-a456-426614174011".to_string();
        me.handle_call_signal(&other_fp, &other_id, c1.clone(), CallAction::Invite, Some(gid.clone()), false, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false);
        assert!(me.call.is_some(), "rings");
        me.handle_call_signal(&other_fp, &other_id, c1, CallAction::Hangup, Some(gid.clone()), false, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false);
        assert!(me.call.is_none());
        assert_eq!(kinds(&me), vec!["missed"]);
        let c2 = "123e4567-e89b-12d3-a456-426614174012".to_string();
        me.handle_call_signal(&other_fp, &other_id, c2, CallAction::Invite, Some(gid.clone()), false, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false);
        assert!(me.call.is_some(), "rings again");
        me.end_call();
        assert!(kinds(&me).contains(&"declined".to_string()));
        let all: Vec<serde_json::Value> = serde_json::from_str(&me.call_history_all_json()).unwrap();
        assert!(all.iter().all(|e| e["group_id"] == gid.as_str()));
    }

    /// A ring answered on a sibling stops here but the group call stays
    /// joinable ("Attend"); joining it here hides the offer.
    #[test]
    fn sibling_busy_stops_the_ring_and_the_group_call_stays_joinable() {
        use crate::packet::CallAction;
        let _serial = crate::call::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (mut me, mut other) = (P2PCore::new(), P2PCore::new());
        me.generate_identity("me".into()).unwrap();
        let other_fp = other.generate_identity("o".into()).unwrap().0;
        let my_id = me.my_identity_id().unwrap();
        let other_id = other.my_identity_id().unwrap();
        me.known_remote_devices.insert(other_fp.clone(), other.own_devices[&other_fp].clone());
        let gid = "group-attend-0123456789".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), other_id.clone(), 1);
        g.sync_members(&[other_id.clone(), my_id.clone()], 1);
        me.groups.insert(gid.clone(), g);
        let call_id = "123e4567-e89b-12d3-a456-426614174001".to_string();
        let signal = |core: &mut P2PCore, fp: &str, id: &str, action| {
            core.handle_call_signal(fp, id, call_id.clone(), action, Some(gid.clone()), true, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false)
        };

        signal(&mut me, &other_fp, &other_id, CallAction::Invite);
        assert!(me.call.is_some(), "rings");
        assert_eq!(me.group_call_offer(&gid), 2);

        // Answered on my other device: the ring stops, nobody missed it.
        let ev = signal(&mut me, "sibling-device", &my_id, CallAction::Busy);
        assert!(me.call.is_none());
        assert_eq!(ev["ended"], true);
        assert_eq!(ev["missed"], false);
        // A repeat Invite of the same call does not ring again, but keeps the offer.
        signal(&mut me, &other_fp, &other_id, CallAction::Invite);
        assert!(me.call.is_none());
        assert_eq!(me.group_call_offer(&gid), 2);

        // Attend: joins the running call instead of starting a new one.
        assert_eq!(me.start_group_call(gid.clone(), false).unwrap(), call_id);
        let state: serde_json::Value = serde_json::from_str(&me.call_state_json()).unwrap();
        assert_eq!(state["state"], "active");
        assert_eq!(me.group_call_offer(&gid), 0);
        // A sibling's Busy never ends a call I am in.
        signal(&mut me, "sibling-device", &my_id, CallAction::Busy);
        assert!(me.call.is_some());
        me.end_call();
        assert_eq!(me.group_call_offer(&gid), 2, "after leaving, Attend shows again");
        // Another call ending here replaces `last_call_end`: the left call's
        // re-invite still must not ring.
        me.last_call_end = Some(("some-other-call".into(), "local".into()));
        signal(&mut me, &other_fp, &other_id, CallAction::Invite);
        assert!(me.call.is_none(), "a left group call never rings again");
        assert_eq!(me.group_call_offer(&gid), 2);

        // The caller never gets an Invite of its own call: leaving it while
        // others stay still leaves an offer, from a participant's keys.
        let own_gid = "group-attend-caller-01".to_string();
        let mut g = Group::new(own_gid.clone(), "g".into(), my_id.clone(), 1);
        g.sync_members(&[other_id.clone(), my_id.clone()], 1);
        me.groups.insert(own_gid.clone(), g);
        let own_call = me.start_group_call(own_gid.clone(), false).unwrap();
        me.handle_call_signal(&other_fp, &other_id, own_call, CallAction::Accept, Some(own_gid.clone()), false, vec![3; 32], vec![4; 8], current_time_ms(), Vec::new(), false);
        assert_eq!(me.group_call_offer(&own_gid), 0, "in the call");
        me.end_call();
        assert_eq!(me.group_call_offer(&own_gid), 1, "left, the call goes on");

        // The last participant leaves: Ended drops the offer at once, and a
        // later Invite of that call (the Ended came from someone who only lost
        // sight of the others) brings Attend back but never rings.
        signal(&mut me, &other_fp, &other_id, CallAction::Ended);
        assert_eq!(me.group_call_offer(&gid), 0);
        signal(&mut me, &other_fp, &other_id, CallAction::Invite);
        assert_eq!(me.group_call_offer(&gid), 2);
        assert!(me.call.is_none());

        // My other device joins the call: no Attend here until it leaves.
        let ev = signal(&mut me, "sibling-device", &my_id, CallAction::Joined);
        assert_eq!(me.group_call_offer(&gid), 0, "a sibling is in it");
        assert!(ev["type"] != "call");
        signal(&mut me, "sibling-device", &my_id, CallAction::Hangup);
        assert_eq!(me.group_call_offer(&gid), 2, "the sibling left");
        // Joined from anyone but my own identity does nothing.
        signal(&mut me, &other_fp, &other_id, CallAction::Joined);
        assert_eq!(me.group_call_offer(&gid), 2);

        // Ended also stops a ring of that call.
        let ring = "123e4567-e89b-12d3-a456-426614174002".to_string();
        me.handle_call_signal(&other_fp, &other_id, ring.clone(), CallAction::Invite, Some(gid.clone()), true, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false);
        assert!(me.call.is_some(), "rings");
        let ev = me.handle_call_signal(&other_fp, &other_id, ring, CallAction::Ended, Some(gid.clone()), true, Vec::new(), Vec::new(), current_time_ms(), Vec::new(), false);
        assert!(me.call.is_none());
        assert_eq!(ev["ended"], true);
        assert_eq!(me.group_call_offer(&gid), 0);
    }

    /// Who may do what in a call: a 1:1 ring needs a contact, an Accept a
    /// group member, an `Ended` a device known to be in the call; a device in
    /// the call that gets an Invite of it takes the sender back in.
    #[test]
    fn call_signals_are_bound_to_the_call() {
        use crate::packet::CallAction;
        let _serial = crate::call::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (mut me, mut a, mut b) = (P2PCore::new(), P2PCore::new(), P2PCore::new());
        me.generate_identity("me".into()).unwrap();
        let a_fp = a.generate_identity("a".into()).unwrap().0;
        let b_fp = b.generate_identity("b".into()).unwrap().0;
        let (my_id, a_id, b_id) = (me.my_identity_id().unwrap(), a.my_identity_id().unwrap(), b.my_identity_id().unwrap());
        me.known_remote_devices.insert(a_fp.clone(), a.own_devices[&a_fp].clone());
        me.known_remote_devices.insert(b_fp.clone(), b.own_devices[&b_fp].clone());

        // 1:1 from someone who is not a contact: no ring.
        me.handle_call_signal(&a_fp, &a_id, "123e4567-e89b-12d3-a456-426614174003".into(), CallAction::Invite, None, false, vec![1; 32], vec![2; 8], current_time_ms(), Vec::new(), false);
        assert!(me.call.is_none());

        let gid = "group-bound-0123456789".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), a_id.clone(), 1);
        g.sync_members(&[a_id.clone(), b_id.clone(), my_id.clone()], 1);
        me.groups.insert(gid.clone(), g);
        // A peer-chosen id in the UUID shape `handle_call_signal` accepts.
        let call_id = "123e4567-e89b-12d3-a456-426614174004".to_string();
        let signal = |core: &mut P2PCore, fp: &str, id: &str, action, key: u8| {
            core.handle_call_signal(fp, id, call_id.clone(), action, Some(gid.clone()), false, vec![key; 32], vec![key; 8], current_time_ms(), Vec::new(), false)
        };
        signal(&mut me, &a_fp, &a_id, CallAction::Invite, 1);
        assert!(me.call.is_some(), "rings");
        // b is a member but not in the call: its Ended does not stop the ring.
        signal(&mut me, &b_fp, &b_id, CallAction::Ended, 2);
        assert!(me.call.is_some(), "Ended from a member outside the call is ignored");
        // An Accept from a device of no member does nothing.
        me.handle_call_signal("stranger", "nobody", call_id.clone(), CallAction::Accept, Some(gid.clone()), false, vec![3; 32], vec![3; 8], current_time_ms(), Vec::new(), false);
        assert!(!me.call_state_json().contains("stranger"));

        // Answered on my other device, then joined here from the offer.
        signal(&mut me, "sibling-device", &my_id, CallAction::Busy, 0);
        assert!(me.call.is_none());
        assert_eq!(me.start_group_call(gid.clone(), false).unwrap(), call_id);
        // b is in the call but lost me: its Invite of this call takes it back.
        signal(&mut me, &b_fp, &b_id, CallAction::Invite, 4);
        let state: serde_json::Value = serde_json::from_str(&me.call_state_json()).unwrap();
        assert_eq!(state["state"], "active");
        let joined = |fp: &str| state["participants"].as_array().unwrap().iter().any(|p| p["fp"] == fp && p["joined"] == true);
        assert!(joined(&a_fp) && joined(&b_fp));
        me.end_call();
    }
}

#[cfg(test)]
mod sibling_roster_tests {
    use super::*;

    fn on_disk(dir: &std::path::Path, name: &str) -> P2PCore {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        let mut c = P2PCore::new();
        c.init_db(d.to_str().unwrap(), &[1u8; 32]).unwrap();
        c.ratchets_loaded = true;
        c
    }

    /// A root `r`, its linked sibling `l` (same identity), and a stranger `n`.
    fn trio(dir: &std::path::Path) -> (P2PCore, P2PCore, P2PCore, String, String, String) {
        let (mut r, mut l, mut n) = (on_disk(dir, "r"), on_disk(dir, "l"), on_disk(dir, "n"));
        let root_id = r.generate_identity("r".into()).unwrap().0;
        let l_fp = l.generate_identity("l".into()).unwrap().0;
        let n_id = n.generate_identity("n".into()).unwrap().0;
        l.identity.as_mut().unwrap().identity_id = root_id.clone();
        l.own_devices.get_mut(&l_fp).unwrap().identity_id = root_id.clone();
        l.known_remote_devices.insert(root_id.clone(), r.own_devices[&root_id].clone());
        let mut l_rec = l.own_devices[&l_fp].clone();
        l_rec.identity_id = root_id.clone();
        r.known_remote_devices.insert(l_fp.clone(), l_rec);
        (r, l, n, root_id, l_fp, n_id)
    }

    /// A contact that pairs with the root after a sibling was linked: the
    /// peer-initiated exchange is held as a message request, acceptance
    /// creates the contact, and the root's roster then goes to the sibling
    /// once the contact's keys are known (the sync at scan time carries no
    /// keys yet), and the sibling learns the contact from it.
    #[test]
    fn contact_paired_on_the_root_reaches_the_sibling() {
        let dir = std::env::temp_dir().join(format!("typeon-sibroster-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut r, mut l, mut n, root_id, l_fp, n_id) = trio(&dir);
        // n scans r's code: its IdentityExchange carries the code's proof.
        let nonce = r.issue_pairing_nonce().unwrap();
        n.put_pairing_secret("pn", &root_id, &nonce);
        let _ = n.send_identity_exchange_fresh(&root_id);
        let ix = n.pending_envelopes.iter().find_map(|q| match &q.envelope {
            NetworkEnvelope::IdentityExchange(ix) => Some(ix.clone()),
            _ => None,
        }).expect("queued IdentityExchange");
        r.process_identity_exchange(None, &ix).unwrap();
        // A peer-initiated exchange is held as a message request first (see
        // `shown_code_exchange_is_held_as_a_message_request_until_accepted`);
        // accepting it creates the contact and syncs the roster.
        assert!(!r.identity_to_contact.contains_key(&n_id), "held as a message request, no contact yet");
        assert!(r.list_message_requests().iter().any(|q| q.contains(&n_id)), "request held for acceptance");
        r.accept_message_request(&n_id).unwrap();
        assert!(r.identity_to_contact.contains_key(&n_id));
        // Acceptance creates a device-less contact; the peer's reply exchange
        // (our fresh exchange prompts it) is what stores its keys on r, and
        // only then can a sibling roster carry a usable device. Reprocessing
        // the same exchange now that the contact exists is that reply.
        r.process_identity_exchange(None, &ix).unwrap();
        assert!(r.known_remote_devices.contains_key(&n_id), "reply stored the peer's keys");
        assert!(r.pending_envelopes.iter().any(|q| q.target == l_fp) || r.awaiting_confirmation.values().any(|p| p.peer_device_fingerprint == l_fp),
            "the roster with the new contact's keys goes to the sibling");
        let mut learned = Vec::new();
        for p in r.build_sync_payloads() { learned.extend(l.import_sync_payload(&p)); }
        assert_eq!(learned, vec![n_id.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A contact removed on the sibling and paired again on the root comes
    /// back on the sibling with the next roster; a removal after that pairing
    /// wins over a roster copy made before it.
    #[test]
    fn pairing_again_lifts_a_siblings_removed_marker_but_a_later_delete_wins() {
        let dir = std::env::temp_dir().join(format!("typeon-sibremoved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut r, mut l, n, _root_id, _l_fp, n_id) = trio(&dir);
        let n_rec = n.own_devices[&n_id].clone();
        // The sibling had the contact and the user deleted it there.
        l.known_remote_devices.insert(n_id.clone(), n_rec.clone());
        l.register_contact_from_pairing(n_id.clone(), n_id.clone(), "n".into()).unwrap();
        let cid = l.identity_to_contact[&n_id].clone();
        l.delete_contact(&cid, false).unwrap();
        assert!(l.contact_removed_locally(&n_id));
        std::thread::sleep(std::time::Duration::from_millis(3));
        // The root pairs again by scanning n's code; then n's keys arrive.
        r.pair_with_code(n_id.clone(), n_id.clone(), "n", "", &[5; 16]).unwrap();
        r.known_remote_devices.insert(n_id.clone(), n_rec);
        let roster = r.build_sync_payloads();
        let mut learned = Vec::new();
        for p in &roster { learned.extend(l.import_sync_payload(p)); }
        assert_eq!(learned, vec![n_id.clone()]);
        assert!(!l.contact_removed_locally(&n_id));
        // Scanning the code of a device the root already lists as active is a
        // new pairing too (the early return in `pair_with_code`).
        let first = r.contact_added_at(&n_id);
        std::thread::sleep(std::time::Duration::from_millis(3));
        r.pair_with_code(n_id.clone(), n_id.clone(), "n", "", &[6; 16]).unwrap();
        assert!(r.contact_added_at(&n_id) > first);

        // Deleted again on the sibling, after that pairing: the same (older)
        // roster copy no longer brings it back.
        std::thread::sleep(std::time::Duration::from_millis(3));
        let cid = l.identity_to_contact[&n_id].clone();
        l.delete_contact(&cid, false).unwrap();
        for p in &roster { assert!(l.import_sync_payload(p).is_empty()); }
        assert!(!l.identity_to_contact.contains_key(&n_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The root does not take a contact device revoke or a group leave from a
    /// linked device; the linked device takes both from the root.
    #[test]
    fn root_ignores_revoke_and_group_leave_from_a_linked_device() {
        let dir = std::env::temp_dir().join(format!("typeon-sibauth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut r, mut l, n, root_id, l_fp, n_id) = trio(&dir);
        let gid = "group-0123456789abcdef".to_string();
        let other_fp = "e".repeat(64);
        for c in [&mut r, &mut l] {
            c.known_remote_devices.insert(n_id.clone(), n.own_devices[&n_id].clone());
            c.register_contact_from_pairing(n_id.clone(), n_id.clone(), "n".into()).unwrap();
            c.groups.insert(gid.clone(), Group::new(gid.clone(), "g".into(), n_id.clone(), 1));
        }
        let echo = |group_id: Option<String>, body: SiblingEchoBody| MessageContent::SiblingEcho { conversation_identity_id: None, group_id, body };
        let revoke = || SiblingEchoBody::ContactDeviceRevoked { identity_id: n_id.clone(), device_fingerprint: other_fp.clone() };
        let device = |c: &P2PCore| c.contacts[&c.identity_to_contact[&n_id]].find_device(&other_fp).map(|d| d.status.clone());

        r.dispatch_received_content(None, l_fp.clone(), root_id.clone(), "m1".into(), echo(None, revoke()), 0).unwrap();
        r.dispatch_received_content(None, l_fp.clone(), root_id.clone(), "m2".into(), echo(Some(gid.clone()), SiblingEchoBody::GroupLeft), 0).unwrap();
        assert!(device(&r).is_none());
        assert!(r.groups.contains_key(&gid));

        // The linked device cannot start either action itself.
        let l_contact = l.identity_to_contact[&n_id].clone();
        assert_eq!(l.revoke_contact_device(&l_contact, &n_id), Err("Only the primary device can do this".to_string()));
        assert_eq!(l.leave_group(&gid), Err("Only the primary device can do this".to_string()));
        assert!(l.groups.contains_key(&gid));
        let own_gid = "group-fedcba9876543210".to_string();
        l.groups.insert(own_gid.clone(), Group::new(own_gid.clone(), "mine".into(), root_id.clone(), 1));
        assert_eq!(l.delete_group(&own_gid), Err("Only the primary device can do this".to_string()));
        assert!(l.groups.contains_key(&own_gid));

        l.dispatch_received_content(None, root_id.clone(), root_id.clone(), "m3".into(), echo(None, revoke()), 0).unwrap();
        l.dispatch_received_content(None, root_id.clone(), root_id.clone(), "m4".into(), echo(Some(gid.clone()), SiblingEchoBody::GroupLeft), 0).unwrap();
        assert_eq!(device(&l), Some(crate::contact::KnownDeviceStatus::Revoked));
        assert!(!l.groups.contains_key(&gid));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sibling's newer copy of a group updates the stale one here; an
    /// older copy does not roll it back.
    #[test]
    fn sibling_sync_updates_a_stale_group_but_never_rolls_it_back() {
        let dir = std::env::temp_dir().join(format!("typeon-sibgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut r, mut l, _n, root_id, _l_fp, n_id) = trio(&dir);
        let taba = "a".repeat(64);
        let gid = "group-0123456789abcdef".to_string();
        let mut g = Group::new(gid.clone(), "g".into(), n_id.clone(), 1);
        g.sync_members(&[n_id.clone(), root_id.clone()], 1);
        g.version = 1;
        l.groups.insert(gid.clone(), g.clone());
        let mut newer = g.clone();
        newer.sync_members(&[n_id.clone(), root_id.clone(), taba.clone()], 2);
        newer.version = 2;
        r.groups.insert(gid.clone(), newer);
        for p in r.build_sync_payloads() { l.import_sync_payload(&p); }
        assert_eq!(l.groups[&gid].version, 2);
        assert!(l.groups[&gid].is_member(&taba));
        // r's copy is older now: l keeps its own.
        r.groups.insert(gid.clone(), g);
        for p in r.build_sync_payloads() { l.import_sync_payload(&p); }
        assert_eq!(l.groups[&gid].version, 2);
        assert!(l.groups[&gid].is_member(&taba));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Untrusted sibling sync (`trusted == false`, a secondary's payload on
    /// the root): a group naming us as founder is taken only with a
    /// `founder_chain` that walks back to us, first entry signed by our
    /// primary device. An empty chain, a secondary-signed entry and a
    /// flipped signature byte are all rejected; a genuine me->X->me chain
    /// is accepted.
    #[test]
    fn untrusted_sync_import_walks_the_founder_chain_back_to_us() {
        fn setup(tag: &str) -> (P2PCore, P2PCore, P2PCore, String, String, String, std::path::PathBuf) {
            let dir = std::env::temp_dir().join(format!("typeon-fchain-{}-{}", tag, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let (mut r, l, n, root_id, l_fp, n_id) = trio(&dir);
            r.known_remote_devices.insert(n_id.clone(), n.own_devices[&n_id].clone());
            (r, l, n, root_id, l_fp, n_id, dir)
        }
        fn transfer(signer: &P2PCore, signer_fp: &str, gid: &str, version: u32, from: &str, to: &str) -> packet::FounderTransfer {
            let input = packet::founder_transfer_signing_input(gid, version, from, to);
            let keys = &signer.own_device_keys[signer_fp];
            let sig: Ed25519Signature = keys.sign_sk_ed25519.sign(&input);
            let sig_pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&input);
            packet::FounderTransfer {
                group_id: gid.to_string(), version, from_identity: from.to_string(), to_identity: to.to_string(),
                signed_by_device: signer_fp.to_string(), signature: sig.to_bytes().to_vec(), signature_pq: sig_pq.encode().to_vec(),
            }
        }
        fn payload(g: &Group) -> SyncPayload {
            SyncPayload {
                contacts: Vec::new(), groups: vec![serde_json::to_value(g).unwrap()],
                siblings: Vec::new(), sibling_proofs: Vec::new(), archive_root_key: None,
                name_changed_at_ms: 0, own_revokes: Vec::new(), blocked: Vec::new(), removed_groups: Vec::new(), intro_meta: Vec::new(),
            }
        }
        fn base(gid: &str, root_id: &str, n_id: &str, version: u32, chain: Vec<packet::FounderTransfer>) -> Group {
            let mut g = Group::new(gid.to_string(), "g".into(), root_id.to_string(), 1);
            g.sync_members(&[root_id.to_string(), n_id.to_string()], 1);
            g.version = version;
            g.founder_chain = chain;
            g
        }
        let gid_of = |root_id: &str| P2PCore::group_id_for_founder(root_id, "0123456789abcdef");

        // Forged: valid tag, founder = us, empty chain.
        let (mut r, _l, _n, root_id, _l_fp, n_id, dir) = setup("empty");
        let gid = gid_of(&root_id);
        r.import_sync_payload_from(&payload(&base(&gid, &root_id, &n_id, 1, Vec::new())), false);
        assert!(!r.groups.contains_key(&gid), "empty founder_chain must not be imported untrusted");
        let _ = std::fs::remove_dir_all(&dir);

        // Entry signed by a secondary device of ours (valid signature, wrong signer).
        let (mut r, l, _n, root_id, l_fp, n_id, dir) = setup("secondary");
        let gid = gid_of(&root_id);
        let forged = base(&gid, &root_id, &n_id, 2, vec![transfer(&l, &l_fp, &gid, 2, &root_id, &n_id)]);
        r.import_sync_payload_from(&payload(&forged), false);
        assert!(!r.groups.contains_key(&gid), "a secondary-signed first entry must not be imported untrusted");
        let _ = std::fs::remove_dir_all(&dir);

        // Genuine me -> X -> me, signed by each handing-over founder's primary device.
        let (mut r, _l, n, root_id, _l_fp, n_id, dir) = setup("genuine");
        let gid = gid_of(&root_id);
        let genuine = base(&gid, &root_id, &n_id, 3, vec![
            transfer(&r, &root_id.clone(), &gid, 2, &root_id, &n_id),
            transfer(&n, &n_id.clone(), &gid, 3, &n_id, &root_id),
        ]);
        r.import_sync_payload_from(&payload(&genuine), false);
        assert!(r.groups.contains_key(&gid), "a genuine chain back to us must be imported");
        assert_eq!(r.groups[&gid].founder_identity_id, root_id);
        assert_eq!(r.groups[&gid].version, 3);
        assert_eq!(r.groups[&gid].founder_chain.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);

        // Genuine chain with one flipped signature byte.
        let (mut r, _l, n, root_id, _l_fp, n_id, dir) = setup("flipped");
        let gid = gid_of(&root_id);
        let mut bad_first = transfer(&r, &root_id.clone(), &gid, 2, &root_id, &n_id);
        bad_first.signature[0] ^= 1;
        let flipped = base(&gid, &root_id, &n_id, 3, vec![
            bad_first,
            transfer(&n, &n_id.clone(), &gid, 3, &n_id, &root_id),
        ]);
        r.import_sync_payload_from(&payload(&flipped), false);
        assert!(!r.groups.contains_key(&gid), "a flipped signature byte must be rejected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer-initiated IdentityExchange whose pairing proof reads a code we
    /// show, from a sender who is not a contact, is HELD as a message request
    /// (no contact, no device record); accepting the request creates the contact.
    #[test]
    fn shown_code_exchange_is_held_as_a_message_request_until_accepted() {
        let dir = std::env::temp_dir().join(format!("typeon-msgrequest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut r, _l, mut n, root_id, _l_fp, n_id) = trio(&dir);
        let nonce = r.issue_pairing_nonce().unwrap();
        n.put_pairing_secret("pn", &root_id, &nonce);
        // The sender's photo rides the fresh IdentityExchange so the inbox
        // can show it before acceptance.
        n.set_own_profile_picture(Some(vec![9u8; 64])).unwrap();
        n.pending_envelopes.clear();
        let _ = n.send_identity_exchange_fresh(&root_id);
        let ix = n.pending_envelopes.iter().find_map(|q| match &q.envelope {
            NetworkEnvelope::IdentityExchange(ix) => Some(ix.clone()),
            _ => None,
        }).expect("queued IdentityExchange");
        assert_eq!(ix.avatar_jpeg.as_ref().map(|a| a.len()), Some(64), "fresh exchange carries the photo");
        r.process_identity_exchange(None, &ix).unwrap();
        let reqs = r.list_message_requests();
        assert!(!reqs.is_empty() && reqs.iter().any(|q| q.contains(&n_id)), "held request listed: {reqs:?}");
        let held = reqs.iter().find(|q| q.contains(&n_id)).unwrap();
        assert!(held.contains(&format!("\"avatar_hex\":\"{}\"", hex::encode(vec![9u8; 64]))), "held request carries the sender photo: {held}");
        assert!(!r.identity_to_contact.contains_key(&n_id), "no contact before acceptance");
        assert!(r.contacts.is_empty(), "held, not auto-contact");
        assert!(!r.known_remote_devices.contains_key(&n_id), "no device record before acceptance");
        r.accept_message_request(&n_id).unwrap();
        assert!(r.identity_to_contact.contains_key(&n_id), "acceptance creates the contact");
        assert_eq!(r.contacts.len(), 1);
        assert!(r.list_message_requests().is_empty(), "request consumed by acceptance");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The main swarm keeps servers and strangers out: no server is a relay for us, and identify tells a peer only
/// our onion address.
#[cfg(test)]
mod main_swarm_hygiene_tests {
    use super::*;
    use libp2p::core::transport::{MemoryTransport, Transport as _};

    #[test]
    fn no_relay_candidate_comes_from_a_server() {
        let mut core = P2PCore::new();
        core.identity = Some(identity::Identity { identity_id: "me".into(), devices: Vec::new(), primary_device: None });
        let dev = |fp: &str, id: &str| DeviceRecord {
            device_fingerprint: fp.into(), identity_id: id.into(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        };
        let (server, sibling, contact) = (PeerId::random(), PeerId::random(), PeerId::random());
        core.server_rt.insert(server.to_string(), server_client::ServerRuntime { peer_id: Some(server), ..Default::default() });
        core.known_remote_devices.insert("own".into(), dev("own", "me"));
        core.known_remote_devices.insert("other".into(), dev("other", "them"));
        core.device_to_peer_id.insert("own".into(), sibling);
        core.device_to_peer_id.insert("other".into(), contact);
        assert!(core.may_relay_for_us(&sibling));
        assert!(!core.may_relay_for_us(&contact));
        assert!(!core.may_relay_for_us(&server));
        // A server that also claims to be one of our devices is still not a relay.
        core.device_to_peer_id.insert("own".into(), server);
        assert!(!core.may_relay_for_us(&server));
        let addr: Multiaddr = "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/1".parse().unwrap();
        core.record_known_relay(server, addr.clone());
        assert!(core.known_relay_peers.is_empty());
        core.record_known_relay(sibling, addr);
        assert!(core.known_relay_peers.contains_key(&sibling));
    }

    fn memory_swarm<B: libp2p::swarm::NetworkBehaviour>(key: &libp2p::identity::Keypair, behaviour: B) -> libp2p::Swarm<B> {
        let transport = MemoryTransport::default()
            .upgrade(libp2p::core::upgrade::Version::V1)
            .authenticate(libp2p::noise::Config::new(key).unwrap())
            .multiplex(libp2p::yamux::Config::default())
            .boxed();
        // identify alone keeps no connection open: without an idle timeout it may close before the exchange.
        let config = libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(std::time::Duration::from_secs(10));
        libp2p::Swarm::new(transport, behaviour, key.public().to_peer_id(), config)
    }

    #[test]
    fn identify_listen_addrs_are_onion_only() {
        let (ka, kb) = (libp2p::identity::Keypair::generate_ed25519(), libp2p::identity::Keypair::generate_ed25519());
        let config = |k: &libp2p::identity::Keypair| identify::Config::new("/t/1".into(), k.public());
        let mut a = crate::RUNTIME.block_on(async { memory_swarm(&ka, OnionIdentify(identify::Behaviour::new(config(&ka)))) });
        let mut b = crate::RUNTIME.block_on(async { memory_swarm(&kb, identify::Behaviour::new(config(&kb))) });
        let onion: Multiaddr = "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001".parse().unwrap();
        let relay = PeerId::random();
        let circuit: Multiaddr = format!("/dns/r.onion/tcp/1/p2p/{relay}/p2p-circuit").parse().unwrap();
        let lan: Multiaddr = "/ip4/192.168.1.2/tcp/4001".parse().unwrap();
        let listen: Multiaddr = format!("/memory/{}", rand::random::<u64>()).parse().unwrap();
        let got = crate::RUNTIME.block_on(async {
            a.listen_on(listen.clone()).unwrap();
            a.add_external_address(onion.clone());
            a.add_external_address(circuit);
            a.add_external_address(lan);
            b.dial(listen.clone()).unwrap();
            let mut seen = Vec::new();
            let r = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    tokio::select! {
                        ev = a.select_next_some() => seen.push(format!("a {ev:?}")),
                        ev = b.select_next_some() => {
                            if let libp2p::swarm::SwarmEvent::Behaviour(identify::Event::Received { info, .. }) = ev {
                                return info.listen_addrs;
                            }
                            seen.push(format!("b {ev:?}"));
                        }
                    }
                }
            })
            .await;
            if r.is_err() { panic!("{seen:#?}"); }
            r.unwrap()
        });
        assert_eq!(got, vec![onion], "no listen, circuit or LAN address is announced");
    }
}

#[cfg(test)]
mod scheduled_tests {
    use super::*;

    /// A capsule opens only with the key its sender sent ahead, is taken under that key's sender and id (never under
    /// what the capsule names), and a cancelled key leaves it unopened.
    #[test]
    fn a_capsule_opens_with_the_key_sent_ahead_and_not_after_cancel() {
        let dir = std::env::temp_dir().join(format!("typeon-capsule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.history_key = Some([2u8; 32]);
        core.skipped_key_encryption_key = Some([3u8; 32]);
        core.known_remote_devices.insert("xa".into(), DeviceRecord {
            device_fingerprint: "xa".into(), identity_id: "X".into(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        });
        let key = [9u8; 32];
        let content = MessageContent::Text {
            group_id: None, text: "later".into(), group_message_local_id: Some("conv1".into()), sent_at_ms: 1,
            reply_to_message_id: None, reply_to_preview: None, reply_to_sender_identity_id: None, mentions: Vec::new(), expire_secs: None,
        };
        let capsule = |id: &str| packet::Capsule {
            capsule_id: id.into(), message_id: "claimed".into(),
            body: server_seal::seal_capsule(&key, id, &ciborium_bytes(&content).unwrap()).unwrap(),
        };
        assert!(core.receive_capsule(capsule("c1")).is_err(), "no key yet");
        core.store_capsule_key("xa", "c1", &key, "conv1", current_time_ms() + 3_600_000);
        assert_eq!(core.capsule_keys_for("xa").len(), 1);
        assert!(core.capsule_keys_for("ya").is_empty());
        // Not due yet: held (Err), so a server/relay releasing the capsule
        // early cannot move the schedule. Simulate its time arriving.
        assert_eq!(core.receive_capsule(capsule("c1")), Err("Scheduled message not due yet".to_string()));
        assert!(!core.message_exists_with_id("conv1"), "held until due");
        core.db.as_ref().unwrap().execute(
            "UPDATE scheduled_keys SET deliver_at = ?1 WHERE capsule_id = 'c1'",
            params![(current_time_ms() - 60_000) as i64],
        ).unwrap();
        core.receive_capsule(capsule("c1")).unwrap();
        assert!(core.message_exists_with_id("conv1"), "taken under the key's id");
        assert!(!core.message_exists_with_id("claimed"));

        core.store_capsule_key("xa", "c2", &key, "conv2", current_time_ms() + 3_600_000);
        core.drop_capsule_key("xa", "c2");
        assert_eq!(core.receive_capsule(capsule("c2")), Ok(None), "cancelled: dropped, not held");
        core.store_capsule_key("xa", "c2", &key, "conv2", current_time_ms() + 3_600_000);
        assert_eq!(core.receive_capsule(capsule("c2")), Ok(None), "a late repeat of the key does not bring it back");
        core.drop_capsule_key("xa", "c3");
        core.store_capsule_key("xa", "c3", &key, "conv3", current_time_ms() + 3_600_000);
        assert_eq!(core.receive_capsule(capsule("c3")), Ok(None), "a cancel before its key still holds");
        assert!(!core.message_exists_with_id("conv2") && !core.message_exists_with_id("conv3"));

        // Past-due keys (kept for repeats) do not count against the pending cap; "c1" above past due was made due.
        let cap = crate::scheduled::MAX_SCHEDULED_KEYS_PER_PEER;
        for i in 0..cap {
            assert!(core.store_capsule_key("xa", &format!("old{i}"), &key, &format!("o{i}"), current_time_ms() - 60_000));
        }
        for i in 0..cap {
            assert!(core.store_capsule_key("xa", &format!("new{i}"), &key, &format!("n{i}"), current_time_ms() + 3_600_000));
        }
        assert!(!core.store_capsule_key("xa", "over", &key, "over", current_time_ms() + 3_600_000), "pending cap");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An edit's old copy stays until the new copy for the same device is on a server.
    #[test]
    fn an_edited_capsule_keeps_its_old_copy_until_the_new_one_is_deposited() {
        let dir = std::env::temp_dir().join(format!("typeon-capsule-edit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.skipped_key_encryption_key = Some([3u8; 32]);
        let row = |core: &P2PCore, capsule: &str, deposited: i64, superseded: i64| {
            core.db.as_ref().unwrap().execute(
                "INSERT INTO scheduled_out (capsule_id, bubble_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, deposited, superseded)
                 VALUES (?1, 'b1', 'xa', 'xa', 'b1', x'00', x'00', x'00', 1, ?2, ?3)",
                params![capsule, deposited, superseded],
            ).unwrap();
        };
        let has = |core: &P2PCore, capsule: &str| core.db.as_ref().unwrap()
            .query_row("SELECT 1 FROM scheduled_out WHERE capsule_id = ?1", params![capsule], |_| Ok(())).is_ok();
        row(&core, "old", 1, 1);
        row(&core, "new", 0, 0);
        core.withdraw_superseded("b1");
        assert!(has(&core, "old"), "new copy not on a server yet");
        core.db.as_ref().unwrap().execute("UPDATE scheduled_out SET deposited = 1 WHERE capsule_id = 'new'", []).unwrap();
        core.withdraw_superseded("b1");
        assert!(!has(&core, "old") && has(&core, "new"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod local_schedule_tests {
    use super::*;

    fn on_disk(dir: &std::path::Path, name: &str) -> P2PCore {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        let mut c = P2PCore::new();
        c.init_db(d.to_str().unwrap(), &[1u8; 32]).unwrap();
        c.ratchets_loaded = true;
        c.history_key = Some([2u8; 32]);
        c.skipped_key_encryption_key = Some([3u8; 32]);
        c
    }

    /// A contact with no server: the message stays here (no capsule, no key sent), can be edited and cancelled, and
    /// goes out through the normal send path once due.
    #[test]
    fn a_contact_without_a_server_gets_a_local_copy_sent_when_due() {
        let dir = std::env::temp_dir().join(format!("typeon-localsched-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut a, mut b) = (on_disk(&dir, "a"), on_disk(&dir, "b"));
        a.generate_identity("a".into()).unwrap();
        let b_fp = b.generate_identity("b".into()).unwrap().0;
        a.known_remote_devices.insert(b_fp.clone(), b.own_devices[&b_fp].clone());
        let at = current_time_ms() + 120_000;
        a.arm_schedule(&b_fp, "", at).expect("no server is no longer refused");
        let id = a.schedule_message(b_fp.clone(), "hi".into(), None, None, None, at).unwrap();
        let row = |a: &P2PCore, id: &str| a.db.as_ref().unwrap().query_row(
            "SELECT local, deposited FROM scheduled_out WHERE bubble_id = ?1", params![id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        ).ok();
        assert_eq!(row(&a, &id), Some((1, 0)), "kept here");
        assert!(a.awaiting_confirmation.is_empty() && a.pending_envelopes.is_empty(), "no capsule key went out");
        assert_eq!(a.next_local_scheduled_ms(), at);
        assert!(a.list_outbox(&b_fp, "").to_string().contains(&id), "listed in the outbox");

        a.edit_scheduled(&id, "hello").unwrap();
        a.send_due_local_scheduled();
        assert!(!a.awaiting_confirmation.contains_key(&id), "not due yet");

        a.db.as_ref().unwrap().execute("UPDATE scheduled_out SET deliver_at = 1 WHERE bubble_id = ?1", params![id]).unwrap();
        a.send_due_local_scheduled();
        let sent = a.awaiting_confirmation.get(&id).expect("sent under the bubble id, retried until acked");
        assert!(matches!(&sent.regen_content, Some(MessageContent::Text { text, .. }) if text == "hello"), "the edited text");
        assert_eq!(row(&a, &id), Some((1, 1)));
        assert_eq!(a.next_local_scheduled_ms(), 0);

        let id2 = a.schedule_message(b_fp.clone(), "later".into(), None, None, None, at).unwrap();
        assert!(a.cancel_scheduled(&id2));
        assert_eq!(row(&a, &id2), None);
        assert!(!a.message_exists_with_id(&id2));
        assert_eq!(a.next_local_scheduled_ms(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod review_dec15_tests {
    use super::*;

    fn core_on_disk(name: &str) -> (P2PCore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("typeon-d15-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.history_key = Some([2u8; 32]);
        core.skipped_key_encryption_key = Some([3u8; 32]);
        (core, dir)
    }

    /// A sibling's stale copy of an intro record deleted here (tombstone)
    /// does not come back; a newer one (created after the delete) does.
    #[test]
    fn sibling_sync_does_not_resurrect_a_tombstoned_intro_record() {
        use crate::pairing::{IntroOutRecord, INTRO_TTL_MS};
        let (mut a, dir) = core_on_disk("introtomb");
        let now = current_time_ms();
        let rec = |created: u64| IntroOutRecord {
            intro_id: "intro-x".into(), b_name: "b".into(), b_identity_id: "ab".repeat(32),
            c_identity_id: "cd".repeat(32), expires_at_ms: now + INTRO_TTL_MS, created_at_ms: created, declined_at_ms: 0,
        };
        let hexval = |r: &IntroOutRecord| hex::encode(ciborium_bytes(r).unwrap());
        a.intro_meta_put("intro_out:intro-x", &rec(now - 10));
        a.intro_meta_del("intro_out:intro-x");
        let payload = |v: String| SyncPayload {
            contacts: Vec::new(), groups: Vec::new(), siblings: Vec::new(), sibling_proofs: Vec::new(),
            archive_root_key: None, name_changed_at_ms: 0, own_revokes: Vec::new(), blocked: Vec::new(),
            removed_groups: Vec::new(),
            intro_meta: vec![packet::SyncMetaEntry { key: "intro_out:intro-x".into(), value: v, avatar_hex: None }],
        };
        a.import_sync_payload(&payload(hexval(&rec(now - 10))));
        assert!(a.meta_str("intro_out:intro-x").is_none(), "stale copy refused");
        a.import_sync_payload(&payload(hexval(&rec(now + 60_000))));
        assert!(a.meta_str("intro_out:intro-x").is_some(), "newer record taken");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Daily introduction rate counters of past days are pruned.
    #[test]
    fn old_intro_rate_counters_are_pruned() {
        let (a, dir) = core_on_disk("introrate");
        let today = current_time_ms() / (24 * 60 * 60 * 1000);
        for p in ["intro_rate:", "intro_rate_in:", "intro_out_rate:"] {
            a.meta_put(&format!("{p}x:{}", today - 2), "3");
            a.meta_put(&format!("{p}x:{today}"), "1");
        }
        a.prune_intro_states();
        for p in ["intro_rate:", "intro_rate_in:", "intro_out_rate:"] {
            assert!(a.meta_str(&format!("{p}x:{}", today - 2)).is_none(), "{p} old day pruned");
            assert!(a.meta_str(&format!("{p}x:{today}")).is_some(), "{p} today kept");
            assert!(a.meta_str(&format!("intro_deleted:{p}x:{}", today - 2)).is_none(), "no tombstone for a counter");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A withdrawn copy kept only for its server cancel (`superseded = 1`)
    /// does not make the bubble count as pending (editable/cancellable).
    #[test]
    fn withdrawn_scheduled_copy_is_not_pending() {
        let (core, dir) = core_on_disk("schedpending");
        let due = (current_time_ms() + 3_600_000) as i64;
        core.db.as_ref().unwrap().execute(
            "INSERT INTO scheduled_out (capsule_id, bubble_id, chat_fp, target_fp, copy_id, envelope, enc_key, nonce, deliver_at, deposited, superseded)
             VALUES ('c1', 'b1', 'xa', 'xa', 'b1', x'00', x'00', x'00', ?1, 1, 1)",
            params![due],
        ).unwrap();
        assert!(!core.scheduled_pending("b1"));
        core.db.as_ref().unwrap().execute("UPDATE scheduled_out SET superseded = 0", []).unwrap();
        assert!(core.scheduled_pending("b1"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
