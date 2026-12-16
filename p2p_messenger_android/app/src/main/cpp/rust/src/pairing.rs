//! Own identity, QR/code pairing, first-contact secrets and IdentityExchange.

use super::*;

/// One day: every introduction state (pending request, consent, incoming,
/// drop box) expires after this (lazy prune).
pub(crate) const INTRO_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Max introductions received per introducer per day.
pub(crate) const INTRO_MAX_PER_DAY: u64 = 3;
/// Max introduction requests A sends to one contact (C) per day.
pub(crate) const INTRO_OUT_MAX_PER_DAY: u64 = 5;

/// CBOR meta records for introductions (stored hex in app_meta). Local
/// only; the wire shapes are the `MessageContent::Introduction*` variants.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IntroRequestRecord {
    pub(crate) intro_id: String,
    pub(crate) a_identity_id: String,
    pub(crate) a_device_fp: String,
    pub(crate) b_identity_id: String,
    pub(crate) b_name: String,
    pub(crate) b_reach: Vec<String>,
    pub(crate) expires_at_ms: u64,
    pub(crate) created_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IntroConsentRecord {
    pub(crate) intro_id: String,
    /// C's profile photo from the consent (signed), relayed to B for the
    /// approval list. Default: records written before this field lack it.
    #[serde(default)]
    pub(crate) c_avatar: Option<Vec<u8>>,
    /// The introducer (A) this consent arrived from / is delivered for.
    pub(crate) b_identity_id: String,
    pub(crate) c_identity_id: String,
    pub(crate) c_name: String,
    pub(crate) c_reach: Vec<String>,
    pub(crate) drop_box_id: String,
    pub(crate) drop_deposit_secret: Vec<u8>,
    pub(crate) c_eph_x25519_pub: Vec<u8>,
    pub(crate) expires_at_ms: u64,
    pub(crate) created_at_ms: u64,
    pub(crate) sig_ed: Vec<u8>,
    pub(crate) sig_pq: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IntroIncomingRecord {
    pub(crate) intro_id: String,
    /// C's profile photo as relayed by the introducer (C-signed; verified
    /// after pairing). Shown in the inbox approval list.
    #[serde(default)]
    pub(crate) c_avatar: Option<Vec<u8>>,
    pub(crate) introducer_identity_id: String,
    pub(crate) c_identity_id: String,
    pub(crate) c_name: String,
    pub(crate) c_reach: Vec<String>,
    pub(crate) drop_box_id: String,
    pub(crate) drop_deposit_secret: Vec<u8>,
    pub(crate) c_eph_x25519_pub: Vec<u8>,
    pub(crate) expires_at_ms: u64,
    pub(crate) created_at_ms: u64,
    pub(crate) c_sig_ed: Vec<u8>,
    pub(crate) c_sig_pq: Vec<u8>,
    pub(crate) accepted_at_ms: u64,
    pub(crate) verified: bool,
}

/// C-side drop state: possession of `drop_deposit_secret[..16]` as a
/// pairing proof is what B's IdentityExchange presents (see
/// `intro_proof_issued_at`). The drop secret itself registers the
/// first-contact mailbox (`pk:<intro_id>` via `put_pairing_secret`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IntroDropRecord {
    pub(crate) intro_id: String,
    pub(crate) b_identity_id: String,
    pub(crate) drop_secret: Vec<u8>,
    pub(crate) drop_box_id: String,
    pub(crate) drop_deposit_secret: Vec<u8>,
    pub(crate) expires_at_ms: u64,
    pub(crate) created_at_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IntroOutRecord {
    pub(crate) intro_id: String,
    #[serde(default)]
    pub(crate) b_name: String,
    pub(crate) b_identity_id: String,
    pub(crate) c_identity_id: String,
    pub(crate) expires_at_ms: u64,
    pub(crate) created_at_ms: u64,
    #[serde(default)]
    pub(crate) declined_at_ms: u64,
}


impl P2PCore {

    // ---------------------------------------------------------------
    // Introductions: A introduces B to C. A sends IntroductionRequest to
    // C; C consents (IntroductionConsent back to A, with a one-time drop
    // box); A forwards Introduction to B; B proves possession of the drop
    // secret in its IdentityExchange to C, which C accepts as the pairing
    // proof (see `intro_proof_issued_at`). All state is CBOR-hex in
    // app_meta with a 1-day TTL, pruned lazily.
    // ---------------------------------------------------------------

    pub(crate) fn intro_meta_put<T: Serialize>(&self, key: &str, value: &T) {
        if let Ok(bytes) = ciborium_bytes(value) {
            self.meta_put(key, &hex::encode(bytes));
        }
    }

    pub(crate) fn intro_meta_get<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Option<T> {
        let v = self.meta_str(key)?;
        let bytes = hex::decode(v).ok()?;
        ciborium::from_reader(bytes.as_slice()).ok()
    }

    pub(crate) fn intro_meta_keys(&self, prefix: &str) -> Vec<String> {
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare("SELECT k FROM app_meta WHERE k LIKE ?1") else { return Vec::new() };
        let rows = stmt.query_map(params![format!("{}%", prefix)], |r| r.get::<_, String>(0));
        rows.map(|rows| rows.flatten().collect()).unwrap_or_default()
    }

    /// Deletes an intro record and leaves an `intro_deleted:<key>` tombstone
    /// (timestamp ms) so a stale sibling-sync copy cannot resurrect it.
    pub(crate) fn intro_meta_del(&self, key: &str) {
        self.meta_del(key);
        if key.starts_with("intro_") {
            self.meta_put(&format!("intro_deleted:{}", key), &current_time_ms().to_string());
        }
    }

    /// Drops expired introduction states (and, for a drop record, its
    /// first-contact mailbox registration `pk:<intro_id>`/`pt:<intro_id>`).
    pub(crate) fn prune_intro_states(&self) {
        let now = current_time_ms();
        let today = now / (24 * 60 * 60 * 1000);
        for key in self.intro_meta_keys("intro_") {
            // Daily rate counters (`intro_rate:`, `intro_rate_in:`,
            // `intro_out_rate:` + `:<day>`): one row per peer per day, never
            // read again after that day.
            if key.starts_with("intro_rate:") || key.starts_with("intro_rate_in:") || key.starts_with("intro_out_rate:") {
                if key.rsplit(':').next().and_then(|d| d.parse::<u64>().ok()).map_or(true, |d| d < today) {
                    self.meta_del(&key);
                }
                continue;
            }
            let expired = if let Some(r) = self.intro_meta_get::<IntroRequestRecord>(&key) {
                r.expires_at_ms <= now
            } else if let Some(r) = self.intro_meta_get::<IntroConsentRecord>(&key) {
                r.expires_at_ms <= now
            } else if let Some(r) = self.intro_meta_get::<IntroIncomingRecord>(&key) {
                r.expires_at_ms <= now
            } else if let Some(r) = self.intro_meta_get::<IntroDropRecord>(&key) {
                r.expires_at_ms <= now
            } else if let Some(r) = self.intro_meta_get::<IntroOutRecord>(&key) {
                r.expires_at_ms <= now
            } else if key.starts_with("intro_declined:") {
                self.meta_str(&key).and_then(|v| v.parse::<u64>().ok()).map_or(false, |t| now.saturating_sub(t) > INTRO_TTL_MS)
            } else {
                false // intro_eph:, intro_rate: live separately
            };
            if expired {
                if let Some(id) = key.strip_prefix("intro_drop:") {
                    self.meta_del(&format!("pk:{}", id));
                    self.meta_del(&format!("pt:{}", id));
                    self.meta_del(&format!("intro_eph:{}", id));
                }
                self.intro_meta_del(&key);
            }
        }
        // Tombstones live 7 days, long enough for a stale sibling copy to
        // arrive and be refused.
        for key in self.intro_meta_keys("intro_deleted:") {
            let stale = self.meta_str(&key).and_then(|v| v.parse::<u64>().ok())
                .map_or(false, |t| now.saturating_sub(t) > 7 * 24 * 60 * 60 * 1000);
            if stale {
                self.meta_del(&key);
            }
        }
    }

    /// Counts this introducer's requests today; false past the daily cap.
    pub(crate) fn intro_rate_allow(&self, introducer_identity_id: &str) -> bool {
        let day = current_time_ms() / (24 * 60 * 60 * 1000);
        let key = format!("intro_rate:{}:{}", introducer_identity_id, day);
        let count = self.meta_str(&key).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if count >= INTRO_MAX_PER_DAY {
            return false;
        }
        self.meta_put(&key, &(count + 1).to_string());
        true
    }

    /// Same daily cap for Introduction packets delivered to B (a separate
    /// counter from the request cap above, so neither flow starves the other):
    /// a known introducer cannot flood this device with pending incoming
    /// introductions, each of which is stored and surfaced to the user.
    pub(crate) fn intro_rate_allow_incoming(&self, introducer_identity_id: &str) -> bool {
        let day = current_time_ms() / (24 * 60 * 60 * 1000);
        let key = format!("intro_rate_in:{}:{}", introducer_identity_id, day);
        let count = self.meta_str(&key).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if count >= INTRO_MAX_PER_DAY {
            return false;
        }
        self.meta_put(&key, &(count + 1).to_string());
        true
    }

    pub(crate) fn sign_intro_input(&self, input: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let own_fp = self.get_active_own_device_fingerprint()?;
        let keys = self.own_device_keys.get(&own_fp).ok_or("Missing own keys")?;
        let sig_ed: Ed25519Signature = keys.sign_sk_ed25519.sign(input);
        let sig_pq: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(input);
        Ok((sig_ed.to_bytes().to_vec(), sig_pq.encode().to_vec()))
    }

    pub(crate) fn verify_intro_with_peer(&self, peer_fp: &str, input: &[u8], sig_ed: &[u8], sig_pq: &[u8]) -> Result<(), String> {
        let record = self.known_remote_devices.get(peer_fp).ok_or("Unknown introducing device")?;
        verify_hybrid_signature(input, sig_ed, sig_pq, record)
    }

    /// Our own reachable onion address (the QR rendezvous form), for `c_reach`.
    pub(crate) fn own_reach(&self) -> Vec<String> {
        self.get_node_address().into_iter().collect()
    }

    fn intro_drop_box_id(drop_secret: &[u8]) -> String {
        use sha3::Digest as _;
        let mut h = sha3::Sha3_256::new();
        h.update(b"typeon-intro-drop-v1");
        h.update(drop_secret);
        format!("mb_{}", &hex::encode(h.finalize())[..32])
    }

    /// Builds the consent for a stored request (C side), registers the drop
    /// box as a first-contact mailbox, signs and sends it to A. Shared by
    /// the user-consent path and the trusted-introducer auto-consent path.
    pub(crate) fn build_and_send_introduction_consent(&mut self, req: &IntroRequestRecord) -> Result<(), String> {
        let now = current_time_ms();
        let my_id = self.my_identity_id().ok_or("No identity")?;
        let mut drop_secret = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut drop_secret);
        let drop_box_id = Self::intro_drop_box_id(&drop_secret);
        let drop_deposit_secret = server_seal::deposit_secret(&drop_secret, &drop_box_id)
            .map_err(|e| e.to_string())?.to_vec();
        let eph = StaticSecret::random();
        let c_eph_x25519_pub = X25519PublicKey::from(&eph).as_bytes().to_vec();
        self.meta_put(&format!("intro_eph:{}", req.intro_id), &hex::encode(eph.to_bytes()));
        let drop = IntroDropRecord {
            intro_id: req.intro_id.clone(),
            b_identity_id: req.b_identity_id.clone(),
            drop_secret: drop_secret.clone(),
            drop_box_id: drop_box_id.clone(),
            drop_deposit_secret: drop_deposit_secret.clone(),
            expires_at_ms: now.saturating_add(INTRO_TTL_MS),
            created_at_ms: now,
        };
        self.intro_meta_put(&format!("intro_drop:{}", req.intro_id), &drop);
        // Registers the drop box with the existing first-contact machinery:
        // `first_contact_secrets` scans `pk:` rows whose `pt:` is < 7 days
        // old, so deleting both rows (prune/consume) deregisters it. The
        // registered secret is the DEPOSIT secret's first half, not the drop
        // secret's: B pairs with `drop_deposit_secret[..16]` as its pairing
        // nonce (`accept_introduction_incoming`), so B deposits its
        // IdentityExchange to the first-contact mailbox derived from that
        // secret and C must fetch from the same mailbox. Registering
        // `drop_secret[..16]` here would derive a different mailbox and the
        // server path would never deliver B's exchange.
        self.put_pairing_secret("pk", &req.intro_id, &drop_deposit_secret[..16]);
        let c_name = self.own_display_name().unwrap_or_default();
        let c_reach = self.own_reach();
        let c_avatar = self.get_own_avatar().filter(|a| a.len() <= MAX_AVATAR_BYTES && !a.is_empty());
        let input = packet::intro_consent_signing_input(
            &req.intro_id, &my_id, &c_name, &c_reach, &drop_box_id, &drop_deposit_secret,
            &c_eph_x25519_pub, c_avatar.as_deref(), req.expires_at_ms as i64,
        );
        let (sig_ed, sig_pq) = self.sign_intro_input(&input)?;
        let content = MessageContent::IntroductionConsent {
            intro_id: req.intro_id.clone(),
            c_identity_id: my_id,
            c_name,
            c_reach,
            drop_box_id,
            drop_deposit_secret,
            c_eph_x25519_pub,
            c_avatar,
            expires_at_ms: req.expires_at_ms as i64,
            sig_ed,
            sig_pq,
        };
        self.send_message_content(req.a_device_fp.clone(), &content, None)
            .map_err(|e| format!("IntroductionConsent could not be sent: {}", e))?;
        self.intro_meta_del(&format!("intro_pending:{}", req.intro_id));
        Ok(())
    }

    /// Signs and sends an IntroductionDecline to `recipient_fp`.
    pub(crate) fn send_introduction_decline(&mut self, intro_id: &str, _recipient_identity_id: &str, recipient_fp: &str) -> Result<(), String> {
        let input = packet::intro_decline_signing_input(intro_id);
        let (sig_ed, sig_pq) = self.sign_intro_input(&input)?;
        let content = MessageContent::IntroductionDecline { intro_id: intro_id.to_string(), sig_ed, sig_pq };
        self.send_message_content(recipient_fp.to_string(), &content, None)
            .map_err(|e| format!("IntroductionDecline could not be sent: {}", e))
            .map(|_| ())
    }

    /// User-consent path (C side, wired by the UI): build and send the
    /// IntroductionConsent for a held request.
    pub(crate) fn accept_introduction(&mut self, intro_id: &str) -> Result<(), String> {
        self.prune_intro_states();
        let req: IntroRequestRecord = self.intro_meta_get(&format!("intro_pending:{}", intro_id))
            .ok_or("No pending introduction request")?;
        if req.expires_at_ms <= current_time_ms() {
            self.intro_meta_del(&format!("intro_pending:{}", intro_id));
            return Err("Introduction request expired".to_string());
        }
        let res = self.build_and_send_introduction_consent(&req);
        if res.is_ok() {
            // Handled: the request leaves the inbox at once instead of
            // lingering (and being re-acceptable) until expiry.
            self.intro_meta_del(&format!("intro_pending:{}", intro_id));
        }
        res
    }

    /// User-decline path (C side): signed IntroductionDecline to A, pending
    /// request dropped. A send failure is logged; the decline is still
    /// recorded locally so the request cannot be accepted later.
    pub(crate) fn decline_introduction(&mut self, intro_id: &str) -> Result<(), String> {
        self.prune_intro_states();
        let req: IntroRequestRecord = self.intro_meta_get(&format!("intro_pending:{}", intro_id))
            .ok_or("No pending introduction request")?;
        self.intro_meta_del(&format!("intro_pending:{}", intro_id));
        if let Err(e) = self.send_introduction_decline(intro_id, &req.a_identity_id, &req.a_device_fp) {
            warn!("IntroductionDecline could not be sent: {}", e);
        }
        Ok(())
    }

    /// A side originator: ask contact device `c_fp` (C) to consent to meet
    /// B. Returns the new intro_id. The UI picks B; `b_reach` is B's onion
    /// address list as this device knows it.
    pub(crate) fn send_introduction_request(&mut self, c_fp: &str, b_identity_id: &str, b_name: &str, b_reach: &[String]) -> Result<String, String> {
        let my_id = self.my_identity_id().ok_or("No identity")?;
        let c_identity_id = self.known_remote_devices.get(c_fp)
            .map(|d| d.identity_id.clone())
            .ok_or("C device not known")?;
        if b_identity_id == c_identity_id {
            return Err("B and C are the same identity".to_string());
        }
        if !is_fingerprint_hex(b_identity_id) || b_identity_id == my_id {
            return Err("Bad B identity".to_string());
        }
        let now = current_time_ms();
        let intro_id = format!("intro-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
        let expires_at_ms = now.saturating_add(INTRO_TTL_MS);
        let day = now / (24 * 60 * 60 * 1000);
        let rate_key = format!("intro_out_rate:{}:{}", c_identity_id, day);
        let rate_count = self.meta_str(&rate_key).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if rate_count >= INTRO_OUT_MAX_PER_DAY {
            return Err("introduction request rate limited for this contact today".to_string());
        }
        let b_name = sanitize_display_name(b_name).unwrap_or_default();
        // No reach list from the UI: fill it from B's known device addresses
        // before signing, so C can dial B. Onion addresses only; a last-seen
        // (clearnet) address is used solely when no onion is known at all.
        let b_reach_owned: Vec<String> = if b_reach.is_empty() {
            let mut reach: Vec<String> = Vec::new();
            for fp in self.active_devices_for_identity(b_identity_id) {
                if let Some(a) = self.device_onion_addr.get(&fp) {
                    if !reach.contains(a) {
                        reach.push(a.clone());
                    }
                }
            }
            if reach.is_empty() {
                for fp in self.active_devices_for_identity(b_identity_id) {
                    if let Some(a) = self.device_last_addr.get(&fp) {
                        if !reach.contains(a) {
                            reach.push(a.clone());
                        }
                    }
                }
            }
            reach.truncate(8);
            reach
        } else {
            b_reach.to_vec()
        };
        let input = packet::intro_request_signing_input(&intro_id, b_identity_id, &b_name, &b_reach_owned, expires_at_ms as i64);
        let (sig_ed, sig_pq) = self.sign_intro_input(&input)?;
        let content = MessageContent::IntroductionRequest {
            intro_id: intro_id.clone(),
            b_identity_id: b_identity_id.to_string(),
            b_name: b_name.clone(),
            b_reach: b_reach_owned,
            expires_at_ms: expires_at_ms as i64,
            sig_ed,
            sig_pq,
        };
        self.send_message_content(c_fp.to_string(), &content, None)
            .map_err(|e| format!("IntroductionRequest could not be sent: {}", e))?;
        self.intro_meta_put(&format!("intro_out:{}", intro_id), &IntroOutRecord {
            intro_id: intro_id.clone(),
            b_name,
            b_identity_id: b_identity_id.to_string(),
            c_identity_id,
            expires_at_ms,
            created_at_ms: now,
            declined_at_ms: 0,
        });
        self.meta_put(&rate_key, &(rate_count + 1).to_string());
        // Local share-contact card in the A<->C conversation (archived only,
        // never sent to C): the UI renders a placeholder until C's consent
        // arrives here, then B's name/photo (see the intro-card marker in
        // ChatActivityHistory). A failure only loses the card, not the share.
        let chat_key = self.canonical_peer_key(c_fp);
        let card = format!("\u{0001}typeon-intro-card:{}", serde_json::json!({
            "intro_id": intro_id, "b_identity_id": b_identity_id, "expires_at_ms": expires_at_ms,
        }));
        if let Err(e) = self.archive_message_exp(
            &chat_key, "sent", card.as_bytes(),
            Some(&format!("introcard:{}", intro_id)), None, None, None, now, None,
        ) {
            warn!("Introduction card could not be archived: {}", e);
        } else {
            self.note_sibling_push(now as i64);
        }
        Ok(intro_id)
    }

    /// A side delivery: forward the stored consent to B as an Introduction.
    /// Sent to every active device of B; the stored consent is consumed.
    pub(crate) fn deliver_introduction_to_b(&mut self, intro_id: &str) -> Result<(), String> {
        self.prune_intro_states();
        let consent: IntroConsentRecord = self.intro_meta_get(&format!("intro_consent:{}", intro_id))
            .ok_or("No pending introduction consent")?;
        if consent.expires_at_ms <= current_time_ms() {
            self.intro_meta_del(&format!("intro_consent:{}", intro_id));
            return Err("Introduction consent expired".to_string());
        }
        let b_identity_id = if consent.b_identity_id.is_empty() {
            self.intro_meta_get::<IntroOutRecord>(&format!("intro_out:{}", intro_id))
                .map(|o| o.b_identity_id)
                .ok_or("B identity unknown for this introduction")?
        } else {
            consent.b_identity_id.clone()
        };
        let devices = self.active_devices_for_identity(&b_identity_id);
        if devices.is_empty() {
            return Err("B has no active device".to_string());
        }
        let introducer_identity_id = self.my_identity_id().ok_or("No identity")?;
        let content = MessageContent::Introduction {
            intro_id: intro_id.to_string(),
            c_identity_id: consent.c_identity_id.clone(),
            c_name: consent.c_name.clone(),
            c_reach: consent.c_reach.clone(),
            drop_box_id: consent.drop_box_id.clone(),
            drop_deposit_secret: consent.drop_deposit_secret.clone(),
            c_eph_x25519_pub: consent.c_eph_x25519_pub.clone(),
            c_avatar: consent.c_avatar.clone(),
            expires_at_ms: consent.expires_at_ms as i64,
            c_sig_ed: consent.sig_ed.clone(),
            c_sig_pq: consent.sig_pq.clone(),
            introducer_identity_id,
        };
        let mut sent = false;
        for fp in &devices {
            match self.send_message_content(fp.clone(), &content, None) {
                Ok(_) => sent = true,
                Err(e) => warn!("Introduction could not be sent to a B device: {}", e),
            }
        }
        if !sent {
            return Err("Introduction could not be sent to B".to_string());
        }
        self.intro_meta_del(&format!("intro_consent:{}", intro_id));
        self.intro_meta_del(&format!("intro_out:{}", intro_id));
        Ok(())
    }

    /// Delivers every stored consent still awaiting forwarding to B (see
    /// `deliver_introduction_to_b`). The consent handler attempts delivery
    /// at receipt; this sweep (once a minute from the poll loop) retries
    /// failures — B had no active device yet, a transient send error — and
    /// forwards consents stored by builds that never delivered them.
    /// Failures keep the record (bounded by the consent's expiry prune).
    pub(crate) fn deliver_pending_introduction_consents(&mut self) {
        let ids: Vec<String> = self.intro_meta_keys("intro_consent:").iter()
            .filter_map(|k| k.strip_prefix("intro_consent:").map(|s| s.to_string()))
            .collect();
        for id in ids {
            if let Err(e) = self.deliver_introduction_to_b(&id) {
                warn!("Stored introduction consent {} not yet delivered to B: {}", crate::log_id(&id), e);
            }
        }
    }

    /// B side accept: pair with C using the drop secret as the pairing
    /// nonce (`pair_with_code` addresses C's primary device, whose
    /// fingerprint is `c_identity_id`, at the first reach address). C
    /// accepts this pairing proof as the introduction possession proof.
    pub(crate) fn accept_introduction_incoming(&mut self, intro_id: &str) -> Result<(), String> {
        self.prune_intro_states();
        let mut rec: IntroIncomingRecord = self.intro_meta_get(&format!("intro_incoming:{}", intro_id))
            .ok_or("No pending incoming introduction")?;
        if rec.expires_at_ms <= current_time_ms() {
            self.intro_meta_del(&format!("intro_incoming:{}", intro_id));
            return Err("Introduction expired".to_string());
        }
        if rec.drop_deposit_secret.len() < 16 {
            return Err("Introduction drop secret too short".to_string());
        }
        let reach0 = rec.c_reach.first().cloned().unwrap_or_default();
        let nonce16: Vec<u8> = rec.drop_deposit_secret[..16].to_vec();
        let had_contact = self.identity_to_contact.contains_key(&rec.c_identity_id);
        self.pair_with_code(rec.c_identity_id.clone(), rec.c_identity_id.clone(), &rec.c_name, &reach0, &nonce16)?;
        // A contact made here rests on the introducer's word (name, photo)
        // until C's consent verifies: marked, so a failed verification
        // removes it (`verify_pending_introductions_for`). A contact that
        // existed before is never marked.
        if !had_contact {
            if let Some(cid) = self.identity_to_contact.get(&rec.c_identity_id).cloned() {
                if let Some(c) = self.contacts.get_mut(&cid) {
                    c.added_via_introduction = true;
                    c.added_via_introduction_id = rec.intro_id.clone();
                }
                if let Some(c) = self.contacts.get(&cid).cloned() {
                    self.persist_contact(&c);
                }
            }
        }
        rec.accepted_at_ms = current_time_ms();
        self.intro_meta_put(&format!("intro_incoming:{}", intro_id), &rec);
        Ok(())
    }

    /// B side decline: local only (no wire variant for B->A refusal; the
    /// IntroductionDecline shape is C->A).
    pub(crate) fn decline_introduction_incoming(&mut self, intro_id: &str) -> bool {
        let existed = self.intro_meta_get::<IntroIncomingRecord>(&format!("intro_incoming:{}", intro_id)).is_some();
        self.intro_meta_del(&format!("intro_incoming:{}", intro_id));
        existed
    }

    /// Pending incoming introductions for UI listing (JSON strings). Accepted
    /// records are excluded: the user already handled them, and the record
    /// only remains for consent verification (`verify_pending_introductions_for`,
    /// which deletes it on either verdict) — listing it again would resurrect
    /// the row the inbox fade just removed.
    pub(crate) fn list_introduction_incoming(&self) -> Vec<String> {
        self.prune_intro_states();
        self.intro_meta_keys("intro_incoming:").iter().filter_map(|k| {
            let r = self.intro_meta_get::<IntroIncomingRecord>(k)?;
            if r.accepted_at_ms > 0 {
                return None;
            }
            Some(serde_json::json!({
                "type": "introduction_incoming", "intro_id": r.intro_id,
                "introducer_identity_id": r.introducer_identity_id,
                "c_name": r.c_name, "c_identity_id": r.c_identity_id,
                "avatar_hex": if r.verified { r.c_avatar.as_ref().map(|a| hex::encode(a)) } else { None },
                "expires_at_ms": r.expires_at_ms, "accepted": r.accepted_at_ms > 0,
                "verified": r.verified,
            }).to_string())
        }).collect()
    }

    /// Sent introductions for UI listing (JSON strings).
    pub(crate) fn list_introduction_outgoing(&self) -> Vec<String> {
        self.prune_intro_states();
        self.intro_meta_keys("intro_out:").iter().filter_map(|k| {
            let r = self.intro_meta_get::<IntroOutRecord>(k)?;
            Some(serde_json::json!({
                "type": "introduction_outgoing", "intro_id": r.intro_id,
                "b_name": r.b_name, "b_identity_id": r.b_identity_id,
                "c_identity_id": r.c_identity_id,
                "declined": r.declined_at_ms > 0, "declined_at_ms": r.declined_at_ms,
                "expires_at_ms": r.expires_at_ms, "created_at_ms": r.created_at_ms,
            }).to_string())
        }).collect()
    }

    /// Number of pending incoming introductions: same source as
    /// `list_introduction_incoming` (prune + unaccepted `intro_incoming:` keys
    /// that deserialize), without serializing any avatar.
    pub(crate) fn count_introduction_incoming(&self) -> usize {
        self.prune_intro_states();
        self.intro_meta_keys("intro_incoming:").iter()
            .filter(|k| self.intro_meta_get::<IntroIncomingRecord>(k.as_str())
                .map_or(false, |r| r.accepted_at_ms == 0))
            .count()
    }

    /// Number of pending C-side introduction requests, for UI badges.
    pub(crate) fn count_introduction_requests(&self) -> usize {
        self.prune_intro_states();
        self.intro_meta_keys("intro_pending:").iter()
            .filter(|k| self.intro_meta_get::<IntroRequestRecord>(k.as_str()).is_some())
            .count()
    }

    /// Pending introduction requests at C (JSON strings) for UI listing.
    pub(crate) fn list_introduction_requests(&self) -> Vec<String> {
        self.prune_intro_states();
        self.intro_meta_keys("intro_pending:").iter().filter_map(|k| {
            let r = self.intro_meta_get::<IntroRequestRecord>(k)?;
            Some(serde_json::json!({
                "type": "introduction_request", "intro_id": r.intro_id,
                "from_identity_id": r.a_identity_id, "b_name": r.b_name,
                "b_identity_id": r.b_identity_id, "expires_at_ms": r.expires_at_ms,
            }).to_string())
        }).collect()
    }

    /// The (intro_id, creation time) of the C-side drop when this exchange's
    /// pairing proof is the introduction possession proof for it. `None`
    /// otherwise.
    pub(crate) fn intro_proof_issued_at(&self, exchange: &IdentityExchange) -> Option<(String, u64)> {
        let now = current_time_ms();
        for k in self.intro_meta_keys("intro_drop:") {
            let Some(r) = self.intro_meta_get::<IntroDropRecord>(&k) else { continue };
            if r.expires_at_ms <= now || r.drop_deposit_secret.len() < 16 {
                continue;
            }
            if r.b_identity_id == exchange.identity_id && ct_eq(&packet::pairing_nonce_proof(&r.drop_deposit_secret[..16], &exchange.device_fingerprint), &exchange.pairing_proof) {
                return Some((r.intro_id, r.created_at_ms));
            }
        }
        None
    }

    /// The 16-byte first-contact nonce `exchange` proved possession of via an
    /// introduction drop (`drop_deposit_secret[..16]`), for storing as this
    /// device's `pk:` secret so our reply reaches B on the same first-contact
    /// mailbox B used. `None` when the proof is not an introduction proof.
    pub(crate) fn intro_deposit_nonce_for(&self, exchange: &IdentityExchange) -> Option<Vec<u8>> {
        let now = current_time_ms();
        for k in self.intro_meta_keys("intro_drop:") {
            let Some(r) = self.intro_meta_get::<IntroDropRecord>(&k) else { continue };
            if r.expires_at_ms <= now || r.drop_deposit_secret.len() < 16 {
                continue;
            }
            if r.b_identity_id == exchange.identity_id && ct_eq(&packet::pairing_nonce_proof(&r.drop_deposit_secret[..16], &exchange.device_fingerprint), &exchange.pairing_proof) {
                return Some(r.drop_deposit_secret[..16].to_vec());
            }
        }
        None
    }

    /// Deregisters the drop box of the introduction this exchange proved.
    fn consume_intro_drop_for(&self, exchange: &IdentityExchange) {
        for k in self.intro_meta_keys("intro_drop:") {
            let Some(r) = self.intro_meta_get::<IntroDropRecord>(&k) else { continue };
            if r.b_identity_id == exchange.identity_id && r.drop_deposit_secret.len() >= 16
                && ct_eq(&packet::pairing_nonce_proof(&r.drop_deposit_secret[..16], &exchange.device_fingerprint), &exchange.pairing_proof)
            {
                // Kept as B's first-contact secret before the drop goes:
                // `process_identity_exchange` looks the nonce up only after
                // this consume, so our reply would miss B's mailbox.
                self.put_pairing_secret("pk", &exchange.device_fingerprint, &r.drop_deposit_secret[..16]);
                self.meta_del(&format!("pk:{}", r.intro_id));
                self.meta_del(&format!("pt:{}", r.intro_id));
                self.meta_del(&format!("intro_eph:{}", r.intro_id));
                self.intro_meta_del(&k);
            }
        }
    }

    /// After C's IdentityExchange lands at B, C's consent signature can be
    /// verified with C's real device keys. Failure is reported, not hidden:
    /// the introduction record is deleted, and a contact marked
    /// `added_via_introduction` is deleted with it (see the Err arm).
    pub(crate) fn verify_pending_introductions_for(&mut self, c_identity_id: &str) {
        for k in self.intro_meta_keys("intro_incoming:") {
            let Some(r) = self.intro_meta_get::<IntroIncomingRecord>(&k) else { continue };
            if r.c_identity_id != c_identity_id || r.verified || r.accepted_at_ms == 0 {
                continue;
            }
            // C may have several known devices and only the one that signed
            // the consent verifies: try every known device of this identity
            // (active or not — the signer may since have been revoked),
            // not an arbitrary first (HashMap order would fail spuriously for
            // a multi-device C, and report a forged introduction).
            let device_fps: Vec<String> = self.known_remote_devices.values()
                .filter(|d| d.identity_id == c_identity_id)
                .map(|d| d.device_fingerprint.clone())
                .collect();
            if device_fps.is_empty() {
                continue;
            }
            let input = packet::intro_consent_signing_input(
                &r.intro_id, &r.c_identity_id, &r.c_name, &r.c_reach, &r.drop_box_id,
                &r.drop_deposit_secret, &r.c_eph_x25519_pub, r.c_avatar.as_deref(), r.expires_at_ms as i64,
            );
            let mut last_err = "no device to verify with".to_string();
            let verdict = device_fps.iter().find_map(|device_fp| {
                match self.verify_intro_with_peer(device_fp, &input, &r.c_sig_ed, &r.c_sig_pq) {
                    Ok(()) => Some(Ok(())),
                    Err(e) => { last_err = e; None }
                }
            }).unwrap_or_else(|| Err(last_err));
            match verdict {
                Ok(()) => {
                    // Consent verified: an intro-created contact for THIS
                    // introduction is no longer intro-suspect (keep its id).
                    let clear: Vec<String> = self.contacts.values()
                        .filter(|c| c.trusted_identity_id == r.c_identity_id && c.added_via_introduction_id == r.intro_id)
                        .map(|c| c.contact_id.clone())
                        .collect();
                    for cid in clear {
                        if let Some(c) = self.contacts.get_mut(&cid) {
                            c.added_via_introduction = false;
                        }
                        if let Some(c) = self.contacts.get(&cid).cloned() {
                            self.persist_contact(&c);
                        }
                    }
                    // Verified: the approval has served its purpose; remove
                    // it from the inbox instead of lingering until expiry.
                    self.intro_meta_del(&k);
                    self.attachment_events.push(serde_json::json!({
                        "type": "introduction_verified", "intro_id": r.intro_id,
                    }).to_string());
                }
                Err(e) => {
                    warn!("Introduction consent signature from {} did not verify: {}", crate::log_id(c_identity_id), e);
                    // Quarantine the record: this intro's name/reach/photo
                    // were never bound to C. The contact is deleted ONLY if
                    // it was marked `added_via_introduction` at creation
                    // (marker-gated deletion): a pre-existing contact is
                    // untouched, so a malicious introducer cannot wipe a
                    // long-standing contact by fabricating a failing
                    // introduction for it.
                    let marked: Vec<String> = self.contacts.values()
                        .filter(|c| c.trusted_identity_id == r.c_identity_id && c.added_via_introduction && c.added_via_introduction_id == r.intro_id)
                        .map(|c| c.contact_id.clone())
                        .collect();
                    for cid in marked {
                        if let Err(e) = self.delete_contact(&cid, false) {
                            warn!("Could not delete intro-created contact {}: {}", crate::log_id(&cid), e);
                        }
                    }
                    self.intro_meta_del(&k);
                    self.attachment_events.push(serde_json::json!({
                        "type": "introduction_failed", "intro_id": r.intro_id,
                    }).to_string());
                }
            }
        }
    }

    /// On app restart, loads the PUBLIC key records of the identity and device stored in the DB into memory. If none exist (first launch), does
    /// nothing and waits for `generate_identity`. Secret keys are NOT loaded here. Kotlin decrypts its Keystore-wrapped `SecretKeyBundle` and sends it
    /// separately through `load_secret_bundle` (app flow: initDatabase, then if an identity exists Kotlin reads and decrypts the blob, then loadSecretBundle).
    pub(crate) fn load_identity_from_db(&mut self) {
        let conn = match &self.db {
            Some(c) => c,
            None => return,
        };
        // a NULL `primary_device` (the column allows it) hid the whole
        // identity and the app offered to create a new one.
        let identity_row: Option<(String, Option<String>)> = conn
            .query_row("SELECT id, primary_device FROM identities ORDER BY rowid DESC LIMIT 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .ok();
        let (identity_id, primary_device) = match identity_row {
            Some(v) => v,
            None => return,
        };

        let mut stmt = match conn.prepare(
            "SELECT device_fingerprint, sign_pk_ed25519, sign_pk_mldsa, kem_pk_x25519, kem_pk_mlkem,
                    device_name, is_active, last_seen
             FROM own_devices WHERE identity_id = ?1"
        ) {
            Ok(s) => s,
            Err(e) => { error!("load_identity_from_db prepare failed: {}", e); return; }
        };

        let rows = stmt.query_map(params![identity_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?, row.get::<_, Vec<u8>>(4)?,
                row.get::<_, String>(5)?, row.get::<_, i32>(6)?, row.get::<_, i64>(7)?,
            ))
        });

        let mut device_infos = Vec::new();

        if let Ok(rows) = rows {
            for row in rows {
                // Logged: if it was the only row the identity looks gone and
                // the app offers to create a new one.
                let row = match row {
                    Ok(r) => r,
                    Err(e) => { error!("Could not read own_devices row: {}", e); continue; }
                };
                let (fp, sign_pk_ed, sign_pk_mldsa, kem_pk_x, kem_pk_mlkem,
                     device_name, is_active, last_seen) = row;

                self.own_devices.insert(fp.clone(), DeviceRecord {
                    device_fingerprint: fp.clone(),
                    identity_id: identity_id.clone(),
                    sign_pubkey_ed25519: sign_pk_ed,
                    sign_pubkey_mldsa: sign_pk_mldsa,
                    kem_pubkey_x25519: kem_pk_x,
                    kem_pubkey_mlkem: kem_pk_mlkem,
                    device_name: device_name.clone(),
                    is_active: is_active != 0,
                    last_seen: last_seen as u64,
                });
                device_infos.push(identity::DeviceInfo {
                    device_fingerprint: fp,
                    device_name,
                    // No `added_at` column in `own_devices`: `last_seen` is the
                    // closest stored time.
                    added_at: last_seen as u64,
                    status: if is_active != 0 { DeviceStatus::Active } else { DeviceStatus::Revoked },
                });
            }
        }

        if !device_infos.is_empty() {
            self.identity = Some(identity::Identity {
                identity_id,
                devices: device_infos,
                primary_device,
            });
            info!("Identity loaded from DB (public keys) — secret keys not loaded yet, waiting for load_secret_bundle");
        }
    }

    // ---------------------------------------------------------------
    // Section 1: identity and device
    // ---------------------------------------------------------------

    /// Creates the identity and the first device. Only PUBLIC keys are written to the DB. Secret keys are returned in a `SecretKeyBundle` (CBOR). Rust never
    /// writes them to disk. The caller (Kotlin, through the JNI export) must encrypt the bundle with the Android Keystore and store it itself (see `KeystoreCrypto.kt`).
    /// `generate_identity` for the frontends. Refuses when it would destroy an identity: with one loaded, the new row replaces it in the DB and the frontend
    /// overwrites the stored secret bundle. Without a DB, the new identity lives in memory only, and its bundle still overwrites the file.
    pub(crate) fn create_identity(&mut self, device_name: String) -> Result<String, String> {
        if self.identity.is_some() {
            return Err("Identity already exists".to_string());
        }
        let row_on_disk = match &self.db {
            None => return Err("DB not open".to_string()),
            Some(c) => c.query_row("SELECT 1 FROM identities LIMIT 1", [], |_| Ok(())).is_ok(),
        };
        // An identity row whose devices did not load: a new identity would
        // wipe it all (`wipe_other_identity`).
        if row_on_disk {
            return Err("Identity already exists".to_string());
        }
        let (id, bundle_bytes) = self.generate_identity(device_name)?;
        // Held until `load_secret_bundle` or a wipe: the frontend reads it
        // (`getPendingSecretBundle`) and may have to read it again if its own
        // write fails.
        zeroize::Zeroize::zeroize(&mut self.pending_secret_bundle);
        self.pending_secret_bundle = Some(bundle_bytes);
        Ok(id)
    }

    pub(crate) fn generate_identity(&mut self, device_name: String) -> Result<(String, Vec<u8>), String> {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut OsRng, &mut *seed);
        let sign_sk_ed25519 = SigningKey::from_bytes(&seed);
        let sign_pk_ed25519 = sign_sk_ed25519.verifying_key();
        // Parameter sets: ML-KEM-1024 and ML-DSA-87 (NIST category 5). See SECURITY.md for key sizes.
        // Keygen runs without parameters through the getrandom feature, which avoids a rand_core version clash (see Cargo.toml).
        let sign_sk_mldsa: MlDsaSigningKey<MlDsa87> = MlDsaGenerate::generate();
        let sign_pk_mldsa = sign_sk_mldsa.verifying_key().clone();
        let kem_sk_x25519 = StaticSecret::random();
        let kem_pk_x25519 = X25519PublicKey::from(&kem_sk_x25519);
        // ML-KEM draws from the system RNG itself (getrandom feature), like ML-DSA above.
        let (kem_sk_mlkem, kem_pk_mlkem) = mlkem_generate();

        let fingerprint_raw = compute_fingerprint(
            sign_pk_ed25519.as_bytes(),
            &sign_pk_mldsa.encode(),
            kem_pk_x25519.as_bytes(),
            &mlkem_ek_to_bytes(&kem_pk_mlkem),
        );
        let fingerprint_hex = hex::encode(&fingerprint_raw);

        // Stage A: identity_id == the first (and only) device's fingerprint.
        let identity_id = fingerprint_hex.clone();
        let device_fingerprint = fingerprint_hex;

        let identity = identity::Identity {
            identity_id: identity_id.clone(),
            devices: vec![identity::DeviceInfo {
                device_fingerprint: device_fingerprint.clone(),
                device_name: device_name.clone(),
                added_at: current_time_ms(),
                status: DeviceStatus::Active,
            }],
            primary_device: Some(device_fingerprint.clone()),
        };

        let record = DeviceRecord {
            device_fingerprint: device_fingerprint.clone(),
            identity_id: identity_id.clone(),
            sign_pubkey_ed25519: sign_pk_ed25519.as_bytes().to_vec(),
            sign_pubkey_mldsa: sign_pk_mldsa.encode().to_vec(),
            kem_pubkey_x25519: kem_pk_x25519.as_bytes().to_vec(),
            kem_pubkey_mlkem: mlkem_ek_to_bytes(&kem_pk_mlkem),
            device_name,
            is_active: true,
            last_seen: current_time_ms(),
        };

        let secret_bundle = SecretKeyBundle {
            device_fingerprint: device_fingerprint.clone(),
            sign_sk_ed25519: sign_sk_ed25519.to_bytes().to_vec(),
            // The ML-DSA "secret key" serialization is a 32-byte seed (`KeyExport::to_bytes`). The same key is regenerated from that seed with
            // `SigningKey::from_seed`, deterministically.
            sign_sk_mldsa: sign_sk_mldsa.to_bytes().to_vec(),
            kem_sk_x25519: kem_sk_x25519.to_bytes().to_vec(),
            // The 64-byte ML-KEM seed (`mlkem_dk_to_bytes`).
            kem_sk_mlkem: mlkem_dk_to_bytes(&kem_sk_mlkem),
        };
        let secret_bundle_bytes = ciborium_bytes(&secret_bundle)?;

        let keys = DeviceKeys {
            sign_sk_ed25519,
            sign_pk_ed25519,
            sign_pk_mldsa,
            sign_sk_mldsa,
            kem_sk_x25519,
            kem_pk_x25519,
            kem_pk_mlkem,
            kem_sk_mlkem,
        };

        self.wipe_other_identity(&identity_id);
        if let Some(conn) = &self.db {
            // One identity per database: a leftover row of an older identity
            // could be the one `load_identity_from_db` picks at the next start.
            let _ = conn.execute("DELETE FROM identities WHERE id != ?1", params![identity_id]);
            conn.execute(
                "INSERT OR REPLACE INTO identities (id, primary_device) VALUES (?1, ?2)",
                params![identity_id, device_fingerprint],
            ).map_err(|e| e.to_string())?;
            // Only PUBLIC keys are written here. Secret keys are never written on this path (see the function docs).
            conn.execute(
                "INSERT OR REPLACE INTO own_devices
                 (device_fingerprint, identity_id, sign_pk_ed25519, sign_pk_mldsa, kem_pk_x25519, kem_pk_mlkem,
                  device_name, is_active, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.device_fingerprint, record.identity_id,
                    record.sign_pubkey_ed25519, record.sign_pubkey_mldsa,
                    record.kem_pubkey_x25519, record.kem_pubkey_mlkem,
                    record.device_name, record.is_active as i32, record.last_seen as i64,
                ],
            ).map_err(|e| e.to_string())?;
        }

        self.identity = Some(identity);
        self.own_devices.insert(device_fingerprint.clone(), record);
        self.own_device_keys.insert(device_fingerprint, keys);

        Ok((identity_id, secret_bundle_bytes))
    }

    /// Loads a `SecretKeyBundle` (CBOR) that Kotlin decrypted with the Keystore into memory. Called on app restart to complete the PUBLIC key records that
    /// `load_identity_from_db` filled in. `load_identity_from_db` must already have filled `own_devices`/`identity`. This function only fills the missing
    /// `own_device_keys` map (the secret keys).
    pub(crate) fn load_secret_bundle(&mut self, bundle_bytes: &[u8]) -> Result<(), String> {
        let bundle: SecretKeyBundle = ciborium::from_reader(bundle_bytes).map_err(|e| e.to_string())?;

        let record = self.own_devices.get(&bundle.device_fingerprint).cloned()
            .ok_or("Unknown device — load_identity_from_db (public key) must run first")?;

        let mut sign_sk_ed_bytes: [u8; 32] = bundle.sign_sk_ed25519.as_slice().try_into().map_err(|_| "Bozuk Ed25519 secret key")?;
        let sign_sk_ed25519 = SigningKey::from_bytes(&sign_sk_ed_bytes);
        zeroize::Zeroize::zeroize(&mut sign_sk_ed_bytes);
        let sign_pk_ed25519 = sign_sk_ed25519.verifying_key();

        // The ML-DSA secret key is stored as a 32-byte seed (see the generate_identity note), and is regenerated deterministically with `from_seed`.
        let sign_sk_mldsa_seed: ml_dsa::Seed = bundle.sign_sk_mldsa.as_slice().try_into().map_err(|_| "Bozuk ML-DSA secret key")?;
        let sign_sk_mldsa = MlDsaSigningKey::<MlDsa87>::from_seed(&sign_sk_mldsa_seed);
        let sign_pk_mldsa_encoded: EncodedVerifyingKey<MlDsa87> = record.sign_pubkey_mldsa.as_slice().try_into().map_err(|_| "Invalid ML-DSA public key (corrupt)")?;
        let sign_pk_mldsa = MlDsaVerifyingKey::<MlDsa87>::decode(&sign_pk_mldsa_encoded);

        let mut kem_sk_x_bytes: [u8; 32] = bundle.kem_sk_x25519.as_slice().try_into().map_err(|_| "Bozuk X25519 secret key")?;
        let kem_sk_x25519 = StaticSecret::from(kem_sk_x_bytes);
        zeroize::Zeroize::zeroize(&mut kem_sk_x_bytes);
        let kem_pk_x25519 = X25519PublicKey::from(&kem_sk_x25519);

        let kem_sk_mlkem = mlkem_dk_from_bytes(&bundle.kem_sk_mlkem).map_err(|_| "Bad Kyber secret key")?;
        let kem_pk_mlkem = kyber_pubkey_from_bytes(&record.kem_pubkey_mlkem).map_err(|_| "Bad Kyber public key")?;

        // The secrets must be the ones behind the stored public keys (the
        // fingerprint peers trust). A bundle of another device would sign and
        // decrypt with keys nobody can verify.
        if sign_pk_ed25519.as_bytes().to_vec() != record.sign_pubkey_ed25519
            || sign_sk_mldsa.verifying_key().encode().to_vec() != record.sign_pubkey_mldsa
            || kem_pk_x25519.as_bytes().to_vec() != record.kem_pubkey_x25519
            || mlkem_ek_to_bytes(kem_sk_mlkem.encapsulation_key()) != record.kem_pubkey_mlkem
        {
            return Err("Secret key bundle does not match this device's stored public keys".to_string());
        }

        self.own_device_keys.insert(bundle.device_fingerprint.clone(), DeviceKeys {
            sign_sk_ed25519,
            sign_pk_ed25519,
            sign_pk_mldsa,
            sign_sk_mldsa,
            kem_sk_x25519,
            kem_pk_x25519,
            kem_pk_mlkem,
            kem_sk_mlkem,
        });
        Ok(())
    }

    /// Cryptographic lock (JNI `lockVault`, driven by Kotlin `Vault.close`):
    /// zeroizes and drops every secret `load_secret_bundle` installed — the
    /// loaded `DeviceKeys` in `own_device_keys` (dropped here; they zeroize
    /// on Drop) and the transient `pending_secret_bundle` — plus this
    /// device's prekey secret halves (`own_prekeys`, reloaded lazily by
    /// `current_own_prekey` after the next unlock). The DB connection,
    /// ratchet sessions and the separately loaded storage keys
    /// (`history_key`, `skipped_key_encryption_key`, `archive_root_key`) are
    /// NOT touched: none of them is derived from the bundle, so they are not
    /// what this lock controls. Reload after unlock needs no flag reset:
    /// `load_secret_bundle` has no already-loaded guard and overwrites the
    /// `own_device_keys` entry. Returns true when the core now holds no
    /// device secrets.
    pub(crate) fn lock_secrets(&mut self) -> bool {
        self.own_device_keys.clear();
        self.own_prekeys.clear();
        self.own_prekeys_loaded = false;
        zeroize::Zeroize::zeroize(&mut self.pending_secret_bundle);
        self.pending_secret_bundle = None;
        self.is_locked()
    }

    /// True while no device secret keys are loaded: a fresh install, or
    /// after `lock_secrets`.
    pub(crate) fn is_locked(&self) -> bool {
        self.own_device_keys.is_empty() && self.pending_secret_bundle.is_none()
    }

    pub(crate) fn get_active_own_device_fingerprint(&self) -> Result<String, String> {
        let identity_id = self.identity.as_ref().ok_or("No identity yet")?.identity_id.clone();
        // The device returned must be THIS physical device (the one whose secret keys we hold). On the primary, `own_devices` may also contain
        // the sibling (secondary) device's PUBLIC record. We have no secret for it and cannot sign with it, so membership in `own_device_keys` is REQUIRED.
        self.own_devices
            .iter()
            .find(|(fp, d)| d.identity_id == identity_id && d.is_active && self.own_device_keys.contains_key(*fp))
            .map(|(fp, _)| fp.clone())
            .ok_or_else(|| "No active own device".to_string())
    }

    /// Base32 contact code, shown in the UI.
    pub(crate) fn identity_code(&self) -> Result<String, String> {
        let id = self.identity.as_ref().ok_or("No identity yet")?;
        identity::format_identity_code(&id.identity_id)
    }

    pub(crate) fn identity_short_code(&self) -> Result<String, String> {
        let id = self.identity.as_ref().ok_or("No identity yet")?;
        let raw = hex::decode(&id.identity_id).map_err(|_| "Bad identity_id")?;
        Ok(identity::format_short_code(&raw))
    }

    /// The raw `identity_id`, for replies. In group replies, Kotlin needs it to decide whether to show "You" or a member's name when the replied-to
    /// message is not yet loaded on this device. Unlike `identity_code` / `identity_short_code`, this returns the UNFORMATTED raw hex `identity_id`
    /// (not Base32 or a short code). It has the same format as the `sender_identity_id` / `reply_to_sender_identity_id` fields in group message events,
    /// so they can be compared directly.
    pub(crate) fn own_identity_id(&self) -> Result<String, String> {
        Ok(self.identity.as_ref().ok_or("No identity yet")?.identity_id.clone())
    }

    // ---------------------------------------------------------------
    // Sections 1.3/1.4: QR and manual pairing
    // ---------------------------------------------------------------

    /// Produces our own QR packet. `rendezvous_node` is the node address the caller passes in. The scanner dials it first.
    pub(crate) fn generate_qr_packet(&mut self, rendezvous_node: String) -> Result<Vec<u8>, String> {
        let own_fp = self.get_active_own_device_fingerprint()?;
        let identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        let device_name = self.own_devices.get(&own_fp).map(|d| d.device_name.clone()).unwrap_or_default();
        let nonce = self.issue_pairing_nonce()?;
        // The mailbox made from this nonce is registered now, not at the
        // next sweep: the scanner's first packet goes to it.
        self.server_sweep_at = 0;
        let packet = QrPacket {
            version: QrPacket::CURRENT_VERSION,
            device_name,
            identity_id,
            device_fingerprint: own_fp,
            rendezvous_node,
            pairing_nonce: nonce,
        };
        packet.to_cbor()
    }

    /// Produces the `identity_id|device_fingerprint|pairing_nonce|device_name|rendezvous_node` format that `process_manual_entry` expects, in ONE place. Kotlin
    /// does not join strings by hand (this guards against format drift: the parser and the producer share the format in Rust). The "Copy my code" button in the
    /// UI copies it to the clipboard, and the other side pastes it into the "Manual add" dialog. This is for cases where QR cannot be scanned (e.g. the two
    /// screens are not physically side by side).
    pub(crate) fn generate_manual_add_code(&mut self, rendezvous_node: &str) -> Result<String, String> {
        let own_fp = self.get_active_own_device_fingerprint()?;
        let identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        let device_name = self.own_devices.get(&own_fp).map(|d| d.device_name.clone()).unwrap_or_default();
        let nonce = hex::encode(self.issue_pairing_nonce()?);
        self.server_sweep_at = 0;
        Ok(format!("{}|{}|{}|{}|{}", identity_id, own_fp, nonce, device_name, rendezvous_node))
    }

    pub(crate) fn meta_str(&self, k: &str) -> Option<String> {
        self.db.as_ref()?.query_row("SELECT v FROM app_meta WHERE k = ?1", params![k], |r| r.get::<_, String>(0)).ok()
    }

    /// The nonces of the pairing codes this device produced that are still
    /// valid, with their expiry, oldest first. On disk, so a process restart
    /// keeps them.
    pub(crate) fn pairing_nonces(&self) -> Vec<(Vec<u8>, u64)> {
        self.pairing_nonce_entries().into_iter().map(|(n, until, _)| (n, until)).collect()
    }

    /// `pairing_nonces` with the identity each code already made a contact
    /// of ("nonce:until[:identity]").
    pub(crate) fn pairing_nonce_entries(&self) -> Vec<(Vec<u8>, u64, Option<String>)> {
        let now = current_time_ms();
        self.meta_str("pairing_nonces").unwrap_or_default()
            .split(',')
            .filter_map(|entry| {
                let mut it = entry.splitn(3, ':');
                let nonce = hex::decode(it.next()?).ok()?;
                let until = it.next()?.parse::<u64>().ok()?;
                Some((nonce, until, it.next().filter(|id| !id.is_empty()).map(str::to_string)))
            })
            .filter(|(_, until, _)| *until > now)
            .collect()
    }

    fn save_pairing_nonces(&self, all: &[(Vec<u8>, u64, Option<String>)]) -> Result<(), String> {
        let v: Vec<String> = all.iter().map(|(n, until, owner)| match owner {
            Some(id) => format!("{}:{}:{}", hex::encode(n), until, id),
            None => format!("{}:{}", hex::encode(n), until),
        }).collect();
        let conn = self.db.as_ref().ok_or("DB not open, could not generate pairing code")?;
        conn.execute("INSERT OR REPLACE INTO app_meta (k, v) VALUES (?1, ?2)", params!["pairing_nonces", v.join(",")])
            .map_err(|e| format!("Could not save pairing code: {}", e))?;
        bump_first_contact_gen("pairing_nonces");
        Ok(())
    }

    /// A code makes a contact of one identity only: a photo of it taken by
    /// someone else no longer adds that person silently.
    pub(crate) fn bind_pairing_nonce(&self, nonce: &[u8], identity_id: &str) {
        let mut all = self.pairing_nonce_entries();
        let Some(e) = all.iter_mut().find(|(n, _, owner)| n.as_slice() == nonce && owner.is_none()) else { return };
        e.2 = Some(identity_id.to_string());
        // Rotate after the successful bind: the code has made its one
        // contact, so it stops being a bearer token for the rest of the
        // window. Only a short grace remains, for the bound identity's
        // other devices' first exchanges to arrive; afterwards the
        // `pk:` secret keeps their mailbox (see `first_contact_secrets`).
        let grace_until = current_time_ms().saturating_add(PAIRING_NONCE_REUSE_MS);
        if e.1 > grace_until { e.1 = grace_until; }
        if let Err(e) = self.save_pairing_nonces(&all) {
            warn!("Pairing code could not be bound: {}", e);
        }
    }

    /// The nonce for a pairing code shown now. Each one is valid for
    /// `PAIRING_WINDOW_MS` and makes a contact of the first identity that
    /// reads it (`bind_pairing_nonce`); at most `MAX_UNUSED_PAIRING_NONCES`
    /// unused ones are valid at a time.
    /// Err when the nonce is not on disk: a code whose proof can never
    /// verify must not be shown.
    pub(crate) fn issue_pairing_nonce(&self) -> Result<Vec<u8>, String> {
        let now = current_time_ms();
        let mut all = self.pairing_nonce_entries();
        if let Some((nonce, until, None)) = all.last() {
            if until.saturating_add(PAIRING_NONCE_REUSE_MS) > now.saturating_add(PAIRING_WINDOW_MS) {
                return Ok(nonce.clone());
            }
        }
        use rand::RngCore;
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        all.push((nonce.to_vec(), now + PAIRING_WINDOW_MS, None));
        let unused = all.iter().filter(|(_, _, owner)| owner.is_none()).count();
        let mut drop = unused.saturating_sub(MAX_UNUSED_PAIRING_NONCES);
        all.retain(|(_, _, owner)| !(owner.is_none() && drop > 0 && { drop -= 1; true }));
        self.save_pairing_nonces(&all)?;
        Ok(nonce.to_vec())
    }

    /// Some when the sender read a code this device shows: `pairing_proof` is
    /// made from a nonce this device issued, that is still valid and that no
    /// other identity used. The value is the time the proving code was issued
    /// (ms): a contact deleted here comes back only through a code issued
    /// after the deletion. A link code counts as issued at 0.
    pub(crate) fn pairing_proof_issued_at(&self, exchange: &IdentityExchange) -> Option<u64> {
        let made_from = |nonce: &[u8]| ct_eq(&packet::pairing_nonce_proof(nonce, &exchange.device_fingerprint), &exchange.pairing_proof);
        // The link code makes a contact only of the first device to read it,
        // on a device with no contacts yet (the only kind a grant can move,
        // `adopt_device_link`). Anyone else who saw that code does not
        // become a contact of an identity in use.
        if self.contacts.is_empty() && self.link_proof_valid(exchange) {
            return Some(0);
        }
        self.pairing_nonce_entries().iter()
            .filter(|(nonce, _, owner)| owner.as_deref().map_or(true, |o| o == exchange.identity_id) && made_from(nonce))
            .map(|(_, until, _)| until.saturating_sub(PAIRING_WINDOW_MS))
            .max()
    }

    /// As `pairing_proof_issued_at`, for the link code this device shows now.
    pub(crate) fn link_proof_valid(&self, exchange: &IdentityExchange) -> bool {
        self.link_request_nonce.len() == 16
            && self.link_request_open_until > current_time_ms()
            && ct_eq(&packet::pairing_nonce_proof(&self.link_request_nonce, &exchange.device_fingerprint), &exchange.pairing_proof)
    }

    /// The nonces kept for the first-contact mailbox of `fp`: of the code we
    /// read from it (`pn:`), then of the code of ours it read (`pk:`).
    pub(crate) fn stored_pairing_secrets(&self, fp: &str) -> Vec<Vec<u8>> {
        ["pn", "pk"].iter()
            .filter_map(|kind| self.meta_str(&format!("{}:{}", kind, fp)))
            .filter_map(|v| hex::decode(v).ok())
            .filter(|s| s.len() == 16)
            .collect()
    }

    /// Every secret a first-contact mailbox of this device is derived from (`server_seal::first_contact_mailbox_id`): the codes it shows now (pairing, link),
    /// and the code behind each device it paired with, in either direction. A stranger holds none of them.
    /// ponytail: two range scans of `app_meta` per server sweep and fetch. Keep the list in memory if that shows up.
    ///
    /// Only for devices still waiting for a first handshake: one of the identity's devices has no session, or the code is less than 7 days old. The server
    /// refuses a whole `Register`/`Fetch` above 512 ids.
    pub(crate) fn first_contact_secrets(&self) -> Vec<Vec<u8>> {
        // It runs on every server sweep and fetch, and costs two meta range scans plus a device scan per row and per group member. It is computed again when
        // what it reads changes: sessions, devices, groups, the link, the stored secrets (`meta_put`/`meta_del` of `pn:`/`pk:`/`pt:` bump
        // `first_contact_gen`), and every hour for the 7-day windows.
        // ponytail: counts, not contents, for devices. A device swapped for another within the hour is seen at the next hour.
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        let mut sessions: u64 = 0;
        for fp in self.ratchets.keys() {
            let mut fh = std::collections::hash_map::DefaultHasher::new();
            fp.hash(&mut fh);
            sessions ^= fh.finish();
        }
        sessions.hash(&mut h);
        self.known_remote_devices.values().filter(|d| d.is_active).count().hash(&mut h);
        self.own_devices.values().filter(|d| d.is_active).count().hash(&mut h);
        let mut groups: u64 = 0;
        for g in self.groups.values() {
            let mut gh = std::collections::hash_map::DefaultHasher::new();
            (&g.group_id, g.version, g.members.len()).hash(&mut gh);
            groups ^= gh.finish();
        }
        groups.hash(&mut h);
        (&self.link_request_nonce, &self.pending_link_nonce, self.pending_link_started_at).hash(&mut h);
        (FIRST_CONTACT_GEN.load(std::sync::atomic::Ordering::Relaxed), current_time_ms() / (60 * 60 * 1000)).hash(&mut h);
        let key = h.finish();
        if let Some((k, v)) = self.first_contact_cache.borrow().as_ref() {
            if *k == key {
                return v.clone();
            }
        }
        let out = self.first_contact_secrets_uncached();
        *self.first_contact_cache.borrow_mut() = Some((key, out.clone()));
        out
    }

    pub(crate) fn first_contact_secrets_uncached(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self.pairing_nonces().into_iter().map(|(n, _)| n).collect();
        // One secret per group I am in, while a member device of it has no session with me. Leaving the group drops its mailbox.
        let me = self.my_identity_id().unwrap_or_default();
        let mut gids: Vec<&Group> = self.groups.values()
            .filter(|g| g.other_members(&me).iter().any(|m| {
                let devices = self.active_devices_for_identity(m);
                devices.is_empty() || devices.iter().any(|fp| !self.ratchets.contains_key(fp))
            }))
            .collect();
        gids.sort_by(|a, b| a.group_id.cmp(&b.group_id));
        out.extend(gids.into_iter().map(|g| self.own_group_contact_secret(&g.group_id)));
        // Only while the link code is open: past `link_request_open_until`
        // the secret proves nothing (`link_proof_valid`) and registering
        // its mailbox keeps a dead bearer secret alive on the server.
        if self.link_request_open_until > current_time_ms() {
            out.push(self.link_request_nonce.clone());
        }
        // Past the link horizon the link is dead; its `pn:` row below keeps
        // the mailbox as long as a paired code would.
        if current_time_ms().saturating_sub(self.pending_link_started_at) <= PENDING_LINK_RETRY_HORIZON_MS {
            out.push(self.pending_link_nonce.clone());
        }
        if let Some(conn) = &self.db {
            if let Ok(mut st) = conn.prepare("SELECT k, v FROM app_meta WHERE (k >= 'pn:' AND k < 'pn;') OR (k >= 'pk:' AND k < 'pk;')") {
                if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                    out.extend(rows.flatten().filter(|(k, _)| self.awaits_first_contact(&k[3..])).filter_map(|(_, v)| hex::decode(v).ok()));
                }
            }
        }
        out.retain(|s| s.len() == 16);
        out.sort();
        out.dedup();
        out
    }

    /// Stores a first-contact secret of `fp` (`pn`/`pk`, see
    /// `first_contact_secrets`) with the time it was made.
    pub(crate) fn put_pairing_secret(&self, kind: &str, fp: &str, nonce: &[u8]) {
        self.meta_put(&format!("{}:{}", kind, fp), &hex::encode(nonce));
        self.meta_put(&format!("pt:{}", fp), &current_time_ms().to_string());
    }

    /// `first_contact_secrets` keeps the mailbox of `fp`: paired in the last
    /// 7 days, or a device of its identity has no session yet.
    pub(crate) fn awaits_first_contact(&self, fp: &str) -> bool {
        const RECENT_MS: u64 = 7 * 24 * 60 * 60 * 1000;
        let paired_at = self.meta_str(&format!("pt:{}", fp)).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if current_time_ms().saturating_sub(paired_at) < RECENT_MS {
            return true;
        }
        let own_fp = self.own_mailbox_topic_fp.as_deref();
        // A code whose pairing never completed: only its first 7 days.
        let Some(identity) = self.known_remote_devices.get(fp).or_else(|| self.own_devices.get(fp)).map(|d| &d.identity_id) else {
            return false;
        };
        self.known_remote_devices.values().chain(self.own_devices.values())
            .filter(|d| d.is_active && &d.identity_id == identity && Some(d.device_fingerprint.as_str()) != own_fp)
            .any(|d| !self.ratchets.contains_key(&d.device_fingerprint))
    }

    /// The secret of `target_fp`'s first-contact mailbox that this device
    /// holds: from the code between the two devices, else from the code
    /// between us and another device of the target's identity (a sibling
    /// sync gives every device of an identity those, see
    /// `SyncedDevice.mailbox_secrets`). `None`: no server path to the device
    /// until a session exists.
    pub(crate) fn first_contact_secret_for(&self, target_fp: &str) -> Option<Vec<u8>> {
        if self.pending_link_target.as_deref() == Some(target_fp) && self.pending_link_nonce.len() == 16 {
            return Some(self.pending_link_nonce.clone());
        }
        if let Some(s) = self.stored_pairing_secrets(target_fp).into_iter().next() {
            return Some(s);
        }
        let identity = &self.known_remote_devices.get(target_fp)?.identity_id;
        let mut others: Vec<&String> = self.known_remote_devices.values()
            .filter(|d| &d.identity_id == identity && d.device_fingerprint != target_fp)
            .map(|d| &d.device_fingerprint)
            .collect();
        others.sort();
        others.into_iter().find_map(|fp| self.stored_pairing_secrets(fp).into_iter().next())
            .or_else(|| {
                // The target's secret for a group we are both in.
                let mut gids: Vec<&Group> = self.groups.values().filter(|g| g.is_member(identity)).collect();
                gids.sort_by(|a, b| a.group_id.cmp(&b.group_id));
                gids.into_iter().find_map(|g| self.member_group_secret(target_fp, &g.group_id))
            })
    }

    /// The group first-contact secret `fp` gave for `group_id` (via the
    /// founder, see `GroupMemberDevice.first_contact_secret`).
    pub(crate) fn member_group_secret(&self, fp: &str, group_id: &str) -> Option<Vec<u8>> {
        self.meta_str(&format!("gf:{}:{}", fp, group_id)).and_then(|v| hex::decode(v).ok()).filter(|s| s.len() == 16)
    }

    /// Gives the founder device that sent a group update our group
    /// first-contact secret, once (see `GroupMemberDevice.first_contact_secret`).
    /// Again whenever the founder's update lists this device without it (the
    /// founder lost it); once per founder device when it lists another
    /// device of ours.
    pub(crate) fn give_founder_contact_secret(&mut self, update: &GroupUpdate, sender_identity_id: &str, peer_fp: &str) {
        let Some(g) = self.groups.get(&update.group_id) else { return };
        if g.founder_identity_id != sender_identity_id || self.my_identity_id().as_deref() == Some(sender_identity_id) {
            return;
        }
        let secret = self.own_group_contact_secret(&update.group_id);
        let sent = format!("gfs:{}:{}", peer_fp, update.group_id);
        let listed = update.member_devices.iter()
            .find(|d| Some(&d.device_fingerprint) == self.own_mailbox_topic_fp.as_ref())
            .map(|d| d.first_contact_secret == secret);
        if listed == Some(true) || (listed.is_none() && self.meta_str(&sent).is_some()) {
            return;
        }
        if secret.len() == 16 && self.send_message_content(peer_fp.to_string(), &MessageContent::FirstContactSecret { secret, group_id: update.group_id.clone() }, None).is_ok() {
            self.meta_put(&sent, "1");
        }
    }

    /// This device's first-contact secret for one group (see `GroupMemberDevice.first_contact_secret`), derived from a device master made on first use. Per
    /// group, so a member of one group cannot reach the mailbox of another, and the mailbox is registered only while the group is here.
    pub(crate) fn own_group_contact_secret(&self, group_id: &str) -> Vec<u8> {
        let master = match self.meta_str("own_gfc").and_then(|v| hex::decode(v).ok()).filter(|s| s.len() == 16) {
            Some(m) => m,
            None if self.db.is_none() => return Vec::new(),
            None => {
                let mut m = vec![0u8; 16];
                rand::RngCore::fill_bytes(&mut OsRng, &mut m);
                // OR IGNORE + read back: a failed read must not replace the
                // stored master, and an unsaved one must not be handed out
                // (each call would make another).
                let saved = self.db.as_ref().map_or(false, |c| {
                    c.execute("INSERT OR IGNORE INTO app_meta (k, v) VALUES ('own_gfc', ?1)", params![hex::encode(&m)]).is_ok()
                });
                bump_first_contact_gen("own_gfc");
                match saved.then(|| self.meta_str("own_gfc")).flatten().and_then(|v| hex::decode(v).ok()).filter(|s| s.len() == 16) {
                    Some(m) => m,
                    None => return Vec::new(),
                }
            }
        };
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(b"typeon-group-first-contact-v1");
        h.update(&master);
        h.update(group_id.as_bytes());
        h.finalize()[..16].to_vec()
    }

    /// The signed revokes of my own identity, oldest first (see `IdentityExchange.revokes`; a device linked later gets them in `SyncPayload.own_revokes`).
    pub(crate) fn own_revokes(&self) -> Vec<DeviceRevoke> {
        self.db.as_ref()
            .and_then(|conn| conn.query_row("SELECT v FROM app_meta WHERE k = 'own_revokes'", [], |r| r.get::<_, String>(0)).ok())
            .and_then(|v| hex::decode(v).ok())
            .and_then(|b| ciborium::from_reader(b.as_slice()).ok())
            .unwrap_or_default()
    }

    /// The revokes a packet carries: the newest `REVOKES_PER_PACKET`, plus `target`'s own revoke when it is older (a revoked
    /// sibling must see the one that wipes it). The full list stays in `own_revokes`, so this device's bans are permanent, and a
    /// contact keeps every revoke it has seen (`owner_revoked`). Only a contact that missed more than this many revokes in a row
    /// can miss an old one.
    pub(crate) fn own_revokes_to_send(&self, target: Option<&str>) -> Vec<DeviceRevoke> {
        newest_plus_target(self.own_revokes(), REVOKES_PER_PACKET, |r| Some(r.revoked_device_fingerprint.as_str()) == target)
    }

    pub(crate) fn remember_own_revoke(&self, revoke: &DeviceRevoke) {
        let mut all = self.own_revokes();
        if all.iter().any(|r| r.revoked_device_fingerprint == revoke.revoked_device_fingerprint) {
            return;
        }
        // Every revoke is kept: a DeviceAdd has no expiry, so a contact that never saw the revoke would take the device back.
        // Packets carry only the newest ones (`own_revokes_to_send`): each is about 4.7 KB, and all of them would pass
        // `MAX_ENVELOPE_BYTES` near 200.
        all.push(revoke.clone());
        if let Ok(bytes) = ciborium_bytes(&all) {
            self.meta_put("own_revokes", &hex::encode(bytes));
        }
        // See `touch_device_seen`: contact devices not seen since get the revokes again.
        self.meta_put("own_revoke_at", &current_time_ms().to_string());
    }

    /// The contact revoked this device with a signed notice (see
    /// `KnownDevice.owner_revoked`).
    /// A device of mine that I revoked and that still sends: the one notice
    /// of `revoke_own_linked_device` did not reach it (the revoking device
    /// died right after, or the device was away). Its session is gone, so
    /// the revoke goes back in our IdentityExchange, which needs none; the
    /// device wipes itself on it. At most once per 10 min per device.
    /// `source`: the connection the packet came in on. The revoke dropped the device's address and PeerId,
    /// so without it the answer had no route: the device kept dialing us forever and never learned it was
    /// revoked (each connection closed after 2 min as an unknown peer).
    pub(crate) fn answer_revoked_sibling(&mut self, fp: &str, source: Option<PeerId>) {
        let now = current_time_ms();
        // Its own key: the plain one is set by any IdentityExchange reply,
        // the one of the link a few minutes earlier too.
        let key = format!("revoked:{fp}");
        if self.last_identity_exchange_reply.get(&key).map_or(false, |&t| now < t + 10 * 60_000) {
            return;
        }
        if !self.own_revokes().iter().any(|r| r.revoked_device_fingerprint == fp) {
            return;
        }
        info!("Revoked sibling device still sending, forwarding revocation again: {}", crate::log_id(fp));
        // Reply route only (`direct_peer_for`, IdentityExchange): nothing binds the PeerId to the device. The header is
        // unproven, but the reply is our public IdentityExchange and its signed revokes, nothing a stranger can use.
        if let Some(pid) = source.filter(|p| !self.is_server_peer(p) && self.swarm.as_ref().map_or(false, |s| s.is_connected(p))) {
            self.pairing_reply_peer.insert(fp.to_string(), pid);
        }
        match self.send_identity_exchange_fresh(fp) {
            Ok(()) => { self.last_identity_exchange_reply.insert(key, now); }
            Err(e) => warn!("Could not forward revocation: {}", e),
        }
    }

    pub(crate) fn owner_revoked(&self, identity_id: &str, device_fingerprint: &str) -> bool {
        self.identity_to_contact.get(identity_id)
            .and_then(|cid| self.contacts.get(cid))
            .and_then(|c| c.find_device(device_fingerprint))
            .map_or(false, |d| d.owner_revoked)
            // a non-contact identity's (group member's) revoke.
            || self.non_contact_revoke(identity_id, device_fingerprint).is_some()
            // A device of my own identity that I revoked: siblings that never
            // held its record have only `own_revokes` to go by. A device
            // linked again since is an active record and is not refused.
            || (self.my_identity_id().as_deref() == Some(identity_id)
                && !self.known_remote_devices.get(device_fingerprint).map_or(false, |d| d.is_active)
                && self.own_revokes().iter().any(|r| r.revoked_device_fingerprint == device_fingerprint))
    }

    /// A non-contact identity's revoke of `device_fingerprint` (`orv:<identity>:<fp>`
    /// row): `Some` if there is one, with when we applied it.
    pub(crate) fn non_contact_revoke(&self, identity_id: &str, device_fingerprint: &str) -> Option<Option<u64>> {
        let v = self.meta_str(&format!("orv:{}:{}", identity_id, device_fingerprint))?;
        Some(v.parse().ok())
    }

    /// Processes a scanned QR (or the same-format text typed in by hand). It records the contact as TOFU, adds the rendezvous node to the swarm as a
    /// known address, and sends our own `IdentityExchange` packet. The other side's real public keys are downloaded once connected and compared with
    /// this fingerprint.
    /// Returns on success: `(identity_id, device_fingerprint, device_name)`. Pairing usually takes LONG (the real dial, Noise and IdentityExchange handshake
    /// finish in the background AFTER this function returns; see the notes below). The caller (Kotlin) uses this triple to send the user straight to the new
    /// contact's chat screen. That screen already has a "Connecting..." indicator that checks `hasActiveSession`/`isPeerConnected` (see ChatActivity
    /// `sessionPollRunnable`/`layoutConnecting`). That is the most natural way to show that pairing is still in progress, with no separate screen.
    /// `device_fingerprint` comes straight from the QR/manual DATA here. It does NOT wait for `active_devices_for_identity`/`known_remote_devices`,
    /// which only fill in once the real IdentityExchange completes (that would leave them empty for the whole "pairing in progress" period).
    pub(crate) fn process_qr_packet(&mut self, cbor_data: &[u8]) -> Result<(String, String, String), String> {
        let packet = QrPacket::from_cbor(cbor_data)?;
        self.pair_with_code(packet.identity_id, packet.device_fingerprint, &packet.device_name, &packet.rendezvous_node, &packet.pairing_nonce)
    }

    /// what a scanned contact code names, for the confirm step before
    /// `process_qr_packet`. The same checks as `pair_with_code` and
    /// `register_contact_from_pairing`; changes nothing, no network.
    /// `short_code` is the one the peer's own main screen shows, `safety_code`
    /// the one `contact_safety_code` shows after pairing.
    pub(crate) fn peek_qr_packet(&self, cbor_data: &[u8]) -> Result<serde_json::Value, String> {
        let packet = QrPacket::from_cbor(cbor_data)?;
        if packet.pairing_nonce.len() != 16 {
            return Err("Invalid contact code (nonce)".to_string());
        }
        if !is_fingerprint_hex(&packet.identity_id) || !is_fingerprint_hex(&packet.device_fingerprint) {
            return Err("Invalid contact code".to_string());
        }
        if self.my_identity_id().as_deref() == Some(packet.identity_id.as_str()) || self.own_devices.contains_key(&packet.device_fingerprint) {
            return Err("You cannot add your own code as a contact".to_string());
        }
        let short = |id: &str| hex::decode(id).map(|raw| identity::format_short_code(&raw)).unwrap_or_default();
        // the name in a code is the code author's choice; for an
        // existing contact show the stored name and say so.
        let known = self.identity_to_contact.get(&packet.identity_id).and_then(|c| self.contacts.get(c));
        Ok(serde_json::json!({
            "name": known.map(|c| c.display_name.clone())
                .unwrap_or_else(|| sanitize_display_name(&packet.device_name).unwrap_or_default()),
            "known_contact": known.is_some(),
            "short_code": short(&packet.identity_id),
            "safety_code": short(&packet.device_fingerprint),
            "identity_id": packet.identity_id,
            "device_fingerprint": packet.device_fingerprint,
        }))
    }

    /// Shared tail of `process_qr_packet` and `process_manual_entry`: the
    /// user scanned or typed a peer's code.
    ///
    /// The contact is registered first and the function returns without
    /// waiting for the network: dial, Noise and the IdentityExchange round
    /// finish in the background, and the chat screen shows "connecting".
    pub(crate) fn pair_with_code(&mut self, identity_id: String, device_fingerprint: String, device_name: &str, rendezvous_node: &str, nonce: &[u8]) -> Result<(String, String, String), String> {
        if nonce.len() != 16 {
            return Err("Invalid contact code (nonce)".to_string());
        }
        // Peer-chosen text: it is returned to the UI as the chat title.
        let device_name = sanitize_display_name(device_name).unwrap_or_default();
        // Taken before the removed marker is cleared below.
        let gen = self.contact_next_gen(&identity_id);
        // A device this contact already lists as Active: the code proves
        // nothing (identity id and fingerprint are public), so it changes no
        // state of that device: no new pairing secret, no block lifted, and
        // no address; its own AddressAnnounce and the stored
        // addresses reach it. The block has its own
        // control (`unblock_identity`).
        let known_active = self.identity_to_contact.get(&identity_id)
            .and_then(|c| self.contacts.get(c))
            .and_then(|c| c.find_device(&device_fingerprint))
            .map_or(false, |d| d.status == contact::KnownDeviceStatus::Active);
        let had_contact = self.identity_to_contact.contains_key(&identity_id);
        self.register_contact_from_pairing(identity_id.clone(), device_fingerprint.clone(), device_name.clone())?;
        if known_active {
            if let Err(e) = self.send_identity_exchange_fresh(&device_fingerprint) {
                error!("IdentityExchange send temporarily failed (will retry): {}", e);
            }
            // Still the user pairing again: a sibling that removed this contact
            // takes it back only from a roster whose pairing generation is not older.
            self.note_contact_added(&identity_id, gen);
            self.sync_to_siblings();
            return Ok((identity_id, device_fingerprint, device_name));
        }
        // A code proves nothing about the device: until its IdentityExchange binds it to the identity, the contact is
        // removed again at the end of the pairing window (`sweep_unproved_contacts`).
        if !had_contact {
            self.meta_put(&format!("cunp:{}", identity_id), &(current_time_ms() + PAIRING_WINDOW_MS).to_string());
        }
        // Goes into each IdentityExchange to this device (`pairing_proof`).
        // ponytail: the row stays after the nonce expires (the proof is then ignored), and is replaced by the next code of the same device.
        self.put_pairing_secret("pn", &device_fingerprint, nonce);
        // Also the secret of our first-contact mailbox for this device
        // (see `first_contact_secrets`): registered before its reply comes.
        self.server_sweep_at = 0;
        // Only a code the user scanned or typed lifts a block or brings back
        // a deleted contact (`contact_removed_locally`), and only once the
        // code was accepted: no packet from the network reaches these lines.
        self.unblock_identity(&identity_id);
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM removed_contacts WHERE identity_id = ?1", params![identity_id]);
        }
        // Siblings that removed the contact earlier take it back from the roster (`SyncedContact.added_at_ms`).
        self.note_contact_added(&identity_id, gen);
        self.dial_pairing_addr(&device_fingerprint, rendezvous_node);
        // Marks the pairing, so fast polls run until the ratchet exists (see `pairing_mailbox_subs`).
        self.subscribe_pairing_mailbox(&device_fingerprint);
        // Not fatal: the contact is registered, and `publish_envelope` queues
        // the packet and retries it from `poll_events`.
        if let Err(e) = self.send_identity_exchange_fresh(&device_fingerprint) {
            error!("IdentityExchange send temporarily failed (will retry): {}", e);
        }
        // Multi-device (1.7 delta): the new contact is propagated to my sibling devices too (a no-op for a single device).
        self.sync_to_siblings();
        Ok((identity_id, device_fingerprint, device_name))
    }

    /// Dials the address a pairing or link code carries. The one place for any rule on addresses that come from a code.
    pub(crate) fn dial_pairing_addr(&mut self, device_fingerprint: &str, rendezvous_node: &str) {
        if let Ok(addr) = rendezvous_node.parse::<Multiaddr>() {
            if let Some(peer_id) = extract_peer_id(&addr) {
                if let Some(swarm) = &mut self.swarm {
                    swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
                }
                // see `device_last_addr` — the first dial may fail (peer
                // offline, Tor not ready); `reconnect_sweep` keeps trying.
                self.remember_device_addr(device_fingerprint, rendezvous_node);
                // `kad.add_address` is only a routing hint and opens nothing.
                self.dial_with_relay_fallback(peer_id, Some(addr));
            }
        }
    }

    /// Sends our own `IdentityExchange` packet to the other side. It carries the "fingerprint-only QR, then download the public keys on connect" step of 
    /// Once both sides have sent it to each other after pairing, each has learned the other's real public keys and has recomputed and verified the fingerprint
    /// on its own side (see `process_identity_exchange`).
    pub(crate) fn send_identity_exchange(&mut self, target_device_fingerprint: &str) -> Result<(), String> {
        self.send_identity_exchange_opts(target_device_fingerprint, false)
    }

    /// A (re)pairing the user started, or our reply to one: the peer needs our IdentityExchange now.
    ///
    /// An IdentityExchange is byte-identical on every send, so its server dedup key (`deposit_dedup_key`) matches the copy deposited earlier.
    /// `already_deposited` would then report success, although the peer may have fetched and acked that copy long ago, and the exchange would never arrive.
    /// This path clears the dedup entry first (`fresh`). The periodic resend paths keep the dedup, which guards against deposit storms.
    pub(crate) fn send_identity_exchange_fresh(&mut self, target_device_fingerprint: &str) -> Result<(), String> {
        self.send_identity_exchange_opts(target_device_fingerprint, true)
    }

    pub(crate) fn send_identity_exchange_opts(&mut self, target_device_fingerprint: &str, fresh: bool) -> Result<(), String> {
        let own_fp = self.get_active_own_device_fingerprint()?;
        let own_identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        let own_record = self.own_devices.get(&own_fp).ok_or("Missing own device record")?.clone();

        let prekey = self.current_own_prekey();
        // The nonce of the code we read from this device: its link code
        // while we link it, else its pairing code.
        let peer_nonce = if self.pending_link_target.as_deref() == Some(target_device_fingerprint) {
            self.pending_link_nonce.clone()
        } else {
            self.meta_str(&format!("pn:{}", target_device_fingerprint)).and_then(|v| hex::decode(v).ok()).unwrap_or_default()
        };
        let pairing_proof = if peer_nonce.is_empty() { Vec::new() } else { packet::pairing_nonce_proof(&peer_nonce, &own_fp) };
        // see `link_consent_peer`.
        let (link_consent, link_consent_pq) = if self.link_consent_peer.as_deref() == Some(target_device_fingerprint)
            && self.link_request_open_until > current_time_ms()
        {
            self.sign_link_consent(target_device_fingerprint)?
        } else {
            (Vec::new(), Vec::new())
        };
        // Rounded down so resends stay byte-identical (the deposit dedup keys
        // on the bytes): at most one new copy per interval and target.
        let now = current_time_ms();
        let timestamp = now - now % HANDSHAKE_REDO_MIN_INTERVAL_MS;
        let revokes = self.own_revokes_to_send(Some(target_device_fingerprint));
        let mut exchange = IdentityExchange {
            identity_id: own_identity_id,
            device_fingerprint: own_fp,
            device_name: own_record.device_name,
            sign_pubkey_ed25519: own_record.sign_pubkey_ed25519,
            sign_pubkey_mldsa: own_record.sign_pubkey_mldsa,
            kem_pubkey_x25519: own_record.kem_pubkey_x25519,
            kem_pubkey_mlkem: own_record.kem_pubkey_mlkem,
            // If this device is a secondary, the signed `DeviceAdd` the primary gave us goes inside this packet too. The other side can then verify
            // us from this one packet, without a separate `DeviceAddNotice` (see `process_identity_exchange`).
            device_add: self.own_device_add.clone(),
            revokes,
            device_add_signer: self.own_device_add.as_ref().and_then(|da| self.synced_device_for(&da.added_by)),
            pairing_proof,
            link_consent,
            link_consent_pq,
            prekey,
            // Fresh sends carry the profile photo so the other side can show
            // it in the inbox before accepting; periodic resends omit it
            // (see the ProfileUpdate note in process_identity_exchange).
            avatar_jpeg: if fresh {
                self.get_own_avatar().filter(|a| a.len() <= MAX_AVATAR_BYTES && !a.is_empty())
            } else {
                None
            },
            timestamp,
            signature: Vec::new(),
            signature_pq: Vec::new(),
        };
        let to_sign = packet::identity_exchange_signing_input(
            &exchange.identity_id, &exchange.device_fingerprint, &exchange.device_name, &exchange.pairing_proof,
            target_device_fingerprint, timestamp, &exchange.revokes, &packet::identity_exchange_extras_digest(&exchange),
        );
        let own_keys = self.own_device_keys.get(&exchange.device_fingerprint).ok_or("Missing own keys")?;
        let sig_classical: Ed25519Signature = own_keys.sign_sk_ed25519.sign(&to_sign);
        let sig_pq: MlDsaSignature<MlDsa87> = own_keys.sign_sk_mldsa.sign(&to_sign);
        exchange.signature = sig_classical.to_bytes().to_vec();
        exchange.signature_pq = sig_pq.encode().to_vec();
        let envelope = NetworkEnvelope::IdentityExchange(exchange);
        if fresh {
            if let Ok(bytes) = ciborium_bytes(&envelope) {
                let key = server_client::deposit_dedup_key(&envelope, &bytes);
                self.server_deposited.retain(|(_, k), _| *k != key);
            }
        }
        self.publish_envelope(target_device_fingerprint, &envelope)
    }

    /// Processes an incoming `IdentityExchange` packet: RECOMPUTES the fingerprint from the public keys it carries and checks that it matches the packet's
    /// `device_fingerprint` field. On a mismatch the packet is rejected (it implies fake or corrupted public keys).
    /// On a match it is recorded in `known_remote_devices`.
    pub(crate) fn process_identity_exchange(&mut self, source: Option<PeerId>, exchange: &IdentityExchange) -> Result<(), String> {
        // Did we already know this device BEFORE this packet arrived? The only stop condition of the mutual-reply block below is this (see `last_identity_exchange_reply`).
        let knew_device_before = self.known_remote_devices.contains_key(&exchange.device_fingerprint);
        // Our own packet, reflected back: never store it as a sibling of ourselves.
        if self.own_device_keys.contains_key(&exchange.device_fingerprint) {
            return Err("IdentityExchange from our own device, unknown sender, ignored".to_string());
        }
        // Key lengths and fingerprint, see `identity::keys_match_fingerprint`.
        if !exchange.keys_match_fingerprint() {
            return Err(format!("IdentityExchange keys mismatch fingerprint: {}", exchange.device_fingerprint));
        }
        // same window as a HandshakeInit (it also waits in the mailbox).
        let now = current_time_ms();
        let window = if exchange.timestamp < now { HANDSHAKE_MAX_AGE_MS } else { HANDSHAKE_MAX_SKEW_MS };
        if now.abs_diff(exchange.timestamp) > window {
            return Err("IdentityExchange timestamp outside window, rejected".to_string());
        }
        // Signed by the device itself: the packet travels unsealed, and the
        // fingerprint covers neither `device_name` nor `identity_id`. A
        // packet without this signature cannot pair with us.
        // The signature also names this device as the recipient.
        let own_fp = self.get_active_own_device_fingerprint()?;
        verify_hybrid_signature_with(
            &packet::identity_exchange_signing_input(
                &exchange.identity_id, &exchange.device_fingerprint, &exchange.device_name, &exchange.pairing_proof,
                &own_fp, exchange.timestamp, &exchange.revokes, &packet::identity_exchange_extras_digest(exchange),
            ),
            &exchange.signature, &exchange.signature_pq,
            &exchange.sign_pubkey_ed25519, &exchange.sign_pubkey_mldsa,
        ).map_err(|e| format!("IdentityExchange signature invalid: {}", e))?;
        // No `record_peer_id_if_known` here. The signature proves who WROTE the packet, not who DELIVERED it. A matching fingerprint only proves the
        // public keys are consistent. The keys are public, so any contact who knows this device could build this packet and get its own PeerId mapped
        // to it, then take our direct sends to the device and fake AckBatch receipts. The signed Handshake that follows maps the connection, and a
        // pairing address maps it on connect.
        // Our reply goes back over the connection this came in on (see `pairing_reply_peer`). It carries only our public IX and a HandshakeInit sealed
        // to this device's keys.
        // Recorded below, after the revoked-device checks: a device refused
        // there must not get a routing entry.
        let reply_pid = source.filter(|p| !self.is_server_peer(p));
        // A first device that read the link code this device shows: our reply
        // carries our half of its DeviceAdd (see `link_consent_peer`). Set
        // after the revoked-device checks below.
        let link_proved = exchange.identity_id == exchange.device_fingerprint && self.link_proof_valid(exchange);

        // Same decision tree as `process_qr_packet` and `process_manual_entry`. A new contact goes through TOFU (`evaluate_sender_device` does it inside this arm,
        // so `register_contact_from_pairing` is not called here). An unexpected new device of a known contact follows the block rule: nothing is written to
        // `known_remote_devices`, and no packet from or to that device is processed until the user accepts or rejects it in `pending_device_alerts`. See SECURITY.md.
        // A device of my own identity (a secondary I approved, or a third device announced by a sibling) skips the contact decision tree and is recorded
        // directly as a sibling (identity_id = my own identity).
        let fp = exchange.device_fingerprint.clone();
        let my_id = self.my_identity_id();
        // The link the user approved is honoured for as long as it is retried,
        // not for the rest of the process lifetime.
        let is_pending_link = self.pending_link_target.as_deref() == Some(fp.as_str())
            && current_time_ms().saturating_sub(self.pending_link_started_at) <= PENDING_LINK_RETRY_HORIZON_MS;

        // A revoked device stays revoked. Its record is kept with
        // `is_active = false`; the device still holds its keys, so its
        // IdentityExchange is byte-valid, and storing the record below with
        // `is_active = true` gave a revoked sibling contacts, groups and the
        // archive key again on the next `sync_to_siblings`. Only the user
        // brings a device back: linking it again (`is_pending_link`), or
        // pairing with the contact again (the contact entry is Active again).
        if let Some(prev) = self.known_remote_devices.get(&fp) {
            if !prev.is_active && !is_pending_link {
                let paired_again = self.identity_to_contact.get(&prev.identity_id)
                    .and_then(|cid| self.contacts.get(cid))
                    .map_or(false, |c| c.is_known_active(&fp));
                if !paired_again {
                    return Err("IdentityExchange from a revoked device, ignored".to_string());
                }
            }
        }
        // Revoked by its owner, perhaps before we ever saw it (the revoke came
        // with another device's IdentityExchange): its DeviceAdd still
        // verifies, and would make it a device of the contact again.
        // (The link the user is making now may bring back a device revoked earlier.)
        if !is_pending_link && self.owner_revoked(&exchange.identity_id, &fp) {
            return Err("IdentityExchange from a device its owner withdrew: unknown source, ignored".to_string());
        }
        if let Some(pid) = reply_pid {
            if self.pairing_reply_peer.len() >= 256 {
                let known = &self.known_remote_devices;
                self.pairing_reply_peer.retain(|fp, _| known.contains_key(fp));
            }
            // A replayed IX over another peer must not take over a mapping whose connection is still up.
            let held = self.pairing_reply_peer.get(&fp)
                .map_or(false, |p| *p != pid && self.swarm.as_ref().map_or(false, |s| s.is_connected(p)));
            if self.pairing_reply_peer.len() < 256 && !held {
                self.pairing_reply_peer.insert(fp.clone(), pid);
            }
        }
        if link_proved {
            self.link_consent_peer = Some(fp.clone());
        }
        // Checked before `as_sibling` is computed: a sibling that introduces
        // itself with its signed DeviceAdd is a sibling from this first packet.
        if !self.verified_device_adds.contains_key(&fp) {
            if let Some(da) = &exchange.device_add {
                let consistent = da.new_device_fingerprint == fp && da.identity_id == exchange.identity_id;
                // For my own identity this device counts too (it is not in
                // `known_remote_devices`), as in `approve_device_link`.
                // Revoked records count too, against a wider cap: they are
                // kept for good (they stop a revival), and add+revoke cycles
                // grew them without end.
                let under_cap = self.known_remote_devices.contains_key(&fp) || {
                    self.known_remote_devices.values()
                        .filter(|d| d.identity_id == da.identity_id && d.is_active)
                        .count() + usize::from(my_id.as_deref() == Some(da.identity_id.as_str()))
                        < identity::MAX_ACTIVE_DEVICES
                    && self.known_remote_devices.values().filter(|d| d.identity_id == da.identity_id).count()
                        < 4 * identity::MAX_ACTIVE_DEVICES
                };
                if consistent
                    && under_cap
                    && self.verify_device_auth(
                        &da.identity_id, &da.new_device_fingerprint, &da.added_by,
                        &da.signature, &da.signature_pq, false,
                    ).is_ok()
                    && Self::add_has_consent(da, &exchange.sign_pubkey_ed25519, &exchange.sign_pubkey_mldsa)
                {
                    self.verified_device_adds.insert(fp.clone(), da.identity_id.clone());
                    self.remember_device_add(da);
                }
            }
        }
        let is_sibling_by_add = my_id.is_some()
            && self.verified_device_adds.get(&fp).map(|s| Some(s) == my_id.as_ref()).unwrap_or(false);
        let is_existing_sibling = self.known_remote_devices.get(&fp)
            .map(|d| Some(&d.identity_id) == my_id.as_ref()).unwrap_or(false);
        let as_sibling = is_pending_link || is_sibling_by_add || is_existing_sibling;

        if !as_sibling {
            // A device announced in advance with a signed `DeviceAddNotice` (NewDeviceViaSignedAdd) is accepted silently, with NO warning. Any other
            // unexpected new device of a known contact is BLOCKED.
            //
            // Every `IdentityExchange` from a secondary carries its own signed `DeviceAdd` (see `send_identity_exchange`). It is verified here and written
            // to `verified_device_adds`, so the device does not depend on a separate `DeviceAddNotice` arriving. The checks are those of
            // `apply_device_add_notice` (signature, fingerprint consistency, active device cap). Only the carrier packet differs.
            // (The signed `DeviceAdd` this packet carries was checked above, before `as_sibling`.)
            let signed = self.verified_device_adds.get(&fp).map(|s| s.as_str()) == Some(exchange.identity_id.as_str());
            // The `identity_id` in IdentityExchange is an UNSIGNED claim. Without a signed DeviceAdd: (1) the identity of a known device cannot be changed, and (2)
            // nobody can claim MY identity. Otherwise the record would be written as `identity_id = mine`, the device would count as a "sibling" in the next packet,
            // and it could take my whole history, contacts and archive key through `SiblingHistoryRequest`/`sync_to_siblings`.
            if !signed {
                // The claim must be bound to the device. It is either the device's own fingerprint (a first device), or the identity's first device signed this
                // device's DeviceAdd and the packet proves it by itself. A bare claim would let anyone take an identity we did not know yet, by IdentityExchange or
                // by a shown code.
                // ponytail: a device linked by another secondary cannot prove it this way, and a version without `device_add_signer` cannot either. Both are still
                // accepted where the signer is already known (`signed`), and rejected as a first device.
                if exchange.identity_id != fp {
                    if !Self::identity_proved_by_root(exchange) {
                        return Err("IdentityExchange: identity claim is not bound to the device".to_string());
                    }
                }
                if my_id.as_deref() == Some(exchange.identity_id.as_str()) {
                    return Err("IdentityExchange claims our identity without a signed DeviceAdd".to_string());
                }
                if let Some(prev) = self.known_remote_devices.get(&fp) {
                    if prev.identity_id != exchange.identity_id {
                        return Err("IdentityExchange tries to change a known device's identity unsigned".to_string());
                    }
                }
            }
            // A self-identity that is signed = a new sibling device. It does not enter the contact decision tree (TOFU would add us to ourselves as a contact).
            if my_id.as_deref() != Some(exchange.identity_id.as_str()) {
                let mut pairing_proved_at = self.pairing_proof_issued_at(exchange);
                // An introduction B presenting our drop secret: the same
                // possession proof as a shown code, and it completes the
                // pairing (never a message request).
                let intro_proof = self.intro_proof_issued_at(exchange);
                let intro_proved_at = intro_proof.as_ref().map(|(_, t)| *t);
                if pairing_proved_at.is_none() {
                    pairing_proved_at = intro_proved_at;
                }
                let had_contact = self.identity_to_contact.contains_key(&exchange.identity_id);
                // Message-request inbox: a sender who proved it read a code
                // this device shows, but is not a contact, is HELD as a
                // request instead of auto-creating a contact. Not held: a
                // device already known (group-vouched etc.), a link-code
                // sibling, an introduction proof, or a contact deleted here
                // after the proving code was issued (existing refusal).
                // Peer-initiated pairing WE started by scanning their code
                // already made the contact (`pair_with_code`), so it never
                // reaches here. No device record, reply or handshake yet.
                if !had_contact && intro_proved_at.is_none() && !link_proved
                    && !self.known_remote_devices.contains_key(&fp)
                    && pairing_proved_at.is_some()
                {
                    let proved_at = pairing_proved_at.unwrap();
                    let not_deleted_after = self.contact_removed_at(&exchange.identity_id)
                        .map_or(true, |r| proved_at > r);
                    if not_deleted_after && !self.is_blocked(&exchange.identity_id) {
                        let nonce = self.pairing_nonces().into_iter().map(|(n, _)| n)
                            .find(|n| ct_eq(&packet::pairing_nonce_proof(n, &fp), &exchange.pairing_proof));
                        let reach = self.device_onion_addr.get(&fp)
                            .or_else(|| self.device_last_addr.get(&fp)).cloned()
                            .or_else(|| source.map(|p| format!("/p2p/{}", p)))
                            .unwrap_or_default();
                        let held_avatar = exchange.avatar_jpeg.as_deref()
                            .filter(|a| a.len() <= MAX_AVATAR_BYTES && !a.is_empty());
                        self.hold_message_request(
                            &exchange.identity_id, &fp, &exchange.device_name, &reach,
                            None, nonce.as_deref(), proved_at, held_avatar,
                        );
                        return Ok(());
                    }
                }
                let outcome = self.evaluate_sender_device(&exchange.identity_id, &fp, signed, &exchange.device_name, pairing_proved_at);
                if intro_proved_at.is_some() && outcome != DeviceCheckOutcome::UnverifiedNewDeviceAlert {
                    self.consume_intro_drop_for(exchange);
                }
                if outcome == DeviceCheckOutcome::UnverifiedNewDeviceAlert {
                    // It read a code of ours that is no longer valid (expired, replaced, used by someone else): say so,
                    // or it waits out the whole pairing window.
                    if !had_contact && !exchange.pairing_proof.is_empty() && pairing_proved_at.is_none() {
                        self.send_code_refused(source);
                    }
                    return Ok(());
                }
                // A contact created by THIS exchange on an introduction proof
                // (`evaluate_sender_device` just created it via
                // `register_contact_from_pairing`) is marked intro-created, so a
                // later failed consent verification quarantines only it (see
                // `verify_pending_introductions_for`). A pre-existing contact
                // (`had_contact`) is NOT marked.
                if intro_proved_at.is_some() && !had_contact {
                    if let Some(cid) = self.identity_to_contact.get(&exchange.identity_id).cloned() {
                        if let Some(c) = self.contacts.get_mut(&cid) {
                            c.added_via_introduction = true;
                            c.added_via_introduction_id = intro_proof.as_ref().map(|(id, _)| id.clone()).unwrap_or_default();
                        }
                        if let Some(c) = self.contacts.get(&cid).cloned() {
                            self.persist_contact(&c);
                        }
                    }
                }
                // Stored only for an accepted device, so a stranger with a
                // self-made root cannot fill `app_meta` with `da:` rows (10 KB each, never deleted).
                if !signed && exchange.identity_id != fp {
                    if let Some(da) = &exchange.device_add {
                        self.remember_device_add(da);
                    }
                }
            }
        }

        // A link completes only with the device's own consent, and nothing of
        // the device is stored before it: written first, a failed link (a
        // wrong QR, a device that refuses to adopt us) left it a permanent
        // sibling that got our contacts, groups and history.
        let mut link_add = None;
        if is_pending_link {
            let active_sibling = is_sibling_by_add
                || self.known_remote_devices.get(&fp).map_or(false, |d| d.is_active && Some(&d.identity_id) == my_id.as_ref());
            // Signed only with the device's own half: nobody accepts an add
            // without it. A packet without it (sent before the device saw our
            // proof) leaves the link pending for the next one.
            let signed_add = self.sign_device_add(&fp, &exchange.link_consent, &exchange.link_consent_pq)
                .and_then(|da| match Self::add_has_consent(&da, &exchange.sign_pubkey_ed25519, &exchange.sign_pubkey_mldsa) {
                    true => Ok(da),
                    false => Err("new device approval signature missing or invalid".to_string()),
                });
            match signed_add {
                Ok(da) => link_add = Some(da),
                Err(e) if !active_sibling => {
                    warn!("Device linking not complete yet, device not saved: {}", e);
                    return Ok(());
                }
                Err(e) => error!("sign_device_add failed (device linking not completed): {}", e),
            }
            // The device consented, so the contact it was before the link
            // (its own identity, this device only) is a ghost now. Removed
            // only here: `approve_device_link` ran before anything was proved.
            if link_add.is_some() {
                let ghosts: Vec<String> = self.contacts.values()
                    .filter(|c| c.trusted_identity_id == fp && self.contact_fingerprints_all(c).iter().all(|f| *f == fp))
                    .map(|c| c.contact_id.clone())
                    .collect();
                for cid in ghosts {
                    if let Err(e) = self.delete_contact(&cid, false) {
                        warn!("Could not delete old contact record of linked device: {}", e);
                    }
                }
            }
        }

        let now = current_time_ms();
        let stored_identity_id = if as_sibling {
            my_id.clone().unwrap_or_else(|| exchange.identity_id.clone())
        } else {
            exchange.identity_id.clone()
        };
        // This packet is not authenticated (the keys are public): for a known
        // device it changes only what was decided above, the identity (link)
        // and the activity (link, pairing again). Name and `last_seen` stay.
        // The keys are the ones the fingerprint commits to (lengths checked).
        let prev = self.known_remote_devices.get(&fp);
        let newly_active = prev.map_or(true, |p| !p.is_active);
        let record = DeviceRecord {
            device_fingerprint: fp.clone(),
            identity_id: stored_identity_id,
            sign_pubkey_ed25519: exchange.sign_pubkey_ed25519.clone(),
            sign_pubkey_mldsa: exchange.sign_pubkey_mldsa.clone(),
            kem_pubkey_x25519: exchange.kem_pubkey_x25519.clone(),
            kem_pubkey_mlkem: exchange.kem_pubkey_mlkem.clone(),
            device_name: match prev {
                Some(p) => p.device_name.clone(),
                None => sanitize_display_name(&exchange.device_name).unwrap_or_default(),
            },
            is_active: true,
            last_seen: prev.filter(|p| p.is_active).map_or(now, |p| p.last_seen),
        };
        if prev != Some(&record) {
            self.persist_remote_device(&record);
            self.known_remote_devices.insert(fp.clone(), record);
        }
        if !as_sibling {
            self.meta_del(&format!("cunp:{}", exchange.identity_id));
        }
        // A contact device whose keys we learn only now: the roster sync sent
        // at scan time (`pair_with_code`) had no keys for it, and a contact
        // that scanned our code sent none at all. Without its keys a sibling
        // cannot create the contact, so it never introduces itself and the
        // contact never learns our other devices.
        if newly_active && !as_sibling && self.identity_to_contact.contains_key(&exchange.identity_id) {
            self.sync_to_siblings();
        }
        // The code of ours this device read: kept past the code's window as
        // the secret of the first-contact mailboxes between the two devices
        // (see `first_contact_secrets`). An introduction proof names no code
        // of ours; its drop-deposit nonce is kept the same way, so our reply
        // reaches B on the mailbox B deposited from (`bind_pairing_nonce`
        // below no-ops for a nonce that is not one of our codes).
        let proved_nonce = if link_proved {
            Some(self.link_request_nonce.clone())
        } else {
            self.pairing_nonces().into_iter().map(|(n, _)| n)
                .find(|n| ct_eq(&packet::pairing_nonce_proof(n, &fp), &exchange.pairing_proof))
                .or_else(|| self.intro_deposit_nonce_for(exchange))
        };
        if let Some(nonce) = proved_nonce {
            self.put_pairing_secret("pk", &fp, &nonce);
            if !link_proved && !as_sibling {
                self.bind_pairing_nonce(&nonce, &exchange.identity_id);
            }
        }
        // The revokes this contact's identity signed (see
        // `IdentityExchange.revokes`). The packet is not authenticated, each
        // revoke is: it is checked against a known active device of the
        // identity, the sender included now that its keys are stored.
        if !as_sibling {
            // The newest, at most as many as the owner-revoke tombstones hold (32), oldest of them first so the
            // tombstone eviction drops the oldest: taking the first 32 of the list applied the OLDEST revokes and never
            // the newest one, and with more than 32 every exchange evicted and re-applied tombstones.
            let start = exchange.revokes.len().saturating_sub(32);
            for revoke in &exchange.revokes[start..] {
                if revoke.identity_id == exchange.identity_id
                    && !self.own_device_keys.contains_key(&revoke.revoked_device_fingerprint)
                    && !self.owner_revoked(&revoke.identity_id, &revoke.revoked_device_fingerprint)
                {
                    if let Err(e) = self.apply_device_revoke_notice(revoke, &fp) {
                        warn!("Revocation carried by IdentityExchange not applied: {}", e);
                    }
                }
            }
        }
        // Our own revoke, carried back by a sibling (see `answer_revoked_sibling`):
        // the one notice sent at the revoke is lost if the revoking device
        // dies at that moment, and this device would never wipe itself.
        if as_sibling {
            let own_fp = self.get_active_own_device_fingerprint().ok();
            if let Some(revoke) = exchange.revokes.iter().find(|r| Some(&r.revoked_device_fingerprint) == own_fp.as_ref()).cloned() {
                match self.apply_device_revoke_notice(&revoke, &fp) {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(e) => warn!("Our own revocation carried by IdentityExchange not applied: {}", e),
                }
            }
        }
        if is_pending_link {
            // See `approve_device_link` docs. The QR is fingerprint-only, so the new device's REAL keys are only learned here (in this IdentityExchange). The rest of
            // the linking flow (signed DeviceAdd, full sync to the new device, announcement to contacts) can only complete now.
            if let Some(my_identity_id) = my_id.clone() {
                match link_add.ok_or_else(|| "new device approval not found".to_string()) {
                    Ok(device_add) => {
                        // see `device_add_proof`: the first device cannot
                        // make this add again by itself.
                        self.remember_device_add(&device_add);
                        // Cleared only now: on an error the next
                        // IdentityExchange of the device tries again.
                        self.set_pending_link(None);
                        let mut parts = self.build_sync_payloads().into_iter();
                        self.meta_del("pending_link_nonce");
                        let grant = MessageContent::DeviceLinkGrant {
                            nonce: std::mem::take(&mut self.pending_link_nonce),
                            identity_id: my_identity_id,
                            device_add: device_add.clone(),
                            sync: parts.next().unwrap_or_else(|| self.build_sync_payload()),
                        };
                        if let Err(e) = self.send_message_content(fp.clone(), &grant, None) {
                            error!("DeviceLinkGrant send temporarily failed (will retry): {}", e);
                        }
                        // The announcement to contacts, the other roster parts and the other siblings wait for the
                        // grant's Ack: the device acks only once it adopted us (`finish_device_link`).
                    }
                    Err(e) => error!("sign_device_add failed (device linking not completed): {}", e),
                }
            }
        }

        // In a one-sided scan (we scanned, but the other side has not seen our IdentityExchange yet), we also send our own packet so the exchange completes both ways.
        //
        // BUT only if we learned this device WITH this packet. Replying unconditionally would make an endless ping-pong: the other side runs the same code, so each
        // reply triggered another reply (see the `last_identity_exchange_reply` field note). When we learn of them, replying completes the flow: the other side already
        // knows us (it started the pairing), so it does not reply to our reply.
        //
        // The time gate is a second safety net: if a future path mistakenly re-opened the loop by treating a device as "new", traffic would drop to one per device per minute.
        let now = current_time_ms();
        let since_last_reply = self
            .last_identity_exchange_reply
            .get(&exchange.device_fingerprint)
            .map(|t| now.saturating_sub(*t));
        let reply_due = since_last_reply.map_or(true, |d| d > IDENTITY_EXCHANGE_REPLY_MIN_INTERVAL_MS);
        // `knew_device_before` ALSO gates the profile photo send here (see the block below).
        let first_contact = !knew_device_before;
        // Peer re-added us (its IX arrives) while we still hold its OLD record — e.g. it deleted
        // us and scanned/typed our code again. It lost our keys and can only get them from our
        // IX; without a reply it stays at "Unknown peer device" forever. Reply when we are not
        // the initiator.
        let peer_readded_us = !first_contact
            && !as_sibling
            && !self.pairing_mailbox_subs.contains_key(&exchange.device_fingerprint);
        info!("IdentityExchange processed: peer={} knew_before={} as_sibling={} reply_due={} peer_readded_us={} we_have_pairing_sub={}",
            &exchange.device_fingerprint[..8.min(exchange.device_fingerprint.len())], knew_device_before, as_sibling, reply_due,
            peer_readded_us, self.pairing_mailbox_subs.contains_key(&exchange.device_fingerprint));
        if (first_contact || peer_readded_us || link_proved) && reply_due {
            // An entry older than both gates (this one and `answer_revoked_sibling`'s 10 min) no longer gates anything.
            self.last_identity_exchange_reply.retain(|_, t| now.saturating_sub(*t) < 10 * 60_000);
            self.last_identity_exchange_reply.insert(exchange.device_fingerprint.clone(), now);
            // We started this pairing ourselves (QR/manual subscribed the peer's
            // mailbox): our fresh IX is already on its way, so the reply may be
            // deduplicated. Otherwise the peer (re)added us and needs our IX even if
            // identical bytes were deposited before.
            let we_initiated = self.pairing_mailbox_subs.contains_key(&exchange.device_fingerprint);
            // An IdentityExchange is plaintext and byte-identical on every
            // send, so a captured one can be replayed. A replay of a known
            // contact's packet must not clear the deposit dedup each time, or
            // it would be one server deposit a minute per contact. The
            // dedup is cleared at most once per handshake-redo interval;
            // in between the reply still goes out, deduplicated.
            let fresh = !we_initiated
                && (first_contact || since_last_reply.map_or(true, |d| d > HANDSHAKE_REDO_MIN_INTERVAL_MS));
            // See `pairing_mailbox_subs`: marks the pairing so the reply (IX, then Handshake) goes out on the fast poll.
            self.subscribe_pairing_mailbox(&exchange.device_fingerprint);
            let _ = self.send_identity_exchange_opts(&exchange.device_fingerprint, fresh);
        }

        // As soon as pairing completes, our own profile photo (IF one is set) is sent to this new contact ONCE. If the photo changes later, `set_own_profile_picture`
        // already sends it to ALL contacts again. This block runs only on first pairing (`first_contact`), not on every IdentityExchange: `reconnect_sweep`
        // resends the IdentityExchange to a pending pairing target every 15 s, and each one must not bring another avatar.
        if !as_sibling && first_contact {
            // The name already arrived with `IdentityExchange.device_name`. The reason for sending it again here: `ProfileUpdate` is a FULL snapshot, not a delta (see
            // the packet.rs note). Leaving the name empty would mean "no step".
            if let Some(avatar) = self.get_own_avatar() {
                let content = MessageContent::ProfileUpdate {
                    avatar_jpeg: Some(avatar),
                    display_name: self.own_display_name(),
                };
                if let Err(e) = self.send_message_content(exchange.device_fingerprint.clone(), &content, None) {
                    error!("ProfileUpdate could not be sent after pairing: {}", e);
                }
            }
        }

        // Once IdentityExchange is processed, a device we are pairing with (`pairing_mailbox_subs`) and that has no ratchet yet gets its handshake
        // started here. Otherwise only `ensure_handshake` (chat open or send) would start it, and the chat would wait on "Setting up secure connection".
        // Both sides do this. The "smaller fingerprint = canonical initiator" rule in `process_handshake_init` resolves simultaneous starts.
        // See `early_handshakes`: the other side may have sent its HandshakeInit before we knew its identity. It is now in `known_remote_devices`, so it
        // can be processed now. That creates a RESPONDER ratchet, so the `initiate_handshake_with` (both-initiate) step below is skipped, and two
        // mismatched initiators are never created.
        // Before any handshake below: it should already go to the prekey.
        if let Some(prekey) = &exchange.prekey {
            if let Some(device) = self.known_remote_devices.get(&exchange.device_fingerprint).cloned() {
                self.store_peer_prekey(&exchange.device_fingerprint, prekey, &device, false);
            }
        }
        self.replay_early_handshake(&exchange.device_fingerprint);

        if !as_sibling
            && self.pairing_mailbox_subs.contains_key(&exchange.device_fingerprint)
            && !self.ratchets.contains_key(&exchange.device_fingerprint)
        {
            if let Err(e) = self.initiate_handshake_with(&exchange.device_fingerprint) {
                warn!("Could not start handshake after pairing (queued, will retry): {}", e);
            }
        }

        // B side of an introduction: C's keys are known only now, so the
        // consent signature deferred at accept time verifies here.
        if !as_sibling {
            self.verify_pending_introductions_for(&exchange.identity_id);
        }

        Ok(())
    }

    /// see `IdentityExchange.device_add_signer`: the DeviceAdd is for this
    /// device and this identity, it is signed by the device whose fingerprint
    /// IS the identity id, and the carried keys are that device's keys.
    pub(crate) fn identity_proved_by_root(exchange: &IdentityExchange) -> bool {
        match (&exchange.device_add, &exchange.device_add_signer) {
            (Some(da), Some(signer)) => Self::add_proves_identity(
                &exchange.identity_id, &exchange.device_fingerprint, da, signer,
                &exchange.sign_pubkey_ed25519, &exchange.sign_pubkey_mldsa,
            ),
            _ => false,
        }
    }

    /// see `packet::DeviceAddProof`: the DeviceAdd is for this device and
    /// this identity, it is signed by the device whose fingerprint IS the
    /// identity id, and `signer` holds that device's keys.
    /// `device_ed25519`/`device_mldsa` are the added device's signing keys;
    /// the caller has checked them against `device_fingerprint`.
    pub(crate) fn add_proves_identity(identity_id: &str, device_fingerprint: &str, da: &DeviceAdd, signer: &SyncedDevice, device_ed25519: &[u8], device_mldsa: &[u8]) -> bool {
        if !Self::add_has_consent(da, device_ed25519, device_mldsa) {
            return false;
        }
        if da.identity_id != identity_id
            || da.new_device_fingerprint != device_fingerprint
            || da.added_by != identity_id
            || signer.device_fingerprint != da.added_by
            || !signer.keys_match_fingerprint()
        {
            return false;
        }
        let root = DeviceRecord {
            device_fingerprint: da.added_by.clone(),
            identity_id: da.identity_id.clone(),
            sign_pubkey_ed25519: signer.sign_pubkey_ed25519.clone(),
            sign_pubkey_mldsa: signer.sign_pubkey_mldsa.clone(),
            kem_pubkey_x25519: signer.kem_pubkey_x25519.clone(),
            kem_pubkey_mlkem: signer.kem_pubkey_mlkem.clone(),
            device_name: String::new(),
            is_active: true,
            last_seen: 0,
        };
        let msg = Self::device_auth_signing_bytes(&da.identity_id, &da.new_device_fingerprint, &da.added_by, false);
        verify_hybrid_signature(&msg, &da.signature, &da.signature_pq, &root).is_ok()
    }

    /// A third party's claim "device `fp` is identity `identity_id`'s": true
    /// for a first device, otherwise only with a proof among `proofs`.
    pub(crate) fn claim_is_bound(identity_id: &str, fp: &str, proofs: &[packet::DeviceAddProof], device_ed25519: &[u8], device_mldsa: &[u8]) -> bool {
        identity_id == fp || proofs.iter().any(|p| Self::add_proves_identity(identity_id, fp, &p.device_add, &p.signer, device_ed25519, device_mldsa))
    }

    /// The verified `DeviceAdd` of a device, kept so this side can prove the
    /// device's identity to others (`device_add_proof`).
    pub(crate) fn remember_device_add(&self, da: &DeviceAdd) {
        if let Ok(bytes) = ciborium_bytes(da) {
            self.meta_put(&format!("da:{}", da.new_device_fingerprint), &hex::encode(bytes));
        }
    }

    /// see `packet::DeviceAddProof`. None for a first device (it needs
    /// none), and where the add or its signer's keys are not held.
    pub(crate) fn device_add_proof(&self, fp: &str) -> Option<packet::DeviceAddProof> {
        let device_add = match &self.own_device_add {
            Some(da) if da.new_device_fingerprint == fp => da.clone(),
            _ => {
                let v = self.db.as_ref()?
                    .query_row("SELECT v FROM app_meta WHERE k = ?1", params![format!("da:{}", fp)], |r| r.get::<_, String>(0)).ok()?;
                ciborium::from_reader(hex::decode(v).ok()?.as_slice()).ok()?
            }
        };
        let signer = self.synced_device_for(&device_add.added_by)?;
        Some(packet::DeviceAddProof { device_add, signer })
    }

    /// Manual entry: the contact code, fingerprint and rendezvous address as one `|`-separated line, the simplest format a person can type by hand.
    /// This format is not formally specified. See `process_qr_packet`. Returns `(identity_id, device_fingerprint, device_name)`.
    pub(crate) fn process_manual_entry(&mut self, text: &str) -> Result<(String, String, String), String> {
        const FORMAT_ERR: &str = "Expected format: identity_id|device_fingerprint|nonce|device_name|rendezvous_node";
        // The device name is free text and may itself contain `|`: the first
        // two fields are taken from the left, the address from the right.
        let (head, rendezvous_node) = text.trim().rsplit_once('|').ok_or(FORMAT_ERR)?;
        let mut head = head.splitn(4, '|');
        let (identity_id, device_fingerprint, nonce, device_name) = match (head.next(), head.next(), head.next(), head.next()) {
            (Some(a), Some(b), Some(n), Some(c)) => (a.to_string(), b.to_string(), hex::decode(n).map_err(|_| FORMAT_ERR)?, c.to_string()),
            _ => return Err(FORMAT_ERR.to_string()),
        };
        self.pair_with_code(identity_id, device_fingerprint, &device_name, rendezvous_node, &nonce)
    }

    pub(crate) fn register_contact_from_pairing(&mut self, identity_id: String, device_fingerprint: String, device_name: String) -> Result<(), String> {
        // IMPORTANT: lifting a block does NOT happen here. This function is also called from group vouching (`adopt_vouched_member_devices`) and from the TOFU path
        // (`evaluate_sender_device`). Lifting the block here would mean that when its founder vouched for a blocked person, the block was SILENTLY lifted. The block is lifted only
        // in `process_qr_packet` and `process_manual_entry`, that is, at the point where the user physically scans or types a code.
        //
        // Both values come from outside (QR, typed code, IdentityExchange, group vouching), and no caller validated them. Scanning our own code made a contact of ourselves.
        if !is_fingerprint_hex(&identity_id) || !is_fingerprint_hex(&device_fingerprint) {
            return Err("Invalid contact code".to_string());
        }
        if self.my_identity_id().as_deref() == Some(identity_id.as_str()) || self.own_devices.contains_key(&device_fingerprint) {
            return Err("You cannot add your own code as a contact".to_string());
        }
        let now = current_time_ms();
        if let Some(contact_id) = self.identity_to_contact.get(&identity_id).cloned() {
            // A known identity. Only a device this contact already lists can
            // come back here (one the user revoked, or whose alert they
            // rejected: scanning its code again is the consent). An unknown
            // An unknown fingerprint is not added as an Active device without
            // a DeviceAdd: a code with a known contact's (public) identity id
            // and the attacker's own fingerprint would make the attacker that
            // contact. A real new device arrives with a signed DeviceAdd in
            // its IdentityExchange.
            let contact = self.contacts.get_mut(&contact_id).ok_or("Contact not found")?;
            match contact.find_device(&device_fingerprint).map(|d| (d.status, d.owner_revoked)) {
                Some((contact::KnownDeviceStatus::Active, _)) => return Ok(()),
                Some((_, true)) => return Err("This device was revoked by its owner".to_string()),
                Some(_) => {}
                // An empty device list is no TOFU slot either: a public fp of
                // an unrelated device became this contact's Active device.
                None => return Err("This code carries an identity from your contacts on another device. If it is really a new device, delete the contact and add again".to_string()),
            }
            contact.add_device_unverified(device_fingerprint, now);
            let contact = contact.clone();
            self.persist_contact(&contact);
            self.rekey_archive_to_canonical(&identity_id);
            return Ok(());
        }
        // Every caller's new contact: the scanning side got no error while
        // the other side refused it at the cap, and the pairing hung.
        if self.contacts.len() >= MAX_CONTACTS {
            return Err(format!("Contact list too large ({} max)", MAX_CONTACTS));
        }

        let contact_id = self.new_contact_id(&identity_id);
        // `device_name` is the peer's own claim; it becomes the display name.
        let mut contact = Contact::new(contact_id.clone(), sanitize_display_name(&device_name).unwrap_or_default(), identity_id.clone());
        contact.add_device_unverified(device_fingerprint, now);
        // On disk first: a contact only in memory was lost on restart.
        self.try_persist_contact(&contact)?;
        self.identity_to_contact.insert(identity_id.clone(), contact_id.clone());
        self.contacts.insert(contact_id, contact);
        self.rekey_archive_to_canonical(&identity_id);
        Ok(())
    }

    /// The id for a NEW contact: `contact-` + the first 16 characters of its
    /// identity id. `identity_id` is an unsigned claim, and `persist_contact`
    /// is `INSERT OR REPLACE`: an identity that shares those 16 characters
    /// with a known contact would replace that contact (devices, name,
    /// trusted identity). If the short id is taken, the full identity id is used.
    pub(crate) fn new_contact_id(&self, identity_id: &str) -> String {
        // Truncate by char count: byte-slicing can panic mid-UTF8-char.
        let short_id: String = identity_id.chars().take(16).collect();
        let contact_id = format!("contact-{}", short_id);
        if self.contacts.contains_key(&contact_id) {
            format!("contact-{}", identity_id)
        } else {
            contact_id
        }
    }
}

/// Constant-time comparison of two byte strings (lengths are not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The last `n` items, oldest first, preceded by the first older item `is_target` picks (if any).
fn newest_plus_target<T>(mut all: Vec<T>, n: usize, is_target: impl Fn(&T) -> bool) -> Vec<T> {
    let tail = all.split_off(all.len().saturating_sub(n));
    let mut out: Vec<T> = all.into_iter().find(|x| is_target(x)).into_iter().collect();
    out.extend(tail);
    out
}

#[cfg(test)]
mod revoke_cap_tests {
    use super::newest_plus_target;

    #[test]
    fn keeps_the_newest_and_the_target() {
        let all: Vec<u32> = (0..10).collect();
        assert_eq!(newest_plus_target(all.clone(), 3, |_| false), [7, 8, 9]);
        assert_eq!(newest_plus_target(all.clone(), 3, |&x| x == 2), [2, 7, 8, 9]);
        assert_eq!(newest_plus_target(all.clone(), 3, |&x| x == 8), [7, 8, 9], "target already in the tail");
        assert_eq!(newest_plus_target(all.clone(), 20, |&x| x == 2), all);
        assert_eq!(newest_plus_target(Vec::<u32>::new(), 3, |_| true), Vec::<u32>::new());
    }
}
