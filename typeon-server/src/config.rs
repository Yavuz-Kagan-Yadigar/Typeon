//! Server configuration plus the invite / join-code / advertised-address helpers.

use super::*;

/// The addresses the running server last advertised (peer id included).
pub fn advertised_addrs(store: &Store) -> Result<Vec<String>, String> {
    let raw = store.meta_get(ADVERTISED_ADDRS_KEY).unwrap_or_default();
    let addrs: Vec<String> = String::from_utf8_lossy(&raw).lines().map(str::to_string).collect();
    if addrs.is_empty() {
        return Err("Server has no address yet — start it first with `typeon-server run`".to_string());
    }
    Ok(addrs)
}

/// Creates an invite and returns the full invite code. `uses <= 0` means UNLIMITED (see `Store::create_invite`).
/// Needs only the store (see `ADVERTISED_ADDRS_KEY`).
pub fn create_invite(store: &Store, label: &str, uses: i64, ttl_ms: i64) -> Result<String, String> {
    let addrs = advertised_addrs(store)?;
    let mut token = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut token);
    // The token is stored HASHED. Even if the server disk is stolen, unused invites cannot be used.
    let now = now_ms();
    let expires = if ttl_ms <= 0 { 0 } else { now.saturating_add(ttl_ms) };
    store.create_invite(Sha256::digest(token).as_slice(), label, uses, expires, now)?;
    Ok(server_proto::format_server_invite(&addrs, &hex::encode(token)))
}

/// The server's public join code (3-day lifetime) (see `public_join_token`). `rotate`: the old code becomes invalid
/// IMMEDIATELY. Enrolled devices are not affected.
pub fn join_code(store: &Store, rotate: bool) -> Result<String, String> {
    let addrs = advertised_addrs(store)?;
    Ok(server_proto::format_server_invite(&addrs, &public_join_token(store, rotate)?))
}

/// One `meta` integer (decimal text). Absent/unparsable = `None`.
fn meta_i64(store: &Store, key: &str) -> Option<i64> {
    store.meta_get(key).and_then(|v| String::from_utf8_lossy(&v).trim().parse::<i64>().ok())
}

/// Blob retention in ms: meta `blob_retention_ms`, `0` = never (∞). Absent = `default_ms`.
pub fn blob_retention_ms(store: &Store, default_ms: i64) -> i64 {
    meta_i64(store, BLOB_RETENTION_MS_KEY).filter(|v| *v >= 0).unwrap_or(default_ms)
}

/// Sets blob retention in ms (`0` = never).
pub fn set_blob_retention_ms(store: &Store, ms: i64) -> Result<(), String> {
    if ms < 0 {
        return Err("blob retention must be >= 0 (0 = never)".to_string());
    }
    store.meta_set(BLOB_RETENTION_MS_KEY, ms.to_string().as_bytes())
}

/// Archive idle days: meta `archive_idle_days`, `0` = never (∞). Absent = `DEFAULT_ARCHIVE_IDLE_DAYS`.
pub fn archive_idle_days(store: &Store) -> i64 {
    meta_i64(store, ARCHIVE_IDLE_DAYS_KEY).filter(|v| *v >= 0).unwrap_or(DEFAULT_ARCHIVE_IDLE_DAYS)
}

/// `true` when the operator confirmed deletion at the current `archive_idle_days` value.
pub fn archive_idle_confirmed(store: &Store) -> bool {
    meta_i64(store, ARCHIVE_IDLE_CONFIRMED_KEY) == Some(archive_idle_days(store))
}

/// Sets archive idle days (`0` = never). A value different from the confirmed one clears the confirmation,
/// so the sweep waits for an explicit confirm at the new value.
pub fn set_archive_idle_days(store: &Store, days: i64) -> Result<(), String> {
    if days < 0 {
        return Err("archive idle days must be >= 0 (0 = never)".to_string());
    }
    store.meta_set(ARCHIVE_IDLE_DAYS_KEY, days.to_string().as_bytes())?;
    if meta_i64(store, ARCHIVE_IDLE_CONFIRMED_KEY) != Some(days) {
        store.meta_delete(ARCHIVE_IDLE_CONFIRMED_KEY);
    }
    Ok(())
}

/// Confirms archive idle deletion at the currently configured value.
pub fn confirm_archive_idle(store: &Store) -> Result<(), String> {
    let days = archive_idle_days(store);
    store.meta_set(ARCHIVE_IDLE_CONFIRMED_KEY, days.to_string().as_bytes())
}

/// Explicit disk budget in bytes: meta `disk_budget_bytes`. `0`/absent = auto.
pub fn disk_budget_bytes(store: &Store) -> u64 {
    meta_i64(store, DISK_BUDGET_BYTES_KEY).filter(|v| *v > 0).map_or(0, |v| v as u64)
}

/// Sets the explicit disk budget in bytes (`0` = auto).
pub fn set_disk_budget_bytes(store: &Store, bytes: u64) -> Result<(), String> {
    store.meta_set(DISK_BUDGET_BYTES_KEY, bytes.to_string().as_bytes())
}

/// The current public join token hash (raw SHA-256 bytes), migrating a legacy CLEAR token in place once:
/// the hash is stored under `PUBLIC_JOIN_TOKEN_HASH_KEY` and the clear value is dropped.
pub(crate) fn public_join_token_hash(store: &Store) -> Option<Vec<u8>> {
    if let Some(h) = store.meta_get(PUBLIC_JOIN_TOKEN_HASH_KEY).filter(|h| h.len() == 32) {
        // A crash in a pre-transaction migration could leave the clear token
        // behind next to the hash; drop it on this path too.
        store.meta_delete(PUBLIC_JOIN_TOKEN_KEY);
        return Some(h);
    }
    let raw = store
        .meta_get(PUBLIC_JOIN_TOKEN_KEY)
        .and_then(|v| hex::decode(String::from_utf8_lossy(&v).trim().as_bytes()).ok())
        .filter(|raw| !raw.is_empty())?;
    let hash = Sha256::digest(&raw).to_vec();
    // One transaction: a crash cannot leave the hash stored with the clear
    // token still present (which the early return above would never delete).
    let _ = store.in_transaction(|| {
        store.meta_set(PUBLIC_JOIN_TOKEN_HASH_KEY, &hash)?;
        store.meta_delete(PUBLIC_JOIN_TOKEN_KEY);
        Ok(())
    });
    Some(hash)
}

/// Mints and returns a new public join token (3-day TTL), invalidating the old one at once.
///
/// Hash-only storage: only SHA-256(token) is kept (`PUBLIC_JOIN_TOKEN_HASH_KEY`), so the plaintext cannot
/// be shown again. `rotate=false` therefore also mints a NEW token — displaying the code rotates it.
/// Enrollment validation compares SHA-256(presented token) against the stored invite hash (see
/// `handle_enroll`), never a clear value.
///
/// A free function, because the Android server's JNI layer cannot see `ServerCore` (it lives inside the network
/// task). It uses only `Store`. A second copy of this logic there would drift apart.
pub fn public_join_token(store: &Store, _rotate: bool) -> Result<String, String> {
    let now = now_ms();
    // Migration / bookkeeping only: a valid existing hash does NOT return its plaintext (unavailable).
    let _ = public_join_token_hash(store);
    // Every public invite row, not only the one `meta` names: a crash before `meta_set` below, or two processes
    // rotating at once, leaves rows no stored token points at.
    // One transaction: two callers rotating at once (server and JNI/CLI) cannot leave two public rows.
    let mut raw = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let hash = Sha256::digest(&raw);
    store.in_transaction(|| {
        store.delete_invites_labeled(PUBLIC_JOIN_LABEL)?;
        store.create_invite(hash.as_slice(), PUBLIC_JOIN_LABEL, 0, now + PUBLIC_CODE_TTL_MS, now)?;
        store.meta_set(PUBLIC_JOIN_TOKEN_HASH_KEY, hash.as_slice())?;
        store.meta_delete(PUBLIC_JOIN_TOKEN_KEY);
        Ok(())
    })?;
    Ok(token)
}

impl ServerConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        let limits = ServerLimits::default();
        // 16 x (256 MiB mail + 1 GiB archive + 4 GiB blob) = 84 GiB.
        let total = DEFAULT_MAX_ENROLLMENTS as u64
            * (limits.max_mail_bytes + limits.max_archive_bytes + limits.max_blob_bytes);
        let blob_ttl_ms = limits.blob_ttl_ms; 
        ServerConfig {
            blob_dir: data_dir.join("blobs"),
            data_dir,
            node_mode: false,
            server_name: "Typeon Server".to_string(),
            limits,
            total_storage_budget_bytes: Some(total),
            max_enrollments: DEFAULT_MAX_ENROLLMENTS,
            blob_retention_ms: blob_ttl_ms as i64,
            archive_idle_days: DEFAULT_ARCHIVE_IDLE_DAYS,
            disk_budget_bytes: 0,
        }
    }

    /// Sets the total disk budget and splits it over `max_enrollments` (set that first): blob 6/10, archive 3/10,
    /// mail 1/10 of one device's share, never above the defaults. Otherwise the per-device quotas could add up to
    /// several times the budget.
    pub fn apply_storage_budget(&mut self, budget: u64) {
        self.total_storage_budget_bytes = Some(budget);
        let per_device = (budget / self.max_enrollments.max(1) as u64).max(8 * 1024 * 1024);
        let defaults = ServerLimits::default();
        self.limits.max_blob_bytes = (per_device * 6 / 10).min(defaults.max_blob_bytes);
        self.limits.max_archive_bytes = (per_device * 3 / 10).min(defaults.max_archive_bytes);
        self.limits.max_mail_bytes = (per_device / 10).min(defaults.max_mail_bytes);
    }
}

/// The libp2p identity is persistent: the `PeerId` must NOT change across restarts, or every distributed invite
/// code would become invalid.
pub(super) fn load_or_generate_keypair(store: &Store) -> Result<libp2p::identity::Keypair, String> {
    if let Some(bytes) = store.meta_get("libp2p_key") {
        // Never replaced here: a new key is a new PeerId, and every invite code stops working. The bytes stay for
        // recovery; deleting the `libp2p_key` meta row starts the server under a new identity.
        return libp2p::identity::Keypair::from_protobuf_encoding(&bytes)
            .map_err(|e| format!("Stored libp2p key could not be read ({e}); the server identity was not replaced"));
    }
    let kp = libp2p::identity::Keypair::generate_ed25519();
    let encoded = kp.to_protobuf_encoding().map_err(|e| e.to_string())?;
    // Insert only: a key that `meta_get` failed to read (a busy or failing DB) is not overwritten.
    store.meta_insert("libp2p_key", &encoded)?;
    Ok(kp)
}
