//! Shared whiteboard: one board per 1:1 chat or group.
//!
//! What is stored is a set of strokes per page plus the ids of erased strokes
//! (tombstones), so merging two copies of a page is "union of the strokes,
//! minus everything either side erased" and gives the same result in any
//! order.
//!
//! Traffic is built around the fact that one ratchet packet costs ~8 KB on the
//! wire while a stroke is ~100 bytes: the cost is packets, not points.
//!   * `WbOps`: strokes drawn/erased, batched per burst, sent once and never
//!     retried, to connected devices only.
//!   * `WbDigest`: sent once a burst has settled, reliable, at most one pending
//!     per board and device. It is the only packet an offline device gets for
//!     a whole drawing session; whoever sees a page differ pulls that page
//!     (`WbPageRequest` / `WbPage`).
//!
//! Every size is capped, both for what is drawn here and for what arrives, so
//! a board cannot grow past `MAX_PAGES * (MAX_PAGE_BYTES + REMOTE_PAGE_SLACK)`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ed25519_dalek::Signer as _;
use log::warn;
use ml_dsa::{MlDsa87, Signature as MlDsaSignature};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::params;
use sha2::{Digest as _, Sha256};

use crate::packet::{MessageContent, WbPageDigest, WbPageSig, WbStroke};
use crate::{current_time_ms, mono_ms, P2PCore};

/// Virtual canvas, 16:10. Every device scales this to its own screen.
pub const WIDTH: u16 = 1600;
pub const HEIGHT: u16 = 1000;
pub const MAX_PAGES: u8 = 20;
pub const MAX_STROKE_POINTS: usize = 512;
/// Stored stroke bytes per page; a full page refuses new strokes.
pub const MAX_PAGE_BYTES: usize = 48 * 1024;
/// What a page may hold beyond `MAX_PAGE_BYTES` for strokes of others: the
/// local drawing check stops at `MAX_PAGE_BYTES`, so two last strokes drawn
/// at once on a nearly full page both fit everywhere. Without it each side
/// dropped the other's and the pages differed, and were re-pulled, for good
const REMOTE_PAGE_SLACK: usize = MAX_PAGE_BYTES / 4;
pub const MAX_OPS_STROKES: usize = 64;
pub const MAX_PEN_WIDTH: u8 = 40;
// ponytail: tombstones are capped; dropped first are those for strokes this
// device never held (a peer can make up any number of those), then the oldest.
// A device that stays offline through more than this many erases on one page
// can bring an erased stroke back. Add a per-page epoch (clear = epoch + 1) if
// that ever shows up.
pub const MAX_TOMBSTONES: usize = 2048;

/// Pen has been up this long: the burst is over, send it.
const OPS_DEBOUNCE_MS: u64 = 800;
/// Nobody waits longer than this for a stroke while drawing continues.
const OPS_MAX_DELAY_MS: u64 = 3_000;
const DIGEST_DELAY_MS: u64 = 5_000;
// ponytail: two full pages with different strokes can never become equal, so
// answering a page with a digest is rate limited instead of tracked per round.
const DIGEST_REPLY_MIN_MS: u64 = 30_000;
/// Budget for what one device may make us send on one board: a whole board
/// (`MAX_PAGES` pages, or as many digests) at once, then one per this long.
/// A page answer is ~64 KB sent for an ~8 KB request.
const PULL_COST_MS: u64 = 15_000;

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS wb_strokes (
        board TEXT NOT NULL,
        page INTEGER NOT NULL,
        stroke_id BLOB NOT NULL,
        author TEXT NOT NULL,
        shade INTEGER NOT NULL,
        points BLOB NOT NULL,
        width INTEGER NOT NULL DEFAULT 0,
        sig BLOB NOT NULL DEFAULT x'',
        PRIMARY KEY (board, stroke_id)
    );
    CREATE INDEX IF NOT EXISTS wb_strokes_page ON wb_strokes (board, page);
    CREATE TABLE IF NOT EXISTS wb_tombstones (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        board TEXT NOT NULL,
        page INTEGER NOT NULL,
        stroke_id BLOB NOT NULL,
        seen INTEGER NOT NULL DEFAULT 1,
        erase_author TEXT NOT NULL DEFAULT '',
        erase_device BLOB NOT NULL DEFAULT x'',
        UNIQUE (board, stroke_id)
    );
    CREATE INDEX IF NOT EXISTS wb_tombstones_page ON wb_tombstones (board, page);
    CREATE TABLE IF NOT EXISTS wb_page_sigs (
        board TEXT NOT NULL,
        page INTEGER NOT NULL,
        device BLOB NOT NULL,
        at INTEGER NOT NULL,
        hashes BLOB NOT NULL,
        erased BLOB NOT NULL DEFAULT x'',
        sig BLOB NOT NULL,
        sig_pq BLOB NOT NULL,
        PRIMARY KEY (board, page, device)
    );
";

/// Strokes and erases not sent yet, and when the settling digest is due.
pub(crate) struct WbOutbox {
    group_id: Option<String>,
    conversation_identity_id: Option<String>,
    strokes: Vec<WbStroke>,
    erased: Vec<u8>,
    first_at: u64,
    last_at: u64,
    digest_at: u64,
    /// Digests of others that arrived while this outbox held ops, per device:
    /// answered once the outbox is sent (`wb_sweep`).
    deferred: Vec<(String, Vec<WbPageDigest>)>,
}

struct Board {
    /// `g:<group id>` or `d:<contact identity id>`.
    key: String,
    group_id: Option<String>,
    conversation_identity_id: Option<String>,
}

/// The trust-boundary check: applied to strokes drawn here and to every stroke
/// that arrives.
pub fn stroke_ok(s: &WbStroke) -> bool {
    s.id.len() == 8
        && s.page < MAX_PAGES
        && s.shade < 3
        && s.width <= MAX_PEN_WIDTH
        && !s.points.is_empty()
        && s.points.len() % 4 == 0
        && s.points.len() <= MAX_STROKE_POINTS * 4
        && s.points.chunks_exact(4).all(|p| {
            u16::from_le_bytes([p[0], p[1]]) <= WIDTH && u16::from_le_bytes([p[2], p[3]]) <= HEIGHT
        })
}

/// Most devices with a signature in one `WbPage`.
const MAX_PAGE_SIGS: usize = 512;
/// Signatures verified per packet at most, after one per (page, device): a
/// board's known devices are far fewer. Each verify is a hybrid (Ed25519 +
/// ML-DSA-87) check under the core lock, so the cap is a small bound, not 256.
const MAX_SIG_VERIFIES: usize = 32;

/// The signed stroke hashes of a packet: (page, device) -> the identity that
/// device belongs to, the hashes its signature covers, and the erased stroke
/// ids (8 bytes each) its signature covers.
type Signed = HashMap<(u8, Vec<u8>), (String, HashSet<[u8; 32]>, HashSet<Vec<u8>>)>;

/// Length prefixes keep two field splits from giving the same bytes.
fn length_prefixed(tag: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = tag.to_vec();
    for part in parts {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// What a `WbPageSig` lists for a stroke: everything of it but the author.
fn wb_stroke_hash(s: &WbStroke) -> [u8; 32] {
    Sha256::digest(length_prefixed(b"typeon-wb-stroke-v2", &[s.id.as_slice(), &[s.page, s.shade, s.width], s.points.as_slice()])).into()
}

/// What a device signs (Ed25519 + ML-DSA-87) for its strokes of one page and
/// for the erases in `WbPageSig::erased`.
/// `board` is `wb_signed_board`, `author` the identity of the device.
fn wb_page_statement(board: &str, author: &str, sig: &WbPageSig) -> Vec<u8> {
    length_prefixed(b"typeon-wb-page-sig-v2", &[
        board.as_bytes(), author.as_bytes(), sig.device.as_slice(), &[sig.page], &sig.at.to_le_bytes(), sig.hashes.as_slice(), sig.erased.as_slice(),
    ])
}

fn hash_set(hashes: &[u8]) -> HashSet<[u8; 32]> {
    hashes.chunks_exact(32).filter_map(|h| <[u8; 32]>::try_from(h).ok()).collect()
}

/// Whether a verified signature of a device of `author` covers exactly this
/// stroke. `WbStroke.sig` names the device.
fn wb_stroke_signed(signed: &Signed, stroke: &WbStroke, author: &str) -> bool {
    signed.get(&(stroke.page, stroke.sig.clone()))
        .map_or(false, |(identity, hashes, _)| identity == author && hashes.contains(&wb_stroke_hash(stroke)))
}

/// (identity, device) of every verified signature of `page` whose erased set
/// covers `id`. A cover counts only for its signer's own strokes: the caller
/// matches the identity against the held stroke's author (`wb_erase_provenance`).
fn wb_erase_signers(signed: &Signed, page: u8, id: &[u8]) -> Vec<(String, Vec<u8>)> {
    signed.iter()
        .filter(|((p, _), (_, _, erased))| *p == page && erased.contains(id))
        .map(|((_, device), (identity, _, _))| (identity.clone(), device.clone()))
        .collect()
}

/// Whether an erase may be applied, and the tombstone provenance to store with
/// it. `dropped` is `wb_author_dropped` (`Some(author)` when the author's
/// newest verified signature no longer covers the held stroke); the caller
/// computes it only when the cheaper paths do not apply. Order: own device,
/// a signed erase by the stroke's author, then the author-dropped fallback.
/// A signed erase for a stroke not held here (`held_author` is `None`) is
/// stored with the signer's identity as provenance, so it blocks only that
/// author's strokes when one arrives later; a foreign signer's does not.
fn wb_erase_provenance(signed: &Signed, page: u8, id: &[u8], held_author: Option<&str>, sender: &str, from_self: bool, dropped: Option<&str>) -> Option<(String, Vec<u8>)> {
    if from_self {
        return Some((held_author.unwrap_or(sender).to_string(), Vec::new()));
    }
    if let Some((identity, device)) = wb_erase_signers(signed, page, id)
        .into_iter()
        .find(|(identity, _)| held_author.map_or(true, |a| a == identity))
    {
        return Some((identity, device));
    }
    // Fallback: the author's own newest signature dropped the held stroke.
    (dropped == Some(sender)).then(|| (sender.to_string(), Vec::new()))
}

/// One stroke's share of the page digest hash.
fn wb_digest_item(s: &WbStroke, author: &str) -> [u8; 32] {
    Sha256::digest(length_prefixed(b"typeon-wb-digest-v1", &[&wb_stroke_hash(s), author.as_bytes(), s.sig.as_slice()])).into()
}

/// The page digest hash: SHA-256 over the sorted items. An XOR of truncated
/// items could be made equal for two different pages.
fn wb_page_hash(mut items: Vec<[u8; 32]>) -> [u8; 32] {
    items.sort_unstable();
    let mut h = Sha256::new();
    h.update(b"typeon-wb-page-digest-v2");
    for item in &items {
        h.update(item);
    }
    h.finalize().into()
}

fn noop() -> serde_json::Value {
    serde_json::json!({"type": "noop"})
}

// ------------------------------------------------------------------ storage

impl P2PCore {
    /// Stroke points are user content: sealed at rest like queued messages.
    /// `None` (no local key): the stroke is not stored, never stored in clear.
    fn wb_seal(&self, points: &[u8]) -> Option<Vec<u8>> {
        self.seal_local_blob(points)
    }

    /// `None`: the blob does not open (no key, damaged). Never handed on as
    /// points: it would be ciphertext with a wrong point count.
    fn wb_unseal(&self, stored: Vec<u8>) -> Option<Vec<u8>> {
        self.open_local_blob(&stored)
    }

    /// The board as both sides name it. `Board.key` of a 1:1 board holds the
    /// OTHER side's identity, so it differs between the two.
    fn wb_signed_board(&self, board: &Board) -> String {
        match &board.conversation_identity_id {
            Some(other) if board.group_id.is_none() => {
                let mut pair = [self.my_identity_id().unwrap_or_default(), other.clone()];
                pair.sort();
                format!("d:{}:{}", pair[0], pair[1])
            }
            _ => board.key.clone(),
        }
    }

    /// Adds the signed-erase columns to a database created before them. Fresh
    /// databases get them from `SCHEMA`; `db.rs` is where a permanent
    /// migration belongs, this only keeps an older install working until one
    /// lands there (a duplicate-column error is the columns being present).
    fn wb_ensure_erase_columns(&self) {
        let Some(conn) = &self.db else { return };
        // A cached prepare is the probe: present columns cost a cache lookup,
        // missing ones (a database from before them) get the ALTERs. Probed
        // per database, not once per process, so an account switch to an
        // older database file is covered too.
        if conn.prepare_cached("SELECT erase_author, erase_device FROM wb_tombstones LIMIT 0").is_ok()
            && conn.prepare_cached("SELECT erased FROM wb_page_sigs LIMIT 0").is_ok()
        {
            return;
        }
        let _ = conn.execute("ALTER TABLE wb_tombstones ADD COLUMN erase_author TEXT NOT NULL DEFAULT ''", []);
        let _ = conn.execute("ALTER TABLE wb_tombstones ADD COLUMN erase_device BLOB NOT NULL DEFAULT x''", []);
        let _ = conn.execute("ALTER TABLE wb_page_sigs ADD COLUMN erased BLOB NOT NULL DEFAULT x''", []);
    }

    /// Erased stroke ids of one page whose tombstone provenance is `author`,
    /// sorted (the signed bytes are canonical this way).
    fn wb_page_erased_by(&self, board: &str, page: u8, author: &str) -> Vec<Vec<u8>> {
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare_cached(
            "SELECT stroke_id FROM wb_tombstones WHERE board = ?1 AND page = ?2 AND erase_author = ?3 ORDER BY stroke_id",
        ) else { return Vec::new() };
        stmt.query_map(params![board, page, author], |r| r.get::<_, Vec<u8>>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Signs every stroke this device drew on `page` and every stroke of this
    /// identity erased on it (`wb_page_erased_by` in my name, cumulative: a
    /// newer signature replaces the older at receivers, so an erase signed
    /// once must stay in every later one or its cover is lost), with one hybrid
    /// signature (an ML-DSA-87 signature is 4.6 KB: one per stroke does not
    /// fit a page packet). Stored, and sent with the strokes.
    // ponytail: the whole hash list of the page goes out with every burst
    // (32 bytes per own stroke on it). A Merkle root with per-stroke proofs
    // if that shows on mobile data.
    fn wb_sign_page(&self, board: &Board, page: u8) -> Result<WbPageSig, String> {
        self.wb_ensure_erase_columns();
        let own_fp = self.get_active_own_device_fingerprint()?;
        let me = self.my_identity_id().ok_or("No identity")?;
        let keys = self.own_device_keys.get(&own_fp).ok_or("Missing own keys")?;
        let device = hex::decode(&own_fp).map_err(|e| e.to_string())?;
        let hashes: Vec<u8> = self.wb_page_strokes(&board.key, page).iter()
            .filter(|(s, _)| s.sig == device)
            .flat_map(|(s, _)| wb_stroke_hash(s))
            .collect();
        let erased: Vec<u8> = self.wb_page_erased_by(&board.key, page, &me).into_iter().flat_map(|id| id).collect();
        // Rising even if the clock went back: receivers keep the newest.
        let last = self.wb_page_sigs(&board.key, page).iter().filter(|s| s.device == device).map(|s| s.at).max().unwrap_or(0);
        let mut sig = WbPageSig { page, device, at: current_time_ms().max(last + 1), hashes, erased, sig: Vec::new(), sig_pq: Vec::new() };
        let statement = wb_page_statement(&self.wb_signed_board(board), &me, &sig);
        let classical: ed25519_dalek::Signature = keys.sign_sk_ed25519.sign(&statement);
        let post_quantum: MlDsaSignature<MlDsa87> = keys.sign_sk_mldsa.sign(&statement);
        sig.sig = classical.to_bytes().to_vec();
        sig.sig_pq = post_quantum.encode().to_vec();
        self.wb_store_sig(&board.key, &sig);
        Ok(sig)
    }

    /// Keeps the newest signature per board, page and device.
    fn wb_store_sig(&self, board: &str, sig: &WbPageSig) {
        self.wb_ensure_erase_columns();
        if let Some(conn) = &self.db {
            if let Err(e) = conn.execute(
                "INSERT INTO wb_page_sigs (board, page, device, at, hashes, erased, sig, sig_pq) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (board, page, device) DO UPDATE SET at = excluded.at, hashes = excluded.hashes, erased = excluded.erased, sig = excluded.sig, sig_pq = excluded.sig_pq
                 WHERE excluded.at > wb_page_sigs.at",
                params![board, sig.page, sig.device, sig.at as i64, sig.hashes, sig.erased, sig.sig, sig.sig_pq],
            ) {
                warn!("Whiteboard page signature not stored: {}", e);
            }
        }
    }

    /// The stored signature hashes of one device on one page.
    fn wb_device_sig_hashes(&self, board: &str, page: u8, device: &[u8]) -> Option<Vec<u8>> {
        self.db.as_ref()?.prepare_cached("SELECT hashes FROM wb_page_sigs WHERE board = ?1 AND page = ?2 AND device = ?3").ok()?
            .query_row(params![board, page, device], |r| r.get(0)).ok()
    }

    fn wb_page_sigs(&self, board: &str, page: u8) -> Vec<WbPageSig> {
        self.wb_ensure_erase_columns();
        let mut out = Vec::new();
        if let Some(conn) = &self.db {
            if let Ok(mut stmt) = conn.prepare("SELECT device, at, hashes, erased, sig, sig_pq FROM wb_page_sigs WHERE board = ?1 AND page = ?2") {
                let rows = stmt.query_map(params![board, page], |r| {
                    Ok(WbPageSig { page, device: r.get(0)?, at: r.get::<_, i64>(1)? as u64, hashes: r.get(2)?, erased: r.get(3)?, sig: r.get(4)?, sig_pq: r.get(5)? })
                });
                if let Ok(rows) = rows {
                    out.extend(rows.flatten());
                }
            }
        }
        out
    }

    /// The signatures of `sigs` that verify under a device this one knows
    /// (both halves, `verify_hybrid_signature`), each kept if it is the
    /// newest. A revoked device still counts: what it drew stays.
    fn wb_verified_sigs(&self, board: &Board, sigs: &[WbPageSig]) -> Signed {
        let signed_board = self.wb_signed_board(board);
        let mut out = Signed::new();
        // each verify is a full hybrid check under the core lock. Only
        // the newest signature per (page, device) can count, so verify just
        // that one, and never more than `MAX_SIG_VERIFIES` per packet.
        let mut newest: std::collections::BTreeMap<(u8, &[u8]), &WbPageSig> = std::collections::BTreeMap::new();
        for sig in sigs {
            let slot = newest.entry((sig.page, sig.device.as_slice())).or_insert(sig);
            if sig.at > slot.at {
                *slot = sig;
            }
        }
        let mut verifies = 0;
        for sig in newest.into_values() {
            if sig.page >= MAX_PAGES || sig.device.len() != 32 || sig.hashes.len() % 32 != 0 || sig.hashes.len() > (MAX_PAGE_BYTES + REMOTE_PAGE_SLACK) / 16 * 32
                || sig.erased.len() % 8 != 0 || sig.erased.len() > MAX_TOMBSTONES * 8
            {
                continue;
            }
            let fp = hex::encode(&sig.device);
            let Some(device) = self.own_devices.get(&fp).or_else(|| self.known_remote_devices.get(&fp)) else { continue };
            if verifies == MAX_SIG_VERIFIES {
                break;
            }
            verifies += 1;
            let statement = wb_page_statement(&signed_board, &device.identity_id, sig);
            if crate::verify_hybrid_signature(&statement, &sig.sig, &sig.sig_pq, device).is_err() {
                continue;
            }
            self.wb_store_sig(&board.key, sig);
            // What counts is the newest signature held after the store, not
            // the one in the packet: an older one, replayed, named strokes
            // its author had dropped since, and its erased set is likewise
            // replaced by the newest signature's.
            let held = self.wb_page_sigs(&board.key, sig.page).into_iter().find(|s| s.device == sig.device);
            let (hashes, erased) = held.as_ref().map_or_else(
                || (sig.hashes.clone(), sig.erased.clone()),
                |s| (s.hashes.clone(), s.erased.clone()),
            );
            let erased: HashSet<Vec<u8>> = erased.chunks_exact(8).filter(|id| id.len() == 8).map(|id| id.to_vec()).collect();
            out.insert((sig.page, sig.device.clone()), (device.identity_id.clone(), hash_set(&hashes), erased));
        }
        out
    }

    fn wb_is_tombstoned(&self, board: &str, id: &[u8]) -> bool {
        self.db.as_ref().map_or(false, |conn| {
            conn.prepare_cached("SELECT 1 FROM wb_tombstones WHERE board = ?1 AND stroke_id = ?2")
                .and_then(|mut stmt| stmt.query_row(params![board, id], |_| Ok(())))
                .is_ok()
        })
    }

    /// The provenance author of a tombstone: `Some("")` for one with no signed
    /// provenance (local, own-device or author-dropped), `Some(author)` for a
    /// signed erase by that author, `None` when there is no tombstone. A
    /// signed tombstone blocks only its signer's strokes (see `wb_insert_counted`).
    fn wb_tombstone_author(&self, board: &str, id: &[u8]) -> Option<String> {
        self.wb_ensure_erase_columns();
        self.db.as_ref()?.prepare_cached("SELECT erase_author FROM wb_tombstones WHERE board = ?1 AND stroke_id = ?2").ok()?
            .query_row(params![board, id], |r| r.get::<_, String>(0)).ok()
    }

    /// The author of a held stroke, without opening its points.
    fn wb_stroke_author(&self, board: &str, id: &[u8]) -> Option<String> {
        self.db.as_ref()?.prepare_cached("SELECT author FROM wb_strokes WHERE board = ?1 AND stroke_id = ?2").ok()?
            .query_row(params![board, id], |r| r.get::<_, String>(0)).ok()
    }

    /// Adds a stroke unless it is invalid, already here, erased, or the page
    /// is full. `true` = the page changed.
    #[cfg(test)]
    fn wb_insert(&self, board: &str, stroke: &WbStroke, author: &str) -> bool {
        let mut used = self.wb_page_used(board, stroke.page);
        self.wb_insert_counted(board, stroke, author, &mut used)
    }

    /// Stored stroke bytes of a page. `LENGTH` of the sealed blob.
    fn wb_page_used(&self, board: &str, page: u8) -> usize {
        self.db.as_ref().map_or(0, |conn| {
            conn.query_row(
                "SELECT COALESCE(SUM(LENGTH(points)), 0) FROM wb_strokes WHERE board = ?1 AND page = ?2",
                params![board, page],
                |r| r.get::<_, i64>(0),
            )
            // Unknown = full: a busy database must not let a page past its cap.
            .map_or(MAX_PAGE_BYTES + REMOTE_PAGE_SLACK, |n| n as usize)
        })
    }

    /// `wb_insert` for many strokes of one page: `used` is that page's
    /// `wb_page_used`, kept current here, so a whole page costs one SUM.
    fn wb_insert_counted(&self, board: &str, stroke: &WbStroke, author: &str, used: &mut usize) -> bool {
        let Some(conn) = &self.db else { return false };
        if !stroke_ok(stroke) {
            return false;
        }
        // A tombstone blocks the stroke regardless of any (pre-erase) page
        // signature covering it. A signed tombstone blocks only its signer's
        // strokes: its provenance was the best that could be checked for a
        // stroke not held at erase time, and a stroke by another author
        // proves the tombstone foreign, so it goes.
        if let Some(erase_author) = self.wb_tombstone_author(board, &stroke.id) {
            if erase_author.is_empty() || erase_author == author {
                return false;
            }
            let _ = conn.execute("DELETE FROM wb_tombstones WHERE board = ?1 AND stroke_id = ?2", params![board, stroke.id]);
        }
        let Some(sealed) = self.wb_seal(&stroke.points) else { return false };
        let added = sealed.len();
        if *used + added > MAX_PAGE_BYTES + REMOTE_PAGE_SLACK {
            return false;
        }
        let inserted = conn
            .prepare_cached(
                "INSERT OR IGNORE INTO wb_strokes (board, page, stroke_id, author, shade, points, width, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .and_then(|mut stmt| stmt.execute(params![board, stroke.page, stroke.id, author, stroke.shade, sealed, stroke.width, stroke.sig]))
            .map_or(false, |n| n > 0);
        if inserted {
            *used += added;
        }
        inserted
    }

    /// One transaction around a packet's worth of statements: a peer can send
    /// thousands, and each autocommit is a sync under the core lock.
    fn wb_tx(&self) -> Option<rusqlite::Transaction<'_>> {
        self.db.as_ref().and_then(|conn| conn.unchecked_transaction().ok())
    }

    /// Commits a `wb_tx`; a failure is logged, not dropped silently.
    fn wb_commit(tx: Option<rusqlite::Transaction<'_>>) {
        if let Some(Err(e)) = tx.map(|tx| tx.commit()) {
            warn!("Whiteboard changes not saved: {}", e);
        }
    }

    /// The page a stroke is on, if it is here.
    fn wb_stroke_page(&self, board: &str, id: &[u8]) -> Option<u8> {
        self.db.as_ref()?.prepare_cached("SELECT page FROM wb_strokes WHERE board = ?1 AND stroke_id = ?2").ok()?
            .query_row(params![board, id], |r| r.get(0)).ok()
    }

    /// Stroke ids of one page, without reading and opening the points.
    fn wb_page_ids(&self, board: &str, page: u8) -> Vec<Vec<u8>> {
        let Some(conn) = &self.db else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare_cached("SELECT stroke_id FROM wb_strokes WHERE board = ?1 AND page = ?2") else { return Vec::new() };
        let rows = stmt.query_map(params![board, page], |r| r.get::<_, Vec<u8>>(0));
        let ids: Vec<Vec<u8>> = rows.map(|rows| rows.flatten().collect()).unwrap_or_default();
        ids
    }

    /// Enforces `MAX_TOMBSTONES` on the pages a packet touched. Once per
    /// packet, not per erase, and never a count over the whole board.
    fn wb_trim_tombstones(&self, board: &str, pages: &BTreeSet<u8>) {
        let Some(conn) = &self.db else { return };
        // a count per page first; the sorted delete runs only for a
        // page over the cap.
        let over: Vec<u8> = pages.iter().copied().filter(|page| {
            conn.prepare_cached("SELECT COUNT(*) FROM wb_tombstones WHERE board = ?1 AND page = ?2")
                .and_then(|mut stmt| stmt.query_row(params![board, page], |r| r.get::<_, i64>(0)))
                .map_or(false, |n| n > MAX_TOMBSTONES as i64)
        }).collect();
        for page in over {
            // Never evict a tombstone for a stroke this device still holds:
            // evicting it would let that stroke (or a copy of it) come back.
            // Held tombstones do not count toward the cap, so a page may stay
            // over it by at most the strokes it holds (bounded by the page cap).
            let _ = conn.execute(
                "DELETE FROM wb_tombstones WHERE seq IN (
                    SELECT seq FROM wb_tombstones t WHERE board = ?1 AND page = ?2
                    AND NOT EXISTS (SELECT 1 FROM wb_strokes s WHERE s.board = t.board AND s.stroke_id = t.stroke_id)
                    ORDER BY seen DESC, seq DESC LIMIT -1 OFFSET ?3)",
                params![board, page, MAX_TOMBSTONES as i64],
            );
        }
    }

    /// Token bucket (as a virtual clock in `wb_reply_at`) for what `peer_fp`
    /// may make us send on a board. `false` = over budget, drop the request.
    fn wb_pull_allowed(&mut self, kind: &str, board: &str, peer_fp: &str, units: u64) -> bool {
        self.wb_cost_allowed(kind, board, peer_fp, units * PULL_COST_MS)
    }

    /// `wb_pull_allowed` with the cost in ms of budget (a fraction of a unit).
    fn wb_cost_allowed(&mut self, kind: &str, board: &str, peer_fp: &str, cost_ms: u64) -> bool {
        // Monotonic: this budget is in-memory only, a wall-clock jump must
        // not reset or freeze it.
        let now = mono_ms();
        let slot = (format!("{}#{}", board, kind), peer_fp.to_string());
        let due = self.wb_reply_at.get(&slot).copied().unwrap_or(0).max(now) + cost_ms;
        if due - now > MAX_PAGES as u64 * PULL_COST_MS {
            warn!("Whiteboard {} from {} dropped: over budget", kind, &peer_fp[..peer_fp.len().min(8)]);
            return false;
        }
        self.wb_reply_at.insert(slot, due);
        true
    }

    /// Erases a stroke and remembers its id so a late copy cannot come back.
    /// Returns the page of the stroke if it was here. The caller runs
    /// `wb_trim_tombstones` when it is done. `erase_author`/`erase_device` are
    /// the provenance of the erase (`""` = none); a signed provenance upgrades
    /// a previously unprovenanced tombstone of the same id, never downgrades one.
    fn wb_erase_provenanced(&self, board: &str, hint_page: u8, id: &[u8], erase_author: &str, erase_device: &[u8]) -> Option<u8> {
        self.wb_ensure_erase_columns();
        let conn = self.db.as_ref()?;
        if id.len() != 8 || hint_page >= MAX_PAGES {
            return None;
        }
        let live = self.wb_stroke_page(board, id);
        let page = live.unwrap_or(hint_page);
        let deleted = conn
            .prepare_cached("DELETE FROM wb_strokes WHERE board = ?1 AND stroke_id = ?2")
            .and_then(|mut stmt| stmt.execute(params![board, id]));
        let tombstoned = conn
            .prepare_cached(
                "INSERT INTO wb_tombstones (board, page, stroke_id, seen, erase_author, erase_device) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (board, stroke_id) DO UPDATE SET erase_author = excluded.erase_author, erase_device = excluded.erase_device
                 WHERE wb_tombstones.erase_author = '' AND excluded.erase_author <> ''",
            )
            .and_then(|mut stmt| stmt.execute(params![board, page, id, live.is_some(), erase_author, erase_device]));
        if let Err(e) = deleted.and(tombstoned) {
            warn!("Whiteboard erase not stored: {}", e);
        }
        live
    }

    #[cfg(test)]
    fn wb_erase(&self, board: &str, hint_page: u8, id: &[u8]) -> Option<u8> {
        self.wb_erase_provenanced(board, hint_page, id, "", &[])
    }

    /// `(page, author, signing device, stroke hash)` of a held stroke.
    fn wb_held_stroke(&self, board: &str, id: &[u8]) -> Option<(u8, String, Vec<u8>, [u8; 32])> {
        let conn = self.db.as_ref()?;
        let (page, author, shade, points, width, sig): (u8, String, u8, Vec<u8>, u8, Vec<u8>) = conn
            .prepare_cached("SELECT page, author, shade, points, width, sig FROM wb_strokes WHERE board = ?1 AND stroke_id = ?2").ok()?
            .query_row(params![board, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).ok()?;
        let points = self.wb_unseal(points)?;
        let stroke = WbStroke { id: id.to_vec(), page, shade, author: 0, width, points, sig: sig.clone() };
        Some((page, author, sig, wb_stroke_hash(&stroke)))
    }

    /// The author of a held stroke if that author's newest stored (verified)
    /// page signature no longer covers it: the author dropped it, so an erase
    /// of it is the author's own. `None` for a stroke not held here, held by
    /// an author with no verified signature on file, or still covered by that
    /// signature. This is the fallback authorization for an erase: the primary
    /// one is the author's signature over its erased set (`wb_erase_provenance`),
    /// which also covers strokes not held here.
    fn wb_author_dropped(&self, board: &str, id: &[u8]) -> Option<String> {
        let (page, author, sig_device, hash) = self.wb_held_stroke(board, id)?;
        let hashes = self.wb_device_sig_hashes(board, page, &sig_device)?;
        (!hash_set(&hashes).contains(&hash)).then_some(author)
    }

    /// Pages that hold strokes: stroke count and a SHA-256 over the sorted
    /// per-stroke hashes (id, page, shade, width, points, author, signing
    /// device), so two copies with the same ids but different content do not
    /// compare equal.
    fn wb_digest(&self, board: &str) -> Vec<WbPageDigest> {
        let mut pages: BTreeMap<u8, Vec<[u8; 32]>> = BTreeMap::new();
        if let Some(conn) = &self.db {
            if let Ok(mut stmt) = conn.prepare("SELECT page, stroke_id, shade, points, author, width, sig FROM wb_strokes WHERE board = ?1") {
                let rows = stmt.query_map(params![board], |r| {
                    Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, u8>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, String>(4)?, r.get::<_, u8>(5)?, r.get::<_, Vec<u8>>(6)?))
                });
                if let Ok(rows) = rows {
                    for (page, id, shade, points, author, width, sig) in rows.flatten() {
                        // A row that does not open counts with empty points:
                        // it still differs from a peer's good copy.
                        let points = self.wb_unseal(points).unwrap_or_default();
                        let stroke = WbStroke { id, page, shade, author: 0, width, points, sig };
                        pages.entry(page).or_default().push(wb_digest_item(&stroke, &author));
                    }
                }
            }
        }
        pages.into_iter().map(|(page, items)| WbPageDigest { page, count: items.len() as u32, hash: wb_page_hash(items) }).collect()
    }

    /// Drops the strokes of authors no longer on the board (a removed group
    /// member). Nobody can hand them on to a device that joins later
    /// (`wb_on_page` takes participants' strokes only), so old and new devices
    /// would differ for good and re-pull the page after every digest.
    fn wb_prune_departed(&self, board: &Board) {
        // An unknown group or identity would make everyone "departed".
        if self.my_identity_id().is_none() || board.group_id.as_ref().map_or(false, |g| !self.groups.contains_key(g)) {
            return;
        }
        let Some(conn) = &self.db else { return };
        let participants = self.wb_participants(board);
        let mut authors: Vec<String> = Vec::new();
        if let Ok(mut stmt) = conn.prepare_cached("SELECT DISTINCT author FROM wb_strokes WHERE board = ?1") {
            if let Ok(rows) = stmt.query_map(params![board.key], |r| r.get::<_, String>(0)) {
                authors = rows.flatten().collect();
            }
        }
        for author in authors.iter().filter(|a| !participants.contains(*a)) {
            if let Err(e) = conn.execute("DELETE FROM wb_strokes WHERE board = ?1 AND author = ?2", params![board.key, author]) {
                warn!("Whiteboard strokes of a departed author not removed: {}", e);
            }
        }
    }

    fn wb_page_strokes(&self, board: &str, page: u8) -> Vec<(WbStroke, String)> {
        let mut out = Vec::new();
        if let Some(conn) = &self.db {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT stroke_id, shade, points, author, width, sig FROM wb_strokes WHERE board = ?1 AND page = ?2 ORDER BY rowid",
            ) {
                let rows = stmt.query_map(params![board, page], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u8>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, String>(3)?, r.get::<_, u8>(4)?, r.get::<_, Vec<u8>>(5)?))
                });
                if let Ok(rows) = rows {
                    for (id, shade, points, author, width, sig) in rows.flatten() {
                        let Some(points) = self.wb_unseal(points) else {
                            warn!("Whiteboard stroke skipped: stored points do not open");
                            continue;
                        };
                        out.push((WbStroke { id, page, shade, author: 0, width, points, sig }, author));
                    }
                }
            }
        }
        out
    }

    fn wb_page_tombstones(&self, board: &str, page: u8) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(conn) = &self.db {
            if let Ok(mut stmt) = conn.prepare("SELECT stroke_id FROM wb_tombstones WHERE board = ?1 AND page = ?2") {
                if let Ok(rows) = stmt.query_map(params![board, page], |r| r.get::<_, Vec<u8>>(0)) {
                    for id in rows.flatten() {
                        out.extend_from_slice(&id);
                    }
                }
            }
        }
        out
    }

    /// Bit per page that someone else changed and nobody looked at here yet.
    fn wb_unread(&self, board: &str) -> u32 {
        self.db.as_ref().map_or(0, |conn| {
            conn.query_row("SELECT v FROM app_meta WHERE k = ?1", params![format!("wb_unread:{}", board)], |r| r.get::<_, i64>(0))
                .unwrap_or(0) as u32
        })
    }

    fn wb_set_unread(&self, board: &str, mask: u32) {
        let Some(conn) = &self.db else { return };
        let key = format!("wb_unread:{}", board);
        let _ = if mask == 0 {
            conn.execute("DELETE FROM app_meta WHERE k = ?1", params![key])
        } else {
            conn.execute("INSERT OR REPLACE INTO app_meta (k, v) VALUES (?1, ?2)", params![key, mask as i64])
        };
    }

    /// Removes a board for good: its chat was cleared or no longer exists.
    pub(crate) fn wb_delete_board(&mut self, group_id: Option<&str>, identity_id: Option<&str>) {
        let key = match (group_id, identity_id) {
            (Some(gid), _) => format!("g:{}", gid),
            (None, Some(id)) => format!("d:{}", id),
            (None, None) => return,
        };
        if let Some(conn) = &self.db {
            for table in ["wb_strokes", "wb_tombstones", "wb_page_sigs"] {
                if let Err(e) = conn.execute(&format!("DELETE FROM {} WHERE board = ?1", table), params![key]) {
                    warn!("Whiteboard not deleted from {}: {}", table, e);
                }
            }
        }
        self.wb_set_unread(&key, 0);
        self.wb_outbox.remove(&key);
        // Slots are `<board>` or `<board>#<kind>`; a key may hold '#' itself.
        self.wb_reply_at.retain(|(board, _), _| board != &key && !board.strip_prefix(key.as_str()).map_or(false, |rest| rest.starts_with('#')));
        // Queued whiteboard packets of this board would be retried to its
        // former participants until the generic give-up.
        let (g, c) = (group_id.map(str::to_string), if group_id.is_none() { identity_id.map(str::to_string) } else { None });
        let stale: Vec<String> = self.awaiting_confirmation.iter()
            .filter(|(_, p)| matches!(
                &p.regen_content,
                Some(MessageContent::WbDigest { group_id: pg, conversation_identity_id: pc, .. }
                    | MessageContent::WbOps { group_id: pg, conversation_identity_id: pc, .. })
                    if *pg == g && *pc == c
            ))
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            self.awaiting_confirmation.remove(&id);
            self.remove_durable_retry(&id);
        }
    }
}

// ------------------------------------------------------------------ sending

impl P2PCore {
    /// The board of the chat a UI call names: `group_id`, or the 1:1 chat with
    /// the owner of `peer_fp` when `group_id` is empty.
    fn wb_board(&self, peer_fp: &str, group_id: &str) -> Result<Board, String> {
        if !group_id.is_empty() {
            if !self.groups.contains_key(group_id) {
                return Err("Unknown group".to_string());
            }
            return Ok(Board { key: format!("g:{}", group_id), group_id: Some(group_id.to_string()), conversation_identity_id: None });
        }
        let identity_id = self.known_remote_devices.get(peer_fp).map(|d| d.identity_id.clone()).ok_or("Unknown peer")?;
        Ok(Board { key: format!("d:{}", identity_id), group_id: None, conversation_identity_id: Some(identity_id) })
    }

    /// Everyone who draws on the board, sorted by identity id. The order is
    /// the same on every device, and it is what the colours are derived from.
    fn wb_participants(&self, board: &Board) -> Vec<String> {
        let mut ids = match (&board.group_id, &board.conversation_identity_id) {
            (Some(gid), _) => self.groups.get(gid).map(|g| g.member_identity_ids()).unwrap_or_default(),
            (None, Some(id)) => vec![id.clone()],
            (None, None) => Vec::new(),
        };
        ids.extend(self.my_identity_id());
        ids.sort();
        ids.dedup();
        ids
    }

    /// Every device that shows this board: the participants' devices and my
    /// own other devices. A device unseen for a week is left out, like
    /// `sibling_active_devices` does.
    fn wb_targets(&self, board: &Board) -> Vec<String> {
        let participants = self.wb_participants(board);
        let own_fp = self.get_active_own_device_fingerprint().ok();
        let mut targets: Vec<String> = self.known_remote_devices.values()
            .filter(|d| d.is_active && participants.contains(&d.identity_id))
            .filter(|d| !self.deleted_identities.contains(&d.identity_id))
            // Only over an established session. A whiteboard packet must never start a handshake of its own. Such a handshake would race the chat screen's and split the sessions.
            .filter(|d| self.ratchets.contains_key(&d.device_fingerprint))
            // Never stamped (0) counts as recent, as in `sibling_active_devices`.
            .filter(|d| self.device_recently_seen(&d.device_fingerprint))
            .map(|d| d.device_fingerprint.clone())
            .filter(|fp| own_fp.as_deref() != Some(fp.as_str()))
            .collect();
        targets.sort();
        targets.dedup();
        targets
    }

    fn wb_queue(&mut self, board: &Board) -> &mut WbOutbox {
        let now = current_time_ms();
        let outbox = self.wb_outbox.entry(board.key.clone()).or_insert_with(|| WbOutbox {
            group_id: board.group_id.clone(),
            conversation_identity_id: board.conversation_identity_id.clone(),
            strokes: Vec::new(),
            erased: Vec::new(),
            first_at: now,
            last_at: now,
            digest_at: 0,
            deferred: Vec::new(),
        });
        if outbox.strokes.is_empty() && outbox.erased.is_empty() {
            outbox.first_at = now;
        }
        outbox.last_at = now;
        outbox.digest_at = now + DIGEST_DELAY_MS;
        outbox
    }

    /// Sends the queued strokes/erases as one packet per device.
    fn wb_flush_ops(&mut self, key: &str) {
        let Some(outbox) = self.wb_outbox.get_mut(key) else { return };
        if outbox.strokes.is_empty() && outbox.erased.is_empty() {
            return;
        }
        let board = Board {
            key: key.to_string(),
            group_id: outbox.group_id.clone(),
            conversation_identity_id: outbox.conversation_identity_id.clone(),
        };
        let (strokes, erased) = (std::mem::take(&mut outbox.strokes), std::mem::take(&mut outbox.erased));
        // One signature per page of the burst, not one per stroke. Erase-only
        // pages are signed too: the fresh signature no longer lists the erased
        // strokes as hashes, and its `erased` set signs this identity's erases
        // of the page, which is what authorizes receivers to apply them.
        let mut pages: BTreeSet<u8> = strokes.iter().map(|s| s.page).collect();
        pages.extend(erased.chunks_exact(9).map(|r| r[0]).filter(|p| *p < MAX_PAGES));
        let sigs: Vec<WbPageSig> = pages.into_iter()
            .filter_map(|page| self.wb_sign_page(&board, page).map_err(|e| warn!("Whiteboard page not signed: {}", e)).ok())
            .collect();
        let content = MessageContent::WbOps {
            group_id: board.group_id.clone(),
            conversation_identity_id: board.conversation_identity_id.clone(),
            strokes,
            erased,
            sigs,
        };
        // Connected devices only: the rest get the settling digest and pull the
        // pages (one server deposit per session instead of one per burst).
        let targets: Vec<String> = self.wb_targets(&board).into_iter().filter(|fp| self.is_connected_to_device(fp)).collect();
        for fp in targets {
            if let Err(e) = self.send_message_content(fp, &content, None) {
                warn!("Whiteboard ops not sent: {}", e);
            }
        }
    }

    /// Reliable, but only the newest digest of a board stays queued per
    /// device (same idea as `sync_read_state`).
    fn wb_send_digest(&mut self, board: &Board, targets: Vec<String>) {
        self.wb_prune_departed(board);
        let content = MessageContent::WbDigest {
            group_id: board.group_id.clone(),
            conversation_identity_id: board.conversation_identity_id.clone(),
            pages: self.wb_digest(&board.key),
        };
        let stale: Vec<String> = self.awaiting_confirmation.iter()
            .filter(|(_, p)| targets.contains(&p.peer_device_fingerprint))
            .filter(|(_, p)| matches!(
                &p.regen_content,
                Some(MessageContent::WbDigest { group_id: g, conversation_identity_id: c, .. })
                    if *g == board.group_id && *c == board.conversation_identity_id
            ))
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            self.awaiting_confirmation.remove(&id);
            self.remove_durable_retry(&id);
            // Its server copy too: an offline device needs only the newest.
            self.cancel_server_deposit(&id);
            self.forget_server_deposit(&id);
        }
        for fp in targets {
            if let Err(e) = self.send_message_content(fp, &content, None) {
                warn!("Whiteboard digest not sent: {}", e);
            }
        }
    }

    /// Runs the two timers. Called from the poll loop, after each stroke or
    /// erase, and from the UI's pen-up timer (`whiteboardTick`), so it does not
    /// depend on the poll cadence.
    pub(crate) fn wb_sweep(&mut self) {
        if self.wb_outbox.is_empty() {
            return;
        }
        let now = current_time_ms();
        let keys: Vec<String> = self.wb_outbox.keys().cloned().collect();
        for key in keys {
            let Some(outbox) = self.wb_outbox.get(&key) else { continue };
            let has_ops = !outbox.strokes.is_empty() || !outbox.erased.is_empty();
            if has_ops {
                if now.saturating_sub(outbox.last_at) >= OPS_DEBOUNCE_MS || now.saturating_sub(outbox.first_at) >= OPS_MAX_DELAY_MS {
                    self.wb_flush_ops(&key);
                }
            } else if now >= outbox.digest_at {
                // At most one digest per board per PULL_COST_MS: the
                // receiver's digest budget refills at that rate, and drops
                // (but acks) what comes faster. The last one is only delayed.
                let sent_slot = (format!("{}#sent", key), String::new());
                let last = self.wb_reply_at.get(&sent_slot).copied().unwrap_or(0);
                if now.saturating_sub(last) < PULL_COST_MS {
                    if let Some(o) = self.wb_outbox.get_mut(&key) {
                        o.digest_at = last + PULL_COST_MS;
                    }
                    continue;
                }
                self.wb_reply_at.insert(sent_slot, now);
                let Some(outbox) = self.wb_outbox.remove(&key) else { continue };
                let board = Board { key, group_id: outbox.group_id, conversation_identity_id: outbox.conversation_identity_id };
                let targets = self.wb_targets(&board);
                self.wb_send_digest(&board, targets);
                for (peer_fp, pages) in outbox.deferred {
                    self.wb_on_digest(&peer_fp, board.group_id.clone(), board.conversation_identity_id.clone(), pages);
                }
            }
        }
    }

    /// A stroke drawn on this device. `points`: little-endian u16 x,y pairs.
    /// A stroke longer than `MAX_STROKE_POINTS` is stored as several strokes
    /// that share their end points. Returns the stroke ids as hex (16 digits
    /// each), which is what the UI needs to undo the stroke.
    pub(crate) fn wb_add_stroke(&mut self, peer_fp: &str, group_id: &str, page: u8, shade: u8, width: u8, points: &[u8]) -> Result<String, String> {
        let board = self.wb_board(peer_fp, group_id)?;
        let me = self.my_identity_id().ok_or("No identity")?;
        // A stroke larger than a whole page can never be stored: refused
        // before it is split and copied.
        if points.is_empty() || points.len() % 4 != 0 || points.len() > MAX_PAGE_BYTES {
            return Err("Invalid stroke".to_string());
        }
        // `WbStroke.sig`: this device. Its page signature follows when the
        // burst is sent (`wb_flush_ops`).
        let device = hex::decode(self.get_active_own_device_fingerprint()?).map_err(|e| e.to_string())?;
        let step = (MAX_STROKE_POINTS - 1) * 4;
        let mut start = 0;
        let mut segments = Vec::new();
        loop {
            let end = (start + MAX_STROKE_POINTS * 4).min(points.len());
            let mut id = vec![0u8; 8];
            OsRng.fill_bytes(&mut id);
            let stroke = WbStroke { id, page, shade, author: 0, width, points: points[start..end].to_vec(), sig: device.clone() };
            if !stroke_ok(&stroke) {
                return Err("Invalid stroke".to_string());
            }
            segments.push(stroke);
            if end == points.len() {
                break;
            }
            start += step;
        }
        // All segments or none: the UI gets no ids on an error, so a stroke
        // stored in part could be neither shown nor undone, yet went to peers.
        let mut used = self.wb_page_used(&board.key, page);
        let sealing = self.wb_seal(&[]).ok_or("Stroke not stored")?.len(); // what `wb_seal` adds per stroke
        if used + segments.iter().map(|s| s.points.len() + sealing).sum::<usize>() > MAX_PAGE_BYTES {
            return Err("Page full".to_string());
        }
        // Insert every segment first: if one fails, the ones already stored
        // are deleted again and nothing was queued or sent, so the caller
        // never believes a partial stroke is whole (and undoable).
        let mut inserted: Vec<Vec<u8>> = Vec::new();
        for stroke in &segments {
            if !self.wb_insert_counted(&board.key, stroke, &me, &mut used) {
                if let Some(conn) = &self.db {
                    for id in &inserted {
                        let _ = conn.execute(
                            "DELETE FROM wb_strokes WHERE board = ?1 AND stroke_id = ?2",
                            params![board.key, id],
                        );
                    }
                }
                return Err("Stroke not stored".to_string());
            }
            inserted.push(stroke.id.clone());
        }
        let mut ids = String::new();
        for stroke in segments {
            ids.push_str(&hex::encode(&stroke.id));
            // The receiver drops a whole packet over `MAX_OPS_STROKES`.
            if self.wb_outbox.get(&board.key).map_or(false, |o| o.strokes.len() >= MAX_OPS_STROKES) {
                self.wb_flush_ops(&board.key);
            }
            self.wb_queue(&board).strokes.push(stroke);
        }
        // Continuous drawing never reaches the debounce; this enforces the maximum delay.
        self.wb_sweep();
        // Nothing stored (database error): an error, not an empty success.
        // The screen took "" for a stroke without id and reloaded the page,
        // so the stroke vanished without a word.
        if ids.is_empty() {
            return Err("Stroke not stored".to_string());
        }
        Ok(ids)
    }

    /// Strokes erased on this device. `ids`: 8 bytes per stroke.
    pub(crate) fn wb_erase_strokes(&mut self, peer_fp: &str, group_id: &str, ids: &[u8]) -> Result<(), String> {
        let board = self.wb_board(peer_fp, group_id)?;
        // One transaction for the database part, then the outbox.
        let tx = self.wb_tx();
        let mut erased: Vec<(u8, &[u8])> = Vec::new();
        for id in ids.chunks_exact(8) {
            // Not here: no tombstone on a guessed page that nobody hears of.
            let Some(live) = self.wb_stroke_page(&board.key, id) else { continue };
            // Provenance by the stroke's author, captured before it goes: it is
            // what `wb_sign_page` signs at flush when the author is me. Erasing
            // another's stroke stays unprovenanced here and unsigned at flush.
            let author = self.wb_stroke_author(&board.key, id).unwrap_or_default();
            if let Some(page) = self.wb_erase_provenanced(&board.key, live, id, &author, &[]) {
                erased.push((page, id));
            }
        }
        let touched: BTreeSet<u8> = erased.iter().map(|(page, _)| *page).collect();
        self.wb_trim_tombstones(&board.key, &touched);
        Self::wb_commit(tx);
        for (page, id) in erased {
            // The receiver drops a whole packet over this many bytes of erase records (9 per record).
            if self.wb_outbox.get(&board.key).map_or(false, |o| o.erased.len() >= MAX_TOMBSTONES * 9) {
                self.wb_flush_ops(&board.key);
            }
            let outbox = self.wb_queue(&board);
            // Drawn and erased within one burst: nobody else has it.
            if let Some(at) = outbox.strokes.iter().position(|s| s.id == id) {
                outbox.strokes.remove(at);
            } else {
                outbox.erased.push(page);
                outbox.erased.extend_from_slice(id);
            }
        }
        self.wb_sweep();
        Ok(())
    }

    /// The board panel was opened: tell connected devices what this device
    /// has, so anything missed on either side is pulled now.
    pub(crate) fn wb_open(&mut self, peer_fp: &str, group_id: &str) -> Result<(), String> {
        let board = self.wb_board(peer_fp, group_id)?;
        // A UI reopen loop must not spam digests: a burst, then one per PULL_COST_MS.
        if !self.wb_pull_allowed("open", &board.key, "self", 1) {
            return Ok(());
        }
        let targets: Vec<String> = self.wb_targets(&board).into_iter().filter(|fp| self.is_connected_to_device(fp)).collect();
        self.wb_send_digest(&board, targets);
        Ok(())
    }

    pub(crate) fn wb_mark_read(&mut self, peer_fp: &str, group_id: &str, page: u8) -> Result<(), String> {
        let board = self.wb_board(peer_fp, group_id)?;
        if page < MAX_PAGES {
            let mask = self.wb_unread(&board.key);
            self.wb_set_unread(&board.key, mask & !(1u32 << page));
        }
        Ok(())
    }

    /// `{"pages", "unread", "me", "participants": [{"id", "name"}]}` —
    /// `pages` is the number of pages in use, `unread` a bit per page, `me`
    /// this account's index in `participants` (the colour order).
    pub(crate) fn wb_info(&self, peer_fp: &str, group_id: &str) -> Result<String, String> {
        let board = self.wb_board(peer_fp, group_id)?;
        let me = self.my_identity_id().unwrap_or_default();
        let participants = self.wb_participants(&board);
        let names: Vec<serde_json::Value> = participants.iter().map(|id| {
            let name = if *id == me {
                self.own_display_name()
            } else {
                self.identity_to_contact.get(id).and_then(|cid| self.contacts.get(cid)).map(|c| c.display_name.clone())
            };
            serde_json::json!({"id": id, "name": name.unwrap_or_else(|| id.chars().take(8).collect())})
        }).collect();
        // The highest page in use: `wb_digest` unsealed every stroke for it.
        let pages = self.db.as_ref()
            .and_then(|c| c.query_row("SELECT MAX(page) FROM wb_strokes WHERE board = ?1", params![board.key], |r| r.get::<_, Option<u32>>(0)).ok())
            .flatten()
            .map_or(1, |p| p + 1);
        Ok(serde_json::json!({
            "pages": pages,
            "unread": self.wb_unread(&board.key),
            "me": participants.iter().position(|id| *id == me),
            "participants": names,
        }).to_string())
    }

    /// One page for drawing. Per stroke: id (8), shade (1), author index into
    /// the `wb_info` participants or 255 (1), width (1), point count (u16 LE),
    /// points.
    pub(crate) fn wb_page_blob(&self, peer_fp: &str, group_id: &str, page: u8) -> Vec<u8> {
        let Ok(board) = self.wb_board(peer_fp, group_id) else { return Vec::new() };
        let participants = self.wb_participants(&board);
        let mut out = Vec::new();
        for (stroke, author) in self.wb_page_strokes(&board.key, page) {
            let index = participants.iter().position(|id| *id == author).map_or(255, |i| i.min(254) as u8);
            out.extend_from_slice(&stroke.id);
            out.push(stroke.shade);
            out.push(index);
            out.push(stroke.width);
            out.extend_from_slice(&((stroke.points.len() / 4) as u16).to_le_bytes());
            out.extend_from_slice(&stroke.points);
        }
        out
    }
}

// ---------------------------------------------------------------- receiving

impl P2PCore {
    /// The authorization gate of every incoming whiteboard packet: which board
    /// it is for, who sent it, and whether that was one of my own devices.
    /// `None` = the sender has no business on that board.
    ///
    /// The sender is the identity this device is REGISTERED under, not a field
    /// of the packet. A group board needs a member; a 1:1 board is the
    /// sender's own, and only my own devices may name another one.
    fn wb_incoming_board(&self, peer_fp: &str, group_id: &Option<String>, conversation_identity_id: &Option<String>) -> Option<(Board, String, bool)> {
        let me = self.my_identity_id()?;
        let sender = self.known_remote_devices.get(peer_fp)?.identity_id.clone();
        let from_self = sender == me;
        if let Some(gid) = group_id {
            if !self.groups.get(gid)?.is_member(&sender) || (!from_self && self.is_blocked(&sender)) {
                warn!("Whiteboard packet rejected: sender is not a member (group={})", gid);
                return None;
            }
            let board = Board { key: format!("g:{}", gid), group_id: Some(gid.clone()), conversation_identity_id: None };
            return Some((board, sender, from_self));
        }
        let identity = if from_self { conversation_identity_id.clone()? } else { sender.clone() };
        if !self.identity_to_contact.contains_key(&identity) || self.is_blocked(&identity) {
            return None;
        }
        let board = Board { key: format!("d:{}", identity), group_id: None, conversation_identity_id: Some(identity) };
        Some((board, sender, from_self))
    }

    /// The UI event for changed pages; marks them unread unless I drew them.
    fn wb_changed(&self, board: &Board, pages: &BTreeSet<u8>, mark_unread: bool) -> serde_json::Value {
        if pages.is_empty() {
            return noop();
        }
        let mut mask = self.wb_unread(&board.key);
        if mark_unread {
            mask = pages.iter().fold(mask, |m, p| m | (1u32 << p));
            self.wb_set_unread(&board.key, mask);
        }
        let pages: Vec<u8> = pages.iter().copied().collect();
        match (&board.group_id, &board.conversation_identity_id) {
            (Some(gid), _) => serde_json::json!({"type": "whiteboard", "group_id": gid, "pages": pages, "unread": mask, "new": mark_unread}),
            (None, Some(id)) => serde_json::json!({
                "type": "whiteboard", "peer": self.canonical_device_for_identity(id).unwrap_or_default(),
                "pages": pages, "unread": mask, "new": mark_unread
            }),
            (None, None) => noop(),
        }
    }

    pub(crate) fn wb_on_ops(&mut self, peer_fp: &str, group_id: Option<String>, conversation_identity_id: Option<String>, strokes: Vec<WbStroke>, erased: Vec<u8>, sigs: Vec<WbPageSig>) -> serde_json::Value {
        let Some((board, sender, from_self)) = self.wb_incoming_board(peer_fp, &group_id, &conversation_identity_id) else { return noop() };
        if strokes.len() > MAX_OPS_STROKES || sigs.len() > MAX_PAGES as usize || erased.len() % 9 != 0 || erased.len() > MAX_TOMBSTONES * 9 {
            return noop();
        }
        // Each erase record is three statements under the core lock: 1/256 of
        // a budget unit each (clearing a full page is a few units, one erased
        // stroke ~60 ms of budget). Over the budget only the erase records
        // are skipped; the signed strokes still count.
        let erase_cost = (erased.len() / 9) as u64 * PULL_COST_MS / 256;
        let erased = if !erased.is_empty() && !self.wb_cost_allowed("erase", &board.key, peer_fp, erase_cost) {
            Vec::new()
        } else {
            erased
        };
        let mut pages = BTreeSet::new();
        let mut drew = false;
        let tx = self.wb_tx();
        let signed = self.wb_verified_sigs(&board, &sigs);
        // One SUM per page of the packet, not one per stroke.
        let mut used: HashMap<u8, usize> = HashMap::new();
        for stroke in &strokes {
            let used = used.entry(stroke.page).or_insert_with(|| self.wb_page_used(&board.key, stroke.page));
            // The author is whoever sent the packet, never a field in it. Its
            // signature is stored: without it nobody could hand the stroke on.
            if !wb_stroke_signed(&signed, stroke, &sender) {
                continue;
            }
            if self.wb_insert_counted(&board.key, stroke, &sender, used) {
                pages.insert(stroke.page);
                drew = true;
            }
        }
        let mut touched = BTreeSet::new();
        for record in erased.chunks_exact(9) {
            // Apply an erase only from an own device, under a verified
            // signature of the stroke's author covering this id, or for a held
            // stroke of the sender's own that the sender's newest verified
            // signature no longer covers (the author dropped it). Anything
            // else — unsigned, or signed by someone else — is dropped,
            // tombstone and all.
            let held_author = self.wb_stroke_author(&board.key, &record[1..]);
            let signed_cover = wb_erase_signers(&signed, record[0], &record[1..])
                .iter().any(|(identity, _)| held_author.as_deref().map_or(true, |a| a == identity));
            let dropped = if from_self || signed_cover { None } else { self.wb_author_dropped(&board.key, &record[1..]) };
            let Some((erase_author, erase_device)) = wb_erase_provenance(&signed, record[0], &record[1..], held_author.as_deref(), &sender, from_self, dropped.as_deref()) else {
                continue;
            };
            touched.insert(record[0]);
            if let Some(page) = self.wb_erase_provenanced(&board.key, record[0], &record[1..], &erase_author, &erase_device) {
                pages.insert(page);
                touched.insert(page);
            }
        }
        if !touched.is_empty() {
            self.wb_trim_tombstones(&board.key, &touched);
        }
        Self::wb_commit(tx);
        self.wb_changed(&board, &pages, !from_self && drew)
    }

    /// Their board summary: pull every page that differs from mine.
    pub(crate) fn wb_on_digest(&mut self, peer_fp: &str, group_id: Option<String>, conversation_identity_id: Option<String>, pages: Vec<WbPageDigest>) -> serde_json::Value {
        let Some((board, _, _)) = self.wb_incoming_board(peer_fp, &group_id, &conversation_identity_id) else { return noop() };
        if pages.len() > MAX_PAGES as usize {
            return noop();
        }
        // Strokes of mine are still on their way out: the pages differ only
        // by those, and pulling now moved two full pages each time one side
        // paused while both were drawing. The digest is answered after my
        // own (newest per device kept).
        if let Some(o) = self.wb_outbox.get_mut(&board.key).filter(|o| !o.strokes.is_empty() || !o.erased.is_empty()) {
            o.deferred.retain(|(fp, _)| fp != peer_fp);
            o.deferred.push((peer_fp.to_string(), pages));
            return noop();
        }
        if !self.wb_pull_allowed("digest", &board.key, peer_fp, 1) {
            return noop();
        }
        self.wb_prune_departed(&board);
        let theirs: HashMap<u8, (u32, [u8; 32])> = pages.iter().map(|d| (d.page, (d.count, d.hash))).collect();
        let mine: HashMap<u8, (u32, [u8; 32])> = self.wb_digest(&board.key).iter().map(|d| (d.page, (d.count, d.hash))).collect();
        let differing: Vec<u8> = (0..MAX_PAGES).filter(|p| mine.get(p) != theirs.get(p)).collect();
        // Each pulled page costs a full unseal+verify under the core lock: bound
        // what one peer can make me pull (a board per burst, then a page per PULL_COST_MS).
        if !differing.is_empty() && self.wb_pull_allowed("pulls", &board.key, peer_fp, differing.len() as u64) {
            let request = MessageContent::WbPageRequest {
                group_id: board.group_id.clone(),
                conversation_identity_id: board.conversation_identity_id.clone(),
                pages: differing.clone(),
            };
            match self.send_message_content(peer_fp.to_string(), &request, None) {
                // `wb_on_page` takes a page only when it was asked for.
                Ok(_) => {
                    let now = current_time_ms();
                    for page in differing {
                        self.wb_reply_at.insert((format!("{}#page{}", board.key, page), peer_fp.to_string()), now);
                    }
                }
                Err(e) => warn!("Whiteboard page request not sent: {}", e),
            }
        }
        noop()
    }

    pub(crate) fn wb_on_page_request(&mut self, peer_fp: &str, group_id: Option<String>, conversation_identity_id: Option<String>, pages: Vec<u8>) -> serde_json::Value {
        let Some((board, _, _)) = self.wb_incoming_board(peer_fp, &group_id, &conversation_identity_id) else { return noop() };
        let pages: BTreeSet<u8> = pages.into_iter().filter(|p| *p < MAX_PAGES).collect();
        if pages.is_empty() || !self.wb_pull_allowed("pages", &board.key, peer_fp, pages.len() as u64) {
            return noop();
        }
        let own_device = self.get_active_own_device_fingerprint().ok().and_then(|fp| hex::decode(fp).ok()).unwrap_or_default();
        for page in pages {
            let stored = self.wb_page_strokes(&board.key, page);
            // Strokes of this device that never went out signed (the app
            // closed before the burst was sent): sign the page now.
            let mut sigs = self.wb_page_sigs(&board.key, page);
            let covered = sigs.iter().find(|s| s.device == own_device).map(|s| hash_set(&s.hashes)).unwrap_or_default();
            let covered_erased: HashSet<Vec<u8>> = sigs.iter().find(|s| s.device == own_device)
                .map(|s| s.erased.chunks_exact(8).map(|id| id.to_vec()).collect())
                .unwrap_or_default();
            // Sign when own strokes are uncovered, when the stored signature
            // still covers a stroke erased since (a receiver must see the
            // author dropped it to accept the page's tombstones), or when an
            // erase of mine on this page is not yet in its erased set.
            let current: HashSet<[u8; 32]> = stored.iter().filter(|(s, _)| s.sig == own_device).map(|(s, _)| wb_stroke_hash(s)).collect();
            let stale = covered.iter().any(|h| !current.contains(h));
            let erase_stale = self.my_identity_id()
                .map_or(false, |me| self.wb_page_erased_by(&board.key, page, &me).iter().any(|id| !covered_erased.contains(id)));
            if (stored.iter().any(|(s, _)| s.sig == own_device && !covered.contains(&wb_stroke_hash(s))) || stale || erase_stale) && self.wb_sign_page(&board, page).is_ok() {
                sigs = self.wb_page_sigs(&board.key, page);
            }
            // A device's signature goes out when it has strokes here, or when
            // its erased set covers a tombstone of this page (the signed cover
            // a receiver needs to accept that tombstone for a stroke it does
            // not hold).
            let tombstone_ids: HashSet<Vec<u8>> = self.wb_page_tombstones(&board.key, page).chunks_exact(8).map(|id| id.to_vec()).collect();
            sigs.retain(|sig| stored.iter().any(|(s, _)| s.sig == sig.device)
                || sig.erased.chunks_exact(8).any(|id| tombstone_ids.contains(id)));
            // The receiver drops a packet with more than `MAX_PAGE_SIGS`:
            // keep a deterministic subset instead of an untransferable page.
            sigs.sort_by(|a, b| a.device.cmp(&b.device));
            sigs.truncate(MAX_PAGE_SIGS);
            let mut authors: Vec<String> = Vec::new();
            let strokes: Vec<WbStroke> = stored.into_iter().filter_map(|(mut stroke, author)| {
                let index = match authors.iter().position(|a| *a == author) {
                    Some(i) => i,
                    None => { authors.push(author); authors.len() - 1 }
                };
                stroke.author = u8::try_from(index).ok()?;
                Some(stroke)
            }).collect();
            let content = MessageContent::WbPage {
                group_id: board.group_id.clone(),
                conversation_identity_id: board.conversation_identity_id.clone(),
                page,
                authors,
                strokes,
                tombstones: self.wb_page_tombstones(&board.key, page),
                sigs,
            };
            if let Err(e) = self.send_message_content(peer_fp.to_string(), &content, None) {
                warn!("Whiteboard page not sent: {}", e);
            }
        }
        noop()
    }

    /// A whole page from another device: merge it into mine. If I then hold
    /// something that device lacks, send my digest so it pulls from me.
    ///
    /// A relayed stroke is taken only with its author's signature. On a 1:1
    /// board only the two of us can be authors.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn wb_on_page(&mut self, peer_fp: &str, group_id: Option<String>, conversation_identity_id: Option<String>, page: u8, authors: Vec<String>, strokes: Vec<WbStroke>, tombstones: Vec<u8>, sigs: Vec<WbPageSig>) -> serde_json::Value {
        let Some((board, sender, from_self)) = self.wb_incoming_board(peer_fp, &group_id, &conversation_identity_id) else { return noop() };
        if page >= MAX_PAGES
            || authors.len() > 256
            // A stored stroke is at least 4 bytes of points plus the seal (28).
            || strokes.len() > (MAX_PAGE_BYTES + REMOTE_PAGE_SLACK) / 16
            || sigs.len() > MAX_PAGE_SIGS
            || tombstones.len() % 8 != 0
            || tombstones.len() > MAX_TOMBSTONES * 8
        {
            return noop();
        }
        // Only the answer to a `WbPageRequest` of mine, once: an unasked page
        // costs thousands of statements under the core lock.
        // ponytail: the request is forgotten on restart, so a page that answers
        // it after one is dropped; the next digest asks again.
        if self.wb_reply_at.remove(&(format!("{}#page{}", board.key, page), peer_fp.to_string())).is_none() {
            return noop();
        }
        let me = self.my_identity_id().unwrap_or_default();
        let participants = self.wb_participants(&board);
        let mut changed = BTreeSet::new();
        let mut foreign = false;
        let tx = self.wb_tx();
        // Verify the page signatures first (this also stores the newest): a
        // relayed tombstone counts only from an own device, under a verified
        // signature of the stroke's author covering it (`WbPageSig::erased` —
        // this is what a malicious relay cannot strip and resurrect the stroke
        // with a pre-erase page signature: the tombstone is stored with the
        // signer's provenance and blocks that author's strokes in
        // `wb_insert_counted` whatever signature they later arrive under), or
        // for a held stroke its author's newest verified signature no longer
        // covers. A signed tombstone for a stroke not held here is kept with
        // its signer's provenance; any other is dropped.
        // a page answer speaks for this page only.
        let sigs: Vec<WbPageSig> = sigs.into_iter().filter(|s| s.page == page).collect();
        let signed = self.wb_verified_sigs(&board, &sigs);
        for id in tombstones.chunks_exact(8) {
            let held_author = self.wb_stroke_author(&board.key, id);
            let signed_cover = wb_erase_signers(&signed, page, id)
                .iter().any(|(identity, _)| held_author.as_deref().map_or(true, |a| a == identity));
            // In a page the fallback author is the held stroke's author, not
            // the relaying sender, so it is passed as `dropped` together with
            // that author as the sender to match against.
            let dropped = if from_self || signed_cover { None } else { self.wb_author_dropped(&board.key, id) };
            let (fallback_sender, dropped) = match &dropped {
                Some(author) => (author.as_str(), dropped.as_deref()),
                None => (sender.as_str(), None),
            };
            let Some((erase_author, erase_device)) = wb_erase_provenance(&signed, page, id, held_author.as_deref(), fallback_sender, from_self, dropped) else {
                continue;
            };
            // The stroke may live on another page here: that page changed.
            if let Some(live_page) = self.wb_erase_provenanced(&board.key, page, id, &erase_author, &erase_device) {
                changed.insert(live_page);
            }
        }
        if !tombstones.is_empty() {
            let mut touched = changed.clone();
            touched.insert(page);
            self.wb_trim_tombstones(&board.key, &touched);
        }
        let mut used = self.wb_page_used(&board.key, page);
        let mut they_lack = false;
        let mut theirs: HashSet<&[u8]> = HashSet::new();
        for stroke in strokes.iter().filter(|s| s.page == page) {
            theirs.insert(stroke.id.as_slice());
            let Some(author) = authors.get(stroke.author as usize) else { continue };
            // Group boards too: a member relayed strokes signed by
            // a removed member, shown under someone not in the group.
            if author.len() > 128 || !participants.contains(author) {
                continue;
            }
            // The relaying device names the author; the author's device signed it.
            if !wb_stroke_signed(&signed, stroke, author) {
                continue;
            }
            if self.wb_insert_counted(&board.key, stroke, author, &mut used) {
                changed.insert(page);
                foreign |= *author != me;
            } else if self.wb_is_tombstoned(&board.key, &stroke.id) {
                they_lack = true; // erased here, still alive there
            }
        }
        they_lack |= self.wb_page_ids(&board.key, page).iter().any(|id| !theirs.contains(id.as_slice()));
        Self::wb_commit(tx);
        if they_lack {
            let now = current_time_ms();
            let slot = (board.key.clone(), peer_fp.to_string());
            if now.saturating_sub(self.wb_reply_at.get(&slot).copied().unwrap_or(0)) >= DIGEST_REPLY_MIN_MS {
                self.wb_reply_at.insert(slot, now);
                self.wb_send_digest(&board, vec![peer_fp.to_string()]);
            }
        }
        self.wb_changed(&board, &changed, foreign)
    }
}

// ---------------------------------------------------------------------- JNI

mod jni_exports {
    use jni::objects::{JByteArray, JClass, JString};
    use jni::sys::{jbyteArray, jint, jstring};
    use jni::JNIEnv;

    use crate::{bytes_to_jbytearray, catch_panic, core_lock, jbytearray_to_vec, safe_new_jstring, RUNTIME};

    fn jstr(env: &mut JNIEnv, s: &JString) -> String {
        env.get_string(s).map(|s| s.into()).unwrap_or_else(|_| {
            let _ = env.exception_clear();
            String::new()
        })
    }

    /// "OK" or "Error: ...", like the other `P2PLib` calls.
    fn status(result: Result<Result<(), String>, String>) -> String {
        match result {
            Ok(Ok(())) => "OK".to_string(),
            Ok(Err(e)) | Err(e) => format!("Error: {}", e),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardAddStroke<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>, page: jint, shade: jint, width: jint, points: JByteArray<'local>) -> jstring {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let points = jbytearray_to_vec(&mut env, &points);
        let result = catch_panic(move || {
            let _guard = RUNTIME.enter();
            core_lock().wb_add_stroke(&peer, &gid, page.clamp(0, 255) as u8, shade.clamp(0, 255) as u8, width.clamp(0, 255) as u8, &points)
        });
        let out = match result {
            Ok(Ok(ids)) => ids,
            Ok(Err(e)) | Err(e) => format!("Error: {}", e),
        };
        safe_new_jstring(&mut env, out)
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardErase<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>, ids: JByteArray<'local>) -> jstring {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let ids = jbytearray_to_vec(&mut env, &ids);
        let result = catch_panic(move || {
            let _guard = RUNTIME.enter();
            core_lock().wb_erase_strokes(&peer, &gid, &ids)
        });
        safe_new_jstring(&mut env, status(result))
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardOpen<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>) {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let _ = catch_panic(move || {
            let _guard = RUNTIME.enter();
            core_lock().wb_open(&peer, &gid)
        });
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardMarkRead<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>, page: jint) {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let _ = catch_panic(move || core_lock().wb_mark_read(&peer, &gid, page.clamp(0, 255) as u8));
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardInfo<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>) -> jstring {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let out = match catch_panic(move || crate::core_lock_read().wb_info(&peer, &gid)) {
            Ok(Ok(json)) => json,
            Ok(Err(e)) | Err(e) => format!("Error: {}", e),
        };
        safe_new_jstring(&mut env, out)
    }

    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardPage<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, group_id: JString<'local>, page: jint) -> jbyteArray {
        let (peer, gid) = (jstr(&mut env, &peer), jstr(&mut env, &group_id));
        let bytes = catch_panic(move || crate::core_lock_read().wb_page_blob(&peer, &gid, page.clamp(0, 255) as u8)).unwrap_or_default();
        bytes_to_jbytearray(&mut env, &bytes)
    }

    /// The UI's pen-up timer: sends what is due without waiting for the poll loop.
    #[no_mangle]
    pub extern "system" fn Java_com_p2p_messenger_P2PLib_whiteboardTick<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) {
        let _ = catch_panic(|| {
            let _guard = RUNTIME.enter();
            core_lock().wb_sweep();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> P2PCore {
        let mut core = P2PCore::new();
        core.skipped_key_encryption_key = Some([7u8; 32]);
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute_batch("CREATE TABLE app_meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);").unwrap();
        core.db = Some(conn);
        core
    }

    fn stroke(n: u8, page: u8) -> WbStroke {
        WbStroke { id: vec![n; 8], page, shade: 1, author: 0, width: 7, points: vec![10, 0, 20, 0, 30, 0, 40, 0], sig: Vec::new() }
    }

    #[test]
    fn a_page_signature_covers_board_author_device_and_strokes() {
        let hash = wb_stroke_hash(&stroke(1, 0));
        assert_ne!(hash, wb_stroke_hash(&stroke(2, 0)));
        assert_ne!(hash, wb_stroke_hash(&stroke(1, 1)));
        assert_ne!(hash, wb_stroke_hash(&WbStroke { points: vec![10, 0, 20, 0], ..stroke(1, 0) }));
        let sig = WbPageSig { page: 0, device: vec![1; 32], at: 5, hashes: hash.to_vec(), erased: vec![9; 8], sig: Vec::new(), sig_pq: Vec::new() };
        let base = wb_page_statement("g:x", "alice", &sig);
        assert_ne!(base, wb_page_statement("g:y", "alice", &sig));
        assert_ne!(base, wb_page_statement("g:x", "bob", &sig));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { page: 1, ..sig.clone() }));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { device: vec![2; 32], ..sig.clone() }));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { at: 6, ..sig.clone() }));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { hashes: vec![0; 32], ..sig.clone() }));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { erased: Vec::new(), ..sig.clone() }));
        assert_ne!(base, wb_page_statement("g:x", "alice", &WbPageSig { erased: vec![8; 8], ..sig.clone() }));

        // A stroke counts only as a member of a verified signature of a
        // device of its author.
        let signed: Signed = HashMap::from([((0u8, vec![1u8; 32]), ("alice".to_string(), hash_set(&sig.hashes), HashSet::from([vec![9u8; 8]])))]);
        let drawn = WbStroke { sig: vec![1; 32], ..stroke(1, 0) };
        assert!(wb_stroke_signed(&signed, &drawn, "alice"));
        assert!(!wb_stroke_signed(&signed, &drawn, "bob"));
        assert!(!wb_stroke_signed(&signed, &WbStroke { sig: vec![2; 32], ..drawn.clone() }, "alice"));
        assert!(!wb_stroke_signed(&signed, &WbStroke { points: vec![10, 0, 20, 0], ..drawn.clone() }, "alice"));
        assert!(!wb_stroke_signed(&signed, &WbStroke { sig: vec![1; 32], ..stroke(2, 0) }, "alice"));

        // A signature of a device nobody knows verifies nothing, and is not stored.
        let core = core();
        let board = Board { key: "g:x".to_string(), group_id: Some("x".to_string()), conversation_identity_id: None };
        assert!(core.wb_verified_sigs(&board, &[sig.clone()]).is_empty());
        assert!(core.wb_page_sigs("g:x", 0).is_empty());
        // The newest signature of a device and page stays.
        core.wb_store_sig("g:x", &sig);
        core.wb_store_sig("g:x", &WbPageSig { at: 4, hashes: Vec::new(), ..sig.clone() });
        assert_eq!(core.wb_page_sigs("g:x", 0), vec![sig.clone()]);
        core.wb_store_sig("g:x", &WbPageSig { at: 6, ..sig.clone() });
        assert_eq!(core.wb_page_sigs("g:x", 0)[0].at, 6);
    }

    #[test]
    fn a_forged_erase_is_rejected_and_an_authors_signed_erase_applies() {
        let id = vec![3u8; 8];
        let alice_device = vec![1u8; 32];
        let bob_device = vec![2u8; 32];
        // Alice's verified signature covers erasing `id`; Bob's (foreign)
        // signature claims to cover it too.
        let signed: Signed = HashMap::from([
            ((0u8, alice_device.clone()), ("alice".to_string(), HashSet::new(), HashSet::from([id.clone()]))),
            ((0u8, bob_device.clone()), ("bob".to_string(), HashSet::new(), HashSet::from([id.clone()]))),
        ]);
        // Held stroke is Alice's: Bob's signed erase is foreign, rejected.
        let bob_only: Signed = signed.iter().filter(|(_, (a, _, _))| a.as_str() == "bob").map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(wb_erase_provenance(&bob_only, 0, &id, Some("alice"), "bob", false, None), None);
        // Unsigned and not dropped by its author: rejected.
        assert_eq!(wb_erase_provenance(&Signed::new(), 0, &id, Some("alice"), "alice", false, None), None);
        // Signed by the author: applies, with her device as provenance.
        assert_eq!(
            wb_erase_provenance(&signed, 0, &id, Some("alice"), "bob", false, None),
            Some(("alice".to_string(), alice_device.clone())),
        );
        // Not held here: Alice's signed erase still applies (provenance alice);
        // Bob's alone applies too but only ever blocks Bob's own strokes.
        assert_eq!(
            wb_erase_provenance(&bob_only, 0, &id, None, "bob", false, None),
            Some(("bob".to_string(), bob_device.clone())),
        );
        // Own-device erase applies regardless; author-dropped fallback applies.
        assert_eq!(
            wb_erase_provenance(&Signed::new(), 0, &id, Some("alice"), "alice", true, None),
            Some(("alice".to_string(), Vec::new())),
        );
        assert_eq!(
            wb_erase_provenance(&Signed::new(), 0, &id, Some("alice"), "alice", false, Some("alice")),
            Some(("alice".to_string(), Vec::new())),
        );
        // A signature of another page, or not covering this id, does not count.
        assert_eq!(wb_erase_provenance(&signed, 1, &id, Some("alice"), "alice", false, None), None);
        assert_eq!(wb_erase_provenance(&signed, 0, &[4u8; 8], Some("alice"), "alice", false, None), None);
    }

    #[test]
    fn a_signed_tombstone_drops_a_replayed_pre_erase_stroke() {
        // The signed erase (by the author, for a stroke not held here) lands
        // first; the author's pre-erase stroke arrives later, under a page
        // signature that still covers it. The tombstone wins.
        let tomb = core();
        assert_eq!(tomb.wb_erase_provenanced("g:x", 0, &[1; 8], "alice", &[1; 32]), None);
        assert!(!tomb.wb_insert("g:x", &stroke(1, 0), "alice"), "replayed pre-erase stroke must not come back");
        // A foreign signed tombstone does not block another author's stroke:
        // Bob signed an erase of id 2, Alice's stroke with that id arrives.
        let other = core();
        assert_eq!(other.wb_erase_provenanced("g:x", 0, &[2; 8], "bob", &[2; 32]), None);
        assert!(other.wb_insert("g:x", &stroke(2, 0), "alice"));
        assert!(!other.wb_is_tombstoned("g:x", &[2; 8]), "proven-foreign tombstone is gone");
        // An unprovenanced tombstone still blocks every author.
        let plain = core();
        plain.wb_erase("g:x", 0, &[3; 8]);
        assert!(!plain.wb_insert("g:x", &stroke(3, 0), "alice"));
        assert!(!plain.wb_insert("g:x", &stroke(3, 0), "bob"));
    }

    #[test]
    fn rejects_what_does_not_fit_the_canvas() {
        assert!(stroke_ok(&stroke(1, 0)));
        assert!(!stroke_ok(&WbStroke { id: vec![1; 7], ..stroke(1, 0) }));
        assert!(!stroke_ok(&stroke(1, MAX_PAGES)));
        assert!(!stroke_ok(&WbStroke { shade: 3, ..stroke(1, 0) }));
        assert!(!stroke_ok(&WbStroke { width: MAX_PEN_WIDTH + 1, ..stroke(1, 0) }));
        assert!(!stroke_ok(&WbStroke { points: vec![], ..stroke(1, 0) }));
        assert!(!stroke_ok(&WbStroke { points: vec![1, 2, 3], ..stroke(1, 0) }));
        assert!(!stroke_ok(&WbStroke { points: vec![0xFF, 0xFF, 0, 0], ..stroke(1, 0) }));
        assert!(!stroke_ok(&WbStroke { points: vec![0; (MAX_STROKE_POINTS + 1) * 4], ..stroke(1, 0) }));
    }

    #[test]
    fn points_are_sealed_at_rest_and_read_back() {
        let core = core();
        assert!(core.wb_insert("g:x", &stroke(1, 0), "alice"));
        let stored: Vec<u8> = core.db.as_ref().unwrap()
            .query_row("SELECT points FROM wb_strokes", [], |r| r.get(0)).unwrap();
        assert_ne!(stored, stroke(1, 0).points);
        assert_eq!(core.wb_page_strokes("g:x", 0), vec![(stroke(1, 0), "alice".to_string())]);
    }

    #[test]
    fn erase_wins_in_either_order_and_copies_converge() {
        // Device A: add, then erase. Device B: the erase arrives first.
        let (a, b) = (core(), core());
        assert!(a.wb_insert("g:x", &stroke(1, 0), "alice"));
        assert!(a.wb_insert("g:x", &stroke(2, 0), "alice"));
        assert_eq!(a.wb_erase("g:x", 0, &[1; 8]), Some(0));
        assert_eq!(b.wb_erase("g:x", 0, &[1; 8]), None);
        assert!(!b.wb_insert("g:x", &stroke(1, 0), "alice"), "a late copy of an erased stroke must not come back");
        assert!(b.wb_insert("g:x", &stroke(2, 0), "alice"));
        assert!(!b.wb_insert("g:x", &stroke(2, 0), "alice"), "duplicate");
        assert_eq!(a.wb_digest("g:x"), b.wb_digest("g:x"));
        assert_eq!(a.wb_digest("g:x"), vec![WbPageDigest { page: 0, count: 1, hash: wb_page_hash(vec![wb_digest_item(&stroke(2, 0), "alice")]) }]);
        // Same id and count, different content: the digests must differ.
        let c = core();
        let mut other = stroke(2, 0);
        other.points[0] = 11;
        assert!(c.wb_insert("g:x", &other, "alice"));
        assert_ne!(a.wb_digest("g:x"), c.wb_digest("g:x"));
        assert_eq!(a.wb_page_tombstones("g:x", 0), vec![1; 8]);
    }

    #[test]
    fn a_page_stops_growing_at_its_budget_and_erasing_frees_it() {
        let core = core();
        let big = |n: u8| WbStroke { points: vec![0; MAX_STROKE_POINTS * 4], ..stroke(n, 0) };
        let mut added = 0u8;
        while core.wb_insert("g:x", &big(added), "alice") {
            added += 1;
        }
        assert!(added > 0 && (added as usize) <= (MAX_PAGE_BYTES + REMOTE_PAGE_SLACK) / (MAX_STROKE_POINTS * 4));
        assert!(!core.wb_insert("g:x", &big(200), "alice"));
        assert!(core.wb_insert("g:x", &stroke(201, 1), "alice"), "another page has its own budget");
        core.wb_erase("g:x", 0, &[0; 8]);
        assert!(core.wb_insert("g:x", &big(202), "alice"));
    }

    #[test]
    fn tombstones_are_capped() {
        let core = core();
        // One real erase first, then a flood of ids this device never held.
        assert!(core.wb_insert("g:x", &stroke(1, 0), "alice"));
        assert_eq!(core.wb_erase("g:x", 0, &[1; 8]), Some(0));
        for n in 1000..(1000 + MAX_TOMBSTONES as u64 + 10) {
            core.wb_erase("g:x", 0, &n.to_le_bytes());
        }
        core.wb_trim_tombstones("g:x", &BTreeSet::from([0u8]));
        assert_eq!(core.wb_page_tombstones("g:x", 0).len(), MAX_TOMBSTONES * 8);
        assert!(core.wb_is_tombstoned("g:x", &[1; 8]), "a real erase outlives made-up ids");
        assert!(!core.wb_is_tombstoned("g:x", &1000u64.to_le_bytes()), "oldest made-up id dropped");
        assert!(core.wb_is_tombstoned("g:x", &(1000 + MAX_TOMBSTONES as u64 + 9).to_le_bytes()));
    }

    #[test]
    fn unread_is_a_bit_per_page_and_deleting_a_board_leaves_nothing() {
        let mut core = core();
        core.wb_insert("g:x", &stroke(1, 0), "alice");
        core.wb_erase("g:x", 0, &[9; 8]);
        core.wb_set_unread("g:x", 0b101);
        assert_eq!(core.wb_unread("g:x"), 0b101);
        core.wb_delete_board(Some("x"), None);
        assert_eq!(core.wb_unread("g:x"), 0);
        assert!(core.wb_digest("g:x").is_empty());
        assert!(core.wb_page_tombstones("g:x", 0).is_empty());
    }

    #[test]
    fn pulls_are_budgeted_per_device() {
        let mut core = core();
        assert!(core.wb_pull_allowed("pages", "g:x", "fp", MAX_PAGES as u64), "one whole board at once");
        assert!(!core.wb_pull_allowed("pages", "g:x", "fp", 1));
        assert!(core.wb_pull_allowed("pages", "g:x", "other", 1), "per device");
        assert!(core.wb_pull_allowed("digest", "g:x", "fp", 1), "per kind");
    }

    /// Every packet handler has to go through the authorization gate before it
    /// touches a board (same source-scan pattern as `authz_coverage_tests`).
    #[test]
    fn every_handler_goes_through_the_gate() {
        let src = include_str!("whiteboard.rs");
        for handler in ["fn wb_on_ops(", "fn wb_on_digest(", "fn wb_on_page_request(", "fn wb_on_page("] {
            let needle = format!("pub(crate) {}", handler);
            let body = &src[src.find(&needle).unwrap_or_else(|| panic!("{handler} not found"))..];
            let first_line_end = body.find('\n').unwrap();
            let second_line = &body[first_line_end + 1..];
            let second_line = &second_line[..second_line.find('\n').unwrap()];
            assert!(second_line.contains("self.wb_incoming_board("), "{handler} must start with the gate");
        }
    }
}
