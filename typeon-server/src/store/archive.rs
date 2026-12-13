//! History archive buckets: put, probe, fetch, purge, expiry.

use super::*;

/// A `rev` jump larger than this over an existing row is absurd (legit edits increment by 1): refused, so one
/// put cannot brick a record at `i64::MAX` where no later edit can ever overwrite it.
const MAX_ARCHIVE_REV_JUMP: u64 = 1_000_000;

impl Store {
    /// Records `owner` as a reader of `bucket` (created lazily; the schema lives in `store::mod`).
    /// A device of either participant joins the bucket's reader set by putting to it — even a duplicate
    /// copy — which is how the second participant, whose copies often lose the rev race, may fetch.
    fn archive_note_reader(&self, bucket: &str, owner: &[u8]) {
        let _ = self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS archive_readers (
                 bucket TEXT NOT NULL, owner BLOB NOT NULL, PRIMARY KEY (bucket, owner))",
        );
        let _ = self.conn.execute(
            "INSERT OR IGNORE INTO archive_readers (bucket, owner) VALUES (?1, ?2)",
            params![bucket, owner],
        );
    }

    /// `caller` may read `bucket`: it owns a row there or was recorded as a reader by a put.
    /// A bucket with rows but no reader entry for `caller` is denied (the bucket id alone is not enough).
    fn archive_caller_allowed(&self, bucket: &str, caller: &[u8]) -> bool {
        let owns: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM archive WHERE bucket = ?1 AND owner = ?2 LIMIT 1",
                params![bucket, caller],
                |_| Ok(true),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(false);
        if owns {
            return true;
        }
        self.conn
            .query_row(
                "SELECT 1 FROM archive_readers WHERE bucket = ?1 AND owner = ?2",
                params![bucket, caller],
                |_| Ok(true),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    /// Whether `caller` may write `rec_rev` over `old` (`(rev, owner)`): never a non-owner overwrite (the
    /// row's owner is never replaced by a stranger), never `rev` past `i64::MAX`, never an absurd jump.
    fn archive_write_allowed(rec_rev: u64, caller: &[u8], old: Option<&(i64, Vec<u8>)>) -> bool {
        if rec_rev > i64::MAX as u64 {
            return false;
        }
        match old {
            None => true,
            Some((old_rev, old_owner)) => {
                caller == old_owner.as_slice()
                    && rec_rev > *old_rev as u64
                    && rec_rev - *old_rev as u64 <= MAX_ARCHIVE_REV_JUMP
            }
        }
    }
    /// Deletes archive rows not written for `ARCHIVE_TTL_MS`. Quotas are recounted.
    pub fn sweep_expired_archive(&self, now: i64) -> usize {
        let cutoff = now - ARCHIVE_TTL_MS;
        let mut owners: Vec<Vec<u8>> = Vec::new();
        if let Ok(mut st) = self.conn.prepare("SELECT DISTINCT owner FROM archive WHERE updated_at < ?1") {
            if let Ok(rows) = st.query_map(params![cutoff], |r| r.get::<_, Vec<u8>>(0)) {
                owners.extend(rows.flatten());
            }
        }
        let n = self.conn.execute("DELETE FROM archive WHERE updated_at < ?1", params![cutoff]).unwrap_or(0);
        if n > 0 {
            self.recount_archive_bytes(&owners);
            // Reader rows of buckets that no longer hold anything (table absent on old DBs: ignored).
            let _ = self.conn.execute("DELETE FROM archive_readers WHERE bucket NOT IN (SELECT bucket FROM archive)", []);
        }
        n
    }

    /// Deletes archive records owned by enrollments idle since `before` (last_seen_at < before), plus their
    /// reader rows. Rows owned by other (still active) enrollments in a shared bucket stay. Quotas of every
    /// affected owner are recounted. Returns records deleted.
    pub fn purge_idle_archive(&self, before: i64) -> usize {
        let idle = "SELECT enrollment_id FROM enrollments WHERE last_seen_at < ?1";
        let mut owners: Vec<Vec<u8>> = Vec::new();
        if let Ok(mut st) = self.conn.prepare(&format!("SELECT DISTINCT owner FROM archive WHERE owner IN ({idle})")) {
            if let Ok(rows) = st.query_map(params![before], |r| r.get::<_, Vec<u8>>(0)) {
                owners.extend(rows.flatten());
            }
        }
        let n = self.conn.execute(&format!("DELETE FROM archive WHERE owner IN ({idle})"), params![before]).unwrap_or(0);
        if n > 0 {
            let _ = self.conn.execute(&format!("DELETE FROM archive_readers WHERE owner IN ({idle})"), params![before]);
            self.recount_archive_bytes(&owners);
            let _ = self.conn.execute("DELETE FROM archive_readers WHERE bucket NOT IN (SELECT bucket FROM archive)", []);
        }
        n
    }

    // -----------------------------------------------------------------
    // Archive
    // -----------------------------------------------------------------

    /// Stores or overwrites records.
    ///
    /// `WHERE excluded.rev > archive.rev`: an edit or delete carries the SAME `record_id` and overwrites the old row with a
    /// higher `rev`. The same rule also collapses N devices uploading the same record into one row.
    ///
    /// Only the row's recorded owner may overwrite it (`archive_write_allowed`): a non-owner's copy is skipped,
    /// never replaces the owner, and an absurd `rev` jump is refused. The writer pays for new rows it adds.
    /// The caller is recorded as a bucket reader either way (see `archive_note_reader`).
    pub fn archive_put(&self, bucket: &str, records: &[ArchiveRecord], owner: &[u8], now: i64) -> Result<u64, String> {
        // Only a put carrying at least one plausible record joins the caller to the bucket's readers: an
        // empty (or all-invalid-id) put must not grant read access to a bucket the caller merely knows.
        if records.iter().any(|r| r.record_id.len() <= 128) {
            self.archive_note_reader(bucket, owner);
        }
        let mut newest = 0u64;
        // One transaction: one WAL commit per batch, all or nothing. The charge moves by the delta of each row written, in
        // the same transaction. A `SUM` over all of the writer's rows per request would be a full scan on the event loop.
        // The sweep recounts.
        let tx = self.conn.unchecked_transaction().map_err(|e| e.to_string())?;
        for rec in records {
            // Skipped, not refused: the client drops what was answered `Ok`. One over-long id must not block its archive
            // queue.
            if rec.record_id.len() > 128 {
                continue;
            }
            let old = self.conn.query_row(
                "SELECT rev, owner, byte_len FROM archive WHERE bucket = ?1 AND record_id = ?2",
                params![bucket, rec.record_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?)),
            ).ok();
            // Skipped like an over-long id: a stranger's overwrite, a stale rev, or a bricking jump.
            let old_rev_owner: Option<(i64, Vec<u8>)> = old.as_ref().map(|(rev, o, _)| (*rev, o.clone()));
            if !Self::archive_write_allowed(rec.rev, owner, old_rev_owner.as_ref()) {
                continue;
            }
            let bytes = archive_row_bytes(rec) as i64;
            let written = self.conn
                .execute(
                    "INSERT INTO archive (bucket, record_id, rev, sent_at_ms, sealed, byte_len, owner, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(bucket, record_id) DO UPDATE SET
                        rev = excluded.rev, sent_at_ms = excluded.sent_at_ms,
                        sealed = excluded.sealed, byte_len = excluded.byte_len,
                        owner = excluded.owner, updated_at = excluded.updated_at
                     WHERE excluded.rev > archive.rev",
                    params![bucket, rec.record_id, rec.rev.min(i64::MAX as u64) as i64, rec.sent_at_ms.min(i64::MAX as u64) as i64, rec.sealed, bytes, owner, now],
                )
                .map_err(|e| e.to_string())?;
            if written > 0 {
                // The old owner is the caller here (`archive_write_allowed`): the charge moves within one account.
                if let Some((_, _, old_bytes)) = &old {
                    self.conn
                        .execute(
                            "UPDATE enrollments SET bytes_archive = MAX(0, bytes_archive - ?1) WHERE enrollment_id = ?2",
                            params![old_bytes, owner],
                        )
                        .map_err(|e| e.to_string())?;
                }
                self.conn
                    .execute(
                        "UPDATE enrollments SET bytes_archive = bytes_archive + ?1 WHERE enrollment_id = ?2",
                        params![bytes, owner],
                    )
                    .map_err(|e| e.to_string())?;
            }
            newest = newest.max(rec.rev);
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(newest)
    }

    /// What `archive_put` of `records` by `owner` would change, without writing: `(owner's charge, total stored bytes)`.
    /// The same rules as `archive_put`, in order: an over-long id is skipped, only a higher `rev` overwrites, and an
    /// overwrite refunds the old row to its owner. An edit, a delete or another device's copy of a stored record is
    /// therefore charged only what it adds, and a put that shrinks the archive is never refused for the quota.
    pub fn archive_put_delta(&self, bucket: &str, records: &[ArchiveRecord], owner: &[u8]) -> (i64, i64) {
        // record_id -> (rev, byte_len, owner) as it stands after the records before it in this batch.
        let mut rows: std::collections::HashMap<&str, Option<(i64, i64, Vec<u8>)>> = std::collections::HashMap::new();
        let (mut owner_delta, mut total_delta) = (0i64, 0i64);
        for rec in records {
            if rec.record_id.len() > 128 {
                continue;
            }
            let row = rows.entry(rec.record_id.as_str()).or_insert_with(|| {
                self.conn.query_row(
                    "SELECT rev, byte_len, owner FROM archive WHERE bucket = ?1 AND record_id = ?2",
                    params![bucket, rec.record_id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?)),
                ).ok()
            });
            let rev = rec.rev.min(i64::MAX as u64) as i64;
            if row.as_ref().is_some_and(|(old_rev, _, _)| rev <= *old_rev) {
                continue;
            }
            // Same gate as `archive_put`: a non-owner overwrite or a bricking jump changes nothing.
            let old_rev_owner: Option<(i64, Vec<u8>)> =
                row.as_ref().map(|(old_rev, _, old_owner)| (*old_rev, old_owner.clone()));
            if !Self::archive_write_allowed(rec.rev, owner, old_rev_owner.as_ref()) {
                continue;
            }
            let bytes = archive_row_bytes(rec) as i64;
            let (old_bytes, refund) = match row {
                Some((_, old_bytes, old_owner)) => (*old_bytes, if old_owner.as_slice() == owner { *old_bytes } else { 0 }),
                None => (0, 0),
            };
            owner_delta += bytes - refund;
            total_delta += bytes - old_bytes;
            *row = Some((rev, bytes, owner.to_vec()));
        }
        (owner_delta, total_delta)
    }

    /// Only the owners whose rows changed are recounted (an overwrite or purge changes what another enrollment is charged).
    /// Recounting every enrollment would scan the whole archive on each request.
    pub(super) fn recount_archive_bytes(&self, owners: &[Vec<u8>]) {
        for owner in owners {
            let _ = self.conn.execute(
                "UPDATE enrollments SET bytes_archive =
                    COALESCE((SELECT SUM(byte_len) FROM archive WHERE archive.owner = ?1), 0)
                 WHERE enrollment_id = ?1",
                params![owner],
            );
        }
    }

    pub fn archive_probe(&self, buckets: &[String], caller: &[u8]) -> Vec<BucketStat> {
        let mut out = Vec::new();
        // A repeated id is one scan, and the count stops at a cap: full scans of a large bucket would hold the event
        // loop. MIN and MAX come from `idx_archive_page`. Only buckets the caller owns or was recorded
        // reading are reported; others look absent.
        let mut seen = std::collections::HashSet::new();
        for b in buckets {
            if !seen.insert(b.as_str()) || !self.archive_caller_allowed(b, caller) {
                continue;
            }
            let row = self.conn.query_row(
                "SELECT (SELECT COUNT(*) FROM (SELECT 1 FROM archive WHERE bucket = ?1 LIMIT 65536)),
                        COALESCE((SELECT MIN(sent_at_ms) FROM archive WHERE bucket = ?1), 0),
                        COALESCE((SELECT MAX(sent_at_ms) FROM archive WHERE bucket = ?1), 0)",
                params![b],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            );
            if let Ok((count, oldest, newest)) = row {
                if count > 0 {
                    out.push(BucketStat {
                        bucket: b.clone(),
                        count: count as u32,
                        oldest_ms: oldest as u64,
                        newest_ms: newest as u64,
                    });
                }
            }
        }
        out
    }

    /// Pages backwards, newest first. `before: None` returns the newest page.
    ///
    /// The cursor is the last record the client received, `(sent_at_ms, record_id)`. Clients send `sent_at_ms` floored to
    /// the hour, so many records share one value, and a page can end inside such a group.
    pub fn archive_fetch(&self, bucket: &str, caller: &[u8], before: Option<(u64, &str)>, max_items: u32, max_bytes: u32) -> (Vec<ArchiveRecord>, bool) {
        // Only a recorded owner/reader of the bucket may read it; for anyone else it looks empty.
        if !self.archive_caller_allowed(bucket, caller) {
            return (Vec::new(), false);
        }
        let (before_ms, before_id) = match before {
            Some((ms, id)) => (ms.min(i64::MAX as u64) as i64, id),
            None => (i64::MAX, ""),
        };
        let mut stmt = match self.conn.prepare(
            "SELECT record_id, rev, sent_at_ms, sealed FROM archive
             WHERE bucket = ?1 AND (sent_at_ms < ?2 OR (sent_at_ms = ?2 AND record_id < ?3))
             ORDER BY sent_at_ms DESC, record_id DESC",
        ) {
            Ok(s) => s,
            Err(_) => return (Vec::new(), false),
        };
        let rows = stmt.query_map(params![bucket, before_ms, before_id], |r| {
            Ok(ArchiveRecord {
                record_id: r.get(0)?,
                rev: r.get::<_, i64>(1)? as u64,
                sent_at_ms: r.get::<_, i64>(2)? as u64,
                sealed: r.get(3)?,
            })
        });
        let Ok(rows) = rows else { return (Vec::new(), false) };

        let mut out: Vec<ArchiveRecord> = Vec::new();
        let mut total = 0usize;
        for rec in rows.flatten() {
            // `!out.is_empty()`: the first record always goes out. Otherwise one record over `max_bytes` would hide
            // everything older in its bucket.
            if !out.is_empty() && (out.len() as u32 >= max_items || total + rec.sealed.len() > max_bytes as usize) {
                return (out, true);
            }
            total += rec.sealed.len();
            out.push(rec);
        }
        (out, false)
    }

    /// Deletes whole buckets, whoever uploaded the rows. The caller presents a purge secret (the handler hashes it
    /// to the bucket id), so the bucket id is the capability here; `archive_fetch` additionally requires a
    /// recorded reader/owner. A chat deleted on one linked device is deleted for all of them.
    pub fn archive_purge(&self, buckets: &[String]) -> usize {
        let mut n = 0;
        let mut owners: Vec<Vec<u8>> = Vec::new();
        for b in buckets {
            if let Ok(mut st) = self.conn.prepare("SELECT DISTINCT owner FROM archive WHERE bucket = ?1") {
                if let Ok(rows) = st.query_map(params![b], |r| r.get::<_, Vec<u8>>(0)) {
                    for o in rows.flatten() {
                        if !owners.contains(&o) {
                            owners.push(o);
                        }
                    }
                }
            }
            n += self.conn.execute("DELETE FROM archive WHERE bucket = ?1", params![b]).unwrap_or(0);
            let _ = self.conn.execute("DELETE FROM archive_readers WHERE bucket = ?1", params![b]);
        }
        self.recount_archive_bytes(&owners);
        n
    }

}
