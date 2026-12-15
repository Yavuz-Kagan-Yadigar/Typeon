//! History requests, the message archive, edits/deletes on it and history loads.

use super::*;

impl P2PCore {

    /// Drops the unanswered chat-open `HistorySyncRequest`s (no window) to
    /// one device for one chat (`group_id`: None = the 1:1 chat): the newest
    /// request does the same work, and each one is retried and deposited
    /// until it is answered. A press window is never dropped here.
    pub(crate) fn cancel_pending_history_requests(&mut self, peer_device_fingerprint: &str, group_id: Option<&str>) {
        let stale: Vec<String> = self.awaiting_confirmation.iter()
            .filter(|(_, p)| p.peer_device_fingerprint == peer_device_fingerprint)
            .filter(|(_, p)| matches!(
                &p.regen_content,
                Some(MessageContent::HistorySyncRequest { group_id: g, before_timestamp: None, .. }) if g.as_deref() == group_id
            ))
            .map(|(id, _)| id.clone())
            .collect();
        // only the retry stops. The request stays solicited, so an
        // answer already on its way is still taken (it was discarded and
        // acked, a lost page); it ages out after 7 days (see the
        // `HistorySyncRequest` arm of `send_message_content_inner`).
        for id in stale {
            self.awaiting_confirmation.remove(&id);
            self.remove_durable_retry(&id);
        }
    }

    /// Called when a chat screen finds no local history on a device with node mode off (see ChatActivity `loadHistoryIfAvailable`). Sends an encrypted
    /// `HistorySyncRequest` to the chat peer. The reply arrives asynchronously, as a `{"type":"history_sync",...}` event in a later `pollNetwork` turn.
    pub(crate) fn request_history_sync(&mut self, peer_device_fingerprint: String, limit: u32) -> Result<(), String> {
        // A chat open sends a `HistorySyncRequest`, which is on the `regen_content` list. Without cancellation, every open adds a pending row that is re-sent for up to 7 days until a `HistorySyncResponse` arrives, even if the peer is offline. Before sending a new request, cancel the pending full-sync request (`before_timestamp: None`) to this peer. The newest one does the same job.
        self.cancel_pending_history_requests(&peer_device_fingerprint, None);
        let content = MessageContent::HistorySyncRequest { limit, before_timestamp: None, group_id: None, after_timestamp: None, have: Vec::new() };
        self.send_message_content(peer_device_fingerprint, &content, None).map(|_| ())
    }

    /// Called when the chat history is scrolled to the top and the LOCAL archive is exhausted (see `getMessageHistoryBefore`). Asks the chat peer directly for messages
    /// older than `before_timestamp`. The reply arrives asynchronously (see the `HistorySyncResponse` arm: if `before_timestamp` is set, it produces an "older_history" event).
    ///
    /// The window `[after, before)` of a "Fetch older history" press. Older presses are not cancelled: each asks for its own window.
    /// `have`: `held_tag`s of the rows already here in the window (see `press_windows`).
    pub(crate) fn request_older_history(&mut self, peer_device_fingerprint: &str, before: i64, after: i64, have: Vec<u64>) -> Result<(), String> {
        let content = MessageContent::HistorySyncRequest {
            limit: HISTORY_SYNC_MAX_MESSAGES, before_timestamp: Some(before), group_id: None, after_timestamp: Some(after), have,
        };
        self.send_message_content(peer_device_fingerprint.to_string(), &content, None).map(|_| ())
    }

    /// Group counterpart of `request_older_history`. Group messages are pairwise fan-out, so there is no single authority. The request goes to up to
    /// `ASKED_PER_PRESS` reachable other members, the founder and the longest-standing first. The first reply fills the gap. Later replies are silently ignored by the `message_exists_with_id`
    /// check (see there).
    pub(crate) fn request_older_group_history(&mut self, group_id: &str, before: i64, after: i64, have: Vec<u64>) -> Result<(), String> {
        let own_identity_id = self.identity.as_ref().ok_or("No identity")?.identity_id.clone();
        let group = self.groups.get(group_id).cloned_group()?;
        let content = MessageContent::HistorySyncRequest {
            limit: HISTORY_SYNC_MAX_MESSAGES, before_timestamp: Some(before), group_id: Some(group_id.to_string()), after_timestamp: Some(after), have,
        };
        // Not every member: each answers up to 512 KiB and pages on its own, and all but the first answer bring almost nothing new.
        // The founder and the longest-standing members hold the oldest rows; unreachable ones are passed over.
        const ASKED_PER_PRESS: usize = 3;
        let mut members: Vec<&crate::group::GroupMember> = group.members.iter().filter(|m| m.identity_id != own_identity_id).collect();
        members.sort_by_key(|m| (m.identity_id != group.founder_identity_id, m.added_at));
        let members: Vec<String> = members.into_iter().map(|m| m.identity_id.clone()).collect();
        let mut asked = 0usize;
        for member_identity_id in members {
            if asked >= ASKED_PER_PRESS {
                break;
            }
            // Every recently seen device of the member, not one: the smallest fingerprint was often an offline
            // linked desktop, and the member's phone was never asked. Each copy has its own request id; rows dedup by id.
            let mut any = false;
            for peer_fp in self.history_targets_for_identity(&member_identity_id) {
                any |= self.send_message_content(peer_fp, &content, None).is_ok();
            }
            if any {
                asked += 1;
            }
        }
        if asked > 0 {
            Ok(())
        } else {
            Err("No reachable group member".to_string())
        }
    }

    /// See the "older" arm of `HistorySyncResponse`. Checks whether a message (by its stable `message_id`) is already in the local archive. Used in OLD-PAGE merging,
    /// where the "newer than the latest timestamp" threshold would work in the WRONG direction (paging deliberately fetches OLDER messages).
    /// `message_exists_with_id` is scoped to one chat. The id is chosen by the peer, so a global match would let a 1:1 message suppress a group message with the
    /// same id (and the reverse).
    pub(crate) fn message_exists_in_chat(&self, message_id: &str, group_id: Option<&str>, chat_key: &str) -> bool {
        let Some(conn) = &self.db else { return false };
        match group_id {
            Some(gid) => conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND group_id = ?2 LIMIT 1",
                params![message_id, gid], |_| Ok(()),
            ),
            None => conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL LIMIT 1",
                params![message_id, chat_key], |_| Ok(()),
            ),
        }.is_ok()
    }

    pub(crate) fn file_row_exists(&self, file_id: &str) -> bool {
        self.db.as_ref().map_or(false, |conn| {
            conn.query_row("SELECT 1 FROM files WHERE file_id = ?1 LIMIT 1", params![file_id], |_| Ok(())).is_ok()
        })
    }

    /// A row from a history backfill was inserted with `timestamp = now`.
    /// Paging and ordering use that column, so give it the row's real time.
    /// Only in the chat it was inserted into: the id is the peer's choice, and
    /// unscoped it moved a row of any other chat back to a time of its liking.
    pub(crate) fn backdate_archived(&self, group_id: Option<&str>, chat_key: &str, message_id: Option<&str>, timestamp: u64) {
        let (Some(conn), Some(mid)) = (&self.db, message_id) else { return };
        // Above i64::MAX the cast wraps negative and the row sorts first.
        if timestamp == 0 || timestamp > i64::MAX as u64 { return; }
        let _ = conn.execute(
            "UPDATE messages SET timestamp = ?1 WHERE message_id = ?2 AND timestamp > ?1
             AND group_id IS ?3 AND (?3 IS NOT NULL OR peer_device_fingerprint = ?4)",
            params![timestamp as i64, mid, group_id, chat_key],
        );
    }

    /// Marks a 1:1 row as taken from the contact's history answer: its place in the past is the contact's word only.
    pub(crate) fn mark_synced(&self, chat_key: &str, message_id: Option<&str>) {
        let (Some(conn), Some(mid)) = (&self.db, message_id) else { return };
        let _ = conn.execute(
            "UPDATE messages SET via_sync = 1 WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
            params![mid, chat_key],
        );
    }

    pub(crate) fn is_synced(&self, chat_key: &str, message_id: Option<&str>) -> bool {
        let (Some(conn), Some(mid)) = (&self.db, message_id) else { return false };
        conn.query_row(
            "SELECT via_sync FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
            params![mid, chat_key],
            |r| r.get::<_, i64>(0),
        ).map_or(false, |v| v != 0)
    }

    /// Is `target_message_id` a message or attachment WE sent in this chat?
    /// The only rows a sibling's echoed Edit/Delete may touch (the 1:1 rule of
    /// `message_owned_by_sender`, mirrored): a linked device could otherwise
    /// rewrite or delete what contacts wrote, on every sibling.
    pub(crate) fn own_sent_target(&self, group_id: Option<&str>, chat_key: &str, target_message_id: &str) -> bool {
        self.db.as_ref().map_or(false, |conn| {
            conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND direction = 'sent'
                   AND group_id IS ?2 AND (?2 IS NOT NULL OR peer_device_fingerprint = ?3)
                 UNION ALL
                 SELECT 1 FROM files WHERE file_id = ?1 AND direction = 'sent' AND group_id IS ?2
                 LIMIT 1",
                params![target_message_id, group_id, chat_key], |_| Ok(()),
            ).is_ok()
        })
    }

    /// A sibling echoed an Edit (`new_text` Some) or a Delete (None) of a message this device does not have yet. It is stored (text sealed) and acked, and applied
    /// when the message is archived (`apply_pending_sibling_ops`). Returns false if it could not be stored, and the caller then sends no Ack.
    /// ponytail: no index on target_message_id. The table holds a few rows; add one if it ever grows.
    pub(crate) fn remember_sibling_op(&self, target_message_id: &str, new_text: Option<&str>, edited_at_ms: u64) -> bool {
        const KEEP_MS: i64 = 30 * 24 * 60 * 60 * 1000;
        let Some(conn) = &self.db else { return false };
        let sealed = match new_text {
            Some(t) => match self.seal_local_blob(t.as_bytes()) {
                Some(b) => Some(b),
                None => return false,
            },
            None => None,
        };
        let now = current_time_ms() as i64;
        let _ = conn.execute("DELETE FROM pending_sibling_ops WHERE created_at < ?1", params![now - KEEP_MS]);
        conn.execute(
            "INSERT INTO pending_sibling_ops (target_message_id, new_text, edited_at_ms, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![target_message_id, sealed, edited_at_ms as i64, now],
        ).is_ok()
    }

    /// see `remember_sibling_op`. Called when one of OUR messages is archived.
    /// Edits first, by stamp; a delete last.
    pub(crate) fn apply_pending_sibling_ops(&mut self, group_id: Option<&str>, chat_key: &str, target_message_id: &str) {
        let ops: Vec<(i64, Option<Vec<u8>>, i64)> = {
            let Some(conn) = &self.db else { return };
            let Ok(mut stmt) = conn.prepare(
                "SELECT id, new_text, edited_at_ms FROM pending_sibling_ops
                 WHERE target_message_id = ?1 ORDER BY new_text IS NULL, edited_at_ms"
            ) else { return };
            let rows: Vec<(i64, Option<Vec<u8>>, i64)> = stmt
                .query_map(params![target_message_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map(|it| it.flatten().collect())
                .unwrap_or_default();
            rows
        };
        for (row_id, sealed, edited_at_ms) in ops {
            // Each row goes once it applies: one that cannot be opened now
            // (key not loaded) stays until its 30-day expiry.
            let event = match sealed {
                Some(blob) => {
                    let Some(text) = self.open_local_blob(&blob).and_then(|p| String::from_utf8(p).ok()) else { continue };
                    // The row goes only once the edit is settled: applied now,
                    // or stale (a newer edit is already in). `None` (no history
                    // key/DB) keeps the row for a later retry, and no event is
                    // emitted for an edit that never reached the archive.
                    match self.apply_edit_to_archive(group_id, chat_key, target_message_id, &text, edited_at_ms.max(0) as u64) {
                        None => continue,
                        Some(false) => {
                            self.delete_pending_sibling_op(row_id);
                            continue;
                        }
                        Some(true) => self.delete_pending_sibling_op(row_id),
                    }
                    match group_id {
                        Some(gid) => serde_json::json!({"type": "group_edit", "group_id": gid, "message_id": target_message_id, "text": text, "disappearing": self.message_disappears(target_message_id)}),
                        None => serde_json::json!({"type": "edit", "peer": chat_key, "message_id": target_message_id, "text": text, "disappearing": self.message_disappears(target_message_id)}),
                    }
                }
                None => {
                    self.delete_pending_sibling_op(row_id);
                    self.apply_delete_to_archive(group_id, chat_key, target_message_id);
                    match group_id {
                        Some(gid) => serde_json::json!({"type": "group_delete", "group_id": gid, "message_id": target_message_id}),
                        None => serde_json::json!({"type": "delete", "peer": chat_key, "message_id": target_message_id}),
                    }
                }
            };
            self.attachment_events.push(event.to_string());
        }
    }

    pub(crate) fn delete_pending_sibling_op(&self, row_id: i64) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM pending_sibling_ops WHERE id = ?1", params![row_id]);
        }
    }

    /// see `remember_sibling_op` — a file whose delete came before its offer.
    pub(crate) fn take_pending_sibling_delete(&self, target_message_id: &str) -> bool {
        self.db.as_ref().map_or(false, |conn| {
            conn.execute(
                "DELETE FROM pending_sibling_ops WHERE target_message_id = ?1 AND new_text IS NULL",
                params![target_message_id],
            ).map_or(false, |n| n > 0)
        })
    }

    /// see `process_group_update` (late AvatarUpdate): the version of the last
    /// avatar change applied to a group.
    pub(crate) fn group_avatar_version(&self, group_id: &str) -> u32 {
        self.db.as_ref()
            .and_then(|conn| conn.query_row(
                "SELECT v FROM app_meta WHERE k = ?1", params![format!("gav:{}", group_id)],
                |r| r.get::<_, i64>(0),
            ).ok())
            .map_or(0, |v| v.max(0) as u32)
    }

    pub(crate) fn set_group_avatar_version(&self, group_id: &str, version: u32) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO app_meta (k, v) VALUES (?1, ?2)",
                params![format!("gav:{}", group_id), version as i64],
            );
        }
    }

    /// Structured per-chat call history, kept in `app_meta` (no new table):
    /// `call_hist:<chatkey>` = JSON list, newest last, bounded to 100 entries.
    /// `<chatkey>` is `id:<identity>` for a 1:1 contact, or `group:<group_id>` for a
    /// group call. Entries: `{call_id, kind, at_ms, duration_ms, video, outgoing}` with
    /// `kind` one of `missed` (ring not answered / caller gave up),
    /// `ended` (a connected call ended), `no_answer` (outgoing, never answered), `declined` (incoming, rejected here).
    /// The missed-call `📞` archive row (`call::log_missed_call`) stays as the
    /// in-chat trace; this list is the machine-readable record the UI renders
    /// (formatting `duration_ms` as e.g. `02:31` is the UI's job). Not synced.
    pub(crate) fn record_call_history(&mut self, chat_key: &str, call_id: &str, kind: &str, duration_ms: u64, video: bool, outgoing: bool) {
        let mut entry = serde_json::json!({
            "call_id": call_id, "kind": kind, "at_ms": current_time_ms(),
            "duration_ms": duration_ms, "video": video, "outgoing": outgoing,
        });
        // A call-only group is deleted after its call, with its `group:` history:
        // its rows go under `callgroup:<id>` and carry the name and the other
        // members, so the Calls tab can show the row and call them again.
        let hidden = chat_key.strip_prefix("group:").and_then(|gid| self.groups.get(gid)).filter(|g| g.hidden);
        let chat_key = match hidden {
            Some(g) => {
                let me = self.my_identity_id().unwrap_or_default();
                entry["group_name"] = self.call_group_title(g).into();
                entry["members"] = g.other_members(&me).into();
                format!("callgroup:{}", g.group_id)
            }
            None => chat_key.to_string(),
        };
        let chat_key = chat_key.as_str();
        let key = format!("call_hist:{}", chat_key);
        let mut list: Vec<serde_json::Value> = self.meta_str(&key)
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default();
        list.push(entry);
        if list.len() > 100 {
            list.drain(..list.len() - 100);
        }
        self.meta_put(&key, &serde_json::to_string(&list).unwrap_or_default());
        self.attachment_events.push(serde_json::json!({
            "type": "call_history", "chat_key": chat_key, "call_id": call_id,
            "kind": kind, "duration_ms": duration_ms, "video": video,
        }).to_string());
    }

    /// Every chat's call history as one JSON array, newest first: each entry
    /// of `record_call_history` plus `chat_key`, `group_id` (group calls, else
    /// "") and `identity_id` (the 1:1 peer's identity, "" when unknown).
    pub(crate) fn call_history_all_json(&self) -> String {
        let mut all: Vec<serde_json::Value> = Vec::new();
        for key in self.intro_meta_keys("call_hist:") {
            let Some(chat_key) = key.strip_prefix("call_hist:") else { continue };
            let list: Vec<serde_json::Value> = self.meta_str(&key)
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_default();
            let group_id = chat_key.strip_prefix("group:").unwrap_or("");
            let identity_id = match chat_key.strip_prefix("id:") {
                Some(id) => id.to_string(),
                None if group_id.is_empty() => self.known_remote_devices.get(chat_key).map(|d| d.identity_id.clone()).unwrap_or_default(),
                None => String::new(),
            };
            for mut e in list {
                if let Some(obj) = e.as_object_mut() {
                    obj.insert("chat_key".into(), chat_key.into());
                    obj.insert("group_id".into(), group_id.into());
                    obj.insert("identity_id".into(), identity_id.clone().into());
                    all.push(e);
                }
            }
        }
        all.sort_by_key(|e| std::cmp::Reverse(e.get("at_ms").and_then(|v| v.as_u64()).unwrap_or(0)));
        serde_json::Value::Array(all).to_string()
    }

    /// A row just archived from a peer's history answer: carry over its
    /// deleted and edited marks (the text is already the current one).
    pub(crate) fn apply_synced_message_flags(&mut self, group_id: Option<&str>, chat_key: &str, m: &SyncedMessage) {
        let Some(mid) = m.message_id.as_deref() else { return };
        if m.is_deleted {
            self.apply_delete_to_archive(group_id, chat_key, mid);
        }
        if m.is_edited {
            self.mark_synced_message_edited(group_id, chat_key, mid);
        }
    }

    /// See `outstanding_history_requests`: removes a request from the record.
    pub(crate) fn forget_history_request(&mut self, request_id: &str) {
        self.outstanding_history_requests.remove(request_id);
        self.history_answered_by.remove(request_id);
        if let Some(conn) = &self.db {
            let _ = conn.execute("DELETE FROM app_meta WHERE k = ?1", params![format!("hsr:{}", request_id)]);
        }
    }

    /// Whether a row with this id was received from the identity of `sender_fp`
    /// (any of its devices, 1:1 chat only). Our own devices are not checked
    /// per sender: any row with the id counts. The id is the peer's choice: a
    /// global match let another chat's row re-ack a packet that was never stored.
    pub(crate) fn received_from_sender(&self, message_id: &str, sender_fp: &str) -> bool {
        if self.own_devices.contains_key(sender_fp) {
            return self.message_exists_with_id(message_id);
        }
        let Some(conn) = &self.db else { return false };
        let Some(identity) = self.known_remote_devices.get(sender_fp).map(|d| d.identity_id.clone()) else { return false };
        self.known_remote_devices.values().filter(|d| d.identity_id == identity).any(|d| conn.query_row(
            "SELECT 1 FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND direction = 'received' LIMIT 1",
            params![message_id, d.device_fingerprint], |_| Ok(()),
        ).is_ok())
    }

    /// `message_exists_in_chat` for the 1:1 chat with `identity_id`: under any of its devices, either direction.
    pub(crate) fn message_exists_with_identity(&self, message_id: &str, identity_id: &str) -> bool {
        let Some(conn) = &self.db else { return false };
        self.known_remote_devices.values().filter(|d| d.identity_id == identity_id).any(|d| conn.query_row(
            "SELECT 1 FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND COALESCE(group_id, '') = '' LIMIT 1",
            params![message_id, d.device_fingerprint], |_| Ok(()),
        ).is_ok())
    }

    /// One unique index holds the ids of every 1:1 chat: true when a 1:1 row with this id exists, but not in the chat with
    /// `identity_id`. Storing under it would silently do nothing.
    pub(crate) fn one_to_one_id_taken_elsewhere(&self, message_id: &str, identity_id: &str) -> bool {
        let Some(conn) = &self.db else { return false };
        conn.query_row(
            "SELECT 1 FROM messages WHERE message_id = ?1 AND COALESCE(group_id, '') = '' LIMIT 1",
            params![message_id], |_| Ok(()),
        ).is_ok() && !self.message_exists_with_identity(message_id, identity_id)
    }

    pub(crate) fn message_exists_with_id(&self, message_id: &str) -> bool {
        let conn = match &self.db {
            Some(c) => c,
            None => return false,
        };
        conn.query_row("SELECT 1 FROM messages WHERE message_id = ?1 LIMIT 1", params![message_id], |_| Ok(())).is_ok()
    }

    /// Adds a message to the local archive. Callers: (1) live 1:1 traffic; (2) `HistorySyncResponse`, which makes history learned through sync permanent locally (see the receive_message note). If `history_key` is not loaded yet (Kotlin has not unwrapped it from the Keystore), the call is skipped. Archiving is best-effort and never blocks messaging.
    ///
    /// `message_id` and `status` are stored in the row. A DB read after a reopen must return the real state, not assume "sent". Status updates are written to the same row via `set_message_status`.
    /// `reply_to_message_id` / `reply_to_preview` (see the packet.rs `MessageContent::Text.reply_to_message_id` docs) are persisted in the row, so a reply preview survives a history reload.
    /// The newest ordering time (`timestamp` or `sent_at_ms`) of a chat: 1:1 by `peer_fp` (and its canonical device), a group by
    /// `group_id` (a scheduled row's time is its future delivery: left out). New rows go above it; the clients mark a chat read up to it, so a clock behind the stored rows cannot hide unread rows.
    pub(crate) fn conversation_newest_ms(&self, peer_fp: &str, group_id: &str) -> u64 {
        let Some(conn) = &self.db else { return 0 };
        // Runs on every archived row: each query walks its index (`idx_messages_*`, `idx_messages_*_sent`) down from
        // the newest entry, so it stops at the first non-scheduled row instead of reading the whole chat.
        // max(timestamp, sent_at_ms) over the rows = max(timestamp, COALESCE(NULLIF(sent_at_ms, 0), timestamp)).
        let newest = |col: &str, key: &str| -> i64 {
            let one_to_one = if col == "group_id" { "" } else { "AND (group_id IS NULL OR group_id = '')" };
            ["timestamp", "COALESCE(NULLIF(sent_at_ms, 0), timestamp)"].iter().map(|expr| conn.query_row(
                &format!("SELECT {expr} FROM messages WHERE {col} = ?1 {one_to_one} AND IFNULL(status, '') != 'scheduled'
                          ORDER BY {expr} DESC LIMIT 1"),
                params![key], |r| r.get::<_, Option<i64>>(0),
            ).ok().flatten().unwrap_or(0)).max().unwrap_or(0)
        };
        let r = if group_id.is_empty() {
            let canonical = self.canonical_peer_key(peer_fp);
            let a = newest("peer_device_fingerprint", peer_fp);
            if canonical == peer_fp { a } else { a.max(newest("peer_device_fingerprint", &canonical)) }
        } else {
            newest("group_id", group_id)
        };
        r.max(0) as u64
    }

    /// The local `timestamp` of a new row: never below the chat's newest row, but at most an hour ahead of our clock, so a
    /// clock set back does not stamp every later row in the future for good. While a bulk merge runs (`archive_merging`)
    /// the last value per chat is reused instead of querying again for every row.
    fn next_row_ms(&mut self, peer_fp: &str, group_id: &str, now: u64) -> u64 {
        let chat = (peer_fp.to_string(), group_id.to_string());
        let newest = match &self.merge_newest {
            Some((c, ms)) if self.archive_merging && *c == chat => *ms,
            _ => self.conversation_newest_ms(peer_fp, group_id),
        };
        let local_ms = now.max(newest + 1).min(now + 3600 * 1000);
        self.merge_newest = self.archive_merging.then(|| (chat, newest.max(local_ms)));
        local_ms
    }

    /// Runs `f` with `archive_merging` set (rows already on the server, no upload queued); reset even when `f` panics.
    pub(crate) fn while_merging<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        self.archive_merging = true;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut *self)));
        self.archive_merging = false;
        r.unwrap_or_else(|p| std::panic::resume_unwind(p))
    }

    pub(crate) fn archive_message(&mut self, peer_device_fingerprint: &str, direction: &str, plaintext: &[u8], message_id: Option<&str>, status: Option<&str>, reply_to_message_id: Option<&str>, reply_to_preview: Option<&str>, sent_at_ms: u64) -> Result<(), String> {
        self.archive_message_exp(peer_device_fingerprint, direction, plaintext, message_id, status, reply_to_message_id, reply_to_preview, sent_at_ms, None)
    }

    /// `archive_message` for a row that may disappear (`expire_secs`, see `first_expiry`). A disappearing row never goes to the server archive.
    pub(crate) fn archive_message_exp(&mut self, peer_device_fingerprint: &str, direction: &str, plaintext: &[u8], message_id: Option<&str>, status: Option<&str>, reply_to_message_id: Option<&str>, reply_to_preview: Option<&str>, sent_at_ms: u64, expire_secs: Option<u32>) -> Result<(), String> {
        // The sender's clock: not later than ours, or its messages sort into
        // the future (and land in an archive bucket nobody probes).
        let now = current_time_ms();
        let sent_at_ms = sent_at_ms.min(now);
        // Never below the chat's newest row: with our clock behind (or set
        // back), a new row would sort under older ones and never count as unread.
        let local_ms = self.next_row_ms(peer_device_fingerprint, "", now);
        let key = match &self.history_key {
            Some(k) => *k,
            None => {
                // This must not be dropped silently: the message would be decrypted but never written to the archive, and the chat would look empty.
                warn!(
                    "History key not loaded — message NOT written to archive (peer={}, direction={})",
                    crate::log_id(&peer_device_fingerprint), direction
                );
                return Err("history key not loaded".to_string());
            }
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return Err("DB not open".to_string()),
        };

        let (encrypted, nonce_bytes) = seal_with(&key, plaintext).ok_or("History encryption failed")?;

        let sent_col: Option<i64> = if sent_at_ms > 0 { Some(sent_at_ms as i64) } else { None };
        // a row with this id is already there (UNIQUE index): nothing new.
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, message_id, status, reply_to_message_id, reply_to_preview, sent_at_ms, expire_secs, expire_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![peer_device_fingerprint, direction, encrypted, nonce_bytes.to_vec(), local_ms as i64, message_id, status, reply_to_message_id, reply_to_preview, sent_col,
                expire_secs, expire_secs.map(|s| first_expiry(direction, s))],
        ).map_err(|e| e.to_string())?;
        if inserted == 0 {
            return Ok(());
        }

        // Server archive (see `server_client::queue_archive_record`): the SAME row as written to the local archive, but re-encrypted with `archive_key` for upload to the
        // server. If history storage on the server is off, the function returns at once.
        //
        // The server archive is keyed by IDENTITY, not by device fingerprint, so that readability survives when the contact changes device.
        if let Some(mid) = message_id.filter(|_| expire_secs.is_none() && !self.archive_merging) {
            let conv_key = self.identity_id_for_device(peer_device_fingerprint);
            if let Some(conv_key) = conv_key {
                let archived = ArchivedMessage {
                    direction: direction.to_string(),
                    text: String::from_utf8_lossy(plaintext).to_string(),
                    timestamp: current_time_ms(),
                    sent_at_ms,
                    status: status.map(|s| s.to_string()),
                    sender_identity_id: None,
                    message_id: Some(mid.to_string()),
                    reply_to_message_id: reply_to_message_id.map(|s| s.to_string()),
                    reply_to_preview: reply_to_preview.map(|s| s.to_string()),
                    reply_to_sender_identity_id: None,
                    is_deleted: false,
                    is_edited: false,
                    via_sync: false,
                    // A newly received or sent message cannot have reactions or seen info yet. See `ArchivedMessage.reactions` / `seen_by`.
                    reactions: String::new(),
                    seen_by: String::new(),
                    relayed_by: None,
                    mentions_me: false,
                    expire_secs: None,
                    expire_at_ms: None,
                };
                if let Ok(cbor) = ciborium_bytes(&archived) {
                    let now = current_time_ms();
                    self.queue_archive_record(&conv_key, mid, if sent_at_ms > 0 { sent_at_ms } else { now }, cbor);
                }
            }
        }
        if direction == "sent" {
            if let Some(mid) = message_id {
                self.apply_pending_sibling_ops(None, peer_device_fingerprint, mid);
            }
        }
        Ok(())
    }

    /// Disappearing messages: starts the countdown of the received rows of one chat. Each row goes `expire_secs` after now, or earlier if it
    /// already would (the unread cap, or an earlier read). So a repeat call never extends a timer. `group_id` set: that group; else the 1:1
    /// rows under `chat_keys`. Only for a chat on THIS device's screen: a sibling's read does not start it, since a desktop shows only a
    /// placeholder and the phone has not shown the message yet. A file counts only once it is downloaded (a long download must not use up
    /// its time); until then the unread cap holds it. A view-once file never counts here: opening it ends it (`view_once_opened`).
    pub(crate) fn start_expiry(&self, group_id: Option<&str>, chat_keys: [&str; 2]) {
        let Some(conn) = &self.db else { return };
        if let Err(e) = conn.execute(
            "UPDATE messages SET expire_at_ms = MIN(expire_at_ms, ?1 + expire_secs * 1000)
             WHERE expire_at_ms IS NOT NULL AND direction = 'received' AND is_deleted = 0
               AND CASE WHEN ?2 IS NOT NULL THEN group_id = ?2
                        ELSE (group_id IS NULL OR group_id = '') AND peer_device_fingerprint IN (?3, ?4) END",
            params![current_time_ms() as i64, group_id, chat_keys[0], chat_keys[1]],
        ) {
            error!("Disappearing timer could not start: {}", e);
        }
        // Attachments: a 1:1 file row is under the device that sent it, so any device of the same person.
        if let Err(e) = conn.execute(
            "UPDATE files SET expire_at_ms = MIN(expire_at_ms, ?1 + expire_secs * 1000)
             WHERE expire_at_ms IS NOT NULL AND expire_secs > 0 AND direction = 'received' AND status = 'complete' AND view_once = 0
               AND CASE WHEN ?2 IS NOT NULL THEN group_id = ?2
                        ELSE group_id IS NULL AND (peer_device_fingerprint IN (?3, ?4) OR peer_device_fingerprint IN (
                            SELECT device_fingerprint FROM remote_devices WHERE identity_id =
                                (SELECT identity_id FROM remote_devices WHERE device_fingerprint = ?3))) END",
            params![current_time_ms() as i64, group_id, chat_keys[0], chat_keys[1]],
        ) {
            error!("Disappearing file timer could not start: {}", e);
        }
    }

    fn disappear_key(&self, peer_fp: &str, group_id: &str) -> String {
        if group_id.is_empty() {
            format!("dm:{}", self.canonical_peer_key(peer_fp))
        } else {
            format!("dm:group:{group_id}")
        }
    }

    /// The chat's disappearing mode (held Send button): every message sent in it, text or file, carries this timer. None = off.
    /// This device only: my other devices keep their own setting.
    pub(crate) fn disappear_mode(&self, peer_fp: &str, group_id: &str) -> Option<u32> {
        packet::disappear_secs(self.meta_str(&self.disappear_key(peer_fp, group_id)).and_then(|v| v.parse().ok()))
    }

    /// `secs` 0 (or out of range) turns the mode off.
    pub(crate) fn set_disappear_mode(&self, peer_fp: &str, group_id: &str, secs: u32) {
        let key = self.disappear_key(peer_fp, group_id);
        match packet::disappear_secs(Some(secs)) {
            Some(s) => self.meta_put(&key, &s.to_string()),
            None => self.meta_del(&key),
        }
    }

    /// Writes a file row's timer (see `first_expiry`). Returns its `expire_at_ms`; None for an ordinary file.
    pub(crate) fn set_file_expiry(&self, file_id: &str, direction: &str, expire_secs: Option<u32>) -> Option<u64> {
        let secs = packet::disappear_secs(expire_secs)?;
        let at = first_expiry(direction, secs);
        if let Some(conn) = &self.db {
            let _ = conn.execute("UPDATE files SET expire_secs = ?1, expire_at_ms = ?2 WHERE file_id = ?3", params![secs, at, file_id]);
        }
        Some(at as u64)
    }

    /// `set_file_expiry`, and the same two fields in the UI event.
    pub(crate) fn stamp_file_expiry(&self, ev: &mut serde_json::Value, file_id: &str, direction: &str, expire_secs: Option<u32>) {
        if let Some(at) = self.set_file_expiry(file_id, direction, expire_secs) {
            ev["expire_secs"] = packet::disappear_secs(expire_secs).into();
            ev["expire_at_ms"] = at.into();
        }
    }

    /// Marks a file row as view once (see `view_once_terms`) and says so in the UI event.
    pub(crate) fn stamp_view_once(&self, ev: &mut serde_json::Value, file_id: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute("UPDATE files SET view_once = 1 WHERE file_id = ?1", params![file_id]);
        }
        ev["view_once"] = true.into();
    }

    /// A received view-once photo or video was opened (`closed` false) or its viewer closed (`closed` true). Opening spends it
    /// (`view_once = 2`: the chat keeps an "opened" row for it, see `file_expiry_filter`) and leaves the file at most
    /// `VIEW_ONCE_OPEN_SECS`, so a viewer that never reports its close (the process died) does not keep it. Closing removes it now.
    pub(crate) fn view_once_opened(&mut self, file_id: &str, closed: bool) {
        let Some(conn) = &self.db else { return };
        let now = current_time_ms() as i64;
        let at = if closed { now } else { now + VIEW_ONCE_OPEN_SECS * 1000 };
        let _ = conn.execute(
            "UPDATE files SET view_once = 2, expire_at_ms = MIN(expire_at_ms, ?1)
             WHERE file_id = ?2 AND view_once IN (1, 2) AND direction = 'received' AND status = 'complete' AND expire_at_ms IS NOT NULL",
            params![at, file_id],
        );
        if closed {
            self.expire_due_files();
        }
    }

    /// The chat is on screen: its received disappearing messages start counting down now, on this device's clock. Nothing is sent.
    /// `peer_fp` for a 1:1 chat, `group_id` (non-empty) for a group.
    pub(crate) fn start_expiry_on_screen(&self, peer_fp: &str, group_id: &str) {
        if group_id.is_empty() {
            let canon = self.canonical_peer_key(peer_fp);
            self.start_expiry(None, [peer_fp, &canon]);
        } else {
            self.start_expiry(Some(group_id), ["", ""]);
        }
    }

    /// Removes every disappearing row whose time is up, on this device only: nothing is sent, the peer's copy has its own timer. The row
    /// stays as a tombstone (`apply_delete_to_archive`), so a late duplicate or a history answer cannot bring it back, and the UI hides it
    /// (`expiry_filter`). Its reactions and seen marks go too. Cheap when nothing is due: an indexed lookup.
    /// The mark tables are keyed by message id alone, but ids are only unique
    /// per chat scope: a live row in another scope (a message, or a file) with
    /// the same id must keep its reactions/seen/delivered marks when this
    /// scope's row expires. `scope`: the group id, or "" for a 1:1 chat (then
    /// `peer` is the chat's device fingerprint).
    fn id_live_in_other_scope(&self, id: &str, scope: &str, peer: &str) -> bool {
        let Some(conn) = &self.db else { return false };
        let other_msg: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE message_id = ?1 AND is_deleted = 0
               AND NOT (COALESCE(group_id, '') = ?2 AND (?2 <> '' OR peer_device_fingerprint = ?3)))",
            params![id, scope, peer], |r| r.get(0),
        ).unwrap_or(false);
        other_msg || conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE file_id = ?1 AND status <> 'expired'
               AND NOT (COALESCE(group_id, '') = ?2 AND (?2 <> '' OR peer_device_fingerprint = ?3)))",
            params![id, scope, peer], |r| r.get(0),
        ).unwrap_or(false)
    }

    pub(crate) fn expire_due(&mut self) {
        let Some(conn) = &self.db else { return };
        // Unverified relayed rows expire: 30 days without the author's own
        // copy and the relayer's word is dropped (a late author copy then
        // inserts fresh). Verified rows (`relayed_by` cleared) are unaffected.
        let _ = conn.execute(
            "DELETE FROM messages WHERE relayed_by IS NOT NULL AND timestamp < ?1",
            params![current_time_ms().saturating_sub(30 * 24 * 3600 * 1000) as i64],
        );
        // The text is wiped under the history key: without it a due row waits for a later sweep.
        let due: Vec<(Option<String>, String, String)> = if self.history_key.is_none() { Vec::new() } else { conn
            .prepare("SELECT group_id, peer_device_fingerprint, message_id FROM messages WHERE expire_at_ms <= ?1 AND message_id IS NOT NULL")
            .and_then(|mut st| st.query_map(params![current_time_ms() as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|rows| rows.flatten().collect()))
            .unwrap_or_default() };
        for (group_id, fp, mid) in due {
            let scope = group_id.unwrap_or_default();
            self.apply_delete_to_archive(Some(scope.as_str()).filter(|g| !g.is_empty()), &fp, &mid);
            if let Some(conn) = &self.db {
                // NULL: off the index, so the next sweep does not see it again.
                let _ = conn.execute(
                    "UPDATE messages SET expire_at_ms = NULL, is_deleted = 1 WHERE message_id = ?1 AND expire_secs IS NOT NULL AND COALESCE(group_id, '') = ?2",
                    params![mid, scope],
                );
                if !self.id_live_in_other_scope(&mid, &scope, &fp) {
                    let _ = conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", params![mid]);
                    let _ = conn.execute("DELETE FROM message_seen WHERE message_id = ?1", params![mid]);
                    let _ = conn.execute("DELETE FROM message_delivered WHERE message_id = ?1", params![mid]);
                }
            }
        }
        self.expire_due_files();
    }

    /// Attachments whose time is up. My own sent file goes in two steps: first off my screen (its decrypted copies too), while the
    /// encrypted `.enc` stays for a receiver that was offline and has not downloaded it yet (the receiver's timer only starts when it
    /// sees it); at the unread cap the `.enc` goes as well. A received file goes at once. The row stays as a tombstone (`status =
    /// 'expired'`): a repeated offer then finds it and is dropped (`receive_file_offer`).
    fn expire_due_files(&mut self) {
        let Some(conn) = &self.db else { return };
        let now = current_time_ms() as i64;
        let due: Vec<(String, String, String, i64, u32, Option<String>, String)> = conn
            .prepare("SELECT file_id, direction, status, created_at, expire_secs, group_id, peer_device_fingerprint FROM files WHERE expire_at_ms <= ?1 AND expire_secs IS NOT NULL")
            .and_then(|mut st| st.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))).map(|rows| rows.flatten().collect()))
            .unwrap_or_default();
        for (file_id, direction, status, created_at, secs, file_group, file_peer) in due {
            let cap_end = created_at + packet::DISAPPEAR_MAX_SECS as i64 * 1000;
            let keep_for_receivers = direction == "sent" && secs > 0 && status == "complete" && cap_end > now;
            if keep_for_receivers {
                self.remove_attachment_plain(&file_id);
            } else {
                self.remove_attachment_copy(&file_id);
                self.finish_blob_upload(&file_id);
            }
            let Some(conn) = &self.db else { return };
            let _ = if keep_for_receivers {
                conn.execute(
                    "UPDATE files SET expire_secs = 0, expire_at_ms = ?1, caption = '', preview_jpeg = NULL WHERE file_id = ?2",
                    params![cap_end, file_id],
                )
            } else {
                conn.execute(
                    "UPDATE files SET status = 'expired', expire_at_ms = NULL, caption = '', preview_jpeg = NULL, reply_to_preview = NULL WHERE file_id = ?1",
                    params![file_id],
                )
            };
            if !self.id_live_in_other_scope(&file_id, file_group.as_deref().unwrap_or(""), &file_peer) {
                let _ = conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", params![file_id]);
                let _ = conn.execute("DELETE FROM message_seen WHERE message_id = ?1", params![file_id]);
                let _ = conn.execute("DELETE FROM message_delivered WHERE message_id = ?1", params![file_id]);
            }
        }
    }

    /// Returns the `identity_id` of a device fingerprint's owner. Needed for the chat key of the server archive. See the note in `archive_message`.
    pub(crate) fn identity_id_for_device(&self, device_fingerprint: &str) -> Option<String> {
        self.known_remote_devices
            .get(device_fingerprint)
            .map(|d| d.identity_id.clone())
    }

    /// Group row: the member whose history answer brought it (`relayed_by`, unverified). `None`: the author's own copy (its pairwise
    /// session), our own devices or our server archive.
    pub(crate) fn group_row_relayed_by(&self, group_id: &str, message_id: &str) -> Option<String> {
        self.db.as_ref()?.query_row(
            "SELECT relayed_by FROM messages WHERE message_id = ?1 AND group_id = ?2",
            params![message_id, group_id], |r| r.get::<_, Option<String>>(0),
        ).ok().flatten()
    }

    /// The author's own copy of a group row arrived. A relayed row is verified now.
    ///
    /// `author`: the author's text and edited flag. Everything the relayer said about the row (its text, and its
    /// edited and deleted flags) is only the relayer's word, so the author's copy replaces all of it: a relayer that
    /// marked a row edited or deleted cannot keep its own text, or hide the message, once the author's copy is here.
    /// `None`: the author's own Edit or Delete was just applied to the row (an authenticated change), so only the
    /// marker goes. That Edit or Delete clears the marker first, so a late original copy then leaves the row alone.
    /// A row that is not relayed is left as it is.
    pub(crate) fn verify_group_row(&mut self, group_id: &str, message_id: &str, author: Option<(&str, bool)>) {
        if self.group_row_relayed_by(group_id, message_id).is_none() {
            return;
        }
        let Some(key) = self.history_key else { return };
        let sealed = match author {
            Some((t, edited)) => match seal_with(&key, t.as_bytes()) {
                Some(v) => Some((v, edited)),
                None => return,
            },
            None => None,
        };
        let Some(conn) = &self.db else { return };
        let done = match &sealed {
            Some(((blob, nonce), edited)) => conn.execute(
                "UPDATE messages SET encrypted_blob = ?1, nonce = ?2, is_deleted = 0, is_edited = ?3, relayed_by = NULL
                 WHERE message_id = ?4 AND group_id = ?5",
                params![blob, nonce.to_vec(), *edited, message_id, group_id],
            ),
            None => conn.execute(
                "UPDATE messages SET relayed_by = NULL WHERE message_id = ?1 AND group_id = ?2",
                params![message_id, group_id],
            ),
        };
        if let Err(e) = done {
            warn!("Relayed group row could not be verified ({}): {}", message_id, e);
            return;
        }
        self.requeue_archive_row(Some(group_id), "", message_id);
    }

    /// Adds a group message to the local archive: the group counterpart of `archive_message`. `peer_device_fingerprint` is deliberately written as an empty string
    /// (a "this is not a DM" marker that keeps the NOT NULL constraint); the real key is `group_id`. Every group message (sent or received) is archived as ONE row,
    /// keyed by `group_id`. Never keyed by a member's 1:1 fingerprint: `load_message_history` filters ONLY by `peer_device_fingerprint`, so such a row would leak into that DM history.
    /// `reply_to_message_id` / `reply_to_preview` / `reply_to_sender_identity_id`: same note as `archive_message`. The group counterpart also carries the
    /// replied-to message's sender `identity_id` (see the packet.rs `reply_to_sender_identity_id` note).
    pub(crate) fn archive_group_message(&mut self, group_id: &str, sender_identity_id: &str, direction: &str, plaintext: &[u8], message_id: Option<&str>, reply_to_message_id: Option<&str>, reply_to_preview: Option<&str>, reply_to_sender_identity_id: Option<&str>, sent_at_ms: u64, relayed_by: Option<&str>) -> Result<(), String> {
        self.archive_group_message_exp(group_id, sender_identity_id, direction, plaintext, message_id, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, sent_at_ms, relayed_by, None)
    }

    /// Group twin of `archive_message_exp`. `relayed_by`: see `group_row_relayed_by`. A row already held (INSERT OR IGNORE) is never
    /// overwritten, so a relayed copy cannot replace an author-verified one.
    pub(crate) fn archive_group_message_exp(&mut self, group_id: &str, sender_identity_id: &str, direction: &str, plaintext: &[u8], message_id: Option<&str>, reply_to_message_id: Option<&str>, reply_to_preview: Option<&str>, reply_to_sender_identity_id: Option<&str>, sent_at_ms: u64, relayed_by: Option<&str>, expire_secs: Option<u32>) -> Result<(), String> {
        // The sender's clock: not later than ours, or its messages sort into
        // the future (and land in an archive bucket nobody probes).
        let now = current_time_ms();
        let sent_at_ms = sent_at_ms.min(now);
        // See `archive_message_exp`.
        let local_ms = self.next_row_ms("", group_id, now);
        let key = match &self.history_key {
            Some(k) => *k,
            None => return Err("history key not loaded".to_string()),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return Err("DB not open".to_string()),
        };

        let (encrypted, nonce_bytes) = seal_with(&key, plaintext).ok_or("History encryption failed")?;

        let sent_col: Option<i64> = if sent_at_ms > 0 { Some(sent_at_ms as i64) } else { None };
        // see `archive_message`.
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO messages (peer_device_fingerprint, direction, encrypted_blob, nonce, timestamp, group_id, sender_identity_id, message_id, status, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, sent_at_ms, relayed_by, expire_secs, expire_at_ms)
             VALUES ('', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'sent', ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![direction, encrypted, nonce_bytes.to_vec(), local_ms as i64, group_id, sender_identity_id, message_id, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, sent_col, relayed_by,
                expire_secs, expire_secs.map(|s| first_expiry(direction, s))],
        ).map_err(|e| e.to_string())?;
        if inserted == 0 {
            return Ok(());
        }

        // See the same hook in `archive_message`. In a group, the chat key is directly the `group_id`.
        // A relayed row is unverified: it is not published to the server archive
        // (and, below, not shown) until the author's own copy verifies it.
        if let Some(mid) = message_id.filter(|_| expire_secs.is_none() && !self.archive_merging && relayed_by.is_none()) {
            let archived = ArchivedMessage {
                direction: direction.to_string(),
                text: String::from_utf8_lossy(plaintext).to_string(),
                timestamp: current_time_ms(),
                sent_at_ms,
                status: None,
                sender_identity_id: Some(sender_identity_id.to_string()),
                message_id: Some(mid.to_string()),
                reply_to_message_id: reply_to_message_id.map(|s| s.to_string()),
                reply_to_preview: reply_to_preview.map(|s| s.to_string()),
                reply_to_sender_identity_id: reply_to_sender_identity_id.map(|s| s.to_string()),
                is_deleted: false,
                is_edited: false,
                via_sync: false,
                // A newly received or sent message cannot have reactions or seen info yet. See `ArchivedMessage.reactions` / `seen_by`.
                reactions: String::new(),
                seen_by: String::new(),
                relayed_by: relayed_by.map(|p| p.to_string()),
                mentions_me: false,
                expire_secs: None,
                expire_at_ms: None,
            };
            if let Ok(cbor) = ciborium_bytes(&archived) {
                let now = current_time_ms();
                self.queue_archive_record(group_id, mid, if sent_at_ms > 0 { sent_at_ms } else { now }, cbor);
            }
        }
        if direction == "sent" {
            if let Some(mid) = message_id {
                self.apply_pending_sibling_ops(Some(group_id), "", mid);
            }
        }
        Ok(())
    }

    /// Whether `target_message_id` in our archive was originally authored by
    /// `sender_identity_id`, for a Delete/Edit that just arrived FROM that
    /// sender. 1:1: the archived row's `direction` must be `"received"`
    /// (i.e. the peer sent it to us — a peer can never own our own "sent"
    /// row). Group: the row's `sender_identity_id` column must match. If the
    /// row isn't found at all, ownership is denied (fail closed). Without
    /// this check, any paired contact/group member could edit or delete an
    /// arbitrary message just by knowing/guessing its id, including one they
    /// never sent.
    pub(crate) fn message_owned_by_sender(&self, group_id: Option<&str>, peer_device_fingerprint: &str, sender_identity_id: &str, target_message_id: &str) -> bool {
        let conn = match &self.db {
            Some(c) => c,
            None => return false,
        };
        match group_id {
            Some(gid) => {
                let row_sender: Option<String> = conn.query_row(
                    "SELECT sender_identity_id FROM messages WHERE message_id = ?1 AND group_id = ?2",
                    params![target_message_id, gid], |r| r.get(0),
                ).ok();
                row_sender.as_deref() == Some(sender_identity_id)
            }
            None => {
                // The chat key must be that sender's chat: any device of the
                // identity may edit, a device of another identity never.
                if self.canonical_device_for_identity(sender_identity_id).as_deref() != Some(peer_device_fingerprint) {
                    return false;
                }
                let direction: Option<String> = conn.query_row(
                    "SELECT direction FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
                    params![target_message_id, peer_device_fingerprint], |r| r.get(0),
                ).ok();
                direction.as_deref() == Some("received")
            }
        }
    }

    /// See `pending_edits_deletes`. Checks, WITHOUT any ownership or authority check, whether the target of an Edit/Delete exists in the archive at all (as a message
    /// OR as a file). This is needed to tell apart the state "no row" (the Text has not arrived yet, so buffer it) from "a row exists but belongs to someone else"
    /// (a real, permanent rejection).
    /// The message has a disappearing timer.
    pub(crate) fn message_disappears(&self, message_id: &str) -> bool {
        self.db.as_ref().is_some_and(|conn| {
            conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND (COALESCE(expire_secs, 0) > 0 OR expire_at_ms IS NOT NULL) LIMIT 1",
                params![message_id],
                |_| Ok(()),
            )
            .is_ok()
        })
    }

    pub(crate) fn edit_or_delete_target_exists(&self, target_message_id: &str) -> bool {
        if self.message_exists_with_id(target_message_id) {
            return true;
        }
        self.db.as_ref().map(|conn| {
            conn.query_row("SELECT 1 FROM files WHERE file_id = ?1 LIMIT 1", params![target_message_id], |_| Ok(())).is_ok()
        }).unwrap_or(false)
    }

    /// `edit_or_delete_target_exists` in the chat the Edit/Delete is for
    /// (the group, or the sender's 1:1 chat). A row with that id in another
    /// chat made the edit "rejected" and acked instead of buffered.
    pub(crate) fn edit_target_in_chat(&self, target_message_id: &str, group_id: Option<&str>, peer_fp: &str) -> bool {
        let chat_key = self.canonical_peer_key(peer_fp);
        if self.message_exists_in_chat(target_message_id, group_id, &chat_key) {
            return true;
        }
        let Some(conn) = &self.db else { return false };
        match group_id {
            Some(gid) => conn.query_row(
                "SELECT 1 FROM files WHERE file_id = ?1 AND group_id = ?2 LIMIT 1",
                params![target_message_id, gid], |_| Ok(()),
            ).is_ok(),
            // A 1:1 file row keeps the device it came from or went to.
            None => conn.query_row(
                "SELECT peer_device_fingerprint FROM files WHERE file_id = ?1 AND group_id IS NULL",
                params![target_message_id], |r| r.get::<_, String>(0),
            ).map_or(false, |fp| self.canonical_peer_key(&fp) == chat_key),
        }
    }

    /// Buffers an Edit/Delete whose target is NOT YET in the archive. See the `pending_edits_deletes` field and `EARLY_EDIT_DELETE_TTL_MS` docs. It deliberately sends NO
    /// Ack: the sender's `awaiting_confirmation` retry keeps this packet alive until the target `Text` is archived and `replay_buffered_edits_deletes` runs (or the TTL
    /// expires). Limited to `MAX_EARLY_EDITS_DELETES_PER_TARGET` per target (the sender's own oldest entry is dropped to make room), and to fixed
    /// totals across all targets and senders, so a malicious peer cannot consume unbounded memory.
    pub(crate) fn buffer_edit_or_delete(&mut self, target_message_id: &str, peer_fp: &str, sender_identity_id: &str, packet_message_id: &str, content: MessageContent) {
        let now = current_time_ms();
        // The per-target cap alone left the number of targets open: a peer
        // could park one edit per invented message id.
        // not acked, so the sender's retry tries again later.
        if self.pending_edits_deletes.len() >= 512 && !self.pending_edits_deletes.contains_key(target_message_id) {
            warn!("Early Edit buffer full (target count) — skipped (target={})", target_message_id);
            return;
        }
        // And per sender: one contact filled all 512 with invented targets
        // and everybody else's early edits were dropped.
        if self.pending_edits_deletes.values().flatten().filter(|e| e.1 == peer_fp).count() >= 64 {
            warn!("Early Edit buffer full (sender) — skipped (target={})", target_message_id);
            return;
        }
        // And in bytes: the counts alone let edits of about 1 MiB text each park hundreds of MB. ponytail: scan per buffered packet. Fine at these caps.
        let edit_bytes = |c: &MessageContent| match c { MessageContent::Edit { new_text, .. } => new_text.len(), _ => 0 };
        let held: usize = self.pending_edits_deletes.values().flatten().map(|e| edit_bytes(&e.4)).sum();
        if held + edit_bytes(&content) > 16 * 1024 * 1024 {
            warn!("Early Edit buffer full (bytes) — skipped (target={})", target_message_id);
            return;
        }
        let buf = self.pending_edits_deletes.entry(target_message_id.to_string()).or_default();
        // A re-encrypted retry of a packet already buffered: it would push a
        // real entry out at the cap.
        if buf.iter().any(|(_, _, _, id, _)| id == packet_message_id) {
            return;
        }
        if buf.len() >= MAX_EARLY_EDITS_DELETES_PER_TARGET {
            // The sender's own oldest goes, never another member's. With none
            // of its own buffered it is not taken: unacked, it comes again.
            let Some(i) = buf.iter().position(|e| e.1 == peer_fp) else {
                warn!("Early Edit buffer full for target {}, not buffered", target_message_id);
                return;
            };
            buf.remove(i);
        }
        buf.push((now, peer_fp.to_string(), sender_identity_id.to_string(), packet_message_id.to_string(), content));
        info!(
            "Target message not in archive yet (target={}) — Edit/Delete buffered, will retry when Text is archived ({} waiting)",
            target_message_id, buf.len()
        );
    }

    /// Called immediately AFTER a `Text` / group `Text` is archived successfully (see the receive_message Text arms). If there are buffered Edit/Delete packets for that
    /// target (see `pending_edits_deletes`), they are applied again IN ARRIVAL ORDER. The events produced are added to `attachment_events` (the same pattern as
    /// `replay_early_packets`: `poll_events` drains it and forwards it to Kotlin/Linux).
    pub(crate) fn replay_buffered_edits_deletes(&mut self, target_message_id: &str) {
        let buffered = match self.pending_edits_deletes.remove(target_message_id) {
            Some(b) if !b.is_empty() => b,
            _ => return,
        };
        info!("Target message now in archive (target={}) — retrying {} buffered Edit/Delete", target_message_id, buffered.len());
        for entry in buffered {
            // The same chat check the live path makes: a Text
            // with this id in another chat consumed, failed and dropped the
            // entry. Put back until its own chat holds the target.
            let group_id = match &entry.4 {
                MessageContent::Edit { group_id, .. } | MessageContent::Delete { group_id, .. } => group_id.clone(),
                _ => None,
            };
            if !self.edit_target_in_chat(target_message_id, group_id.as_deref(), &entry.1) {
                self.pending_edits_deletes.entry(target_message_id.to_string()).or_default().push(entry);
                continue;
            }
            let (_, peer_fp, sender_identity_id, packet_message_id, content) = entry;
            let event = self.apply_edit_or_delete_content(&peer_fp, &sender_identity_id, &packet_message_id, content);
            self.attachment_events.push(event.to_string());
        }
    }

    /// Called from `poll_events`. Clears buffered Edit/Delete packets whose target never arrives, once they expire (see `EARLY_EDIT_DELETE_TTL_MS`).
    pub(crate) fn prune_pending_edits_deletes(&mut self) {
        let now = current_time_ms();
        // Dropped entries are acked: the target never came (e.g. the chat was
        // deleted here), and unacked the sender resent them for 7 days.
        let mut expired: Vec<(String, String)> = Vec::new();
        self.pending_edits_deletes.retain(|_, buf| {
            buf.retain(|(t, peer_fp, _, packet_id, _)| {
                let keep = now.saturating_sub(*t) <= EARLY_EDIT_DELETE_TTL_MS;
                if !keep {
                    expired.push((peer_fp.clone(), packet_id.clone()));
                }
                keep
            });
            !buf.is_empty()
        });
        for (peer_fp, packet_id) in expired {
            self.send_ack(&peer_fp, &packet_id);
        }
    }

    /// Actually APPLIES Edit/Delete content: the ownership and authority check, the archive update, the Ack and event production (see `message_owned_by_sender`).
    /// Called both for live packets whose target already exists and from `replay_buffered_edits_deletes` (for buffered packets). Keeping it in one place guarantees
    /// that both call paths behave IDENTICALLY.
    pub(crate) fn apply_edit_or_delete_content(&mut self, peer_fp: &str, sender_identity_id: &str, packet_message_id: &str, content: MessageContent) -> serde_json::Value {
        // 1:1 archive rows are written under the CANONICAL device key (receive_message Text arm), so the ownership check, archive update and UI event use the same key. Otherwise an Edit or Delete from a non-canonical device would never find its target row. The Ack goes to the real sender device (`peer_fp`), over the ratchet established with that device.
        let chat_key = self.canonical_peer_key(peer_fp);
        // Authorship of the row is not enough in a group: a removed member
        // could still rewrite or delete its old messages for everyone. A group
        // not held yet follows the Text rule: its row was taken under it, so
        // the edit of that row is taken too (its GroupUpdate may be on its way).
        // A group target must also carry the sender's author tag
        // (`group_msg_tag`): only the author can edit or delete it.
        let ex_member = match &content {
            MessageContent::Edit { group_id: Some(gid), target_message_id, .. } | MessageContent::Delete { group_id: Some(gid), target_message_id, .. } =>
                !self.sender_may_post_to_group(gid, sender_identity_id) || !group_msg_id_bound(gid, sender_identity_id, target_message_id),
            _ => false,
        };
        if ex_member {
            self.send_ack(peer_fp, packet_message_id);
            warn!("Group Edit/Delete rejected (sender is not a member or target is not theirs): {}", packet_message_id);
            return serde_json::json!({"type": "noop"});
        }
        match content {
            MessageContent::Edit { target_message_id, new_text, group_id, edited_at_ms } => {
                // Without this check, any paired contact/group member could
                // edit an arbitrary message (including one they never sent)
                // just by knowing/guessing its id — see
                // `message_owned_by_sender` docs.
                let owns_message = self.message_owned_by_sender(group_id.as_deref(), &chat_key, sender_identity_id, &target_message_id);
                // Acked once stored (as a Text is): acked first, an edit that
                // came before the history key was lost for good. The event
                // only for an edit that was applied: a stale one, arriving
                // late, showed the older text until reload.
                let mut applied = false;
                if owns_message {
                    match self.apply_edit_to_archive(group_id.as_deref(), &chat_key, &target_message_id, &new_text, edited_at_ms) {
                        None => return serde_json::json!({"type": "noop"}),
                        Some(a) => applied = a,
                    }
                    // The author edited it over its own session: a relayed copy is verified now.
                    if let (Some(gid), true) = (group_id.as_deref(), applied) {
                        self.verify_group_row(gid, &target_message_id, None);
                    }
                }
                self.send_ack(peer_fp, packet_message_id);
                if owns_message && !applied {
                    return serde_json::json!({"type": "noop"});
                }
                // `disappearing`: the notification never shows an edit of a disappearing message.
                let disappearing = owns_message && self.message_disappears(&target_message_id);
                match (&group_id, owns_message) {
                    (Some(gid), true) => serde_json::json!({"type": "group_edit", "group_id": gid, "message_id": target_message_id, "text": new_text, "disappearing": disappearing}),
                    (None, true) => serde_json::json!({"type": "edit", "peer": chat_key, "message_id": target_message_id, "text": new_text, "disappearing": disappearing}),
                    // Not published as a type no client handles: a diagnostic log and `noop`.
                    (_, false) => {
                        warn!("Edit rejected (ownership not verified): {}", packet_message_id);
                        serde_json::json!({"type": "noop"})
                    }
                }
            }
            MessageContent::Delete { target_message_id, group_id } => {
                // Same ownership rule as Edit (see `message_owned_by_sender`)
                // — otherwise any paired contact could delete an unrelated
                // message/attachment just by guessing/knowing its id.
                let owns_message = self.message_owned_by_sender(group_id.as_deref(), &chat_key, sender_identity_id, &target_message_id);
                // Acked once applied, as an Edit is: without the history key the text cannot be wiped here nor the
                // server copy tombstoned (`requeue_archive_row`), and an early Ack left both for good.
                if owns_message && self.history_key.is_none() {
                    self.ask_resend(peer_fp, packet_message_id);
                    return serde_json::json!({"type": "noop"});
                }
                // `direction = 'received'`/`sender_identity_id` match: this
                // sender must be the one who originally SENT us the file —
                // otherwise they could delete a file WE sent THEM (which
                // lives in our own "sent" row for that same DM/group).
                let owns_file = match &group_id {
                    // Membership: `ex_member` above.
                    Some(gid) => self.db.as_ref().map(|conn| {
                        conn.query_row(
                            "SELECT 1 FROM files WHERE file_id = ?1 AND group_id = ?2 AND sender_identity_id = ?3",
                            params![target_message_id, gid, sender_identity_id], |_| Ok(()),
                        ).is_ok()
                    }).unwrap_or(false),
                    None => self.db.as_ref().map(|conn| {
                        conn.query_row(
                            // By identity: the peer may delete from another of its
                            // devices than the one that sent the file. The device
                            // column is kept for rows older than `sender_identity_id`.
                            "SELECT 1 FROM files WHERE file_id = ?1 AND (sender_identity_id = ?3 OR peer_device_fingerprint = ?2) AND group_id IS NULL AND direction = 'received'",
                            params![target_message_id, peer_fp, sender_identity_id], |_| Ok(()),
                        ).is_ok()
                    }).unwrap_or(false),
                };
                if owns_file {
                    self.purge_attachment_if_exists(&target_message_id);
                }
                if owns_message {
                    self.apply_delete_to_archive(group_id.as_deref(), &chat_key, &target_message_id);
                    if let Some(gid) = group_id.as_deref() {
                        self.verify_group_row(gid, &target_message_id, None);
                    }
                }
                self.send_ack(peer_fp, packet_message_id);
                match (&group_id, owns_message || owns_file) {
                    (Some(gid), true) => serde_json::json!({"type": "group_delete", "group_id": gid, "message_id": target_message_id}),
                    (None, true) => serde_json::json!({"type": "delete", "peer": chat_key, "message_id": target_message_id}),
                    // Same reason as for Edit.
                    (_, false) => {
                        warn!("Delete rejected (ownership not verified): {}", packet_message_id);
                        serde_json::json!({"type": "noop"})
                    }
                }
            }
            _ => serde_json::json!({"type": "noop"}),
        }
    }

    /// Re-encrypts `new_text` and overwrites the archived copy of
    /// `target_message_id` in place, so an edit survives chat reopen/app
    /// restart instead of only updating the live in-memory adapter. Scoped
    /// by peer/group so it can only ever touch a row that already belongs to
    /// that 1:1/group conversation (see `message_owned_by_sender` for the
    /// caller-side authorization check on the receive path).
    pub(crate) fn apply_edit_to_archive(&mut self, group_id: Option<&str>, peer_device_fingerprint: &str, target_message_id: &str, new_text: &str, edited_at_ms: u64) -> Option<bool> {
        // None: nothing could be stored (key, DB). Some(false): a stale edit, or no such row.
        let key = self.history_key?;
        let conn = self.db.as_ref()?;
        // Stored as i64: above i64::MAX it read back near u64::MAX and every later edit was stale.
        let edited_at_ms = edited_at_ms.min(i64::MAX as u64);
        // Out-of-order check: the edit timestamp stored with the target row is compared. If the incoming edit is older (both values non-zero), it is stale, having arrived after a newer one, and is ignored. Otherwise it would replace the newest text with an older one. If `edited_at_ms == 0` (no ordering info) or `stored == 0` (first edit), it is applied unconditionally.
        let (stored_edit_ts, deleted): (u64, bool) = {
            let read = |r: &rusqlite::Row| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?));
            let row = match group_id {
                Some(gid) => conn.query_row(
                    "SELECT edit_ts, is_deleted FROM messages WHERE message_id = ?1 AND group_id = ?2",
                    params![target_message_id, gid], read,
                ),
                None => conn.query_row(
                    "SELECT edit_ts, is_deleted FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
                    params![target_message_id, peer_device_fingerprint], read,
                ),
            };
            row.map(|(ts, del)| (ts as u64, del != 0)).unwrap_or((0, false))
        };
        // An Edit that arrives after the Delete of the same message must not
        // write the text back into the tombstone.
        if deleted {
            info!("Edit to a deleted message ignored (target={})", target_message_id);
            return Some(false);
        }
        if edited_at_ms != 0 && stored_edit_ts != 0 && edited_at_ms <= stored_edit_ts {
            info!(
                "Stale Edit ignored (target={} incoming_ts={} <= stored_ts={})",
                target_message_id, edited_at_ms, stored_edit_ts
            );
            return Some(false);
        }
        let (encrypted, nonce_bytes) = seal_with(&key, new_text.as_bytes())?;
        // `edit_ts`: keep the timestamp of the most recently applied edit. The check above uses it to judge whether the next (possibly out-of-order) edit is stale. It works
        // like `GREATEST`: the value only moves forward when the incoming timestamp is larger (a 0 keeps the current value, since we only get here when "apply" was decided).
        let new_edit_ts = std::cmp::max(edited_at_ms, stored_edit_ts) as i64;
        let updated = match group_id {
            Some(gid) => conn.execute(
                "UPDATE messages SET encrypted_blob = ?1, nonce = ?2, is_edited = 1, edit_ts = ?3 WHERE message_id = ?4 AND group_id = ?5",
                params![encrypted, nonce_bytes.to_vec(), new_edit_ts, target_message_id, gid],
            ),
            None => conn.execute(
                "UPDATE messages SET encrypted_blob = ?1, nonce = ?2, is_edited = 1, edit_ts = ?3 WHERE message_id = ?4 AND peer_device_fingerprint = ?5 AND group_id IS NULL",
                params![encrypted, nonce_bytes.to_vec(), new_edit_ts, target_message_id, peer_device_fingerprint],
            ),
        };
        if updated.ok()? == 0 {
            return Some(false);
        }
        // Also reflect this to the server's history. See `requeue_archive_row`. Without it, the server archive would keep storing the UNEDITED version of the message, and a
        // new device would see the old text.
        self.requeue_archive_row(group_id, peer_device_fingerprint, target_message_id);
        Some(true)
    }


    /// Re-uploads an archive row that was changed locally (edited or deleted) to the server archive.
    ///
    /// Without this, history on the server would show a new device the UNEDITED version of messages. Even a deleted message would come back. The protocol solves this
    /// with `ArchiveRecord.rev`: the server accepts only a HIGHER revision for the same `record_id`.
    ///
    /// The `rev` comes from `next_archive_rev`, so an edit or delete is always one above the upload before it on this device. If two devices of
    /// the same identity upload the same row, the higher revision wins.
    pub(crate) fn requeue_archive_row(&mut self, group_id: Option<&str>, peer_device_fingerprint: &str, target_message_id: &str) {
        let Some(key) = self.history_key else { return };
        if self.archive_root_key.is_none() {
            return;
        }
        let Some(conn) = &self.db else { return };
        // A disappearing row never reached the server archive (see `archive_message_exp`); its edit or expiry must not upload it now.
        // Scoped to this chat: message ids are unique only per conversation.
        let disappearing = match group_id {
            Some(gid) => conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND group_id = ?2 AND expire_secs IS NOT NULL",
                params![target_message_id, gid],
                |_| Ok(()),
            ),
            None => conn.query_row(
                "SELECT 1 FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL AND expire_secs IS NOT NULL",
                params![target_message_id, peer_device_fingerprint],
                |_| Ok(()),
            ),
        };
        if disappearing.is_ok() {
            return;
        }

        let row: Option<(Vec<u8>, Vec<u8>, String, Option<i64>, Option<String>, i64, i64, Option<String>, Option<String>, Option<String>)> =
            match group_id {
                Some(gid) => conn.query_row(
                    "SELECT encrypted_blob, nonce, direction, sent_at_ms, sender_identity_id, is_edited, is_deleted, \
                            reply_to_message_id, reply_to_preview, reply_to_sender_identity_id \
                     FROM messages WHERE message_id = ?1 AND group_id = ?2",
                    params![target_message_id, gid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
                ),
                None => conn.query_row(
                    "SELECT encrypted_blob, nonce, direction, sent_at_ms, sender_identity_id, is_edited, is_deleted, \
                            reply_to_message_id, reply_to_preview, reply_to_sender_identity_id \
                     FROM messages WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
                    params![target_message_id, peer_device_fingerprint],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
                ),
            }
            .ok();
        let Some((blob, nonce_bytes, direction, sent_col, sender_identity_id, is_edited, is_deleted, r_id, r_prev, r_sender)) = row
        else {
            return;
        };

        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        let Ok(cipher) = ChaCha20Poly1305::new_from_slice(&key) else { return };
        if nonce_bytes.len() != 12 { return; } // `from_slice` panics
        let Ok(plaintext) = cipher.decrypt(Nonce::from_slice(&nonce_bytes), blob.as_slice()) else { return };

        let sent_at_ms = sent_col.unwrap_or(0).max(0) as u64;
        let archived = ArchivedMessage {
            direction,
            text: String::from_utf8_lossy(&plaintext).to_string(),
            timestamp: current_time_ms(),
            sent_at_ms,
            status: None,
            sender_identity_id,
            message_id: Some(target_message_id.to_string()),
            reply_to_message_id: r_id,
            reply_to_preview: r_prev,
            reply_to_sender_identity_id: r_sender,
            is_deleted: is_deleted != 0,
            is_edited: is_edited != 0,
            via_sync: false,
            // See `ArchivedMessage.reactions` / `seen_by`. An edit re-archives this row, so both are read fresh, so that reactions and seen info accumulated up to that
            // point are not lost.
            reactions: self.reactions_summary(target_message_id),
            seen_by: self.seen_by_json(target_message_id),
            relayed_by: group_id.and_then(|gid| self.group_row_relayed_by(gid, target_message_id)),
            mentions_me: false,
            expire_secs: None,
            expire_at_ms: None,
        };
        let Ok(cbor) = ciborium_bytes(&archived) else { return };

        let conv_key = match group_id {
            Some(gid) => Some(gid.to_string()),
            None => self.identity_id_for_device(peer_device_fingerprint),
        };
        if let Some(conv_key) = conv_key {
            self.queue_archive_record(&conv_key, target_message_id, sent_at_ms, cbor);
        }
    }

    /// Soft-deletes the archived copy of `target_message_id` (see
    /// `apply_edit_to_archive` — same scoping rationale).
    pub(crate) fn apply_delete_to_archive(&mut self, group_id: Option<&str>, peer_device_fingerprint: &str, target_message_id: &str) {
        let conn = match &self.db {
            Some(c) => c,
            None => return,
        };
        // The text goes too. Only the flag was set: the ciphertext stayed in
        // the row and was uploaded again, in full, to the server archive.
        if let Some((blob, nonce)) = self.history_key.and_then(|k| seal_with(&k, b"")) {
            let _ = match group_id {
                Some(gid) => conn.execute(
                    "UPDATE messages SET encrypted_blob = ?1, nonce = ?2, reply_to_preview = NULL WHERE message_id = ?3 AND group_id = ?4",
                    params![blob, nonce.to_vec(), target_message_id, gid],
                ),
                None => conn.execute(
                    "UPDATE messages SET encrypted_blob = ?1, nonce = ?2, reply_to_preview = NULL WHERE message_id = ?3 AND peer_device_fingerprint = ?4 AND group_id IS NULL",
                    params![blob, nonce.to_vec(), target_message_id, peer_device_fingerprint],
                ),
            };
        }
        match group_id {
            Some(gid) => {
                let _ = conn.execute(
                    "UPDATE messages SET is_deleted = 1 WHERE message_id = ?1 AND group_id = ?2",
                    params![target_message_id, gid],
                );
            }
            None => {
                let _ = conn.execute(
                    "UPDATE messages SET is_deleted = 1 WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
                    params![target_message_id, peer_device_fingerprint],
                );
            }
        }
        // Replies that quote it kept its text in `reply_to_preview`, here and in their archived copies.
        // In this chat only: the id is the peer's choice. In 1:1 the match is also limited to that peer, so a same-id message elsewhere is not touched.
        let quoting: Vec<(String, String)> = conn
            .prepare("SELECT message_id, peer_device_fingerprint FROM messages WHERE reply_to_message_id = ?1 AND group_id IS ?2 AND (?2 IS NOT NULL OR peer_device_fingerprint = ?3) AND reply_to_preview IS NOT NULL AND message_id IS NOT NULL")
            .and_then(|mut st| st.query_map(params![target_message_id, group_id, peer_device_fingerprint], |r| Ok((r.get(0)?, r.get(1)?))).map(|rows| rows.flatten().collect()))
            .unwrap_or_default();
        let _ = conn.execute("UPDATE messages SET reply_to_preview = NULL WHERE reply_to_message_id = ?1 AND group_id IS ?2 AND (?2 IS NOT NULL OR peer_device_fingerprint = ?3)", params![target_message_id, group_id, peer_device_fingerprint]);
        // A file row is under the device that sent it, not the chat key: any
        // device of the same identity.
        let _ = conn.execute(
            "UPDATE files SET reply_to_preview = NULL WHERE reply_to_message_id = ?1 AND group_id IS ?2
             AND (?2 IS NOT NULL OR peer_device_fingerprint = ?3 OR peer_device_fingerprint IN (
                 SELECT device_fingerprint FROM remote_devices WHERE identity_id =
                     (SELECT identity_id FROM remote_devices WHERE device_fingerprint = ?3)))",
            params![target_message_id, group_id, peer_device_fingerprint],
        );
        // See the same hook in `apply_edit_to_archive`. A deleted message's copy on the server must be tombstoned too, or it would come back on a new device.
        self.requeue_archive_row(group_id, peer_device_fingerprint, target_message_id);
        for (message_id, fp) in quoting {
            self.requeue_archive_row(group_id, &fp, &message_id);
        }
    }

    /// The stored text, deleted and edited marks of a group row (decrypted). None: no row, no key, or it does not open.
    pub(crate) fn group_row_text(&self, group_id: &str, message_id: &str) -> Option<(String, bool, bool)> {
        let key = self.history_key?;
        let (blob, nonce, deleted, edited): (Vec<u8>, Vec<u8>, bool, bool) = self.db.as_ref()?.query_row(
            "SELECT encrypted_blob, nonce, is_deleted, is_edited FROM messages WHERE message_id = ?1 AND group_id = ?2",
            params![message_id, group_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).ok()?;
        if nonce.len() != 12 {
            return None;
        }
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        let cipher = ChaCha20Poly1305::new_from_slice(&key).ok()?;
        let plain = cipher.decrypt(Nonce::from_slice(&nonce), blob.as_slice()).ok()?;
        Some((String::from_utf8(plain).ok()?, deleted, edited))
    }

    /// A row just restored from the server archive takes the record's deleted/edited marks. The text is already the record's (empty for a
    /// tombstone), so nothing is re-encrypted or uploaded again.
    pub(crate) fn mark_restored_flags(&self, group_id: Option<&str>, chat_key: &str, message_id: &str, deleted: bool, edited: bool) {
        if !deleted && !edited {
            return;
        }
        let Some(conn) = &self.db else { return };
        let _ = conn.execute(
            "UPDATE messages SET is_deleted = MAX(is_deleted, ?1), is_edited = MAX(is_edited, ?2)
             WHERE message_id = ?3 AND group_id IS ?4 AND (?4 IS NOT NULL OR peer_device_fingerprint = ?5)",
            params![deleted as i64, edited as i64, message_id, group_id, chat_key],
        );
    }

    /// When a history-sync row is archived FRESH (this device had no copy of it; see the same pattern at the `apply_delete_to_archive` call sites), the responder's
    /// `is_edited` flag is also set here if it is set on the responder side. Unlike `apply_edit_to_archive`, it does NOT re-encrypt the text. The fresh archive write
    /// already stored `SyncedMessage.text` (the responder's CURRENT, edited content). The flag is only set here, so that it does not go missing.
    pub(crate) fn mark_synced_message_edited(&mut self, group_id: Option<&str>, peer_device_fingerprint: &str, target_message_id: &str) {
        let conn = match &self.db {
            Some(c) => c,
            None => return,
        };
        match group_id {
            Some(gid) => {
                let _ = conn.execute(
                    "UPDATE messages SET is_edited = 1 WHERE message_id = ?1 AND group_id = ?2",
                    params![target_message_id, gid],
                );
            }
            None => {
                let _ = conn.execute(
                    "UPDATE messages SET is_edited = 1 WHERE message_id = ?1 AND peer_device_fingerprint = ?2 AND group_id IS NULL",
                    params![target_message_id, peer_device_fingerprint],
                );
            }
        }
    }

    /// Decrypts and returns the message history with a contact (the newest `limit` messages, oldest first). Returns an empty list if `history_key` is missing.
    pub(crate) fn load_message_history(&self, peer_device_fingerprint: &str, limit: u32, before_timestamp: Option<i64>) -> Vec<ArchivedMessage> {
        self.load_message_history_opt(peer_device_fingerprint, limit, before_timestamp, true)
    }

    /// `with_marks: false` skips the reactions and seen-by lookups (two
    /// queries per row): the history-sync answer does not send them.
    pub(crate) fn load_message_history_opt(&self, peer_device_fingerprint: &str, limit: u32, before_timestamp: Option<i64>, with_marks: bool) -> Vec<ArchivedMessage> {
        self.load_message_history_q(peer_device_fingerprint, limit, before_timestamp, None, with_marks, false)
    }

    /// only rows archived after `after_timestamp` (the newest one the
    /// UI holds), newest `limit` of them.
    pub(crate) fn load_message_history_since(&self, peer_device_fingerprint: &str, after_timestamp: i64, limit: u32) -> Vec<ArchivedMessage> {
        self.load_message_history_q(peer_device_fingerprint, limit, None, Some(after_timestamp), true, false)
    }

    /// `sent_clock`: the cursors compare send time (falling back to arrival)
    /// instead of arrival; see `load_history_fetch_page`.
    pub(crate) fn load_message_history_q(&self, peer_device_fingerprint: &str, limit: u32, before_timestamp: Option<i64>, after_timestamp: Option<i64>, with_marks: bool, sent_clock: bool) -> Vec<ArchivedMessage> {
        let key = match &self.history_key {
            Some(k) => *k,
            None => return Vec::new(),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return Vec::new(),
        };

        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        let cipher = match ChaCha20Poly1305::new_from_slice(&key) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        // `before_timestamp`: see `request_older_history`. If set, it is infinite-scroll paging (messages older than this timestamp). If `None`, the current behaviour
        // applies (the newest `limit` messages).
        //
        // The cursor is a timestamp only, and a history sync archives a whole batch within one millisecond. A plain `LIMIT` that cut through such a batch lost the rest of
        // it, because the next page asks for `timestamp < boundary`. So the page runs to the end of the millisecond of its `limit`-th row (the subquery), and can be a few
        // rows longer than `limit`.
        // ponytail: the page size is not exact. A (timestamp, id) cursor through JNI and both UIs is the upgrade if that ever matters.
        if limit == 0 {
            return Vec::new();
        }
        let t = if sent_clock { "COALESCE(NULLIF(sent_at_ms,0), timestamp)" } else { "timestamp" };
        let e = expiry_filter(with_marks);
        let mut stmt = match conn.prepare(&format!(
            "SELECT direction, encrypted_blob, nonce, timestamp, message_id, status, reply_to_message_id, reply_to_preview, is_deleted, is_edited, COALESCE(NULLIF(sent_at_ms,0), timestamp), via_sync, expire_secs, expire_at_ms FROM messages
             WHERE peer_device_fingerprint = ?1 AND {t} < ?3 AND {t} > ?4 {e}
               AND {t} >= COALESCE((SELECT {t} FROM messages
                    WHERE peer_device_fingerprint = ?1 AND {t} < ?3 AND {t} > ?4 {e}
                    ORDER BY {t} DESC, id DESC LIMIT 1 OFFSET ?2 - 1), 0)
             ORDER BY {t} DESC, id DESC"
        )) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map(params![peer_device_fingerprint, limit, before_timestamp.unwrap_or(i64::MAX), after_timestamp.unwrap_or(i64::MIN)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, Option<u32>>(12)?,
                row.get::<_, Option<i64>>(13)?,
            ))
        });

        let mut results = Vec::new();
        let (mut page_budget, mut page_cut) = (PAGE_MAX_BYTES, None);
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                let (direction, encrypted_blob, nonce_bytes, timestamp, message_id, status, reply_to_message_id, reply_to_preview, is_deleted, is_edited, eff_sent, via_sync, expire_secs, expire_at_ms) = row;
                // bounded in bytes, not rows only (500 texts near 1 MiB
                // each went into one JNI string); never mid-millisecond.
                if page_bytes_full(&mut page_budget, &mut page_cut, if sent_clock { eff_sent } else { timestamp }, encrypted_blob.len()) {
                    break;
                }
                if nonce_bytes.len() != 12 {
                    continue;
                }
                let nonce = Nonce::from_slice(&nonce_bytes);
                if let Ok(plaintext) = cipher.decrypt(nonce, encrypted_blob.as_slice()) {
                    if let Ok(text) = String::from_utf8(plaintext) {
                        // Compute the digests first: `message_id` is MOVED inside the push.
                        let reactions_for_row = if with_marks { self.reactions_summary(message_id.as_deref().unwrap_or("")) } else { String::new() };
                        // See `ArchivedMessage.seen_by`. Same pattern as `reactions`: read fresh HERE (from the persistent `message_seen` table), not from the live event.
                        let seen_by_for_row = if with_marks { self.seen_by_json(message_id.as_deref().unwrap_or("")) } else { String::new() };
                        results.push(ArchivedMessage {
                            direction,
                            text,
                            timestamp: timestamp as u64,
                            sent_at_ms: eff_sent as u64,
                            status,
                            sender_identity_id: None,
                            message_id,
                            reply_to_message_id,
                            reply_to_preview,
                            reply_to_sender_identity_id: None,
                            is_deleted: is_deleted != 0,
                            is_edited: is_edited != 0,
                            via_sync: via_sync != 0,
                            reactions: reactions_for_row,
                            seen_by: seen_by_for_row,
                            relayed_by: None,
                            mentions_me: false,
                            expire_secs,
                            expire_at_ms: expire_at_ms.map(|v| v.max(0) as u64),
                        });
                    }
                }
            }
        }
        results.reverse(); // the query runs newest first; callers get oldest first
        results
    }

    /// The timestamp of the newest message ARCHIVED locally for this peer (`None` if the archive is empty or there is no DB). Used while processing a
    /// `HistorySyncResponse`, to avoid archiving AGAIN the messages we already have (see the receive_message note). Otherwise the same rows would be duplicated on every
    /// chat open (sync is always attempted). Does not need `history_key`: only the timestamp is read, the encrypted content is not decrypted.
    pub(crate) fn latest_archived_timestamp(&self, peer_device_fingerprint: &str) -> Option<i64> {
        let conn = self.db.as_ref()?;
        conn.query_row(
            "SELECT MAX(timestamp) FROM messages WHERE peer_device_fingerprint = ?1",
            params![peer_device_fingerprint],
            |row| row.get::<_, Option<i64>>(0),
        ).ok().flatten()
    }

    /// Decrypts and returns a group's message history: the group counterpart of `load_message_history`, filtering by `group_id` (see the `archive_group_message` note).
    pub(crate) fn load_group_message_history(&self, group_id: &str, limit: u32, before_timestamp: Option<i64>) -> Vec<ArchivedMessage> {
        self.load_group_message_history_opt(group_id, limit, before_timestamp, true)
    }

    /// `with_marks: false` skips the reactions and seen-by lookups (two
    /// queries per row): the history-sync answer does not send them.
    pub(crate) fn load_group_message_history_opt(&self, group_id: &str, limit: u32, before_timestamp: Option<i64>, with_marks: bool) -> Vec<ArchivedMessage> {
        self.load_group_message_history_q(group_id, limit, before_timestamp, None, with_marks, false)
    }

    /// group twin of `load_message_history_since`.
    pub(crate) fn load_group_message_history_since(&self, group_id: &str, after_timestamp: i64, limit: u32) -> Vec<ArchivedMessage> {
        self.load_group_message_history_q(group_id, limit, None, Some(after_timestamp), true, false)
    }

    /// The rows of a `HistorySyncResponse` we keep, before any is written.
    /// In 1:1 only the peer's own ("sent") rows. A reply to the user's
    /// "Fetch older history" press, known by OUR request's window (never the
    /// response's word), keeps only rows sent inside that window and is the
    /// only one that may bring back rows below the history floor: any other
    /// reply (the chat-open sync) drops what the user cleared, pruned or
    /// deleted with the contact. For a press returns its window
    /// `(before, after)` and the oldest row inside it before the 1:1
    /// direction cut (where a follow-up page continues).
    pub(crate) fn filter_history_reply(&self, request_id: &str, group_id: Option<&str>, sender_identity_id: &str, messages: &mut Vec<SyncedMessage>) -> Option<((i64, i64), Option<i64>)> {
        let window = self.outstanding_history_requests.get(request_id).and_then(|e| e.3);
        // Same clock as `prune_chat_before`.
        let sent_at = |m: &SyncedMessage| (if m.sent_at_ms != 0 { m.sent_at_ms } else { m.timestamp }) as i64;
        let mut oldest = None;
        let floor = match window {
            Some((before, after)) => {
                messages.retain(|m| (after..before).contains(&sent_at(m)));
                oldest = messages.iter().map(sent_at).min();
                0
            }
            None => self.history_floor(group_id.unwrap_or(sender_identity_id)) as i64,
        };
        messages.retain(|m| (group_id.is_some() || m.direction == "sent") && sent_at(m) >= floor);
        window.map(|w| (w, oldest))
    }

    /// `held_tag`s and send times of the rows of a chat (`group_id`, else the
    /// 1:1 chat under `chat_key`) sent in `[after, before)`, newest first, at
    /// most `cap`. Index range on `idx_messages_*_sent`, no decryption.
    /// A relayed group row (`relayed_by`) does not count as held: its author's answer sends it again and verifies it
    /// (the held-row branch of `HistorySyncResponse`).
    pub(crate) fn held_tags(&self, chat_key: &str, group_id: Option<&str>, before: i64, after: i64, cap: usize) -> Vec<(u64, i64)> {
        let Some(conn) = &self.db else { return Vec::new() };
        let (cond, key) = match group_id {
            Some(g) => ("group_id = ?1 AND relayed_by IS NULL", g),
            None => ("peer_device_fingerprint = ?1 AND group_id IS NULL", chat_key),
        };
        let t = "COALESCE(NULLIF(sent_at_ms,0), timestamp)";
        conn.prepare(&format!(
            "SELECT message_id, {t} FROM messages WHERE {cond} AND message_id IS NOT NULL AND {t} < ?2 AND {t} >= ?3
             ORDER BY {t} DESC, id DESC LIMIT ?4"
        ))
        .and_then(|mut st| st.query_map(params![key, before, after, cap.min(i64::MAX as usize) as i64], |r| {
            Ok((held_tag(&r.get::<_, String>(0)?), r.get::<_, i64>(1)?))
        }).map(|it| it.flatten().collect()))
        .unwrap_or_default()
    }

    /// The peer windows of one "Fetch older history" press whose month is
    /// `[after, cursor)`: that month AND everything after it up to now, so a
    /// gap newer than the oldest local row (missed while offline) is filled
    /// too. Each window carries the tags of the rows already here, and the
    /// peer sends only the others. Over `HISTORY_FETCH_HELD_MAX` held rows the
    /// span is split: the newest held rows with the span from the oldest of
    /// them to now, and the month on its own (its tags capped, a few held
    /// rows may come again and dedup by id).
    /// ponytail: with more held rows than the cap, the span between the month
    /// and the newest held rows is not checked for gaps. Send several capped
    /// spans if that matters.
    pub(crate) fn press_windows(&self, chat_key: &str, group_id: Option<&str>, cursor: i64, after: i64) -> Vec<(i64, i64, Vec<u64>)> {
        let cap = HISTORY_FETCH_HELD_MAX;
        let held = self.held_tags(chat_key, group_id, i64::MAX, after, cap + 1);
        let tags = |v: &[(u64, i64)]| v.iter().map(|(t, _)| *t).collect::<Vec<u64>>();
        if held.len() <= cap {
            return vec![(i64::MAX, after, tags(&held[..]))];
        }
        let from = held[cap - 1].1;
        let month = self.held_tags(chat_key, group_id, cursor, after, cap);
        vec![(i64::MAX, from, tags(&held[..cap])), (cursor, after, tags(&month[..]))]
    }

    /// One page of a press answer (the `HistorySyncRequest` arm): the newest
    /// `limit` rows sent in `[after, before)` whose `held_tag` is not in
    /// `have` (sorted), oldest first, without marks. The ids are scanned first
    /// (no decryption, at most `have.len() + limit + 1` rows), then only the
    /// span down to the last row kept is loaded. `cut`: rows of the window
    /// may remain below the page.
    /// ponytail: the loaded span also decrypts the held rows inside it (at
    /// most the scan length). Load by row id if that ever shows up.
    pub(crate) fn load_history_gap_page(&self, chat_key: &str, group_id: Option<&str>, limit: u32, before: i64, after: i64, have: &[u64]) -> (Vec<ArchivedMessage>, bool) {
        let Some(conn) = &self.db else { return (Vec::new(), false) };
        if limit == 0 || before <= after { return (Vec::new(), false) }
        let (cond, key) = match group_id {
            Some(g) => ("group_id = ?1", g),
            None => ("peer_device_fingerprint = ?1 AND group_id IS NULL", chat_key),
        };
        let t = "COALESCE(NULLIF(sent_at_ms,0), timestamp)";
        // Same rows as the loader below (`expiry_filter(false)`): no disappearing rows.
        let scan_cap = have.len() + limit as usize + 1;
        let rows: Vec<(Option<String>, i64)> = conn.prepare(&format!(
            "SELECT message_id, {t} FROM messages WHERE {cond} AND expire_secs IS NULL AND {t} < ?2 AND {t} >= ?3
             ORDER BY {t} DESC, id DESC LIMIT ?4"
        ))
        .and_then(|mut st| st.query_map(params![key, before, after, scan_cap as i64], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))
            .map(|it| it.flatten().collect()))
        .unwrap_or_default();
        let missing = |id: Option<&str>| id.is_some_and(|id| have.binary_search(&held_tag(id)).is_err());
        let mut misses = 0u32;
        let mut scanned = rows.len();
        let mut lo = after;
        let mut cut = rows.len() >= scan_cap;
        if cut {
            lo = rows.last().map_or(after, |r| r.1);
        }
        for (i, (mid, at)) in rows.iter().enumerate() {
            if !missing(mid.as_deref()) { continue; }
            misses += 1;
            if misses >= limit {
                (lo, scanned, cut) = (*at, i + 1, true);
                break;
            }
        }
        if misses == 0 { return (Vec::new(), cut) }
        let mut page = self.load_history_fetch_page(chat_key, group_id, scanned as u32, before, lo);
        page.retain(|m| missing(m.message_id.as_deref()));
        (page, cut)
    }

    /// One "Fetch older history" page of a chat (`group_id`, else the 1:1
    /// chat under `peer_device_fingerprint`): the newest `limit` rows sent in
    /// `[after, before)`, oldest first, without marks.
    pub(crate) fn load_history_fetch_page(&self, peer_device_fingerprint: &str, group_id: Option<&str>, limit: u32, before: i64, after: i64) -> Vec<ArchivedMessage> {
        // `after_timestamp` of the queries is exclusive.
        let after = Some(after.saturating_sub(1));
        match group_id {
            Some(g) => self.load_group_message_history_q(g, limit, Some(before), after, false, true),
            None => self.load_message_history_q(peer_device_fingerprint, limit, Some(before), after, false, true),
        }
    }

    /// the chat list's previews under one lock: per contact (key: identity id) and per group, the newest message and newest attachment.
    pub(crate) fn chat_list_previews(&self) -> serde_json::Value {
        // The chat orders by sent time, so the preview must too. SQL picks the row (no decryption), and only its arrival millisecond is loaded.
        // ponytail: rows sharing that millisecond (a history-sync batch) are all decrypted. A (timestamp, id) cursor is the upgrade if that matters.
        fn newest_sent(rows: Vec<ArchivedMessage>) -> Option<ArchivedMessage> {
            rows.into_iter().max_by_key(|m| if m.sent_at_ms > 0 { m.sent_at_ms } else { m.timestamp })
        }
        let preview_arrival = |column: &str, id: &str| -> Option<i64> {
            self.db.as_ref()?.query_row(
                &format!("SELECT timestamp FROM messages WHERE {column} = ?1
                          ORDER BY COALESCE(NULLIF(sent_at_ms,0), timestamp) DESC, timestamp DESC, id DESC LIMIT 1"),
                params![id], |r| r.get(0),
            ).ok()
        };
        let my_id = self.my_identity_id();
        let mut contacts = serde_json::Map::new();
        for c in self.contacts.values() {
            if my_id.as_deref() == Some(c.trusted_identity_id.as_str()) { continue; }
            let Some(fp) = self.canonical_device_for_identity(&c.trusted_identity_id) else { continue };
            contacts.insert(c.trusted_identity_id.clone(), serde_json::json!({
                "peer": fp,
                "message": preview_arrival("peer_device_fingerprint", &fp)
                    .and_then(|t| newest_sent(self.load_message_history_opt(&fp, 1, Some(t + 1), false))),
                // Limit 1: the rows come oldest first, so `next()` of 500 was the oldest.
                "attachment": self.list_attachments_opt(&fp, false, None, 1).into_iter().next(),
            }));
        }
        let mut groups = serde_json::Map::new();
        for gid in self.groups.keys() {
            groups.insert(gid.clone(), serde_json::json!({
                "message": preview_arrival("group_id", gid)
                    .and_then(|t| newest_sent(self.load_group_message_history_opt(gid, 1, Some(t + 1), false))),
                "attachment": self.list_group_attachments_opt(gid, false, None, 1).into_iter().next(),
            }));
        }
        let saved = serde_json::json!({
            "message": preview_arrival("peer_device_fingerprint", SAVED_CHAT)
                .and_then(|t| newest_sent(self.load_message_history_opt(SAVED_CHAT, 1, Some(t + 1), false))),
            "attachment": self.list_attachments_opt(SAVED_CHAT, false, None, 1).into_iter().next(),
        });
        serde_json::json!({ "contacts": contacts, "groups": groups, "saved": saved })
    }

    pub(crate) fn load_group_message_history_q(&self, group_id: &str, limit: u32, before_timestamp: Option<i64>, after_timestamp: Option<i64>, with_marks: bool, sent_clock: bool) -> Vec<ArchivedMessage> {
        let key = match &self.history_key {
            Some(k) => *k,
            None => return Vec::new(),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return Vec::new(),
        };

        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        let cipher = match ChaCha20Poly1305::new_from_slice(&key) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        // See the same `before_timestamp` note in `load_message_history`.
        if limit == 0 {
            return Vec::new();
        }
        let t = if sent_clock { "COALESCE(NULLIF(sent_at_ms,0), timestamp)" } else { "timestamp" };
        let e = expiry_filter(with_marks);
        // Display path (`with_marks`): an unverified relayed row
        // (`relayed_by` set) is quarantined — not shown as an ordinary group
        // message until the author's own copy arrives and clears the marker
        // (`verify_group_row`). Internal answers (`with_marks` false) keep
        // relaying rows so history can still converge and be verified.
        let r = if with_marks { " AND relayed_by IS NULL" } else { "" };
        let mut stmt = match conn.prepare(&format!(
            "SELECT direction, encrypted_blob, nonce, timestamp, message_id, sender_identity_id, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, is_deleted, is_edited, COALESCE(NULLIF(sent_at_ms,0), timestamp), mentions_me, status, expire_secs, expire_at_ms, relayed_by FROM messages
             WHERE group_id = ?1 AND {t} < ?3 AND {t} > ?4 {e}{r}
               AND {t} >= COALESCE((SELECT {t} FROM messages
                    WHERE group_id = ?1 AND {t} < ?3 AND {t} > ?4 {e}{r}
                    ORDER BY {t} DESC, id DESC LIMIT 1 OFFSET ?2 - 1), 0)
             ORDER BY {t} DESC, id DESC"
        )) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map(params![group_id, limit, before_timestamp.unwrap_or(i64::MAX), after_timestamp.unwrap_or(i64::MIN)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, i64>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, Option<u32>>(14)?,
                row.get::<_, Option<i64>>(15)?,
                row.get::<_, Option<String>>(16)?,
            ))
        });

        let mut results = Vec::new();
        let (mut page_budget, mut page_cut) = (PAGE_MAX_BYTES, None);
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                let (direction, encrypted_blob, nonce_bytes, timestamp, message_id, sender_identity_id, reply_to_message_id, reply_to_preview, reply_to_sender_identity_id, is_deleted, is_edited, eff_sent, mentions_me, row_status, expire_secs, expire_at_ms, relayed_by) = row;
                // bounded in bytes, not rows only (500 texts near 1 MiB
                // each went into one JNI string); never mid-millisecond.
                if page_bytes_full(&mut page_budget, &mut page_cut, if sent_clock { eff_sent } else { timestamp }, encrypted_blob.len()) {
                    break;
                }
                if nonce_bytes.len() != 12 {
                    continue;
                }
                let nonce = Nonce::from_slice(&nonce_bytes);
                if let Ok(plaintext) = cipher.decrypt(nonce, encrypted_blob.as_slice()) {
                    if let Ok(text) = String::from_utf8(plaintext) {
                        // Compute the digests first: `message_id` is MOVED inside the push.
                        let reactions_for_row = if with_marks { self.reactions_summary(message_id.as_deref().unwrap_or("")) } else { String::new() };
                        // See `ArchivedMessage.seen_by`. Especially important for GROUPS: the multi-member "who saw it" list
                        // is read fresh here, from the persistent `message_seen` table.
                        let seen_by_for_row = if with_marks { self.seen_by_json(message_id.as_deref().unwrap_or("")) } else { String::new() };
                        results.push(ArchivedMessage {
                            direction,
                            text,
                            timestamp: timestamp as u64,
                            sent_at_ms: eff_sent as u64,
                            // The row's own status (delivered, error), not always "sent".
                            status: Some(row_status.unwrap_or_else(|| "sent".to_string())),
                            sender_identity_id,
                            message_id,
                            reply_to_message_id,
                            reply_to_preview,
                            reply_to_sender_identity_id,
                            is_deleted: is_deleted != 0,
                            is_edited: is_edited != 0,
                            via_sync: false,
                            reactions: reactions_for_row,
                            seen_by: seen_by_for_row,
                            relayed_by,
                            mentions_me: mentions_me != 0,
                            expire_secs,
                            expire_at_ms: expire_at_ms.map(|v| v.max(0) as u64),
                        });
                    }
                }
            }
        }
        results.reverse(); // the query runs newest first; callers get oldest first
        results
    }

    /// Every change of `message_status` is also written to the archived row. The next `load_message_history` then returns the real state, even after an app restart. If the row is not archived yet (for example `history_key` was not loaded), the UPDATE affects 0 rows. That is harmless: a later archive write stores the current state.
    pub(crate) fn set_message_status(&mut self, message_id: &str, status: MessageSendStatus) {
        // The map is read once, right after the send (`send_message_content_inner`). The row in `messages` is the record.
        // ponytail: a crude bound. Drop the map and return the status from the publish call instead.
        if self.message_status.len() >= 10_000 {
            self.message_status.clear();
        }
        self.message_status.insert(message_id.to_string(), status);
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                // Only our own rows carry a send status. The ids are the sender's choice, and a received row may share one.
                // See 'delivered' is final. A late copy's publish or failure must not turn it back into sent or error.
                "UPDATE messages SET status = ?1 WHERE message_id = ?2 AND direction = 'sent' AND status != 'delivered'",
                params![status.as_str(), message_id],
            );
            // My 1:1 file offer goes out under its file id (`finish_outgoing_file`): its bubble keeps the status across a reload.
            let _ = conn.execute(
                "UPDATE files SET send_status = ?1 WHERE file_id = ?2 AND direction = 'sent' AND COALESCE(send_status, '') != 'delivered'",
                params![status.as_str(), message_id],
            );
        }
    }

    // ---------------------------------------------------------------
    // Skipped-message-key persistence (Double Ratchet out-of-order message support). See the `skipped_keys` field docs in ratchet.rs.
    // ---------------------------------------------------------------

    /// Encrypts a skipped key (the key for a message number skipped in a device-pair session) with the key loaded from the Keystore, and writes it to the DB. Called when
    /// the "Greater" branch of `ratchet.rs decrypt` produces a new skipped key. If the key is not loaded (Kotlin has not called `setSkippedKeyEncryptionKey` yet), it is
    /// silently skipped. In that case the skipped key stays in memory only.
    pub(crate) fn persist_skipped_key(&self, peer_device_fingerprint: &str, message_number: u32, key: &[u8; 32]) -> Result<(), String> {
        let enc_key = match &self.skipped_key_encryption_key {
            Some(k) => *k,
            None => return Ok(()),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return Ok(()),
        };

        let (encrypted, nonce_bytes) = seal_with(&enc_key, key.as_slice()).ok_or("Skipped-key encryption failed")?;

        conn.execute(
            "INSERT OR REPLACE INTO skipped_message_keys (peer_device_fingerprint, message_number, encrypted_key, nonce, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![peer_device_fingerprint, message_number, encrypted, nonce_bytes.to_vec(), current_time_ms() as i64],
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Deleted from the DB when a skipped key is used (once the message is decrypted), since it is no longer needed. The Double Ratchet's single-use message key principle
    /// applies to the on-disk copy too.
    pub(crate) fn delete_persisted_skipped_key(&self, peer_device_fingerprint: &str, message_number: u32) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM skipped_message_keys WHERE peer_device_fingerprint = ?1 AND message_number = ?2",
                params![peer_device_fingerprint, message_number],
            );
        }
    }

    /// Decrypts and returns the (not yet used) skipped keys stored in the DB for a device-pair session. Called by `load_ratchet_states_from_db`. The returned map is assigned
    /// to the restored `DeviceRatchetState.skipped_keys` field.
    pub(crate) fn load_skipped_keys_from_db(&self, peer_device_fingerprint: &str) -> HashMap<u32, [u8; 32]> {
        let enc_key = match &self.skipped_key_encryption_key {
            Some(k) => *k,
            None => return HashMap::new(),
        };
        let conn = match &self.db {
            Some(c) => c,
            None => return HashMap::new(),
        };

        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};

        let cipher = match ChaCha20Poly1305::new_from_slice(&enc_key) {
            Ok(c) => c,
            Err(_) => return HashMap::new(),
        };

        // a key older than the old-chain limit is dropped, not loaded.
        let cutoff = current_time_ms().saturating_sub(ratchet::OLD_RECV_MAX_AGE_MS) as i64;
        let _ = conn.execute(
            "DELETE FROM skipped_message_keys WHERE peer_device_fingerprint = ?1 AND created_at < ?2",
            params![peer_device_fingerprint, cutoff],
        );
        let mut stmt = match conn.prepare(
            "SELECT message_number, encrypted_key, nonce FROM skipped_message_keys WHERE peer_device_fingerprint = ?1"
        ) {
            Ok(s) => s,
            Err(_) => return HashMap::new(),
        };

        let rows = stmt.query_map(params![peer_device_fingerprint], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?))
        });

        let mut results = HashMap::new();
        if let Ok(rows) = rows {
            for row in rows.flatten() {
                let (message_number, encrypted_key, nonce_bytes) = row;
                if nonce_bytes.len() != 12 {
                    continue;
                }
                let nonce = Nonce::from_slice(&nonce_bytes);
                if let Ok(plaintext) = cipher.decrypt(nonce, encrypted_key.as_slice()) {
                    if let Ok(key_bytes) = <[u8; 32]>::try_from(plaintext.as_slice()) {
                        results.insert(message_number, key_bytes);
                    }
                }
            }
        }
        results
    }

    /// Deletes ALL skipped keys stored on disk for a device pair. When a rotation happens (`perform_dh_ratchet`/`apply_rotation`, see ratchet.rs), the skipped keys of the
    /// old chain are meaningless, so they must be cleared from disk too, together with the in-memory `skipped_keys.clear()`.
    pub(crate) fn clear_persisted_skipped_keys(&self, peer_device_fingerprint: &str) {
        if let Some(conn) = &self.db {
            let _ = conn.execute(
                "DELETE FROM skipped_message_keys WHERE peer_device_fingerprint = ?1",
                params![peer_device_fingerprint],
            );
        }
    }
}

/// How long an opened view-once file stays when its viewer never reports the close (1 hour).
const VIEW_ONCE_OPEN_SECS: i64 = 3600;

/// `FileOffer.view_once` as kept: photos and videos only, never a sticker. A view-once file always disappears, with the unread cap as
/// its timer, so every rule of a disappearing file holds for it too (no server archive, no history answer, no copy out).
pub(crate) fn view_once_terms(view_once: bool, mime_type: &str, sticker: bool, expire_secs: Option<u32>) -> (bool, Option<u32>) {
    if view_once && !sticker && packet::view_once_kind(mime_type) {
        (true, Some(packet::DISAPPEAR_UNREAD_SECS))
    } else {
        (false, expire_secs)
    }
}

/// The first `expire_at_ms` of a disappearing row (local clock). My own message counts from now. A received one counts from when it is read
/// (`start_expiry`); until then it holds the unread cap (1 day, or its own timer when longer), so a message never opened does not stay.
pub(crate) fn first_expiry(direction: &str, secs: u32) -> i64 {
    let secs = if direction == "sent" { secs } else { secs.max(packet::DISAPPEAR_UNREAD_SECS) };
    current_time_ms() as i64 + secs as i64 * 1000
}

/// The history-query clause for disappearing rows. A gone row (expired, or its tombstone) is never shown. Without `with_marks` the
/// query feeds a history answer, a recovery copy or a chat preview: a disappearing row is left out of those entirely.
fn expiry_filter(with_marks: bool) -> String {
    if with_marks {
        format!("AND NOT (expire_secs IS NOT NULL AND (is_deleted = 1 OR expire_at_ms <= {}))", current_time_ms())
    } else {
        "AND expire_secs IS NULL".to_string()
    }
}

/// The tag of a message id in `HistorySyncRequest.have`: the first 8 bytes of
/// its SHA-256. A collision only means one row is not sent again.
pub(crate) fn held_tag(message_id: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(message_id.as_bytes());
    u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}
