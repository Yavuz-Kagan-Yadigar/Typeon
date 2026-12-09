//! Global search, jump-to-message paging, drafts, the per-chat outbox, and the device-link text code.

use super::*;

/// The chat key of "Saved messages" (my notes to myself). Used as `peer_device_fingerprint` in `messages`/`files`; never
/// a real fingerprint (not hex). Synced to my linked devices as a 1:1 echo whose conversation identity is my own.
pub const SAVED_CHAT: &str = "saved";

#[derive(Deserialize, Default)]
struct SearchFilters {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    has: Option<String>,
    #[serde(default, rename = "in")]
    in_chat: Option<String>,
    #[serde(default)]
    after_ms: Option<u64>,
    #[serde(default)]
    before_ms: Option<u64>,
}

/// Per-char lowercase, so char indexes stay aligned with the original text.
// ponytail: simple case folding (one char to one char); full Unicode folding if a script needs it.
fn fold(s: &str) -> Vec<char> {
    s.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
}

/// Char index of `needle` in `hay` (both folded); `Some(0)` for an empty needle.
fn find_folded(hay: &[char], needle: &[char]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Inline quote markers (`\u{2062}\u{2064} id \u{2063} preview \u{2064}\u{2062}`, util/Quote.kt) as "> preview",
/// so a snippet window never shows a cut marker or the quoted message id.
fn plain_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("\u{2062}\u{2064}") {
        let body = &rest[i + 6..];
        match (body.find('\u{2063}'), body.find("\u{2064}\u{2062}")) {
            (Some(sep), Some(end)) if sep < end => {
                out.push_str(&rest[..i]);
                out.push_str("> ");
                out.push_str(&body[sep + 3..end]);
                rest = &body[end + 6..];
            }
            _ => break,
        }
    }
    out.push_str(rest);
    out
}

/// About 80 chars of `text` around char index `at`.
fn snippet(text: &str, at: usize, len: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let start = at.saturating_sub(30).min(chars.len());
    let end = (start + 80).max(at + len).min(chars.len());
    let mut s: String = chars[start..end].iter().collect::<String>().replace('\n', " ");
    if start > 0 {
        s.insert(0, '…');
    }
    if end < chars.len() {
        s.push('…');
    }
    s
}

fn has_link(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("http://") || t.contains("https://") || t.contains("www.")
}

/// `image` | `video` | `voice` | `file` from a MIME type.
fn attachment_kind(mime: &str) -> &'static str {
    if mime.starts_with("image/") {
        "image"
    } else if mime.starts_with("video/") {
        "video"
    } else if mime.starts_with("audio/") {
        "voice"
    } else {
        "file"
    }
}

/// Text of a device link request for typing or pasting: Crockford base32 of the CBOR plus a 4-byte SHA-256 check, in groups
/// of 5 joined by `-`.
pub fn device_link_text(request_cbor: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut data = request_cbor.to_vec();
    data.extend_from_slice(&Sha256::digest(request_cbor)[..4]);
    let enc = base32::encode(base32::Alphabet::Crockford, &data);
    enc.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect::<Vec<_>>().join("-")
}

/// Inverse of `device_link_text`: spaces, dashes and case are ignored, I/L read as 1 and O as 0. Err on a bad character or
/// a failed check (a typo).
pub fn decode_device_link_text(text: &str) -> Result<Vec<u8>, String> {
    use sha2::{Digest, Sha256};
    let clean: String = text.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() { 'I' | 'L' => '1', 'O' => '0', c => c })
        .collect();
    let data = base32::decode(base32::Alphabet::Crockford, &clean).ok_or("Invalid characters in the code")?;
    if data.len() < 5 {
        return Err("Code too short".to_string());
    }
    let (body, check) = data.split_at(data.len() - 4);
    if Sha256::digest(body)[..4] != *check {
        return Err("Code mistyped (check failed)".to_string());
    }
    Ok(body.to_vec())
}

impl P2PCore {
    /// Search over 1:1, group and saved messages (texts, captions, file names). `filters_json`: `{"from","has","in","after_ms","before_ms"}`,
    /// every key optional. Newest first, at most `limit`. Deleted, scheduled, disappearing and view-once rows are never searched.
    // ponytail: decrypts every row in the time window until `limit` hits; an encrypted FTS index if this gets slow.
    pub(crate) fn search_messages(&self, query: &str, filters_json: &str, limit: usize) -> serde_json::Value {
        let empty = serde_json::json!([]);
        let f: SearchFilters = serde_json::from_str(filters_json).unwrap_or_default();
        let needle = fold(query.trim());
        if limit == 0 || (needle.is_empty() && f.from.is_none() && f.has.is_none() && f.in_chat.is_none()) {
            return empty;
        }
        let (Some(key), Some(conn)) = (self.history_key, self.db.as_ref()) else { return empty };
        let my_id = self.my_identity_id().unwrap_or_default();
        // `from`: "me", an identity id, or part of a contact's name.
        let from: Option<std::collections::HashSet<String>> = f.from.as_deref().map(|w| {
            if w == "me" {
                return [my_id.clone()].into();
            }
            let wl = w.to_lowercase();
            let mut set: std::collections::HashSet<String> = self.contacts.values()
                .filter(|c| c.display_name.to_lowercase().contains(&wl))
                .map(|c| c.trusted_identity_id.clone())
                .collect();
            set.insert(w.to_string());
            set
        });
        // `in`: a group id, "saved", an identity id or any device fingerprint of that identity.
        let in_identity = f.in_chat.as_deref().map(|c| self.known_remote_devices.get(c).map_or(c.to_string(), |d| d.identity_id.clone()));
        let in_ok = |group: Option<&str>, peer: &str| -> bool {
            let Some(c) = f.in_chat.as_deref() else { return true };
            match group {
                Some(g) => g == c,
                None => peer == c || self.known_remote_devices.get(peer).map_or(false, |d| Some(&d.identity_id) == in_identity.as_ref()),
            }
        };
        let (after, before) = (f.after_ms.unwrap_or(0).min(i64::MAX as u64) as i64, f.before_ms.unwrap_or(i64::MAX as u64).min(i64::MAX as u64) as i64);
        let has = f.has.as_deref();
        let sender_of = |group: Option<&str>, peer: &str, direction: &str, sender: Option<String>| -> String {
            if direction == "sent" {
                my_id.clone()
            } else if group.is_some() {
                sender.unwrap_or_default()
            } else {
                self.identity_id_for_device(peer).unwrap_or_else(|| peer.to_string())
            }
        };
        let kind_of = |group: Option<&str>, peer: &str| if group.is_some() { "group" } else if peer == SAVED_CHAT { "saved" } else { "direct" };
        let mut hits: Vec<(i64, serde_json::Value)> = Vec::new();

        // Texts. A `has` other than "link" asks for attachments only.
        if has.map_or(true, |h| h == "link") {
            if let Ok(mut st) = conn.prepare(
                "SELECT peer_device_fingerprint, group_id, direction, sender_identity_id, encrypted_blob, nonce, timestamp,
                        COALESCE(NULLIF(sent_at_ms,0), timestamp) AS eff, message_id FROM messages
                 WHERE is_deleted = 0 AND expire_secs IS NULL AND IFNULL(status, '') != 'scheduled' AND eff >= ?1 AND eff <= ?2
                 ORDER BY eff DESC, id DESC",
            ) {
                let rows = st.query_map(params![after, before], |r| Ok((
                    r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?,
                    r.get::<_, Vec<u8>>(4)?, r.get::<_, Vec<u8>>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?, r.get::<_, Option<String>>(8)?,
                )));
                for (peer, group, direction, sender, blob, nonce, ts, eff, mid) in rows.into_iter().flatten().flatten() {
                    if hits.len() >= limit {
                        break;
                    }
                    if !in_ok(group.as_deref(), &peer) {
                        continue;
                    }
                    let sender = sender_of(group.as_deref(), &peer, &direction, sender);
                    if from.as_ref().map_or(false, |s| !s.contains(&sender)) {
                        continue;
                    }
                    let Some(text) = open_with(&key, &blob, &nonce).and_then(|p| String::from_utf8(p).ok()) else { continue };
                    let text = plain_quotes(&text);
                    if has == Some("link") && !has_link(&text) {
                        continue;
                    }
                    let Some(at) = find_folded(&fold(&text), &needle) else { continue };
                    hits.push((eff, serde_json::json!({
                        "chat_kind": kind_of(group.as_deref(), &peer), "chat_id": group.clone().unwrap_or(peer),
                        "message_id": mid, "timestamp": ts, "sent_at_ms": eff, "sender_identity_id": sender,
                        "snippet": snippet(&text, at, needle.len()), "attachment_kind": null,
                    })));
                }
            }
        }
        // Attachments: caption first, then file name. Stickers are left out.
        let file_hits_from = hits.len();
        if let Ok(mut st) = conn.prepare(
            "SELECT file_id, peer_device_fingerprint, group_id, direction, sender_identity_id, file_name, mime_type, caption, created_at,
                    COALESCE(NULLIF(sent_at_ms,0), created_at) AS eff FROM files
             WHERE expire_secs IS NULL AND view_once = 0 AND sticker = 0 AND IFNULL(send_status, '') != 'scheduled' AND eff >= ?1 AND eff <= ?2
             ORDER BY eff DESC",
        ) {
            let rows = st.query_map(params![after, before], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?, r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)?, r.get::<_, i64>(9)?,
            )));
            for (fid, peer, group, direction, sender, name, mime, caption, ts, eff) in rows.into_iter().flatten().flatten() {
                if hits.len() - file_hits_from >= limit {
                    break;
                }
                let kind = attachment_kind(&mime);
                let caption = caption.unwrap_or_default();
                let kind_ok = match has {
                    None | Some("file") => true,
                    Some("link") => has_link(&caption),
                    Some(h) => h == kind,
                };
                if !kind_ok || !in_ok(group.as_deref(), &peer) {
                    continue;
                }
                let sender = sender_of(group.as_deref(), &peer, &direction, sender);
                if from.as_ref().map_or(false, |s| !s.contains(&sender)) {
                    continue;
                }
                let found = find_folded(&fold(&caption), &needle).map(|at| snippet(&caption, at, needle.len()))
                    .or_else(|| find_folded(&fold(&name), &needle).map(|at| snippet(&name, at, needle.len())));
                let Some(snip) = found else { continue };
                hits.push((eff, serde_json::json!({
                    "chat_kind": kind_of(group.as_deref(), &peer), "chat_id": group.clone().unwrap_or(peer),
                    "message_id": fid, "timestamp": ts, "sent_at_ms": eff, "sender_identity_id": sender,
                    "snippet": snip, "attachment_kind": kind, "file_name": name,
                })));
            }
        }
        hits.sort_by(|a, b| b.0.cmp(&a.0));
        hits.truncate(limit);
        serde_json::Value::Array(hits.into_iter().map(|(_, v)| v).collect())
    }

    /// The page around one message (text or attachment) for a jump from search: about `n` rows on each side of it.
    /// `chat`: a group id, else a 1:1 chat key (peer fingerprint, or `SAVED_CHAT`).
    /// `{"messages":[ArchivedMessage oldest first], "attachments":[AttachmentSummary newest first], "target_timestamp", "newest_timestamp"}`;
    /// `newest_timestamp` null = the page reaches the newest row. Older/newer pages continue with the usual `..Before` / `..Since` calls.
    pub(crate) fn history_around(&self, chat: &str, message_id: &str, n: u32) -> serde_json::Value {
        let n = n.clamp(1, MAX_HISTORY_PAGE as u32 / 2);
        let is_group = self.groups.contains_key(chat);
        let col = if is_group { "group_id" } else { "peer_device_fingerprint" };
        let Some(conn) = self.db.as_ref() else { return serde_json::json!({}) };
        let target: Option<i64> = conn.query_row(
            &format!("SELECT timestamp FROM messages WHERE {col} = ?1 AND message_id = ?2"), params![chat, message_id], |r| r.get(0),
        ).ok().or_else(|| conn.query_row("SELECT created_at FROM files WHERE file_id = ?1", params![message_id], |r| r.get(0)).ok());
        let Some(ts) = target else { return serde_json::json!({}) };
        let newest: Option<i64> = conn.query_row(
            &format!("SELECT timestamp FROM messages WHERE {col} = ?1 AND timestamp > ?2 ORDER BY timestamp ASC LIMIT 1 OFFSET ?3"),
            params![chat, ts, n as i64 - 1], |r| r.get(0),
        ).ok();
        let before = newest.map_or(i64::MAX, |t| t + 1);
        let page = 2 * n + 1;
        let messages = if is_group {
            self.load_group_message_history_q(chat, page, Some(before), None, true, false)
        } else {
            self.load_message_history_q(chat, page, Some(before), None, true, false)
        };
        // Attachments in the same window: up to the page's newest row, down to its oldest when the page is full.
        let lo = if messages.len() as u32 >= page { messages.first().map_or(0, |m| m.timestamp) } else { 0 };
        let files = if is_group {
            self.list_group_attachments_opt(chat, true, Some(before.max(0) as u64), page as usize)
        } else {
            self.list_attachments_opt(chat, true, Some(before.max(0) as u64), page as usize)
        };
        let files: Vec<AttachmentSummary> = files.into_iter().filter(|a| a.created_at >= lo).collect();
        serde_json::json!({ "messages": messages, "attachments": files, "target_timestamp": ts, "newest_timestamp": newest })
    }

    /// Stores the draft of a chat (group id, peer fingerprint or `SAVED_CHAT`); empty text clears it.
    pub(crate) fn set_draft(&self, chat_id: &str, text: &str) -> Result<(), String> {
        let conn = self.db.as_ref().ok_or("No database")?;
        if text.is_empty() {
            conn.execute("DELETE FROM drafts WHERE chat_id = ?1", params![chat_id])
        } else {
            conn.execute("INSERT OR REPLACE INTO drafts (chat_id, text, updated_at) VALUES (?1, ?2, ?3)", params![chat_id, text, current_time_ms() as i64])
        }.map(|_| ()).map_err(|e| e.to_string())
    }

    pub(crate) fn get_draft(&self, chat_id: &str) -> String {
        let Some(conn) = self.db.as_ref() else { return String::new() };
        conn.query_row("SELECT text FROM drafts WHERE chat_id = ?1", params![chat_id], |r| r.get(0)).unwrap_or_default()
    }

    /// `{<chat_id>: {"text", "updated_at"}}`.
    pub(crate) fn list_drafts(&self) -> serde_json::Value {
        let mut out = serde_json::Map::new();
        if let Some(conn) = self.db.as_ref() {
            if let Ok(mut st) = conn.prepare("SELECT chat_id, text, updated_at FROM drafts") {
                if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))) {
                    for (chat, text, at) in rows.flatten() {
                        out.insert(chat, serde_json::json!({ "text": text, "updated_at": at }));
                    }
                }
            }
        }
        serde_json::Value::Object(out)
    }

    /// Everything still queued in one chat (`group_id` empty = the 1:1 chat with `peer_fp`):
    /// `[{"kind":"scheduled","id","type":"text"|"file","text","deliver_at","editable"}, {"kind":"pending","ids":[..],"text","sent_at","last_attempt_at"}]`.
    /// Scheduled: edit with `editMessage`/`editGroupMessage`, cancel with `cancelScheduled(id)`. Pending: cancel each of `ids`
    /// with `cancelPendingMessage` (one per target device).
    pub(crate) fn list_outbox(&self, peer_fp: &str, group_id: &str) -> serde_json::Value {
        let mut out = Vec::new();
        if let Some(conn) = self.db.as_ref() {
            let rows: Vec<(String, i64)> = conn.prepare(
                "SELECT bubble_id, MIN(deliver_at) FROM scheduled_out WHERE superseded = 0 AND deliver_at > ?3
                   AND CASE WHEN ?2 = '' THEN group_id IS NULL AND chat_fp = ?1 ELSE group_id = ?2 END
                 GROUP BY bubble_id ORDER BY 2",
            ).and_then(|mut st| st.query_map(params![peer_fp, group_id, current_time_ms() as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()).unwrap_or_default();
            let chat_key = if group_id.is_empty() { peer_fp } else { "" };
            let gid = (!group_id.is_empty()).then_some(group_id);
            for (id, at) in rows {
                let text = if gid.is_some() { self.group_row_text(group_id, &id).map(|t| t.0) } else { self.direct_row_text(chat_key, &id) };
                let (kind, text) = match text {
                    Some(t) => ("text", t),
                    None => ("file", conn.query_row(
                        "SELECT CASE WHEN IFNULL(caption, '') = '' THEN file_name ELSE caption END FROM files WHERE file_id = ?1",
                        params![id], |r| r.get(0),
                    ).unwrap_or_default()),
                };
                out.push(serde_json::json!({
                    "kind": "scheduled", "id": id, "type": kind, "text": text, "deliver_at": at,
                    "editable": kind == "text" && self.scheduled_pending(&id),
                }));
            }
        }
        // Unconfirmed sends, one row per message (its copies to several devices grouped).
        let identity = self.identity_id_for_device(peer_fp);
        let mut pending: Vec<(String, u64, u64, Vec<String>)> = Vec::new();
        for p in self.list_pending_messages() {
            let mine = match (&p.group_id, group_id.is_empty()) {
                (Some(g), false) => g == group_id,
                (None, true) => p.peer_device_fingerprint == peer_fp
                    || (identity.is_some() && self.identity_id_for_device(&p.peer_device_fingerprint) == identity),
                _ => false,
            };
            if !mine {
                continue;
            }
            match pending.iter_mut().find(|e| e.0 == p.text && e.1 == p.original_sent_at) {
                Some(e) => {
                    e.2 = e.2.max(p.last_attempt_at);
                    e.3.push(p.message_id);
                }
                None => pending.push((p.text, p.original_sent_at, p.last_attempt_at, vec![p.message_id])),
            }
        }
        pending.sort_by_key(|e| e.1);
        for (text, sent, last, ids) in pending {
            out.push(serde_json::json!({ "kind": "pending", "ids": ids, "text": text, "sent_at": sent, "last_attempt_at": last }));
        }
        serde_json::Value::Array(out)
    }

    /// Decrypted text of my 1:1 row `message_id` in chat `chat_key`.
    fn direct_row_text(&self, chat_key: &str, message_id: &str) -> Option<String> {
        let (blob, nonce): (Vec<u8>, Vec<u8>) = self.db.as_ref()?.query_row(
            "SELECT encrypted_blob, nonce FROM messages WHERE peer_device_fingerprint = ?1 AND message_id = ?2 AND group_id IS NULL",
            params![chat_key, message_id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).ok()?;
        String::from_utf8(open_with(&self.history_key?, &blob, &nonce)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core_on_disk(name: &str) -> (P2PCore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("typeon-tools-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut core = P2PCore::new();
        core.init_db(dir.to_str().unwrap(), &[1u8; 32]).unwrap();
        core.history_key = Some([2u8; 32]);
        core.skipped_key_encryption_key = Some([3u8; 32]);
        (core, dir)
    }

    #[test]
    fn search_filters() {
        let (mut core, dir) = core_on_disk("search");
        core.known_remote_devices.insert("xa".into(), DeviceRecord {
            device_fingerprint: "xa".into(), identity_id: "X".into(),
            sign_pubkey_ed25519: vec![], sign_pubkey_mldsa: vec![], kem_pubkey_x25519: vec![], kem_pubkey_mlkem: vec![],
            device_name: String::new(), is_active: true, last_seen: 0,
        });
        core.archive_message("xa", "received", b"Hello World from X", Some("m1"), None, None, None, 1000).unwrap();
        core.archive_message("xa", "sent", b"hello back, see https://example.org", Some("m2"), Some("sent"), None, None, 2000).unwrap();
        core.archive_message_exp("xa", "received", b"hello secret", Some("m3"), None, None, None, 3000, Some(60)).unwrap();
        core.archive_message(SAVED_CHAT, "sent", b"note: hello me", Some("m4"), Some("sent"), None, None, 4000).unwrap();
        core.archive_group_message("g1", "Y", "received", b"group hello", Some("m5"), None, None, None, 5000, None).unwrap();
        core.archive_message("xa", "received", b"deleted hello", Some("m6"), None, None, None, 6000).unwrap();
        core.apply_delete_to_archive(None, "xa", "m6");
        let ids = |q: &str, f: &str| -> Vec<String> {
            core.search_messages(q, f, 50).as_array().unwrap().iter().map(|h| h["message_id"].as_str().unwrap().to_string()).collect()
        };
        // Newest first; disappearing and deleted rows never match.
        assert_eq!(ids("HELLO", "{}"), vec!["m5", "m4", "m2", "m1"]);
        assert_eq!(ids("hello", r#"{"from":"me"}"#), vec!["m4", "m2"]);
        assert_eq!(ids("hello", r#"{"from":"X"}"#), vec!["m1"]);
        assert_eq!(ids("hello", r#"{"in":"g1"}"#), vec!["m5"]);
        assert_eq!(ids("hello", r#"{"in":"X"}"#), vec!["m2", "m1"]);
        assert_eq!(ids("", r#"{"has":"link"}"#), vec!["m2"]);
        assert_eq!(ids("hello", r#"{"has":"image"}"#), Vec::<String>::new());
        assert_eq!(ids("hello", r#"{"after_ms":1500,"before_ms":4500}"#), vec!["m4", "m2"]);
        assert!(ids("", "{}").is_empty(), "no query and no filter: nothing");
        let hit = &core.search_messages("world", "{}", 5)[0];
        assert_eq!(hit["chat_kind"], "direct");
        assert_eq!(hit["snippet"], "Hello World from X");
        assert_eq!(plain_quotes("a\u{2062}\u{2064}id-1\u{2063}old text\u{2064}\u{2062}\nnew"), "a> old text\nnew");
        assert_eq!(core.search_messages("note", "{}", 5)[0]["chat_kind"], "saved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The newest ordering time skips scheduled rows, takes the larger of receive time and send time, and is read from
    /// the index (it runs on every archived row), never by a scan of the chat.
    #[test]
    fn conversation_newest_ms_uses_the_index() {
        let (mut core, dir) = core_on_disk("newest");
        core.archive_message("xa", "received", b"a", Some("m1"), None, None, None, 1000).unwrap();
        let first = core.conversation_newest_ms("xa", "");
        assert!(first > 1000, "receive time (now) counts");
        core.archive_message("xa", "sent", b"b", Some("m2"), Some("sent"), None, None, 2000).unwrap();
        let conn = core.db.as_ref().unwrap();
        conn.execute("UPDATE messages SET status = 'scheduled', sent_at_ms = ?1 WHERE message_id = 'm2'", params![first as i64 + 10_000_000]).unwrap();
        let newest = core.conversation_newest_ms("xa", "");
        assert!(newest >= first && newest < first + 10_000_000, "a scheduled row's future time is left out");
        core.archive_group_message("g1", "Y", "received", b"g", Some("m3"), None, None, None, 5000, None).unwrap();
        assert!(core.conversation_newest_ms("", "g1") > 0);
        assert_eq!(core.conversation_newest_ms("", "nope"), 0);
        for (col, expr) in [("peer_device_fingerprint", "timestamp"), ("group_id", "COALESCE(NULLIF(sent_at_ms, 0), timestamp)")] {
            let plan: Vec<String> = core.db.as_ref().unwrap()
                .prepare(&format!("EXPLAIN QUERY PLAN SELECT {expr} FROM messages WHERE {col} = 'x' AND IFNULL(status, '') != 'scheduled' ORDER BY {expr} DESC LIMIT 1")).unwrap()
                .query_map([], |r| r.get::<_, String>(3)).unwrap().flatten().collect();
            assert!(plan.iter().any(|p| p.contains("USING INDEX")) && !plan.iter().any(|p| p.contains("TEMP B-TREE")), "{col}/{expr}: {plan:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drafts_round_trip() {
        let (core, dir) = core_on_disk("drafts");
        assert_eq!(core.get_draft("c"), "");
        core.set_draft("c", "half a thought").unwrap();
        assert_eq!(core.get_draft("c"), "half a thought");
        assert_eq!(core.list_drafts()["c"]["text"], "half a thought");
        core.set_draft("c", "").unwrap();
        assert_eq!(core.get_draft("c"), "");
        assert!(core.list_drafts().as_object().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_text_round_trip() {
        let req = DeviceLinkRequest {
            version: DeviceLinkRequest::CURRENT_VERSION, device_name: "desk".into(), device_fingerprint: "ab".repeat(32),
            rendezvous_node: "/onion3/abc:443".into(), nonce: vec![7; 16],
        }.to_cbor().unwrap();
        let text = device_link_text(&req);
        assert_eq!(decode_device_link_text(&text).unwrap(), req);
        // Case, spaces and look-alike letters do not matter.
        let typed = text.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(decode_device_link_text(&typed).unwrap(), req);
        // One wrong character fails the check.
        let mut bad: Vec<char> = text.chars().collect();
        bad[3] = if bad[3] == 'A' { 'B' } else { 'A' };
        assert!(decode_device_link_text(&bad.into_iter().collect::<String>()).is_err());
        assert!(decode_device_link_text("!!").is_err());
    }
}
