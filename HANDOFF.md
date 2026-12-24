# Typeon — Handoff guide (short version)

An AI reading this file knows nothing about the project. It may be a small or local model. So: short sentences, clear rules, step by step.
Project owner: Yavuz. Speaks Turkish. Give short, direct answers.
Every number in this file was checked against the code. Anything not checked is marked "NOT VERIFIED".

---

## 0. THE 10 MOST IMPORTANT RULES (do not break)

1. **Do NOT build.** Do not run `gradlew`, `cargo build`, `cargo check`, `cargo test` or `flatpak-builder`. Build only if the owner says "derle" (build), and only for that job.
2. **Do NOT use git commands to undo.** `git checkout`, `git restore`, `git stash` and `git reset --hard` are forbidden. The working tree holds uncommitted work, and these commands delete it. To undo, reverse the edit by hand. Copy the file to another folder before a big edit.
3. **Do NOT commit or push** unless the owner asks. Local branch: `main` (tracks `origin/main`). The remote `origin` is the owner's **public** GitHub repo (`Yavuz-Kagan-Yadigar/Typeon`, default branch `main`). Never commit or push private paths: `.claude/`, `reviews/`, `trafficvis/`, `inspection-*/`, the `Mesaj`/`Pil`/`Test-Bulgulari` notes, `HANDOFF.local.md` (all gitignored). Never rewrite or force-push history without being asked.
4. **Compatibility with old versions does NOT matter.** You may break the protocol. Do not write compatibility code. Only note "protocol broken, version must be bumped".
5. **Do not trust comments.** A code comment can be wrong. Look at what the code actually does. (If you write a new comment, follow the style of the comments around it.)
6. **Make small changes.** First use `grep` to find every caller of the function. Fix the root cause in one place. Do not add new libraries.
7. **New Android text** goes into `res/values/strings.xml` and every translation `values-{tr,es,ru,uk,hi,ar,zh-rCN}/strings.xml` (both Android apps). New desktop text goes through `t("…")` / `tf!` with an entry in every `Linux/src/lang/*.json`.
8. **Report honestly.** State separately: "compiled / only read / tested on device / failed".
9. **Do not touch:** `service/BatteryLog.kt`; the keyboard fix (`util/KeyboardInsets.kt`, `adjustResize`, input bar); do not add `FLAG_SECURE` to ordinary chat, list or settings screens of the client (owner rule). The client sets it only in the places listed in §4; the server app sets it in release builds; do not add LAN addresses to server records. **Signing:** do NOT add a release signing config to `app/build.gradle`. Gradle produces an unsigned release, and `./sign-release.sh` signs it (private key, v3 lineage).
10. **One test phone is the owner's daily phone** (see `HANDOFF.local.md`). Do not delete, reset, or leave network settings changed. If you changed a setting, put it back.

Release rule: bump the version with `tools/bump-version.sh` (it touches the client and server `build.gradle` (versionCode + versionName), `Linux/Cargo.toml`, `Linux/data/com.p2p.messenger.Typeon.metainfo.xml`, `p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml`, `typeon-server/Cargo.toml`, and the lock files). Then copy the files into `dist/` as e.g. `typeon-client-<version>.apk` (`tools/release-sign.sh vX` does the copy, signing and `SHA256SUMS` after CI; the owner runs it). **`sign-release.sh` does the APK signing** (Gradle does not sign). **`tools/sign-update.sh` makes the update signature** (`SHA256SUMS.sig`) with the owner's offline key: the agent does not run it; the owner does (see §8). Regenerate `dist/SHA256SUMS` with the command, do not write it by hand. Every tag, pre-release (`-`) or not, builds release artifacts: debug APKs are debuggable and carry `DebugDbKeyReceiver`, so they stay on test phones built locally.

---

## 1. What the project does

An end-to-end encrypted messaging app that can work without a server. Classical and post-quantum encryption are used together.

Four products:
- **Android client** (Kotlin UI).
- **Linux client** (Rust + GTK4 UI). The **Windows client** is also built from the same `Linux/` crate (`#[cfg(windows)]`). Both are **secondary devices only**: they link to the phone by QR and never create an account.
- **Server** (optional): stores messages for offline contacts. Runs as the Linux program or as the Android app.

**All the real logic is in one Rust core.** Android calls the core through JNI. Linux and Windows call it directly (rlib). Kotlin and GTK are only the UI.

Features: 1:1 messages, groups, edit, delete, reactions (double-tap quick bar), read state, seen-by and delivery info, files/media, view-once photos and videos, stickers (with local folders and favorites), disappearing messages, scheduled messages and the per-chat outbox, message search with jump to message, saved messages, drafts, paste/drop of files, voice and video calls (1:1 and group), whiteboard, multi-device (link by QR or text code), password-bound vault (Android) with optional biometric unlock, panic clock widget, recovery file, signed self-update, Tor bridges (Snowflake, obfs4), LAN-only mode and per-contact "Direct on same Wi-Fi", 8 UI languages.

Current version: **9.2.0** (client versionCode 76, server app versionCode 67, Linux/Windows 9.2.0, server protocol 12). Later commits on `main` are not yet released.

---

## 2. File map (what is where)

| Path | Contents |
|---|---|
| `typeon-crypto/src/identity.rs` | Device identity, key derivation, `MAX_ACTIVE_DEVICES = 5` |
| `typeon-crypto/src/ratchet.rs` | Double ratchet. `RATCHET_ROTATION_MS = 5 min` |
| `typeon-crypto/src/packet.rs` | `MessagePacket`, `MessageContent` (message types), signature input |
| `typeon-crypto/src/server_proto.rs` | Server message types + default limits (`mailbox_ttl_ms` = 14 days) |
| `typeon-crypto/src/server_seal.rs` | Second seal on the envelope sent to the server |
| `p2p_messenger_android/app/src/main/cpp/rust/src/lib.rs` | Core root: `P2PCore` struct, global `RUNTIME`/`CORE`, module list, `CORE_SRC`. The logic is in the topic modules (line below) |
| same folder, core topic modules (all `impl P2PCore` / `use super::*`) | `core_lock.rs` (core lock), `media_unlocked.rs` (file and label work without the lock), `wire.rs` (libp2p wire types), `util.rs` (helpers, signature inputs, `mono_ms`), `types.rs` (types), `tuning.rs` (constants), `db.rs` (`init_db`, schema, SQLCipher), `pairing.rs` (QR/pairing, `IdentityExchange`), `devices.rs` (device fan-out/authority), `sibling_sync.rs` (sibling devices: sync, read state, history), `contacts.rs` (contacts, block, delete/wipe), `session.rs` (handshake, ratchet rotation), `send.rs` (sending, reactions, edit/delete, Ack), `receive.rs` (`receive_message`), `archive.rs` (message archive, history requests), `persist.rs` (sealed blobs, ratchet persistence), `group_ops.rs` (group operations), `storage.rs` (labels, storage), `scheduled.rs` (scheduled messages: capsules, local copies), `chat_tools.rs` (search, jump to message, drafts, outbox list, device-link text code, `SAVED_CHAT`), `network/` (`start_network`, reconnect, retry, direct/server publish route in `publish.rs`, LAN-only mode and per-contact LAN direct in `lan.rs`), `file_transfer.rs` (file transfer), `poll.rs` (`poll_events`, `process_incoming_envelope`), `recovery.rs` (recovery file), `jni_exports/` (JNI functions `Java_com_p2p_messenger_P2PLib_*`), `core_tests.rs` (tests). Details: TECHNICAL_HANDOFF §1.1 |
| same folder `api.rs` | Plain Rust interface without JNI. Linux and Windows call this |
| same folder `server_client/` | Client side of the server: `mod.rs` (sweeps, errors, server scope, `InboundServers` store and announce), `connection.rs` (enroll, rebind), `enrol_conn.rs` (one swarm per server with its own PeerId: enrollment RPC, server push, call relay streams), `anon.rs` (anonymous deposits and downloads), `mailbox.rs` (register, deposit targets, fetch, ack), `archive.rs`, `blobs.rs` (per-server blob ids, `FileOffer.server_blobs`) |
| same folder `call/` | Call state and signalling (`signalling.rs`), media transport (`media_link.rs`, encrypted packets, libp2p stream) |
| same folder `whiteboard.rs` | Whiteboard |
| same folder `attachments/` | File chunks, EXIF/GPS stripping (`strip_metadata.rs`), JXL (`jxl_codec.rs`) |
| same folder `update.rs` | Self-update check over Tor (GitHub `releases.atom`), Ed25519 check of `SHA256SUMS`. Details: TECHNICAL_HANDOFF §19 |
| same folder `wire.rs` | libp2p behaviour and wire types |
| same folder `tor.rs` | Tor (arti) client + onion service, bridges (Snowflake/obfs4 via `lyrebird`) |
| same folder `group.rs`, `contact.rs` | Group structure and validation; contact and device trust checks |
| `p2p_messenger_android/app/src/main/java/com/p2p/messenger/` | Android Kotlin code |
| ↳ `P2PLib.kt` | JNI `external` function declarations (names match Rust exactly) |
| ↳ `service/P2PService.kt` | Background service. Receives JSON events from the core (`poll_events`), shows notifications |
| ↳ `ui/` | Screens (main ones): `ChatActivity`, `GroupChatActivity`, `CallActivity`, `AppLockActivity`, `MediaViewerActivity`, `LinkDeviceActivity`, `QrScanActivity`, `MessageSearchActivity` (global search) + `MessageSearchFilters.kt` (shared filter syntax/autocomplete for global and in-chat search), `ChatJump.kt` (jump to a message), `ClockWidget.kt` (panic clock widget + `PanicActivity`) |
| ↳ `util/` | Helpers (main ones): `Vault` (password-bound vault, tamper checks), `AppLock` (also biometric unlock), `LocalWipe` (wipe to first-install state), `OutgoingMedia` (media cleanup), `KeystoreCrypto`, `IdentityManager`, `NotificationHelper`, `FontOverride` (custom font), `Quote`, `ShareIntake` (shares and pastes) |
| `trafficvis/` | Traffic visualisation simulator (`traffic_visualization.html`, `selftest.js`) |
| `p2p_messenger_android_server/` | Android app for the server. Screen: `ServerActivity` |
| `typeon-server/src/` | Server logic: `lib.rs` (`ServerCore`, constants), `handlers.rs` (requests), `store/` (SQLite: `mod.rs` schema, `mail.rs` mailboxes and `seq`, `enrollments.rs`, `archive.rs`, `blobs.rs`), `blobs.rs`, `limits.rs`, `sweep.rs`, `config.rs`, `relay_streams.rs`, `jni.rs`, `bin/typeon-server.rs` (CLI) |
| `tools/` | `sign-update.sh` (owner's offline update signing), `release-sign.sh` (CI assets → `dist/`, sign, `SHA256SUMS`), `bump-version.sh`, `fetch-pt-binaries.sh` (lyrebird) |
| `inspection-2026-11-16/`, `TYPEON_INSPECTION_FINDINGS.md` | Inspection reports (private, not pushed) |
| `Linux/src/` | Desktop client (Linux + Windows, same crate `typeon-linux`). `core.rs` core bridge, `ui/*.rs` screens (the chat screen is the directory `ui/chat/`: `composer.rs`, `message_list.rs`, `reactions.rs`, `disappear.rs`, `events.rs`, `outbox.rs`, `search.rs`, …), `update.rs` (update UI), `prefs.rs`/`theme.rs`/`font.rs`/`audio.rs`/`qr.rs`/`util.rs` helpers, `call_media.rs` calls (GStreamer), `keyring.rs` + `secrets.rs` key storage (Secret Service: GNOME Keyring / KDE Wallet). **Windows files:** `win.rs` (tray icon, notifications, autostart, fonts), `keyring_win.rs` (DPAPI vault key), `audio_win.rs` (WASAPI recording); on Windows `main.rs` routes the `audio`/`keyring` modules to these |
| `Linux/packaging/` | Flatpak packaging (`README.md`). `Linux/packaging/windows/`: Windows cross-build/package scripts (`build.sh`, `package.sh`, `package-msys2.sh`, `fetch-sysroot.py`) and `TEST-NOTES.md` |
| `AGENTS.md` | Shared rules for agents + build recipes (Linux, Windows cross-build) |
| `reviews/` | Review notes. Old ones are in `reviews/archive/` (`reviews/archive/ALL_OPEN_FINDINGS.md` = items deliberately left open, not to be debated again) |
| `Description.md` | Protocol design spec (English). Sections: 1 identity, 2 trust, 3 encryption, 4 discovery + server, 5 groups, 6 open decisions, 7 prototype scope, 8 additions. If it conflicts with the code, the code is right |
| `SECURITY.md` | Security summary (English). If it conflicts with the code, the code is right |
| `Mesaj-Akisi-Senaryosu.md` | Worked example of the send/ack/edit/file flow. Good source for Ack behaviour |
| `.claude/skills/typeon-adb-debug/SKILL.md` | Phone testing guide with adb (passwords: ask the owner) |
| `sign-release.sh` | Re-signs an APK |
| `dist/` | Release files |

To find a behaviour: `grep -n "fn function_name" p2p_messenger_android/app/src/main/cpp/rust/src/*.rs` (the core is split into modules, not one file). Do not read a big file in full; read it in parts.
If you change a JNI function, `jni_exports/` and `P2PLib.kt` (and `api.rs` if needed) must change together. If you add a new core `.rs` file, add it both to the `mod` list in `lib.rs` and to `CORE_SRC` (the tests that scan the sources).

---

## 3. Logic, step by step

### 3.1 Identity
- Person = **Identity**. A person has 1–5 **Devices**.
- `identity_id` = fingerprint of the first device. It never changes.
- Contacts and groups are keyed by `identity_id`. The 1:1 chat archive is keyed by device fingerprint.
- Signatures: Ed25519 **and** ML-DSA-87 (both are verified). Key exchange: X25519 **and** ML-KEM-1024. Encryption: ChaCha20-Poly1305.
- A new contact is added first time by QR or by a typed code (TOFU: trust on first contact). After that every packet is checked to see whether its device is a known device (`check_incoming_device` in `contact.rs`). A new or suspicious device raises a `device_alert` event.

### 3.2 Sending a message (in order)
1. `send_message` → `send_message_content_inner` (`send.rs`).
2. If there is no connection, `ensure_connected` tries to connect.
3. If there is no ratchet, a handshake is done (`initiate_handshake_with`).
4. If `RATCHET_ROTATION_MS` (5 min) has passed and it is this side's turn, the ratchet is renewed (`maybe_rotate_ratchet`). A side that only reads rotates through one encrypted Ack (`flush_outbound_acks`).
5. The message is encrypted (no packet signature: the ratchet AEAD over the raw header authenticates it) and sent over the direct envelope protocol if the peer is connected. It is deposited on the server when the direct path is down, when the message is critical (handshake, rotation, call signal), or when there is no Ack after 1.5 s. Otherwise it stays in the retry queue (`network/publish.rs`).
6. Types that wait for an Ack are written to the `awaiting_confirmation` list and to the DB (`pending_durable_retries`, `pending_group_messages`).
7. Retry: first after 15 s (`ACK_RETRY_INITIAL_MS`), then with backoff up to 120 s (`ACK_RETRY_MAX_MS`). A packet that was decrypted but not taken (or whose copy no longer decrypts) makes the receiver send `ResendRequest`; the sender re-encrypts it under the same `message_id` (at most every quarter of the message's age, 30 s to 25 min). Pending packets are re-encrypted only on a chain generation change, a handshake redo or such a request; otherwise the same bytes are offered again, and every regeneration withdraws the previous server copy. It gives up after **7 days** (`TEXT_RETRY_GIVE_UP_MS`).

### 3.3 Receiving a message
1. `receive_message` decrypts with the ratchet.
2. It **writes to the archive first** (`archive_message`). If that succeeds it sends an Ack. If it fails the packet is not taken and no Ack is sent; the receiver sends `ResendRequest` and the sender re-encrypts the packet.
3. If the same `message_id` arrives a second time, it is dropped.
4. Rate limit: at most 60 packets per 10 s (`RATE_LIMIT_MAX_PER_WINDOW`); 600 on an established connection.
5. Types that do **not** get an Ack (on purpose): `Ack`, `Seen`, `TypingIndicator`, `AddressAnnounce`, `SiblingHistoryResponse`, `Call`, `ResendRequest`, `WbOps`, `WbPageRequest`, `WbPage`. (`HistorySyncResponse` and `WbDigest` do get an Ack.)
6. If an edit/delete arrives before its target message, it waits in a buffer.

### 3.4 Multiple devices
- Each device makes **its own key**. The second device links by QR. The primary device signs a `DeviceAdd`.
- Primary device = the device whose fingerprint equals `identity_id`. Adding a device (`sign_device_add`), removing one, and deleting the account only work **on the primary device**; on another device they fail with "Only the primary device can do this".
- The primary device's secret key never leaves it. After linking, the two devices work independently.
- The other side sends every message separately to all active devices of the contact.
- My own messages reach my other device through `SiblingEcho` (text, edit, delete).
- History is fetched page by page with `SiblingHistoryRequest`.
- Read state syncs between devices with `ReadStateSync` (retried up to 7 days, sent only when a newer received message exists). It carries `read_floors`: per sender, the newest `sent_at_ms` read, on the **sender's** clock; the sibling maps them to its own receive times (`sibling_read_at_local`), so a wrong clock on either device does not matter.
- Saved messages (chat key `SAVED_CHAT` = `"saved"`) are stored locally and echoed to my linked devices as a 1:1 chat with my own identity; nothing goes to a contact.
- Panic wipe from the primary sends `SiblingEchoBody::RemoteWipe` to every active linked device; a linked device takes it only from the primary and wipes itself.
- A pairing code makes a contact of one identity only; a contact from a code whose device never proves itself is removed after 2 × `PAIRING_WINDOW_MS`. Contact add/remove ordering between siblings uses generations, not clocks. The root ignores contact removal and foreign-founded group changes coming from linked devices.
- A non-primary device gets contact and group info through `DeviceSync`/`SyncPayload`.

### 3.5 Groups
- A group message is one separate encrypted copy for every active device of every member (there is no shared group key).
- Members are stored by `identity_id`. The founder (`founder_identity_id`) adds and removes members. `GroupUpdate` is versioned and signed (`validate_group_update`, `apply_change` in `group.rs`).
- Missing updates are resent periodically by `group_sync_sweep`.

### 3.6 Network
- libp2p. Transport: Noise + yamux. **No gossipsub**: envelopes go point to point. Discovery: Kademlia (client mode). Relay: Circuit Relay v2. Identify on. DCUtR is not in the build; mDNS runs only in LAN-only mode.
- Custom protocols: `/p2pmessenger/envelope/1.0.0`, `/p2pmessenger/ack/1.0.0`, `/p2pmessenger/keepalive/1.0.0` (and `1.1.0`), `/p2pmessenger/filexfer/1.0.0`, `/typeon/server/1.0.0`, `/typeon/media/1.0.0` (calls), `/typeon/relay/1.0.0`.
- **The internet is reached only through the Tor onion service.** UPnP is not in the build. Inbound onion streams reach the swarm in-process (`tor::OnionListen`). This is intended, so IP addresses do not leak. Do not "fix" it. Two opt-in LAN exceptions (`network/lan.rs`), both limited to private/link-local addresses (`is_lan_multiaddr`):
  - **LAN-only mode** (Settings → Network, `app_meta` `lan_only_mode`, applies after a restart; the desktop switch restarts the app): Tor is off, TCP listens on the LAN, peers are found by mDNS, only known devices are dialed. Servers are not used in this mode (they are onion-only).
  - **"Direct on same Wi-Fi"** per contact (`lan_direct:<identity>`): both sides send `MessageContent::LanDirect{version, on, addrs}`; only when both switches are on are LAN listen addresses exchanged. The TCP transport dials only those addresses and keeps only those PeerIds (`LanGate`); the LAN listener runs only while some contact has the switch on. No mDNS. Tor, relay and server stay the fallback.
- Tor bridges: two settings boxes (Snowflake lines, obfs4 lines; empty = built-in bridges). Tor starts Direct and moves to the bridge after 120 s without `ready_for_traffic`; after each failed bridge round it retries Direct before parking (the blocked marker is a 24 h start hint, not a trap); "always use the bridge" skips Direct entirely. Details: TECHNICAL_HANDOFF §12.
- Tor states (`TorStatus`): `Disabled`, `Bootstrapping`, `Ready`, `Failed`.
- `start_network` starts the network. `poll_events` returns events as JSON.
- Reconnect: `reconnect_sweep` every 15 s. `dial_with_relay_fallback` dials onion, direct and relay circuits concurrently.
- Keepalive interval: 2 s with the screen on, 20 s idle, 60 s in power saving.
- Files: sent in chunks, per-file key, download from several sources at once, up to 4 GB.
- EXIF, GPS and device info are removed from sent images and videos (`attachments/strip_metadata.rs` and `OutgoingMedia.kt`). Orientation is kept.

### 3.7 Server (optional)
- What it does: while the recipient is offline it **writes the encrypted envelope to disk**, and gives it over when the recipient comes back.
- Three operations: `Deposit` (leave), `Fetch` (take), `Ack` (may delete).
- Default retention: **14 days** (`mailbox_ttl_ms`, `server_proto.rs`). An enrolled device that is idle for 30 days is put to sleep (`ENROLLMENT_IDLE_MS`). Per-device quotas are `budget / max_devices` (6/10 blob, 3/10 archive, 1/10 mail, capped at the defaults); archive and blobs stop at 90 % of the budget. Default maximum 16 enrollments (`DEFAULT_MAX_ENROLLMENTS`; the Android server app sets the same 16 in `jni.rs`). At most 60 public enrollments per hour. The public join code lasts **3 days**; only its hash is stored, so every display mints a new one (`PUBLIC_CODE_TTL_MS`).
- The server cannot read content: the envelope is already end-to-end encrypted, with a second seal on top. Session mailboxes are per device and direction: each device registers only its inbound box, an HKDF of the session's `mailbox_seed` (from the first hybrid X25519 + ML-KEM root, kept across rotations; `server_seal::session_inbox_secret`). The box id `mk_<hex>` is a hash of the reader's proof key. The seal key comes from the ratchet root.
- The server can see: size, time, and which PeerId reads which mailbox. This is a known and accepted limit.
- The server can delay or drop messages but cannot forge them. So: a normal message goes direct when the peer is connected. The server copy is made only if there is no Ack after 1.5 s (`ACK_SUSPECT_MS`). The handshake (`Handshake`, `IdentityExchange`) and ratchet renewal notices always go to both (`network/publish.rs`).
- A server item that cannot be opened or processed is not Acked. The mailbox cursor stays 5 min before it, it is fetched again every 45 s, then skipped (`SERVER_HOLD_GRACE_MS`; details in TECHNICAL_HANDOFF §13.4).
- Envelopes fetched from the server enter the message path with `source = None`, so the server's address is not written into the contact address book.
- The server's **onion address is its identity.** It must be kept on update. Uninstalling and reinstalling the app deletes the onion address.
- "Keep history on the server" is a separate option, off by default. The archive is encrypted with the root key (not forward-secret; an accepted cost).
- Server protocol version **12** (`SERVER_PROTOCOL_VERSION`); servers accept 12 and 11 (`MIN_SERVER_PROTOCOL_VERSION`), refusals carry `ErrDetail{min_version, message}` ("update the app"). Blob retention and archive-idle deletion are operator sliders (meta `blob_retention_ms` / `archive_idle_days`, 0 = never; at never, blob GC caps lift but the disk-budget soft cap still refuses new blobs). Every id a server sees is scoped to that server (`server_seal::scoped`, scope = server PeerId bytes): boxes, seals, deposit secrets, archive keys, blob ids, call relay keys. Each server has its own client PeerId (`servers.enroll_libp2p_sk`, `server_client/enrol_conn.rs`); the main swarm never connects to a server. Deposits, cancels and attachment downloads (`BlobGet`) go over an anonymous connection: a throwaway PeerId on its own Tor circuit (`server_client/anon.rs`), to the servers the recipient device listed (`InboundServers`). Archive buckets are hashes of purge secrets, so the operator cannot delete history it cannot name; purge secrets go only to history servers.
- Items the server sees (mailbox envelopes, first-contact items, archive records) are **padded with Padmé** inside the AEAD (0x80 marker + zeros, 512-byte floor, `server_seal.rs pad`/`unpad`), so the server sees only size classes. Padding is capped so the item still fits `MAX_DEPOSIT_BYTES` (archive record: half of it).
- Deposit limits: per box 1200 deposits and 16 MiB per hour; per box owner (all its boxes together) 10 000 deposits per hour (`DEPOSITS_PER_OWNER_WINDOW`); the global anonymous bucket is charged before the box lookup on `Deposit`/`Cancel`/`BlobGet`, misses included (8 anonymous misses on one connection disconnect it); the per-box/per-owner windows are admitted last.
- Scheduled messages: a `Deposit` with `not_before_ms` is held in `mail_scheduled` until due (at most 30 days ahead, 32 per box). Details: TECHNICAL_HANDOFF §19.
- SQLite tables (`store/`, schema version 11): `enrollments, invites, mailbox_readers, mail, mail_seq, mail_scheduled, mail_acks, archive, blobs, blob_chunks, blocked_keys, meta`.

### 3.8 Local data
- Database: SQLCipher, file `p2p_messenger.db`. Schema is in `init_db` (`db.rs`).
- Main tables: `identities, own_devices, contacts, groups, messages, message_reactions, message_seen, message_delivered, ratchet_states, skipped_message_keys, remote_devices, files, device_addrs, device_onion_addrs, pending_durable_retries, pending_group_messages, blocked_identities, deleted_identities, removed_contacts, removed_groups, app_meta, acked_packets, own_prekeys, peer_prekeys, pending_sibling_ops, sibling_journal, stickers, sticker_folders, sticker_folder_items, scheduled_out, scheduled_loc, scheduled_keys, drafts`.
- Columns added later are added with `ALTER TABLE`; `CREATE TABLE IF NOT EXISTS` does not change an old table.
- App password (Android): opens the vault (`util/Vault.kt`, file `vault2.enc`): `HMAC_keystore(Argon2id(password, 64 MiB, t = 3))` wraps the vault key that seals every Keystore blob. The DB stays closed until the password is entered after a reboot or process kill. Rules: `api::password_check` (8+ characters, lower, upper, symbol, not predictable). Release builds also run tamper checks (`Vault.checkTamper`). Biometric unlock (Settings, `AppLock.biometricEnabled`, on by default, strong biometrics only) unlocks the app lock only while the vault is already open in this process; a cold start always needs the password. Details: TECHNICAL_HANDOFF §19.
- Recovery file: all secret keys, encrypted with Argon2id (`RecoveryFile`).
- Android backup is off.

### 3.9 Calls
- Signalling goes through ratchet messages. Media goes through a separate libp2p stream, each packet encrypted with its own AEAD (`call/`). Direct, or through a relay/server.
- The video flag has an HEVC bit. The Linux side uses GStreamer.
- Group call: `start_group_call`. A running group call is re-offered to absent members with increasing intervals (30 s, 60 s, 120 s, 240 s, then every 240 s, bounded at 30 min total; cancelling/hangup stops it) and shows as an **Attend** pill in the group chat. `CallAction::Ended` (sent by the last participant) removes the pill; `CallAction::Joined` (to my own other devices) stops their ring and hides their Attend. A `Busy` from a sibling also stops the ring.
- Android event: `type = "call"`, `action = "invite"` rings the phone.
- Calls tab: voice and video buttons per row, and a new-call button (contact checklist + video switch). Several contacts are called through a hidden call-only group (`GroupUpdate.hidden`, signed; see `Description.md` 5.7). The founder deletes it after the call; members drop it after 1 h otherwise.
- Android screen share in calls (`util/ScreenShareService.kt`). PiP button at the top left.

### 3.10 Android event types (`P2PService.maybeNotify`)
`sync`, `device_linked`, `history_restore_incomplete`, `account_deleted`, `self_revoked`, `read_state_sync`, `call` (`action="invite"` rings), `message`, `group_message`, `delete`, `device_alert`, `group_delete`, `edit`, `group_edit`, `file_offer`, `whiteboard` (notification only when `new` is true: erase-only packets do not mark a board unread), `pairing_failed` (`reason`: `no_answer`, `code_refused`, `contact_limit`), `remote_wipe`, `core_panic`.

### 3.11 Client features
- **Message requests and inbox.** A first contact started by the other side waits in the inbox until accepted, blocked or ignored (`api.rs list_message_requests` etc.). The inbox also lists introductions (sent, consent, incoming). Handled rows leave it.
- **Introductions / share contact.** From the composer menu: introduce one contact to another (`pairing.rs send_introduction_request` … `accept_introduction_incoming`). Max 3 a day per introducer. State syncs to own devices (`SyncPayload.intro_meta`).
- **Callsigns.** A local label per contact, shown as `{username}-{sign}` (Android `ChatListPrefs.callsign`, desktop too). This device only.
- **Connection doctor.** Android Settings shows connection checks and own devices. (The desktop copy was removed; desktop Tor status stays in Settings.)
- **Offline voice transcription.** whisper.cpp on the device. Android: `util/Transcriber.kt` + native crate `cpp/stt` (`libtypeon_stt`); desktop: `Linux/src/stt.rs`. Models (base/small/large-v3-turbo, pinned SHA-256) download over Tor or are imported. Audio never leaves the device; transcripts are sealed locally.
- **DB rekey.** `rekey_database` reseals every sealed table under a new key.
- **Auto-download defaults.** Nothing on mobile data, 50 MB size limit.
- **Tor guard reset.** `CircMgr::mark_all_guards_retriable` (vendored arti patch) runs on network change, on leaving dormant mode, and once when an update check fails with "No usable guards".
- **Disappearing messages.** Per chat, per device mode (`app_meta` key `dm:<peer>` / `dm:group:<id>`), turned on by the clock button in the chat top bar (tap again to turn off); timer 10 s to 1 week (`DISAPPEAR_MAX_SECS`). The core stamps `expire_secs` on every outgoing text, file, voice and sticker (`send.rs`, `file_transfer.rs`); the UI passes an explicit value (`0` = ordinary message, `None` = the chat's mode, used by forwards). A received message counts down from when it is **on this device's screen** (`start_expiry`, local clock), never from sending; until then it holds the unread cap `DISAPPEAR_UNREAD_SECS` (1 day, or its own timer if longer). The sender's copy counts from the send. Rows never go to the server archive, history answers, recovery or chat previews (`expiry_filter`); expired rows stay as tombstones, so late copies and history fetches cannot bring them back. A sent file is hidden at its time but its encrypted copy stays until the cap, so an offline receiver can still download. No copy, forward, quote, save or selection; notifications never show content. Desktops show only a placeholder (they cannot block screenshots) and a desktop read does not start the phone's timer. Wire: `expire_secs` on `Text`, `SiblingEchoBody::Text`, `FileOffer`; DB: `messages.expire_secs/expire_at_ms`, `files.expire_secs/expire_at_ms`. Code: `archive.rs` (`first_expiry`, `start_expiry`, `expire_due`), Android `ui/Disappear.kt`, desktop `ui/chat/disappear.rs`. A received file counts down only once it is downloaded (`start_expiry` needs `status = 'complete'`).
- **View once** (photos and videos). A checkbox in the caption dialog (`util/AttachmentPrompt.kt`). Wire `FileOffer.view_once`; DB `files.view_once` (0 none, 1 view once, 2 opened). `view_once_terms` forces the 1-day unread cap and drops the preview. The viewer (`MediaViewerActivity.EXTRA_VIEW_ONCE`) calls `viewOnceOpened(id, false)` on open (sets 2, at most 1 h left) and `(id, true)` when it finishes; it finishes on `onStop`. `file_expiry_filter` keeps opened rows listed as "Opened" (`AttachmentSummary.view_once_opened`). The sender never opens its own; the desktop shows its placeholder and never sends one.
- **Quick reactions.** Double tap (Android) / double click (desktop) on a text message opens a bar beside the bubble with my 5 most used emojis plus "+" (`top_reactions` in `send.rs`, JNI/api `topReactions`; ties go to the most recent, padded with defaults). Android `util/ReactionPicker.kt`, desktop `ui/chat/reactions.rs`.
- **Sticker folders.** Device-local like favorites (tables `sticker_folders`, `sticker_folder_items`; `storage.rs`; JNI `jni_exports/stickers.rs`). A remote-revoke wipe clears them. Picker: Android `ui/StickerPicker.kt` (cell-sized decodes, 64 MB cache), desktop `ui/chat/composer.rs`. The core keeps sticker conversions up to 64 MB encrypted.
- **Seen-by.** Group seen-by and 1:1 ticks come from the read watermark of one device. Only copies still awaiting an Ack **for that device** (`peer_fp`) hide a read.
- **Delivery info.** The message menu on my own messages lists recipients as Read / Delivered / Not delivered yet, with a Resend per waiting person and Resend all (`message_delivered` table, `delivery_info_json`, `resend_copies` in `send.rs`; JNI `deliveryInfo`, `resendCopies`).
- **Scheduled messages and outbox.** The compose menu arms a time for the chat (`arm_schedule`); while armed, every text and attachment is scheduled (`scheduled.rs`). Each target device gets a `ScheduledKey` now and a sealed `Capsule` deposited at its server with `not_before_ms`; a device that lists no inbound server gets a **local copy** that this device sends itself when due (`send_due_local_scheduled` in the poll loop; Android also sets an exact alarm for `nextLocalScheduledMs`). A scheduled row stays out of the chat until due and is listed only in the **outbox** (composer tab / bottom sheet; `chat_tools.rs list_outbox`), together with unconfirmed sends; edit and cancel work until 10 s before the due time. A disappearing timer on a scheduled message starts at delivery.
- **Search.** `searchMessages(query, filters)` over 1:1, group and saved texts, captions and file names; filters `from:`, `has:` (`link`, `file`, media kinds), `in:`, `before:`/`after:` (the day is included). Deleted, scheduled, disappearing and view-once rows are never searched. `historyAround` loads the page around a hit (Android `ChatJump.kt`). No index: rows are decrypted in the time window. The global search (`MessageSearchActivity`) and both in-chat searches share the filter syntax, help line and autocomplete chips (`MessageSearchFilters.kt`); in-chat search is scoped to the current chat (`in:` forced to it unless the query names another chat, which then matches nothing; `from:`autocomplete only offers that chat's people — the peer in a DM, the members in a group, just `me` in saved messages) and jumps to off-page matches with `historyAround`. Global result rows start with the sender: "You to <name>" / "<name> to you" in a DM, "<sender> in <group>" in a group, "You" in saved messages.
- **Saved messages** (`SAVED_CHAT`), **drafts** (table `drafts`, this device only, shown in the chat list), **paste/drop** of images and files (Android paste from the clipboard; desktop paste and drag-and-drop). Pasted URIs of this app's own provider are refused.
- **Device link by text code.** The linking device shows its request also as text (`device_link_text`: Crockford base32 of the CBOR + 4-byte SHA-256 check, groups of 5); the primary can type or paste it instead of scanning (`decodeLinkText`, same path as a scanned QR).
- **Pairing code refused.** A device that gets an `IdentityExchange` for an expired, replaced or already used code answers with `NetworkEnvelope::CodeRefused` (direct only, at most once a minute per peer). The adder accepts it only from the PeerId in that code while the contact is unproved, removes the half-made contact and tells the user (`pairing_failed`, `reason = code_refused`; the open chat closes). A contact added by code is redialed until its device answers (pairing window, 30 min).
- **Panic clock widget** (Android, `ui/ClockWidget.kt`). Home-screen clock (analog, digital, classic, stacked). One tap opens the clock app; three taps within 1.2 s open a Z-shaped slider; finishing it calls `panicPrepare` (primary: `RemoteWipe` to linked devices, then each server removed as in Settings, which purges the archive and mailboxes; at most ~3 s), deletes recovery files this app wrote, then `LocalWipe` and the process ends.

---

## 4. Common mistakes

- If you change the signature input or the packet format, all devices must re-pair. Bump the version.
- Wake lock: one object, and each acquire has a matching release. A leaked lock keeps the CPU awake all night.
- Do not keep depositing the same handshake on the server. The server quota fills and store-and-forward locks up.
- There is no gossipsub. Do not add topic subscriptions or a gossip publish path. Route changes go in `network/publish.rs try_publish_raw_via`.
- Self-update: a release without `SHA256SUMS.sig` counts as not published. Do not change `UPDATE_KEY` or the verify logic without the owner.
- Linux GTK: `AdwActionRow` is already a `GtkListBoxRow`. Do not put it inside another `ListBoxRow`, or the `activated` signal never arrives.
- Linux notifications need an installed `.desktop` file and a notification service.
- The Android incremental Kotlin build cache sometimes gives an old APK. If it says "no change", check `lastUpdateTime` with `dumpsys package`.
- If the arti (Tor) state breaks, `tor.rs` sets `state/` and `hss/` aside (renamed to `.bak`) and starts once more; if that also fails, the old folders come back. `keystore/` (the onion identity) is never touched.
- A debug APK does not match the release signature on the device (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`). Re-sign with `./sign-release.sh giris.apk cikis.apk`. Gradle's `assembleRelease` output is **unsigned**; always sign it with this script before distribution.
- **Notification content is always hidden** (no switch, owner decision 2026-12-13): notifications show only counts ("N new messages from M chats"); neither sender nor text is ever shown. Ringing call notifications still show the caller (functional).
- `SYSTEM_ALERT_WINDOW` ("Display over other apps") is used only to start the password screen when the vault is locked (`Vault.showUnlockPrompt`; `MainActivity` asks once a day until granted). The call screen does not use it.
- **Uninstall and reinstall the app:** identity, contacts and ratchet (and the onion address on the server) are deleted. Do not do it.
- `FLAG_SECURE` in the client (release builds only; `P2PApplication.setSecure` skips debuggable builds): link-device QR, QR scan, camera and lock screens always; on API < 33 every screen (no recents opt-out); a chat screen and the media viewer while a **disappearing or view-once message** is on screen; the image editor dialog. Ordinary chats, lists and settings stay capturable (owner rule: do not add it there). The server app sets it in non-debug builds (`ServerActivity`).

---

## 5. Build (only if the owner says "derle")

```bash
export JAVA_HOME=~/tools/jdk-21 ANDROID_HOME=~/Android/Sdk \
       ANDROID_NDK_HOME=~/Android/Sdk/ndk/<installed version>   # ls ~/Android/Sdk/ndk
export PATH=$JAVA_HOME/bin:~/.cargo/bin:$PATH
cd p2p_messenger_android && ./gradlew assembleDebug     # or assembleRelease
```
- JDK 21 is required (JDK 25 on the system does not work).
- Do not add `--offline` to `assembleRelease` (lint cache is not present). Do not turn lint off.
- `assembleRelease` produces an **unsigned** APK (Gradle does not sign release). Before publishing, sign with `./sign-release.sh <apk> <output.apk>`. The script uses the newest build-tools, and it is the same for both apps (client and server).
- `-x cargoNdkBuild` does not rebuild Rust.
- Linux: the host has no GStreamer `-devel`, so build inside the GNOME SDK; the exact `flatpak run … org.gnome.Sdk//49` command is in `AGENTS.md`. Windows: `Linux/packaging/windows/build.sh` (also in `AGENTS.md`).
- Flatpak: `Linux/packaging/README.md`. Command: `flatpak run org.flatpak.Builder --user --force-clean --disable-rofiles-fuse --repo=repo build-dir com.p2p.messenger.Typeon.yml`, then `flatpak build-bundle repo typeon.flatpak com.p2p.messenger.Typeon`. `build-bundle` returns success even if the build failed: check the build's exit code.

## 6. Testing on the device (adb)

Device serials and which phone is the owner's daily one: `HANDOFF.local.md` (local only, gitignored).

- AppLock passcodes: the owner keeps them. They are not written in the repo (AGENTS.md rule). Ask the owner if you need one.
- Loop: take a screenshot → read it → `adb shell input tap x y`.
- When the keyboard opens the button positions change; take a new screenshot.
- With text in the passcode field, `uiautomator dump` returns nothing; send `KEYCODE_ENTER` instead of pressing Unlock.
- To read the database, use `sqlcipher3-binary` (Python venv). Key: `files/debug_db_key.hex` (debug builds only, written by `DebugDbKeyReceiver`).
- Log search strings: `Sending text:`, `Text received:`, `Fetched N envelopes from server`, `Batch Ack received:`.

## 7. How to work

1. Read the question. Find the relevant function with `grep`.
2. Find every caller. Fix the root cause.
3. Make a small change. No build (unless the owner says "derle").
4. Write a short note: which file, which line, why, what was verified, what was not.
5. Do not make things up. Say "I don't know, this file needs to be read".
6. Ambiguous decisions belong to the owner: list the options briefly, state your recommendation, and ask.

## 8. NOT VERIFIED / take care

- Findings under `reviews/` are historical. Line numbers may have moved. Read the line before fixing it.
- If `SECURITY.md` or `Description.md` conflicts with the code, the code is right.
- Every function name in this file exists in the code, but read the function before changing its behaviour.
- Update signing (`tools/sign-update.sh`, offline Ed25519 key): the owner runs it. Give the owner the command with `!` (e.g. `! cd <repo> && echo y | tools/sign-update.sh vX`), then refresh `dist/SHA256SUMS`. Never put the private key in the repo.
- Last checked against code: 2026-12-10, HEAD `3c071ac`, released version 9.2.0 (tag `v9.2.0`; later commits are on `main` only). Ask the owner before assuming that unreleased commits were built or device-tested.
