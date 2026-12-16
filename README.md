# Typeon

Typeon is a private messenger that runs without a central server. Phones talk to
each other directly over Tor, every message is end-to-end encrypted with keys that
also hold up against a future quantum computer, and there is no phone number,
email or account to sign up with. You add people by scanning a QR code.

It runs on Android. Linux and Windows desktops can be linked to your phone as
extra devices.

<p>
  <img src="docs/screenshots/chat-material-you.png" width="270" alt="A chat on Android using the system Material You colors">
  <img src="docs/screenshots/quick-reactions.png" width="270" alt="Double-tap a message to react">
  <img src="docs/screenshots/disappearing.png" width="270" alt="A disappearing message with its timer">
</p>

## What it does

- **Text, photos, files, voice messages and stickers.** Reply to a message by
  swiping it, react with a double tap, edit or delete what you sent. Select
  any mix of messages to copy, forward or delete them; open a photo in a
  zoomable preview. An unread divider and a jump button bring you back to
  where you left off.
- **Voice and video calls**, one to one or in a group, with screen sharing on
  Android. Call several contacts at once from the Calls tab.
- **Offline voice transcription** with Whisper, on your own device.
- **Message requests and introductions.** New contacts wait in an inbox. Share
  a contact to introduce two people you know. Give contacts a private callsign
  that only you see.
- **Groups** with their own encryption, and a shared whiteboard.
- **Disappearing messages** per chat, and **view once** photos and videos.
- **Scheduled messages.** Pick a time and the message is delivered then, even
  if your phone is off by that time (with a store-and-forward server). An outbox
  per chat lists what is scheduled or still on its way, to edit or cancel.
- **Search** across all chats, with filters for sender, chat, date and
  attachments, and a jump to the message.
- **Saved messages** for notes to yourself, **drafts** kept per chat, and
  pasting images and files from the clipboard (drag and drop on desktop).
- **Delivery info** for each message: who has it, who has read it, and a resend
  button for anyone it has not reached.
- **Private notifications.** A notification never shows a name or message text,
  only a count such as "3 new messages from 2 chats".
- **Auto-download control** per network and file kind, with a size limit. By
  default nothing downloads by itself on mobile data, and the limit is 50 MB.
- **Connection doctor** in Settings checks Tor, your servers and your own
  devices, and says what to fix.
- **Several devices.** Link a tablet or a desktop to your phone with a QR code,
  or with a text code when there is no camera. History, contacts and groups
  stay in sync.
- **Offline delivery.** When someone is offline, an optional store-and-forward
  server (which you can run yourself) holds the sealed message until they come
  back. The server cannot read it and does not learn who sent it.
- **Themes.** Material You colors from your system, or your own background,
  text and accent colors, a wallpaper with blur and dimming, custom fonts and
  text size. Accessibility: a high-contrast mode (bold text, black background,
  outlines in your accent color) and a switch that turns off all animations.
- **Eight languages**: English, Turkish, Spanish, Russian, Ukrainian, Hindi,
  Arabic and Simplified Chinese.

<p>
  <img src="docs/screenshots/tablet-wallpaper.png" width="420" alt="The same chat on a tablet with a custom wallpaper and accent color">
  <img src="docs/screenshots/tablet-material-you.png" width="420" alt="The same chat on a tablet with Material You colors">
</p>

## How it protects you

- **Encryption.** Each conversation uses a double ratchet with hybrid
  post-quantum keys: X25519 together with ML-KEM-1024 for key exchange, and
  Ed25519 together with ML-DSA-87 for identity signatures. Keys rotate every few
  minutes, so a key stolen today does not open older or later messages.
- **Network.** All traffic goes through Tor onion services, so the people you
  talk to and the servers you use never see your IP address. If Tor is blocked
  where you are, the app falls back to Snowflake or obfs4 bridges on its own.
  Optionally, chats can run over your local network: a LAN-only mode without
  Tor, or a per-contact "Direct on same Wi-Fi" switch that both sides must turn
  on.
- **Metadata.** Messages are padded to hide their length. The relay server sees
  sealed envelopes addressed to random mailbox ids, not names or contacts.
- **On the phone.** The database is encrypted with SQLCipher, and the key is
  sealed by a password you choose plus the Android Keystore. There is an app
  lock (fingerprint unlock optional once the password has opened the app), and
  screenshots are blocked on the lock, QR and pairing screens.
- **Panic wipe.** An optional home-screen clock widget: three quick taps and a
  Z-shaped slide erase Typeon from the phone and its linked devices.
- **Identity.** Each contact is verified once by QR code. After that, a changed
  key cannot slip in unnoticed.

The full threat model, including what Typeon does not protect against, is in
[SECURITY.md](SECURITY.md). The protocol is described in
[Description.md](Description.md).

<p>
  <img src="docs/screenshots/delivery-info.png" width="270" alt="Delivery info for a message">
  <img src="docs/screenshots/settings-network.png" width="540" alt="Tor bridge settings">
</p>

## Getting it

Download the latest release from the
[releases page](https://github.com/Yavuz-Kagan-Yadigar/Typeon/releases):

- `typeon-client-<version>.apk` for Android 10 or newer
- `typeon-linux-<version>.flatpak` for Linux
- `typeon-windows-<version>.zip`, a portable build for 64-bit Windows
- `typeon-server-<version>.apk` and `typeon-server-linux` for the optional server

Every release ships a `SHA256SUMS` file signed with the project's update key.
The Android app checks for updates itself, over Tor, and verifies that
signature before it offers anything.

The desktop apps cannot create an account. Install Typeon on your phone first,
then choose "Link to my phone" on the desktop and scan the code it shows.

## Running your own server

The store-and-forward server is optional. Without one, messages still arrive
whenever both sides are online. To run one, use the Android server app
(`p2p_messenger_android_server/`) on a spare phone, or the `typeon-server`
binary on any Linux machine. It is reachable only as a Tor onion service, so it
needs no open ports or static IP. See [typeon-server/README.md](typeon-server/README.md).

## Building from source

| Part | Where | Notes |
| --- | --- | --- |
| Protocol core (Rust) | `p2p_messenger_android/app/src/main/cpp/rust/` | Shared by Android, Linux and Windows |
| Android client | `p2p_messenger_android/` | Gradle, JDK 21, Android NDK, `cargo-ndk` |
| Linux client | `Linux/` | GTK 4 and libadwaita; build in the GNOME SDK, see [Linux/packaging/README.md](Linux/packaging/README.md) |
| Windows client | `Linux/` | Same crate, cross-compiled from Linux with llvm-mingw, see `Linux/packaging/windows/` |
| Server | `typeon-server/`, `p2p_messenger_android_server/` | Rust crate and its Android wrapper |
| Crypto primitives | `typeon-crypto/` | Ratchet, hybrid KEM and signatures |

## Status

Typeon is a personal project developed and tested on a handful of real devices.
It has had several rounds of code review but no independent security audit.
Each new major version may break compatibility with older ones, so keep every
device on the same version.

## License

Typeon is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version (GPL-3.0-or-later). See [LICENSE](LICENSE). Vendored third-party code
under `vendor/` and `Linux/patched/` keeps its own license.
