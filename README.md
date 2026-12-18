# Typeon

Typeon is a privacy and security first, feature rich peer-to-peer messenger. It does not require a central server: phones talk directly over Tor or LAN, messages are end-to-end encrypted with hybrid post-quantum keys, and there is no phone number, email address, or account to sign up with. You add people by scanning a QR code or entering a pairing code. When Tor is blocked, Typeon falls back to Snowflake or obfs4 bridges.

Android is the primary client. Linux and Windows desktops can be linked to your phone as extra devices, up to five active devices per identity. The desktop client is experimental.

There is no web or iOS client: neither platform lets an app run the Tor onion service that Typeon relies on. Ideas for a workaround is welcomed.

Download from the [releases page](https://github.com/Yavuz-Kagan-Yadigar/Typeon/releases).

## What it does

- **Messaging.** Text, photos, files, voice messages and stickers. Sticker folders and WhatsApp import. Reply, react, edit, delete, forward, and select messages. Search across chats with filters for sender, chat, date and attachments. Saved messages, per-chat drafts, clipboard paste, and drag-and-drop on desktop.
- **Calls.** Voice and video calls, one-to-one or in a group, with screen sharing on Android. Call several contacts from the Calls tab.
- **Groups.** Separate group encryption and membership management.
- **Whiteboard.** A shared whiteboard inside chats, with multiple pages, drawing and text.
- **Image and video editors.** Built-in editing before sending. The video editor has a timeline with cut, delete, speed control, clip arrangement, and importing multiple files into one clip. The image editor has freehand drawing with colors and brush size, crop, rotate, and blur.
- **Voice messages.** Offline transcription with Whisper. You can choose between three models, or import a model manually.
- **Contacts.** Add by QR code or pairing code. Message requests, introductions, and private callsigns only you see. When you share a contact, the recipient sees a placeholder until they approve; after approval the shared contact appears and is added automatically.
- **Privacy controls.** Disappearing messages per chat (off by default), view-once photos and videos, private notifications that show only counts, and an app lock with optional fingerprint unlock.
- **Panic wipe.** An optional home-screen clock widget: three quick taps and a Z-shaped slide erase Typeon from the phone and linked devices.
- **Scheduling and delivery.** Scheduled messages with a per-chat outbox. Per-message delivery and read state, plus resend for anyone a message has not reached.
- **Devices and network.** Link a tablet or desktop by QR code or text code; history, contacts and groups stay in sync. A connection doctor checks Tor, your servers and your devices. Auto-download controls per network and file type. By default nothing downloads on mobile data, and the size limit is 50 MB.
- **Censorship resistance.** Snowflake and obfs4 bridges when Tor is blocked.
- **Typeon server.** An optional self-hosted store-and-forward server that can run as an app on an old phone or as a Linux binary. It has its own settings screen, a join code and QR to enroll devices, a list of enrolled devices, and revoke and block controls.
- **Updates.** The Android app checks for updates itself, over Tor by default, and verifies a signed checksum before offering an update.
- **Recovery file.** Export an encrypted recovery file and import it on a new device to restore your identity, linked-device keys and history. The file is protected with a password using Argon2id.
- **Look and accessibility.** Material You or custom colors, wallpaper blur and dimming, custom fonts and text size, high-contrast mode, reduced motion, and eight languages.

See the sections below for how it protects you and how to run your own optional server.

## Screenshots

<table>
  <tr>
    <td align="center"><img src="https://github.com/user-attachments/assets/51e350cf-6f88-4d42-9a36-3306261fd214" width="270" alt="Chat list"><br><sub>Chat list</sub></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/06cbbfef-2aae-48b5-b0b8-5014fc24b2d4" width="270" alt="Chat conversation"><br><sub>Chat conversation</sub></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/773ef3be-cf5b-45fa-b952-f7583a4c370f" width="270" alt="Sticker picker with folders and WhatsApp import"><br><sub>Sticker picker with folders and WhatsApp import</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="https://github.com/user-attachments/assets/4d144243-15f6-4936-bb67-4511e8628a7f" width="270" alt="In-chat whiteboard with multiple pages, drawing and text"><br><sub>In-chat whiteboard with multiple pages, drawing and text</sub></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/e7f942e1-e67b-4548-9f45-b9ce81bcde4d" width="270" alt="High-contrast theme with on-device voice transcription"><br><sub>High-contrast theme with on-device voice transcription</sub></td>
    <td align="center"><img src="https://github.com/user-attachments/assets/9bc33795-f69d-4381-ae08-9d5897fbda5a" width="270" alt="Panic wipe widget disguised as a clock widget"><br><sub>Panic wipe widget disguised as a clock widget</sub></td>
  </tr>
  <tr>
    <td colspan="2" align="center" valign="middle"><img src="https://github.com/user-attachments/assets/6090c9ad-36a9-4597-b6ca-d4e5ff0b2064" width="560" alt="Experimental desktop client"><br><sub>Experimental desktop client</sub></td>
    <td align="center" valign="middle"><img src="https://github.com/user-attachments/assets/72889bdf-60cb-4279-8ed9-e55ba7ebdca5" width="215" alt="Typeon server running on an old phone"><br><sub>Typeon server running on an old phone</sub></td>
  </tr>
</table>

##Security & Privacy

- **Encryption.** Each conversation uses a double ratchet with hybrid post-quantum keys: X25519 with ML-KEM-1024 for key exchange, and Ed25519 with ML-DSA-87 for identity signatures. Keys rotate every few minutes.
- **Network.** Traffic goes through Tor onion services by default, so contacts and servers don't see your IP address. If Tor is blocked where you are, Typeon falls back to Snowflake or obfs4 bridges automatically. LAN-only mode and a per-contact "Direct on same Wi-Fi" switch are optional and off by default.
- **Metadata.** Messages are padded to hide their length. The relay server sees sealed envelopes addressed to random mailbox IDs, not names or contacts.
- **On the phone.** The database is encrypted with SQLCipher, and the key is sealed by a password you choose plus the Android Keystore. Screenshots are blocked on the lock, QR and pairing screens.
- **Identity.** Each contact is verified once by QR code. After that, a changed key cannot slip in unnoticed.

The threat model, including what Typeon doesn't protect against, is in [SECURITY.md](SECURITY.md). The protocol is described in [Description.md](Description.md).

## Running your own server

The store-and-forward server is optional. Without one, messages still arrive whenever both sides are online. To run one, use the Android server app (`p2p_messenger_android_server/`) on an old phone you already have lying around, or the `typeon-server` binary on any Linux machine. It is reachable only as a Tor onion service, so it doesn't need open ports or a static IP. See [typeon-server/README.md](typeon-server/README.md).

## Building from source

| Part | Where | Notes |
| --- | --- | --- |
| Protocol core (Rust) | `p2p_messenger_android/app/src/main/cpp/rust/` | Shared by Android, Linux and Windows |
| Android client | `p2p_messenger_android/` | Gradle, JDK 21, Android NDK, `cargo-ndk` |
| Linux client | `Linux/` | GTK 4 and libadwaita; experimental; build in the GNOME SDK, see [Linux/packaging/README.md](Linux/packaging/README.md) |
| Windows client | `Linux/` | Same crate, cross-compiled from Linux with llvm-mingw; experimental; see `Linux/packaging/windows/` |
| Server | `typeon-server/`, `p2p_messenger_android_server/` | Rust crate and its Android wrapper |
| Crypto primitives | `typeon-crypto/` | Ratchet, hybrid KEM and signatures |

## Status

Typeon is a personal project developed with ai and tested on a handful of real devices. It has been through dozens of code review rounds across 7 different LLM families, but no independent security audit. Each new major version (x.0.0) may break compatibility with older ones, so keep every device on the same version. Auto-update handles this, but outdated devices are extra load for up-to-date ones.

Ideas, bug reports and contributions are welcome.

## License

Typeon is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (GPL-3.0-or-later). See [LICENSE](LICENSE). Vendored third-party code under `vendor/` and `Linux/patched/` keeps its own license.
