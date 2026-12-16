# Typeon — Security & Network Architecture

Plain-language summary of how Typeon protects messages, how devices find and
talk to each other, and what remains a known, accepted limit. Where the code
and this file differ, the code wins. Wire details and constants:
`TECHNICAL_HANDOFF.md`. Protocol spec: `Description.md`.

---

## 0. Limits you should know first

These are deliberate trade-offs, each explained further down:

- **Your libp2p PeerId is persistent.** Contacts see the same PeerId every
  time. Servers never see it: each server gets its own PeerId of this device,
  and its own ids for everything, so two servers cannot link the device. The
  network is onion-only, so nobody learns your IP address from it, unless the
  user turns on one of the LAN options (section 5).
- **A store-and-forward server sees which enrolled device reads which
  mailbox, and when mail arrives.** Deposits and attachment downloads are
  anonymous, so for text and files it does not see who writes to whom, but
  timing can hint at it (see "What it can see"). Calls relayed through the
  server are not covered: they link caller and callee on that server. It never
  sees content.
- **The server history archive is not forward-secret.** A leaked archive key
  decrypts every record uploaded with it, and a server can serve an older
  revision of a record to a freshly linked device without it noticing.
- **Updates trust one offline key.** Every app installs an update only when
  the release's `SHA256SUMS` carries the owner's Ed25519 signature
  (`SHA256SUMS.sig`, made with `tools/sign-update.sh` on the owner's machine,
  public key pinned in `update.rs`). Signing checks that the GitHub tag matches
  the local tag, that the assets match `SHA256SUMS` and `dist/`, and that the
  APKs carry the release certificate. A build that CI poisoned from a clean
  commit is not caught; theft of the signing key is not caught either. Android
  also requires the APK signing key.
- **Disappearing and view-once messages are a convenience, not a guarantee**
  (section 8).

---

## 1. The short version

- Every message is encrypted **end-to-end** with a key that a passive
  eavesdropper, a relay or a server cannot derive.
- Every key exchange and every signature is **hybrid**: a classical algorithm
  (X25519 / Ed25519) combined with a post-quantum one (ML-KEM-1024 /
  ML-DSA-87). An attacker has to break **both**, including a future attacker
  with a working quantum computer.
- Chat messages carry **no signature**: the receiver knows who sent a message,
  but cannot prove it to anyone else (deniability).
- There is **no central server**. Devices reach each other only over Tor onion
  services (or, opt-in, over the local network) and exchange envelopes
  directly, peer-to-peer. An optional
  store-and-forward server, run by a user, holds mail for offline devices.
- Trust in a contact is established once, on first contact ("Trust On First
  Use" / TOFU), normally by scanning their QR code in person, and then
  cryptographically enforced on every packet after that.

---

## 2. Identity and keys

Each **device** (not each person) generates its own key material the first
time the app runs:

| Purpose | Algorithm | Notes |
|---|---|---|
| Signing (keys, devices, handshakes, group changes) | Ed25519 **+** ML-DSA-87 | Both signatures are produced and both are required and checked (`verify_hybrid_signature`). Chat messages are not signed (section 4) |
| Key exchange (deriving a shared secret) | X25519 **+** ML-KEM-1024 | Both secrets are mixed into every derived key |

A person's public identity (`identity_id`) is the fingerprint of their first
device. More devices (a tablet, a desktop) are tied to that same identity:
contacts trust the *identity*, not a single device.

**Fingerprint** = `SHA3-256(sign_pubkey_ed25519 || sign_pubkey_mldsa || kem_pubkey_x25519 || kem_pubkey_mlkem)`, shown to the user as Base32 in grouped blocks so two people can read it aloud and compare it (a "safety number", same idea as Signal).

### Why hybrid, and why Category 5

Post-quantum algorithms are mathematically newer than X25519/Ed25519 and
have not had 20+ years of public cryptanalysis. Running classical and PQ
algorithms *together*, and requiring both to hold, means a future break of
either one alone does not compromise the app. This is the approach Signal uses
in PQXDH.

Typeon uses **ML-KEM-1024 / ML-DSA-87** (NIST Category 5, roughly equivalent
to AES-256) for extra margin, at a modest bandwidth and CPU cost for the larger
keys and signatures. The crates are RustCrypto's `ml-kem` and `ml-dsa`, which
implement the final FIPS 203 / FIPS 204 standards.

---

## 3. First contact (pairing) and trust

A person you have never talked to is added by scanning their QR code (or, as
a fallback, typing their pairing code). The QR carries their identity, their
device's fingerprint, an onion address to reach them at, and a pairing nonce.
The full public keys arrive over the connection and must hash to the
fingerprint in the QR.

This is **Trust On First Use**: the first time you see someone's identity,
you trust that the QR code you scanned came from them. In-person scanning is
the intended path; anyone who can hand you a fake QR code can impersonate
someone at that first step. After that, every packet is tied to the keys you
trusted at pairing time.

- **The pairing code is a bearer secret.** A QR/manual code is valid for
  **24 hours**, counted until the reader's pairing packet arrives, with at most
  16 unused codes live (5-minute reuse step). It makes a contact of the first
  identity that uses it only; anyone who sees an unused code in that time can be
  that identity. The app tells the user so.
- **A refused code is reported.** A device that no longer honours a code
  (expired, replaced or already used) answers the reader's pairing packet with
  an unsigned `CodeRefused`, only over the direct connection and at most once a
  minute per peer. The reader acts on it only when it comes from the PeerId
  named in that code and the contact is still unproved; it then removes the
  half-made contact and tells the user. Nobody else can remove a contact with it.
- A pairing packet (`IdentityExchange`) is signed **for the recipient device**
  and carries a timestamp, so a captured pairing packet replays to no other
  device and only inside the receiver's freshness window.

### The device-trust decision tree

Every incoming pairing packet, handshake and message goes through the same
check (`evaluate_sender_device`):

- **New identity you have never seen** → TOFU: trust it; this is pairing.
- **Known, active device you already trust** → accepted.
- **A new device of an identity you trust, with a device-add signed by that
  identity's primary device** → accepted (this is how "link my tablet" works,
  no re-scan needed).
- **A new device with no valid signature proving the identity vouched for it**
  → flagged to the user as an unverified new device, and **not** trusted.

The header's `sender_identity_id` must match the identity recorded for the
sending device, so a paired contact cannot speak in another identity's name.

### Revoking a device

Only the identity's **primary (first) device** adds devices, revokes them and
deletes the account. A revoked device's ratchet session and keys are dropped,
and both the handshake path and the message path refuse anything from it. A
linked device that logs out asks the primary to revoke it. Desktops (Linux,
Windows) are link-only secondary devices: they never create an account or hold
device authority, so an unreachable desktop cannot cut off the others.

Revoking a contact's device is a soft action distinct from "delete contact":
the person and the chat history stay; only that device is cut off.

### Linking a second device

A new device shows a QR code; the primary device scans it and answers with a
signed `DeviceLinkGrant`, which hands the new device the identity, the
contacts, the groups and the archive key. Three checks tie the grant to that
QR code:

- The QR carries **16 random bytes** (`DeviceLinkRequest.nonce`). The grant
  must repeat them. They are shown on the screen and travel nowhere else, so
  only the device that scanned the code can produce them. Both screens also
  show a nine-digit compare code (PBKDF2 over fingerprint and nonce). Without
  a camera, the same request can be typed or pasted as a text code (base32
  with a 4-byte checksum); it carries the same nonce, so it is as secret as the
  QR code.
- The new device accepts a grant only while it is **showing the code**. The
  window closes when a grant is adopted or the QR screen is left, and the
  nonce is deleted with it.
- A device that already has contacts of another identity is **never** moved
  to a new identity by a grant.

---

## 4. Sending a message: the Double Ratchet

Once two devices have paired, messages between them use a **Double Ratchet**
(the core design of Signal), with one deliberate difference:

- Every message gets a fresh symmetric key from an advancing hash chain, so
  one message's key exposes no other message (forward secrecy within a session).
- **Every 5 minutes at most** (on this side's turn), the app runs a **full
  hybrid key exchange** — a new X25519 + ML-KEM-1024 pair — and rotates onto
  the result. Standard Double Ratchet implementations do only a classical
  Diffie-Hellman step; a full PQ exchange per rotation means an attacker must
  break the PQ scheme *repeatedly, at 5-minute intervals*.
- **Healing after a state compromise.** A stolen copy of one device's ratchet
  state is healed only by that device's own next rotation (fresh keys the thief
  never saw). Rotations take turns, and a side rotates on any outgoing ratchet
  packet, Acks included; a device that only reads over a live connection sends
  one Ack as a ratchet packet when its turn is due, so it heals too. Known
  limit: while the peer is offline the turn does not come back, so the sender
  keeps its keys until the peer answers. Someone holding the stolen state and
  the server's stored envelopes can read what was sent in that time.
- Payloads are encrypted with ChaCha20-Poly1305 under the ratchet key. The raw
  message header is the associated data, so the tag covers every header field.
- **Messages carry no signature (deniability).** The AEAD tag is the only
  sender authentication of a message packet. It proves to the receiver that
  the packet came from the other end of the session, but proves nothing to a
  third party: the receiver holds the same keys and could have made the packet
  itself. A packet made for one session does not open in another. Until a
  packet decrypts its header is only a claim, so a packet that arrives before
  the session exists is buffered only when its carrier is the claimed device
  (the libp2p peer id known for it, or the server mailbox only that device
  fills), and a packet that fails to decrypt starts a session reset only under
  the same condition.
- **Replays** fail: a consumed message key is deleted, duplicates are dropped
  by `message_id`, and a handshake must fall inside a ±10-minute freshness
  window and must not repeat a signature already seen.

### Starting a session: signed prekeys

Everything the initiator sends before the first reply is encrypted to the
recipient's key for that handshake. A handshake goes to a **signed prekey**,
not to the long-term KEM key:

- Each device makes a short-lived KEM key pair (X25519 + ML-KEM-1024), signs
  it with its long-term Ed25519 + ML-DSA-87 keys, and hands the public half
  out in every `HandshakeInit` and `IdentityExchange` it sends.
- The initiator encapsulates to that prekey and names it
  (`recipient_prekey_id`). Both prekey ids are inside the handshake
  signature, so a relay can neither swap the key nor strip the field.
- A new prekey is made every **7 days**. The secret half is deleted **21 days**
  after it was made: 7 days of being handed out, 7 days that a handshake can
  wait in a mailbox, 7 days of slack. On disk the secrets are sealed with the
  local storage key.
- If a handshake names a prekey the recipient does not have, the recipient
  starts the handshake from its own side, which also delivers its current
  prekey. That costs one extra round.

What this does **not** give:

- **It is not a one-time prekey.** A device taken today still holds the
  prekeys of the last three weeks. Per-session forward secrecy for the opening
  messages needs one-time prekeys and a server that hands each out once. Not
  implemented.
- **The first handshake can fall back** to the long-term keys
  (`recipient_prekey_id = 0`) when the initiator has not yet received any
  packet from that device. In a QR pairing the `IdentityExchange` normally
  arrives first, so the fallback is the exception. The responder rotates
  before its first send.
- A device whose local storage key cannot be loaded hands out no prekey,
  because it could not keep the secret across a restart.

### Groups

Group membership changes (`GroupUpdate`: add/remove a member, rename, change
avatar, hand over the founder role) travel inside the ratchet-encrypted
channel and are signed with **both** Ed25519 and ML-DSA-87 by the group's
founder. Only the founder can change a group. The signature proves the change
was authorized by the founder, not just sent by whoever relayed it.

**Who wrote a message, when it comes from someone else's copy.** A group
message reaches each member over that member's own 1:1 session with the
author, so a live message is authenticated by the session. Group *history* is
different: a device that joins late, or was offline, asks another member for
the rows it lacks, and that member could attribute any text to any name.

Group messages carry no author signature (deniability, as for 1:1 messages).
A history row that the answering member wrote itself arrived over its own
session and is trusted. Any other row is stored with a "relayed by <member> ·
unverified" marker shown on the bubble. A relayed row never replaces a row the
device already holds, and a member cannot relay a row under the asking user's
own name. When the author's own copy arrives later (live, an edit or delete,
the author's own history answer, or a sibling device's copy) the marker goes,
and the author's text wins if it differs.

The whiteboard is the deliberate exception (owner decision). A page that
another device relays carries each author's `WbPageSig` (Ed25519 + ML-DSA-87
over the stroke hashes), and a relayed stroke without a valid signature of its
author is dropped. So no member can draw under another member's name, but
whoever holds the page can prove to a third party who drew a stroke: board
drawings are not deniable.

Limits:

- A relayed row is only as true as the member who relayed it. The marker
  says so; nothing else checks it.
- The send time of a relayed row is the relaying member's word.
- A removed member keeps the messages they received before removal.

---

## 5. Network architecture (how devices find each other)

Built on [libp2p](https://libp2p.io/). There is no company-run server. Two
opt-in, disclosed exceptions: devices in "Node Mode" relay traffic for others,
and a user can point the app at a store-and-forward server that they or
someone they trust operates (section 6).

- **Onion-only transport.** The internet is reached only through Tor onion
  services (`arti`, the Tor Project's Rust Tor, with rustls). There is no TCP
  listener and no TCP dial: `.onion` dials go through arti, and inbound onion
  streams reach the swarm in-process (`tor::OnionListen`). No IP address of
  the device is advertised or dialled. Tor is mandatory: with Tor off the
  network does not start, unless LAN-only mode is on. UPnP and DCUtR are not in
  the build.
- **LAN options (opt-in).** Both use only private and link-local addresses,
  never a public IP.
  - *LAN-only mode* turns Tor off (after a restart): the device listens on
    TCP, announces itself by mDNS and dials only known devices on the local
    network. Anyone on that network sees the device's IP address, PeerId and
    that it runs Typeon. Servers are not reachable in this mode, so offline
    delivery waits.
  - *Direct on same Wi-Fi* is a per-contact switch with Tor still on. LAN
    addresses are exchanged, inside the encrypted session, only when **both**
    sides turned it on for each other. The TCP transport then dials only those
    addresses and keeps only that contact's PeerIds; the listener runs only
    while some contact has the switch on. No mDNS. That contact (and the local
    network) learns the device's LAN address. Tor, relays and servers remain
    the fallback.
- **Delivery.** Encrypted envelopes go point to point over
  `/p2pmessenger/envelope/1.0.0` to the peer's connected PeerId; if that fails,
  to the server; if neither works, into a retry queue. There is no gossipsub
  or other pub/sub.
- **Discovery.** Kademlia runs in client mode only: it looks things up but
  never joins anyone's routing table and publishes no records. Addresses come
  from the QR, stored per-device address hints, `AddressAnnounce` packets,
  known relays and the server.
- **Transport security — Noise.** Every connection is wrapped in a Noise
  handshake (classical X25519), independent of the hybrid message encryption.
- **Relays.** A device with "Node Mode" on runs a Circuit Relay v2 service,
  open to anyone, with libp2p's abuse limits (reservations, circuit count,
  duration, data caps). A relay blind-forwards Noise-encrypted bytes; it sees
  *that* two peers talk through it, and roughly how much and when. A device
  uses as relays only its own other devices in node mode (and a relay the user
  adds by hand), never a server, a contact's device or a stranger.
- **identify.** Peers learn only the device's onion address (no circuit, LAN
  or loopback address, so no relay or server is named) and a constant agent
  string. The radio-saver hint in keepalive answers goes only to known
  devices.
- **Reconnection.** The last working address of each contact device is kept
  on disk; a sweep every 15 s re-dials devices that have no live connection,
  and opening a chat or sending dials at once.

### Tor bridges (Snowflake, obfs4) — a fallback with a privacy cost

The fallback is active when the build ships `lyrebird`. Settings → Network hold
two optional boxes, Snowflake lines and obfs4 lines; an empty box means Tor's
built-in bridges. The tries run one at a time: the user's own lines (obfs4
lines together, Snowflake lines one by one), then the built-in list of each
empty box, obfs4 before Snowflake.

The app starts with a direct Tor connection and switches the running Tor
client to the bridge only after Direct has had 60 s of online, awake time
without becoming ready (no network at all does not count). On a censoring
network that first Direct attempt shows the network observer that this device
tried to reach Tor. To limit how often that happens, a block is remembered for
24 h (file `direct-blocked` in arti's state directory): starts within that time
go straight to the bridge. Once a process is on the bridge it never goes back
to Direct. A user who must never be seen connecting to Tor directly turns on
**Always use the bridge** (server: `TYPEON_SERVER_TOR_ALWAYS_BRIDGE=1`): the
app then starts on the bridge, never tries Direct, and fails closed. A bridge
that is not ready after 5 min of online time, at the start or after it died,
is parked for growing pauses (10 min doubling to 2 h), so a dead bridge does
not drain the battery. Each try that is not ready in time (90 s for obfs4,
5 min for Snowflake) moves to the next one.

### Channel padding is reduced for battery

arti runs with `PaddingLevel::Reduced`, and its idle padding interval is
stretched to 225-245 s (upstream allows at most 60 s; the vendored tor-netdir
lifts the cap, see `vendor/PATCHES.md`). Tor's padding is a defence against an
ISP that keeps netflow records of the connection to the guard; less padding
makes those records more useful for traffic analysis. The other vendored arti
patches are listed and risk-rated in the same file.

### Network limits

- **Not untraceable against a global passive adversary** (one who watches
  traffic entering and leaving the Tor network). This is a limit of Tor itself.
- **Reachability needs a reachable point.** Two strangers with no shared relay
  or server connect only through each other's onion services; if both are
  offline at different times, only a server bridges the gap.
- **The PeerId is persistent** (section 0): rotating it would break
  reconnection.

---

## 6. Optional store-and-forward server

A libp2p Circuit Relay only builds a *live* circuit; it stores nothing. With no
server, durability lives on the sender: retries with backoff for up to seven
days. That fails when a phone is off for a week or a device is brand new. A
server closes the gap. It is optional, not run by this project, and the app
works without one.

**What the server is.** Another libp2p peer speaking one extra protocol
(`/typeon/server/1.0.0`). It accepts sealed envelopes addressed to opaque
mailbox ids, stores them on disk, hands them to the recipient when it next
connects, and deletes them once the recipient acks. It inherits Noise and the
onion transport, so it runs on a spare phone behind carrier NAT with no port
forwarding, domain or TLS certificate. It runs as the Android server app or
the headless `typeon-server` binary.

### What it cannot see

- *Message content.* Envelopes arrive end-to-end encrypted and are sealed a
  **second** time under `HKDF(root_key, "…server-seal")` before the deposit,
  so the readable header fields (such as the sender device fingerprint) never
  reach the server's disk.
- *Exact sizes.* Mailbox envelopes, first-contact items and archive records
  are padded inside the AEAD with Padmé rounding (at least 512 bytes, overhead
  up to about 12 %). The server sees size classes; Acks, receipts and short
  texts look alike. Not padded: blob chunks, timestamps, item counts and timing.
- *Who is talking to whom, by name.* A session mailbox id is `mk_<hex>`, a hash
  of the reader's proof key, derived from the session's `mailbox_seed` (taken
  once from the first hybrid X25519 + ML-KEM root key). A fingerprint cannot be
  read from a box name, and a future quantum attacker with both devices' public
  keys cannot derive it either.
- *History and attachments.* Archive records are encrypted under a key derived
  from the identity's archive root key; attachment chunks stay encrypted under
  a per-file key that only travels inside sealed envelopes.
- *Who its users are.* Enrolment uses a **fresh key pair generated for that
  server alone** (Ed25519 + ML-DSA-87, both verified), never the device's
  identity keys, over a connection with **a libp2p identity of its own** for
  that server (random, never the PeerId contacts dial). The server gets an
  anti-Sybil gate (the join code) and a revocation handle, and nothing that
  identifies a person.
- *What other servers see.* Threat model: every operator may be hostile and
  may share its records with other operators. Every id a server sees is
  derived for that server alone (HKDF over the server's PeerId): enrollment
  PeerId, mailbox ids, deposit secrets, envelope seals, archive buckets, wire
  ids and purge secrets, blob ids, call relay boxes and relay packets. Two
  operators that compare their databases find no common value. Purge secrets
  go only to the server that holds the history. A sender deposits only at the
  servers the recipient device listed (`InboundServers`), so a server never
  receives a box it does not host.

### What it can see, and can do

- Sizes (as Padmé classes), timing and volume of everything that passes through.
- Which `PeerId` registers and polls which mailbox ids. Each device registers
  only its own **inbound** boxes: one per contact device and direction. The
  sender never registers the box it writes to, and it deposits **anonymously**:
  a fresh throwaway libp2p identity per connection, its own Tor circuit, no
  enrollment, authorised only by a per-box deposit secret whose hash the reader
  registered. So the server sees "box X (read by enrollment B) got mail", not
  who sent it. What still leaks:
  - **Timing.** A deposit into B's box followed soon after by a deposit from B
    into another box, or A's enrollment connection being active just before,
    can link A and B statistically, more so on a server with few users.
  - **One burst, one sender.** Deposits that share an anonymous connection
    (everything queued for that server while it is open, up to 30 s idle) share
    its PeerId and circuit, so the server knows they came from one device. The
    next burst has a new identity. A group message fans out in one burst, so
    the server learns the set of boxes one sender writes to: the group's
    member devices, as box ids. One connection per box, or random delays, would
    cost a Tor circuit and radio time each; Typeon does not pay that.
  - **Fetch-then-ack timing.** B fetches over its enrollment connection, then
    deposits Acks/receipts into A's box over an anonymous one moments later.
    Non-urgent packets (Ack, Seen, read state) wait for an open anonymous
    connection or the next radio window, which blurs this a little.
  - **Boxes per reader.** The number of inbound boxes an enrollment reads is
    about its number of contact devices; their activity profiles stay visible.
  - **Attachments: the upload is enrolled, the download is not.** The sender's
    enrollment uploads the blob (its quota pays for it). Recipients fetch its
    chunks with `BlobGet` over the anonymous connection, so the server sees
    "enrollment A uploaded file X, some peers downloaded it", not who. Timing
    still hints.
  - **Call relay is not covered.** Call media relay frames go over the
    caller's enrollment connection to the callee's relay box. That links the
    two ends on that server. "The server cannot see who talks to whom" holds
    for text and files (up to timing), not for calls.
  The deposit secret is no secret from the server (it sees it on each
  deposit); it only keeps others who learn a box id from writing to it.
- **Who made first contact with whom, by device fingerprint.** `Handshake` and
  `IdentityExchange` are stored unsealed and name their sender; they carry
  public keys and signatures, no secrets. The id of a first-contact mailbox is
  keyed with the pairing code's nonce, so the operator cannot compute it from a
  fingerprint, and `Register` needs a signature by the mailbox key, so nobody
  else can read or occupy it.
- It can **serve an old revision of an archived message** to a device that
  restores its history from nothing: an edited or deleted message comes back
  in its earlier form. The seal proves which revision a record is, not that it
  is the newest. A device that already holds the message is not affected.
- It can **drop, delay, reorder or withhold** messages. This is contained,
  not eliminated: an ordinary message goes direct when the peer is connected
  and gets a server copy only when no Ack arrives within 1.5 seconds. Pairing
  handshakes, ratchet-rotation announcements and call signals take both paths
  from the start. A censoring server degrades delivery to "slower, over
  peer-to-peer", never to "lost".
- It **cannot forge or modify** anything: a modified byte makes the envelope
  fail its AEAD tag — a denial, not a forgery. Replaying an old envelope fails
  too (consumed keys, `message_id` dedup).
- **A contact plus an operator.** A contact knows the box ids it deposits to
  at a server (it derives them). With that operator's help it can tie the
  enrollment that reads them to a person, and then see that enrollment's other
  boxes and online times, on that one server only; other servers stay
  unlinkable. Accepted: one enrollment per contact, or anonymous reads, would
  cost a Tor circuit per contact or the server's push.
- **Archive buckets reveal record counts.** Records are grouped into
  per-conversation, per-month buckets, so a server can count how many records
  a conversation produced each month. Bucket ids are hashes of per-bucket purge
  secrets derived from the archive key, so only the account's own devices can
  purge a bucket.
- **Blob ids and archive bucket ids are capabilities:** anyone who learns one
  can fetch it.
- `sent_at_ms` of archive records is stored in the clear (open by decision).

Residual linking that per-server ids do not remove:

- **Poll timing.** One enrollment's fetches and acks can be matched in time
  with a contact's deposits.
- **Group burst.** A group message's deposits to one server share one
  anonymous connection, so that server learns the set of member boxes.
- **Group members** learn each member device's onion address and PeerId (P2P
  dialing needs them).
- **Contacts learn your servers.** `InboundServers` tells every contact device
  where you read mail.
- **A global passive adversary** watching Tor entry and exit timing is out of
  scope, as for Tor itself.

### Is everything on the server post-quantum encrypted?

- *Pending messages*: both layers derive from the ratchet `root_key`, which
  comes out of the hybrid X25519 + ML-KEM-1024 handshake, and the mailbox id
  from the hybrid `mailbox_seed`.
- *Archive and attachment bytes*: 256-bit symmetric keys (ChaCha20-Poly1305).
  There is no public-key operation to break, and the keys travel only over the
  hybrid channels or inside the Argon2id-protected recovery file.
- *First-contact envelopes* reach the server readable, as described above.
- *The transport* between client and server is libp2p Noise (classical
  X25519), like every connection this app makes; it sits over content that is
  already hybrid-protected.
- *Metadata* (sizes as classes, timing, PeerIds) is not encrypted.

### Server-side history is a separate switch

A stored *delivery* envelope cannot double as history: the ratchet message key
is destroyed on decryption, and a newly linked device never held those keys.
History is therefore re-encrypted by the client under a long-lived **archive
root key** — one per identity, kept in the platform keystore, passed to sibling
devices over the encrypted device sync channel, and included in the recovery
file.

That key is **not forward-secret**. If it leaks, every message archived to a
server up to that point is readable. Live messaging keeps full hybrid
forward secrecy; only the archive gives it up. This is the same trade Signal's
secure backups and WhatsApp's encrypted backups make. So "Store history on
this server" is a separate switch, off by default, next to a plain-language
warning. Turning it off or removing the server asks the server to purge the
archive; no client can *prove* a server deleted anything. Archive rows expire
13 months after their last write.

### Server operation

- **Joining.** A public join code (`typeon-server:<address>#<token>`) lasts
  3 days; only its SHA-256 is stored, so every time it is displayed a new one
  is minted and the previously shown code dies. It is a bearer token: anyone holding it
  can enrol until the operator rotates it. Rotating does not affect enrolled
  devices. Limits: 16 active enrolments by default, 60 public enrolments per
  hour, idle enrolments put to sleep after 30 days. Quotas are split per device.
- **Revoke = block.** Revoking an enrolled device puts its enrol key on the
  block list. A reinstall (new PeerId, new enrol key) with a still-valid join
  code gets back in, so a real ban means **rotating the join code**.
- **The onion address is the server's identity.** Uninstalling the server app
  wipes it and every enrolled device's token; all devices must re-enrol.
- **Data at rest.** The Android server app keeps its database in SQLCipher
  (random key wrapped by an Android Keystore AES key). The Linux
  `typeon-server` stays plain unless `TYPEON_SERVER_DB_KEY` (64 hex) is set;
  there, protect the disk. One process per data directory (`server.lock`).
- **Server app lock.** A PIN (at least 6 characters, PBKDF2-HMAC-SHA256,
  600,000 iterations) guards the join code, device list and settings. The
  server app sets `FLAG_SECURE` unconditionally because the join code is a
  bearer token.
- **Rate limits.** Per-peer request budgets, a global Enroll/Rebind verify
  budget, per-box deposit windows (admitted last, after every quota check),
  a per-owner window over all of an enrollment's boxes (10 000 deposits an
  hour), a global anonymous-request bucket charged before the lookup on
  `Deposit`/`Cancel`/`BlobGet` (misses included; 8 anonymous misses on one
  connection disconnect it), and per-connection and global chunk budgets.
- **Scheduled messages.** The server holds a scheduled item until its due time
  (at most 30 days ahead, 32 per box). It learns that due time, as it learns
  any deposit time. The content is sealed with a key the recipient got over the
  ratchet, not with the ratchet itself. A recipient device that lists no server
  gets no server copy: the sender's own device keeps the content and sends it
  when due.
- **Accepted server items:**
  - SQLite runs inline on the server's event loop: a slow disk delays all peers.
  - Node mode relays circuits for strangers: by design, and opt-in.
  - The server stores each client's libp2p `PeerId`: servers can link the
    same device across servers.
  - The join token is stored only as a SHA-256 hash, so the code cannot be
    re-shown from storage: displaying it mints a new one (and kills the old).
  - The server app holds a wake lock and a Wi-Fi lock while running (timed,
    10 minutes at a time, renewed by a watchdog only while the core reports
    running): without them Doze drops the Tor circuits.
  - An installed binary is replaced only after `install-staged` checks the
    update signature, hash and version.

---

## 7. Local storage

- **Database.** Chat history, contacts and ratchet state live in an SQLCipher
  database on the device; history, ratchet state, skipped keys and file keys are
  also sealed row by row. There is no cloud sync. Android backup is off
  (`allowBackup=false`, `fullBackupContent=false`, and
  `data_extraction_rules.xml` excludes everything on API 31+).
- **Android key chain and vault.** An AES-256 key in the Android Keystore
  (StrongBox first, TEE fallback) wraps the secret key bundle and the storage
  key. Every blob it writes is also sealed with a random **vault key**. The
  vault key sits in `vault2.enc`, sealed with
  `HMAC_keystore(Argon2id(app password, 64 MiB, t = 3))` and then with its own
  Keystore key. So every password guess needs an Argon2id run *and* a Keystore
  call on this phone: a copy of the files cannot be attacked offline, and root
  access with the app's Keystore keys still needs the password. The password
  is stored nowhere. After a reboot or process kill the database stays closed
  until the password is entered; a full-screen prompt asks for it. 5 free
  attempts, then a growing wait. Password rules: at least 8 characters, lower
  and upper case, one non-alphanumeric character, and not mostly keyboard runs,
  sequences, repeats or common words.
- **Tamper defence (release builds).** The process is made non-dumpable at
  start (`PR_SET_DUMPABLE 0`: no same-uid ptrace, no `/proc/<pid>/mem` read, no
  core dump). On every poll turn and before every unlock the app looks for a
  tracer, for Frida/Xposed/LSPosed/Substrate libraries in its memory map and
  for Frida thread names. On a hit the vault key is zeroed, a notification says
  why and the process exits; unlock is refused while the tool is there. Rooted
  phones as such are not refused. Best effort: a tool that hides from these
  checks is not seen, and memory of a running, unlocked process stays the limit.
- **Desktop vault.** Linux keeps the vault key in Secret Service (GNOME
  Keyring / KDE Wallet), with an optional passphrase; Windows keeps it in a
  DPAPI-sealed file (`vault-key.dpapi`).
- **In-memory key hygiene.** The crypto crates (`ml-kem`, `ml-dsa`,
  `x25519-dalek`, `ed25519-dalek`) build with their `zeroize` feature, so
  identity and ratchet key pairs are overwritten when dropped. The values they
  cannot see — the ratchet `root_key`, chain keys, skipped keys, each message
  key, and the secret-key bundle crossing the JNI boundary
  (`SecretKeyBundle`, which has no `Debug` derive) — are zeroized explicitly.
  This covers Rust-owned memory only, not OS copies or what the Kotlin side
  briefly holds while unwrapping the bundle.
- **Screenshots: owner rule.** The client sets **no** `FLAG_SECURE` on
  ordinary chat, list and settings screens. It sets the flag, in release builds
  only (`P2PApplication.setSecure`), on the link-device QR, QR scan, camera and
  lock screens; on every screen below Android 13 (no recents opt-out there); on
  the chat screen and media viewer while a disappearing or view-once message is
  shown; and on the image editor dialog.
- **Recovery file.** It holds every long-term secret key, encrypted with
  Argon2id (64 MiB, 2 iterations, 1 lane) + ChaCha20-Poly1305; the password
  must be at least 12 characters. Import checks the Argon2 parameters before
  any work. Anyone with the file and its password can act as that identity, so
  it is a last resort; device linking is the normal path.
- **Notifications** say only "new message" — neither sender nor text — unless
  the user turns message text on. A disappearing or view-once message never
  shows its content.
- **Clipboard.** `SensitiveClip` marks a copy sensitive and clears it after
  60 s if it is still ours; while the app is in the background (where Android
  hides the clipboard) it retries for up to about 2 hours. A killed process
  leaves it on the clipboard, and other apps can read the clipboard before the
  timer fires.
- **Drafts** are kept per chat in the encrypted database on this device only;
  they are never synced.
- **Biometric unlock** (on by default, can be turned off; strong biometrics only) unlocks the app lock
  only while the vault is already open in the running process. After a reboot
  or process kill the password is always needed.
- **Panic wipe.** The optional home-screen clock widget is a working clock; three
  quick taps and a Z-shaped slide wipe the app: the primary device first tells
  its linked devices to wipe themselves (`RemoteWipe`, taken only from the
  primary) and removes its servers (archive purge, mailboxes unregistered),
  for at most about 3 s, then deletes the recovery files it wrote and all
  local data. It is best effort: an unreachable server or an offline linked
  device acts later or not at all.
- **Display over other apps.** The client asks for `SYSTEM_ALERT_WINDOW` only
  to start the password screen when the vault is locked.
- **Metadata on sent media.** The core strips EXIF/GPS from JPEG, PNG, JPEG XL
  and WebP, and refuses a JPEG/PNG whose metadata cannot be parsed. Android and
  the desktop also re-encode or remux other images, video and m4a audio. A file
  that can be neither stripped nor re-encoded is sent unchanged only after the
  user confirms "send with metadata?". ICC profiles and orientation are kept.

---

## 8. Disappearing messages and view once

- A chat can have a disappearing mode (10 s to 1 week), set per device. Each
  message carries its own timer (`expire_secs`). A received message counts down
  from when it is on this device's screen (a file only once it is downloaded);
  an unopened one goes after 1 day, or after its own timer when longer. The
  sender's copy counts from sending.
- A view-once photo or video carries no preview, always has the 1-day unread
  cap, opens once in the protected viewer, and is deleted when the viewer closes
  or leaves the foreground; an "Opened" row stays. The sender cannot open its
  own copy.
- Such rows never go to the server archive, history answers, recovery files or
  chat previews. Expired rows stay as tombstones, so late copies cannot bring
  them back. A sent file's encrypted copy is kept until the cap so an offline
  receiver can still download it.
- The client blocks copy, forward, quote, save and selection, and sets
  `FLAG_SECURE` while one is shown. Desktops cannot block screenshots, so they
  show only a placeholder.
- **This is a convenience feature, not a guarantee.** A receiver can still
  photograph the screen, use a rooted or modified client, or keep a copy of the
  database; the server may hold the sealed delivery envelope until the receiver
  acks it or it expires (14 days). The timer runs on each client's own clock.

---

## 9. Calls

- Call signals are ratchet messages, sent once over the direct path and the
  server at the same time. Each participant makes a fresh 32-byte media key per
  call, and every recipient gets its own derived key, so a member cannot seal
  packets as another member.
- Media goes over a direct libp2p stream, or through the server relay when there
  is no direct link or the direct Tor circuit stalls; the relay forwards only to
  a connected target and stores nothing. Relayed calls link caller and callee
  for that server (section 6). A relay copy is sealed per server (its own box,
  stream id and key) and goes only to servers the receiving device listed. Each
  receiver reports which relay it receives from; the sender then uses only that
  one, and every allowed one again when the reports stop naming it. One
  direction's path never chooses the other's, so a server cannot black-hole a
  direction by passing only the reverse one.
- Group calls are re-offered to absent members while the call runs, so they
  can join ("Attend"); `Ended` and `Joined` stop the ring on other devices.

---

## 10. Updates and release signing

- Every app checks the project's GitHub `releases.atom` over Tor about every
  20 hours. An update is installed only when `SHA256SUMS` carries the owner's
  offline Ed25519 signature (`SHA256SUMS.sig`); the public key is pinned in
  `update.rs`. A release without the signature counts as unpublished. TLS uses
  webpki roots, not the OS store.
- A stable tag is compared with stable versions and a beta tag with beta
  versions; a floor stops a downgrade below the newest verified version of
  that kind.
- Release APKs are signed only by `sign-release.sh` (private key of the v3
  rotation lineage). Gradle leaves the release build unsigned, because the
  debug key tracked in the repo would let anyone with the source sign an
  update. Every tag, pre-release or not, builds release artifacts in CI; debug
  builds are debuggable and stay on local test phones.

---

## 11. Open by decision

- Server `sent_at_ms` of archive records stays in the clear.
- Blob and bucket ids are capabilities for anyone who learns them.
- Clipboard self-clear covers only the running process.
- No one-time prekeys (section 4).
- Board drawings are signed and therefore not deniable (section 4).
