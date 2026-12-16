# Typeon P2P Messaging Protocol

> This is the protocol design spec. Where it disagrees with the code, the code is right.
> Wire details and constants: `TECHNICAL_HANDOFF.md`. Threat model: `SECURITY.md`.
> - Delivery is direct envelope → server deposit → retry queue (sections 4.4, 7). There is no gossipsub; "topic" below means a mailbox id only.
> - Server protocol version 12 (11 also accepted), server DB schema 10.
> - Desktop clients (Linux, Windows) are link-only secondary devices.

## 1. Identity

**Decision: a two-layer identity model.**

```
Identity (person)  →  1..N Device (device)
```

- **Identity**: who the user is. Contacts and groups trust an Identity, not a device.
- **Device**: each physical device generates its own key pair (see 1.2) and has
  its own fingerprint. One Identity may have several Devices
  (phone + laptop + desktop).

```
Identity {
  identity_id: bytes[32],          // fingerprint of the first device, NEVER changes
  devices: [
    {
      device_fingerprint: bytes[32],
      device_name: string,          // "Ahmet's phone"
      added_at: timestamp,
      status: Active | Revoked,
    }
  ],                                 // max 5 Active devices (see note below)
  primary_device: bytes[32] | null, // see 1.6, authority to add/remove devices
}
```

**Decision: at most 5 Active devices per Identity.** Reason: the cost of pairwise
multi-device messaging (section 1.7.1) grows multiplicatively with device count
(N_A × N_B encryptions/sends). 5 devices is a reasonable real-world ceiling
(phone, laptop, desktop, tablet, spare phone) and keeps the cost predictable.
`Revoked` devices do not count; when a 6th Active device is wanted, one of the
existing devices must first be revoked.

- `identity_id` is fixed to the fingerprint of the person's first device and
  never changes. When someone talks to this person, they always trust the same
  `identity_id`; they do not check which device is currently active.
- Contacts (Contact) and groups are stored by **identity_id, not
  device_fingerprint** (see sections 2 and 5).

### 1.1 Key pairs

Each **device** (Device) holds two separate key pairs for two purposes:

| Purpose | Algorithm | Use |
|---|---|---|
| Signing (authentication) | Ed25519 + ML-DSA-87 (hybrid) | Message/packet signing, basis of the fingerprint |
| Key exchange (KEM) | X25519 + ML-KEM-1024 (hybrid) | Session key derivation, forward secrecy |

**Why hybrid (classical + PQ together)?**
- Pure PQ algorithms (ML-DSA, ML-KEM) are relatively new. If a cryptanalytic
  break is found, the classical algorithm (Ed25519/X25519) is a fallback layer.
- Security = both the classical AND the post-quantum security must be broken
  (the combined key is derived by hashing the outputs of both algorithms).
- This matches Signal's PQXDH approach and general industry practice.

### 1.2 Fingerprint (device identity)

```
fingerprint = SHA3-256( sign_pubkey_ed25519 || sign_pubkey_mldsa || kem_pubkey_x25519 || kem_pubkey_mlkem )
```

- Raw fingerprint: 32 bytes.
- Format shown to the user: **Base32, in groups of 5, uppercase**.
  Example: `XJ4K2-9QWRT-7YHBM-3ZPLC-VN8DF-...` (about 52 characters total, 8 groups)
- Short verification code (for reading aloud): **8 groups of 5-digit numbers**
  derived from the first 16 bytes of the fingerprint (`format_short_code`; 8 bytes
  would have made collision search feasible). Similar to Signal's "safety number"
  format, it makes comparison by eye easier.
- **Identity code** (the "my contact code" shown to the user): `identity_id` is
  shown in the same format. In TOFU matching, this code is shared, not the
  fingerprint of a single device.

### 1.3 QR content (first pairing package)

The QR code carries a CBOR (compact binary) encoded structure with these fields:

```
PairingPackage {
  version: u8,
  device_name: string,           // user-friendly name, e.g. "Ahmet's phone"
  sign_pubkey_ed25519: bytes[32],
  sign_pubkey_mldsa: bytes[~2592],
  kem_pubkey_x25519: bytes[32],
  kem_pubkey_mlkem: bytes[~1568],
  fingerprint: bytes[32],        // derived from the above, for verification
  known_nodes: [Multiaddr],      // node list this device knows (max ~10)
  timestamp: u64,
}
```

QR capacity is a real constraint. ML-DSA/ML-KEM public keys are much larger than
classical keys (ML-KEM-1024 ~1568 bytes, ML-DSA-87 ~2592 bytes). In this raw form
they may not fit in a single QR code.

**Decision: fingerprint-only QR.**
```
QRPackage {
  version: u8,
  device_name: string,
  identity_id: bytes[32],        // the person's identity
  device_fingerprint: bytes[32], // this device's own fingerprint
  rendezvous_node: Multiaddr,    // one known address, enough to connect
                                 // (no relay or server addresses: a code does not
                                 // reveal which servers its maker uses)
  pairing_nonce: bytes,          // bearer secret, see 1.4
}                                // code: version 3
```
- The QR stays small, and scanning is instant and reliable. Multi-QR / gallery
  transfer is not used (ordering risk, scanning friction).
- The full public keys are downloaded from the other side once the connection is
  set up. The hash of the downloaded keys is compared with the `fingerprint` in the
  QR; if they do not match, the connection is rejected. This adds an extra
  round trip but does not weaken security (the fingerprint is already the
  primary verification point of TOFU).

### 1.4 Manual entry format

```
identity_id|device_fingerprint|nonce|device_name|rendezvous_node
```
A single-line, `|`-separated pairing code with 5 fields (`process_manual_entry`).
`nonce` is hex (the pairing code is a bearer secret, see below).

The device shows both the QR and this text on its own settings screen (copyable).

**Pairing code lifetime:** the `nonce` of a QR/manual
code is a bearer secret. It is valid for **30 minutes** (`PAIRING_WINDOW_MS`), counted
until the reader's `IdentityExchange` arrives, and makes a contact of the **first
identity** that uses it only (`bind_pairing_nonce`). At most 16 unused nonces are
valid at the same time (`MAX_UNUSED_PAIRING_NONCES`; a code produced again within
5 min reuses its nonce, `PAIRING_NONCE_REUSE_MS`). Anyone who sees an unused code
can pair with it until it expires; the user must be told this clearly. A contact
deleted on this device comes back only through a code issued after the deletion.
A reader whose code is never answered loses the half-made contact after one window
and is told the pairing failed; until then it keeps redialing the code's device.
A device that receives an `IdentityExchange` for a code it no longer honours
(expired, replaced, or used by another identity) answers with
`NetworkEnvelope::CodeRefused { device_fingerprint }` (unsigned, direct connection
only, at most once a minute per peer). The reader takes it only from the PeerId
named in that code, while the contact is still unproved, and then removes the
half-made contact at once and tells the user to ask for a new code.

### 1.5 Adding a device (new Device, to an existing Identity)

When a user wants to add a second device (e.g. a laptop):

```
1. The new device generates its own key pair → it becomes its own device_fingerprint.
2. The new device shows a "add device QR":
   DeviceLinkRequest {                    // code: version 3
     device_fingerprint: bytes[32],
     device_name: string,
     nonce: bytes[16],                    // proves the grant answers THIS QR
     rendezvous_node,                     // no relay or server addresses; no public keys: they arrive in IdentityExchange
   }
   Both screens also show a nine-digit compare code (PBKDF2 over fingerprint + nonce).
   The same request is also shown as a text code for typing or pasting when the
   primary has no camera: Crockford base32 of the request CBOR plus a 4-byte
   SHA-256 check, in dash-joined groups of 5.
3. The primary (root) device READS this QR (so approval is given by the
   existing device, not the reverse direction. This makes an attacker's
   "add a fake device" request meaningless, because approval always comes from
   an already trusted device).
4. The primary device signs a DeviceAdd packet (only the primary device can):
   DeviceAdd {
     identity_id: bytes[32],
     new_device_fingerprint: bytes[32],
     added_by: bytes[32],            // fingerprint of the primary device
     signature: bytes,
   }
5. DeviceAdd is sent to the new device over the direct connection AND propagated
   to all contacts/groups that trust identity_id (see sync in 1.7).
6. The new device is part of identity_id; contacts recognise it as a message
   recipient too.
```

### 1.6 Device removal / revocation (Revoke)

- **Only the primary (root) device revokes** another device of
  the same Identity (`status: Revoked`); the same holds for adding a device and for
  deleting the account. A linked device that logs out sends `DeviceLeaving` and the
  root revokes it. So an unreachable or compromised secondary cannot cut off the
  others, and desktops are link-only. Losing the primary device is a recovery-file case (1.8).
- **Panic wipe:** the primary device can send `SiblingEcho { body: RemoteWipe }` to its
  active linked devices (acked and retried like other sibling echoes). A linked device
  takes it only from the identity's primary device and erases all its local data; the
  primary itself ignores it.
- Revocation is propagated to all other Active devices and known contacts/groups
  through a signed `DeviceRevoke` packet.
- A revoked device is treated as unable to produce valid signatures or
  encryption. The other side rejects new messages from that device (past messages
  are not affected; this is consistent with the fingerprint-change logic in 2.2).
- **Last-device revocation is blocked**: an Identity must keep at least one Active
  device (otherwise the identity becomes unrecoverable). Exception: adding a new
  device with the recovery file from 1.8.

### 1.7 Synchronisation between devices

When a new Device is added, or consistency between existing devices is needed,
the following data is synchronised:

```
SyncPayload {
  contacts: [SyncedContact],     // see section 2.1
  groups: [Group],               // see section 5.2 (serialised Group records)
  siblings: [SyncedDevice],      // the other devices of the same identity
  sibling_proofs: [DeviceAddProof], // proof for every sibling except the first device
  archive_root_key: bytes?,      // server archive root key (belongs to the identity)
  name_changed_at_ms: u64,       // timestamp of the last account-name change
  own_revokes: [DeviceRevoke],   // revocations of this identity's devices
  blocked: [identity_id],        // blocked identities
  removed_groups: [group_id],    // groups left or deleted (so a stale update cannot bring them back)
}
// Note: ratchet state and message history are NOT carried in SyncPayload; devices
// set up their own device-pair ratchets (1.7.1), and history is requested
// separately with `SiblingHistoryRequest/Response`. The code has no
// "history sync on/off" setting.
```

- Sync is carried over the device's own 1:1 ratchet session established between
  devices (so device-to-device traffic uses the same encryption/signing mechanism
  as user-to-user traffic; no separate channel is invented).
- The first sync is a full copy; afterwards only the **delta** (changes) is sent
  (new contacts, new groups, ratchet progress).
- Message history is not sent in `SyncPayload`; it is requested separately with
  `SiblingHistoryRequest/Response`. There is no "history sync on/off" setting.

#### 1.7.1 Ratchet state sync and conflict resolution

This is the **riskiest** part of full synchronisation: if two devices talk to the
same person at the same time, the ratchet chain could conflict. The solution is
similar to Signal's Sesame approach:

```
Instead of one logical ratchet for each (Identity_A ↔ Identity_B) pair,
EVERY device of Identity_A holds a SEPARATE ratchet session with EVERY device of Identity_B:

  (device_A1 ↔ device_B1), (device_A1 ↔ device_B2),
  (device_A2 ↔ device_B1), (device_A2 ↔ device_B2), ...
```

- So "messaging between people" is really modelled as the **sum of pairwise ratchet
  sessions between device pairs**. This is the same principle as the group
  messaging logic in section 5 (pairwise), applied to "the devices of the same
  person" instead of "group members".
- When sending a message, the sending device sends a separately encrypted copy,
  using its own ratchet session, to **every Active device** of the recipient Identity.
- There is **no** conflict risk, because each device pair runs its own independent
  ratchet chain. The case "two devices wrote at the same time" becomes, in daily
  use, "the same message was encrypted and sent twice on two different device
  pairs"; the ratchet mathematics is not broken.
- The cost: N_A devices × N_B devices of encryption/sending (for small N, e.g. 2×2,
  the cost is negligible).
- The read status / "my other device has also seen this message" sync is
  designed below. It is not a new architectural
  layer; it needs only a small addition to the two existing mechanisms (normal
  messaging + SyncPayload).

**Read receipt to the other side** (part of normal message traffic):
```
Seen {                           // `MessageContent::Seen`; the reader is the packet's sender_identity_id
  target_message_id: string,
  group_message_local_id: string?,  // set for group messages
}
```
It is sent encrypted like other `MessagePacket`s; no separate channel is
invented. **Which device it was read on is not shown in the interface.** However,
every `MessagePacketHeader` carries `sender_device_fingerprint` in the clear (see
section 3.3), so a `Seen` packet reveals which device saw it at the network/server
level. As soon as **any** of the person's Active devices reads the message, a single
"seen" state is triggered for that person.

**Display format**: simple, one line per person.

```
{display_name}  seen  {read_at}

example:
Ahmet  seen  14:32
```

- In a 1:1 chat: the moment the other side reads it from **any device**, a single
  "seen" mark appears (which device it was does not matter and is not shown).
- In a group chat: the "all seen" summary is complete once **at least one device
  of every member** has read it; a per-person list can be viewed if requested, but
  device details are still not shown.
- `display_name` is the alias the receiving side gave that person (section 2.1
  `Contact.display_name`).

**"Read" sync between your own devices**
(a small addition to the `SyncPayload` in section 1.7):
```
// In code: a separate `ReadStateSync` message (not a SyncPayload field) — a persistent
// "read" watermark; sent store-and-forward to sibling devices and to the other side.
ReadStateSync {
  conversation_identity_id: Option<identity>,   // 1:1 chat, or
  group_id: Option<group_id>,                   // group chat
  read_at_ms: u64,
  read_floors: [(sender_identity, sent_at_ms)], // ≤ 256; per sender, the newest
                                                // message read, on the SENDER's clock
}
```
A sibling maps each floor to its own copy of that sender's messages (by `sent_at_ms`)
and marks the chat read up to the newest local receive time it covers, so neither
device's clock has to be right.
When a device is the first to read a message, the `Seen` packet goes to the other
side, and at the same time the "this message was read" information is added to its
own `SyncPayload` delta. The only thing other devices (such as a laptop) learn during
sync is "this message is already read". Which device did the reading is not carried;
only the state (read/unread) is synchronised.

### 1.8 Identity recovery file (per person)

Against the case where the user loses their **last device** (the exception to the
rule in 1.6 that "at least one Active device must remain"):

```
RecoveryFile (CBOR; downloaded by the user and stored safely) {
  kdf: "argon2id", m/t/p (Argon2 parameters),
  salt, nonce,
  ciphertext,                    // identity secret keys (identity_id + device keys)
                                   // encrypted with ChaCha20-Poly1305
}
```

- This file contains the identity's secret keys + `RecoveryData` (the code has no
  `master_seed` concept; keys are encrypted directly).
- At first setup the user downloads this file, protected by a password (Argon2id +
  ChaCha20-Poly1305), and keeps it somewhere offline (USB, a recovery phrase written
  on paper, etc.).
- In case of loss: the file and password are entered on a new device → it continues
  as a new Device under the same `identity_id` → an automatic `DeviceAdd`
  notice goes to all old Active devices (if any).
- **Note**: if this file is captured, an attacker can impersonate that identity. It
  must therefore be presented as a "last resort only"; for daily use, device-to-device
  approval (1.5) should be the preferred path.

---

## 2. Trust Model (TOFU + Security Number Change)

### 2.1 Local record (table kept on each device)

A Contact holds an
`identity_id` and the list of **known (Active) devices** of that identity:

```
Contact {
  contact_id: uuid,                    // local, specific to this user
  display_name: string,                // alias given by the user
  trusted_identity_id: bytes[32],      // person identity recorded at TOFU time
  known_devices: [
    {
      device_fingerprint: bytes[32],
      verified: bool,                  // whether this specific device was verified
      first_seen: timestamp,
      status: Active | Revoked,
    }
  ],
  last_device_change: timestamp | null,
  ratchet_states: [DeviceRatchetState],// see section 3, separate per device pair
}
```

### 2.2 Device change flow (per fingerprint, identity_id fixed)

As long as `identity_id` stays the same (that is, the other side is still
recognised as the same "person"), adding or removing a device is an **expected and
signed** event. The `DeviceAdd`/`DeviceRevoke` packets in sections 1.5/1.6 carry it,
and those packets are already signed by an existing trusted device. In this case
**no alarm is shown to the user**, only a notice:
"[Contact] added a new device: [device_name]".

**A real alarm case** is an unsigned or unexpected change:

```
When a connection is set up, the incoming (identity_id, device_fingerprint) pair is checked:

  identity_id is unknown (seen for the first time)
    → TOFU: record it, verified = false, continue normally

  identity_id is known, device_fingerprint is in known_devices AND Active
    → normal, silent continuation

  identity_id is known, device_fingerprint is NEW but arrived with a valid signed
  DeviceAdd packet (approved by an existing Active device)
    → silently added to known_devices, only an informational notice is shown

  identity_id is known, device_fingerprint is NEW and there is NO signed DeviceAdd
  (that is, someone is directly saying "it's me" with a new key, with no approval chain)
    → BLOCK (new messages sent or received stop)
    → warning screen to the user:
        - "An unrecognised new device was seen for [Contact], not approved"
        - short code of the old/known device vs short code of the new device
        - "Reject" (default) / "Re-verify and accept"
        - if accepted: added to known_devices, verified = false,
          last_device_change = now
    → OLD messages/ratchet states are kept; only the session with the new device
      starts with a new DeviceRatchetState
```

Code detail for the first case: a new identity becomes a contact only if the sender
proved it read a code this device shows (`pairing_proof_valid`), the contact was not
deleted on this device (only a scanned or typed code brings it back), and the contacts
table is below `MAX_CONTACTS`. Otherwise it is refused, with no alert.

This distinction matters: the **signed DeviceAdd chain** ensures that adding each
new device in a multi-device setup does not needlessly flood the user with alarms,
yet an unchained or unexpected key change is still caught and blocked at full
strength. So MITM/impersonation protection stays as strict as in the design before
section 1, and only the "legitimate multi-device" case gets a frictionless path.

### 2.3 Verification (optional but encouraged step)

The user can compare two short codes (their own Identity + the other side's
Identity, the `identity_id` short code defined in section 1.2) face to face or over
a trusted voice channel. The system works without this step (TOFU gives sufficient
security; you only trust who the person was at first contact). But verification
guarantees that the first contact was not fake too. Verification is done at the
Identity level; there is no need to verify each device separately (the DeviceAdd
chain already spreads Identity verification to the devices).

---

### 2.4 Message requests and introductions

- A first contact that the other side started is held as a **message request** until the
  user accepts, blocks or ignores it (`list_message_requests`, `accept_message_request`,
  `block_message_request`, `ignore_message_request`). First-contact packets carry the
  sender's photo for the request list.
- **Introduction**: A introduces contact B to contact C. A sends C a signed request; C
  consents; A delivers the consent to B; B accepts or declines. Signatures are hybrid
  (Ed25519 + ML-DSA-87). B's reach (device addresses) is filled from A's records.
  If there is no direct path, the consent goes through a server drop-box keyed by a
  pairing secret, so A cannot forge B's proof.
- Each introducer may send at most 3 introductions a day (`INTRO_MAX_PER_DAY`), counted
  separately for requests and for introductions delivered. Consent and decline need an
  open introduction record. A decline is kept as a tombstone.
- All introduction state is synced to the user's own devices (`SyncPayload.intro_meta`).

## 3. Message Encryption and Forward Secrecy

### 3.1 Session setup (hybrid KEM)

On the first connection a two-sided "hybrid handshake" is performed:

```
1. X25519 ECDH  → shared_secret_classic
2. ML-KEM-1024  → shared_secret_pq (encapsulate/decapsulate)
3. root_key = HKDF( shared_secret_classic || shared_secret_pq, salt=none (None) )
   (code: `Hkdf::new(None, ikm)`; labels `p2pmsg-v0.2-root/a-to-b/b-to-a`, message/chain key `p2pmsg-v0.1-msgkey/chainkey`, KEM sealing `p2pmsg-v0.5-*` — bound to the transcript)
```

### 3.2 Double Ratchet (forward secrecy + break-in recovery)

Signal's Double Ratchet algorithm is adapted so that the KEM step is PQ-hybrid:

- **Symmetric ratchet**: a message key is advanced with every message (HKDF chain).
  Even if one message key is compromised, earlier and later ones are not affected.
- **DH ratchet → KEM ratchet**: the parties generate a new X25519 + ML-KEM pair and
  exchange keys again. This step provides "break-in recovery" (even if someone
  steals a past key, they cannot read future messages).

  **Decision: every 5 minutes** (time-based, independent of message count;
  `RATCHET_ROTATION_MS`). PQ-KEM steps are heavier than classical DH, so renewing on
  every message would be pointless cost. A rotation needs traffic: an idle chat does
  not rotate, and a side that only reads rotates through one encrypted Ack.

### 3.3 Each message packet

```
MessagePacket {
  header: {
    sender_identity_id: bytes[32],   // person identity (whose message it is)
    sender_device_fingerprint: bytes[32], // which device sent it
    message_id: string,              // sender-chosen id (acks, dedup, resend)
    ratchet_pubkey: bytes,           // sender's ratchet public keys; only filled on a rotation
    message_number: u32,
    prev_chain_length: u32,
    rotation_kyber_ciphertext: bytes?, // set while a KEM rotation is announced
    sent_at_ms: u64,                 // send time
  },                                 // the header travels as raw CBOR bytes
  ciphertext: bytes,               // AEAD (ChaCha20-Poly1305), the raw header bytes as associated data
}
```

- **No signature (deniability).** A message packet carries no signature. The
  ratchet AEAD authenticates it: its tag covers the ciphertext and every header
  byte, and only the two ends of the device-pair session hold the chain keys. The
  receiver therefore knows the packet came from the session's other end, but it
  cannot prove that to anyone else: it could have made the same packet itself.
  The header's `sender_identity_id` must still match the identity stored for the
  sending device, and a revoked device is refused.
- A node/relay carries this packet blindly: it cannot decrypt `ciphertext`; if it
  changes any byte of the header or ciphertext, the tag fails on the receiving side
  and the packet is rejected. A packet made for one session does not open in
  another, so a packet replayed to a different recipient fails too.
- Until a packet opens, its header is only a claim. A packet that arrives before the
  session exists is buffered only when its carrier is the claimed device: over a
  direct connection, the libp2p peer id known for that device (or any peer id when
  none is known yet, with the busiest carrier evicted first); from a server, only a
  mailbox that device alone fills. Any other early packet is refused and not
  acknowledged, so the sender's retry delivers it after the handshake. An
  undecryptable packet counts toward a session reset only when its carrier is proven
  to be the claimed device.
- **Multi-device rule**: the sending side sends a separate `MessagePacket` to
  **every Active device** of the recipient Identity (each one encrypted with its own
  device-pair `DeviceRatchetState`, see section 1.7.1). The receiving side does not
  need to know that the same logical message went to the other devices of the
  Identity; each device receives its own copy independently.

---

## 4. Discovery and Addressing

### 4.1 Node list sharing

Each device carries a small subset (~10, most recently seen/most trusted) of the
node addresses it knows in the QR pairing package. The new user takes this list and
adds it to their own DHT bootstrap list.

### 4.2 Discovery (WAN) — NO DHT record

There is no signed DHT record (`put_record`).
Kademlia always runs in `Mode::Client`: it only bootstraps/queries, never enters
anyone's routing table, and publishes no records. Address discovery runs through the
QR's `rendezvous_node`, `device_addrs`/`device_onion_addrs`, `AddressAnnounce`,
relays and (if present) the server; the network is onion-only (inbound onion streams reach the
swarm in-process), with two opt-in exceptions limited to private and link-local addresses:

- **LAN-only mode**: Tor off, TCP on the local network, peers found by mDNS; only known
  devices are dialed. Servers (onion-only) are not used.
- **Direct on same Wi-Fi** (per contact, Tor stays on): each side sends the ratchet message
  `LanDirect { version, on, addrs }` (acked, retried; an older `version` is ignored).
  `addrs` (LAN listen addresses ending in the sender's `/p2p/<PeerId>`, at most 8 kept) are
  filled only when both switches are on. The TCP transport then dials only those addresses
  and keeps only those PeerIds after Noise; the onion path stays the fallback.

A signed DHT record of this form is not implemented:

```
DHT_Entry { key: device_fingerprint, value: { multiaddrs, last_updated, signature } }
```

### 4.3 Node mode (optional)

- **Peer mode** (default): encrypted traffic is only for the device's own connections.
- **Node mode** (the user turns it on): only the **Circuit Relay v2 service** — it
  blindly carries encrypted traffic between two peers behind symmetric NAT.
  It makes **no** contribution to the Kademlia routing table (DHT is in client mode;
  `set_node_mode` only enables relay/auto-download behaviour).

### 4.4 Server mode (optional)

Node mode and relays, as the name says, **store nothing**: Circuit Relay v2 only
builds a live circuit while both sides are connected at that moment. So while the
recipient is offline, durability rests entirely with the sending side
(`awaiting_confirmation`, retries for up to 7 days (`TEXT_RETRY_GIVE_UP_MS`; the
server adds a 14-day TTL)). For a phone that stays off for a week, or a newly set up
device, that is not enough.

For this there is a separate **server** option (see `typeon-server/` at the repo
root). The one-sentence difference from a relay: the server writes the envelope to DISK.

```
Deposit { mailbox_id, deposit_secret, cancel_hash, sealed, not_before_ms }  -> server stores the envelope (anonymous)
Fetch   { cursors }              -> recipient fetches everything after its cursor on return
Ack     { mailbox_id, seq }      -> processed, can be deleted
Cancel  { mailbox_id, seq, cancel_secret }  -> sender withdraws an undelivered copy (anonymous)
BlobGet { file_id, chunk_index }  -> recipient fetches one attachment chunk (anonymous)
```

- Server protocol 12. Every value a server sees is its own:
  `scoped(secret, scope, label)` = HKDF-SHA256(salt `typeon-server-scope`, ikm secret,
  info label ‖ 0 ‖ scope), where scope is the server's PeerId bytes. Box secrets,
  first-contact boxes, envelope seals (the AAD names the scope), deposit secrets,
  archive keys (buckets, wire ids, purge secrets), blob upload secrets and call relay
  keys are all scoped. Two servers never see the same id, the same bytes or the same
  PeerId of a device, so two operators cannot join their records.
- Mailboxes are per device, direction and server: for each session, a device reads one
  inbound box per server (HKDF of the session's `mailbox_seed` over recipient and
  sender fingerprint, scoped to the server) and registers only that one. A sender
  deposits into the peer's inbound box and never registers it.
- Each server has its own enrollment connection with its own libp2p identity: a random
  Ed25519 key made when the server is added (`servers.enroll_libp2p_sk`), never derived
  from the identity or the main swarm key. `Enroll` and `Rebind` are signed over that
  PeerId, and the server keys the enrollment by it. The main swarm (the PeerId contacts
  dial) never connects to a server.
- **Inbound servers.** Each device tells every contact device and each own device where
  it reads mail: the ratchet message `InboundServers { version, servers }` (one server
  address each: onion multiaddrs ending in `/p2p/<server PeerId>`). It is sent when the
  list changes (a server added, removed or its routing changed) and to each device with
  a new session; it is acked and retried, and an older `version` is ignored. The
  receiver keeps at most 8 onion addresses per device (`peer_inbound_servers`). A sender
  deposits a message for a device only at the servers that device listed, whoever runs
  them, each over an anonymous connection with its own box and seal. A device that never
  sent a list, and a first-contact box, get the sender's own routing servers.
- `Deposit` and `Cancel` carry no enrollment. The client sends them over a separate,
  short-lived connection per server, with a fresh libp2p identity and its own Tor
  circuit, opened only when there is something to deposit and closed after 30 s
  idle. The box's deposit secret (derived from the box secret both ends hold) is the
  authorisation; the reader registered its hash with the box. A wrong secret and an
  unknown box get the same `UnknownMailbox`. Mail is charged to the reader's quota;
  each box has its own item, byte and deposit-rate caps, and all boxes of one reader
  together take at most 10 000 deposits an hour.
- **Scheduled messages.** A `Deposit` with `not_before_ms` (more than 60 s ahead, at
  most 30 days, at most 32 per box) is held outside the mailbox until that time. It
  carries `NetworkEnvelope::Capsule { capsule_id, message_id, body }`: the content
  sealed with a random per-target key that the sender sends now over the ratchet
  (`ScheduledKey`; `ScheduledCancel` drops it). The ratchet cannot carry it, because
  its keys rotate every few minutes. A target device that lists no inbound server gets
  no capsule; the sender keeps the content and sends it normally when due. The server so sees who reads
  which box, not who writes to it (timing leaks remain, see `SECURITY.md`).
- Attachment chunks come the same way: `BlobGet` on the anonymous connection, the blob
  id (a hash of the uploader's secret scoped to that server, known only to recipients)
  as the authorisation, one per-connection and one global chunk budget. The upload stays
  on the sender's enrollment (its quota). The `FileOffer` names each of the sender's
  routing servers and the blob id it holds the file under (`server_blobs`:
  `(server address, blob id)`); a recipient asks only those servers, each for its own
  id. The server so sees who uploaded a file, not who downloaded it.
- One anonymous connection carries everything queued for that server while it is open
  (one burst): those requests share a PeerId, so the server can group them (a group
  message's fan-out, or a deposit and a download at the same time). A connection per box
  would hide that, at a Tor circuit and its radio time per box; Typeon keeps one per
  burst. Calls relayed by the server are not anonymous (`SECURITY.md`): they run on the
  enrollment connection. A relay copy is sealed per server (its own box, stream id and
  key, `relay_key`), goes only to servers the receiving device listed, and, once the
  receiver's `REPORT` names the relay it receives from, only to that one.
- Servers are no Circuit Relay for clients. A device's relays are its own other devices
  in node mode. identify tells peers only the device's onion address (no circuit, LAN or
  loopback address) with a constant agent string.

- A session `mailbox_id` is `mk_<hex>`, a hash of the reader's proof key derived from
  the box secret, so the server cannot read a fingerprint from a mailbox name and
  accepts no other reader key for it. A first-contact box is `mb_<hex>`, an HKDF of
  the pairing (or group first-contact) secret.
- `sealed` is the envelope encrypted a SECOND time with a SEPARATE key derived from
  the ratchet `root_key`. Otherwise the `sender_device_fingerprint` that
  `MessagePacketHeader` carries in the clear would be readable in the server's database.
- Joining uses a public code (`typeon-server:<address>#<token>`) that the operator
  publishes (QR, link or plain text). People join on their own, without talking to
  the operator. The code lasts 3 days and the server renews it (`PUBLIC_CODE_TTL_MS`).
  The Sybil gate is an hourly enrolment ceiling (60), a default cap of 16 active
  enrolments, and the operator's ability to rotate the code at any moment. Rotating
  the code does not affect enrolled devices. For narrow cases (a set number of uses /
  per day), single-use invites still exist.
- Enrolment (`Enroll`) is done with the operator-issued invite token and a fresh key
  pair generated ONLY FOR THAT SERVER — the device's identity keys never go to the
  server. The signature is HYBRID (Ed25519 + ML-DSA-87, both verified), the same as
  in the rest of the app.
- The server path does NOT replace the direct path: handshakes and ratchet rotation
  announcements always go by both paths. Ordinary messages go direct when the peer is
  connected, and are copied to the server when there is no acknowledgement after
  1.5 seconds (or when the direct path is down). A censoring or broken server slows
  delivery; it cannot block it.

Storing history on the server is a SEPARATE and default-off option: delivery
envelopes cannot be used as history (the ratchet keys are forward-secret and
deleted), so the archive is re-encrypted with a long-lived "root archive key" — and
that layer is NOT forward-secret. For the detailed rationale and threat model see
`SECURITY.md`.

---

## 5. Group Messaging

### 5.1 Model decision: pairwise encryption

The target scale is small (2–15 people), and membership management is in the hands
of a single authority (the founder). At this scale the complexity that the **Sender
Keys** model brings (key rotation on membership change, tracking "who knew which
key when") is unnecessary. Instead, the existing 1:1 Double Ratchet infrastructure is
reused as it is:

```
When sending a group message:
  the sending device encrypts the message separately for EACH member of the group,
  using its own 1:1 ratchet session, and sends it directly to that member.

  Group of N members → each message is encrypted N-1 times, and N-1 separate packets go out.
```

- Advantage: no new cryptography; the existing security guarantees (forward
  secrecy, fingerprint verification, security-number change detection) carry over to
  the group context with no change.
- Cost: bandwidth/CPU that grows linearly with N — acceptable for a 15-person group,
  a problem for groups of hundreds (that scale is not a target).
- If scale grows later, moving to Sender Keys can be treated as a **separate protocol
  version** (the architecture does not rule it out — the
  group identity/membership model below is designed to allow it).

### 5.2 Group identity and membership

```
Group {
  group_id: string,                    // `group-<16 hex>`, random, made by the founder
  name: string,
  avatar_jpeg: bytes?,
  founder_identity_id: string,         // founder, the single authority (can be handed over, see below)
  founder_chain: [FounderTransfer],    // signed hand-overs, newest last (at most 8)
  members: [
    {
      identity_id: bytes[32],            // membership is per person (not per device)
      added_at: timestamp,
      added_by: bytes[32],               // must always be founder_identity_id
    }
  ],
  created_at: timestamp,
  version: u32,                        // increases every time the membership list changes
}
```

**Decisions:**
- Only `founder_identity_id` can add or remove members. No other member has this
  authority. Since the founder may have several devices (section
  1), the "founder lost their device" problem is solved at the **identity level**, not
  the group level. If the founder loses their phone, the recovery file (section 1.8) continues
  under the same `founder_identity_id`; a linked device of the founder can sign group
  updates too (`send_group_update_to_siblings`), but cannot take the identity's root authority. No separate "backup founder"
  mechanism is needed.
- A membership change is sent as a `GroupUpdate` packet signed by the founder, pairwise
  to all current (and any newly added) members — and to **every Active device** of
  each member separately (consistent with the pairwise device-pair logic in section 1.7.1):

```
GroupUpdate {
  group_id: uuid,
  new_version: u32,
  change: Add(identity_id) | Remove(identity_id) | Rename(string) | AvatarUpdate(bytes?)
          | Delete | TransferFounder(identity_id),
  group_name, members,                 // the state after the change
  hidden: bool,                        // call-only group (section 5.7), covered by the signature
  member_devices, member_device_proofs, // device keys of members, vouched by the founder (delta)
  signed_by: string,                   // must be founder_identity_id
  signed_by_device: string,            // which founder device signed it
  signature, signature_pq,             // Ed25519 + ML-DSA-87
  founder_chain,
}
```

- If `signed_by == founder_identity_id` does not hold, the receiving side rejects the
  `GroupUpdate`. This stops someone who is not the founder from sending a fake
  membership change (verified with the hybrid ML-DSA-87 + Ed25519 signature that
  handshakes, prekeys and device add/revoke also use). It is also separately verified that
  `signed_by_device` is a known/Active device of the founder (section 2.2).

### 5.3 Member removal and forward secrecy

When a member is removed from the group:
- The 1:1 ratchet sessions with the remaining members are not affected (they are
  already separate).
- Group-specific messaging with the removed member (with **all of their devices**)
  stops (the founder sends them no more `GroupUpdate` or group messages).
- **Note**: the removed member can still read the past messages they received before
  removal (they have a local copy). This is an unavoidable limit of a p2p/end-to-end
  model: with no central server, "delete the history" cannot be enforced. The user
  must be clear about this.

### 5.4 Group discovery / invite flow

- There is **no** separate group-invite QR/manual artefact. The founder
  (`invite_to_group`) sends a pairwise `GroupUpdate(Add)` over the existing 1:1
  connection.
- The invited person receives the `GroupUpdate(Add)` packet over this 1:1 connection
  and creates/updates the group locally.

### 5.5 Group interaction with multi-device members

- When a group member adds a new device (section 1.5), their group membership is
  extended automatically. The founder is not asked for approval again, because
  `identity_id` is already registered as a member; the new device simply joins the
  message traffic as part of that Identity.
- If a member revokes one of their own devices (section 1.6), the group follows the
  current state automatically — group messages are not sent to that device.

### 5.6 Group messages and relayed history (deniability)

- A group message is a pairwise `MessagePacket` to each member device (section 3.3).
  It carries no author signature: the author's own copy is authenticated only by the
  device-pair session it arrives on, so no member can prove to an outsider who wrote it.
  Edits and deletes follow the same rule.
- A member's history answer (`HistorySyncResponse`) can carry rows written by other
  members. Such a row is the responder's word: it is stored with a "relayed by
  <responder>, unverified" marker (`relayed_by`), shown on the bubble. A row the
  responder wrote itself is its own copy and has no marker. A relayed row never
  replaces a row already held, and another member cannot relay a row as ours.
- When the author's own copy arrives later (live text, edit, delete, its own history
  answer, or a sibling device's copy), the marker is cleared. If its text differs,
  the author's copy replaces the relayed text.
- Rows from our own devices (sibling sync) and from our own server archive are our
  own data and keep whatever marker they had.

---

### 5.7 Call-only groups

- A call with several contacts runs through a hidden group (`hidden = true`). It is left
  out of the group list. Receivers create it on the founder's `Add` with no acceptance step.
- In a hidden group only calls and membership changes are kept. Every other packet is
  acked and dropped.
- The founder deletes the group after its call. A member still in the call defers the
  delete. A member drops the group itself one hour later if the delete never comes.
- Contacts that only the call group brought in (`app_meta` key `cgc:<group_id>`) are
  deleted with it, unless another group still holds them.
- The founder's vouch carries each member's inbound servers and signed prekey, so
  members who are strangers to each other can make first contact.

## 6. Open Decisions

1. **QR content**: full public keys, or fingerprint + later fetch?
   → **Decided**: fingerprint-only (see section 1.3).
2. **Ratchet renewal frequency**: → **Decided**: 5 minutes (see section 3.2).
3. **Multi-device support**: → **Decided**: full synchronisation, two-layer
   Identity/Device model (see sections 1, 2.2, 3.3, 5.5).
4. **Founder device loss**: → **Decided**: solved at the identity level; the recovery
   file (section 1.8) is the way back when the primary device is lost (see the note in section 5.2).
5. **Node incentive model — decision: volunteer only.**
   The use case is small scale (a group of friends, a known number of people); node
   mode is kept on by the project owner on their own device. No reciprocity or
   incentive mechanism is needed; if scale grows (use between strangers), this
   decision can be re-evaluated.

   **Effect on bootstrap**: for a small, trusted group the full DHT is not
   required — a single "known node" (your always-on device) is enough as the
   bootstrap point. Kademlia is still not removed from the code (so it is ready if the
   network grows), but the practical flow simplifies to: a new user → gets your
   node's address via QR/manual entry → connects to it → discovers the others over
   the DHT. If the single node is offline, new discovery
   stops; at small scale this is an acceptable trade-off.
6. **Read status sync**: → **Decided**: a `ReadStateSync`
   watermark message plus `Seen` (normal message traffic) + `SyncPayload` (see section 1.7.1).
7. **Device count limit**: → **Decided**: at most 5 Active devices per Identity
   (see section 1).

---

## 7. Implemented scope

Implemented: Identity/Device model, fingerprints and their display; QR and manual pairing;
hybrid-KEM session setup; 1:1 Double Ratchet messaging; device/identity change warnings
(section 2.2); node mode; groups with pairwise messaging (section 5); DeviceAdd/DeviceRevoke
(sections 1.5/1.6); SyncPayload between devices (section 1.7); device-pair ratchets and
pairwise multi-device sending (section 1.7.1); the recovery file (section 1.8); read status
(`Seen` + `ReadStateSync`).

Not implemented: discovery over a Kademlia DHT record (section 4.2; discovery goes via
QR/address/relay/server) and an optional history-sync setting (history comes on request
through `SiblingHistoryRequest/Response`).

File transfer, voice/video calls, whiteboard, edit/delete, reactions/replies, typing
indicator and profile are outside this spec's threat-model scope: they have their own
encryption paths, described in `TECHNICAL_HANDOFF.md`.

---

## 8. Further features

The wire details are in `TECHNICAL_HANDOFF.md`; the threat model is in `SECURITY.md`.

**Server-visible size padding.** Everything a store-and-forward server stores that the client seals (mailbox envelopes, first-contact items, archive records) is padded inside the AEAD: `plaintext ‖ 0x80 ‖ 0x00…`, rounded up with Padmé (Nikitin et al., 2019), at least 512 bytes, never past the wire cap. The server sees a size class, not the length. It does not hide timing or item counts.

**Disappearing messages.** A chat has an optional disappearing mode, set per device (10 s to 1 week). While it is on, every message sent in the chat (text, file, voice, sticker) carries `expire_secs`. A receiver deletes the message `expire_secs` after it is on its own screen (local clock; a file only once it is downloaded); an unopened message goes after 1 day, or after its own timer when longer. The sender's copy counts from sending. Such rows never enter history answers, recovery files, chat previews or the server archive, and an expired row stays as a tombstone so late copies cannot bring it back. Clients block copy, forward, quote and save, and the Android client sets `FLAG_SECURE` while one is shown; desktops show only a placeholder. It is a convenience, not a guarantee: a receiver can still photograph the screen or run a modified client.

**View once.** A photo or video can be sent as view once (`FileOffer.view_once`). It always disappears with the 1-day unread cap and carries no preview. The receiver opens it one time in the protected viewer; when the viewer closes or leaves the foreground the file is deleted and only an "opened" row stays. The sender cannot open its own copy. Each receiving device has its own single view.

**Quick reactions.** Double tap (double click on desktop) on a message opens a bar of the user's five most used reaction emojis plus a button for the full picker. The list is computed locally from stored reactions.

**Stickers.** Stickers are lossy JPEG XL files kept encrypted on the device, shared with linked devices (`SiblingEchoBody::Sticker`, `StickersRequest`), with local-only favorites and folders.

**Group calls.** A running group call is offered again to absent members (every 30 s for 5 minutes, then every 2 minutes) so they can join later ("Attend"). `CallAction::Ended` tells every member the call is over; `CallAction::Joined` tells the user's other devices to stop ringing.

**Self-update.** Every app checks the project's GitHub `releases.atom` over Tor about every 20 hours and installs an update only when `SHA256SUMS` carries the owner's offline Ed25519 signature (`SHA256SUMS.sig`).

**Scheduled messages and outbox.** A message can be scheduled up to 30 days ahead (section 4.4). Until it is due it is shown only in the chat's outbox, where it can be edited or cancelled until 10 s before its time; the outbox also lists sends that are not yet confirmed.

**Local tools.** Message search (with `from:`, `has:`, `in:`, `before:`, `after:` filters), per-chat drafts and a "Saved messages" chat work on the local database only. Saved messages are copied to the user's own linked devices; drafts stay on the device.

**Panic wipe (Android).** A home-screen clock widget opens the clock app on one tap; three quick taps and a Z-shaped slide wipe the app (linked devices get `RemoteWipe`, servers are removed, then all local data and the recovery files it wrote are deleted).

**Desktop clients.** Linux (GTK4) and Windows builds are secondary devices only: they link to a phone by QR, never create an account, and never hold device authority.
