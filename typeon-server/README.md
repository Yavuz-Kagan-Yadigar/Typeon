# Typeon Server

A **blind store-and-forward server** for Typeon. It holds encrypted mail for
recipients who are offline, keeps an encrypted history archive devices can
page through on demand, and stores attachment blobs — and it can read none of
it.

## Why this exists

Typeon has never had store-and-forward anywhere. libp2p Circuit Relay v2 only
builds a *live* circuit between two peers who are both online at the same
moment, and a direct send needs the recipient online at that instant. All durability today lives on the *sender*: retry with backoff for up to
seven days, then give up.

That works when both people open the app often. It does not work when a phone
is off for a week, when a device is brand new, or when the sender uninstalls.
This server closes that gap without giving up end-to-end encryption.

## What the server can and cannot see

**Cannot see**

- Message content — envelopes are already end-to-end encrypted, *and* sealed a
  second time under a key derived from the pair's ratchet `root_key`. Without
  that second seal the sender's fingerprint would sit in cleartext in the
  server's database, because `MessagePacketHeader` carries it openly.
- History — archive records are encrypted under a key derived from the
  identity's archive root key, which never leaves the client's keystore.
- Attachment content — chunks are stored exactly as they arrive, still
  encrypted under the per-file key that travels inside a sealed envelope.
- Who is who — mailbox and archive-bucket ids are HKDF-blinded, and enrollment
  uses a **fresh keypair generated for this server alone** (hybrid Ed25519 +
  ML-DSA-87, like every other signature in this app), never the device's
  identity keys.

**Can see**

- Sizes, timing and volume.
- Which `PeerId` registered and polls which mailbox ids. Because a ratchet
  mailbox is shared by exactly two devices, that joins into a pairwise social
  graph **of its own enrolled users**. Connecting over the server's `.onion`
  hides network location, not this linkage. Hiding it properly needs anonymous
  per-mailbox credentials and a separate circuit per mailbox — out of scope,
  and not pretended otherwise.
- It can also **drop, delay, reorder or withhold** messages. It cannot forge
  or modify them (the recipient verifies Ed25519 + ML-DSA-87 signatures), and
  withholding is contained: the client keeps sending over direct Tor/relay paths
  in parallel after a short grace period, so a censoring server degrades
  delivery to "slower over P2P", not "lost".

## Two stores, deliberately not one

| Store | Holds | Lifetime |
|---|---|---|
| `mail` | sealed delivery envelopes | deleted on the recipient's `Ack`, else 14 days |
| `archive` | re-encrypted history records | until the owner purges them, hits quota, or 13 months after its last write |

They cannot be merged. A ratchet message key is consumed and destroyed on
decryption, so a stored delivery envelope from last week is undecryptable by
*everyone*, including its intended recipient. History therefore has to be a
separate artifact the client re-encrypts under a long-lived key. That trade —
recoverable history is not forward-secret — is why server-side history is a
**separate switch, off by default**.

## Build and run

    cargo build --release

Needs the same toolchain as the desktop client; the first build is slow
because it compiles the protocol core, including Arti (Tor) and a bundled
SQLite.

    ./target/release/typeon-server run

Two options set the data path and the disk budget. They work with every
command, in any position, and win over the environment variables:

    typeon-server --dir /srv/typeon --storage 20G run

`--storage` takes bytes or a number with a K/M/G/T suffix (powers of 1024).

The rest of the configuration is environment variables — systemd already does
this well, so there is no bespoke config file format:

| Variable | Default | Meaning |
|---|---|---|
| `TYPEON_SERVER_DIR` | `~/.local/share/typeon-server` | data directory (`--dir`) |
| `TYPEON_SERVER_BUDGET_BYTES` | 16 GiB | total disk the server may use (mail + archive + blobs), same syntax as `--storage` |
| `TYPEON_SERVER_MAX_DEVICES` | `16` | most enrolled devices; the budget is split over them (per device: blob 6/10, archive 3/10, mail 1/10, capped at the defaults). Archive and blobs stop at 90 % of the budget |
| `TYPEON_SERVER_NODE` | `0` | also run a Circuit Relay v2 service |
| `TYPEON_SERVER_NAME` | `Typeon Server` | shown to clients on connect |
| `TYPEON_SERVER_DB_KEY` / `TYPEON_SERVER_DB_KEY_FILE` | unset | 64 hex characters: open the database with SQLCipher (unset: plain SQLite) |
| `TYPEON_SERVER_BRIDGES_FILE` | unset | obfs4 bridge lines, one per line (unset: Tor's built-in bridges) |
| `TYPEON_SERVER_SNOWFLAKE_FILE` | unset | Snowflake bridge lines, one per line (unset: Tor's built-in bridges) |
| `TYPEON_SERVER_PT_DIR` | next to the binary | directory of `lyrebird` (obfs4 + Snowflake) |
| `TYPEON_SERVER_TOR_ALWAYS_BRIDGE` | unset | `1`: start on the bridge, never try Direct first |

Tor is always on: the server is reached only through its own onion service, and
no socket is bound. There is no clearnet mode. Bridges are a fallback: Tor starts
Direct and moves to a bridge only when Direct is blocked.

`data/typeon-server.service` is a ready systemd unit.

## Letting people join

    typeon-server join-code                    # mint a code (valid 3 days; every call mints a new one, killing the previous)
    typeon-server join-code rotate             # invalidate it and print a new one
    typeon-server devices list
    typeon-server devices revoke <enrollment_id>   # revoke = block the device's key
    typeon-server devices unblock <enrollment_id>
    typeon-server settings                   # retention: blob days / archive idle deletion (0 = never)
    typeon-server address

`join-code` prints a single line like

    typeon-server:/dns/abc…onion/tcp/42612/p2p/12D3Koo…#a1b2c3…

Paste it into **Settings → Servers** on Android or Linux, tap it
as a link on Android, or show it as a QR from the Android server app. The same
code works for **any number of people** until it expires or is shown again:
publish it and nobody has to ask you for anything — but showing the code
again (in the app, or another `join-code` call) mints a new one and the code
you published stops working. `join-code rotate` does the same on purpose.

The Sybil gate is not the token being single-use, then, but two other things:
at most 60 new enrollments per hour are accepted through a public code, and
`join-code rotate` shuts the door instantly if the code leaks (already-enrolled
devices keep working — enrollment does not depend on the token).

`devices revoke` blocks the device's enrollment key and PeerId until
`devices unblock`. The key is made by the device, so a reinstall (new key, new
PeerId) can enroll again with any live code: rotate the join code as well when
you want someone out. The Android server app's *Block* does that rotation.

Only the SHA-256 of the public token is stored, like every other invite, so
a stolen database yields no working code. The price is that the code cannot
be re-shown: every `join-code` call mints a fresh one.

### One-off invites

    typeon-server invite new my-phone 1 7      # label, uses (0 = unlimited), days
    typeon-server invite list

Still there for the narrower case: a code you want to burn after a fixed number
of uses or a fixed number of days. These tokens are stored hashed.

These commands open only the database, so they work while the server runs:
the address in a code is the one the running server last advertised.

## The address takes a minute

The onion address only appears after Arti finishes bootstrapping — usually
30–60 seconds on first run. Until the server has advertised one, `join-code`,
`invite new` and `address` say so and print nothing; run them again.

## Rate limits and flood ceilings

- `requests_per_minute` (default 1800, 30/s) is per PeerId, and PeerIds are
  free to mint. The real ceiling is `MAX_INBOUND_CONNECTIONS` (512) x
  `requests_per_minute`, about 920k request-cost units a minute. Rate windows
  live in memory and reset on restart.
- A request costs 1 plus one per 8 list elements; an `ArchivePut` also pays
  for its bytes (1 per 64 KiB). The codec caps one request at 1 MiB.
- `chunk` requests have their own budget: 600 per minute per peer.
- Relay frames skip the request limit. Each client may relay 8 MiB per 10 s;
  toward a listener that sends nothing back, only 64 KiB per 10 s.
- Enroll and Rebind each have a server-wide budget of 120 signature checks a
  minute. A flood of them can delay real enrollments until the window ends.
  Register proofs have no server-wide pool, only 64 per peer per minute. Mail
  is not affected.
- One depositor may hold at most `max_mail_bytes / 8` in a mailbox and put at
  most 16 MiB an hour into it.

## Android

The same crate builds for Android via cargo-ndk and backs the dedicated server
app. That is meant for an always-on spare phone: Android will still kill a
foreground service under memory pressure, so a small VPS is the recommended
deployment. The `.onion` transport is what makes a phone reachable at all,
with no port forwarding and no domain.
