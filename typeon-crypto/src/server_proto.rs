//! Server (store-and-forward) protocol: the wire types shared by client and server.
//!
//! The `pub` is needed because `typeon-server` links this core as a path
//! dependency and uses these types directly. There is one definition, not a
//! second copy to keep in sync.
//!
//! ## What the server is not
//!
//! It is not a libp2p Circuit Relay v2. A relay builds a live circuit while both
//! peers are connected and stores nothing. This server does the opposite: when
//! the recipient is offline it writes the envelope to disk, delivers it when the
//! recipient returns, and keeps it until delivery is acknowledged.
//!
//! ## Two separate stores
//!
//! 1. **Mail**: sealed envelopes. Deleted when the recipient `Ack`s them, and at
//!    most `mailbox_ttl_ms` old.
//! 2. **Archive**: history. Mail envelopes cannot be used here: ratchet message
//!    keys are forward-secret and deleted after use, so last week's envelope
//!    cannot be decrypted today. The archive holds separate records that the
//!    client re-encrypts with its `archive_key` (see
//!    `server_seal::seal_archive_record`).
//!
//! ## Size limit: a hard cap on the wire
//!
//! The CBOR codec of `libp2p-request-response` caps request size at 1 MiB
//! (`cbor.rs`: `REQUEST_SIZE_MAXIMUM`, an associated const that `Behaviour::new`
//! cannot change). It reads with `io.take()`, so an oversized request is cut
//! silently and CBOR decoding then fails. The response cap is 10 MiB.
//!
//! A large envelope (a `FileOffer` with a big `preview_jpeg`) may not fit in a
//! CBOR `Deposit`. So `MAX_DEPOSIT_BYTES` is well below the cap, and envelopes
//! over it are never tried on the server and go over the direct path only.

use serde::{Deserialize, Serialize};

/// Server RPC protocol id. Carried on `request_response::cbor::Behaviour`, as
/// `FILE_TRANSFER_PROTOCOL` is.
///
/// Both ends register `ProtocolSupport::Full`, so the server can send `Notify`
/// on its own (see `ServerRequest::Notify`). `request_response` only decides
/// which side starts a request, not the direction.
pub const SERVER_PROTOCOL: &str = "/typeon/server/1.0.0";

/// Live call-media relay: one long-lived libp2p stream per client, opened while
/// the client is in a call. Frames are `[u16 mailbox len][mailbox][u32 len][data]`
/// (core `call::encode_frame`). Client to server: "push `data` to whoever is
/// connected and listening on `mailbox`". The mailbox is the target's
/// `key_bound_mailbox_id` for the pair key, registered for the call. The sender
/// is not checked against the readers: the id is the capability, and the receiver
/// registers it. Server to client: the same frame with an empty mailbox.
/// Nothing is stored. A target that is not connected misses the frame, which is
/// correct for live audio and video. `data` is already end-to-end encrypted with
/// a per-call key the server never sees (`MessageContent::Call`).
pub const RELAY_PROTOCOL: &str = "/typeon/relay/1.0.0";

/// Wire format version, exchanged in `Hello`/`Welcome`.
/// 2: `Register` answers `Registered { proof_needed, refused }`.
/// 4: blob requests carry `upload_secret` instead of `blob_id`.
/// 5: session and relay mailbox ids are derived from their proof key
///    (`key_bound_mailbox_id`); the server refuses any other key for them.
/// 6: upload secrets are 24 bytes and start with the file's author tag
///    (`blob_id_for_upload_secret`).
/// 7: the id hashes only the secret bytes after the tag. A group file's tag is
///    made per file (core `group_msg_tag`).
/// 8: archive bucket ids are hashes of per-bucket purge secrets; `ArchivePurge`
///    carries the secrets (`archive_bucket_for_purge_secret`).
/// 9: one inbound mailbox per device and direction; `Deposit` and `Cancel` are
///    anonymous (no enrollment) and carry a deposit secret / cancel secret.
/// 10: file chunks are fetched with the anonymous `BlobGet`; the server no longer
///    speaks filexfer.
/// 11: every id a server sees is scoped to that server (`server_seal::scoped`), and
///    each server has its own enrollment PeerId on the client.
/// 12: `Deposit.not_before_ms`: scheduled messages, held by the server until due.
pub const SERVER_PROTOCOL_VERSION: u16 = 12;

/// Oldest server protocol version still accepted alongside `SERVER_PROTOCOL_VERSION`
/// (v11: per-server scoped ids / per-server enrollment PeerId). A server speaking
/// only v12 refuses v11 clients through `ServerResponse::ErrDetail` (`Unsupported`).
pub const MIN_SERVER_PROTOCOL_VERSION: u16 = 11;

/// Whether `v` is inside the accepted version window: current, or the minimum.
pub fn version_supported(v: u16) -> bool {
    v == SERVER_PROTOCOL_VERSION || v == MIN_SERVER_PROTOCOL_VERSION
}

/// Whether a client version meets a server-advertised minimum version
/// (`ErrDetail.min_version`).
pub fn client_version_ok_for_min(client_version: u16, min_version: u16) -> bool {
    client_version >= min_version
}

/// How far ahead a scheduled `Deposit` may be due (`Deposit.not_before_ms`).
pub const MAX_SCHEDULE_AHEAD_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Scheduled deposits one box may hold at once.
pub const MAX_SCHEDULED_PER_MAILBOX: i64 = 32;

/// Maximum payload of one `Deposit`. See the size-limit note at the top of the
/// module: the codec's hard limit is 1 MiB, and this leaves room for CBOR framing.
/// Envelopes over this are not tried on the server.
pub const MAX_DEPOSIT_BYTES: usize = 900 * 1024;

/// Maximum size of one `Fetch` response. The codec allows 10 MiB, but the
/// response is decoded inside the roughly 1 Hz `poll_events` cycle, and a large
/// buffer there would stall the loop.
pub const MAX_FETCH_BATCH_BYTES: u32 = 512 * 1024;
pub const MAX_FETCH_BATCH_ITEMS: u32 = 64;

/// Server cap on records per `ArchivePut`. The client sends up to 50 (`SERVER_ARCHIVE_BATCH`). Each record costs the
/// server a SELECT and an INSERT inside its single event loop.
pub const MAX_ARCHIVE_PUT_RECORDS: usize = 256;

/// Clock tolerance for `Enroll` and `Rebind` timestamps. A signature outside this
/// window is rejected (`ServerErrorCode::Stale`).
pub const ENROLL_MAX_SKEW_MS: u64 = 5 * 60 * 1000;

/// A mailbox address: `key_bound_mailbox_id` of a session or relay box
/// (`mk_<hex16>`), `server_seal::first_contact_mailbox_id` (`mb_<hex16>`), or an
/// archive bucket (`ar_<hex16>`). The server reads only the `mk_` prefix, which
/// makes it check the `Register` proof key.
pub type MailboxId = String;

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerRequest {
    // --- Enrollment ---
    /// First message on a new connection. Answered with `Welcome`.
    Hello { version: u16 },

    /// Enrolls with the operator's invite token.
    ///
    /// These keys are not the device's identity keys. They are a fresh pair made
    /// only for this server. The server needs two things: a gate against Sybil
    /// registrations (the invite token), and a revocable handle. Both are met by
    /// an anonymous key. Sending the device fingerprint or identity id would give
    /// the operator a provable list of who uses the server, even across servers
    /// and after a PeerId change. A keypair is cheap, and that cost is not worth it.
    ///
    /// Signed input: `enroll_signing_input`, which covers the version, both PeerIds, the invite token, the two public keys, the challenge and `ts_ms`.
    /// `server_peer_id` must be included. Otherwise a malicious server could
    /// replay the `Enroll` it received against another server and register under
    /// that user. `challenge` binds the signature to the single-use value the
    /// server generated for this connection.
    Enroll {
        version: u16,
        #[serde(with = "serde_bytes")]
        invite_token: Vec<u8>,
        /// Ed25519 public key (32 bytes).
        #[serde(with = "serde_bytes")]
        enroll_pk: Vec<u8>,
        /// ML-DSA-87 public key (2592 bytes). The signature is hybrid like the rest
        /// of the protocol. A classical signature alone would let a
        /// harvest-now-break-later attacker forge registrations in the future.
        /// Confidentiality is unaffected (content encryption does not depend on
        /// this signature), but the rule "every signature is hybrid" would break.
        #[serde(with = "serde_bytes")]
        enroll_pk_pq: Vec<u8>,
        /// The `Welcome.challenge` just received. It is in the signed input
        /// (`enroll_signing_input`). The server treats it as single-use, and it
        /// also binds the signature to this connection. Without it, a captured
        /// signature would still be valid on a fresh connection that gets a new
        /// challenge.
        #[serde(with = "serde_bytes")]
        challenge: Vec<u8>,
        ts_ms: u64,
        /// Ed25519 signature.
        #[serde(with = "serde_bytes")]
        sig: Vec<u8>,
        /// ML-DSA-87 signature over the same bytes. Both must verify.
        #[serde(with = "serde_bytes")]
        sig_pq: Vec<u8>,
    },

    /// Binds an existing record to a new libp2p `PeerId`, for when the app is
    /// reinstalled or `libp2p_identity.key` is lost. `enroll_pk` proves ownership.
    /// It does not consume an invite token. Otherwise a device enrolled with a
    /// single-use invite could not reconnect after one reinstall.
    ///
    /// Signed input: see `rebind_signing_input`. The `Hello` challenge and the
    /// caller's PeerId are part of it, and neither is sent in the request.
    Rebind {
        #[serde(with = "serde_bytes")]
        enrollment_id: Vec<u8>,
        ts_ms: u64,
        #[serde(with = "serde_bytes")]
        sig: Vec<u8>,
        #[serde(with = "serde_bytes")]
        sig_pq: Vec<u8>,
    },

    // --- Mailbox (transit) ---
    /// Declares which mailboxes this client is interested in. Idempotent.
    ///
    /// Two jobs: (a) the server accepts envelopes for these mailboxes and serves
    /// them through `Fetch`, and (b) it can send `Notify` when something arrives.
    /// `drop` removes a generation that is no longer read after rotation.
    ///
    /// A new id needs a `MailboxProof` in `proofs`. Without one, the id comes back
    /// in `Registered.proof_needed` and the client sends it again with a proof. An
    /// id in `Registered.refused` is refused for good (mailbox cap, reader cap, bad
    /// proof, or another key). Sending it again gets the same answer.
    Register {
        #[serde(deserialize_with = "crate::packet::bounded::seq_1024")]
        add: Vec<MailboxId>,
        #[serde(deserialize_with = "crate::packet::bounded::seq_1024")]
        drop: Vec<MailboxId>,
        #[serde(deserialize_with = "crate::packet::bounded::seq_64")]
        proofs: Vec<MailboxProof>,
    },

    /// Deposits a sealed envelope in a mailbox.
    ///
    /// Anonymous: needs no enrollment, and the client sends it on a separate
    /// connection with a throwaway PeerId over its own Tor circuit, never on its
    /// enrollment connection. The server so learns which box got mail, not who sent it.
    ///
    /// `deposit_secret`: the box's deposit secret (`server_seal::deposit_secret`). A
    /// reader registered its hash (`deposit_verifier`) with the box; a wrong secret
    /// and an unknown box get the same `UnknownMailbox`. The item is charged to that
    /// reader's quota, and the box has its own caps and rate limit.
    ///
    /// `cancel_hash`: `cancel_hash(cancel_secret)`; whoever presents the secret can
    /// withdraw the item (`Cancel`).
    ///
    /// `not_before_ms`: a scheduled message (wall-clock ms, 0 = now). The server keeps it out of the mailbox until then
    /// and puts it in with a fresh `seq` at that time, so a reader's cumulative `Ack` cannot cover it early.
    Deposit {
        mailbox: MailboxId,
        #[serde(with = "serde_bytes")]
        deposit_secret: Vec<u8>,
        #[serde(with = "serde_bytes")]
        cancel_hash: Vec<u8>,
        #[serde(with = "serde_bytes")]
        sealed: Vec<u8>,
        #[serde(default)]
        not_before_ms: u64,
    },

    /// Fetches from several mailboxes in one round trip.
    ///
    /// A device with about 50 contacts has about 100 live mailbox ids (current and
    /// one earlier generation). Sending 100 requests every poll cycle would be
    /// wasteful.
    ///
    /// `cursors`: for each mailbox, the highest `seq` already processed. The server
    /// returns exactly the items above it (0 means from the start).
    Fetch {
        #[serde(deserialize_with = "crate::packet::bounded::seq_1024")]
        cursors: Vec<(MailboxId, u64)>,
        max_items: u32,
        max_bytes: u32,
    },

    /// Acknowledges everything up to `seq` in one mailbox, so the server may delete it.
    /// Cumulative and idempotent. A lost `Ack` causes at most one extra redelivery,
    /// never a gap.
    ///
    /// The client sends it only after the envelope is decrypted and written to the
    /// archive. The `unacked` queue in `server_client/` holds only the seqs the client
    /// has processed, and an Ack is sent for those. Acking on a transient failure (full
    /// disk, DB error) would delete a message that is stored nowhere.
    Ack { acks: Vec<(MailboxId, u64)> },

    /// Withdraws one undelivered packet. Anonymous, like `Deposit`, on the same kind of
    /// connection. The server deletes the row only when `cancel_hash(cancel_secret)`
    /// matches the hash the `Deposit` carried, so only the depositor can withdraw it.
    /// If the recipient already fetched and acked it, it is gone and this does nothing.
    Cancel {
        mailbox: MailboxId,
        seq: u64,
        #[serde(with = "serde_bytes")]
        cancel_secret: Vec<u8>,
    },

    // --- Archive (history) ---
    /// Loads archive records. `bucket` comes from `server_seal::server_archive_bucket`:
    /// conversation plus month (see that function's note).
    ArchivePut {
        bucket: MailboxId,
        #[serde(deserialize_with = "crate::packet::bounded::seq_256")]
        records: Vec<ArchiveRecord>,
    },

    /// Probes which buckets exist and how full they are. A freshly installed device
    /// checks the last 24 to 60 months in one request. The server does not need a
    /// permanent, browsable index of conversations.
    ArchiveProbe {
        #[serde(deserialize_with = "crate::packet::bounded::seq_1024")]
        buckets: Vec<MailboxId>,
    },

    /// Pages through one bucket, newest first. `before_ms: None` returns the newest page.
    ///
    /// Server trust: the server can answer with an older revision of a record, or
    /// leave records out. The seal stops forgery, not rollback. Only a device that
    /// keeps its own `record_id`/`rev` state notices (see the known limit in
    /// `server_seal`).
    ArchiveFetch {
        bucket: MailboxId,
        /// Cursor: the last record of the previous page, `(before_ms, before_id)`.
        /// Many records share an hour-coarsened `sent_at_ms`.
        before_ms: Option<u64>,
        #[serde(default)]
        before_id: Option<String>,
        max_items: u32,
        max_bytes: u32,
    },

    /// Deletes this device's history on the server. This is tied to the visible
    /// settings action and to `remove_server`. The app cannot prove the server
    /// actually deleted it. SECURITY.md documents this.
    ///
    /// Carries each bucket's purge secret (64 hex chars), not the bucket id: the id is
    /// a hash of the secret (`archive_bucket_for_purge_secret`), so the server and any
    /// peer that learns an id can read the sealed rows but cannot delete them. Only the
    /// holders of the archive key can.
    ArchivePurge {
        #[serde(deserialize_with = "crate::packet::bounded::seq_4096")]
        purge_secrets: Vec<String>,
    },

    // --- Attachment blobs (upload direction only) ---
    /// Uploads one file chunk.
    ///
    /// Downloads are not here. The server registers the `/p2pmessenger/filexfer/1.0.0`
    /// protocol with `ProtocolSupport::Inbound`, the same one clients speak, so a
    /// server-held attachment is just another source peer. The whole client download
    /// state machine (ordered chunks, `append_verified_chunk`, the
    /// `alt_source_peer_ids` rotation, `retry_or_give_up_download`,
    /// `check_stalled_downloads`, whole-file SHA-256) is reused unchanged.
    ///
    /// `data` is read from the `.enc` file on disk as it is. Attachments store the
    /// wire format on disk, so nothing is re-encrypted (see `read_chunk_from_disk`).
    BlobPut {
        /// The uploader's secret. The server stores the blob under
        /// `blob_id_for_upload_secret(upload_secret)`, which is the file id recipients
        /// download by. A recipient knows only that id, so it cannot claim the blob
        /// before the sender uploads it.
        #[serde(with = "serde_bytes")]
        upload_secret: Vec<u8>,
        chunk_index: u32,
        total_chunks: u32,
        /// Part step of this blob, in bytes, without the AEAD tag.
        ///
        /// The server writes chunk `i` at `i * (chunk_size + 16)`. Without this field
        /// the server guessed the step from its own constant. A client using another
        /// size then put every chunk after the first in the wrong place. The file was
        /// corrupted, the hash failed at the end, the blob was rejected, and the
        /// client retried forever. This happened on a real device and invalidated a
        /// speed measurement.
        ///
        /// `#[serde(default)]` with 0 means 256 KiB, so a client that sends no value keeps
        /// working.
        #[serde(default)]
        chunk_size: u32,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },

    /// Finishes an upload and marks the blob servable.
    ///
    /// `enc_sha256` covers the ENCRYPTED bytes. The server can check it without
    /// decrypting, and never serves a truncated upload.
    BlobFinish {
        #[serde(with = "serde_bytes")]
        upload_secret: Vec<u8>,
        total_chunks: u32,
        #[serde(with = "serde_bytes")]
        enc_sha256: Vec<u8>,
    },

    BlobDelete {
        #[serde(with = "serde_bytes")]
        upload_secret: Vec<u8>,
    },

    /// Fetches one chunk of a complete blob. Anonymous, like `Deposit`, on the same
    /// kind of connection: the server learns that some peer downloaded `file_id`, not
    /// which enrollment did, so an upload and its downloads do not link two users.
    /// The file id is the authorisation: it is a hash of the uploader's secret, known
    /// only to the file's recipients. Answered with `Chunk`, `Err(NotFound)` (unknown,
    /// incomplete, or out of range) or `Err(RateLimited)`.
    BlobGet { file_id: String, chunk_index: u32 },

    // --- Server to client (the one request in the reverse direction) ---
    /// "Mail is waiting." The payload is not carried here, and mailbox ids are not
    /// listed. The client replies `Ok` and calls `Fetch` in its next `poll_events`
    /// cycle. Listing ids would let a hostile peer probe for them, and it is not
    /// needed because `Fetch` is cheap.
    Notify,

    /// `Notify` WITH the item, saving the client's `Fetch` round trip (1 to 2 s over
    /// Tor on mobile data, most of a call ring's delay). The server sends it only
    /// when this item is the reader's ONLY unacknowledged one in the mailbox. So
    /// processing it and moving the cursor to its `seq` cannot skip anything.
    /// Otherwise it sends a plain `Notify`.
    Push { item: MailItem },
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerResponse {
    Welcome {
        version: u16,
        /// Single-use `Enroll` signing input (32 random bytes).
        #[serde(with = "serde_bytes")]
        challenge: Vec<u8>,
        enrolled: bool,
        /// The id of this PeerId's active enrollment (with `enrolled`). A client
        /// whose `Enrolled` answer was lost gets it back here.
        #[serde(with = "serde_bytes")]
        enrollment_id: Option<Vec<u8>>,
        limits: ServerLimits,
        server_name: String,
    },
    Enrolled {
        #[serde(with = "serde_bytes")]
        enrollment_id: Vec<u8>,
        limits: ServerLimits,
    },
    /// The envelope was written to disk.
    ///
    /// `try_publish_raw` reports this as "sent". That is a stronger guarantee than
    /// a local send success, but it is still not end to end.
    /// The only proof of end-to-end delivery is the recipient's
    /// `MessageContent::Ack` (see `awaiting_confirmation` in lib.rs). So `Deposited`
    /// does not permanently silence the direct path. The client's server copy and
    /// its direct copy are deduplicated on receipt (see `receive.rs`).
    Deposited { seq: u64 },
    Batch {
        #[serde(deserialize_with = "crate::packet::bounded::seq_64")]
        items: Vec<MailItem>,
        more: bool,
    },
    ArchiveProbed { present: Vec<BucketStat> },
    ArchiveBatch {
        #[serde(deserialize_with = "crate::packet::bounded::seq_1024")]
        records: Vec<ArchiveRecord>,
        more: bool,
    },
    /// `Register` with ids that were not registered. Every other id of `add` is
    /// registered. `proof_needed`: sent without a `MailboxProof`, so send again with
    /// one. `refused`: over `ServerLimits.max_mailboxes`, over the reader cap, a proof
    /// that did not verify, or a key other than the mailbox's. Do not send these
    /// again. If all ids registered, the reply is a plain `Ok`.
    Registered { proof_needed: Vec<MailboxId>, refused: Vec<MailboxId> },
    /// `BlobGet`: the chunk as stored (ciphertext + AEAD tag).
    Chunk {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    Ok,
    Err(ServerErrorCode),
    /// Error with detail the bare `Err` cannot carry: the minimum protocol
    /// version the server accepts (`min_version`, for `Unsupported`) and a
    /// human-readable explanation. This is a separate variant, not fields on
    /// `Err`, so every existing `Err(code)` construction and payload keeps
    /// working and parsing unchanged; servers answer version refusals with
    /// this instead of `Err(Unsupported)`. All fields default, so a payload
    /// missing any of them still parses.
    ErrDetail {
        #[serde(default)]
        code: ServerErrorCode,
        #[serde(default)]
        min_version: u16,
        #[serde(default)]
        message: String,
    },
}

impl ServerResponse {
    /// `Unsupported` refusal carrying the minimum accepted version and a
    /// human-readable message.
    pub fn unsupported(min_version: u16, message: impl Into<String>) -> Self {
        Self::ErrDetail { code: ServerErrorCode::Unsupported, min_version, message: message.into() }
    }

    /// The error code of `Err`/`ErrDetail`, `None` for non-error responses.
    pub fn error_code(&self) -> Option<ServerErrorCode> {
        match self {
            Self::Err(code) => Some(*code),
            Self::ErrDetail { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// Proof that the sender of a `Register` owns `mailbox`: a hybrid signature over
/// `register_signing_input` by the mailbox key. Readers derive the key from a
/// secret only they hold (`server_seal::mailbox_proof_seeds`).
///
/// A session or relay mailbox has an id derived from that key (`key_bound_mailbox_id`),
/// so the server takes no other key for it. Knowing the id is not enough to read it.
/// A first-contact mailbox cannot work that way: its proof key belongs to the reading
/// device alone, and the sender, who holds only the pairing code, must still compute
/// the id. There the server keeps each reader's key and accepts at most two readers
/// per key. Another key gets its own slots. A first-come binding would let anyone who
/// knew a first-contact id lock that device out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxProof {
    pub mailbox: MailboxId,
    #[serde(with = "serde_bytes")]
    pub pk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub pk_pq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig_pq: Vec<u8>,
    /// `deposit_verifier` of the box's deposit secret, kept with this reader. Empty for
    /// a box nobody deposits to (a call relay box): deposits to it are refused.
    #[serde(with = "serde_bytes")]
    pub deposit_verifier: Vec<u8>,
}

/// Proofs per `Register`. Each is about 7.3 KB, and the request cap is 1 MiB
/// (see the `MAX_DEPOSIT_BYTES` note).
pub const MAX_REGISTER_PROOFS: usize = 64;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerErrorCode {
    /// This PeerId is not registered. The client must start `Enroll` or `Rebind`.
    NotEnrolled,
    /// Invite token invalid, used up, or expired.
    BadInvite,
    /// `Enroll`/`Rebind` signature does not verify. The client treats it as permanent
    /// (`handle_server_error` in the core).
    BadSignature,
    /// `ts_ms` is outside the `ENROLL_MAX_SKEW_MS` window.
    Stale,
    /// No one on this server has registered this mailbox, or the deposit secret is wrong
    /// (one answer for both, so the server is no oracle for box ids).
    ///
    /// The client reads this as "this recipient is not on my server" and pauses
    /// deposits for that mailbox (with a doubling pause), so it does not spend a
    /// round trip on every message. Direct delivery to the peer is unaffected.
    UnknownMailbox,
    /// The item exceeds `ServerLimits.max_item_bytes`. Retrying with the same bytes
    /// never succeeds. This is a permanent error.
    TooLarge,
    /// Quota full. Not permanent: the user can free space on the server.
    QuotaExceeded,
    RateLimited,
    /// The operator revoked this record.
    Revoked,
    /// Direction error, for example a `Deposit` sent to a client.
    BadDirection,
    Unsupported,
    #[default]
    Internal,
    /// `BlobFinish`: the stored bytes do not hash to `enc_sha256`, or cannot be read.
    /// Deterministic: sending the same finish again never succeeds.
    BadHash,
    /// `BlobFinish`: the server has no complete upload under this id. The half-done
    /// blob was swept, or chunks are missing. Not permanent: the client uploads again
    /// from chunk 0.
    BlobIncomplete,
    /// `BlobGet`: no complete blob under this id, or the chunk is out of range.
    NotFound,
}

// ---------------------------------------------------------------------------
// Helper types
// ---------------------------------------------------------------------------

/// One item in a mailbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailItem {
    /// The mailbox this item came from. The client must advance the cursor of the
    /// right mailbox. One `Fetch` can ask for several mailboxes, so the response
    /// cannot be parsed without this field.
    pub mailbox_id: MailboxId,
    /// The server-assigned sequence number, strictly increasing within the mailbox.
    /// This is what the cursor needs. It counts per mailbox (`mail_seq` table). A
    /// server-global sequence would let any reader estimate the server-wide intake
    /// rate from gaps, so it must not become global again.
    ///
    /// The client advances its cursor (`server_cursors` table) only after processing
    /// the item. The guarantee is at-least-once, not at-most-once. If the process
    /// dies mid-batch, items arrive again. This is deliberate: advancing before
    /// processing would silently lose a message on a crash. A redelivered item is
    /// safe anyway, because the `message_id` dedup and the failure to decrypt an
    /// already-consumed ratchet key absorb it.
    pub seq: u64,
    pub deposited_at_ms: u64,
    /// Output of `server_seal::seal_envelope` or `seal_first_contact`. Opaque to the server.
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

/// One bucket summary in an `ArchiveProbe` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketStat {
    pub bucket: MailboxId,
    pub count: u32,
    pub oldest_ms: u64,
    pub newest_ms: u64,
}

/// One row of the archive stored on the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveRecord {
    /// A stable identity that is the same on every device and at both ends: the
    /// `message_id` for 1:1, `group_message_local_id` for groups. The server dedups
    /// on `(bucket, record_id)`, so the same received message uploaded from N of my
    /// devices costs one row.
    pub record_id: String,
    /// Monotonic revision. An Edit or Delete overwrites the old record
    /// (`edited_at_ms` or `deleted_at_ms`, else `sent_at_ms`). The server applies it
    /// with `WHERE excluded.rev > archive.rev`.
    ///
    /// The existing `HistorySyncResponse` cannot do this: it cannot correct a late
    /// Edit in history.
    pub rev: u64,
    /// Lets the server page backwards without decrypting. The client sends it floored
    /// to the hour (the exact time is inside `sealed`), so the two ends' buckets
    /// cannot be joined by time.
    pub sent_at_ms: u64,
    /// Output of `server_seal::seal_archive_record`.
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
}

/// Limits the server advertises.
///
/// The client receives them in `Welcome` and enforces them on its side too. For
/// example, it never sends an envelope over the cap, so no bytes are wasted and no
/// `TooLarge` round trip happens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerLimits {
    pub max_item_bytes: u32,
    pub max_mailboxes: u32,
    pub max_items_per_mailbox: u32,
    pub max_mail_bytes: u64,
    pub max_archive_bytes: u64,
    pub max_blob_bytes: u64,
    pub mailbox_ttl_ms: u64,
    pub blob_ttl_ms: u64,
    pub requests_per_minute: u32,
}

impl Default for ServerLimits {
    /// Reasonable defaults for a small group of friends. `typeon-server` reads them
    /// from its config. These values are only a baseline.
    fn default() -> Self {
        ServerLimits {
            // Must stay under the codec's hard 1 MiB limit (see the size-limit note
            // at the top of the module).
            max_item_bytes: MAX_DEPOSIT_BYTES as u32,
            max_mailboxes: 512,
            max_items_per_mailbox: 5_000,
            max_mail_bytes: 256 * 1024 * 1024,
            max_archive_bytes: 1024 * 1024 * 1024,
            max_blob_bytes: 4 * 1024 * 1024 * 1024,
            // 14 days: longer than the sender's give-up time
            // (`TEXT_RETRY_GIVE_UP_MS`, 7 days). This is the real durability limit.
            mailbox_ttl_ms: 14 * 24 * 60 * 60 * 1000,
            blob_ttl_ms: 30 * 24 * 60 * 60 * 1000,
            requests_per_minute: 1_800,
        }
    }
}

// ---------------------------------------------------------------------------
// Invite code
// ---------------------------------------------------------------------------

/// Invite code format. QR and manual entry carry the same text: one canonical
/// string, two ways to enter it.
pub const SERVER_INVITE_SCHEME: &str = "typeon-server:";

/// Result of parsing an invite code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInvite {
    /// All advertised server addresses: onion and, if present, LAN or public IP.
    ///
    /// Why plural: with one address that happened to be onion, two devices on the
    /// same LAN still routed all traffic over Tor. Measured: a 10 MB upload ran at
    /// about 12 KB/s. libp2p already handles several dials to the same `PeerId` (the
    /// first one to connect wins), so giving all of them is a direct speed gain. The
    /// onion address stays in the list, so reachability behind CGNAT is kept.
    pub addrs: Vec<String>,
    pub token: String,
}

/// Parses `typeon-server:<addr>[,<addr>...]#<token>`.
///
/// The token follows `#`. A multiaddr never contains `#`, so the split is
/// unambiguous. The token is carried as an opaque string, exactly as the server
/// generated it. No encoding is assumed.
pub fn parse_server_invite(text: &str) -> Result<ServerInvite, String> {
    if text.len() > 8 * 1024 {
        return Err("Invite code too long".to_string());
    }
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix(SERVER_INVITE_SCHEME)
        .ok_or_else(|| format!("Code must start with '{}'", SERVER_INVITE_SCHEME))?;
    let (addr_part, token) = body
        .split_once('#')
        .ok_or("Invite token ('#' part) missing from code")?;
    // Addresses are separated by commas. A multiaddr contains neither `#` nor `,`, so
    // both splits are unambiguous. Codes with a single address still parse.
    let addrs: Vec<String> = addr_part
        .split(',')
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    if addrs.is_empty() {
        return Err("Server address missing from code".to_string());
    }
    // A server announces a handful of addresses; a code with more is not one we made.
    if addrs.len() > 16 {
        return Err("Too many server addresses in code".to_string());
    }
    if token.trim().is_empty() {
        return Err("Invite token in code is empty".to_string());
    }
    // Per-field caps on top of the whole-code cap: a pasted multi-megabyte
    // token or address is refused here, with a clear error, not downstream.
    // (Real tokens and multiaddrs are far shorter than these bounds.)
    if token.trim().len() > 1024 {
        return Err("Invite token in code too long".to_string());
    }
    if addrs.iter().any(|a| a.len() > 512) {
        return Err("Server address in code too long".to_string());
    }
    Ok(ServerInvite { addrs, token: token.trim().to_string() })
}

/// Inverse of `parse_server_invite`. The server app uses it to produce a QR or
/// copyable code. It carries ALL the addresses (see `ServerInvite.addrs`).
pub fn format_server_invite(addrs: &[String], token: &str) -> String {
    let joined = addrs.iter().map(|a| a.trim()).collect::<Vec<_>>().join(",");
    format!("{}{}#{}", SERVER_INVITE_SCHEME, joined, token.trim())
}

/// Signed bytes of the enrollment messages: a tag for the message kind, then every
/// field with its length. Without the lengths, (peer "ab", token "c...") and
/// (peer "a", token "bc...") would produce the same bytes. Without the tag, the
/// same enroll key could sign `Enroll` and `Rebind` in a shared format.
///
/// Protocol break: a client and a server on opposite sides of this change cannot
/// enroll or rebind with each other (`BadSignature`). A device the server already
/// knows by its PeerId does neither, and carries on.
fn signing_input(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = tag.to_vec();
    for field in fields {
        // u64 length: a u32 prefix would silently truncate for a field over
        // 4 GiB, aliasing two different field splits. Protocol break vs. the
        // u32 form (see the note above): client and server share this
        // function, and enroll/rebind/register signatures are transient
        // (challenge-bound), so no stored signature is orphaned.
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// The bytes `Enroll.sig` signs. The client and the server both call this same
/// function. Building the signed input by hand in two places is a classic source of
/// mismatch in protocols like this.
///
/// Both enrollment keys and the client's PeerId are signed too. The signature commits
/// to the keys it is verified with and is useless from any other PeerId.
#[allow(clippy::too_many_arguments)]
pub fn enroll_signing_input(
    version: u16,
    server_peer_id: &str,
    client_peer_id: &str,
    invite_token: &[u8],
    enroll_pk: &[u8],
    enroll_pk_pq: &[u8],
    challenge: &[u8],
    ts_ms: u64,
) -> Vec<u8> {
    signing_input(
        b"p2pmsg-v0.4-server-enroll",
        &[
            &version.to_be_bytes(),
            server_peer_id.as_bytes(),
            client_peer_id.as_bytes(),
            invite_token,
            enroll_pk,
            enroll_pk_pq,
            challenge,
            &ts_ms.to_be_bytes(),
        ],
    )
}

/// The bytes `Rebind.sig` signs.
///
/// `client_peer_id` and the `Hello` challenge are signed too. A leaked Rebind is
/// useless from any other PeerId and on any other connection.
pub fn rebind_signing_input(
    enrollment_id: &[u8],
    server_peer_id: &str,
    client_peer_id: &str,
    challenge: &[u8],
    ts_ms: u64,
) -> Vec<u8> {
    signing_input(
        b"p2pmsg-v0.3-server-rebind",
        &[enrollment_id, server_peer_id.as_bytes(), client_peer_id.as_bytes(), challenge, &ts_ms.to_be_bytes()],
    )
}

/// The bytes a `MailboxProof` signs. The enrollment, the server and the box's
/// `deposit_verifier` (empty for a box nobody deposits to) are included, so a
/// proof read off the wire registers nothing for another enrollment, at another
/// server, or with another deposit verifier.
pub fn register_signing_input(mailbox: &str, enrollment_id: &[u8], server_peer_id: &str, deposit_verifier: &[u8]) -> Vec<u8> {
    signing_input(
        b"p2pmsg-v0.5-server-register",
        &[mailbox.as_bytes(), enrollment_id, server_peer_id.as_bytes(), deposit_verifier],
    )
}

/// Prefix of every id made by `key_bound_mailbox_id`. The server checks the
/// `Register` proof key only for these ids.
pub const KEY_BOUND_MAILBOX_PREFIX: &str = "mk_";

/// The hash of a `MailboxProof` key pair, which the server keeps per reader. Both keys
/// have a fixed length once the signature verifies, so plain concatenation is
/// unambiguous.
pub fn mailbox_key_hash(pk: &[u8], pk_pq: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"p2pmsg-v0.7-mailbox-key");
    h.update(pk);
    h.update(pk_pq);
    h.finalize().into()
}

/// The id of a mailbox whose one proof key hashes to `key_hash` (`mailbox_key_hash`).
/// Both ends of a session (or call relay) derive the key from their shared secret, so
/// the sender can compute the id too. The server can then check that a proof is made
/// by the mailbox's own key.
pub fn key_bound_mailbox_id(key_hash: &[u8]) -> String {
    // A short input must not silently weaken the id to its own length: hash
    // anything under 32 bytes (length-prefixed, domain-separated) to 32 bytes
    // first, then show 16. Inputs of 32+ bytes keep the historical form.
    let hashed;
    let effective: &[u8] = if key_hash.len() >= 32 {
        &key_hash[..32]
    } else {
        use sha2::{Digest, Sha256};
        hashed = Sha256::new()
            .chain_update(b"p2pmsg-key-bound-mailbox-v1")
            .chain_update((key_hash.len() as u32).to_be_bytes())
            .chain_update(key_hash)
            .finalize();
        &hashed
    };
    format!("{}{}", KEY_BOUND_MAILBOX_PREFIX, hex::encode(&effective[..16]))
}

/// Length of a deposit secret and of a cancel secret.
pub const DEPOSIT_SECRET_LEN: usize = 32;

fn tagged_hash(tag: &[u8], secret: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new().chain_update(tag).chain_update(secret).finalize().into()
}

/// What a reader registers for a box (`MailboxProof.deposit_verifier`) and the server
/// checks a `Deposit.deposit_secret` against.
pub fn deposit_verifier(deposit_secret: &[u8]) -> [u8; 32] {
    tagged_hash(b"p2pmsg-v9-deposit-verifier", deposit_secret)
}

/// What a `Deposit` carries (`cancel_hash`) and a `Cancel.cancel_secret` must hash to.
pub fn cancel_hash(cancel_secret: &[u8]) -> [u8; 32] {
    tagged_hash(b"p2pmsg-v9-cancel", cancel_secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_id_is_a_safe_hash_of_the_upload_secret() {
        let id = blob_id_for_upload_secret(&[7u8; BLOB_UPLOAD_SECRET_LEN]).unwrap();
        assert_eq!(id.len(), 48);
        assert!(id.starts_with(&"07".repeat(BLOB_TAG_LEN)));
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(id, blob_id_for_upload_secret(&[8u8; BLOB_UPLOAD_SECRET_LEN]).unwrap());
        // The id is not secret. Sent back as a value, it names another blob.
        assert!(blob_id_for_upload_secret(id.as_bytes()).is_none());
        assert!(blob_id_for_upload_secret(&[7u8; 15]).is_none());
        assert!(id.ends_with(&blob_id_hash_hex(&[7u8; BLOB_UPLOAD_SECRET_LEN - BLOB_TAG_LEN])));
    }

    #[test]
    fn register_proof_is_bound_to_mailbox_enrollment_and_server() {
        let base = register_signing_input("mb_a", b"eid", "peer", b"dv");
        assert_ne!(base, register_signing_input("mb_b", b"eid", "peer", b"dv"));
        assert_ne!(base, register_signing_input("mb_a", b"eid2", "peer", b"dv"));
        assert_ne!(base, register_signing_input("mb_a", b"eid", "other", b"dv"));
        assert_ne!(base, register_signing_input("mb_a", b"eid", "peer", b"dv2"));
        assert_ne!(base, register_signing_input("mb_a", b"eid", "peer", b""));
    }

    #[test]
    fn version_window_and_err_detail() {
        assert!(version_supported(SERVER_PROTOCOL_VERSION));
        assert!(version_supported(MIN_SERVER_PROTOCOL_VERSION));
        assert!(!version_supported(MIN_SERVER_PROTOCOL_VERSION - 1));
        assert!(!version_supported(SERVER_PROTOCOL_VERSION + 1));
        assert!(client_version_ok_for_min(MIN_SERVER_PROTOCOL_VERSION, MIN_SERVER_PROTOCOL_VERSION));
        assert!(!client_version_ok_for_min(MIN_SERVER_PROTOCOL_VERSION - 1, MIN_SERVER_PROTOCOL_VERSION));
        // The detailed refusal round-trips and still reports its code.
        let resp = ServerResponse::unsupported(MIN_SERVER_PROTOCOL_VERSION, "update your app");
        assert_eq!(resp.error_code(), Some(ServerErrorCode::Unsupported));
        let mut buf = Vec::new();
        ciborium::into_writer(&resp, &mut buf).unwrap();
        let back: ServerResponse = ciborium::from_reader(buf.as_slice()).unwrap();
        match back {
            ServerResponse::ErrDetail { code, min_version, message } => {
                assert_eq!(code, ServerErrorCode::Unsupported);
                assert_eq!(min_version, MIN_SERVER_PROTOCOL_VERSION);
                assert_eq!(message, "update your app");
            }
            other => panic!("expected ErrDetail, got {other:?}"),
        }
        assert_eq!(ServerResponse::Err(ServerErrorCode::Stale).error_code(), Some(ServerErrorCode::Stale));
    }

    #[test]
    fn deposit_and_cancel_hashes_are_separate() {
        let s = [5u8; DEPOSIT_SECRET_LEN];
        assert_ne!(deposit_verifier(&s), cancel_hash(&s));
        assert_ne!(deposit_verifier(&s), deposit_verifier(&[6u8; DEPOSIT_SECRET_LEN]));
    }

    #[test]
    fn invite_carries_every_address() {
        // With one address, and that address onion, two devices on the same LAN still
        // routed all traffic over Tor. The measured gap was over 10x. The code now
        // carries all of them.
        let addrs = vec![
            "/dns/abcdef.onion/tcp/42612/p2p/12D3KooWTest".to_string(),
            "/ip4/192.168.1.5/tcp/42612/p2p/12D3KooWTest".to_string(),
        ];
        let code = format_server_invite(&addrs, "ABC123");
        let parsed = parse_server_invite(&code).expect("ayristirilmali");
        assert_eq!(parsed.addrs, addrs);
        assert_eq!(parsed.token, "ABC123");
    }

    #[test]
    fn single_address_invites_still_parse() {
        let code = "typeon-server:/ip4/1.2.3.4/tcp/1/p2p/12D3KooWTest#TOK";
        let parsed = parse_server_invite(code).expect("ayristirilmali");
        assert_eq!(parsed.addrs.len(), 1);
        assert_eq!(parsed.token, "TOK");
    }

    #[test]
    fn invite_rejects_missing_token_and_wrong_scheme() {
        assert!(parse_server_invite("typeon-server:/ip4/1.2.3.4/tcp/1/p2p/x").is_err());
        assert!(parse_server_invite("/ip4/1.2.3.4/tcp/1/p2p/x#tok").is_err());
        assert!(parse_server_invite("typeon-server:#tok").is_err());
        // Per-field caps: a huge token or address is refused even though the
        // whole code is under the total cap.
        let long_token = format!("typeon-server:/ip4/1.2.3.4/tcp/1/p2p/x#{}", "t".repeat(1025));
        assert!(parse_server_invite(&long_token).is_err());
        let long_addr = format!("typeon-server:/{}#tok", "a".repeat(513));
        assert!(parse_server_invite(&long_addr).is_err());
    }

    #[test]
    fn deposit_cap_stays_below_the_codec_hard_limit() {
        // Tests the note at the top of the module: libp2p-request-response's CBOR codec
        // truncates requests at 1 MiB. If this constant gets close to that, envelopes
        // start to corrupt silently.
        assert!(MAX_DEPOSIT_BYTES < 1024 * 1024, "codec cannot exceed its hard limit");
        assert!(ServerLimits::default().max_item_bytes as usize <= MAX_DEPOSIT_BYTES);
    }

    #[test]
    fn signing_inputs_bind_every_field() {
        #[allow(clippy::too_many_arguments)]
        fn e(v: u16, sp: &str, cp: &str, tok: &[u8], pk: &[u8], pq: &[u8], ch: &[u8], ts: u64) -> Vec<u8> {
            enroll_signing_input(v, sp, cp, tok, pk, pq, ch, ts)
        }
        let base = e(1, "peer", "me", b"tok", b"pk", b"pq", b"chal", 100);
        assert_ne!(base, e(2, "peer", "me", b"tok", b"pk", b"pq", b"chal", 100));
        // The server id must be in the signed input. Otherwise a server could replay an
        // Enroll it received against another server.
        assert_ne!(base, e(1, "other", "me", b"tok", b"pk", b"pq", b"chal", 100));
        assert_ne!(base, e(1, "peer", "thief", b"tok", b"pk", b"pq", b"chal", 100));
        assert_ne!(base, e(1, "peer", "me", b"tok2", b"pk", b"pq", b"chal", 100));
        assert_ne!(base, e(1, "peer", "me", b"tok", b"pk2", b"pq", b"chal", 100));
        assert_ne!(base, e(1, "peer", "me", b"tok", b"pk", b"pq2", b"chal", 100));
        // The challenge must be in the signed input. Otherwise a captured signature
        // would stay valid on a fresh connection.
        assert_ne!(base, e(1, "peer", "me", b"tok", b"pk", b"pq", b"chal2", 100));
        assert_ne!(base, e(1, "peer", "me", b"tok", b"pk", b"pq", b"chal", 101));

        let rb = rebind_signing_input(b"eid", "peer", "me", b"chal", 100);
        assert_ne!(rb, rebind_signing_input(b"eid", "other", "me", b"chal", 100));
        assert_ne!(rb, rebind_signing_input(b"eid2", "peer", "me", b"chal", 100));
        // A replay from another PeerId or on another connection fails.
        assert_ne!(rb, rebind_signing_input(b"eid", "peer", "thief", b"chal", 100));
        assert_ne!(rb, rebind_signing_input(b"eid", "peer", "me", b"chal2", 100));

        // A shifted field boundary is a different message, and an Enroll signature is
        // never a Rebind signature.
        assert_ne!(e(1, "ab", "c", b"t", b"k", b"q", b"chal", 100), e(1, "a", "bc", b"t", b"k", b"q", b"chal", 100));
        assert_ne!(e(1, "p", "m", b"tok", b"k", b"q", b"chal", 100), e(1, "p", "m", b"tokk", b"", b"q", b"chal", 100));
        assert_ne!(rebind_signing_input(b"ei", "dpeer", "me", b"c", 100), rebind_signing_input(b"eid", "peer", "me", b"c", 100));
        assert_ne!(rb[..25], base[..25], "different tags");
    }
}

/// Is `addr` an onion address? A server address is nothing else. Any other kind (an
/// IP, or a DNS name that may resolve to a private address) is refused in invites and
/// server records. It must be `/dns*/<host>.onion/tcp/<port>`, optionally followed by `/p2p/<peer id>` and nothing
/// else: the only form the dial transport takes.
pub fn is_onion_server_addr(addr: &str) -> bool {
    let mut parts = addr.split('/').skip(1);
    let head = (parts.next(), parts.next(), parts.next(), parts.next());
    let tail_ok = match (parts.next(), parts.next(), parts.next()) {
        (None, _, _) => true,
        (Some("p2p"), Some(id), None) => {
            !id.is_empty() && id.chars().all(|c| !c.is_whitespace() && !c.is_control())
        }
        _ => false,
    };
    if !tail_ok {
        return false;
    }
    match head {
        (Some("dns" | "dns4" | "dns6"), Some(host), Some("tcp"), Some(port)) => {
            // The label before `.onion` must be a base32 onion label:
            // `[a-z2-7]`, 1..=63 chars (a v3 onion is 56 chars; shorter labels
            // are accepted for test/local names, empty or `+`-signed ones are
            // not onion addresses at all).
            let label = host.strip_suffix(".onion").unwrap_or("");
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0)
        }
        // `/onion3/` is refused: the dial transport takes only `/dns*/<host>.onion/tcp/<port>`.
        _ => false,
    }
}

/// The addresses worth storing and dialing for a server: the onion ones (see
/// `is_onion_server_addr`). An empty result means this invite cannot be used.
pub fn public_server_addrs<I, S>(addrs: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    addrs
        .into_iter()
        .map(|a| a.as_ref().trim().to_string())
        .filter(|a| is_onion_server_addr(a))
        .collect()
}

/// Largest blob chunk the server accepts, in bytes.
///
/// The chunk size is chosen per file on the client (see
/// `attachments::FILE_CHUNK_SIZE_V2`), so the server's check cannot be tied to one
/// size. A check against 256 KiB alone would reject every 512 KiB chunk with `TooLarge`.
///
/// The cap comes from the hard 1 MiB request limit of the `request_response` CBOR
/// codec (`REQUEST_SIZE_MAXIMUM`; an oversized request is cut silently and decoding
/// fails). 768 KiB leaves room for a 512 KiB chunk, the AEAD tag and CBOR framing,
/// and stays well under the limit.
pub const MAX_BLOB_CHUNK_BYTES: usize = 768 * 1024;

/// Length of a blob upload secret (`BlobPut.upload_secret`): an 8-byte author tag,
/// shown in the id, then 16 secret bytes.
pub const BLOB_UPLOAD_SECRET_LEN: usize = 24;

/// Length of the author tag at the start of an upload secret.
pub const BLOB_TAG_LEN: usize = 8;

/// The archive bucket id a purge secret deletes (`ar_` + 32 hex chars), or `None` for a
/// malformed secret. `server_seal::server_archive_bucket` builds ids the same way.
pub fn archive_bucket_for_purge_secret(secret_hex: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let secret = hex::decode(secret_hex).ok().filter(|b| b.len() == 32)?;
    let hash = Sha256::new_with_prefix(b"typeon-archive-bucket-v2").chain_update(&secret).finalize();
    Some(format!("ar_{}", hex::encode(&hash[..16])))
}

/// The blob (file) id an upload secret stands for: 48 lowercase hex characters, the
/// author tag in the clear, then `blob_id_hash_hex` of the rest of the secret. The
/// sender picks the secret, names only this id in its `FileOffer`, and proves ownership
/// to the server with the secret itself. The tag lets a group member check that a file
/// id belongs to the member who offers it (core `group_msg_tag`, derived from the hash
/// part, so it differs per file). The server does not read it. `None` if the secret has
/// the wrong length.
pub fn blob_id_for_upload_secret(upload_secret: &[u8]) -> Option<String> {
    if upload_secret.len() != BLOB_UPLOAD_SECRET_LEN {
        return None;
    }
    let (tag, rest) = upload_secret.split_at(BLOB_TAG_LEN);
    Some(format!("{}{}", hex::encode(tag), blob_id_hash_hex(rest)))
}

/// The id part after the tag: a hash of the upload secret's bytes after the tag (32 hex
/// characters). Kept separate so the tag can be derived from it.
pub fn blob_id_hash_hex(secret_after_tag: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::new_with_prefix(b"typeon-blob-id-v3").chain_update(secret_after_tag).finalize();
    hex::encode(&hash[..16])
}

#[cfg(test)]
mod onion_addr_tests {
    use super::{is_onion_server_addr, public_server_addrs};

    #[test]
    fn a_server_address_is_onion_or_refused() {
        for onion in ["/dns/abcdef.onion/tcp/42612/p2p/12D3KooW", "/dns4/abcdef.onion/tcp/1"] {
            assert!(is_onion_server_addr(onion), "{onion}");
        }
        for other in [
            "/ip4/203.0.113.7/tcp/42612/p2p/12D3KooW",
            "/ip4/192.168.1.5/tcp/42612/p2p/12D3KooW",
            "/ip6/2001:db8::1/tcp/1",
            "/dns4/example.org/tcp/1",
            "/dns4/localhost/tcp/1",
            "/onion3/abcdef:42612/p2p/12D3KooW",
            "/dns/.onion/tcp/1",
            "/dns/abcdef.onion./tcp/1",
            "/dns/abcdef.onion",
            "/dns/abcdef.onion/udp/1",
            "/dns/abcdef.onion/tcp/x",
            "/dns/abcdef.onion/tcp/0",
            "/ip4/10.0.0.1/tcp/1/dns/abcdef.onion",
            "/dns/abcdef.onion/tcp/1/junk",
            "/dns/abcdef.onion/tcp/1/p2p/12D3KooW/p2p-circuit",
            "/dns/abcdef.onion/tcp/1/p2p/",
            "abcdef.onion",
            "",
        ] {
            assert!(!is_onion_server_addr(other), "{other}");
        }
        let kept = public_server_addrs(["/dns4/example.org/tcp/1", " /dns/abcdef.onion/tcp/1 "]);
        assert_eq!(kept, vec!["/dns/abcdef.onion/tcp/1".to_string()]);
    }
}
