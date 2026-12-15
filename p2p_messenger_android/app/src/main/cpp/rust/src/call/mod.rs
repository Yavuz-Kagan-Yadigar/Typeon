//! Voice/video calls, 1:1 and group, over a direct connection or the server.
//!
//! Three deliberately separate parts:
//!
//! - **Signalling** (`MessageContent::Call`) rides the normal ratchet path
//!   (`send_message_content`), so a ring reaches the peer over a direct libp2p
//!   connection OR the store-and-forward server, whichever works right now.
//!   Call signals are not acknowledged. Group invites are repeated by the call
//!   sweep (`call_sweep_inner`).
//! - **Media** never touches the core lock or the poll loop. Kotlin encodes
//!   (MediaCodec Opus / H.264) and hands opaque frames to `media_send`, which
//!   encrypts once and pushes into per-link channels. Tokio tasks drain those
//!   into long-lived libp2p streams (libp2p-stream). Connection tasks run on
//!   the tokio runtime, so bytes keep moving while the poll thread is busy or
//!   waiting. A request/response per frame would cost a substream and a
//!   multistream round trip per 60 ms audio packet — over Tor that is +1 RTT.
//! - **Path** per target device: a direct stream when we hold a live
//!   connection to it, otherwise the server relay stream (`RELAY_PROTOCOL`)
//!   addressed to `key_bound_mailbox_id(pair_key)`: an id only the sender and
//!   that receiver compute, which the receiver registers for the call
//!   (`relay_listen_keys`). The server pushes it to the target only if the
//!   target is connected at that moment; nothing is stored.
//!
//! Packet: `[ver=1][stream_id 8][seq u64 BE]` then ChaCha20-Poly1305 over
//! `[kind][sent_ms u32 BE][payload]` (`sent_ms` = wall clock mod 2^32, only for
//! the one-way delay estimate in the stats), header as AAD, nonce = `stream_id[..4] || seq`. Every
//! participant picks a fresh random key + stream id per call and ships them
//! inside the ratchet (Invite/Accept), so the server relays ciphertext only.
//! Each receiver gets its own key (`pair_key`): with one key per sender, any
//! group member could seal packets as any other member.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use futures::{AsyncReadExt as _, AsyncWriteExt as _, StreamExt as _};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use libp2p::{PeerId, StreamProtocol};
use log::{info, warn};
use rand::RngCore as _;
use zeroize::Zeroizing;

use crate::packet::{CallAction, MessageContent};
use crate::{current_time_ms, mono_ms, P2PCore, OptionGroupExt as _, RUNTIME};

mod media_link;
mod signalling;
pub(crate) use media_link::*;
pub use media_link::media_send;
pub use media_link::media_backlog;
pub use media_link::media_request_keyframe;
pub use media_link::media_request_avc;
pub use media_link::media_take_avc_request;
pub use media_link::media_take_keyframe_request;
pub use media_link::media_recv;

const KIND_AUDIO: u8 = 1;
const KIND_VIDEO: u8 = 2;

/// Which local capture feeds the video packetizer. Both kinds enter through
/// the same `media_send(KIND_VIDEO, …)` seam (one seq, one pair-key seal per
/// target), so a screen frame needs no second wire format: only the capture
/// side (Android `MediaProjection`, deferred) and the `KIND_STATE` screen bit
/// differ. `Camera` is the default and the only source before a sender opts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceKind {
    #[default]
    Camera,
    Screen,
}

pub const MEDIA_PROTOCOL: StreamProtocol = StreamProtocol::new("/typeon/media/1.0.0");
pub const RELAY_PROTOCOL: StreamProtocol = StreamProtocol::new(crate::server_proto::RELAY_PROTOCOL);

/// Largest frame accepted from the wire. A 480p keyframe is ~20-60 KB.
pub const MAX_FRAME: usize = 256 * 1024;
/// Frames queued per link before new ones are dropped (~1-2 s of audio +
/// video). A filling queue is the congestion signal Kotlin reads through
/// `media_backlog` to lower the video frame rate and bitrate.
pub const LINK_QUEUE: usize = 48;
/// Queue depth above which a frame of that kind is dropped instead of queued.
/// The link is one ordered stream, so whatever is queued is delay for the
/// audio behind it: video yields first (a 40 KB keyframe is seconds on Tor),
/// audio keeps ~1 s at most. Reports and state use the whole queue.
const VIDEO_QUEUE_MAX: usize = 6;
const AUDIO_QUEUE_MAX: usize = 16;
/// A receiver-reported standing queue (ms) above which audio is held back at
/// the sender, and below which it resumes. The backlog lives in the Tor/TCP
/// pipe (hundreds of cells in flight), invisible to the local queue depth;
/// only not sending drains it. State and report packets keep flowing.
const AUDIO_HOLD_ABOVE_MS: u32 = 400;
const AUDIO_HOLD_BELOW_MS: u32 = 150;
/// A hold lasts at most this long. It re-arms only once the report drops below `AUDIO_HOLD_BELOW_MS`
/// (a stale baseline must not mute a call).
const AUDIO_HOLD_MAX_MS: u64 = 5_000;
/// Received frames waiting for Kotlin. ~1 s of a 3-way video call: a slow
/// decoder must shed old frames, never let them pile up (a queue of 256 would
/// mean 4-5 s of delay on a phone decoding two videos).
const INBOX_MAX: usize = 64;
/// Ring timeout, both directions.
const RING_TIMEOUT_MS: u64 = 45_000;
/// How long and how often a running group call rings absent members again:
/// intervals 30 s, 60 s, 120 s, then 240 s, bounded to `REINVITE_MAX_MS` total
/// per device session, after which re-offering stops (the call itself goes on).
/// Cancellable by construction: the sweep only runs while this device holds an
/// `Active` group session it invites for, so Ended/Joined/Hangup (which end or
/// leave that session) stop it. See `reinvite_interval_ms`.
const REINVITE_MAX_MS: u64 = 30 * 60_000;

/// Delay before the `count`-th re-invite (0-based): 30 s, 60 s, 120 s, 240 s, …
fn reinvite_interval_ms(count: u32) -> u64 {
    match count {
        0 => 30_000,
        1 => 60_000,
        2 => 120_000,
        _ => 240_000,
    }
}
/// Safety net: a group call offer with no Invite for this long is gone, even if
/// its `Ended` signal was lost. Longer than the largest re-invite interval, so
/// "Attend" does not flicker off between two re-invites of a long call.
const OFFER_TTL_MS: u64 = 300_000;
/// What is left of an offer once its inviter hung up.
const OFFER_HANGUP_GRACE_MS: u64 = 40_000;
/// Every participant sends a state packet each second, even muted with the
/// camera off: this long with nothing from anyone means the others are gone
/// (app killed, device off, network lost) and never got to send a Hangup.
const MEDIA_LOST_MS: u64 = 30_000;
/// An Invite older than this (store-and-forward delivered it late) no longer rings.
const INVITE_MAX_AGE_MS: u64 = 60_000;
/// Bound on a group invite's participant list.
const MAX_INVITE_PARTICIPANTS: usize = 1024;
const REOPEN_BACKOFF_MS: u64 = 3_000;
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// Inbound media streams one peer may hold at once (one is normal, a second
/// overlaps it while the peer reopens).
const MAX_INBOUND_PER_PEER: u8 = 4;
/// How long an inbound stream may stay open before its peer is a call target.
const INBOUND_GRACE: Duration = Duration::from_secs(5);

/// Receiver -> sender report, see `media_on_packet`. Never reaches Kotlin.
/// Payload `[target stream id 8][queue ms u16][flags u8]`, flag bit 0 =
/// "send me a keyframe" (RTCP PLI's job): lets the encoder run a long GOP
/// instead of paying for a keyframe every 10 s just in case someone lost one.
const KIND_REPORT: u8 = 3;
const REPORT_EVERY_MS: u64 = 500;
/// Sender -> everyone: `[flags u8]`, bit 0 muted, bit 1 camera off. Sent by
/// Kotlin on change and once a second (a muted sender sends no audio, so
/// silence alone cannot tell "muted" from "lost"). Never reaches Kotlin.
const KIND_STATE: u8 = 4;
/// A report older than this no longer counts as congestion.
const REPORT_TTL_MS: u64 = 3_000;
/// Keyframe requests honoured at most this often, whoever asks: a
/// participant setting the flag on every report would otherwise keep our
/// encoder in keyframe-per-frame mode.
const KEYFRAME_MIN_MS: u64 = 1_000;

/// A Tor circuit can stall for seconds while the link stays open. The 4 MB
/// yamux window takes everything we write meanwhile, so the sender's queue
/// never shows it; the silence on the way back does (the stall hits both
/// directions of the one circuit). A sender whose direct link to a device has
/// carried nothing for this long sends that device's frames over the relay
/// too; the receiver keeps whichever copy comes first. An unmuted device
/// sends audio every 60-120 ms; a muted one only video and the 1 s state packet.
const STALL_MS: u64 = 800;
const STALL_MUTED_MS: u64 = 1_500;
/// A direct link silent for longer is unused: video stops going over it (`Target::direct_silent`).
const STALL_MAX_MS: u64 = 30_000;

/// How often the one-way delay base is re-measured, see `Remote::delay_min`.
const BASE_WINDOW: Duration = Duration::from_secs(30);

const HEADER_LEN: usize = 17;
const TAG_LEN: usize = 16;

// ---------------------------------------------------------------------------
// Wire framing (shared with typeon-server)
// ---------------------------------------------------------------------------

/// `[u16 mailbox len][mailbox][u32 len][data]` — see `server_proto::RELAY_PROTOCOL`.
/// Direct streams use the same framing with an empty mailbox.
pub fn encode_frame(mailbox: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + mailbox.len() + data.len());
    out.extend_from_slice(&(mailbox.len() as u16).to_be_bytes());
    out.extend_from_slice(mailbox);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Reads one frame: `(mailbox, data)`.
pub async fn read_frame<R: futures::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut len2 = [0u8; 2];
    r.read_exact(&mut len2).await?;
    // A mailbox id is 64 hex characters. The length went straight into an
    // allocation: 64 KiB per stream for six header bytes.
    let mailbox_len = u16::from_be_bytes(len2) as usize;
    if mailbox_len > 128 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "mailbox too long"));
    }
    let mut mailbox = vec![0u8; mailbox_len];
    r.read_exact(&mut mailbox).await?;
    let mut len4 = [0u8; 4];
    r.read_exact(&mut len4).await?;
    let n = u32::from_be_bytes(len4) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    // Grows with the bytes that arrive: a declared length alone allocates nothing.
    let mut data = Vec::new();
    futures::AsyncReadExt::take(&mut *r, n as u64).read_to_end(&mut data).await?;
    if data.len() != n {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok((mailbox, data))
}

/// Data bytes one Tor relay cell carries.
const CELL_DATA: usize = 498;
/// Bytes a flush adds before Tor sees them: yamux frame header (12) and a noise frame (2 length + 16 tag).
const FLUSH_OVERHEAD: usize = 30;
/// A flush is sent once its last cell is nearly full (at most this many bytes left empty)...
const CELL_SLACK: usize = 48;
/// ...or when its first frame has waited this long. Bounds the added latency.
const COALESCE_MS: u64 = 50;

/// Unused bytes in the last Tor cell when `len` bytes are flushed at once.
fn cell_waste(len: usize) -> usize {
    match (len + FLUSH_OVERHEAD) % CELL_DATA {
        0 => 0,
        r => CELL_DATA - r,
    }
}

/// Drains `rx` into `w`. Every flush ends a Tor cell, so a small packet flushed alone fills about half a cell. Frames that arrive
/// together are written as one buffer; the flush waits until its last cell is nearly full, at most `COALESCE_MS` after the first frame.
pub async fn pump_writes<W: futures::AsyncWrite + Unpin>(mut w: W, mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>) {
    let mut out: Vec<u8> = Vec::new();
    let mut open = true;
    while open {
        match rx.recv().await {
            Some(buf) => out.extend_from_slice(&buf),
            None => break,
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(COALESCE_MS);
        while cell_waste(out.len()) > CELL_SLACK {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(buf)) => out.extend_from_slice(&buf),
                Ok(None) => { open = false; break; }
                Err(_) => break,
            }
        }
        // A peer that stopped reading must not park this task (and the substream) forever.
        let sent = tokio::time::timeout(Duration::from_secs(5), async { w.write_all(&out).await?; w.flush().await }).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
        out.clear();
    }
    let _ = w.close().await;
}

// ---------------------------------------------------------------------------
// Packet crypto
// ---------------------------------------------------------------------------

fn nonce_for(sid: &[u8; 8], seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&sid[..4]);
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

/// The key this device seals with for one receiver: HKDF-SHA256 of the call's
/// master key (which never leaves this device) and the receiver's fingerprint.
/// The receiver gets it inside the ratchet and cannot compute anyone else's.
fn pair_key(master: &[u8; 32], receiver_fp: &str) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, master)
        .expand_multi_info(&[&b"typeon-call-pair-v1"[..], receiver_fp.as_bytes()], &mut key[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// The key of a relay copy through `server`. Its `key_bound_mailbox_id` is the relay box. Each server has its own
/// (`server_seal::scoped`), so two servers never see the same box or the same bytes.
pub(crate) fn relay_key(key: &[u8], server: &PeerId) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(crate::server_seal::scoped(key, &server.to_bytes(), "relay"))
}

/// The stream id a relay copy through `server` carries in the clear.
fn relay_sid(sid: &[u8; 8], server: &PeerId) -> [u8; 8] {
    let s = crate::server_seal::scoped(sid, &server.to_bytes(), "relay-sid");
    s[..8].try_into().expect("8 of 32 bytes")
}

/// Names a relay server inside a `KIND_REPORT` (encrypted): the one the reporter receives our frames from.
fn relay_tag(server: &PeerId) -> [u8; 8] {
    use sha2::Digest as _;
    let h = sha2::Sha256::new_with_prefix(b"typeon-relay-tag").chain_update(server.to_bytes()).finalize();
    h[..8].try_into().expect("8 of 32 bytes")
}

fn seal_packet(key: &[u8; 32], sid: &[u8; 8], seq: u64, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 1 + payload.len() + TAG_LEN);
    out.push(1);
    out.extend_from_slice(sid);
    out.extend_from_slice(&seq.to_be_bytes());
    let mut pt = Vec::with_capacity(5 + payload.len());
    pt.push(kind);
    pt.extend_from_slice(&(current_time_ms() as u32).to_be_bytes());
    pt.extend_from_slice(payload);
    let ct = ChaCha20Poly1305::new(key.into())
        .encrypt(Nonce::from_slice(&nonce_for(sid, seq)), Payload { msg: &pt, aad: &out })
        .expect("ChaCha20-Poly1305 encryption cannot fail for in-memory buffers");
    out.extend_from_slice(&ct);
    out
}

/// `(stream_id, seq)` of a packet that is long enough to be one.
fn packet_header(packet: &[u8]) -> Option<([u8; 8], u64)> {
    if packet.len() < HEADER_LEN + 1 + TAG_LEN || packet[0] != 1 {
        return None;
    }
    let sid: [u8; 8] = packet[1..9].try_into().ok()?;
    let seq = u64::from_be_bytes(packet[9..17].try_into().ok()?);
    Some((sid, seq))
}

fn open_packet(key: &[u8; 32], sid: &[u8; 8], seq: u64, packet: &[u8]) -> Option<Vec<u8>> {
    let pt = ChaCha20Poly1305::new(key.into())
        .decrypt(
            Nonce::from_slice(&nonce_for(sid, seq)),
            Payload { msg: &packet[HEADER_LEN..], aad: &packet[..HEADER_LEN] },
        )
        .ok()?;
    if pt.len() < 5 { None } else { Some(pt) }
}

// ---------------------------------------------------------------------------
// Media state — a process-wide static, deliberately NOT inside `P2PCore`
// ---------------------------------------------------------------------------

struct Remote {
    fp: String,
    slot: u8,
    key: Zeroizing<[u8; 32]>,
    /// Peer-chosen, so not unique: `Media.remotes` is keyed by `fp`.
    sid: [u8; 8],
    max_seq: u64,
    /// Bit `i` = `max_seq - i` was accepted. Two links (direct + relay during
    /// a switch) can deliver the same packet, and a replay must not play twice.
    seen: u64,
    last_rx_ms: u64,
    /// Monotonic twin of `last_rx_ms` for the lost-call timeout: a wall-clock
    /// step must not end a call.
    last_rx: Option<Instant>,
    /// When this remote was added: a device that never sends counts as silent from then.
    added: Instant,
    /// One-way delay samples (receive time - sender's `sent_ms`). Absolute
    /// values carry the clock difference between the phones; `ewma - min` does
    /// not, and is the queue building up somewhere on the path.
    delay_ewma: f64,
    /// Lowest delay in the current `BASE_WINDOW`; `base_prev` in the one
    /// before. The base is the lower of the two: a slower path (new Tor
    /// circuit, clock step) becomes the new base within 30-60 s instead of
    /// reading as queue for the rest of the call.
    delay_min: f64,
    base_prev: f64,
    base_since: Instant,
    samples: u64,
    /// Lowest delay since the last report. A standing queue delays every
    /// packet in the window; one big frame (a keyframe) only the few behind it.
    win_min: f64,
    /// Queue last reported, for the stats.
    last_queue: u32,
    /// Link the last frame came over (`None` direct, else the relay server).
    /// A route change re-baselines `delay_min`.
    via: Option<PeerId>,
    /// The relay server the last relayed frame came over, and when (`mono_ms`): named in our reports.
    relay_rx: Option<(PeerId, u64)>,
    last_report_ms: u64,
    /// Our decoder for this sender lost sync (dropped frame, late join):
    /// ask for a keyframe in the next report.
    want_keyframe: bool,
    /// Our decoder cannot take this sender's HEVC: every report asks for H.264.
    want_avc: bool,
    /// Last `KIND_STATE` flags from this sender.
    muted: bool,
    video_off: bool,
    /// `KIND_STATE` flag bit 2 (value 4): this sender's video is a screen
    /// capture (`SourceKind::Screen`) rather than a camera.
    screen_sharing: bool,
    /// `mono_ms` of the last packet that came over a direct link (duplicates
    /// included): its age tells a stalled Tor circuit, see [`STALL_MS`].
    last_direct_ms: u64,
}

impl Remote {
    fn new(fp: &str, slot: u8, key: [u8; 32], sid: [u8; 8]) -> Self {
        Remote {
            fp: fp.to_string(), slot, key: Zeroizing::new(key), sid, max_seq: 0, seen: 0, last_rx_ms: 0, last_rx: None, added: Instant::now(),
            delay_ewma: 0.0, delay_min: 0.0, base_prev: f64::INFINITY, base_since: Instant::now(), samples: 0, win_min: f64::INFINITY, last_queue: 0, via: None, relay_rx: None, last_report_ms: 0, want_keyframe: false, want_avc: false,
            muted: false, video_off: false, screen_sharing: false, last_direct_ms: 0,
        }
    }
    fn is_new(&self, seq: u64) -> bool {
        seq > self.max_seq || (self.max_seq - seq < 64 && self.seen & (1 << (self.max_seq - seq)) == 0)
    }
    /// Standing queue over the window since the last call, then a new window.
    fn take_queue_ms(&mut self) -> u32 {
        if self.win_min.is_finite() {
            self.last_queue = (self.win_min - self.delay_min.min(self.base_prev)).max(0.0) as u32;
        }
        self.win_min = f64::INFINITY;
        self.last_queue
    }
    fn rotate_base(&mut self) {
        self.base_prev = self.delay_min;
        self.delay_min = f64::INFINITY;
        self.base_since = Instant::now();
    }
    fn record_delay(&mut self, delay: f64) {
        if self.base_since.elapsed() >= BASE_WINDOW {
            self.rotate_base();
        }
        self.win_min = if self.samples == 0 { delay } else { self.win_min.min(delay) };
        if self.samples == 0 {
            self.delay_ewma = delay;
            self.delay_min = delay;
            self.base_prev = f64::INFINITY;
            self.base_since = Instant::now();
        } else {
            self.delay_ewma = self.delay_ewma * 0.9 + delay * 0.1;
            self.delay_min = self.delay_min.min(delay);
        }
        self.samples += 1;
    }
    fn record(&mut self, seq: u64) {
        if seq > self.max_seq {
            self.seen = u32::try_from(seq - self.max_seq).ok().and_then(|d| self.seen.checked_shl(d)).unwrap_or(0);
            self.max_seq = seq;
        }
        if self.max_seq - seq < 64 {
            self.seen |= 1 << (self.max_seq - seq);
        }
        self.last_rx_ms = current_time_ms();
        self.last_rx = Some(Instant::now());
    }
}

struct Target {
    /// Live connection to this device, refreshed every poll by `media_supervise`.
    peer: Option<PeerId>,
    /// The servers this device reads at (`InboundServers`), refreshed by `media_supervise`. `None`: it never said;
    /// every relay is tried.
    servers: Option<Vec<PeerId>>,
    /// `pair_key` for this device: what we seal its copy of a frame with. A relay copy uses `relay_key` of it.
    key: Zeroizing<[u8; 32]>,
    /// Its audio copy held back, see [`AUDIO_HOLD_ABOVE_MS`]: decided by
    /// this device's own report, so one slow receiver mutes nobody else.
    audio_hold: bool,
    /// `mono_ms` the hold began; `hold_disarmed`: released by `AUDIO_HOLD_MAX_MS`.
    hold_at: u64,
    hold_disarmed: bool,
    /// The relay server this device last reported receiving our frames from (its `KIND_REPORT`), and when
    /// (`mono_ms`). Our copy goes to that one server until the report is older than `REPORT_TTL_MS`, then to all.
    relay_via: Option<(PeerId, u64)>,
    /// The direct link looks stalled: frames go over the relay as well, see [`STALL_MS`].
    dup: bool,
    /// The direct link has been silent for `STALL_MAX_MS`: video goes over the relay only.
    direct_silent: bool,
}

struct Link {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    id: u64,
}

#[derive(Default)]
struct Media {
    active: bool,
    /// Bumped on every start/stop so a link opened for a previous call never
    /// registers into the next one.
    generation: u64,
    /// Master key: only `pair_key` uses it, it is never sent.
    key: Zeroizing<[u8; 32]>,
    sid: [u8; 8],
    seq: u64,
    /// By device fingerprint. A stream id is peer-chosen: keyed by it, one
    /// group member could take another member's id and lock them out.
    remotes: HashMap<String, Remote>,
    next_slot: u8,
    targets: HashMap<String, Target>,
    direct: HashMap<PeerId, Link>,
    relays: HashMap<PeerId, Link>,
    /// Peer -> no new open attempt before this (ms): an open in flight
    /// (`OPEN_TIMEOUT`) or the `REOPEN_BACKOFF_MS` after a failed one.
    opening: HashMap<PeerId, u64>,
    /// Open inbound streams per peer (`MAX_INBOUND_PER_PEER`).
    inbound: HashMap<PeerId, u8>,
    next_link_id: u64,
    inbox: VecDeque<Vec<u8>>,
    sent: u64,
    received: u64,
    /// Outgoing copies dropped on a full link queue.
    dropped: u64,
    /// Received frames dropped because Kotlin fell behind (`INBOX_MAX`).
    rx_dropped: u64,
    via_direct: u64,
    via_relay: u64,
    /// Reporter device fingerprint -> (queue ms it sees on OUR stream, when).
    /// Tor/yamux buffer hundreds of KB inside the stream, so our own link
    /// queue stays empty while seconds pile up on the path — only the far
    /// end can see that.
    reports: HashMap<String, (u32, u64)>,
    /// A receiver asked us for a keyframe; Kotlin takes it via `media_take_keyframe_request`.
    keyframe_asked: bool,
    /// A receiver cannot decode our HEVC; Kotlin takes it via `media_take_avc_request`.
    avc_asked: bool,
    /// When `keyframe_asked` was last set (`KEYFRAME_MIN_MS`).
    keyframe_at: u64,
    /// Encrypted media bytes queued out (per copy) / accepted in.
    bytes_out: u64,
    bytes_in: u64,
    /// Local video capture source (see `SourceKind`); reset with the call.
    source_kind: SourceKind,
    /// Key hash -> highest `seq` seen under it, kept across start/stop (`keep_floors`).
    floors: VecDeque<([u8; 32], u64)>,
}

lazy_static::lazy_static! {
    static ref MEDIA: Mutex<Media> = Mutex::new(Media::default());
    static ref INBOX_READY: Condvar = Condvar::new();
    /// `(call id, sender)` of the last Hangups for calls we did not have:
    /// only that sender's Invite for it is then dropped (a Hangup that
    /// overtook its Invite), not one from another group member. Up to
    /// `ENDED_MEMORY` entries, not one: two overtaken Hangups in a group let
    /// the first Invite ring.
    static ref EARLY_HANGUP: Mutex<VecDeque<(String, String)>> = Mutex::new(VecDeque::new());
    /// Group id -> the last Invite of a group call running there, rung or
    /// not: what "Attend" joins (`start_group_call`).
    static ref GROUP_OFFERS: Mutex<HashMap<String, GroupOffer>> = Mutex::new(HashMap::new());
    /// Group calls one of my other devices is in (`CallAction::Joined`): no "Attend" for them here.
    /// Stamped: a sibling killed mid-call never sends Hangup, so an entry older than
    /// `OFFER_TTL_MS` no longer hides the offer here.
    static ref SIBLING_CALLS: Mutex<VecDeque<(String, Instant)>> = Mutex::new(VecDeque::new());
}

/// `EARLY_HANGUP` sender marking a group call whose `Ended` arrived.
const ENDED: &str = "\u{0}ended";

pub(crate) struct GroupOffer {
    call_id: String,
    video: bool,
    /// The inviter was sharing their screen (`MessageContent::Call.screen_share`).
    screen_share: bool,
    peer_fp: String,
    media_key: Zeroizing<Vec<u8>>,
    stream_id: Vec<u8>,
    participants: Vec<String>,
    at: Instant,
}

fn group_offers() -> MutexGuard<'static, HashMap<String, GroupOffer>> {
    GROUP_OFFERS.lock().unwrap_or_else(|p| p.into_inner())
}

fn sibling_calls() -> MutexGuard<'static, VecDeque<(String, Instant)>> {
    SIBLING_CALLS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether a sibling device is in this call (entry younger than `OFFER_TTL_MS`);
/// expired entries are pruned. A re-Invite refreshes via `sibling_remember`.
fn sibling_in_call(call_id: &str) -> bool {
    let mut calls = sibling_calls();
    let ttl = Duration::from_millis(OFFER_TTL_MS);
    calls.retain(|(_, at)| at.elapsed() < ttl);
    calls.iter().any(|(id, _)| id == call_id)
}

fn sibling_remember(call_id: &str) {
    let mut calls = sibling_calls();
    if let Some(e) = calls.iter_mut().find(|(id, _)| id == call_id) {
        e.1 = Instant::now();
        return;
    }
    if calls.len() >= 16 {
        calls.pop_front();
    }
    calls.push_back((call_id.to_string(), Instant::now()));
}

fn sibling_forget(call_id: &str) {
    sibling_calls().retain(|(id, _)| id != call_id);
}

/// Drops every process-wide call static (offers with media keys, early hangups,
/// sibling calls, last invites). For the wipe/shutdown paths.
pub(crate) fn clear_call_statics() {
    group_offers().clear();
    EARLY_HANGUP.lock().unwrap_or_else(|p| p.into_inner()).clear();
    sibling_calls().clear();
    if let Ok(mut last) = signalling::LAST_INVITES.lock() {
        last.clear();
    }
    if let Ok(mut sig) = signalling::LAST_CALL_SIG.lock() {
        sig.clear();
    }
}

// ---------------------------------------------------------------------------
// Call session (signalling) — lives in `P2PCore.call`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallPhase {
    Outgoing,
    Incoming,
    Active,
}

pub(crate) struct CallSession {
    call_id: String,
    group_id: Option<String>,
    video: bool,
    phase: CallPhase,
    /// The device that rang us (Incoming) or the 1:1 callee (Outgoing); empty
    /// for an outgoing group call.
    peer_fp: String,
    /// Devices this call signals to: 1:1 the peer, group every other member's
    /// active device.
    invited: Vec<String>,
    /// Remote media keys learned so far, kept while still ringing so a group
    /// member who answered before us is wired up the moment we answer.
    keys: HashMap<String, (Zeroizing<Vec<u8>>, Vec<u8>)>,
    /// Devices currently in the call (media flows to/from these).
    joined: HashSet<String>,
    /// Master key, see `pair_key`.
    my_key: Zeroizing<[u8; 32]>,
    my_sid: [u8; 8],
    started_at: u64,
    connected_at: u64,
    /// Monotonic twins of the two above, for the timeouts.
    started: Instant,
    connected: Option<Instant>,
    /// Stream ids of participants that left: a replayed Accept must not add
    /// them back with a fresh replay window.
    retired: HashSet<Vec<u8>>,
    /// Last group Invite we sent, see `call_sweep_inner`.
    last_invite: Instant,
    /// Number of group re-invites sent by this device (drives the growing
    /// schedule in `reinvite_interval_ms`); `reinvite_done`: bounded total reached.
    reinvite_count: u32,
    reinvite_done: bool,
    /// Host mute-all state (`CallAction::MuteAll`, toggled by the host only).
    /// Core only tracks/reports it; muting local capture is the UI/Android side.
    muted_all: bool,
    /// Call host/initiator: for outgoing calls this device (`host_is_me`),
    /// for incoming the ringing device (`host_fp`, the Inviter). Only the host
    /// may toggle `muted_all`.
    host_is_me: bool,
    host_fp: String,
    /// Remote side last signalled a screen share (`screen_share` on the
    /// incoming `Call` packet; for a group, the inviter's).
    screen_share: bool,
    /// This device is sharing its screen; carried as `screen_share` on every
    /// signal this session sends (`send_call_signal`).
    my_screen_share: bool,
}

impl CallSession {
    fn new(call_id: String, group_id: Option<String>, video: bool, phase: CallPhase, peer_fp: String, invited: Vec<String>) -> Self {
        let mut my_key = Zeroizing::new([0u8; 32]);
        let mut my_sid = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut my_key[..]);
        rand::rngs::OsRng.fill_bytes(&mut my_sid);
        let host_is_me = phase == CallPhase::Outgoing;
        let host_fp = if host_is_me { String::new() } else { peer_fp.clone() };
        CallSession {
            call_id, group_id, video, phase, peer_fp, invited,
            keys: HashMap::new(), joined: HashSet::new(),
            my_key, my_sid, started_at: current_time_ms(), connected_at: 0,
            started: Instant::now(), connected: None, retired: HashSet::new(), last_invite: Instant::now(),
            reinvite_count: 0, reinvite_done: false, muted_all: false,
            host_is_me, host_fp, screen_share: false, my_screen_share: false,
        }
    }
}

// ---------------------------------------------------------------------------
// JNI
// ---------------------------------------------------------------------------

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|s| s.into()).unwrap_or_else(|_| {
        let _ = env.exception_clear();
        String::new()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_startCall<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, peer: JString<'local>, video: jboolean) -> jstring {
    let peer = jstr(&mut env, &peer);
    let out = match crate::catch_panic(move || {
        let _guard = RUNTIME.enter();
        crate::core_lock().start_call(peer, video != 0)
    }) {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => format!("Error: {}", e),
        Err(e) => format!("Error: {}", e),
    };
    crate::safe_new_jstring(&mut env, out)
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_startGroupCall<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, group_id: JString<'local>, video: jboolean) -> jstring {
    let group_id = jstr(&mut env, &group_id);
    let out = match crate::catch_panic(move || {
        let _guard = RUNTIME.enter();
        crate::core_lock().start_group_call(group_id, video != 0)
    }) {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => format!("Error: {}", e),
        Err(e) => format!("Error: {}", e),
    };
    crate::safe_new_jstring(&mut env, out)
}

/// `identity_ids_json`: JSON array of contact identity ids. Returns the group id or "Error: ...".
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callGroupFor<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, identity_ids_json: JString<'local>, name: JString<'local>) -> jstring {
    let ids = jstr(&mut env, &identity_ids_json);
    let name = jstr(&mut env, &name);
    let out = match crate::catch_panic(move || {
        let ids: Vec<String> = serde_json::from_str(&ids).map_err(|e| e.to_string())?;
        let _guard = RUNTIME.enter();
        crate::core_lock().call_group_for(ids, &name)
    }) {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => format!("Error: {}", e),
        Err(e) => format!("Error: {}", e),
    };
    crate::safe_new_jstring(&mut env, out)
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_acceptCall<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jboolean {
    let r = crate::catch_panic(|| {
        let _guard = RUNTIME.enter();
        crate::core_lock().accept_call()
    });
    matches!(r, Ok(Ok(()))) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_endCall<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jboolean {
    let r = crate::catch_panic(|| {
        let _guard = RUNTIME.enter();
        crate::core_lock().end_call()
    });
    r.is_ok() as jboolean
}

/// 0 = no call running in the group (or I am in it), 1 = voice, 2 = video.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_groupCallOffer<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, group_id: JString<'local>) -> jint {
    let group_id = jstr(&mut env, &group_id);
    crate::catch_panic(move || crate::core_lock_read().group_call_offer(&group_id)).unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callState<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>) -> jstring {
    let out = crate::catch_panic(|| crate::core_lock_read().call_state_json()).unwrap_or_else(|_| "{\"state\":\"idle\"}".to_string());
    crate::safe_new_jstring(&mut env, out)
}

/// No core lock: the audio/video threads call this 20-40 times a second.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callSend<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, kind: jint, data: JByteArray<'local>) -> jboolean {
    let bytes = crate::jbytearray_to_vec(&mut env, &data);
    crate::catch_panic(move || media_send(kind.clamp(0, 255) as u8, &bytes)).unwrap_or(false) as jboolean
}

/// `[kind][slot][payload]` or null on timeout. No core lock.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callRecv<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, timeout_ms: jint) -> jni::sys::jbyteArray {
    match crate::catch_panic(move || media_recv(timeout_ms.max(0) as u64)) {
        Ok(Some(frame)) => crate::bytes_to_jbytearray(&mut env, &frame),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callRequestKeyframe<'local>(_env: JNIEnv<'local>, _class: JClass<'local>, slot: jint) {
    let _ = crate::catch_panic(move || media_request_keyframe(slot.clamp(0, 255) as u8));
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callRequestAvc<'local>(_env: JNIEnv<'local>, _class: JClass<'local>, slot: jint) {
    let _ = crate::catch_panic(move || media_request_avc(slot.clamp(0, 255) as u8));
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callTakeAvcRequest<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jboolean {
    crate::catch_panic(media_take_avc_request).unwrap_or(false) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callTakeKeyframeRequest<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jboolean {
    crate::catch_panic(media_take_keyframe_request).unwrap_or(false) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callBacklog<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jint {
    crate::catch_panic(media_backlog).unwrap_or(0) as jint
}

/// Tests that drive the process-wide call statics (`MEDIA`, `GROUP_OFFERS`,
/// `EARLY_HANGUP`, `SIBLING_CALLS`) hold this: the suite runs on many threads.
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests;
