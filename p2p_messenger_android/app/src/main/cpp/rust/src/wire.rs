//! libp2p wire types (keepalive, ack, envelope) and the combined `P2PBehaviour`.

use super::*;


/// The request only checks that the connection is still alive. `request_response::cbor` needs the struct to serialize and deserialize as CBOR,
/// which `#[derive(Serialize, Deserialize)]` provides.
/// `bye`: "I am shutting down, do not dial me until I connect again" (desktop Quit). The receiver parks the device (`parked:{fp}` meta), and
/// `try_reconnect_device` skips it until a new connection from it arrives.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeepAliveRequest {
    #[serde(default)]
    pub bye: bool,
}
/// `quiet_ms`: "I am saving radio (metered network, screen off) — do not
/// probe me again for this long". Without it a phone on mobile data could
/// quiet its own timers but every peer's 20-60 s probe still woke its radio.
///
/// Wire: `None` is encoded as CBOR null, so older peers keep working; the hint is a one-field map, sent
/// only in radio-saver mode. Both forms decode.
#[derive(Debug, Clone, Default)]
pub struct KeepAliveResponse {
    pub quiet_ms: Option<u64>,
}

impl Serialize for KeepAliveResponse {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self.quiet_ms {
            None => s.serialize_unit(),
            Some(q) => {
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("quiet_ms", &q)?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for KeepAliveResponse {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Hint { quiet_ms: u64 },
            Other(serde::de::IgnoredAny),
        }
        Ok(match Wire::deserialize(d)? {
            Wire::Hint { quiet_ms } => KeepAliveResponse { quiet_ms: Some(quiet_ms) },
            Wire::Other(_) => KeepAliveResponse { quiet_ms: None },
        })
    }
}

/// Batched delivery acknowledgement. See `ACK_PROTOCOL` / `flush_outbound_acks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckBatchRequest {
    pub ids: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckBatchResponse;

/// One envelope, sent straight to a connected device. See `ENVELOPE_PROTOCOL`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeRequest {
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeResponse;

/// See the `P2PCore.keepalive_state` field docs.
pub(crate) struct KeepAliveState {
    /// The connection may be dead (the network changed, or one of our packets was not acknowledged quickly). It is probed immediately, and
    /// closed on a SINGLE failure, so a half-open connection is not left in place for 3 consecutive timeouts (about 25-60 s). During that
    /// time, messages were written to a dead socket (measured on the device: on a Wi-Fi to mobile switch, the other side did not notice for 35 s).
    pub(crate) suspect: bool,
    /// When this connection was last established or re-established. It is used ONLY to compute the `KEEPALIVE_STABILIZE_MS` threshold. It is NOT
    /// reset by a successful keepalive. It is reset on reconnection.
    pub(crate) connected_since: u64,
    /// When the next keepalive request will be sent.
    pub(crate) next_due_at: u64,
    /// Number of consecutive failures. See `KEEPALIVE_FAILURES_BEFORE_DISCONNECT`.
    pub(crate) consecutive_failures: u32,
    /// The id of the request in flight, if any. It prevents several keepalive requests from being outstanding on the same connection at once.
    pub(crate) outstanding: Option<request_response::OutboundRequestId>,
    /// Interval chosen at the last successful probe (0 = none yet). An
    /// inbound probe also proves liveness and restarts this interval, so
    /// both sides fall into one schedule — the radio-saver peer's window —
    /// instead of each waking the other's LTE radio on its own clock.
    pub(crate) interval_ms: u64,
    /// Peer advertised `KEEPALIVE_QUIET_PROTOCOL` (can decode `quiet_ms`).
    pub(crate) quiet_capable: bool,
}

// --- Request size caps ---
//
// The library's `cbor` codec reads up to 1 MiB of every inbound request into memory before the application sees it, on up to
// 100 streams per connection and behaviour. A peer that never finishes its requests could make us hold hundreds of MiB.
// `Capped` keeps the cbor wire format (it calls the same codec) but stops reading a request at `MAX` bytes. Used where the
// legitimate request is small; envelopes and server RPC need the full 1 MiB.

/// Names the library's cbor codec, whose module is private.
pub(crate) trait HasCodec {
    type Codec;
}
impl<C> HasCodec for request_response::Behaviour<C>
where
    C: request_response::Codec + Clone + Send + 'static,
{
    type Codec = C;
}
pub(crate) type CborCodec<Req, Resp> = <request_response::cbor::Behaviour<Req, Resp> as HasCodec>::Codec;

/// See above. The methods are written as `#[async_trait]` expands them (the `Codec` trait is declared with it).
/// `RESP`: the same cap on a response (default none).
pub(crate) struct Capped<C, const MAX: u64, const RESP: u64 = { u64::MAX }> {
    inner: C,
}
impl<C: Default, const MAX: u64, const RESP: u64> Default for Capped<C, MAX, RESP> {
    fn default() -> Self {
        Capped { inner: C::default() }
    }
}
impl<C: Clone, const MAX: u64, const RESP: u64> Clone for Capped<C, MAX, RESP> {
    fn clone(&self) -> Self {
        Capped { inner: self.inner.clone() }
    }
}

type CodecFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<T>> + Send + 'a>>;

impl<C, const MAX: u64, const RESP: u64> request_response::Codec for Capped<C, MAX, RESP>
where
    C: request_response::Codec + Send,
    C::Protocol: Sync,
{
    type Protocol = C::Protocol;
    type Request = C::Request;
    type Response = C::Response;

    fn read_request<'life0, 'life1, 'life2, 'async_trait, T>(
        &'life0 mut self,
        protocol: &'life1 Self::Protocol,
        io: &'life2 mut T,
    ) -> CodecFuture<'async_trait, Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send + 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut limited = futures::AsyncReadExt::take(io, MAX);
            self.inner.read_request(protocol, &mut limited).await
        })
    }

    fn read_response<'life0, 'life1, 'life2, 'async_trait, T>(
        &'life0 mut self,
        protocol: &'life1 Self::Protocol,
        io: &'life2 mut T,
    ) -> CodecFuture<'async_trait, Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send + 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let mut limited = futures::AsyncReadExt::take(io, RESP);
            self.inner.read_response(protocol, &mut limited).await
        })
    }

    fn write_request<'life0, 'life1, 'life2, 'async_trait, T>(
        &'life0 mut self,
        protocol: &'life1 Self::Protocol,
        io: &'life2 mut T,
        req: Self::Request,
    ) -> CodecFuture<'async_trait, ()>
    where
        T: futures::AsyncWrite + Unpin + Send + 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.inner.write_request(protocol, io, req).await })
    }

    fn write_response<'life0, 'life1, 'life2, 'async_trait, T>(
        &'life0 mut self,
        protocol: &'life1 Self::Protocol,
        io: &'life2 mut T,
        res: Self::Response,
    ) -> CodecFuture<'async_trait, ()>
    where
        T: futures::AsyncWrite + Unpin + Send + 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.inner.write_response(protocol, io, res).await })
    }
}

/// `KeepAliveRequest` is a flag. The answer is at most a one-entry map (`quiet_ms`).
pub(crate) type KeepAliveCodec = Capped<CborCodec<KeepAliveRequest, KeepAliveResponse>, 1024, 64>;
/// `ACK_BATCH_MAX` (256) message ids of about 40 bytes. The answer is a unit.
pub(crate) type AckCodec = Capped<CborCodec<AckBatchRequest, AckBatchResponse>, { 64 * 1024 }, 64>;
/// Server RPC. A request keeps the library's 1 MiB. A response is at most a fetch batch (`MAX_FETCH_BATCH_BYTES`) plus
/// one item over it (`MAX_DEPOSIT_BYTES`), not the codec's 10 MiB default.
pub(crate) type ServerRpcCodec = Capped<CborCodec<server_proto::ServerRequest, server_proto::ServerResponse>, { 1024 * 1024 }, { 4 * 1024 * 1024 }>;
/// A file id and a chunk index. The answer: one chunk (at most a server blob chunk) plus framing, not the codec's 10 MiB default,
/// so a source cannot make 40 requests in flight buffer 400 MiB.
pub(crate) type FileChunkCodec = Capped<CborCodec<FileChunkRequest, FileChunkResponse>, 4096, { crate::server_proto::MAX_BLOB_CHUNK_BYTES as u64 + 4096 }>;

// --- libp2p combined behaviour ---
//
// Kademlia (DHT) discovery. The Identify protocol is REQUIRED for Kademlia: it lets Kademlia learn the listen addresses of connected peers
// and add them to the routing table (see docs.rs/libp2p/kad: "the Identify protocol must be manually hooked up to Kademlia").
// Message and handshake packets travel over the envelope protocol or the server. The relay carries them blindly.
#[derive(NetworkBehaviour)]
pub(crate) struct P2PBehaviour {
    pub(crate) kad: kad::Behaviour<MemoryStore>,
    pub(crate) identify: OnionIdentify,
    /// Active connection liveness check. See `KeepAliveRequest` / `KeepAliveState` and the Keepalive arm of `poll_events`. A half-open connection
    /// (libp2p still thinks it is connected, but the other side is actually unreachable) is detected within seconds, by periodic active probes.
    /// It is NOT detected by waiting for a write error, which could take minutes. The stock `libp2p::ping::Behaviour` is NOT used: it applies one
    /// fixed interval to ALL connections. This custom `request_response` protocol instead widens the probe interval once the connection is stable
    /// (see `KEEPALIVE_STABILIZE_MS`), which saves radio and battery.
    pub(crate) keepalive: request_response::Behaviour<KeepAliveCodec>,
    /// see `ACK_PROTOCOL`.
    pub(crate) acks: request_response::Behaviour<AckCodec>,
    /// see `ENVELOPE_PROTOCOL`.
    pub(crate) envelopes: request_response::cbor::Behaviour<EnvelopeRequest, EnvelopeResponse>,
    /// Call media streams (`call::MEDIA_PROTOCOL`, and the server relay) —
    /// long-lived streams driven by tokio tasks, see `call` module docs.
    pub(crate) stream: libp2p_stream::Behaviour,
    /// File attachment chunk transfer. It sends a request/response (RPC-like) directly to one target `PeerId`. Moving a 4 GB file through a
    /// pub/sub topic (designed for small, frequent messages) would be impractical. See the attachments/mod.rs module note.
    pub(crate) file_chunks: request_response::Behaviour<FileChunkCodec>,
    /// Connectivity through a relay, for reaching peers that cannot be dialed directly (different network, or behind NAT). This device can use a
    /// relay to reach them. It is always enabled on every device.
    pub(crate) relay_client: relay::client::Behaviour,
    /// Whether this device can act as a relay for OTHER devices. This is the concrete form of node mode's optional
    /// Circuit Relay v2 service.
    ///
    /// `Toggle<_>` is used. Whether it is Some or None is chosen in `start_network` from the `node_mode` passed in. The `Toggle` docs also say the
    /// state can only be chosen at initialization. That matches the existing limit of `set_node_mode` exactly (no live toggle: the change takes
    /// effect at the next `start_network`), so it restricts nothing new.
    ///
    /// Built only with `node_mode`. With `Toggle::from(None)` the HOP handler is not registered at all, so identify never reports
    /// the protocol. libp2p-relay's HOP handler (`behaviour/handler.rs::listen_protocol`) advertises HOP without looking at `Config`,
    /// and without this gate every device would be recorded as a relay candidate and fail with "Remote reported resource limit exceeded".
    /// So `known_relay_peers` contains ONLY devices that can really serve (`node_mode=true`).
    pub(crate) relay: Toggle<relay::Behaviour>,
    /// LAN-only mode only (`network/lan.rs`): finds devices on the local network. Off in the normal onion-only
    /// mode, where it would beacon our PeerId on the LAN. UPnP and dcutr are never used.
    pub(crate) mdns: Toggle<libp2p::mdns::tokio::Behaviour>,
}

/// identify that tells peers only our onion address. Listen addresses (the onion listener's loopback label, relay
/// circuits that name our relay) and any other external address never reach it, so a peer learns no circuit, LAN or
/// loopback address of ours.
pub(crate) struct OnionIdentify(pub(crate) identify::Behaviour);

impl NetworkBehaviour for OnionIdentify {
    type ConnectionHandler = <identify::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = identify::Event;

    fn handle_established_inbound_connection(
        &mut self,
        id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: libp2p::swarm::ConnectionId,
        peer: Option<PeerId>,
        addrs: &[Multiaddr],
        role: libp2p::core::Endpoint,
    ) -> Result<Vec<Multiaddr>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_pending_outbound_connection(id, peer, addrs, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role: libp2p::core::Endpoint,
    ) -> Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_established_outbound_connection(id, peer, addr, role)
    }

    fn on_swarm_event(&mut self, event: libp2p::swarm::FromSwarm) {
        use libp2p::swarm::FromSwarm;
        // Only what identify uses; no address of this host reaches it but an onion.
        match event {
            FromSwarm::ConnectionEstablished(_) | FromSwarm::ConnectionClosed(_) | FromSwarm::DialFailure(_) => self.0.on_swarm_event(event),
            FromSwarm::ExternalAddrConfirmed(e) if is_onion_multiaddr(e.addr) => self.0.on_swarm_event(event),
            FromSwarm::ExternalAddrExpired(e) if is_onion_multiaddr(e.addr) => self.0.on_swarm_event(event),
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: libp2p::swarm::ConnectionId,
        event: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
        self.0.on_connection_handler_event(peer, id, event)
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>> {
        self.0.poll(cx)
    }
}
