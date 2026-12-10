//! Enrollment connections: one per server, each with its own libp2p identity.
//!
//! Everything that needs the enrollment (Hello/Enroll/Rebind, Register, Fetch, Ack, archive, blob uploads, the
//! server's `Notify`/`Push`, and call relay streams) goes over the server's own small swarm. Its PeerId comes from
//! a random Ed25519 key made when the server is added (`ServerRecord.enroll_libp2p_sk`), never from the identity or
//! the main swarm's key. So no server sees the PeerId that contacts dial, and two servers never see the same one.
//! The main swarm never connects to a server.
//!
//! Battery: no timer of its own. `server_sweep` dials it with the same backoff as before; `poll_events` drives it
//! (`drive_enrol_conns`) and `wait_for_network_activity` wakes on its events, as for `anon.rs`.

use super::*;
use futures::{FutureExt as _, StreamExt as _};
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{StreamProtocol, Swarm};

/// The enrollment swarm's behaviours: the server RPC (both ways: the server pushes `Notify`) and call relay streams.
#[derive(NetworkBehaviour)]
pub(crate) struct EnrolBehaviour {
    pub(crate) rpc: request_response::Behaviour<crate::ServerRpcCodec>,
    pub(crate) stream: libp2p_stream::Behaviour,
}

pub(crate) type EnrolEvent = SwarmEvent<EnrolBehaviourEvent>;

/// One server's enrollment connection.
pub(crate) struct EnrolConn {
    pub(crate) swarm: Swarm<EnrolBehaviour>,
    server_peer: PeerId,
    /// Addresses to dial at the next drive (`dial_enrol_conn`); the dial goes out inside the runtime.
    pub(crate) dial: Option<Vec<Multiaddr>>,
    /// Events `wait_for_network_activity` took out of the swarm, handled first on the next drive.
    pub(crate) deferred: Vec<EnrolEvent>,
    /// Opens call relay streams to the server (`call::media_supervise`).
    pub(crate) control: libp2p_stream::Control,
    /// The server was removed: the connection stays this long (`mono_ms`) for the unregister and purge requests.
    pub(crate) retire_at: Option<u64>,
}

/// The libp2p keypair of a server's enrollment connection.
pub(crate) fn enrol_keypair(rec: &ServerRecord) -> Option<libp2p::identity::Keypair> {
    let mut sk = zeroize::Zeroizing::new(rec.enroll_libp2p_sk.clone());
    (sk.len() == 32).then_some(())?;
    libp2p::identity::Keypair::ed25519_from_bytes(sk.as_mut_slice()).ok()
}

/// A new random enrollment connection key (32 bytes), for `ServerRecord.enroll_libp2p_sk`.
pub(crate) fn new_enrol_secret() -> Vec<u8> {
    let mut sk = vec![0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut sk);
    sk
}

impl P2PCore {
    /// The PeerId this device has at `server_id` (`EnrolConn`).
    pub(crate) fn enrol_peer_id(&self, server_id: &str) -> Option<PeerId> {
        let rec = self.servers.iter().find(|s| s.server_id == server_id)?;
        Some(enrol_keypair(rec)?.public().to_peer_id())
    }

    /// Is the enrollment connection to `server_id` up?
    pub(crate) fn enrol_connected(&self, server_id: &str) -> bool {
        self.enrol_conns.get(server_id).is_some_and(|c| c.swarm.is_connected(&c.server_peer))
    }

    /// Dials the server on its enrollment connection, making the connection first if there is none.
    pub(super) fn dial_enrol_conn(&mut self, server_id: &str, addrs: Vec<Multiaddr>) {
        if !self.enrol_conns.contains_key(server_id) {
            let Some(conn) = self.open_enrol_conn(server_id) else { return };
            self.enrol_conns.insert(server_id.to_string(), conn);
        }
        if let Some(conn) = self.enrol_conns.get_mut(server_id) {
            conn.dial = Some(addrs);
        }
    }

    fn open_enrol_conn(&self, server_id: &str) -> Option<EnrolConn> {
        use libp2p::core::muxing::StreamMuxerBox;
        use libp2p::core::transport::Transport as _;
        use libp2p::core::upgrade::Version;
        let client = self.tor.as_ref()?.client.clone();
        let rec = self.servers.iter().find(|s| s.server_id == server_id)?;
        let server_peer: PeerId = server_id.parse().ok()?;
        let keypair = enrol_keypair(rec)?;
        let noise = libp2p::noise::Config::new(&keypair).ok()?;
        let transport = libp2p::core::transport::timeout::TransportTimeout::new(
            crate::tor::ArtiDialTransport::new(Some(client))
                .upgrade(Version::V1Lazy)
                .authenticate(noise)
                .multiplex(libp2p::yamux::Config::default())
                .map(|(p, m), _| (p, StreamMuxerBox::new(m))),
            std::time::Duration::from_secs(crate::tuning::SWARM_CONNECTION_TIMEOUT_SECS),
        )
        .boxed();
        // `BLOB_REQUEST_TIMEOUT_MS` (90 s): the library's 10 s default is too short for a large payload over Tor.
        let behaviour = EnrolBehaviour {
            rpc: request_response::Behaviour::new(
                [(StreamProtocol::new(server_proto::SERVER_PROTOCOL), request_response::ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(std::time::Duration::from_millis(BLOB_REQUEST_TIMEOUT_MS)),
            ),
            stream: libp2p_stream::Behaviour::new(),
        };
        let control = behaviour.stream.new_control();
        let swarm = Swarm::new(
            transport,
            behaviour,
            keypair.public().to_peer_id(),
            // The main swarm's idle timeout: each re-dial costs a circuit build.
            libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(std::time::Duration::from_secs(1800)),
        );
        Some(EnrolConn { swarm, server_peer, dial: None, deferred: Vec::new(), control, retire_at: None })
    }

    /// Sends `req` on the enrollment connection of the server `peer`. The key names the request in `server_inflight`.
    pub(super) fn send_server_request(&mut self, peer: PeerId, req: ServerRequest) -> Option<ServerRequestKey> {
        let conn = self.enrol_conns.values_mut().find(|c| c.server_peer == peer)?;
        Some((peer, conn.swarm.behaviour_mut().rpc.send_request(&peer, req)))
    }

    /// `(server PeerId, call relay stream control)` of each connected and enrolled server.
    pub(crate) fn ready_server_controls(&self) -> Vec<(PeerId, libp2p_stream::Control)> {
        self.ready_server_peers()
            .into_iter()
            .filter_map(|p| self.enrol_conns.values().find(|c| c.server_peer == p).map(|c| (p, c.control.clone())))
            .collect()
    }

    /// Dials, takes events, and hands them to the server handlers. `poll_events` calls it every turn, before the
    /// incoming drain: fetched and pushed envelopes go into `incoming`.
    pub(crate) fn drive_enrol_conns(&mut self, incoming: &mut Vec<(Option<PeerId>, Vec<u8>)>) {
        let now = mono_ms();
        self.enrol_conns.retain(|_, c| c.retire_at.map_or(true, |at| now < at));
        if self.enrol_conns.is_empty() {
            return;
        }
        // The circuit is built now: Tor must not sleep through it.
        if self.tor_dormant && self.enrol_conns.values().any(|c| c.dial.is_some()) {
            if let Some(tor) = &self.tor {
                tor.set_dormant(false);
                self.tor_dormant = false;
            }
        }
        let mut events: Vec<ServerEventLocal> = Vec::new();
        let mut links: Vec<(PeerId, bool)> = Vec::new();
        // (server peer, answered?): see `server_rpc_timeouts`.
        let mut outcomes: Vec<(PeerId, bool)> = Vec::new();
        let conns = &mut self.enrol_conns;
        crate::RUNTIME.block_on(async {
            for conn in conns.values_mut() {
                if let Some(addrs) = conn.dial.take() {
                    let opts = DialOpts::peer_id(conn.server_peer).addresses(addrs).build();
                    if let Err(e) = conn.swarm.dial(opts) {
                        warn!("Server dial failed: {}", e);
                    }
                }
                let server = conn.server_peer;
                let mut deferred = std::mem::take(&mut conn.deferred);
                deferred.reverse();
                for _ in 0..anon::MAX_ANON_EVENTS_PER_TURN {
                    let event = match deferred.pop() {
                        Some(e) => e,
                        None => match conn.swarm.next().now_or_never().flatten() {
                            Some(e) => e,
                            None => break,
                        },
                    };
                    match event {
                        SwarmEvent::ConnectionEstablished { peer_id, num_established, .. } if peer_id == server => {
                            if num_established.get() == 1 {
                                links.push((server, true));
                            }
                        }
                        SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } if peer_id == server => {
                            links.push((server, false));
                        }
                        SwarmEvent::Behaviour(EnrolBehaviourEvent::Rpc(ev)) => match ev {
                            request_response::Event::Message { peer, message: request_response::Message::Request { request, channel, .. }, .. } => {
                                events.push(ServerEventLocal::Request { peer, request, channel });
                            }
                            request_response::Event::Message { peer, message: request_response::Message::Response { request_id, response }, .. } => {
                                outcomes.push((peer, true));
                                events.push(ServerEventLocal::Response { key: (peer, request_id), response });
                            }
                            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                if matches!(error, request_response::OutboundFailure::Timeout) {
                                    outcomes.push((peer, false));
                                }
                                warn!("Server request failed: {:?}", error);
                                events.push(ServerEventLocal::OutboundFailure { key: (peer, request_id) });
                            }
                            request_response::Event::InboundFailure { error, .. } => {
                                warn!("Could not send reply to server: {:?}", error);
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
                // Over the budget: the rest waits for the next turn, in order.
                deferred.reverse();
                conn.deferred = deferred;
            }
        });
        for (peer, up) in links {
            self.server_rpc_timeouts.remove(&peer);
            self.note_server_connection(peer, up);
        }
        if !events.is_empty() {
            crate::lock_watch::phase("drive_server_sync");
            let replies = self.drive_server_sync(events, incoming);
            for (peer, channel, response) in replies {
                if let Some(conn) = self.enrol_conns.values_mut().find(|c| c.server_peer == peer) {
                    let _ = conn.swarm.behaviour_mut().rpc.send_response(channel, response);
                }
            }
        }
        // The server connection has no keepalive. After a network switch a silently dead Tor circuit stayed
        // "connected", so every request waited for its timeout and the sweep never redialed.
        for (peer, answered) in outcomes {
            if answered {
                self.server_rpc_timeouts.remove(&peer);
                continue;
            }
            let n = self.server_rpc_timeouts.entry(peer).or_insert(0);
            *n += 1;
            if *n >= crate::tuning::SERVER_RPC_TIMEOUTS_BEFORE_DISCONNECT {
                warn!("Server did not reply to {} requests in a row, connection considered dead, re-establishing: {}", n, crate::log_id(&peer));
                self.server_rpc_timeouts.remove(&peer);
                if let Some(conn) = self.enrol_conns.values_mut().find(|c| c.server_peer == peer) {
                    let _ = conn.swarm.disconnect_peer_id(peer);
                }
            }
        }
    }
}
