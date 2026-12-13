//! Tor onion service integration. The node is onion-only: every connection in and out goes over Tor.
//!
//! Architecture:
//! - **Host (being reachable):** an onion service is started with `arti-client`. Each inbound Tor stream (rendezvous) is handed to the
//!   swarm in-process through `OnionListen`, a listen-only libp2p transport fed by a channel. No TCP port is opened, so no other app or
//!   user on this machine can reach the swarm.
//! - **Dial (connecting to a peer's .onion):** a separate libp2p `Transport` (`ArtiDialTransport`, below) dials
//!   `/dns/<host>.onion/tcp/<port>` addresses over Tor with `TorClient::connect`.
//!
//! rustls is used instead of native-tls (to avoid openssl). arti's rustls uses `ring`, which this project already cross-compiles
//! (see the note in Cargo.toml).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorAddr, TorClient};
use futures::future::BoxFuture;
use futures::{AsyncRead, AsyncWrite, StreamExt as _};
use libp2p::core::multiaddr::Protocol;
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::{Multiaddr, Transport};
use tokio::io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf};
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_proto::stream::IncomingStreamRequest;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::handle_rend_requests;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use safelog::DisplayRedacted as _;

/// Fixed nickname for the persistent .onion identity. The same nickname gives the same keystore key, so the device keeps the SAME
/// .onion address across restarts (the Tor counterpart of PeerId persistence).
const ONION_NICKNAME: &str = "p2pmsg";

/// Current Tor state, shown in the UI (see `tor_status` in network/power.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorStatus {
    /// Off (the user did not enable Tor).
    Disabled,
    /// arti is bootstrapping (downloading the Tor network consensus). On first launch this can take several seconds.
    Bootstrapping,
    /// Ready: bootstrap is complete AND the onion service is published, so a .onion address exists.
    Ready,
    /// Failed (bootstrap or onion error). See logcat.
    Failed,
}

impl TorStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TorStatus::Disabled => "disabled",
            TorStatus::Bootstrapping => "bootstrapping",
            TorStatus::Ready => "ready",
            TorStatus::Failed => "failed",
        }
    }
}

/// Sets a bootstrap result, except over `Failed`. `Failed` means the inbound bridge ended. Only its relaunch (see `launch`) leaves it.
fn set_status(status: &Mutex<TorStatus>, new: TorStatus) {
    let mut s = status.lock().unwrap_or_else(|p| p.into_inner());
    if *s != TorStatus::Failed {
        *s = new;
    }
}

/// Maximum number of inbound onion streams bridged at once. A peer needs one per connection.
const MAX_INBOUND_ONION_STREAMS: usize = 64;
/// Maximum number of inbound streams one rendezvous circuit may hold open (of the `MAX_INBOUND_ONION_STREAMS` slots). Our
/// dialer opens a fresh circuit per connection.
const MAX_STREAMS_PER_CIRCUIT: u32 = 3;
/// A bridged stream that sends nothing for this long is closed. libp2p's dialer speaks first, and a silent stream held its slot
/// for the 60 s upgrade timeout.
const INBOUND_FIRST_BYTE_SECS: u64 = 15;
/// An inbound connection must finish Noise and Yamux within this time after its first byte. Half the outgoing timeout: the
/// rendezvous circuit is already built, and a stream that stalls mid-handshake held its slot for the full 60 s.
pub const INBOUND_UPGRADE_SECS: u64 = 30;
/// Inbound streams waiting for the swarm to take them.
const INBOUND_QUEUE: usize = 16;
/// Concurrent detached `.onion` dials. Each builds its own circuit; without
/// a bound, a dialer retrying every unreachable peer spawned unbounded
/// `connect_with_prefs` tasks (and circuits) that outlived their dial.
const MAX_CONCURRENT_DIALS: usize = 32;

/// Shared handle to the running Tor layer. The `TorClient` is also used by the dial transport (see `ArtiDialTransport`), hence the `Arc`.
pub struct TorHandle {
    pub client: Arc<TorClient<TokioRustlsRuntime>>,
    status: Arc<Mutex<TorStatus>>,
    onion_addr: Arc<Mutex<Option<String>>>,
    /// Keeps the onion service alive (dropping it stops the service). The bridge task swaps in a relaunched one.
    _service: Arc<Mutex<Option<Arc<tor_hsservice::RunningOnionService>>>>,
    /// How many bootstrap retry loops are running (the launch loop plus at
    /// most one `notify_network_changed` loop). A counter, so one loop's exit
    /// cannot clear another loop's claim.
    rebootstrapping: Arc<std::sync::atomic::AtomicU32>,
    /// The radio saver has arti dormant (see `set_dormant`). The bridge fallback does not count that time.
    dormant: Arc<std::sync::atomic::AtomicBool>,
}

impl TorHandle {
    /// Current state.
    pub fn status(&self) -> TorStatus {
        *self.status.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The published .onion host name (for example "abcd...xyz.onion"), or None if not computed yet. This is ONLY the host name.
    /// `get_node_address` (network/power.rs) builds the full libp2p multiaddr (`/dns/<host>/tcp/<port>/p2p/<peer_id>`).
    pub fn onion_host(&self) -> Option<String> {
        self.onion_addr.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Called when the network interface changes (Wi-Fi drops and comes back, or a switch to cellular).
    /// arti has no public API for "the network changed, retry NOW". The reactor recovers on its own timers, within minutes.
    /// What this does is call `bootstrap()` again in the background. If already bootstrapped, arti documents this as a no-op. If the bootstrap
    /// state regressed during an outage, it rebuilds it and captures the `.onion` name again. At worst it is a cheap call.
    /// (The client side already re-dials peers on `notifyNetworkChanged`. This is the matching step for refreshing the server's onion.)
    /// Radio saver: `Soft` stops our channel padding (relays already received STOP from `PaddingLevel::Reduced`) and arti's periodic tasks,
    /// so an idle LTE radio can sleep between windows. `false` restarts the tasks.
    pub fn set_dormant(&self, dormant: bool) {
        use arti_client::DormantMode;
        self.dormant.store(dormant, std::sync::atomic::Ordering::SeqCst);
        self.client.set_dormant(if dormant { DormantMode::Soft } else { DormantMode::Normal });
    }

    pub fn notify_network_changed(&self) {
        use std::sync::atomic::Ordering;
        // Only one notify loop at a time (the launch loop counts too). It
        // runs until the bootstrap holds.
        loop {
            let n = self.rebootstrapping.load(Ordering::SeqCst);
            if n > 0 {
                return;
            }
            if self.rebootstrapping.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                break;
            }
        }
        // Weak reference: the loop ends once the handle (and the swarm) drop the client.
        let client = Arc::downgrade(&self.client);
        let status = self.status.clone();
        let running = self.rebootstrapping.clone();
        tokio::spawn(async move {
            // Retries like the launch loop. A failed attempt must not leave the status at "bootstrapping" until the next network change,
            // even after arti had recovered by itself.
            let mut delay = std::time::Duration::from_secs(2);
            loop {
                let Some(client) = client.upgrade() else { break };
                match client.bootstrap().await {
                    Ok(()) => {
                        set_status(&status, TorStatus::Ready);
                        log::info!("Tor: bootstrap confirmed after network change");
                        break;
                    }
                    Err(e) => {
                        set_status(&status, TorStatus::Bootstrapping);
                        log::warn!("Tor: bootstrap not complete after network change (retrying in {delay:?}): {e}");
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(std::time::Duration::from_secs(60));
                    }
                }
            }
            running.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Starts the Tor layer. It creates the arti client, bootstraps in the background, starts the onion service, and spawns the task that
    /// hands inbound streams to the swarm. Must be called INSIDE a tokio context (`RUNTIME.enter()` / `block_on` provides it),
    /// because `TokioRustlsRuntime::current()` needs the active tokio handle.
    ///
    /// `state_dir` / `cache_dir`: arti's key store and consensus cache, under the app's private directory. `onion_port`: the virtual port
    /// of the onion service (the one in our `.onion` address). The returned `OnionListen` goes into the swarm's transport.
    pub fn launch(state_dir: &str, cache_dir: &str, onion_port: u16) -> Result<(TorHandle, OnionListen), String> {
        let runtime = TokioRustlsRuntime::current()
            .map_err(|e| format!("TokioRustlsRuntime could not be obtained: {e}"))?;

        trim_dir_cache(cache_dir);

        // A configured bridge is a fallback: Direct first, unless Direct was blocked here in the last 24 h.
        let (bridge_configured, always) = PT_SETUP.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map_or((false, false), |pt| (true, pt.always));
        let blocked_file = std::path::Path::new(state_dir).join(DIRECT_BLOCKED_FILE);
        let on_bridge = bridge_configured && (always || recently_blocked(&blocked_file, std::time::SystemTime::now()));
        BRIDGE_IN_USE.store(on_bridge, std::sync::atomic::Ordering::SeqCst);
        if on_bridge {
            let why = if always { "\"always use the bridge\" is on" } else { "Direct was blocked less than 24 h ago" };
            log::info!("Tor: starting on a bridge: {why}");
        }

        // A power loss mid-write can leave a state file (guards, intro points) that arti refuses on every start, and the onion service then never
        // comes back. That state is a network cache. The onion identity lives in `keystore/`, which is kept. The bad state is set aside once, then
        // startup is tried again.
        // The error decides whether the state may be at fault. An I/O error, a lock still held, or a permission problem is not, and clearing the
        // state for those only threw away the chosen guards.
        use arti_client::{ErrorKind, HasKind};
        let state_suspect = |e: &arti_client::Error| {
            !matches!(e.kind(), ErrorKind::PersistentStateAccessFailed | ErrorKind::LocalResourceAlreadyInUse | ErrorKind::FsPermissions)
        };
        let start = || -> Result<_, (String, bool)> {
            let client = TorClient::with_runtime(runtime.clone())
                .config(client_config(state_dir, cache_dir, if on_bridge { Hop::Bridge(0) } else { Hop::Direct }).map_err(|e| (e, false))?)
                .create_unbootstrapped()
                .map_err(|e| (format!("Arti client: {e}"), state_suspect(&e)))?;
            let svc_config = onion_service_config().map_err(|e| (e, false))?;
            let (service, rend_requests) = client
                .launch_onion_service(svc_config)
                .map_err(|e| (format!("Onion service could not be started: {e}"), state_suspect(&e)))?
                .ok_or_else(|| ("Onion service is disabled in its config".to_string(), false))?;
            Ok((client, service, rend_requests))
        };
        // Every error kind other than "corrupted data in persistent state" is handled as well. Otherwise another kind of corruption would skip
        // recovery and fail every start. The old state is kept aside and restored if the clean start fails too.
        let (client, service, rend_requests) = match start() {
            Err((e, false)) => return Err(e),
            Err((e, true)) => {
                log::warn!("Tor: start failed, state set aside, retrying once ({e})");
                let dirs = ["state", "hss"].map(|d| std::path::Path::new(state_dir).join(d));
                for dir in &dirs {
                    let bak = dir.with_extension("bak");
                    let _ = std::fs::remove_dir_all(&bak);
                    let _ = std::fs::rename(dir, &bak);
                }
                match start() {
                    Ok(v) => {
                        // Clean start succeeded: the set-aside state is not
                        // kept as a second full copy of arti's state.
                        for dir in &dirs {
                            let _ = std::fs::remove_dir_all(dir.with_extension("bak"));
                        }
                        v
                    }
                    Err((e, _)) => {
                        for dir in &dirs {
                            let _ = std::fs::remove_dir_all(dir);
                            let _ = std::fs::rename(dir.with_extension("bak"), dir);
                        }
                        return Err(e);
                    }
                }
            }
            Ok(v) => v,
        };
        let service = Arc::new(Mutex::new(Some(service)));

        let status = Arc::new(Mutex::new(TorStatus::Bootstrapping));
        let onion_addr = Arc::new(Mutex::new(None::<String>));
        // The launch loop also holds a count, so a network change does not start a second loop next to it.
        let rebootstrapping = Arc::new(std::sync::atomic::AtomicU32::new(1));

        // Capture the .onion name right away, if it exists.
        let name = service.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(|s| s.onion_address());
        if let Some(hsid) = name {
            *onion_addr.lock().unwrap_or_else(|p| p.into_inner()) = Some(hsid.display_unredacted().to_string());
        }

        // Background: bootstrap with retries. A temporary network problem must not leave a permanent "Tor not working" state, so it retries with exponential
        // backoff (starting at 2 s, capped at 60 s) until it SUCCEEDS. `bootstrap()` is idempotent (arti documents a no-op if already bootstrapped),
        // so calling it repeatedly is harmless.
        {
            // Weak reference: dropping the handle ends the loop, instead of retrying every 60 s forever with a dead client.
            let client_bg = Arc::downgrade(&client);
            let status_bg = status.clone();
            let service_bg = Arc::downgrade(&service);
            let onion_bg = onion_addr.clone();
            let running = rebootstrapping.clone();
            tokio::spawn(async move {
                let mut delay = std::time::Duration::from_secs(2);
                loop {
                    let (Some(client_bg), Some(service_bg)) = (client_bg.upgrade(), service_bg.upgrade()) else { break };
                    match client_bg.bootstrap().await {
                        Ok(()) => {
                            // Over a bridge, a directory loaded from the cache finishes `bootstrap` before any channel to
                            // a bridge exists. Ready (and the dials it starts) waits until arti can carry traffic.
                            if BRIDGE_IN_USE.load(std::sync::atomic::Ordering::SeqCst) {
                                use futures::StreamExt;
                                let mut events = client_bg.bootstrap_events();
                                while !client_bg.bootstrap_status().ready_for_traffic() {
                                    if events.next().await.is_none() {
                                        break;
                                    }
                                }
                            }
                            // The .onion name is guaranteed to exist after a successful bootstrap.
                            let name = service_bg.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(|s| s.onion_address());
                            if let Some(hsid) = name {
                                *onion_bg.lock().unwrap_or_else(|p| p.into_inner()) = Some(hsid.display_unredacted().to_string());
                            }
                            set_status(&status_bg, TorStatus::Ready);
                            log::info!("Tor: bootstrap done, onion service published");
                            break;
                        }
                        Err(e) => {
                            // Still retrying: same status as the notify loop.
                            set_status(&status_bg, TorStatus::Bootstrapping);
                            log::error!("Tor bootstrap failed (retrying in {delay:?}): {e}");
                            drop((client_bg, service_bg));
                            tokio::time::sleep(delay).await;
                            delay = (delay * 2).min(std::time::Duration::from_secs(60));
                        }
                    }
                }
                running.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            });
        }

        // Background: hand inbound onion streams to the swarm (`OnionListen`).
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel::<TorStream>(INBOUND_QUEUE);
        {
            let status_br = status.clone();
            let client_br = Arc::downgrade(&client);
            let service_br = Arc::downgrade(&service);
            tokio::spawn(async move {
                // Anyone who knows the .onion can open streams, and each one costs a task and a libp2p upgrade. Requests over the cap are
                // dropped. A slot is held until the connection closes.
                let slots = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_ONION_STREAMS));
                let mut stream_requests = Box::pin(handle_rend_requests(rend_requests));
                let mut delay = std::time::Duration::from_secs(5);
                loop {
                    while let Some(stream_request) = stream_requests.next().await {
                        let Ok(slot) = slots.clone().try_acquire_owned() else {
                            log::warn!("Tor: incoming stream limit reached, request dropped");
                            continue;
                        };
                        let tx = inbound_tx.clone();
                        tokio::spawn(bridge_incoming_stream(stream_request, onion_port, slot, tx));
                    }
                    // The inbound path is gone, so stop reporting Ready, and launch the service again (same nickname, same .onion).
                    // Before, nothing restarted it, and nobody could dial this device until the process restarted.
                    *status_br.lock().unwrap_or_else(|p| p.into_inner()) = TorStatus::Failed;
                    loop {
                        log::warn!("Tor: incoming stream bridge ended, relaunching the onion service in {delay:?}");
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(std::time::Duration::from_secs(600));
                        // The handle was dropped: the network is shut down.
                        let (Some(client), Some(slot)) = (client_br.upgrade(), service_br.upgrade()) else { return };
                        // The old service must be gone before a new one takes its state.
                        drop(slot.lock().unwrap_or_else(|p| p.into_inner()).take());
                        let launched = onion_service_config().and_then(|cfg| {
                            client.launch_onion_service(cfg).map_err(|e| e.to_string())?.ok_or_else(|| "onion service disabled".to_string())
                        });
                        match launched {
                            Ok((svc, rr)) => {
                                *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(svc);
                                stream_requests = Box::pin(handle_rend_requests(rr));
                                *status_br.lock().unwrap_or_else(|p| p.into_inner()) = TorStatus::Ready;
                                delay = std::time::Duration::from_secs(5);
                                log::info!("Tor: onion service relaunched");
                                break;
                            }
                            Err(e) => log::error!("Tor: onion service relaunch failed: {e}"),
                        }
                    }
                }
            });
        }

        let dormant = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if bridge_configured {
            let configs = (|| {
                let bridges = (0..bridge_choices()).map(|i| client_config(state_dir, cache_dir, Hop::Bridge(i))).collect::<Result<Vec<_>, _>>()?;
                Ok::<_, String>((bridges, client_config(state_dir, cache_dir, Hop::Paused)?, client_config(state_dir, cache_dir, Hop::Direct)?))
            })();
            match configs {
                Ok((bridges, paused, direct)) => {
                    tokio::spawn(watch_bridge_fallback(Arc::downgrade(&client), dormant.clone(), blocked_file, bridges, paused, direct, on_bridge, always));
                }
                Err(e) => log::error!("Tor: bridge config: {e}"),
            }
        }

        let listen = OnionListen {
            rx: inbound_rx,
            listener: None,
            announced: false,
            addr: format!("/ip4/127.0.0.1/tcp/{onion_port}").parse().map_err(|_| "bad listen label".to_string())?,
        };
        Ok((TorHandle { client, status, onion_addr, _service: service, rebootstrapping, dormant }, listen))
    }
}

/// The onion service config. One libp2p connection is one stream, and a redialing peer needs a few. Without the per-circuit cap, one
/// rendezvous circuit could take all `MAX_INBOUND_ONION_STREAMS` slots (the arti default is 65535).
fn onion_service_config() -> Result<tor_hsservice::OnionServiceConfig, String> {
    let nickname: tor_hsservice::HsNickname = ONION_NICKNAME.parse().map_err(|e| format!("Onion nickname: {e}"))?;
    OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .max_concurrent_streams_per_circuit(MAX_STREAMS_PER_CIRCUIT)
        .build()
        .map_err(|e| format!("Onion config: {e}"))
}

/// The arti config.
///
/// Channel padding doubles as the NAT keepalive, so its interval decides the standby cost of a phone on mobile data (each packet keeps
/// LTE awake for about 10 s). Measured on the Note 9S over LTE, half an hour idle:
/// Normal (a cell per idle guard channel every 1.5-9.5 s): 4.4 MB, radio awake 92%, 35 mAh.
/// Reduced (9-14 s): 87%, 33.5 mAh.
/// None: the carrier NAT dropped the idle guard channel. Every peer link died within a minute, and the redials (onion circuit builds)
/// kept the radio up anyway (37 mAh).
/// So: Reduced, with its idle timeout stretched to 225-245 s (see `client_config`; the vendored tor-netdir lifts arti's 60 s cap).
///
/// arti keeps every hourly consensus (about 3.3 MB) for 4 days past expiry, so dir_blobs grows to about 150-330 MB. The retention is a private
/// constant in tor-dirmgr, so before arti opens the cache we keep only the two newest consensuses per flavour (the latest plus one diff base).
/// Best effort.
fn trim_dir_cache(cache_dir: &str) {
    let dir = std::path::Path::new(cache_dir);
    // READ_WRITE without CREATE: if there is no cache yet there is nothing to trim, and arti must create its own schema.
    let Ok(conn) = rusqlite::Connection::open_with_flags(dir.join("dir.sqlite3"), rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE) else {
        return;
    };
    let files = (|| -> rusqlite::Result<Vec<String>> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let q = "SELECT filename FROM ExtDocs e WHERE type LIKE 'con%' AND \
                 (SELECT COUNT(*) FROM ExtDocs n WHERE n.type = e.type AND n.created > e.created) >= 2";
        let names: Vec<String> = conn.prepare(q)?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        // Bare file names only. The name comes from a database row, and `..` or an absolute path would delete files outside `dir_blobs`.
        // Rows with other names are kept, so a row and its file are removed together.
        let names: Vec<String> =
            names.into_iter().filter(|f| std::path::Path::new(f).file_name() == Some(std::ffi::OsStr::new(f))).collect();
        let tx = conn.unchecked_transaction()?;
        for n in &names {
            tx.execute("DELETE FROM ExtDocs WHERE filename = ?", [n])?;
        }
        tx.commit()?;
        Ok(names)
    })();
    let files = match files {
        Ok(f) => f,
        Err(e) => {
            log::warn!("Tor directory cache could not be pruned: {e}");
            return;
        }
    };
    for f in &files {
        let _ = std::fs::remove_file(dir.join("dir_blobs").join(f));
    }
    if !files.is_empty() {
        log::info!("Tor directory cache pruned: {} old consensus files deleted", files.len());
    }
}

fn client_config(state_dir: &str, cache_dir: &str, hop: Hop) -> Result<arti_client::TorClientConfig, String> {
    let mut config = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    // The circuit build timeout is learned by measurement in arti. A short value learned on fast Wi-Fi made many circuits give up before
    // completing after a switch to mobile data (on the device: an onion dial timed out after 6 s with "tor operation timed out", and recovery took 20-120 s).
    // Learning stays on. Only the lower bound is set here.
    // 20 s: an extend is budgeted 4/6 of this (3 to 4 hops). At 10 s, the ~6.7 s extend to a slow intro point over LTE timed out every try,
    // and each IPT status change re-uploaded the descriptor to 16 HSDirs (about 130 KB) once a minute.
    config.override_net_params().insert("cbtmintimeout".to_string(), 20_000);
    // 225-245 s: the carrier NAT kept an idle TCP connection to both guards for 290 s (9S over LTE; closed at 300 s). At 45-55 s, the
    // padding cell alone woke the LTE radio once a minute. arti caps the value at 60 s, hence the vendored tor-netdir.
    config.override_net_params().insert("nf_ito_low_reduced".to_string(), 225_000);
    config.override_net_params().insert("nf_ito_high_reduced".to_string(), 245_000);
    // No preemptive exit circuits. The app only dials onion services, but arti keeps circuits for ports 80/443 warm by default, which is
    // pure radio and battery cost.
    config.preemptive_circuits().initial_predicted_ports().clear();
    config.channel().padding(tor_config::PaddingLevel::Reduced);
    // Bridges: arti picks its guards from these bridges only, so the onion service's intro and rendezvous
    // circuits go through them as well. run_on_startup = false: the PT process starts on the first channel
    // to a bridge, never in Direct mode. Direct adds nothing here.
    let pt_setup = PT_SETUP.lock().unwrap_or_else(|p| p.into_inner());
    if let (Some(pt), Hop::Bridge(_) | Hop::Paused) = (pt_setup.as_ref(), hop) {
        use arti_client::config::pt::TransportConfigBuilder;
        // The first hop runs through the transport (Snowflake: broker, proxy, WebRTC). At 20 s the circuit
        // timeout cut the bridge channel before it opened, over and over (see the vendored tor-chanmgr).
        config.override_net_params().insert("cbtmintimeout".to_string(), 60_000);
        use arti_client::config::{BridgeConfigBuilder, CfgPath};
        // One choice at a time (`Hop::Bridge(i)`). Each Snowflake bridge channel is its own snowflake session (WebRTC
        // plus KCP timers, about 4-5 % of a core on the Tab each), and arti keeps a channel to every configured bridge
        // open (it fetches each one's descriptor over it), so guard netparams cannot limit it. The watcher moves to
        // the next choice when one does not get ready. Paused lists them all: arti dials none of them.
        let used: Vec<&BridgeChoice> = match hop {
            Hop::Bridge(i) => vec![&pt.choices[i % pt.choices.len()]],
            _ => pt.choices.iter().collect(),
        };
        let mut protocols: Vec<&str> = Vec::new();
        for choice in used {
            if !protocols.contains(&choice.protocol) {
                protocols.push(choice.protocol);
            }
            for line in &choice.lines {
                let bridge = line.parse::<BridgeConfigBuilder>().map_err(|e| format!("Bridge line: {e}"))?;
                config.bridges().bridges().push(bridge);
            }
        }
        let mut transport = TransportConfigBuilder::default();
        let protocols = protocols.iter().map(|p| p.parse::<arti_client::config::PtTransportName>()).collect::<Result<Vec<_>, _>>();
        transport.protocols(protocols.map_err(|e| format!("Transport name: {e}"))?);
        if hop == Hop::Paused {
            // A closed local port: every bridge channel fails at once, no PT session, no network traffic.
            transport.proxy_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
        } else {
            transport.path(CfgPath::new_literal(pt.binary.clone())).run_on_startup(false);
        }
        config.bridges().transports().push(transport);
    }
    config.build().map_err(|e| format!("Arti config: {e}"))
}

// ---------------------------------------------------------------------------
// Bridges and pluggable transports (Settings -> Network -> Tor bridges).
// ---------------------------------------------------------------------------

/// Tor's built-in Snowflake bridges (bridges.torproject.org moat `builtin`, same as the tor-expert-bundle
/// `pt_config.json`). Domain-fronted broker on CDN77; re-check on each release.
pub const SNOWFLAKE_BRIDGES: &[&str] = &[
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
];

/// Tor's built-in obfs4 bridges (same moat `builtin` list, duplicates removed), used when the user pastes no
/// lines of their own. Public on purpose: Tor hands these to everyone. Re-check on each release.
pub const OBFS4_BUILTIN_BRIDGES: &[&str] = &[
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
    "obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0",
    "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
    "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
    "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
    "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
];

/// The PT binary. lyrebird implements both obfs4 and snowflake (the tor-expert-bundle ships no separate
/// snowflake-client; its `transports.json` maps snowflake -> lyrebird). Android: in `nativeLibraryDir`
/// (the only exec-allowed app path since API 29).
#[cfg(target_os = "android")]
const PT_BINARY: &str = "liblyrebird.so";
#[cfg(windows)]
const PT_BINARY: &str = "lyrebird.exe";
#[cfg(not(any(target_os = "android", windows)))]
const PT_BINARY: &str = "lyrebird";

/// The bridge lines of one try. All use one transport.
struct BridgeChoice {
    protocol: &'static str,
    lines: Vec<String>,
}

/// Bridge setup read by `client_config`. `None` = Direct only: no bridges, no PT process.
struct PtSetup {
    binary: std::path::PathBuf,
    /// Tried in this order, one at a time.
    choices: Vec<BridgeChoice>,
    /// Start on the bridge, never try Direct first (user setting). A censor that watches for Tor then never sees a
    /// Direct attempt from this device.
    always: bool,
}
static PT_SETUP: Mutex<Option<PtSetup>> = Mutex::new(None);

/// How arti reaches its first hop. A bridge is only a fallback for a network that blocks Tor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hop {
    Direct,
    /// `PtSetup::choices[n]`.
    Bridge(usize),
    /// Bridge configured, PT parked (see `watch_bridge_fallback`).
    Paused,
}

/// arti runs over a bridge (Direct was blocked, or `always`). Shown in the UI; never set back within a process.
static BRIDGE_IN_USE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// File in arti's state dir. Its mtime is when Direct last failed to reach Tor while the device had a network.
const DIRECT_BLOCKED_FILE: &str = "direct-blocked";
/// For this long after a block, the next start goes straight to the bridge (fewer Direct attempts seen by a censor).
const DIRECT_BLOCKED_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// Online, awake time Direct gets to become ready before the bridge takes over.
/// A cold bootstrap on mobile data can exceed a minute (consensus download plus
/// first guards); marking Direct blocked on a too-short grace poisoned a whole
/// day here (2026-12-13: one churn-interrupted start, then bridge-only for 24 h).
const DIRECT_GRACE: std::time::Duration = std::time::Duration::from_secs(120);
/// Online, awake time the bridge gets per try before its PT is parked.
const BRIDGE_TRY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// obfs4 is plain TCP: a reachable bridge is ready in seconds, so the next line comes sooner.
const BRIDGE_TRY_OBFS4: std::time::Duration = std::time::Duration::from_secs(90);

/// The per-try time of choice `at`.
fn bridge_try(at: usize) -> std::time::Duration {
    match PT_SETUP.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(|pt| pt.choices.get(at)) {
        Some(choice) if choice.protocol == "obfs4" => BRIDGE_TRY_OBFS4,
        _ => BRIDGE_TRY,
    }
}
/// First and longest park of a bridge that never gets ready. Doubles in between.
const BRIDGE_PAUSE_FIRST: std::time::Duration = std::time::Duration::from_secs(10 * 60);
const BRIDGE_PAUSE_MAX: std::time::Duration = std::time::Duration::from_secs(2 * 3600);
/// Check interval while the fallback waits (only until Tor is ready, or while a bridge try runs).
const FALLBACK_TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// How many `Hop::Bridge` choices the setup has.
fn bridge_choices() -> usize {
    PT_SETUP.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map_or(1, |pt| pt.choices.len().max(1))
}

/// arti is running over a bridge.
pub fn bridge_in_use() -> bool {
    BRIDGE_IN_USE.load(std::sync::atomic::Ordering::SeqCst)
}

/// How arti reaches its first hop, for the connection doctor: `none` (no Tor handle),
/// `always_bridge` (user setting: never try Direct), `bridge` (Direct blocked) or `direct`.
pub(crate) fn bridge_mode(has_tor: bool) -> &'static str {
    if !has_tor {
        return "none";
    }
    let always = PT_SETUP.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map_or(false, |pt| pt.always);
    if always {
        "always_bridge"
    } else if bridge_in_use() {
        "bridge"
    } else {
        "direct"
    }
}

impl crate::P2PCore {
    /// Throttled `last_send_ms`/`last_recv_ms` stamps for the connection doctor:
    /// a meta write is a sync SQLCipher commit, so at most one per minute per key.
    fn touch_conn_meta(&self, key: &str) {
        let now = crate::current_time_ms();
        if now > 60_000 && self.meta_u64(key) < now - 60_000 {
            self.meta_put(key, &now.to_string());
        }
    }

    pub(crate) fn touch_last_send_ms(&self) {
        self.touch_conn_meta("last_send_ms");
    }

    pub(crate) fn touch_last_recv_ms(&self) {
        self.touch_conn_meta("last_recv_ms");
    }

    /// Connection doctor JSON for the settings/diagnostics screen:
    /// `{"tor":{"state","stage","bridge","bridge_ready"},"servers":[{name,address,reachable,connected,last_error}],"last_send_ms","last_recv_ms"}`.
    /// `stage` derives from the TorStatus/bridge fields only: disabled /
    /// bootstrapping / direct_ready / bridge_ready / failed. A server is
    /// reachable when connected and enrolled (as in `remove_server`).
    pub(crate) fn connection_doctor_json(&self) -> String {
        let (state, stage, bridge, bridge_ready) = match &self.tor {
            None => ("disabled", "disabled", "none", false),
            Some(h) => {
                let st = h.status();
                let mode = bridge_mode(true);
                let ready_bridge = st == TorStatus::Ready && matches!(mode, "bridge" | "always_bridge");
                let stage = match st {
                    TorStatus::Disabled => "disabled",
                    TorStatus::Bootstrapping => "bootstrapping",
                    TorStatus::Failed => "failed",
                    TorStatus::Ready => if ready_bridge { "bridge_ready" } else { "direct_ready" },
                };
                (st.as_str(), stage, mode, ready_bridge)
            }
        };
        let servers: Vec<serde_json::Value> = self.servers.iter().map(|s| {
            let rt = self.server_rt.get(&s.server_id);
            let connected = rt.map_or(false, |r| r.connected);
            serde_json::json!({
                "name": s.name,
                "address": s.address,
                "reachable": connected && rt.map_or(false, |r| r.enrolled),
                "connected": connected,
                "last_error": rt.and_then(|r| r.last_error.clone()),
            })
        }).collect();
        serde_json::to_string(&serde_json::json!({
            "tor": { "state": state, "stage": stage, "bridge": bridge, "bridge_ready": bridge_ready },
            "servers": servers,
            "last_send_ms": self.meta_u64("last_send_ms"),
            "last_recv_ms": self.meta_u64("last_recv_ms"),
        })).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Direct was blocked less than `DIRECT_BLOCKED_TTL` ago. A file time in the future (clock moved back) counts as old.
fn recently_blocked(file: &std::path::Path, now: std::time::SystemTime) -> bool {
    std::fs::metadata(file)
        .and_then(|m| m.modified())
        .is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age < DIRECT_BLOCKED_TTL))
}

/// The device has a route to the internet. A UDP connect only looks up the route, it sends nothing. Without a
/// network, Tor failing says nothing about blocking.
fn has_network() -> bool {
    let try_route = |bind: &str, to: &str| std::net::UdpSocket::bind(bind).and_then(|s| s.connect(to)).is_ok();
    try_route("0.0.0.0:0", "198.51.100.1:9") || try_route("[::]:0", "[2001:db8::1]:9")
}

/// Waits `limit` of online, awake time for arti to be ready for traffic. True = ready. None = the client is gone.
async fn wait_ready(
    client: &std::sync::Weak<TorClient<TokioRustlsRuntime>>,
    dormant: &std::sync::atomic::AtomicBool,
    limit: std::time::Duration,
) -> Option<bool> {
    let mut online = std::time::Duration::ZERO;
    let mut tick = FALLBACK_TICK;
    loop {
        if client.upgrade()?.bootstrap_status().ready_for_traffic() {
            return Some(true);
        }
        if online >= limit {
            return Some(false);
        }
        tokio::time::sleep(tick).await;
        if !dormant.load(std::sync::atomic::Ordering::SeqCst) && has_network() {
            // Online (or dormant-offline accounting reset): back to the
            // normal tick, as an outage must not stretch the grace.
            online += FALLBACK_TICK;
            tick = FALLBACK_TICK;
        } else {
            // Offline/dormant: poll with exponential backoff (cap 60 s)
            // instead of waking every FALLBACK_TICK forever with no route.
            tick = (tick * 2).min(std::time::Duration::from_secs(60));
        }
    }
}

/// Waits on arti's status events until it is no longer ready for traffic. False = the client is gone.
async fn wait_unready(client: &std::sync::Weak<TorClient<TokioRustlsRuntime>>) -> bool {
    let Some(mut events) = client.upgrade().map(|c| c.bootstrap_events()) else { return false };
    while let Some(status) = events.next().await {
        if !status.ready_for_traffic() {
            return true;
        }
    }
    false
}

/// Bridge mode as a fallback. Started on Direct: if Direct is not ready after `DIRECT_GRACE` online, switch the running
/// client to the bridge for the rest of the process and note the block for 24 h. On the bridge: whenever it is not ready for
/// `BRIDGE_TRY` online (at the start, or after it was ready and the bridge died), park the PT for a growing pause, then try
/// again. After each full bridge round fails, Direct gets another chance before the park (unless `always`): one transient
/// Direct failure must not strand the device on bridges alone. Runs until the client is gone.
async fn watch_bridge_fallback(
    client: std::sync::Weak<TorClient<TokioRustlsRuntime>>,
    dormant: Arc<std::sync::atomic::AtomicBool>,
    blocked_file: std::path::PathBuf,
    bridges: Vec<arti_client::TorClientConfig>,
    paused: arti_client::TorClientConfig,
    direct: arti_client::TorClientConfig,
    on_bridge: bool,
    always: bool,
) {
    use arti_client::config::Reconfigure;
    let reconfigure = |cfg: &arti_client::TorClientConfig| {
        let c = client.upgrade()?;
        c.reconfigure(cfg, Reconfigure::WarnOnFailures).map_err(|e| log::error!("Tor: reconfigure failed: {e}")).ok()
    };
    if !on_bridge {
        match wait_ready(&client, &dormant, DIRECT_GRACE).await {
            None => return,
            Some(true) => {
                let _ = std::fs::remove_file(&blocked_file);
                // Direct reaching ready must not disable the fallback for
                // good: a censor that starts blocking Tor mid-process (or a
                // route change) would leave this device unreachable until
                // restart. Keep watching, like a healthy bridge below, and
                // fall through to the bridge switch when Direct goes unready.
                if !wait_unready(&client).await {
                    return;
                }
                log::warn!("Tor: Direct was ready but is no longer ready, switching to the bridge");
            }
            Some(false) => {}
        }
        log::warn!("Tor: Direct not ready after {DIRECT_GRACE:?} online, switching to the bridge");
        // Truncating write: the mtime is now.
        if let Err(e) = std::fs::write(&blocked_file, b"") {
            log::warn!("Tor: could not note the Direct block: {e}");
        }
        if reconfigure(&bridges[0]).is_none() {
            return;
        }
        BRIDGE_IN_USE.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    // `bridges[at]` is in use; `tried` choices have failed (counting the current one) since the bridge was last ready.
    let (mut at, mut tried, mut pause) = (0, 1, BRIDGE_PAUSE_FIRST);
    loop {
        let try_for = bridge_try(at);
        match wait_ready(&client, &dormant, try_for).await {
            None => return,
            Some(true) => {
                // Healthy: no timer, only arti's status events, until it stops being ready (the bridge died).
                (tried, pause) = (1, BRIDGE_PAUSE_FIRST);
                if !wait_unready(&client).await {
                    return;
                }
                log::warn!("Tor: bridge no longer ready, giving it {try_for:?} online");
                continue;
            }
            Some(false) => {}
        }
        at = (at + 1) % bridges.len();
        if tried < bridges.len() {
            tried += 1;
            log::warn!("Tor: bridge not ready after {try_for:?} online, trying bridge choice {}", at + 1);
            if reconfigure(&bridges[at]).is_none() {
                return;
            }
            continue;
        }
        log::warn!("Tor: bridge not ready after {try_for:?} online, parking it for {pause:?}");
        if reconfigure(&paused).is_none() {
            return;
        }
        // A full bridge round failed: give Direct another chance before the
        // next round. The blocked marker is only a hint for the next start;
        // without this, one transient Direct failure (churn, a route change,
        // a slow cold bootstrap) stranded a device on dead bridges for the
        // whole 24 h marker TTL, never retrying the path that worked for
        // months. `always` (never Direct) skips this entirely.
        let mut direct_was_ready = false;
        if !always && reconfigure(&direct).is_some() {
            match wait_ready(&client, &dormant, DIRECT_GRACE).await {
                Some(true) => {
                    let _ = std::fs::remove_file(&blocked_file);
                    BRIDGE_IN_USE.store(false, std::sync::atomic::Ordering::SeqCst);
                    log::warn!("Tor: Direct is back, leaving the bridge");
                    if !wait_unready(&client).await {
                        return;
                    }
                    log::warn!("Tor: Direct lost again, back to the bridge");
                    if let Err(e) = std::fs::write(&blocked_file, b"") {
                        log::warn!("Tor: could not note the Direct block: {e}");
                    }
                    direct_was_ready = true;
                }
                Some(false) => {
                    if let Err(e) = std::fs::write(&blocked_file, b"") {
                        log::warn!("Tor: could not note the Direct block: {e}");
                    }
                }
                None => return,
            }
        }
        // Only now park: while Direct was just retried above there is no
        // reason to sit idle, and a working Direct recovers immediately.
        // If Direct was ready this round and then flapped away, skip the
        // park entirely and reconfigure the bridge right away.
        if !direct_was_ready {
            tokio::time::sleep(pause).await;
        }
        if reconfigure(&bridges[at]).is_none() {
            return;
        }
        BRIDGE_IN_USE.store(true, std::sync::atomic::Ordering::SeqCst);
        (tried, pause) = (1, (pause * 2).min(BRIDGE_PAUSE_MAX));
    }
}

/// The PT binary in `pt_dir`, or next to the executable when `pt_dir` is empty.
fn pt_binary(pt_dir: &str) -> Option<std::path::PathBuf> {
    let dir = if pt_dir.is_empty() {
        std::env::current_exe().ok()?.parent()?.to_path_buf()
    } else {
        std::path::PathBuf::from(pt_dir)
    };
    Some(dir.join(PT_BINARY))
}

/// The PT binary is shipped in this build.
pub fn pt_available(pt_dir: &str) -> bool {
    pt_binary(pt_dir).is_some_and(|p| p.is_file())
}

/// Checks pasted bridge lines of one transport ("obfs4" / "snowflake"), one per line, with or without a leading
/// "Bridge ". Blank and `#` lines are skipped. Returns the lines (none is fine), or the first bad one ("line N: ...").
pub fn parse_bridge_lines(text: &str, transport: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bridge = line.parse::<arti_client::config::BridgeConfigBuilder>().map_err(|e| format!("line {}: {e}", i + 1))?;
        if bridge.get_transport() != Some(transport) {
            return Err(format!("line {}: not a {transport} bridge", i + 1));
        }
        bridge.build().map_err(|e| format!("line {}: {e}", i + 1))?;
        out.push(line.to_string());
    }
    Ok(out)
}

/// The bridge tries, in order: the user's own lines first, then the built-in list of each box left empty; obfs4
/// (cheap, plain TCP) before Snowflake. The user's obfs4 lines go all at once. Snowflake lines (a session per bridge
/// is costly) and built-in lines (shared by every user, so the load spreads) go one at a time.
fn bridge_plan(snowflake: &str, obfs4: &str) -> Result<Vec<BridgeChoice>, String> {
    use rand::seq::SliceRandom;
    let own_obfs4 = parse_bridge_lines(obfs4, "obfs4").map_err(|e| format!("obfs4 {e}"))?;
    let own_snowflake = parse_bridge_lines(snowflake, "snowflake").map_err(|e| format!("snowflake {e}"))?;
    let each = |protocol: &'static str, lines: Vec<String>| lines.into_iter().map(move |l| BridgeChoice { protocol, lines: vec![l] });
    // A random first line, so users of a shared list do not all start on the same bridge.
    let builtin = |list: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        v.shuffle(&mut rand::thread_rng());
        v
    };
    let (no_obfs4, no_snowflake) = (own_obfs4.is_empty(), own_snowflake.is_empty());
    let mut choices = Vec::new();
    if !no_obfs4 {
        choices.push(BridgeChoice { protocol: "obfs4", lines: own_obfs4 });
    }
    choices.extend(each("snowflake", own_snowflake));
    if no_obfs4 {
        choices.extend(each("obfs4", builtin(OBFS4_BUILTIN_BRIDGES)));
    }
    if no_snowflake {
        choices.extend(each("snowflake", builtin(SNOWFLAKE_BRIDGES)));
    }
    Ok(choices)
}

/// Sets the bridges of the NEXT `TorHandle::launch`. `snowflake` / `obfs4`: the user's bridge lines, empty = the
/// built-in ones. The bridges are always a fallback: arti starts Direct and moves to them only when Direct is
/// blocked (see `watch_bridge_fallback`), unless `always`: then it starts on a bridge and never tries Direct.
/// Without the PT binary there is no fallback (Direct only). With `always`, the setup stays: arti then cannot
/// connect (fails closed, never Direct).
pub fn set_transport(snowflake: &str, obfs4: &str, pt_dir: &str, always: bool) -> Result<(), String> {
    let binary = pt_binary(pt_dir).ok_or("no PT directory")?;
    let choices = bridge_plan(snowflake, obfs4)?;
    let usable = always || binary.is_file();
    *PT_SETUP.lock().unwrap_or_else(|p| p.into_inner()) = usable.then(|| PtSetup { binary, choices, always });
    Ok(())
}

/// Accepts one inbound onion stream and hands it to the swarm (`OnionListen`). `slot` is the bridge slot; it travels with the stream and
/// is freed when the connection closes.
async fn bridge_incoming_stream(
    stream_request: tor_hsservice::StreamRequest,
    onion_port: u16,
    slot: tokio::sync::OwnedSemaphorePermit,
    tx: tokio::sync::mpsc::Sender<TorStream>,
) {
    // Only BEGIN to our virtual port (the one we publish) is accepted. Anything else gets DONE, as arti advises, so the
    // rejection looks like any onion service's.
    if !matches!(stream_request.request(), IncomingStreamRequest::Begin(b) if b.port().get() == onion_port) {
        let _ = stream_request.reject(End::new_with_reason(EndReason::DONE)).await;
        return;
    }
    let mut tor_stream = match stream_request.accept(Connected::new_empty()).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("Tor: incoming stream could not be accepted: {e}");
            return;
        }
    };

    // libp2p's dialer speaks first. A stream that stays silent is dropped before it costs a libp2p upgrade.
    use tokio::io::AsyncReadExt;
    let mut first = [0u8; 512];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(INBOUND_FIRST_BYTE_SECS), tor_stream.read(&mut first)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    // The swarm reads the bytes already taken first.
    let _ = tx.send(TorStream { inner: tor_stream, prefix: first[..n].to_vec(), _slot: Some(slot) }).await;
}

// ---------------------------------------------------------------------------
// Dial transport: opens a libp2p connection to a peer's `.onion` address.
// ---------------------------------------------------------------------------

/// Extracts (host, port) from a multiaddr of the form `/dns/<host>.onion/tcp/<port>`, ONLY if the host ends in `.onion`. This transport
/// takes responsibility for onion addresses only. For everything else it returns `MultiaddrNotSupported`; no other transport dials a
/// non-relay address (see the swarm setup in network/mod.rs).
fn onion_host_port(addr: &Multiaddr) -> Option<(String, u16)> {
    let mut it = addr.iter();
    let host = match it.next()? {
        Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h) => h.to_string(),
        _ => return None,
    };
    let port = match it.next()? {
        Protocol::Tcp(p) => p,
        _ => return None,
    };
    if host.ends_with(".onion") {
        Some((host, port))
    } else {
        None
    }
}

/// libp2p `DataStream` (arti) wrapper. It converts arti's tokio AsyncRead/Write into the futures AsyncRead/Write that libp2p expects
/// (adapted from libp2p-community-tor provider.rs).
pub struct TorStream {
    inner: DataStream,
    /// Inbound only: bytes the bridge read before the hand-off, served first.
    prefix: Vec<u8>,
    /// Inbound only: the bridge slot, freed when the connection closes.
    _slot: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl AsyncRead for TorStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>> {
        if !self.prefix.is_empty() {
            let n = buf.len().min(self.prefix.len());
            buf[..n].copy_from_slice(&self.prefix[..n]);
            self.prefix.drain(..n);
            return Poll::Ready(Ok(n));
        }
        let mut read_buf = ReadBuf::new(buf);
        futures::ready!(TokioAsyncRead::poll_read(Pin::new(&mut self.inner), cx, &mut read_buf))?;
        Poll::Ready(Ok(read_buf.filled().len()))
    }
}

impl AsyncWrite for TorStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        TokioAsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        TokioAsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        TokioAsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

/// libp2p transport that dials ONLY `.onion` addresses, over Tor. `listen_on` is not supported: inbound connections come through the onion
/// service bridge to the local TCP listener (see `bridge_incoming_stream`).
///
/// `client` is `Option` ON PURPOSE. The transport is added to the swarm even when Tor is off (one swarm setup path, see `start_network` in
/// network/mod.rs). When it is `None`, every dial returns `MultiaddrNotSupported`, which is correct because no `.onion` address exists while Tor is off.
/// That avoids a conditional or double build path.
#[derive(Clone)]
pub struct ArtiDialTransport {
    client: Option<Arc<TorClient<TokioRustlsRuntime>>>,
    /// Bounds concurrent detached dial tasks (`MAX_CONCURRENT_DIALS`); shared
    /// by clones, so one transport set has one budget.
    dial_slots: Arc<tokio::sync::Semaphore>,
}

impl ArtiDialTransport {
    pub fn new(client: Option<Arc<TorClient<TokioRustlsRuntime>>>) -> Self {
        ArtiDialTransport {
            client,
            dial_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DIALS)),
        }
    }
}

impl Transport for ArtiDialTransport {
    type Output = TorStream;
    type Error = std::io::Error;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;
    type ListenerUpgrade = futures::future::Pending<Result<Self::Output, Self::Error>>;

    fn listen_on(&mut self, _id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, _id: ListenerId) -> bool {
        false
    }

    fn dial(&mut self, addr: Multiaddr, _opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        // Tor off (client is None), or not a `.onion` address: not taken. No other transport dials it either.
        let client = match &self.client {
            Some(c) => c.clone(),
            None => return Err(TransportError::MultiaddrNotSupported(addr)),
        };
        let (host, port) = onion_host_port(&addr).ok_or(TransportError::MultiaddrNotSupported(addr))?;
        let tor_addr = TorAddr::from((host.as_str(), port))
            .map_err(|e| TransportError::Other(std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())))?;
        let dial_slots = self.dial_slots.clone();
        Ok(Box::pin(async move {
            // EVERY dial gets its own Tor circuit.
            //
            // With the default isolation, arti puts all streams opened through the same `TorClient` on the SAME circuit. One circuit is the measured
            // ceiling in this app: the same 14 MB file, the same code, and the same devices gave 270 KB/s on one circuit and 165 KB/s on another. The
            // bottleneck was the circuit itself. A circuit per connection lets bandwidth add up when bulk transfer opens several connections
            // (see `BULK_PARALLEL_CONNECTIONS`). With a single circuit, parallel connections would gain nothing.
            //
            // This means a circuit per CONNECTION, not per STREAM. A libp2p connection already multiplexes many streams over yamux, so each peer
            // gets a few circuits. This is not the `isolate_every_stream` overhead that arti warns about.
            let mut prefs = arti_client::StreamPrefs::new();
            prefs.set_isolation(arti_client::IsolationToken::new());
            // Its own task: libp2p drops this future when its dial times out. A detached task lets the channel
            // and circuit build run to its end, so the next dial can use them. (arti 0.24 also left a dropped
            // channel build in its pending map for good; arti 0.49 cleans it up itself.)
            // The detached task first takes a dial slot, held until the
            // connect finishes: detached tasks are otherwise unbounded.
            let stream = tokio::spawn(async move {
                let _slot = dial_slots.acquire_owned().await
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
                client.connect_with_prefs(tor_addr, &prefs).await
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
            })
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            let stream = stream?;
            Ok(TorStream { inner: stream, prefix: Vec::new(), _slot: None })
        }))
    }

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

/// Listen-only libp2p transport for the onion service: the bridge task (`bridge_incoming_stream`) sends each inbound Tor stream
/// through a channel, and this hands it to the swarm as an inbound connection. It replaces a TCP listener on 127.0.0.1, which every
/// local app could connect to (and read our PeerId and onion address over identify, skipping the bridge limits), and whose fixed port
/// another app could take first.
///
/// `addr` is only a label (`/ip4/127.0.0.1/tcp/<onion port>`): peers drop loopback addresses, and no socket is behind it. `dial`
/// returns `MultiaddrNotSupported`.
pub struct OnionListen {
    rx: tokio::sync::mpsc::Receiver<TorStream>,
    listener: Option<ListenerId>,
    announced: bool,
    addr: Multiaddr,
}

impl OnionListen {
    /// The address to pass to `Swarm::listen_on`.
    pub fn listen_addr(&self) -> Multiaddr {
        self.addr.clone()
    }
}

impl Transport for OnionListen {
    type Output = TorStream;
    type Error = std::io::Error;
    type Dial = futures::future::Pending<Result<Self::Output, Self::Error>>;
    type ListenerUpgrade = futures::future::Ready<Result<Self::Output, Self::Error>>;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        if addr != self.addr || self.listener.is_some() {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.listener = Some(id);
        self.announced = false;
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        if self.listener == Some(id) {
            self.listener = None;
            true
        } else {
            false
        }
    }

    fn dial(&mut self, addr: Multiaddr, _opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        let Some(listener_id) = this.listener else { return Poll::Pending };
        if !this.announced {
            this.announced = true;
            return Poll::Ready(TransportEvent::NewAddress { listener_id, listen_addr: this.addr.clone() });
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(stream)) => Poll::Ready(TransportEvent::Incoming {
                listener_id,
                upgrade: futures::future::ready(Ok(stream)),
                local_addr: this.addr.clone(),
                send_back_addr: this.addr.clone(),
            }),
            Poll::Ready(None) => {
                // The bridge task ended for good (the Tor handle is gone):
                // close the listener instead of pending forever.
                this.listener = None;
                Poll::Ready(TransportEvent::ListenerClosed { listener_id, reason: Ok(()) })
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod trim_tests {
    #[test]
    fn keeps_two_newest_consensuses() {
        let dir = std::env::temp_dir().join(format!("trim_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dir_blobs")).unwrap();
        let conn = rusqlite::Connection::open(dir.join("dir.sqlite3")).unwrap();
        conn.execute_batch("CREATE TABLE ExtDocs (digest TEXT PRIMARY KEY, created DATE, expires DATE, type TEXT, filename TEXT);").unwrap();
        for (i, t) in ["con:microdesc"; 4].iter().chain(["other"].iter()).enumerate() {
            let f = format!("f{i}");
            std::fs::write(dir.join("dir_blobs").join(&f), b"x").unwrap();
            conn.execute("INSERT INTO ExtDocs VALUES (?1, ?2, '2099-01-01', ?3, ?1)", rusqlite::params![f, format!("2026-01-0{} 00:00:00", i + 1), t]).unwrap();
        }
        drop(conn);
        super::trim_dir_cache(dir.to_str().unwrap());
        let left: Vec<bool> = (0..5).map(|i| dir.join("dir_blobs").join(format!("f{i}")).exists()).collect();
        assert_eq!(left, [false, false, true, true, true]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;

    #[test]
    fn bridge_lines() {
        let ok = "Bridge obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
        let bare = ok.trim_start_matches("Bridge ");
        assert_eq!(parse_bridge_lines(&format!("{ok}\n\n# c\n{bare}\n"), "obfs4").unwrap().len(), 2);
        assert!(parse_bridge_lines("", "obfs4").unwrap().is_empty(), "empty box: built-in bridges");
        assert!(parse_bridge_lines("obfs4 nonsense", "obfs4").unwrap_err().starts_with("line 1"));
        assert!(parse_bridge_lines(&format!("{ok}\n192.0.2.1:443 316E643333645F6D79216558614D3931657A5F5F"), "obfs4").unwrap_err().starts_with("line 2"));
        assert!(parse_bridge_lines(ok, "snowflake").is_err(), "wrong box");
        assert_eq!(parse_bridge_lines(&SNOWFLAKE_BRIDGES.join("\n"), "snowflake").unwrap().len(), SNOWFLAKE_BRIDGES.len());
        let plan = |s: &str, o: &str| -> Vec<(&'static str, usize)> { bridge_plan(s, o).unwrap().iter().map(|c| (c.protocol, c.lines.len())).collect() };
        // Both empty: built-in obfs4 first, then built-in Snowflake, one line per try.
        let builtin_plan: Vec<(&'static str, usize)> = OBFS4_BUILTIN_BRIDGES.iter().map(|_| ("obfs4", 1))
            .chain(SNOWFLAKE_BRIDGES.iter().map(|_| ("snowflake", 1))).collect();
        assert_eq!(plan("", ""), builtin_plan);
        // Own lines come first. Own obfs4 lines are one try.
        assert_eq!(plan("", &format!("{ok}\n{bare}")), [("obfs4", 2), ("snowflake", 1), ("snowflake", 1)]);
        assert_eq!(plan(SNOWFLAKE_BRIDGES[0], ""), [("snowflake", 1)].into_iter().chain(OBFS4_BUILTIN_BRIDGES.iter().map(|_| ("obfs4", 1))).collect::<Vec<_>>());
        for l in SNOWFLAKE_BRIDGES.iter().chain(OBFS4_BUILTIN_BRIDGES) {
            l.parse::<arti_client::config::BridgeConfigBuilder>().unwrap().build().unwrap();
        }
        assert_eq!(parse_bridge_lines(&OBFS4_BUILTIN_BRIDGES.join("\n"), "obfs4").unwrap().len(), OBFS4_BUILTIN_BRIDGES.len());
        assert!(!pt_available("/nonexistent"));
    }

    #[test]
    fn direct_blocked_memory() {
        let dir = std::env::temp_dir().join(format!("typeon-blocked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(DIRECT_BLOCKED_FILE);
        let now = std::time::SystemTime::now();
        assert!(!recently_blocked(&f, now), "no file: Direct first");
        std::fs::write(&f, b"").unwrap();
        assert!(recently_blocked(&f, now + std::time::Duration::from_secs(3600)));
        assert!(!recently_blocked(&f, now + DIRECT_BLOCKED_TTL + std::time::Duration::from_secs(60)), "after 24 h: Direct again");
        assert!(!recently_blocked(&f, now - std::time::Duration::from_secs(3600)), "clock moved back: Direct again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hop_configs_build() {
        // Without the PT binary there is no fallback, except with `always` (fails closed).
        set_transport("", "", "/nonexistent", true).unwrap();
        let d = std::env::temp_dir().join(format!("typeon-hop-{}", std::process::id()));
        let (st, ca) = (d.join("s"), d.join("c"));
        let (st, ca) = (st.to_str().unwrap(), ca.to_str().unwrap());
        let total = OBFS4_BUILTIN_BRIDGES.len() + SNOWFLAKE_BRIDGES.len();
        assert_eq!(bridge_choices(), total);
        let snowflake_at = OBFS4_BUILTIN_BRIDGES.len();
        for hop in [Hop::Direct, Hop::Bridge(0), Hop::Bridge(snowflake_at), Hop::Paused] {
            let c = client_config(st, ca, hop).unwrap();
            // One bridge line per choice.
            let dbg = format!("{c:?}").to_lowercase();
            let n = ["8838024498816a039fcbbab14e6f40a0843051fa", "2b280b23e1107bb62abfc40ddcc8824814f80a72"]
                .iter()
                .filter(|fp| dbg.contains(*fp))
                .count();
            let want = match hop { Hop::Direct | Hop::Bridge(0) => 0, Hop::Bridge(_) => 1, Hop::Paused => SNOWFLAKE_BRIDGES.len() };
            assert_eq!(n, want, "snowflake lines in the config");
        }
        set_transport("", "", "/nonexistent", false).unwrap();
        assert_eq!(bridge_choices(), 1, "no PT binary: Direct only");
    }
}
