//! LAN-only mode: Tor off, TCP on the local network, peers found by mDNS. The setting lives in `app_meta`
//! (`LAN_ONLY_KEY`) and takes effect at the next `start_network` (app restart).
//!
//! Per-contact LAN direct ("Direct on same Wi-Fi", Tor stays on): a contact's switch is `lan_direct:{identity}` in
//! `app_meta`. Both sides tell each other their switch and, only when both are on, their LAN listen addresses
//! (`MessageContent::LanDirect`, stored as `lanp:{device fp}`). The TCP transport then dials only those addresses
//! and keeps only connections whose PeerId is such a contact device (`LanGate`). Tor, relay and server stay the
//! fallback. No mDNS. The TCP listener runs, on the LAN IPs only, while at least one contact has the switch on.

use super::*;
use libp2p::core::transport::{DialOpts, ListenerId, PortUse, Transport, TransportError, TransportEvent};
use std::pin::Pin;
use std::collections::HashSet;
use std::task::{Context, Poll};

pub(crate) const LAN_ONLY_KEY: &str = "lan_only_mode";

/// A local-network address: RFC 1918, IPv4 link-local, IPv6 unique local (fc00::/7) or link-local (fe80::/10).
/// Never loopback, a public IP, or a DNS name.
pub(crate) fn is_lan_multiaddr(addr: &Multiaddr) -> bool {
    match addr.iter().next() {
        Some(MultiaddrProtocol::Ip4(ip)) => ip.is_private() || ip.is_link_local(),
        Some(MultiaddrProtocol::Ip6(ip)) => {
            let s = ip.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
        _ => false,
    }
}

const LAN_DIRECT_PREFIX: &str = "lan_direct:";
const LAN_PEER_PREFIX: &str = "lanp:";
/// Addresses kept from one device's `LanDirect`.
const LAN_PEER_MAX_ADDRS: usize = 8;
/// Minimum interval between mDNS-triggered forced dials to one device, whatever the backoff says: a peer
/// flapping on the LAN (or re-announcing) must not turn every mDNS sighting into a dial.
const LAN_FORCED_DIAL_MIN_INTERVAL_MS: u64 = 60_000;

/// Who the LAN direct TCP transport may talk to: the PeerIds of contact devices where both switches are on,
/// and the LAN addresses those devices sent. Empty = nothing (the default, and the onion-only state).
#[derive(Default)]
pub(crate) struct LanGate(std::sync::RwLock<(HashSet<PeerId>, HashSet<Multiaddr>)>);

impl LanGate {
    pub(crate) fn set(&self, peers: HashSet<PeerId>, addrs: HashSet<Multiaddr>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = (peers, addrs);
    }
    pub(crate) fn allows_peer(&self, p: &PeerId) -> bool {
        self.0.read().unwrap_or_else(|e| e.into_inner()).0.contains(p)
    }
    /// A LAN address a both-on contact device sent us (with its `/p2p/<PeerId>`, as the swarm dials it).
    pub(crate) fn allows_dial(&self, a: &Multiaddr) -> bool {
        is_lan_multiaddr(a) && self.0.read().unwrap_or_else(|e| e.into_inner()).1.contains(a)
    }
}

/// Transport wrapper: dials only LAN addresses, and drops inbound connections from anything else. With a gate
/// (LAN direct), a dial must also be an address the gate allows; the PeerId check comes after Noise
/// (`network/mod.rs`).
pub(crate) struct LanOnly<T>(pub(crate) T, pub(crate) Option<std::sync::Arc<LanGate>>);

impl<T> LanOnly<T> {
    fn may_dial(&self, addr: &Multiaddr) -> bool {
        match &self.1 {
            Some(g) => g.allows_dial(addr),
            None => is_lan_multiaddr(addr),
        }
    }
}

impl<T: Transport + Unpin> Transport for LanOnly<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        self.0.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.0.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !self.may_dial(&addr) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        // A fresh source port per dial, as before (no port reuse with the listener).
        self.0.dial(addr, DialOpts { port_use: PortUse::New, ..opts })
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        loop {
            match Pin::new(&mut this.0).poll(cx) {
                // Dropping the upgrade closes the socket.
                Poll::Ready(TransportEvent::Incoming { send_back_addr, .. }) if !is_lan_multiaddr(&send_back_addr) => {
                    warn!("LAN-only: inbound connection from a non-LAN address dropped");
                }
                other => return other,
            }
        }
    }
}

impl P2PCore {
    /// The stored setting (what the next `start_network` uses).
    pub(crate) fn lan_only_mode(&self) -> bool {
        self.meta_str(LAN_ONLY_KEY).as_deref() == Some("1")
    }

    /// Stored only; the running network keeps its mode until the app restarts.
    pub(crate) fn set_lan_only_mode(&self, on: bool) {
        if on { self.meta_put(LAN_ONLY_KEY, "1") } else { self.meta_del(LAN_ONLY_KEY) }
    }

    /// The running network is in LAN-only mode: a swarm without Tor exists only then.
    pub(crate) fn lan_active(&self) -> bool {
        self.swarm.is_some() && self.tor.is_none()
    }

    /// mDNS found `peer` on the LAN. Only a known device is dialed; strangers are ignored.
    pub(crate) fn on_lan_peer_found(&mut self, peer: PeerId) {
        let fps: Vec<String> = self.known_remote_devices.keys().cloned()
            .chain(self.pending_link_target.clone())
            .filter(|fp| {
                self.device_to_peer_id.get(fp) == Some(&peer)
                    || [self.device_last_addr.get(fp), self.device_onion_addr.get(fp)].into_iter().flatten()
                        .any(|a| a.parse::<Multiaddr>().ok().and_then(|m| extract_peer_id(&m)) == Some(peer))
            })
            .collect();
        for fp in fps {
            // Forced: a device that just showed up on the LAN is worth one dial now, whatever the backoff.
            // But not on every sighting: at most once per LAN_FORCED_DIAL_MIN_INTERVAL_MS per device
            // (persisted like the `parked:` marks, so a restart does not reset the window).
            let key = format!("lanforce:{}", fp);
            let now = current_time_ms();
            if now.saturating_sub(self.meta_u64(&key)) < LAN_FORCED_DIAL_MIN_INTERVAL_MS {
                continue;
            }
            self.meta_put(&key, &now.to_string());
            self.try_reconnect_device(&fp, true);
        }
    }

    // --- Per-contact LAN direct ---

    /// The local switch for this contact identity.
    pub(crate) fn contact_lan_direct(&self, identity_id: &str) -> bool {
        self.meta_str(&format!("{}{}", LAN_DIRECT_PREFIX, identity_id)).as_deref() == Some("1")
    }

    /// Stores the switch, tells every active device of the contact, and opens or closes the LAN listener.
    pub(crate) fn set_contact_lan_direct(&mut self, identity_id: &str, on: bool) -> Result<(), String> {
        if self.db.is_none() {
            return Err("Database not open".into());
        }
        if !self.identity_to_contact.contains_key(identity_id) {
            return Err("Contact not found".into());
        }
        let key = format!("{}{}", LAN_DIRECT_PREFIX, identity_id);
        if on { self.meta_put(&key, "1") } else { self.meta_del(&key) }
        self.lan_direct_refresh();
        for fp in self.active_devices_for_identity(identity_id) {
            self.send_lan_direct(&fp);
        }
        Ok(())
    }

    /// A deleted contact: its switch and what its devices said go, and the gate and listener follow.
    pub(crate) fn lan_direct_forget(&mut self, identity_id: &str, fps: &[String]) {
        self.meta_del(&format!("{}{}", LAN_DIRECT_PREFIX, identity_id));
        for fp in fps {
            self.meta_del(&format!("{}{}", LAN_PEER_PREFIX, fp));
        }
        self.lan_direct_refresh();
    }

    /// What a device last said: (version, its switch, its LAN addresses).
    fn lan_peer(&self, fp: &str) -> Option<(u64, bool, Vec<Multiaddr>)> {
        let v = self.meta_str(&format!("{}{}", LAN_PEER_PREFIX, fp))?;
        let mut it = v.splitn(3, '|');
        let version = it.next()?.parse().ok()?;
        let on = it.next()? == "1";
        let addrs = it.next().unwrap_or("").split(',').filter_map(|a| a.parse().ok()).collect();
        Some((version, on, addrs))
    }

    /// Both switches are on for this contact device.
    fn lan_both_on(&self, fp: &str) -> bool {
        self.known_remote_devices.get(fp).is_some_and(|d| d.is_active && self.contact_lan_direct(&d.identity_id))
            && self.lan_peer(fp).is_some_and(|(_, on, _)| on)
    }

    /// Our LAN direct listen addresses, as a peer dials them.
    fn own_lan_direct_addrs(&self) -> Vec<String> {
        let Some(me) = self.swarm.as_ref().map(|s| *s.local_peer_id()) else { return Vec::new() };
        self.own_listen_addrs.iter()
            .filter(|a| is_lan_multiaddr(a))
            .map(|a| a.clone().with(MultiaddrProtocol::P2p(me)).to_string())
            .collect()
    }

    /// Tells one contact device our switch, plus our addresses when both are on. Retried until acked.
    fn send_lan_direct(&mut self, fp: &str) {
        let Some(identity) = self.known_remote_devices.get(fp).map(|d| d.identity_id.clone()) else { return };
        let on = self.contact_lan_direct(&identity);
        let addrs = if self.lan_both_on(fp) { self.own_lan_direct_addrs() } else { Vec::new() };
        // Monotonic per peer even across a wall-clock step backwards: a plain
        // `current_time_ms()` version would stay below the receiver's stored
        // one after such a step, and every later switch would be ignored.
        let last = self.meta_u64(&format!("lver:{}", fp));
        let version = current_time_ms().max(last.saturating_add(1));
        self.meta_put(&format!("lver:{}", fp), &version.to_string());
        let content = MessageContent::LanDirect { version, on, addrs };
        if let Err(e) = self.send_message_content(fp.to_string(), &content, None) {
            warn!("LanDirect could not be sent ({}): {}", crate::log_id(&fp), e);
        }
    }

    /// A contact device's `LanDirect`. Only its own PeerId's LAN addresses are kept. When its switch just came on and
    /// ours is on, it gets our addresses back; when it sent addresses, they are dialed at once.
    pub(crate) fn on_lan_direct(&mut self, fp: &str, version: u64, on: bool, addrs: Vec<String>) {
        let prev = self.lan_peer(fp);
        if prev.as_ref().is_some_and(|(v, _, _)| *v >= version) {
            return;
        }
        let pid = self.device_to_peer_id.get(fp).copied();
        let addrs: Vec<String> = addrs.iter()
            .filter_map(|a| a.parse::<Multiaddr>().ok())
            .filter(|m| is_lan_multiaddr(m) && pid.is_some() && extract_peer_id(m) == pid)
            .take(LAN_PEER_MAX_ADDRS)
            .map(|m| m.to_string())
            .collect();
        self.meta_put(&format!("{}{}", LAN_PEER_PREFIX, fp), &format!("{}|{}|{}", version, on as u8, addrs.join(",")));
        self.lan_direct_refresh();
        let was_on = prev.is_some_and(|(_, o, _)| o);
        if on && !was_on && self.lan_both_on(fp) {
            self.send_lan_direct(fp);
        }
        if let (Some(pid), false) = (pid, addrs.is_empty()) {
            self.dial_lan_direct(pid, fp);
        }
    }

    /// Dials a both-on contact device's LAN addresses, unless a LAN connection to it is already up. A new LAN
    /// connection ranks above Tor (`conn_path_rank`), so the Tor one is closed when it comes up.
    fn dial_lan_direct(&mut self, pid: PeerId, fp: &str) {
        let lan_up = self.peer_conns.get(&pid).is_some_and(|v| v.iter().any(|c| self.conn_rank.get(c) == Some(&2)));
        let addrs = self.lan_dial_addrs(fp);
        if lan_up || addrs.is_empty() {
            return;
        }
        if let Some(swarm) = &mut self.swarm {
            let opts = libp2p::swarm::dial_opts::DialOpts::peer_id(pid)
                .addresses(addrs)
                .condition(libp2p::swarm::dial_opts::PeerCondition::Always)
                .build();
            let _ = swarm.dial(opts);
        }
    }

    /// The LAN addresses to try first for a contact device (empty unless both switches are on).
    pub(crate) fn lan_dial_addrs(&self, fp: &str) -> Vec<Multiaddr> {
        if self.lan_active() || !self.lan_both_on(fp) {
            return Vec::new();
        }
        self.lan_peer(fp).map(|(_, _, a)| a).unwrap_or_default().into_iter().filter(|a| self.lan_gate.allows_dial(a)).collect()
    }

    /// Our LAN addresses changed (listener up or down): every both-on contact device gets the new list.
    pub(crate) fn lan_direct_addrs_changed(&mut self) {
        let fps: Vec<String> = self.known_remote_devices.keys().filter(|fp| self.lan_both_on(fp)).cloned().collect();
        for fp in fps {
            self.send_lan_direct(&fp);
        }
    }

    /// Rebuilds the gate from the stored switches, and runs the LAN listener on the current LAN IPs while any
    /// contact has the switch on. Called at network start, on a switch or `LanDirect` change and on a network
    /// change notice; no timer.
    pub(crate) fn lan_direct_refresh(&mut self) {
        let mut peers = HashSet::new();
        let mut addrs = HashSet::new();
        for fp in self.known_remote_devices.keys() {
            let Some(pid) = self.device_to_peer_id.get(fp) else { continue };
            if !self.lan_both_on(fp) {
                continue;
            }
            peers.insert(*pid);
            if let Some((_, _, a)) = self.lan_peer(fp) {
                addrs.extend(a.into_iter().filter(|m| extract_peer_id(m) == Some(*pid)));
            }
        }
        let (p, a) = lan_gate_contents(peers, addrs);
        if self.swarm.is_none() || self.lan_active() {
            self.lan_gate.set(p, a);
            return;
        }
        // A switch went off: its LAN connections close (Tor takes over on the next dial).
        let stale: Vec<libp2p::swarm::ConnectionId> = self.peer_conns.iter()
            .filter(|(pid, _)| !p.contains(pid))
            .flat_map(|(_, v)| v.iter().copied())
            .filter(|c| self.conn_rank.get(c) == Some(&2))
            .collect();
        self.lan_gate.set(p, a);
        let any_on = self.identity_to_contact.keys().any(|id| self.contact_lan_direct(id));
        let want: HashSet<std::net::IpAddr> = if any_on { local_lan_ips() } else { HashSet::new() };
        let Some(swarm) = &mut self.swarm else { return };
        for c in stale {
            swarm.close_connection(c);
        }
        self.lan_listeners.retain(|ip, id| {
            let keep = want.contains(ip);
            if !keep {
                swarm.remove_listener(*id);
            }
            keep
        });
        for ip in want {
            if self.lan_listeners.contains_key(&ip) {
                continue;
            }
            let addr = Multiaddr::from(ip).with(MultiaddrProtocol::Tcp(0));
            match swarm.listen_on(addr) {
                Ok(id) => { self.lan_listeners.insert(ip, id); }
                Err(e) => warn!("LAN direct listener on a local address failed: {}", e),
            }
        }
    }
}

/// Keeps only LAN addresses of the gated peers: what the transport may dial.
pub(crate) fn lan_gate_contents(peers: HashSet<PeerId>, addrs: HashSet<Multiaddr>) -> (HashSet<PeerId>, HashSet<Multiaddr>) {
    let addrs = addrs.into_iter().filter(|a| is_lan_multiaddr(a) && extract_peer_id(a).is_some_and(|p| peers.contains(&p))).collect();
    (peers, addrs)
}

/// This host's LAN IPs to listen on: not loopback, not point-to-point (mobile data, VPN tunnels), not
/// link-local (an IPv6 one needs a scope id to bind), and inside the LAN filter.
fn local_lan_ips() -> HashSet<std::net::IpAddr> {
    if_addrs::get_if_addrs().unwrap_or_default().into_iter()
        .filter(|i| !i.is_loopback() && !i.is_p2p() && !i.is_link_local())
        .map(|i| i.ip())
        .filter(|ip| is_lan_multiaddr(&Multiaddr::from(*ip)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::is_lan_multiaddr;

    #[test]
    fn lan_filter() {
        let yes = ["/ip4/192.168.1.5/tcp/4001", "/ip4/10.0.0.1/tcp/1", "/ip4/172.16.3.4/tcp/1", "/ip4/172.31.255.1/tcp/1",
            "/ip4/169.254.1.1/tcp/1", "/ip6/fd00::1/tcp/1", "/ip6/fc12::1/tcp/1", "/ip6/fe80::1/tcp/1",
            "/ip4/192.168.1.5/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA"];
        let no = ["/ip4/8.8.8.8/tcp/1", "/ip4/172.32.0.1/tcp/1", "/ip4/100.64.0.1/tcp/1", "/ip4/127.0.0.1/tcp/1",
            "/ip6/::1/tcp/1", "/ip6/2001:db8::1/tcp/1", "/ip6/fe00::1/tcp/1",
            "/dns/abc.onion/tcp/1", "/dns4/router.local/tcp/1"];
        for a in yes { assert!(is_lan_multiaddr(&a.parse().unwrap()), "{a}"); }
        for a in no { assert!(!is_lan_multiaddr(&a.parse().unwrap()), "{a}"); }
    }

    /// LAN direct gate: only a gated PeerId is kept, and only its own LAN addresses are dialed. Every other clearnet
    /// dial (a stranger's LAN address, a public IP, a gated peer's address under another PeerId) is refused.
    #[test]
    fn lan_direct_gate() {
        use super::{lan_gate_contents, LanGate, LanOnly};
        use libp2p::core::transport::{Transport, TransportError};
        use libp2p::{Multiaddr, PeerId};
        use std::collections::HashSet;
        let friend = PeerId::random();
        let stranger = PeerId::random();
        let a = |s: String| -> Multiaddr { s.parse().unwrap() };
        let ok = a(format!("/ip4/192.168.1.5/tcp/4001/p2p/{friend}"));
        let sent = [
            ok.clone(),
            a(format!("/ip4/8.8.8.8/tcp/4001/p2p/{friend}")),       // not LAN
            a(format!("/ip4/192.168.1.6/tcp/4001/p2p/{stranger}")), // another peer's
            a("/ip4/192.168.1.7/tcp/4001".into()),                  // no PeerId
        ];
        let (peers, addrs) = lan_gate_contents(HashSet::from([friend]), sent.into_iter().collect());
        assert_eq!(addrs, HashSet::from([ok.clone()]));
        let gate = std::sync::Arc::new(LanGate::default());
        // Empty gate (no switch on): nothing is dialed, nobody is kept.
        assert!(!gate.allows_dial(&ok) && !gate.allows_peer(&friend));
        gate.set(peers, addrs);
        assert!(gate.allows_peer(&friend) && !gate.allows_peer(&stranger));
        assert!(gate.allows_dial(&ok));
        assert!(!gate.allows_dial(&a(format!("/ip4/192.168.1.5/tcp/4001/p2p/{stranger}"))));
        assert!(!gate.allows_dial(&a(format!("/ip4/192.168.1.9/tcp/4001/p2p/{friend}"))));
        use libp2p::core::transport::{DialOpts, PortUse};
        const DIAL: DialOpts = DialOpts { role: libp2p::core::Endpoint::Dialer, port_use: PortUse::New };
        let mut t = LanOnly(libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default()), Some(gate.clone()));
        for bad in [format!("/ip4/192.168.1.9/tcp/4001/p2p/{friend}"), format!("/ip4/1.1.1.1/tcp/4001/p2p/{friend}")] {
            assert!(matches!(t.dial(a(bad), DIAL), Err(TransportError::MultiaddrNotSupported(_))));
        }
        let _rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _g = _rt.enter();
        assert!(t.dial(ok, DIAL).is_ok());
        // Switch off: the gate empties and the same address is refused.
        gate.set(HashSet::new(), HashSet::new());
        assert!(matches!(t.dial(a(format!("/ip4/192.168.1.5/tcp/4001/p2p/{friend}")), DIAL), Err(TransportError::MultiaddrNotSupported(_))));
    }
}
