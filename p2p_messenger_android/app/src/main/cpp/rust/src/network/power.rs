//! Radio saver, metered/power-save/node modes, busy reasons and connection status.

use super::*;

/// Canonical core power-profile names (meta `power_profile`). The Kotlin pref
/// values (`instant` / `power_save`) are accepted as aliases and normalized here.
fn canonical_power_profile(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "instant_more_awake" | "instant" | "more_awake" => Some("instant_more_awake"),
        "balanced" => Some("balanced"),
        "power_saver" | "power_save" | "power-saver" => Some("power_saver"),
        _ => None,
    }
}

impl P2PCore {
    /// Stored power profile; unset or unknown = `balanced` (the behavior before
    /// profiles existed: radio saver follows the screen-off `power_save` flag).
    pub(crate) fn power_profile(&self) -> &'static str {
        self.meta_str("power_profile")
            .as_deref()
            .and_then(canonical_power_profile)
            .unwrap_or("balanced")
    }

    /// Validates and stores the profile in meta `power_profile`. Returns false
    /// (storing nothing) for an unknown name.
    pub(crate) fn set_power_profile(&self, name: &str) -> bool {
        let Some(canonical) = canonical_power_profile(name) else { return false };
        self.meta_put("power_profile", canonical);
        true
    }

    /// See `RADIO_WINDOW_MS`. Wi-Fi too: with Tor awake, a night on Wi-Fi woke the CPU about once a second (measured: 64 % of 7 hours with the
    /// screen off). Profile: `instant_more_awake` never gates, `power_saver`
    /// always gates, `balanced` follows `power_save` as before.
    pub(crate) fn radio_saver(&self) -> bool {
        match self.power_profile() {
            "instant_more_awake" => false,
            "power_saver" => true,
            _ => self.power_save,
        }
    }

    pub(crate) fn radio_window_ms(&self) -> u64 {
        match self.power_profile() {
            "instant_more_awake" => RADIO_WINDOW_INSTANT_MS,
            "power_saver" => if self.metered { RADIO_WINDOW_POWER_SAVER_MS } else { RADIO_WINDOW_POWER_SAVER_WIFI_MS },
            _ => if self.metered { RADIO_WINDOW_MS } else { RADIO_WINDOW_WIFI_MS },
        }
    }

    pub(crate) fn set_metered(&mut self, metered: bool) {
        if self.metered != metered {
            info!("Metered network: {}", metered);
        }
        self.metered = metered;
    }

    /// Battery saver. The Kotlin / GTK side turns this on when the app goes to the background and the screen turns off. It is the radio saver
    /// (`radio_saver`): it gates dials, sweeps and retries to radio windows, puts Tor to sleep between them, and lowers the probe rate of
    /// healthy, quiet connections (see the `power_save` field note).
    pub(crate) fn set_power_save(&mut self, enabled: bool) {
        if self.power_save == enabled {
            return;
        }
        self.power_save = enabled;
        info!("Power saving mode: {}", if enabled { "on" } else { "off" });
        // On leaving the mode, pull pending probes forward, so liveness is checked as soon
        // as the user opens the screen, not after 60 s.
        if !enabled {
            let now = mono_ms();
            self.resync_since = now;
            for state in self.keepalive_state.values_mut() {
                if state.next_due_at > now + KEEPALIVE_FAST_INTERVAL_MS {
                    state.next_due_at = now + KEEPALIVE_FAST_INTERVAL_MS;
                }
            }
        }
    }

    /// Only stores the flag. In code, node mode means one thing: the device serves as a
    /// relay (`P2PBehaviour.relay`), set in `start_network`. A change takes effect at
    /// the next network start. There is no DHT role. Kademlia always runs in client
    /// mode (server mode answered FIND_NODE with contacts' peer IDs and onions), and no
    /// DHT record is written.
    pub(crate) fn set_node_mode(&mut self, enabled: bool) {
        self.node_mode_enabled = enabled;
    }

    /// Called from the history and attachment storage limit slider in settings. A
    /// lowered limit applies at once, without waiting for the next
    /// `periodic_storage_sweep` round (see `enforce_history_storage_limit`).
    pub(crate) fn set_history_storage_limit_bytes(&mut self, bytes: u64) {
        // The settings slider stops at 32 GB. The core caps the value at 64 GiB, so an
        // out-of-range value cannot make the limit meaningless.
        self.history_storage_limit_bytes = bytes.min(64 << 30);
        self.enforce_history_storage_limit();
    }

    /// The node address shown on the QR / "my code" screen and carried to the other side:
    /// our `.onion` address with our PeerId as a `/p2p/<peer_id>` suffix. Without the
    /// suffix, `extract_peer_id` on the other side finds no PeerId, and the scanned address
    /// is unusable for `kad.add_address` and `dial` (see `process_qr_packet`). `None` while
    /// Tor is not ready. No listen address is shared.
    pub(crate) fn get_node_address(&self) -> Option<String> {
        let swarm = self.swarm.as_ref()?;
        let peer_id = *swarm.local_peer_id();
        // With Tor on and the onion service published, share the .onion address first. It
        // is the only address reachable from every network (CGNAT included) when the other
        // side also runs Tor. Format: `/dns/<host>.onion/tcp/<port>/p2p/<peer_id>` (see
        // tor.rs, ArtiDialTransport `onion_host_port`). The port is arbitrary: the bridge
        // forwards every incoming port to local libp2p (see `bridge_incoming_stream`).
        // TOR_LIBP2P_PORT is used for consistency.
        if let Some(tor) = &self.tor {
            if let Some(onion_host) = tor.onion_host() {
                return Some(format!("/dns/{}/tcp/{}/p2p/{}", onion_host, TOR_LIBP2P_PORT, peer_id));
            }
        }
        // The node is onion-only (Tor is mandatory, see `start_network`). A listen address
        // would leak clearnet and UPnP addresses, and nobody can dial it.
        None
    }

    /// Tor status for the UI: "disabled", "bootstrapping", "ready" or "failed", plus the
    /// .onion host name when ready.
    pub(crate) fn tor_status(&self) -> String {
        match &self.tor {
            None => "disabled".to_string(),
            Some(h) => {
                let st = h.status().as_str();
                match h.onion_host() {
                    Some(host) if h.status() == tor::TorStatus::Ready => format!("{st}|{host}"),
                    _ => st.to_string(),
                }
            }
        }
    }

    /// Whether the core has real work to do. Used for the Android poll-interval choice
    /// (see `nextPollDelayMs` in P2PService).
    ///
    /// Battery: the swarm advances only while `poll_events` runs (`now_or_never`, no
    /// background task). Opening the poll interval blindly would stall the network:
    /// handshakes, Tor circuit builds and mesh upkeep would slow down too. So the
    /// interval follows the core's real state. Busy means one of the terms in
    /// `has_pending_work`: a fresh pairing, an active download, a blob upload that can
    /// run, a deferred incoming packet, or an active call. A connected peer alone is not
    /// busy. If none holds, the only thing left is accepting an inbound connection, which
    /// needs no poll every second.
    pub(crate) fn has_pending_work(&self) -> bool {
        // Battery: a connected peer alone is not busy. A permanently open Tor or server
        // connection kept the wake lock held 24/7 with the screen off and drained 20-40 %
        // per day. Only real pending work keeps the device awake.
        // awaiting_confirmation, pending_envelopes and pending_group_messages are NOT
        // counted. Messages for an offline peer wait for hours and the retry timer handles
        // them. Counting them would hold the CPU awake (measured: wake lock held 15/15 min).
        // A fresh pairing needs fast polls for the IdentityExchange and Handshake rounds.
        // Without them, pairing stalled in the 60 s waits of deep idle.
        // Server work counts only while connected to a server. While it is unreachable these
        // queues cannot advance, and counting them held the wake lock 24/7 (measured 15/15
        // min). `server_archive_queue` (background sync backlog) is never counted.
        self.pairing_is_fresh()
            || self.downloads_busy() > 0
            // `server_inflight` is not work. The fetch sweep is sent in the same poll turn the service checks next, so it always read as busy,
            // and no phone reached deep idle (measured: wake lock held 30 of 30 minutes, LTE radio active 93 %). Its reply is a network event that
            // wakes the native wait anyway.
            // Not while the server refuses deposits (quota): the upload then only waits for the backoff. Only with a routing server up, since
            // uploads go nowhere else.
            || self.blob_upload_can_run()
            // A deferred incoming packet means the device is not idle. Otherwise it would drop
            // into the 30 s deep-idle step and delay delivery (see `deferred_incoming`). Not
            // while the core only waits for the storage keys: that wait ends with a call from
            // the app, not with work here, and must not hold the CPU.
            || (!self.deferred_incoming.is_empty() && self.storage_keys_ready())
            // An anonymous deposit being dialed or answered: bounded by the dial and request timeouts, and its
            // connection closes when idle (`server_client/anon.rs`). Asleep mid-dial, the message would wait for the
            // next wake.
            || self.anon_busy()
            || self.call.is_some()
    }

    /// Downloads that moved within the stall timeout and are not waiting for `retry_at`.
    /// A stalled one is probed by `check_stalled_downloads` on the next poll. The answer
    /// is a network event that wakes the native wait, so the wake lock need not be held
    /// between probes.
    pub(crate) fn downloads_busy(&self) -> usize {
        let now = current_time_ms();
        self.active_downloads.values()
            .filter(|s| s.retry_at == 0 && now.saturating_sub(s.last_progress_at) < DOWNLOAD_STALL_TIMEOUT_MS)
            .count()
    }

    /// A pairing counts as work for its first two minutes only. One that never completes
    /// would otherwise hold the wake lock for the whole 15 min TTL.
    pub(crate) fn pairing_is_fresh(&self) -> bool {
        let now = current_time_ms();
        self.pairing_mailbox_subs.values().any(|at| now.saturating_sub(*at) < 2 * 60 * 1000)
    }

    /// Which `has_pending_work` terms are true. Logged when busy, so a phone that never
    /// reaches deep idle says why.
    pub(crate) fn busy_reasons(&self) -> String {
        let mut r = Vec::new();
        if self.pairing_is_fresh() { r.push(format!("pairing={}", self.pairing_mailbox_subs.len())); }
        if self.downloads_busy() > 0 { r.push(format!("downloads={}", self.downloads_busy())); }
        if self.blob_upload_can_run() { r.push(format!("blob_uploads={}", self.server_blob_uploads.len())); }
        if !self.deferred_incoming.is_empty() && self.storage_keys_ready() { r.push(format!("deferred_incoming={}", self.deferred_incoming.len())); }
        if self.anon_busy() { r.push("anon_deposit".into()); }
        if self.call.is_some() { r.push("call".into()); }
        r.join(",")
    }

    /// Raw network signals of THIS device (not the peer) for the chat header status, as
    /// JSON. The Kotlin side builds the human-readable summary (i18n, adjustable later;
    /// see P2PLib.kt). Rust and libp2p cannot tell whether the internet is reachable,
    /// since they have no access to OS interfaces. Kotlin (`ConnectionStatus.hasInternet`, via
    /// `ConnectivityManager`) combines that with this JSON; the key is not added here.
    pub(crate) fn own_connection_status(&self) -> serde_json::Value {
        let connected_peers = self.swarm.as_ref().map(|s| s.connected_peers().count()).unwrap_or(0);
        let busy = self.has_pending_work();
        if busy {
            log::debug!("Core busy: {}", self.busy_reasons());
        }
        // Coming out of power save: true until every link's pulled-forward keepalive probe
        // is answered (the UI shows a spinner). 10 s cap, so a dead link cannot keep it
        // spinning.
        let syncing = self.resync_since != 0
            && mono_ms().saturating_sub(self.resync_since) < 10_000
            && self.keepalive_state.values().any(|s| {
                s.outstanding.is_some() || s.next_due_at <= self.resync_since + KEEPALIVE_FAST_INTERVAL_MS
            });
        serde_json::json!({
            "busy": busy,
            "syncing": syncing,
            "connected_peers": connected_peers,
            "listening": !self.own_listen_addrs.is_empty(),
            "tor_enabled": self.tor_enabled,
            "tor_status": self.tor.as_ref().map(|h| h.status().as_str().to_string()).unwrap_or_else(|| "disabled".to_string()),
            "node_mode": self.node_mode_enabled,
            // The running network is LAN-only (Tor off, no servers). The stored setting is `lan_only_mode`.
            "lan_only": self.lan_active(),
            // Device fingerprints with an open direct LAN TCP connection (`conn_path_rank` 2). The chat status shows "Connected directly (Wi-Fi)" for them.
            "lan_devices": self.device_to_peer_id.iter()
                .filter(|(_, pid)| self.peer_conns.get(*pid).map_or(false, |cs| cs.iter().any(|c| self.conn_rank.get(c) == Some(&2))))
                .map(|(fp, _)| fp.clone())
                .collect::<Vec<_>>(),
        })
    }

}
