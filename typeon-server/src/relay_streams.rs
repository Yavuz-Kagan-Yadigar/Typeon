//! Call relay streams.

use super::*;

use std::sync::{Mutex, OnceLock};

/// Peers the Noise-proven enrollment path has authenticated (see `handlers::authenticate`): the accept task
/// below cannot see `ServerCore`/`Store`, so handlers record peers here and the sweep forgets revoked ones.
/// A stream from a peer not in this set is dropped before it is counted or spawned.
fn relay_peers() -> &'static Mutex<HashSet<PeerId>> {
    static PEERS: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashSet::new()))
}

pub(super) fn relay_note_peer(peer: PeerId) {
    relay_peers().lock().unwrap_or_else(|e| e.into_inner()).insert(peer);
}

pub(super) fn relay_forget_peer(peer: PeerId) {
    relay_peers().lock().unwrap_or_else(|e| e.into_inner()).remove(&peer);
}

fn relay_peer_ok(peer: &PeerId) -> bool {
    relay_peers().lock().unwrap_or_else(|e| e.into_inner()).contains(peer)
}

/// Snapshot of the registry, for the sweep's prune.
pub(super) fn relay_peers_snapshot() -> Vec<PeerId> {
    relay_peers().lock().unwrap_or_else(|e| e.into_inner()).iter().copied().collect()
}

/// Per-(sender, target, mailbox) cold-start budgets: (window start `mono_ms`, bytes in window). One sender
/// cannot spend another pair's allowance; the per-sender global budget in `handle_relay` remains the outer cap.
fn relay_triple_budget() -> &'static Mutex<HashMap<(PeerId, PeerId, String), (u64, usize)>> {
    static BUDGET: OnceLock<Mutex<HashMap<(PeerId, PeerId, String), (u64, usize)>>> = OnceLock::new();
    BUDGET.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn relay_prune_budgets(now: u64) {
    relay_triple_budget()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, b| now.saturating_sub(b.0) <= RELAY_WINDOW_MS);
}

/// Accepts relay streams and turns each into `RelayEvent`s.
///
/// `events` is bounded and awaited. A peer that floods frames is slowed by its own stream, instead of growing
/// a queue in memory.
pub(super) async fn accept_relay_streams(mut incoming: libp2p_stream::IncomingStreams, events: tokio::sync::mpsc::Sender<RelayEvent>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let live = std::sync::Arc::new(AtomicUsize::new(0));
    let per_peer = std::sync::Arc::new(std::sync::Mutex::new(HashMap::<PeerId, usize>::new()));
    let mut next_id = 0u64;
    while let Some((peer, stream)) = incoming.next().await {
        // Not authenticated on the enrollment path: dropped before it counts against any cap or spawns a
        // reader. Dropping the stream closes it. There is no task and no queue for it.
        if !relay_peer_ok(&peer) {
            continue;
        }
        if live.load(Ordering::Relaxed) >= MAX_RELAY_STREAMS {
            continue;
        }
        {
            let mut m = per_peer.lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(peer).or_insert(0);
            if *n >= MAX_RELAY_STREAMS_PER_PEER {
                continue;
            }
            *n += 1;
        }
        live.fetch_add(1, Ordering::Relaxed);
        next_id += 1;
        let id = next_id;
        let events = events.clone();
        let live = live.clone();
        let per_peer = per_peer.clone();
        tokio::spawn(async move {
            relay_stream(peer, id, stream, events).await;
            live.fetch_sub(1, Ordering::Relaxed);
            let mut m = per_peer.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = m.get_mut(&peer) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&peer);
                }
            }
        });
    }
}

/// One relay stream: frames in become `RelayEvent::Frame`, and the writer queue goes out.
pub(super) async fn relay_stream(peer: PeerId, id: u64, stream: libp2p::Stream, events: tokio::sync::mpsc::Sender<RelayEvent>) {
    let (mut rd, wr) = futures::AsyncReadExt::split(stream);
    let (tx, rx) = tokio::sync::mpsc::channel(LINK_QUEUE);
    if events.send(RelayEvent::Open { peer, id, tx }).await.is_err() {
        return;
    }
    let mut pump = tokio::spawn(pump_writes(wr, rx));
    loop {
        let frame = tokio::select! {
            // The loop dropped `tx` (not enrolled, revoked, or replaced). Stop reading, or the peer keeps
            // feeding `events`.
            _ = &mut pump => break,
            frame = read_frame(&mut rd) => frame,
        };
        let Ok((mailbox, data)) = frame else { break };
        let Ok(mailbox) = String::from_utf8(mailbox) else { break };
        if events.send(RelayEvent::Frame { peer, mailbox, data }).await.is_err() {
            break;
        }
    }
    let _ = events.send(RelayEvent::Closed { peer, id }).await;
}

impl ServerCore {
    /// Call-media relay (see `RELAY_PROTOCOL`). Forwards a frame to every OTHER connected client listening on the
    /// frame's mailbox. Only enrolled, non-revoked clients get a link. Everyone else's frames are ignored.
    pub(super) fn handle_relay(&mut self, ev: RelayEvent) {
        match ev {
            RelayEvent::Open { peer, id, tx } => match self.active(peer) {
                Some(_) => {
                    relay_note_peer(peer);
                    debug!("Call relay opened: {peer}");
                    self.relay_links.insert(peer, (id, tx));
                }
                // Dropping `tx` ends the writer, which closes the stream.
                _ => self.stats.rejected += 1,
            },
            RelayEvent::Closed { peer, id } => {
                if self.relay_links.get(&peer).map(|(i, _)| *i) == Some(id) {
                    self.relay_links.remove(&peer);
                    debug!("Call relay closed: {peer}");
                }
            }
            RelayEvent::Frame { peer, mailbox, data } => {
                if !self.relay_links.contains_key(&peer) {
                    return;
                }
                // Sender-interest gate, feasible form: the sender must be a registered listener on ≥1 box
                // (a link holder that never registered may not inject frames), OR this particular target
                // already sent the sender a frame recently (an established pair — the answer path of a call
                // whose sender registered nothing yet). Strict "sender interest contains this mailbox"
                // would break legit calls: the receiver registers the box the sender writes to (client
                // `call/mod.rs`), so the sender normally does NOT hold this mailbox. The per-target check
                // below applies the exemption per target; the triple-key cold budget stays either way.
                let sender_listens = self.live_interest.get(&peer).is_some_and(|boxes| !boxes.is_empty());
                let now = mono_ms();
                let budget = self.relay_budget.entry(peer).or_insert((now, 0));
                if now.saturating_sub(budget.0) > RELAY_WINDOW_MS {
                    *budget = (now, 0);
                }
                // Each frame also pays its overhead. An empty frame is refused: free empty frames filled a call's writer queue.
                if data.is_empty() {
                    self.stats.rejected += 1;
                    return;
                }
                budget.1 += data.len() + RELAY_FRAME_OVERHEAD;
                if budget.1 > RELAY_BYTES_PER_WINDOW {
                    self.stats.rejected += 1;
                    return;
                }
                let frame_cost = data.len() + RELAY_FRAME_OVERHEAD;
                let frame = encode_frame(&[], &data);
                let targets: Vec<PeerId> = self
                    .live_interest
                    .iter()
                    .filter(|(target, boxes)| **target != peer && boxes.contains(&mailbox))
                    .map(|(target, _)| *target)
                    .collect();
                for target in targets {
                    // Cold-start budget keyed by (sender, target, mailbox): until the target has sent this
                    // peer a frame, only the first few packets pass, so a client cannot flood a call it is
                    // not part of — and cannot borrow another pair's allowance to do it.
                    let mutual = self.relay_pairs.get(&(target, peer)).map_or(false, |t| now.saturating_sub(*t) <= RELAY_WINDOW_MS);
                    if !sender_listens && !mutual {
                        self.stats.rejected += 1;
                        continue;
                    }
                    let cold_bytes = {
                        let mut m = relay_triple_budget().lock().unwrap_or_else(|e| e.into_inner());
                        let b = m.entry((peer, target, mailbox.clone())).or_insert((now, 0));
                        if now.saturating_sub(b.0) > RELAY_WINDOW_MS {
                            *b = (now, 0);
                        }
                        b.1 += frame_cost;
                        b.1
                    };
                    if !mutual && cold_bytes > RELAY_COLD_BYTES_PER_WINDOW {
                        self.stats.rejected += 1;
                        continue;
                    }
                    if let Some((_, tx)) = self.relay_links.get(&target) {
                        if tx.try_send(frame.clone()).is_ok() {
                            self.stats.relayed += 1;
                            self.relay_pairs.insert((peer, target), now);
                        }
                    }
                }
            }
        }
    }

}
