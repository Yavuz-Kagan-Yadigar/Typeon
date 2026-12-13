//! Periodic maintenance: clock-jump guard, revoked peers, expiry sweeps.

use super::*;

impl ServerCore {
    /// `true` while the wall clock is more than `CLOCK_JUMP_MS` away from where the monotonic clock says it should be.
    /// After `CLOCK_JUMP_HOLD_MS` the new time is accepted as real, and a forward step moves the stored deadlines
    /// with it (`Store::shift_deadlines`). Either clock may have been the wrong one, so nothing expires because of
    /// the step itself.
    pub(super) fn clock_jumped(&mut self, now: i64, mono: u64) -> bool {
        let (wall0, mono0) = *self.clock_anchor.get_or_insert((now, mono));
        let expected = wall0 + (mono - mono0) as i64;
        if (now - expected).abs() <= CLOCK_JUMP_MS {
            self.clock_off_since = None;
            return false;
        }
        if mono - *self.clock_off_since.get_or_insert(mono) < CLOCK_JUMP_HOLD_MS {
            return true;
        }
        if now > expected {
            warn!("System clock moved {} s forward — timers shifted", (now - expected) / 1000);
            if let Err(msg) = self.store.shift_deadlines(now - expected, expected) {
                // Rolled back as a whole (see `shift_deadlines`); the anchor still moves so the sweep
                // resumes, with the old deadlines intact rather than half-shifted.
                error!("Clock-shift of deadlines failed and was rolled back: {msg}");
            }
        }
        self.clock_anchor = Some((now, mono));
        self.clock_off_since = None;
        false
    }

    /// A device revoked or blocked while connected loses its pushes and its call-relay link, not only its RPCs.
    /// Runs at once on `CoreSignal::EnrollmentsChanged` (Android) and on every 5 s tick. The tick covers revokes
    /// made from the CLI, a separate process.
    pub(super) fn drop_revoked_peers(&mut self) {
        let peers: HashSet<PeerId> = self.live_interest.keys().chain(self.relay_links.keys()).copied().collect();
        let gone: Vec<PeerId> = peers.into_iter().filter(|p| self.active(*p).is_none()).collect();
        for peer in gone {
            self.live_interest.remove(&peer);
            self.relay_links.remove(&peer);
            relay_forget_peer(peer);
        }
    }

    /// Forgets registry peers (see `relay_streams`) whose enrollment is gone/revoked, including peers that
    /// never opened a relay link this session. One DB read per registered peer, once a sweep.
    fn prune_relay_registry(&self) {
        for peer in relay_peers_snapshot() {
            if self.active(peer).is_none() {
                relay_forget_peer(peer);
            }
        }
    }

    pub(super) fn maybe_sweep(&mut self) {
        // Operator settings changed from the UI/CLI (meta): pick them up without a restart.
        self.config.blob_retention_ms = blob_retention_ms(&self.store, self.config.limits.blob_ttl_ms as i64);
        self.config.archive_idle_days = archive_idle_days(&self.store);
        self.config.disk_budget_bytes = disk_budget_bytes(&self.store);
        // Another connection (the CLI) committed since the last scan, or this is the first tick.
        let version = self.store.data_version();
        if version != self.revoke_scan_version {
            self.revoke_scan_version = version;
            self.drop_revoked_peers();
        }
        // Once per tick, not once per Ack: the recount rewrites every enrollment.
        if std::mem::take(&mut self.mail_recount_due) {
            self.store.recount_mail_bytes();
        }
        self.resend_notifies();
        let mono = mono_ms();
        // Every tick, not only every sweep. A peer that is not enrolled holds its slot for up to two sweeps
        // (60 to 120 s).
        // ponytail: not in node mode, where strangers are served on purpose (Kad, circuit relay). There the connection
        // cap is still the one flood guard.
        if !self.config.node_mode {
            let idle: Vec<PeerId> = self
                .conns
                .iter()
                .filter(|(p, c)| {
                    (mono.saturating_sub(c.connected_at.max(c.last_anon_at)) > UNENROLLED_GRACE_MS
                        || mono.saturating_sub(c.connected_at) > UNENROLLED_MAX_LIFETIME_MS)
                        && self.swarm.is_connected(p)
                })
                .map(|(p, _)| *p)
                .filter(|p| self.active(*p).is_none())
                .collect();
            for peer in idle {
                let _ = self.swarm.disconnect_peer_id(peer);
            }
        }
        if self.last_sweep.map_or(false, |t| mono - t < SWEEP_INTERVAL_MS) {
            return;
        }
        self.last_sweep = Some(mono);
        self.publish_shared();

        let swarm = &self.swarm;
        self.conns.retain(|p, c| swarm.is_connected(p) || mono - c.window_start <= RATE_WINDOW_MS);
        self.relay_budget.retain(|_, b| mono - b.0 <= RELAY_WINDOW_MS);
        self.relay_pairs.retain(|_, t| mono - *t <= RELAY_WINDOW_MS);
        self.deposit_window.retain(|_, w| mono.saturating_sub(w.0) <= DEPOSIT_WINDOW_MS);
        self.owner_deposit_window.retain(|_, w| mono.saturating_sub(w.0) <= DEPOSIT_WINDOW_MS);
        self.rebind_by_enrollment.retain(|_, w| mono.saturating_sub(w.0) <= RATE_WINDOW_MS);


        let now = now_ms();
        if self.clock_jumped(now, boot_ms()) {
            warn!("System clock jumped — TTL sweep deferred");
            return;
        }
        // Tracked above even while wrong, so the step to the right time is seen and the deadlines move with it.
        if now < SANE_WALL_FLOOR_MS {
            warn!("System clock invalid — TTL sweep skipped");
            return;
        }
        // Due scheduled items stay on the loop: they are capped (256) and their readers must be notified here.
        for item in self.store.release_scheduled(now, self.config.limits.mailbox_ttl_ms as i64) {
            // Already in the disk total since it was held (`total_stored_bytes`).
            self.stats.deposits += 1;
            let mailbox = item.mailbox_id.clone();
            self.notify_owner_of(&mailbox, item);
        }
        relay_prune_budgets(mono);
        self.prune_relay_registry();
        // The rest is unbounded DB/file work (expiry deletes, recounts, unlinks, vacuum, pruning): run it on
        // the blocking pool over a SECOND connection to the same DB (the JNI/CLI pattern; WAL + busy_timeout
        // make it safe), with a per-tick unlink budget. One maintenance run at a time.
        use std::sync::atomic::{AtomicBool, Ordering};
        static MAINT_RUNNING: AtomicBool = AtomicBool::new(false);
        if MAINT_RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let db_path = self.config.data_dir.join("typeon_server.db");
        let blob_dir = self.config.blob_dir.clone();
        // Configured retention (meta; 0 = ∞, lifts every age cap in `blobs_to_gc`).
        let blob_ttl_ms = self.config.blob_retention_ms;
        let archive_idle_days = self.config.archive_idle_days;
        tokio::task::spawn_blocking(move || {
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    MAINT_RUNNING.store(false, Ordering::SeqCst);
                }
            }
            let _reset = Reset;
            let Ok(store) = Store::open(&db_path) else {
                error!("Sweep maintenance connection could not be opened");
                return;
            };
            let slept = store.sleep_idle_enrollments(now - ENROLLMENT_IDLE_MS);
            let removed = store.sweep_expired_mail(now) + slept;
            let archived = store.sweep_expired_archive(now);
            // Idle enrollments' archives go after `archive_idle_days` (0 = never), but only once the
            // operator confirmed deletion at this exact value; a changed-unconfirmed value skips.
            if archive_idle_days > 0 && crate::archive_idle_confirmed(&store) {
                // Saturating: an absurd operator value must not overflow into the past/future.
                let purged = store.purge_idle_archive(now.saturating_sub(archive_idle_days.saturating_mul(DAY_MS)));
                if purged > 0 {
                    info!("Sweep deleted {purged} archive records of idle enrollments ({archive_idle_days}d)");
                }
            }
            if archived > 0 {
                info!("Sweep deleted {archived} archive records (13 months)");
            }
            if removed > 0 {
                info!("Sweep deleted {removed} delivery items");
                store.recount_mail_bytes();
            }
            // Per-tick budget: at most this many unlinks per sweep; the rest waits for the next one.
            let mut unlinked = 0usize;
            for blob_id in store.blobs_to_gc(now, blob_ttl_ms) {
                if unlinked >= 64 {
                    break;
                }
                unlinked += 1;
                match std::fs::remove_file(blob_dir.join(format!("{}.enc", sanitize_id(&blob_id)))) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                        warn!("Blob file could not be deleted: {err}");
                    }
                    _ => store.blob_forget(&blob_id),
                }
            }
            store.recount_blob_bytes();
            // Enrollments idle this long own nothing any more in the normal case (the archive TTL is the longest).
            store.prune_dead_rows(now - store::ARCHIVE_TTL_MS);
            store.incremental_vacuum();
        });
    }
}
