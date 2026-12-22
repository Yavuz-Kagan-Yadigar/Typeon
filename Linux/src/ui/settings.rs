//! Settings — the desktop form of `SettingsFragment`.
//! Three pages: Network, Appearance and Security. Security holds this device's
//! identity, the profile, the local vault and the account actions. The vault
//! passphrase change and the recovery-file export are the two actions specific
//! to this being a desktop; both act on *this* device's keys.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use gtk::gio;
use gtk::glib;
use zeroize::Zeroizing;

use crate::app::{self, App};
use crate::core;
use crate::i18n;
use crate::i18n::t;
use crate::secrets;
use crate::ui::{dialogs, onboarding};
use crate::util;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// Settings the core takes live, applied off the GTK thread (see `network_page`).
static APPLY_ORDER: Mutex<()> = Mutex::new(());
static NODE_MODE_WANTED: AtomicBool = AtomicBool::new(false);
static STORAGE_LIMIT_WANTED: AtomicU64 = AtomicU64::new(0);

pub fn present(app: &Rc<App>) {
    present_page(app, None);
}

/// Opens Settings on a specific page. Used by `TYPEON_UI_TEST=settings-<page>`
/// to look at a page without having to click through to it.
pub fn present_page(app: &Rc<App>, page: Option<&str>) {
    let Some(window) = app.window() else { return };

    // One Settings window: a server add/remove re-presents the page, so
    // close the previous one instead of stacking another.
    thread_local! {
        static CURRENT: RefCell<Option<adw::PreferencesWindow>> = const { RefCell::new(None) };
    }
    if let Some(previous) = CURRENT.with(|c| c.borrow_mut().take()) {
        previous.close();
    }

    let preferences = adw::PreferencesWindow::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .search_enabled(false)
        .default_width(600)
        .default_height(760)
        .build();

    preferences.add(&network_page(app));
    preferences.add(&appearance_page(app));
    preferences.add(&accessibility_page(app));
    preferences.add(&security_page(app));
    if let Some(page) = page {
        preferences.set_visible_page_name(page);
    }
    preferences.present();
    CURRENT.with(|c| *c.borrow_mut() = Some(preferences));
}

fn network_page(app: &Rc<App>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(t("Network"))
        .name("network")
        .icon_name("network-wireless-symbolic")
        .build();

    let connectivity = adw::PreferencesGroup::builder()
        .title(t("Connectivity"))
        .build();

    let tor = adw::SwitchRow::builder()
        .title(t("Route through Tor"))
        .subtitle(t(
            "Publishes a persistent .onion address so people can reach you from behind CGNAT. \
             Takes effect the next time Typeon starts — a live swarm cannot gain a transport.",
        ))
        .active(app.prefs.borrow().tor_enabled)
        .build();
    {
        let app = app.clone();
        // Set while the switch is put back after a cancelled "off".
        let reverting = Rc::new(std::cell::Cell::new(false));
        tor.connect_active_notify(move |row| {
            if reverting.replace(false) {
                return;
            }
            let save = {
                let app = app.clone();
                move |enabled: bool| {
                    let mut prefs = app.prefs.borrow_mut();
                    prefs.tor_enabled = enabled;
                    prefs.save();
                    drop(prefs);
                    // The notice is a toast. The transport is only set up when
                    // the network starts, so the change lands at the next launch.
                    // Tor is the only transport: with it off, no network starts.
                    app.toast(if enabled {
                        t("Tor setting applies after a restart.")
                    } else {
                        t("Tor setting applies after a restart. With Tor off the network will not start.")
                    });
                }
            };
            if row.is_active() {
                save(true);
                return;
            }
            // Off cuts this device off the network: ask first.
            let parent = row
                .root()
                .and_downcast::<gtk::Window>()
                .or_else(|| app.window().map(|window| window.upcast()));
            let dialog = adw::MessageDialog::new(
                parent.as_ref(),
                Some(t("Turn Tor off?")),
                Some(
                    t("Tor is Typeon's only transport. With it off the network does not start after \
                     the next restart: nothing is sent or received until you turn it back on."),
                ),
            );
            dialog.add_response("cancel", t("Cancel"));
            dialog.add_response("off", t("Turn off"));
            dialog.set_default_response(Some("cancel"));
            dialog.set_close_response("cancel");
            dialog.set_response_appearance("off", adw::ResponseAppearance::Destructive);
            let (row, reverting) = (row.clone(), reverting.clone());
            dialog.connect_response(None, move |_, response| {
                if response == "off" {
                    save(false);
                } else {
                    reverting.set(true);
                    row.set_active(true);
                }
            });
            dialog.present();
        });
    }
    connectivity.add(&tor);

    #[cfg(windows)]
    {
        let autostart = adw::SwitchRow::builder()
            .title(t("Start with Windows"))
            .subtitle(t(
                "Starts hidden in the tray when you sign in, so messages keep arriving.",
            ))
            .active(crate::win::autostart_enabled())
            .build();
        let app = app.clone();
        let reverting = Rc::new(Cell::new(false));
        autostart.connect_active_notify(move |row| {
            if reverting.replace(false) {
                return;
            }
            if let Err(error) = crate::win::set_autostart(row.is_active()) {
                app.toast(&tf!("Could not change autostart: {}", error));
                reverting.set(true);
                row.set_active(!row.is_active());
            }
        });
        connectivity.add(&autostart);
    }

    // Closing the window hides it (tray on Windows, background on Linux)
    // instead of quitting; the close gate lives in `ui/window.rs`.
    let minimize = adw::SwitchRow::builder()
        .title(t("Minimise to tray"))
        .subtitle(t("Closing the window hides it and messages keep arriving. Turn this off and closing quits Typeon."))
        .active(app.prefs.borrow().minimize_to_tray)
        .build();
    {
        let app = app.clone();
        minimize.connect_active_notify(move |row| {
            let on = row.is_active();
            {
                let mut prefs = app.prefs.borrow_mut();
                prefs.minimize_to_tray = on;
                prefs.save();
            }
            if let Some(window) = app.window() {
                window.set_hide_on_close(true);
            }
        });
    }
    connectivity.add(&minimize);

    let doctor = adw::ActionRow::builder()
        .title(t("Connection doctor"))
        .subtitle(t("What this device's network is doing right now."))
        .activatable(true)
        .build();
    {
        let app = app.clone();
        doctor.connect_activated(move |_| dialogs::connection_doctor(&app));
    }
    connectivity.add(&doctor);

    // Builds without an installer path (a plain cargo build) do not self-update; no group there.
    let updates = adw::PreferencesGroup::builder().title(t("Updates")).build();
    let self_updating = crate::update::supported();
    if self_updating {
        let beta = adw::SwitchRow::builder()
            .title(t("Beta updates"))
            .subtitle(t("Typeon updates itself once a day from GitHub releases, over Tor. On: also install beta releases."))
            .active(p2p_messenger::update::beta_enabled(&crate::update::dir()))
            .build();
        let app_beta = app.clone();
        let beta_reverting = Rc::new(Cell::new(false));
        beta.connect_active_notify(move |row| {
            if beta_reverting.replace(false) {
                return;
            }
            match p2p_messenger::update::set_beta(&crate::update::dir(), row.is_active()) {
                Ok(()) => crate::update::tick(&app_beta),
                Err(error) => {
                    app_beta.toast(&tf!("Could not change the update channel: {}", error));
                    beta_reverting.set(true);
                    row.set_active(!row.is_active());
                }
            }
        });
        updates.add(&beta);
        let status = adw::ActionRow::builder()
            .title(t("Update status"))
            .use_markup(false)
            .subtitle(crate::update::status_text())
            .build();
        let last = adw::ActionRow::builder()
            .title(crate::update::last_check_text())
            .use_markup(false)
            .build();
        let spinner = gtk::Spinner::builder()
            .valign(gtk::Align::Center)
            .spinning(crate::update::busy())
            .build();
        let check = gtk::Button::builder()
            .label(t("Check now"))
            .valign(gtk::Align::Center)
            .build();
        check.set_sensitive(!crate::update::busy());
        let refresh = {
            let (status, last, spinner, check) = (
                status.downgrade(),
                last.downgrade(),
                spinner.downgrade(),
                check.downgrade(),
            );
            move || -> bool {
                let (Some(status), Some(last), Some(spinner), Some(check)) = (
                    status.upgrade(),
                    last.upgrade(),
                    spinner.upgrade(),
                    check.upgrade(),
                ) else {
                    return false;
                };
                let busy = crate::update::busy();
                status.set_subtitle(&crate::update::status_text());
                last.set_title(&crate::update::last_check_text());
                spinner.set_spinning(busy);
                check.set_sensitive(!busy);
                true
            }
        };
        let tick_refresh = refresh.clone();
        glib::timeout_add_local(std::time::Duration::from_millis(500), move || {
            if tick_refresh() {
                glib::ControlFlow::Continue
            } else {
                glib::ControlFlow::Break
            }
        });
        let app = app.clone();
        check.connect_clicked(move |_| {
            let _ = std::fs::remove_file(crate::update::dir().join("last-check"));
            crate::update::tick(&app);
            refresh();
        });
        status.add_suffix(&spinner);
        status.add_suffix(&check);
        updates.add(&status);
        updates.add(&last);
    }

    let node = adw::SwitchRow::builder()
        .title(t("Node mode"))
        .subtitle(t(
            "Archive this device's traffic locally and relay for others. Without it, nothing is \
             kept on disk and history has to be fetched from a peer.",
        ))
        .active(app.prefs.borrow().node_mode)
        .build();
    {
        let app = app.clone();
        node.connect_active_notify(move |row| {
            let enabled = row.is_active();
            let mut prefs = app.prefs.borrow_mut();
            prefs.node_mode = enabled;
            prefs.save();
            drop(prefs);
            // Unlike Tor this one is live — the core takes it immediately.
            // Each thread applies the newest value under one lock, so quick
            // toggles cannot leave the core opposite to the saved setting.
            NODE_MODE_WANTED.store(enabled, Ordering::SeqCst);
            std::thread::spawn(|| {
                let _order = APPLY_ORDER.lock();
                core::set_node_mode(NODE_MODE_WANTED.load(Ordering::SeqCst));
            });
        });
    }
    connectivity.add(&node);

    // LAN-only: stored in the core database, read off the GTK thread; the switch is wired once it shows the stored value.
    let lan = adw::SwitchRow::builder()
        .title(t("LAN only"))
        .subtitle(t("LAN mode shows your IP address to everyone on the local network and only reaches contacts on the same network. Servers and Tor are off. Typeon restarts when you change it."))
        .sensitive(false)
        .build();
    {
        let (app, lan_weak) = (app.clone(), lan.downgrade());
        app::run_in_background(core::is_lan_only_mode, move |on| {
            let Some(lan) = lan_weak.upgrade() else {
                return;
            };
            lan.set_active(on);
            lan.set_sensitive(true);
            lan.connect_active_notify(move |row| {
                let (app, on) = (app.clone(), row.is_active());
                app::run_in_background(
                    move || core::set_lan_only_mode(on),
                    move |stored| {
                        if stored {
                            crate::RESTART.store(true, std::sync::atomic::Ordering::SeqCst);
                            app.application.quit();
                        } else {
                            app.toast(t("Could not change the setting."));
                        }
                    },
                );
            });
        });
    }
    connectivity.add(&lan);
    page.add(&connectivity);
    if self_updating {
        page.add(&updates);
    }
    page.add(&tor_bridges_group(app));

    let storage = adw::PreferencesGroup::builder()
        .title(t("Storage"))
        .description(t(
            "Only enforced in node mode. Lowering the limit deletes the oldest files at once.",
        ))
        .build();

    let limit_mb = (app.prefs.borrow().history_storage_limit_bytes / (1024 * 1024)) as f64;
    let limit = adw::SpinRow::with_range(100.0, 32768.0, 100.0);
    limit.set_title(t("History and attachment limit (MB)"));
    limit.set_value(limit_mb);
    {
        let app = app.clone();
        let latest = Rc::new(std::cell::Cell::new(0u32));
        limit.connect_value_notify(move |row| {
            let bytes = (row.value() as u64) * 1024 * 1024;
            let mut prefs = app.prefs.borrow_mut();
            prefs.history_storage_limit_bytes = bytes;
            prefs.save();
            drop(prefs);
            // Debounce: a held spin button emits many steps, and each core call
            // can delete files. Only the value the user settled on is applied.
            let ticket = latest.get().wrapping_add(1);
            latest.set(ticket);
            let latest = latest.clone();
            glib::timeout_add_local_once(std::time::Duration::from_millis(600), move || {
                if latest.get() == ticket {
                    STORAGE_LIMIT_WANTED.store(bytes, Ordering::SeqCst);
                    std::thread::spawn(|| {
                        let _order = APPLY_ORDER.lock();
                        core::set_history_storage_limit_bytes(
                            STORAGE_LIMIT_WANTED.load(Ordering::SeqCst),
                        );
                    });
                }
            });
        });
    }
    storage.add(&limit);
    let manage = adw::ActionRow::builder()
        .title(t("Manage storage"))
        .subtitle(t(
            "What this device keeps, per chat; remove files or older history.",
        ))
        .activatable(true)
        .build();
    manage.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    {
        let app = app.clone();
        manage.connect_activated(move |_| dialogs::storage(&app));
    }
    storage.add(&manage);
    page.add(&storage);

    let relays = adw::PreferencesGroup::builder()
        .title(t("Relays"))
        .description(t(
            "A Circuit Relay v2 address you run or trust. This is the one reliable way for two \
             people on different networks to pair when they share no relay history.",
        ))
        .build();

    let relay_row = adw::EntryRow::builder()
        .title("/ip4/…/tcp/4001/p2p/12D3Koo…")
        .show_apply_button(true)
        .build();
    {
        let app = app.clone();
        relay_row.connect_apply(move |row| {
            let address = row.text().to_string();
            if address.trim().is_empty() {
                return;
            }
            let (app, row) = (app.clone(), row.clone());
            let address = address.trim().to_string();
            app::run_in_background(
                move || core::add_known_relay_address(&address),
                move |result| match result {
                    Ok(()) => {
                        app.toast(t("Relay added."));
                        row.set_text("");
                    }
                    Err(error) => app.toast(&tf!("Rejected: {}", error)),
                },
            );
        });
    }
    relays.add(&relay_row);

    let reconnect = adw::ActionRow::builder()
        .title(t("Reconnect now"))
        .subtitle(t(
            "Retries every known device immediately, ignoring the backoff.",
        ))
        .build();
    let reconnect_button = gtk::Button::builder()
        .label(t("Reconnect"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        reconnect_button.connect_clicked(move |_| {
            crate::app::network_changed(true);
            app.toast(t("Reconnecting."));
        });
    }
    reconnect.add_suffix(&reconnect_button);
    relays.add(&reconnect);
    page.add(&relays);

    page.add(&servers_group(app));

    page
}

/// Servers (store-and-forward).
/// This is deliberately a separate group from relays. A relay stores nothing. It only builds a live circuit while BOTH sides are
/// connected. A server writes the envelope to disk while the recipient is offline, and delivers it when the recipient returns.
/// That difference is what the user sees. Merging both into one "add address" box would set the wrong expectation.
fn servers_group(app: &Rc<App>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(t("Servers"))
        .description(
            t("A server holds your messages while the other person is offline and delivers them when \
             they come back. It never sees them: they stay end-to-end encrypted and are sealed a \
             second time before being stored. Unlike a relay, a server actually stores — a relay \
             only forwards while both sides are online."),
        )
        .build();

    {
        // The server listing is a core query: fetch it off the GTK thread and
        // add the rows when it comes back.
        let app = app.clone();
        let group = group.clone();
        app::run_in_background(core::list_servers, move |entries| {
            for entry in &entries {
                group.add(&server_row(&app, entry));
            }
        });
    }

    let add_row = adw::PasswordEntryRow::builder()
        .title("typeon-server:/dns/…onion/tcp/…/p2p/…#token")
        .show_apply_button(true)
        .build();
    {
        let app = app.clone();
        add_row.connect_apply(move |row| {
            let code = row.text().to_string();
            if code.trim().is_empty() {
                return;
            }
            let (app, row) = (app.clone(), row.clone());
            let code = code.trim().to_string();
            app::run_in_background(
                move || core::add_server(&code),
                move |result| match result {
                    Ok(()) => {
                        app.toast(t("Server added. Connecting…"));
                        row.set_text("");
                        // Refresh the window so the row list is redrawn.
                        present_page(&app, Some("network"));
                    }
                    Err(error) => {
                        app.toast(&tf!("Rejected: {}", error));
                        row.set_text("");
                    }
                },
            );
        });
    }
    group.add(&add_row);

    group
}

fn server_row(app: &Rc<App>, entry: &core::ServerEntry) -> adw::ExpanderRow {
    let title = if entry.name.is_empty() {
        entry.address.clone()
    } else {
        entry.name.clone()
    };
    // Enrolment uses the join code the operator published. If it fails, the reason shows here.
    let subtitle = match (&entry.last_error, entry.connected, entry.enrolled) {
        (Some(err), _, _) if !err.is_empty() => err.clone(),
        (_, true, true) => t("Connected").to_string(),
        (_, true, false) => t("Not enrolled").to_string(),
        _ => t("Connecting…").to_string(),
    };
    let row = adw::ExpanderRow::builder()
        .title(gtk::glib::markup_escape_text(&title).as_str())
        .subtitle(gtk::glib::markup_escape_text(&subtitle).as_str())
        .build();

    let route = adw::SwitchRow::builder()
        .title(t("Route messages through this server"))
        .active(entry.route_messages)
        .build();
    {
        let app = app.clone();
        let id = entry.server_id.clone();
        let reverting = Rc::new(Cell::new(false));
        route.connect_active_notify(move |row| {
            if reverting.replace(false) {
                return;
            }
            let (app, id, on, row) = (app.clone(), id.clone(), row.is_active(), row.clone());
            let reverting = reverting.clone();
            app::run_in_background(
                move || core::set_server_routing(&id, on),
                move |result| {
                    if let Err(e) = result {
                        app.toast(&tf!("Failed: {}", e));
                        if row.is_active() == on {
                            reverting.set(true);
                            row.set_active(!on);
                        }
                    }
                },
            );
        });
    }
    row.add_row(&route);

    let history = adw::SwitchRow::builder()
        .title(t("Store history on this server"))
        .subtitle(t(
            "Lets a new device load your old messages. Unlike live messages this backup is not \
             forward-secret: whoever gets the archive key can read everything uploaded so far.",
        ))
        .active(entry.store_history)
        .build();
    {
        let app = app.clone();
        let id = entry.server_id.clone();
        let reverting = Rc::new(Cell::new(false));
        history.connect_active_notify(move |row| {
            if reverting.replace(false) {
                return;
            }
            let (app, id, on, row) = (app.clone(), id.clone(), row.is_active(), row.clone());
            let reverting = reverting.clone();
            let data_dir = app.data_dir.clone();
            app::run_in_background(
                move || {
                    if on {
                        // The archive root key is generated ONLY here — see
                        // `secrets::ensure_archive_key`. Generating it at first launch
                        // would mean a device that had not yet heard from its sibling
                        // uploads an archive the others cannot read.
                        let ark = crate::secrets::ensure_archive_key(&data_dir)
                            .map_err(|e| tf!("Could not prepare the archive key: {}", e))?;
                        core::set_archive_root_key(&ark);
                    }
                    core::set_server_history(&id, on).map_err(|e| tf!("Failed: {}", e))
                },
                move |result| {
                    if let Err(e) = result {
                        app.toast(&e);
                        if row.is_active() == on {
                            reverting.set(true);
                            row.set_active(!on);
                        }
                    }
                },
            );
        });
    }
    row.add_row(&history);

    // For a device set up from scratch: the scroll-up flow assumes the
    // conversation is already on screen, but here there are no messages yet
    // and nothing to scroll.
    let restore = adw::ActionRow::builder()
        .title(t("Load my history from this server"))
        .subtitle(t(
            "Needed after restoring from a recovery file or linking this device.",
        ))
        .build();
    let restore_button = gtk::Button::builder()
        .label(t("Load"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        restore_button.connect_clicked(move |_| {
            let app = app.clone();
            app::run_in_background(core::restore_server_history, move |result| match result {
                Ok(n) => app.toast(&tf!("Loading history. Conversations: {}", n)),
                Err(e) => app.toast(&tf!("Failed: {}", e)),
            });
        });
    }
    restore.add_suffix(&restore_button);
    row.add_row(&restore);

    let remove = adw::ActionRow::builder()
        .title(t("Remove this server"))
        .build();
    let remove_button = gtk::Button::builder()
        .label(t("Remove"))
        .valign(gtk::Align::Center)
        .css_classes(vec!["destructive-action".to_string()])
        .build();
    {
        let app = app.clone();
        let id = entry.server_id.clone();
        remove_button.connect_clicked(move |_| {
            let (app_done, id) = (app.clone(), id.clone());
            dialogs::confirm(
                &app,
                t("Remove this server?"),
                t("Store-and-forward through it stops on this device. Using it again needs a new \
                 join code from the server."),
                t("Remove"),
                true,
                move || {
                    let (app, id) = (app_done.clone(), id.clone());
                    app::run_in_background(
                        move || core::remove_server(&id),
                        move |result| match result {
                            Ok(()) => {
                                app.toast(t("Server removed."));
                                present_page(&app, Some("network"));
                            }
                            Err(e) => app.toast(&tf!("Failed: {}", e)),
                        },
                    );
                },
            );
        });
    }
    remove.add_suffix(&remove_button);
    row.add_row(&remove);

    row
}

/// Which colour preference a row edits. An enum rather than a pair of
/// closures per row: the three rows are otherwise identical, and this keeps
/// "read it" and "write it" next to each other where they cannot drift.
#[derive(Clone, Copy)]
enum ColorSlot {
    Accent,
    Background,
    Foreground,
}

impl ColorSlot {
    fn set(self, prefs: &mut crate::prefs::Prefs, value: Option<String>) {
        match self {
            ColorSlot::Accent => prefs.accent_color = value,
            ColorSlot::Background => prefs.background_color = value,
            ColorSlot::Foreground => prefs.foreground_color = value,
        }
    }
}

#[derive(Clone, Copy)]
enum ScaleSlot {
    Text,
    Ui,
}

impl ScaleSlot {
    fn get(self, prefs: &crate::prefs::Prefs) -> f64 {
        match self {
            ScaleSlot::Text => prefs.text_scale,
            ScaleSlot::Ui => prefs.ui_scale,
        }
    }

    fn set(self, prefs: &mut crate::prefs::Prefs, value: f64) {
        match self {
            ScaleSlot::Text => prefs.text_scale = value,
            ScaleSlot::Ui => prefs.ui_scale = value,
        }
    }

    fn bounds(self) -> (f64, f64) {
        match self {
            ScaleSlot::Text => (crate::prefs::TEXT_SCALE_MIN, crate::prefs::TEXT_SCALE_MAX),
            ScaleSlot::Ui => (crate::prefs::UI_SCALE_MIN, crate::prefs::UI_SCALE_MAX),
        }
    }
}

/// Built-in font choices — generic CSS families resolve on any desktop via
/// fontconfig, so nothing has to be bundled.
fn built_in_fonts() -> [(&'static str, Option<&'static str>); 5] {
    [
        (t("System default"), None),
        (t("Sans"), Some("sans-serif")),
        (t("Serif"), Some("serif")),
        (t("Monospace"), Some("monospace")),
        ("Cantarell", Some("Cantarell")),
    ]
}

thread_local!(static REBUILDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// Tor connection mode: Direct, Snowflake or pasted obfs4 bridges. Read at network start only, so a change
/// applies after a restart (same as the Tor switch). A mode whose PT binary is not shipped cannot be picked.
fn tor_bridges_group(app: &Rc<App>) -> adw::PreferencesGroup {
    // The bridges are a fallback (core `tor::watch_bridge_fallback`): Direct first, a bridge after a minute without Tor.
    // The core calls take the shared core lock (a poll round can hold it for
    // seconds): `describe` runs on a worker, never on the GTK thread.
    let describe = || {
        let base = t("Bridges are a fallback and always ready: Typeon tries Direct first and uses a bridge only when Tor is blocked.");
        let now = if !core::tor_transport_available() {
            t("Not available in this build")
        } else if core::tor_bridge_in_use() {
            t("Now: using a bridge.")
        } else {
            t("Now: Direct.")
        };
        format!("{base} {now}")
    };
    let group = adw::PreferencesGroup::builder()
        .title(t("Tor bridges"))
        .build();
    {
        let weak = group.downgrade();
        crate::app::run_in_background(
            describe,
            move |text| {
                if let Some(group) = weak.upgrade() {
                    group.set_description(Some(&text));
                }
            },
        );
    }
    // Live "Now:" while the group is on screen: the refresh starts on map and stops once it is unmapped or gone.
    group.connect_map(move |group| {
        let weak = group.downgrade();
        let busy = std::rc::Rc::new(std::cell::Cell::new(false));
        glib::timeout_add_seconds_local(2, move || {
            let Some(group) = weak.upgrade().filter(|g| g.is_mapped()) else {
                return glib::ControlFlow::Break;
            };
            if !busy.replace(true) {
                let (weak, busy2) = ((group.downgrade()), busy.clone());
                crate::app::run_in_background(
                    || {
                        let base = t("Bridges are a fallback and always ready: Typeon tries Direct first and uses a bridge only when Tor is blocked.");
                        let now = if !core::tor_transport_available() {
                            t("Not available in this build")
                        } else if core::tor_bridge_in_use() {
                            t("Now: using a bridge.")
                        } else {
                            t("Now: Direct.")
                        };
                        format!("{base} {now}")
                    },
                    move |text| {
                        busy2.set(false);
                        if let Some(group) = weak.upgrade() {
                            group.set_description(Some(&text));
                        }
                    },
                );
            }
            glib::ControlFlow::Continue
        });
    });

    let hint = gtk::Label::builder()
        .label(t("One bridge per line. A box left empty uses Tor's built-in bridges. Get your own at <a href=\"https://bridges.torproject.org/options\">bridges.torproject.org</a>."))
        .use_markup(true)
        .wrap(true)
        .xalign(0.0)
        .build();
    hint.add_css_class("dim-label");
    let editor = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(6)
        .margin_top(12)
        .build();
    editor.append(&hint);
    let bridge_box = |title: &str, stored: &str| {
        let label = gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .margin_top(6)
            .build();
        let buffer = gtk::TextBuffer::new(None);
        buffer.set_text(stored);
        let text = gtk::TextView::builder()
            .buffer(&buffer)
            .monospace(true)
            .wrap_mode(gtk::WrapMode::WordChar)
            .top_margin(6)
            .bottom_margin(6)
            .left_margin(6)
            .right_margin(6)
            .build();
        let scroll = gtk::ScrolledWindow::builder()
            .child(&text)
            .min_content_height(90)
            .build();
        scroll.add_css_class("card");
        // Clips the white text area to the rounded corners.
        scroll.set_overflow(gtk::Overflow::Hidden);
        editor.append(&label);
        editor.append(&scroll);
        buffer
    };
    let (snowflake, obfs4) = {
        let prefs = app.prefs.borrow();
        (
            bridge_box(t("Snowflake bridges"), &prefs.tor_snowflake_bridges),
            bridge_box(t("obfs4 bridges"), &prefs.tor_bridges),
        )
    };
    let error = gtk::Label::builder()
        .xalign(0.0)
        .wrap(true)
        .visible(false)
        .build();
    error.add_css_class("error");
    let save = gtk::Button::builder()
        .label(t("Save bridges"))
        .halign(gtk::Align::End)
        .build();
    save.add_css_class("suggested-action");
    editor.append(&error);
    editor.append(&save);
    group.add(&editor);

    // Off: Direct first, a bridge only once Direct is blocked. On: the network never sees a Direct Tor attempt.
    let always = adw::SwitchRow::builder()
        .title(t("Always use the bridge"))
        .subtitle(t("Never try Direct first. Use this where using Tor itself is risky. Uses more battery and data."))
        .active(app.prefs.borrow().tor_always_bridge)
        .build();
    {
        let app = app.clone();
        always.connect_active_notify(move |row| {
            let mut prefs = app.prefs.borrow_mut();
            if prefs.tor_always_bridge == row.is_active() {
                return;
            }
            prefs.tor_always_bridge = row.is_active();
            prefs.save();
            drop(prefs);
            app.toast(t("Tor connection applies after a restart."));
        });
    }
    group.add(&always);

    let app = app.clone();
    save.connect_clicked(move |save_button| {
        let read = |buffer: &gtk::TextBuffer| {
            buffer
                .text(&buffer.start_iter(), &buffer.end_iter(), false)
                .trim()
                .to_string()
        };
        let (snowflake, obfs4) = (read(&snowflake), read(&obfs4));
        let (app, error) = (app.clone(), error.clone());
        let save_button = save_button.clone();
        save_button.set_sensitive(false);
        // Validation takes the core lock: on a worker, prefs applied on return.
        crate::app::run_in_background(
            move || -> Result<(String, String), String> {
                for (name, lines, transport) in [
                    ("Snowflake", &snowflake, "snowflake"),
                    ("obfs4", &obfs4, "obfs4"),
                ] {
                    core::validate_bridge_lines(lines, transport)
                        .map_err(|e| format!("{name}: {e}"))?;
                }
                Ok((snowflake, obfs4))
            },
            move |result| {
                save_button.set_sensitive(true);
                match result {
                    Err(e) => {
                        error.set_label(&tf!("Invalid bridge: {}", e));
                        error.set_visible(true);
                    }
                    Ok((snowflake, obfs4)) => {
                        error.set_visible(false);
                        let mut prefs = app.prefs.borrow_mut();
                        if prefs.tor_snowflake_bridges == snowflake && prefs.tor_bridges == obfs4 {
                            return;
                        }
                        prefs.tor_snowflake_bridges = snowflake;
                        prefs.tor_bridges = obfs4;
                        prefs.save();
                        drop(prefs);
                        app.toast(t("Tor connection applies after a restart."));
                    }
                }
            },
        );
    });
    group
}

/// Rebuild the font selector model (built-in fonts + custom fonts +
/// "Import a font" at the top).
fn rebuild_font_model(app: &Rc<App>, active_id: Option<&str>, font_row: &adw::ComboRow) {
    // `set_model` / `set_selected` fire `selected-notify`. Called from inside
    // that handler, it would re-enter with index 0 ("Load a custom font…")
    // and open the file dialog before the font had been applied.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            REBUILDING.with(|r| r.set(false));
        }
    }
    REBUILDING.with(|r| r.set(true));
    let _reset = Reset;
    let custom_fonts = app.list_custom_fonts();

    // Build labels: [0]="Load a custom font …", [1..]=built-in fonts,
    // [built-in+1..]=custom fonts.
    let mut labels: Vec<String> = vec![t("Load a custom font…").to_string()];
    labels.extend(built_in_fonts().iter().map(|(l, _)| l.to_string()));
    labels.extend(custom_fonts.iter().map(|f| f.display_name.clone()));

    font_row.set_model(Some(&gtk::StringList::new(
        &labels.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
    )));

    // Determine which index is currently active.
    let active_idx = if let Some(aid) = active_id {
        if let Some(pos) = custom_fonts.iter().position(|f| f.id == aid) {
            // Built-in fonts count + 1 for "Load…", then the custom font index.
            Some(built_in_fonts().len() + 1 + pos)
        } else {
            None
        }
    } else {
        // Check if a built-in font is active.
        let current_family = &app.prefs.borrow().font_family;
        built_in_fonts()
            .iter()
            .position(|(_, value)| value.map(|s| s.to_string()) == *current_family)
            .map(|i| i + 1) // +1 for "Load…" option
    };

    font_row.set_selected(active_idx.unwrap_or(0) as u32);
}

fn accessibility_page(app: &Rc<App>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(t("Accessibility"))
        .name("accessibility")
        .icon_name("preferences-desktop-accessibility-symbolic")
        .build();
    let accessibility = adw::PreferencesGroup::new();
    for (title, get, set) in [
        (
            t("Disable animations"),
            (|p: &crate::prefs::Prefs| p.disable_animations) as fn(&crate::prefs::Prefs) -> bool,
            (|p: &mut crate::prefs::Prefs, v| p.disable_animations = v)
                as fn(&mut crate::prefs::Prefs, bool),
        ),
        (
            t("High contrast"),
            |p| p.high_contrast,
            |p, v| p.high_contrast = v,
        ),
    ] {
        let row = adw::SwitchRow::builder()
            .title(title)
            .active(get(&app.prefs.borrow()))
            .build();
        let app = app.clone();
        row.connect_active_notify(move |row| {
            {
                let mut prefs = app.prefs.borrow_mut();
                set(&mut prefs, row.is_active());
                prefs.save();
            }
            apply_theme(&app);
        });
        accessibility.add(&row);
    }
    page.add(&accessibility);
    page.add(&crate::ui::transcribe::settings_group(app));
    page
}

fn appearance_page(app: &Rc<App>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(t("Appearance"))
        .name("appearance")
        .icon_name("applications-graphics-symbolic")
        .build();

    // --- language ---
    let language_group = adw::PreferencesGroup::new();
    let language = adw::ComboRow::builder()
        .title(i18n::t("Language"))
        .subtitle(i18n::t("Restart Typeon to apply."))
        .build();
    let mut names = vec![i18n::t("Follow system")];
    names.extend(i18n::LANGUAGES.iter().map(|(_, name)| *name));
    language.add_prefix(&gtk::Image::from_icon_name(
        "preferences-desktop-locale-symbolic",
    ));
    language.set_model(Some(&gtk::StringList::new(&names)));
    let chosen = app.prefs.borrow().language.clone();
    let index = i18n::LANGUAGES
        .iter()
        .position(|(code, _)| Some(*code) == chosen.as_deref());
    language.set_selected(index.map_or(0, |i| i as u32 + 1));
    {
        let app = app.clone();
        language.connect_selected_notify(move |row| {
            let choice = (row.selected() as usize)
                .checked_sub(1)
                .and_then(|i| i18n::LANGUAGES.get(i));
            let mut prefs = app.prefs.borrow_mut();
            prefs.language = choice.map(|(code, _)| code.to_string());
            prefs.save();
        });
    }
    language_group.add(&language);
    page.add(&language_group);

    // --- colour scheme ---
    let scheme_group = adw::PreferencesGroup::builder().title(t("Theme")).build();
    let theme = adw::ComboRow::builder().title(t("Colour scheme")).build();
    theme.set_model(Some(&gtk::StringList::new(&[
        i18n::t("Follow system"),
        t("Light"),
        t("Dark"),
    ])));
    theme.set_selected(match app.prefs.borrow().dark_mode {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    });
    {
        let app = app.clone();
        theme.connect_selected_notify(move |row| {
            let choice = match row.selected() {
                1 => Some(false),
                2 => Some(true),
                _ => None,
            };
            {
                let mut prefs = app.prefs.borrow_mut();
                prefs.dark_mode = choice;
                prefs.save();
            }
            apply_theme(&app);
        });
    }
    scheme_group.add(&theme);
    page.add(&scheme_group);

    // --- colours ---
    let colours = adw::PreferencesGroup::builder()
        .title(t("Colours"))
        .description(
            t("The accent seeds a full Material 3 tonal palette — surfaces, containers and states are all derived from it. Background and text override the two roles that palette would otherwise pick for you."),
        )
        .build();
    colours.add(&color_row(
        app,
        ColorSlot::Accent,
        t("Accent"),
        t("Seeds the whole palette."),
    ));
    colours.add(&color_row(
        app,
        ColorSlot::Background,
        t("Background"),
        t("Window surface. Cards and popovers are stepped off it."),
    ));
    colours.add(&color_row(
        app,
        ColorSlot::Foreground,
        t("Text"),
        t("Foreground colour on those surfaces."),
    ));
    page.add(&colours);

    // --- sizes ---
    let sizes = adw::PreferencesGroup::builder()
        .title(t("Size"))
        .description(
            t("Text scales the font only. Interface scales everything — spacing and controls as well — through the toolkit's own density setting, so it stacks on top."),
        )
        .build();
    sizes.add(&scale_row(app, ScaleSlot::Text, t("Text size")));
    sizes.add(&scale_row(app, ScaleSlot::Ui, t("Interface size")));
    page.add(&sizes);

    // --- font ---
    let typography = adw::PreferencesGroup::builder()
        .title(t("Typography"))
        .build();
    let font = adw::ComboRow::builder().title(t("Font")).build();

    rebuild_font_model(&app, app.active_custom_font_id().as_deref(), &font);

    {
        let app = app.clone();
        font.connect_selected_notify(move |row| {
            if REBUILDING.with(|r| r.get()) {
                return;
            }
            // `row` itself, not a captured clone: a self-capture would be a
            // reference cycle that leaks the row.
            let font_for_closure = row;
            let idx = row.selected() as usize;
            if idx == 0 {
                // "Load a custom font…" — open file picker.
                pick_font(&app, font_for_closure);
            } else if idx <= built_in_fonts().len() {
                // Built-in font selected (idx 1..=5 → index 0..4).
                let choice = built_in_fonts()
                    .get(idx - 1)
                    .and_then(|(_, value)| value.map(str::to_string));
                {
                    let mut prefs = app.prefs.borrow_mut();
                    prefs.font_family = choice;
                    prefs.active_custom_font_id = None;
                    prefs.save();
                }
                // No model rebuild here: the choices did not change, and replacing
                // the model while the drop-down is still handling this very
                // selection hangs GTK's list view (the window stops responding).
                apply_theme(&app);
            } else {
                // Custom font selected (idx > BUILT_IN_FONTS.len(); index 0 is "Load…").
                let custom_fonts = app.list_custom_fonts();
                let custom_idx = idx - 1 - built_in_fonts().len();
                if let Some(cf) = custom_fonts.get(custom_idx) {
                    app.set_active_custom_font(Some(&cf.id));
                    apply_theme(&app);
                }
            }
        });
    }

    // "Load…" button next to the font selector.
    let load_button = gtk::Button::builder()
        .label(t("Load…"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        let font_for_button = font.downgrade();
        load_button.connect_clicked(move |_| {
            if let Some(font) = font_for_button.upgrade() {
                pick_font(&app, &font);
            }
        });
    }
    font.add_suffix(&load_button);

    typography.add(&font);
    page.add(&typography);

    // --- wallpaper ---
    let wallpaper_group = adw::PreferencesGroup::builder()
        .title(t("Chat wallpaper"))
        .description(t("Drawn behind the message bubbles."))
        .build();
    let wallpaper = adw::ActionRow::builder()
        .title(t("Background image"))
        .use_markup(false)
        .subtitle(
            app.prefs
                .borrow()
                .chat_wallpaper
                .clone()
                .unwrap_or_else(|| t("None").to_string())
                .as_str(),
        )
        .build();
    let choose_wallpaper = gtk::Button::builder()
        .label(t("Choose…"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        // Weak: the button is a suffix of this row.
        let wallpaper = wallpaper.downgrade();
        choose_wallpaper.connect_clicked(move |_| {
            if let Some(wallpaper) = wallpaper.upgrade() {
                pick_wallpaper(&app, &wallpaper);
            }
        });
    }
    wallpaper.add_suffix(&choose_wallpaper);
    let clear_wallpaper = gtk::Button::builder()
        .icon_name("edit-undo-symbolic")
        .tooltip_text(t("Remove"))
        .valign(gtk::Align::Center)
        .build();
    clear_wallpaper.add_css_class("flat");
    {
        let app = app.clone();
        let wallpaper = wallpaper.downgrade();
        clear_wallpaper.connect_clicked(move |_| {
            {
                let mut prefs = app.prefs.borrow_mut();
                prefs.chat_wallpaper = None;
                prefs.save();
            }
            if let Some(wallpaper) = wallpaper.upgrade() {
                wallpaper.set_subtitle(t("None"));
            }
            apply_theme(&app);
        });
    }
    wallpaper.add_suffix(&clear_wallpaper);
    wallpaper_group.add(&wallpaper);
    page.add(&wallpaper_group);

    page
}

fn pick_wallpaper(app: &Rc<App>, row: &adw::ActionRow) {
    let Some(window) = app.window() else { return };
    let dialog = gtk::FileDialog::builder()
        .modal(false)
        .title(t("Choose a chat wallpaper"))
        .build();
    let app = app.clone();
    let row = row.clone();
    dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        let path = path.to_string_lossy().to_string();
        {
            let mut prefs = app.prefs.borrow_mut();
            prefs.chat_wallpaper = Some(path.clone());
            prefs.save();
        }
        row.set_subtitle(&path);
        apply_theme(&app);
    });
}

/// Open a file picker for `.ttf`/`.otf` font files.
fn pick_font(app: &Rc<App>, font_row: &adw::ComboRow) {
    let Some(window) = app.window() else { return };
    let dialog = gtk::FileDialog::builder()
        .modal(false)
        .title(t("Choose a font file"))
        .build();

    let app = app.clone();
    let font_row = font_row.clone();
    dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        let path = path.to_string_lossy().to_string();

        // Get the display name from the file stem.
        let display_name = std::path::Path::new(&path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Custom")
            .to_string();

        if let Err(e) = app.import_font(&path, &display_name) {
            app.toast(&tf!("Failed to load font: {}", e));
            return;
        }

        // Reload the font list and select the newly imported font.
        app.font_manager.borrow_mut().discover();
        // Deferred: the new model must not replace the old one inside the
        // drop-down's own signal handling (see the font selector handler).
        glib::idle_add_local_once(move || {
            rebuild_font_model(&app, app.active_custom_font_id().as_deref(), &font_row);
            apply_theme(&app);
        });
    });
}

/// A colour row: swatch button plus a reset back to the palette default.
fn color_row(app: &Rc<App>, slot: ColorSlot, title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(subtitle)
        .build();

    let picker = gtk::ColorDialogButton::new(Some(gtk::ColorDialog::new()));
    picker.set_valign(gtk::Align::Center);
    {
        // Seed the swatch with what is actually in use, not the widget's own
        // default — an untouched row otherwise shows a colour that appears
        // nowhere in the app.
        let dark = adw::StyleManager::default().is_dark();
        let appearance =
            crate::theme::Appearance::from_prefs(&app.prefs.borrow(), dark, base_font_pt(), None);
        let (accent, background, foreground) = crate::theme::effective_colors(&appearance);
        let current = match slot {
            ColorSlot::Accent => accent,
            ColorSlot::Background => background,
            ColorSlot::Foreground => foreground,
        };
        if let Ok(rgba) = current.parse::<gtk::gdk::RGBA>() {
            picker.set_rgba(&rgba);
        }
    }
    {
        let app = app.clone();
        picker.connect_rgba_notify(move |button| {
            let rgba = button.rgba();
            let hex = format!(
                "#{:02x}{:02x}{:02x}",
                (rgba.red() * 255.0).round() as u8,
                (rgba.green() * 255.0).round() as u8,
                (rgba.blue() * 255.0).round() as u8
            );
            {
                let mut prefs = app.prefs.borrow_mut();
                slot.set(&mut prefs, Some(hex));
                prefs.save();
            }
            apply_theme(&app);
        });
    }
    row.add_suffix(&picker);

    let reset = gtk::Button::builder()
        .icon_name("edit-undo-symbolic")
        .tooltip_text(t("Back to the palette default"))
        .valign(gtk::Align::Center)
        .build();
    reset.add_css_class("flat");
    {
        let app = app.clone();
        reset.connect_clicked(move |_| {
            {
                let mut prefs = app.prefs.borrow_mut();
                slot.set(&mut prefs, None);
                prefs.save();
            }
            apply_theme(&app);
        });
    }
    row.add_suffix(&reset);
    row
}

/// A slider row showing its value as a percentage, matching the Android
/// sliders' range and 5% steps.
fn scale_row(app: &Rc<App>, slot: ScaleSlot, title: &str) -> adw::ActionRow {
    const STEP: f64 = 0.05;
    let (min, max) = slot.bounds();
    let current = slot.get(&app.prefs.borrow());

    let value_label = gtk::Label::new(Some(&format!("{}%", (current * 100.0).round() as i32)));
    value_label.add_css_class("dim-label");
    value_label.set_width_chars(5);

    let scale = gtk::Scale::with_range(gtk::Orientation::Horizontal, min, max, STEP);
    scale.set_value(current);
    scale.set_draw_value(false);
    scale.set_hexpand(true);
    scale.set_size_request(220, -1);
    scale.set_valign(gtk::Align::Center);

    {
        let app = app.clone();
        let value_label = value_label.clone();
        // `value-changed` fires continuously while dragging. Snapping to the
        // 5% step and skipping repeats keeps that from rebuilding the whole
        // stylesheet on every pixel of travel.
        let last = std::cell::Cell::new(current);
        scale.connect_value_changed(move |scale| {
            let snapped = ((scale.value() / STEP).round() * STEP).clamp(min, max);
            if (snapped - last.get()).abs() < STEP / 2.0 {
                return;
            }
            last.set(snapped);
            value_label.set_label(&format!("{}%", (snapped * 100.0).round() as i32));
            {
                let mut prefs = app.prefs.borrow_mut();
                slot.set(&mut prefs, snapped);
                prefs.save();
            }
            apply_theme(&app);
        });
    }

    let row = adw::ActionRow::builder().title(title).build();
    row.add_suffix(&scale);
    row.add_suffix(&value_label);
    row
}

fn security_page(app: &Rc<App>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::builder()
        .title(t("Security"))
        .icon_name("channel-secure-symbolic")
        .build();

    let identity = adw::PreferencesGroup::builder()
        .title(t("This device"))
        .build();
    let safety_number = adw::ActionRow::builder().title(t("Safety number")).build();
    {
        // The code comes from the core — fetched off the GTK thread, set on
        // the row when it arrives.
        let safety_number = safety_number.clone();
        app::run_in_background(core::identity_short_code, move |code| {
            safety_number.set_subtitle(crate::util::ltr(&code.unwrap_or_default()).as_str());
        });
    }
    identity.add(&safety_number);
    let devices = adw::ActionRow::builder()
        .title(t("Linked devices"))
        .subtitle(t("Every device on your account, and which one this is."))
        .activatable(true)
        .build();
    {
        let app = app.clone();
        devices.connect_activated(move |_| dialogs::linked_devices(&app));
    }
    identity.add(&devices);
    page.add(&identity);

    let profile = adw::PreferencesGroup::builder().title(t("Profile")).build();

    // Changing the name notifies every contact over the same ratchet channel
    // the profile picture uses, so offline contacts get it when they return.
    let name_row = adw::EntryRow::builder()
        .title(t("Account name"))
        .show_apply_button(true)
        .build();
    {
        let name_row = name_row.clone();
        app::run_in_background(core::display_name, move |name| {
            name_row.set_text(&name);
        });
    }
    {
        let app = app.clone();
        name_row.connect_apply(move |row| {
            let name = row.text().to_string();
            if name.trim().is_empty() {
                return;
            }
            let app = app.clone();
            let name = name.trim().to_string();
            // Fan-out encrypts once per contact — same reason the profile
            // picture calls go through the background helper.
            app::run_in_background(
                move || core::set_display_name(&name),
                move |result| match result {
                    Ok(()) => app.toast(t("Name changed. Contacts are being notified.")),
                    Err(error) => app.toast(&error),
                },
            );
        });
    }
    profile.add(&name_row);

    let picture = adw::ActionRow::builder()
        .title(t("Profile picture"))
        .subtitle(t("Sent to every contact you have paired with."))
        .build();

    let choose = gtk::Button::builder()
        .label(t("Choose…"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        choose.connect_clicked(move |_| pick_profile_picture(&app));
    }
    picture.add_suffix(&choose);

    let clear = gtk::Button::builder()
        .label(t("Remove"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        clear.connect_clicked(move |_| {
            let app = app.clone();
            // Removal broadcasts a ProfileUpdate to everyone, so it is not
            // instant either.
            app::run_in_background(
                move || core::set_own_profile_picture(None),
                move |result| match result {
                    Ok(()) => app.toast(t("Profile picture removed.")),
                    Err(error) => app.toast(&error),
                },
            );
        });
    }
    picture.add_suffix(&clear);
    profile.add(&picture);
    page.add(&profile);

    let vault_description = tf!(
        "This device's own keys live in a file in your data directory, sealed with a key that \
         exists only inside {}. Typeon will not start if that store is unavailable.",
        app.keyring_backend.display_name()
    );
    let vault = adw::PreferencesGroup::builder()
        .title(t("Local vault"))
        .description(vault_description.as_str())
        .build();

    vault.add(
        &adw::ActionRow::builder()
            .title(t("Sealed by"))
            .subtitle(app.keyring_backend.display_name())
            .build(),
    );

    let protected = secrets::is_passphrase_protected(&app.data_dir);
    let passphrase = adw::ActionRow::builder()
        .title(if protected {
            t("Change or remove the extra passphrase")
        } else {
            t("Add an extra passphrase")
        })
        .subtitle(if protected {
            t("Wallet key plus a passphrase — both are needed to open the vault.")
        } else {
            t("Wallet key only. Adding a passphrase asks for it on every launch.")
        })
        .activatable(true)
        .build();
    {
        let app = app.clone();
        passphrase.connect_activated(move |_| {
            change_passphrase(&app, secrets::is_passphrase_protected(&app.data_dir), None)
        });
    }
    vault.add(&passphrase);

    // Idle lock timeout. Only a passphrase-sealed vault can lock; the row
    // says so instead of hiding, the passphrase row above can change it.
    const LOCK_MINUTES: [u32; 6] = [1, 5, 10, 30, 60, 0];
    let lock_after = adw::ComboRow::builder()
        .title(t("Lock after"))
        .subtitle(t("Without input. Needs the extra passphrase."))
        .build();
    let lock_names: Vec<String> = LOCK_MINUTES
        .iter()
        .map(|minutes| match minutes {
            0 => t("Never").to_string(),
            1 => t("1 minute").to_string(),
            60 => t("1 hour").to_string(),
            n => tf!("{} minutes", n),
        })
        .collect();
    let lock_refs: Vec<&str> = lock_names.iter().map(String::as_str).collect();
    lock_after.set_model(Some(&gtk::StringList::new(&lock_refs)));
    let current = app.prefs.borrow().idle_lock_minutes;
    lock_after.set_selected(
        LOCK_MINUTES
            .iter()
            .position(|m| *m == current)
            .unwrap_or(2) as u32,
    );
    {
        let app = app.clone();
        lock_after.connect_selected_notify(move |row| {
            let Some(minutes) = LOCK_MINUTES.get(row.selected() as usize) else {
                return;
            };
            let mut prefs = app.prefs.borrow_mut();
            prefs.idle_lock_minutes = *minutes;
            prefs.save();
        });
    }
    vault.add(&lock_after);

    // Recovery export is primary-only: on a linked desktop the core refuses
    // it (only the phone holds the primary keys), so the row would always
    // fail. Password-protected provisional devices (not yet adopted) may
    // still export, which is why this is a runtime check, not a removal.
    if !core::is_secondary_device() {
        let recovery = adw::ActionRow::builder()
            .title(t("Export a recovery file"))
            .subtitle(t(
                "A passphrase-protected file with every long-term key of this device. This computer \
                 cannot restore from it: if it is lost, link it to your phone again. Keep the file \
                 as safe as the keys themselves, or do not make one.",
            ))
            .activatable(true)
            .build();
        {
            let app = app.clone();
            recovery.connect_activated(move |_| export_recovery(&app));
        }
        vault.add(&recovery);
    }
    page.add(&vault);

    // What a store-and-forward server can and cannot see/do (HANDOFF §3.7).
    // Static facts, stated plainly; nothing here is measured live.
    let privacy = adw::PreferencesGroup::builder()
        .title(t("Privacy dashboard"))
        .description(t(
            "What a server holding your messages can see — and what it cannot.",
        ))
        .build();
    for text in [
        t("A server cannot read message content: envelopes stay end-to-end encrypted, sealed a second time before being stored."),
        t("A server sees the size of a message, the time, and which device reads which mailbox."),
        t("A server can delay or drop a message, but it cannot forge one."),
        t("Stored messages that are never delivered are dropped after 14 days."),
        t("Keeping your history on a server is off unless you turn it on."),
    ] {
        privacy.add(&adw::ActionRow::builder().title(text).build());
    }
    page.add(&privacy);

    let about = adw::PreferencesGroup::builder().title(t("About")).build();
    about.add(
        &adw::ActionRow::builder()
            .title(t("Version"))
            .subtitle(env!("CARGO_PKG_VERSION"))
            .subtitle_selectable(true)
            .build(),
    );
    page.add(&about);

    let danger = adw::PreferencesGroup::builder()
        .title(t("Account"))
        .description(
            t("Logging out erases this device's identity, message archive and attachments from this computer. It does not touch your other devices, and it cannot be undone without a recovery file."),
        )
        .build();
    let logout = adw::ActionRow::builder()
        .title(t("Log out and erase this device"))
        .activatable(true)
        .build();
    logout.add_css_class("error");
    {
        let app = app.clone();
        logout.connect_activated(move |_| confirm_logout(&app));
    }
    danger.add(&logout);
    page.add(&danger);

    page
}

pub fn erase_profile_and_quit(app: &Rc<App>) {
    // The phone revokes this device, or it keeps syncing to a dead one. Bounded
    // (about 3 s) and before the poll loop stops, which drives the send.
    let app = app.clone();
    app::run_in_background(core::announce_leaving, move |()| erase_now(&app));
}

fn erase_now(app: &Rc<App>) {
    // Stop the poll thread before erasing the files it works on, exactly like
    // the `self_revoked` path in `app.rs`: it would otherwise keep polling a
    // deleted database until the process exits.
    app::stop_poll_loop();
    // Keyring first: if the data directory went but the key stayed, a later
    // profile in the same directory would find a key that opens nothing. The
    // D-Bus round trip and the recursive delete are both unbounded blocking —
    // off the GTK thread they go.
    let data_dir = app.data_dir.clone();
    let app = app.clone();
    app::run_in_background(
        move || {
            let keyring_result = crate::keyring::delete_key(&data_dir.to_string_lossy());
            // Close the DB and stop the swarm first, so nothing writes while
            // the tree is removed (`erase_data_dir` retries files closed mid-walk).
            crate::core::shutdown();
            let removed = crate::erase_data_dir(&data_dir);
            (keyring_result, removed)
        },
        move |(keyring_result, removed)| {
            if let Err(error) = keyring_result {
                eprintln!("typeon: could not remove the vault key: {error}");
            }
            // The phone's revoke can arrive meanwhile and erase it first (`self_revoked`).
            if let Err(error) = removed.or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            }) {
                app.toast(&tf!("Could not erase the data directory: {}", error));
                return;
            }
            // The core still holds the identity in memory, so stop the process.
            app.application.quit();
        },
    );
}

/// Wipes the profile. Deliberately two-step and explicit about what survives.
fn confirm_logout(app: &Rc<App>) {
    let app_for_action = app.clone();
    dialogs::confirm(
        app,
        t("Erase this device?"),
        t("The identity, every message and every downloaded attachment on this computer are deleted, along with the key held in your system keyring. Your other devices keep working, and contacts keep talking to them. Without a recovery file this cannot be undone."),
        t("Erase"),
        true,
        move || erase_profile_and_quit(&app_for_action),
    );
}

// --- actions ---

fn pick_profile_picture(app: &Rc<App>) {
    let Some(window) = app.window() else { return };
    let dialog = gtk::FileDialog::builder()
        .modal(false)
        .title(t("Choose a profile picture"))
        .build();
    let app = app.clone();
    dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        // 720p/85% — the same budget the phone uses, so the bytes that reach
        // a contact look the same whichever device sent them.
        let source = path.to_string_lossy().to_string();
        let app_inner = app.clone();
        app::run_in_background(
            move || match util::scaled_jpeg(&source, 720, 85) {
                Some(jpeg) => core::set_own_profile_picture(Some(jpeg)),
                None => Err(t("That file is not an image Typeon can read.").to_string()),
            },
            move |result| match result {
                Ok(()) => app_inner.toast(t("Profile picture updated.")),
                Err(error) => app_inner.toast(&error),
            },
        );
    });
}

/// Asks the user to add the extra (vault) passphrase, then runs `on_done`
/// once it is set — used by "Lock now" on a wallet-only vault, which cannot
/// lock until a passphrase exists to re-verify at unlock.
pub fn prompt_add_passphrase(app: &Rc<App>, on_done: Rc<dyn Fn()>) {
    change_passphrase(app, false, Some(on_done));
}

fn change_passphrase(
    app: &Rc<App>,
    currently_protected: bool,
    on_done: Option<Rc<dyn Fn()>>,
) {
    let Some(window) = app.window() else { return };

    let current = gtk::PasswordEntry::builder().show_peek_icon(true).build();
    current.set_placeholder_text(Some(t("Current passphrase")));
    let next = gtk::PasswordEntry::builder().show_peek_icon(true).build();
    next.set_placeholder_text(Some(t("New passphrase (empty removes it)")));

    let fields = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .build();
    if currently_protected {
        fields.append(&current);
    }
    fields.append(&next);
    fields.append(&crate::ui::widgets::password_meter(&next));

    let dialog = adw::MessageDialog::new(
        Some(&window),
        Some(t("Extra passphrase")),
        Some(t(
            "This is a second factor on top of the system keyring, not a replacement for it — \
             the vault stays sealed either way. Leaving the new passphrase empty goes back to \
             keyring-only, with no prompt on launch.",
        )),
    );
    dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&fields)));
    dialog.add_response("cancel", t("Cancel"));
    dialog.add_response("apply", t("Apply"));
    dialog.set_default_response(Some("apply"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance("apply", adw::ResponseAppearance::Suggested);
    // A response closes the dialog: a refused passphrase greys out Apply
    // instead, so the typed text is not lost.
    let refresh = {
        // Weak: the entry is the dialog's child, a strong ref would be a cycle.
        let dialog = dialog.downgrade();
        move |entry: &gtk::PasswordEntry| {
            let Some(dialog) = dialog.upgrade() else {
                return;
            };
            let text = entry.text();
            dialog.set_response_enabled(
                "apply",
                text.is_empty() || crate::ui::widgets::password_problem(&text).is_none(),
            );
        }
    };
    refresh(&next);
    next.connect_changed(refresh);

    let app = app.clone();
    dialog.connect_response(None, move |_, response| {
        if response != "apply" {
            return;
        }
        let old = Zeroizing::new(if currently_protected {
            current.text().to_string()
        } else {
            String::new()
        });
        // Two Argon2id derivations: off the main thread. The passphrases are
        // zeroized as soon as the reseal is done, on every code path.
        let data_dir = app.data_dir.clone();
        let new = Zeroizing::new(next.text().to_string());
        let removing = new.is_empty();
        if let Some(problem) = (!removing)
            .then(|| crate::ui::widgets::password_problem(&new))
            .flatten()
        {
            app.toast(problem);
            return;
        }
        let app = app.clone();
        let on_done = on_done.clone();
        app::run_in_background(
            move || onboarding::reseal_vault(&data_dir, &old, &new),
            move |result| match result {
                Ok(()) => {
                    app.toast(if removing {
                        t("Passphrase removed.")
                    } else {
                        t("Passphrase updated.")
                    });
                    if !removing {
                        if let Some(on_done) = &on_done {
                            on_done();
                        }
                    }
                }
                Err(error) => app.toast(&error),
            },
        );
    });
    dialog.present();
}

/// The file carries every long-term key: on a passphrase-protected vault the
/// current passphrase is asked first, so an unattended open session cannot
/// export them.
fn export_recovery(app: &Rc<App>) {
    if !secrets::is_passphrase_protected(&app.data_dir) {
        choose_recovery_passphrase(app);
        return;
    }
    let Some(window) = app.window() else { return };
    let entry = gtk::PasswordEntry::builder()
        .show_peek_icon(true)
        .activates_default(true)
        .build();
    entry.set_placeholder_text(Some(t("Passphrase")));
    let dialog = adw::MessageDialog::new(
        Some(&window),
        Some(t("Export a recovery file")),
        Some(t("Enter your passphrase.")),
    );
    dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&entry)));
    dialog.add_response("cancel", t("Cancel"));
    dialog.add_response("next", t("Continue"));
    dialog.set_default_response(Some("next"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance("next", adw::ResponseAppearance::Suggested);
    let app = app.clone();
    dialog.connect_response(None, move |_, response| {
        let current = Zeroizing::new(entry.text().to_string());
        entry.set_text("");
        if response != "next" {
            return;
        }
        let (app, data_dir) = (app.clone(), app.data_dir.clone());
        app::run_in_background(
            move || secrets::load(&data_dir, &current).map(drop),
            move |result| match result {
                Ok(()) => choose_recovery_passphrase(&app),
                Err(error) => app.toast(&error),
            },
        );
    });
    dialog.present();
}

fn choose_recovery_passphrase(app: &Rc<App>) {
    let app_for_prompt = app.clone();
    let Some(window) = app.window() else { return };

    let entry = gtk::PasswordEntry::builder()
        .show_peek_icon(true)
        .activates_default(true)
        .build();
    let dialog = adw::MessageDialog::new(
        Some(&window),
        Some(t("Export a recovery file")),
        Some(t(
            "Choose a passphrase. The file is hardened with Argon2id and is useless without it.",
        )),
    );
    dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&entry)));
    dialog.add_response("cancel", t("Cancel"));
    dialog.add_response("export", t("Export"));
    dialog.set_default_response(Some("export"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance("export", adw::ResponseAppearance::Suggested);

    dialog.connect_response(None, move |_, response| {
        if response != "export" {
            return;
        }
        let passphrase = Zeroizing::new(entry.text().to_string());
        if passphrase.is_empty() {
            app_for_prompt.toast(t("A recovery file without a passphrase would protect nothing."));
            return;
        }
        // The core refuses it too, but its export call returns no reason.
        if passphrase.chars().count() < p2p_messenger::RECOVERY_PASSPHRASE_MIN_CHARS {
            app_for_prompt.toast(t("The passphrase must have at least 12 characters."));
            return;
        }
        let app = app_for_prompt.clone();
        // Argon2id is deliberately slow — off the main thread it goes. The
        // passphrase is zeroized as soon as the export bytes exist.
        app::run_in_background(
            move || (core::export_recovery(&passphrase), core::last_recovery_trimmed()),
            move |(bytes, trimmed)| {
                if bytes.is_empty() {
                    app.toast(t("Export failed."));
                    return;
                }
                if trimmed > 0 {
                    app.toast(&tf!("The history was too large: only the newest messages are in this file. Messages: {}", trimmed));
                }
                save_recovery_bytes(&app, bytes);
            },
        );
    });
    dialog.present();
}

fn save_recovery_bytes(app: &Rc<App>, bytes: Vec<u8>) {
    // Wiped on every path, a cancelled dialog included.
    let bytes = Zeroizing::new(bytes);
    let Some(window) = app.window() else { return };
    let dialog = gtk::FileDialog::builder()
        .modal(false)
        .title(t("Save recovery file"))
        .initial_name("typeon-recovery.bin")
        .build();
    let app = app.clone();
    dialog.save(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        // FAT and exFAT have no Unix permissions, so the file cannot be
        // private there. The key set is not written to such a location, not
        // even with a warning, however it is passphrase-wrapped.
        let refused = t(
            "Recovery file not written: that location cannot make it private. \
                       Choose a folder inside your home directory.",
        );
        let shown = path.clone();
        // Disk work (write, fsync, rename) stays off the main thread.
        app::run_in_background(
            move || write_private_file(&path, &bytes),
            move |written| match written {
                Ok(true) => app.toast(&tf!("Recovery file written to {}", shown.display())),
                Ok(false) => app.toast(refused),
                Err(error) => app.toast(&tf!("Could not write the file: {}", error)),
            },
        );
    });
}

/// Writes `bytes` to `path` owner-only: a fresh temp file (`create_new`, so
/// the 0600 mode really applies) whose mode is checked before the first byte,
/// fsync, then rename over the target. `Ok(false)`: the location cannot make
/// the file private, so nothing is left there.
fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<bool> {
    use std::io::Write;
    // A unique temp name in the target's directory, so an unrelated file
    // that happens to share a fixed temp name is never touched.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let target_name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let tmp = path.with_file_name(format!(
        ".{target_name}.{}.{}.tmp",
        std::process::id(),
        nanos
    ));
    // Only a file this `create_new` call actually created may be deleted.
    let mut file =
        crate::util::owner_only(std::fs::OpenOptions::new().write(true).create_new(true))
            .open(&tmp)?;
    let _ = crate::util::set_mode(&tmp, 0o600);
    if !crate::util::is_private(&tmp) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Ok(false);
    }
    let synced = file.write_all(bytes).and_then(|()| file.sync_all());
    // Closed before the rename: Windows will not move an open file.
    drop(file);
    let written = synced.and_then(|()| std::fs::rename(&tmp, path));
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    // The rename keeps the mode, but the file is checked once more where it
    // ended up. A failed stat proves nothing about the mode: keep the file.
    if !crate::util::is_private(path) {
        let _ = std::fs::remove_file(path);
        return Ok(false);
    }
    Ok(true)
}

// --- theming ---

/// Applies the saved appearance: colour scheme, Material 3 palette, text size
/// and overall density. Called at startup and whenever any of them changes.
/// Providers are additive on a GdkDisplay and there is no "replace" call, so
/// re-applying would stack a new one on top of the last every time a slider
/// moves. The previous provider is therefore removed first — otherwise a few
/// minutes of fiddling in Settings leaves dozens of stylesheets live and the
/// oldest ones still winning wherever the newest is silent.
pub fn apply_theme(app: &Rc<App>) {
    thread_local! {
        static ACTIVE: RefCell<Option<gtk::CssProvider>> = const { RefCell::new(None) };
    }

    let manager = adw::StyleManager::default();
    manager.set_color_scheme(match app.prefs.borrow().dark_mode {
        Some(true) => adw::ColorScheme::ForceDark,
        Some(false) => adw::ColorScheme::ForceLight,
        None => adw::ColorScheme::Default,
    });

    let Some(display) = gtk::gdk::Display::default() else {
        return;
    };

    // Density first: it is a GtkSettings property, not CSS, and it also
    // changes what a "pt" resolves to — so the stylesheet below is built after
    // it is in place.
    let ui_scale = app.prefs.borrow().ui_scale;
    apply_ui_scale(ui_scale);
    // Accessibility → Disable animations. GTK, libadwaita and CSS animations all follow this setting;
    // off gives the desktop's own value back.
    if let Some(settings) = gtk::Settings::default() {
        if app.prefs.borrow().disable_animations {
            settings.set_gtk_enable_animations(false);
        } else {
            settings.reset_property("gtk-enable-animations");
        }
    }

    // Discover custom fonts, register the active one with the system font
    // database, and extract its CSS family name.
    {
        let mut fm = app.font_manager.borrow_mut();
        fm.discover();
        let active_id = app.active_custom_font_id();
        fm.set_active(active_id);
    }
    let custom_font_family = {
        let mut fm = app.font_manager.borrow_mut();
        fm.register_active()
    };

    let dark = manager.is_dark();
    // The colours are baked for one scheme; if libadwaita flips `is-dark`
    // later (system theme change, portal answering late) rebuild them.
    thread_local! {
        static LAST_DARK: Cell<bool> = const { Cell::new(false) };
        static WATCHING: Cell<bool> = const { Cell::new(false) };
    }
    LAST_DARK.with(|d| d.set(dark));
    if !WATCHING.with(|w| w.replace(true)) {
        let app = app.clone();
        manager.connect_dark_notify(move |m| {
            if m.is_dark() != LAST_DARK.with(|d| d.get()) {
                apply_theme(&app);
            }
        });
    }
    let appearance = crate::theme::Appearance::from_prefs(
        &app.prefs.borrow(),
        dark,
        base_font_pt(),
        custom_font_family,
    );
    let css = crate::theme::stylesheet(&appearance);

    // Dev aid: the generated sheet is long interpolated text, and a wrong
    // brace in it fails silently. `TYPEON_DUMP_CSS=1` prints it.
    if std::env::var("TYPEON_DUMP_CSS").is_ok() {
        eprintln!("---CSS-START---\n{css}\n---CSS-END---");
    }
    let provider = gtk::CssProvider::new();
    // A malformed rule makes GTK silently drop it and keep going, which is very
    // hard to spot from the rendering alone — surface it instead.
    provider.connect_parsing_error(|_, section, error| {
        eprintln!("typeon: CSS error at {}: {}", section.to_str(), error);
    });
    // `load_from_string` is GTK 4.12; these bindings target the 4.10 baseline,
    // where the equivalent already takes a plain `&str`.
    provider.load_from_data(&css);

    ACTIVE.with(|active| {
        if let Some(previous) = active.borrow_mut().take() {
            gtk::style_context_remove_provider_for_display(&display, &previous);
        }
        // USER, not APPLICATION. libadwaita 1.6+ ships its own accent-colour
        // provider (the desktop's system accent), and it sits above
        // APPLICATION — so at that priority the palette reached hand-styled
        // widgets like the chat bubbles but stock ones such as switches and
        // check buttons keep the system accent.
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_USER,
        );
        *active.borrow_mut() = Some(provider);
    });
}

/// The desktop's own font size in points, which the text-size slider scales.
/// Starting from the system font rather than a hardcoded number means 100%
/// looks like every other app on the machine.
fn base_font_pt() -> f64 {
    gtk::Settings::default()
        .and_then(|settings| settings.gtk_font_name())
        .and_then(|font| {
            font.rsplit_once(' ')
                .and_then(|(_, size)| size.parse::<f64>().ok())
        })
        .filter(|size| *size > 0.0)
        .unwrap_or(11.0)
}

/// Density, via the toolkit's own scaling knob. `gtk-xft-dpi` is in 1024ths of
/// a DPI; the machine's current value is captured once so a HiDPI desktop is
/// scaled relative to its own setting rather than reset to 96.
fn apply_ui_scale(scale: f64) {
    use std::sync::OnceLock;
    static BASE_DPI: OnceLock<i32> = OnceLock::new();

    let Some(settings) = gtk::Settings::default() else {
        return;
    };
    let base = *BASE_DPI.get_or_init(|| {
        let current = settings.gtk_xft_dpi();
        if current > 0 {
            current
        } else {
            96 * 1024
        }
    });
    settings.set_gtk_xft_dpi(((base as f64) * scale).round() as i32);
}
