//! Shared application state, the poll loop, and the event bus.
//!
//! The core exposes exactly one channel for everything that happens
//! asynchronously: `poll_network()`, which must be called about once a second
//! because it is also what drives the libp2p swarm forward. The Android app
//! runs it on a dedicated `HandlerThread`; this does the same on a plain
//! `std::thread`, because a slow round (a large history sync, a group fan-out,
//! SQLite under load) must never stall the GTK main loop.
//!
//! Decoded events come back over an `async_channel` and are replayed on the
//! main thread to whichever views have registered interest — the desktop
//! equivalent of `P2PService.listeners`.

use crate::i18n::t;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

// libadwaita's prelude re-exports gtk's (which re-exports gio's and glib's),
// so this one glob covers every widget trait used here.
use adw::prelude::*;
use gtk::gio;
use gtk::glib;

use crate::core::{self, ContactSummary, GroupSummary};
use crate::font;
use crate::prefs::Prefs;
use crate::util;

/// One decoded `poll_network` event. The core emits these as JSON objects with
/// a `"type"` discriminator; the payload shape varies per type, so this keeps
/// the raw value around and offers typed accessors instead of modelling ~35
/// variants that only the core decides.
#[derive(Debug, Clone)]
pub struct Event {
    pub kind: String,
    pub value: serde_json::Value,
}

impl Event {
    pub fn string(&self, key: &str) -> String {
        self.value
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    }

    /// `None` for both a missing key and an explicit JSON `null` — the core
    /// uses `null` for "not applicable" (e.g. `group_id` on a 1:1 event).
    pub fn optional(&self, key: &str) -> Option<String> {
        self.value
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }

    pub fn number(&self, key: &str) -> u64 {
        self.value.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
    }

    pub fn flag(&self, key: &str) -> bool {
        self.value
            .get(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }
}

type Listener = Rc<dyn Fn(&Event)>;

/// See `start_poll_loop`/`stop_poll_loop`: set once when a remote unlink
/// (`self_revoked`) is about to erase the data directory, so the poll thread
/// stops driving the core against deleted files. Never cleared — the only
/// safe continuation after an unlink is quitting the process.
static POLL_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set while the window has been in the background for a minute (see
/// `start_poll_loop`): the 15 s cache refresh is skipped. The core is not
/// told: its radio saver put Tor to sleep between 4-minute windows, and a
/// linked desktop then got its messages minutes late.
static POWER_SAVING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ask the poll thread to exit before its next round. The current round (if
/// one is mid-flight) still finishes — on Linux deleting files under an open
/// SQLite handle is safe, this just stops *new* rounds from starting.
pub fn stop_poll_loop() {
    POLL_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub struct App {
    pub application: adw::Application,
    pub data_dir: PathBuf,
    pub prefs: RefCell<Prefs>,
    /// Which secret store sealed this device's vault — shown in Settings so
    /// the user can see where their key actually lives.
    pub keyring_backend: crate::keyring::Backend,
    /// Raw hex identity id of this device's own identity — needed to tell
    /// "my" group messages from other members'.
    pub own_identity_id: RefCell<String>,

    listeners: RefCell<Vec<(u64, Listener)>>,
    next_listener_id: Cell<u64>,
    /// One `core_panic` banner per process: the core reports a caught panic
    /// with a fresh event every time one happens, which would otherwise stack
    /// notifications for a single dead core.
    core_panic_reported: Cell<bool>,

    /// The conversation currently on screen (peer fingerprint, or
    /// `"group:<id>"`). Notifications are suppressed for it, exactly as
    /// `P2PService.activeConversationId` does.
    pub active_conversation: RefCell<Option<String>>,

    /// True while the idle lock is up (see `ui::window::idle_lock`): the
    /// window shows a lock page, so an open conversation is NOT being
    /// looked at and a new message must still raise a notification.
    pub locked: Cell<bool>,
    /// Time of the last input event in the main window (see
    /// `ui::window::idle_lock`). Read receipts wait while it is stale.
    pub last_input: Cell<u64>,
    /// Engages the idle lock at once (main menu "Lock now"). Set by
    /// `ui::window::idle_lock`; returns false when there is no passphrase.
    pub lock_now: RefCell<Option<Rc<dyn Fn() -> bool>>>,

    pub window: RefCell<Option<adw::ApplicationWindow>>,
    pub toasts: RefCell<Option<adw::ToastOverlay>>,

    /// Refreshed on a slow timer so notification text and chat rows can resolve
    /// a fingerprint or identity id to a human name without hitting the core
    /// (and its global lock) per event.
    pub contacts: RefCell<Vec<ContactSummary>>,
    pub groups: RefCell<Vec<GroupSummary>>,

    /// Loads custom `.ttf`/`.otf` fonts, registers them with the system font
    /// database, and tracks the active one — the desktop counterpart of
    /// `FontOverride` / `ThemePrefs.CustomFont` on Android.
    pub font_manager: RefCell<font::FontManager>,
    /// Last "new drawing" notice per chat: every stroke batch is an event, and a Windows balloon pops each time.
    whiteboard_notified: RefCell<std::collections::HashMap<String, std::time::Instant>>,
}

thread_local! {
    static SUMMARY_COUNTS: std::cell::RefCell<std::collections::HashMap<String, u64>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

impl App {
    pub fn new(
        application: adw::Application,
        data_dir: PathBuf,
        prefs: Prefs,
        keyring_backend: crate::keyring::Backend,
    ) -> Rc<Self> {
        Rc::new(Self {
            application,
            data_dir: data_dir.clone(),
            prefs: RefCell::new(prefs),
            keyring_backend,
            own_identity_id: RefCell::new(String::new()),
            listeners: RefCell::new(Vec::new()),
            next_listener_id: Cell::new(1),
            core_panic_reported: Cell::new(false),
            active_conversation: RefCell::new(None),
            locked: Cell::new(false),
            last_input: Cell::new(util::now_ms()),
            lock_now: RefCell::new(None),
            window: RefCell::new(None),
            toasts: RefCell::new(None),
            contacts: RefCell::new(Vec::new()),
            groups: RefCell::new(Vec::new()),
            font_manager: RefCell::new(font::FontManager::new(data_dir.clone())),
            whiteboard_notified: RefCell::new(std::collections::HashMap::new()),
        })
    }

    // --- custom fonts ---

    /// Id for a newly imported custom font (epoch-ms timestamp — sortable).
    pub fn new_custom_font_id(&self) -> String {
        util::now_ms().to_string()
    }

    /// Path for a custom font file by id.
    pub fn custom_font_path(&self, id: &str) -> PathBuf {
        self.data_dir.join(format!("custom_font_{id}.ttf"))
    }

    /// Import a font file (from a `content://` URI on Android or a system path
    /// on desktop), store it in the data directory, and register it.
    pub fn import_font(&self, path: &str, display_name: &str) -> Result<(), String> {
        let id = self.new_custom_font_id();
        let target = self.custom_font_path(&id);

        // Copy the font file to the data directory.
        std::fs::copy(path, &target).map_err(|e| tf!("Failed to copy font: {}", e))?;

        // Persist in prefs.
        {
            let mut prefs = self.prefs.borrow_mut();
            prefs
                .custom_fonts
                .insert(id.clone(), display_name.to_string());
            prefs.active_custom_font_id = Some(id.clone());
            prefs.save();
        }

        Ok(())
    }

    /// Set the active custom font by id (None = back to built-in/system font).
    pub fn set_active_custom_font(&self, id: Option<&str>) {
        {
            let mut prefs = self.prefs.borrow_mut();
            prefs.active_custom_font_id = id.map(String::from);
            prefs.save();
        }
        self.font_manager
            .borrow_mut()
            .set_active(id.map(String::from));
    }

    /// Get all custom fonts sorted by id (oldest first).
    pub fn list_custom_fonts(&self) -> Vec<font::CustomFont> {
        let mut fonts = self.font_manager.borrow_mut().discover();
        // `discover` only knows file ids; the names the user saw live in prefs.
        let prefs = self.prefs.borrow();
        for font in &mut fonts {
            if let Some(name) = prefs.custom_fonts.get(&font.id) {
                font.display_name = name.clone();
            }
        }
        fonts
    }

    /// Get the active custom font's id.
    pub fn active_custom_font_id(&self) -> Option<String> {
        self.prefs.borrow().active_custom_font_id.clone()
    }

    // --- event bus ---

    /// Registers `handler` for the lifetime of `owner`. Capture `Weak`
    /// references to the owner (or its widgets) in `handler`: a strong
    /// capture keeps the owner alive forever through this listener list
    /// (App -> listener -> widget) and the listener then never dies. Tying it to a widget
    /// rather than handing back a guard means a view that gets popped off the
    /// navigation stack cannot leave a stale listener firing into freed state.
    pub fn subscribe(
        self: &Rc<Self>,
        owner: &impl IsA<gtk::Widget>,
        handler: impl Fn(&Event) + 'static,
    ) {
        let id = self.next_listener_id.get();
        self.next_listener_id.set(id + 1);
        self.listeners.borrow_mut().push((id, Rc::new(handler)));

        let app = Rc::downgrade(self);
        owner.as_ref().connect_destroy(move |_| {
            if let Some(app) = app.upgrade() {
                app.listeners.borrow_mut().retain(|(other, _)| *other != id);
            }
        });
    }

    fn dispatch(self: &Rc<Self>, raw: &str) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
            // Not the payload: it can carry message text.
            eprintln!("typeon: dropped an unparsable event ({} bytes)", raw.len());
            return;
        };
        let kind = value
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if kind.is_empty() || kind == "noop" {
            return;
        }
        // The core caught a panic (a single bad packet can do it too). Log it,
        // and tell the user once per process.
        if kind == "core_panic" {
            log::error!("core caught a panic (see the core log)");
            // On Android the service restarts a dead core. Here the window would keep looking alive while sends, receives and downloads sat
            // silently dead until a manual restart. So the failure is shown, once per process and prominently.
            if !self.core_panic_reported.replace(true) {
                post_notification(
                    &self.application,
                    "core-panic",
                    "Typeon",
                    t(
                        "The messaging core hit an internal error and stopped working. \
                     Please restart Typeon.",
                    ),
                    gio::NotificationPriority::Urgent,
                );
                self.toast(t(
                    "The messaging core hit an internal error and stopped working. \
                     Please restart Typeon.",
                ));
            }
            return;
        }
        let event = Event { kind, value };

        self.apply_side_effects(&event);

        // Snapshot first: a handler may add or remove listeners (opening a
        // chat from a notification, say) and that must not invalidate the
        // iteration or re-enter the RefCell.
        let handlers: Vec<Listener> = self
            .listeners
            .borrow()
            .iter()
            .map(|(_, handler)| handler.clone())
            .collect();
        for handler in handlers {
            handler(&event);
        }
    }

    /// Everything that must happen for an event regardless of which view (if
    /// any) is open — the counterpart of `P2PService.maybeNotify`.
    fn apply_side_effects(self: &Rc<Self>, event: &Event) {
        match event.kind.as_str() {
            "sync" => {
                self.persist_archive_key_if_new();
                // A sibling's sync may bring contacts and their avatars.
                self.refresh_caches();
            }
            "call" => crate::ui::call::on_event(self, event),
            // This device was revoked. The core has already wiped its DB tables
            // and attachments and is inert. Here we finish the job the way
            // `confirm_logout` (ui/settings.rs) does: drop the keyring vault
            // key, remove the data directory, tell the user, then quit. The
            // poll thread would otherwise run against a deleted database, so
            // quitting is the only safe finish; a fresh launch lands on onboarding.
            // `remote_wipe`: the phone's panic wipe. Same erase, at once and without the dialog.
            "self_revoked" | "remote_wipe" => {
                // Stop the poll thread before erasing the files it works on
                // (it would otherwise keep polling a deleted database until
                // the process exits). A `remote_wipe` stops it later, inside
                // the background closure after `panic_prepare`, which needs
                // the poll thread alive to flush the purge.
                if event.kind == "self_revoked" {
                    stop_poll_loop();
                }
                let profile = self.data_dir.to_string_lossy().to_string();
                // A D-Bus round trip (or a wallet unlock prompt): not on the
                // GTK thread. Started now, joined before the erase below.
                let key_deleted = std::thread::spawn(move || crate::keyring::delete_key(&profile));
                // The directory is erased only after the user presses OK. Until then
                // the core (swarm, tokio tasks, the open SQLite connection) keeps
                // running, and deleting the files now would let it write into a
                // deleted directory. `stop_poll_loop` only sets a flag; the poll
                // thread may still be asleep for up to 1 s.
                let data_dir = self.data_dir.clone();
                let app_quit = self.application.clone();
                let purge_servers = event.kind == "remote_wipe";
                let erase_and_quit = move || {
                    // Recursive delete is unbounded blocking: off the GTK thread.
                    run_in_background(
                        move || {
                            match key_deleted.join() {
                                Ok(Ok(())) => {}
                                Ok(Err(error)) => eprintln!("typeon: could not remove the vault key after remote unlink: {error}"),
                                Err(_) => eprintln!("typeon: vault key removal panicked after remote unlink"),
                            }
                            // Close the DB and stop the swarm first, so no
                            // file is written while the tree is removed.
                            // A panic wipe also purges my server archive and mailboxes first.
                            if purge_servers {
                                crate::core::panic_prepare();
                                stop_poll_loop();
                            }
                            crate::core::shutdown();
                            // Plaintext copies first, file by file: one open
                            // file (Windows) must not keep the rest on disk.
                            crate::sweep_plain_cache(&data_dir);
                            crate::erase_data_dir(&data_dir)
                        },
                        move |result| {
                            if let Err(error) = result {
                                eprintln!(
                                    "typeon: could not erase data dir after remote unlink: {error}"
                                );
                            }
                            // Unlinked, not wiped in panic: start again on the link screen, like a log out.
                            // The core cannot be restarted in this process (see `erase_profile_and_quit`).
                            if !purge_servers {
                                crate::RESTART.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            app_quit.quit();
                        },
                    );
                };
                if let Some(window) = self.window().filter(|_| event.kind != "remote_wipe") {
                    let dialog = adw::MessageDialog::new(
                        Some(&window),
                        Some(t("This device was unlinked")),
                        Some(t(
                            "Your account removed this device. Its local identity, messages and \
                             attachments have been erased from this computer. Your other devices \
                             keep working.",
                        )),
                    );
                    dialog.add_response("ok", t("OK"));
                    dialog.set_default_response(Some("ok"));
                    dialog.set_close_response("ok");
                    let erase_and_quit = std::cell::RefCell::new(Some(erase_and_quit));
                    dialog.connect_response(None, move |_, _| {
                        if let Some(f) = erase_and_quit.borrow_mut().take() {
                            f();
                        }
                    });
                    dialog.present();
                } else {
                    erase_and_quit();
                }
            }
            // A sibling device of mine read this conversation; treat it as read
            // here too so the chat list agrees across my devices.
            "read_state_sync" => {
                let conversation = event.string("conversation");
                let read_at = event.number("read_at");
                self.prefs.borrow_mut().mark_read_at(&conversation, read_at);
                // the chat list was corrected but a
                // notification already on screen for that conversation was
                // left standing, so reading a chat on the phone left the
                // desktop still showing "you have a new message" for it.
                // `notify_if_away` uses the conversation id as the
                // notification id precisely so it can be addressed later.
                self.conversation_read(&conversation);
            }
            "message" => {
                let peer = event.string("peer");
                if !peer.is_empty() {
                    self.notify_if_away(
                        &peer,
                        &self.contact_name(&peer),
                        &shown_text(event, event.string("text")),
                    );
                }
            }
            // A new drawing (the core sets "new" only for someone else's strokes, not erases).
            "whiteboard" if event.flag("new") => {
                let (conv, name) = match event.optional("group_id") {
                    Some(gid) => (format!("group:{}", gid), self.group_name(&gid)),
                    None => {
                        let peer = event.string("peer");
                        let name = self.contact_name(&peer);
                        (peer, name)
                    }
                };
                // One notice per chat per 2 minutes while someone keeps drawing.
                let recent = self
                    .whiteboard_notified
                    .borrow()
                    .get(&conv)
                    .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(120));
                if !conv.is_empty() && !recent {
                    self.whiteboard_notified
                        .borrow_mut()
                        .insert(conv.clone(), std::time::Instant::now());
                    self.notify_if_away_text(
                        &conv,
                        &format!("wb:{}", conv),
                        "Typeon",
                        &tf!("New drawing from {}", name),
                        t("New drawing"),
                        gio::NotificationPriority::Normal,
                    );
                }
            }
            "group_message" => {
                let group_id = event.string("group_id");
                if !group_id.is_empty() {
                    let title = self.group_name(&group_id);
                    let sender = self.identity_name(&event.string("sender_identity_id"));
                    if event
                        .value
                        .get("mentions_me")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        let title = tf!("{} mentioned you in {}", sender, title);
                        self.notify_if_away_as(
                            &format!("group:{}", group_id),
                            &title,
                            &shown_text(event, event.string("text")),
                            true,
                        );
                    } else {
                        let body =
                            format!("{}: {}", sender, shown_text(event, event.string("text")));
                        self.notify_if_away(&format!("group:{}", group_id), &title, &body);
                    }
                }
            }
            // Attachments notify too, so a photo never arrives without an alert.
            "file_offer" => {
                let label = shown_text(
                    event,
                    util::attachment_label(
                        &event.string("mime_type"),
                        &event.string("file_name"),
                        event.flag("sticker"),
                    ),
                );
                match event.optional("group_id") {
                    Some(group_id) => {
                        let title = self.group_name(&group_id);
                        let sender = self.identity_name(&event.string("sender_identity_id"));
                        self.notify_if_away(
                            &format!("group:{}", group_id),
                            &title,
                            &format!("{}: {}", sender, label),
                        );
                    }
                    None => {
                        let peer = event.string("peer");
                        if !peer.is_empty() {
                            self.notify_if_away(&peer, &self.contact_name(&peer), &label);
                        }
                    }
                }
            }
            // A contact's device is not recognised. Shown as a notification here;
            // accept or reject is chosen in the alert dialog (ui/dialogs.rs).
            "device_alert" => {
                let who = event.string("contact_display_name");
                let code = event.string("device_short_code");
                self.notify_always(
                    &format!("device-alert:{who}:{code}"),
                    t("Unverified device"),
                    &tf!(
                        "{} is writing from a device you have not verified ({}).",
                        who,
                        util::ltr(&code)
                    ),
                );
            }
            "pairing_failed" => {
                match event.string("reason").as_str() {
                    "contact_limit" => self.toast(t("Pairing failed: your contact list is full.")),
                    // The code's device refused the code (expired, replaced or used): the half-made contact is gone.
                    "code_refused" => {
                        let body = t("This code is no longer valid. Ask for a new code.");
                        self.toast(body);
                        self.notify_always("pairing-code-refused", "Typeon", body);
                    }
                    _ => {}
                }
            }
            "history_restore_incomplete" => {
                self.toast(t(
                    "The server did not send all of the history. Try again later.",
                ));
            }
            "account_deleted" => {
                let name = event.string("display_name");
                let name = if name.is_empty() {
                    self.contact_name(&event.string("peer"))
                } else {
                    name
                };
                let body = tf!("{} deleted their account", name);
                self.toast(&body);
                self.notify_always(
                    &format!("account-deleted:{}", event.string("peer")),
                    "Typeon",
                    &body,
                );
            }
            "handshake_failed" => {
                let who = self.contact_name(&event.string("peer"));
                self.toast(&tf!(
                    "{}: secure session could not be set up — the other side may be on an incompatible version.",
                    who
                ));
            }
            // A rejected group update is shown to the user.
            "group_update_failed" => {
                let name = self.group_name(&event.string("group_id"));
                self.toast(&tf!(
                    "{}: a group update was rejected and not applied.",
                    name
                ));
            }
            "device_change" | "device_linked" | "group_updated" | "member_left"
            | "profile_update" => {
                // `device_linked` is also one of the two moments the archive
                // root key can arrive from a sibling — see
                // `persist_archive_key_if_new`. It has to be called here
                // rather than in its own arm, because match arms do not fall
                // through and this arm already claims the event.
                self.persist_archive_key_if_new();
                self.refresh_caches();
            }
            _ => {}
        }
    }

    /// Stores the archive root key on disk the first time it appears.
    ///
    /// A secondary device receives it from a sibling over the encrypted sync
    /// channel, long after the vault passphrase has left memory. The core
    /// holds it in memory only, so without this the key would have to be
    /// re-learned on every launch — and a restart before the next sync would
    /// leave the server-side archive unreadable on this machine.
    fn persist_archive_key_if_new(self: &Rc<Self>) {
        // this runs inside the event dispatcher, so `core::archive_root_key()`
        // must not take the shared core lock on the GTK thread: a poll round
        // holding the lock would stall the whole UI. The key
        // comparison and the file write are just as safe off-thread.
        let data_dir = self.data_dir.clone();
        run_in_background(
            // The file read, compare and fsync'd write stay off the GTK thread too.
            move || {
                // Also when the key changed: the primary device replaces it
                // when it revokes a device.
                let ark = core::archive_root_key()?;
                if matches!(crate::secrets::load_archive_key(&data_dir), Ok(Some(k)) if k == ark) {
                    return None;
                }
                crate::secrets::store_archive_key(&data_dir, &ark).err()
            },
            |error: Option<String>| {
                if let Some(e) = error {
                    eprintln!("could not store the archive root key: {e}");
                }
            },
        );
    }

    /// Notifications shown even while the chat is open. Security alerts (see `device_alert`) must be visible no matter where the user is.
    fn notify_always(self: &Rc<Self>, id: &str, title: &str, body: &str) {
        // Notification content is always hidden (owner decision): no names or text.
        let hide = true;
        let (title, body) = if hide {
            ("Typeon", t("Security notice"))
        } else {
            (title, body)
        };
        post_notification(
            &self.application,
            id,
            title,
            body,
            gio::NotificationPriority::High,
        );
    }

    fn notify_if_away(self: &Rc<Self>, conversation_id: &str, title: &str, body: &str) {
        self.notify_if_away_as(conversation_id, title, body, false);
    }

    /// `mention`: a group message that @mentions me, shown at high priority.
    fn notify_if_away_as(
        self: &Rc<Self>,
        conversation_id: &str,
        title: &str,
        body: &str,
        mention: bool,
    ) {
        let body = util::quote_plain(body);
        let priority = if mention {
            gio::NotificationPriority::High
        } else {
            gio::NotificationPriority::Normal
        };
        // The setting hides who wrote and what: the title is a contact or group name.
        let hidden = if mention {
            t("You were mentioned in a group")
        } else {
            t("New message")
        };
        // One notification id per conversation, so a burst of messages
        // replaces itself instead of stacking up a wall of popups.
        self.notify_if_away_text(
            conversation_id,
            conversation_id,
            title,
            &body,
            hidden,
            priority,
        );
    }

    fn summary_counts(&self) -> (u64, u64) {
        SUMMARY_COUNTS.with(|c| {
            let m = c.borrow();
            (m.values().sum(), m.len() as u64)
        })
    }

    fn note_arrival(&self, conversation_id: &str) {
        SUMMARY_COUNTS.with(|c| *c.borrow_mut().entry(conversation_id.to_string()).or_insert(0) += 1);
    }

    /// True when the conversation had counted, unannounced arrivals.
    fn note_read(&self, conversation_id: &str) -> bool {
        SUMMARY_COUNTS.with(|c| c.borrow_mut().remove(conversation_id).is_some())
    }

    /// The conversation was read here or on a sibling: its count leaves the
    /// summary. A smaller count is updated silently (low priority, no
    /// Windows balloon); none left withdraws the summary.
    pub fn conversation_read(&self, conversation_id: &str) {
        withdraw_notification(&self.application, conversation_id);
        if self.note_read(conversation_id) {
            self.post_summary(None);
        }
    }

    /// The single, content-free notification: `alert` = (title, priority)
    /// for a new arrival, `None` for a silent count update.
    fn post_summary(&self, alert: Option<(&str, gio::NotificationPriority)>) {
        let (total, chats) = self.summary_counts();
        if total == 0 {
            withdraw_notification(&self.application, "summary-all");
            return;
        }
        let body = crate::i18n::fill(
            crate::i18n::plural("{} new message from {} chat", "{} new messages from {} chats", total),
            &[&total as &dyn std::fmt::Display, &chats as &dyn std::fmt::Display],
        );
        match alert {
            Some((title, priority)) => {
                post_notification(&self.application, "summary-all", title, &body, priority)
            }
            // A balloon cannot update silently; the next arrival shows the right count.
            #[cfg(windows)]
            None => {}
            #[cfg(not(windows))]
            None => post_notification(
                &self.application,
                "summary-all",
                "Typeon",
                &body,
                gio::NotificationPriority::Low,
            ),
        }
    }

    /// `conversation_id` decides "already looking at it". Content is always
    /// hidden: one summary notification titled `hidden_body` with the counts.
    fn notify_if_away_text(
        self: &Rc<Self>,
        conversation_id: &str,
        notification_id: &str,
        title: &str,
        body: &str,
        hidden_body: &str,
        priority: gio::NotificationPriority,
    ) {
        let _ = (notification_id, title, body);
        let is_open = self
            .active_conversation
            .borrow()
            .as_deref()
            .map(|open| open == conversation_id)
            .unwrap_or(false);
        // Only the main window shows the open chat; a focused whiteboard or
        // call window does not.
        let is_focused = self.window().is_some_and(|window| window.is_active());
        // Visible and focused means the user is already looking at it.
        // A locked window is not: the content is hidden behind the lock
        // page, so a message that arrives then must still be announced.
        if is_open && is_focused && !self.locked.get() {
            self.conversation_read(conversation_id);
            return;
        }
        self.note_arrival(conversation_id);
        self.post_summary(Some((hidden_body, priority)));
    }

    // --- name resolution ---

    pub fn refresh_caches(self: &Rc<Self>) {
        let app = self.clone();
        run_in_background(
            || (core::list_contacts(), core::list_groups()),
            move |(contacts, groups)| {
                app.prefs
                    .borrow_mut()
                    .prune_conversations(&contacts, &groups);
                *app.contacts.borrow_mut() = contacts;
                *app.groups.borrow_mut() = groups;
            },
        );
    }

    /// Contacts are keyed by identity, but events carry a device fingerprint,
    /// so this checks the active device of each contact. A fingerprint we have
    /// no contact for falls back to its short form.
    /// `base` with this identity's local callsign after it, when one is
    /// set (`"Ada-ada"`, the `{username}-{sign}` chat-list format). The
    /// single place display names gain callsigns.
    pub fn with_nickname(&self, identity_id: &str, base: &str) -> String {
        match self.prefs.borrow().nickname(identity_id) {
            Some(nick) if !nick.is_empty() && nick != base => format!("{base}-{nick}"),
            _ => base.to_string(),
        }
    }

    pub fn contact_name(&self, fingerprint: &str) -> String {
        for contact in self.contacts.borrow().iter() {
            if contact.active_device_fingerprint.as_deref() == Some(fingerprint) {
                return self.with_nickname(&contact.identity_id, &contact.display_name);
            }
        }
        util::short_fingerprint(fingerprint)
    }

    pub fn identity_name(&self, identity_id: &str) -> String {
        if identity_id.is_empty() {
            return String::new();
        }
        if *self.own_identity_id.borrow() == identity_id {
            return t("You").to_string();
        }
        for contact in self.contacts.borrow().iter() {
            if contact.identity_id == identity_id {
                return self.with_nickname(&contact.identity_id, &contact.display_name);
            }
        }
        util::short_fingerprint(identity_id)
    }

    /// Reports the unread-chat count to the tray: the tooltip on Windows
    /// (`win::set_tray_unread`); on Linux there is no tray in this client
    /// (the window hides in the background), so the count goes in the
    /// window title instead.
    pub fn set_tray_unread(&self, count: u32) {
        #[cfg(windows)]
        crate::win::set_tray_unread(count);
        #[cfg(not(windows))]
        {
            if let Some(window) = self.window() {
                let title = if count == 0 {
                    "Typeon".to_string()
                } else {
                    crate::i18n::fill(
                        crate::i18n::t("Typeon · {} unread"),
                        &[&count as &dyn std::fmt::Display],
                    )
                };
                window.set_title(Some(&title));
            }
        }
    }

    pub fn group_name(&self, group_id: &str) -> String {
        for group in self.groups.borrow().iter() {
            if group.group_id == group_id {
                return group.name.clone();
            }
        }
        t("Group").to_string()
    }

    /// Avatar bytes for a contact, looked up by identity id.
    pub fn identity_avatar(&self, identity_id: &str) -> Option<String> {
        self.contacts
            .borrow()
            .iter()
            .find(|contact| contact.identity_id == identity_id)
            .and_then(|contact| contact.avatar_hex.clone())
    }

    // --- UI helpers ---

    pub fn toast(&self, message: &str) {
        if let Some(overlay) = self.toasts.borrow().as_ref() {
            // Toast titles are Pango markup; callers pass peer-chosen names.
            overlay.add_toast(adw::Toast::new(&gtk::glib::markup_escape_text(message)));
        }
    }

    pub fn window(&self) -> Option<adw::ApplicationWindow> {
        self.window.borrow().clone()
    }

    /// The user is looking at the main window: shown, focused, not
    /// minimised, not behind the idle lock and not idle. Read receipts are
    /// only sent while this holds.
    pub fn is_watching(&self) -> bool {
        if self.locked.get() || util::now_ms().saturating_sub(self.last_input.get()) >= IDLE_LOCK_MS
        {
            return false;
        }
        self.window().is_some_and(|window| {
            let minimized = window
                .surface()
                .and_downcast::<gtk::gdk::Toplevel>()
                .is_some_and(|toplevel| {
                    toplevel
                        .state()
                        .contains(gtk::gdk::ToplevelState::MINIMIZED)
                });
            window.is_visible() && window.is_active() && !minimized
        })
    }
}

/// No input for this long counts as away: the idle lock engages (passphrase
/// vault) and read receipts wait.
pub const IDLE_LOCK_MS: u64 = 10 * 60 * 1000;

/// Starts the once-a-second poll on a worker thread and pumps its output into
/// the main loop. Also drives the periodic name-cache refresh.
pub fn start_poll_loop(app: &Rc<App>) {
    crate::update::start(app);
    // Generous buffer: `send_blocking` below would otherwise stall this
    // thread (and with it the swarm) whenever the GTK loop is busy in a
    // modal dialog or a heavy rebuild.
    let (sender, receiver) = async_channel::bounded::<Vec<String>>(1024);

    std::thread::spawn(move || loop {
        // A remote unlink (`self_revoked`) deletes the whole data directory;
        // the poll loop must stop touching the (now-gone) database first —
        // see `stop_poll_loop`.
        if POLL_STOP.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        // This call is not just a mailbox drain — it is what advances the
        // swarm, retries pending messages and services downloads, so it has to
        // run on every tick even when nothing comes back.
        // This thread is the only thing advancing the core; a panic here
        // must not kill it silently (window alive, sends/receives dead).
        // Report it exactly like a core-caught panic and keep polling.
        let events = match std::panic::catch_unwind(core::poll_network) {
            Ok(events) => events,
            Err(_) => {
                log::error!("poll round panicked; continuing (see the core log)");
                if sender
                    .try_send(vec![r#"{"type":"core_panic"}"#.to_string()])
                    .is_err()
                {
                    // The dispatcher reports it to the user once per process.
                    let _ = sender.send_blocking(vec![r#"{"type":"core_panic"}"#.to_string()]);
                }
                Vec::new()
            }
        };
        if !events.is_empty() && sender.send_blocking(events).is_err() {
            // Receiver gone: the app is shutting down.
            break;
        }
        // Returns early on swarm activity or when the UI touches the core
        // (e.g. a sent message), so traffic is not held back to the next tick.
        if std::panic::catch_unwind(|| core::wait_for_network_activity(1000)).is_err() {
            log::error!("wait_for_network_activity panicked; continuing");
        }
    });

    let dispatcher = app.clone();
    glib::spawn_future_local(async move {
        while let Ok(batch) = receiver.recv().await {
            for raw in batch {
                dispatcher.dispatch(&raw);
            }
        }
    });

    let refresher = app.clone();
    glib::timeout_add_seconds_local(15, move || {
        // Name changes arrive as events (see `apply_side_effects`); in the
        // background this full re-read (avatars included) is skipped.
        if !POWER_SAVING.load(std::sync::atomic::Ordering::Relaxed) {
            refresher.refresh_caches();
        }
        // Read-state marking is deferred (see `Prefs::flush`); this is where it
        // actually reaches disk.
        refresher.prefs.borrow_mut().flush();
        glib::ControlFlow::Continue
    });

    // Window in the background for a minute: skip the cache refresh above.
    // Active again: off at once.
    const POWER_SAVE_AFTER_IDLE_MS: u64 = 60_000;
    let power_saving = Cell::new(false);
    let inactive_since = Cell::new(0u64);
    let saver = app.clone();
    glib::timeout_add_seconds_local(10, move || {
        let active = saver
            .window()
            .map(|window| window.is_active())
            .unwrap_or(false);
        let now = util::now_ms();
        if active {
            inactive_since.set(0);
            if power_saving.replace(false) {
                set_power_save(false);
            }
        } else if inactive_since.get() == 0 {
            inactive_since.set(now);
        } else if !power_saving.get()
            && now.saturating_sub(inactive_since.get()) >= POWER_SAVE_AFTER_IDLE_MS
        {
            power_saving.set(true);
            set_power_save(true);
        }
        glib::ControlFlow::Continue
    });

    // The Android client force-reconnects immediately on a network change
    // (Wi-Fi <-> cellular, VPN toggling) instead of waiting for the ~15s
    // periodic reconnect sweep or a ping failure to notice a dead connection
    // (see `P2PService.observeNetworkChangesForReconnect`/`notifyNetworkChanged`).
    // This desktop client has no equivalent: without a foreground-service
    // model to keep things warm, it relies entirely on the slower generic
    // path, so switching networks or waking from suspend takes noticeably
    // longer to recover than on Android. `gio::NetworkMonitor` is GLib's
    // idiomatic source for exactly this signal.
    let monitor = gio::NetworkMonitor::default();
    // the same monitor reports whether the link is metered — the state
    // Android feeds from ConnectivityManager (`P2PLib.setMeteredNetwork`).
    // Once at startup, then every time the flag flips. The core call takes the
    // lock, so `set_metered` moves it to a worker thread.
    set_metered(monitor.is_network_metered());
    monitor.connect_network_metered_notify(|monitor| {
        set_metered(monitor.is_network_metered());
    });
    monitor.connect_network_changed(|_monitor, available| {
        if available {
            // Off the GTK main loop: this takes the core's global lock and
            // can start a dial round — exactly why the Android side runs it
            // on a background thread (`notifyNetworkChangedInBackground`).
            // Inline it would freeze the UI whenever a poll round holds the
            // lock at the same moment.
            // One worker at a time; events arriving meanwhile coalesce into
            // one more run (a flapping link does not stack lock waiters).
            use std::sync::atomic::{AtomicBool, Ordering};
            static BUSY: AtomicBool = AtomicBool::new(false);
            static AGAIN: AtomicBool = AtomicBool::new(false);
            if BUSY.swap(true, Ordering::AcqRel) {
                AGAIN.store(true, Ordering::Release);
            } else {
                std::thread::spawn(|| loop {
                    core::notify_network_changed();
                    if !AGAIN.swap(false, Ordering::AcqRel) {
                        BUSY.store(false, Ordering::Release);
                        // An event landing right after the check above.
                        if AGAIN.load(Ordering::Acquire) && !BUSY.swap(true, Ordering::AcqRel) {
                            continue;
                        }
                        break;
                    }
                });
            }
        }
    });
    // Leaked deliberately: this connection must outlive `start_poll_loop`
    // (there is exactly one, made once at startup, for the app's entire
    // lifetime) — dropping the local wrapper here would only be safe if some
    // other owner were guaranteed to keep the underlying GObject singleton
    // alive, which the API does not promise.
    std::mem::forget(monitor);
}

/// Window idle on/off, driven by the window watcher in `start_poll_loop`.
fn set_power_save(enabled: bool) {
    POWER_SAVING.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// metered link or not (see `core::set_metered`) — worker thread: it
/// takes the core lock.
/// Workers apply one at a time and always the latest value, so a flapping
/// link cannot leave an older value applied last.
pub fn set_metered(metered: bool) {
    static LATEST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static APPLY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LATEST.store(metered, std::sync::atomic::Ordering::Relaxed);
    std::thread::spawn(|| {
        let _one_at_a_time = APPLY.lock();
        core::set_metered(LATEST.load(std::sync::atomic::Ordering::Relaxed));
    });
}

/// A disappearing message's content never goes into a notification (it would outlive the message there).
fn shown_text(event: &Event, text: String) -> String {
    if event.number("expire_secs") > 0 {
        t("Disappearing message").to_string()
    } else {
        text
    }
}

/// One desktop notification, replacing any earlier one with the same `id`.
/// Windows: a balloon on Typeon's own tray icon (`win::notify`); GLib's win32
/// backend would put a second, menu-less icon in the tray.
pub fn post_notification(
    application: &adw::Application,
    id: &str,
    title: &str,
    body: &str,
    priority: gio::NotificationPriority,
) {
    #[cfg(windows)]
    {
        let _ = (application, id, priority);
        crate::win::notify(title, body);
    }
    #[cfg(not(windows))]
    {
        let notification = gio::Notification::new(title);
        // Servers with body-markup / body-hyperlinks / body-images render the
        // body: peer text must not become links or remote image fetches.
        // (Windows balloons are plain text.)
        notification.set_body(Some(glib::markup_escape_text(body).as_str()));
        notification.set_priority(priority);
        application.send_notification(Some(id), &notification);
    }
}

/// Windows: no-op (a balloon dismisses itself; withdrawing through GLib would
/// create its tray icon).
pub fn withdraw_notification(application: &adw::Application, id: &str) {
    #[cfg(not(windows))]
    application.withdraw_notification(id);
    #[cfg(windows)]
    let _ = (application, id);
}

/// Runs `work` off the main thread and hands the result back on it. Used for
/// the handful of core calls that are genuinely slow — network start, file
/// encryption, recovery export — so the window never freezes.
pub fn run_in_background<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    then: impl FnOnce(T) + 'static,
) {
    let (sender, receiver) = async_channel::bounded::<T>(1);
    std::thread::spawn(move || {
        let _ = sender.send_blocking(work());
    });
    glib::spawn_future_local(async move {
        if let Ok(result) = receiver.recv().await {
            then(result);
        }
    });
}
