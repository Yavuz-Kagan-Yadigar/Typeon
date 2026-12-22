//! Modal flows that do not deserve a screen of their own: context menus,
//! confirmations, pairing, linked devices, the pending-message queue and the
//! security alert that fires when a contact's device keys change.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::app::App;
use crate::core;
use crate::i18n::t;
use crate::qr;
use crate::ui::window::{Conversation, MainUi};
use crate::util;

/// Two-button confirmation. `destructive` styles the accept button red and is
/// what every irreversible action here uses.
pub fn confirm(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    accept_label: &str,
    destructive: bool,
    on_accept: impl Fn() + 'static,
) {
    let Some(window) = app.window() else { return };
    let dialog = adw::MessageDialog::new(Some(&window), Some(heading), Some(body));
    dialog.add_response("cancel", t("Cancel"));
    dialog.add_response("accept", accept_label);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance(
        "accept",
        if destructive {
            adw::ResponseAppearance::Destructive
        } else {
            adw::ResponseAppearance::Suggested
        },
    );
    dialog.connect_response(None, move |_, response| {
        if response == "accept" {
            on_accept();
        }
    });
    dialog.present();
}

/// Single-line text prompt; `on_submit` gets the trimmed text.
pub fn prompt(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    accept_label: &str,
    on_submit: impl Fn(String) + 'static,
) {
    prompt_impl(
        app,
        heading,
        body,
        placeholder,
        initial,
        accept_label,
        false,
        false,
        on_submit,
    );
}

/// Like `prompt`, but an empty entry is submitted too (clears an optional value).
pub fn prompt_clearable(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    accept_label: &str,
    on_submit: impl Fn(String) + 'static,
) {
    prompt_impl(
        app,
        heading,
        body,
        placeholder,
        initial,
        accept_label,
        false,
        true,
        on_submit,
    );
}

/// Like `prompt`, but the entered text is masked (a pairing/join code is a
/// bearer secret and must not sit readable on screen).
pub fn prompt_masked(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    accept_label: &str,
    on_submit: impl Fn(String) + 'static,
) {
    prompt_impl(
        app,
        heading,
        body,
        placeholder,
        initial,
        accept_label,
        true,
        false,
        on_submit,
    );
}

fn prompt_impl(
    app: &Rc<App>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    accept_label: &str,
    masked: bool,
    allow_empty: bool,
    on_submit: impl Fn(String) + 'static,
) {
    let Some(window) = app.window() else { return };
    let (field_widget, get_text): (gtk::Widget, Box<dyn Fn() -> String>) = if masked {
        let entry = gtk::PasswordEntry::builder()
            .placeholder_text(placeholder)
            .text(initial)
            .activates_default(true)
            .show_peek_icon(true)
            .build();
        let entry_for_text = entry.clone();
        (
            entry.upcast(),
            Box::new(move || entry_for_text.text().to_string()),
        )
    } else {
        let entry = gtk::Entry::builder()
            .placeholder_text(placeholder)
            .text(initial)
            .activates_default(true)
            .build();
        let entry_for_text = entry.clone();
        (
            entry.upcast(),
            Box::new(move || entry_for_text.text().to_string()),
        )
    };

    let dialog = adw::MessageDialog::new(Some(&window), Some(heading), Some(body));
    dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&field_widget)));
    dialog.add_response("cancel", t("Cancel"));
    dialog.add_response("accept", accept_label);
    dialog.set_default_response(Some("accept"));
    dialog.set_close_response("cancel");
    dialog.set_response_appearance("accept", adw::ResponseAppearance::Suggested);
    dialog.connect_response(None, move |_, response| {
        if response != "accept" {
            return;
        }
        let text = get_text().trim().to_string();
        if allow_empty || !text.is_empty() {
            on_submit(text);
        }
    });
    dialog.present();
}

/// Mute-duration picker (Android's per-chat mute lengths). `keys` are every
/// key form of the conversation (pin key + conversation key); the mute is
/// written under all of them so notifications match whichever arrives.
fn mute_duration_dialog(app: &Rc<App>, keys: Vec<String>, on_done: Rc<dyn Fn()>) {
    let Some(window) = app.window() else { return };
    let dialog = adw::MessageDialog::new(Some(&window), Some(t("Mute chat")), None);
    for (id, label) in [
        ("m1h", t("1 hour")),
        ("m6h", t("6 hours")),
        ("m1d", t("1 day")),
        ("m1w", t("1 week")),
        ("forever", t("Forever")),
    ] {
        dialog.add_response(id, label);
    }
    dialog.add_response("cancel", t("Cancel"));
    dialog.set_close_response("cancel");
    let app = app.clone();
    dialog.connect_response(None, move |_, response| {
        let now = util::now_ms();
        let until = match response {
            "m1h" => now.saturating_add(3_600_000),
            "m6h" => now.saturating_add(6 * 3_600_000),
            "m1d" => now.saturating_add(86_400_000),
            "m1w" => now.saturating_add(7 * 86_400_000),
            "forever" => u64::MAX,
            _ => return,
        };
        {
            let mut prefs = app.prefs.borrow_mut();
            for key in &keys {
                prefs.set_muted(key, until);
            }
        }
        on_done();
    });
    dialog.present();
}

// --- chat list context menu ---

#[allow(clippy::too_many_arguments)]
pub fn chat_context_menu(
    main: &Rc<MainUi>,
    anchor: &impl IsA<gtk::Widget>,
    conversation: &Conversation,
    pin_key: &str,
    pinned: bool,
    archived: bool,
    unread_marked: bool,
    muted: bool,
    x: f64,
    y: f64,
    // Pinning is a local `Prefs` change with no core event behind it, so
    // without this the chat list only picked the new order/badge up on its
    // next 30s backstop tick or the next app launch — the caller passes its
    // own list-rebuild closure so this can ask for one immediately.
    on_pin_toggled: Rc<dyn Fn()>,
) {
    let (popover, items) = crate::ui::widgets::menu_popover();
    popover.set_has_arrow(false);
    popover.set_parent(anchor.as_ref());
    popover.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
    popover.set_position(gtk::PositionType::Right); // right of the pointer; GTK flips it without room
                                                    // A popover parented to a row must be unparented when it closes, or GTK
                                                    // warns and the row keeps it alive forever.
    popover.connect_closed(|popover| popover.unparent());

    let mut entries: Vec<(&str, String, bool, Box<dyn Fn()>)> = Vec::new();

    {
        let main = main.clone();
        let pin_key = pin_key.to_string();
        let on_pin_toggled = on_pin_toggled.clone();
        entries.push((
            "view-pin-symbolic",
            if pinned {
                t("Unpin chat")
            } else {
                t("Pin chat")
            }
            .to_string(),
            false,
            Box::new(move || {
                main.app.prefs.borrow_mut().set_pinned(&pin_key, !pinned);
                on_pin_toggled();
            }),
        ));
    }

    {
        // Local list organisation, like pinning: prefs only, no core traffic.
        let main = main.clone();
        let pin_key = pin_key.to_string();
        let on_pin_toggled = on_pin_toggled.clone();
        entries.push((
            "folder-symbolic",
            if archived {
                t("Unarchive chat")
            } else {
                t("Archive chat")
            }
            .to_string(),
            false,
            Box::new(move || {
                main.app
                    .prefs
                    .borrow_mut()
                    .set_archived(&pin_key, !archived);
                on_pin_toggled();
            }),
        ));
    }
    {
        let main = main.clone();
        let pin_key = pin_key.to_string();
        let on_pin_toggled = on_pin_toggled.clone();
        entries.push((
            "mail-unread-symbolic",
            if unread_marked {
                t("Mark as read")
            } else {
                t("Mark as unread")
            }
            .to_string(),
            false,
            Box::new(move || {
                main.app
                    .prefs
                    .borrow_mut()
                    .set_unread_marked(&pin_key, !unread_marked);
                on_pin_toggled();
            }),
        ));
    }

    {
        // Per-chat mute (local Prefs, like pinning): notifications for this
        // chat stay silent until the chosen time; messages still arrive.
        let main = main.clone();
        let pin_key = pin_key.to_string();
        let conv_key = conversation.key();
        let on_pin_toggled = on_pin_toggled.clone();
        entries.push((
            if muted {
                "audio-volume-high-symbolic"
            } else {
                "audio-volume-muted-symbolic"
            },
            if muted {
                t("Unmute chat")
            } else {
                t("Mute chat")
            }
            .to_string(),
            false,
            Box::new(move || {
                if muted {
                    let mut prefs = main.app.prefs.borrow_mut();
                    prefs.set_muted(&pin_key, 0);
                    prefs.set_muted(&conv_key, 0);
                    drop(prefs);
                    on_pin_toggled();
                } else {
                    let mut keys = vec![pin_key.clone(), conv_key.clone()];
                    keys.dedup();
                    mute_duration_dialog(&main.app, keys, on_pin_toggled.clone());
                }
            }),
        ));
    }

    // Clearing a group's history goes through the same core call (it dispatches on the id).
    let clear_key = match conversation {
        Conversation::Direct { contact_id, .. } => contact_id.clone(),
        Conversation::Group { group_id, .. } => group_id.clone(),
    };
    {
        let main = main.clone();
        let contact_id = clear_key.clone();
        let body = match conversation {
            Conversation::Direct { name, .. } => tf!(
                "Deletes the local messages and attachments for {}. You stay \
                 paired and can keep messaging.",
                name
            ),
            Conversation::Group { name, .. } => tf!(
                "Deletes the local messages and attachments of {} on this computer. You stay in the group.",
                name
            ),
        };
        let conversation = conversation.clone();
        entries.push((
            "user-trash-symbolic",
            t("Clear chat history").to_string(),
            true,
            Box::new(move || {
                let main = main.clone();
                let contact_id = contact_id.clone();
                let conversation = conversation.clone();
                let body = body.clone();
                confirm(
                    &main.app.clone(),
                    t("Clear this chat?"),
                    &body,
                    t("Clear"),
                    true,
                    move || {
                        let main = main.clone();
                        let contact_id = contact_id.clone();
                        let conversation = conversation.clone();
                        // Core calls take the shared core lock the poll
                        // thread can hold for seconds — off the GTK thread.
                        crate::app::run_in_background(
                            move || core::clear_chat_history(&contact_id),
                            move |result| match result {
                                Ok(()) => {
                                    main.reload_if_open(&conversation);
                                    main.app.toast(t("Chat history cleared."));
                                }
                                Err(error) => main.app.toast(&error),
                            },
                        );
                    },
                );
            }),
        ));
    }

    match conversation {
        Conversation::Direct {
            contact_id, name, ..
        } => {
            {
                let main = main.clone();
                let contact_id = contact_id.clone();
                let name = name.clone();
                let conversation = conversation.clone();
                entries.push((
                    "edit-delete-symbolic",
                    t("Delete contact").to_string(),
                    true,
                    Box::new(move || {
                        let main = main.clone();
                        let contact_id = contact_id.clone();
                        let conversation = conversation.clone();
                        confirm(
                            &main.app.clone(),
                            t("Delete this contact?"),
                            &tf!(
                                "Removes {} completely, including the ratchet session. You will \
                                 need a fresh QR or manual pairing to message them again.",
                                name
                            ),
                            t("Delete"),
                            true,
                            move || {
                                let main = main.clone();
                                let contact_id = contact_id.clone();
                                let conversation = conversation.clone();
                                crate::app::run_in_background(
                                    move || core::delete_contact(&contact_id),
                                    move |result| match result {
                                        Ok(deleted) => {
                                            main.close_if_open(&conversation);
                                            main.refresh_chats();
                                            main.app.toast(if deleted {
                                                t("Contact deleted.")
                                            } else {
                                                t("Chat deleted. The contact stays as a group member while you share a group.")
                                            });
                                        }
                                        Err(error) => main.app.toast(&error),
                                    },
                                );
                            },
                        );
                    }),
                ));
            }
        }
        // Leaving or deleting a group is done on the phone only (the core refuses both on a linked device).
        Conversation::Group { .. } => {}
    }

    for (icon, label, destructive, action) in entries {
        let button = crate::ui::widgets::menu_item(icon, label.as_str());
        if destructive {
            button.add_css_class("destructive-action");
        }
        let popover = popover.clone();
        button.connect_clicked(move |_| {
            popover.popdown();
            action();
        });
        items.append(&button);
    }

    popover.popup();
}

// --- pairing ---

/// Adds a contact from a pasted manual code. There is no camera path here on
/// purpose: a desktop rarely has a usable one, and the manual code carries the
/// exact same payload as the QR (`identity|fingerprint|nonce|name|rendezvous`).
pub fn add_contact(app: &Rc<App>) {
    let app_for_submit = app.clone();
    prompt_masked(
        app,
        t("Add a contact"),
        t("Paste the code from the other person's \"My contact code\" screen."),
        "identity|fingerprint|nonce|name|/ip4/…",
        "",
        t("Add"),
        move |text| {
            // Core lock — the poll thread can hold it for seconds — so the
            // manual-entry processing runs off the GTK thread and the UI only
            // reports the result.
            let app = app_for_submit.clone();
            crate::app::run_in_background(
                move || core::process_manual_entry(&text),
                move |result| match result {
                    Ok(peer) => {
                        app.refresh_caches();
                        app.toast(&tf!(
                            "Pairing with {} — this finishes once both devices are reachable.",
                            peer.device_name
                        ));
                    }
                    Err(error) => app.toast(&tf!("Could not add contact: {}", error)),
                },
            );
        },
    );
}

/// Shows this device's own pairing QR and manual code, so someone else can add
/// us. The rendezvous address is only known once the swarm is listening, hence
/// the retry.
pub fn show_own_code(app: &Rc<App>) {
    let Some(window) = app.window() else { return };

    let qr_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .halign(gtk::Align::Center)
        .width_request(280)
        .height_request(280)
        .build();

    let code_label = gtk::Label::builder()
        .label(t("Waiting for a network address…"))
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .selectable(true)
        .xalign(0.0)
        .build();
    code_label.add_css_class("monospace");
    code_label.add_css_class("caption");

    let copy = gtk::Button::builder()
        .label(t("Copy code"))
        .halign(gtk::Align::Center)
        .sensitive(false)
        .build();
    copy.add_css_class("pill");

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(18)
        .margin_bottom(18)
        .margin_start(18)
        .margin_end(18)
        .build();
    content.append(&qr_slot);
    // Core lock: filled in from a worker, hidden until it arrives.
    let safety = gtk::Label::new(None);
    safety.add_css_class("dim-label");
    safety.set_visible(false);
    content.append(&safety);
    crate::app::run_in_background(
        || core::identity_short_code().unwrap_or_default(),
        move |short_code| {
            if !short_code.is_empty() {
                safety.set_label(&tf!("Safety number: {}", util::ltr(&short_code)));
                safety.set_visible(true);
            }
        },
    );
    content.append(&code_label);
    content.append(&copy);

    let header = adw::HeaderBar::new();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(
        &gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&content)
            .build(),
    ));

    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("My contact code"))
        .default_width(420)
        .default_height(620)
        .content(&toolbar)
        .build();

    {
        let qr_slot = qr_slot.clone();
        let code_label = code_label.clone();
        let copy = copy.clone();
        let dialog = dialog.clone();
        let attempts = std::cell::Cell::new(0u32);
        let in_flight = Rc::new(std::cell::Cell::new(false));
        glib::timeout_add_local(std::time::Duration::from_millis(500), move || {
            if !dialog.is_visible() {
                return glib::ControlFlow::Break;
            }
            // Every tick for 20 s, then every 5 s until the address appears.
            let attempts_now = attempts.get() + 1;
            attempts.set(attempts_now);
            if attempts_now > 40 && attempts_now % 10 != 0 {
                return glib::ControlFlow::Continue;
            }
            // The core lock can be held for seconds: query off the GTK thread.
            if in_flight.replace(true) {
                return glib::ControlFlow::Continue;
            }
            let (qr_slot, code_label, copy, in_flight) = (
                qr_slot.clone(),
                code_label.clone(),
                copy.clone(),
                in_flight.clone(),
            );
            crate::app::run_in_background(
                || {
                    let address = core::node_address();
                    if address.is_empty() {
                        return None;
                    }
                    let manual = core::manual_add_code(&address);
                    let payload = core::generate_qr_packet(&address);
                    Some((manual, payload))
                },
                move |found| {
                    in_flight.set(false);
                    let Some((manual, payload)) = found else {
                        if attempts_now >= 40 {
                            code_label
                                .set_label(t("No listening address yet — check your connection."));
                        }
                        return;
                    };
                    in_flight.set(true); // done: no more queries
                    if !manual.is_empty() {
                        code_label.set_label(&manual);
                        copy.set_sensitive(true);
                        // Take the button from the callback argument rather
                        // than capturing a clone — capturing would make the
                        // button own a closure that owns the button.
                        copy.connect_clicked(move |button| {
                            // The pairing code is a bearer secret while its nonce is valid (24 h): mark it
                            // so clipboard managers do not record/preview it.
                            let text = gtk::gdk::ContentProvider::for_value(&manual.to_value());
                            let hint = gtk::gdk::ContentProvider::for_bytes(
                                "x-kde-passwordManagerHint",
                                &glib::Bytes::from_static(b"secret"),
                            );
                            let _ = button.clipboard().set_content(Some(
                                &gtk::gdk::ContentProvider::new_union(&[text, hint]),
                            ));
                        });
                    }
                    if let Some(widget) = qr::qr_widget(&payload) {
                        qr_slot.append(&widget);
                    }
                },
            );
            glib::ControlFlow::Continue
        });
    }

    dialog.present();
}

// --- groups ---

pub fn create_group(main: &Rc<MainUi>) {
    let main = main.clone();
    prompt(
        &main.app.clone(),
        t("New group"),
        t("Members are invited afterwards, from inside the group."),
        t("Group name"),
        "",
        t("Create"),
        move |name| {
            // Core lock: off the GTK thread.
            let main = main.clone();
            let work_name = name.clone();
            crate::app::run_in_background(
                move || core::create_group(&work_name),
                move |result| match result {
                    Ok(group_id) => {
                        main.app.refresh_caches();
                        main.open_conversation(Conversation::Group { group_id, name });
                    }
                    Err(error) => main
                        .app
                        .toast(&tf!("Could not create the group: {}", error)),
                },
            );
        },
    );
}

// --- linked devices (spec 1.5 / 1.6) ---

pub fn linked_devices(app: &Rc<App>) {
    let Some(window) = app.window() else { return };

    let group = adw::PreferencesGroup::builder()
        .title(t("Devices on your account"))
        .description(t(
            "Each device holds its own keys. Revoke a device from your phone.",
        ))
        .build();

    let page = adw::PreferencesPage::new();
    page.add(&group);

    let header = adw::HeaderBar::new();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&page));

    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Linked devices"))
        .default_width(480)
        .default_height(420)
        .content(&toolbar)
        .build();

    let rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::new(RefCell::new(Vec::new()));
    let rebuild: Rc<dyn Fn()> = {
        let app = app.clone();
        let group = group.clone();
        let rows = rows.clone();
        Rc::new(move || {
            let app = app.clone();
            let group = group.clone();
            let rows = rows.clone();
            // The core read takes the shared core lock; a poll round can hold
            // it for seconds, so it never runs on the GTK thread — not even
            // from the 3-second timer below.
            crate::app::run_in_background(core::list_linked_devices, move |devices| {
                for row in rows.borrow_mut().drain(..) {
                    group.remove(&row);
                }
                for device in devices {
                    let fingerprint =
                        util::ltr(&util::short_fingerprint(&device.device_fingerprint));
                    let subtitle = match (device.is_this_device, device.is_active) {
                        (true, true) => tf!("{} · this computer", fingerprint),
                        (true, false) => tf!("{} · this computer · revoked", fingerprint),
                        (false, false) => tf!("{} · revoked", fingerprint),
                        (false, true) => fingerprint,
                    };
                    let row = adw::ActionRow::builder()
                        .title(glib::markup_escape_text(&device.device_name).as_str())
                        .subtitle(subtitle.as_str())
                        .build();

                    // No "Revoke": only the phone (primary device) can revoke; a desktop is secondary.

                    // A revoked device stays listed until the user removes it here.
                    if !device.is_active {
                        let forget = gtk::Button::builder()
                            .label(t("Remove from list"))
                            .valign(gtk::Align::Center)
                            .build();
                        let app = app.clone();
                        let fingerprint = device.device_fingerprint.clone();
                        let (row_for_forget, group_for_forget, rows_for_forget) =
                            (row.clone(), group.clone(), rows.clone());
                        forget.connect_clicked(move |_| {
                            let (app, fingerprint) = (app.clone(), fingerprint.clone());
                            let (row, group, rows) = (
                                row_for_forget.clone(),
                                group_for_forget.clone(),
                                rows_for_forget.clone(),
                            );
                            crate::app::run_in_background(
                                move || core::forget_revoked_linked_device(&fingerprint),
                                move |result| match result {
                                    Ok(()) => {
                                        rows.borrow_mut().retain(|r| r != &row);
                                        group.remove(&row);
                                    }
                                    Err(error) => app.toast(&error),
                                },
                            );
                        });
                        row.add_suffix(&forget);
                    }

                    group.add(&row);
                    rows.borrow_mut().push(row);
                }
            });
        })
    };

    rebuild();
    {
        let rebuild = rebuild.clone();
        let dialog = dialog.clone();
        glib::timeout_add_seconds_local(3, move || {
            if !dialog.is_visible() {
                return glib::ControlFlow::Break;
            }
            // In the background or minimized: no core round-trip.
            if dialog.is_active() {
                rebuild();
            }
            glib::ControlFlow::Continue
        });
    }

    dialog.present();
}

// --- connection doctor & keyboard shortcuts ---

/// What this device's network is doing right now, from
/// `core::own_status`, plus the same immediate reconnect Settings offers.
/// Read-only apart from that button.
pub fn connection_doctor(app: &Rc<App>) {
    let Some(window) = app.window() else { return };

    let group = adw::PreferencesGroup::builder()
        .title(t("Connection doctor"))
        .description(t("What this device's network is doing right now."))
        .build();

    let tor = adw::ActionRow::builder()
        .title(t("Tor status"))
        .subtitle("…")
        .build();
    let peers = adw::ActionRow::builder()
        .title(t("Connected peers"))
        .subtitle("…")
        .build();
    let listening = adw::ActionRow::builder()
        .title(t("Listening"))
        .subtitle("…")
        .build();
    group.add(&tor);
    group.add(&peers);
    group.add(&listening);

    let reconnect = gtk::Button::builder()
        .label(t("Reconnect"))
        .valign(gtk::Align::Center)
        .build();
    {
        let app = app.clone();
        reconnect.connect_clicked(move |_| {
            crate::app::network_changed(true);
            app.toast(t("Reconnecting."));
        });
    }
    let reconnect_row = adw::ActionRow::builder()
        .title(t("Reconnect now"))
        .subtitle(t(
            "Retries every known device immediately, ignoring the backoff.",
        ))
        .build();
    reconnect_row.add_suffix(&reconnect);
    group.add(&reconnect_row);

    let page = adw::PreferencesPage::new();
    page.add(&group);
    let header = adw::HeaderBar::new();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&page));
    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Connection doctor"))
        .default_width(480)
        .default_height(360)
        .content(&toolbar)
        .build();

    let refresh = {
        let (tor, peers, listening) = (tor.clone(), peers.clone(), listening.clone());
        move || {
            let (tor, peers, listening) = (tor.clone(), peers.clone(), listening.clone());
            crate::app::run_in_background(core::own_status, move |status| {
                tor.set_subtitle(match status.tor_status.as_str() {
                    // The same words the header status indicator uses.
                    "ready" if status.node_mode => t("Connected via Tor · node"),
                    "ready" => t("Connected via Tor"),
                    "failed" => t("Tor failed"),
                    "disabled" => t("Tor is off"),
                    _ => t("Starting Tor…"),
                });
                peers.set_subtitle(&status.connected_peers.to_string());
                listening.set_subtitle(if status.listening { t("Yes") } else { t("No") });
            });
        }
    };
    refresh();
    {
        let refresh = refresh.clone();
        let dialog = dialog.clone();
        glib::timeout_add_seconds_local(5, move || {
            if !dialog.is_visible() {
                return glib::ControlFlow::Break;
            }
            if dialog.is_active() {
                refresh();
            }
            glib::ControlFlow::Continue
        });
    }

    dialog.present();
}

/// Every recorded call, newest first (core `call_history_all`): the desktop
/// side of the phone's Calls tab. A row of a chat that still exists opens it.
pub fn call_history(main: &Rc<MainUi>) {
    let app = main.app.clone();
    let Some(window) = app.window() else { return };
    let group = adw::PreferencesGroup::new();
    let page = adw::PreferencesPage::new();
    page.add(&group);
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(&page));
    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Call history"))
        .default_width(480)
        .default_height(560)
        .content(&toolbar)
        .build();
    dialog.present();

    let main = main.clone();
    let dialog_weak = dialog.downgrade();
    crate::app::run_in_background(core::call_history_all, move |calls| {
        if calls.is_empty() {
            group.add(&adw::ActionRow::builder().title(t("No calls yet.")).build());
            return;
        }
        for call in calls {
            let text = |key: &str| call[key].as_str().unwrap_or_default().to_string();
            let (chat_key, kind) = (text("chat_key"), text("kind"));
            let (group_id, identity_id) = (text("group_id"), text("identity_id"));
            let outgoing = call["outgoing"].as_bool().unwrap_or(false);
            let video = call["video"].as_bool().unwrap_or(false);
            let at = call["at_ms"].as_u64().unwrap_or(0);
            let duration = call["duration_ms"].as_i64().unwrap_or(0);

            let conversation = if !group_id.is_empty() {
                main.app
                    .groups
                    .borrow()
                    .iter()
                    .find(|g| g.group_id == group_id)
                    .map(|g| Conversation::Group {
                        group_id: g.group_id.clone(),
                        name: g.name.clone(),
                    })
            } else if !identity_id.is_empty() {
                main.app
                    .contacts
                    .borrow()
                    .iter()
                    .find(|c| c.identity_id == identity_id)
                    .and_then(|c| {
                        Some(Conversation::Direct {
                            fingerprint: c.active_device_fingerprint.clone()?,
                            contact_id: c.contact_id.clone(),
                            identity_id: c.identity_id.clone(),
                            name: c.display_name.clone(),
                        })
                    })
            } else {
                None
            };
            let name = match &conversation {
                Some(conversation) => conversation.title(),
                None if chat_key.starts_with("callgroup:") => {
                    let named = text("group_name");
                    if named.is_empty() {
                        t("Group call").to_string()
                    } else {
                        named
                    }
                }
                None => t("Unknown").to_string(),
            };
            let what = match kind.as_str() {
                "missed" => t("Missed"),
                "declined" => t("Declined"),
                "no_answer" => t("No answer"),
                _ if outgoing => t("Outgoing"),
                _ => t("Incoming"),
            };
            let mut subtitle = format!("{} · {}", what, util::format_list_time(at));
            if duration > 0 {
                subtitle.push_str(&format!(" · {}", util::format_duration_ms(duration)));
            }
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&name).as_str())
                .subtitle(subtitle.as_str())
                .build();
            row.add_prefix(&gtk::Image::from_icon_name(if video {
                "camera-video-symbolic"
            } else {
                "call-start-symbolic"
            }));
            if kind == "missed" {
                row.add_css_class("error");
            }
            if let Some(conversation) = conversation {
                row.set_activatable(true);
                let (main, dialog_weak) = (main.clone(), dialog_weak.clone());
                row.connect_activated(move |_| {
                    if let Some(dialog) = dialog_weak.upgrade() {
                        dialog.close();
                    }
                    main.open_conversation(conversation.clone());
                });
            }
            group.add(&row);
        }
    });
}

/// The shortcuts that are actually wired up in this client (the chat
/// composer's key handlers in `chat/composer.rs`) — nothing else is listed.
pub fn keyboard_shortcuts(app: &Rc<App>) {
    let Some(window) = app.window() else { return };

    let group = adw::PreferencesGroup::builder()
        .title(t("Keyboard shortcuts"))
        .description(t("The shortcuts this client actually has."))
        .build();
    for (key, what) in [
        ("Enter", t("Send the message.")),
        (
            "Shift+Enter",
            t("Start a new line in the message instead of sending."),
        ),
        (
            "Ctrl+V",
            t("Paste a picture or files to send them as attachments."),
        ),
        (
            "Esc",
            t("Go back in the sticker picker, or close a dialog."),
        ),
    ] {
        group.add(
            &adw::ActionRow::builder()
                .title(key)
                .subtitle(util::ltr(what).as_str())
                .build(),
        );
    }

    let page = adw::PreferencesPage::new();
    page.add(&group);
    let header = adw::HeaderBar::new();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&page));
    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Keyboard shortcuts"))
        .default_width(480)
        .default_height(360)
        .content(&toolbar)
        .build();
    dialog.present();
}

// --- pending (unacknowledged) messages ---

pub fn pending_messages(app: &Rc<App>) {
    let Some(window) = app.window() else { return };

    let group = adw::PreferencesGroup::builder()
        .title(t("Waiting for delivery confirmation"))
        .description(t(
            "These are retried automatically with a growing backoff. \"Retry now\" only moves \
             the next attempt forward.",
        ))
        .build();

    let page = adw::PreferencesPage::new();
    page.add(&group);

    let header = adw::HeaderBar::new();
    let retry_all = gtk::Button::builder().label(t("Retry all")).build();
    header.pack_end(&retry_all);

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&page));

    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Pending messages"))
        .default_width(560)
        .default_height(480)
        .content(&toolbar)
        .build();

    let rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::new(RefCell::new(Vec::new()));
    let placeholder = adw::ActionRow::builder()
        .title(t("Nothing pending"))
        .subtitle(t("Every message has been acknowledged."))
        .build();
    group.add(&placeholder);

    let rebuild: Rc<dyn Fn()> = {
        let app = app.clone();
        let group = group.clone();
        let rows = rows.clone();
        let placeholder = placeholder.clone();
        Rc::new(move || {
            let app = app.clone();
            let group = group.clone();
            let rows = rows.clone();
            let placeholder = placeholder.clone();
            // Same core-lock rule as `linked_devices` above: the read runs off
            // the GTK thread, the row rebuild comes back on it.
            crate::app::run_in_background(core::list_pending_messages, move |pending| {
                for row in rows.borrow_mut().drain(..) {
                    group.remove(&row);
                }
                placeholder.set_visible(pending.is_empty());

                for message in pending {
                    let target = if message.device_name.is_empty() {
                        util::short_fingerprint(&message.peer_device_fingerprint)
                    } else {
                        message.device_name.clone()
                    };
                    let subtitle = tf!(
                        "to {} · sent {}",
                        target,
                        util::format_list_time(message.original_sent_at)
                    );
                    let row = adw::ActionRow::builder()
                        .title(
                            glib::markup_escape_text(&util::preview_text(&message.text, 70))
                                .as_str(),
                        )
                        .subtitle(glib::markup_escape_text(&subtitle).as_str())
                        .build();

                    let buttons = gtk::Box::builder()
                        .orientation(gtk::Orientation::Horizontal)
                        .spacing(6)
                        .valign(gtk::Align::Center)
                        .build();

                    let retry = gtk::Button::builder().label(t("Retry now")).build();
                    {
                        let app = app.clone();
                        let message_id = message.message_id.clone();
                        retry.connect_clicked(move |_| {
                            let app = app.clone();
                            let message_id = message_id.clone();
                            crate::app::run_in_background(
                                move || core::retry_pending_message_now(&message_id),
                                move |ok| {
                                    app.toast(if ok {
                                        t("Retrying now.")
                                    } else {
                                        t("Could not retry this message now.")
                                    })
                                },
                            );
                        });
                    }
                    buttons.append(&retry);

                    let cancel = gtk::Button::builder().label(t("Give up")).build();
                    cancel.add_css_class("destructive-action");
                    {
                        let app = app.clone();
                        let message_id = message.message_id.clone();
                        cancel.connect_clicked(move |_| {
                            let (app_done, message_id) = (app.clone(), message_id.clone());
                            confirm(
                                &app,
                                t("Give up on this message?"),
                                t("It is removed from the queue and never sent."),
                                t("Give up"),
                                true,
                                move || {
                                    let (app, message_id) = (app_done.clone(), message_id.clone());
                                    crate::app::run_in_background(
                                        move || core::cancel_pending_message(&message_id),
                                        move |ok| {
                                            app.toast(if ok {
                                                t("Message abandoned.")
                                            } else {
                                                t("Could not abandon this message.")
                                            })
                                        },
                                    );
                                },
                            );
                        });
                    }
                    buttons.append(&cancel);

                    row.add_suffix(&buttons);
                    group.add(&row);
                    rows.borrow_mut().push(row);
                }
            });
        })
    };

    {
        let app = app.clone();
        let rebuild = rebuild.clone();
        retry_all.connect_clicked(move |_| {
            // The core fan-out takes the shared core lock — off the GTK thread.
            let app = app.clone();
            let rebuild = rebuild.clone();
            crate::app::run_in_background(core::retry_all_pending_now, move |()| {
                app.toast(t("Retrying everything now."));
                rebuild();
            });
        });
    }

    rebuild();
    {
        let rebuild = rebuild.clone();
        let dialog = dialog.clone();
        glib::timeout_add_seconds_local(3, move || {
            if !dialog.is_visible() {
                return glib::ControlFlow::Break;
            }
            // In the background or minimized: no core round-trip.
            if dialog.is_active() {
                rebuild();
            }
            glib::ControlFlow::Continue
        });
    }

    dialog.present();
}

// --- device-change alerts (spec 2.2, TOFU) ---

/// Shows pending "this contact is using a new device" alerts, one
/// modal at a time. Tracking which fingerprint is on screen matters: without it
/// a user who steps away accumulates a stack of identical non-dismissable
/// dialogs, and a peer could deliberately spam the flow — which would train
/// people to click through the one security prompt that must not be reflexive.
pub fn watch_device_alerts(app: &Rc<App>) {
    let watch = Rc::new(AlertWatch {
        app: app.clone(),
        showing: RefCell::new(None),
        in_flight: std::cell::Cell::new(false),
        again: std::cell::Cell::new(false),
        retry_armed: std::cell::Cell::new(false),
    });
    // Driven by the core's `device_alert` event, plus one look now for
    // alerts left from an earlier run. No timer while nothing is pending.
    check_device_alerts(&watch);
    if let Some(window) = app.window() {
        app.subscribe(&window, move |event| {
            if event.kind == "device_alert" {
                check_device_alerts(&watch);
            }
        });
    }
}

struct AlertWatch {
    app: Rc<App>,
    /// The alert on screen, if any.
    showing: RefCell<Option<String>>,
    in_flight: std::cell::Cell<bool>,
    /// An event came while a read was in flight: read again after it.
    again: std::cell::Cell<bool>,
    /// A retry timer is waiting for the idle lock to lift.
    retry_armed: std::cell::Cell<bool>,
}

fn check_device_alerts(watch: &Rc<AlertWatch>) {
    // Nothing about contacts may show over the lock page: look again once
    // it is gone.
    if watch.app.locked.get() {
        if !watch.retry_armed.replace(true) {
            let watch = watch.clone();
            glib::timeout_add_local_once(std::time::Duration::from_secs(5), move || {
                watch.retry_armed.set(false);
                check_device_alerts(&watch);
            });
        }
        return;
    }
    // One alert on screen at a time; the next one is read after its answer.
    if watch.showing.borrow().is_some() {
        return;
    }
    if watch.in_flight.replace(true) {
        watch.again.set(true);
        return;
    }
    // The core read runs off the GTK thread (shared core lock).
    let watch = watch.clone();
    crate::app::run_in_background(core::list_pending_device_alerts, move |alerts| {
        watch.in_flight.set(false);
        if watch.again.replace(false) {
            check_device_alerts(&watch);
            return;
        }
        let app = watch.app.clone();
        let Some(alert) = alerts.into_iter().next() else {
            return;
        };
        let Some(window) = app.window() else { return };
        if watch.showing.borrow().is_some() {
            return;
        }
        if app.locked.get() {
            check_device_alerts(&watch);
            return;
        }

        *watch.showing.borrow_mut() = Some(alert.new_device_fingerprint.clone());

        let body = tf!(
            "{} is now messaging from a device you have not seen before.\n\nNew safety number: \
             {}\nKnown: {}\n\nAccept only if they told you they added or replaced a device. If \
             not, this could be someone impersonating them.",
            alert.contact_display_name,
            util::ltr(&alert.new_device_short_code),
            if alert.known_device_short_codes.is_empty() {
                t("none").to_string()
            } else {
                alert
                    .known_device_short_codes
                    .iter()
                    .map(|c| util::ltr(c))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );

        let dialog = adw::MessageDialog::new(
            Some(&window),
            Some(t("A contact's device changed")),
            Some(&body),
        );
        dialog.add_response("reject", t("Reject"));
        dialog.add_response("accept", t("Accept"));
        dialog.set_default_response(Some("reject"));
        dialog.set_close_response("reject");
        dialog.set_response_appearance("reject", adw::ResponseAppearance::Destructive);

        let fingerprint = alert.new_device_fingerprint.clone();
        dialog.connect_response(None, move |_, response| {
            // A security decision must not take the core lock on the GTK
            // thread: a poll round would freeze exactly this dialog.
            let accepting = response == "accept";
            let fingerprint = fingerprint.clone();
            let watch = watch.clone();
            crate::app::run_in_background(
                move || {
                    if accepting {
                        core::accept_device_alert(&fingerprint);
                    } else {
                        core::reject_device_alert(&fingerprint);
                    }
                },
                move |()| {
                    watch.app.toast(if accepting {
                        t("New device accepted.")
                    } else {
                        t("New device rejected.")
                    });
                    watch.app.refresh_caches();
                    *watch.showing.borrow_mut() = None;
                    // More may be queued behind this one.
                    check_device_alerts(&watch);
                },
            );
        });
        dialog.present();
    });
}

/// Empties `attachments/plain_cache` (decrypted copies), except the desktop's
/// own live temp files: a voice capture (`voice-*`), a scrubbed outgoing copy
/// (`out-*`) and the core's sticker conversion (`.sticker-*`) changed in the
/// last 15 minutes. Deleting those would break a recording or a send in
/// progress. Blocking: call it off the GTK thread.
pub fn clear_decrypted_cache() {
    let dir = crate::data_directory().join("attachments/plain_cache");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let live = ["voice-", "out-", ".sticker-"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age < std::time::Duration::from_secs(15 * 60));
        if live {
            continue;
        }
        let path = entry.path();
        // `file_type` does not follow a symlink: a link is removed, never its target.
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        let _ = if is_dir {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
}

/// Settings → Storage, as on Android: what this device keeps, and per chat
/// "remove local files" (downloadable again) or "delete older than" (messages
/// and files, this device only). Nothing here touches the other devices.
pub fn storage(app: &Rc<App>) {
    let Some(window) = app.window() else { return };
    let page = adw::PreferencesPage::new();
    let header = adw::HeaderBar::new();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(&page));
    let dialog = adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&app.application)
        .title(t("Storage"))
        .default_width(520)
        .default_height(620)
        .content(&toolbar)
        .build();
    let groups: Rc<RefCell<Vec<adw::PreferencesGroup>>> = Rc::new(RefCell::new(Vec::new()));
    let rebuild: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let build: Rc<dyn Fn()> = {
        let (app, page, groups, rebuild) =
            (app.clone(), page.clone(), groups.clone(), rebuild.clone());
        Rc::new(move || {
            let (app, page, groups, rebuild) =
                (app.clone(), page.clone(), groups.clone(), rebuild.clone());
            crate::app::run_in_background(core::storage_usage, move |usage| {
                for group in groups.borrow_mut().drain(..) {
                    page.remove(&group);
                }
                let again = move || {
                    if let Some(f) = rebuild.borrow().clone() {
                        f();
                    }
                };
                let again: Rc<dyn Fn()> = Rc::new(again);

                let totals = adw::PreferencesGroup::builder()
                    .title(t("On this device"))
                    .build();
                for (title, bytes) in [
                    (t("Messages (database)"), usage.db_bytes),
                    (t("Files and media"), usage.attachments_bytes),
                    (t("Voice messages"), usage.voice_bytes),
                    (t("Stickers"), usage.stickers_bytes),
                ] {
                    totals.add(
                        &adw::ActionRow::builder()
                            .title(title)
                            .subtitle(util::human_size(bytes).as_str())
                            .build(),
                    );
                }
                let cache = adw::ActionRow::builder()
                    .title(t("Decrypted cache"))
                    .subtitle(util::human_size(usage.cache_bytes).as_str())
                    .build();
                let clear = gtk::Button::builder()
                    .label(t("Clear"))
                    .valign(gtk::Align::Center)
                    .build();
                {
                    let again = again.clone();
                    clear.connect_clicked(move |_| {
                        let again = again.clone();
                        crate::app::run_in_background(clear_decrypted_cache, move |()| again());
                    });
                }
                cache.add_suffix(&clear);
                totals.add(&cache);
                page.add(&totals);
                groups.borrow_mut().push(totals);

                let chats = adw::PreferencesGroup::builder()
                    .title(t("Chats"))
                    .description(t("Removing files keeps the messages; a file can be downloaded again while its sender still has it."))
                    .build();
                for chat in usage.chats {
                    let row = adw::ActionRow::builder()
                        .title(glib::markup_escape_text(&chat.name).as_str())
                        .subtitle(
                            tf!("{} · Files: {}", util::human_size(chat.bytes), chat.count)
                                .as_str(),
                        )
                        .build();
                    if chat.count > 0 {
                        let remove = gtk::Button::builder()
                            .icon_name("edit-clear-all-symbolic")
                            .tooltip_text(t("Remove this chat's files from this device"))
                            .valign(gtk::Align::Center)
                            .build();
                        remove.add_css_class("flat");
                        let (app, chat, again) = (app.clone(), chat.clone(), again.clone());
                        remove.connect_clicked(move |_| {
                            let (app2, chat, again) = (app.clone(), chat.clone(), again.clone());
                            confirm(
                                &app,
                                t("Remove these files?"),
                                &tf!(
                                    "{} of files from \"{}\" leave this device. The messages stay.",
                                    util::human_size(chat.bytes),
                                    chat.name
                                ),
                                t("Remove"),
                                true,
                                move || {
                                    let (app, chat, again) =
                                        (app2.clone(), chat.clone(), again.clone());
                                    crate::app::run_in_background(
                                        move || {
                                            // Paged: one listing is capped at 500 rows. A page
                                            // never splits a millisecond, so the oldest row's
                                            // time is a safe cursor.
                                            let mut ids: Vec<String> = Vec::new();
                                            let mut cursor = u64::MAX;
                                            loop {
                                                let files = if chat.kind == "group" {
                                                    core::list_group_attachments_before(
                                                        &chat.id, cursor, 500,
                                                    )
                                                } else {
                                                    core::list_attachments_before(
                                                        &chat.id, cursor, 500,
                                                    )
                                                };
                                                let Some(oldest) =
                                                    files.iter().map(|f| f.created_at).min()
                                                else {
                                                    break;
                                                };
                                                let full = files.len() >= 500;
                                                ids.extend(
                                                    files
                                                        .into_iter()
                                                        .filter(|f| f.status == "complete")
                                                        .map(|f| f.file_id),
                                                );
                                                if !full || oldest >= cursor {
                                                    break;
                                                }
                                                cursor = oldest;
                                            }
                                            core::remove_local_attachments(&ids)
                                        },
                                        move |result| {
                                            if let Err(error) = result {
                                                app.toast(&error);
                                            }
                                            again();
                                        },
                                    );
                                },
                            );
                        });
                        row.add_suffix(&remove);
                    }
                    let prune = gtk::DropDown::from_strings(&[
                        t("Delete older than…"),
                        t("1 week"),
                        t("1 month"),
                        t("3 months"),
                        t("6 months"),
                        t("1 year"),
                    ]);
                    prune.set_valign(gtk::Align::Center);
                    {
                        let (app, chat, again) = (app.clone(), chat.clone(), again.clone());
                        prune.connect_selected_notify(move |dd| {
                            let days: i64 = match dd.selected() { 1 => 7, 2 => 30, 3 => 91, 4 => 182, 5 => 365, _ => return };
                            dd.set_selected(0);
                            let before = util::now_ms() as i64 - days * 86_400_000;
                            let (app, chat, again) = (app.clone(), chat.clone(), again.clone());
                            crate::app::run_in_background(
                                {
                                    let chat = chat.clone();
                                    move || core::chat_prune_stats(&chat.kind, &chat.id, before)
                                },
                                move |stats| {
                                    if stats.del_msg_count == 0 && stats.del_att_bytes == 0 {
                                        app.toast(t("Nothing that old in this chat"));
                                        return;
                                    }
                                    let app2 = app.clone();
                                    confirm(&app, t("Delete older items?"), &tf!("Deleted on this device from \"{}\". Messages: {}. Files: {}.", chat.name, stats.del_msg_count, util::human_size(stats.del_att_bytes)), t("Delete"), true, move || {
                                        let (app, chat, again) = (app2.clone(), chat.clone(), again.clone());
                                        crate::app::run_in_background(
                                            move || core::prune_chat_before(&chat.kind, &chat.id, before),
                                            move |result| {
                                                if let Err(error) = result {
                                                    app.toast(&error);
                                                }
                                                again();
                                            },
                                        );
                                    });
                                },
                            );
                        });
                    }
                    row.add_suffix(&prune);
                    chats.add(&row);
                }
                page.add(&chats);
                groups.borrow_mut().push(chats);
            });
        })
    };
    *rebuild.borrow_mut() = Some(build.clone());
    build();
    dialog.present();
}
