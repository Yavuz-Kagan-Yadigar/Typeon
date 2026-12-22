//! The Chats list: contacts and groups on one timeline, newest first, pinned
//! rows on top — the desktop counterpart of `ChatsFragment`.
//!
//! Rows are rebuilt wholesale rather than diffed. The list is bounded by the
//! contact cap (500) and a rebuild is a handful of SQLite reads, so the
//! machinery a `ListAdapter`/`DiffUtil` equivalent would need buys nothing
//! here — and rebuilding keeps "what is on screen" trivially in sync with
//! "what the core says", which is where list bugs actually come from.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::core;
use crate::i18n::t;
use crate::ui::dialogs;
use crate::ui::window::{Conversation, MainUi};
use crate::util;

/// One row's worth of resolved state.
struct Row {
    conversation: Conversation,
    /// Pin key: the contact id for 1:1 (stable across device changes),
    /// `"group:<id>"` for groups — exactly the keys `ChatsFragment` uses.
    pin_key: String,
    subtitle: String,
    timestamp: u64,
    /// The newest item came from someone else: only then can the chat be
    /// unread (my own message, sent from the phone, is not).
    incoming: bool,
    unread: bool,
    pinned: bool,
    archived: bool,
    unread_marked: bool,
    muted: bool,
    avatar_hex: Option<String>,
    /// Empty until the pairing handshake completes; such a contact cannot be
    /// messaged yet and the row says so instead of opening a dead chat.
    ready: bool,
}

pub fn build(main: &Rc<MainUi>) -> gtk::Widget {
    let search = gtk::SearchEntry::builder()
        .placeholder_text(t("Search chats"))
        .tooltip_text(t("Searches chat names and messages. Filters: from:name has:file|image|video|voice|link in:chat before:YYYY-MM-DD after:YYYY-MM-DD"))
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(12)
        .margin_end(12)
        .build();

    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .build();
    list.add_css_class("navigation-sidebar");

    let empty = adw::StatusPage::builder()
        .icon_name("system-users-symbolic")
        .title(t("No chats yet"))
        .description(t("Add a contact from the main menu to start talking."))
        .build();

    // Global search hits (message text, captions, file names), under the chats whose name matches.
    let results_title = gtk::Label::builder()
        .xalign(0.0)
        .margin_start(12)
        .margin_top(12)
        .visible(false)
        .build();
    results_title.add_css_class("heading");
    let results = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .build();
    results.add_css_class("navigation-sidebar");
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.append(&list);
    column.append(&results_title);
    column.append(&results);

    let stack = gtk::Stack::new();
    let scroller = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&column)
        .build();
    stack.add_named(&scroller, Some("list"));
    stack.add_named(&empty, Some("empty"));

    let container = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    container.append(&search);
    let hints = gtk::Box::builder()
        .spacing(6)
        .margin_start(12)
        .margin_end(12)
        .margin_bottom(6)
        .build();
    let hints_scroll = gtk::ScrolledWindow::builder()
        .vscrollbar_policy(gtk::PolicyType::Never)
        .child(&hints)
        .visible(false)
        .build();
    container.append(&hints_scroll);
    let show_archived = gtk::CheckButton::with_label(t("Show archived"));
    show_archived.set_margin_start(12);
    show_archived.set_margin_end(12);
    show_archived.set_margin_bottom(6);
    container.append(&show_archived);
    container.append(&stack);

    let show_archived_on = Rc::new(std::cell::Cell::new(false));

    let query = Rc::new(RefCell::new(String::new()));

    // `refresh_cell` owns `refresh` (set below), and `refresh` hands
    // itself to newly built rows through it — a strong `refresh_cell` capture
    // inside the closure would close the cycle `refresh` → `refresh_cell` →
    // `refresh` and leak one closure graph per app run. So the closure only
    // carries a Weak; the strong owner at page lifetime is the event
    // subscription further down (`subscribe` keeps its handler until the
    // container widget is destroyed), which is exactly as long as rows can
    // still ask to be rebuilt.
    let refresh_cell: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let refresh_cell_weak = std::rc::Rc::downgrade(&refresh_cell);

    let refresh: Rc<dyn Fn()> = {
        let main = main.clone();
        let list = list.clone();
        let stack = stack.clone();
        let scroller = scroller.clone();
        let query = query.clone();
        let show_archived_on = show_archived_on.clone();
        let generation = Rc::new(std::cell::Cell::new(0u64));
        // A burst of events collapses into one rebuild.
        let pending = Rc::new(std::cell::Cell::new(false));
        Rc::new(move || {
            if pending.replace(true) {
                return;
            }
            let pending = pending.clone();
            let main = main.clone();
            let list = list.clone();
            let stack = stack.clone();
            let scroller = scroller.clone();
            let query = query.clone();
            let show_archived_on = show_archived_on.clone();
            let refresh_cell = refresh_cell_weak.clone();
            let generation = generation.clone();
            glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
                pending.set(false);
                // Only the newest request may paint: a slow older one finishing
                // late would put stale rows on screen.
                let mine = generation.get() + 1;
                generation.set(mine);
                let own_identity = main.app.own_identity_id.borrow().clone();
                crate::app::run_in_background(
                    move || collect_rows(&own_identity),
                    move |mut rows| {
                        if generation.get() != mine {
                            return;
                        }
                        apply_prefs(&main, &mut rows);
                        let needle = query.borrow().to_lowercase();
                        let show_all = show_archived_on.get();
                        let visible: Vec<&Row> = rows
                            .iter()
                            .filter(|row| {
                                (show_all || !row.archived)
                                    && (needle.is_empty()
                                        || row
                                            .conversation
                                            .title()
                                            .to_lowercase()
                                            .contains(&needle))
                            })
                            .collect();
                        main.app.set_tray_unread(
                        rows.iter().filter(|row| row.unread && !row.archived).count() as u32,
                    );

                        // The rebuild must not throw the reader back to the top.
                        let adjustment = Some(scroller.vadjustment());
                        let offset = adjustment.as_ref().map(|a| a.value());
                        while let Some(child) = list.first_child() {
                            list.remove(&child);
                        }
                        // The cell is filled right after this closure is created
                        // (below). If it is empty, fall back to a no-op refresh:
                        // a panic inside a GTK callback aborts the process. A pin
                        // toggle then only moves prefs; the next event or 30 s
                        // tick repaints the list.
                        let self_refresh: Rc<dyn Fn()> = refresh_cell
                            .upgrade()
                            .and_then(|cell| cell.borrow().clone())
                            .unwrap_or_else(|| Rc::new(|| {}));
                        for row in &visible {
                            list.append(&build_row(&main, row, self_refresh.clone()));
                        }
                        // While searching the list stays: message hits show under it.
                        // The ever-present Saved row alone does not count as
                        // content: a first-run user must see the empty page.
                        let only_saved = visible.iter().all(|row| row.conversation.is_saved());
                        stack.set_visible_child_name(if only_saved && needle.is_empty() {
                            "empty"
                        } else {
                            "list"
                        });
                        if let (Some(adjustment), Some(offset)) = (adjustment, offset) {
                            glib::idle_add_local_once(move || adjustment.set_value(offset));
                        }
                    },
                );
            });
        })
    };
    *refresh_cell.borrow_mut() = Some(refresh.clone());
    *main.chats_refresh.borrow_mut() = Some(Rc::downgrade(&refresh));
    {
        let refresh = refresh.clone();
        let show_archived_on = show_archived_on.clone();
        show_archived.connect_toggled(move |button| {
            show_archived_on.set(button.is_active());
            refresh();
        });
    }

    {
        let refresh = refresh.clone();
        let query = query.clone();
        let main = main.clone();
        let search_gen = Rc::new(std::cell::Cell::new(0u64));
        search.connect_search_changed(move |entry| {
            let text = entry.text().to_string();
            suggest(&main, entry, &hints, &hints_scroll);
            let (free, filters) = split_query(&text);
            // Chat names match the free text only, not the `from:`/`in:` filters.
            *query.borrow_mut() = free.clone();
            refresh();

            let mine = search_gen.get() + 1;
            search_gen.set(mine);
            while let Some(child) = results.first_child() {
                results.remove(&child);
            }
            if free.is_empty() && filters.is_empty() {
                results_title.set_visible(false);
                return;
            }
            let filters = filter_json(&main, &filters);
            let (main, results, results_title, search_gen) = (
                main.clone(),
                results.clone(),
                results_title.clone(),
                search_gen.clone(),
            );
            // Debounced: the core decrypts rows to search them.
            glib::timeout_add_local_once(std::time::Duration::from_millis(300), move || {
                if search_gen.get() != mine {
                    return;
                }
                crate::app::run_in_background(
                    move || core::search_messages(&free, &filters, 50),
                    move |hits| {
                        if search_gen.get() != mine {
                            return;
                        }
                        results_title.set_label(if hits.is_empty() {
                            t("No messages found")
                        } else {
                            t("Messages")
                        });
                        results_title.set_visible(true);
                        for hit in &hits {
                            if let Some(row) = hit_row(&main, hit) {
                                results.append(&row);
                            }
                        }
                    },
                );
            });
        });
    }

    refresh();

    // Content changes arrive as events (below), and the stamps are absolute
    // clock times, so this 30 s tick is only a backstop for anything the event
    // list misses. A shorter tick would re-query every conversation (two
    // SQLite reads each) against the core lock the poll thread holds.
    {
        let refresh = refresh.clone();
        let container = container.downgrade();
        glib::timeout_add_seconds_local(30, move || {
            // Torn down -> stop; hidden (other tab / minimized) -> skip.
            let Some(container) = container.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if container.is_mapped() {
                refresh();
            }
            glib::ControlFlow::Continue
        });
    }
    {
        let refresh = refresh.clone();
        // page-lifetime owner of `refresh_cell` (see the comment above).
        // Without it the last strong reference dies with `build()`'s local,
        // `upgrade()` in the refresh callback returns None, and rows would be
        // built without a way to rebuild themselves (pin toggles).
        let refresh_cell = refresh_cell.clone();
        main.app.subscribe(&container, move |event| {
            let _ = &refresh_cell;
            if matches!(
                event.kind.as_str(),
                "message"
                    | "group_message"
                    | "sibling_message"
                    | "sibling_group_message"
                    | "file_offer"
                    | "sibling_file"
                    | "file_complete"
                    | "edit"
                    | "delete"
                    | "group_edit"
                    | "group_delete"
                    | "group_updated"
                    | "member_left"
                    | "profile_update"
                    | "device_linked"
                    | "history_backfilled"
                    | "sync"
                    | "read_state_sync"
                    | "call"
            ) {
                refresh();
            }
        });
    }

    container.upcast()
}

/// Core reads only — runs off the GTK thread (the core lock is shared with the
/// poll thread, and this is about 2 queries per conversation). `unread`/`pinned`
/// come from prefs, which live on the main thread; `apply_prefs` fills them.
fn collect_rows(own_identity: &str) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    // Newest row by send time (the chat's order): a history sync gives many rows the same arrival time.
    let previews = core::chat_list_previews();
    let preview =
        |v: &serde_json::Value| serde_json::from_value::<core::ArchivedMessage>(v.clone()).ok();
    // The newest attachment comes in the same reply: no per-chat query (one core lock per row).
    let attachment =
        |v: &serde_json::Value| serde_json::from_value::<core::AttachmentSummary>(v.clone()).ok();

    for contact in core::list_contacts() {
        let fingerprint = contact
            .active_device_fingerprint
            .clone()
            .unwrap_or_default();
        let ready = !fingerprint.is_empty();
        let newest = if ready {
            newest_direct(
                preview(&previews["contacts"][&contact.identity_id]["message"]),
                attachment(&previews["contacts"][&contact.identity_id]["attachment"]),
            )
        } else {
            None
        };
        let (subtitle, timestamp, incoming) = match newest {
            Some((text, at, incoming)) => (text, at, incoming),
            None if ready => (t("No messages yet").to_string(), 0, false),
            None => (
                t("Pairing… waiting for the other device").to_string(),
                0,
                false,
            ),
        };
        rows.push(Row {
            incoming,
            unread: false,
            pinned: false,
            archived: false,
            unread_marked: false,
            muted: false,
            // Identity id: a revoked or re-paired device keeps pin/archive/unread mark.
            pin_key: contact.identity_id.clone(),
            conversation: Conversation::Direct {
                fingerprint,
                contact_id: contact.contact_id,
                identity_id: contact.identity_id,
                name: contact.display_name,
            },
            subtitle,
            timestamp,
            avatar_hex: contact.avatar_hex,
            ready,
        });
    }

    for group in core::list_groups() {
        let read_key = format!("group:{}", group.group_id);
        let newest = newest_group(
            own_identity,
            preview(&previews["groups"][&group.group_id]["message"]),
            attachment(&previews["groups"][&group.group_id]["attachment"]),
        );
        let member_count = group.member_identity_ids.len();
        let (subtitle, timestamp, incoming) = match newest {
            Some((text, at, incoming)) => (text, at, incoming),
            None => (tn!("Member: {}", "Members: {}", member_count), 0, false),
        };
        rows.push(Row {
            incoming,
            unread: false,
            pinned: false,
            archived: false,
            unread_marked: false,
            muted: false,
            pin_key: read_key.clone(),
            conversation: Conversation::Group {
                group_id: group.group_id,
                name: group.name,
            },
            subtitle,
            timestamp,
            avatar_hex: group.avatar_hex,
            ready: true,
        });
    }

    // My own notes chat, always on top (see `apply_prefs`).
    let (subtitle, timestamp, _) = newest_direct(
        preview(&previews["saved"]["message"]),
        attachment(&previews["saved"]["attachment"]),
    )
    .unwrap_or_else(|| {
        (
            t("Notes and messages you keep for yourself").to_string(),
            0,
            false,
        )
    });
    rows.push(Row {
        incoming: false,
        unread: false,
        pinned: false,
        archived: false,
        unread_marked: false,
        muted: false,
        pin_key: p2p_messenger::SAVED_CHAT.to_string(),
        conversation: Conversation::saved(),
        subtitle,
        timestamp,
        avatar_hex: None,
        ready: true,
    });

    // An unsent draft replaces the preview, as on the phone.
    let drafts = core::list_drafts();
    for row in rows.iter_mut() {
        if let Some(text) = drafts[row.conversation.chat_id()]["text"]
            .as_str()
            .filter(|text| !text.trim().is_empty())
        {
            row.subtitle = tf!("Draft: {}", util::preview_text(text, 64));
        }
    }

    rows
}

fn apply_prefs(main: &Rc<MainUi>, rows: &mut Vec<Row>) {
    let prefs = main.app.prefs.borrow();
    for row in rows.iter_mut() {
        let key = match &row.conversation {
            Conversation::Direct { fingerprint, .. } => fingerprint.clone(),
            Conversation::Group { group_id, .. } => format!("group:{}", group_id),
        };
        row.unread_marked = prefs.is_unread_marked(&row.pin_key);
        row.unread = row.unread_marked
            || (row.incoming && row.timestamp > 0 && row.timestamp > prefs.last_read_at(&key));
        row.pinned = prefs.is_pinned(&row.pin_key);
        row.archived = prefs.is_archived(&row.pin_key);
        let now = util::now_ms();
        row.muted = prefs.is_muted(&row.pin_key, now) || prefs.is_muted(&key, now);
        // The local nickname rides next to the core display name, here at
        // the one point every rebuilt row passes through. (`prefs` is
        // borrowed, so read the map directly rather than via
        // `App::with_nickname`.)
        if let Conversation::Direct {
            identity_id, name, ..
        } = &mut row.conversation
        {
            if let Some(nick) = prefs.nickname(identity_id) {
                if nick != name.as_str() {
                    // `{username}-{sign}`, as `App::with_nickname`.
                    *name = format!("{}-{}", name, nick);
                }
            }
        }
    }

    // Pinned first, then most recent activity — `ChatsFragment` sorts the same
    // way, and a stable order matters because the whole list is rebuilt.
    rows.sort_by(|a, b| {
        b.conversation
            .is_saved()
            .cmp(&a.conversation.is_saved())
            .then(b.pinned.cmp(&a.pinned))
            .then(b.timestamp.cmp(&a.timestamp))
            .then_with(|| a.conversation.title().cmp(&b.conversation.title()))
    });
}

/// Newest activity in a 1:1 chat — a text message or an attachment, whichever
/// is later. Uses the archive's local `timestamp` (receive time), not the
/// sender's `sent_at_ms`: unread state is compared against a locally recorded
/// "when I last looked", so a peer with a fast clock must not be able to make
/// old messages look new.
/// The bool: the newest item was received, not sent by me.
fn newest_direct(
    message: Option<core::ArchivedMessage>,
    attachment: Option<core::AttachmentSummary>,
) -> Option<(String, u64, bool)> {
    let mut newest: Option<(String, u64, bool)> = None;

    // Compared by send time: a history sync stamps every row with the same arrival time.
    // Never later than arrival: a peer with a fast clock must not hide a newer file.
    let message_sent = message.as_ref().map(|m| {
        if m.sent_at_ms > 0 {
            m.sent_at_ms.min(m.timestamp)
        } else {
            m.timestamp
        }
    });
    if let Some(message) = message {
        let text = if message.is_deleted {
            t("Message deleted").to_string()
        } else {
            util::preview_text(&message.text, 64)
        };
        let sent = message.direction == "sent";
        let text = if sent { tf!("You: {}", text) } else { text };
        newest = Some((text, message.timestamp, !sent));
    }

    // Only the newest file, not the whole (up to 500-row) listing.
    if let Some(attachment) = attachment {
        let later = message_sent
            .map(|at| attachment.created_at > at)
            .unwrap_or(true);
        if later {
            let label = util::attachment_label(
                &attachment.mime_type,
                &attachment.file_name,
                attachment.sticker,
            );
            let sent = attachment.direction == "sent";
            let label = if sent { tf!("You: {}", label) } else { label };
            newest = Some((label, attachment.created_at, !sent));
        }
    }

    newest
}

fn newest_group(
    own_identity: &str,
    message: Option<core::ArchivedMessage>,
    attachment: Option<core::AttachmentSummary>,
) -> Option<(String, u64, bool)> {
    let mut newest: Option<(String, u64, bool)> = None;

    // Compared by send time: a history sync stamps every row with the same arrival time.
    // Never later than arrival: a peer with a fast clock must not hide a newer file.
    let message_sent = message.as_ref().map(|m| {
        if m.sent_at_ms > 0 {
            m.sent_at_ms.min(m.timestamp)
        } else {
            m.timestamp
        }
    });
    if let Some(message) = message {
        let text = if message.is_deleted {
            t("Message deleted").to_string()
        } else {
            util::preview_text(&message.text, 64)
        };
        let mine = message.direction == "sent"
            || message
                .sender_identity_id
                .as_deref()
                .is_some_and(|id| !id.is_empty() && id == own_identity);
        let text = if mine { tf!("You: {}", text) } else { text };
        newest = Some((text, message.timestamp, !mine));
    }

    if let Some(attachment) = attachment {
        let later = message_sent
            .map(|at| attachment.created_at > at)
            .unwrap_or(true);
        if later {
            let label = util::attachment_label(
                &attachment.mime_type,
                &attachment.file_name,
                attachment.sticker,
            );
            let mine = attachment.direction == "sent";
            let label = if mine { tf!("You: {}", label) } else { label };
            newest = Some((label, attachment.created_at, !mine));
        }
    }

    newest
}

fn build_row(main: &Rc<MainUi>, row: &Row, refresh: Rc<dyn Fn()>) -> gtk::ListBoxRow {
    let saved = row.conversation.is_saved();
    let avatar = adw::Avatar::new(40, Some(&row.conversation.title()), !saved);
    if saved {
        avatar.set_icon_name(Some("user-bookmarks-symbolic"));
    }
    if let Some(texture) = row.avatar_hex.as_deref().and_then(util::texture_from_hex) {
        avatar.set_custom_image(Some(&texture));
    }

    let action_row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&row.conversation.title()).as_str())
        .subtitle(glib::markup_escape_text(&row.subtitle).as_str())
        .activatable(true)
        .build();
    action_row.add_prefix(&avatar);

    let meta = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .valign(gtk::Align::Center)
        .build();

    let stamp = gtk::Label::new(Some(&util::format_list_time(row.timestamp)));
    stamp.add_css_class("caption");
    stamp.add_css_class("dim-label");
    stamp.set_halign(gtk::Align::End);
    meta.append(&stamp);

    let badges = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(4)
        .halign(gtk::Align::End)
        .build();
    if row.pinned {
        let pin = gtk::Image::from_icon_name("view-pin-symbolic");
        pin.add_css_class("dim-label");
        badges.append(&pin);
    }
    if row.muted {
        let mute = gtk::Image::from_icon_name("audio-volume-muted-symbolic");
        mute.add_css_class("dim-label");
        badges.append(&mute);
    }
    if row.unread {
        let dot = gtk::Label::new(Some("●"));
        dot.add_css_class("accent");
        badges.append(&dot);
        action_row.add_css_class("unread");
    }
    meta.append(&badges);
    action_row.add_suffix(&meta);

    if row.ready {
        let main = main.clone();
        let conversation = row.conversation.clone();
        action_row.connect_activated(move |_| {
            main.open_conversation(conversation.clone());
        });
    } else {
        action_row.set_activatable(false);
        action_row.set_sensitive(false);
    }

    // Right-click / long-press menu: pin, plus the destructive options for a
    // contact. Leaving or deleting a group is done on the phone only.
    let gesture = gtk::GestureClick::new();
    // GDK's secondary (right) button. Spelled numerically because the
    // bindings only expose the constant through the `ffi` module.
    gesture.set_button(3);
    {
        let main = main.clone();
        // Weak: the controller lives on the row, a strong ref would be a cycle
        // that leaks every rebuilt row (and its avatar texture).
        let anchor = action_row.downgrade();
        let conversation = row.conversation.clone();
        let pin_key = row.pin_key.clone();
        let pinned = row.pinned;
        let archived = row.archived;
        let unread_marked = row.unread_marked;
        let muted = row.muted;
        let refresh = refresh.clone();
        gesture.connect_pressed(move |_, _, x, y| {
            let Some(anchor) = anchor.upgrade() else {
                return;
            };
            dialogs::chat_context_menu(
                &main,
                &anchor,
                &conversation,
                &pin_key,
                pinned,
                archived,
                unread_marked,
                muted,
                x,
                y,
                refresh.clone(),
            );
        });
    }
    // Saved messages has nothing to pin, clear or delete there.
    if !saved {
        action_row.add_controller(gesture);
    }

    // `AdwActionRow` *is* a `GtkListBoxRow`, so it goes into the list directly.
    // A row wrapped in another `GtkListBoxRow` would never be activated, because
    // `GtkListBox` only activates its own direct children.
    action_row.upcast()
}

/// One global search hit: chat name, snippet, time; a click opens the chat at that message.
fn hit_row(main: &Rc<MainUi>, hit: &serde_json::Value) -> Option<gtk::Widget> {
    let chat_id = hit["chat_id"].as_str()?;
    let conversation = match hit["chat_kind"].as_str()? {
        "saved" => Conversation::saved(),
        "group" => {
            let hit_name = hit["chat_name"]
                .as_str()
                .or_else(|| hit["name"].as_str())
                .unwrap_or(chat_id)
                .to_string();
            let groups = main.app.groups.borrow();
            match groups.iter().find(|group| group.group_id == chat_id) {
                Some(group) => Conversation::Group {
                    group_id: group.group_id.clone(),
                    name: group.name.clone(),
                },
                // Not in the local cache (stale cache, device change): the
                // hit is still valid — build the row from the hit itself.
                None => Conversation::Group {
                    group_id: chat_id.to_string(),
                    name: hit_name,
                },
            }
        }
        _ => {
            let hit_name = hit["chat_name"]
                .as_str()
                .or_else(|| hit["name"].as_str())
                .unwrap_or(chat_id)
                .to_string();
            let contacts = main.app.contacts.borrow();
            match contacts
                .iter()
                .find(|c| c.active_device_fingerprint.as_deref() == Some(chat_id))
            {
                Some(contact) => Conversation::Direct {
                    fingerprint: chat_id.to_string(),
                    contact_id: contact.contact_id.clone(),
                    identity_id: contact.identity_id.clone(),
                    name: contact.display_name.clone(),
                },
                None => Conversation::Direct {
                    fingerprint: chat_id.to_string(),
                    contact_id: String::new(),
                    identity_id: String::new(),
                    name: hit_name,
                },
            }
        }
    };
    let message_id = hit["message_id"].as_str()?.to_string();
    let snippet = hit["snippet"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(hit["file_name"].as_str())
        .unwrap_or_default();
    let at = hit["sent_at_ms"]
        .as_u64()
        .filter(|at| *at > 0)
        .or(hit["timestamp"].as_u64())
        .unwrap_or(0);
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&conversation.title()).as_str())
        .subtitle(glib::markup_escape_text(&util::preview_text(snippet, 80)).as_str())
        .activatable(true)
        .build();
    let stamp = gtk::Label::new(Some(&util::format_list_time(at)));
    stamp.add_css_class("caption");
    stamp.add_css_class("dim-label");
    row.add_suffix(&stamp);
    let main = main.clone();
    row.connect_activated(move |_| main.open_at(conversation.clone(), message_id.clone()));
    Some(row.upcast())
}

/// Buttons completing the filter being typed: a key, or a value for `from:`, `in:`, `has:`. A click puts it in the search.
fn suggest(
    main: &Rc<MainUi>,
    entry: &gtk::SearchEntry,
    hints: &gtk::Box,
    scroll: &gtk::ScrolledWindow,
) {
    while let Some(child) = hints.first_child() {
        hints.remove(&child);
    }
    let text = entry.text().to_string();
    let tail = text
        .rsplit(char::is_whitespace)
        .next()
        .unwrap_or_default()
        .to_string();
    let (key, typed) = tail
        .split_once(':')
        .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
        .unwrap_or_default();
    let contacts = || {
        main.app
            .contacts
            .borrow()
            .iter()
            .map(|c| c.display_name.clone())
            .collect::<Vec<_>>()
    };
    let mut options: Vec<String> = if !tail.contains(':') {
        ["from:", "has:", "in:", "before:", "after:"]
            .iter()
            .filter(|k| k.starts_with(&tail.to_lowercase()))
            .map(|k| k.to_string())
            .collect()
    } else {
        match key.as_str() {
            "has" => ["file", "image", "video", "voice", "link"]
                .map(String::from)
                .to_vec(),
            "from" => [vec!["me".to_string()], contacts()].concat(),
            "in" => [
                vec!["saved".to_string()],
                main.app
                    .groups
                    .borrow()
                    .iter()
                    .map(|g| g.name.clone())
                    .collect(),
                contacts(),
            ]
            .concat(),
            _ => Vec::new(),
        }
        // A value is one word (split_query): a name with spaces goes in by its first word, matched as a part of the name.
        .into_iter()
        .filter_map(|o| o.split_whitespace().next().map(String::from))
        .filter(|o| o.to_lowercase().contains(&typed) && o.to_lowercase() != typed)
        .collect()
    };
    let mut seen = std::collections::HashSet::new();
    options.retain(|o| seen.insert(o.to_lowercase()));
    options.truncate(20);
    for option in &options {
        let button = gtk::Button::with_label(option);
        button.add_css_class("pill");
        let (entry, head, done) = (
            entry.clone(),
            text[..text.len() - tail.len()].to_string(),
            if key.is_empty() {
                option.clone()
            } else {
                format!("{key}:{option} ")
            },
        );
        button.connect_clicked(move |_| {
            entry.set_text(&format!("{head}{done}"));
            entry.set_position(-1);
        });
        hints.append(&button);
    }
    scroll.set_visible(!options.is_empty() && !text.is_empty());
}

/// Splits a search into its free text and `key:value` filters
/// (`from:`, `has:`, `in:`, `before:`, `after:`); unknown keys stay text.
// ponytail: a filter value is one word (no quotes); add quoting when names with spaces need it.
fn split_query(query: &str) -> (String, Vec<(String, String)>) {
    let mut words = Vec::new();
    let mut filters = Vec::new();
    for word in query.split_whitespace() {
        match word.split_once(':') {
            Some((key, value))
                if !value.is_empty()
                    && ["from", "has", "in", "before", "after"]
                        .contains(&key.to_lowercase().as_str()) =>
            {
                filters.push((key.to_lowercase(), value.to_string()));
            }
            _ => words.push(word),
        }
    }
    (words.join(" "), filters)
}

/// Midnight (local) starting `YYYY-MM-DD`, in ms; `days` moves it.
fn day_start_ms(date: &str, days: f64) -> Option<u64> {
    let mut parts = date.split('-').map(|p| p.parse::<i32>().ok());
    let (Some(Some(y)), Some(Some(m)), Some(Some(d)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let day = glib::DateTime::from_local(y, m, d, 0, 0, 0.0)
        .ok()?
        .add_days(days as i32)
        .ok()?;
    u64::try_from(day.to_unix()).ok().map(|s| s * 1000)
}

/// The core's filter object. `in:` takes a chat name ("saved" = Saved messages);
/// `before:`/`after:` include the given day.
fn filter_json(main: &Rc<MainUi>, filters: &[(String, String)]) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (key, value) in filters {
        let lower = value.to_lowercase();
        let entry = match key.as_str() {
            "from" | "has" => serde_json::json!(if key == "has" { lower } else { value.clone() }),
            "in" => {
                let groups = main.app.groups.borrow();
                let contacts = main.app.contacts.borrow();
                let id = if lower == "saved" || t("Saved messages").to_lowercase().contains(&lower)
                {
                    p2p_messenger::SAVED_CHAT.to_string()
                } else if let Some(group) = groups
                    .iter()
                    .find(|g| g.name.to_lowercase().contains(&lower))
                {
                    group.group_id.clone()
                } else if let Some(contact) = contacts
                    .iter()
                    .find(|c| c.display_name.to_lowercase().contains(&lower))
                {
                    contact.identity_id.clone()
                } else {
                    value.clone()
                };
                serde_json::json!(id)
            }
            "before" => match day_start_ms(value, 1.0) {
                Some(ms) => serde_json::json!(ms.saturating_sub(1)),
                None => continue,
            },
            _ => match day_start_ms(value, 0.0) {
                Some(ms) => serde_json::json!(ms),
                None => continue,
            },
        };
        let key = match key.as_str() {
            "before" => "before_ms",
            "after" => "after_ms",
            other => other,
        };
        out.insert(key.to_string(), entry);
    }
    serde_json::Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_splits_into_text_and_filters() {
        let (text, filters) =
            split_query("hello from:Bob  has:image world in:saved after:2026-12-01 note:x");
        assert_eq!(text, "hello world note:x");
        assert_eq!(
            filters,
            vec![
                ("from".into(), "Bob".into()),
                ("has".into(), "image".into()),
                ("in".into(), "saved".into()),
                ("after".into(), "2026-12-01".into()),
            ]
        );
        let start = day_start_ms("2026-12-01", 0.0).unwrap();
        assert_eq!(day_start_ms("2026-12-01", 1.0).unwrap() - start, 86_400_000);
        assert!(day_start_ms("2026-12", 0.0).is_none());
        assert!(day_start_ms("2026-12-01-02", 0.0).is_none());
    }
}
