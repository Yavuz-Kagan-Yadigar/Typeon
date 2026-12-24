//! Composer: text send, voice recording, attachment and sticker sending, typing.

use super::*;

pub(super) fn composer_bar(view: &Rc<ChatView>) -> gtk::Box {
    view.mention_popover.set_child(Some(&view.mention_list));
    // The popover's parent is the composer's container, set in
    // `update_mention_popup` once that is in the tree: parenting it to the
    // GtkTextView itself makes the text view's own child handling warn
    // ("GtkPopover is not a child of GtkTextView") and can crash on teardown.

    let bar = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(6)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(6)
        .margin_end(6)
        .build();

    // File, disappearing messages and scheduled message sit in one menu (`compose_menu`), as on the phone.
    let more = gtk::Button::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text(t("More options"))
        .valign(gtk::Align::End)
        .build();
    more.add_css_class("flat");
    {
        let view = Rc::downgrade(view);
        more.connect_clicked(move |button| {
            if let Some(view) = view.upgrade() {
                view.compose_menu(button);
            }
        });
    }

    let sticker = gtk::Button::builder()
        .icon_name("face-smile-symbolic")
        .tooltip_text(t("Stickers"))
        .valign(gtk::Align::End)
        .build();
    sticker.add_css_class("flat");
    {
        let view = Rc::downgrade(view);
        sticker.connect_clicked(move |button| {
            if let Some(view) = view.upgrade() {
                view.sticker_picker(button);
            }
        });
    }

    let record = gtk::Button::builder()
        .icon_name("audio-input-microphone-symbolic")
        .tooltip_text(t("Record a voice message"))
        .valign(gtk::Align::End)
        .build();
    record.add_css_class("flat");
    let record_time = gtk::Label::new(None);
    record_time.add_css_class("caption");
    record_time.set_visible(false);

    // Discard, as opposed to the mic button's stop-and-send. Only visible while
    // recording: a voice message you did not mean to make should be throwable
    // away without sending it first.
    let record_cancel = gtk::Button::builder()
        .icon_name("window-close-symbolic")
        .tooltip_text(t("Discard this recording"))
        .valign(gtk::Align::End)
        .build();
    record_cancel.add_css_class("flat");
    record_cancel.set_visible(false);
    if !crate::audio::is_available() {
        // No capture backend (ffmpeg on Linux, GStreamer on Windows) — say so rather than failing on click.
        record.set_sensitive(false);
        record.set_tooltip_text(Some(t(
            "Voice messages need ffmpeg installed (it captures through PipeWire).",
        )));
    } else {
        let view = Rc::downgrade(view);
        let record_time = record_time.clone();
        let record_cancel = record_cancel.clone();
        record.connect_clicked(move |button| {
            if let Some(view) = view.upgrade() {
                view.toggle_recording(button, &record_time, &record_cancel);
            }
        });
    }
    {
        let view = Rc::downgrade(view);
        let record_time = record_time.clone();
        let record_button = record.clone();
        record_cancel.connect_clicked(move |cancel| {
            if let Some(view) = view.upgrade() {
                view.cancel_recording(&record_button, &record_time, cancel);
            }
        });
    }

    let entry_scroller = gtk::ScrolledWindow::builder()
        .hexpand(true)
        .max_content_height(140)
        .propagate_natural_height(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&view.composer)
        .build();
    entry_scroller.add_css_class("composer-input");
    // `border-radius` on the scrolled window's own CSS node rounds its box,
    // but does not by itself clip children — the `TextView` inside paints its
    // own opaque background edge to edge regardless, which is why this still
    // rendered as a plain rectangle. `Overflow::Hidden` is what actually
    // clips the child to the rounded box.
    entry_scroller.set_overflow(gtk::Overflow::Hidden);

    let send = view.send_button.clone();
    send.add_css_class("suggested-action");
    send.add_css_class("circular");
    {
        let view = Rc::downgrade(view);
        send.connect_clicked(move |_| {
            if let Some(view) = view.upgrade() {
                view.send();
            }
        });
    }
    // The icon shows the disappearing mode (picked in the compose menu).
    load_disappear_mode(view);

    // Enter sends, Shift+Enter inserts a newline — the convention every
    // desktop chat client uses.
    let keys = gtk::EventControllerKey::new();
    {
        let view = Rc::downgrade(view);
        keys.connect_key_pressed(move |_, key, _, state| {
            // While the @mention popup is up, arrows move in it, Enter/Tab
            // pick, Escape dismisses — none of that reaches the text.
            if let Some(view) = view.upgrade() {
                if view.mention_open.get() {
                    use gtk::gdk::Key;
                    match key {
                        Key::Escape => {
                            view.hide_mention_popup();
                            return glib::Propagation::Stop;
                        }
                        Key::Up => {
                            view.move_mention_selection(-1);
                            return glib::Propagation::Stop;
                        }
                        Key::Down => {
                            view.move_mention_selection(1);
                            return glib::Propagation::Stop;
                        }
                        Key::Return | Key::KP_Enter | Key::Tab => {
                            let index = view.mention_selected.get();
                            view.pick_mention(index);
                            return glib::Propagation::Stop;
                        }
                        _ => {}
                    }
                }
            }
            let is_enter = key == gtk::gdk::Key::Return || key == gtk::gdk::Key::KP_Enter;
            if is_enter && !state.contains(gtk::gdk::ModifierType::SHIFT_MASK) {
                if let Some(view) = view.upgrade() {
                    view.send();
                }
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
    }
    view.composer.add_controller(keys);

    {
        let buffer = view.composer.buffer();
        let view = Rc::downgrade(view);
        buffer.connect_changed(move |buffer| {
            if let Some(view) = view.upgrade() {
                // A restored draft is not typing.
                if view.composer.has_focus() {
                    view.set_typing(buffer.char_count() > 0);
                }
                view.note_draft(buffer);
                view.update_mention_popup();
            }
        });
    }

    // Ctrl+V of a picture or of copied files sends them as attachments; text pastes as usual.
    {
        let weak = Rc::downgrade(view);
        view.composer.connect_paste_clipboard(move |text_view| {
            let clipboard = text_view.clipboard();
            // A remote clipboard lists mime types only; this adds the GTypes they read as.
            let formats = clipboard.formats().union_deserialize_types();
            let files = formats.contains_type(gtk::gdk::FileList::static_type());
            let picture = formats.contains_type(gtk::gdk::Texture::static_type())
                && !formats.contains_type(glib::Type::STRING);
            if !files && !picture {
                return;
            }
            text_view.stop_signal_emission_by_name("paste-clipboard");
            let weak = weak.clone();
            if files {
                clipboard.read_value_async(
                    gtk::gdk::FileList::static_type(),
                    glib::Priority::DEFAULT,
                    gio::Cancellable::NONE,
                    move |result| {
                        let (Some(view), Some(list)) = (
                            weak.upgrade(),
                            result.ok().and_then(|v| v.get::<gtk::gdk::FileList>().ok()),
                        ) else {
                            return;
                        };
                        view.send_files(
                            list.files().iter().filter_map(|file| file.path()).collect(),
                        );
                    },
                );
            } else {
                clipboard.read_texture_async(gio::Cancellable::NONE, move |result| {
                    let (Some(view), Ok(Some(texture))) = (weak.upgrade(), result) else {
                        return;
                    };
                    // In the plaintext cache: `send_attachment` removes it once sent, the lock page sweeps leftovers.
                    let path = crate::data_directory()
                        .join("attachments/plain_cache")
                        .join(format!("paste-{}.png", util::now_ms()));
                    let _ = std::fs::create_dir_all(path.parent().unwrap_or(&path));
                    // PNG encoding a large picture froze every window on the
                    // GTK thread: encode on a worker, send files from its callback.
                    let weak = Rc::downgrade(&view);
                    let work_path = path.clone();
                    crate::app::run_in_background(
                        move || texture.save_to_png(&work_path),
                        move |result| {
                            let Some(view) = weak.upgrade() else {
                                if result.is_ok() {
                                    remove_plain_cache_temp(&path);
                                }
                                return;
                            };
                            match result {
                                Ok(()) => view.send_files(vec![path]),
                                Err(error) => view
                                    .app()
                                    .toast(&tf!("Could not paste the picture: {}", error)),
                            }
                        },
                    );
                });
            }
        });
    }

    bar.append(&more);
    bar.append(&sticker);
    bar.append(&record);
    bar.append(&record_cancel);
    bar.append(&record_time);
    bar.append(&entry_scroller);
    bar.append(&send);
    bar
}

/// Removes `path` only when it is one of our own temporary copies in the
/// plaintext cache (a pasted picture); a picked/dropped user file stays.
fn remove_plain_cache_temp(path: &std::path::Path) {
    if path.starts_with(crate::data_directory().join("attachments/plain_cache")) {
        let _ = std::fs::remove_file(path);
    }
}

/// Scrubs an outgoing file exactly like `send_attachment` does and also
/// reports whether the result still carries metadata the core does not strip
/// (so the caller must ask before sending). Shared with forwards.
pub(super) fn prepare_outgoing_checked(
    source: &std::path::Path,
    file_name: &str,
    mime: &str,
    hi_res: bool,
    tmp_dir: &std::path::Path,
    job: Option<&util::VideoJob>,
    trim: (f64, f64),
) -> (std::path::PathBuf, String, String, bool) {
    let (sent, file_name, mime) =
        util::prepare_outgoing(source, file_name, mime, hi_res, tmp_dir, job, trim);
    // Judged by content, not the extension: the core strips only
    // JPEG/PNG/JPEG XL/WebP; any other media left as it is asks first.
    let unscrubbed = sent == source
        && !util::core_scrubs_magic(source)
        && (util::is_video(&mime)
            || (util::is_image(&mime) && mime != "image/svg+xml")
            || util::media_magic(source));
    (sent, file_name, mime, unscrubbed)
}

impl ChatView {
    /// The "+" menu: one row per action, icon on the left and label on the right.
    pub(super) fn compose_menu(self: &Rc<Self>, anchor: &gtk::Button) {
        let list = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(2)
            .margin_top(4)
            .margin_bottom(4)
            .build();
        let popover = gtk::Popover::builder().child(&list).build();
        popover.set_parent(anchor);
        popover.connect_closed(|popover| {
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });
        let disappear_label = if self.disappear_mode.get() > 0 {
            t("Turn off disappearing")
        } else {
            t("Disappearing messages")
        };
        let schedule_label = if self.schedule_armed.get() > 0 {
            t("Turn off scheduling")
        } else {
            t("Schedule message")
        };
        let mut items: Vec<(&str, &str, Box<dyn Fn(&Rc<Self>, &gtk::Button)>)> = vec![
            (
                "mail-attachment-symbolic",
                t("File"),
                Box::new(|view, _| view.pick_attachment()),
            ),
            (
                "view-reveal-symbolic",
                t("Photo or video, view once"),
                Box::new(|view, _| view.pick_view_once()),
            ),
            (
                super::disappear::burn_icon(anchor),
                disappear_label,
                Box::new(|view, anchor| view.toggle_disappear(anchor)),
            ),
            (
                "appointment-new-symbolic",
                schedule_label,
                Box::new(|view, anchor| view.toggle_schedule(anchor)),
            ),
        ];
        // Saved messages never leave my devices: nothing to time.
        if self.conversation.is_saved() {
            items.truncate(1);
        }
        for (icon, label, action) in items {
            let content = gtk::Box::builder().spacing(14).build();
            content.append(&gtk::Image::from_icon_name(icon));
            content.append(&gtk::Label::builder().label(label).xalign(0.0).build());
            let button = gtk::Button::builder().child(&content).build();
            button.add_css_class("flat");
            let (view, popover, anchor) =
                (Rc::downgrade(self), popover.downgrade(), anchor.clone());
            button.connect_clicked(move |_| {
                if let Some(popover) = popover.upgrade() {
                    popover.popdown();
                }
                if let Some(view) = view.upgrade() {
                    action(&view, &anchor);
                }
            });
            list.append(&button);
        }
        popover.popup();
    }

    /// "+" > Schedule (core scheduled.rs): with a time set, turns it off; else picks a day and a time from one minute
    /// to 30 days ahead, and from then on everything sent here (text, files, stickers, voice) waits for it at the
    /// recipient's server, even when no device of mine is on then. `anchor` is the "+" button: it shows a clock meanwhile.
    pub(super) fn toggle_schedule(self: &Rc<Self>, anchor: &gtk::Button) {
        if self.schedule_armed.get() > 0 {
            self.set_schedule(anchor, 0);
            let (peer, group) = self.chat_keys();
            app::run_in_background(move || core::arm_schedule(&peer, &group, 0), |_| {});
            return;
        }
        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(8)
            .margin_end(8)
            .build();
        let title = gtk::Label::builder()
            .label(t("Schedule message"))
            .xalign(0.0)
            .build();
        title.add_css_class("heading");
        let calendar = gtk::Calendar::new();
        let soon = glib::DateTime::now_local()
            .ok()
            .and_then(|now| now.add_hours(1).ok());
        let hour = gtk::SpinButton::with_range(0.0, 23.0, 1.0);
        let minute = gtk::SpinButton::with_range(0.0, 59.0, 1.0);
        if let Some(soon) = &soon {
            calendar.select_day(soon);
            hour.set_value(soon.hour() as f64);
            minute.set_value(soon.minute() as f64);
        }
        for spin in [&hour, &minute] {
            spin.set_orientation(gtk::Orientation::Vertical);
            spin.connect_output(|spin| {
                spin.set_text(&format!("{:02}", spin.value() as i32));
                glib::Propagation::Stop
            });
        }
        let clock = gtk::Box::builder()
            .spacing(6)
            .halign(gtk::Align::Center)
            .build();
        clock.append(&hour);
        clock.append(&gtk::Label::new(Some(":")));
        clock.append(&minute);
        let buttons = gtk::Box::builder()
            .spacing(6)
            .halign(gtk::Align::End)
            .build();
        let go = gtk::Button::builder().label(t("Schedule")).build();
        go.add_css_class("suggested-action");
        buttons.append(&go);
        content.append(&title);
        content.append(&calendar);
        content.append(&clock);
        content.append(&buttons);
        let popover = gtk::Popover::builder().child(&content).build();
        popover.set_parent(anchor);
        popover.connect_closed(|popover| {
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });
        {
            let (view, popover, anchor) =
                (Rc::downgrade(self), popover.downgrade(), anchor.clone());
            go.connect_clicked(move |_| {
                let Some(view) = view.upgrade() else { return };
                let day = calendar.date();
                let at = glib::DateTime::from_local(
                    day.year(),
                    day.month(),
                    day.day_of_month(),
                    hour.value() as i32,
                    minute.value() as i32,
                    0.0,
                )
                .map(|at| at.to_unix() as u64 * 1000)
                .unwrap_or(0);
                let ahead = at.saturating_sub(util::now_ms());
                if ahead < 60_000 {
                    view.app()
                        .toast(t("Pick a time at least a minute from now."));
                    return;
                }
                if ahead > 30 * 24 * 3600 * 1000 {
                    view.app().toast(t("Pick a time within 30 days."));
                    return;
                }
                if let Some(popover) = popover.upgrade() {
                    popover.popdown();
                }
                let (peer, group) = view.chat_keys();
                let anchor = anchor.clone();
                app::run_in_background(
                    move || core::arm_schedule(&peer, &group, at),
                    move |result| match result {
                        Ok(()) => {
                            view.set_schedule(&anchor, at);
                            view.app().toast(&tf!(
                                "Everything you send in this chat now goes out at {}.",
                                util::format_bubble_time(at)
                            ));
                        }
                        Err(error) => view.app().toast(&tf!("Could not schedule: {}", error)),
                    },
                );
            });
        }
        popover.popup();
    }

    /// Shows the picked send time (`at`, 0 = none) on the "+" button.
    fn set_schedule(&self, plus: &gtk::Button, at: u64) {
        self.schedule_armed.set(at);
        if at > 0 {
            plus.set_icon_name("appointment-new-symbolic");
            plus.set_tooltip_text(Some(&tf!("Scheduled: {}", util::format_bubble_time(at))));
        } else {
            plus.set_icon_name("list-add-symbolic");
            plus.set_tooltip_text(Some(t("More options")));
        }
        self.show_send_mode();
    }

    /// Other group members as (identity id, display name), for @mentions.
    /// Empty outside group chats.
    pub(super) fn mention_candidates(&self) -> Vec<(String, String)> {
        let Conversation::Group { group_id, .. } = &self.conversation else {
            return Vec::new();
        };
        let app = self.app();
        app.groups
            .borrow()
            .iter()
            .find(|group| &group.group_id == group_id)
            .map(|group| group.member_identity_ids.clone())
            .unwrap_or_default()
            .into_iter()
            .filter(|id| *app.own_identity_id.borrow() != *id)
            .map(|id| {
                let name = app.identity_name(&id);
                (id, name)
            })
            .collect()
    }

    /// Names bolded in bubbles: every other member's name, plus "everyone"
    /// so `@everyone` bolds like a member name (Android's `mentionNames`).
    pub(super) fn mention_names(&self) -> Vec<String> {
        if !self.is_group() {
            return Vec::new();
        }
        let mut names: Vec<String> = self
            .mention_candidates()
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        names.push("everyone".to_string());
        names
    }

    /// Rebuilds the @mention popup from the composer's current "@query"
    /// (Android's `updateMentionPopup`): '@' at the start or after whitespace,
    /// query up to the cursor with no whitespace in it. Called on every
    /// composer change; hides itself when there is nothing to offer.
    pub(super) fn update_mention_popup(self: &Rc<Self>) {
        if !self.is_group() || !self.composer.has_focus() {
            self.hide_mention_popup();
            return;
        }
        let buffer = self.composer.buffer();
        let cursor = buffer.iter_at_mark(&buffer.get_insert()).offset();
        let (start, end) = buffer.bounds();
        let text = buffer.text(&start, &end, false).to_string();
        let upto: String = text.chars().take(cursor.max(0) as usize).collect();
        let Some(at_byte) = upto.rfind('@') else {
            self.hide_mention_popup();
            return;
        };
        let at = upto[..at_byte].chars().count() as i32;
        let before_ok = at == 0
            || upto[..at_byte]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        let query = &upto[at_byte + 1..];
        if !before_ok
            || query.chars().count() > 32
            || query.chars().any(char::is_whitespace)
        {
            self.hide_mention_popup();
            return;
        }
        let candidates = self.mention_candidates();
        let mut matches: Vec<(String, String)> = candidates
            .iter()
            .filter(|(_, name)| {
                name.to_lowercase().contains(&query.to_lowercase()) && name.as_str() != query.trim_end()
            })
            .cloned()
            .collect();
        // "@everyone" first when it matches, unless a member is named
        // "everyone" (picking them still mentions everyone: `mentioned_ids`).
        if "everyone".contains(query.to_lowercase().as_str())
            && "everyone" != query.trim_end()
            && !matches.iter().any(|(_, name)| name.eq_ignore_ascii_case("everyone"))
        {
            matches.insert(0, ("@everyone".to_string(), "everyone".to_string()));
        }
        if matches.is_empty() {
            self.hide_mention_popup();
            return;
        }
        self.mention_at.set(at);
        self.mention_matches.replace(matches);
        self.mention_selected.set(0);
        self.refresh_mention_rows();
        if self.mention_popover.parent().is_none() {
            // The composer's container (the scroller), never the text view
            // itself: GtkTextView only accepts anchored children.
            let Some(anchor) = self.composer.parent() else { return };
            self.mention_popover.set_parent(&anchor);
        }
        self.mention_open.set(true);
        self.mention_popover.popup();
    }

    fn hide_mention_popup(self: &Rc<Self>) {
        self.mention_open.set(false);
        if self.mention_popover.parent().is_some() {
            self.mention_popover.popdown();
        }
    }

    /// One flat button per match; the selected row carries the accent.
    fn refresh_mention_rows(self: &Rc<Self>) {
        while let Some(child) = self.mention_list.first_child() {
            self.mention_list.remove(&child);
        }
        let selected = self.mention_selected.get();
        let matches = self.mention_matches.borrow();
        for (index, (_, name)) in matches.iter().enumerate() {
            let label = gtk::Label::builder()
                .label(format!("@{name}"))
                .xalign(0.0)
                .build();
            let row = gtk::Box::builder().spacing(8).build();
            row.append(&label);
            let button = gtk::Button::builder().child(&row).build();
            button.add_css_class("flat");
            if index == selected {
                button.add_css_class("suggested-action");
            }
            let this = self.clone();
            button.connect_clicked(move |_| this.pick_mention(index));
            self.mention_list.append(&button);
        }
    }

    fn move_mention_selection(self: &Rc<Self>, delta: i32) {
        let len = self.mention_matches.borrow().len();
        if len == 0 {
            return;
        }
        let current = self.mention_selected.get() as i32;
        let next = (current + delta).clamp(0, len as i32 - 1) as usize;
        self.mention_selected.set(next);
        self.refresh_mention_rows();
    }

    /// Replaces "@query" (from the stored '@' to the cursor) with "@Name ".
    fn pick_mention(self: &Rc<Self>, index: usize) {
        let Some((_, name)) = self.mention_matches.borrow().get(index).cloned() else {
            return;
        };
        let buffer = self.composer.buffer();
        let at = self.mention_at.get();
        let cursor = buffer.iter_at_mark(&buffer.get_insert()).offset();
        if at < 0 || cursor < at {
            self.hide_mention_popup();
            return;
        }
        let mut from = buffer.iter_at_offset(at);
        let mut to = buffer.iter_at_offset(cursor);
        buffer.delete(&mut from, &mut to);
        buffer.insert(&mut from, &format!("@{name} "));
        self.hide_mention_popup();
        self.composer.grab_focus();
    }

    pub(super) fn send(self: &Rc<Self>) {
        if self.account_deleted.get() {
            return;
        }
        let buffer = self.composer.buffer();
        // Quote chips serialize back to their markers: several quotes per
        // message travel inside the text, exactly like on Android. The
        // untrimmed form is kept for the failed-send restore.
        let raw_text = self.quote_input.text();
        let text = raw_text.trim().to_string();
        if text.is_empty() {
            return;
        }

        // Text carries its quotes inline, so the single reply fields stay empty.
        let (reply_id, reply_preview, reply_sender) = (None::<String>, None::<String>, None::<String>);

        let own_identity = self.app().own_identity_id.borrow().clone();
        let now = util::now_ms();
        let armed = self.schedule_armed.get();
        // The chat's disappearing mode (see `disappear.rs`); the core stamps the message with it too.
        // Explicit, even 0: the core then sends exactly what this bubble shows.
        let mode = self.disappear_mode.get();
        let expire_secs = Some(mode).filter(|secs| *secs > 0);
        // Not loaded yet: `None` lets the core stamp the chat's mode (an explicit 0 would send without a timer).
        let mode_arg = self.disappear_loaded.get().then_some(mode);

        // Composer clears first; the core call runs off the GTK thread and the
        // bubble appears on its result. A failed send puts the text back.
        self.quote_input.clear();
        buffer.set_text("");
        self.save_draft();
        self.set_typing(false);

        let view = self.clone();
        let restore = text.clone();
        let preview_for_core = reply_preview.clone();
        let reply_sender_for_core = reply_sender.clone();
        let reply_id_entry = reply_id.clone();
        let make_entry = move |id: String, status: String| {
            // A scheduled one sits at its due time; a disappearing one counts from then (core scheduled.rs).
            let start = if armed > 0 && status == "scheduled" {
                armed
            } else {
                now
            };
            Entry {
                id,
                mine: true,
                sender_identity: own_identity,
                text: restore.clone(),
                order_key: start,
                status: Some(status),
                reply_preview: reply_preview.clone(),
                reply_sender: reply_sender.clone(),
                reply_id: reply_id_entry.clone(),
                deleted: false,
                edited: false,
                attachment: None,
                seen_by: Vec::new(),
                reactions: String::new(),
                expire: expire_secs.map(|secs| (secs, start + secs as u64 * 1000)),
                relayed_by: None,
                mentions_me: false,
            }
        };
        let done = move |view: Rc<Self>, result: Result<Entry, String>| match result {
            Ok(entry) => {
                view.insert_entry(entry, true);
                view.refresh_outbox();
            }
            Err(error) => {
                view.app().toast(&tf!("Could not send: {}", error));
                let buffer = view.composer.buffer();
                let (start, end) = buffer.bounds();
                if buffer.text(&start, &end, false).is_empty() {
                    // Chips come back from the markers in the text, exactly as
                    // they were before the trim.
                    view.quote_input.set_text(&raw_text);
                    view.note_draft(&buffer);
                }
            }
        };
        match &self.conversation {
            Conversation::Direct { fingerprint, .. } => {
                let fingerprint = fingerprint.clone();
                let sent_text = text.clone();
                // One worker for every send, so quick messages reach the core
                // (and the peer) in the order they were typed.
                serial_in_background(
                    move || {
                        core::send_message(
                            &fingerprint,
                            &sent_text,
                            reply_id,
                            preview_for_core,
                            mode_arg,
                        )
                        .map(|r| (r.message_id, r.status))
                    },
                    move |result| {
                        let result = result.map(|(id, status)| make_entry(id, status));
                        done(view, result);
                    },
                );
            }
            Conversation::Group { group_id, .. } => {
                // @mentions: members (not me) whose "@Name" is in the text.
                let candidates = self.mention_candidates();
                let mentions = mentioned_ids(&util::without_quotes(&text), &candidates);
                let group_id = group_id.clone();
                let sent_text = text.clone();
                serial_in_background(
                    move || {
                        core::send_group_message(
                            &group_id,
                            &sent_text,
                            reply_id,
                            preview_for_core,
                            reply_sender_for_core,
                            mentions,
                            mode_arg,
                        )
                    },
                    move |result| {
                        // A group send fans out to every member; the core reports
                        // no single status, so it shows as sent and the pending
                        // queue owns the retries.
                        let result = result.map(|id| make_entry(id, "sent".to_string()));
                        done(view, result);
                    },
                );
            }
        }
    }

    /// Restores the composer to its idle look. Shared so stop, discard and
    /// failure paths cannot drift apart and leave the bar stuck mid-recording.
    pub(super) fn reset_recording_ui(
        button: &gtk::Button,
        timer: &gtk::Label,
        cancel: &gtk::Button,
    ) {
        button.set_icon_name("audio-input-microphone-symbolic");
        button.remove_css_class("destructive-action");
        button.add_css_class("flat");
        button.set_tooltip_text(Some(t("Record a voice message")));
        timer.set_visible(false);
        cancel.set_visible(false);
    }

    /// Throws away an in-progress recording without sending it.
    pub(super) fn cancel_recording(
        self: &Rc<Self>,
        button: &gtk::Button,
        timer: &gtk::Label,
        cancel: &gtk::Button,
    ) {
        if let Some(recording) = self.recording.borrow_mut().take() {
            recording.cancel();
            self.app().toast(t("Recording discarded."));
        }
        Self::reset_recording_ui(button, timer, cancel);
    }

    /// Starts or finishes a voice message.
    pub(super) fn toggle_recording(
        self: &Rc<Self>,
        button: &gtk::Button,
        timer: &gtk::Label,
        cancel: &gtk::Button,
    ) {
        let active = self.recording.borrow().is_some();
        if !active {
            match crate::audio::Recording::start() {
                Ok(recording) => {
                    *self.recording.borrow_mut() = Some(recording);
                    button.set_icon_name("media-playback-stop-symbolic");
                    button.add_css_class("destructive-action");
                    button.remove_css_class("flat");
                    button.set_tooltip_text(Some(t("Stop and send")));
                    timer.set_visible(true);
                    timer.set_label("0:00");
                    cancel.set_visible(true);

                    // Tick the elapsed time, and stop ticking as soon as the
                    // recording ends (or the view goes away).
                    let view = self.clone();
                    let timer = timer.clone();
                    let generation = view.recording_gen.get().wrapping_add(1);
                    view.recording_gen.set(generation);
                    glib::timeout_add_local(std::time::Duration::from_millis(500), move || {
                        if view.recording_gen.get() != generation {
                            return glib::ControlFlow::Break;
                        }
                        // Chat page gone (switched/closed): this timer keeps the
                        // view alive, so `Drop` never runs — stop the mic here.
                        if timer.root().is_none() {
                            if let Some(recording) = view.recording.borrow_mut().take() {
                                recording.cancel();
                            }
                            return glib::ControlFlow::Break;
                        }
                        let elapsed = match view.recording.borrow().as_ref() {
                            Some(recording) => recording.elapsed_ms(),
                            None => return glib::ControlFlow::Break,
                        };
                        let seconds = elapsed / 1000;
                        timer.set_label(&format!("{}:{:02}", seconds / 60, seconds % 60));
                        glib::ControlFlow::Continue
                    });
                }
                Err(error) => self.app().toast(&tf!("Could not record: {}", error)),
            }
            return;
        }

        // Stop: restore the composer first so the UI never looks stuck while
        // the recorder finalises and the file is encrypted.
        Self::reset_recording_ui(button, timer, cancel);

        let Some(recording) = self.recording.borrow_mut().take() else {
            return;
        };
        // Under 0.8 s it is almost always a mis-click.
        if recording.elapsed_ms() < 800 {
            recording.cancel();
            self.app().toast(t("Too short — hold on a moment longer."));
            return;
        }

        // The microphone stops now, not when the caption is answered:
        // nothing said while the dialog is up may end up in the message.
        // `finish` waits for the recorder to write the file trailer, so it runs off the
        // GTK thread; the caption is asked once the file is final.
        // A voice message goes through the same flow as photos and files: an
        // optional caption, plus the active reply if there is one.
        // A voice message answers through the reply field, which holds one
        // quote: the first chip (Android `takeFirst`).
        let (reply_id, reply_preview, reply_sender) = match self.first_quote() {
            Some((id, preview, sender)) => (Some(id), Some(preview), sender),
            None => (None, None, None),
        };

        let view = self.clone();
        app::run_in_background(
            move || recording.finish(),
            move |finished| {
                let (path, duration_ms) = match finished {
                    Ok(done) => done,
                    Err(error) => {
                        view.app().toast(&tf!("Voice message failed: {}", error));
                        return;
                    }
                };
                let app = view.app().clone();
                let conversation = view.conversation.clone();
                let send_view = view.clone();
                let cancel_path = path.clone();
                view.prompt_attachment_caption(
                    move |caption| {
                        let view = send_view.clone();
                        let app = app.clone();
                        let conversation = conversation.clone();
                        let reply_id = reply_id.clone();
                        let reply_preview = reply_preview.clone();
                        let reply_sender = reply_sender.clone();
                        let path = path.clone();
                        app.toast(t("Sending voice message…"));
                        app::run_in_background(
                            move || {
                                let source = path.to_string_lossy().to_string();
                                let name = format!("voice-{}.ogg", crate::util::now_ms());
                                let outcome = match &conversation {
                                    Conversation::Direct { fingerprint, .. } => {
                                        core::prepare_and_send_file(
                                            fingerprint,
                                            &source,
                                            &name,
                                            "audio/ogg",
                                            None,
                                            Some(duration_ms),
                                            caption,
                                            reply_id,
                                            reply_preview,
                                            false,
                                        )
                                        .map(|receipt| receipt.message_id)
                                    }
                                    Conversation::Group { group_id, .. } => {
                                        core::prepare_and_send_group_file(
                                            group_id,
                                            &source,
                                            &name,
                                            "audio/ogg",
                                            None,
                                            Some(duration_ms),
                                            caption,
                                            reply_id,
                                            reply_preview,
                                            reply_sender,
                                            false,
                                        )
                                    }
                                };
                                // The core copies and encrypts the file, so on success the
                                // raw capture is no longer needed; keep it on failure.
                                if outcome.is_ok() {
                                    let _ = std::fs::remove_file(&path);
                                }
                                outcome.map(|id| {
                                    super::history::sent_attachment_entry(&conversation, &id)
                                })
                            },
                            move |result| match result {
                                Ok(entry) => {
                                    view.quote_input.remove_first();
                                    view.show_sent_attachment(entry);
                                }
                                Err(error) => app.toast(&tf!("Voice message failed: {}", error)),
                            },
                        );
                    },
                    move || {
                        let _ = std::fs::remove_file(&cancel_path);
                    },
                );
            },
        );
    }

    /// Asks for an optional caption right before a voice message is sent (same design as Android
    /// `ChatActivity.promptAttachmentCaption`). If the composer holds quotes (see `quote_chips`), the first one goes with the attachment. This dialog asks only for the caption. "Skip" sends
    /// with an empty caption; "Cancel", Escape and closing the dialog do not send and run `on_cancel` (the caller
    /// deletes its temporary voice/paste file there).
    pub(super) fn prompt_attachment_caption(
        self: &Rc<Self>,
        on_confirm: impl FnOnce(String) + 'static,
        on_cancel: impl FnOnce() + 'static,
    ) {
        let Some(window) = self.app().window() else {
            on_cancel();
            return;
        };
        let field = gtk::Entry::builder()
            .placeholder_text(t("Add a caption (optional)"))
            .activates_default(true)
            .build();
        let dialog = adw::MessageDialog::new(Some(&window), Some(t("Add a caption?")), None);
        dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&field)));
        dialog.add_response("cancel", t("Cancel"));
        dialog.add_response("skip", t("Skip"));
        dialog.add_response("send", t("Send"));
        dialog.set_default_response(Some("send"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("send", adw::ResponseAppearance::Suggested);
        // The standard pattern that bridges the `Fn` that `connect_response` expects with the `FnOnce` we have (the voice
        // recording's finisher: `Recording::finish` CONSUMES `self`, so the closure wrapping it cannot be called more than once):
        // put the `FnOnce` in a `RefCell<Option<_>>`. When the signal fires (in practice only once), `take()` takes it out and
        // calls it. A second firing (which should not happen) is a silent no-op.
        let on_confirm = std::cell::RefCell::new(Some(on_confirm));
        let on_cancel = std::cell::RefCell::new(Some(on_cancel));
        dialog.connect_response(None, move |_, response| {
            if response == "cancel" {
                if let Some(f) = on_cancel.borrow_mut().take() {
                    f();
                }
                return;
            }
            let caption = if response == "send" {
                field.text().to_string().trim().to_string()
            } else {
                String::new()
            };
            if let Some(f) = on_confirm.borrow_mut().take() {
                f(caption);
            }
        });
        dialog.present();
    }

    pub(super) fn pick_attachment(self: &Rc<Self>) {
        let Some(window) = self.app().window() else {
            return;
        };
        let dialog = gtk::FileDialog::builder()
            .modal(false)
            .title(t("Send a file"))
            .build();
        let view = self.clone();
        dialog.open_multiple(Some(&window), gio::Cancellable::NONE, move |result| {
            let Ok(files) = result else { return };
            let paths = files
                .iter::<gio::File>()
                .filter_map(|file| file.ok()?.path())
                .collect();
            view.send_files(paths);
        });
    }

    /// "+" > View once: one photo or video the receiver can open a single time.
    pub(super) fn pick_view_once(self: &Rc<Self>) {
        let Some(window) = self.app().window() else {
            return;
        };
        let filter = gtk::FileFilter::new();
        filter.set_name(Some(t("Photos and videos")));
        filter.add_mime_type("image/*");
        filter.add_mime_type("video/*");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let dialog = gtk::FileDialog::builder()
            .modal(false)
            .title(t("Send a photo or video, view once"))
            .filters(&filters)
            .default_filter(&filter)
            .build();
        let view = self.clone();
        dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
            let Ok(file) = result else { return };
            let Some(path) = file.path() else { return };
            let mime = util::guess_mime(&path.to_string_lossy());
            if !util::is_image(&mime) && !util::is_video(&mime) {
                view.app()
                    .toast(t("Only a photo or a video can be sent view once."));
                return;
            }
            view.send_attachment_then(
                &path,
                String::new(),
                false,
                true,
                util::DEFAULT_VIDEO_LEVEL,
                (0.0, 0.0),
                true,
                None,
            );
        });
    }

    /// Picked, pasted or dropped files: one send page lists them (same flow as
    /// Android `promptAttachmentCaption`). Each file has its own Lossless
    /// (pictures) and View once (photos, videos) choice and can be removed;
    /// "Add more files" picks more. The caption goes with the last file.
    pub(super) fn send_files(self: &Rc<Self>, paths: Vec<std::path::PathBuf>) {
        let paths: Vec<_> = paths.into_iter().filter(|path| path.is_file()).collect();
        if paths.is_empty() {
            return;
        }
        let Some(window) = self.app().window() else {
            for path in &paths {
                remove_plain_cache_temp(path);
            }
            return;
        };
        struct Pick {
            path: std::path::PathBuf,
            hi_res: Cell<bool>,
            view_once: Cell<bool>,
            size: u64,
            /// Set once `ffmpeg -i` answered; only then is the video re-encoded at `video_level`.
            video: Cell<Option<util::VideoInfo>>,
            video_level: Cell<usize>,
            /// Trim start/end seconds; 0 = file start / no trim.
            trim_start: Cell<f64>,
            trim_end: Cell<f64>,
        }
        impl Pick {
            /// Bytes this file goes out as, about.
            fn estimate(&self) -> u64 {
                match self.video.get() {
                    Some(info) if !self.hi_res.get() => {
                        let base = util::estimate_video_bytes(&info, self.video_level.get(), self.size);
                        // A trim keeps roughly its share of the duration.
                        if self.trim_end.get() > self.trim_start.get() && info.duration_us > 0 {
                            let kept = ((self.trim_end.get() - self.trim_start.get())
                                / (info.duration_us as f64 / 1_000_000.0))
                                .clamp(0.05, 1.0);
                            (base as f64 * kept) as u64
                        } else {
                            base
                        }
                    }
                    _ => self.size,
                }
            }
            fn trim(&self) -> (f64, f64) {
                (self.trim_start.get(), self.trim_end.get())
            }
        }
        let picks: Rc<RefCell<Vec<Rc<Pick>>>> = Rc::default();
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .build();
        list.add_css_class("boxed-list");
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(360)
            .min_content_width(420)
            .child(&list)
            .build();
        let caption = gtk::Entry::builder()
            .placeholder_text(t("Add a caption (optional)"))
            .activates_default(true)
            .build();
        let add_more = gtk::Button::builder()
            .label(t("Add more files"))
            .halign(gtk::Align::Start)
            .build();
        add_more.add_css_class("flat");
        let column = gtk::Box::new(gtk::Orientation::Vertical, 8);
        column.append(&scroller);
        column.append(&add_more);
        column.append(&crate::ui::widgets::dialog_field(&caption));
        let dialog = adw::MessageDialog::new(Some(&window), None, None);
        dialog.set_extra_child(Some(&column));
        dialog.add_response("cancel", t("Cancel"));
        dialog.add_response("send", t("Send"));
        dialog.set_default_response(Some("send"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("send", adw::ResponseAppearance::Suggested);

        let recount = {
            let (dialog, picks) = (dialog.clone(), picks.clone());
            move || {
                let n = picks.borrow().len();
                dialog.set_heading(Some(&tn!("Send {} file?", "Send {} files?", n)));
                // The total only matters once a video is re-encoded: otherwise it is the sum shown in the rows.
                let picks = picks.borrow();
                let video = picks.iter().any(|p| p.video.get().is_some() && !p.hi_res.get());
                let total: u64 = picks.iter().map(|p| p.estimate()).sum();
                dialog.set_body(&if video {
                    tf!("Total ≈ {}", util::human_size(total))
                } else {
                    String::new()
                });
                dialog.set_response_enabled("send", n > 0);
            }
        };
        let add: Rc<dyn Fn(Vec<std::path::PathBuf>)> = Rc::new({
            let (list, picks, recount) = (list.clone(), picks.clone(), recount.clone());
            move |paths| {
                for path in paths.into_iter().filter(|path| path.is_file()) {
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.to_string_lossy().to_string());
                    let mime = util::guess_mime(&name);
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    let pick = Rc::new(Pick {
                        path: path.clone(),
                        hi_res: Cell::new(false),
                        view_once: Cell::new(false),
                        size,
                        video: Cell::new(None),
                        video_level: Cell::new(util::DEFAULT_VIDEO_LEVEL),
                        trim_start: Cell::new(0.0),
                        trim_end: Cell::new(0.0),
                    });
                    // Compact two-line row: icon, name and size on the top
                    // line; the per-file options (trim, quality, toggles)
                    // below, and only when there are any. An ActionRow with
                    // every option as a suffix squeezed its subtitle into a
                    // one-character-wide column.
                    let row = gtk::Box::builder()
                        .orientation(gtk::Orientation::Vertical)
                        .spacing(4)
                        .margin_top(6)
                        .margin_bottom(6)
                        .margin_start(8)
                        .margin_end(8)
                        .build();
                    let top = gtk::Box::builder()
                        .orientation(gtk::Orientation::Horizontal)
                        .spacing(8)
                        .build();
                    let title = gtk::Label::builder()
                        .label(&name)
                        .xalign(0.0)
                        .hexpand(true)
                        .ellipsize(gtk::pango::EllipsizeMode::Middle)
                        .build();
                    let size_label = gtk::Label::builder()
                        .label(util::human_size(size))
                        .xalign(1.0)
                        .ellipsize(gtk::pango::EllipsizeMode::End)
                        .build();
                    size_label.add_css_class("dim-label");
                    size_label.add_css_class("caption");
                    let icon = gtk::Image::from_icon_name(if util::is_video(&mime) {
                        "video-x-generic-symbolic"
                    } else if util::is_image(&mime) {
                        "image-x-generic-symbolic"
                    } else if util::is_audio(&mime) {
                        "audio-x-generic-symbolic"
                    } else {
                        "text-x-generic-symbolic"
                    });
                    icon.set_pixel_size(32);
                    icon.set_size_request(32, 32);
                    icon.set_valign(gtk::Align::Center);
                    top.append(&icon);
                    top.append(&title);
                    top.append(&size_label);
                    row.append(&top);
                    let extras = gtk::Box::builder()
                        .orientation(gtk::Orientation::Horizontal)
                        .spacing(6)
                        .build();
                    extras.set_visible(false);
                    row.append(&extras);
                    if util::is_image(&mime) {
                        // Decoding a large photo takes a while: off the GTK thread.
                        let (icon, source) = (icon.clone(), path.to_string_lossy().to_string());
                        app::run_in_background(
                            move || util::scaled_jpeg(&source, 96, 80),
                            move |jpeg| {
                                let texture = jpeg.and_then(|bytes| {
                                    gtk::gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes))
                                        .ok()
                                });
                                if let Some(texture) = texture {
                                    icon.set_paintable(Some(&texture));
                                }
                            },
                        );
                    }
                    // A video gets a coarse quality slider; the row's subtitle shows its estimated size.
                    let quality = util::is_video(&mime).then(|| {
                        let scale = gtk::Scale::with_range(
                            gtk::Orientation::Horizontal,
                            0.0,
                            (util::VIDEO_LEVELS.len() - 1) as f64,
                            1.0,
                        );
                        scale.set_value(util::DEFAULT_VIDEO_LEVEL as f64);
                        scale.set_round_digits(0);
                        scale.set_draw_value(false);
                        scale.set_width_request(160);
                        scale.set_valign(gtk::Align::Center);
                        scale.set_sensitive(false);
                        scale.set_tooltip_text(Some(t("Video quality")));
                        for i in 0..util::VIDEO_LEVELS.len() {
                            scale.add_mark(i as f64, gtk::PositionType::Bottom, None);
                        }
                        scale
                    });
                    // Trim start/end (seconds) for a video, enabled once the
                    // probe answered and the end defaults to its duration.
                    let trim_widgets: Option<(gtk::SpinButton, gtk::SpinButton)> =
                        quality.as_ref().map(|_| {
                            let start = gtk::SpinButton::with_range(0.0, 86_400.0, 0.1);
                            start.set_digits(1);
                            start.set_width_chars(5);
                            start.set_sensitive(false);
                            start.set_tooltip_text(Some(t("Trim start")));
                            start.set_valign(gtk::Align::Center);
                            let end = gtk::SpinButton::with_range(0.0, 86_400.0, 0.1);
                            end.set_digits(1);
                            end.set_width_chars(5);
                            end.set_sensitive(false);
                            end.set_tooltip_text(Some(t("Trim end")));
                            end.set_valign(gtk::Align::Center);
                            (start, end)
                        });
                    let refresh: Rc<dyn Fn()> = Rc::new({
                        let (size_label, extras, pick, quality, recount) = (
                            size_label.clone(),
                            extras.clone(),
                            pick.clone(),
                            quality.clone(),
                            recount.clone(),
                        );
                        move || {
                            let video = pick.video.get().filter(|_| !pick.hi_res.get());
                            if let Some(scale) = &quality {
                                // Lossless keeps the slider in place, just off.
                                scale.set_sensitive(video.is_some());
                            }
                            let subtitle = match video {
                                Some(info) => {
                                    let bps = util::video_target(&info, pick.video_level.get())
                                        .unwrap_or(info.kbps * 1000);
                                    tf!(
                                        "{} → ≈ {} at {} Mbps",
                                        util::human_size(pick.size),
                                        util::human_size(pick.estimate()),
                                        format!("{:.1}", bps as f64 / 1e6)
                                    )
                                }
                                None => util::human_size(pick.size),
                            };
                            size_label.set_label(&subtitle);
                            size_label.set_tooltip_text(Some(&subtitle));
                            // The options line exists only while something is on it.
                            extras.set_visible(extras.first_child().is_some());
                            recount();
                        }
                    });
                    if let Some(scale) = &quality {
                        {
                            let (pick, refresh) = (pick.clone(), refresh.clone());
                            scale.connect_value_changed(move |scale| {
                                let level = scale.value().round() as usize;
                                if level != pick.video_level.get() {
                                    pick.video_level.set(level);
                                    refresh();
                                }
                            });
                        }
                        let (pick, refresh, source, trim_widgets) = (
                            pick.clone(),
                            refresh.clone(),
                            path.clone(),
                            trim_widgets.clone(),
                        );
                        app::run_in_background(
                            move || util::probe_video_file(&source),
                            move |info| {
                                if let (Some(info), Some((start_spin, end_spin))) =
                                    (info, &trim_widgets)
                                {
                                    let secs = info.duration_us as f64 / 1_000_000.0;
                                    start_spin.set_range(0.0, secs);
                                    end_spin.set_range(0.0, secs);
                                    end_spin.set_value(secs);
                                    start_spin.set_sensitive(true);
                                    end_spin.set_sensitive(true);
                                }
                                pick.video.set(info);
                                refresh();
                            },
                        );
                    }
                    if let Some((trim_start_spin, trim_end_spin)) = &trim_widgets {
                        let (pick_s, refresh_s) = (pick.clone(), refresh.clone());
                        trim_start_spin.connect_value_changed(move |spin| {
                            let value = spin.value();
                            if (value - pick_s.trim_start.get()).abs() > 0.001 {
                                pick_s.trim_start.set(value);
                                refresh_s();
                            }
                        });
                        let (pick_e, refresh_e) = (pick.clone(), refresh.clone());
                        trim_end_spin.connect_value_changed(move |spin| {
                            let value = spin.value();
                            if (value - pick_e.trim_end.get()).abs() > 0.001 {
                                pick_e.trim_end.set(value);
                                refresh_e();
                            }
                        });
                        let trim_box = gtk::Box::builder()
                            .orientation(gtk::Orientation::Horizontal)
                            .spacing(4)
                            .valign(gtk::Align::Center)
                            .build();
                        let trim_label = gtk::Label::new(Some(t("Trim")));
                        trim_label.add_css_class("caption");
                        trim_box.append(&trim_label);
                        trim_box.append(trim_start_spin);
                        trim_box.append(trim_end_spin);
                        extras.append(&trim_box);
                    }
                    let toggle = |label: &str, lossless: bool| {
                        let button = gtk::ToggleButton::builder()
                            .label(label)
                            .valign(gtk::Align::Center)
                            .build();
                        button.add_css_class("caption");
                        // Flat: a raised button's tinted background sat too
                        // close to its label colour on the dark theme.
                        button.add_css_class("flat");
                        let (pick, refresh) = (pick.clone(), refresh.clone());
                        button.connect_toggled(move |b| {
                            let cell = if lossless {
                                &pick.hi_res
                            } else {
                                &pick.view_once
                            };
                            cell.set(b.is_active());
                            refresh();
                        });
                        extras.append(&button);
                    };
                    if let Some(scale) = &quality {
                        scale.set_hexpand(false);
                        extras.append(scale);
                    }
                    // A lossless video is not re-encoded, only stripped of metadata.
                    if util::is_image(&mime) || util::is_video(&mime) {
                        toggle(t("Lossless"), true);
                    }
                    if util::is_image(&mime) || util::is_video(&mime) {
                        toggle(t("View once"), false);
                    }
                    // Shown as soon as it holds anything: for an image there is no
                    // video probe to call `refresh()`, so deciding here (not only
                    // there) keeps Lossless and View once on screen.
                    extras.set_visible(extras.first_child().is_some());
                    let remove = gtk::Button::builder()
                        .icon_name("user-trash-symbolic")
                        .tooltip_text(t("Remove"))
                        .valign(gtk::Align::Center)
                        .build();
                    remove.add_css_class("flat");
                    {
                        let (list, picks, recount, row, pick) = (
                            list.clone(),
                            picks.clone(),
                            recount.clone(),
                            row.clone(),
                            pick.clone(),
                        );
                        remove.connect_clicked(move |_| {
                            picks.borrow_mut().retain(|p| !Rc::ptr_eq(p, &pick));
                            remove_plain_cache_temp(&pick.path);
                            // The list box wraps the plain box in its own row;
                            // remove that wrapper (the row itself when unwrapped).
                            match row.parent() {
                                Some(wrapper) => list.remove(&wrapper),
                                None => list.remove(&row),
                            }
                            recount();
                        });
                    }
                    top.append(&remove);
                    list.append(&row);
                    picks.borrow_mut().push(pick);
                }
                recount();
            }
        });
        add(paths);
        {
            let (add, window) = (add.clone(), window.clone());
            add_more.connect_clicked(move |_| {
                let add = add.clone();
                gtk::FileDialog::builder()
                    .modal(true)
                    .title(t("Send a file"))
                    .build()
                    .open_multiple(Some(&window), gio::Cancellable::NONE, move |result| {
                        let Ok(files) = result else { return };
                        add(files
                            .iter::<gio::File>()
                            .filter_map(|file| file.ok()?.path())
                            .collect());
                    });
            });
        }
        let view = self.clone();
        dialog.connect_response(None, move |_, response| {
            let picked = std::mem::take(&mut *picks.borrow_mut());
            if response != "send" {
                for pick in &picked {
                    remove_plain_cache_temp(&pick.path);
                }
                return;
            }
            let text = caption.text().trim().to_string();
            let last = picked.len().saturating_sub(1);
            let queue = picked
                .iter()
                .enumerate()
                .map(|(i, p)| QueuedFile {
                    path: p.path.clone(),
                    caption: if i == last {
                        text.clone()
                    } else {
                        String::new()
                    },
                    hi_res: p.hi_res.get(),
                    view_once: p.view_once.get(),
                    video_level: p.video_level.get(),
                    trim: p.trim(),
                    quote: i == last,
                })
                .collect();
            view.send_attachment_queue(Rc::new(RefCell::new(queue)));
        });
        dialog.present();
    }

    /// The first quote with a sender the reply field can use: a chip
    /// restored from a draft has no sender stored, so it is looked up among
    /// the loaded bubbles (Android `takeQuote` does the same).
    fn first_quote(&self) -> Option<(String, String, Option<String>)> {
        let (id, preview, sender) = self.quote_input.first()?;
        let sender = sender.or_else(|| {
            self.bubbles
                .borrow()
                .get(&id)
                .map(|bubble| bubble.entry.borrow().sender_identity.clone())
                .filter(|s| !s.is_empty())
        });
        Some((id, preview, sender))
    }

    /// Inserts a quote chip at the composer cursor (see `QuoteInput`).
    pub(super) fn quote_message(
        self: &Rc<Self>,
        id: String,
        preview: String,
        sender: Option<String>,
    ) {
        self.quote_input.quote(id, preview, sender);
        // The buffer's `changed` fired before the chip was in the list, so
        // refresh the draft (it serializes the markers) here.
        self.note_draft(&self.composer.buffer());
    }

    /// Remembers the composer text; it is stored as the draft once typing pauses for a second.
    fn note_draft(self: &Rc<Self>, _buffer: &gtk::TextBuffer) {
        *self.draft_dirty.borrow_mut() = Some(self.quote_input.text());
        let generation = self.draft_gen.get() + 1;
        self.draft_gen.set(generation);
        let view = Rc::downgrade(self);
        glib::timeout_add_local_once(std::time::Duration::from_secs(1), move || {
            if let Some(view) = view
                .upgrade()
                .filter(|view| view.draft_gen.get() == generation)
            {
                view.save_draft();
            }
        });
    }

    /// Stores unsaved composer text as this chat's draft (blank clears it); the chat list shows it.
    pub(super) fn save_draft(&self) {
        let Some(text) = self.draft_dirty.borrow_mut().take() else {
            return;
        };
        let text = if text.trim().is_empty() {
            String::new()
        } else {
            text
        };
        let (chat, main) = (self.conversation.chat_id(), self.main.clone());
        // In order with the other writes: a quick send's clear must not be overtaken by the draft before it.
        serial_in_background(
            move || core::set_draft(&chat, &text),
            move |result| {
                if let Err(error) = result {
                    log::warn!("draft not saved: {error}");
                }
                main.refresh_chats();
            },
        );
    }

    /// Puts the stored draft into an empty composer.
    pub(super) fn load_draft(self: &Rc<Self>) {
        let chat = self.conversation.chat_id();
        let view = Rc::downgrade(self);
        app::run_in_background(
            move || core::draft(&chat),
            move |text| {
                let Some(view) = view.upgrade() else { return };
                let buffer = view.composer.buffer();
                if text.is_empty() || buffer.char_count() > 0 {
                    return;
                }
                view.quote_input.set_text(&text);
                view.draft_dirty.borrow_mut().take();
            },
        );
    }

    /// Sends queued attachments one at a time (see `send_files`): each
    /// file's prep/send finishes before the next starts, so a batch neither
    /// encrypts everything at once nor stacks metadata dialogs.
    fn send_attachment_queue(
        self: &Rc<Self>,
        queue: Rc<RefCell<std::collections::VecDeque<QueuedFile>>>,
    ) {
        let Some(file) = queue.borrow_mut().pop_front() else {
            return;
        };
        let (view, next) = (self.clone(), queue.clone());
        self.send_attachment_then(
            &file.path,
            file.caption,
            file.hi_res,
            file.view_once,
            file.video_level,
            file.trim,
            file.quote,
            Some(Box::new(move || view.send_attachment_queue(next))),
        );
    }

    /// "Compressing video…" with a progress bar fed by `job` and a Cancel
    /// button that sets `job.cancel`. The caller closes it when the work ends.
    fn video_progress_dialog(&self, job: std::sync::Arc<util::VideoJob>) -> Option<adw::MessageDialog> {
        use std::sync::atomic::Ordering;
        let window = self.app().window()?;
        let dialog = adw::MessageDialog::new(Some(&window), Some(t("Compressing video…")), None);
        let bar = gtk::ProgressBar::builder().width_request(320).show_text(true).build();
        dialog.set_extra_child(Some(&bar));
        dialog.add_response("cancel", t("Cancel"));
        dialog.set_close_response("cancel");
        {
            let job = job.clone();
            dialog.connect_response(None, move |_, _| job.cancel.store(true, Ordering::Relaxed));
        }
        let weak = dialog.downgrade();
        glib::timeout_add_local(std::time::Duration::from_millis(250), move || {
            let Some(dialog) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if !dialog.is_visible() {
                return glib::ControlFlow::Break;
            }
            match job.percent.load(Ordering::Relaxed) {
                0 => bar.pulse(),
                p => bar.set_fraction(p as f64 / 100.0),
            }
            glib::ControlFlow::Continue
        });
        dialog.present();
        Some(dialog)
    }

    fn send_attachment_then(
        self: &Rc<Self>,
        path: &std::path::Path,
        caption: String,
        hi_res: bool,
        view_once: bool,
        video_level: usize,
        trim: (f64, f64),
        quote: bool,
        on_done: Option<Box<dyn FnOnce()>>,
    ) {
        let done = std::rc::Rc::new(std::cell::RefCell::new(on_done));
        if self.account_deleted.get() {
            remove_plain_cache_temp(path);
            if let Some(f) = done.borrow_mut().take() {
                f();
            }
            return;
        }
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());
        let mime = util::guess_mime(&file_name);
        let source = path.to_path_buf();
        let want_preview = util::is_image(&mime);
        let reply = if quote { self.first_quote() } else { None };
        let (reply_id, reply_preview, reply_sender) = match reply {
            Some((id, preview, sender)) => (Some(id), Some(preview), sender),
            None => (None, None, None),
        };
        let conversation = self.conversation.clone();
        let view = self.clone();
        let app = self.app().clone();
        app.toast(&tf!("Encrypting {}…", file_name));
        // A video is re-encoded first (unless lossless): that takes a while, so a
        // progress dialog with Cancel shows until it is done.
        let job = (util::is_video(&mime) && !hi_res).then(|| std::sync::Arc::new(util::VideoJob::new(video_level)));
        let progress = job.as_ref().and_then(|job| self.video_progress_dialog(job.clone()));
        let job_for_prep = job.clone();
        // Encryption rewrites the whole file; on a 4 GB attachment this is very
        // much not instant.
        app::run_in_background(
            move || {
                let preview = if want_preview {
                    util::scaled_jpeg(&source.to_string_lossy(), 480, 85)
                } else {
                    None
                };
                let tmp_dir = crate::data_directory().join("attachments/plain_cache");
                let (sent, file_name, mime, unscrubbed) = prepare_outgoing_checked(
                    &source,
                    &file_name,
                    &mime,
                    hi_res,
                    &tmp_dir,
                    job_for_prep.as_deref(),
                    trim,
                );
                (preview, sent, source, file_name, mime, unscrubbed)
            },
            move |(preview, sent, source, file_name, mime, unscrubbed)| {
                if let Some(dialog) = &progress {
                    dialog.set_visible(false);
                    dialog.destroy();
                }
                // Cancelled re-encode: nothing goes out.
                if job.is_some_and(|job| job.cancel.load(std::sync::atomic::Ordering::Relaxed)) {
                    if sent != source {
                        let _ = std::fs::remove_file(&sent);
                    }
                    remove_plain_cache_temp(&source);
                    if let Some(f) = done.borrow_mut().take() {
                        f();
                    }
                    return;
                }
                let app_for_send = app.clone();
                let done_send = done.clone();
                let (sent_keep, source_keep) = (sent.clone(), source.clone());
                let send = move || {
                    app::run_in_background(
                        move || {
                            let sent_path = sent.to_string_lossy().to_string();
                            let outcome = match &conversation {
                                Conversation::Direct { fingerprint, .. } => {
                                    core::prepare_and_send_file(
                                        fingerprint,
                                        &sent_path,
                                        &file_name,
                                        &mime,
                                        preview,
                                        None,
                                        caption,
                                        reply_id,
                                        reply_preview,
                                        view_once,
                                    )
                                    .map(|receipt| receipt.message_id)
                                }
                                Conversation::Group { group_id, .. } => {
                                    core::prepare_and_send_group_file(
                                        group_id,
                                        &sent_path,
                                        &file_name,
                                        &mime,
                                        preview,
                                        None,
                                        caption,
                                        reply_id,
                                        reply_preview,
                                        reply_sender,
                                        view_once,
                                    )
                                }
                            };
                            if sent != source {
                                let _ = std::fs::remove_file(&sent);
                            }
                            // A pasted picture is our own temporary copy: kept when the send fails.
                            if outcome.is_ok() && source.starts_with(
                                crate::data_directory().join("attachments/plain_cache"),
                            ) {
                                let _ = std::fs::remove_file(&source);
                            }
                            outcome
                                .map(|id| super::history::sent_attachment_entry(&conversation, &id))
                        },
                        move |result| {
                            match result {
                                // The bubble is built from the archive row, as a
                                // restart would show it; no full reload.
                                Ok(entry) => {
                                    if quote {
                                        view.quote_input.remove_first();
                                    }
                                    view.show_sent_attachment(entry);
                                }
                                Err(error) => {
                                    app_for_send.toast(&tf!("Could not send the file: {}", error))
                                }
                            }
                            if let Some(f) = done_send.borrow_mut().take() {
                                f();
                            }
                        },
                    );
                };
                if unscrubbed {
                    // Same contract as Android: never send location and device
                    // metadata without asking. Declining removes the prepared
                    // temp copy instead of leaving it in `plain_cache`.
                    let cleanup = {
                        let (sent, source, done) =
                            (sent_keep.clone(), source_keep.clone(), done.clone());
                        move || {
                            if sent != source {
                                let _ = std::fs::remove_file(&sent);
                            }
                            if let Some(f) = done.borrow_mut().take() {
                                f();
                            }
                        }
                    };
                    match app.window() {
                        Some(window) => {
                            let dialog = adw::MessageDialog::new(
                                Some(&window),
                                Some(t("Send with metadata?")),
                                Some(t("The metadata (location, device, time) of this file could not be removed. Send it anyway?")),
                            );
                            dialog.add_response("cancel", t("Cancel"));
                            dialog.add_response("accept", t("Send anyway"));
                            dialog.set_default_response(Some("cancel"));
                            dialog.set_close_response("cancel");
                            dialog.set_response_appearance(
                                "accept",
                                adw::ResponseAppearance::Destructive,
                            );
                            let send = std::cell::RefCell::new(Some(send));
                            dialog.connect_response(None, move |_, response| {
                                if response == "accept" {
                                    if let Some(send) = send.borrow_mut().take() {
                                        send();
                                    }
                                } else {
                                    cleanup();
                                }
                            });
                            dialog.present();
                        }
                        None => cleanup(),
                    }
                } else {
                    send();
                }
            },
        );
    }

    /// My stickers in a popover: click sends, right click opens the sticker
    /// menu (favorite, folders, delete), "Add" imports a picture. Folders come
    /// first; a folder shows only its stickers, Back or Escape leaves it. The
    /// pictures are converted one by one off the GTK thread and stop when the
    /// popover closes or shows something else.
    pub(super) fn sticker_picker(self: &Rc<Self>, anchor: &gtk::Button) {
        let popover = gtk::Popover::new();
        popover.set_parent(anchor);
        popover.connect_closed(|popover| popover.unparent());

        let grid = gtk::FlowBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .max_children_per_line(5)
            .min_children_per_line(5)
            .homogeneous(true)
            // Rows keep their own height. Filling the scroller's minimum height stretched a single row (and the folder button
            // in it) into a tall pill.
            .valign(gtk::Align::Start)
            .build();
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .min_content_width(380)
            .min_content_height(320)
            .child(&grid)
            .build();
        let add = gtk::Button::builder().label(t("Add from file…")).build();
        {
            let (view, popover) = (self.clone(), popover.clone());
            add.connect_clicked(move |_| {
                popover.popdown();
                view.import_sticker();
            });
        }
        let fetch = gtk::Button::builder()
            .label(t("Fetch stickers from phone"))
            .build();
        {
            let (app, popover) = (self.app().clone(), popover.clone());
            fetch.connect_clicked(move |_| {
                popover.popdown();
                let app = app.clone();
                app::run_in_background(
                    core::request_stickers_from_phone,
                    move |result| match result {
                        Ok(()) => {
                            app.toast(t("Asked your phone: stickers arrive in the background"))
                        }
                        Err(error) => app.toast(&tf!("Could not ask your phone: {}", error)),
                    },
                );
            });
        }
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_homogeneous(true);
        buttons.append(&add);
        buttons.append(&fetch);
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
        column.append(&header);
        column.append(&scroller);
        column.append(&buttons);
        popover.set_child(Some(&column));

        let picker = Rc::new(StickerPopover {
            popover: popover.clone(),
            grid,
            header,
            folder: RefCell::new(None),
            folders: RefCell::new(Vec::new()),
            generation: Cell::new(0),
        });
        // The only strong reference: every other closure holds the picker weakly. Without it the
        // picker would be dropped when this function returns, so the loader would stop and the grid would stay empty.
        {
            let keep = RefCell::new(Some(picker.clone()));
            popover.connect_closed(move |_| {
                keep.take();
            });
        }
        // Escape in a folder goes back to all stickers; at the top it closes.
        // Weak: the popover owns this closure, and the picker owns the popover.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        {
            let (view, weak) = (self.clone(), Rc::downgrade(&picker));
            keys.connect_key_pressed(move |_, key, _, _| {
                let Some(picker) = weak.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                if key == gtk::gdk::Key::Escape && picker.folder.borrow().is_some() {
                    picker.folder.replace(None);
                    view.fill_sticker_picker(&picker);
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            });
        }
        popover.add_controller(keys);
        self.fill_sticker_picker(&picker);
        popover.popup();
    }

    /// Fills the popover again if it is still open (after a folder change).
    fn refill_sticker_picker(self: &Rc<Self>, weak: &std::rc::Weak<StickerPopover>) {
        if let Some(picker) = weak.upgrade() {
            if picker.popover.parent().is_some() {
                self.fill_sticker_picker(&picker);
            }
        }
    }

    /// The header (New folder, or Back / Rename / Delete in a folder), then
    /// the folders (at the top only) and the stickers shown.
    fn fill_sticker_picker(self: &Rc<Self>, picker: &Rc<StickerPopover>) {
        let generation = picker.generation.get() + 1;
        picker.generation.set(generation);
        while let Some(child) = picker.grid.first_child() {
            picker.grid.remove(&child);
        }
        while let Some(child) = picker.header.first_child() {
            picker.header.remove(&child);
        }
        let open = picker.folder.borrow().clone();
        let weak = Rc::downgrade(picker);
        match &open {
            None => {
                let new = gtk::Button::builder().label(t("New folder…")).build();
                let (view, weak) = (self.clone(), weak.clone());
                new.connect_clicked(move |_| {
                    let (view_for_name, weak) = (view.clone(), weak.clone());
                    dialogs::prompt(
                        view.app(),
                        t("New folder"),
                        "",
                        t("Folder name"),
                        "",
                        t("Create"),
                        move |name| {
                            let (view, weak) = (view_for_name.clone(), weak.clone());
                            app::run_in_background(
                                move || core::create_sticker_folder(&name),
                                move |result| match result {
                                    Ok(_) => {
                                        view.app().toast(t("Folder created"));
                                        view.refill_sticker_picker(&weak);
                                    }
                                    Err(error) => view
                                        .app()
                                        .toast(&tf!("Could not create the folder: {}", error)),
                                },
                            );
                        },
                    );
                });
                picker.header.append(&new);
            }
            Some(folder) => {
                let back = gtk::Button::builder()
                    .label(format!("‹ {}", folder.name))
                    .hexpand(true)
                    .build();
                {
                    let (view, weak) = (self.clone(), weak.clone());
                    back.connect_clicked(move |_| {
                        let Some(picker) = weak.upgrade() else { return };
                        picker.folder.replace(None);
                        view.fill_sticker_picker(&picker);
                    });
                }
                let rename = gtk::Button::builder().label(t("Rename folder")).build();
                {
                    let (view, weak, folder) = (self.clone(), weak.clone(), folder.clone());
                    rename.connect_clicked(move |_| {
                        let (view_for_name, weak, id) = (view.clone(), weak.clone(), folder.id);
                        dialogs::prompt(
                            view.app(),
                            t("Rename folder"),
                            "",
                            t("Folder name"),
                            &folder.name,
                            t("Rename"),
                            move |name| {
                                let (view, weak, shown) =
                                    (view_for_name.clone(), weak.clone(), name.clone());
                                app::run_in_background(
                                    move || core::rename_sticker_folder(id, &name),
                                    move |result| match result {
                                        Ok(()) => {
                                            if let Some(picker) = weak.upgrade() {
                                                if let Some(open) =
                                                    picker.folder.borrow_mut().as_mut()
                                                {
                                                    open.name = shown;
                                                }
                                            }
                                            view.refill_sticker_picker(&weak);
                                        }
                                        Err(error) => view
                                            .app()
                                            .toast(&tf!("Could not rename the folder: {}", error)),
                                    },
                                );
                            },
                        );
                    });
                }
                let delete = gtk::Button::builder().label(t("Delete folder")).build();
                delete.add_css_class("destructive-action");
                {
                    let (view, weak, folder) = (self.clone(), weak.clone(), folder.clone());
                    delete.connect_clicked(move |_| {
                        let (view_for_delete, weak, id) = (view.clone(), weak.clone(), folder.id);
                        let body = tf!(
                            "The folder \"{}\" is removed. Its stickers stay.",
                            folder.name
                        );
                        dialogs::confirm(
                            view.app(),
                            t("Delete this folder?"),
                            &body,
                            t("Delete"),
                            true,
                            move || {
                                let (view, weak) = (view_for_delete.clone(), weak.clone());
                                app::run_in_background(
                                    move || core::delete_sticker_folder(id),
                                    move |result| match result {
                                        Ok(()) => {
                                            if let Some(picker) = weak.upgrade() {
                                                picker.folder.replace(None);
                                            }
                                            view.refill_sticker_picker(&weak);
                                        }
                                        Err(error) => view
                                            .app()
                                            .toast(&tf!("Could not delete the folder: {}", error)),
                                    },
                                );
                            },
                        );
                    });
                }
                picker.header.append(&back);
                picker.header.append(&rename);
                picker.header.append(&delete);
            }
        }

        // Listed and decoded off the GTK thread: the list takes the core
        // lock, and a big GIF froze the window.
        // ponytail: the grid shows an animated sticker's first frame.
        // Bounded: the producer stops decoding ahead of the UI instead of
        // queueing the whole library (textures included) in memory.
        let (tx, rx) = async_channel::bounded::<StickerLoad>(8);
        let shown = open.as_ref().map(|f| f.id);
        std::thread::spawn(move || {
            let folders = core::list_sticker_folders();
            let only: Option<HashSet<String>> = shown.map(|id| {
                folders
                    .iter()
                    .find(|f| f.id == id)
                    .map(|f| f.stickers.iter().cloned().collect())
                    .unwrap_or_default()
            });
            let stickers: Vec<core::StickerEntry> = core::list_stickers()
                .into_iter()
                .filter(|s| only.as_ref().map_or(true, |only| only.contains(&s.id)))
                .collect();
            // Decoded to plain RGBA on this worker (a Pixbuf is not Send);
            // the GdkTexture is built on the main thread when the cell is
            // created.
            let load = |sticker: &core::StickerEntry| {
                let path = if sticker.animated {
                    core::sticker_first_frame(&sticker.id)
                } else {
                    core::sticker_plain_path(&sticker.id)
                };
                path.ok()
                    .and_then(|p| gtk::gdk_pixbuf::Pixbuf::from_file(p).ok())
                    .and_then(|pb| crate::ui::media::decode_rgba_pixbuf(&pb))
            };
            // Folder previews: the first four stickers of each folder, in grid
            // order. Decoded once; the grid below reuses them.
            let mut decoded: HashMap<String, Option<(i32, i32, Vec<u8>)>> = HashMap::new();
            let mut previews: Vec<Vec<(i32, i32, Vec<u8>)>> = Vec::new();
            if shown.is_none() {
                for folder in &folders {
                    let mut textures = Vec::new();
                    for sticker in stickers.iter().filter(|s| folder.stickers.contains(&s.id)) {
                        if textures.len() == 4 {
                            break;
                        }
                        if let Some(texture) = decoded
                            .entry(sticker.id.clone())
                            .or_insert_with(|| load(sticker))
                        {
                            textures.push(texture.clone());
                        }
                    }
                    previews.push(textures);
                }
            }
            if tx
                .send_blocking(StickerLoad::Folders(folders, previews))
                .is_err()
            {
                return;
            }
            if stickers.is_empty() {
                let _ = tx.send_blocking(StickerLoad::Empty);
            }
            for sticker in stickers {
                let texture = decoded
                    .remove(&sticker.id)
                    .unwrap_or_else(|| load(&sticker));
                if tx
                    .send_blocking(StickerLoad::Sticker(sticker.id, sticker.favorite, texture))
                    .is_err()
                {
                    break; // popover closed or refilled
                }
            }
        });
        let view = self.clone();
        glib::spawn_future_local(async move {
            while let Ok(item) = rx.recv().await {
                let Some(picker) = weak.upgrade() else { break };
                if picker.generation.get() != generation || picker.popover.parent().is_none() {
                    break;
                }
                match item {
                    StickerLoad::Folders(folders, previews) => {
                        let open = picker.folder.borrow().as_ref().map(|f| f.id);
                        match open {
                            // The folder is gone (deleted meanwhile): back to the top.
                            Some(id) if !folders.iter().any(|f| f.id == id) => {
                                picker.folder.replace(None);
                                view.fill_sticker_picker(&picker);
                                break;
                            }
                            Some(_) => {}
                            None => {
                                for (i, folder) in folders.iter().enumerate() {
                                    let textures: Vec<gtk::gdk::Texture> = previews
                                        .get(i)
                                        .map(|px| {
                                            px.iter()
                                                .map(crate::ui::media::texture_from_rgba)
                                                .collect()
                                        })
                                        .unwrap_or_default();
                                    picker.grid.append(
                                        &view.sticker_folder_cell(&picker, folder, &textures),
                                    );
                                }
                            }
                        }
                        picker.folders.replace(folders);
                    }
                    StickerLoad::Empty => {
                        let text = if open.is_some() {
                            t("No stickers in this folder")
                        } else {
                            t("No stickers yet")
                        };
                        picker.grid.append(&gtk::Label::new(Some(text)));
                    }
                    StickerLoad::Sticker(id, favorite, Some(rgba)) => {
                        let texture = crate::ui::media::texture_from_rgba(&rgba);
                        picker
                            .grid
                            .append(&view.sticker_cell(&picker, id, favorite, &texture));
                    }
                    StickerLoad::Sticker(_, _, None) => {}
                }
            }
        });
    }

    /// A folder: up to four of its stickers in a 2×2 grid under its name;
    /// an empty folder shows the folder icon.
    fn sticker_folder_cell(
        self: &Rc<Self>,
        picker: &Rc<StickerPopover>,
        folder: &core::StickerFolder,
        previews: &[gtk::gdk::Texture],
    ) -> gtk::Button {
        let label = gtk::Label::builder()
            .label(format!("{} ({})", folder.name, folder.stickers.len()))
            .justify(gtk::Justification::Center)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .max_width_chars(8)
            .valign(gtk::Align::End)
            .build();
        let child = gtk::Overlay::new();
        if previews.is_empty() {
            let icon = gtk::Label::new(Some("📁"));
            icon.set_size_request(64, 64);
            child.set_child(Some(&icon));
        } else {
            let grid = gtk::Grid::builder()
                .row_homogeneous(true)
                .column_homogeneous(true)
                .build();
            grid.set_size_request(64, 64);
            for (i, texture) in previews.iter().enumerate() {
                let picture = gtk::Picture::for_paintable(texture);
                picture.set_content_fit(gtk::ContentFit::Contain);
                picture.set_size_request(32, 32);
                grid.attach(&picture, (i % 2) as i32, (i / 2) as i32, 1, 1);
            }
            child.set_child(Some(&grid));
            label.add_css_class("osd");
        }
        child.add_overlay(&label);
        let button = gtk::Button::builder()
            .child(&child)
            .tooltip_text(folder.name.as_str())
            .build();
        button.set_size_request(64, 64);
        let (view, weak, folder) = (self.clone(), Rc::downgrade(picker), folder.clone());
        button.connect_clicked(move |_| {
            let Some(picker) = weak.upgrade() else { return };
            picker.folder.replace(Some(folder.clone()));
            view.fill_sticker_picker(&picker);
        });
        button
    }

    /// A sticker: click sends, right click opens its menu.
    fn sticker_cell(
        self: &Rc<Self>,
        picker: &Rc<StickerPopover>,
        id: String,
        favorite: bool,
        texture: &gtk::gdk::Texture,
    ) -> gtk::Button {
        let picture = gtk::Picture::for_paintable(texture);
        picture.set_size_request(64, 64);
        picture.set_content_fit(gtk::ContentFit::Contain);
        let button = gtk::Button::builder().child(&picture).build();
        button.add_css_class("flat");
        {
            let (view, id, popover) = (self.clone(), id.clone(), picker.popover.clone());
            button.connect_clicked(move |_| {
                popover.popdown();
                view.send_sticker(&id);
            });
        }
        let right = gtk::GestureClick::builder()
            .button(gtk::gdk::BUTTON_SECONDARY)
            .build();
        {
            let (view, weak, button_ref) =
                (self.clone(), Rc::downgrade(picker), button.downgrade());
            let favorite = Rc::new(Cell::new(favorite));
            right.connect_pressed(move |_, _, x, y| {
                let (Some(picker), Some(button)) = (weak.upgrade(), button_ref.upgrade()) else {
                    return;
                };
                view.sticker_menu(&picker, &button, &id, &favorite, x, y);
            });
        }
        button.add_controller(right);
        button
    }

    fn sticker_menu(
        self: &Rc<Self>,
        picker: &Rc<StickerPopover>,
        button: &gtk::Button,
        id: &str,
        favorite: &Rc<Cell<bool>>,
        x: f64,
        y: f64,
    ) {
        let (menu, items) = crate::ui::widgets::menu_popover();
        menu.set_parent(button);
        menu.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
        menu.set_position(gtk::PositionType::Right); // right of the pointer; GTK flips it without room
        menu.connect_closed(|menu| menu.unparent());
        let app = self.app().clone();
        // The cell leaves the grid: deleted, or taken out of the shown folder.
        let hide = {
            let button = button.clone();
            move || {
                button
                    .parent()
                    .unwrap_or_else(|| button.clone().upcast())
                    .set_visible(false)
            }
        };

        let fav = crate::ui::widgets::menu_item(
            "starred-symbolic",
            if favorite.get() {
                t("Unfavorite")
            } else {
                t("Favorite")
            },
        );
        {
            let (id, favorite, menu, app) =
                (id.to_string(), favorite.clone(), menu.clone(), app.clone());
            fav.connect_clicked(move |_| {
                menu.popdown();
                let want = !favorite.get();
                let (id, favorite, app) = (id.clone(), favorite.clone(), app.clone());
                app::run_in_background(
                    move || core::set_sticker_favorite(&id, want),
                    move |result| match result {
                        // Shown first from the next opening on.
                        Ok(()) => favorite.set(want),
                        Err(error) => app.toast(&tf!("Could not change the sticker: {}", error)),
                    },
                );
            });
        }
        items.append(&fav);

        let to_folder = crate::ui::widgets::menu_item("folder-symbolic", t("Add to folder…"));
        {
            let (view, picker, button, id, menu) = (
                self.clone(),
                picker.clone(),
                button.clone(),
                id.to_string(),
                menu.clone(),
            );
            to_folder.connect_clicked(move |_| {
                menu.popdown();
                view.sticker_folder_menu(&picker, &button, &id);
            });
        }
        items.append(&to_folder);

        if let Some(folder) = picker.folder.borrow().clone() {
            let out =
                crate::ui::widgets::menu_item("list-remove-symbolic", t("Remove from folder"));
            let (id, menu, app, hide) = (id.to_string(), menu.clone(), app.clone(), hide.clone());
            out.connect_clicked(move |_| {
                menu.popdown();
                let (ids, app, hide) = (vec![id.clone()], app.clone(), hide.clone());
                app::run_in_background(
                    move || core::remove_stickers_from_folder(folder.id, &ids),
                    move |result| match result {
                        Ok(()) => hide(),
                        Err(error) => app.toast(&tf!(
                            "Could not remove the sticker from the folder: {}",
                            error
                        )),
                    },
                );
            });
            items.append(&out);
        }

        let delete = crate::ui::widgets::menu_item("edit-delete-symbolic", t("Delete"));
        delete.add_css_class("destructive-action");
        {
            let (id, menu) = (id.to_string(), menu.clone());
            delete.connect_clicked(move |_| {
                menu.popdown();
                let (id, app, hide) = (id.clone(), app.clone(), hide.clone());
                dialogs::confirm(
                    &app.clone(),
                    t("Delete this sticker?"),
                    t("It is removed from all your devices."),
                    t("Delete"),
                    true,
                    move || {
                        let (id, app, hide) = (id.clone(), app.clone(), hide.clone());
                        app::run_in_background(
                            move || core::delete_sticker(&id),
                            move |result| match result {
                                Ok(()) => hide(),
                                Err(error) => {
                                    app.toast(&tf!("Could not delete the sticker: {}", error))
                                }
                            },
                        );
                    },
                );
            });
        }
        items.append(&delete);
        menu.popup();
    }

    /// "Add to folder…": every folder, then "New folder…".
    fn sticker_folder_menu(
        self: &Rc<Self>,
        picker: &Rc<StickerPopover>,
        button: &gtk::Button,
        id: &str,
    ) {
        let (menu, items) = crate::ui::widgets::menu_popover();
        menu.set_parent(button);
        menu.connect_closed(|menu| menu.unparent());
        let app = self.app().clone();
        let add = {
            let (id, app, view, weak) = (
                id.to_string(),
                app.clone(),
                self.clone(),
                Rc::downgrade(picker),
            );
            move |folder_id: i64, name: String| {
                let (ids, app, view, weak) =
                    (vec![id.clone()], app.clone(), view.clone(), weak.clone());
                app::run_in_background(
                    move || core::add_stickers_to_folder(folder_id, &ids),
                    move |result| match result {
                        Ok(()) => {
                            app.toast(&tf!("Added to {}", name));
                            // The folder cell's count and preview are read at fill time.
                            view.refill_sticker_picker(&weak);
                        }
                        Err(error) => {
                            app.toast(&tf!("Could not add the sticker to the folder: {}", error))
                        }
                    },
                );
            }
        };
        for folder in picker.folders.borrow().iter() {
            let item = crate::ui::widgets::menu_item("folder-symbolic", &folder.name);
            let (add, menu, folder_id, name) =
                (add.clone(), menu.clone(), folder.id, folder.name.clone());
            item.connect_clicked(move |_| {
                menu.popdown();
                add(folder_id, name.clone());
            });
            items.append(&item);
        }
        let new = crate::ui::widgets::menu_item("folder-new-symbolic", t("New folder…"));
        {
            let menu = menu.clone();
            new.connect_clicked(move |_| {
                menu.popdown();
                let (add, app_for_create) = (add.clone(), app.clone());
                dialogs::prompt(
                    &app,
                    t("New folder"),
                    "",
                    t("Folder name"),
                    "",
                    t("Create"),
                    move |name| {
                        let (add, app) = (add.clone(), app_for_create.clone());
                        let folder_name = name.clone();
                        app::run_in_background(
                            move || core::create_sticker_folder(&name),
                            move |result| match result {
                                Ok(folder_id) => add(folder_id, folder_name),
                                Err(error) => {
                                    app.toast(&tf!("Could not create the folder: {}", error))
                                }
                            },
                        );
                    },
                );
            });
        }
        items.append(&new);
        menu.popup();
    }

    pub(super) fn send_sticker(self: &Rc<Self>, sticker_id: &str) {
        let (target, group) = match &self.conversation {
            Conversation::Direct { fingerprint, .. } => (fingerprint.clone(), false),
            Conversation::Group { group_id, .. } => (group_id.clone(), true),
        };
        let reply = self.first_quote();
        let id = sticker_id.to_string();
        let view = self.clone();
        let conversation = self.conversation.clone();
        app::run_in_background(
            move || {
                core::send_sticker(&target, group, &id, reply)
                    .map(|id| super::history::sent_attachment_entry(&conversation, &id))
            },
            move |result| match result {
                Ok(entry) => {
                    view.quote_input.remove_first();
                    view.show_sent_attachment(entry);
                }
                Err(error) => view
                    .app()
                    .toast(&tf!("Could not send the sticker: {}", error)),
            },
        );
    }

    pub(super) fn import_sticker(self: &Rc<Self>) {
        let Some(window) = self.app().window() else {
            return;
        };
        let filter = gtk::FileFilter::new();
        filter.set_name(Some(t("Pictures")));
        filter.add_pixbuf_formats();
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let dialog = gtk::FileDialog::builder()
            .modal(false)
            .title(t("Add a sticker"))
            .filters(&filters)
            .build();
        let app = self.app().clone();
        dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
            let Ok(file) = result else { return };
            let Some(path) = file.path() else { return };
            app::run_in_background(
                move || {
                    let (rgba, w, h) = util::image_rgba(&path.to_string_lossy(), 600)
                        .ok_or_else(|| t("this picture cannot be read").to_string())?;
                    core::import_sticker_rgba(rgba, w, h)
                },
                move |result| match result {
                    Ok(_) => app.toast(t("Added to your stickers")),
                    Err(error) => app.toast(&tf!("Could not add the sticker: {}", error)),
                },
            );
        });
    }

    /// Fire-and-forget; only sent on a false<->true transition, never per
    /// keystroke.
    pub(super) fn set_typing(&self, typing: bool) {
        if self.conversation.is_saved() {
            return;
        }
        if typing {
            self.last_typing_sent.set(util::now_ms());
        }
        if self.typing_active.get() == typing {
            return;
        }
        self.typing_active.set(typing);
        match &self.conversation {
            Conversation::Direct { fingerprint, .. } => {
                let fingerprint = fingerprint.clone();
                bg_serial(move || core::send_typing_indicator(&fingerprint, typing));
            }
            Conversation::Group { group_id, .. } => {
                let group_id = group_id.clone();
                bg_serial(move || core::send_group_typing_indicator(&group_id, typing));
            }
        }
    }
}

// --- live updates ---

/// One worker runs the fire-and-forget core calls (typing, read sync, seen
/// receipts) in order: no thread per transition, and a typing "false" can no
/// longer overtake its "true".
pub(super) fn bg_serial(job: impl FnOnce() + Send + 'static) {
    type Job = Box<dyn FnOnce() + Send>;
    static TX: std::sync::OnceLock<std::sync::mpsc::Sender<Job>> = std::sync::OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                // A panicking job must not kill the only serial worker:
                // every later typing/read-receipt job would queue forever.
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).is_err() {
                    log::warn!("bg_serial job panicked; worker continues");
                }
            }
        });
        tx
    });
    let _ = tx.send(Box::new(job));
}

/// `run_in_background` on the `bg_serial` worker: jobs reach the core in
/// the order they were started, and `then` gets each result on the GTK thread.
pub(super) fn serial_in_background<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    then: impl FnOnce(T) + 'static,
) {
    let (sender, receiver) = async_channel::bounded::<T>(1);
    bg_serial(move || {
        let _ = sender.send_blocking(work());
    });
    glib::spawn_future_local(async move {
        if let Ok(result) = receiver.recv().await {
            then(result);
        }
    });
}

/// Ids of the members whose "@Name" is in `text`. The name must end at a
/// non-letter/digit or the end of the text ("@Alice" does not mention "Al");
/// at each '@' only the longest matching name counts. "@everyone" (same
/// boundary rule, case-insensitive) adds the core's `@everyone` sentinel
/// instead of every member id, so the receiver expands it to whoever is a
/// member then.
pub(super) fn mentioned_ids(text: &str, candidates: &[(String, String)]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for (at, _) in text.match_indices('@') {
        let rest = &text[at + 1..];
        if rest.to_lowercase().starts_with("everyone")
            && !rest
                .get("everyone".len()..)
                .and_then(|tail| tail.chars().next())
                .is_some_and(char::is_alphanumeric)
            && !ids.iter().any(|id| id == "@everyone")
        {
            ids.push("@everyone".to_string());
        }
        let hits: Vec<&(String, String)> = candidates
            .iter()
            .filter(|(_, name)| {
                // Case-insensitive match ("@anna" mentions Anna), still
                // requiring a word boundary after the name so e-mail-like
                // text ("anna@example.com" for a member named Ann) differs.
                !name.is_empty()
                    && rest.to_lowercase().starts_with(&name.to_lowercase())
                    && !rest
                        .get(name.len()..)
                        .and_then(|tail| tail.chars().next())
                        .is_some_and(char::is_alphanumeric)
            })
            .collect();
        let longest = hits.iter().map(|(_, name)| name.len()).max();
        for (id, name) in hits {
            if Some(name.len()) == longest && !ids.contains(id) {
                ids.push(id.clone());
            }
        }
    }
    ids
}

/// The open sticker popover: the folder it shows, and a generation that stops
/// an older fill's loader.
pub(super) struct StickerPopover {
    popover: gtk::Popover,
    grid: gtk::FlowBox,
    header: gtk::Box,
    folder: RefCell<Option<core::StickerFolder>>,
    /// Every folder, for "Add to folder…".
    folders: RefCell<Vec<core::StickerFolder>>,
    generation: Cell<u64>,
}

/// What the sticker loader thread sends, in this order.
enum StickerLoad {
    /// The folders and, at the top level, each folder's preview pictures
    /// (plain RGBA decoded on the loader thread; textures are built on the
    /// main thread from them).
    Folders(Vec<core::StickerFolder>, Vec<Vec<(i32, i32, Vec<u8>)>>),
    Empty,
    Sticker(String, bool, Option<(i32, i32, Vec<u8>)>),
}

/// One file of a `send_files` batch with its own choices.
struct QueuedFile {
    path: std::path::PathBuf,
    caption: String,
    hi_res: bool,
    view_once: bool,
    /// Index into `util::VIDEO_LEVELS`; used only for a re-encoded video.
    video_level: usize,
    /// Video trim in seconds (`(start, end)`; 0/0 keeps the whole file).
    trim: (f64, f64),
    /// The active reply goes with the last file, like the caption.
    quote: bool,
}
