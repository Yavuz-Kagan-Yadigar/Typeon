//! Per-message actions: context menu, forward, edit, delete, reply, seen, read state.

use super::*;

impl ChatView {
    pub(super) fn bubble_menu(self: &Rc<Self>, anchor: &gtk::Box, entry: &Entry, x: f64, y: f64) {
        let (popover, items) = crate::ui::widgets::menu_popover();
        popover.set_parent(anchor);
        popover.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
        popover.set_position(gtk::PositionType::Right); // right of the pointer; GTK flips it without room
        popover.connect_closed(|popover| popover.unparent());

        let mut actions: Vec<(&str, String, bool, Box<dyn Fn()>)> = Vec::new();
        // My scheduled message, not due yet: edit it (text), delete it (it never goes out), or copy its text. Nothing
        // else applies before it is out.
        if entry.mine
            && entry.status.as_deref() == Some("scheduled")
            && entry.order_key > util::now_ms()
        {
            if entry.attachment.is_none() {
                let text = entry.text.clone();
                let clip = anchor.clone();
                actions.push((
                    "edit-copy-symbolic",
                    t("Copy").to_string(),
                    false,
                    Box::new(move || clip.clipboard().set_text(&text)),
                ));
                let (view, edited) = (self.clone(), entry.clone());
                actions.push((
                    "document-edit-symbolic",
                    t("Edit").to_string(),
                    false,
                    Box::new(move || view.edit_message(&edited.id, &edited.text)),
                ));
            }
            let view = self.clone();
            let id = entry.id.clone();
            actions.push((
                "edit-delete-symbolic",
                t("Delete").to_string(),
                true,
                Box::new(move || {
                    let (view, id) = (view.clone(), id.clone());
                    let core_id = id.clone();
                    app::run_in_background(
                        move || core::cancel_scheduled(&core_id),
                        move |ok| {
                            if ok {
                                view.slide_out(&id);
                                view.main.refresh_chats();
                            } else {
                                view.app()
                                    .toast(t("Too late to cancel: the message is already due."));
                            }
                        },
                    );
                }),
            ));
        } else {
            self.push_bubble_actions(anchor, entry, &mut actions);
        }
        self.show_menu_actions(&popover, &items, actions);
    }

    fn push_bubble_actions(
        self: &Rc<Self>,
        anchor: &gtk::Box,
        entry: &Entry,
        actions: &mut Vec<(&'static str, String, bool, Box<dyn Fn()>)>,
    ) {
        // Disappearing: nothing that copies it out (copy, reply quote, forward, save, add sticker).
        let locked = entry.expire.is_some();

        {
            let view = self.clone();
            let id = entry.id.clone();
            actions.push((
                "object-select-symbolic",
                t("Select").to_string(),
                false,
                Box::new(move || view.start_selection(&id)),
            ));
        }

        let saved = self.conversation.is_saved();
        if !saved && !entry.deleted && !entry.id.starts_with("legacy:") {
            let view = self.clone();
            let entry = entry.clone();
            let anchor = anchor.clone();
            actions.push((
                "face-smile-symbolic",
                t("React").to_string(),
                false,
                Box::new(move || view.pick_reaction(&anchor, &entry)),
            ));
        }

        if !entry.deleted && !entry.reactions.is_empty() {
            let view = self.clone();
            let entry = entry.clone();
            actions.push((
                "view-list-symbolic",
                t("Reactions").to_string(),
                false,
                Box::new(move || view.show_reactions(&entry)),
            ));
        }

        // The JPEG XL as it came; opening it gives a PNG.
        if let Some(attachment) = entry.attachment.as_ref().filter(|a| {
            !locked && !entry.deleted && !a.sticker && a.file_name.to_lowercase().ends_with(".jxl")
        }) {
            let view = self.clone();
            let (file_id, name) = (attachment.file_id.clone(), attachment.file_name.clone());
            actions.push((
                "document-save-symbolic",
                t("Save as JPEG XL").to_string(),
                false,
                Box::new(move || {
                    let (view, file_id, name) = (view.clone(), file_id.clone(), name.clone());
                    app::run_in_background(
                        move || core::attachment_original_path(&file_id),
                        move |result| match result {
                            Ok(path) => crate::ui::media::save_copy(view.app(), &path, &name),
                            Err(error) => view.app().toast(&tf!("Could not save: {}", error)),
                        },
                    );
                }),
            ));
        }

        // Stickers are not offered: sent as a file they would lose the sticker look.
        if !locked
            && !entry.deleted
            && !entry.id.starts_with("legacy:")
            && !entry.attachment.as_ref().is_some_and(|a| a.sticker)
        {
            {
                let view = self.clone();
                let entry = entry.clone();
                actions.push((
                    "mail-forward-symbolic",
                    t("Forward").to_string(),
                    false,
                    Box::new(move || view.forward(&entry)),
                ));
            }
            if !saved {
                let view = self.clone();
                let entry = entry.clone();
                actions.push((
                    "user-bookmarks-symbolic",
                    t("Save").to_string(),
                    false,
                    Box::new(move || {
                        view.forward_send(
                            &entry,
                            Conversation::saved(),
                            t("Saved to Saved messages"),
                        )
                    }),
                ));
            }
        }

        // An attachment's own copy entries: the file (an image as a picture) and, when it has one, the caption.
        if let Some(attachment) = entry
            .attachment
            .as_ref()
            .filter(|a| !locked && !entry.deleted && a.status == "complete")
        {
            let (app, file_id, clip) = (self.app().clone(), attachment.file_id.clone(), anchor.clone());
            let image = util::is_image(&attachment.mime);
            actions.push((
                "edit-copy-symbolic",
                if image { t("Copy image") } else { t("Copy attachment") }.to_string(),
                false,
                Box::new(move || {
                    let (app, file_id, clipboard) = (app.clone(), file_id.clone(), clip.clipboard());
                    app::run_in_background(
                        move || core::attachment_plaintext_path(&file_id),
                        move |result| match result {
                            Ok(path) if image => crate::ui::media::copy_image(&app, &path, clipboard),
                            Ok(path) => crate::ui::media::copy_file(&app, &path, clipboard),
                            Err(_) => app.toast(t("Could not copy the attachment")),
                        },
                    );
                }),
            ));
        }
        if !locked && !entry.deleted && entry.attachment.is_some() && !entry.text.trim().is_empty() {
            let (text, clip, app) = (util::quote_plain(&entry.text), anchor.clone(), self.app().clone());
            actions.push((
                "edit-copy-symbolic",
                t("Copy caption").to_string(),
                false,
                Box::new(move || {
                    clip.clipboard().set_text(&text);
                    app.toast(t("Copied"));
                }),
            ));
        }

        // Who got my message, with Resend for those who did not (Android: DeliveryInfo.kt).
        if !saved && entry.mine && !entry.deleted && !entry.id.starts_with("legacy:") {
            let view = self.clone();
            let id = entry.id.clone();
            actions.push((
                "mail-send-receive-symbolic",
                t("Delivery info").to_string(),
                false,
                Box::new(move || view.delivery_info(&id)),
            ));
        }

        if !locked && !entry.deleted && entry.attachment.is_none() {
            {
                let view = self.clone();
                let entry = entry.clone();
                actions.push((
                    "mail-reply-sender-symbolic",
                    t("Reply").to_string(),
                    false,
                    Box::new(move || view.start_reply(&entry)),
                ));
            }
            {
                let text = util::quote_plain(&entry.text);
                let anchor = anchor.clone();
                actions.push((
                    "edit-copy-symbolic",
                    t("Copy").to_string(),
                    false,
                    Box::new(move || anchor.clipboard().set_text(&text)),
                ));
            }
        }

        if let Some(attachment) = entry
            .attachment
            .as_ref()
            .filter(|a| !locked && a.sticker && !entry.mine && !entry.deleted)
        {
            let view = self.clone();
            let file_id = attachment.file_id.clone();
            actions.push((
                "list-add-symbolic",
                t("Add to my stickers").to_string(),
                false,
                Box::new(move || {
                    let (view, file_id) = (view.clone(), file_id.clone());
                    app::run_in_background(
                        move || core::save_received_sticker(&file_id),
                        move |result| match result {
                            Ok(_) => view.app().toast(t("Added to your stickers")),
                            Err(error) => view
                                .app()
                                .toast(&tf!("Could not add the sticker: {}", error)),
                        },
                    );
                }),
            ));
        }

        if let Some(attachment) = entry.attachment.as_ref().filter(|a| {
            !entry.deleted && crate::stt::read_transcript(&self.app().data_dir, &a.file_id).is_some()
        }) {
            let (view, file_id, column) = (self.clone(), attachment.file_id.clone(), anchor.clone());
            actions.push((
                "edit-delete-symbolic",
                t("Delete transcript").to_string(),
                true,
                Box::new(move || crate::ui::transcribe::delete(view.app(), &file_id, &column)),
            ));
        }

        if entry.mine && !entry.deleted && !entry.id.starts_with("legacy:") {
            // Edit is offered for text only: the protocol's `Edit` content is plain text, and a locked (disappearing) message
            // would show its hidden text in the dialog.
            if entry.attachment.is_none() && !locked {
                let view = self.clone();
                let entry = entry.clone();
                actions.push((
                    "document-edit-symbolic",
                    t("Edit").to_string(),
                    false,
                    Box::new(move || view.edit_message(&entry.id, &entry.text)),
                ));
            }
            // Delete also works for attachments: the core purges the local file (`purge_attachment_if_exists`).
            {
                let view = self.clone();
                let entry = entry.clone();
                actions.push((
                    "edit-delete-symbolic",
                    t("Delete").to_string(),
                    true,
                    Box::new(move || view.delete_message(&entry)),
                ));
            }
        }
    }

    fn show_menu_actions(
        &self,
        popover: &gtk::Popover,
        items: &gtk::Box,
        actions: Vec<(&'static str, String, bool, Box<dyn Fn()>)>,
    ) {
        for (icon, label, destructive, action) in actions {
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

        if items.first_child().is_some() {
            popover.popup();
        } else {
            popover.unparent();
        }
    }

    /// (group id, peer fingerprint) as the core's delivery calls take them: one of the two is empty.
    fn delivery_keys(&self) -> (String, String) {
        match &self.conversation {
            Conversation::Direct { fingerprint, .. } => (String::new(), fingerprint.clone()),
            Conversation::Group { group_id, .. } => (group_id.clone(), String::new()),
        }
    }

    /// "Delivery info" of my message `id`: every recipient in Read / Delivered / Not delivered yet,
    /// newest first, with a Resend button per waiting person and "Resend all".
    pub(super) fn delivery_info(self: &Rc<Self>, id: &str) {
        let (group_id, peer) = self.delivery_keys();
        let (view, message_id) = (self.clone(), id.to_string());
        app::run_in_background(
            {
                let message_id = message_id.clone();
                move || core::delivery_info(&group_id, &peer, &message_id)
            },
            move |rows| view.show_delivery_info(&message_id, rows),
        );
    }

    fn show_delivery_info(self: &Rc<Self>, id: &str, rows: Vec<core::DeliveryRow>) {
        let Some(window) = self.app().window() else {
            return;
        };
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        for (state, title) in [
            ("read", t("Read")),
            ("delivered", t("Delivered")),
            ("waiting", t("Not delivered yet")),
        ] {
            let mut members: Vec<&core::DeliveryRow> =
                rows.iter().filter(|r| r.state == state).collect();
            if members.is_empty() {
                continue;
            }
            members.sort_by_key(|r| std::cmp::Reverse(r.at_ms));
            let heading = gtk::Label::builder()
                .label(title)
                .xalign(0.0)
                .margin_top(6)
                .build();
            heading.add_css_class("heading");
            content.append(&heading);
            let list = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .build();
            list.add_css_class("boxed-list");
            for row in members {
                let when = format!(
                    "{}, {}",
                    util::format_day_separator(row.at_ms),
                    util::format_bubble_time(row.at_ms)
                );
                let subtitle = match (state, row.at_ms) {
                    (_, 0) => String::new(),
                    ("waiting", _) => tf!("Last attempt: {}", when),
                    _ => when,
                };
                let action_row = adw::ActionRow::builder()
                    .title(
                        glib::markup_escape_text(&self.app().identity_name(&row.identity_id))
                            .as_str(),
                    )
                    .subtitle(subtitle.as_str())
                    .build();
                if state == "waiting" {
                    let button = gtk::Button::builder()
                        .label(t("Resend"))
                        .valign(gtk::Align::Center)
                        .build();
                    let (view, id, who) = (self.clone(), id.to_string(), row.identity_id.clone());
                    button.connect_clicked(move |_| view.resend(&id, &who));
                    action_row.add_suffix(&button);
                }
                list.append(&action_row);
            }
            content.append(&list);
        }
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(420)
            .child(&content)
            .build();
        let dialog = adw::MessageDialog::new(
            Some(&window),
            Some(t("Delivery info")),
            rows.is_empty().then(|| t("Not delivered yet")),
        );
        dialog.set_extra_child(Some(&scroller));
        dialog.add_response("close", t("Close"));
        dialog.set_close_response("close");
        if rows.iter().any(|r| r.state == "waiting") {
            dialog.add_response("resend", t("Resend all"));
            let (view, id) = (self.clone(), id.to_string());
            dialog.connect_response(Some("resend"), move |_, _| view.resend(&id, ""));
        }
        dialog.present();
    }

    /// Resend for `who` (everyone when empty). The core retries queued copies on its next poll turn.
    fn resend(self: &Rc<Self>, id: &str, who: &str) {
        let (group_id, _) = self.delivery_keys();
        let (view, id, who) = (self.clone(), id.to_string(), who.to_string());
        app::run_in_background(
            move || core::resend_copies(&group_id, &id, &who),
            move |touched| match touched {
                n if n > 0 => view.app().toast(t("Retrying…")),
                0 => view.app().toast(t("Already delivered, nothing to resend")),
                _ => view.app().toast(t("Could not send it again")),
            },
        );
    }
}

// --- sending ---

impl ChatView {
    /// The contact deleted their account: grey out the whole composer bar and
    /// say why in the header. The core refuses the sends anyway.
    pub(super) fn lock_account_deleted(&self) {
        self.account_deleted.set(true);
        if let Some(bar) = self
            .composer
            .parent()
            .and_then(|scroller| scroller.parent())
        {
            bar.set_sensitive(false);
        }
        self.subtitle
            .set_label(t("Deleted their account · messages can't be sent"));
    }

    /// Sends a copy of `entry` (text, or the file with its caption) to a chat
    /// picked from a list, marked "Forwarded" like Android does.
    pub(super) fn forward(self: &Rc<Self>, entry: &Entry) {
        self.forward_many(vec![entry.clone()]);
    }

    /// Forwards `entries` (oldest first) to one picked chat.
    pub(super) fn forward_many(self: &Rc<Self>, entries: Vec<Entry>) {
        // The lists take the core lock: read off the GTK thread.
        let view = self.clone();
        app::run_in_background(
            || (core::list_contacts(), core::list_groups()),
            move |(contacts, groups)| view.forward_to(entries, contacts, groups),
        );
    }

    fn forward_to(
        self: &Rc<Self>,
        entries: Vec<Entry>,
        contacts: Vec<core::ContactSummary>,
        groups: Vec<core::GroupSummary>,
    ) {
        let Some(window) = self.app().window() else {
            return;
        };
        let mut targets: Vec<(String, Conversation)> = contacts
            .into_iter()
            .filter_map(|c| {
                let fp = c.active_device_fingerprint.clone()?;
                Some((
                    c.display_name.clone(),
                    Conversation::Direct {
                        fingerprint: fp,
                        contact_id: c.contact_id,
                        identity_id: c.identity_id,
                        name: c.display_name,
                    },
                ))
            })
            .collect();
        targets.extend(groups.into_iter().map(|g| {
            (
                format!("👥 {}", g.name),
                Conversation::Group {
                    group_id: g.group_id,
                    name: g.name,
                },
            )
        }));
        targets.sort_by_key(|(name, _)| name.to_lowercase());
        targets.insert(
            0,
            (format!("🔖 {}", t("Saved messages")), Conversation::saved()),
        );

        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .build();
        list.add_css_class("boxed-list");
        for (name, _) in &targets {
            list.append(
                &adw::ActionRow::builder()
                    .title(glib::markup_escape_text(name).as_str())
                    .activatable(true)
                    .build(),
            );
        }
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .min_content_height(320)
            .child(&list)
            .build();
        let dialog = adw::MessageDialog::new(Some(&window), Some(t("Forward to…")), None);
        dialog.set_extra_child(Some(&scroller));
        dialog.add_response("cancel", t("Cancel"));
        dialog.set_close_response("cancel");

        let (dialog_ref, view) = (dialog.clone(), self.clone());
        list.connect_row_activated(move |_, row| {
            dialog_ref.close();
            let Some((_, target)) = targets.get(row.index() as usize).cloned() else {
                return;
            };
            // One after another, so they arrive in their original order.
            view.forward_chain(entries.clone().into(), target);
        });
        dialog.present();
    }

    /// Sends a "Forwarded"-marked copy of `entry` to `target`; `done` is the toast on success.
    /// Attachments go through the same metadata scrub and unscrubbed-confirm
    /// as a fresh send (`composer::prepare_outgoing_checked`), never raw.
    fn forward_chain(
        self: &Rc<Self>,
        mut queue: std::collections::VecDeque<Entry>,
        target: Conversation,
    ) {
        let Some(entry) = queue.pop_front() else { return };
        let last = queue.is_empty();
        let (view, next_target) = (self.clone(), target.clone());
        self.forward_send_then(
            &entry,
            target,
            if last { Some(t("Forwarded")) } else { None },
            Box::new(move || view.forward_chain(queue, next_target)),
        );
    }

    pub(super) fn forward_send(
        self: &Rc<Self>,
        entry: &Entry,
        target: Conversation,
        done: &'static str,
    ) {
        self.forward_send_then(entry, target, Some(done), Box::new(|| {}));
    }

    /// `then` runs after a successful send only: a failure stops a forward chain.
    fn forward_send_then(
        self: &Rc<Self>,
        entry: &Entry,
        target: Conversation,
        done: Option<&'static str>,
        then: Box<dyn FnOnce()>,
    ) {
        let (app, entry, view) = (self.app().clone(), entry.clone(), self.clone());
        let target_key = target.key();
        if entry.attachment.is_none() {
            let target = target.clone();
            // A forwarded text mentions like a typed one (Android recomputes
            // on its forward path too): "@Name"/"@all" in it count for the
            // target group, resolved against that group's members.
            let forward_mentions: Vec<String> = match &target {
                Conversation::Group { group_id, .. } => {
                    let candidates: Vec<(String, String)> = app
                        .groups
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
                        .collect();
                    super::composer::mentioned_ids(&util::forward_mark(&entry.text), &candidates)
                }
                Conversation::Direct { .. } => Vec::new(),
            };
            app::run_in_background(
                {
                    let entry = entry.clone();
                    move || -> Result<(), String> {
                        let text = util::forward_mark(&entry.text);
                        match &target {
                            Conversation::Direct { fingerprint, .. } => {
                                core::send_message(fingerprint, &text, None, None, None).map(|_| ())
                            }
                            Conversation::Group { group_id, .. } => core::send_group_message(
                                group_id,
                                &text,
                                None,
                                None,
                                None,
                                forward_mentions,
                                None,
                            )
                            .map(|_| ()),
                        }
                    }
                },
                move |result| match result {
                    Ok(()) => {
                        if let Some(done) = done {
                            app.toast(done);
                        }
                        if target_key == view.conversation.key() {
                            view.reload();
                        }
                        view.main.refresh_chats();
                        then();
                    }
                    Err(error) => app.toast(&tf!("Could not forward: {}", error)),
                },
            );
            return;
        }
        // Attachment: scrub off the GTK thread first, then (when the scrub
        // could not strip metadata) ask, exactly like `send_attachment`.
        app::run_in_background(
            {
                let entry = entry.clone();
                move || -> Result<(std::path::PathBuf, std::path::PathBuf, String, String, Option<Vec<u8>>, Option<u32>, String, bool), String> {
                    let a = entry.attachment.as_ref().expect("attachment checked above");
                    let path = core::attachment_plaintext_path(&a.file_id)?;
                    // The core opens a JPEG XL as PNG: the name follows the file.
                    let name = std::path::Path::new(&path).extension()
                        .filter(|ext| !a.file_name.to_lowercase().ends_with(&format!(".{}", ext.to_string_lossy().to_lowercase())))
                        .map_or(a.file_name.clone(), |ext| format!("{}.{}", a.file_name, ext.to_string_lossy()));
                    let mime = util::guess_mime(&name);
                    let caption = util::forward_mark(&entry.text);
                    let preview = util::is_image(&mime).then(|| util::scaled_jpeg(&path, 480, 85)).flatten();
                    let duration = a.duration_ms;
                    let source = std::path::PathBuf::from(&path);
                    let tmp_dir = crate::data_directory().join("attachments/plain_cache");
                    let (sent, name, mime, unscrubbed) =
                        super::composer::prepare_outgoing_checked(&source, &name, &mime, false, &tmp_dir, None, (0.0, 0.0));
                    Ok((sent, source, name, mime, preview, duration, caption, unscrubbed))
                }
            },
            move |result| {
                let (sent, source, file_name, mime, preview, duration, caption, unscrubbed) =
                    match result {
                        Ok(prepared) => prepared,
                        Err(error) => {
                            app.toast(&tf!("Could not forward: {}", error));
                            return;
                        }
                    };
                let app_for_send = app.clone();
                let send = move || {
                    let app = app_for_send.clone();
                    let sent_for_send = sent.clone();
                    let source_for_cleanup = source.clone();
                    app::run_in_background(
                        move || -> Result<(), String> {
                            let sent_path = sent_for_send.to_string_lossy().to_string();
                            let outcome = match &target {
                                Conversation::Direct { fingerprint, .. } => {
                                    core::prepare_and_send_file(
                                        fingerprint,
                                        &sent_path,
                                        &file_name,
                                        &mime,
                                        preview,
                                        duration,
                                        caption,
                                        None,
                                        None,
                                        false,
                                    )
                                    .map(|_| ())
                                }
                                Conversation::Group { group_id, .. } => {
                                    core::prepare_and_send_group_file(
                                        group_id, &sent_path, &file_name, &mime, preview, duration,
                                        caption, None, None, None, false,
                                    )
                                    .map(|_| ())
                                }
                            };
                            if sent_for_send != source_for_cleanup {
                                let _ = std::fs::remove_file(&sent_for_send);
                            }
                            outcome
                        },
                        move |result| match result {
                            Ok(()) => {
                                if let Some(done) = done {
                                    app.toast(done);
                                }
                                if target_key == view.conversation.key() {
                                    view.reload();
                                }
                                view.main.refresh_chats();
                                then();
                            }
                            Err(error) => app.toast(&tf!("Could not forward: {}", error)),
                        },
                    );
                };
                if unscrubbed {
                    // Same contract as a fresh send: never send location and
                    // device metadata without asking.
                    let send = std::cell::RefCell::new(Some(send));
                    dialogs::confirm(
                        &app,
                        t("Send with metadata?"),
                        t("The metadata (location, device, time) of this file could not be removed. Send it anyway?"),
                        t("Send anyway"),
                        true,
                        move || {
                            if let Some(send) = send.borrow_mut().take() {
                                send();
                            }
                        },
                    );
                } else {
                    send();
                }
            },
        );
    }

    pub(super) fn edit_message(self: &Rc<Self>, id: &str, text: &str) {
        let view = self.clone();
        let (id, old_text) = (id.to_string(), text.to_string());
        let Some(window) = self.app().window() else {
            return;
        };

        let field = gtk::Entry::builder()
            .text(&old_text)
            .activates_default(true)
            .build();
        let dialog = adw::MessageDialog::new(Some(&window), Some(t("Edit message")), None);
        dialog.set_extra_child(Some(&crate::ui::widgets::dialog_field(&field)));
        dialog.add_response("cancel", t("Cancel"));
        dialog.add_response("save", t("Save"));
        dialog.set_default_response(Some("save"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
        dialog.connect_response(None, move |_, response| {
            if response != "save" {
                return;
            }
            let new_text = field.text().to_string().trim().to_string();
            if new_text.is_empty() || new_text == old_text {
                return;
            }
            let (direct, target) = match &view.conversation {
                Conversation::Direct { fingerprint, .. } => (true, fingerprint.clone()),
                Conversation::Group { group_id, .. } => (false, group_id.clone()),
            };
            let (done_id, text) = (id.clone(), new_text.clone());
            let (view, id) = (view.clone(), id.clone());
            crate::app::run_in_background(
                move || {
                    if direct {
                        core::edit_message(&target, &id, &text).map(|_| ())
                    } else {
                        core::edit_group_message(&target, &id, &text)
                    }
                },
                move |outcome| match outcome {
                    Ok(()) => {
                        view.apply_edit(&done_id, &new_text);
                        view.refresh_outbox();
                    }
                    Err(error) => view.app().toast(&tf!("Edit failed: {}", error)),
                },
            );
        });
        dialog.present();
    }

    pub(super) fn delete_message(self: &Rc<Self>, entry: &Entry) {
        let view = self.clone();
        let entry = entry.clone();
        dialogs::confirm(
            self.app(),
            t("Delete this message?"),
            t("It is removed for everyone in this conversation."),
            t("Delete"),
            true,
            move || {
                let (direct, target) = match &view.conversation {
                    Conversation::Direct { fingerprint, .. } => (true, fingerprint.clone()),
                    Conversation::Group { group_id, .. } => (false, group_id.clone()),
                };
                let id = entry.id.clone();
                let (view, done_id) = (view.clone(), entry.id.clone());
                crate::app::run_in_background(
                    move || {
                        if direct {
                            core::delete_message(&target, &id).map(|_| ())
                        } else {
                            core::delete_group_message(&target, &id)
                        }
                    },
                    move |outcome| match outcome {
                        Ok(()) => view.apply_delete(&done_id),
                        Err(error) => view.app().toast(&tf!("Delete failed: {}", error)),
                    },
                );
            },
        );
    }

    pub(super) fn start_reply(self: &Rc<Self>, entry: &Entry) {
        let preview = util::preview_text(&entry.text, 120);
        let sender = if self.is_group() {
            Some(entry.sender_identity.clone()).filter(|s| !s.is_empty())
        } else {
            None
        };
        self.set_reply(entry.id.clone(), preview, sender);
        self.composer.grab_focus();
    }

    /// Shows the reply bar for (id, preview, sender) — also used to put a
    /// reply back after a failed send.
    pub(super) fn set_reply(&self, id: String, preview: String, sender: Option<String>) {
        self.reply_label
            .set_label(&tf!("Replying to: {}", util::preview_text(&preview, 80)));
        self.reply_bar.set_reveal_child(true);
        self.reply_island.add_css_class("active");
        *self.reply_to.borrow_mut() = Some((id, preview, sender));
    }

    pub(super) fn clear_reply(&self) {
        *self.reply_to.borrow_mut() = None;
        self.reply_bar.set_reveal_child(false);
        self.reply_island.remove_css_class("active");
    }

    pub(super) fn send_seen(self: &Rc<Self>, entry: &Entry) {
        match &self.conversation {
            // 1:1: a read boundary (ReadStateSync) is used instead of a single `Seen`. The other side applies it to this message
            // too, and it is delivered reliably. A burst of reads is collected in one packet. Even when the whole history passes
            // through this path during `reload()`, only one packet goes out.
            Conversation::Direct { fingerprint, .. } => {
                if self.watermark_pending.replace(true) {
                    return;
                }
                let view = self.clone();
                let fingerprint = fingerprint.clone();
                glib::timeout_add_local_once(std::time::Duration::from_millis(700), move || {
                    view.watermark_pending.set(false);
                    let now = util::now_ms();
                    bg_serial(move || core::sync_read_state(&fingerprint, "", now));
                });
            }
            Conversation::Group { .. } => {
                // A group receipt goes back to the original sender's device
                // with the local id they can map to their own bubble.
                // Collected and sent from ONE worker per 700 ms burst, not a
                // thread per bubble.
                self.seen_batch
                    .borrow_mut()
                    .push((entry.sender_identity.clone(), entry.id.clone()));
                if self.watermark_pending.replace(true) {
                    return;
                }
                let view = self.clone();
                glib::timeout_add_local_once(std::time::Duration::from_millis(700), move || {
                    view.watermark_pending.set(false);
                    let batch: Vec<(Option<String>, String, String)> =
                        std::mem::take(&mut *view.seen_batch.borrow_mut())
                            .into_iter()
                            .map(|(identity, id)| (view.sender_device(&identity), identity, id))
                            .collect();
                    bg_serial(move || {
                        // A member missing from the cached contacts (joined
                        // since the last refresh) is looked up in the core once.
                        let mut fresh: Option<Vec<core::ContactSummary>> = None;
                        for (device, identity, id) in batch {
                            let device = device.or_else(|| {
                                fresh
                                    .get_or_insert_with(core::list_contacts)
                                    .iter()
                                    .find(|contact| contact.identity_id == identity)
                                    .and_then(|contact| contact.active_device_fingerprint.clone())
                            });
                            if let Some(device) = device {
                                core::send_seen_receipt(&device, &id, Some(id.clone()));
                            }
                        }
                    });
                });
            }
        }
    }

    /// Resolves a group member's identity to the device we would message.
    pub(super) fn sender_device(&self, identity_id: &str) -> Option<String> {
        self.app()
            .contacts
            .borrow()
            .iter()
            .find(|contact| contact.identity_id == identity_id)
            .and_then(|contact| contact.active_device_fingerprint.clone())
    }

    /// The user is looking at this chat: page on screen, window shown,
    /// focused, not minimised, not locked, not idle.
    pub(super) fn is_watched(&self) -> bool {
        self.messages.is_mapped() && self.app().is_watching()
    }

    /// Per incoming message: marks the chat read now, or once the user is
    /// back (see `flush_deferred_reads`).
    pub(super) fn mark_read_if_watched(&self) {
        if self.is_watched() {
            self.mark_read();
        } else {
            self.read_deferred.set(true);
        }
    }

    /// Sends the receipts and the read mark held while nobody was looking,
    /// once someone is. Cheap when nothing waits; called from a 2 s timer.
    pub(super) fn flush_deferred_reads(self: &Rc<Self>) {
        if !self.read_deferred.get() && self.seen_deferred.borrow().is_empty() {
            return;
        }
        if !self.is_watched() {
            return;
        }
        let entries = std::mem::take(&mut *self.seen_deferred.borrow_mut());
        for entry in &entries {
            self.send_seen(entry);
        }
        if self.read_deferred.replace(false) {
            self.mark_read();
        }
    }

    /// Local only. Cheap enough to call per incoming message.
    pub(super) fn mark_read(&self) {
        let key = self.conversation.key();
        // A manual "mark unread" (keyed like the chat list's pin key) ends when the chat is read.
        let pin_key = match &self.conversation {
            Conversation::Direct { identity_id, .. } if !identity_id.is_empty() => identity_id.clone(),
            _ => key.clone(),
        };
        {
            let mut prefs = self.app().prefs.borrow_mut();
            prefs.mark_read_now(&key);
            if prefs.is_unread_marked(&pin_key) {
                prefs.set_unread_marked(&pin_key, false);
            }
        }
        self.app().conversation_read(&key);
        self.main.refresh_chats();
        // Also up to the chat's newest row: with this clock behind the stored
        // rows, "now" alone left them unread.
        let (fingerprint, group_id) = match &self.conversation {
            Conversation::Direct { fingerprint, .. } => (fingerprint.clone(), String::new()),
            Conversation::Group { group_id, .. } => (String::new(), group_id.clone()),
        };
        let main = self.main.clone();
        crate::app::run_in_background(
            move || core::conversation_newest_ms(&fingerprint, &group_id),
            move |newest| {
                if newest > util::now_ms() {
                    main.app.prefs.borrow_mut().mark_read_at(&key, newest);
                    main.refresh_chats();
                }
            },
        );
    }

    /// Local, *and* tells my other devices so this chat is not left unread on
    /// the phone. Kept separate from `mark_read` because it puts a reliable
    /// message on the wire — doing that per arriving message (rather than on
    /// open and close, as the Android activities do) would be pure noise.
    pub(super) fn mark_read_and_sync(&self) {
        self.mark_read();
        if self.conversation.is_saved() {
            return;
        }
        let now = util::now_ms();
        let (fingerprint, group_id) = match &self.conversation {
            Conversation::Direct { fingerprint, .. } => (fingerprint.clone(), String::new()),
            Conversation::Group { group_id, .. } => (String::new(), group_id.clone()),
        };
        bg_serial(move || core::sync_read_state(&fingerprint, &group_id, now));
    }
}
