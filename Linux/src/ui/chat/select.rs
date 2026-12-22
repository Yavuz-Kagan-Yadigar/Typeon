//! Multi-select: bubble menu "Select", then a click toggles bubbles; the bar
//! copies, forwards or deletes them together, any mix of message types.

use super::*;

pub(super) struct SelectBar {
    pub(super) bar: gtk::Revealer,
    count: gtk::Label,
    reply: gtk::Button,
    copy: gtk::Button,
    forward: gtk::Button,
    delete: gtk::Button,
    cancel: gtk::Button,
}

/// The bar's widgets; `connect_select_bar` wires them once the view exists.
pub(super) fn build_select_bar() -> SelectBar {
    let count = gtk::Label::builder().hexpand(true).xalign(0.0).build();
    count.add_css_class("heading");
    let button = |icon: &str, tip: &str| {
        let b = gtk::Button::builder().icon_name(icon).tooltip_text(tip).build();
        b.add_css_class("flat");
        b
    };
    let reply = button("mail-reply-sender-symbolic", t("Reply"));
    let copy = button("edit-copy-symbolic", t("Copy"));
    let forward = button("mail-forward-symbolic", t("Forward"));
    let delete = button("edit-delete-symbolic", t("Delete"));
    delete.add_css_class("destructive-action");
    let cancel = button("window-close-symbolic", t("Cancel"));
    let row = gtk::Box::builder()
        .spacing(6)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(12)
        .margin_end(12)
        .build();
    for w in [
        count.upcast_ref::<gtk::Widget>(),
        reply.upcast_ref(),
        copy.upcast_ref(),
        forward.upcast_ref(),
        delete.upcast_ref(),
        cancel.upcast_ref(),
    ] {
        row.append(w);
    }
    let bar = gtk::Revealer::builder().reveal_child(false).child(&row).build();
    SelectBar {
        bar,
        count,
        reply,
        copy,
        forward,
        delete,
        cancel,
    }
}

pub(super) fn connect_select_bar(view: &Rc<ChatView>) {
    let weak = Rc::downgrade(view);
    let with = move |f: fn(&Rc<ChatView>)| {
        let weak = weak.clone();
        move |_: &gtk::Button| {
            if let Some(view) = weak.upgrade() {
                f(&view);
            }
        }
    };
    let bar = &view.select_bar;
    bar.reply.connect_clicked(with(|v| v.reply_selected()));
    bar.copy.connect_clicked(with(|v| v.copy_selected()));
    bar.forward.connect_clicked(with(|v| v.forward_selected()));
    bar.delete.connect_clicked(with(|v| v.delete_selected()));
    bar.cancel.connect_clicked(with(|v| v.end_selection()));
}

fn usable(e: &Entry) -> bool {
    e.expire.is_none() && !e.deleted && !e.id.starts_with("legacy:")
}

/// Text a message adds to Copy: a text message's body or an attachment's caption.
fn copyable(e: &Entry) -> bool {
    usable(e) && !e.text.trim().is_empty()
}

/// Reply quotes a text body or, for an attachment, its caption/label.
fn replyable(e: &Entry) -> bool {
    usable(e) && (!e.text.trim().is_empty() || e.attachment.is_some())
}

/// Stickers are not forwarded: sent as a file they would lose the sticker look.
fn forwardable(e: &Entry) -> bool {
    usable(e) && !e.attachment.as_ref().is_some_and(|a| a.sticker)
}

impl ChatView {
    pub(super) fn selecting(&self) -> bool {
        self.select_bar.bar.reveals_child()
    }

    pub(super) fn start_selection(&self, id: &str) {
        self.select_bar.bar.set_reveal_child(true);
        self.toggle_selected(id);
    }

    pub(super) fn end_selection(&self) {
        for id in std::mem::take(&mut *self.selected.borrow_mut()) {
            if let Some(bubble) = self.bubbles.borrow().get(&id) {
                bubble.skin.remove_css_class("bubble-selected");
            }
        }
        self.select_bar.bar.set_reveal_child(false);
    }

    /// After a reload rebuilt the bubbles: mark the selected ones again.
    pub(super) fn reapply_selection(&self) {
        if !self.selecting() {
            return;
        }
        for id in self.selected.borrow().iter() {
            if let Some(bubble) = self.bubbles.borrow().get(id) {
                bubble.skin.add_css_class("bubble-selected");
            }
        }
        self.refresh_select_bar();
    }

    pub(super) fn toggle_selected(&self, id: &str) {
        {
            let bubbles = self.bubbles.borrow();
            let Some(bubble) = bubbles.get(id) else { return };
            let mut selected = self.selected.borrow_mut();
            if let Some(i) = selected.iter().position(|s| s == id) {
                selected.remove(i);
                bubble.skin.remove_css_class("bubble-selected");
            } else {
                selected.push(id.to_string());
                bubble.skin.add_css_class("bubble-selected");
            }
        }
        self.refresh_select_bar();
    }

    /// Selected entries, oldest first, without ones no longer on screen.
    fn selected_entries(&self) -> Vec<Entry> {
        let bubbles = self.bubbles.borrow();
        let mut entries: Vec<Entry> = self
            .selected
            .borrow()
            .iter()
            .filter_map(|id| bubbles.get(id).map(|b| b.entry.borrow().clone()))
            .collect();
        entries.sort_by_key(|e| e.order_key);
        entries
    }

    fn refresh_select_bar(&self) {
        let entries = self.selected_entries();
        if entries.is_empty() {
            self.end_selection();
            return;
        }
        let bar = &self.select_bar;
        bar.count.set_label(&tf!("{} selected", entries.len()));
        // Any mix of message types: Copy and Forward act on the selected messages they apply to
        // (same rules as the single-message menu, `push_bubble_actions`); Delete needs all to be mine.
        bar.reply.set_sensitive(entries.iter().any(replyable));
        bar.copy.set_sensitive(entries.iter().any(copyable));
        bar.forward.set_sensitive(entries.iter().any(forwardable));
        bar.delete.set_sensitive(
            entries
                .iter()
                .all(|e| e.mine && !e.deleted && !e.id.starts_with("legacy:")),
        );
    }

    /// Multi-reply: quote every selected message in one reply. The protocol
    /// carries one reply id + preview, so the id is the newest selected
    /// message and the preview joins one "Name: text" line per message
    /// (oldest first) — receivers render the preview as-is.
    fn reply_selected(self: &Rc<Self>) {
        let entries: Vec<Entry> = self
            .selected_entries()
            .into_iter()
            .filter(replyable)
            .collect();
        self.end_selection();
        let Some(newest) = entries.last() else { return };
        let app = self.app();
        let lines: Vec<String> = entries
            .iter()
            .map(|e| {
                let body = if e.text.trim().is_empty() {
                    match &e.attachment {
                        Some(att) => util::attachment_label(&att.mime, &att.file_name, att.sticker),
                        None => String::new(),
                    }
                } else {
                    util::preview_text(&e.text, 80)
                };
                if self.is_group() {
                    let who = if e.mine {
                        t("You").to_string()
                    } else {
                        app.identity_name(&e.sender_identity)
                    };
                    format!("{who}: {body}")
                } else {
                    body
                }
            })
            .collect();
        let mut preview = lines.join("\n");
        if preview.chars().count() > 500 {
            preview = preview.chars().take(500).collect();
        }
        let sender = if self.is_group() {
            Some(newest.sender_identity.clone()).filter(|s| !s.is_empty())
        } else {
            None
        };
        self.set_reply(newest.id.clone(), preview, sender);
        self.composer.grab_focus();
    }

    fn copy_selected(self: &Rc<Self>) {
        let text = self
            .selected_entries()
            .iter()
            .filter(|e| copyable(e))
            .map(|e| util::quote_plain(&e.text))
            .collect::<Vec<_>>()
            .join("\n\n");
        self.select_bar.bar.clipboard().set_text(&text);
        self.app().toast(t("Copied"));
        self.end_selection();
    }

    fn forward_selected(self: &Rc<Self>) {
        let mut entries = self.selected_entries();
        entries.retain(forwardable);
        self.end_selection();
        if !entries.is_empty() {
            self.forward_many(entries);
        }
    }

    fn delete_selected(self: &Rc<Self>) {
        let entries = self.selected_entries();
        if entries.is_empty() {
            return;
        }
        let view = self.clone();
        dialogs::confirm(
            self.app(),
            &tf!("Delete {} messages?", entries.len()),
            t("They are removed for everyone in this conversation."),
            t("Delete"),
            true,
            move || {
                view.end_selection();
                let (direct, target) = match &view.conversation {
                    Conversation::Direct { fingerprint, .. } => (true, fingerprint.clone()),
                    Conversation::Group { group_id, .. } => (false, group_id.clone()),
                };
                let ids: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
                let view = view.clone();
                app::run_in_background(
                    move || {
                        ids.into_iter()
                            .map(|id| {
                                let result = if direct {
                                    core::delete_message(&target, &id).map(|_| ())
                                } else {
                                    core::delete_group_message(&target, &id)
                                };
                                (id, result)
                            })
                            .collect::<Vec<_>>()
                    },
                    move |results| {
                        let mut failed = None;
                        for (id, result) in results {
                            match result {
                                Ok(()) => view.apply_delete(&id),
                                Err(error) => failed = Some(error),
                            }
                        }
                        if let Some(error) = failed {
                            view.app().toast(&tf!("Delete failed: {}", error));
                        }
                    },
                );
            },
        );
    }
}
