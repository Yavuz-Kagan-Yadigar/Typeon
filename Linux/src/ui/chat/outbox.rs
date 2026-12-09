//! Outbox: a small clock tab on top of the composer while this chat has scheduled or unsent messages.
//! It opens their list; scheduled texts can be edited, everything can be cancelled.

use super::*;

pub(super) fn outbox_tab(view: &Rc<ChatView>) -> gtk::Revealer {
    let button = gtk::Button::builder()
        .icon_name("document-open-recent-symbolic")
        .tooltip_text(t("Scheduled and unsent messages"))
        .build();
    button.add_css_class("outbox-tab");
    {
        let view = Rc::downgrade(view);
        button.connect_clicked(move |button| {
            if let Some(view) = view.upgrade() {
                view.show_outbox(button);
            }
        });
    }
    view.outbox_tab.set_child(Some(&button));
    view.outbox_tab.clone()
}

impl ChatView {
    /// Shows the tab when the core holds anything queued for this chat.
    pub(super) fn refresh_outbox(self: &Rc<Self>) {
        let (peer, group) = self.chat_keys();
        let tab = self.outbox_tab.downgrade();
        app::run_in_background(
            move || core::list_outbox(&peer, &group).is_empty(),
            move |empty| {
                if let Some(tab) = tab.upgrade() {
                    tab.set_reveal_child(!empty);
                }
            },
        );
    }

    fn show_outbox(self: &Rc<Self>, anchor: &gtk::Button) {
        let (peer, group) = self.chat_keys();
        let (view, anchor) = (self.clone(), anchor.clone());
        app::run_in_background(move || core::list_outbox(&peer, &group), move |items| view.outbox_popover(&anchor, items));
    }

    fn outbox_popover(self: &Rc<Self>, anchor: &gtk::Button, items: Vec<serde_json::Value>) {
        self.outbox_tab.set_reveal_child(!items.is_empty());
        if items.is_empty() {
            return;
        }
        let list = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(8)
            .margin_top(8).margin_bottom(8).margin_start(8).margin_end(8).build();
        let popover = gtk::Popover::builder().child(
            &gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .propagate_natural_height(true)
                .max_content_height(360)
                .min_content_width(320)
                .child(&list)
                .build(),
        ).build();
        popover.set_parent(anchor);
        popover.connect_closed(|popover| {
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });

        for item in items {
            let scheduled = item["kind"] == "scheduled";
            let text = item["text"].as_str().unwrap_or_default().to_string();
            let title = if scheduled {
                tf!("Scheduled: {}", util::format_bubble_time(item["deliver_at"].as_u64().unwrap_or(0)))
            } else {
                t("Not delivered yet").to_string()
            };
            let heading = gtk::Label::builder().label(title).xalign(0.0).build();
            heading.add_css_class("caption");
            heading.add_css_class("dim-label");
            let body = gtk::Label::builder()
                .label(util::preview_text(&text, 120))
                .xalign(0.0)
                .wrap(true)
                .max_width_chars(36)
                .build();
            let column = gtk::Box::builder().orientation(gtk::Orientation::Vertical).hexpand(true).build();
            column.append(&heading);
            column.append(&body);
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            row.append(&column);

            let id = item["id"].as_str().unwrap_or_default().to_string();
            if scheduled && item["editable"].as_bool().unwrap_or(false) && item["type"] == "text" {
                let edit = gtk::Button::builder().icon_name("document-edit-symbolic").tooltip_text(t("Edit")).valign(gtk::Align::Center).build();
                edit.add_css_class("flat");
                let (view, popover, id, text) = (Rc::downgrade(self), popover.downgrade(), id.clone(), text.clone());
                edit.connect_clicked(move |_| {
                    if let Some(popover) = popover.upgrade() {
                        popover.popdown();
                    }
                    if let Some(view) = view.upgrade() {
                        view.edit_message(&id, &text);
                    }
                });
                row.append(&edit);
            }
            let cancel = gtk::Button::builder().icon_name("edit-delete-symbolic").tooltip_text(t("Cancel")).valign(gtk::Align::Center).build();
            cancel.add_css_class("flat");
            let ids: Vec<String> = item["ids"].as_array().map(|ids| ids.iter().filter_map(|id| id.as_str().map(String::from)).collect()).unwrap_or_default();
            let (view, popover) = (Rc::downgrade(self), popover.downgrade());
            cancel.connect_clicked(move |_| {
                if let Some(popover) = popover.upgrade() {
                    popover.popdown();
                }
                let Some(view) = view.upgrade() else { return };
                let (id, ids) = (id.clone(), ids.clone());
                if scheduled {
                    let core_id = id.clone();
                    app::run_in_background(move || core::cancel_scheduled(&core_id), move |ok| {
                        if ok {
                            view.slide_out(&id);
                            view.main.refresh_chats();
                        } else {
                            view.app().toast(t("Too late to cancel: the message is already due."));
                        }
                        view.refresh_outbox();
                    });
                } else {
                    // One queued copy per target device.
                    app::run_in_background(move || ids.iter().all(|id| core::cancel_pending_message(id)), move |ok| {
                        if !ok {
                            view.app().toast(t("Could not cancel every copy: some were already sent."));
                        }
                        view.reload();
                        view.refresh_outbox();
                    });
                }
            });
            row.append(&cancel);
            list.append(&row);
        }
        popover.popup();
    }
}
