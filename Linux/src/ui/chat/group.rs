//! Group dialogs: members, invite, group picture.

use super::*;

// --- group management ---

pub(super) fn group_members(view: &Rc<ChatView>) {
    let Conversation::Group { group_id, .. } = &view.conversation else {
        return;
    };
    // Online state takes the core lock: read it off the GTK thread first.
    let (gid, view) = (group_id.clone(), view.clone());
    app::run_in_background(
        move || {
            core::group_online_members(&gid)
                .into_iter()
                .collect::<HashSet<String>>()
        },
        move |online| show_group_members(&view, online),
    );
}

fn show_group_members(view: &Rc<ChatView>, online: HashSet<String>) {
    let Conversation::Group { group_id, .. } = &view.conversation else {
        return;
    };
    let Some(window) = view.app().window() else {
        return;
    };

    let group_summary = view
        .app()
        .groups
        .borrow()
        .iter()
        .find(|group| group.group_id == *group_id)
        .cloned();
    let Some(summary) = group_summary else { return };
    let name = summary.name.clone();

    let online_count = summary
        .member_identity_ids
        .iter()
        .filter(|id| online.contains(*id))
        .count();
    let list = adw::PreferencesGroup::builder()
        .title(t("Members"))
        .description(tf!("{} online", online_count).as_str())
        .build();
    // Founder first, then online members.
    let mut members = summary.member_identity_ids.clone();
    members.sort_by_key(|id| (*id != summary.founder_identity_id, !online.contains(id)));
    for identity in &members {
        let display_name = view.app().identity_name(identity);
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&display_name).as_str())
            .subtitle(util::short_fingerprint(identity).as_str())
            .build();
        let avatar = adw::Avatar::new(32, Some(&display_name), true);
        if let Some(texture) = view
            .app()
            .identity_avatar(identity)
            .as_deref()
            .and_then(util::texture_from_hex)
        {
            avatar.set_custom_image(Some(&texture));
        }
        row.add_prefix(&avatar);
        let is_online = online.contains(identity);
        let dot = gtk::Label::builder()
            .label("●")
            .valign(gtk::Align::Center)
            .tooltip_text(if is_online { t("Online") } else { t("Offline") })
            .build();
        dot.add_css_class(if is_online { "success" } else { "dim-label" });
        row.add_prefix(&dot);
        if *identity == summary.founder_identity_id {
            let tag = gtk::Label::builder()
                .label(t("Founder"))
                .valign(gtk::Align::Center)
                .build();
            tag.add_css_class("caption-heading");
            tag.add_css_class("accent");
            row.add_suffix(&tag);
        }
        // Only the founder can remove people, and never themselves.
        if summary.is_founder && *identity != summary.founder_identity_id {
            let (crown_view, crown_group, crown_identity) =
                (view.clone(), group_id.clone(), identity.clone());
            let remove = gtk::Button::builder()
                .icon_name("list-remove-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(t("Remove from group"))
                .build();
            remove.add_css_class("flat");
            let view = view.clone();
            let group_id = group_id.clone();
            let identity = identity.clone();
            let (list_weak, row_weak) = (list.downgrade(), row.downgrade());
            let member_name = display_name.clone();
            remove.connect_clicked(move |_| {
                let (group_id, identity, view) = (group_id.clone(), identity.clone(), view.clone());
                let (list, row) = (list_weak.clone(), row_weak.clone());
                let (accept_group, accept_identity, accept_view) =
                    (group_id.clone(), identity.clone(), view.clone());
                let (accept_list, accept_row) = (list.clone(), row.clone());
                dialogs::confirm(
                    view.app(),
                    t("Remove this member?"),
                    &tf!("{} will be removed from this group.", member_name),
                    t("Remove"),
                    true,
                    move || {
                        let (done_group, done_identity) =
                            (accept_group.clone(), accept_identity.clone());
                        let (done_view, done_list, done_row) =
                            (accept_view.clone(), accept_list.clone(), accept_row.clone());
                        crate::app::run_in_background(
                            move || core::remove_from_group(&done_group, &done_identity),
                            move |removed| {
                                if removed {
                                    if let (Some(list), Some(row)) =
                                        (done_list.upgrade(), done_row.upgrade())
                                    {
                                        list.remove(&row);
                                    }
                                    done_view.app().toast(t("Member removed."));
                                    done_view.app().refresh_caches();
                                } else {
                                    done_view.app().toast(t("Could not remove that member."));
                                }
                            },
                        );
                    },
                );
                let _ = (group_id, identity, view, list, row);
            });
            row.add_suffix(&remove);

            let crown = gtk::Button::builder()
                .icon_name("starred-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(t("Make founder"))
                .build();
            crown.add_css_class("flat");
            let (view, group_id, identity) = (crown_view, crown_group, crown_identity);
            let member_name = display_name.clone();
            crown.connect_clicked(move |button| {
                let (group_id, identity, view) = (group_id.clone(), identity.clone(), view.clone());
                let window = button.root().and_downcast::<gtk::Window>();
                dialogs::confirm(
                    &view.app().clone(),
                    t("Make this member the founder?"),
                    &tf!(
                        "{} becomes the founder. You stay a member, but you can no longer remove people or hand the role on.",
                        member_name
                    ),
                    t("Make founder"),
                    true,
                    move || {
                        let (group_id, identity, view) = (group_id.clone(), identity.clone(), view.clone());
                        let window = window.clone();
                        crate::app::run_in_background(
                            move || core::transfer_group_founder(&group_id, &identity),
                            move |result| match result {
                                Ok(()) => {
                                    view.app().toast(t("Founder role handed over."));
                                    view.app().refresh_caches();
                                    // The list still shows the old roles.
                                    if let Some(window) = &window {
                                        window.close();
                                    }
                                }
                                Err(error) => view.app().toast(&error),
                            },
                        );
                    },
                );
            });
            row.add_suffix(&crown);
        }
        list.add(&row);
    }

    // The founder can re-send the current group state to every member — the
    // fix for a member whose group update never arrived. The core rejects it
    // for anyone but the founder, so the button only exists for the founder.
    let mut resend_row = None;
    let mut rename_row = None;
    if summary.is_founder {
        let rename = adw::ActionRow::builder()
            .title(t("Rename group"))
            .subtitle(glib::markup_escape_text(&name).as_str())
            .build();
        let rename_button = gtk::Button::builder()
            .label(t("Rename"))
            .valign(gtk::Align::Center)
            .build();
        {
            let (view, group_id, row) = (view.clone(), group_id.clone(), rename.downgrade());
            let current = name.clone();
            rename_button.connect_clicked(move |_| {
                let (app, view, group_id, row) = (
                    view.app().clone(),
                    view.clone(),
                    group_id.clone(),
                    row.clone(),
                );
                dialogs::prompt(
                    &app,
                    t("Rename group"),
                    "",
                    t("Group name"),
                    &current,
                    t("Rename"),
                    move |new_name| {
                        let (view, group_id, row, shown) = (
                            view.clone(),
                            group_id.clone(),
                            row.clone(),
                            new_name.clone(),
                        );
                        app::run_in_background(
                            move || core::rename_group(&group_id, &new_name),
                            move |result| match result {
                                Ok(()) => {
                                    if let Some(row) = row.upgrade() {
                                        row.set_subtitle(glib::markup_escape_text(&shown).as_str());
                                        if let Some(window) =
                                            row.root().and_downcast::<gtk::Window>()
                                        {
                                            window.set_title(Some(&shown));
                                        }
                                    }
                                    view.refresh_subtitle();
                                    view.app().refresh_caches();
                                }
                                Err(error) => view
                                    .app()
                                    .toast(&tf!("Could not rename the group: {}", error)),
                            },
                        );
                    },
                );
            });
        }
        rename.add_suffix(&rename_button);
        rename_row = Some(rename);
        let resend = adw::ActionRow::builder()
            .title(t("Resend group to everyone"))
            .subtitle(t("Sends the current group state to every member again."))
            .build();
        let resend_button = gtk::Button::builder()
            .label(t("Resend"))
            .valign(gtk::Align::Center)
            .build();
        resend_button.add_css_class("pill");
        {
            let view = view.clone();
            let group_id = group_id.clone();
            resend_button.connect_clicked(move |_| {
                let (view, group_id) = (view.clone(), group_id.clone());
                // The core call takes the shared core lock — off the GTK
                // thread, so a slow poll round cannot stall the window.
                crate::app::run_in_background(
                    move || core::resend_group_to_all(&group_id),
                    move |result| match result {
                        Ok(()) => view.app().toast(t("Group state sent to everyone.")),
                        Err(error) => view.app().toast(&error),
                    },
                );
            });
        }
        resend.add_suffix(&resend_button);
        resend_row = Some(resend);
    }

    let page = adw::PreferencesPage::new();
    page.add(&list);
    if let Some(resend) = resend_row {
        let actions = adw::PreferencesGroup::builder().title(t("Group")).build();
        if let Some(rename) = rename_row {
            actions.add(&rename);
        }
        actions.add(&resend);
        page.add(&actions);
    }
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(&page));

    adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&view.app().application)
        .title(name.as_str())
        .default_width(420)
        .default_height(480)
        .content(&toolbar)
        .build()
        .present();
}

pub(super) fn group_invite(view: &Rc<ChatView>) {
    let Conversation::Group { group_id, .. } = &view.conversation else {
        return;
    };
    let Some(window) = view.app().window() else {
        return;
    };
    let application = view.app().application.clone();

    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .build();
    list.add_css_class("boxed-list");

    let already: Vec<String> = view
        .app()
        .groups
        .borrow()
        .iter()
        .find(|group| group.group_id == *group_id)
        .map(|group| group.member_identity_ids.clone())
        .unwrap_or_default();
    let group_id = group_id.clone();
    let view = view.clone();
    let rows_list = list.clone();

    app::run_in_background(core::list_contacts, move |contacts| {
        for contact in contacts {
            if already.contains(&contact.identity_id) {
                continue;
            }
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&contact.display_name).as_str())
                .activatable(true)
                .build();
            let view = view.clone();
            let group_id = group_id.clone();
            let identity = contact.identity_id.clone();
            row.connect_activated(move |row| {
                let view = view.clone();
                let group_id = group_id.clone();
                let identity = identity.clone();
                let row = row.clone();
                // Sending the invitation takes the shared core lock — off
                // the GTK thread, so a slow poll round cannot stall it.
                crate::app::run_in_background(
                    move || core::invite_to_group(&group_id, &identity),
                    move |invited| {
                        if invited {
                            view.app().toast(t("Invitation sent."));
                            view.app().refresh_caches();
                            row.set_sensitive(false);
                        } else {
                            view.app().toast(t("Could not invite that contact."));
                        }
                    },
                );
            });
            rows_list.append(&row);
        }
    });

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    content.append(&list);

    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(
        &gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&content)
            .build(),
    ));

    adw::Window::builder()
        .modal(true)
        .transient_for(&window)
        .application(&application)
        .title(t("Invite to group"))
        .default_width(400)
        .default_height(480)
        .content(&toolbar)
        .build()
        .present();
}

pub(super) fn group_picture(view: &Rc<ChatView>) {
    let Conversation::Group { group_id, .. } = &view.conversation else {
        return;
    };
    let Some(window) = view.app().window() else {
        return;
    };

    let dialog = gtk::FileDialog::builder()
        .modal(false)
        .title(t("Choose a group picture"))
        .build();
    let view = view.clone();
    let group_id = group_id.clone();
    dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        let source = path.to_string_lossy().to_string();
        let view = view.clone();
        let group_id = group_id.clone();
        app::run_in_background(
            move || match util::scaled_jpeg(&source, 720, 85) {
                Some(jpeg) => core::set_group_profile_picture(&group_id, Some(jpeg)),
                None => Err(t("That file is not an image Typeon can read.").to_string()),
            },
            move |result| match result {
                // Only the founder may set it; the core enforces that.
                Ok(()) => {
                    view.app().toast(t("Group picture updated."));
                    view.app().refresh_caches();
                }
                Err(error) => view.app().toast(&error),
            },
        );
    });
}

pub(super) fn remove_group_picture(view: &Rc<ChatView>) {
    let Conversation::Group { group_id, .. } = &view.conversation else {
        return;
    };
    let view = view.clone();
    let group_id = group_id.clone();
    dialogs::confirm(
        &view.app().clone(),
        t("Remove the group picture?"),
        t("Every member sees the group without a picture."),
        t("Remove"),
        true,
        move || {
            let (view, group_id) = (view.clone(), group_id.clone());
            app::run_in_background(
                move || core::set_group_profile_picture(&group_id, None),
                move |result| match result {
                    Ok(()) => {
                        view.app().toast(t("Group picture removed."));
                        view.app().refresh_caches();
                    }
                    Err(error) => view.app().toast(&error),
                },
            );
        },
    );
}
