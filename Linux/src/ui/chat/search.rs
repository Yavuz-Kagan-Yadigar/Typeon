//! In-chat search bar and match navigation.

use super::*;

impl ChatView {
    /// Recomputes the match set and jumps to the newest hit.
    pub(super) fn run_search(self: &Rc<Self>, needle: &str, count: &gtk::Label) {
        self.clear_search_highlight();
        let query = needle.trim().to_string();
        *self.search_query.borrow_mut() = query.clone();
        let (text, filters) = SearchFilters::parse(&query);
        if text.is_empty() && filters.is_empty() {
            self.search_matches.borrow_mut().clear();
            count.set_label("");
            return;
        }
        let matches = self.collect_matches(&text.to_lowercase(), &filters);

        let found = matches.len();
        // Start at the most recent match: in a conversation the interesting hit
        // is almost always the latest one, not the oldest.
        self.search_index.set(found.saturating_sub(1));
        *self.search_matches.borrow_mut() = matches;

        if found == 0 {
            count.set_label(t("No matches"));
        } else {
            self.focus_search_match(count);
        }
    }

    /// After the timeline was rebuilt (`show_page`): the same query over the
    /// new bubbles, keeping the current match when it is still there. No scroll.
    pub(super) fn refresh_search(&self) {
        let query = self.search_query.borrow().clone();
        if query.is_empty() {
            return;
        }
        let (text, filters) = SearchFilters::parse(&query);
        let current = self
            .search_matches
            .borrow()
            .get(self.search_index.get())
            .cloned();
        let matches = self.collect_matches(&text.to_lowercase(), &filters);
        let index = current
            .and_then(|id| matches.iter().position(|m| *m == id))
            .unwrap_or(matches.len().saturating_sub(1));
        self.search_index.set(index);
        if matches.is_empty() {
            self.search_count.set_label(t("No matches"));
        } else {
            self.search_count
                .set_label(&tf!("{} of {}", index + 1, matches.len()));
            if let Some(bubble) = self.bubbles.borrow().get(&matches[index]) {
                bubble.root.add_css_class("bubble-match");
            }
        }
        *self.search_matches.borrow_mut() = matches;
    }

    fn collect_matches(&self, needle: &str, filters: &SearchFilters) -> Vec<String> {
        let bubbles = self.bubbles.borrow();
        let mut cache = self.search_lower.borrow_mut();
        let chat_keys = self.search_chat_keys();
        let app = self.app();
        // Both the nickname form and the display name, so from:<name> works
        // whichever the user set.
        let name_of = |id: &str| {
            let mut names = app.identity_name(id);
            if let Some(contact) = app.contacts.borrow().iter().find(|c| c.identity_id == id) {
                names.push(' ');
                names.push_str(&contact.display_name);
            }
            names
        };
        let matches: Vec<String> = self
            .order
            .borrow()
            .iter()
            .filter(|(_, id)| {
                let Some(bubble) = bubbles.get(id) else {
                    return false;
                };
                let entry = bubble.entry.borrow();
                if !filters.matches(&entry, &chat_keys, &name_of) {
                    return false;
                }
                needle.is_empty()
                    || cache
                        .entry(id.clone())
                        .or_insert_with(|| bubble.text.text().to_lowercase())
                        .contains(needle)
            })
            .map(|(_, id)| id.clone())
            .collect();
        matches
    }

    /// Id forms of this conversation, for `in:` (an `in:` naming another chat
    /// matches nothing here).
    fn search_chat_keys(&self) -> Vec<String> {
        let conversation = &self.conversation;
        let mut keys = vec![conversation.key(), conversation.chat_id(), conversation.title()];
        match conversation {
            Conversation::Direct { contact_id, identity_id, .. } => {
                keys.push(contact_id.clone());
                keys.push(identity_id.clone());
            }
            Conversation::Group { group_id, .. } => keys.push(group_id.clone()),
        }
        keys.retain(|key| !key.is_empty());
        keys
    }

    /// Moves through the match set, wrapping at both ends.
    pub(super) fn step_search(self: &Rc<Self>, delta: i32, count: &gtk::Label) {
        let total = self.search_matches.borrow().len();
        if total == 0 {
            return;
        }
        let current = self.search_index.get() as i64;
        let next = (current + delta as i64).rem_euclid(total as i64) as usize;
        self.search_index.set(next);
        self.focus_search_match(count);
    }

    pub(super) fn focus_search_match(self: &Rc<Self>, count: &gtk::Label) {
        self.clear_search_highlight();
        let matches = self.search_matches.borrow();
        let total = matches.len();
        let index = self.search_index.get().min(total.saturating_sub(1));
        let Some(id) = matches.get(index).cloned() else {
            return;
        };
        drop(matches);
        count.set_label(&tf!("{} of {}", index + 1, total));

        let bubbles = self.bubbles.borrow();
        let Some(bubble) = bubbles.get(&id) else {
            return;
        };
        bubble.root.add_css_class("bubble-match");
        self.scroll_into_view(&bubble.root);
    }

    /// A click on `widget` (a quote) jumps to message `target`. Not in the loaded page:
    /// the page around it, like a search hit (`jump_to`); paging works from there both ways.
    pub(super) fn click_to_scroll(self: &Rc<Self>, widget: &impl IsA<gtk::Widget>, target: String) {
        let click = gtk::GestureClick::new();
        let view = Rc::downgrade(self);
        click.connect_released(move |_, _, _, _| {
            if let Some(view) = view.upgrade() {
                if view.bubbles.borrow().contains_key(&target) {
                    view.scroll_to_message(&target);
                } else {
                    view.jump_to(target.clone());
                }
            }
        });
        widget.add_controller(click);
        widget.set_cursor_from_name(Some("pointer"));
    }

    /// Scrolls to a quoted message and flashes it, like the phone.
    pub(super) fn scroll_to_message(&self, id: &str) {
        let bubbles = self.bubbles.borrow();
        let Some(bubble) = bubbles.get(id) else {
            self.app()
                .toast(t("Original message isn't loaded. Scroll up to find it."));
            return;
        };
        let root = bubble.root.clone();
        root.add_css_class("bubble-match");
        self.follow_bottom.set(false);
        self.scroll_into_view(&root);
        glib::timeout_add_local_once(std::time::Duration::from_millis(1500), move || {
            root.remove_css_class("bubble-match")
        });
    }

    fn scroll_into_view(&self, root: &gtk::Widget) {
        // Bounds are relative to the message box, so this has to wait for a
        // layout pass after any highlight reflow.
        let root = root.clone();
        let messages = self.messages.clone();
        let adjustment = self.scroller.vadjustment();
        glib::idle_add_local_once(move || {
            if let Some(bounds) = root.compute_bounds(&messages) {
                let target = bounds.y() as f64 - adjustment.page_size() / 3.0;
                adjustment.set_value(
                    target.clamp(0.0, (adjustment.upper() - adjustment.page_size()).max(0.0)),
                );
            }
        });
    }

    pub(super) fn clear_search_highlight(&self) {
        for bubble in self.bubbles.borrow().values() {
            bubble.root.remove_css_class("bubble-match");
        }
    }
}

// --- query filters ---

/// The `key:value` filters of a search query, the same syntax as the phone's
/// shared search (`MessageSearchFilters`): `from:`, `has:`, `in:`, `before:`,
/// `after:`. Values may be quoted to hold spaces. Applied to the bubbles that
/// are loaded, like the text search itself.
#[derive(Default)]
struct SearchFilters {
    from: Option<String>,
    has: Option<String>,
    in_chat: Option<String>,
    before: Option<u64>,
    after: Option<u64>,
}

impl SearchFilters {
    /// Splits `query` into its free text and its filters.
    fn parse(query: &str) -> (String, Self) {
        let mut filters = Self::default();
        let mut text = String::new();
        let mut tokens = query.split_whitespace().peekable();
        while let Some(token) = tokens.next() {
            let Some((key, value)) = token.split_once(':') else {
                text.push_str(token);
                text.push(' ');
                continue;
            };
            let key = key.to_lowercase();
            if !matches!(key.as_str(), "from" | "has" | "in" | "before" | "after") {
                text.push_str(token);
                text.push(' ');
                continue;
            }
            let mut value = value.to_string();
            if let Some(rest) = value.strip_prefix('"') {
                // Quoted value: ends at the first closing quote, even mid-token;
                // the rest of that token is not part of the value.
                if let Some(end) = rest.find('"') {
                    value = rest[..end].to_string();
                } else {
                    value = rest.to_string();
                    while let Some(next) = tokens.next() {
                        let end = next.find('"');
                        value.push(' ');
                        value.push_str(end.map_or(next, |e| &next[..e]));
                        if end.is_some() {
                            break;
                        }
                    }
                }
            }
            if value.is_empty() {
                continue;
            }
            match key.as_str() {
                "from" => filters.from = Some(value.to_lowercase()),
                "has" => filters.has = Some(value.to_lowercase()),
                "in" => filters.in_chat = Some(value.to_lowercase()),
                // before: is inclusive of the whole named day, as on the phone.
                "before" => filters.before = day_end_ms(&value),
                "after" => filters.after = day_ms(&value),
                _ => {}
            }
        }
        (text.trim().to_string(), filters)
    }

    fn is_empty(&self) -> bool {
        self.from.is_none()
            && self.has.is_none()
            && self.in_chat.is_none()
            && self.before.is_none()
            && self.after.is_none()
    }

    /// Whether `entry` passes every filter. [chat_keys] are this
    /// conversation's id forms; [name_of] resolves a sender identity.
    fn matches(&self, entry: &Entry, chat_keys: &[String], name_of: &dyn Fn(&str) -> String) -> bool {
        if let Some(from) = &self.from {
            // "me" is own messages only (as on the phone); a name substring
            // check would also match e.g. "Ahmed" for from:me.
            let ok = if from == "me" {
                entry.mine
            } else {
                entry.sender_identity.to_lowercase() == *from
                    || name_of(&entry.sender_identity).to_lowercase().contains(from.as_str())
            };
            if !ok {
                return false;
            }
        }
        if let Some(has) = &self.has {
            let mime = entry.attachment.as_ref().map(|a| a.mime.as_str()).unwrap_or("");
            let ok = match has.as_str() {
                "image" => mime.starts_with("image/"),
                "video" => mime.starts_with("video/"),
                "voice" => mime.starts_with("audio/"),
                "file" => entry.attachment.is_some(),
                "link" => {
                    let lower = entry.text.to_lowercase();
                    ["http://", "https://", "www."].iter().any(|p| lower.contains(p))
                }
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        if let Some(wanted) = &self.in_chat {
            if !chat_keys.iter().any(|key| key.to_lowercase().contains(wanted.as_str())) {
                return false;
            }
        }
        if self.before.is_some_and(|before| entry.order_key > before) {
            return false;
        }
        if self.after.is_some_and(|after| entry.order_key < after) {
            return false;
        }
        true
    }
}

/// Local midnight (epoch ms) of a `YYYY-MM-DD` date, or None.
fn day_ms(text: &str) -> Option<u64> {
    let mut parts = text.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: i32 = parts.next()?.parse().ok()?;
    let day: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let date = glib::DateTime::new(&glib::TimeZone::local(), year, month, day, 0, 0, 0.0).ok()?;
    u64::try_from(date.to_unix()).ok().map(|seconds| seconds * 1000)
}

/// Last ms of the local day named by `YYYY-MM-DD`. Via `add_days(1)` so DST
/// transition days (23h/25h) end at the right instant, like global search.
fn day_end_ms(text: &str) -> Option<u64> {
    let mut parts = text.split('-').map(|p| p.parse::<i32>().ok());
    let (Some(Some(y)), Some(Some(m)), Some(Some(d)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let next = glib::DateTime::from_local(y, m, d, 0, 0, 0.0).ok()?.add_days(1).ok()?;
    u64::try_from(next.to_unix()).ok().map(|seconds| seconds * 1_000 - 1)
}

// --- small helpers ---

/// The in-chat search strip: an entry plus previous/next and a match counter.
/// It searches the bubbles already on screen rather than the archive, which is
/// what the Android chat does too — scrolling up loads more history and widens
/// the search with it. Searching the whole archive would mean a decrypt pass
/// over every stored row on every keystroke.
pub(super) fn build_search_bar(view: &Rc<ChatView>) -> (gtk::Revealer, gtk::SearchEntry) {
    let entry = gtk::SearchEntry::builder()
        .placeholder_text(t("Search in this conversation"))
        .tooltip_text(t("Filters: from: has: in: before: after:"))
        .hexpand(true)
        .build();

    let count = view.search_count.clone();
    count.add_css_class("dim-label");
    count.add_css_class("caption");

    let previous = gtk::Button::builder()
        .icon_name("go-up-symbolic")
        .tooltip_text(t("Previous match"))
        .build();
    previous.add_css_class("flat");
    let next = gtk::Button::builder()
        .icon_name("go-down-symbolic")
        .tooltip_text(t("Next match"))
        .build();
    next.add_css_class("flat");
    let close = gtk::Button::builder()
        .icon_name("window-close-symbolic")
        .tooltip_text(t("Close search"))
        .build();
    close.add_css_class("flat");

    let row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(6)
        .margin_top(6)
        .margin_bottom(6)
        .margin_start(12)
        .margin_end(12)
        .build();
    row.append(&entry);
    row.append(&count);
    row.append(&previous);
    row.append(&next);
    row.append(&close);

    let bar = gtk::Revealer::builder()
        .reveal_child(false)
        .child(&row)
        .build();

    {
        let view = Rc::downgrade(view);
        let count = count.clone();
        entry.connect_search_changed(move |entry| {
            if let Some(view) = view.upgrade() {
                view.run_search(&entry.text(), &count);
            }
        });
    }
    {
        let view = Rc::downgrade(view);
        let count = count.clone();
        next.connect_clicked(move |_| {
            if let Some(view) = view.upgrade() {
                view.step_search(1, &count);
            }
        });
    }
    {
        let view = Rc::downgrade(view);
        let count = count.clone();
        previous.connect_clicked(move |_| {
            if let Some(view) = view.upgrade() {
                view.step_search(-1, &count);
            }
        });
    }
    {
        // Enter steps to the next older match.
        let view = Rc::downgrade(view);
        let count = count.clone();
        entry.connect_activate(move |_| {
            if let Some(view) = view.upgrade() {
                view.step_search(-1, &count);
            }
        });
    }
    let close_bar = {
        let view = Rc::downgrade(view);
        let bar = bar.clone();
        let entry = entry.clone();
        move || {
            entry.set_text("");
            if let Some(view) = view.upgrade() {
                view.search_query.borrow_mut().clear();
                view.clear_search_highlight();
            }
            bar.set_reveal_child(false);
        }
    };
    {
        let close_bar = close_bar.clone();
        close.connect_clicked(move |_| close_bar());
    }
    // Escape closes the bar.
    entry.connect_stop_search(move |_| close_bar());

    (bar, entry)
}
