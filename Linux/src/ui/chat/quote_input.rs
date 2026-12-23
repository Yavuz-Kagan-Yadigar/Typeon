//! Inline quote chips in the composer: the desktop counterpart of Android's
//! `util/Quote.kt`. A message can quote several messages, each at its own
//! place in the text, and the quotes travel inside the message text as
//! invisible-delimited markers (no protocol field), exactly as on the phone.
//!
//! Each quote is a `GtkTextChildAnchor` in the composer's buffer with a chip
//! widget attached to it: the preview plus an X that removes it. The buffer
//! is the source of truth for order and position; the chip list only keeps
//! the data the marker needs.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::i18n::t;
use crate::util;

/// One quote: its anchor in the buffer and what its marker carries.
struct Chip {
    anchor: gtk::TextChildAnchor,
    id: String,
    preview: String,
    /// Group sender identity, for the single reply field of an attachment.
    sender: Option<String>,
    /// The X, hit-tested by `QuoteInput`'s gesture: a text view does not
    /// forward presses to widgets embedded at anchors.
    close: gtk::Button,
}

pub(crate) struct QuoteInput {
    text_view: gtk::TextView,
    chips: RefCell<Vec<Chip>>,
}

impl QuoteInput {
    pub(crate) fn new(text_view: &gtk::TextView) -> Rc<Self> {
        let input = Rc::new(Self {
            text_view: text_view.clone(),
            chips: RefCell::new(Vec::new()),
        });
        // Embedded widgets do not get presses (the text view claims them),
        // so the X is hit-tested here, in the capture phase.
        let gesture = gtk::GestureClick::new();
        gesture.set_propagation_phase(gtk::PropagationPhase::Capture);
        {
            let weak = Rc::downgrade(&input);
            gesture.connect_pressed(move |gesture, _, x, y| {
                let Some(input) = weak.upgrade() else { return };
                let Some(anchor) = input.close_at(x, y) else { return };
                gesture.set_state(gtk::EventSequenceState::Claimed);
                glib::idle_add_local_once(move || input.remove(&anchor));
            });
        }
        text_view.add_controller(gesture);
        input
    }

    /// The anchor of the chip whose X holds (x, y), in text-view coordinates.
    fn close_at(&self, x: f64, y: f64) -> Option<gtk::TextChildAnchor> {
        let (x, y) = (x as f32, y as f32);
        self.chips.borrow().iter().find_map(|chip| {
            let rect = chip.close.compute_bounds(&self.text_view)?;
            let inside = x >= rect.x()
                && x <= rect.x() + rect.width()
                && y >= rect.y()
                && y <= rect.y() + rect.height();
            inside.then(|| chip.anchor.clone())
        })
    }

    fn buffer(&self) -> gtk::TextBuffer {
        self.text_view.buffer()
    }

    /// The composer's text with every quote written back as its marker, so
    /// send, draft and restore all work on one string.
    pub(crate) fn text(&self) -> String {
        self.prune();
        let buffer = self.buffer();
        let chips = self.chips.borrow();
        let mut out = String::new();
        let mut iter = buffer.start_iter();
        while !iter.is_end() {
            if let Some(anchor) = iter.child_anchor() {
                if let Some(chip) = chips.iter().find(|chip| chip.anchor == anchor) {
                    out.push_str(&util::quote_marker(&chip.id, &chip.preview));
                }
            } else {
                out.push(iter.char());
            }
            iter.forward_char();
        }
        out
    }

    /// Forgets chips whose anchor a selection or backspace already deleted.
    fn prune(&self) {
        let buffer = self.buffer();
        let mut live = Vec::new();
        let mut iter = buffer.start_iter();
        while !iter.is_end() {
            if let Some(anchor) = iter.child_anchor() {
                live.push(anchor);
            }
            iter.forward_char();
        }
        self.chips
            .borrow_mut()
            .retain(|chip| live.iter().any(|anchor| *anchor == chip.anchor));
    }

    /// The chip widget: preview plus X, shaped like Android's `Quote.Box`
    /// (rounded tinted box, no sender line).
    fn chip_widget(preview: &str) -> (gtk::Widget, gtk::Button) {
        let row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .build();
        row.add_css_class("quote-chip");
        // A text-view child anchor is allocated its minimum width, and an
        // ellipsizing label's minimum is just "...", so the preview is cut
        // here and the label left to size itself naturally.
        let shown = if preview.chars().count() > 60 {
            format!("{}…", preview.chars().take(59).collect::<String>())
        } else {
            preview.to_string()
        };
        let text = gtk::Label::builder().label(shown).xalign(0.0).build();
        text.add_css_class("caption");
        let close = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .valign(gtk::Align::Center)
            .tooltip_text(t("Remove this quote"))
            .build();
        close.add_css_class("flat");
        close.add_css_class("circular");
        row.append(&text);
        row.append(&close);
        (row.upcast(), close)
    }

    /// Inserts a quote at the cursor, on its own line (Android `Quote.insert`).
    /// The same message is never quoted twice.
    pub(crate) fn quote(self: &Rc<Self>, id: String, preview: String, sender: Option<String>) {
        self.prune();
        if self.chips.borrow().iter().any(|chip| chip.id == id) {
            self.text_view.grab_focus();
            return;
        }
        let buffer = self.buffer();
        let mut at = buffer.iter_at_mark(&buffer.get_insert());
        if at.offset() > 0 {
            let mut before = at;
            if before.backward_char() && before.char() != '\n' {
                buffer.insert(&mut at, "\n");
            }
        }
        let anchor = buffer.create_child_anchor(&mut at);
        let mut after = at;
        after.forward_char();
        if after.char() != '\n' {
            buffer.insert(&mut after, "\n");
        }
        let (widget, close) = Self::chip_widget(&preview);
        self.text_view.add_child_at_anchor(&widget, &anchor);
        self.chips.borrow_mut().push(Chip {
            anchor,
            id,
            preview,
            sender,
            close,
        });
        buffer.place_cursor(&after);
        self.text_view.grab_focus();
    }

    /// Removes one quote (its X, or a send that consumed it).
    pub(crate) fn remove(&self, anchor: &gtk::TextChildAnchor) {
        self.chips
            .borrow_mut()
            .retain(|chip| chip.anchor != *anchor);
        let buffer = self.buffer();
        let mut iter = buffer.iter_at_child_anchor(anchor);
        let mut end = iter;
        end.forward_char();
        // The line break under the chip belongs to it (Android does the same),
        // so removing the box leaves no empty line behind.
        if end.char() == '\n' {
            end.forward_char();
        }
        buffer.delete(&mut iter, &mut end);
    }

    /// The oldest quote, for an attachment/sticker/voice message: those carry
    /// one quote through the reply field (Android `takeFirst`).
    pub(crate) fn first(&self) -> Option<(String, String, Option<String>)> {
        self.prune();
        self.chips
            .borrow()
            .first()
            .map(|chip| (chip.id.clone(), chip.preview.clone(), chip.sender.clone()))
    }

    pub(crate) fn remove_first(&self) {
        let anchor = self.chips.borrow().first().map(|chip| chip.anchor.clone());
        if let Some(anchor) = anchor {
            self.remove(&anchor);
        }
    }

    pub(crate) fn clear(&self) {
        // The buffer may already have been emptied (send clears it first):
        // only anchors still in it can be deleted.
        self.prune();
        let anchors: Vec<_> = self
            .chips
            .borrow()
            .iter()
            .map(|chip| chip.anchor.clone())
            .collect();
        for anchor in anchors {
            self.remove(&anchor);
        }
        self.chips.borrow_mut().clear();
    }

    /// Replaces the composer contents, rebuilding the chips from the markers
    /// in `text` (draft load, failed-send restore).
    pub(crate) fn set_text(self: &Rc<Self>, text: &str) {
        let buffer = self.buffer();
        self.chips.borrow_mut().clear();
        buffer.set_text("");
        let mut end = buffer.end_iter();
        let mut last = 0;
        for (range, id, preview) in util::quote_spans(text) {
            buffer.insert(&mut end, &text[last..range.start]);
            let anchor = buffer.create_child_anchor(&mut end);
            let (widget, close) = Self::chip_widget(&preview);
            self.text_view.add_child_at_anchor(&widget, &anchor);
            self.chips.borrow_mut().push(Chip {
                anchor,
                id,
                preview,
                sender: None,
                close,
            });
            last = range.end;
        }
        buffer.insert(&mut end, &text[last..]);
    }
}
