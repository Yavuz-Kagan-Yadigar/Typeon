//! Small shared widget builders.

use adw::prelude::*;

/// One row of a popover menu, styled to Material 3's menu metrics: a leading
/// icon, a left-aligned label and a 46px pill-shaped hit area.
///
/// The menus here are boxes of buttons rather than `GtkPopoverMenu` + `GMenu`
/// because every item is a plain closure — going through `GAction` would mean
/// registering and naming an action for each one, with nothing gained.
pub fn menu_item(icon_name: &str, label: &str) -> gtk::Button {
    let icon = gtk::Image::from_icon_name(icon_name);
    let text = gtk::Label::builder()
        .label(label)
        .xalign(0.0)
        .hexpand(true)
        .build();

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .build();
    content.append(&icon);
    content.append(&text);

    let button = gtk::Button::builder().child(&content).build();
    button.add_css_class("flat");
    button
}

/// A popover holding `.m3-menu`-styled items, ready for `menu_item` children.
pub fn menu_popover() -> (gtk::Popover, gtk::Box) {
    let items = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .build();
    items.add_css_class("m3-menu");
    let popover = gtk::Popover::builder().child(&items).build();
    // The default arrow is a small unstyled triangular nub the stylesheet's
    // rounded `popover > contents` card (see theme.rs) does not reach — it
    // read as a stray rectangle wedged between the menu button and the card.
    popover.set_has_arrow(false);
    popover.add_css_class("context-menu");
    (popover, items)
}

/// Wraps a widget for use as an `AdwMessageDialog` extra child.
///
/// A dialog drops its extra child straight against the body text and the
/// response buttons with no spacing of its own, which leaves an entry visually
/// jammed between the two — more so here, where the M3 sheet makes entries
/// tall and fully rounded.
pub fn dialog_field(child: &impl IsA<gtk::Widget>) -> gtk::Box {
    let holder = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .margin_top(16)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    holder.append(child);
    holder
}

/// Why a passphrase is refused (the first rule of core `password_check` it
/// misses), or `None` when it is accepted.
pub fn password_problem(passphrase: &str) -> Option<&'static str> {
    use p2p_messenger::api::*;
    let flags = password_check(passphrase) & 0xff;
    [
        (PW_TOO_SHORT, "The passphrase needs at least 8 characters."),
        (PW_NO_LOWER, "Add a lowercase letter."),
        (PW_NO_UPPER, "Add an uppercase letter."),
        (PW_NO_SPECIAL, "Add a symbol (a character that is not a letter or digit, for example ! or #)."),
        (PW_PREDICTABLE, "Too easy to guess: avoid keyboard rows (qwerty, asdf), sequences (1234, abcd), repeats and common words."),
    ]
    .into_iter()
    .find(|(flag, _)| flags & flag != 0)
    .map(|(_, text)| crate::i18n::t(text))
}

/// A level bar and a label that follow `entry` and show the strength of the
/// passphrase being typed. An empty entry shows the rules.
pub fn password_meter(entry: &impl IsA<gtk::Editable>) -> gtk::Box {
    use crate::i18n::t;
    let bar = gtk::LevelBar::builder()
        .min_value(0.0)
        .max_value(4.0)
        .build();
    // The default offsets (low 0.25, high 0.75, full 1) are for a 0..1 bar: here
    // every level from Weak up would show the "full" colour.
    bar.add_offset_value(gtk::LEVEL_BAR_OFFSET_LOW, 1.0);
    bar.add_offset_value(gtk::LEVEL_BAR_OFFSET_HIGH, 3.0);
    bar.add_offset_value(gtk::LEVEL_BAR_OFFSET_FULL, 4.0);
    let rules = t("At least 8 characters, with lowercase and uppercase letters and a symbol.");
    let label = gtk::Label::builder()
        .label(rules)
        .xalign(0.0)
        .wrap(true)
        .build();
    label.add_css_class("dim-label");
    label.add_css_class("caption");
    {
        let (bar, label) = (bar.clone(), label.clone());
        entry.connect_changed(move |entry| {
            let text = zeroize::Zeroizing::new(entry.text().to_string());
            if text.is_empty() {
                bar.set_value(0.0);
                label.set_label(rules);
                return;
            }
            let strength = (p2p_messenger::api::password_check(&text) >> 8).clamp(0, 4) as usize;
            let names = [t("Very weak"), t("Weak"), t("Fair"), t("Good"), t("Strong")];
            let mut line = tf!("Strength: {}", names[strength]);
            if let Some(problem) = password_problem(&text) {
                line = format!("{line}\n{problem}");
            }
            bar.set_value(strength as f64);
            label.set_label(&line);
        });
    }
    let holder = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .margin_top(6)
        .build();
    holder.append(&bar);
    holder.append(&label);
    holder
}
