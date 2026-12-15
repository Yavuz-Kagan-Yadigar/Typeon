//! Voice-message transcription: the Transcribe row under audio bubbles, the
//! model / language / progress / result dialogs and the Settings group.
//! The engine is `crate::stt`; this is the desktop twin of Android `Transcriber`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};

use crate::app::{self, App};
use crate::i18n::{self, t};
use crate::{core, stt, util};

type Then = Rc<dyn Fn(&Rc<App>)>;

thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
}

/// Whisper codes offered besides the app languages, with their own names.
const EXTRA_LANGUAGES: &[(&str, &str)] = &[
    ("de", "Deutsch"), ("fr", "Français"), ("it", "Italiano"), ("pt", "Português"), ("nl", "Nederlands"),
    ("pl", "Polski"), ("cs", "Čeština"), ("ro", "Română"), ("hu", "Magyar"), ("el", "Ελληνικά"),
    ("bg", "Български"), ("sr", "Српски"), ("hr", "Hrvatski"), ("sv", "Svenska"), ("da", "Dansk"),
    ("no", "Norsk"), ("fi", "Suomi"), ("fa", "فارسی"), ("he", "עברית"), ("ur", "اردو"), ("bn", "বাংলা"),
    ("ta", "தமிழ்"), ("az", "Azərbaycan"), ("kk", "Қазақ"), ("uz", "Oʻzbek"), ("ka", "ქართული"),
    ("hy", "Հայերեն"), ("ja", "日本語"), ("ko", "한국어"), ("vi", "Tiếng Việt"), ("th", "ไทย"),
    ("id", "Bahasa Indonesia"), ("ms", "Bahasa Melayu"), ("sw", "Kiswahili"),
];

fn model_label(app: &App, id: &str) -> String {
    match id {
        "fast" => t("Fast (Base)").into(),
        "balanced" => t("Balanced (Small, recommended)").into(),
        "accurate" => t("Most accurate (Large v3 Turbo)").into(),
        _ => tf!("Custom: {}", app.prefs.borrow().stt_custom_name.clone().unwrap_or_default()),
    }
}

/// The selected model, if its file is in place.
fn selected(app: &App) -> Option<String> {
    app.prefs.borrow().stt_model.clone().filter(|id| stt::installed(&app.data_dir, id))
}

fn select(app: &App, id: &str) {
    let mut prefs = app.prefs.borrow_mut();
    prefs.stt_model = Some(id.into());
    prefs.save();
}

fn current_label(app: &App) -> String {
    match selected(app) {
        Some(id) => tf!("Model: {}", model_label(app, &id)),
        None => t("No speech model yet").into(),
    }
}

fn dialog(app: &App, heading: &str, body: Option<&str>) -> Option<adw::MessageDialog> {
    let window = app.window()?;
    Some(adw::MessageDialog::new(Some(&window), Some(heading), body))
}

/// A progress bar with a status line under it, for the download and transcription dialogs.
fn progress_box() -> (gtk::Box, gtk::ProgressBar, gtk::Label) {
    let column = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(8).width_request(320).build();
    let bar = gtk::ProgressBar::new();
    let label = gtk::Label::builder().xalign(0.0).build();
    column.append(&bar);
    column.append(&label);
    (column, bar, label)
}

// --- bubble ---

/// The row under an audio bubble: the stored transcript, or a Transcribe button.
pub fn bubble_row(app: &Rc<App>, file_id: &str) -> gtk::Box {
    let row = gtk::Box::builder().orientation(gtk::Orientation::Vertical).css_classes(["transcript-row"]).build();
    let text = gtk::Label::builder().xalign(0.0).wrap(true).selectable(true).max_width_chars(40).build();
    text.add_css_class("dim-label");
    let button = gtk::Button::builder().label(t("Transcribe")).halign(gtk::Align::Start).build();
    button.add_css_class("flat");
    row.append(&text);
    row.append(&button);
    let stored = stt::read_transcript(&app.data_dir, file_id);
    text.set_visible(stored.is_some());
    button.set_visible(stored.is_none());
    text.set_label(stored.as_deref().unwrap_or(""));
    let app = app.clone();
    let file_id = file_id.to_string();
    button.connect_clicked(move |button| {
        let (text, button) = (text.clone(), button.clone());
        start(
            &app,
            file_id.clone(),
            Rc::new(move |transcript: String| {
                text.set_label(&transcript);
                text.set_visible(true);
                button.set_visible(false);
            }),
        );
    });
    row
}

/// Deletes the stored transcript and puts the Transcribe button back in `column`'s transcript row.
pub fn delete(app: &App, file_id: &str, column: &impl IsA<gtk::Widget>) {
    stt::delete_transcript(&app.data_dir, file_id);
    let mut child = column.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        if widget.has_css_class("transcript-row") {
            if let (Some(text), Some(button)) = (widget.first_child(), widget.last_child()) {
                text.set_visible(false);
                button.set_visible(true);
            }
        }
    }
    app.toast(t("Transcript deleted"));
}

// --- flow: model, language, transcription ---

fn start(app: &Rc<App>, file_id: String, on_done: Rc<dyn Fn(String)>) {
    if !stt::cpu_supported() {
        app.toast(t("This computer's processor is too old for offline transcription."));
        return;
    }
    if RUNNING.get() {
        app.toast(t("A transcription is already running."));
        return;
    }
    let next: Then = Rc::new(move |app| ask_language(app, file_id.clone(), on_done.clone()));
    if selected(app).is_some() {
        next(app);
        return;
    }
    let balanced = stt::model("balanced").expect("catalog");
    let body = tf!(
        "Transcription runs on this computer and needs a speech model once. Download the recommended model ({}) now, or choose another one.",
        util::human_size(balanced.size)
    );
    let Some(setup) = dialog(app, t("Speech model needed"), Some(&body)) else { return };
    setup.add_response("cancel", t("Cancel"));
    setup.add_response("choose", t("Choose speech model"));
    setup.add_response("download", t("Download and set up"));
    setup.set_response_appearance("download", adw::ResponseAppearance::Suggested);
    setup.set_close_response("cancel");
    let app = app.clone();
    setup.connect_response(None, move |_, response| match response {
        "download" => download(&app, balanced, Some(next.clone())),
        "choose" => model_picker(&app, Some(next.clone())),
        _ => {}
    });
    setup.present();
}

fn languages() -> Vec<(String, String)> {
    let mut out = vec![("auto".to_string(), t("Detect automatically").to_string())];
    out.extend(i18n::LANGUAGES.iter().map(|(code, name)| {
        (if *code == "zh-CN" { "zh" } else { *code }.to_string(), name.to_string())
    }));
    out.extend(EXTRA_LANGUAGES.iter().map(|(c, n)| (c.to_string(), n.to_string())));
    out
}

fn ask_language(app: &Rc<App>, file_id: String, on_done: Rc<dyn Fn(String)>) {
    if app.prefs.borrow().stt_auto_lang {
        run(app, file_id, "auto".into(), on_done);
        return;
    }
    let languages = languages();
    let names: Vec<&str> = languages.iter().map(|(_, n)| n.as_str()).collect();
    let drop_down = gtk::DropDown::from_strings(&names);
    let last = app.prefs.borrow().stt_lang.clone();
    drop_down.set_selected(languages.iter().position(|(c, _)| *c == last).unwrap_or(0) as u32);
    let Some(ask) = dialog(app, t("Language of the message"), None) else { return };
    ask.set_extra_child(Some(&drop_down));
    ask.add_response("cancel", t("Cancel"));
    ask.add_response("go", t("Transcribe"));
    ask.set_response_appearance("go", adw::ResponseAppearance::Suggested);
    ask.set_close_response("cancel");
    let app = app.clone();
    ask.connect_response(None, move |_, response| {
        if response != "go" {
            return;
        }
        let code = languages[(drop_down.selected() as usize).min(languages.len() - 1)].0.clone();
        {
            let mut prefs = app.prefs.borrow_mut();
            prefs.stt_lang = code.clone();
            prefs.save();
        }
        run(&app, file_id.clone(), code, on_done.clone());
    });
    ask.present();
}

fn run(app: &Rc<App>, file_id: String, lang: String, on_done: Rc<dyn Fn(String)>) {
    let Some(model_id) = selected(app) else { return };
    let Some(progress) = dialog(app, t("Transcript"), None) else { return };
    let (column, bar, label) = progress_box();
    label.set_label(t("Preparing the audio…"));
    progress.set_extra_child(Some(&column));
    progress.add_response("cancel", t("Cancel"));
    progress.set_close_response("cancel");
    progress.connect_response(None, |_, _| stt::cancel());
    progress.present();

    RUNNING.set(true);
    stt::begin();
    let decoding = Arc::new(AtomicBool::new(true));
    let done = Rc::new(Cell::new(false));
    {
        let (decoding, done) = (decoding.clone(), done.clone());
        glib::timeout_add_local(Duration::from_millis(300), move || {
            if done.get() {
                return glib::ControlFlow::Break;
            }
            // Whisper reports progress per 30 s window: a short message stays at 0 until done, so no % until one arrives.
            let p = if decoding.load(Ordering::Relaxed) { 0 } else { stt::progress() };
            if p > 0 {
                bar.set_fraction(p as f64 / 100.0);
                label.set_label(&tf!("Transcribing… {}%", p));
            } else {
                bar.pulse();
                if !decoding.load(Ordering::Relaxed) {
                    label.set_label(t("Transcribing…"));
                }
            }
            glib::ControlFlow::Continue
        });
    }
    let model_path = stt::file_for(&app.data_dir, &model_id);
    let data_dir = app.data_dir.clone();
    let app = app.clone();
    app::run_in_background(
        move || -> Result<String, String> {
            let path = core::attachment_plaintext_path(&file_id).map_err(|e| {
                log::info!("transcribe: no plaintext file: {e}");
                "not-downloaded".to_string()
            })?;
            let pcm = stt::decode(&path)?;
            decoding.store(false, Ordering::Relaxed);
            if stt::cancelled() {
                return Err("cancelled".into());
            }
            let text = stt::transcribe(&model_path, &pcm, &lang)?;
            // Saved here, off the main thread; results without speech are not kept.
            if stt::is_speech(&text) {
                if let Err(e) = stt::save_transcript(&data_dir, &file_id, &text) {
                    log::warn!("transcript not saved: {e}");
                }
            }
            Ok(text)
        },
        move |result| {
            RUNNING.set(false);
            done.set(true);
            progress.close();
            match result {
                Ok(text) if stt::is_speech(&text) => {
                    on_done(text.clone());
                    show_result(&app, &text);
                }
                Ok(_) => app.toast(t("No speech found in this message.")),
                Err(e) if e == "cancelled" => {}
                Err(e) if e == "not-downloaded" => app.toast(t("Download the voice message first.")),
                Err(e) => app.toast(&tf!("Transcription failed: {}", e)),
            }
        },
    );
}

fn show_result(app: &Rc<App>, text: &str) {
    let Some(result) = dialog(app, t("Transcript"), None) else { return };
    let label = gtk::Label::builder().label(text).wrap(true).selectable(true).xalign(0.0).max_width_chars(60).build();
    result.set_extra_child(Some(&label));
    result.add_response("copy", t("Copy"));
    result.add_response("ok", t("OK"));
    result.set_default_response(Some("ok"));
    result.set_close_response("ok");
    let text = text.to_string();
    result.connect_response(Some("copy"), move |dialog, _| dialog.clipboard().set_text(&text));
    result.present();
}

// --- models ---

fn model_picker(app: &Rc<App>, then: Option<Then>) {
    let mut ids: Vec<&str> = stt::MODELS.iter().map(|m| m.id).collect();
    if stt::installed(&app.data_dir, stt::CUSTOM) {
        ids.push(stt::CUSTOM);
    }
    let current = app.prefs.borrow().stt_model.clone();
    let column = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(6).build();
    let mut buttons: Vec<(gtk::CheckButton, &str)> = Vec::new();
    for id in ids {
        let state = match stt::model(id) {
            _ if stt::installed(&app.data_dir, id) => t("Installed").to_string(),
            Some(m) => tf!("Download {}", util::human_size(m.size)),
            None => String::new(),
        };
        let button = gtk::CheckButton::with_label(&format!("{}\n{}", model_label(app, id), state));
        if let Some((first, _)) = buttons.first() {
            button.set_group(Some(first));
        }
        button.set_active(current.as_deref() == Some(id));
        column.append(&button);
        buttons.push((button, id));
    }
    let Some(picker) = dialog(app, t("Choose speech model"), None) else { return };
    picker.set_extra_child(Some(&column));
    picker.add_response("cancel", t("Cancel"));
    picker.add_response("ok", t("Select"));
    picker.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    picker.set_close_response("cancel");
    let app = app.clone();
    picker.connect_response(None, move |_, response| {
        if response != "ok" {
            return;
        }
        let Some(id) = buttons.iter().find(|(b, _)| b.is_active()).map(|(_, id)| *id) else { return };
        if stt::installed(&app.data_dir, id) {
            select(&app, id);
            if let Some(then) = &then {
                then(&app);
            }
        } else if let Some(model) = stt::model(id) {
            download(&app, model, then.clone());
        }
    });
    picker.present();
}

fn download(app: &Rc<App>, model: &'static stt::Model, then: Option<Then>) {
    let over_tor = app.prefs.borrow().stt_over_tor;
    let Some(progress) = dialog(app, t("Downloading speech model"), None) else { return };
    let (column, bar, label) = progress_box();
    progress.set_extra_child(Some(&column));
    progress.add_response("cancel", t("Cancel"));
    progress.set_close_response("cancel");
    progress.connect_response(None, |_, _| stt::cancel_download());
    progress.present();
    let done = Rc::new(Cell::new(false));
    {
        let done = done.clone();
        let total_mb = model.size >> 20;
        let tick = move || {
            if done.get() {
                return glib::ControlFlow::Break;
            }
            let got = stt::downloaded().min(model.size);
            bar.set_fraction(got as f64 / model.size as f64);
            label.set_label(&if over_tor {
                tf!("Over Tor: {} of {} MB", got >> 20, total_mb)
            } else {
                tf!("Direct: {} of {} MB", got >> 20, total_mb)
            });
            glib::ControlFlow::Continue
        };
        tick();
        glib::timeout_add_local(Duration::from_millis(500), tick);
    }
    let data_dir = app.data_dir.clone();
    let app = app.clone();
    app::run_in_background(
        move || stt::download(&data_dir, model, over_tor),
        move |result| {
            done.set(true);
            progress.close();
            match result {
                Ok(()) => {
                    select(&app, model.id);
                    if let Some(then) = then {
                        then(&app);
                    }
                }
                Err(e) if e == "cancelled" => {}
                Err(e) => app.toast(&tf!("Download failed: {}", e)),
            }
        },
    );
}

// --- settings ---

/// Settings → Accessibility: the transcription group.
pub fn settings_group(app: &Rc<App>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(t("Voice message transcription"))
        .description(if stt::cpu_supported() {
            t("Turns voice messages into text on this computer. The audio never leaves the device; only the model is downloaded, once.")
        } else {
            t("This computer's processor is too old for offline transcription.")
        })
        .build();
    let model_row = adw::ActionRow::builder().title(t("Speech model")).subtitle(current_label(app)).build();
    group.add(&model_row);
    let model_rows: Rc<RefCell<Vec<adw::ActionRow>>> = Rc::default();
    let refresh: Then = {
        let (group, model_row, model_rows) = (group.downgrade(), model_row.downgrade(), model_rows.clone());
        Rc::new(move |app| {
            if let (Some(group), Some(model_row)) = (group.upgrade(), model_row.upgrade()) {
                installed_rows(app, &group, &model_row, &model_rows);
            }
        })
    };

    let over_tor = adw::SwitchRow::builder()
        .title(t("Download models over Tor"))
        .subtitle(t("Off: models come straight from Hugging Face over HTTPS. Faster, but Hugging Face sees your IP address."))
        .active(app.prefs.borrow().stt_over_tor)
        .build();
    {
        let app = app.clone();
        over_tor.connect_active_notify(move |row| {
            let mut prefs = app.prefs.borrow_mut();
            prefs.stt_over_tor = row.is_active();
            prefs.save();
        });
    }
    group.add(&over_tor);

    let auto_lang = adw::SwitchRow::builder()
        .title(t("Detect the language automatically"))
        .subtitle(t("On: Transcribe starts at once and the language is detected. Off: you pick the language each time."))
        .active(app.prefs.borrow().stt_auto_lang)
        .build();
    {
        let app = app.clone();
        auto_lang.connect_active_notify(move |row| {
            let mut prefs = app.prefs.borrow_mut();
            prefs.stt_auto_lang = row.is_active();
            prefs.save();
        });
    }
    group.add(&auto_lang);

    let choose = adw::ActionRow::builder().title(t("Choose speech model")).activatable(true).build();
    choose.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    {
        let (app, refresh) = (app.clone(), refresh.clone());
        choose.connect_activated(move |_| model_picker(&app, Some(refresh.clone())));
    }
    group.add(&choose);

    let import = adw::ActionRow::builder()
        .title(t("Import model file"))
        .subtitle(t("Any whisper.cpp model in ggml format (.bin), for example one trained for your language."))
        .activatable(true)
        .build();
    {
        let (app, refresh) = (app.clone(), refresh.clone());
        import.connect_activated(move |_| import_model(&app, refresh.clone()));
    }
    group.add(&import);

    for row in [&choose, &import] {
        row.set_sensitive(stt::cpu_supported());
    }
    refresh(app);
    group
}

/// One row per installed model, each with its own Delete button, at the end of the group.
fn installed_rows(app: &Rc<App>, group: &adw::PreferencesGroup, model_row: &adw::ActionRow, rows: &Rc<RefCell<Vec<adw::ActionRow>>>) {
    model_row.set_subtitle(&current_label(app));
    for row in rows.borrow_mut().drain(..) {
        group.remove(&row);
    }
    let ids = stt::MODELS.iter().map(|m| m.id).chain([stt::CUSTOM]);
    for id in ids.filter(|id| stt::installed(&app.data_dir, id)) {
        let size = util::human_size(std::fs::metadata(stt::file_for(&app.data_dir, id)).map(|m| m.len()).unwrap_or(0));
        let label = model_label(app, id);
        let row = adw::ActionRow::builder().title(&label).subtitle(&size).build();
        let delete = gtk::Button::builder()
            .icon_name("user-trash-symbolic")
            .tooltip_text(t("Delete model"))
            .valign(gtk::Align::Center)
            .build();
        delete.add_css_class("flat");
        let (app, weak_group, weak_model_row, all_rows) = (app.clone(), group.downgrade(), model_row.downgrade(), rows.clone());
        delete.connect_clicked(move |_| {
            let body = tf!("Delete the speech model {}? This frees {}.", label, size);
            let Some(confirm) = dialog(&app, t("Delete model"), Some(&body)) else { return };
            confirm.add_response("cancel", t("Cancel"));
            confirm.add_response("delete", t("Delete"));
            confirm.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
            confirm.set_close_response("cancel");
            let (app, group, model_row, rows) = (app.clone(), weak_group.clone(), weak_model_row.clone(), all_rows.clone());
            confirm.connect_response(Some("delete"), move |_, _| {
                let freed = stt::remove(&app.data_dir, id);
                {
                    let mut prefs = app.prefs.borrow_mut();
                    if prefs.stt_model.as_deref() == Some(id) {
                        prefs.stt_model = None;
                    }
                    if id == stt::CUSTOM {
                        prefs.stt_custom_name = None;
                    }
                    prefs.save();
                }
                app.toast(&tf!("Freed {}", util::human_size(freed)));
                if let (Some(group), Some(model_row)) = (group.upgrade(), model_row.upgrade()) {
                    installed_rows(&app, &group, &model_row, &rows);
                }
            });
            confirm.present();
        });
        row.add_suffix(&delete);
        group.add(&row);
        rows.borrow_mut().push(row);
    }
}

fn import_model(app: &Rc<App>, refresh: Then) {
    let Some(window) = app.window() else { return };
    let file_dialog = gtk::FileDialog::builder().modal(true).title(t("Import model file")).build();
    let app = app.clone();
    file_dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
        let Ok(file) = result else { return };
        let Some(path) = file.path() else { return };
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        app.toast(t("Importing the model…"));
        let data_dir = app.data_dir.clone();
        let (app, refresh) = (app.clone(), refresh.clone());
        app::run_in_background(
            move || stt::import(&data_dir, &path),
            move |result| match result {
                Ok(()) => {
                    {
                        let mut prefs = app.prefs.borrow_mut();
                        prefs.stt_custom_name = Some(name);
                        prefs.save();
                    }
                    select(&app, stt::CUSTOM);
                    refresh(&app);
                    app.toast(t("Model imported."));
                }
                Err(e) if e == "gguf" => app.toast(t("GGUF files are not supported: whisper.cpp needs a ggml .bin model.")),
                Err(_) => app.toast(t("This is not a whisper.cpp (ggml) model file.")),
            },
        );
    });
}
