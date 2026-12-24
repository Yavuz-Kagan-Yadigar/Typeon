//! The call window — outgoing ring, incoming ring, in call; 1:1 and group,
//! voice and video. The desktop twin of Android `CallActivity`: all call state
//! lives in the core, this polls `core::call_state()` twice a second and
//! renders it, so there is no second state machine here to drift.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, gio, glib};

use crate::app::{App, Event};
use crate::call_media::{CallMedia, Frame};
use crate::core::{self, CallState};
use crate::i18n::t;
use crate::ui::window::Conversation;

thread_local! {
    /// At most one call at a time, like the core.
    static CURRENT: RefCell<Option<Rc<CallUi>>> = const { RefCell::new(None) };
}

/// A call is up (ringing included): the self-update waits for it to end.
pub fn active() -> bool {
    CURRENT.with(|c| c.borrow().is_some())
}

/// Whether `window` is the call window (kept visible over the idle lock).
pub fn is_call_window(window: &gtk::Window) -> bool {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .is_some_and(|ui| ui.window.upcast_ref::<gtk::Window>() == window)
    })
}

struct Tile {
    root: gtk::Overlay,
    picture: gtk::Picture,
    name: gtk::Label,
    mic_off: gtk::Image,
    /// Shown instead of the picture while the camera is off (and in voice calls).
    avatar: adw::Avatar,
    peer: RefCell<String>,
}

struct CallUi {
    app: Rc<App>,
    window: adw::Window,
    title: gtk::Label,
    status: gtk::Label,
    grid: gtk::FlowBox,
    self_view: gtk::Picture,
    accept: gtk::Button,
    hangup: gtk::Button,
    mute: gtk::ToggleButton,
    speaker: gtk::ToggleButton,
    /// Microphone + speaker pills, shown only in an active call.
    audio: gtk::Box,
    camera: gtk::ToggleButton,
    pip_button: gtk::Button,
    /// Picture-in-picture window (remote video) while open.
    pip: RefCell<Option<(gtk::Window, gtk::Picture)>>,
    tiles: RefCell<HashMap<u8, Tile>>,
    media: RefCell<Option<CallMedia>>,
    /// `CallMedia::start` is running on a worker.
    media_pending: Cell<bool>,
    /// A media start already failed (and toasted) in this call: do not
    /// retry pipeline creation on every 500 ms render.
    media_failed: Cell<bool>,
    /// Bumped by `stop_media`: a start that finishes under an older value is stale.
    media_gen: Cell<u32>,
    state: RefCell<String>,
    video: Cell<bool>,
    /// Our own call not created yet (start_call still in flight).
    starting: Cell<bool>,
    /// Saw a non-idle state once — only then does "idle" mean "ended".
    seen: Cell<bool>,
    closing: Cell<bool>,
    ring_beeps: Cell<u32>,
    /// Clicked tile: only that participant is shown until clicked again.
    spotlight: Cell<Option<u8>>,
}

/// From a chat header: ring the peer or every member of the group.
pub fn place(app: &Rc<App>, conversation: &Conversation, video: bool) {
    if CURRENT.with(|c| c.borrow().is_some()) {
        app.toast(t("A call is already in progress"));
        return;
    }
    let ui = CallUi::open(app, video);
    ui.starting.set(true);
    ui.status.set_text(t("Calling…"));
    ui.title.set_text(&conversation.title());
    let target = conversation.clone();
    let weak = Rc::downgrade(&ui);
    glib::spawn_future_local(async move {
        let result = gio::spawn_blocking(move || match target {
            Conversation::Direct { fingerprint, .. } => core::start_call(&fingerprint, video),
            Conversation::Group { group_id, .. } => core::start_group_call(&group_id, video),
        })
        .await
        .unwrap_or_else(|_| Err(t("call failed").into()));
        // Hung up while the call was being created: the hang-up's `end_call`
        // may have run first and ended nothing, so end what was just made.
        let Some(ui) = weak.upgrade().filter(|ui| !ui.closing.get()) else {
            if result.is_ok() {
                let _ = gio::spawn_blocking(core::end_call).await;
            }
            return;
        };
        ui.starting.set(false);
        if let Err(e) = result {
            ui.app.toast(&e);
            ui.close();
            return;
        }
        // A call that ended before any poll saw it leaves idle == idle, and
        // `render` never closes the window: ask once now that it exists.
        let Ok(s) = gio::spawn_blocking(core::call_state).await else {
            return;
        };
        if ui.closing.get() {
            return;
        }
        if !ui.seen.get() && (s.state.is_empty() || s.state == "idle") {
            ui.on_state_changed("idle", &s);
        } else {
            ui.render(&s);
        }
    });
}

/// `"call"` events from the poll loop: an incoming invite opens the window.
pub fn on_event(app: &Rc<App>, event: &Event) {
    if event.string("action") != "invite" || CURRENT.with(|c| c.borrow().is_some()) {
        return;
    }
    let video = event
        .value
        .get("video")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ui = CallUi::open(app, video);
    // Start as "incoming" so a caller who cancels before the first poll still
    // takes the normal end-and-close path instead of idle == idle.
    ui.state.replace("incoming".into());
    ui.seen.set(true);
    let name = event.string("name");
    ui.title.set_text(if app.locked.get() {
        t("Typeon is locked")
    } else {
        name.as_str()
    });
    ui.status.set_text(if video {
        t("Incoming video call")
    } else {
        t("Incoming voice call")
    });
    // Notification content is always hidden (owner decision): no caller name.
    crate::app::post_notification(
        &app.application,
        "call",
        "Typeon",
        if video {
            t("Incoming video call")
        } else {
            t("Incoming voice call")
        },
        gio::NotificationPriority::Urgent,
    );
}

impl CallUi {
    fn open(app: &Rc<App>, video: bool) -> Rc<Self> {
        install_css();
        let window = adw::Window::builder()
            .application(&app.application)
            .title(t("Call"))
            .default_width(760)
            .default_height(560)
            .build();
        if let Some(parent) = app.window() {
            window.set_transient_for(Some(&parent));
        }
        window.add_css_class("call-window");

        let title = gtk::Label::new(None);
        title.add_css_class("title-1");
        let status = gtk::Label::new(None);
        status.add_css_class("dim-label");
        let header = gtk::Box::new(gtk::Orientation::Vertical, 4);
        header.set_margin_top(18);
        header.append(&title);
        header.append(&status);

        let grid = gtk::FlowBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .homogeneous(true)
            .min_children_per_line(1)
            .max_children_per_line(3)
            .row_spacing(8)
            .column_spacing(8)
            .vexpand(true)
            .hexpand(true)
            .build();
        let self_view = gtk::Picture::builder()
            .content_fit(gtk::ContentFit::Cover)
            .width_request(200)
            .height_request(150)
            .halign(gtk::Align::End)
            .valign(gtk::Align::End)
            .margin_end(12)
            .margin_bottom(12)
            .visible(false)
            .build();
        self_view.add_css_class("call-self");
        let stage = gtk::Overlay::new();
        stage.set_child(Some(&grid));
        stage.add_overlay(&self_view);
        stage.set_margin_start(12);
        stage.set_margin_end(12);
        stage.set_margin_top(12);

        let mute = gtk::ToggleButton::builder()
            .icon_name("microphone-sensitivity-high-symbolic")
            .tooltip_text(t("Mute"))
            .build();
        let speaker = gtk::ToggleButton::builder()
            .icon_name("audio-volume-high-symbolic")
            .tooltip_text(t("Mute speaker"))
            .build();
        let audio = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        audio.set_visible(false);
        audio.append(&device_pill(&mute, true));
        audio.append(&device_pill(&speaker, false));
        let camera = gtk::ToggleButton::builder()
            .icon_name("camera-video-symbolic")
            .tooltip_text(t("Camera"))
            .active(true)
            .visible(false)
            .build();
        // Text label, not an icon name: picture-in-picture-symbolic is not in
        // every icon theme, and a blank button would be worse than words.
        let pip_button = gtk::Button::builder()
            .label(t("PiP"))
            .tooltip_text(t("Picture-in-picture"))
            .visible(false)
            .build();
        let accept = gtk::Button::builder()
            .icon_name("call-start-symbolic")
            .tooltip_text(t("Answer"))
            .visible(false)
            .build();
        accept.add_css_class("call-accept");
        let hangup = gtk::Button::builder()
            .icon_name("call-stop-symbolic")
            .tooltip_text(t("Hang up"))
            .build();
        hangup.add_css_class("call-hangup");
        for b in [
            camera.upcast_ref::<gtk::Widget>(),
            pip_button.upcast_ref::<gtk::Widget>(),
            accept.upcast_ref(),
            hangup.upcast_ref(),
        ] {
            b.add_css_class("circular");
            b.add_css_class("call-button");
        }
        let controls = gtk::Box::new(gtk::Orientation::Horizontal, 18);
        controls.set_halign(gtk::Align::Center);
        controls.set_margin_top(12);
        controls.set_margin_bottom(18);
        controls.append(&audio);
        controls.append(&camera);
        controls.append(&pip_button);
        controls.append(&accept);
        controls.append(&hangup);

        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&adw::HeaderBar::builder().show_title(false).build());
        content.append(&header);
        content.append(&stage);
        content.append(&controls);
        window.set_content(Some(&content));

        let ui = Rc::new(CallUi {
            app: app.clone(),
            window,
            title,
            status,
            grid,
            self_view,
            accept,
            hangup,
            mute,
            speaker,
            audio,
            camera,
            pip_button,
            pip: RefCell::new(None),
            tiles: RefCell::new(HashMap::new()),
            media: RefCell::new(None),
            media_pending: Cell::new(false),
            media_failed: Cell::new(false),
            media_gen: Cell::new(0),
            state: RefCell::new("idle".into()),
            video: Cell::new(video),
            starting: Cell::new(false),
            seen: Cell::new(false),
            closing: Cell::new(false),
            ring_beeps: Cell::new(0),
            spotlight: Cell::new(None),
        });
        CURRENT.with(|c| *c.borrow_mut() = Some(ui.clone()));

        let weak = Rc::downgrade(&ui);
        ui.accept.connect_clicked(move |b| {
            b.set_sensitive(false);
            if weak.upgrade().is_some() {
                let b = b.clone();
                glib::spawn_future_local(async move {
                    // Still ringing after a failed accept: allow answering again.
                    if !gio::spawn_blocking(core::accept_call)
                        .await
                        .unwrap_or(false)
                    {
                        b.set_sensitive(true);
                    }
                });
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.pip_button.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.toggle_pip();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.hangup.connect_clicked(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.confirm_hang_up();
            }
        });
        let weak = Rc::downgrade(&ui);
        ui.mute.connect_toggled(move |b| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(m) = ui.media.borrow().as_ref() {
                m.set_muted(b.is_active());
            }
            b.set_icon_name(if b.is_active() {
                "microphone-disabled-symbolic"
            } else {
                "microphone-sensitivity-high-symbolic"
            });
        });
        let weak = Rc::downgrade(&ui);
        ui.speaker.connect_toggled(move |b| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(m) = ui.media.borrow().as_ref() {
                m.set_speaker_muted(b.is_active());
            }
            b.set_icon_name(if b.is_active() {
                "audio-volume-muted-symbolic"
            } else {
                "audio-volume-high-symbolic"
            });
        });
        let actions = gio::SimpleActionGroup::new();
        for (input, name) in [(true, "mic"), (false, "speaker")] {
            let current = crate::call_media::chosen_device(input).unwrap_or_default();
            let action = gio::SimpleAction::new_stateful(
                name,
                Some(glib::VariantTy::STRING),
                &current.to_variant(),
            );
            let weak = Rc::downgrade(&ui);
            action.connect_change_state(move |a, v| {
                let Some(v) = v else { return };
                a.set_state(v);
                let id = v.get::<String>().filter(|id| !id.is_empty());
                let Some(ui) = weak.upgrade() else { return };
                let media = ui.media.borrow();
                match media.as_ref() {
                    Some(m) => m.set_device(input, id),
                    None => crate::call_media::choose_device(input, id),
                }
            });
            actions.add_action(&action);
        }
        ui.window.insert_action_group("call", Some(&actions));
        let weak = Rc::downgrade(&ui);
        ui.camera.connect_toggled(move |b| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(m) = ui.media.borrow().as_ref() {
                m.set_camera(b.is_active());
                b.set_active(m.camera_on());
            }
            ui.self_view
                .set_visible(b.is_active() && !ui.app.locked.get());
            b.set_icon_name(if b.is_active() {
                "camera-video-symbolic"
            } else {
                "camera-disabled-symbolic"
            });
        });
        // Closing the window any other way than Hang up must not leave a
        // zombie call ringing or holding the microphone on the other side.
        let weak = Rc::downgrade(&ui);
        ui.window.connect_close_request(move |_| {
            if let Some(ui) = weak.upgrade() {
                if !ui.closing.get() {
                    ui.hang_up();
                }
            }
            glib::Propagation::Proceed
        });

        let weak = Rc::downgrade(&ui);
        // One query at a time: a poll round holding the core lock must not
        // stack queries that then render out of order.
        let in_flight = Rc::new(Cell::new(false));
        glib::timeout_add_local(std::time::Duration::from_millis(500), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if ui.closing.get() {
                return glib::ControlFlow::Break;
            }
            if in_flight.replace(true) {
                return glib::ControlFlow::Continue;
            }
            let weak = Rc::downgrade(&ui);
            let in_flight = in_flight.clone();
            glib::spawn_future_local(async move {
                let state = gio::spawn_blocking(core::call_state).await;
                in_flight.set(false);
                let Ok(state) = state else { return };
                if let Some(ui) = weak.upgrade() {
                    ui.render(&state);
                }
            });
            glib::ControlFlow::Continue
        });
        ui.window.present();
        ui
    }

    fn render(self: &Rc<Self>, s: &CallState) {
        if self.closing.get() {
            return;
        }
        let new = if s.state.is_empty() {
            "idle"
        } else {
            s.state.as_str()
        };
        if new != "idle" {
            self.seen.set(true);
            if self.media.borrow().is_none() && !self.starting.get() {
                self.video.set(s.video);
            }
        }
        let old = self.state.replace(new.to_string());
        if old != new {
            self.on_state_changed(new, s);
        }
        if new == "idle" {
            return;
        }
        // Behind the idle lock: no caller name, and answering needs the
        // passphrase first (declining does not).
        let locked = self.app.locked.get();
        if locked {
            self.title.set_text(t("Typeon is locked"));
        } else if !s.name.is_empty() {
            self.title.set_text(&s.name);
        }
        match new {
            "outgoing" => self.status.set_text(t("Calling…")),
            "incoming" => {
                self.status.set_text(if self.video.get() {
                    t("Incoming video call")
                } else {
                    t("Incoming voice call")
                });
                // No ringtone file in the runtime: the display bell, every 2 s.
                let n = self.ring_beeps.get() + 1;
                self.ring_beeps.set(n);
                if n % 4 == 1 {
                    gtk::prelude::WidgetExt::display(&self.window).beep();
                }
            }
            "active" => {
                let secs = s.now.saturating_sub(s.connected_at) / 1000;
                let path = match &s.media {
                    Some(m) if m.direct_links > 0 && m.via_direct > 0 => t("peer-to-peer"),
                    Some(m) if m.relay_links > 0 => t("via server"),
                    _ => t("connecting"),
                };
                self.status
                    .set_text(&format!("{:02}:{:02} · {}", secs / 60, secs % 60, path));
                self.sync_tiles(s);
            }
            _ => {}
        }
        let incoming = new == "incoming";
        let active = new == "active";
        if incoming && locked {
            self.status
                .set_text(t("Incoming call · unlock Typeon to answer"));
        }
        self.accept.set_visible(incoming && !locked);
        self.hangup
            .set_tooltip_text(Some(if incoming { t("Decline") } else { t("Hang up") }));
        self.audio.set_visible(active);
        self.camera.set_visible(active && self.video.get());
        self.pip_button.set_visible(active && self.video.get());
    }

    fn on_state_changed(self: &Rc<Self>, new: &str, s: &CallState) {
        match new {
            "active" => {
                crate::app::withdraw_notification(&self.app.application, "call");
                self.start_media();
            }
            "idle" => {
                crate::app::withdraw_notification(&self.app.application, "call");
                self.stop_media();
                if !self.seen.get() && self.starting.get() {
                    return; // our own call not created yet
                }
                self.status.set_text(match s.reason.as_str() {
                    "rejected" => t("Declined"),
                    "busy" => t("Busy"),
                    "no_answer" => t("No answer"),
                    "missed" => t("Missed call"),
                    _ => t("Call ended"),
                });
                self.accept.set_visible(false);
                let weak = Rc::downgrade(self);
                glib::timeout_add_local_once(std::time::Duration::from_millis(1500), move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.close();
                    }
                });
            }
            _ => {}
        }
    }

    fn start_media(self: &Rc<Self>) {
        if self.media.borrow().is_some()
            || self.media_failed.get()
            || self.media_pending.replace(true)
        {
            return;
        }
        let (tx, rx) = async_channel::bounded::<Frame>(8);
        let (video, generation) = (self.video.get(), self.media_gen.get());
        let weak = Rc::downgrade(self);
        // Building the pipelines and opening the camera takes long enough to
        // freeze every window: done on a worker, installed here.
        crate::app::run_in_background(
            move || CallMedia::start(video, tx),
            move |result| {
                let Some(ui) = weak.upgrade().filter(|ui| ui.media_gen.get() == generation) else {
                    if let Ok(media) = result {
                        std::thread::spawn(move || drop(media));
                    }
                    return;
                };
                ui.media_pending.set(false);
                match result {
                    Ok(media) => {
                        ui.self_view.set_visible(media.camera_on());
                        ui.camera.set_active(media.camera_on());
                        media.set_muted(ui.mute.is_active());
                        media.set_speaker_muted(ui.speaker.is_active());
                        *ui.media.borrow_mut() = Some(media);
                    }
                    Err(e) => {
                        ui.media_failed.set(true);
                        ui.app.toast(&tf!("Audio/video unavailable: {}", e));
                        return;
                    }
                }
                ui.run_frames(rx);
            },
        );
    }

    /// Opens (or closes) the picture-in-picture window: a small floating
    /// window mirroring the remote video frames, so the call can continue
    /// while this window is covered. Frames land in it from `run_frames`.
    fn toggle_pip(self: &Rc<Self>) {
        if let Some((window, _)) = self.pip.borrow_mut().take() {
            window.close();
            return;
        }
        let picture = gtk::Picture::builder()
            .content_fit(gtk::ContentFit::Cover)
            .build();
        let window = gtk::Window::builder()
            .title("Typeon")
            .transient_for(&self.window)
            .application(&self.app.application)
            .default_width(320)
            .default_height(200)
            .build();
        window.set_child(Some(&picture));
        let weak = Rc::downgrade(self);
        window.connect_close_request(move |_| {
            if let Some(ui) = weak.upgrade() {
                ui.pip.borrow_mut().take();
            }
            glib::Propagation::Proceed
        });
        *self.pip.borrow_mut() = Some((window.clone(), picture));
        window.present();
    }

    fn run_frames(self: &Rc<Self>, rx: async_channel::Receiver<Frame>) {
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            while let Ok(frame) = rx.recv().await {
                let Some(ui) = weak.upgrade() else { break };
                let bytes = glib::Bytes::from_owned(frame.rgba);
                let texture = gdk::MemoryTexture::new(
                    frame.width as i32,
                    frame.height as i32,
                    gdk::MemoryFormat::R8g8b8a8,
                    &bytes,
                    frame.stride,
                );
                match frame.slot {
                    None => ui.self_view.set_paintable(Some(&texture)),
                    Some(slot) => {
                        if let Some(tile) = ui.tiles.borrow().get(&slot) {
                            tile.picture.set_paintable(Some(&texture));
                        }
                        // PiP mirrors what the main grid spotlights (1:1: the
                        // only remote side), not every arriving frame.
                        let spot = ui.spotlight.get();
                        if spot.is_none() || spot == Some(slot) {
                            if let Some((_, picture)) = ui.pip.borrow().as_ref() {
                                picture.set_paintable(Some(&texture));
                            }
                        }
                    }
                }
            }
        });
    }

    fn stop_media(&self) {
        // Dropping joins the media threads. A frame wait can last 200 ms
        // and the sample polls use 100 ms timeouts, so joining on the GTK
        // thread froze the window through every hangup and every remote end.
        // `CallMedia` is plain `Send` data
        // (Arc + join handles + GStreamer objects), so hand the teardown to a
        // worker thread instead — the core owns the call state either way.
        self.media_gen.set(self.media_gen.get().wrapping_add(1));
        self.media_pending.set(false);
        if let Some(media) = self.media.borrow_mut().take() {
            std::thread::spawn(move || drop(media));
        }
        self.self_view.set_visible(false);
        if let Some((window, _)) = self.pip.borrow_mut().take() {
            window.close();
        }
        for (_, tile) in self.tiles.borrow_mut().drain() {
            self.grid.remove(&tile.root);
        }
    }

    /// One tile per joined participant, keyed by media slot.
    fn sync_tiles(self: &Rc<Self>, s: &CallState) {
        let live: HashMap<u8, &core::CallParticipant> = s
            .participants
            .iter()
            .filter(|p| p.joined)
            .filter_map(|p| p.slot.map(|slot| (slot, p)))
            .collect();
        let mut tiles = self.tiles.borrow_mut();
        let gone: Vec<u8> = tiles
            .keys()
            .filter(|k| !live.contains_key(k))
            .copied()
            .collect();
        for slot in gone {
            if let Some(tile) = tiles.remove(&slot) {
                self.grid.remove(&tile.root);
            }
            if let Some(m) = self.media.borrow().as_ref() {
                m.drop_slot(slot);
            }
        }
        // Behind the idle lock: no names, pictures or video, as the title. The
        // empty peer key makes the unlock render set them again.
        let locked = self.app.locked.get();
        if let Some(m) = self.media.borrow().as_ref() {
            self.self_view.set_visible(!locked && m.camera_on());
        }
        for (slot, p) in live {
            let tile = tiles.entry(slot).or_insert_with(|| {
                let tile = new_tile(self.video.get());
                self.grid.insert(&tile.root, -1);
                let click = gtk::GestureClick::new();
                let weak = Rc::downgrade(self);
                click.connect_released(move |_, _, _, _| {
                    if let Some(ui) = weak.upgrade() {
                        let next = (ui.spotlight.get() != Some(slot)).then_some(slot);
                        ui.spotlight.set(next);
                        ui.apply_spotlight(&ui.tiles.borrow());
                    }
                });
                tile.root.add_controller(click);
                tile
            });
            tile.name
                .set_text(if locked { "" } else { p.name.as_str() });
            // Muted participants get a mic-off icon before their name.
            tile.mic_off.set_visible(p.muted);
            let showing_video = self.video.get() && !p.video_off && !locked;
            tile.picture.set_visible(showing_video);
            tile.avatar.set_visible(!showing_video);
            if locked {
                if !tile.peer.borrow().is_empty() {
                    tile.peer.borrow_mut().clear();
                    tile.avatar.set_text(None);
                    tile.avatar.set_custom_image(None::<&gdk::Paintable>);
                }
            } else if *tile.peer.borrow() != format!("{}|{}", p.peer, p.name) {
                *tile.peer.borrow_mut() = format!("{}|{}", p.peer, p.name);
                tile.avatar.set_text(Some(&p.name));
                let picture = self
                    .app
                    .contacts
                    .borrow()
                    .iter()
                    .find(|c| {
                        c.active_device_fingerprint
                            .as_deref()
                            .is_some_and(|f| f == p.peer || f == p.fp)
                    })
                    .and_then(|c| {
                        c.avatar_hex
                            .as_deref()
                            .and_then(crate::util::texture_from_hex)
                    });
                tile.avatar.set_custom_image(picture.as_ref());
            }
        }
        // Accent frame around whoever is speaking.
        if let Some(m) = self.media.borrow().as_ref() {
            for (slot, tile) in tiles.iter() {
                if m.is_speaking(*slot) {
                    tile.root.add_css_class("call-speaking");
                } else {
                    tile.root.remove_css_class("call-speaking");
                }
            }
        }
        self.apply_spotlight(&tiles);
    }

    /// Shows only the spotlighted tile, or everyone. Two or more remote
    /// people: a 2-wide grid rather than a tall column.
    fn apply_spotlight(&self, tiles: &HashMap<u8, Tile>) {
        let spot = self.spotlight.get().filter(|slot| tiles.contains_key(slot));
        self.spotlight.set(spot);
        for (slot, tile) in tiles {
            if let Some(child) = tile.root.parent() {
                child.set_visible(spot.is_none_or(|s| s == *slot));
            }
        }
        let shown = if spot.is_some() { 1 } else { tiles.len() };
        self.grid
            .set_min_children_per_line(if shown >= 2 { 2 } else { 1 });
        self.grid
            .set_max_children_per_line(if spot.is_some() { 1 } else { 3 });
    }

    /// Ending an answered call asks first; declining a ring does not.
    fn confirm_hang_up(self: &Rc<Self>) {
        if self.state.borrow().as_str() != "active" {
            self.hang_up();
            return;
        }
        let dialog = adw::MessageDialog::new(Some(&self.window), Some(t("End the call?")), None);
        dialog.add_response("cancel", t("Cancel"));
        dialog.add_response("end", t("Hang up"));
        dialog.set_default_response(Some("end"));
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("end", adw::ResponseAppearance::Destructive);
        let weak = Rc::downgrade(self);
        dialog.connect_response(None, move |_, response| {
            if response == "end" {
                if let Some(ui) = weak.upgrade() {
                    ui.hang_up();
                }
            }
        });
        dialog.present();
    }

    fn hang_up(self: &Rc<Self>) {
        glib::spawn_future_local(async {
            let _ = gio::spawn_blocking(core::end_call).await;
        });
        self.close();
    }

    fn close(&self) {
        if self.closing.replace(true) {
            return;
        }
        crate::app::withdraw_notification(&self.app.application, "call");
        self.stop_media();
        self.window.close();
        CURRENT.with(|c| c.borrow_mut().take());
    }
}

fn new_tile(video: bool) -> Tile {
    let picture = gtk::Picture::builder()
        .content_fit(gtk::ContentFit::Contain)
        .hexpand(true)
        .vexpand(true)
        .visible(video)
        .build();
    let name = gtk::Label::new(None);
    name.add_css_class(if video { "heading" } else { "title-2" });
    let mic_off = gtk::Image::from_icon_name("microphone-disabled-symbolic");
    mic_off.set_visible(false);
    let label = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    label.append(&mic_off);
    label.append(&name);
    label.add_css_class("call-label");
    if video {
        label.set_halign(gtk::Align::Start);
        label.set_valign(gtk::Align::End);
        label.set_margin_start(10);
        label.set_margin_bottom(10);
    } else {
        // Below the profile picture, which sits in the middle of the tile.
        label.set_halign(gtk::Align::Center);
        label.set_valign(gtk::Align::End);
        label.set_margin_bottom(10);
    }
    let backdrop = gtk::Box::new(gtk::Orientation::Vertical, 0);
    backdrop.append(&picture);
    let avatar = adw::Avatar::new(112, None, true);
    avatar.set_halign(gtk::Align::Center);
    avatar.set_valign(gtk::Align::Center);
    avatar.set_visible(!video);
    let root = gtk::Overlay::new();
    root.set_child(Some(&backdrop));
    root.add_overlay(&avatar);
    root.add_overlay(&label);
    root.add_css_class("call-tile");
    root.set_size_request(240, 180);
    Tile {
        root,
        picture,
        name,
        mic_off,
        avatar,
        peer: RefCell::new(String::new()),
    }
}

/// Pill: the round `toggle` (mute) on the left, the rest of the surface shows
/// the device name and opens the list of microphones (`input`) or speakers;
/// the pick goes to the `call.mic` / `call.speaker` action.
fn device_pill(toggle: &gtk::ToggleButton, input: bool) -> gtk::Box {
    let action = if input { "call.mic" } else { "call.speaker" };
    let name = gtk::Label::builder()
        .label(t("System default"))
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .max_width_chars(16)
        .build();
    name.add_css_class("heading");
    let status = gtk::Label::builder()
        .label(if input { t("On") } else { t("Sound on") })
        .xalign(0.0)
        .build();
    status.add_css_class("caption");
    status.add_css_class("dim-label");
    let text = gtk::Box::new(gtk::Orientation::Vertical, 0);
    text.set_valign(gtk::Align::Center);
    text.append(&name);
    text.append(&status);
    let surface = gtk::MenuButton::builder()
        .child(&text)
        .tooltip_text(if input { t("Microphone") } else { t("Speaker") })
        .direction(gtk::ArrowType::Up)
        .always_show_arrow(false)
        .hexpand(true)
        .build();
    surface.add_css_class("flat");
    let menu = gio::Menu::new();
    surface.set_menu_model(Some(&menu));
    let known: Rc<RefCell<Vec<(String, String)>>> = Rc::default();
    let show_name = {
        let (name, known) = (name.clone(), known.clone());
        move || {
            let label = match crate::call_media::chosen_device(input) {
                Some(id) => known
                    .borrow()
                    .iter()
                    .find(|(i, _)| *i == id)
                    .map(|(_, l)| l.clone())
                    .unwrap_or(id),
                None => t("System default").to_string(),
            };
            name.set_label(&label);
        }
    };
    show_name();
    if let Some(popover) = surface.popover() {
        // Listed on every open: headsets come and go mid-call.
        popover.connect_show({
            let (known, show_name) = (known.clone(), show_name.clone());
            // Enumerating starts a GStreamer device monitor: off the GTK thread.
            move |_| {
                let (menu, known, show_name) = (menu.clone(), known.clone(), show_name.clone());
                crate::app::run_in_background(
                    move || crate::call_media::audio_devices(input),
                    move |devices| {
                        menu.remove_all();
                        *known.borrow_mut() = devices;
                        show_name();
                        for (id, label) in
                            std::iter::once((String::new(), t("System default").to_string()))
                                .chain(known.borrow().iter().cloned())
                        {
                            let item = gio::MenuItem::new(Some(&label), None);
                            item.set_action_and_target_value(Some(action), Some(&id.to_variant()));
                            menu.append_item(&item);
                        }
                    },
                );
            }
        });
        popover.connect_closed(move |_| show_name());
    }
    toggle.connect_toggled(move |b| {
        status.set_label(match (input, b.is_active()) {
            (true, false) => t("On"),
            (true, true) => t("Muted"),
            (false, false) => t("Sound on"),
            (false, true) => t("Sound off"),
        });
    });
    toggle.add_css_class("circular");
    let pill = gtk::Box::new(gtk::Orientation::Horizontal, 4);
    pill.add_css_class("call-pill");
    pill.append(toggle);
    pill.append(&surface);
    pill
}

fn install_css() {
    thread_local!(static DONE: Cell<bool> = const { Cell::new(false) });
    if DONE.with(|d| d.replace(true)) {
        return;
    }
    let css = gtk::CssProvider::new();
    css.load_from_data(
        ".call-tile { background: #18181c; border-radius: 12px; }
         .call-tile.call-speaking { box-shadow: inset 0 0 0 3px @accent_bg_color; }
         .call-self { border-radius: 10px; }
         .call-label { color: white; background: alpha(black, 0.45); border-radius: 8px; padding: 4px 10px; }
         .call-button { min-width: 56px; min-height: 56px; }
         .call-pill { background: alpha(@window_fg_color, 0.1); border-radius: 32px; padding: 4px; }
         .call-pill > button { min-width: 48px; min-height: 48px; }
         .call-pill > button:checked { background: @accent_bg_color; color: @accent_fg_color; }
         .call-pill > menubutton { min-width: 150px; }
         .call-pill > menubutton > button { min-height: 48px; padding: 0 12px 0 8px; border-radius: 0 28px 28px 0; }
         .call-accept { background: #2ea043; color: white; }
         .call-hangup { background: #d32f2f; color: white; }",
    );
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &css,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}
