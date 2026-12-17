//! The shared whiteboard of one chat — the Android `WhiteboardPanel` +
//! `WhiteboardView` pair. All board state lives in the core (`whiteboard.rs`
//! there); this panel draws what the core has and hands it strokes and erases.
//! Nothing polls: other people's changes arrive as `"whiteboard"` events.
//!
//! Strokes live on the core's 1600x1000 virtual canvas; the view only scales
//! them, so every device shows the same picture.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;

use crate::app::{run_in_background, App, Event};
use crate::core;
use crate::i18n::t;

const WIDTH: f64 = 1600.0;
const HEIGHT: f64 = 1000.0;
const DEFAULT_PEN_WIDTH: u8 = 5;
const MAX_PEN_WIDTH: u8 = 40;
const MAX_PAGES: u32 = 20;
const MAX_UNDO: usize = 50;
/// Minimum distance between two stored points, in board units.
const MIN_STEP: f64 = 3.0;
const ERASER_RADIUS: f64 = 18.0;
const MAX_ZOOM: f64 = 6.0;
/// Just past the core's 800 ms burst debounce and its 5 s digest delay.
const TICK_OPS_MS: u64 = 900;
const TICK_DIGEST_MS: u64 = 6_000;

#[derive(Clone)]
struct Stroke {
    /// Empty until the core has stored the stroke.
    id: Vec<u8>,
    shade: u8,
    author: u8,
    width: u8,
    points: Vec<(f64, f64)>,
}

/// One undoable step: strokes that are either on the board (`live`, with their
/// current `ids`) or erased. Undo and redo both just flip it.
struct Step {
    page: u8,
    strokes: Vec<Stroke>,
    ids: Vec<u8>,
    live: bool,
}

struct State {
    strokes: Vec<Stroke>,
    /// Drawn here, not echoed back by the core yet.
    pending: Vec<Stroke>,
    /// pending strokes erased while their add is still in flight,
    /// tagged with the page they were drawn on (a same-shaped stroke on a
    /// different page must not inherit this erase). The core does not know
    /// them yet — they cannot be erased by id until the add is acked, and
    /// `add_stroke`'s callback then finishes the job (and must not resurrect
    /// the stroke on screen meanwhile).
    erased_pending: Vec<(u8, Stroke)>,
    current: Vec<(f64, f64)>,
    drag_origin: (f64, f64),
    shade: u8,
    pen_width: u8,
    erasing: bool,
    texting: bool,
    /// Zoom (1 = whole board) and the board point at the board's top-left corner.
    zoom: f64,
    pan: (f64, f64),
    pointer: (f64, f64),
    pan_origin: (f64, f64),
    zoom_origin: f64,
    page: u8,
    page_count: u32,
    unread: u32,
    me: usize,
    names: Vec<String>,
    undo: VecDeque<Step>,
    redo: VecDeque<Step>,
}

struct Inner {
    app: Rc<App>,
    peer: String,
    group_id: String,
    state: RefCell<State>,
    root: gtk::Revealer,
    /// The board lives in its own window; `root` is its content.
    window: gtk::Window,
    area: gtk::DrawingArea,
    legend: gtk::Label,
    page_label: gtk::Label,
    prev_page: gtk::Button,
    next_page: gtk::Button,
    toggle: gtk::ToggleButton,
    pen: gtk::ToggleButton,
    eraser: gtk::ToggleButton,
    swatches: Vec<gtk::ToggleButton>,
    text_button: gtk::ToggleButton,
    overlay: gtk::Overlay,
    text_box: RefCell<Option<TextBox>>,
    undo_button: gtk::Button,
    redo_button: gtk::Button,
    /// Bumped on every tick request so only the newest pair of timers fires.
    ticks: Cell<u64>,
}

pub struct Board {
    inner: Rc<Inner>,
}

/// The text being typed over the board: moved by its accent pin, resized by
/// its corner; a click outside turns it into pen strokes (`fix_text`).
struct TextBox {
    root: gtk::Box,
    view: gtk::TextView,
    size: Rc<Cell<f64>>,
}

#[link(name = "pangocairo-1.0")]
extern "C" {
    fn pango_cairo_layout_path(cr: *mut std::ffi::c_void, layout: *mut std::ffi::c_void);
}

fn install_css() {
    thread_local!(static DONE: Cell<bool> = const { Cell::new(false) });
    if DONE.with(|d| d.replace(true)) {
        return;
    }
    let css = gtk::CssProvider::new();
    css.load_from_data(
        ".wb-board { background: black; }
         .wb-pin, .wb-corner { background: @m3_surface_container; color: @window_fg_color; border-radius: 50%; min-width: 34px; min-height: 34px; font-size: 18px; }
         .wb-text-frame { border: 1px dashed alpha(white, 0.6); border-radius: 4px; }
         textview.wb-text, textview.wb-text > text { background: transparent; }",
    );
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &css,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.window.destroy();
        // Whatever is still queued goes out before the chat is gone.
        std::thread::spawn(core::whiteboard_tick);
    }
}

/// Everyone gets one hue at equal angles round the wheel; the three shades of
/// a person share it. `author` out of range = no longer a participant (grey).
fn color_of(author: usize, participants: usize, shade: u8) -> (f64, f64, f64) {
    let lightness = match shade {
        0 => 0.75,
        2 => 0.35,
        _ => 0.55,
    };
    if author >= participants {
        return (lightness, lightness, lightness);
    }
    hsl(360.0 * author as f64 / participants as f64, 0.9, lightness)
}

fn hsl(h: f64, s: f64, l: f64) -> (f64, f64, f64) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r, g, b) = match (h / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    (r + m, g + m, b + m)
}

fn css_hex((r, g, b): (f64, f64, f64)) -> String {
    format!(
        "#{:02x}{:02x}{:02x}",
        (r * 255.0) as u8,
        (g * 255.0) as u8,
        (b * 255.0) as u8
    )
}

/// id(8) shade(1) author(1) width(1) count(u16 LE) points(u16 LE x,y).
fn parse_page(blob: &[u8]) -> Vec<Stroke> {
    let mut out = Vec::new();
    let mut at = 0;
    while blob.len() - at >= 13 {
        let id = blob[at..at + 8].to_vec();
        let (shade, author, width) = (blob[at + 8], blob[at + 9], blob[at + 10].min(MAX_PEN_WIDTH));
        let count = u16::from_le_bytes([blob[at + 11], blob[at + 12]]) as usize;
        at += 13;
        if count == 0 || blob.len() - at < count * 4 {
            break;
        }
        let points = (0..count)
            .map(|i| {
                let p = at + i * 4;
                (
                    u16::from_le_bytes([blob[p], blob[p + 1]]) as f64,
                    u16::from_le_bytes([blob[p + 2], blob[p + 3]]) as f64,
                )
            })
            .collect();
        at += count * 4;
        out.push(Stroke {
            id,
            shade,
            author,
            width,
            points,
        });
    }
    out
}

fn point_bytes(stroke: &Stroke) -> Vec<u8> {
    let mut out = Vec::with_capacity(stroke.points.len() * 4);
    for (x, y) in &stroke.points {
        out.extend_from_slice(&(*x as u16).to_le_bytes());
        out.extend_from_slice(&(*y as u16).to_le_bytes());
    }
    out
}

fn segment_distance(p: (f64, f64), a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    let t = if len2 == 0.0 {
        0.0
    } else {
        (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0)
    };
    ((p.0 - (a.0 + t * dx)).powi(2) + (p.1 - (a.1 + t * dy)).powi(2)).sqrt()
}

fn near(stroke: &Stroke, p: (f64, f64)) -> bool {
    let pts = &stroke.points;
    if pts.is_empty() {
        return false;
    }
    (0..pts.len()).any(|i| {
        let (a, b) = (pts[i], pts[(i + 1).min(pts.len() - 1)]);
        // Cheap bounding-box reject before the exact distance.
        let r = ERASER_RADIUS;
        if p.0 < a.0.min(b.0) - r
            || p.0 > a.0.max(b.0) + r
            || p.1 < a.1.min(b.1) - r
            || p.1 > a.1.max(b.1) + r
        {
            return false;
        }
        segment_distance(p, a, b) < r
    })
}

/// Strokes, one `cairo` path each, in board units (the caller scales).
fn paint_strokes(cr: &gtk::cairo::Context, strokes: &[&Stroke], participants: usize) {
    cr.set_line_cap(gtk::cairo::LineCap::Round);
    cr.set_line_join(gtk::cairo::LineJoin::Round);
    for s in strokes {
        let (r, g, b) = color_of(s.author as usize, participants, s.shade);
        cr.set_source_rgb(r, g, b);
        cr.set_line_width(if s.width == 0 {
            DEFAULT_PEN_WIDTH
        } else {
            s.width
        } as f64);
        let Some(first) = s.points.first() else {
            continue;
        };
        cr.move_to(first.0, first.1);
        for p in &s.points[1..] {
            cr.line_to(p.0, p.1);
        }
        // A dot: a zero-length line still draws with a round cap.
        if s.points.len() == 1 {
            cr.line_to(first.0, first.1);
        }
        let _ = cr.stroke();
    }
}

/// Fit the board letterboxed in `w` x `h`: (scale, offset x, offset y).
fn layout(w: f64, h: f64) -> (f64, f64, f64) {
    let scale = (w / WIDTH).min(h / HEIGHT).max(0.0001);
    (scale, (w - WIDTH * scale) / 2.0, (h - HEIGHT * scale) / 2.0)
}

impl Board {
    pub fn new(app: &Rc<App>, peer: &str, group_id: &str) -> Self {
        install_css();
        let area = gtk::DrawingArea::builder()
            .hexpand(true)
            .vexpand(true)
            .content_height(320)
            .build();
        area.add_css_class("wb-board");
        let overlay = gtk::Overlay::new();
        overlay.set_child(Some(&area));

        let legend = gtk::Label::builder()
            .xalign(0.0)
            .wrap(true)
            .use_markup(true)
            .build();
        legend.add_css_class("caption");
        let page_label = gtk::Label::new(Some("1/1"));
        page_label.set_width_chars(6);
        let prev_page = gtk::Button::builder()
            .icon_name("go-previous-symbolic")
            .tooltip_text(t("Previous page"))
            .build();
        let next_page = gtk::Button::builder()
            .icon_name("go-next-symbolic")
            .tooltip_text(t("Next page"))
            .build();

        let toggle = gtk::ToggleButton::builder()
            .icon_name("document-edit-symbolic")
            .tooltip_text(t("Whiteboard"))
            .build();
        let pen = gtk::ToggleButton::builder()
            .icon_name("document-edit-symbolic")
            .tooltip_text(t("Pen"))
            .active(true)
            .build();
        let eraser = gtk::ToggleButton::builder()
            .icon_name("edit-clear-symbolic")
            .tooltip_text(t("Eraser"))
            .build();
        eraser.set_group(Some(&pen));
        let text_button = gtk::ToggleButton::builder()
            .label("T")
            .tooltip_text(t("Text"))
            .build();
        text_button.set_group(Some(&pen));
        let mut swatches: Vec<gtk::ToggleButton> = Vec::new();
        for _ in 0..3 {
            let swatch = gtk::ToggleButton::builder()
                .label("⬤")
                .tooltip_text(t("Colour"))
                .build();
            if let Some(first) = swatches.first() {
                swatch.set_group(Some(first));
            }
            swatches.push(swatch);
        }
        swatches[1].set_active(true);
        let undo_button = gtk::Button::builder()
            .icon_name("edit-undo-symbolic")
            .tooltip_text(t("Undo"))
            .sensitive(false)
            .build();
        let redo_button = gtk::Button::builder()
            .icon_name("edit-redo-symbolic")
            .tooltip_text(t("Redo"))
            .sensitive(false)
            .build();
        let root = gtk::Revealer::builder()
            .transition_type(gtk::RevealerTransitionType::SlideDown)
            .reveal_child(false)
            .build();

        let window = gtk::Window::builder()
            .title(t("Whiteboard"))
            .default_width(960)
            .default_height(720)
            .build();
        window.set_application(Some(&app.application));
        window.set_child(Some(&root));
        let inner = Rc::new(Inner {
            app: app.clone(),
            peer: peer.to_string(),
            group_id: group_id.to_string(),
            state: RefCell::new(State {
                strokes: Vec::new(),
                pending: Vec::new(),
                erased_pending: Vec::new(),
                current: Vec::new(),
                drag_origin: (0.0, 0.0),
                shade: 1,
                pen_width: DEFAULT_PEN_WIDTH,
                erasing: false,
                texting: false,
                zoom: 1.0,
                pan: (0.0, 0.0),
                pointer: (0.0, 0.0),
                pan_origin: (0.0, 0.0),
                zoom_origin: 1.0,
                page: 0,
                page_count: 1,
                unread: 0,
                me: 0,
                names: Vec::new(),
                undo: VecDeque::new(),
                redo: VecDeque::new(),
            }),
            root,
            window,
            area,
            legend,
            page_label,
            prev_page,
            next_page,
            toggle,
            pen,
            eraser,
            swatches,
            text_button,
            overlay,
            text_box: RefCell::new(None),
            undo_button,
            redo_button,
            ticks: Cell::new(0),
        });
        inner.build_layout();
        inner.wire();
        inner.refresh_info();
        Board { inner }
    }

    pub fn toggle_button(&self) -> &gtk::ToggleButton {
        &self.inner.toggle
    }

    /// The chat is closed: its board window goes with it.
    pub fn close(&self) {
        self.inner.window.destroy();
    }

    pub fn handle_event(&self, event: &Event) {
        if event.kind != "whiteboard" {
            return;
        }
        let me = &self.inner;
        let mine = if me.group_id.is_empty() {
            event.optional("group_id").is_none() && event.string("peer") == me.peer
        } else {
            event.optional("group_id").as_deref() == Some(me.group_id.as_str())
        };
        if !mine {
            return;
        }
        let mut changed_here = false;
        {
            let mut st = me.state.borrow_mut();
            if let Some(pages) = event.value.get("pages").and_then(|v| v.as_array()) {
                for p in pages.iter().filter_map(|p| p.as_u64()) {
                    // a remote (or core-bumped) page count past the UI
                    // cap must not grow `page_count` beyond it — the pager
                    // (and `1u32 << page` below) would go out of range.
                    let reached = u32::try_from(p).unwrap_or(u32::MAX).saturating_add(1);
                    st.page_count = st.page_count.max(reached.min(MAX_PAGES));
                    changed_here |= p == st.page as u64;
                }
            }
            st.unread = event.number("unread") as u32;
        }
        me.update_unread();
        if me.root.reveals_child() && changed_here {
            me.load_page();
        } else {
            me.update_page_label();
        }
    }
}

impl Inner {
    fn build_layout(self: &Rc<Self>) {
        let column = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_top(6)
            .margin_bottom(6)
            .margin_start(12)
            .margin_end(12)
            .build();
        column.append(&self.legend);
        column.append(&self.overlay);

        let pages = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(6)
            .build();
        let (prev, next) = (self.prev_page.clone(), self.next_page.clone());
        let size =
            gtk::Scale::with_range(gtk::Orientation::Horizontal, 1.0, MAX_PEN_WIDTH as f64, 1.0);
        size.set_value(DEFAULT_PEN_WIDTH as f64);
        size.set_draw_value(false);
        size.set_hexpand(true);
        size.set_tooltip_text(Some(t("Pen size")));
        let pdf = gtk::Button::builder()
            .label("PDF")
            .tooltip_text(t("Save this page as PDF"))
            .build();
        pages.append(&prev);
        pages.append(&self.page_label);
        pages.append(&next);
        pages.append(&size);
        pages.append(&pdf);
        column.append(&pages);

        let tools = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(6)
            .build();
        tools.append(&self.pen);
        tools.append(&self.eraser);
        tools.append(&self.text_button);
        for swatch in &self.swatches {
            tools.append(swatch);
        }
        tools.append(&gtk::Box::builder().hexpand(true).build());
        tools.append(&self.undo_button);
        tools.append(&self.redo_button);
        column.append(&tools);
        self.root.set_child(Some(&column));

        for (button, delta) in [(&prev, -1), (&next, 1)] {
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                if let Some(me) = weak.upgrade() {
                    let target = me.state.borrow().page as i32 + delta;
                    me.go_to_page(target);
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            size.connect_value_changed(move |scale| {
                if let Some(me) = weak.upgrade() {
                    me.state.borrow_mut().pen_width = scale.value() as u8;
                }
            });
        }
        {
            let weak = Rc::downgrade(self);
            pdf.connect_clicked(move |button| {
                if let Some(me) = weak.upgrade() {
                    me.export_pdf(button);
                }
            });
        }
    }

    fn wire(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);

        // Header toggle.
        {
            let weak = weak.clone();
            self.toggle.connect_toggled(move |button| {
                let Some(me) = weak.upgrade() else { return };
                me.root.set_reveal_child(button.is_active());
                if !button.is_active() {
                    me.window.set_visible(false);
                } else {
                    me.window.present();
                    let (peer, gid) = (me.peer.clone(), me.group_id.clone());
                    std::thread::spawn(move || core::whiteboard_open(&peer, &gid));
                    me.refresh_info();
                    me.load_page();
                }
            });
        }

        // Closing the window just hides it, like toggling the header button.
        {
            let toggle = self.toggle.clone();
            self.window.connect_close_request(move |_| {
                toggle.set_active(false);
                glib::Propagation::Stop
            });
        }

        // Tools.
        {
            let weak = weak.clone();
            self.eraser.connect_toggled(move |button| {
                if let Some(me) = weak.upgrade() {
                    me.state.borrow_mut().erasing = button.is_active();
                }
            });
        }
        {
            let weak = weak.clone();
            self.text_button.connect_toggled(move |button| {
                if let Some(me) = weak.upgrade() {
                    me.state.borrow_mut().texting = button.is_active();
                    if !button.is_active() {
                        me.fix_text();
                    }
                }
            });
        }
        for (shade, swatch) in self.swatches.iter().enumerate() {
            let weak = weak.clone();
            swatch.connect_clicked(move |_| {
                if let Some(me) = weak.upgrade() {
                    {
                        let mut st = me.state.borrow_mut();
                        st.shade = shade as u8;
                        st.erasing = false;
                    }
                    me.pen.set_active(true);
                }
            });
        }
        {
            let weak = weak.clone();
            self.undo_button.connect_clicked(move |_| {
                if let Some(me) = weak.upgrade() {
                    me.flip(true);
                }
            });
        }
        {
            let weak = weak.clone();
            self.redo_button.connect_clicked(move |_| {
                if let Some(me) = weak.upgrade() {
                    me.flip(false);
                }
            });
        }

        // Drawing.
        {
            let weak = weak.clone();
            self.area.set_draw_func(move |_, cr, w, h| {
                let Some(me) = weak.upgrade() else { return };
                let st = me.state.borrow();
                let (scale, ox, oy) = layout(w as f64, h as f64);
                cr.set_source_rgb(0.0, 0.0, 0.0);
                let _ = cr.paint();
                let _ = cr.save();
                cr.translate(ox, oy);
                cr.scale(scale, scale);
                cr.rectangle(0.0, 0.0, WIDTH, HEIGHT);
                cr.clip();
                cr.scale(st.zoom, st.zoom);
                cr.translate(-st.pan.0, -st.pan.1);
                let participants = st.names.len().max(2);
                let all: Vec<&Stroke> = st.strokes.iter().chain(st.pending.iter()).collect();
                paint_strokes(cr, &all, participants);
                if !st.current.is_empty() && !st.erasing {
                    let live = Stroke {
                        id: Vec::new(),
                        shade: st.shade,
                        author: st.me as u8,
                        width: st.pen_width,
                        points: st.current.clone(),
                    };
                    paint_strokes(cr, &[&live], participants);
                }
                let _ = cr.restore();
                // Scroll bars while zoomed in: where the view sits on the board.
                if st.zoom > 1.01 {
                    let (bw, bh) = (WIDTH * scale, HEIGHT * scale);
                    cr.set_source_rgba(1.0, 1.0, 1.0, 0.6);
                    cr.rectangle(ox + st.pan.0 * scale, oy + bh - 8.0, bw / st.zoom, 5.0);
                    cr.rectangle(ox + bw - 8.0, oy + st.pan.1 * scale, 5.0, bh / st.zoom);
                    let _ = cr.fill();
                }
            });
        }
        self.wire_view();
        let drag = gtk::GestureDrag::new();
        drag.set_button(1);
        {
            let weak = weak.clone();
            drag.connect_drag_begin(move |_, x, y| {
                let Some(me) = weak.upgrade() else { return };
                if me.state.borrow().texting {
                    me.text_click(x, y);
                    return;
                }
                {
                    let mut st = me.state.borrow_mut();
                    st.drag_origin = (x, y);
                    st.current.clear();
                }
                me.touch(x, y);
            });
        }
        {
            let weak = weak.clone();
            drag.connect_drag_update(move |_, dx, dy| {
                let Some(me) = weak.upgrade() else { return };
                if me.state.borrow().texting {
                    return;
                }
                let (ox, oy) = me.state.borrow().drag_origin;
                me.touch(ox + dx, oy + dy);
            });
        }
        {
            let weak = weak.clone();
            drag.connect_drag_end(move |_, _, _| {
                if let Some(me) = weak.upgrade() {
                    me.finish_stroke();
                }
            });
        }
        self.area.add_controller(drag);
    }

    /// View pixels → board units, then pen or eraser.
    /// View pixels to board units, through the zoom and pan.
    fn view_to_board(&self, vx: f64, vy: f64) -> (f64, f64) {
        let (scale, ox, oy) = layout(self.area.width() as f64, self.area.height() as f64);
        let st = self.state.borrow();
        (
            st.pan.0 + (vx - ox) / (scale * st.zoom),
            st.pan.1 + (vy - oy) / (scale * st.zoom),
        )
    }

    /// Zooms to `zoom`, keeping the board point under view point `v` in place.
    fn zoom_at(&self, zoom: f64, v: (f64, f64)) {
        let b = self.view_to_board(v.0, v.1);
        let (scale, ox, oy) = layout(self.area.width() as f64, self.area.height() as f64);
        {
            let mut st = self.state.borrow_mut();
            st.zoom = zoom.clamp(1.0, MAX_ZOOM);
            st.pan = (b.0 - (v.0 - ox) / (scale * st.zoom), b.1 - (v.1 - oy) / (scale * st.zoom));
        }
        self.pan_by(0.0, 0.0);
    }

    /// Pans by view pixels and keeps the view on the board.
    fn pan_by(&self, dx: f64, dy: f64) {
        let (scale, _, _) = layout(self.area.width() as f64, self.area.height() as f64);
        {
            let mut st = self.state.borrow_mut();
            let k = scale * st.zoom;
            st.pan.0 = (st.pan.0 + dx / k).clamp(0.0, WIDTH - WIDTH / st.zoom);
            st.pan.1 = (st.pan.1 + dy / k).clamp(0.0, HEIGHT - HEIGHT / st.zoom);
        }
        self.area.queue_draw();
    }

    /// Wheel scrolls (Shift: sideways), Ctrl+wheel and touchpad pinch zoom,
    /// middle-button drag pans.
    fn wire_view(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        let motion = gtk::EventControllerMotion::new();
        {
            let weak = weak.clone();
            motion.connect_motion(move |_, x, y| {
                if let Some(me) = weak.upgrade() {
                    me.state.borrow_mut().pointer = (x, y);
                }
            });
        }
        self.area.add_controller(motion);
        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
        {
            let weak = weak.clone();
            scroll.connect_scroll(move |c, dx, dy| {
                let Some(me) = weak.upgrade() else { return glib::Propagation::Proceed };
                let mods = c.current_event_state();
                if mods.contains(gtk::gdk::ModifierType::CONTROL_MASK) {
                    let (zoom, at) = { let st = me.state.borrow(); (st.zoom, st.pointer) };
                    me.zoom_at(zoom * 1.15f64.powf(-dy), at);
                } else if mods.contains(gtk::gdk::ModifierType::SHIFT_MASK) {
                    me.pan_by(dy * 40.0, 0.0);
                } else {
                    me.pan_by(dx * 40.0, dy * 40.0);
                }
                glib::Propagation::Stop
            });
        }
        self.area.add_controller(scroll);
        let pinch = gtk::GestureZoom::new();
        {
            let weak = weak.clone();
            pinch.connect_begin(move |_, _| {
                if let Some(me) = weak.upgrade() {
                    let mut st = me.state.borrow_mut();
                    st.zoom_origin = st.zoom;
                }
            });
        }
        {
            let weak = weak.clone();
            pinch.connect_scale_changed(move |g, factor| {
                let Some(me) = weak.upgrade() else { return };
                let at = g.bounding_box_center().unwrap_or(me.state.borrow().pointer);
                let origin = me.state.borrow().zoom_origin;
                me.zoom_at(origin * factor, at);
            });
        }
        self.area.add_controller(pinch);
        let pan = gtk::GestureDrag::new();
        pan.set_button(2);
        {
            let weak = weak.clone();
            pan.connect_drag_begin(move |_, _, _| {
                if let Some(me) = weak.upgrade() {
                    let mut st = me.state.borrow_mut();
                    st.pan_origin = st.pan;
                }
            });
        }
        {
            let weak = weak.clone();
            pan.connect_drag_update(move |_, dx, dy| {
                let Some(me) = weak.upgrade() else { return };
                {
                    let mut st = me.state.borrow_mut();
                    st.pan = st.pan_origin;
                }
                me.pan_by(-dx, -dy);
            });
        }
        self.area.add_controller(pan);
    }

    /// Text tool click on the board: fixes the open box, else opens one here.
    fn text_click(self: &Rc<Self>, x: f64, y: f64) {
        if self.text_box.borrow().is_some() {
            self.fix_text();
            return;
        }
        let (color, size) = {
            let st = self.state.borrow();
            (css_hex(color_of(st.me, st.names.len().max(2), st.shade)), Rc::new(Cell::new(22.0)))
        };
        let view = gtk::TextView::builder()
            .wrap_mode(gtk::WrapMode::None)
            .left_margin(6)
            .right_margin(6)
            .top_margin(4)
            .bottom_margin(4)
            .build();
        view.add_css_class("wb-text");
        let style = gtk::CssProvider::new();
        let restyle = {
            let (style, color, size) = (style.clone(), color.clone(), size.clone());
            move || {
                style.load_from_data(&format!(
                    "textview.wb-text, textview.wb-text > text {{ color: {}; font-size: {}px; }}",
                    color,
                    size.get()
                ));
            }
        };
        restyle();
        #[allow(deprecated)]
        view.style_context().add_provider(&style, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
        let frame = gtk::Box::new(gtk::Orientation::Vertical, 0);
        frame.add_css_class("wb-text-frame");
        frame.set_size_request(80, -1);
        frame.append(&view);

        // The pin: an accent circle with a four-way arrow.
        let pin = gtk::DrawingArea::builder().content_width(34).content_height(34).halign(gtk::Align::Center).hexpand(true).build();
        pin.add_css_class("wb-pin");
        pin.set_cursor_from_name(Some("move"));
        pin.set_tooltip_text(Some(t("Move")));
        pin.set_draw_func(|area, cr, w, h| {
            let (cx, cy, r) = (w as f64 / 2.0, h as f64 / 2.0, w.min(h) as f64 * 0.34);
            let fg = area.color();
            cr.set_source_rgb(fg.red() as f64, fg.green() as f64, fg.blue() as f64);
            cr.set_line_width(1.6);
            cr.move_to(cx - r, cy);
            cr.line_to(cx + r, cy);
            cr.move_to(cx, cy - r);
            cr.line_to(cx, cy + r);
            let _ = cr.stroke();
            let a = r * 0.4;
            for (dx, dy) in [(1.0, 0.0), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)] {
                let (tx, ty) = (cx + dx * r, cy + dy * r);
                cr.move_to(tx, ty);
                cr.line_to(tx - dx * a - dy * a, ty - dy * a - dx * a);
                cr.line_to(tx - dx * a + dy * a, ty - dy * a + dx * a);
                cr.close_path();
                let _ = cr.fill();
            }
        });
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(2)
            .halign(gtk::Align::Start)
            .valign(gtk::Align::Start)
            .margin_start((x - 12.0).max(0.0) as i32)
            .margin_top((y - 30.0).max(0.0) as i32)
            .build();
        // Four corner arrows: dragging one outward grows the text.
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        let bottom = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        let mut corners = Vec::new();
        for (label, cursor, sx, sy) in [
            ("↖", "nw-resize", -1.0, -1.0),
            ("↗", "ne-resize", 1.0, -1.0),
            ("↙", "sw-resize", -1.0, 1.0),
            ("↘", "se-resize", 1.0, 1.0),
        ] {
            let c = gtk::Label::new(Some(label));
            c.add_css_class("wb-corner");
            c.set_cursor_from_name(Some(cursor));
            corners.push((c, sx, sy));
        }
        top.append(&corners[0].0);
        top.append(&pin);
        top.append(&corners[1].0);
        bottom.append(&corners[2].0);
        bottom.append(&gtk::Box::builder().hexpand(true).build());
        bottom.append(&corners[3].0);
        root.append(&top);
        root.append(&frame);
        root.append(&bottom);

        let start = Rc::new(Cell::new((0i32, 0i32)));
        let move_drag = gtk::GestureDrag::new();
        {
            let (root, start) = (root.clone(), start.clone());
            move_drag.connect_drag_begin(move |_, _, _| start.set((root.margin_start(), root.margin_top())));
        }
        {
            let (root, start) = (root.clone(), start.clone());
            move_drag.connect_drag_update(move |_, dx, dy| {
                let (sx, sy) = start.get();
                root.set_margin_start((sx + dx as i32).max(0));
                root.set_margin_top((sy + dy as i32).max(0));
            });
        }
        pin.add_controller(move_drag);
        let base = Rc::new(Cell::new(22.0));
        let restyle = Rc::new(restyle);
        // A corner scales the text around the opposite corner of the text
        // frame, which stays put: the anchor (overlay coordinates) is
        // re-applied every frame while a corner is held.
        let anchor: Rc<Cell<Option<(usize, (f64, f64), f64)>>> = Rc::new(Cell::new(None));
        let frame_corner = {
            let (frame, overlay) = (frame.clone(), self.overlay.clone());
            move |i: usize| -> Option<(f64, f64)> {
                let (x, y) = frame.translate_coordinates(&overlay, 0.0, 0.0)?;
                let w = if i % 2 == 1 { frame.width() as f64 } else { 0.0 };
                let h = if i >= 2 { frame.height() as f64 } else { 0.0 };
                Some((x + w, y + h))
            }
        };
        let frame_corner = Rc::new(frame_corner);
        {
            let (anchor, frame_corner) = (anchor.clone(), frame_corner.clone());
            root.add_tick_callback(move |root, _| {
                if let Some((i, a, _)) = anchor.get() {
                    if let Some(c) = frame_corner(i) {
                        let (dx, dy) = ((a.0 - c.0).round() as i32, (a.1 - c.1).round() as i32);
                        if dx != 0 || dy != 0 {
                            root.set_margin_start((root.margin_start() + dx).max(0));
                            root.set_margin_top((root.margin_top() + dy).max(0));
                        }
                    }
                }
                glib::ControlFlow::Continue
            });
        }
        for (index, (corner, _, _)) in corners.into_iter().enumerate() {
            let opposite = 3 - index;
            let resize = gtk::GestureDrag::new();
            let press = Rc::new(Cell::new((0.0f64, 0.0f64)));
            {
                let (base, size, anchor, frame_corner, press, overlay, corner_w) =
                    (base.clone(), size.clone(), anchor.clone(), frame_corner.clone(), press.clone(), self.overlay.clone(), corner.clone());
                resize.connect_drag_begin(move |_, x, y| {
                    base.set(size.get());
                    let p = corner_w.translate_coordinates(&overlay, x, y).unwrap_or((x, y));
                    press.set(p);
                    if let Some(a) = frame_corner(opposite) {
                        anchor.set(Some((opposite, a, (p.0 - a.0).hypot(p.1 - a.1).max(1.0))));
                    }
                });
            }
            {
                let (base, size, restyle, anchor, press) = (base.clone(), size.clone(), restyle.clone(), anchor.clone(), press.clone());
                resize.connect_drag_update(move |_, dx, dy| {
                    let Some((_, a, start)) = anchor.get() else { return };
                    let p = press.get();
                    let d = (p.0 + dx - a.0).hypot(p.1 + dy - a.1);
                    size.set((base.get() * d / start).clamp(8.0, 160.0));
                    restyle();
                });
            }
            {
                let anchor = anchor.clone();
                resize.connect_drag_end(move |_, _, _| anchor.set(None));
            }
            corner.add_controller(resize);
        }

        self.overlay.add_overlay(&root);
        view.grab_focus();
        *self.text_box.borrow_mut() = Some(TextBox { root, view, size });
    }

    /// Turns the open text box into pen strokes: the glyph outlines, so the
    /// text syncs like any drawing and the eraser removes it.
    fn fix_text(self: &Rc<Self>) {
        let Some(tb) = self.text_box.borrow_mut().take() else { return };
        self.overlay.remove_overlay(&tb.root);
        let buffer = tb.view.buffer();
        let text = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false).to_string();
        if text.trim().is_empty() {
            return;
        }
        let Some((tx, ty)) = tb.view.translate_coordinates(&self.area, 0.0, 0.0) else { return };
        let layout = tb.view.create_pango_layout(Some(&text));
        let mut font = tb.view.pango_context().font_description().unwrap_or_default();
        font.set_absolute_size(tb.size.get() * gtk::pango::SCALE as f64);
        layout.set_font_description(Some(&font));
        let Ok(surface) = gtk::cairo::ImageSurface::create(gtk::cairo::Format::ARgb32, 1, 1) else { return };
        let Ok(cr) = gtk::cairo::Context::new(&surface) else { return };
        cr.move_to(tx + tb.view.left_margin() as f64, ty + tb.view.top_margin() as f64);
        // SAFETY: both pointers are live borrowed objects for this call.
        unsafe {
            use gtk::glib::translate::ToGlibPtr;
            let lp: *mut gtk::pango::ffi::PangoLayout = layout.to_glib_none().0;
            pango_cairo_layout_path(cr.to_raw_none() as *mut _, lp as *mut _);
        }
        let Ok(path) = cr.copy_path_flat() else { return };
        let (scale, _, _) = layout_scale(self);
        let (me_idx, shade, zoom) = {
            let st = self.state.borrow();
            (st.me as u8, st.shade, st.zoom)
        };
        let width = (tb.size.get() / (scale * zoom) / 14.0).clamp(1.0, MAX_PEN_WIDTH as f64) as u8;
        let mut strokes: Vec<Stroke> = Vec::new();
        let mut current: Vec<(f64, f64)> = Vec::new();
        let flush = |current: &mut Vec<(f64, f64)>, strokes: &mut Vec<Stroke>| {
            if !current.is_empty() {
                strokes.push(Stroke { id: Vec::new(), shade, author: me_idx, width, points: std::mem::take(current) });
            }
        };
        for segment in path.iter() {
            match segment {
                gtk::cairo::PathSegment::MoveTo((x, y)) => {
                    flush(&mut current, &mut strokes);
                    current.push(self.view_to_board(x, y));
                }
                gtk::cairo::PathSegment::LineTo((x, y)) => current.push(self.view_to_board(x, y)),
                gtk::cairo::PathSegment::ClosePath => {
                    if let Some(first) = current.first().copied() {
                        current.push(first);
                    }
                }
                _ => {}
            }
        }
        flush(&mut current, &mut strokes);
        let mut strokes = merge_overlaps(strokes);
        for s in &mut strokes {
            for p in &mut s.points {
                *p = (p.0.clamp(0.0, WIDTH), p.1.clamp(0.0, HEIGHT));
            }
        }
        if !strokes.is_empty() {
            self.add_strokes(strokes);
        }
    }

    /// Several strokes as one undo step (a fixed text).
    fn add_strokes(self: &Rc<Self>, strokes: Vec<Stroke>) {
        let page = self.state.borrow().page;
        self.state.borrow_mut().pending.extend(strokes.iter().cloned());
        self.remember(Step { page, strokes: strokes.clone(), ids: Vec::new(), live: true });
        self.area.queue_draw();
        let (peer, gid) = (self.peer.clone(), self.group_id.clone());
        let sent = strokes.clone();
        let me = self.clone();
        run_in_background(
            move || {
                let mut ids = Vec::new();
                for s in &sent {
                    match core::whiteboard_add_stroke(&peer, &gid, page, s.shade, s.width, &point_bytes(s)) {
                        Ok(id) => ids.extend(id),
                        Err(e) => {
                            let _ = core::whiteboard_erase(&peer, &gid, &ids);
                            return Err(e);
                        }
                    }
                }
                Ok(ids)
            },
            move |result: Result<Vec<u8>, String>| {
                {
                    let mut st = me.state.borrow_mut();
                    st.pending.retain(|p| !strokes.iter().any(|s| s.points == p.points));
                    let at = st.undo.iter().rposition(|s| {
                        s.ids.is_empty() && s.live && s.page == page && s.strokes.len() == strokes.len()
                            && s.strokes[0].points == strokes[0].points
                    });
                    match (&result, at) {
                        (Ok(ids), Some(at)) => st.undo[at].ids = ids.clone(),
                        (Err(_), Some(at)) => { st.undo.remove(at); }
                        _ => {}
                    }
                }
                if let Err(error) = &result {
                    me.app.toast(&tf!("Could not draw: {}", error));
                }
                me.style_history();
                me.load_page();
            },
        );
        self.schedule_ticks();
    }

    fn touch(self: &Rc<Self>, vx: f64, vy: f64) {
        let p = self.view_to_board(vx, vy);
        let p = (p.0.clamp(0.0, WIDTH), p.1.clamp(0.0, HEIGHT));
        let erasing = self.state.borrow().erasing;
        if erasing {
            self.erase_at(p);
            return;
        }
        {
            let mut st = self.state.borrow_mut();
            if let Some(last) = st.current.last() {
                if ((p.0 - last.0).powi(2) + (p.1 - last.1).powi(2)).sqrt() < MIN_STEP {
                    return;
                }
            }
            st.current.push(p);
        }
        self.area.queue_draw();
    }

    fn finish_stroke(self: &Rc<Self>) {
        let stroke = {
            let mut st = self.state.borrow_mut();
            if st.erasing || st.current.is_empty() {
                st.current.clear();
                return;
            }
            let s = Stroke {
                id: Vec::new(),
                shade: st.shade,
                author: st.me as u8,
                width: st.pen_width,
                points: std::mem::take(&mut st.current),
            };
            st.pending.push(s.clone());
            s
        };
        self.add_stroke(stroke);
        self.area.queue_draw();
    }

    fn remember(&self, step: Step) {
        {
            let mut st = self.state.borrow_mut();
            st.undo.push_back(step);
            if st.undo.len() > MAX_UNDO {
                st.undo.pop_front();
            }
            st.redo.clear();
        }
        self.style_history();
    }

    fn add_stroke(self: &Rc<Self>, stroke: Stroke) {
        let page = self.state.borrow().page;
        // The step is stored with empty ids and filled in when the core answers.
        self.remember(Step {
            page,
            strokes: vec![stroke.clone()],
            ids: Vec::new(),
            live: true,
        });
        let (peer, gid) = (self.peer.clone(), self.group_id.clone());
        let bytes = point_bytes(&stroke);
        let (shade, width) = (stroke.shade, stroke.width);
        let me = self.clone();
        run_in_background(
            move || core::whiteboard_add_stroke(&peer, &gid, page, shade, width, &bytes),
            move |result| {
                let mut reload = false;
                {
                    let mut st = me.state.borrow_mut();
                    if let Some(at) = st.pending.iter().position(|p| p.points == stroke.points) {
                        st.pending.remove(at);
                    }
                    match &result {
                        Ok(ids) => {
                            // erased while the add was still in flight?
                            // Do not resurrect it — record the id in the
                            // erase step and send the erase now.
                            let erased = st.erased_pending.iter().any(|(entry_page, p)| {
                                *entry_page == page && p.points == stroke.points
                            });
                            if erased {
                                st.erased_pending.retain(|(entry_page, p)| {
                                    !(*entry_page == page && p.points == stroke.points)
                                });
                                if !ids.is_empty() {
                                    if let Some(step) = st.undo.iter_mut().rev().find(|s| {
                                        !s.live
                                            && s.ids.is_empty()
                                            && s.page == page
                                            && s.strokes
                                                .iter()
                                                .any(|added| added.points == stroke.points)
                                    }) {
                                        step.ids = ids.clone();
                                    }
                                    let (peer, gid) = (me.peer.clone(), me.group_id.clone());
                                    let ids = ids.clone();
                                    std::thread::spawn(move || {
                                        let _ = core::whiteboard_erase(&peer, &gid, &ids);
                                    });
                                }
                            } else if let Some(step) = st.undo.iter_mut().rev().find(|s| {
                                s.ids.is_empty()
                                    && s.live
                                    && s.page == page
                                    && s.strokes.iter().any(|a| a.points == stroke.points)
                            }) {
                                step.ids = ids.clone();
                            }
                            if !erased && st.page == page {
                                if ids.len() == 8 {
                                    // The call returned the new id: keep the stroke instead of
                                    // fetching a snapshot that could bring back a stroke erased
                                    // in the meantime.
                                    let mut kept = stroke.clone();
                                    kept.id = ids.clone();
                                    st.strokes.push(kept);
                                } else {
                                    reload = true;
                                }
                            }
                        }
                        Err(_) => {
                            // This add's own step only: other adds may be in flight.
                            if let Some(at) = st.undo.iter().rposition(|s| {
                                s.ids.is_empty()
                                    && s.live
                                    && s.page == page
                                    && s.strokes.iter().any(|a| a.points == stroke.points)
                            }) {
                                st.undo.remove(at);
                            }
                        }
                    }
                }
                if let Err(error) = &result {
                    me.app.toast(&tf!("Could not draw: {}", error));
                    me.style_history();
                }
                if reload {
                    me.load_page();
                }
                me.area.queue_draw();
            },
        );
        self.schedule_ticks();
    }

    fn erase_at(self: &Rc<Self>, p: (f64, f64)) {
        let (hit, pending_hit): (Vec<Stroke>, Vec<Stroke>) = {
            let mut st = self.state.borrow_mut();
            // pending strokes are drawn too, so "nothing under the
            // eraser" (the common mouse-move) means neither list has a hit.
            if !st
                .strokes
                .iter()
                .chain(st.pending.iter())
                .any(|s| near(s, p))
            {
                return;
            }
            let (hit, keep): (Vec<Stroke>, Vec<Stroke>) =
                st.strokes.drain(..).partition(|s| near(s, p));
            st.strokes = keep;
            // a pending stroke has no id yet (the add is still in
            // flight), so it cannot be erased by id now. Remember it and
            // finish the erase the moment the add is acked (`add_stroke`),
            // which also keeps the view from drawing the ack tombstone.
            let (pending_hit, keep): (Vec<Stroke>, Vec<Stroke>) =
                st.pending.drain(..).partition(|s| near(s, p));
            st.pending = keep;
            let this_page = st.page;
            for stroke in pending_hit.iter() {
                st.erased_pending.push((this_page, stroke.clone()));
            }
            (hit, pending_hit)
        };
        if hit.is_empty() && pending_hit.is_empty() {
            return;
        }
        let ids: Vec<u8> = hit.iter().flat_map(|s| s.id.clone()).collect();
        let page = self.state.borrow().page;
        // One step covers both kinds: flipping it restores every erased
        // stroke (a pending one goes back as a re-added copy with fresh ids,
        // like any erased stroke) — see `flip`.
        let mut all = hit;
        all.extend(pending_hit);
        self.remember(Step {
            page,
            strokes: all,
            ids: ids.clone(),
            live: false,
        });
        // Live hits have ids to erase now; a pending-only erase catches up in
        // `add_stroke`'s ack. Sending an empty id list would be a
        // pointless core round trip.
        if !ids.is_empty() {
            let (peer, gid) = (self.peer.clone(), self.group_id.clone());
            std::thread::spawn(move || {
                let _ = core::whiteboard_erase(&peer, &gid, &ids);
            });
        }
        self.area.queue_draw();
        self.schedule_ticks();
    }

    /// Undo (`undo` = true) or redo: flips the newest step. An erased stroke
    /// cannot come back under its old id (every device remembers the erase),
    /// so it is drawn again as a new stroke — in my colour.
    fn flip(self: &Rc<Self>, undo: bool) {
        // A stroke whose add has not been answered has no id to erase yet:
        // undoing it now would send an empty erase and the stroke would come
        // back when the add returns. It can be undone a moment later.
        {
            let st = self.state.borrow();
            let back = if undo { st.undo.back() } else { st.redo.back() };
            if back.is_some_and(|step| step.live && step.ids.is_empty()) {
                return;
            }
        }
        let copy = {
            let mut st = self.state.borrow_mut();
            let popped = if undo {
                st.undo.pop_back()
            } else {
                st.redo.pop_back()
            };
            popped.map(|s| {
                let copy = Step {
                    page: s.page,
                    strokes: s.strokes.clone(),
                    ids: s.ids.clone(),
                    live: s.live,
                };
                if undo {
                    st.redo.push_back(s)
                } else {
                    st.undo.push_back(s)
                };
                copy
            })
        };
        self.style_history();
        let Some(Step {
            page,
            strokes,
            ids,
            live,
        }) = copy
        else {
            return;
        };
        let (peer, gid) = (self.peer.clone(), self.group_id.clone());
        let me = self.clone();
        // A restored step that re-adds strokes: its ack (below) cancels any
        // erase still pending for the same shapes. Otherwise the un-acked
        // add's callback would "finish" that erase and wipe the stroke the
        // user just restored.
        let restored_points = if live {
            Vec::new()
        } else {
            strokes.iter().map(|s| s.points.clone()).collect::<Vec<_>>()
        };
        // The step is identified by its ids: an undo/redo/draw that interleaved
        // with this request may have changed what sits at the back.
        let expect_ids = ids.clone();
        run_in_background(
            move || {
                if live {
                    let _ = core::whiteboard_erase(&peer, &gid, &ids);
                    Vec::new()
                } else {
                    strokes
                        .iter()
                        .flat_map(|s| {
                            core::whiteboard_add_stroke(
                                &peer,
                                &gid,
                                page,
                                s.shade,
                                s.width,
                                &point_bytes(s),
                            )
                            .unwrap_or_default()
                        })
                        .collect::<Vec<u8>>()
                }
            },
            move |new_ids| {
                {
                    let mut st = me.state.borrow_mut();
                    // the restore went out, so the erase remembered
                    // for those shapes must not fire on the ack.
                    if !restored_points.is_empty() {
                        st.erased_pending
                            .retain(|(_, p)| !restored_points.iter().any(|pts| *pts == p.points));
                    }
                    // The step now sits at the back of the opposite stack.
                    let other = if undo {
                        st.redo.back_mut()
                    } else {
                        st.undo.back_mut()
                    };
                    if let Some(s) = other.filter(|s| s.ids == expect_ids) {
                        if !live {
                            s.ids = new_ids;
                        }
                        s.live = !live;
                    }
                }
                if me.state.borrow().page == page {
                    me.load_page();
                } else {
                    me.go_to_page(page as i32);
                }
            },
        );
        self.schedule_ticks();
    }

    fn schedule_ticks(self: &Rc<Self>) {
        let generation = self.ticks.get() + 1;
        self.ticks.set(generation);
        for ms in [TICK_OPS_MS, TICK_DIGEST_MS] {
            let weak: Weak<Inner> = Rc::downgrade(self);
            glib::timeout_add_local_once(Duration::from_millis(ms), move || {
                if let Some(me) = weak.upgrade() {
                    // A newer request restarted the timers; its own pair will do.
                    if me.ticks.get() == generation {
                        std::thread::spawn(core::whiteboard_tick);
                    }
                }
            });
        }
    }

    fn go_to_page(self: &Rc<Self>, target: i32) {
        if target < 0 || target as u32 >= MAX_PAGES {
            return;
        }
        self.fix_text();
        {
            let mut st = self.state.borrow_mut();
            st.page = target as u8;
            st.page_count = st.page_count.max(target as u32 + 1);
            st.pending.clear();
            st.strokes.clear();
        }
        self.update_page_label();
        self.area.queue_draw();
        self.load_page();
    }

    fn load_page(self: &Rc<Self>) {
        let shown = self.state.borrow().page;
        let (peer, gid) = (self.peer.clone(), self.group_id.clone());
        let me = self.clone();
        run_in_background(
            move || {
                let blob = core::whiteboard_page(&peer, &gid, shown);
                core::whiteboard_mark_read(&peer, &gid, shown);
                parse_page(&blob)
            },
            move |strokes| {
                {
                    let mut st = me.state.borrow_mut();
                    if st.page != shown {
                        return;
                    }
                    st.strokes = strokes;
                    st.unread &= !(1u32 << shown);
                }
                me.update_unread();
                me.update_page_label();
                me.area.queue_draw();
            },
        );
    }

    fn refresh_info(self: &Rc<Self>) {
        let (peer, gid) = (self.peer.clone(), self.group_id.clone());
        let me = self.clone();
        run_in_background(
            move || core::whiteboard_info(&peer, &gid),
            move |info| {
                let Ok(info) = info else { return };
                {
                    let mut st = me.state.borrow_mut();
                    // see `handle_event` — the core can report pages
                    // past the UI cap; the pager stays inside it.
                    st.page_count = st
                        .page_count
                        .max(info.pages.min(MAX_PAGES))
                        .max(st.page as u32 + 1);
                    st.me = info.me.unwrap_or(0);
                    st.names = info.participants.iter().map(|p| p.name.clone()).collect();
                    st.unread = info.unread;
                }
                me.update_unread();
                me.update_page_label();
                me.style_tools();
                me.area.queue_draw();
            },
        );
    }

    // ---------------------------------------------------------------- chrome

    fn update_unread(&self) {
        let unseen = self.state.borrow().unread != 0;
        self.toggle.set_tooltip_text(Some(if unseen {
            t("Whiteboard — new drawing")
        } else {
            t("Whiteboard")
        }));
        if unseen {
            self.toggle.add_css_class("accent");
            self.toggle.add_css_class("wb-blink");
        } else {
            self.toggle.remove_css_class("accent");
            self.toggle.remove_css_class("wb-blink");
        }
    }

    fn update_page_label(&self) {
        let st = self.state.borrow();
        let elsewhere = st.unread & !(1u32 << st.page) != 0;
        let before = (1u32 << st.page) - 1;
        let blink = |button: &gtk::Button, on: bool| {
            if on {
                button.add_css_class("wb-blink");
            } else {
                button.remove_css_class("wb-blink");
            }
        };
        blink(&self.prev_page, st.unread & before != 0);
        blink(
            &self.next_page,
            st.unread & !before & !(1u32 << st.page) != 0,
        );
        self.page_label.set_text(&format!(
            "{}/{}{}",
            st.page as u32 + 1,
            st.page_count,
            if elsewhere { " •" } else { "" }
        ));
    }

    fn style_history(&self) {
        let st = self.state.borrow();
        self.undo_button.set_sensitive(!st.undo.is_empty());
        self.redo_button.set_sensitive(!st.redo.is_empty());
    }

    /// Legend + swatch colours: who draws in which colour.
    fn style_tools(&self) {
        let st = self.state.borrow();
        let participants = st.names.len().max(2);
        let mut markup = String::new();
        for (index, name) in st.names.iter().enumerate() {
            for shade in 0..3 {
                markup.push_str(&format!(
                    "<span foreground=\"{}\">●</span>",
                    css_hex(color_of(index, participants, shade))
                ));
            }
            markup.push_str(&format!(" {}   ", glib::markup_escape_text(name)));
        }
        self.legend.set_markup(&markup);
        for (shade, swatch) in self.swatches.iter().enumerate() {
            if let Some(label) = swatch.child().and_downcast::<gtk::Label>() {
                label.set_markup(&format!(
                    "<span foreground=\"{}\">⬤</span>",
                    css_hex(color_of(st.me, participants, shade as u8))
                ));
            }
        }
    }

    fn export_pdf(self: &Rc<Self>, anchor: &gtk::Button) {
        let (strokes, participants, page) = {
            let st = self.state.borrow();
            (st.strokes.clone(), st.names.len().max(2), st.page)
        };
        let dialog = gtk::FileDialog::builder()
            .modal(false)
            .title(t("Save whiteboard page"))
            .initial_name(format!("whiteboard-{}.pdf", page as u32 + 1))
            .build();
        let window = anchor.root().and_downcast::<gtk::Window>();
        let me = self.clone();
        dialog.save(
            window.as_ref(),
            gtk::gio::Cancellable::NONE,
            move |result| {
                let Ok(file) = result else { return };
                let Some(path) = file.path() else { return };
                let me = me.clone();
                let result_path = path.clone();
                run_in_background(
                    move || {
                        // Painting and writing a whole page is real IO/CPU: never
                        // on the GTK thread.
                        (|| -> bool {
                            // A whiteboard page is private conversation content: the file
                            // is created owner-only before Cairo opens it, and an existing
                            // one is clamped. Best effort: FAT/exFAT cannot do chmod.
                            let _ = crate::util::owner_only(
                                std::fs::OpenOptions::new()
                                    .write(true)
                                    .create(true)
                                    .truncate(true),
                            )
                            .open(&path);
                            let _ = crate::util::set_mode(&path, 0o600);
                            let surface = match gtk::cairo::PdfSurface::new(WIDTH, HEIGHT, &path) {
                                Ok(surface) => surface,
                                Err(_) => return false,
                            };
                            let cr = match gtk::cairo::Context::new(&surface) {
                                Ok(cr) => cr,
                                Err(_) => return false,
                            };
                            cr.set_source_rgb(0.0, 0.0, 0.0);
                            if cr.paint().is_err() {
                                return false;
                            }
                            let refs: Vec<&Stroke> = strokes.iter().collect();
                            paint_strokes(&cr, &refs, participants);
                            surface.finish();
                            true
                        })()
                    },
                    move |ok| {
                        if !ok {
                            let _ = std::fs::remove_file(&result_path);
                        }
                        me.app.toast(if ok {
                            t("Page saved as PDF")
                        } else {
                            t("Could not save the PDF")
                        });
                    },
                );
            },
        );
    }
}

fn layout_scale(me: &Inner) -> (f64, f64, f64) {
    layout(me.area.width() as f64, me.area.height() as f64)
}

/// Removes the outline parts that lie inside the text's fill, so overlapping
/// glyph pieces (the bars of a "t") read as one outline. A point is inside
/// when the fill (nonzero rule over every closed contour) covers both of its
/// sides; the hole of an "o" has fill on one side only and stays.
fn merge_overlaps(contours: Vec<Stroke>) -> Vec<Stroke> {
    const STEP: f64 = 2.0;
    const EPS: f64 = 0.6;
    // Dense points: a long straight edge must be cut where another piece crosses it.
    let dense: Vec<Vec<(f64, f64)>> = contours
        .iter()
        .map(|c| {
            let mut out = Vec::new();
            for w in c.points.windows(2) {
                let (a, b) = (w[0], w[1]);
                let n = ((b.0 - a.0).hypot(b.1 - a.1) / STEP).ceil().max(1.0) as usize;
                for k in 0..n {
                    let t = k as f64 / n as f64;
                    out.push((a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t));
                }
            }
            if let Some(last) = c.points.last() {
                out.push(*last);
            }
            out
        })
        .collect();
    let winding = |p: (f64, f64)| -> i32 {
        let mut w = 0;
        for c in &dense {
            for i in 0..c.len() {
                let (a, b) = (c[i], c[(i + 1) % c.len()]);
                if a.1 <= p.1 {
                    if b.1 > p.1 && (b.0 - a.0) * (p.1 - a.1) - (p.0 - a.0) * (b.1 - a.1) > 0.0 {
                        w += 1;
                    }
                } else if b.1 <= p.1 && (b.0 - a.0) * (p.1 - a.1) - (p.0 - a.0) * (b.1 - a.1) < 0.0 {
                    w -= 1;
                }
            }
        }
        w
    };
    let mut out = Vec::new();
    for (c, pts) in contours.iter().zip(&dense) {
        let mut run: Vec<(f64, f64)> = Vec::new();
        for i in 0..pts.len() {
            let prev = pts[if i == 0 { pts.len() - 1 } else { i - 1 }];
            let next = pts[(i + 1) % pts.len()];
            let (dx, dy) = (next.0 - prev.0, next.1 - prev.1);
            let len = dx.hypot(dy);
            let inside = len > 0.0 && {
                let (nx, ny) = (-dy / len * EPS, dx / len * EPS);
                winding((pts[i].0 + nx, pts[i].1 + ny)) != 0 && winding((pts[i].0 - nx, pts[i].1 - ny)) != 0
            };
            if inside {
                if run.len() > 1 {
                    out.push(Stroke { points: std::mem::take(&mut run), ..c.clone() });
                }
                run.clear();
            } else {
                run.push(pts[i]);
            }
        }
        if run.len() > 1 {
            out.push(Stroke { points: run, ..c.clone() });
        }
    }
    out
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    fn square(x: f64, y: f64, s: f64) -> Stroke {
        Stroke { id: Vec::new(), shade: 0, author: 0, width: 1,
            points: vec![(x, y), (x + s, y), (x + s, y + s), (x, y + s), (x, y)] }
    }

    #[test]
    fn overlap_inner_edges_go_hole_stays() {
        // Two overlapping squares: no kept point may lie strictly inside the other square.
        let out = merge_overlaps(vec![square(0.0, 0.0, 40.0), square(20.0, 20.0, 40.0)]);
        assert!(!out.is_empty());
        for s in &out {
            for p in &s.points {
                let in_a = p.0 > 1.0 && p.0 < 39.0 && p.1 > 1.0 && p.1 < 39.0;
                let in_b = p.0 > 21.0 && p.0 < 59.0 && p.1 > 21.0 && p.1 < 59.0;
                assert!(!(in_a && in_b) && !(in_a && p.0 > 21.0 && p.1 > 21.0 || in_b && p.0 < 39.0 && p.1 < 39.0));
            }
        }
        // A ring (outer + reversed inner): both outlines stay.
        let mut hole = square(10.0, 10.0, 20.0);
        hole.points.reverse();
        let ring = merge_overlaps(vec![square(0.0, 0.0, 40.0), hole]);
        let n: usize = ring.iter().map(|s| s.points.len()).sum();
        assert!(n > 100, "ring lost points: {n}");
    }
}
