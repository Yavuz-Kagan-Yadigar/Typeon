//! Image editor for outgoing pictures — the desktop twin of Android's
//! `util/ImageEditor`: crop, rotate, pen, blur brush and eraser over an
//! ops list replayed onto a pixel buffer (undo pops the last op). The
//! edited result is written as a JPEG into the plaintext cache and handed
//! back to the send page, which scrubs and encrypts it like any pick.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use adw::prelude::*;
use gtk::gdk;
use gtk::gdk_pixbuf;
use gtk::glib;

use crate::i18n::t;
use crate::util;

/// Working image, capped like Android's reduced edit size.
const MAX_DIM: i32 = 2048;

#[derive(Clone)]
struct Img {
    w: i32,
    h: i32,
    /// RGBA8, non-premultiplied, row-major without padding.
    px: Vec<u8>,
}

impl Img {
    fn blank(w: i32, h: i32) -> Self {
        Self { w, h, px: vec![0; (w.max(0) * h.max(0) * 4) as usize] }
    }

    fn at(&self, x: i32, y: i32) -> [u8; 4] {
        let i = ((y * self.w + x) * 4) as usize;
        [self.px[i], self.px[i + 1], self.px[i + 2], self.px[i + 3]]
    }

    fn set(&mut self, x: i32, y: i32, c: [u8; 4]) {
        let i = ((y * self.w + x) * 4) as usize;
        self.px[i..i + 4].copy_from_slice(&c);
    }

    /// 90° clockwise (`turns` 1) or counter-clockwise (-1 = 3).
    fn rotate(&self, turns: i32) -> Img {
        let turns = turns.rem_euclid(4);
        if turns == 0 {
            return self.clone();
        }
        let mut out = Img::blank(self.h, self.w);
        for y in 0..self.h {
            for x in 0..self.w {
                let (dx, dy) = match turns {
                    1 => (self.h - 1 - y, x),
                    2 => (self.w - 1 - x, self.h - 1 - y),
                    _ => (y, self.w - 1 - x),
                };
                out.set(dx, dy, self.at(x, y));
            }
        }
        out
    }

    fn crop(&self, x0: i32, y0: i32, w: i32, h: i32) -> Img {
        let x0 = x0.clamp(0, self.w.saturating_sub(1).max(0));
        let y0 = y0.clamp(0, self.h.saturating_sub(1).max(0));
        let w = w.clamp(1, (self.w - x0).max(1));
        let h = h.clamp(1, (self.h - y0).max(1));
        let mut out = Img::blank(w, h);
        for y in 0..h {
            let src = (((y0 + y) * self.w + x0) * 4) as usize;
            let dst = (y * w * 4) as usize;
            out.px[dst..dst + (w * 4) as usize]
                .copy_from_slice(&self.px[src..src + (w * 4) as usize]);
        }
        out
    }

    /// One brush stamp: source-over colour, destination-out erase, or a
    /// disc-average blur (the caller blurs the stroke's box once instead).
    fn stamp(&mut self, cx: f64, cy: f64, radius: f64, color: [u8; 4], erase: bool) {
        let r = radius.max(0.5);
        let (x0, x1) = (((cx - r).floor() as i32).max(0), ((cx + r).ceil() as i32).min(self.w - 1));
        let (y0, y1) = (((cy - r).floor() as i32).max(0), ((cy + r).ceil() as i32).min(self.h - 1));
        for y in y0..=y1 {
            for x in x0..=x1 {
                let d2 = (x as f64 - cx).powi(2) + (y as f64 - cy).powi(2);
                if d2 > r * r {
                    continue;
                }
                // Soft edge over the outer fifth of the disc.
                let edge = (1.0 - d2.sqrt() / r).clamp(0.0, 1.0);
                let a = (edge * 5.0).min(1.0);
                let dst = self.at(x, y);
                if erase {
                    let keep = 1.0 - a;
                    self.set(x, y, [
                        (dst[0] as f64 * keep) as u8,
                        (dst[1] as f64 * keep) as u8,
                        (dst[2] as f64 * keep) as u8,
                        (dst[3] as f64 * keep) as u8,
                    ]);
                } else {
                    let inv = 1.0 - a;
                    self.set(x, y, [
                        (color[0] as f64 * a + dst[0] as f64 * inv) as u8,
                        (color[1] as f64 * a + dst[1] as f64 * inv) as u8,
                        (color[2] as f64 * a + dst[2] as f64 * inv) as u8,
                        255,
                    ]);
                }
            }
        }
    }

    /// Box blur (2 passes) of the rectangle, in place.
    fn blur_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, radius: i32) {
        let (x0, y0) = (x0.max(0), y0.max(0));
        let (x1, y1) = (x1.min(self.w - 1), y1.min(self.h - 1));
        if x1 <= x0 || y1 <= y0 || radius < 1 {
            return;
        }
        for _ in 0..2 {
            self.px = box_blur(&self.px, self.w, self.h, x0, y0, x1, y1, radius);
        }
    }
}

fn box_blur(px: &[u8], w: i32, h: i32, x0: i32, y0: i32, x1: i32, y1: i32, r: i32) -> Vec<u8> {
    let mut out = px.to_vec();
    // Horizontal pass.
    for y in y0..=y1 {
        for x in x0..=x1 {
            let mut acc = [0u32; 4];
            let mut n = 0u32;
            for xx in (x - r).max(x0)..=(x + r).min(x1) {
                let i = ((y * w + xx) * 4) as usize;
                for c in 0..4 {
                    acc[c] += px[i + c] as u32;
                }
                n += 1;
            }
            let i = ((y * w + x) * 4) as usize;
            for c in 0..4 {
                out[i + c] = (acc[c] / n.max(1)) as u8;
            }
        }
    }
    let src = out.clone();
    for y in y0..=y1 {
        for x in x0..=x1 {
            let mut acc = [0u32; 4];
            let mut n = 0u32;
            for yy in (y - r).max(y0)..=(y + r).min(y1) {
                let i = ((yy * w + x) * 4) as usize;
                for c in 0..4 {
                    acc[c] += src[i + c] as u32;
                }
                n += 1;
            }
            let i = ((y * w + x) * 4) as usize;
            for c in 0..4 {
                out[i + c] = (acc[c] / n.max(1)) as u8;
            }
        }
    }
    let _ = h;
    out
}

#[derive(Clone)]
enum Op {
    Rotate(i32),
    Crop(i32, i32, i32, i32),
    Stroke { points: Vec<(f64, f64)>, color: [u8; 4], width: f64, blur: bool, erase: bool },
}

fn apply(base: &Img, ops: &[Op]) -> Img {
    let mut img = base.clone();
    for op in ops {
        match op {
            Op::Rotate(turns) => img = img.rotate(*turns),
            Op::Crop(x, y, w, h) => img = img.crop(*x, *y, *w, *h),
            Op::Stroke { points, color, width, blur, erase } => {
                if *blur {
                    if let (Some(&(x0, y0)), Some(&(x1, y1))) = (points.first(), points.last()) {
                        let _ = (x0, y0, x1, y1);
                    }
                    let pad = (*width * 1.5) as i32 + 2;
                    let (mut bx0, mut by0) = (i32::MAX, i32::MAX);
                    let (mut bx1, mut by1) = (i32::MIN, i32::MIN);
                    for &(x, y) in points {
                        bx0 = bx0.min(x as i32 - pad);
                        by0 = by0.min(y as i32 - pad);
                        bx1 = bx1.max(x as i32 + pad);
                        by1 = by1.max(y as i32 + pad);
                    }
                    if !points.is_empty() {
                        let radius = ((*width / 2.0) as i32).clamp(2, 16);
                        img.blur_rect(bx0, by0, bx1, by1, radius);
                    }
                } else {
                    stamp_polyline(&mut img, points, *width / 2.0, *color, *erase);
                }
            }
        }
    }
    img
}

fn stamp_polyline(img: &mut Img, points: &[(f64, f64)], radius: f64, color: [u8; 4], erase: bool) {
    if points.is_empty() {
        return;
    }
    if points.len() == 1 {
        img.stamp(points[0].0, points[0].1, radius, color, erase);
        return;
    }
    let step = (radius / 2.0).max(1.0);
    for pair in points.windows(2) {
        let (ax, ay) = pair[0];
        let (bx, by) = pair[1];
        let dist = ((bx - ax).powi(2) + (by - ay).powi(2)).sqrt();
        let n = (dist / step).ceil().max(1.0) as i32;
        for i in 0..=n {
            let t = i as f64 / n as f64;
            img.stamp(ax + (bx - ax) * t, ay + (by - ay) * t, radius, color, erase);
        }
    }
}

fn load(path: &Path) -> Option<Img> {
    let pixbuf = gdk_pixbuf::Pixbuf::from_file(path).ok()?;
    let pixbuf = pixbuf.apply_embedded_orientation().unwrap_or(pixbuf);
    let (mut w, mut h) = (pixbuf.width(), pixbuf.height());
    let pixbuf = if w.max(h) > MAX_DIM {
        let scale = MAX_DIM as f64 / w.max(h) as f64;
        w = ((w as f64 * scale).round() as i32).max(1);
        h = ((h as f64 * scale).round() as i32).max(1);
        pixbuf.scale_simple(w, h, gdk_pixbuf::InterpType::Bilinear)?
    } else {
        pixbuf
    };
    let channels = pixbuf.n_channels();
    let rowstride = pixbuf.rowstride();
    let bytes = pixbuf.read_pixel_bytes();
    let pixels: &[u8] = &bytes;
    let mut px = vec![0u8; (w * h * 4) as usize];
    for y in 0..h as usize {
        for x in 0..w as usize {
            let src = y * rowstride as usize + x * channels as usize;
            let dst = (y * w as usize + x) * 4;
            px[dst] = pixels[src];
            px[dst + 1] = pixels[src + 1];
            px[dst + 2] = pixels[src + 2];
            px[dst + 3] = if channels >= 4 { pixels[src + 3] } else { 255 };
        }
    }
    Some(Img { w, h, px })
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    None,
    Pen,
    Blur,
    Erase,
    Crop,
}

struct Editor {
    base: Img,
    ops: RefCell<Vec<Op>>,
    current: RefCell<Img>,
    mode: Cell<Mode>,
    color: Cell<[u8; 4]>,
    width: Cell<f64>,
    picture: gtk::Picture,
    overlay: gtk::DrawingArea,
    preview: RefCell<Vec<(f64, f64)>>,
    drag_start: Cell<Option<(f64, f64)>>,
    window: adw::Window,
    tool_buttons: RefCell<Vec<(Mode, gtk::Button)>>,
    on_done: RefCell<Option<Box<dyn FnOnce(PathBuf)>>>,
}

impl Editor {
    /// Widget → image coordinates under `ContentFit::Contain` letterboxing.
    fn to_image(&self, x: f64, y: f64) -> Option<(f64, f64)> {
        let img = self.current.borrow();
        let (aw, ah) = (self.picture.width() as f64, self.picture.height() as f64);
        if aw <= 0.0 || ah <= 0.0 {
            return None;
        }
        let scale = (aw / img.w as f64).min(ah / img.h as f64);
        let ox = (aw - img.w as f64 * scale) / 2.0;
        let oy = (ah - img.h as f64 * scale) / 2.0;
        let (ix, iy) = ((x - ox) / scale, (y - oy) / scale);
        (ix >= 0.0 && iy >= 0.0 && ix < img.w as f64 && iy < img.h as f64).then_some((ix, iy))
    }

    fn to_widget(&self, ix: f64, iy: f64) -> (f64, f64) {
        let img = self.current.borrow();
        let (aw, ah) = (self.picture.width() as f64, self.picture.height() as f64);
        let scale = (aw / img.w.max(1) as f64).min(ah / img.h.max(1) as f64);
        let ox = (aw - img.w as f64 * scale) / 2.0;
        let oy = (ah - img.h as f64 * scale) / 2.0;
        (ox + ix * scale, oy + iy * scale)
    }

    fn refresh(&self) {
        let img = self.current.borrow();
        let bytes = glib::Bytes::from_owned(img.px.clone());
        let texture = gdk::MemoryTexture::new(
            img.w,
            img.h,
            gdk::MemoryFormat::R8g8b8a8,
            &bytes,
            (img.w * 4) as usize,
        );
        self.picture.set_paintable(Some(&texture));
        self.overlay.queue_draw();
    }

    fn recompute(&self) {
        let img = apply(&self.base, &self.ops.borrow());
        *self.current.borrow_mut() = img;
        self.refresh();
    }

    fn set_mode(&self, mode: Mode) {
        self.mode.set(mode);
        for (m, button) in self.tool_buttons.borrow().iter() {
            if *m == mode {
                button.add_css_class("suggested-action");
            } else {
                button.remove_css_class("suggested-action");
            }
        }
    }

    fn finish_stroke(&self) {
        let mode = self.mode.get();
        let points = std::mem::take(&mut *self.preview.borrow_mut());
        let start = self.drag_start.take();
        if points.is_empty() {
            self.overlay.queue_draw();
            return;
        }
        match mode {
            Mode::Pen | Mode::Blur | Mode::Erase => {
                self.ops.borrow_mut().push(Op::Stroke {
                    points,
                    color: self.color.get(),
                    width: self.width.get(),
                    blur: mode == Mode::Blur,
                    erase: mode == Mode::Erase,
                });
                self.recompute();
            }
            Mode::Crop => {
                if let Some((sx, sy)) = start {
                    let (ex, ey) = *points.last().unwrap();
                    let (x0, y0) = (sx.min(ex), sy.min(ey));
                    let (w, h) = ((sx - ex).abs(), (sy - ey).abs());
                    if w >= 8.0 && h >= 8.0 {
                        self.ops.borrow_mut().push(Op::Crop(
                            x0.round() as i32,
                            y0.round() as i32,
                            w.round() as i32,
                            h.round() as i32,
                        ));
                        self.recompute();
                    }
                }
                self.overlay.queue_draw();
            }
            Mode::None => {}
        }
    }
}

/// Opens the editor on `source`; `on_done` receives the saved JPEG path
/// (in the plaintext cache, like a paste) when the user saves.
pub fn open(
    parent: &adw::ApplicationWindow,
    source: &Path,
    on_done: impl FnOnce(PathBuf) + 'static,
) {
    let Some(base) = load(source) else {
        return;
    };
    let picture = gtk::Picture::builder()
        .content_fit(gtk::ContentFit::Contain)
        .hexpand(true)
        .vexpand(true)
        .build();
    let overlay = gtk::DrawingArea::builder().hexpand(true).vexpand(true).build();
    let stage = gtk::Overlay::new();
    stage.set_child(Some(&picture));
    stage.add_overlay(&overlay);

    let window = adw::Window::builder()
        .modal(true)
        .transient_for(parent)
        .title(t("Edit image"))
        .default_width(760)
        .default_height(640)
        .build();

    let editor = Rc::new(Editor {
        base: base.clone(),
        ops: RefCell::new(Vec::new()),
        current: RefCell::new(base),
        mode: Cell::new(Mode::None),
        color: Cell::new([0, 0, 0, 255]),
        width: Cell::new(6.0),
        picture,
        overlay: overlay.clone(),
        preview: RefCell::new(Vec::new()),
        drag_start: Cell::new(None),
        window: window.clone(),
        tool_buttons: RefCell::new(Vec::new()),
        on_done: RefCell::new(Some(Box::new(on_done))),
    });

    // Live preview (stroke polyline / crop rectangle) over the picture.
    {
        let weak = Rc::downgrade(&editor);
        overlay.set_draw_func(move |_, cr, _, _| {
            let Some(ed) = weak.upgrade() else { return };
            let points = ed.preview.borrow();
            if points.is_empty() {
                return;
            }
            if ed.mode.get() == Mode::Crop {
                if let Some((sx, sy)) = ed.drag_start.get() {
                    let (ex, ey) = *points.last().unwrap();
                    let (x0, y0) = ed.to_widget(sx.min(ex), sy.min(ey));
                    let (x1, y1) = ed.to_widget(sx.max(ex), sy.max(ey));
                    cr.set_source_rgba(1.0, 1.0, 1.0, 0.9);
                    cr.set_line_width(2.0);
                    cr.rectangle(x0, y0, x1 - x0, y1 - y0);
                    let _ = cr.stroke();
                }
            } else {
                let [r, g, b, _] = ed.color.get();
                if ed.mode.get() == Mode::Blur {
                    cr.set_source_rgba(0.6, 0.6, 0.6, 0.8);
                } else if ed.mode.get() == Mode::Erase {
                    cr.set_source_rgba(1.0, 1.0, 1.0, 0.8);
                } else {
                    cr.set_source_rgba(r as f64 / 255.0, g as f64 / 255.0, b as f64 / 255.0, 0.9);
                }
                cr.set_line_width(ed.width.get());
                cr.set_line_cap(cairo::LineCap::Round);
                cr.set_line_join(cairo::LineJoin::Round);
                for (i, &(ix, iy)) in points.iter().enumerate() {
                    let (wx, wy) = ed.to_widget(ix, iy);
                    if i == 0 {
                        cr.move_to(wx, wy);
                    } else {
                        cr.line_to(wx, wy);
                    }
                }
                if points.len() == 1 {
                    let (wx, wy) = ed.to_widget(points[0].0, points[0].1);
                    cr.line_to(wx, wy);
                }
                let _ = cr.stroke();
            }
        });
    }

    // Pointer drawing on the stage (coordinates are the picture's).
    {
        let gesture = gtk::GestureDrag::new();
        let weak = Rc::downgrade(&editor);
        gesture.connect_drag_begin(move |_, start_x, start_y| {
            let Some(ed) = weak.upgrade() else { return };
            if ed.mode.get() == Mode::None {
                return;
            }
            if let Some(point) = ed.to_image(start_x, start_y) {
                ed.drag_start.set(Some(point));
                ed.preview.borrow_mut().push(point);
                ed.overlay.queue_draw();
            }
        });
        let weak = Rc::downgrade(&editor);
        gesture.connect_drag_update(move |_, offset_x, offset_y| {
            let Some(ed) = weak.upgrade() else { return };
            if ed.drag_start.get().is_none() {
                return;
            }
            // Offsets are from the gesture start; re-derive the start in
            // widget coords from the preview's first point.
            let first = ed.preview.borrow().first().copied();
            let Some((fx, fy)) = first else { return };
            let (wx, wy) = ed.to_widget(fx, fy);
            if let Some(point) = ed.to_image(wx + offset_x, wy + offset_y) {
                let mut preview = ed.preview.borrow_mut();
                if preview.last().is_some_and(|last| (last.0 - point.0).abs() + (last.1 - point.1).abs() > 1.0) {
                    preview.push(point);
                }
                ed.overlay.queue_draw();
            }
        });
        let weak = Rc::downgrade(&editor);
        gesture.connect_drag_end(move |_, _, _| {
            if let Some(ed) = weak.upgrade() {
                ed.finish_stroke();
            }
        });
        stage.add_controller(gesture);
    }

    // Toolbar.
    let toolbar = gtk::Box::builder()
        .spacing(6)
        .margin_start(10)
        .margin_end(10)
        .margin_top(10)
        .margin_bottom(10)
        .build();
    let tool = |icon: &str, tip: &str, mode: Mode, ed: &Rc<Editor>| {
        let button = gtk::Button::builder()
            .icon_name(icon)
            .tooltip_text(tip)
            .build();
        button.add_css_class("flat");
        ed.tool_buttons.borrow_mut().push((mode, button.clone()));
        let weak = Rc::downgrade(ed);
        button.connect_clicked(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.set_mode(mode);
            }
        });
        button
    };
    toolbar.append(&tool("crop-symbolic", t("Crop"), Mode::Crop, &editor));
    // Rotate acts at once and does not select a drawing mode.
    for (icon, tip, turns) in [
        ("object-rotate-left-symbolic", t("Rotate left"), -1),
        ("object-rotate-right-symbolic", t("Rotate right"), 1),
    ] {
        let button = gtk::Button::builder()
            .icon_name(icon)
            .tooltip_text(tip)
            .build();
        button.add_css_class("flat");
        let weak = Rc::downgrade(&editor);
        button.connect_clicked(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.ops.borrow_mut().push(Op::Rotate(turns));
                ed.recompute();
            }
        });
        toolbar.append(&button);
    }
    toolbar.append(&tool("draw-pen-symbolic", t("Pen"), Mode::Pen, &editor));
    toolbar.append(&tool("blur-symbolic", t("Blur"), Mode::Blur, &editor));
    toolbar.append(&tool("edit-clear-symbolic", t("Eraser"), Mode::Erase, &editor));

    // Pen colours + width (active while Pen is selected).
    for (label, rgba) in [
        ("#000000", [0u8, 0, 0, 255]),
        ("#FFFFFF", [255, 255, 255, 255]),
        ("#FF3B30", [255, 59, 48, 255]),
        ("#FFC107", [255, 193, 7, 255]),
        ("#0A84FF", [10, 132, 255, 255]),
    ] {
        let swatch = gtk::Button::builder().tooltip_text(label).build();
        swatch.set_size_request(22, 22);
        let weak = Rc::downgrade(&editor);
        swatch.connect_clicked(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.color.set(rgba);
                ed.set_mode(Mode::Pen);
            }
        });
        // Inline background via a child label swatch is theme-proof enough:
        // set the colour as the button's label colour through CSS class-less
        // markup is not available; use a coloured dot label instead.
        let dot = gtk::Label::new(Some("⬤"));
        let (r, g, b) = (rgba[0], rgba[1], rgba[2]);
        dot.set_markup(&format!("<span foreground=\"#{r:02X}{g:02X}{b:02X}\">⬤</span>"));
        swatch.set_child(Some(&dot));
        toolbar.append(&swatch);
    }
    let width_scale = gtk::Scale::with_range(gtk::Orientation::Horizontal, 2.0, 28.0, 1.0);
    width_scale.set_value(6.0);
    width_scale.set_size_request(110, -1);
    width_scale.set_valign(gtk::Align::Center);
    width_scale.set_tooltip_text(Some(t("Pen")));
    {
        let weak = Rc::downgrade(&editor);
        width_scale.connect_value_changed(move |scale| {
            if let Some(ed) = weak.upgrade() {
                ed.width.set(scale.value());
            }
        });
    }
    toolbar.append(&width_scale);

    let spacer = gtk::Box::builder().hexpand(true).build();
    toolbar.append(&spacer);
    let undo = gtk::Button::builder()
        .icon_name("edit-undo-symbolic")
        .tooltip_text(t("Undo"))
        .build();
    undo.add_css_class("flat");
    {
        let weak = Rc::downgrade(&editor);
        undo.connect_clicked(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.ops.borrow_mut().pop();
                ed.recompute();
            }
        });
    }
    toolbar.append(&undo);
    let cancel = gtk::Button::builder().label(t("Cancel")).build();
    cancel.add_css_class("flat");
    {
        let weak = Rc::downgrade(&editor);
        cancel.connect_clicked(move |_| {
            if let Some(ed) = weak.upgrade() {
                ed.window.close();
            }
        });
    }
    toolbar.append(&cancel);
    let save = gtk::Button::builder().label(t("Save")).build();
    save.add_css_class("suggested-action");
    {
        let weak = Rc::downgrade(&editor);
        save.connect_clicked(move |_| {
            let Some(ed) = weak.upgrade() else { return };
            let img = ed.current.borrow().clone();
            let on_done = ed.on_done.borrow_mut().take();
            ed.window.close();
            crate::app::run_in_background(
                move || save_jpeg(&img),
                move |saved| {
                    if let (Some(path), Some(done)) = (saved, on_done) {
                        done(path);
                    }
                },
            );
        });
    }
    toolbar.append(&save);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .build();
    content.append(&toolbar);
    content.append(&stage);
    window.set_content(Some(&content));

    editor.recompute();
    window.present();
}

fn save_jpeg(img: &Img) -> Option<PathBuf> {
    let bytes = glib::Bytes::from_owned(img.px.clone());
    let pixbuf = gdk_pixbuf::Pixbuf::from_bytes(
        &bytes,
        gdk_pixbuf::Colorspace::Rgb,
        true,
        8,
        img.w,
        img.h,
        img.w * 4,
    );
    let quality = "90".to_string();
    let jpeg = pixbuf
        .save_to_bufferv("jpeg", &[("quality", quality.as_str())])
        .ok()?;
    let dir = crate::data_directory().join("attachments/plain_cache");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!("edit-{}.jpg", util::now_ms()));
    std::fs::write(&path, &jpeg).ok()?;
    Some(path)
}
