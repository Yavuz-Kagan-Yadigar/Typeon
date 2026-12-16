//! Voice-message playback on a GStreamer `playbin`: unlike `GtkMediaFile` it
//! can change the playback rate. `scaletempo` keeps the pitch when present.
//! Times are microseconds, like `GtkMediaStream`, so callers did not change.

use std::cell::Cell;

use gstreamer as gst;
use gst::prelude::*;

pub(super) struct VoiceMedia {
    playbin: gst::Element,
    _bus: gst::bus::BusWatchGuard,
    playing: Cell<bool>,
    rate: Cell<f64>,
    /// `rate` reached the pipeline: a seek before it prerolled is dropped.
    rate_applied: Cell<bool>,
    ended: std::rc::Rc<Cell<bool>>,
    failed: std::rc::Rc<Cell<bool>>,
}

impl VoiceMedia {
    pub(super) fn new(path: &str) -> Option<Self> {
        // Received media must not reach the network (see `local_sources_only`).
        crate::call_media::local_sources_only();
        gst::init().ok()?;
        let playbin = gst::ElementFactory::make("playbin").build().ok()?;
        let uri = gst::glib::filename_to_uri(path, None).ok()?;
        playbin.set_property("uri", uri.as_str());
        // No video window for an audio file that happens to carry a picture.
        playbin.set_property_from_str("flags", "audio");
        if let Ok(tempo) = gst::ElementFactory::make("scaletempo").build() {
            playbin.set_property("audio-filter", &tempo);
        }
        let ended = std::rc::Rc::new(Cell::new(false));
        let failed = std::rc::Rc::new(Cell::new(false));
        let bus = playbin.bus()?;
        let watch = {
            let (ended, failed) = (ended.clone(), failed.clone());
            bus.add_watch_local(move |_, message| {
                match message.view() {
                    gst::MessageView::Eos(_) => ended.set(true),
                    gst::MessageView::Error(error) => {
                        log::warn!("voice playback: {}", error.error());
                        failed.set(true);
                    }
                    _ => {}
                }
                gst::glib::ControlFlow::Continue
            })
            .ok()?
        };
        playbin.set_state(gst::State::Paused).ok()?;
        Some(Self {
            playbin,
            _bus: watch,
            playing: Cell::new(false),
            rate: Cell::new(1.0),
            rate_applied: Cell::new(true),
            ended,
            failed,
        })
    }

    pub(super) fn is_playing(&self) -> bool {
        self.playing.get()
    }

    pub(super) fn set_playing(&self, playing: bool) {
        if playing && self.ended.replace(false) {
            self.seek(0);
        }
        self.playing.set(playing);
        let _ = self.playbin.set_state(if playing {
            gst::State::Playing
        } else {
            gst::State::Paused
        });
    }

    pub(super) fn pause(&self) {
        self.set_playing(false);
    }

    /// End of stream reached since the last call: back to paused at 0.
    pub(super) fn take_ended(&self) -> bool {
        if self.ended.get() && self.playing.get() {
            self.playing.set(false);
            let _ = self.playbin.set_state(gst::State::Paused);
            return true;
        }
        false
    }

    pub(super) fn take_failed(&self) -> bool {
        self.failed.replace(false)
    }

    pub(super) fn timestamp(&self) -> i64 {
        if self.ended.get() {
            return self.duration();
        }
        self.playbin
            .query_position::<gst::ClockTime>()
            .map_or(0, |t| t.useconds() as i64)
    }

    pub(super) fn duration(&self) -> i64 {
        self.playbin
            .query_duration::<gst::ClockTime>()
            .map_or(0, |t| t.useconds() as i64)
    }

    pub(super) fn seek(&self, us: i64) {
        self.ended.set(false);
        self.seek_at(us, self.rate.get());
    }

    pub(super) fn set_rate(&self, rate: f64) {
        self.rate.set(rate);
        self.rate_applied.set(false);
        self.apply_rate();
    }

    /// From the player's timer too: applies a rate set before the file was ready.
    pub(super) fn apply_rate(&self) {
        if self.rate_applied.get() || self.duration() <= 0 {
            return;
        }
        self.rate_applied.set(true);
        self.seek_at(self.timestamp(), self.rate.get());
    }

    fn seek_at(&self, us: i64, rate: f64) {
        let position = gst::ClockTime::from_useconds(us.max(0) as u64);
        let _ = self.playbin.seek(
            rate,
            gst::SeekFlags::FLUSH | gst::SeekFlags::ACCURATE,
            gst::SeekType::Set,
            position,
            gst::SeekType::None,
            gst::ClockTime::NONE,
        );
    }

    pub(super) fn clear(&self) {
        self.playing.set(false);
        let _ = self.playbin.set_state(gst::State::Null);
    }
}

impl Drop for VoiceMedia {
    fn drop(&mut self) {
        let _ = self.playbin.set_state(gst::State::Null);
    }
}
