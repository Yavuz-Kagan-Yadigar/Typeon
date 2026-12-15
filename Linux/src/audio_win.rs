//! Voice-message recording on Windows: same API as `audio.rs`, but GStreamer
//! (already shipped for calls) instead of ffmpeg, which has no usable default
//! microphone input on Windows.
//!
//! Output is the same Opus-in-Ogg as on Linux. Stopping sends EOS and waits
//! for it to reach the sink, so oggmux writes its final page — the Windows
//! equivalent of ffmpeg's `q`.

use crate::i18n::t;
use gstreamer as gst;
use gstreamer::prelude::*;
use std::path::PathBuf;

/// A capture in progress.
pub struct Recording {
    pipeline: gst::Pipeline,
    path: PathBuf,
    started_at: u64,
}

const ELEMENTS: [&str; 6] = [
    "wasapi2src",
    "audioconvert",
    "audioresample",
    "opusenc",
    "oggmux",
    "filesink",
];

/// A fresh recording path no other local process can predict or pre-plant:
/// pid + 64 random bits, created with `create_new` (the empty file is ours,
/// so the filesink below overwrites our own file, never a planted link).
/// Mirrors `audio::fresh_recording_path`; that helper is private to its
/// module, so it cannot be reused from here.
fn fresh_recording_path() -> Result<PathBuf, String> {
    use rand::{rngs::OsRng, RngCore};
    let dir = crate::data_directory().join("attachments/plain_cache");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for _ in 0..16 {
        let path = dir.join(format!(
            "voice-{}.{:016x}.ogg",
            std::process::id(),
            OsRng.next_u64()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(t("could not create a recording file").to_string())
}

/// Whether voice messages are possible at all on this machine.
pub fn is_available() -> bool {
    crate::call_media::local_sources_only();
    gst::init().is_ok()
        && ELEMENTS
            .iter()
            .all(|f| gst::ElementFactory::find(f).is_some())
}

impl Recording {
    /// Starts capturing to a temporary file.
    pub fn start() -> Result<Self, String> {
        crate::call_media::local_sources_only();
        gst::init().map_err(|e| format!("GStreamer: {e}"))?;
        let path = fresh_recording_path()?;
        // Built from elements, never a launch string: the output path goes
        // through the `location` property, so no path byte (quote, backslash)
        // can ever be parsed as pipeline syntax.
        let make = |name: &str| {
            gst::ElementFactory::make(name)
                .build()
                .map_err(|e| format!("{name}: {e}"))
        };
        let src = make("wasapi2src")?;
        let convert = make("audioconvert")?;
        let resample = make("audioresample")?;
        let capsfilter = make("capsfilter")?;
        // Mono 48 kHz speech at 24 kbit/s, like the Linux ffmpeg command.
        if capsfilter.find_property("caps").is_some() {
            let caps = gst::Caps::builder("audio/x-raw")
                .field("channels", 1)
                .field("rate", 48000)
                .build();
            capsfilter.set_property("caps", caps);
        }
        let opusenc = make("opusenc")?;
        if opusenc.find_property("bitrate").is_some() {
            opusenc.set_property("bitrate", 24000u32);
        }
        if opusenc.find_property("audio-type").is_some() {
            opusenc.set_property_from_str("audio-type", "voice");
        }
        let mux = make("oggmux")?;
        let sink = make("filesink")?;
        let location = path.to_string_lossy().into_owned();
        sink.set_property("location", location.as_str());
        let pipeline = gst::Pipeline::new();
        for element in [
            &src,
            &convert,
            &resample,
            &capsfilter,
            &opusenc,
            &mux,
            &sink,
        ] {
            pipeline.add(element).map_err(|e| e.to_string())?;
        }
        if src.link(&convert).is_err()
            || convert.link(&resample).is_err()
            || resample.link(&capsfilter).is_err()
            || capsfilter.link(&opusenc).is_err()
            || opusenc.link(&mux).is_err()
            || mux.link(&sink).is_err()
        {
            let _ = pipeline.set_state(gst::State::Null);
            return Err(t("recording failed — is a microphone connected?").to_string());
        }
        pipeline
            .set_state(gst::State::Playing)
            .map_err(|_| t("recording failed — is a microphone connected?").to_string())?;
        let started_at = crate::util::now_ms();
        // Hard cap: a recording nobody stops must not run forever (ffmpeg `-t 600`).
        let weak = pipeline.downgrade();
        std::thread::spawn(move || {
            for _ in 0..600 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if weak.upgrade().is_none() {
                    return;
                }
            }
            if let Some(p) = weak.upgrade() {
                p.send_event(gst::event::Eos::new());
            }
        });
        Ok(Self {
            pipeline,
            path,
            started_at,
        })
    }

    /// Milliseconds captured so far — drives the on-screen timer.
    pub fn elapsed_ms(&self) -> u64 {
        crate::util::now_ms().saturating_sub(self.started_at)
    }

    /// Finishes the recording and returns the finished file plus its duration.
    /// Blocking: waits for the Ogg trailer. Call it off the main thread.
    pub fn finish(self) -> Result<(PathBuf, u32), String> {
        let duration_ms = self.elapsed_ms().min(600_000) as u32;
        self.pipeline.send_event(gst::event::Eos::new());
        let mut error = None;
        if let Some(bus) = self.pipeline.bus() {
            match bus.timed_pop_filtered(
                gst::ClockTime::from_seconds(5),
                &[gst::MessageType::Eos, gst::MessageType::Error],
            ) {
                Some(msg) => {
                    if let gst::MessageView::Error(e) = msg.view() {
                        error = Some(e.error().to_string());
                    }
                }
                None => error = Some(t("recording did not finish").to_string()),
            }
        }
        let _ = self.pipeline.set_state(gst::State::Null);
        if let Some(error) = error {
            let _ = std::fs::remove_file(&self.path);
            return Err(error);
        }
        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if size == 0 {
            let _ = std::fs::remove_file(&self.path);
            return Err(t("nothing was recorded").to_string());
        }
        Ok((self.path.clone(), duration_ms))
    }

    /// Throws the recording away.
    /// Off the calling thread: stopping the WASAPI source can block, and the
    /// caller is usually the GTK thread.
    pub fn cancel(self) {
        std::thread::spawn(move || {
            let _ = self.pipeline.set_state(gst::State::Null);
            let _ = std::fs::remove_file(&self.path);
        });
    }
}
