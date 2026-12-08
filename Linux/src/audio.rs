//! Voice-message recording.
//!
//! GTK has no capture API, so this drives `ffmpeg`, which is present on
//! essentially every desktop and speaks to PipeWire through its PulseAudio
//! compatibility layer. The output is Opus in an Ogg container: small (a
//! minute of speech is tens of KB), and playable by Android's `MediaPlayer`,
//! which matters because the phone is the other end of every one of these.
//!
//! Stopping is done by writing `q` to ffmpeg's stdin rather than killing it.
//! A signal — or worse, SIGKILL — leaves the container without its trailer,
//! and a truncated Ogg is exactly the kind of file that plays back here and
//! fails on the phone. `q` makes ffmpeg finalise properly.

use crate::i18n::t;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// A capture in progress.
pub struct Recording {
    child: Child,
    /// ffmpeg's stderr, drained on its own thread so a full pipe cannot stall the recording.
    stderr: Option<std::thread::JoinHandle<String>>,
    path: PathBuf,
    started_at: u64,
}

/// Whether voice messages are possible at all on this machine. Probed once:
/// every chat view asks, on the GTK thread.
pub fn is_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        Command::new("ffmpeg")
            .arg("-version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    })
}

impl Recording {
    /// Starts capturing to a temporary file.
    pub fn start() -> Result<Self, String> {
        // Inside the 0700 data directory, not the shared `$TMPDIR`. The app
        // empties `plain_cache` at every start (main.rs), which also removes a
        // recording a crash left behind.
        let path = crate::data_directory()
            .join("attachments/plain_cache")
            .join(format!("voice-{}.ogg", crate::util::now_ms()));

        let mut command = Command::new("ffmpeg");
        // If this process dies without dropping the recording, ffmpeg gets
        // SIGTERM instead of keeping the microphone open.
        let parent = std::process::id() as i32;
        unsafe {
            use std::os::unix::process::CommandExt;
            command.pre_exec(move || {
                extern "C" {
                    fn prctl(option: i32, ...) -> i32;
                    fn getppid() -> i32;
                }
                const PR_SET_PDEATHSIG: i32 = 1;
                const SIGTERM: i32 = 15;
                if prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The parent died before the signal was armed: never start.
                if getppid() != parent {
                    return Err(std::io::Error::other("parent exited"));
                }
                Ok(())
            });
        }
        let mut child = command
            .args([
                "-hide_banner",
                "-loglevel", "error",
                // PipeWire answers on the Pulse socket; ALSA would grab the
                // device exclusively and fight whatever else is using it.
                "-f", "pulse",
                "-i", "default",
                // Hard cap: a recording nobody stops must not run forever.
                "-t", "600",
                // Mono at a voice bitrate: this is speech, not music, and the
                // file crosses a phone's data connection.
                "-ac", "1",
                "-c:a", "libopus",
                "-b:a", "24k",
                "-application", "voip",
                "-y",
            ])
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| tf!("could not start ffmpeg: {}", error))?;
        let stderr = child.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
                text
            })
        });

        Ok(Self {
            child,
            stderr,
            path,
            started_at: crate::util::now_ms(),
        })
    }

    /// Milliseconds captured so far — drives the on-screen timer.
    pub fn elapsed_ms(&self) -> u64 {
        crate::util::now_ms().saturating_sub(self.started_at)
    }

    /// Finishes the recording and returns the finished file plus its duration.
    ///
    /// Blocking: it waits for ffmpeg to write the Ogg trailer. Call it off the
    /// main thread.
    pub fn finish(mut self) -> Result<(PathBuf, u32), String> {
        // ffmpeg stops at `-t 600`; a later stop must not claim more.
        let duration_ms = self.elapsed_ms().min(600_000) as u32;

        if let Some(stdin) = self.child.stdin.as_mut() {
            // Ignore the error: if ffmpeg already exited the pipe is closed,
            // and `wait` below reports what actually happened.
            let _ = stdin.write_all(b"q\n");
            let _ = stdin.flush();
        }
        // Dropping stdin sends EOF, which also makes ffmpeg stop if the write
        // above did not land.
        drop(self.child.stdin.take());

        let status = self
            .child
            .wait()
            .map_err(|error| tf!("ffmpeg did not finish: {}", error))?;
        let stderr = self.stderr.take().and_then(|h| h.join().ok()).unwrap_or_default();

        if !status.success() {
            let detail = stderr.trim();
            let _ = std::fs::remove_file(&self.path);
            return Err(if detail.is_empty() {
                t("recording failed — is a microphone connected?").to_string()
            } else {
                detail.lines().last().unwrap_or(detail).to_string()
            });
        }

        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if size == 0 {
            let _ = std::fs::remove_file(&self.path);
            return Err(t("nothing was recorded").to_string());
        }

        Ok((self.path.clone(), duration_ms))
    }

    /// Throws the recording away.
    pub fn cancel(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}
