//! Self-update for the Flatpak and Windows builds. The core checks GitHub releases every 3 hours over Tor and
//! downloads the verified asset (see `p2p_messenger::update`); this side installs it and restarts Typeon.
//!
//! - Flatpak: off (see `supported`); the sandbox has no host access to install a bundle.
//! - Windows: a hidden PowerShell waits for this process to exit, unpacks the zip over the install
//!   directory and starts Typeon again in the tray.
//!
//! Not installed during a call; the download waits for the next hourly tick.

use crate::i18n::t;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gtk::glib;
use gtk::prelude::*;

use crate::app::{self, App};

#[cfg(windows)]
const ASSET: &str = "typeon-windows-{v}.zip";
#[cfg(not(windows))]
const ASSET: &str = "typeon-linux-{v}.flatpak";

pub fn dir() -> PathBuf {
    glib::user_data_dir().join("typeon").join("update")
}

thread_local! {
    /// A verified download that waits for the call to end or for the user.
    static PENDING: RefCell<Option<(String, PathBuf)>> = const { RefCell::new(None) };
    /// The "Restart to update" toast is on screen.
    static ASKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Marker left by a failed Windows install, so that version is not retried on every check.
fn failed_marker(version: &str) -> PathBuf {
    // `version` also arrives as the first token of the core's status file:
    // never let it become a path. Anything that is not a strict version
    // maps to a single inert name.
    if valid_version(version) {
        dir().join(format!("failed-{version}"))
    } else {
        dir().join("failed-invalid")
    }
}

/// Strict semver-ish version: optional `v`, dotted numeric core, optional
/// `-prerelease` and `+build`, dot-separated alphanumeric segments only.
fn parse_version(version: &str) -> Option<(Vec<u64>, Option<String>)> {
    let version = version.strip_prefix('v').unwrap_or(version);
    if version.is_empty() || version.len() > 64 {
        return None;
    }
    let has_build = version.contains('+');
    let (without_build, build) = version.split_once('+').unwrap_or((version, ""));
    if build.contains('+') || (has_build && build.is_empty()) {
        return None;
    }
    let version = without_build;
    let segments_ok = |s: &str| {
        !s.is_empty()
            && s.split('.').all(|seg| {
                !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    let (core, prerelease) = version.split_once('-').unwrap_or((version, ""));
    // A second '-' belongs to the prerelease (segments may contain '-'), so
    // only the first split matters.
    let mut numbers = Vec::new();
    for part in core.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        numbers.push(part.parse::<u64>().ok()?);
    }
    if numbers.is_empty() || numbers.len() > 4 {
        return None;
    }
    if version.contains('-') && !segments_ok(prerelease) {
        return None;
    }
    if has_build && !segments_ok(build) {
        return None;
    }
    Some((
        numbers,
        version.contains('-').then(|| prerelease.to_string()),
    ))
}

fn valid_version(version: &str) -> bool {
    parse_version(version).is_some()
}

/// Semver-ish ordering: numeric core, release beats prerelease, prerelease
/// segments compared numerically where both are numeric.
fn cmp_version(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    let (a_core, a_pre) = parse_version(a)?;
    let (b_core, b_pre) = parse_version(b)?;
    let len = a_core.len().max(b_core.len()).max(3);
    for i in 0..len {
        let ord = a_core
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&b_core.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return Some(ord);
        }
    }
    match (&a_pre, &b_pre) {
        (None, None) => Some(Ordering::Equal),
        (None, Some(_)) => Some(Ordering::Greater),
        (Some(_), None) => Some(Ordering::Less),
        (Some(x), Some(y)) => {
            let mut xs = x.split('.');
            let mut ys = y.split('.');
            loop {
                match (xs.next(), ys.next()) {
                    (None, None) => return Some(Ordering::Equal),
                    (None, Some(_)) => return Some(Ordering::Less),
                    (Some(_), None) => return Some(Ordering::Greater),
                    (Some(s), Some(t)) => {
                        let ord = match (s.parse::<u64>(), t.parse::<u64>()) {
                            (Ok(s), Ok(t)) => s.cmp(&t),
                            _ => s.cmp(t),
                        };
                        if ord != Ordering::Equal {
                            return Some(ord);
                        }
                    }
                }
            }
        }
    }
}

/// The core marks a download `ready` only after signature/hash verification;
/// the install layer re-checks that plus monotonicity instead of trusting
/// the returned path alone.
fn verified_ready() -> bool {
    let raw = std::fs::read_to_string(dir().join("status")).unwrap_or_default();
    raw.trim().split_once(' ').map(|(_, state)| state.trim()) == Some("ready")
}

fn installable(version: &str) -> bool {
    // Not "strictly newer": the core's signed floors also approve a beta
    // install going back to the newest stable (`downgrade` = true below), and
    // a stable newer than the stable floor while a beta is installed.
    valid_version(version)
        && cmp_version(version, env!("CARGO_PKG_VERSION")) != Some(std::cmp::Ordering::Equal)
        && verified_ready()
}

/// The only builds with an installer path. A plain `cargo run` must never replace itself, and the
/// Flatpak has no host access any more (no `org.freedesktop.Flatpak` talk-name): checking there would
/// only download bundles that can never install. Flatpak updates come from the system.
pub fn supported() -> bool {
    cfg!(windows)
}

pub fn start(app: &Rc<App>) {
    if !supported() {
        return;
    }
    let first = app.clone();
    // First look once Tor had time to bootstrap, then hourly; the core keeps it to one real check a day.
    glib::timeout_add_seconds_local_once(300, move || tick(&first));
    let app = app.clone();
    glib::timeout_add_seconds_local(3600, move || {
        tick(&app);
        glib::ControlFlow::Continue
    });
}

/// Installed version, newest on GitHub, and what the core is doing (the core's `status` file).
/// Age after which a `checking` or `downloading` state counts as dead (the process stopped mid-check).
const STALE: std::time::Duration = std::time::Duration::from_secs(300);

fn modified(name: &str) -> Option<std::time::SystemTime> {
    std::fs::metadata(dir().join(name))
        .and_then(|m| m.modified())
        .ok()
}

/// True while a check or download is running: the settings row shows a spinner.
pub fn busy() -> bool {
    let raw = std::fs::read_to_string(dir().join("status")).unwrap_or_default();
    let state = raw.trim().split_once(' ').map(|(_, s)| s).unwrap_or("");
    (state == "checking" || state.starts_with("downloading"))
        && modified("status")
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age < STALE)
}

/// "Last check: <date time>" from the `checked` stamp the core touches when a check ends.
pub fn last_check_text() -> String {
    let when = modified("checked")
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| glib::DateTime::from_unix_local(d.as_secs() as i64).ok())
        .and_then(|d| d.format("%d.%m.%Y %H:%M").ok());
    match when {
        Some(when) => tf!("Last check: {}", when),
        None => t("Last check: never").to_string(),
    }
}

pub fn status_text() -> String {
    let installed = env!("CARGO_PKG_VERSION");
    let raw = std::fs::read_to_string(dir().join("status")).unwrap_or_default();
    let raw = raw.trim();
    let (github, state) = raw
        .split_once(' ')
        .unwrap_or((if raw.is_empty() { "-" } else { raw }, ""));
    let word = if raw.is_empty() {
        t("Not checked yet").to_string()
    } else if state == "checking" && busy() {
        t("Checking…").to_string()
    } else if state == "checking" {
        t("The last check did not finish").to_string()
    } else if let Some(e) = state.strip_prefix("error") {
        tf!("Last check failed: {}", e.trim())
    } else if let Some(mb) = state.strip_prefix("downloading") {
        tf!("Downloading… {} MB", mb.trim())
    } else if github == installed {
        t("Up to date").to_string()
    } else if failed_marker(github).exists() {
        tf!(
            "Installing {} failed. Typeon waits for a newer release.",
            github
        )
    } else if state == "waiting" {
        t("New release is still being built").to_string()
    } else if state == "ready" {
        t("Downloaded, installing").to_string()
    } else if !github.is_empty() && github != "-" {
        // A known version with an unknown/absent state is not "up to date".
        tf!("Update available: {}", github).to_string()
    } else {
        t("Up to date").to_string()
    };
    tf!("Installed: {} · GitHub: {} · {}", installed, github, word)
}

/// Runs a check now, for a changed channel (`set_beta` removed the day stamp).
pub fn tick(app: &Rc<App>) {
    if let Some((version, path)) = PENDING.with(|p| p.borrow_mut().take()) {
        return install(app, version, path);
    }
    // One check in flight: the hourly timer, "Check now" and the beta switch
    // must not overlap `check_blocking` calls.
    static IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if IN_FLIGHT.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    app::run_in_background(
        || {
            // A panic must still reach the closure below, or IN_FLIGHT stays set for good.
            std::panic::catch_unwind(|| {
                p2p_messenger::update::check_blocking(
                    &dir().to_string_lossy(),
                    env!("CARGO_PKG_VERSION"),
                    ASSET,
                    false,
                    true,
                )
            })
            .unwrap_or_else(|_| Err("update check panicked".to_string()))
        },
        move |result| {
            IN_FLIGHT.store(false, std::sync::atomic::Ordering::Release);
            match result {
                Ok(Some((version, path))) => install(&app, version, path),
                Ok(None) => {}
                Err(error) => {
                    log::warn!("update check: {error}");
                    note_error(&error);
                }
            }
        },
    );
}

/// An error from a check that stopped before the core wrote its result (Tor not running, timed out):
/// the core's `checking` would stay (Android: `SelfUpdate.noteError`).
fn note_error(error: &str) {
    let path = dir().join("status");
    let raw = std::fs::read_to_string(&path).unwrap_or_default();
    if let Some((github, "checking")) = raw.trim().split_once(' ') {
        let _ = std::fs::write(&path, format!("{github} error {}", error.trim()));
    }
}

fn install(app: &Rc<App>, version: String, path: PathBuf) {
    // Install-layer gate (all routes go through here or `install_now`):
    // a strictly valid version other than the running one whose download the
    // core verified against its signed floors (`ready`), nothing else.
    if !installable(&version) {
        log::warn!("update: refusing to install {version}: not a verified release other than the running one");
        return;
    }
    if crate::ui::call::active() {
        PENDING.with(|p| *p.borrow_mut() = Some((version, path)));
        return;
    }
    if failed_marker(&version).exists() {
        log::warn!("update: {version} failed to install before; waiting for a newer release");
        return;
    }
    // A visible window may hold a draft, a recording or an open dialog: ask.
    // Hidden (Windows tray) installs at once.
    if app.window().is_some_and(|window| window.is_visible()) {
        PENDING.with(|p| *p.borrow_mut() = Some((version.clone(), path)));
        if !ASKING.with(|a| a.replace(true)) {
            ask_restart(app, &version);
        }
        return;
    }
    install_now(app, version, path);
}

/// One toast until it is dismissed; a dismissed one is asked again on the next hourly tick.
fn ask_restart(app: &Rc<App>, version: &str) {
    let Some(overlay) = app.toasts.borrow().clone() else {
        ASKING.with(|a| a.set(false));
        return;
    };
    let toast = adw::Toast::builder()
        .title(glib::markup_escape_text(&tf!("Typeon {} is ready to install", version)).as_str())
        .button_label(t("Restart"))
        .timeout(0)
        .build();
    let restart = app.clone();
    toast.connect_button_clicked(move |_| {
        if let Some((version, path)) = PENDING.with(|p| p.borrow_mut().take()) {
            if crate::ui::call::active() {
                PENDING.with(|p| *p.borrow_mut() = Some((version, path)));
            } else {
                install_now(&restart, version, path);
            }
        }
    });
    toast.connect_dismissed(|_| ASKING.with(|a| a.set(false)));
    overlay.add_toast(toast);
}

fn install_now(app: &Rc<App>, version: String, path: PathBuf) {
    // The restart toast reaches here without passing `install` again.
    if !installable(&version) {
        log::warn!("update: refusing to install {version}: not a verified release other than the running one");
        return;
    }
    log::info!("update: installing {version} from {}", path.display());
    let app = app.clone();
    app::run_in_background(
        move || platform_install(&path, &version),
        move |result| match result {
            // The new build is started by the installer side; this one leaves.
            Ok(()) => app.application.quit(),
            Err(error) => {
                log::warn!("update: {error}");
                app.toast(&tf!("Update failed: {}", error));
            }
        },
    );
}

#[cfg(not(windows))]
fn platform_install(bundle: &Path, version: &str) -> Result<(), String> {
    use std::process::Command;
    // In the Flatpak sandbox this cannot talk to the host any more (the
    // manifest dropped the Flatpak talk-name), so `flatpak-spawn` would only
    // fail on every retry. Leave the same failed marker the Windows install
    // leaves, so this version is not retried, and say to update via the system.
    if Path::new("/.flatpak-info").exists() || std::env::var_os("FLATPAK_ID").is_some() {
        let message = t("Update via your system package manager");
        let _ = std::fs::write(failed_marker(version), message);
        return Err(message.to_string());
    }
    // The installation this sandbox runs from: a user install must not ask for root, a system one has to.
    let info = std::fs::read_to_string("/.flatpak-info").unwrap_or_default();
    let scope = if info
        .lines()
        .any(|l| l.starts_with("app-path=/var/") || l.starts_with("app-path=/usr/"))
    {
        "--system"
    } else {
        "--user"
    };
    let commit = || {
        Command::new("flatpak-spawn")
            .args([
                "--host",
                "flatpak",
                "info",
                scope,
                "--show-commit",
                "com.p2p.messenger.Typeon",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let before = commit();
    let status = Command::new("flatpak-spawn")
        .args([
            "--host",
            "flatpak",
            "install",
            scope,
            "-y",
            "--noninteractive",
            "--reinstall",
            "--bundle",
        ])
        .arg(bundle)
        .status()
        .map_err(|e| format!("flatpak-spawn: {e}"))?;
    // Seen on flatpak 1.18: the new commit is deployed, then removing the old deploy fails with
    // "Directory not empty" and the exit code says failure. What counts is the active commit.
    if !status.success() && commit() == before {
        return Err(tf!("flatpak install exited with {}", status));
    }
    let _ = std::fs::remove_file(bundle);
    // Single instance: the new one must start after this one is gone.
    Command::new("flatpak-spawn")
        .args([
            "--host",
            "sh",
            "-c",
            // Detached on the host: flatpak-spawn returns at once, so this sandbox can end. A waiting
            // flatpak-spawn kept the old instance listed by `flatpak ps` for as long as the new one ran.
            "setsid sh -c 'i=0; while [ $i -lt 60 ] && flatpak ps --columns=application | grep -qx com.p2p.messenger.Typeon; \
             do sleep 1; i=$((i+1)); done; exec flatpak run com.p2p.messenger.Typeon' >/dev/null 2>&1 </dev/null &",
        ])
        .spawn()
        .map_err(|e| tf!("restart: {}", e))?;
    Ok(())
}

#[cfg(windows)]
fn platform_install(zip: &Path, version: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // ...\Typeon\bin\typeon.exe; the zip holds the same `Typeon\` tree.
    let root = exe
        .parent()
        .and_then(Path::parent)
        .ok_or(t("no install dir"))?;
    // Unpacked under Program Files, say: the copy would fail after this process quit.
    let probe = root.join(".typeon-update-probe");
    std::fs::write(&probe, b"").map_err(|e| tf!("install folder is not writable: {}", e))?;
    let _ = std::fs::remove_file(&probe);
    let quote = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    let staging = dir().join("unpacked");
    // Typeon starts again whatever happens (finally); a failed copy leaves a
    // marker so this version is not retried every day. Literal paths only: a
    // `[` in a user folder name is a wildcard to `-Path`. GStreamer loads every
    // plugin in its folder, so plugins the new version dropped are removed.
    let script = format!(
        "$ErrorActionPreference='Stop'; Wait-Process -Id {pid} -ErrorAction SilentlyContinue; \
         try {{ \
         if (Test-Path -LiteralPath {s}) {{ Remove-Item -LiteralPath {s} -Recurse -Force }}; \
         Expand-Archive -Force -LiteralPath {z} -DestinationPath {s}; \
         $new = Join-Path {s} 'Typeon'; \
         Get-ChildItem -LiteralPath (Join-Path {r} 'lib\\gstreamer-1.0') -File -ErrorAction SilentlyContinue | \
         Where-Object {{ -not (Test-Path -LiteralPath (Join-Path $new ('lib\\gstreamer-1.0\\' + $_.Name))) }} | \
         ForEach-Object {{ Remove-Item -LiteralPath $_.FullName -Force }}; \
         Get-ChildItem -LiteralPath $new | ForEach-Object {{ Copy-Item -LiteralPath $_.FullName -Destination {r} -Recurse -Force }}; \
         Remove-Item -LiteralPath {s} -Recurse -Force; Remove-Item -LiteralPath {z} -Force \
         }} catch {{ Set-Content -LiteralPath {f} -Value $_.ToString() }} \
         finally {{ Start-Process -FilePath {e} -ArgumentList '{bg}' }}",
        pid = std::process::id(),
        s = quote(&staging),
        z = quote(zip),
        r = quote(root),
        f = quote(&failed_marker(version)),
        e = quote(&exe),
        bg = crate::win::BACKGROUND_ARG,
    );
    std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("powershell: {e}"))?;
    Ok(())
}
