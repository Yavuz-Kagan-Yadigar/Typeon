# Typeon — notes for coding agents

Read this before you change anything. It holds the owner's standing rules and
the build recipes. Claude Code's private memory lives only on the owner's Linux
install, so this file is the shared copy for opencode, and for Claude on Windows.

## Layout
- `p2p_messenger_android/app/src/main/cpp/rust/` — **the protocol core** (`p2p_messenger_core`): crypto, ratchet, SQLCipher DB, libp2p + Tor (arti). Android, Linux and Windows all use this one crate.
- `p2p_messenger_android/` — Android client (Kotlin + JNI to the core).
- `p2p_messenger_android_server/`, `typeon-server/` — store-and-forward server (Android app + Rust crate).
- `typeon-crypto/` — shared crypto primitives.
- `Linux/` — GTK4 + libadwaita desktop client (`typeon-linux`). **The same crate builds the Windows client**: platform code sits behind `#[cfg(windows)]` / `#[cfg(unix)]`, plus `src/*_win.rs` and `src/win.rs`.
- `tools/` — `bump-version.sh` (version bump in every manifest and lock file), `sign-update.sh` (owner's offline update signing; the owner runs it).
- `dist/` — release artifacts + `SHA256SUMS` (ignored by git).
- Current release: **9.3.1** (client, server app, Linux, Windows; tag `v9.3.1`). Later commits on `main` are unreleased. Per-area detail: `HANDOFF.md` (rules, file map), `TECHNICAL_HANDOFF.md` (algorithms), `SECURITY.md`, `Description.md` (protocol spec).

## Owner rules
- Desktop clients (Linux, Windows) are **secondary devices only**: they link to the phone by QR. Never add account creation, pairing authority or device-authority roles to them. Unreachable desktops would break the other devices.
- Compatibility with older Typeon versions never matters. Protocol breaks are fine; write no compat code.
- **Do not build** (cargo, gradle, flatpak) unless the owner explicitly says so ("derle").
- Never use `git checkout`/`git restore` to undo work. Back the files up first, then edit them back.
- Code review: judge the code, not its comments. Comments are not evidence.
- The GitHub remote (`origin`) is **public**. Never commit or push private paths: `.claude/`, `reviews/`, `trafficvis/`, `inspection-*/`, `HANDOFF.local.md`, the `Mesaj`/`Pil`/`Test-Bulgulari` notes (all gitignored). Commit or push only when the owner asks.
- F-Droid submission drafts are **local only** (gitignored, do not commit): `tools/fdroid/` (recipe), `fastlane/` (metadata) and `tools/build-lyrebird-android.sh`. The committed side of F-Droid support is only the code/build flags in tracked files (e.g. `SELF_UPDATE` via `-Pfdroid`).
- `FLAG_SECURE` is not set on ordinary client chat, list or settings screens (owner rule). It is set only on link/QR/camera/lock screens, below API 33, and while a disappearing message is shown (`P2PApplication.setSecure`, release builds only).
- New Android text goes into `res/values/strings.xml` and every translation: `values-{tr,es,ru,uk,hi,ar,zh-rCN}/strings.xml` (both Android apps). Translate by context, not word for word. `typeon-server` stays English.
- New desktop text (`Linux/`, also Windows) goes through `t("…")` or `tf!("… {}", x)` (`Linux/src/i18n.rs`; the English text is the key) with an entry in every `Linux/src/lang/*.json`. Use whole sentences; do not join translated fragments. A missing entry shows English.
- On a release: bump the version with `tools/bump-version.sh`, copy every artifact into `dist/` and refresh `dist/SHA256SUMS`. Gradle leaves release APKs unsigned: sign them with `./sign-release.sh`. The update signature (`SHA256SUMS.sig`) is made by the owner with `tools/sign-update.sh`; give the owner the command, never touch the key.
- Never write passwords, keys or device secrets into the repo or this file.

## Windows client (cross-compiled on Linux)
Toolchain (no sudo):
- `rustup target add x86_64-pc-windows-gnullvm`
- llvm-mingw (UCRT) unpacked as `~/tools/llvm-mingw-<date>-ucrt-ubuntu-22.04-x86_64`
- MSYS2 **CLANG64** sysroot: `python3 -I Linux/packaging/windows/fetch-sysroot.py` → `~/tools/msys2-clang64` (MSYS2 has no gtk4 for MINGW64). It installs the pinned set from `Linux/packaging/windows/sysroot.lock`; refresh it with `TYPEON_MSYS2_KEYRING=<msys2.kbx> python3 -I Linux/packaging/windows/fetch-sysroot.py --update-lock`, then commit the lock.

Build: `Linux/packaging/windows/build.sh [--release]`. Portable zip: `Linux/packaging/windows/package.sh` → `Linux/target/typeon-windows-<ver>.zip` (exe + DLLs, GStreamer plugins, schemas, icons, ffmpeg.exe).

Windows specifics:
- Vault key: DPAPI (`src/keyring_win.rs`), file `vault-key.dpapi` in `%LOCALAPPDATA%\typeon`.
- Voice messages: GStreamer `wasapi2src` (`src/audio_win.rs`). Calls: wasapi2, mfvideosrc, Media Foundation / OpenH264 encoders, D3D11 decoders (`src/call_media.rs`).
- Tray icon: our own `Shell_NotifyIconW` icon (`src/win.rs`, exe icon resource 1 embedded by `Linux/build.rs`): left click opens, right click → Open / Quit. Notifications are balloons on that icon (`app::post_notification`). Never call gio `send_notification`/`withdraw_notification` directly: on Windows that creates GLib's second, menu-less tray icon. Closing the window hides it to the tray; main menu → Quit also exits (Quit sends a keepalive `bye`: peers then dial the desktop only once per 10 min until it connects).
- Autostart: Settings → Network → "Start with Windows" (HKCU Run, `--background`).
- Custom fonts: `pango_font_map_add_font_file` (`src/win.rs`).
- Debug log: the package ships `bin\typeon-debug.exe` (a release build with `--features console`: a console window, no debug assertions or debug hooks) and `gdbus.exe`. From `cmd` in `Typeon\bin`: `set RUST_LOG=info` then `typeon-debug.exe 2> log.txt`. The release `typeon.exe` has no console.
- Tor bridges: `package.sh` copies `pt-bin/windows-x86_64/lyrebird.exe` (obfs4 + snowflake; from `tools/fetch-pt-binaries.sh`, owner runs it) into `bin\`; the core looks next to `typeon.exe`.

Testing on Windows: write findings to `Linux/packaging/windows/TEST-NOTES.md` (what you did, what broke, exact error text). The Linux side reads it after reboot.

## Linux client
Build inside the GNOME SDK (the host has no GStreamer -devel):
`flatpak run --user --filesystem=home --share=network --command=sh org.gnome.Sdk//49 -c 'export PATH=/usr/lib/sdk/rust-stable/bin:$PATH CARGO_TARGET_DIR=target-sdk WHISPER_DONT_GENERATE_BINDINGS=1; cargo build'`
(whisper-rs-sys: the SDK has no libclang, so Linux uses the crate's bundled bindings; Windows generates its own, see `build.sh`.)
Release packaging is a Flatpak: see `Linux/packaging/README.md`.
Tor bridges: the manifest installs `pt-bin/linux-x86_64/lyrebird` (obfs4 + snowflake) into `/app/bin` (from `tools/fetch-pt-binaries.sh`); Android gets `jniLibs/<abi>/liblyrebird.so` from the same script.

## Working rules learned with Claude (Dec 2026 handover)
Claude Code's memory notes are exported to `.claude/memory-export/` (gitignored, local only; passwords removed). Start with its `MEMORY.md` index: one line per note, newest at the bottom. `project_*` notes are history (what was done, commits, traps found); `feedback_*` notes are the owner's rules. Notes describe the state on the date they were written: check the code before you trust a file name or flag from them.

How to work:
- Read the code a change touches end to end before editing. Bug fix = root cause in the shared function, not a patch in one caller.
- Back up a file to a temp directory before a scripted or multi-part rewrite. If a step fails, restore from that copy or fix forward. Never undo with git.
- Most work stays uncommitted for days. Run `git status` first and treat modified files as the owner's work.
- Verify by reading when no build is allowed, and list what you are unsure about. When the owner says "derle", cheap host checks are: `cargo check --all-targets` in `typeon-server/` and `Linux/`, `cargo test` in the core crate, `./gradlew --offline :app:compileDebugKotlin -x cargoNdkBuild` in `p2p_messenger_android/` (needs `JAVA_HOME` set to a JDK 21; java is not on PATH).
- A debug APK must be re-signed with `./sign-release.sh` before it installs over a release build. Never ship debug builds: every tag, beta too, builds release in CI.
- Release signing: after the tag is pushed, give the owner `tools/release-sign.sh vX.Y.Z` to run. It waits for CI, fills `dist/`, signs, refreshes `SHA256SUMS`. The update key stays offline; never move it into CI.
- Small tasks (a few commands, one commit): do them yourself. Split only big passes across helpers, at most 2 at once, with disjoint files. Never delegate to models with a small context (DeepSeek, 128k).
- When the owner is away ("uyuyorum", overnight run): ask nothing, pick the best option, list every choice and its reason at the end.
- Reviews from other AIs were often wrong. Verify each finding in code before fixing it.
- Do not touch `service/BatteryLog.kt` (external-storage diary is deliberate). Do not add LAN addresses to server records (onion-only is intended). The keyboard-insets code lives only in `util/KeyboardInsets.kt`; remove only that file and its two `attach` calls if the owner asks.
- Protocol breaks are fine, but data already stored on the owner's devices (identity, ratchet, archive) must still load, or say clearly that it is lost.

Devices and tests:
- The Redmi Note 9S holds the owner's real account. Tests may add test contacts, groups and messages there, but never delete existing contacts or groups and never leave a network setting changed. Battery is judged from `dumpsys batterystats` after a normal day, not lab runs.
- Other test phones (Tab A8, Note 8 Pro with the server app): creating groups and contacts is allowed. Never uninstall the server app: its onion address is lost.
- Device serials and the test workflow are in `HANDOFF.local.md` and `.claude/skills/typeon-adb-debug/SKILL.md` (local only). Lock-screen and app passwords are never written down: ask the owner.
- A single tick is not delivery. Report a message as delivered only after the receipt arrives.
