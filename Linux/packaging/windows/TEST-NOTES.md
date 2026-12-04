# Windows test notes

Write findings from a Windows test run here (what you did, what broke, exact error
text). The Linux side reads this file. Keep only what is still true or still open.

## Current state

- Window decoration: onboarding pages and the lock page sit in a ToolbarView + HeaderBar
  (`src/ui/onboarding.rs framed()`, `ui/window.rs`).
- Tray: our own `Shell_NotifyIconW` icon (`src/win.rs install_tray`) on a hidden WS_POPUP
  window (a message-only window misses TaskbarCreated). Left click opens, right click gives
  Open / Quit. The icon is removed at shutdown. Notifications are balloons on this icon
  (`app::post_notification`); gio `send_notification`/`withdraw_notification` is never called
  on Windows, because GLib creates its own second, menu-less icon on either call.
- Desktop is secondary-only: the welcome page offers only "Link to my phone".
- Main-thread stack: `Linux/build.rs` links with `-Wl,--stack,16777216`. ML-DSA-87 / ML-KEM-1024
  key construction on the GTK main thread overflows Windows' default 1 MB stack.
- Native MSYS2 CLANG64 build: `jpegxl-src` 0.12.0 keys its MSVC/ClangCL CMake settings on
  `cfg!(windows)` (build host). The patched copy in `Linux/patched/jpegxl-src` checks
  `CARGO_CFG_TARGET_ENV == msvc` and links `static=c++` + `static=c++abi` on a Windows host
  (otherwise undefined `std::__1::*`, `__gxx_personality_seh0`). Wired via `[patch.crates-io]`
  in `Linux/Cargo.toml`.
- Under wine (Xvfb) the same build links to a phone: DPAPI vault, Tor bootstrap, onion
  service, link QR, contacts and chats sync. Nothing in the Windows code path blocks linking.

## Open

- **Linking on real Windows 11 failed once** (scan + approve on the phone, nothing happens;
  data dir showed `awaiting_link=true`). Not diagnosed. Suspects: the phone scanned before
  the onion service was published, something blocking arti's outbound Tor connections
  (antivirus, firewall, proxy), or the loopback hand-off. Next step: run
  `bin\typeon-debug.exe` from `cmd` in `Typeon\bin` with `set RUST_LOG=info` and
  `typeon-debug.exe 2> log.txt`, try linking, and bring back `log.txt`.
