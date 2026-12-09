# Packaging

## Linux — Flatpak

```sh
# One-time: runtime + SDK + Rust extension + builder
flatpak --user install -y flathub org.gnome.Platform//49 org.gnome.Sdk//49 \
        org.freedesktop.Sdk.Extension.rust-stable//25.08 org.flatpak.Builder

# Build and write to a local ostree repo
cd Linux/packaging
flatpak run org.flatpak.Builder --user --force-clean --disable-rofiles-fuse \
        --repo=repo build-dir com.p2p.messenger.Typeon.yml

# Single-file distributable bundle
flatpak build-bundle repo typeon.flatpak com.p2p.messenger.Typeon

# Install (on the target machine)
flatpak install --user typeon.flatpak
flatpak run com.p2p.messenger.Typeon
```

`flatpak-builder` is NOT on PATH on this machine. It is installed as a flatpak app
(`org.flatpak.Builder`), so it is called through `flatpak run`.

`--disable-rofiles-fuse` looks unnecessary, but it is required when the build runs
OUTSIDE the graphical session (for example over ssh or from automation). Otherwise the
build dies with `Failed to execute child process "fusermount3" (Permission denied)` →
`Failure spawning rofiles-fuse`. The flag only disables a write-protection optimisation;
it does not change the output.

**Trap:** `flatpak build-bundle` returns 0 even when the build before it failed. It
packages whatever is in `repo`, so you get a freshly timestamped copy of OLD content.
Check the builder's own exit code, and verify the commit date before packaging:

```sh
ostree --repo=repo log app/com.p2p.messenger.Typeon/x86_64/master | head -4
```

### Tor bridges (obfs4, Snowflake)

Settings → Network → Tor connection needs the PT client `lyrebird` (it does both obfs4 and snowflake). Run
`tools/fetch-pt-binaries.sh` once: it downloads the tor-expert-bundle named by `TB_VERSION` from
`archive.torproject.org` (which keeps every version), checks its sha256 pin (see the script's header to
move to a new version), puts `lyrebird` in `pt-bin/linux-x86_64/` (gitignored), and the manifest installs
it next to `/app/bin/typeon`. Release CI fails a Flatpak without it.
Without it the build still succeeds and those modes show "not available in this build".

### Why Flatpak (not AppImage or RPM)

- The app is built on **GTK4 + libadwaita**. Packaging these by hand into an AppImage
  also means bundling the gdk-pixbuf loader cache, the compiled GSettings schemas and the
  icon theme. That is fragile and does not carry across distributions. The GNOME runtime
  already provides all of them at the right versions.
- An RPM would be the easiest, but it is **not self-contained**: it would depend on the
  gtk4 and libadwaita versions installed on the system.
- The build runs **inside the sandbox**, not on the host. The host has openSUSE with
  GTK 4.22, and the runtime has 4.20. Building on the host and running in the runtime
  would risk symbol mismatches.

### Permissions (`finish-args`) and why

| Permission | Reason |
|---|---|
| `--share=network` | libp2p + Tor. The app has no function without a network. |
| `--share=ipc` | X11 shared memory for the fallback-x11 window. |
| `--socket=wayland` / `--socket=fallback-x11` | GTK4 window. |
| `--device=all` | Camera for video calls. Flatpak has no camera-only device type (there is no v4l2 type), so this also exposes other device nodes. |
| `--socket=pulseaudio` | Voice message recording and playback, call audio. |
| `--talk-name=org.freedesktop.secrets` | **Required.** The vault key lives in the system keyring, and the app does not start without a keyring (see `src/keyring.rs`). KDE Wallet and GNOME Keyring both provide this name. |
| `--talk-name=org.kde.secretservicecompat` / `org.kde.kwalletd6` / `org.kde.kwalletd5` / `org.gnome.keyring` | The real keyring backend names (see trap 1 below). |
| `--talk-name=org.freedesktop.Flatpak` | Self-update through `flatpak-spawn --host`. This lets the app run host commands: a sandbox hole. |

The build runs `cargo build --release --locked`.

Broad filesystem access is **deliberately absent**. File open and save go through the
portal via `gtk::FileDialog`, so nothing outside the sandbox needs to be reachable.

## Android — release APK

```sh
export JAVA_HOME=/usr/lib64/jvm/java-21-openjdk
cd p2p_messenger_android        && ./gradlew :app:assembleRelease   # client
cd p2p_messenger_android_server && ./gradlew :app:assembleRelease   # server
```

Output: `app/build/outputs/apk/release/app-release.apk`

Do NOT use `--offline`. The `lintVitalRelease` task wants to download the `lint-gradle`
artifact, and an offline build fails at that step.

### Signing — read this

Gradle leaves the release APK **unsigned**. `./sign-release.sh` signs it with the private
key in `~/.config/typeon-signing` (v3 lineage), never with the repo's `app/debug.keystore`,
which is only for debug builds. Keeping one key matters. If the signing key changed, Android would
treat the app as a different application, refuse to install over it, and the user would
have to uninstall first. That deletes the identity, ratchet sessions, the message archive,
and on the server app the **onion identity**. Once the onion address changes, every client
registered with that server by its address can no longer reach it.

If the app is ever published to the Play Store, a separate release keystore will be needed.
That switch requires the existing installs to be removed once.

## Two packaging rules

**1. Grant every keyring backend name.** With only `--talk-name=org.freedesktop.secrets`
the app does not start and shows *"No system keyring found — Neither KDE Wallet nor GNOME
Keyring is installed."* On KDE, `org.freedesktop.secrets` often cannot be started over
D-Bus by itself, so `ensure_available()` (`src/keyring.rs`) first activates the wallet under
its real name. The Flatpak D-Bus proxy hides names it does not allow from the
`ListActivatableNames` result, so all four backend names need `--talk-name` (the
`BACKEND_NAMES` list).

**2. Keep `Linux/packaging` on the `skip` list.** The source is `../..`, so without the skip
the manifest is inside the copied tree and every manifest edit invalidates the build cache.

## Known limits

- **The Flatpak is a SEPARATE device.** The native build uses `~/.local/share/typeon`,
  and the Flatpak uses `~/.var/app/com.p2p.messenger.Typeon/data/typeon`. Also, the vault
  key in the system keyring is stored **per data directory path** (the `profile` field in
  `attributes()` in `keyring.rs`). Copying the profile makes the vault impossible to open.
  The right way: link the Flatpak to your account as a new secondary device by QR.
- Theme: libadwaita does not follow the system GTK theme. Inside the sandbox it falls back
  to Adwaita instead of Breeze-Dark. Cosmetic.
- Voice messages call `ffmpeg`. The GNOME 49 Platform runtime provides `/usr/bin/ffmpeg`
  (7.1.3), so no extra module is needed.
