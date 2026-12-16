#!/bin/bash
# Release build (debug with TYPEON_WIN_DEBUG=1) + portable zip: typeon-windows-<version>.zip in Linux/target/.
# Layout follows the MSYS2 prefix (bin/, lib/, share/) so GLib, GTK and
# GStreamer find their data relative to their DLLs with no env variables.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SYS=${TYPEON_WIN_SYSROOT:-$HOME/tools/msys2-clang64}/clang64
# Pin llvm-mingw exactly: $LLVM_MINGW_DIR, else exactly one ~/tools/llvm-mingw-*.
if [ -n "${LLVM_MINGW_DIR:-}" ]; then
    LLVM=$LLVM_MINGW_DIR
    [ -d "$LLVM" ] || { echo "LLVM_MINGW_DIR=$LLVM_MINGW_DIR is not a directory" >&2; exit 1; }
else
    shopt -s nullglob
    cand=( "$HOME"/tools/llvm-mingw-* )
    shopt -u nullglob
    [ "${#cand[@]}" -eq 1 ] && [ -d "${cand[0]}" ] || { echo "expected exactly one $HOME/tools/llvm-mingw-* (found ${#cand[@]}), or set LLVM_MINGW_DIR" >&2; exit 1; }
    LLVM=${cand[0]}
fi
OBJDUMP="$LLVM/bin/llvm-objdump"
[ -x "$OBJDUMP" ] || { echo "no llvm-objdump under $LLVM/bin" >&2; exit 1; }
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)
# VER goes into zip/rm paths below: require strict X.Y.Z before any rm/zip use.
if ! [[ $VER =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "invalid version '$VER' in $ROOT/Cargo.toml (expected ^[0-9]+\\.[0-9]+\\.[0-9]+$)" >&2
    exit 1
fi
OUT="$ROOT/target/windows-package/Typeon"

rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/lib/gstreamer-1.0" "$OUT/share/glib-2.0/schemas" "$OUT/share/icons"
# Release build with a console window (feature `console`), for RUST_LOG=info
# diagnostics on Windows. No debug assertions or debug-only test hooks.
"$HERE/build.sh" --release --features console
cp "$ROOT/target/x86_64-pc-windows-gnullvm/release/typeon.exe" "$OUT/bin/typeon-debug.exe"
# TYPEON_WIN_DEBUG=1 (local test builds only, CI never sets it): typeon.exe is a debug build.
if [ "${TYPEON_WIN_DEBUG:-}" = 1 ]; then
    "$HERE/build.sh"
    cp "$ROOT/target/x86_64-pc-windows-gnullvm/debug/typeon.exe" "$OUT/bin/typeon.exe"
    # The 700 MB of DWARF does not ship.
    "$LLVM/bin/llvm-strip" --strip-debug "$OUT/bin/typeon.exe"
else
    "$HERE/build.sh" --release
    cp "$ROOT/target/x86_64-pc-windows-gnullvm/release/typeon.exe" "$OUT/bin/"
fi
cp "$SYS/bin/ffmpeg.exe" "$OUT/bin/"   # video metadata strip (util.rs)
# Tor bridges (core tor.rs looks next to typeon.exe), from tools/fetch-pt-binaries.sh.
for pt in lyrebird.exe; do   # obfs4 + snowflake: missing = release build fails
    [ -f "$ROOT/../pt-bin/windows-x86_64/$pt" ] || { echo "error: pt-bin/windows-x86_64/$pt missing (run tools/fetch-pt-binaries.sh)" >&2; exit 1; }
    cp "$ROOT/../pt-bin/windows-x86_64/$pt" "$OUT/bin/"
done

# GStreamer plugins the app uses: calls (call_media.rs), voice messages
# (audio_win.rs) and GtkMediaFile playback (GstPlay inside GTK).
PLUGINS="coreelements app audioconvert audioresample audiomixer audiotestsrc audiorate
volume opus ogg videoconvertscale videorate videofilter videotestsrc wasapi wasapi2
mediafoundation d3d11 d3d12 libav openh264 webrtcdsp videoparsersbad audioparsers isomp4
matroska playback typefindfunctions autodetect pbtypes gio id3demux audiofx"
for p in $PLUGINS; do
    [ -f "$SYS/lib/gstreamer-1.0/libgst$p.dll" ] || { echo "error: gstreamer plugin libgst$p.dll missing from $SYS/lib/gstreamer-1.0/" >&2; exit 1; }
    cp "$SYS/lib/gstreamer-1.0/libgst$p.dll" "$OUT/lib/gstreamer-1.0/"
done
mkdir -p "$OUT/lib/gdk-pixbuf-2.0/2.10.0/loaders"
cp "$SYS/lib/gdk-pixbuf-2.0/2.10.0/loaders/pixbufloader_svg.dll" "$OUT/lib/gdk-pixbuf-2.0/2.10.0/loaders/"

# Every DLL any of the above imports that lives in the sysroot (system DLLs
# are skipped: they are not in $SYS/bin). Repeat until nothing new appears.
deps() { "$OBJDUMP" -p "$1" | sed -n 's/^ *DLL Name: //p'; }
# NUL/newline-safe walk: paths may contain spaces or newlines, so iterate
# find -print0 with `read -d ''` and keep the frontier in a bash array.
todo=()
while IFS= read -r -d '' f; do todo+=("$f"); done < <(find "$OUT" \( -name '*.exe' -o -name '*.dll' \) -print0)
while [ "${#todo[@]}" -gt 0 ]; do
    next=()
    for f in "${todo[@]}"; do
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            src=$(find "$SYS/bin" -maxdepth 1 -iname "$d" | head -n1)
            if [ -n "$src" ] && [ ! -e "$OUT/bin/$(basename "$src")" ]; then
                cp "$src" "$OUT/bin/"
                next+=("$OUT/bin/$(basename "$src")")
            fi
        done < <(deps "$f")
    done
    todo=("${next[@]}")
done
# gspawn helpers are started by name, never imported.
cp "$SYS"/bin/gspawn-win64-*.exe "$OUT/bin/" 2>/dev/null || true
# GLib autolaunches gdbus.exe for the session bus; without it GApplication
# silently loses single-instance mode.
cp "$SYS/bin/gdbus.exe" "$OUT/bin/"

cp "$SYS"/share/glib-2.0/schemas/*.xml "$OUT/share/glib-2.0/schemas/"
glib-compile-schemas "$OUT/share/glib-2.0/schemas"
cp -r "$SYS/share/icons/Adwaita" "$SYS/share/icons/hicolor" "$OUT/share/icons/"

# MSYS2 builds the loaders cache in a post-install hook, so the package has
# none. PNG/JPEG/TIFF are built into gdk-pixbuf; only SVG needs a loader.
cat > "$OUT/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" <<'CACHE'
"lib\\gdk-pixbuf-2.0\\2.10.0\\loaders\\pixbufloader_svg.dll"
"svg" 6 "gdk-pixbuf" "Scalable Vector Graphics" "LGPL"
"image/svg+xml" "image/svg" "image/svg-xml" "image/vnd.adobe.svg+xml" "text/xml-svg" "image/svg+xml-compressed" ""
"svg" "svgz" "svg.gz" ""
" <svg" "*    " 100
" <!DOCTYPE svg" "*             " 100

CACHE

ZIP="$ROOT/target/typeon-windows-$VER.zip"
rm -f "$ZIP"
( cd "$OUT/.." && 7z a -tzip -mx=9 "$ZIP" Typeon >/dev/null )
du -sh "$OUT" "$ZIP"
