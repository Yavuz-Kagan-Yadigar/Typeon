#!/bin/sh
# Cross-compile typeon.exe on Linux. Needs:
#   rustup target add x86_64-pc-windows-gnullvm
#   llvm-mingw (ucrt) unpacked under ~/tools/llvm-mingw-* (or $LLVM_MINGW_DIR)
#   the MSYS2 CLANG64 sysroot from fetch-sysroot.py (~/tools/msys2-clang64)
# Extra arguments go to cargo (e.g. --release).
set -eu
T=x86_64-pc-windows-gnullvm
TV=x86_64_pc_windows_gnullvm
# Pin llvm-mingw exactly: $LLVM_MINGW_DIR, else exactly one ~/tools/llvm-mingw-*.
# No silent `tail -n1` pick among several installed toolchains.
if [ -n "${LLVM_MINGW_DIR:-}" ]; then
    LLVM=$LLVM_MINGW_DIR
    [ -d "$LLVM" ] || { echo "LLVM_MINGW_DIR=$LLVM_MINGW_DIR is not a directory" >&2; exit 1; }
else
    # In a function: its `set --` must not replace the script's own arguments (the cargo flags).
    pick_llvm() {
        set -- "$HOME"/tools/llvm-mingw-*
        if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
            echo "expected exactly one $HOME/tools/llvm-mingw-* (found $#), or set LLVM_MINGW_DIR" >&2
            exit 1
        fi
        LLVM=$1
    }
    pick_llvm
fi
[ -x "$LLVM/bin/x86_64-w64-mingw32-clang" ] || { echo "no x86_64-w64-mingw32-clang under $LLVM/bin" >&2; exit 1; }
SYS=${TYPEON_WIN_SYSROOT:-$HOME/tools/msys2-clang64}
export PATH="$LLVM/bin:$PATH"
export CC_$TV=x86_64-w64-mingw32-clang CXX_$TV=x86_64-w64-mingw32-clang++ AR_$TV=llvm-ar
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang
# Rust links against the sysroot's import libraries (gtk, glib, gstreamer): RUSTFLAGS below.
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_SYSROOT_DIR_$TV="$SYS"
export PKG_CONFIG_LIBDIR_$TV="$SYS/clang64/lib/pkgconfig:$SYS/clang64/share/pkgconfig"
cd "$(dirname "$0")/../.."
# whisper-rs-sys (voice transcription): its bundled bindings assume Linux type sizes, so bindgen
# must run for this target. It needs a libclang: $LIBCLANG_PATH, else the PyPI `libclang` wheel
# unpacked under ~/tools/libclang-wheel/x (python3 -I -m zipfile -e libclang-*.whl x).
if [ -z "${LIBCLANG_PATH:-}" ]; then
    LIB=$(find "$HOME/tools/libclang-wheel/x" -name 'libclang.so*' 2>/dev/null | head -n1 || true)
    [ -n "$LIB" ] || { echo "no libclang: set LIBCLANG_PATH (see build.sh)" >&2; exit 1; }
    export LIBCLANG_PATH=$(dirname "$LIB")
fi
export BINDGEN_EXTRA_CLANG_ARGS_$TV="--target=x86_64-w64-mingw32 -isystem $LLVM/generic-w64-mingw32/include -isystem $LLVM/x86_64-w64-mingw32/include"
# whisper-rs-sys links "stdc++" on every *-gnu* target; llvm-mingw has libc++ instead (the
# package ships its libc++.dll already). An alias import library named libstdc++ points at it.
ALIAS=target/win-stdcxx
mkdir -p "$ALIAS"
cp "$SYS/clang64/lib/libc++.dll.a" "$ALIAS/libstdc++.dll.a"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS="-L $SYS/clang64/lib -L $PWD/$ALIAS"
# ggml drops the "lib" prefix on WIN32 (ggml.a), which rustc does not look for. Build the crate
# once (its cmake step runs; the rustc step then fails on the name), alias the archives
# into $ALIAS, then build for real. Later runs find the aliases and pass at once.
# Only the profile flag here: `-p whisper-rs-sys --features console` is refused (not a workspace package).
PROFILE=debug
for a in "$@"; do [ "$a" = --release ] && PROFILE=release; done
PFLAG=; [ $PROFILE = release ] && PFLAG=--release
if ! cargo build --target $T -p whisper-rs-sys $PFLAG; then
    # Newest ggml archives of whisper-rs-sys. Old cargo: build/whisper-rs-sys-<hash>/out;
    # newer cargo (CI): build/whisper-rs-sys/<hash>/out. Search both.
    for l in ggml ggml-base ggml-cpu; do
        A=$(find target -path "*/$T/$PROFILE/*" -path '*whisper-rs-sys*' -name "$l.a" -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1 | cut -d' ' -f2-)
        [ -n "$A" ] || { echo "build.sh: $l.a not found under target/$T/$PROFILE/build" >&2; find target -path "*/$T/*" -name '*.a' >&2; exit 1; }
        cp "$A" "$ALIAS/lib$l.a"
    done
fi
exec cargo build --target $T "$@"
