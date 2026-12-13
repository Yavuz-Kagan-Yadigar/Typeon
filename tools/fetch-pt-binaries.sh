#!/bin/sh
# Fetches the Tor pluggable-transport client lyrebird (obfs4 + snowflake; the bundle ships no separate
# snowflake-client, its transports.json maps snowflake -> lyrebird) for every Typeon build,
# from the Tor Project's pinned "tor-expert-bundle" release (the same binaries Tor Browser ships).
#
#   tools/fetch-pt-binaries.sh               download, check pins, unpack
#   tools/fetch-pt-binaries.sh --print-sums  download and print the sha256 of each bundle (to fill the pins)
#
# Fill the pins once per TB_VERSION: run --print-sums, compare each sum with the signed list
#   https://dist.torproject.org/torbrowser/$TB_VERSION/sha256sums-signed-build.txt (+ .asc, Tor Browser
#   signing key), then paste them below. A TODO pin makes the normal run stop.
#
# Output (all gitignored):
#   p2p_messenger_android/app/src/main/jniLibs/<abi>/liblyrebird.so  (abi: arm64-v8a, armeabi-v7a)
#   pt-bin/linux-x86_64/lyrebird                                     (Flatpak manifest installs it)
#   pt-bin/windows-x86_64/lyrebird.exe                               (Linux/packaging/windows/package.sh)
set -eu

TB_VERSION="16.0.3"   # verified against sha256sums-signed-build.txt.asc (Tor Browser key EF6E286DDA85EA2A4BA7DE684E2C6E8793298290)
TOR_FPR="EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"
# Tor signed-list verification runs only when TYPEON_TOR_KEYRING names a
# keyring containing TOR_FPR (no Tor key material is in this repo). Without
# it the run reports PARTIAL and relies on the sha256 pins below alone.
# The archive keeps every release; dist.torproject.org drops a version once the next one is out.
BASE="https://archive.torproject.org/tor-package-archive/torbrowser/$TB_VERSION"

# platform  sha256-pin  output-dir  lyrebird-name
TARGETS="
android-aarch64 9d052898c39e8aeaa2035df4db205ef7f6afadfd26e606ca42107d1f1f08f5a5 p2p_messenger_android/app/src/main/jniLibs/arm64-v8a liblyrebird.so
android-armv7 07146c3c874e609591832465979d2347e4b9b80542ef720af99241e5acd74783 p2p_messenger_android/app/src/main/jniLibs/armeabi-v7a liblyrebird.so
linux-x86_64 a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7 pt-bin/linux-x86_64 lyrebird
windows-x86_64 b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1 pt-bin/windows-x86_64 lyrebird.exe
"

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PRINT=0
[ "${1:-}" = "--print-sums" ] && PRINT=1
if [ "$TB_VERSION" = TODO ]; then
    echo "Set TB_VERSION in $0 first." >&2
    exit 1
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

TOR_LIST=""
if [ "$PRINT" = 0 ]; then
    if [ -n "${TYPEON_TOR_KEYRING:-}" ]; then
        TOR_KR=$(cd "$(dirname "$TYPEON_TOR_KEYRING")" && pwd)/$(basename "$TYPEON_TOR_KEYRING")
        fps=$(gpg --batch --no-default-keyring --keyring "$TOR_KR" --with-colons --with-fingerprint --list-keys 2>/dev/null | awk -F: '$1=="fpr"{printf "%s ", $10}') || fps=""
        case " $fps " in *" $TOR_FPR "*) ;; *) echo "TYPEON_TOR_KEYRING does not contain Tor Browser key $TOR_FPR" >&2; exit 1 ;; esac
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$WORK/sha256sums-signed-build.txt" "$BASE/sha256sums-signed-build.txt"
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$WORK/sha256sums-signed-build.txt.asc" "$BASE/sha256sums-signed-build.txt.asc"
        gpgv --keyring "$TOR_KR" "$WORK/sha256sums-signed-build.txt.asc" "$WORK/sha256sums-signed-build.txt" || { echo "Tor signed-list signature verification failed" >&2; exit 1; }
        TOR_LIST="$WORK/sha256sums-signed-build.txt"
    else
        echo "PARTIAL: Tor signature not verified (set TYPEON_TOR_KEYRING to a keyring with $TOR_FPR); sha256 pins only" >&2
    fi
fi

echo "$TARGETS" | while read -r platform pin outdir lyre; do
    [ -n "$platform" ] || continue
    tarball="tor-expert-bundle-$platform-$TB_VERSION.tar.gz"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$WORK/$tarball" "$BASE/$tarball"
    sum=$(sha256sum "$WORK/$tarball" | cut -d' ' -f1)
    if [ "$PRINT" = 1 ]; then
        echo "$platform $sum"
        continue
    fi
    if [ "$pin" = TODO ] || [ "$pin" != "$sum" ]; then
        echo "$tarball: sha256 $sum does not match pin '$pin' (see the header of $0)" >&2
        exit 1
    fi
    if [ -n "$TOR_LIST" ]; then
        awk -v s="$sum" -v n="$tarball" '$1==s && $2==n {f=1} END{exit !f}' "$TOR_LIST" \
            || { echo "$tarball: hash not in the verified Tor signed list" >&2; exit 1; }
    fi
    mkdir -p "$WORK/$platform" "$ROOT/$outdir"
    # Confined extraction: reject absolute/'..' members, device/fifo members,
    # and symlink/hardlink targets escaping the destination; extract with the
    # tarfile data filter where available.
    python3 -I -c '
import os,sys,tarfile
src,dst=sys.argv[1],sys.argv[2]; root=os.path.realpath(dst)
with tarfile.open(src,"r:gz") as t:
    keep=[]
    for m in t.getmembers():
        parts=[p for p in m.name.split("/") if p not in ("",".")]
        if not parts: continue
        if os.path.isabs(m.name) or ".." in parts: sys.exit("unsafe tar member %r" % m.name)
        dest=os.path.abspath(os.path.join(root,*parts))
        if dest!=root and not dest.startswith(root+os.sep): sys.exit("tar member escapes destination: %r" % m.name)
        if m.isdev() or m.isfifo(): sys.exit("unsafe tar member %r" % m.name)
        if m.issym() or m.islnk():
            tgt=m.linkname
            res=os.path.abspath(tgt) if os.path.isabs(tgt) else (os.path.abspath(os.path.join(os.path.dirname(dest),tgt)) if m.issym() else os.path.abspath(os.path.join(root,tgt)))
            if res!=root and not res.startswith(root+os.sep): sys.exit("tar link escapes destination: %r -> %r" % (m.name,tgt))
        keep.append(m)
    try: t.extractall(root,members=keep,filter="data")
    except TypeError: t.extractall(root,members=keep)
' "$WORK/$tarball" "$WORK/$platform" || exit 1
    src_name=lyrebird
    dst_name=$lyre
    case "$platform" in windows-*) src_name="$src_name.exe" ;; esac
    # Exactly one lyrebird binary at the expected name; never first-of-many.
    count=$(find "$WORK/$platform" -type f -name "$src_name" | wc -l)
    count=$(printf '%s' "$count" | tr -d '[:space:]')
    if [ "$count" != 1 ]; then
        echo "$tarball: expected exactly one $src_name in the bundle, found $count" >&2
        exit 1
    fi
    src=$(find "$WORK/$platform" -type f -name "$src_name")
    case "$src" in
        "$WORK/$platform"/*) ;;
        *) echo "$tarball: $src_name outside the extraction dir" >&2; exit 1 ;;
    esac
    install -m755 "$src" "$ROOT/$outdir/$dst_name"
    case "$platform" in windows-*)
        # Console -> GUI subsystem (what Go's -H=windowsgui does): arti starts the PT with no creation
        # flags, and a console exe would pop a window from the console-less typeon.exe. Pipes still work.
        python3 -I -c 'import struct,sys
f=open(sys.argv[1],"r+b"); d=f.read(4096); pe=struct.unpack_from("<I",d,0x3C)[0]
assert d[pe:pe+4]==b"PE\0\0"; f.seek(pe+0x5C); f.write(struct.pack("<H",2))' "$ROOT/$outdir/$dst_name"
        ;;
    esac
    echo "$outdir/$dst_name"
done
