#!/bin/sh
# One version for every app, so the self-updater (core update.rs) compares like with like:
#   tools/bump-version.sh 7.4.0        (Android versionCodes go up by one)
# Release tags must be v<version>; a tag with "-" (v7.4.0-beta.1) is a beta / GitHub pre-release.
set -eu
V=${1:?usage: tools/bump-version.sh X.Y.Z}
fail() { echo "bump-version: $*" >&2; exit 1; }

# Strict semver X.Y.Z: digits and exactly two dots, no empty components.
case $V in
    ''|*[!0-9.]*|*..*|.*|*.) fail "invalid version '$V' (expected ^[0-9]+\\.[0-9]+\\.[0-9]+$)" ;;
esac
rest=$V; dots=0
while case $rest in *.*) true ;; *) false ;; esac; do
    dots=$((dots + 1)); rest=${rest#*.}
done
[ "$dots" -eq 2 ] || fail "invalid version '$V' (expected exactly X.Y.Z)"

cd "$(dirname "$0")/.."

# ---- Preflight: every target must exist and match before ANY file is edited.
for f in \
    p2p_messenger_android/app/build.gradle \
    p2p_messenger_android_server/app/build.gradle \
    Linux/Cargo.toml Linux/Cargo.lock \
    typeon-server/Cargo.toml typeon-server/Cargo.lock \
    p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml \
    p2p_messenger_android/app/src/main/cpp/rust/Cargo.lock \
    Linux/data/com.p2p.messenger.Typeon.metainfo.xml; do
    [ -f "$f" ] || fail "missing target file $f"
done

for g in p2p_messenger_android/app/build.gradle p2p_messenger_android_server/app/build.gradle; do
    grep -Eq '^ *versionCode [0-9]+' "$g" || fail "no versionCode pattern in $g"
    grep -Eq '^ *versionName "[^"]+"' "$g" || fail "no versionName pattern in $g"
    code=$(sed -n 's/^ *versionCode \([0-9]*\)/\1/p' "$g")
    case $code in ''|*[!0-9]*) fail "no single numeric versionCode in $g" ;; esac
    # Remember the pre-edit code so the post-edit assert can check +1.
    case $g in
        p2p_messenger_android/*) PRE_CODE_CLIENT=$code ;;
        *) PRE_CODE_SERVER=$code ;;
    esac
done

for c in Linux typeon-server; do
    grep -Eq '^version = "[^"]+"' "$c/Cargo.toml" || fail "no version pattern in $c/Cargo.toml"
    name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$c/Cargo.toml" | head -n1)
    [ -n "$name" ] || fail "no package name in $c/Cargo.toml"
done
grep -Eq '^version = "[^"]+"' p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml \
    || fail "no version pattern in core Cargo.toml"
grep -Eq '<release version="[^"]*" date="[^"]*"' Linux/data/com.p2p.messenger.Typeon.metainfo.xml \
    || fail "no <release version= pattern in metainfo"

check_lock() { # $1=lock file, $2=package name; version line must follow the name line
    grep -A1 "^name = \"$2\"\$" "$1" | grep -Eq '^version = "[^"]+"' \
        || fail "no version line after package $2 in $1"
}
for c in Linux typeon-server; do
    name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$c/Cargo.toml" | head -n1)
    check_lock "$c/Cargo.lock" "$name"
done
for l in p2p_messenger_android/app/src/main/cpp/rust/Cargo.lock Linux/Cargo.lock typeon-server/Cargo.lock; do
    check_lock "$l" p2p_messenger_core
done

assert_lock_version() { # $1=lock file, $2=package name
    grep -A1 "^name = \"$2\"\$" "$1" | grep -qxF "version = \"$V\"" \
        || fail "assert failed: $2 version in $1 is not $V after edit"
}

# ---- Edits (preflight passed). Assert each replacement landed before moving on.
for g in p2p_messenger_android/app/build.gradle p2p_messenger_android_server/app/build.gradle; do
    code=$(sed -n 's/^ *versionCode \([0-9]*\)/\1/p' "$g")
    case $g in
        p2p_messenger_android/*) expected=$((PRE_CODE_CLIENT + 1)) ;;
        *) expected=$((PRE_CODE_SERVER + 1)) ;;
    esac
    sed -i "s/^\( *versionCode\) $code/\1 $expected/; s/^\( *versionName\) \".*\"/\1 \"$V\"/" "$g"
    grep -Eq "^ *versionCode $expected\$" "$g" || fail "assert failed: versionCode in $g is not $expected after edit"
    grep -Eq "^ *versionName \"$V\"\$" "$g" || fail "assert failed: versionName in $g is not $V after edit"
done
for c in Linux typeon-server; do
    sed -i "0,/^version = \".*\"/s//version = \"$V\"/" "$c/Cargo.toml"
    [ "$(sed -n 's/^version = "\(.*\)"/\1/p' "$c/Cargo.toml" | head -n1)" = "$V" ] \
        || fail "assert failed: version in $c/Cargo.toml is not $V after edit"
    name=$(sed -n 's/^name = "\(.*\)"/\1/p' "$c/Cargo.toml" | head -n1)
    sed -i "/^name = \"$name\"$/{n;s/^version = \".*\"/version = \"$V\"/}" "$c/Cargo.lock"
    assert_lock_version "$c/Cargo.lock" "$name"
done
# The core crate too (crash triage reads its version); every lock file that links it.
sed -i "0,/^version = \".*\"/s//version = \"$V\"/" p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml
[ "$(sed -n 's/^version = "\(.*\)"/\1/p' p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml | head -n1)" = "$V" ] \
    || fail "assert failed: version in core Cargo.toml is not $V after edit"
for l in p2p_messenger_android/app/src/main/cpp/rust/Cargo.lock Linux/Cargo.lock typeon-server/Cargo.lock; do
    sed -i "/^name = \"p2p_messenger_core\"$/{n;s/^version = \".*\"/version = \"$V\"/}" "$l"
    assert_lock_version "$l" p2p_messenger_core
done
# Flatpak's `flatpak info` version comes from the newest <release> in the metainfo.
sed -i "0,/<release version=\"[^\"]*\" date=\"[^\"]*\"/s//<release version=\"$V\" date=\"$(date +%F)\"/" Linux/data/com.p2p.messenger.Typeon.metainfo.xml
grep -qF "<release version=\"$V\"" Linux/data/com.p2p.messenger.Typeon.metainfo.xml \
    || fail "assert failed: metainfo release version is not $V after edit"
grep -H 'versionName\|versionCode' p2p_messenger_android*/app/build.gradle
grep -H -m1 '^version' Linux/Cargo.toml typeon-server/Cargo.toml p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml
