#!/bin/sh
# Owner's one-shot release signing, after pushing a tag:
#   tools/release-sign.sh v9.1.0-beta.4
# Waits for the CI release run of TAG, signs its APKs with ./sign-release.sh (replacing them and SHA256SUMS on the
# release), copies the assets into dist/, signs with tools/sign-update.sh
# (offline key, never leaves this machine) and makes dist/SHA256SUMS the release's list.
# A versioned file already in dist/ that differs from the release stops the script (sign-update.sh's
# check); unversioned names (typeon-server-linux, typeon-server.service) are moved to dist/old/ first.
set -eu
# apksigner and keytool need java on PATH: take it from JAVA_HOME, else the JDK in ~/tools.
if ! command -v java >/dev/null 2>&1; then
    JAVA_HOME=${JAVA_HOME:-$HOME/tools/jdk-21}
    export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
fi
TAG=${1:?usage: tools/release-sign.sh vX.Y.Z}
cd "$(dirname "$0")/.."
export JAVA_HOME="${JAVA_HOME:-$HOME/tools/jdk-21}"
PATH="$JAVA_HOME/bin:$PATH"
die() { echo "REFUSED: $*" >&2; exit 1; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

echo "waiting for the CI release run of $TAG…"
run=
for _ in $(seq 60); do
    run=$(gh run list --workflow release.yml --branch "$TAG" --limit 1 --json databaseId --jq '.[0].databaseId // empty')
    [ -n "$run" ] && break
    sleep 10
done
[ -n "$run" ] || die "no CI run for $TAG after 10 min"
gh run watch "$run" --exit-status --interval 30 >/dev/null || die "CI run $run failed: gh run view $run --log-failed"

gh release download "$TAG" -D "$T" --skip-existing
[ -f "$T/SHA256SUMS" ] || die "release $TAG has no SHA256SUMS"
rm -f "$T/SHA256SUMS.sig"
# CI publishes unsigned APKs (the signing key never leaves this machine). Sign them here and replace them and
# SHA256SUMS on the release. An APK that already verifies (a re-run) is kept as it is.
B="$(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}"/build-tools/*/ | sort -V | tail -1)"
signed=0
for f in "$T"/*.apk; do
    [ -f "$f" ] || continue
    "$B/apksigner" verify "$f" >/dev/null 2>&1 && continue
    ./sign-release.sh "$f" "$f.signed" >/dev/null || die "signing $(basename "$f") failed"
    mv "$f.signed" "$f"
    signed=1
done
if [ "$signed" = 1 ]; then
    (cd "$T" && sha256sum $(ls | grep -vx 'SHA256SUMS') > SHA256SUMS)
    # One upload per file: a failure names the file, and the check below catches any that did not land.
    for f in "$T"/*.apk; do
        gh release upload "$TAG" --clobber "$f" || die "upload of $(basename "$f") to $TAG failed"
    done
    gh release upload "$TAG" --clobber "$T/SHA256SUMS" || die "upload of SHA256SUMS to $TAG failed"
fi
for f in "$T"/*; do
    name=$(basename "$f")
    [ "$name" = SHA256SUMS ] && continue
    if [ -f "dist/$name" ] && ! cmp -s "$f" "dist/$name"; then
        case "$name" in
            *[0-9].[0-9]*) die "dist/$name differs from the release" ;;
            *) mkdir -p dist/old && mv "dist/$name" "dist/old/$name.$(date +%Y%m%d%H%M%S)" ;;
        esac
    fi
    cp "$f" "dist/$name"
done

# Every SHA256SUMS line must be a release asset with the same digest. Refuse before signing otherwise.
gh release view "$TAG" --json assets --jq '.assets[] | "\(.digest | ltrimstr("sha256:"))  \(.name)"' > "$T/assets"
while read -r h name; do
    grep -qxF "$h  $name" "$T/assets" || die "release $TAG lacks $name with hash $h (re-upload it, then run again)"
done < "$T/SHA256SUMS"

# The hashes were just checked against the release above: answer sign-update.sh's [y/N] prompt.
echo y | tools/sign-update.sh "$TAG"

if [ -f dist/SHA256SUMS ] && ! cmp -s dist/SHA256SUMS "$T/SHA256SUMS"; then
    old=$(sed -n 's/.*typeon-client-\(.*\)\.apk$/\1/p' dist/SHA256SUMS | head -n1)
    mv dist/SHA256SUMS "dist/SHA256SUMS-${old:-old}.bak"
fi
cp "$T/SHA256SUMS" dist/SHA256SUMS
(cd dist && sha256sum -c --quiet SHA256SUMS) && echo "dist/ ready for $TAG"
