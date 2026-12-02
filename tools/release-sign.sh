#!/bin/sh
# Owner's one-shot release signing, after pushing a tag:
#   tools/release-sign.sh v9.1.0-beta.4
# Waits for the CI release run of TAG, copies its assets into dist/, signs with tools/sign-update.sh
# (offline key, never leaves this machine) and makes dist/SHA256SUMS the release's list.
# A versioned file already in dist/ that differs from the release stops the script (sign-update.sh's
# check); unversioned names (typeon-server-linux, typeon-server.service) are moved to dist/old/ first.
set -eu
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

echo y | tools/sign-update.sh "$TAG"

if [ -f dist/SHA256SUMS ] && ! cmp -s dist/SHA256SUMS "$T/SHA256SUMS"; then
    old=$(sed -n 's/.*typeon-client-\(.*\)\.apk$/\1/p' dist/SHA256SUMS | head -n1)
    mv dist/SHA256SUMS "dist/SHA256SUMS-${old:-old}.bak"
fi
cp "$T/SHA256SUMS" dist/SHA256SUMS
(cd dist && sha256sum -c --quiet SHA256SUMS) && echo "dist/ ready for $TAG"
