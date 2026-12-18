#!/bin/sh
# Owner's one-shot release signing, after pushing a tag:
#   tools/release-sign.sh v9.1.0-beta.4
# Waits for the CI release run of TAG, signs its APKs with ./sign-release.sh (replacing them and SHA256SUMS on the
# release), copies the assets into dist/, signs with tools/sign-update.sh
# (offline key, never leaves this machine) and makes dist/SHA256SUMS the release's list.
# A versioned file already in dist/ that differs from the release stops the script (sign-update.sh's
# check); unversioned names (typeon-server-linux, typeon-server.service) are moved to dist/old/ first.
# TYPEON_RELEASE_CERT_SHA256 (64 lowercase hex) is REQUIRED: no release-cert
# hash is pinned in this repo, so APKs are re-signed/refused unless their
# printed signer digest equals that pin.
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
# Env pin wins; else the local file next to the signing key (not in the repo).
PIN=${TYPEON_RELEASE_CERT_SHA256:-$(cat "${TYPEON_SIGNING:-$HOME/.config/typeon-signing}/release-cert.sha256" 2>/dev/null | tr -d "[:space:]")}
export TYPEON_RELEASE_CERT_SHA256="$PIN"
[ -n "$PIN" ] || die "TYPEON_RELEASE_CERT_SHA256 not set (no pinned release cert in repo)"
case $PIN in
    *[!0-9a-f]*) die "TYPEON_RELEASE_CERT_SHA256 must be 64 lowercase hex chars" ;;
esac
[ "${#PIN}" -eq 64 ] || die "TYPEON_RELEASE_CERT_SHA256 must be 64 lowercase hex chars"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
B="$(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}"/build-tools/*/ | sort -V | tail -1)"

# True iff apksigner's current-signer SHA-256 digest equals the pin exactly.
# Empirically (build-tools 36.0.0, lineage-signed release APK) apksigner prints
# only the current signer, as "Signer #1 certificate SHA-256 digest"; take that
# block first, else fall back to the last printed digest.
apk_has_pinned_cert() {
    certs=$("$B/apksigner" verify --print-certs "$1" 2>/dev/null) || return 1
    digests=$(printf '%s' "$certs" | tr 'A-Z' 'a-z' | tr -d ':' \
        | sed -n 's/.*sha-256 digest[^0-9a-f]*\([0-9a-f]\{64\}\).*/\1/p')
    [ -n "$digests" ] || return 1
    if printf '%s' "$certs" | grep -q 'Signer #1'; then
        digest=$(printf '%s' "$certs" | tr 'A-Z' 'a-z' | tr -d ':' \
            | sed -n 's/.*signer #1 certificate sha-256 digest[^0-9a-f]*\([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
    else
        digest=$(printf '%s' "$digests" | tail -n 1)
    fi
    [ -n "$digest" ] && [ "$digest" = "$PIN" ]
}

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
# SHA256SUMS on the release. An APK already carrying the pinned cert (a re-run) is kept; any other
# APK is re-signed and re-checked against the pin, or refused.
signed=0
for f in "$T"/*.apk; do
    [ -f "$f" ] || continue
    apk_has_pinned_cert "$f" && continue
    ./sign-release.sh "$f" "$f.signed" >/dev/null || die "signing $(basename "$f") failed"
    mv "$f.signed" "$f"
    apk_has_pinned_cert "$f" || die "$(basename "$f") does not carry the pinned release cert after signing"
    signed=1
done
if [ "$signed" = 1 ]; then
    # NUL-delimited, sorted, `--`: filenames with spaces/newlines stay intact.
    (cd "$T" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\0' | LC_ALL=C sort -z | xargs -0 sha256sum -- > SHA256SUMS) \
        || die "regenerating SHA256SUMS failed"
fi
# Verify everything locally FIRST, before any upload.
(cd "$T" && sha256sum -c --strict --quiet SHA256SUMS) || die "local assets do not match SHA256SUMS"
for f in "$T"/*.apk; do
    [ -f "$f" ] || continue
    apk_has_pinned_cert "$f" || die "$(basename "$f") lacks the pinned release cert"
done
if [ "$signed" = 1 ]; then
    # One upload per file: a failure names the file, and the check below catches any that did not land.
    for f in "$T"/*.apk; do
        [ -f "$f" ] || continue
        gh release upload "$TAG" --clobber "$f" || die "upload of $(basename "$f") to $TAG failed"
    done
    # SHA256SUMS goes LAST, so a reader never sees new hashes for old assets.
    gh release upload "$TAG" --clobber "$T/SHA256SUMS" || die "upload of SHA256SUMS to $TAG failed"
    # Re-download and verify before anything is copied into dist/.
    mkdir -p "$T/verify"
    gh release download "$TAG" -D "$T/verify" || die "re-download of $TAG for verification failed"
    rm -f "$T/verify/SHA256SUMS.sig"
    [ -f "$T/verify/SHA256SUMS" ] || die "re-downloaded $TAG has no SHA256SUMS"
    cmp -s "$T/verify/SHA256SUMS" "$T/SHA256SUMS" || die "re-downloaded SHA256SUMS differs from the verified local one"
    (cd "$T/verify" && sha256sum -c --strict --quiet SHA256SUMS) || die "re-downloaded assets do not match SHA256SUMS"
    for f in "$T/verify"/*.apk; do
        [ -f "$f" ] || continue
        apk_has_pinned_cert "$f" || die "re-downloaded $(basename "$f") lacks the pinned release cert"
    done
fi

# Every SHA256SUMS line must be a release asset with the same digest. Refuse before signing otherwise.
gh release view "$TAG" --json assets --jq '.assets[] | "\(.digest | ltrimstr("sha256:"))  \(.name)"' > "$T/assets"
while read -r h name; do
    grep -qxF "$h  $name" "$T/assets" || die "release $TAG lacks $name with hash $h (re-upload it, then run again)"
done < "$T/SHA256SUMS"

for f in "$T"/*; do
    name=$(basename "$f")
    [ "$name" = SHA256SUMS ] && continue
    [ "$name" = verify ] && continue
    [ "$name" = assets ] && continue
    if [ -f "dist/$name" ] && ! cmp -s "$f" "dist/$name"; then
        case "$name" in
            *[0-9].[0-9]*) die "dist/$name differs from the release" ;;
            *) mkdir -p dist/old && mv "dist/$name" "dist/old/$name.$(date +%Y%m%d%H%M%S)" ;;
        esac
    fi
    cp "$f" "dist/$name"
done

# Interactive confirmation in THIS script (never auto-answer sign-update.sh):
# the owner must type the exact tag. sign-update.sh then asks its own [y/N].
read -p "Type the tag $TAG to confirm signing SHA256SUMS for $TAG: " CONFIRM
[ "$CONFIRM" = "$TAG" ] || die "confirmation did not match $TAG; not signing"
tools/sign-update.sh "$TAG"

if [ -f dist/SHA256SUMS ] && ! cmp -s dist/SHA256SUMS "$T/SHA256SUMS"; then
    old=$(sed -n 's/.*typeon-client-\(.*\)\.apk$/\1/p' dist/SHA256SUMS | head -n1)
    mv dist/SHA256SUMS "dist/SHA256SUMS-${old:-old}.bak"
fi
cp "$T/SHA256SUMS" dist/SHA256SUMS
(cd dist && sha256sum -c --quiet SHA256SUMS) && echo "dist/ ready for $TAG"

# Own F-Droid repo (stable tags only): its index key stays on this machine, like the update key.
V=${TAG#v}
case "$V" in
    *-*) ;;
    *) if [ -d "$HOME/typeon-fdroid" ]; then tools/fdroid-repo.sh "$V"; else echo "no ~/typeon-fdroid: F-Droid repo not updated"; fi ;;
esac
