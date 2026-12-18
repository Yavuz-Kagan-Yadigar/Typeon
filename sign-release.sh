#!/bin/sh
# Re-signs a release APK with the private key through the v3 rotation lineage.
# Gradle leaves release unsigned; the tracked debug key is only the OLD signer
# of the lineage (installs from before the rotation), Android 9+ then accepts
# only the private key for updates. Client and server app alike.
# Usage: sign-release.sh in.apk out.apk
# TYPEON_RELEASE_CERT_SHA256 (64 lowercase hex) is REQUIRED: no release-cert
# hash is pinned in this repo, so the printed signer digest is asserted
# against that env pin and this script refuses to sign out anything else.
set -eu
die() { echo "sign-release: REFUSED: $*" >&2; exit 1; }
# Env pin wins; else the local file next to the signing key (not in the repo).
PIN=${TYPEON_RELEASE_CERT_SHA256:-$(cat "${TYPEON_SIGNING:-$HOME/.config/typeon-signing}/release-cert.sha256" 2>/dev/null | tr -d "[:space:]")}
export TYPEON_RELEASE_CERT_SHA256="$PIN"
[ -n "$PIN" ] || die "TYPEON_RELEASE_CERT_SHA256 not set (no pinned release cert in repo)"
case $PIN in
    *[!0-9a-f]*) die "TYPEON_RELEASE_CERT_SHA256 must be lowercase hex" ;;
esac
[ "${#PIN}" -eq 64 ] || die "TYPEON_RELEASE_CERT_SHA256 must be 64 hex chars"
# apksigner and keytool need java on PATH: take it from JAVA_HOME, else the JDK in ~/tools.
if ! command -v java >/dev/null 2>&1; then
    JAVA_HOME=${JAVA_HOME:-$HOME/tools/jdk-21}
    export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
fi
K="${TYPEON_SIGNING:-$HOME/.config/typeon-signing}"
# the newest installed build-tools.
B="$(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}"/build-tools/*/ | sort -V | tail -1)"
D="$(dirname "$0")/p2p_messenger_android/app/debug.keystore"
# Debug keystore password via a 0600 pass file (mktemp is 0600), never argv
# (an inline pass: value would show it in the process list). Trap-cleaned.
PASSFILE=$(mktemp)
trap 'rm -f "$PASSFILE"' EXIT INT TERM
printf 'android\n' > "$PASSFILE"
chmod 600 "$PASSFILE"
# --rotation-min-sdk-version 28: the default (33) left Android 9-12 on the
# tracked debug key.
"$B/apksigner" sign --out "$2" --rotation-min-sdk-version 28 --v4-signing-enabled false \
  --ks "$D" --ks-key-alias androiddebugkey --ks-pass "file:$PASSFILE" \
  --next-signer --ks "$K/typeon-release.jks" --ks-key-alias typeon --ks-pass "file:$K/pass.txt" \
  --lineage "$K/lineage.bin" "$1"
CERTS=$("$B/apksigner" verify --print-certs "$2") || die "output APK does not verify"
printf '%s\n' "$CERTS"
# Assert the printed certificate SHA-256 equals the pin. Empirically (build-tools
# 36.0.0, lineage-signed release APK) apksigner prints only the current signer,
# as "Signer #1 certificate SHA-256 digest", so take that block's digest FIELD
# first; fall back to the last digest when no Signer #1 block is present. A pin
# elsewhere in the output does not count, and no substring grep.
DIGESTS=$(printf '%s' "$CERTS" | tr 'A-Z' 'a-z' | tr -d ':' \
    | sed -n 's/.*sha-256 digest[^0-9a-f]*\([0-9a-f]\{64\}\).*/\1/p')
[ -n "$DIGESTS" ] || die "no SHA-256 signer digest in apksigner output"
if printf '%s' "$CERTS" | grep -q 'Signer #1'; then
    DIGEST=$(printf '%s' "$CERTS" | tr 'A-Z' 'a-z' | tr -d ':' \
        | sed -n 's/.*signer #1 certificate sha-256 digest[^0-9a-f]*\([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
else
    DIGEST=$(printf '%s' "$DIGESTS" | tail -n 1)
fi
[ -n "$DIGEST" ] || die "no Signer #1 SHA-256 digest in apksigner output"
[ "$DIGEST" = "$PIN" ] || die "signer cert SHA-256 $DIGEST != pinned $PIN"
