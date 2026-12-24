#!/usr/bin/env bash
# Stage an ALLOWLISTED copy of the sources the Flatpak Linux build needs.
#
# Why: the old manifest used `type: dir, path: ../..` (the whole worktree)
# with a denylist `skip:` list, so every file in the developer tree --
# including private/gitignored paths (.claude/, reviews/, HANDOFF*.md,
# trafficvis/, inspection-*, Mesaj*/Pil*/Test-Bulgulari*, dist/, build
# caches) -- was copied into the build sandbox unless someone remembered
# to add it to the skip list. This script replaces that denylist with an
# allowlist: ONLY the paths below are staged, so a new private file can
# never leak into a Flatpak source tree by default.
#
# What is staged (repo-relative layout preserved -- the Cargo path deps
# are relative, see below):
#   Linux/                                  minus packaging/, target*/
#     Cargo.toml path-deps (Linux/Cargo.toml:23,123-130):
#       p2p_messenger_android/app/src/main/cpp/rust       (the core crate)
#       .../rust/vendor/{tor-hsservice,tor-netdir,tor-chanmgr,
#                        tor-circmgr,tor-ptmgr}           ([patch] crates)
#       Linux/patched/jpegxl-src                          ([patch] crate,
#                                                          incl. libjxl/)
#     core Cargo.toml:24 path-dep:
#       typeon-crypto/                                    (6 dirs up from
#                                                          the rust/ dir)
#   pt-bin/linux-x86_64/lyrebird            gitignored binary the manifest
#                                           installs next to the app; copied
#                                           specially (not via git), and the
#                                           build fails if it is missing.
# Linux/build.rs needs nothing from Linux/packaging/ on Linux (the .ico
# embed is Windows-only), which is why packaging/ -- manifest included --
# stays out of the staged tree: editing the manifest then does not change
# the Flatpak source hash.
#
# Usage:
#   Linux/packaging/stage-sources.sh [output-dir]
# Default output: <repo>/typeon-stage  (the manifest points there).
# Re-run after EVERY source change: the staged tree is a snapshot, and
# flatpak-builder will happily build stale sources without it.
#
# Copy method: `git ls-files --cached` filtered to the allowlist dirs
# (file CONTENTS are taken from the working tree, so unstaged edits to
# tracked files are included; untracked files in the allowlist dirs are
# reported as a warning and NOT staged -- `git add` them first). Without
# git (or with TYPEON_STAGE_NO_GIT=1) it falls back to `cp -a` of the
# listed dirs with build-output dirs pruned.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd -- "$SCRIPT_DIR/../.." && pwd)

OUT=${1:-"$REPO/typeon-stage"}
# Canonicalise (resolves .. and symlinks in the existing prefix).
OUT=$(realpath -m -- "$OUT")

fail() { echo "stage-sources: error: $*" >&2; exit 1; }

[ -f "$REPO/Linux/Cargo.toml" ] || fail "cannot find Linux/Cargo.toml under $REPO (script must live in Linux/packaging/)"
[ -f "$REPO/typeon-crypto/Cargo.toml" ] || fail "cannot find typeon-crypto/Cargo.toml under $REPO"
[ -f "$REPO/p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml" ] || fail "cannot find the core crate Cargo.toml under $REPO"

# --- Safety: never rm -rf the repo, /, or a live source dir. -------------
case "$OUT" in
  ""|"/"|"$REPO"|"$HOME") fail "refusing output dir '$OUT'" ;;
esac
case "$OUT/" in
  "$REPO"/Linux/*|"$REPO"/typeon-crypto/*|"$REPO"/p2p_messenger_android/*)
    fail "output dir must not be inside a staged source dir: $OUT" ;;
  "$REPO"/*) ;;  # e.g. <repo>/typeon-stage (the default) is fine
  *) ;;           # outside the repo (e.g. a temp dir) is fine
esac
case "$REPO/" in
  "$OUT"/*) fail "output dir must not be an ancestor of the repo: $OUT" ;;
esac

ALLOW_DIRS=(
  "Linux"
  "typeon-crypto"
  "p2p_messenger_android/app/src/main/cpp/rust"
)

# Paths inside an allowlisted dir that are never build inputs.
excluded() {
  case "/$1/" in
    */target/*|*/target-sdk/*|*/.flatpak-builder/*) return 0 ;;
    /Linux/packaging/*) return 0 ;;  # manifest lives here; keep it out (see header)
    *) return 1 ;;
  esac
}

echo "stage-sources: staging allowlisted sources -> $OUT"

# Clean slate (guarded above).
rm -rf -- "$OUT"
mkdir -p -- "$OUT"

count=0
if command -v git >/dev/null 2>&1 && [ -z "${TYPEON_STAGE_NO_GIT:-}" ] \
   && git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  # --- git mode: tracked files only, contents from the working tree. -----
  tmp=$(mktemp)
  trap 'rm -f -- "$tmp"' EXIT
  git -C "$REPO" ls-files --cached -- "${ALLOW_DIRS[@]}" > "$tmp"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    excluded "$f" && continue
    # Still in the index but already deleted from the worktree (a removal
    # not yet committed): nothing to stage for it.
    [ -e "$REPO/$f" ] || continue
    mkdir -p -- "$OUT/$(dirname -- "$f")"
    cp -a -- "$REPO/$f" "$OUT/$f"
    count=$((count + 1))
  done < "$tmp"

  # Untracked (non-ignored) files inside the allowlist dirs are NOT staged.
  untracked=$(git -C "$REPO" ls-files --others --exclude-standard -- "${ALLOW_DIRS[@]}" || true)
  shown=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    excluded "$f" && continue
    case "$f" in Linux/packaging/*) continue ;; esac
    if [ "$shown" -eq 0 ]; then
      echo "stage-sources: warning: untracked files in allowlisted dirs are NOT staged (git add them):" >&2
      shown=1
    fi
    echo "  $f" >&2
  done <<EOF2
$untracked
EOF2
else
  # --- fallback: cp -a of the allowlist dirs, build outputs pruned. ------
  echo "stage-sources: git unavailable (or TYPEON_STAGE_NO_GIT=1), using cp -a fallback" >&2
  for d in "${ALLOW_DIRS[@]}"; do
    [ -d "$REPO/$d" ] || fail "allowlisted dir missing: $d"
    mkdir -p -- "$OUT/$(dirname -- "$d")"
    cp -a -- "$REPO/$d" "$OUT/$d"
  done
  # Prune build outputs / cache that cp -a just brought along.
  rm -rf -- "$OUT/Linux/packaging" "$OUT/Linux/target" "$OUT/Linux/target-sdk" \
            "$OUT/typeon-crypto/target" \
            "$OUT/p2p_messenger_android/app/src/main/cpp/rust/target"
  find "$OUT" -name .flatpak-builder -type d -prune -exec rm -rf {} + 2>/dev/null || true
  count=$(find "$OUT" -type f | wc -l)
fi

# --- Tor bridge PT: gitignored binary, required by the manifest. ---------
LYREBIRD_SRC="$REPO/pt-bin/linux-x86_64/lyrebird"
[ -f "$LYREBIRD_SRC" ] || fail "pt-bin/linux-x86_64/lyrebird missing (run tools/fetch-pt-binaries.sh); the Flatpak build requires it"
mkdir -p -- "$OUT/pt-bin/linux-x86_64"
cp -a -- "$LYREBIRD_SRC" "$OUT/pt-bin/linux-x86_64/lyrebird"
count=$((count + 1))

# --- Sanity checks on the staged tree. -----------------------------------
for req in \
  "Linux/Cargo.toml" "Linux/Cargo.lock" "Linux/build.rs" \
  "Linux/data/com.p2p.messenger.Typeon.desktop" \
  "Linux/src/main.rs" "Linux/src/lang/tr.json" \
  "Linux/patched/jpegxl-src/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/src/lib.rs" \
  "p2p_messenger_android/app/src/main/cpp/rust/vendor/tor-hsservice/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/vendor/tor-netdir/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/vendor/tor-chanmgr/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/vendor/tor-circmgr/Cargo.toml" \
  "p2p_messenger_android/app/src/main/cpp/rust/vendor/tor-ptmgr/Cargo.toml" \
  "typeon-crypto/Cargo.toml" "typeon-crypto/src/lib.rs" \
  "pt-bin/linux-x86_64/lyrebird"; do
  [ -f "$OUT/$req" ] || fail "staged tree is missing required file: $req"
done

forbidden=$(find "$OUT" \( -name .git -o -name .flatpak-builder -o -name target -o -name target-sdk \) -print 2>/dev/null | head -n 5)
[ -z "$forbidden" ] || fail "forbidden paths staged (build output/cache): $forbidden"

size=$(du -sh -- "$OUT" | cut -f1)
echo "stage-sources: staged $count files ($size) in $OUT"
echo "stage-sources: next: cd Linux/packaging && flatpak-builder ... com.p2p.messenger.Typeon.yml"
