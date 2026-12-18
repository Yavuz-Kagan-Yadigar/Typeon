#!/bin/sh
# Adds a release's signed client APK to the own F-Droid repo and publishes it.
#   tools/fdroid-repo.sh 9.5.0
# Repo: ~/typeon-fdroid (keystore.p12 + config.yml there are private, never committed),
# served by GitHub Pages from github.com/Yavuz-Kagan-Yadigar/Typeon-fdroid.
# The server APK (>100 MB) is over GitHub's file limit, so only the client is listed.
# fdroidserver (pipx) rejects APKs signed with a v3 rotation lineage ("APK signatures have
# different certificates"); the local copy is patched to accept them when a v3 signer exists.
set -eu
V=${1:?usage: $0 <version>}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export JAVA_HOME=${JAVA_HOME:-$HOME/tools/jdk-21} ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
export PATH="$JAVA_HOME/bin:$PATH"
cd "$HOME/typeon-fdroid"
cp "$ROOT/dist/typeon-client-$V.apk" repo/
fdroid update
git add -A
git commit -qm "Typeon $V"
git push -q
echo "Published Typeon $V"
