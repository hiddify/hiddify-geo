#!/bin/sh
# Refresh the ru-direct snapshot to the latest release, for a pull request: the diff of
# ru/ru-direct.json is what gets reviewed, since every domain in it leaves the tunnel.
set -eu
cd "$(dirname "$0")/.."
sha=$(curl -fsSL https://api.github.com/repos/kyoresuas/ru-direct/commits/release | sed -n 's/^  "sha": "\(.*\)",$/\1/p')
[ -n "$sha" ] || { echo "no release commit" >&2; exit 1; }
curl -fsSL -o ru/ru-direct.json "https://raw.githubusercontent.com/kyoresuas/ru-direct/$sha/ru-standard.singbox.json"
echo "$sha" > ru/ru-direct.source
git diff --stat -- ru/
