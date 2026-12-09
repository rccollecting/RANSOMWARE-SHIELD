#!/usr/bin/env bash
# Installs the gitleaks CLI (linux x64) into $1 (default: ./.tools/bin).
# Verifies the tarball against the checksums file published with the release
# AND against the hash pinned below (checked by hand against that file).
# To bump: change VERSION and EXPECTED_SHA256 together.
set -euo pipefail

VERSION="8.30.1"
EXPECTED_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
dest="${1:-.tools/bin}"
asset="gitleaks_${VERSION}_linux_x64.tar.gz"
base="https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset"
curl -fsSL --retry 3 -o "$tmp/checksums.txt" "$base/gitleaks_${VERSION}_checksums.txt"

(cd "$tmp" && grep -F " $asset" checksums.txt | sha256sum -c -)
echo "$EXPECTED_SHA256  $tmp/$asset" | sha256sum -c -

mkdir -p "$dest"
tar -xzf "$tmp/$asset" -C "$dest" gitleaks
"$dest/gitleaks" version
