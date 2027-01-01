#!/usr/bin/env bash
# Downloads the pinned Claude Code to <new-dir>/package/claude. Only the program itself: no npm, no install script.
# For review.yml, and for ci.yml, which tests it with the suite review-gate.
set -euo pipefail
VER=2.1.358
TARBALL="claude-code-linux-x64-${VER}.tgz"
PIN="$(cd "$(dirname "$0")" && pwd)/claude-code-${VER}-linux-x64.sha256"
mkdir "$1"
cd "$1"
curl -fsSL --retry 3 -o "$TARBALL" "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/${TARBALL}"
# Against the pin in this repository only, never a checksum from the host that served the file.
sha256sum -c "$PIN"
tar -xzf "$TARBALL" package/claude
rm "$TARBALL"
