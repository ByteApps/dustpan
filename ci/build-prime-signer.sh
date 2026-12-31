#!/usr/bin/env bash
# Build tests/prime-signer: Passport Prime's own checking and signing code (Foundation's
# ngwallet, at the commit KeyOS uses) as a small program. Everything it downloads is
# pinned by tests/prime-signer/Cargo.lock. Takes about 2 minutes.
# Usage: ci/build-prime-signer.sh <out-file>
# Then:  PRIME_SIGNER=<out-file> python3 tests/run_all.py --only cc-mixed
#        (not needed for .prime-signer in the repository's root, the default)
#
# Needs a C compiler and Rust 1.92 or newer (GitHub's ubuntu-24.04 image has 1.100.1), and
# these hosts: github.com, index.crates.io, static.crates.io.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 1 ] || { echo "usage: $0 <out-file>" >&2; exit 2; }
out="$1"
[ ! -e "$out" ] || { echo "$out already exists" >&2; exit 2; }
command -v cargo >/dev/null || PATH="$PATH:$HOME/.cargo/bin"
command -v cargo >/dev/null || { echo "cargo not found: install Rust, https://rustup.rs" >&2; exit 2; }
command -v cc >/dev/null || { echo "cc not found: install a C compiler" >&2; exit 2; }

target="$(mktemp -d)"
trap 'rm -rf "$target"' EXIT
cargo --version
cargo build --release --locked --manifest-path "$here/../tests/prime-signer/Cargo.toml" --target-dir "$target"
mkdir -p "$(dirname "$out")"
cp "$target/release/prime-signer" "$out"
ls -lh "$out"
