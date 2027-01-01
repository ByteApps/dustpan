#!/usr/bin/env bash
# Install what tests/run_all.py needs on a fresh Ubuntu 24.04 x86_64 machine: a
# Claude cloud session or a CI runner. Safe to run again; finished parts are skipped.
# Usage: ci/cloud-setup.sh [--simulator]   (also builds the Coldcard simulator and
#        Passport Prime's signer, minutes)
#
# Hosts it needs: pypi.org, files.pythonhosted.org, github.com, the Ubuntu archive,
# bitcoincore.org, and Playwright's download hosts (cdn.playwright.dev,
# playwright.download.prss.microsoft.com). In a Claude cloud environment, add the last three.
# Prime's signer also needs Rust (see ci/build-prime-signer.sh), index.crates.io and static.crates.io.
# The tests themselves mock mempool.space; only the testnet4 suites reach it.
# It never reads or stores a key.
set -euo pipefail

cd "$(dirname "$0")/.."
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "for Linux x86_64 only; see README, Prerequisites" >&2; exit 2; }
sudo=""; [ "$(id -u)" = 0 ] || sudo="sudo"
version="$(sed -n 's/^ *BITCOIN_VERSION: *"\{0,1\}\([0-9.]*\)"\{0,1\}.*/\1/p' .github/workflows/ci.yml | head -1)"
[ -n "$version" ] || { echo "BITCOIN_VERSION not found in ci.yml" >&2; exit 1; }

[ -f psbt-decoder/index.html ] || git submodule update --init

python_packages() {
  # Ubuntu's own Python refuses packages outside a venv; a CI runner's does not know the option's need.
  # Its setuptools also fails to build pyaes (for ckcc-protocol); PEP 517 builds with a fresh one.
  PIP_BREAK_SYSTEM_PACKAGES=1 PIP_USE_PEP517=1 python3 -m pip install -q playwright==1.66.1 embit==0.8.0 PyYAML==6.0.3 \
    "ckcc-protocol[cli]==1.5.0" PySDL2==0.9.17 pysdl2-dll==2.32.10 pillow==12.1.1
  python3 -m playwright install --with-deps chromium
}

bitcoin_core() {
  if bitcoind --version 2>/dev/null | head -1 | grep -qF "v$version"; then return; fi
  local dir name="bitcoin-$version-x86_64-linux-gnu.tar.gz" pin="$PWD/ci/bitcoin-core-$version-x86_64-linux-gnu.sha256"
  dir="$(mktemp -d)"
  curl -fsSL -o "$dir/$name" "https://bitcoincore.org/bin/bitcoin-core-$version/$name"
  # The in-repo pin only: never a checksum from the host that served the file.
  (cd "$dir" && sha256sum -c "$pin" && tar -xzf "$name")
  $sudo install "$dir/bitcoin-$version/bin/bitcoind" "$dir/bitcoin-$version/bin/bitcoin-cli" /usr/local/bin/
  rm -rf "$dir"
}

bitcoin_core & core=$!
python_packages
wait "$core"

if [ "${1:-}" = "--simulator" ]; then
  out="${COLDCARD_FIRMWARE:-$PWD/.coldcard-sim}"
  if [ ! -e "$out" ]; then
    $sudo apt-get update -q
    $sudo apt-get install -yq build-essential autoconf automake libtool libffi-dev pkg-config
    ci/build-coldcard-sim.sh "$out"
  fi
  echo "simulator: export COLDCARD_FIRMWARE=$out"
  signer="${PRIME_SIGNER:-$PWD/.prime-signer}"
  # Everything else works without it, and "run_all.py --require" (CI) fails when it is missing.
  [ -e "$signer" ] || ci/build-prime-signer.sh "$signer" \
    || echo "Passport Prime's signer was not built (see above): cc-mixed leaves its scenarios out" >&2
fi
bitcoind --version | head -1
python3 tests/run_all.py --list
