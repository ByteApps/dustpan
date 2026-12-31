#!/usr/bin/env bash
# Build Coldcard's own simulator from the pinned firmware commit and copy only
# what the headless simulator needs to run. No firmware code is changed.
# Usage: ci/build-coldcard-sim.sh <out-dir> [commit]
# Then:  COLDCARD_FIRMWARE=<out-dir> python3 tests/run_all.py --only cc-regtest,cc-mixed
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 1 ] || { echo "usage: $0 <out-dir> [commit]" >&2; exit 2; }
out="$1"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
rev="${2:-$(cat "$here/coldcard-firmware.pin")}"
[ ! -e "$out" ] || { echo "$out already exists" >&2; exit 2; }
src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT

# The firmware's "make setup" fetches lwIP from git.savannah.gnu.org, which a Claude
# cloud session cannot reach. This is lwIP's own copy on GitHub; the commit hash is
# pinned by the firmware's submodule, so the source is the same.
n="${GIT_CONFIG_COUNT:-0}"
export GIT_CONFIG_COUNT=$((n + 1))
export "GIT_CONFIG_KEY_$n=url.https://github.com/lwip-tcpip/lwip.git.insteadOf"
export "GIT_CONFIG_VALUE_$n=https://git.savannah.gnu.org/r/lwip.git"

git -C "$src" init -q
git -C "$src" remote add origin https://github.com/Coldcard/firmware.git
git -C "$src" fetch -q --depth 1 origin "$rev"
git -C "$src" checkout -q FETCH_HEAD
echo "firmware $(git -C "$src" rev-parse HEAD)"
git -C "$src" submodule update -q --init \
  external/ckcc-protocol external/libngu external/micropython external/mpy-qr
git -C "$src/external/libngu" submodule update -q --init

# Newer compilers warn about the bundled MicroPython, and its build treats that
# as an error. Both lists are from the firmware's README.
flags=""
if [ "$(uname)" = Linux ]; then
  flags="-Wno-error=dangling-pointer -Wno-error=enum-int-mismatch"
elif [ "$(uname)" = Darwin ]; then
  flags="-Wno-unused-but-set-variable -Wno-array-bounds -Wno-error=unknown-warning-option -Wno-error=deprecated-non-prototype -Wno-error=bitwise-instead-of-logical -Wno-unterminated-string-initialization -Wno-gnu-folding-constant"
fi
make -C "$src/external/micropython/mpy-cross" CFLAGS_EXTRA="$flags"
cd "$src/unix"  # its Makefile uses $(PWD), so "make -C" does not work here
make setup CFLAGS_EXTRA="$flags"
make ngu-setup
make CFLAGS_EXTRA="$flags"

mkdir -p "$out/unix"
cp -RL "$src/shared" "$out/shared"
cp -L coldcard-mpy "$out/unix/coldcard-mpy"
cp -RL simulator.py bare.py sim_boot.py variant work ./*-images "$out/unix/"
test -x "$out/unix/coldcard-mpy"
du -sh "$out"
