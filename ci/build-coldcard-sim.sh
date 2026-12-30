#!/usr/bin/env bash
# Build Coldcard's own simulator from the pinned firmware commit and copy only
# what the headless simulator needs to run. No firmware code is changed.
# Usage: ci/build-coldcard-sim.sh <out-dir> [commit]
# Then:  COLDCARD_FIRMWARE=<out-dir> python3 tests/run_all.py --only cc-regtest,cc-mixed
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 1 ] || { echo "usage: $0 <out-dir> [commit]" >&2; exit 2; }
out="$1"
rev="${2:-$(cat "$here/coldcard-firmware.pin")}"
[ ! -e "$out" ] || { echo "$out already exists" >&2; exit 2; }
src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT

git -C "$src" init -q
git -C "$src" remote add origin https://github.com/Coldcard/firmware.git
git -C "$src" fetch -q --depth 1 origin "$rev"
git -C "$src" checkout -q FETCH_HEAD
echo "firmware $(git -C "$src" rev-parse HEAD)"
git -C "$src" submodule update -q --init \
  external/ckcc-protocol external/libngu external/micropython external/mpy-qr
git -C "$src/external/libngu" submodule update -q --init

# The warning flags newer GCC needs, from the firmware's README (Ubuntu 24.04).
flags=""
if [ "$(uname)" = Linux ]; then
  flags="-Wno-error=dangling-pointer -Wno-error=enum-int-mismatch"
fi
make -C "$src/external/micropython/mpy-cross" CFLAGS_EXTRA="$flags"
make -C "$src/unix" setup CFLAGS_EXTRA="$flags"
make -C "$src/unix" ngu-setup
make -C "$src/unix" CFLAGS_EXTRA="$flags"

mkdir -p "$out/unix"
cp -RL "$src/shared" "$out/shared"
cd "$src/unix"
cp -L coldcard-mpy "$out/unix/coldcard-mpy"
cp -RL simulator.py bare.py sim_boot.py variant work ./*-images "$out/unix/"
test -x "$out/unix/coldcard-mpy"
du -sh "$out"
