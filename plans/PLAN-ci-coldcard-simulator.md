# Run the Coldcard simulator suites in CI

Status: DESIGNED (2026-12-29). Nothing here is built yet.

## Goal

Every pull request runs real Coldcard firmware against Dustpan, with no local machine involved.
Today CI runs `cc-sim`, which signs with Bitcoin Core standing in for a Coldcard. It could not catch
the v1.2.0 bug where a Coldcard refused any sweep back to a nested SegWit address: only the
firmware's own checks reject that.

## Decision: strip files, not functionality

Build upstream firmware at a pinned commit and keep only what the headless simulator needs to run.
Do not remove or stub firmware code. The value is in its real validation ("Missing redeem script",
"Deception regarding change output"), and a trimmed fork would need merging on every release.

Measured on this Mac (2026-12-29, firmware `8ba875bd`):

| | Full checkout | Stripped bundle |
|---|---|---|
| Size | 1.2 GB after build | 4.6 MB (2.2 MB compressed) |
| Time to get it | about 4.5 min fetching submodules, 40 s compiling | restored from cache |
| `cc-regtest` | pass | pass |
| `cc-mixed`, sweeps A, F and G on MK4 and Q1 | pass | pass, 3 of 3 runs |

The bundle is `unix/{coldcard-mpy,simulator.py,bare.py,sim_boot.py,variant,work,*-images}` plus
`shared/` with its symlinks resolved. Tests find it through the existing `COLDCARD_FIRMWARE`
variable, so the suites need no changes. `shared/` links into the `ckcc-protocol` submodule, so
the build must initialise that one too.

## Steps

1. **`ci/coldcard-firmware.pin`**: the firmware commit. Submodule commits follow from it.
2. **`ci/build-coldcard-sim.sh <out-dir>`**: clone at the pin, build, copy the bundle. The same
   script works locally. On Ubuntu it needs `build-essential autoconf libtool libffi-dev pkg-config`
   and the `MPY_CFLAGS` warning flags from the firmware README.
3. **New CI job `coldcard`** on `ubuntu-latest`:
   - restore the bundle with `actions/cache`, keyed on the pin and the build script's hash; build it
     only on a miss
   - install Bitcoin Core, Playwright, `embit`, `ckcc-protocol`, `PySDL2`, `pysdl2-dll` and `Pillow`,
     all pinned (`simulator.py` imports SDL even when headless)
   - run `python3 tests/run_all.py --only cc-regtest,cc-mixed`
4. **No silent skips.** Add `--require` to `run_all.py`: a selected suite that would SKIP then fails.
   A missing simulator currently looks green, which is how these suites went unrun.
5. **Add `coldcard` to `all-checks-passed`.**
6. **Prove it catches the bug.** On a throwaway branch, put back the old output code. The job must go
   red with "Missing redeem script".
7. **Weekly run against firmware `master`**, not required for merging, to learn about upstream
   changes early. The headless launcher changed once already and broke our tests quietly.

## Rules

- No secrets, read-only token, actions pinned by SHA, as in the existing workflow. Safe for forks.
- Do not commit the bundle or attach it to a release. The firmware licence is MIT with the Commons
  Clause; building it in CI avoids redistributing it.

## What stays out of the pull request job

| Suite | Why | Where instead |
|---|---|---|
| `cc-testnet4`, `cc-website` | Need a funded key and public testnet4. A key in PR jobs could leak through a fork | Manual or nightly workflow with a protected environment. `cc-mixed` already covers the same browser flow on regtest |
| `comparison` | Uses the Pi's node | Can move to CI's own Bitcoin Core; separate change |
| Real devices, Coldcard Q camera and QR | Hardware | Before each release, by hand |

## Later

Other vendors have emulators (Trezor, and Ledger's Speculos). Adding them needs its own signing
driver per vendor. Not investigated yet.

## Open risks

- The Linux build has not been run: Docker is not running on this Mac. Step 2 on a CI branch is the first
  real test. The firmware README documents Ubuntu 20.04 and 24.04.
- `make setup` fetches every MicroPython submodule. Fetching only the needed ones should cut the
  4.5 minutes; it matters only on a cache miss.
- Uploads above 1024 bytes per block stall the simulator on macOS. The tests use 1024; Linux may
  behave differently.

## Already in place

A repository rule on `main` requires `All checks passed`, so adding `coldcard` to that job (step 5)
is enough to make it block merging.
