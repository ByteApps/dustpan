# Tests, simulator, dev server, tools

## Running Tests

**Everything runs without the owner's Mac.** Every pull request runs 16 of the 19 suites; `testnet4.yml` runs the three
that send real testnet4 transactions (started by hand and by `release.yml`, never on a pull request). A fresh
Linux machine or Claude cloud session is set up by `ci/cloud-setup.sh --simulator`.

**Preferred: the orchestrating runner.** It encodes the ordering and collision rules
(unit ∥ comparison ∥ decoder tests, then the local-bitcoind suites — never concurrent with
the comparison, which may use the Pi — then the Coldcard-simulator suites strictly sequentially), detects
aborted-but-green runs (exit code + results line + Traceback scan), writes per-suite logs to
`tests/_logs/`, and prints a summary table:

```bash
python3 tests/run_all.py             # everything that runs locally
python3 tests/run_all.py --testnet4  # + the two real-testnet4 Coldcard suites
python3 tests/run_all.py --list      # show the plan / skip reasons
python3 tests/run_all.py --only unit,e2e
python3 tests/run_all.py --only security         # all its parts; clicks runs alone, after the others
python3 tests/run_all.py --only security-large   # one part: base, signing, large, clicks, backend, dialogs
```

The security suite runs in parts (`PARTS` at the end of `test_security_hardening.py`, `SECURITY_PARTS` in `run_all.py`, the matrix in
`ci.yml`); a new part must be added to all three, which the suite checks. A click-timing test that fails on a busy computer is rerun alone.

Individual suites:

```bash
# Unit tests — index.html (no bitcoind needed, ~15s)
python3 tests/test_psbt_builder.py

# Byte-for-byte comparison against Bitcoin Core (own throwaway regtest node, ~60s)
# On the Pi's node instead: python3 tests/run_all.py --only comparison --pi
python3 tests/test_core_tx_comparison.py

# E2E regtest tests (needs bitcoind + bitcoin-cli, ~120s)
python3 tests/test_regtest_e2e.py

# Connect-bridge tests (needs bitcoind + bitcoin-cli, ~30s)
# Bridges a regtest node started directly (not via server.py --regtest)
python3 tests/test_connect_mode.py

# Coldcard simulation tests (needs bitcoind + embit, ~120s)
python3 tests/test_coldcard_simulation.py

# Coldcard signing tests (simulator preferred: needs a built Coldcard/firmware
# checkout; COLDCARD_PHYSICAL=1 + a real MK4 for the original device flow)
python3 tests/_test_coldcard_regtest.py

# E2E testnet4 tests (needs funded wallet, ~30s)
python3 tests/test_testnet4_e2e.py

# E2E with visible browser
python3 tests/test_psbt_builder.py --headed
python3 tests/test_regtest_e2e.py --headed
python3 tests/test_testnet4_e2e.py --headed

# Recover testnet4 funds from a failed run
python3 tests/test_testnet4_e2e.py --recover
```

## Test Hook
When `window.__TEST_MODE__ = true` (set via `page.add_init_script`), internal functions are exposed on `window._fn`, the bitcoin library on `window._bitcoin`, and the ECC library on `window._ecc`. This also prevents regtest option removal when no server is detected. The test hook also exposes `window._ECPair` and `window._Buffer`.

## Testnet4 Browser Signing
The testnet4 E2E test signs PSBTs in the browser using ECPair (the page's own vendored `window._ECPair`; the CSP blocks a CDN). `sign_psbt_in_browser()` uses try/catch per input to skip non-matching inputs, enabling multi-wallet PSBT signing with a single function. Serial signing passes the partially-signed PSBT from key C to key D.

## Testnet4 Wallet Credentials
Loaded in order: CLI args (`--wif`, `--address`) > env vars (`TESTNET4_WIF`, `TESTNET4_ADDRESS`) > `settings.json`. For Claude Code, credentials are stored in `.claude/settings.local.json` under the `env` key. The `settings.json` file is in `.gitignore`.

## Coldcard Simulator
The `_test_coldcard_*` suites prefer the **Coldcard firmware's headless simulator** over a
physical device, via `tests/coldcard_sim.py`:
- Checkout of [Coldcard/firmware](https://github.com/Coldcard/firmware) at `COLDCARD_FIRMWARE`
  (default `~/Projects/coldcard-firmware`), built once with `make setup && make` in `unix/`.
  `ci/build-coldcard-sim.sh <out-dir>` builds a small one from the commit in `ci/coldcard-firmware.pin`; CI's
  required `coldcard` job uses it for `cc-regtest` and `cc-mixed` (`run_all.py --require`: a skip fails).
- `start_simulator(chain=…, model=…)` launches `unix/simulator.py --headless --segregate` as an
  `mk4` or `q1` (`COLDCARD_MODEL` sets the default) unless one already answers on its socket. It
  needs PySDL2 and Pillow installed, but opens no window. It switches chain over the simulator-only
  `EXEC` channel (`XRT` regtest / `XTN` testnet). `ckcc()` returns `["ckcc","-x",…]` in
  simulator mode. `Approver` presses `y` via `sim_keypress` while `ckcc sign` waits, so no
  human approval is needed. A simulator that was already running is left running.
- Uploads use 1024-byte blocks; larger ones stall the simulator on macOS.
- Stock firmware cannot sign Taproot inputs, so BIP86 is tested as an output only.
- `COLDCARD_PHYSICAL=1` forces the real device (original behaviour, human approves).
- The simulator's fixed test seed has xfp `0F056943`; the suites auto-detect it like a device.

## `ckcc addr` blocks the Coldcard USB interface
`ckcc addr -s -q <path>` returns the address to the CLI immediately, but the Coldcard's `show_address` protocol command displays the address on the device screen and waits for the user to dismiss it (press OK/X). While the address is displayed, the device is "busy" — any subsequent `ckcc` command (including `ckcc sign`) fails with "Coldcard is handling another request right now." There is no `--no-display` or `--silent` flag. The Coldcard tests use `ckcc pubkey` + local address derivation via embit instead to avoid blocking the device.

## Dev Server

```bash
# Static server (no regtest)
python3 -m http.server 8000

# Regtest server (starts bitcoind, mines 101 blocks)
python3 server/server.py 8000 --regtest

# Bridge an existing bitcoind instead of spawning one (any chain; cookie
# auth by default, or --rpcuser/--rpcpassword) -- see README's
# "Bridge a bare bitcoind" for the slow-scantxoutset/txindex caveats
python3 server/server.py 8000 --connect
python3 server/server.py 8000 --connect 192.168.1.50:8332 --rpcuser u --rpcpassword p
```

Configurations are in `.claude/launch.json`.

## `tools/sign-psbt.py` — PSBT Signing
Signs a PSBT file with a WIF private key. Outputs `<name>-signed.psbt` in the same directory (overwrites if exists). Requires `pip install embit`.

```bash
python3 tools/sign-psbt.py <psbt-file> <wif>
```

## `tools/qr-scanner.html` — QR Code Data Inspector
Web-based QR scanner that opens the camera and displays raw QR code data with format detection. Detects BBQr frames, binary/hex/base64 PSBTs, and raw transaction hex. Used to inspect Coldcard Q QR output. Open via `http://localhost:8000/tools/qr-scanner.html`.

## Dependencies

- Python 3 + Playwright (`pip install playwright && playwright install chromium`)
- [embit](https://github.com/nicolo-ribaudo/embit) (`pip install embit`) for `tools/sign-psbt.py` and Coldcard tests
- [ckcc-protocol](https://github.com/Coldcard/ckcc-protocol) (`pip install ckcc-protocol`) for real Coldcard MK4 tests
- Bitcoin Core v28.1 or newer (bitcoind + bitcoin-cli) for E2E tests
- No npm/node required at runtime — all JS dependencies are pre-built into `vendor/deps.js`/`vendor/jsqr.js` and loaded locally; node/npx is only needed to re-vendor (`tools/vendor-deps.py`)
- `psbt-decoder/` git submodule for the Transaction Preview (`git submodule update --init`)
