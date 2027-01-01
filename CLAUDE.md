# Dustpan

Single-page web app (formerly Bitcoin Address Sweeper) for sweeping Bitcoin addresses across hardware wallets, hot wallets, and paper wallets into a single transaction using PSBTs (BIP 174).

## Architecture

- **`index.html`** — The page shell: markup, the inline `<style>` block, and a strict meta Content Security Policy (see "Content Security Policy" below) — it carries almost no JS of its own, just the `<script src>` tags that load it. **`app.js`** — the entire frontend logic (the whole app: PSBT creation/signing/broadcast, HD import, QR scan/display, etc.), loaded as `<script type="module" src="app.js"></script>`. It used to be inline in index.html; it was extracted verbatim so a meta CSP (which forbids inline scripts) could be added — see "Content Security Policy". Uses bitcoinjs-lib v7.0.1, bip32 v5.0.1, bs58check v3.0.1, ecpair v3.0.0, bbqr v1.2.0 (splitQRs/joinQRs), jsQR v1.4.0, and custom `qr_generator.js`. **No CDN imports** — the page handles WIF private keys, so every dependency is vendored into `vendor/deps.js`, a single local, hash-verified bundle built only from pinned npm tarballs (`vendor/pins.json` + `vendor/MANIFEST`) by `tools/vendor-deps.py`; `tools/vendor-deps.py --verify` re-checks every tarball hash and rebuilds the bundle to prove it reproduces byte-for-byte from those pins, and `tools/audit-vendor.py` is a separate pattern scan of the built bundle for network/exfil/dynamic-code primitives (fetch, eval, Function, etc.) — neither command diffs the bundle against its vendored source. Never reintroduce a CDN import. Upgrade a pin only deliberately, with `python3 tools/vendor-deps.py --bump pkg@version` followed by the full unit suite. Dark theme with CSS variables matching bitcoin-gift-paper-wallet (frosted glass cards, gradient background, Bitcoin orange accents). Step indicator wizard UI with dynamic step flow. Includes a donate button (`#donateBtn`) linking to `donate.html` — its click handler lives in `app.js`, not an inline `onclick=""`, because the CSP forbids that.
- **`donate.html`** + **`donate.js`** — Dark-themed donation page with QR code, clickable Bitcoin address, and link to ₿itcoin Gift Paper Wallet. Its small inline script (renders the QR to canvas) was likewise extracted to `donate.js` so the page could carry its own meta CSP.
- **`qr_generator.js`** — Custom pure-JS QR code generator (shared with bitcoin-gift-paper-wallet project). Supports versions 1–20, EC levels L/M/Q/H, alphanumeric + byte + numeric modes. Replaces the `qrcode-generator@1.4.4` CDN dependency. API: `QRGenerator.generateQR(text, ecLevel)` returns a boolean[][] matrix.
- **`ur_decoder.js`** — our own decoder and encoder for UR animated QR codes (Blockchain Commons), which SeedSigner and Passport Prime show for a signed PSBT and scan for an unsigned one. No dependencies, never touches keys. `URDecoder.create()` gives `receive(text)` and `reset()`; `handleURPart()` in `app.js` uses it, and the PSBT then goes through the same checks as any upload. Limits: 2 MB, 4,000 parts. `URDecoder.createEncoder(bytes)` gives `total` and `next()`: upper-case `crypto-psbt` frames (SeedSigner does not know `psbt`), the plain parts and then mixed ones for ever, 200 bytes per frame, up to 500 when that would make more than 100 parts. So above 1,999,995 bytes it makes more than the 4,000 parts that our own decoder takes. A damaged frame keeps the progress; two frames in a row of another message switch to it. Reset in `startQrScanner()`/`stopQrScanner()`. Vectors in `tests/fixtures/ur_vectors.json`, made with SeedSigner's encoder by `make_ur_vectors.py`; never copy SeedSigner's `ur2` (BSD-2-Clause-Patent).
- **`vendor/`** — the vendored dependency bundle: `deps.js` (GENERATED, sets frozen `window.__vendor`), `jsqr.js` (standalone UMD, sets `window.jsQR`, used by `tools/qr-scanner.html`), `pins.json` (source of truth: package versions + tarball hashes), `MANIFEST` (build record), `entry.mjs` (the esbuild entry point `deps.js` is built from). Never hand-edit `deps.js`, `jsqr.js`, or `MANIFEST` — regenerate via `tools/vendor-deps.py`.
- **`tools/vendor-deps.py`** — builds `vendor/deps.js`/`vendor/jsqr.js` from `vendor/pins.json` via esbuild, hash-verifying every tarball against the pin before bundling. `--verify` re-checks pins without rebuilding; `--bump pkg@version` re-pins a single package (new tarball hash fetched and cross-checked against the npm registry) and rebuilds.
- **`tools/audit-vendor.py`** — a heuristic pattern scan (not a diff against source) of the built `vendor/deps.js`/`vendor/jsqr.js` for network/exfil/dynamic-code primitives (`fetch(`, `eval(`, `Function(`, `WebSocket`, `navigator.`, etc.), hard-failing on any unallowlisted hit; a separate small pattern table applies to first-party files (`index.html`, `app.js`, `qr_generator.js`, `donate.js`, `tools/qr-scanner.html`, `tools/qr-scanner.js`).
- **`server/server.py`** — Local dev server / node bridge with three modes, tracked in a module-level `_mode` ("static" | "regtest" | "connect"): **static** (default) is a plain file server, no node, mainnet/testnet4 hit mempool.space directly from the browser; **`--regtest`** spawns and OWNS a throwaway bitcoind (`RegtestNode` class) with a faucet and auto-mining — the RPC port is 18443 unless something already holds it (e.g. the SSH tunnel to the Pi's node), then a free port, override with `PSBT_REGTEST_RPC_PORT`; **`--connect [host[:rpcport]]`** (`ConnectNode` class) bridges an EXISTING bitcoind the user already runs (any chain) instead — no spawn, no teardown, no datadir creation, for node-runners without electrs. `--chain {mainnet,testnet4,regtest}` defaults to auto-detect (`resolve_connect_node()` probes each candidate chain's own default port/cookie path — mainnet 8332, testnet4 48332, regtest 18443 — via `getblockchaininfo`, since bitcoin-cli's `-chain=` flag is a client-side hint, not something the live daemon validates); auth is `--rpccookie <file>` (default: the chain's standard cookie path under the platform datadir — macOS `~/Library/Application Support/Bitcoin`, Linux `~/.bitcoin`; regtest/testnet4 subdirs) or `--rpcuser`/`--rpcpassword`. Both node classes share the same `_cli`/`_cli_json` seam so the request handlers don't care which mode they're serving. `/api/health` reports `{"status":"ok","mode":...,"chain":...,"regtest":<bool, back-compat>}` — static mode no longer flips the frontend's `serverMode` (only `mode: "regtest"|"connect"` does; a legacy response with just `regtest: true` and no `mode` is still treated as regtest). Connect-mode specifics: `/address/:addr/utxo` runs `scantxoutset` (no address index) with a generous 600s subprocess timeout and a 60s per-address in-memory cache (`_utxo_cache`) so the UI's repeated fetches don't re-scan; `/tx/:txid/hex` needs the node's `txindex=1` for an arbitrary mainnet/testnet4 tx, and returns bitcoin-cli's own error body on failure; `POST /tx` broadcasts with **no** auto-mine (that stays a `--regtest`-spawn-only convenience); `/v1/fees/recommended` maps `estimatesmartfee` at targets 1/3/6/144 onto the mempool.space preset shape (`minimumFee` reuses the 144-block estimate), falling back to the flat `1` sat/vB used everywhere else on regtest (no real fee market there) or on any estimate failure; `/api/faucet`/`/api/mine` are refused (400, "requires --regtest mode") in both connect and static modes. Like the three test-local HTTP servers, `ReusableTCPServer` overrides `handle_error` to swallow `BrokenPipeError`/`ConnectionResetError` — a browser dropping a connection mid-transfer is routine, and the default traceback trips `run_all.py`'s aborted-run Traceback scan (a green run was flagged FAIL) — and threads every request (`process_request`), which matters more than ever now that a connect-mode `scantxoutset` call can run for minutes without blocking other requests. Tests read the real regtest port from `/api/health` (`rpc_port`).
- **`server/server.py` access rules** — listens on 127.0.0.1; `--lan` listens everywhere with no authentication, but accepts only IP-address or localhost `Host` headers (blocks DNS rebinding). `/api/*` answers only the server's own page (same host and port) and programs that are not browsers; pages of other local programs get 403, on GET too (`Sec-Fetch-Site`), unless `--allow-origin http://localhost:3000` admits them (an exact origin; a `*` anywhere is refused at start). bitcoind allows one `scantxoutset` at a time, so scans take a lock and retry "already in progress" for up to 60 s. At most 8 `bitcoin-cli` processes run at once (`_run_cli()`). Request lines are written by a separate thread and dropped when nobody reads stderr: a full pipe used to stop the whole server after some 650 requests. `/tx/:txid/hex` answers 404 only when the node does not know the transaction, else 500, because the page does not retry a 404. `POST /tx` answers 400 only when the node itself refused (bitcoin-cli then prints `error code: …`), 504 after a timeout and 502 for any other failure (connection dropped, node stopped), because the outcome is then open. Its error text names the command, never the transaction (`_TX_COMMANDS`). RPC credential variables are read only with `--connect` and without `--rpccookie`.
- **`tests/test_psbt_builder.py`** — unit tests using Playwright (Python sync API). Tests core functions, DOM interactions, PSBT creation, xpub derivation, output percentage/wipe behavior, QR code display, `isExtendedKey`, `pubkeyToAddress`, `handleScannedQR`, PSBT accumulator, WIF detection, step indicator wizard, dynamic step layout, tip section, fetch QR scanner, resetAll, clickable steps, network switch warning, the vendored-dependency regression guard (zero CDN/third-party requests, static no-CDN guard on `index.html`/`tools/qr-scanner.html`, `window.__vendor` contract vs. `vendor/pins.json`, and `tools/qr-scanner.html`'s vendored jsQR), the offline build (builds `dist/dustpan-offline.html` fresh via `tools/build-offline.py`, loads it over **`file://`** — the real Tails scenario, not `http://` — and asserts zero network requests at load and after a full create+preview interaction, the hidden fetch UI + OFFLINE badge, an end-to-end manual-entry PSBT creation, and the srcdoc-composed Transaction Preview rendering and reporting its height), the Content Security Policy (static: the meta CSP tag exists and `script-src` has no `'unsafe-inline'`, no inline `<script>` body remains in `index.html`, the offline build's CSP has `connect-src 'none'`; runtime: a cross-origin `fetch()` run in page context rejects while a same-origin `fetch()` to a 404 path does not throw, and `window._fn` still exposes — proving `app.js` and the test hook survived the extraction), and the Custom Backend feature (override precedence incl. regtest+serverMode, per-network independence, persistence across reload, `resetAll()` leaves it alone, origin allowlist accept/reject incl. the why/how rejection message, the `/v1/fees/recommended` → `/fee-estimates` fallback synthesis and total-failure behavior, and a static guard that the CSP `connect-src` carries exactly the four new localhost entries).
- **`tools/build-offline.py`** — builds `dist/dustpan-offline.html` (gitignored), one self-contained file for Tails/air-gapped use — see "Offline Build (Tails)" below and the README's "Offline build (Tails)" section. Inlines `app.js`, `vendor/deps.js`, `qr_generator.js`, and `assets/favicon.svg` (as a data: URI) into `index.html`; composes the `psbt-decoder` submodule's own files (its `index.html` structure + `css/style.css` + the nine `js/*.js`, all read **verbatim** — the submodule is never modified) into one document, base64-encodes it, and drops it into index.html's `<script type="text/plain" id="offlineDecoderDoc">` slot; injects `window.__OFFLINE_BUILD__ = true`; swaps the online CSP meta tag's `content="..."` for the offline variant (`connect-src 'none'`, `script-src`/`style-src` `'unsafe-inline'` — see "Content Security Policy" below); rewrites `app.js`'s `DONATE_HREF` constant to an absolute URL (the only relative navigation target left once everything is inlined). Any literal `</script` inside an inlined JS file is escaped (`<\/script`) so it can't prematurely close the HTML `<script>` tag it's embedded in. Self-checks that no local `<script src=>`/`<link href=>` remains un-inlined in the output — fails loudly, never silently, if one does. `--release` additionally writes a `.sha256` file (`shasum -a 256` format). It never signs (see "Releases"). Stdlib only.
- **`tests/test_regtest_e2e.py`** — E2E tests covering P2WPKH and P2TR (Taproot), both parallel and serial signing, WIF fetch + inline signing E2E flow, and mixed WIF partial signing E2E flow. Requires bitcoind/bitcoin-cli.
- **`tests/test_connect_mode.py`** — tests proving `server/server.py --connect` bridges a bitcoind it did NOT spawn: a regtest node is started directly via the `RegtestNode` class (bypassing server.py's CLI entirely), then the bridge is launched as a separate subprocess pointed at that node's RPC endpoint with `--rpcuser`/`--rpcpassword`. Every "ground truth" state change (funding, signing, mining, direct broadcast) goes through direct bitcoin-cli calls on the node, never through the bridge, so a pass proves the bridge rather than a self-fulfilling faucet loop. Covers: health contract (`mode`/`chain`/`regtest` fields, real `rpc_port`), tip height vs. the node's own `getblockcount`, a faucet-funded address found via `/address/:addr/utxo` (`scantxoutset`), the 60s UTXO cache (identical result, not-slower-than-first timing), raw tx hex matching direct-cli output plus a 404 with the node's own error body for an unknown txid, `POST /tx` broadcasting with no auto-mine (confirmed via `getmempoolentry` before a direct-cli mine), the `/v1/fees/recommended` shape falling back to flat `1` sat/vB on regtest, `/api/faucet`/`/api/mine` refused with a "requires --regtest mode" body, and one Playwright pass driving the real page against the bridge (network auto-selects to regtest from the health `chain`, a UI-initiated fetch returns a UTXO through it, a sweep is broadcast through it, and no request goes anywhere else). Two transactions that the real node refuses must come back as 400 with bitcoin-cli's `error code:`. Requires bitcoind/bitcoin-cli; skipped by `run_all.py` when absent.
- **`tests/test_coldcard_simulation.py`** — 43 tests simulating Coldcard signing behavior using bitcoin-cli `walletprocesspsbt`. Tests parallel signing, serial mixed WIF+CC signing, and website PSBT format via Playwright. No physical Coldcard needed. Requires bitcoind/bitcoin-cli and embit (`pip install embit`).
- **`tests/_test_coldcard_regtest.py`** — tests driving a Coldcard (headless simulator by default, real MK4 with `COLDCARD_PHYSICAL=1`) via `ckcc sign`. Tests the full mixed WIF+Coldcard signing flow end-to-end: builds PSBT with bip32Derivation, pre-signs WIF input, sends to Coldcard for signing (user approves on device), verifies no P2PKH bug, finalizes, broadcasts on regtest, and confirms the tx is mined with correct recipient balance. Requires Coldcard MK4 + ckcc-protocol + bitcoind + embit. Device info auto-detected via `ckcc xfp/pubkey` (address derived locally from pubkey to avoid `ckcc addr` which blocks the device).
- **`tests/_test_coldcard_mixed_sources.py`** — suite `cc-mixed`: mixed-source sweeps through the real page on a simulated MK4 and Q1, on regtest. Combines Coldcard BIP84/BIP49 inputs (accounts 0 and 1), a Bitcoin Core wallet and WIFs, with change back to each address type, and checks that a weak signature from the device is refused. P, Q, R and S add Passport Prime through `tests/prime-signer`: Foundation's `ngwallet` at KeyOS's commit, so its checks and signatures, but no screen, QR code or file transfer. Build it with `ci/build-prime-signer.sh .prime-signer`, or set `PRIME_SIGNER`; when it is missing these four are skipped, or fail with `--require`. `ngwallet` has no licence file: never copy its code into this repository. Prime cannot verify a P2WPKH coin without its previous transaction (Dustpan leaves that out on purpose), so its user must go on past "Unable to verify inputs". SeedSigner is not used because it refuses inputs of different types. `--models`, `--only` with the letters A-H and P-S, and `--app-rev <commit>` to run an older `app.js` as a control.
- **`tests/test_server_hardening.py`**, **`tests/test_security_hardening.py`**, **`tests/test_pages_static.py`** — `server.py` access rules; signing, key-origin, sighash and reset behaviour through the real page; the production-like static site with mocked APIs.
- **`tests/test_release_signing.py`** — suite `release-sign`: the release scripts and the signing step of `release.yml` itself, with throwaway keys
  and a fake `gh`; the structure of the workflow; the README's verify command. Needs gpg and PyYAML.
- **`tests/_test_coldcard_testnet4.py`** — tests on testnet4 with a Coldcard (simulator by default). Builds a 2-input PSBT (CC + WIF), pre-signs WIF via embit, sends to Coldcard via `ckcc sign`, finalizes, broadcasts to testnet4 mempool.space, verifies tx in mempool and funds returned. Requires Coldcard MK4 + ckcc-protocol + embit + TESTNET4_WIF/TESTNET4_ADDRESS env vars.
- **`tests/_test_coldcard_website_e2e.py`** — tests for the full browser + Coldcard E2E flow on testnet4. Playwright drives the actual sweeper website: fetches WIF UTXOs and CC UTXOs by account tpub (`ckcc xpub`), types the fingerprint once in the source label, creates & partially signs PSBT via the website, signs with Coldcard via `ckcc sign`, uploads CC-signed PSBT back, combines & finalizes in browser, broadcasts to testnet4. Requires Coldcard MK4 + ckcc-protocol + Playwright + TESTNET4_WIF/TESTNET4_ADDRESS env vars.
- **`tests/test_core_tx_comparison.py`** — 85 tests asserting the serialized unsigned transaction is byte-for-byte identical to Bitcoin Core's `createrawtransaction` for the same inputs/outputs. Covers 1-in/1-out, 3-in/3-out, mixed script types (P2WPKH / P2SH-P2WPKH / P2TR / P2PKH on both sides), 21-in/21-out native segwit, varint boundaries at 252/253/254 inputs and outputs, nLockTime variants (current height, date, edge values, non-final enforcement), plus funded end-to-end sweeps validated with `testmempoolaccept`. Accepted sweeps are broadcast back to `testwallet` so a run costs only fees. Starts its own throwaway regtest node on free ports; with `CORE_RPC_USER`/`CORE_RPC_PASS` set (`run_all.py --pi`: the Pi's node, through `../prime/ui-automation/node-env.sh`) it uses that node and spawns nothing.
- **`tests/test_testnet4_e2e.py`** — 27 E2E tests on real testnet4. Parallel + serial signing with browser-based ECPair signing, funds return to main wallet. Requires a pre-funded testnet4 wallet (credentials via env vars, CLI args, or settings.json).

## Key Patterns

### Network Auto-Selection
On load, the frontend detects the environment and auto-selects the network:
- **Regtest server** (`/api/health` says `mode: "regtest"`) → selects regtest, `serverMode=true`
- **Connect bridge** (`mode: "connect"`) → selects the bridged chain's network, `serverMode` and `serverConnectMode` true
- **Static server** (localhost, and `/api/health` is answered with a 404, or a 200 that is not a bridge's document) → selects testnet4
- **GitHub Pages** (not localhost) → selects mainnet, removes regtest option from dropdown

`serverNetwork` is the network behind `server.py` (null without one). Until `backendDecided()` (`serverKnown`, or
the selected network has a Backend override) no request goes to any backend: lookups, Create and the tip height await
`serverReady()`, fee rates are loaded by detection itself, Broadcast is disabled.
Lookups check after the wait that the network is still theirs. Only pages at localhost or an IP address wait, the only names
`server.py` answers to; any other name (dustpan.byteapps.com, or a proxy with its own name) starts with `serverKnown = true`
and asks `/api/health` once.

**No answer is not "no bridge"**: a timeout, a lost connection or any status but 200 and 404 (a 403 or 429 can come from something in front of the bridge) leaves the page undecided. `detectServer()` tries three times
(2, 5 and 8 s, 1 s between: 17 s at most), then sets `serverSilent`; so does an error in it before the verdict. The Backend line, the fetch status, Create and Broadcast say so
and what to do. A click on Fetch, Import, Create, Broadcast or ↻ asks again (`serverReady(true)`); nothing else does.
On Broadcast that click only asks; sending takes another one. An answer after the first try is `late`: a bridge for another network
than the one shown always asks before it switches, and a plain web server leaves the network as it is. If the network shown then uses mempool.space
(`serverLate`; also after a declined switch), every waiting lookup or Create ends with "This network uses mempool.space. Click again to go on.":
the click was made before that was known. Never fall back to mempool.space here: `getMempoolBaseUrl()` throws while nothing is decided, so
labels and messages (`usesMempoolSpace()`, `serverName()`, `currentFeeKey()`) check `backendDecided()` first, or use `currentBase()` (null then).
`showSilence()` puts what to do under the Backend box; the section does not open by itself, because that moves the page.
`updateBroadcastButton()` puts it into an empty `#broadcastResult`, never for a transaction that may have been sent.

Detection is async and rewrites `#network` when it settles. Tests that set the network must first wait on `window._fn.networkDetected` (test mode only), or the value they set gets overwritten.

### API Routing
`getMempoolBaseUrl()` returns a saved custom-backend override for the selected network when one
exists, else throws while `backendDecided()` is false, else `/api` when the network is `serverNetwork` (the one behind `server.py`, with `--regtest` or
`--connect` on any chain), else the mempool.space URL for that network. So another network picked by hand
on a bridged page keeps its default and never reaches the bridge. What depends on the backend is decided
from the base URL, not from `serverMode`: `isPageServer(base)` (one lookup at a time), `scansSlowly(base)`
(10 minutes and the scan hint), `usesMempoolSpace()`, `serverName()`, `broadcastLabel()`, `defaultBackendName()`. The server
mirrors mempool.space paths (`/api/address/<addr>/utxo`, `/api/tx/<txid>/hex`, `/api/tx` POST,
`/api/v1/fees/recommended`, `/api/blocks/tip/height`) so frontend fetch calls work identically for
all networks — see "Custom Backend" below for the override mechanism itself.

### Custom Backend (point a network at your own node)
Privacy: lets a user route one network's calls to their own esplora-compatible server (electrs, a
self-hosted mempool instance backed by Fulcrum, Blockstream esplora) instead of mempool.space, so
addresses never leave their network. A collapsible **Backend** section (chevron + summary, same
pattern as Fee Rate/Tip/Lock Time) sits near the network dropdown.

- **Storage**: `localStorage['dustpan.backend.<network>']`, one override per network
  (`BACKEND_STORAGE_PREFIX`). `getBackendOverride(net)`/`setBackendOverride(net, url)` wrap every
  access in try/catch (private-browsing/storage-disabled contexts must degrade to "no override",
  not break the page). `loadBackendForNetwork()` populates `#backendUrl` from the saved value for
  the currently selected network — called at init and on every network `change`.
  `resetAll()` deliberately does **not** touch it: it's environment config, not transaction state.
- **Origin allowlist** (`validateBackendOrigin()`) accepts exactly what the CSP `connect-src`
  allows: same-origin (`location.origin`), `https://mempool.space` (any path), or
  `localhost`/`127.0.0.1` on any port over http or https. Anything else is rejected with
  `BACKEND_BLOCKED_EXPLANATION` — WHY (the CSP exists so compromised/buggy code could never
  exfiltrate addresses or keys to a third party) and HOW (SSH-tunnel the node to localhost, or
  self-host the static files on the backend's own origin). Trailing slash is trimmed on accept.
- **Apply flow** (`applyBackendOverride()`): validate origin → `probeBackendUrl()` (a 10s-timeout
  `GET ${base}/blocks/tip/height`, the same plain-integer endpoint `fetchTipHeight()` uses, stock
  across mempool.space and esplora) → on success, save + report the tip height; on failure, do
  **not** save, and report why ("Not saved." on its own line). A `TypeError` for a `localhost`/`127.0.0.1`
  URL means the node is down or the address is wrong, and says so (on an https page with an http node,
  `localNodeHint()`). For any other host it gets the same why/how explanation as origin rejection,
  since it means something bypassed `validateBackendOrigin()`'s pre-check. An answer that comes after a network
  switch, a Reset or another Apply is dropped (`backendAttempt`). An empty input resets
  to default (`resetBackendOverride()`, also wired to the Reset button).
- **An https page and a node on `http://localhost`**: Safari refuses this and Chrome asks for permission first, so when nothing answered `localNodeHint()` says what to do in each, in place of the probe's error.
- **JSON answers that need a reason** are read with `text()` and `JSON.parse()`: in Safari `response.json()` does not throw a `SyntaxError`.
- **`getMempoolBaseUrl()`** checks the override first; only when unset does `/api` of `server.py` apply. Every other endpoint the app calls (`/address/:a/utxo`, `/tx/:id/hex`, `POST /tx`,
  `/blocks/tip/height`) is stock esplora already — no adapter needed for a plain electrs/esplora
  backend.
- **Fee rates belong to one network and backend** (`feeKey`): switching either clears them (and a rate
  set by a preset, which is applied again when the new rates arrive), and a late answer is dropped.
- **Another tab changes the Backend** (`storage` event, for the selected network or `localStorage.clear()`): this tab updates
  the summary, the fee rates and `#backendUrl`, but not the box while it has the focus or an Apply here is running. Nothing happens offline.
- **A slower tier never costs more than a faster one**: `fetchFeeRates()` clamps Med to Fast and Slow to
  Med, whichever endpoint answered. Slow is applied at load, so {300, 300, 900} must give Slow 300.
- **Too many coins**: mempool.space answers 400 "Too many unspent transaction outputs (>500)" for a busy address.
  `fetchAddressUtxos()` says so and points at Backend; it is not retried and never reported as empty.
- **Fee-rate fallback chain** (`fetchFeeRates()`): tries mempool.space's `/v1/fees/recommended`
  first; on failure (404/timeout/bad shape, which includes a used rate that is not a finite number
  above 0) falls back to stock esplora's `/fee-estimates` (a JSON
  map of confirmation-target string → sat/vB float, keys `"1"`..`"25"`,`"144"`,`"504"`,`"1008"`),
  synthesizing `fastestFee=ceil(est["1"])`, `halfHourFee=ceil(est["3"])`, `hourFee=ceil(est["6"])`,
  `economyFee=ceil(est["144"])`, `minimumFee=ceil(est["1008"])`, each with a same-tier fallback
  chain if a specific key is missing or unusable. If both endpoints fail, falls back to manual entry (N/A
  labels), same as before this feature existed.
- **CSP**: `connect-src` gained exactly four entries — `http://localhost:* http://127.0.0.1:*
  https://localhost:* https://127.0.0.1:*` — nothing broader. See "Content Security Policy" below.
  `tools/build-offline.py`'s `CSP_ONLINE` constant must stay byte-identical to index.html's online
  meta tag content (it does an exact-match string swap), so the connect-src change lives in both
  places.
- **Offline build**: the whole Backend section is hidden under `window.__OFFLINE_BUILD__` — Tor
  Browser on Tails can't reach localhost, and that build's CSP is `connect-src 'none'` regardless.
- Test hook exposes `getBackendOverride`, `setBackendOverride`, `validateBackendOrigin`,
  `probeBackendUrl`, `applyBackendOverride`, `resetBackendOverride`, `updateBackendSummary`,
  `loadBackendForNetwork`, and `BACKEND_STORAGE_PREFIX`.

### PSBT Signing Flows
Two approaches both work through the UI:
- **Parallel**: Each party independently signs a copy of the unsigned PSBT → upload both → Combine & Finalize merges signatures
- **Serial**: Party A signs → passes to Party B → B signs → upload single fully-signed file → Finalize (combine is no-op)

### Important: `walletprocesspsbt` requires `finalize=false`
Bitcoin Core's `walletprocesspsbt` defaults to `finalize=true`, which sets `final_scriptwitness` instead of `partial_signatures`. bitcoinjs-lib v7 can't re-finalize already-finalized inputs. Always pass `finalize=false` when signing for later UI combination:
```
walletprocesspsbt <psbt> true "DEFAULT" true false
```

### Fetched UTXO Cards
`fetchUtxos()` uses `addFetchedInput()` to create compact read-only cards with hidden `<input>` elements (txid, vout, value, scriptPubKey) that preserve PSBT creation compatibility. The full address is shown in the source label. The fetch input is cleared after fetching. No empty input row is shown on page load — users click "+ Add Input (manual entry)" for manual UTXO entry.

### HD Wallet Import Dialog (xpub/zpub)
The fetch input accepts extended public keys (xpub/zpub/vpub/tpub/ypub/upub). Detecting one
(`isExtendedKey()`) opens the **Import HD Wallet** dialog (`openHdImport()`) instead of scanning —
the old gap-limit auto-scan (`scanXpubAddresses`/`fetchUtxosFromXpub`) is gone. Deriving addresses
from an xpub is local and free; only UTXO lookups cost mempool.space requests, so the dialog lists
unlimited addresses and **only the ticked ones are ever queried**.

- **Type step** (`hdPickType`) only when the SLIP-132 prefix is ambiguous (`xpub`/`tpub` → Native
  SegWit BIP84 or Taproot BIP86, per `XPUB_ADDRESS_TYPES`); `zpub`→P2WPKH and `ypub`→P2SH-P2WPKH
  skip it. Cards show each type's real first address (`hdDerive(type, 0, 0)`).
- **Address list** (`hdRenderList`): Receive/Change segmented toggle (`hd.chain`), `chain/index` +
  address rows with checkboxes, "Select all shown", "Show 20 more" (`HD_PAGE`, unlimited — the gap
  limit is now just a page size). Selections (`hd.selected`, keys `"chain/index"`) persist across
  the toggle and paging. Import button shows the count; disabled at 0 and while busy.
- **Import** (`importHdAddresses`): fetches `${base}/address/<addr>/utxo` for exactly the selected
  addresses (batches of 5, 200 ms apart; one at a time against `server.py`, whose bitcoind allows a
  single `scantxoutset`). `lookupWithRetry()` retries failures, and an address that still fails is
  reported as failed, never as empty. When the Backend changes meanwhile, nothing more is asked (retries included):
  the rest is reported as not looked up and stays ticked, and what was found is added. (A WIF fetch then adds
  nothing and asks for the key again.) Rows get full key origin via
  `addFetchedInput(..., { xpub, path, pubkey })`; `hdFullPath()` builds
  `m/{purpose}'/{coin}'/{account}'/{chain}/{index}` for account keys (depth 3), with the account
  read from the key itself (`node.index`), `m/{chain}/{index}` for a master key (depth 0), and a
  relative `chain/index` otherwise, which never reaches a PSBT (see "Key-Origin Rule").
  One source label per chain group via the factored `addXpubSourceLabel()` (data-xpub-source stamp +
  fingerprint mirroring across the wallet's labels unchanged). Selected addresses with **no UTXOs
  are listed in the status** ("No UTXOs on: 0/1, 1/0 …"), so a wrong-type pick is visible.
- **Network validation**: mainnet keys rejected on testnet/regtest and vice versa (same messages
  as before), unsupported prefixes rejected — all before the dialog opens.
- Test hook exposes `openHdImport`, `hdPickType`, `hdDerive`, `hdFullPath`, `importHdAddresses`,
  `hdRenderList` and the `hdState` getter. `_test_coldcard_website_e2e.py` drives the dialog
  (tpub → type step → select the funded index) instead of relying on a scan.

### WIF-Based UTXO Fetching & Inline Signing
The fetch input also accepts WIF private keys (Wallet Import Format). `isWif(input)` validates against the selected network only (mainnet: 5/K/L, testnet/regtest: c/9) using `ECPair.fromWIF(input, getSelectedNetwork())`.

**Fetch flow** (`fetchUtxosFromWif()`):
1. Parse WIF via `ECPair.fromWIF(wif, network)` — catch and show error in `#fetchStatus`
2. Derive P2WPKH address via `bitcoin.payments.p2wpkh({ pubkey, network })`
3. Derive P2TR address via `pubkeyToAddress(pubkey, 'p2tr', network)`
4. Fetch UTXOs for both addresses, call `addFetchedInput()` with `wif` parameter
5. Clear `#fetchAddress` immediately (WIF must not linger in DOM)

**Per-UTXO WIF storage**: `addFetchedInput()` accepts optional `wif` parameter. When provided, keeps the key in memory only (`setRowWif()`/`getRowWif()`; the row carries the marker `data-has-wif`, never the key), adds a collapsible readonly WIF field (same pattern as HW wallet toggle), and shows ✔️ prefix on toggle. Manual input rows (`addInput()`) also have an editable WIF field — entering a valid WIF stores it the same way and shows the checkmark.

**Inline signing**: When `allUtxosHaveWif()` returns true, the Create button becomes "Create, Sign & Finalize". Clicking it creates the PSBT, signs each input with its per-UTXO WIF via `ECPair.fromWIF()` + `psbt.signInput()` (try/catch per input), finalizes, extracts the raw transaction, and navigates directly to the Broadcast step.

**Deferred WIF signing (mixed mode)**: When `someUtxosHaveWif()` returns true (mixed mode — some UTXOs have WIFs, some don't), WIF inputs are intentionally left unsigned at PSBT creation time. The unsigned PSBT is shown via QR/file for the HW wallet to sign its inputs. After the HW-signed PSBT is uploaded, the combine step signs WIF inputs in the browser via `ECPair.fromWIF()` + `psbt.signInput()`, then finalizes. This deferred approach avoids the Coldcard Q auto-finalize bug: if WIF inputs were pre-signed, the CC Q would see all inputs signed and auto-finalize via QR, incorrectly putting P2WPKH signatures in scriptSig (P2PKH-style) instead of witness.

**Dispatch order** in `fetchUtxos()`: `isExtendedKey()` → `isWif()` → single address.

### Step Indicator Wizard UI
The UI uses a 2-step wizard layout with numbered circles connected by a line: Create → Broadcast.

**Step indicator**: `#stepIndicator` div with `.step` circles and `.step-line` connectors. Always shows 2 steps. States: active (orange `#f7931a`), done (green `#4caf50`), inactive (gray).

**Cards**: Two card divs (`#cardCreate`, `#cardBroadcast`) — only one visible at a time via `showCard(id)`. The broadcast card contains two sections: `#combineSection` (upload/combine PSBTs) and `#broadcastSection` (download/broadcast final tx).

**Dynamic layout** (`updateStepLayout()`):
- **All WIFs**: `#combineSection` hidden, `#broadcastSection` visible, button says "Create, Sign & Finalize"
- **Some or no WIFs**: `#combineSection` visible, `#broadcastSection` hidden (revealed after combine), button says "Create PSBT"

Called on init and whenever UTXOs change (add/remove/fetch/WIF entry).

**Combine handler**: After successful combine, reveals `#broadcastSection` within the same broadcast card.

**Clickable steps**: Step circles have `cursor: pointer`. Clicking step 1 (Create) asks (`ask()`) about losing unsaved progress, then calls `resetAll()` to clear all page state. Clicking step 2 (Broadcast) navigates directly.

**`resetAll()`**: Clears all page state — removes UTXOs, resets outputs to one default row, clears fetch input/status, nullifies `lastPsbt`/`finalPsbt`/`finalTxHex`, clears PSBT accumulator, hides results, empties every hidden field and canvas that held a transaction (`#psbtHex`, `#wifSignedTxHex`, both QR codes), resets to step 1 / Create card.

**Network switch warning**: When switching networks while UTXOs or PSBTs exist, the page asks first. The dropdown shows the old network until the answer is yes; then `applyNetwork()` switches and calls `resetAll()`. `detectServer()` asks the same way (`askServerNetwork()`), and until the answer the page stays undecided, so no request goes out. The `previousNetwork` variable tracks the current network.

**Download Transaction**: The broadcast card's download button offers the finalized raw transaction hex (`.txn` file) instead of the PSBT.

**Signing hint**: A hint paragraph below the PSBT hex on the create card tells users to sign the PSBT with each wallet separately, then click Next: Broadcast to upload and combine.

### Xpub Auto-Derivation (Hardware Wallet)
The HW wallet section includes an xpub field that auto-derives the compressed public key. Three functions handle this:
- **`normalizeExtendedKey(key)`** — Converts SLIP-132 prefixes (ypub/zpub/vpub/upub and multisig variants) to canonical xpub/tpub using a version-bytes map, so `bip32.fromBase58()` accepts any format.
- **`getRelativePath(fullPath, xpubDepth)`** — Extracts the unhardened child path relative to the xpub's depth (e.g., full path `m/84'/1'/0'/0/0` with depth 3 → `0/0`). Rejects hardened segments since xpub can only derive public children.
- **`derivePublicKeyFromXpub(xpubStr, fullPath)`** — Normalizes the key, parses it with bip32, derives the child node, and returns the 66-hex compressed public key.

When both xpub and path fields are filled, the pubkey field auto-populates and becomes read-only. When xpub is empty, pubkey reverts to manual entry (existing workflow preserved).

### Taproot Inputs Need `tapInternalKey`
bitcoinjs-lib cannot build a P2TR key-path witness without the input's INTERNAL
(untweaked) x-only key, and `finalizeAllInputs()` throws without it. Since the app
fetches P2TR UTXOs from a WIF (`fetchUtxosFromWif` derives both P2WPKH and P2TR
addresses), every taproot input must carry it:

- `createPsbtFromInputs()` sets `tapInternalKey` from `u.pubkey` (xpub/HW derivation)
  or, failing that, from `u.wif` — see `taprootInternalKey()`.
- Taproot inputs use `tapBip32Derivation` (x-only pubkey + `leafHashes: []`), NOT
  `bip32Derivation`. Hardware wallets will not recognize a taproot input keyed the
  pre-taproot way.
- Signing goes through `signInputWithWif()`, which tweaks the key
  (`kp.tweak(taggedHash('TapTweak', xOnly))`) before `signInput()`. Signing a
  taproot input with a raw ECPair produces an input that can never be finalized.
- When the internal key is not derivable (address-fetched or manually-added taproot
  UTXO with no WIF and no xpub), the PSBT is still built without `tapInternalKey`.
  That is NOT an error: an external signer (Core's `walletprocesspsbt`, a hardware
  wallet that recognises the input) adds the key and signature itself. Only
  `signInputWithWif()` refuses, since it cannot sign without the key. Do not add a
  create-time warning for this case — it fires on every normal HW taproot sweep.
- `signInputWithWif()` decides taproot from the prevout script OR from `tapInternalKey`/`tapBip32Derivation`, so a third-party PSBT carrying `nonWitnessUtxo` instead of `witnessUtxo` for a P2TR input is still signed with the tweaked key.
- After the combine signing loop, any WIF row whose `txid:vout` was not found in the uploaded PSBT is reported by outpoint (row edited after Create, or a PSBT for a different input set) instead of failing later as "Can not finalize input #N".
- `isInputSigned(input)` is checked before signing each WIF input at combine time:
  an input that already carries `partialSig`/`tapKeySig`/`finalScript*` (signed
  externally via `tools/sign-psbt.py`, or a re-uploaded fully signed file) is
  skipped, because signing it again makes bip174 throw "duplicate data" and would
  reject a finalizable PSBT.

### Transaction Preview (PSBT Decoder submodule)
`psbt-decoder/` is a **git submodule** of [ByteApps/psbt-decoder](https://github.com/ByteApps/psbt-decoder),
pinned to a reviewed commit (run `git submodule update --init` after cloning; bump the pin
deliberately with `git -C psbt-decoder checkout <sha>` + commit). It renders the verdict, stats
and money-flow diagram for the transaction in a **Transaction Preview** block on both cards:
`#psbtPreview` (Create, after "Create PSBT"; below the buttons, because it grows when loaded) and `#finalTxPreview` (Broadcast, after finalize).

- `renderTxPreview(containerId, hex)` builds the block: heading toggle, `N inputs → M outputs
  [· finalized]` summary (`txPreviewInfo()`), a **Full details in PSBT Decoder ↗** link
  (`target=_blank`, `rel=noopener noreferrer`), and the iframe. Open by default up to
  `PREVIEW_OPEN_MAX_INPUTS` (10) inputs, collapsed beyond that.
- `renderFinalPreview()` prefers `finalPsbt.toHex()` over `finalTxHex`: the finalized PSBT still
  carries `witnessUtxo`, so the decoder can show input amounts and the real fee. A raw tx scanned
  from a Coldcard Q has no UTXO data and is the fallback.
- **Isolation.** The iframe is `sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox"`
  — deliberately **without** `allow-same-origin` — so it gets an opaque origin and cannot read this
  page's DOM (where WIFs live) even though it is served from the same host. The transaction goes in
  the URL `#fragment` (`decoderUrl(hex, embed)`), which browsers never send to a server. The only
  inbound message honoured is `{type:'psbt-decoder:height'}` from that frame's window, clamped to
  160–8000 px. No decoder code runs in this page's context, so the pinned-import rule is untouched.
- Decoder side: `?embed=1` shows verdict + stats + money flow with the security checks collapsed
  under a clickable heading (on a warning they open by themselves right under the verdict, listing only
  warnings and dangers until "Show all N checks"); `?network=` selects address encoding; the page posts its height after
  render/resize. The verdict says "…before broadcasting" once every input is signed.
- Each item in "Signed PSBTs ready to combine" has an **inspect ↗** link to the decoder.
- Cleared by `hidePsbtResult()` (create) and `resetAll()` (both). Test hook exposes
  `renderTxPreview`, `renderFinalPreview`, `txPreviewInfo`, `decoderUrl`, `PSBT_DECODER_URL`,
  `PREVIEW_OPEN_MAX_INPUTS`, and setters for `finalPsbt` / `finalTxHex`. Unit tests load the real
  embed from the submodule path and wait for its height message, so a missing submodule fails them.
- **Offline build**: `renderTxPreview()` branches on `window.__OFFLINE_BUILD__` — see "Offline
  Build (Tails)" below for how the iframe is driven without a URL at all in that build.

### Offline Build (Tails)
`tools/build-offline.py` builds `dist/dustpan-offline.html`, one self-contained file for `file://`
use on Tails (Tor Browser there can't reach `localhost` or install a PWA — see the README's
"Offline build (Tails)" section for the human-facing how-to). `index.html` itself carries every
runtime behavior change guarded by `window.__OFFLINE_BUILD__` — **absent** in the normal page, so
online behavior is provably unchanged; the build script only injects that flag plus the inlined
assets. Guard-by-guard:

- **No `/api/health` probe.** `detectServer()` returns immediately offline (network defaults to
  mainnet — same fallthrough the online page uses when not on localhost and not on GitHub Pages —
  and still dispatches the `#network` `change` event and sets `networkDetected = true`, which tests
  and init await).
- **No fee-rate or tip-height fetch.** `fetchFeeRates()` and `fetchTipHeight()` both return
  immediately offline instead of calling `fetch()`. The fee-preset buttons (`#feePresets`) are
  hidden and `#feeRate` defaults to `1`; the collapsed summary always leads with "offline — enter
  fee rate manually". `fetchTipHeight()` returning without ever setting `tipHeight` means
  `validateLocktime()`'s existing "block height unknown … enter one, or choose None" error fires
  exactly as it would online against an unreachable mempool.space — offline just guarantees that
  path instead of racing a doomed request. `updateLocktimeSummary()` adds one extra sentence to the
  hint when offline and the height is still unknown.
- **No previous-transaction lookup.** Create skips `fetchAllNonWitnessUtxos()`. Coins that cannot be
  signed without one (P2PKH, P2SH of unknown kind) are refused, and the message sends the user to the
  online page (asked about instead for a software signer, see "Previous Transactions"); nested SegWit with a
  known key goes through.
- **Fetch UI hidden.** `#utxoFetchGroup` (the address/xpub/WIF input, its 📷 scanner, and the
  "Fetch Unspent" button) is hidden; `#offlineFetchHint` explains manual entry (`+ Add Input`) or
  building the PSBT elsewhere. Manual add, WIF entry, and PSBT upload/scan/combine/sign are
  untouched — none of them ever needed a network.
- **Broadcast hand-off, not a POST.** `updateBroadcastLabel()` and the `#broadcastTx` click handler
  both short-circuit offline: the button reads "Copy / download & broadcast from an online device"
  and writes guidance into `#broadcastResult` instead of POSTing to mempool.space. A new
  `#showFinalTxQr` button (hidden online) renders the finalized raw tx as a QR using the same
  BBQr/`qr_generator.js` pipeline as the unsigned-PSBT QR, with BBQr file type `'T'` (vs `'P'` for
  a PSBT). Like Download Transaction, it asks first if the form was edited after Create.
- **Transaction Preview without a URL.** The iframe normally gets `src="psbt-decoder/?...#hex"`; a
  `srcdoc`-loaded document has no such URL for the decoder's own `js/app.js` to read `?embed=`/
  `?network=`/`#hex` from. `getOfflineDecoderDoc()` decodes the base64 payload build-offline.py
  composed from the **unmodified** psbt-decoder submodule (see its `tools/build-offline.py` entry
  above) and assigns it to `iframe.srcdoc`; a `bootstrap` script inside that composed document
  (injected at build time, not a submodule edit) shims `URLSearchParams` so app.js's IIFE behaves
  as if `embed=1` was set, and a `postMessage({type:'psbt-decoder:load', hex, network})` after the
  iframe's `load` event drives it the same way a person pasting into `#input` and clicking Decode
  would — the decoder's own documented entry path, not a patch of its rendering logic. The height
  postMessage listener is unchanged. Sandbox drops to `allow-scripts` only (no `allow-popups`
  either — nothing to pop up to offline). The "Full details in PSBT Decoder ↗" link and each PSBT
  list item's "inspect ↗" link (both would 404 — there's no standalone `psbt-decoder/` page in one
  file) are hidden offline; the embedded preview covers inspection instead.
- **OFFLINE badge** (`#offlineBadge`, hidden online) next to the `<h1>`.
- All of the above is additive, hidden-by-default DOM/JS in the *same* `index.html` shared with the
  online page — `tools/build-offline.py` never patches app logic, only inlines assets and flips the
  one flag. The one non-additive change is the CSP meta tag's `content="..."`, swapped for the
  offline variant (see "Content Security Policy" below) since a page that has inlined everything
  needs `'unsafe-inline'` to run any of it, and can then afford to drop `connect-src` to `'none'`.

### Content Security Policy
Every page carries a meta `Content-Security-Policy` tag in `<head>` (`frame-ancestors`/`sandbox`
directives are ignored in a meta tag, so neither appears). A meta CSP forbids inline scripts, which
is why `app.js`/`donate.js`/`tools/qr-scanner.js` exist as separate files instead of inline
`<script>` blocks — this was a pure extraction (verbatim body moved, `<script type="module">`
became `<script type="module" src="app.js">`), not a rewrite. **Never add an inline `<script>` or
an `onclick="..."`-style attribute to `index.html`** — `script-src 'self'` means it silently would
not run; that is the policy working, not a bug. Add the code to `app.js` and wire it up with
`addEventListener` instead (see `#donateBtn`, whose click handler moved to `app.js` for exactly
this reason).

- **`index.html` (online):**
  `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data: blob:;
  connect-src 'self' https://mempool.space http://localhost:* http://127.0.0.1:* https://localhost:*
  https://127.0.0.1:*; frame-src 'self'; media-src 'self'; object-src 'none'; base-uri 'none';
  form-action 'none'`. `style-src` stays `'unsafe-inline'` because the page's CSS
  is one inline `<style>` block plus many inline `style="..."` attributes (extracting CSS is a
  separate, out-of-scope change). `connect-src` covers `/api/*` (the regtest dev server, same
  origin), `https://mempool.space` (mainnet, `/testnet4/api`, and `/signet/api` for regtest —
  all one host, see `getMempoolBaseUrl()`), and the four `localhost`/`127.0.0.1` (any port, http or
  https) entries for the **Custom Backend** feature (see above) — this is also the entire allowlist
  `validateBackendOrigin()` checks a user-entered backend URL against, so the UI never accepts
  something the CSP would then silently block. Never broaden this beyond those four localhost
  entries — a bare `https:` (or any specific third-party host) would reopen the exfiltration
  channel the CSP exists to close. `frame-src 'self'` covers the `psbt-decoder/` submodule
  iframe (relative `src`, same origin). `img-src` needs `data:`/`blob:` for the BBQr/QR canvases and
  downloaded-file blob URLs; those blob URLs are anchor `download` targets, not fetches, so
  `connect-src` doesn't need to allow them. `getUserMedia()` (camera) is not CSP-governed.
- **`dist/dustpan-offline.html` (offline, built by `tools/build-offline.py`):**
  `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;
  connect-src 'none'; media-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`.
  The build script does a plain string swap of the online `content="..."` for this one. Two things
  force it to differ from the online policy: everything is now an inline `<script>` block, so
  `script-src`/`style-src` need `'unsafe-inline'`; and a `srcdoc`-loaded document (the offline
  Transaction Preview iframe) **inherits its embedder's CSP**, so the composed psbt-decoder
  document's own inline `<script>` blocks need that `'unsafe-inline'` too, or the preview would
  render blank under a stricter inherited policy. In exchange, `connect-src 'none'` is the strongest
  statement the offline build can make: after inlining, there is no network resource left to fetch,
  so nothing — not even a bug — can make one succeed. `frame-src` is dropped (no `frame-src` falls
  back to `default-src 'none'`) since the preview iframe now uses `srcdoc`, not `src`, and there is
  no other frame. Proven by `tests/test_psbt_builder.py` section 47: it builds the offline file
  fresh, loads it over real `file://`, and asserts the srcdoc preview renders and reports its height
  — i.e. the inheritance behaves as designed under the actual browser CSP enforcement, not just in
  theory.
- **`donate.html`:** `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src
  'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'` — no network
  calls, so `connect-src 'none'`; `img-src 'self'` covers only the favicon link.
- **`tools/qr-scanner.html`:** `default-src 'none'; script-src 'self'; style-src 'unsafe-inline';
  connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'` — camera only
  (`getUserMedia`, not CSP-governed), no `img-src` needed (no `<img>`, only an off-screen canvas).

### Lock Time (Anti-Fee-Sniping)
Collapsible **Lock Time** section below Tip, modelled on Sparrow: presets **None / Block / Date**
plus a ↻ button. Default is **Block** at the **current chain height**, like Bitcoin Core,
Electrum and Sparrow — the transaction is then invalid in any block at or below the tip, so a
miner reorging the last block to steal its fees cannot also pull this transaction into the
replacement block. Setting it to None also removes a wallet fingerprint (locktime 0 marks
bitcoinjs-style tools).

- `fetchTipHeight()` GETs `${base}/blocks/tip/height` (plain-text integer; mempool.space and
  `server/server.py` via `getblockcount`), two attempts × 10 s timeout (a single 5 s attempt
  showed as a "cancelled" request when mempool.space stalled). Called on network change (which
  load-time detection always fires — no separate load fetch), by ↻, and by
  `refreshTipHeightIfStale()` (10 min) just before Create so a page left open stamps a fresh
  height. On failure `tipHeight` is null; Block mode with an empty field then errors at Create.
- `locktimeAuto` is true until the user edits the height field; while true the field follows
  the tip. `resetLocktime()` (from `resetAll()`) restores Block/auto.
- `validateLocktime()` → `{ value }` or `{ error }`. Block: integer in `[0, 500,000,000)`.
  Date: `datetime-local` parsed as local time → UNIX seconds in `[500,000,000, 0xffffffff]`.
  Values ≥ 500,000,000 are timestamps, enforced against the median time of the last 11 blocks
  (BIP 113), so a date takes effect roughly an hour after wall-clock.
- `locktimeIsFuture(value)`: height above tip or timestamp after now. The summary shows
  "⚠ future" and the create handler asks — such a transaction is rejected as
  `non-final` by every node until then, so it must be held and broadcast later.
- `createPsbtFromInputs(utxos, outputs, fee, changeAddress, locktime = 0)` calls
  `psbt.setLocktime()` when non-zero. Enforcement relies on inputs using sequence
  `0xfffffffd` (a locktime is ignored only when every input is `0xffffffff`). Tests that call
  the function directly get locktime 0 unless they pass one.
- A signature under any sighash type commits to nLockTime, so it can be changed (e.g. in
  Sparrow's headers pane) only while no input is signed.
- Test hook exposes `validateLocktime`, `getSelectedLocktime`, `getLocktimeMode`,
  `setLocktimeMode`, `fetchTipHeight`, `updateLocktimeSummary`, `locktimeIsFuture`,
  `resetLocktime`, and a `tipHeight` getter/setter (setter also marks it fresh).

### P2SH-P2WPKH Inputs Need `redeemScript`
bitcoinjs refuses to sign a P2SH input without its `redeemScript` ("scriptPubkey is
P2SH but redeemScript missing"). For P2SH-P2WPKH (`a914…87`) the redeemScript is the
P2WPKH program of the pubkey. `createPsbtFromInputs()` attaches it when the row has a
pubkey or WIF (`inputPubkey()` → `p2shP2wpkhRedeemScript()`), and `signInputWithWif()`
attaches it from the WIF for uploaded PSBTs that lack it. The helper verifies
`hash160(redeemScript)` against the scriptPubKey and returns null on mismatch, so a
wrong key never attaches a bogus script.

### Legacy-scriptSig Guard (Coldcard Q auto-finalize bug)
A native segwit input (`0014`/`0020`/`5120`, see `isWitnessProgramScript()`) must be spent with an
**empty scriptSig**; the Coldcard Q auto-finalize bug produces `<sig> <pubkey>` in scriptSig and an
empty witness, which the network rejects ("Witness requires empty scriptSig"). Three guards name the
input and explain the fix (`LEGACY_SCRIPTSIG_HINT`: upload the `-signed.psbt`, not `-final.txn`/QR;
sign with the CC Q first when serial):
- `checkPsbtFinalizedInputs(psbt)` — run in the combine handler **before** `finalizeAllInputs()`,
  on inputs the device already finalized (`finalScriptSig` on a witness-program prevout).
- `checkFinalTxWitness(txHex)` — run on the extracted tx after finalize, on a **scanned raw tx**
  before it is accepted, and on **Broadcast** click. It learns each input's prevout type from the
  page's UTXO rows (`rowScriptsByOutpoint()`); inputs matching no row are skipped.
Regression fixture: a real mainnet 2-in/2-out sweep in unit-test section 42.

### Inputs a Signer Has Finalized
Passport Prime finalizes all its inputs; SeedSigner returns Taproot inputs with only `finalScriptWitness`.
`checkFinalizedInputs()` runs before any WIF signs: exact shape and a valid signature for this transaction, single-key
types only. Missing UTXO data comes from the page row or `rawTxCache`, else Combine refuses and asks for the unsigned PSBT.
`finalizeRemainingInputs()` finalizes the rest; never call `finalizeAllInputs()` on uploads.

### Sighash Policy (hard block, no override)
Dustpan writes no sighash type, so signers use their default: ALL for ECDSA, DEFAULT for Schnorr.
Anything else (NONE, SINGLE, ANYONECANPAY) would let a third party change the transaction after it
is signed, so it is refused. `checkPsbtSighashes()` runs on every upload and on the combined PSBT
before any WIF signs; `checkFinalTx()` (witness guard + `checkFinalTxSighashes()`) runs after
finalize, on a scanned raw transaction and at Broadcast. A prevout type known only from the PSBT is
treated as a claim. The comment above `sighashName()` lists what cannot be detected.

### Output Key Origin
An output that belongs to an imported xpub carries its key origin, so the device can recognise it.
`outputOriginFields()` is **all or nothing**: P2SH-P2WPKH also needs its `redeemScript`, or a
Coldcard rejects the whole PSBT ("Missing redeem script for output #1"). A wrong or incomplete
origin is left out entirely.

### Previous Transactions
- **Which are asked for** (`fetchAllNonWitnessUtxos()` at Create, `fetchPrevTxs()` for any list): coins whose
  script is not native SegWit or Taproot (`isWitnessScript()`), and rows the user can type (`isEditableRow()`),
  which `checkPrevoutsAgree()` compares. A looked-up native row has all four fields hidden and is not asked for.
  Its signature covers the amount, so a wrong one makes an invalid transaction.
- **Several P2WPKH coins signed here** (`crossCheckedTxids()`): a P2WPKH signature covers only its own input's
  amount, so a backend that lies about a different coin in each of two otherwise identical signings could join
  them into one valid transaction with a huge fee. So with two or more WIF rows of P2WPKH or P2SH script, from at
  most 50 distinct transactions, those are looked up too and `checkPrevoutsAgree()` refuses a contradiction.
  When mempool.space does not return one, or there are more than 50 transactions (then none is asked for on this
  account), Create asks, and lists the coins of each kind apart, with their own reason and remedy (`uncheckedAmounts()`); a custom backend, `server.py` and the offline build go on without asking. Taproot
  covers all amounts.
- **One question** (`prevTxQuestion()`): amounts not compared and legacy coins without their previous transaction (see
  "Refusal") are the same fact for the user, so they share one question.
- **How**: 6 at a time, up to 3 retries after 1, 2 and 4 s; a 429 holds back all of them, for `Retry-After` when
  the browser can read it (30 s at most). 404 and undecodable answers are not retried. Six failures in a row end
  the lookups. A bump of `pageSession` aborts them (`endPageSession()`). The lookup after a fetch of legacy or
  nested coins does not retry; Create does. Tests set `window._fn.txRetryUnit = 1`.
- **One backend per run**: the base URL is fixed when a run starts (for a fetch, with its address lookup) and
  every txid goes to that one. When `currentBase()` differs, the run stops for good, even if the Backend changes back
  (`fetchPrevTxs()` then returns true: some txids were not asked for), and Create says "Nothing was created. … The
  server under Backend changed meanwhile. Click again to go on.", also when the change came during its later waits.
- **One Create at a time** (`creating`): the button is disabled and reads "Checking coins: 120 of 670",
  or "mempool.space: no answer, retrying…" ("Your node: …" for any other backend) after three failed attempts in a row (a 404 or 429 is an answer).
- **Refusal** (`missingPrevTxProblem()`): a coin that is neither SegWit nor nested SegWit with a known
  redeemScript never goes into a PSBT without its previous transaction. One exception, asked about
  (`prevTxQuestion()`): the software-signer box is ticked and the coin has no WIF, because Bitcoin Core
  fills it in itself. A hardware wallet and Sparrow do not accept such a file. A P2SH coin among them is
  called "coin", never "legacy": it may be nested SegWit, and `nestedHint()` names the two ways out, its WIF in its
  row or the wallet's ypub (upub on test networks). A WIF in the fetch field finds P2WPKH and P2TR coins only.
- **PSBT fields**: native SegWit and Taproot carry `witnessUtxo` only, P2SH both, P2PKH and anything else
  `nonWitnessUtxo` only (BIP 174; Sparrow refuses a `witnessUtxo` there). So a reader needs
  `nonWitnessPrevout()` as well as `witnessUtxo`, never the latter alone.

### Size Limits
- **100,000 vB** (`tooLargeProblem()`): nodes relay nothing larger, so Create refuses, before any lookup, and says
  how many coins to remove. The fee line then has a second line, "⚠ Too large to send: about … vB, the limit is 100,000 vB. Remove some coins." (or "outputs", when the outputs alone are too many; `overRelaySize()`), and the collapsed summary ends in "⚠ too large to send" (`.too-large`), with ": open to fix" when the button below is offered; Create's refusal names that button then. No override.
- **"Remove the N smallest coins"** (`#removeSmallest`, `smallestCoinsToRemove()`), under that line and one with their sum
  (`.smallest-coins`): by amount, of equal amounts the larger input first, then page order, and the fewest that make `estimateVsize()` fit,
  a percentage tip that falls below dust included. Incomplete or invalid rows are never picked; if the rest is not enough there is no
  button, and the line counts them. The click works it out again and removes nothing if the number is no longer the button's.
- **Undo** (`undoRemoval()`) puts the same row and label elements back. Until then the removed rows' keys stay in `wifByRow`, nowhere else.
  Both buttons are hidden, in their place, and do nothing while Create or Combine runs, and ignore a click made within 500 ms of their
  swap, so tests wait. After a removal the fee section stays as high as down to the pressed button's lower edge (`min-height`), so that
  Tip does not rise under the finger.
- **`endRemovalUndo()`** ends the offer and drops those keys. The note goes too when a row is added or removed, at
  Combine with something uploaded, a confirmed broadcast and `endPageSession()` (Reset, network change). It stays (`keepNote`) after typing in a row or source
  label, "Clear key", the start of a fetch, and a Create that built something; a refused Create leaves the offer. A note that stays then ends in
  "Undo is no longer available.", and Undo and the `min-height` go: `withInPlace()` scrolls so that nothing moves for whoever pressed
  Create. A refused or unclear Broadcast changes neither note nor offer, so the note must claim nothing about the coins' state. Outputs, tip and fee
  rate do not end it, because they are recalculated. **New code that changes the input rows must call it.**
- **A confirmed broadcast** also drops the keys of the coins that Undo could still put back when Broadcast was pressed (`sentRows`), so
  Undo during the POST brings back no key of a spent coin. An answer from before a reset or network change leaves the new page's offer alone.
- **2 MB PSBT** (`COLDCARD_MAX_PSBT`, the firmware's `MAX_TXN_LEN_MK4`): Create asks before it shows a larger one.
  Legacy and nested coins each carry their whole previous transaction.

### Confirmations and Running Lookups
- `isUnusualFeeRate()`: Create asks on mainnet above `min(200, max(10, 3 x fastest fetched rate))`, or
  above 100 when none is known (a fetched rate above 1000 counts as none); on every network above 1000.
  A preset's rate is no exception: one is applied at load without a click, and the backend can be wrong.
  The 200 is for a backend that is wrong in every tier. The question names the fastest rate when known.
  The question about a fee over 25% comes only when no other fee question does.
- **Never use `confirm()` or `alert()`**: `tell(text)` and `ask(text, yes, no)` show the page's own `<dialog>` (text only,
  never HTML). They do not stop the page. Dialogs wait their turn. Buttons name the act ("Sign anyway" / "Go back"). Escape, the
  back gesture and the end of the page session (`endPageSession()`) mean no; messages survive a reset. The safe button has the
  focus. Neither a button nor Escape answers before the dialog was visible for 700 ms (`lookFirst()`, `madeTooEarly()`, as for Broadcast), and
  closing one holds the Broadcast button back again. Chrome lets a page prevent only one Escape per click or key: a dialog that it closes too
  early all the same is shown again and waits again.
- **A dialog that the browser cannot show or close** answers no and lets the next one go on; it never stops `endPageSession()`, after which the keys
  are dropped. Only the error's name is logged. Amounts in questions and messages have thousands separators.
- **A question is a wait.** Take `pageState()` when the form is read, ask with `askAll()`, and after the last wait check with
  `stopIfChanged()`: coins, keys, outputs, tip, fee, lock time, network, backend, PSBTs, final transaction, `pageSession`. Then act
  at once, only with the values that were read before the question. If something changed, nothing happens and the page says so, naming the
  server or the network when it was that. A new chain
  tip is no change while the lock time follows it. Whether the page may be cleared depends only on what would be lost (`pageState('clear')`).
  A new field that a question can be about must be added to `pageState()`.
- **Background work must not spoil a question for no reason.** The first answer of the page's own server, the sentence about its silence, and
  rates that arrive for a preset are no change for a transaction that exists already; another backend, or none any more, is. For Create
  (`pageState('create')`) the fee rate, a rate that has become unusual and an arriving previous transaction count. Combine compares the previous
  transactions again after its question.
- While a question is open (`asking`), Create, Combine, Broadcast, Remove, Undo and a network change do nothing. The late question about the
  server's network waits its turn; until it is answered `serverKnown` stays false, so no lookup goes out.
- Tests answer with `on_dialog(page, handler)` from `tests/_dialogs.py`, never with `page.on("dialog")`. A native dialog, one that cannot be
  answered or one that shows a private key fails the suite. `window.__DIALOG_WAIT_MS__` shortens the 700 ms, in test mode only.
- `formChangedQuestion()`: if the form was edited after Create, Combine, Broadcast, Download and
  the final-transaction QR ask first and list the outputs of the real transaction.
- A question that lists outputs ends with `actuallySends()`: how many and how much in all, then the list, amount first (no indents: lines wrap). It can be cut
  off by the screen, so everything else the user needs, the fee included, comes before it and there is no closing question.
- "Stay on …" names `previousNetwork`, the network that a no keeps, never what the dropdown shows.
- Combine without a prior Create asks before any WIF signs, showing total in, total out and fee.
- `checkPrevoutsAgree()` (Create and Combine, before signing): the page row, `witnessUtxo` and the
  previous transaction (in the PSBT, or in `rawTxCache`) must agree on each coin's amount and script,
  and the output index must exist. A key signs over the PSBT's amount while the user sees the page's,
  so a disagreement is refused. Create checks the rows before it builds anything.
- `rowCoin(row)` is the only reader of a row's txid and output index. The txid is lower case, like the keys
  of `rawTxCache`. The index is digits only, at most 4294967295, else NaN: `parseInt` reads "0zz" as 0. A WIF
  row edited to such an index after Create matches no input at Combine and is reported.
- A new "Create PSBT" after a confirmed broadcast takes the sent transaction off the Broadcast card
  (`forgetSentTransaction()`), so it is neither offered again nor taken for the new one. A transaction that
  was rejected, or whose outcome is unknown, stays.
- Messages count inputs from 1 ("Input #1"). bitcoinjs counts from 0: `countingFromOne()` corrects its errors.
- Create does its network waits before it reads the form. After that only its questions wait, all of them before any key is used; without a question it is synchronous.
- Above 50 coins the clicked button says "Signing 60 coins…" ("Creating…" for a PSBT); above 200 `signingLabel()` adds a rough time ("Signing 1,468 coins, about a minute…"). `afterPaint()` waits for that to show, 200 ms at most: in Create and Combine (`combining`) before anything is read, and again after a question, before `stopIfChanged()`. Never wait between that check and signing. Above 200 coins being signed, a line under the clicked button (`showBusyNote()`) says the page will not respond; it lies over what follows (`.busy-anchor`), and what it covers is hidden meanwhile (without a transition), so nothing moves.
- **Broadcast is disabled until the final transaction has been on the screen for 700 ms**, however fast the work was: otherwise the second click of a double-click on Create, or one made during a freeze, sends it. Everything that puts a final transaction on the page calls `finalTransactionShown()`; `showCard('cardBroadcast')` does too, and so do the answer to a POST, a hidden tab that is shown again, and `updateStepLayout()` when it brings back a hidden `#broadcastSection` (only then: it runs on every change of the rows). `clickedTooEarly()` is the second line of defence. Tests click with Playwright, which waits for an enabled button; `element.click()` in the page does nothing on a disabled one.
- **`updateBroadcastButton()` alone sets the button's text and `disabled`**, from the 700 ms (which start again whenever `broadcastDestination()`, the label plus the base URL, changes: a Backend applied or removed, also in another tab (`storage` event), another network, an answer of this page's own server; the click handler compares it with `destinationShown` before anything else and sends nothing if it differs; a change during a question is found by `stopIfChanged()`, whose message is the only one) and from `sends`, the transactions whose POST is not answered yet ("Broadcasting…"). One POST at a time per transaction; a newer transaction is not held back. A POST is given up after 2 minutes: its outcome is then unknown and it can be sent again.
- Broadcast shows the locally computed TXID. Another TXID from the node means "outcome unknown", and
  the keys stay. If the page was reset or another transaction was created or combined during the send, the
  answer is told in a dialog only and changes no key or intent. Test mocks for `POST /tx` must answer with the real one (`tests/_txid.py`).
- **One transaction on the Broadcast card** (`dropFinalTransaction()`): a one-click Create clears an older
  combined one; a Create that fails after the PSBT was built removes an earlier unsent transaction together with
  its card; a sent one stays with its TXID until the next Create succeeds.
- Messages count inputs and outputs from 1.
- `pageSession` is bumped by `resetAll()` and by a real network change, which also stops both camera scanners. Work still running then must add
  nothing to the page (`beginLookup()`), or a WIF could reappear after a reset.

### Key-Origin Rule at Create (WIF or xfp + path + pubkey)
Every input must have **either** its private key (a WIF) **or** complete key origin —
fingerprint + full path + pubkey, which is what an xpub/zpub fetch supplies (`hasKeyOrigin()`,
`inputsMissingKeyOrigin()`). Anything else is blocked with `tell(missingKeyOriginMessage())`,
which lists each input and what is missing and points at the zpub route (Sparrow: Settings →
Keystore → xPub; Coldcard: Advanced/Tools → Export Wallet → Export XPUB, press 2 for zpub). The
field failure this prevents: rows with a fingerprint and account path but no pubkey got **no**
`bip32Derivation` at all, and a P2WPKH input came back spent with a legacy scriptSig.

- **The path must be complete** (`isFullKeyPath()`): it starts with `m/` and every number is below
  2^31. bip174 silently drops the first segment of a relative path and wraps larger numbers.
- **The public key must match the input's script**, or Create is blocked.
- **Address-fetched rows have no editable HW fields** — a correct key origin cannot be typed
  without the per-address pubkey. They show a `.hw-hint` ("fetch with the wallet's zpub").
  Xpub-scanned rows keep the pre-filled fields (+ ✔️); manual rows (`addInput`) keep editable
  fields for the expert case, with the account-level-path question (`looksLikeAccountPath()`).
- **Software-signer override**: `#softwareSignerOverride` checkbox under Create — an explicit
  claim that a wallet matching by address (Bitcoin Core `walletprocesspsbt`, Sparrow/Electrum
  software keystore) will sign the key-less inputs. Off by default; **on by default in test mode**
  (the regtest E2E and Coldcard-simulation suites sign address-fetched inputs with Core).
  `resetAll()` restores the mode default. Tests of the block untick it explicitly.
- `_test_coldcard_website_e2e.py` fetches the Coldcard UTXOs by **account tpub** (`ckcc xpub
  m/84h/1h/0h`) and types the fingerprint once in the source label; it leaves the override off.

### Broadcast Response Validation
`fetch` does not throw on HTTP 4xx, and mempool.space returns the node's error
string in the body of a 400. The broadcast handler checks `response.ok` AND that
the body is exactly 64 hex characters before reporting a TXID — otherwise a
rejected transaction ("min relay fee not met") was displayed as a successful
broadcast.

- **Keys and intent are dropped only for a 200 with our own TXID.** An error in the page work after
  that is logged by name and never told as a failed broadcast; all keys go before any row is redrawn.
- **`sentTxids`** counts, per TXID, the POSTs that a node may have got (a 429 or 413 takes its own one back, never
  another's), so that a refusal or "missing or spent" can mention the other attempt. It survives a reset and a network
  switch on purpose: the same coins can be entered again. It holds TXIDs only, in memory.
- **Outcome unknown**: a 5xx or a 408 (a gateway can fail after the node got the transaction), another TXID, a
  2xx answer without a TXID, a lost connection, no answer within 2 minutes. `#broadcastResult` says so too, in place of an older message.
- **The node already has it** (`txn-already-known`, `txn-already-in-mempool`, `txn-same-nonwitness-data-in-mempool`, `already in block chain`,
  `outputs already in utxo set`): said with the TXID, not as a rejection, but not as a confirmed send either, so
  the keys stay and `broadcastConfirmed()` is false. A conflict or missing inputs stays a rejection.
- **Missing or spent inputs** (`missingorspent`, `missing-inputs`, `Inputs missing or spent`): "Not accepted: the node says
  that these coins are already spent, or it does not know them", with the TXID to look up. It says that an earlier attempt
  may have gone through only when this page sent the same transaction before (`sentTxids`).
- **HTTP 429 and 413** are the server's limits, not the node's answer: "Not sent", never "rejected". They do not count as an
  earlier attempt.
- **The TXID in the result line is a link** to its mempool.space page (`explorerTxUrl()`), only on mainnet and testnet4 with
  no custom backend, no `serverMode` and not offline: a private node's user must not be sent to a public explorer. The text
  of the line is the same with and without the link; code and tests read it.
- **`server.py` answers 400 only for the node's error codes -22, -25, -26 and -27** at the start of bitcoin-cli's message
  (`_broadcast_status()`), 504 for a timeout and 502 for anything else, -28 (still starting) included.
- **`server.py` gives `sendrawtransaction` its transaction by `-stdin`**: Linux allows 131,072 characters in one
  argument, and a large sweep has several times that. A body that is not hex is refused first.
- An answer over 300 characters is shown by its two ends, because the reason can be last.
- **An error while the answer is handled** ends in a message with the TXID: outcome unknown, or "was broadcast"
  when the node had confirmed it. It drops no key.
- After a confirmed send, no later answer for the same transaction replaces "Broadcasted TXID".

### Hardened Path Normalization
bitcoinjs-lib only recognizes `'` (apostrophe) for hardened BIP32 path segments. The `h` and `H` suffixes used by Coldcard and other hardware wallets are silently treated as unhardened, producing wrong indices in the PSBT binary. The derivation path is normalized (`h`/`H` → `'`) when reading from the DOM before writing to `bip32Derivation`.

### Output Percentage Labels & Wipe
Each output row has a value (sats) field, a small read-only percentage label below it, and a Wipe checkbox.
- **Percentage label**: `updateOutputPercentages()` displays `sats / totalInput * 100` as a small `<small>` label below the sats input. Purely informational — not editable.
- **Wipe output**: Only one output can have Wipe checked. The wipe row's value is auto-calculated as `available - sumOfOtherOutputs`. Its value field is disabled.
- **Transaction size**: `estimateVsize()` is the only size estimate: Wipe, the fee line, the relay limit and Create's questions all use it (`coinVsizes()` gives the size per coin). Inputs by script type (`SCRIPT_SIZES`; 68 while the script is empty), outputs by script length (31 while the address is empty or invalid; `outputVsize()` remembers each valid address, decoding is slow, and never other text, which could be a key), with the longest signatures, so Wipe never pays less than the chosen rate. A P2PKH row whose WIF is for an uncompressed key counts 32 vB more.
- **Available sats**: `getAvailableSats()` returns `totalInput - estimatedFee`.
- **Fee line** (`updateFeeCalc()`): "Unassigned" appears only for money beyond the estimated fee that no output claims.
- **Fee rate required**: The fee rate field is collapsible with a chevron toggle and summary showing the current rate + estimated fee when collapsed.
- **Wipe calculation**: `recalcWipeOutput()` subtracts tip sats from available balance when calculating wipe output value.
- **Output rows must be complete** (`outputRowsProblem()`): Create refuses a row with an amount but no address, or an address but no amount, and a form with no destination at all. `gatherOutputs()` skips such rows, so without the check the money went to the miner or the tip became the only output.
- **Input rows must be exact** (`inputRowsProblem()`): Create refuses a txid that is not exactly 64 hex characters (uppercase and surrounding spaces are fine) and an output index that is not a whole number from 0 to 4294967295. bitcoinjs ignores junk after the txid, so such a row would be signed without being compared with its previous transaction; `parseInt` reads index `1e5` as 1. The check runs before the network waits and again, decisively, after them. The message never repeats the typed text, which could be a key; nor does the one about an invalid output address.
- **Amounts Create refuses** (`outputRowsProblem()`): an output or tip amount that is not plain digits (`parseInt` reads `1e5` as 1), an output below the dust limit of its script type (`SCRIPT_SIZES`; Bitcoin Core's `3 * (script bytes + 76)` for a witness script not listed there), and a custom tip of 1–293 sats.
- **Amounts Create asks about** (`costlyAmountQuestions()`, one question each): an unusual fee rate (`isUnusualFeeRate()`, see "Confirmations and Running Lookups"); a miner fee above the estimate by more than `max(1000, min(estimate / 2, 10000))` sats (whatever the outputs do not claim goes to the miner); when neither of those asks, a fee above 25% of the inputs (a mistyped rate raises the estimate too, and Wipe always pays the estimate); a tip above 5% of the inputs. The estimate is the fee rate times `estimateVsize()`, the same number Wipe pays.

### Tip Section
Collapsible section below Fee Rate with preset buttons and per-network donation addresses.

- **Toggle**: Chevron + summary (e.g., "100 sats | 0.1%") when collapsed. Defaults to collapsed with 0.99% preset active.
- **Presets**: `0.99%`, `0.5%`, `0.1%`, `No Tip` — clicking recalculates tip sats from total input. Active preset highlighted orange. Custom sats entry deselects all presets. A preset that works out below 294 sats (dust, so nodes would not relay the transaction) becomes no tip.
- **Per-network addresses** (`TIP_ADDRESSES` map): mainnet (`bc1q...`), testnet (`tb1q...`), regtest (`bcrt1q...`). Updated via `updateTipAddress()` on network change.
- **Integration**: `gatherOutputs()` appends tip as an additional output when sats > 0. `getTipOutputCount()` returns 0 or 1 for vsize estimation. `recalcTipIfPreset()` auto-recalculates tip when inputs change (called from `updateOutputPercentages()`).
- **Summary**: `updateTipSummary()` shows sats + percentage in the collapsed header.

### Default Rows on Page Load
One default empty output row is shown on page load. No default input rows — users click "+ Add Input (manual entry)" or use "Fetch & Add UTXOs".

### UTXO Container Selectors
`fetchUtxos()` adds `.utxo-source-label` divs to `#utxoContainer` alongside `[data-utxo]` rows. Always use `querySelectorAll('#utxoContainer [data-utxo]')` (not `.children`) to iterate inputs. Same for outputs: use `querySelectorAll('#outputContainer [data-output]')`.

`removeOrphanedSourceLabels()` cleans up source labels when UTXOs are removed. Called from both `addInput()` and `addFetchedInput()` remove handlers. When all UTXOs under a label are removed, the label is removed. When some remain, the label's total BTC and UTXO count are recalculated.

### Test Hook
When `window.__TEST_MODE__ = true` (set via `page.add_init_script`), internal functions are exposed on `window._fn`, the bitcoin library on `window._bitcoin`, and the ECC library on `window._ecc`. This also prevents regtest option removal when no server is detected. The test hook also exposes `window._ECPair` and `window._Buffer`.

### Testnet4 Browser Signing
The testnet4 E2E test signs PSBTs in the browser using ECPair (the page's own vendored `window._ECPair`; the CSP blocks a CDN). `sign_psbt_in_browser()` uses try/catch per input to skip non-matching inputs, enabling multi-wallet PSBT signing with a single function. Serial signing passes the partially-signed PSBT from key C to key D.

### Custom QR Code Generator (qr_generator.js)
All pages use `qr_generator.js` — a custom pure-JS QR code generator shared with the bitcoin-gift-paper-wallet project. It replaces the `qrcode-generator@1.4.4` CDN dependency.

**API**: `QRGenerator.generateQR(text, ecLevel)` returns a 2D boolean array (true = dark module). `QRGenerator.qrToCanvas(matrix, ctx, x, y, moduleSize, border)` renders to a canvas context.

**Rendering in index.html**: `renderQrToCanvas(matrix, canvas, fixedPixels)` iterates the boolean matrix using `matrix[row][col]` with fixed 16px pixel margins for consistent sizing across animated BBQr frames.

**Modes**: Alphanumeric (text fitting `0-9A-Z $%*+-./:` as it is) and byte (everything else, UTF-8 encoded). Mode is auto-detected. The text is never changed: pass capitals for a smaller code where case does not matter (bech32, UR). Keep the file identical to the gift wallet's `js/qr_generator.js`.

**Version range**: 1–20. Versions 7+ include BCH(18,6)-encoded version information in two 6×3 blocks.

### PSBT QR Code Display (BBQr and UR)
After creating a PSBT, results are shown in a collapsible area with PSBT hex, Download button, and a Show/Hide QR Code toggle. Above the code, a **BBQr | UR** switch (`.qr-format`): Coldcard Q reads BBQr only, Passport Prime UR only, SeedSigner both. BBQr is the default; the choice stays while the page is open and `resetAll()` returns it to BBQr (no storage). `drawPsbtQr()` is the only drawer and keeps at most one timer (`window._qrInterval`). The QR is rendered using `qr_generator.js` on a 350×350 canvas with fixed 16px pixel margins. `.qr-box` and the two-line `#qrPartInfo` keep their size, so a switch moves nothing.

- **BBQr**: `bbqr` (vendored) with `splitQRs(data, 'P', { encoding: 'Z', maxVersion: 20 })`; multi-part codes cycle every 250ms.
- **UR**: `URDecoder.createEncoder(bytes)`; each frame is made when it is due, every 250ms, endlessly when `total > 1`. A `RangeError` (over 2 MB) shows "Too large for a UR code. Use Download PSBT." in place of the code.
- **Too large for BBQr** (over 1,295 parts, about 1 MB that does not compress): `splitQRs()` throws, and the page says so. The canvas is blanked before every drawing and on hiding, so an older PSBT's code never stays.
- The final transaction's QR (`#showFinalTxQr`, offline page) is BBQr only.
- `renderQrToCanvas(matrix, canvas, fixedPixels)` uses fixed pixel margins so the pattern boundary stays identical across frames with different module counts.
- `lastPsbt` stores the created PSBT; `hidePsbtResult()` clears stale results when inputs change.

### QR Code Scanning (Upload Signed PSBTs)
The "Upload Signed PSBTs" section supports both file upload and camera-based QR scanning. A PSBT accumulator array collects PSBTs from both sources into a unified visual list.

- **Camera**: `getUserMedia({ facingMode: 'environment' })` opens rear camera in a 350px video element with orange border
- **Scan loop**: `requestAnimationFrame` → draw video to hidden `#qrScanCanvas` → `jsQR(imageData)` → `handleScannedQR()` (wrapped in try-catch to prevent silent loop death)
- **Format detection**: BBQr (`B$` prefix) → `handleBBQrPart()` with progress bar; raw binary PSBT → check first 5 bytes for magic `70736274ff`; base64 PSBT → decode + check magic bytes; hex PSBT → regex + magic bytes; raw transaction hex → version bytes `01000000`/`02000000` → sets `finalTxHex` and navigates to broadcast (Coldcard Q outputs finalized tx, not PSBT, when all inputs are signed); non-PSBT → "QR detected — not a PSBT" feedback
- **BBQr multi-part**: Deduplicates by part number, shows progress bar (`scanned/total`), calls `joinQRs(parts)` when complete
- **PSBT list**: `.psbt-list-item` cards show source badge (File/QR), label, byte count, and remove button. Styled like `.utxo-fetched` cards.
- **Combine handler**: Reads from `psbtAccumulator[]` instead of file input. Clears accumulator after successful finalize.
- **File input change handler**: Eagerly reads files into accumulator on selection, clears input for re-selection. Existing E2E tests work unchanged since `page.set_input_files()` triggers the change event.

### Fetch QR Scanner (Step 1: Scan Address/WIF/Xpub)
The fetch input has a 📷 button that opens a camera-based QR scanner for adding addresses, WIFs, and xpubs. Uses a separate scanner state (`fetchScannerStream`, `fetchScannerAnimFrame`) from the PSBT scanner to avoid conflicts.

- **`parseFetchQrData(data)`**: Parses scanned QR text. Dispatch order: gift wallet sweep URL (`sweep.html?wif=...` → extract WIF) → BIP21 URI (`bitcoin:addr?params` → extract address) → extended key → WIF → valid address → unrecognized string (paste as-is, `autoFetch: false`). Returns `{ value, autoFetch }` or `null`.
- **`handleFetchScannedQR(data)`**: Calls `parseFetchQrData()`, populates `#fetchAddress`, stops scanner, auto-triggers `fetchUtxos()` when `autoFetch` is true.
- **Camera setup**: Same pattern as PSBT scanner (`getUserMedia` + `jsQR` + `requestAnimationFrame`), separate element IDs (`#fetchQrVideo`, `#fetchQrScanCanvas`, `#fetchScanProgress`).

### Testnet4 Wallet Credentials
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

## Working Rules

- **Starting cold**: read the newest file in `handoffs/` first.
- **Keys and signing**: every change to such code, however small, is written by the `key-crypto-implementer` agent and
  reviewed by `key-crypto-reviewer` before it merges. A must-fix is fixed and reviewed again. If the reviewer's model is
  unavailable, the merge waits.
- **Look and layout**: changes of more than a line or two are written by `design-implementer`. Every one, however small, is
  reviewed by `design-reviewer` from screenshots at 360, 390, 820 and 1280 px.
- **Before a push**: run the suites the change affects and read their result lines. A green count can hide an aborted run.
- **Pull requests only**: `main` is the live site. The owner allows a session, in the cloud too, to push branches, open pull
  requests, review them and merge them without asking again, for work the owner asked for. Before a merge: the change is
  reviewed (the agents above where they apply, otherwise a full read of the diff), nothing that must be fixed is open, and
  "All checks passed" is green on the head commit. Afterwards look at the live page. Ask first before publishing a release, a
  force push, or deleting what the session did not create. Release code needs a yes of its own, see "Releases".
- **Never** put links to Claude sessions or artifacts in commits, pull requests or releases. Never print a key or a credential.
- **Say what was measured**, and label a guess as a guess. Test in Chrome only; Firefox and Tor are out of scope.
- **Keep tool output short**: long runs go to a file, then read the verdict lines.
- **Cloud sessions** are set up by `ci/cloud-session.sh` when they start. In a thread of a claude.ai Project, or with several
  repositories, that does not run: if `bitcoind` is missing, run `ci/cloud-setup.sh --simulator` first.

## Releases

`.github/workflows/release.yml` builds, tests, signs and drafts a release when a merge to `main` changes `VERSION`. The owner decided
that GitHub signs, with a key that only `main` can use (environment `release`). A session can merge and is an administrator, so an
approval click would protect nothing: the protections are `main` only, the visible history, and these rules.

1. The owner asked for a release. Then a pull request changes only `VERSION` (one line, like 1.6.1) and adds
   `release-notes/<version>.md`. No template braces in that file: GitHub Pages builds the site with Jekyll and would fail.
2. Merge it. The run ends with a **draft**. Failed: running it again from the Actions page repeats the same commit, so that helps
   only when the code was not at fault. Otherwise fix it, then merge a new change of `VERSION`.
   **A version that was ever signed is never used again**: after a deleted draft, or a failure after the signing step, take the next number.
   The run refuses a version that is not higher than every `v<version>` tag. If the version itself is released, it is green and does nothing.
3. `python3 ci/release.py verify <version>`, from an up-to-date `main`. It checks key, version, commit, files and checksum.
4. Ask the owner before publishing. Afterwards run the same command again: it must say PUBLISHED, and now compares the tag too.

- **Release code is key code**: everything under `.github/workflows/` (any workflow on `main` can ask for the key), `ci/release.py`,
  `ci/sign-release.sh`, `ci/release-key.asc`, `tools/build-offline.py`, their test, and how `VERSION` is used. The `key-crypto` pair writes and reviews it, and a session merges a change to it
  only with the owner's yes to that very change.
- **Never** edit environments, secrets or rulesets, and never print or copy the signing secret.
- **The signature names version and commit** (notation `release@byteapps.com=v1.6.1 <commit>`), so an older signed file is refused
  under a new version. The fingerprint is pinned in `ci/sign-release.sh`; the README has it too, with the key of the releases up to v1.6.0.
- **The key expires on 2028-01-01.** After that `verify` refuses even older releases, until `ci/release-key.asc` has a later date.
  Renewing takes both: the new public key in `ci/release-key.asc`, and the secret with the new date, which only the owner replaces.
- **Only the signing step is given the key**, and passes it to stdin of `ci/sign-release.sh`. The file's SHA-256 comes from the build job's output,
  because any job of the run could replace the artifact.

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
python3 tests/run_all.py --only security         # all its parts side by side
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

## Tools

### `tools/sign-psbt.py` — PSBT Signing
Signs a PSBT file with a WIF private key. Outputs `<name>-signed.psbt` in the same directory (overwrites if exists). Requires `pip install embit`.

```bash
python3 tools/sign-psbt.py <psbt-file> <wif>
```

### `tools/qr-scanner.html` — QR Code Data Inspector
Web-based QR scanner that opens the camera and displays raw QR code data with format detection. Detects BBQr frames, binary/hex/base64 PSBTs, and raw transaction hex. Used to inspect Coldcard Q QR output. Open via `http://localhost:8000/tools/qr-scanner.html`.

## Known Issues

### Coldcard Q auto-finalizes via QR when all inputs are signed
When the Coldcard Q receives a PSBT via QR code where all inputs have `partial_sigs` (i.e., all inputs are already signed or signable), it auto-finalizes and outputs a raw transaction hex instead of a PSBT. This differs from `ckcc sign` via USB, which returns a PSBT with `partial_sigs` (not finalized). The auto-finalization incorrectly puts P2WPKH witness signatures in `scriptSig` (P2PKH-style) instead of the witness field, causing "Witness requires empty scriptSig" on broadcast. **Workaround**: WIF inputs are left unsigned when creating the PSBT for QR display to the Coldcard. After the Coldcard signs its input and returns the PSBT, WIF inputs are signed in the browser during the combine step.

### `ckcc addr` blocks the Coldcard USB interface
`ckcc addr -s -q <path>` returns the address to the CLI immediately, but the Coldcard's `show_address` protocol command displays the address on the device screen and waits for the user to dismiss it (press OK/X). While the address is displayed, the device is "busy" — any subsequent `ckcc` command (including `ckcc sign`) fails with "Coldcard is handling another request right now." There is no `--no-display` or `--silent` flag. The Coldcard tests use `ckcc pubkey` + local address derivation via embit instead to avoid blocking the device.

## Dependencies

- Python 3 + Playwright (`pip install playwright && playwright install chromium`)
- [embit](https://github.com/nicolo-ribaudo/embit) (`pip install embit`) for `tools/sign-psbt.py` and Coldcard tests
- [ckcc-protocol](https://github.com/Coldcard/ckcc-protocol) (`pip install ckcc-protocol`) for real Coldcard MK4 tests
- Bitcoin Core v28.1 or newer (bitcoind + bitcoin-cli) for E2E tests
- No npm/node required at runtime — all JS dependencies are pre-built into `vendor/deps.js`/`vendor/jsqr.js` and loaded locally; node/npx is only needed to re-vendor (`tools/vendor-deps.py`)
- `psbt-decoder/` git submodule for the Transaction Preview (`git submodule update --init`)
