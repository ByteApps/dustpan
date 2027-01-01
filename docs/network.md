# Network detection, API routing, your own node

## Network Auto-Selection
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

## API Routing
`getMempoolBaseUrl()` returns a saved custom-backend override for the selected network when one
exists, else throws while `backendDecided()` is false, else `/api` when the network is `serverNetwork` (the one behind `server.py`, with `--regtest` or
`--connect` on any chain), else the mempool.space URL for that network. So another network picked by hand
on a bridged page keeps its default and never reaches the bridge. What depends on the backend is decided
from the base URL, not from `serverMode`: `isPageServer(base)` (one lookup at a time), `scansSlowly(base)`
(10 minutes and the scan hint), `usesMempoolSpace()`, `serverName()`, `broadcastLabel()`, `defaultBackendName()`. The server
mirrors mempool.space paths (`/api/address/<addr>/utxo`, `/api/tx/<txid>/hex`, `/api/tx` POST,
`/api/v1/fees/recommended`, `/api/blocks/tip/height`) so frontend fetch calls work identically for
all networks — see "Custom Backend" below for the override mechanism itself.

## Custom Backend (point a network at your own node)
Privacy: lets a user route one network's calls to their own esplora-compatible server (electrs, a
self-hosted mempool instance backed by Fulcrum, Blockstream esplora) instead of mempool.space, so
addresses never leave their network. A collapsible **Backend** section (chevron + summary, same
pattern as Network fee/Tip/Lock Time) sits near the network dropdown.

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
