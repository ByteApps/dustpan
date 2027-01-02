# Transaction preview, offline build, Content Security Policy

## Transaction Preview (PSBT Decoder submodule)
`psbt-decoder/` is a **git submodule** of [ByteApps/psbt-decoder](https://github.com/ByteApps/psbt-decoder),
pinned to a reviewed commit (run `git submodule update --init` after cloning; bump the pin
deliberately with `git -C psbt-decoder checkout <sha>` + commit). It renders the verdict, stats
and money-flow diagram for the transaction in a **Review what will be sent** block on both cards:
`#psbtPreview` (Create, after "Create transaction to sign"; below the buttons, because it grows when loaded) and `#finalTxPreview` (Broadcast, after finalize).

- `renderTxPreview(containerId, hex)` builds the block: heading toggle, `N inputs → M outputs
  [· finalized]` summary (`txPreviewInfo()`), a **All technical details ↗** link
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

## Offline Build (Tails)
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
  signed without one (P2PKH, P2SH of unknown kind) are refused (asked about instead for a software signer, see
  "Previous Transactions"); nested SegWit with a known key goes through. The message gives the way (`offlineRoute()`): the
  online page makes an unsigned file from the coin's address, never from its key, with the software-wallet box
  ticked, and step 2 here signs it ("Dynamic layout" in `docs/flow-and-broadcast.md`). Coins without a key here go in by hand
  there, and their wallet signs first. After an earlier Create the page must be cleared first, because Combine refuses a file that
  differs from `intentSnapshot`. When only P2SH coins are missing, no route is given: a key that fits would have made them nested SegWit.
  An uncompressed key (`5…`, `9…` on test networks) adds 32 vB per input that the online page cannot know, so the text suggests a higher fee rate.
- **Fetch UI hidden.** `#utxoFetchGroup` (the address/xpub/WIF input, its 📷 scanner, and the
  "Find coins" button) is hidden; `#offlineFetchHint` explains manual entry (`+ Add a coin by hand`) or
  building the PSBT elsewhere. Manual add, WIF entry, and PSBT upload/scan/combine/sign are
  untouched — none of them ever needed a network.
- **Broadcast hand-off, not a POST.** `updateBroadcastLabel()` and the `#broadcastTx` click handler
  both short-circuit offline: the button reads "Copy / download & send from an online device"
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
  either — nothing to pop up to offline). The "All technical details ↗" link and each PSBT
  list item's "inspect ↗" link (both would 404 — there's no standalone `psbt-decoder/` page in one
  file) are hidden offline; the embedded preview covers inspection instead.
- **OFFLINE badge** (`#offlineBadge`, hidden online) next to the `<h1>`.
- All of the above is additive, hidden-by-default DOM/JS in the *same* `index.html` shared with the
  online page — `tools/build-offline.py` never patches app logic, only inlines assets and flips the
  one flag. The one non-additive change is the CSP meta tag's `content="..."`, swapped for the
  offline variant (see "Content Security Policy" below) since a page that has inlined everything
  needs `'unsafe-inline'` to run any of it, and can then afford to drop `connect-src` to `'none'`.

## Content Security Policy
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
