# QR codes: making and scanning them

## Custom QR Code Generator (qr_generator.js)
All pages use `qr_generator.js` — a custom pure-JS QR code generator shared with the bitcoin-gift-paper-wallet project. It replaces the `qrcode-generator@1.4.4` CDN dependency.

**API**: `QRGenerator.generateQR(text, ecLevel)` returns a 2D boolean array (true = dark module). `QRGenerator.qrToCanvas(matrix, ctx, x, y, moduleSize, border)` renders to a canvas context.

**Rendering in index.html**: `renderQrToCanvas(matrix, canvas, fixedPixels)` iterates the boolean matrix using `matrix[row][col]` with fixed 16px pixel margins for consistent sizing across animated BBQr frames.

**Modes**: Alphanumeric (text fitting `0-9A-Z $%*+-./:` as it is) and byte (everything else, UTF-8 encoded). Mode is auto-detected. The text is never changed: pass capitals for a smaller code where case does not matter (bech32, UR). Keep the file identical to the gift wallet's `js/qr_generator.js`.

**Version range**: 1–20. Versions 7+ include BCH(18,6)-encoded version information in two 6×3 blocks.

## PSBT QR Code Display (BBQr and UR)
After creating a PSBT, results are shown in a collapsible area with PSBT hex, Download button, and a "Show QR code to sign" / "Hide QR code" toggle. Above the code, a **BBQr | UR** switch (`.qr-format`): Coldcard Q reads BBQr only, Passport Prime UR only, SeedSigner both. BBQr is the default; the choice stays while the page is open and `resetAll()` returns it to BBQr (no storage). `drawPsbtQr()` is the only drawer and keeps at most one timer (`window._qrInterval`). The QR is rendered using `qr_generator.js` on a 350×350 canvas with fixed 16px pixel margins. `.qr-box` and the two-line `#qrPartInfo` keep their size, so a switch moves nothing.

- **BBQr**: `bbqr` (vendored) with `splitQRs(data, 'P', { encoding: 'Z', maxVersion: 20 })`; multi-part codes cycle every 250ms.
- **UR**: `URDecoder.createEncoder(bytes)`; each frame is made when it is due, every 250ms, endlessly when `total > 1`. A `RangeError` (over 2 MB) shows "Too large for a UR code. Use "Download for signing (PSBT)"." in place of the code.
- **Too large for BBQr** (over 1,295 parts, about 1 MB that does not compress): `splitQRs()` throws, and the page says so. The canvas is blanked before every drawing and on hiding, so an older PSBT's code never stays.
- The final transaction's QR (`#showFinalTxQr`, offline page) is BBQr only.
- `renderQrToCanvas(matrix, canvas, fixedPixels)` uses fixed pixel margins so the pattern boundary stays identical across frames with different module counts.
- `lastPsbt` stores the created PSBT; `hidePsbtResult()` clears stale results when inputs change.

## QR Code Scanning (Upload Signed PSBTs)
The "Upload Signed PSBTs" section supports both file upload and camera-based QR scanning. A PSBT accumulator array collects PSBTs from both sources into a unified visual list.

- **Camera**: `getUserMedia({ facingMode: 'environment' })` opens rear camera in a 350px video element with orange border
- **Scan loop**: `requestAnimationFrame` → draw video to hidden `#qrScanCanvas` → `jsQR(imageData)` → `handleScannedQR()` (wrapped in try-catch to prevent silent loop death)
- **Format detection**: BBQr (`B$` prefix) → `handleBBQrPart()` with progress bar; raw binary PSBT → check first 5 bytes for magic `70736274ff`; base64 PSBT → decode + check magic bytes; hex PSBT → regex + magic bytes; raw transaction hex → version bytes `01000000`/`02000000` → sets `finalTxHex` and navigates to broadcast (Coldcard Q outputs finalized tx, not PSBT, when all inputs are signed); non-PSBT → "QR detected — not a PSBT" feedback
- **BBQr multi-part**: Deduplicates by part number, shows progress bar (`scanned/total`), calls `joinQRs(parts)` when complete
- **PSBT list**: `.psbt-list-item` cards show source badge (File/QR), label, byte count, and remove button. Styled like `.utxo-fetched` cards.
- **Combine handler**: Reads from `psbtAccumulator[]` instead of file input. Clears accumulator after successful finalize.
- **File input change handler**: Eagerly reads files into accumulator on selection, clears input for re-selection. Existing E2E tests work unchanged since `page.set_input_files()` triggers the change event.

## Fetch QR Scanner (Step 1: Scan Address/WIF/Xpub)
The fetch input has a 📷 button that opens a camera-based QR scanner for adding addresses, WIFs, and xpubs. Uses a separate scanner state (`fetchScannerStream`, `fetchScannerAnimFrame`) from the PSBT scanner to avoid conflicts.

- **`parseFetchQrData(data)`**: Parses scanned QR text. Dispatch order: gift wallet sweep URL (`sweep.html?wif=...` → extract WIF) → BIP21 URI (`bitcoin:addr?params` → extract address) → extended key → WIF → valid address → unrecognized string (paste as-is, `autoFetch: false`). Returns `{ value, autoFetch }` or `null`.
- **`handleFetchScannedQR(data)`**: Calls `parseFetchQrData()`, populates `#fetchAddress`, stops scanner, auto-triggers `fetchUtxos()` when `autoFetch` is true.
- **Camera setup**: Same pattern as PSBT scanner (`getUserMedia` + `jsQR` + `requestAnimationFrame`), separate element IDs (`#fetchQrVideo`, `#fetchQrScanCanvas`, `#fetchScanProgress`).
