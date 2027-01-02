# Keys, key origin, PSBT fields, signing

## PSBT Signing Flows
Two approaches both work through the UI:
- **Parallel**: Each party independently signs a copy of the unsigned PSBT → add both → "Combine signatures and review" merges signatures
- **Serial**: Party A signs → passes to Party B → B signs → upload single fully-signed file → Finalize (combine is no-op)

## Important: `walletprocesspsbt` requires `finalize=false`
Bitcoin Core's `walletprocesspsbt` defaults to `finalize=true`, which sets `final_scriptwitness` instead of `partial_signatures`. bitcoinjs-lib v7 can't re-finalize already-finalized inputs. Always pass `finalize=false` when signing for later UI combination:
```
walletprocesspsbt <psbt> true "DEFAULT" true false
```

## WIF-Based UTXO Fetching & Inline Signing
The fetch input also accepts WIF private keys (Wallet Import Format). `isWif(input)` validates against the selected network only (mainnet: 5/K/L, testnet/regtest: c/9) using `ECPair.fromWIF(input, getSelectedNetwork())`.

**Fetch flow** (`fetchUtxosFromWif()`):
1. Parse WIF via `ECPair.fromWIF(wif, network)` — catch and show error in `#fetchStatus`
2. Derive P2WPKH address via `bitcoin.payments.p2wpkh({ pubkey, network })`
3. Derive P2TR address via `pubkeyToAddress(pubkey, 'p2tr', network)`
4. Fetch UTXOs for both addresses, call `addFetchedInput()` with `wif` parameter
5. Clear `#fetchAddress` immediately (WIF must not linger in DOM)

**Per-UTXO WIF storage**: `addFetchedInput()` accepts optional `wif` parameter. When provided, keeps the key in memory only (`setRowWif()`/`getRowWif()`; the row carries the marker `data-has-wif`, never the key), adds a collapsible readonly WIF field (same pattern as HW wallet toggle), and shows ✔️ prefix on toggle. Manual input rows (`addInput()`) also have an editable WIF field — entering a valid WIF stores it the same way and shows the checkmark.

**Inline signing**: When `allUtxosHaveWif()` returns true, the Create button becomes "Sign and review (nothing is sent yet)". Clicking it creates the PSBT, signs each input with its per-UTXO WIF via `ECPair.fromWIF()` + `psbt.signInput()` (try/catch per input), finalizes, extracts the raw transaction, and navigates directly to the Broadcast step.

**Deferred WIF signing (mixed mode)**: When `someUtxosHaveWif()` returns true (mixed mode — some UTXOs have WIFs, some don't), WIF inputs are intentionally left unsigned at PSBT creation time. The unsigned PSBT is shown via QR/file for the HW wallet to sign its inputs. After the HW-signed PSBT is uploaded, the combine step signs WIF inputs in the browser via `ECPair.fromWIF()` + `psbt.signInput()`, then finalizes. This deferred approach avoids the Coldcard Q auto-finalize bug: if WIF inputs were pre-signed, the CC Q would see all inputs signed and auto-finalize via QR, incorrectly putting P2WPKH signatures in scriptSig (P2PKH-style) instead of witness.

**Dispatch order** in `fetchUtxos()`: text that starts with `[` (`readKeyWithOrigin()`) → `isExtendedKey()` → `isWif()` → single address.

## HD Wallet Import Dialog (xpub/zpub)
The fetch input accepts extended public keys (xpub/zpub/vpub/tpub/ypub/upub). Detecting one
(`isExtendedKey()`) opens the **Choose addresses from this wallet** dialog (`openHdImport()`) instead of scanning —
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
  are listed in the status** ("No coins on: 0/1, 1/0 …"), so a wrong-type pick is visible.
- **Short screens**: the dialog may be taller than 86vh there (`min(100%, max(86vh, 608px))`; a higher floor makes Import
  move at 1280x720 when the status appears). When the list step still does not fit, it scrolls, with the list's own scroll
  inside it, and Cancel / Import stay at its bottom edge; `scroll-padding-bottom` keeps a focused control from ending up under them.
- **Network validation**: mainnet keys rejected on testnet/regtest and vice versa (same messages
  as before), unsupported prefixes rejected — all before the dialog opens.
- Test hook exposes `openHdImport`, `hdPickType`, `hdDerive`, `hdFullPath`, `importHdAddresses`,
  `hdRenderList` and the `hdState` getter. `_test_coldcard_website_e2e.py` drives the dialog
  (tpub → type step → select the funded index) instead of relying on a scan.

## Key With Its Origin (`[fingerprint/84h/0h/0h]zpub…`)
SeedSigner shows its xpub this way; pasted text works too, with `h`, `'` or the typographic `’` and `′`. `readKeyWithOrigin()` checks it, then `openHdImport(xpub, origin)`
opens the dialog as for the bare key. The fingerprint is used at the import, as if it had been typed (`takeHdFingerprint()`).

- **Refused, with nothing added**: the number of path elements is not the key's depth, or the last one is not its child number; the path is not
  `purpose'/coin'/account'` with purpose 84, 86 or 49 (the rows would get a guessed path that the device does not know); the purpose does not
  fit the prefix, or the coin type the network; a master key (depth 0) with another fingerprint than its own; multisig (Zpub, Ypub, purpose 48).
  The network messages are those of the bare key.
- **The purpose names the address type**, so an `xpub` or `tpub` with its origin skips the type step.
- The fingerprint above an account key cannot be checked against the key: only the device knows. An animated code has the key's child number
  from its own path, so there that number proves nothing.
- **A different fingerprint that is on the page already is kept** and the difference is told after the import, on a line of its own in `#fetchStatus` (never in the dialog, where it would push Import off a small screen). `00000000` means that the wallet
  did not know it: it is left out, and said.
- **Text in brackets that holds anything but a public key is not kept**: it can be a WIF or an xprv. A scan never puts it into the field,
  a click on "Find coins" empties the field, and no message repeats it.

## Xpub Auto-Derivation (Hardware Wallet)
The HW wallet section includes an xpub field that auto-derives the compressed public key. Three functions handle this:
- **`normalizeExtendedKey(key)`** — Converts SLIP-132 prefixes (ypub/zpub/vpub/upub and multisig variants) to canonical xpub/tpub using a version-bytes map, so `bip32.fromBase58()` accepts any format.
- **`getRelativePath(fullPath, xpubDepth)`** — Extracts the unhardened child path relative to the xpub's depth (e.g., full path `m/84'/1'/0'/0/0` with depth 3 → `0/0`). Rejects hardened segments since xpub can only derive public children.
- **`derivePublicKeyFromXpub(xpubStr, fullPath)`** — Normalizes the key, parses it with bip32, derives the child node, and returns the 66-hex compressed public key.

When both xpub and path fields are filled, the pubkey field auto-populates and becomes read-only. When xpub is empty, pubkey reverts to manual entry (existing workflow preserved).

## Hardened Path Normalization
bitcoinjs-lib only recognizes `'` (apostrophe) for hardened BIP32 path segments. The `h` and `H` suffixes used by Coldcard and other hardware wallets are silently treated as unhardened, producing wrong indices in the PSBT binary. The derivation path is normalized (`h`/`H` → `'`) when reading from the DOM before writing to `bip32Derivation`.

## Key-Origin Rule at Create (WIF or xfp + path + pubkey)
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

## Output Key Origin
An output that belongs to an imported xpub carries its key origin, so the device can recognise it.
`outputOriginFields()` is **all or nothing**: P2SH-P2WPKH also needs its `redeemScript`, or a
Coldcard rejects the whole PSBT ("Missing redeem script for output #1"). A wrong or incomplete
origin is left out entirely.

## Taproot Inputs Need `tapInternalKey`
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

## P2SH-P2WPKH Inputs Need `redeemScript`
bitcoinjs refuses to sign a P2SH input without its `redeemScript` ("scriptPubkey is
P2SH but redeemScript missing"). For P2SH-P2WPKH (`a914…87`) the redeemScript is the
P2WPKH program of the pubkey. `createPsbtFromInputs()` attaches it when the row has a
pubkey or WIF (`inputPubkey()` → `p2shP2wpkhRedeemScript()`), and `signInputWithWif()`
attaches it from the WIF for uploaded PSBTs that lack it. The helper verifies
`hash160(redeemScript)` against the scriptPubKey and returns null on mismatch, so a
wrong key never attaches a bogus script.

## Inputs a Signer Has Finalized
Passport Prime finalizes all its inputs. SeedSigner strips the PSBT it returns: of a Taproot input only `finalScriptWitness` is left, of
any other only the partial signatures, without amount, script, `redeemScript` or key origin. (It also refuses a PSBT with more than one kind of coin.)
`checkFinalizedInputs()` runs before any WIF signs, on final inputs and on partial signatures, whether or not data was missing:

- **Missing UTXO data comes from the page row or `rawTxCache`**, for every input as soon as one is signed, so also for a WIF input that
  the signer left empty. The row's amount is used only for SegWit, whose signatures commit to it. A P2SH coin counts as nested SegWit only
  when its P2WPKH `redeemScript` is known and hashes to its script (`nestedRedeemScript()`: from the input, the signing key or the row's key).
  P2PKH and any other P2SH take only the previous transaction. What the PSBT has itself is never replaced. If a signed input stays
  without, Combine refuses and asks for the unsigned PSBT.
- **A missing `redeemScript`** of nested SegWit is attached only when it hashes to the script, from the key that signed or else the row's key.
- **Final inputs**: exact shape and a valid signature for this transaction, single-key types only.
- **Partial signatures** of single-key coins: the address's own key, and valid for this transaction and amount. Multisig is left
  to bitcoinjs as before, but is refused when its scripts are missing. `tapKeySig` is not verified here (only its sighash).

`finalizeRemainingInputs()` finalizes the rest; never call `finalizeAllInputs()` on uploads.

## Sighash Policy (hard block, no override)
Dustpan writes no sighash type, so signers use their default: ALL for ECDSA, DEFAULT for Schnorr.
Anything else (NONE, SINGLE, ANYONECANPAY) would let a third party change the transaction after it
is signed, so it is refused. `checkPsbtSighashes()` runs on every upload and on the combined PSBT
before any WIF signs; `checkFinalTx()` (witness guard + `checkFinalTxSighashes()`) runs after
finalize, on a scanned raw transaction and at Broadcast. A prevout type known only from the PSBT is
treated as a claim. The comment above `sighashName()` lists what cannot be detected.

## Legacy-scriptSig Guard (Coldcard Q auto-finalize bug)
A native segwit input (`0014`/`0020`/`5120`, see `isWitnessProgramScript()`) must be spent with an
**empty scriptSig**; the Coldcard Q auto-finalize bug produces `<sig> <pubkey>` in scriptSig and an
empty witness, which the network rejects ("Witness requires empty scriptSig"). Three guards name the
input and explain the fix (`LEGACY_SCRIPTSIG_HINT`: add the `-signed.psbt`, not `-final.txn`/QR;
sign with the CC Q first when serial):
- `checkPsbtFinalizedInputs(psbt)` — run in the combine handler **before** `finalizeAllInputs()`,
  on inputs the device already finalized (`finalScriptSig` on a witness-program prevout).
- `checkFinalTxWitness(txHex)` — run on the extracted tx after finalize, on a **scanned raw tx**
  before it is accepted, and on **Broadcast** click. It learns each input's prevout type from the
  page's UTXO rows (`rowScriptsByOutpoint()`); inputs matching no row are skipped.
Regression fixture: a real mainnet 2-in/2-out sweep in unit-test section 42.

## Coldcard Q auto-finalizes via QR when all inputs are signed
When the Coldcard Q receives a PSBT via QR code where all inputs have `partial_sigs` (i.e., all inputs are already signed or signable), it auto-finalizes and outputs a raw transaction hex instead of a PSBT. This differs from `ckcc sign` via USB, which returns a PSBT with `partial_sigs` (not finalized). The auto-finalization incorrectly puts P2WPKH witness signatures in `scriptSig` (P2PKH-style) instead of the witness field, causing "Witness requires empty scriptSig" on broadcast. **Workaround**: WIF inputs are left unsigned when creating the PSBT for QR display to the Coldcard. After the Coldcard signs its input and returns the PSBT, WIF inputs are signed in the browser during the combine step.
