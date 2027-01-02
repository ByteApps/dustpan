# Coins, outputs, fees, tip, lock time, size limits

## Fetched UTXO Cards
`fetchUtxos()` uses `addFetchedInput()` to create compact read-only cards with hidden `<input>` elements (txid, vout, value, scriptPubKey) that preserve PSBT creation compatibility. The full address is shown in the source label. The fetch input is cleared after fetching. No empty input row is shown on page load — users click "+ Add a coin by hand" for manual UTXO entry.

## Default Rows on Page Load
One default empty output row is shown on page load. No default input rows — users click "+ Add a coin by hand" or use "Find coins".

## UTXO Container Selectors
`fetchUtxos()` adds `.utxo-source-label` divs to `#utxoContainer` alongside `[data-utxo]` rows. Always use `querySelectorAll('#utxoContainer [data-utxo]')` (not `.children`) to iterate inputs. Same for outputs: use `querySelectorAll('#outputContainer [data-output]')`.

`removeOrphanedSourceLabels()` cleans up source labels when UTXOs are removed. Called from both `addInput()` and `addFetchedInput()` remove handlers. When all UTXOs under a label are removed, the label is removed. When some remain, the label's total BTC and UTXO count are recalculated.

## Output Percentage Labels & Wipe
Each output row has a value (sats) field, a small read-only percentage label below it, and a "Send everything" checkbox (called "Wipe" in the code and here). With two or more rows it reads "Send the rest" on every row: `wipeLabel()` gives the text, also to the questions that name the box, and `updateWipeLabels()` sets it whenever a row is added or removed.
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

## Previous Transactions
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
  fills it in itself. A hardware wallet and Sparrow do not accept such a file. In the offline build the message says how the online page helps (`offlineRoute()`). A P2SH coin among them is
  called "coin", never "legacy": it may be nested SegWit, and `nestedHint()` names the two ways out, its WIF in its
  row or the wallet's ypub (upub on test networks). A WIF in the fetch field finds P2WPKH and P2TR coins only.
- **PSBT fields**: native SegWit and Taproot carry `witnessUtxo` only, P2SH both, P2PKH and anything else
  `nonWitnessUtxo` only (BIP 174; Sparrow refuses a `witnessUtxo` there). So a reader needs
  `nonWitnessPrevout()` as well as `witnessUtxo`, never the latter alone.

## Size Limits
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

## Tip Section
Collapsible section below Network fee with preset buttons and per-network donation addresses.

- **Toggle**: Chevron + summary (e.g., "100 sats | 0.1%") when collapsed. Defaults to collapsed with 0.99% preset active.
- **Presets**: `0.99%`, `0.5%`, `0.1%`, `No Tip` — clicking recalculates tip sats from total input. Active preset highlighted orange. Custom sats entry deselects all presets. A preset that works out below 294 sats (dust, so nodes would not relay the transaction) becomes no tip.
- **Per-network addresses** (`TIP_ADDRESSES` map): mainnet (`bc1q...`), testnet (`tb1q...`), regtest (`bcrt1q...`). Updated via `updateTipAddress()` on network change.
- **Integration**: `gatherOutputs()` appends tip as an additional output when sats > 0. `getTipOutputCount()` returns 0 or 1 for vsize estimation. `recalcTipIfPreset()` auto-recalculates tip when inputs change (called from `updateOutputPercentages()`).
- **Summary**: `updateTipSummary()` shows sats + percentage in the collapsed header.

## Lock Time (Anti-Fee-Sniping)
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
