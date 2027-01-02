# Steps, questions, running work, Broadcast

## Step Indicator Wizard UI
The UI uses a 2-step wizard layout with numbered circles connected by a line: Build → Send.

**Step indicator**: `#stepIndicator` div with `.step` circles and `.step-line` connectors. Always shows 2 steps. States: active (orange `#f7931a`), done (green `#4caf50`), inactive (gray).

**Cards**: Two card divs (`#cardCreate`, `#cardBroadcast`) — only one visible at a time via `showCard(id)`. The broadcast card contains two sections: `#combineSection` (upload/combine PSBTs) and `#broadcastSection` (download/broadcast final tx).

**Dynamic layout** (`updateStepLayout()`):
- **All WIFs**: `#combineSection` hidden, `#broadcastSection` visible, button says "Sign and review (nothing is sent yet)"
- **Some or no WIFs**: `#combineSection` visible, `#broadcastSection` hidden (revealed after combine), button says "Create transaction to sign"
- **Offline build, all WIFs** (`signsAddedFile()`): `#combineSection` visible, because Create refuses legacy coins there and the online page's
  unsigned file is added instead; `#broadcastSection` only while there is a final transaction. A one-click transaction stands alone:
  `#combineSection` stays hidden until the page is cleared or a failed Create takes that transaction away. A combined one keeps it
  (`#combinedResult` has text). Introduction, list heading, button ("Sign and review"), the line after signing ("Signed. …") and two messages
  have their own words. Combine makes the same checks as everywhere, and one more before its question: an unsigned input of the file
  without a key here is refused by outpoint, because nobody signs later. A reused address brings all its coins on the online page.

Called on init and whenever UTXOs change (add/remove/fetch/WIF entry).

**Combine handler**: After successful combine, reveals `#broadcastSection` within the same broadcast card.

**Clickable steps**: Step circles have `cursor: pointer`. Clicking step 1 (Create) asks (`ask()`) about losing unsaved progress, then calls `resetAll()` to clear all page state. Clicking step 2 (Broadcast) navigates directly.

**`resetAll()`**: Clears all page state — removes UTXOs, resets outputs to one default row, clears fetch input/status, nullifies `lastPsbt`/`finalPsbt`/`finalTxHex`, clears PSBT accumulator, hides results, empties every hidden field and canvas that held a transaction (`#psbtHex`, `#wifSignedTxHex`, both QR codes), resets to step 1 / Create card.

**Network switch warning**: When switching networks while UTXOs or PSBTs exist, the page asks first. The dropdown shows the old network until the answer is yes; then `applyNetwork()` switches and calls `resetAll()`. `detectServer()` asks the same way (`askServerNetwork()`), and until the answer the page stays undecided, so no request goes out. The `previousNetwork` variable tracks the current network.

**Download Transaction**: The broadcast card's download button offers the finalized raw transaction hex (`.txn` file) instead of the PSBT.

**Signing hint**: A hint paragraph below the PSBT hex on the create card tells users to sign the PSBT with each wallet separately, then click "Next: add signed files" to add and combine them.

## Confirmations and Running Lookups
- `isUnusualFeeRate()`: Create asks on mainnet above `min(200, max(10, 3 x fastest fetched rate))`, or
  above 100 when none is known (a fetched rate above 1000 counts as none); on every network above 1000.
  A preset's rate is no exception: one is applied at load without a click, and the backend can be wrong.
  The 200 is for a backend that is wrong in every tier. The question names the fastest rate when known.
  The question about a fee over 25% comes only when no other fee question does.
- **Never use `confirm()` or `alert()`**: `tell(text)` and `ask(text, yes, no)` show the page's own `<dialog>` (text only,
  never HTML). They do not stop the page. Dialogs wait their turn. Buttons name the act ("Sign anyway" / "Go back"). Escape, the
  back gesture and the end of the page session (`endPageSession()`) mean no; messages survive a reset. The safe button has the
  focus. With two answers the safe one is the filled button and "yes" is outlined (CSS only). Neither a button nor Escape answers before the dialog was visible for 700 ms (`lookFirst()`, `madeTooEarly()`, as for Broadcast), and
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
- The sentence under the title says when bitcoin moves (`#whenSent`); the offline set-up writes its own text there.
- Tests answer with `on_dialog(page, handler)` from `tests/_dialogs.py`, never with `page.on("dialog")`. A native dialog, one that cannot be
  answered or one that shows a private key fails the suite. `window.__DIALOG_WAIT_MS__` shortens the 700 ms, in test mode only.
- `formChangedQuestion()`: if the form was edited after Create, Combine, Broadcast, Download and
  the final-transaction QR ask first and list the outputs of the real transaction.
- A question that lists outputs ends with `actuallySends()`: how many and how much in all, then the list, amount first (no indents: lines wrap). It can be cut
  off by the screen, so everything else the user needs, the fee included, comes before it and there is no closing question.
- "Stay on …" names `previousNetwork`, the network that a no keeps, never what the dropdown shows.
- Combine without a prior Create asks before any WIF signs, showing total in, total out and fee (`foreignPsbtTotals()`). It also names a fee above 25%
  of the inputs (`isLargeFee()`, shared with Create) and a lock time that is still in the future (`lockTimeWarning()`), unless every
  sequence is final. Without a known height, so always offline, it names any block height and says that it should be about the current block.
- `checkPrevoutsAgree()` (Create and Combine, before signing): the page row, `witnessUtxo` and the
  previous transaction (in the PSBT, or in `rawTxCache`) must agree on each coin's amount and script,
  and the output index must exist. A key signs over the PSBT's amount while the user sees the page's,
  so a disagreement is refused. Create checks the rows before it builds anything.
- `rowCoin(row)` is the only reader of a row's txid and output index. The txid is lower case, like the keys
  of `rawTxCache`. The index is digits only, at most 4294967295, else NaN: `parseInt` reads "0zz" as 0. A WIF
  row edited to such an index after Create matches no input at Combine and is reported.
- A new "Create transaction to sign" after a confirmed broadcast takes the sent transaction off the Broadcast card
  (`forgetSentTransaction()`), so it is neither offered again nor taken for the new one. A transaction that
  was rejected, or whose outcome is unknown, stays.
- Messages count inputs from 1 ("Input #1"). bitcoinjs counts from 0: `countingFromOne()` corrects its errors.
- Create does its network waits before it reads the form. After that only its questions wait, all of them before any key is used; without a question it is synchronous.
- Above 50 coins the clicked button says "Signing 60 coins…" ("Creating…" for a PSBT); above 200 `signingLabel()` adds a rough time ("Signing 1,468 coins, about a minute…"). Combine without a key here says "Checking 1,500 signatures…" above 50 signed inputs (`countSignedInputs()`, read for the label only; the files are read again after the wait). `afterPaint()` waits for that to show, 200 ms at most: in Create and Combine (`combining`) before anything is read, and again after a question, before `stopIfChanged()`. Never wait between that check and signing. Above 200 coins being signed or checked, a line under the clicked button (`showBusyNote()`) says the page will not respond; it lies over what follows (`.busy-anchor`), and what it covers is hidden meanwhile (without a transition), so nothing moves.
- **Broadcast is disabled until the final transaction has been on the screen for 700 ms**, however fast the work was: otherwise the second click of a double-click on Create, or one made during a freeze, sends it. Everything that puts a final transaction on the page calls `finalTransactionShown()`; `showCard('cardBroadcast')` does too, and so do the answer to a POST, a hidden tab that is shown again, and `updateStepLayout()` when it brings back a hidden `#broadcastSection` (only then: it runs on every change of the rows). `clickedTooEarly()` is the second line of defence. Tests click with Playwright, which waits for an enabled button; `element.click()` in the page does nothing on a disabled one.
- **`updateBroadcastButton()` alone sets the button's text and `disabled`**, from the 700 ms (which start again whenever `broadcastDestination()`, the label plus the base URL, changes: a Backend applied or removed, also in another tab (`storage` event), another network, an answer of this page's own server; the click handler compares it with `destinationShown` before anything else and sends nothing if it differs; a change during a question is found by `stopIfChanged()`, whose message is the only one) and from `sends`, the transactions whose POST is not answered yet ("Sending…"). One POST at a time per transaction; a newer transaction is not held back. A POST is given up after 2 minutes: its outcome is then unknown and it can be sent again.
- Broadcast shows the locally computed TXID. Another TXID from the node means "outcome unknown", and
  the keys stay. If the page was reset or another transaction was created or combined during the send, the
  answer is told in a dialog only and changes no key or intent. Test mocks for `POST /tx` must answer with the real one (`tests/_txid.py`).
- **One transaction on the Broadcast card** (`dropFinalTransaction()`): a one-click Create clears an older
  combined one; a Create that fails after the PSBT was built removes an earlier unsent transaction together with
  its card; a sent one stays with its TXID until the next Create succeeds.
- Messages count inputs and outputs from 1.
- `pageSession` is bumped by `resetAll()` and by a real network change, which also stops both camera scanners. Work still running then must add
  nothing to the page (`beginLookup()`), or a WIF could reappear after a reset.

## Broadcast Response Validation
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
