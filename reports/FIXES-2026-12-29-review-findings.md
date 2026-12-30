# Fixes for the 2026-12-29 review

Findings: [REVIEW-2026-12-29-pr19-pr20.md](REVIEW-2026-12-29-pr19-pr20.md).
Dustpan branch `fix/review-findings`; decoder branch `agent/schnorr`. Merged 2026-12-29 as
ByteApps/dustpan#21 and ByteApps/psbt-decoder#4.

## The five findings

| # | Problem | Fix |
|---|---|---|
| 1 | Coldcard refused sweeps back to a nested SegWit (BIP49) address | Outputs carry the redeem script with the key origin, or no origin at all |
| 2 | Weak signature types (NONE, SINGLE, ANYONECANPAY) were finalized | Refused on upload, combine, finalize, scan and broadcast; no override |
| 3 | Failed address lookups looked like empty addresses | Retried, then reported as failed; one lookup at a time on the local bridge |
| 4 | WIF lookup accepted malformed backend data | Same validation as other lookups; both address types checked before adding |
| 5 | `server.py`: overlapping scans, LAN access, credential variables | Scan lock with retry; IP-only hosts under `--lan`; variables read only with `--connect` |

Finding 1, same sweeps on simulated MK4 and Q1: signs with `app.js` from `f7f66f1` (before the
regression), fails from `23f9da7` ("Missing redeem script for output"), signs with the fix.

## Found while fixing

| Problem | Seen how |
|---|---|
| Any Coldcard account other than 0 could not be swept | Simulator: "Deception regarding change output" |
| Reset during Create, then new coins: the old click could sign with the new key | Failing test |
| A WIF lookup still running at reset put the key back on the page | Failing test |
| Combine showed the page's amount while the key signed over the PSBT's | Reviewer, by running |
| Cancel in the HD import dialog did not stop the import | Failing test |
| A late broadcast answer cleared keys entered after a reset | Failing test |
| Relative or oversized path numbers were written as a different path | Reviewer, by running |
| A false claim about a coin's type hid a weak signature (not reachable to broadcast) | Reviewer, by running |

PSBT Decoder: bad 65-byte Schnorr signatures, unchecked final scripts, and decoy keys.

## Left open

- A slow fee-rate answer can show the previous network's rates.
- Switching network during a custom backend test can show "Connected" under the wrong network.
- Reset does not stop a camera scan.
- A successful broadcast also clears keys of rows added while it was being sent.
- For native SegWit and Taproot rows, Create does not compare a hand-edited amount with the previous
  transaction. The result is a transaction the network rejects, not lost coins. Fix this one first.
- Create can wait silently for 4 s (14 s with rows) if the backend stalls, and its button stays live;
  extra clicks repeat the work.
- After a failed Create, the Broadcast card can still show the previous preview. It cannot be sent.
- An absurdly large amount gives a cryptic error.
- `server.py`: a page from another origin cannot read an answer, but its GET can start a scan and
  hold the scan lock; waiting for that lock has no limit.
- `server.py`: any page served from localhost, on any port, can read lookups and send transactions.
- P2SH multisig rows, and Taproot rows with a script tree, are blocked at Create if a public key is
  filled in. Clearing it avoids that.
- The part of a typed path above the xpub is not checked.
- A late 5xx broadcast answer is reported as rejected, though the outcome may be unknown.
- A Taproot script path that does more than check signatures cannot be judged for its type.

## Results

- App code tested: `d3c16f2`; later commits change only docs and tests. All 18 suites pass: 17 in one
  `run_all.py --testnet4` run, and `testnet4` (27 checks) on its own after its repair in `4f41fdd`.
  Security 453 checks, unit 525, `cc-mixed` 160 on simulated MK4 and Q1.
- Decoder `44575fa` (merged; adds a limit on signature checks and ignores scripts the coin does not
  commit to): its unit and browser tests pass, and so do Dustpan's unit, security, pages,
  decoder and offline suites against it. Dustpan is pinned to it.
- Independent reviews of the Dustpan signing code: three, all PASS WITH NOTES. The last one covers
  `d3c16f2` and has no must-fix. Decoder: four; the third failed `71fcbf8`
  (page freeze), and the fourth passed the fix.
- Refusing weak signature types outright, with no override, was the implementer's choice.

## Not tested

Physical devices, other vendors, the Coldcard Q camera and QR flow, the simulator on Linux.
