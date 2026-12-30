# How large can a sweep be? Dustpan, Sparrow and Coldcard

Date: 2026-12-30. Dustpan v1.3.1 (89755d2) for the regtest runs, 9192efe for testnet4.

The limit is the network's, not Dustpan's: nodes relay transactions up to 100,000 vB
(400,000 weight units). Dustpan, Sparrow's engine and a simulated Coldcard all reached it.

## How it was measured

- One key per script type, coins on a throwaway regtest node, PSBT created by the real page in
  headless Chromium with extended public keys. The same coins went to each signer.
- Coldcard: its own firmware (8ba875bd) in the desktop simulator, on a Mac. **A real device is slower.**
- Sparrow: the wallet code of the 2.5.7 release, called directly, without its window.
- "Accepted" on regtest is Bitcoin Core's `testmempoolaccept`.
- The Mac was also busy with other work, so times are rough.

## Largest sweeps to one address (regtest)

| Coins | Count | Size | Page: create | Sparrow: sign | Coldcard: sign | Result |
|---|---|---|---|---|---|---|
| Native SegWit | 1,465 | 99,295 vB | 48 s | 2.6 s | Mk4, 205 s | accepted |
| Nested SegWit | 1,095 | 99,412 vB | 27 s | 2.1 s | Mk4, 180 s | accepted |
| Taproot | 1,730 | 99,519 vB | 20 s | 3.5 s | stock firmware cannot sign Taproot | accepted (Sparrow) |
| Legacy, each from its own payment | 670 | 98,528 vB | 12 s | 1.8 s | Q, 3,103 s (52 min) | accepted |
| Legacy, all from one payment | 200 | 29,440 vB | 1.4 s | 0.7 s | Q, 285 s | accepted |
| Legacy, all from one payment | 250 | 36,790 vB | 1.9 s | 0.7 s | Q refuses: file over 2 MB | accepted (Sparrow) |
| 300 native, 300 nested, 300 legacy | 900 | 91,793 vB | 21 s | 1.9 s | Mk4, 2,949 s (49 min) | accepted |

Many outputs: 1 coin to 1,000 (31,080 vB) and 2 coins to 3,150 (97,798 vB) were signed by Sparrow,
the Mk4 (22 s for the larger) and the Q (17 s), and accepted.

Sparrow only took the legacy and mixed files after a field was removed from them (see "Found" below).

## Do the signers agree?

- Both many-output cases, and 20 native SegWit coins: byte-identical transactions from Sparrow, Mk4 and Q.
- In four large sweeps, 3,652 of 3,660 signatures were identical. The other 8 differ and have the same length;
  Bitcoin Core accepted both versions.

## Real network (testnet4)

| Transaction | Size | Network |
|---|---|---|
| 1 coin to 3,100 outputs (`9e7397b7…7e6efb`) | 96,181 vB | accepted and mined |
| 1,468 coins to 1 output (`d7ba34a7…b5e845`) | 99,684 vB | accepted |
| 1,480 coins to 1 output | 100,493 vB | rejected: `tx-size` |

The two accepted ones were built, signed with a WIF and sent by the page; signing 1,468 coins took 68 s.
The rejected one was built outside the page's checks.

## Practical limits

- A Coldcard refuses files above 2 MB. A legacy input carries the whole transaction that paid it, so
  many legacy coins from one large payment reach that first.
- With a Coldcard, keep legacy coins well under 200 in one sweep: signing time is the limit.
- The largest sweeps need 44 to 154 QR frames. Use a file or USB instead.
- mempool.space answered "Too many unspent transaction outputs (>500)" for one address on mainnet. On
  testnet4 it listed 3,099 coins at one address.

## Found on the way (fixed on the same branch as this report)

1. Create asked for every coin's previous transaction at once and ignored failures, which produced
   legacy PSBTs that no wallet accepts.
2. Legacy inputs carried `witnessUtxo`, and Sparrow refuses such a file.
3. A 135,789 vB transaction was signed without a word about the size limit.
4. The regtest server could stall when nothing read its log.
