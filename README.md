# 🧹 Dustpan

*Formerly Bitcoin Address Sweeper.*

Dustpan — sweep Bitcoin from addresses, hardware wallets, and paper wallets into a single transaction (PSBT). Built on PSBTs ([BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)).

**[Live Demo](https://dustpan.byteapps.com/)**

## What It Does

This tool lets multiple wallet holders collaborate on a single Bitcoin transaction. Each person contributes UTXOs as inputs, signs their portion independently, and the results are combined into a finalized transaction ready for broadcast.

### Workflow

1. **Build** -- Add inputs (UTXOs) from multiple wallets by address, xpub (HD wallet import dialog), or WIF, set outputs and fee, then download the unsigned PSBT or display it as a QR code
2. **Sign** -- Each wallet holder signs the PSBT with their own wallet (hardware wallet, Bitcoin Core, hot wallet, or paper wallet)
3. **Combine signatures and review** -- Add all signed PSBTs, the tool merges signatures and produces the raw transaction
4. **Send** -- Send the finalized transaction to the Bitcoin network via mempool.space

### Signing Approaches

| Approach | How it works | In step 2 |
|----------|-------------|--------|
| **Parallel** | Each party independently signs a copy of the unsigned PSBT | Add all signed files |
| **Serial** | Party A signs, passes to B, B signs, passes to C... | Add the one final file |

Both approaches work through the same **Combine signatures and review** step.

## Features

- **Find coins** (UTXOs) by address, extended public key (xpub/zpub/vpub/tpub/ypub/upub), or WIF private key from mempool.space (or local regtest server) -- pasting an extended key opens the **Choose addresses from this wallet** dialog that derives receive/change addresses locally (free, unlimited paging) and fetches UTXOs for exactly the addresses you tick; WIF input derives both P2WPKH and P2TR addresses and fetches UTXOs from both
- **Inline signing** for hot/paper wallets -- when all UTXOs have WIF private keys, signs and finalizes the transaction in-browser without needing external signing tools, going straight from **Build** to **Send**
- **Fee rate presets** pulled live from the network (fast/medium/slow), with estimated fee and available sats display
- **Review what will be sent** on both steps -- verdict, stats, and money-flow diagram rendered by a sandboxed [PSBT Decoder](https://github.com/ByteApps/psbt-decoder) iframe, with a link to the full decoder
- **Anti-fee-sniping lock time** (None / Block / Date presets) defaulting to the current block height, matching Bitcoin Core, Electrum, and Sparrow
- **Key-origin enforcement** -- every input must carry either its WIF or a complete key origin (fingerprint + path + pubkey, supplied automatically by xpub fetches), plus guards that catch the Coldcard Q legacy-scriptSig finalize bug before broadcast
- **Optional tip** with preset percentages (0.99%, 0.5%, 0.1%) and per-network donation addresses -- included as a PSBT output only when sats > 0
- **Output percentage labels** showing each output's share of total input, with a **Send everything** option (**Send the rest** with several addresses) to sweep the remaining balance
- **QR code display** of the unsigned PSBT for air-gapped signing, as [BBQr](https://bbqr.org/) (Coldcard Q, the default) or UR (Passport Prime, SeedSigner); large PSBTs become animated multi-part QR sequences
- **QR code scanning** to upload signed PSBTs from hardware wallets via camera, with multi-part support (BBQr, and UR as shown by SeedSigner and Passport) and progress bar -- combine QR-scanned and file-uploaded PSBTs from different sources
- **Camera scanning in step 1** -- scan an address, WIF, xpub, BIP21 URI, or paper-wallet sweep URL straight into the field under **Where is the bitcoin now?**
- **Hardware wallet support** with BIP32 derivation paths, master fingerprint input (per xpub source, auto-propagated to all UTXOs), and xpub auto-derivation of compressed public keys (supports xpub/ypub/zpub/vpub/tpub/upub formats via SLIP-132 normalization)
- **CLI signing tool** (`tools/sign-psbt.py`) for hot wallet signing with WIF keys
- **Network auto-selection** -- Mainnet on GitHub Pages, Testnet4 on local static server, Regtest with regtest server
- **Network support** for Mainnet, Testnet4, and Regtest
- **Custom backend** -- point any network at your own esplora-compatible server (electrs, a self-hosted mempool instance, Blockstream esplora) instead of mempool.space, so addresses never leave your network (see [Use your own node](#use-your-own-node) above); restricted to same-origin/mempool.space/localhost by the page's CSP, hidden in the offline build
- **Step indicator wizard** with two steps (Build → Send) -- the Send step adapts to the inputs: all-WIF sweeps sign inline and go straight to sending, hardware-wallet flows show upload/combine first
- **Guided workflow** with brief instructions under each step
- **No server required** -- runs entirely in the browser on GitHub Pages
- **Offline build for Tails** -- `tools/build-offline.py` produces one self-contained `dustpan-offline.html` for `file://` use with no server and no network calls (see [Offline build (Tails)](#offline-build-tails) below)
- **Regtest mode** with a local Python server for development and testing
- **Connect-bridge mode** -- point `server/server.py --connect` at a bitcoind you already run (any chain) with no address index required, so node-runners without electrs can still fetch UTXOs, fees, and broadcast without leaving their own node (see [Bridge a bare bitcoind](#bridge-a-bare-bitcoind) above)

## Limits

Bitcoin nodes don't relay transactions above 100,000 vB. Dustpan can go right up to that, and refuses anything larger before signing.

| Coins in one sweep, to one address | About |
|---|---|
| Native SegWit (`bc1q…`) | 1,465 |
| Nested SegWit (`3…`) | 1,095 |
| Taproot (`bc1p…`) | 1,730 |
| Legacy (`1…`) | 670 |

With only a few coins, one transaction can pay about 3,150 outputs.

**I have more coins than that.** Sweep them in several transactions. When a sweep is too large, **Remove the … smallest coins** under **Network fee** takes out just enough of them, and **Undo** puts them back until you create the transaction or change the coins.

**I use a Coldcard.** Keep legacy coins well under 200 per sweep: 670 took 52 minutes on the simulator, and a real device is slower. Files over 2 MB are refused. Standard firmware can't sign Taproot inputs. For big sweeps, use a file or USB instead of QR.

**The page stops responding while it signs.** That's normal with many private keys: 1,468 coins took about a minute on a Mac. Leave the tab open.

**My address has more than 500 coins.** mempool.space may refuse to list them. Use [your own node](#use-your-own-node) under Backend.

How this was measured: [benchmark report](reports/BENCHMARK-2026-12-30-maximum-sweep-sizes.md).

## Usage

### GitHub Pages (Mainnet / Testnet)

Visit the [live demo](https://dustpan.byteapps.com/) -- no installation needed.

### Local Development (Regtest)

Requires [Bitcoin Core](https://bitcoincore.org/en/download/) (bitcoind + bitcoin-cli).

```bash
# Start the regtest server (launches bitcoind, mines initial blocks)
python3 server/server.py 8000 --regtest

# Open in browser
open http://localhost:8000/index.html
```

The server provides a faucet and auto-mining, and exposes mempool.space-compatible API endpoints so the frontend works identically across all networks.

### Offline build (Tails)

Tor Browser on [Tails](https://tails.net/) can't reach `localhost` (no dev server) and can't install a PWA, so the offline deliverable is **one self-contained HTML file** opened straight from disk (`file://`) -- no server, no install. UTXOs and PSBTs move by manual entry, file upload, or QR code only; everything that needs a network call (fetching UTXOs by address/xpub, fee-rate/tip-height lookups, broadcasting) is disabled or replaced with a manual hand-off.

**Download it (recommended):** every tagged release on the [Releases page](https://github.com/ByteApps/dustpan/releases) ships `dustpan-offline.html` with a `.sha256` checksum and a GPG detached signature (`.asc`) -- grab all three files of the latest, then [verify them](#verify-a-release). Building it yourself from a reviewed checkout is the more paranoid alternative:

**Build it:**

```bash
python3 tools/build-offline.py            # writes dist/dustpan-offline.html
python3 tools/build-offline.py --release  # + dist/dustpan-offline.html.sha256
```

Requires the `psbt-decoder` submodule to be checked out (`git submodule update --init`) -- it's composed into the offline file's **Review what will be sent** section at build time, never modified.

**Get it onto Tails:** copy `dustpan-offline.html` (and its `.sha256` and `.asc`, if you want to verify it again there) to a USB drive, then copy it from the USB drive into your Tails **Home** or **Persistent Storage** folder -- Tor Browser's sandbox can't read arbitrary USB mount paths directly. Open it with `File → Open File...` (a `file://` URL). Tor Browser's **Security Level** must be **Standard** or **Safer** -- **Safest disables JavaScript**, and this is a JavaScript wallet, so it can't run at all under Safest.

**What's different offline:** an **OFFLINE** badge appears next to the title; the network defaults to Mainnet with no server probe; the "Find coins" row is replaced with a hint to add inputs manually (**+ Add a coin by hand**: txid/vout/value/scriptPubKey) or build the PSBT elsewhere and sign it here; the fee rate is manual-only (defaults to 1 sat/vB); lock time still defaults to Block mode but you type the current height yourself (no tip-height fetch); and the Send step drops the mempool.space POST for a QR code of the raw transaction (BBQr, same pipeline as PSBT display) plus the existing Download button, so you can move the finished transaction to any online device to actually broadcast it. Manual UTXO/output entry, WIF signing, and PSBT upload/scan/combine all keep working as online, with one exception: a legacy coin (`1...`) needs its previous transaction, which only the online page can look up -- see [Legacy coins](#legacy-coins-addresses-starting-with-1) below. The offline file also carries a stricter Content-Security-Policy than the online page (`connect-src 'none'`) -- see "Content Security Policy" below -- so nothing in it can make a network connection even if something tried. See "Offline Build (Tails)" in `docs/preview-offline-csp.md` for the guard-by-guard breakdown.

#### Verify a release

You need [GnuPG](https://gnupg.org/download/) and the three files of the release in one folder. Get the public key once; it is [`ci/release-key.asc`](ci/release-key.asc) in this repository:

```bash
curl -fsSLO https://raw.githubusercontent.com/ByteApps/dustpan/main/ci/release-key.asc
gpg --import release-key.asc
```

Then, in the folder with the files:

```bash
gpg --status-fd 1 --verify-options show-notations --verify dustpan-offline.html.asc dustpan-offline.html |
  awk -v key=DBCD295B174628A6E07601224D1336EAA15448AB '
    $2 == "NEWSIG" { n++ } $2 == "GOODSIG" { g++ } $2 == "VALIDSIG" && $3 == key { v++ }
    END { if (n == 1 && g == 1 && v == 1) print "SIGNATURE OK, now check the version above"
          else { print "DO NOT USE THIS FILE"; exit 1 } }'
```

- Go by the last line: "SIGNATURE OK" or "DO NOT USE THIS FILE". It is OK only for exactly one signature, by exactly this key, which has neither expired nor been revoked. gpg's own "Good signature" is not enough: gpg says that for any key you have.
- "SIGNATURE OK" does not check the version. The line "Signature notation" must name the version you wanted, like `v1.6.1`, and after it the commit the file was built from.
- gpg shows the key as `DBCD 295B 1746 28A6 E076  0122 4D13 36EA A154 48AB`.
- "This key is not certified with a trusted signature" is expected: you have not told gpg that you trust this key.
- **Once a key has expired, every file it signed is refused**, also one signed before that date; gpg then says "Note: This key has expired!". The key up to v1.6.0 expires on 2027-09-29, the newer one on 2028-01-01. When its owner has extended the date, get the key again the same way and repeat the command. Until then, and always when gpg says that the key was revoked, do not use the file.

| Version | Signed with | Public key |
|---------|-------------|------------|
| v1.6.1 and later | `DBCD295B174628A6E07601224D1336EAA15448AB`, by GitHub Actions ([`release.yml`](.github/workflows/release.yml)) | [`ci/release-key.asc`](ci/release-key.asc) |
| v1.0.0 to v1.6.0 | `4126D4976F437302AD9CAE452682D314DF5F6579`, by the author | [keys.openpgp.org](https://keys.openpgp.org/search?q=4126D4976F437302AD9CAE452682D314DF5F6579) |

For a version up to v1.6.0, use that key and its fingerprint in the command; those signatures have no notation. The checksum alone (`shasum -a 256 -c dustpan-offline.html.sha256`) only finds a damaged download.

#### Example 1 -- sweep a paper wallet, fully air-gapped (the WIF never touches an online machine)

On any **online** device (phone is fine), using a block explorer or your own node, write down for each UTXO you're sweeping:

- `txid` and `vout` (output index)
- value in **sats**
- the address's `scriptPubKey` hex (explorers show it on the transaction's output; for a native-SegWit `bc1q...` address it looks like `0014<20-byte-hash>`)
- the current **block height** and a reasonable **fee rate** (sat/vB)

On **Tails**, open `dustpan-offline.html`:

1. **+ Add a coin by hand** -- paste txid / vout / value / scriptPubKey; expand the coin's **Private key (WIF)** field and paste the private key (a ✔️ appears on the toggle when it parses).
2. Repeat for each UTXO. Enter your destination address under **Send to** and tick **Send everything** to sweep everything after fees (or enter amounts manually).
3. Set the fee rate you noted under **Network fee**; under **Lock Time**, type the block height you noted (or choose *None*).
4. When every input has a WIF, the button reads **Sign and review (nothing is sent yet)** -- click it. You land on the Send step with the finished transaction as a QR code and a **Download Transaction** (`.txn`) button. Check **Review what will be sent** before moving on.
5. Broadcast from any online device: scan the QR (or carry the `.txn` file out on the USB stick) and paste the hex into mempool.space's *Broadcast Transaction* page, or run `bitcoin-cli sendrawtransaction <hex>` on your node. The private key stayed on Tails the whole time.

##### Legacy coins (addresses starting with 1)

A legacy coin cannot be signed without its previous transaction, which the offline page cannot look up. The online page puts it into a file, and the offline page signs that file. The private key never goes to the online page.

1. **Online page:** find each coin by its **address** and remove any coin you will not enter on Tails (an address can hold several). Enter your destination and fee rate, tick **"Inputs with no private key and no key origin will be signed by a software wallet..."**, click **Create transaction to sign**, then **Download for signing (PSBT)**. Coins of other types that belong to the same sweep go in the same way.
2. **On Tails:** add the same coins by hand as in step 1 above, each with txid, vout, value, scriptPubKey and private key. A file with a coin that is missing there is refused. Destination, fee and lock time come from the file.
3. Open step 2 (**Send**), add the file and click **Sign and review**. The file comes from another machine, so check every address, every amount and the fee in the question before you click **Sign this transaction**. The block named under "Lock time" should be about the current one. Then go on with step 5 above.

If the private key starts with `5`, each of its inputs is 32 vB larger than the online page can know. Choose a fee rate about a quarter higher there.

#### Example 2 -- build the PSBT on Tails, sign it with another wallet

Use this when the keys live in a hardware or software wallet rather than on paper. Because there's no network, you type the UTXO details exactly as in Example 1, but leave the **Private key (WIF)** field empty:

1. Add the inputs manually (txid / vout / value / scriptPubKey). For a signer that matches inputs by key origin (e.g. a hardware wallet), also fill the fingerprint / derivation path / pubkey fields under **Hardware wallet details**; for a signer that matches by address (Bitcoin Core's `walletprocesspsbt`, Sparrow or Electrum with the keys loaded), tick the **"Inputs with no private key and no key origin will be signed by a software wallet..."** checkbox instead.
2. Fill in **Send to**, **Network fee** and **Lock Time** as above, then click **Create transaction to sign**. Show the PSBT as an animated QR (**Show QR code to sign**, then **BBQr** or **UR**) or save the `.psbt` file (**Download for signing (PSBT)**) to the USB stick.
3. Sign it in the other wallet (e.g. a Coldcard Q scans the BBQr code directly, Passport Prime and SeedSigner the UR code; Sparrow opens the file). Bring the signed PSBT back the same way -- the Send step accepts files and scans QR codes, including multi-part BBQr and UR.
4. Click **Combine signatures and review** (**Sign and review** when every coin on the page has its private key), verify **Review what will be sent**, and hand the finished transaction out via QR or `.txn` exactly as in Example 1. Mixed sweeps work too: rows that *do* have a WIF are signed in the page automatically at the combine step.

**Tip for both flows:** double-check the scriptPubKey you typed -- an input whose script doesn't match its address simply can't be signed, and offline there's no fetch step to catch the typo for you. **Review what will be sent** on both steps shows amounts, addresses, and the fee before anything leaves the page.

### Use your own node

Privacy-conscious users can point the app at their own esplora-compatible backend instead of mempool.space, so their addresses never leave their network. Any of these work: [electrs](https://github.com/romanz/electrs), a self-hosted [mempool](https://github.com/mempool/mempool) instance backed by [Fulcrum](https://github.com/cculianu/Fulcrum), or [Blockstream's esplora](https://github.com/Blockstream/electrs) itself.

Open the **Backend** collapsible near the network dropdown, paste your server's base URL (e.g. `http://127.0.0.1:3006/api`), and click **Apply** -- it probes `/blocks/tip/height` and, if reachable, saves the override for the *currently selected network* in `localStorage` (so a regtest override never leaks onto mainnet or vice versa). **Reset** clears it and falls back to mempool.space, or to your node when the page is served by [`server.py --connect`](#bridge-a-bare-bitcoind).

**Only three kinds of origin are accepted:** the page's own origin, `https://mempool.space` (any path), and `localhost`/`127.0.0.1` on any port over http or https. This isn't a UI-only restriction -- it mirrors index.html's `connect-src` Content-Security-Policy directive exactly, so even a compromised or buggy page could never phone home to a third-party host with an address or key. Typing `http://umbrel.local:3006` or any other LAN hostname is rejected with an explanation, because the CSP would silently block the request anyway (a meta CSP can't be loosened at runtime). To reach a node that isn't already on localhost:

- **Tunnel it over SSH** (the easy path, and the one that keeps the CSP as strict as it already is): `ssh -L 3006:umbrel.local:3006 user@yournode`, then point the Backend field at `http://127.0.0.1:3006`.
- **Self-host these static files** on the same origin as your backend -- same-origin is always allowed, and this is how a fully self-hosted deployment (frontend + electrs behind one reverse proxy) works.

From an `https://` page such as dustpan.byteapps.com, Safari does not connect to a node on `http://localhost` or `http://127.0.0.1` at all, and Chrome first asks for permission to reach the local network; [running Dustpan from your own computer](#local-development-regtest) (`python3 server/server.py 8000`) avoids both.

Every other endpoint (`/address/:addr/utxo`, `/tx/:txid/hex`, `POST /tx`, `/blocks/tip/height`) is stock esplora already, so a plain electrs or esplora instance needs no adapter. Fee-rate estimation additionally falls back automatically: the app tries mempool.space's richer `/v1/fees/recommended` first, and if that 404s (a stock esplora backend doesn't serve it) falls back to esplora's plain `/fee-estimates` map (confirmation-target -> sat/vB), synthesizing the same Fast/Med/Slow preset shape from it. If neither endpoint answers, fee entry falls back to manual, same as it always has.

**Tails / offline build:** this feature only makes sense for the **online** build on a normal desktop browser. Tor Browser on Tails can't reach `localhost` at all, and the offline build's CSP is `connect-src 'none'` -- no network request can succeed from it, custom backend or otherwise -- so the whole Backend section is hidden there.

### Bridge a bare bitcoind

Already run `bitcoind` but don't have an address index (electrs/Fulcrum) in front of it? `server/server.py` can bridge it directly -- no address index needed, at the cost of slow, history-less UTXO lookups (see below). If you *do* have electrs or a similar esplora-compatible index running, use [Custom backend](#use-your-own-node) instead -- it's instant and this bridge has no reason to exist for you.

```bash
# Cookie-file auth (default: bitcoind's own datadir for the detected chain --
# macOS ~/Library/Application Support/Bitcoin, Linux ~/.bitcoin; regtest/
# testnet4 subdirs). Chain is auto-detected via getblockchaininfo.
python3 server/server.py 8000 --connect

# A remote or non-default node, and/or explicit rpcuser/rpcpassword auth
python3 server/server.py 8000 --connect 192.168.1.50:8332 \
  --rpcuser youruser --rpcpassword yourpassword

# Explicit cookie file and chain (skips the chain-detection probe)
python3 server/server.py 8000 --connect --chain testnet4 \
  --rpccookie ~/.bitcoin/testnet4/.cookie
```

Instead of the flags, credentials can come from `DUSTPAN_RPCUSER` / `DUSTPAN_RPCPASSWORD` (or `BITCOIN_RPC_USER` / `BITCOIN_RPC_PASSWORD`), which keeps the password out of the process list. Both a user and a password are required, and a flag beats the variable. These variables are read only with `--connect`, and are ignored when `--rpccookie` is given.

By default `/api` answers only the page this server serves (same host and port), and programs that are not browsers. A page from anywhere else in your browser, for example Dustpan served by another web server on port 3000 with its [Backend](#use-your-own-node) set to `http://127.0.0.1:8000/api`, gets `403`. To admit it, start with `--allow-origin ORIGIN`:

```bash
python3 server/server.py 8000 --connect --allow-origin http://localhost:3000
```

That page can then use all of `/api`, including address lookups and broadcasting through your node, so name only a page you trust. `ORIGIN` must match what the browser sends exactly: scheme, host and port, with no path, trailing slash or wildcard (`localhost` and `127.0.0.1` count as different origins here). Repeat the flag to admit more than one.

The server listens on `127.0.0.1` only. Adding `--lan` (with or without `--connect` / `--regtest`) listens on all interfaces, with no authentication, so use it only on a network you trust. Open the page by the machine's IP address (e.g. `http://192.168.1.20:8000/`) or `localhost`: other host names, including `.local` ones, are refused to block DNS rebinding.

Then open `http://localhost:8000/index.html` -- the frontend detects the bridge via `/api/health` (`mode: "connect"`) and auto-selects the bridged chain's network, same as `--regtest` auto-selects regtest. For that network everything goes to your node: UTXO lookups, previous transactions, fees, block height and the broadcast. The Backend section and the **Send now** button say so. Two exceptions, both your choice: a saved [Backend](#use-your-own-node) wins, and another network picked in the dropdown uses mempool.space (or its own saved Backend), because your node does not have that chain. A page opened at `localhost` or an IP address asks nothing of any backend until it knows whether it is on a bridge, unless you have entered a Backend for that network. Normally the answer is there at once. If the page's own server does not answer (within 2, 5 and 8 seconds, three tries, 17 seconds in all), nothing is looked up or sent, the page says so, and your next Fetch, Import, Create, Broadcast or ↻ asks again. An answer that is neither a 404 nor a normal page (a 403 or a 429, say) counts as none. If it turns out late that the network shown uses mempool.space, what you had clicked is not looked up there: the page says so and waits for another click. A page under any other name does not wait: if a reverse proxy serves the bridge under a DNS name, enter that page's own `/api` (e.g. `https://dustpan.example/api`) under Backend.

**How it differs from `--regtest`:** nothing is spawned, owned, faucet-funded, or auto-mined -- this mode only ever runs read-only-ish RPCs (`getblockchaininfo`, `getblockcount`, `getrawtransaction`, `estimatesmartfee`, `scantxoutset`) plus `sendrawtransaction` for the one broadcast you ask for. `/api/faucet` and `/api/mine` are refused with a clear error, exactly as they are on a plain static server. A broadcast that your node refuses is answered with HTTP 400 and its reason; when the node gives no answer (504) or cannot be reached (502), the page says that the outcome is unknown, because the node may still have accepted the transaction.

**UTXO lookups are slow -- read this before pointing it at mainnet.** Without an address index, `/address/:addr/utxo` runs `scantxoutset`, which walks the **entire UTXO set** on every call. On regtest/testnet4 this is fast; on mainnet the *first* lookup for an address can take several **minutes**. The frontend raises its fetch timeout to 10 minutes in this mode and shows a "scanning the node's UTXO set" status line while it waits, and the bridge caches each address's result for 60 seconds so retries and page reloads don't repeat the scan. The node runs one scan at a time, so lookups for several addresses queue behind each other; if another client of your node is scanning, the bridge retries for a minute and then returns an error. There's no history either -- `scantxoutset` only sees the current UTXO set, so already-spent outputs never show up (irrelevant for sweeping, since you only care about what's spendable now).

**mainnet/testnet4 `/tx/:txid/hex` needs `txindex=1`.** Without it, `getrawtransaction` only finds your own wallet's transactions and anything currently in the mempool -- an arbitrary confirmed txid from someone else's transaction will 404. `nonWitnessUtxo` lookups for non-segwit inputs need this; native segwit and taproot inputs don't need it.

**Tails / offline build:** same as [Custom backend](#use-your-own-node) -- this is a normal-desktop-browser feature. Tor Browser on Tails cannot reach `localhost` at all, so `--connect` (like `--regtest`) is never reachable from a Tails session; use the [offline build](#offline-build-tails) there instead.

## Testing

```bash
# Preferred: run every local suite in the right order with per-suite logs
python3 tests/run_all.py             # everything that runs locally
python3 tests/run_all.py --testnet4  # + the two real-testnet4 Coldcard suites
python3 tests/run_all.py --list      # show the plan / skip reasons

# Unit tests -- index.html, 808 tests, no bitcoind needed (~2-3 min)
# Includes building and driving the offline (Tails) single-file build via file://
python3 tests/test_psbt_builder.py

# Byte-for-byte comparison against Bitcoin Core -- 85 tests
# Asserts the unsigned tx is identical to createrawtransaction output;
# starts a throwaway regtest node, or uses the one named by CORE_RPC_USER/CORE_RPC_PASS (+ CN_NODE_HOST/CN_NODE_PORT)
python3 tests/test_core_tx_comparison.py

# E2E regtest tests -- requires bitcoind + bitcoin-cli (~120s)
# Covers P2WPKH + P2TR (Taproot), parallel + serial signing,
# WIF fetch + inline signing, and mixed WIF partial signing
python3 tests/test_regtest_e2e.py

# Connect-bridge tests -- requires bitcoind + bitcoin-cli (~30s)
# Bridges a regtest node server.py did NOT spawn (server/server.py --connect);
# health/tip/UTXO/fee/broadcast endpoints, cache TTL, faucet/mine refusal,
# and one browser pass proving network auto-select + UI fetch through it
python3 tests/test_connect_mode.py

# Security / Pages / CLI (also covered by CI)
python3 tests/test_server_hardening.py
python3 tests/test_sign_psbt_cli.py

# Release signing: scripts and workflow, with a throwaway key (needs gpg and PyYAML)
python3 tests/test_release_signing.py
python3 tests/test_security_hardening.py
python3 tests/test_pages_static.py          # dustpan.byteapps.com domain root, mocked APIs, no server.py
python3 tools/build-offline.py             # offline single-file build

# Coldcard simulation tests -- 43 tests, requires bitcoind + embit (~120s)
# Simulates Coldcard signing via bitcoin-cli walletprocesspsbt
python3 tests/test_coldcard_simulation.py

# Coldcard regtest tests -- 29 tests, requires ckcc + bitcoind + embit
# Uses the Coldcard firmware's headless simulator; COLDCARD_PHYSICAL=1 for a real MK4
python3 tests/_test_coldcard_regtest.py

# Mixed-source sweeps -- simulated MK4 and Q1, requires the simulator + bitcoind + Playwright (~4 min)
# Coldcard BIP84/BIP49/BIP86, a Bitcoin Core wallet and WIFs in one sweep, through the real page
# Passport Prime (BIP49/BIP84/BIP86) signs too, with Foundation's own signing code but not the whole
# device; build it once with: ci/build-prime-signer.sh .prime-signer  (without it, those scenarios are skipped)
python3 tests/_test_coldcard_mixed_sources.py

# Coldcard testnet4 tests -- 26 tests, requires ckcc + embit (simulator or real MK4)
# Builds mixed WIF+CC PSBT, signs via ckcc, broadcasts to testnet4
python3 tests/_test_coldcard_testnet4.py

# Website + Coldcard E2E tests -- 25 tests, requires ckcc + Playwright
# Full browser flow: fetch UTXOs, set HW info, create/sign/combine/broadcast
python3 tests/_test_coldcard_website_e2e.py

# E2E testnet4 tests -- 27 tests, requires funded testnet4 wallet (~30s)
# Parallel + serial signing with real testnet4 transactions
python3 tests/test_testnet4_e2e.py

# E2E with visible browser
python3 tests/test_psbt_builder.py --headed
python3 tests/test_regtest_e2e.py --headed
python3 tests/test_testnet4_e2e.py --headed

# Recover funds from a failed testnet4 test run
python3 tests/test_testnet4_e2e.py --recover
```

### Testnet4 Wallet Setup

The testnet4 E2E test needs a pre-funded wallet. Provide credentials via:

1. **Environment variables**: `TESTNET4_WIF` and `TESTNET4_ADDRESS`
2. **CLI arguments**: `--wif` and `--address`
3. **settings.json** in project root: `{"TESTNET4_WIF": "c...", "TESTNET4_ADDRESS": "tb1q..."}`

Fund the wallet at the [testnet4 faucet](https://mempool.space/testnet4/faucet).

### CLI Signing Tool

For hot wallet signing without Bitcoin Core. The WIF is never taken from argv
(process lists / shell history) — use a prompt, a file, or the environment:

```bash
pip install embit

# Prompts for the WIF with hidden input (preferred)
python3 tools/sign-psbt.py unsigned.psbt

# Reads the WIF from a file
python3 tools/sign-psbt.py unsigned.psbt --wif-file ./key.wif

# Env var, e.g. to sign several files: type the key at a hidden prompt
# (bash and zsh), never on the command line
printf 'WIF: '; read -rs DUSTPAN_WIF; export DUSTPAN_WIF; echo
python3 tools/sign-psbt.py unsigned.psbt
unset DUSTPAN_WIF
# Outputs: unsigned-signed.psbt
```

### Known Issues

**Coldcard Q auto-finalizes P2WPKH inputs as P2PKH via QR**: When the Coldcard Q receives a PSBT via QR where all inputs have `partial_sigs`, it auto-finalizes and outputs a raw transaction. It incorrectly places P2WPKH witness signatures in scriptSig (P2PKH-style), causing "Witness requires empty scriptSig" on broadcast. USB signing (`ckcc sign`) does not have this issue. Workaround: WIF inputs are left unsigned at PSBT creation and signed in the browser during the combine step after the Coldcard returns its signed PSBT. Firmware: v1.4.0Q.

**`ckcc addr` blocks the Coldcard**: `ckcc addr` returns the address to the CLI immediately but displays it on the Coldcard screen, blocking USB until the user dismisses it. The Coldcard tests avoid this by using `ckcc pubkey` and deriving the address locally via embit.

### Prerequisites

- Python 3
- [Playwright](https://playwright.dev/python/): `pip install playwright && playwright install chromium`
- [embit](https://github.com/diybitcoin/embit): `pip install embit` (for `tools/sign-psbt.py` and Coldcard tests)
- [ckcc-protocol](https://github.com/Coldcard/ckcc-protocol): `pip install ckcc-protocol` (for real Coldcard MK4 tests only)
- Bitcoin Core v28.1 or newer (for regtest E2E tests only)
- Rust 1.92 or newer and a C compiler (only to build Passport Prime's signer, `ci/build-prime-signer.sh`)

## Continuous Integration

Every pull request and push to `main` runs GitHub Actions (`.github/workflows/ci.yml`):

| Job | What it covers |
|-----|----------------|
| Vendor audit + smoke | `tools/audit-vendor.py` + `tools/vendor-smoke.mjs` |
| psbt-decoder tests | Pinned submodule’s `node test/test-*.js` |
| Server hardening + sign-psbt CLI + release signing | Localhost bind/CORS/allowlist; WIF via env/`--wif-file`; the release scripts and `release.yml`, with a throwaway key |
| Playwright (4 jobs side by side: unit + pages, and the parts of the security suite) | Browser unit suite, security hardening, domain-root static hosting (`dustpan.byteapps.com`) with mocked APIs, decoder embed/signature integration |
| Offline build | `tools/build-offline.py` + CSP/`__OFFLINE_BUILD__` checks |
| Regtest E2E + connect + Coldcard sim | Bitcoin Core (sha256-verified download), byte-for-byte comparison with its transactions, `server.py --regtest` / `--connect`, bitcoin-cli Coldcard simulation |
| Coldcard firmware simulator (Mk4 + Q) + Passport Prime's signer | `cc-regtest` + `cc-mixed`: Coldcard's own firmware, built from the commit in `ci/coldcard-firmware.pin`, and Passport Prime's signing code (`tests/prime-signer`: checks and signatures, no screen, QR or files) sign Dustpan's PSBTs on regtest |

The merge gate job is named exactly **`All checks passed`**. It fails if any required job failed, was cancelled, or was skipped. No path filters; fork PRs get a read-only `GITHUB_TOKEN` and no secrets.

**Real testnet4 transactions** (`testnet4`, `cc-testnet4`, `cc-website`) run in a workflow of their own, [`testnet4.yml`](.github/workflows/testnet4.yml), started by hand and by each release, never on a pull request. Its key is for testnet4 only and is kept in a GitHub environment that only branches of this repository can use:

```bash
gh api -X POST repos/ByteApps/dustpan/actions/workflows/testnet4.yml/dispatches -f ref=main
```

**Releases** are made by [`release.yml`](.github/workflows/release.yml) when a merge to `main` changes the file `VERSION`: both workflows above run again on that commit, the offline page is built twice and compared, signed, and put into a draft. Publishing the draft is a decision of the owner: by hand, or by merging its version and checksum in `ci/approved-release`, after which [`release-publish.yml`](.github/workflows/release-publish.yml) checks the draft again and publishes it.

Not automated: interactive tests with a mounted Coldcard disk, and a real Coldcard.

**On a fresh Linux machine** (Ubuntu 24.04, x86_64; a Claude cloud session, for example), `ci/cloud-setup.sh --simulator` installs what every suite needs. Then run `python3 tests/run_all.py` (add `--testnet4` only when you intend to spend testnet4 funds that return to the same WIF).

### Backend / explorer trust

UTXO lists, fee estimates, and raw previous transactions come from mempool.space by default, or from a custom esplora-compatible backend you configure (localhost / same-origin only — see CSP). Dustpan does **not** send WIF private keys to any network endpoint (only derived addresses). A compromised or malicious explorer can lie about balances and fee rates; SegWit/Taproot signatures commit to input amounts, so a lying amount usually yields a rejected broadcast rather than silent theft — but you should still verify every destination and amount in the Transaction Preview (and prefer your own node when privacy matters). Production GitHub Pages never runs `server/server.py`; that process is a local test/dev bridge only.

## Content Security Policy

Every page ships a strict `<meta http-equiv="Content-Security-Policy">` tag. It turns "a scan of
the code found no exfiltration call" into "no exfiltration connection can succeed, even one a scan
missed" -- for a page that handles WIF private keys, that's a meaningfully stronger guarantee.
`index.html`'s online policy allows scripts only from the page's own origin (`script-src 'self'`)
and network connections only to itself, `https://mempool.space`, and `localhost`/`127.0.0.1` on any
port over http or https (`connect-src 'self' https://mempool.space http://localhost:*
http://127.0.0.1:* https://localhost:* https://127.0.0.1:*` -- the last four entries exist for the
"Use your own node" custom-backend feature above, and are the entire allowlist a custom backend URL
is validated against); everything else -- images beyond `data:`/`blob:` canvases, frames beyond
the local `psbt-decoder/` submodule, forms, plugins -- is denied by `default-src 'none'` plus the
per-directive allowances. A meta CSP forbids inline `<script>` blocks and `onclick="..."`
attributes, which is why the app's logic lives in `app.js` (loaded via `<script type="module"
src="app.js">`) instead of inline, and why the donate button's navigation is wired up with
`addEventListener` in `app.js` rather than an inline handler. `tools/build-offline.py` swaps in an
even stricter policy for the offline build -- `connect-src 'none'` -- since once everything is
inlined into one file for Tails, there is genuinely no network resource left for it to reach. See
the "Content Security Policy" section of `docs/preview-offline-csp.md` for the exact directive strings for every page and
the reasoning behind each one.

## Tech Stack

- **Frontend**: `index.html` + `app.js` (sweeper) + `donate.html` + `donate.js`, no build step. A strict `Content-Security-Policy` meta tag on every page (`script-src 'self'`, no inline scripts) is why the app logic lives in `app.js` rather than inline — see "Content Security Policy" above.
- **JS Libraries** (vendored locally into `vendor/deps.js`/`vendor/jsqr.js`, built from hash-pinned npm tarballs — see `vendor/pins.json`): [bitcoinjs-lib](https://github.com/bitcoinjs/bitcoinjs-lib) v7.0.1, [bip32](https://github.com/bitcoinjs/bip32) v5.0.1, [bs58check](https://github.com/bitcoinjs/bs58check) v3.0.1, [ecpair](https://github.com/bitcoinjs/ecpair) v3.0.0, [bbqr](https://github.com/coinkite/BBQr), [jsQR](https://github.com/cozmo/jsQR)
- **QR Generator**: Custom `qr_generator.js` (shared with [bitcoin-gift-paper-wallet](https://github.com/ByteApps/bitcoin-gift-paper-wallet))
- **UR decoder**: Custom `ur_decoder.js`, written from the Blockchain Commons specifications (no dependencies)
- **Dev Server**: Python stdlib (`http.server`) + Bitcoin Core RPC
- **Tests**: [Playwright](https://playwright.dev/python/) (Python sync API)

## Support This Project

Building and maintaining open-source Bitcoin tools takes time, caffeine, and compute. If you find this project useful, consider buying me a coffee — with Bitcoin!

<div align="center">

**`bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f`**

</div>

Your donation helps cover the cost of Claude (the AI that helped build this), keeps the coffee flowing, and fuels development of more open-source Bitcoin tools. No VC funding, no ads, no tracking — just open-source code and generous supporters like you.

## License

This project is provided as-is, without warranty of any kind. The author is not responsible for any loss of funds from transactions created with this tool. Always verify addresses, amounts, and fees before signing and broadcasting.
