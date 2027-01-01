#!/usr/bin/env python3
"""
Mixed-source sweeps through the real page, signed by the Coldcard simulator and
by Passport Prime's own signing code.

Each sweep combines several sources -- Coldcard BIP84 / BIP49 / BIP86 accounts
imported by extended key, a Bitcoin Core wallet imported by extended key, and a
WIF holding P2WPKH + P2TR coins -- then creates, signs, combines and broadcasts
on regtest through the page's own buttons. Every scenario runs on each model.

The self-output scenarios (C, D, E) are regression tests: sending back to a
Coldcard nested SegWit address once produced an output with key origin but no
redeemScript, and the device refused the whole PSBT.

Passport Prime (P, Q, R, S) signs through tests/prime-signer: Foundation's checking
and signing code, but not the device's screen, QR codes or file transfer. Without that
program these four are skipped, or fail with --require.

Requires the simulator (see coldcard_sim.py), bitcoind/bitcoin-cli, Playwright,
embit and ckcc-protocol. For Prime also ci/build-prime-signer.sh .prime-signer
(or PRIME_SIGNER=<the program>).

Usage:
  python3 tests/_test_coldcard_mixed_sources.py [--models mk4,q1] [--only ACD] [--require]
      [--app-rev <git rev>]   # serve app.js from an older commit, to show
                              # whether a sweep worked before a change
"""
import argparse
import base64
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import traceback

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)
sys.path.insert(0, _TEST_DIR)

import coldcard_sim as sim
import test_regtest_e2e as e2e
from _dialogs import on_dialog
from _suite_exit import finish, missing_prerequisite

passed, failures = 0, []


def test(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
        print(f"  ✓ {name}", flush=True)
    else:
        failures.append(name)
        print(f"  ✗ {name}{': ' + str(detail)[:400] if detail else ''}", flush=True)
    return bool(ok)


# Key origin each self-output must carry (skipped for --app-rev runs).
_SEGWIT, _NESTED = {"bip32Derivation"}, {"bip32Derivation", "redeemScript"}
_TAPROOT = {"tapInternalKey", "tapBip32Derivation"}
OWN_OUTPUTS = {"B": {0: set(), 1: _SEGWIT}, "C": {0: set(), 1: _NESTED}, "D": {0: set(), 1: _NESTED},
               "E": {0: set(), 1: _TAPROOT}, "F": {0: set(), 1: _SEGWIT, 2: _NESTED},
               "H": {0: set(), 1: _SEGWIT}, "P": {0: set(), 1: _TAPROOT}, "Q": {0: set(), 1: _SEGWIT},
               "R": {0: _NESTED}}

PRIME_SCENARIOS = "PQRS"
PRIME_SIGNER = os.environ.get("PRIME_SIGNER", os.path.join(_ROOT, ".prime-signer"))
# The public BIP39 test words. Never use others here.
PRIME_WORDS = "abandon " * 11 + "about"


def prime_sign(psbt_hex, mode):
    """Prime checks and signs; returns what it would show, "psbt" (base64) or "refused"."""
    r = subprocess.run([PRIME_SIGNER], input=f"{PRIME_WORDS}\n{mode}\n"
                       + base64.b64encode(bytes.fromhex(psbt_hex)).decode(),
                       capture_output=True, text=True, timeout=60)
    if r.returncode not in (0, 3):
        raise RuntimeError(f"prime-signer exit {r.returncode}: {r.stderr[:300]}")
    return json.loads(r.stdout)


class Wallets:
    """Every source used by the scenarios, with address derivation."""

    def __init__(self, cli):
        from embit import bip32, bip39, ec, script
        from embit.networks import NETWORKS
        from ckcc.protocol import CCProtocolPacker
        self.net, self.script, self.cli = NETWORKS["regtest"], script, cli
        dev = sim._device()
        try:
            self.cc_xfp = struct.pack("<I", dev.master_fingerprint).hex().upper()

            def xpub(path):
                return dev.send_recv(CCProtocolPacker.get_xpub(path), timeout=None)
            self.cc_tpub = {p: xpub(f"m/{p}'/1'/0'") for p in (84, 49, 86)}
            self.cc_tpub["84 account 1"] = xpub("m/84'/1'/1'")
        finally:
            dev.close()
        self.cc = {p: bip32.HDKey.from_string(x) for p, x in self.cc_tpub.items()}
        # SLIP-132 upub: the page reads it as BIP49.
        self.cc_upub = self.cc[49].to_base58(version=bytes.fromhex("044a5262"))
        root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(PRIME_WORDS), version=self.net["xprv"])
        self.prime_xfp = root.my_fingerprint.hex().upper()
        self.prime = {f"prime {p}": root.derive(f"m/{p}h/1h/0h").to_public() for p in (49, 84, 86)}
        self.prime_key = {s: k.to_base58(version=bytes.fromhex("044a5262") if s == "prime 49" else None)
                          for s, k in self.prime.items()}
        if "soft" not in json.loads(cli.run("listwallets")):
            cli.run("createwallet", "soft")
        desc = next(d["desc"] for d in cli.run_json("listdescriptors", wallet="soft")["descriptors"]
                    if d["desc"].startswith("wpkh(") and "/0/*" in d["desc"])
        self.soft_xfp = desc[desc.index("[") + 1:][:8]
        self.soft_tpub = desc[desc.index("]") + 1:].split("/")[0]
        self._soft = bip32.HDKey.from_string(self.soft_tpub)
        priv = ec.PrivateKey(b"\x07" * 32)
        self.wif = priv.wif(self.net)
        self.wif_addrs = [script.p2wpkh(priv.get_public_key()).address(self.net),
                          script.p2tr(priv.get_public_key()).address(self.net)]
        self.external = cli.run("getnewaddress", "", "bech32", wallet="psbt_faucet")

    def hd(self, purpose, chain, index):
        """Also for Prime's accounts: "prime 49", "prime 84", "prime 86"."""
        key = (self.cc.get(purpose) or self.prime[purpose]).derive([chain, index]).key
        s = self.script
        kind = {"84 account 1": 84, "prime 49": 49, "prime 84": 84, "prime 86": 86}.get(purpose, purpose)
        spk = {84: lambda: s.p2wpkh(key), 86: lambda: s.p2tr(key),
               49: lambda: s.p2sh(s.p2wpkh(key))}[kind]()
        return spk.address(self.net)

    def soft(self, index):
        return self.script.p2wpkh(self._soft.derive([0, index]).key).address(self.net)


def import_xpub(page, key, xfp, indexes, type_card=0):
    """Drive the Import HD Wallet dialog; returns the number of rows added."""
    before = page.locator("#utxoContainer [data-utxo]").count()
    page.fill("#fetchAddress", key)
    page.click("#fetchUtxosBtn")
    page.wait_for_selector("#hdImportDialog", state="visible")
    if page.locator("#hdImportStepType").is_visible():
        page.click(f".hd-type-card >> nth={type_card}")
    page.wait_for_selector("#hdAddrList .hd-addr-row")
    for i in indexes:
        page.locator("#hdAddrList input").nth(i).check()
    page.click("#hdImportGo")
    page.wait_for_selector("#hdImportOverlay", state="hidden", timeout=60000)
    page.locator(".utxo-source-label[data-xpub-source] .xpub-xfp").last.fill(xfp)
    return page.locator("#utxoContainer [data-utxo]").count() - before


def sweep(browser, base, w, cli, tag, title, sources, outputs, app_js=None,
          sighash=None, own_outputs=None, prime=None, serial=False):
    """outputs: [(address, sats or None for the wipe output)].
    sighash: ask the device for this type; the page must then refuse.
    own_outputs: {output index: PSBT fields it must carry}.
    prime: "strict", or "trust" after "strict" refused (see prime-signer's main.rs).
    serial: Prime and the Coldcard sign one file in turn, in both orders."""
    print(f"\n--- {tag}: {title} ---", flush=True)

    def fund(addr, btc):
        e2e.api_post(base, "/api/faucet", {"address": addr, "amount": btc})
    for purpose in [*w.cc, *w.prime]:
        if purpose in sources:
            fund(w.hd(purpose, 0, 0), 0.01)
            fund(w.hd(purpose, 0, 3), 0.012)
    if "soft" in sources:
        fund(w.soft(0), 0.014)
    if "wif" in sources:
        for addr in w.wif_addrs:
            fund(addr, 0.015)

    page, dialogs = browser.new_page(), []
    try:
        page.set_default_timeout(15000)
        # An older app.js has native dialogs.
        listen = (lambda f: page.on("dialog", f)) if app_js else (lambda f: on_dialog(page, f))
        listen(lambda d: (dialogs.append(d.message), d.accept()))
        if app_js:
            page.route("**/app.js", lambda r: r.fulfill(body=app_js, content_type="text/javascript"))
        page.add_init_script("window.__TEST_MODE__ = true")
        page.goto(base + "/index.html")
        page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
        # As in production: every input needs a WIF or full key origin.
        page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = false }")

        # First, so that Prime's own coin is the first that its strict check refuses.
        for account in w.prime:
            if account in sources:
                test(f"{tag} {account}: both funded addresses import",
                     import_xpub(page, w.prime_key[account], w.prime_xfp, [0, 3],
                                 type_card=int(account == "prime 86")) >= 2, page.inner_text("#fetchStatus"))
        for account in (84, "84 account 1"):
            if account in sources:
                test(f"{tag} Coldcard BIP{account}: both funded addresses import",
                     import_xpub(page, w.cc_tpub[account], w.cc_xfp, [0, 3]) >= 2,
                     page.inner_text("#fetchStatus"))
        if 49 in sources:
            test(f"{tag} Coldcard BIP49: both funded addresses import",
                 import_xpub(page, w.cc_upub, w.cc_xfp, [0, 3]) >= 2, page.inner_text("#fetchStatus"))
        if 86 in sources:
            test(f"{tag} Coldcard BIP86: both funded addresses import",
                 import_xpub(page, w.cc_tpub[86], w.cc_xfp, [0, 3], type_card=1) >= 2,
                 page.inner_text("#fetchStatus"))
            # The device cannot sign these inputs; keep the wallet, drop its coins.
            while True:
                row = page.locator("#utxoContainer [data-utxo]").filter(has_text="bcrt1p").first
                if not row.count():
                    break
                row.locator("button.remove").first.click()
        if "soft" in sources:
            test(f"{tag} Bitcoin Core wallet imports by xpub",
                 import_xpub(page, w.soft_tpub, w.soft_xfp, [0]) >= 1, page.inner_text("#fetchStatus"))
        if "wif" in sources:
            before = page.locator("#utxoContainer [data-utxo]").count()
            page.fill("#fetchAddress", w.wif)
            page.click("#fetchUtxosBtn")
            page.wait_for_function(
                "() => /^(Added|Error|No (new )?coins)/.test(document.getElementById('fetchStatus').textContent)",
                timeout=30000)
            test(f"{tag} WIF: P2WPKH and P2TR coins import",
                 page.locator("#utxoContainer [data-utxo]").count() - before >= 2,
                 page.inner_text("#fetchStatus"))

        for _ in outputs[1:]:
            page.click("#addOutputButton")
        e2e.clear_tip(page)
        page.fill("#feeRate", "5")
        rows = page.locator("#outputContainer [data-output]")
        for i in range(len(outputs)):
            rows.nth(i).locator(".output-wipe").uncheck()
        for i, (addr, sats) in enumerate(outputs):
            rows.nth(i).locator(".output-address").fill(addr)
            if sats is None:
                rows.nth(i).locator(".output-wipe").check()
            else:
                rows.nth(i).locator(".output-value").fill(str(sats))
        page.click("#createPsbt")
        try:
            page.wait_for_function(
                "() => document.getElementById('psbtHex').textContent.startsWith('70736274ff')")
        except Exception:
            pass
        unsigned = page.evaluate("() => document.getElementById('psbtHex').textContent.trim()")
        if not test(f"{tag} PSBT created", unsigned.startswith("70736274ff"), dialogs):
            return
        fields = page.evaluate(
            "h => window._bitcoin.Psbt.fromHex(h).data.outputs.map(o => Object.keys(o))", unsigned)
        print("    output fields:", json.dumps(fields))
        if own_outputs is not None:
            for i, want in own_outputs.items():
                test(f"{tag} output #{i} tells the device it is ours", set(fields[i]) == set(want), fields[i])
        to_device = unsigned
        if sighash is not None:
            to_device = page.evaluate(
                """([h, t]) => { const p = window._bitcoin.Psbt.fromHex(h);
                    p.data.inputs.forEach((_, i) => p.updateInput(i, { sighashType: t }));
                    return p.toHex(); }""", [unsigned, sighash])

        with tempfile.TemporaryDirectory(prefix="dustpan-cc-") as tmp:
            files = []

            def coldcard(psbt_hex, name="coldcard.psbt", what="Coldcard signs"):
                src, signed = os.path.join(tmp, "in.psbt"), os.path.join(tmp, name)
                with open(src, "wb") as f:
                    f.write(bytes.fromhex(psbt_hex))
                r = sim.sign_psbt(src, signed, timeout=60)
                if not test(f"{tag} {what}", r.returncode == 0, r.stderr):
                    return None
                files.append(signed)
                with open(signed, "rb") as f:
                    return f.read().hex()

            def passport(psbt_hex, name="prime.psbt", what="Prime signs"):
                got = prime_sign(psbt_hex, prime)
                if not test(f"{tag} {what}", "psbt" in got, got):
                    return None
                check_prime_view(tag, w, cli, unsigned, got)
                own = prime_inputs(w, decode(cli, unsigned))  # not from Prime's file: key origins may be gone there
                left = unfinished(own, decode(cli, base64.b64decode(got["psbt"]).hex()))
                test(f"{tag} {what}: each of its own inputs is finalized, without a partial signature", own and not left,
                     (own, left))
                files.append(os.path.join(tmp, name))
                with open(files[-1], "wb") as f:
                    f.write(base64.b64decode(got["psbt"]))
                return base64.b64decode(got["psbt"]).hex()

            if prime == "trust":
                own = check_strict_refusal(tag, w, cli, unsigned)
                if "prime 84" in sources:
                    test(f"{tag} and that coin is Prime's own", own)
            if serial:
                first = coldcard(unsigned)
                one = first and passport(first, "coldcard-prime.psbt", "Prime signs the Coldcard's file")
                first = passport(unsigned)
                other = first and coldcard(first, "prime-coldcard.psbt", "Coldcard signs Prime's file")
                if not (one and other):
                    return
                for psbt, order in (one, "Coldcard, then Prime"), (other, "Prime, then Coldcard"):
                    done = cli.run_json("finalizepsbt", base64.b64encode(bytes.fromhex(psbt)).decode())
                    accept = cli.run_json("testmempoolaccept", json.dumps([done["hex"]]))[0] \
                        if done["complete"] else done
                    test(f"{tag} {order}: every input is signed and Bitcoin Core accepts it",
                         accept.get("allowed"), accept)
                files = files[-1:]  # the page gets the last one alone
            elif (any(p in sources for p in w.cc) and not coldcard(to_device)) or (prime and not passport(unsigned)):
                return
            if "soft" in sources:
                res = cli.run_json("walletprocesspsbt", base64.b64encode(bytes.fromhex(unsigned)).decode(),
                                   "true", "DEFAULT", "true", "false", wallet="soft")
                files.append(os.path.join(tmp, "core.psbt"))
                with open(files[-1], "wb") as f:
                    f.write(base64.b64decode(res["psbt"]))
            page.click("#nextToSign")
            page.set_input_files("#psbtFiles", files)
            page.wait_for_function("n => document.querySelectorAll('.psbt-list-item').length === n",
                                   arg=len(files))
        dialogs.clear()
        page.click("#combinePsbt")
        # The click handler finalizes; a refusal is a dialog.
        page.wait_for_timeout(1000)
        final = page.evaluate("() => document.getElementById('combinedResult').textContent.trim()")
        if sighash is not None:
            test(f"{tag} page refuses to finalize it", final == "", final[:80])
            test(f"{tag} the message names the sighash type",
                 any("ANYONECANPAY" in m for m in dialogs), dialogs)
            return
        if not test(f"{tag} combine and finalize", len(final) > 100, dialogs):
            return
        accept = cli.run_json("testmempoolaccept", json.dumps([final]))[0]
        test(f"{tag} Bitcoin Core accepts it", accept["allowed"], accept)
        page.click("#broadcastTx")
        page.wait_for_function(
            "() => /[0-9a-f]{64}/.test(document.getElementById('broadcastResult').textContent)")
        txid = page.inner_text("#broadcastResult").split()[-1]
        tx = cli.run_json("getrawtransaction", txid, "true")
        test(f"{tag} broadcast from the page and mined", tx.get("confirmations", 0) >= 1, tx)
        got = {o["scriptPubKey"]["address"]: round(o["value"] * 1e8) for o in tx["vout"]}
        test(f"{tag} pays exactly the intended addresses",
             set(got) == {a for a, _ in outputs}
             and all(got[a] == s for a, s in outputs if s is not None), got)
    except Exception as e:
        test(f"{tag} runs to the end", False, f"{type(e).__name__}: {e}; dialogs: {dialogs}")
    finally:
        page.close()


def prime_inputs(w, decoded):
    """Numbers of the inputs with Prime's fingerprint; decoded: Bitcoin Core's decodepsbt."""
    return [i for i, inp in enumerate(decoded["inputs"])
            if any(d["master_fingerprint"].upper() == w.prime_xfp
                   for d in inp.get("bip32_derivs", []) + inp.get("taproot_bip32_derivs", []))]


def decode(cli, psbt_hex):
    return cli.run_json("decodepsbt", base64.b64encode(bytes.fromhex(psbt_hex)).decode())


def unfinished(numbers, decoded):
    """Which of these inputs are not finalized, or still hold a partial signature."""
    final, partial = ("final_scriptwitness", "final_scriptSig"), ("partial_signatures", "taproot_key_path_sig")
    inputs = decoded["inputs"]
    return [i for i in numbers if i >= len(inputs) or not any(inputs[i].get(f) for f in final)
            or any(f in inputs[i] for f in partial)]


def check_strict_refusal(tag, w, cli, unsigned):
    """Dustpan leaves the previous transaction of native SegWit coins out, on purpose. Prime
    then says "Unable to verify inputs" and the user has to go on. It does so for anybody's coin.
    Returns whether the refused coin is Prime's own."""
    got = prime_sign(unsigned, "strict")
    inputs = decode(cli, unsigned)["inputs"]
    first = next(i for i, inp in enumerate(inputs) if "non_witness_utxo" not in inp
                 and inp["witness_utxo"]["scriptPubKey"]["type"] == "witness_v0_keyhash")
    test(f"{tag} Prime, strict, refuses the first native SegWit coin (input {first})",
         got == {"refused": f"the witness UTXO for input number {first} is not trusted"}, got)
    return first in prime_inputs(w, decode(cli, unsigned))


def check_prime_view(tag, w, cli, unsigned, got):
    """What Prime would show, against Bitcoin Core's reading of the same file."""
    psbt = decode(cli, unsigned)
    paid = {o["scriptPubKey"]["address"]: round(o["value"] * 1e8) for o in psbt["tx"]["vout"]}
    own = {w.hd(p, chain, i) for p in w.prime for chain in (0, 1) for i in range(3)}
    want = {"own_inputs": len(prime_inputs(w, psbt)), "fee": round(psbt["fee"] * 1e8),
            "self_send": sum(sats for addr, sats in paid.items() if addr in own),
            "sent": sum(sats for addr, sats in paid.items() if addr not in own)}
    test(f"{tag} Prime shows the right fee, own inputs, amount sent and amount back to itself",
         {k: got[k] for k in want} == want and want["own_inputs"] >= 2, (got | {"psbt": ""}, want))


def run_model(model, browser, base, cli, only, app_js, first):
    if not sim.start_simulator(chain="XRT", model=model):
        missing_prerequisite("Coldcard simulator not built (see tests/coldcard_sim.py)")
    w = Wallets(cli)
    ext = w.external
    plan = [
        ("A", "every source, external output", {84, 49, "soft", "wif"}, [(ext, None)], None),
        ("B", "change to Coldcard BIP84", {84, "soft", "wif"},
         [(ext, 500000), (w.hd(84, 1, 0), None)], None),
        ("C", "output back to an imported Coldcard BIP49 address", {49, "wif"},
         [(ext, 500000), (w.hd(49, 0, 0), None)], None),
        ("D", "change to Coldcard BIP49", {49, "wif"},
         [(ext, 500000), (w.hd(49, 1, 0), None)], None),
        # Stock firmware does not sign Taproot inputs, so BIP86 is output-only.
        ("E", "change to Coldcard Taproot (BIP86)", {84, 86, "wif"},
         [(ext, 500000), (w.hd(86, 1, 0), None)], None),
        ("F", "outputs to BIP49 and BIP84 change with both imported", {84, 49, "wif"},
         [(ext, 500000), (w.hd(84, 1, 1), 400000), (w.hd(49, 1, 1), None)], None),
        ("H", "second Coldcard account, change to itself", {84, "84 account 1", "wif"},
         [(ext, 500000), (w.hd("84 account 1", 1, 0), None)], None),
        # Coldcard inputs only: a WIF row would make even the old page refuse.
        ("G", "device signs ALL|ANYONECANPAY", {84}, [(ext, None)], 0x81),
        ("P", "every source and Passport Prime, change to Prime Taproot",
         {84, 49, "prime 49", "prime 84", "prime 86", "soft", "wif"},
         [(ext, 500000), (w.hd("prime 86", 1, 0), None)], None),
        ("Q", "Prime Taproot and Coldcard, change to Coldcard BIP84", {84, "prime 86"},
         [(ext, 500000), (w.hd(84, 1, 0), None)], None),
        ("R", "Prime alone, sent to its own nested SegWit address", {"prime 49", "prime 86"},
         [(w.hd("prime 49", 0, 1), None)], None),
        ("S", "Prime and Coldcard sign one file in turn", {84, "prime 86"}, [(ext, None)], None),
    ]
    seconds = {True: 0.0, False: 0.0}
    for letter, title, sources, outputs, sighash in plan:
        # R has no Coldcard in it: once is enough.
        if letter not in only or (letter == "R" and not first):
            continue
        t0, is_prime = time.time(), letter in PRIME_SCENARIOS
        sweep(browser, base, w, cli, f"[{'Prime' if letter == 'R' else model} {letter}]", title, sources,
              outputs, app_js=app_js, sighash=sighash,
              own_outputs=None if app_js else OWN_OUTPUTS.get(letter),
              prime=("strict" if letter == "R" else "trust") if is_prime else None, serial=letter == "S")
        seconds[is_prime] += time.time() - t0
    print(f"\n  {model}: {seconds[False]:.0f} s, and {seconds[True]:.0f} s for the scenarios with Prime", flush=True)
    sim.stop_simulator()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="mk4,q1")
    ap.add_argument("--only", default="ABCDEFGH" + PRIME_SCENARIOS, help="scenario letters")
    ap.add_argument("--require", action="store_true", help="fail when Prime's signer is missing (for CI)")
    ap.add_argument("--app-rev", help="serve app.js from this git revision")
    args = ap.parse_args()
    if sim.physical_forced():
        missing_prerequisite("this suite drives the simulator only; unset COLDCARD_PHYSICAL")
    if set(args.only) & set(PRIME_SCENARIOS) and not os.access(PRIME_SIGNER, os.X_OK):
        missing = f"no Passport Prime signer at {PRIME_SIGNER} (ci/build-prime-signer.sh)"
        args.only = "".join(c for c in args.only if c not in PRIME_SCENARIOS)
        if args.require or not args.only:
            missing_prerequisite(missing)
        print(f"SKIPPED {PRIME_SCENARIOS}: {missing}")
    app_js = None
    if args.app_rev:
        app_js = subprocess.check_output(["git", "show", f"{args.app_rev}:app.js"], cwd=_ROOT, text=True)
        print(f"  app.js served from {args.app_rev}")
    from playwright.sync_api import sync_playwright
    port = e2e.find_free_port()
    server, health = e2e.start_server(port)
    try:
        cli = e2e.BitcoinCLI(health["datadir"], health["rpc_port"])
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            for i, model in enumerate(args.models.split(",")):
                run_model(model, browser, f"http://127.0.0.1:{port}", cli, args.only, app_js, first=i == 0)
            browser.close()
    except Exception as e:
        traceback.print_exc()
        test("suite runs to the end", False, e)
    finally:
        sim.stop_simulator()
        e2e.stop_server(server)
    finish(passed, len(failures), failures)


if __name__ == "__main__":
    main()
