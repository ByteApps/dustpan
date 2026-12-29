#!/usr/bin/env python3
"""Browser security hardening tests (H2, H4, M7, L1, issues #1/#2).

These assert post-hardening behavior. Against unfixed main they must fail.
"""

from __future__ import annotations

import http.server
import os
import socket
import sys
import threading
import time
import traceback

from playwright.sync_api import sync_playwright

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)

_pass = _fail = 0
_failures: list[str] = []

TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK"


def test(name, cond, detail=""):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f"  ✓ {name}")
    else:
        _fail += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))
        _failures.append(name)


def section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuietHTTPServer(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def start_http(port):
    handler = http.server.SimpleHTTPRequestHandler
    httpd = QuietHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main():
    global _fail
    port = free_port()
    os.chdir(_ROOT)
    httpd = start_http(port)
    base = f"http://127.0.0.1:{port}/index.html"
    dialogs: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_context().new_page()
            page.add_init_script("window.__TEST_MODE__ = true;")
            page.on("dialog", lambda d: (dialogs.append(d.message), d.accept()))
            page.goto(base)
            page.wait_for_function("() => window._fn !== undefined", timeout=20000)
            page.evaluate(
                "() => { document.getElementById('network').value = 'testnet'; }"
            )

            # ----------------------------------------------------------
            section("H2. WIF not stored in DOM attributes")
            # ----------------------------------------------------------
            r = page.evaluate(
                f"""() => {{
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.fromWIF('{TESTNET_WIF}', net);
                  const p2w = window._bitcoin.payments.p2wpkh({{
                    pubkey: window._Buffer.from(kp.publicKey), network: net }});
                  const spk = window._Buffer.from(p2w.output).toString('hex');
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('aa'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  return {{
                    attr: row.getAttribute('data-wif'),
                    hasGetter: typeof window._fn.getRowWif === 'function',
                    viaApi: window._fn.getRowWif ? window._fn.getRowWif(row) : null,
                    allHave: window._fn.allUtxosHaveWif(),
                  }};
                }}"""
            )
            test("getRowWif test hook exists", r["hasGetter"] is True)
            test(
                "data-wif attribute is absent after WIF accept",
                r["attr"] in (None, ""),
                f"attr={r['attr']!r}",
            )
            test(
                "WIF still available via getRowWif for signing",
                r["viaApi"] == TESTNET_WIF or (r["allHave"] is True and r["hasGetter"]),
                f"got {r!r}",
            )
            test("allUtxosHaveWif still true without data-wif attr", r["allHave"] is True)

            # Manual WIF field path
            r2 = page.evaluate(
                """() => {
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addInput();
                  const row = document.querySelector('#utxoContainer [data-utxo]');
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const wif = kp.toWIF();
                  const input = row.querySelector('.wif-key');
                  input.value = wif;
                  input.dispatchEvent(new Event('input', { bubbles: true }));
                  return {
                    attr: row.getAttribute('data-wif'),
                    viaApi: window._fn.getRowWif(row),
                    matches: window._fn.getRowWif(row) === wif,
                  };
                }"""
            )
            test("manual WIF entry does not set data-wif", r2["attr"] in (None, ""))
            test("manual WIF entry stored in getRowWif", r2["matches"] is True, f"{r2}")

            # ----------------------------------------------------------
            section("M7. HTML escaping / no raw interpolation XSS sink")
            # ----------------------------------------------------------
            # Hostile address-like string with HTML — should not create elements
            evil = '<img src=x onerror=window.__xss=1>tb1qtest'
            page.evaluate(
                f"""() => {{
                  window.__xss = 0;
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('cc'.repeat(32), 0, 1, '0014'+'ab'.repeat(20), {evil!r});
                }}"""
            )
            xss = page.evaluate("() => window.__xss")
            img = page.evaluate(
                "() => document.querySelector('#utxoContainer img[src=\"x\"]') !== null"
            )
            test("addFetchedInput does not inject HTML from address", xss == 0 and img is False)

            # ----------------------------------------------------------
            section("H4. Intent integrity on combine / foreign raw tx")
            # ----------------------------------------------------------
            dialogs.clear()
            page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const other = window._ECPair.makeRandom({ network: net });
                  const p2w = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(kp.publicKey), network: net });
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(other.publicKey), network: net }).address;
                  const evilDest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey),
                    network: net }).address;
                  const spk = window._Buffer.from(p2w.output).toString('hex');
                  document.getElementById('utxoContainer').innerHTML = '';
                  window._fn.addFetchedInput('dd'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
                  document.getElementById('outputContainer').innerHTML = '';
                  window._fn.addOutput(null, dest, 90000);
                  document.getElementById('feeRate').value = '1';
                  // Create intent
                  const utxos = [{ txid: 'dd'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }];
                  const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
                  window._fn.freezeIntentFromPsbt(psbt);
                  // Foreign finalized-looking raw tx paying evilDest — build via bitcoinjs
                  const tx = new window._bitcoin.Transaction();
                  tx.version = 2;
                  tx.addInput(window._Buffer.from('ee'.repeat(32), 'hex'), 0);
                  tx.addOutput(window._bitcoin.address.toOutputScript(evilDest, net), 90000n);
                  window.__evilTxHex = tx.toHex();
                  window.__dest = dest;
                  window.__evilDest = evilDest;
                }"""
            )
            has_freeze = page.evaluate("() => typeof window._fn.freezeIntentFromPsbt === 'function'")
            has_check = page.evaluate("() => typeof window._fn.assertMatchesIntent === 'function'")
            test("freezeIntentFromPsbt hook exists", has_freeze is True)
            test("assertMatchesIntent hook exists", has_check is True)

            mismatch = page.evaluate(
                """() => {
                  try {
                    return window._fn.assertMatchesIntent(window.__evilTxHex);
                  } catch (e) {
                    return { ok: false, error: String(e.message || e) };
                  }
                }"""
            )
            test(
                "assertMatchesIntent rejects foreign destinations when intent is set",
                mismatch and mismatch.get("ok") is False,
                f"got {mismatch!r}",
            )

            # No-intent path: must require confirmation listing amounts (not silent accept)
            page.evaluate("() => window._fn.clearIntent()")
            dialogs.clear()
            page.evaluate(
                """() => {
                  // Simulate raw-tx QR acceptance path helper
                  window._fn.acceptFinalTxHex(window.__evilTxHex, { fromScan: true });
                }"""
            )
            page.wait_for_timeout(300)
            joined = "\n".join(dialogs)
            test(
                "raw tx without session intent prompts confirmation of destinations",
                any(k in joined.lower() for k in ("confirm", "destination", "output", "amount", "verify")),
                f"dialogs={dialogs!r}",
            )

            # ----------------------------------------------------------
            section("L1. postMessage: height only from our frames; load checks source")
            # ----------------------------------------------------------
            # Offline bootstrap is in build-offline.py; verify source contains the check.
            offline_src = open(os.path.join(_ROOT, "tools", "build-offline.py"), encoding="utf-8").read()
            test(
                "offline decoder bootstrap ignores non-parent sources",
                "e.source" in offline_src and "parent" in offline_src,
            )
            app_src = open(os.path.join(_ROOT, "app.js"), encoding="utf-8").read()
            test(
                "height listener still verifies e.source === frame.contentWindow",
                "contentWindow === e.source" in app_src or "e.source ===" in app_src,
            )

            # ----------------------------------------------------------
            section("Issue #1. Taproot inputs carry untweaked internal key + derivation")
            # ----------------------------------------------------------
            tap = page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const xonly = window._fn.toXOnly(window._Buffer.from(kp.publicKey));
                  const p2tr = window._bitcoin.payments.p2tr({ internalPubkey: xonly, network: net });
                  const spk = window._Buffer.from(p2tr.output).toString('hex');
                  const pub = window._Buffer.from(kp.publicKey).toString('hex');
                  const utxos = [{
                    txid: 'ff'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk,
                    wif: kp.toWIF(),
                    xfp: 'aabbccdd',
                    derivationPath: "m/86'/1'/0'/0/0",
                    pubkey: pub,
                  }];
                  const dest = window._bitcoin.payments.p2wpkh({
                    pubkey: window._Buffer.from(window._ECPair.makeRandom({network:net}).publicKey),
                    network: net }).address;
                  const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
                  const inp = psbt.data.inputs[0];
                  const internal = inp.tapInternalKey ? window._Buffer.from(inp.tapInternalKey).toString('hex') : null;
                  const expected = window._Buffer.from(xonly).toString('hex');
                  // Must NOT equal the tweaked output key in the scriptPubKey
                  const tweaked = spk.slice(4); // 64 hex after 5120
                  return {
                    hasInternal: !!internal,
                    internalMatchesUntweaked: internal === expected,
                    notTweakedOutputKey: internal !== tweaked,
                    hasTapBip32: !!(inp.tapBip32Derivation && inp.tapBip32Derivation.length),
                    path: inp.tapBip32Derivation && inp.tapBip32Derivation[0] && inp.tapBip32Derivation[0].path,
                  };
                }"""
            )
            test("taproot input has tapInternalKey", tap["hasInternal"] is True, f"{tap}")
            test("tapInternalKey is untweaked (not scriptPubKey key)", tap["internalMatchesUntweaked"] and tap["notTweakedOutputKey"])
            test("taproot input has tapBip32Derivation when xfp/path/pubkey known", tap["hasTapBip32"] is True)
            test("tapBip32Derivation path preserved", tap["path"] == "m/86'/1'/0'/0/0", f"{tap.get('path')}")

            # ----------------------------------------------------------
            section("Issue #2. Output derivation only when genuinely known")
            # ----------------------------------------------------------
            out = page.evaluate(
                """() => {
                  const net = window._fn.getSelectedNetwork();
                  const kp = window._ECPair.makeRandom({ network: net });
                  const xonly = window._fn.toXOnly(window._Buffer.from(kp.publicKey));
                  const p2tr = window._bitcoin.payments.p2tr({ internalPubkey: xonly, network: net });
                  const spk = window._Buffer.from(p2tr.output).toString('hex');
                  const pub = window._Buffer.from(kp.publicKey).toString('hex');
                  const changePath = "m/86'/1'/0'/1/3";
                  const utxos = [{
                    txid: '11'.repeat(32), vout: 0, value: 200000, scriptPubKey: spk,
                    wif: kp.toWIF(), xfp: 'aabbccdd',
                    derivationPath: "m/86'/1'/0'/0/0", pubkey: pub,
                  }];
                  // Output pays back to same taproot address with known derivation
                  const outputs = [{
                    address: p2tr.address, value: 90000,
                    xfp: 'aabbccdd', derivationPath: changePath, pubkey: pub,
                  }];
                  const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, '');
                  const o0 = psbt.data.outputs[0];
                  const hasTap = !!(o0.tapBip32Derivation && o0.tapBip32Derivation.length);
                  const hasLegacy = !!(o0.bip32Derivation && o0.bip32Derivation.length);
                  // Output without derivation must stay bare
                  const bare = window._fn.createPsbtFromInputs(
                    utxos, [{ address: p2tr.address, value: 90000 }], 0, '');
                  const b0 = bare.data.outputs[0];
                  const bareClean = !(b0.tapBip32Derivation && b0.tapBip32Derivation.length)
                    && !(b0.bip32Derivation && b0.bip32Derivation.length);
                  return {
                    hasTap, hasLegacy, bareClean,
                    path: hasTap ? o0.tapBip32Derivation[0].path : null,
                  };
                }"""
            )
            test("known output derivation attached as tapBip32Derivation", out["hasTap"] is True, f"{out}")
            test("output path matches provided change path", out["path"] == "m/86'/1'/0'/1/3", f"{out}")
            test("output without known derivation stays bare (no fabrication)", out["bareClean"] is True)

            # ----------------------------------------------------------
            section("M6. Backend trust documentation present")
            # ----------------------------------------------------------
            readme = open(os.path.join(_ROOT, "README.md"), encoding="utf-8").read().lower()
            test(
                "README documents explorer/backend trust / privacy threat model",
                ("threat" in readme or "trust" in readme)
                and ("mempool" in readme)
                and ("utxo" in readme or "address" in readme),
            )

            # ----------------------------------------------------------
            section("Donation / tip address: ByteApps mainnet destination")
            # ----------------------------------------------------------
            BYTEAPPS = "bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f"
            LEGACY = "bc1qrfagrsfrm8erdsmrku3fgq5yc573zyp2q3uje8"
            # Source files that must carry the ByteApps address (and not the legacy one).
            tip_sources = [
                "app.js",
                "index.html",
                "donate.html",
                "donate.js",
                "README.md",
            ]
            for rel in tip_sources:
                text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
                test(f"{rel} contains ByteApps tip/donation address", BYTEAPPS in text)
                test(f"{rel} does not contain legacy tip/donation address", LEGACY not in text)
            # Condensed / substring forms of the legacy address must also be gone.
            legacy_fragments = ("rfagrsfrm8erd", "qrfagrsfrm", "q3uje8")
            for rel in tip_sources:
                text = open(os.path.join(_ROOT, rel), encoding="utf-8").read()
                for frag in legacy_fragments:
                    test(f"{rel} has no legacy fragment {frag!r}", frag not in text)
            # Gift Paper Wallet note applied only to the old address — must be gone.
            donate_html = open(os.path.join(_ROOT, "donate.html"), encoding="utf-8").read()
            readme_raw = open(os.path.join(_ROOT, "README.md"), encoding="utf-8").read()
            test(
                "donate.html has no Bitcoin Gift Paper Wallet generation note",
                "Gift Paper Wallet" not in donate_html and "generated-with" not in donate_html,
            )
            test(
                "README has no Bitcoin Gift Paper Wallet generation note for tip address",
                "Gift Paper Wallet" not in readme_raw,
            )
            # Live donation page: address display + bitcoin: URI.
            # `base` is .../index.html — do not append relative paths to it.
            root = f"http://127.0.0.1:{port}"
            page.goto(f"{root}/donate.html", wait_until="domcontentloaded", timeout=15000)
            time.sleep(0.4)
            donate_addr = page.evaluate(
                "() => (document.getElementById('addressDisplay') || {}).textContent || ''"
            )
            donate_addr = donate_addr.strip()
            test("donate page shows ByteApps address", donate_addr == BYTEAPPS, f"got {donate_addr!r}")
            href = page.evaluate(
                """() => {
                  const a = document.querySelector('a[href^="bitcoin:"]');
                  return a ? a.getAttribute('href') : '';
                }"""
            )
            test(
                "donate page bitcoin: URI uses ByteApps address",
                href == f"bitcoin:{BYTEAPPS}",
                f"got {href!r}",
            )
            # Tip panel on main page must show ByteApps on mainnet with 0.99% still default-on.
            page.goto(base, wait_until="domcontentloaded", timeout=15000)
            page.wait_for_function("() => window._fn !== undefined", timeout=20000)
            time.sleep(0.3)
            page.select_option("#network", "mainnet")
            time.sleep(0.3)
            tip_val = page.evaluate("() => document.getElementById('tipAddress').value")
            test("index tipAddress input is ByteApps mainnet address", tip_val == BYTEAPPS, f"got {tip_val!r}")
            active_pct = page.evaluate(
                """() => {
                  const btn = document.querySelector('.tip-preset.active');
                  return btn ? btn.dataset.pct : null;
                }"""
            )
            test("default tip preset remains 0.99% after address migration", active_pct == "0.99",
                 f"got {active_pct}")

            browser.close()
    except Exception:
        traceback.print_exc()
        _fail += 1
        _failures.append("uncaught exception")
    finally:
        httpd.shutdown()

    print(f"\n{'='*60}")
    print(f"  RESULTS: {_pass} passed, {_fail} failed")
    print(f"{'='*60}")
    if _failures:
        for f in _failures:
            print(f"    ✗ {f}")
    print()
    sys.exit(1 if _fail else 0)


if __name__ == "__main__":
    main()
