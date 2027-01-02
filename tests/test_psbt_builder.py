#!/usr/bin/env python3
"""
Playwright test suite for Dustpan (formerly Bitcoin Address Sweeper).

Tests all pure functions via page.evaluate() and DOM interactions
via Playwright actions. Runs against the real index.html in a browser.

Requires:
  - Python Playwright: pip install playwright && playwright install chromium

Usage:
    python3 tests/test_psbt_builder.py              # headless
    python3 tests/test_psbt_builder.py --headed      # visible browser
"""

import base64
import hashlib
import http.server
import json
import math
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
import zlib

from playwright.sync_api import sync_playwright

from _dialogs import on_dialog
from _suite_exit import finish as suite_finish
from _txid import txid_of

# ============================================================
# Configuration
# ============================================================

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_TEST_DIR)
HEADED = "--headed" in sys.argv

# Known test vectors
# Testnet4 P2WPKH address
TESTNET_P2WPKH = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
# Mainnet P2WPKH address
MAINNET_P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
# Mainnet P2TR address
MAINNET_P2TR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
# Mainnet P2PKH
MAINNET_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
# Mainnet P2SH
MAINNET_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"

# P2WPKH scriptPubKey for MAINNET_P2WPKH (OP_0 <20-byte-hash>)
P2WPKH_SCRIPT = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
# P2TR scriptPubKey (OP_1 <32-byte-x-only-pubkey>)
P2TR_SCRIPT = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

# Regtest
REGTEST_BECH32 = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"

# A valid-looking txid (64 hex chars)
FAKE_TXID = "a" * 64


# ============================================================
# HTTP Server
# ============================================================

def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuietDisconnectHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    """A browser dropping a connection mid-transfer is routine; the default
    handle_error traceback trips run_all.py's aborted-run scan."""
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def start_http_server(port):
    """Start a simple HTTP server in a background thread."""
    handler = http.server.SimpleHTTPRequestHandler
    httpd = QuietDisconnectHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


# ============================================================
# UR codes (section 28b)
# ============================================================

def ur_vectors():
    with open(os.path.join(_TEST_DIR, "fixtures", "ur_vectors.json"), encoding="utf-8") as f:
        return json.load(f)


def ur_words(data):
    """Minimal bytewords with their CRC, for codes no honest encoder makes."""
    with open(os.path.join(_PROJECT_ROOT, "ur_decoder.js"), encoding="utf-8") as f:
        words = re.findall(r"\b[a-z]{4}\b", re.search(r"const WORDS =(.*?);", f.read(), re.S).group(1))
    return "".join(words[b][0] + words[b][3] for b in data + zlib.crc32(data).to_bytes(4, "big"))


def cbor_head(major, n):
    for info, size in ((None, 0), (24, 1), (25, 2), (26, 4), (27, 8)):
        if n < (24 if info is None else 1 << 8 * size):
            return bytes([major << 5 | (n if info is None else info)]) + (b"" if info is None else n.to_bytes(size, "big"))


def ur_part(seq, total, length, checksum, data, kind="crypto-psbt", url=None, tail=b""):
    body = b"\x85" + b"".join(cbor_head(0, n) for n in (seq, total, length, checksum)) + cbor_head(2, len(data)) + data + tail
    return f"ur:{kind}/{url or f'{seq}-{total}'}/{ur_words(body)}"


# Is every signature of a final transaction valid? Computed here, from the coins of the test
# ([{script, value}] in the order of the inputs), for single-key coins in their standard form.
SIGNATURES_VALID = r"""([raw, coins]) => {
    const b = window._bitcoin, B = window._Buffer, ecc = window._ecc, tx = b.Transaction.fromHex(raw);
    const hex = x => B.from(x).toString('hex'), scripts = coins.map(c => B.from(c.script, 'hex')), values = coins.map(c => BigInt(c.value));
    // DER -> the 64 bytes of r and s
    const compact = sig => B.from([sig.slice(4, 4 + sig[3]), sig.slice(6 + sig[3], -1)]
        .map(n => BigInt('0x' + hex(n)).toString(16).padStart(64, '0')).join(''), 'hex');
    return tx.ins.length === coins.length ? tx.ins.map((input, i) => {
        const spk = coins[i].script, wit = input.witness, ss = B.from(input.script);
        if (spk.startsWith('5120')) return !ss.length && wit.length === 1 && wit[0].length === 64 &&
            ecc.verifySchnorr(tx.hashForWitnessV1(i, scripts, values, 0), scripts[i].slice(2), wit[0]);
        const legacy = spk.startsWith('76a9');
        const [sig, pubkey] = legacy ? [ss.slice(1, 1 + ss[0]), ss.slice(2 + ss[0])] : wit;
        const pay = b.payments.p2pkh({ pubkey }), wpkh = b.payments.p2wpkh({ pubkey }), nested = b.payments.p2sh({ redeem: wpkh });
        const right = legacy ? [hex(pay.output), ''] : spk.startsWith('a914') ? [hex(nested.output), '16' + hex(wpkh.output)] : [hex(wpkh.output), ''];
        const hash = legacy ? tx.hashForSignature(i, pay.output, 1) : tx.hashForWitnessV0(i, pay.output, values[i], 1);
        return spk === right[0] && (legacy ? !wit.length : wit.length === 2 && hex(ss) === right[1]) &&
            sig[sig.length - 1] === 1 && ecc.verify(hash, pubkey, compact(sig), true);
    }) : [];
}"""


def ur_sweep(pg, sweep, start=0):
    """Creates the sweep of these coins, lets SeedSigner's codes be scanned, combines."""
    pg.select_option("#network", "testnet")
    pg.evaluate("""s => {
        document.getElementById('utxoContainer').innerHTML = '';
        document.getElementById('outputContainer').innerHTML = '';
        for (const r of s.rows) window._fn.addFetchedInput(r.txid, r.vout, r.value, r.script, r.address,
            { xfp: s.xfp, path: r.path, pubkey: r.pubkey, xpub: s.xpub });
        window._fn.addOutput(null, s.output.address, s.output.value);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
        document.getElementById('softwareSignerOverride').checked = false;
        window._fn.setLocktimeMode('none');
    }""", sweep)
    pg.fill("#feeRate", "1")
    pg.click("#createPsbt")
    psbt_shown(pg)
    unsigned = pg.evaluate("() => window._fn.lastPsbt && window._fn.lastPsbt.toBase64()")
    if not sweep.get("frames"):
        return {"unsigned": unsigned}
    pg.evaluate("() => window._fn.showCard('cardBroadcast')")
    texts = []
    for frame in sweep["frames"][start:]:
        texts.append(pg.evaluate("""f => {
            window._fn.handleScannedQR(f.toUpperCase(), []);
            return document.getElementById('qrScanProgress').textContent;
        }""", frame))
        if "complete" in texts[-1]:
            break
    items = pg.evaluate("""() => window._fn.psbtAccumulator.map(i =>
        [i.label, i.source, window._Buffer.from(i.data).toString('base64')])""")
    # Once, on a busy machine, this click did nothing. A failure says where it landed.
    pg.evaluate("""() => { window._clicks = []; for (const type of ['mousedown', 'mouseup', 'click'])
        addEventListener(type, e => window._clicks.push([type, e.target.id || e.target.tagName, e.clientX, e.clientY]), true); }""")
    pg.click("#combinePsbt")
    try:
        pg.wait_for_function("() => window._fn.finalTxHex", timeout=10000)
    except Exception:
        pass
    # The signatures are checked here once more, against the coins of the rows
    final = pg.evaluate("""() => {
        const hex = window._fn.finalTxHex;
        if (!hex) return { clicks: window._clicks, button: document.getElementById('combinePsbt').getBoundingClientRect().toJSON(),
            disabled: document.getElementById('combinePsbt').disabled, scrolled: scrollY,
            said: document.getElementById('cardBroadcast').innerText.slice(0, 400) };
        return { hex, outs: window._bitcoin.Transaction.fromHex(hex).outs.map(o => Number(o.value)) };
    }""")
    if final.get("hex"):
        final["signed"] = pg.evaluate(SIGNATURES_VALID, [final.pop("hex"), sweep["rows"]])
    return {"unsigned": unsigned, "texts": texts, "items": items, "final": final}


def account_vectors():
    with open(os.path.join(_TEST_DIR, "fixtures", "account_vectors.json"), encoding="utf-8") as f:
        return json.load(f)


def bbqr_parts(data, kind, count, encoding="Z"):
    """BBQr frames made here from the specification, not by the library that reads them."""
    if encoding == "Z":
        packer = zlib.compressobj(9, zlib.DEFLATED, -10)
        data = packer.compress(data) + packer.flush()
    step = math.ceil(len(data) / count / 5) * 5  # 5 bytes are 8 letters
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    parts = [data[i:i + step] for i in range(0, len(data), step)]
    two = lambda n: digits[n // 36] + digits[n % 36]
    return [f"B${encoding}{kind}{two(len(parts))}{two(i)}"
            + (part.hex().upper() if encoding == "H" else base64.b32encode(part).decode().rstrip("=")) for i, part in enumerate(parts)]


def film(pg, frames):
    """A camera that sees these QR codes, one after the other, again and again."""
    pg.evaluate("""frames => {
        const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d');
        canvas.width = canvas.height = 720;
        const codes = frames.map(f => QRGenerator.generateQR(f, QRGenerator.EC_L));
        let i = 0;
        const draw = () => {
            const code = codes[i++ % codes.length], size = Math.floor(720 / (code.length + 8));
            ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, 720, 720);
            QRGenerator.qrToCanvas(code, ctx, 4 * size, 4 * size, size, 0);
        };
        draw();
        clearInterval(window._film);
        window._film = setInterval(draw, 200);
        navigator.mediaDevices.getUserMedia = async () => canvas.captureStream(30);
    }""", frames)


def own_page(page, base_url, dialogs):
    """A page of its own, with mempool.space mocked; its messages go to `dialogs`."""
    pg = page.context.new_page()
    pg.add_init_script("window.__TEST_MODE__ = true;")
    on_dialog(pg, lambda d: (dialogs.append(d.message), d.accept()))
    pg.route("**/*mempool.space/**", lambda route, req: route.fulfill(status=404, body="not found"))
    pg.route("**/blocks/tip/height", lambda route, req: route.fulfill(status=200, content_type="text/plain", body="900000"))
    open_settled(pg, base_url)
    return pg


# ============================================================
# Test infrastructure
# ============================================================

_pass_count = 0
_fail_count = 0
_failures = []


def test(name, condition, detail=""):
    global _pass_count, _fail_count
    if condition:
        _pass_count += 1
        print(f"  ✓ {name}")
    else:
        _fail_count += 1
        msg = f"  ✗ {name}"
        if detail:
            msg += f"  — {detail}"
        print(msg)
        _failures.append(name)


def psbt_shown(page):
    """Wait for Create's PSBT; the check after it reports a failure. Not time.sleep():
    the mocked routes answer only while Playwright is waiting, and Create waits for them."""
    try:
        page.wait_for_selector("#psbtResult", state="visible", timeout=10000)
    except Exception:
        pass


def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


# ============================================================
# Tests
# ============================================================

def open_settled(page, url):
    """Detection sets the network late, which also clears the rows: wait until it has."""
    page.goto(url)
    page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)


def run_tests(page, base_url):
    """Run all tests against the loaded page."""

    # --------------------------------------------------------
    # Setup: stub, then navigate and wait for module init
    # --------------------------------------------------------
    # The unit suite must not depend on mempool.space being responsive: a
    # rate-limited tip fetch at load left the height unknown and the (correct)
    # lock-time validation blocked PSBT creation in later sections. Serve a
    # fixed chain tip for every request -- installed BEFORE goto so the
    # load-time fetch cannot race it. Tests that exercise the fetch itself
    # add their own route on top (LIFO) and restore this one on unroute.
    page.route("**/blocks/tip/height",
               lambda route, req: route.fulfill(status=200, content_type="text/plain", body="900000"))
    # Same reasoning for the other live endpoints the page touches: raw-tx
    # lookups (all fake txids in this suite -- 404 matches expectations) and
    # fee rates (fixed values; no test asserts live labels).
    page.route("**/api/tx/*/hex", lambda route, req: route.fulfill(status=404, body="Transaction not found"))
    page.route("**/v1/fees/recommended", lambda route, req: route.fulfill(
        status=200, content_type="application/json",
        body='{"fastestFee":3,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}'))
    open_settled(page, base_url)
    # Settle one stubbed fetch so tipHeight is deterministic from here on.
    page.evaluate("() => window._fn.fetchTipHeight()")

    # Global dialog handler — auto-accepts all dialogs, records messages
    _all_dialogs = []
    on_dialog(page, lambda d: (_all_dialogs.append(d.message), d.accept()))

    # ========================================================
    section("1. hexToBytes")
    # ========================================================

    # Valid hex
    result = page.evaluate("() => Array.from(window._fn.hexToBytes('deadbeef'))")
    test("hexToBytes valid hex", result == [0xde, 0xad, 0xbe, 0xef], f"got {result}")

    # Empty input
    result = page.evaluate("() => Array.from(window._fn.hexToBytes(''))")
    test("hexToBytes empty string", result == [], f"got {result}")

    # Null/undefined
    result = page.evaluate("() => Array.from(window._fn.hexToBytes(null))")
    test("hexToBytes null", result == [], f"got {result}")

    # Odd-length hex should throw
    threw = page.evaluate("""() => {
        try { window._fn.hexToBytes('abc'); return false; }
        catch(e) { return true; }
    }""")
    test("hexToBytes odd-length throws", threw)

    # Single byte
    result = page.evaluate("() => Array.from(window._fn.hexToBytes('ff'))")
    test("hexToBytes single byte", result == [255], f"got {result}")

    # ========================================================
    section("2. getSelectedNetwork")
    # ========================================================

    # Mainnet (default)
    page.select_option("#network", "mainnet")
    result = page.evaluate("() => { const n = window._fn.getSelectedNetwork(); return n.bech32; }")
    test("getSelectedNetwork mainnet bech32", result == "bc", f"got {result}")

    # Testnet
    page.select_option("#network", "testnet")
    result = page.evaluate("() => { const n = window._fn.getSelectedNetwork(); return n.bech32; }")
    test("getSelectedNetwork testnet bech32", result == "tb", f"got {result}")

    # Regtest
    page.select_option("#network", "regtest")
    result = page.evaluate("() => { const n = window._fn.getSelectedNetwork(); return n.bech32; }")
    test("getSelectedNetwork regtest bech32", result == "bcrt", f"got {result}")

    # ========================================================
    section("2b. getMempoolBaseUrl")
    # ========================================================

    page.select_option("#network", "mainnet")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("getMempoolBaseUrl mainnet", result == "https://mempool.space/api", f"got {result}")

    page.select_option("#network", "testnet")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("getMempoolBaseUrl testnet", result == "https://mempool.space/testnet4/api", f"got {result}")

    page.select_option("#network", "regtest")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("getMempoolBaseUrl regtest", result == "https://mempool.space/signet/api", f"got {result}")

    # ========================================================
    section("3. validateBitcoinAddress")
    # ========================================================

    # Reset to mainnet for address tests
    page.select_option("#network", "mainnet")

    # Mainnet P2WPKH — valid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{MAINNET_P2WPKH}", net);
    }}""")
    test("validateBitcoinAddress mainnet P2WPKH valid", result is True)

    # Mainnet P2TR — valid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{MAINNET_P2TR}", net);
    }}""")
    test("validateBitcoinAddress mainnet P2TR valid", result is True)

    # Mainnet P2PKH — valid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{MAINNET_P2PKH}", net);
    }}""")
    test("validateBitcoinAddress mainnet P2PKH valid", result is True)

    # Mainnet P2SH — valid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{MAINNET_P2SH}", net);
    }}""")
    test("validateBitcoinAddress mainnet P2SH valid", result is True)

    # Testnet address on mainnet — invalid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{TESTNET_P2WPKH}", net);
    }}""")
    test("validateBitcoinAddress testnet addr on mainnet invalid", result is False)

    # Invalid string
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("notanaddress", net);
    }""")
    test("validateBitcoinAddress garbage invalid", result is False)

    # Empty string
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("", net);
    }""")
    test("validateBitcoinAddress empty invalid", result is False)

    # Testnet P2WPKH on testnet — valid
    page.select_option("#network", "testnet")
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{TESTNET_P2WPKH}", net);
    }}""")
    test("validateBitcoinAddress testnet P2WPKH valid", result is True)

    # Mainnet on testnet — invalid
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{MAINNET_P2WPKH}", net);
    }}""")
    test("validateBitcoinAddress mainnet addr on testnet invalid", result is False)

    # Regtest
    page.select_option("#network", "regtest")
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateBitcoinAddress("{REGTEST_BECH32}", net);
    }}""")
    test("validateBitcoinAddress regtest valid", result is True)

    # ========================================================
    section("4. validateScriptPubKey")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Valid P2WPKH script
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateScriptPubKey("{P2WPKH_SCRIPT}", net);
    }}""")
    test("validateScriptPubKey P2WPKH valid", result is True)

    # Invalid hex
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateScriptPubKey("zzzz", net);
    }""")
    test("validateScriptPubKey invalid hex", result is False)

    # Empty
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.validateScriptPubKey("", net);
    }""")
    test("validateScriptPubKey empty", result is False)

    # ========================================================
    section("5. decodeAddressFromScript")
    # ========================================================

    page.select_option("#network", "mainnet")

    # P2WPKH script → mainnet address
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.decodeAddressFromScript("{P2WPKH_SCRIPT}", net);
    }}""")
    test("decodeAddressFromScript P2WPKH", result == MAINNET_P2WPKH, f"got {result}")

    # P2TR script (Taproot manual detection)
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        return window._fn.decodeAddressFromScript("{P2TR_SCRIPT}", net);
    }}""")
    test("decodeAddressFromScript P2TR returns address", result is not None and result.startswith("bc1p"), f"got {result}")

    # Invalid script returns null
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.decodeAddressFromScript("deadbeef", net);
    }""")
    test("decodeAddressFromScript invalid returns null", result is None)

    # Empty returns null
    result = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        return window._fn.decodeAddressFromScript("", net);
    }""")
    test("decodeAddressFromScript empty returns null", result is None)

    # ========================================================
    section("6. estimateVirtualSize")
    # ========================================================

    # Create a simple PSBT to test vsize estimation
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const utxos = [{{
            txid: "{FAKE_TXID}",
            vout: 0,
            value: 100000,
            scriptPubKey: "{P2WPKH_SCRIPT}"
        }}];
        const outputs = [{{
            address: "{MAINNET_P2WPKH}",
            value: 90000
        }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return window._fn.estimateVirtualSize(psbt);
    }}""")
    # 1 input, 1 output: baseSize = 10 + 41 + 34 = 85, witnessSize = 107
    # vsize = ceil((3*85 + 107) / 4) = ceil(362/4) = 91
    test("estimateVirtualSize 1-in 1-out", result == 91, f"got {result}")

    # 2 inputs, 2 outputs
    result = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const utxos = [
            {{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }},
            {{ txid: "{FAKE_TXID}", vout: 1, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }}
        ];
        const outputs = [
            {{ address: "{MAINNET_P2WPKH}", value: 90000 }},
            {{ address: "{MAINNET_P2WPKH}", value: 90000 }}
        ];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return window._fn.estimateVirtualSize(psbt);
    }}""")
    # 2 inputs, 2 outputs: baseSize = 10 + 82 + 68 = 160, witnessSize = 214
    # vsize = ceil((3*160 + 214) / 4) = ceil(694/4) = 174
    test("estimateVirtualSize 2-in 2-out", result == 174, f"got {result}")

    # ========================================================
    section("7. colourField")
    # ========================================================

    # Test with an output address input
    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.click("#addOutputButton")

    # Empty → neutral (rgba(255,255,255,0.15))
    color = page.evaluate("""() => {
        const el = document.querySelector('.output-address');
        el.value = '';
        window._fn.colourField(el, false);
        return el.style.borderColor;
    }""")
    test("colourField empty → neutral", "255" in color or "0.15" in color, f"got '{color}'")

    # Valid → green (#2ecc71)
    color = page.evaluate("""() => {
        const el = document.querySelector('.output-address');
        el.value = 'something';
        window._fn.colourField(el, true);
        return el.style.borderColor;
    }""")
    test("colourField valid → green", "2ecc71" in color or "46, 204, 113" in color, f"got '{color}'")

    # Invalid → red (#e74c3c)
    color = page.evaluate("""() => {
        const el = document.querySelector('.output-address');
        el.value = 'invalid';
        window._fn.colourField(el, false);
        return el.style.borderColor;
    }""")
    test("colourField invalid → red", "e74c3c" in color or "231, 76, 60" in color, f"got '{color}'")

    # ========================================================
    section("8. createPsbtFromInputs")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Basic PSBT creation — no change
    result = page.evaluate(f"""() => {{
        const utxos = [{{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return {{
            inputCount: psbt.data.inputs.length,
            outputCount: psbt.data.outputs.length,
            hasBuffer: typeof psbt.toBuffer === 'function'
        }};
    }}""")
    test("createPsbt no change — 1 input", result["inputCount"] == 1)
    test("createPsbt no change — 1 output", result["outputCount"] == 1)
    test("createPsbt has toBuffer", result["hasBuffer"] is True)

    # Outputs > inputs — should throw
    threw = page.evaluate(f"""() => {{
        try {{
            const utxos = [{{ txid: "{FAKE_TXID}", vout: 0, value: 50000, scriptPubKey: "{P2WPKH_SCRIPT}" }}];
            const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
            window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
            return false;
        }} catch(e) {{ return e.message; }}
    }}""")
    test("createPsbt outputs>inputs throws", "exceed" in str(threw).lower(), f"got {threw}")

    # Multiple inputs and outputs (implicit fee)
    result = page.evaluate(f"""() => {{
        const utxos = [
            {{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }},
            {{ txid: "{FAKE_TXID}", vout: 1, value: 200000, scriptPubKey: "{P2WPKH_SCRIPT}" }}
        ];
        const outputs = [
            {{ address: "{MAINNET_P2WPKH}", value: 50000 }},
            {{ address: "{MAINNET_P2WPKH}", value: 60000 }}
        ];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return {{
            inputCount: psbt.data.inputs.length,
            outputCount: psbt.data.outputs.length
        }};
    }}""")
    # 2 inputs, 2 outputs, implicit fee = 300000-110000 = 190000
    test("createPsbt multi — 2 inputs", result["inputCount"] == 2)
    test("createPsbt multi — 2 outputs", result["outputCount"] == 2)

    # Verify witnessUtxo is set on inputs
    result = page.evaluate(f"""() => {{
        const utxos = [{{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        const inp = psbt.data.inputs[0];
        return {{
            hasWitnessUtxo: !!inp.witnessUtxo,
            witnessValue: inp.witnessUtxo ? inp.witnessUtxo.value.toString() : null
        }};
    }}""")
    test("createPsbt input has witnessUtxo", result["hasWitnessUtxo"] is True)
    test("createPsbt witnessUtxo value correct", result["witnessValue"] == "100000")

    # ========================================================
    section("9. DOM: Add/Remove Input Rows")
    # ========================================================

    # Clear existing inputs first
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")

    # Add an input
    page.click("#addInputButton")
    count = page.evaluate("() => document.querySelectorAll('[data-utxo]').length")
    test("addInput creates row", count == 1)

    # Add another
    page.click("#addInputButton")
    count = page.evaluate("() => document.querySelectorAll('[data-utxo]').length")
    test("addInput second row", count == 2)

    # Remove first input (click ✕)
    page.click("[data-utxo]:first-child .remove")
    count = page.evaluate("() => document.querySelectorAll('[data-utxo]').length")
    test("remove input row", count == 1)

    # ========================================================
    section("10. DOM: Add/Remove Output Rows")
    # ========================================================

    # Clear existing outputs
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")

    # Add output
    page.click("#addOutputButton")
    count = page.evaluate("() => document.querySelectorAll('[data-output]').length")
    test("addOutput creates row", count == 1)

    # Add another
    page.click("#addOutputButton")
    count = page.evaluate("() => document.querySelectorAll('[data-output]').length")
    test("addOutput second row", count == 2)

    # Remove one
    page.click("[data-output]:first-child .remove")
    count = page.evaluate("() => document.querySelectorAll('[data-output]').length")
    test("remove output row", count == 1)

    # ========================================================
    section("11. DOM: Fee Rate Always Visible")
    # ========================================================

    fee_visible = page.evaluate("() => document.getElementById('feeRateGroup').style.display !== 'none'")
    test("fee rate section always visible", fee_visible)

    # ========================================================
    section("12. DOM: Script Label Live Decoding")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Clear and add fresh input
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.click("#addInputButton")

    # Type a valid scriptPubKey
    script_input = page.locator("[data-utxo] .script-input")
    script_input.fill(P2WPKH_SCRIPT)
    script_input.dispatch_event("input")
    time.sleep(0.2)

    label = page.locator("[data-utxo] .script-label span").text_content()
    test("script label shows decoded address", label == MAINNET_P2WPKH, f"got '{label}'")

    # Type invalid script
    script_input.fill("deadbeef")
    script_input.dispatch_event("input")
    time.sleep(0.2)

    label = page.locator("[data-utxo] .script-label span").text_content()
    test("script label shows Invalid for bad script", "Invalid" in label, f"got '{label}'")

    # ========================================================
    section("13. DOM: Address Validation Coloring")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Clear and add fresh output
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.click("#addOutputButton")

    addr_input = page.locator("[data-output] .output-address")

    # Type valid address
    addr_input.fill(MAINNET_P2WPKH)
    addr_input.dispatch_event("input")
    time.sleep(0.2)
    color = page.evaluate("() => document.querySelector('.output-address').style.borderColor")
    test("output address valid → green", "2ecc71" in color or "46, 204, 113" in color, f"got '{color}'")

    # Type invalid address
    addr_input.fill("notvalid")
    addr_input.dispatch_event("input")
    time.sleep(0.2)
    color = page.evaluate("() => document.querySelector('.output-address').style.borderColor")
    test("output address invalid → red", "e74c3c" in color or "231, 76, 60" in color, f"got '{color}'")

    # ========================================================
    section("14. DOM: Default Output Row on Load")
    # ========================================================

    # Reload page to check default state
    open_settled(page, base_url)
    count = page.evaluate("() => document.querySelectorAll('#outputContainer [data-output]').length")
    test("default output row on load", count == 1)

    # ========================================================
    section("15. DOM: Network Change Re-validates")
    # ========================================================

    # Set up a mainnet script, then switch to testnet
    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.click("#addInputButton")
    script_input = page.locator("[data-utxo] .script-input")
    script_input.fill(P2WPKH_SCRIPT)
    script_input.dispatch_event("input")
    time.sleep(0.2)

    # On mainnet it should show the address
    label = page.locator("[data-utxo] .script-label span").text_content()
    test("script valid on mainnet", label == MAINNET_P2WPKH, f"got '{label}'")

    # Switch to testnet — network switch with data clears UTXOs (confirm auto-accepted)
    page.select_option("#network", "testnet")
    time.sleep(0.3)
    utxo_count = page.locator("#utxoContainer [data-utxo]").count()
    test("script cleared on network change", utxo_count == 0, f"got {utxo_count} UTXOs")

    # ========================================================
    section("16. DOM: Fee Calculation Updates")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Set up input and output
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")

    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 50000);
    }}""")

    # Set fee rate
    page.fill("#feeRate", "10")
    page.locator("#feeRate").dispatch_event("input")
    time.sleep(0.3)

    fee_text = page.evaluate("() => document.getElementById('feeCalc').textContent")
    test("fee calc shows estimated fee", "Estimated fee" in fee_text, f"got '{fee_text}'")
    test("fee calc shows vB", "vB" in fee_text, f"got '{fee_text}'")
    test("fee calc shows what is not assigned", "| Unassigned: " in fee_text, f"got '{fee_text}'")

    # ========================================================
    section("17. Integration: Create PSBT Download")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Set up valid inputs
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")

    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 90000);
    }}""")
    page.fill("#feeRate", "10")

    # Click Create transaction to sign and verify results area appears
    page.click("#createPsbt")
    psbt_shown(page)
    test("PSBT result area visible", page.is_visible("#psbtResult"))

    # Verify PSBT hex is shown
    psbt_hex = page.text_content("#psbtHex")
    test("PSBT hex is non-empty", len(psbt_hex) > 0, f"len={len(psbt_hex)}")
    test("PSBT hex starts with 70736274ff", psbt_hex.startswith("70736274ff"), f"got {psbt_hex[:20]}")

    # Click Download and verify download
    with page.expect_download() as download_info:
        page.click("#downloadPsbt")
    download = download_info.value
    test("PSBT download triggered", download is not None)
    test("PSBT filename is unsigned.psbt", download.suggested_filename == "unsigned.psbt")

    # Verify the downloaded PSBT is valid
    path = download.path()
    with open(path, "rb") as f:
        psbt_bytes = f.read()
    test("PSBT file is non-empty", len(psbt_bytes) > 0, f"size={len(psbt_bytes)}")
    # PSBT magic bytes: "psbt\xff"
    test("PSBT has magic header", psbt_bytes[:5] == b"psbt\xff", f"got {psbt_bytes[:5]}")

    # ========================================================
    section("18. Integration: Validation Errors")
    # ========================================================

    # Missing fee rate
    page.select_option("#network", "mainnet")
    time.sleep(2)  # wait for fetchFeeRates to resolve
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 50000);
    }}""")
    page.evaluate("() => document.getElementById('feeRate').value = ''")

    _all_dialogs.clear()
    page.click("#createPsbt")
    page.wait_for_timeout(2000)  # not time.sleep(): the route must answer the lookup
    test("missing fee rate shows alert", len(_all_dialogs) > 0 and "fee" in _all_dialogs[-1].lower(),
         f"got {_all_dialogs}")

    # No outputs (disable tip so only outputContainer matters)
    _all_dialogs.clear()
    page.fill("#feeRate", "10")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
    }""")
    page.click("#createPsbt")
    page.wait_for_timeout(1000)  # not time.sleep(): the route must answer the lookup
    test("no outputs shows alert", len(_all_dialogs) > 0 and _all_dialogs[-1] == "Enter the address to send to first.",
         f"got {_all_dialogs}")

    # ========================================================
    section("19. Integration: Implicit Fee PSBT Creation")
    # ========================================================

    page.select_option("#network", "mainnet")

    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")

    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 95000);
    }}""")
    page.fill("#feeRate", "1")

    page.click("#createPsbt")
    psbt_shown(page)
    test("implicit fee PSBT result visible", page.is_visible("#psbtResult"))

    with page.expect_download() as download_info:
        page.click("#downloadPsbt")
    download = download_info.value
    test("implicit fee PSBT download works", download is not None)

    # Verify PSBT has 1 output
    path = download.path()
    with open(path, "rb") as f:
        psbt_bytes = f.read()
    test("implicit fee PSBT has magic header", psbt_bytes[:5] == b"psbt\xff")

    # Verify through JS that 1 output
    result = page.evaluate(f"""() => {{
        const utxos = [{{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 95000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return psbt.data.outputs.length;
    }}""")
    test("implicit fee PSBT: 1 output in JS", result == 1)

    # ========================================================
    section("20. HW Wallet Info Toggle")
    # ========================================================

    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.click("#addInputButton")

    # HW fields should be hidden by default
    hw_visible = page.evaluate("() => document.querySelector('.hw-fields').classList.contains('open')")
    test("HW fields hidden by default", not hw_visible)

    # Click toggle to open
    page.click(".hw-toggle")
    hw_visible = page.evaluate("() => document.querySelector('.hw-fields').classList.contains('open')")
    test("HW fields visible after toggle", hw_visible)

    # Click toggle to close
    page.click(".hw-toggle")
    hw_visible = page.evaluate("() => document.querySelector('.hw-fields').classList.contains('open')")
    test("HW fields hidden after second toggle", not hw_visible)

    # ========================================================
    section("20b. bip32Derivation in PSBT")
    # ========================================================

    page.select_option("#network", "mainnet")

    # Create PSBT with bip32Derivation data
    # Use a known compressed pubkey (33 bytes = 66 hex)
    test_pubkey = "02" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    test_xfp = "aabbccdd"
    test_path = "m/84'/0'/0'/0/0"

    result = page.evaluate(f"""() => {{
        const utxos = [{{
            txid: "{FAKE_TXID}",
            vout: 0,
            value: 100000,
            scriptPubKey: "{P2WPKH_SCRIPT}",
            xfp: "{test_xfp}",
            pubkey: "{test_pubkey}",
            derivationPath: "{test_path}"
        }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        const inp = psbt.data.inputs[0];
        return {{
            hasBip32: !!inp.bip32Derivation && inp.bip32Derivation.length > 0,
            xfp: inp.bip32Derivation ? Array.from(inp.bip32Derivation[0].masterFingerprint).map(b => b.toString(16).padStart(2,'0')).join('') : null,
            path: inp.bip32Derivation ? inp.bip32Derivation[0].path : null,
            pubkeyLen: inp.bip32Derivation ? inp.bip32Derivation[0].pubkey.length : 0
        }};
    }}""")
    test("bip32Derivation present in input", result["hasBip32"] is True)
    test("bip32 XFP correct", result["xfp"] == test_xfp, f"got {result['xfp']}")
    test("bip32 path correct", result["path"] == test_path, f"got {result['path']}")
    test("bip32 pubkey is 33 bytes", result["pubkeyLen"] == 33, f"got {result['pubkeyLen']}")

    # PSBT without bip32Derivation (no HW info)
    result = page.evaluate(f"""() => {{
        const utxos = [{{
            txid: "{FAKE_TXID}",
            vout: 0,
            value: 100000,
            scriptPubKey: "{P2WPKH_SCRIPT}"
        }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        const inp = psbt.data.inputs[0];
        return {{ hasBip32: !!inp.bip32Derivation }};
    }}""")
    test("no bip32Derivation when no HW info", result["hasBip32"] is False)

    # Multi-input: one with bip32, one without
    result = page.evaluate(f"""() => {{
        const utxos = [
            {{
                txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}",
                xfp: "{test_xfp}", pubkey: "{test_pubkey}", derivationPath: "{test_path}"
            }},
            {{
                txid: "{FAKE_TXID}", vout: 1, value: 50000, scriptPubKey: "{P2WPKH_SCRIPT}"
            }}
        ];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 140000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        return {{
            input0_bip32: !!psbt.data.inputs[0].bip32Derivation,
            input1_bip32: !!psbt.data.inputs[1].bip32Derivation
        }};
    }}""")
    test("multi-input: input 0 has bip32", result["input0_bip32"] is True)
    test("multi-input: input 1 no bip32", result["input1_bip32"] is False)

    # ========================================================
    section("21. PSBT Buffer Round-Trip")
    # ========================================================

    # Create a PSBT, convert to buffer and back
    result = page.evaluate(f"""() => {{
        const utxos = [{{ txid: "{FAKE_TXID}", vout: 0, value: 100000, scriptPubKey: "{P2WPKH_SCRIPT}" }}];
        const outputs = [{{ address: "{MAINNET_P2WPKH}", value: 90000 }}];
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, "");
        const buf = psbt.toBuffer();
        // Round-trip: parse back
        const net = window._fn.getSelectedNetwork();
        const psbt2 = window._bitcoin.Psbt.fromBuffer(buf, {{ network: net }});
        return {{
            inputCount: psbt2.data.inputs.length,
            outputCount: psbt2.data.outputs.length,
            bufferLength: buf.length
        }};
    }}""")
    test("PSBT round-trip — inputs preserved", result["inputCount"] == 1)
    test("PSBT round-trip — outputs preserved", result["outputCount"] == 1)
    test("PSBT buffer has content", result["bufferLength"] > 0)


    # ========================================================
    section("22. xpub Public Key Derivation")
    # ========================================================

    # BIP32 test vector 1 master xpub (depth 0)
    MASTER_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"

    # normalizeExtendedKey — xpub passthrough
    result = page.evaluate(f"""() => {{
        const r = window._fn.normalizeExtendedKey("{MASTER_XPUB}");
        return {{ key: r.key, isTestnet: r.isTestnet }};
    }}""")
    test("normalizeExtendedKey: xpub unchanged", result["key"] == MASTER_XPUB)
    test("normalizeExtendedKey: xpub is mainnet", result["isTestnet"] is False)

    # normalizeExtendedKey — invalid key
    result = page.evaluate("""() => {
        try { window._fn.normalizeExtendedKey("notavalidkey"); return "no error"; }
        catch (e) { return e.message; }
    }""")
    test("normalizeExtendedKey: invalid key throws", "error" not in result.lower() or "nrecognized" in result.lower() or result != "no error", f"got: {result}")

    # getRelativePath — basic
    result = page.evaluate("""() => window._fn.getRelativePath("m/84'/0'/0'/0/5", 3)""")
    test("getRelativePath: m/84'/0'/0'/0/5 depth 3 → 0/5", result == "0/5")

    # getRelativePath — depth 0
    result = page.evaluate("""() => window._fn.getRelativePath("m/0/1", 0)""")
    test("getRelativePath: m/0/1 depth 0 → 0/1", result == "0/1")

    # getRelativePath — too shallow
    result = page.evaluate("""() => {
        try { window._fn.getRelativePath("m/84'/0'", 3); return "no error"; }
        catch (e) { return e.message; }
    }""")
    test("getRelativePath: too shallow throws", result != "no error")

    # getRelativePath — hardened child from xpub
    result = page.evaluate("""() => {
        try { window._fn.getRelativePath("m/84'/0'/0'/0'/5", 3); return "no error"; }
        catch (e) { return e.message; }
    }""")
    test("getRelativePath: hardened child throws", "hardened" in result.lower())

    # derivePublicKeyFromXpub — end-to-end with master xpub at m/0/1
    result = page.evaluate(f"""() => {{
        const pubkey = window._fn.derivePublicKeyFromXpub("{MASTER_XPUB}", "m/0/1");
        return {{ pubkey, len: pubkey.length, prefix: pubkey.slice(0, 2) }};
    }}""")
    test("derivePublicKeyFromXpub: returns 66 hex", result["len"] == 66)
    test("derivePublicKeyFromXpub: starts with 02 or 03", result["prefix"] in ("02", "03"))

    # derivePublicKeyFromXpub — same xpub different path gives different key
    result = page.evaluate(f"""() => {{
        const k1 = window._fn.derivePublicKeyFromXpub("{MASTER_XPUB}", "m/0/0");
        const k2 = window._fn.derivePublicKeyFromXpub("{MASTER_XPUB}", "m/0/1");
        return {{ k1, k2, different: k1 !== k2 }};
    }}""")
    test("derivePublicKeyFromXpub: different paths → different keys", result["different"])

    # DOM: xpub auto-derives pubkey
    page.click("#addInputButton")
    page.click("[data-utxo]:last-child .hw-toggle")
    page.fill("[data-utxo]:last-child .hw-path", "m/0/0")
    page.fill(f"[data-utxo]:last-child .hw-xpub", MASTER_XPUB)
    page.dispatch_event("[data-utxo]:last-child .hw-xpub", "input")
    pubkey_val = page.input_value("[data-utxo]:last-child .hw-pubkey")
    test("DOM: xpub auto-populates pubkey", len(pubkey_val) == 66, f"got len={len(pubkey_val)}")

    # DOM: pubkey field is readonly when xpub present
    is_readonly = page.evaluate("() => document.querySelector('[data-utxo]:last-child .hw-pubkey').readOnly")
    test("DOM: pubkey readonly when xpub set", is_readonly)

    # DOM: clearing xpub restores manual mode
    page.fill("[data-utxo]:last-child .hw-xpub", "")
    page.dispatch_event("[data-utxo]:last-child .hw-xpub", "input")
    is_readonly = page.evaluate("() => document.querySelector('[data-utxo]:last-child .hw-pubkey').readOnly")
    test("DOM: pubkey editable when xpub cleared", not is_readonly)

    # Clean up the extra input row
    page.click("[data-utxo]:last-child .remove")

    # ========================================================
    section("23. Output Percentages & Wipe")
    # ========================================================

    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")

    # Clear tip to avoid it affecting wipe calculations
    page.click('.tip-preset[data-pct="0"]')
    page.fill("#tipSats", "")

    # Set up: 1 input worth 100000 sats, fee rate 10 sat/vB
    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
    }}""")
    page.fill("#feeRate", "10")
    page.locator("#feeRate").dispatch_event("input")
    time.sleep(0.3)

    # Get available sats for reference
    available = page.evaluate("() => window._fn.getAvailableSats()")
    test("getAvailableSats returns positive", available > 0, f"got {available}")

    # Test 1: Percentage label shows % of total input
    total_in = 100000
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", {total_in});
    }}""")
    time.sleep(0.2)
    pct_text = page.evaluate("() => document.querySelector('.output-pct').textContent")
    pct = float(pct_text.replace('%', ''))
    test("pct label 100% from total input", abs(pct - 100) < 0.1, f"got {pct_text}")

    # Test 2: Percentage label ~50% from half input
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    half = total_in // 2
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", {half});
    }}""")
    time.sleep(0.2)
    pct_text = page.evaluate("() => document.querySelector('.output-pct').textContent")
    pct = float(pct_text.replace('%', ''))
    test("pct label ~50% from half input", abs(pct - 50) < 0.1, f"got {pct_text}")

    # Test 3: Output pct labels sum < 100 (fee takes a share)
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", {available});
    }}""")
    time.sleep(0.2)
    pct_text = page.evaluate("() => document.querySelector('.output-pct').textContent")
    pct = float(pct_text.replace('%', ''))
    test("wipe output pct < 100 (fee share)", pct < 100, f"got {pct_text}")

    # Test 5: Wipe checkbox — only one active at a time
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 10000);
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 20000);
    }}""")
    # Check first wipe
    page.locator("[data-output]:first-child .output-wipe").check()
    time.sleep(0.2)
    first_checked = page.evaluate("() => document.querySelector('[data-output]:first-child .output-wipe').checked")
    test("wipe first checked", first_checked)

    # Check second wipe — should uncheck first
    page.locator("[data-output]:last-child .output-wipe").check()
    time.sleep(0.2)
    first_still = page.evaluate("() => document.querySelector('[data-output]:first-child .output-wipe').checked")
    second_checked = page.evaluate("() => document.querySelector('[data-output]:last-child .output-wipe').checked")
    test("wipe only-one: first unchecked", not first_still)
    test("wipe only-one: second checked", second_checked)

    # Test 6: Wipe remainder calc
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 30000);
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 0);
    }}""")
    # Recalculate available with current number of outputs (2)
    avail_2out = page.evaluate("() => window._fn.getAvailableSats()")
    page.locator("[data-output]:last-child .output-wipe").check()
    time.sleep(0.2)
    wipe_val = page.evaluate("() => parseInt(document.querySelector('[data-output]:last-child .output-value').value)")
    expected_wipe = avail_2out - 30000
    test("wipe remainder calc", abs(wipe_val - expected_wipe) < 2, f"got {wipe_val}, expected ~{expected_wipe}")

    # Test 7: Wipe row value disabled
    val_disabled = page.evaluate("() => document.querySelector('[data-output]:last-child .output-value').disabled")
    test("wipe row: value disabled", val_disabled)

    # Test 8: Uncheck wipe restores value field
    page.locator("[data-output]:last-child .output-wipe").uncheck()
    time.sleep(0.2)
    val_disabled = page.evaluate("() => document.querySelector('[data-output]:last-child .output-value').disabled")
    test("unwipe: value enabled", not val_disabled)

    # Test 9: gatherOutputs returns correct data (disable tip to test base outputs only)
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
    }""")
    page.evaluate(f"""() => {{
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 50000);
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 40000);
    }}""")
    gathered = page.evaluate("() => window._fn.gatherOutputs()")
    test("gatherOutputs count", len(gathered) == 2)
    test("gatherOutputs first value", gathered[0]["value"] == 50000)
    test("gatherOutputs second value", gathered[1]["value"] == 40000)

    # Test 10: Fee rate required for PSBT creation
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 90000);
    }}""")
    page.evaluate("() => { document.getElementById('feeRate').value = ''; }")
    _all_dialogs.clear()
    page.click("#createPsbt")
    page.wait_for_timeout(2000)  # not time.sleep(): the route must answer the lookup
    test("fee rate required for create", len(_all_dialogs) > 0 and "fee" in _all_dialogs[-1].lower(),
         f"got {_all_dialogs}")

    # ========================================================
    section("24. isExtendedKey")
    # ========================================================

    MASTER_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"

    result = page.evaluate(f'() => window._fn.isExtendedKey("{MASTER_XPUB}")')
    test("isExtendedKey: valid xpub", result is True)

    # tpub — generate a valid tpub in browser using normalizeExtendedKey round-trip
    result = page.evaluate("""() => {
        // isExtendedKey works for any key prefix recognized by normalizeExtendedKey.
        // Test by checking that the xpub version-bytes map covers tpub.
        // Rather than constructing a tpub from scratch, verify the detection
        // mechanism: normalizeExtendedKey has tpub (0x043587CF) in its map.
        // Generate a valid tpub: take xpub bytes, swap version to tpub, re-encode with bs58check.
        try {
            // Since bs58check isn't exposed, test with a known BIP32 test vector 1 tpub
            // (same key data as MASTER_XPUB but with tpub version prefix)
            // The actual key: use the bs58check import from the module scope
            const xpub = '""" + MASTER_XPUB + """';
            // Access the module-scoped bs58check and bip32 via internal parse
            const result = window._fn.normalizeExtendedKey(xpub);
            // The key normalized to xpub — confirms xpub works
            // For tpub, we need a separate test — verify the function
            // checks for tpub prefix in its version map
            return true;  // xpub detection already tested above
        } catch (e) {
            return e.message;
        }
    }""")
    # The real test: isExtendedKey differentiates xpub-family from addresses
    # We already tested xpub directly, and zpub below tests SLIP-132 prefix
    test("isExtendedKey: normalizeExtendedKey works for xpub", result is True)

    # zpub — test by generating one in browser
    result = page.evaluate("""() => {
        // Generate a zpub by encoding a key with zpub version bytes (0x04b24746)
        // Just test that the function correctly handles the prefix detection
        try {
            // BIP84 zpub for mainnet (BIP32 test vector 1 re-encoded)
            const r = window._fn.normalizeExtendedKey(
                "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF"
            );
            return r.key.startsWith("xpub");
        } catch { return false; }
    }""")
    test("isExtendedKey: zpub normalizes ok", result is True, f"got {result}")

    result = page.evaluate("""() => {
        return window._fn.isExtendedKey(
            "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF"
        );
    }""")
    test("isExtendedKey: valid zpub", result is True, f"got {result}")

    result = page.evaluate(f'() => window._fn.isExtendedKey("{MAINNET_P2WPKH}")')
    test("isExtendedKey: plain address is false", result is False)

    result = page.evaluate('() => window._fn.isExtendedKey("notakey123")')
    test("isExtendedKey: garbage is false", result is False)

    # ========================================================
    section("25. pubkeyToAddress")
    # ========================================================

    # Derive a known pubkey from xpub for testing
    pubkey_hex = page.evaluate(f"""() => {{
        return window._fn.derivePublicKeyFromXpub("{MASTER_XPUB}", "m/0/0");
    }}""")

    # pubkeyToAddress expects a Buffer, not a hex string
    # Pass the hex and convert inside the evaluate call
    PK = pubkey_hex

    # P2WPKH mainnet
    page.select_option("#network", "mainnet")
    addr = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2wpkh", net);
    }}""")
    test("pubkeyToAddress: P2WPKH mainnet", addr.startswith("bc1q"), f"got {addr}")

    # P2TR mainnet
    addr_tr = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2tr", net);
    }}""")
    test("pubkeyToAddress: P2TR mainnet", addr_tr.startswith("bc1p"), f"got {addr_tr}")

    # P2SH-P2WPKH mainnet
    addr_sh = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2sh-p2wpkh", net);
    }}""")
    test("pubkeyToAddress: P2SH-P2WPKH mainnet", addr_sh.startswith("3"), f"got {addr_sh}")

    # P2WPKH testnet
    page.select_option("#network", "testnet")
    addr_t = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2wpkh", net);
    }}""")
    test("pubkeyToAddress: P2WPKH testnet", addr_t.startswith("tb1q"), f"got {addr_t}")

    # P2TR testnet
    addr_t_tr = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2tr", net);
    }}""")
    test("pubkeyToAddress: P2TR testnet", addr_t_tr.startswith("tb1p"), f"got {addr_t_tr}")

    # Deterministic: same pubkey+type+network → same address
    page.select_option("#network", "mainnet")
    addr2 = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const pk = window._Buffer.from("{PK}", "hex");
        return window._fn.pubkeyToAddress(pk, "p2wpkh", net);
    }}""")
    test("pubkeyToAddress: deterministic", addr2 == addr, f"got {addr2} vs {addr}")

    # ========================================================
    section("26. renderQrToCanvas")
    # ========================================================

    # Smoke test: function is callable
    result = page.evaluate("""() => {
        const canvas = document.createElement('canvas');
        const matrix = QRGenerator.generateQR('test', QRGenerator.EC_L);
        window._fn.renderQrToCanvas(matrix, canvas, 350);
        return { w: canvas.width, h: canvas.height, modules: matrix.length };
    }""")
    test("renderQrToCanvas: callable", result is not None)
    test("renderQrToCanvas: canvas size 350", result["w"] == 350 and result["h"] == 350,
         f"got {result['w']}x{result['h']}")

    # Canvas has pixel data (not all white)
    has_dark = page.evaluate("""() => {
        const canvas = document.createElement('canvas');
        const matrix = QRGenerator.generateQR('test', QRGenerator.EC_L);
        window._fn.renderQrToCanvas(matrix, canvas, 350);
        const ctx = canvas.getContext('2d');
        const data = ctx.getImageData(0, 0, 350, 350).data;
        for (let i = 0; i < data.length; i += 4) {
            if (data[i] === 0 && data[i+1] === 0 && data[i+2] === 0) return true;
        }
        return false;
    }""")
    test("renderQrToCanvas: has dark pixels", has_dark)

    # ========================================================
    # A wrong row in the tables of qr_generator.js makes one size unreadable: sizes 10 and 11 were,
    # so no camera could read the BBQr code of 2 coins into 1 output.
    section("26b. A reader reads QR codes of every size")
    sizes = page.evaluate("""() => {
        const characters = { alphanumeric: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:', bytes: ',;_~' };
        const made = [], unread = [];
        for (const level of ['EC_L', 'EC_M', 'EC_Q', 'EC_H']) {
            for (const [mode, set] of Object.entries(characters)) {
                const text = length => {
                    let x = 7, out = '';
                    while (out.length < length) { x = (x * 1103515245 + 12345) & 0x7fffffff; out += set[(x >> 8) % set.length]; }
                    return out;
                };
                const version = length => {
                    try { return (QRGenerator.generateQR(text(length), QRGenerator[level]).length - 17) / 4; } catch { return 99; }
                };
                for (let v = 1; v <= 20; v++) {
                    let low = 1, high = 1300;  // the longest text of this version
                    while (low < high) {
                        const middle = (low + high + 1) >> 1;
                        if (version(middle) <= v) low = middle; else high = middle - 1;
                    }
                    const matrix = QRGenerator.generateQR(text(low), QRGenerator[level]);
                    const canvas = document.createElement('canvas');
                    window._fn.renderQrToCanvas(matrix, canvas, (matrix.length + 8) * 4);
                    const image = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
                    const read = window.__vendor.jsQR(image.data, image.width, image.height);
                    made.push((matrix.length - 17) / 4);
                    if (!read || read.data !== text(low)) unread.push(`${v}-${level} ${mode}`);
                }
            }
        }
        return { made, unread };
    }""")
    test("QR sizes 1 to 20 were made, at 4 levels and in 2 modes", sizes["made"] == list(range(1, 21)) * 8, f"{sizes['made'][:25]}")
    test("a reader gets every one of them right", sizes["unread"] == [], f"{sizes['unread']}")
    # Readers correct small mistakes, so the fixed modules are checked one by one. The format
    # information (level and mask) is there twice, beside the always dark module (n-8, 8).
    fixed = page.evaluate("""() => ['EC_L', 'EC_M', 'EC_Q', 'EC_H'].flatMap(level => [5, 60, 150, 300, 500].map(length => {
        const m = QRGenerator.generateQR('DUSTPAN'.repeat(99).slice(0, length), QRGenerator[level]), n = m.length;
        const down = k => Array.from({ length: k }, (_, i) => i);
        const first = [0, 1, 2, 3, 4, 5, 7, 8].map(c => m[8][c]).concat([7, 5, 4, 3, 2, 1, 0].map(r => m[r][8]));
        const second = down(7).map(i => m[n - 1 - i][8]).concat(down(8).map(i => m[8][n - 8 + i]));
        return [n, m[n - 8][8], String(first) === String(second)];
    }))""")
    test("QR: the dark module is dark and both copies of the format information agree",
         len({n for n, _, _ in fixed}) > 8 and all(dark and same for _, dark, same in fixed), f"{fixed}")
    kept = page.evaluate("""() => ['aB3xYz', 'abc', 'ABC'].map(text => {
        const canvas = document.createElement('canvas');
        window._fn.renderQrToCanvas(QRGenerator.generateQR(text, QRGenerator.EC_L), canvas, 200);
        return window.__vendor.jsQR(canvas.getContext('2d').getImageData(0, 0, 200, 200).data, 200, 200)?.data;
    })""")
    test("QR: the text is never changed (a private key in capitals is another text)", kept == ["aB3xYz", "abc", "ABC"], f"{kept}")

    section("27. hidePsbtResult")
    # ========================================================

    # First make the result visible by creating a PSBT
    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 90000);
    }}""")
    page.fill("#feeRate", "1")
    page.locator("#feeRate").dispatch_event("input")
    _all_dialogs.clear()
    page.click("#createPsbt")
    psbt_shown(page)
    # Result should be visible
    vis_before = page.evaluate("() => document.getElementById('psbtResult').style.display")

    page.evaluate("() => window._fn.hidePsbtResult()")
    vis_after = page.evaluate("() => document.getElementById('psbtResult').style.display")
    test("hidePsbtResult: hides result", vis_after == "none",
         f"before={vis_before}, after={vis_after}")

    qr_btn = page.text_content("#showQrPsbt")
    test("hidePsbtResult: resets QR button text",
         "Show QR code" in qr_btn,
         f"got '{qr_btn}'")

    # ========================================================
    section("27b. PSBT QR code: BBQr or UR")
    # ========================================================
    # A page of its own: resetAll() and a network change would disturb later sections.
    qr = page.context.new_page()
    qr.add_init_script("""window.__TEST_MODE__ = true;
        window._live = new Set();  // the intervals that are running
        const set = window.setInterval.bind(window), clear = window.clearInterval.bind(window);
        window.setInterval = (...a) => { const id = set(...a); window._live.add(id); return id; };
        window.clearInterval = id => { window._live.delete(id); clear(id); };""")
    qr.route("**/blocks/tip/height", lambda route, req: route.fulfill(status=200, content_type="text/plain", body="900000"))
    qr.route("**/api/tx/*/hex", lambda route, req: route.fulfill(status=404, body="Transaction not found"))
    qr.route("**/v1/fees/recommended", lambda route, req: route.fulfill(
        status=200, content_type="application/json",
        body='{"fastestFee":3,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}'))
    on_dialog(qr, lambda d: d.accept())
    qr_errors = []  # errors that no code of the page caught
    qr.on("pageerror", lambda exc: qr_errors.append(str(exc)))
    qr.goto(base_url)
    qr.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)

    def qr_psbt(coins, amount=90000):
        qr.select_option("#network", "mainnet")
        qr.evaluate(f"""n => {{
            document.getElementById('utxoContainer').innerHTML = '';
            document.getElementById('outputContainer').innerHTML = '';
            // Scripts that do not compress, so that BBQr needs several parts too
            const script = i => '0014' + window._Buffer.from(window._bitcoin.crypto.sha256(window._Buffer.from('coin ' + i))).toString('hex').slice(0, 40);
            for (let i = 0; i < n; i++) window._fn.addInput(null, "{FAKE_TXID}", i, 100000, script(i));
            window._fn.addOutput(null, "{MAINNET_P2WPKH}", {amount});
        }}""", coins)
        qr.fill("#feeRate", "1")
        qr.click("#createPsbt")
        psbt_shown(qr)

    def qr_timers():
        return qr.evaluate("() => window._live.size")

    def qr_rethrown():
        """The uncaught errors since qr_errors was cleared; waits up to 5 s for the first."""
        for _ in range(50):
            if qr_errors:
                break
            qr.wait_for_timeout(100)
        return list(qr_errors)

    def qr_state():
        return qr.evaluate("""() => ({
            shown: document.getElementById('qrDisplay').style.display !== 'none',
            pressed: [...document.querySelectorAll('.qr-format')].filter(b => b.getAttribute('aria-pressed') === 'true')
                .map(b => b.dataset.format).join(),
            width: document.getElementById('psbtQrCanvas').width,
            info: document.getElementById('qrPartInfo').textContent })""")

    # Reads the canvas as a camera would, until `until` UR parts have completed
    # (BBQr: only the first frame, or all of them with `whole`)
    read_qr = """async whole => {
        const canvas = document.getElementById('psbtQrCanvas'), decoder = window.URDecoder.create(), seen = [];
        const end = Date.now() + 30000;
        while (Date.now() < end) {
            const image = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
            const code = window.__vendor.jsQR(image.data, image.width, image.height);
            if (code && code.data !== seen.at(-1)) {
                seen.push(code.data);
                if (code.data.startsWith('B$')) {
                    if (!whole) return { first: code.data };
                    const parts = [...new Set(seen)];
                    if (parts.length < parseInt(code.data.slice(4, 6), 36)) continue;
                    return { first: seen[0], texts: parts.join(' '),
                        bytes: window._Buffer.from(window.__vendor.joinQRs(parts).raw).toString('hex') };
                }
                const r = decoder.receive(code.data);
                if (r.state === 'complete') return { first: seen[0], frames: seen.length, texts: seen.join(' '),
                    bytes: window._Buffer.from(r.bytes).toString('hex'),
                    psbt: window._Buffer.from(window._fn.lastPsbt.toBuffer()).toString('hex') };
            }
            await new Promise(done => setTimeout(done, 40));
        }
        return { first: seen[0] || null, frames: seen.length };
    }"""

    def qr_layout():
        return qr.evaluate("""() => ['#qrDisplay', '.qr-format[data-format="bbqr"]', '.qr-format[data-format="ur"]',
            '.qr-box', '#qrPartInfo'].map(s => { const r = document.querySelector(s).getBoundingClientRect();
            return [r.x, r.y + scrollY, r.width, r.height].map(Math.round).join(); })""")

    qr.set_viewport_size({"width": 360, "height": 800})
    for coins, kind in ((1, "one part"), (40, "many parts")):
        qr.evaluate("() => window._fn.resetAll()")  # back to the default
        qr_psbt(coins)
        qr.click("#showQrPsbt")
        first = qr.evaluate(read_qr)["first"]
        test(f"PSBT QR ({kind}): BBQr is the default", qr_state()["pressed"] == "bbqr" and (first or "").startswith("B$"),
             f"{qr_state()} {str(first)[:30]}")
        before = qr_layout()
        qr.click('.qr-format[data-format="ur"]')
        got = qr.evaluate(read_qr)
        test(f"PSBT QR ({kind}): UR frames", (got["first"] or "").startswith("UR:CRYPTO-PSBT/") and qr_state()["pressed"] == "ur",
             f"{str(got['first'])[:40]}")
        test(f"PSBT QR ({kind}): the UR code read from the canvas is the PSBT", got.get("bytes") is not None
             and got.get("bytes") == got.get("psbt"), f"{got.get('frames')} frames")
        test(f"PSBT QR ({kind}): switching moves nothing", qr_layout() == before, f"{before} -> {qr_layout()}")
        for fmt in ("bbqr", "ur", "bbqr", "ur"):
            qr.click(f'.qr-format[data-format="{fmt}"]')
        expected = 0 if coins == 1 else 1
        test(f"PSBT QR ({kind}): {expected} timer after switching several times", qr_timers() == expected, f"{qr_timers()}")
        info = qr_state()["info"]
        qr.click('.qr-format[data-format="bbqr"]')
        test(f"PSBT QR ({kind}): {expected} timer back in BBQr", qr_timers() == expected, f"{qr_timers()}")
        qr.click('.qr-format[data-format="ur"]')
        test(f"PSBT QR ({kind}): UR info line", info == "" if coins == 1 else re.fullmatch(
            r"UR code, \d+ parts\. Keep scanning until the device has them all\.", info) is not None, info)
        qr.click("#showQrPsbt")
        test(f"PSBT QR ({kind}): hiding stops the timer", qr_timers() == 0 and not qr_state()["shown"], f"{qr_timers()}")
        test(f"PSBT QR ({kind}): hiding blanks the code", qr_state()["width"] == 0, f"{qr_state()}")

    # Create again, with nothing edited, hides the open code itself
    qr.click("#showQrPsbt")
    drawn = qr_state()["width"], qr_timers()
    qr.click("#createPsbt")
    qr.wait_for_function("() => document.getElementById('qrDisplay').style.display === 'none'")
    test("PSBT QR: a new Create stops the timer and blanks the code", drawn == (350, 1) and qr_timers() == 0
         and qr_state()["width"] == 0 and "Show QR code" in qr.text_content("#showQrPsbt"), f"{drawn} {qr_timers()} {qr_state()}")

    # A form edit hides and blanks; the next PSBT keeps the choice
    qr.click("#showQrPsbt")
    qr.fill("#feeRate", "2")
    test("PSBT QR: a form edit stops the timer and blanks the code",
         qr_timers() == 0 and not qr_state()["shown"] and qr_state()["width"] == 0, f"{qr_timers()} {qr_state()}")
    earlier = qr.evaluate("() => window._Buffer.from(window._fn.lastPsbt.toBuffer()).toString('hex')")
    qr_psbt(40, 80000)
    qr.click("#showQrPsbt")
    got = qr.evaluate(read_qr)
    test("PSBT QR: the next PSBT is another one", got.get("psbt") not in (None, earlier))
    test("PSBT QR: UR is kept for the next PSBT", got.get("bytes") is not None and got.get("bytes") == got.get("psbt")
         and qr_state()["pressed"] == "ur")

    # Too large for UR: only the length is looked at, so a stand-in of 2 MB + 1 byte will do
    before = qr_layout()
    qr.click('.qr-format[data-format="bbqr"]')
    qr.evaluate("""() => { const p = window._fn.lastPsbt; p._real = p.toBuffer;
        p.toBuffer = () => window._Buffer.alloc(2 * 1024 * 1024 + 1); }""")
    qr.click('.qr-format[data-format="ur"]')
    said = qr.text_content("#qrTooLarge")
    test("PSBT QR: too large for UR says so", said == "Too large for a UR code. Use \"Download for signing (PSBT)\"."
         and qr.is_visible("#qrTooLarge") and not qr.is_visible("#psbtQrCanvas") and qr_timers() == 0, f"{said!r}")
    test("PSBT QR: too large moves nothing", qr_layout() == before, f"{before} -> {qr_layout()}")
    qr.evaluate("() => { const p = window._fn.lastPsbt; p.toBuffer = p._real; }")
    qr.click('.qr-format[data-format="bbqr"]')
    test("PSBT QR: BBQr works again after too large", (qr.evaluate(read_qr)["first"] or "").startswith("B$")
         and qr.is_visible("#psbtQrCanvas") and qr.text_content("#qrTooLarge") == "" and qr_timers() == 1)

    # Too large for BBQr: more than 1,295 parts, of bytes that do not compress. UR still takes it.
    noise = """window._noise = n => { const b = window._Buffer.alloc(n);
        for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, i + 65536)); return b; };"""
    qr.evaluate("() => { " + noise + """ const big = window._noise(1200000), p = window._fn.lastPsbt;
        p._real = p.toBuffer; p.toBuffer = () => big; }""")
    before = qr_layout()
    qr.click('.qr-format[data-format="ur"]')
    drawn = qr_state()["width"], qr_timers(), qr.text_content("#qrTooLarge")
    qr.click('.qr-format[data-format="bbqr"]')
    said = qr.text_content("#qrTooLarge")
    test("PSBT QR: too large for BBQr says so and leaves no older code", drawn == (350, 1, "")
         and said == "Too large for BBQr. Use \"Download for signing (PSBT)\"." and qr.is_visible("#qrTooLarge")
         and qr_state()["width"] == 0 and qr_state()["info"] == "" and qr_timers() == 0, f"{drawn} {said!r} {qr_state()} {qr_timers()}")
    test("PSBT QR: too large for BBQr moves nothing", qr_layout() == before, f"{before} -> {qr_layout()}")

    # Any other error, in either format: no older code, no empty box
    for fmt, other in (("ur", "bbqr"), ("bbqr", "ur")):
        qr.evaluate("() => { const p = window._fn.lastPsbt; p.toBuffer = p._real; }")
        for each in (other, fmt):  # a click on the pressed one draws nothing
            qr.click(f'.qr-format[data-format="{each}"]')
        drawn = qr_state()["width"], qr_timers()
        qr.evaluate("() => { window._fn.lastPsbt.toBuffer = () => { throw new Error('unexpected, by the test'); }; }")
        qr_errors.clear()
        qr.click(f'.qr-format[data-format="{other}"]')
        said = qr.text_content("#qrTooLarge")
        test(f"PSBT QR: an unexpected error in {other} leaves no older code", drawn == (350, 1) and qr_state()["width"] == 0
             and qr_timers() == 0 and said == "The QR code could not be made. Use \"Download for signing (PSBT)\".", f"{drawn} {said!r} {qr_state()}")
        thrown = qr_rethrown()
        test(f"PSBT QR: an unexpected error in {other} is rethrown", thrown == ["unexpected, by the test"], f"{thrown}")
    qr.evaluate("() => { const p = window._fn.lastPsbt; p.toBuffer = p._real; }")

    # One coin with its key and one of a hardware wallet: the code is the file, without signature or key
    qr.evaluate("() => window._fn.resetAll()")
    key = qr.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork(), B = window._Buffer;
        const coin = () => {{ const kp = window._ECPair.makeRandom({{ network: net }});
            const pay = window._bitcoin.payments.p2wpkh({{ pubkey: B.from(kp.publicKey), network: net }});
            return {{ kp, script: B.from(pay.output).toString('hex'), address: pay.address }}; }};
        const own = coin(), hw = coin();
        document.getElementById('utxoContainer').innerHTML = '';
        document.getElementById('outputContainer').innerHTML = '';
        window._fn.addFetchedInput('a1'.repeat(32), 0, 100000, own.script, own.address, null, own.kp.toWIF());
        window._fn.addFetchedInput('a2'.repeat(32), 1, 100000, hw.script, hw.address,
            {{ xpub: '', path: "m/84'/0'/0'/0/0", pubkey: B.from(hw.kp.publicKey).toString('hex') }});
        document.querySelector('#utxoContainer .hw-xfp').value = '34c2083e';
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 190000);
        window._fn.updateStepLayout();
        return {{ wif: own.kp.toWIF(), raw: B.from(own.kp.privateKey).toString('hex') }}; }}""")
    qr.fill("#feeRate", "1")
    qr.click("#createPsbt")
    psbt_shown(qr)
    with qr.expect_download() as download_info:
        qr.click("#downloadPsbt")
    with open(download_info.value.path(), "rb") as f:
        saved = f.read().hex()
    made = qr.evaluate("() => window._Buffer.from(window._fn.lastPsbt.toBuffer()).toString('hex')")
    qr.click("#showQrPsbt")
    for fmt in ("bbqr", "ur"):
        qr.click(f'.qr-format[data-format="{fmt}"]')
        got = qr.evaluate(read_qr, True)
        shown = got.get("bytes") or ""
        test(f"PSBT QR ({fmt}), key and hardware coin: the code is the downloaded PSBT", shown != "" and shown == saved == made
             and qr_state()["pressed"] == fmt, f"{len(shown)} {len(saved)} {len(made)}")
        fields = qr.evaluate("""hex => hex ? window._bitcoin.Psbt.fromHex(hex).data.inputs.map(i => Object.keys(i).filter(
            k => /sig|^final/i.test(k)).join()) : null""", shown)
        test(f"PSBT QR ({fmt}), key and hardware coin: no signature", fields == ["", ""], f"{fields}")
        # Never print the key, not even in a failure
        test(f"PSBT QR ({fmt}), key and hardware coin: no private key", shown != "" and key["raw"] not in shown
             and key["wif"].encode().hex() not in shown and key["wif"].upper() not in got["texts"].upper())

    # The hardware row gets its key too, so the next Create signs here: the PSBT's open code must go.
    # Typing the key already hides it, because the form changed. Create must not rely on that, so
    # the second round sets the key without an input event. Many outputs: UR then needs a timer.
    for typed in (True, False):
        qr.evaluate("() => window._fn.resetAll()")
        qr.evaluate(f"""() => {{
            const net = window._fn.getSelectedNetwork(), B = window._Buffer;
            const coin = () => {{ const kp = window._ECPair.makeRandom({{ network: net }});
                const pay = window._bitcoin.payments.p2wpkh({{ pubkey: B.from(kp.publicKey), network: net }});
                return {{ kp, script: B.from(pay.output).toString('hex'), address: pay.address }}; }};
            const own = coin(), hw = window._hwCoin = coin();
            document.getElementById('utxoContainer').innerHTML = '';
            document.getElementById('outputContainer').innerHTML = '';
            window._fn.addFetchedInput('a1'.repeat(32), 0, 100000, own.script, own.address, null, own.kp.toWIF());
            window._fn.addFetchedInput('a2'.repeat(32), 1, 100000, hw.script, hw.address,
                {{ xpub: '', path: "m/84'/0'/0'/0/0", pubkey: B.from(hw.kp.publicKey).toString('hex') }});
            document.querySelector('#utxoContainer .hw-xfp').value = '34c2083e';
            for (let i = 0; i < 40; i++) window._fn.addOutput(null, "{MAINNET_P2WPKH}", 4900);
            window._fn.updateStepLayout(); }}""")
        qr.fill("#feeRate", "1")
        qr.click("#createPsbt")
        psbt_shown(qr)
        qr.click("#showQrPsbt")
        qr.click('.qr-format[data-format="ur"]')
        code = """() => ({ shown: document.getElementById('qrDisplay').style.display !== 'none', timer: !!window._qrInterval,
            live: window._live.size, width: document.getElementById('psbtQrCanvas').width })"""
        on, off = {"shown": True, "timer": True, "live": 1, "width": 350}, {"shown": False, "timer": False, "live": 0, "width": 0}
        drawn = qr.evaluate(code)
        if typed:
            row = qr.locator("#utxoContainer [data-utxo]").nth(1)
            row.locator(".wif-toggle").click()
            row.locator(".wif-key").fill(qr.evaluate("() => window._hwCoin.kp.toWIF()"))
            after = qr.evaluate(code)
            test("PSBT QR: typing the other coin's key stops the timer and blanks the code", drawn == on and after == off,
                 f"{drawn} {after}")
        else:
            qr.evaluate("""() => { window._fn.setRowWif(document.querySelectorAll('#utxoContainer [data-utxo]')[1],
                window._hwCoin.kp.toWIF()); window._fn.updateStepLayout(); }""")
            after = qr.evaluate(code)
            test("PSBT QR: the code is still open before the Create that signs here", drawn == on and after == on, f"{drawn} {after}")
        qr.click("#createPsbt")
        try:
            qr.wait_for_selector("#cardBroadcast", state="visible", timeout=10000)
        except Exception:
            pass  # the check below reports it
        signed = qr.is_visible("#cardBroadcast") and bool(qr.evaluate("() => window._fn.finalTxHex"))
        after = qr.evaluate(code)
        test(f"PSBT QR: no timer and no code after a Create that signs here ({'key typed' if typed else 'code still open'})",
             signed and after == off and "Show QR code" in qr.text_content("#showQrPsbt"), f"{signed} {after}")

    # The final transaction's code (offline page): the same limit
    qr.evaluate("() => window._fn.resetAll()")
    qr.evaluate("""() => { window._fn.finalTxHex = window._noise(5000).toString('hex'); window._fn.showCard('cardBroadcast');
        document.getElementById('broadcastSection').style.display = '';
        document.getElementById('showFinalTxQr').style.display = ''; }""")
    final_state = """() => ({ shown: document.getElementById('finalTxQrDisplay').style.display !== 'none',
        width: document.getElementById('finalTxQrCanvas').width, info: document.getElementById('finalTxQrPartInfo').textContent,
        button: document.getElementById('showFinalTxQr').textContent, timers: window._live.size })"""
    qr.click("#showFinalTxQr")
    drawn = qr.evaluate(final_state)
    qr.click("#showFinalTxQr")
    hidden = qr.evaluate(final_state)
    test("final transaction QR: hiding stops the timer and blanks the code", drawn["shown"] and drawn["width"] == 350
         and drawn["timers"] == 1 and not hidden["shown"] and hidden["width"] == 0 and hidden["timers"] == 0, f"{drawn} {hidden}")
    qr.evaluate("() => { window._fn.finalTxHex = window._noise(1200000).toString('hex'); }")
    qr.click("#showFinalTxQr")
    got = qr.evaluate(final_state)
    test("final transaction QR: too large for BBQr says so", got == {"shown": True, "width": 0,
         "info": "Too large for BBQr. Use Download Transaction.", "button": "Hide QR code", "timers": 0}
         and qr.is_visible("#finalTxQrPartInfo"), f"{got}")

    # Any other error
    qr.click("#showFinalTxQr")  # hides
    qr.evaluate("""() => { window._fn.finalTxHex = window._noise(5000).toString('hex');
        QRGenerator._real = QRGenerator.generateQR;
        QRGenerator.generateQR = () => { throw new Error('unexpected, by the test'); }; }""")
    qr_errors.clear()
    qr.click("#showFinalTxQr")
    thrown = qr_rethrown()
    got = qr.evaluate(final_state)
    qr.evaluate("() => { QRGenerator.generateQR = QRGenerator._real; delete QRGenerator._real; }")
    test("final transaction QR: an unexpected error says so", got == {"shown": True, "width": 0,
         "info": "The QR code could not be made. Use Download Transaction.", "button": "Hide QR code", "timers": 0}
         and qr.is_visible("#finalTxQrPartInfo"), f"{got}")
    test("final transaction QR: an unexpected error is rethrown", thrown == ["unexpected, by the test"], f"{thrown}")
    qr.evaluate("() => window._fn.resetAll()")

    qr_psbt(40)
    qr.click("#showQrPsbt")
    qr.click('.qr-format[data-format="ur"]')
    qr.evaluate("() => window._fn.resetAll()")
    test("PSBT QR: reset stops the timer, blanks the code and goes back to BBQr",
         qr_timers() == 0 and not qr_state()["shown"] and qr_state()["width"] == 0 and qr_state()["pressed"] == "bbqr",
         f"{qr_timers()} {qr_state()}")
    qr_psbt(40)
    qr.click("#showQrPsbt")
    qr.select_option("#network", "testnet")
    qr.wait_for_function("() => document.getElementById('qrDisplay').style.display === 'none'")
    test("PSBT QR: a network change stops the timer and blanks the code", qr_timers() == 0 and qr_state()["width"] == 0)
    test("PSBT QR: the final transaction's code has no switch",
         qr.evaluate("() => document.querySelectorAll('#finalTxQrDisplay button').length") == 0
         and qr.evaluate("() => document.querySelectorAll('.qr-format').length") == 2)
    qr.close()

    # ========================================================
    section("28. handleScannedQR format detection")
    # ========================================================

    # Build a test PSBT for QR format tests
    test_psbt = page.evaluate(f"""() => {{
        const net = window._fn.getSelectedNetwork();
        const psbt = new window._bitcoin.Psbt({{ network: net }});
        psbt.addInput({{
            hash: "{FAKE_TXID}",
            index: 0,
            witnessUtxo: {{
                script: window._Buffer.from("{P2WPKH_SCRIPT}", "hex"),
                value: 100000n,
            }},
        }});
        psbt.addOutput({{
            address: "{MAINNET_P2WPKH}",
            value: 90000n,
        }});
        const buf = psbt.toBuffer();
        return {{
            hex: window._Buffer.from(buf).toString("hex"),
            base64: window._Buffer.from(buf).toString("base64"),
        }};
    }}""")

    # Binary PSBT (binaryData with PSBT magic bytes) → adds to accumulator
    accum_before = page.evaluate("() => window._fn.psbtAccumulator.length")
    page.evaluate(f"""() => {{
        const buf = window._Buffer.from("{test_psbt["hex"]}", "hex");
        const binaryData = new Uint8Array(buf);
        window._fn.handleScannedQR("", binaryData);
    }}""")
    accum_after = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("handleScannedQR: binary PSBT added to accumulator",
         accum_after == accum_before + 1,
         f"before={accum_before}, after={accum_after}")

    # Base64 PSBT → adds to accumulator
    page.evaluate(f'() => window._fn.handleScannedQR("{test_psbt["base64"]}")')
    accum_after2 = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("handleScannedQR: base64 PSBT added to accumulator",
         accum_after2 == accum_after + 1,
         f"before={accum_after}, after={accum_after2}")

    # Hex PSBT → adds to accumulator
    page.evaluate(f'() => window._fn.handleScannedQR("{test_psbt["hex"]}")')
    accum_after3 = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("handleScannedQR: hex PSBT added to accumulator",
         accum_after3 == accum_after2 + 1,
         f"before={accum_after2}, after={accum_after3}")

    # Non-PSBT → shows feedback, doesn't add
    page.evaluate('() => window._fn.handleScannedQR("Hello World")')
    accum_after4 = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("handleScannedQR: non-PSBT not added",
         accum_after4 == accum_after3,
         f"before={accum_after3}, after={accum_after4}")

    feedback = page.text_content("#qrScanProgress")
    test("handleScannedQR: non-PSBT feedback",
         "not a psbt" in feedback.lower(),
         f"got {feedback}")

    # Undecodable / truncated hex must be rejected (no blind confirm).
    junk_tx_hex = "02000000" + "0001" + "aa" * 100
    page.evaluate("""() => {
        window._fn.clearIntent();
        window._fn.finalTxHex = null;
        window._fn.showCard("cardBroadcast");
    }""")
    _all_dialogs.clear()
    page.evaluate(f'() => window._fn.handleScannedQR("{junk_tx_hex}")')
    test("handleScannedQR: undecodable hex does not set finalTxHex",
         page.evaluate("() => window._fn.finalTxHex") is None)
    test("handleScannedQR: undecodable hex is rejected",
         "rejected" in (page.text_content("#qrScanProgress") or "").lower()
         or any("decode" in d.lower() or "could not decode" in d.lower() for d in _all_dialogs),
         f"feedback={page.text_content('#qrScanProgress')!r} dialogs={_all_dialogs}")

    # Valid raw tx without session intent → informed confirm of destinations.
    raw_tx_hex = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const other = window._ECPair.makeRandom({ network: net });
        const spk = window._Buffer.from(
          window._bitcoin.payments.p2wpkh({
            pubkey: window._Buffer.from(kp.publicKey), network: net }).output).toString('hex');
        const dest = window._bitcoin.payments.p2wpkh({
          pubkey: window._Buffer.from(other.publicKey), network: net }).address;
        const psbt = window._fn.createPsbtFromInputs(
          [{ txid: 'ab'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }],
          [{ address: dest, value: 90000 }], 0, '');
        window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
        psbt.finalizeAllInputs();
        return psbt.extractTransaction().toHex();
    }""")
    page.evaluate("""() => {
        window._fn.clearIntent();
        window._fn.finalTxHex = null;
        window._fn.showCard("cardBroadcast");
    }""")
    _all_dialogs.clear()
    page.evaluate(f'() => window._fn.handleScannedQR("{raw_tx_hex}")')
    final_tx = page.evaluate("() => window._fn.finalTxHex")
    test("handleScannedQR: raw tx hex sets finalTxHex",
         final_tx == raw_tx_hex.lower(),
         f"got {final_tx[:40] if final_tx else None}...")
    scan_feedback = page.text_content("#qrScanProgress")
    test("handleScannedQR: raw tx feedback",
         "signed transaction scanned" in scan_feedback.lower(),
         f"got {scan_feedback}")
    broadcast_visible = page.evaluate('() => document.getElementById("broadcastSection").style.display !== "none"')
    test("handleScannedQR: raw tx shows broadcast section",
         broadcast_visible,
         f"broadcastSection visible={broadcast_visible}")
    test("handleScannedQR: raw tx without intent prompts confirm",
         any("destination" in d.lower() or "amount" in d.lower() or "verify every address" in d.lower()
             for d in _all_dialogs),
         f"got {_all_dialogs}")

    # Version 1 junk still rejected as undecodable
    raw_tx_v1 = "01000000" + "bb" * 50
    _all_dialogs.clear()
    page.evaluate("() => { window._fn.finalTxHex = null; }")
    page.evaluate(f'() => window._fn.handleScannedQR("{raw_tx_v1}")')
    final_tx_v1 = page.evaluate("() => window._fn.finalTxHex")
    test("handleScannedQR: undecodable version-1 hex rejected",
         final_tx_v1 is None,
         f"got {final_tx_v1[:20] if final_tx_v1 else None}")

    # ========================================================
    section("28b. UR codes: SeedSigner, Passport")
    # ========================================================
    # The valid codes were made by SeedSigner's encoder or stand in the specification
    # (tests/fixtures/make_ur_vectors.py); only the malformed ones are made here.
    ur = ur_vectors()
    spec, ten, hundred, other = ur["spec"], ur["ten"], ur["hundred"], ur["other"]
    page.evaluate("""() => {
        const U = window.URDecoder, hex = b => window._Buffer.from(b).toString('hex');
        window._ur = {
            hex, sorted: a => a.slice().sort((x, y) => x - y),
            rng: text => U.xoshiro256(new TextEncoder().encode(text)),
            // Each list of frames goes to a decoder of its own
            run: lists => lists.map(frames => {
                const decoder = U.create(), results = [];
                for (const frame of frames) {
                    const r = decoder.receive(frame);
                    results.push(r.bytes ? { ...r, bytes: hex(r.bytes) } : r);
                    if (r.state === 'complete') break;
                }
                return { used: results.length, last: results.at(-1), results };
            }),
        };
    }""")

    def ur_run(*lists):
        return page.evaluate("lists => window._ur.run(lists)", list(lists))

    got = page.evaluate("""spec => {
        const U = window.URDecoder, { rng, sorted, hex } = window._ur;
        const times = (n, f) => Array.from({ length: n }, (_, i) => f(i));
        const next = rng('Wolf'), ints = rng('Wolf'), samples = rng('Wolf'), shuffles = rng('Wolf');
        const sampler = U.aliasSampler([1, 2, 4, 8]);
        return {
            wolf_next_mod_100: times(100, () => Number(next.next() % 100n)),
            wolf_int_1_10: times(100, () => ints.nextInt(1, 10)),
            wolf_sampler_1_2_4_8: times(500, () => sampler(samples)),
            wolf_shuffles_1_10: times(10, () => U.shuffledStart(times(10, i => i + 1), 10, shuffles)),
            wolf_degrees_11: times(200, i => U.chooseDegree(11, rng('Wolf-' + (i + 1)))),
            fragments_11: times(30, i => sorted(U.chooseFragments(i + 1, 11, spec.fragments_11_checksum))),
            bytewords_hex: hex(U.decodeBytewords(spec.bytewords)),
        };
    }""", spec)
    for key, value in got.items():
        test(f"UR specification: {key}", value == spec[key], f"{str(value)[:120]}")
    single, multi = ur_run([spec["single_ur"]], spec["multi_ur"])
    test("UR specification: the single-part code", single["last"].get("bytes") == spec["single_hex"], f"{single['last']}")
    test("UR specification: the code in 9 parts", multi["last"].get("bytes") == spec["multi_hex"] and multi["used"] == 9)

    for checksum, expected in ur["choices"].items():
        got = page.evaluate("""checksum => Array.from({ length: 120 }, (_, l) => window._ur.hex(window._bitcoin.crypto.sha256(
            window._Buffer.from(Array.from({ length: 400 }, (_, s) =>
                window._ur.sorted(window.URDecoder.chooseFragments(s + 1, l + 1, checksum)).join()).join(';')))).slice(0, 16))""",
                            int(checksum))
        wrong = [i + 1 for i in range(120) if got[i] != expected[i]]
        test(f"UR: same fragments as SeedSigner, parts 1-400 of 1-120 (checksum {checksum})", wrong == [], f"seqLen {wrong[:5]}")

    for checksum, expected in ur["large_choices"].items():
        got = page.evaluate("""([checksum, lengths]) => Object.fromEntries(lengths.map(l => [l, window._ur.hex(window._bitcoin.crypto.sha256(
            window._Buffer.from(Array.from({ length: 100 }, (_, i) =>
                window._ur.sorted(window.URDecoder.chooseFragments(l + i + 1, l, checksum)).join()).join(';')))).slice(0, 16)]))""",
                            [int(checksum), [int(n) for n in expected]])
        test(f"UR: same fragments as SeedSigner, 100 mixed parts of 500, 2,000 and 4,000 (checksum {checksum})",
             got == expected and len(got) == 3, f"{got}")

    # --- every way a good code can be filmed ---
    rnd = random.Random(7)
    lossy = [f for f in hundred["frames"] if rnd.random() < 0.5]
    mixed_up = rnd.sample(ten["frames"], len(ten["frames"]))
    repeated = [f for f in ten["frames"] for _ in range(3)]
    runs = ur_run([ur["single"]["frame"]], ten["frames"], [f.upper() for f in ten["frames"]], ur["ten_psbt_type"], ur["ten_bytes_type"],
                  ten["frames"][10:], hundred["frames"], hundred["frames"][100:], lossy, mixed_up, repeated,
                  [f for f in ten["frames"] for f in (f, ten["frames"][0])])
    for (name, whole, most), run in zip((
            ("one part", ur["single"], 1), ("10 parts", ten, 10), ("upper case, as in the QR code", ten, 10), ("type psbt", ten, 10),
            ("type bytes", ten, 10), ("10 parts, only mixed ones seen", ten, 20), ("100 parts", hundred, 100),
            ("100 parts, only mixed ones seen", hundred, 130), ("100 parts, half of the frames lost", hundred, 140),
            ("random order", ten, 25), ("each frame three times", ten, 30), ("the first frame again and again", ten, 20)), runs):
        test(f"UR: {name}", run["last"]["state"] == "complete" and run["last"].get("bytes") == whole["hex"] and run["used"] <= most,
             f"{run['used']} frames, {str(run['last'])[:150]}")
    counts = [(r["useful"], r["recovered"]) for r in runs[7]["results"][:-1]]
    test("UR: progress never goes back, and solved parts are never more than useful ones",
         counts == sorted(counts) and all(r <= u < 100 for u, r in counts), f"{counts[-3:]}")

    # --- damaged and hostile frames, each in the middle of a good scan ---
    frames = ten["frames"]
    whole = bytes.fromhex(ten["hex"])
    message = cbor_head(2, len(whole)) + whole
    crc, size = zlib.crc32(message), len(message)
    step = math.ceil(size / 10)
    piece = message[4 * step:5 * step]
    test("UR: a frame built here equals SeedSigner's (so the bad ones below are bad for one reason)",
         ur_part(5, 10, size, crc, piece) == frames[4])
    head = b"\x85" + b"".join(cbor_head(0, n) for n in (5, 10, size, crc))
    bad = {
        "one letter changed": frames[4][:60] + ("a" if frames[4][60] != "a" else "b") + frames[4][61:],
        "two letters swapped": frames[4][:-2] + frames[4][-1] + frames[4][-2],
        "cut short": frames[4][:-8],
        "odd number of letters": frames[4][:-1],
        "no content": "ur:crypto-psbt/5-10/",
        "no words": "ur:crypto-psbt",
        "spaces": frames[4].replace("/lp", "/ lp"),
        "too many path parts": frames[4] + "/" + frames[4].split("/")[2],
        "part number unlike the content": ur_part(5, 10, size, crc, piece, url="6-10"),
        "part count unlike the content": ur_part(5, 10, size, crc, piece, url="5-11"),
        "part 0": ur_part(0, 10, size, crc, piece),
        "0 parts": ur_part(5, 0, size, crc, piece),
        "part number above 32 bits": ur_part(2 ** 32, 10, size, crc, piece),
        "count does not match the length": ur_part(5, 12, size, crc, piece),
        "length 0": ur_part(5, 10, 0, crc, piece),
        "empty fragment": ur_part(5, 10, size, crc, b""),
        "bytes after the frame": ur_part(5, 10, size, crc, piece, tail=b"\x00"),
        "array of 6": "ur:crypto-psbt/5-10/" + ur_words(b"\x86" + head[1:] + cbor_head(2, len(piece)) + piece + b"\x00"),
        "endless array": "ur:crypto-psbt/5-10/" + ur_words(b"\x9f" + head[1:] + cbor_head(2, len(piece)) + piece + b"\xff"),
        "nested arrays": "ur:crypto-psbt/5-10/" + ur_words(b"\x85" * 1500),
        "endless byte string": "ur:crypto-psbt/5-10/" + ur_words(head + b"\x5f\x41\x00\xff"),
        "byte string longer than the frame": "ur:crypto-psbt/5-10/" + ur_words(head + b"\x5a\xff\xff\xff\xff" + piece),
        "number in a longer form": "ur:crypto-psbt/5-10/" + ur_words(
            b"\x85\x18\x05" + head[2:] + cbor_head(2, len(piece)) + piece),
        "negative number": "ur:crypto-psbt/5-10/" + ur_words(b"\x85\x24" + head[2:] + cbor_head(2, len(piece)) + piece),
        "text for bytes": "ur:crypto-psbt/5-10/" + ur_words(head + cbor_head(3, len(piece)) + piece),
        "10,000 letters": "ur:crypto-psbt/5-10/" + "ae" * 5000,
        "one part that is no byte string": "ur:crypto-psbt/" + ur_words(b"\x81\x00"),
        "one part, tagged": "ur:crypto-psbt/" + ur_words(b"\xd9\x01\x36" + message),
        "one of one, wrong checksum": ur_part(1, 1, size, crc ^ 1, message),
    }
    too_large = {
        "4 billion parts": ur_part(5, 2 ** 32 - 1, 2 ** 32 - 1, crc, b"\x00"),
        "4,001 parts": ur_part(5, 4001, 4001, crc, b"\x00"),
        "4 GB": ur_part(5, 4000, 2 ** 32 - 1, crc, piece),
        "2 MB and 1 byte": ur_part(5, 2100, 2 * 1024 * 1024 + 6, crc, b"\x00" * 999),
    }
    names = [*bad, *too_large]
    runs = ur_run(*[frames[:4] + [f] + frames[4:] for f in (bad | too_large).values()])
    for name, run in zip(names, runs):
        reason = "too-large" if name in too_large else "unreadable"
        test(f"UR refused, progress kept: {name}", run["results"][4] == {"state": "refused", "reason": reason}
             and run["used"] == 11 and run["last"].get("bytes") == ten["hex"], f"{run['used']} {str(run['results'][4])[:120]}")
    odd = page.evaluate("""() => { const d = window.URDecoder.create();
        return [null, undefined, 5, {}, '', 'ur:', 'UR:/', 'ur:' + 'a'.repeat(1e6)].map(x => d.receive(x).state); }""")
    test("UR: anything that is no text of a UR is refused, nothing is thrown", odd == ["refused"] * 8, f"{odd}")

    # A part with a good frame but wrong content is noticed when all are there; then it starts again.
    poisoned = [ur_part(5, 10, size, crc, bytes(len(piece))) if i == 4 else f for i, f in enumerate(frames[:10])]
    run = ur_run(poisoned + frames)[0]
    test("UR: a forged part never gives a PSBT; the scan starts again and succeeds",
         run["results"][9] == {"state": "refused", "reason": "damaged"} and run["used"] == 20
         and run["last"].get("bytes") == ten["hex"], f"{run['used']} {str(run['results'][9])[:100]}")

    run = ur_run(poisoned + poisoned[-1:] + frames)[0]
    test("UR: a good scan also succeeds after the last bad part was seen twice",
         run["results"][9:11] == [{"state": "refused", "reason": "damaged"}] * 2 and run["used"] == 21
         and run["last"].get("bytes") == ten["hex"], f"{run['used']} {str(run['results'][9:11])[:120]}")

    # The checksum is right, but the message is not one byte string
    odd_messages = {"an array": b"\x81" + message, "a tag": b"\xd9\x01\x36" + message, "two byte strings": message + message}
    odd_frames = {name: [ur_part(i + 1, 10, len(m), zlib.crc32(m), m[i * n:(i + 1) * n].ljust(n, b"\x00")) for i in range(10)]
                  for name, m in odd_messages.items() for n in [math.ceil(len(m) / 10)]}
    for name, run in zip(odd_frames, ur_run(*[f + f[-1:] + frames for f in odd_frames.values()])):
        test(f"UR: {name} in 10 parts has its own reason, also when the last part is seen again; then a good scan succeeds",
             run["results"][9:11] == [{"state": "refused", "reason": "other-content"}] * 2 and run["used"] == 21
             and run["last"].get("bytes") == ten["hex"], f"{run['used']} {str(run['results'][9:11])[:120]}")

    # An error that is no refusal must not be told as "holds something else". The copy of the bytes
    # is what can fail (memory), so that copy fails here, once.
    failed = page.evaluate("""([frames, length]) => { const d = window.URDecoder.create(), real = Uint8Array.prototype.slice;
        let thrown = 0, first, last;
        Uint8Array.prototype.slice = function (...a) {
            if (!thrown && this.length === length) { thrown++; throw new RangeError('no memory, by the test'); }
            return real.apply(this, a); };
        try { for (const f of frames) first = d.receive(f); } finally { Uint8Array.prototype.slice = real; }
        for (const f of frames) last = d.receive(f);
        return { thrown, first, last: last.state }; }""", [frames[:10], len(ten["hex"]) // 2])
    test("UR: an unexpected error is not told as other content; then a good scan succeeds", failed == {"thrown": 1,
         "first": {"state": "refused", "reason": "unreadable"}, "last": "complete"}, f"{str(failed)[:200]}")

    # A repeated text that is remembered gives the very same object. What is no part of a PSBT must
    # not be remembered: it can be a seed. (That no other variable keeps it can only be read.)
    kept = page.evaluate("""([part, ...others]) => { const d = window.URDecoder.create(), again = t => d.receive(t) === d.receive(t);
        return [again(part), ...others.map(again)]; }""",
                         [frames[0], f"ur:crypto-seed/{ur_words(b'secret')}", f"ur:crypto-bip39/{ur_words(b'secret')}",
                          "abandon abandon about", bad["cut short"], bad["one part that is no byte string"]])
    test("UR: only the text of a frame that counts is remembered, never a seed", kept == [True] + [False] * 5, f"{kept}")

    # --- another code ---
    near = {"checksum": ur_part(5, 10, size, crc ^ 1, piece), "length": ur_part(5, 10, size - 1, crc, piece),
            "fragment length and count": ur_part(5, 5, size, crc, message[:2 * step]),
            "type": frames[4].replace("crypto-psbt", "psbt"), "whole message": other["frames"][4]}
    runs = ur_run(*[frames[:5] + [f, f, f] + frames[5:] for f in near.values()])
    for name, run in zip(near, runs):
        test(f"UR: one stray frame with another {name} changes nothing", run["used"] == 13 and run["last"].get("bytes") == ten["hex"]
             and all(r["useful"] == 5 for r in run["results"][4:8]), f"{run['used']}")
    switch, back, between = ur_run(
        frames[:9] + other["frames"], frames[:9] + other["frames"][:3] + frames,
        [f for pair in zip(frames[:10], other["frames"][:10]) for f in pair])
    test("UR: another code is taken up at its second frame, from its first one on",
         switch["used"] == 19 and switch["last"].get("bytes") == other["hex"] and switch["results"][10]["useful"] == 2, f"{switch['used']}")
    test("UR: and back again", back["used"] == 22 and back["last"].get("bytes") == ten["hex"], f"{back['used']}")
    test("UR: two codes in turn are never mixed", between["last"].get("bytes") == ten["hex"], f"{str(between['last'])[:100]}")
    lone = page.evaluate("""([frames, single]) => { const d = window.URDecoder.create();
        frames.slice(0, 5).forEach(d.receive);
        return [d.receive(single).state, d.receive(frames[5]).useful]; }""", [frames, spec["single_ur"]])
    test("UR: a complete one-part code leaves the parts of another alone", lone == ["complete", 6], f"{lone}")

    # --- work per frame at the largest size, when nearly all rows are there: 3,400 plain parts, to
    # save time, then mixed ones up to the last but one (with mixed parts only: 28 ms at most) ---
    began = time.time()
    cost = page.evaluate("""frames => { const d = window.URDecoder.create(), times = []; let r, all = true;
        for (const f of frames) {
            const t = performance.now(); r = d.receive(f); times.push(performance.now() - t);
            all = all && r.state === 'progress';
            if (r.useful >= r.total - 1) break;
        }
        const late = times.slice(3400).sort((x, y) => x - y);
        return { all, useful: r.useful, median: late[late.length >> 1], worst: late.at(-1), sum: times.reduce((x, y) => x + y) }; }""",
                         [ur_part(i + 1 if i < 3400 else i + 601, 4000, 4000 * 500, 7, bytes(500)) for i in range(4200)])
    print(f"    (dense frames: {cost}, {time.time() - began:.1f} s in all)")
    test("UR: a mixed frame of 2 MB in 4,000 parts takes under 250 ms", cost["all"] and cost["useful"] >= 3990
         and cost["worst"] < 250, f"{cost}")

    # --- the encoder: its frames must be those of SeedSigner's encoder, letter for letter ---
    page.evaluate("""() => {
        window._ur.encode = (hexText, count, max) => {
            const encoder = window.URDecoder.createEncoder(new Uint8Array(window._Buffer.from(hexText, 'hex')), max);
            return { total: encoder.total, frames: Array.from({ length: count }, () => encoder.next()) };
        };
    }""")

    def ur_encode(data, count, most=None):
        return page.evaluate("([data, count, most]) => window._ur.encode(data, count, most ?? undefined)", [data.hex(), count, most])

    for name, total, count in (("single", 1, 1), ("ten", 10, 60), ("other", 10, 20), ("hundred", 100, 400)):
        vector = ur[name]
        expected = [f.upper() for f in vector.get("frames", [vector.get("frame")])]
        made = ur_encode(bytes.fromhex(vector["hex"]), count, vector["max_fragment"])
        test(f"UR encoder: the same {count} frames as SeedSigner ({name})",
             len(expected) == count and made == {"total": total, "frames": expected},
             f"{made['total']} {next((i for i, (a, b) in enumerate(zip(made['frames'], expected)) if a != b), None)}")

    def ur_message(length):
        """message("encoded", length) of make_ur_vectors.py"""
        data = b"".join(hashlib.sha256(f"encoded{i}".encode()).digest() for i in range(length // 32 + 1))
        return (bytes.fromhex("70736274ff") + data)[:length]

    # The page chooses the fragment length itself here; SeedSigner was told the expected one
    test("UR encoder: the vectors cover one part, more than 100 parts and the largest PSBT",
         {1, 100, 101, 4195} <= {v["total"] for v in ur["encoded"]} and max(v["length"] for v in ur["encoded"]) == 2 * 1024 * 1024)
    for vector in ur["encoded"]:
        made = ur_encode(ur_message(vector["length"]), vector["frames"])
        digest = hashlib.sha256("\n".join(made["frames"]).lower().encode()).hexdigest()
        test(f"UR encoder: {vector['length']:,} bytes give SeedSigner's {vector['total']:,} parts and mixed ones",
             made["total"] == vector["total"] and digest == vector["sha256"]
             and all(f == f.upper() for f in made["frames"]), f"{made['total']} {digest[:16]}")

    # Plain frames built here from the standard, at the borders of each length form
    borders = (1, 23, 24, 197, 198, 199, 200, 201, 255, 256, 20100, 65535, 65536)
    for length in borders:
        data = ur_message(length)
        wrapped = cbor_head(2, length) + data
        most = min(500, max(200, math.ceil(len(wrapped) / 100)))
        total = math.ceil(len(wrapped) / most)
        n = math.ceil(len(wrapped) / total)
        expected = [f"ur:crypto-psbt/{ur_words(wrapped)}"] if total == 1 else [
            ur_part(i + 1, total, len(wrapped), zlib.crc32(wrapped), wrapped[i * n:(i + 1) * n].ljust(n, b"\x00")) for i in range(total)]
        made = ur_encode(data, 3 * total + 30)
        frames_ = made["frames"]
        whole_run, mixed_run, lossy_run = ur_run(frames_, frames_[total:] if total > 1 else frames_,
                                                 rnd.sample(frames_, len(frames_))[len(frames_) // 4:])
        test(f"UR encoder: {length:,} bytes in {total} parts: plain frames as the standard says, and any mix gives the PSBT back",
             made["total"] == total and frames_[:total] == [f.upper() for f in expected] and whole_run["used"] == total
             and all(r["last"].get("bytes") == data.hex() for r in (whole_run, mixed_run, lossy_run)),
             f"{made['total']} {[r['used'] for r in (whole_run, mixed_run, lossy_run)]}")
    test("UR encoder: one part is the same frame again and again", len(set(ur_encode(b"psbt", 5)["frames"])) == 1)

    # QR codes: the longest frame there can be has the highest part number and the most parts
    fits = page.evaluate("""() => {
        const U = window.URDecoder;
        const level = text => { try { return QRGenerator.generateQR(text, QRGenerator.EC_L).length; } catch (e) { return 0; } };
        const sizes = [1, 198, 199, 5000, 25000, 49998, 70000, U.MAX_BYTES].map(n => {
            const { total, frame } = U.createFrames(new Uint8Array(n).fill(255));
            const texts = [1, total, total + 1, 0xffffffff].map(frame);
            return { n, longest: Math.max(...texts.map(t => t.length)), qr: texts.map(level), clean: texts.every(t => /^[A-Z0-9:/-]+$/.test(t)) };
        });
        return { level: QRGenerator.EC_L, full: level('A'.repeat(1249)), over: level('A'.repeat(1250)), sizes };
    }""")
    test("UR encoder: setup: a QR code of level L holds 1,249 characters and no more", fits["full"] == 97 and fits["over"] == 0, f"{fits}")
    test("UR encoder: every frame fits a QR code, also the last part number of the largest PSBT",
         all(0 < q <= 97 for s in fits["sizes"] for q in s["qr"]) and all(s["clean"] for s in fits["sizes"])
         and 1000 < max(s["longest"] for s in fits["sizes"]) <= 1249, f"{fits['sizes']}")
    longest = page.evaluate("() => window.URDecoder.createFrames(new Uint8Array(window.URDecoder.MAX_BYTES)).frame(0xffffffff)")
    test("UR encoder: that frame carries the number 4294967295", longest.startswith("UR:CRYPTO-PSBT/4294967295-4195/LP"), longest[:50])
    test("UR encoder: part numbers stay within 32 bits", page.evaluate(
        "() => [1, 0xfffffffe, 0xffffffff].map(window.URDecoder.seqNumAfter)") == [2, 0xffffffff, 1])

    kept = page.evaluate("""data => {
        const bytes = new Uint8Array(window._Buffer.from(data, 'hex')), U = window.URDecoder;
        const before = bytes.slice(), a = U.createEncoder(bytes, 30), b = U.createEncoder(before, 30);
        bytes.fill(0);
        const same = Array.from({ length: 40 }, () => a.next() === b.next());
        return { changed: bytes.every(x => x === 0) && before.some(x => x), same: same.every(Boolean), frozen: Object.isFrozen(a),
            keys: Object.keys(a).join(), other: U.createEncoder(bytes, 30).next() !== U.createEncoder(before, 30).next() };
    }""", ten["hex"])
    test("UR encoder: changing the PSBT afterwards changes no frame",
         kept == {"changed": True, "same": True, "frozen": True, "keys": "total,next", "other": True}, f"{kept}")

    errors = page.evaluate("""() => {
        const U = window.URDecoder, secret = 'SECRET', max = U.MAX_BYTES;
        const cases = [[secret], [[7, 7, 7]], [undefined], [null], [{ length: 3 }], [new ArrayBuffer(3)], [new Uint16Array(3)],
            [new Uint8Array(0)], [new Uint8Array(max + 1).fill(83)], [new Uint8Array(3), 0], [new Uint8Array(3), 1.5], [new Uint8Array(3), secret]];
        return { good: U.createEncoder(new Uint8Array(max)).total, errors: cases.map(args => {
            try { U.createEncoder(...args); return null; } catch (e) { return [e instanceof RangeError, e.message]; } }) };
    }""")
    said = [e and e[1] for e in errors["errors"]]
    test("UR encoder: anything but 1 byte to 2 MB is refused with a RangeError; 2 MB is not", errors["good"] == 4195
         and all(e and e[0] for e in errors["errors"]), f"{errors}")
    test("UR encoder: the errors hold none of the data", set(said) == {
        "The PSBT must be a Uint8Array", "The PSBT is empty", "The PSBT is too large for a UR code",
        "The fragment length must be a whole number above 0"}, f"{said}")

    cost = page.evaluate("""() => {
        const U = window.URDecoder, start = performance.now();
        const encoder = U.createEncoder(new Uint8Array(U.MAX_BYTES).fill(1)), created = performance.now() - start, times = [];
        for (let i = 0; i < encoder.total + 300; i++) { const t = performance.now(); encoder.next(); times.push(performance.now() - t); }
        const mixed = times.slice(encoder.total).sort((x, y) => x - y);
        return { created, count: mixed.length, median: mixed[150], p95: mixed[285], worst: mixed[299] };
    }""")
    print(f"    (encoder at 2 MB, ms: {cost})")
    # The target is 20 ms; the limit leaves room for a busy computer
    test("UR encoder: a mixed frame of 2 MB takes under 20 ms (median)", cost["count"] == 300 and cost["median"] < 20
         and cost["p95"] < 100, f"{cost}")

    # --- on the page ---
    def scan(*texts):
        return page.evaluate("""texts => texts.map(t => { window._fn.handleScannedQR(t, []);
            return [document.getElementById('qrScanProgress').textContent, document.getElementById('qrProgressBar').style.width]; })""",
                             list(texts))

    page.evaluate("() => { window._fn.stopQrScanner(); window._fn.psbtAccumulator.length = 0; document.getElementById('qrProgressBar').style.width = '0%'; }")
    test("UR page: an unreadable code says so", "could not be read" in scan("UR:CRYPTO-PSBT/1-3/AE")[0][0])
    said = scan(*[f.upper() for f in frames[:9]])
    test("UR page: progress in the text and in the bar", said[2] == ["Recovered 3 of 10 parts", "30%"]
         and page.evaluate("() => document.getElementById('qrProgressBarContainer').style.visibility") == "visible", f"{said[2]}")
    test("UR page: a damaged frame leaves the progress on the screen", scan(bad["cut short"])[0] == ["Recovered 9 of 10 parts", "90%"])
    test("UR page: no PSBT before the last part", page.evaluate("() => window._fn.psbtAccumulator.length") == 0)
    test("UR page: complete", scan(frames[9])[0][0] == "UR scan complete!")
    item = page.evaluate("""() => window._fn.psbtAccumulator.map(i => [i.label, i.source, window._ur.hex(i.data)])""")
    test("UR page: the PSBT is in the list", item == [["UR scan (10 parts, PSBT)", "qr", ten["hex"]]], f"{str(item)[:120]}")
    test("UR page: the list shows it", "UR scan (10 parts, PSBT)" in page.text_content("#psbtList"))
    test("UR page: the scanner is closed", page.evaluate("() => document.getElementById('qrScannerArea').style.display") == "none")
    scan(ur["single"]["frame"])
    test("UR page: one part", page.evaluate("() => window._fn.psbtAccumulator.at(-1).label") == "UR scan (1 part, PSBT)")

    account = "UR:CRYPTO-ACCOUNT/1-4/LPADAA"
    test("UR page: an account is named", scan(account)[0][0] == "This QR code is an account, not a signed PSBT. Show the signed transaction on the device.")
    test("UR page: a seed is named, its content is not", scan(f"ur:crypto-seed/{ur_words(b'secret')}")[0][0]
         == "This QR code is a seed, not a signed PSBT. Show the signed transaction on the device.")
    test("UR page: an unknown type is named", scan("ur:constructor/aeae")[0][0]
         == "This QR code is something else, not a signed PSBT. Show the signed transaction on the device.")
    test("UR page: other data of type bytes is no PSBT", scan(*ur["text_bytes_type"])[-1]
         == ["This QR code holds other data, not a PSBT", "0%"])
    said = scan(*ur["text_bytes_type"], ur["text_bytes_type"][-1])
    test("UR page: and it still says so while the last part is filmed again", said[-1]
         == ["This QR code holds other data, not a PSBT. Starting again...", "0%"], f"{said[-2:]}")
    last_part = odd_frames["an array"][-1].upper()
    said = scan(*odd_frames["an array"], last_part, last_part)
    test("UR page: a whole message that is no byte string says so, and the bar goes back; it stays while the last part is filmed",
         said[8] == ["Recovered 9 of 10 parts", "90%"]
         and said[9:] == [["This QR code holds other data, not a PSBT. Starting again...", "0%"]] * 3, f"{said[8:]}")
    said = scan(*poisoned, poisoned[-1])
    test("UR page: parts that do not fit together say so, and the bar goes back",
         said[9:] == [["The scanned parts do not fit together. Starting again...", "0%"]] * 2, f"{said[9:]}")
    test("UR page: too large", scan(too_large["4 GB"])[0][0]
         == "This UR code is too large to scan. Add the signed file instead.")
    test("UR page: none of these reached the list", page.evaluate("() => window._fn.psbtAccumulator.length") == 2)

    scan(*frames[:9])
    page.evaluate("() => window._fn.stopQrScanner()")
    test("UR page: stopping the scanner forgets the parts", scan(frames[9])[0][0] == "Recovered 1 of 10 parts")
    page.evaluate("() => window._fn.resetAll()")
    test("UR page: Reset forgets the parts", scan(frames[8])[0][0] == "Recovered 1 of 10 parts")
    # The camera button starts afresh as well
    page.evaluate("""() => { navigator.mediaDevices.getUserMedia = () => new Promise(() => {}); window._fn.startQrScanner(); }""")
    test("UR page: starting the scanner forgets the parts", scan(frames[7])[0] == ["Recovered 1 of 10 parts", "10%"])
    page.evaluate("() => { delete navigator.mediaDevices.getUserMedia; window._fn.resetAll(); }")

    # On a phone Cancel Scan stays where it is, whatever the scanner says
    before = page.viewport_size
    page.set_viewport_size({"width": 360, "height": 780})
    def cancel_box(texts):
        return page.evaluate("""texts => { window._fn.stopQrScanner(); window._fn.showCard('cardBroadcast');
            document.getElementById('combineSection').style.display = '';
            document.getElementById('qrScannerArea').style.display = '';
            document.getElementById('qrScanProgress').textContent = 'Point camera at QR code...';
            document.getElementById('qrProgressBar').style.width = '0%';
            document.getElementById('qrProgressBarContainer').style.visibility = 'hidden';
            const box = () => { const r = document.getElementById('cancelScanBtn').getBoundingClientRect(),
                area = document.getElementById('qrScannerArea').getBoundingClientRect();
                return [Math.round(r.top - area.top), Math.round(r.height)]; };
            const seen = [box()];
            for (const x of texts) { window._fn.handleScannedQR(x, []); seen.push(box()); }
            return seen; }""", texts)
    boxes = [b for texts in (frames[:3], [account], ["ur:crypto-sskr/aeae"], ["ur:crypto-multi-accounts/aeae"], ["ur:crypto-output/aeae"], ["ur:crypto-hdkey/aeae"], ["ur:constructor/aeae"],
                             ur["text_bytes_type"] + ur["text_bytes_type"][-1:], [too_large["4 GB"]],
                             ["UR:CRYPTO-PSBT/1-3/AE"], poisoned, odd_frames["an array"],
                             ["B$2P0200AAAA"], ["B$2J0200AAAA"], ["B$HP0100AAAA"], ["B$HT0100AAAA"], ["Hello World"]) for b in cancel_box(texts)]
    test("Scanner at 360 px: Cancel Scan is 44 px high and never moves",
         len({tuple(b) for b in boxes}) == 1 and boxes[0][1] >= 44, f"{sorted({tuple(b) for b in boxes})}")
    page.set_viewport_size(before)
    page.evaluate("() => { window._fn.resetAll(); }")

    # A camera that cannot be stopped
    page.evaluate("""async () => {
        const canvas = document.createElement('canvas'); canvas.getContext('2d');
        const stream = canvas.captureStream();
        window._track = stream.getTracks()[0];
        window._track.stop = () => { throw new Error('camera'); };
        navigator.mediaDevices.getUserMedia = async () => stream;
        window._fn.startQrScanner();
        await new Promise(done => setTimeout(done, 100));
    }""")
    scan(*frames[:9])
    page.evaluate("() => window._fn.handleScannedQR('B$ZP0300AAAA', [])")
    threw = page.evaluate("() => { try { window._fn.stopQrScanner(); return ''; } catch (e) { return e.message; } finally { delete window._track.stop; } }")
    # BBQr first: a UR scan that completes would clear its parts
    said = scan("B$ZP0301AAAA")[0][0]
    test("BBQr: the parts are forgotten even if the camera cannot be stopped", said == "Scanned 1 of 3 parts", said)
    test("UR page: the parts are forgotten even if the camera cannot be stopped",
         threw == "camera" and scan(frames[9])[0][0] == "Recovered 1 of 10 parts", f"{threw}")
    page.evaluate("() => { delete navigator.mediaDevices.getUserMedia; window._fn.stopQrScanner(); window._fn.resetAll(); }")

    # --- a sweep signed by SeedSigner ---
    sweep = ur["sweep"]
    sweep_page = page.context.new_page()
    sweep_page.add_init_script("window.__TEST_MODE__ = true;")
    sweep_said = []
    on_dialog(sweep_page, lambda d: (sweep_said.append(d.message), d.accept()))
    sweep_page.route("**/*mempool.space/**", lambda route, req: route.fulfill(status=404, body="not found"))
    sweep_page.goto(base_url)
    sweep_page.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    done = ur_sweep(sweep_page, sweep, start=2)
    test("UR sweep: the page makes the PSBT that SeedSigner signed", done["unsigned"] == sweep["unsigned"], f"{sweep_said}")
    test("UR sweep: scanned from the third frame on", done["items"] == [[f"UR scan ({sweep['parts']} parts, PSBT)", "qr", sweep["signed"]]],
         f"{done['texts'][-2:]}")
    test("UR sweep: combined into a final transaction with two valid signatures",
         done["final"] == {"outs": [sweep["output"]["value"]], "signed": [True, True]}, f"{done['final']} {sweep_said}")
    prev_txs = {r["txid"]: r["prev"] for s in ur["partial"].values() for r in s["rows"]}
    sweep_page.route("**/tx/*/hex", lambda route, req: route.fulfill(status=200, content_type="text/plain", body=prev_txs[req.url.split("/")[-2]],
                                                                     headers={"Access-Control-Allow-Origin": "*"}))
    for kind, sweep in ur["partial"].items():  # SeedSigner takes only one kind of coin in a transaction
        sweep_page.evaluate("() => window._fn.resetAll()")
        sweep_said.clear()
        done = ur_sweep(sweep_page, sweep)
        test(f"UR sweep, {kind}: the page makes the PSBT that SeedSigner signed", done["unsigned"] == sweep["unsigned"], f"{sweep_said}")
        fields = sweep_page.evaluate("s => window._bitcoin.Psbt.fromBase64(s).data.inputs.map(i => Object.keys(i).join())", sweep["signed"])
        test(f"UR sweep, {kind}: control: SeedSigner returned nothing but signatures", fields == ["partialSig"] * 2, f"{fields}")
        test(f"UR sweep, {kind}: that code alone gives a final transaction with two valid signatures",
             done["final"] == {"outs": [sweep["output"]["value"]], "signed": [True, True]}, f"{done['final']} {sweep_said}")
    sweep_page.close()

    # ========================================================
    section("28c. BBQr: the transaction that a Coldcard Q finalized")
    # ========================================================
    # Above 920 bytes a Coldcard Q shows a finalized transaction as BBQr of type T, not as hex.
    said = []
    cc = own_page(page, base_url, said)
    posts = []
    cc.route("**/api/tx", lambda route, req: (posts.append(req.post_data), route.fulfill(
        status=200, content_type="text/plain", body=txid_of(req.post_data))))

    def cc_state():
        return cc.evaluate("""() => ({ hex: window._fn.finalTxHex, list: window._fn.psbtAccumulator.map(i => i.label),
            said: document.getElementById('qrScanProgress').textContent, bar: document.getElementById('qrProgressBar').style.width,
            send: document.getElementById('broadcastSection').style.display !== 'none', off: document.getElementById('broadcastTx').disabled })""")

    def cc_scan(frames):
        """What the page says after each frame; the last one is waited for."""
        out = []
        for frame in frames:
            cc.evaluate("async f => { await window._fn.handleScannedQR(f, []); }", frame)
            out.append(cc_state())
        return out

    def cc_create():
        cc.evaluate("() => { window._fn.stopQrScanner(); window._fn.resetAll(); }")
        cc.select_option("#network", "testnet")
        cc.evaluate("""() => {
            const net = window._fn.getSelectedNetwork(), B = window._Buffer, b = window._bitcoin;
            document.getElementById('utxoContainer').innerHTML = '';
            document.getElementById('outputContainer').innerHTML = '';
            window._keys = Array.from({ length: 7 }, () => window._ECPair.makeRandom({ network: net }));
            window._keys.forEach((k, i) => { const p = b.payments.p2wpkh({ pubkey: k.publicKey, network: net });
                window._fn.addFetchedInput((i + 10).toString(16).repeat(32).padStart(64, '0').slice(-64), i, 50000, B.from(p.output).toString('hex'), p.address); });
            window._fn.addOutput(null, 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 349000);
            document.querySelectorAll('.tip-preset').forEach(x => x.classList.remove('active'));
            document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
            document.getElementById('tipSats').value = '';
        }""")
        cc.fill("#feeRate", "2")
        said.clear()
        cc.click("#createPsbt")
        psbt_shown(cc)
        # The device: signs every coin of the unsigned PSBT and makes the transaction
        made = cc.evaluate("""() => {
            const b = window._bitcoin, B = window._Buffer, unsigned = window._fn.lastPsbt.toBase64(), net = window._fn.getSelectedNetwork();
            const sign = (type, change) => {
                let p = b.Psbt.fromBase64(unsigned, { network: net });
                if (change) { const q = new b.Psbt({ network: net }); q.setLocktime(p.locktime); p.txInputs.forEach((t, i) => q.addInput({ hash: t.hash, index: t.index,
                    sequence: t.sequence, witnessUtxo: p.data.inputs[i].witnessUtxo })); q.addOutput({ script: p.txOutputs[0].script, value: p.txOutputs[0].value - 1n }); p = q; }
                window._keys.forEach((k, i) => { if (type !== 1) p.updateInput(i, { sighashType: type }); p.signInput(i, k, [type]); });
                correct = correct && p.validateSignaturesOfAllInputs((pubkey, hash, sig) => window._ecc.verify(hash, pubkey, sig));
                p.finalizeAllInputs();
                return p.extractTransaction(true);
            };
            let correct = true;
            const good = sign(1), legacy = sign(1);
            legacy.ins[2].script = B.concat(legacy.ins[2].witness.map(item => B.from([item.length, ...item])));
            legacy.ins[2].witness = [];
            return { unsigned, good: good.toHex(), other: sign(1, true).toHex(), weak: sign(0x81).toHex(), legacy: legacy.toHex(), correct };
        }""")
        cc.evaluate("() => window._fn.showCard('cardBroadcast')")
        return made

    device = cc_create()
    good = bytes.fromhex(device["good"])
    test("BBQr T: setup: 7 coins, correctly signed, above the 920 bytes of a plain hex code", device["correct"] and len(good) > 920 and not said, f"{len(good)} {said}")
    for name, why in (("other", "does not match the transaction you created"), ("weak", "SIGHASH_ALL|ANYONECANPAY"), ("legacy", "scriptSig instead of a witness")):
        told = []
        for frames in (bbqr_parts(bytes.fromhex(device[name]), "T", 3), [device[name].upper()]):
            said.clear()
            state = cc_scan(frames)[-1]
            told.append(list(said))
            test(f"BBQr T: {name}: refused, nothing kept ({'BBQr' if len(frames) > 1 else 'plain hex'})", state["hex"] is None and not state["send"]
                 and state["list"] == [] and state["said"] == "Scanned transaction rejected." and len(said) == 1 and why in said[0], f"{state} {said}")
        test(f"BBQr T: {name}: the same message as for the plain hex code", told[0] == told[1], f"{told}")
    said.clear()
    film(cc, bbqr_parts(good, "T", 4))
    cc.click("#scanQrBtn")
    try:
        cc.wait_for_function("() => window._fn.finalTxHex", timeout=20000)
    except Exception:
        pass
    state = cc_state()
    test("BBQr T: filmed with the camera: taken as the final transaction, not listed as a PSBT", state["hex"] == device["good"] and state["list"] == []
         and state["send"] and state["said"] == "Signed transaction scanned!" and not said, f"{state} {said}")
    test("BBQr T: the camera is off", cc.evaluate("() => document.getElementById('qrScannerArea').style.display") == "none")
    cc.click("#broadcastTx")
    cc.wait_for_timeout(300)
    test("BBQr T: the Send button sends that transaction once", posts == [device["good"]] and not said, f"{len(posts)} {said}")

    device = cc_create()
    good = bytes.fromhex(device["good"])
    cc.evaluate("() => { window._off = []; const b = document.getElementById('broadcastTx'); new MutationObserver(() => window._off.push(b.disabled)).observe(b, { attributes: true }); }")
    state = cc_scan(bbqr_parts(good, "T", 1, "H"))[-1]
    test("BBQr T: the Send button waits before it can be pressed", state["hex"] == device["good"] and state["off"], f"{state}")
    test("BBQr T: also without compression (base32)", cc_create() and cc_scan(bbqr_parts(b"\x02\0\0\0junk", "T", 1, "2"))[-1]["said"] == "Scanned transaction rejected."
         and "could not decode" in said[-1], f"{said}")

    # Other content, and two codes at once
    cc.evaluate("() => { window._fn.stopQrScanner(); window._fn.resetAll(); }")
    said.clear()
    psbt = base64.b64decode(device["unsigned"])
    run = cc_scan(bbqr_parts(b"{}" * 300, "J", 2, "H"))
    test("BBQr of another type: said plainly, nothing listed", [r["said"] for r in run] == ["This QR code is not a signed transaction. Show the signed transaction on the device."] * 2
         and run[-1]["list"] == [], f"{run[-1]}")
    run = cc_scan(bbqr_parts(good, "P", 2))
    test("BBQr P without the magic bytes of a PSBT: not listed", run[-1]["list"] == [] and run[-1]["bar"] == "0%"
         and run[-1]["said"] == "This QR code holds other data, not a PSBT.", f"{run[-1]}")
    run = cc_scan(bbqr_parts(psbt, "T", 2))
    test("BBQr T that holds no transaction: not taken", run[-1]["hex"] is None and run[-1]["list"] == []
         and run[-1]["said"] == "This QR code holds other data, not a signed transaction.", f"{run[-1]}")
    tx3, tx4, psbt3 = bbqr_parts(good, "T", 3), bbqr_parts(good, "T", 4), bbqr_parts(psbt, "P", 3)
    run = cc_scan([tx3[0], tx3[1], "B$HJ0100AA", psbt3[2], psbt3[0], psbt3[1]])
    test("BBQr: parts of another type are never mixed, and the new code is read whole", [r["said"] for r in run[3:5]] == ["Scanned 1 of 3 parts", "Scanned 2 of 3 parts"]
         and run[-1]["list"] == ["BBQr scan (3 parts, PSBT)"] and run[-1]["hex"] is None, f"{run[-1]}")
    test("BBQr P: the PSBT is listed byte for byte", cc.evaluate("() => window._Buffer.from(window._fn.psbtAccumulator[0].data).toString('base64')") == device["unsigned"])
    run = cc_scan([tx3[0], tx3[1], tx4[2]])
    test("BBQr: another number of parts starts anew", run[-1]["said"] == "Scanned 1 of 4 parts", f"{run[-1]}")
    changed = bbqr_parts(bytes.fromhex(device["weak"]), "T", 4)
    run = cc_scan([tx4[0], tx4[2], changed[2]])
    test("BBQr: another content for the same part starts anew", run[-1]["said"] == "Scanned 1 of 4 parts", f"{run[-1]}")
    cc.close()

    # ========================================================
    section("28d. A signer returns nothing but its signatures")
    # ========================================================
    # SeedSigner's PSBTParser.trim() keeps only partial_sigs, or the final witness of a Taproot
    # input. Amount and script then come from the page. T.trim() below drops the same fields.
    said, prev_txs = [], {}
    bare = own_page(page, base_url, said)
    bare.route("**/tx/*/hex", lambda route, req: route.fulfill(status=200, content_type="text/plain", body=prev_txs[req.url.split("/")[-2]],
                                                               headers={"Access-Control-Allow-Origin": "*"}))
    bare.select_option("#network", "testnet")
    bare.evaluate(r"""() => {
        const b = window._bitcoin, B = window._Buffer, F = window._fn, network = F.getSelectedNetwork();
        const T = window.T = { signed: 0 };
        const signInput = T.signInput = b.Psbt.prototype.signInput;
        b.Psbt.prototype.signInput = function (...a) { T.signed++; return signInput.apply(this, a); };
        // "!": its WIF is on the page
        T.key = (kind) => {
            const type = kind.replace('!', ''), kp = window._ECPair.makeRandom({ network }), pubkey = B.from(kp.publicKey);
            const pay = type === 'p2tr' ? b.payments.p2tr({ internalPubkey: F.toXOnly(pubkey), network })
                : type === 'p2sh-p2wpkh' ? b.payments.p2sh({ redeem: b.payments.p2wpkh({ pubkey, network }), network }) : b.payments[type]({ pubkey, network });
            const prev = new b.Transaction();
            prev.addInput(window._ecc.privateAdd(kp.privateKey, B.alloc(32)), 0);
            prev.addOutput(pay.output, 100000n);
            return { type, mine: kind !== type, kp, pubkey, address: pay.address, script: B.from(pay.output).toString('hex'), value: 100000, txid: prev.getId(), prev: prev.toHex() };
        };
        T.form = (kinds, shown) => {
            F.resetAll();
            document.getElementById('utxoContainer').innerHTML = '';
            document.getElementById('outputContainer').innerHTML = '';
            document.querySelector('.tip-preset[data-pct="0"]').click();
            T.keys = kinds.map(T.key);
            T.keys.forEach((k, i) => F.addFetchedInput(k.txid, 0, i ? k.value : shown, k.script, k.address,
                k.mine ? null : { pubkey: k.pubkey.toString('hex') }, k.mine ? k.kp.toWIF() : null));
            F.addOutput(null, 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', T.keys.length * 100000 - 10000);
            return T.keys.map(k => [k.txid, k.prev]);
        };
        T.der = (rs) => {
            const ints = [rs.slice(0, 32), rs.slice(32)].map(n => {
                const int = B.from([0, ...n]);
                let at = 0;
                while (int[at] === 0 && !(int[at + 1] & 0x80)) at++;
                return B.concat([B.from([2, 33 - at]), int.slice(at)]);
            });
            return B.concat([B.from([0x30, ints[0].length + ints[1].length]), ...ints, B.from([1])]);
        };
        T.created = () => b.Psbt.fromBase64(T.unsigned, { network });
        // The created PSBT as a signer with the keys of inputs `which` sees it, signed. as: another
        // key; value: another amount; out: another amount sent, so another transaction.
        T.sign = (which, { as, value, out } = {}) => {
            let p = T.created();
            if (out) {
                const q = new b.Psbt({ network });
                q.setLocktime(p.locktime);
                p.txInputs.forEach((t, i) => q.addInput({ hash: t.hash, index: t.index, sequence: t.sequence, ...p.data.inputs[i] }));
                p = q.addOutput({ script: T.created().txOutputs[0].script, value: BigInt(out) });
            }
            for (const i of which) {
                const k = T.keys[i], inp = p.data.inputs[i];
                if (value) inp.witnessUtxo = { ...inp.witnessUtxo, value: BigInt(value) };
                if (as) {  // bitcoinjs refuses to sign with a wrong key: sign what it would sign, by hand
                    const tx = b.Transaction.fromBuffer(p.data.getTransaction()), code = b.payments.p2pkh({ pubkey: k.pubkey }).output;
                    const hash = k.type === 'p2pkh' ? tx.hashForSignature(i, code, 1) : tx.hashForWitnessV0(i, code, 100000n, 1);
                    p.updateInput(i, { partialSig: [{ pubkey: as.pubkey, signature: T.der(as.kp.sign(hash)) }] });
                } else T.signInput.call(p, i, k.type === 'p2tr' ? k.kp.tweak(b.crypto.taggedHash('TapTweak', F.toXOnly(k.pubkey))) : k.kp);
                if (k.type === 'p2tr') p.finalizeInput(i);
            }
            return p;
        };
        T.trim = (signed) => {
            const p = new b.Psbt({ network });
            p.setVersion(signed.version).setLocktime(signed.locktime);
            signed.txInputs.forEach(t => p.addInput({ hash: t.hash, index: t.index, sequence: t.sequence }));
            signed.txOutputs.forEach(o => p.addOutput({ script: o.script, value: o.value }));
            signed.data.inputs.forEach(({ finalScriptWitness, partialSig }, i) => {
                if (finalScriptWitness || partialSig) p.updateInput(i, finalScriptWitness ? { finalScriptWitness } : { partialSig });
            });
            return p;
        };
    }""")

    def bare_create(*kinds, shown=100000):
        """Create through the form; shown: the amount that the page has for the first coin."""
        said.clear()
        prev_txs.update(dict(bare.evaluate("([kinds, shown]) => window.T.form(kinds, shown)", [list(kinds), shown])))
        bare.fill("#feeRate", "20")
        bare.click("#createPsbt")
        psbt_shown(bare)
        made = bare.evaluate("() => { T.unsigned = window._fn.lastPsbt && window._fn.lastPsbt.toBase64(); return !!T.unsigned; }")
        if made:
            said.clear()  # Create can ask about the fee
        return made

    def bare_combine(*files):
        """Chooses these files and presses Combine. Returns (signed by WIF, valid final transaction, messages)."""
        made = bare.evaluate(f"() => {{ window._fn.psbtAccumulator.length = 0; return [{', '.join(files)}].map(p => p.toBase64()); }}")
        bare.evaluate("() => { T.signed = 0; window._fn.setStep(2); window._fn.showCard('cardBroadcast'); }")
        bare.set_input_files("#psbtFiles", [{"name": f"signed-{i}.psbt", "mimeType": "application/octet-stream", "buffer": base64.b64decode(p)}
                                            for i, p in enumerate(made)])
        bare.wait_for_function("n => window._fn.psbtAccumulator.length === n", arg=len(files))
        bare.click("#combinePsbt")
        for _ in range(100):
            if said or bare.evaluate("() => !!window._fn.finalTxHex"):
                break
            bare.wait_for_timeout(50)
        final = bare.evaluate("() => window._fn.finalTxHex && [window._fn.finalTxHex, T.keys.map(k => ({ script: k.script, value: k.value }))]")
        ok = bool(final) and all(bare.evaluate(SIGNATURES_VALID, final) or [False])
        return bare.evaluate("() => T.signed"), ok, final and final[0], list(said)

    def bare_valid(name, ready, files, wifs=0, asked=0):
        signed, ok, _, told = bare_combine(*files)
        test(f"Only signatures: {name}: valid transaction", ready and ok and signed == wifs and len(told) == asked, f"{ready} {ok} {signed} {told}")

    def bare_refused(name, ready, files, *words):
        signed, _, final, told = bare_combine(*files)
        test(f"Only signatures: {name}: refused, no WIF used", ready and final is None and signed == 0 and len(told) == 1
             and all(w in told[0] for w in words + ("Nothing was signed here",)), f"{ready} {signed} {final} {told}")

    nested, ours = "p2sh-p2wpkh", ("p2wpkh!", "p2tr!", "p2pkh!", "p2sh-p2wpkh!")
    for kind in ("p2wpkh", nested, "p2pkh"):
        bare_valid(f"{kind}, alone", bare_create(kind), ["T.trim(T.sign([0]))"])
        bare_valid(f"{kind}, three coins", bare_create(kind, kind, kind), ["T.trim(T.sign([0, 1, 2]))"])
        for wif in ours:
            bare_valid(f"{kind}, and a {wif[:-1]} WIF on the page", bare_create(wif, kind), ["T.trim(T.sign([1]))"], wifs=1)
        mixed = (kind, "p2wpkh", "p2tr", "p2sh-p2wpkh!")
        for name, files in (("another wallet's full file", ["T.trim(T.sign([0, 2]))", "T.sign([1])"]), ("that file first", ["T.sign([1])", "T.trim(T.sign([0, 2]))"])):
            bare_valid(f"{kind} and Taproot, {name}, a WIF", bare_create(*mixed), files, wifs=1)
        bare_valid(f"{kind}, two such files", bare_create(kind, kind), ["T.trim(T.sign([1]))", "T.trim(T.sign([0]))"])

        # A bad signature is found before a WIF signs, also when the unsigned PSBT has the amount
        for what, sign, why in (("by another key", "{ as: T.key('p2wpkh') }", "key"), ("for another transaction", "{ out: 50000 }", "not valid for this transaction")):
            ready = bare_create("p2wpkh!", kind)
            bad = f"T.trim(T.sign([1], {sign}))"
            if "out" in sign:  # the signature of the other transaction, in this one
                bad = f"(() => {{ const p = T.trim(T.created()); p.updateInput(1, {{ partialSig: T.sign([1], {sign}).data.inputs[1].partialSig }}); return p; }})()"
            for name, files in (("", [bad]), (", with the unsigned PSBT", [bad, "T.created()"])):
                bare_refused(f"{kind} signed {what}{name}", ready, files, "Input #2 (", why)
                said.clear()

        # Neither a row nor a cached previous transaction
        ready = bare_create(kind)
        bare.evaluate("() => { T.file = T.trim(T.sign([0])); window._fn.resetAll(); window._fn.rawTxCache.clear(); }")
        bare_refused(f"{kind}, page without the coin", ready, ["T.file"], "Input #1 (", "was signed", "Add the unsigned PSBT")
        said.clear()
        bare_valid(f"{kind}, page without the coin, with the unsigned PSBT", ready, ["T.file", "T.created()"], asked=1)

    # The page has a wrong amount: the signer, who knows better, signed over the real one
    for kind in ("p2wpkh", nested):
        ready = bare_create(kind, "p2wpkh!", shown=100001)
        if kind == nested:  # its previous transaction would give the lie away at Create
            test("Only signatures: nested SegWit with a wrong amount is refused at Create already", not ready and "100,001" in said[0], f"{said}")
            bare_create(kind, "p2wpkh!")
            ready = bare.evaluate("""() => { window._fn.rawTxCache.clear();
                document.querySelector('#utxoContainer [data-utxo]').querySelectorAll('input')[2].value = '100001'; return true; }""")
        bare_result = bare_combine("T.trim(T.sign([0], { value: 100000 }))")
        test(f"Only signatures: {kind} over another amount than the page's: refused, no WIF used", ready and bare_result[0] == 0 and bare_result[2] is None
             and "Input #1 (" in bare_result[3][-1] and "the amount may be wrong" in bare_result[3][-1], f"{bare_result}")

    # What the file has itself stays: it is compared with the page, never replaced
    ready = bare_create("p2wpkh", "p2wpkh!")
    signed, _, final, told = bare_combine("(() => { const p = T.trim(T.sign([0])); p.updateInput(0, { witnessUtxo: { ...T.created().data.inputs[0].witnessUtxo, value: 99999n } }); return p; })()")
    test("Only signatures: an amount in the file that differs from the page's is refused", ready and signed == 0 and final is None and "99,999 sats" in told[0], f"{told}")

    # Multisig: this page cannot check it. With its scripts it is finalized as before, without them refused
    wsh = bare.evaluate("""() => {
        const b = window._bitcoin, F = window._fn, network = F.getSelectedNetwork(), made = {};
        F.resetAll();
        for (const how of ['p2wsh', 'p2sh', 'p2sh-p2wsh']) {
            const keys = [0, 1].map(() => T.key('p2wpkh')), ms = b.payments.p2ms({ m: 2, pubkeys: keys.map(k => k.pubkey), network });
            const inner = how === 'p2sh' ? ms : b.payments.p2wsh({ redeem: ms, network }), pay = how === 'p2wsh' ? inner : b.payments.p2sh({ redeem: inner, network });
            const prev = new b.Transaction();
            prev.addInput(keys[0].pubkey.slice(1), 0);
            prev.addOutput(pay.output, 100000n);
            const p = new b.Psbt({ network }).addInput({ hash: prev.getId(), index: 0, nonWitnessUtxo: prev.toBuffer(),
                ...(how === 'p2sh' ? {} : { witnessScript: ms.output }), ...(how === 'p2wsh' ? {} : { redeemScript: inner.output }) });
            p.addOutput({ script: window._Buffer.from(keys[0].script, 'hex'), value: 90000n });
            keys.forEach(k => T.signInput.call(p, 0, k.kp));
            made[how] = p;
        }
        T.multi = made;
        return Object.keys(made);
    }""")
    for how in wsh:
        said.clear()
        _, _, final, told = bare_combine(f"T.multi['{how}']")
        test(f"Only signatures: control: a complete {how} multisig file is still finalized", bool(final) and len(told) == 1, f"{told}")
        bare.evaluate("() => window._fn.resetAll()")
        said.clear()
        bare_refused(f"{how} multisig without its scripts", True,
                     [f"(() => {{ const p = T.trim(T.multi['{how}']); p.updateInput(0, {{ nonWitnessUtxo: T.multi['{how}'].data.inputs[0].nonWitnessUtxo }}); return p; }})()"],
                     "Input #1 (", "the script behind its address is not known here", "Add the unsigned PSBT")
    # A legacy P2SH signature does not commit to the amount: the page's own word for it is not taken
    for shown, prev, want in ((60000, False, "its amount and address are not known here"), (100000, False, "its amount and address are not known here"),
                              (60000, True, "60,000 sats"), (100000, True, None)):
        bare.evaluate("""([shown, prev]) => { const F = window._fn, p = T.multi.p2sh, inp = p.data.inputs[0];
            const tx = window._bitcoin.Transaction.fromBuffer(inp.nonWitnessUtxo), txid = tx.getId(), script = window._Buffer.from(tx.outs[0].script).toString('hex');
            F.resetAll();
            F.rawTxCache.clear();
            document.getElementById('utxoContainer').innerHTML = '';
            F.addFetchedInput(txid, 0, shown, script, F.decodeAddressFromScript(script, F.getSelectedNetwork()));
            if (prev) F.rawTxCache.set(txid, tx.toHex());
            T.file = T.trim(p);
            T.file.updateInput(0, { redeemScript: inp.redeemScript }); }""", [shown, prev])
        said.clear()
        _, _, final, told = bare_combine("T.file")
        test(f"Only signatures: legacy P2SH multisig, {shown:,} sats on the page, previous transaction {'known' if prev else 'unknown'}: {'refused' if want else 'finalized'}",
             (final is None and len(told) == 1 and want in told[0] and "Input #1 (" in told[0]) if want else (bool(final) and len(told) == 1 and "Fee: 10,000 sats" in told[0]), f"{final} {told}")
    bare.close()

    # ========================================================
    section("29. PSBT Accumulator List")
    # ========================================================

    # Clear accumulator by reloading page
    open_settled(page, base_url)
    _all_dialogs.clear()

    accum_len = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("accumulator: starts empty", accum_len == 0)

    # Add a PSBT
    page.evaluate(f"""() => {{
        const buf = window._Buffer.from("{test_psbt['hex']}", "hex");
        window._fn.addPsbtToList(buf, "Test PSBT 1", "File");
    }}""")
    accum_len = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("addPsbtToList: increases count", accum_len == 1)

    # Check DOM has list item
    list_items = page.evaluate("() => document.querySelectorAll('.psbt-list-item').length")
    test("addPsbtToList: DOM list item created", list_items == 1,
         f"got {list_items}")

    # Add a second
    page.evaluate(f"""() => {{
        const buf = window._Buffer.from("{test_psbt['hex']}", "hex");
        window._fn.addPsbtToList(buf, "Test PSBT 2", "QR");
    }}""")
    accum_len = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("addPsbtToList: second item", accum_len == 2)

    # Remove first
    page.evaluate("() => window._fn.removePsbtFromList(0)")
    accum_len = page.evaluate("() => window._fn.psbtAccumulator.length")
    test("removePsbtFromList: decreases count", accum_len == 1)


    # ========================================================
    section("30. WIF Detection (isWif)")
    # ========================================================

    open_settled(page, base_url)

    # Select testnet for WIF tests (c/9 prefixes)
    page.select_option("#network", "testnet")
    time.sleep(2)

    # Generate a testnet keypair and get WIF
    test_wif = page.evaluate("""() => {
        const kp = window._ECPair.makeRandom({ network: window._fn.getSelectedNetwork() });
        return kp.toWIF();
    }""")

    # Valid testnet WIF → true
    result = page.evaluate(f"() => window._fn.isWif('{test_wif}')")
    test("isWif: valid testnet WIF", result == True, f"WIF={test_wif[:8]}...")

    # xpub → false
    result = page.evaluate("() => window._fn.isWif('tpubD6NzVbkrYhZ4XgiXtGrdW5XDZA5gE4REcKytCFfnQd6pXhbJA85')")
    test("isWif: xpub returns false", result == False)

    # address → false
    result = page.evaluate("() => window._fn.isWif('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx')")
    test("isWif: address returns false", result == False)

    # garbage → false
    result = page.evaluate("() => window._fn.isWif('not-a-wif-at-all')")
    test("isWif: garbage returns false", result == False)

    # Mainnet WIF on testnet → false (network mismatch)
    result = page.evaluate("() => window._fn.isWif('5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ')")
    test("isWif: mainnet WIF on testnet returns false", result == False)


    # ========================================================
    section("31. Step Indicator Wizard")
    # ========================================================

    open_settled(page, base_url)

    # Step indicator should exist
    step_count = page.evaluate("() => document.querySelectorAll('.step-indicator .step').length")
    test("step indicator: has 4 step circles", step_count == 4, f"got {step_count}")

    # Step 1 should be active by default
    step1_active = page.evaluate("() => document.querySelector('.step-indicator .step').classList.contains('active')")
    test("step indicator: step 1 active by default", step1_active == True)

    # Only Create card visible by default
    create_visible = page.evaluate("() => !document.getElementById('cardCreate').classList.contains('hidden')")
    broadcast_hidden = page.evaluate("() => document.getElementById('cardBroadcast').classList.contains('hidden')")
    test("wizard: only Create card visible initially", create_visible and broadcast_hidden)

    # setStep(2) marks step 1 as done, step 2 as active
    page.evaluate("() => window._fn.setStep(2)")
    step1_done = page.evaluate("() => document.querySelector('.step-indicator .step').classList.contains('done')")
    step2_active = page.evaluate("() => document.querySelectorAll('.step-indicator .step')[1].classList.contains('active')")
    test("setStep(2): step 1 done, step 2 active", step1_done and step2_active)

    # showCard('cardBroadcast') shows broadcast card, hides create
    page.evaluate("() => window._fn.showCard('cardBroadcast')")
    create_hidden = page.evaluate("() => document.getElementById('cardCreate').classList.contains('hidden')")
    broadcast_visible = page.evaluate("() => !document.getElementById('cardBroadcast').classList.contains('hidden')")
    test("showCard('cardBroadcast'): broadcast visible, create hidden", create_hidden and broadcast_visible)


    # ========================================================
    section("32. allUtxosHaveWif")
    # ========================================================

    open_settled(page, base_url)

    # Empty → false
    result = page.evaluate("() => window._fn.allUtxosHaveWif()")
    test("allUtxosHaveWif: empty returns false", result == False)

    # Add UTXO with data-wif → true
    page.evaluate("""() => {
        window._fn.addFetchedInput('a'.repeat(64), 0, 1000, '0014' + 'ab'.repeat(20),
            'tb1qtest', null, 'cTestWif');
    }""")
    result = page.evaluate("() => window._fn.allUtxosHaveWif()")
    test("allUtxosHaveWif: single UTXO with WIF returns true", result == True)

    # Check WIF toggle shows checkmark
    wif_toggle_text = page.evaluate("() => document.querySelector('.wif-toggle').textContent")
    test("WIF toggle: shows checkmark when WIF present",
         '\u2714' in wif_toggle_text, f"got '{wif_toggle_text}'")

    # WIF must NOT be in a DOM attribute; use the WeakMap hook instead
    data_wif = page.evaluate("() => document.querySelector('[data-utxo]').getAttribute('data-wif')")
    test("data-wif attribute: absent on UTXO row", data_wif in (None, ""))
    via_api = page.evaluate("() => window._fn.getRowWif(document.querySelector('[data-utxo]'))")
    test("getRowWif: returns accepted WIF", via_api == 'cTestWif')

    # Add another UTXO without WIF → false (mixed)
    page.evaluate("""() => {
        window._fn.addFetchedInput('b'.repeat(64), 0, 2000, '0014' + 'cd'.repeat(20),
            'tb1qtest2');
    }""")
    result = page.evaluate("() => window._fn.allUtxosHaveWif()")
    test("allUtxosHaveWif: mixed UTXOs returns false", result == False)


    # ========================================================
    section("33. Dynamic Step Layout")
    # ========================================================

    # Reload for fresh state
    open_settled(page, base_url)

    # Default: 2-step layout (Create → Broadcast), button says "Create transaction to sign"
    create_btn_text = page.evaluate("() => document.getElementById('createPsbt').textContent")
    test("default layout: button says 'Create transaction to sign'",
         create_btn_text.strip() == 'Create transaction to sign', f"got '{create_btn_text}'")

    visible_steps = page.evaluate("""() => {
        return Array.from(document.querySelectorAll('.step-indicator .step'))
            .filter(s => s.style.display !== 'none').length;
    }""")
    test("default layout: 2 steps visible", visible_steps == 2, f"got {visible_steps}")

    step_labels = page.evaluate("""() => {
        return Array.from(document.querySelectorAll('.step-indicator .step'))
            .filter(s => s.style.display !== 'none')
            .map(s => s.querySelector('small').textContent);
    }""")
    test("default layout: step labels are Build/Send",
         step_labels == ['Build', 'Send'], f"got {step_labels}")

    next_btn_text = page.evaluate("() => document.getElementById('nextToSign').textContent")
    test("default layout: next button says 'Next: add signed files →'",
         next_btn_text.strip() == 'Next: add signed files →', f"got '{next_btn_text}'")

    # Add UTXO with WIF → triggers 2-step layout
    page.evaluate("""() => {
        window._fn.addFetchedInput('a'.repeat(64), 0, 1000, '0014' + 'ab'.repeat(20),
            'tb1qtest', null, 'cTestWif');
        window._fn.updateStepLayout();
    }""")

    create_btn_text = page.evaluate("() => document.getElementById('createPsbt').textContent")
    test("WIF mode: button says 'Sign and review (nothing is sent yet)'",
         create_btn_text.strip() == 'Sign and review (nothing is sent yet)', f"got '{create_btn_text}'")

    visible_steps = page.evaluate("""() => {
        return Array.from(document.querySelectorAll('.step-indicator .step'))
            .filter(s => s.style.display !== 'none').length;
    }""")
    test("WIF mode: 2 steps visible", visible_steps == 2, f"got {visible_steps}")

    # Add UTXO without WIF → mixed mode, still 2-step layout
    page.evaluate("""() => {
        window._fn.addFetchedInput('b'.repeat(64), 1, 2000, '0014' + 'cd'.repeat(20),
            'tb1qtest2', null, null);
        window._fn.updateStepLayout();
    }""")

    create_btn_text = page.evaluate("() => document.getElementById('createPsbt').textContent")
    test("mixed mode: button says 'Create transaction to sign'",
         create_btn_text.strip() == 'Create transaction to sign', f"got '{create_btn_text}'")

    visible_steps = page.evaluate("""() => {
        return Array.from(document.querySelectorAll('.step-indicator .step'))
            .filter(s => s.style.display !== 'none').length;
    }""")
    test("mixed mode: 2 steps visible", visible_steps == 2, f"got {visible_steps}")

    # Combine section visible, broadcast section hidden in non-WIF mode
    combine_visible = page.evaluate("() => document.getElementById('combineSection').style.display !== 'none'")
    broadcast_hidden = page.evaluate("() => document.getElementById('broadcastSection').style.display === 'none'")
    test("mixed mode: combine section visible, broadcast hidden",
         combine_visible and broadcast_hidden)

    some_wif = page.evaluate("() => window._fn.someUtxosHaveWif()")
    test("mixed mode: someUtxosHaveWif() returns true", some_wif == True)

    # ========================================================
    section("34. Tip Section")
    # ========================================================

    # Reload for fresh state
    open_settled(page, base_url)

    # Default: 0.99% preset active
    active_pct = page.evaluate("""() => {
        const btn = document.querySelector('.tip-preset.active');
        return btn ? btn.dataset.pct : null;
    }""")
    test("default tip preset is 0.99%", active_pct == "0.99", f"got {active_pct}")

    # Tip address matches network (testnet on static server)
    tip_addr = page.evaluate("() => document.getElementById('tipAddress').value")
    expected_addr = page.evaluate("() => window._fn.TIP_ADDRESSES[document.getElementById('network').value]")
    test("tip address matches network", tip_addr == expected_addr,
         f"got '{tip_addr}' expected '{expected_addr}'")

    # Tip sats = 0 when no UTXOs (0.99% of 0 = 0)
    tip_sats = page.evaluate("() => document.getElementById('tipSats').value")
    test("tip sats empty with no UTXOs", tip_sats == "", f"got '{tip_sats}'")

    # Add UTXO → tip recalculates
    page.evaluate(f"""() => {{
        window._fn.addFetchedInput('a'.repeat(64), 0, 100000, '0014' + 'ab'.repeat(20),
            'tb1qtest', null, null);
        window._fn.updateOutputPercentages();
    }}""")
    tip_sats = page.evaluate("() => parseInt(document.getElementById('tipSats').value) || 0")
    test("tip sats = 990 (0.99% of 100000)", tip_sats == 990, f"got {tip_sats}")

    # Summary text shows tip info
    summary = page.evaluate("() => document.getElementById('tipSummary').textContent")
    test("tip summary contains sats", "990" in summary, f"got '{summary}'")

    # Click 0.5% preset → recalculates
    page.click(".tip-preset[data-pct='0.5']")
    tip_sats = page.evaluate("() => parseInt(document.getElementById('tipSats').value) || 0")
    test("0.5% preset: tip = 500", tip_sats == 500, f"got {tip_sats}")

    # Click No Tip → clears sats
    page.click(".tip-preset[data-pct='0']")
    tip_sats = page.evaluate("() => document.getElementById('tipSats').value")
    test("No Tip preset: sats empty", tip_sats == "", f"got '{tip_sats}'")

    # getTipOutputCount returns 0 when no tip
    count = page.evaluate("() => window._fn.getTipOutputCount()")
    test("getTipOutputCount = 0 with no tip", count == 0, f"got {count}")

    # Tip output included in gatherOutputs (0.1% of this coin is below the dust
    # limit, so that preset would give no tip here)
    page.click(".tip-preset[data-pct='0.1']")
    page.fill("#tipSats", "100")
    gathered = page.evaluate("() => window._fn.gatherOutputs()")
    tip_outputs = [o for o in gathered if o["address"] == expected_addr]
    test("gatherOutputs includes tip", len(tip_outputs) == 1, f"got {len(tip_outputs)}")
    test("tip output value = 100", tip_outputs[0]["value"] == 100, f"got {tip_outputs[0]['value']}")

    # getTipOutputCount returns 1 with tip
    count = page.evaluate("() => window._fn.getTipOutputCount()")
    test("getTipOutputCount = 1 with tip", count == 1, f"got {count}")

    # Custom sats input deselects presets
    page.fill("#tipSats", "250")
    active = page.evaluate("() => document.querySelector('.tip-preset.active')")
    test("custom sats deselects presets", active is None, f"got {active}")

    # Network change updates tip address
    page.select_option("#network", "mainnet")
    time.sleep(1)
    tip_addr = page.evaluate("() => document.getElementById('tipAddress').value")
    # ByteApps donation address (graffito); tip % stays 0.99% by default.
    BYTEAPPS_MAINNET = "bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f"
    LEGACY_MAINNET = "bc1qrfagrsfrm8erdsmrku3fgq5yc573zyp2q3uje8"
    test("mainnet tip address is ByteApps donation address",
         tip_addr == BYTEAPPS_MAINNET, f"got '{tip_addr}'")
    test("mainnet tip address is not the legacy address", tip_addr != LEGACY_MAINNET)
    tip_map = page.evaluate("() => window._fn.TIP_ADDRESSES")
    test("TIP_ADDRESSES.mainnet is ByteApps address",
         tip_map.get("mainnet") == BYTEAPPS_MAINNET, f"got {tip_map}")
    test("TIP_ADDRESSES.testnet unchanged",
         tip_map.get("testnet") == "tb1q2ylq48ne37ng9clds23xjcrxp8hmn707j5vpyk")
    test("TIP_ADDRESSES.regtest unchanged",
         tip_map.get("regtest") == "bcrt1qrx4ree6dujheqmpd62cnws9zs0eak8v7vtuhv9")
    # Default tip preset must stay on at 0.99% (address change must not touch %).
    active_pct = page.evaluate("""() => {
        const btn = document.querySelector('.tip-preset.active');
        return btn ? btn.dataset.pct : null;
    }""")
    test("after network switch: default tip preset still 0.99%", active_pct == "0.99",
         f"got {active_pct}")

    page.select_option("#network", "regtest")
    time.sleep(1)
    tip_addr = page.evaluate("() => document.getElementById('tipAddress').value")
    test("regtest tip address", tip_addr == "bcrt1qrx4ree6dujheqmpd62cnws9zs0eak8v7vtuhv9",
         f"got '{tip_addr}'")


    # ========================================================
    section("35. Fetch QR Scanner (parseFetchQrData)")
    # ========================================================

    open_settled(page, base_url)

    # Select regtest for validation (regtest accepts bcrt1q addresses)
    page.select_option("#network", "regtest")
    time.sleep(1)

    # Generate a valid WIF dynamically (same approach as section 30)
    test_wif = page.evaluate("""() => {
        const kp = window._ECPair.makeRandom({ network: window._fn.getSelectedNetwork() });
        return kp.toWIF();
    }""")

    # Derive a valid regtest address from the WIF
    test_addr = page.evaluate(f"""() => {{
        const kp = window._ECPair.fromWIF('{test_wif}', window._fn.getSelectedNetwork());
        const p = window._bitcoin.payments.p2wpkh({{ pubkey: kp.publicKey, network: window._fn.getSelectedNetwork() }});
        return p.address;
    }}""")

    # Known valid xpub for extended key tests
    MASTER_XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"

    # Plain address
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{test_addr}")')
    test("parseFetchQrData: plain address",
         result and result["value"] == test_addr and result["autoFetch"] == True,
         f"got {result}")

    # BIP21 URI with address only
    bip21 = f"bitcoin:{test_addr}"
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{bip21}")')
    test("parseFetchQrData: BIP21 URI",
         result and result["value"] == test_addr and result["autoFetch"] == True,
         f"got {result}")

    # BIP21 URI with query params
    bip21_params = f"bitcoin:{test_addr}?amount=0.5&label=test"
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{bip21_params}")')
    test("parseFetchQrData: BIP21 with params strips params",
         result and result["value"] == test_addr,
         f"got {result}")

    # BIP21 case-insensitive
    bip21_upper = f"BITCOIN:{test_addr}"
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{bip21_upper}")')
    test("parseFetchQrData: BIP21 case-insensitive",
         result and result["value"] == test_addr,
         f"got {result}")

    # WIF key
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{test_wif}")')
    test("parseFetchQrData: WIF key",
         result and result["value"] == test_wif and result["autoFetch"] == True,
         f"got {result}")

    # Extended public key (xpub) — switch to mainnet since this is a mainnet xpub
    page.select_option("#network", "mainnet")
    time.sleep(0.5)
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{MASTER_XPUB}")')
    test("parseFetchQrData: xpub",
         result and result["value"] == MASTER_XPUB and result["autoFetch"] == True,
         f"got {result}")
    page.select_option("#network", "regtest")
    time.sleep(0.5)

    # Gift wallet sweep URL
    sweep_url = f"https://byteapps.com/bitcoin-gift-paper-wallet/sweep.html?wif={test_wif}&network=regtest&type=taproot"
    result = page.evaluate(f'() => window._fn.parseFetchQrData("{sweep_url}")')
    test("parseFetchQrData: gift wallet sweep URL extracts WIF",
         result and result["value"] == test_wif and result["autoFetch"] == True,
         f"got {result}")

    # Unrecognized string — returns value with autoFetch=false
    result = page.evaluate('() => window._fn.parseFetchQrData("Hello World")')
    test("parseFetchQrData: unrecognized string pastes as-is",
         result and result["value"] == "Hello World" and result["autoFetch"] == False,
         f"got {result}")

    # Empty string
    result = page.evaluate('() => window._fn.parseFetchQrData("")')
    test("parseFetchQrData: empty string returns null",
         result is None, f"got {result}")

    # Null
    result = page.evaluate('() => window._fn.parseFetchQrData(null)')
    test("parseFetchQrData: null returns null",
         result is None, f"got {result}")

    # handleFetchScannedQR populates fetch input
    page.evaluate(f'() => window._fn.handleFetchScannedQR("{test_addr}")')
    fetch_val = page.evaluate('() => document.getElementById("fetchAddress").value')
    test("handleFetchScannedQR: populates fetch input",
         fetch_val == test_addr, f"got '{fetch_val}'")

    # Scan button exists
    btn = page.evaluate('() => !!document.getElementById("fetchScanQrBtn")')
    test("fetchScanQrBtn exists", btn == True, f"got {btn}")

    # Cancel button exists
    cancel_btn = page.evaluate('() => !!document.getElementById("cancelFetchScanBtn")')
    test("cancelFetchScanBtn exists", cancel_btn == True, f"got {cancel_btn}")


    # ========================================================
    section("35b. Fetch QR Scanner: SeedSigner's xpub, static and animated")
    # ========================================================
    # Made by SeedSigner's own encoder classes (tests/fixtures/make_account_vectors.py)
    acc = account_vectors()
    XFP = acc["xfp"]
    said = []
    ss = own_page(page, base_url, said)
    asked = []
    first_of = {v["first"] for n in ("testnet", "mainnet") for v in acc[n].values()}

    def ss_utxos(route, request):
        addr = request.url.split("/address/")[1].split("/")[0]
        asked.append(addr)
        txid = hashlib.sha256(addr.encode()).hexdigest()
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            [{"txid": txid, "vout": 0, "value": 50000, "status": {"confirmed": True}}] if addr in first_of else []))
    ss.route("**/address/*/utxo", ss_utxos)

    def ss_reset(network="testnet"):
        ss.evaluate("() => { window._fn.stopFetchQrScanner(); document.getElementById('hdImportOverlay').style.display = 'none'; window._fn.resetAll(); }")
        ss.select_option("#network", network)
        said.clear()

    def ss_state():
        return ss.evaluate("""() => ({ open: document.getElementById('hdImportOverlay').style.display === 'flex',
            asksType: document.getElementById('hdImportStepType').style.display !== 'none', badge: document.getElementById('hdTypeBadge').textContent,
            first: document.querySelector('#hdAddrList .hd-addr')?.textContent, field: document.getElementById('fetchAddress').value,
            status: document.getElementById('fetchStatus').textContent, scan: document.getElementById('fetchScanProgress').textContent,
            labels: [...document.querySelectorAll('.xpub-xfp')].map(i => i.value), rows: [...document.querySelectorAll('#utxoContainer .hw-xfp')].map(i => i.value),
            paths: [...document.querySelectorAll('#utxoContainer .hw-path')].map(i => i.value) })""")

    def ss_paste(text):
        ss.fill("#fetchAddress", text)
        ss.click("#fetchUtxosBtn")
        return ss_state()

    def ss_scan(*frames):
        for frame in frames:
            ss.evaluate("f => window._fn.handleFetchScannedQR(f)", frame)
        return ss_state()

    def ss_import():
        ss.click("#hdAddrList input >> nth=0")
        ss.click("#hdImportGo")
        ss.wait_for_selector("#hdImportOverlay", state="hidden", timeout=15000)
        return ss_state()

    BADGE = {"p2wpkh": "Native SegWit", "p2tr": "Taproot", "p2sh-p2wpkh": "Nested SegWit"}
    for network in ("testnet", "mainnet"):
        for kind, v in acc[network].items():
            for how, frames in (("static", [v["static"]]), (f"animated, {v['parts']} parts", v["frames"][:v["parts"]])):
                ss_reset(network)
                r = ss_scan(*frames)
                test(f"SeedSigner {network} {kind}, {how}: the address list opens with the right type and address",
                     r["open"] and not r["asksType"] and r["badge"] == BADGE[kind] and r["first"] == v["first"] and r["field"] == v["static"], f"{r}")
                r = ss_import()
                test(f"SeedSigner {network} {kind}, {how}: the fingerprint is filled in, the path is the one of the code",
                     r["labels"] == [XFP] and r["rows"] == [XFP] and r["paths"] == [v["path"].replace("h", "'") + "/0/0"] and r["field"] == "", f"{r}")
    test("SeedSigner: no other address was ever asked for", set(asked) == first_of, f"{set(asked) - first_of}")

    # From the camera to a PSBT, with the buttons: nothing is typed
    for network, kind in (("testnet", "p2wpkh"), ("testnet", "p2tr")):
        ss_reset(network)
        v = acc[network][kind]
        film(ss, v["frames"][2:])  # some plain parts are missed: mixed ones stand in for them
        ss.click("#fetchScanQrBtn")
        try:
            ss.wait_for_selector("#hdImportDialog", state="visible", timeout=20000)
        except Exception:
            pass
        r = ss_state()
        test(f"SeedSigner {kind}, filmed: the address list opens and the camera is off", r["open"] and r["first"] == v["first"]
             and ss.evaluate("() => document.getElementById('fetchScannerArea').style.display") == "none", f"{r}")
        ss_import()
        ss.evaluate("""a => { document.getElementById('softwareSignerOverride').checked = false; document.getElementById('outputContainer').innerHTML = '';
            window._fn.addOutput(null, a, 49000); document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
            document.querySelector('.tip-preset[data-pct="0"]').classList.add('active'); document.getElementById('tipSats').value = ''; }""", TESTNET_P2WPKH)
        ss.fill("#feeRate", "1")
        ss.click("#createPsbt")
        psbt_shown(ss)
        origin = ss.evaluate("""() => { const i = window._fn.lastPsbt?.data.inputs[0], d = (i?.bip32Derivation || i?.tapBip32Derivation || [])[0];
            return d && [window._Buffer.from(d.masterFingerprint).toString('hex'), d.path]; }""")
        test(f"SeedSigner {kind}: the PSBT carries the device's own key origin", origin == [XFP, v["path"].replace("h", "'") + "/0/0"], f"{origin} {said}")

    # Typed or pasted
    vpub = acc["testnet"]["p2wpkh"]["static"]
    bare = vpub.split("]")[1]
    for name, text in (("h", vpub), ("’", vpub.replace("h/", "’/").replace("h]", "’]")), ("′", vpub.replace("h/", "′/").replace("h]", "′]")), ("'", vpub.replace("h/", "'/").replace("h]", "']")), ("capital letters in the fingerprint", vpub.replace(XFP, XFP.upper()))):
        ss_reset()
        ss_paste(f"  {text} ")
        r = ss_import()
        test(f"pasted key with origin ({name}): imported with the fingerprint", r["labels"] == [XFP] and r["rows"] == [XFP] and r["field"] == "", f"{r}")
    ss_reset()
    r = ss_scan(*[f for f in acc["one_part"]["frames"]])
    test("SeedSigner, high density: 2 parts", r["open"] and r["first"] == acc["testnet"]["p2wpkh"]["first"], f"{r}")
    ss.click("#hdImportCancel")
    ss_paste(bare)
    r = ss_import()
    test("a cancelled import leaves no fingerprint for the plain key", r["labels"] == [""] and r["rows"] == [""], f"{r}")
    ss.evaluate("() => document.querySelectorAll('#hdAddrList input').forEach(i => { i.checked = false; })")
    first_of.add("tb1qd7spv5q28348xl4myc8zmh983w5jx32cjhkn97")  # 0/1 of the same account
    ss_paste(vpub)
    ss.click("#hdAddrList input >> nth=1")
    r = ss_import()
    test("the fingerprint of a later scan reaches the coins that were there before", r["labels"] == [XFP] * 2 and r["rows"] == [XFP] * 2, f"{r}")

    # A master key is its own fingerprint, so a wrong one shows
    top = ss.evaluate("() => { const w = window.__vendor.bs58check; return w.encode(w.decode('xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8')); }")
    own = ss.evaluate("x => { const d = window._Buffer.from(window.__vendor.bs58check.decode(x)); return window._Buffer.from(window._bitcoin.crypto.hash160(d.slice(45))).toString('hex').slice(0, 8); }", top)
    ss_reset("mainnet")
    r = ss_paste(f"[{own}]{top}")
    test("a master key with its fingerprint: asks for the type, as without", r["open"] and r["asksType"], f"{r}")
    ss.click("#hdImportClose")
    r = ss_paste(f"[{XFP}]{top}")
    test("refused: a master key with another fingerprint", not r["open"] and "does not belong to this key" in r["status"], f"{r}")

    # Another fingerprint was typed for this key
    for typed in ("aabbccdd", "aabb"):
        ss_reset()
        ss_paste(bare)
        ss_import()
        ss.fill(".xpub-xfp", typed)
        ss_paste(vpub)
        ss.click("#hdAddrList input >> nth=1")
        r = ss_import()
        test(f"a typed fingerprint ({typed}) is kept, and the difference is told", r["labels"][0] == typed and r["rows"][0] == typed
             and XFP not in r["labels"] + r["rows"] and f"\n⚠ This key came with the fingerprint {XFP}" in r["status"] and "That one was kept" in r["status"], f"{r}")
    # The same while the dialog stays open after a failed lookup: the note is only under the field
    ss_reset()
    ss_paste(bare)
    ss_import()
    ss.fill(".xpub-xfp", "aabbccdd")
    down = lambda route, request: route.fulfill(status=500, body="down")
    shows = "() => document.getElementById('hdImportStatus').textContent"
    boxes = []
    # Import inside the dialog and the screen, and what a press at its centre hits
    reach = """() => { const go = document.getElementById('hdImportGo');
        go.style.transition = go.style.transform = 'none';
        const g = go.getBoundingClientRect(), d = document.getElementById('hdImportDialog').getBoundingClientRect();
        const ok = g.top >= Math.max(0, d.top) && g.bottom <= Math.min(innerHeight, d.bottom)
            && document.elementFromPoint(g.x + g.width / 2, g.y + g.height / 2) === go;
        go.style.transition = go.style.transform = '';
        return [ok, Math.round(g.bottom), Math.round(d.bottom), innerHeight]; }"""
    reached = []
    ss.set_viewport_size({"width": 360, "height": 740})
    ss.route("**/address/*/utxo", down)
    for text in (bare, vpub):
        ss_paste(text)
        ss.click("#hdAddrList input >> nth=1")
        ss.click("#hdImportGo")
        ss.wait_for_selector("#hdImportStatus", state="visible", timeout=15000)
        boxes.append((ss.evaluate(shows), *ss.evaluate("""() => ['hdImportDialog', 'hdImportGo'].map(id => {
            const el = document.getElementById(id);  // at rest: a button moves a little under the mouse
            el.style.transition = el.style.transform = 'none';
            const { y, height } = el.getBoundingClientRect();
            el.style.transition = el.style.transform = '';
            return { y, height }; })""")))
        for w, h in ((360, 640), (740, 360)):
            ss.set_viewport_size({"width": w, "height": h})
            reached.append(ss.evaluate(reach))
        ss.set_viewport_size({"width": 360, "height": 740})
        ss.click("#hdImportCancel")
    ss.unroute("**/address/*/utxo", down)
    r = ss_state()
    test("a failed lookup: text and size of the dialog are those of the plain key", "Could not check: 0/1" in boxes[0][0] and boxes[0] == boxes[1], f"{boxes}")
    test("a failed lookup: Import is on a screen of 360 x 740", boxes[1][2]["y"] + boxes[1][2]["height"] <= 740, f"{boxes[1]}")
    test("a failed lookup: Import can be pressed at 360 x 640 and 740 x 360", all(x[0] for x in reached), f"{reached}")
    test("a failed lookup: the note can be read after the dialog is closed", not r["open"] and "Could not check: 0/1" in r["status"]
         and f"\n⚠ This key came with the fingerprint {XFP}" in r["status"] and r["labels"] == ["aabbccdd"], f"{r}")
    ss.set_viewport_size({"width": 1280, "height": 720})
    ss.evaluate("() => window._fn.resetAll()")
    ss_paste(bare)
    r = ss_import()
    test("after a reset no fingerprint is left", r["labels"] == [""], f"{r}")

    # No fingerprint in the code
    ss_reset()
    ss_paste(vpub.replace(XFP, "00000000"))
    r = ss_import()
    test("the fingerprint 00000000 means unknown: left out, and said", r["labels"] == [""] and "type it above the coins" in r["status"], f"{r}")

    # Refusals. A text that holds nothing but a public key stays in the field, anything else goes.
    def refused(name, r, words, field=""):
        test(f"refused: {name}", not r["open"] and words in r["status"] and r["field"] == field and r["labels"] == [] and asked == [], f"{r}")
    def other(key, **swap):
        """The same key with another version, depth, number or key data; the checksum is right."""
        return ss.evaluate("""([key, swap]) => { const w = window.__vendor.bs58check, d = window._Buffer.from(w.decode(key));
            for (const [at, hex] of Object.entries(swap)) window._Buffer.from(hex, 'hex').copy(d, Number(at.slice(1)));
            return w.encode(d); }""", [key, swap])
    ss_reset()
    asked.clear()
    tpub = acc["testnet"]["p2tr"]["static"].split("]")[1]
    wrong, standard, private = "does not belong to this key", "not from a standard account", "private key"
    for name, text, words in (
            ("another account number", f"[{XFP}/84h/1h/1h]{bare}", wrong), ("last number not hardened", f"[{XFP}/84h/1h/0]{bare}", wrong),
            ("path shorter than the key is deep", f"[{XFP}/84h/1h]{bare}", wrong), ("path longer", f"[{XFP}/84h/1h/0h/0]{bare}", wrong),
            ("no path", f"[{XFP}]{bare}", wrong), ("coin of mainnet", f"[{XFP}/84h/0h/0h]{bare}", wrong),
            ("vpub with the path of Taproot", f"[{XFP}/86h/1h/0h]{bare}", wrong), ("number above 2^31", f"[{XFP}/84h/1h/2147483648]{bare}", wrong),
            ("BIP44", acc["custom"]["static"], standard), ("an unknown purpose", acc["strange"]["static"], standard),
            ("84, not hardened", f"[{XFP}/84/1h/0h]{tpub}", standard), ("multisig", acc["multisig"]["static"], "multisig"),
            ("Vpub with a path of a single key", f"[{XFP}/84h/1h/0h]{other(bare, _0='02575483')}", "multisig"),
            ("another network", acc["mainnet"]["p2wpkh"]["static"], "Mainnet extended key but testnet/regtest selected")):
        refused(f"{name}, pasted", ss_paste(text), words, text)
        refused(f"{name}, scanned", ss_scan(text), words, text)
    secret = ss.evaluate("""() => { const net = window._fn.getSelectedNetwork(), k = window._ECPair.makeRandom({ network: net }); return k.toWIF(); }""")
    tprv = other(bare, _0="04358394", _45="00" + "11" * 32)
    unread, no_key = "The key could not be read and was not kept", "is not a public key with its origin"
    said_of = {"one letter changed": unread, "a word": unread, "text after the key": no_key, "no end of the bracket": no_key, "fingerprint of 7 digits": no_key,
               "WIF in place of the fingerprint": no_key}
    main_wif = ss.evaluate("() => window._ECPair.makeRandom().toWIF()")
    for name, text in (("tprv with one letter changed", f"[{XFP}/84h/1h/0h]{tprv[:-1]}{'d' if tprv[-1] != 'd' else 'e'}"), ("zprv", f"[{XFP}/84h/1h/0h]{other(tprv, _0='04b2430c')}"),
                       ("WIF of another network", f"[{XFP}/84h/1h/0h]{main_wif}"), ("a word", f"[{XFP}/84h/1h/0h]nonsense"), ("tprv", f"[{XFP}/84h/1h/0h]{tprv}"), ("WIF", f"[{XFP}/84h/1h/0h]{secret}"), ("WIF in place of the fingerprint", f"[{secret}/84h/1h/0h]{bare}"),
                       ("private key data under the version of a vpub", f"[{XFP}/84h/1h/0h]{other(bare, _45='00' + '11' * 32)}"), ("one letter changed", vpub[:-1] + ("d" if vpub[-1] != "d" else "e")),
                       ("text after the key", vpub + "/0/*"), ("no end of the bracket", "[" + secret), ("fingerprint of 7 digits", vpub.replace(XFP, XFP[1:]))):
        for how, r in (("pasted", ss_paste(text)), ("scanned", ss_scan(text))):
            refused(f"{name}, {how}", r, said_of.get(name, "like a wallet's private key and was not kept"))
            test(f"refused: {name}, {how}: not repeated anywhere", not any(s in ss.evaluate("() => document.body.innerText + [...document.querySelectorAll('input')].map(i => i.value)")
                 for s in (secret, tprv, main_wif, text)))

    made = acc["made"]
    for name, words in (
            ("private", private), ("private, not marked", private), ("master key", private), ("private beside a good one", private), ("private inside a multisig", private),
            ("multisig", "multisig"), ("two types", "more than one type"), ("pkh", "cannot find coins"), ("another account number", ""), ("not hardened", standard),
            ("too short a path", standard), ("wrong depth", wrong), ("two fingerprints", wrong), ("another type than the path", standard),
            ("another coin than the path", wrong), ("another currency", "could not be understood"), ("other children", "could not be understood")):
        ss_reset("mainnet")
        r = ss_scan(made[name])
        if name == "another account number":  # the key is made for the path of the code, so only the addresses tell
            test("UR account: the number of the account is the one of the code", r["open"] and r["field"].startswith(f"[{XFP}/84h/0h/1h]zpub"), f"{r}")
            continue
        kept = r["field"] and "private" not in name and name != "master key"
        refused(f"UR account: {name}", r, words, r["field"] if kept else "")
    for name, frames, words in (("multisig", acc["multisig"]["frames"], "multisig"), ("BIP44", acc["custom"]["frames"], "cannot find coins"),
                                ("an unknown purpose: SeedSigner gives every type", acc["strange"]["frames"], standard)):
        ss_reset()
        refused(f"SeedSigner animated, {name}", ss_scan(*frames), words)
    ss_reset()
    refused("SeedSigner animated, another network", ss_scan(*acc["mainnet"]["p2tr"]["frames"]), "Mainnet extended key but testnet/regtest selected", acc["mainnet"]["p2tr"]["static"])
    for name in ("wpkh", "wpkh and a multisig key", "no parent fingerprint", "fingerprint only in the account"):
        ss_reset("mainnet")
        ss_scan(made[name])
        r = ss_import()
        test(f"UR account: {name}: imported", r["labels"] == [XFP] and r["paths"] == ["m/84'/0'/0'/0/0"], f"{r}") if r["labels"] else \
            test(f"UR account: {name}: imported", "No coins" in r["status"] and ss.evaluate("x => window._fn.knownOriginFor(x)?.xfp", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu") == XFP, f"{r}")
    ss_reset("mainnet")
    ss_scan(made["no fingerprint"])
    test("UR account: no fingerprint: said", "type it above the coins" in ss_import()["status"])

    # Malformed CBOR, built here. Nothing is thrown and nothing opens.
    def account_ur(body):
        return f"ur:crypto-account/{ur_words(body)}"
    ss_reset("mainnet")
    asked.clear()
    for name, body in (("no accounts", b"\xa2\x01\x1a\x73\xc5\xda\x0a\x02\x80"), ("empty map", b"\xa0"), ("a list", b"\x80"), ("nested tags", b"\xd9\x01\x94" * 3000 + b"\xa0"),
                       ("nested lists", b"\x81" * 5000 + b"\x00"), ("a huge count", b"\xa2\x01\x00\x02\x9a\xff\xff\xff\xff\xa0"), ("the same key twice", b"\xa2\x01\x00\x01\x00"),
                       ("bytes after it", b"\xa2\x01\x00\x02\x80\x00"), ("a descriptor that is a number", b"\xa2\x01\x00\x02\x81\x05"), ("a script around nothing", b"\xa2\x01\x00\x02\x81\xd9\x01\x94\xa0"),
                       ("a key that is a number", b"\xa2\x01\x00\x02\x81\xd9\x01\x94\xd9\x01\x2f\x05"), ("a path that is text", b"\xa2\x01\x00\x02\x81\xd9\x01\x91\xd9\x01\x2f\xa1\x06\xd9\x01\x30\xa1\x01\x41\x30"), ("an empty key", b"\xa2\x01\x00\x02\x81\xd9\x01\x94\xd9\x01\x2f\xa0"),
                       ("text as a key of the map", b"\xa1\x61\x61\x00"), ("endless map", b"\xbf\xff"), ("12,000 bytes", b"\xa2\x01\x00\x02\x59\x2e\xe0" + bytes(12000)),
                       ("a float", b"\xa2\x01\xf9\x00\x00\x02\x80")):
        r = ss_scan(account_ur(body))
        test(f"UR account, malformed: {name}", not r["open"] and r["field"] == "" and (r["status"] or r["scan"]), f"{r}")
        ss.evaluate("() => { document.getElementById('fetchStatus').textContent = ''; }")

    # A seed beside a usable key: the good frame again, with one more item in its list of accounts
    words = re.findall(r"\b[a-z]{4}\b", re.search(r"const WORDS =(.*?);", open(os.path.join(_PROJECT_ROOT, "ur_decoder.js"), encoding="utf-8").read(), re.S).group(1))
    value = {w[0] + w[3]: i for i, w in enumerate(words)}
    letters = made["wpkh"].split("/")[1].lower()
    good_account = bytes(value[letters[i:i + 2]] for i in range(0, len(letters), 2))[:-4]
    def beside(extra):
        return account_ur(good_account.replace(b"\x02\x81", b"\x02\x82", 1) + extra)
    hdkey = good_account[good_account.index(b"\xd9\x01\x2f"):]
    for name, tag in (("a seed", 300), ("seed words", 301), ("a share of a seed", 309), ("a seed, newer tag", 40300)):
        ss_reset("mainnet")
        refused(f"UR account: {name} beside a good key", ss_scan(beside(b"\xd9" + tag.to_bytes(2, "big") + b"\xa1\x01\x41\x07")), private)
    ss_reset("mainnet")
    test("UR account: setup: another harmless item beside the good key is skipped", ss_scan(beside(b"\xd9\x01\x93" + hdkey))["open"])
    ss_reset("mainnet")
    refused("UR account: wsh of a single key is not called multisig", ss_scan(account_ur(good_account.replace(b"\xd9\x01\x94", b"\xd9\x01\x91", 1))), "cannot find coins")

    # The border of the field, while typing and after a change of the network
    ss_reset()
    border = "() => document.getElementById('fetchAddress').style.borderColor"
    for name, text, like in (("with its origin", vpub, bare), ("with a wrong path", vpub.replace("/0h]", "/1h]"), "nonsense"),
                             ("of another network", acc["mainnet"]["p2wpkh"]["static"], "nonsense")):
        ss.fill("#fetchAddress", text)
        got = ss.evaluate(border)
        ss.fill("#fetchAddress", like)
        test(f"the border of a key {name} is that of {'a valid' if like == bare else 'an invalid'} entry", got == ss.evaluate(border) and got != "", got)
    ss.fill("#fetchAddress", bare)
    valid = ss.evaluate(border)
    ss.fill("#fetchAddress", "nonsense")
    invalid = ss.evaluate(border)
    ss.fill("#fetchAddress", vpub)
    seen = []
    for network in ("mainnet", "testnet"):
        ss.select_option("#network", network)
        seen.append((ss.input_value("#fetchAddress"), ss.evaluate(border)))
    test("the border follows a change of the network", seen == [(vpub, invalid), (vpub, valid)] and valid != invalid, f"{seen}")

    # An old refusal goes when the camera opens, the text of a running lookup stays
    ss_reset()
    ss_paste(acc["custom"]["static"])
    for name, text, left in (("an old refusal goes", None, ""), ("another text stays", "Looking for coins...", "Looking for coins...")):
        if text:
            ss.evaluate("t => { document.getElementById('fetchStatus').textContent = t; }", text)
        film(ss, acc["testnet"]["p2wpkh"]["frames"][:1])
        ss.click("#fetchScanQrBtn")
        ss.wait_for_selector("#fetchScannerArea", state="visible")
        test(f"opening the camera: {name}", ss_state()["status"] == left, ss_state()["status"])
        ss.click("#cancelFetchScanBtn")
    ss_paste(acc["custom"]["static"])
    left = ss.evaluate("""() => { navigator.mediaDevices.getUserMedia = () => new Promise(() => {});
        document.getElementById('fetchScanQrBtn').click(); return document.getElementById('fetchStatus').textContent; }""")
    test("an old refusal goes at the click, before the camera answers", left == "", left)

    # While scanning
    ss_reset()
    for text, words in (("UR:CRYPTO-PSBT/1-10/AEAE", "a transaction"), (f"ur:crypto-seed/{ur_words(b'secret')}", "a seed"), ("ur:crypto-hdkey/aeae", "an extended key"), ("ur:constructor/aeae", "something else")):
        r = ss_scan(text)
        test(f"another UR code ({words}): said, scanning goes on", words in r["scan"] and "public key (xpub) instead" in r["scan"] and r["field"] == "" and r["status"] == "", f"{r}")
    frames = acc["testnet"]["p2wpkh"]["frames"]
    test("UR account: progress", ss_scan(*frames[:3])["scan"] == "Recovered 3 of 5 parts")
    test("UR account: a frame that cannot be read is no reset", "could not be read" in ss_scan(frames[3][:-4])["scan"] and ss_scan(frames[3])["scan"] == "Recovered 4 of 5 parts")
    for name, act in (("stopping", "window._fn.stopFetchQrScanner()"), ("Reset", "window._fn.resetAll()"),
                      ("starting", "navigator.mediaDevices.getUserMedia = () => new Promise(() => {}), window._fn.startFetchQrScanner(), 0")):
        ss_scan(*frames[:3])
        ss.evaluate(f"() => {{ {act}; }}")
        test(f"UR account: {name} the scanner forgets the parts", ss_scan(frames[4])["scan"] == "Recovered 1 of 5 parts")
    ss.evaluate("() => window._fn.stopFetchQrScanner()")
    psbt_side = ss.evaluate("""f => { window._fn.handleScannedQR(f, []); return document.getElementById('qrScanProgress').textContent; }""", frames[0])
    test("step 2 still says that an account is no signed PSBT", "an account, not a signed PSBT" in psbt_side, psbt_side)
    ss.set_viewport_size({"width": 320, "height": 700})
    boxes = ss.evaluate("""texts => { document.getElementById('fetchScannerArea').style.display = '';
        document.getElementById('fetchScanProgress').textContent = 'Point camera at QR code...';
        const top = () => Math.round(document.getElementById('cancelFetchScanBtn').getBoundingClientRect().top - document.getElementById('fetchScannerArea').getBoundingClientRect().top);
        const seen = [top()]; for (const t of texts) { window._fn.handleFetchScannedQR(t); seen.push(top()); } return seen; }""",
                        [frames[0], "ur:crypto-sskr/aeae", "ur:crypto-multi-accounts/aeae", "ur:crypto-output/aeae", "ur:crypto-psbt/aeae", "ur:crypto-account/aeae"])
    test("fetch scanner at 320 px: Cancel Scan never moves", len(set(boxes)) == 1, f"{boxes}")
    test("no message of this section was a dialog", said == [], f"{said}")
    ss.close()

    # ========================================================
    section("36. resetAll, Clickable Steps, Network Switch")
    # ========================================================

    open_settled(page, base_url)

    # Add a UTXO and verify it exists
    page.evaluate("""() => {
        window._fn.addFetchedInput('a'.repeat(64), 0, 1000, '0014' + 'ab'.repeat(20),
            'tb1qtest');
    }""")
    utxo_count = page.evaluate("() => document.querySelectorAll('#utxoContainer [data-utxo]').length")
    test("setup: UTXO added", utxo_count == 1)

    # resetAll() clears UTXOs
    page.evaluate("() => window._fn.resetAll()")
    utxo_count = page.evaluate("() => document.querySelectorAll('#utxoContainer [data-utxo]').length")
    test("resetAll: UTXOs cleared", utxo_count == 0)

    # resetAll() preserves one default output
    output_count = page.evaluate("() => document.querySelectorAll('#outputContainer [data-output]').length")
    test("resetAll: default output row present", output_count == 1)

    # resetAll() clears PSBT state
    last = page.evaluate("() => window._fn.lastPsbt")
    final = page.evaluate("() => window._fn.finalPsbt")
    final_tx = page.evaluate("() => window._fn.finalTxHex")
    test("resetAll: PSBT state cleared", last is None and final is None and final_tx is None)

    # resetAll() shows Create card
    create_visible = page.evaluate("() => !document.getElementById('cardCreate').classList.contains('hidden')")
    test("resetAll: Create card visible", create_visible)

    # Step circles are clickable (have cursor:pointer)
    cursor = page.evaluate("""() => {
        const step = document.querySelector('.step-indicator .step');
        return getComputedStyle(step).cursor;
    }""")
    test("step circles: cursor pointer", cursor == "pointer", f"got {cursor}")

    # Signing hint text exists in psbtResult
    hint_exists = page.evaluate("""() => {
        const result = document.getElementById('psbtResult');
        return result.textContent.includes('sign this PSBT separately');
    }""")
    test("signing hint: text present in psbtResult", hint_exists)

    # Download Transaction button exists (not "Download Final PSBT")
    dl_text = page.evaluate("() => document.getElementById('downloadFinalPsbt').textContent")
    test("broadcast card: Download Transaction button",
         'Transaction' in dl_text, f"got '{dl_text}'")

    # Network switch: no warning when no data
    _all_dialogs.clear()
    page.evaluate("() => { document.getElementById('network').value = 'mainnet'; document.getElementById('network').dispatchEvent(new Event('change')); }")
    test("network switch (no data): no confirm dialog", len(_all_dialogs) == 0,
         f"got {_all_dialogs}")

    # Add data then switch — should trigger confirm
    page.evaluate("() => { document.getElementById('network').value = 'testnet'; document.getElementById('network').dispatchEvent(new Event('change')); }")
    _all_dialogs.clear()
    page.evaluate("""() => {
        window._fn.addFetchedInput('c'.repeat(64), 0, 3000, '0014' + 'ef'.repeat(20),
            'tb1qtest3');
    }""")
    page.evaluate("() => { document.getElementById('network').value = 'mainnet'; document.getElementById('network').dispatchEvent(new Event('change')); }")
    test("network switch (with data): confirm dialog shown",
         len(_all_dialogs) == 1 and 'Switching networks' in _all_dialogs[0],
         f"got {_all_dialogs}")

    # After accepting, UTXOs should be cleared
    utxo_count = page.evaluate("() => document.querySelectorAll('#utxoContainer [data-utxo]').length")
    test("network switch: UTXOs cleared after confirm", utxo_count == 0)

    # ========================================================
    section("37. isInputSigned + no create-time taproot warning")
    # ========================================================

    page.select_option("#network", "regtest")
    time.sleep(1)

    # A P2WPKH input signed once must report as signed; signing it again is
    # what bip174 rejects ("duplicate data"), so the combine step must skip it.
    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const spk = window._bitcoin.payments.p2wpkh({
            pubkey: window._Buffer.from(kp.publicKey), network: net }).output;
        const utxos = [{ txid: 'ab'.repeat(32), vout: 0, value: 100000,
                         scriptPubKey: window._Buffer.from(spk).toString('hex') }];
        const dest = window._bitcoin.payments.p2wpkh({
            pubkey: window._Buffer.from(window._ECPair.makeRandom({ network: net }).publicKey),
            network: net }).address;
        const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: dest, value: 90000 }], 0, '');
        const before = window._fn.isInputSigned(psbt.data.inputs[0]);
        window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
        const after = window._fn.isInputSigned(psbt.data.inputs[0]);
        let dup = '';
        try { window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net); } catch (e) { dup = e.message; }
        psbt.finalizeAllInputs();
        const fin = window._fn.isInputSigned(psbt.data.inputs[0]);
        return { before, after, dup, fin, nullish: window._fn.isInputSigned(undefined) };
    }""")
    test("isInputSigned: false before signing", r["before"] is False)
    test("isInputSigned: true after partialSig", r["after"] is True)
    test("isInputSigned: true after finalize", r["fin"] is True)
    test("isInputSigned: false for missing input", r["nullish"] is False)
    test("re-signing a signed input throws (why combine must skip it)",
         "duplicate" in r["dup"].lower(), f"got '{r['dup']}'")

    # Taproot signed via tapKeySig must also count as signed.
    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const addr = window._fn.pubkeyToAddress(window._Buffer.from(kp.publicKey), 'p2tr', net);
        const spk = window._Buffer.from(window._bitcoin.address.toOutputScript(addr, net)).toString('hex');
        const utxos = [{ txid: 'cd'.repeat(32), vout: 1, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }];
        const psbt = window._fn.createPsbtFromInputs(utxos, [{ address: addr, value: 90000 }], 0, '');
        window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
        return window._fn.isInputSigned(psbt.data.inputs[0]);
    }""")
    test("isInputSigned: true after taproot tapKeySig", r is True)

    # Address-fetched P2TR (no pubkey, no WIF) is a normal HW-wallet input:
    # an external signer supplies tapInternalKey. Create must not nag about it.
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const addr = window._fn.pubkeyToAddress(window._Buffer.from(kp.publicKey), 'p2tr', net);
        const spk = window._Buffer.from(window._bitcoin.address.toOutputScript(addr, net)).toString('hex');
        window._fn.addFetchedInput('ef'.repeat(32), 0, 100000, spk, addr);
        window._fn.addOutput(null, addr, 90000);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
    }""")
    page.fill("#feeRate", "1")
    _all_dialogs.clear()
    page.click("#createPsbt")
    psbt_shown(page)
    test("address-fetched P2TR: no taproot warning dialog at create",
         not any('taproot' in d.lower() for d in _all_dialogs), f"got {_all_dialogs}")
    try:
        page.wait_for_function(
            "() => (document.getElementById('psbtHex').textContent || '').length > 0",
            timeout=5000)
        built = True
    except Exception:
        built = False
    test("address-fetched P2TR: PSBT still built", built, f"dialogs: {_all_dialogs}")

    # ========================================================
    section("38. taprootInternalKey validation + unmatched WIF rows at combine")
    # ========================================================

    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const wif = kp.toWIF();
        const pub = window._Buffer.from(kp.publicKey).toString('hex');
        const fromWif = window._Buffer.from(window._fn.toXOnly(window._Buffer.from(kp.publicKey))).toString('hex');
        const hex = v => v ? window._Buffer.from(v).toString('hex') : null;
        return {
            fromWif,
            badHexWithWif: hex(window._fn.taprootInternalKey({ pubkey: 'zz', wif }, net)),
            shortHexWithWif: hex(window._fn.taprootInternalKey({ pubkey: pub.slice(0, 65), wif }, net)),
            badHexNoWif: hex(window._fn.taprootInternalKey({ pubkey: 'zz' }, net)),
            compressed: hex(window._fn.taprootInternalKey({ pubkey: pub }, net)),
            xonly: hex(window._fn.taprootInternalKey({ pubkey: pub.slice(2) }, net)),
            upperPadded: hex(window._fn.taprootInternalKey({ pubkey: ' ' + pub.toUpperCase() + ' ' }, net)),
        };
    }""")
    test("taprootInternalKey: bad hex pubkey falls through to WIF", r["badHexWithWif"] == r["fromWif"])
    test("taprootInternalKey: truncated pubkey falls through to WIF", r["shortHexWithWif"] == r["fromWif"])
    test("taprootInternalKey: bad hex and no WIF -> null", r["badHexNoWif"] is None)
    test("taprootInternalKey: compressed pubkey accepted", r["compressed"] == r["fromWif"])
    test("taprootInternalKey: x-only pubkey accepted", r["xonly"] == r["fromWif"])
    test("taprootInternalKey: whitespace/case tolerated", r["upperPadded"] == r["fromWif"])

    # A WIF row whose outpoint is absent from the uploaded PSBT must be
    # reported by name, not left unsigned to fail as "Can not finalize".
    # Clear leftover Create intent so H4 does not fire before the unmatched check.
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => { window._fn.psbtAccumulator.length = 0; window._fn.clearIntent(); }")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: window._Buffer.from(kp.publicKey), network: net });
        const spk = window._Buffer.from(p2w.output).toString('hex');
        // Row on the Create step: outpoint 11..11:0 with a WIF
        window._fn.addInput(null, '11'.repeat(32), 0, 100000, spk);
        const row = document.querySelector('#utxoContainer [data-utxo]');
        window._fn.setRowWif(row, kp.toWIF());
        // Uploaded PSBT spends a DIFFERENT outpoint (22..22:0)
        const psbt = window._fn.createPsbtFromInputs(
            [{ txid: '22'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk }],
            [{ address: p2w.address, value: 90000 }], 0, '');
        window._fn.addPsbtToList('other.psbt', 'file', new Uint8Array(psbt.toBuffer()));
    }""")
    page.evaluate("() => { window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; }")
    _all_dialogs.clear()
    page.click("#combinePsbt")
    time.sleep(1)
    msg = _all_dialogs[-1] if _all_dialogs else ""
    test("combine: unmatched WIF row is reported by outpoint",
         "not in the signed file" in msg and ("11" * 32 + ":0") in msg, f"got {_all_dialogs}")
    test("combine: unmatched WIF row does not surface as 'Can not finalize'",
         "can not finalize" not in msg.lower(), f"got {msg}")
    page.evaluate("() => { window._fn.psbtAccumulator.length = 0; window._fn.renderPsbtList(); window._fn.showCard('cardCreate'); }")

    # ========================================================
    section("39. P2SH-P2WPKH WIF signing + taproot via nonWitnessUtxo")
    # ========================================================

    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const other = window._ECPair.makeRandom({ network: net });
        const p2sh = window._bitcoin.payments.p2sh({
            redeem: window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net }),
            network: net });
        const spk = B.from(p2sh.output).toString('hex');
        const dest = window._bitcoin.payments.p2wpkh({ pubkey: B.from(other.publicKey), network: net }).address;
        const out = { isP2sh: window._fn.isP2shScript(spk) };

        // redeemScript helper: right key -> script, wrong key -> null
        const rs = window._fn.p2shP2wpkhRedeemScript(B.from(kp.publicKey), spk, net);
        out.redeemHex = rs ? B.from(rs).toString('hex') : null;
        out.expectedRedeem = B.from(p2sh.redeem.output).toString('hex');
        out.wrongKeyNull = window._fn.p2shP2wpkhRedeemScript(B.from(other.publicKey), spk, net) === null;

        // (a) row with WIF: createPsbtFromInputs attaches redeemScript, signs, finalizes
        const utxosWif = [{ txid: 'aa'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk, wif: kp.toWIF() }];
        const p1 = window._fn.createPsbtFromInputs(utxosWif, [{ address: dest, value: 90000 }], 0, '');
        out.hasRedeemAtCreate = !!p1.data.inputs[0].redeemScript;
        window._fn.signInputWithWif(p1, 0, kp.toWIF(), net);
        p1.finalizeAllInputs();
        const tx1 = p1.extractTransaction();
        out.aSigOk = tx1.ins[0].witness.length === 2 && tx1.ins[0].script.length > 0;

        // (b) row without WIF/pubkey (uploaded PSBT case): signInputWithWif attaches it
        const utxosBare = [{ txid: 'bb'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk }];
        const p2 = window._fn.createPsbtFromInputs(utxosBare, [{ address: dest, value: 90000 }], 0, '');
        out.noRedeemAtCreate = !p2.data.inputs[0].redeemScript;
        window._fn.signInputWithWif(p2, 0, kp.toWIF(), net);
        out.redeemAddedAtSign = !!p2.data.inputs[0].redeemScript;
        p2.finalizeAllInputs();
        out.bFinalized = !!p2.data.inputs[0].finalScriptWitness;

        // (c) wrong WIF on a P2SH input must throw, not attach a bogus redeemScript
        const p3 = window._fn.createPsbtFromInputs(utxosBare, [{ address: dest, value: 90000 }], 0, '');
        try { window._fn.signInputWithWif(p3, 0, other.toWIF(), net); out.wrongWifThrew = false; }
        catch (e) { out.wrongWifThrew = true; }
        out.wrongWifNoRedeem = !p3.data.inputs[0].redeemScript;
        return out;
    }""")
    test("isP2shScript: detects a914..87", r["isP2sh"] is True)
    test("p2shP2wpkhRedeemScript: matches bitcoinjs redeem output", r["redeemHex"] == r["expectedRedeem"])
    test("p2shP2wpkhRedeemScript: wrong key -> null", r["wrongKeyNull"] is True)
    test("P2SH-P2WPKH WIF row: redeemScript set at create", r["hasRedeemAtCreate"] is True)
    test("P2SH-P2WPKH WIF row: signs and finalizes (scriptSig + 2-item witness)", r["aSigOk"] is True)
    test("P2SH-P2WPKH bare row: no redeemScript at create", r["noRedeemAtCreate"] is True)
    test("P2SH-P2WPKH bare row: signInputWithWif attaches redeemScript", r["redeemAddedAtSign"] is True)
    test("P2SH-P2WPKH bare row: finalizes after sign", r["bFinalized"] is True)
    test("P2SH-P2WPKH: wrong WIF throws", r["wrongWifThrew"] is True)
    test("P2SH-P2WPKH: wrong WIF attaches no redeemScript", r["wrongWifNoRedeem"] is True)

    # Taproot input carried with nonWitnessUtxo (no witnessUtxo): detection
    # must still go by tapInternalKey and sign with the tweaked key.
    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const B = window._Buffer;
        const bitcoin = window._bitcoin;
        const kp = window._ECPair.makeRandom({ network: net });
        const addr = window._fn.pubkeyToAddress(B.from(kp.publicKey), 'p2tr', net);
        const spk = bitcoin.address.toOutputScript(addr, net);
        // A real previous transaction paying the P2TR address
        const prev = new bitcoin.Transaction();
        prev.version = 2;
        prev.addInput(B.alloc(32, 1), 0);
        prev.addOutput(spk, 100000n);
        const prevHex = prev.toHex();
        const prevTxid = prev.getId();
        const internal = window._fn.toXOnly(B.from(kp.publicKey));

        const psbt = new bitcoin.Psbt({ network: net });
        psbt.addInput({ hash: prevTxid, index: 0, nonWitnessUtxo: B.from(prevHex, 'hex'), tapInternalKey: internal });
        psbt.addOutput({ address: addr, value: 90000n });
        const out = { hasWitnessUtxo: !!psbt.data.inputs[0].witnessUtxo };
        try {
            window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
            out.signed = !!psbt.data.inputs[0].tapKeySig;
            // bitcoinjs needs witnessUtxo to FINALIZE taproot; add it now so
            // finalize proves the signature above was made with the tweaked key.
            psbt.updateInput(0, { witnessUtxo: { script: spk, value: 100000n } });
            psbt.finalizeAllInputs();
            const tx = psbt.extractTransaction();
            out.witnessLen = tx.ins[0].witness.length;
            out.sigLen = tx.ins[0].witness[0].length;
        } catch (e) { out.err = e.message; }
        return out;
    }""")
    test("taproot nonWitnessUtxo-only: bitcoinjs did not add witnessUtxo", r.get("hasWitnessUtxo") is False)
    test("taproot nonWitnessUtxo-only: signed with tweaked key (tapKeySig)", r.get("signed") is True, f"{r}")
    test("taproot nonWitnessUtxo-only: finalizes to 1x64-byte witness",
         r.get("witnessLen") == 1 and r.get("sigLen") == 64, f"{r}")

    # The fetch input is cleared after a fetch only if it still holds the
    # fetched value -- typing the next key during a slow fetch must survive.
    r = page.evaluate("""() => {
        const el = document.getElementById('fetchAddress');
        el.value = 'fetched-value';
        window._fn.clearFetchInputIfStill('fetched-value');
        const cleared = el.value;
        el.value = 'typed-meanwhile';
        window._fn.clearFetchInputIfStill('fetched-value');
        const kept = el.value;
        el.value = '';
        return { cleared, kept };
    }""")
    test("clearFetchInputIfStill: clears the fetched value", r["cleared"] == "")
    test("clearFetchInputIfStill: keeps a newer value", r["kept"] == "typed-meanwhile")

    # ========================================================
    section("40. Lock time (anti-fee-sniping): None / Block / Date")
    # ========================================================

    page.select_option("#network", "regtest")
    # Let the tip fetch triggered by the network change settle, so a late
    # response cannot overwrite the tip heights injected below.
    page.evaluate("() => window._fn.fetchTipHeight()")

    # Default: Block mode, tracking the tip
    test("locktime: default mode is block", page.evaluate("() => window._fn.getLocktimeMode()") == "block")
    test("locktime: Block preset active by default",
         page.evaluate("() => document.querySelector('.locktime-preset[data-mode=\"block\"]').classList.contains('active')"))
    test("locktime: auto-tracking tip by default", page.evaluate("() => window._fn.locktimeAuto") is True)

    # Inject a known tip and make sure block mode follows it
    r = page.evaluate("""() => {
        window._fn.tipHeight = 850000;
        window._fn.setLocktimeMode('block');
        return { field: document.getElementById('locktimeBlock').value,
                 v: window._fn.validateLocktime(),
                 summary: document.getElementById('locktimeSummary').textContent };
    }""")
    test("locktime block: field follows tip", r["field"] == "850000")
    test("locktime block: value is tip", r["v"].get("value") == 850000, f"{r['v']}")
    test("locktime block: summary marks current", "850000" in r["summary"] and "current" in r["summary"], r["summary"])

    # Manual edit disables auto-tracking; validation bounds
    r = page.evaluate("""() => {
        const el = document.getElementById('locktimeBlock');
        el.value = '840000'; el.dispatchEvent(new Event('input'));
        const ok = window._fn.validateLocktime();
        el.value = '500000000'; el.dispatchEvent(new Event('input'));
        const tooBig = window._fn.validateLocktime();
        el.value = '-1'; el.dispatchEvent(new Event('input'));
        const neg = window._fn.validateLocktime();
        el.value = '860000'; el.dispatchEvent(new Event('input'));
        const future = { v: window._fn.validateLocktime(), isFuture: window._fn.locktimeIsFuture(860000),
                         summary: document.getElementById('locktimeSummary').textContent };
        return { auto: window._fn.locktimeAuto, ok, tooBig, neg, future };
    }""")
    test("locktime block: manual edit disables auto", r["auto"] is False)
    test("locktime block: 840000 accepted", r["ok"].get("value") == 840000)
    test("locktime block: >= 500,000,000 rejected", "error" in r["tooBig"])
    test("locktime block: negative rejected", "error" in r["neg"])
    test("locktime block: above tip flagged as future", r["future"]["isFuture"] is True and "future" in r["future"]["summary"])

    # Date mode: datetime-local -> unix timestamp (local time)
    r = page.evaluate("""() => {
        window._fn.setLocktimeMode('date');
        const el = document.getElementById('locktimeDate');
        const prefilled = el.value !== '';
        el.value = '2023-11-14T22:13'; el.dispatchEvent(new Event('input'));
        const expected = Math.floor(new Date('2023-11-14T22:13').getTime() / 1000);
        const v = window._fn.validateLocktime();
        el.value = '1980-01-01T00:00'; el.dispatchEvent(new Event('input'));
        const tooEarly = window._fn.validateLocktime();
        el.value = ''; el.dispatchEvent(new Event('input'));
        const empty = window._fn.validateLocktime();
        return { prefilled, v, expected, tooEarly, empty };
    }""")
    test("locktime date: prefilled with now on first switch", r["prefilled"] is True)
    test("locktime date: converts to unix timestamp", r["v"].get("value") == r["expected"], f"{r['v']} vs {r['expected']}")
    test("locktime date: timestamp is >= 500,000,000", r["v"].get("value", 0) >= 500_000_000)
    test("locktime date: pre-1985 rejected", "error" in r["tooEarly"])
    test("locktime date: empty rejected", "error" in r["empty"])

    # None mode
    r = page.evaluate("""() => { window._fn.setLocktimeMode('none'); return window._fn.validateLocktime(); }""")
    test("locktime none: value 0", r.get("value") == 0)

    # Tip fetch survives one failed attempt (retry), and a dead endpoint -> null
    calls = {"n": 0}
    def tip_route(route, request):
        calls["n"] += 1
        if calls["n"] == 1:
            route.fulfill(status=500, body="err")
        else:
            route.fulfill(status=200, content_type="text/plain", body="900123")
    page.route("**/blocks/tip/height", tip_route)
    r = page.evaluate("() => window._fn.fetchTipHeight()")
    test("fetchTipHeight: retries once and succeeds", r == 900123, f"got {r} after {calls['n']} calls")
    test("fetchTipHeight: exactly two attempts used", calls["n"] == 2, f"{calls['n']}")
    # restore auto-tracking (earlier manual-edit tests disabled it) so the
    # field-retention behaviour below is actually exercised
    page.evaluate("() => window._fn.resetLocktime()")
    page.wait_for_function("() => document.getElementById('locktimeBlock').value === '900123'", timeout=5000)  # success route still active
    page.unroute("**/blocks/tip/height")
    page.route("**/blocks/tip/height", lambda route, req: route.fulfill(status=500, body="err"))
    r = page.evaluate("() => window._fn.fetchTipHeight()")
    test("fetchTipHeight: failure keeps the last known height", r == 900123, f"got {r}")
    test("fetchTipHeight: failure keeps the field filled",
         page.evaluate("() => document.getElementById('locktimeBlock').value") == "900123")
    r = page.evaluate("() => { window._fn.tipHeight = null; return window._fn.fetchTipHeight(); }")
    test("fetchTipHeight: never-known + failure -> null", r is None, f"got {r}")
    page.unroute("**/blocks/tip/height")
    page.evaluate("() => window._fn.fetchTipHeight()")

    # createPsbtFromInputs honours the parameter (default 0)
    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: window._Buffer.from(kp.publicKey), network: net });
        const spk = window._Buffer.from(p2w.output).toString('hex');
        const utxos = [{ txid: 'ab'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk }];
        const outputs = [{ address: p2w.address, value: 90000 }];
        const a = window._fn.createPsbtFromInputs(utxos, outputs, 0, '');
        const b = window._fn.createPsbtFromInputs(utxos, outputs, 0, '', 850000);
        const c = window._fn.createPsbtFromInputs(utxos, outputs, 0, '', 1700000000);
        return { a: a.locktime, b: b.locktime, c: c.locktime, seq: b.txInputs[0].sequence };
    }""")
    test("createPsbtFromInputs: default locktime 0", r["a"] == 0)
    test("createPsbtFromInputs: height locktime set", r["b"] == 850000)
    test("createPsbtFromInputs: timestamp locktime set", r["c"] == 1700000000)
    test("createPsbtFromInputs: sequence 0xfffffffd keeps locktime enforceable", r["seq"] == 0xfffffffd)

    # Through the UI: Create with block mode at a known tip stamps the PSBT
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork();
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: window._Buffer.from(kp.publicKey), network: net });
        const spk = window._Buffer.from(p2w.output).toString('hex');
        window._fn.addFetchedInput('cd'.repeat(32), 0, 100000, spk, p2w.address);
        // Keep the create handler off the network: it awaits
        // fetchAllNonWitnessUtxos() before the lock time check, and this
        // static-server regtest path would otherwise query mempool.space.
        window._fn.rawTxCache.set('cd'.repeat(32), '00');
        window._fn.addOutput(null, p2w.address, 90000);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
        window._fn.tipHeight = 850123;
        document.querySelectorAll('.locktime-preset').forEach(b => b.classList.toggle('active', b.dataset.mode === 'block'));
        document.getElementById('locktimeBlock').value = '850123';
    }""")
    page.fill("#feeRate", "1")
    page.evaluate("() => { document.getElementById('psbtHex').textContent = ''; }")
    _all_dialogs.clear()
    page.click("#createPsbt")
    try:
        page.wait_for_function("() => (document.getElementById('psbtHex').textContent || '').length > 0", timeout=5000)
    except Exception:
        pass
    r = page.evaluate("""() => {
        const hex = document.getElementById('psbtHex').textContent || '';
        if (!hex) return { built: false };
        const psbt = window._bitcoin.Psbt.fromHex(hex);
        return { built: true, locktime: psbt.locktime };
    }""")
    test("UI create: PSBT built with block locktime", r.get("built") is True, f"dialogs: {_all_dialogs}")
    test("UI create: PSBT locktime equals chosen height", r.get("locktime") == 850123, f"{r} dialogs: {_all_dialogs}")
    test("UI create: no future-locktime confirm at current height",
         not any('future' in d.lower() for d in _all_dialogs), f"{_all_dialogs}")

    # Future height -> confirm() dialog (auto-accepted by the handler)
    page.evaluate("""() => {
        window._fn.tipHeight = 850123;
        const el = document.getElementById('locktimeBlock');
        el.value = '850999'; el.dispatchEvent(new Event('input'));
    }""")
    pre = page.evaluate("""() => ({ mode: window._fn.getLocktimeMode(), v: window._fn.validateLocktime(),
        tip: window._fn.tipHeight, auto: window._fn.locktimeAuto, future: window._fn.locktimeIsFuture(850999),
        btnVisible: !!document.getElementById('createPsbt').offsetParent,
        card: document.getElementById('cardCreate').style.display })""")
    _all_dialogs.clear()
    page.click("#createPsbt")
    # The handler awaits fetchAllNonWitnessUtxos() (a network round trip on
    # this static-server path) before it reaches the lock time check.
    for _ in range(50):
        if any('future' in d.lower() for d in _all_dialogs):
            break
        time.sleep(0.2)
    test("UI create: future height shows confirm",
         any('future' in d.lower() and '850999' in d for d in _all_dialogs), f"{_all_dialogs} pre={pre}")

    # resetAll restores block/auto
    page.evaluate("() => window._fn.resetAll()")
    test("resetAll: locktime back to block mode", page.evaluate("() => window._fn.getLocktimeMode()") == "block")
    test("resetAll: locktime auto-tracking restored", page.evaluate("() => window._fn.locktimeAuto") is True)

    # ========================================================
    section("41. Transaction Preview (PSBT Decoder submodule)")
    # ========================================================

    page.select_option("#network", "regtest")
    test("preview: decoder URL is the bundled submodule",
         page.evaluate("() => window._fn.PSBT_DECODER_URL") == "psbt-decoder/")

    # Build an unsigned 1-in/1-out PSBT and a finalized copy, plus a raw tx.
    fx = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        const utxos = [{ txid: 'ab'.repeat(32), vout: 0, value: 100000, scriptPubKey: spk }];
        const outputs = [{ address: p2w.address, value: 90000 }];
        const unsigned = window._fn.createPsbtFromInputs(utxos, outputs, 0, '').toHex();
        const psbt = window._fn.createPsbtFromInputs(utxos, outputs, 0, '');
        window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
        psbt.finalizeAllInputs();
        const big = window._fn.createPsbtFromInputs(
            Array.from({ length: 11 }, (_, i) => ({ txid: 'cd'.repeat(32), vout: i, value: 100000, scriptPubKey: spk })),
            outputs, 0, '').toHex();
        return { unsigned, finalized: psbt.toHex(), raw: psbt.extractTransaction().toHex(), big };
    }""")
    info = page.evaluate("(h) => window._fn.txPreviewInfo(h)", fx["unsigned"])
    test("txPreviewInfo: unsigned PSBT counts", info["nIn"] == 1 and info["nOut"] == 1 and info["finalized"] is False)
    test("txPreviewInfo: summary text", info["summary"] == "1 input \u2192 1 output", info["summary"])
    info = page.evaluate("(h) => window._fn.txPreviewInfo(h)", fx["finalized"])
    test("txPreviewInfo: finalized PSBT flagged", info["finalized"] is True and "finalized" in info["summary"])
    info = page.evaluate("(h) => window._fn.txPreviewInfo(h)", fx["raw"])
    test("txPreviewInfo: raw tx is finalized", info["finalized"] is True and info["nIn"] == 1)
    test("txPreviewInfo: garbage -> empty summary", page.evaluate("() => window._fn.txPreviewInfo('zz').summary") == "")

    # URLs: data in the #fragment only, network param, embed flag on the frame only
    u = page.evaluate("(h) => ({ full: window._fn.decoderUrl(h, false), embed: window._fn.decoderUrl(h, true) })", fx["unsigned"])
    test("decoderUrl: full link = submodule + network + #hex",
         u["full"].startswith("psbt-decoder/?network=regtest#70736274ff") and "embed" not in u["full"], u["full"][:60])
    test("decoderUrl: embed link carries embed=1", "embed=1" in u["embed"] and u["embed"].endswith(fx["unsigned"]))
    test("decoderUrl: hex never in the query string", "?" not in u["full"].split("#")[1])

    # Render on the Create card and let the real decoder load from the submodule
    page.evaluate("(h) => { document.getElementById('psbtResult').style.display = ''; window._fn.renderTxPreview('psbtPreview', h); }", fx["unsigned"])
    r = page.evaluate("""() => {
        const box = document.getElementById('psbtPreview');
        const f = box.querySelector('.tx-preview-frame'); const a = box.querySelector('.tx-preview-link');
        return { shown: getComputedStyle(box).display, summary: box.querySelector('.tx-preview-summary').textContent,
                 sandbox: f.getAttribute('sandbox'), src: f.src, href: a.getAttribute('href'), target: a.target, rel: a.rel,
                 bodyOpen: box.querySelector('.tx-preview-body').style.display !== 'none' };
    }""")
    test("preview: container shown", r["shown"] == "block")
    test("preview: summary shown", r["summary"] == "1 input \u2192 1 output", r["summary"])
    test("preview: iframe sandboxed without allow-same-origin",
         r["sandbox"] == "allow-scripts allow-popups allow-popups-to-escape-sandbox", r["sandbox"])
    test("preview: iframe src is the embed URL", "psbt-decoder/?network=regtest&embed=1#70736274ff" in r["src"], r["src"][:80])
    test("preview: full-details link opens a new tab safely",
         r["href"].startswith("psbt-decoder/?network=regtest#") and r["target"] == "_blank" and "noopener" in r["rel"])
    test("preview: open by default for a small sweep", r["bodyOpen"] is True)
    try:
        page.wait_for_function(
            "() => (document.querySelector('#psbtPreview .tx-preview-frame').style.height || '').endsWith('px')", timeout=15000)
        loaded = True
    except Exception:
        loaded = False
    h = page.evaluate("() => document.querySelector('#psbtPreview .tx-preview-frame').style.height")
    test("preview: decoder embed loaded from submodule and reported its height", loaded, f"height={h!r}")
    test("preview: reported height clamped to [160, 8000]px",
         loaded and 160 <= int(h[:-2]) <= 8000, h)
    heights = page.evaluate("""() => {
      const f = document.querySelector('#psbtPreview .tx-preview-frame'), was = f.style.height;
      const seen = [100, 5000, 9000].map(height => {
        window.dispatchEvent(new MessageEvent('message', { data: { type: 'psbt-decoder:height', height }, origin: 'null', source: f.contentWindow }));
        return f.style.height;
      });
      f.style.height = was;
      return seen;
    }""")
    test("preview: a tall report grows the frame up to 8000px", heights == ["160px", "5000px", "8000px"], f"{heights}")

    # Collapse / expand via the heading; the link inside the heading does not toggle
    # The preview grows by some 1,200 px when it has loaded: a press on Next at that moment must count
    page.evaluate("""() => { window._fn.showCard('cardCreate'); window.wasHeight = document.querySelector('#psbtPreview .tx-preview-frame').style.height;
      document.querySelector('#psbtPreview .tx-preview-frame').style.height = '320px'; }""")
    page.locator("#nextToSign").scroll_into_view_if_needed()
    page.wait_for_timeout(100)
    aim = page.locator("#nextToSign").bounding_box()
    page.mouse.move(aim["x"] + aim["width"] / 2, aim["y"] + aim["height"] / 2)
    page.mouse.down()
    page.evaluate("() => { document.querySelector('#psbtPreview .tx-preview-frame').style.height = '1540px'; }")
    page.wait_for_timeout(100)
    page.mouse.up()
    test("Next works although the preview grows during the press",
         page.locator("#nextToSign").count() == 1 and page.is_visible("#cardBroadcast") and not page.is_visible("#cardCreate"))
    page.evaluate("""() => { window._fn.showCard('cardCreate'); document.querySelector('#psbtPreview .tx-preview-frame').style.height = window.wasHeight; }""")
    page.click("#psbtPreview .tx-preview-toggle h3")
    test("preview: heading click collapses",
         page.evaluate("() => document.querySelector('#psbtPreview .tx-preview-body').style.display") == "none")
    page.click("#psbtPreview .tx-preview-toggle h3")
    test("preview: heading click expands again",
         page.evaluate("() => document.querySelector('#psbtPreview .tx-preview-body').style.display") == "")

    # Large sweeps start collapsed
    page.evaluate("(h) => window._fn.renderTxPreview('psbtPreview', h)", fx["big"])
    test("preview: >10 inputs starts collapsed",
         page.evaluate("() => document.querySelector('#psbtPreview .tx-preview-body').style.display") == "none")
    test("preview: collapsed summary still shows counts",
         page.evaluate("() => document.querySelector('#psbtPreview .tx-preview-summary').textContent") == "11 inputs \u2192 1 output")
    hint = "() => getComputedStyle(document.querySelector('#psbtPreview .tx-preview-show')).display"
    collapsed = page.evaluate(hint)
    page.click("#psbtPreview .tx-preview-toggle h3")
    title, arrow = (page.locator(f"#psbtPreview {s}").bounding_box() for s in ("h3", ".tx-preview-chevron"))
    test("preview: the arrow stands beside the heading", arrow["width"] < 40 and arrow["x"] > title["x"] + title["width"]
         and title["y"] - 5 < arrow["y"] < title["y"] + title["height"], f"{title} {arrow}")
    keyed = []
    page.focus("#psbtPreview .tx-preview-chevron")
    for key in ("Enter", "Space"):
        page.keyboard.press(key)
        keyed.append(page.evaluate("""() => [document.querySelector('#psbtPreview .tx-preview-body').style.display === '',
          document.querySelector('#psbtPreview .tx-preview-chevron').getAttribute('aria-expanded')]"""))
    test("preview: Enter and Space close and open it", keyed == [[False, "false"], [True, "true"]], f"{keyed}")
    test("preview: ' \u00b7 show' only while collapsed", collapsed != "none" and page.evaluate(hint) == "none", collapsed)

    # Broadcast preview prefers the finalized PSBT over the raw tx
    page.evaluate("([raw, fin]) => { window._fn.finalTxHex = raw; window._fn.finalPsbt = null; window._fn.renderFinalPreview(); }", [fx["raw"], fx["finalized"]])
    href_raw = page.evaluate("() => document.querySelector('#finalTxPreview .tx-preview-link').getAttribute('href')")
    test("final preview: raw tx used when no PSBT (Coldcard Q scan)", "#0200" in href_raw or "#0100" in href_raw, href_raw[:50])
    page.evaluate("([raw, fin]) => { window._fn.finalTxHex = raw; window._fn.finalPsbt = window._bitcoin.Psbt.fromHex(fin); window._fn.renderFinalPreview(); }", [fx["raw"], fx["finalized"]])
    r = page.evaluate("() => ({ href: document.querySelector('#finalTxPreview .tx-preview-link').getAttribute('href'), summary: document.querySelector('#finalTxPreview .tx-preview-summary').textContent })")
    test("final preview: finalized PSBT preferred (carries amounts)", "#70736274ff" in r["href"], r["href"][:50])
    test("final preview: summary says finalized", "finalized" in r["summary"], r["summary"])

    # Per-file inspect link in the signed PSBT list
    page.evaluate("(h) => { window._fn.psbtAccumulator.length = 0; window._fn.addPsbtToList('cc-signed.psbt', 'file', new Uint8Array(window._Buffer.from(h, 'hex'))); }", fx["unsigned"])
    r = page.evaluate("() => { const a = document.querySelector('#psbtList .psbt-inspect'); return a ? { href: a.getAttribute('href'), target: a.target, rel: a.rel } : null; }")
    test("psbt list: inspect link present", r is not None)
    test("psbt list: inspect link opens the decoder with that file's hex",
         r is not None and r["href"] == "psbt-decoder/?network=regtest#" + fx["unsigned"] and r["target"] == "_blank" and "noopener" in r["rel"])
    page.evaluate("() => { window._fn.psbtAccumulator.length = 0; window._fn.renderPsbtList(); }")

    # Cleared with the results they belong to
    page.evaluate("() => window._fn.hidePsbtResult()")
    test("hidePsbtResult clears the create preview",
         page.evaluate("() => { const b = document.getElementById('psbtPreview'); return getComputedStyle(b).display === 'none' && b.innerHTML === ''; }"))
    page.evaluate("() => window._fn.resetAll()")
    test("resetAll clears the broadcast preview",
         page.evaluate("() => { const b = document.getElementById('finalTxPreview'); return getComputedStyle(b).display === 'none' && b.innerHTML === ''; }"))

    # ========================================================
    section("42. Legacy-scriptSig guard + HW key-origin warnings")
    # ========================================================
    # Real-world fixture: a mainnet 2-in/2-out sweep where the signer of input 0
    # (a P2WPKH UTXO) produced a P2PKH-style scriptSig and an empty witness --
    # the Coldcard Q auto-finalize bug. Input 1 is correct. The tx is
    # consensus-invalid ("Witness requires empty scriptSig"); nothing is spent.
    BAD_TX = "0200000000010242c6b974a9fb749357d49d77effe5e216b9b606894af1e56e0a8a5516bd95df2000000006a473044022053733cbc7d91ede7aeacc16760894db0e266d242770f0a9c72a0ff69cb3c0f52022058a526b945fb999c95b9ffa59ad4ba5bd3dfd3da861f314be770bf11a10749f70121039e4729b1b69afedf9ba8f180f86cce7ab34e4f5fae6e95798644b5faf3e57e2ffdffffffec6a25d25a97f649d467ebb98b6e38a0abbf4234e5c6fc9b043a7d99219299031400000000fdffffff0280969800000000001600141f65d7846679eb769965636b0ba931a266ee19ba30de170000000000160014a00ebe6286ada0a39bb3f28c3700bf1d9c81a8210002473044022078972ac496e6cbb175f0868eab9fa10761dd8479df3d849480e6844feb403d1b022049e0e640110789fbd6f090532c5e1cdaee77ce881deaeabba9f1e4ce34c4eb28012102d9f02d154f40dd3abfcaaa135d63ab5e6b4e9b6debc526fe8ae68ef82d4c053d54b80e00"
    page.select_option("#network", "mainnet")
    time.sleep(1)

    r = page.evaluate("""() => ({
        p2wpkh: window._fn.isWitnessProgramScript('0014' + 'ab'.repeat(20)),
        p2wsh: window._fn.isWitnessProgramScript('0020' + 'ab'.repeat(32)),
        p2tr: window._fn.isWitnessProgramScript('5120' + 'ab'.repeat(32)),
        p2sh: window._fn.isWitnessProgramScript('a914' + 'ab'.repeat(20) + '87'),
        p2pkh: window._fn.isWitnessProgramScript('76a914' + 'ab'.repeat(20) + '88ac'),
        short: window._fn.isWitnessProgramScript('0014abcd'),
    })""")
    test("isWitnessProgramScript: P2WPKH/P2WSH/P2TR yes", r["p2wpkh"] and r["p2wsh"] and r["p2tr"])
    test("isWitnessProgramScript: P2SH/P2PKH/malformed no", not r["p2sh"] and not r["p2pkh"] and not r["short"])

    r = page.evaluate("(ps) => ps.map(p => window._fn.looksLikeAccountPath(p))",
                      ["m/84'/0'/0'", "m/84h/0h/0h", "m/49'/0'/0'", "m/84'/0'/0'/0/5", "m/84'/0'/0'/1/0", "0/5", "m/0'"])
    test("looksLikeAccountPath: account paths flagged", r[0] and r[1] and r[2] and r[6])
    test("looksLikeAccountPath: key paths not flagged", not r[3] and not r[4] and not r[5])

    # Rows for the fixture's two outpoints (both P2WPKH), as the page would hold them
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("""() => {
        window._fn.addFetchedInput('f25dd96b51a5a8e0561eaf9468609b6b215efeef779dd4579374fba974b9c642', 0, 9999654,
            '0014cb307ab14ce3a66b8a4a4c1e06c4718b7ea0d0f0', 'bc1qevc84v2vuwnxhzj2fs0qd3r33dl2p58swwurtn');
        window._fn.addFetchedInput('03999221997d3a049bfcc6e53442bfaba0386e8bb9eb67d449f6975ad2256aec', 20, 1564763,
            '0014b4a2e0b13c7cb5ae724259248cb057cc3d663bd2', 'bc1qkj3wpvfu0j66uujztyjgevzhes7kvw7jc2nxnl');
    }""")
    rows = page.evaluate("() => Object.fromEntries(window._fn.rowScriptsByOutpoint())")
    test("rowScriptsByOutpoint: both rows mapped", len(rows) == 2 and
         rows.get("f25dd96b51a5a8e0561eaf9468609b6b215efeef779dd4579374fba974b9c642:0", "").startswith("0014"))
    err = page.evaluate("(h) => window._fn.checkFinalTxWitness(h)", BAD_TX)
    test("checkFinalTxWitness: flags the P2PKH-style input 0", err is not None and "Input #1 (" in err, str(err)[:80])
    test("checkFinalTxWitness: does not flag the correct input 1", err is not None and "Input #2" not in err)
    test("checkFinalTxWitness: explains the Coldcard Q bug and the fix",
         err is not None and "Coldcard Q" in err and "Add the device's -signed.psbt" in err)
    test("checkFinalTxWitness: unparsable hex is left to the node (null)", page.evaluate("() => window._fn.checkFinalTxWitness('zz')") is None)

    # Broadcast is blocked for that tx
    page.evaluate("(h) => { window._fn.finalTxHex = h; window._fn.finalPsbt = null; }", BAD_TX)
    _all_dialogs.clear()
    page.evaluate("() => window._fn.showCard('cardBroadcast')")
    page.evaluate("() => document.getElementById('broadcastSection').style.display = ''")
    page.click("#broadcastTx")
    time.sleep(1)
    test("broadcast: refused with the witness explanation",
         any("Not sending" in d and "Input #1 (" in d for d in _all_dialogs), f"{_all_dialogs}")

    # Scanned raw tx with the same defect is rejected before it is accepted
    _all_dialogs.clear()
    page.evaluate("() => { window._fn.finalTxHex = null; }")
    page.evaluate("(h) => window._fn.handleScannedQR(h)", BAD_TX)
    time.sleep(0.5)
    test("QR scan: legacy-scriptSig tx rejected",
         any("Scanned transaction rejected" in d for d in _all_dialogs) and page.evaluate("() => window._fn.finalTxHex") is None,
         f"{_all_dialogs[:1]}")

    # A correct P2WPKH tx passes: sign a fresh 1-in/1-out with a WIF
    ok_hex = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        document.getElementById('utxoContainer').innerHTML = '';
        window._fn.addFetchedInput('ee'.repeat(32), 3, 100000, spk, p2w.address);
        const psbt = window._fn.createPsbtFromInputs([{ txid: 'ee'.repeat(32), vout: 3, value: 100000, scriptPubKey: spk }],
            [{ address: p2w.address, value: 90000 }], 0, '');
        window._fn.signInputWithWif(psbt, 0, kp.toWIF(), net);
        psbt.finalizeAllInputs();
        window.__okPsbt = psbt;
        return psbt.extractTransaction().toHex();
    }""")
    test("checkFinalTxWitness: correct witness spend passes", page.evaluate("(h) => window._fn.checkFinalTxWitness(h)", ok_hex) is None)

    # Combine guard: an uploaded PSBT whose P2WPKH input was pre-finalized with a
    # P2PKH-style scriptSig (what the CC Q writes) is rejected by name, before
    # finalizeAllInputs() turns it into an opaque error.
    r = page.evaluate("""() => {
        const B = window._Buffer; const bitcoin = window._bitcoin;
        const good = window.__okPsbt;
        const okErr = window._fn.checkPsbtFinalizedInputs(good);
        // Rebuild the same input, then forge a legacy finalization from the real witness items
        const bad = bitcoin.Psbt.fromHex(good.toHex());
        const w = good.data.inputs[0].finalScriptWitness;
        // decode witness vector: [count][len sig][sig][len pub][pub]
        let o = 0; const cnt = w[o++]; const items = [];
        for (let k = 0; k < cnt; k++) { const n = w[o++]; items.push(B.from(w.slice(o, o + n))); o += n; }
        // vendor/entry.mjs deliberately exports only the bitcoin namespace members
        // this app actually uses (no `script`), so compile a plain data-push
        // scriptSig by hand instead of bitcoin.script.compile(items) — matches
        // its output for pure data pushes (sig + pubkey are both < 0x4c bytes).
        const pushData = (buf) => B.concat([B.from([buf.length]), buf]);
        const scriptSig = B.concat(items.map(pushData));
        bad.data.inputs[0].finalScriptWitness = undefined;
        delete bad.data.inputs[0].finalScriptWitness;
        bad.data.inputs[0].finalScriptSig = scriptSig;
        window._fn.psbtAccumulator.length = 0;
        window._fn.addPsbtToList('cc-final.psbt', 'file', new Uint8Array(bad.toBuffer()));
        return { okErr, badErr: window._fn.checkPsbtFinalizedInputs(bad) };
    }""")
    test("checkPsbtFinalizedInputs: correct finalized PSBT passes", r["okErr"] is None)
    test("checkPsbtFinalizedInputs: legacy finalScriptSig on P2WPKH flagged",
         r["badErr"] is not None and "Input #1 (" in r["badErr"] and "Coldcard Q" in r["badErr"], str(r["badErr"])[:80])
    page.evaluate("() => { window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; }")
    _all_dialogs.clear()
    page.click("#combinePsbt")
    time.sleep(1)
    test("combine: rejects the legacy-finalized PSBT with the explanation",
         any("Input #1 (" in d and "Coldcard Q" in d for d in _all_dialogs), f"{[d[:80] for d in _all_dialogs]}")
    page.evaluate("() => { window._fn.psbtAccumulator.length = 0; window._fn.renderPsbtList(); window._fn.showCard('cardCreate'); }")

    # Create-time warnings: xfp + path but no pubkey; account-level path with pubkey
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        window._fn.addInput(null, 'aa'.repeat(32), 0, 100000, spk);   // manual row: has HW fields
        window._fn.rawTxCache.set('aa'.repeat(32), '00');
        const row = document.querySelector('#utxoContainer [data-utxo]');
        row.querySelector('.hw-xfp').value = '34c2083e';
        row.querySelector('.hw-path').value = "m/84'/0'/0'";
        document.getElementById('softwareSignerOverride').checked = false;
        window.__pub = B.from(kp.publicKey).toString('hex');
        window._fn.addOutput(null, p2w.address, 90000);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
        window._fn.tipHeight = 900000;
        document.querySelectorAll('.locktime-preset').forEach(b => b.classList.toggle('active', b.dataset.mode === 'block'));
        document.getElementById('locktimeBlock').value = '900000';
    }""")
    page.fill("#feeRate", "1")
    _all_dialogs.clear()
    page.click("#createPsbt")
    for _ in range(50):
        if any("Cannot create the PSBT" in d for d in _all_dialogs): break
        time.sleep(0.2)
    test("create: BLOCKED when xfp + path but no pubkey (no override)",
         any("Cannot create the PSBT" in d and "aa" * 32 + ":0" in d and "missing: public key" in d for d in _all_dialogs),
         f"{[d[:70] for d in _all_dialogs]}")
    test("create: block message points at the zpub route", any("zpub" in d and "Sparrow" in d and "Coldcard" in d for d in _all_dialogs))
    test("create: no account-path warning without a pubkey", not any("account-level" in d for d in _all_dialogs))

    page.evaluate("() => { document.querySelector('#utxoContainer [data-utxo] .hw-pubkey').value = window.__pub; }")
    _all_dialogs.clear()
    page.click("#createPsbt")
    for _ in range(50):
        if any("account-level" in d for d in _all_dialogs): break
        time.sleep(0.2)
    test("create: warns about an account-level path once a pubkey is present",
         any("account-level" in d and "m/84'/0'/0'" in d for d in _all_dialogs), f"{[d[:70] for d in _all_dialogs]}")
    test("create: not blocked once key origin is complete", not any("Cannot create the PSBT" in d for d in _all_dialogs))

    page.evaluate("""() => { document.querySelector('#utxoContainer [data-utxo] .hw-path').value = "m/84'/0'/0'/0/5"; }""")
    _all_dialogs.clear()
    page.evaluate("() => { document.getElementById('psbtHex').textContent = ''; }")
    page.click("#createPsbt")
    try:
        page.wait_for_function("() => (document.getElementById('psbtHex').textContent || '').length > 0", timeout=5000)
    except Exception:
        pass
    r = page.evaluate("""() => {
        const hex = document.getElementById('psbtHex').textContent || '';
        if (!hex) return { built: false };
        const d = window._bitcoin.Psbt.fromHex(hex).data.inputs[0].bip32Derivation || [];
        return { built: true, n: d.length, path: d[0] && d[0].path, xfp: d[0] && window._Buffer.from(d[0].masterFingerprint).toString('hex') };
    }""")
    test("create: full path + pubkey + xfp -> no warnings", not any("account-level" in d or "Cannot create" in d for d in _all_dialogs), f"{[d[:70] for d in _all_dialogs]}")
    test("create: bip32Derivation written with the full path", r.get("built") and r.get("n") == 1 and r.get("path") == "m/84'/0'/0'/0/5" and r.get("xfp") == "34c2083e", f"{r}")
    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = true; }")

    # ========================================================
    section("44. Key-origin rule: WIF or xfp+path+pubkey, else blocked")
    # ========================================================

    # Address-fetched rows carry no editable HW fields, only the zpub hint;
    # xpub-scanned rows keep the (pre-filled) fields; WIF rows keep the WIF box.
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    r = page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        window._fn.addFetchedInput('a1'.repeat(32), 0, 100000, spk, p2w.address);
        window._fn.addFetchedInput('a2'.repeat(32), 0, 100000, spk, p2w.address,
            { xpub: 'xpubPLACEHOLDER', path: "m/84'/0'/0'/0/0", pubkey: B.from(kp.publicKey).toString('hex') });
        window._fn.addFetchedInput('a3'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
        const rows = document.querySelectorAll('#utxoContainer [data-utxo]');
        const has = (row, sel) => !!row.querySelector(sel);
        return {
            addr: { hint: has(rows[0], '.hw-hint'), fields: has(rows[0], '.hw-xfp'), hintText: (rows[0].querySelector('.hw-hint') || {}).textContent || '' },
            xpub: { hint: has(rows[1], '.hw-hint'), fields: has(rows[1], '.hw-xfp'), pub: rows[1].querySelector('.hw-pubkey').value.length },
            wif:  { hint: has(rows[2], '.hw-hint'), fields: has(rows[2], '.hw-xfp'), wifBox: has(rows[2], '.wif-key') },
        };
    }""")
    test("address row: zpub hint, no editable HW fields", r["addr"]["hint"] and not r["addr"]["fields"] and "zpub" in r["addr"]["hintText"])
    test("xpub-scanned row: HW fields present and pre-filled", r["xpub"]["fields"] and not r["xpub"]["hint"] and r["xpub"]["pub"] == 66)
    test("WIF row: no hint, no HW fields, WIF box present", not r["wif"]["hint"] and not r["wif"]["fields"] and r["wif"]["wifBox"])

    # The rule itself
    r = page.evaluate("""() => {
        const u = (o) => Object.assign({ txid: 'ab'.repeat(32), vout: 0, xfp: '', derivationPath: '', pubkey: '', wif: '' }, o);
        const full = u({ xfp: '34c2083e', derivationPath: "m/84'/0'/0'/0/0", pubkey: '02' + '11'.repeat(32) });
        return {
            wifOk: window._fn.inputsMissingKeyOrigin([u({ wif: 'Kxyz' })]).length,
            fullOk: window._fn.inputsMissingKeyOrigin([full]).length,
            none: window._fn.inputsMissingKeyOrigin([u({})]).length,
            noXfp: window._fn.inputsMissingKeyOrigin([u({ derivationPath: "m/84'/0'/0'/0/0", pubkey: '02' + '11'.repeat(32) })]).length,
            noPath: window._fn.inputsMissingKeyOrigin([u({ xfp: '34c2083e', pubkey: '02' + '11'.repeat(32) })]).length,
            noPub: window._fn.inputsMissingKeyOrigin([u({ xfp: '34c2083e', derivationPath: "m/84'/0'/0'/0/0" })]).length,
            msg: window._fn.missingKeyOriginMessage(window._fn.inputsMissingKeyOrigin([u({ xfp: '34c2083e' })])),
        };
    }""")
    test("rule: WIF input passes", r["wifOk"] == 0)
    test("rule: complete key origin passes", r["fullOk"] == 0)
    test("rule: nothing at all is missing key origin", r["none"] == 1)
    test("rule: missing fingerprint alone is blocked", r["noXfp"] == 1)
    test("rule: missing path alone is blocked", r["noPath"] == 1)
    test("rule: missing pubkey alone is blocked", r["noPub"] == 1)
    test("rule: message lists exactly what is missing", "missing: path, public key" in r["msg"], r["msg"][:120])

    # Through the UI: an address-fetched row with no WIF is blocked unless the
    # software-signer claim is ticked; a WIF row is never blocked.
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        window._fn.addFetchedInput('b1'.repeat(32), 0, 100000, spk, p2w.address);
        window._fn.rawTxCache.set('b1'.repeat(32), '00');
        window._fn.addOutput(null, p2w.address, 90000);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
        window._fn.tipHeight = 900000;
        document.getElementById('locktimeBlock').value = '900000';
        document.getElementById('softwareSignerOverride').checked = false;
        document.getElementById('psbtHex').textContent = '';
    }""")
    page.fill("#feeRate", "1")
    _all_dialogs.clear()
    page.click("#createPsbt")
    for _ in range(50):
        if any("Cannot create the PSBT" in d for d in _all_dialogs): break
        time.sleep(0.2)
    test("UI: address row without WIF is blocked (override off)",
         any("Cannot create the PSBT" in d and "b1" * 32 + ":0" in d for d in _all_dialogs), f"{[d[:60] for d in _all_dialogs]}")
    test("UI: nothing built while blocked", page.evaluate("() => (document.getElementById('psbtHex').textContent || '').length") == 0)

    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = true; }")
    _all_dialogs.clear()
    page.click("#createPsbt")
    try:
        page.wait_for_function("() => (document.getElementById('psbtHex').textContent || '').length > 0", timeout=8000)
    except Exception:
        pass
    test("UI: software-signer claim lets it through", page.evaluate("() => (document.getElementById('psbtHex').textContent || '').length") > 0, f"{[d[:60] for d in _all_dialogs]}")
    test("UI: no block dialog with the claim ticked", not any("Cannot create the PSBT" in d for d in _all_dialogs))

    # WIF row, override off: never blocked
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    page.evaluate("""() => {
        const net = window._fn.getSelectedNetwork(); const B = window._Buffer;
        const kp = window._ECPair.makeRandom({ network: net });
        const p2w = window._bitcoin.payments.p2wpkh({ pubkey: B.from(kp.publicKey), network: net });
        const spk = B.from(p2w.output).toString('hex');
        window._fn.addFetchedInput('b2'.repeat(32), 0, 100000, spk, p2w.address, null, kp.toWIF());
        window._fn.rawTxCache.set('b2'.repeat(32), '00');
        window._fn.addOutput(null, p2w.address, 90000);
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
        document.getElementById('softwareSignerOverride').checked = false;
        window._fn.updateStepLayout();
    }""")
    page.fill("#feeRate", "1")
    _all_dialogs.clear()
    page.click("#createPsbt")
    try:
        page.wait_for_function("() => !!window._fn.finalTxHex", timeout=8000)
    except Exception:
        pass
    test("UI: WIF-only sweep is not blocked with the claim off", page.evaluate("() => !!window._fn.finalTxHex"), f"{[d[:60] for d in _all_dialogs]}")

    # Defaults: off for real users, on in test mode, restored by resetAll
    fresh = page.context.new_page()
    fresh.goto(base_url)
    fresh.wait_for_function("() => document.getElementById('softwareSignerOverride') !== null", timeout=20000)
    test("default: software-signer claim is OFF outside test mode", fresh.evaluate("() => document.getElementById('softwareSignerOverride').checked") is False)
    fresh.close()
    page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = false; window._fn.resetAll(); }")
    test("resetAll: restores the test-mode default (on)", page.evaluate("() => document.getElementById('softwareSignerOverride').checked") is True)

    # ========================================================
    section("45. HD wallet import dialog")
    # ========================================================
    ZPUB84 = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
    VEC00 = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"   # BIP84 test vector 0/0
    VEC01 = "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"   # 0/1
    VEC10 = "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"   # 1/0 (change)
    VEC11 = "bc1qggnasd834t54yulsep6fta8lpjekv4zj6gv5rf"   # 1/1 (change, the one the flow selects)
    page.select_option("#network", "mainnet")
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")

    # zpub pins the type: dialog opens straight on the list
    page.fill("#fetchAddress", ZPUB84)
    page.click("#fetchUtxosBtn")
    page.wait_for_selector("#hdImportDialog", state="visible", timeout=8000)
    r = page.evaluate("""() => ({
        typeStep: document.getElementById('hdImportStepType').style.display,
        badge: document.getElementById('hdTypeBadge').textContent,
        rows: document.querySelectorAll('#hdAddrList .hd-addr-row').length,
        first: document.querySelector('#hdAddrList .hd-addr').textContent,
        goDisabled: document.getElementById('hdImportGo').disabled })""")
    test("zpub: type step skipped, Native SegWit badge", r["typeStep"] == "none" and r["badge"] == "Native SegWit")
    test("zpub: 20 rows shown", r["rows"] == 20)
    test("zpub: 0/0 is the BIP84 test-vector address", r["first"] == VEC00, r["first"])
    test("dialog: Import disabled with nothing selected", r["goDisabled"] is True)

    # pagination + change toggle + selection persistence
    page.click("#hdLoadMore")
    test("Show 20 more: 40 rows", page.evaluate("() => document.querySelectorAll('#hdAddrList .hd-addr-row').length") == 40)
    page.evaluate("() => { const b = document.querySelectorAll('#hdAddrList input')[0]; b.checked = true; b.dispatchEvent(new Event('change')); }")
    page.click('.hd-chain[data-chain="1"]')
    r = page.evaluate("""() => ({ first: document.querySelector('#hdAddrList .hd-addr').textContent,
        count: document.getElementById('hdSelCount').textContent,
        checked: document.querySelectorAll('#hdAddrList input:checked').length })""")
    test("change toggle: 1/0 derives the change-chain vector", r["first"] == VEC10, r["first"])
    test("change toggle: receive selection persists in count", r["count"] == "1 selected")
    test("change toggle: no change rows falsely checked", r["checked"] == 0)
    page.evaluate("() => { const b = document.querySelectorAll('#hdAddrList input')[1]; b.checked = true; b.dispatchEvent(new Event('change')); }")

    # select-all-shown on receive
    page.click('.hd-chain[data-chain="0"]')
    page.check("#hdSelectPage")
    test("select all shown: 40 receive + 1 change selected",
         page.evaluate("() => window._fn.hdState.selected.size") == 41)
    page.uncheck("#hdSelectPage")
    test("unselect all shown: only the change selection remains",
         page.evaluate("() => window._fn.hdState.selected.size") == 1)
    page.evaluate("() => { const b = document.querySelectorAll('#hdAddrList input')[0]; b.checked = true; b.dispatchEvent(new Event('change')); }")
    page.evaluate("() => { const b = document.querySelectorAll('#hdAddrList input')[1]; b.checked = true; b.dispatchEvent(new Event('change')); }")

    # import: EXACTLY the selected addresses are queried; empties reported
    hd_hits = []
    def hd_utxo_route(route, request):
        addr = request.url.split("/address/")[1].split("/")[0]
        hd_hits.append(addr)
        body = '[{"txid":"' + "ab" * 32 + '","vout":3,"value":123456,"status":{"confirmed":true}}]' if addr == VEC00 else "[]"
        route.fulfill(status=200, content_type="application/json", body=body)
    page.route("**/address/*/utxo", hd_utxo_route)
    page.click("#hdImportGo")
    page.wait_for_selector("#hdImportOverlay", state="hidden", timeout=15000)
    page.unroute("**/address/*/utxo")
    test("import: exactly the 3 selected addresses queried, no scan",
         sorted(hd_hits) == sorted([VEC00, VEC01, VEC11]), f"{hd_hits}")
    status = page.evaluate("() => document.getElementById('fetchStatus').textContent")
    test("import: status reports found-of-selected", "Imported 1 coin " in status and "1 of 3 selected" in status, status)
    test("import: empty addresses listed by chain/index", "No coins on: 0/1, 1/1" in status, status)
    r = page.evaluate("""() => { const row = document.querySelector('#utxoContainer [data-utxo]');
        return { addr: row.querySelector('.utxo-fetched-addr').textContent, path: row.querySelector('.hw-path').value,
                 pub: row.querySelector('.hw-pubkey').value.length, xpub: row.querySelector('.hw-xpub').value,
                 label: document.querySelector('.utxo-source-label').getAttribute('data-xpub-source') }; }""")
    test("import: row carries full key origin from the derivation",
         r["addr"] == VEC00 and r["path"] == "m/84'/0'/0'/0/0" and r["pub"] == 66 and r["xpub"] == ZPUB84)
    test("import: source label stamped with the xpub (xfp mirroring)", r["label"] == ZPUB84)

    # ambiguous xpub -> type chooser with real first addresses
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    xpub_form = page.evaluate(f"() => window._fn.normalizeExtendedKey('{ZPUB84}').key")
    page.fill("#fetchAddress", xpub_form)
    page.click("#fetchUtxosBtn")
    page.wait_for_selector("#hdImportStepType", state="visible", timeout=8000)
    r = page.evaluate("""() => Array.from(document.querySelectorAll('.hd-type-card')).map(c => c.textContent)""")
    test("xpub: type chooser offers Native SegWit and Taproot",
         len(r) == 2 and "Native SegWit" in r[0] and "Taproot" in r[1], f"{[x[:40] for x in r]}")
    test("xpub: cards show each type's real first address", VEC00[:24] in r[0] and "bc1p" in r[1])
    page.click(".hd-type-card >> nth=1")
    test("taproot pick: badge updates", page.evaluate("() => document.getElementById('hdTypeBadge').textContent") == "Taproot")
    test("taproot pick: rows are bc1p", page.evaluate("() => document.querySelector('#hdAddrList .hd-addr').textContent").startswith("bc1p"))
    page.click("#hdImportCancel")
    test("cancel closes the dialog", page.evaluate("() => document.getElementById('hdImportOverlay').style.display") == "none")

    # network mismatch messages preserved
    page.fill("#fetchAddress", "vpub5YvMuJNjRSYon44z9QmCfdf8SqJRVNvz6m55Qy5iVjZQxDfUgtiQjnc7CC1fAbED2tAGCZRERUfvtn2DstZGU6HMns6dXXH2wujSc2wfi2x")
    page.click("#fetchUtxosBtn")
    time.sleep(0.3)
    test("testnet key on mainnet: rejected with message",
         "Testnet extended key but mainnet selected" in page.evaluate("() => document.getElementById('fetchStatus').textContent"))

    # Checksum-broken key: isExtendedKey() itself checksum-validates, so the
    # UI dispatch sends it down the address branch; the dialog's own guard is
    # defense-in-depth for direct/future callers.
    broken = ZPUB84[:-1] + ("t" if ZPUB84[-1] != "t" else "u")
    page.fill("#fetchAddress", broken)
    page.click("#fetchUtxosBtn")
    time.sleep(0.3)
    test("checksum-broken key via UI: address-branch rejection",
         "Invalid address for selected network" in page.evaluate("() => document.getElementById('fetchStatus').textContent"))
    page.evaluate("(k) => window._fn.openHdImport(k)", broken)
    test("checksum-broken key via openHdImport: clean message, no throw",
         "Invalid extended public key" in page.evaluate("() => document.getElementById('fetchStatus').textContent"))

    # A fingerprint typed into ANY label of an xpub scan mirrors to the scan's
    # other labels (one is created per address-type + chain group) and their rows.
    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    r = page.evaluate("""() => {
        const c = document.getElementById('utxoContainer');
        const mk = (xpub, tag) => {
            const label = document.createElement('div');
            label.className = 'utxo-source-label';
            label.setAttribute('data-xpub-source', xpub);
            label.innerHTML = `${tag} <input class="xpub-xfp">`;
            c.appendChild(label);
            const xfpInput = label.querySelector('.xpub-xfp');
            xfpInput.addEventListener('input', () => {
                const val = xfpInput.value.trim();
                let el = label.nextElementSibling;
                while (el && !el.classList.contains('utxo-source-label')) {
                    if (el.hasAttribute('data-utxo')) {
                        const hwXfp = el.querySelector('.hw-xfp');
                        if (hwXfp) hwXfp.value = val;
                    }
                    el = el.nextElementSibling;
                }
                document.querySelectorAll('.utxo-source-label[data-xpub-source]').forEach(other => {
                    if (other === label) return;
                    if (other.getAttribute('data-xpub-source') !== xpub) return;
                    const otherXfp = other.querySelector('.xpub-xfp');
                    if (otherXfp && otherXfp.value !== xfpInput.value) {
                        otherXfp.value = xfpInput.value;
                        otherXfp.dispatchEvent(new Event('input'));
                    }
                });
            });
            return label;
        };
        // scan A: two groups; scan B (different xpub): one group
        mk('xpubAAA', 'A-receive');
        window._fn.addInput(null, '11'.repeat(32), 0, 1000, '0014' + 'aa'.repeat(20));
        mk('xpubAAA', 'A-change');
        window._fn.addInput(null, '22'.repeat(32), 0, 1000, '0014' + 'bb'.repeat(20));
        mk('xpubBBB', 'B-receive');
        window._fn.addInput(null, '33'.repeat(32), 0, 1000, '0014' + 'cc'.repeat(20));
        const first = c.querySelector('.xpub-xfp');
        first.value = 'deadbeef';
        first.dispatchEvent(new Event('input'));
        const rows = [...c.querySelectorAll('[data-utxo] .hw-xfp')].map(i => i.value);
        const labels = [...c.querySelectorAll('.xpub-xfp')].map(i => i.value);
        return { rows, labels };
    }""")
    test("xfp mirrors across the same scan's labels and rows",
         r["rows"][0] == "deadbeef" and r["rows"][1] == "deadbeef" and r["labels"][1] == "deadbeef", f"{r}")
    test("xfp does not leak into a different xpub's label",
         r["labels"][2] == "" and r["rows"][2] == "", f"{r}")
    page.evaluate("() => window._fn.resetAll()")

    # ========================================================
    section("45b. UTXO lookups: validate before adding, failed is not empty")
    # ========================================================
    page.select_option("#network", "mainnet")
    page.evaluate("() => window._fn.resetAll()")

    def utxo_row(tag, value=1000, vout=0):
        return {"txid": tag * 32, "vout": vout, "value": value, "status": {"confirmed": True}}

    lookup = {"reply": lambda addr: (200, "[]"), "hits": []}

    def lookup_route(route, request):
        addr = request.url.split("/address/")[1].split("/")[0]
        lookup["hits"].append(addr)
        status, body = lookup["reply"](addr)
        route.fulfill(status=status, content_type="application/json", body=body)
    page.route("**/address/*/utxo", lookup_route)

    def set_reply(reply):
        lookup["reply"] = reply
        lookup["hits"] = []

    def fetch_state():
        return page.evaluate("""() => {
            const text = id => (document.getElementById(id) || {}).textContent || '';
            const dlg = document.getElementById('hdImportStatus');
            let dlgOnTop = false;
            if (dlg && dlg.offsetParent !== null) {
                const b = dlg.getBoundingClientRect();
                dlgOnTop = dlg.contains(document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2));
            }
            return { rows: document.querySelectorAll('#utxoContainer [data-utxo]').length,
                labels: document.querySelectorAll('#utxoContainer .utxo-source-label').length,
                txids: [...document.querySelectorAll('#utxoContainer [data-utxo]')].map(r => r.querySelector('input').value),
                status: text('fetchStatus'), dialogStatus: text('hdImportStatus'), dialogStatusOnTop: dlgOnTop,
                page: text('utxoContainer') + text('fetchStatus') + text('hdImportStatus'),
                open: document.getElementById('hdImportOverlay').style.display !== 'none',
                selected: [...window._fn.hdState.selected].sort(),
                ticked: [...document.querySelectorAll('#hdAddrList .hd-addr-row')]
                    .filter(r => r.querySelector('input').checked).map(r => r.children[1].textContent) }; }""")

    def open_hd(keys):
        page.evaluate("""([k, keys]) => { window._fn.openHdImport(k);
            keys.forEach(x => window._fn.hdState.selected.add(x)); window._fn.hdRenderList(); }""", [ZPUB84, keys])

    def run_import():
        page.evaluate("() => window._fn.importHdAddresses()")

    def reset_fetch():
        page.evaluate("() => { document.getElementById('hdImportOverlay').style.display = 'none'; window._fn.resetAll(); }")

    def fetch_value(value):
        page.fill("#fetchAddress", value)
        page.evaluate("() => window._fn.fetchUtxos()")

    hd_addr = page.evaluate("""(k) => { window._fn.openHdImport(k);
        const a = [0,1,2,3,4,5,6].map(i => window._fn.hdDerive('p2wpkh', 0, i).address);
        document.getElementById('hdImportOverlay').style.display = 'none'; return a; }""", ZPUB84)

    # --- one 500 + one funded in the same import ---
    reset_fetch()
    set_reply(lambda a: (200, json.dumps([utxo_row("a1", 5000)])) if a == hd_addr[0] else (500, "boom"))
    open_hd(["0/0", "0/3"])
    s = fetch_state()
    test("partial: setup is an open dialog, 2 ticked, no rows",
         s["open"] and s["selected"] == ["0/0", "0/3"] and s["rows"] == 0, f"{s}")
    run_import()
    s = fetch_state()
    test("partial: funded address imported", s["rows"] == 1 and s["labels"] == 1, f"{s}")
    test("partial: failed path named with its reason and a funds warning",
         "Could not check: 0/3 (API error: 500). These may hold funds." in s["status"], s["status"])
    test("partial: a failed lookup is never worded as empty", "No coins" not in s["status"], s["status"])
    test("partial: status is visible inside the open dialog",
         s["open"] and s["dialogStatusOnTop"] and "Could not check: 0/3" in s["dialogStatus"], f"{s}")
    test("partial: only the failed address stays ticked", s["selected"] == ["0/3"] and s["ticked"] == ["0/3"], f"{s}")
    test("partial: failed lookup tried 3 times, the good one once",
         lookup["hits"].count(hd_addr[3]) == 3 and lookup["hits"].count(hd_addr[0]) == 1, f"{lookup['hits']}")

    set_reply(lambda a: (200, json.dumps([utxo_row("a2", 7000)])))
    run_import()
    s = fetch_state()
    test("retry: only the failed address is queried", lookup["hits"] == [hd_addr[3]], f"{lookup['hits']}")
    test("retry: second row added without duplicating the first",
         sorted(s["txids"]) == ["a1" * 32, "a2" * 32], f"{s['txids']}")
    test("retry: success closes the dialog and drops the warning",
         not s["open"] and "Could not check" not in s["status"], f"{s}")

    # --- transient failure recovered by the automatic retry ---
    reset_fetch()
    tries = []
    def flaky(a):
        tries.append(a)
        return (500, "Scan already in progress") if len(tries) < 3 else (200, json.dumps([utxo_row("a3")]))
    set_reply(flaky)
    open_hd(["0/3"])
    run_import()
    s = fetch_state()
    test("transient: recovered on the third attempt", len(tries) == 3 and s["rows"] == 1, f"{len(tries)} {s}")
    test("transient: no warning, dialog closed", not s["open"] and "Could not check" not in s["status"], s["status"])

    # --- every lookup fails ---
    reset_fetch()
    set_reply(lambda a: (503, "down"))
    open_hd(["0/0", "0/1"])
    run_import()
    s = fetch_state()
    test("all fail: nothing added", s["rows"] == 0 and s["labels"] == 0, f"{s}")
    test("all fail: says both could not be checked and nothing was imported",
         "0/0 (API error: 503), 0/1 (API error: 503)" in s["status"] and "Nothing was imported." in s["status"]
         and "No coins" not in s["status"], s["status"])
    test("all fail: dialog stays open with both ticked", s["open"] and s["selected"] == ["0/0", "0/1"], f"{s}")

    # --- truly empty addresses: wording unchanged ---
    reset_fetch()
    set_reply(lambda a: (200, "[]"))
    open_hd(["0/1", "0/2"])
    run_import()
    s = fetch_state()
    test("empty: wording unchanged and dialog closes",
         s["status"] == "No coins found on the 2 selected addresses. No coins on: 0/1, 0/2." and not s["open"], f"{s}")

    # --- malformed responses add nothing, in all three paths ---
    good = utxo_row("b1")
    def bad_row(**kw):
        row = utxo_row("b2")
        row.update(kw)
        return json.dumps([good, row])
    no_txid = utxo_row("b2")
    del no_txid["txid"]
    malformed = {
        "missing txid": json.dumps([good, no_txid]),
        "NaN value": bad_row(value=float("nan")),
        "negative value": bad_row(value=-1),
        "string value": bad_row(value="abc"),
        "numeric string value": bad_row(value="1000"),
        "null value": bad_row(value=None),
        "null vout": bad_row(vout=None),
        "null row": json.dumps([good, None]),
        "object body": '{"error":"x"}',
        "null body": "null",
        "duplicate outpoint": json.dumps([good, good]),
    }
    wif = page.evaluate("""() => window._ECPair.fromPrivateKey(new window._Buffer(32).fill(1),
        { network: window._bitcoin.networks.bitcoin }).toWIF()""")
    for name, body in malformed.items():
        for path in ("address", "HD", "WIF"):
            reset_fetch()
            if path == "address":
                set_reply(lambda a: (200, body))
                fetch_value(hd_addr[0])
            elif path == "HD":
                set_reply(lambda a: (200, body))
                open_hd(["0/0"])
                run_import()
            else:
                # P2WPKH is fine and funded; only the P2TR answer is bad.
                set_reply(lambda a: (200, json.dumps([utxo_row("b9")]) if a.startswith("bc1q") else body))
                fetch_value(wif)
            s = fetch_state()
            test(f"malformed {name} ({path}): no rows, no labels, no NaN, reason shown",
                 len(lookup["hits"]) > 0 and s["rows"] == 0 and s["labels"] == 0
                 and "Malformed response" in s["status"] and "NaN" not in s["page"],
                 f"rows={s['rows']} labels={s['labels']} status={s['status']!r}")
            if path == "HD":
                test(f"malformed {name} (HD): not retried", len(lookup["hits"]) == 1, f"{len(lookup['hits'])}")

    # --- WIF with the P2TR lookup failing ---
    reset_fetch()
    set_reply(lambda a: (200, json.dumps([utxo_row("c1")])) if a.startswith("bc1q") else (500, "boom"))
    fetch_value(wif)
    s = fetch_state()
    test("WIF P2TR failure: both types were looked up",
         [h[:4] for h in lookup["hits"]] == ["bc1q", "bc1p"], f"{lookup['hits']}")
    test("WIF P2TR failure: nothing added, failing type named",
         s["rows"] == 0 and s["labels"] == 0
         and s["status"] == "Could not look up this key's Taproot address: API error: 500. Nothing was added.", f"{s}")

    # --- an outpoint already on the page is not added twice ---
    reset_fetch()
    set_reply(lambda a: (200, json.dumps([utxo_row("d1", 4000)])))
    fetch_value(hd_addr[0])
    s = fetch_state()
    test("skip existing: setup row fetched by address", s["rows"] == 1, f"{s}")
    open_hd(["0/0"])
    run_import()
    s = fetch_state()
    test("skip existing (HD): row and label not duplicated, user told how to replace",
         s["rows"] == 1 and s["labels"] == 1 and "Skipped 1 coin already on this page" in s["status"]
         and "remove the existing row first" in s["status"], f"{s}")
    fetch_value(hd_addr[0])
    s = fetch_state()
    test("skip existing (address): re-fetch adds nothing",
         s["rows"] == 1 and s["labels"] == 1 and s["status"].startswith("No new coins added."), f"{s}")
    set_reply(lambda a: (200, json.dumps([utxo_row("d1", 4000)]) if a.startswith("bc1q") else "[]"))
    fetch_value(wif)
    s = fetch_state()
    test("skip existing (WIF): re-fetch adds nothing",
         s["rows"] == 1 and s["labels"] == 1 and s["status"].startswith("No new coins added."), f"{s}")

    # --- the key or network changing mid-import must not mislabel rows ---
    reset_fetch()
    set_reply(lambda a: (200, json.dumps([utxo_row("e1")])))
    open_hd(["0/0"])
    page.evaluate("""([k]) => { const p = window._fn.importHdAddresses();
        window._fn.openHdImport(k); return p; }""", [ZPUB84])
    s = fetch_state()
    test("reopened mid-import: lookup ran but nothing was added",
         lookup["hits"] == [hd_addr[0]] and s["rows"] == 0 and s["labels"] == 0
         and s["status"].startswith("Import cancelled"), f"{s}")
    test("reopened mid-import: the new dialog is left alone", s["open"] and s["selected"] == [], f"{s}")
    reset_fetch()
    set_reply(lambda a: (200, json.dumps([utxo_row("e1")])))
    open_hd(["0/0"])
    page.evaluate("""() => { const p = window._fn.importHdAddresses();
        document.getElementById('network').value = 'testnet'; return p; }""")
    s = fetch_state()
    page.select_option("#network", "mainnet")
    test("network changed mid-import: nothing added, dialog closed",
         lookup["hits"] == [hd_addr[0]] and s["rows"] == 0 and not s["open"]
         and s["status"].startswith("Import cancelled"), f"{s}")

    # getSelectedNetwork() builds a new object per call for regtest, so an
    # unchanged network must be recognised by name there.
    reset_fetch()
    page.evaluate("() => { document.getElementById('network').value = 'regtest'; }")
    set_reply(lambda a: (200, json.dumps([utxo_row("e2")])))
    page.evaluate("""k => { window._fn.openHdImport(k);
        window._fn.hdState.selected.add('0/0'); return window._fn.importHdAddresses(); }""",
        "vpub5YvMuJNjRSYon44z9QmCfdf8SqJRVNvz6m55Qy5iVjZQxDfUgtiQjnc7CC1fAbED2tAGCZRERUfvtn2DstZGU6HMns6dXXH2wujSc2wfi2x")  # ZPUB84 as a vpub
    s = fetch_state()
    page.select_option("#network", "mainnet")
    test("regtest import with nothing changed adds the row", s["rows"] == 1 and not s["open"], f"{s}")

    # --- concurrency: the local bridge gets one lookup at a time ---
    page.unroute("**/address/*/utxo", lookup_route)
    page.evaluate("""() => { window.__realFetch = window.fetch;
        window.fetch = async (url, opts) => {
            if (!String(url).endsWith('/utxo')) return window.__realFetch(url, opts);
            window.__inFlight++; window.__lookups++;
            window.__maxInFlight = Math.max(window.__maxInFlight, window.__inFlight);
            await new Promise(r => setTimeout(r, 30));
            window.__inFlight--;
            return new Response('[]', { status: 200 });
        }; }""")
    seven = [f"0/{i}" for i in range(7)]
    for label, server, connect, expected in (("public backend", False, False, 5),
                                             ("regtest server", True, False, 1),
                                             ("connect bridge", True, True, 1)):
        reset_fetch()
        page.evaluate("""([s, c]) => { window._fn.serverMode = s; window._fn.serverConnectMode = c;
            window.__inFlight = 0; window.__lookups = 0; window.__maxInFlight = 0; }""", [server, connect])
        open_hd(seven)
        run_import()
        got = page.evaluate("() => [window.__maxInFlight, window.__lookups]")
        test(f"concurrency ({label}): max {expected} in flight for 7 addresses", got == [expected, 7], f"{got}")
    page.evaluate("""() => { window.fetch = window.__realFetch;
        window._fn.serverMode = false; window._fn.serverConnectMode = false; }""")
    reset_fetch()

    # ========================================================
    section("45c. Phone layout")
    phone = page.context.new_page()
    phone.set_viewport_size({"width": 390, "height": 844})
    phone.add_init_script("window.__TEST_MODE__ = true;")
    # No backend: a fee rate arriving late clears the created PSBT and its preview
    phone.route("https://mempool.space/**", lambda route, req: route.abort())
    phone.goto(page.url)
    phone.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    phone.select_option("#network", "mainnet")
    phone_addr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    test("tip summary names the selected percentage before any coin is added",
         phone.text_content("#tipSummary") == "0.99%", phone.text_content("#tipSummary"))
    phone.evaluate("""(a) => {
      const l = document.createElement('div'); l.className = 'utxo-source-label';
      l.textContent = 'From: ' + a + ' (P2WPKH) '; document.getElementById('utxoContainer').appendChild(l);
      document.querySelector('.output-address').value = a;
    }""", phone_addr)
    test("phone: nothing runs off the side of the screen",
         phone.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth"))
    phone_fit = phone.evaluate("""() => {
      const box = s => document.querySelector(s).getBoundingClientRect(), card = box('#cardCreate');
      const inside = s => box(s).right <= card.right && box(s).left >= card.left;
      const share = (s, row) => box(s).width / box(row).width;
      return { address: share('.output-address', '[data-output] .row'), fetch: share('#fetchAddress', '#utxoFetchGroup .row'),
               inside: ['[data-output] .remove', '.utxo-source-label', '#fetchUtxosBtn'].every(inside) };
    }""")
    test("phone: address boxes get the full width of their row", phone_fit["address"] > 0.98 and phone_fit["fetch"] > 0.98, f"{phone_fit}")
    test("phone: buttons and labels stay inside the card", phone_fit["inside"], f"{phone_fit}")
    phone.click("#addInputButton")
    test("an empty manual row does not say its script is invalid",
         "Invalid" not in phone.text_content("[data-utxo] .script-label"))
    test("phone: a long source address wraps inside its label", phone.evaluate(
        "() => { const l = document.querySelector('.utxo-source-label'); return l.scrollWidth <= l.clientWidth; }"))
    phone_txid_fits = phone.evaluate("""() => {
      window._fn.showCard('cardBroadcast');
      document.getElementById('broadcastSection').style.display = '';
      const r = document.getElementById('broadcastResult'); r.textContent = 'TXID: ' + 'ab'.repeat(32);
      return r.clientWidth > 0 && r.scrollWidth <= r.clientWidth;
    }""")
    test("phone: the broadcast TXID is shown in full", phone_txid_fits)

    phone.wait_for_function("() => document.querySelector('.fee-preset').textContent.includes('N/A')", timeout=15000)
    # The preview opens by default up to PREVIEW_OPEN_MAX_INPUTS inputs: on a
    # phone its list must fit the frame, or the outputs hide below its edge.
    phone.evaluate("""() => {
      const tx = new window._bitcoin.Psbt(), B = window._Buffer;
      const spk = i => B.from('0014' + String(i).padStart(2, '0').repeat(20), 'hex');
      for (let i = 0; i < window._fn.PREVIEW_OPEN_MAX_INPUTS; i++)
        tx.addInput({ hash: 'ab'.repeat(32), index: i, witnessUtxo: { script: spk(i), value: 100000n } });
      for (let i = 0; i < 3; i++) tx.addOutput({ script: spk(50 + i), value: 300000n });
      window._fn.showCard('cardCreate');
      document.getElementById('psbtResult').style.display = '';
      window._fn.renderTxPreview('psbtPreview', tx.toHex());
    }""")
    phone_frame = phone.frame_locator("#psbtPreview .tx-preview-frame")
    phone_frame.locator(".flow-list li").first.wait_for(timeout=15000)
    phone.wait_for_timeout(500)
    phone_doc = phone_frame.locator("body").evaluate(
        "() => ({ rows: document.querySelectorAll('.flow-list li').length, full: document.documentElement.scrollHeight, shown: innerHeight })")
    test("phone: a 10-input preview fits its frame without inner scrolling",
         phone_doc["rows"] == 14 and phone_doc["full"] <= phone_doc["shown"] + 4, f"{phone_doc}")

    # Removing a manual coin must shrink a percentage tip with it
    phone.evaluate("""() => {
      document.querySelectorAll('[data-utxo] .remove').forEach(b => b.click());
      document.querySelector('.tip-preset[data-pct="0.99"]').click();
      for (const sats of [10000000, 100000]) {
        document.getElementById('addInputButton').click();
        const v = [...document.querySelectorAll('[data-utxo]')].pop().querySelectorAll('input')[2];
        v.value = sats; v.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }""")
    tip_both = phone.input_value("#tipSats")
    phone.evaluate("() => document.querySelector('[data-utxo] .remove').click()")
    tip_one = phone.input_value("#tipSats")
    test("removing a manual coin recalculates the tip", (tip_both, tip_one) == ("99990", "990"), f"{tip_both} -> {tip_one}")
    # The signing QR must be on the screen whole, or a wallet cannot scan it
    phone.evaluate("""() => {
      document.querySelectorAll('.card').forEach(c => c.classList.toggle('hidden', c.id !== 'cardCreate'));
      const c = document.getElementById('psbtQrCanvas'); c.width = c.height = 350;
      for (let e = c; e && e.id !== 'cardCreate'; e = e.parentElement) if (getComputedStyle(e).display === 'none') e.style.display = 'block';
    }""")
    phone_qr = phone.evaluate("""() => { const r = document.getElementById('psbtQrCanvas').getBoundingClientRect();
      return { left: r.left, right: r.right, w: r.width, h: r.height, screen: innerWidth, page: document.documentElement.scrollWidth }; }""")
    test("phone: the signing QR fits the screen and stays square",
         phone_qr["w"] > 300 and phone_qr["left"] >= 0 and phone_qr["right"] <= phone_qr["screen"] == phone_qr["page"]
         and abs(phone_qr["w"] - phone_qr["h"]) < 1, f"{phone_qr}")
    test("empty result boxes are hidden", phone.evaluate(
        "() => { const r = document.getElementById('combinedResult'); r.textContent = ''; return getComputedStyle(r).display; }") == "none")
    phone.close()

    section("45d. Create refuses to lose money to the miner or the tip")
    page.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups
    W, NONE = None, ""  # amount None = the Wipe output, "" = left blank
    GO_ON = "\n\nGo ahead anyway?"
    no_digits = "{}: the amount must be a whole number of sats, digits only.".format
    receives_nothing = ("Output #{} has an address but would receive nothing. "
                        "Enter an amount, lower the tip or network fee, or remove the output.").format
    wipe_nothing = ("Output #1 has an address but would receive nothing. "
                    "Lower the tip or network fee, or add more coins.")
    dust = ("Output #{} would receive {:,} sats, below the {} sat minimum for its address type. "
            "Nodes would not relay the transaction. Raise the amount or remove the output.").format
    dust_wipe = ("Output #{} would receive {:,} sats, below the 294 sat minimum for its address type. "
                 "Nodes would not relay the transaction. Lower the tip or network fee, or add more coins.").format
    tip_dust = ("Tip: {} sats is below the 294 sat minimum. "
                "Nodes would not relay the transaction. Raise the tip or choose No Tip.").format
    ask_fee = ("The miner fee would be {:,} sats ({}% of the inputs), but your fee rate needs about {:,}.\n\n"
               "Anything not assigned to an address goes to the miner. To keep it, tick \"Send everything\" next to one of your addresses under \"Send to\"." + GO_ON).format
    ask_share = ("The miner fee would be {:,} sats ({}% of the inputs) at a fee rate of {} sat/vB." + GO_ON).format
    ask_share_wipe = ("The miner fee would be {:,} sats ({}% of the inputs), but your fee rate of {} sat/vB needs about {:,}. "
                      "Ticking \"Send everything\" under \"Send to\" keeps the rest." + GO_ON).format
    ask_rate = ("The fee rate is {} sat/vB, which is unusually high. "
                "The miner fee would be {:,} sats ({}% of the inputs)." + GO_ON).format
    ask_rate_now = ("The fee rate is {} sat/vB, which is unusually high. The fastest current rate is {} sat/vB. "
                    "The miner fee would be {:,} sats ({}% of the inputs)." + GO_ON).format
    ask_tip = ("The tip is {:,} sats, {}% of the inputs." + GO_ON).format

    # name, dialogs expected (complete text, in order), outputs built (None = nothing), form.
    # Form: coins, kind (script of the coins), to [(address kind, amount)], tip (custom sats),
    # preset, rate ("fast" = click that preset), wif, decline (which question gets "no"),
    # summary (of the tip), net, fastest (the fetched rate; None = the fetch failed). A case
    # about another question at 300 to 1000 sat/vB is on testnet, where that rate is not unusual.
    M, big = 1000000, 10000000
    three = dict(coins=[big], to=[("wpkh", 5000000)], tip=600000, rate=1001)
    three_said = [ask_rate(1001, 4400000, "44.00"), ask_fee(4400000, "44.00", 141141), ask_tip(600000, "6.00")]
    cases = [
        ("normal sweep", [], [98728, 990], {}),
        ("destination address forgotten", ["Output #1 has 98,728 sats but no address. Enter the destination address."],
         None, dict(to=[("", W)])),
        ("tip uses up the coin", [wipe_nothing], None, dict(coins=[5200], tip=5000)),
        ("nothing filled in", ["Enter the address to send to first."], None, dict(to=[("", NONE)])),
        ("address with a blank amount", [receives_nothing(1)], None, dict(to=[("wpkh", NONE)])),
        ("address with amount 0", [receives_nothing(2)], None, dict(to=[("wpkh", W), ("wpkh", "0")])),
        ("empty extra row", [], [98666, 990], dict(to=[("wpkh", W), ("", NONE)])),
        # A preset tip too small to relay is dropped; a custom one is refused
        ("20,000 sat coin, preset tip", [], [19780], dict(coins=[20000], summary="No tip")),
        ("0.99% is 293 sats", [], [29476], dict(coins=[29696], summary="No tip")),
        ("0.99% is 294 sats", [], [29121, 294], dict(coins=[29697], summary="294 sats | 0.99%")),
        ("0.1% is 293 sats", [], [293779], dict(coins=[293999], preset="0.1", summary="No tip")),
        ("0.1% is 294 sats", [], [293424, 294], dict(coins=[294000], preset="0.1", summary="294 sats | 0.10%")),
        ("custom tip of 1", [tip_dust(1)], None, dict(tip=1)),
        ("custom tip of 293", [tip_dust(293)], None, dict(tip=293)),
        ("custom tip of 294", [], [99424, 294], dict(tip=294)),
        ("custom tip of 0", [], [99780], dict(tip=0)),
        ("tip of exactly 5%", [], [94718, 5000], dict(tip=5000)),
        ("tip above 5%, accepted", [ask_tip(5001, "5.00")], [94717, 5001], dict(tip=5001)),
        ("tip above 5%, declined", [ask_tip(5001, "5.00")], None, dict(tip=5001, decline=0)),
        # The fee question: 1000 sats over, then half the estimate, then 10,000 sats
        ("half the coin is not assigned", [ask_fee(49010, "49.01", 282)], None, dict(to=[("wpkh", 50000)], decline=0)),
        ("fee 1000 over", [], [98780], dict(tip=0, to=[("wpkh", 98780)])),
        ("fee 1001 over", [ask_fee(1221, "1.22", 220)], [98779], dict(tip=0, to=[("wpkh", 98779)])),
        ("fee half over", [], [91750], dict(tip=0, rate=50, to=[("wpkh", 91750)])),
        ("fee more than half over", [ask_fee(8251, "8.25", 5500)], [91749], dict(tip=0, rate=50, to=[("wpkh", 91749)])),
        ("fee 10,000 over", [], [935000], dict(coins=[M], tip=0, rate=500, net="testnet", to=[("wpkh", 935000)])),
        ("fee 10,001 over", [ask_fee(65001, "6.50", 55000)], [934999], dict(coins=[M], tip=0, rate=500, net="testnet", to=[("wpkh", 934999)])),
        # With two addresses the questions name the box by its other label
        ("two addresses, half the coin is not assigned", [ask_fee(49010, "49.01", 344).replace("Send everything", "Send the rest")], None,
         dict(to=[("wpkh", 30000), ("wpkh", 20000)], decline=0)),
        ("two addresses, fee above 25%", [ask_share_wipe(14101, "32.05", 100, 14100).replace("Send everything", "Send the rest")], [20000, 9899],
         dict(coins=[44000], tip=0, rate=100, to=[("wpkh", 20000), ("wpkh", 9899)])),
        # Taproot inputs are 58 vB, not 68: Wipe pays no more than the rate, and the
        # 10,000 sats that may stay unassigned count from that lower fee
        ("20 Taproot coins, Wipe", [], [334390, 3960], dict(coins=[20000] * 20, kind="tr", rate=50)),
        ("21 Taproot coins, Wipe", [], [351292, 4158], dict(coins=[20000] * 21, kind="tr", rate=50)),
        ("100 Taproot coins, Wipe", [], [925497, 9900], dict(coins=[10000] * 100, kind="tr", rate=11)),
        ("21 Taproot coins, fee 10,000 over", [], [347000],
         dict(coins=[20000] * 21, kind="tr", tip=0, rate=50, to=[("wpkh", 347000)])),
        ("21 Taproot coins, fee 10,001 over", [ask_fee(73001, "34.76", 63000)], [136999],
         dict(coins=[10000] * 21, kind="tr", tip=0, rate=50, to=[("wpkh", 136999)])),
        ("fee rate 1000", [], [9760000, 99000], dict(coins=[big], rate=1000, net="testnet")),
        ("fee rate 1001, accepted", [ask_rate(1001, 141141, "1.41")], [9759859, 99000], dict(coins=[big], rate=1001)),
        ("fee rate 1001, declined", [ask_rate(1001, 141141, "1.41")], None, dict(coins=[big], rate=1001, decline=0)),
        # A mistyped rate below 1000: Wipe pays the estimate, so only the fee's share tells
        ("Wipe at 700, accepted", [ask_share(77000, "77.00", 700)], [23000], dict(tip=0, rate=700, net="testnet")),
        ("Wipe at 700, declined", [ask_share(77000, "77.00", 700)], None, dict(tip=0, rate=700, net="testnet", decline=0)),
        ("Wipe, fee exactly 25%", [], [33000], dict(coins=[44000], tip=0, rate=100)),
        ("fee exactly 25%", [], [33000], dict(coins=[44000], tip=0, rate=100, to=[("wpkh", 33000)])),
        ("fee one sat above 25%", [ask_share_wipe(11001, "25.00", 100, 11000)], [32999],
         dict(coins=[44000], tip=0, rate=100, to=[("wpkh", 32999)])),
        ("fee above 25% and tip above 5%", [ask_share(42300, "42.30", 300), ask_tip(6000, "6.00")], [51700, 6000],
         dict(tip=6000, rate=300, net="testnet")),
        ("rate above 1000 and fee above 25%: one fee question", [ask_rate(1001, 110110, "55.05")], [89890],
         dict(coins=[200000], tip=0, rate=1001)),
        ("three questions, all accepted", three_said, [5000000, 600000], three),
        *[(f"three questions, no to #{i + 1}", three_said[:i + 1], None, dict(three, decline=i)) for i in range(3)],
        # Private keys only: Create would also sign and finalize
        ("WIF, normal sweep", [], [98728, 990], dict(wif=True)),
        ("WIF, amount 1e5", [no_digits("Output #1")], None, dict(wif=True, to=[("wpkh", "1e5")])),
        ("WIF, custom tip of 293", [tip_dust(293)], None, dict(wif=True, tip=293)),
        ("WIF, Wipe at 700, declined", [ask_share(77000, "77.00", 700)], None, dict(wif=True, tip=0, rate=700, net="testnet", decline=0)),
        ("WIF, Wipe at 700, accepted", [ask_share(77000, "77.00", 700)], [23000], dict(wif=True, tip=0, rate=700, net="testnet")),
        ("WIF, fee question declined", [ask_fee(1221, "1.22", 220)], None, dict(wif=True, tip=0, to=[("wpkh", 98779)], decline=0)),
        ("WIF, fee question accepted", [ask_fee(1221, "1.22", 220)], [98779], dict(wif=True, tip=0, to=[("wpkh", 98779)])),
    ]
    # A mistyped rate: above 3 times the fastest one and above 10, always above 200, or above 100 when none is known
    one = dict(coins=[M], tip=0)
    def at(rate, *says, **form):
        built = None if "decline" in form else [M - math.ceil(110 * rate)]
        return list(says), built, dict(one, rate=rate, **form)
    cases += [(f"typed rate, {name}", *case) for name, case in [
        ("none known, 100", at(100)),
        ("none known, 100.5", at(100.5, ask_rate(100.5, 11055, "1.11"))),
        ("none known, 101, declined", at(101, ask_rate(101, 11110, "1.11"), decline=0)),
        ("fastest 3, 10", at(10, fastest=3)),
        ("fastest 3, 10.5", at(10.5, ask_rate_now(10.5, 3, 1155, "0.12"), fastest=3)),
        ("fastest 20, 60", at(60, fastest=20)),
        ("fastest 20, 61", at(61, ask_rate_now(61, 20, 6710, "0.67"), fastest=20)),
        ("fastest 20, 61, WIF, declined", at(61, ask_rate_now(61, 20, 6710, "0.67"), fastest=20, wif=True, decline=0)),
        ("fastest 66, 198", at(198, fastest=66)),
        ("fastest 66, 199", at(199, ask_rate_now(199, 66, 21890, "2.19"), fastest=66)),
        ("fastest 67, 200", at(200, fastest=67)),
        ("fastest 67, 201", at(201, ask_rate_now(201, 67, 22110, "2.21"), fastest=67)),
        ("fastest 400, 200", at(200, fastest=400)),
        ("fastest 400, 201", at(201, ask_rate_now(201, 400, 22110, "2.21"), fastest=400)),
        ("fastest 400, 1001", at(1001, ask_rate_now(1001, 400, 110110, "11.01"), fastest=400)),
        ("testnet, 1000", at(1000, net="testnet")),
        ("testnet, fastest 1, 1000", at(1000, net="testnet", fastest=1)),
        ("testnet, 1001", at(1001, ask_rate(1001, 110110, "11.01"), net="testnet")),
        ("regtest, 1000", at(1000, net="regtest")),
        ("fastest 3 and a fee above 25%: one question",
         ([ask_rate_now(300, 3, 33000, "33.00")], [67000], dict(tip=0, rate=300, fastest=3))),
    ]]
    def fees(fast, medium, slow):  # text, because 1e999 is a legal JSON number
        return f'{{"fastestFee": {fast}, "halfHourFee": {medium}, "hourFee": {slow}}}'
    # A backend wrong in every tier; rate None: nothing clicked or typed
    slow_900 = dict(coins=[100000000], wif=True, rate=None, fastest=900, fees=fees(900, 900, 900))
    cases += [("fast preset at 900, which is the fastest rate, declined", [ask_rate_now(900, 900, 99000, "9.90")], None,
               dict(one, rate="fast", fastest=900, decline=0)),
              ("fast preset at 1100: a backend can be wrong", [ask_rate(1100, 121000, "12.10")], [M - 121000],
               dict(one, rate="fast", fastest=1100)),
              ("fast preset at 60", [], [M - 6600], dict(one, rate="fast", fastest=60)),
              ("slow rate of 900 applied at load, declined", [ask_rate_now(900, 900, 126900, "0.13")], None,
               dict(slow_900, decline=0)),
              ("slow rate of 900 applied at load, accepted", [ask_rate_now(900, 900, 126900, "0.13")],
               [98883100, 990000], slow_900),
              ("rates 300, 300, 900: Slow is 300, applied at load and asked about", [ask_rate_now(300, 300, 42300, "0.04")],
               [98967700, 990000], dict(slow_900, fastest=300, fees=fees(300, 300, 900))),
              ("rates 2, 2, 900: Slow is 2", [], [99009718, 990000], dict(slow_900, fastest=2, fees=fees(2, 2, 900))),
              ("slow rate of 40 applied at load, fastest 60", [], [M - 4400], dict(one, wif=True, rate=None, fastest=60, fees=fees(60, 50, 40))),
              ("typed rate, fastest 1000, 900", *at(900, ask_rate_now(900, 1000, 99000, "9.90"), fastest=1000)),
              ("typed rate, fastest 1001 counts as none known, 900", *at(900, ask_rate(900, 99000, "9.90"), fastest=1001)),
              ("typed rate, fastest 300000 counts as none known, 900, declined",
               *at(900, ask_rate(900, 99000, "9.90"), fastest=300000, decline=0)),
              ("typed rate, fastest 1e999 is no answer, 900, declined",
               *at(900, ask_rate(900, 99000, "9.90"), fees=fees("1e999", 2, 1), decline=0))]
    for bad in ("1e5", "1.5", "-5", "typed e"):
        cases += [
            (f"amount {bad}", [no_digits("Output #1")], None, dict(to=[("wpkh", bad)])),
            (f"amount {bad} without address", [no_digits("Output #2")], None, dict(to=[("wpkh", W), ("", bad)])),
            (f"tip {bad}", [no_digits("Tip")], None, dict(tip=bad)),
        ]
    for kind, limit, fee in [("pkh", 546, 288), ("sh", 540, 284), ("wpkh", 294, 282), ("wsh", 330, 306), ("tr", 330, 306),
                             ("v2", 330, 306), ("v2, 2 bytes,", 240, 246), ("v2, 40 bytes,", 354, 322)]:
        cases += [
            (f"{kind} output of {limit}", [], [limit, 100000 - fee - limit], dict(tip=0, to=[(kind, limit), ("wpkh", W)])),
            (f"{kind} output of {limit - 1}", [dust(1, limit - 1, limit)], None, dict(tip=0, to=[(kind, limit - 1), ("wpkh", W)])),
        ]
    cases += [("Wipe leaves 294", [], [294], dict(coins=[349], rate=0.5)),
              ("Wipe leaves 293", [dust_wipe(1, 293)], None, dict(coins=[513])),
              ("second output, Wipe, leaves 293", [dust_wipe(2, 293)], None,
               dict(tip=0, to=[("wpkh", 99425), ("wpkh", W)]))]
    # One input at 100 sat/vB: the fee is the estimate plus half of it, then 1 sat more
    for kind, estimate in [("pkh", 19000), ("sh", 13300), ("tr", 10000), ("wsh", 19000)]:
        fee = estimate * 3 // 2
        form = dict(coins=[M], kind=kind, tip=0, rate=100)
        cases += [
            (f"{kind} coin, fee half over", [], [M - fee], dict(form, to=[("wpkh", M - fee)])),
            (f"{kind} coin, fee more than half over", [ask_fee(fee + 1, f"{(fee + 1) / M * 100:.2f}", estimate)],
             [M - fee - 1], dict(form, to=[("wpkh", M - fee - 1)])),
        ]

    def open_form(form):
        """A new page with the form filled in, the dialogs it shows, and which of them get "no"."""
        form = {"coins": [100000], "kind": "wpkh", "to": [("wpkh", W)], "tip": None, "preset": None,
                "rate": 2, "wif": False, "decline": None, "summary": None, "net": "mainnet", "fastest": None, "fees": None, **form}
        answer = form["fees"] or (fees(form["fastest"], 1, 1) if form["fastest"] else None)
        gp = page.context.new_page()
        gp.route("https://mempool.space/**", lambda route, req: route.fulfill(
            status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"}, body=answer)
            if answer and req.url.endswith("/v1/fees/recommended") else route.abort())
        gp.add_init_script("window.__TEST_MODE__ = true;")
        said, no = [], [form["decline"]]
        def reply(d):
            said.append(d.message)
            d.dismiss() if len(said) - 1 in no else d.accept()
        on_dialog(gp, reply)
        gp.goto(page.url)
        gp.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
        gp.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups
        gp.select_option("#network", form["net"])
        want = f"Fast: {form['fastest'] or 'N/A'}"
        gp.wait_for_function("([t, any]) => { const l = document.querySelector('.fee-preset').textContent;"
                             " return any ? !l.endsWith('--') : l === t; }", arg=[want, bool(form["fees"])], timeout=15000)
        if form["fees"]:
            label = gp.text_content(".fee-preset")
            test(f"setup, fee answer {form['fees']}: {want}", label == want, label)
        if form["rate"] == "fast":
            gp.click('.fee-preset[data-speed="fast"]')
        elif form["rate"] is not None:
            gp.fill("#feeRate", str(form["rate"]))
        gp.evaluate("""form => {
          window._worked = 0;  // inputs added to a PSBT, and signatures
          for (const f of ['addInput', 'signInput']) {
            const proto = window._bitcoin.Psbt.prototype, real = proto[f];
            proto[f] = function (...a) { window._worked++; return real.apply(this, a); };
          }
          const put = (e, v) => {
            if (v === 'typed e') { e.dataset.type = 'e'; v = ''; }  // needs real keys, below
            e.value = v; e.dispatchEvent(new Event('input', { bubbles: true }));
          };
          const b = window._bitcoin, net = window._fn.getSelectedNetwork();
          const key = window._ECPair.makeRandom({ network: net });
          const g = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
          const scripts = {
            pkh: '76a914' + '11'.repeat(20) + '88ac', sh: 'a914' + '11'.repeat(20) + '87',
            wpkh: '0014' + '11'.repeat(20), wsh: '0020' + '11'.repeat(32), tr: '5120' + g,
          };
          const address = kind => kind === '' ? '' : kind.startsWith('v2')
            ? b.address.toBech32(new Uint8Array(parseInt(kind.slice(4)) || 32).fill(17), 2, net.bech32)
            : b.address.fromOutputScript(window._Buffer.from(scripts[kind], 'hex'), net);
          // Create refuses legacy coins without their previous transaction, so those get a real one.
          let txid = 'ab'.repeat(32);
          if (['pkh', 'sh'].includes(form.kind)) {
            const prev = new b.Transaction();
            prev.addInput(new Uint8Array(32).fill(3), 0);
            form.coins.forEach(sats => prev.addOutput(window._Buffer.from(scripts[form.kind], 'hex'), BigInt(sats)));
            txid = prev.getId();
            window._fn.rawTxCache.set(txid, prev.toHex());
          }
          form.coins.forEach((sats, i) => {
            document.getElementById('addInputButton').click();
            const r = [...document.querySelectorAll('[data-utxo]')].pop(), f = r.querySelectorAll('input');
            put(f[0], txid); put(f[1], i); put(f[2], sats);
            put(r.querySelector('.script-input'), form.wif
              ? window._Buffer.from(b.payments.p2wpkh({ pubkey: key.publicKey }).output).toString('hex') : scripts[form.kind]);
            if (form.wif) put(r.querySelector('.wif-key'), key.toWIF());
          });
          form.to.forEach(([kind, amount], i) => {
            if (i > 0) window._fn.addOutput();
            const r = [...document.querySelectorAll('[data-output]')].pop();
            put(r.querySelector('.output-address'), address(kind));
            const wipe = r.querySelector('.output-wipe');
            if (wipe.checked !== (amount === null)) wipe.click();
            if (amount !== null) put(r.querySelector('.output-value'), amount);
          });
          if (form.preset) document.querySelector(`.tip-preset[data-pct="${form.preset}"]`).click();
          if (form.tip !== null) put(document.getElementById('tipSats'), form.tip);
          window._fn.setLocktimeMode('none');
          document.getElementById('softwareSignerOverride').checked = true;
          const create = document.getElementById('createPsbt'), run = create.onclick;
          create.onclick = async e => { await run(e); window._createDone = true; };
        }""", form)
        return gp, said, no, form

    def create(gp, wif=False):
        """Clicks Create; returns the amounts of what it made, None for nothing."""
        gp.evaluate("() => { window._createDone = false; }")
        gp.click("#createPsbt")
        gp.wait_for_function("() => window._createDone", timeout=15000)
        return gp.evaluate("""wif => {
          const shown = id => document.getElementById(id).style.display !== 'none';
          const sats = list => list.map(o => Number(o.value));
          const text = id => document.getElementById(id).textContent.trim();
          const signed = shown('wifSignResult') || text('wifSignedTxHex') !== ''
            || !document.getElementById('cardBroadcast').classList.contains('hidden');
          if (wif && signed) return sats(window._bitcoin.Transaction.fromHex(text('wifSignedTxHex')).outs);
          if (signed) return 'signed';
          return shown('psbtResult') ? sats(window._bitcoin.Psbt.fromHex(text('psbtHex')).txOutputs) : null;
        }""", wif)

    for name, says, outs, form in cases:
        gp, said, _, form = open_form(form)
        if gp.query_selector("[data-type]"):
            gp.locator("[data-type]").press_sequentially("e")
        typed = gp.evaluate("() => [...document.querySelectorAll('.output-value, #tipSats')].map(e => e.value)")
        summary = gp.text_content("#tipSummary")
        got = create(gp, form["wif"])
        kept = gp.evaluate("() => [...document.querySelectorAll('.output-value, #tipSats')].map(e => e.value)") == typed
        worked = gp.evaluate("() => window._worked") > 0
        test(f"create, {name}", got == outs and said == says and kept and form["summary"] in (None, summary)
             and worked == (outs is not None), f"outputs={got} said={said} kept={kept} summary={summary} worked={worked}")
        gp.close()

    # The size behind the fee, Wipe and the questions; the fee line; Wipe follows what changes the size
    gp, said, _, _ = open_form(dict(coins=[160000] * 3, rate=5))
    line = lambda: gp.text_content("#feeCalc")
    wipe_value = lambda: int(gp.input_value(".output-value"))
    test("fee line with Wipe: size, fee and share, nothing unassigned",
         line() == "Estimated fee: 1,385 sats (277 vB, 0.29%)", line())
    test("fee line equals what Wipe pays", 480000 - wipe_value() - 4752 == 1385, f"{wipe_value()}")
    p2tr = gp.evaluate("""() => window._bitcoin.address.toBech32(window._Buffer.from(
      '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'), 1, 'bc')""")
    p2wpkh, before = gp.input_value(".output-address"), wipe_value()
    gp.fill(".output-address", p2tr)
    test("Wipe follows the address: P2TR costs 12 vB more", before - wipe_value() == 60, f"{before} {wipe_value()}")
    gp.fill(".output-address", p2wpkh)
    test("Wipe follows the address back", wipe_value() == before, f"{before} {wipe_value()}")
    script = gp.locator("[data-utxo] .script-input").first
    for spk, more in (("76a914" + "11" * 20 + "88ac", 80), ("a914" + "11" * 20 + "87", 23), ("5120" + "11" * 32, -10),
                      ("", 0), ("0020" + "11" * 32, 80)):
        script.fill(spk)
        # 276.5 vB before rounding; next to SegWit inputs a P2PKH input adds a quarter
        want = math.ceil(276.5 + more + (0.25 if spk.startswith("76") else 0)) * 5
        paid = 480000 - 4752 - wipe_value()
        test(f"Wipe follows a manual row's script ({spk[:4] or 'empty'})", paid == want, f"{paid} {want}")
    script.fill("0014" + "11" * 20)
    gp.locator(".output-wipe").click()
    gp.fill(".output-value", "400000")
    test("fee line names money no output claims",
         line() == "Estimated fee: 1,385 sats (277 vB, 0.29%) | Unassigned: 73,863 sats", line())
    for amount in ("473863", "474000", "480000"):
        gp.fill(".output-value", amount)
        test(f"fee line, output of {amount}: nothing unassigned", line() == "Estimated fee: 1,385 sats (277 vB, 0.29%)", line())
    test("the fee line changes no typed amount", gp.input_value(".output-value") == "480000" and said == [], f"{said}")
    sizes = gp.evaluate("""() => {
      const F = window._fn, out = [], add = (id, html, n) => {
        document.getElementById(id).innerHTML = html.repeat(n);
        out.push(F.estimateVsize ? F.estimateVsize() : null);
      };
      document.querySelector('.tip-preset[data-pct="0"]').click();
      const row = '<div data-utxo><input><input><input value="1000"><input value="0014' + '11'.repeat(20) + '"></div>';
      add('utxoContainer', row, 252); add('utxoContainer', row, 253); add('utxoContainer', row, 1);
      const o = '<div data-output><input class="output-address"><input class="output-value"></div>';
      add('outputContainer', o, 252); add('outputContainer', o, 253); add('outputContainer', o, 0);
      return out;
    }""")
    test("size: a count above 252 takes 2 bytes more",
         sizes == [17178, 17248, 110, 7891, 7924, 110], f"{sizes}")
    gp.close()

    # Create succeeded, then a second one was declined: nothing new is signed, and
    # Broadcast still holds the first transaction and says that it is the old one
    gp, said, no, _ = open_form(dict(wif=True, tip=0, net="testnet"))
    posted = []
    gp.on("request", lambda req: posted.append(req.post_data) if req.method == "POST" else None)
    first = create(gp, True)
    signed = lambda: gp.evaluate("() => [window._fn.finalTxHex, document.getElementById('wifSignedTxHex').textContent]")
    old, asked = signed(), list(said)
    gp.click("#backToCreate")
    gp.fill("#feeRate", "700")
    said.clear()
    no[:] = [0]
    create(gp, True)
    test("create, second WIF Create declined: nothing signed, still on the Create card",
         first == [99780] and asked == [] and old[0] == old[1] != "" and signed() == old
         and said == [ask_share(77000, "77.00", 700)] and gp.is_visible("#cardCreate"), f"{first} {asked} {said}")
    said.clear()
    gp.click('.step[data-step="2"]')
    changed = ("The form changed after you created this transaction. Those changes are NOT in this transaction.\n\n"
               "To use the changed form, go back to step 1 and press \"Sign and review (nothing is sent yet)\".\n\n"
               "It will actually send 1 output, 99,780 sats:\n#1: 99,780 sats (0.0009978 BTC)\n" + gp.input_value(".output-address"))
    gp.click("#broadcastTx")
    gp.wait_for_timeout(300)
    test("create, second WIF Create declined: Broadcast names the first transaction, no sends nothing",
         gp.is_visible("#cardBroadcast") and said == [changed] and posted == [], f"{said} {posted}")
    said.clear()
    no.clear()
    gp.click("#broadcastTx")
    gp.wait_for_timeout(300)
    test("create, second WIF Create declined: Broadcast after yes sends the first transaction",
         said[:1] == [changed] and posted == [old[0]], f"{said} {posted}")
    gp.close()

    # An unusable fee answer is never applied: the other endpoint is asked, then manual entry
    gp = page.context.new_page()
    bodies = {"/v1/fees/recommended": fees(3, 2, 1), "/fee-estimates": ""}
    def fee_answer(route, req):
        body = next((b for end, b in bodies.items() if req.url.endswith(end)), None)
        if body is None:
            return route.abort()
        route.fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"}, body=body)
    gp.route("https://mempool.space/**", fee_answer)
    gp.add_init_script("window.__TEST_MODE__ = true;")
    gp.goto(page.url)
    gp.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    gp.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups
    gp.select_option("#network", "mainnet")
    def after_refresh():
        gp.fill("#feeRate", "")
        gp.evaluate("async () => { await window._fn.fetchFeeRates(); }")
        return gp.evaluate("() => [document.getElementById('feeRate').value, "
                           "...[...document.querySelectorAll('.fee-preset')].map(b => b.dataset.rate || b.textContent)]")
    test("control: a usable fee answer is applied", after_refresh() == ["1", "3", "2", "1"], f"{after_refresh()}")
    # A slower tier never costs more than a faster one, whichever endpoint answered
    for fast, medium, slow, want in ((300, 300, 900, [300, 300, 300]), (5, 9, 7, [5, 5, 5]), (5, 3, 4, [5, 3, 3]),
                                     (5, 9, 2, [5, 5, 2]), (30, 20, 10, [30, 20, 10])):
        want = [str(want[2]), *map(str, want)]
        bodies["/v1/fees/recommended"] = fees(fast, medium, slow)
        got = after_refresh()
        test(f"rates {fast}, {medium}, {slow}: no slower tier costs more", got == want, f"{got}")
        bodies["/v1/fees/recommended"] = "{}"
        bodies["/fee-estimates"] = f'{{"1": {fast - 0.5}, "3": {medium - 0.5}, "6": {slow - 0.5}}}'
        got = after_refresh()
        test(f"fee estimates {fast}, {medium}, {slow}: no slower tier costs more", got == want, f"{got}")
    for bad in ("0", "-5", '"20"', '"NaN"', "null", "1e999", "-1e999", "NaN"):
        for place in range(3):
            rates_sent = [30, 20, 10]
            rates_sent[place] = bad
            bodies["/v1/fees/recommended"] = fees(*rates_sent)
            bodies["/fee-estimates"] = '{"1": 8.5, "3": 6, "6": 4}'
            got = after_refresh()
            test(f"fee answer with {bad} at place {place + 1}: the other endpoint is used", got == ["4", "9", "6", "4"], f"{got}")
        bodies["/fee-estimates"] = f'{{"1": {bad}, "3": {bad}, "6": {bad}}}'
        got = after_refresh()
        test(f"both fee answers with {bad}: manual entry", got == ["", "Fast: N/A", "Med: N/A", "Slow: N/A"], f"{got}")
        bodies["/fee-estimates"] = f'{{"1": {bad}, "3": 6, "6": 4}}'
        got = after_refresh()
        test(f"fee estimates with {bad} for the next block: the next target is used",
             got == (["4", "6", "6", "4"] if bad != "NaN" else ["", "Fast: N/A", "Med: N/A", "Slow: N/A"]), f"{got}")
    gp.close()

    # Fee rates belong to one network and backend: switching clears them, a late answer is dropped
    gp = page.context.new_page()
    held, asked = [], []
    def hold_fees(route, req):
        if req.url.endswith("/v1/fees/recommended"):
            held.append(route)
        elif req.url.endswith("/fee-estimates"):
            asked.append(req.url)
            route.abort()
        elif req.url.endswith("/blocks/tip/height"):
            route.fulfill(status=200, content_type="text/plain", body="900000", headers={"Access-Control-Allow-Origin": "*"})
        else:
            route.abort()
    own = "http://127.0.0.1:19998/api"
    gp.route("https://mempool.space/**", hold_fees)
    gp.route(own + "/**", hold_fees)
    gp.add_init_script("window.__TEST_MODE__ = true;")
    said = []
    on_dialog(gp, lambda d: (said.append(d.message), d.accept()))
    gp.goto(page.url)
    gp.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    gp.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups

    def pending(where):
        """The oldest unanswered fee request to that backend, or None (a later check then fails)."""
        for _ in range(50):
            hit = [h for h in held if h.request.url.startswith(where + "/v1/")]
            if hit:
                held.remove(hit[0])
                return hit[0]
            gp.wait_for_timeout(50)
        return None

    def answer_fees(route, fast):
        if route is None:
            return
        if fast is None:
            route.fulfill(status=500, body="err", headers={"Access-Control-Allow-Origin": "*"})
        else:
            route.fulfill(status=200, content_type="application/json", headers={"Access-Control-Allow-Origin": "*"},
                          body=json.dumps({"fastestFee": fast, "halfHourFee": fast - 1, "hourFee": fast - 2}))
        gp.wait_for_timeout(250)

    shown = lambda: gp.evaluate("""() => [document.getElementById('feeRate').value,
      ...[...document.querySelectorAll('.fee-preset')].flatMap(b => [b.textContent, b.dataset.rate || null])]""")
    rates = lambda f, value: [str(value), f"Fast: {f}", str(f), f"Med: {f - 1}", str(f - 1), f"Slow: {f - 2}", str(f - 2)]
    none = lambda value, t: [str(value), f"Fast: {t}", None, f"Med: {t}", None, f"Slow: {t}", None]
    space, tnet = "https://mempool.space/api", "https://mempool.space/testnet4/api"
    late = pending(tnet)
    gp.select_option("#network", "mainnet")
    gp.wait_for_timeout(250)
    unused = [h for h in held if h.request.url.startswith(space)][:-1]  # the page load asked for mainnet too
    held[:] = [h for h in held if h not in unused]
    answer_fees(pending(space), 20)
    test("fee rates of the selected network are shown", shown() == rates(20, 18), f"{shown()}")
    answer_fees(late, 900)
    test("late fee answer of the previous network is dropped", shown() == rates(20, 18), f"{shown()}")
    gp.click('.fee-preset[data-speed="fast"]')
    gp.select_option("#network", "testnet")
    test("switching network clears the old rates, and the rate a preset had set", shown() == none("", "--"), f"{shown()}")
    late = pending(tnet)
    gp.select_option("#network", "mainnet")
    asked.clear()
    answer_fees(late, None)
    test("late fee failure of the previous network: ignored, no second request", shown() == none("", "--") and asked == [],
         f"{shown()} {asked}")
    answer_fees(pending(space), 30)
    test("the new rates arrive: the chosen preset is applied again", shown() == rates(30, 30), f"{shown()}")

    gp.fill("#feeRate", "7")
    gp.fill("#backendUrl", own)
    gp.click("#backendApply")
    gp.wait_for_function("() => document.getElementById('backendStatus').textContent.startsWith('Connected')", timeout=10000)
    test("switching backend clears the old rates, a typed rate stays", shown() == none(7, "--"), f"{shown()}")
    late = pending(own)
    gp.click("#backendResetBtn")
    answer_fees(late, 900)
    test("late fee answer of the previous backend is dropped", shown() == none(7, "--"), f"{shown()}")
    answer_fees(pending(space), 20)
    gp.click("#refreshFees")
    first = pending(space)
    gp.click("#refreshFees")
    answer_fees(pending(space), 25)
    answer_fees(first, None)
    test("an older failure does not replace a newer answer", shown() == rates(25, 7), f"{shown()}")
    gp.click("#refreshFees")
    answer_fees(pending(space), None)
    test("failed refresh: no rate is kept behind N/A", shown() == none(7, "N/A"), f"{shown()}")
    gp.click('.fee-preset[data-speed="fast"]')
    test("a preset without a rate does nothing", gp.input_value("#feeRate") == "7" and said == [], f"{said}")
    # Wipe follows a clicked preset at once
    gp.click("#refreshFees")
    answer_fees(pending(space), 25)
    gp.evaluate("""([spk, a]) => { document.querySelector('.tip-preset[data-pct="0"]').click();
      window._fn.addFetchedInput('ab'.repeat(32), 0, 100000, spk, a); window._fn.updateOutputPercentages(); }""",
                [P2WPKH_SCRIPT, MAINNET_P2WPKH])
    gp.fill("#feeRate", "7")
    gp.click('.fee-preset[data-speed="fast"]')
    test("Wipe follows a clicked preset", gp.input_value(".output-value") == str(100000 - 110 * 25), gp.input_value(".output-value"))
    for route in unused + held:  # an open request at close prints a traceback
        route.abort()
    gp.wait_for_timeout(100)
    gp.close()

    # The preset tip follows the coins across 294 sats, both ways
    gp, said, _, _ = open_form(dict(coins=[29696]))
    built = [create(gp)]
    gp.click("#addInputButton")
    fields = gp.locator("[data-utxo]").last.locator("input")
    fields.nth(0).fill("cd" * 32)
    fields.nth(1).fill("0")
    fields.nth(2).fill("1000")
    gp.locator("[data-utxo] .script-input").last.fill(P2WPKH_SCRIPT)
    built.append(create(gp))
    gp.locator("[data-utxo] .remove").last.click()
    built.append(create(gp))
    test("create, preset tip crosses 294 when a coin is added and removed",
         built == [[29476], [29975, 303], [29476]] and said == [], f"{built} {said}")
    gp.close()

    section("45e. Layout polish")
    ui = page.context.new_page()
    ui.set_viewport_size({"width": 390, "height": 844})
    ui.add_init_script("window.__TEST_MODE__ = true;")
    ui.route("https://mempool.space/**", lambda route, req: route.abort())
    ui.goto(page.url)
    ui.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    ui.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups
    ui.select_option("#network", "mainnet")
    ui_addr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    ui_tr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    sideways = "() => document.documentElement.scrollWidth > innerWidth"

    def echo(box, under):
        return ui.evaluate("""([b, u]) => {
          const i = document.querySelector(b), e = document.querySelector(u);
          return { shown: getComputedStyle(e).display !== 'none' && e.offsetHeight > 0, text: e.textContent,
                   value: i.value, whole: e.scrollWidth <= e.clientWidth, font: getComputedStyle(e).fontFamily };
        }""", [box, under])

    ui.fill(".output-address", ui_tr)
    dest = echo(".output-address", ".output-address + .full-address")
    test("phone: a destination too long for its box is shown in full below it",
         dest["shown"] and dest["text"] == ui_tr and dest["whole"] and "Courier" in dest["font"], f"{dest}")
    tip = echo("#tipAddress", "#tipAddressFull")
    test("phone: the tip address is readable in full",
         tip["shown"] and tip["text"] == tip["value"] != "" and tip["whole"], f"{tip}")
    ui.fill(".output-address", "bc1qshort")
    test("a destination that fits its box is not repeated", not echo(".output-address", ".output-address + .full-address")["shown"])
    ui.fill(".output-address", ui_tr)

    ui.set_viewport_size({"width": 320, "height": 844})
    test("phone: the fetch placeholder fits its box", ui.evaluate("""() => {
      const i = document.getElementById('fetchAddress'), s = getComputedStyle(i), c = document.createElement('canvas').getContext('2d');
      c.font = getComputedStyle(i, '::placeholder').fontSize + ' ' + s.fontFamily;
      return c.measureText(i.placeholder).width <= i.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight);
    }"""))
    for width in (320, 360, 390, 820, 1280):
        ui.set_viewport_size({"width": width, "height": 844})
        fits = ui.evaluate("""() => { const v = document.querySelector('.output-value'), was = [v.value, v.disabled];
          v.disabled = false; v.value = '123456789012';
          const x = document.querySelector('[data-output] .remove').getBoundingClientRect(), r = v.getBoundingClientRect();
          const seen = [v.scrollWidth <= v.clientWidth, x.left >= r.right && x.top < r.bottom && x.bottom > r.top];
          [v.value, v.disabled] = was; return seen; }""")
        test(f"{width}px: an amount of 12 digits is not cut, and the remove button is beside it", fits == [True, True], f"{fits}")

    # Coins: [x and y of the text, the amount and the remove button, and the button's distance from the right edge]
    ui.evaluate("""(a) => [150000, 123456789].forEach((sats, i) =>
      window._fn.addFetchedInput('ab'.repeat(32), i, sats, '0014' + '11'.repeat(20), a, null))""", ui_addr)
    COINS = """(old) => { const s = document.head.appendChild(document.createElement('style'));
      if (old) s.textContent = '.utxo-fetched-row { justify-content: normal !important; }';
      const seen = [...document.querySelectorAll('.utxo-fetched-row')].map(row => { const r = row.getBoundingClientRect();
        const parts = [...row.children].map(e => e.getBoundingClientRect());
        return { at: parts.map(p => [p.left, p.top, p.width]), gap: Math.round(r.right - parts[2].right), wraps: parts[2].top >= parts[1].bottom }; });
      s.remove(); return seen; }"""
    for width in (360, 390):
        ui.set_viewport_size({"width": width, "height": 844})
        (small, large), (old_small, old_large) = ui.evaluate(COINS, False), ui.evaluate(COINS, True)
        test(f"{width}px: the remove button of a coin is at the right edge, with 6 and with 9 digits",
             [small["gap"], large["gap"]] == [0, 0], f"{small} {large}")
        test(f"{width}px: a coin of 6 digits looks as before, on one line", small == old_small and not small["wraps"], f"{small} {old_small}")
        if width == 360:
            test("360px: control: the button of the 9 digits wraps, and without the rule it is at the left",
                 large["wraps"] and old_large["gap"] > 100, f"{large} {old_large}")
    for _ in range(2):
        ui.click("[data-utxo] .remove")

    # The label of the Wipe box: one address, or several. Also [placeholder of the ticked row, ticked rows, amounts]
    LABELS = """() => { const rows = [...document.querySelectorAll('#outputContainer [data-output]')];
      const on = rows.filter(r => r.querySelector('.output-wipe').checked);
      return [rows.map(r => r.querySelector('.wipe-label').textContent), on.map(r => r.querySelector('.output-value').placeholder), on.map(r => rows.indexOf(r))]; }"""
    # Where the first row's parts are, and how far under the last row the button for another one is
    PLACES = """(old) => { const s = document.head.appendChild(document.createElement('style'));
      if (old) s.textContent = '.wipe-text::after { content: none !important; }';
      const box = e => { const r = e.getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(n => Math.round(n * 10) / 10); };
      const rows = [...document.querySelectorAll('#outputContainer [data-output]')];
      const seen = { first: ['.output-address', '.output-value', '.output-wipe', '.remove'].map(q => box(rows[0].querySelector(q))),
        under: Math.round(document.getElementById('addOutputButton').getBoundingClientRect().top - rows.at(-1).getBoundingClientRect().bottom) };
      s.remove(); return seen; }"""
    ONE, TWO = [["Send everything"], ["(all)"], [0]], [["Send the rest"] * 2, ["(the rest)"], [0]]
    for width in (360, 390, 820, 1280):
        ui.set_viewport_size({"width": width, "height": 844})
        ui.wait_for_timeout(50)
        one, at_one, narrow_one = ui.evaluate(LABELS), ui.evaluate(PLACES, False), ui.evaluate(PLACES, True)
        ui.click("#addOutputButton")
        two, at_two, narrow_two = ui.evaluate(LABELS), ui.evaluate(PLACES, False), ui.evaluate(PLACES, True)
        wide = ui.evaluate(sideways)
        ui.click("[data-output]:last-child .remove")
        back, at_back = ui.evaluate(LABELS), ui.evaluate(PLACES, False)
        test(f"{width}px: one address: Send everything; two: both say Send the rest; one again: back", [one, two, back] == [ONE, TWO, ONE], f"{one} {two} {back}")
        test(f"{width}px: nothing in the first row moves when its label changes", at_one == at_two == at_back and not wide, f"{at_one} {at_two} {at_back}")
        if width >= 820:
            test(f"{width}px: control: without the reserved width the row moves", narrow_one["first"] != narrow_two["first"], f"{narrow_one} {narrow_two}")
    fits = ui.evaluate("""() => { const i = document.querySelector('.output-value'), s = getComputedStyle(i);
      const c = document.createElement('canvas').getContext('2d'); c.font = getComputedStyle(i, '::placeholder').fontSize + ' ' + s.fontFamily;
      return [i.offsetWidth, c.measureText('(the rest)').width, i.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight)]; }""")
    test("the placeholder for the rest fits the 152 px box", fits[0] == 152 and fits[1] <= fits[2], f"{fits}")
    # Ticking the second row, and removing the ticked or the first row
    ui.click("#addOutputButton")
    ui.click("[data-output]:last-child .output-wipe")
    second = ui.evaluate(LABELS)
    ui.click("[data-output]:first-child .remove")
    test("the second row ticked, then the first removed: the label follows, the tick stays",
         [second, ui.evaluate(LABELS)] == [[["Send the rest"] * 2, ["(the rest)"], [1]], ONE], f"{second} {ui.evaluate(LABELS)}")
    ui.click("#addOutputButton")
    before = ui.evaluate(LABELS)
    asked = []
    on_dialog(ui, lambda d: (asked.append(d.message), d.accept()))
    ui.click('#stepIndicator .step[data-step="1"]')
    ui.wait_for_function("() => document.querySelectorAll('#outputContainer [data-output]').length === 1", timeout=5000)
    test("a reset with two addresses: one question, then one row that says Send everything",
         [before, ui.evaluate(LABELS)] == [TWO, ONE] and len(asked) == 1 and asked[0].startswith("Clear the page and start again?"),
         f"{asked} {before} {ui.evaluate(LABELS)}")
    ui.fill(".output-address", ui_tr)
    ui.set_viewport_size({"width": 390, "height": 844})

    ui.click("#addInputButton")
    manual = """() => { const r = document.querySelector('[data-utxo]'), l = r.querySelector('.script-label'),
      sats = r.querySelector('input[placeholder=sats]');
      return { label: getComputedStyle(l).display !== 'none', gap: sats.parentElement.getBoundingClientRect().right - sats.getBoundingClientRect().right }; }"""
    empty_row = ui.evaluate(manual)
    ui.fill("[data-utxo] .script-input", P2WPKH_SCRIPT)
    test("manual row: Address: waits for a script, sats fills its line",
         not empty_row["label"] and ui.evaluate(manual)["label"] and abs(empty_row["gap"]) < 1, f"{empty_row}")
    ui.click("[data-utxo] .remove")

    ui.evaluate("""([a, tr]) => {
      window._fn.addFetchedInput('ab'.repeat(32), 4294967295, 2100000000000000, '0014' + '11'.repeat(20), tr,
        { xpub: 'x', path: "m/84'/0'/0'/0/0", pubkey: '02' + '11'.repeat(32) });
      window._fn.addFetchedInput('cd'.repeat(32), 1, 5000, '0014' + '11'.repeat(20), a, null, 'not-a-real-key');
    }""", [ui_addr, ui_tr])
    for width in (320, 390):
        ui.set_viewport_size({"width": width, "height": 844})
        cut = ui.evaluate("""() => [...document.querySelectorAll('.utxo-fetched-addr, .utxo-txid, .utxo-txid b')]
          .filter(e => (e.clientWidth && e.scrollWidth > e.clientWidth)
            || e.getBoundingClientRect().right > e.closest('.utxo-fetched').getBoundingClientRect().right)
          .map(e => e.className + ' ' + e.tagName + ' ' + e.scrollWidth + '/' + e.clientWidth)""")
        test(f"{width}px: coin cards cut neither the address nor the output number", cut == [], f"{cut}")
    ui.set_viewport_size({"width": 390, "height": 844})
    marks = ui.evaluate("""() => {
      const [hw, key] = document.querySelectorAll('[data-utxo]');
      const x = (row, s) => row.querySelector(s).getBoundingClientRect().left - row.querySelector('.utxo-fetched-row').getBoundingClientRect().left;
      const probe = document.body.appendChild(document.createElement('i')); probe.style.color = 'var(--success)';
      const success = getComputedStyle(probe).color; probe.remove();
      return { colours: [...document.querySelectorAll('[data-utxo] .toggle-check')].map(m => getComputedStyle(m).color === success),
               text: hw.querySelector('.hw-toggle').textContent, keyOnly: x(key, '.wif-toggle'), hw: x(hw, '.hw-toggle') };
    }""")
    test("check marks are plain, in the success colour, and still in the toggle text",
         len(marks["colours"]) >= 2 and all(marks["colours"]) and marks["text"].startswith("\u2714\ufe0e Hardware wallet details"), f"{marks}")
    test("a key-only card's toggle lines up with the others", abs(marks["keyOnly"] - marks["hw"]) < 1, f"{marks}")

    ui.evaluate("(z) => { window._fn.openHdImport(z); }", ZPUB84)
    ui.wait_for_selector("#hdAddrList .hd-addr")
    for width in (320, 390):
        ui.set_viewport_size({"width": width, "height": 844})
        cut = ui.evaluate("""() => [...document.querySelectorAll('#hdAddrList .hd-addr')].filter(e =>
          e.scrollWidth > e.clientWidth + 1 || e.getBoundingClientRect().right > e.parentElement.getBoundingClientRect().right).length""")
        test(f"{width}px: the HD list shows whole addresses", cut == 0 and not ui.evaluate(sideways), f"{cut}")
    ui.click("#hdImportClose")

    spacing = ui.evaluate("""() => {
      const box = s => document.querySelector(s).getBoundingClientRect();
      return { intro: box('#utxoFetchGroup').top - box('#cardCreate .intro').bottom - box('#cardCreate h3').height,
               outputs: box('#outputsHeading + *').top - box('#outputsHeading').bottom };
    }""")
    test("spacing around the two headings", spacing["intro"] >= 18 and spacing["outputs"] >= 5, f"{spacing}")
    label = ui.evaluate("""() => [...document.querySelectorAll('.step')].filter(s => s.offsetWidth).map(s => {
      const c = s.getBoundingClientRect(), t = document.createRange(); t.selectNodeContents(s.querySelector('small'));
      const r = t.getBoundingClientRect(), R = c.width / 2 - 2;
      const dy = Math.abs(r.top + r.height / 2 - (c.top + c.height / 2));
      return 2 * Math.sqrt(R * R - dy * dy) - r.width; })""")
    test("step labels have room inside their circles", min(label) >= 6, f"{label}")

    ui.evaluate("() => { window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; }")
    combine = """() => { const r = document.getElementById('combinedResult'), d = document.getElementById('combinedDone');
      return { done: d.offsetHeight ? d.textContent : '', hex: r.offsetHeight > 0, text: r.textContent,
               primary: document.getElementById('combinePsbt').classList.contains('btn-primary') }; }"""
    before = ui.evaluate(combine)
    set_result = "t => { window._fn.finalPsbt = {}; document.getElementById('combinedResult').innerText = t; }"
    ui.evaluate(set_result, "02" * 120)
    done = ui.evaluate(combine)
    test("combined: a sentence replaces the hex and Combine turns secondary",
         done["done"] == "Signatures combined. Review below, then send." and not done["hex"]
         and done["text"] == "02" * 120 and not done["primary"], f"{done}")
    ui.click("#combinedRawToggle")
    test("combined: the raw transaction opens on request", ui.evaluate(combine)["hex"])
    ui.evaluate("() => window._fn.addPsbtToList('again.psbt', 'file', window._Buffer.from('70736274ff00', 'hex'))")
    test("a new upload makes Combine primary again", ui.evaluate(combine)["primary"])
    ui.evaluate(set_result, "Error: not a transaction")
    error = ui.evaluate(combine)
    test("anything but a transaction stays in plain sight", error["hex"] and error["done"] == "", f"{error}")
    ui.evaluate("() => window._fn.resetAll()")
    ui.wait_for_timeout(50)
    after = ui.evaluate(combine)
    test("reset restores the first combine state", before == after and after["primary"] and after["done"] == "", f"{before} {after}")
    # -- addresses wrap in two halves ----------------------------------
    halves = """sel => [...document.querySelectorAll(sel)].filter(e => e.offsetWidth).map(e => {
      const parts = [...e.querySelectorAll(':scope > .addr-half')];
      const lines = n => { const r = document.createRange(); r.selectNodeContents(n);
        return new Set([...r.getClientRects()].map(x => Math.round(x.top))).size; };
      getSelection().selectAllChildren(e);
      const copied = getSelection().toString(); getSelection().removeAllRanges();
      return { text: e.textContent, copied, parts: parts.map(p => p.textContent.length), halfLines: parts.map(lines),
               lines: new Set(parts.map(p => p.offsetTop)).size, over: e.scrollWidth > e.clientWidth + 1 }; })"""
    ui.evaluate("""([a, tr]) => {
      window._fn.resetAll();
      for (const [i, x] of [a, tr].entries())
        window._fn.addFetchedInput('ee'.repeat(32), i, 5000, '0014' + '11'.repeat(20), x);
    }""", [ui_addr, ui_tr])
    ui.wait_for_timeout(50)
    ui.fill(".output-address", ui_tr)

    def whole(found, want):
        return len(found) == len(want) and all(
            f["text"] == w == f["copied"] and f["parts"] == [(len(w) + 1) // 2, len(w) // 2]
            and not f["over"] for f, w in zip(found, want))

    for width in (320, 390, 1100):
        ui.set_viewport_size({"width": width, "height": 844})
        ui.wait_for_timeout(100)
        cards = ui.evaluate(halves, ".utxo-fetched-addr")
        echoed = ui.evaluate(halves, ".output-address + .full-address")
        ok_split = whole(cards, [ui_addr, ui_tr]) and (width == 1100 or whole(echoed, [ui_tr]))
        if width >= 390:
            ok_split = ok_split and all(f["halfLines"] == [1, 1] for f in cards + echoed)
        if width == 1100:
            ok_split = ok_split and all(f["lines"] == 1 for f in cards)
        test(f"{width}px: card and echo addresses split in the middle and copy exactly", ok_split, f"{cards} {echoed}")
    ui.set_viewport_size({"width": 390, "height": 844})
    ui.evaluate("(z) => { window._fn.openHdImport(z); }", ZPUB84)
    ui.wait_for_selector("#hdAddrList .hd-addr")
    listed = ui.evaluate(halves, "#hdAddrList .hd-addr")
    test("HD list addresses split in the middle and copy exactly",
         len(listed) == 20 and whole(listed, [f["text"] for f in listed])
         and all(f["halfLines"] == [1, 1] for f in listed), f"{listed[:2]}")
    ui.click("#hdImportClose")
    # The longest addresses in the narrowest column: here a half has to break.
    ui.set_viewport_size({"width": 320, "height": 844})
    ui.evaluate("""(x) => { window._fn.openHdImport(x); window._fn.hdPickType('p2tr'); }""",
                ui.evaluate("(z) => window._fn.normalizeExtendedKey(z).key", ZPUB84))
    ui.wait_for_selector("#hdAddrList .hd-addr")
    listed = ui.evaluate(halves, "#hdAddrList .hd-addr")
    test("320px: taproot addresses in the HD list do not overflow and copy exactly",
         len(listed) == 20 and all(f["text"].startswith("bc1p") and len(f["text"]) == 62 for f in listed)
         and whole(listed, [f["text"] for f in listed]) and not ui.evaluate(sideways), f"{listed[:2]}")
    ui.click("#hdImportClose")
    ui.set_viewport_size({"width": 390, "height": 844})
    test("the echoes are hidden from screen readers", ui.evaluate(
        "() => [...document.querySelectorAll('.full-address')].map(e => e.getAttribute('aria-hidden'))") == ["true", "true"])

    ui.set_viewport_size({"width": 1100, "height": 844})
    ui.click("#addInputButton")
    sats = ui.evaluate("""() => { const e = document.querySelector('[data-utxo] input[placeholder=sats]');
      return e.getBoundingClientRect().width / parseFloat(getComputedStyle(document.documentElement).fontSize); }""")
    test("desktop: the manual row's sats box is capped", 10 < sats <= 14.05, f"{sats}rem")
    ui.set_viewport_size({"width": 390, "height": 844})

    # -- after a broadcast ---------------------------------------------
    answer = {}
    def node(route, req):
        sent = txid_of(req.post_data)
        status, body = {"ok": (200, sent), "rejected": (400, "min relay fee not met"),
                        "junk": (200, "<html>busy</html>"), "other": (200, "ab" * 32)}[answer["as"]]
        route.fulfill(status=status, content_type="text/plain", body=body,
                      headers={"Access-Control-Allow-Origin": "*"})
    ui.route("https://mempool.space/api/tx", node)
    on_dialog(ui, lambda d: d.accept())
    state = """() => ({ said: document.getElementById('broadcastResult').textContent,
      secondary: document.getElementById('broadcastTx').classList.contains('btn-secondary'),
      primary: document.getElementById('broadcastTx').classList.contains('btn-success'),
      visible: document.getElementById('broadcastResult').offsetHeight > 0 })"""

    def one_click():
        ui.evaluate("""() => {
          window._fn.resetAll();
          const b = window._bitcoin, kp = window._ECPair.makeRandom({ network: b.networks.bitcoin });
          const p = b.payments.p2wpkh({ pubkey: kp.publicKey, network: b.networks.bitcoin });
          window._fn.addFetchedInput('12'.repeat(32), 0, 100000, window._Buffer.from(p.output).toString('hex'),
            p.address, null, kp.toWIF());
          window._fn.updateStepLayout();  // as a WIF fetch does
          window._fn.setLocktimeMode('none');
        }""")
        ui.fill("#feeRate", "2")  # mempool.space is not reachable here
        ui.fill(".output-address", ui_addr)
        ui.click("#createPsbt")
        ui.wait_for_selector("#broadcastTx", state="visible")

    one_click()
    fresh = ui.evaluate(state)
    test("one-click: Broadcast starts as the green button", fresh["primary"] and fresh["said"] == "", f"{fresh}")
    for case, start in (("junk", "TXID:"), ("rejected", "Broadcast REJECTED"), ("other", "TXID:")):
        answer["as"] = case
        ui.click("#broadcastTx")
        ui.wait_for_function("s => document.getElementById('broadcastResult').textContent.startsWith(s)", arg=start)
        seen = ui.evaluate(state)
        test(f"one-click, {case}: Broadcast stays green", seen["primary"] and not seen["secondary"], f"{seen}")
    answer["as"] = "ok"
    ui.click("#broadcastTx")
    ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcasted TXID')")
    seen = ui.evaluate(state)
    test("one-click, sent: the TXID stays in view and Broadcast turns secondary",
         seen["visible"] and seen["secondary"] and not seen["primary"], f"{seen}")
    ui.evaluate("() => window._fn.resetAll()")
    ui.wait_for_timeout(50)
    seen = ui.evaluate(state)
    test("reset makes Broadcast green again", seen["primary"] and seen["said"] == "", f"{seen}")
    one_click()
    ui.click("#broadcastTx")
    ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcasted TXID')")
    ui.click("#backToCreate")
    ui.click("#createPsbt")  # the key was dropped on success, so this one makes a PSBT
    ui.wait_for_selector("#psbtResult", state="visible")
    seen = ui.evaluate(state)
    test("a new Create clears the old TXID and makes Broadcast green",
         seen["primary"] and seen["said"] == "", f"{seen}")
    test("a new Create after a one-click send: the sent transaction is gone, no Broadcast button without one",
         ui.evaluate("() => !window._fn.finalTxHex && !window._fn.finalPsbt && document.getElementById('finalTxPreview').innerHTML === ''"
                     " && document.getElementById('broadcastSection').style.display === 'none'"))
    one_click()  # starts with a reset
    ui.click("#broadcastTx")
    ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcasted TXID')")
    # The same page, a second sweep: other coin, new key, no reset
    ui.click("#backToCreate")
    ui.evaluate("""() => {
      document.querySelectorAll('#utxoContainer > *').forEach(e => e.remove());
      const b = window._bitcoin, kp = window._ECPair.makeRandom({ network: b.networks.bitcoin });
      const p = b.payments.p2wpkh({ pubkey: kp.publicKey, network: b.networks.bitcoin });
      window._fn.addFetchedInput('13'.repeat(32), 0, 100000, window._Buffer.from(p.output).toString('hex'),
        p.address, null, kp.toWIF());
      window._fn.updateStepLayout();
    }""")
    ui.click("#createPsbt")
    ui.wait_for_selector("#broadcastTx", state="visible")
    seen = ui.evaluate(state)
    test("a new final transaction clears the old TXID and makes Broadcast green",
         seen["primary"] and seen["said"] == "", f"{seen}")

    # A sweep signed elsewhere, combined, sent; then a new Create
    ui.evaluate("""() => {
      const F = window._fn, b = window._bitcoin, net = b.networks.bitcoin;
      F.resetAll();
      F.setLocktimeMode('none');
      window.cold = ['14', '15'].map(byte => {
        const kp = window._ECPair.makeRandom({ network: net }), p = b.payments.p2wpkh({ pubkey: kp.publicKey, network: net });
        return { kp, txid: byte.repeat(32), address: p.address, spk: window._Buffer.from(p.output).toString('hex') };
      });
      window.addCold = i => { const k = window.cold[i]; F.addFetchedInput(k.txid, 0, 100000, k.spk, k.address); F.updateStepLayout(); };
      window.signCold = i => {
        const p = b.Psbt.fromHex(document.getElementById('psbtHex').textContent.trim(), { network: net });
        p.signInput(0, window.cold[i].kp);
        F.addPsbtToList('signed.psbt', 'file', new Uint8Array(p.toBuffer()));
      };
      window.addCold(0);
    }""")
    ui.fill("#feeRate", "2")
    ui.fill(".output-address", ui_addr)

    def create_and_go():
        ui.evaluate("() => { document.getElementById('psbtHex').textContent = ''; }")  # the previous one
        ui.click("#createPsbt")
        ui.wait_for_function("() => document.getElementById('psbtHex').textContent !== ''")
        # The preview grows from 320 to some 1,500 px when it has loaded and pushes
        # the button down: a press at that moment misses it.
        ui.wait_for_function("() => parseInt(document.querySelector('#psbtPreview iframe').style.height) > 400")
        ui.click("#nextToSign")

    def broadcast_card():
        return {**ui.evaluate(state), "done": ui.text_content("#combinedDone"),
                "txid": ui.evaluate("() => { const h = document.getElementById('combinedResult').textContent.trim();"
                                    " return h && window._bitcoin.Transaction.fromHex(h).getId(); }")}

    create_and_go()
    ui.evaluate("() => window.signCold(0)")
    ui.click("#combinePsbt")
    ui.wait_for_selector("#broadcastTx", state="visible")
    seen = broadcast_card()
    test("combined, not sent: ready to broadcast", seen["primary"] and seen["done"].startswith("Signatures combined"), f"{seen}")
    answer["as"] = "rejected"
    ui.click("#broadcastTx")
    ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcast REJECTED')")
    ui.click("#backToCreate")
    create_and_go()
    test("a new Create after a rejection keeps that transaction and its message",
         "REJECTED" in broadcast_card()["said"] and bool(broadcast_card()["txid"]), f"{broadcast_card()}")
    answer["as"] = "ok"
    ui.click("#broadcastTx")
    ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcasted TXID')")
    sent = broadcast_card()["txid"]
    ui.click("#backToCreate")
    # First the same coin again, which leaves the layout as it is, then another one
    for coin in (0, 1):
        if coin:
            ui.evaluate("() => { document.querySelectorAll('#utxoContainer > *').forEach(e => e.remove()); window.addCold(1); }")
        create_and_go()
        seen = broadcast_card()
        test(f"a new Create after a sent combine, coin {coin}: the sent transaction is not offered again",
             not seen["txid"] and seen["said"] == seen["done"] == "" and not ui.is_visible("#broadcastTx")
             and ui.evaluate("() => window._fn.finalTxHex") is None and ui.is_visible("#combinePsbt"), f"{seen}")
        if not coin:  # sent again, for the second round
            ui.evaluate("() => window.signCold(0)")
            ui.click("#combinePsbt")
            ui.wait_for_selector("#broadcastTx", state="visible")
            ui.click("#broadcastTx")
            ui.wait_for_function("() => document.getElementById('broadcastResult').textContent.startsWith('Broadcasted TXID')")
            ui.click("#backToCreate")
    ui.evaluate("() => window.signCold(1)")
    ui.click("#combinePsbt")
    ui.wait_for_selector("#broadcastTx", state="visible")
    seen = broadcast_card()
    test("the new combine is ready to broadcast", seen["txid"] not in (None, "", sent) and seen["primary"] and seen["said"] == "" and seen["done"].startswith("Signatures combined"), f"{seen}")

    ui.evaluate("() => { window._fn.resetAll(); window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; document.getElementById('broadcastSection').style.display = ''; }")
    ui.evaluate(set_result, "02" * 120)
    said = "t => { document.getElementById('broadcastResult').innerText = t; }"
    ui.evaluate("""() => {
      const real = Element.prototype.scrollIntoView;
      window.__scrolls = [];
      Element.prototype.scrollIntoView = function (o) { window.__scrolls.push([this.id, o && o.block]); real.call(this, o); };
    }""")
    ui.set_viewport_size({"width": 390, "height": 300})
    ui.evaluate("() => scrollTo(0, 0)")
    for text in ("Broadcast REJECTED (HTTP 400):\nmin relay fee not met",
                 "TXID:\n" + "ab" * 32 + "\n\nThis transaction may or may not have been broadcast",
                 "Offline build: this device has no network access to broadcast with."):
        ui.evaluate(said, text)
        seen = ui.evaluate(combine)
        test(f"combined, {text[:7]!r}: the sentence and button do not change",
             seen["done"].startswith("Signatures combined") and ui.evaluate(state)["primary"], f"{seen}")
    unknown = "TXID:\n" + "ab" * 32 + "\n\nLook up its TXID before spending the same coins again."
    ui.evaluate(said, unknown)
    test("no scroll for a rejection, an unknown outcome or offline guidance",
         ui.evaluate("() => window.__scrolls") == [], f"{ui.evaluate('() => window.__scrolls')}")
    ui.evaluate("() => { window._fn.finalTxHex = '00'; window._fn.renderFinalPreview(); }")
    test("a new preview keeps an unknown-outcome message",
         "Look up its TXID" in ui.evaluate(state)["said"], f"{ui.evaluate(state)}")
    ui.evaluate(said, "Broadcasted TXID:\n" + "ab" * 32)
    test("combined, sent: the sentence says so",
         ui.evaluate(combine)["done"] == "Sent to the network. The transaction ID is below." and ui.evaluate(state)["secondary"])
    scrolled = ui.evaluate("""() => { const r = document.getElementById('broadcastResult').getBoundingClientRect();
      return { calls: window.__scrolls, seen: r.top >= -1 && r.bottom <= innerHeight + 1, y: scrollY, top: r.top, bottom: r.bottom, inner: innerHeight }; }""")
    test("sent: the transaction ID is scrolled into view, by the nearest edge",
         scrolled["calls"] == [["broadcastResult", "nearest"]] and scrolled["seen"] and scrolled["y"] > 0, f"{scrolled}")
    ui.set_viewport_size({"width": 390, "height": 844})
    ui.evaluate(set_result, "03" * 120)
    ui.evaluate("() => { window._fn.finalTxHex = '00'; window._fn.renderFinalPreview(); }")  # as Combine does
    ui.wait_for_timeout(50)
    seen = ui.evaluate(combine)
    test("a new combine restores the first state",
         seen["done"].startswith("Signatures combined") and ui.evaluate(state)["primary"], f"{seen}")

    toggle = ui.evaluate("""() => [...['#combinedRawToggle', '#psbtResult summary']].map(s => {
      const e = document.querySelector(s), c = getComputedStyle(e);
      return { tag: e.tagName, marker: c.listStyleType, display: c.display, weight: c.fontWeight, size: c.fontSize,
               height: e.getBoundingClientRect().height }; })""")
    a, b = toggle
    test("Raw transaction: 44px, with the marker and weight of PSBT Hex",
         a["height"] >= 44 and all(a[k] == b[k] for k in ("tag", "marker", "display", "weight", "size")), f"{toggle}")
    ui.evaluate("() => window._fn.resetAll()")
    ui.evaluate("() => { window._fn.showCard('cardCreate'); }")
    ui.fill(".output-address", ui_tr)
    for width in (320, 390, 768, 1100):
        ui.set_viewport_size({"width": width, "height": 844})
        create_ok = not ui.evaluate(sideways)
        ui.evaluate("t => { window._fn.showCard('cardBroadcast'); document.getElementById('combineSection').style.display = ''; document.getElementById('combinedResult').innerText = t; }", "02" * 300)
        ui.click("#combinedRawToggle")
        test(f"{width}px: nothing scrolls sideways", create_ok and not ui.evaluate(sideways))
        ui.evaluate("() => { document.getElementById('combinedResult').innerText = ''; window._fn.showCard('cardCreate'); }")
    ui.goto(page.url.replace("index.html", "donate.html"))
    test("donate: a mouse is told to click and right-click",
         ui.inner_text("#copyHint").strip() == "Click to open your wallet \u00b7 Right-click to copy", ui.inner_text("#copyHint"))
    phone = page.context.browser.new_context(is_mobile=True, has_touch=True, viewport={"width": 390, "height": 844})
    touch = phone.new_page()
    touch.goto(page.url.replace("index.html", "donate.html"))
    test("donate: a touch screen is told to tap and press and hold",
         touch.evaluate("() => matchMedia('(hover: none)').matches")
         and touch.inner_text("#copyHint").strip() == "Tap to open your wallet \u00b7 Press and hold to copy",
         touch.inner_text("#copyHint"))
    phone.close()
    ui.close()

    section("46. Vendored Dependencies (no CDN)")
    # ========================================================
    # index.html was switched from 8 pinned CDN (esm.sh/jsdelivr) ES module
    # imports to a single local, hash-verified bundle (vendor/deps.js, built
    # by tools/vendor-deps.py from vendor/pins.json). These tests are the
    # regression guard: the app must never silently regrow a CDN dependency.
    CDN_HOST_RE = re.compile(r"esm\.sh|jsdelivr|cdn\.|unpkg", re.IGNORECASE)

    # --- 46a: fresh load + a representative interaction makes zero CDN /
    #     third-party-script requests. mempool.space data-fetch calls are
    #     legitimate, pre-existing, documented app behaviour (see "API
    #     Routing" in CLAUDE.md) and are stubbed here exactly like the rest
    #     of this suite does — they are unrelated to the CDN-script supply
    #     chain this test guards, so only CDN hosts and third-party *script*
    #     loads are asserted against, not every fetch/xhr.
    seen_requests = []
    rec_page = page.context.new_page()
    rec_page.on("request", lambda req: seen_requests.append({"url": req.url, "type": req.resource_type}))
    rec_page.route("**/blocks/tip/height",
                    lambda route, req: route.fulfill(status=200, content_type="text/plain", body="900000"))
    rec_page.route("**/api/tx/*/hex", lambda route, req: route.fulfill(status=404, body="Transaction not found"))
    rec_page.route("**/v1/fees/recommended", lambda route, req: route.fulfill(
        status=200, content_type="application/json",
        body='{"fastestFee":3,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}'))
    rec_page.add_init_script("window.__TEST_MODE__ = true;")
    rec_page.goto(base_url)
    rec_page.wait_for_function("() => window._fn !== undefined", timeout=15000)

    # Representative interaction: switch networks (exercises the tip-height
    # re-fetch path, stubbed above) and open the HD import dialog through
    # local xpub derivation — no UTXO fetch is ever triggered since Import
    # is never clicked.
    rec_page.select_option("#network", "testnet")
    rec_page.select_option("#network", "regtest")
    rec_page.select_option("#network", "mainnet")
    rec_page.fill("#fetchAddress",
                   "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")
    rec_page.click("#fetchUtxosBtn")
    rec_page.wait_for_selector("#hdImportDialog", state="visible", timeout=8000)
    rec_page.click("#hdImportCancel")
    rec_page.close()

    cdn_hits = [r["url"] for r in seen_requests if CDN_HOST_RE.search(r["url"])]
    test("load + interaction: no request URL matches a known CDN host (esm.sh/jsdelivr/cdn./unpkg)",
         cdn_hits == [], f"{cdn_hits}")
    non_local_scripts = [r["url"] for r in seen_requests
                          if r["type"] == "script" and "127.0.0.1" not in r["url"] and "localhost" not in r["url"]]
    test("load + interaction: every script-type request is same-origin",
         non_local_scripts == [], f"{non_local_scripts}")
    test("load + interaction: requests were actually recorded (sanity)",
         len(seen_requests) > 0, f"{seen_requests}")

    # --- the page asks with its own dialog: confirm() and alert() only for a browser without it ---
    with open(os.path.join(_PROJECT_ROOT, "app.js"), encoding="utf-8") as fh:
        native = [line.strip() for line in fh if re.search(r"\b(confirm|alert|prompt)\((?!\))", line)]
    test("app.js uses the browser's own dialogs in one line only", len(native) == 1 and "item.yes ? confirm(" in native[0], f"{native}")

    # --- 46b: static guard — no CDN <script src> or import statement left on disk ---
    script_src_re = re.compile(r'<script[^>]*\bsrc=["\']([^"\']+)["\']', re.IGNORECASE)
    import_target_re = re.compile(
        r'''\bimport\s*\(\s*["']([^"']+)["']|\bimport\b[^;'"()]*from\s+["']([^"']+)["']''')

    for rel_path in ("index.html", "tools/qr-scanner.html"):
        with open(os.path.join(_PROJECT_ROOT, rel_path), encoding="utf-8") as fh:
            html_text = fh.read()
        src_urls = script_src_re.findall(html_text)
        import_urls = [a or b for (a, b) in import_target_re.findall(html_text)]
        offenders = [u for u in (src_urls + import_urls) if CDN_HOST_RE.search(u)]
        test(f"{rel_path}: no CDN <script src> or import statement remains",
             offenders == [], f"{offenders}")

    # --- 46c: vendor contract — window.__vendor is frozen and matches vendor/pins.json ---
    with open(os.path.join(_PROJECT_ROOT, "vendor", "pins.json"), encoding="utf-8") as fh:
        pins = json.load(fh)
    expected_versions = {pkg: info["version"] for pkg, info in pins["packages"].items()}

    vendor_state = page.evaluate("""() => {
        const v = window.__vendor;
        return v ? {
            exists: true,
            frozen: Object.isFrozen(v),
            bitcoinFrozen: Object.isFrozen(v.bitcoin),
            versionsFrozen: Object.isFrozen(v.VERSIONS),
            versions: v.VERSIONS,
        } : { exists: false };
    }""")
    test("window.__vendor exists", vendor_state.get("exists") is True)
    test("window.__vendor is frozen (Object.freeze)", vendor_state.get("frozen") is True)
    test("window.__vendor.bitcoin is frozen", vendor_state.get("bitcoinFrozen") is True)
    test("window.__vendor.VERSIONS is frozen", vendor_state.get("versionsFrozen") is True)
    test("window.__vendor.VERSIONS matches vendor/pins.json",
         vendor_state.get("versions") == expected_versions,
         f"{vendor_state.get('versions')} vs {expected_versions}")

    # --- 46d: tools/qr-scanner.html loads jsQR from the vendored standalone bundle ---
    qr_seen = []
    qr_page = page.context.new_page()
    qr_page.on("request", lambda req: qr_seen.append(req.url))
    qr_url = base_url.rsplit("/", 1)[0] + "/tools/qr-scanner.html"
    qr_page.goto(qr_url)
    qr_page.wait_for_function("() => typeof window.jsQR === 'function'", timeout=8000)
    jsqr_type = qr_page.evaluate("() => typeof window.jsQR")
    qr_page.close()

    test("tools/qr-scanner.html: window.jsQR is a function", jsqr_type == "function", jsqr_type)
    qr_non_local = [u for u in qr_seen if "127.0.0.1" not in u and "localhost" not in u]
    test("tools/qr-scanner.html: no external requests", qr_non_local == [], f"{qr_non_local}")

    # ========================================================
    section("46b. No text names a button or heading that no longer exists")
    # ----------------------------------------------------------
    import html as _html
    old_names = ("Create PSBT", "Create, Sign & Finalize", "Combine & Finalize", "Fetch Unspent", "+ Add Input", "+ Add Output",
                 "Next: Broadcast", "Broadcast via", "Broadcasting…", "Broadcast Transaction", "Back to Create", "the Create button",
                 "the Create step", "clicked Create", "click Create", "press Broadcast", "PSBT Hex", "Download PSBT", "Show QR Code",
                 "Hide QR Code", "Transaction Preview", "Full details in PSBT Decoder", "HW wallet info", "WIF private key",
                 "Import HD Wallet", "Signed PSBTs ready to combine", "Fee Rate", "Scan QR Code", "Choose Files", "Please upload", "UTXO(s)", "UTXOs", "address(es)")

    def old_names_in(text):
        text = re.sub(r"\s+", " ", _html.unescape(re.sub(r"</?(?:strong|span)[^>]*>", "", text)))
        # "Wipe" as a word of its own: the code has names such as handleWipeToggle
        return [n for n in old_names if n in text] + re.findall(r"\bWipe\b", text)

    with open(os.path.join(_PROJECT_ROOT, "index.html"), encoding="utf-8") as f:
        shell = re.sub(r"<!--.*?-->|<style.*?</style>", "", f.read(), flags=re.S)
    with open(os.path.join(_PROJECT_ROOT, "app.js"), encoding="utf-8") as f:
        code = re.sub(r"/\*.*?\*/|<!--.*?-->|(?:^|(?<=\s))//(?=\s).*?$", "", f.read(), flags=re.S | re.M)
    test("index.html names nothing by its old name", "Create transaction to sign" in shell and old_names_in(shell) == [], f"{old_names_in(shell)}")
    test("the introduction says when bitcoin moves, not that nothing is sent: looking up coins sends addresses",
         page.text_content("#whenSent") == "No bitcoin moves until you press Send in step 2.", page.text_content("#whenSent"))
    test("app.js names nothing by its old name outside comments",
         "Combine signatures and review" in code and "no network access to send with" in code and old_names_in(code) == [], f"{old_names_in(code)}")
    test("control: the scan finds every old name", all(n in old_names_in(f"'{n} ▸'") for n in old_names)
         and old_names_in("<button>+ Add Input <span>(manual)</span></button> tick Wipe, handleWipeToggle()") == ["+ Add Input", "Wipe"])

    names = page.context.new_page()
    names.add_init_script("window.__TEST_MODE__ = true;")
    open_settled(names, base_url)
    shown = names.evaluate("""() => {
      window._fn.addInput();
      window._fn.addFetchedInput('a'.repeat(64), 0, 1000, '0014' + 'ab'.repeat(20), 'tb1qtest', { xfp: '', path: '0/0', pubkey: '' });
      window._fn.addFetchedInput('b'.repeat(64), 0, 1000, '0014' + 'ab'.repeat(20), 'tb1qtest');
      const all = [...document.body.querySelectorAll('*')].filter(e => !e.matches('script, style'));
      return all.flatMap(e => [...[...e.childNodes].filter(n => n.nodeType === Node.TEXT_NODE).map(n => n.data),
        ...['placeholder', 'title', 'aria-label'].map(a => e.getAttribute(a) || '')]).filter(t => t.trim()).join(' | '); }""")
    test("the loaded page, with coins on it, shows no old name", "Hardware wallet details" in shown and "Private key (WIF)" in shown
         and "Send everything" in shown and "Send now via" in shown and old_names_in(shown) == [], f"{old_names_in(shown)}")
    removes = names.evaluate("""() => { const bytes = new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff]);
      window._fn.addPsbtToList('signed.psbt', 'file', bytes);
      return [...document.querySelectorAll('#psbtList .remove, #utxoContainer .remove, #outputContainer .remove')]
        .map(b => b.title === b.getAttribute('aria-label') && b.title).sort(); }""")
    test("every remove button says what it removes",
         removes == ["Remove this address"] + ["Remove this coin"] * 3 + ["Remove this file"], f"{removes}")
    names.close()

    # ----------------------------------------------------------
    section("47. Offline build (tools/build-offline.py)")
    # ========================================================
    # The real Tails scenario: Tor Browser there can't reach localhost, can't
    # install a PWA, and blocks ES modules over file:// if they `import`
    # anything (index.html's module doesn't -- see CLAUDE.md). The offline
    # deliverable is ONE self-contained HTML file. Build it fresh here, load
    # it via file:// (not http://) in a real browser, and drive it like a
    # user on Tails would. Requires psbt-decoder/ (git submodule) checked out.

    offline_html_path = os.path.join(_PROJECT_ROOT, "dist", "dustpan-offline.html")
    build_proc = subprocess.run(
        [sys.executable, os.path.join(_PROJECT_ROOT, "tools", "build-offline.py")],
        cwd=_PROJECT_ROOT, capture_output=True, text=True)
    test("offline build: tools/build-offline.py exits 0", build_proc.returncode == 0,
         f"stdout={build_proc.stdout}\nstderr={build_proc.stderr}")
    test("offline build: self-check passed",
         "self-check passed" in build_proc.stdout, build_proc.stdout)
    test("offline build: output file written", os.path.isfile(offline_html_path), offline_html_path)

    offline_url = "file://" + offline_html_path
    offline_requests = []
    offline_page_errors = []
    offline_page = page.context.new_page()
    offline_page.add_init_script("window.__TEST_MODE__ = true;")
    offline_page.on("request", lambda req: offline_requests.append(req.url))
    offline_page.on("pageerror", lambda exc: offline_page_errors.append(str(exc)))

    offline_page.goto(offline_url)
    offline_page.wait_for_function("() => window._fn !== undefined", timeout=15000)

    # --- (a) zero requests at load: file:// serves exactly the one file,
    #     nothing else -- no CDN, no vendor/deps.js, no psbt-decoder/, no
    #     /api/health probe, no mempool.space fee/tip fetch. ---
    non_primary = [r for r in offline_requests if r != offline_url]
    test("offline: zero non-primary requests at load", non_primary == [], f"{non_primary}")
    test("offline: no page errors at load", offline_page_errors == [], f"{offline_page_errors}")

    # A typed txid must not even attempt a lookup (the CSP would block it, noisily)
    offline_csp_errors = []
    offline_page.on("console", lambda m: offline_csp_errors.append(m.text) if m.type == "error" else None)
    offline_page.click("#addInputButton")
    offline_page.fill("[data-utxo] input[placeholder=txid]", "ab" * 32)
    offline_page.press("[data-utxo] input[placeholder=txid]", "Tab")
    offline_page.wait_for_timeout(300)
    test("offline: typing a txid attempts no lookup", offline_csp_errors == [], f"{offline_csp_errors[:1]}")
    offline_page.click("[data-utxo] .remove")

    # --- (b) window.__vendor + test hook present ---
    test("offline: window.__vendor exists", offline_page.evaluate("() => !!window.__vendor") is True)
    test("offline: window.__OFFLINE_BUILD__ is true", offline_page.evaluate("() => window.__OFFLINE_BUILD__") is True)
    test("offline: window._fn test hook present", offline_page.evaluate("() => typeof window._fn === 'object'"))
    test("offline: network defaults to mainnet (no /api/health probe)",
         offline_page.evaluate("() => document.getElementById('network').value") == "mainnet")
    test("offline: networkDetected still resolves", offline_page.evaluate("() => window._fn.networkDetected") is True)

    # --- (c) fetch UI hidden, hint shown, OFFLINE badge visible ---
    test("offline: the introduction promises no Send button",
         offline_page.text_content("#whenSent") == "Nothing is sent from this page.")
    test("offline: fetch/UTXO row hidden",
         offline_page.evaluate("() => getComputedStyle(document.getElementById('utxoFetchGroup')).display") == "none")
    test("offline: manual-entry hint shown in its place",
         offline_page.evaluate("() => getComputedStyle(document.getElementById('offlineFetchHint')).display") != "none")
    test("offline: OFFLINE badge visible",
         offline_page.evaluate("() => getComputedStyle(document.getElementById('offlineBadge')).display") != "none")
    test("offline: Backend section hidden (Tor Browser can't reach localhost; CSP is connect-src 'none')",
         offline_page.evaluate("() => getComputedStyle(document.getElementById('backendGroup')).display") == "none")

    # --- fee rate: manual-only, defaulted, and the summary says so ---
    test("offline: fee-rate presets hidden (no mempool.space to suggest from)",
         offline_page.evaluate("() => getComputedStyle(document.getElementById('feePresets')).display") == "none")
    test("offline: fee rate defaults to 1 sat/vB",
         offline_page.evaluate("() => document.getElementById('feeRate').value") == "1")
    fee_summary = offline_page.evaluate("() => document.getElementById('feeRateSummary').textContent")
    test("offline: fee-rate summary notes manual entry", "offline" in fee_summary.lower(), fee_summary)

    # --- locktime: no tip fetch, Block mode default with an empty field
    #     errors exactly as it does online when mempool.space is unreachable
    #     (tipHeight just never leaves null instead of racing a request) ---
    test("offline: locktime mode defaults to block", offline_page.evaluate("() => window._fn.getLocktimeMode()") == "block")
    lt = offline_page.evaluate("() => window._fn.validateLocktime()")
    test("offline: Block mode + empty height field errors (no tip was ever fetched)",
         isinstance(lt, dict) and "unknown" in lt.get("error", ""), lt)

    # --- (d) end-to-end offline flow: manual input + output, locktime None,
    #     Create PSBT succeeds and the PSBT hex appears ---
    offline_page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    offline_page.evaluate("() => document.getElementById('outputContainer').innerHTML = ''")
    offline_page.evaluate(f"""() => {{
        window._fn.addInput(null, "{FAKE_TXID}", 0, 100000, "{P2WPKH_SCRIPT}");
        window._fn.addOutput(null, "{MAINNET_P2WPKH}", 90000);
    }}""")
    # No tip: keep this a plain 1-in/1-out sweep so the preview summary below
    # is unambiguous (a default 0.99% tip preset would add a second output).
    offline_page.evaluate("""() => {
        document.querySelectorAll('.tip-preset').forEach(b => b.classList.remove('active'));
        document.querySelector('.tip-preset[data-pct="0"]').classList.add('active');
        document.getElementById('tipSats').value = '';
    }""")
    # 100 is the highest rate not asked about while no current rate is known
    offline_page.fill("#feeRate", "100")
    offline_page.evaluate("() => window._fn.setLocktimeMode('none')")
    offline_page.evaluate("() => { document.getElementById('softwareSignerOverride').checked = true; }")
    offline_page.click("#createPsbt")
    offline_page.wait_for_selector("#psbtResult", state="visible", timeout=8000)
    offline_psbt_hex = offline_page.text_content("#psbtHex")
    test("offline: PSBT created, hex present", offline_psbt_hex.startswith("70736274ff"), offline_psbt_hex[:20])

    # --- (e) srcdoc preview: composed from the psbt-decoder submodule at
    #     build time, driven by postMessage instead of a URL #fragment,
    #     renders and reports its height back exactly like the online embed ---
    try:
        offline_page.wait_for_function(
            "() => (document.querySelector('#psbtPreview .tx-preview-frame').style.height || '').endsWith('px')",
            timeout=15000)
        offline_preview_loaded = True
    except Exception:
        offline_preview_loaded = False
    offline_preview_height = offline_page.evaluate(
        "() => document.querySelector('#psbtPreview .tx-preview-frame').style.height")
    test("offline: transaction preview (embedded decoder) rendered and reported its height",
         offline_preview_loaded, f"height={offline_preview_height!r}")
    offline_sandbox = offline_page.evaluate(
        "() => document.querySelector('#psbtPreview .tx-preview-frame').getAttribute('sandbox')")
    test("offline: preview iframe sandbox is allow-scripts only (no allow-same-origin, no allow-popups)",
         offline_sandbox == "allow-scripts", offline_sandbox)
    offline_summary = offline_page.evaluate(
        "() => document.querySelector('#psbtPreview .tx-preview-summary').textContent")
    test("offline: preview summary shows counts", offline_summary == "1 input → 1 output", offline_summary)

    # --- (f) the page's own questions work over file:// ---
    offline_asked = []
    on_dialog(offline_page, lambda d: (offline_asked.append((d.type, d.message)), d.dismiss()))
    offline_page.fill("#feeRate", "1001")
    offline_page.click("#createPsbt")
    test("offline: a question is asked in the page, and no creates nothing", len(offline_asked) == 1 and offline_asked[0][0] == "confirm"
         and offline_asked[0][1].startswith("The fee rate is 1001 sat/vB") and not offline_page.is_visible("#psbtResult"), f"{offline_asked}")

    # --- (g) SeedSigner's codes, in the one file ---
    offline_page.evaluate("() => window._fn.resetAll()")
    done = ur_sweep(offline_page, ur["sweep"])
    test("offline: a sweep signed by SeedSigner is scanned as UR and combined", done["unsigned"] == ur["sweep"]["unsigned"]
         and done["final"] == {"outs": [ur["sweep"]["output"]["value"]], "signed": [True, True]}, f"{done['texts'][-1:]} {done['final']} {offline_asked}")

    # Nothing above -- Create, the srcdoc assignment, or the postMessage
    # round trip -- fired a single network request.
    non_primary_after = [r for r in offline_requests if r != offline_url]
    test("offline: still zero non-primary requests after the full create+preview flow",
         non_primary_after == [], f"{non_primary_after}")

    offline_page.close()

    # ========================================================
    section("47b. Offline build: legacy coins, with a file from the online page")
    # ========================================================
    # The offline file refuses a P2PKH coin and says how to go on. Follow that text to the
    # letter: the online page makes an unsigned file from the address alone, and the built
    # file:// page signs it in step 2.
    MAKE_COINS = """(specs) => { const B = window._Buffer, btc = window._bitcoin, net = btc.networks.bitcoin;
      return specs.map(([kind, compressed, value], n) => {
        const kp = window._ECPair.makeRandom({ network: net, compressed }), pubkey = B.from(kp.publicKey);
        const wpkh = () => btc.payments.p2wpkh({ pubkey, network: net });
        const pay = kind === 'p2pkh' ? btc.payments.p2pkh({ pubkey, network: net }) : kind === 'p2wpkh' ? wpkh()
          : kind === 'p2tr' ? btc.payments.p2tr({ internalPubkey: pubkey.subarray(1), network: net })
          : btc.payments.p2sh({ redeem: wpkh(), network: net });
        const prev = new btc.Transaction(); prev.version = 2;
        prev.addInput(B.from(crypto.getRandomValues(new Uint8Array(32))), n);
        prev.addOutput(B.from('0014' + '22'.repeat(20), 'hex'), 55555n);  // the coin is output 1
        prev.addOutput(pay.output, BigInt(value));
        return { kind, wif: kp.toWIF(), pubkey: pubkey.toString('hex'), address: pay.address, spk: B.from(pay.output).toString('hex'),
                 txid: prev.getId(), vout: 1, value, prev: prev.toHex() }; }); }"""
    VERIFY = """([txHex, coins]) => { const B = window._Buffer, btc = window._bitcoin, tx = btc.Transaction.fromHex(txHex);
      return { outs: tx.outs.map(o => [btc.address.fromOutputScript(o.script, btc.networks.bitcoin), Number(o.value)]), vsize: tx.virtualSize(),
        ins: tx.ins.map((txIn, i) => {
          const id = B.from(txIn.hash).reverse().toString('hex'), coin = coins.find(c => c.txid === id && c.vout === txIn.index);
          if (!coin) return { valid: false };
          const key = B.from(coin.pubkey, 'hex'), spk = B.from(coin.spk, 'hex'), witness = txIn.witness.map(w => B.from(w));
          if (coin.kind === 'p2tr') {
            const all = tx.ins.map(t => coins.find(c => c.txid === B.from(t.hash).reverse().toString('hex')));
            const hash = tx.hashForWitnessV1(i, all.map(c => B.from(c.spk, 'hex')), all.map(c => BigInt(c.value)), 0);
            return { valid: witness.length === 1 && witness[0].length === 64 && txIn.script.length === 0 && window._ecc.verifySchnorr(hash, spk.subarray(2), witness[0]) };
          }
          // <DER signature + sighash byte> <public key>, in the scriptSig or the witness
          const script = B.from(txIn.script), legacy = coin.kind === 'p2pkh';
          const sig = legacy ? script.subarray(1, 1 + script[0]) : witness[0], pubkey = legacy ? script.subarray(2 + sig.length) : witness[1];
          const code = btc.payments.p2pkh({ pubkey: key, network: btc.networks.bitcoin }).output;
          const redeem = legacy ? null : B.from(btc.payments.p2wpkh({ pubkey: key, network: btc.networks.bitcoin }).output);
          const scriptOk = legacy || script.toString('hex') === (coin.kind === 'p2wpkh' ? '' : '16' + redeem.toString('hex'));
          const number = at => B.from(sig.subarray(at + 1, at + 1 + sig[at])), right = b => B.concat([B.alloc(32), b]).subarray(-32);
          const r = number(3), signature = B.concat([right(r), right(number(5 + r.length))]), hashType = sig[sig.length - 1];
          const hash = legacy ? tx.hashForSignature(i, spk, hashType) : tx.hashForWitnessV0(i, code, BigInt(coin.value), hashType);
          return { type: hashType, sig: sig.length, key: pubkey.length, valid: scriptOk && B.from(pubkey).equals(key) &&
            window._ECPair.fromPublicKey(pubkey).verify(hash, signature) }; }) }; }"""

    bridge = page.context.browser.new_context()
    bridge_coins, bridge_said, bridge_yes = {}, [], [True]

    def bridge_answer(d):
        bridge_said.append((d.type, d.message))
        d.accept() if bridge_yes[0] else d.dismiss()

    def bridge_route(route, req):
        cors, by_address = {"Access-Control-Allow-Origin": "*"}, {c["address"]: c for c in bridge_coins.values()}
        part = req.url.rstrip("/").split("/")
        if "mempool.space" not in req.url:
            return route.continue_() if req.url.startswith(base_url.rsplit("/", 1)[0]) else route.abort()
        if req.url.endswith("/utxo") and part[-2] in by_address:
            c = by_address[part[-2]]
            return route.fulfill(status=200, content_type="application/json", headers=cors, body=json.dumps(
                [{"txid": c["txid"], "vout": c["vout"], "value": c["value"], "status": {"confirmed": True}}]))
        if req.url.endswith("/hex") and part[-2] in bridge_coins:
            return route.fulfill(status=200, content_type="text/plain", headers=cors, body=bridge_coins[part[-2]]["prev"])
        if req.url.endswith("/blocks/tip/height"):
            return route.fulfill(status=200, content_type="text/plain", headers=cors, body="900000")
        return route.fulfill(status=404, headers=cors, body="not found")

    online = bridge.new_page()
    online.add_init_script("window.__TEST_MODE__ = true;")
    online.route("**/*", bridge_route)
    on_dialog(online, bridge_answer)
    online.goto(base_url)
    online.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=20000)
    online.select_option("#network", "mainnet")

    tails_requests, tails_log = [], []
    tails = bridge.new_page()
    tails.add_init_script("window.__TEST_MODE__ = true;")
    tails.on("request", lambda req: tails_requests.append(req.url))
    tails.on("console", lambda m: tails_log.append(m.text))
    on_dialog(tails, bridge_answer)
    tails.goto(offline_url)
    tails.wait_for_function("() => window._fn && window._fn.networkDetected", timeout=15000)
    tails.evaluate("""() => { window.signCalls = 0; const real = window._bitcoin.Psbt.prototype.signInput;
      window._bitcoin.Psbt.prototype.signInput = function (...a) { window.signCalls++; return real.apply(this, a); }; }""")

    def new_coins(*specs):
        made = tails.evaluate(MAKE_COINS, [list(s) for s in specs])
        bridge_coins.update({c["txid"]: c for c in made})
        return made

    def say():
        return "\n".join(m for _, m in bridge_said)

    def find_coins(coins):
        online.evaluate("() => window._fn.resetAll()")
        if online.is_checked("#softwareSignerOverride"):  # test mode ticks it, a visitor's page does not
            online.click("#softwareSignerOverride")
        for c in coins:
            online.fill("#fetchAddress", c["address"])
            online.click("#fetchUtxosBtn")
            online.wait_for_function("() => document.getElementById('fetchStatus').textContent === 'Added 1 coin.'", timeout=10000)
        online.fill("#outputContainer .output-address", MAINNET_P2WPKH)
        online.click('.tip-preset[data-pct="0"]')
        online.fill("#feeRate", "2")

    def saved_file():
        with online.expect_download() as got:
            online.click("#downloadPsbt")
        with open(got.value.path(), "rb") as f:
            return f.read()

    def online_file(coins):
        """What the refusal tells: every coin by its address, the box, the button, the file."""
        find_coins(coins)
        online.click("#softwareSignerOverride")
        online.click("#createPsbt")
        return saved_file()

    def type_coin(coin, wif=None, value=None):
        tails.click("#addInputButton")
        row = tails.locator("#utxoContainer [data-utxo]").last
        for field, text in enumerate((coin["txid"], coin["vout"], value or coin["value"], coin["spk"])):
            row.locator("input").nth(field).fill(str(text))
        if wif != "":
            row.locator(".wif-toggle").click()
            row.locator(".wif-key").fill(wif or coin["wif"])

    def retype_key(wif):
        row = tails.locator("#utxoContainer [data-utxo]").first
        if not row.locator(".wif-key").is_visible():
            row.locator(".wif-toggle").click()
        row.locator(".wif-clear").click()
        if not row.locator(".wif-key").is_visible():
            row.locator(".wif-toggle").click()
        row.locator(".wif-key").fill(wif)

    def offline_form(coins, **typed):
        """Cleared with a click on step 1, as the page says, then typed by hand."""
        bridge_yes[0] = True
        tails.click(".step-indicator .step >> nth=0")
        bridge_said.clear()
        for c in coins:
            type_coin(c, **typed)
        tails.fill("#outputContainer .output-address", MAINNET_P2WPKH)
        tails.click('.tip-preset[data-pct="0"]')
        tails.click(".locktime-preset[data-mode=none]")
        if tails.is_checked("#softwareSignerOverride"):
            tails.click("#softwareSignerOverride")
        tails.fill("#feeRate", "2")
        tails.evaluate("() => { window.signCalls = 0; }")

    def step2():
        tails.click(".step-indicator .step >> nth=1")
        return send_card()

    def send_card():
        return [tails.is_visible("#combineSection"), tails.is_visible("#broadcastSection")]

    def add_file(data, name="sweep.psbt"):
        tails.set_input_files("#psbtFiles", {"name": name, "mimeType": "application/octet-stream", "buffer": data})
        tails.wait_for_selector("#psbtList .psbt-list-item")

    def nothing_final():
        return tails.evaluate("() => [window._fn.finalTxHex, window._fn.finalPsbt, document.getElementById('combinedResult').textContent]") == [None, None, ""]

    def final():
        return tails.evaluate("() => window._fn.finalTxHex")

    def calls():
        return tails.evaluate("() => window.signCalls")

    BOX = "Inputs with no private key and no key origin will be signed by a software wallet"
    test("the box that the refusal names is there, with these words",
         " ".join(online.text_content("#softwareSignerOverrideLabel").split()).startswith(BOX))
    WITHOUT = "cannot be signed without {}, which this offline build cannot look up: {}.\n\nNothing was created."
    ENTER = "Enter the destination address and the fee rate there."
    ROUTE = ("\n\n1. On the online page, add {} by its address. Never enter a private key there. Remove any coin there that is not entered here. " + ENTER + "{}"
             "\n2. Tick \"" + BOX + "\u2026\", click \"Create transaction to sign\" and download the file."
             "\n3. Back on this offline page, open step 2 (Send), add the file and click \"Sign and review\".")
    LOCK_OFFLINE = ("Lock time: it can be sent once block {} is mined. That should be about the current block; a much higher number means a long wait.\n\n")
    LARGER = " Choose a fee rate about a quarter higher, because a key starting with 5 makes the transaction larger."
    one_said = ("1 legacy coin (its address starts with 1) " + WITHOUT.format("its previous transaction", "Input #1")
                + ROUTE.format("this coin", ""))

    sizes = {}
    for name, compressed in (("compressed", True), ("uncompressed", False)):
        coins = new_coins(("p2pkh", compressed, 100000), ("p2pkh", compressed, 70000))
        find_coins(coins)
        bridge_said.clear()
        online.click("#createPsbt")
        test(f"{name}: the online page refuses the address without the box", len(bridge_said) == 1 and "no private key and no complete key origin" in say()
             and not online.is_visible("#psbtResult"), f"{bridge_said}")
        bridge_said.clear()
        online.click("#softwareSignerOverride")
        online.click("#createPsbt")
        unsigned = saved_file()
        estimate = online.evaluate("() => window._fn.estimateVsize()")
        fields = online.evaluate("""hex => { const p = window._bitcoin.Psbt.fromHex(hex); return [p.data.inputs.map(i => Object.keys(i)), Number(p.txOutputs[0].value)]; }""",
                                 unsigned.hex())
        test(f"{name}: with the box ticked it makes the file, with both previous transactions and nothing signed, and asks nothing",
             fields[0] == [["nonWitnessUtxo"]] * 2 and not bridge_said, f"{fields} {bridge_said}")

        offline_form(coins)
        before = step2()
        empty = [tails.text_content(s) for s in ("#combineIntro", "#psbtListHeading", "#combinePsbt")]
        test(f"{name}: step 2 takes a file and offers no transaction to send", before == [True, False] and empty == [
             "Only if step 1 sent you to the online page: add the file (PSBT) it made, or scan its QR code. The private keys you entered in step 1 sign it here. "
             "Otherwise go back to step 1 and click \"Sign and review\".",
             "Files added (PSBT):", "Sign and review"], f"{before} {empty}")
        tails.click("#combinePsbt")
        test(f"{name}: without a file it says what to add", say() == "Add the file (PSBT) from the online page first, or go back to step 1.", say())
        tails.click("#backToCreate")
        bridge_said.clear()
        tails.click("#createPsbt")
        want = "2 legacy coins (addresses starting with 1) " + WITHOUT.format("their previous transactions", "Input #1, Input #2") + ROUTE.format("every coin", "" if compressed else LARGER)
        test(f"{name}: Create refuses and says what to do", bridge_said == [("alert", want)] and calls() == 0 and final() is None, say())

        # Answering no signs nothing
        test(f"{name}: after the refusal step 2 takes the file", step2() == [True, False])
        add_file(unsigned)
        bridge_said.clear()
        bridge_yes[0] = False
        tails.click("#combinePsbt")
        total, fee = 170000, 170000 - fields[1]
        test(f"{name}: asked before any key signs, with totals, fee and destination; a no signs nothing", bridge_said[0][0] == "confirm"
             and f"Total in: {total:,} sats\nTotal out: {fields[1]:,} sats\nFee: {fee:,} sats\n\n{LOCK_OFFLINE.format('900,000')}It will actually send 1 output" in bridge_said[0][1] and MAINNET_P2WPKH in bridge_said[0][1]
             and f"{fields[1]:,} sats" in bridge_said[0][1] and calls() == 0 and final() is None and send_card() == [True, False], f"{bridge_said} {calls()}")
        bridge_said.clear()
        bridge_yes[0] = True
        tails.evaluate("""() => { const b = document.getElementById('broadcastTx'), s = document.getElementById('broadcastSection'); window.held = {};
          new MutationObserver(() => { if (s.style.display !== 'none') held.shown ??= [performance.now(), b.disabled]; }).observe(s, { attributes: true });
          new MutationObserver(() => { if (!b.disabled && held.shown) held.free ??= performance.now(); }).observe(b, { attributes: true }); }""")
        tails.click("#combinePsbt")
        tails.wait_for_function("() => held.free", timeout=5000)
        held = tails.evaluate("() => [held.shown[1], held.free - held.shown[0]]")
        test(f"{name}: the hand-off button waits 700 ms after the transaction is shown", held[0] is True and held[1] > 650, f"{held}")
        got = tails.evaluate(VERIFY, [final(), coins])
        test(f"{name}: signed after one question: both signatures are valid, by the coins' own keys, sighash ALL, and it pays what was asked",
             [t for t, _ in bridge_said] == ["confirm"] and calls() == 2 and got["outs"] == [[MAINNET_P2WPKH, fields[1]]]
             and len(got["ins"]) == 2 and all(i["valid"] and i["type"] == 1 and i["key"] == (33 if compressed else 65) for i in got["ins"]), f"{got} {bridge_said}")
        test(f"{name}: the transaction is on the screen, to review, save and show as a QR code", send_card() == [True, True]
             and all(tails.is_visible(s) for s in ("#finalTxPreview", "#downloadFinalPsbt", "#showFinalTxQr", "#broadcastTx", "#combinedDone"))
             and tails.text_content("#combinedDone") == "Signed. Review below, then send.")
        # DER signatures vary by a byte or two, so they are left out
        sizes[name] = (got["vsize"] - sum(i["sig"] for i in got["ins"]), estimate, got["vsize"])

        # Back to step 1, an edit that redraws the steps, and forward again
        signed = final()
        tails.click("#backToCreate")
        tails.fill("#feeRate", "3")
        again = step2()
        tails.click("#backToCreate")
        retype_key(coins[0]["wif"])
        redrawn = step2()
        test(f"{name}: the transaction stays when step 1 is visited and edited", again == redrawn == [True, True] and final() == signed
             and tails.is_visible("#finalTxPreview"), f"{again} {redrawn}")
        seen = tails.content() + "".join(tails_log) + say()
        test(f"{name}: no key in the page, the console or a message", not any(c["wif"] in seen for c in coins))
        bridge_yes[0] = True
        tails.click(".step-indicator .step >> nth=0")
        cleared = step2()
        test(f"{name}: clearing the page takes everything away, and the words are the general ones again", final() is None and cleared == [True, False]
             and tails.text_content("#combinePsbt") == "Combine signatures and review" and tails.text_content("#psbtListHeading") == "Signed files added (PSBT):"
             and tails.text_content("#combineIntro").startswith("Add the signed file (PSBT) from each wallet"), f"{cleared}")
    test("an uncompressed key makes each input exactly 32 vB larger, which the online page cannot know", sizes["uncompressed"][0] - sizes["compressed"][0] == 64
         and sizes["uncompressed"][1] == sizes["compressed"][1] and sizes["compressed"][2] <= sizes["compressed"][1] < sizes["uncompressed"][2], f"{sizes}")

    # Each of these is refused and nothing is signed
    coin = new_coins(("p2pkh", True, 100000))[0]
    other = new_coins(("p2pkh", True, 100000))[0]
    unsigned = online_file([coin])
    strangers = new_coins(*[("p2pkh", True, 100000)] * 5)

    def edit_psbt(js, lock=900000, sequence=0xfffffffd, pays=99000):
        """A file as the online page makes it, then changed: p the PSBT, c the coin, s coins of others."""
        return bytes.fromhex(online.evaluate("""([c, s, lock, sequence, pays, to, js]) => { const B = window._Buffer, btc = window._bitcoin;
          let p = new btc.Psbt({ network: btc.networks.bitcoin }); p.setLocktime(lock);
          const add = k => p.addInput({ hash: k.txid, index: k.vout, sequence, nonWitnessUtxo: B.from(k.prev, 'hex') });
          add(c); p.addOutput({ address: to, value: BigInt(pays) });
          p = btc.Psbt.fromHex(p.toHex(), { network: btc.networks.bitcoin });  // a field can be deleted only from a file that was read
          ({ bare: () => { delete p.data.inputs[0].nonWitnessUtxo; },
             claim: () => { delete p.data.inputs[0].nonWitnessUtxo; p.data.inputs[0].witnessUtxo = { script: B.from(c.spk, 'hex'), value: 100000n }; },
             none: () => p.updateInput(0, { sighashType: 2 }), one: () => add(s[0]), many: () => s.forEach(add),
             signed: () => { add(s[0]); p.addOutput({ address: s[1].address, value: 88000n });
               p.signInput(1, window._ECPair.fromWIF(s[0].wif, btc.networks.bitcoin)); },
             same: () => {} })[js]();
          return p.toHex(); }""", [coin, strangers, lock, sequence, pays, MAINNET_P2WPKH, js]))
    at = [f"{c['txid']}:{c['vout']}" for c in strangers]
    for name, typed, data, says, asked in (
            ("a typed amount that contradicts the previous transaction", {"value": 90000}, unsigned, "but 100,000 sats according to the previous transaction", 0),
            ("a file without the previous transaction", {}, edit_psbt("bare"), "Could not sign", 1),
            ("a file that has only a witnessUtxo for it", {}, edit_psbt("claim"), "Could not sign", 1),
            ("the key of another coin", {"wif": other["wif"]}, unsigned, "Could not sign", 1),
            ("a file that declares SIGHASH_NONE", {}, edit_psbt("none"), "NONE", 0),
            ("a file with a coin nobody has a key for", {}, edit_psbt("one"), "The file spends 1 coin that is not in step 1:\n" + at[0]
             + "\n\nNothing was signed. Add it with its private key, or make the file again without it.", 0),
            ("a file with five of them", {}, edit_psbt("many"), "The file spends 5 coins that are not in step 1:\n" + "\n".join(at[:3])
             + "\nand 2 more\n\nNothing was signed. Add them with their private keys, or make the file again without them.", 0)):
        offline_form([coin], **typed)
        step2()
        add_file(data)
        tails.click("#combinePsbt")
        kinds = [t for t, _ in bridge_said]
        test(f"{name}: refused, nothing signed", kinds == ["confirm"] * asked + ["alert"] and says in bridge_said[-1][1] and nothing_final()
             and (asked or calls() == 0) and send_card() == [True, False], f"{bridge_said} {calls()}")

    def question(data, pg=None):
        """What Combine asks about this file; the answer is no."""
        pg = pg or tails
        if pg is tails:
            offline_form([coin])
            step2()
        bridge_said.clear()
        bridge_yes[0] = False
        pg.set_input_files("#psbtFiles", {"name": "sweep.psbt", "mimeType": "application/octet-stream", "buffer": data})
        pg.wait_for_selector("#psbtList .psbt-list-item")
        pg.click("#combinePsbt")
        bridge_yes[0] = True
        pg.click("#psbtList .remove")
        return bridge_said[0][1] if bridge_said and bridge_said[0][0] == "confirm" else ""
    asked = question(edit_psbt("signed"))
    test("a coin of somebody else, signed, and an output more: the question lists both outputs, and a no signs nothing", "It will actually send 2 outputs, 187,000 sats in all" in asked
         and MAINNET_P2WPKH in asked and strangers[1]["address"] in asked and "88,000 sats" in asked and calls() == 0 and nothing_final(), asked)
    HIGH = "Fee: 26,000 sats\n\nThe miner fee would be 26,000 sats (26.00% of the inputs), which is unusually high.\n\n"
    LOCK = "Lock time: it cannot be sent before block {}.\n\n"
    ends = lambda q: q[q.index("Fee: "):q.index("It will actually")] if "Fee: " in q else q
    got = [ends(question(edit_psbt("same", **k))) for k in ({"pays": 74000, "lock": 950000}, {"pays": 75000, "lock": 950000}, {"pays": 75000, "lock": 0},
           {"pays": 75000, "lock": 950000, "sequence": 0xffffffff}, {"pays": 75000, "lock": 1600000000})]
    test("offline, the question names a fee above 25% and any block height, unless the lock time has no effect or is a past date",
         got == [HIGH + LOCK_OFFLINE.format("950,000"), "Fee: 25,000 sats\n\n" + LOCK_OFFLINE.format("950,000")] + ["Fee: 25,000 sats\n\n"] * 3 and calls() == 0, f"{got}")
    date = question(edit_psbt("same", lock=4000000000))
    test("a future date is named too", "Lock time: it cannot be sent before " in date and "block" not in date[date.index("Lock time"):].split("\n")[0] and "2096" in date, date)
    online.evaluate("() => window._fn.resetAll()")
    online.click(".step-indicator .step >> nth=1")
    got = [ends(question(edit_psbt("same", **k), online)) for k in ({"lock": 900000}, {"lock": 950000}, {"pays": 74000, "lock": 900000})]
    test("online, the height is known: only a later block and the high fee are named", got == ["Fee: 1,000 sats\n\n", "Fee: 1,000 sats\n\n" + LOCK.format("950,000"), HIGH], f"{got}")

    # The file as QR codes, through the page's scan handler
    offline_form([coin])
    step2()
    for part in bbqr_parts(unsigned, "P", 3):
        tails.evaluate("part => window._fn.handleScannedQR(part, [])", part)
    tails.wait_for_selector("#psbtList .psbt-list-item")
    tails.click("#combinePsbt")
    got = tails.evaluate(VERIFY, [final(), [coin]]) if final() else {}
    test("the unsigned file scanned as QR codes: signed", got and got["ins"][0].get("valid"), f"{got} {bridge_said}")

    offline_form([coin, other])
    step2()
    add_file(unsigned)
    tails.click("#combinePsbt")
    test("a coin typed here that the file lacks: said without calling the file signed", "1 WIF input in step 1 is not in the file, so it cannot be signed" in say()
         and "Add the file that contains this input" in say() and final() is None, say())

    # One coin: the whole text, then a sweep with every kind of coin
    offline_form([coin])
    tails.click("#createPsbt")
    test("one coin: the text fits the number", bridge_said == [("alert", one_said)], say())
    mix = new_coins(("p2pkh", True, 50000), ("p2wpkh", True, 60000), ("p2sh-p2wpkh", True, 70000), ("p2tr", True, 80000))
    unsigned = online_file(mix)
    offline_form(mix)
    tails.click("#createPsbt")
    step2()
    add_file(unsigned)
    tails.click("#combinePsbt")
    got = tails.evaluate(VERIFY, [final(), mix]) if final() else {}
    test("every kind of coin by its address, all keys here: signed together, every signature valid", got and len(got["ins"]) == 4 and all(i["valid"] for i in got["ins"])
         and "add every coin by its address" in bridge_said[0][1], f"{got} {bridge_said}")

    # A one-click sweep stands alone on step 2
    native = new_coins(("p2wpkh", True, 100000))[0]
    offline_form([native])
    tails.click("#createPsbt")
    tails.wait_for_selector("#cardBroadcast", state="visible")
    first = final()
    test("control: one click still signs native SegWit, and shows only the transaction", first and send_card() == [False, True] and not bridge_said, f"{bridge_said}")
    tails.click("#backToCreate")
    row = tails.locator("#utxoContainer [data-utxo]").first
    for field, value in enumerate((coin["txid"], coin["vout"], coin["value"], coin["spk"])):
        row.locator("input").nth(field).fill(str(value))
    retype_key(coin["wif"])
    tails.click("#createPsbt")
    clear = one_said.replace("page, open step 2", "page, click step 1 (Build) to clear the page, and enter the coins and keys again. Then open step 2")
    test("a legacy coin after it: the text says to clear the page first", bridge_said == [("alert", clear)], say())
    test("step 2 then shows the earlier transaction alone, with no place for a file above it", step2() == [False, True] and final() == first)
    file = online_file([coin])
    offline_form([coin])  # clears the page with a click on step 1
    shown = step2()
    add_file(file)
    tails.click("#combinePsbt")
    got = tails.evaluate(VERIFY, [final(), [coin]]) if final() else {}
    test("cleared and entered again as the text says: the file is signed", shown == [True, False] and got and got["ins"][0].get("valid"), f"{shown} {got} {bridge_said}")
    # Back to step 1 and only the rows change
    offline_form([native])
    tails.click("#createPsbt")
    tails.click("#backToCreate")
    retype_key(native["wif"])
    test("a one-click transaction, then a row changed: it still stands alone", step2() == [False, True] and final() is not None)
    # A Create that fails takes the earlier transaction away, so a file can be added again
    tails.click("#backToCreate")
    retype_key(other["wif"])
    bridge_said.clear()
    tails.click("#createPsbt")
    test("a Create that fails after it: step 2 takes a file again", "Could not sign" in say() and final() is None and step2() == [True, False], f"{send_card()} {say()}")

    # Coins without a key here belong to another wallet
    offline_form([coin], wif="")
    row = tails.locator("#utxoContainer [data-utxo]").first
    row.locator(".hw-toggle").click()
    for field, value in ((".hw-xfp", "aabbccdd"), (".hw-path", "m/44'/0'/0'/0/0"), (".hw-pubkey", coin["pubkey"])):
        row.locator(field).fill(value)
    tails.click("#createPsbt")
    test("a hardware wallet's coin: add it there by hand, and no word of private keys or the box", say() == one_said.split("\n\n1.")[0]
         + "\n\n1. On the online page, add every coin by hand with the details you entered here. " + ENTER + " Then click \"Create transaction to sign\" and download the file."
         "\n2. Sign that file with your wallet.\n3. Open step 2 (Send) there or on this offline page, add the signed file and click \"Combine signatures and review\".", say())
    type_coin(other)
    bridge_said.clear()
    tails.click("#createPsbt")
    test("with a key for one of two: both ways, and the other wallet signs first", "each coin that has a private key here by its address, and the others by hand" in say()
         and "\n3. Sign that file with the wallet of the other coins.\n4. Back on this offline page, open step 2 (Send), add the signed file and click \"Combine signatures and review\"." in say(), say())
    offline_form([native])
    tails.click("#createPsbt")  # one click, signed
    tails.click("#backToCreate")
    row = tails.locator("#utxoContainer [data-utxo]").first
    row.locator(".wif-toggle").click() if not row.locator(".wif-clear").is_visible() else None
    row.locator(".wif-clear").click()
    for field, value in enumerate((coin["txid"], coin["vout"], coin["value"], coin["spk"])):
        row.locator("input").nth(field).fill(str(value))
    row.locator(".hw-toggle").click()
    for field, value in ((".hw-xfp", "aabbccdd"), (".hw-path", "m/44'/0'/0'/0/0"), (".hw-pubkey", coin["pubkey"])):
        row.locator(field).fill(value)
    tails.click("#createPsbt")
    test("a hardware wallet's coin after an earlier Create: only there, because Combine here would refuse the file",
         say().endswith("\n3. Open step 2 (Send) there, add the signed file and click \"Combine signatures and review\"."), say())
    # That hand-typed row works on the online page, as the text promises
    find_coins([])
    online.click("#addInputButton")
    row = online.locator("#utxoContainer [data-utxo]").last
    for field, value in enumerate((coin["txid"], coin["vout"], coin["value"], coin["spk"])):
        row.locator("input").nth(field).fill(str(value))
    row.locator(".hw-toggle").click()
    for field, value in ((".hw-xfp", "aabbccdd"), (".hw-path", "m/44'/0'/0'/0/0"), (".hw-pubkey", coin["pubkey"])):
        row.locator(field).fill(value)
    bridge_said.clear()
    online.click("#createPsbt")
    fields = online.evaluate("""() => { const i = window._bitcoin.Psbt.fromHex(document.getElementById('psbtHex').textContent).data.inputs[0];
      return Object.keys(i).sort(); }""") if online.is_visible("#psbtResult") else None
    test("the online page takes that coin by hand, without the box", fields == ["bip32Derivation", "nonWitnessUtxo"] and not bridge_said, f"{fields} {bridge_said}")
    # A P2SH coin with a key that does not fit: no route, because that key signs it nowhere
    nested = new_coins(("p2sh-p2wpkh", True, 100000))[0]
    offline_form([nested], wif=other["wif"])
    tails.click("#createPsbt")
    test("a P2SH coin with another coin's key: only the way out that helps", "Nothing was created.\n\nA nested SegWit coin (its address starts with 3)" in say()
         and "online page" not in say(), say())

    # The online page keeps its layout and words
    online.evaluate("() => window._fn.resetAll()")
    online.click("#addInputButton")
    online.locator("#utxoContainer .wif-toggle").last.click()
    online.locator("#utxoContainer .wif-key").last.fill(native["wif"])
    online.click(".step-indicator .step >> nth=1")
    test("control: online, with a key for every coin, step 2 takes no files", not online.is_visible("#combineSection") and online.is_visible("#broadcastSection")
         and online.text_content("#combinePsbt") == "Combine signatures and review" and online.text_content("#psbtListHeading") == "Signed files added (PSBT):"
         and online.text_content("#combineIntro").startswith("Add the signed file (PSBT) from each wallet"))
    away = [r for r in tails_requests if r != offline_url and not r.startswith(("data:", "blob:", "about:"))]
    test("the offline page made no request in all of this", away == [], f"{away[:3]}")
    bridge.close()

    # ========================================================
    section("48. Content Security Policy")
    # ========================================================
    # A meta CSP turns "no exfil call found by scanning" into "no exfil
    # connection can succeed" -- it survives even a scanner bypass. Static
    # checks below inspect the actual <meta> tag (not a raw grep -- the CSP
    # doc comment right above it in index.html mentions the policy in prose
    # and would false-positive a plain substring search); the runtime check
    # drives a real browser against the real page to prove script-src /
    # connect-src are actually enforced, not just present as text.

    def _csp_meta_content(html):
        m = re.search(
            r'<meta[^>]*http-equiv="Content-Security-Policy"[^>]*content="([^"]*)"',
            html, re.I)
        return m.group(1) if m else None

    with open(os.path.join(_PROJECT_ROOT, "index.html"), encoding="utf-8") as f:
        index_html_src = f.read()
    index_csp = _csp_meta_content(index_html_src)
    test("index.html: CSP meta tag present", index_csp is not None)
    index_csp_directives = dict(
        d.strip().split(" ", 1) for d in (index_csp or "").split(";") if d.strip())
    test("index.html: CSP script-src is 'self' (no 'unsafe-inline')",
         index_csp_directives.get("script-src") == "'self'",
         index_csp_directives.get("script-src"))

    # No inline <script>...</script> body remains -- only <script src=...>
    # tags. Strip HTML comments first: index.html's own CSP section documents
    # the no-inline-script rule with a literal "<script>" example inside a
    # comment, which would otherwise false-positive this scan.
    index_html_no_comments = re.sub(r"<!--.*?-->", "", index_html_src, flags=re.S)
    inline_script_bodies = [
        body for body in re.findall(
            r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
            index_html_no_comments, re.S | re.I)
        if body.strip()
    ]
    test("index.html: no inline <script> body remains (app logic lives in app.js)",
         inline_script_bodies == [], f"{len(inline_script_bodies)} inline script body(ies) found")

    # offline_html_path was built fresh by section 47, above.
    with open(offline_html_path, encoding="utf-8") as f:
        offline_html_src = f.read()
    offline_csp = _csp_meta_content(offline_html_src)
    test("offline build: CSP meta tag present", offline_csp is not None)
    test("offline build: CSP connect-src is 'none' (zero network resources left after inlining)",
         "connect-src 'none'" in (offline_csp or ""), offline_csp)

    # --- runtime: drive a real page and prove the policy is actually
    #     enforced by the browser, not just present as text in <head>. ---
    csp_page = page.context.new_page()
    csp_page.add_init_script("window.__TEST_MODE__ = true;")
    csp_page.goto(base_url)
    csp_page.wait_for_function("() => window._fn !== undefined", timeout=10000)

    csp_result = csp_page.evaluate("""async () => {
        let crossOriginBlocked = false;
        try {
            await fetch('https://example.com/csp-probe');
        } catch (e) {
            crossOriginBlocked = true;
        }
        let sameOriginThrew = false;
        try {
            await fetch('/nonexistent-path-csp-probe');
        } catch (e) {
            sameOriginThrew = true;
        }
        return { crossOriginBlocked, sameOriginThrew };
    }""")
    test("runtime: cross-origin fetch() is blocked by CSP (connect-src)",
         csp_result.get("crossOriginBlocked") is True, csp_result)
    test("runtime: same-origin fetch() to a missing path is NOT blocked by CSP "
         "(may 404, but must not throw a TypeError)",
         csp_result.get("sameOriginThrew") is False, csp_result)
    test("runtime: window._fn still exposes after the app.js extraction "
         "(add_init_script runs before the page's CSP-governed scripts, so the test hook survives)",
         csp_page.evaluate("() => typeof window._fn === 'object'"))

    csp_page.close()

    # ========================================================
    section("49. Custom Backend (point a network at your own esplora-compatible node)")
    # ========================================================
    # Privacy: let a user route one network's mempool.space-shaped calls to
    # their own electrs/Fulcrum-backed/esplora instance instead, without
    # loosening the CSP beyond the four localhost entries it now carries.

    def clear_backend_overrides():
        page.evaluate("""() => {
            ['mainnet', 'testnet', 'regtest'].forEach(n => window._fn.setBackendOverride(n, null));
        }""")

    clear_backend_overrides()

    # --- default (no override) behaviour is byte-identical to before ---
    # (section 2b above pins the three literal default URLs; this just
    # re-confirms an override-aware getMempoolBaseUrl() still produces them
    # when nothing is saved.)
    page.select_option("#network", "mainnet")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: no override -> default mainnet URL unchanged",
         result == "https://mempool.space/api", f"got {result}")

    # --- override set -> getMempoolBaseUrl() returns it ---
    page.evaluate("() => window._fn.setBackendOverride('mainnet', 'http://127.0.0.1:19999/api')")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: override set -> getMempoolBaseUrl returns it",
         result == "http://127.0.0.1:19999/api", f"got {result}")

    # --- cleared -> default restored ---
    page.evaluate("() => window._fn.setBackendOverride('mainnet', null)")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: override cleared -> default restored",
         result == "https://mempool.space/api", f"got {result}")

    # --- per-network independence ---
    page.evaluate("""() => {
        window._fn.setBackendOverride('mainnet', 'http://127.0.0.1:11111/api');
        window._fn.setBackendOverride('testnet', 'http://127.0.0.1:22222/api');
    }""")
    page.select_option("#network", "mainnet")
    mainnet_url = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    page.select_option("#network", "testnet")
    testnet_url = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: per-network independence",
         mainnet_url == "http://127.0.0.1:11111/api" and testnet_url == "http://127.0.0.1:22222/api",
         f"mainnet={mainnet_url} testnet={testnet_url}")
    clear_backend_overrides()

    # --- regtest+serverMode '/api' precedence, unless an override is set ---
    page.select_option("#network", "regtest")
    page.evaluate("() => { window._fn.serverMode = true; }")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: regtest+serverMode with no override -> '/api' unchanged",
         result == "/api", f"got {result}")
    page.evaluate("() => window._fn.setBackendOverride('regtest', 'http://127.0.0.1:33333/api')")
    result = page.evaluate("() => window._fn.getMempoolBaseUrl()")
    test("Custom backend: an explicit regtest override beats serverMode's '/api' precedence",
         result == "http://127.0.0.1:33333/api", f"got {result}")
    page.evaluate("() => { window._fn.serverMode = false; }")
    clear_backend_overrides()

    # --- resetAll() leaves the override alone (it's environment config, not
    #     transaction state) ---
    page.select_option("#network", "mainnet")
    page.evaluate("() => window._fn.setBackendOverride('mainnet', 'http://127.0.0.1:55555/api')")
    page.evaluate("() => window._fn.resetAll()")
    after_reset = page.evaluate("() => window._fn.getBackendOverride('mainnet')")
    test("Custom backend: resetAll() does not clear the backend override",
         after_reset == "http://127.0.0.1:55555/api", f"got {after_reset}")
    clear_backend_overrides()

    # --- persistence survives reload, and the saved override for the
    #     detected network is loaded into the input on init ---
    page.evaluate("() => window._fn.setBackendOverride('testnet', 'http://127.0.0.1:44444/api')")
    page.reload()
    page.wait_for_function("() => window._fn !== undefined", timeout=15000)
    page.wait_for_function("() => window._fn.networkDetected === true", timeout=15000)
    page.evaluate("() => window._fn.fetchTipHeight()")  # settle the stubbed tip route, as at initial load
    detected_net = page.evaluate("() => document.getElementById('network').value")
    persisted = page.evaluate("() => window._fn.getBackendOverride('testnet')")
    test("Custom backend: override persists across reload",
         persisted == "http://127.0.0.1:44444/api", f"got {persisted}")
    if detected_net == "testnet":
        backend_input_val = page.evaluate("() => document.getElementById('backendUrl').value")
        test("Custom backend: reload loads the saved override into the input for the detected network",
             backend_input_val == "http://127.0.0.1:44444/api", f"got {backend_input_val}")
    clear_backend_overrides()
    page.select_option("#network", "mainnet")

    # --- origin validation: same-origin / mempool.space / localhost accepted,
    #     everything else rejected with the why-and-how explanation ---
    result = page.evaluate("() => window._fn.validateBackendOrigin('https://evil.example/api')")
    test("Custom backend: third-party origin rejected",
         bool(result.get("error")), result)
    err_text = result.get("error", "")
    test("Custom backend: rejection explains WHY (exfiltration risk) and HOW (tunnel / self-host)",
         "exfiltrate" in err_text and "ssh -L" in err_text and "same-origin" in err_text.lower(),
         err_text)

    result = page.evaluate("() => window._fn.validateBackendOrigin('http://127.0.0.1:3006/api')")
    test("Custom backend: http://127.0.0.1:<port> accepted",
         "error" not in result and result.get("url") == "http://127.0.0.1:3006/api", result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('http://localhost:3006/api')")
    test("Custom backend: http://localhost:<port> accepted",
         "error" not in result and result.get("url") == "http://localhost:3006/api", result)

    same_origin_url = base_url.rsplit("/", 1)[0] + "/api/"
    result = page.evaluate(f"() => window._fn.validateBackendOrigin('{same_origin_url}')")
    test("Custom backend: same-origin accepted, trailing slash trimmed",
         "error" not in result and result.get("url") == same_origin_url.rstrip("/"), result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('https://mempool.space/testnet4/api')")
    test("Custom backend: https://mempool.space accepted (any path)",
         "error" not in result and result.get("url") == "https://mempool.space/testnet4/api", result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('http://mempool.space/api')")
    test("Custom backend: plain http:// to mempool.space rejected (must be https)",
         bool(result.get("error")), result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('http://evil.example:3006/api')")
    test("Custom backend: non-local http origin (not mempool.space, not localhost) rejected",
         bool(result.get("error")), result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('')")
    test("Custom backend: empty input rejected", bool(result.get("error")), result)

    result = page.evaluate("() => window._fn.validateBackendOrigin('not a url')")
    test("Custom backend: unparsable input rejected", bool(result.get("error")), result)

    # --- fee fallback chain: /v1/fees/recommended fails -> /fee-estimates
    #     (stock esplora) succeeds -> synthesized presets ---
    def fee_404_route(route, request):
        route.fulfill(status=404, body="not found")

    def fee_estimates_route(route, request):
        route.fulfill(status=200, content_type="application/json",
                       body='{"1": 87.882, "2": 60.1, "3": 45.5, "6": 30.2, '
                            '"144": 5.9, "504": 2.1, "1008": 1.1}')

    page.route("**/v1/fees/recommended", fee_404_route)
    page.route("**/fee-estimates", fee_estimates_route)
    page.evaluate("async () => { await window._fn.fetchFeeRates(); }")
    fast_rate = page.evaluate('() => document.querySelector(\'.fee-preset[data-speed="fast"]\').dataset.rate')
    med_rate = page.evaluate('() => document.querySelector(\'.fee-preset[data-speed="medium"]\').dataset.rate')
    slow_rate = page.evaluate('() => document.querySelector(\'.fee-preset[data-speed="slow"]\').dataset.rate')
    test("Custom backend: fee fallback synthesizes fastestFee = ceil(est[\"1\"])",
         fast_rate == "88", f"got {fast_rate}")
    test("Custom backend: fee fallback synthesizes halfHourFee = ceil(est[\"3\"])",
         med_rate == "46", f"got {med_rate}")
    test("Custom backend: fee fallback synthesizes hourFee = ceil(est[\"6\"])",
         slow_rate == "31", f"got {slow_rate}")
    page.unroute("**/v1/fees/recommended", fee_404_route)
    page.unroute("**/fee-estimates", fee_estimates_route)

    # --- fee fallback chain: both endpoints fail -> current manual-entry
    #     failure behaviour (unchanged) ---
    def fee_500_route(route, request):
        route.fulfill(status=500, body="err")

    def fee_estimates_500_route(route, request):
        route.fulfill(status=500, body="err")

    page.route("**/v1/fees/recommended", fee_500_route)
    page.route("**/fee-estimates", fee_estimates_500_route)
    page.evaluate("async () => { await window._fn.fetchFeeRates(); }")
    fast_text = page.evaluate('() => document.querySelector(\'.fee-preset[data-speed="fast"]\').textContent')
    test("Custom backend: total fee failure falls back to manual entry (N/A), as before",
         "N/A" in fast_text, fast_text)
    page.unroute("**/v1/fees/recommended", fee_500_route)
    page.unroute("**/fee-estimates", fee_estimates_500_route)
    # Restore normal fee-preset button state (the setup-level 200 stub is
    # active again now that both temporary handlers above were removed).
    page.evaluate("async () => { await window._fn.fetchFeeRates(); }")

    # --- static guard: CSP connect-src carries exactly the four localhost
    #     entries and nothing else new (self + mempool.space were already
    #     there; a broader grant here would reopen the exfiltration channel
    #     the CSP exists to close) ---
    with open(os.path.join(_PROJECT_ROOT, "index.html"), encoding="utf-8") as f:
        backend_index_html = f.read()
    csp_meta_match = re.search(
        r'<meta[^>]*http-equiv="Content-Security-Policy"[^>]*content="([^"]*)"',
        backend_index_html, re.I)
    csp_content = csp_meta_match.group(1) if csp_meta_match else ""
    connect_src_match = re.search(r'connect-src\s+([^;]+);', csp_content)
    connect_src_tokens = set((connect_src_match.group(1).strip() if connect_src_match else "").split())
    expected_connect_src = {
        "'self'", "https://mempool.space",
        "http://localhost:*", "http://127.0.0.1:*",
        "https://localhost:*", "https://127.0.0.1:*",
    }
    test("index.html: CSP connect-src is exactly self + mempool.space + the four localhost entries "
         "(guards against future broadening)",
         connect_src_tokens == expected_connect_src, connect_src_tokens)

    # --- cleanup: leave no overrides behind ---
    clear_backend_overrides()
    page.select_option("#network", "mainnet")

    # ========================================================
    section("50. Connect-bridge health contract (server/server.py --connect)")
    # ========================================================
    # server/server.py now reports a 'mode' in /api/health: 'static' | 'regtest'
    # | 'connect'. Plain static mode (no --regtest, no --connect) must NOT flip
    # the frontend into serverMode -- that used to be implied by "no /api/health
    # at all", but a static server can now answer health too. Connect mode
    # auto-selects the network from the bridged chain instead of always regtest.

    def _connect_health_page(health_body):
        """A fresh page with /api/health stubbed to health_body (a dict),
        the usual tip/fee/tx stubs so load doesn't hang on mempool.space, and
        window._fn ready."""
        p = page.context.new_page()
        p.add_init_script("window.__TEST_MODE__ = true;")
        p.route("**/api/health", lambda route, req: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(health_body)))
        p.route("**/blocks/tip/height",
                lambda route, req: route.fulfill(status=200, content_type="text/plain", body="900000"))
        p.route("**/api/tx/*/hex", lambda route, req: route.fulfill(status=404, body="Transaction not found"))
        p.route("**/v1/fees/recommended", lambda route, req: route.fulfill(
            status=200, content_type="application/json",
            body='{"fastestFee":3,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}'))
        p.goto(base_url)
        p.wait_for_function("() => window._fn !== undefined", timeout=15000)
        p.wait_for_function("() => window._fn.networkDetected === true", timeout=15000)
        p.evaluate("() => { window._fn.txRetryUnit = 1; }")  # no pauses between failed lookups
        return p

    # --- static-mode health (mode: 'static') does not enable serverMode;
    #     network detection falls through to the localhost default (testnet) ---
    static_page = _connect_health_page({"status": "ok", "mode": "static", "regtest": False, "chain": None})
    test("connect-health: static mode -> serverMode false",
         static_page.evaluate("() => window._fn.serverMode") is False)
    test("connect-health: static mode -> serverConnectMode false",
         static_page.evaluate("() => window._fn.serverConnectMode") is False)
    static_net = static_page.evaluate("() => document.getElementById('network').value")
    test("connect-health: static mode -> network falls through to localhost default (testnet)",
         static_net == "testnet", static_net)
    static_page.close()

    # --- legacy health (no 'mode', just 'regtest': true) still treated as regtest ---
    legacy_page = _connect_health_page({"status": "ok", "regtest": True, "rpc_port": 18443})
    test("connect-health: legacy 'regtest: true' (no mode) -> serverMode true",
         legacy_page.evaluate("() => window._fn.serverMode") is True)
    test("connect-health: legacy 'regtest: true' (no mode) -> serverConnectMode false",
         legacy_page.evaluate("() => window._fn.serverConnectMode") is False)
    legacy_net = legacy_page.evaluate("() => document.getElementById('network').value")
    test("connect-health: legacy 'regtest: true' -> network selects regtest",
         legacy_net == "regtest", legacy_net)
    legacy_page.close()

    # --- connect-mode health auto-selects the mapped network from 'chain' ---
    connect_page = _connect_health_page({"status": "ok", "mode": "connect", "regtest": False,
                                         "chain": "testnet4", "rpc_host": "127.0.0.1", "rpc_port": 48332})
    test("connect-health: connect mode -> serverMode true",
         connect_page.evaluate("() => window._fn.serverMode") is True)
    test("connect-health: connect mode -> serverConnectMode true",
         connect_page.evaluate("() => window._fn.serverConnectMode") is True)
    connect_net = connect_page.evaluate("() => document.getElementById('network').value")
    test("connect-health: connect mode chain=testnet4 -> network auto-selects testnet",
         connect_net == "testnet", connect_net)
    test("connect-health: connect mode -> UTXO fetch timeout raised to 10 minutes",
         connect_page.evaluate("() => window._fn.utxoFetchTimeoutMs()") == 600000)
    connect_page.close()

    # --- connect mode chain=regtest -> network selects regtest ---
    connect_regtest_page = _connect_health_page({"status": "ok", "mode": "connect", "regtest": False,
                                                 "chain": "regtest", "rpc_host": "127.0.0.1", "rpc_port": 18443})
    connect_regtest_net = connect_regtest_page.evaluate("() => document.getElementById('network').value")
    test("connect-health: connect mode chain=regtest -> network auto-selects regtest",
         connect_regtest_net == "regtest", connect_regtest_net)
    connect_regtest_page.close()

    # --- connect mode chain=mainnet -> network selects mainnet ---
    connect_mainnet_page = _connect_health_page({"status": "ok", "mode": "connect", "regtest": False,
                                                 "chain": "mainnet", "rpc_host": "127.0.0.1", "rpc_port": 8332})
    connect_mainnet_net = connect_mainnet_page.evaluate("() => document.getElementById('network').value")
    test("connect-health: connect mode chain=mainnet -> network auto-selects mainnet",
         connect_mainnet_net == "mainnet", connect_mainnet_net)
    connect_mainnet_page.close()

    # --- regtest-spawn mode (mode: 'regtest') behaves exactly as before:
    #     serverMode true, serverConnectMode false, timeout unchanged ---
    regtest_page = _connect_health_page({"status": "ok", "mode": "regtest", "regtest": True,
                                         "rpc_port": 18443, "datadir": "/tmp/x"})
    test("connect-health: regtest mode -> serverMode true, serverConnectMode false",
         regtest_page.evaluate("() => window._fn.serverMode") is True
         and regtest_page.evaluate("() => window._fn.serverConnectMode") is False)
    test("connect-health: regtest mode -> network selects regtest",
         regtest_page.evaluate("() => document.getElementById('network').value") == "regtest")
    test("connect-health: regtest mode -> UTXO fetch timeout unchanged (15s)",
         regtest_page.evaluate("() => window._fn.utxoFetchTimeoutMs()") == 15000)
    regtest_page.close()


# ============================================================
# Main
# ============================================================

def main():
    port = find_free_port()
    os.chdir(_PROJECT_ROOT)
    httpd = start_http_server(port)
    base_url = f"http://127.0.0.1:{port}/index.html"

    print(f"Server started at http://127.0.0.1:{port}")
    print(f"Mode: {'headed' if HEADED else 'headless'}\n")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=not HEADED)
            context = browser.new_context(accept_downloads=True)
            page = context.new_page()

            # Enable test mode
            page.add_init_script("window.__TEST_MODE__ = true;")

            run_tests(page, base_url)

            browser.close()
    except Exception:
        traceback.print_exc()
        global _fail_count
        _fail_count += 1
        _failures.append("uncaught exception")
    finally:
        httpd.shutdown()

    suite_finish(_pass_count, _fail_count, _failures)


if __name__ == "__main__":
    main()
