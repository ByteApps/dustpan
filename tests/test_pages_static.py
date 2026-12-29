#!/usr/bin/env python3
"""Production GitHub Pages mode: static hosting under /dustpan/ with no server.py.

Runs without window.__TEST_MODE__ (so window._fn is absent) and under a
non-localhost hostname, matching what users get on GitHub Pages.
Mocks blockchain API responses so the SPA can fetch UTXOs without a real backend.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import traceback
import urllib.parse

from playwright.sync_api import sync_playwright

from _suite_exit import finish as suite_finish

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)

_pass = _fail = 0
_failures: list[str] = []

# Well-known testnet WIF / derived P2WPKH from vendor-smoke.
TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK"
TESTNET_P2WPKH = "tb1qczxmfezt4ucp6lwyyh2cu7e63cj20z3mja9lka"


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


class PagesStaticHandler(http.server.SimpleHTTPRequestHandler):
    """Serve the repo under /dustpan/ and mock mempool.space-shaped APIs."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=_ROOT, **kwargs)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[pages-static] {args[0]}\n")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path.startswith("/dustpan/"):
            rel = path[len("/dustpan/") :] or "index.html"
            self.path = "/" + rel
            return super().do_GET()
        if path in ("/", "/index.html"):
            self.send_response(302)
            self.send_header("Location", "/dustpan/")
            self.end_headers()
            return
        self.send_error(404, "Pages mode serves only under /dustpan/")

    def do_POST(self):
        self.send_error(404, "No API — production is static")


def start_server(port):
    httpd = QuietHTTPServer(("127.0.0.1", port), PagesStaticHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


MOCK_FEES = {"fastestFee": 5, "halfHourFee": 3, "hourFee": 1, "economyFee": 1, "minimumFee": 1}
_mock_utxo_n = {"n": 0}


def install_api_mocks(page):
    """Route mempool.space (and localhost) API calls to fixtures."""

    def handle(route):
        url = route.request.url
        if "/address/" in url and url.endswith("/utxo"):
            i = _mock_utxo_n["n"]
            _mock_utxo_n["n"] += 1
            body = [{
                "txid": (f"{i:02x}" * 32),
                "vout": 0,
                "value": 150000,
                "status": {"confirmed": True},
            }]
            route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
            return
        if "/v1/fees/recommended" in url or url.endswith("/fee-estimates"):
            route.fulfill(status=200, content_type="application/json", body=json.dumps(MOCK_FEES))
            return
        if "/blocks/tip/height" in url:
            route.fulfill(status=200, content_type="text/plain", body="900000")
            return
        if "/tx/" in url and url.endswith("/hex"):
            route.fulfill(status=404, body="not found")
            return
        if url.rstrip("/").endswith("/tx") and route.request.method == "POST":
            route.fulfill(status=200, content_type="text/plain", body="bb" * 32)
            return
        route.continue_()

    page.route("**/*", handle)


def wait_app_ready(page, timeout=20000):
    """Production build does not expose window._fn / _bitcoin — wait for vendor + UI."""
    page.wait_for_function(
        "() => !!(window.__vendor && window.__vendor.bitcoin "
        "&& document.getElementById('createPsbt'))",
        timeout=timeout,
    )


def main():
    global _fail
    port = free_port()
    os.chdir(_ROOT)
    httpd = start_server(port)
    # Production-like hostname (not localhost) via Chromium host resolver rules.
    host = "dustpan.pages.test"
    base = f"http://{host}:{port}/dustpan/"
    print(f"Pages-static server at {base} (mapped to 127.0.0.1)")

    page_errors = []
    csp_violations = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[f"--host-resolver-rules=MAP {host} 127.0.0.1"],
            )
            context = browser.new_context()
            page = context.new_page()
            # Production behavior: do NOT set window.__TEST_MODE__.
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: csp_violations.append(msg.text)
                if msg.type == "error" and "Content Security Policy" in (msg.text or "")
                else None,
            )
            dialogs = []
            page.on("dialog", lambda d: (dialogs.append(d.message), d.accept()))
            install_api_mocks(page)

            section("GitHub Pages production-like /dustpan/ (non-localhost, no __TEST_MODE__)")
            page.goto(base + "index.html", wait_until="domcontentloaded")
            wait_app_ready(page)

            test(
                "page title loads under /dustpan/",
                "Dustpan" in (page.title() or ""),
                f"title={page.title()!r}",
            )
            test(
                "__TEST_MODE__ is not set (production path)",
                page.evaluate("() => window.__TEST_MODE__ !== true") is True,
            )
            test(
                "window._fn is absent without __TEST_MODE__",
                page.evaluate("() => window._fn === undefined") is True,
            )
            hostname = page.evaluate("() => location.hostname")
            test(
                "page hostname is non-localhost",
                hostname not in ("127.0.0.1", "localhost"),
                f"got {hostname!r}",
            )
            vendor_ok = page.evaluate(
                "() => !!(window.__vendor && window.__vendor.bitcoin && window.__vendor.Buffer)"
            )
            test("vendor/deps.js loaded under subpath", vendor_ok is True)
            create_btn = page.evaluate("() => !!document.getElementById('createPsbt')")
            test("app UI wired (create button present)", create_btn is True)

            # Production defaults to mainnet off localhost; force testnet for WIF fixture.
            page.select_option("#network", "testnet")
            page.wait_for_timeout(300)

            net = page.evaluate("() => document.getElementById('network').value")
            test("network select is testnet for fixture WIF", net == "testnet", f"got {net}")

            section("Create → WIF sign → mocked broadcast")
            page.fill("#fetchAddress", TESTNET_WIF)
            page.click("#fetchUtxosBtn")
            page.wait_for_function(
                "() => document.querySelectorAll('#utxoContainer [data-utxo]').length >= 1",
                timeout=15000,
            )
            n_utxo = page.evaluate(
                "() => document.querySelectorAll('#utxoContainer [data-utxo]').length"
            )
            test("mocked fetch adds UTXO row(s)", n_utxo >= 1, f"got {n_utxo}")

            leaked = page.evaluate(
                """() => {
                  const rows = [...document.querySelectorAll('[data-utxo]')];
                  return rows.some(r => (r.getAttribute('data-wif') || '').length > 10);
                }"""
            )
            test("fetched WIF is not stored in data-wif attribute", leaked is False)

            # Destination via UI: clear existing outputs, add one, wipe, fee.
            page.evaluate(
                """() => {
                  document.getElementById('outputContainer').innerHTML = '';
                }"""
            )
            page.click("#addOutputButton")
            page.wait_for_timeout(200)
            page.fill("#outputContainer [data-output] .output-address", TESTNET_P2WPKH)
            page.check("#outputContainer [data-output] .output-wipe")
            # feeRate may be in a collapsed panel on production — set via DOM.
            page.evaluate(
                """() => {
                  const fee = document.getElementById('feeRate');
                  fee.value = '1';
                  fee.dispatchEvent(new Event('input', { bubbles: true }));
                }"""
            )
            page.click("#createPsbt")
            page.wait_for_function(
                """() => {
                  const el = document.getElementById('wifSignedTxHex');
                  const card = document.getElementById('cardBroadcast');
                  return !!(el && el.textContent && el.textContent.trim().length > 20)
                    || (card && !card.classList.contains('hidden'));
                }""",
                timeout=15000,
            )
            final_hex = page.evaluate(
                "() => (document.getElementById('wifSignedTxHex') || {}).textContent || ''"
            )
            test("create+WIF sign produces finalized tx", len(final_hex.strip()) > 20,
                 f"len={len(final_hex.strip())}")
            on_broadcast = page.evaluate(
                "() => !document.getElementById('cardBroadcast').classList.contains('hidden')"
            )
            test("broadcast card shown after WIF create", on_broadcast is True)

            page.click("#broadcastTx")
            page.wait_for_function(
                """() => {
                  const t = (document.getElementById('broadcastResult') || {}).innerText || '';
                  return t.includes('Broadcasted TXID') || /[0-9a-fA-F]{64}/.test(t);
                }""",
                timeout=10000,
            )
            broadcast_txt = page.evaluate(
                "() => (document.getElementById('broadcastResult') || {}).innerText || ''"
            )
            test(
                "mocked broadcast reports a TXID",
                "Broadcasted TXID" in broadcast_txt or len(broadcast_txt) >= 64,
                f"got {broadcast_txt[:120]!r}",
            )

            section("Combine path (unsigned PSBT → upload → finalize)")
            # Fresh page: manual input + software override → unsigned PSBT, then
            # re-enter WIF and upload the same PSBT for Combine.
            page.goto(base + "index.html", wait_until="domcontentloaded")
            wait_app_ready(page)
            page.select_option("#network", "testnet")
            page.wait_for_timeout(200)
            page.check("#softwareSignerOverride")

            # Derive scriptPubKey for the known testnet WIF via vendor libs
            # (production does not expose window._bitcoin / _ECPair).
            spk = page.evaluate(
                """() => {
                  const v = window.__vendor;
                  const net = v.bitcoin.networks.testnet;
                  const ECPair = v.ECPairFactory(v.ecc);
                  const kp = ECPair.fromWIF(%r, net);
                  const p2 = v.bitcoin.payments.p2wpkh({
                    pubkey: v.Buffer.from(kp.publicKey), network: net });
                  return v.Buffer.from(p2.output).toString('hex');
                }""" % TESTNET_WIF
            )
            page.click("#addInputButton")
            page.wait_for_timeout(200)
            row = page.query_selector("#utxoContainer [data-utxo]")
            inputs = row.query_selector_all("input")
            # txid, vout, sats, scriptPubKey (order from addInput markup)
            inputs[0].fill("aa" * 32)
            inputs[1].fill("0")
            inputs[2].fill("100000")
            row.query_selector(".script-input").fill(spk)

            page.evaluate("() => { document.getElementById('outputContainer').innerHTML = ''; }")
            page.click("#addOutputButton")
            page.fill("#outputContainer [data-output] .output-address", TESTNET_P2WPKH)
            page.fill("#outputContainer [data-output] .output-value", "90000")
            page.evaluate("() => { document.getElementById('feeRate').value = '1'; }")
            page.click("#createPsbt")
            page.wait_for_function(
                """() => {
                  const el = document.getElementById('psbtHex');
                  return !!(el && el.textContent && el.textContent.trim().length > 40);
                }""",
                timeout=15000,
            )
            unsigned_hex = page.evaluate(
                "() => (document.getElementById('psbtHex') || {}).textContent.trim()"
            )
            test("unsigned PSBT created for combine", len(unsigned_hex) > 40)

            # Go to Broadcast while still unsigned (Next is visible only without full WIF).
            page.click("#nextToSign")
            page.wait_for_timeout(400)
            on_bcast = page.evaluate(
                "() => !document.getElementById('cardBroadcast').classList.contains('hidden')"
            )
            test("broadcast/combine card reachable without WIF", on_bcast is True)
            combine_visible = page.evaluate(
                "() => document.getElementById('combineSection').style.display !== 'none'"
            )
            test("combine section shown for non-WIF create", combine_visible is True)

            # Sign the PSBT in the page with the WIF (simulates external/HW return),
            # then upload the signed PSBT so Combine finalizes without needing row WIF
            # (attaching WIF would flip the UI into WIF-only mode and hide Combine).
            signed_hex = page.evaluate(
                """(args) => {
                  const v = window.__vendor;
                  const net = v.bitcoin.networks.testnet;
                  const ECPair = v.ECPairFactory(v.ecc);
                  const kp = ECPair.fromWIF(args.wif, net);
                  const psbt = v.bitcoin.Psbt.fromHex(args.hex, { network: net });
                  psbt.signInput(0, kp);
                  return v.Buffer.from(psbt.toBuffer()).toString('hex');
                }""",
                {"wif": TESTNET_WIF, "hex": unsigned_hex},
            )
            test("externally signed PSBT prepared for combine", len(signed_hex or "") > 40)

            psbt_path = os.path.join(tempfile.gettempdir(), "dustpan-pages-combine.psbt")
            with open(psbt_path, "wb") as tf:
                tf.write(bytes.fromhex(signed_hex))
            try:
                page.set_input_files("#psbtFiles", psbt_path)
                page.wait_for_function(
                    "() => (document.getElementById('psbtList') || {}).innerText "
                    "&& document.getElementById('psbtList').innerText.length > 5",
                    timeout=10000,
                )
                dialogs.clear()
                page.click("#combinePsbt")
                page.wait_for_timeout(2000)
            finally:
                try:
                    os.unlink(psbt_path)
                except OSError:
                    pass
            combined = page.evaluate(
                """() => {
                  const c = (document.getElementById('combinedResult') || {}).innerText || '';
                  return (c || '').trim();
                }"""
            )
            test(
                "combine produces finalized hex",
                len(combined) > 40 and not combined.lower().startswith("70736274ff"),
                f"len={len(combined)} head={combined[:24]!r} dialogs={dialogs[:2]!r}",
            )

            section("No CSP violations / page errors; no server.py API")
            # Probe while still on the main app (donate.html uses connect-src 'none').
            st = page.evaluate(
                """async () => {
                  try {
                    const r = await fetch('/api/health');
                    return r.status;
                  } catch (e) { return -1; }
                }"""
            )
            test(
                "root /api/health is absent (static hosting)",
                st in (-1, 404),
                f"status={st}",
            )
            # Ignore CSP noise from the deliberate /api/health probe above.
            real_csp = [c for c in csp_violations if "/api/health" not in c]
            test("no pageerror events", len(page_errors) == 0, f"{page_errors[:3]}")
            test(
                "no CSP violation console errors during user flows",
                len(real_csp) == 0,
                f"{real_csp[:3]}",
            )

            section("Donation page")
            page.goto(base + "donate.html", wait_until="domcontentloaded")
            page.wait_for_timeout(500)
            donate_addr = page.evaluate(
                "() => ((document.getElementById('addressDisplay') || {}).textContent || '').trim()"
            )
            test(
                "donation page shows ByteApps address",
                donate_addr == "bc1qkmg7qek6vuuw6hqp9sm06krzcr7pwd5jhcr43f",
                f"got {donate_addr!r}",
            )
            donate_errs = [e for e in page_errors if "donate" in e.lower()]
            test("donation page has no pageerror events", len(page_errors) == 0, f"{page_errors[:3]}")

            browser.close()
    except Exception:
        traceback.print_exc()
        _fail += 1
        _failures.append("uncaught exception")
    finally:
        httpd.shutdown()

    suite_finish(_pass, _fail, _failures)


if __name__ == "__main__":
    main()
