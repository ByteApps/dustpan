#!/usr/bin/env python3
"""Production GitHub Pages mode: static hosting under /dustpan/ with no server.py.

Mocks blockchain API responses so the SPA can fetch UTXOs without a real backend.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import sys
import threading
import traceback
import urllib.parse

from playwright.sync_api import sync_playwright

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

        # Mock esplora/mempool endpoints the SPA may hit (same-origin rewrite
        # is not used on Pages; browser goes to mempool.space). For this test
        # we intercept via page.route in Playwright — static files only here.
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
            # Distinct outpoints per address fetch (WIF sweep hits P2WPKH + P2TR).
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
            # Minimal fake prev tx hex — not needed for native segwit witnessUtxo path
            route.fulfill(status=404, body="not found")
            return
        if url.rstrip("/").endswith("/tx") and route.request.method == "POST":
            route.fulfill(status=200, content_type="text/plain", body="bb" * 32)
            return
        route.continue_()

    page.route("**/*", handle)


def main():
    global _fail
    port = free_port()
    os.chdir(_ROOT)
    httpd = start_server(port)
    base = f"http://127.0.0.1:{port}/dustpan/"
    print(f"Pages-static server at {base}")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            page.add_init_script("window.__TEST_MODE__ = true;")
            install_api_mocks(page)

            section("GitHub Pages subpath /dustpan/")
            page.goto(base + "index.html", wait_until="domcontentloaded")
            page.wait_for_function("() => window._fn !== undefined", timeout=20000)

            test(
                "page title loads under /dustpan/",
                "Dustpan" in (page.title() or ""),
                f"title={page.title()!r}",
            )
            # Relative assets
            app_ok = page.evaluate(
                "() => typeof window._fn.createPsbtFromInputs === 'function'"
            )
            test("app.js loaded (relative script src)", app_ok is True)
            vendor_ok = page.evaluate("() => !!(window.__vendor && window._bitcoin)")
            test("vendor/deps.js loaded under subpath", vendor_ok is True)

            # Production detection: not localhost API health under /dustpan/api
            # The SPA probes /api/health at origin root — which 404s here — so
            # on non-localhost it would pick mainnet. We are on 127.0.0.1 so it
            # may pick testnet4. Either way the page must work.
            net = page.evaluate("() => document.getElementById('network').value")
            test("network select is populated", net in ("mainnet", "testnet", "regtest"), f"got {net}")

            # Force testnet for the mocked WIF sweep
            page.evaluate("() => { document.getElementById('network').value = 'testnet'; window._fn.updateTipAddress(); }")

            section("Mocked UTXO fetch + create flow (no server.py)")
            page.fill("#fetchAddress", TESTNET_WIF)
            page.click("#fetchUtxosBtn")
            page.wait_for_timeout(1500)
            n_utxo = page.evaluate("() => document.querySelectorAll('#utxoContainer [data-utxo]').length")
            test("mocked fetch adds UTXO row(s)", n_utxo >= 1, f"got {n_utxo}")

            # WIF must not appear in DOM attributes (H2) — soft assert here too
            leaked = page.evaluate(
                """() => {
                  const rows = [...document.querySelectorAll('[data-utxo]')];
                  return rows.some(r => (r.getAttribute('data-wif') || '').length > 10);
                }"""
            )
            test("fetched WIF is not stored in data-wif attribute", leaked is False)

            # Destination + wipe
            page.evaluate(
                f"""() => {{
                  document.getElementById('outputContainer').innerHTML = '';
                  window._fn.addOutput(null, '{TESTNET_P2WPKH}', '');
                  const row = document.querySelector('#outputContainer [data-output]');
                  row.querySelector('.output-wipe').checked = true;
                  window._fn.handleWipeToggle(row);
                  document.getElementById('feeRate').value = '1';
                  window._fn.updateFeeCalc();
                }}"""
            )
            page.click("#createPsbt")
            page.wait_for_timeout(1500)
            # Either signed hex or unsigned PSBT depending on WIF presence
            has_result = page.evaluate(
                """() => {
                  const hex = document.getElementById('wifSignedTxHex');
                  const psbt = document.getElementById('psbtHex');
                  const final = window._fn.finalTxHex;
                  return !!(final || (hex && hex.textContent) || (psbt && psbt.textContent));
                }"""
            )
            test("create produces a PSBT or finalized tx", has_result is True)

            section("No dependency on server.py endpoints")
            # Hitting /api/health under the pages host must not be required for create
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
