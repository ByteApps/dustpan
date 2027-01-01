#!/usr/bin/env python3
"""
Connect-bridge test for Dustpan (formerly Bitcoin Address Sweeper).

Proves server/server.py's --connect mode can front a bitcoind it did NOT
spawn: a throwaway regtest node is started directly via the RegtestNode
class (bypassing server.py entirely), then server.py is started as a
separate subprocess in --connect mode pointed at that node's RPC endpoint.
Every bridge endpoint is exercised against real chain state created by
direct bitcoin-cli calls (never through the bridge -- the bridge has no
faucet in connect mode anyway), so a pass genuinely proves the bridge
against a node it doesn't own, not a self-fulfilling faucet flow.

Requires:
  - Bitcoin Core (bitcoind + bitcoin-cli) in PATH
  - Python Playwright: pip install playwright && playwright install chromium

Usage:
    python3 tests/test_connect_mode.py              # headless
    python3 tests/test_connect_mode.py --headed      # visible browser
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from playwright.sync_api import sync_playwright

# ============================================================
# Configuration
# ============================================================

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_TEST_DIR)
HEADED = "--headed" in sys.argv

# Import RegtestNode directly, bypassing server.py's CLI entirely -- this is
# the "existing node we didn't spawn via the bridge" the --connect mode is
# meant to front.
sys.path.insert(0, os.path.join(_PROJECT_ROOT, "server"))
import server as server_module  # noqa: E402  (needs the sys.path insert above)

from _dialogs import on_dialog
from _suite_exit import finish as suite_finish, missing_prerequisite

FUND_AMOUNT = "0.25"       # BTC
FUND_SATS = 25_000_000     # sats


# ============================================================
# Test infrastructure (same pattern as test_regtest_e2e.py)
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


def section(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ============================================================
# Bridge subprocess lifecycle
# ============================================================

def start_bridge(port, rpc_port):
    """Start server.py <port> --connect 127.0.0.1:<rpc_port> as a subprocess
    (never as a Python import -- this exercises the real CLI path), wait for
    /api/health to report mode=connect."""
    # stderr goes to a file: it logs every request and nothing drains a pipe.
    log = tempfile.TemporaryFile()
    proc = subprocess.Popen(
        [sys.executable, os.path.join(_PROJECT_ROOT, "server", "server.py"),
         str(port), "--connect", f"127.0.0.1:{rpc_port}",
         "--rpcuser", "test", "--rpcpassword", "test"],
        cwd=_PROJECT_ROOT,
        stdout=subprocess.DEVNULL,
        stderr=log,
        start_new_session=True,
    )
    for i in range(30):
        try:
            resp = urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2)
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "ok" and data.get("mode") == "connect":
                return proc, data
        except (URLError, ConnectionRefusedError, OSError):
            pass
        if proc.poll() is not None:
            log.seek(0)
            stderr = log.read().decode(errors="replace")
            raise RuntimeError(
                f"Bridge exited prematurely (rc={proc.returncode})\n{stderr}")
        time.sleep(1)
    proc.kill()
    raise RuntimeError("Bridge failed to become ready within 30s")


def stop_bridge(proc):
    """Gracefully stop the bridge. It owns no node, so this is pure process
    teardown -- SIGINT triggers the same KeyboardInterrupt shutdown path as
    --regtest, minus the RegtestNode.stop() call."""
    if not proc or proc.poll() is not None:
        return
    pgid = os.getpgid(proc.pid)
    try:
        os.kill(proc.pid, signal.SIGINT)
        proc.wait(timeout=10)
        print("  Bridge stopped gracefully.")
        return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        os.killpg(pgid, signal.SIGTERM)
        proc.wait(timeout=10)
        print("  Bridge process group terminated.")
        return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        os.killpg(pgid, signal.SIGKILL)
        proc.wait(timeout=5)
        print("  Bridge process group force-killed.")
    except (OSError, subprocess.TimeoutExpired):
        pass


def api_get_text(server_url, path, timeout=30):
    return urlopen(f"{server_url}{path}", timeout=timeout).read().decode("utf-8")


def api_get_json(server_url, path, timeout=30):
    return json.loads(api_get_text(server_url, path, timeout=timeout))


def api_post_raw_expect_status(server_url, path, body, timeout=30):
    """POST that may return a non-2xx status; urlopen raises HTTPError for
    those, so unwrap it into (status, body) like a normal response. Used for
    every POST here, including ones expected to succeed -- a bridge bug that
    turns a should-succeed call into a 4xx should show up as a failed
    assertion with the real error body, not an uncaught HTTPError that
    aborts the whole suite."""
    req = Request(f"{server_url}{path}", data=body.encode("utf-8"), method="POST")
    try:
        resp = urlopen(req, timeout=timeout)
        return resp.status, resp.read().decode("utf-8")
    except HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


# ============================================================
# Tests
# ============================================================

def run_tests(page, base_url, server_url, node):
    """`node` is the directly-spawned RegtestNode -- used for every "ground
    truth" cli call (funding, mining, direct broadcast/sign) that must NOT
    go through the bridge, so a passing test proves the bridge against a
    node it doesn't own, not a self-fulfilling faucet loop."""

    # ========================================================
    section("1. Bridge Health")
    # ========================================================

    health = api_get_json(server_url, "/api/health")
    test("health status ok", health.get("status") == "ok", health)
    test("health mode is 'connect'", health.get("mode") == "connect", health)
    test("health chain is 'regtest'", health.get("chain") == "regtest", health)
    test("health 'regtest' back-compat bool is False (not a spawned node)",
         health.get("regtest") is False, health)
    test("health reports the bridged rpc_port",
         health.get("rpc_port") == node.rpc_port,
         f"expected {node.rpc_port}, got {health.get('rpc_port')}")
    test("health reports the bridged rpc_host",
         health.get("rpc_host") == "127.0.0.1", health)

    # ========================================================
    section("2. Tip Height")
    # ========================================================

    tip = int(api_get_text(server_url, "/api/blocks/tip/height").strip())
    direct_height = int(node._cli("getblockcount"))
    test("tip height matches the node's real height", tip == direct_height,
         f"bridge={tip} direct={direct_height}")

    # ========================================================
    section("3. Faucet-Funded Address -> /address/:addr/utxo")
    # ========================================================
    # Funding happens via DIRECT bitcoin-cli calls (RegtestNode.fund_address),
    # never through the bridge -- the bridge has no faucet in connect mode
    # (see section 8).

    addr = node._cli("getnewaddress", "", "bech32", wallet=node.wallet_name)
    test("address looks like regtest bech32", addr.startswith("bcrt1q"), addr)

    txid = node.fund_address(addr, FUND_AMOUNT)
    test("direct-cli fund txid looks valid",
         len(txid) == 64 and all(c in "0123456789abcdef" for c in txid), txid)

    utxos = api_get_json(server_url, f"/api/address/{addr}/utxo")
    test("bridge finds the funded UTXO via scantxoutset", len(utxos) == 1, utxos)
    # fund_address() funds via createrawtransaction + fundrawtransaction, and
    # fundrawtransaction places its change output at a RANDOM position -- the
    # payment to `addr` isn't reliably vout 0. Use the vout the bridge itself
    # reported (proven correct by the assertions below) for section 6's spend,
    # instead of assuming 0.
    fund_vout = utxos[0]["vout"] if utxos else 0
    if utxos:
        test("UTXO amount matches", utxos[0]["value"] == FUND_SATS,
             f"expected {FUND_SATS}, got {utxos[0].get('value')}")
        test("UTXO txid matches", utxos[0]["txid"] == txid, utxos[0])
        test("UTXO reported confirmed", utxos[0]["status"]["confirmed"] is True, utxos[0])

    # ========================================================
    section("4. Cache Behavior (60s TTL)")
    # ========================================================

    t0 = time.time()
    utxos_1st = api_get_json(server_url, f"/api/address/{addr}/utxo")
    t1 = time.time()
    utxos_2nd = api_get_json(server_url, f"/api/address/{addr}/utxo")
    t2 = time.time()
    test("cached second fetch returns the identical result",
         utxos_1st == utxos_2nd, f"{utxos_1st} vs {utxos_2nd}")
    # Regtest scans are already near-instant, so this isn't a strong timing
    # assertion by itself -- it's a sanity check that the cached path isn't
    # doing MORE work than the first call (a broken cache re-scanning every
    # time would tend to cost at least as much, not less).
    dt_first, dt_second = t1 - t0, t2 - t1
    test("cached second fetch is not slower than the first",
         dt_second <= dt_first + 0.5,
         f"first={dt_first:.3f}s second={dt_second:.3f}s")

    # ========================================================
    section("5. Raw Transaction Hex")
    # ========================================================

    tx_hex = api_get_text(server_url, f"/api/tx/{txid}/hex")
    direct_hex = node._cli("getrawtransaction", txid)
    test("bridge tx hex matches direct-cli tx hex", tx_hex.strip() == direct_hex.strip())

    bogus_txid = "ab" * 32
    try:
        urlopen(f"{server_url}/api/tx/{bogus_txid}/hex", timeout=10)
        test("unknown txid returns an error status", False, "expected HTTPError")
    except HTTPError as e:
        test("unknown txid returns an error status", e.code == 404, e.code)
        body = e.read().decode("utf-8", errors="replace")
        test("unknown txid error body is the node's own error message (passed through)",
             "transaction" in body.lower(), body)

    # ========================================================
    section("6. Broadcast via Bridge (POST /tx) + Direct Confirm")
    # ========================================================

    recipient = node._cli("getnewaddress", "", "bech32", wallet=node.wallet_name)
    # This spends the exact UTXO funded in section 3, so it's already fully
    # fundable without fundrawtransaction -- sign it directly.
    raw_hex = node._cli(
        "createrawtransaction",
        json.dumps([{"txid": txid, "vout": fund_vout}]),
        json.dumps([{recipient: 0.2495}]),  # leaves a 5,000-sat fee
        wallet=node.wallet_name)
    signed_json = node._cli("signrawtransactionwithwallet", raw_hex, wallet=node.wallet_name)
    signed = json.loads(signed_json)
    test("direct-cli sign complete", signed.get("complete") is True, signed)

    status, broadcast_txid = api_post_raw_expect_status(server_url, "/api/tx", signed["hex"])
    broadcast_txid = broadcast_txid.strip()
    test("bridge broadcast returns a valid txid",
         len(broadcast_txid) == 64 and all(c in "0123456789abcdef" for c in broadcast_txid),
         f"status={status} body={broadcast_txid}")

    # Connect mode must NOT auto-mine (that's a --regtest-spawn convenience
    # only) -- the tx should sit in the mempool until mined directly.
    mempool_entry = None
    if broadcast_txid and len(broadcast_txid) == 64:
        try:
            mempool_entry = node._cli_json("getmempoolentry", broadcast_txid)
        except Exception:
            mempool_entry = None
    test("connect-mode broadcast does NOT auto-mine (tx sits in the mempool)",
         mempool_entry is not None, mempool_entry)

    node.mine(1)
    decoded = node._cli_json("getrawtransaction", broadcast_txid, "true") if broadcast_txid else {}
    test("mined + confirmed after a direct-cli mine",
         decoded.get("confirmations", 0) >= 1, decoded)

    # What server.py makes of a refusal hangs on bitcoin-cli's format ("error code: "),
    # and the page on the node's words, so both are checked with the real programs.
    # The same transaction again: it is in a block, and its output is unspent.
    status, body = api_post_raw_expect_status(server_url, "/api/tx", signed["hex"])
    test("the real node refuses a transaction that is already in a block: 400 with its error code",
         status == 400 and "error code: -27" in body and "already in utxo set" in body.lower(), f"status={status} body={body}")
    # The spent coin again, to another output: its input is gone.
    again = json.loads(node._cli("signrawtransactionwithwallet", node._cli(
        "createrawtransaction", json.dumps([{"txid": txid, "vout": fund_vout}]), json.dumps([{recipient: 0.249}]),
        wallet=node.wallet_name), json.dumps([{"txid": txid, "vout": fund_vout, "amount": FUND_AMOUNT,
        "scriptPubKey": node._cli_json("getaddressinfo", addr, wallet=node.wallet_name)["scriptPubKey"]}]), wallet=node.wallet_name))
    status, body = api_post_raw_expect_status(server_url, "/api/tx", again["hex"])
    test("the real node refuses a spent coin: 400 with its error code",
         again.get("complete") is True and status == 400 and "error code: -25" in body and "missingorspent" in body, f"status={status} body={body}")

    # ========================================================
    section("7. Fees Endpoint Shape")
    # ========================================================

    fees = api_get_json(server_url, "/api/v1/fees/recommended")
    for key in ("fastestFee", "halfHourFee", "hourFee", "economyFee", "minimumFee"):
        test(f"fees response has '{key}'", key in fees, fees)
    # Regtest has no real fee market (estimatesmartfee always errors there),
    # so this falls back to the same flat 1 sat/vB used by --regtest/static.
    test("fees fall back to flat 1 sat/vB on regtest",
         all(fees.get(k) == 1 for k in ("fastestFee", "halfHourFee", "hourFee",
                                        "economyFee", "minimumFee")), fees)

    # ========================================================
    section("8. Faucet / Mine Refused in Connect Mode")
    # ========================================================

    f_status, f_body = api_post_raw_expect_status(
        server_url, "/api/faucet", json.dumps({"address": addr}))
    test("faucet refused in connect mode", f_status == 400, f"status={f_status} body={f_body}")
    test("faucet error explains why (requires --regtest)", "regtest" in f_body.lower(), f_body)

    m_status, m_body = api_post_raw_expect_status(
        server_url, "/api/mine", json.dumps({"blocks": 1}))
    test("mine refused in connect mode", m_status == 400, f"status={m_status} body={m_body}")
    test("mine error explains why (requires --regtest)", "regtest" in m_body.lower(), m_body)

    # ========================================================
    section("9. Browser: page against the bridge -- auto-select + UI fetch")
    # ========================================================

    asked = []
    page.on("request", lambda req: asked.append(req.url))
    page.goto(base_url)
    page.wait_for_function("() => window._fn !== undefined", timeout=15000)
    page.wait_for_function("() => window._fn.networkDetected === true", timeout=15000)

    test("browser: serverMode true",
         page.evaluate("() => window._fn.serverMode") is True)
    test("browser: serverConnectMode true",
         page.evaluate("() => window._fn.serverConnectMode") is True)
    test("browser: network auto-selected to regtest (health chain=regtest)",
         page.evaluate("() => document.getElementById('network').value") == "regtest")

    # Fund a fresh address for the UI fetch, independent of the UTXO spent above.
    ui_addr = node._cli("getnewaddress", "", "bech32", wallet=node.wallet_name)
    ui_txid = node.fund_address(ui_addr, "0.1")
    test("UI-fetch address funded directly", len(ui_txid) == 64, ui_txid)

    page.evaluate("() => document.getElementById('utxoContainer').innerHTML = ''")
    page.fill("#fetchAddress", ui_addr)
    page.click("#fetchUtxosBtn")
    page.wait_for_function(
        "() => document.getElementById('fetchStatus').textContent.includes('Added')",
        timeout=15000)
    status_text = page.text_content("#fetchStatus")
    test("browser: UTXO fetched via the UI through the bridge", "Added 1 coin" in status_text,
         f"got: {status_text}")

    utxo_rows = page.query_selector_all("[data-utxo]")
    test("browser: 1 input row appears after the fetch", len(utxo_rows) == 1, len(utxo_rows))
    wait_for = time.time() + 10
    while time.time() < wait_for and not any("/fees/" in url for url in asked):
        page.wait_for_timeout(100)

    # A key's coin, signed in the page and sent through the bridge.
    on_dialog(page, lambda d: d.accept())
    page.evaluate("() => window._fn.resetAll()")
    key = page.evaluate("""() => { const net = window._fn.getSelectedNetwork(), k = window._ECPair.makeRandom({ network: net });
      return [k.toWIF(), window._bitcoin.payments.p2wpkh({ pubkey: window._Buffer.from(k.publicKey), network: net }).address]; }""")
    node.fund_address(key[1], "0.1")
    page.fill("#fetchAddress", key[0])
    page.click("#fetchUtxosBtn")
    page.wait_for_function("() => document.querySelectorAll('[data-utxo]').length === 1", timeout=30000)
    page.fill("#outputContainer [data-output] input", node._cli("getnewaddress", "", "bech32", wallet=node.wallet_name))
    page.evaluate("""() => { document.querySelector('.tip-preset[data-pct="0"]').click();
      const w = document.querySelector('#outputContainer .output-wipe'); if (!w.checked) w.click(); window._fn.updateOutputPercentages(); }""")
    page.click("#createPsbt")
    page.wait_for_function("() => window._fn.finalTxHex", timeout=15000)
    page.click("#broadcastTx")
    page.wait_for_function("() => document.getElementById('broadcastResult').textContent", timeout=15000)
    said = page.text_content("#broadcastResult")
    in_mempool = json.loads(node._cli("getrawmempool"))
    test("browser: a sweep broadcast in the page is in the bridged node's mempool",
         said.startswith("Broadcasted TXID:") and said[-64:] in in_mempool, f"{said} {in_mempool}")

    api = [url for url in asked if "/api/" in url and not url.endswith("/api/health")]
    away = [url for url in asked if not url.startswith((server_url + "/", "data:", "blob:"))]
    test("browser: fees, height, lookups and the broadcast all went to the bridge, and no request anywhere else",
         away == [] and all(any(part in url for url in api) for part in ("/fees/", "/tip/height", "/utxo", "/api/tx")), f"{away} {api}")


# ============================================================
# Concurrent scans (bitcoind allows one scantxoutset at a time)
# ============================================================

def in_parallel(fn, args):
    """Call fn(arg) for every arg at once; each result is (ok, value)."""
    results = [None] * len(args)
    barrier = threading.Barrier(len(args))

    def work(i):
        barrier.wait()
        try:
            results[i] = (True, fn(args[i]))
        except Exception as e:
            results[i] = (False, f"{type(e).__name__}: {e}")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(len(args))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


def run_parallel_lookup_tests(server_url, node, rounds=10, width=5):
    section("Parallel UTXO lookups through the bridge")
    failures = []
    for r in range(rounds):
        # Fresh addresses each round: the 60s cache would hide the scans.
        # Distinct amounts, so a result handed to the wrong address shows.
        addrs = [node._cli("getnewaddress", "", "bech32", wallet=node.wallet_name)
                 for _ in range(width)]
        sats = [1_000_000 + r * 1000 + i for i in range(width)]
        txid = node._cli("sendmany", "", json.dumps(
            {a: f"{v / 1e8:.8f}" for a, v in zip(addrs, sats)}),
            wallet=node.wallet_name)
        node.mine(1)
        if r == 0:
            test("setup: parallel-lookup funding tx confirmed",
                 json.loads(node._cli("gettransaction", txid,
                                      wallet=node.wallet_name))["confirmations"] >= 1)
        results = in_parallel(
            lambda a: api_get_json(server_url, f"/api/address/{a}/utxo"), addrs)
        for (ok, got), v in zip(results, sats):
            if not ok or [(u["txid"], u["value"]) for u in got] != [(txid, v)]:
                failures.append((r, got))
    test(f"{rounds} rounds of {width} parallel lookups all return the right UTXO",
         not failures,
         f"{len(failures)}/{rounds * width} wrong; first: {failures[:1]}")


class StubNode:
    """Stands in for a node: records scantxoutset calls and their overlap,
    and reports "busy" for the first `busy` of them (another client's scan)."""

    def __init__(self, busy=0, delay=0.05):
        self.busy, self.delay = busy, delay
        self.calls, self.kwargs = 0, []
        self.running = self.max_running = 0
        self.finished_at = 0.0
        self._lock = threading.Lock()

    def _cli_json(self, *args, **kwargs):
        with self._lock:
            self.calls += 1
            self.kwargs.append(kwargs)
            if self.calls <= self.busy:
                raise RuntimeError('bitcoin-cli scantxoutset failed (rc=-8): '
                                   'Scan already in progress, use action "abort"')
            self.running += 1
            self.max_running = max(self.max_running, self.running)
        time.sleep(self.delay)
        with self._lock:
            self.running -= 1
            self.finished_at = time.time()
        return {"unspents": [{"txid": "ab" * 32, "vout": 0,
                              "amount": 0.5, "height": 7}]}


def run_scan_lock_tests():
    section("Scan serialization and busy retry (stubbed node)")
    sm = server_module
    names = ("_connect_node", "_regtest_node", "SCAN_BUSY_TIMEOUT",
             "SCAN_BUSY_RETRY_INTERVAL")
    saved = {n: getattr(sm, n) for n in names if hasattr(sm, n)}
    sm.SCAN_BUSY_TIMEOUT = 1.0
    sm.SCAN_BUSY_RETRY_INTERVAL = 0.05

    def use(stub):
        sm._connect_node = sm._regtest_node = stub
        sm._utxo_cache.clear()
        return stub

    def attempt(fn):
        try:
            return True, fn("addr")
        except Exception as e:
            return False, str(e)

    try:
        for label, fetch in (("connect", sm._fetch_utxos_connect),
                             ("regtest", sm._fetch_utxos_regtest)):
            stub = use(StubNode())
            results = in_parallel(fetch, [f"a{i}" for i in range(5)])
            test(f"{label}: every queued lookup succeeds",
                 all(ok for ok, _ in results), results)
            test(f"{label}: at most one scan runs at a time",
                 stub.calls == 5 and stub.max_running == 1,
                 f"calls={stub.calls} max={stub.max_running}")

            stub = use(StubNode(busy=1))
            ok, got = attempt(fetch)
            test(f"{label}: another client's scan is retried",
                 ok and got[0]["value"] == 50_000_000 and stub.calls == 2,
                 f"{got} calls={stub.calls}")

            stub = use(StubNode(busy=10 ** 6))
            started = time.time()
            ok, got = attempt(fetch)
            test(f"{label}: retrying is bounded and ends in a clear error",
                 not ok and "another client" in got and stub.calls > 1
                 and time.time() - started < 10, f"{got} calls={stub.calls}")
            stub.busy = 0
            test(f"{label}: the lock is released after giving up",
                 attempt(fetch)[0])

        stub = use(StubNode(delay=0.3))
        results = in_parallel(sm._fetch_utxos_connect, ["same"] * 5)
        test("connect: duplicate requests share one scan",
             all(ok for ok, _ in results) and stub.calls == 1,
             f"calls={stub.calls}")
        test("connect: cache is stamped when the scan finishes",
             sm._utxo_cache.get("same", (0,))[0] >= stub.finished_at > 0)

        stub = use(StubNode(delay=0.3))
        in_parallel(sm._fetch_utxos_connect, ["x", "y", "z"])
        test("connect: every scan gets the full timeout, however long it queued",
             [k.get("timeout") for k in stub.kwargs] == [sm.CONNECT_SCAN_TIMEOUT] * 3,
             stub.kwargs)
    finally:
        for n, v in saved.items():
            setattr(sm, n, v)
        sm._utxo_cache.clear()


# ============================================================
# Main
# ============================================================

def main():
    if not shutil.which("bitcoind") or not shutil.which("bitcoin-cli"):
        missing_prerequisite("bitcoind/bitcoin-cli not found in PATH")

    bridge_port = find_free_port()
    server_url = f"http://127.0.0.1:{bridge_port}"
    base_url = f"http://127.0.0.1:{bridge_port}/index.html"
    bridge_proc = None
    node = None

    print("Starting a direct (non-server.py-owned) regtest node, then "
          f"bridging it via server.py --connect on port {bridge_port}...")
    print(f"Mode: {'headed' if HEADED else 'headless'}\n")

    try:
        node = server_module.RegtestNode()
        node.start()
        print(f"  Direct regtest node up: rpc_port={node.rpc_port} datadir={node.datadir}")

        bridge_proc, health = start_bridge(bridge_port, node.rpc_port)
        print(f"  Bridge ready: {health}")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=not HEADED)
            context = browser.new_context(accept_downloads=True)
            page = context.new_page()
            page.add_init_script("window.__TEST_MODE__ = true;")

            run_tests(page, base_url, server_url, node)
            run_parallel_lookup_tests(server_url, node)
            run_scan_lock_tests()

            browser.close()
    except Exception:
        traceback.print_exc()
        global _fail_count
        _fail_count += 1
        _failures.append("uncaught exception")
    finally:
        if bridge_proc:
            print("\nStopping bridge...")
            stop_bridge(bridge_proc)
        if node:
            print("Stopping directly-spawned regtest node...")
            node.stop()

    suite_finish(_pass_count, _fail_count, _failures)


if __name__ == "__main__":
    main()
