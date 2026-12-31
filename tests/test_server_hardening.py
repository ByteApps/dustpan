#!/usr/bin/env python3
"""Security tests for server/server.py (H1).

Asserts localhost-only bind by default, explicit --lan opt-in, CORS limited
to the app origin, and that secret/dotfiles are not served.
"""

from __future__ import annotations

import argparse
import http.client
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from _suite_exit import finish as suite_finish

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)
_SERVER = os.path.join(_ROOT, "server", "server.py")

_pass = _fail = 0
_failures: list[str] = []


def test(name, cond, detail=""):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f"  ✓ {name}")
    else:
        _fail += 1
        msg = f"  ✗ {name}" + (f"  — {detail}" if detail else "")
        print(msg)
        _failures.append(name)


def section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")


def load_server_module():
    spec = importlib.util.spec_from_file_location("dustpan_server", _SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


CRED_VARS = ("DUSTPAN_RPCUSER", "DUSTPAN_RPCPASSWORD",
             "BITCOIN_RPC_USER", "BITCOIN_RPC_PASSWORD")


def child_env(**extra):
    """The caller's environment minus every RPC credential var, plus extra."""
    env = {k: v for k, v in os.environ.items() if k not in CRED_VARS}
    env.update(extra)
    return env


def start_server_proc(extra_args, port=None, env=None):
    port = port or free_port()
    cmd = [sys.executable, _SERVER, str(port), *extra_args]
    # A file, not a pipe: nothing drains it while requests are being logged.
    log = tempfile.TemporaryFile(mode="w+")
    proc = subprocess.Popen(
        cmd, cwd=_ROOT, env=env or child_env(), stdout=log,
        stderr=subprocess.STDOUT, text=True
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15
    last_err = None
    while time.time() < deadline:
        if proc.poll() is not None:
            log.seek(0)
            out = log.read()
            raise RuntimeError(f"server exited early: {out}")
        try:
            with urllib.request.urlopen(base + "/api/health", timeout=1) as r:
                if r.status == 200:
                    return proc, port, base
        except Exception as e:
            last_err = e
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError(f"server did not become healthy: {last_err}")


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def http_req(url, method="GET", headers=None, data=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def stop_server(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def raw_req(port, path, host, origin=None, method="GET"):
    """One request to 127.0.0.1 with exactly these Host / Origin headers
    (host=None sends no Host). Returns (status, CORS header, body)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        if host is not None:
            conn.putheader("Host", host)
        if origin is not None:
            conn.putheader("Origin", origin)
        body = b"00" if method == "POST" else b""
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        r = conn.getresponse()
        return r.status, r.headers.get("Access-Control-Allow-Origin"), r.read()
    finally:
        conn.close()


def test_foreign_pages():
    """A page of another program on this computer can reach the port. It must
    not make the node look up or send anything, unless --allow-origin says so."""
    section("H6. Other pages on this computer")

    def ask(port, path, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path, headers={k.replace("_", "-"): v for k, v in headers.items()})
            r = conn.getresponse()
            return r.status, r.headers.get("Access-Control-Allow-Origin"), r.read()
        finally:
            conn.close()

    page = "http://localhost:3000"
    for allow in ([], ["--allow-origin", page]):
        proc = None
        try:
            proc, port, _ = start_server_proc(allow)
            st, cors, _ = ask(port, "/api/health", Origin=page)
            if allow:
                test("--allow-origin: that page is answered", (st, cors) == (200, page), f"{st} {cors}")
                st, _, _ = ask(port, "/api/health", Origin="http://localhost:3001")
                test("--allow-origin: another page is still refused", st == 403, f"status={st}")
                continue
            test("GET /api from a page on another port is refused", st == 403 and cors != page, f"{st} {cors}")
            for site in ("same-site", "cross-site"):  # what <img>, no-cors fetch and links send
                st, _, _ = ask(port, "/api/health", Sec_Fetch_Site=site)
                test(f"GET /api without Origin, Sec-Fetch-Site {site}: refused", st == 403, f"status={st}")
            for site in ("same-origin", "none"):
                st, _, _ = ask(port, "/api/health", Sec_Fetch_Site=site)
                test(f"GET /api, Sec-Fetch-Site {site}: answered", st == 200, f"status={st}")
            st, _, _ = ask(port, "/api/health")
            test("GET /api from a program (no browser headers): answered", st == 200, f"status={st}")
            st, _, _ = ask(port, "/index.html", Sec_Fetch_Site="cross-site")
            test("a link to the page itself still works", st == 200, f"status={st}")
        finally:
            stop_server(proc)
    for bad in ("localhost:3000", "http://localhost:3000/", "*", "http://*", "http://localhost:*", "https://*.example.com:3000"):
        try:
            r = subprocess.run([sys.executable, os.path.join(_ROOT, "server", "server.py"), "0", "--allow-origin", bad],
                               capture_output=True, text=True, timeout=5)
            code, said = r.returncode, r.stderr
        except subprocess.TimeoutExpired:
            code, said = None, "the server started"
        test(f"--allow-origin {bad} is refused at start", code == 2 and "--allow-origin needs" in said
             and ("not a wildcard" in said) is ("*" in bad), said[-200:])


def test_qr_scanner_allowlist():
    section("H2. QR scanner page is served; the rest of tools/ is not")
    proc = None
    try:
        proc, port, base = start_server_proc([])
        test("setup: tools/sign-psbt.py exists on disk",
             os.path.isfile(os.path.join(_ROOT, "tools", "sign-psbt.py")))
        page = ""
        for method in ("GET", "HEAD"):
            for path in ("/tools/qr-scanner.html", "/tools/qr-scanner.js"):
                st, _, body = http_req(base + path, method=method)
                test(f"{method} {path} is served", st == 200, f"status={st}")
                if method == "GET" and path.endswith(".html"):
                    page = body.decode("utf-8", errors="replace")
            for path in ("/tools/sign-psbt.py", "/tools/build-offline.py",
                         "/tools/", "/tools/qr-scanner.html/../sign-psbt.py"):
                st, _, _ = raw_req(port, path, f"127.0.0.1:{port}", method=method)
                test(f"{method} {path} is 404", st == 404, f"status={st}")
        assets = re.findall(r'(?:src|href)="([^"#]+)"', page)
        test("setup: the scanner page references assets", bool(assets), assets)
        for ref in assets:
            url = urllib.parse.urljoin(base + "/tools/qr-scanner.html", ref)
            st, _, _ = http_req(url)
            test(f"scanner asset {ref} loads", st == 200, f"status={st}")
    finally:
        stop_server(proc)


def test_host_and_origin(lan):
    mode = "--lan" if lan else "default"
    section(f"H3. Host / Origin checks ({mode})")
    proc = None
    try:
        proc, port, _ = start_server_proc(["--lan"] if lan else [])
        local = f"http://127.0.0.1:{port}"

        def accepted(label, host, origin):
            st, cors, body = raw_req(port, "/api/tx", host, origin, "POST")
            # Static mode: 503 means the request got past both checks.
            test(f"{mode}: POST accepted, {label}", st == 503 and cors == origin,
                 f"status={st} cors={cors!r} body={body[:60]!r}")
            st, cors, _ = raw_req(port, "/api/tx", host, origin, "OPTIONS")
            test(f"{mode}: OPTIONS accepted, {label}", st == 204 and cors == origin,
                 f"status={st} cors={cors!r}")

        def refused(label, host, origin):
            for method in ("POST", "OPTIONS"):
                st, cors, _ = raw_req(port, "/api/tx", host, origin, method)
                test(f"{mode}: {method} refused, {label}",
                     st in (400, 403) and cors not in (origin, "*"),
                     f"status={st} cors={cors!r}")

        def bad_host(label, host):
            for method, path in (("GET", "/api/health"), ("GET", "/index.html"),
                                 ("HEAD", "/index.html"), ("OPTIONS", "/api/tx"),
                                 ("POST", "/api/tx")):
                st, _, _ = raw_req(port, path, host, None, method)
                test(f"{mode}: {method} {path} refused, {label}", st == 400,
                     f"status={st}")

        accepted("loopback IP", f"127.0.0.1:{port}", local)
        accepted("localhost", f"localhost:{port}", f"http://localhost:{port}")
        accepted("bracketed ::1", f"[::1]:{port}", f"http://[::1]:{port}")
        accepted("another loopback name, same port", f"127.0.0.1:{port}", f"http://localhost:{port}")
        accepted("SSH tunnel on another port", "localhost:9000", "http://localhost:9000")
        refused("loopback page on another port", f"127.0.0.1:{port}", "http://localhost:5173")
        refused("https loopback page", f"127.0.0.1:{port}", f"https://127.0.0.1:{port}")
        refused("Origin null", f"127.0.0.1:{port}", "null")
        refused("foreign Origin", f"127.0.0.1:{port}", "https://evil.example")
        refused("Origin with userinfo", f"127.0.0.1:{port}",
                f"http://evil.example@127.0.0.1:{port}")

        # DNS rebinding: the attacker's name resolves to this server, so Host
        # and Origin agree with each other.
        bad_host("rebound DNS name", f"evil.example:{port}")
        refused("rebound DNS name with matching Origin",
                f"evil.example:{port}", f"http://evil.example:{port}")
        bad_host("no Host header", None)
        bad_host("malformed Host", "127.0.0.1:80:80")
        bad_host("bracketed non-IPv6", "[evil.example]:80")

        lan_pairs = (("IPv4", f"192.168.77.5:{port}"), ("IPv6", f"[fd00::1]:{port}"))
        if not lan:
            for label, host in lan_pairs:
                bad_host(f"LAN {label}", host)
                refused(f"LAN {label} same-origin", host, f"http://{host}")
            return
        for label, host in lan_pairs:
            accepted(f"LAN {label} same-origin", host, f"http://{host}")
            st, _, _ = raw_req(port, "/index.html", host)
            test(f"--lan: GET index.html by {label}", st == 200, f"status={st}")
            refused(f"LAN {label}, https Origin", host, f"https://{host}")
        refused("same IP, different port", f"192.168.77.5:{port}",
                f"http://192.168.77.5:{port + 1}")
        refused("same IP, Origin without port", f"192.168.77.5:{port}",
                "http://192.168.77.5")
        refused("different IP", f"192.168.77.5:{port}",
                f"http://192.168.77.6:{port}")
        refused("LAN Host, Origin null", f"192.168.77.5:{port}", "null")
        _, cors, _ = raw_req(port, "/api/health", f"192.168.77.5:{port}")
        test("--lan: CORS fallback is loopback, not 0.0.0.0 or *", cors == local,
             f"got {cors!r}")
    finally:
        stop_server(proc)


_FAKE_CLI = """#!{python}
import json, os, sys
with open(os.environ["FAKE_CLI_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + chr(10))
print(json.dumps({{"chain": "regtest", "blocks": 1}}))
"""


def test_credential_env():
    section("H4. RPC credential env vars are for --connect only")
    with tempfile.TemporaryDirectory() as tmp:
        empty = os.path.join(tmp, "empty")
        os.mkdir(empty)
        fake = os.path.join(tmp, "bitcoin-cli")
        with open(fake, "w", encoding="utf-8") as f:
            f.write(_FAKE_CLI.format(python=sys.executable))
        os.chmod(fake, 0o755)

        def run_to_exit(args, **env):
            # Empty PATH: --regtest / --connect that get past argument parsing
            # stop at "not found in PATH" instead of starting anything.
            try:
                r = subprocess.run(
                    [sys.executable, _SERVER, str(free_port()), *args],
                    cwd=_ROOT, env=child_env(PATH=empty, **env),
                    capture_output=True, text=True, timeout=15)
            except subprocess.TimeoutExpired:
                return None, "still running"
            return r.returncode, r.stdout + r.stderr

        rc, out = run_to_exit(["--regtest"])
        test("setup: clean-env --regtest gets past argument parsing",
             rc == 1 and "'bitcoind' not found" in out, out[-200:])

        for var in CRED_VARS:
            proc = None
            try:
                proc, _, _ = start_server_proc([], env=child_env(**{var: "x"}))
                test(f"static mode starts with {var} set", True)
            except RuntimeError as e:
                test(f"static mode starts with {var} set", False, str(e)[-200:])
            finally:
                stop_server(proc)
            rc, out = run_to_exit(["--regtest"], **{var: "x"})
            test(f"--regtest ignores {var}",
                 rc == 1 and "'bitcoind' not found" in out, out[-200:])

        for flags in (["--rpcuser", "u"], ["--rpcpassword", "p"],
                      ["--rpccookie", "c"], ["--chain", "regtest"]):
            for extra in ([], ["--regtest"]):
                rc, out = run_to_exit(flags + extra)
                test(f"{flags[0]} without --connect errors {extra}",
                     rc == 2 and "require --connect" in out, out[-200:])

        def connect_argv(args, **env):
            """Start --connect against the fake bitcoin-cli and return the
            argv it was given (None if the server refused to start)."""
            log = os.path.join(tmp, "cli.log")
            if os.path.exists(log):
                os.remove(log)
            proc = None
            try:
                proc, _, _ = start_server_proc(
                    ["--connect", "--chain", "regtest", *args],
                    env=child_env(PATH=tmp, FAKE_CLI_LOG=log, **env))
                with open(log, encoding="utf-8") as f:
                    return json.loads(f.readline())
            except RuntimeError:
                return None
            finally:
                stop_server(proc)

        def creds(argv):
            if argv is None:
                return None
            return [a for a in argv
                    if a.startswith(("-rpcuser=", "-rpcpassword=", "-rpccookiefile="))]

        cookie = ["--rpccookie", os.path.join(tmp, "my.cookie")]
        by_cookie = [f"-rpccookiefile={cookie[1]}"]
        pair = ["-rpcuser=eu", "-rpcpassword=ep"]
        for prefix in ("DUSTPAN_RPC", "BITCOIN_RPC_"):
            u, p = prefix + "USER", prefix + "PASSWORD"
            got = creds(connect_argv([], **{u: "eu", p: "ep"}))
            test(f"--connect uses {u} / {p}", got == pair, got)
            for env in ({u: "eu"}, {p: "ep"}, {u: "eu", p: "ep"}):
                got = creds(connect_argv(cookie, **env))
                test(f"--rpccookie ignores env {'+'.join(env)}", got == by_cookie, got)

        got = creds(connect_argv(["--rpcuser", "fu", "--rpcpassword", "fp"],
                                 DUSTPAN_RPCUSER="eu", DUSTPAN_RPCPASSWORD="ep"))
        test("explicit flags beat env",
             got == ["-rpcuser=fu", "-rpcpassword=fp"], got)
        rc, out = run_to_exit(["--connect"], DUSTPAN_RPCUSER="eu")
        test("--connect with only a user (no cookie flag) still errors",
             rc == 2 and "must be given together" in out, out[-200:])


# A bitcoin-cli that notes how many of its kind run at the same time. Lookups of
# a txid starting with "aa" take a while; one starting with "bb" fails like a
# busy node, "cc" like a node that does not know the transaction.
_COUNTING_CLI = """#!/bin/sh
case "$*" in
  *getblockchaininfo*) echo '{"chain": "regtest", "blocks": 1}' ;;
  *"getrawtransaction aa"*)
    mkdir "$CLI_DIR/$$"; ls "$CLI_DIR" | wc -l >> "$CLI_DIR.peak"; sleep 0.3; rmdir "$CLI_DIR/$$"; echo 0200 ;;
  *"getrawtransaction bb"*) echo "error code: -9" >&2; exit 9 ;;
  *"getrawtransaction cc"*) echo "error code: -5" >&2; exit 5 ;;
  *) echo 0200 ;;
esac
"""


def test_many_requests():
    section("H5. Many lookups at once: bounded, and the server stays available")
    with tempfile.TemporaryDirectory() as tmp:
        fake = os.path.join(tmp, "bitcoin-cli")
        with open(fake, "w", encoding="utf-8") as f:
            f.write(_COUNTING_CLI)
        os.chmod(fake, 0o755)
        running = os.path.join(tmp, "running")
        os.mkdir(running)
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        # stderr is a pipe nobody reads, as when a script starts the server.
        proc = subprocess.Popen(
            [sys.executable, _SERVER, str(port), "--connect", "--chain", "regtest", "--rpcuser", "u", "--rpcpassword", "p"],
            cwd=_ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env=child_env(PATH=f"{tmp}:/usr/bin:/bin", CLI_DIR=running))

        def get(path, timeout):
            started = time.monotonic()
            try:
                with urllib.request.urlopen(base + path, timeout=timeout) as r:
                    status = r.status
                    r.read()
            except urllib.error.HTTPError as e:
                status = e.code
            except OSError as e:
                status = str(e)
            return status, time.monotonic() - started

        def ask(count, prefix, parallel):
            """count lookups, `parallel` clients. Returns (answers, slowest index.html meanwhile)."""
            todo = [prefix + format(i, "062x") for i in range(count)]
            answers = []

            def client():
                while todo:
                    try:
                        txid = todo.pop()
                    except IndexError:
                        return
                    answers.append(get(f"/api/tx/{txid}/hex", 10)[0])
            threads = [threading.Thread(target=client, daemon=True) for _ in range(parallel)]
            for t in threads:
                t.start()
            slowest = 0
            deadline = time.monotonic() + 15
            while any(t.is_alive() for t in threads) and time.monotonic() < deadline:
                status, took = get("/index.html", 5)
                slowest = max(slowest, took if status == 200 else 99)
                if slowest == 99:
                    break
                time.sleep(0.1)
            return answers[:], slowest

        try:
            for _ in range(100):
                if get("/api/health", 1)[0] == 200:
                    break
                time.sleep(0.1)
            answers, slowest = ask(60, "aa", 60)
            with open(running + ".peak", encoding="utf-8") as f:
                peak = max(int(line) for line in f)
            test("60 lookups at once: all answered", answers == [200] * 60, f"{answers}")
            test("60 lookups at once: at most 8 bitcoin-cli processes, and more than one", 1 < peak <= 8, f"{peak}")
            test("60 lookups at once: index.html is served meanwhile", slowest < 3, f"{slowest:.1f}s")
            # 1,000 request lines are 95 KB; a pipe holds 64 KB.
            answers, slowest = ask(1000, "dd", 40)
            test("1,000 lookups with an unread log: all answered", answers == [200] * 1000,
                 f"{len(answers)} {set(answers)}")
            test("1,000 lookups with an unread log: index.html is served", slowest < 3, f"{slowest:.1f}s")
            test("the node does not know the transaction: 404", get("/api/tx/" + "cc" * 32 + "/hex", 5)[0] == 404)
            test("any other failure of the node: 500, so the page asks again",
                 get("/api/tx/" + "bb" * 32 + "/hex", 5)[0] == 500)
        finally:
            proc.kill()
            proc.wait()
            proc.stderr.close()


def test_broadcast_answers():
    section("H7. Broadcast: only the node's no is a 400")
    mod = load_server_module()
    mod._mode = "connect"

    def answer(error):
        def broadcast(_raw_hex):
            raise RuntimeError(error)
        mod._broadcast_connect = broadcast
        said = []
        handler = next(c for c in vars(mod).values() if isinstance(c, type) and "_handle_broadcast" in vars(c))
        fake = type("Fake", (), {"_send_text": lambda self, text, status=200: said.append((status, text))})()
        handler._handle_broadcast(fake, "00")
        return said
    no = "error code: -26\nerror message:\nmin relay fee not met"
    late = "bitcoin-cli sendrawtransaction timed out after 30s"
    test("control: the node refuses: 400 with its reason", answer(no) == [(400, no)], str(answer(no)))
    test("no answer in time: 504, the outcome is open", answer(late) == [(504, late)], str(answer(late)))
    prefix = "bitcoin-cli sendrawtransaction failed (rc=1): "
    for code in ("-22", "-25", "-26", "-27"):
        for start in ("", prefix):
            error = f"{start}error code: {code}\nerror message:\nno"
            test(f"{'with the command' if start else 'alone'}, error code {code}: 400", answer(error) == [(400, error)], str(answer(error)))
    # -28 is what bitcoin-cli 31.1 prints while the node loads its block index
    for what, error in (("the node is starting (-28)", "error code: -28\nerror message:\nLoading block index..."),
                        ("another error code (-32601)", "error code: -32601\nerror message:\nMethod not found"),
                        ("a code that starts like a refusal (-260)", "error code: -260\nerror message:\nno"),
                        ("a refusal's code inside other text", "error: Server response: error code: -26"),
                        ("a refusal's code in the message of another", "error code: -1\nerror message:\nerror code: -26"),
                        ("a refusal's code on a later line", "error: no answer\nerror code: -26"),
                        ("'timed out after' in the node's words", "error code: -1\nerror message:\nlock timed out after 5s")):
        error = prefix + error
        test(f"{what}: 502", answer(error) == [(502, error)], str(answer(error)))
    # What bitcoin-cli 31.1 prints when the connection is dropped before an answer, when nothing
    # listens, and when the node refuses the login or is overloaded. None has "error code:" with a colon.
    for what, error in (
            ("the connection is dropped", 'error: timeout on transient error: Could not connect to the server 127.0.0.1:18443 (error code 1 - "EOF reached")'),
            ("the node is stopped", "error: timeout on transient error: Could not connect to the server 127.0.0.1:18443"),
            ("wrong login", "error: Authorization failed: Incorrect rpcuser or rpcpassword"),
            ("the node is overloaded", "error: Server response: Work queue depth exceeded")):
        error = f"bitcoin-cli sendrawtransaction failed (rc=1): {error}"
        test(f"{what}: 502, the outcome is open", answer(error) == [(502, error)], str(answer(error)))


# A bitcoin-cli that answers sendrawtransaction as $CLI_SAYS tells it to.
_BROADCAST_CLI = """#!/bin/sh
case "$CLI_SAYS" in
  no) printf 'error code: -26\\nerror message:\\nmin relay fee not met, 0 < 100\\n' >&2; exit 26 ;;
  dropped) echo 'error: timeout on transient error: Could not connect to the server 127.0.0.1:1 (error code 1 - "EOF reached")' >&2; exit 1 ;;
  late) exec sleep 20 ;;
  size) echo "$(wc -c)" | tr -d ' '
    # Every argument in order. A credential gives only its name, anything long only its length.
    for a in "$@"; do
      case "$a" in
        -rpcuser=?*|-rpcpassword=?*|-rpccookiefile=?*) echo "${a%%=*}=(set)" ;;
        *) if [ ${#a} -gt 100 ]; then echo "(${#a} characters)"; else echo "$a"; fi ;;
      esac
    done ;;
esac
"""


def test_broadcast_error_text():
    section("H8. A broadcast error shows the reason, not the transaction or the login")
    mod = load_server_module()
    handler = next(c for c in vars(mod).values() if isinstance(c, type) and "_handle_broadcast" in vars(c))
    tx = "0200" + "ab" * 5000
    connect = mod.ConnectNode("127.0.0.1", 1, "regtest", rpcuser="MARKUSER", rpcpassword="MARKPASS")
    regtest = mod.RegtestNode()
    before = {k: os.environ.get(k) for k in ("PATH", "CLI_SAYS")}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "bitcoin-cli")
            with open(fake, "w", encoding="utf-8") as f:
                f.write(_BROADCAST_CLI)
            os.chmod(fake, 0o755)
            os.environ["PATH"] = f"{tmp}:/usr/bin:/bin"
            for mode, node in (("connect", connect), ("regtest", regtest)):
                mod._mode, mod._connect_node, mod._regtest_node = mode, connect, regtest
                real = node._cli
                for says, status, want in (
                        ("no", 400, "bitcoin-cli sendrawtransaction failed (rc=26): error code: -26\nerror message:\nmin relay fee not met, 0 < 100"),
                        ("dropped", 502, 'bitcoin-cli sendrawtransaction failed (rc=1): error: timeout on transient error: '
                                         'Could not connect to the server 127.0.0.1:1 (error code 1 - "EOF reached")'),
                        ("late", 504, "bitcoin-cli sendrawtransaction timed out after 1s")):
                    os.environ["CLI_SAYS"] = says
                    node._cli = (lambda *a, timeout=0: real(*a, timeout=1)) if says == "late" else real
                    said = []
                    fake_self = type("Fake", (), {"_send_text": lambda self, text, status=200: said.append((status, text))})()
                    handler._handle_broadcast(fake_self, tx)
                    text = said[0][1] if said else ""
                    test(f"{mode}, {says}: {status}, the reason in full and nothing else", said == [(status, want)], f"{[(s, t[:200]) for s, t in said]}")
                    test(f"{mode}, {says}: no transaction, no login in it", "abab" not in text and "MARK" not in text and "rpcpassword" not in text, text[:200])
                node._cli = real
            # Linux refuses an argument over 131,072 characters, so the transaction goes in by stdin.
            os.environ["CLI_SAYS"] = "size"
            LOGIN = ["-rpcuser=(set)", "-rpcpassword=(set)"]
            cookie = mod.ConnectNode("127.0.0.1", 1, "regtest", cookie_file="/MARKPATH/.cookie")
            for who, mode, node, options in (
                    ("password login", "connect", connect, ["-chain=regtest", "-rpcconnect=127.0.0.1", "-rpcport=1"] + LOGIN),
                    ("cookie login", "connect", cookie, ["-chain=regtest", "-rpcconnect=127.0.0.1", "-rpcport=1", "-rpccookiefile=(set)"]),
                    ("regtest node", "regtest", regtest, [f"-datadir={regtest.datadir}", "-regtest", f"-rpcport={regtest.rpc_port}"] + LOGIN)):
                mod._mode, mod._connect_node, mod._regtest_node = mode, node, regtest
                said = []
                fake_self = type("Fake", (), {"_send_text": lambda self, text, status=200: said.append((status, text))})()
                handler._handle_broadcast(fake_self, "ab" * 400_000)
                status, text = said[0]
                size, *args = text.split("\n")
                test(f"{who}: 800,000 characters by stdin; -stdin first, the login options, sendrawtransaction last",
                     status == 200 and size == "800000" and args == ["-stdin"] + options + ["sendrawtransaction"], f"{status} {text[:400]}")
                test(f"{who}: the fake bitcoin-cli repeats no login", "MARK" not in text and "=test" not in text, text[:400])
            mod._mode, mod._connect_node = "connect", connect
            for body in ("abcd\n0", "--help"):
                said = []
                fake_self = type("Fake", (), {"_send_text": lambda self, text, status=200: said.append((status, text))})()
                handler._handle_broadcast(fake_self, body)
                status, text = said[0]
                test(f"a body of {len(body)} characters: not hex, never reaches bitcoin-cli",
                     (status, text) == (400, "The transaction is not in hex"), f"{status} {text[:200]}")
            try:
                bare = mod._run_cli(["bitcoin-cli"], (), 5)
            except Exception as e:
                bare = repr(e)
            test("bitcoin-cli without a command: no error of our own", bare == "0", bare)
    finally:
        for k, v in before.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(regtest.datadir, ignore_errors=True)


def main():
    section("H1. Default bind is loopback")
    mod = load_server_module()
    # Inspect argparse defaults / helper if present
    src = open(_SERVER, encoding="utf-8").read()
    test(
        "ReusableTCPServer is not hard-bound to 0.0.0.0",
        'ReusableTCPServer(("0.0.0.0"' not in src,
        "expected bind host variable / 127.0.0.1 default",
    )
    test(
        "server.py exposes --lan flag for non-loopback bind",
        "--lan" in src and "_bind_host" in src,
    )
    test(
        "default bind host is 127.0.0.1",
        '_bind_host = "127.0.0.1"' in src or "_bind_host = '127.0.0.1'" in src,
    )

    section("H1. Live server: CORS + secret file denial")
    # Plant a fake secret in the project root (gitignored name)
    secret_path = os.path.join(_ROOT, "settings.json")
    planted = False
    if not os.path.exists(secret_path):
        with open(secret_path, "w", encoding="utf-8") as f:
            json.dump({"TESTNET4_WIF": "cTEST_DUMMY_NOT_REAL"}, f)
        planted = True
    env_path = os.path.join(_ROOT, ".env")
    planted_env = False
    if not os.path.exists(env_path):
        with open(env_path, "w", encoding="utf-8") as f:
            f.write("SECRET=nope\n")
        planted_env = True

    proc = None
    try:
        proc, port, base = start_server_proc([])
        # Confirm process listens on 127.0.0.1 only (not 0.0.0.0) when default
        # by checking that the server source/runtime uses loopback. Probe CORS.
        status, headers, body = http_get(base + "/api/health")
        test("GET /api/health returns 200", status == 200)
        cors = headers.get("Access-Control-Allow-Origin") or headers.get(
            "access-control-allow-origin"
        )
        test(
            "CORS is not wildcard *",
            cors is not None and cors != "*",
            f"got {cors!r}",
        )
        test(
            "CORS default (no Origin) is the local app origin",
            cors == f"http://127.0.0.1:{port}",
            f"got {cors!r}",
        )
        st2, headers2, _ = http_get(
            base + "/api/health",
            headers={"Origin": f"http://127.0.0.1:{port}"},
        )
        cors2 = headers2.get("Access-Control-Allow-Origin") or headers2.get(
            "access-control-allow-origin"
        )
        test(
            "CORS echoes loopback Origin",
            st2 == 200 and cors2 == f"http://127.0.0.1:{port}",
            f"got {cors2!r}",
        )
        st3, headers3, _ = http_get(
            base + "/api/health",
            headers={"Origin": "https://evil.example"},
        )
        cors3 = headers3.get("Access-Control-Allow-Origin") or headers3.get(
            "access-control-allow-origin"
        )
        test(
            "CORS rejects non-loopback Origin (falls back to local, never *)",
            cors3 != "*" and cors3 != "https://evil.example",
            f"got {cors3!r}",
        )

        st, _, body = http_get(base + "/settings.json")
        test(
            "settings.json is not served",
            st in (403, 404) or b"TESTNET4_WIF" not in body,
            f"status={st} body[:80]={body[:80]!r}",
        )
        st, _, body = http_get(base + "/.env")
        test(
            ".env is not served",
            st in (403, 404) or b"SECRET=" not in body,
            f"status={st}",
        )
        st, _, _ = http_get(base + "/index.html")
        test("index.html is still served for local workflows", st == 200)
        st, _, _ = http_get(base + "/app.js")
        test("app.js is still served", st == 200)
        st, _, _ = http_get(base + "/vendor/deps.js")
        test("vendor/deps.js is still served", st == 200)

        # HEAD must honor the static allowlist (not bypass via do_HEAD).
        st, _, _ = http_req(base + "/settings.json", method="HEAD")
        test("HEAD settings.json denied", st in (403, 404), f"status={st}")
        st, _, _ = http_req(base + "/index.html", method="HEAD")
        test("HEAD index.html allowed", st == 200, f"status={st}")

        # Unexpected Host when bound to localhost.
        st, _, body = http_get(base + "/api/health", headers={"Host": "evil.example"})
        test(
            "unexpected Host rejected on loopback bind",
            st in (400, 403),
            f"status={st} body={body[:80]!r}",
        )

        # Cross-origin simple POST must not reach mutating APIs.
        st, _, body = http_req(
            base + "/api/tx",
            method="POST",
            headers={
                "Origin": "https://evil.example",
                "Content-Type": "text/plain",
                "Host": f"127.0.0.1:{port}",
            },
            data=b"00",
        )
        test(
            "foreign Origin POST /api/tx rejected",
            st in (403, 400),
            f"status={st} body={body[:80]!r}",
        )
        test(
            "rpcpassword env alternative documented/supported",
            "DUSTPAN_RPCPASSWORD" in src,
        )
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if planted and os.path.exists(secret_path):
            os.remove(secret_path)
        if planted_env and os.path.exists(env_path):
            os.remove(env_path)

    section("H1. argparse: default host is 127.0.0.1")
    # Parse help / module constants
    help_out = subprocess.check_output(
        [sys.executable, _SERVER, "--help"], cwd=_ROOT, text=True, stderr=subprocess.STDOUT
    )
    test("--lan documented in --help", "--lan" in help_out)
    test(
        "default bind described as localhost/127.0.0.1 in help or code",
        "127.0.0.1" in help_out or "localhost" in help_out.lower(),
    )

    test_qr_scanner_allowlist()
    test_host_and_origin(lan=False)
    test_host_and_origin(lan=True)
    test_foreign_pages()
    test_credential_env()
    test_many_requests()
    test_broadcast_answers()
    test_broadcast_error_text()

    suite_finish(_pass, _fail, _failures)


if __name__ == "__main__":
    main()
