#!/usr/bin/env python3
"""Security tests for server/server.py (H1).

Asserts localhost-only bind by default, explicit --lan opt-in, CORS limited
to the app origin, and that secret/dotfiles are not served.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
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


def start_server_proc(extra_args, port=None):
    port = port or free_port()
    cmd = [sys.executable, _SERVER, str(port), *extra_args]
    proc = subprocess.Popen(
        cmd, cwd=_ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15
    last_err = None
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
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

    suite_finish(_pass, _fail, _failures)


if __name__ == "__main__":
    main()
