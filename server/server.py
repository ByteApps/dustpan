"""
Local development server for Dustpan (formerly Bitcoin Address Sweeper).

Serves the HTML frontend and provides mempool.space-compatible API endpoints.
Three modes:

  - static (default): plain file server, no node. mainnet/testnet4 use
    mempool.space directly from the browser.
  - --regtest: spawns and OWNS a throwaway Bitcoin Core regtest node
    (RegtestNode below), with a faucet and auto-mining, for local dev/tests.
  - --connect [host[:rpcport]]: bridges an EXISTING bitcoind (any chain)
    that you already run -- for node-runners without electrs/Fulcrum. No
    node is spawned, owned, or torn down; every call shells out to
    bitcoin-cli against the given RPC endpoint. UTXO lookups use
    scantxoutset, which is synchronous and can take MINUTES on a mainnet
    node's full UTXO set (there's no address index). This mode is for a
    normal desktop browser -- Tor Browser on Tails cannot reach localhost
    at all, so it can never use it.

Requires:
  - Bitcoin Core (bitcoind + bitcoin-cli) in PATH (only for --regtest/--connect)

Usage:
    python3 server/server.py [port] [--regtest]
    python3 server/server.py [port] --connect [host[:rpcport]] \
        [--chain {mainnet,testnet4,regtest}] \
        [--rpccookie FILE | --rpcuser USER --rpcpassword PASS]
    python3 server/server.py [port] --lan   # bind 0.0.0.0 (default is 127.0.0.1)

Security (local test server only — production is static GitHub Pages):
  - Binds 127.0.0.1 by default; pass --lan to expose on all interfaces.
  - CORS reflects only http://127.0.0.1 / http://localhost origins.
  - Static files are allowlisted (HTML/JS/assets/vendor/psbt-decoder); secrets
    like settings.json, .env, and .git are never served.
"""

import argparse
import ipaddress
import json
import math
import os
import queue
import socket
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import unquote, urlparse

# Resolve paths relative to this script
_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_DIR)

# Active node/mode -- set once at startup by run_server(), read by handlers.
_regtest_node = None     # RegtestNode, when _mode == "regtest"
_connect_node = None     # ConnectNode, when _mode == "connect"
_mode = "static"         # "static" | "regtest" | "connect"
_bind_host = "127.0.0.1" # set by run_server(); used for CORS fallback
_listen_port = 8000

# Static files this local server may expose. Production does not use server.py.
_STATIC_ALLOW_EXACT = frozenset({
    "index.html",
    "donate.html",
    "app.js",
    "donate.js",
    "qr_generator.js",
    "ur_decoder.js",
    "LICENSE",
    "README.md",
    "favicon.ico",
    "tools/qr-scanner.html",
    "tools/qr-scanner.js",
})
_STATIC_ALLOW_PREFIXES = (
    "assets/",
    "vendor/",
    "psbt-decoder/",
)
_STATIC_DENY_NAMES = frozenset({
    "settings.json",
    ".env",
    ".env.local",
    ".git",
    ".gitmodules",
    ".gitignore",
})


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
_extra_origins = frozenset()  # --allow-origin
_HOSTPORT_RE = re.compile(
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[^\[\]:/?#@\s]+))(?::(?P<port>[0-9]{1,5}))?")


def _split_hostport(value):
    """'host[:port]' or '[v6][:port]' -> (host, port), else None. A missing
    port is 80; IPv6 is returned unbracketed, in canonical form."""
    m = _HOSTPORT_RE.fullmatch(value)
    if not m:
        return None
    port = int(m["port"]) if m["port"] else 80
    if m["v6"] is None:
        return m["name"].lower(), port
    try:
        return ipaddress.IPv6Address(m["v6"]).compressed, port
    except ValueError:
        return None


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_lan():
    return _bind_host not in _LOOPBACK_HOSTS


def _request_host(handler):
    """The (host, port) named by the Host header if it is acceptable, else
    None. Loopback names always are; --lan also accepts IP literals. Other DNS
    names never are: a rebinding page reaches us under its own name."""
    parsed = _split_hostport((handler.headers.get("Host") or "").strip())
    if not parsed:
        return None
    host = parsed[0]
    if host in _LOOPBACK_HOSTS or (_is_lan() and _is_ip_literal(host)):
        return parsed
    return None


def _host_header_ok(handler) -> bool:
    return _request_host(handler) is not None


def _origin_allowed(handler, origin: str) -> bool:
    """The page this server serves: http, with the same host and port as the
    Host header (any loopback name counts as the same host). Pages of other
    programs on this computer use another port and are refused: they could look
    up addresses and broadcast. --allow-origin admits one. "null" fails."""
    if origin in _extra_origins:
        return True
    scheme, sep, rest = origin.partition("://")
    if not sep or scheme not in ("http", "https"):
        return False
    parsed = _split_hostport(rest)
    if not parsed:
        return False
    own = _request_host(handler)
    if scheme != "http" or not own:
        return False
    if parsed[0] in _LOOPBACK_HOSTS and own[0] in _LOOPBACK_HOSTS:
        return parsed[1] == own[1]
    return _is_lan() and parsed == own


def _foreign_page(handler) -> bool:
    """True when a browser says another page is asking. A plain GET carries no
    Origin, so Sec-Fetch-Site covers it; other programs send neither."""
    origin = (handler.headers.get("Origin") or "").strip()
    if origin:
        return not _origin_allowed(handler, origin)
    return (handler.headers.get("Sec-Fetch-Site") or "").strip() in ("cross-site", "same-site")


def _cors_origin_for_request(handler):
    """Return an Access-Control-Allow-Origin value, never '*'."""
    origin = (handler.headers.get("Origin") or "").strip()
    if origin and _origin_allowed(handler, origin):
        return origin
    return f"http://127.0.0.1:{_listen_port}"


def _static_path_allowed(url_path):
    """Allowlist check for static GETs. url_path is the URL path (no query)."""
    raw = unquote(url_path.split("?", 1)[0])
    if not raw or raw == "/":
        rel = "index.html"
    else:
        rel = raw.lstrip("/")
    if ".." in rel.split("/") or rel.startswith("/"):
        return False
    base = rel.split("/", 1)[0]
    if base in _STATIC_DENY_NAMES or rel in _STATIC_DENY_NAMES:
        return False
    if any(part.startswith(".") for part in rel.split("/") if part):
        return False
    if rel in _STATIC_ALLOW_EXACT:
        return True
    return any(rel.startswith(p) for p in _STATIC_ALLOW_PREFIXES)


# A page with a thousand coins asks for a thousand transactions. Requests beyond
# this many bitcoin-cli processes wait their turn; static files do not.
MAX_CLI_PROCESSES = 8
_cli_slots = threading.BoundedSemaphore(MAX_CLI_PROCESSES)

# Commands that take a whole transaction. An error message names only the
# command: up to 800,000 hex characters would bury the reason.
_TX_COMMANDS = ("sendrawtransaction", "fundrawtransaction", "signrawtransactionwithwallet")


# The node's own no to sendrawtransaction: it cannot read the transaction (-22),
# coins are missing or spent, or the fee is above its limit (-25), its rules
# refuse it (-26), or it is in a block already (-27).
_TX_REFUSED = ("-22", "-25", "-26", "-27")


def _broadcast_status(said):
    """HTTP status for a failed sendrawtransaction. 400 only when the node itself
    refuses. In every other case it may have accepted the transaction, and a 5xx
    tells the page that the outcome is open. Only the start of bitcoin-cli's own
    message counts: the rest is text from elsewhere. (A node that is still
    starting says -28. That is a 502 too, though nothing was sent.)"""
    code = re.match(r"(?:bitcoin-cli sendrawtransaction failed \(rc=-?\d+\): )?error code: (-?\d+)(?!\S)", said)
    if code:
        return 400 if code[1] in _TX_REFUSED else 502
    return 504 if re.match(r"bitcoin-cli sendrawtransaction timed out after ", said) else 502


def _run_cli(cmd, args, timeout):
    """Run one bitcoin-cli command and return its output. `args` is what an
    error message may show: `cmd` can hold the RPC password. The timeout does
    not include the wait for a slot."""
    command = args[0] if args else ""
    shown = command if command in _TX_COMMANDS else " ".join(args)
    stdin = None
    if command == "sendrawtransaction":
        # Linux allows 131,072 characters in one argument; the largest sweeps have
        # several times that. -stdin adds each line of the input as an argument.
        *cmd, tx_hex = cmd
        cmd.insert(1, "-stdin")
        stdin = tx_hex.encode()
    with _cli_slots:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
        )
        try:
            stdout, stderr = proc.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise RuntimeError(
                f"bitcoin-cli {shown} timed out after {timeout}s"
            )

    stdout_str = stdout.decode("utf-8", errors="replace").strip()
    stderr_str = stderr.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        raise RuntimeError(
            f"bitcoin-cli {shown} failed (rc={proc.returncode}): "
            f"{stderr_str}"
        )
    return stdout_str


# Request lines are written by one thread, and dropped when it falls behind.
# Written by the request itself, they stopped the whole server, index.html
# included, once stderr was a pipe that nobody read: 64 KB, some 650 lookups.
_log_lines = queue.Queue(maxsize=1000)


def _write_log():
    while True:
        try:
            os.write(2, _log_lines.get())
        except OSError:
            pass  # stderr is closed


threading.Thread(target=_write_log, daemon=True).start()


# ============================================================
# Managed regtest node
# ============================================================

class RegtestNode:
    """Manage a Bitcoin Core regtest node for local development/testing."""

    def __init__(self):
        self.datadir = tempfile.mkdtemp(prefix="psbt_regtest_")
        self.process = None
        self.rpc_port = self._pick_rpc_port()
        self.wallet_name = "psbt_faucet"

    @staticmethod
    def _pick_rpc_port():
        """
        18443 unless something else (e.g. an SSH tunnel to another regtest
        node) already holds it, in which case a free port. Clients read the
        actual port from /api/health, so nothing else needs to know.
        Override with PSBT_REGTEST_RPC_PORT.
        """
        env = os.environ.get("PSBT_REGTEST_RPC_PORT")
        if env:
            return int(env)
        for candidate in (18443, 0):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(("127.0.0.1", candidate))
                    return s.getsockname()[1]
            except OSError:
                continue
        return 18443

    def _cli(self, *args, wallet=None, timeout=30):
        """Run bitcoin-cli with managed node credentials."""
        cmd = [
            "bitcoin-cli",
            f"-datadir={self.datadir}",
            "-regtest",
            f"-rpcport={self.rpc_port}",
            "-rpcuser=test",
            "-rpcpassword=test",
        ]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(args)

        return _run_cli(cmd, args, timeout)

    def _cli_json(self, *args, wallet=None, timeout=30):
        """Run bitcoin-cli and parse JSON output."""
        return json.loads(self._cli(*args, wallet=wallet, timeout=timeout))

    def start(self):
        """Start bitcoind in regtest mode with a funded wallet."""
        print(f"  Starting bitcoind (datadir: {self.datadir})...")

        # Detect version
        try:
            ver_out = subprocess.run(
                ["bitcoind", "--version"], capture_output=True, text=True,
                timeout=10,
            ).stdout
            print(f"  {ver_out.strip().splitlines()[0]}")
        except Exception:
            pass

        # Write bitcoin.conf
        conf_path = os.path.join(self.datadir, "bitcoin.conf")
        with open(conf_path, "w") as f:
            f.write("regtest=1\nserver=1\ntxindex=1\n")
            f.write("rpcuser=test\nrpcpassword=test\n")
            f.write("dnsseed=0\nlisten=0\nlistenonion=0\n")
            f.write("[regtest]\n")
            f.write(f"rpcport={self.rpc_port}\n")
            f.write("fallbackfee=0.00001\n")

        # macOS fix: concrete file descriptor limit
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft == resource.RLIM_INFINITY or soft < 1024:
            resource.setrlimit(resource.RLIMIT_NOFILE, (4096, hard))

        # Start bitcoind
        self.process = subprocess.Popen(
            ["bitcoind", f"-datadir={self.datadir}", "-regtest", "-daemon=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        # Wait for ready
        for i in range(30):
            try:
                info = self._cli("getblockchaininfo", timeout=10)
                if "regtest" in info:
                    print("  bitcoind is ready.")
                    break
            except RuntimeError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("bitcoind failed to start within 30 seconds")

        # Create descriptor wallet
        try:
            self._cli("-named", "createwallet",
                      f"wallet_name={self.wallet_name}",
                      "descriptors=true")
            print("  Created descriptor wallet.")
        except RuntimeError as e:
            if "already exists" in str(e):
                try:
                    self._cli("loadwallet", self.wallet_name)
                    print("  Loaded existing wallet.")
                except RuntimeError as e2:
                    if "already loaded" in str(e2):
                        print("  Wallet already loaded.")
                    else:
                        raise
            else:
                raise

        # Mine initial blocks (101 for mature coinbase)
        mining_addr = self._cli("getnewaddress", wallet=self.wallet_name)
        self._cli("generatetoaddress", "101", mining_addr,
                  wallet=self.wallet_name)
        print("  Mined 101 blocks (coinbase mature).")

    def stop(self):
        """Stop bitcoind and clean up temp datadir."""
        if self.process:
            try:
                self._cli("stop", timeout=10)
                self.process.wait(timeout=15)
            except Exception:
                try:
                    self.process.kill()
                    self.process.wait(timeout=5)
                except Exception:
                    pass
        if os.path.exists(self.datadir):
            shutil.rmtree(self.datadir, ignore_errors=True)
        print("  bitcoind stopped and cleaned up.")

    def fund_address(self, address, amount_btc="1.0"):
        """Fund an address: create tx -> sign -> broadcast -> mine 1 block."""
        outputs_json = json.dumps([{address: float(amount_btc)}])
        raw_hex = self._cli("createrawtransaction", "[]", outputs_json,
                            wallet=self.wallet_name)
        funded_json = self._cli("fundrawtransaction", raw_hex,
                                wallet=self.wallet_name)
        funded = json.loads(funded_json)
        signed_json = self._cli("signrawtransactionwithwallet", funded["hex"],
                                wallet=self.wallet_name)
        signed = json.loads(signed_json)
        if not signed.get("complete"):
            raise RuntimeError(f"Signing incomplete: {signed}")
        txid = self._cli("sendrawtransaction", signed["hex"])
        self.mine(1)
        return txid

    def mine(self, blocks=1):
        """Mine blocks to confirm pending transactions."""
        mining_addr = self._cli("getnewaddress", wallet=self.wallet_name)
        self._cli("generatetoaddress", str(blocks), mining_addr,
                  wallet=self.wallet_name)


# ============================================================
# Connect-mode node (bridge to an EXISTING bitcoind)
# ============================================================

# Bitcoin Core's standard RPC ports per chain.
DEFAULT_RPC_PORTS = {"mainnet": 8332, "testnet4": 48332, "regtest": 18443}
# bitcoin-cli's -chain= values (client-side hint only -- see resolve_connect_node).
_CHAIN_CLI_FLAG = {"mainnet": "main", "testnet4": "testnet4", "regtest": "regtest"}
# getblockchaininfo's "chain" field -> our chain names. Signet is intentionally
# unsupported (not one of this app's three networks).
_CHAIN_REPORTED = {"main": "mainnet", "testnet4": "testnet4", "regtest": "regtest"}


def _default_bitcoin_datadir():
    """Standard per-platform Bitcoin Core datadir -- the real node's, used
    only to locate its .cookie file when --rpccookie isn't given."""
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/Bitcoin")
    return os.path.expanduser("~/.bitcoin")


def _default_cookie_path(chain):
    base = _default_bitcoin_datadir()
    sub = {"mainnet": "", "testnet4": "testnet4", "regtest": "regtest"}[chain]
    return os.path.join(base, sub, ".cookie") if sub else os.path.join(base, ".cookie")


class ConnectNode:
    """Bridge to an EXISTING bitcoind the user already runs. Read-only
    wrapper around bitcoin-cli -- no spawn, no teardown, no datadir
    creation. Reuses the same _cli/_cli_json seam as RegtestNode so the
    request handlers and helpers below don't need to know which mode
    they're serving."""

    def __init__(self, host, port, chain, cookie_file=None, rpcuser=None, rpcpassword=None):
        self.host = host
        self.rpc_port = port
        self.chain = chain
        self.cookie_file = cookie_file
        self.rpcuser = rpcuser
        self.rpcpassword = rpcpassword

    def _cli(self, *args, timeout=30):
        cmd = [
            "bitcoin-cli",
            f"-chain={_CHAIN_CLI_FLAG[self.chain]}",
            f"-rpcconnect={self.host}",
            f"-rpcport={self.rpc_port}",
        ]
        if self.rpcuser is not None:
            cmd.append(f"-rpcuser={self.rpcuser}")
            cmd.append(f"-rpcpassword={self.rpcpassword}")
        else:
            cmd.append(f"-rpccookiefile={self.cookie_file}")
        cmd.extend(args)

        return _run_cli(cmd, args, timeout)

    def _cli_json(self, *args, timeout=30):
        return json.loads(self._cli(*args, timeout=timeout))


def resolve_connect_node(connect_value, chain_arg, cookie_arg, rpcuser, rpcpassword):
    """Parse --connect's value and probe candidate chains (each with its own
    default port + cookie path, unless overridden) until one authenticates,
    confirming the reported chain via getblockchaininfo. bitcoin-cli's
    -chain= flag doesn't validate against the live daemon -- it only picks
    client-side defaults -- so it's safe to try one candidate at a time
    against the same host/port and trust getblockchaininfo's answer.
    """
    host = "127.0.0.1"
    port_override = None
    if connect_value:
        if ":" in connect_value:
            host, port_str = connect_value.rsplit(":", 1)
            port_override = int(port_str)
        else:
            host = connect_value

    candidates = [chain_arg] if chain_arg else ["mainnet", "testnet4", "regtest"]
    errors = []
    last_port = None
    for chain in candidates:
        port = port_override if port_override is not None else DEFAULT_RPC_PORTS[chain]
        last_port = port
        cookie_file = cookie_arg or _default_cookie_path(chain)
        node = ConnectNode(host, port, chain, cookie_file, rpcuser, rpcpassword)
        try:
            info = node._cli_json("getblockchaininfo", timeout=15)
        except Exception as e:
            errors.append(f"{chain} (port {port}): {e}")
            continue
        reported = info.get("chain")
        reported_norm = _CHAIN_REPORTED.get(reported)
        if reported_norm is None:
            errors.append(f"{chain} (port {port}): unsupported node chain '{reported}'")
            continue
        if chain_arg and reported_norm != chain_arg:
            raise RuntimeError(
                f"--chain {chain_arg} given, but the node at {host}:{port} "
                f"reports chain={reported}"
            )
        node.chain = reported_norm
        return node, info
    raise RuntimeError(
        f"Could not connect to bitcoind at {host}:{port_override or last_port}: "
        + "; ".join(errors)
    )


# ============================================================
# API helpers
# ============================================================

def _reshape_scantxoutset(result):
    """scantxoutset's 'unspents' -> esplora-shaped UTXO list."""
    utxos = []
    for u in result.get("unspents", []):
        utxos.append({
            "txid": u["txid"],
            "vout": u["vout"],
            "value": int(round(u["amount"] * 1e8)),
            "status": {"confirmed": True, "block_height": u.get("height", 0)},
        })
    return utxos


# bitcoind runs one scantxoutset at a time and fails any other with "Scan
# already in progress", so this server's own lookups queue on a lock. If some
# OTHER client of the node holds the scan, retry for a bounded time.
_scan_lock = threading.Lock()
SCAN_BUSY_TIMEOUT = 60         # seconds
SCAN_BUSY_RETRY_INTERVAL = 0.5  # seconds


def _scan_utxos(node, address, **cli_kwargs):
    """scantxoutset for one address. Call with _scan_lock held."""
    deadline = time.monotonic() + SCAN_BUSY_TIMEOUT
    while True:
        try:
            return _reshape_scantxoutset(node._cli_json(
                "scantxoutset", "start", json.dumps([f"addr({address})"]),
                **cli_kwargs))
        except RuntimeError as e:
            if "Scan already in progress" not in str(e):
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "The node is busy with another client's scantxoutset "
                    f"scan (waited {SCAN_BUSY_TIMEOUT}s). Try again when it "
                    "has finished.") from e
        time.sleep(SCAN_BUSY_RETRY_INTERVAL)


def _fetch_utxos_regtest(address):
    """Fetch UTXOs from the spawned regtest node using scantxoutset."""
    node = _regtest_node
    if not node:
        raise RuntimeError("No regtest node available")
    with _scan_lock:
        return _scan_utxos(node, address)


def _get_raw_tx_regtest(txid):
    """Get raw transaction hex from the spawned regtest node."""
    node = _regtest_node
    if not node:
        raise RuntimeError("No regtest node available")
    return node._cli("getrawtransaction", txid)


def _broadcast_regtest(raw_hex):
    """Broadcast raw transaction to the spawned regtest node + auto-mine."""
    node = _regtest_node
    if not node:
        raise RuntimeError("No regtest node available")
    txid = node._cli("sendrawtransaction", raw_hex)
    # Auto-mine so the tx is confirmed immediately. This is a spawn-mode-only
    # convenience -- --connect never mines on someone's real node.
    try:
        node.mine(1)
    except Exception:
        pass  # non-fatal
    return txid


# scantxoutset is synchronous and can take MINUTES against a mainnet node's
# full UTXO set (no address index). The handler's own subprocess timeout is
# set generously; the frontend's fetch timeout is raised to match in connect
# mode (see app.js).
CONNECT_SCAN_TIMEOUT = 600  # seconds

# Small per-address cache so the UI's repeated fetches (a retry, a reload)
# don't re-run a multi-minute scan for the same address within the window.
_UTXO_CACHE_TTL = 60  # seconds
_utxo_cache = {}  # address -> (fetched_at, utxos)
_utxo_cache_lock = threading.Lock()


def _cached_utxos(address):
    with _utxo_cache_lock:
        cached = _utxo_cache.get(address)
    if cached and time.time() - cached[0] < _UTXO_CACHE_TTL:
        return cached[1]
    return None


def _fetch_utxos_connect(address):
    """Fetch UTXOs from the bridged node using scantxoutset, cached for
    _UTXO_CACHE_TTL seconds per address."""
    node = _connect_node
    if not node:
        raise RuntimeError("Not connected to a node")
    cached = _cached_utxos(address)
    if cached is not None:
        return cached
    with _scan_lock:
        # A duplicate request may have scanned while this one was queued.
        cached = _cached_utxos(address)
        if cached is not None:
            return cached
        # The timeout covers the scan only, not the wait for the lock.
        utxos = _scan_utxos(node, address, timeout=CONNECT_SCAN_TIMEOUT)
        with _utxo_cache_lock:
            _utxo_cache[address] = (time.time(), utxos)
    return utxos


def _get_raw_tx_connect(txid):
    """Get raw transaction hex from the bridged node. On mainnet/testnet4
    this needs the node's txindex=1 for an arbitrary (non-wallet,
    non-mempool) txid -- without it, bitcoin-cli's own error ("No such
    mempool or blockchain transaction...") is returned to the caller as-is,
    which is the same behavior _handle_raw_tx already gives regtest."""
    node = _connect_node
    if not node:
        raise RuntimeError("Not connected to a node")
    return node._cli("getrawtransaction", txid)


def _broadcast_connect(raw_hex):
    """Broadcast to the bridged node. No auto-mine -- that's a regtest-spawn
    convenience only; a bridged node's mempool/chain isn't this server's to
    manage."""
    node = _connect_node
    if not node:
        raise RuntimeError("Not connected to a node")
    return node._cli("sendrawtransaction", raw_hex, timeout=60)


def _estimate_fee_satvb(node, target):
    """estimatesmartfee's BTC/kB feerate -> ceil(sat/vB), floored at 1.
    Returns None if the node has no estimate yet or the RPC itself errors --
    the caller falls back to the flat 1 sat/vB default in that case."""
    try:
        result = node._cli_json("estimatesmartfee", str(target))
    except Exception:
        return None
    feerate = result.get("feerate")
    if not isinstance(feerate, (int, float)):
        return None
    sat_vb = feerate * 1e8 / 1000
    return max(1, math.ceil(sat_vb))


def _fees_connect(node):
    """Map estimatesmartfee at targets 1/3/6/144 onto mempool.space's preset
    shape. minimumFee reuses the 144-block (economy) estimate -- there's no
    fifth target given in the spec to derive it from separately. On regtest
    there's no real fee market (estimatesmartfee always errors), so this
    falls back to the same flat 1 sat/vB used by --regtest/static."""
    if node.chain == "regtest":
        return {"fastestFee": 1, "halfHourFee": 1, "hourFee": 1,
                "economyFee": 1, "minimumFee": 1}
    fastest = _estimate_fee_satvb(node, 1) or 1
    half_hour = _estimate_fee_satvb(node, 3) or 1
    hour = _estimate_fee_satvb(node, 6) or 1
    economy = _estimate_fee_satvb(node, 144) or 1
    return {
        "fastestFee": fastest, "halfHourFee": half_hour, "hourFee": hour,
        "economyFee": economy, "minimumFee": economy,
    }


# ============================================================
# HTTP Handler
# ============================================================

class PsbtServerHandler(SimpleHTTPRequestHandler):
    """Serves allowlisted static files from project root + API for regtest/connect."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=_PROJECT_ROOT, **kwargs)

    def do_OPTIONS(self):
        # Preflight, for a page admitted by --allow-origin.
        if not _host_header_ok(self):
            self.send_error(400, "Invalid Host")
            return
        origin = (self.headers.get("Origin") or "").strip()
        if origin and not _origin_allowed(self, origin):
            self.send_error(403, "Foreign origin")
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", _cors_origin_for_request(self))
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self):
        # SimpleHTTPRequestHandler.do_HEAD bypasses do_GET; enforce the same
        # allowlist / Host checks as GET for static paths.
        if not _host_header_ok(self):
            self.send_error(400, "Invalid Host")
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/"):
            # No body for HEAD on API; still require Host.
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not _static_path_allowed(path):
            self.send_error(404, "Not found")
            return
        super().do_HEAD()

    def do_GET(self):
        if not _host_header_ok(self):
            self._send_json({"error": "Invalid Host"}, 400)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/") and _foreign_page(self):
            self._send_json({"error": "Foreign origin"}, 403)
            return

        if path == "/api/health":
            self._handle_health()
        elif path == "/api/v1/fees/recommended":
            self._handle_fees()
        elif path == "/api/blocks/tip/height":
            self._handle_tip_height()
        elif re.match(r"^/api/address/.+/utxo$", path):
            address = path.split("/api/address/")[1].rsplit("/utxo", 1)[0]
            self._handle_utxos(address)
        elif re.match(r"^/api/tx/[a-fA-F0-9]{64}/hex$", path):
            txid = path.split("/api/tx/")[1].split("/hex")[0]
            self._handle_raw_tx(txid)
        else:
            if not _static_path_allowed(path):
                self._send_json({"error": "Not found"}, 404)
                return
            super().do_GET()

    def do_POST(self):
        if not _host_header_ok(self):
            self._send_json({"error": "Invalid Host"}, 400)
            return
        if _foreign_page(self):
            self._send_json({"error": "Foreign origin"}, 403)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        content_length = int(self.headers.get("Content-Length", 0))
        body_bytes = self.rfile.read(content_length) if content_length > 0 else b""
        body_str = body_bytes.decode("utf-8", errors="replace").strip()

        if path == "/api/tx":
            self._handle_broadcast(body_str)
        elif path == "/api/faucet":
            self._handle_faucet(json.loads(body_str) if body_str else {})
        elif path == "/api/mine":
            self._handle_mine(json.loads(body_str) if body_str else {})
        else:
            self._send_json({"error": "Not found"}, 404)

    # -- API handlers -----------------------------------------------

    def _handle_health(self):
        resp = {
            "status": "ok",
            "mode": _mode,
            # Back-compat: existing tests/tooling read this bool.
            "regtest": _mode == "regtest",
        }
        if _mode == "regtest":
            resp["chain"] = "regtest"
            resp["rpc_port"] = _regtest_node.rpc_port
            resp["datadir"] = _regtest_node.datadir
        elif _mode == "connect":
            resp["chain"] = _connect_node.chain
            resp["rpc_host"] = _connect_node.host
            resp["rpc_port"] = _connect_node.rpc_port
        else:
            resp["chain"] = None
        self._send_json(resp)

    def _handle_fees(self):
        if _mode == "connect":
            try:
                self._send_json(_fees_connect(_connect_node))
            except Exception:
                self._send_json({
                    "fastestFee": 1, "halfHourFee": 1, "hourFee": 1,
                    "economyFee": 1, "minimumFee": 1,
                })
            return
        self._send_json({
            "fastestFee": 1, "halfHourFee": 1, "hourFee": 1,
            "economyFee": 1, "minimumFee": 1,
        })

    def _handle_tip_height(self):
        """mempool.space-compatible: plain-text integer."""
        node = _regtest_node if _mode == "regtest" else _connect_node if _mode == "connect" else None
        if not node:
            self._send_text("Server not connected to a node", 503)
            return
        try:
            self._send_text(node._cli("getblockcount"))
        except Exception as e:
            self._send_text(str(e), 500)

    def _handle_utxos(self, address):
        if _mode == "regtest":
            fetcher = _fetch_utxos_regtest
        elif _mode == "connect":
            fetcher = _fetch_utxos_connect
        else:
            self._send_json({"error": "Server not connected to a node"}, 503)
            return
        try:
            utxos = fetcher(address)
            self._send_json(utxos)
        except Exception as e:
            self._send_json({"error": str(e)}, 500)

    def _handle_raw_tx(self, txid):
        if _mode == "regtest":
            fetcher = _get_raw_tx_regtest
        elif _mode == "connect":
            fetcher = _get_raw_tx_connect
        else:
            self._send_text("Server not connected to a node", 503)
            return
        try:
            raw_hex = fetcher(txid)
            self._send_text(raw_hex)
        except Exception as e:
            # 404 only when the node says so (RPC error -5): the page does not
            # retry it, and a timeout or a busy node deserves a retry.
            self._send_text(str(e), 404 if "error code: -5" in str(e) else 500)

    def _handle_broadcast(self, raw_hex):
        if _mode == "regtest":
            broadcaster = _broadcast_regtest
        elif _mode == "connect":
            broadcaster = _broadcast_connect
        else:
            self._send_text("Server not connected to a node", 503)
            return
        if not raw_hex:
            self._send_text("Empty transaction hex", 400)
            return
        if not re.fullmatch(r"[0-9a-fA-F]+", raw_hex):  # a second line would be a second argument
            self._send_text("The transaction is not in hex", 400)
            return
        try:
            txid = broadcaster(raw_hex)
            self._send_text(txid)
        except Exception as e:
            said = str(e)
            self._send_text(said, _broadcast_status(said))

    def _handle_faucet(self, params):
        if _mode != "regtest":
            self._send_json({"error": "Faucet requires --regtest mode"}, 400)
            return
        address = params.get("address")
        amount = params.get("amount", "1.0")
        if not address:
            self._send_json({"error": "Missing address"}, 400)
            return
        try:
            amount_str = str(float(amount))
            txid = _regtest_node.fund_address(address, amount_str)
            self._send_json({
                "success": True,
                "txid": txid,
                "address": address,
                "amount_btc": amount_str,
                "amount_sat": int(float(amount_str) * 1e8),
            })
        except Exception as e:
            self._send_json({"error": str(e)}, 500)

    def _handle_mine(self, params):
        if _mode != "regtest":
            self._send_json({"error": "Mining requires --regtest mode"}, 400)
            return
        blocks = int(params.get("blocks", 1))
        if blocks < 1 or blocks > 100:
            self._send_json({"error": "blocks must be 1-100"}, 400)
            return
        try:
            _regtest_node.mine(blocks)
            self._send_json({"success": True, "blocks_mined": blocks})
        except Exception as e:
            self._send_json({"error": str(e)}, 500)

    # -- Response helpers -------------------------------------------

    def _send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.send_header("Access-Control-Allow-Origin", _cors_origin_for_request(self))
        self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text, status=200):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", len(body))
        self.send_header("Access-Control-Allow-Origin", _cors_origin_for_request(self))
        self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        try:
            _log_lines.put_nowait(f"[Server] {args[0]}\n".encode("utf-8", "replace"))
        except queue.Full:
            pass


class ReusableTCPServer(HTTPServer):
    allow_reuse_address = True
    allow_reuse_port = True
    request_queue_size = 128  # with the default 5, a burst is refused

    def handle_error(self, request, client_address):
        # A client dropping a connection mid-transfer is routine; the default
        # handler prints a full traceback, which trips run_all.py's abort scan.
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)

    def process_request(self, request, client_address):
        """Handle each request in a new thread to prevent single-threaded
        blocking -- important in --connect mode, where a scantxoutset call
        can run for minutes."""
        t = threading.Thread(target=self.process_request_thread,
                             args=(request, client_address), daemon=True)
        t.start()

    def process_request_thread(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)


# ============================================================
# Main
# ============================================================

def run_server(port=8000, regtest=False, connect_value=None, chain=None,
               rpccookie=None, rpcuser=None, rpcpassword=None, lan=False):
    """Start the HTTP server, optionally spawning a regtest node (--regtest)
    or bridging an existing one (--connect).

    Binds 127.0.0.1 by default. Pass lan=True (--lan) to bind 0.0.0.0.
    """
    global _regtest_node, _connect_node, _mode, _bind_host, _listen_port
    _bind_host = "0.0.0.0" if lan else "127.0.0.1"
    _listen_port = port

    if regtest:
        for binary in ["bitcoind", "bitcoin-cli"]:
            if shutil.which(binary) is None:
                print(f"ERROR: '{binary}' not found in PATH.")
                print("Install Bitcoin Core: brew install bitcoin (macOS)")
                sys.exit(1)

        print("=" * 60)
        print("Starting Bitcoin Core regtest node...")
        print("=" * 60)
        _regtest_node = RegtestNode()
        _regtest_node.start()
        _mode = "regtest"
        print()
    elif connect_value is not None:
        if shutil.which("bitcoin-cli") is None:
            print("ERROR: 'bitcoin-cli' not found in PATH.")
            print("Install Bitcoin Core: brew install bitcoin (macOS)")
            sys.exit(1)

        print("=" * 60)
        print("Connecting to existing bitcoind...")
        print("=" * 60)
        try:
            _connect_node, info = resolve_connect_node(
                connect_value, chain, rpccookie, rpcuser, rpcpassword)
        except Exception as e:
            print(f"ERROR: {e}")
            sys.exit(1)
        _mode = "connect"
        print(f"  Connected: chain={_connect_node.chain} "
              f"host={_connect_node.host} port={_connect_node.rpc_port} "
              f"blocks={info.get('blocks')}")
        print()

    server = ReusableTCPServer((_bind_host, port), PsbtServerHandler)
    print(f"Dustpan Server running on http://127.0.0.1:{port}"
          + (f" (bound {_bind_host})" if lan else " (localhost only)"))
    if lan:
        print("  WARNING: --lan binds all interfaces. Use only on a trusted network.")
    if _mode == "regtest":
        print("  Mode: REGTEST (test coins, no real value)")
    elif _mode == "connect":
        print(f"  Mode: CONNECT (bridging {_connect_node.chain} via "
              f"{_connect_node.host}:{_connect_node.rpc_port} -- no funds "
              "spawned or mined here)")
        print("  Note: /address/:addr/utxo uses scantxoutset -- the first")
        print("  lookup for a given address can take MINUTES on mainnet.")
        print("  Note: Tor Browser on Tails cannot reach localhost -- this")
        print("  bridge is for a normal desktop browser only.")
    print("\nPress Ctrl+C to stop")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()
        if _regtest_node:
            _regtest_node.stop()
            _regtest_node = None
        _connect_node = None
        print("Done.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Dustpan local dev server / node bridge.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("port", nargs="?", type=int, default=8000,
                        help="HTTP port to serve on (default: 8000)")
    parser.add_argument("--regtest", action="store_true",
                        help="spawn a throwaway regtest bitcoind (faucet + auto-mine)")
    parser.add_argument("--connect", nargs="?", const="", default=None,
                        metavar="HOST[:PORT]",
                        help="bridge an EXISTING bitcoind instead of spawning one "
                             "(default host 127.0.0.1, default rpcport by chain)")
    parser.add_argument("--chain", choices=["mainnet", "testnet4", "regtest"],
                        default=None,
                        help="--connect only; default: auto-detect via getblockchaininfo")
    parser.add_argument("--rpccookie", default=None, metavar="FILE",
                        help="--connect only; default: the chain's standard cookie "
                             "path (macOS: ~/Library/Application Support/Bitcoin, "
                             "Linux: ~/.bitcoin; regtest/testnet4 subdirs)")
    parser.add_argument("--rpcuser", default=None, help="--connect only")
    parser.add_argument("--rpcpassword", default=None,
                        help="--connect only; prefer --rpccookie or env "
                             "DUSTPAN_RPCPASSWORD / BITCOIN_RPC_PASSWORD so the "
                             "secret is not on argv")
    parser.add_argument("--allow-origin", action="append", default=[], metavar="ORIGIN",
                        help="also accept requests from this page, for example "
                             "http://localhost:3000 (repeatable; default: only this server's own page)")
    parser.add_argument("--lan", action="store_true",
                        help="bind 0.0.0.0 instead of 127.0.0.1 (exposes the "
                             "server on all interfaces; default is localhost-only). "
                             "Open it by IP address: other host names are refused")
    args = parser.parse_args()
    for origin in args.allow_origin:
        if "*" in origin:
            parser.error("--allow-origin needs one exact origin like http://localhost:3000, "
                         f"not a wildcard, got {origin!r}")
        if not re.fullmatch(r"https?://[^/\s@?#]+", origin):
            parser.error(f"--allow-origin needs an origin like http://localhost:3000, got {origin!r}")
    _extra_origins = frozenset(args.allow_origin)

    if args.regtest and args.connect is not None:
        parser.error("--regtest and --connect are mutually exclusive")
    if args.connect is None and (args.chain or args.rpccookie
                                 or args.rpcuser or args.rpcpassword):
        parser.error("--chain/--rpccookie/--rpcuser/--rpcpassword require --connect")

    # Credential env vars are read for --connect only (they are often exported
    # for other tools), and not when --rpccookie picks cookie auth. Prefer env
    # over argv for the password (process-list hygiene); flags beat env.
    rpcuser, rpcpassword = args.rpcuser, args.rpcpassword
    if args.connect is not None and not args.rpccookie:
        rpcuser = (rpcuser or os.environ.get("DUSTPAN_RPCUSER")
                   or os.environ.get("BITCOIN_RPC_USER") or None)
        rpcpassword = (rpcpassword or os.environ.get("DUSTPAN_RPCPASSWORD")
                       or os.environ.get("BITCOIN_RPC_PASSWORD") or None)
    if bool(rpcuser) != bool(rpcpassword):
        parser.error("--rpcuser and --rpcpassword (or DUSTPAN_RPCUSER / "
                     "DUSTPAN_RPCPASSWORD) must be given together; prefer "
                     "--rpccookie when possible")

    run_server(args.port, regtest=args.regtest, connect_value=args.connect,
              chain=args.chain, rpccookie=args.rpccookie,
              rpcuser=rpcuser, rpcpassword=rpcpassword, lan=args.lan)
