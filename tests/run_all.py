#!/usr/bin/env python3
"""
Run every test suite in the right order, with the collision rules and
failure detection that otherwise have to be remembered by hand.

    python3 tests/run_all.py            # everything that runs locally
    python3 tests/run_all.py --testnet4 # + the two real-testnet4 Coldcard suites
    python3 tests/run_all.py --list     # show the plan and what would be skipped
    python3 tests/run_all.py --only unit,e2e

Encoded knowledge:
- "comparison" starts its own throwaway node on free ports. With --pi it uses
  the Pi's node through node-env.sh and an SSH tunnel on port 18443. It never
  overlaps "e2e" and "cc-sim": during a hiccup of the tunnel their node could
  grab that port and fail it with an auth error.
- The Coldcard suites share one simulator socket and switch its chain, so
  they run strictly sequentially; the testnet4 ones also spend (and return)
  the same WIF UTXOs.
- A suite's RESULTS line prints even after an uncaught exception aborts the
  run, so a green count alone proves nothing: a suite passes only if its
  exit code is 0, its output has a results line with 0 failures, and no
  Traceback appears anywhere.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import time

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)
_LOG_DIR = os.path.join(_TEST_DIR, "_logs")
NODE_ENV = os.path.join(_ROOT, "..", "prime", "ui-automation", "node-env.sh")

RESULTS_RE = re.compile(r"(?:RESULTS|Results):\s*(\d+) passed, (\d+) failed|^\s*(\d+) passed, (\d+) failed", re.M)


def has_testnet4_creds():
    return bool(os.environ.get("TESTNET4_WIF")) and bool(os.environ.get("TESTNET4_ADDRESS"))


def has_simulator():
    sys.path.insert(0, _TEST_DIR)
    try:
        import coldcard_sim
        return coldcard_sim.simulator_possible() or coldcard_sim.physical_forced()
    except Exception:
        return False

# The security suite runs in parts side by side: see PARTS in test_security_hardening.py.
SECURITY_PARTS = ["base", "signing", "large", "clicks", "backend", "dialogs"]
SECURITY = [f"security-{part}" for part in SECURITY_PARTS]


class Suite:
    def __init__(self, name, argv, skip_reason=None, timeout=1800, needs_results=True):
        self.name, self.argv, self.skip_reason, self.timeout = name, argv, skip_reason, timeout
        self.needs_results = needs_results  # decoder's node tests print no summary line
        self.passed = self.failed = None
        self.status = "pending"
        self.detail = ""
        self.seconds = 0.0

    def run(self):
        if self.skip_reason:
            self.status = "SKIP"
            self.detail = self.skip_reason
            return
        os.makedirs(_LOG_DIR, exist_ok=True)
        log_path = os.path.join(_LOG_DIR, f"{self.name}.log")
        t0 = time.time()
        try:
            with open(log_path, "w") as log:
                proc = subprocess.run(self.argv, cwd=_ROOT, stdout=log,
                                      stderr=subprocess.STDOUT, timeout=self.timeout)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            self.status, self.detail = "FAIL", f"timed out after {self.timeout}s ({log_path})"
            self.seconds = time.time() - t0
            return
        self.seconds = time.time() - t0
        out = open(log_path).read()
        m = None
        for m in RESULTS_RE.finditer(out):
            pass  # keep the LAST results line
        if m:
            groups = [g for g in m.groups() if g is not None]
            self.passed, self.failed = int(groups[0]), int(groups[1])
        traceback = "Traceback (most recent call last)" in out
        results_ok = (m and self.failed == 0) or (not self.needs_results and not m)
        if rc == 0 and results_ok and not traceback:
            self.status = "PASS"
            self.detail = f"{self.passed} passed" if m else f"exit 0 ({out.count(chr(10))} lines)"
            # A suite that left a part out for want of a program says so in a line of its own.
            self.detail += "".join(f"; {line}" for line in re.findall(r"^SKIPPED .*", out, re.M))
        else:
            self.status = "FAIL"
            why = []
            if rc != 0:
                why.append(f"exit {rc}")
            if not m and self.needs_results:
                why.append("no results line")
            elif self.failed:
                why.append(f"{self.failed} failed")
            if traceback:
                why.append("Traceback in output (a green count can mask an aborted run)")
            self.detail = ", ".join(why) + f" ({log_path})"


def build_plan(args):
    py = sys.executable

    def t(rel):
        return os.path.join("tests", rel)

    comparison, comparison_skip = [py, t("test_core_tx_comparison.py")], None
    if args.pi:
        comparison = ["bash", NODE_ENV, "regtest", *comparison]
        if not os.path.isfile(NODE_ENV):
            comparison_skip = f"node-env.sh not found at {NODE_ENV}"
    cc_skip = None if has_simulator() else \
        "no Coldcard simulator (set COLDCARD_FIRMWARE) and COLDCARD_PHYSICAL not set"
    t4_only_skip = None  # needs no simulator
    if not has_testnet4_creds():
        t4_only_skip = "TESTNET4_WIF / TESTNET4_ADDRESS not set"
    elif not args.testnet4:
        t4_only_skip = "broadcasts on real testnet4; enable with --testnet4"
    t4_skip = cc_skip
    if t4_skip is None and not has_testnet4_creds():
        t4_skip = "TESTNET4_WIF / TESTNET4_ADDRESS not set"
    if t4_skip is None and not args.testnet4:
        t4_skip = "broadcasts on real testnet4; enable with --testnet4"
    decoder_dir = os.path.join(_ROOT, "psbt-decoder")
    decoder_skip = None if os.path.isfile(os.path.join(decoder_dir, "test", "test-psbt.js")) \
        else "psbt-decoder submodule not initialized (git submodule update --init)"
    # bitcoind suites must NOT soft-skip: missing Core makes the suite exit
    # non-zero so CI cannot be green without the prerequisite.

    suites = {
        "unit": Suite("unit", [py, t("test_psbt_builder.py")], timeout=900),
        "comparison": Suite("comparison", comparison,
                            skip_reason=comparison_skip, timeout=600),
        # Prefer test/run-unit.js when the pin ships it (exits 1 if any file
        # fails). Fall back to the for-loop so older pins still run. Either
        # path must fail the suite on the first failing test file.
        "decoder": Suite("decoder", ["bash", "-c",
                         "cd psbt-decoder && if [ -f test/run-unit.js ]; then "
                         "node test/run-unit.js; else "
                         "for f in test/test-*.js; do node \"$f\" || exit 1; done; fi"],
                         skip_reason=decoder_skip, timeout=300, needs_results=False),
        "vendor": Suite("vendor", ["bash", "-c",
                        "python3 tools/audit-vendor.py && node tools/vendor-smoke.mjs"],
                        timeout=300, needs_results=False),
        "server": Suite("server", [py, t("test_server_hardening.py")], timeout=300),
        "sign-cli": Suite("sign-cli", [py, t("test_sign_psbt_cli.py")], timeout=180),
        "release-sign": Suite("release-sign", [py, t("test_release_signing.py")], timeout=300),
        "review-gate": Suite("review-gate", [py, t("test_review_gate.py")], timeout=180),
        **{f"security-{part}": Suite(f"security-{part}", [py, t("test_security_hardening.py"), "--part", part], timeout=1200)
           for part in SECURITY_PARTS},
        "pages": Suite("pages", [py, t("test_pages_static.py")], timeout=600),
        "decoder-int": Suite("decoder-int", [py, t("test_decoder_integration.py")],
                             skip_reason=decoder_skip, timeout=600),
        "offline": Suite("offline", ["bash", "-c",
                         "python3 tools/build-offline.py"
                         " && test -f dist/dustpan-offline.html"
                         " && test -s dist/dustpan-offline.html"
                         " && test -f dist/dustpan-offline.decoder-pin.txt"],
                         timeout=300, needs_results=False),
        "e2e": Suite("e2e", [py, t("test_regtest_e2e.py")], timeout=900),
        "connect": Suite("connect", [py, t("test_connect_mode.py")], timeout=600),
        "cc-sim": Suite("cc-sim", [py, t("test_coldcard_simulation.py")], timeout=900),
        "cc-regtest": Suite("cc-regtest", [py, t("_test_coldcard_regtest.py")],
                            skip_reason=cc_skip, timeout=900),
        # Without Passport Prime's signer it leaves those scenarios out, or fails with --require.
        "cc-mixed": Suite("cc-mixed", [py, t("_test_coldcard_mixed_sources.py")] + ["--require"] * args.require,
                          skip_reason=cc_skip, timeout=1200),
        "cc-testnet4": Suite("cc-testnet4", [py, t("_test_coldcard_testnet4.py")],
                             skip_reason=t4_skip, timeout=1200),
        "testnet4": Suite("testnet4", [py, t("test_testnet4_e2e.py")],
                          skip_reason=t4_only_skip, timeout=1200),
        "cc-website": Suite("cc-website", [py, t("_test_coldcard_website_e2e.py")],
                            skip_reason=t4_skip, timeout=1800),
    }
    # (phase, [suite names]); suites inside a phase run in PARALLEL,
    # phases run in order. See the module docstring for why.
    phases = [
        ("parallel: no bitcoind", ["vendor", "decoder", "server", "sign-cli", "release-sign", "review-gate"]),
        ("parallel: Playwright static", ["unit", "comparison", "pages", "decoder-int"]
         + [s for s in SECURITY if s != "security-clicks"]),
        # It clicks within fractions of a second, which a busy processor makes too late.
        ("Playwright static, alone: click timing", ["security-clicks"]),
        ("offline build", ["offline"]),
        ("local bitcoind (after the comparison)", ["e2e"]),
        ("local bitcoind", ["connect"]),
        ("local bitcoind", ["cc-sim"]),
        ("Coldcard simulator, sequential", ["cc-regtest"]),
        ("Coldcard simulator, sequential", ["cc-mixed"]),
        ("real testnet4", ["testnet4"]),
        ("Coldcard simulator + real testnet4, sequential", ["cc-testnet4"]),
        ("Coldcard simulator + real testnet4, sequential", ["cc-website"]),
    ]
    if args.only:
        wanted = set(args.only)
        unknown = wanted - set(suites)
        if unknown:
            sys.exit(f"unknown suite(s): {', '.join(sorted(unknown))}; known: {', '.join(suites)}")
        for name, suite in suites.items():
            if name not in wanted and not suite.skip_reason:
                suite.skip_reason = "not selected via --only"
    return suites, phases


def show_failure(name):
    """Print the failed checks: on CI the log file is gone after the run."""
    lines = open(os.path.join(_LOG_DIR, f"{name}.log"), errors="replace").read().splitlines()
    failed = [l for l in lines if l.lstrip().startswith("\u2717")]
    aborted = not failed or any("Traceback (most recent call last)" in l for l in lines)
    for line in failed[:30] + (["  ... end of its log:"] + lines[-40:] if aborted else []):
        print(f"    | {line[:1000]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--testnet4", action="store_true",
                    help="include the suites that broadcast on real testnet4 (funds return to the WIF)")
    ap.add_argument("--pi", action="store_true",
                    help="comparison: use the Pi's node (node-env.sh and its tunnel), not a throwaway one")
    ap.add_argument("--only", help="comma-separated suite names to run")
    ap.add_argument("--require", action="store_true",
                    help="with --only: a selected suite that would be skipped fails instead (for CI)")
    ap.add_argument("--list", action="store_true", help="print the plan and exit")
    args = ap.parse_args()
    if args.require and not args.only:
        ap.error("--require needs --only")
    if args.only:  # "security" stands for all its parts
        args.only = [n for name in args.only.split(",") for n in (SECURITY if name == "security" else [name])]

    suites, phases = build_plan(args)
    if args.list:
        for phase_name, names in phases:
            for n in names:
                s = suites[n]
                print(f"  {n:16s} {'SKIP: ' + s.skip_reason if s.skip_reason else phase_name}")
        return

    t0 = time.time()
    for phase_name, names in phases:
        runnable = [suites[n] for n in names if not suites[n].skip_reason]
        for s in [suites[n] for n in names if suites[n].skip_reason]:
            s.run()
            print(f"  SKIP {s.name}: {s.detail}")
        if not runnable:
            continue
        print(f"== {phase_name}: {', '.join(s.name for s in runnable)}")
        threads = [threading.Thread(target=s.run) for s in runnable]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        for s in runnable:
            print(f"  {s.status} {s.name}: {s.detail} [{s.seconds:.0f}s]")
            if s.status == "FAIL":
                show_failure(s.name)

    if args.require:
        for name in args.only:
            if suites[name].status == "SKIP":
                suites[name].status = "FAIL"
                suites[name].detail = f"required, but would be skipped: {suites[name].detail}"

    print(f"\n{'=' * 64}")
    worst = 0
    for name, s in suites.items():
        mark = {"PASS": "✓", "FAIL": "✗", "SKIP": "-"}.get(s.status, "?")
        print(f"  {mark} {name:16s} {s.status:4s} {s.detail}")
        if s.status == "FAIL":
            worst = 1
    print(f"  total {time.time() - t0:.0f}s")
    print("=" * 64)
    sys.exit(worst)


if __name__ == "__main__":
    main()
