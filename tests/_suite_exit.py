"""Shared exit contract for Dustpan test suites.

Every suite CI runs must:
  - exit non-zero on an uncaught exception / traceback path
  - exit non-zero when zero tests ran
  - exit non-zero when a native dialog appeared (the page has its own, see _dialogs.py)
  - exit non-zero when a required prerequisite is missing (do not SKIP with 0)

Call ``finish(pass_count, fail_count, failures=...)`` at the end of ``main``.
On missing prerequisites call ``missing_prerequisite(message)`` (never returns).
"""

from __future__ import annotations

import sys


def missing_prerequisite(message: str, code: int = 2) -> None:
    print(f"FAIL: prerequisite missing — {message}", file=sys.stderr)
    sys.exit(code)


def finish(pass_count: int, fail_count: int, failures=None, label: str = "RESULTS") -> None:
    # Only suites with a browser load it: the others run where Playwright is not installed.
    dialogs = sys.modules["_dialogs"].native_dialogs() if "_dialogs" in sys.modules else []
    failures = list(failures or []) + dialogs
    fail_count += len(dialogs)
    print(f"\n{'=' * 60}")
    print(f"  {label}: {pass_count} passed, {fail_count} failed")
    print(f"{'=' * 60}")
    if failures:
        print("\n  Failed tests:")
        for f in failures:
            print(f"    ✗ {f}")
    print()
    total = pass_count + fail_count
    if total == 0:
        print("FAIL: zero tests ran", file=sys.stderr)
        sys.exit(1)
    sys.exit(1 if fail_count > 0 else 0)
