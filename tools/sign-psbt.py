#!/usr/bin/env python3
"""Sign a PSBT file with a WIF private key.

Usage (interactive — preferred for people):
    python3 tools/sign-psbt.py <psbt-file>
    # prompts for WIF with hidden input (not stored in shell history)

Automation:
    python3 tools/sign-psbt.py <psbt-file> --wif-file /path/to/key.wif
    # or DUSTPAN_WIF, set by a trusted runner's secret store or typed at a
    # hidden prompt (bash and zsh):
    #     printf 'WIF: '; read -rs DUSTPAN_WIF; export DUSTPAN_WIF; echo
    #     ...then unset DUSTPAN_WIF
    # Never type the key itself on a command line: that lands in history.

The WIF is never taken from argv (process lists / shell history).

Outputs: <psbt-file>-signed.psbt in the same directory.
Requires: pip install embit
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

try:
    from embit import ec
    from embit.psbt import PSBT
except ImportError:
    print("Error: embit library required. Install with: pip install embit", file=sys.stderr)
    sys.exit(1)


def load_wif(args) -> str:
    if args.wif_file:
        with open(args.wif_file, encoding="utf-8") as f:
            wif = f.read().strip()
        if not wif:
            raise SystemExit(f"Error: empty WIF file: {args.wif_file}")
        return wif
    env = os.environ.get("DUSTPAN_WIF", "").strip()
    if env:
        return env
    if sys.stdin.isatty():
        wif = getpass.getpass("WIF (input hidden): ").strip()
        if wif:
            return wif
    raise SystemExit(
        "Error: no WIF provided. Set DUSTPAN_WIF, pass --wif-file PATH, "
        "or run interactively to be prompted."
    )


def main():
    parser = argparse.ArgumentParser(
        description="Sign a PSBT file with a WIF private key "
                    "(WIF from DUSTPAN_WIF, --wif-file, or prompt — never argv).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python3 tools/sign-psbt.py unsigned.psbt\n"
               "      # interactive: hidden WIF prompt (preferred for people)\n"
               "  python3 tools/sign-psbt.py unsigned.psbt --wif-file ./key.wif\n"
               "      # automation: WIF from a file\n"
               "  printf 'WIF: '; read -rs DUSTPAN_WIF; export DUSTPAN_WIF; echo\n"
               "  python3 tools/sign-psbt.py unsigned.psbt; unset DUSTPAN_WIF\n"
               "      # env var, typed at a hidden prompt (never on a command line)\n",
    )
    parser.add_argument("psbt_file", help="Path to the unsigned PSBT file")
    parser.add_argument(
        "--wif-file",
        metavar="PATH",
        help="Read the WIF from this file (single line). Prefer for automation; people should use the hidden prompt.",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.psbt_file):
        print(f"Error: file not found: {args.psbt_file}", file=sys.stderr)
        sys.exit(1)

    with open(args.psbt_file, "rb") as f:
        raw = f.read()

    try:
        psbt = PSBT.parse(raw)
    except Exception as e:
        print(f"Error parsing PSBT: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        wif = load_wif(args)
        key = ec.PrivateKey.from_wif(wif)
    except SystemExit:
        raise
    except Exception as e:
        print(f"Error parsing WIF: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        sigs_added = psbt.sign_with(key)
    except Exception as e:
        print(f"Error signing PSBT: {e}", file=sys.stderr)
        sys.exit(1)

    if sigs_added == 0:
        print("Warning: no inputs matched this key (0 signatures added)", file=sys.stderr)
    else:
        print(f"Signed {sigs_added} input(s)")

    base, ext = os.path.splitext(args.psbt_file)
    out_path = f"{base}-signed{ext}"

    with open(out_path, "wb") as f:
        f.write(psbt.serialize())

    print(f"Saved to {out_path}")


if __name__ == "__main__":
    main()
