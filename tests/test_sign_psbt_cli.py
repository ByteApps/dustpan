#!/usr/bin/env python3
"""CLI contract for tools/sign-psbt.py (M5).

WIF must not be required on argv. Prefer env DUSTPAN_WIF (or a wif file).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TEST_DIR)
_TOOL = os.path.join(_ROOT, "tools", "sign-psbt.py")

_pass = _fail = 0
_failures: list[str] = []

# Well-known testnet WIF (bitcoinjs / BIP32 test material; zero value).
TESTNET_WIF = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK"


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


def run(cmd, env=None, input_text=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    # Never inherit a caller DUSTPAN_WIF unless the test sets it.
    if env is not None and "DUSTPAN_WIF" not in env:
        merged.pop("DUSTPAN_WIF", None)
    return subprocess.run(
        cmd,
        cwd=_ROOT,
        env=merged,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=60,
    )


def minimal_psbt_bytes():
    """Build a tiny unsigned PSBT with witness UTXO so embit can sign_with safely.

    The testnet WIF will not match this input (0 signatures) — that is fine;
    we only assert the CLI accepts the WIF from env / --wif-file.
    """
    from embit import ec, script
    from embit.psbt import PSBT
    from embit.transaction import Transaction, TransactionInput, TransactionOutput

    other = ec.PrivateKey(b"\x02" * 32)
    spk = script.p2wpkh(other)
    tx = Transaction(
        version=2,
        vin=[TransactionInput(txid=b"\x11" * 32, vout=0)],
        vout=[TransactionOutput(value=1000, script_pubkey=script.address_to_scriptpubkey(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        ))],
    )
    psbt = PSBT(tx)
    # witness UTXO so embit's is_taproot path does not crash on None
    psbt.inputs[0].witness_utxo = TransactionOutput(value=2000, script_pubkey=spk)
    return psbt.serialize()


def main():
    section("M5. WIF not required on argv")
    help_out = subprocess.check_output(
        [sys.executable, _TOOL, "--help"], text=True, stderr=subprocess.STDOUT
    )
    # Positional WIF should not be the documented required form.
    test(
        "help does not require positional <wif>",
        "wif" not in help_out.lower().split("positional arguments", 1)[-1].split("options", 1)[0]
        or "DUSTPAN_WIF" in help_out
        or "--wif-file" in help_out,
        f"help={help_out[:400]!r}",
    )
    test(
        "help documents DUSTPAN_WIF or --wif-file or stdin",
        ("DUSTPAN_WIF" in help_out) or ("--wif-file" in help_out) or ("stdin" in help_out.lower()),
        f"help={help_out[:500]!r}",
    )

    with tempfile.TemporaryDirectory() as td:
        psbt_path = os.path.join(td, "unsigned.psbt")
        with open(psbt_path, "wb") as f:
            f.write(minimal_psbt_bytes())

        # Calling with only the PSBT path + env WIF must work (exit 0 or warn 0 sigs).
        r = run([sys.executable, _TOOL, psbt_path], env={"DUSTPAN_WIF": TESTNET_WIF})
        test(
            "sign with DUSTPAN_WIF env (no argv secret) exits 0",
            r.returncode == 0,
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}",
        )
        test(
            "env-based sign does not echo the WIF",
            TESTNET_WIF not in (r.stdout + r.stderr),
            "WIF leaked to output",
        )

        # Positional WIF alone (legacy secret-on-argv) should be rejected or unused.
        r2 = run(
            [sys.executable, _TOOL, psbt_path, TESTNET_WIF],
            env={},  # clear DUSTPAN_WIF
        )
        # Either argparse rejects extra positional, or the tool refuses argv WIF.
        argv_secret_rejected = r2.returncode != 0
        test(
            "positional WIF-on-argv is rejected (secrets stay off the command line)",
            argv_secret_rejected,
            f"rc={r2.returncode} err={r2.stderr!r}",
        )

        wif_file = os.path.join(td, "key.wif")
        with open(wif_file, "w", encoding="utf-8") as f:
            f.write(TESTNET_WIF + "\n")
        r3 = run(
            [sys.executable, _TOOL, psbt_path, "--wif-file", wif_file],
            env={},
        )
        test(
            "sign with --wif-file works without argv secret",
            r3.returncode == 0,
            f"rc={r3.returncode} err={r3.stderr!r}",
        )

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
