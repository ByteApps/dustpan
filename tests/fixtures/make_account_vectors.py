#!/usr/bin/env python3
"""Writes account_vectors.json: the xpub QR codes of SeedSigner, made by its own encoder classes.

    <python with SeedSigner's requirements> tests/fixtures/make_account_vectors.py <seedsigner>/src

The tests only read the JSON file; run this again only to change the vectors. The seed is the public
test mnemonic "abandon ... about". The accounts that SeedSigner itself never shows (the refusals) are
put together with the urtypes package and go through SeedSigner's UR encoder.
"""
import json
import os
import sys
import types

sys.path.insert(0, sys.argv[1])
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "account_vectors.json")

# Not installed off the device, and only used for the camera and for drawing
zbar = types.ModuleType("pyzbar.pyzbar")
zbar.ZBarSymbol = type("ZBarSymbol", (), {"QRCODE": 64})
package = types.ModuleType("pyzbar")
package.pyzbar = zbar
drawing = types.ModuleType("seedsigner.helpers.qr")
drawing.QR = object
sys.modules.update({"pyzbar": package, "pyzbar.pyzbar": zbar, "seedsigner.helpers.qr": drawing})

from embit import bip32, script  # noqa: E402
from embit.networks import NETWORKS  # noqa: E402
from seedsigner.helpers.ur2 import random_sampler  # noqa: E402
from seedsigner.helpers.ur2.ur import UR  # noqa: E402
from seedsigner.helpers.ur2.ur_encoder import UREncoder  # noqa: E402
from seedsigner.models.encode_qr import StaticXpubQrEncoder, UrXpubQrEncoder  # noqa: E402
from seedsigner.models.seed import Seed  # noqa: E402
from seedsigner.models.settings_definition import SettingsConstants as S  # noqa: E402
from urtypes.crypto import Account, CoinInfo, HDKey, Keypath, MultiKey, Output, PathComponent  # noqa: E402
from urtypes.crypto import SCRIPT_EXPRESSION_TAG_MAP as SCRIPTS  # noqa: E402


# See make_ur_vectors.py: sum() of floats is more exact since Python 3.12 than on the device
def plain_sum(values):
    total = 0.0
    for value in values:
        total += value
    return total


random_sampler.sum = plain_sum

seed = Seed((["abandon"] * 11) + ["about"])
ADDRESS = {"84": script.p2wpkh, "86": script.p2tr, "49": lambda key: script.p2sh(script.p2wpkh(key))}


def shown(path, network, sig_type=S.SINGLE_SIG, density=S.DENSITY__MEDIUM, mixed=0):
    args = {"seed": seed, "derivation": path, "network": network, "sig_type": sig_type, "qr_density": density}
    animated = UrXpubQrEncoder(**args)
    total = animated.seq_len()
    out = {"path": path, "static": StaticXpubQrEncoder(**args).next_part(), "parts": total,
           "frames": [animated.next_part() for _ in range(total + mixed)]}
    if path.split("/")[1][:2] in ADDRESS:
        net = NETWORKS[S.map_network_to_embit(network)]
        account = bip32.HDKey.from_seed(seed.seed_bytes).derive(path).to_public()
        out["first"] = ADDRESS[path.split("/")[1][:2]](account.derive([0, 0]).key).address(net)
    return out


root = bip32.HDKey.from_seed(seed.seed_bytes)
MASTER = root.my_fingerprint


def key(path="m/84h/0h/0h", **other):
    node = root.derive(path)
    parts = [PathComponent(int(p.rstrip("h")), p.endswith("h")) for p in path.split("/")[1:]]
    return HDKey({"key": node.to_public().key.serialize(), "chain_code": node.chain_code, "parent_fingerprint": node.fingerprint,
                  "origin": Keypath(parts, MASTER, len(parts)), **other})


def account(*outputs, master=MASTER):
    data = Account(master, [Output([SCRIPTS[tag] for tag in tags], content) for tags, content in outputs]).to_cbor()
    return UREncoder(UR("crypto-account", bytearray(data)), 2000).next_part()


def origin(path, source=MASTER, depth=None):
    parts = [PathComponent(int(p.rstrip("h")), p.endswith("h")) for p in path.split("/")]
    return {"origin": Keypath(parts, source, len(parts) if depth is None else depth)}


private = key()
private.private_key = True
private.key = b"\x00" + root.derive("m/84h/0h/0h").secret
unmarked = key()  # private, without saying so
unmarked.key = private.key
master = HDKey({"master": True, "key": b"\x00" + root.secret, "chain_code": root.chain_code})
wpkh, nested, taproot = [404], [400, 404], [409]
vectors = {
    "made_by": "tests/fixtures/make_account_vectors.py, with SeedSigner's StaticXpubQrEncoder and UrXpubQrEncoder",
    "xfp": MASTER.hex(),
    "testnet": {name: shown(f"m/{n}h/1h/0h", S.TESTNET, mixed=20) for name, n in (("p2wpkh", 84), ("p2tr", 86), ("p2sh-p2wpkh", 49))},
    "mainnet": {name: shown(f"m/{n}h/0h/2h", S.MAINNET) for name, n in (("p2wpkh", 84), ("p2tr", 86), ("p2sh-p2wpkh", 49))},
    "one_part": shown("m/84h/1h/0h", S.TESTNET, density=S.DENSITY__HIGH),
    "multisig": shown("m/48h/1h/0h/2h", S.TESTNET, S.MULTISIG),
    "custom": shown("m/44h/1h/0h", S.TESTNET),
    "strange": shown("m/77h/1h/0h", S.TESTNET),
    # Mainnet, one frame each
    "made": {
        "wpkh": account((wpkh, key())),
        "wpkh and a multisig key": account((wpkh, key()), ([401], key("m/48h/0h/0h/2h"))),
        "no parent fingerprint": account((wpkh, key(parent_fingerprint=None))),
        "fingerprint only in the account": account((wpkh, key(**origin("84h/0h/0h", None)))),
        "no fingerprint": account((wpkh, key(**origin("84h/0h/0h", None))), master=b"\x00" * 4),
        "private": account((wpkh, private)),
        "private, not marked": account((wpkh, unmarked)),
        "master key": account((wpkh, master)),
        "private beside a good one": account((wpkh, key()), ([403], private)),
        "private inside a multisig": account((wpkh, key()), ([401, 406], MultiKey(1, [], [private]))),
        "multisig": account(([401, 407], MultiKey(2, [], [key("m/48h/0h/0h/2h"), key("m/48h/0h/1h/2h")]))),
        "two types": account((wpkh, key()), (taproot, key("m/86h/0h/0h"))),
        "pkh": account(([403], key("m/44h/0h/0h"))),
        "another account number": account((wpkh, key(**origin("84h/0h/1h")))),
        "not hardened": account((wpkh, key(**origin("84h/0h/0")))),
        "too short a path": account((wpkh, key(**origin("84h/0h")))),
        "wrong depth": account((wpkh, key(**origin("84h/0h/0h", depth=4)))),
        "two fingerprints": account((wpkh, key(**origin("84h/0h/0h", b"\x01\x02\x03\x04")))),
        "another type than the path": account((taproot, key())),
        "another coin than the path": account((wpkh, key("m/84h/1h/0h"))),
        "another currency": account((wpkh, key(use_info=CoinInfo(60, 0)))),
        "other children": account((wpkh, key(children=Keypath([PathComponent(5, False), PathComponent(None, False)], None, None)))),
    },
}
json.dump(vectors, open(OUT, "w"), indent=0, separators=(",", ":"))
print("wrote", OUT, os.path.getsize(OUT), "bytes;", {n: v["parts"] for n, v in vectors["testnet"].items()}, vectors["one_part"]["parts"])
