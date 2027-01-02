#!/usr/bin/env python3
"""Writes ur_vectors.json: UR codes made by SeedSigner's own encoder, not by our code.

    <python with SeedSigner's requirements> tests/fixtures/make_ur_vectors.py <seedsigner>/src [spec test.cpp]

The tests only read the JSON file; run this again only to change the vectors. The second
argument is test/test.cpp of github.com/BlockchainCommons/bc-ur; without it, the "spec" part of
the present file is kept. The sweep (the environment variable UR_SWEEP names a JSON file with
what the page used and the unsigned PSBT it made) is kept as well when it is not given. Its seed
is the public test mnemonic "abandon ... about". "partial" (UR_PARTIAL) holds such an object for
each of P2PKH, nested and native SegWit, for which SeedSigner returns nothing but partial signatures.

If Create ever makes different bytes for the same coins, sign again: call ur_sweep() of
test_psbt_builder.py on a fresh page with the present "sweep" without its "frames", put the
"unsigned" it returns into that object, and name the file in UR_SWEEP. The same for "partial".
"""
import base64
import hashlib
import json
import os
import re
import sys
import types

sys.path.insert(0, sys.argv[1])
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ur_vectors.json")

# Not installed off the device, and only used for the camera and for drawing
zbar = types.ModuleType("pyzbar.pyzbar")
zbar.ZBarSymbol = type("ZBarSymbol", (), {"QRCODE": 64})
package = types.ModuleType("pyzbar")
package.pyzbar = zbar
drawing = types.ModuleType("seedsigner.helpers.qr")
drawing.QR = object
sys.modules.update({"pyzbar": package, "pyzbar.pyzbar": zbar, "seedsigner.helpers.qr": drawing})

from seedsigner.helpers.ur2 import fountain_utils, random_sampler, xoshiro256  # noqa: E402
from seedsigner.helpers.ur2.cbor_lite import CBOREncoder  # noqa: E402
from seedsigner.helpers.ur2.ur import UR  # noqa: E402
from seedsigner.helpers.ur2.ur_encoder import UREncoder  # noqa: E402


# Python 3.12 made sum() of floats more exact than adding one by one, which is what the
# standard, the C++ reference and the Python on the device do.
def plain_sum(values):
    total = 0.0
    for value in values:
        total += value
    return total


random_sampler.sum = plain_sum


def cbor_bytes(data):
    encoder = CBOREncoder()
    encoder.encodeBytes(data)
    return bytearray(encoder.get_bytes())


def frames(kind, content, fragment, count):
    encoder = UREncoder(UR(kind, cbor_bytes(content)), fragment)
    return [encoder.next_part() for _ in range(count)]


def message(name, length):
    """PSBT magic, then bytes anyone can make again: SHA-256(name || counter)."""
    data = bytes.fromhex("70736274ff")
    for i in range(length // 32 + 1):
        data += hashlib.sha256(f"{name}{i}".encode()).digest()
    return data[:length]


SPEC_SOURCE = "test numbers copied from test/test.cpp of github.com/BlockchainCommons/bc-ur (BSD-2-Clause-Patent)"


def spec(path):
    text = open(path, encoding="utf-8").read()

    def body(name):
        start = text.index(f"static void {name}()")
        return text[start:text.index("\n}\n", start)]

    def numbers(name):
        return json.loads("[" + re.search(r"expected_\w+ = \{([^{}]*)\}", body(name)).group(1) + "]")

    lists = [[int(n) for n in row.split(",")] for row in re.findall(r"\{([\d, ]+)\}", body("test_choose_fragments"))]
    shuffles = [[int(n) for n in row.split(",")] for row in re.findall(r"\{([\d, ]+)\}", body("test_shuffle"))][1:]
    words = body("test_bytewords_2")
    rng = xoshiro256.Xoshiro256.from_string("Wolf")
    message_1024 = bytes(rng.next_data(1024))
    return {
        "source": SPEC_SOURCE,
        "wolf_next_mod_100": numbers("test_rng_1"),
        "wolf_int_1_10": numbers("test_rng_3"),
        "wolf_sampler_1_2_4_8": numbers("test_random_sampler"),
        "wolf_shuffles_1_10": shuffles,
        "wolf_degrees_11": numbers("test_choose_degree"),
        "fragments_11": lists,
        "fragments_11_checksum": crc_of(message_1024),
        "bytewords_hex": bytes(int(n) for n in re.search(r"input = \{([^}]*)\}", words).group(1).split(",")).hex(),
        "bytewords": "".join(re.findall(r'"([a-z]+)"', words[words.index("encoded_minimal"):])),
        "single_ur": re.search(r'expected = "(ur:[^"]+)"', body("test_single_part_ur")).group(1),
        "single_hex": bytes(xoshiro256.Xoshiro256.from_string("Wolf").next_data(50)).hex(),
        "multi_ur": re.findall(r'"(ur:[^"]+)"', body("test_ur_encoder")),
        "multi_hex": bytes(xoshiro256.Xoshiro256.from_string("Wolf").next_data(256)).hex(),
    }


def crc_of(data):
    from seedsigner.helpers.ur2.crc32 import crc32
    return crc32(data)


def choices():
    """For each seqLen 1..120: SHA-256 (16 hex digits) of the fragments of parts 1..400,
    each sorted and joined with commas, the parts joined with semicolons."""
    out = {}
    for checksum in (0x9f1cb5a1, 7):
        out[str(checksum)] = [hashlib.sha256(";".join(
            ",".join(map(str, sorted(fountain_utils.choose_fragments(seq_num, seq_len, checksum))))
            for seq_num in range(1, 401)).encode()).hexdigest()[:16] for seq_len in range(1, 121)]
    return out


def large_choices():
    """The same for the mixed parts seqLen+1 .. seqLen+100 of large messages."""
    return {str(checksum): {str(seq_len): hashlib.sha256(";".join(
        ",".join(map(str, sorted(fountain_utils.choose_fragments(seq_len + i, seq_len, checksum))))
        for i in range(1, 101)).encode()).hexdigest()[:16] for seq_len in (500, 2000, 4000)}
        for checksum in (0x9f1cb5a1, 7)}


def sweep(page):
    """SeedSigner signs `page["unsigned"]`, the PSBT that Dustpan made from page["rows"]."""
    from embit.psbt import PSBT
    from seedsigner.models.encode_qr import UrPsbtQrEncoder
    from seedsigner.models.psbt_parser import PSBTParser
    from seedsigner.models.seed import Seed
    from seedsigner.models.settings_definition import SettingsConstants
    psbt = PSBT.parse(base64.b64decode(page["unsigned"]))
    parser = PSBTParser(psbt, Seed((["abandon"] * 11) + ["about"]), network=SettingsConstants.TESTNET)
    psbt.sign_with(parser.root)
    encoder = UrPsbtQrEncoder(psbt=parser.trim(psbt), qr_density=SettingsConstants.DENSITY__MEDIUM)
    return {**page, "parts": encoder.seq_len(), "signed": parser.trim(psbt).to_string(),
            "frames": [encoder.next_part() for _ in range(3 * encoder.seq_len())]}


def encoded(name, length, fragment, mixed):
    """SHA-256 of all plain and the first `mixed` mixed frames of message(name, length), one per line."""
    encoder = UREncoder(UR("crypto-psbt", cbor_bytes(message(name, length))), fragment)
    total = encoder.fountain_encoder.seq_len()
    made = [encoder.next_part() for _ in range(total + mixed)]
    return {"name": name, "length": length, "max_fragment": fragment, "total": total, "frames": len(made),
            "sha256": hashlib.sha256("\n".join(made).encode()).hexdigest()}


old = json.load(open(OUT)) if os.path.exists(OUT) else {}
ten, hundred = message("ten", 290), message("hundred", 2990)
vectors = {
    "made_by": "tests/fixtures/make_ur_vectors.py, with SeedSigner's encoder; its random_sampler.sum is replaced by "
               "plain adding, because sum() of floats is more exact since Python 3.12 than on the device",
    "spec": spec(sys.argv[2]) if len(sys.argv) > 2 else {**old["spec"], "source": SPEC_SOURCE},
    "choices": choices(),
    "large_choices": large_choices(),
    "single": {"hex": message("single", 60).hex(), "max_fragment": 200,
               "frame": frames("crypto-psbt", message("single", 60), 200, 1)[0]},
    "ten": {"hex": ten.hex(), "max_fragment": 30, "frames": frames("crypto-psbt", ten, 30, 60)},
    "ten_psbt_type": frames("psbt", ten, 30, 10),
    "ten_bytes_type": frames("bytes", ten, 30, 10),
    "text_bytes_type": frames("bytes", b"hello, this is no transaction at all", 10, 3),
    "other": {"hex": message("other", 290).hex(), "max_fragment": 30,
              "frames": frames("crypto-psbt", message("other", 290), 30, 20)},
    "hundred": {"hex": hundred.hex(), "max_fragment": 30, "frames": frames("crypto-psbt", hundred, 30, 400)},
    # The fragment lengths that Dustpan's encoder must choose by itself: 200 bytes, more above 100
    # parts (25,003 / 100 -> 251), 500 at most. The lengths give each form of a CBOR number.
    "encoded": [encoded("encoded", length, fragment, mixed) for length, fragment, mixed in (
        (198, 200, 1), (199, 200, 50), (5000, 200, 50), (19997, 200, 50), (19998, 201, 50), (25000, 251, 50),
        (49997, 500, 50), (49998, 500, 50), (70000, 500, 50), (2 * 1024 * 1024, 500, 20))],
}
source = os.environ.get("UR_SWEEP")  # a file with {"rows": …, "outputs": …, "unsigned": base64}
vectors["sweep"] = sweep(json.load(open(source))) if source else old.get("sweep")
source = os.environ.get("UR_PARTIAL")
vectors["partial"] = {kind: sweep(page) for kind, page in json.load(open(source)).items()} if source else old.get("partial")
json.dump(vectors, open(OUT, "w"), indent=0, separators=(",", ":"))
print("wrote", OUT, os.path.getsize(OUT), "bytes;", {k: re.match(r"ur:[a-z-]+/([\d-]*)", vectors[k]["frames"][0]).group(1)
      for k in ("ten", "other", "hundred")})
