"""Transaction id from raw hex, for mocked broadcast answers. Standard library only."""
import hashlib


def txid_of(raw_hex):
    """The id a node answers with: double SHA-256 of the transaction without its witnesses."""
    raw, pos = bytes.fromhex(raw_hex), 4
    segwit = raw[4:6] == b"\x00\x01"
    if segwit:
        pos = 6
    start = pos

    def varint():
        nonlocal pos
        first, pos = raw[pos], pos + 1
        if first < 0xfd:
            return first
        size = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
        pos += size
        return int.from_bytes(raw[pos - size:pos], "little")

    for _ in range(varint()):
        pos += 36
        pos = varint() + pos + 4
    for _ in range(varint()):
        pos += 8
        pos = varint() + pos
    base = raw[:4] + raw[start:pos] + raw[-4:]
    return hashlib.sha256(hashlib.sha256(base).digest()).digest()[::-1].hex()
