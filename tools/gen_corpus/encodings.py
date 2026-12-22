# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes the list "invalid" of three files in tests/vectors. Run by hand, never
in CI:

    python3 -I tools/gen_corpus/encodings.py

addresses_bitcoin_core.json, hd_wif.json: the texts in the list are those of
Bitcoin Core's key_io_invalid.json and stay as they are. The file only says that
they are invalid, so the expected errors come from the checks here.
addresses_cashaddr.json: the specification has no invalid addresses, so they are
made here from its valid ones.

Only the names of the errors are taken from the library. The checks must accept the
valid values in the same files, and `encode` must give the published addresses.
"""

import hashlib
import json
import pathlib
import re

vectors = pathlib.Path(__file__).parents[2] / "tests" / "vectors"


def read(name):
    return json.loads((vectors / name).read_text(encoding="utf-8"))


def write_invalid(name, items, indent):
    """Replaces only this list, which has one case per line"""
    path = vectors / name
    lines = ",\n".join(indent + json.dumps(x) for x in items)
    text, count = re.subn(
        r'("invalid": \[\n).*?(\n *\])', lambda m: m[1] + lines + m[2],
        path.read_text(encoding="utf-8"), flags=re.DOTALL)
    assert count == 1
    path.write_text(text, encoding="utf-8")
    print(name, len(items))


class Invalid(Exception):
    """The text is the name of the error of the library"""


def require(condition, error):
    if not condition:
        raise Invalid(error)


def error_of(check, *args):
    """None if the check accepts the text"""
    try:
        check(*args)
    except Invalid as e:
        return str(e)


# Base58Check

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def decode_base58check(text):
    require(all(c in ALPHABET for c in text), "Encoding")
    value = 0
    for c in text:
        value = value * 58 + ALPHABET.index(c)
    zeros = len(text) - len(text.lstrip("1"))
    data = bytes(zeros) + value.to_bytes((value.bit_length() + 7) // 8, "big")
    require(len(data) >= 4, "Encoding")
    require(sha256d(data[:-4])[:4] == data[-4:], "Checksum")
    return data[:-4]


# Bech32 and Bech32m, as in BIP-173 and BIP-350

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32, BECH32M = 1, 0x2bc830a3


def bech32_checksum(prefix, values):
    generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    state = 1
    for value in [
            *(ord(c) >> 5 for c in prefix), 0, *(ord(c) & 31 for c in prefix), *values]:
        top = state >> 25
        state = (state & 0x1ffffff) << 5 ^ value
        for i in range(5):
            if top >> i & 1:
                state ^= generator[i]
    return state


def decode_bech32(text):
    require(text in (text.lower(), text.upper()), "Encoding")
    text = text.lower()
    prefix, _, data = text.rpartition("1")
    require(len(text) <= 90 and len(data) >= 6, "Encoding")
    require(prefix and all("!" <= c <= "~" for c in prefix), "Encoding")
    require(all(c in CHARSET for c in data), "Encoding")
    values = [CHARSET.index(c) for c in data]
    checksum = bech32_checksum(prefix, values)
    require(checksum in (BECH32, BECH32M), "Checksum")
    return prefix, values, checksum


def check_segwit(text, hrp):
    prefix, values, checksum = decode_bech32(text)
    require(prefix == hrp and len(values) > 6, "Encoding")
    version, program = values[0], values[1:-6]
    bits = "".join(f"{x:05b}" for x in program)
    size = len(bits) // 8
    unused = bits[8 * size:]
    require(len(unused) <= 4 and "1" not in unused, "Encoding")
    require(version <= 16 and 2 <= size <= 40, "Encoding")
    require(version != 0 or size in (20, 32), "Encoding")
    require(checksum == (BECH32 if version == 0 else BECH32M), "Encoding")


# Addresses of Bitcoin. For each network its prefix for segwit, and the version
# bytes for P2PKH and P2SH.

NETWORKS = {
    "main": ("bc", (0, 5)), "test": ("tb", (111, 196)), "regtest": ("bcrt", (111, 196))}


def check_address(text, network):
    hrp, versions = NETWORKS[network]
    if text.lower().startswith(hrp + "1"):
        check_segwit(text, hrp)
    else:
        # Any other prefix, such as the one of another network
        require(error_of(decode_bech32, text) is not None, "OtherChain")
        data = decode_base58check(text)
        require(len(data) == 21 and data[0] in versions, "OtherChain")


core = read("addresses_bitcoin_core.json")
for chain, kind, text, _ in core["valid"]:
    if kind == "address":
        # Signet and testnet4 have the same addresses as testnet3
        network = chain if chain in NETWORKS else "test"
        assert error_of(check_address, text, network) is None, text
invalid = [
    [text] + [error_of(check_address, text, network) for network in NETWORKS]
    for text, *_ in core["invalid"]]
assert all(all(errors) for _, *errors in invalid)
write_invalid("addresses_bitcoin_core.json", invalid, "  ")


# Private keys (WIF)

MAIN, TEST = 128, 239  # the version bytes, one for all test networks


def check_wif(text, version):
    data = decode_base58check(text)
    require(len(data) == 33 or len(data) == 34 and data[33] == 1, "Encoding")
    require(data[0] == version, "Version")


wif = read("hd_wif.json")
for case in wif["valid"]:
    version = MAIN if case["chain"] == "main" else TEST
    assert error_of(check_wif, case["wif"], version) is None, case["wif"]
invalid = []
for case in wif["invalid"]:
    error = error_of(check_wif, case["text"], MAIN)
    assert error is not None and error == error_of(check_wif, case["text"], TEST)
    invalid.append({"text": case["text"], "error": error})
write_invalid("hd_wif.json", invalid, "")


# Cashaddr

HASH_SIZES = [20, 24, 28, 32, 40, 48, 56, 64]


def cashaddr_checksum(values):
    generator = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470]
    state = 1
    for value in values:
        top = state >> 35
        state = (state & 0x07ffffffff) << 5 ^ value
        for i in range(5):
            if top >> i & 1:
                state ^= generator[i]
    return state ^ 1


def encode_values(prefix, values):
    """The address for any values of five bits, with a correct checksum"""
    checksum = cashaddr_checksum([ord(c) & 31 for c in prefix] + [0] + values + [0] * 8)
    values = values + [checksum >> 5 * i & 31 for i in reversed(range(8))]
    return prefix + ":" + "".join(CHARSET[x] for x in values)


def to_values(version, data):
    bits = "".join(f"{x:08b}" for x in bytes([version]) + data)
    bits += "0" * (-len(bits) % 5)
    return [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]


def encode(prefix, version, data):
    return encode_values(prefix, to_values(version, data))


cashaddr = read("addresses_cashaddr.json")
for kind, prefix, address, data in cashaddr["payloads"]:
    data = bytes.fromhex(data)
    assert encode(prefix, kind << 3 | HASH_SIZES.index(len(data)), data) == address

PREFIX = "bitcoincash"
address = cashaddr["translations"][0][1]  # the first one in the specification
body = address.removeprefix(PREFIX + ":")
data20 = bytes.fromhex(cashaddr["payloads"][0][3])
data24 = bytes.fromhex(cashaddr["payloads"][4][3])
values20 = to_values(0, data20)  # 34 values, the last one has 2 unused bits
values24 = to_values(1, data24)  # 40 values, all bits are in use
other_network = encode_values("bchtest", values20)


def change(text, i):
    """Another character at this position"""
    return text[:i] + CHARSET[CHARSET.index(text[i]) ^ 1] + text[i + 1:]


write_invalid("addresses_cashaddr.json", [
    ["upper case letter", address.replace(":q", ":Q"), "MixedCase"],
    ["only the prefix in upper case", PREFIX.upper() + ":" + body, "MixedCase"],

    ["prefix of the test network", other_network, "Prefix"],
    ["prefix of another chain", encode_values("ecash", values20), "Prefix"],
    ["empty prefix", ":" + body, "Prefix"],
    # The checksum covers the prefix
    ["address of the test network without prefix",
     other_network.removeprefix("bchtest:"), "Checksum"],
    ["prefix twice", PREFIX + ":" + address, "Character"],

    ["empty text", "", "Length"],
    ["only a prefix", PREFIX + ":", "Length"],
    ["7 characters", PREFIX + ":" + body[-7:], "Length"],
    ["no payload", encode_values(PREFIX, []), "Length"],
    ["hash of 65 bytes", encode(PREFIX, 7, b"\x11" * 65), "Length"],

    ["space at the end", address + " ", "Character"],
    ["character b", address[:-1] + "b", "Character"],
    ["character 1", address[:20] + "1" + address[21:], "Character"],

    ["changed first character", PREFIX + ":" + change(body, 0), "Checksum"],
    ["changed last character", PREFIX + ":" + change(body, len(body) - 1), "Checksum"],

    # From here on the checksum is correct
    ["unused bit 0 is set",
     encode_values(PREFIX, values20[:-1] + [values20[-1] | 1]), "Padding"],
    ["unused bit 1 is set",
     encode_values(PREFIX, values20[:-1] + [values20[-1] | 2]), "Padding"],
    ["7 unused bits", encode_values(PREFIX, values20 + [0]), "Padding"],
    ["5 unused bits", encode_values(PREFIX, values24 + [0]), "Padding"],
    ["reserved bit", encode(PREFIX, 0x80, data20), "Version"],
    ["20 bytes marked as 24", encode(PREFIX, 1, data20), "HashSize"],
    ["20 bytes marked as 64", encode(PREFIX, 7, data20), "HashSize"],
    ["24 bytes marked as 20", encode(PREFIX, 0, data24), "HashSize"],
    ["19 bytes", encode(PREFIX, 0, data20[:19]), "HashSize"],
    ["only a version byte", encode(PREFIX, 0, b""), "HashSize"],
], "  ")
