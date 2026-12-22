# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes tests/vectors/bip38_recorded.json. Run by hand, never in CI:

    python3 -I tools/gen_corpus/bip38.py

Needs the package `cryptography`, for AES and secp256k1. This is a separate
implementation of BIP-38 for the cases that nobody has published. It must first
agree with all published vectors in tests/vectors/bip38_{bip,other}.json, also on
the kinds of error, which are not in the sources of those files.
"""

import hashlib
import json
import pathlib
import unicodedata

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

vectors = pathlib.Path(__file__).parents[2] / "tests" / "vectors"

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PLAIN, MULTIPLIED = b"\x01\x42", b"\x01\x43"
NOT_MULTIPLIED, COMPRESSED, HAS_LOT = 0xC0, 0x20, 0x04  # flags
MAINNET, TESTNET = (0x00, 0x80), (0x6F, 0xEF)  # versions of addresses and of WIF


class Invalid(Exception):
    """The text is the name of the value of Bip38Error"""


def require(condition, error):
    if not condition:
        raise Invalid(error)


# Base58Check

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def encode_base58check(data):
    data += sha256d(data)[:4]
    value, text = int.from_bytes(data, "big"), ""
    while value:
        value, digit = divmod(value, 58)
        text = ALPHABET[digit] + text
    zeros = len(data) - len(data.lstrip(b"\0"))
    return "1" * zeros + text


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


def wif(key, compressed, net=MAINNET):
    return encode_base58check(bytes([net[1]]) + key + (b"\1" if compressed else b""))


# Cryptography

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def aes_encrypt(key, data):
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_decrypt(key, data):
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def scrypt(password, salt, n, r, p, size):
    return hashlib.scrypt(
        password, salt=salt, n=n, r=r, p=p, dklen=size, maxmem=1 << 27)


def scrypt_passphrase(passphrase, salt, size=64):
    password = unicodedata.normalize("NFC", passphrase).encode()
    return scrypt(password, salt, 16384, 8, 8, size)


def public_key(key, compressed):
    point = ec.derive_private_key(int.from_bytes(key, "big"), ec.SECP256K1()).public_key()
    return point.public_bytes(
        Encoding.X962,
        PublicFormat.CompressedPoint if compressed else PublicFormat.UncompressedPoint)


def multiply(a, b):
    product = int.from_bytes(a, "big") * int.from_bytes(b, "big") % ORDER
    return product.to_bytes(32, "big")


def address_hash(key, compressed, net=MAINNET):
    sha = hashlib.sha256(public_key(key, compressed)).digest()
    address = encode_base58check(
        bytes([net[0]]) + hashlib.new("ripemd160", sha).digest())
    return sha256d(address.encode())[:4]


# BIP-38. The names in comments are those of the BIP.

def encrypt(key, passphrase, compressed, salt=None, net=MAINNET):
    """`salt` can differ from the hash of the address, to make invalid keys"""
    if salt is None:
        salt = address_hash(key, compressed, net)
    derived = scrypt_passphrase(passphrase, salt)
    return encode_base58check(
        PLAIN + bytes([NOT_MULTIPLIED | (COMPRESSED if compressed else 0)]) + salt +
        aes_encrypt(derived[32:], xor(key, derived[:32])))


def pass_factor(passphrase, owner_entropy, has_lot):
    if not has_lot:
        return scrypt_passphrase(passphrase, owner_entropy, 32)
    prefactor = scrypt_passphrase(passphrase, owner_entropy[:4], 32)
    return sha256d(prefactor + owner_entropy)


def scrypt_seed(factor, hash_and_entropy):
    """The keys for `seedb`. The password is `passpoint`."""
    return scrypt(public_key(factor, True), hash_and_entropy, 1024, 1, 1, 64)


def create_multiplied(passphrase, owner_entropy, seed, compressed, has_lot):
    """An EC-multiplied key and the private key in it. `seed` is `seedb`."""
    factor = pass_factor(passphrase, owner_entropy, has_lot)
    key = multiply(factor, sha256d(seed))
    salt = address_hash(key, compressed) + owner_entropy
    derived = scrypt_seed(factor, salt)
    part1 = aes_encrypt(derived[32:], xor(seed[:16], derived[:16]))
    part2 = aes_encrypt(derived[32:], xor(part1[8:] + seed[16:], derived[16:32]))
    flags = (COMPRESSED if compressed else 0) | (HAS_LOT if has_lot else 0)
    text = encode_base58check(MULTIPLIED + bytes([flags]) + salt + part1[:8] + part2)
    return text, key


def decrypt(text, passphrase, net=MAINNET):
    """The private key and whether it is compressed. For an EC-multiplied key also
    everything that `create_multiplied` needs to make it again."""
    data = decode_base58check(text)
    require(len(data) == 39 and data[:2] in (PLAIN, MULTIPLIED), "Encoding")
    flags = data[2]
    compressed, has_lot = bool(flags & COMPRESSED), bool(flags & HAS_LOT)
    if data[:2] == PLAIN:
        require(flags & ~COMPRESSED == NOT_MULTIPLIED, "Flags")
        derived = scrypt_passphrase(passphrase, data[3:7])
        key = xor(aes_decrypt(derived[32:], data[7:]), derived[:32])
        source = None
    else:
        require(flags & ~(COMPRESSED | HAS_LOT) == 0, "Flags")
        owner_entropy = data[7:15]
        factor = pass_factor(passphrase, owner_entropy, has_lot)
        derived = scrypt_seed(factor, data[3:15])
        part2 = xor(aes_decrypt(derived[32:], data[23:]), derived[16:32])
        part1 = xor(aes_decrypt(derived[32:], data[15:23] + part2[:8]), derived[:16])
        seed = part1 + part2[8:]
        key = multiply(factor, sha256d(seed))
        source = (passphrase, owner_entropy, seed, compressed, has_lot)
    require(0 < int.from_bytes(key, "big") < ORDER, "Passphrase")
    require(address_hash(key, compressed, net) == data[3:7], "Passphrase")
    return key, compressed, source


# Published vectors

def read(name):
    return json.loads((vectors / name).read_text(encoding="utf-8"))


def check_key(case):
    text, passphrase = case["encrypted"], case["passphrase"]
    net = TESTNET if case.get("testnet") else MAINNET
    key, compressed, source = decrypt(text, passphrase, net)
    assert wif(key, compressed, net) == case["wif"]
    if source is None:
        assert encrypt(key, passphrase, compressed, net=net) == text
    else:
        assert create_multiplied(*source) == (text, key)


def check_invalid(text, passphrase, error):
    try:
        decrypt(text, passphrase)
    except Invalid as e:
        assert str(e) == error, (text, str(e))
    else:
        raise AssertionError(text)


bip, other = read("bip38_bip.json"), read("bip38_other.json")
for case in bip["keys"] + other["keys"]:
    check_key(case)
for case in other["invalid"]:
    check_invalid(case["text"], "", case["error"])
print("published", len(bip["keys"]), len(other["keys"]), len(other["invalid"]))


# A compressed key with lot 123456 and sequence number 7

passphrase = "Lot and compressed"
text, key = create_multiplied(
    passphrase, bytes.fromhex("a50f3c81") + (123456 * 4096 + 7).to_bytes(4, "big"),
    bytes(range(0x30, 0x48)), compressed=True, has_lot=True)
keys = [{"passphrase": passphrase, "encrypted": text, "wif": wif(key, True),
         "testnet": False}]


# Keys that do not match the hash of the address: the numbers 0 and n, and a valid
# key with one wrong bit in each byte of the hash

rejected = [
    encrypt(number.to_bytes(32, "big"), "x", True, bytes.fromhex("01020304"))
    for number in (0, ORDER)]
key = bytes(range(1, 33))
for i in range(4):
    salt = bytearray(address_hash(key, True))
    salt[i] ^= 1
    rejected.append(encrypt(key, "x", True, bytes(salt)))

for case in keys:
    check_key(case)
for text in rejected:
    check_invalid(text, "x", "Passphrase")


def lines(items):
    return "[\n" + ",\n".join("  " + json.dumps(x) for x in items) + "\n]"


source = ("A separate Python implementation of BIP-38 on hashlib.scrypt and "
          "pyca/cryptography, which also gives the published vectors")
(vectors / "bip38_recorded.json").write_text(
    f'{{\n"source": {json.dumps(source)},\n"license": "our own",\n"keys": {lines(keys)},\n'
    f'"rejected": {lines([{"passphrase": "x", "encrypted": x} for x in rejected])}\n}}\n',
    encoding="utf-8")
print("recorded", len(keys), len(rejected))
