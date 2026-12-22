# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes tests/vectors/crosscheck_*.json. Run by hand, never in CI:

    python3 -m venv <folder>
    <folder>/bin/pip install bip_utils==2.14.1 mnemonic==0.21 shamir-mnemonic==0.3.0
    <folder>/bin/python -I tools/gen_corpus/crosscheck.py

For BIP-39 and SLIP-39, a case is only written if two implementations agree on it.
Otherwise the script stops. The addresses come from bip_utils alone.
"""

import dataclasses
import hashlib
import importlib.metadata
import json
import pathlib
import unicodedata
from unittest import mock

import bip_utils
import mnemonic
from shamir_mnemonic import rs1024, shamir, wordlist
from shamir_mnemonic.share import Share

outdir = pathlib.Path(__file__).parents[2] / "tests" / "vectors"

for package, version in [
        ("bip_utils", "2.14.1"), ("mnemonic", "0.21"), ("shamir-mnemonic", "0.3.0")]:
    assert importlib.metadata.version(package) == version, package


class Random:
    """Repeatable random data that does not depend on the version of Python"""

    def __init__(self, name):
        self.name, self.count = b"hdkeys crosscheck " + name.encode(), 0

    def bytes(self, n):
        self.count += 1
        return hashlib.shake_256(self.name + b" %d" % self.count).digest(n)

    def below(self, n):
        return int.from_bytes(self.bytes(16), "big") % n

    def choice(self, items):
        return items[self.below(len(items))]

    def sample(self, items, n):
        items = list(items)
        return [items.pop(self.below(len(items))) for _ in range(n)]


def error_of(function, *arguments):
    """Message of the error, or an empty text"""
    try:
        function(*arguments)
        return ""
    except Exception as e:
        return str(e)


def write(name, header, parts):
    """`parts` has names with lists. Each item of a list gets one line."""
    def dump(x):
        return json.dumps(x, separators=(",", ":"), ensure_ascii=False)
    fields = [f"{dump(k)}: {dump(v)}" for k, v in header.items()]
    fields += [f"{dump(k)}: [\n" + ",\n".join(map(dump, v)) + "\n]"
               for k, v in parts.items()]
    text = "{\n" + ",\n".join(fields) + "\n}\n"
    (outdir / name).write_text(text, encoding="utf-8")
    print(name, len(text.encode()), {k: len(v) for k, v in parts.items()})


RUN = "run by tools/gen_corpus/crosscheck.py"


# BIP-39

# Japanese is missing in bip_utils
LANGUAGES = [
    "english", "korean", "spanish", "chinese_simplified", "chinese_traditional",
    "french", "italian", "czech", "portuguese"]

# Blocks without unassigned characters, so that no version of Unicode changes the
# result. Most of them have characters with a decomposition.
BLOCKS = [
    (0x20, 0x7e), (0xa0, 0x24f), (0x300, 0x33f), (0x400, 0x45f), (0x621, 0x652),
    (0x1e00, 0x1e9b), (0x1f00, 0x1f15), (0x3041, 0x3096), (0x30a1, 0x30fa),
    (0xac00, 0xd7a3), (0xf900, 0xfa2d), (0xff01, 0xffbe), (0x1d400, 0x1d454),
    (0x1f300, 0x1f5ff)]


def text(random):
    """Up to 18 characters of three blocks"""
    blocks = [random.choice(BLOCKS) for _ in range(3)]
    return "".join(
        chr(a + random.below(b - a + 1))
        for _ in range(1 + random.below(6)) for a, b in blocks)


def bip39():
    random = Random("bip39")
    cases, invalid = {}, []
    for language in LANGUAGES:
        first = mnemonic.Mnemonic(language)
        second = getattr(bip_utils.Bip39Languages, language.upper())
        cases[language] = []
        for size in (16, 20, 24, 28, 32):
            for i in range(3):
                entropy = random.bytes(size)
                phrase = first.to_mnemonic(entropy)
                assert phrase == bip_utils.Bip39MnemonicEncoder(second).Encode(entropy).ToStr()
                assert first.to_entropy(phrase) == entropy
                assert bip_utils.Bip39MnemonicDecoder(second).Decode(phrase) == entropy
                passphrase = "" if size == 16 and i == 0 else text(random)
                seed = first.to_seed(phrase, passphrase)
                assert seed == bip_utils.Bip39SeedGenerator(phrase, second).Generate(passphrase)
                cases[language].append([entropy.hex(), phrase, passphrase, seed.hex()])

        # Phrases that both refuse for the same reason
        def refused(words, error, message, other):
            phrase = " ".join(words)
            assert message in error_of(first.to_entropy, phrase)
            assert other in error_of(bip_utils.Bip39MnemonicDecoder(second).Decode, phrase)
            assert not first.check(phrase)
            invalid.append([language, phrase, error])

        words = random.choice(cases[language])[1].split(" ")
        i, wrong = 0, words
        while first.check(" ".join(wrong)):
            i = random.below(len(words))
            wrong = words[:i] + [random.choice(first.wordlist)] + words[i + 1:]
        refused(wrong, "Checksum", "Failed checksum", "Invalid checksum")
        refused(words[:i] + words[i + 1:],
                "WordCount", "Number of words", "words count is not valid")
        foreign = mnemonic.Mnemonic("english" if language != "english" else "czech").wordlist
        word = random.choice(foreign)
        while word in first.wordlist:
            word = random.choice(foreign)
        refused(words[:i] + [word] + words[i + 1:],
                "UnknownWord", "is not in list", "Unable to find word")
    write("crosscheck_bip39.json", {
        "source": f"bip_utils 2.14.1 and mnemonic 0.21 (python-mnemonic), {RUN}. "
                  "They agree on all values.",
        "license": "our own",
        "fields": "entropy, phrase, passphrase, seed; for `invalid`: language, phrase, error",
    }, {**cases, "invalid": invalid})


# SLIP-39

class Source:
    """Stands in for the random source of a package and keeps what was handed out"""

    def __init__(self, data):
        self.data, self.used = data, 0

    def __call__(self, n):
        self.used += n
        assert self.used <= len(self.data)
        return self.data[self.used - n:self.used]

    def bits(self, n):
        # As in shamir-mnemonic
        return int.from_bytes(self((n + 7) // 8), "big") & ((1 << n) - 1)


def split_first(data, secret, passphrase, threshold, groups, extendable, exponent):
    source = Source(data)
    with mock.patch.object(shamir, "RANDOM_BYTES", source):
        shares = shamir.generate_mnemonics(
            threshold, groups, secret, passphrase.encode(), extendable, exponent)
    return shares, source.data[:source.used]


def split_second(data, secret, passphrase, threshold, groups, extendable, exponent):
    source = Source(data)
    generator = bip_utils.Slip39MnemonicGenerator(threshold, groups, extendable, exponent)
    with mock.patch("os.urandom", source), mock.patch("secrets.randbits", source.bits):
        shares = generator.FromMasterSecret(secret, passphrase)
    return [[m.ToStr() for m in g] for g in shares], source.data[:source.used]


def combine_first(shares, passphrase):
    return shamir.combine_mnemonics(shares, passphrase.encode())


def combine_second(shares, passphrase):
    return bip_utils.Slip39SeedGenerator(shares).Generate(passphrase)


# Messages of both packages for each value of Slip39Error
REASONS = {
    "Checksum": ("Invalid mnemonic checksum", "Invalid checksum"),
    "Padding": ("Invalid mnemonic padding", "Invalid share value padding"),
    "GroupThreshold": ("Group threshold cannot be greater", "is greater than group count"),
    "DifferentBackups": ("All mnemonics must begin with the same", "Shares shall have the same"),
    "DifferentMemberThresholds": (
        "member_threshold parameters don't match", "shall have the same member threshold"),
    "DuplicateMember": ("Share indices must be unique", "shall have different member indexes"),
    "TooFewGroups": ("Insufficient number of mnemonic groups", "Wrong number of groups"),
    "TooManyGroups": ("Wrong number of mnemonic groups", "Wrong number of groups"),
    "TooFewMembers": ("Wrong number of mnemonics", "Wrong number of shares for group"),
    "TooManyMembers": ("Wrong number of mnemonics", "Wrong number of shares for group"),
    "Digest": ("Invalid digest of the shared secret", "Invalid digest of the shared secret"),
}


def slip39():
    random = Random("slip39")

    def ascii():
        return "".join(chr(32 + random.below(95)) for _ in range(random.choice([0, 7, 20, 70])))

    def scheme(groups):
        sizes = []
        for _ in range(groups):
            count = 1 + random.below(5)
            sizes.append((2 + random.below(count - 1) if count > 1 else 1, count))
        return 1 + random.below(groups), sizes

    def subset(threshold, groups, shares):
        """As many shares as needed, in any order"""
        used = [s for g in random.sample(range(len(groups)), threshold)
                for s in random.sample(shares[g], groups[g][0])]
        return random.sample(used, len(used))

    # Both make the same shares from the same random bytes
    splits = []
    for size, groups in [(16, 1), (32, 1), (16, 2), (32, 3), (20, 4), (26, 2),
                         (64, 1), (16, 5), (32, 2), (48, 1)]:
        secret, passphrase, exponent = random.bytes(size), ascii(), len(splits) % 2
        arguments = (secret, passphrase, *scheme(groups), True, exponent)
        data = random.bytes(6000)
        shares, used = split_first(data, *arguments)
        assert (shares, used) == split_second(data, *arguments)
        some = subset(arguments[2], arguments[3], shares)
        assert combine_first(some, passphrase) == combine_second(some, passphrase) == secret
        splits.append({
            "secret": secret.hex(), "passphrase": passphrase, "exponent": exponent,
            "groupThreshold": arguments[2], "groups": arguments[3],
            "random": used.hex(), "shares": shares, "subset": some})

    # Shares of one package, combined by both. Half of them do not have the
    # extendable flag. This library can only read such shares.
    sets = []
    for i in range(12):
        secret, passphrase, exponent = random.bytes(random.choice([16, 18, 24, 32])), ascii(), i % 3
        threshold, groups = scheme(1 + random.below(3))
        maker = [split_first, split_second][i % 2]
        shares, _ = maker(
            random.bytes(6000), secret, passphrase, threshold, groups, i % 4 > 1, exponent)
        some = subset(threshold, groups, shares)
        # With a wrong passphrase, both find the same other secret
        other = passphrase + "x" if i % 6 > 3 else passphrase
        result = combine_first(some, other)
        assert result == combine_second(some, other)
        assert (result == secret) == (other == passphrase)
        sets.append({"by": ["shamir-mnemonic", "bip_utils"][i % 2], "shares": some,
                     "passphrase": other, "secret": result.hex()})

    # Sets that both refuse for the same reason
    invalid = []

    def refused(error, shares):
        shares = [s if isinstance(s, str) else s.mnemonic() for s in shares]
        for combine, message in zip((combine_first, combine_second), REASONS[error]):
            assert message in error_of(combine, shares, ""), error
        invalid.append({"error": error, "shares": shares})

    def with_words(share, edit):
        """The phrase with changed word indices and a new checksum"""
        indices = wordlist.mnemonic_to_indices(share.mnemonic())[:-3]
        edit(indices)
        name = b"shamir_extendable" if share.extendable else b"shamir"
        return wordlist.mnemonic_from_indices(indices + rs1024.create_checksum(indices, name))

    change = dataclasses.replace
    for extendable in (True, False):
        # 2 of 3 groups: 2 of 3 members, 3 of 4 members, a single share
        shares, _ = split_first(
            random.bytes(6000), random.bytes(16), "", 2, [(2, 3), (3, 4), (1, 1)], extendable, 0)
        a, b, [c] = [[Share.from_mnemonic(s) for s in g] for g in shares]

        words = b[0].mnemonic().split(" ")
        i = random.below(len(words))
        words[i] = random.choice([w for w in wordlist.WORDLIST if w != words[i]])
        refused("Checksum", [*b[1:3], " ".join(words), c])

        def set_padding(indices):
            indices[4] |= 1 << 8
        refused("Padding", [a[0], with_words(a[1], set_padding), c])
        refused("GroupThreshold", [*a[:2], change(c, group_threshold=5, group_count=4)])
        other = c.identifier ^ (1 << random.below(15))
        refused("DifferentBackups", [*a[:2], change(c, identifier=other)])
        refused("DifferentBackups", [*a[:2], change(c, iteration_exponent=1)])
        refused("DifferentBackups", [*a[:2], change(c, group_count=16)])
        refused("DifferentMemberThresholds", [a[0], change(a[2], member_threshold=3), c])
        refused("DuplicateMember", [a[0], change(a[1], index=0), c])
        refused("TooFewGroups", a[:2])
        refused("TooManyGroups", [*a[1:3], *b[:3], c])
        refused("TooFewMembers", [*b[2:4], c])
        refused("TooManyMembers", [*a, c])
        refused("Digest", [a[0], change(a[1], value=random.bytes(16)), c])
        refused("Digest", [a[0], change(a[1], index=9), c])
        refused("Digest", [*a[:2], change(c, value=random.bytes(16))])
        refused("Digest", [*a[:2], change(c, group_index=3 + random.below(13))])

    write("crosscheck_slip39.json", {
        "source": f"bip_utils 2.14.1 and shamir-mnemonic 0.3.0, {RUN}. They agree on all values.",
        "license": "our own",
        "fields": "splits: `random` is all that the random source gives, `subset` leads to the "
                  "secret; sets: `by` made the shares, both combine them to `secret`; "
                  "invalid: `error` follows from the messages of both",
    }, {"splits": splits, "sets": sets, "invalid": invalid})


# Addresses

COINS = [
    # The coin here, its kind of address, and the coin in bip_utils
    ("bitcoin", "P2pkh", "44 BITCOIN"),
    ("bitcoin", "P2shP2wpkh", "49 BITCOIN"),
    ("bitcoin", "P2wpkh", "84 BITCOIN"),
    ("bitcoin", "P2tr", "86 BITCOIN"),
    ("bitcoinTestnet", "P2pkh", "44 BITCOIN_TESTNET"),
    ("bitcoinTestnet", "P2shP2wpkh", "49 BITCOIN_TESTNET"),
    ("bitcoinTestnet", "P2wpkh", "84 BITCOIN_TESTNET"),
    ("bitcoinTestnet", "P2tr", "86 BITCOIN_TESTNET"),
    ("bitcoinRegtest", "P2pkh", "44 BITCOIN_REGTEST"),
    ("bitcoinRegtest", "P2shP2wpkh", "49 BITCOIN_REGTEST"),
    ("bitcoinRegtest", "P2wpkh", "84 BITCOIN_REGTEST"),
    ("bitcoinRegtest", "P2tr", "86 BITCOIN_REGTEST"),
    ("litecoin", "P2pkh", "44 LITECOIN"),
    ("litecoin", "P2shP2wpkh", "49 LITECOIN"),
    ("litecoin", "P2wpkh", "84 LITECOIN"),
    ("litecoinTestnet", "P2pkh", "44 LITECOIN_TESTNET"),
    ("litecoinTestnet", "P2shP2wpkh", "49 LITECOIN_TESTNET"),
    ("litecoinTestnet", "P2wpkh", "84 LITECOIN_TESTNET"),
    ("dogecoin", "P2pkh", "44 DOGECOIN"),
    ("dash", "P2pkh", "44 DASH"),
    ("zcash", "P2pkh", "44 ZCASH"),
    ("bitcoinCash", "P2pkh", "44 BITCOIN_CASH"),
    ("bitcoinCash", "CashAddr", "44 BITCOIN_CASH"),
    ("ethereum", "Ethereum", "44 ETHEREUM"),
    ("ethereumClassic", "Ethereum", "44 ETHEREUM_CLASSIC"),
    ("theta", "Ethereum", "44 THETA"),
    ("vechain", "Ethereum", "44 VECHAIN"),
    ("celo", "Ethereum", "44 CELO"),
    ("tron", "Tron", "44 TRON"),
    ("xrp", "Xrp", "44 RIPPLE"),
    ("injective", "Injective", "44 INJECTIVE"),
    ("cosmosHub", "Cosmos", "44 COSMOS"),
    ("akash", "Cosmos", "44 AKASH_NETWORK"),
    ("axelar", "Cosmos", "44 AXELAR"),
    ("celestia", "Cosmos", "44 CELESTIA"),
    ("dydx", "Cosmos", "44 DYDX"),
    ("fetchAi", "Cosmos", "44 FETCH_AI"),
    ("neutron", "Cosmos", "44 NEUTRON"),
    ("osmosis", "Cosmos", "44 OSMOSIS"),
    ("terra", "Cosmos", "44 TERRA"),
    ("cryptoOrg", "Cosmos", "44 CRONOS_POS"),
    ("kava", "Cosmos", "44 KAVA"),
    ("band", "Cosmos", "44 BAND_PROTOCOL"),
    ("secret", "Cosmos", "44 SECRET_NETWORK_NEW"),
    ("thorchain", "Cosmos", "44 THORCHAIN"),
]


def addresses():
    random = Random("addresses")
    seed = random.bytes(64)
    items = []
    for coin, kind, other in COINS:
        purpose, name = other.split(" ")
        wallet = getattr(bip_utils, f"Bip{purpose}")
        number = getattr(bip_utils, f"Bip{purpose}Coins")[name]
        conf = getattr(bip_utils, f"Bip{purpose}ConfGetter").GetConfig(number)
        if name == "BITCOIN_CASH":
            conf.UseLegacyAddress(kind == "P2pkh")
        found = []
        for account, change, index in [
                (0, 0, 0), (0, 1, 1), (2**31 - 1, 1, 2**31 - 1),
                (random.below(100), random.below(2), random.below(1000)),
                (random.below(2**31), random.below(2), random.below(2**31))]:
            key = (wallet.FromSeed(seed, number).Purpose().Coin().Account(account)
                   .Change(bip_utils.Bip44Changes(change)).AddressIndex(index))
            address = key.PublicKey().ToAddress()
            assert unicodedata.is_normalized("NFKD", address) and address.isascii()
            found.append([
                f"m/{purpose}'/{conf.CoinIndex()}'/{account}'/{change}/{index}", address])
        items.append([coin, kind, found])
    write("crosscheck_addresses.json", {
        "source": f"bip_utils 2.14.1, {RUN}. No other implementation was involved.",
        "license": "our own",
        "fields": "coin, kind of address, paths with their addresses",
        "seed": seed.hex(),
    }, {"coins": items})


bip39()
slip39()
addresses()
