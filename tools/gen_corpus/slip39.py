# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes tests/vectors/slip39_*.json. Run by hand, never in CI:

    python3 -I tools/gen_corpus/slip39.py <checkout>

<checkout> is the source of https://github.com/trezor/python-shamir-mnemonic
at commit 4c63da0. All values come from that package or its vectors.
"""

import dataclasses
import hashlib
import json
import pathlib
import sys

checkout = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(checkout))

from shamir_mnemonic import cipher, rs1024, shamir, wordlist  # noqa: E402
from shamir_mnemonic.share import Share  # noqa: E402
from shamir_mnemonic.utils import MnemonicError  # noqa: E402

outdir = pathlib.Path(__file__).parents[2] / "tests" / "vectors"


def stream(name, n):
    return hashlib.shake_256(b"hdkeys slip39 " + name.encode()).digest(n)


class Source:
    """Stands in for RANDOM_BYTES and keeps what was handed out."""

    def __init__(self, data):
        self.data, self.used = data, 0

    def __call__(self, n):
        assert self.used + n <= len(self.data)
        self.used += n
        return self.data[self.used - n:self.used]


def write(name, items):
    lines = ",\n".join(
        json.dumps(x, separators=(",", ":"), ensure_ascii=False) for x in items)
    (outdir / name).write_text("[\n" + lines + "\n]\n", encoding="utf-8")
    print(name, len(items))


# The official vectors

raw = (checkout / "vectors.json").read_bytes()
assert hashlib.sha256(raw).hexdigest() == (
    "13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4")
write("slip39_vectors.json", json.loads(raw))


# Complete splits together with the random bytes they used, in order

def split(name, secret, passphrase, exponent, threshold, groups, prefix=b""):
    source = Source(prefix + stream(name, 20000))
    shamir.RANDOM_BYTES = source
    shares = shamir.generate_mnemonics(
        threshold, groups, secret, passphrase.encode(), True, exponent)
    identifier = Share.from_mnemonic(shares[0][0]).identifier
    ems = shamir.EncryptedMasterSecret.from_master_secret(
        secret, passphrase.encode(), identifier, True, exponent)
    return {
        "name": name,
        "secret": secret.hex(),
        "passphrase": passphrase,
        "exponent": exponent,
        "identifier": identifier,
        "groupThreshold": threshold,
        "groups": groups,
        "random": source.data[:source.used].hex(),
        # The encrypted secret as the only share of a 1-of-1 backup
        "encrypted": Share(
            identifier, True, exponent, 0, 1, 1, 0, 1, ems.ciphertext).mnemonic(),
        "shares": shares,
    }


def secret(n):
    return stream("secret", n)


write("slip39_splits.json", [
    split("single share", secret(16), "", 0, 1, [(1, 1)]),
    split("2 of 3", secret(16), "TREZOR", 0, 1, [(2, 3)]),
    split("3 of 5", secret(32), "TREZOR", 1, 1, [(3, 5)]),
    split("groups, threshold 1", secret(16), "a", 0, 1, [(2, 2), (3, 4), (1, 1)]),
    split("groups, threshold 2", secret(32), "TREZOR", 0, 2, [(1, 1), (1, 1), (3, 5), (2, 6)]),
    split("groups, threshold 4", secret(18), " ~", 0, 4, [(4, 5), (1, 1), (5, 5), (2, 3), (3, 3)]),
    split("limits", secret(16), "", 0, 16, [(1, 1)] * 15 + [(16, 16)]),
    split("padding of 8 bits", secret(24), "x" * 63, 0, 1, [(3, 3)]),
    split("largest secret", secret(64), "y" * 64, 0, 1, [(2, 2)]),
    split("zero secret", bytes(16), "", 0, 1, [(2, 2)]),
    split("leading zeros", bytes(8) + secret(24), "z", 0, 3, [(3, 3), (1, 1), (4, 4)],
          # Identifier 0x7fff, then a group share and a member share of zeros
          b"\xff\xff" + bytes(32) + stream("middle", 60) + bytes(32)),
    split("identifier zero", secret(20), "", 2, 1, [(3, 4)], b"\x80\x00"),
])


# Sets of shares that can be combined, or not. The error is the name of the
# value of Slip39Error. `message` checks that the reference refuses the set for
# the same reason, or is None if only this library refuses it.

sets = []


def mnemonics(shares):
    return [s if isinstance(s, str) else s.mnemonic() for s in shares]


def accepted(name, shares, passphrase, expected=None):
    shares = mnemonics(shares)
    result = shamir.combine_mnemonics(shares, passphrase.encode())
    assert expected is None or result == expected
    sets.append({"name": name, "shares": shares, "passphrase": passphrase,
                 "secret": result.hex()})


def rejected(name, shares, error, message):
    shares = mnemonics(shares)
    try:
        shamir.combine_mnemonics(shares)
        assert message is None, name
    except MnemonicError as e:
        assert message is not None and message in str(e), (name, str(e))
    sets.append({"name": name, "shares": shares, "error": error})


def shares_of(name, threshold, groups, n=16, extendable=True, identifier=None):
    shamir.RANDOM_BYTES = Source(stream(name, 20000))
    if identifier is None:
        identifier = int.from_bytes(stream(name + " id", 2), "big") >> 1
    ems = shamir.EncryptedMasterSecret.from_master_secret(
        secret(n), b"", identifier, extendable, 0)
    return shamir.split_ems(threshold, groups, ems)


change = dataclasses.replace


def with_words(share, edit):
    """The mnemonic with changed word indices and a new checksum."""
    indices = wordlist.mnemonic_to_indices(share.mnemonic())[:-3]
    edit(indices)
    text = b"shamir_extendable" if share.extendable else b"shamir"
    return wordlist.mnemonic_from_indices(
        indices + rs1024.create_checksum(indices, text))


# Backups made before the extendable flag. The identifier is part of the salt.
for identifier in (0, 5, 0x7fff):
    old = shares_of(f"old {identifier}", 2, [(1, 1), (3, 4)], 16, False, identifier)
    accepted(f"not extendable, identifier {identifier}",
             [old[1][3], old[0][0], old[1][0], old[1][2]], "", secret(16))

# A group with threshold 1 and several members can be read, but not made
[[one]] = shares_of("one of many", 1, [(1, 1)])
many = [change(one, index=i) for i in range(4)]
accepted("member threshold 1, third member", [many[2]], "", secret(16))
rejected("member threshold 1, two members", many[:2], "TooManyMembers",
         "Wrong number of mnemonics")

# Passphrases that should not be used, but that a backup may have
for passphrase in ("pässwörd", "\x00\n\x7f", "🔑" * 20):
    accepted("unusual passphrase", [one], passphrase)

# The largest exponent that is allowed by default. The reference has no limit, so
# it would only take long for the others.
accepted("iteration exponent 8", [change(one, iteration_exponent=8)], "")
for exponent in (9, 15):
    sets.append({"name": f"iteration exponent {exponent}", "error": "IterationExponent",
                 "shares": mnemonics([change(one, iteration_exponent=exponent)])})

# Sizes
for n in range(16, 66, 2):
    [[a]] = shares_of(f"size {n}", 1, [(1, 1)], n)
    if n in (22, 34, 64):
        accepted(f"{n} bytes", [a], "", secret(n))
    bits = -8 * n % 10
    for bit in range(bits):
        if n in (16, 24, 32):
            def edit(indices):
                indices[4] |= 1 << (9 - bit)
            rejected(f"{n} bytes, padding bit {bit}", [with_words(a, edit)],
                     "Padding", "Invalid mnemonic padding")
[[a]] = shares_of("66 bytes", 1, [(1, 1)], 66)
rejected("66 bytes", [a], "WordCount", None)
rejected("14 bytes", [change(one, value=one.value[2:])], "WordCount",
         "Invalid mnemonic length")
for n in (17, 21, 23, 27, 31, 63):
    # Lengths with more than 8 bits of padding if read as the next lower even one
    rejected(f"{n} bytes with a leading zero",
             [change(one, value=bytes(1) + stream("odd", n - 1))],
             "WordCount", "Invalid mnemonic length")

# Shares of different backups
[pair] = shares_of("pair", 1, [(2, 2)])
for name, other in [
    ("identifier", change(pair[1], identifier=pair[1].identifier ^ 1)),
    ("extendable flag", change(pair[1], extendable=False)),
    ("iteration exponent", change(pair[1], iteration_exponent=1)),
    ("group count", change(pair[1], group_count=2)),
]:
    message = "parameters don't match"
    rejected("different " + name, [pair[0], other], "DifferentBackups", message)
    rejected("different " + name + ", other order", [other, pair[0]],
             "DifferentBackups", message)
rejected("different length", [pair[0], change(pair[1], value=pair[1].value + bytes(2))],
         "DifferentBackups", "must have the same length")
rejected("different length, other order",
         [change(pair[1], value=pair[1].value + bytes(2)), pair[0]],
         "DifferentBackups", "must have the same length")

# Groups
groups = shares_of("groups", 2, [(1, 1), (1, 1), (2, 3), (3, 4)])
(a,), (b,), c, d = groups
accepted("two groups", [b, a], "", secret(16))
rejected("different length between groups",
         [a, change(b, value=b.value + bytes(2))], "DifferentBackups",
         "must have the same length")
rejected("different group threshold", [a, change(b, group_threshold=1)],
         "DifferentBackups", "same group threshold")
rejected("different group threshold, other order", [change(b, group_threshold=1), a],
         "DifferentBackups", "same group threshold")
rejected("one group of two", [a], "TooFewGroups", "Insufficient number of mnemonic groups")
rejected("one group of two, complete", c[:2], "TooFewGroups",
         "Insufficient number of mnemonic groups")
rejected("three groups instead of two", [a, b, *c[:2]], "TooManyGroups",
         "Wrong number of mnemonic groups")
rejected("two complete groups and part of a third", [a, b, d[0]], "TooManyGroups",
         "Wrong number of mnemonic groups")
rejected("two members of three", [a, *d[:2]], "TooFewMembers", "Wrong number of mnemonics")
rejected("three members instead of two", [a, *c], "TooManyMembers",
         "Wrong number of mnemonics")
rejected("wrong group share", [a, change(b, value=stream("other", 16))], "Digest",
         "Invalid digest")
rejected("wrong group index", [a, change(b, group_index=5)], "Digest", "Invalid digest")
rejected("group threshold above the number of groups", [a, change(b, group_count=1)],
         "GroupThreshold", "Group threshold cannot be greater")

# Members
rejected("wrong member share", [c[0], change(c[1], value=stream("other", 16)), a],
         "Digest", "Invalid digest")
rejected("wrong member index", [c[0], change(c[1], index=9), a], "Digest", "Invalid digest")
for threshold in (1, 3):
    other = change(pair[1], member_threshold=threshold)
    for name, shares in [("", [pair[0], other]), (", other order", [other, pair[0]])]:
        rejected(f"member thresholds 2 and {threshold}{name}", shares,
                 "DifferentMemberThresholds", "member_threshold parameters don't match")
accepted("repeated shares", [pair[1], pair[0], pair[1], pair[1]], "", secret(16))
rejected("repeated share, one missing", [pair[1], pair[1]], "TooFewMembers",
         "Wrong number of mnemonics")
# The reference has no error of its own for the next two
rejected("same member, two values", [pair[0], change(pair[1], index=0)],
         "DuplicateMember", "Share indices must be unique")
rejected("same member, two values, threshold 1",
         [one, change(one, value=stream("other", 16))],
         "DuplicateMember", "Wrong number of mnemonics")

write("slip39_sets.json", sets)
