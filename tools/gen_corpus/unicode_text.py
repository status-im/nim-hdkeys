# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes tests/vectors/core_normalization.json and core_bip39_python.json. Run
by hand, never in CI:

    python3 -I tools/gen_corpus/unicode_text.py

The values come from `unicodedata` and `hashlib`. Python must have the same
Unicode version as the library, so 3.15 is needed for Unicode 17. The phrases are
those of python-mnemonic in tests/vectors/core_bip39_trezor.json.
"""

import hashlib
import json
import pathlib
import platform
import random
import sys
import unicodedata

UNICODE = "17.0.0"
if unicodedata.unidata_version != UNICODE:
    sys.exit(f"needs Unicode {UNICODE}, not {unicodedata.unidata_version}")
VERSION = f"Python {platform.python_version()} (Unicode {UNICODE})"

vectors = pathlib.Path(__file__).parents[2] / "tests" / "vectors"


def normalize(form, text):
    return unicodedata.normalize(form, text)


def write(name, header, ascii_only=False, **lists):
    parts = [f"{json.dumps(k)}: {json.dumps(v)}" for k, v in header.items()]
    for key, items in lists.items():
        lines = ",\n".join(
            json.dumps(x, separators=(",", ":"), ensure_ascii=ascii_only) for x in items)
        parts.append(f"{json.dumps(key)}: [\n{lines}\n]")
    (vectors / name).write_text("{\n" + ",\n".join(parts) + "\n}\n", encoding="utf-8")
    print(name, {key: len(items) for key, items in lists.items()})


# Normalization of texts

texts = [
    # A letter and an accent with other characters in between
    "a\u0334\u1161\u0300",
    # Pairs of the same character that become one, in even and odd numbers
    "\U00016d67" * 40,
    "\U000113c2" * 63,
    # Hangul. A syllable takes one vowel and one final consonant that follow directly.
    "\u1100" + "\u1161" * 40 + "\u11a8",
    "\uac00\u11a8\u11a8",
    "\uac01\u11a8",
    "\u1100\u1161\u0301\u11a8",
    # Accents that have to change places
    "q\u0307\u0323",
    "\u1e9b\u0323",
    # The longest replacement, and characters that are replaced by common ones
    "\ufdfa",
    "\u212b\u2126",
    # The same, with one accent twice
    "a\u0315\u0300\u05ae\u0300\u0062",
    # Two parts of a vowel, with and without an accent in between
    "\u09c7\u0301\u09be",
    "\u0dd9\u0dcf\u0dca",
    # Characters that are not put together again
    "\u0344\u0958\U0001d15e",
    "\ufb2c\u05b0",
]


def longest_run_of_marks(text):
    longest = run = 0
    for c in normalize("NFKD", text):
        run = run + 1 if unicodedata.combining(c) else 0
        longest = max(longest, run)
    return longest


# Random texts of characters for which something happens

codepoints = [c for c in range(0x80, 0x110000) if not 0xd800 <= c < 0xe000]
marks = [c for c in codepoints if unicodedata.combining(chr(c))]
replaced = [c for c in codepoints if normalize("NFKD", chr(c)) != chr(c)]
firsts, seconds = set(), set()  # of all pairs that are the same as one character
for c in codepoints:
    parts = unicodedata.decomposition(chr(c)).split()
    if len(parts) == 2 and not parts[0].startswith("<"):
        firsts.add(int(parts[0], 16))
        seconds.add(int(parts[1], 16))
firsts, seconds = sorted(firsts), sorted(seconds)
seconds_no_mark = [c for c in seconds if not unicodedata.combining(chr(c))]
hangul = [
    *range(0x1100, 0x1113), *range(0x1161, 0x1176), *range(0x11a8, 0x11c3),
    *range(0xac00, 0xac00 + 10 * 28)]
vowel_signs = [0x16d67, 0x16d63, 0x16d68, 0x113c2, 0x113b8, 0x113c9]
others = [0x34f, 0x61, 0x41, 0x20, 0x3000]
pools = [marks, replaced, firsts, seconds, seconds_no_mark, hangul, vowel_signs, others]
no_marks = [seconds_no_mark, hangul, vowel_signs]

# Any other order of these calls gives other texts
rng = random.Random(39)


def random_text(pools, n):
    return "".join(chr(rng.choice(rng.choice(pools))) for _ in range(n))


while len(texts) < 200:
    text = random_text(pools, rng.randrange(1, 24))
    if rng.random() < 0.3:
        text += random_text(no_marks, 40)
    if longest_run_of_marks(text) <= 30:  # the library does not take more
        texts.append(text)


# Normalization of every code point

def digest(form, first, last):
    h = hashlib.sha256()
    for c in range(first, last + 1):
        if not 0xd800 <= c < 0xe000:
            h.update(normalize(form, chr(c)).encode() + b"\n")
    return h.hexdigest()


write("core_normalization.json", {
    "source": f"unicodedata of {VERSION}",
    "license": "Unicode-3.0 for the character data",
    "fields": "cases: text, NFC, NFKD, in UTF-8; ranges: first and last code point, and "
              "the SHA-256 of all their NFC and NFKD forms, each followed by a newline",
}, cases=[
    [t.encode().hex() for t in (text, normalize("NFC", text), normalize("NFKD", text))]
    for text in texts
], ranges=[
    [first, last, digest("NFC", first, last), digest("NFKD", first, last)]
    for first, last in [
        (0, 0x2fff), (0x3000, 0xffff), (0x10000, 0x1ffff), (0x20000, 0x10ffff)]
])


# BIP-39 seeds

def seed(phrase, passphrase):
    return hashlib.pbkdf2_hmac(
        "sha512", normalize("NFKD", phrase).encode(),
        b"mnemonic" + normalize("NFKD", passphrase).encode(), 2048).hex()


# Lists of [entropy, phrase, seed, xprv] for each language
trezor = json.loads((vectors / "core_bip39_trezor.json").read_text(encoding="utf-8"))
languages = [
    "english", "japanese", "korean", "spanish", "chinese_simplified",
    "chinese_traditional", "french", "italian", "czech", "portuguese"]
for language in languages:
    for _, phrase, expected, _ in trezor[language]:
        assert seed(phrase, trezor["passphrase"]) == expected


abandon = "abandon " * 11
acute = "\u0301"
spanish = trezor["spanish"][5][1]
french = trezor["french"][7][1]
korean = trezor["korean"][9][1]
japanese = trezor["japanese"][6][1]

cases = [
    # Phrases that are not valid, or not written in the usual way
    (abandon + "about", "TREZOR"),
    (abandon + "abandon", ""),
    (abandon + "about\n", ""),
    (" " + abandon + "about", ""),
    (abandon.replace(" ", "  ") + "about", ""),
    ((abandon + "about").upper(), ""),
    ("", ""),
    ("not a phrase at all", "x" * 300),
    # Other forms of accents and letters, in both arguments
    (normalize("NFC", spanish), "contrase\u00f1a"),
    (spanish, "contrasen\u0303a"),
    (normalize("NFC", french), "\u212b\ufb01\u2460\uff21"),
    (normalize("NFC", korean), "\ube44\ubc00\ubc88\ud638"),
    (japanese, "\uff8a\uff9f\uff7d\uff9c\uff70\uff84\uff9e"),
    # The most accents that the library takes, and a joiner that must stay
    (abandon + "about", "a" + acute * 30),
    (abandon + "about", "a" + acute * 30 + "b"),
    (abandon + "about", "\u034f" + acute + "\u034f"),
    # Characters that are replaced, also by spaces
    ("\u00e4\u0323 \ud55c \ufdfa", " \u3000\u00a0\t"),
]

# Phrases of 24 words in the languages where the forms can differ
forms = []
for language in ("japanese", "korean", "spanish", "french"):
    for entropy, phrase, _, _ in trezor[language]:
        composed = normalize("NFC", phrase)
        if len(entropy) == 64 and composed != normalize("NFKD", phrase):
            forms.append([
                language, entropy, composed, normalize("NFD", phrase),
                normalize("NFKC", phrase)])

write("core_bip39_python.json", {
    "source": f"hashlib and unicodedata of {VERSION}: PBKDF2-HMAC-SHA512("
              'NFKD(phrase), "mnemonic" + NFKD(passphrase), 2048)',
    "license": "our own",
    "fields": "cases: phrase, passphrase, seed; most of these phrases are not valid. "
              "forms: list, entropy, phrase of python-mnemonic in NFC, NFD and NFKC",
}, ascii_only=True, cases=[
    [phrase, passphrase, seed(phrase, passphrase)] for phrase, passphrase in cases
], forms=forms)
