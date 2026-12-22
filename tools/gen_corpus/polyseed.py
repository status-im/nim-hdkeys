# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

"""Writes tests/vectors/polyseed_reference.json. Run by hand, never in CI:

    python3 -I tools/gen_corpus/polyseed.py <checkout> <build folder>

<checkout> is the source of https://github.com/tevador/polyseed at commit
77fb6ba. The library is compiled with `cc` and gets PBKDF2 and Unicode
normalization from Python. Its own tests use stand-ins for both. All phrases,
keys and status codes in the output come from the library.
"""

import ctypes
import hashlib
import json
import pathlib
import subprocess
import sys
import unicodedata

checkout, build = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
output = pathlib.Path(__file__).parents[2] / "tests/vectors/polyseed_reference.json"

MONERO, AEON = 0, 1
STATUS = ["Ok", "WordCount", "UnknownWord", "Checksum", "UnsupportedFeatures"]
MULTIPLE_LANGUAGES = 7
EPOCH, STEP = 1635768000, 2629746  # src/birthday.h
STR_SIZE = 576

library = build / "libpolyseed_test.so"
subprocess.run(
    ["cc", "-shared", "-fPIC", "-O2", "-DPOLYSEED_SHARED", "-I", checkout / "include",
     "-o", library, *sorted((checkout / "src").glob("*.c"))], check=True)
lib = ctypes.CDLL(str(library.resolve()))


# Dependencies of the library

random_bytes = b""
now = 0


def randbytes(result, n):
    assert n == len(random_bytes)
    ctypes.memmove(result, random_bytes, n)


def pbkdf2(pw, pwlen, salt, saltlen, iterations, key, keylen):
    ctypes.memmove(key, hashlib.pbkdf2_hmac(
        "sha256", ctypes.string_at(pw, pwlen), ctypes.string_at(salt, saltlen),
        iterations, keylen), keylen)


def memzero(ptr, n):
    ctypes.memset(ptr, 0, n)


def normalize(form):
    def convert(text, norm):
        res = unicodedata.normalize(form, text.decode()).encode()
        assert len(res) < STR_SIZE
        ctypes.memmove(norm, res + b"\0", len(res) + 1)
        return len(res)
    return convert


ptr, size, u64 = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64
Transform = ctypes.CFUNCTYPE(size, ctypes.c_char_p, ptr)


class Dependency(ctypes.Structure):
    _fields_ = [
        ("randbytes", ctypes.CFUNCTYPE(None, ptr, size)),
        ("pbkdf2_sha256", ctypes.CFUNCTYPE(None, ptr, size, ptr, size, u64, ptr, size)),
        ("memzero", ctypes.CFUNCTYPE(None, ptr, size)),
        ("u8_nfc", Transform),
        ("u8_nfkd", Transform),
        ("time", ctypes.CFUNCTYPE(u64)),
        ("alloc", ptr),
        ("free", ptr),
    ]


types = dict(Dependency._fields_)
dependency = Dependency(
    types["randbytes"](randbytes), types["pbkdf2_sha256"](pbkdf2),
    types["memzero"](memzero), Transform(normalize("NFC")),
    Transform(normalize("NFKD")), types["time"](lambda: now), None, None)

lib.polyseed_get_lang.restype = ptr
lib.polyseed_get_lang_name_en.restype = ctypes.c_char_p
lib.polyseed_get_lang_name_en.argtypes = [ptr]
lib.polyseed_get_birthday.restype = u64
lib.polyseed_get_birthday.argtypes = [ptr]
lib.polyseed_encode.restype = size
lib.polyseed_encode.argtypes = [ptr, ptr, ctypes.c_int, ctypes.c_char_p]
lib.polyseed_decode.argtypes = [ctypes.c_char_p, ctypes.c_int, ptr, ptr]
lib.polyseed_decode_explicit.argtypes = [ctypes.c_char_p, ctypes.c_int, ptr, ptr]
lib.polyseed_keygen.argtypes = [ptr, ctypes.c_int, size, ctypes.c_char_p]
lib.polyseed_crypt.argtypes = [ptr, ctypes.c_char_p]
lib.polyseed_free.argtypes = [ptr]
lib.polyseed_inject(ctypes.byref(dependency))

languages = {}
for i in range(lib.polyseed_get_num_langs()):
    lang = lib.polyseed_get_lang(i)
    languages[lib.polyseed_get_lang_name_en(lang).decode()] = lang
assert len(languages) == 10


# Wrappers

def create(secret, time, features=0):
    global random_bytes, now
    random_bytes, now = secret, time
    lib.polyseed_enable_features(features)
    seed = ctypes.c_void_p()
    assert lib.polyseed_create(features, ctypes.byref(seed)) == 0
    lib.polyseed_enable_features(0)
    return seed


def encode(seed, language, coin=MONERO):
    out = ctypes.create_string_buffer(STR_SIZE)
    lib.polyseed_encode(seed, languages[language], coin, out)
    return out.value.decode()


def keygen(seed):
    out = ctypes.create_string_buffer(32)
    lib.polyseed_keygen(seed, MONERO, 32, out)
    return out.raw.hex()


def status(phrase, language, original):
    """Result of reading a changed phrase. If it is accepted, it has to be the
    same seed as the original."""
    seed = ctypes.c_void_p()
    res = lib.polyseed_decode_explicit(
        phrase.encode(), MONERO, languages[language], ctypes.byref(seed))
    if res == 0:
        assert encode(seed, language) == original
        lib.polyseed_free(seed)
    return STATUS[res]


def is_ambiguous(phrase, language):
    """As in src/mnemonics/polyseed/polyseed.cpp of Monero"""
    seed, found = ctypes.c_void_p(), ctypes.c_void_p()
    res = lib.polyseed_decode(
        phrase.encode(), MONERO, ctypes.byref(found), ctypes.byref(seed))
    if res == MULTIPLE_LANGUAGES:
        return True
    assert res == 0
    lib.polyseed_free(seed)
    return found.value != languages[language]


def stream(name, n):
    return hashlib.shake_256(b"hdkeys polyseed " + name.encode()).digest(n)


# Complete seeds

passwords = [
    "password", "correct horse battery staple", "Pässwörd ① ﬁn", "パスワード がぎ", "p", "пароль",
    "e\u0301 ñ \u212b", " spaces  kept ", "x" * (STR_SIZE - 1), "密码 🔑", "",
]
times = [0, EPOCH - 1, EPOCH, EPOCH + STEP - 1, EPOCH + STEP, 1783033776,
         EPOCH + 1024 * STEP - 1, EPOCH + 1023 * STEP, 1638446400, 3118651200, 4305268800]

seeds = []
for n, language in enumerate(list(languages) * 2):
    name = f"{language} {n // 10}"
    secret = stream(name, 19)
    if n == 10:
        secret = bytes(19)
    elif n == 11:
        secret = b"\xff" * 19
    time = times[n] if n < len(times) else (
        EPOCH + int.from_bytes(stream(name + " time", 8), "big") % (1024 * STEP))
    password = passwords[n % len(passwords)]
    seed = create(secret, time)
    phrase = encode(seed, language)
    assert not is_ambiguous(phrase, language)
    case = {
        "language": language, "random": secret.hex(), "time": time,
        "birthday": lib.polyseed_get_birthday(seed), "phrase": phrase,
        "key": keygen(seed), "password": password,
    }
    lib.polyseed_crypt(seed, password.encode())
    case["encrypted"] = encode(seed, language)
    lib.polyseed_free(seed)
    seeds.append(case)


# Phrases that are read as the wrong language by software that guesses

def letters(word):
    return "".join(c for c in unicodedata.normalize("NFKD", word) if ord(c) < 128)


def words_of(language):
    file = {"English": "en", "French": "fr", "Spanish": "es",
            "Chinese (Simplified)": "zh_s", "Chinese (Traditional)": "zh_t"}[language]
    text = (checkout / f"src/lang_{file}.c").read_text(encoding="utf-8-sig")
    res = text[text.index(".words"):].split('"')[1::2]
    assert len(res) == 2048
    return res


def is_known(words, language):
    """Whether the language accepts all these words"""
    return lib.polyseed_decode_explicit(
        " ".join(words).encode(), MONERO, languages[language],
        ctypes.byref(ctypes.c_void_p())) != STATUS.index("UnknownWord")


def shared_seed(language, other):
    """A seed with words that both languages accept, and no other language"""
    known = [i for i, word in enumerate(words_of(language))
             if is_known([word] * 16, other)]
    attempt = 0
    while True:
        data = stream(f"{language} {other} {attempt}", 60)
        attempt += 1
        extra, bits = 0, 0
        for i in range(15):
            index = known[int.from_bytes(data[4 * i:4 * i + 4], "big") % len(known)]
            extra, bits = extra << 1 | index & 1, bits << 10 | index >> 1
        if extra >> 10:
            continue  # needs feature bits
        # The last byte of the secret has only six bits
        secret = (bits >> 6).to_bytes(18, "big") + bytes([bits & 63])
        time = EPOCH + extra * STEP
        seed = create(secret, time)
        phrase = encode(seed, language)
        lib.polyseed_free(seed)
        if [l for l in languages if is_known(phrase.split(), l) and l != language] == [other]:
            # The original library checks Simplified before Traditional Chinese. It
            # reads such a phrase as intended, but we do not generate it either.
            assert is_ambiguous(phrase, language) == (language != "Chinese (Simplified)")
            return {
                "language": language, "other": other, "random": secret.hex(),
                "time": time, "phrase": phrase}


shared = [shared_seed(language, other) for language, other in [
    ("English", "Spanish"), ("English", "French"), ("English", "Italian"),
    ("English", "Czech"), ("English", "Portuguese"), ("French", "English"),
    ("Spanish", "English"), ("Chinese (Traditional)", "Chinese (Simplified)"),
    ("Chinese (Simplified)", "Chinese (Traditional)")]]


# Changes of the first ten seeds and what the library says about them

changed = []


def change(language, what, phrase):
    changed.append({"language": language, "what": what, "phrase": phrase,
                    "status": status(phrase, language, case["phrase"])})


for case in seeds[:10]:
    language, phrase = case["language"], case["phrase"]
    words = phrase.split()
    each = lambda f: " ".join(f(w) for w in words)  # noqa: E731
    change(language, "decomposed", unicodedata.normalize("NFD", phrase))
    change(language, "composed", unicodedata.normalize("NFC", phrase))
    change(language, "only ASCII letters", each(letters))
    for n in (3, 4, 5):
        change(language, f"{n} letters", each(lambda w: letters(w)[:n]))
        change(language, f"{n} characters", each(lambda w: w[:n]))
    change(language, "first word is longer", " ".join([words[0] + "x"] + words[1:]))
    change(language, "last word is longer", " ".join(words[:-1] + [words[-1] + "x"]))
    change(language, "15 words", " ".join(words[:15]))
    change(language, "17 words", " ".join(words + words[:1]))
    change(language, "no words", "")
    change(language, "swapped words", " ".join(words[1::-1] + words[2:]))
    change(language, "repeated word", " ".join(words[:1] * 2 + words[2:]))
    change(language, "space at the end", phrase + " ")
    change(language, "ideographic space", "\u3000".join(words))

    secret, time = bytes.fromhex(case["random"]), case["time"]
    seed = create(secret, time)
    change(language, "another coin", encode(seed, language, AEON))
    lib.polyseed_free(seed)
    for feature in (1, 2, 4, 7):
        seed = create(secret, time, feature)
        change(language, f"features {feature}", encode(seed, language))
        lib.polyseed_free(seed)

with output.open("w", encoding="utf-8") as f:
    def lines(name, items, end):
        f.write(f'"{name}": [\n' + ",\n".join(
            json.dumps(x, ensure_ascii=False) for x in items) + "\n]" + end + "\n")
    f.write('{\n"source": "https://github.com/tevador/polyseed/tree/'
            '77fb6baa354e4344a7d1279d84b58843ef606837, run by tools/gen_corpus/polyseed.py",\n')
    f.write('"license": "Apache-2.0",\n')
    lines("seeds", seeds, ",")
    lines("shared", shared, ",")
    lines("changed", changed, "")
    f.write("}\n")
print(len(seeds), len(shared), len(changed))
