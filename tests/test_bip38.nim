# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

from std/strutils import repeat, startsWith
import
  std/enumutils,
  ./helpers, ./fuzzing/targets_bip38,
  ../hdkeys/[addresses, bip38], ../hdkeys/curves/secp, ../hdkeys/encoding/base58,
  ../hdkeys/private/[hashes, normalization]

# Input that gets as far as scrypt takes about 0.2 seconds of CPU time, and more
# than 2 seconds without optimization.

const
  notUtf8 = "\xff" # Rejected after all checks of the format and before scrypt
  plainKey = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"
  multipliedKey = "6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX"

proc checkKeys(file: string, count: int) {.raises: [KeyError].} =
  let keys = vectorJson(file)["keys"]
  check keys.len == count
  for c in keys:
    let
      passphrase = c["passphrase"].getStr
      encrypted = c["encrypted"].getStr
      testnet = c.getOrDefault("testnet").getBool
      addressPrefix = [if testnet: 0x6f'u8 else: 0]
      key = decryptBip38(encrypted, passphrase, addressPrefix).expect("valid")
    check encodeWif(
      key.key.data, if testnet: 0xef else: 0x80, key.compressed) ==
      c["wif"].getStr
    if encrypted[2] in {'R', 'Y'}: # Not EC-multiplied
      check encryptBip38(
        key.key.data, passphrase, key.compressed, addressPrefix).get() ==
        encrypted

func encoded(start: openArray[byte], len = 39): string =
  var raw = newSeq[byte](len)
  for i in 0 ..< min(start.len, len):
    raw[i] = start[i]
  encodeBase58Check(raw)

suite "BIP-38":
  test "BIP-38 vectors":
    checkKeys("bip38_bip.json", 9)

  test "vectors of other implementations":
    # Testnet, keys with leading zeros, and EC-multiplied compressed keys
    checkKeys("bip38_other.json", 6)

  test "recorded vector with a lot number and compression":
    checkKeys("bip38_recorded.json", 1)

  test "the third vector tests normalization":
    let passphrase =
      vectorJson("bip38_bip.json")["keys"][2]["passphrase"].getStr
    check:
      passphrase == "\u03d2\u0301\x00\u{10400}\u{1f4a9}"
      nfc(passphrase).get() == "\xcf\x93\x00\xf0\x90\x90\x80\xf0\x9f\x92\xa9"

  test "wrong passphrase":
    check:
      decryptBip38(plainKey, "Satoshi").error == Bip38Error.Passphrase
      decryptBip38(multipliedKey, "Satoshi").error == Bip38Error.Passphrase

  test "key for another chain":
    check decryptBip38(plainKey, "TestingOneTwoThree", [0x6f'u8]).error ==
      Bip38Error.Passphrase

  test "encrypted data that does not match the address hash":
    # The numbers 0 and n, and a valid key with a wrong byte in its hash
    let cases = vectorJson("bip38_recorded.json")["rejected"]
    check cases.len == 6
    for c in cases:
      check decryptBip38(
        c["encrypted"].getStr, c["passphrase"].getStr).error ==
        Bip38Error.Passphrase

  test "invalid texts":
    let cases = vectorJson("bip38_other.json")["invalid"]
    check cases.len == 26
    for c in cases:
      check decryptBip38(c["text"].getStr, "").error.symbolName ==
        c["error"].getStr
    for text in ["", "1", "6P", plainKey & " ", " " & plainKey, plainKey & "\0"]:
      check decryptBip38(text, notUtf8).error == Bip38Error.Encoding

  test "lowest and highest text of each format":
    let cases = vectorJson("bip38_bip.json")["ranges"]
    check cases.len == 8
    for c in cases:
      check:
        encodeBase58Check(c["data"].getStr.bytes) == c["text"].getStr
        decryptBip38(c["text"].getStr, notUtf8).error == Bip38Error.InvalidUtf8

  test "length":
    for len in 0 .. 80:
      check decryptBip38(encoded([1'u8, 0x42, 0xc0], len), notUtf8).error ==
        (if len == 39: Bip38Error.InvalidUtf8 else: Bip38Error.Encoding)

  test "prefix":
    for a in 0'u8 .. 255:
      for b in 0'u8 .. 255:
        if a != 1 and b notin [0x42'u8, 0x43]:
          continue
        let start = [a, b, if b == 0x42: 0xc0'u8 else: 0]
        check decryptBip38(encoded(start), notUtf8).error ==
          (if a == 1 and b in [0x42'u8, 0x43]: Bip38Error.InvalidUtf8
          else: Bip38Error.Encoding)

  test "flags":
    for flags in 0'u8 .. 255:
      check:
        decryptBip38(encoded([1'u8, 0x42, flags]), notUtf8).error ==
          (if flags in [0xc0'u8, 0xe0]: Bip38Error.InvalidUtf8
          else: Bip38Error.Flags)
        decryptBip38(encoded([1'u8, 0x43, flags]), notUtf8).error ==
          (if flags in [0x00'u8, 0x04, 0x20, 0x24]: Bip38Error.InvalidUtf8
          else: Bip38Error.Flags)

  test "passphrases that cannot be normalized":
    var key: array[32, byte]
    key[31] = 1
    var marks = "a"
    for _ in 0 ..< 40:
      marks.add("\u0301")
    for (text, error) in {
        notUtf8: Bip38Error.InvalidUtf8, marks: Bip38Error.TooManyMarks}:
      check:
        encryptBip38(key, text).error == error
        decryptBip38(plainKey, text).error == error

  test "invalid keys are not encrypted":
    for key in [
      "", "01", "00".repeat(32), "ff".repeat(32), "01".repeat(31),
      "01".repeat(33),
      "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"]:
      check encryptBip38(key.bytes, "").error == Bip38Error.InvalidKey

  test "random keys":
    var rng = TestRng.init(1)
    for i in 0 ..< 2:
      let
        key = rng.bytes(32)
        passphrase = "\u00e9" & rng.bytes(rng.below(30)).hex
        decomposed = "e\u0301" & passphrase[2 .. ^1]
        compressed = i mod 2 == 0
        version = byte(rng.below(256))
        text = encryptBip38(key, passphrase, compressed, [version]).get()
        res = decryptBip38(text, decomposed, [version]).expect("valid")
      check:
        hex(res.key.data) == hex(key)
        res.compressed == compressed

  test "address prefix with two bytes":
    # No other software has values for this. BIP-38 stores the first bytes of the
    # hash of the address.
    var rng = TestRng.init(1)
    let
      key = rng.bytes(32)
      address = hdPublicKey(Secp256k1, key).address(zcash, AddressKind.P2pkh).get()
      text = encryptBip38(key, "", true, zcash.p2pkhPrefix).get()
      raw = seq[byte].decodeBase58Check(text).get()
      hash = doubleSha256(address.toOpenArrayByte(0, address.high), secret = false)
    check:
      address.startsWith("t1")
      hex(raw.toOpenArray(3, 6)) == hex(hash.toOpenArray(0, 3))
      hex(decryptBip38(text, "", zcash.p2pkhPrefix).get().key.data) == hex(key)
      decryptBip38(text, "", zcash.p2pkhPrefix[0 .. 0]).error ==
        Bip38Error.Passphrase

  test "fuzzing":
    checkTarget(fuzzBip38, rounds = 2000, minAccepted = 1000)
