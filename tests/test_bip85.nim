# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/strutils,
  ./helpers, ./fuzzing/targets_hd,
  ../hdkeys/bip85 {.all.}, ../hdkeys/wif,
  ../hdkeys/wordlists/[
    chinese_simplified, chinese_traditional, czech, french, italian, japanese,
    korean, portuguese, spanish]

const mainnet = 0x80'u8 # Version byte of private keys

template root(): Bip32PrivateKey =
  Bip32PrivateKey.parse(vectorJson("hd_bip85.json")["root"].getStr, xprvVersion)[]

suite "BIP-85":
  test "test vectors":
    let vectors = vectorJson("hd_bip85.json")
    check vectors["cases"].len == 8
    var seen: array[5, int]
    for v in vectors["cases"]:
      let path = v["path"].getStr
      checkpoint path
      # m, purpose, application, parameters
      var levels: seq[uint32]
      for level in path.split('/')[2 .. ^1]:
        check level.endsWith("'")
        levels.add(uint32(parseUInt(level[0 .. ^2])))
      let entropy = root().bip85Entropy(levels)[]
      check entropy.len == 64
      case levels[0]
      of 0:
        inc seen[0]
        check:
          hex(root().derive(HdPath.parse(path)[])[].data) == v["key"].getStr
          hex(entropy.data) == v["entropy"].getStr
      of 39:
        inc seen[1]
        let phrase = root().bip85Mnemonic(int(levels[2]), levels[3])[]
        check:
          levels[1] == 0
          phrase.phrase == v["mnemonic"].getStr
          hex(phrase.entropy.data) == v["entropy"].getStr
          hex(entropy.data).startsWith(v["entropy"].getStr)
      of 2:
        inc seen[2]
        let key = root().bip85Wif(levels[1])[]
        check:
          encodeWif(key, mainnet) == v["wif"].getStr
          hex(key.key.data) == v["entropy"].getStr
      of 32:
        inc seen[3]
        let xprv = root().bip85Xprv(levels[1])[]
        check:
          xprv.encode(xprvVersion) == v["xprv"].getStr
          hex(xprv.data) == v["entropy"].getStr
      of 128169:
        inc seen[4]
        check:
          hex(root().bip85Bytes(int(levels[1]), levels[2])[].data) ==
            v["entropy"].getStr
      else:
        check false
    check seen == [2, 3, 1, 1, 1]

  test "languages and lengths of phrases":
    # The codes are from the table in the BIP
    for (wordlist, code) in [
      (englishWords, 0'u32), (japaneseWords, 1), (koreanWords, 2), (spanishWords, 3),
      (chineseSimplifiedWords, 4), (chineseTraditionalWords, 5), (frenchWords, 6),
      (italianWords, 7), (czechWords, 8), (portugueseWords, 9),
    ]:
      for (words, size) in [(12, 16), (15, 20), (18, 24), (21, 28), (24, 32)]:
        let
          index = high(int32).uint32
          phrase = root().bip85Mnemonic(words, index, wordlist)[]
          entropy = root().bip85Entropy([39'u32, code, uint32(words), index])[]
        check:
          phrase.wordCount == words
          hex(phrase.entropy.data) == hex(entropy.data.toOpenArray(0, size - 1))
          Mnemonic.parse(phrase.phrase, wordlist)[].entropy == phrase.entropy

  test "size of plain bytes":
    for size in [16, 17, 32, 63, 64]:
      let entropy = root().bip85Entropy([128169'u32, uint32(size), 3])[]
      check hex(root().bip85Bytes(size, 3)[].data) ==
        hex(entropy.data.toOpenArray(0, size - 1))
    for size in [low(int), -1, 0, 15, 65, high(int)]:
      check root().bip85Bytes(size, 3).error == Bip85Error.Size

  test "other errors":
    let child = root().derive(0)[]
    check:
      child.bip85Entropy([0'u32, 0]).error == Bip85Error.NotMaster
      child.bip85Mnemonic(12, 0).error == Bip85Error.NotMaster
      child.bip85Wif(0).error == Bip85Error.NotMaster
      child.bip85Xprv(0).error == Bip85Error.NotMaster
      child.bip85Bytes(32, 0).error == Bip85Error.NotMaster
      root().bip85Entropy([hardened(0)]).error == Bip85Error.PathNumber
      root().bip85Mnemonic(12, hardened(0)).error == Bip85Error.PathNumber
      root().bip85Wif(hardened(0)).error == Bip85Error.PathNumber
      root().bip85Xprv(hardened(0)).error == Bip85Error.PathNumber
      root().bip85Bytes(32, high(uint32)).error == Bip85Error.PathNumber
      root().bip85Entropy(newSeq[uint32](254)).isOk
      root().bip85Entropy(newSeq[uint32](255)).error == Bip85Error.PathTooLong
    for words in [low(int), -12, 0, 11, 13, 14, 16, 25, 27, high(int)]:
      check root().bip85Mnemonic(words, 0).error == Bip85Error.WordCount

  test "entropy that is not a key":
    const
      # n and n - 1, from SEC 2
      order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
      last = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
      zero = "0000000000000000000000000000000000000000000000000000000000000000"
    for invalid in [zero, order]:
      check:
        wifFromEntropy(bytes(invalid & last)).error == Bip85Error.InvalidKey
        hex(wifFromEntropy(bytes(last & invalid))[].key.data) == last
        xprvFromEntropy(bytes(last & invalid)).error == Bip85Error.InvalidKey
        # The first half is the chain code, which can be anything
        hex(xprvFromEntropy(bytes(invalid & last))[].data) == last
        hex(xprvFromEntropy(bytes(invalid & last))[].chainCode) == invalid

  test "fuzzing":
    checkTarget(fuzzBip85, rounds = 200, maxLen = 64, minAccepted = 60)
