# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[strutils, unicode],
  ./helpers, ./fuzzing/targets_core,
  ../hdkeys/[bip32, bip39],
  ../hdkeys/wordlists/[bip39_wordlist, czech, french, japanese],
  ../hdkeys/private/[normalization, wordtable]

const legal =
  "legal winner thank year wave sausage worth useful legal winner thank yellow"

func content(res: Result[SecretBytes, Bip39Error]): string =
  hex(res.get().data)

template checkError(res: untyped, e: Bip39Error) =
  block:
    let r = res
    check:
      r.isErr
      r.error == e

proc checkPhrase(entropy, phrase, canonical: string, wordlist: Bip39Wordlist) =
  ## In both directions
  let
    a = Mnemonic.fromEntropy(bytes(entropy), wordlist).get()
    b = Mnemonic.parse(phrase, wordlist).get()
  check:
    a.phrase == canonical
    b.phrase == canonical
    hex(a.entropy.data) == entropy
    hex(b.entropy.data) == entropy
    a.wordCount == entropy.len div 8 * 3
    b.wordCount == a.wordCount

suite "BIP-39 vectors":
  test "python-mnemonic, ten languages":
    let vectors = vectorJson("core_bip39_trezor.json")
    var tested = 0
    for i, language in languages:
      for c in vectors[language]:
        let phrase = c[1].getStr
        checkPhrase(c[0].getStr, phrase, phrase, allWordlists[i])
        let m = Mnemonic.parse(phrase, allWordlists[i]).get()
        check:
          m.toSeed("TREZOR").content == c[2].getStr
          toSeedUnchecked(phrase, "TREZOR").content == c[2].getStr
        let key = Bip32PrivateKey.fromSeed(bytes(c[2].getStr)).get()
        check key.encode(xprvVersion) == c[3].getStr
        inc tested
    check tested == 240

  test "bip32JP, other forms of Japanese text":
    let
      vectors = vectorJson("core_bip39_jp.json")
      passphrase = vectors["passphrase"].getStr
    for c in vectors["cases"]:
      let phrase = c[1].getStr
      checkPhrase(c[0].getStr, phrase, c[2].getStr, japaneseWords)
      let m = Mnemonic.parse(phrase, japaneseWords).get()
      check:
        m.toSeed(passphrase).content == c[3].getStr
        toSeedUnchecked(phrase, passphrase).content == c[3].getStr
      let key = Bip32PrivateKey.fromSeed(bytes(c[3].getStr)).get()
      check key.encode(xprvVersion) == c[4].getStr
    check vectors["cases"].len == 24

  test "ethers.js, all lengths, with keys":
    let vectors = vectorJson("core_bip39_ethers.json")
    var
      paths: seq[HdPath]
      tested, nodes = 0
    for path in vectors["paths"]:
      paths.add(HdPath.parse(path.getStr).get())
    for i, language in languages:
      for c in vectors[language]:
        let (phrase, passphrase) = (c[1].getStr, c[2].getStr)
        checkPhrase(c[0].getStr, phrase, phrase, allWordlists[i])
        let m = Mnemonic.parse(phrase, allWordlists[i]).get()
        check m.toSeed(passphrase).content == c[3].getStr

        let master = Bip32PrivateKey.fromSeed(bytes(c[3].getStr)).get()
        for j, path in paths:
          let key = master.derive(path).get()
          check:
            key.encode(xprvVersion) == c[4 + 2 * j].getStr
            key.toPublic.encode(xpubVersion) == c[5 + 2 * j].getStr
          inc nodes
        inc tested
    check:
      paths.len == 6
      tested == 400
      nodes == 6 * 400

  test "seeds of any text agree with Python":
    let cases = vectorJson("core_bip39_python.json")["cases"]
    for c in cases:
      check toSeedUnchecked(c[0].getStr, c[1].getStr).content == c[2].getStr
    check cases.len == 17

  test "phrases in NFC, NFD and NFKC, made with Python":
    let forms = vectorJson("core_bip39_python.json")["forms"]
    for c in forms:
      let wordlist = allWordlists[languages.find(c[0].getStr)]
      for i in 2 .. 4:
        let m = Mnemonic.parse(c[i].getStr, wordlist).get()
        check hex(m.entropy.data) == c[1].getStr
    check forms.len == 29

suite "BIP-39 wordlists":
  test "names and language codes":
    # From BIP-85
    for i, name in [
        "English", "Japanese", "Korean", "Spanish", "Chinese (Simplified)",
        "Chinese (Traditional)", "French", "Italian", "Czech", "Portuguese"]:
      check:
        allWordlists[i].name == name
        allWordlists[i].bip85Code == uint32(i)
        allWordlists[i].ideographicSpace == (name == "Japanese")
    check allWordlists.len == 10

  test "all words are found, in any form":
    for wordlist in allWordlists:
      var
        words: seq[string]
        longest = 0
      for i in 0 ..< 2048:
        var word = ""
        for c in wordlist.table.word(i):
          word.add(c)
        check wordlist.table.find(word) == i
        longest = max(longest, word.len)
        words.add(word)
      check wordlist.table.maxWordLen == longest

      # 23 words and 3 more bits make 32 bytes. The last word is the checksum.
      for first in countup(0, 2047, 23):
        var
          entropy = newSeq[byte](32)
          phrase = ""
        for w in 0 ..< 23:
          let index = (first + w) mod 2048
          for bit in 0 ..< 11:
            let pos = w * 11 + bit
            if (index and (1 shl (10 - bit))) != 0:
              entropy[pos div 8] = entropy[pos div 8] or (0x80'u8 shr (pos mod 8))
          phrase.add(words[index])
          phrase.add(if wordlist.ideographicSpace: "\u3000" else: " ")
        let
          m = Mnemonic.fromEntropy(entropy, wordlist).get()
          composed = nfc(m.phrase).get()
        check:
          m.phrase.startsWith(phrase)
          Mnemonic.parse(m.phrase, wordlist).get().entropy == m.entropy
          Mnemonic.parse(composed, wordlist).get().entropy == m.entropy

  test "words of other lists are unknown":
    # English and French share 100 words, and the two Chinese lists 1275
    for (a, b, shared) in [
        (0, 6, 100), (4, 5, 1275), (0, 7, 0), (3, 9, 0), (1, 2, 0), (8, 0, 0)]:
      var count = 0
      for i in 0 ..< 2048:
        if allWordlists[a].table.find(allWordlists[b].table.word(i)) >= 0:
          inc count
      check count == shared

  test "lookup of text that is not a word":
    for word in ["", "a", "abando", "abandonx", "zooo", "zzzz", "\xff", "Abandon"]:
      check englishWords.table.find(word) == -1

  test "changed lists do not compile":
    # `initWordTable` runs at compile time. The hashes are from Python.
    let t = initWordTable(
      2, "b\na\n",
      "aea8a04c2f293417e499bf5de2def8ebb1ed40264d128a67180ea56fbe4600ff")
    check:
      t.find("b") == 0
      t.find("a") == 1
      t.maxWordLen == 1
    for (text, hash, message) in [
        ("a\nb\n",
          "aea8a04c2f293417e499bf5de2def8ebb1ed40264d128a67180ea56fbe4600ff",
          "wordlist was changed"),
        ("a\na\n",
          "7da0810372718aaba44c608981aa81247cee8c3fc0ece1f7f7dd0e3152b41715",
          "duplicate word"),
        ("a\n\n",
          "a7da489976d0047490617adb4f7a1f27f7af8b52a5176fd002ffe471863520ab",
          "empty word"),
        ("a\nb",
          "7e18f737311b2dc3b2f269dd78396b0351f14fb66efa879f768cb23181883c78",
          "wrong number of words"),
        ("a\nb\nc\n",
          "880553fca8fcea94e325ee2cfb48e5a985cc797f39a14cc6d3cedecfeb2ae4d2",
          "too many words"),
        ("a\n",
          "87428fc522803d31065e7bce3cf03fe475096631e5e07bbd7a0fde60c4cf25c7",
          "wrong number of words"),
        ("a".repeat(65535) & "\n", "", "wordlist too long")]:
      try:
        discard initWordTable(2, text, hash)
        check message == ""
      except AssertionDefect as e:
        check message in e.msg

suite "BIP-39 parsing":
  let expected = Mnemonic.parse(legal).get()

  test "whitespace":
    for s in [
        " " & legal, legal & " ", legal & "\n", "\t\r\n " & legal & " \v\f",
        legal.replace(" ", "  "), legal.replace(" ", "\r\n"),
        legal.replace(" ", "\u3000"), legal.replace(" ", "\u00a0"),
        legal.replace(" ", "\u2003 ")]:
      check Mnemonic.parse(s).get().entropy == expected.entropy
    for s in [
        legal.replace(" ", ","), legal.replace(" ", "\0"),
        legal.replace(" ", "\u200b"), legal & ".", "\ufeff" & legal]:
      checkError(Mnemonic.parse(s), Bip39Error.UnknownWord)

  test "letter case":
    for s in [
        legal.toUpperAscii, legal.capitalizeAscii, legal.title,
        # Full-width letters
        "\uff2c\uff45gal" & legal[5 .. ^1]]:
      check Mnemonic.parse(s).get().phrase == legal
    check Mnemonic.parse(legal.title & "\u0301").error == Bip39Error.UnknownWord

    # Accents above upper-case letters
    var
      rng = TestRng.init(1)
      accents = 0
    for _ in 0 ..< 20:
      let
        french = Mnemonic.fromEntropy(rng.bytes(32), frenchWords).get().phrase
        upper = nfc(french).get().toUpper
      accents += upper.count("\u00c9")
      check Mnemonic.parse(upper, frenchWords).get().phrase == french
    check accents > 20

  test "Japanese is shown with ideographic spaces":
    let m = Mnemonic.fromEntropy(newSeq[byte](16), japaneseWords).get()
    check:
      m.phrase.count("\u3000") == 11
      ' ' notin m.phrase
      Mnemonic.parse(m.phrase.replace("\u3000", " "), japaneseWords).get().phrase ==
        m.phrase

  test "the language is never guessed":
    # Only words that both lists have
    let
      m = Mnemonic.fromEntropy(newSeq[byte](16), englishWords).get()
    for wordlist in allWordlists[1 .. ^1]:
      checkError(Mnemonic.parse(m.phrase, wordlist), Bip39Error.UnknownWord)

  test "number of words":
    let words = legal.split(' ')
    for count in 0 .. 30:
      var phrase = ""
      for i in 0 ..< count:
        phrase.add(words[i mod 12] & " ")
      let res = Mnemonic.parse(phrase)
      if count == 12:
        check res.isOk
      elif count in [15, 18, 21, 24]:
        checkError(res, Bip39Error.Checksum)
      else:
        checkError(res, Bip39Error.WordCount)
    checkError(Mnemonic.parse(" \n"), Bip39Error.WordCount)

  test "unknown words":
    let words = legal.split(' ')
    for i in 0 ..< 12:
      for bad in ["lega", "legals", "xyz", "l\u00e9gal"]:
        var other = words
        other[i] = bad
        checkError(Mnemonic.parse(other.join(" ")), Bip39Error.UnknownWord)

  test "checksum":
    # A last word is valid for one in 2 ^ (checksum bits) cases
    for (count, valid) in [(12, 128), (15, 64), (18, 32), (21, 16), (24, 8)]:
      let first = "zoo ".repeat(count - 1)
      var found = 0
      for i in 0 ..< 2048:
        var phrase = first
        for c in englishWords.table.word(i):
          phrase.add(c)
        let res = Mnemonic.parse(phrase)
        if res.isOk:
          inc found
        else:
          doAssert res.error == Bip39Error.Checksum
      check found == valid

  test "invalid UTF-8":
    for bad in ["\xff", "\xc3", "\xed\xa0\x80", "\xc0\xa0"]:
      checkError(Mnemonic.parse(legal & " " & bad), Bip39Error.InvalidUtf8)
      checkError(expected.toSeed(bad), Bip39Error.InvalidUtf8)
      checkError(toSeedUnchecked(legal & bad), Bip39Error.InvalidUtf8)
      checkError(toSeedUnchecked(legal, bad), Bip39Error.InvalidUtf8)

  test "limit for combining marks":
    let many = "a" & "\u0301".repeat(40)
    checkError(Mnemonic.parse(legal & " " & many), Bip39Error.TooManyMarks)
    checkError(expected.toSeed(many), Bip39Error.TooManyMarks)
    checkError(toSeedUnchecked(many), Bip39Error.TooManyMarks)
    checkError(toSeedUnchecked(legal, many), Bip39Error.TooManyMarks)

  test "entropy length":
    for len in 0 .. 70:
      let res = Mnemonic.fromEntropy(newSeq[byte](len))
      if len in [16, 20, 24, 28, 32]:
        check res.get().wordCount == len * 3 div 4
      else:
        checkError(res, Bip39Error.EntropyLength)

  test "fuzzing":
    checkTarget(fuzzMnemonic, maxLen = 200, minAccepted = 5)

suite "BIP-39 seeds":
  let m = Mnemonic.parse(legal).get()

  test "all forms of a passphrase give the same seed":
    # Expected value from Python
    let expected = m.toSeed("\u00c5\u1e9b\u0323 \u30ac").content
    for s in [
        "A\u030as\u0323\u0307 \u30ab\u3099", # NFKD
        "\u212b\u1e9b\u0323\u3000\uff76\uff9e", "\u00c5\u1e69\u00a0\u30ac"]:
      check m.toSeed(s).content == expected
    check:
      expected ==
        "953eec44cc55792e4533cd2e6d262ec4c525dc62f65143f10bb6e017ef91ec47" &
        "461b493a3e1e52215060ca83f118f9cca202e2781efb30c44cd9a7e3bd4e048c"
      m.toSeed("\u00e5\u1e69 \u30ac").content != expected # Case counts

  test "text of an unchecked phrase counts as it is":
    let expected = m.toSeed().content
    check:
      toSeedUnchecked(legal).content == expected
      toSeedUnchecked(legal.toUpperAscii).content != expected
      toSeedUnchecked(legal & " ").content != expected
      toSeedUnchecked(legal.replace(" ", "\u3000")).content == expected

  test "a phrase that was never assigned has no seed":
    checkError(Mnemonic.default.toSeed(), Bip39Error.WordCount)

  test "a wordlist that was never assigned cannot be used":
    expect AssertionDefect:
      discard Mnemonic.fromEntropy(newSeq[byte](16), Bip39Wordlist.default)
    expect AssertionDefect:
      discard Mnemonic.parse(legal, Bip39Wordlist.default)

  test "arguments are not changed":
    const constant = "\u00c5bc"
    let
      phrase = legal.toUpperAscii
      copy = phrase & ""
      passphrase = constant & ""
    discard Mnemonic.parse(phrase)
    discard Mnemonic.parse(legal)
    discard toSeedUnchecked(phrase, passphrase)
    discard m.toSeed(constant)
    check:
      phrase == copy
      legal.startsWith("legal winner")
      passphrase == "\xc3\x85bc"
      constant == "\xc3\x85bc"

  test "the words are never shown":
    check $m == "Mnemonic(12 words)"
    for res in [
        Mnemonic.parse(legal), Mnemonic.parse(legal & " legal"),
        Mnemonic.parse("quokka" & legal[5 .. ^1]),
        Mnemonic.parse("thank" & legal[5 .. ^1]),
        Mnemonic.parse(legal & "\xff"),
        Mnemonic.parse("quokka" & "\u0301".repeat(40))]:
      for word in ["legal", "winner", "quokka", "thank"]:
        check word notin $res
        if res.isErr:
          check word notin $res.error

suite "BIP-39 generation":
  test "uses exactly the bytes of the random source":
    let stream = bytes(
      "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f8080808080808080808080808080808080")
    for words in [12, 15, 18, 21, 24]:
      let size = words div 3 * 4
      let m = Mnemonic.generate(fixedSource(stream[0 ..< size]), words).get()
      check:
        m.wordCount == words
        @(m.entropy.data) == stream[0 ..< size]
      checkError(
        Mnemonic.generate(fixedSource(stream[0 ..< size - 1]), words),
        Bip39Error.RandomSource)
    check:
      Mnemonic.generate(fixedSource(stream[0 .. 15]), 12).get().phrase == legal
      Mnemonic.generate(randomSource(1)).get().wordCount == 24
      Mnemonic.generate(randomSource(1), wordlist = czechWords).get().entropy ==
        Mnemonic.generate(randomSource(1)).get().entropy

  test "missing random source":
    check Mnemonic.generate(nil).error == Bip39Error.RandomSource

  test "failing random source":
    proc failsLate(data: var openArray[byte]): bool =
      for b in data.mitems:
        b = 0x7f
      false
    for words in [12, 15, 18, 21, 24]:
      checkError(Mnemonic.generate(failingSource, words), Bip39Error.RandomSource)
      checkError(Mnemonic.generate(failsLate, words), Bip39Error.RandomSource)

  test "number of words":
    for words in [-3, 0, 1, 9, 11, 13, 14, 16, 23, 25, 27, 30]:
      checkError(Mnemonic.generate(randomSource(1), words), Bip39Error.WordCount)
