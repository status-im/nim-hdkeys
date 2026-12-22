# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.
{.push raises: [], gcsafe.}

{.used.}

from std/unicode import runeLen, runeSubStr, toUpper
import
  std/[os, strutils],
  ./fuzzing/targets_monero_phrases,
  ./helpers,
  ../hdkeys/monero/phrase25,
  ../hdkeys/monero/wordlists/phrase25/[
    chinese_simplified, english_old, german, italian, spanish]

const listDir =
  currentSourcePath.parentDir.parentDir / "hdkeys/monero/wordlists/phrase25"

proc listOf(language: string): MoneroWordlist =
  for list in moneroLists:
    if list.name == language:
      return list
  raiseAssert "unknown language " & language

proc words(list: MoneroWordlist): seq[string] =
  ## Read from the file
  let name = list.name.toLowerAscii.multiReplace(("(", ""), (")", ""), (" ", "_"))
  try:
    readFile(listDir / name & ".txt").splitLines()[0 .. ^2]
  except IOError as e:
    raiseAssert "cannot read wordlist: " & e.msg

func keyHex(m: Result[MoneroPhrase, MoneroPhraseError]): string =
  m[].toSpendKey.data.hex

func withChecksum(words: string, list: MoneroWordlist): seq[string] =
  ## All phrases that repeat one of the words at the end
  for word in words.splitWhitespace:
    result.add(words & " " & word)

const
  velvet =
    "velvet lymph giddy number token physics poetry unquoted nibs useful " &
    "sabotage limits benches lifestyle eden nitrogen anvil fewest avoid batch " &
    "vials washing fences goat unquoted"
  velvetKey = "148d78d2aba7dbca5cd8f6abcfb0b3c009ffbdbea1ff373d50ed94d78286640e"

suite "Monero 25-word phrases":
  test "official vectors":
    let
      vectors = vectorJson("monero_phrase_official.json")
      phrases = vectors.list("phrases")
      unchecked = vectors.list("unchecked")
    check:
      phrases.len == 9
      unchecked.len == 3
    var withKey, refused = 0
    for v in phrases:
      let
        list = listOf(v.strings("language"))
        m = MoneroPhrase.parse(v.strings("phrase"), list)
      if list.readOnly:
        # The official wallet opens this one ("eye" 25 times), see below
        inc refused
        check m.error == MoneroPhraseError.ReadOnlyWordlist
        continue
      let
        given = v.strings("phrase").splitWhitespace
        shown = m[].phrase.splitWhitespace
      if v.strings("key").len > 0:
        inc withKey
        check m.keyHex == v.strings("key")
      check:
        shown.len == 25
        MoneroPhrase.parse(m[].phrase, list).keyHex == m.keyHex
        MoneroPhrase.fromSpendKey(m[].toSpendKey.data, list)[].phrase ==
          m[].phrase
      for i in 0 ..< 25:
        # Two of the phrases have words that are cut off or have another ending
        check shown[i] == given[i] or given[0] in ["crim", "pluma"]
        check shown[i].startsWith(given[i]) or shown[i] == "plus"
    check:
      withKey == 3
      refused == 1

    for v in unchecked:
      let
        list = listOf(v.strings("language"))
        m = MoneroPhrase.parseUnchecked(v.strings("phrase"), list)
      check:
        m[].phrase == v.strings("phrase")
        MoneroPhrase.parse(v.strings("phrase"), list).error == (
          if list.readOnly: MoneroPhraseError.ReadOnlyWordlist
          else: MoneroPhraseError.WordCount)
      # These are the phrases above without the last word
      for w in phrases:
        if w.strings("language") == v.strings("language") and not list.readOnly and
            w.strings("phrase").startsWith(v.strings("phrase")):
          check MoneroPhrase.parse(w.strings("phrase"), list).keyHex == m.keyHex

  test "letter case, as in the official test":
    # boost::to_lower only changes ASCII letters
    var seed: string
    for v in vectorJson("monero_phrase_official.json").list("phrases"):
      if v.strings("language") == "German":
        seed = v.strings("phrase")
    let m = MoneroPhrase.parse(seed, moneroGermanWords)
    check:
      MoneroPhrase.parse(seed.toLowerAscii, moneroGermanWords).keyHex == m.keyHex
      MoneroPhrase.parse(seed.toUpper, moneroGermanWords).keyHex == m.keyHex
      MoneroPhrase.parse(seed.toUpper, moneroGermanWords)[].phrase == seed
      # Whole words are compared in the same way
      MoneroPhrase.parseUnchecked(
        seed.toUpper.splitWhitespace[0 .. 23].join(" "), moneroGermanWords
      ).keyHex == m.keyHex

  test "phrases and keys from other implementations":
    let vectors = vectorJson("monero_phrase_other.json")
    var outdated = 0
    for (source, count) in [
      ("monero-oxide", 18), ("monero-python", 11), ("bip_utils", 18)]:
      let cases = vectors.list(source)
      check cases.len == count
      for v in cases:
        let
          list = listOf(v.strings("language"))
          phrase = v.strings("phrase")
          key = v.strings("key")
          words = phrase.splitWhitespace[0 .. 23].join(" ")
          unchecked = MoneroPhrase.parseUnchecked(words, list)
        check:
          unchecked.keyHex == key
          unchecked[].phrase == words
        if list.readOnly:
          continue
        if list.name == "Japanese" and source != "monero-oxide":
          # These two still use four letters for the checksum, but the official
          # wallet has used three since 2015 and rejects such phrases
          check:
            MoneroPhrase.parse(phrase, list).error == MoneroPhraseError.Checksum
            MoneroPhrase.fromSpendKey(bytes(key), list)[].phrase.startsWith(words)
          inc outdated
          continue
        var short, long: seq[string]
        for word in phrase.splitWhitespace:
          short.add(word.runeSubStr(0, list.prefixLen))
          # The official wallet ignores what comes after the prefix
          long.add(if word.runeLen < list.prefixLen: word else: word & "x")
        let shown = MoneroPhrase.fromSpendKey(bytes(key), list)[].phrase
        check:
          MoneroPhrase.parse(phrase, list).keyHex == key
          MoneroPhrase.parse(short.join(" "), list).keyHex == key
          MoneroPhrase.parse(long.join(" "), list).keyHex == key
          shown == phrase
    check outdated == 3

  test "every word of every list":
    # Three equal words stand for the number of the word
    check moneroLists.len == 13
    for list in moneroLists:
      let words = list.words
      check words.len == 1626
      for start in countup(0, 1625, 8):
        var
          text: seq[string]
          key: array[32, byte]
        for i in 0 ..< 8:
          let index = (start + i) mod 1626
          for _ in 0 ..< 3:
            text.add(words[index])
          key[4 * i] = byte(index and 0xff)
          key[4 * i + 1] = byte(index shr 8)
        let m = MoneroPhrase.parseUnchecked(text.join(" "), list)
        check:
          m.keyHex == key.hex
          m[].phrase == text.join(" ")
        if not list.readOnly:
          let full = MoneroPhrase.fromSpendKey(key, list)[].phrase
          check:
            full.startsWith(m[].phrase & " ")
            MoneroPhrase.parse(full, list).keyHex == key.hex

  test "only one checksum word fits":
    let words = velvet.splitWhitespace[0 .. 23].join(" ")
    var accepted = 0
    for phrase in withChecksum(words, moneroEnglishWords):
      let m = MoneroPhrase.parse(phrase, moneroEnglishWords)
      if m.isOk:
        inc accepted
        check phrase == velvet
      else:
        check m.error == MoneroPhraseError.Checksum
    check:
      accepted == 1
      MoneroPhrase.parse(words & " abbey", moneroEnglishWords).error ==
        MoneroPhraseError.Checksum
      # Swapped words
      MoneroPhrase.parse(
        velvet.replace("velvet lymph", "lymph velvet"), moneroEnglishWords
      ).error == MoneroPhraseError.Checksum

  test "wrong number of words":
    let words = velvet.splitWhitespace
    for n in [0, 1, 12, 13, 16, 23, 24, 26, 50]:
      var text: seq[string]
      for i in 0 ..< n:
        text.add(words[i mod 25])
      check MoneroPhrase.parse(text.join(" "), moneroEnglishWords).error ==
        MoneroPhraseError.WordCount
      if n != 24:
        check MoneroPhrase.parseUnchecked(
          text.join(" "), moneroEnglishWords).error == MoneroPhraseError.WordCount
    check MoneroPhrase.parseUnchecked(velvet, moneroEnglishWords).error ==
      MoneroPhraseError.WordCount

  test "unknown words":
    for (word, other) in [
      ("velvet", "ve"), ("velvet", "xxx"), ("velvet", "v.lvet"),
      # Not even compatible characters are accepted
      ("velvet", "\uff56elvet"), ("velvet", "\u200bvelvet"),
      ("unquoted", "un")]:
      let phrase = velvet.replaceWord(word, other)
      check MoneroPhrase.parse(phrase, moneroEnglishWords).error ==
        MoneroPhraseError.UnknownWord
    check MoneroPhrase.parse(velvet, moneroItalianWords).error ==
      MoneroPhraseError.UnknownWord
    check MoneroPhrase.parse(
      velvet.replaceWord("velvet", "velociraptor"), moneroEnglishWords
    ).keyHex == velvetKey

  test "without a checksum, words have to be complete":
    let words = velvet.splitWhitespace[0 .. 23].join(" ")
    check MoneroPhrase.parseUnchecked(words, moneroEnglishWords).keyHex == velvetKey
    for other in ["vel", "velve", "velvets", "velociraptor"]:
      check MoneroPhrase.parseUnchecked(
        words.replaceWord("velvet", other), moneroEnglishWords
      ).error == MoneroPhraseError.UnknownWord

  test "the old English list needs complete words":
    # Many share the first four letters, and the checksum uses only those
    var phrase = "love lovely know known knowledge".split(' ')
    while phrase.len < 24:
      phrase.add("eye")
    var keys: seq[string]
    for first in ["love", "lovely"]:
      phrase[0] = first
      keys.add(MoneroPhrase.parseUnchecked(
        phrase.join(" "), moneroEnglishOldWords).keyHex)
    check keys[0] != keys[1]
    phrase[0] = "lovel"
    let words = phrase.join(" ")
    check MoneroPhrase.parseUnchecked(words, moneroEnglishOldWords).error ==
      MoneroPhraseError.UnknownWord
    # With 25 words, the official wallet looks at four letters only. It takes the
    # last word that begins with them, so it opens another wallet for most of these
    # phrases. It never makes them. One here has the right checksum word ("swear",
    # computed with zlib).
    var count = 0
    for v in vectorJson("monero_phrase_other.json").list("monero-oxide"):
      if v.strings("language") == "English (old)":
        for text in withChecksum(v.strings("phrase"), moneroEnglishOldWords):
          count += ord(text.endsWith(" swear"))
          check MoneroPhrase.parse(text, moneroEnglishOldWords).error ==
            MoneroPhraseError.ReadOnlyWordlist
    check:
      count == 1
      MoneroPhrase.fromSpendKey(
        bytes(velvetKey), moneroEnglishOldWords
      ).error == MoneroPhraseError.ReadOnlyWordlist
      MoneroPhrase.generate(randomSource(1), moneroEnglishOldWords).error ==
        MoneroPhraseError.ReadOnlyWordlist

  test "numbers above 32 bits":
    # 1626^3 is larger than 2^32. Numbers in base 1626: 2^32 - 1 is 1624 807 489
    let words = moneroEnglishWords.words
    func phrase(first: string): string =
      first & repeat(" abbey", 21)
    proc triple(digits: array[3, int]): string =
      # Least significant digit first, and each word is the sum of the digits
      [words[digits[0]], words[(digits[0] + digits[1]) mod 1626],
        words[(digits[0] + digits[1] + digits[2]) mod 1626]].join(" ")
    let largest = triple([489, 807, 1624])
    check MoneroPhrase.parseUnchecked(
      phrase(largest), moneroEnglishWords).keyHex == "ffffffff" & repeat("00", 28)
    for digits in [
      [490, 807, 1624], [0, 808, 1624], [0, 0, 1625], [1625, 1625, 1625]]:
      let text = phrase(triple(digits))
      check MoneroPhrase.parseUnchecked(text, moneroEnglishWords).error ==
        MoneroPhraseError.OutOfRange
      var count = 0
      for full in withChecksum(text, moneroEnglishWords):
        let error = MoneroPhrase.parse(full, moneroEnglishWords).error
        if error == MoneroPhraseError.OutOfRange:
          inc count
        else:
          check error == MoneroPhraseError.Checksum
      check count >= 1
    # The last three words are checked too
    check MoneroPhrase.parseUnchecked(
      repeat("abbey ", 21) & triple([0, 0, 1625]), moneroEnglishWords
    ).error == MoneroPhraseError.OutOfRange

  test "Unicode":
    let
      vectors = vectorJson("monero_phrase_other.json")
      spanish = vectors.list("bip_utils")[^1]
      phrase = spanish.strings("phrase")
    check:
      nfd(phrase) != phrase
      MoneroPhrase.parse(nfd(phrase), moneroSpanishWords).keyHex ==
        spanish.strings("key")
      MoneroPhrase.parse(nfd(phrase), moneroSpanishWords)[].phrase == phrase
      MoneroPhrase.parse(phrase.toUpper, moneroSpanishWords).keyHex ==
        spanish.strings("key")
      # Accents matter
      MoneroPhrase.parse(
        phrase.replace("oxígeno", "oxigeno"), moneroSpanishWords
      ).error == MoneroPhraseError.UnknownWord
      MoneroPhrase.parse(velvet & "\xff", moneroEnglishWords).error ==
        MoneroPhraseError.InvalidUtf8
      MoneroPhrase.parseUnchecked("\xed\xa0\x80", moneroEnglishWords).error ==
        MoneroPhraseError.InvalidUtf8
      MoneroPhrase.parse(
        velvet & repeat("\u0301", 40), moneroEnglishWords
      ).error == MoneroPhraseError.TooManyMarks

  test "whitespace":
    let m = MoneroPhrase.parse(
      "\r\n " & velvet.replace(" ", " \t\v\f") & "\n", moneroEnglishWords)
    check:
      m.keyHex == velvetKey
      m[].phrase == velvet

  test "keys of the wrong length":
    for n in [0, 31, 33, 64]:
      check MoneroPhrase.fromSpendKey(newSeq[byte](n)).error ==
        MoneroPhraseError.KeyLength

  test "generation":
    # The keys are less than 2^252
    let m = MoneroPhrase.generate(fixedSource(bytes(repeat("ff", 32))))
    check:
      m.keyHex == repeat("ff", 31) & "0f"
      MoneroPhrase.parse(m[].phrase, moneroEnglishWords).keyHex == m.keyHex
      MoneroPhrase.generate(fixedSource(bytes(velvetKey)))[].phrase == velvet
      MoneroPhrase.generate(fixedSource(bytes(repeat("ff", 31)))).error ==
        MoneroPhraseError.RandomSource
      MoneroPhrase.generate(failingSource).error == MoneroPhraseError.RandomSource
      MoneroPhrase.generate(
        randomSource(1), moneroChineseSimplifiedWords)[].phrase.runeLen == 49

  test "arguments that were never assigned":
    check MoneroPhrase.generate(nil).error == MoneroPhraseError.RandomSource
    expect Defect:
      discard MoneroPhrase.fromSpendKey(bytes(velvetKey), MoneroWordlist.default)
    expect AssertionDefect:
      discard MoneroPhrase.parse(
        repeat("abbey ", 25), MoneroWordlist.default)

  test "words are not shown by accident":
    let m = MoneroPhrase.parse(velvet, moneroEnglishWords)
    check $m[] == "MoneroPhrase"

  test "fuzzing":
    checkTarget(fuzzMoneroPhrase, minAccepted = 500)
