# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.
{.push raises: [], gcsafe.}

{.used.}

import
  std/[os, strutils],
  ./fuzzing/targets_monero_phrases,
  ./helpers,
  ../hdkeys/monero/polyseed

const listDir = currentSourcePath.parentDir.parentDir / "hdkeys"

type Parsed = Result[Polyseed, PolyseedError]

proc listOf(language: string): PolyseedWordlist =
  for list in polyseedLists:
    if list.name == language:
      return list
  raiseAssert "unknown language " & language

proc words(list: PolyseedWordlist): seq[string] =
  ## Read from the file
  let
    name = list.name.toLowerAscii.multiReplace(("(", ""), (")", ""), (" ", "_"))
    dir =
      if name in ["japanese", "spanish", "czech"]: "monero/wordlists/polyseed"
      else: "wordlists"
  try:
    readFile(listDir / dir / name & ".txt").splitLines()[0 .. ^2]
  except IOError as e:
    raiseAssert "cannot read wordlist: " & e.msg

proc number(node: JsonNode, name: string): int64 =
  try:
    node[name].getBiggestInt
  except KeyError:
    raiseAssert "no " & name

proc errorOf(status: string): PolyseedError =
  case status
  of "WordCount": PolyseedError.WordCount
  of "UnknownWord": PolyseedError.UnknownWord
  of "Checksum": PolyseedError.Checksum
  of "UnsupportedFeatures": PolyseedError.UnsupportedFeatures
  else: raiseAssert "unknown status " & status

proc generated(v: JsonNode, list: PolyseedWordlist): Parsed =
  Polyseed.generate(
    fixedSource(bytes(v.strings("random"))), v.number("time"), list)

func keyHex(p: Parsed): string =
  let key = p[].toSpendKey
  key[].data.hex

proc firstOf(cases: seq[JsonNode], language: string): JsonNode =
  for v in cases:
    if v.strings("language") == language:
      return v
  raiseAssert "no case for " & language

func normalized(phrase: string): string =
  ## Independent of the normalization form and the kind of space
  nfd(phrase.replace("\u3000", " "))

func abandon(list: PolyseedWordlist): Polyseed =
  ## The first possible seed
  var secret: array[19, byte]
  Polyseed.parse(
    polyseedWords(polyseedIndices(secret, 0, 0), list).join(" "), list)[]

const
  phrase =
    "raven tail swear infant grief assist regular lamp duck valid someone " &
    "little harsh puppy airport language"

suite "Polyseed":
  test "official vectors":
    let
      vectors = vectorJson("polyseed_official.json")
      seeds = vectors.list("seeds")
      phrases = vectors.list("phrases")
    check:
      seeds.len == 2
      phrases.len == 16
    for v in seeds:
      let
        list = listOf(v.strings("language"))
        p = generated(v, list)
        time = v.number("time")
      check:
        p[].phrase(list).normalized == v.strings("phrase").normalized
        p[].birthday <= time
        p[].birthday + 2630000 > time
        not p[].isEncrypted
    for v in phrases:
      let
        list = listOf(v.strings("language"))
        p = Polyseed.parse(v.strings("phrase"), list)
      if v.strings("status") == "Ok":
        # The phrases of one language are ways to write the same seed
        let original =
          if v.strings("name") in ["es_mult", "zh_mult"]: v
          else: phrases.firstOf(list.name)
        check p[].phrase(list) ==
          Polyseed.parse(original.strings("phrase"), list)[].phrase(list)
      else:
        check p.error == errorOf(v.strings("status"))

  test "seeds recorded from the original library":
    let seeds = vectorJson("polyseed_reference.json").list("seeds")
    check seeds.len == 20
    for v in seeds:
      let
        list = listOf(v.strings("language"))
        p = generated(v, list)
        password = v.strings("password")
        encrypted = p[].encrypt(password)
      check:
        v.number("birthday") == p[].birthday
        p[].phrase(list) == v.strings("phrase")
        p.keyHex == v.strings("key")
        encrypted[].phrase(list) == v.strings("encrypted")
        encrypted[].isEncrypted
        encrypted[].birthday == p[].birthday
      let parsed = Polyseed.parse(v.strings("encrypted"), list)
      check:
        parsed[].isEncrypted
        parsed[].toSpendKey.error == PolyseedError.Encrypted
        parsed[].encrypt(password).error == PolyseedError.Encrypted
        parsed[].phrase(list) == v.strings("encrypted")
      let decrypted = parsed[].decrypt(password)
      check:
        not decrypted[].isEncrypted
        decrypted[].birthday == p[].birthday
        decrypted[].phrase(list) == v.strings("phrase")
        decrypted.keyHex == v.strings("key")

  test "changed phrases, compared with the original library":
    let
      vectors = vectorJson("polyseed_reference.json")
      seeds = vectors.list("seeds")
      changed = vectors.list("changed")
    check changed.len == 230
    var accepted = 0
    for v in changed:
      checkpoint(v.strings("language") & ", " & v.strings("what"))
      let
        list = listOf(v.strings("language"))
        p = Polyseed.parse(v.strings("phrase"), list)
      if v.strings("status") == "Ok":
        inc accepted
        check p[].phrase(list) == seeds.firstOf(list.name).strings("phrase")
      else:
        check p.error == errorOf(v.strings("status"))
    check accepted == 80

  test "phrases that other lists have too are not generated":
    let shared = vectorJson("polyseed_reference.json").list("shared")
    check shared.len == 9
    let good = "dd76e7359a0ded37cd0ff0f3c829a5ae016733"
    for v in shared:
      let
        list = listOf(v.strings("language"))
        random = v.strings("random")
        time = v.number("time")
      # The other language knows all words, but they may have a wrong checksum
      check:
        Polyseed.parse(v.strings("phrase"), list)[].phrase(list) ==
          v.strings("phrase")
        Polyseed.parse(
          v.strings("phrase"), listOf(v.strings("other"))
        ).errorOr(PolyseedError.Checksum) == PolyseedError.Checksum
      let p = Polyseed.generate(fixedSource(bytes(random & good)), time, list)
      check:
        p[].phrase(list) ==
          Polyseed.generate(fixedSource(bytes(good)), time, list)[].phrase(list)
        Polyseed.generate(fixedSource(bytes(random)), time, list).error ==
          PolyseedError.RandomSource
      # A source that is stuck does not lead to an endless loop
      proc stuck(data: var openArray[byte]): bool {.raises: [], gcsafe.} =
        for i, b in bytes(random):
          data[i] = b
        true
      check Polyseed.generate(stuck, time, list).error ==
        PolyseedError.RandomSource

  test "vectors of other implementations":
    let
      vectors = vectorJson("polyseed_other.json")
      monero = vectors.list("monero")
      oxide = vectors.list("monero-oxide")
      oxideKey = vectors.list("monero-oxide-key")
      oxideFeatures = vectors.list("monero-oxide-features")
      bipUtils = vectors.list("bip_utils")
      coins = vectors.list("bip_utils-coins")
      encrypted = vectors.list("bip_utils-encrypted")
    check:
      monero.len == 1
      oxide.len == 11
      oxideKey.len == 1
      oxideFeatures.len == 1
      bipUtils.len == 7
      coins.len == 2
      encrypted.len == 6
    check Polyseed.parse(
      monero[0].strings("phrase"), polyseedEnglishWords
    )[].birthday == monero[0].number("birthday")
    for v in oxide & bipUtils:
      let
        list = listOf(v.strings("language"))
        p = Polyseed.parse(v.strings("phrase"), list)
        g = generated(v, list)
      check:
        p[].phrase(list) == g[].phrase(list)
        p[].birthday == g[].birthday
        abs(p[].birthday - v.number("time")) < 2629746
      if "key" in v:
        check p.keyHex == v.strings("key")
    check:
      Polyseed.parse(
        oxideKey[0].strings("phrase"), polyseedEnglishWords
      ).keyHex == oxideKey[0].strings("key")
      Polyseed.parse(
        oxideFeatures[0].strings("phrase"), polyseedEnglishWords
      ).error == PolyseedError.UnsupportedFeatures
    for v in coins:
      check Polyseed.parse(
        v.strings("phrase"), polyseedEnglishWords
      ).error == PolyseedError.Checksum
    for v in encrypted:
      let
        list = listOf(v.strings("language"))
        p = Polyseed.parse(v.strings("phrase"), list)
        e = Polyseed.parse(v.strings("encrypted"), list)
        password = v.strings("password")
      check:
        p[].encrypt(password)[].phrase(list) == e[].phrase(list)
        e[].decrypt(password)[].phrase(list) == p[].phrase(list)

  test "every word of every list":
    check polyseedLists.len == 10
    let english = polyseedEnglishWords.words
    for list in polyseedLists:
      let words = list.words
      check words.len == 2048
      for start in countup(0, 2047, 10):
        # The last ten words can be any. Those before stand for feature bits.
        var indices: array[16, int]
        for i in 0 ..< 10:
          indices[6 + i] = (start + i) mod 2048
        for i in countdown(15, 1):
          indices[0] = indices[0] xor indices[i]
          indices[0] = indices[0] * 2
          if indices[0] >= 2048:
            indices[0] = indices[0] xor 2053
        var text, inEnglish, short: seq[string]
        for i in indices:
          text.add(words[i])
          inEnglish.add(english[i])
          short.add(if letters(words[i]).len > 4: letters(words[i])[0 .. 3]
                    else: words[i])
        let p = Polyseed.parse(text.join(" "), list)
        check:
          p[].phrase(list).normalized == text.join(" ").normalized
          p[].phrase(polyseedEnglishWords) == inEnglish.join(" ")
        if list.hasShortForms:
          check Polyseed.parse(short.join(" "), list)[].phrase(list) ==
            p[].phrase(list)

  test "one wrong word is always noticed":
    let words = phrase.splitWhitespace
    for position in 0 .. 15:
      for other in ["abandon", "ability", "able", "zoo", "zone", "language"]:
        var changed = words
        if changed[position] != other:
          changed[position] = other
          check Polyseed.parse(
            changed.join(" "), polyseedEnglishWords
          ).error == PolyseedError.Checksum

  test "feature bits":
    let secret = bytes("dd76e7359a0ded37cd0ff0f3c829a5ae016733")
    for features in 0 .. 31:
      let
        words = polyseedWords(
          polyseedIndices(secret, features, 1), polyseedEnglishWords).join(" ")
        p = Polyseed.parse(words, polyseedEnglishWords)
      case features
      of 0:
        check:
          words == phrase
          not p[].isEncrypted
          p[].decrypt("password").error == PolyseedError.NotEncrypted
      of 16:
        check:
          p[].isEncrypted
          p[].toSpendKey.error == PolyseedError.Encrypted
      else:
        check p.error == PolyseedError.UnsupportedFeatures

  test "short forms and accents":
    let
      list = polyseedSpanishWords
      p = Polyseed.parse(
        "eje fin parte célebre tabú pestaña lienzo puma " &
        "prisión hora regalo lengua existir lápiz lote sonoro", list)
      shown = p[].phrase(list)
    for (word, other, ok) in [
      ("tabú", "tabu", true), ("tabú", "tab", false), ("tabú", "tabus", false),
      ("tabú", "tàbu", true), ("eje", "ej", false), ("eje", "ejes", false),
      ("pestaña", "pest", true), ("pestaña", "pestana", true),
      ("pestaña", "pestanas", false), ("pestaña", "pesta", true),
      ("pestaña", "pesto", false), ("pestaña", "pes", false),
      ("pestaña", "\u0301", false)]:
      let other = Polyseed.parse(shown.replaceWord(word, other), list)
      if ok:
        check other[].phrase(list) == shown
      else:
        check other.error == PolyseedError.UnknownWord
    # Lists without accents do not ignore other characters
    check Polyseed.parse(
      phrase.replaceWord("raven", "rav\u0301en"), polyseedEnglishWords
    ).error == PolyseedError.UnknownWord
    # Words in other scripts have to be complete
    let japanese = abandon(polyseedJapaneseWords).phrase(polyseedJapaneseWords)
    check:
      Polyseed.parse(japanese, polyseedJapaneseWords).isOk
      Polyseed.parse(
        japanese[0 .. ^4], polyseedJapaneseWords
      ).error == PolyseedError.UnknownWord

  test "letter case and whitespace":
    for text in [
      phrase.toUpperAscii, "\t\r\n " & phrase.replace(" ", "\v\f \u3000") & "\n"]:
      check Polyseed.parse(
        text, polyseedEnglishWords)[].phrase(polyseedEnglishWords) == phrase

  test "text that is not Unicode":
    check:
      Polyseed.parse(phrase & "\xff", polyseedEnglishWords).error ==
        PolyseedError.InvalidUtf8
      Polyseed.parse(
        phrase & "\u0301".repeat(40), polyseedEnglishWords
      ).error == PolyseedError.TooManyMarks

  test "birthday":
    const first = firstPolyseedBirthday
    let list = polyseedEnglishWords
    proc birthdayFor(time: int64): Result[int64, PolyseedError] =
      let p = ? Polyseed.generate(randomSource(1), time, list)
      # Not changed by writing it down
      check Polyseed.parse(p.phrase(list), list)[].birthday == p.birthday
      ok(p.birthday)
    for time in [low(int64), -1, 0, first - 1, first, first + 2629745]:
      check birthdayFor(time)[] == first
    check:
      birthdayFor(first + 2629746)[] == first + 2629746
      birthdayFor(4328627903)[] == first + 1023'i64 * 2629746
      birthdayFor(4328627904).error == PolyseedError.Birthday
      birthdayFor(high(int64)).error == PolyseedError.Birthday

  test "passwords":
    let
      list = polyseedEnglishWords
      p = Polyseed.parse(phrase, list)[]
      encrypted = p.encrypt("\u00e9 \u212b")[]
    check:
      # The same text in another normalization form
      encrypted.decrypt("e\u0301 \u00c5")[].phrase(list) == phrase
      p.encrypt("a".repeat(575)).isOk
    # A wrong password gives another seed
    let other = encrypted.decrypt("e")
    check:
      not other[].isEncrypted
      other[].phrase(list) != phrase
      Polyseed.parse(other[].phrase(list), list).isOk
    for (password, error) in [
      ("a".repeat(576), PolyseedError.Password),
      ("\u00e9".repeat(192), PolyseedError.Password),
      ("password\0", PolyseedError.Password),
      ("\xc3", PolyseedError.InvalidUtf8),
      ("a" & "\u0301".repeat(40), PolyseedError.TooManyMarks)]:
      check:
        p.encrypt(password).error == error
        encrypted.decrypt(password).error == error
        # Whether there is something to do is checked first
        encrypted.encrypt(password).error == PolyseedError.Encrypted
        p.decrypt(password).error == PolyseedError.NotEncrypted

  test "random sources that fail":
    for list in polyseedLists:
      check Polyseed.generate(failingSource, 0, list).error ==
        PolyseedError.RandomSource
    check Polyseed.generate(
      fixedSource(newSeq[byte](18)), 0, polyseedEnglishWords
    ).error == PolyseedError.RandomSource

  test "a seed that was never assigned has no key":
    check:
      Polyseed.default.toSpendKey().error == PolyseedError.WordCount
      Polyseed.default.encrypt("a").error == PolyseedError.WordCount
    expect AssertionDefect:
      discard Polyseed.default.phrase(polyseedEnglishWords)

  test "arguments that were never assigned":
    let list = polyseedEnglishWords
    check Polyseed.generate(nil, 0, list).error == PolyseedError.RandomSource
    let p = Polyseed.generate(randomSource(1), 0, list).get()
    expect AssertionDefect:
      discard p.phrase(PolyseedWordlist.default)
    expect AssertionDefect:
      discard Polyseed.parse(p.phrase(list), PolyseedWordlist.default)

  test "words are not shown by accident":
    let p = Polyseed.parse(phrase, polyseedEnglishWords)[]
    check:
      $p == "Polyseed(not encrypted)"
      $p.encrypt("password")[] == "Polyseed(encrypted)"

  test "fuzzing":
    checkTarget(fuzzPolyseed, minAccepted = 100)
