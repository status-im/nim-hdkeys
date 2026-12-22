# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

from std/strutils import join, splitWhitespace
from std/unicode import toUpper, toLower, runeSubStr
import
  normalize,
  ../../hdkeys/monero/[phrase25, polyseed],
  ../../hdkeys/monero/wordlists/phrase25/[
    chinese_simplified, dutch, english_old, esperanto, french, german, italian,
    japanese, lojban, portuguese, russian, spanish],
  ../../hdkeys/private/wordtable,
  ./fuzzing_helpers

const
  moneroLists* = [
    moneroChineseSimplifiedWords, moneroDutchWords, moneroEnglishWords,
    moneroEnglishOldWords, moneroEsperantoWords, moneroFrenchWords,
    moneroGermanWords, moneroItalianWords, moneroJapaneseWords,
    moneroLojbanWords, moneroPortugueseWords, moneroRussianWords,
    moneroSpanishWords]
  polyseedLists* = [
    polyseedEnglishWords, polyseedJapaneseWords, polyseedKoreanWords,
    polyseedSpanishWords, polyseedFrenchWords, polyseedItalianWords,
    polyseedCzechWords, polyseedPortugueseWords, polyseedChineseSimplifiedWords,
    polyseedChineseTraditionalWords]

  firstPolyseedBirthday* = 1635768000'i64
  polyseedMonth = 2629746'i64

func toText(word: openArray[char]): string =
  for c in word:
    result.add(c)

func nfc*(s: string): string =
  {.cast(noSideEffect), cast(gcsafe).}:
    toNFC(s)

func nfd*(s: string): string =
  {.cast(noSideEffect), cast(gcsafe).}:
    toNFD(s)

func prefixLen*(list: MoneroWordlist): int =
  case list.name
  of "Chinese (Simplified)": 1
  of "English", "Japanese": 3
  else: 4

func moneroWords(key: openArray[byte], list: MoneroWordlist): seq[string] =
  ## The words for a key, without the checksum word. Each word is the sum of the
  ## digits so far, in base 1626.
  for i in countup(0, key.len - 4, 4):
    var
      value = 0'u64
      sum = 0'u64
    for j in countdown(3, 0):
      value = value * 256 + key[i + j]
    for _ in 0 ..< 3:
      sum += value mod 1626
      value = value div 1626
      result.add(toText(list.table.word(int(sum mod 1626))))

proc fuzzMoneroPhrase*(data: openArray[byte]): bool =
  ## Raw text never crashes, valid phrases have one canonical form, and the
  ## tolerated spellings give the same key
  var f = FuzzInput.init(data)
  let
    list = moneroLists[f.takeBelow(moneroLists.len)]
    style = f.takeByte
    position = f.takeBelow(24)
    otherWord = f.takeBelow(1626)
    raw = text(f.takeRest)

  let full = MoneroPhrase.parse(raw, list)
  if full.isOk:
    doAssert MoneroPhrase.parse(full[].phrase, list)[].phrase == full[].phrase
  let short = MoneroPhrase.parseUnchecked(raw, list)
  if short.isOk:
    doAssert MoneroPhrase.parseUnchecked(
      short[].phrase, list)[].phrase == short[].phrase

  var key: array[32, byte]
  for i in 0 ..< min(raw.len, key.len):
    key[i] = byte(raw[i])
  var words = moneroWords(key, list)
  let unchecked = MoneroPhrase.parseUnchecked(words.join(" "), list)
  doAssert unchecked[].toSpendKey.data == key
  doAssert unchecked[].phrase == words.join(" ")

  let phrase = MoneroPhrase.fromSpendKey(key, list)
  if list.readOnly:
    doAssert phrase.error == MoneroPhraseError.ReadOnlyWordlist
    return true
  let canonical = phrase[].phrase
  doAssert canonical.splitWhitespace[0 .. 23] == words
  words = canonical.splitWhitespace

  proc restyled(words: seq[string]): string =
    for word in words:
      var w = word
      if (style and 1) != 0:
        w = w.runeSubStr(0, list.prefixLen)
      if (style and 2) != 0:
        w = toUpper(w)
      if (style and 4) != 0:
        w = nfd(w)
      result.add(if (style and 8) != 0: "\t \n" else: " ")
      result.add(w)

  let parsed = MoneroPhrase.parse(restyled(words), list)
  doAssert parsed[].toSpendKey.data == key
  doAssert parsed[].phrase == canonical

  let changed = toText(list.table.word(otherWord))
  if changed != words[position]:
    words[position] = changed
    let other = MoneroPhrase.parse(restyled(words), list)
    if other.isOk:
      doAssert other[].toSpendKey.data != key
    else:
      doAssert other.error in
        [MoneroPhraseError.Checksum, MoneroPhraseError.OutOfRange]
  true

func gfMul(a, b: int): int =
  ## Schoolbook multiplication in the field with 2048 elements
  for i in 0 ..< 11:
    if ((b shr i) and 1) != 0:
      result = result xor (a shl i)
  for i in countdown(20, 11):
    if ((result shr i) and 1) != 0:
      result = result xor (0b100000000101 shl (i - 11))

func polyseedIndices*(
    secret: openArray[byte], features, month: int): array[16, int] =
  ## Word numbers of the phrase, step by step as in the description
  var bits: seq[int]
  for i, b in secret:
    for j in countdown(if i == 18: 5 else: 7, 0):
      bits.add((int(b) shr j) and 1)
  for i in countdown(4, 0):
    bits.insert((features shr i) and 1, (4 - i) * 11 + 10)
  for i in countdown(9, 0):
    bits.insert((month shr i) and 1, (14 - i) * 11 + 10)
  doAssert bits.len == 15 * 11
  for i, bit in bits:
    result[1 + i div 11] = result[1 + i div 11] * 2 + bit
  var power = 1
  for i in 1 .. 15:
    power = gfMul(power, 2)
    result[0] = result[0] xor gfMul(power, result[i])

func polyseedWords*(
    indices: openArray[int], list: PolyseedWordlist): seq[string] =
  for index in indices:
    result.add(toText(list.table.word(index)))

func letters*(word: string): string =
  ## Without accents
  for c in word:
    if c < '\x80':
      result.add(c)

func hasShortForms*(list: PolyseedWordlist): bool =
  list.name in ["English", "Spanish", "French", "Italian", "Czech", "Portuguese"]

func hasAccents(list: PolyseedWordlist): bool =
  list.name in ["Spanish", "French"]

proc fuzzPolyseed*(data: openArray[byte]): bool =
  ## Raw text never crashes, valid phrases have one canonical form, the tolerated
  ## spellings give the same seed, and no wrong word goes unnoticed
  var f = FuzzInput.init(data)
  let
    list = polyseedLists[f.takeBelow(polyseedLists.len)]
    style = f.takeByte
    features = f.takeBelow(32) and not (int(f.takeByte) and 15)
    month = f.takeBelow(1024)
    position = f.takeBelow(16)
    otherWord = f.takeBelow(2048)
    rest = f.takeRest
    raw = Polyseed.parse(text(rest), list)
  if raw.isOk:
    let canonical = raw[].phrase(list)
    doAssert Polyseed.parse(canonical, list)[].phrase(list) == canonical

  var secret: array[19, byte]
  for i in 0 ..< min(rest.len, secret.len):
    secret[i] = rest[i]
  secret[18] = secret[18] and 0x3f
  let indices = polyseedIndices(secret, features, month)
  var words = polyseedWords(indices, list)

  proc restyled(words: seq[string]): string =
    for word in words:
      var w = word
      if list.hasAccents and (style and 1) != 0:
        w = letters(w)
      if list.hasShortForms and (style and 2) != 0:
        w = w.runeSubStr(0, 4 + int(style shr 6))
        if letters(w).len < 4:
          w = word
      if (style and 4) != 0:
        w = nfc(w)
      if (style and 8) != 0:
        w = toUpper(w)
      result.add(
        if (style and 16) != 0: "\u3000" elif (style and 32) != 0: "\n\t" else: " ")
      result.add(w)

  let parsed = Polyseed.parse(restyled(words), list)
  if (features and 15) != 0:
    doAssert parsed.error == PolyseedError.UnsupportedFeatures
    return false
  let seed = parsed[]
  doAssert seed.birthday == firstPolyseedBirthday + month * polyseedMonth
  doAssert seed.isEncrypted == (features == 16)
  doAssert seed.phrase(list) ==
    nfc(words.join(if list.name == "Japanese": "\u3000" else: " "))
  for other in [polyseedEnglishWords, polyseedJapaneseWords]:
    doAssert Polyseed.parse(
      seed.phrase(other), other)[].phrase(list) == seed.phrase(list)

  if otherWord != indices[position]:
    words[position] = toText(list.table.word(otherWord))
    doAssert Polyseed.parse(
      restyled(words), list).error == PolyseedError.Checksum
  true
