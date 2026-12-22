# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

from std/strutils import toUpperAscii
import
  std/[algorithm, unicode],
  nimcrypto/[hmac, pbkdf2],
  unicodedb/[decompositions, properties],
  ../../hdkeys/[bip39, secrets],
  ../../hdkeys/wordlists/[
    bip39_wordlist, chinese_simplified, chinese_traditional, czech, french,
    italian, japanese, korean, portuguese, spanish],
  ../../hdkeys/encoding/base58,
  ../../hdkeys/private/[kdf, normalization],
  ./fuzzing_helpers
from stew/base58 as stew import nil

const
  allWordlists* = [
    englishWords, japaneseWords, koreanWords, spanishWords, chineseSimplifiedWords,
    chineseTraditionalWords, frenchWords, italianWords, czechWords, portugueseWords]
    ## Ordered by BIP-85 language code

  languages* = [
    "english", "japanese", "korean", "spanish", "chinese_simplified",
    "chinese_traditional", "french", "italian", "czech", "portuguese"]
    ## Names in the vector files, in the order of `allWordlists`

proc fuzzSecrets*(data: openArray[byte]): bool =
  ## Any sequence of operations gives the same content as with `seq[byte]`
  var
    f = FuzzInput.init(data)
    secrets: array[3, SecretBytes]
    model: array[3, seq[byte]]
  for _ in 0 ..< data.len div 4:
    let
      op = f.takeBelow(7)
      a = f.takeBelow(3)
      b = f.takeBelow(3)
    case op
    of 0:
      let bytes = f.takeBytes(f.takeBelow(40))
      secrets[a] = SecretBytes.init(bytes)
      model[a] = bytes
    of 1:
      let len = f.takeBelow(40)
      secrets[a] = SecretBytes.init(len)
      model[a] = newSeq[byte](len)
    of 2:
      secrets[a] = secrets[b]
      model[a] = model[b]
    of 3:
      if a != b:
        secrets[a] = move(secrets[b])
        model[a] = move(model[b])
    of 4:
      let len = f.takeBelow(model[a].len + 1)
      secrets[a].shrink(len)
      model[a].setLen(len)
    of 5:
      secrets[a].clear()
      model[a].setLen(0)
    else:
      if model[a].len > 0:
        let i = f.takeBelow(model[a].len)
        secrets[a].data[i] = f.takeByte
        model[a][i] = secrets[a].data[i]
    for i in 0 .. 2:
      doAssert secrets[i].len == model[i].len
      doAssert @(secrets[i].data) == model[i]
      doAssert (secrets[i] == secrets[a]) == (model[i] == model[a])
      result = result or model[i].len > 0

proc fuzzBase58*(data: openArray[byte]): bool =
  ## Agrees with stew in both directions
  if data.len > 700: # Encodes to more than can be decoded
    return false
  let encoded = encodeBase58(data)
  doAssert encoded == stew.encode(stew.Base58, data)
  doAssert seq[byte].decodeBase58(encoded).get() == data
  doAssert seq[byte].decodeBase58Check(encodeBase58Check(data)).get() == data
  let ripple = encodeBase58(data, xrpAlphabet)
  for i, c in ripple:
    doAssert xrpAlphabet.digit(c) == bitcoinAlphabet.digit(encoded[i])
  doAssert seq[byte].decodeBase58(ripple, xrpAlphabet).get() == data

  # The second text has valid characters only
  var digits = text(data)
  for c in digits.mitems:
    if bitcoinAlphabet.digit(c) < 0:
      c = encodeBase58([byte(c) mod 58])[0]
  for s in [text(data), digits]:
    let res = seq[byte].decodeBase58(s)
    var
      bytes = newSeq[byte](s.len + 4)
      size = 0
    let valid = stew.decode(stew.Base58, s, bytes, size) == stew.Base58Status.Success
    doAssert res.isOk == valid
    if valid:
      doAssert res[] == bytes.toOpenArray(0, size - 1)
      doAssert encodeBase58(res[]) == s
    else:
      doAssert res.error == Base58Error.InvalidCharacter
    let secret = SecretBytes.decodeBase58(s)
    doAssert secret.isOk == valid and (not valid or secret[].data == res[])

    let checked = seq[byte].decodeBase58Check(s)
    if checked.isOk:
      doAssert encodeBase58Check(checked[]) == s
  data.len > 0

proc fuzzKdf*(data: openArray[byte]): bool =
  ## Agrees with nimcrypto, for few rounds
  var f = FuzzInput.init(data)

  proc run[H](f: var FuzzInput) =
    let
      key = f.takeBytes(f.takeBelow(300))
      salt = f.takeBytes(f.takeBelow(300))
      rounds = f.takeBelow(4) + 1
      cut = f.takeBelow(salt.len + 1)
    var
      output = newSeq[byte](f.takeBelow(200))
      k: HmacKey[H]
      m: kdf.Hmac[H]
      digest: array[int(H.sizeDigest), byte]
    H.pbkdf2(key, salt, rounds, output)
    doAssert output == H.pbkdf2(key, salt, rounds, output.len)

    k.init(key)
    for _ in 0 ..< 2: # A key can be used again
      m.start(k)
      m.update(salt.toOpenArray(0, cut - 1))
      m.update(salt.toOpenArray(cut, salt.high))
      m.finish(digest)
      doAssert digest == H.hmac(key, salt).data

  if (f.takeByte and 1) == 0:
    run[sha512](f)
  else:
    run[sha256](f)
  data.len > 8

proc isValidUtf8(s: string): bool =
  ## Decodes without any checks and compares with the encoding of the result
  var
    i = 0
    encoded = ""
  while i < s.len:
    let
      first = ord(s[i])
      size =
        if first < 0x80: 1
        elif first < 0xe0: 2
        elif first < 0xf0: 3
        else: 4
    var value = [0, first, first and 0x1f, first and 0x0f, first and 0x07][size]
    if i + size > s.len:
      return false
    for j in 1 ..< size:
      value = (value shl 6) or (ord(s[i + j]) and 0x3f)
    if value > 0x10ffff or value in 0xd800 .. 0xdfff:
      return false
    encoded.add(Rune(value))
    i += size
  encoded == s

proc decompose(r: Rune, res: var seq[Rune]) =
  let c = int(r) - 0xac00
  if c in 0 ..< 11172: # Hangul syllable
    res.add(Rune(0x1100 + c div 588))
    res.add(Rune(0x1161 + c mod 588 div 28))
    if c mod 28 != 0:
      res.add(Rune(0x11a7 + c mod 28))
    return
  var final = true
  for part in r.decomposition:
    final = false
    decompose(part, res)
  if final:
    res.add(r)

proc naiveNfkd(s: string): string =
  ## Without a limit for combining marks
  var
    all: seq[Rune]
    start = 0
  for r in s.runes:
    decompose(r, all)
  for i in 0 .. all.len:
    if i == all.len or all[i].combining == 0:
      # A stable sort of the marks since the last starter
      all.toOpenArray(start, i - 1).sort(
        proc(a, b: Rune): int = cmp(a.combining, b.combining))
      start = i + 1
  $all

proc fuzzNormalization*(data: openArray[byte]): bool =
  ## Either an error or the same as a naive version
  let raw = text(data)
  doAssert (nfkd(raw) == Result[string, NormalizeError].err(
    NormalizeError.InvalidUtf8)) == not isValidUtf8(raw)

  # Text with many characters that interact
  var
    f = FuzzInput.init(data)
    s = ""
  while s.len < data.len:
    let v = f.takeBelow(65536)
    s.add(Rune(
      case f.takeBelow(8)
      of 0: 0x20 + v mod 0x60
      of 1: 0xa0 + v mod 0x500
      of 2: 0x1100 + v mod 0x100
      of 3: 0xac00 + v mod 11172
      of 4: 0x16d60 + v mod 16
      of 5: (if v >= 0xd800: v + 0x2000 else: v)
      else: 0x300 + v mod 0x70))
  let
    decomposed = nfkd(s)
    composed = nfc(s)
  if decomposed.isErr:
    doAssert decomposed.error == NormalizeError.TooManyMarks
    return false
  doAssert decomposed[] == naiveNfkd(s)
  doAssert nfkd(decomposed[]) == decomposed
  if composed.isOk:
    doAssert nfkd(composed[]) == decomposed
    doAssert nfc(composed[]) == composed
    doAssert composed[].len <= 3 * s.len
  s.len > 0

proc fuzzMnemonic*(data: openArray[byte]): bool =
  ## Text that parses has one canonical form. Phrases with one other word are
  ## either rejected for their checksum or kept as they are.
  if data.len == 0:
    return false
  var f = FuzzInput.init(data)
  let
    wordlist = allWordlists[f.takeBelow(allWordlists.len)]
    raw = Mnemonic.parse(text(data), wordlist)
  if raw.isOk:
    doAssert Mnemonic.parse(raw[].phrase, wordlist).get().entropy == raw[].entropy

  let
    entropy = f.takeBytes(16 + 4 * f.takeBelow(5))
    mnemonic = Mnemonic.fromEntropy(entropy, wordlist).get()
    phrase = mnemonic.phrase
    space = if wordlist.ideographicSpace: Rune(0x3000) else: Rune(0x20)
  doAssert Mnemonic.parse(phrase, wordlist).get().entropy.data == entropy
  doAssert Mnemonic.parse(nfc(phrase).get(), wordlist).get().phrase == phrase

  var words = phrase.split(space)
  doAssert words.len == entropy.len div 4 * 3
  let
    changed = f.takeBelow(words.len)
    index = f.takeBelow(2048)
  words[changed] = ""
  for c in wordlist.table.word(index):
    words[changed].add(c)
  doAssert wordlist.table.find(words[changed]) == index

  var other, messy = ""
  for i, word in words:
    if i > 0:
      other.add(space)
    other.add(word)
    messy.add(["", " ", "\t", "\u3000\n", "\u00a0"][f.takeBelow(5)])
    for c in word:
      let upper = (f.takeByte and 1) == 1
      messy.add(if upper: toUpperAscii(c) else: c)
    messy.add([" ", "\r\n", "\u2003"][f.takeBelow(3)])
  let res = Mnemonic.parse(messy, wordlist)
  if res.isErr:
    doAssert res.error == Bip39Error.Checksum
    return false
  doAssert res[].phrase == other
  true

proc fuzzCore*(data: openArray[byte]): bool =
  ## For fuzzers: the first byte selects the target
  if data.len == 0:
    return false
  template rest: untyped = data.toOpenArray(1, data.high)
  case data[0] mod 5
  of 0: fuzzSecrets(rest)
  of 1: fuzzBase58(rest)
  of 2: fuzzKdf(rest)
  of 3: fuzzNormalization(rest)
  else: fuzzMnemonic(rest)
