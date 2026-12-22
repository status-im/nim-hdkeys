# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## [Polyseed](https://github.com/tevador/polyseed), the 16-word phrases that
## several Monero wallets use.
##
## A phrase has 150 random bits, the month in which the wallet was created, and a
## checksum that detects any single wrong word. It can be encrypted with a
## password.
##
## Only seeds for Monero are supported. The official wallet can also combine an
## unencrypted seed with a passphrase, which it calls seed offset. The phrase does
## not show this, and without the passphrase it opens another wallet, which looks
## empty. This library does not support such passphrases.

from std/strutils import toLowerAscii
import
  results, stew/[byteutils, endians2],
  ../private/[kdf, normalization, wipe, wordtable],
  ../secrets,
  ./wordlists/polyseed/[
    chinese_simplified, chinese_traditional, czech, english, french, italian,
    japanese, korean, polyseed_wordlist, portuguese, spanish]

export
  results, secrets, chinese_simplified, chinese_traditional, czech, english,
  french, italian, japanese, korean, portuguese, spanish

type
  PolyseedError* {.pure.} = enum
    Birthday = "birthday must be before 3 March 2107"
    WordCount = "phrase must have 16 words"
    UnknownWord = "phrase has a word that is not in the wordlist"
    Checksum = "checksum of the phrase does not match, or it is for another coin"
    UnsupportedFeatures = "phrase uses features that are not supported"
    Encrypted = "Polyseed is encrypted"
    NotEncrypted = "Polyseed is not encrypted"
    Password = "password is too long or has a NUL character"
    InvalidUtf8 = "text is not valid UTF-8"
    TooManyMarks = "too many combining marks in a row"
    RandomSource = "random source failed"

  Polyseed* = object
    secret: SecretBytes ## 150 bits, the last 6 in a byte of their own, then zeros
    month: uint32 ## Since November 2021
    encrypted: bool

  Indices = array[16, uint16]

const
  secretBits = 150
  randomSize = 19
  secretSize = 32
  firstBirthday = 1635768000'i64 ## 1 November 2021, 12:00 UTC
  monthLength = 2629746'i64 ## Seconds in 1/12 of the average year
  monthBits = 10
  encryptedBit = 1'u32 shl (monthBits + 4)
    ## The other four of the five feature bits are not used
  kdfRounds = 10000
  maxPasswordLen = 575 ## The original library cuts off longer ones

func toPolyseedError(e: NormalizeError): PolyseedError =
  case e
  of NormalizeError.InvalidUtf8: PolyseedError.InvalidUtf8
  of NormalizeError.TooManyMarks: PolyseedError.TooManyMarks

func evaluate(indices: Indices): uint16 =
  ## Value of the polynomial with these coefficients at 2, in the field with 2048
  ## elements and the modulus x^11 + x^2 + 1.
  var res = 0'u16
  for i in countdown(indices.high, 0):
    res = (res shl 1) xor (0x805'u16 * (res shr 10)) xor indices[i]
  res

func secretBit(i: int): tuple[pos, shift: int] =
  ## Position of bit `i`, starting with the most significant one
  if i < 144: (i shr 3, 7 - (i and 7)) else: (18, 149 - i)

func toIndices(p: Polyseed): Indices =
  ## Each word but the first has 10 bits of the secret and one more bit. Seeds for
  ## other coins have a coin number in the second word. For Monero it is zero.
  doAssert p.secret.len == secretSize, "Polyseed was never assigned"
  let extra = p.month or (if p.encrypted: encryptedBit else: 0)
  # `result`, since a variable would leave a copy on the stack
  for i in 0 ..< secretBits:
    let (pos, shift) = secretBit(i)
    result[1 + i div 10] = (result[1 + i div 10] shl 1) or
      ((p.secret.data[pos] shr shift) and 1)
  for i in 1 .. result.high:
    result[i] = (result[i] shl 1) or uint16((extra shr (15 - i)) and 1)
  result[0] = evaluate(result)

func phrase*(p: Polyseed, wordlist: PolyseedWordlist): string =
  ## The words in NFC, for display or backup. All languages stand for the same
  ## seed. Wiping the string is up to the caller.
  var
    indices = p.toIndices
    text = wordlist.table.phrase(
      indices, if wordlist.ideographicSpace: "\u3000" else: " ")
  burnObject(indices)
  # With refc, `expect` and `valueOr` would leave a copy of the string in memory
  var composed = nfc(text)
  burn(text)
  doAssert composed.isOk
  move(composed.get())

func isAmbiguous(p: Polyseed, wordlist: PolyseedWordlist): bool =
  ## Whether the phrase consists of words that are also in another list. Most
  ## software guesses the language and could read it as another seed.
  var indices = p.toIndices
  defer: burnObject(indices)
  template check(other: PolyseedWordlist) =
    if other.name != wordlist.name:
      var known = 0
      for index in indices:
        known += ord(other.find(wordlist.table.word(int(index))) >= 0)
      if known == indices.len:
        return true
  check polyseedEnglishWords
  check polyseedJapaneseWords
  check polyseedKoreanWords
  check polyseedSpanishWords
  check polyseedFrenchWords
  check polyseedItalianWords
  check polyseedCzechWords
  check polyseedPortugueseWords
  check polyseedChineseSimplifiedWords
  check polyseedChineseTraditionalWords
  false

proc generate*(
    T: type Polyseed, rng: RandomSource, birthday: int64,
    wordlist: PolyseedWordlist): Result[Polyseed, PolyseedError] =
  ## A new random seed whose phrase in the given language cannot be mistaken for
  ## another language. `birthday` is the current Unix time. Times before November
  ## 2021 are changed to that month.
  let month = (max(birthday, firstBirthday) - firstBirthday) div monthLength
  if month shr monthBits != 0:
    return err(PolyseedError.Birthday)
  # A second attempt is already rare
  for _ in 0 ..< 100:
    var res = Polyseed(secret: SecretBytes.init(secretSize), month: uint32(month))
    if rng == nil or not rng(res.secret.data.toOpenArray(0, randomSize - 1)):
      break
    res.secret.data[randomSize - 1] = res.secret.data[randomSize - 1] and 0x3f
    if not res.isAmbiguous(wordlist):
      return ok(move(res))
  err(PolyseedError.RandomSource)

func parse*(
    T: type Polyseed, input: string, wordlist: PolyseedWordlist
): Result[Polyseed, PolyseedError] =
  ## Read a phrase. ASCII whitespace and the usual Unicode spaces, such as U+3000,
  ## may separate the words. Letter case is ignored for ASCII letters, and any
  ## Unicode normalization form is accepted.
  ##
  ## Words have to be complete in Chinese, Japanese and Korean. In the other
  ## languages the first four letters are enough, and in French and Spanish
  ## accents may be left out.
  # With refc, `valueOr` would leave a copy of the string in memory
  var normalized = nfkd(input)
  if normalized.isErr:
    return err(toPolyseedError(normalized.error))
  template text(): untyped = normalized.get()
  var indices: Indices
  defer:
    burn(text)
    burnObject(indices)
  for c in text.mitems:
    c = toLowerAscii(c)
  if text.countWords != indices.len:
    return err(PolyseedError.WordCount)
  var i = 0
  for word in text.words:
    let index = wordlist.find(text.toOpenArray(word.first, word.last))
    if index < 0:
      return err(PolyseedError.UnknownWord)
    indices[i] = uint16(index)
    inc i
  if evaluate(indices) != 0:
    return err(PolyseedError.Checksum)

  var
    secret = SecretBytes.init(secretSize)
    extra = 0'u32
  for i in 1 .. indices.high:
    extra = (extra shl 1) or (indices[i] and 1)
  for i in 0 ..< secretBits:
    let (pos, shift) = secretBit(i)
    secret.data[pos] = secret.data[pos] or
      (byte((indices[1 + i div 10] shr (10 - i mod 10)) and 1) shl shift)
  let month = extra and ((1'u32 shl monthBits) - 1)
  if (extra and not encryptedBit) != month:
    return err(PolyseedError.UnsupportedFeatures)
  ok(Polyseed(
    secret: move(secret), month: month, encrypted: extra != month))

func birthday*(p: Polyseed): int64 =
  ## Unix time at which the wallet was created, or up to a month earlier.
  firstBirthday + int64(p.month) * monthLength

func isEncrypted*(p: Polyseed): bool =
  p.encrypted

func toSpendKey*(p: Polyseed): Result[SecretBytes, PolyseedError] =
  ## The 32 bytes from which the spend key is made. They can be larger than the
  ## group order and have to be reduced. An encrypted seed has to be decrypted
  ## first.
  if p.secret.len == 0: # A variable that was never assigned
    return err(PolyseedError.WordCount)
  if p.encrypted:
    return err(PolyseedError.Encrypted)
  # The coin number in bytes 16 to 19 and the features at the end are zero
  let salt = "POLYSEED key\0\xff\xff\xff\0\0\0\0".toBytes &
    @(p.month.toBytesLE) & newSeq[byte](8)
  var key = SecretBytes.init(32)
  sha256.pbkdf2(p.secret.data, salt, kdfRounds, key.data)
  ok(move(key))

func crypt(p: Polyseed, password: string): Result[Polyseed, PolyseedError] =
  if p.secret.len == 0: # A variable that was never assigned
    return err(PolyseedError.WordCount)
  const salt = "POLYSEED mask\0\xff\xff"
  var normalized = nfkd(password)
  if normalized.isErr:
    return err(toPolyseedError(normalized.error))
  template text(): untyped = normalized.get()
  defer: burn(text)
  if text.len > maxPasswordLen or '\0' in text:
    return err(PolyseedError.Password)
  var
    mask = SecretBytes.init(32)
    res = Polyseed(secret: p.secret, month: p.month, encrypted: not p.encrypted)
  sha256.pbkdf2(
    text.toOpenArrayByte(0, text.high),
    salt.toOpenArrayByte(0, salt.high), kdfRounds, mask.data)
  mask.data[randomSize - 1] = mask.data[randomSize - 1] and 0x3f
  for i in 0 ..< randomSize:
    res.secret.data[i] = res.secret.data[i] xor mask.data[i]
  ok(move(res))

func encrypt*(p: Polyseed, password: string): Result[Polyseed, PolyseedError] =
  ## The seed encrypted with a password. Its phrase has the same length. The
  ## official wallet cannot open seeds encrypted with an empty password.
  if p.encrypted:
    return err(PolyseedError.Encrypted)
  crypt(p, password)

func decrypt*(p: Polyseed, password: string): Result[Polyseed, PolyseedError] =
  ## The original seed. A wrong password cannot be detected and gives the seed of
  ## another wallet. The birthday is not encrypted.
  if not p.encrypted:
    return err(PolyseedError.NotEncrypted)
  crypt(p, password)

func `$`*(p: Polyseed): string =
  ## Never shows the words. See `phrase`.
  "Polyseed(" & (if p.encrypted: "encrypted" else: "not encrypted") & ")"
