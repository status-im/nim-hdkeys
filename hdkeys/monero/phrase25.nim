# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The 25-word phrases of the official Monero wallet.
##
## A phrase is another way to write the 32 bytes of the spend key, followed by a
## checksum word that repeats one of the others. The language is never guessed,
## since some phrases can be read in more than one and give different keys.
##
## A phrase that was made with a passphrase, which the official wallet calls seed
## offset, is not marked as such. Without the passphrase it opens another wallet,
## which looks empty. This library does not support such passphrases.
##
## All lists but English have to be imported from
## `hdkeys/monero/wordlists/phrase25`.

from std/unicode import toLower
import
  results, stew/[assign2, byteutils, endians2],
  ../private/[normalization, wipe, wordtable],
  ../secrets,
  ./wordlists/phrase25/[english, monero_wordlist]

export results, secrets, english

type
  MoneroPhraseError* {.pure.} = enum
    KeyLength = "key must have 32 bytes"
    ReadOnlyWordlist = "this wordlist is only for reading phrases with 24 words"
    WordCount = "phrase has the wrong number of words"
    UnknownWord = "phrase has a word that is not in the wordlist"
    Checksum = "checksum word of the phrase does not match"
    OutOfRange = "three words of the phrase stand for a number above 2^32 - 1"
    InvalidUtf8 = "text is not valid UTF-8"
    TooManyMarks = "too many combining marks in a row"
    RandomSource = "random source failed"

  MoneroPhrase* = object
    key: SecretBytes
    text: SecretBytes ## Words as in the wordlist, separated by one ASCII space

const
  keySize = 32
  dataWords = 24
  listSize = 1626'u64

func toMoneroPhraseError(e: NormalizeError): MoneroPhraseError =
  case e
  of NormalizeError.InvalidUtf8: MoneroPhraseError.InvalidUtf8
  of NormalizeError.TooManyMarks: MoneroPhraseError.TooManyMarks

func checksumWord(
    indices: openArray[uint16], wordlist: MoneroWordlist): uint16 =
  ## CRC-32 of the first letters of the words selects one of them.
  var crc = high(uint32)
  for index in indices:
    for c in wordlist.prefix(wordlist.table.word(int(index))):
      crc = crc xor byte(c)
      for _ in 0 ..< 8:
        crc = (crc shr 1) xor (0xedb88320'u32 * (crc and 1))
  indices[int((not crc) mod uint32(indices.len))]

func init(
    T: type MoneroPhrase, key: sink SecretBytes, indices: openArray[uint16],
    wordlist: MoneroWordlist): T =
  var
    text = SecretBytes.init(indices.len * (wordlist.table.maxWordLen + 1))
    pos = 0
  for i, index in indices:
    if i > 0:
      text.data[pos] = byte(' ')
      inc pos
    for c in wordlist.table.word(int(index)):
      text.data[pos] = byte(c)
      inc pos
  text.shrink(pos)
  T(key: key, text: move(text))

func fromSpendKey*(
    T: type MoneroPhrase, key: openArray[byte],
    wordlist: MoneroWordlist = moneroEnglishWords
): Result[MoneroPhrase, MoneroPhraseError] =
  ## The phrase for these 32 bytes. The official wallet shows the phrase of the
  ## reduced key, so `key` should be less than the group order.
  if key.len != keySize:
    return err(MoneroPhraseError.KeyLength)
  if wordlist.readOnly:
    return err(MoneroPhraseError.ReadOnlyWordlist)
  var indices: array[dataWords + 1, uint16]
  defer: burnObject(indices)
  for i in 0 ..< dataWords div 3:
    let
      value = uint64(uint32.fromBytesLE(key.toOpenArray(4 * i, 4 * i + 3)))
      a = value mod listSize
      b = (value div listSize + a) mod listSize
      c = (value div (listSize * listSize) + b) mod listSize
    indices[3 * i] = uint16(a)
    indices[3 * i + 1] = uint16(b)
    indices[3 * i + 2] = uint16(c)
  indices[dataWords] =
    checksumWord(indices.toOpenArray(0, dataWords - 1), wordlist)
  ok(MoneroPhrase.init(SecretBytes.init(key), indices, wordlist))

proc generate*(
    T: type MoneroPhrase, rng: RandomSource,
    wordlist: MoneroWordlist = moneroEnglishWords
): Result[MoneroPhrase, MoneroPhraseError] =
  ## A new random phrase.
  var key = SecretBytes.init(keySize)
  if rng == nil or not rng(key.data):
    return err(MoneroPhraseError.RandomSource)
  # Less than 2^252 and so less than the group order, which is larger by a
  # negligible amount. Wallets reduce larger keys and then show another phrase.
  key.data[keySize - 1] = key.data[keySize - 1] and 0x0f
  MoneroPhrase.fromSpendKey(key.data, wordlist)

func read(
    input: string, wordlist: MoneroWordlist, hasChecksum: bool
): Result[MoneroPhrase, MoneroPhraseError] =
  if hasChecksum and wordlist.readOnly:
    # The official wallet looks up four letters here, which many of these words
    # have in common, and opens another wallet
    return err(MoneroPhraseError.ReadOnlyWordlist)
  let count = dataWords + ord(hasChecksum)
  # With refc, `valueOr` would leave a copy of the string in memory
  var normalized = nfc(input)
  if normalized.isErr:
    return err(toMoneroPhraseError(normalized.error))
  var
    lower = toLower(normalized.get())
    indices: array[dataWords + 1, uint16]
  defer:
    burn(normalized.get())
    burn(lower)
    burnObject(indices)
  if lower.countWords != count:
    return err(MoneroPhraseError.WordCount)
  var i = 0
  for word in lower.words:
    let index = wordlist.find(
      lower.toOpenArray(word.first, word.last), whole = not hasChecksum)
    if index < 0:
      return err(MoneroPhraseError.UnknownWord)
    indices[i] = uint16(index)
    inc i
  if hasChecksum and indices[dataWords] !=
      checksumWord(indices.toOpenArray(0, dataWords - 1), wordlist):
    return err(MoneroPhraseError.Checksum)

  var key = SecretBytes.init(keySize)
  for i in 0 ..< dataWords div 3:
    let
      a = uint64(indices[3 * i])
      b = uint64(indices[3 * i + 1])
      c = uint64(indices[3 * i + 2])
      value =
        a + listSize * ((listSize + b - a) mod listSize) +
        listSize * listSize * ((listSize + c - b) mod listSize)
    if value > high(uint32):
      return err(MoneroPhraseError.OutOfRange)
    key.data.toOpenArray(4 * i, 4 * i + 3).assign(uint32(value).toBytesLE)
  ok(MoneroPhrase.init(move(key), indices.toOpenArray(0, count - 1), wordlist))

func parse*(
    T: type MoneroPhrase, input: string, wordlist: MoneroWordlist
): Result[MoneroPhrase, MoneroPhraseError] =
  ## Read a phrase with 25 words. Letter case is ignored, any ASCII whitespace
  ## may separate the words, and letters may be composed or decomposed.
  ##
  ## Only the first letters of a word matter: one in Chinese, three in English
  ## and Japanese, four in other languages. The official wallet ignores the rest
  ## too, and it is not part of the checksum. The old English list only works with
  ## `parseUnchecked`.
  read(input, wordlist, hasChecksum = true)

func parseUnchecked*(
    T: type MoneroPhrase, input: string, wordlist: MoneroWordlist
): Result[MoneroPhrase, MoneroPhraseError] =
  ## Read a phrase with 24 words, which has no checksum. Any wrong word that is
  ## in the list leads to another key. Therefore, all words have to be complete.
  read(input, wordlist, hasChecksum = false)

func toSpendKey*(m: MoneroPhrase): lent SecretBytes =
  ## The 32 bytes of the phrase. They can be larger than the group order, so they
  ## have to be reduced to get the spend key.
  m.key

func phrase*(m: MoneroPhrase): string =
  ## The words, for display or backup. A phrase that was read without checksum
  ## word is shown without it. Wiping the string is up to the caller.
  string.fromBytes(m.text.data)

func `$`*(m: MoneroPhrase): string =
  ## Never shows the words. See `phrase`.
  "MoneroPhrase"
