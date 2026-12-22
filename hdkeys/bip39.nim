# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Mnemonic phrases as defined in
## [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki).
##
## The language of a phrase is never guessed, since some lists share words. To
## find it, try `Mnemonic.parse` with each list that may apply.

from std/strutils import toLowerAscii
import
  results,
  ./private/[kdf, normalization, wipe, wordtable],
  ./secrets,
  ./wordlists/[bip39_wordlist, english]

export results, secrets, english

type
  Bip39Error* {.pure.} = enum
    EntropyLength = "entropy must have 16, 20, 24, 28 or 32 bytes"
    WordCount = "phrase must have 12, 15, 18, 21 or 24 words"
    UnknownWord = "phrase has a word that is not in the wordlist"
    Checksum = "checksum of the phrase does not match"
    InvalidUtf8 = "text is not valid UTF-8"
    TooManyMarks = "too many combining marks in a row"
    RandomSource = "random source failed"

  Mnemonic* = object
    ## A phrase with a valid checksum.
    entropy: SecretBytes
    text: SecretBytes ## Words in NFKD, separated by one ASCII space
    ideographicSpace: bool

func toBip39Error(e: NormalizeError): Bip39Error =
  case e
  of NormalizeError.InvalidUtf8: Bip39Error.InvalidUtf8
  of NormalizeError.TooManyMarks: Bip39Error.TooManyMarks

func checksum(entropy: openArray[byte]): byte =
  ## The checksum in the most significant bits.
  var
    ctx: sha256
    digest: array[32, byte]
  ctx.init()
  ctx.update(entropy)
  discard ctx.finish(digest)
  let bits = digest[0] and (0xff'u8 shl (8 - entropy.len div 4))
  burnObject(ctx)
  burn(digest)
  burnStack()
  bits

func init(
    T: type Mnemonic, entropy: sink SecretBytes, wordlist: Bip39Wordlist): T =
  let
    last = checksum(entropy.data)
    words = entropy.len div 4 * 3
  var
    text = SecretBytes.init(words * (wordlist.table.maxWordLen + 1))
    pos = 0
  for w in 0 ..< words:
    var index = 0
    for b in w * 11 ..< w * 11 + 11:
      let bits = if b shr 3 < entropy.len: entropy.data[b shr 3] else: last
      index = (index shl 1) or int((bits shr (7 - (b and 7))) and 1)
    if w > 0:
      text.data[pos] = byte(' ')
      inc pos
    for c in wordlist.table.word(index):
      text.data[pos] = byte(c)
      inc pos
  text.shrink(pos)
  T(
    entropy: entropy,
    text: move(text),
    ideographicSpace: wordlist.ideographicSpace)

func fromEntropy*(
    T: type Mnemonic, entropy: openArray[byte],
    wordlist: Bip39Wordlist = englishWords): Result[Mnemonic, Bip39Error] =
  if entropy.len notin [16, 20, 24, 28, 32]:
    return err(Bip39Error.EntropyLength)
  ok(Mnemonic.init(SecretBytes.init(entropy), wordlist))

proc generate*(
    T: type Mnemonic, rng: RandomSource, words = 24,
    wordlist: Bip39Wordlist = englishWords): Result[Mnemonic, Bip39Error] =
  ## A new random phrase.
  if words notin [12, 15, 18, 21, 24]:
    return err(Bip39Error.WordCount)
  var entropy = SecretBytes.init(words div 3 * 4)
  if rng == nil or not rng(entropy.data):
    return err(Bip39Error.RandomSource)
  ok(Mnemonic.init(move(entropy), wordlist))

func parse*(
    T: type Mnemonic, input: string,
    wordlist: Bip39Wordlist = englishWords): Result[Mnemonic, Bip39Error] =
  ## Read a phrase. ASCII whitespace and the usual Unicode spaces, such as U+3000,
  ## may separate the words. Letter case is ignored for ASCII letters, and any
  ## Unicode normalization form is accepted. Words must be complete.
  # With refc, `valueOr` would leave a copy of the string in memory
  var normalized = nfkd(input)
  if normalized.isErr:
    return err(toBip39Error(normalized.error))
  template text(): untyped = normalized.get()
  defer: burn(text)

  var
    bits = SecretBytes.init(34) # 24 words have 264 bits
    count = 0
  for c in text.mitems:
    c = toLowerAscii(c)
  for (first, last) in text.words:
    if count == 24:
      return err(Bip39Error.WordCount)
    let index = wordlist.table.find(text.toOpenArray(first, last))
    if index < 0:
      return err(Bip39Error.UnknownWord)
    for i in 0 ..< 11:
      let b = count * 11 + i
      bits.data[b shr 3] = bits.data[b shr 3] or
        (byte((index shr (10 - i)) and 1) shl (7 - (b and 7)))
    inc count
  if count notin [12, 15, 18, 21, 24]:
    return err(Bip39Error.WordCount)

  let size = count div 3 * 4
  if checksum(bits.data.toOpenArray(0, size - 1)) != bits.data[size]:
    return err(Bip39Error.Checksum)
  bits.shrink(size)
  ok(Mnemonic.init(move(bits), wordlist))

func entropy*(m: Mnemonic): lent SecretBytes =
  m.entropy

func wordCount*(m: Mnemonic): int =
  m.entropy.len div 4 * 3

func phrase*(m: Mnemonic): string =
  ## The words, for display or backup. Wiping the string is up to the caller.
  let space = if m.ideographicSpace: "\u3000" else: " "
  # `result`, since a variable would be copied with refc, and nobody would wipe it
  result = newStringOfCap(m.text.len + m.wordCount * space.len)
  for c in m.text.data:
    if c == byte(' '):
      result.add(space)
    else:
      result.add(char(c))

func `$`*(m: Mnemonic): string =
  ## Never shows the words. See `phrase`.
  "Mnemonic(" & $m.wordCount & " words)"

func seed(
    text: openArray[byte], passphrase: string
): Result[SecretBytes, Bip39Error] =
  const prefix = "mnemonic"
  var normalized = nfkd(passphrase)
  if normalized.isErr:
    return err(toBip39Error(normalized.error))
  var salt = SecretBytes.init(prefix.len + normalized.get().len)
  for i, c in prefix:
    salt.data[i] = byte(c)
  for i, c in normalized.get():
    salt.data[prefix.len + i] = byte(c)
  burn(normalized.get())
  var output = SecretBytes.init(64)
  sha512.pbkdf2(text, salt.data, 2048, output.data)
  ok(move(output))

func toSeed*(m: Mnemonic, passphrase = ""): Result[SecretBytes, Bip39Error] =
  ## The 64-byte seed. Any passphrase gives a valid seed, so a mistyped one
  ## leads to other keys and not to an error.
  if m.wordCount == 0: # A variable that was never assigned
    return err(Bip39Error.WordCount)
  seed(m.text.data, passphrase)

func toSeedUnchecked*(
    sentence: string, passphrase = ""): Result[SecretBytes, Bip39Error] =
  ## The seed for any text, for phrases with a wrong checksum or unknown words
  ## that a wallet already uses. Only Unicode normalization is applied: letter
  ## case and whitespace have to be exactly as in the original.
  var normalized = nfkd(sentence)
  if normalized.isErr:
    return err(toBip39Error(normalized.error))
  defer: burn(normalized.get())
  seed(normalized.get().toOpenArrayByte(0, normalized.get().high), passphrase)
