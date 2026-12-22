# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Base58, plain and with the checksum that Bitcoin uses.
##
## The type of the data tells whether it is secret: functions that take or return
## `SecretBytes` leave no other copies in memory. Pass such a value itself, since
## its `data` counts as public. Wiping text is up to the caller.

from stew/base58 import BTCBase58, XRPBase58, Base58Status, encode, decode
import results, stew/assign2, ../secrets, ../private/hashes

export results, secrets

type Base58Alphabet* = enum
  bitcoinAlphabet
  xrpAlphabet

type Base58Error* {.pure.} = enum
  InvalidCharacter = "text has a character that is not in the Base58 alphabet"
  InvalidLength = "no data has a text of this length"
  Overflow = "a block of the text has a value that is too large"
  TooLong = "text is too long"
  TooShort = "text is too short to have a checksum"
  Checksum = "checksum does not match"

const
  maxBase58Len = 1024 ## The conversion takes quadratic time
  checksumLen = 4

func encode(data, suffix: openArray[byte], alphabet: Base58Alphabet): string =
  var joined = SecretBytes.init(data.len + suffix.len)
  joined.data.toOpenArray(0, data.high).assign(data)
  joined.data.toOpenArray(data.len, joined.len - 1).assign(suffix)
  if alphabet == bitcoinAlphabet: BTCBase58.encode(joined.data)
  else: XRPBase58.encode(joined.data)

func encodeBase58*(data: openArray[byte], alphabet = bitcoinAlphabet): string =
  encode(data, [], alphabet)

func decode(
    s: openArray[char], alphabet: Base58Alphabet, data: var openArray[byte]
): Result[int, Base58Error] =
  if s.len > maxBase58Len:
    return err(Base58Error.TooLong)
  var size = 0
  let status =
    if alphabet == bitcoinAlphabet: BTCBase58.decode(s, data, size)
    else: XRPBase58.decode(s, data, size)
  if status != Base58Status.Success:
    return err(Base58Error.InvalidCharacter)
  ok(size)

func decodeBase58*(
    T: type SecretBytes, s: openArray[char], alphabet = bitcoinAlphabet
): Result[SecretBytes, Base58Error] =
  ## Text of more than 1024 characters is an error.
  var res = SecretBytes.init(min(s.len, maxBase58Len) + 4)
  res.shrink(? decode(s, alphabet, res.data))
  ok(move(res))

func decodeBase58*(
    T: type seq[byte], s: openArray[char], alphabet = bitcoinAlphabet
): Result[seq[byte], Base58Error] =
  ## See above.
  var res = newSeq[byte](min(s.len, maxBase58Len) + 4)
  res.setLen(? decode(s, alphabet, res))
  ok(move(res))

func checksum(data: openArray[byte], secret: bool): array[checksumLen, byte] =
  let hash = doubleSha256(data, secret)
  [hash[0], hash[1], hash[2], hash[3]]

func encodeBase58Check*(
    data: openArray[byte], alphabet = bitcoinAlphabet): string =
  encode(data, checksum(data, secret = false), alphabet)

func encodeBase58Check*(
    data: SecretBytes, alphabet = bitcoinAlphabet): string =
  encode(data.data, checksum(data.data, secret = true), alphabet)

func dataLen(
    data: openArray[byte], secret: bool): Result[int, Base58Error] =
  ## Length of the data without its checksum
  let size = data.len - checksumLen
  if size < 0:
    err(Base58Error.TooShort)
  elif checksum(data.toOpenArray(0, size - 1), secret) !=
      data.toOpenArray(size, data.high):
    err(Base58Error.Checksum)
  else:
    ok(size)

func decodeBase58Check*(
    T: type SecretBytes, s: openArray[char], alphabet = bitcoinAlphabet
): Result[SecretBytes, Base58Error] =
  ## The data without its checksum.
  var res = ? SecretBytes.decodeBase58(s, alphabet)
  res.shrink(? dataLen(res.data, secret = true))
  ok(move(res))

func decodeBase58Check*(
    T: type seq[byte], s: openArray[char], alphabet = bitcoinAlphabet
): Result[seq[byte], Base58Error] =
  ## See above.
  var res = ? seq[byte].decodeBase58(s, alphabet)
  res.setLen(? dataLen(res, secret = false))
  ok(move(res))
