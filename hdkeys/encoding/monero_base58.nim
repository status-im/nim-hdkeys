# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The variant of Base58 that Monero uses for addresses.
##
## The data is converted in blocks of 8 bytes to 11 characters, so the length of
## the text depends only on the length of the data. Not for secrets.

import results, nimcrypto/keccak, ./base58, ../private/base58_digits

export results, Base58Error

const
  fullBlock = 8
  fullTextBlock = 11
  textSizes = [0, 2, 3, 5, 6, 7, 9, 10, 11] ## Characters for 0 to 8 bytes
  checksumLen = 4

func encodeMoneroBase58*(data: openArray[byte]): string =
  let last = textSizes[data.len mod fullBlock]
  var
    res = newString(data.len div fullBlock * fullTextBlock + last)
    textPos = 0
  for pos in countup(0, data.high, fullBlock):
    let
      size = min(fullBlock, data.len - pos)
      textSize = textSizes[size]
    res.toOpenArrayByte(textPos, textPos + textSize - 1).addBytes(
      data.toOpenArray(pos, pos + size - 1))
    textPos += textSize
  res.toOpenArrayByte(0, res.high).toChars(bitcoinAlphabet)
  res

func decodeMoneroBase58*(s: openArray[char]): Result[seq[byte], Base58Error] =
  let last = textSizes.find(s.len mod fullTextBlock)
  if last < 0:
    return err(Base58Error.InvalidLength)
  for c in s:
    if bitcoinAlphabet.digit(c) < 0:
      return err(Base58Error.InvalidCharacter)
  var
    res = newSeq[byte](s.len div fullTextBlock * fullBlock + last)
    textPos = 0
  for pos in countup(0, res.high, fullBlock):
    let textSize = min(fullTextBlock, s.len - textPos)
    if not res.toOpenArray(pos, min(pos + fullBlock, res.len) - 1).addChars(
        s.toOpenArray(textPos, textPos + textSize - 1), bitcoinAlphabet):
      return err(Base58Error.Overflow)
    textPos += textSize
  ok(move(res))

func checksum(data: openArray[byte]): array[checksumLen, byte] =
  let hash = keccak256.digest(data).data
  [hash[0], hash[1], hash[2], hash[3]]

func encodeMoneroBase58Check*(data: openArray[byte]): string =
  encodeMoneroBase58(@data & @(checksum(data)))

func decodeMoneroBase58Check*(
    s: openArray[char]): Result[seq[byte], Base58Error] =
  ## The data without its checksum. Never empty.
  var res = ? decodeMoneroBase58(s)
  let size = res.len - checksumLen
  if size <= 0:
    return err(Base58Error.TooShort)
  if res.toOpenArray(size, res.high) != checksum(res.toOpenArray(0, size - 1)):
    return err(Base58Error.Checksum)
  res.setLen(size)
  ok(move(res))
