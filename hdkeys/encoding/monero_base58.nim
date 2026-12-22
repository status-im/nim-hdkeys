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

from stew/base58 import BTCBase58, Base58Status, encode, decode
import results, nimcrypto/keccak, ./base58

export results, Base58Error

const
  fullBlock = 8
  fullTextBlock = 11
  textSizes = [0, 2, 3, 5, 6, 7, 9, 10, 11] ## Characters for 0 to 8 bytes
  checksumLen = 4

func encodeMoneroBase58*(data: openArray[byte]): string =
  let last = textSizes[data.len mod fullBlock]
  var res = newStringOfCap(data.len div fullBlock * fullTextBlock + last)
  for pos in countup(0, data.high, fullBlock):
    let
      size = min(fullBlock, data.len - pos)
      text = BTCBase58.encode(data.toOpenArray(pos, pos + size - 1))
    for _ in text.len ..< textSizes[size]:
      res.add('1')
    res.add(text)
  res

func decodeMoneroBase58*(s: openArray[char]): Result[seq[byte], Base58Error] =
  let last = textSizes.find(s.len mod fullTextBlock)
  if last < 0:
    return err(Base58Error.InvalidLength)
  var
    res = newSeq[byte](s.len div fullTextBlock * fullBlock + last)
    textPos = 0
    overflow = false
  for pos in countup(0, res.high, fullBlock):
    let
      size = min(fullBlock, res.len - pos)
      textSize = textSizes[size]
    var
      buf: array[fullTextBlock + 4, byte]
      used = 0
      start = 0
    if BTCBase58.decode(
        s.toOpenArray(textPos, textPos + textSize - 1), buf, used) !=
        Base58Status.Success:
      return err(Base58Error.InvalidCharacter)
    while start < used and buf[start] == 0:
      inc start
    if used - start > size:
      overflow = true # A wrong character is reported first
    else:
      for i in start ..< used:
        res[pos + size - used + i] = buf[i]
    textPos += textSize
  if overflow:
    return err(Base58Error.Overflow)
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
