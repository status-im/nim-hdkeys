# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Addresses of Bitcoin Cash as in the
## [cashaddr specification](https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/cashaddr.md).

import std/strutils, results, ./bech32

export results

type
  CashAddrError* {.pure.} = enum
    Character = "text has a character that is not allowed"
    MixedCase = "text has both upper and lower case letters"
    Prefix = "prefix is not valid or is for another chain"
    Length = "text is too long or too short"
    Checksum = "checksum does not match"
    Padding = "data has unused bits that are not zero, or too many of them"
    Version = "version byte has its reserved bit set"
    Kind = "kind of address is not a number from 0 to 15"
    HashSize = "hash does not have the size given in the version byte"

  CashAddress* = object
    kind*: int ## From 0 to 15. 0 is P2PKH and 1 is P2SH.
    hash*: seq[byte]

const
  checksumLen = 8
  maxLen = 112 ## Without the prefix, for a hash of 64 bytes
  hashSizes = [20, 24, 28, 32, 40, 48, 56, 64]
  generator = [
    0x98f2bc8e61'u64, 0x79b76d99e2'u64, 0xf33e5fb3c4'u64, 0xae2eabe2a8'u64,
    0x1e4f43e470'u64]

func add(state: var uint64, value: byte) =
  let top = state shr 35
  state = ((state and 0x07ffffffff'u64) shl 5) xor value
  for i, g in generator:
    if ((top shr i) and 1) == 1:
      state = state xor g

func checksumState(prefix: string, data: openArray[byte]): uint64 =
  var state = 1'u64
  for c in prefix:
    state.add(byte(c) and 31)
  state.add(0)
  for value in data:
    state.add(value)
  state

func encodeCashAddr*(
    prefix: string, kind: int, hash: openArray[byte]
): Result[string, CashAddrError] =
  ## `prefix` is `bitcoincash` for the main network. The result includes it.
  if prefix.len == 0 or
      not prefix.allCharsInSet({'\x21' .. '\x7e'} - {'A' .. 'Z', ':'}):
    return err(CashAddrError.Prefix)
  if kind notin 0 .. 15:
    return err(CashAddrError.Kind)
  let size = hashSizes.find(hash.len)
  if size < 0:
    return err(CashAddrError.HashSize)
  let data = toBase32(@[byte((kind shl 3) or size)] & @hash)
  var
    res = newStringOfCap(prefix.len + 1 + data.len + checksumLen)
    state = checksumState(prefix, data)
  res.add(prefix)
  res.add(':')
  for value in data:
    res.add(base32Char(value))
  for _ in 0 ..< checksumLen:
    state.add(0)
  state = state xor 1
  for i in countdown(checksumLen - 1, 0):
    res.add(base32Char(byte((state shr (5 * i)) and 31)))
  ok(move(res))

func decodeCashAddr*(prefix, s: string): Result[CashAddress, CashAddrError] =
  ## The prefix in the text is optional, since the checksum covers it.
  let text = s.toLowerAscii
  if text != s and s.toUpperAscii != s:
    return err(CashAddrError.MixedCase)
  let start = text.find(':') + 1
  if start > 0 and text[0 ..< start - 1] != prefix:
    return err(CashAddrError.Prefix)
  if text.len - start notin checksumLen .. maxLen:
    return err(CashAddrError.Length)
  var data = newSeqOfCap[byte](text.len - start)
  for i in start ..< text.len:
    let digit = base32Digit(text[i])
    if digit < 0:
      return err(CashAddrError.Character)
    data.add(byte(digit))
  if checksumState(prefix, data) != 1:
    return err(CashAddrError.Checksum)
  data.setLen(data.len - checksumLen)

  let payload = fromBase32(data).valueOr:
    return err(CashAddrError.Padding)
  if payload.len == 0:
    return err(CashAddrError.Length)
  let version = int(payload[0])
  if version >= 0x80:
    return err(CashAddrError.Version)
  if payload.len - 1 != hashSizes[version and 7]:
    return err(CashAddrError.HashSize)
  ok(CashAddress(kind: version shr 3, hash: payload[1 .. ^1]))
