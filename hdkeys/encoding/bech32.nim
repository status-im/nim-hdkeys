# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Bech32 and Bech32m as in
## [BIP-173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) and
## [BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki),
## and the segwit addresses that are built on them.
##
## For public data only, since no buffers are wiped.

import std/strutils, results

export results

type
  Bech32Error* {.pure.} = enum
    Character = "text has a character that is not allowed"
    MixedCase = "text has both upper and lower case letters"
    Prefix = "prefix is missing or not valid"
    Length = "text is too long or too short"
    Checksum = "checksum does not match"
    OtherPrefix = "address has another prefix"
    Version = "witness version is higher than 16"
    Variant = "witness version needs the other kind of checksum"
    Padding = "data has unused bits that are not zero, or too many of them"
    ProgramLength = "witness program has a length that is not allowed"

  Bech32Variant* {.pure.} = enum
    ## The two kinds of checksum
    Bech32
    Bech32m

  Bech32Text* = object
    prefix*: string ## In lower case
    data*: seq[byte] ## Groups of 5 bits, without the checksum
    variant*: Bech32Variant

  WitnessProgram* = object
    version*: int
    program*: seq[byte]

const
  maxLen = 90
  checksumLen = 6
  charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  generator =
    [0x3b6a57b2'u32, 0x26508e6d'u32, 0x1ea119fa'u32, 0x3d4233dd'u32, 0x2a1462b3'u32]
  finalState: array[Bech32Variant, uint32] = [1'u32, 0x2bc830a3'u32]

  digits = block:
    var res: array[char, int8]
    for v in res.mitems:
      v = -1
    for i, c in charset:
      res[c] = int8(i)
    res

func base32Char*(group: byte): char =
  ## Character for a group of 5 bits, also used by cashaddr.
  charset[group]

func base32Digit*(c: char): int =
  ## Value of a lower case character, or -1.
  int(digits[c])

func toBase32*(data: openArray[byte]): seq[byte] =
  ## Split into groups of 5 bits. Zero bits are added at the end if needed.
  var
    res = newSeqOfCap[byte]((data.len * 8 + 4) div 5)
    acc = 0'u32
    bits = 0
  for b in data:
    acc = (acc shl 8) or b
    bits += 8
    while bits >= 5:
      bits -= 5
      res.add(byte((acc shr bits) and 31))
    acc = acc and 0xff
  if bits > 0:
    res.add(byte((acc shl (5 - bits)) and 31))
  move(res)

func fromBase32*(groups: openArray[byte]): Opt[seq[byte]] =
  ## Join groups of 5 bits. Fails if unused bits are not zero, or if there are
  ## more than 4 of them.
  var
    res = newSeqOfCap[byte](groups.len * 5 div 8)
    acc = 0'u32
    bits = 0
  for g in groups:
    acc = (acc shl 5) or g
    bits += 5
    if bits >= 8:
      bits -= 8
      res.add(byte((acc shr bits) and 0xff))
    acc = acc and 0xff
  if bits > 4 or (acc and ((1'u32 shl bits) - 1)) != 0:
    return Opt.none(seq[byte])
  Opt.some(move(res))

func add(state: var uint32, value: byte) =
  let top = state shr 25
  state = ((state and 0x1ffffff) shl 5) xor value
  for i, g in generator:
    if ((top shr i) and 1) == 1:
      state = state xor g

func checksumState(prefix: string, data: openArray[byte]): uint32 =
  var state = 1'u32
  for c in prefix:
    state.add(byte(c) shr 5)
  state.add(0)
  for c in prefix:
    state.add(byte(c) and 31)
  for value in data:
    state.add(value)
  state

func isValidPrefix(prefix: string): bool =
  prefix.len > 0 and prefix.allCharsInSet({'\x21' .. '\x7e'} - {'A' .. 'Z'})

func encodeBech32*(
    prefix: string, data: openArray[byte], variant: Bech32Variant
): Result[string, Bech32Error] =
  ## `data` has groups of 5 bits, see `toBase32`.
  if not prefix.isValidPrefix:
    return err(Bech32Error.Prefix)
  if prefix.len + 1 + data.len + checksumLen > maxLen:
    return err(Bech32Error.Length)
  var
    res = newStringOfCap(prefix.len + 1 + data.len + checksumLen)
    state = checksumState(prefix, data)
  res.add(prefix)
  res.add('1')
  for value in data:
    doAssert value < 32, "groups must have 5 bits"
    res.add(base32Char(value))
  for _ in 0 ..< checksumLen:
    state.add(0)
  state = state xor finalState[variant]
  for i in countdown(checksumLen - 1, 0):
    res.add(base32Char(byte((state shr (5 * i)) and 31)))
  ok(move(res))

func decodeBech32*(s: string): Result[Bech32Text, Bech32Error] =
  if s.len > maxLen:
    return err(Bech32Error.Length)
  if not s.allCharsInSet({'\x21' .. '\x7e'}):
    return err(Bech32Error.Character)
  let text = s.toLowerAscii
  if text != s and s.toUpperAscii != s:
    return err(Bech32Error.MixedCase)
  let pos = text.rfind('1')
  if pos < 1:
    return err(Bech32Error.Prefix)
  if text.len - pos - 1 < checksumLen:
    return err(Bech32Error.Length)
  var res = Bech32Text(
    prefix: text[0 ..< pos], data: newSeqOfCap[byte](text.len - pos - 1))
  for i in pos + 1 ..< text.len:
    let digit = base32Digit(text[i])
    if digit < 0:
      return err(Bech32Error.Character)
    res.data.add(byte(digit))
  let state = checksumState(res.prefix, res.data)
  if state == finalState[Bech32Variant.Bech32]:
    res.variant = Bech32Variant.Bech32
  elif state == finalState[Bech32Variant.Bech32m]:
    res.variant = Bech32Variant.Bech32m
  else:
    return err(Bech32Error.Checksum)
  res.data.setLen(res.data.len - checksumLen)
  ok(move(res))

func variantFor(version: int): Bech32Variant =
  if version == 0: Bech32Variant.Bech32 else: Bech32Variant.Bech32m

func check(w: WitnessProgram): Result[void, Bech32Error] =
  if w.version notin 0 .. 16:
    return err(Bech32Error.Version)
  if w.program.len notin 2 .. 40 or
      (w.version == 0 and w.program.len notin [20, 32]):
    return err(Bech32Error.ProgramLength)
  ok()

func encodeSegwit*(
    prefix: string, version: int, program: openArray[byte]
): Result[string, Bech32Error] =
  ? WitnessProgram(version: version, program: @program).check()
  encodeBech32(prefix, @[byte(version)] & toBase32(program), variantFor(version))

func decodeSegwit*(prefix, s: string): Result[WitnessProgram, Bech32Error] =
  ## `prefix` is `bc` for Bitcoin. Versions that have no meaning yet are
  ## accepted, as BIP-350 asks for.
  let text = ? decodeBech32(s)
  if text.prefix != prefix:
    return err(Bech32Error.OtherPrefix)
  if text.data.len == 0:
    return err(Bech32Error.Length)
  let program = fromBase32(text.data.toOpenArray(1, text.data.high)).valueOr:
    return err(Bech32Error.Padding)
  var res = WitnessProgram(version: int(text.data[0]), program: program)
  ? res.check()
  if text.variant != variantFor(res.version):
    return err(Bech32Error.Variant)
  ok(move(res))
