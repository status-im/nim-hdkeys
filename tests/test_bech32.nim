# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[enumutils, strutils],
  ./helpers, ./fuzzing/targets_addresses,
  ../hdkeys/encoding/bech32

suite "Bech32":
  template vectors(name: string): JsonNode =
    vectorJson("addresses_bech32.json"){name}

  func fromHex(hex: string): string =
    for b in bytes(hex):
      result.add(char(b))

  test "valid text":
    for (name, variant) in [
      ("validBech32", Bech32Variant.Bech32), ("validBech32m", Bech32Variant.Bech32m)]:
      let items = vectors(name)
      check items.len == 7
      for item in items:
        let
          text = item.getStr
          decoded = decodeBech32(text).get()
        check:
          decoded.variant == variant
          encodeBech32(decoded.prefix, decoded.data, variant).get() == text.toLowerAscii

        # As in the official test, change the first character of the data
        let i = text.rfind('1') + 1
        var wrong = text.toLowerAscii
        wrong[i] = base32Char(byte(base32Digit(wrong[i]) xor 1))
        check decodeBech32(wrong).error == Bech32Error.Checksum

  test "invalid text":
    for (name, count) in [("invalidBech32", 12), ("invalidBech32m", 14)]:
      let items = vectors(name)
      check items.len == count
      for item in items:
        check decodeBech32(fromHex(item{0}.getStr)).error.symbolName == item{1}.getStr

  test "valid segwit addresses":
    let items = vectors("validAddresses")
    check items.len == 8
    for item in items:
      let
        text = item{0}.getStr
        script = bytes(item{1}.getStr)
        prefix = text[0 .. 1].toLowerAscii
        decoded = decodeSegwit(prefix, text).get()
      check:
        decoded.version == (if script[0] == 0: 0 else: int(script[0]) - 0x50)
        int(script[1]) == decoded.program.len
        script[2 .. ^1] == decoded.program
        encodeSegwit(prefix, decoded.version, decoded.program).get() ==
          text.toLowerAscii

  test "invalid segwit addresses":
    let items = vectors("invalidAddresses")
    check items.len == 15
    for item in items:
      let
        text = item{0}.getStr
        prefix = text[0 .. 1].toLowerAscii
        expected = item{1}.getStr
      if expected == "OtherPrefix":
        check:
          decodeSegwit("bc", text).error == Bech32Error.OtherPrefix
          decodeSegwit("tb", text).error == Bech32Error.OtherPrefix
      else:
        check decodeSegwit(prefix, text).error.symbolName == expected

  test "witness programs that cannot be encoded":
    let items = vectors("invalidPrograms")
    check items.len == 5
    for item in items:
      check encodeSegwit(
        item{0}.getStr, item{1}.getInt, newSeq[byte](item{2}.getInt)
      ).error.symbolName == item{3}.getStr
    check encodeSegwit("bc", -1, newSeq[byte](20)).error == Bech32Error.Version

  test "limits of prefix and length":
    for prefix in ["", "A", "bC", " ", "a b", "\x7f", "\x80", "\0"]:
      check encodeBech32(prefix, [], Bech32Variant.Bech32).error == Bech32Error.Prefix
    let longest = encodeBech32("a", newSeq[byte](82), Bech32Variant.Bech32)
    check:
      longest.get().len == 90
      decodeBech32(longest.get()).isOk
      encodeBech32("a", newSeq[byte](83), Bech32Variant.Bech32).error ==
        Bech32Error.Length
      encodeSegwit(repeat('a', 30), 0, newSeq[byte](32)).get().len == 90
      encodeSegwit(repeat('a', 31), 0, newSeq[byte](32)).error == Bech32Error.Length

  test "groups with more than 5 bits":
    expect AssertionDefect:
      discard encodeBech32("a", [32'u8], Bech32Variant.Bech32)

  test "fuzzing":
    checkTarget(fuzzBech32, minAccepted = 200)
