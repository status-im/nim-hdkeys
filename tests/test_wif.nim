# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  ./helpers, ./fuzzing/targets_hd, ../hdkeys/wif, ../hdkeys/encoding/base58

const
  # From the chain parameters of Bitcoin Core
  mainnet = 128'u8
  testnet = 239'u8 # All test networks

func wif(hex: string): string =
  encodeBase58Check(bytes(hex))

suite "Wallet import format":
  test "vectors of Bitcoin Core":
    let vectors = vectorJson("hd_wif.json")
    check vectors["valid"].len == 16
    for v in vectors["valid"]:
      let
        text = v["wif"].getStr
        isMain = v["chain"].getStr == "main"
        (version, other) = if isMain: (mainnet, testnet) else: (testnet, mainnet)
        res = decodeWif(text, version)[]
      check:
        hex(res.key.data) == v["key"].getStr
        res.compressed == v["compressed"].getBool
        encodeWif(res.key.data, version, res.compressed) == text
        decodeWif(text, other).error == WifError.Version

  test "invalid vectors of Bitcoin Core":
    let vectors = vectorJson("hd_wif.json")
    check vectors["invalid"].len == 70
    for v in vectors["invalid"]:
      let
        text = v["text"].getStr
        error =
          case v["error"].getStr
          of "Checksum": WifError.Checksum
          of "Version": WifError.Version
          else: WifError.Encoding
      checkpoint text
      check:
        decodeWif(text, mainnet).error == error
        decodeWif(text, testnet).error == error

  test "errors":
    const
      # n and n - 1, from SEC 2
      order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
      last = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
      zero = "0000000000000000000000000000000000000000000000000000000000000000"
    check:
      hex(decodeWif(wif("80" & last), mainnet)[].key.data) == last
      hex(decodeWif(wif("80" & last & "01"), mainnet)[].key.data) == last
    for (hex, error) in [
      ("80" & zero, WifError.InvalidKey),
      ("80" & zero & "01", WifError.InvalidKey),
      ("80" & order, WifError.InvalidKey),
      ("80" & order & "01", WifError.InvalidKey),
      ("ef" & last, WifError.Version),
      ("", WifError.Encoding),
      ("80", WifError.Encoding),
      ("80" & last[2 .. ^1], WifError.Encoding),
      ("80" & last & "00", WifError.Encoding),
      ("80" & last & "02", WifError.Encoding),
      ("80" & last & "0101", WifError.Encoding),
    ]:
      checkpoint hex
      check decodeWif(wif(hex), mainnet).error == error
    let text = wif("80" & last)
    check:
      decodeWif(text[0 .. ^2] & "1", mainnet).error == WifError.Checksum
      decodeWif(text[0 .. ^2] & "0", mainnet).error == WifError.Encoding
      decodeWif("", mainnet).error == WifError.Encoding

  test "invalid keys cannot be encoded":
    for size in [0, 31, 32, 33]:
      expect AssertionDefect:
        discard encodeWif(newSeq[byte](size), mainnet)

  test "fuzzing":
    checkTarget(fuzzWif, maxLen = 60, minAccepted = 100)
