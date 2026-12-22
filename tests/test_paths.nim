# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import ./helpers, ./fuzzing/targets_paths, ../hdkeys/paths

suite "Derivation paths":
  test "valid paths":
    for (text, canonical, absolute) in [
      ("m", "m", true),
      ("m/0", "m/0", true),
      ("m/44'/60h/0H/0/2147483647", "m/44'/60'/0'/0/2147483647", true),
      ("0/1'", "0/1'", false),
      ("007", "7", false),
      ("2147483647'", "2147483647'", false),
    ]:
      let path = HdPath.parse(text)
      check:
        path.isOk
        $path[] == canonical
        path[].isAbsolute == absolute

  test "syntax errors":
    for text in [
      "", "/", "m/", "M", "M/0", "mm", "m0", "/0", "0/", "0//1", "m//0", " 0", "0 ",
      "m/ 0", "-1", "+1", "0''", "0'h", "'", "h", "m'", "0x1", "1.0", "m/m", "0/m",
      "0\0", "\xc2\xb2", "1_000", "*", "0-3"]:
      check HdPath.parse(text) == Result[HdPath, HdError].err(HdError.PathSyntax)

  test "numbers from 2^31 are rejected, marked as hardened or not":
    for text in [
      "2147483648", "2147483648'", "4294967295", "4294967296", "4294967296'",
      "18446744073709551616", "18446744073709551617",
      "99999999999999999999999999999999999999999"]:
      check HdPath.parse(text).error == HdError.PathNumber

  test "hardened numbers":
    check:
      hardened(0) == 0x80000000'u32
      hardened(0x7fffffff'u32) == high(uint32)
    for index in [0x80000000'u32, high(uint32)]:
      expect AssertionDefect:
        discard hardened(index)

  test "length limit":
    var text = "m"
    for _ in 0 ..< 255:
      text.add("/1")
    check:
      HdPath.parse(text).get().len == 255
      HdPath.parse(text & "/1").error == HdError.PathTooLong
      HdPath.init(newSeq[uint32](256)).error == HdError.PathTooLong

  test "fuzzing":
    checkTarget(fuzzPath, maxLen = 1200, minAccepted = 400)
