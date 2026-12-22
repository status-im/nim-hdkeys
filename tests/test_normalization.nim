# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[strutils, unicode], nimcrypto/sha2,
  ./helpers, ./fuzzing/targets_core, ../hdkeys/private/normalization {.all.}

const acute = "\u0301" # Combining class 230

func text(hex: string): string =
  string.fromBytes(bytes(hex))

template checkBoth(s: string, error: NormalizeError) =
  check:
    nfkd(s) == Result[string, NormalizeError].err(error)
    nfc(s) == Result[string, NormalizeError].err(error)

suite "Unicode normalization":
  test "random text agrees with Python":
    let cases = vectorJson("core_normalization.json")["cases"]
    for c in cases:
      let s = text(c[0].getStr)
      check:
        nfc(s).get() == text(c[1].getStr)
        nfkd(s).get() == text(c[2].getStr)
    check cases.len == 200

  test "every single code point agrees with Python":
    let ranges = vectorJson("core_normalization.json")["ranges"]
    var tested = 0
    for r in ranges:
      let (first, last) = (r[0].getInt, r[1].getInt)
      var composed, decomposed: sha256
      composed.init()
      decomposed.init()
      for c in first .. last:
        if c notin 0xd800 .. 0xdfff:
          let s = $Rune(c)
          composed.update(nfc(s).get() & "\n")
          decomposed.update(nfkd(s).get() & "\n")
          inc tested
      check:
        hex(composed.finish().data) == r[2].getStr
        hex(decomposed.finish().data) == r[3].getStr
    check:
      ranges.len == 4
      tested == 0x110000 - 0x800

  test "letters are not combined with the mark of another letter":
    # nim-normalize gives "\u00e0\u0334\u1161" and leaves pairs apart in the
    # second case. Expected values from Python.
    check:
      nfc("a\u0334\u1161\u0300").get() == "a\u0334\u1161\u0300"
      nfc("\u{16d67}".repeat(40)).get() == "\u{16d68}".repeat(20)

  test "Hangul":
    # From the Unicode Standard, chapter 3.12
    check:
      nfkd("\ud4db").get() == "\u1111\u1171\u11b6"
      nfc("\u1111\u1171\u11b6").get() == "\ud4db"
      nfc("\ud4cc\u11b6").get() == "\ud4db"
      # First and last of each kind
      nfc("\u1100\u1161").get() == "\uac00"
      nfc("\u1112\u1175\u11c2").get() == "\ud7a3"
      # Not part of modern syllables
      nfc("\u1113\u1161").get() == "\u1113\u1161"
      nfc("\u1100\u1176").get() == "\u1100\u1176"
      nfc("\uac00\u11a7").get() == "\uac00\u11a7"
      nfc("\uac00\u11c3").get() == "\uac00\u11c3"
      nfc("\uac01\u11a8").get() == "\uac01\u11a8"

  test "ASCII stays as it is":
    var all = ""
    for c in 0 .. 127:
      all.add(char(c))
    check:
      nfkd(all).get() == all
      nfc(all).get() == all
      nfkd("").get() == ""
      nfc("").get() == ""
      isAscii(all)
      not isAscii(all & "\x80")
      not isAscii("\xff" & all)

  test "invalid UTF-8":
    for s in [
        "\x80", "\xbf", # No first byte
        "\xc2", "\xe3\x81", "\xf0\x9f\x98", "a\xc3", "\xc3a", # Incomplete
        "\xc0\x80", "\xc1\xbf", "\xe0\x80\x80", "\xe0\x9f\xbf", # Overlong
        "\xf0\x80\x80\x80", "\xf0\x8f\xbf\xbf",
        "\xed\xa0\x80", "\xed\xbf\xbf", "\xed\xa0\xbd\xed\xb8\x80", # Surrogates
        "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", # Above U+10FFFF
        "\xf8\x88\x80\x80\x80", "\xfc\x84\x80\x80\x80\x80", "\xfe", "\xff",
        "\xc3\xa9\xe9"]:
      checkBoth(s, NormalizeError.InvalidUtf8)
      checkBoth("abc " & s & " def", NormalizeError.InvalidUtf8)
    # The values next to those are valid
    for s in ["\xc2\x80", "\xe0\xa0\x80", "\xed\x9f\xbf", "\xee\x80\x80",
        "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"]:
      check nfkd(s).get() == s

  test "limit for combining marks":
    # Up to 30 marks work anywhere
    for s in ["a", "", "\u00e4", "\ufdfa", "\u3000"]:
      for rest in ["", "b", "\u00e4"]:
        let marks = acute.repeat(30 - (if s == "\u00e4": 1 else: 0))
        check:
          nfkd(s & marks & rest).isOk
          nfc(s & marks & rest).isOk
        checkBoth(s & marks & acute.repeat(3) & rest, NormalizeError.TooManyMarks)
    check:
      nfkd("a" & acute.repeat(30) & "b").get() == "a" & acute.repeat(30) & "b"
      nfc("a" & acute.repeat(30) & "b").get() == "\u00e1" & acute.repeat(29) & "b"
      # One more is possible at the end of the text
      nfkd("a" & acute.repeat(31)).get() == "a" & acute.repeat(31)
    checkBoth("a" & acute.repeat(31) & "b", NormalizeError.TooManyMarks)
    checkBoth("a" & acute.repeat(32), NormalizeError.TooManyMarks)
    checkBoth("a" & acute.repeat(1000), NormalizeError.TooManyMarks)

  test "a joiner in the input is not mistaken for an inserted one":
    let s = "a" & acute.repeat(20) & "\u034f" & acute.repeat(20)
    check:
      nfkd(s).get() == s
      nfkd("\u034f").get() == "\u034f"
    checkBoth("\u034f" & acute.repeat(40), NormalizeError.TooManyMarks)

  test "the input is not changed":
    const constant = "\u00e4\u3000A"
    var variable = constant
    let copy = variable
    discard nfkd(variable)
    discard nfc(constant)
    check:
      variable == copy
      constant == "\xc3\xa4\xe3\x80\x80A"

  test "fuzzing":
    checkTarget(fuzzNormalization, rounds = 1000, minAccepted = 300)
