# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Unicode normalization of phrases and passphrases.

from std/unicode import Rune, add, runes
import
  results, normalize, stew/utfutils, unicodedb/[compositions, properties], ./wipe

export results

type NormalizeError* {.pure.} = enum
  InvalidUtf8 = "text is not valid UTF-8"
  TooManyMarks = "too many combining marks in a row"

func isAscii(s: openArray[char]): bool =
  var bits = 0'u8
  for c in s:
    bits = bits or byte(c)
  bits < 0x80

func joiners(s: string): int =
  ## Number of U+034F COMBINING GRAPHEME JOINER
  var count = 0
  for i in 1 ..< s.len:
    if s[i - 1] == '\xcd' and s[i] == '\x8f':
      inc count
  count

template decomposed(
    s: string, runes: untyped, growth: int): Result[string, NormalizeError] =
  if isAscii(s):
    ok(s)
  elif not validateUtf8(s):
    err(NormalizeError.InvalidUtf8)
  else:
    # Reserve the space, since growing the string leaves parts of it in memory
    var res = newStringOfCap(s.len * growth)
    {.cast(noSideEffect), cast(gcsafe).}:
      for r in runes(s):
        res.add(r)
    if joiners(res) != joiners(s):
      # nim-normalize works on a small buffer and splits longer runs of marks by
      # inserting a joiner. Other software does not, so the text would lead to
      # different keys.
      burn(res)
      err(NormalizeError.TooManyMarks)
    else:
      ok(move(res))

func composite(a, b: Rune, res: var Rune): bool =
  ## Whether the pair has a composed form
  let (x, y) = (int(a), int(b))
  if x in 0x1100 .. 0x1112 and y in 0x1161 .. 0x1175:
    # Hangul: leading consonant and vowel
    res = Rune(0xac00 + ((x - 0x1100) * 21 + y - 0x1161) * 28)
    true
  elif x in 0xac00 .. 0xd7a3 and (x - 0xac00) mod 28 == 0 and
      y in 0x11a8 .. 0x11c2:
    # Hangul: trailing consonant
    res = Rune(x + y - 0x11a7)
    true
  else:
    composition(res, a, b)

func nfkd*(s: string): Result[string, NormalizeError] =
  ## Fails if there are more than about 30 combining marks in a row.
  s.decomposed(toNFKD, growth = 11)

func nfc*(s: string): Result[string, NormalizeError] =
  ## Has the same limit as `nfkd`.
  ##
  ## Does not use `toNFC`, which combines a letter with a mark that belongs to
  ## another one, and misses some pairs in long runs.
  if isAscii(s):
    return ok(s)
  # `result`, since a variable would be copied with refc, and nobody would wipe it
  result = s.decomposed(toNFD, growth = 3)
  if result.isErr:
    return

  # Definition D117 in chapter 3 of the Unicode Standard
  var
    text = newSeqOfCap[Rune](result.get().len)
    starter = -1 ## Position of the last starter
    lastClass = 0 ## Combining class of the last character
  for r in result.get().runes:
    let class = combining(r)
    var composed: Rune
    if starter >= 0 and (starter == text.high or lastClass < class) and
        composite(text[starter], r, composed):
      text[starter] = composed
      continue
    if class == 0:
      starter = text.len
    lastClass = class
    text.add(r)
  burn(result.get())
  for r in text:
    result.get().add(r) # Never longer than the decomposed text
  secureZero(addr text[0], text.len * sizeof(Rune))
