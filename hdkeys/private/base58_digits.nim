# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Conversion between bytes and Base58 digits, for all variants of Base58.
##
## Works in the buffer for the result, so that there is no other copy of the data
## that would have to be wiped.

type Base58Alphabet* = object
  chars: array[58, byte]
  digits: array[byte, int8]

func init*(T: type Base58Alphabet, chars: string): T =
  ## For use at compile time.
  doAssert chars.len == 58
  var res: Base58Alphabet
  for digit in res.digits.mitems:
    digit = -1
  for i, c in chars:
    res.chars[i] = byte(c)
    res.digits[byte(c)] = int8(i)
  res

func digit*(alphabet: Base58Alphabet, c: char): int =
  ## Value of the character, or -1.
  int(alphabet.digits[byte(c)])

func mulAdd(
    num: var openArray[byte], base: static uint64, factor, summand: uint64
): uint64 =
  ## Multiply a number and add to it. It is given as digits, the most significant
  ## one first. Returns what does not fit.
  var carry = summand
  for i in countdown(num.high, 0):
    carry += uint64(num[i]) * factor
    num[i] = byte(carry mod base)
    carry = carry div base
  carry

func maxDigits*(bytes: int): int =
  ## log(256) / log(58) is a little less than 1.38
  (bytes * 138 + 99) div 100

func maxBytes(digits: int): int =
  ## log(58) / log(256) is a little less than 0.733
  (digits * 733 + 999) div 1000

func addBytes*(digits: var openArray[byte], data: openArray[byte], before = 0) =
  ## Append `data` to a number that consists of `before` bytes so far.
  var pos = 0
  while pos < data.len:
    # With 7 bytes, the product of a digit and the factor fits into 64 bits
    let size = min(7, data.len - pos)
    var chunk = 0'u64
    for b in data.toOpenArray(pos, pos + size - 1):
      chunk = (chunk shl 8) or b
    pos += size
    let used = min(maxDigits(before + pos), digits.len)
    discard digits.toOpenArray(digits.len - used, digits.high).mulAdd(
      58, 1'u64 shl (8 * size), chunk)

func toChars*(digits: var openArray[byte], alphabet: Base58Alphabet) =
  ## Replace each digit with its character.
  for digit in digits.mitems:
    digit = alphabet.chars[digit]

func addChars*(
    data: var openArray[byte], s: openArray[char], alphabet: Base58Alphabet
): bool =
  ## Convert text, which must have no other characters, to a number in `data`,
  ## which must be zero. Returns false if the number does not fit.
  var pos = 0
  while pos < s.len:
    # With 9 characters, the product of a byte and the factor fits into 64 bits
    let size = min(9, s.len - pos)
    var
      chunk = 0'u64
      factor = 1'u64
    for c in s.toOpenArray(pos, pos + size - 1):
      chunk = chunk * 58 + uint64(alphabet.digit(c))
      factor *= 58
    pos += size
    let used = min(maxBytes(pos), data.len)
    if data.toOpenArray(data.len - used, data.high).mulAdd(
        256, factor, chunk) != 0:
      return false
  true
