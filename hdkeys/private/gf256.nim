# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Arithmetic in GF(256) with the polynomial of AES, x^8 + x^4 + x^3 + x + 1.

func gfMul*(a, b: byte): byte =
  ## The product, without branches or table lookups that depend on the values.
  var
    a = a
    res = 0'u8
  for i in 0 ..< 8:
    res = res xor (a and (0'u8 - ((b shr i) and 1)))
    a = (a shl 1) xor (0x1b'u8 and (0'u8 - (a shr 7)))
  res

func gfInv*(a: byte): byte =
  ## The inverse, computed as `a^254`. For 0 the result is 0.
  var
    square = a
    res = 1'u8
  for _ in 0 ..< 7:
    square = gfMul(square, square)
    res = gfMul(res, square)
  res
