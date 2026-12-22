# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Arithmetic modulo 2^255 - 19, copied from nim-libp2p, which ported the "ref10"
## implementation in SUPERCOP. Repeated code was replaced by loops.
##
## SPDX-License-Identifier: Apache-2.0 OR MIT
## Copyright (c) Status Research & Development GmbH
##
## Everything here takes the same time for all values. As in ref10, limbs may have
## up to 1.65 * 2^26 and 1.65 * 2^25 in turn, so up to three results of a
## multiplication may be added or subtracted before the next one.

import stew/staticfor, ./constants, ../wipe

export constants

# The checks of Nim have branches, some of which depend on the values. The limits
# of ref10 rule out an overflow, and lengths are checked at the entry points.
{.push overflowChecks: off, rangeChecks: off, boundChecks: off.}

func load4*(a: openArray[byte], pos: int): int64 =
  ## The caller checks the length.
  int64(a[pos]) or (int64(a[pos + 1]) shl 8) or (int64(a[pos + 2]) shl 16) or
    (int64(a[pos + 3]) shl 24)

func fe0*(h: var Fe) =
  h = default(Fe)

func fe1*(h: var Fe) =
  h = default(Fe)
  h[0] = 1

func feAdd*(h: var Fe, f, g: Fe) =
  for i in 0 ..< 10:
    h[i] = f[i] + g[i]

func feSub*(h: var Fe, f, g: Fe) =
  for i in 0 ..< 10:
    h[i] = f[i] - g[i]

func feNeg*(h: var Fe, f: Fe) =
  for i in 0 ..< 10:
    h[i] = -f[i]

func feCmov*(f: var Fe, g: Fe, b: byte) =
  ## Replace `f` with `g` if `b` is 1. Does nothing if it is 0.
  let mask = cast[int32](0'u32 - uint32(b))
  for i in 0 ..< 10:
    f[i] = f[i] xor ((f[i] xor g[i]) and mask)

type Wide = array[10, int64]

template bits(i: int): int =
  ## Size of limb `i`
  26 - (i and 1)

template firstBit(i: int): int =
  ## Position of limb `i` in the number
  (51 * i + 1) div 2

template carry(t: var Wide, i: static int) =
  ## Move the excess of limb `i`, rounded to the nearest, to the next one
  let c = ashr(t[i] + (1'i64 shl (bits(i) - 1)), bits(i))
  when i == 9:
    t[0] += c * 19
  else:
    t[i + 1] += c
  t[i] -= c shl bits(i)

template reduceProduct(h: var Fe, t: var Wide) =
  t.carry(0)
  t.carry(4)
  t.carry(1)
  t.carry(5)
  t.carry(2)
  t.carry(6)
  t.carry(3)
  t.carry(7)
  t.carry(4)
  t.carry(8)
  t.carry(9)
  t.carry(0)
  for i in 0 ..< 10:
    h[i] = cast[int32](t[i])

func feFromBytes*(h: var Fe, s: openArray[byte]) =
  ## The most significant bit is ignored. The limbs are up to 2^26 and 2^25, as
  ## large as those of a sum of two products.
  doAssert s.len == 32
  staticFor i, 0 ..< 10:
    let limb = load4(s, firstBit(i) div 8) shr (firstBit(i) mod 8)
    h[i] = int32(limb and ((1'i64 shl bits(i)) - 1))

func feToBytes*(s: var openArray[byte], f: Fe) =
  ## The value in the range from 0 to 2^255 - 20.
  doAssert s.len == 32
  var
    h = f
    q = ashr(19 * h[9] + (1'i32 shl 24), 25)
  for i in 0 ..< 10:
    q = ashr(h[i] + q, bits(i))
  h[0] += 19 * q
  for i in 0 ..< 10:
    let c = ashr(h[i], bits(i))
    if i < 9:
      h[i + 1] += c
    h[i] -= c shl bits(i)

  staticFor k, 0 ..< 32:
    let
      i = 16 * k div 51 # The limb with the first bit of this byte
      pos = 8 * k - firstBit(i)
    var v = ashr(h[i], pos)
    if i < 9 and pos + 8 > bits(i):
      v = v or (h[i + 1] shl (bits(i) - pos))
    s[k] = cast[byte](v)

func feMul*(h: var Fe, f, g: Fe) =
  let f0 = f[0]
  let f1 = f[1]
  let f2 = f[2]
  let f3 = f[3]
  let f4 = f[4]
  let f5 = f[5]
  let f6 = f[6]
  let f7 = f[7]
  let f8 = f[8]
  let f9 = f[9]
  let g0 = g[0]
  let g1 = g[1]
  let g2 = g[2]
  let g3 = g[3]
  let g4 = g[4]
  let g5 = g[5]
  let g6 = g[6]
  let g7 = g[7]
  let g8 = g[8]
  let g9 = g[9]
  let g1_19 = 19 * g1
  let g2_19 = 19 * g2
  let g3_19 = 19 * g3
  let g4_19 = 19 * g4
  let g5_19 = 19 * g5
  let g6_19 = 19 * g6
  let g7_19 = 19 * g7
  let g8_19 = 19 * g8
  let g9_19 = 19 * g9
  let f1_2 = 2 * f1
  let f3_2 = 2 * f3
  let f5_2 = 2 * f5
  let f7_2 = 2 * f7
  let f9_2 = 2 * f9
  let f0g0 = int64(f0) * int64(g0)
  let f0g1 = int64(f0) * int64(g1)
  let f0g2 = int64(f0) * int64(g2)
  let f0g3 = int64(f0) * int64(g3)
  let f0g4 = int64(f0) * int64(g4)
  let f0g5 = int64(f0) * int64(g5)
  let f0g6 = int64(f0) * int64(g6)
  let f0g7 = int64(f0) * int64(g7)
  let f0g8 = int64(f0) * int64(g8)
  let f0g9 = int64(f0) * int64(g9)
  let f1g0 = int64(f1) * int64(g0)
  let f1g1_2 = int64(f1_2) * int64(g1)
  let f1g2 = int64(f1) * int64(g2)
  let f1g3_2 = int64(f1_2) * int64(g3)
  let f1g4 = int64(f1) * int64(g4)
  let f1g5_2 = int64(f1_2) * int64(g5)
  let f1g6 = int64(f1) * int64(g6)
  let f1g7_2 = int64(f1_2) * int64(g7)
  let f1g8 = int64(f1) * int64(g8)
  let f1g9_38 = int64(f1_2) * int64(g9_19)
  let f2g0 = int64(f2) * int64(g0)
  let f2g1 = int64(f2) * int64(g1)
  let f2g2 = int64(f2) * int64(g2)
  let f2g3 = int64(f2) * int64(g3)
  let f2g4 = int64(f2) * int64(g4)
  let f2g5 = int64(f2) * int64(g5)
  let f2g6 = int64(f2) * int64(g6)
  let f2g7 = int64(f2) * int64(g7)
  let f2g8_19 = int64(f2) * int64(g8_19)
  let f2g9_19 = int64(f2) * int64(g9_19)
  let f3g0 = int64(f3) * int64(g0)
  let f3g1_2 = int64(f3_2) * int64(g1)
  let f3g2 = int64(f3) * int64(g2)
  let f3g3_2 = int64(f3_2) * int64(g3)
  let f3g4 = int64(f3) * int64(g4)
  let f3g5_2 = int64(f3_2) * int64(g5)
  let f3g6 = int64(f3) * int64(g6)
  let f3g7_38 = int64(f3_2) * int64(g7_19)
  let f3g8_19 = int64(f3) * int64(g8_19)
  let f3g9_38 = int64(f3_2) * int64(g9_19)
  let f4g0 = int64(f4) * int64(g0)
  let f4g1 = int64(f4) * int64(g1)
  let f4g2 = int64(f4) * int64(g2)
  let f4g3 = int64(f4) * int64(g3)
  let f4g4 = int64(f4) * int64(g4)
  let f4g5 = int64(f4) * int64(g5)
  let f4g6_19 = int64(f4) * int64(g6_19)
  let f4g7_19 = int64(f4) * int64(g7_19)
  let f4g8_19 = int64(f4) * int64(g8_19)
  let f4g9_19 = int64(f4) * int64(g9_19)
  let f5g0 = int64(f5) * int64(g0)
  let f5g1_2 = int64(f5_2) * int64(g1)
  let f5g2 = int64(f5) * int64(g2)
  let f5g3_2 = int64(f5_2) * int64(g3)
  let f5g4 = int64(f5) * int64(g4)
  let f5g5_38 = int64(f5_2) * int64(g5_19)
  let f5g6_19 = int64(f5) * int64(g6_19)
  let f5g7_38 = int64(f5_2) * int64(g7_19)
  let f5g8_19 = int64(f5) * int64(g8_19)
  let f5g9_38 = int64(f5_2) * int64(g9_19)
  let f6g0 = int64(f6) * int64(g0)
  let f6g1 = int64(f6) * int64(g1)
  let f6g2 = int64(f6) * int64(g2)
  let f6g3 = int64(f6) * int64(g3)
  let f6g4_19 = int64(f6) * int64(g4_19)
  let f6g5_19 = int64(f6) * int64(g5_19)
  let f6g6_19 = int64(f6) * int64(g6_19)
  let f6g7_19 = int64(f6) * int64(g7_19)
  let f6g8_19 = int64(f6) * int64(g8_19)
  let f6g9_19 = int64(f6) * int64(g9_19)
  let f7g0 = int64(f7) * int64(g0)
  let f7g1_2 = int64(f7_2) * int64(g1)
  let f7g2 = int64(f7) * int64(g2)
  let f7g3_38 = int64(f7_2) * int64(g3_19)
  let f7g4_19 = int64(f7) * int64(g4_19)
  let f7g5_38 = int64(f7_2) * int64(g5_19)
  let f7g6_19 = int64(f7) * int64(g6_19)
  let f7g7_38 = int64(f7_2) * int64(g7_19)
  let f7g8_19 = int64(f7) * int64(g8_19)
  let f7g9_38 = int64(f7_2) * int64(g9_19)
  let f8g0 = int64(f8) * int64(g0)
  let f8g1 = int64(f8) * int64(g1)
  let f8g2_19 = int64(f8) * int64(g2_19)
  let f8g3_19 = int64(f8) * int64(g3_19)
  let f8g4_19 = int64(f8) * int64(g4_19)
  let f8g5_19 = int64(f8) * int64(g5_19)
  let f8g6_19 = int64(f8) * int64(g6_19)
  let f8g7_19 = int64(f8) * int64(g7_19)
  let f8g8_19 = int64(f8) * int64(g8_19)
  let f8g9_19 = int64(f8) * int64(g9_19)
  let f9g0 = int64(f9) * int64(g0)
  let f9g1_38 = int64(f9_2) * int64(g1_19)
  let f9g2_19 = int64(f9) * int64(g2_19)
  let f9g3_38 = int64(f9_2) * int64(g3_19)
  let f9g4_19 = int64(f9) * int64(g4_19)
  let f9g5_38 = int64(f9_2) * int64(g5_19)
  let f9g6_19 = int64(f9) * int64(g6_19)
  let f9g7_38 = int64(f9_2) * int64(g7_19)
  let f9g8_19 = int64(f9) * int64(g8_19)
  let f9g9_38 = int64(f9_2) * int64(g9_19)
  var t {.noinit.}: Wide
  t[0] =
    f0g0 + f1g9_38 + f2g8_19 + f3g7_38 + f4g6_19 + f5g5_38 + f6g4_19 + f7g3_38 +
    f8g2_19 + f9g1_38
  t[1] =
    f0g1 + f1g0 + f2g9_19 + f3g8_19 + f4g7_19 + f5g6_19 + f6g5_19 + f7g4_19 + f8g3_19 +
    f9g2_19
  t[2] =
    f0g2 + f1g1_2 + f2g0 + f3g9_38 + f4g8_19 + f5g7_38 + f6g6_19 + f7g5_38 + f8g4_19 +
    f9g3_38
  t[3] =
    f0g3 + f1g2 + f2g1 + f3g0 + f4g9_19 + f5g8_19 + f6g7_19 + f7g6_19 + f8g5_19 +
    f9g4_19
  t[4] =
    f0g4 + f1g3_2 + f2g2 + f3g1_2 + f4g0 + f5g9_38 + f6g8_19 + f7g7_38 + f8g6_19 +
    f9g5_38
  t[5] =
    f0g5 + f1g4 + f2g3 + f3g2 + f4g1 + f5g0 + f6g9_19 + f7g8_19 + f8g7_19 + f9g6_19
  t[6] =
    f0g6 + f1g5_2 + f2g4 + f3g3_2 + f4g2 + f5g1_2 + f6g0 + f7g9_38 + f8g8_19 + f9g7_38
  t[7] =
    f0g7 + f1g6 + f2g5 + f3g4 + f4g3 + f5g2 + f6g1 + f7g0 + f8g9_19 + f9g8_19
  t[8] =
    f0g8 + f1g7_2 + f2g6 + f3g5_2 + f4g4 + f5g3_2 + f6g2 + f7g1_2 + f8g0 + f9g9_38
  t[9] = f0g9 + f1g8 + f2g7 + f3g6 + f4g5 + f5g4 + f6g3 + f7g2 + f8g1 + f9g0
  h.reduceProduct(t)

func feSq(h: var Fe, f: Fe, twice: static bool) =
  let f0 = f[0]
  let f1 = f[1]
  let f2 = f[2]
  let f3 = f[3]
  let f4 = f[4]
  let f5 = f[5]
  let f6 = f[6]
  let f7 = f[7]
  let f8 = f[8]
  let f9 = f[9]
  let f0_2 = 2 * f0
  let f1_2 = 2 * f1
  let f2_2 = 2 * f2
  let f3_2 = 2 * f3
  let f4_2 = 2 * f4
  let f5_2 = 2 * f5
  let f6_2 = 2 * f6
  let f7_2 = 2 * f7
  let f5_38 = 38 * f5
  let f6_19 = 19 * f6
  let f7_38 = 38 * f7
  let f8_19 = 19 * f8
  let f9_38 = 38 * f9
  let f0f0 = int64(f0) * int64(f0)
  let f0f1_2 = int64(f0_2) * int64(f1)
  let f0f2_2 = int64(f0_2) * int64(f2)
  let f0f3_2 = int64(f0_2) * int64(f3)
  let f0f4_2 = int64(f0_2) * int64(f4)
  let f0f5_2 = int64(f0_2) * int64(f5)
  let f0f6_2 = int64(f0_2) * int64(f6)
  let f0f7_2 = int64(f0_2) * int64(f7)
  let f0f8_2 = int64(f0_2) * int64(f8)
  let f0f9_2 = int64(f0_2) * int64(f9)
  let f1f1_2 = int64(f1_2) * int64(f1)
  let f1f2_2 = int64(f1_2) * int64(f2)
  let f1f3_4 = int64(f1_2) * int64(f3_2)
  let f1f4_2 = int64(f1_2) * int64(f4)
  let f1f5_4 = int64(f1_2) * int64(f5_2)
  let f1f6_2 = int64(f1_2) * int64(f6)
  let f1f7_4 = int64(f1_2) * int64(f7_2)
  let f1f8_2 = int64(f1_2) * int64(f8)
  let f1f9_76 = int64(f1_2) * int64(f9_38)
  let f2f2 = int64(f2) * int64(f2)
  let f2f3_2 = int64(f2_2) * int64(f3)
  let f2f4_2 = int64(f2_2) * int64(f4)
  let f2f5_2 = int64(f2_2) * int64(f5)
  let f2f6_2 = int64(f2_2) * int64(f6)
  let f2f7_2 = int64(f2_2) * int64(f7)
  let f2f8_38 = int64(f2_2) * int64(f8_19)
  let f2f9_38 = int64(f2) * int64(f9_38)
  let f3f3_2 = int64(f3_2) * int64(f3)
  let f3f4_2 = int64(f3_2) * int64(f4)
  let f3f5_4 = int64(f3_2) * int64(f5_2)
  let f3f6_2 = int64(f3_2) * int64(f6)
  let f3f7_76 = int64(f3_2) * int64(f7_38)
  let f3f8_38 = int64(f3_2) * int64(f8_19)
  let f3f9_76 = int64(f3_2) * int64(f9_38)
  let f4f4 = int64(f4) * int64(f4)
  let f4f5_2 = int64(f4_2) * int64(f5)
  let f4f6_38 = int64(f4_2) * int64(f6_19)
  let f4f7_38 = int64(f4) * int64(f7_38)
  let f4f8_38 = int64(f4_2) * int64(f8_19)
  let f4f9_38 = int64(f4) * int64(f9_38)
  let f5f5_38 = int64(f5) * int64(f5_38)
  let f5f6_38 = int64(f5_2) * int64(f6_19)
  let f5f7_76 = int64(f5_2) * int64(f7_38)
  let f5f8_38 = int64(f5_2) * int64(f8_19)
  let f5f9_76 = int64(f5_2) * int64(f9_38)
  let f6f6_19 = int64(f6) * int64(f6_19)
  let f6f7_38 = int64(f6) * int64(f7_38)
  let f6f8_38 = int64(f6_2) * int64(f8_19)
  let f6f9_38 = int64(f6) * int64(f9_38)
  let f7f7_38 = int64(f7) * int64(f7_38)
  let f7f8_38 = int64(f7_2) * int64(f8_19)
  let f7f9_76 = int64(f7_2) * int64(f9_38)
  let f8f8_19 = int64(f8) * int64(f8_19)
  let f8f9_38 = int64(f8) * int64(f9_38)
  let f9f9_38 = int64(f9) * int64(f9_38)
  var t {.noinit.}: Wide
  t[0] = f0f0 + f1f9_76 + f2f8_38 + f3f7_76 + f4f6_38 + f5f5_38
  t[1] = f0f1_2 + f2f9_38 + f3f8_38 + f4f7_38 + f5f6_38
  t[2] = f0f2_2 + f1f1_2 + f3f9_76 + f4f8_38 + f5f7_76 + f6f6_19
  t[3] = f0f3_2 + f1f2_2 + f4f9_38 + f5f8_38 + f6f7_38
  t[4] = f0f4_2 + f1f3_4 + f2f2 + f5f9_76 + f6f8_38 + f7f7_38
  t[5] = f0f5_2 + f1f4_2 + f2f3_2 + f6f9_38 + f7f8_38
  t[6] = f0f6_2 + f1f5_4 + f2f4_2 + f3f3_2 + f7f9_76 + f8f8_19
  t[7] = f0f7_2 + f1f6_2 + f2f5_2 + f3f4_2 + f8f9_38
  t[8] = f0f8_2 + f1f7_4 + f2f6_2 + f3f5_4 + f4f4 + f9f9_38
  t[9] = f0f9_2 + f1f8_2 + f2f7_2 + f3f6_2 + f4f5_2
  when twice:
    for v in t.mitems:
      v += v
  h.reduceProduct(t)

func feSq*(h: var Fe, f: Fe) =
  feSq(h, f, twice = false)

func feSq2*(h: var Fe, f: Fe) =
  ## 2 * f^2
  feSq(h, f, twice = true)

func feSqTimes(h: var Fe, f: Fe, n: int) =
  ## f^(2^n)
  feSq(h, f)
  for _ in 1 ..< n:
    feSq(h, h)

func feInvert*(outfe: var Fe, z: Fe) =
  var t0, t1, t2, t3: Fe
  feSq(t0, z)
  feSqTimes(t1, t0, 2)
  feMul(t1, z, t1)
  feMul(t0, t0, t1)
  feSq(t2, t0)
  feMul(t1, t1, t2)
  feSqTimes(t2, t1, 5)
  feMul(t1, t2, t1)
  feSqTimes(t2, t1, 10)
  feMul(t2, t2, t1)
  feSqTimes(t3, t2, 20)
  feMul(t2, t3, t2)
  feSqTimes(t2, t2, 10)
  feMul(t1, t2, t1)
  feSqTimes(t2, t1, 50)
  feMul(t2, t2, t1)
  feSqTimes(t3, t2, 100)
  feMul(t2, t3, t2)
  feSqTimes(t2, t2, 50)
  feMul(t1, t2, t1)
  feSqTimes(t1, t1, 5)
  feMul(outfe, t1, t0)
  burnObject(t0)
  burnObject(t1)
  burnObject(t2)
  burnObject(t3)

func fePow22523*(outfe: var Fe, z: Fe) =
  ## z^((2^255 - 19 - 5) / 8), for square roots
  var t0, t1, t2: Fe
  feSq(t0, z)
  feSqTimes(t1, t0, 2)
  feMul(t1, z, t1)
  feMul(t0, t0, t1)
  feSq(t0, t0)
  feMul(t0, t1, t0)
  feSqTimes(t1, t0, 5)
  feMul(t0, t1, t0)
  feSqTimes(t1, t0, 10)
  feMul(t1, t1, t0)
  feSqTimes(t2, t1, 20)
  feMul(t1, t2, t1)
  feSqTimes(t1, t1, 10)
  feMul(t0, t1, t0)
  feSqTimes(t1, t0, 50)
  feMul(t1, t1, t0)
  feSqTimes(t2, t1, 100)
  feMul(t1, t2, t1)
  feSqTimes(t1, t1, 50)
  feMul(t0, t1, t0)
  feSqTimes(t0, t0, 2)
  feMul(outfe, t0, z)

func feIsNegative*(f: Fe): byte =
  ## The sign that is stored in encoded points
  var s: array[32, byte]
  feToBytes(s, f)
  s[0] and 1

func feIsZero*(f: Fe): bool =
  var
    s: array[32, byte]
    bits = 0'u8
  feToBytes(s, f)
  for b in s:
    bits = bits or b
  bits == 0
