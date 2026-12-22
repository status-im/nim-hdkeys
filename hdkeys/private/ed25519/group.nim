# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Points of ed25519. Based on nim-libp2p, which ported the "ref10"
## implementation in SUPERCOP.
##
## SPDX-License-Identifier: Apache-2.0 OR MIT
## Copyright (c) Status Research & Development GmbH
##
## New here are `geFromBytes`, `geScalarMult`, `geScalarMultVartime` for one
## point, `geIsInSubgroup`, and `basePrecomp` instead of the table of ref10.
## Functions that may get secrets wipe their temporary values. Their results still
## have to be wiped by the caller, because projective coordinates tell something
## about the scalar.

import ./field, ../wipe

export constants

# As in `field`, the checks of Nim would add branches
{.push overflowChecks: off, rangeChecks: off, boundChecks: off.}

func geAdd*(r: var GeP1P1, p: GeP3, q: GeCached) =
  var t0: Fe
  feAdd(r.x, p.y, p.x)
  feSub(r.y, p.y, p.x)
  feMul(r.z, r.x, q.yplusx)
  feMul(r.y, r.y, q.yminusx)
  feMul(r.t, q.t2d, p.t)
  feMul(r.x, p.z, q.z)
  feAdd(t0, r.x, r.x)
  feSub(r.x, r.z, r.y)
  feAdd(r.y, r.z, r.y)
  feAdd(r.z, t0, r.t)
  feSub(r.t, t0, r.t)
  burnObject(t0)

func geSub(r: var GeP1P1, p: GeP3, q: GeCached) =
  var t0: Fe
  feAdd(r.x, p.y, p.x)
  feSub(r.y, p.y, p.x)
  feMul(r.z, r.x, q.yminusx)
  feMul(r.y, r.y, q.yplusx)
  feMul(r.t, q.t2d, p.t)
  feMul(r.x, p.z, q.z)
  feAdd(t0, r.x, r.x)
  feSub(r.x, r.z, r.y)
  feAdd(r.y, r.z, r.y)
  feSub(r.z, t0, r.t)
  feAdd(r.t, t0, r.t)

func geMadd(r: var GeP1P1, p: GeP3, q: GePrecomp) =
  var t0: Fe
  feAdd(r.x, p.y, p.x)
  feSub(r.y, p.y, p.x)
  feMul(r.z, r.x, q.yplusx)
  feMul(r.y, r.y, q.yminusx)
  feMul(r.t, q.xy2d, p.t)
  feAdd(t0, p.z, p.z)
  feSub(r.x, r.z, r.y)
  feAdd(r.y, r.z, r.y)
  feAdd(r.z, t0, r.t)
  feSub(r.t, t0, r.t)
  burnObject(t0)

func geP1P1toP2*(r: var GeP2, p: GeP1P1) =
  feMul(r.x, p.x, p.t)
  feMul(r.y, p.y, p.z)
  feMul(r.z, p.z, p.t)

func geP1P1toP3*(r: var GeP3, p: GeP1P1) =
  feMul(r.x, p.x, p.t)
  feMul(r.y, p.y, p.z)
  feMul(r.z, p.z, p.t)
  feMul(r.t, p.x, p.y)

func geP2dbl*(r: var GeP1P1, p: GeP2 | GeP3) =
  var t0: Fe
  feSq(r.x, p.x)
  feSq(r.z, p.y)
  feSq2(r.t, p.z)
  feAdd(r.y, p.x, p.y)
  feSq(t0, r.y)
  feAdd(r.y, r.z, r.x)
  feSub(r.z, r.z, r.x)
  feSub(r.x, t0, r.y)
  feSub(r.t, r.t, r.z)
  burnObject(t0)

func geP3ToCached*(r: var GeCached, p: GeP3) =
  feAdd(r.yplusx, p.y, p.x)
  feSub(r.yminusx, p.y, p.x)
  r.z = p.z
  feMul(r.t2d, p.t, D2Const)

func geToBytes*(s: var openArray[byte], h: GeP2 | GeP3) =
  ## The encoding of RFC 8032
  var recip, x, y: Fe
  feInvert(recip, h.z)
  feMul(x, h.x, recip)
  feMul(y, h.y, recip)
  feToBytes(s, y)
  s[31] = s[31] xor (feIsNegative(x) shl 7)
  burnObject(recip)

func geFromBytes*(h: var GeP3, s: openArray[byte]): bool =
  ## Decode a public point. As in Monero, the encoding must be the one that
  ## `geToBytes` returns. The point can be the identity or have a small order,
  ## see `geIsInSubgroup`. Not constant time.
  doAssert s.len == 32
  var
    u, v, v3, vxx, check: Fe
    canonical: array[32, byte]

  feFromBytes(h.y, s)
  feToBytes(canonical, h.y)
  canonical[31] = canonical[31] or (s[31] and 0x80)
  if canonical != s:
    return false # y is not less than 2^255 - 19

  # x^2 = u / v, where u = y^2 - 1 and v = d y^2 + 1
  fe1(h.z)
  feSq(u, h.y)
  feMul(v, u, DConst)
  feSub(u, u, h.z)
  feAdd(v, v, h.z)

  # x = u v^3 (u v^7)^((q - 5) / 8)
  feSq(v3, v)
  feMul(v3, v3, v)
  feSq(h.x, v3)
  feMul(h.x, h.x, v)
  feMul(h.x, h.x, u)
  fePow22523(h.x, h.x)
  feMul(h.x, h.x, v3)
  feMul(h.x, h.x, u)

  feSq(vxx, h.x)
  feMul(vxx, vxx, v)
  feSub(check, vxx, u)
  if not feIsZero(check):
    feAdd(check, vxx, u)
    if not feIsZero(check):
      return false # not on the curve
    feMul(h.x, h.x, SqrTm1)

  if feIsNegative(h.x) != (s[31] shr 7):
    if feIsZero(h.x):
      return false # zero has no sign
    feNeg(h.x, h.x)

  feMul(h.t, h.x, h.y)
  true

func geIsIdentity(p: GeP2 | GeP3): bool =
  # No other point has y = 1, but (0, -1) has x = 0 as well
  var diff: Fe
  feSub(diff, p.y, p.z)
  feIsZero(diff)

func equal(a, b: byte): byte =
  ## 1 if equal, else 0
  byte((uint32(a xor b) - 1) shr 31)

func setIdentity(t: var GePrecomp) =
  fe1(t.yplusx)
  fe1(t.yminusx)
  fe0(t.xy2d)

func setIdentity(t: var GeCached) =
  fe1(t.yplusx)
  fe1(t.yminusx)
  fe1(t.z)
  fe0(t.t2d)

func setIdentity(h: var GeP2) =
  fe0(h.x)
  fe1(h.y)
  fe1(h.z)

func setIdentity(h: var GeP3) =
  fe0(h.x)
  fe1(h.y)
  fe1(h.z)
  fe0(h.t)

func cmov(t: var GePrecomp, u: GePrecomp, b: byte) =
  feCmov(t.yplusx, u.yplusx, b)
  feCmov(t.yminusx, u.yminusx, b)
  feCmov(t.xy2d, u.xy2d, b)

func cmov(t: var GeCached, u: GeCached, b: byte) =
  feCmov(t.yplusx, u.yplusx, b)
  feCmov(t.yminusx, u.yminusx, b)
  feCmov(t.z, u.z, b)
  feCmov(t.t2d, u.t2d, b)

func select[T: GePrecomp | GeCached](t: var T, table: array[8, T], b: int8) =
  ## `b` times the point, where `table` has its multiples from 1 to 8 and `b` is
  ## from -8 to 8. Reads the whole table, whatever `b` is.
  let
    negative = cast[byte](b) shr 7
    absolute = (cast[byte](b) xor (0'u8 - negative)) + negative
  t.setIdentity()
  for i in 0'u8 ..< 8:
    t.cmov(table[i], equal(absolute, i + 1))
  var minus: T
  minus.yplusx = t.yminusx
  minus.yminusx = t.yplusx
  when T is GeCached:
    minus.z = t.z
    feNeg(minus.t2d, t.t2d)
  else:
    feNeg(minus.xy2d, t.xy2d)
  t.cmov(minus, negative)
  burnObject(minus)

func recode(e: var array[64, int8], a: openArray[byte]) =
  ## Digits in base 16 from -8 to 8 for a scalar less than 2^255
  doAssert a.len == 32 and a[31] < 0x80
  for i in 0 ..< 32:
    e[2 * i] = int8(a[i] and 15)
    e[2 * i + 1] = int8(a[i] shr 4)
  for i in 0 ..< 63:
    let carry = ashr(e[i] + 8, 4)
    e[i] -= carry shl 4
    e[i + 1] += carry

func toPrecomp(r: var GePrecomp, p: GeP3) =
  var recip, x, y, xy: Fe
  feInvert(recip, p.z)
  feMul(x, p.x, recip)
  feMul(y, p.y, recip)
  feMul(xy, x, y)
  feAdd(r.yplusx, y, x)
  feSub(r.yminusx, y, x)
  feMul(r.xy2d, xy, D2Const)

func basePrecomp(): array[32, array[8, GePrecomp]] =
  var
    encoded: array[32, byte]
    base, p: GeP3
    cached: GeCached
    sum: GeP1P1
    table: array[32, array[8, GePrecomp]]
  for b in encoded.mitems:
    b = 0x66
  encoded[0] = 0x58
  doAssert geFromBytes(base, encoded)
  for i in 0 ..< 32:
    p = base
    geP3ToCached(cached, base)
    for j in 0 ..< 8:
      table[i][j].toPrecomp(p)
      geAdd(sum, p, cached)
      geP1P1toP3(p, sum)
    for _ in 0 ..< 8:
      geP2dbl(sum, base)
      geP1P1toP3(base, sum)
  table

const BasePrecomp = basePrecomp()
  ## `[i][j]` is (j + 1) * 256^i times the base point, which has y = 4 / 5

func geScalarMultBase*(h: var GeP3, a: openArray[byte]) =
  ## `a` times the base point, in constant time. `a` must be less than 2^255.
  var
    e: array[64, int8]
    r: GeP1P1
    s: GeP2
    t: GePrecomp
  e.recode(a)

  h.setIdentity()
  for i in countup(1, 63, 2):
    t.select(BasePrecomp[i div 2], e[i])
    geMadd(r, h, t)
    geP1P1toP3(h, r)

  geP2dbl(r, h)
  geP1P1toP2(s, r)
  geP2dbl(r, s)
  geP1P1toP2(s, r)
  geP2dbl(r, s)
  geP1P1toP2(s, r)
  geP2dbl(r, s)
  geP1P1toP3(h, r)

  for i in countup(0, 63, 2):
    t.select(BasePrecomp[i div 2], e[i])
    geMadd(r, h, t)
    geP1P1toP3(h, r)

  burnObject(e)
  burnObject(r)
  burnObject(s)
  burnObject(t)
  burnStack()

func geScalarMult*(r: var GeP2, a: openArray[byte], p: GeP3) =
  ## `a` times `p`, in constant time. `a` must be less than 2^255. `p` can be any
  ## point on the curve.
  var
    e: array[64, int8]
    table: array[8, GeCached]
    sum: GeP1P1
    q: GeP3
    t: GeCached
  e.recode(a)

  geP3ToCached(table[0], p)
  for i in 0 ..< 7:
    geAdd(sum, p, table[i])
    geP1P1toP3(q, sum)
    geP3ToCached(table[i + 1], q)

  r.setIdentity()
  for i in countdown(63, 0):
    for _ in 0 ..< 3:
      geP2dbl(sum, r)
      geP1P1toP2(r, sum)
    geP2dbl(sum, r)
    geP1P1toP3(q, sum)
    t.select(table, e[i])
    geAdd(sum, q, t)
    geP1P1toP2(r, sum)

  burnObject(e)
  burnObject(table)
  burnObject(sum)
  burnObject(q)
  burnObject(t)
  burnStack()

func slide(r: var array[256, int8], a: openArray[byte]) =
  for i in 0 ..< 256:
    r[i] = int8((a[i shr 3] shr (i and 7)) and 1)
  for i in 0 ..< 256:
    if r[i] == 0:
      continue
    for b in 1 .. min(6, 255 - i):
      if r[i + b] == 0:
        continue
      if r[i] + (r[i + b] shl b) <= 15:
        r[i] += r[i + b] shl b
        r[i + b] = 0
      elif r[i] - (r[i + b] shl b) >= -15:
        r[i] -= r[i + b] shl b
        for k in i + b ..< 256:
          if r[k] == 0:
            r[k] = 1
            break
          r[k] = 0
      else:
        break

func geScalarMultVartime*(r: var GeP2, a: openArray[byte], p: GeP3) =
  ## `a` times `p`, for public values only. `a` must be less than 2^255.
  doAssert a.len == 32 and a[31] < 0x80
  var
    digits: array[256, int8]
    table: array[8, GeCached] # 1, 3, 5, ... 15 times p
    t: GeP1P1
    u, p2: GeP3
  digits.slide(a)

  geP3ToCached(table[0], p)
  geP2dbl(t, p)
  geP1P1toP3(p2, t)
  for i in 0 ..< 7:
    geAdd(t, p2, table[i])
    geP1P1toP3(u, t)
    geP3ToCached(table[i + 1], u)

  r.setIdentity()
  for i in countdown(255, 0):
    geP2dbl(t, r)
    if digits[i] > 0:
      geP1P1toP3(u, t)
      geAdd(t, u, table[digits[i] div 2])
    elif digits[i] < 0:
      geP1P1toP3(u, t)
      geSub(t, u, table[-digits[i] div 2])
    geP1P1toP2(r, t)

func geIsInSubgroup*(p: GeP3): bool =
  ## Whether the public point `p` has the order of the base point. False for the
  ## identity. Not constant time.
  var r: GeP2
  geScalarMultVartime(r, CurveOrder, p)
  geIsIdentity(r) and not geIsIdentity(p)
