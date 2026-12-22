# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Numbers modulo l = 2^252 + 27742317777372353535851937790883648493, the order
## of the base point of ed25519. Based on nim-libp2p, which ported the "ref10"
## implementation in SUPERCOP.
##
## SPDX-License-Identifier: Apache-2.0 OR MIT
## Copyright (c) Status Research & Development GmbH
##
## Everything here takes the same time for all values.

import nimcrypto/keccak, stew/assign2, ./field, ../wipe

# The checks of Nim have branches, some of which depend on the values. The limits
# of ref10 rule out an overflow, and lengths are checked at the entry points.
{.push overflowChecks: off, rangeChecks: off, boundChecks: off.}

func reduce(s: var openArray[byte]) {.noinline.} =
  doAssert s.len == 32
  var x: array[13, int64] # limbs of 21 bits

  template toNearest(i: int) =
    let c = ashr(x[i] + (1'i64 shl 20), 21)
    x[i + 1] += c
    x[i] -= c shl 21

  template toFloor(i: int) =
    let c = ashr(x[i], 21)
    x[i + 1] += c
    x[i] -= c shl 21

  template fold() =
    # 2^252 = -27742317777372353535851937790883648493
    x[0] += x[12] * 666643
    x[1] += x[12] * 470296
    x[2] += x[12] * 654183
    x[3] -= x[12] * 997805
    x[4] += x[12] * 136657
    x[5] -= x[12] * 683901
    x[12] = 0

  for i in 0 ..< 12:
    x[i] = ashr(load4(s, 21 * i div 8), 21 * i mod 8)
    if i < 11:
      x[i] = x[i] and 0x1fffff

  for i in countup(0, 10, 2):
    toNearest(i)
  for i in countup(1, 11, 2):
    toNearest(i)
  fold()
  for i in 0 .. 11:
    toFloor(i)
  fold()
  for i in 0 .. 10:
    toFloor(i)

  for k in 0 ..< 32:
    let i = 8 * k div 21
    var v = ashr(x[i], 8 * k mod 21)
    if i < 11:
      v = v or (x[i + 1] shl (21 - 8 * k mod 21))
    s[k] = byte(v and 0xff)
  burnObject(x)

func scReduce32*(s: var openArray[byte]) =
  ## Replace the 32 bytes, a little-endian number, with the rest modulo l.
  reduce(s)
  burnStack() # The compiler keeps parts of `s` there

func scIsReduced*(s: openArray[byte]): bool =
  ## Whether the 32 bytes are a number less than l.
  doAssert s.len == 32
  var borrow = 0'u32
  for i in 0 ..< 32:
    borrow = (uint32(s[i]) - uint32(CurveOrder[i]) - borrow) shr 31
  borrow == 1

func scIsZero*(s: openArray[byte]): bool =
  var bits = 0'u8
  for b in s:
    bits = bits or b
  bits == 0

func hashToScalar*(s: var openArray[byte], data: openArray[byte]) =
  ## Keccak-256 with the original padding, modulo l
  doAssert s.len == 32
  var hash = keccak256.digest(data)
  s.assign(hash.data)
  burnObject(hash)
  scReduce32(s) # Also wipes what `digest` leaves on the stack
