# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## HMAC and PBKDF2 for SHA-2.
##
## nimcrypto has both, but its HMAC leaves key material on the stack, and its
## PBKDF2 processes the password again in each round, which takes about twice as
## long, and more for long passwords.

import nimcrypto/sha2, stew/[arrayops, assign2, endians2, staticfor], ./wipe

export sha2

type
  HmacKey*[H] = object
    ## Hash states that have absorbed the key. Can be used many times.
    inner, outer: H

  Hmac*[H] = object
    ctx, outer: H

# Not generic: nimcrypto's `init` uses names that only this module can see
func initHash(ctx: var sha256) =
  ctx.init()

func initHash(ctx: var sha512) =
  ctx.init()

# The work is done in functions that are not inlined, see `burnStack`

func absorb[H](k: var HmacKey[H], key: openArray[byte]) {.noinline.} =
  var pad: array[int(H.hmacSizeBlock), byte]
  if key.len > pad.len:
    k.inner.initHash()
    k.inner.update(key)
    discard k.inner.finish(pad)
  else:
    pad.toOpenArray(0, key.high).assign(key)
  for b in pad.mitems:
    b = b xor 0x36
  k.inner.initHash()
  k.inner.update(pad)
  for b in pad.mitems:
    b = b xor (0x36 xor 0x5c)
  k.outer.initHash()
  k.outer.update(pad)
  burn(pad)

func init*[H](k: var HmacKey[H], key: openArray[byte]) =
  k.absorb(key)
  burnStack()

func clear*[H](k: var HmacKey[H]) =
  burnObject(k)

func start*[H](m: var Hmac[H], k: HmacKey[H]) =
  m.ctx = k.inner
  m.outer = k.outer

func update*[H](m: var Hmac[H], data: openArray[byte]) =
  m.ctx.update(data)

func squeeze[H](m: var Hmac[H], digest: var openArray[byte]) {.noinline.} =
  doAssert digest.len == int(H.sizeDigest)
  discard m.ctx.finish(digest)
  m.outer.update(digest)
  discard m.outer.finish(digest)
  burnObject(m)

func finish*[H](m: var Hmac[H], digest: var openArray[byte]) =
  ## Write the digest, which must have the size of the hash, and wipe the state.
  m.squeeze(digest)
  burnStack()

func deriveBlocks[H](
    k: HmacKey[H], salt: openArray[byte], rounds: int,
    output: var openArray[byte]) {.noinline.} =
  doAssert rounds > 0
  const size = int(H.sizeDigest)
  var
    ctx {.noinit.}: H
    u {.noinit.}, t {.noinit.}: array[size, byte]
    pos = 0
    blockIndex = 1'u32
  while pos < output.len:
    ctx = k.inner
    ctx.update(salt)
    ctx.update(blockIndex.toBytesBE)
    discard ctx.finish(u)
    ctx = k.outer
    ctx.update(u)
    discard ctx.finish(u)
    t = u
    for _ in 1 ..< rounds:
      ctx = k.inner
      ctx.update(u)
      discard ctx.finish(u)
      ctx = k.outer
      ctx.update(u)
      discard ctx.finish(u)
      staticFor i, 0 ..< size: # Without checks of the index in each round
        t[i] = t[i] xor u[i]
    pos += output.toOpenArray(pos, output.high).copyFrom(t)
    inc blockIndex
  burnObject(ctx)
  burn(u)
  burn(t)

func pbkdf2*[H](
    k: HmacKey[H], salt: openArray[byte], rounds: int,
    output: var openArray[byte]) =
  ## PBKDF2-HMAC as in RFC 8018, for an output of any length.
  k.deriveBlocks(salt, rounds, output)
  burnStack()

func pbkdf2*(
    H: type, password, salt: openArray[byte], rounds: int,
    output: var openArray[byte]) =
  var k: HmacKey[H]
  k.init(password)
  k.pbkdf2(salt, rounds, output)
  k.clear()
