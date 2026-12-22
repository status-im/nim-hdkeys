# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## HMAC and PBKDF2 of nimcrypto, which leave key material on the stack.

import nimcrypto/hmac as nc, nimcrypto/[pbkdf2, sha2], ./wipe

export sha2

type Hmac*[H] = object
  ctx: nc.HMAC[H]

# Not generic: nimcrypto's `init` uses names that only this module can see

func init*(m: var Hmac[sha256], key: openArray[byte]) {.noinline.} =
  m.ctx.init(key)

func init*(m: var Hmac[sha512], key: openArray[byte]) {.noinline.} =
  m.ctx.init(key)

func derive(
    H: type sha256, password, salt: openArray[byte], rounds: int,
    output: var openArray[byte]) {.noinline.} =
  var ctx: nc.HMAC[H]
  discard ctx.pbkdf2(password, salt, rounds, output)

func derive(
    H: type sha512, password, salt: openArray[byte], rounds: int,
    output: var openArray[byte]) {.noinline.} =
  var ctx: nc.HMAC[H]
  discard ctx.pbkdf2(password, salt, rounds, output)

func update*[H](m: var Hmac[H], data: openArray[byte]) =
  m.ctx.update(data)

func squeeze[H](m: var Hmac[H], digest: var openArray[byte]) {.noinline.} =
  doAssert digest.len == int(H.sizeDigest)
  discard m.ctx.finish(digest)
  burnObject(m)

func finish*[H](m: var Hmac[H], digest: var openArray[byte]) =
  ## Write the digest, which must have the size of the hash, and wipe the state.
  m.squeeze(digest)
  burnStack()

func pbkdf2*(
    H: type, password, salt: openArray[byte], rounds: int,
    output: var openArray[byte]) =
  H.derive(password, salt, rounds, output)
  burnStack()
