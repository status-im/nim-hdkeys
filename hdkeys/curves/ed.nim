# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Backend for ed25519, for the derivation in
## [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md).
## The curve code is included.
##
## Private keys are those of RFC 8032: 32 bytes of any value, which are hashed to
## get the number that is multiplied. Monero uses the 32 bytes differently, see
## `hdkeys/monero`.

import
  results, nimcrypto/sha2, stew/assign2,
  ../private/ed25519/group, ../private/wipe

type Ed25519* = object ## Selects the curve in `ExtPrivateKey` and `ExtPublicKey`

func hdLabel*(C: type Ed25519): string =
  "ed25519 seed"

func hdHardenedOnly*(C: type Ed25519): bool =
  true

func hdRetryInvalid*(C: type Ed25519): bool =
  false # There are no invalid keys

func hdIsValid*(C: type Ed25519, key: openArray[byte]): bool =
  key.len == 32

func hdChildPrivate*(
    C: type Ed25519, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  doAssert key.len == 32 and il.len == 32
  key.assign(il)
  ok()

func publicKey(key: openArray[byte]): array[33, byte] =
  # Not generic, because SHA-512 of nimcrypto only compiles where its names are
  # visible, and a generic function is compiled in the module of the caller
  var
    ctx: sha512
    hash: array[64, byte]
    point: GeP3
    res: array[33, byte]
  ctx.init()
  ctx.update(key)
  discard ctx.finish(hash)
  hash[0] = hash[0] and 248
  hash[31] = (hash[31] and 63) or 64
  geScalarMultBase(point, hash.toOpenArray(0, 31))
  geToBytes(res.toOpenArray(1, 32), point)
  burnObject(ctx)
  burn(hash)
  burnObject(point)
  res

func hdPublicKey*(C: type Ed25519, key: openArray[byte]): array[33, byte] =
  ## A zero byte and the public key of RFC 8032
  doAssert hdIsValid(C, key)
  publicKey(key)
