# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Backend for secp256k1. Needs the package `secp256k1`.
##
## Private keys are processed in place, because `SkSecretKey` has to be wiped by
## hand.

import results, secp256k1, secp256k1/abi, stew/assign2, ../private/wipe

type Secp256k1* = object ## Selects the curve in `ExtPrivateKey` and `ExtPublicKey`

static:
  doAssert sizeof(SkSecretKey) == 32

template secretKey(key: openArray[byte]): var SkSecretKey =
  # The key is used where it is. A copy would have to be wiped.
  cast[ptr SkSecretKey](addr key[0])[]

# The C library leaves parts of keys on the stack. These functions are not inlined,
# see `burnStack`.

func isPrivateKey(key: openArray[byte]): bool {.noinline.} =
  # `SkSecretKey.fromRaw` would return a copy, which has to be wiped
  key.len == 32 and secp256k1_ec_seckey_verify(
    secp256k1_context_static, ConstPtrByte(addr key[0])) == 1

func tweakAdd(
    key: var openArray[byte], tweak: openArray[byte]): Opt[void] {.noinline.} =
  key.secretKey.tweakAdd(tweak).optValue

func tweakMul(
    key: var openArray[byte], tweak: openArray[byte]): Opt[void] {.noinline.} =
  key.secretKey.tweakMul(tweak).optValue

func negate(key: var openArray[byte]) {.noinline.} =
  key.secretKey.negate()

func publicKey(key: openArray[byte]): array[33, byte] {.noinline.} =
  key.secretKey.toPublicKey().toRawCompressed()

func hdLabel*(C: type Secp256k1): string =
  "Bitcoin seed"

func hdHardenedOnly*(C: type Secp256k1): bool =
  false

func hdRetryInvalid*(C: type Secp256k1): bool =
  false

func hdIsValid*(C: type Secp256k1, key: openArray[byte]): bool =
  let res = isPrivateKey(key)
  burnStack()
  res

func hdChildPrivate*(
    C: type Secp256k1, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  doAssert key.len == 32 and il.len == 32
  let res = key.tweakAdd(il)
  burnStack()
  res

func hdPublicKey*(C: type Secp256k1, key: openArray[byte]): array[33, byte] =
  doAssert isPrivateKey(key)
  let res = publicKey(key)
  burnStack()
  res

func hdIsValidPublic*(C: type Secp256k1, key: openArray[byte]): bool =
  # Compressed keys only, which are the only ones with this length
  key.len == 33 and SkPublicKey.fromRaw(key).isOk

func hdChildPublic*(
    C: type Secp256k1, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  doAssert key.len == 33 and il.len == 32
  var public = SkPublicKey.fromRaw(key).valueOr:
    return err()
  public.tweakAdd(il).isOkOr:
    return err()
  key.assign(public.toRawCompressed())
  ok()

func uncompressedPublicKey*(key: openArray[byte]): array[65, byte] =
  ## The uncompressed form of a valid compressed key.
  doAssert key.len == 33
  SkPublicKey.fromRaw(key).expect("valid key").toRaw()

func tweakXOnly*(
    key, tweak: openArray[byte], res: var array[33, byte]): Opt[void] =
  ## Add `tweak` times the generator to the point that has the x coordinate of
  ## `key` and an even y coordinate, as Taproot does. `key` is compressed.
  doAssert key.len == 33 and tweak.len == 32
  let
    xOnly = SkXOnlyPublicKey.fromRaw(key.toOpenArray(1, 32)).valueOr:
      return err()
    output = xOnly.tweakAdd(tweak).valueOr:
      return err()
  res = output.toRawCompressed()
  ok()

func negatePrivate*(key: var openArray[byte]) =
  ## Replace a valid private key with the one for the negated point.
  doAssert key.len == 32
  key.negate()
  burnStack()

func tweakMulPrivate*(
    key: var openArray[byte], tweak: openArray[byte]): Opt[void] =
  doAssert key.len == 32 and tweak.len == 32
  let res = key.tweakMul(tweak)
  burnStack()
  res
