# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Backend for secp256k1. Needs the package `secp256k1`.
##
## Private keys are processed in place by the C library, because `SkSecretKey`
## has to be wiped by hand.

import secp256k1, secp256k1/abi, stew/assign2, ../private/wipe

type Secp256k1* = object ## Selects the curve in `ExtPrivateKey` and `ExtPublicKey`

static:
  doAssert sizeof(SkSecretKey) == 32

template inp(a: openArray[byte]): ConstPtrByte =
  cast[ConstPtrByte](addr a[0])

func parsePublic(key: openArray[byte], res: var secp256k1_pubkey): bool =
  ## Compressed keys only
  key.len == 33 and key[0] in [2'u8, 3'u8] and secp256k1_ec_pubkey_parse(
    secp256k1_context_static, addr res, inp(key), csize_t(key.len)) == 1

func serialize[N: static int](
    key: secp256k1_pubkey, format: cuint): array[N, byte] =
  var
    res: array[N, byte]
    length = csize_t(N)
  doAssert secp256k1_ec_pubkey_serialize(
    secp256k1_context_static, addr res[0], addr length, addr key,
    format) == 1 and length == N
  res

# The C library leaves parts of keys on the stack. These functions are not inlined,
# see `burnStack`.

func isPrivateKey(key: openArray[byte]): bool {.noinline.} =
  key.len == 32 and
    secp256k1_ec_seckey_verify(secp256k1_context_static, inp(key)) == 1

func tweakAdd(key: var openArray[byte], tweak: openArray[byte]): bool {.noinline.} =
  secp256k1_ec_seckey_tweak_add(
    secp256k1_context_static, addr key[0], inp(tweak)) == 1

func tweakMul(key: var openArray[byte], tweak: openArray[byte]): bool {.noinline.} =
  secp256k1_ec_seckey_tweak_mul(
    secp256k1_context_static, addr key[0], inp(tweak)) == 1

func negate(key: var openArray[byte]): bool {.noinline.} =
  secp256k1_ec_seckey_negate(secp256k1_context_static, addr key[0]) == 1

func publicKey(key: openArray[byte]): array[33, byte] {.noinline.} =
  # The key is read where it is. A copy would have to be wiped.
  cast[ptr SkSecretKey](addr key[0])[].toPublicKey().toRawCompressed()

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
    C: type Secp256k1, key: var openArray[byte], il: openArray[byte]): bool =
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
  var parsed {.noinit.}: secp256k1_pubkey
  parsePublic(key, parsed)

func hdChildPublic*(
    C: type Secp256k1, key: var openArray[byte], il: openArray[byte]): bool =
  doAssert il.len == 32
  var parsed {.noinit.}: secp256k1_pubkey
  if not parsePublic(key, parsed) or secp256k1_ec_pubkey_tweak_add(
      secp256k1_context_static, addr parsed, inp(il)) != 1:
    return false
  key.assign(serialize[33](parsed, SECP256K1_EC_COMPRESSED))
  true

func uncompressedPublicKey*(key: openArray[byte]): array[65, byte] =
  ## The uncompressed form of a valid compressed key.
  var parsed {.noinit.}: secp256k1_pubkey
  doAssert parsePublic(key, parsed)
  serialize[65](parsed, SECP256K1_EC_UNCOMPRESSED)

func tweakXOnly*(
    key, tweak: openArray[byte], res: var array[33, byte]): bool =
  ## Add `tweak` times the generator to the point that has the x coordinate of
  ## `key` and an even y coordinate, as Taproot does. `key` is compressed.
  doAssert key.len == 33 and tweak.len == 32
  var
    xonly {.noinit.}: secp256k1_xonly_pubkey
    parsed {.noinit.}: secp256k1_pubkey
  if secp256k1_xonly_pubkey_parse(
      secp256k1_context_static, addr xonly,
      inp(key.toOpenArray(1, 32))) != 1 or
      secp256k1_xonly_pubkey_tweak_add(
        secp256k1_context_static, addr parsed, addr xonly, inp(tweak)) != 1:
    return false
  res = serialize[33](parsed, SECP256K1_EC_COMPRESSED)
  true

func negatePrivate*(key: var openArray[byte]) =
  ## Replace a valid private key with the one for the negated point.
  doAssert key.len == 32
  let res = key.negate()
  burnStack()
  doAssert res

func tweakMulPrivate*(key: var openArray[byte], tweak: openArray[byte]): bool =
  doAssert key.len == 32 and tweak.len == 32
  let res = key.tweakMul(tweak)
  burnStack()
  res
