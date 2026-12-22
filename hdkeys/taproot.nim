# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Output keys for Taproot as in
## [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki).
## Needs the package `secp256k1`.
##
## A key derived for [BIP-86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki)
## is an internal key. The address has the output key, and the matching private
## key is needed to spend without a script.

import
  results, nimcrypto/sha2, stew/[arrayops, assign2],
  ./curves/secp,
  ./secrets

export results, secrets

type TaprootError* {.pure.} = enum
  InvalidKey = "key is not valid for secp256k1"
  InvalidTweak = "there is no output key for this key and merkle root"

func tapTweak(
    xOnly: openArray[byte], merkleRoot: Opt[array[32, byte]]): array[32, byte] =
  let tagHash = sha256.digest("TapTweak").data
  var ctx {.noinit.}: sha256
  ctx.init()
  ctx.update(tagHash)
  ctx.update(tagHash)
  ctx.update(xOnly)
  if merkleRoot.isSome:
    ctx.update(merkleRoot[])
  ctx.finish().data

func applyTweak(
    key: array[33, byte], tweak: openArray[byte]
): Result[array[32, byte], TaprootError] =
  ## Last step for public keys. Only of use for tests, since tweaks without an
  ## output key are too rare to find.
  var res: array[33, byte]
  if not tweakXOnly(key, tweak, res):
    return err(TaprootError.InvalidTweak)
  ok(array[32, byte].initCopyFrom(res.toOpenArray(1, 32)))

func applyTweakPrivate(
    key, tweak: openArray[byte]): Result[SecretBytes, TaprootError] =
  ## Last step for private keys. See above.
  var res = SecretBytes.init(key)
  # The internal key is the point with even y
  if hdPublicKey(Secp256k1, res.data)[0] == 3:
    negatePrivate(res.data)
  if not hdChildPrivate(Secp256k1, res.data, tweak):
    return err(TaprootError.InvalidTweak)
  ok(move(res))

func taprootPublicKey*(
    key: openArray[byte], merkleRoot = Opt.none(array[32, byte])
): Result[array[32, byte], TaprootError] =
  ## The output key, for `encodeSegwit` with version 1. `key` is the internal
  ## key, either its x coordinate or in the 33 byte form of BIP-32. The merkle
  ## root commits to scripts, and BIP-86 has none.
  if key.len notin [32, 33] or (key.len == 33 and key[0] notin [2'u8, 3]):
    return err(TaprootError.InvalidKey)
  var full: array[33, byte]
  full[0] = 2
  full.toOpenArray(1, 32).assign(key.toOpenArray(key.len - 32, key.high))
  if not hdIsValidPublic(Secp256k1, full):
    return err(TaprootError.InvalidKey)
  applyTweak(full, tapTweak(full.toOpenArray(1, 32), merkleRoot))

func taprootPrivateKey*(
    key: openArray[byte], merkleRoot = Opt.none(array[32, byte])
): Result[SecretBytes, TaprootError] =
  ## The private key for the output key. `key` is the internal private key.
  if not hdIsValid(Secp256k1, key):
    return err(TaprootError.InvalidKey)
  let public = hdPublicKey(Secp256k1, key)
  applyTweakPrivate(key, tapTweak(public.toOpenArray(1, 32), merkleRoot))
