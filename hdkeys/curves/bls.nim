# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Backend for BLS12-381 keys as in
## [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333). Needs the package
## `blscurve`.
##
## Private keys have 32 bytes, the most significant one first. `SecretKey` of
## blscurve has to be wiped by hand, so it is only used inside of this module.

import results, blscurve, ../private/wipe

func exportKey(sk: SecretKey, key: var openArray[byte]) =
  doAssert key.len == 32
  doAssert cast[ptr array[32, byte]](addr key[0])[].serialize(sk)

# These work with secrets and are not inlined, see `burnStack`

func masterKey(
    seed: openArray[byte], key: var openArray[byte]): Opt[void] {.noinline.} =
  var sk: SecretKey
  if not sk.derive_master_secretKey(seed):
    return err()
  sk.exportKey(key)
  burnObject(sk)
  ok()

func childKey(key: var openArray[byte], index: uint32) {.noinline.} =
  var parent, child: SecretKey
  doAssert parent.fromBytes(key) and child.derive_child_secretKey(parent, index)
  child.exportKey(key)
  burnObject(parent)
  burnObject(child)

func publicKey(key: openArray[byte]): array[48, byte] {.noinline.} =
  var
    sk: SecretKey
    public: PublicKey
  doAssert sk.fromBytes(key) and public.publicFromSecret(sk)
  burnObject(sk)
  public.exportRaw()

func blsMasterKey*(
    seed: openArray[byte], key: var openArray[byte]): Opt[void] =
  ## Fails if the seed has fewer than 32 bytes.
  let res = masterKey(seed, key)
  burnStack()
  res

func blsChildKey*(key: var openArray[byte], index: uint32) =
  ## Replace a valid private key with the one of its child.
  childKey(key, index)
  # Loading a key leaves half of it in registers, and the derivation saves those
  # about 10 KB below here with Clang on macOS
  burnStack(32768)

func blsPublicKey*(key: openArray[byte]): array[48, byte] =
  ## The compressed public key of a valid private key.
  let res = publicKey(key)
  burnStack()
  res
