# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Hierarchical deterministic keys as in
## [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) and
## [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md),
## for any curve.
##
## `C` is a tag type that selects the curve. The module that defines it has to
## provide these functions:
##
## ```nim
## func hdLabel*(C: type MyCurve): string
##   ## HMAC key for the master key, for example "Bitcoin seed"
## func hdHardenedOnly*(C: type MyCurve): bool
##   ## The curve has no public derivation
## func hdRetryInvalid*(C: type MyCurve): bool
##   ## Whether an invalid key is replaced (SLIP-10) instead of being an error (BIP-32)
## func hdIsValid*(C: type MyCurve, key: openArray[byte]): bool
##   ## Whether these 32 bytes are a private key
## func hdChildPrivate*(C: type MyCurve, key: var openArray[byte], il: openArray[byte]): bool
##   ## Replace the private key with the one of its child, given the left half
##   ## of the HMAC. Returns false if there is no such child.
## func hdPublicKey*(C: type MyCurve, key: openArray[byte]): array[33, byte]
##
## # Not for curves with hardened derivation only:
## func hdIsValidPublic*(C: type MyCurve, key: openArray[byte]): bool
## func hdChildPublic*(C: type MyCurve, key: var openArray[byte], il: openArray[byte]): bool
## ```
##
## Nim looks these up where a key is used, so a module that offers keys of a
## curve has to export them. See `hdkeys/bip32`.

import
  results, stew/[arrayops, assign2, endians2],
  ./private/[hashes, kdf, wipe],
  ./[paths, secrets]

export results, paths, secrets

type
  ExtPrivateKey*[C] = object
    ## A private key together with its chain code.
    secret: SecretBytes ## Private key and chain code
    parent: array[4, byte]
    number: uint32
    level: uint8

  ExtPublicKey*[C] = object
    ## A public key together with its chain code. Together with the private key
    ## of any normal child, this reveals the private key.
    key: array[33, byte]
    chain: array[32, byte]
    parent: array[4, byte]
    number: uint32
    level: uint8

  Digest = array[64, byte]

template data*[C](k: ExtPrivateKey[C]): openArray[byte] =
  ## The 32 bytes of the private key, without a copy.
  k.secret.data.toOpenArray(0, 31)

template chainCode*[C](k: ExtPrivateKey[C]): openArray[byte] =
  k.secret.data.toOpenArray(32, 63)

func chainCode*[C](k: ExtPublicKey[C]): array[32, byte] =
  k.chain

func toRaw*[C](k: ExtPublicKey[C]): array[33, byte] =
  ## The public key in the format used by BIP-32 or SLIP-10.
  k.key

func depth*[C](k: ExtPrivateKey[C] | ExtPublicKey[C]): int =
  ## Number of derivation steps from the master key.
  int(k.level)

func childNumber*[C](k: ExtPrivateKey[C] | ExtPublicKey[C]): uint32 =
  k.number

func parentFingerprint*[C](k: ExtPrivateKey[C] | ExtPublicKey[C]): array[4, byte] =
  k.parent

func `$`*[C](k: ExtPrivateKey[C]): string =
  ## Never shows the key.
  "ExtPrivateKey(depth " & $k.level & ")"

func init*[C](
    T: type ExtPrivateKey[C], key, chainCode: openArray[byte], depth = 0'u8,
    childNumber = 0'u32, parentFingerprint = default(array[4, byte])
): Result[ExtPrivateKey[C], HdError] =
  ## Assemble a key from its parts.
  mixin hdIsValid
  if key.len != 32 or chainCode.len != 32 or not hdIsValid(C, key):
    return err(HdError.InvalidKey)
  var res = ExtPrivateKey[C](
    secret: SecretBytes.init(64),
    parent: parentFingerprint,
    number: childNumber,
    level: depth)
  res.secret.data.toOpenArray(0, 31).assign(key)
  res.secret.data.toOpenArray(32, 63).assign(chainCode)
  ok(move(res))

func init*[C](
    T: type ExtPublicKey[C], key, chainCode: openArray[byte], depth = 0'u8,
    childNumber = 0'u32, parentFingerprint = default(array[4, byte])
): Result[ExtPublicKey[C], HdError] =
  ## Assemble a key from its parts.
  mixin hdIsValidPublic
  if key.len != 33 or chainCode.len != 32 or not hdIsValidPublic(C, key):
    return err(HdError.InvalidKey)
  ok(ExtPublicKey[C](
    key: array[33, byte].initCopyFrom(key),
    chain: array[32, byte].initCopyFrom(chainCode),
    parent: parentFingerprint,
    number: childNumber,
    level: depth))

func fingerprint(key: array[33, byte]): array[4, byte] =
  let hash = hash160(key)
  [hash[0], hash[1], hash[2], hash[3]]

func fingerprint*[C](k: ExtPublicKey[C]): array[4, byte] =
  fingerprint(k.key)

func fromSeed*[C](
    T: type ExtPrivateKey[C], seed: openArray[byte]
): Result[ExtPrivateKey[C], HdError] =
  ## The master key.
  mixin hdLabel, hdIsValid, hdRetryInvalid
  if seed.len < 16 or seed.len > 64:
    return err(HdError.SeedLength)

  const label = hdLabel(C)
  var
    key {.noinit.}: HmacKey[sha512]
    mac {.noinit.}: Hmac[sha512]
    digest {.noinit.}: Digest
  defer:
    key.clear()
    burn(digest)
  key.init(label.toOpenArrayByte(0, label.high))
  mac.start(key)
  mac.update(seed)
  mac.finish(digest)
  while not hdIsValid(C, digest.toOpenArray(0, 31)):
    when hdRetryInvalid(C):
      mac.start(key)
      mac.update(digest)
      mac.finish(digest)
    else:
      return err(HdError.InvalidKey)
  init(ExtPrivateKey[C], digest.toOpenArray(0, 31), digest.toOpenArray(32, 63))

func childFromDigest[C](
    k: ExtPrivateKey[C], index: uint32, parent: array[4, byte],
    digest: openArray[byte]): Result[ExtPrivateKey[C], HdError] =
  ## Last step of the derivation. Only of use for tests, since digests without a
  ## valid key are too rare to find.
  mixin hdChildPrivate
  doAssert digest.len == 64 and k.level < high(uint8)
  var res = ExtPrivateKey[C](
    secret: SecretBytes.init(64),
    parent: parent,
    number: index,
    level: k.level + 1)
  res.secret.data.toOpenArray(0, 31).assign(k.data)
  res.secret.data.toOpenArray(32, 63).assign(digest.toOpenArray(32, 63))
  if not hdChildPrivate(
      C, res.secret.data.toOpenArray(0, 31), digest.toOpenArray(0, 31)):
    return err(HdError.InvalidChild)
  ok(move(res))

func childFromDigest[C](
    k: ExtPublicKey[C], index: uint32, digest: openArray[byte]
): Result[ExtPublicKey[C], HdError] =
  ## See above.
  mixin hdChildPublic, hdIsValidPublic
  doAssert digest.len == 64 and k.level < high(uint8)
  var res = ExtPublicKey[C](
    key: k.key,
    chain: array[32, byte].initCopyFrom(digest.toOpenArray(32, 63)),
    parent: fingerprint(k.key),
    number: index,
    level: k.level + 1)
  if not hdChildPublic(C, res.key, digest.toOpenArray(0, 31)):
    return err(
      if hdIsValidPublic(C, k.key): HdError.InvalidChild
      else: HdError.InvalidKey) # A variable that was never assigned
  ok(res)

func child[C](
    k: ExtPrivateKey[C], index: uint32, withParent: bool
): Result[ExtPrivateKey[C], HdError] =
  ## The fingerprint of the parent takes most of the time for hardened children,
  ## so it is left out if nobody can see it.
  mixin hdHardenedOnly, hdRetryInvalid, hdPublicKey
  if k.secret.len == 0: # A variable that was never assigned
    return err(HdError.InvalidKey)
  if k.level == high(uint8):
    return err(HdError.DepthLimit)
  when hdHardenedOnly(C):
    if not index.isHardened:
      return err(HdError.HardenedOnly)

  var
    public: array[33, byte]
    parent: array[4, byte]
    key {.noinit.}: HmacKey[sha512]
    mac {.noinit.}: Hmac[sha512]
    digest {.noinit.}: Digest
  if withParent or not index.isHardened:
    public = hdPublicKey(C, k.data)
    parent = fingerprint(public)
  defer:
    key.clear()
    burn(digest)
  key.init(k.chainCode)
  mac.start(key)
  if index.isHardened:
    mac.update([0'u8])
    mac.update(k.data)
  else:
    mac.update(public)
  mac.update(index.toBytesBE)
  mac.finish(digest)
  when hdRetryInvalid(C):
    while true:
      let res = k.childFromDigest(index, parent, digest)
      if res.isOk or res.error != HdError.InvalidChild:
        return res
      mac.start(key)
      mac.update([1'u8])
      mac.update(digest.toOpenArray(32, 63))
      mac.update(index.toBytesBE)
      mac.finish(digest)
  else:
    k.childFromDigest(index, parent, digest)

func derive*[C](
    k: ExtPrivateKey[C], index: uint32): Result[ExtPrivateKey[C], HdError] =
  ## The child with this index. See `hardened` for hardened children.
  k.child(index, withParent = true)

func derive*[C](
    k: ExtPublicKey[C], index: uint32): Result[ExtPublicKey[C], HdError] =
  ## The child with this index, which must not be hardened.
  mixin hdHardenedOnly, hdRetryInvalid
  when hdHardenedOnly(C):
    {.error: "this curve only supports hardened derivation, " &
      "so public keys have no children".}
  else:
    if k.level == high(uint8):
      return err(HdError.DepthLimit)
    if index.isHardened:
      return err(HdError.HardenedFromPublic)
    var
      key {.noinit.}: HmacKey[sha512]
      mac {.noinit.}: Hmac[sha512]
      digest {.noinit.}: Digest
    key.init(k.chain)
    mac.start(key)
    mac.update(k.key)
    mac.update(index.toBytesBE)
    mac.finish(digest)
    when hdRetryInvalid(C):
      while true:
        let res = k.childFromDigest(index, digest)
        if res.isOk or res.error != HdError.InvalidChild:
          return res
        mac.start(key)
        mac.update([1'u8])
        mac.update(digest.toOpenArray(32, 63))
        mac.update(index.toBytesBE)
        mac.finish(digest)
    else:
      k.childFromDigest(index, digest)

func check(path: HdPath, depth: int): Result[void, HdError] =
  ## Whether a key with this depth has children with this path
  if path.isAbsolute and depth != 0:
    err(HdError.PathNotFromMaster)
  elif depth + path.len > int(high(uint8)):
    err(HdError.DepthLimit)
  else:
    ok()

func derive*[C](
    k: ExtPrivateKey[C], path: HdPath): Result[ExtPrivateKey[C], HdError] =
  ## All levels of the path in turn. A path without levels, such as `m`, gives the
  ## key itself.
  ? path.check(k.depth)
  var res = k
  for i in 0 ..< path.len:
    res = ? res.child(path[i], withParent = i == path.len - 1)
  ok(move(res))

func derive*[C](
    k: ExtPublicKey[C], path: HdPath): Result[ExtPublicKey[C], HdError] =
  ? path.check(k.depth)
  var res = k
  for index in path:
    res = ? res.derive(index)
  ok(res)

func toPublic*[C](k: ExtPrivateKey[C]): ExtPublicKey[C] =
  mixin hdPublicKey
  ExtPublicKey[C](
    key: hdPublicKey(C, k.data),
    chain: array[32, byte].initCopyFrom(k.chainCode),
    parent: k.parent,
    number: k.number,
    level: k.level)
