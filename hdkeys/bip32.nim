# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Keys as defined in
## [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki),
## which most chains with secp256k1 use. Needs the package `secp256k1`.

import
  results, stew/[arrayops, assign2, endians2],
  ./curves/secp,
  ./encoding/base58,
  ./[hdkey, secrets]

export
  results, hdkey, secrets, Secp256k1, hdLabel, hdHardenedOnly, hdRetryInvalid,
  hdIsValid, hdChildPrivate, hdPublicKey, hdIsValidPublic, hdChildPublic

type
  Bip32PrivateKey* = ExtPrivateKey[Secp256k1]
  Bip32PublicKey* = ExtPublicKey[Secp256k1]

  Bip32Version* = array[4, byte]
    ## Prefix of the text form. It tells private from public keys and depends on
    ## the chain and the kind of address, but many chains use the same values.

const
  xprvVersion*: Bip32Version = [0x04'u8, 0x88, 0xad, 0xe4]
  xpubVersion*: Bip32Version = [0x04'u8, 0x88, 0xb2, 0x1e]
  tprvVersion*: Bip32Version = [0x04'u8, 0x35, 0x83, 0x94]
  tpubVersion*: Bip32Version = [0x04'u8, 0x35, 0x87, 0xcf]

  rawSize = 78
  textSize = 111

func serialize(
    k: Bip32PrivateKey | Bip32PublicKey, version: Bip32Version,
    chainCode, key: openArray[byte], raw: var openArray[byte]) =
  raw.toOpenArray(0, 3).assign(version)
  raw[4] = byte(k.depth)
  raw.toOpenArray(5, 8).assign(k.parentFingerprint)
  raw.toOpenArray(9, 12).assign(k.childNumber.toBytesBE)
  raw.toOpenArray(13, 44).assign(chainCode)
  # There is a zero byte before a private key
  raw.toOpenArray(rawSize - key.len, rawSize - 1).assign(key)

func encode*(k: Bip32PrivateKey, version: Bip32Version): string =
  ## Text form, for example `xprv...`. Wiping the string is up to the caller.
  var raw = SecretBytes.init(rawSize)
  k.serialize(version, k.chainCode, k.data, raw.data)
  encodeBase58Check(raw)

func encode*(k: Bip32PublicKey, version: Bip32Version): string =
  ## Text form, for example `xpub...`.
  doAssert k.toRaw[0] != 0, "key was never assigned"
  var raw: array[rawSize, byte]
  k.serialize(version, k.chainCode, k.toRaw, raw)
  encodeBase58Check(raw)

func decode(s: string, version: Bip32Version): Result[SecretBytes, HdError] =
  ## Also uses `SecretBytes` for public keys, in case the text has a private one.
  if s.len != textSize:
    return err(HdError.ExtendedKeyEncoding)
  let raw = SecretBytes.decodeBase58Check(s).valueOr:
    return err(
      if error == Base58Error.Checksum: HdError.ExtendedKeyChecksum
      else: HdError.ExtendedKeyEncoding)
  if raw.len != rawSize:
    return err(HdError.ExtendedKeyEncoding)
  if raw.data.toOpenArray(0, 3) != version:
    return err(HdError.ExtendedKeyVersion)
  if raw.data[4] == 0:
    # Without a parent, its fingerprint and the index have to be zero
    for i in 5 .. 12:
      if raw.data[i] != 0:
        return err(HdError.ExtendedKeyParent)
  ok(raw)

template parts(raw: SecretBytes, T: type, key: openArray[byte]): untyped =
  T.init(
    key,
    raw.data.toOpenArray(13, 44),
    depth = raw.data[4],
    childNumber = uint32.fromBytesBE(raw.data.toOpenArray(9, 12)),
    parentFingerprint = array[4, byte].initCopyFrom(raw.data.toOpenArray(5, 8)))

func parse*(
    T: type Bip32PrivateKey, s: string, version: Bip32Version
): Result[Bip32PrivateKey, HdError] =
  let raw = ? decode(s, version)
  if raw.data[45] != 0:
    return err(HdError.InvalidKey)
  raw.parts(Bip32PrivateKey, raw.data.toOpenArray(46, 77))

func parse*(
    T: type Bip32PublicKey, s: string, version: Bip32Version
): Result[Bip32PublicKey, HdError] =
  let raw = ? decode(s, version)
  raw.parts(Bip32PublicKey, raw.data.toOpenArray(45, 77))
