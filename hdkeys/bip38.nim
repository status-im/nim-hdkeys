# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Private keys encrypted with a passphrase, as defined in
## [BIP-38](https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki).
## Needs the package `secp256k1`.
##
## Meant for existing paper wallets: the comments on the BIP discourage its use
## for anything new. EC-multiplied keys, which someone else made from a code of
## the owner, can be decrypted but not created.
##
## Each call takes a noticeable part of a second and 16 MB of memory, by design.
## Without optimization, as in debug builds, it takes several seconds. `--opt:speed`
## helps and keeps all checks.

import
  nimcrypto/rijndael,
  results, stew/assign2,
  ./curves/secp,
  ./encoding/base58,
  ./private/[hashes, normalization, scrypt, wipe],
  ./secrets,
  ./wif

export results, secrets, wif

type Bip38Error* {.pure.} = enum
  Encoding = "text is not an encrypted private key"
  Checksum = "checksum does not match"
  Flags = "encrypted key has unknown flags"
  InvalidUtf8 = "text is not valid UTF-8"
  TooManyMarks = "too many combining marks in a row"
  InvalidKey = "key is not valid for secp256k1"
  Passphrase = "passphrase is wrong, or the key is for another chain"

# Content of an encrypted key:
#   0 ..  1  prefix, which tells whether the key is EC-multiplied
#   2        flags
#   3 ..  6  hash of the address
#   7 .. 38  the key in two AES blocks, or if it is EC-multiplied:
#   7 .. 14  salt of 8 bytes, or salt of 4 bytes with lot and sequence number
#  15 .. 22  first half of the first AES block, the rest is in the second block
#  23 .. 38  second AES block
const
  encryptedLen = 39
  plainPrefix = 0x42'u8
  multipliedPrefix = 0x43'u8
  plainFlags = 0xc0'u8
  compressedFlag = 0x20'u8
  lotFlag = 0x04'u8

func toBip38Error(e: NormalizeError): Bip38Error =
  case e
  of NormalizeError.InvalidUtf8: Bip38Error.InvalidUtf8
  of NormalizeError.TooManyMarks: Bip38Error.TooManyMarks

func addressHash(
    key: openArray[byte], compressed: bool, prefix: openArray[byte]
): array[4, byte] =
  let
    public = hdPublicKey(Secp256k1, key)
    keyHash =
      if compressed: hash160(public)
      else: hash160(uncompressedPublicKey(public))
    address = encodeBase58Check(@prefix & @keyHash)
    hash = doubleSha256(address.toOpenArrayByte(0, address.high), secret = false)
  [hash[0], hash[1], hash[2], hash[3]]

func stretch(
    passphrase: string, salt: openArray[byte], output: var openArray[byte]) =
  scrypt(
    passphrase.toOpenArrayByte(0, passphrase.high), salt, 16384, 8, 8, output)

func xorWith(data: var openArray[byte], mask: openArray[byte]) =
  for i in 0 ..< data.len:
    data[i] = data[i] xor mask[i]

func decryptPlain(
    raw: openArray[byte], passphrase: string, key: var openArray[byte]
): Opt[void] =
  var
    derived = SecretBytes.init(64)
    aes: aes256
  stretch(passphrase, raw.toOpenArray(3, 6), derived.data)
  aes.init(derived.data.toOpenArray(32, 63))
  aes.decrypt(raw.toOpenArray(7, 22), key.toOpenArray(0, 15))
  aes.decrypt(raw.toOpenArray(23, 38), key.toOpenArray(16, 31))
  burnObject(aes)
  burnStack()
  key.xorWith(derived.data)
  if hdIsValid(Secp256k1, key): ok()
  else: err()

func decryptMultiplied(
    raw: openArray[byte], passphrase: string, key: var openArray[byte]
): Opt[void] =
  # The owner's factor
  if (raw[2] and lotFlag) == 0:
    stretch(passphrase, raw.toOpenArray(7, 14), key)
  else:
    var buf = SecretBytes.init(40)
    stretch(passphrase, raw.toOpenArray(7, 10), buf.data.toOpenArray(0, 31))
    buf.data.toOpenArray(32, 39).assign(raw.toOpenArray(7, 14))
    var factor = doubleSha256(buf.data, secret = true)
    key.assign(factor)
    burn(factor)
  if not hdIsValid(Secp256k1, key):
    return err()

  # The seed for the other factor
  var
    derived = SecretBytes.init(64)
    seed = SecretBytes.init(32)
    aes: aes256
  scrypt(
    hdPublicKey(Secp256k1, key), raw.toOpenArray(3, 14), 1024, 1, 1,
    derived.data)
  aes.init(derived.data.toOpenArray(32, 63))
  aes.decrypt(raw.toOpenArray(23, 38), seed.data.toOpenArray(16, 31))
  seed.data.toOpenArray(16, 31).xorWith(derived.data.toOpenArray(16, 31))
  seed.data.toOpenArray(0, 7).assign(raw.toOpenArray(15, 22))
  seed.data.toOpenArray(8, 23).assign(seed.data.toOpenArray(16, 31))
  aes.decrypt(seed.data.toOpenArray(0, 15), seed.data.toOpenArray(0, 15))
  burnObject(aes)
  burnStack()
  seed.data.toOpenArray(0, 15).xorWith(derived.data)

  var factor = doubleSha256(seed.data.toOpenArray(0, 23), secret = true)
  let res = tweakMulPrivate(key, factor)
  burn(factor)
  res

func decryptBip38*(
    encrypted, passphrase: string, addressPrefix: openArray[byte] = [0'u8]
): Result[WifKey, Bip38Error] =
  ## The private key, and whether its address uses the compressed public key.
  ## `addressPrefix` is `p2pkhPrefix` of the coin. A wrong one cannot be told from a
  ## wrong passphrase.
  # Wiped in case that the text is a private key without encryption
  let decoded = SecretBytes.decodeBase58Check(encrypted).valueOr:
    return err(
      if error == Base58Error.Checksum: Bip38Error.Checksum
      else: Bip38Error.Encoding)
  template raw: untyped = decoded.data
  if raw.len != encryptedLen or raw[0] != 1 or
      raw[1] notin [plainPrefix, multipliedPrefix]:
    return err(Bip38Error.Encoding)
  let
    multiplied = raw[1] == multipliedPrefix
    flags = raw[2]
    known =
      if multiplied: (flags and not (compressedFlag or lotFlag)) == 0
      else: (flags and not compressedFlag) == plainFlags
  if not known:
    return err(Bip38Error.Flags)
  # With refc, `valueOr` would leave a copy of the string in memory
  var normalized = nfc(passphrase)
  if normalized.isErr:
    return err(toBip38Error(normalized.error))

  var key = SecretBytes.init(32)
  let
    compressed = (flags and compressedFlag) != 0
    decrypted =
      if multiplied: decryptMultiplied(raw, normalized.get(), key.data)
      else: decryptPlain(raw, normalized.get(), key.data)
  burn(normalized.get())
  if decrypted.isErr or addressHash(key.data, compressed, addressPrefix) !=
      raw.toOpenArray(3, 6):
    return err(Bip38Error.Passphrase)
  ok(WifKey(key: move(key), compressed: compressed))

func encryptBip38*(
    key: openArray[byte], passphrase: string, compressed = true,
    addressPrefix: openArray[byte] = [0'u8]): Result[string, Bip38Error] =
  ## `compressed` tells whether the key's address uses the compressed public
  ## key, and `addressPrefix` is `p2pkhPrefix` of the coin.
  if not hdIsValid(Secp256k1, key):
    return err(Bip38Error.InvalidKey)
  # See above
  var normalized = nfc(passphrase)
  if normalized.isErr:
    return err(toBip38Error(normalized.error))

  let hash = addressHash(key, compressed, addressPrefix)
  var
    raw: array[encryptedLen, byte]
    derived = SecretBytes.init(64)
    aes: aes256
  stretch(normalized.get(), hash, derived.data)
  burn(normalized.get())
  raw[0] = 1
  raw[1] = plainPrefix
  raw[2] = plainFlags or (if compressed: compressedFlag else: 0)
  raw.toOpenArray(3, 6).assign(hash)
  raw.toOpenArray(7, 38).assign(key)
  raw.toOpenArray(7, 38).xorWith(derived.data)
  aes.init(derived.data.toOpenArray(32, 63))
  aes.encrypt(raw.toOpenArray(7, 22), raw.toOpenArray(7, 22))
  aes.encrypt(raw.toOpenArray(23, 38), raw.toOpenArray(23, 38))
  burnObject(aes)
  burnStack()
  ok(encodeBase58Check(raw))
