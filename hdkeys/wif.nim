# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Wallet import format, the text form of single Bitcoin private keys. Needs the
## package `secp256k1`.

import
  results, stew/assign2,
  ./curves/secp,
  ./encoding/base58,
  ./secrets

export results, secrets

type
  WifError* {.pure.} = enum
    Encoding = "text is not in wallet import format"
    Checksum = "checksum does not match"
    Version = "key is for another chain"
    InvalidKey = "key is not valid for secp256k1"

  WifKey* = object
    key*: SecretBytes ## The 32 bytes of the private key
    compressed*: bool ## Addresses use the compressed public key

func encodeWif*(key: openArray[byte], version: byte, compressed = true): string =
  ## `key` must be a valid private key, and `version` is `wifPrefix` of the coin,
  ## for example 0x80 for Bitcoin. Wiping the string is up to the caller.
  doAssert hdIsValid(Secp256k1, key), "invalid private key"
  var raw = SecretBytes.init(33 + ord(compressed))
  raw.data[0] = version
  raw.data.toOpenArray(1, 32).assign(key)
  if compressed:
    raw.data[33] = 1
  encodeBase58Check(raw)

func encodeWif*(k: WifKey, version: byte): string =
  encodeWif(k.key.data, version, k.compressed)

func decodeWif*(s: string, version: byte): Result[WifKey, WifError] =
  ## `version` is `wifPrefix` of the coin. Keys with another one are rejected.
  let raw = SecretBytes.decodeBase58Check(s).valueOr:
    return err(
      if error == Base58Error.Checksum: WifError.Checksum else: WifError.Encoding)
  if raw.len notin [33, 34] or (raw.len == 34 and raw.data[33] != 1):
    return err(WifError.Encoding)
  if raw.data[0] != version:
    return err(WifError.Version)
  if not hdIsValid(Secp256k1, raw.data.toOpenArray(1, 32)):
    return err(WifError.InvalidKey)
  ok(WifKey(
    key: SecretBytes.init(raw.data.toOpenArray(1, 32)),
    compressed: raw.len == 34))
