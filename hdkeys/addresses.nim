# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Addresses of chains that use secp256k1. Needs the package `secp256k1`.

import
  std/strutils,
  results, nimcrypto/keccak, stew/[arrayops, byteutils],
  ./curves/secp,
  ./encoding/[base58, bech32, cashaddr],
  ./private/hashes,
  ./[bip32, coins, taproot]

export results, bip32, coins

type AddressError* {.pure.} = enum
  UnsupportedKind = "chain has no addresses of this kind"
  CoinPrefix = "coin has no valid prefix for this kind of address"
  InvalidKey = "public key is not valid for secp256k1"
  Encoding = "text is not an address"
  Checksum = "checksum does not match"
  OtherChain = "address is for another chain or of an unknown type"

const
  # `ADD_PRE_FIX_BYTE_MAINNET` in tronprotocol/java-tron 7eef75b
  tronPrefix = 0x41'u8
  # `TokenType::AccountID` in XRPLF/rippled e5f33a8
  xrpPrefix = 0x00'u8
  hashLen = 20

func encodeEip55*(address: array[20, byte]): string =
  ## Hexadecimal text with the checksum of
  ## [ERC-55](https://eips.ethereum.org/EIPS/eip-55) in upper case letters.
  var res = "0x" & address.toHex
  let hash = keccak256.digest(res.toOpenArrayByte(2, res.high)).data
  for i in 0 ..< 40:
    if ((hash[i div 2] shr (if i mod 2 == 0: 4 else: 0)) and 0xf) >= 8:
      res[2 + i] = res[2 + i].toUpperAscii
  res

func decodeEip55*(s: string): Result[array[20, byte], AddressError] =
  ## Text with letters in one case only has no checksum and is accepted.
  if s.len != 42 or not s.startsWith("0x"):
    return err(AddressError.Encoding)
  let
    address =
      try: hexToByteArray[20](s)
      except ValueError: return err(AddressError.Encoding)
    digits = s[2 .. ^1]
  if digits != digits.toLowerAscii and digits != digits.toUpperAscii and
      s != encodeEip55(address):
    return err(AddressError.Checksum)
  ok(address)

func ethereumAddress(publicKey: openArray[byte]): array[20, byte] =
  let hash = keccak256.digest(
    uncompressedPublicKey(publicKey).toOpenArray(1, 64)).data
  array[20, byte].initCopyFrom(hash.toOpenArray(12, 31))

func base58Address(
    prefix, hash: openArray[byte], alphabet = bitcoinAlphabet
): Result[string, AddressError] =
  if prefix.len == 0:
    return err(AddressError.CoinPrefix)
  ok(encodeBase58Check(@prefix & @hash, alphabet))

func addressForValid(
    publicKey: openArray[byte], coin: Coin, kind: AddressKind
): Result[string, AddressError] =
  ## Address for a public key that is known to be valid
  if kind notin coin.kinds:
    return err(AddressError.UnsupportedKind)
  # The encoders below get data with a valid length, so nothing else can fail
  const prefixError = AddressError.CoinPrefix
  case kind
  of AddressKind.P2pkh:
    base58Address(coin.p2pkhPrefix, hash160(publicKey))
  of AddressKind.P2shP2wpkh:
    # The script is a witness program of version 0 with the key hash
    base58Address(
      coin.p2shPrefix, hash160(@[0x00'u8, 0x14] & @(hash160(publicKey))))
  of AddressKind.P2wpkh:
    encodeSegwit(coin.textPrefix, 0, hash160(publicKey)).orErr(prefixError)
  of AddressKind.P2tr:
    let key = ? taprootPublicKey(publicKey).orErr(AddressError.InvalidKey)
    encodeSegwit(coin.textPrefix, 1, key).orErr(prefixError)
  of AddressKind.CashAddr:
    encodeCashAddr(coin.textPrefix, 0, hash160(publicKey)).orErr(prefixError)
  of AddressKind.Ethereum:
    ok(encodeEip55(ethereumAddress(publicKey)))
  of AddressKind.Cosmos:
    encodeBech32(
      coin.textPrefix, toBase32(hash160(publicKey)),
      Bech32Variant.Bech32).orErr(prefixError)
  of AddressKind.Injective:
    encodeBech32(
      coin.textPrefix, toBase32(ethereumAddress(publicKey)),
      Bech32Variant.Bech32).orErr(prefixError)
  of AddressKind.Tron:
    base58Address([tronPrefix], ethereumAddress(publicKey))
  of AddressKind.Xrp:
    base58Address([xrpPrefix], hash160(publicKey), xrpAlphabet)

func address*(
    publicKey: openArray[byte], coin: Coin, kind: AddressKind
): Result[string, AddressError] =
  ## Address for a public key in the 33 byte form of BIP-32.
  if kind in coin.kinds and not hdIsValidPublic(Secp256k1, publicKey):
    return err(AddressError.InvalidKey)
  publicKey.addressForValid(coin, kind)

func address*(
    key: Bip32PublicKey, coin: Coin, kind: AddressKind
): Result[string, AddressError] =
  ## Address for a derived key. See `hdkeys/bip44` for the paths that belong to
  ## each kind.
  let publicKey = key.toRaw
  # The other keys are valid. This is a variable that was never assigned.
  if kind in coin.kinds and publicKey[0] == 0:
    return err(AddressError.InvalidKey)
  publicKey.addressForValid(coin, kind)

func p2pkhScript(hash: openArray[byte]): seq[byte] =
  # DUP HASH160 <hash> EQUALVERIFY CHECKSIG
  @[0x76'u8, 0xa9, 0x14] & @hash & @[0x88'u8, 0xac]

func p2shScript(hash: openArray[byte]): seq[byte] =
  # HASH160 <hash> EQUAL
  @[0xa9'u8, 0x14] & @hash & @[0x87'u8]

func base58Script(coin: Coin, data: openArray[byte]): Opt[seq[byte]] =
  ## The script for the decoded data, if this kind of address belongs to the coin
  template hashAfter(prefix: seq[byte]): untyped =
    data.toOpenArray(prefix.len, data.high)
  template hasPrefix(prefix: seq[byte]): bool =
    prefix.len > 0 and data.len == prefix.len + hashLen and
      data.toOpenArray(0, prefix.high) == prefix
  if hasPrefix(coin.p2pkhPrefix):
    Opt.some(p2pkhScript(hashAfter(coin.p2pkhPrefix)))
  elif hasPrefix(coin.p2shPrefix):
    Opt.some(p2shScript(hashAfter(coin.p2shPrefix)))
  else:
    Opt.none(seq[byte])

func scriptPubKey*(coin: Coin, address: string): Result[seq[byte], AddressError] =
  ## Check an address and return the output script that pays to it. For chains
  ## with addresses as in Bitcoin. Supports P2PKH, P2SH and all versions of
  ## segwit, and cashaddr where the chain uses it, but not its addresses for tokens
  ## or for hashes of 32 bytes.
  const
    segwitKinds = {AddressKind.P2wpkh, AddressKind.P2tr}
    base58Kinds = {AddressKind.P2pkh, AddressKind.P2shP2wpkh}
    maxBase58Len = 36 # For 26 bytes. Cashaddr has at least 42 characters.
  if coin.kinds * (segwitKinds + base58Kinds + {AddressKind.CashAddr}) == {}:
    return err(AddressError.UnsupportedKind)
  if AddressKind.CashAddr in coin.kinds and address.len > maxBase58Len:
    let decoded = decodeCashAddr(coin.textPrefix, address).valueOr:
      return err(
        case error
        of CashAddrError.Checksum: AddressError.Checksum
        of CashAddrError.Prefix: AddressError.OtherChain
        else: AddressError.Encoding)
    if decoded.hash.len != hashLen:
      return err(AddressError.OtherChain)
    return
      case decoded.kind
      of 0: ok(p2pkhScript(decoded.hash))
      of 1: ok(p2shScript(decoded.hash))
      else: err(AddressError.OtherChain)

  # Base58 comes first, since such an address can start like a segwit address. An
  # example for Litecoin is LTC1k3nLCwaQR1Kbxug2fqMmQVg6xBRhxw.
  # `SecretBytes` is for the case that the text is a private key.
  let raw = SecretBytes.decodeBase58Check(address)
  if raw.isOk and base58Kinds * coin.kinds != {}:
    let script = coin.base58Script(raw[].data)
    if script.isSome:
      return ok(script[])
  if segwitKinds * coin.kinds != {} and
      address.toLowerAscii.startsWith(coin.textPrefix & '1'):
    let decoded = decodeSegwit(coin.textPrefix, address)
    if decoded.isOk:
      # A push of the version (0, or 0x51 and up) and one of the program
      let version = byte(decoded[].version)
      return ok(
        @[if version == 0: 0'u8 else: 0x50 + version,
          byte(decoded[].program.len)] & decoded[].program)
    if raw.isErr:
      return err(
        if decoded.error == Bech32Error.Checksum: AddressError.Checksum
        else: AddressError.Encoding)
  err(
    if raw.isOk or decodeBech32(address).isOk: AddressError.OtherChain
    elif raw.error == Base58Error.Checksum: AddressError.Checksum
    else: AddressError.Encoding)
