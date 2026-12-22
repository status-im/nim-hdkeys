# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Entropy for other wallets, derived from one master key as in
## [BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki).
## Needs the package `secp256k1`.

import
  results,
  ./private/kdf,
  ./curves/secp,
  ./[bip32, bip39, wif]

export results, bip32, bip39, wif

type Bip85Error* {.pure.} = enum
  NotMaster = "entropy is only derived from master keys"
  PathNumber = "number in the derivation path must be less than 2^31"
  PathTooLong = "derivation path has more than 255 levels"
  WordCount = "phrase must have 12, 15, 18, 21 or 24 words"
  Size = "number of bytes must be from 16 to 64"
  InvalidKey = "this index has no valid key, use the next one"

const purpose = 83696968'u32

func bip85Entropy*(
    k: Bip32PrivateKey, path: openArray[uint32]
): Result[SecretBytes, Bip85Error] =
  ## The 64 bytes for `m/83696968'` followed by the levels in `path`, for
  ## applications without a function of their own. Levels are always hardened, so
  ## `path` has the plain numbers, starting with the one of the application.
  var indices = @[hardened(purpose)]
  for number in path:
    if number.isHardened:
      return err(Bip85Error.PathNumber)
    indices.add(hardened(number))
  let
    full = HdPath.init(indices, absolute = true).valueOr:
      return err(Bip85Error.PathTooLong)
    child = k.derive(full).valueOr:
      return err(
        if error == HdError.PathNotFromMaster: Bip85Error.NotMaster
        else: Bip85Error.InvalidKey)

  const label = "bip-entropy-from-k"
  var
    key {.noinit.}: HmacKey[sha512]
    mac {.noinit.}: Hmac[sha512]
    res = SecretBytes.init(64)
  key.init(label.toOpenArrayByte(0, label.high))
  mac.start(key)
  mac.update(child.data)
  mac.finish(res.data)
  ok(move(res))

func bip85Mnemonic*(
    k: Bip32PrivateKey, words: int, index: uint32,
    wordlist: Bip39Wordlist = englishWords): Result[Mnemonic, Bip85Error] =
  ## A BIP-39 phrase.
  if words notin [12, 15, 18, 21, 24]:
    return err(Bip85Error.WordCount)
  let entropy =
    ? k.bip85Entropy([39'u32, wordlist.bip85Code, uint32(words), index])
  ok(Mnemonic.fromEntropy(
    entropy.data.toOpenArray(0, words div 3 * 4 - 1), wordlist).expect("valid size"))

func wifFromEntropy(
    entropy: openArray[byte]): Result[WifKey, Bip85Error] =
  ## Last step of `bip85Wif`. Only of use for tests, since entropy without a
  ## valid key is too rare to find.
  doAssert entropy.len == 64
  if not hdIsValid(Secp256k1, entropy.toOpenArray(0, 31)):
    return err(Bip85Error.InvalidKey)
  ok(WifKey(
    key: SecretBytes.init(entropy.toOpenArray(0, 31)), compressed: true))

func bip85Wif*(
    k: Bip32PrivateKey, index: uint32): Result[WifKey, Bip85Error] =
  ## A private key for `encodeWif`.
  let entropy = ? k.bip85Entropy([2'u32, index])
  wifFromEntropy(entropy.data)

func xprvFromEntropy(
    entropy: openArray[byte]): Result[Bip32PrivateKey, Bip85Error] =
  ## Last step of `bip85Xprv`. See above.
  doAssert entropy.len == 64
  # The chain code comes first, unlike in BIP-32
  Bip32PrivateKey.init(
    entropy.toOpenArray(32, 63), entropy.toOpenArray(0, 31)
  ).orErr(Bip85Error.InvalidKey)

func bip85Xprv*(
    k: Bip32PrivateKey, index: uint32): Result[Bip32PrivateKey, Bip85Error] =
  ## A master key.
  let entropy = ? k.bip85Entropy([32'u32, index])
  xprvFromEntropy(entropy.data)

func bip85Bytes*(
    k: Bip32PrivateKey, size: int, index: uint32): Result[SecretBytes, Bip85Error] =
  ## Plain bytes, called HEX in the BIP.
  if size < 16 or size > 64:
    return err(Bip85Error.Size)
  var entropy = ? k.bip85Entropy([128169'u32, uint32(size), index])
  entropy.shrink(size)
  ok(move(entropy))
