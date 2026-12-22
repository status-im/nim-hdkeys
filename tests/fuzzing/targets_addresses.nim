# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[bitops, sequtils, strutils],
  nimcrypto/[keccak, ripemd, sha2],
  ../../hdkeys/[addresses, bip32, taproot],
  ../../hdkeys/curves/secp,
  ../../hdkeys/encoding/[base58, bech32, cashaddr],
  ./fuzzing_helpers

const builtinCoins* = {
  # All coins of the library, by the name of the constant
  "bitcoin": bitcoin, "bitcoinTestnet": bitcoinTestnet,
  "bitcoinRegtest": bitcoinRegtest, "litecoin": litecoin,
  "litecoinTestnet": litecoinTestnet, "dogecoin": dogecoin, "dash": dash,
  "zcash": zcash, "bitcoinCash": bitcoinCash, "ethereum": ethereum,
  "ethereumClassic": ethereumClassic, "theta": theta, "vechain": vechain,
  "celo": celo, "tron": tron, "xrp": xrp, "injective": injective,
  "cosmosHub": cosmosHub, "akash": akash, "axelar": axelar,
  "celestia": celestia, "dydx": dydx, "fetchAi": fetchAi, "neutron": neutron,
  "osmosis": osmosis, "terra": terra, "cryptoOrg": cryptoOrg, "kava": kava,
  "band": band, "secret": secret, "thorchain": thorchain,
}

func toCoin*(name: string): Coin =
  for (key, coin) in builtinCoins:
    if key == name:
      return coin
  raiseAssert "unknown coin " & name

func bitText(data: openArray[byte], width: int): string =
  for v in data:
    result.add(toBin(int(v), width))

func takePrefix(f: var FuzzInput, maxLen: int): string =
  ## Text that is allowed as a prefix of Bech32 and cashaddr
  for _ in 0 .. f.takeBelow(maxLen):
    var c = char(0x21 + f.takeBelow(0x7e - 0x21 + 1))
    if c in {'A' .. 'Z', ':'}:
      c = 'x'
    result.add(c)

func changed(f: var FuzzInput, s: string, start: int): string =
  ## Replace one Bech32 character from `start` on with another one
  let i = start + f.takeBelow(s.len - start)
  result = s
  result[i] = base32Char(
    byte((base32Digit(s[i]) + 1 + f.takeBelow(31)) mod 32))

proc fuzzBech32*(data: openArray[byte]): bool =
  ## Round trips, and comparison with a slow conversion of groups
  let raw = text(data)
  let decoded = decodeBech32(raw)
  if decoded.isOk:
    doAssert encodeBech32(
      decoded[].prefix, decoded[].data, decoded[].variant).get() == raw.toLowerAscii

  let groups = toBase32(data)
  var bits = bitText(data, 8)
  bits.add(repeat('0', (5 - bits.len mod 5) mod 5))
  doAssert bitText(groups, 5) == bits
  doAssert fromBase32(groups).get() == @data
  var few = newSeq[byte](data.len)
  for i, b in data:
    few[i] = b and 31
  let
    fewBits = bitText(few, 5)
    whole = fewBits.len - fewBits.len mod 8
    joined = fromBase32(few)
  doAssert joined.isSome ==
    (fewBits.len - whole <= 4 and '1' notin fewBits[whole .. ^1])
  if joined.isSome:
    doAssert bitText(joined[], 8) == fewBits[0 ..< whole]

  var f = FuzzInput.init(data)
  let
    prefix = f.takePrefix(20)
    version = f.takeBelow(18)
    program = f.takeBytes(f.takeBelow(42))
    address = encodeSegwit(prefix, version, program)
    # Prefix, separator, version, program and checksum
    size = prefix.len + 1 + 1 + (program.len * 8 + 4) div 5 + 6
  doAssert address.isOk == (
    version <= 16 and program.len in 2 .. 40 and
    (version > 0 or program.len in [20, 32]) and size <= 90)
  if address.isErr:
    return false
  let witness = WitnessProgram(version: version, program: program)
  doAssert decodeSegwit(prefix, address[]).get() == witness
  doAssert decodeSegwit(prefix, address[].toUpperAscii).get() == witness
  doAssert decodeSegwit(prefix & "x", address[]).error == Bech32Error.OtherPrefix
  let wrong = decodeBech32(f.changed(address[], prefix.len + 1))
  doAssert wrong.isErr or wrong[].variant != decodeBech32(address[])[].variant
  true

proc fuzzCashAddr*(data: openArray[byte]): bool =
  let raw = text(data)
  for prefix in ["bitcoincash", "a"]:
    let decoded = decodeCashAddr(prefix, raw)
    if decoded.isOk:
      let canonical = encodeCashAddr(prefix, decoded[].kind, decoded[].hash).get()
      doAssert raw.toLowerAscii in [canonical, canonical[prefix.len + 1 .. ^1]]

  var f = FuzzInput.init(data)
  let
    prefix = f.takePrefix(20)
    kind = f.takeBelow(18)
    hash = f.takeBytes(f.takeBelow(17) * 4 + 4)
    address = encodeCashAddr(prefix, kind, hash)
  doAssert address.isOk ==
    (kind < 16 and hash.len in [20, 24, 28, 32, 40, 48, 56, 64])
  if address.isErr:
    return false
  let expected = CashAddress(kind: kind, hash: hash)
  doAssert decodeCashAddr(prefix, address[]).get() == expected
  doAssert decodeCashAddr(prefix, address[].toUpperAscii).get() == expected
  doAssert decodeCashAddr(prefix, address[][prefix.len + 1 .. ^1]).get() == expected
  doAssert decodeCashAddr(
    prefix, f.changed(address[], prefix.len + 1)).error == CashAddrError.Checksum
  true

func hashText(hash: openArray[byte]): string =
  for b in hash:
    result.add(b.toHex(2).toLowerAscii)

func naiveEip55(address: openArray[byte]): string =
  ## As described in ERC-55: a letter is in upper case if the first bit of the
  ## matching digit of the hash is set
  let
    digits = hashText(address)
    hash = hashText(keccak256.digest(digits.toOpenArrayByte(0, digits.high)).data)
  result = "0x"
  for i, c in digits:
    result.add(if hash[i] in {'8', '9', 'a' .. 'f'}: c.toUpperAscii else: c)

proc fuzzEip55*(data: openArray[byte]): bool =
  let raw = decodeEip55(text(data))
  if raw.isOk:
    doAssert encodeEip55(raw[]).toLowerAscii == text(data).toLowerAscii

  var
    f = FuzzInput.init(data)
    address: array[20, byte]
  for b in address.mitems:
    b = f.takeByte
  let encoded = encodeEip55(address)
  doAssert encoded == naiveEip55(address)
  doAssert decodeEip55(encoded).get() == address
  doAssert decodeEip55(encoded.toLowerAscii).get() == address
  doAssert decodeEip55("0x" & encoded[2 .. ^1].toUpperAscii).get() == address

  # Change the case of one letter. What is left may be in one case only.
  var wrong = encoded
  let i = 2 + f.takeBelow(40)
  if wrong[i] notin Letters:
    return false
  wrong[i] = if wrong[i].isUpperAscii: wrong[i].toLowerAscii else: wrong[i].toUpperAscii
  let digits = wrong[2 .. ^1]
  if digits in [digits.toLowerAscii, digits.toUpperAscii]:
    return false
  doAssert decodeEip55(wrong).error == AddressError.Checksum
  true

func pubKeyScript(hash: openArray[byte]): seq[byte] =
  @[0x76'u8, 0xa9, 20] & @hash & @[0x88'u8, 0xac]

func scriptHashScript(hash: openArray[byte]): seq[byte] =
  @[0xa9'u8, 20] & @hash & @[0x87'u8]

func canonical(coin: Coin, script: seq[byte], base58: bool): string =
  ## The address for a script
  if script[0] == 0x76 and base58:
    encodeBase58Check(coin.p2pkhPrefix & script[3 .. 22])
  elif script[0] == 0xa9 and base58:
    encodeBase58Check(coin.p2shPrefix & script[2 .. 21])
  elif script[0] == 0x76:
    encodeCashAddr(coin.textPrefix, 0, script[3 .. 22]).get()
  elif script[0] == 0xa9:
    encodeCashAddr(coin.textPrefix, 1, script[2 .. 21]).get()
  else:
    encodeSegwit(
      coin.textPrefix, if script[0] == 0: 0 else: int(script[0]) - 0x50,
      script[2 .. ^1]).get()

proc fuzzScript*(data: openArray[byte]): bool =
  ## Whatever is accepted as an address has one canonical form
  let raw = text(data)
  for (_, coin) in builtinCoins:
    let script = scriptPubKey(coin, raw)
    if script.isOk:
      let form = canonical(coin, script[], base58 = raw.len <= 36)
      doAssert form in
        [raw, raw.toLowerAscii, coin.textPrefix & ":" & raw.toLowerAscii]

  # Addresses with any prefix and hash size
  var f = FuzzInput.init(data)
  let
    coin = builtinCoins[f.takeBelow(9)][1]
    prefix = [coin.p2pkhPrefix, coin.p2shPrefix, f.takeBytes(1), @[]][f.takeBelow(4)]
    hash = f.takeBytes(if f.takeBelow(4) == 0: f.takeBelow(40) else: 20)
    address = encodeBase58Check(prefix & hash)
    script = scriptPubKey(coin, address)
    bytes = prefix & hash
  if AddressKind.CashAddr in coin.kinds and address.len > 36:
    doAssert script.isErr
    return false
  # The prefix can also be found in the hash
  var expected: seq[byte]
  if bytes.len == coin.p2pkhPrefix.len + 20:
    if bytes[0 ..< coin.p2pkhPrefix.len] == coin.p2pkhPrefix:
      expected = pubKeyScript(bytes[coin.p2pkhPrefix.len .. ^1])
    elif bytes[0 ..< coin.p2shPrefix.len] == coin.p2shPrefix:
      expected = scriptHashScript(bytes[coin.p2shPrefix.len .. ^1])
  if expected.len == 0:
    doAssert script.error == AddressError.OtherChain
    return false
  doAssert script.get() == expected
  true

proc fuzzAddress*(data: openArray[byte]): bool =
  ## Each address contains the right hash of the key
  var f = FuzzInput.init(data)
  let
    coin = builtinCoins[f.takeBelow(builtinCoins.len)][1]
    supported = coin.kinds.toSeq
    kind =
      if f.takeBelow(4) == 0: AddressKind(f.takeBelow(int(high(AddressKind)) + 1))
      else: supported[f.takeBelow(supported.len)]
    key = f.takeBytes(32)
  if not hdIsValid(Secp256k1, key):
    return false
  let
    public = hdPublicKey(Secp256k1, key)
    address = public.address(coin, kind)
  doAssert address.isOk == (kind in coin.kinds)
  if address.isErr:
    doAssert address.error == AddressError.UnsupportedKind
    return false
  let
    keyHash = @(ripemd160.digest(sha256.digest(public).data).data)
    ethHash = @(keccak256.digest(
      uncompressedPublicKey(public).toOpenArray(1, 64)).data)[12 .. ^1]
  case kind
  of AddressKind.P2pkh, AddressKind.CashAddr:
    doAssert scriptPubKey(coin, address[]).get() == pubKeyScript(keyHash)
  of AddressKind.P2shP2wpkh:
    let script = @[0'u8, 20] & keyHash
    doAssert scriptPubKey(coin, address[]).get() ==
      scriptHashScript(ripemd160.digest(sha256.digest(script).data).data)
  of AddressKind.P2wpkh:
    doAssert scriptPubKey(coin, address[]).get() == @[0'u8, 20] & keyHash
  of AddressKind.P2tr:
    let output = hdPublicKey(Secp256k1, taprootPrivateKey(key).get().data)
    doAssert scriptPubKey(coin, address[]).get() == @[0x51'u8, 32] & output[1 .. 32]
  of AddressKind.Ethereum:
    doAssert address[] == naiveEip55(ethHash)
  of AddressKind.Cosmos, AddressKind.Injective:
    let decoded = decodeBech32(address[]).get()
    doAssert decoded.prefix == coin.textPrefix
    doAssert decoded.variant == Bech32Variant.Bech32
    doAssert fromBase32(decoded.data).get() ==
      (if kind == AddressKind.Cosmos: keyHash else: ethHash)
  of AddressKind.Tron:
    doAssert seq[byte].decodeBase58Check(address[]).get() == @[0x41'u8] & ethHash
  of AddressKind.Xrp:
    doAssert address[].len in 25 .. 35 and address[][0] == 'r'
    doAssert seq[byte].decodeBase58Check(address[], xrpAlphabet).get() ==
      @[0'u8] & keyHash
  true

proc fuzzTaproot*(data: openArray[byte]): bool =
  ## The private output key belongs to the public one, for any internal key
  var f = FuzzInput.init(data)
  let
    key = f.takeBytes(32)
    hasRoot = f.takeByte.testBit(0)
  var root: array[32, byte]
  for b in root.mitems:
    b = f.takeByte
  let merkleRoot =
    if hasRoot: Opt.some(root) else: Opt.none(array[32, byte])
  if not hdIsValid(Secp256k1, key):
    doAssert taprootPrivateKey(key, merkleRoot).error == TaprootError.InvalidKey
    return false
  let
    internal = hdPublicKey(Secp256k1, key)
    private = taprootPrivateKey(key, merkleRoot).get()
    public = taprootPublicKey(internal, merkleRoot).get()
  doAssert hdPublicKey(Secp256k1, private.data)[1 .. 32] == @public
  doAssert taprootPublicKey(internal[1 .. 32], merkleRoot).get() == public
  # Both keys with this x coordinate lead to the same output key
  var negated = SecretBytes.init(key)
  negatePrivate(negated.data)
  doAssert taprootPrivateKey(negated.data, merkleRoot).get() == private
  true
