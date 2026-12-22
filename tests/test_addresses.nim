# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[enumutils, strutils],
  ./helpers, ./fuzzing/targets_addresses,
  ../hdkeys/[addresses, bip32, bip39, bip44, wif],
  ../hdkeys/curves/secp,
  ../hdkeys/encoding/[base58, bech32, cashaddr]

func toEnum(T: type enum, name: string): T =
  for value in T:
    if value.symbolName == name:
      return value
  raiseAssert "unknown value " & name

func mainKind(coin: Coin): AddressKind =
  ## The kind of address that wallets use by default
  for kind in [AddressKind.P2wpkh, AddressKind.CashAddr]:
    if kind in coin.kinds:
      return kind
  for kind in coin.kinds:
    return kind

proc checkKey(coin: Coin, kind, text: string, data: seq[byte]) =
  ## An entry from the key file of a node
  case kind
  of "address":
    check scriptPubKey(coin, text).get() == data
  of "wif", "wif-uncompressed":
    let
      compressed = kind == "wif"
      key = decodeWif(text, coin.wifPrefix.get()).get()
    check:
      @(key.key.data) == data
      key.compressed == compressed
      encodeWif(data, coin.wifPrefix.get(), compressed) == text
  else:
    raiseAssert "unknown kind " & kind

suite "Addresses":
  test "one key on all chains":
    let
      file = vectorJson("addresses_trustwallet.json")
      items = file{"coins"}
      key = hdPublicKey(Secp256k1, bytes(file{"privateKey"}.getStr))
    check items.len == 30
    for item in items:
      let name = item{0}.getStr
      checkpoint name
      let coin =
        case name
        # These two are not in the library
        of "syscoin":
          Coin(name: "Syscoin", kinds: {AddressKind.P2wpkh}, textPrefix: "sys")
        of "nativeEvmos":
          Coin(name: "Evmos", kinds: {AddressKind.Injective}, textPrefix: "evmos")
        else: toCoin(name)
      check key.address(coin, coin.mainKind).get() == item{5}.getStr

  test "from mnemonic to address":
    let
      file = vectorJson("addresses_derivation.json")
      items = file{"addresses"}
      accounts = file{"accounts"}
    check:
      items.len == 18
      accounts.len == 6
    var
      phrase = ""
      master: Bip32PrivateKey
    template useMaster(item: JsonNode) =
      checkpoint item{0}.getStr & " " & item{3}.getStr
      if item{1}.getStr != phrase:
        phrase = item{1}.getStr
        let seed = Mnemonic.parse(phrase).get().toSeed().get()
        master = Bip32PrivateKey.fromSeed(seed.data).get()

    for item in items:
      useMaster item
      let
        coin = toCoin(item{2}.getStr)
        path = PathPreset.toEnum(item{3}.getStr).path(
          coin, uint32(item{4}.getInt), uint32(item{5}.getInt), uint32(item{6}.getInt))
        key = master.derive(path.get()).get().toPublic
      check key.address(coin, AddressKind.toEnum(item{7}.getStr)).get() ==
        item{8}.getStr

    for item in accounts:
      useMaster item
      let
        coin = toCoin(item{2}.getStr)
        purpose = Purpose.toEnum(item{3}.getStr)
        level = ($purpose)[3 .. ^1] # Bip44 is 44'
        path = "m/" & level & "'/" & $coin.coinType & "'/0'"
        key = master.derive(HdPath.parse(path).get()).get()
        versions = coin.keyVersions[purpose].get()
      check:
        key.encode(versions.private) == item{4}.getStr
        key.toPublic.encode(versions.public) == item{5}.getStr

  test "regtest addresses of Bitcoin Core":
    let items = vectorJson("addresses_bitcoin_core.json"){"regtest"}
    check items.len == 3
    let versions = bitcoinRegtest.keyVersions[Purpose.Bip44].get()
    for item in items:
      let
        master = Bip32PrivateKey.parse(item{0}.getStr, versions.private).get()
        key = master.derive(HdPath.parse(item{1}.getStr).get()).get().toPublic
      check key.address(bitcoinRegtest, AddressKind.P2wpkh).get() == item{2}.getStr

  test "valid addresses and private keys of Bitcoin Core":
    let items = vectorJson("addresses_bitcoin_core.json"){"valid"}
    check items.len == 70
    for item in items:
      let coin =
        case item{0}.getStr
        of "main": bitcoin
        of "testnet4", "signet": bitcoinTestnet
        of "regtest": bitcoinRegtest
        else: raiseAssert "unknown chain"
      coin.checkKey(item{1}.getStr, item{2}.getStr, bytes(item{3}.getStr))

  test "invalid addresses of Bitcoin Core":
    let items = vectorJson("addresses_bitcoin_core.json"){"invalid"}
    check items.len == 70
    for item in items:
      let text = item{0}.getStr
      checkpoint text
      check:
        scriptPubKey(bitcoin, text).error.symbolName == item{1}.getStr
        scriptPubKey(bitcoinTestnet, text).error.symbolName == item{2}.getStr
        scriptPubKey(bitcoinRegtest, text).error.symbolName == item{3}.getStr

  test "addresses and private keys of other nodes":
    let items = vectorJson("addresses_nodes.json"){"keys"}
    check items.len == 134
    for item in items:
      checkpoint item{2}.getStr
      toCoin(item{0}.getStr).checkKey(
        item{1}.getStr, item{2}.getStr, bytes(item{3}.getStr))

  test "segwit addresses":
    let items = vectorJson("addresses_bech32.json"){"validAddresses"}
    check items.len == 8
    for item in items:
      let
        text = item{0}.getStr
        coin = if text.toLowerAscii.startsWith("bc"): bitcoin else: bitcoinTestnet
      check scriptPubKey(coin, text).get().hex == item{1}.getStr

  test "segwit addresses of another chain":
    let key = hdPublicKey(Secp256k1, bytes(repeat("46", 32)))
    for kind in [AddressKind.P2wpkh, AddressKind.P2tr]:
      let text = key.address(bitcoin, kind).get()
      for coin in [bitcoinTestnet, bitcoinRegtest, dogecoin, dash]:
        check scriptPubKey(coin, text).error == AddressError.OtherChain
    let text = key.address(litecoin, AddressKind.P2wpkh).get()
    check:
      scriptPubKey(bitcoin, text).error == AddressError.OtherChain
      scriptPubKey(bitcoin, text.toUpperAscii).error == AddressError.OtherChain
      scriptPubKey(bitcoin, text[0 .. ^2]).error == AddressError.Encoding

  test "cashaddr":
    let
      file = vectorJson("addresses_cashaddr.json")
      hash = newSeq[byte](20)
      zeros = repeat("00", 20)
    for i, item in file{"translations"}.getElems:
      # Both forms stand for the same script
      let
        old = scriptPubKey(bitcoinCash, item{0}.getStr).get()
        address = item{1}.getStr
      check:
        scriptPubKey(bitcoinCash, address).get() == old
        scriptPubKey(bitcoinCash, address.split(':')[1]).get() == old
    check:
      scriptPubKey(
        bitcoinCash, encodeCashAddr("bitcoincash", 0, hash).get()
      ).get().hex == "76a914" & zeros & "88ac"
      scriptPubKey(
        bitcoinCash, encodeCashAddr("bitcoincash", 1, hash).get()
      ).get().hex == "a914" & zeros & "87"
      # Unknown type, and hashes of 32 bytes
      scriptPubKey(
        bitcoinCash, encodeCashAddr("bitcoincash", 2, hash).get()
      ).error == AddressError.OtherChain
      scriptPubKey(
        bitcoinCash, encodeCashAddr("bitcoincash", 1, newSeq[byte](32)).get()
      ).error == AddressError.OtherChain
    for item in file{"invalid"}:
      checkpoint item{0}.getStr
      let
        text = item{1}.getStr
        expected =
          case item{2}.getStr
          of "Prefix": AddressError.OtherChain
          of "Checksum": AddressError.Checksum
          else: AddressError.Encoding
      if text.len > 36: # Shorter text is taken for the old form
        check scriptPubKey(bitcoinCash, text).error == expected

  test "kinds that a chain does not have":
    let key = hdPublicKey(Secp256k1, bytes(repeat("46", 32)))
    for (name, coin) in builtinCoins:
      checkpoint name
      for kind in AddressKind:
        let address = key.address(coin, kind)
        if kind in coin.kinds:
          check address.isOk
        else:
          check address.error == AddressError.UnsupportedKind
      if AddressKind.P2pkh notin coin.kinds:
        # Only chains with addresses as in Bitcoin have output scripts
        check scriptPubKey(coin, key.address(coin, coin.mainKind).get()).error ==
          AddressError.UnsupportedKind

  test "coins with an invalid prefix":
    let key = hdPublicKey(Secp256k1, bytes(repeat("46", 32)))
    for prefix in ["", "Upper", " ", repeat('a', 90)]:
      let coin = Coin(
        kinds: {low(AddressKind) .. high(AddressKind)}, textPrefix: prefix)
      for kind in AddressKind:
        case kind
        of AddressKind.Ethereum, AddressKind.Tron, AddressKind.Xrp:
          check key.address(coin, kind).isOk
        of AddressKind.CashAddr:
          # Has no limit for the length of the prefix
          check key.address(coin, kind).isOk == (prefix.len == 90)
          if prefix.len < 90:
            check key.address(coin, kind).error == AddressError.CoinPrefix
        else:
          check key.address(coin, kind).error == AddressError.CoinPrefix

  test "Base58 addresses that start like segwit addresses":
    # Found by searching. One of about 57000 Litecoin addresses starts like this.
    for (text, hash) in [
      ("LTC1k3nLCwaQR1Kbxug2fqMmQVg6xBRhxw",
        "576314494acb78ac7a4c7fc620ddadbffd2e9142"),
      ("LTC14QAxPBmBEpPguy7KfpJ6d7kas8Fe1v",
        "57628234205900b50bfb60b4f41006a7a25605df"),
      ("LTc1hu9UHPwzaURz39Lvj3ryZ2cNLSApUQ",
        "5bed0809be5e434e2b383bf1ffdb8d4be0ebc62b")]:
      check:
        scriptPubKey(litecoin, text).get().hex == "76a914" & hash & "88ac"
        scriptPubKey(bitcoin, text).error == AddressError.OtherChain
    # Valid text, but without a hash of 20 bytes. Found by honggfuzz.
    check scriptPubKey(bitcoinTestnet, "TB1qjiFj2TBzyUacCtT").error ==
      AddressError.OtherChain

  test "coins without Base58 prefixes":
    const coin = Coin(kinds: {AddressKind.P2pkh, AddressKind.P2shP2wpkh})
    # A hash without a prefix must not count as an address
    for size in [0, 19, 20, 21]:
      let text = encodeBase58Check(newSeq[byte](size))
      check scriptPubKey(coin, text).error == AddressError.OtherChain

  test "invalid public keys":
    const x = # Of the generator
      "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    # The last one is not on the curve, from the test vectors of BIP-340
    for text in [
      "", x, "00" & x, "04" & x, "02" & x & "00", "02" & repeat("ff", 32),
      "02eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34"]:
      for (_, coin) in builtinCoins:
        check bytes(text).address(coin, coin.mainKind).error == AddressError.InvalidKey

    var unassigned: Bip32PublicKey
    for (_, coin) in builtinCoins:
      for kind in AddressKind:
        check unassigned.address(coin, kind).error == (
          if kind in coin.kinds: AddressError.InvalidKey
          else: AddressError.UnsupportedKind)

  test "ERC-55":
    let items = vectorJson("addresses_erc55.json"){"addresses"}
    check items.len == 8
    for item in items:
      let
        text = item.getStr
        address = decodeEip55(text).get()
      check:
        address.hex == text[2 .. ^1].toLowerAscii
        encodeEip55(address) == text
        # No checksum
        decodeEip55(text.toLowerAscii).get() == address
        decodeEip55("0x" & text[2 .. ^1].toUpperAscii).get() == address

  test "invalid Ethereum addresses":
    const valid = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" # From ERC-55
    for text in [
      "", "0x", valid[2 .. ^1], "0X" & valid[2 .. ^1], valid[0 .. ^2], valid & "0",
      valid & " ", " " & valid, "00" & valid[2 .. ^1], valid[0 .. ^2] & "g",
      valid[0 .. ^2] & "G", valid[0 .. ^2] & "/", valid[0 .. ^2] & ":",
      valid[0 .. ^2] & "@", valid[0 .. ^2] & "`", "0x" & valid[0 .. ^3]]:
      check decodeEip55(text).error == AddressError.Encoding
    for i in 2 ..< valid.len:
      var text = valid
      text[i] = if text[i].isUpperAscii: text[i].toLowerAscii else: text[i].toUpperAscii
      if text != valid:
        check decodeEip55(text).error == AddressError.Checksum

  test "fuzzing":
    checkTarget(fuzzEip55, minAccepted = 150)
    checkTarget(fuzzScript, minAccepted = 100)
    checkTarget(fuzzAddress, minAccepted = 300)
