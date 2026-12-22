# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/strutils, stew/assign2,
  ./fuzzing/[fuzzing_helpers, targets_monero],
  ./helpers,
  ../hdkeys/bip39,
  ../hdkeys/encoding/monero_base58,
  ../hdkeys/monero,
  ../hdkeys/monero/[ledger, phrase25, polyseed]

func key32(hex: string): array[32, byte] =
  result.assign(bytes(hex))

func id8(hex: string): array[8, byte] =
  result.assign(bytes(hex))

func hex(k: SecretBytes): string =
  hex(k.data)

proc network(name: string): MoneroNetwork =
  case name
  of "mainnet": MoneroNetwork.Mainnet
  of "testnet": MoneroNetwork.Testnet
  of "stagenet": MoneroNetwork.Stagenet
  else: raiseAssert "unknown network " & name

func decodeError(s: string): Base58Error =
  decodeMoneroBase58(s).error

func parseError(s: string, net = MoneroNetwork.Mainnet): MoneroError =
  MoneroAddress.parse(s, net).error

const
  groupOrder = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
  zero = "0000000000000000000000000000000000000000000000000000000000000000"

  # The wallet of monero-project/monero 83d90c7 tests/functional_tests/wallet.py
  spendKey = "148d78d2aba7dbca5cd8f6abcfb0b3c009ffbdbea1ff373d50ed94d78286640e"
  viewKey = "49774391fa5e8d249fc2c5b45dadef13534bf2483dede880dac88f061e809100"
  publicSpendKey = "1b3bd040020d3712ab84992b773d0a965134eb2df0392fb84af95de8a17be2ab"
  publicViewKey = "231c9bf8341c6a870d92e3fb98063a90a355fb8dbf74a8561b9d7f9273247e99"
  standardAddress =
    "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9U" &
    "xqeoyFQMYbqSWYTfJJQAWDm"

suite "Monero Base58":
  # monero-project/monero 83d90c7 tests/unit_tests/base58.cpp
  proc cases(group: string, count: int): seq[JsonNode] =
    let res = vectorJson("monero_keys_base58.json"){group}.getElems
    check res.len == count
    res

  test "encode":
    for (group, count) in {"encodeBlock": 29, "encode": 17}:
      for c in cases(group, count):
        let
          data = bytes(c{0}.getStr)
          text = c{1}.getStr
        check:
          encodeMoneroBase58(data) == text
          decodeMoneroBase58(text).get() == data

  test "decode":
    for (group, count) in {"decodeBlock": 16, "decode": 17}:
      for c in cases(group, count):
        check decodeMoneroBase58(c{0}.getStr).get() == bytes(c{1}.getStr)

  test "invalid text":
    # The source has the reason only in comments: length, then overflow, then
    # characters
    var found: array[Base58Error, int]
    for (group, count) in {"decodeBlockInvalid": 29, "decodeInvalid": 56}:
      for c in cases(group, count):
        let
          s = c.getStr
          expected =
            if s.len mod 11 in [1, 4, 8]: Base58Error.InvalidLength
            elif s.contains({'0', 'I', 'O', 'l', '_'}):
              Base58Error.InvalidCharacter
            else: Base58Error.Overflow
        check decodeError(s) == expected
        inc found[expected]
    check found == [7 + 11, 6 + 12, 16 + 33, 0, 0, 0]

  test "with checksum":
    for c in cases("tagged", 21):
      let
        text = c{0}.getStr
        data = varint(uint64(c{1}.getBiggestInt)) & bytes(c{2}.getStr)
      check:
        encodeMoneroBase58Check(data) == text
        decodeMoneroBase58Check(text).get() == data

  test "with invalid checksum":
    for c in cases("taggedInvalid", 17):
      let
        s = text(bytes(c{0}.getStr))
        name = c{1}.getStr
        res = decodeMoneroBase58Check(s)
      if name == "handles_non_correct_tag":
        # The number is not in its shortest form. Prefixes are compared as
        # bytes, so this is another prefix.
        check:
          res.get() == bytes"ff00ffff"
          parseError(s) == MoneroError.AddressNetwork
      else:
        let expected =
          if "overflow" in name: Base58Error.Overflow
          elif "invalid_char" in name: Base58Error.InvalidCharacter
          elif "invalid_lenght" in name or "block_len" in name:
            Base58Error.InvalidLength
          elif s in ["999999", "ZZZZZZ"]:
            # The source calls them too short, but the values are over 2^32, so
            # its function to decode a block rejects them as well
            Base58Error.Overflow
          elif "too_short" in name: Base58Error.TooShort
          elif name == "handles_invalid_checksum": Base58Error.Checksum
          else: raiseAssert "unknown case " & name
        check res.error == expected
    # Without data, but with the checksum of nothing
    check:
      decodeMoneroBase58Check("").error == Base58Error.TooShort
      decodeMoneroBase58Check(encodeMoneroBase58Check([])).error ==
        Base58Error.TooShort

suite "Monero addresses":
  test "valid addresses":
    # monero-project/monero 83d90c7 tests/functional_tests/validate_address.py
    let cases = vectorJson("monero_keys_addresses.json"){"valid"}
    check cases.len == 13
    for c in cases:
      let
        net = network(c{0}.getStr)
        kind =
          case c{1}.getStr
          of "i": MoneroAddressKind.Integrated
          of "s": MoneroAddressKind.Subaddress
          else: MoneroAddressKind.Standard
        text = c{2}.getStr
        address = MoneroAddress.parse(text, net)
      check:
        address.isOk
        address[].kind == kind
        address[].encode(net) == text
      for other in MoneroNetwork:
        if other != net:
          check parseError(text, other) == MoneroError.AddressNetwork

  test "invalid addresses":
    let cases = vectorJson("monero_keys_addresses.json"){"invalid"}
    check cases.len == 6
    for i, expected in [
        MoneroError.AddressEncoding, MoneroError.AddressEncoding,
        MoneroError.AddressChecksum, MoneroError.AddressEncoding,
        MoneroError.AddressEncoding, MoneroError.AddressEncoding]:
      for net in MoneroNetwork:
        check parseError(cases{int(i)}.getStr, net) == expected

  test "keys in an address":
    # The seven address tests in monero-project/monero 83d90c7
    # tests/unit_tests/base58.cpp
    const
      text = "4AzKEX4gXdJdNeM6dfiBFL7kqund3HYGvMBF3ttsNd9SfzgYB6L7ep1Yg1osYJzL" &
        "daKAYSLVh6e6jKnAuzj3bw1oGy9kXCb"
      spend = "f724bc5c6cfbb9d97602c300423a2f28641874513a035778a0c1778d833201e9"
      view = "220939689edf1abd5bc1d031f73ecd6c993add66d6808870456afeb8e7eeb68d"
    let
      keys = bytes(spend & view)
      address = MoneroAddress.parse(text, MoneroNetwork.Mainnet).get()
    check:
      address.publicSpendKey == key32(spend)
      address.publicViewKey == key32(view)
      encodeMoneroBase58Check(@[18'u8] & keys) == text
      parseError("0" & text[1 .. ^1]) == MoneroError.AddressEncoding
      parseError(encodeMoneroBase58Check(@[0'u8] & keys)) == MoneroError.AddressNetwork
      parseError(encodeMoneroBase58Check(@[18'u8] & keys[1 .. ^1])) ==
        MoneroError.AddressEncoding
    var changed = keys
    changed[0] = 0
    check parseError(encodeMoneroBase58Check(@[18'u8] & changed)) ==
      MoneroError.PublicKey
    changed = keys
    changed[^1] = 1
    check parseError(encodeMoneroBase58Check(@[18'u8] & changed)) ==
      MoneroError.PublicKey

  test "length and checksum of each kind of address":
    let
      keys = bytes(publicSpendKey & publicViewKey)
      id = newSeq[byte](8)
    for net, prefixes in [[18'u8, 19, 42], [53'u8, 54, 63], [24'u8, 25, 36]]:
      for kind, prefix in prefixes:
        let
          net = MoneroNetwork(net)
          integrated = kind == ord(MoneroAddressKind.Integrated)
          payload = @[prefix] & keys & (if integrated: id else: @[])
          valid = encodeMoneroBase58Check(payload)
        check MoneroAddress.parse(valid, net).get().kind == MoneroAddressKind(kind)
        for wrong in [
            payload[0 .. ^2], payload & 0'u8, @[prefix], @[prefix] & keys[0 .. 31],
            @[prefix] & keys & (if integrated: @[] else: id)]:
          check parseError(encodeMoneroBase58Check(wrong), net) ==
            MoneroError.AddressEncoding
        # The last characters belong to the checksum
        let other = if valid[^1] == '1': '2' else: '1'
        check parseError(valid[0 .. ^2] & other, net) == MoneroError.AddressChecksum

  test "public keys outside of the prime-order group":
    for bad in [
      # Identity, order 4, order 2, two keys with a component of small order from
      # tests/unit_tests/crypto.cpp, not on the curve, not canonical
      "0100000000000000000000000000000000000000000000000000000000000000",
      zero,
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "b10ba13e303cbe9abf7d5d44f1d417727abcc14903a74e071abd652ce1bf76dd",
      "9b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd088071",
      "0200000000000000000000000000000000000000000000000000000000000000",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ]:
      let good = publicSpendKey
      for (spend, view) in [(bad, good), (good, bad)]:
        let address = encodeMoneroBase58Check(bytes("12" & spend & view))
        check parseError(address) == MoneroError.PublicKey
      check MoneroWallet.watchOnly(bytes(viewKey), bytes(bad)).error ==
        MoneroError.PublicKey

suite "Monero wallets":
  let wallet = MoneroWallet.fromSpendKey(bytes(spendKey)).get()

  test "keys and addresses":
    # monero-project/monero 83d90c7 tests/functional_tests/wallet.py
    check:
      wallet.spendKey.get().hex == spendKey
      wallet.viewKey.hex == viewKey
      hex(wallet.publicSpendKey) == publicSpendKey
      hex(wallet.publicViewKey) == publicViewKey
      wallet.address(MoneroNetwork.Mainnet) == standardAddress
    for (major, minor, text) in [
      (0'u32, 0'u32, standardAddress),
      (1'u32, 0'u32, "82pP87g1Vkd3LUMssBCumk3MfyEsFqLAaGDf6oxddu61EgSFzt8gCwUD4" &
        "tr3kp9TUfdPs2CnpD7xLZzyC1Ei9UsW3oyCWDf"),
      (2'u32, 0'u32, "8Bdb75y2MhvbkvaBnG7vYP6DCNneLWcXqNmfPmyyDkavAUUgrHQEAhTNK" &
        "3jEq69kGPDrd3i5inPivCwTvvA12eQ4SJk9iyy"),
      (0'u32, 1'u32, "84QRUYawRNrU3NN1VpFRndSukeyEb3Xpv8qZjjsoJZnTYpDYceuUTpog1" &
        "3D7qPxpviS7J29bSgSkR11hFFoXWk2yNdsR9WF"),
      (1'u32, 1'u32, "87qyoPVaEcWikVBmG1TaP1KumZ3hB3Q5f4wZRjuppNdwYjWzs2RgbLYQg" &
        "tpdu2YdoTT3EZhiUGaPJQt2FsykeFZbCtaGXU4"),
      (1'u32, 2'u32, "87KfgTZ8ER5D3Frefqnrqif11TjVsTPaTcp37kqqKMrdDRUhpJRczeR7K" &
        "iBmSHF32UJLP3HHhKUDmEQyJrv2mV8yFDCq8eB"),
      (0'u32, 999'u32, "8BQKgTSSqJjP14AKnZUBwnXWj46MuNmLvHfPTpmry52DbfNjjHVvHUk" &
        "4mczU8nj8yZ57zBhksTJ8kM5xKeJXw55kCMVqyG7"),
    ]:
      check wallet.address(MoneroNetwork.Mainnet, major, minor) == text

  test "integrated addresses":
    # monero-project/monero 83d90c7 tests/functional_tests/integrated_address.py
    check wallet.integratedAddress(
      MoneroNetwork.Mainnet, id8"0123456789abcdef") ==
      "4CMe2PUhs4J4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9U" &
      "xqeoyFQMYbqSWYTfSbLRB61BQVATzerHGj"

    const
      standard = "46r4nYSevkfBUMhuykdK3gQ98XDqDTYW1hNLaXNvjpsJaSbNtdXh1sKMsdVgq" &
        "kaihChAzEy29zEDPMR3NHQvGoZCLGwTerK"
      integrated = "4GYjoMG9Y2BBUMhuykdK3gQ98XDqDTYW1hNLaXNvjpsJaSbNtdXh1sKMsdV" &
        "gqkaihChAzEy29zEDPMR3NHQvGoZCVSs1ZojwrDCGS5rUuo"
    let
      net = MoneroNetwork.Mainnet
      a = MoneroAddress.parse(standard, net).get()
      b = MoneroAddress.parse(integrated, net).get()
    check:
      a.kind == MoneroAddressKind.Standard
      b.kind == MoneroAddressKind.Integrated
      b.paymentId == id8"1122334455667788"
      MoneroAddress(
        kind: MoneroAddressKind.Integrated,
        publicSpendKey: a.publicSpendKey,
        publicViewKey: a.publicViewKey,
        paymentId: b.paymentId).encode(net) == integrated
      MoneroAddress(
        kind: MoneroAddressKind.Standard,
        publicSpendKey: b.publicSpendKey,
        publicViewKey: b.publicViewKey).encode(net) == standard
      parseError(standard[0 .. ^2] & "r") == MoneroError.AddressChecksum

  test "watch-only wallet":
    let watch = MoneroWallet.watchOnly(bytes(viewKey), bytes(publicSpendKey)).get()
    check:
      watch.isWatchOnly
      not wallet.isWatchOnly
      watch.spendKey.error == MoneroError.WatchOnly
      watch.viewKey == wallet.viewKey
      watch.publicSpendKey == wallet.publicSpendKey
      watch.publicViewKey == wallet.publicViewKey
      $watch == "MoneroWallet(watch-only)"
      $wallet == "MoneroWallet"
    for minor in 0'u32 .. 2:
      check watch.address(MoneroNetwork.Mainnet, 1, minor) ==
        wallet.address(MoneroNetwork.Mainnet, 1, minor)

  test "values that were never assigned":
    # Would be an address that nobody can spend from
    expect AssertionDefect:
      discard MoneroWallet.default.address(MoneroNetwork.Mainnet)
    expect AssertionDefect:
      discard MoneroWallet.default.address(MoneroNetwork.Mainnet, 1, 2)
    expect AssertionDefect:
      discard MoneroWallet.default.integratedAddress(
        MoneroNetwork.Mainnet, id8"0123456789abcdef")
    var a = MoneroAddress.parse(standardAddress, MoneroNetwork.Mainnet).get()
    a.publicViewKey.reset()
    expect AssertionDefect:
      discard a.encode(MoneroNetwork.Mainnet)
    a.publicViewKey = a.publicSpendKey
    a.publicSpendKey.reset()
    expect AssertionDefect:
      discard a.encode(MoneroNetwork.Mainnet)

  test "wallet with another view key":
    let
      other = "0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201"
      changed = MoneroWallet.fromKeys(bytes(spendKey), bytes(other)).get()
    check:
      changed.spendKey == wallet.spendKey
      changed.viewKey.hex == other
      changed.publicSpendKey == wallet.publicSpendKey
      # From the Ledger test below, which has this view key
      hex(changed.publicViewKey) ==
        "865cbfab852a1d1ccdfc7328e4dac90f78fc2154257d07522e9b79e637326dfa"
      MoneroWallet.fromKeys(bytes(spendKey), bytes(viewKey)).get()
        .address(MoneroNetwork.Mainnet) == standardAddress

  test "spend keys are reduced":
    # The key plus 1 and 14 times the group order, calculated with Python
    for key in [
      "01616e2fc60aee223375ee4eaeaa92d509ffbdbea1ff373d50ed94d78286641e",
      "0a24eae71c13dd9b156c8195fc5ae5e40affbdbea1ff373d50ed94d7828664ee"]:
      let reduced = MoneroWallet.fromSpendKey(bytes(key)).get()
      check:
        reduced.spendKey == wallet.spendKey
        reduced.viewKey == wallet.viewKey
        MoneroWallet.fromKeys(bytes(key), bytes(viewKey)).get().spendKey ==
          wallet.spendKey
    check MoneroWallet.fromSpendKey(bytes(
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"))
      .get().spendKey.get().hex ==
      "1c95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f"

  test "invalid keys":
    let good = bytes(spendKey)
    for size in [0, 31, 33, 64]:
      let bad = newSeq[byte](size)
      check:
        MoneroWallet.fromSpendKey(bad).error == MoneroError.KeyLength
        MoneroWallet.fromKeys(bad, bytes(viewKey)).error == MoneroError.KeyLength
        MoneroWallet.fromKeys(good, bad).error == MoneroError.KeyLength
        MoneroWallet.watchOnly(bad, bytes(publicSpendKey)).error ==
          MoneroError.KeyLength
        MoneroWallet.watchOnly(bytes(viewKey), bad).error == MoneroError.KeyLength
    for bad in [zero, groupOrder]:
      check:
        MoneroWallet.fromSpendKey(bytes(bad)).error == MoneroError.SpendKey
        MoneroWallet.fromKeys(bytes(bad), bytes(viewKey)).error == MoneroError.SpendKey
    for bad in [
        zero, groupOrder,
        "eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]:
      check:
        MoneroWallet.fromKeys(good, bytes(bad)).error == MoneroError.ViewKey
        MoneroWallet.watchOnly(bytes(bad), bytes(publicSpendKey)).error ==
          MoneroError.ViewKey
    # The highest view key
    check MoneroWallet.fromKeys(good, bytes(
      "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")).isOk

  test "bip_utils":
    # ebellocchia/bip_utils fbc5712 tests/monero
    let
      vectors = vectorJson("monero_keys_bip_utils.json")
      wallets = vectors{"wallets"}
      watchOnly = vectors{"watchOnly"}
    check wallets.len == 10 and watchOnly.len == 2
    for c in wallets:
      let
        net = network(c{"network"}.getStr)
        wallet = MoneroWallet.fromSpendKey(bytes(c{"input"}.getStr)).get()
      check:
        wallet.spendKey.get().hex == c{"spendKey"}.getStr
        wallet.viewKey.hex == c{"viewKey"}.getStr
        hex(wallet.publicSpendKey) == c{"publicSpendKey"}.getStr
        hex(wallet.publicViewKey) == c{"publicViewKey"}.getStr
        wallet.address(net) == c{"address"}.getStr
        wallet.integratedAddress(net, id8(c{"paymentId"}.getStr)) ==
          c{"integrated"}.getStr
        c{"subaddresses"}.len == 4
      for s in c{"subaddresses"}:
        check wallet.address(net, uint32(s{0}.getInt), uint32(s{1}.getInt)) ==
          s{2}.getStr
    for c in watchOnly:
      let
        net = MoneroNetwork.Mainnet
        wallet = MoneroWallet.watchOnly(
          bytes(c{"viewKey"}.getStr), bytes(c{"publicSpendKey"}.getStr)).get()
      check c{"subaddresses"}.len == 4
      for s in c{"subaddresses"}:
        let
          text = wallet.address(net, uint32(s{0}.getInt), uint32(s{1}.getInt))
          address = MoneroAddress.parse(text, net).get()
        check:
          text == s{4}.getStr
          hex(address.publicSpendKey) == s{2}.getStr
          hex(address.publicViewKey) == s{3}.getStr

suite "Monero wallets from a phrase":
  # monero-project/monero 83d90c7 tests/functional_tests/wallet.py
  test "25 words":
    for (phrase, address) in {
      "velvet lymph giddy number token physics poetry unquoted nibs useful " &
        "sabotage limits benches lifestyle eden nitrogen anvil fewest avoid " &
        "batch vials washing fences goat unquoted":
      "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9U" &
        "xqeoyFQMYbqSWYTfJJQAWDm",
      "peeled mixture ionic radar utopia puddle buying illness nuns gadget " &
        "river spout cavernous bounced paradise drunk looking cottage jump " &
        "tequila melting went winter adjust spout":
      "44Kbx4sJ7JDRDV5aAhLJzQCjDz2ViLRduE3ijDZu3osWKBjMGkV1XPk4pfDUMqt1Aiezveph" &
        "dqm6YD19GKFD9ZcXVUTp6BW",
    }.items:
      let phrase = MoneroPhrase.parse(phrase, moneroEnglishWords).get()
      check MoneroWallet.fromSpendKey(phrase.toSpendKey.data).get()
        .address(MoneroNetwork.Mainnet) == address

  test "Polyseed":
    let key = Polyseed.parse(
      "pulse tone truth head invite orphan sock wet crumble oven price corn " &
      "pilot antenna luxury strategy", polyseedEnglishWords)
      .get().toSpendKey().get()
    check MoneroWallet.fromSpendKey(key.data).get().address(MoneroNetwork.Mainnet) ==
      "455jFA8HBVzH6nMt2AnNXGR77VR3BypYJXYiYCRkHmTY6XtqebWpu9RhA8gv6q68fC9cuSg2" &
      "NUX49Wtgtr9Az5ynGgogCzt"

suite "Monero wallets from a seed":
  test "Trezor":
    # trezor/trezor-firmware bf0004e tests/device_tests/monero/test_getaddress.py
    # with the phrase from tests/common.py
    let seed = Mnemonic.parse(
      "alcohol woman abuse must during monitor noble actual mixed trade anger aisle")
      .get().toSeed().get()
    for account, address in [
      "4Ahp23WfMrMFK3wYL2hLWQFGt87ZTeRkufS6JoQZu6MEFDokAQeGWmu9MA3GFq1yVLSJQbKJ" &
        "qVAn9F9DLYGpRzRAEXqAXKM",
      "44iAazhoAkv5a5RqLNVyh82a1n3ceNggmN4Ho7bUBJ14WkEVR8uFTe9f7v5rNnJ2kEbVXxfX" &
        "iRzsD5Jtc6NvBi4D6WNHPie",
      "47ejhmbZ4wHUhXaqA4b7PN667oPMkokf4ZkNdWrMSPy9TNaLVr7vLqVUQHh2MnmaAEiyrvLs" &
        "X8xUf99q3j1iAeMV8YvSFcH",
    ]:
      check MoneroWallet.fromTrezorSeed(seed.data, uint32(account)).get()
        .address(MoneroNetwork.Mainnet) == address

  test "Ledger":
    # LedgerHQ/app-monero 3f0bed4 tests/test_crypto.py, with the phrase from
    # tests/conftest.py
    let
      seed = Mnemonic.parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon " &
        "abandon abandon about").get().toSeed().get()
      wallet = MoneroWallet.fromLedgerSeed(seed.data, 0).get()
    check:
      wallet.spendKey.get().hex ==
        "3b094ca7218f175e91fa2402b4ae239a2fe8262792a3e718533a1a357a1e4109"
      wallet.viewKey.hex ==
        "0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201"
      hex(wallet.publicSpendKey) ==
        "dae41d6b13568fdd71ec3d20c2f614c65fe819f36ca5da8d24df3bd89b2bad9d"
      hex(wallet.publicViewKey) ==
        "865cbfab852a1d1ccdfc7328e4dac90f78fc2154257d07522e9b79e637326dfa"
      wallet.address(MoneroNetwork.Stagenet) ==
        "5A8FgbMkmG2e3J41sBdjvjaBUyz8qHohsQcGtRf63qEUTMBvmA45fpp5pSacMdSg7A3b71Re" &
        "jLzB8EkGbfjp5PELVHCRUaE"
      # All wallets differ
      MoneroWallet.fromLedgerSeed(seed.data, 1).get().spendKey != wallet.spendKey
      MoneroWallet.fromTrezorSeed(seed.data, 0).get().spendKey != wallet.spendKey

  test "limits":
    for size in [0, 15, 65]:
      let seed = newSeq[byte](size)
      check:
        MoneroWallet.fromTrezorSeed(seed, 0).error == MoneroError.SeedLength
        MoneroWallet.fromLedgerSeed(seed, 0).error == MoneroError.SeedLength
    let seed = newSeq[byte](16)
    for account in [0x80000000'u32, high(uint32)]:
      check:
        MoneroWallet.fromTrezorSeed(seed, account).error == MoneroError.AccountNumber
        MoneroWallet.fromLedgerSeed(seed, account).error == MoneroError.AccountNumber
    check:
      MoneroWallet.fromTrezorSeed(seed, 0x7fffffff).isOk
      MoneroWallet.fromLedgerSeed(seed, 0x7fffffff).isOk

suite "Monero fuzzing":
  test "Base58":
    checkTarget(fuzzMoneroBase58, rounds = 2000, maxLen = 40, minAccepted = 200)

  test "addresses":
    checkTarget(fuzzMoneroAddress, rounds = 100, maxLen = 120, minAccepted = 8)

  test "wallets":
    checkTarget(fuzzMoneroWallet, rounds = 30, maxLen = 60, minAccepted = 25)
