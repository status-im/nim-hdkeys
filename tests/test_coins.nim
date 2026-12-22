# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/tables,
  ./helpers, ./fuzzing/targets_addresses,
  ../hdkeys/coins

# Where the constants come from:
#
# - Coin types: the registry of Trust Wallet and SLIP-44
#   (satoshilabs/slips 465d343 slip-0044.md, numbers copied below).
# - Prefixes of the main networks: the registry of Trust Wallet, and the chain
#   parameters of each node.
# - WIF prefixes and all values of test networks: the chain parameters of each
#   node.
# - Prefixes of extended keys: SLIP-132 (satoshilabs/slips 465d343
#   slip-0132.md), BIP-49 and BIP-84 for Bitcoin and Litecoin, BIP-86 for
#   Taproot, and the chain parameters for the other chains.

func key(versions: Opt[KeyVersions]): string =
  if versions.isSome: versions[].public.hex & " " & versions[].private.hex
  else: ""

suite "Coins":
  test "constants of Trust Wallet":
    let items = vectorJson("addresses_trustwallet.json"){"coins"}
    check items.len == 30
    var found = 0
    for item in items:
      let name = item{0}.getStr
      if name in ["syscoin", "nativeEvmos"]:
        continue # For another test
      inc found
      checkpoint name
      let coin = toCoin(name)
      check:
        coin.p2pkhPrefix.hex == item{2}.getStr
        coin.p2shPrefix.hex == item{3}.getStr
      if name == "celo":
        # Trust Wallet derives Celo like Ethereum. SLIP-44 has its own number.
        check item{1}.getInt == 60 and coin.coinType == 52752
      else:
        check int(coin.coinType) == item{1}.getInt
      if name == "zcash":
        # Only used for TEX addresses, which are not supported
        check item{4}.getStr == "tex" and coin.textPrefix == ""
      else:
        check coin.textPrefix == item{4}.getStr
    # All coins except the three test networks
    check found == builtinCoins.len - 3

  test "constants of the nodes":
    let items = vectorJson("addresses_nodes.json"){"params"}
    check items.len == 10
    for item in items:
      let
        name = item{0}.getStr
        coin = toCoin(name)
      checkpoint name
      check:
        coin.p2pkhPrefix.hex == item{1}.getStr
        coin.p2shPrefix.hex == item{2}.getStr
        coin.wifPrefix.get() == bytes(item{3}.getStr)[0]
        coin.textPrefix == item{6}.getStr
      # Litecoin's node uses the values of Bitcoin, but SLIP-132 has other ones
      if name notin ["litecoin", "litecoinTestnet"]:
        check coin.keyVersions[Purpose.Bip44].key ==
          item{4}.getStr & " " & item{5}.getStr

  test "SLIP-44":
    let table = {
      "bitcoin": (0, "Bitcoin"), "bitcoinTestnet": (1, "Bitcoin Testnet"),
      "bitcoinRegtest": (1, "Bitcoin Regtest"), "litecoin": (2, "Litecoin"),
      "litecoinTestnet": (1, "Litecoin Testnet"), "dogecoin": (3, "Dogecoin"),
      "dash": (5, "Dash"), "ethereum": (60, "Ethereum"),
      "ethereumClassic": (61, "Ethereum Classic"), "cosmosHub": (118, "Cosmos Hub"),
      "zcash": (133, "Zcash"), "xrp": (144, "XRP"),
      "bitcoinCash": (145, "Bitcoin Cash"), "tron": (195, "Tron"),
      "terra": (330, "Terra"), "cryptoOrg": (394, "Crypto.org"),
      "kava": (459, "Kava"), "band": (494, "Band"), "theta": (500, "Theta"),
      "secret": (529, "Secret Network"), "vechain": (818, "VeChain"),
      "thorchain": (931, "THORChain"), "celo": (52752, "Celo"),
      "osmosis": (10000118, "Osmosis"), "dydx": (22000118, "dYdX"),
      "injective": (22000119, "Injective"),
      # Not registered. These share the number of the Cosmos Hub, according to
      # cosmos/chain-registry e2b6258.
      "akash": (118, "Akash"), "axelar": (118, "Axelar"),
      "celestia": (118, "Celestia"), "fetchAi": (118, "Fetch.ai"),
      "neutron": (118, "Neutron"),
    }.toTable
    check table.len == builtinCoins.len
    for (name, coin) in builtinCoins:
      checkpoint name
      let
        expected = table.getOrDefault(name)
        coinType =
          case name
          # The numbers in SLIP-44 do not give the addresses that these chains
          # publish for their test phrases (one of Osmosis and one of Injective
          # are in addresses_derivation.json). Trust Wallet and
          # cosmos/chain-registry have these numbers as well.
          of "osmosis", "dydx": 118
          of "injective": 60
          else: expected[0]
      check:
        int(coin.coinType) == coinType
        coin.name == expected[1]

  test "prefixes of extended keys":
    const
      xpub = "0488b21e 0488ade4" # SLIP-132 and BIP-86
      ypub = "049d7cb2 049d7878" # SLIP-132 and BIP-49
      zpub = "04b24746 04b2430c" # SLIP-132 and BIP-84
      tpub = "043587cf 04358394" # SLIP-132
      upub = "044a5262 044a4e28" # SLIP-132 and BIP-49
      vpub = "045f1cf6 045f18bc" # SLIP-132 and BIP-84
      dgub = "02facafd 02fac398" # Chain parameters of Dogecoin
      ltub = "019da462 019d9cfe" # SLIP-132
      mtub = "01b26ef6 01b26792" # SLIP-132
      ttub = "0436f6e1 0436ef7d" # SLIP-132
    for (name, coin) in builtinCoins:
      checkpoint name
      let expected =
        case name
        of "bitcoin": [xpub, ypub, zpub, xpub]
        of "bitcoinTestnet", "bitcoinRegtest": [tpub, upub, vpub, tpub]
        # SLIP-132 has nothing for BIP-84. zpub is in the registry of Trust Wallet.
        of "litecoin": [ltub, mtub, zpub, ""]
        # SLIP-132 lists upub and vpub for these paths, but only for Bitcoin
        of "litecoinTestnet": [ttub, upub, vpub, ""]
        of "dogecoin": [dgub, "", "", ""]
        else: [xpub, "", "", ""]
      for purpose in Purpose:
        check coin.keyVersions[purpose].key == expected[ord(purpose)]

  test "kinds of addresses":
    const bitcoinKinds = {
      AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh, AddressKind.P2tr}
    for (name, coin) in builtinCoins:
      checkpoint name
      let expected =
        case name
        of "bitcoin", "bitcoinTestnet", "bitcoinRegtest": bitcoinKinds
        of "litecoin", "litecoinTestnet": bitcoinKinds - {AddressKind.P2tr}
        of "dogecoin", "dash", "zcash": {AddressKind.P2pkh}
        of "bitcoinCash": {AddressKind.P2pkh, AddressKind.CashAddr}
        of "ethereum", "ethereumClassic", "theta", "vechain", "celo":
          {AddressKind.Ethereum}
        of "tron": {AddressKind.Tron}
        of "xrp": {AddressKind.Xrp}
        of "injective": {AddressKind.Injective}
        else: {AddressKind.Cosmos}
      check:
        coin.kinds == expected
        # Only chains with addresses as in Bitcoin have keys in WIF
        coin.wifPrefix.isSome == (AddressKind.P2pkh in expected)

  test "own chains":
    const coin = cosmosCoin("Example", "example", 1234)
    check:
      coin.name == "Example"
      coin.textPrefix == "example"
      coin.coinType == 1234
      coin.kinds == {AddressKind.Cosmos}
      cosmosCoin("Example", "example").coinType == 118
