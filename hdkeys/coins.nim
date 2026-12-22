# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Constants of chains, as plain data. Needs no elliptic curve.
##
## A chain that is not listed here can be added in your own code by creating a
## `Coin`, as long as its addresses are of one of the listed kinds. The sources
## of all values are listed in `tests/test_coins.nim`.

import results, stew/endians2

export results

type
  AddressKind* {.pure.} = enum
    ## How an address is made from a public key
    P2pkh ## Base58Check of the key hash
    P2shP2wpkh ## Segwit wrapped in P2SH, for BIP-49
    P2wpkh ## Segwit version 0, for BIP-84
    P2tr ## Taproot without scripts, for BIP-86
    CashAddr ## The key hash in the format of Bitcoin Cash
    Ethereum ## Hexadecimal with EIP-55 checksum
    Cosmos ## Bech32 of the key hash
    Injective ## Bech32 of the Ethereum address, also used by Evmos and others
    Tron ## Base58Check of the Ethereum address
    Xrp ## Base58Check of the key hash, with another alphabet

  Purpose* {.pure.} = enum
    ## First level of a derivation path
    Bip44
    Bip49
    Bip84
    Bip86

  KeyVersions* = object
    ## Prefixes for the text form of extended keys, see `encode` in
    ## `hdkeys/bip32`.
    public*, private*: array[4, byte]

  Coin* = object
    name*: string
    coinType*: uint32 ## Second level of a derivation path, see SLIP-44
    kinds*: set[AddressKind] ## Kinds of addresses in use on this chain
    p2pkhPrefix*: seq[byte] ## Empty if there are no such addresses
    p2shPrefix*: seq[byte]
    textPrefix*: string ## For Bech32 (where it is called HRP) and cashaddr
    wifPrefix*: Opt[byte] ## For private keys, see `hdkeys/wif`
    keyVersions*: array[Purpose, Opt[KeyVersions]]
      ## Only for purposes in use on this chain

func versions(public, private: uint32): Opt[KeyVersions] =
  Opt.some(KeyVersions(public: public.toBytesBE, private: private.toBytesBE))

const none = Opt.none(KeyVersions)

const
  bitcoin* = Coin(
    name: "Bitcoin",
    coinType: 0,
    kinds: {
      AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh, AddressKind.P2tr},
    p2pkhPrefix: @[0x00'u8],
    p2shPrefix: @[0x05'u8],
    textPrefix: "bc",
    wifPrefix: Opt.some(0x80'u8),
    keyVersions: [
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
      versions(0x049d7cb2'u32, 0x049d7878'u32), # ypub, yprv
      versions(0x04b24746'u32, 0x04b2430c'u32), # zpub, zprv
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
    ])

  bitcoinTestnet* = Coin(
    name: "Bitcoin Testnet",
    coinType: 1,
    kinds: {
      AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh, AddressKind.P2tr},
    p2pkhPrefix: @[0x6f'u8],
    p2shPrefix: @[0xc4'u8],
    textPrefix: "tb",
    wifPrefix: Opt.some(0xef'u8),
    keyVersions: [
      versions(0x043587cf'u32, 0x04358394'u32), # tpub, tprv
      versions(0x044a5262'u32, 0x044a4e28'u32), # upub, uprv
      versions(0x045f1cf6'u32, 0x045f18bc'u32), # vpub, vprv
      versions(0x043587cf'u32, 0x04358394'u32), # tpub, tprv
    ])
    ## All public test networks

  bitcoinRegtest* = Coin(
    name: "Bitcoin Regtest",
    coinType: 1,
    kinds: {
      AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh, AddressKind.P2tr},
    p2pkhPrefix: @[0x6f'u8],
    p2shPrefix: @[0xc4'u8],
    textPrefix: "bcrt",
    wifPrefix: Opt.some(0xef'u8),
    keyVersions: [
      versions(0x043587cf'u32, 0x04358394'u32), # tpub, tprv
      versions(0x044a5262'u32, 0x044a4e28'u32), # upub, uprv
      versions(0x045f1cf6'u32, 0x045f18bc'u32), # vpub, vprv
      versions(0x043587cf'u32, 0x04358394'u32), # tpub, tprv
    ])

  litecoin* = Coin(
    name: "Litecoin",
    coinType: 2,
    kinds: {AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh},
    p2pkhPrefix: @[0x30'u8],
    p2shPrefix: @[0x32'u8],
    textPrefix: "ltc",
    wifPrefix: Opt.some(0xb0'u8),
    keyVersions: [
      versions(0x019da462'u32, 0x019d9cfe'u32), # Ltub, Ltpv
      versions(0x01b26ef6'u32, 0x01b26792'u32), # Mtub, Mtpv
      versions(0x04b24746'u32, 0x04b2430c'u32), # zpub, zprv
      none,
    ])
    ## The old P2SH prefix 5 is left out, since such addresses look like those
    ## of Bitcoin. Some software uses the key versions of Bitcoin.

  litecoinTestnet* = Coin(
    name: "Litecoin Testnet",
    coinType: 1,
    kinds: {AddressKind.P2pkh, AddressKind.P2shP2wpkh, AddressKind.P2wpkh},
    p2pkhPrefix: @[0x6f'u8],
    p2shPrefix: @[0x3a'u8],
    textPrefix: "tltc",
    wifPrefix: Opt.some(0xef'u8),
    keyVersions: [
      versions(0x0436f6e1'u32, 0x0436ef7d'u32), # ttub, ttpv
      versions(0x044a5262'u32, 0x044a4e28'u32), # upub, uprv
      versions(0x045f1cf6'u32, 0x045f18bc'u32), # vpub, vprv
      none,
    ])

  dogecoin* = Coin(
    name: "Dogecoin",
    coinType: 3,
    kinds: {AddressKind.P2pkh},
    p2pkhPrefix: @[0x1e'u8],
    p2shPrefix: @[0x16'u8],
    wifPrefix: Opt.some(0x9e'u8),
    keyVersions: [
      versions(0x02facafd'u32, 0x02fac398'u32), # dgub, dgpv
      none, none, none,
    ])

  dash* = Coin(
    name: "Dash",
    coinType: 5,
    kinds: {AddressKind.P2pkh},
    p2pkhPrefix: @[0x4c'u8],
    p2shPrefix: @[0x10'u8],
    wifPrefix: Opt.some(0xcc'u8),
    keyVersions: [
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
      none, none, none,
    ])

  zcash* = Coin(
    name: "Zcash",
    coinType: 133,
    kinds: {AddressKind.P2pkh},
    p2pkhPrefix: @[0x1c'u8, 0xb8],
    p2shPrefix: @[0x1c'u8, 0xbd],
    wifPrefix: Opt.some(0x80'u8),
    keyVersions: [
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
      none, none, none,
    ])
    ## Transparent addresses

  bitcoinCash* = Coin(
    name: "Bitcoin Cash",
    coinType: 145,
    kinds: {AddressKind.P2pkh, AddressKind.CashAddr},
    p2pkhPrefix: @[0x00'u8],
    p2shPrefix: @[0x05'u8],
    textPrefix: "bitcoincash",
    wifPrefix: Opt.some(0x80'u8),
    keyVersions: [
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
      none, none, none,
    ])
    ## `P2pkh` is the old format, which is the same as for Bitcoin.

func accountCoin(
    name: string, coinType: uint32, kind: AddressKind, textPrefix = ""): Coin =
  ## Chains with one kind of address and no key formats of their own
  Coin(
    name: name,
    coinType: coinType,
    kinds: {kind},
    textPrefix: textPrefix,
    keyVersions: [
      versions(0x0488b21e'u32, 0x0488ade4'u32), # xpub, xprv
      none, none, none,
    ])

func cosmosCoin*(name, prefix: string, coinType = 118'u32): Coin =
  ## A chain with addresses as on the Cosmos Hub.
  accountCoin(name, coinType, AddressKind.Cosmos, prefix)

const
  ethereum* = accountCoin("Ethereum", 60, AddressKind.Ethereum)
    ## Also for the many chains that use the same coin type
  ethereumClassic* = accountCoin("Ethereum Classic", 61, AddressKind.Ethereum)
  theta* = accountCoin("Theta", 500, AddressKind.Ethereum)
  vechain* = accountCoin("VeChain", 818, AddressKind.Ethereum)
  celo* = accountCoin("Celo", 52752, AddressKind.Ethereum)
    ## Wallets that treat Celo like Ethereum use coin type 60.

  tron* = accountCoin("Tron", 195, AddressKind.Tron)
  xrp* = accountCoin("XRP", 144, AddressKind.Xrp)
  injective* = accountCoin("Injective", 60, AddressKind.Injective, "inj")
    ## Coin type as used by wallets. SLIP-44 has 22000119.

  cosmosHub* = cosmosCoin("Cosmos Hub", "cosmos")
  akash* = cosmosCoin("Akash", "akash")
  axelar* = cosmosCoin("Axelar", "axelar")
  celestia* = cosmosCoin("Celestia", "celestia")
  dydx* = cosmosCoin("dYdX", "dydx")
    ## Coin type as used by wallets. SLIP-44 has 22000118.
  fetchAi* = cosmosCoin("Fetch.ai", "fetch")
  neutron* = cosmosCoin("Neutron", "neutron")
  osmosis* = cosmosCoin("Osmosis", "osmo")
    ## Coin type as used by wallets. SLIP-44 has 10000118.
  terra* = cosmosCoin("Terra", "terra", 330)
  cryptoOrg* = cosmosCoin("Crypto.org", "cro", 394)
  kava* = cosmosCoin("Kava", "kava", 459)
  band* = cosmosCoin("Band", "band", 494)
  secret* = cosmosCoin("Secret Network", "secret", 529)
  thorchain* = cosmosCoin("THORChain", "thor", 931)
