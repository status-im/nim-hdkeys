# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import ./helpers, ../hdkeys/[bip32, bip44]

suite "Derivation paths of wallets":
  test "presets":
    # BIP-44, 49, 84 and 86. Ledger Live increments the account. Older Ledger
    # software and MyEtherWallet have the index at the fourth level.
    for (preset, coin, account, change, index, text) in [
      (PathPreset.Bip44, bitcoin, 0'u32, 0'u32, 0'u32, "m/44'/0'/0'/0/0"),
      (PathPreset.Bip44, vechain, 5'u32, 1'u32, 7'u32, "m/44'/818'/5'/1/7"),
      (PathPreset.Bip49, litecoin, 1'u32, 1'u32, 2'u32, "m/49'/2'/1'/1/2"),
      (PathPreset.Bip84, bitcoinTestnet, 2'u32, 0'u32, 9'u32, "m/84'/1'/2'/0/9"),
      (PathPreset.Bip86, bitcoin, 3'u32, 1'u32, 2147483647'u32,
        "m/86'/0'/3'/1/2147483647"),
      (PathPreset.Bip86, bitcoin, 2147483647'u32, 2147483647'u32, 0'u32,
        "m/86'/0'/2147483647'/2147483647/0"),
      (PathPreset.LedgerLive, ethereum, 4'u32, 0'u32, 0'u32, "m/44'/60'/4'/0/0"),
      (PathPreset.LedgerLegacy, ethereum, 0'u32, 0'u32, 4'u32, "m/44'/60'/0'/4"),
    ]:
      let path = preset.path(coin, account, change, index)
      check:
        $path.get() == text
        path.get() == HdPath.parse(text).get()

  test "levels that a preset does not have":
    for (preset, account, change, index) in [
      (PathPreset.LedgerLive, 0'u32, 1'u32, 0'u32),
      (PathPreset.LedgerLive, 0'u32, 0'u32, 1'u32),
      (PathPreset.LedgerLegacy, 1'u32, 0'u32, 0'u32),
      (PathPreset.LedgerLegacy, 0'u32, 1'u32, 0'u32),
    ]:
      check preset.path(ethereum, account, change, index).error == HdError.PathLevel

  test "numbers from 2^31":
    const tooLarge = 0x80000000'u32
    var coin = bitcoin
    coin.coinType = tooLarge
    for preset in PathPreset:
      check:
        preset.path(bitcoin, tooLarge, 0, 0).error == HdError.PathNumber
        preset.path(bitcoin, 0, tooLarge, 0).error == HdError.PathNumber
        preset.path(bitcoin, 0, 0, tooLarge).error == HdError.PathNumber
        preset.path(coin, 0, 0, 0).error == HdError.PathNumber

  test "only for master keys":
    let
      master = Bip32PrivateKey.fromSeed(newSeq[byte](16)).get()
      path = PathPreset.Bip84.path(bitcoin, 0, 0, 0).get()
    check:
      master.derive(path).isOk
      master.derive(0).get().derive(path).error == HdError.PathNotFromMaster
