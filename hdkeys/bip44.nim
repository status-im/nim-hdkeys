# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Derivation paths of common wallets. Needs no elliptic curve.

import ./[coins, paths]

export coins, paths

type PathPreset* {.pure.} = enum
  Bip44 ## `m/44'/coin'/account'/change/index`
  Bip49 ## `m/49'/coin'/account'/change/index`, for `AddressKind.P2shP2wpkh`
  Bip84 ## `m/84'/coin'/account'/change/index`, for `AddressKind.P2wpkh`
  Bip86 ## `m/86'/coin'/account'/change/index`, for `AddressKind.P2tr`
  LedgerLive ## `m/44'/coin'/account'/0/0`
  LedgerLegacy ## `m/44'/coin'/0'/index`, also used by old versions of MyEtherWallet

func path*(
    preset: PathPreset, coin: Coin, account, change, index: uint32
): Result[HdPath, HdError] =
  ## Path of an address key, starting from the master key. `change` is 0 for
  ## addresses that are given to others and 1 for change. Levels that the preset
  ## does not have must be 0.
  ##
  ## Only the coin type is taken from `coin`. Whether the chain has addresses of
  ## the matching kind is checked when making an address.
  for level in [coin.coinType, account, change, index]:
    if level.isHardened:
      return err(HdError.PathNumber)
  let purpose =
    case preset
    of PathPreset.Bip44, PathPreset.LedgerLive, PathPreset.LedgerLegacy: 44'u32
    of PathPreset.Bip49: 49'u32
    of PathPreset.Bip84: 84'u32
    of PathPreset.Bip86: 86'u32
  if (preset == PathPreset.LedgerLive and (change != 0 or index != 0)) or
      (preset == PathPreset.LedgerLegacy and (account != 0 or change != 0)):
    return err(HdError.PathLevel)
  var levels = @[hardened(purpose), hardened(coin.coinType), hardened(account)]
  if preset != PathPreset.LedgerLegacy:
    levels.add(change)
  levels.add(index)
  HdPath.init(levels, absolute = true)
