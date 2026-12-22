# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Monero wallets of Ledger devices. In addition to the included ed25519 code,
## this needs the package `secp256k1`.

import results, ../[bip32, monero], ../private/ed25519/scalar

export results, monero

func ledgerKey(
    seed: openArray[byte], account: uint32
): Result[Bip32PrivateKey, MoneroError] =
  # Not generic, see `trezorKey`
  if account.isHardened:
    return err(MoneroError.AccountNumber)
  let
    path = HdPath.init(
      [hardened(44), hardened(128), hardened(account), 0, 0], absolute = true)
      .expect("path has 5 levels")
    master = Bip32PrivateKey.fromSeed(seed).valueOr:
      return err(
        if error == HdError.SeedLength: MoneroError.SeedLength
        else: MoneroError.SpendKey)
  master.derive(path).orErr(MoneroError.SpendKey)

func fromLedgerSeed*(
    T: type MoneroWallet, seed: openArray[byte], account: uint32
): Result[MoneroWallet, MoneroError] =
  ## The wallet that a Ledger derives from a BIP-39 seed. The first account has
  ## number 0.
  let key = ? ledgerKey(seed, account)
  var spend = SecretBytes.init(32)
  hashToScalar(spend.data, key.data)
  MoneroWallet.fromSpendKey(spend.data)
