# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

# `test_bip32` has to be the first test with generic code of the library. It
# checks that `hdkeys/bip32` works alone, and Nim reuses code that was compiled
# for an earlier module.
import
  ./test_bip32,
  ./[test_addresses, test_base58, test_bech32, test_bip38, test_bip39, test_bip44],
  ./[test_bip85, test_cashaddr, test_coins, test_crosscheck, test_ed25519],
  ./[test_eth2, test_wiping],
  ./[test_hdkey, test_imports, test_kdf, test_monero, test_monero_phrase],
  ./[test_normalization, test_paths, test_polyseed, test_scrypt, test_secrets],
  ./[test_slip39, test_taproot, test_wif]
