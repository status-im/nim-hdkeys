# Test data

The files have only the fields in use, and some leave out cases for features that
the library does not have. Tests check the number of cases. "Recorded" means that a
script in `tools/gen_corpus` ran another implementation. "Added" means that something
is not in the source. Its script is named here. Without one, it was added by hand,
following the description in the source.

| File | Source | License |
|---|---|---|
| `addresses_bech32.json` | [sipa/bech32](https://github.com/sipa/bech32) `7a7d7ab` `ref/python/tests.py`, errors added from the comments there | MIT, Copyright (c) 2017 Pieter Wuille |
| `addresses_bip341.json` | [bitcoin/bips](https://github.com/bitcoin/bips) `0920e60` `bip-0341/wallet-test-vectors.json` | BSD-3-Clause |
| `addresses_bitcoin_core.json` | [bitcoin/bitcoin](https://github.com/bitcoin/bitcoin) `b391b5c` `key_io_valid.json`, `key_io_invalid.json` (errors added by `encodings.py`), `rpc_deriveaddresses.py` | MIT, Copyright (c) 2009-present The Bitcoin Core developers |
| `addresses_cashaddr.json` | [bitcoincashorg/bitcoincash.org](https://github.com/bitcoincashorg/bitcoincash.org) `3e2e6da` `spec/cashaddr.md`, invalid cases added by `encodings.py` | MIT, Copyright (c) 2017 bitcoincash.org |
| `addresses_derivation.json` | bitcoin/bips `0920e60` BIP-49, BIP-84, BIP-86; [satoshilabs/slips](https://github.com/satoshilabs/slips) `465d343` SLIP-132; [injective-ts](https://github.com/InjectiveLabs/injective-ts) `91edeb4`; [cosmjs](https://github.com/cosmos/cosmjs) `ec55c66`; [osmosis](https://github.com/osmosis-labs/osmosis) `6972bfd`; [vechain-sdk-js](https://github.com/vechain/vechain-sdk-js) `3d7da37` | Public domain, CC0-1.0, BSD-2-Clause; CC-BY-SA-4.0; Apache-2.0 for the next three; MIT |
| `addresses_erc55.json` | [ethereum/ERCs](https://github.com/ethereum/ERCs) `c5fab62` ERC-55 | CC0-1.0 |
| `addresses_nodes.json` | Chain parameters and key files of the nodes bitcoin `b391b5c`, [litecoin](https://github.com/litecoin-project/litecoin) `817a157`, [dogecoin](https://github.com/dogecoin/dogecoin) `13ab626`, [dash](https://github.com/dashpay/dash) `168f74a`, [zcash](https://github.com/zcash/zcash) `558f686`, [bitcoin-cash-node](https://github.com/bitcoin-cash-node/bitcoin-cash-node) `0757601` | MIT |
| `addresses_trustwallet.json` | [trustwallet/wallet-core](https://github.com/trustwallet/wallet-core) `71059267` `registry.json`, `CoinAddressDerivationTests.cpp` | Apache-2.0, Copyright 2017 Trust Wallet |
| `bip38_bip.json` | bitcoin/bips `0920e60` BIP-38 | Public domain |
| `bip38_other.json` | [python-bip38](https://github.com/meherett/python-bip38) `ef8e809`, [bitcoinjs/bip38](https://github.com/bitcoinjs/bip38) `4792c07`, [bip_utils](https://github.com/ebellocchia/bip_utils) `fbc5712`, errors added | MIT |
| `bip38_recorded.json` | `bip38.py`, a separate implementation that also gives the published vectors | Own data |
| `bip38_scrypt.json` | RFC 7914, section 12, without the case that needs 1 GiB | IETF Trust, code components BSD-3-Clause |
| `core_base58_bitcoin.json` | bitcoin/bitcoin `b391b5c` `base58_encode_decode.json` | MIT, as above |
| `core_bip39_ethers.json` | [ethers.js](https://github.com/ethers-io/ethers.js) `67bf309` `testcases/mnemonics.json.gz` | MIT |
| `core_bip39_jp.json` | [bip32JP](https://github.com/bip32JP/bip32JP.github.io) `5a43706` `test_JP_BIP39.json`, NFKD form of the phrases added | Public domain |
| `core_bip39_python.json` | `hashlib` and `unicodedata` of Python 3.15, run by `unicode_text.py` | Own data, phrases from python-mnemonic |
| `core_bip39_trezor.json` | [python-mnemonic](https://github.com/trezor/python-mnemonic) `b57a5ad` `vectors.json` | MIT |
| `core_hmac_rfc4231.json` | RFC 4231, through the tests of [nimcrypto](https://github.com/cheatfate/nimcrypto) `48f4079` | IETF Trust, code components BSD-3-Clause |
| `core_normalization.json` | `unicodedata` of Python 3.15 (Unicode 17), run by `unicode_text.py` | Unicode-3.0 |
| `core_wycheproof.json` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `cb2308f` | Apache-2.0 |
| `crosscheck_addresses.json` | Recorded from bip_utils 2.14.1 alone | Own data |
| `crosscheck_bip39.json` | Recorded from bip_utils 2.14.1 and python-mnemonic 0.21, which agree | Own data |
| `crosscheck_slip39.json` | Recorded from bip_utils 2.14.1 and shamir-mnemonic 0.3.0, which agree | Own data |
| `hd_bip32.json`, `hd_bip85.json` | bitcoin/bips `0920e60` BIP-32, BIP-85 | BSD-2-Clause; BSD-2-Clause or OPUBL-1.0 |
| `hd_eip2333.json` | ethereum/ERCs `c5fab62` ERC-2333 | CC0-1.0 |
| `hd_eip2334.json` | [nimbus-eth2](https://github.com/status-im/nimbus-eth2) `b099415` (values from eth2.0-deposit-cli), [eth2-val-tools](https://github.com/ethpandaops/eth2-val-tools) `a75bec2`, [ethdo](https://github.com/wealdtech/ethdo) `5c31e49` | MIT or Apache-2.0; MIT; Apache-2.0 |
| `hd_slip10_p256.json`, `monero_keys_slip10.json` | satoshilabs/slips `465d343` SLIP-10 | CC-BY-SA-4.0 |
| `hd_wif.json` | bitcoin/bitcoin `b391b5c` `key_io_valid.json`, `key_io_invalid.json` (errors added by `encodings.py`) | MIT, as above |
| `monero_keys_addresses.json`, `monero_keys_base58.json`, `monero_keys_crypto.txt` | [monero-project/monero](https://github.com/monero-project/monero) `83d90c7` `validate_address.py`, `base58.cpp`, `tests/crypto/tests.txt` | BSD-3-Clause, Copyright (c) 2014-2024, The Monero Project |
| `monero_keys_bip_utils.json` | bip_utils `fbc5712`. Three wallets start from the spend key, because bip_utils makes it from the seed in another way. | MIT, Copyright (c) 2026 Emanuele Bellocchia |
| `monero_phrase_official.json` | monero-project/monero `83d90c7` `mnemonics.cpp`, `wallet.py` | BSD-3-Clause, as above |
| `monero_phrase_other.json` | [monero-oxide](https://github.com/monero-oxide/monero-wallet-util) `011f90d`, [monero-python](https://github.com/monero-ecosystem/monero-python) `3f3a4cd`, bip_utils `fbc5712` | MIT, BSD-3-Clause, MIT |
| `polyseed_official.json` | [tevador/polyseed](https://github.com/tevador/polyseed) `77fb6ba` `tests/tests.c` | Apache-2.0 |
| `polyseed_other.json` | monero-project/monero, monero-oxide, bip_utils, as above | BSD-3-Clause, MIT, MIT |
| `polyseed_reference.json` | Recorded from tevador/polyseed `77fb6ba` | Apache-2.0 |
| `slip39_vectors.json` | [python-shamir-mnemonic](https://github.com/trezor/python-shamir-mnemonic) `4c63da0` `vectors.json` | MIT, Copyright 2019 SatoshiLabs |
| `slip39_sets.json`, `slip39_splits.json` | Recorded from the same package | Own data |

Some tests have values of their own, with the source next to them. These are from
monero-project/monero, [trezor-firmware](https://github.com/trezor/trezor-firmware)
`bf0004e`, [app-monero](https://github.com/LedgerHQ/app-monero) `3f0bed4`, SLIP-44
and SLIP-132, among others.
