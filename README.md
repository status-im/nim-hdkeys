# hdkeys

[![License: Apache](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
![Stability: experimental](https://img.shields.io/badge/stability-experimental-orange.svg)

Mnemonic phrases, hierarchical deterministic keys and addresses for Bitcoin,
Ethereum, Monero and other chains, written from the specifications and tested
against the vectors of the specifications and of other implementations.

The library has not been audited.

## Modules

| Import | What it does | Needs |
|---|---|---|
| `hdkeys` | [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) phrases, [SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md) secret sharing, derivation paths | |
| `hdkeys/wordlists/*` | The other nine languages of BIP-39 | |
| `hdkeys/coins`, `hdkeys/bip44` | Constants of chains, paths of common wallets | |
| `hdkeys/bip32` | [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) keys and their text form | secp256k1 |
| `hdkeys/addresses`, `hdkeys/taproot`, `hdkeys/wif` | Addresses, Taproot output keys, wallet import format | secp256k1 |
| `hdkeys/bip85` | [BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki): phrases and keys derived from a master key | secp256k1 |
| `hdkeys/bip38` | [BIP-38](https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki): private keys encrypted with a passphrase | secp256k1 |
| `hdkeys/eth2` | Validator keys, [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) and [EIP-2334](https://eips.ethereum.org/EIPS/eip-2334) | blscurve |
| `hdkeys/monero` | Keys and addresses of Monero, wallets of Trezor devices | |
| `hdkeys/monero/phrase25`, `hdkeys/monero/polyseed` | The phrases of Monero wallets | |
| `hdkeys/monero/ledger` | Monero wallets of Ledger devices | secp256k1 |
| `hdkeys/hdkey`, `hdkeys/curves/ed` | [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) keys for Ed25519: `ExtPrivateKey[Ed25519]` | |
| `hdkeys/encoding/*` | Base58, Bech32 and CashAddr | |

Supported chains: Bitcoin, Litecoin, Dogecoin, Dash, Zcash (transparent), Bitcoin
Cash, Ethereum and chains like it, Ethereum Classic, Celo, VeChain, Theta, Tron,
XRP, Injective, and many chains made with the Cosmos SDK.

## Installation

The cryptographic packages are optional. Select them with a feature, and list the
package as well:

```nim
requires "hdkeys[secp256k1]", "secp256k1" # Bitcoin, Ethereum and similar chains
requires "hdkeys[bls12381]", "blscurve"   # Ethereum validator keys
requires "hdkeys[ed25519]"                # Monero, without further packages
requires "hdkeys"                         # Phrases only
```

The library needs Nim 2.4.4 or later. Up to version 0.28.1, nimble forgets the
features of a package that is already installed, so that only the first build
works. Listing the package too avoids this.

Which backend is used depends only on the modules that you import. Without
nimble, put the packages on the path and import what you need.

## Usage

Random data always comes from the caller. `RandomSource` is a procedure that
fills a buffer and returns whether that worked.

```nim
import hdkeys, hdkeys/[addresses, bip32, bip44], nimcrypto/sysrand

proc rng(data: var openArray[byte]): bool =
  randomBytes(data) == data.len

let phrase = Mnemonic.generate(rng).expect("random source works")
echo phrase.phrase # `echo phrase` does not show the words

let
  seed = phrase.toSeed("optional passphrase").expect("passphrase is UTF-8")
  master = Bip32PrivateKey.fromSeed(seed.data).expect("valid key")
  path = PathPreset.Bip44.path(ethereum, account = 0, change = 0, index = 0)
    .expect("valid numbers")
  key = master.derive(path).expect("valid key")
echo key.toPublic.address(ethereum, AddressKind.Ethereum).expect("supported")
```

Phrases in another language need its list. The language is never guessed, because
some phrases are valid in more than one:

```nim
import hdkeys, hdkeys/wordlists/japanese

let phrase = Mnemonic.parse(input, japaneseWords)
if phrase.isErr:
  echo phrase.error # Never has any of the words
```

Split a secret so that two of three shares are needed to get it back:

```nim
import hdkeys

let shares = splitSecret(secret, "passphrase", 1, [(2, 3)], rng)
  .expect("valid arguments")
echo shares[0][0].phrase # Words of the first share of the first group

let recovered = recoverSecret(
  [shares[0][0].phrase, shares[0][2].phrase], "passphrase")
```

Validator keys:

```nim
import hdkeys, hdkeys/eth2

let
  master = Eth2PrivateKey.fromSeed(seed.data).expect("seed of 64 bytes")
  signing = master.signingKey(validator = 0).expect("master key")
echo signing.toPublic
```

Monero:

```nim
import hdkeys/monero, hdkeys/monero/polyseed

let
  phrase = Polyseed.parse(input, polyseedEnglishWords).expect("valid phrase")
  key = phrase.toSpendKey().expect("not encrypted")
  wallet = MoneroWallet.fromSpendKey(key.data).expect("valid key")
echo wallet.address(MoneroNetwork.Mainnet)
echo wallet.address(MoneroNetwork.Mainnet, major = 0, minor = 1) # Subaddress
```

## Things to know

**Mistakes that no software can detect**

- A wrong passphrase for BIP-39 or SLIP-39, or a wrong password for a Polyseed,
  gives another wallet and not an error.
- The official Monero wallet can combine a phrase with a passphrase ("seed
  offset"). The phrase does not show this. This library does not support it and
  opens another wallet, which looks empty.
- Trezor, Ledger and the official wallet get different Monero keys from the same
  phrase, so there is a function for each.

**Compatibility**

- Unicode text is normalized as the specifications say. Text with more than about
  30 combining marks in a row is an error, because the package `normalize` does
  not follow the standard there.
- Osmosis, dYdX and Injective use the coin types of their wallets (118, 118 and
  60). SLIP-44 lists 10000118, 22000118 and 22000119, but the addresses that these
  projects publish do not use them. Create your own `Coin` for other values.
- Shares are made with the extendable flag of SLIP-39, which software from before
  2024 may not know. Trezor devices cannot recover secrets of more than 32 bytes.
- A SLIP-39 share can ask for minutes of work. `decrypt` refuses more than
  `10000 * 2^8` rounds unless the caller raises the limit.
- Monero phrases with the old English list have to be read with `parseUnchecked`,
  without a 25th word. With one, the official wallet mixes up words that begin with
  the same four letters.
- Bitcoin Cash addresses for tokens or with hashes of 32 bytes are not supported.

**Secrets in memory**

- Keys, seeds and entropy are kept in `SecretBytes`, which is wiped when it goes
  out of scope. Strings, such as phrases and passphrases, are up to the caller.
- Working memory on the stack is wiped too. This is tested, but it depends on the
  compiler, and copies can remain in CPU registers.
- Nim forgets some values without wiping them, for example those that are removed
  from a `seq` with `--mm:refc`. `hdkeys/secrets.nim` lists the cases. Call `clear`
  on secrets there.
- Arithmetic with private keys takes the same time for all values. Conversion from
  and to text does not.

## Adding something

**A coin** needs no change to the library:

```nim
import hdkeys/addresses

const myCoin = Coin(
  name: "My Coin",
  coinType: 12345,
  kinds: {AddressKind.P2wpkh},
  textPrefix: "my")
```

**An address format** is a function from the bytes of a public key to a string.
`hdkeys/encoding` has Base58, Bech32 and cashaddr. It only needs a new value in
`AddressKind` if it should be available through `address`.

**A curve** needs a type that selects it and the functions that are listed in
`hdkeys/hdkey.nim`. `ExtPrivateKey[MyCurve]` then has derivation as in BIP-32 or
SLIP-10. `tests/test_hdkey.nim` does this for P-256. In this repository, the curve
is a file in `hdkeys/curves`, the only place that imports its package, and a
feature in `hdkeys.nimble`.

**A phrase format** is a module with its own type for wordlists, on top of
`hdkeys/private/wordtable.nim`. The type makes sure that a list cannot be used for
the wrong format.

## Tests

```sh
nimble test      # All tests, with refc and orc
nimble test_asan # With AddressSanitizer and UndefinedBehaviorSanitizer
nimble fuzz      # Needs `ntu` from testutils, and the fuzzing engines
```

In nimbus-eth1 and other projects with nimbus-build-system, run
`../../env.sh nimble test` from this folder.

`nimble test` optimizes debug builds too (`--opt:speed`), since BIP-38 takes several
seconds per key otherwise.
`tests/vectors/README.md` lists where all test data comes from, and
`tools/gen_corpus` has the scripts for data that is not published anywhere.

## License

Licensed and distributed under either of

* MIT license: [LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT

or

* Apache License, Version 2.0, ([LICENSE-APACHEv2](LICENSE-APACHEv2) or http://www.apache.org/licenses/LICENSE-2.0)

at your option. These files may not be copied, modified, or distributed except according to those terms.

The wordlists and some of the curve code come from other projects, see
[THIRD-PARTY.md](THIRD-PARTY.md).
