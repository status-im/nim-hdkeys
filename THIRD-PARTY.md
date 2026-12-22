# Files from other projects

| Files | Origin | License |
|---|---|---|
| `hdkeys/wordlists/*.txt` | BIP-39 wordlists, [bitcoin/bips](https://github.com/bitcoin/bips/tree/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0039) | MIT, Copyright (c) 2013 the BIP-39 authors: Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe |
| `hdkeys/private/slip39_words.txt` | [trezor/python-shamir-mnemonic](https://github.com/trezor/python-shamir-mnemonic) `4c63da0` | MIT, Copyright 2019 SatoshiLabs |
| `hdkeys/private/ed25519/*.nim` | [vacp2p/nim-libp2p](https://github.com/vacp2p/nim-libp2p) `7a92a5b`, based on "ref10" in SUPERCOP | MIT or Apache-2.0, Copyright (c) Status Research & Development GmbH |
| `hdkeys/monero/wordlists/phrase25/*.txt` | [monero-project/monero](https://github.com/monero-project/monero) `83d90c7` | BSD-3-Clause and MIT, see [LICENSE](hdkeys/monero/wordlists/phrase25/LICENSE) |
| `hdkeys/monero/wordlists/polyseed/*.txt` | [tevador/polyseed](https://github.com/tevador/polyseed) `77fb6ba` | Apache-2.0 and MIT, see [LICENSE](hdkeys/monero/wordlists/polyseed/LICENSE) |
| `tests/vectors/*` | See [the list](tests/vectors/README.md) | Various. Not part of the installed package |

The behaviour of [ebellocchia/bip_utils](https://github.com/ebellocchia/bip_utils)
(MIT, Copyright (c) 2026 Emanuele Bellocchia) was used as a reference. Its code was
not copied.

## The MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice shall be included in all copies
or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
