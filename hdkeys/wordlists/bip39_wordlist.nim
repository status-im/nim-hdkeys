# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Wordlists of BIP-39.

import ../private/wordtable

export wordtable.maxWordLen, wordtable.word, wordtable.find

type Bip39Wordlist* = object
  ## One of the official BIP-39 wordlists. See `hdkeys/wordlists`.
  table*: WordTable[2048]
  name*: string
  bip85Code*: uint32 ## Number of the language in BIP-85 paths
  ideographicSpace*: bool ## Words are shown separated by U+3000

func init*(
    T: type Bip39Wordlist, name, text, sha256Hex: string, bip85Code: uint32,
    ideographicSpace = false): T =
  Bip39Wordlist(
    table: initWordTable(2048, text, sha256Hex),
    name: name,
    bip85Code: bip85Code,
    ideographicSpace: ideographicSpace)
