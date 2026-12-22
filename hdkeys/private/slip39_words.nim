# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The wordlist of SLIP-39, from https://github.com/trezor/python-shamir-mnemonic
## (MIT license, Copyright 2019 SatoshiLabs).

import ./wordtable

const slip39Wordlist* = initWordTable(
  1024, staticRead("slip39_words.txt"),
  "bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3")
