# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The list that wallets used in 2014. For reading phrases only, because many of
## its words begin with the same letters.

import ./monero_wordlist

export MoneroWordlist

const moneroEnglishOldWords* = MoneroWordlist.init(
  "English (old)", staticRead("english_old.txt"),
  "c8da327d316f8ee758b790068e618077ac271a89fd77ec1250c59ae40e7b599e",
  prefixLen = 4, readOnly = true)
