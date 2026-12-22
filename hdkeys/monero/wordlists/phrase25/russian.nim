# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroRussianWords* = MoneroWordlist.init(
  "Russian", staticRead("russian.txt"),
  "fd225689dda9d342acae6bd58ecbdba3274ded07d89936ce979a95f6d60c64ea",
  prefixLen = 4)
