# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroFrenchWords* = MoneroWordlist.init(
  "French", staticRead("french.txt"),
  "b17376bb1341cc32b8a7088d23c0dba3b25743c167f4e4f3d8062946ffd93e87",
  prefixLen = 4)
