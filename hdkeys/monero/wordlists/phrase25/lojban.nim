# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroLojbanWords* = MoneroWordlist.init(
  "Lojban", staticRead("lojban.txt"),
  "19c3f71b26c808bbe9ed7ab944ac1c8b1f11307f96d27d01874c093520c972f9",
  prefixLen = 4)
