# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroDutchWords* = MoneroWordlist.init(
  "Dutch", staticRead("dutch.txt"),
  "9b2005b2c4d95360361949c7f5b43ef6a021d3ce31f01f6101a24d93540e790a",
  prefixLen = 4)
