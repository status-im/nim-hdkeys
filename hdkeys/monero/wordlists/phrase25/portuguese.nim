# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroPortugueseWords* = MoneroWordlist.init(
  "Portuguese", staticRead("portuguese.txt"),
  "9099aaa5470c568ca91f0040222760af55720ddc3f3a6f9e1736d4c2dd9247da",
  prefixLen = 4)
