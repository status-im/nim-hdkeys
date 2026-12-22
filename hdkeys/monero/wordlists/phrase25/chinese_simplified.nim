# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./monero_wordlist

export MoneroWordlist

const moneroChineseSimplifiedWords* = MoneroWordlist.init(
  "Chinese (Simplified)", staticRead("chinese_simplified.txt"),
  "d0b846b2036f55182892d98c2410996c399ed3aee5be2d6cbfaf594e599dd522",
  prefixLen = 1)
