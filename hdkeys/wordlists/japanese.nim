# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./bip39_wordlist

export Bip39Wordlist

const japaneseWords* = Bip39Wordlist.init(
  "Japanese", staticRead("japanese.txt"),
  "2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd",
  bip85Code = 1, ideographicSpace = true)
