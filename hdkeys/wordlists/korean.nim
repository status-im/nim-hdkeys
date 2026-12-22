# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ./bip39_wordlist

export Bip39Wordlist

const koreanWords* = Bip39Wordlist.init(
  "Korean", staticRead("korean.txt"),
  "9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60",
  bip85Code = 2)
