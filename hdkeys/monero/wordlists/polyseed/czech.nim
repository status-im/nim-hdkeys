# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The words of the BIP-39 list in another order.

import ./polyseed_wordlist

export PolyseedWordlist

const polyseedCzechWords* = PolyseedWordlist.init(
  "Czech", staticRead("czech.txt"),
  "195136b3ba0f3099a9df625e0963f4efb56625b91c3a76bc5b4a9466a26880f7",
  fourLetters = true)
