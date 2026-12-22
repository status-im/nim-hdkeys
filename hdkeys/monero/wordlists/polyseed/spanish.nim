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

const polyseedSpanishWords* = PolyseedWordlist.init(
  "Spanish", staticRead("spanish.txt"),
  "31e589970a7490b1d62534c57b97b65b7d8ec7e7fcdad4830af1e324ed387c52",
  fourLetters = true, accents = true)
