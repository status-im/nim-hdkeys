# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import testutils/fuzzing, ./targets_monero

test:
  # The first byte selects the target
  if payload.len > 0:
    template rest(): openArray[byte] = payload.toOpenArray(1, payload.high)
    case payload[0] mod 5
    of 0: discard fuzzEd25519(rest)
    of 1: discard fuzzScalar(rest)
    of 2: discard fuzzMoneroBase58(rest)
    of 3: discard fuzzMoneroAddress(rest)
    else: discard fuzzMoneroWallet(rest)
