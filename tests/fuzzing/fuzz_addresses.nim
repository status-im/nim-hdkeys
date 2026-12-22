# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import testutils/fuzzing, ./targets_addresses

test:
  # The first byte selects the target
  if payload.len > 0:
    template rest: untyped = payload.toOpenArray(1, payload.high)
    discard
      case payload[0] mod 6
      of 0: fuzzBech32(rest)
      of 1: fuzzCashAddr(rest)
      of 2: fuzzEip55(rest)
      of 3: fuzzScript(rest)
      of 4: fuzzAddress(rest)
      else: fuzzTaproot(rest)
