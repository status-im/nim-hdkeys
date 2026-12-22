# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import testutils/fuzzing, ./fuzzing_helpers, ./targets_hd

test:
  var f = FuzzInput.init(payload)
  # The first two bytes select the target
  case f.takeBelow(5)
  of 0: discard fuzzHdKey(f.takeRest)
  of 1: discard fuzzExtendedKey(f.takeRest)
  of 2: discard fuzzWif(f.takeRest)
  of 3: discard fuzzBip85(f.takeRest)
  else: discard fuzzEth2(f.takeRest)
