# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

# Imports only what it names, which is what this checks. `==` of the secrets
# inside of these types is not visible here.
from ../hdkeys/bip39 import Mnemonic
from ../hdkeys/slip39 import Slip39Share

static:
  doAssert not compiles(Mnemonic() == Mnemonic())
  doAssert not compiles(Slip39Share() == Slip39Share())
