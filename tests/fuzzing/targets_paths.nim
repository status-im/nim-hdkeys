# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import ../../hdkeys/paths, ./fuzzing_helpers

proc fuzzPath*(data: openArray[byte]): bool =
  ## Raw text never crashes, and valid paths have one canonical form
  let raw = HdPath.parse(text(data))
  if raw.isOk:
    doAssert HdPath.parse($raw[]).get() == raw[]

  var
    f = FuzzInput.init(data)
    indices: seq[uint32]
  for _ in 0 ..< f.takeBelow(300):
    indices.add(f.takeUint32)
  let path = HdPath.init(indices, absolute = (f.takeByte and 1) == 1)
  doAssert path.isOk == (indices.len <= 255)
  if path.isErr or (indices.len == 0 and not path[].isAbsolute):
    return false
  doAssert HdPath.parse($path[]).get() == path[]
  true
