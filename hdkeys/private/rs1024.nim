# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The checksum of SLIP-39, a Reed-Solomon code over GF(1024).

const generator = [
  0xe0e040'u32, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009,
  0x1c0c2412, 0x38086c24, 0x3090fc48, 0x21b1f890, 0x3f3f120]

func add(state: var uint32, value: uint16) =
  let top = state shr 20
  state = ((state and 0xfffff) shl 10) xor value
  for i, g in generator:
    state = state xor (g and (0'u32 - ((top shr i) and 1)))

func rs1024*(customization: string, words: openArray[uint16]): uint32 =
  ## The remainder of the text and the words. It is 1 if the last three words
  ## are the right checksum. If they are 0, it is the checksum xor 1.
  var state = 1'u32
  for c in customization:
    state.add(uint16(c))
  for word in words:
    state.add(word)
  state
