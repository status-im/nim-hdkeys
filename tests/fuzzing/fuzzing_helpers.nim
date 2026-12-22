# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Shared by fuzz targets.
##
## A target takes raw bytes, checks its properties with `doAssert`, and returns
## whether the input was accepted, meaning that the interesting part of the code
## was reached. The normal tests run targets with `checkTarget`, and real fuzzers
## through `fuzz_*.nim`. This module must not import the test framework, which
## does not link into fuzzers.

import stew/byteutils

type FuzzInput* = object
  ## Turns fuzzer bytes into structured values. Returns zeros at the end.
  data: seq[byte]
  pos: int

func init*(T: type FuzzInput, data: openArray[byte]): T =
  T(data: @data)

func takeByte*(f: var FuzzInput): byte =
  if f.pos < f.data.len:
    result = f.data[f.pos]
    inc f.pos

func takeBelow*(f: var FuzzInput, limit: int): int =
  ## A number less than `limit`, which can be up to 65536
  let v = (int(f.takeByte) shl 8) or int(f.takeByte)
  v mod limit

func takeUint32*(f: var FuzzInput): uint32 =
  for _ in 0 ..< 4:
    result = (result shl 8) or f.takeByte

func takeBytes*(f: var FuzzInput, len: int): seq[byte] =
  result = newSeq[byte](len)
  for b in result.mitems:
    b = f.takeByte

func takeRest*(f: var FuzzInput): seq[byte] =
  result = f.data[min(f.pos, f.data.len) .. ^1]
  f.pos = f.data.len

func text*(data: openArray[byte]): string =
  string.fromBytes(data)
