# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Helpers shared by all tests

import std/[json, os], stew/byteutils, unittest2, ../hdkeys/secrets

export json, byteutils, unittest2

const vectorDir = currentSourcePath.parentDir / "vectors"

proc vectorText*(name: string): string =
  ## Content of a file in `tests/vectors`
  try:
    readFile(vectorDir / name)
  except IOError as e:
    raiseAssert "cannot read " & name & ": " & e.msg

proc vectorJson*(name: string): JsonNode =
  try:
    parseJson(vectorText(name))
  except CatchableError as e:
    raiseAssert "cannot parse " & name & ": " & e.msg

proc strings*(node: JsonNode, name: string): string =
  try:
    node[name].getStr
  except KeyError:
    raiseAssert "no " & name

proc list*(node: JsonNode, name: string): seq[JsonNode] =
  try:
    node[name].getElems
  except KeyError:
    raiseAssert "no " & name

func strings*(node: JsonNode): seq[string] =
  for item in node.getElems:
    result.add(item.getStr)

func bytes*(hex: string): seq[byte] =
  ## Decode hexadecimal test data
  try:
    hexToSeqByte(hex)
  except ValueError as e:
    raiseAssert "invalid hex: " & e.msg

func hex*(data: openArray[byte]): string =
  toHex(data)

func varint*(v: uint64): seq[byte] =
  ## Monero's format for numbers
  var v = v
  while v >= 0x80:
    result.add(byte(v and 0x7f) or 0x80)
    v = v shr 7
  result.add(byte(v))

type TestRng* = object
  ## SplitMix64. Repeatable on purpose, so only for tests.
  state: uint64

func init*(T: type TestRng, seed: uint64): T =
  T(state: seed)

func next*(rng: var TestRng): uint64 =
  rng.state += 0x9e3779b97f4a7c15'u64
  var z = rng.state
  z = (z xor (z shr 30)) * 0xbf58476d1ce4e5b9'u64
  z = (z xor (z shr 27)) * 0x94d049bb133111eb'u64
  z xor (z shr 31)

func below*(rng: var TestRng, limit: int): int =
  int(rng.next() mod uint64(limit))

func bytes*(rng: var TestRng, len: int): seq[byte] =
  result = newSeq[byte](len)
  for b in result.mitems:
    b = byte(rng.next() and 0xff)

proc randomSource*(seed: uint64): RandomSource =
  ## A repeatable source of bytes
  let rng = new TestRng
  rng[] = TestRng.init(seed)
  proc(data: var openArray[byte]): bool {.raises: [], gcsafe.} =
    for b in data.mitems:
      b = byte(rng[].next() and 0xff)
    true

proc fixedSource*(stream: seq[byte]): RandomSource =
  ## Hands out `stream` once and fails when it is used up
  let pos = new int
  proc(data: var openArray[byte]): bool {.raises: [], gcsafe.} =
    if pos[] + data.len > stream.len:
      return false
    for b in data.mitems:
      b = stream[pos[]]
      inc pos[]
    true

proc failingSource*(data: var openArray[byte]): bool {.raises: [], gcsafe.} =
  ## A random source that does not work
  false

type FuzzTarget* = proc(data: openArray[byte]): bool {.nimcall, raises: [], gcsafe.}

proc checkTarget*(
    target: FuzzTarget, rounds = 500, maxLen = 256, minAccepted = 1,
    seed = 1'u64) =
  ## Run a fuzz target with repeatable random input. Fails if fewer than
  ## `minAccepted` inputs were accepted, since such a target would not test
  ## anything.
  var
    rng = TestRng.init(seed)
    accepted = 0
  for _ in 0 ..< rounds:
    if target(rng.bytes(rng.below(maxLen + 1))):
      inc accepted
  check accepted >= minAccepted
