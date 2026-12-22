# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Derivation paths such as `m/44'/0'/0'/0/0`.

import results

export results

type
  HdError* {.pure.} = enum
    ## Errors of path parsing and key derivation
    PathSyntax = "derivation path has a syntax error"
    PathNumber = "number in the derivation path must be less than 2^31"
    PathTooLong = "derivation path has more than 255 levels"
    PathNotFromMaster = "path starts with 'm', but the key is not a master key"
    PathLevel = "this kind of path does not use the given level"
    SeedLength = "seed must have 16 to 64 bytes"
    HardenedFromPublic = "a public key has no hardened children"
    HardenedOnly = "this curve only supports hardened derivation"
    DepthLimit = "keys cannot be derived past depth 255"
    InvalidChild = "this index has no valid key, use the next one"
    InvalidKey = "key is not valid for this curve"
    ExtendedKeyEncoding = "text is not an extended key"
    ExtendedKeyChecksum = "checksum of the extended key does not match"
    ExtendedKeyVersion = "extended key has another version prefix"
    ExtendedKeyParent = "extended key has no parent, but a parent fingerprint or index"

  HdPath* = object
    indices: seq[uint32]
    absolute: bool

const
  hardenedBit = 0x80000000'u32
  maxDepth = 255

func isHardened*(index: uint32): bool =
  index >= hardenedBit

func hardened*(index: uint32): uint32 =
  ## The index of the hardened child, written as `index'`.
  doAssert not index.isHardened, "index is already hardened"
  index or hardenedBit

func init*(
    T: type HdPath, indices: openArray[uint32], absolute = false
): Result[HdPath, HdError] =
  ## An absolute path starts at the master key and is shown with `m`.
  if indices.len > maxDepth:
    return err(HdError.PathTooLong)
  ok(HdPath(indices: @indices, absolute: absolute))

func parse*(T: type HdPath, s: string): Result[HdPath, HdError] =
  ## Accepts `m/44'/0h/1`, `44'/0'`, and `m` alone. Hardened levels are marked
  ## with `'`, `h` or `H`.
  if s.len == 0:
    return err(HdError.PathSyntax)
  var
    path: HdPath
    pos = 0
  if s[0] == 'm':
    path.absolute = true
    if s.len == 1:
      return ok(path)
    if s[1] != '/':
      return err(HdError.PathSyntax)
    pos = 2
  while true:
    var
      index = 0'u32
      digits = 0
    while pos < s.len and s[pos] in {'0' .. '9'}:
      let digit = uint32(ord(s[pos]) - ord('0'))
      # The value before this step is less than 2^31, so this needs 64 bits
      let next = uint64(index) * 10 + digit
      if next >= hardenedBit:
        return err(HdError.PathNumber)
      index = uint32(next)
      inc digits
      inc pos
    if digits == 0:
      return err(HdError.PathSyntax)
    if pos < s.len and s[pos] in {'\'', 'h', 'H'}:
      index = hardened(index)
      inc pos
    if path.indices.len == maxDepth:
      return err(HdError.PathTooLong)
    path.indices.add(index)
    if pos == s.len:
      return ok(path)
    if s[pos] != '/':
      return err(HdError.PathSyntax)
    inc pos

func isAbsolute*(path: HdPath): bool =
  path.absolute

func len*(path: HdPath): int =
  path.indices.len

func `[]`*(path: HdPath, i: int): uint32 =
  path.indices[i]

iterator items*(path: HdPath): uint32 =
  for index in path.indices:
    yield index

func `$`*(path: HdPath): string =
  var res = if path.absolute: "m" else: ""
  for i, index in path.indices:
    if i > 0 or path.absolute:
      res.add('/')
    res.add($(index and not hardenedBit))
    if index.isHardened:
      res.add('\'')
  res
