# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## The password hash scrypt, [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914).

import nimcrypto/scrypt as nc, ../secrets, ./wipe

func run(
    password, salt: openArray[byte], n, r, p: int,
    output: var openArray[byte]) {.noinline.} =
  let (words, size) = scryptCalc(n, r, p)
  var
    v = SecretBytes.init(words * sizeof(uint32))
    b = SecretBytes.init(size)
  # The allocator aligns the buffer for any type
  let v32 = cast[ptr UncheckedArray[uint32]](addr v.data[0])
  doAssert nc.scrypt(
    password, salt, n, r, p, v32.toOpenArray(0, words - 1), b.data,
    output) == output.len, "invalid cost parameters"

func scrypt*(
    password, salt: openArray[byte], n, r, p: int,
    output: var openArray[byte]) =
  ## `n` must be a power of two. Needs `128 * n * r` bytes of memory.
  run(password, salt, n, r, p, output)
  burnStack()
