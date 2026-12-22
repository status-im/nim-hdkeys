# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  stew/byteutils,
  ./helpers, ../hdkeys/private/scrypt

func derive(password, salt: openArray[byte], n, r, p, len: int): seq[byte] =
  result = newSeq[byte](len)
  scrypt.scrypt(password, salt, n, r, p, result)

suite "scrypt":
  test "RFC 7914 vectors":
    # The fourth one needs 1 GiB of memory
    let cases = vectorJson("bip38_scrypt.json")["cases"]
    check cases.len == 3
    for c in cases:
      check derive(
        c["password"].getStr.toBytes, c["salt"].getStr.toBytes, c["n"].getInt,
        c["r"].getInt, c["p"].getInt, 64).hex == c["output"].getStr

  test "cost must be a power of two and more than one":
    for n in [1, 3, 6, 1000, 16383]:
      expect AssertionDefect:
        discard derive([], [], n, 1, 1, 64)
