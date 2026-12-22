# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Hashes used by several key and address formats.

import nimcrypto/[ripemd, sha2], ./wipe

func hash256(data: openArray[byte]): array[32, byte] {.noinline.} =
  sha256.digest(sha256.digest(data).data).data

func doubleSha256*(data: openArray[byte], secret: bool): array[32, byte] =
  ## SHA-256 of SHA-256. Leaves no traces of `data` on the stack if it is secret.
  result = hash256(data)
  if secret:
    burnStack()

func hash160*(data: openArray[byte]): array[20, byte] =
  ## RIPEMD-160 of SHA-256, for public data.
  ripemd160.digest(sha256.digest(data).data).data
