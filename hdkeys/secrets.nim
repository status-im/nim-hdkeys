# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Storage for secret data.
##
## `SecretBytes` owns a buffer outside of the garbage-collected heap that is
## wiped when the value goes out of scope. Moving it copies only a pointer, so
## no stray copies are left on the stack. Copying it makes a second buffer that
## is wiped on its own.
##
## This limits how long secrets stay in memory, no more. Strings passed in or
## returned (phrases, passphrases, encoded keys) and CPU registers are not covered.
## The stack is wiped after functions of other packages, but not all of it.
##
## Nim forgets some values without destroying them. `clear` them there:
##
## - with `--mm:refc`, those that are removed from a `seq` (`setLen`, `delete`,
##   `pop`, or assigning another `seq`), and sometimes those in functions that end
##   with an exception
## - with ARC and ORC, the old value of a variable that is declared without one,
##   filled in a branch or loop, and then assigned. `var keys = newSeq[SecretBytes]()`
##   avoids this.
##
## `deepCopy`, and with refc also `Channel`, do not work with `SecretBytes` or types
## that contain it: the copy uses the same buffer and has zeros once the original
## is gone. Send the bytes instead.

import ./private/wipe

type
  Buffer = distinct ptr UncheckedArray[byte]
    ## Has no `==`. Otherwise code that imports a type with a secret in it, but
    ## not the `==` below, would compile and compare the addresses.

  SecretBytes* = object
    p: Buffer
    n: int

  RandomSource* = proc(data: var openArray[byte]): bool {.raises: [], gcsafe.}
    ## A function that fills `data` with random bytes from a cryptographically
    ## secure source, or returns `false`. The library never picks one itself.

when defined(hdkeysTestHooks):
  var
    secretsMade*: int ## Number of buffers allocated
    secretsWiped*: int ## Number of buffers wiped and freed
    onSecretFree*: proc(wiped: openArray[byte]) {.nimcall, raises: [], gcsafe.}
      ## Called with each buffer after it was wiped and before it is freed

template bytes(b: Buffer): ptr UncheckedArray[byte] =
  # Not a function, since `data` is used in loops
  (ptr UncheckedArray[byte])(b)

func allocSecret(n: int): Buffer =
  ## The content is not initialized
  if n == 0:
    return Buffer(nil)
  {.cast(noSideEffect), cast(gcsafe).}:
    when defined(hdkeysTestHooks):
      inc secretsMade
    Buffer(cast[ptr UncheckedArray[byte]](allocShared(n)))

func freeSecret(b: Buffer, n: int) =
  let p = b.bytes
  if p != nil:
    secureZero(p, n)
    {.cast(noSideEffect), cast(gcsafe).}:
      when defined(hdkeysTestHooks):
        inc secretsWiped
        if onSecretFree != nil:
          onSecretFree(p.toOpenArray(0, n - 1))
      deallocShared(p)

func `=destroy`*(s: SecretBytes) =
  freeSecret(s.p, s.n)

func `=wasMoved`*(s: var SecretBytes) =
  s.p = Buffer(nil)
  s.n = 0

func `=copy`*(dst: var SecretBytes, src: SecretBytes) =
  if dst.p.bytes == src.p.bytes:
    return
  freeSecret(dst.p, dst.n)
  dst.p = allocSecret(src.n)
  dst.n = src.n
  if src.n > 0:
    copyMem(dst.p.bytes, src.p.bytes, src.n)

func init*(T: type SecretBytes, len: int): T =
  ## A buffer of `len` zero bytes.
  doAssert len >= 0
  let res = T(p: allocSecret(len), n: len)
  if len > 0:
    zeroMem(res.p.bytes, len)
  res

func init*(T: type SecretBytes, bytes: openArray[byte]): T =
  ## A copy of `bytes`. The caller remains responsible for wiping the original.
  let res = T(p: allocSecret(bytes.len), n: bytes.len)
  if bytes.len > 0:
    copyMem(res.p.bytes, addr bytes[0], bytes.len)
  res

func len*(s: SecretBytes): int =
  s.n

template data*(s: SecretBytes): openArray[byte] =
  ## Access to the bytes, without a copy. Valid as long as `s` is. `s` is
  ## evaluated twice, so it should be a variable and not a call.
  s.p.bytes.toOpenArray(0, s.n - 1)

func shrink*(s: var SecretBytes, len: int) =
  ## Keep the first `len` bytes and wipe the rest.
  doAssert len in 0 .. s.n
  if len == 0:
    freeSecret(s.p, s.n)
    s.p = Buffer(nil)
  elif len < s.n:
    secureZero(addr s.p.bytes[len], s.n - len)
  s.n = len

func clear*(s: var SecretBytes) =
  ## Wipe and free the buffer now instead of at the end of the scope.
  s.shrink(0)

func `==`*(a, b: SecretBytes): bool =
  ## Compare in constant time. The length is not treated as a secret.
  if a.n != b.n:
    return false
  var diff = 0'u8
  for i in 0 ..< a.n:
    diff = diff or (a.p.bytes[i] xor b.p.bytes[i])
  diff == 0

func `$`*(s: SecretBytes): string =
  ## Never shows the content.
  "SecretBytes(" & $s.n & " bytes)"
