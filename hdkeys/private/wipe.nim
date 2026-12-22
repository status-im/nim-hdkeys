# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# `burnMem` of nimcrypto is not enough on its own. Where it does not use a function
# of the system for this purpose, such as on macOS and Android, it calls `memset`
# through a variable that is not volatile, so link-time optimization can remove the
# call.
when defined(windows): # Visual C++ has no inline assembly for 64 bits
  from nimcrypto/utils import burnMem
else:
  proc c_memset(
    p: pointer, v: cint, n: csize_t
  ): pointer {.importc: "memset", header: "<string.h>".}

when defined(hdkeysTestHooks):
  var wipes*: int ## Number of times that memory was wiped

func secureZero*(p: pointer, n: int) =
  ## Overwrite memory with zeros in a way that the optimizer cannot remove.
  if n > 0:
    when defined(hdkeysTestHooks):
      {.cast(noSideEffect), cast(gcsafe).}:
        inc wipes
    when defined(windows):
      burnMem(p, n)
    else:
      {.noSideEffect.}:
        discard c_memset(p, 0, csize_t(n))
        # Tells the compiler that the zeros may be read, so they must be written
        {.emit: ["__asm__ __volatile__(\"\" : : \"r\"(", p, ") : \"memory\");"].}

const minBurn = when compileOption("opt", "none"): 98304 else: 8192
  ## Without the optimizer, SHA-512 of nimcrypto alone needs 68 KB on x86-64 with
  ## AVX2, so threads need more than 100 KB of stack in such builds.

func burnStack*(size: static int = minBurn) {.noinline.} =
  ## Wipe the stack below the caller. Functions that it has called before, such as
  ## those of other packages, can have left secrets there.
  ##
  ## This does not reach what the compiler keeps in the part of the caller itself. So
  ## do the work in another function, and make that `noinline` if it calls code that
  ## could be inlined, also by link-time optimization.
  var unused {.noinit.}: array[max(size, minBurn), byte]
  secureZero(addr unused, sizeof(unused))

func burn*[T: byte | char](a: var openArray[T]) =
  if a.len > 0:
    secureZero(addr a[0], a.len)

func burn*(s: var string) =
  ## Wipe the text of a string that is not shared with anyone else.
  if s.len > 0:
    prepareMutation(s)
    secureZero(addr s[0], s.len)
  s.setLen(0)

func burnObject*[T: object | array](a: var T) =
  ## Wipe a plain value, for example a hash context. Not for types that own
  ## memory.
  when nimvm:
    discard # The virtual machine only computes constants
  else:
    secureZero(addr a, sizeof(T))
