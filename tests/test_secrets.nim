# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[os, osproc, strutils, tempfiles],
  ./helpers, ./fuzzing/targets_core,
  ../hdkeys/[bip39, secrets], ../hdkeys/encoding/base58, ../hdkeys/private/wipe

const pattern = [0xa5'u8, 0x5a, 0xc3, 0x3c, 0x96, 0x69, 0xf0, 0x0f]

func secret(len = pattern.len): SecretBytes =
  result = SecretBytes.init(len)
  for i in 0 ..< len:
    result.data[i] = pattern[i mod pattern.len]

func content(s: SecretBytes): seq[byte] =
  @(s.data)

suite "Secret storage":
  test "init":
    check:
      SecretBytes.init(5).content == @[0'u8, 0, 0, 0, 0]
      SecretBytes.init(0).len == 0
      SecretBytes.default.len == 0
      SecretBytes.default.data.len == 0
      SecretBytes.init(pattern).content == @pattern
      SecretBytes.init(newSeq[byte]()).len == 0

  test "copies are independent":
    let a = secret()
    var
      b = a
      c = secret(3)
    c = a
    b.data[0] = 1
    check:
      a.content == @pattern
      b.data[0] == 1
      c.content == @pattern
    c.data[1] = 2
    check a.content == @pattern
    c = c
    check c.data[1] == 2
    c = SecretBytes.default
    check:
      c.len == 0
      a.content == @pattern

  test "comparison":
    check:
      secret() == secret()
      SecretBytes.default == SecretBytes.init(0)
      secret(7) != secret(8)
    for i in 0 ..< pattern.len:
      var other = secret()
      other.data[i] = other.data[i] xor 0x80
      check secret() != other

  test "shrink wipes the end and clear everything":
    var a = secret()
    let p = cast[ptr UncheckedArray[byte]](addr a.data[0])
    a.shrink(8)
    check a.content == @pattern
    a.shrink(3)
    # The memory still belongs to `a`
    check:
      a.content == pattern[0 .. 2]
      @(p.toOpenArray(0, 7)) == @[0xa5'u8, 0x5a, 0xc3, 0, 0, 0, 0, 0]
    expect AssertionDefect:
      a.shrink(4)
    a.clear()
    check a.len == 0
    a.clear()
    a.shrink(0)
    check a.len == 0

  test "the content is never shown":
    check:
      $secret() == "SecretBytes(8 bytes)"
      $SecretBytes.default == "SecretBytes(0 bytes)"

  test "fuzzing":
    checkTarget(fuzzSecrets, minAccepted = 300)

suite "Wiping":
  test "arrays, objects and strings":
    var
      bytes = pattern
      chars = ['a', 'b', 'c']
      obj = (a: 0x1234, b: pattern)
      part = pattern
    burn(bytes)
    burn(chars)
    burnObject(bytes)
    burn(part.toOpenArray(2, 4))
    check:
      bytes == default(array[8, byte])
      chars == ['\0', '\0', '\0']
      part == [0xa5'u8, 0x5a, 0, 0, 0, 0x69, 0xf0, 0x0f]
    type Plain = object
      a: int
      b: array[8, byte]
    var plain = Plain(a: obj.a, b: obj.b)
    burnObject(plain)
    check plain == Plain()

    var s = "se"
    s.add("cret")
    let p = cast[ptr UncheckedArray[char]](addr s[0])
    burn(s)
    check:
      s.len == 0
      @(p.toOpenArray(0, 5)) == @['\0', '\0', '\0', '\0', '\0', '\0']

  test "constants and copies of a string stay as they are":
    const text = "do not touch"
    var
      a = text
      b = a
    burn(a)
    check:
      a == ""
      b == "do not touch"
      text == "do not touch"
    burn(b)
    check text == "do not touch"

  test "empty input":
    var
      s = ""
      a: array[0, byte]
    burn(s)
    burn(a)
    secureZero(nil, 0)
    check s == ""

when defined(hdkeysTestHooks):
  type
    Failure = enum
      Failed

    Holder = ref object
      secret: SecretBytes
      result: Result[SecretBytes, Failure]

  var
    dirty = 0 ## Buffers that still had content when they were freed
    freed: array[8, byte]

  proc countDirty(wiped: openArray[byte]) {.nimcall.} =
    var bits = 0'u8
    for b in wiped:
      bits = bits or b
    if bits != 0:
      inc dirty

  proc make(succeed: bool): Result[SecretBytes, Failure] {.noinline.} =
    var res = secret()
    if not succeed:
      return err(Failed)
    ok(move(res))

  proc question(succeed: bool): Result[SecretBytes, Failure] {.noinline.} =
    let a = ? make(succeed)
    var b = SecretBytes.init(a.len)
    b.data[0] = a.data[0]
    ok(move(b))

  proc viaValueOr(succeed: bool): int {.noinline.} =
    let a = question(succeed).valueOr:
      return -1
    int(a.data[0])

  proc viaGet(): int {.noinline.} =
    let a = question(true).get()
    int(a.data[0])

  proc viaDiscard(): int {.noinline.} =
    discard question(true)
    0xa5

  proc viaSeq(): int {.noinline.} =
    var all: seq[SecretBytes]
    for _ in 0 ..< 20:
      all.add(question(true).get())
    let copy = all
    int(copy[^1].data[0])

  proc overwriteStack() {.noinline.} =
    ## The garbage collector of refc treats old pointers as if they were in use
    var a {.noinit.}: array[20000, byte]
    burn(a)

  type Nested = seq[Result[seq[SecretBytes], Failure]]

  proc fill(all: var Nested) {.noinline.} =
    for _ in 0 ..< 10:
      var inner: seq[SecretBytes]
      for _ in 0 ..< 4:
        inner.add(secret())
      all.add(Result[seq[SecretBytes], Failure].ok(inner))

  proc viaNested(): int {.noinline.} =
    ## With refc, some versions of Nim freed the inner `seq` too early
    var all: Nested
    all.fill()
    overwriteStack()
    GC_fullCollect()
    var other: seq[seq[SecretBytes]]
    for _ in 0 ..< 10:
      other.add(newSeq[SecretBytes](4))
    result = 0xff
    for inner in all:
      for s in inner.get():
        result = result and (if s.len == 8: int(s.data[0]) else: 0)

  proc viaRef(): int {.noinline.} =
    let holder = Holder(secret: question(true).get(), result: question(true))
    int(holder.secret.data[0] and holder.result.get().data[0])

  proc viaClosure(): int {.noinline.} =
    let a = question(true).get()
    let read = proc(): int = int(a.data[0])
    read()

  proc viaAssignment(): int {.noinline.} =
    var a = question(true).get()
    a = question(true).get()
    a = secret(30)
    let b = a
    int(b.data[0])

  proc viaRemoval(): int {.noinline, used.} =
    var all: seq[SecretBytes]
    for _ in 0 ..< 20:
      all.add(question(true).get())
    all.setLen(10)
    all.delete(3)
    all.insert(secret(), 1)
    discard all.pop()
    result = int(all[^1].data[0])
    all = @[secret()]

  proc raising(
      a: sink SecretBytes): SecretBytes {.noinline, raises: [ValueError].} =
    result = secret(20)
    if a.data[0] == result.data[0]:
      raise newException(ValueError, "")

  proc viaException(): int {.noinline, used.} =
    let a = secret()
    try:
      discard raising(question(true).get())
    except ValueError:
      return int(a.data[0])

  proc live(body: proc(): int {.nimcall, raises: [], gcsafe.}):
      tuple[value, made, left: int] {.noinline.} =
    ## Buffers that were made, and the ones that are left over
    {.cast(gcsafe).}:
      let
        made = secretsMade
        wiped = secretsWiped
      result.value = body()
      # refc wipes what is owned by a `ref` only when it is collected
      overwriteStack()
      GC_fullCollect()
      GC_fullCollect()
      result.made = secretsMade - made
      result.left = result.made - (secretsWiped - wiped)

  suite "Every buffer is wiped":
    setup:
      dirty = 0
      onSecretFree = countDirty

    teardown:
      onSecretFree = nil

    test "=destroy":
      var storage = secret()
      let p = cast[ptr UncheckedArray[byte]](addr storage.data[0])
      freed = pattern
      onSecretFree = proc(wiped: openArray[byte]) {.nimcall.} =
        for i in 0 ..< freed.len:
          freed[i] = wiped[i]
      check @(p.toOpenArray(0, 7)) == @pattern
      `=destroy`(storage)
      `=wasMoved`(storage)
      check:
        freed == default(array[8, byte])
        storage.len == 0

    test "the check itself finds buffers with content":
      countDirty(pattern)
      check dirty == 1

    template checkWiped(expected, atLeast: int, body: untyped) =
      let res = live(proc(): int {.nimcall.} = body)
      check:
        res.value == expected
        res.made >= atLeast
        res.left == 0
        dirty == 0

    test "language constructs":
      checkWiped(0xa5, 2, viaValueOr(true))
      checkWiped(-1, 1, viaValueOr(false))
      checkWiped(0xa5, 2, viaGet())
      checkWiped(0xa5, 2, viaDiscard())
      checkWiped(0xa5, 60, viaSeq())
      checkWiped(0xa5, 4, viaRef())
      checkWiped(0xa5, 2, viaClosure())
      checkWiped(0xa5, 5, viaAssignment())

    test "seq in an object in a seq":
      checkWiped(0xa5, 40, viaNested())

    test "removal from a seq and exceptions":
      when defined(gcDestructors):
        checkWiped(0xa5, 42, viaRemoval())
        checkWiped(0xa5, 4, viaException())
      else:
        skip() # See the documentation of `hdkeys/secrets`

    test "moving makes no new buffer":
      let made = secretsMade
      var
        a = secret()
        b = move(a)
      let c = move(b)
      check:
        a.len == 0
        b.len == 0
        c.content == @pattern
        secretsMade == made + 1

    test "phrases":
      template checkWiped(body: untyped) =
        checkWiped(1, 1, body)

      const phrase = "legal winner thank year wave sausage worth useful legal " &
        "winner thank yellow"
      checkWiped(int(Mnemonic.parse(phrase).isOk))
      checkWiped(int(Mnemonic.parse(phrase & " x").isErr))
      checkWiped(int(Mnemonic.parse(phrase & " year").isErr))
      checkWiped(int(Mnemonic.parse("thank " & phrase[6 .. ^1]).isErr))
      checkWiped(int(Mnemonic.generate(randomSource(1)).isOk))
      checkWiped(int(Mnemonic.generate(failingSource).isErr))
      checkWiped(int(Mnemonic.parse(phrase).get().toSeed().isOk))
      checkWiped(int(Mnemonic.parse(phrase).get().toSeed("\xff").isErr))
      checkWiped(int(toSeedUnchecked("abc").isOk))
      checkWiped(int(encodeBase58Check(SecretBytes.init(pattern)).len == 17))
      checkWiped(int(SecretBytes.decodeBase58Check("3QJmnh").isOk))
      checkWiped(int(SecretBytes.decodeBase58Check("3QJmni").isErr))
      checkWiped(int(SecretBytes.decodeBase58("3QJmn0").isErr))
else:
  suite "Every buffer is wiped":
    test "needs -d:hdkeysTestHooks":
      skip()

const
  compiler = getCurrentCompilerExe()
  disassembler = when defined(macosx): "otool -tvV" else: "objdump -d"
  privateDir = currentSourcePath.parentDir.parentDir / "hdkeys" / "private"

  # Nobody reads the buffers after they are cleared. `hdkeys_plain` shows that
  # the compiler then removes a normal `zeroMem`.
  wipeProgram = """
import wipe

var start {.volatile.} = 7

proc fill(p: ptr UncheckedArray[byte], n: int) {.noinline.} =
  for i in 0 ..< n:
    p[i] = byte((i * start) and 0xff)

proc plain(): int {.exportc: "hdkeys_plain", noinline.} =
  var a {.noinit.}: array[3000, byte]
  fill(cast[ptr UncheckedArray[byte]](addr a), a.len)
  result = int(a[5])
  zeroMem(addr a, a.len)

proc wiped(): int {.exportc: "hdkeys_wiped", noinline.} =
  var a {.noinit.}: array[3000, byte]
  fill(cast[ptr UncheckedArray[byte]](addr a), a.len)
  result = int(a[5])
  burn(a)

quit(plain() + wiped() - 70)
"""

proc run(command: string): tuple[output: string, exitCode: int] =
  try:
    execCmdEx(command)
  except CatchableError as e:
    (e.msg, -1)

func function(disassembly, name: string): string =
  ## The code of one function in the output of `disassembler`
  var inside = false
  for line in disassembly.splitLines:
    if line.endsWith(":") and '\t' notin line:
      inside = line == "_" & name & ":" or line.endsWith(" <" & name & ">:")
    elif inside:
      result.add(line & "\n")

suite "Optimizer":
  test "wiping survives a release build with link-time optimization":
    if defined(windows) or findExe(disassembler.split(' ')[0]).len == 0:
      skip() # Windows uses nimcrypto's `burnMem`
    else:
      try:
        let dir = createTempDir("hdkeys_", "")
        defer: removeDir(dir)
        writeFile(dir / "probe.nim", wipeProgram)
        let build = run(quoteShellCommand([
          compiler, "c", "-d:release", "--mm:orc", "--skipParentCfg",
          "--skipUserCfg", "--verbosity:0", "--passC:-flto", "--passL:-flto",
          "--path:" & privateDir, "--nimcache:" & dir / "cache",
          "-o:" & dir / "probe.exe", dir / "probe.nim"]))
        checkpoint(build.output)
        check:
          build.exitCode == 0
          run(quoteShell(dir / "probe.exe")).exitCode == 0
        let
          code = run(disassembler & " " & quoteShell(dir / "probe.exe")).output
          plain = code.function("hdkeys_plain")
          wiped = code.function("hdkeys_wiped")
        func clears(code: string): bool =
          "memset" in code or "bzero" in code or "rep stos" in code
        checkpoint(plain & "\n" & wiped)
        check:
          plain.len > 0
          not plain.clears
          wiped.clears
      except CatchableError as e:
        checkpoint(e.msg)
        fail()
