# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[compilesettings, os, strutils],
  ./fuzzing/targets_monero,
  ./helpers,
  ../hdkeys/hdkey,
  ../hdkeys/curves/ed,
  ../hdkeys/private/ed25519/[group, scalar]

func u256(low: byte): seq[byte] =
  result = newSeq[byte](32)
  result[0] = low

func point(text: openArray[byte]): GeP3 =
  doAssert geFromBytes(result, text)

let base = point(bytes"5866666666666666666666666666666666666666666666666666666666666666")

suite "Ed25519: Monero's crypto tests":
  # monero-project/monero 83d90c7 tests/crypto/tests.txt
  template forCases(command: string, count: int, body: untyped) =
    var found = 0
    for line in vectorText("monero_keys_crypto.txt").splitLines:
      let f {.inject.} = line.split(' ')
      if f[0] == command:
        inc found
        body
    check found == count

  test "check_scalar":
    forCases("check_scalar", 337):
      check scIsReduced(bytes(f[1])) == (f[2] == "true")

  test "check_key":
    forCases("check_key", 372):
      var p: GeP3
      let key = bytes(f[1])
      check geFromBytes(p, key) == (f[2] == "true")
      if f[2] == "true":
        check encoded(p) == key

  test "secret_key_to_public_key":
    forCases("secret_key_to_public_key", 272):
      let secret = bytes(f[1])
      check scIsReduced(secret) == (f[2] == "true")
      if f[2] == "true":
        var p: GeP3
        geScalarMultBase(p, secret)
        check encoded(p) == bytes(f[3])

  test "hash_to_scalar":
    forCases("hash_to_scalar", 256):
      var res: array[32, byte]
      hashToScalar(res, bytes(if f[1] == "x": "" else: f[1]))
      check res == bytes(f[2])

  test "generate_key_derivation":
    # 8 times the secret key times the public key
    forCases("generate_key_derivation", 272):
      var p: GeP3
      check geFromBytes(p, bytes(f[1])) == (f[3] == "true")
      if f[3] == "true":
        var
          r: GeP2
          sum: GeP1P1
        geScalarMult(r, bytes(f[2]), p)
        for _ in 0 ..< 3:
          geP2dbl(sum, r)
          geP1P1toP2(r, sum)
        check encoded(r) == bytes(f[4])

  test "derive_public_key":
    # The base key plus the hash of the derivation and the index
    forCases("derive_public_key", 272):
      var p: GeP3
      check geFromBytes(p, bytes(f[3])) == (f[4] == "true")
      if f[4] == "true":
        var
          m: array[32, byte]
          q: GeP3
          cached: GeCached
          sum: GeP1P1
        hashToScalar(m, bytes(f[1]) & varint(uint64(parseBiggestUInt(f[2]))))
        geScalarMultBase(q, m)
        geP3ToCached(cached, q)
        geAdd(sum, p, cached)
        geP1P1toP3(q, sum)
        check encoded(q) == bytes(f[5])

suite "Ed25519: points":
  test "points outside of the prime-order group":
    # monero-project/monero 83d90c7 tests/unit_tests/crypto.cpp, in the tests
    # torsion_check_hardcoded and mul8_is_identity_vartime
    for (key, valid) in [
      ("b10ba13e303cbe9abf7d5d44f1d417727abcc14903a74e071abd652ce1bf76dd", false),
      ("9b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd088071", false),
      ("785eda585dca4f3d27976106008ccfbca13146c8b21b8c7e4909032639a776e1", true),
      ("9a7b10563aa266032cd075f4e347f348a3841ae4f41572633351a97dd44066b4", true),
      ("0100000000000000000000000000000000000000000000000000000000000000", false),
      ("0000000000000000000000000000000000000000000000000000000000000000", false),
      # The point (0, -1), which has order 2 and the same x as the identity
      ("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", false),
    ]:
      check geIsInSubgroup(point(bytes(key))) == valid
    check geIsInSubgroup(base)

  test "table of multiples of the base point":
    # Scalars with equal digits, so that together they use all entries
    for digit in 1'u8 .. 8:
      var
        a = newSeq[byte](32)
        p: GeP3
      for b in a.mitems:
        b = min(digit, 7) * 0x11
      a[0] += digit div 8 # The recoding turns 7...78 into digits of -8
      geScalarMultBase(p, a)
      check encoded(p) == naiveMult(a, base)

  test "scalars at the limits":
    var scalars = @[
      u256(0), u256(1), u256(7), u256(8), u256(9), u256(15), u256(16), u256(255),
      @CurveOrder]
    for (low, high) in {
      # All digits are 8, 7, -8 or 0 after the recoding
      0x88'u8: 0x78'u8, 0x77'u8: 0x77'u8, 0x78'u8: 0x77'u8, 0xff'u8: 0x7f'u8,
      0x87'u8: 0x77'u8}:
      var a = newSeq[byte](32)
      for b in a.mitems:
        b = low
      a[31] = high
      scalars.add(a)
    for key in [
      "5866666666666666666666666666666666666666666666666666666666666666",
      "0100000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000080",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "b10ba13e303cbe9abf7d5d44f1d417727abcc14903a74e071abd652ce1bf76dd"]:
      let p = point(bytes(key))
      for a in scalars:
        var q: GeP2
        let expected = naiveMult(a, p)
        geScalarMult(q, a, p)
        check encoded(q) == expected
        geScalarMultVartime(q, a, p)
        check encoded(q) == expected
    for a in scalars:
      var q: GeP3
      geScalarMultBase(q, a)
      check encoded(q) == naiveMult(a, base)

  test "reduction around the multiples of the group order":
    var multiple = u256(0)
    for factor in 0 .. 15:
      for diff in -1 .. 1:
        if factor == 0 and diff < 0:
          continue
        # (factor * order + diff) mod order
        var
          a = multiple
          carry = diff
        for b in a.mitems:
          carry += int(b)
          b = byte(carry and 0xff)
          carry = ashr(carry, 8)
        let expected =
          if diff < 0:
            var res = @CurveOrder
            dec res[0]
            res
          else:
            u256(byte(diff))
        check:
          naiveReduce(a) == expected
          scIsReduced(a) == (a == expected)
        scReduce32(a)
        check a == expected
      var carry = 0
      for i in 0 ..< 32:
        carry += int(multiple[i]) + int(CurveOrder[i])
        multiple[i] = byte(carry and 0xff)
        carry = carry shr 8

  test "fuzzing":
    checkTarget(fuzzEd25519, rounds = 40, maxLen = 80, minAccepted = 10)
    checkTarget(fuzzScalar, rounds = 1000, maxLen = 40, minAccepted = 1000)

suite "SLIP-10 for ed25519":
  test "public key without other imports":
    # Needs its own program, because Nim reuses code that was compiled for an
    # earlier module
    const (output, exitCode) = block:
      var args = " --path:" & quoteShell(currentSourcePath.parentDir.parentDir) & " -"
      for path in querySettingSeq(MultipleValueSetting.searchPaths):
        args = " --path:" & quoteShell(path) & args # The last path is used first
      gorgeEx(
        quoteShell(getCurrentCompilerExe()) & " check --skipParentCfg --skipUserCfg" &
          args,
        input = """
import hdkeys/curves/ed
discard Ed25519.hdPublicKey(default(array[32, byte]))
""")
    checkpoint(output)
    check exitCode == 0

  test "test vectors":
    # satoshilabs/slips 465d343 slip-0010.md
    let nodes = vectorJson("monero_keys_slip10.json"){"nodes"}
    check nodes.len == 12
    for node in nodes:
      let
        seed = bytes(node{0}.getStr)
        key = ExtPrivateKey[Ed25519].fromSeed(seed).get()
          .derive(HdPath.parse(node{1}.getStr).get()).get()
        public = key.toPublic
      check:
        key.parentFingerprint == bytes(node{2}.getStr)
        @(key.chainCode) == bytes(node{3}.getStr)
        @(key.data) == bytes(node{4}.getStr)
        public.toRaw == bytes(node{5}.getStr)
        public.chainCode == bytes(node{3}.getStr)

  test "only hardened derivation":
    let key = ExtPrivateKey[Ed25519].fromSeed(newSeq[byte](16)).get()
    for index in [0'u32, 1, 0x7fffffff]:
      check key.derive(index).error == HdError.HardenedOnly
    check:
      key.derive(HdPath.parse("m/0'/1").get()).error == HdError.HardenedOnly
      key.derive(0x80000000'u32).isOk
      not compiles(key.toPublic.derive(0'u32))

  test "seed and key length":
    for size in [0, 15, 65]:
      check ExtPrivateKey[Ed25519].fromSeed(newSeq[byte](size)).error ==
        HdError.SeedLength
    let chainCode = newSeq[byte](32)
    for size in [0, 31, 33]:
      check:
        ExtPrivateKey[Ed25519].init(newSeq[byte](size), chainCode).error ==
          HdError.InvalidKey
        not hdIsValid(Ed25519, newSeq[byte](size))
    # Zero is a valid key on this curve
    check ExtPrivateKey[Ed25519].init(newSeq[byte](32), chainCode).isOk
