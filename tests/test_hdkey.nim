# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/json, nimcrypto/[hmac, sha2],
  ./helpers, ./fuzzing/targets_hd, ../hdkeys/bip32, ../hdkeys/curves/secp

# Curves that are not part of the library. All of this works without a change to
# `hdkeys/hdkey`.

type
  Number = array[32, byte] ## The most significant byte comes first

  P256 = object
    ## Only private keys. The public keys come from the test vectors.

  # Groups of the numbers less than 2^255 - 1 with addition, where the public key
  # is the private key. About half of all hashes are not valid keys.
  RetryToy = object
  ErrorToy = object
  HardenedToy = object
  Toy = RetryToy | ErrorToy | HardenedToy

func number(hex: string): Number =
  let b = bytes(hex)
  for i in 0 ..< 32:
    result[i] = b[i]

const
  p256Order = number("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
  toyOrder = number("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")

  p256PublicKeys = block:
    var res: seq[tuple[private, public: seq[byte]]]
    for node in parseJson(staticRead("vectors/hd_slip10_p256.json"))["nodes"]:
      res.add((bytes(node["private"].getStr), bytes(node["public"].getStr)))
    res

func isKey(key: openArray[byte], order: Number): bool =
  ## Whether the number is from 1 to the order - 1
  if key == default(Number):
    return false
  for i in 0 ..< 32:
    if key[i] != order[i]:
      return key[i] < order[i]
  false

func addKey(
    key: var openArray[byte], il: openArray[byte], order: Number): Opt[void] =
  ## Add modulo `order`. Fails for the cases in which SLIP-10 has no key.
  if il != default(Number) and not isKey(il, order):
    return err()
  var carry = 0
  for i in countdown(31, 0):
    let sum = int(key[i]) + int(il[i]) + carry
    key[i] = byte(sum and 0xff)
    carry = sum shr 8
  if carry == 1 or (key != default(Number) and not isKey(key, order)):
    var borrow = 0
    for i in countdown(31, 0):
      let diff = int(key[i]) - int(order[i]) - borrow
      key[i] = byte(diff and 0xff)
      borrow = ord(diff < 0)
  if not isKey(key, order):
    return err()
  ok()

func hdLabel(C: type P256): string = "Nist256p1 seed"
func hdHardenedOnly(C: type P256): bool = false
func hdRetryInvalid(C: type P256): bool = true
func hdIsValid(C: type P256, key: openArray[byte]): bool =
  key.len == 32 and isKey(key, p256Order)
func hdChildPrivate(
    C: type P256, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  addKey(key, il, p256Order)
func hdPublicKey(C: type P256, key: openArray[byte]): array[33, byte] =
  for (private, public) in p256PublicKeys:
    if private == key:
      for i in 0 ..< 33:
        result[i] = public[i]
      return
  raiseAssert "no public key known"

func hdLabel(C: type Toy): string = "toy seed"
func hdHardenedOnly(C: type Toy): bool = C is HardenedToy
func hdRetryInvalid(C: type Toy): bool = C isnot ErrorToy
func hdIsValid(C: type Toy, key: openArray[byte]): bool =
  isKey(key, toyOrder) # The library checks the length
func hdChildPrivate(
    C: type Toy, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  addKey(key, il, toyOrder)
func hdPublicKey(C: type Toy, key: openArray[byte]): array[33, byte] =
  for i in 0 ..< 32:
    result[1 + i] = key[i]
func hdIsValidPublic(C: type Toy, key: openArray[byte]): bool =
  key[0] == 0 and isKey(key.toOpenArray(1, 32), toyOrder)
func hdChildPublic(
    C: type Toy, key: var openArray[byte], il: openArray[byte]): Opt[void] =
  addKey(key.toOpenArray(1, 32), il, toyOrder)

func slip10Master(seed: openArray[byte]): tuple[digest: seq[byte], tries: int] =
  ## Straight from the text of SLIP-10
  result.digest = @(sha512.hmac("toy seed", seed).data)
  result.tries = 1
  while not isKey(result.digest[0 .. 31], toyOrder):
    result.digest = @(sha512.hmac("toy seed", result.digest).data)
    inc result.tries

func slip10Child(
    key, chain: openArray[byte], index: uint32
): tuple[key, chain: seq[byte], tries: int] =
  ## Straight from the text of SLIP-10
  let number = @[
    byte(index shr 24), byte((index shr 16) and 255), byte((index shr 8) and 255),
    byte(index and 255)]
  var digest =
    # Private and public keys are the same here, but only because the first byte
    # of the public key is zero
    sha512.hmac(chain, @[0'u8] & @key & number).data
  result.tries = 1
  while true:
    result.key = @key
    if addKey(result.key, digest.toOpenArray(0, 31), toyOrder).isOk:
      result.chain = digest[32 .. 63]
      return
    digest = sha512.hmac(chain, @[1'u8] & digest[32 .. 63] & number).data
    inc result.tries

suite "Keys of other curves":
  test "P-256, with the retry vectors of SLIP-10":
    let vectors = vectorJson("hd_slip10_p256.json")
    check vectors["nodes"].len == 4
    for node in vectors["nodes"]:
      let key = ExtPrivateKey[P256].fromSeed(bytes(node["seed"].getStr))[].derive(
        HdPath.parse(node["path"].getStr)[])[]
      check:
        hex(key.data) == node["private"].getStr
        hex(key.chainCode) == node["chainCode"].getStr
        hex(key.parentFingerprint) == node["fingerprint"].getStr
        hex(key.toPublic.toRaw) == node["public"].getStr

  test "invalid keys are replaced as in SLIP-10":
    var
      rng = TestRng.init(1)
      retries = 0
    for _ in 0 ..< 50:
      let
        seed = rng.bytes(16 + rng.below(49))
        master = ExtPrivateKey[RetryToy].fromSeed(seed)[]
        expected = slip10Master(seed)
      check:
        hex(master.data) == hex(expected.digest[0 .. 31])
        hex(master.chainCode) == hex(expected.digest[32 .. 63])
      retries += expected.tries - 1
    check retries > 20

    retries = 0
    let master = ExtPrivateKey[RetryToy].fromSeed(newSeq[byte](16))[]
    for _ in 0 ..< 100:
      let
        index = uint32(rng.next() and 0xffffffff'u64)
        child = master.derive(index)[]
        expected = slip10Child(master.data, master.chainCode, index)
      check:
        hex(child.data) == hex(expected.key)
        hex(child.chainCode) == hex(expected.chain)
        child.childNumber == index
        child.parentFingerprint == master.toPublic.fingerprint
      if index.isHardened:
        check master.toPublic.derive(index).error == HdError.HardenedFromPublic
      else:
        check master.toPublic.derive(index)[] == child.toPublic
        retries += expected.tries - 1
    check retries > 20

  test "invalid keys are errors as in BIP-32":
    var
      rng = TestRng.init(1)
      failed = 0
      master: ExtPrivateKey[ErrorToy]
    for _ in 0 ..< 50:
      let
        seed = rng.bytes(16)
        expected = slip10Master(seed)
        key = ExtPrivateKey[ErrorToy].fromSeed(seed)
      if expected.tries > 1:
        inc failed
        check key.error == HdError.InvalidKey
      else:
        check hex(key[].data) == hex(expected.digest[0 .. 31])
        master = key[]
    check failed in 10 .. 40

    failed = 0
    for index in 0'u32 ..< 50:
      let
        expected = slip10Child(master.data, master.chainCode, index)
        private = master.derive(index)
        public = master.toPublic.derive(index)
      if expected.tries > 1:
        inc failed
        check:
          private.error == HdError.InvalidChild
          public.error == HdError.InvalidChild
          master.derive(HdPath.init([index])[]).error == HdError.InvalidChild
          master.toPublic.derive(HdPath.init([index])[]).error == HdError.InvalidChild
      else:
        check:
          hex(private[].data) == hex(expected.key)
          public[] == private[].toPublic
    check failed in 10 .. 40

  test "a curve with hardened derivation only":
    let
      master = ExtPrivateKey[HardenedToy].fromSeed(newSeq[byte](16))[]
      public = master.toPublic
      retryPublic = ExtPrivateKey[RetryToy].fromSeed(newSeq[byte](16))[].toPublic
      path = HdPath.init([0'u32])[]
    check:
      master.derive(0).error == HdError.HardenedOnly
      master.derive(high(int32).uint32).error == HdError.HardenedOnly
      master.derive(path).error == HdError.HardenedOnly
      master.derive(HdPath.parse("m/0'/1")[]).error == HdError.HardenedOnly
      hex(master.derive(hardened(0))[].data) ==
        hex(slip10Child(master.data, master.chainCode, hardened(0)).key)

      # The curves only differ in `hdHardenedOnly`, so it is the reason for this
      compiles(retryPublic.derive(0'u32))
      compiles(retryPublic.derive(path))
      not compiles(public.derive(0'u32))
      not compiles(public.derive(path))

  test "invalid parts":
    let
      chain = newSeq[byte](32)
      key = @[1'u8] & newSeq[byte](31)
    check:
      ExtPrivateKey[RetryToy].init(key, chain).isOk
      ExtPrivateKey[RetryToy].init(key & @[0'u8], chain).error == HdError.InvalidKey
      ExtPrivateKey[RetryToy].init(@toyOrder, chain).error == HdError.InvalidKey
      ExtPublicKey[RetryToy].init(@[0'u8] & key, chain).isOk
      ExtPublicKey[RetryToy].init(@[0'u8] & key & @[0'u8], chain).error ==
        HdError.InvalidKey
      ExtPublicKey[RetryToy].init(@[0'u8] & @toyOrder, chain).error ==
        HdError.InvalidKey

suite "secp256k1":
  const
    # Public keys for the private keys 2, 3, and n - 2, from Python's
    # `cryptography` package (OpenSSL)
    public2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    public3 = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    publicMinus2 = "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    y2 = "1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"
    yMinus2 = "e51e970159c23cc65c3a7be6b99315110809cd9acd992f1edc9bce55af301705"
    zeros = "00000000000000000000000000000000000000000000000000000000000000"
    order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd03641"

  test "uncompressed public keys":
    check:
      hex(uncompressedPublicKey(bytes(public2))) == "04" & public2[2 .. ^1] & y2
      hex(uncompressedPublicKey(bytes(publicMinus2))) ==
        "04" & public2[2 .. ^1] & yMinus2
      # They are not valid in extended keys
      not hdIsValidPublic(Secp256k1, bytes("04" & public2[2 .. ^1] & y2))

  test "tweak of an x-only key":
    var res: array[33, byte]
    # The sign of y does not matter
    for key in [public2, publicMinus2]:
      check:
        tweakXOnly(bytes(key), bytes(zeros & "00"), res).isOk
        hex(res) == public2
        tweakXOnly(bytes(key), bytes(zeros & "01"), res).isOk
        hex(res) == public3
        tweakXOnly(bytes(key), bytes(order & "3d"), res).isOk # n - 4
        hex(res) == publicMinus2
        tweakXOnly(bytes(key), bytes(order & "3f"), res).isErr # n - 2
        tweakXOnly(bytes(key), bytes(order & "41"), res).isErr # n
    # No point has this x coordinate. From test vector 5 of BIP-32.
    check tweakXOnly(bytes("02" & zeros & "07"), bytes(zeros & "01"), res).isErr

  test "private keys":
    var key = bytes(zeros & "02")
    negatePrivate(key)
    check hex(key) == order & "3f"
    negatePrivate(key)
    check:
      hex(key) == zeros & "02"
      tweakMulPrivate(key, bytes(zeros & "03")).isOk
      hex(key) == zeros & "06"
      tweakMulPrivate(key, bytes(order & "40")).isOk # n - 1
      hex(key) == order & "3b"
      tweakMulPrivate(key, bytes(zeros & "00")).isErr
    key = bytes(zeros & "02")
    check tweakMulPrivate(key, bytes(order & "41")).isErr

suite "Fuzz targets":
  test "keys":
    checkTarget(fuzzHdKey, maxLen = 100, minAccepted = 200)

  test "extended keys":
    checkTarget(fuzzExtendedKey, maxLen = 120, minAccepted = 40)
