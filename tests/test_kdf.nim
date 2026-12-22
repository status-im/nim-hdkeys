# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  ./helpers, ../hdkeys/private/[hashes, kdf]

proc hmacOf[H](key, data: openArray[byte]): seq[byte] =
  var
    m: kdf.Hmac[H]
  result = newSeq[byte](int(H.sizeDigest))
  m.init(key)
  m.update(data)
  m.finish(result)

func isZero[T](v: T): bool =
  for b in cast[ptr array[sizeof(T), byte]](unsafeAddr v)[]:
    if b != 0:
      return false
  true

suite "HMAC":
  test "Wycheproof, SHA-512":
    let cases = vectorJson("core_wycheproof.json")["hmacSha512"]
    var valid = 0
    for c in cases:
      let
        tag = bytes(c[2].getStr)
        res = hmacOf[sha512](bytes(c[0].getStr), bytes(c[1].getStr))
      check (res[0 ..< tag.len] == tag) == c[3].getBool
      if c[3].getBool:
        inc valid
    check:
      cases.len == 174
      valid == 66

  test "RFC 4231, with keys longer than a block":
    let cases = vectorJson("core_hmac_rfc4231.json")["cases"]
    for c in cases:
      let (key, data) = (bytes(c[0].getStr), bytes(c[1].getStr))
      check:
        hmacOf[sha256](key, data) == bytes(c[2].getStr)
        hmacOf[sha512](key, data) == bytes(c[3].getStr)
    check cases.len == 6

  test "the digest must have the size of the hash":
    var
      m: kdf.Hmac[sha512]
      short: array[63, byte]
      long: array[65, byte]
    m.init([1'u8])
    expect AssertionDefect:
      m.finish(short)
    expect AssertionDefect:
      m.finish(long)

  test "states are wiped":
    var
      m: kdf.Hmac[sha512]
      digest: array[64, byte]
    m.init([1'u8])
    check:
      not m.isZero
    m.finish(digest)
    check:
      m.isZero

suite "PBKDF2":
  proc run(
      H: type, name: string, count: int) {.raises: [CatchableError].} =
    let cases = vectorJson("core_wycheproof.json")[name]
    check cases.len == count
    for c in cases:
      var output = newSeq[byte](c[3].getStr.len div 2)
      H.pbkdf2(bytes(c[0].getStr), bytes(c[1].getStr), c[2].getInt, output)
      check output == bytes(c[3].getStr)

  test "Wycheproof, SHA-512":
    run(sha512, "pbkdf2Sha512", 58)

  test "Wycheproof, SHA-256":
    run(sha256, "pbkdf2Sha256", 60)

suite "Hashes":
  test "known values":
    let empty = newSeq[byte]()
    check:
      # FIPS 180-4
      hex(sha256.digest(empty).data) ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      # Bitcoin wiki, "Protocol documentation"
      hex(doubleSha256("hello".toOpenArrayByte(0, 4), secret = false)) ==
        "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"
      # BIP-173, public key and witness program of its examples
      hex(hash160(bytes(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))) ==
        "751e76e8199196d454941c45d1b3a323f1433bd6"
