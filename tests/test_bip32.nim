# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

# `hdkeys/bip32` must stay the only module of the library that is imported here.
# The generic code finds the functions of the curve in this scope, so this shows
# that users need no other import. For the same reason `all_tests` has to import
# this file before other files that use these keys. `childFromDigest` is private.
import ./helpers, ../hdkeys/bip32
from ../hdkeys/hdkey {.all.} import childFromDigest

# Names that users are likely to have, and which must not hide anything
var
  publicKey {.used.} = 1
  privateKey {.used.} = 1
  isValid {.used.} = false
  isValidPublic {.used.} = false
  label {.used.} = ""
  hardenedOnly {.used.} = true
  retryInvalid {.used.} = true
  childPrivate {.used.} = 1
  childPublic {.used.} = 1
  fingerprint {.used.} = 1
  serialized {.used.} = 1
  secret {.used.} = 1
  chain {.used.} = 1
  parent {.used.} = 1
  number {.used.} = 1
  level {.used.} = 1
  digest {.used.} = 1
  mac {.used.} = 1
  hash160 {.used.} = 1

const
  # Public keys for the private keys 2, 3, 4 and n - 2, from Python's
  # `cryptography` package (OpenSSL)
  public2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
  public3 = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
  public4 = "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
  publicMinus2 = "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

  zeros = "00000000000000000000000000000000"
  # Start of the group order n and of the numbers close to it
  order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd03641"
  chainCode = bytes(zeros & zeros)

func small(n: byte): string =
  zeros & "000000000000000000000000000000" & hex([n])

func private(key: string): Bip32PrivateKey =
  Bip32PrivateKey.init(bytes(key), chainCode).get()

func public(key: string): Bip32PublicKey =
  Bip32PublicKey.init(bytes(key), chainCode).get()

suite "BIP-32":
  test "test vectors 1 to 4":
    let vectors = vectorJson("hd_bip32.json")
    check vectors["nodes"].len == 17
    var publicSteps = 0
    for node in vectors["nodes"]:
      let
        master = Bip32PrivateKey.fromSeed(bytes(node["seed"].getStr))[]
        path = HdPath.parse(node["path"].getStr)[]
        key = master.derive(path)[]
        xprv = node["xprv"].getStr
        xpub = node["xpub"].getStr
      check:
        key.depth == path.len
        key.encode(xprvVersion) == xprv
        key.toPublic.encode(xpubVersion) == xpub
        Bip32PrivateKey.parse(xprv, xprvVersion)[] == key
        Bip32PublicKey.parse(xpub, xpubVersion)[] == key.toPublic
      if path.len > 0:
        # One step at a time, and without the private key where possible
        var indices: seq[uint32]
        for i in 0 ..< path.len - 1:
          indices.add(path[i])
        let
          index = path[path.len - 1]
          above = master.derive(HdPath.init(indices, absolute = true)[])[]
          parsed = Bip32PrivateKey.parse(above.encode(xprvVersion), xprvVersion)[]
        check:
          key.childNumber == index
          key.parentFingerprint == above.toPublic.fingerprint
          parsed.derive(index)[] == key
        if not index.isHardened:
          inc publicSteps
          check above.toPublic.derive(index)[].encode(xpubVersion) == xpub
    check publicSteps == 6

  test "version bytes":
    # From the section about the serialization format
    check:
      hex(xpubVersion) == "0488b21e"
      hex(xprvVersion) == "0488ade4"
      hex(tpubVersion) == "043587cf"
      hex(tprvVersion) == "04358394"

    # Every byte counts
    let
      key = private(small(3))
      text = key.encode(xprvVersion)
      publicText = key.toPublic.encode(xpubVersion)
    for i in 0 .. 3:
      var
        version = xprvVersion
        publicVersion = xpubVersion
      version[i] = version[i] xor 1
      publicVersion[i] = publicVersion[i] xor 1
      check:
        Bip32PrivateKey.parse(text, version).error == HdError.ExtendedKeyVersion
        Bip32PublicKey.parse(publicText, publicVersion).error ==
          HdError.ExtendedKeyVersion

  test "test vector 5":
    let vectors = vectorJson("hd_bip32.json")
    check vectors["invalid"].len == 16
    for v in vectors["invalid"]:
      let
        key = v["key"].getStr
        # Errors with the matching version, and with the one of the other kind
        (matching, other) =
          case v["reason"].getStr
          of "zero depth with non-zero parent fingerprint", "zero depth with non-zero index":
            (HdError.ExtendedKeyParent, HdError.ExtendedKeyVersion)
          of "unknown extended key version":
            (HdError.ExtendedKeyVersion, HdError.ExtendedKeyVersion)
          of "invalid checksum":
            (HdError.ExtendedKeyChecksum, HdError.ExtendedKeyChecksum)
          else:
            (HdError.InvalidKey, HdError.ExtendedKeyVersion)
        isPublic = key[0 .. 3] == "xpub"
        asPrivate = Bip32PrivateKey.parse(key, xprvVersion).error
        asPublic = Bip32PublicKey.parse(key, xpubVersion).error
      checkpoint key
      check:
        asPrivate == (if isPublic: other else: matching)
        asPublic == (if isPublic: matching else: other)

  test "left half of the HMAC at the limits, private":
    for (parent, il, child) in [
      (small(3), small(0), small(3)),
      (small(3), small(1), small(4)),
      (small(3), order & "40", small(2)), # n - 1
      (order & "40", order & "40", order & "3f"),
    ]:
      let key = private(parent).childFromDigest(
        7, [1'u8, 2, 3, 4], bytes(il) & bytes(zeros & small(9)[32 .. ^1]))
      check:
        hex(key[].data) == child
        hex(key[].chainCode) == small(9)
        key[].depth == 1
        key[].childNumber == 7
        key[].parentFingerprint == [1'u8, 2, 3, 4]
    for il in [
      order & "41", # n
      order & "42",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      order & "3e", # n - 3, so the child is zero
    ]:
      check private(small(3)).childFromDigest(
        7, default(array[4, byte]), bytes(il & small(9))).error == HdError.InvalidChild

  test "left half of the HMAC at the limits, public":
    for (parent, il, child) in [
      (public3, small(0), public3),
      (public3, small(1), public4),
      (public3, order & "40", public2),
      (public2, order & "3d", publicMinus2), # 2 + (n - 4)
    ]:
      let key = public(parent).childFromDigest(7, bytes(il & small(9)))
      check:
        hex(key[].toRaw) == child
        hex(key[].chainCode) == small(9)
        key[].depth == 1
        key[].childNumber == 7
        key[].parentFingerprint == public(parent).fingerprint
    for il in [
      order & "41", # n
      order & "42",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      order & "3e", # n - 3, so the child is the point at infinity
    ]:
      check public(public3).childFromDigest(
        7, bytes(il & small(9))).error == HdError.InvalidChild

  test "seed length":
    for (size, ok) in [(0, false), (15, false), (16, true), (64, true), (65, false)]:
      let key = Bip32PrivateKey.fromSeed(newSeq[byte](size))
      check key.isOk == ok
      if not ok:
        check key.error == HdError.SeedLength

  test "depth limit":
    let
      master = private(small(3))
      last = master.derive(HdPath.init(newSeq[uint32](255), absolute = true)[])[]
      public = last.toPublic
      none = HdPath.init([])[]
      one = HdPath.init([0'u32])[]
    check:
      last.depth == 255
      public.depth == 255
      # The deepest key can still be stored
      Bip32PrivateKey.parse(last.encode(xprvVersion), xprvVersion)[] == last
      Bip32PublicKey.parse(public.encode(xpubVersion), xpubVersion)[] == public
      last.derive(none)[] == last
      public.derive(none)[] == public
      last.derive(0).error == HdError.DepthLimit
      last.derive(hardened(0)).error == HdError.DepthLimit
      last.derive(one).error == HdError.DepthLimit
      public.derive(0).error == HdError.DepthLimit
      public.derive(one).error == HdError.DepthLimit
      master.derive(1)[].derive(
        HdPath.init(newSeq[uint32](255))[]).error == HdError.DepthLimit
      # The length is checked before any step
      master.derive(1)[].toPublic.derive(
        HdPath.init(hardened(0) & newSeq[uint32](254))[]).error == HdError.DepthLimit

  test "paths":
    let
      master = private(small(3))
      child = master.derive(5)[]
    check:
      master.derive(HdPath.parse("m/5/6'/7")[])[] ==
        child.derive(hardened(6))[].derive(7)[]
      child.derive(HdPath.parse("6/7")[])[] == child.derive(6)[].derive(7)[]
      child.toPublic.derive(HdPath.parse("6/7")[])[] ==
        child.derive(HdPath.parse("6/7")[])[].toPublic
      master.toPublic.derive(HdPath.parse("m")[])[] == master.toPublic
      child.derive(HdPath.parse("m/6")[]).error == HdError.PathNotFromMaster
      child.derive(HdPath.parse("m")[]).error == HdError.PathNotFromMaster
      child.toPublic.derive(HdPath.parse("m/6")[]).error == HdError.PathNotFromMaster
      child.toPublic.derive(HdPath.parse("m")[]).error == HdError.PathNotFromMaster

  test "public keys have no hardened children":
    let key = private(small(3)).toPublic
    check:
      key.derive(hardened(0)).error == HdError.HardenedFromPublic
      key.derive(high(uint32)).error == HdError.HardenedFromPublic
      key.derive(high(int32).uint32).isOk
      key.derive(HdPath.parse("m/1/2'")[]).error == HdError.HardenedFromPublic

  test "text that is not an extended key":
    let
      vectors = vectorJson("hd_bip32.json")
      xprv = vectors["nodes"][0]["xprv"].getStr
      xpub = vectors["nodes"][0]["xpub"].getStr
    for text in [
      "", "xprv", xprv[0 .. ^2], xprv & "1", "1" & xprv, xprv[0 .. ^2] & "0", " " & xprv[1 .. ^1]
    ]:
      check:
        Bip32PrivateKey.parse(text, xprvVersion).error == HdError.ExtendedKeyEncoding
        Bip32PublicKey.parse(text, xpubVersion).error == HdError.ExtendedKeyEncoding
    for (version, text) in [
      # 77 and 79 bytes with a valid checksum and valid keys, from Python
      ([0xff'u8, 0xff, 0xff, 0xff],
        "DK9MyEESrWrAeEEaNCnoEH6au9iTajxZNy3jpTbsvTbN1dFBCrUnaWLZNaPP1hgdzyUKZ7cN1ywFjyYZ4RhbZ1FJCfFXFEDMknjrR1UDo6oRDwb"),
      ([0'u8, 0, 0, 0],
        "11119LbgLoSHvZ3jLJnjrW5gFZWajMK5MDHQVLJ2wT4Tkgwwr4zyPcFRaYqsPZEBz8KM12T36Xw1Uw99xtA6oHM1UMB55sMZLCtKdE2seS41D13"),
    ]:
      check:
        text.len == 111
        Bip32PrivateKey.parse(text, version).error == HdError.ExtendedKeyEncoding
        Bip32PublicKey.parse(text, version).error == HdError.ExtendedKeyEncoding
    check:
      Bip32PrivateKey.parse(xpub, xprvVersion).error == HdError.ExtendedKeyVersion
      Bip32PublicKey.parse(xprv, xpubVersion).error == HdError.ExtendedKeyVersion
      Bip32PrivateKey.parse(xprv, tprvVersion).error == HdError.ExtendedKeyVersion
      Bip32PublicKey.parse(xpub, tpubVersion).error == HdError.ExtendedKeyVersion
      # The caller gave the version of the other kind
      Bip32PrivateKey.parse(xpub, xpubVersion).error == HdError.InvalidKey
      Bip32PublicKey.parse(xprv, xprvVersion).error == HdError.InvalidKey

  test "keys without a parent":
    let key = private(small(3))
    for i in 0 ..< 4:
      var parent: array[4, byte]
      parent[i] = 1
      for (index, fingerprint) in [
        (1'u32 shl (8 * i), default(array[4, byte])), (0'u32, parent)
      ]:
        template with(k: untyped, level: uint8): untyped =
          typeof(k).init(
            when k is Bip32PrivateKey: k.data else: k.toRaw,
            k.chainCode, level, index, fingerprint)[]
        check:
          Bip32PrivateKey.parse(
            key.with(0).encode(xprvVersion), xprvVersion
          ).error == HdError.ExtendedKeyParent
          Bip32PublicKey.parse(
            key.toPublic.with(0).encode(xpubVersion), xpubVersion
          ).error == HdError.ExtendedKeyParent
          Bip32PrivateKey.parse(
            key.with(1).encode(xprvVersion), xprvVersion)[] == key.with(1)
          Bip32PublicKey.parse(
            key.toPublic.with(1).encode(xpubVersion), xpubVersion
          )[] == key.toPublic.with(1)

  test "functions of the curve":
    check:
      # An invalid child is an error, not replaced as in SLIP-10
      not hdRetryInvalid(Secp256k1)
      not hdHardenedOnly(Secp256k1)
      hdIsValid(Secp256k1, bytes(small(1)))
      not hdIsValid(Secp256k1, [])
      not hdIsValid(Secp256k1, bytes(small(1))[1 .. ^1])
      not hdIsValid(Secp256k1, bytes(small(1) & "00"))
      hdIsValidPublic(Secp256k1, bytes(public2))
      not hdIsValidPublic(Secp256k1, [])
      not hdIsValidPublic(Secp256k1, bytes(public2)[0 .. ^2])
      not hdIsValidPublic(Secp256k1, bytes(public2 & "00"))

  test "invalid parts":
    let chain = chainCode
    for key in [
      "", small(0), small(1)[2 .. ^1], small(1) & "00", "00" & small(1), order & "41",
      order & "42"
    ]:
      check Bip32PrivateKey.init(bytes(key), chain).error == HdError.InvalidKey
    for key in [
      "", public3[2 .. ^1], public3 & "00", "00" & public3[2 .. ^1],
      "04" & public3[2 .. ^1], "05" & public3[2 .. ^1],
      # No point has this x coordinate. From test vector 5.
      "02" & small(7),
      # Not less than the field prime
      "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]:
      check Bip32PublicKey.init(bytes(key), chain).error == HdError.InvalidKey
    for size in [0, 31, 33]:
      check:
        Bip32PrivateKey.init(bytes(small(1)), newSeq[byte](size)).error ==
          HdError.InvalidKey
        Bip32PublicKey.init(bytes(public3), newSeq[byte](size)).error ==
          HdError.InvalidKey

  test "values that were never assigned":
    check:
      Bip32PrivateKey.default.derive(0).error == HdError.InvalidKey
      Bip32PublicKey.default.derive(0).error == HdError.InvalidKey
    expect AssertionDefect:
      discard Bip32PublicKey.default.encode(xpubVersion)
    expect Defect:
      discard Bip32PrivateKey.default.encode(xprvVersion)
    expect Defect:
      discard Bip32PrivateKey.default.toPublic

  test "private keys are not shown":
    let key = private(small(3)).derive(1)[]
    check:
      $key == "ExtPrivateKey(depth 1)"
      $Bip32PrivateKey.init(key.data, key.chainCode) == "ok(ExtPrivateKey(depth 0))"
