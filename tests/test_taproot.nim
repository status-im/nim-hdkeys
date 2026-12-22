# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/strutils,
  ./helpers, ./fuzzing/targets_addresses,
  ../hdkeys/[addresses, bip32], ../hdkeys/taproot {.all.},
  ../hdkeys/curves/secp, ../hdkeys/encoding/bech32

suite "Taproot":
  template vectors(name: string): JsonNode =
    vectorJson("addresses_bip341.json"){name}

  func toRoot(item: JsonNode): Opt[array[32, byte]] =
    if item.kind == JNull:
      Opt.none(array[32, byte])
    else:
      var root: array[32, byte]
      let data = bytes(item.getStr)
      doAssert data.len == 32
      for i, b in data:
        root[i] = b
      Opt.some(root)

  test "public output keys of BIP-341":
    let items = vectors("public")
    check items.len == 7
    for item in items:
      let
        internal = bytes(item{0}.getStr)
        output = taprootPublicKey(internal, item{1}.toRoot).get()
        address = item{4}.getStr
      check:
        output.hex == item{2}.getStr
        # Only the x coordinate counts
        taprootPublicKey(@[2'u8] & internal, item{1}.toRoot).get() == output
        taprootPublicKey(@[3'u8] & internal, item{1}.toRoot).get() == output
        scriptPubKey(bitcoin, address).get().hex == item{3}.getStr
        encodeSegwit("bc", 1, output).get() == address

  test "output keys of BIP-86":
    let items = vectorJson("addresses_derivation.json"){"bip86Leaves"}
    check items.len == 3
    for item in items:
      check taprootPublicKey(bytes(item{0}.getStr)).get().hex == item{1}.getStr

  test "private output keys of BIP-341":
    let items = vectors("private")
    check items.len == 7
    var odd = 0
    for item in items:
      let
        key = bytes(item{0}.getStr)
        public = hdPublicKey(Secp256k1, key)
        output = taprootPrivateKey(key, item{1}.toRoot).get()
      check:
        public[1 .. 32].hex == item{2}.getStr
        output.data.hex == item{3}.getStr
      odd += ord(public[0] == 3)
    # The key has to be negated in some cases but not in all
    check odd in 1 .. 6

  test "invalid keys":
    const x = # Of the generator, so that only the length or prefix is wrong
      "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    for text in [x, "02" & x, "03" & x]:
      check taprootPublicKey(bytes(text)).isOk
    for text in [
      "", "02", repeat("00", 32), repeat("ff", 32), "02" & repeat("ff", 32),
      "00" & x, "01" & x, "04" & x, "0202" & x, x[2 .. ^1], x & "02",
      # Not on the curve, from the test vectors of BIP-340
      "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34"]:
      check taprootPublicKey(bytes(text)).error == TaprootError.InvalidKey
    for text in [
      "", repeat("00", 32), repeat("11", 31), repeat("11", 33),
      # The order of the group
      "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"]:
      check taprootPrivateKey(bytes(text)).error == TaprootError.InvalidKey

  test "tweaks without an output key":
    const
      one = repeat("00", 31) & "01"
      order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
      minusOne = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
    let generator = hdPublicKey(Secp256k1, bytes(one))
    for tweak in [order, minusOne]:
      check:
        applyTweak(generator, bytes(tweak)).error == TaprootError.InvalidTweak
        applyTweakPrivate(bytes(one), bytes(tweak)).error == TaprootError.InvalidTweak
    check:
      applyTweak(generator, bytes(one)).isOk
      applyTweakPrivate(bytes(one), bytes(one)).get().data.hex ==
        repeat("00", 31) & "02"

  test "even and odd keys":
    var
      rng = TestRng.init(341)
      counts: array[2, int]
    for _ in 0 ..< 100:
      let key = rng.bytes(32)
      check fuzzTaproot(key)
      inc counts[int(hdPublicKey(Secp256k1, key)[0]) - 2]
    check counts[0] > 20 and counts[1] > 20

  test "fuzzing":
    checkTarget(fuzzTaproot, rounds = 150, minAccepted = 100)
