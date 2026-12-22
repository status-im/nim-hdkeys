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
  nimcrypto/sha2,
  ./helpers, ./fuzzing/targets_hd, ../hdkeys/[bip39, eth2]

suite "Ethereum validator keys":
  test "EIP-2333":
    let vectors = vectorJson("hd_eip2333.json")
    check vectors["cases"].len == 4
    for v in vectors["cases"]:
      let
        master = Eth2PrivateKey.fromSeed(bytes(v["seed"].getStr))[]
        child = master.derive(uint32(v["index"].getBiggestInt))
      check:
        hex(master.data) == v["master"].getStr
        hex(child.data) == v["child"].getStr

  test "keys of eth2.0-deposit-cli":
    let vectors = vectorJson("hd_eip2334.json")
    check vectors["mnemonics"].len == 2
    for v in vectors["mnemonics"]:
      let
        seed = Mnemonic.parse(v["mnemonic"].getStr)[].toSeed(v["passphrase"].getStr)[]
        master = Eth2PrivateKey.fromSeed(seed.data)[]
      check:
        hex(seed.data) == v["seed"].getStr
        "master" notin v or hex(master.data) == v["master"].getStr
        v["signing"].len == 3
        v["withdrawal"].len == 3
      for i in 0 ..< 3:
        let withdrawal = master.withdrawalKey(uint32(i))[]
        check:
          hex(master.signingKey(uint32(i))[].data) == v["signing"][i].getStr
          hex(withdrawal.data) == v["withdrawal"][i].getStr
          hex(withdrawal.derive(0).data) == v["signing"][i].getStr

  test "keys of eth2-val-tools":
    let vectors = vectorJson("hd_eip2334.json")
    check vectors["accounts"].len == 2
    for v in vectors["accounts"]:
      let
        phrase =
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon " &
          "abandon abandon about"
        seed = Mnemonic.parse(phrase)[].toSeed()[]
        master = Eth2PrivateKey.fromSeed(seed.data)[]
        account = uint32(v["account"].getInt)
        withdrawal = master.withdrawalKey(account)[].toPublic
      # The type of the credentials and the hash of the public key without its
      # first byte
      var credentials = sha256.digest(withdrawal).data
      credentials[0] = 0
      check:
        hex(seed.data) == v["seed"].getStr
        hex(master.signingKey(account)[].toPublic) == v["signingPublic"].getStr
        hex(credentials) == v["withdrawalCredentials"].getStr

    check vectors["paths"].len == 3
    for v in vectors["paths"]:
      let account = uint32(v["account"].getBiggestInt)
      check:
        $signingPath(account) == v["signing"].getStr
        $withdrawalPath(account) == v["withdrawal"].getStr
        Eth2Path.parse(v["signing"].getStr)[] == signingPath(account)
        Eth2Path.parse(v["withdrawal"].getStr)[] == withdrawalPath(account)

  test "key of ethdo":
    let vectors = vectorJson("hd_eip2334.json")
    check vectors["keys"].len == 1
    for v in vectors["keys"]:
      let
        seed = Mnemonic.parse(v["mnemonic"].getStr)[].toSeed()[]
        key = Eth2PrivateKey.fromSeed(seed.data)[].derive(
          Eth2Path.parse(v["path"].getStr)[])[]
      check:
        hex(key.data) == v["private"].getStr
        hex(key.toPublic) == v["public"].getStr

  test "seed length":
    for size in [0, 16, 31]:
      check Eth2PrivateKey.fromSeed(newSeq[byte](size)).error == Eth2Error.SeedLength
    for size in [32, 33, 64, 65, 1000]:
      check Eth2PrivateKey.fromSeed(newSeq[byte](size)).isOk

  test "valid paths":
    for (text, canonical) in [
      # From the tests of nimbus-eth2
      ("m/12381/3600/0/0", "m/12381/3600/0/0"),
      ("m/12381/3600/0/0/0", "m/12381/3600/0/0/0"),
      ("m/12381/60/4294967295/0", "m/12381/60/4294967295/0"),
      ("m/012381/0/00/4294967295/1/2/3", "m/12381/0/0/4294967295/1/2/3"),
    ]:
      check $Eth2Path.parse(text)[] == canonical

  test "longest path":
    let longest = "m/12381" & "/0".repeat(254)
    check:
      $Eth2Path.parse(longest)[] == longest
      Eth2Path.parse(longest & "/0").error == Eth2Error.PathTooLong

  test "invalid paths":
    for (text, error) in [
      # From the tests of nimbus-eth2
      ("m/12381/3600/0/0abc", Eth2Error.PathSyntax),
      ("m/12381/3600/12abc/0", Eth2Error.PathSyntax),
      ("m/12381/3600/+0/0", Eth2Error.PathSyntax),
      ("m/12381/3600/1_0/0", Eth2Error.PathSyntax),
      ("m/12381/3600/-0/0", Eth2Error.PathSyntax),
      ("m/12381/3600//0", Eth2Error.PathSyntax),
      ("m/12381/60/4294967296/0", Eth2Error.PathNumber),
      ("m/12381/60/18446744073709551616/0", Eth2Error.PathNumber),
      # From the tests of eth2-val-tools
      ("", Eth2Error.PathSyntax),
      ("12381/3600/0/0/0", Eth2Error.PathSyntax),
      ("m/12381/x/0", Eth2Error.PathSyntax),
      # The EIP has no hardened levels
      ("m/12381'/3600'/0'/0'", Eth2Error.PathSyntax),
      ("m/12381/3600/0/0h", Eth2Error.PathSyntax),
      ("m", Eth2Error.PathSyntax),
      ("m/", Eth2Error.PathSyntax),
      ("M/12381/3600/0/0", Eth2Error.PathSyntax),
      ("/12381/3600/0/0", Eth2Error.PathSyntax),
      ("m//12381/3600/0/0", Eth2Error.PathSyntax),
      ("m/12381/3600/0/0/", Eth2Error.PathSyntax),
      ("m/12381/3600/0/ 0", Eth2Error.PathSyntax),
      ("m/m/12381/3600/0/0", Eth2Error.PathSyntax),
      ("m/12381/3600/0/99999999999999999999999999999999999999", Eth2Error.PathNumber),
      # The first level is always 12381, and at least four levels are required
      ("m/44/60/0/0", Eth2Error.PathPurpose),
      ("m/3600/12381/0/0", Eth2Error.PathPurpose),
      ("m/12381", Eth2Error.PathTooShort),
      ("m/12381/3600/0", Eth2Error.PathTooShort),
    ]:
      checkpoint text
      check Eth2Path.parse(text).error == error

  test "paths start at the master key":
    let
      master = Eth2PrivateKey.fromSeed(newSeq[byte](32))[]
      child = master.derive(12381)
      validator = master.withdrawalKey(0)[]
    check:
      child.derive(signingPath(0)).error == Eth2Error.NotMaster
      child.signingKey(0).error == Eth2Error.NotMaster
      child.withdrawalKey(0).error == Eth2Error.NotMaster
      validator.signingKey(0).error == Eth2Error.NotMaster

  test "values that were never assigned":
    let master = Eth2PrivateKey.fromSeed(newSeq[byte](32))[]
    check:
      # Not the master key
      master.derive(Eth2Path.default).error == Eth2Error.PathTooShort
      Eth2PrivateKey.default.signingKey(0).error == Eth2Error.NotMaster
    expect AssertionDefect:
      discard Eth2PrivateKey.default.toPublic
    expect AssertionDefect:
      discard Eth2PrivateKey.default.derive(0)

  test "private keys are not shown":
    let master = Eth2PrivateKey.fromSeed(newSeq[byte](32))
    check:
      $master == "ok(Eth2PrivateKey)"
      $(master[]) == "Eth2PrivateKey"

  test "fuzzing":
    checkTarget(fuzzEth2, rounds = 200, maxLen = 100, minAccepted = 40)
