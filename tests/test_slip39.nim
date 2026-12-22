# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

from std/algorithm import nextPermutation, reversed
import
  std/[enumutils, sequtils, strutils],
  ./helpers, ./fuzzing/targets_slip39,
  ../hdkeys/[bip32, slip39],
  ../hdkeys/private/[gf256, slip39_words, wordtable]

proc parsed(mnemonics: openArray[string]): seq[Slip39Share] =
  for mnemonic in mnemonics:
    result.add(Slip39Share.parse(mnemonic).expect("valid share"))

proc encrypted(mnemonic: string): EncryptedMasterSecret =
  ## Take an encrypted secret out of a 1-of-1 share. This needs no key stretching.
  parsed([mnemonic]).recover().expect("valid backup")

type Split = object
  name, passphrase, encrypted: string
  secret, random: seq[byte]
  exponent, groupThreshold: int
  identifier: uint16
  groups: seq[tuple[threshold, count: int]]
  shares: seq[seq[string]]

func phrases(shares: openArray[Slip39Share]): seq[string] =
  shares.mapIt(it.phrase)

proc recordedSplits(): seq[Split] =
  for test in vectorJson("slip39_splits.json"):
    result.add(Split(
      name: test{"name"}.getStr(),
      passphrase: test{"passphrase"}.getStr(),
      encrypted: test{"encrypted"}.getStr(),
      secret: bytes(test{"secret"}.getStr()),
      random: bytes(test{"random"}.getStr()),
      exponent: test{"exponent"}.getInt(),
      groupThreshold: test{"groupThreshold"}.getInt(),
      identifier: uint16(test{"identifier"}.getInt()),
      groups: test{"groups"}.getElems().mapIt(
        (it.getElems()[0].getInt(), it.getElems()[1].getInt())),
      shares: test{"shares"}.getElems().mapIt(it.strings)))
  doAssert result.len == 12

suite "SLIP-39":
  test "GF(256)":
    # Examples from FIPS-197, sections 4.2 and 4.2.1
    check:
      gfMul(0x57, 0x83) == 0xc1
      gfMul(0x57, 0x13) == 0xfe
      gfMul(0x57, 0x02) == 0xae
      gfMul(0x57, 0x04) == 0x47
      gfMul(0x57, 0x08) == 0x8e
      gfMul(0x57, 0x10) == 0x07
    # Every product, by a carry-less multiplication and a long division
    var wrong = 0
    for a in 0 .. 255:
      for b in 0 .. 255:
        var product = 0
        for i in 0 .. 7:
          if ((b shr i) and 1) == 1:
            product = product xor (a shl i)
        for i in countdown(14, 8):
          if ((product shr i) and 1) == 1:
            product = product xor (0x11b shl (i - 8))
        if int(gfMul(byte(a), byte(b))) != product:
          inc wrong
    check:
      wrong == 0
      gfInv(0) == 0
      gfInv(0x53) == 0xca
    for a in 1'u8 .. 255'u8:
      check gfMul(a, gfInv(a)) == 1

  test "official vectors":
    # The errors follow from the descriptions of the vectors
    const errors = [
      Slip39Error.Checksum, Slip39Error.Padding, # 2, 3
      Slip39Error.TooFewMembers, # 5
      Slip39Error.DifferentBackups, # 6: identifier
      Slip39Error.DifferentBackups, # 7: iteration exponent
      Slip39Error.DifferentBackups, # 8: group threshold
      Slip39Error.DifferentBackups, # 9: group count
      Slip39Error.GroupThreshold, # 10
      Slip39Error.DuplicateMember, # 11
      Slip39Error.DifferentMemberThresholds, # 12
      Slip39Error.Digest, # 13
      Slip39Error.TooFewGroups, Slip39Error.TooFewGroups, # 14, 15
      Slip39Error.TooFewMembers] # 16
    const expected = @errors & @errors & @[
      Slip39Error.WordCount, Slip39Error.WordCount] # 39, 40
    let vectors = vectorJson("slip39_vectors.json")
    var valid, invalid = 0
    for vector in vectors:
      checkpoint vector[0].getStr()
      let
        mnemonics = vector[1].strings
        secret = recoverSecret(mnemonics, "TREZOR")
      if vector[2].getStr() == "":
        check secret.error == expected[invalid]
        inc invalid
      else:
        check:
          hex(secret.get().data) == vector[2].getStr()
          Bip32PrivateKey.fromSeed(secret.get().data).get().encode(
            xprvVersion) == vector[3].getStr()
          mnemonics.parsed.mapIt(it.phrase) == mnemonics
        inc valid
    check:
      vectors.len == 45
      valid == 15
      invalid == 30

  test "no shares":
    let none: seq[string] = @[]
    check:
      recoverSecret(none, "").error == Slip39Error.NoShares
      parsed(none).recover().error == Slip39Error.NoShares

  test "sets of shares":
    let sets = vectorJson("slip39_sets.json")
    var valid, invalid = 0
    for vector in sets:
      checkpoint vector{"name"}.getStr()
      let secret = recoverSecret(vector{"shares"}.strings, vector{"passphrase"}.getStr())
      if vector.hasKey("error"):
        check:
          secret.isErr
          secret.error.symbolName == vector{"error"}.getStr()
        inc invalid
      else:
        check hex(secret.get().data) == vector{"secret"}.getStr()
        inc valid
    check:
      valid == 13
      invalid == 56

  test "recorded splits":
    for test in recordedSplits():
      checkpoint test.name
      # The first two bytes are for the identifier
      let shares = test.encrypted.encrypted.split(
        test.groupThreshold, test.groups, fixedSource(test.random[2 .. ^1]))
      check shares.get().mapIt(it.phrases) == test.shares
      for g, mnemonics in test.shares:
        for m, share in mnemonics.parsed:
          check:
            share.identifier == test.identifier
            share.extendable
            share.iterationExponent == test.exponent
            share.groupIndex == g
            share.groupThreshold == test.groupThreshold
            share.groupCount == test.groups.len
            share.memberIndex == m
            share.memberThreshold == test.groups[g].threshold
            share.phrase == mnemonics[m]

      # From secret to shares and back
      let fromSecret = splitSecret(
        test.secret, test.passphrase, test.groupThreshold, test.groups,
        fixedSource(test.random), test.exponent)
      check:
        fromSecret == shares
        hex(test.encrypted.encrypted.decrypt(test.passphrase).get().data) ==
          hex(test.secret)

  test "any subset with the exact number of shares works":
    for test in recordedSplits():
      if test.name == "limits":
        continue
      checkpoint test.name
      let expected = test.encrypted.encrypted
      var usedGroups = repeat(false, test.groups.len - test.groupThreshold) &
        repeat(true, test.groupThreshold)
      while true:
        # All subsets of the members, in the same order for each group
        for round in 0 ..< 20:
          var shares: seq[Slip39Share]
          for g, (threshold, count) in test.groups:
            if usedGroups[g]:
              var usedMembers = repeat(false, count - threshold) &
                repeat(true, threshold)
              for _ in 0 ..< round:
                discard usedMembers.nextPermutation()
              for m in 0 ..< count:
                if usedMembers[m]:
                  shares.add(Slip39Share.parse(test.shares[g][m]).get())
          for order in [shares, shares.reversed]:
            check order.recover().get() == expected
          # One less is not enough
          let error = shares[1 .. ^1].recover().error
          check error in {
            Slip39Error.NoShares, Slip39Error.TooFewGroups, Slip39Error.TooFewMembers}
        if not usedGroups.nextPermutation():
          break

  test "reading a share":
    let
      vectors = vectorJson("slip39_vectors.json")
      mnemonic = vectors[0][1][0].getStr()
      share = Slip39Share.parse(mnemonic).get()
      words = mnemonic.split(' ')
    # Values from the tests of bip_utils
    check:
      share.identifier == 7945
      not share.extendable
      share.iterationExponent == 0
      share.groupIndex == 0
      share.groupThreshold == 1
      share.groupCount == 1
      share.memberIndex == 0
      share.memberThreshold == 1
      Slip39Share.parse(vectors[42][1][0].getStr()).get().identifier == 9066
    for text in [
      mnemonic.toUpperAscii, "\n " & words.join(" \t\r\n\v\f") & "  "]:
      check Slip39Share.parse(text).get() == share
    for word in [
      "keyboar", "keyboards", "keyb", "keyboard\0", "keyb\xc3\xb6ard", "123", "\xff",
      "keyboard\xc2\xa0", "academicacademic", "abandon"]:
      check Slip39Share.parse((words[0 .. ^2] & word).join(" ")).error ==
        Slip39Error.UnknownWord
    # Every single wrong word is found
    for i in 0 ..< words.len:
      var changed = words
      changed[i] = if words[i] == "zero": "academic" else: "zero"
      check Slip39Share.parse(changed.join(" ")).error == Slip39Error.Checksum

  test "number of words":
    # (8 * n) / 10, rounded up, plus 7 for each even n from 16 to 64
    const valid = [
      20, 22, 23, 25, 27, 28, 30, 31, 33, 35, 36, 38, 39, 41, 43, 44, 46, 47, 49, 51,
      52, 54, 55, 57, 59]
    for n in 0 .. 1000:
      check Slip39Share.parse(newSeqWith(n, "academic").join(" ")).error == (
        if n in valid: Slip39Error.Checksum else: Slip39Error.WordCount)

  test "wordlist":
    check:
      slip39Wordlist.find("academic") == 0
      slip39Wordlist.find("zero") == 1023
      slip39Wordlist.find("satoshi") >= 0

  test "limits of the encryption":
    let secret = newSeq[byte](66)
    for n in 0 .. 66:
      if n notin [16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46, 48,
          50, 52, 54, 56, 58, 60, 62, 64]:
        let ems = encrypt(secret.toOpenArray(0, n - 1), "", 0)
        check ems.error == Slip39Error.SecretLength
    template encrypted(passphrase: string, identifier = 0'u16, exponent = 0): untyped =
      encrypt(secret.toOpenArray(0, 15), passphrase, identifier, exponent)
    for c in ['\0', '\n', '\x1f', '\x7f', '\x80', '\xff']:
      check:
        encrypted("a" & c).error == Slip39Error.Passphrase
        encrypted(c & "a").error == Slip39Error.Passphrase
    check:
      encrypted("", identifier = 0x8000).error == Slip39Error.Identifier
      encrypted("", identifier = 0xffff).error == Slip39Error.Identifier
      encrypted("", exponent = -1).error == Slip39Error.IterationExponent
      encrypted("", exponent = 16).error == Slip39Error.IterationExponent
      encrypted("", identifier = 0x7fff).get().identifier == 0x7fff
      encrypted("").get().extendable
      encrypt(secret.toOpenArray(0, 15), "", 0).get().iterationExponent == 1

  test "limit of the iteration exponent for decryption":
    let vectors = vectorJson("slip39_vectors.json")
    # Vector 42 has exponent 3
    let mnemonics = vectors[41][1].strings
    check:
      recoverSecret(mnemonics, "TREZOR", 2).error == Slip39Error.IterationExponent
      recoverSecret(mnemonics, "TREZOR", 3).isOk
    # The default limit
    for vector in vectorJson("slip39_sets.json"):
      if vector{"name"}.getStr() == "iteration exponent 9":
        let shares = vector{"shares"}.strings
        check:
          recoverSecret(shares, "").error == Slip39Error.IterationExponent
          shares.parsed.recover().get().decrypt("").error ==
            Slip39Error.IterationExponent

  test "values that were never assigned":
    check EncryptedMasterSecret.default.decrypt("").error ==
      Slip39Error.SecretLength
    expect AssertionDefect:
      discard Slip39Share.default.phrase

  test "new shares have exponent 1":
    let shares = splitSecret(newSeq[byte](16), "", 1, [(1, 1)], randomSource(1))
    check shares.get()[0][0].iterationExponent == 1

  test "arguments of the split":
    let ems = encrypted(recordedSplits()[0].encrypted)
    template error(threshold: int, groups: untyped): Slip39Error =
      ems.split(threshold, groups, randomSource(1)).error
    const none: seq[tuple[threshold, count: int]] = @[]
    check:
      error(1, none) == Slip39Error.GroupCount
      error(0, none) == Slip39Error.GroupCount
      error(1, repeat((1, 1), 17)) == Slip39Error.GroupCount
      ems.split(1, repeat((1, 1), 16), randomSource(1)).isOk
      error(0, [(1, 1)]) == Slip39Error.GroupThreshold
      error(-1, [(1, 1)]) == Slip39Error.GroupThreshold
      error(2, [(1, 1)]) == Slip39Error.GroupThreshold
      error(3, [(2, 3), (2, 3)]) == Slip39Error.GroupThreshold
      error(1, [(1, 0)]) == Slip39Error.MemberCount
      error(1, [(0, 0)]) == Slip39Error.MemberCount
      error(1, [(2, 17)]) == Slip39Error.MemberCount
      error(1, [(2, high(int))]) == Slip39Error.MemberCount
      ems.split(1, [(2, 16)], randomSource(1)).isOk
      error(1, [(0, 1)]) == Slip39Error.MemberThreshold
      error(1, [(-1, 1)]) == Slip39Error.MemberThreshold
      error(1, [(3, 2)]) == Slip39Error.MemberThreshold
      error(1, [(1, 1), (3, 2)]) == Slip39Error.MemberThreshold
      error(1, [(1, 2)]) == Slip39Error.SingleMember
      error(2, [(2, 3), (1, 16)]) == Slip39Error.SingleMember

  test "old backups cannot be split again":
    # It would need another encryption, so the new shares would give a wrong secret
    let
      sets = vectorJson("slip39_sets.json")
      ems = parsed(sets[0]{"shares"}.strings).recover().get()
    check:
      not ems.extendable
      ems.split(1, [(2, 3)], randomSource(1)).error == Slip39Error.NotExtendable

  test "splitting again gives the same secret":
    let
      vector = vectorJson("slip39_vectors.json")[42] # Extendable, 2 of 3
      ems = parsed(vector[1].strings).recover().get()
      shares = ems.split(2, [(1, 1), (2, 2)], randomSource(1)).get()
    check:
      hex(recoverSecret(phrases(shares[0] & shares[1]), "TREZOR").get().data) ==
        vector[2].getStr()
      # Old and new shares do not mix
      recoverSecret([shares[0][0].phrase, vector[1][0].getStr()], "TREZOR").error ==
        Slip39Error.DifferentBackups

  test "failures of the random source":
    let
      test = recordedSplits()[5] # Several values for the groups and the members
      ems = encrypted(test.encrypted)
      failed = splitSecret(test.secret, "", 1, [(1, 1)], failingSource)
      short = splitSecret(test.secret, "", 1, [(1, 1)], fixedSource(@[1'u8]))
    check:
      splitSecret(test.secret, "", 1, [(1, 1)], nil).error == Slip39Error.RandomSource
      ems.split(1, [(2, 3)], nil).error == Slip39Error.RandomSource
      ems.split(1, [(3, 3)], nil).error == Slip39Error.RandomSource
      failed.error == Slip39Error.RandomSource
      short.error == Slip39Error.RandomSource
    for n in 0 ..< test.random.len - 2:
      let shares = ems.split(
        test.groupThreshold, test.groups, fixedSource(test.random[2 ..< 2 + n]))
      check shares.error == Slip39Error.RandomSource

  test "text form shows no secrets":
    let
      test = recordedSplits()[0]
      share = Slip39Share.parse(test.shares[0][0]).get()
      ems = encrypted(test.encrypted)
    check:
      $share == "Slip39Share(identifier 18355, group 0, member 0)"
      $ems == "EncryptedMasterSecret(identifier 18355)"

  when defined(hdkeysTestHooks):
    test "all secrets are wiped":
      let before = secretsMade - secretsWiped
      proc run() {.noinline.} =
        # Among these are several groups, repeated shares and all errors
        for vector in vectorJson("slip39_sets.json"):
          discard recoverSecret(vector{"shares"}.strings, "")
        for test in recordedSplits():
          for source in [randomSource(1), fixedSource(test.random)]:
            discard test.encrypted.encrypted.split(
              test.groupThreshold, test.groups, source)
      run()
      GC_fullCollect()
      check secretsMade - secretsWiped == before

  test "fuzzing":
    checkTarget(fuzzSlip39Share, maxLen = 200, minAccepted = 150)
    checkTarget(fuzzSlip39Set, maxLen = 200, minAccepted = 300)
