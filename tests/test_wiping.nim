# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

## No official vector can notice when secrets are not wiped anymore. These tests
## count what is wiped, and look for secrets that were left on the stack.

import ./helpers

when defined(hdkeysTestHooks):
  import
    std/strutils,
    ../hdkeys/[addresses, bip32, bip38, bip39, bip85, eth2, monero, slip39],
    ../hdkeys/[taproot, wif],
    ../hdkeys/curves/ed,
    ../hdkeys/monero/[phrase25, polyseed],
    ../hdkeys/monero/wordlists/phrase25/german,
    ../hdkeys/private/[normalization, wipe]

  template count(operation: untyped): int =
    ## How often memory was wiped, without the buffers of `SecretBytes`, which
    ## `test_secrets` checks. Their number depends on the memory management.
    block:
      let before = wipes - secretsWiped
      proc run() {.closure, gensym.} =
        discard operation
      run()
      # Values that this frees later are not in the difference
      wipes - secretsWiped - before

  const stackSize = 100_000

  proc keep(p: pointer) =
    # Tells the compiler that anything may read or change the memory
    {.emit: ["__asm__ __volatile__(\"\" : : \"r\"(", p, ") : \"memory\");"].}

  proc clearStack() {.noinline.} =
    var area {.noinit.}: array[stackSize, byte]
    zeroMem(addr area, sizeof(area))
    keep(addr area)

  proc findOnStack(secret: seq[byte]): string {.noinline.} =
    ## Look for any eight bytes of `secret` in what functions left behind. SHA-2
    ## and the curves turn the order of bytes in words. Tells where they are, or
    ## is empty.
    var area {.noinit.}: array[stackSize, byte]
    keep(addr area)
    for start in countup(0, secret.len - 8, 8):
      for pos in countup(0, area.len - 8, 4):
        var same, turned4, turned8 = true
        for i in 0 ..< 8:
          let b = area[pos + i]
          same = same and b == secret[start + i]
          turned4 = turned4 and b == secret[start + (i xor 3)]
          turned8 = turned8 and b == secret[start + (i xor 7)]
        if same or turned4 or turned8:
          return "bytes " & $start & " to " & $(start + 7) & ", " &
            $(area.len - pos) & " bytes deep, " &
            (if same: "same order" elif turned4: "words of 4" else: "words of 8")

  proc runBelow(operation: proc() {.raises: [], gcsafe.}) {.noinline.} =
    ## Leaves space for the variables of `findOnStack`, which cannot see what was
    ## there before
    var gap {.noinit.}: array[1024, byte]
    keep(addr gap)
    operation()
    keep(addr gap)

  template left(secrets: openArray[seq[byte]], operation: untyped): seq[string] =
    ## What `operation` leaves of the secrets on the stack
    block:
      proc run() {.closure, gensym.} =
        operation
      var found: seq[string]
      for i, secret in secrets:
        clearStack()
        runBelow(run)
        let place = secret.findOnStack
        if place.len > 0:
          found.add("secret " & $i & ": " & place)
      found

  proc plant(secret: seq[byte], order: int) {.noinline.} =
    var copy {.noinit.}: array[64, byte]
    for i in 0 ..< copy.len:
      copy[i] = secret[i xor order]
    keep(addr copy)

  const
    phrase = "abandon abandon abandon abandon abandon abandon abandon abandon " &
      "abandon abandon abandon about"
    accents = "p\u00e4ssword"
    # From BIP-38. The second one has a lot number.
    plainKey = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"
    multipliedKey = "6PgNBNNzDkKdhkT6uJntUXwwzQV8Rr2tZcbkDcuC9DZRsS6AtHts4Ypo1j"

suite "Wiping":
  when defined(hdkeysTestHooks):
    test "number of wipes":
      let
        seed = newSeq[byte](64)
        entropy = newSeq[byte](16)
        one = bytes(repeat("00", 31) & "01") # A valid key for all three curves
        odd = bytes(repeat("00", 31) & "06") # The public key has an odd Y
        unencrypted = one.encodeWif(0x80)
        ed = ExtPrivateKey[Ed25519].fromSeed(seed).get()
        german = moneroGermanWords
        master = Bip32PrivateKey.fromSeed(seed).get()
        ems = slip39.encrypt(entropy, "", 1, 0).get()
        share = ems.split(1, [(1, 1)], randomSource(1)).get()[0][0]
        words = share.phrase
        validator = Eth2PrivateKey.fromSeed(seed).get()
        wallet = MoneroWallet.fromSpendKey(one).get()
        german25 = MoneroPhrase.fromSpendKey(one, german).get().phrase
        german24 = german25[0 ..< german25.rfind(' ')]
        poly = Polyseed.generate(randomSource(1), 0, polyseedFrenchWords).get()
        french = poly.phrase(polyseedFrenchWords)
      # A smaller number than here means that a secret is not wiped anymore. Update
      # the numbers after changes that wipe more, or that work in another way.
      check:
        count(nfkd("a" & repeat("\u0301", 100))) == 1 # Too many marks
        count(Mnemonic.fromEntropy(entropy)) == 2
        count(Mnemonic.parse(phrase)) == 5
        count(Mnemonic.parse(phrase).get().toSeed(accents)) == 7
        count(toSeedUnchecked(accents, accents)) == 3
        count(Bip32PrivateKey.fromSeed(seed)) == 5
        count(master.derive(0)) == 5
        count(master.derive(hardened(0))) == 5
        count(master.toPublic) == 1
        count(master.encode(xprvVersion)) == 1
        count(taprootPrivateKey(one)) == 4
        count(taprootPrivateKey(odd)) == 5
        count(master.bip85Wif(0)) == 16
        count(encryptBip38(one, accents)) == 8
        count(decryptBip38(plainKey, "TestingOneTwoThree")) == 9
        count(decryptBip38(multipliedKey, "MOLON LABE")) == 16
        # Someone could enter a private key in the wrong place
        count(decryptBip38(unencrypted, "")) == 3
        count(bitcoin.scriptPubKey(unencrypted)) == 3
        count(slip39.encrypt(entropy, "", 1, 0)) == 4
        count(ems.decrypt("")) == 4
        count(ems.split(1, [(2, 3)], randomSource(1))) == 3
        count(Slip39Share.parse(words)) == 21
        count(share.phrase) == 1
        count([share].recover()) == 0
        count(Eth2PrivateKey.fromSeed(seed)) == 2
        count(validator.derive(0)) == 3
        count(validator.toPublic) == 2
        count(MoneroWallet.fromSpendKey(one)) == 293
        count(wallet.address(MoneroNetwork.Mainnet, 0, 1)) == 552
        count(ed.toPublic) == 145
        count(MoneroPhrase.fromSpendKey(one, german)) == 2
        count(MoneroPhrase.parse(german25, german)) == 6
        count(MoneroPhrase.parseUnchecked(german24, german)) == 30
        count(Polyseed.generate(randomSource(1), 0, polyseedFrenchWords)) == 81
        count(poly.phrase(polyseedFrenchWords)) == 4
        count(Polyseed.parse(french, polyseedFrenchWords)) == 18
        count(poly.toSpendKey()) == 1
        count(poly.encrypt(accents)) == 2

    test "secrets on the stack":
      # Everything is on the heap here
      var rng = TestRng.init(1)
      let
        seed = rng.bytes(64)
        entropy = rng.bytes(32)
        m = Mnemonic.fromEntropy(entropy).get()
        words = m.phrase
        text = @(words.toOpenArrayByte(0, words.high))
        master = Bip32PrivateKey.fromSeed(seed).get()
        key = @(master.data)
        chain = @(master.chainCode)
        child = master.derive(hardened(1)).get()
        childKey = @(child.data)
        childChain = @(child.chainCode)
        validator = Eth2PrivateKey.fromSeed(seed).get()
        validatorKey = @(validator.data)
        wallet = MoneroWallet.fromSpendKey(seed[0 .. 31]).get()
        spend = @(wallet.spendKey.get().data)
        view = @(wallet.viewKey.data)
        words25 = MoneroPhrase.fromSpendKey(spend).get().phrase
        text25 = @(words25.toOpenArrayByte(0, words25.high))
        poly = Polyseed.generate(randomSource(1), 0, polyseedEnglishWords).get()
        polyKey = @(poly.toSpendKey().get().data)
        polyWords = poly.phrase(polyseedEnglishWords)
        polyText = @(polyWords.toOpenArrayByte(0, polyWords.high))
        wif = @(master.bip85Wif(0).get().key.data)
        ems = slip39.encrypt(entropy, "", 1, 0).get()
        share = ems.split(1, [(1, 1)], randomSource(1)).get()[0][0]
        slipWords = share.phrase
        value = @(slipWords.toOpenArrayByte(0, slipWords.high))
      check: # The scan works
        left([seed], plant(seed, 0)).len == 1
        left([seed], plant(seed, 3)).len == 1
        left([seed], plant(seed, 7)).len == 1
      template leavesNone(secrets, operation: untyped): bool =
        block:
          let found = left(secrets, (discard operation))
          if found.len > 0:
            checkpoint("left on the stack: " & $found)
          found.len == 0
      check:
        leavesNone([entropy, text], Mnemonic.fromEntropy(entropy))
        leavesNone([entropy, text], Mnemonic.parse(words))
        leavesNone([entropy, text], m.toSeed())
        leavesNone([seed, key, chain], Bip32PrivateKey.fromSeed(seed))
        leavesNone([key, chain, childKey, childChain], master.derive(hardened(1)))
        leavesNone([key, chain], master.derive(1))
        leavesNone([key, chain], master.toPublic)
        leavesNone([key, chain], master.encode(xprvVersion))
        leavesNone([key], taprootPrivateKey(key))
        leavesNone([key, wif], master.bip85Wif(0))
        leavesNone([key], encryptBip38(key, ""))
        leavesNone([seed, validatorKey], Eth2PrivateKey.fromSeed(seed))
        leavesNone([validatorKey], validator.derive(1))
        leavesNone([validatorKey], validator.toPublic)
        leavesNone(
          [seed[0 .. 31], spend, view],
          MoneroWallet.fromSpendKey(seed[0 .. 31]))
        leavesNone([view], wallet.address(MoneroNetwork.Mainnet, 1, 2))
        leavesNone([seed], MoneroWallet.fromTrezorSeed(seed, 0))
        leavesNone([spend], MoneroPhrase.fromSpendKey(spend))
        leavesNone([spend, text25], MoneroPhrase.parse(words25, moneroEnglishWords))
        leavesNone([polyText, polyKey], poly.phrase(polyseedEnglishWords))
        leavesNone([polyText], Polyseed.parse(polyWords, polyseedEnglishWords))
        leavesNone([polyKey], poly.toSpendKey())
        leavesNone([entropy], slip39.encrypt(entropy, "", 1, 0))
        leavesNone([entropy], ems.decrypt(""))
        leavesNone([entropy], ems.split(1, [(2, 3)], randomSource(1)))
        leavesNone([value], Slip39Share.parse(slipWords))
        leavesNone([value], share.phrase)
        leavesNone([value], [share].recover())
