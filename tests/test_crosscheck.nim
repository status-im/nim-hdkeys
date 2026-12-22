# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

## Cases that `tools/gen_corpus/crosscheck.py` recorded from other
## implementations. Each file says which of them agree.

import
  std/[enumutils, sequtils],
  ./helpers, ./fuzzing/[targets_addresses, targets_core],
  ../hdkeys/[addresses, bip32, bip39, bip44, slip39],
  ../hdkeys/wordlists/bip39_wordlist

proc toWordlist(language: string): Bip39Wordlist =
  let i = languages.find(language)
  doAssert i >= 0, language
  allWordlists[i]

suite "Comparison with other implementations":
  test "BIP-39":
    let vectors = vectorJson("crosscheck_bip39.json")
    var tested = 0
    for language in languages:
      if language == "japanese":
        continue # Missing in bip_utils
      for vector in vectors{language}:
        checkpoint language & " " & $tested
        let
          (entropy, phrase) = (vector{0}.getStr(), vector{1}.getStr())
          wordlist = toWordlist(language)
          m = Mnemonic.parse(phrase, wordlist).get()
        check:
          hex(m.entropy.data) == entropy
          m.phrase == phrase
          hex(m.toSeed(vector{2}.getStr()).get().data) == vector{3}.getStr()
          Mnemonic.fromEntropy(bytes(entropy), wordlist).get().phrase == phrase
        inc tested
    check tested == 135

  test "invalid BIP-39 phrases":
    let vectors = vectorJson("crosscheck_bip39.json"){"invalid"}
    for vector in vectors:
      let (language, phrase) = (vector{0}.getStr(), vector{1}.getStr())
      checkpoint language & ": " & phrase
      let m = Mnemonic.parse(phrase, toWordlist(language))
      check:
        m.isErr
        m.error.symbolName == vector{2}.getStr()
    check vectors.len == 27

  func phrases(shares: seq[seq[Slip39Share]]): seq[seq[string]] =
    shares.mapIt(it.mapIt(it.phrase))

  test "SLIP-39 shares made from the same random bytes":
    let vectors = vectorJson("crosscheck_slip39.json"){"splits"}
    for i, vector in vectors.getElems():
      checkpoint $i
      let
        secret = vector{"secret"}.getStr()
        passphrase = vector{"passphrase"}.getStr()
        groups = vector{"groups"}.getElems().mapIt(
          (threshold: it{0}.getInt(), count: it{1}.getInt()))
        shares = splitSecret(
          bytes(secret), passphrase, vector{"groupThreshold"}.getInt(), groups,
          fixedSource(bytes(vector{"random"}.getStr())), vector{"exponent"}.getInt())
        recovered = recoverSecret(vector{"subset"}.strings, passphrase)
      check:
        shares.get().phrases == vector{"shares"}.getElems().mapIt(it.strings)
        hex(recovered.get().data) == secret
    check vectors.len == 10

  test "SLIP-39 shares made by others":
    let vectors = vectorJson("crosscheck_slip39.json"){"sets"}
    for i, vector in vectors.getElems():
      checkpoint $i
      let secret = recoverSecret(
        vector{"shares"}.strings, vector{"passphrase"}.getStr())
      check hex(secret.get().data) == vector{"secret"}.getStr()
    check vectors.len == 12

  test "invalid sets of SLIP-39 shares":
    let vectors = vectorJson("crosscheck_slip39.json"){"invalid"}
    for i, vector in vectors.getElems():
      checkpoint $i
      let secret = recoverSecret(vector{"shares"}.strings, "")
      check:
        secret.isErr
        secret.error.symbolName == vector{"error"}.getStr()
    check vectors.len == 32

  test "addresses of all coins":
    let
      vectors = vectorJson("crosscheck_addresses.json")
      master = Bip32PrivateKey.fromSeed(bytes(vectors{"seed"}.getStr())).get()
    var
      expected, found: seq[(string, AddressKind)]
      tested = 0
    for (name, coin) in builtinCoins:
      for kind in coin.kinds:
        expected.add((name, kind))
    for vector in vectors{"coins"}:
      for (name, coin) in builtinCoins:
        if name != vector{0}.getStr():
          continue
        for kind in coin.kinds:
          if kind.symbolName != vector{1}.getStr():
            continue
          checkpoint name & " " & kind.symbolName
          found.add((name, kind))
          let preset =
            case kind
            of AddressKind.P2shP2wpkh: PathPreset.Bip49
            of AddressKind.P2wpkh: PathPreset.Bip84
            of AddressKind.P2tr: PathPreset.Bip86
            else: PathPreset.Bip44
          for item in vector{2}:
            let
              path = HdPath.parse(item{0}.getStr()).get()
              account = path[2] xor hardened(0)
              key = master.derive(path).get().toPublic
            check:
              path == preset.path(coin, account, path[3], path[4]).get()
              key.address(coin, kind).get() == item{1}.getStr()
            inc tested
    check:
      found == expected
      found.len == 45
      tested == 225
