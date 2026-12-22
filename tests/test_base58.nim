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
  ./helpers, ./fuzzing/targets_core, ../hdkeys/encoding/base58

proc checkDecoded(s, expected: string, alphabet = bitcoinAlphabet) =
  ## Both kinds of buffers
  check:
    hex(seq[byte].decodeBase58(s, alphabet).get()) == expected
    hex(SecretBytes.decodeBase58(s, alphabet).get().data) == expected

proc checkError(s: string, e: Base58Error) =
  check:
    seq[byte].decodeBase58(s).error == e
    SecretBytes.decodeBase58(s).error == e

proc checkCheckError(s: string, e: Base58Error) =
  check:
    seq[byte].decodeBase58Check(s).error == e
    SecretBytes.decodeBase58Check(s).error == e

suite "Base58":
  test "Bitcoin Core":
    let cases = vectorJson("core_base58_bitcoin.json")["cases"]
    for c in cases:
      check encodeBase58(bytes(c[0].getStr)) == c[1].getStr
      checkDecoded(c[1].getStr, c[0].getStr)
    check cases.len == 21

  test "invalid characters":
    for alphabet in [bitcoinAlphabet, xrpAlphabet]:
      var valid = 0
      for c in '\0' .. '\xff':
        if alphabet.digit(c) >= 0:
          inc valid
          check encodeBase58([byte(alphabet.digit(c))], alphabet)[^1] == c
        else:
          check alphabet.digit(c) == -1
          for s in [$c, "r" & c, "z" & c & "z", "2222" & c, "z".repeat(9) & c]:
            check seq[byte].decodeBase58(s, alphabet).error ==
              Base58Error.InvalidCharacter
      check valid == 58
    checkError("0", Base58Error.InvalidCharacter)
    checkCheckError("0", Base58Error.InvalidCharacter)

  test "longest text":
    for c in ['1', '2', 'z']:
      let s = c.repeat(1024)
      check encodeBase58(seq[byte].decodeBase58(s).get()) == s
      checkError(s & c, Base58Error.TooLong)
      checkCheckError(s & c, Base58Error.TooLong)

  test "largest and smallest values of each length":
    # The buffers are sized by an estimate
    for len in 0 .. 120:
      var data = newSeq[byte](len)
      for value in [0xff'u8, 0x01, 0x00]:
        for b in data.mitems:
          b = value
        checkDecoded(encodeBase58(data), hex(data))
      if len > 0:
        data[0] = 1
        checkDecoded(encodeBase58(data), hex(data))
    for len in 0 .. 170:
      for c in ['z', '2', '1']:
        for s in [c.repeat(len), "2" & '1'.repeat(len)]:
          check encodeBase58(seq[byte].decodeBase58(s).get()) == s

  test "fuzzing":
    checkTarget(fuzzBase58, minAccepted = 450)

suite "Base58Check":
  # From Python: base58(data + sha256(sha256(data))[:4]). The third one is the
  # address in Bitcoin's first block.
  const known = [
    ("", "3QJmnh"),
    ("00", "1Wh4bh"),
    ("0062e907b15cbf27d5425399ebf6f0fb50ebb88f18",
      "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    ("ffffffffffffffffffffffffffffffffffffffff",
      "QLbz7JHiBTspS962RLKV8GndWFwfcDTBW")]

  test "known values":
    for (data, text) in known:
      check:
        encodeBase58Check(bytes(data)) == text
        encodeBase58Check(SecretBytes.init(bytes(data))) == text
        hex(seq[byte].decodeBase58Check(text).get()) == data
        hex(SecretBytes.decodeBase58Check(text).get().data) == data

  test "XRP alphabet":
    # ACCOUNT_ZERO, ACCOUNT_ONE and the genesis account, from the XRP Ledger
    # documentation, "Special Addresses"
    for (data, text) in [
      ("000000000000000000000000000000000000000000", "rrrrrrrrrrrrrrrrrrrrrhoLvTp"),
      ("000000000000000000000000000000000000000001", "rrrrrrrrrrrrrrrrrrrrBZbvji"),
      ("00b5f762798a53d543a014caf8b297cff8f2f937e8",
        "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")]:
      check:
        encodeBase58Check(bytes(data), xrpAlphabet) == text
        hex(seq[byte].decodeBase58Check(text, xrpAlphabet).get()) == data
        seq[byte].decodeBase58Check(text).isErr

  test "too short for a checksum":
    for text in ["", "1", "111", "2", "5S", "LZN"]:
      checkCheckError(text, Base58Error.TooShort)

  test "each bit of data and checksum counts":
    let valid = seq[byte].decodeBase58(known[2][1]).get()
    for bit in 0 ..< valid.len * 8:
      var data = valid
      data[bit div 8] = data[bit div 8] xor (1'u8 shl (bit mod 8))
      checkCheckError(encodeBase58(data), Base58Error.Checksum)
    # Four bytes are an empty value with a wrong checksum
    checkCheckError("1111", Base58Error.Checksum)
