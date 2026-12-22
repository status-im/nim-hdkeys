# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

{.used.}

import
  std/[enumutils, strutils],
  ./helpers, ./fuzzing/targets_addresses,
  ../hdkeys/encoding/[base58, cashaddr]

suite "Cashaddr":
  template vectors(name: string): JsonNode =
    vectorJson("addresses_cashaddr.json"){name}

  test "checksums":
    # The payloads are not valid on purpose. What is wrong with them follows from
    # the specification, and must be found only after the checksum was accepted.
    const problems = [
      CashAddrError.Length, # no payload
      CashAddrError.Length,
      CashAddrError.HashSize, # version 0 and 19 bytes
      CashAddrError.Padding, # 70 bits
      CashAddrError.Version, # first bits are 101
    ]
    let items = vectors("checksums")
    check items.len == problems.len
    for i, problem in problems:
      let
        text = items[i].getStr
        prefix = text.split(':')[0]
        last = if text[^1] == 'q': 'p' else: 'q'
      check:
        decodeCashAddr(prefix, text).error == problem
        decodeCashAddr(prefix, text[0 .. ^2] & last).error == CashAddrError.Checksum

  test "translation of old addresses":
    let items = vectors("translations")
    check items.len == 6
    for i, item in items.getElems:
      let
        old = seq[byte].decodeBase58Check(item{0}.getStr).get()
        kind = if i < 3: 0 else: 1
        hash = old[1 .. ^1]
      check:
        old[0] == [0'u8, 5][kind]
        encodeCashAddr("bitcoincash", kind, hash).get() == item{1}.getStr
        decodeCashAddr("bitcoincash", item{1}.getStr).get() ==
          CashAddress(kind: kind, hash: hash)

  test "all types and hash sizes":
    let items = vectors("payloads")
    check items.len == 32
    for item in items:
      let
        prefix = item{1}.getStr
        text = item{2}.getStr
        expected = CashAddress(kind: item{0}.getInt, hash: bytes(item{3}.getStr))
      check:
        encodeCashAddr(prefix, expected.kind, expected.hash).get() == text
        decodeCashAddr(prefix, text).get() == expected
        decodeCashAddr(prefix, text.toUpperAscii).get() == expected
        decodeCashAddr(prefix, text[prefix.len + 1 .. ^1]).get() == expected

  test "invalid text":
    let items = vectors("invalid")
    check items.len == 27
    for item in items:
      checkpoint item{0}.getStr
      check decodeCashAddr("bitcoincash", item{1}.getStr).error.symbolName ==
        item{2}.getStr

  test "values that cannot be encoded":
    let hash = newSeq[byte](20)
    for prefix in ["", "Bitcoincash", "a:b", "a b", "\x7f", "\x80"]:
      check encodeCashAddr(prefix, 0, hash).error == CashAddrError.Prefix
    for size in [0, 19, 21, 36, 65]:
      check encodeCashAddr("a", 0, newSeq[byte](size)).error == CashAddrError.HashSize

  test "fuzzing":
    checkTarget(fuzzCashAddr, minAccepted = 100)
