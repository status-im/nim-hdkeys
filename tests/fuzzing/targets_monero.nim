# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

from std/sequtils import repeat
import
  ../../hdkeys/encoding/monero_base58,
  ../../hdkeys/monero,
  ../../hdkeys/private/ed25519/[group, scalar],
  ./fuzzing_helpers

func encoded*(p: GeP2 | GeP3): array[32, byte] =
  geToBytes(result, p)

func naiveMult*(a: openArray[byte], p: GeP3): array[32, byte] =
  ## `a` times `p` with one doubling and at most one addition for each bit
  var
    sum: GeP1P1
    r: GeP3
    cached: GeCached
  doAssert geFromBytes(r, [
    1'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
  geP3ToCached(cached, p)
  for i in countdown(255, 0):
    geP2dbl(sum, r)
    geP1P1toP3(r, sum)
    if ((a[i shr 3] shr (i and 7)) and 1) == 1:
      geAdd(sum, r, cached)
      geP1P1toP3(r, sum)
  encoded(r)

func naiveReduce*(a: openArray[byte]): array[32, byte] =
  ## `a` modulo the group order, by long division of bits
  for i in countdown(a.len * 8 - 1, 0):
    var carry = (a[i shr 3] shr (i and 7)) and 1
    for b in result.mitems:
      let next = b shr 7
      b = (b shl 1) or carry
      carry = next
    var
      diff: array[32, byte]
      borrow = 0
    for k in 0 ..< 32:
      let d = int(result[k]) - int(CurveOrder[k]) - borrow
      diff[k] = byte(d and 0xff)
      borrow = ord(d < 0)
    if borrow == 0:
      result = diff

func takeScalar(f: var FuzzInput): seq[byte] =
  ## A number less than 2^255. Often one with many equal digits, which are the
  ## limits of the recoding.
  var res: seq[byte]
  if (f.takeByte and 1) == 0:
    res = f.takeBytes(32)
  else:
    res = repeat(f.takeByte, 32)
    res[f.takeBelow(32)] = f.takeByte
  res[31] = res[31] and 0x7f
  res

proc fuzzEd25519*(data: openArray[byte]): bool =
  ## Decoding points is strict, and all ways to multiply give the same result
  var
    f = FuzzInput.init(data)
    p, r: GeP3
    q: GeP2
  let
    raw = f.takeBytes(32)
    a = f.takeScalar()

  geScalarMultBase(r, a)
  let public = encoded(r)
  doAssert geFromBytes(p, public) and encoded(p) == public
  geScalarMult(q, a, p)
  let squared = encoded(q)
  geScalarMultVartime(q, a, p)
  doAssert encoded(q) == squared and naiveMult(a, p) == squared
  # The base point has y = 4 / 5
  var base: GeP3
  doAssert geFromBytes(base, [
    0x58'u8, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66])
  doAssert naiveMult(a, base) == public

  # Usually outside of the subgroup
  if not geFromBytes(p, raw):
    return false
  doAssert encoded(p) == raw
  geScalarMult(q, a, p)
  let product = encoded(q)
  geScalarMultVartime(q, a, p)
  doAssert encoded(q) == product and naiveMult(a, p) == product
  let order = naiveMult(CurveOrder, p)
  doAssert geIsInSubgroup(p) == (order[0] == 1 and scIsZero(order.toOpenArray(1, 31)) and
    not (raw[0] == 1 and scIsZero(raw.toOpenArray(1, 31))))
  true

proc fuzzScalar*(data: openArray[byte]): bool =
  ## Reduction is the same as a long division
  var f = FuzzInput.init(data)
  var a = f.takeBytes(32)
  if (f.takeByte and 1) == 0:
    # Close to a multiple of the group order
    let factor = int(f.takeByte and 0xf)
    var carry = int(f.takeByte) - 128
    for i in 0 ..< 32:
      carry += int(CurveOrder[i]) * factor
      a[i] = byte(carry and 0xff)
      carry = ashr(carry, 8)
  let expected = naiveReduce(a)
  doAssert scIsReduced(a) == (a == expected)
  scReduce32(a)
  doAssert a == expected and scIsReduced(a)
  true

proc fuzzMoneroBase58*(data: openArray[byte]): bool =
  ## Each text that can be decoded is the only one for its data
  let raw = decodeMoneroBase58(text(data))
  if raw.isOk:
    doAssert encodeMoneroBase58(raw[]) == text(data)
  doAssert decodeMoneroBase58(encodeMoneroBase58(data)).get() == @data

  # Text from the alphabet, to get past the check for characters
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
  var s: string
  for b in data:
    s.add(alphabet[int(b) mod alphabet.len])
  let decoded = decodeMoneroBase58(s)
  if decoded.isErr:
    return false
  doAssert encodeMoneroBase58(decoded[]) == s
  let checked = decodeMoneroBase58Check(encodeMoneroBase58Check(data))
  doAssert checked.isOk == (data.len > 0)
  doAssert checked.isErr or checked[] == @data
  true

proc fuzzMoneroAddress*(data: openArray[byte]): bool =
  ## Each address that can be parsed is the only text for its content
  var f = FuzzInput.init(data)
  let net = MoneroNetwork(f.takeBelow(3))
  let raw = MoneroAddress.parse(text(data), net)
  doAssert raw.isErr or raw[].encode(net) == text(data)

  # With a valid checksum and prefix
  const prefixes = [18'u8, 19, 42, 53, 54, 63, 24, 25, 36]
  let index = f.takeBelow(9)
  var
    payload = @[prefixes[index]]
    r: GeP3
  for _ in 0 ..< 2:
    if (f.takeByte and 3) == 0:
      payload.add(f.takeBytes(32))
    else:
      geScalarMultBase(r, f.takeScalar())
      payload.add(encoded(r))
  if (f.takeByte and 3) == 0:
    payload.add(f.takeRest())
  elif index mod 3 == 1:
    payload.add(f.takeBytes(8))
  let
    s = encodeMoneroBase58Check(payload)
    address = MoneroAddress.parse(s, net)
  if address.isErr:
    return false
  doAssert address[].encode(net) == s
  for other in MoneroNetwork:
    doAssert other == net or
      MoneroAddress.parse(s, other).error == MoneroError.AddressNetwork
  true

proc fuzzMoneroWallet*(data: openArray[byte]): bool =
  ## A watch-only wallet has the same addresses, and all of them can be parsed
  var f = FuzzInput.init(data)
  let wallet = MoneroWallet.fromSpendKey(f.takeBytes(32)).valueOr:
    return false
  let
    net = MoneroNetwork(f.takeBelow(3))
    major = f.takeUint32 shr f.takeBelow(32)
    minor = f.takeUint32 shr f.takeBelow(32)
    watch = MoneroWallet.watchOnly(wallet.viewKey.data, wallet.publicSpendKey).get()
    s = wallet.address(net, major, minor)
    address = MoneroAddress.parse(s, net).get()
  doAssert watch.address(net, major, minor) == s
  doAssert (address.kind == MoneroAddressKind.Standard) == (major == 0 and minor == 0)
  if address.kind == MoneroAddressKind.Subaddress:
    # The public view key of a subaddress is the view key times its spend key
    var d: GeP3
    doAssert geFromBytes(d, address.publicSpendKey)
    doAssert naiveMult(wallet.viewKey.data, d) == address.publicViewKey

  var paymentId: array[8, byte]
  for b in paymentId.mitems:
    b = f.takeByte
  let integrated =
    MoneroAddress.parse(wallet.integratedAddress(net, paymentId), net).get()
  doAssert integrated.kind == MoneroAddressKind.Integrated and
    integrated.paymentId == paymentId and
    integrated.publicSpendKey == wallet.publicSpendKey and
    integrated.publicViewKey == wallet.publicViewKey
  true
