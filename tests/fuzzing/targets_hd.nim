# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  ../../hdkeys/[bip32, bip85, eth2, wif],
  ../../hdkeys/encoding/base58,
  ./fuzzing_helpers

func isPrivateKey(key: openArray[byte]): bool =
  ## Whether the number is from 1 to n - 1, with the group order from SEC 2
  const order = [
    0xff'u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf,
    0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41]
  var isZero = true
  for b in key:
    isZero = isZero and b == 0
  if isZero:
    return false
  for i, b in key:
    if b != order[i]:
      return b < order[i]
  false

proc takePrivateKey(f: var FuzzInput): seq[byte] =
  ## Often near the limits
  result = f.takeBytes(32)
  let fill = f.takeByte
  if fill < 64:
    for i in 0 ..< 31:
      result[i] = if fill < 32: 0 else: 0xff

proc fuzzHdKey*(data: openArray[byte]): bool =
  ## It does not matter whether the private key is dropped before or after a step
  var f = FuzzInput.init(data)
  let
    seed = f.takeBytes(f.takeBelow(72))
    master = Bip32PrivateKey.fromSeed(seed)
  if seed.len notin 16 .. 64:
    doAssert master.error == HdError.SeedLength
    return false

  var
    key = master.get()
    indices: seq[uint32]
  for _ in 0 ..< f.takeBelow(5):
    let
      index = f.takeUint32
      child = key.derive(index).get()
      public = key.toPublic.derive(index)
    if index.isHardened:
      doAssert public.error == HdError.HardenedFromPublic
    else:
      doAssert public.get() == child.toPublic
    doAssert child.parentFingerprint == key.toPublic.fingerprint
    indices.add(index)
    key = child
  doAssert master.get().derive(
    HdPath.init(indices, absolute = true).get()).get() == key
  let public = key.toPublic
  doAssert Bip32PrivateKey.parse(key.encode(xprvVersion), xprvVersion).get() == key
  doAssert Bip32PublicKey.parse(public.encode(xpubVersion), xpubVersion).get() == public
  true

proc fuzzExtendedKey*(data: openArray[byte]): bool =
  ## Whatever is accepted has one text form
  template checkParse(T: type, text: string, version: Bip32Version): untyped =
    let res = T.parse(text, version)
    if res.isOk:
      doAssert res.get().encode(version) == text
    res

  discard Bip32PrivateKey.checkParse(text(data), xprvVersion)
  discard Bip32PublicKey.checkParse(text(data), xpubVersion)

  var
    f = FuzzInput.init(data)
    raw = @xprvVersion
  let hasParent = f.takeBelow(4) > 0
  if hasParent:
    raw.add(f.takeBytes(9))
  else:
    raw.add([0'u8, 0, 0, 0, 0, 0, 0, 0, 0])
  let validParent = not hasParent or raw[4] != 0 or raw[4 .. 12] == newSeq[byte](9)
  raw.add(f.takeBytes(32))
  let prefix = f.takeByte
  raw.add(if prefix < 192: 0'u8 else: prefix)
  raw.add(f.takePrivateKey)
  let private = Bip32PrivateKey.checkParse(encodeBase58Check(raw), xprvVersion)
  if not validParent:
    doAssert private.error == HdError.ExtendedKeyParent
  elif raw[45] != 0 or not isPrivateKey(raw.toOpenArray(46, 77)):
    doAssert private.error == HdError.InvalidKey
  else:
    doAssert private.isOk

  for i, b in xpubVersion:
    raw[i] = b
  raw[45] = 2 + (prefix and 1)
  let public = Bip32PublicKey.checkParse(encodeBase58Check(raw), xpubVersion)
  if not validParent:
    doAssert public.error == HdError.ExtendedKeyParent
  elif public.isErr:
    doAssert public.error == HdError.InvalidKey # About half of all x coordinates
  private.isOk and public.isOk

proc fuzzWif*(data: openArray[byte]): bool =
  ## Whatever is accepted has one text form
  const version = 0x80'u8
  let decoded = decodeWif(text(data), version)
  if decoded.isOk:
    doAssert encodeWif(
      decoded.get().key.data, version, decoded.get().compressed) == text(data)

  var
    f = FuzzInput.init(data)
    raw = @[if f.takeBelow(8) == 0: f.takeByte else: version]
  raw.add(f.takePrivateKey)
  let suffix = f.takeByte
  if suffix < 100:
    raw.add(1)
  elif suffix > 200:
    # Not all of the input, as the conversion takes quadratic time
    raw.add(f.takeBytes(f.takeBelow(1000)))
  let
    text = encodeBase58Check(raw)
    res = decodeWif(text, version)
  if raw.len notin [33, 34] or raw.len == 34 and raw[33] != 1:
    doAssert res.error == WifError.Encoding
  elif raw[0] != version:
    doAssert res.error == WifError.Version
  elif not isPrivateKey(raw.toOpenArray(1, 32)):
    doAssert res.error == WifError.InvalidKey
  else:
    doAssert res.get().compressed == (raw.len == 34)
    doAssert encodeWif(res.get().key.data, version, res.get().compressed) == text
  res.isOk

proc fuzzBip85*(data: openArray[byte]): bool =
  ## All applications use the entropy for their path
  var f = FuzzInput.init(data)
  let
    root = Bip32PrivateKey.fromSeed(f.takeBytes(32)).get()
    index = f.takeUint32
    valid = not index.isHardened
    words = f.takeBelow(28)
    size = f.takeBelow(70)
    phrase = root.bip85Mnemonic(words, index)
    bytes = root.bip85Bytes(size, index)
    xprv = root.bip85Xprv(index)
  doAssert phrase.isOk == (valid and words in [12, 15, 18, 21, 24])
  doAssert bytes.isOk == (valid and size in 16 .. 64)
  doAssert xprv.isOk == valid
  if phrase.isOk:
    let entropy = root.bip85Entropy([39'u32, 0, uint32(words), index]).get()
    doAssert phrase.get().wordCount == words
    doAssert phrase.get().entropy.data == entropy.data.toOpenArray(0, words div 3 * 4 - 1)
  if bytes.isOk:
    let entropy = root.bip85Entropy([128169'u32, uint32(size), index]).get()
    doAssert bytes.get().data == entropy.data.toOpenArray(0, size - 1)
  valid

proc fuzzEth2*(data: openArray[byte]): bool =
  ## Raw text never crashes, valid paths have one canonical form, and a path does
  ## the same as its steps
  let raw = Eth2Path.parse(text(data))
  if raw.isOk:
    doAssert Eth2Path.parse($raw.get()).get() == raw.get()

  var f = FuzzInput.init(data)
  let master = Eth2PrivateKey.fromSeed(f.takeBytes(f.takeBelow(40) + 28))
  var
    path = "m"
    count = 0
    key: Eth2PrivateKey
    validPurpose = true
  if master.isOk:
    key = master.get()
  for i in 0 ..< f.takeBelow(6) + 1:
    let index = if i == 0 and f.takeByte < 200: 12381'u32 else: f.takeUint32
    if i == 0:
      validPurpose = index == 12381
    path.add("/" & $index)
    inc count
    if master.isOk:
      key = key.derive(index)
  let parsed = Eth2Path.parse(path)
  if not validPurpose:
    doAssert parsed.error == Eth2Error.PathPurpose
  elif count < 4:
    doAssert parsed.error == Eth2Error.PathTooShort
  else:
    doAssert $parsed.get() == path
    if master.isOk:
      doAssert master.get().derive(parsed.get()).get().data == key.data
  parsed.isOk and master.isOk
