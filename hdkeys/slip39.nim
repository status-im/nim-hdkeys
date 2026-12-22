# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Secret sharing as defined in
## [SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md).
##
## A secret, for example the seed of a wallet, is encrypted with a passphrase and
## split into groups of shares. Each share is a phrase of 20 or more words. To get
## the secret back, a given number of groups is needed, and in each of them a given
## number of members.
##
## There is no way to detect a wrong passphrase: it leads to another secret, not
## to an error.
##
## Secrets can have up to 64 bytes, like a BIP-39 seed. The specification has no
## upper limit.

from std/strutils import toLowerAscii
import
  results, stew/[arrayops, assign2, byteutils, endians2],
  ./private/[gf256, kdf, rs1024, slip39_words, wipe, wordtable],
  ./secrets

export results, secrets

type
  Slip39Error* {.pure.} = enum
    # Reading a share
    UnknownWord = "share has a word that is not in the wordlist"
    WordCount = "share has an invalid number of words"
    Checksum = "checksum of the share does not match"
    Padding = "share has padding bits that are not zero"
    GroupThreshold = "group threshold must be from 1 to the number of groups"
    # Combining shares
    NoShares = "no shares were given"
    DifferentBackups = "shares do not belong to the same backup"
    DifferentMemberThresholds = "shares of a group have different member thresholds"
    DuplicateMember = "different shares have the same group and member index"
    TooFewGroups = "shares of more groups are needed"
    TooManyGroups = "there are shares of more groups than needed"
    TooFewMembers = "more shares of a group are needed"
    TooManyMembers = "there are more shares of a group than needed"
    Digest = "shares do not fit together, at least one of them is wrong"
    # Encryption and decryption
    SecretLength = "secret must have an even number of bytes from 16 to 64"
    Passphrase = "passphrase must consist of printable ASCII characters"
    Identifier = "identifier must be less than 2^15"
    IterationExponent = "iteration exponent is outside of the allowed range"
    # Splitting
    NotExtendable = "encrypted secret is from a backup that cannot be split again"
    GroupCount = "there must be 1 to 16 groups"
    MemberCount = "a group must have 1 to 16 members"
    MemberThreshold = "member threshold must be from 1 to the number of members"
    SingleMember = "a group with member threshold 1 must have only one member"
    RandomSource = "random source failed"

  Slip39Share* = object
    ## A share with a valid checksum.
    identifier: uint16
    extendable: bool
    iterationExponent: int
    groupIndex, groupThreshold, groupCount: int
    memberIndex, memberThreshold: int
    value: SecretBytes

  EncryptedMasterSecret* = object
    ## The secret as it is split into shares. Any passphrase decrypts it.
    identifier: uint16
    extendable: bool
    iterationExponent: int
    value: SecretBytes

  Point = object
    x: byte
    y: SecretBytes

const
  radixBits = 10
  headerWords = 4
  checksumWords = 3
  minSecretLen = 16
  maxSecretLen = 64
  maxWords = headerWords + (maxSecretLen * 8 + radixBits - 1) div radixBits +
    checksumWords
  maxWordLen = slip39Wordlist.maxWordLen
  maxShareCount = 16
  maxExponent = 15
  digestLen = 4
  # Shares use the indices from 0 to 15
  digestIndex = 254'u8
  secretIndex = 255'u8

func identifier*(s: Slip39Share | EncryptedMasterSecret): uint16 =
  ## A random number that all shares of a backup have in common.
  s.identifier

func extendable*(s: Slip39Share | EncryptedMasterSecret): bool =
  ## Whether the encrypted secret can be split again. False for old backups.
  s.extendable

func iterationExponent*(s: Slip39Share | EncryptedMasterSecret): int =
  ## Decryption takes `10000 * 2^iterationExponent` rounds.
  s.iterationExponent

func groupIndex*(s: Slip39Share): int =
  ## The group of this share. The first one has index 0.
  s.groupIndex

func groupThreshold*(s: Slip39Share): int =
  ## The number of groups that are needed.
  s.groupThreshold

func groupCount*(s: Slip39Share): int =
  ## The number of groups that were made.
  s.groupCount

func memberIndex*(s: Slip39Share): int =
  ## The position of this share in its group. The first one has index 0.
  s.memberIndex

func memberThreshold*(s: Slip39Share): int =
  ## The number of shares that are needed from this group.
  s.memberThreshold

func `$`*(s: Slip39Share): string =
  ## Never shows the words. See `phrase`.
  "Slip39Share(identifier " & $s.identifier & ", group " & $s.groupIndex &
    ", member " & $s.memberIndex & ")"

func `$`*(ems: EncryptedMasterSecret): string =
  ## Never shows the content.
  "EncryptedMasterSecret(identifier " & $ems.identifier & ")"

func customization(extendable: bool): string =
  if extendable: "shamir_extendable" else: "shamir"

func find(word: openArray[char]): int =
  var lower: array[maxWordLen, char]
  if word.len > lower.len:
    return -1
  for i, c in word:
    lower[i] = toLowerAscii(c)
  let index = slip39Wordlist.find(lower.toOpenArray(0, word.len - 1))
  burn(lower)
  index

func parse*(T: type Slip39Share, mnemonic: string): Result[Slip39Share, Slip39Error] =
  ## Read a share. Any ASCII whitespace may separate the words, and letter case
  ## is ignored. Words must be complete.
  var
    words: array[maxWords, uint16]
    count = 0
  defer: burnObject(words)
  for (first, last) in mnemonic.words:
    if count == maxWords:
      return err(Slip39Error.WordCount)
    let index = find(mnemonic.toOpenArray(first, last))
    if index < 0:
      return err(Slip39Error.UnknownWord)
    words[count] = uint16(index)
    inc count

  # Secrets have a multiple of 16 bits, so the rest is padding
  let
    valueBits = (count - headerWords - checksumWords) * radixBits
    padding = valueBits mod 16
    size = valueBits div 16 * 2
  if size < minSecretLen or padding > 8:
    return err(Slip39Error.WordCount)

  let extendable = ((words[1] shr 4) and 1) == 1
  if rs1024(customization(extendable), words.toOpenArray(0, count - 1)) != 1:
    return err(Slip39Error.Checksum)

  let params = (int(words[2]) shl radixBits) or int(words[3])
  var share = Slip39Share(
    identifier: (words[0] shl 5) or (words[1] shr 5),
    extendable: extendable,
    iterationExponent: int(words[1] and 15),
    groupIndex: params shr 16,
    groupThreshold: ((params shr 12) and 15) + 1,
    groupCount: ((params shr 8) and 15) + 1,
    memberIndex: (params shr 4) and 15,
    memberThreshold: (params and 15) + 1,
    value: SecretBytes.init(size))
  if share.groupThreshold > share.groupCount:
    return err(Slip39Error.GroupThreshold)

  if (words[headerWords] shr (radixBits - padding)) != 0:
    return err(Slip39Error.Padding)
  var
    buffer = 0'u32
    bits = -padding
    n = 0
  for i in headerWords ..< count - checksumWords:
    buffer = (buffer shl radixBits) or words[i]
    bits += radixBits
    while bits >= 8:
      bits -= 8
      share.value.data[n] = byte((buffer shr bits) and 0xff)
      inc n
  ok(move(share))

func phrase*(s: Slip39Share): string =
  ## The words, for display or backup. Wiping the string is up to the caller.
  doAssert s.value.len > 0, "share was never assigned"
  let
    valueWords = (s.value.len * 8 + radixBits - 1) div radixBits
    count = headerWords + valueWords + checksumWords
    params = (s.groupIndex shl 16) or ((s.groupThreshold - 1) shl 12) or
      ((s.groupCount - 1) shl 8) or (s.memberIndex shl 4) or (s.memberThreshold - 1)
  var words: array[maxWords, uint16]
  defer: burnObject(words)
  words[0] = s.identifier shr 5
  words[1] = ((s.identifier and 31) shl 5) or (uint16(s.extendable) shl 4) or
    uint16(s.iterationExponent)
  words[2] = uint16(params shr radixBits)
  words[3] = uint16(params and 1023)
  var
    buffer = 0'u32
    bits = valueWords * radixBits - s.value.len * 8 # Padding
    n = headerWords
  for b in s.value.data:
    buffer = (buffer shl 8) or b
    bits += 8
    if bits >= radixBits:
      bits -= radixBits
      words[n] = uint16((buffer shr bits) and 1023)
      inc n
  let checksum = rs1024(
    customization(s.extendable), words.toOpenArray(0, count - 1)) xor 1
  for i in 0 ..< checksumWords:
    words[n + i] = uint16((checksum shr (radixBits * (2 - i))) and 1023)

  slip39Wordlist.phrase(words.toOpenArray(0, count - 1))

func interpolate(points: openArray[Point], x: byte): SecretBytes =
  ## The value at `x` of the polynomials through `points`, one for each byte. The
  ## indices are not secret, but the values are.
  ##
  ## Loops over secrets use indices, since `pairs` would copy each of them.
  var res = SecretBytes.init(points[0].y.len)
  for i in 0 ..< points.len:
    var numerator, denominator = 1'u8
    for j in 0 ..< points.len:
      if i != j:
        numerator = gfMul(numerator, x xor points[j].x)
        denominator = gfMul(denominator, points[i].x xor points[j].x)
    let factor = gfMul(numerator, gfInv(denominator))
    for k in 0 ..< res.len:
      res.data[k] = res.data[k] xor gfMul(factor, points[i].y.data[k])
  res

func digest(key, value: openArray[byte]): array[digestLen, byte] =
  var
    hmacKey: HmacKey[sha256]
    mac: Hmac[sha256]
    full: array[32, byte]
  hmacKey.init(key)
  mac.start(hmacKey)
  mac.update(value)
  mac.finish(full)
  hmacKey.clear()
  let res = array[digestLen, byte].initCopyFrom(full)
  burn(full)
  res

func recoverValue(
    points: var openArray[Point]): Result[SecretBytes, Slip39Error] =
  ## Combine exactly as many points as needed. A single one is moved out.
  if points.len == 1:
    return ok(move(points[0].y))
  let
    value = points.interpolate(secretIndex)
    check = points.interpolate(digestIndex)
  if digest(check.data.toOpenArray(digestLen, check.len - 1), value.data) !=
      check.data.toOpenArray(0, digestLen - 1):
    return err(Slip39Error.Digest)
  ok(value)

proc splitValue(
    value: sink SecretBytes, threshold, count: int, rng: RandomSource
): Result[seq[SecretBytes], Slip39Error] =
  var points: seq[Point]
  if threshold > 1:
    # The order of the random values is the one of the reference implementation
    for x in 0 ..< threshold - 2:
      points.add(Point(x: byte(x), y: SecretBytes.init(value.len)))
      if rng == nil or not rng(points[x].y.data):
        return err(Slip39Error.RandomSource)
    var check = SecretBytes.init(value.len)
    if rng == nil or not rng(check.data.toOpenArray(digestLen, check.len - 1)):
      return err(Slip39Error.RandomSource)
    check.data.toOpenArray(0, digestLen - 1).assign(
      digest(check.data.toOpenArray(digestLen, check.len - 1), value.data))
    points.add(Point(x: digestIndex, y: move(check)))
  points.add(Point(x: secretIndex, y: value))
  var shares = newSeqOfCap[SecretBytes](count)
  for x in 0 ..< count:
    shares.add(points.interpolate(byte(x)))
  ok(move(shares))

func recover*(
    shares: openArray[Slip39Share]): Result[EncryptedMasterSecret, Slip39Error] =
  ## Combine shares. Needs exactly as many groups and members as the thresholds
  ## say. A share that is given more than once counts once.
  if shares.len == 0:
    return err(Slip39Error.NoShares)
  var
    groups: array[maxShareCount, seq[int]] # Positions of the shares to use
    groupCount = 0
  for i in 0 ..< shares.len:
    template share: untyped = shares[i]
    if share.identifier != shares[0].identifier or
        share.extendable != shares[0].extendable or
        share.iterationExponent != shares[0].iterationExponent or
        share.groupThreshold != shares[0].groupThreshold or
        share.groupCount != shares[0].groupCount or
        share.value.len != shares[0].value.len:
      return err(Slip39Error.DifferentBackups)
    let g = share.groupIndex
    if groups[g].len == 0:
      inc groupCount
    var repeated = false
    for j in groups[g]:
      if shares[j].memberThreshold != share.memberThreshold:
        return err(Slip39Error.DifferentMemberThresholds)
      if shares[j].memberIndex == share.memberIndex:
        if shares[j].value != share.value:
          return err(Slip39Error.DuplicateMember)
        repeated = true
    if not repeated:
      groups[g].add(i)

  if groupCount < shares[0].groupThreshold:
    return err(Slip39Error.TooFewGroups)
  if groupCount > shares[0].groupThreshold:
    return err(Slip39Error.TooManyGroups)
  for members in groups:
    if members.len > 0:
      if members.len < shares[members[0]].memberThreshold:
        return err(Slip39Error.TooFewMembers)
      if members.len > shares[members[0]].memberThreshold:
        return err(Slip39Error.TooManyMembers)

  var groupPoints: seq[Point]
  for g, members in groups:
    if members.len > 0:
      var points: seq[Point]
      for i in members:
        points.add(Point(x: byte(shares[i].memberIndex), y: shares[i].value))
      groupPoints.add(Point(x: byte(g), y: ? recoverValue(points)))
  ok(EncryptedMasterSecret(
    identifier: shares[0].identifier,
    extendable: shares[0].extendable,
    iterationExponent: shares[0].iterationExponent,
    value: ? recoverValue(groupPoints)))

func crypt(
    ems: EncryptedMasterSecret, passphrase: string, rounds: array[4, byte]
): SecretBytes =
  ## A Feistel network. Decryption is the same with the rounds in reverse order.
  let
    half = ems.value.len div 2
    prefix =
      if ems.extendable: newSeq[byte]()
      else: "shamir".toBytes & @(ems.identifier.toBytesBE)
  var
    left = SecretBytes.init(ems.value.data.toOpenArray(0, half - 1))
    right = SecretBytes.init(ems.value.data.toOpenArray(half, 2 * half - 1))
    password = SecretBytes.init(1 + passphrase.len)
    salt = SecretBytes.init(prefix.len + half)
    key = SecretBytes.init(half)
  password.data.toOpenArray(1, passphrase.len).assign(
    passphrase.toOpenArrayByte(0, passphrase.high))
  salt.data.toOpenArray(0, prefix.high).assign(prefix)
  for round in rounds:
    password.data[0] = round
    salt.data.toOpenArray(prefix.len, salt.len - 1).assign(right.data)
    sha256.pbkdf2(password.data, salt.data, 2500 shl ems.iterationExponent, key.data)
    for i in 0 ..< half:
      left.data[i] = left.data[i] xor key.data[i]
    swap(left, right)
  var res = SecretBytes.init(2 * half)
  res.data.toOpenArray(0, half - 1).assign(right.data)
  res.data.toOpenArray(half, 2 * half - 1).assign(left.data)
  res

func decrypt*(
    ems: EncryptedMasterSecret, passphrase: string, maxIterationExponent = 8
): Result[SecretBytes, Slip39Error] =
  ## The secret. A wrong passphrase gives another secret and not an error.
  ##
  ## The shares say how much work this is, up to 327 million rounds. The limit
  ## protects from shares that were made to waste time.
  if ems.value.len == 0: # A variable that was never assigned
    return err(Slip39Error.SecretLength)
  if ems.iterationExponent > maxIterationExponent:
    return err(Slip39Error.IterationExponent)
  ok(ems.crypt(passphrase, [3'u8, 2, 1, 0]))

func encrypt*(
    secret: openArray[byte], passphrase: string, identifier: uint16,
    iterationExponent = 1): Result[EncryptedMasterSecret, Slip39Error] =
  ## Encrypt a secret, so that it can be split. The identifier should be random.
  ## It lets people see which shares belong together.
  ##
  ## Trezor devices cannot recover secrets of more than 32 bytes.
  if secret.len < minSecretLen or secret.len > maxSecretLen or secret.len mod 2 != 0:
    return err(Slip39Error.SecretLength)
  for c in passphrase:
    if c notin {' ' .. '~'}:
      return err(Slip39Error.Passphrase)
  if identifier >= 1'u16 shl 15:
    return err(Slip39Error.Identifier)
  if iterationExponent notin 0 .. maxExponent:
    return err(Slip39Error.IterationExponent)
  var ems = EncryptedMasterSecret(
    identifier: identifier,
    extendable: true,
    iterationExponent: iterationExponent,
    value: SecretBytes.init(secret))
  ems.value = ems.crypt(passphrase, [0'u8, 1, 2, 3])
  ok(move(ems))

proc split*(
    ems: EncryptedMasterSecret, groupThreshold: int,
    groups: openArray[tuple[threshold, count: int]], rng: RandomSource
): Result[seq[seq[Slip39Share]], Slip39Error] =
  ## Make the shares of each group. `groupThreshold` groups will be needed, and
  ## `threshold` of the `count` shares in each of them. For a plain scheme such as
  ## 2 of 3, use one group: `ems.split(1, [(2, 3)], rng)`. See `phrase` for the words.
  ##
  ## A secret from `recover` can be split again if the backup is extendable. Its
  ## old shares stay valid, but cannot be combined with the new ones. As both have
  ## the same identifier, it is better to encrypt the secret again with a new one.
  if not ems.extendable:
    # The identifier is a part of the encryption, so the flag cannot be changed
    return err(Slip39Error.NotExtendable)
  if groups.len notin 1 .. maxShareCount:
    return err(Slip39Error.GroupCount)
  if groupThreshold notin 1 .. groups.len:
    return err(Slip39Error.GroupThreshold)
  for (threshold, count) in groups:
    if count notin 1 .. maxShareCount:
      return err(Slip39Error.MemberCount)
    if threshold notin 1 .. count:
      return err(Slip39Error.MemberThreshold)
    if threshold == 1 and count > 1:
      return err(Slip39Error.SingleMember)

  var groupValues = ? splitValue(ems.value, groupThreshold, groups.len, rng)
  var shares = newSeq[seq[Slip39Share]](groups.len)
  for g, (threshold, count) in groups:
    var values = ? splitValue(move(groupValues[g]), threshold, count, rng)
    for m in 0 ..< count:
      shares[g].add(Slip39Share(
        identifier: ems.identifier,
        extendable: true,
        iterationExponent: ems.iterationExponent,
        groupIndex: g,
        groupThreshold: groupThreshold,
        groupCount: groups.len,
        memberIndex: m,
        memberThreshold: threshold,
        value: move(values[m])))
  ok(move(shares))

proc splitSecret*(
    secret: openArray[byte], passphrase: string, groupThreshold: int,
    groups: openArray[tuple[threshold, count: int]], rng: RandomSource,
    iterationExponent = 1): Result[seq[seq[Slip39Share]], Slip39Error] =
  ## Encrypt a secret with a random identifier and split it. See `encrypt` and
  ## `split`.
  var identifier: array[2, byte]
  if rng == nil or not rng(identifier):
    return err(Slip39Error.RandomSource)
  let ems = ? encrypt(
    secret, passphrase, uint16.fromBytesBE(identifier) and 0x7fff,
    iterationExponent)
  ems.split(groupThreshold, groups, rng)

func recoverSecret*(
    mnemonics: openArray[string], passphrase: string, maxIterationExponent = 8
): Result[SecretBytes, Slip39Error] =
  ## Read shares, combine them and decrypt the secret. See `recover` and
  ## `decrypt`.
  var shares: seq[Slip39Share]
  for mnemonic in mnemonics:
    shares.add(? Slip39Share.parse(mnemonic))
  (? shares.recover()).decrypt(passphrase, maxIterationExponent)
