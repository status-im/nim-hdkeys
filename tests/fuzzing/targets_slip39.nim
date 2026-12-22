# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

from std/strutils import split
import
  ../../hdkeys/slip39, ../../hdkeys/private/[rs1024, slip39_words, wordtable],
  ./fuzzing_helpers

func mnemonic(words: openArray[uint16]): string =
  for i, word in words:
    if i > 0:
      result.add(' ')
    for c in slip39Wordlist.word(int(word)):
      result.add(c)

func setChecksum(words: var openArray[uint16]) =
  let
    extendable = ((words[1] shr 4) and 1) == 1
    size = words.len
  for i in 1 .. 3:
    words[size - i] = 0
  let checksum = rs1024(
    if extendable: "shamir_extendable" else: "shamir", words) xor 1
  for i in 1 .. 3:
    words[size - i] = uint16((checksum shr (10 * (i - 1))) and 1023)

func takeShare(f: var FuzzInput): seq[uint16] =
  ## Words with a valid length and checksum and arbitrary content
  let
    size = 16 + 2 * f.takeBelow(25)
    valueWords = (size * 8 + 9) div 10
  result = newSeq[uint16](valueWords + 7)
  for i in 0 ..< valueWords + 4:
    result[i] = uint16(f.takeBelow(1024))
  if f.takeBelow(8) != 0:
    # Without this, few inputs would have valid padding
    result[4] = result[4] and (1023'u16 shr (valueWords * 10 - size * 8))
  result.setChecksum()

proc fuzzSlip39Share*(data: openArray[byte]): bool =
  ## Raw text never crashes, and valid shares have one canonical form
  let raw = Slip39Share.parse(text(data))
  if raw.isOk:
    doAssert Slip39Share.parse(raw[].phrase).get() == raw[]

  var f = FuzzInput.init(data)
  let
    words = f.takeShare()
    share = Slip39Share.parse(words.mnemonic)
  if share.isErr:
    doAssert share.error in {Slip39Error.GroupThreshold, Slip39Error.Padding}
    return false
  doAssert share[].phrase == words.mnemonic

  # The code detects any three wrong words. This does not apply to word 1, which
  # selects the variant of the checksum.
  var changed = words
  for _ in 0 .. f.takeBelow(3):
    var i = f.takeBelow(words.len - 1)
    if i >= 1:
      inc i
    changed[i] = changed[i] xor uint16(f.takeBelow(1024))
  if changed != words:
    doAssert Slip39Share.parse(changed.mnemonic).error == Slip39Error.Checksum
  true

proc recover(mnemonics: openArray[string]): Result[EncryptedMasterSecret, Slip39Error] =
  var shares: seq[Slip39Share]
  for mnemonic in mnemonics:
    shares.add(? Slip39Share.parse(mnemonic))
  shares.recover()

proc fuzzSlip39Set*(data: openArray[byte]): bool =
  ## Any subset with exactly as many shares as needed gives back the encrypted
  ## secret. Fewer shares and wrong shares are detected.
  var
    f = FuzzInput.init(data)
    single = f.takeShare()
  # Turn it into the only share of an extendable backup. Its value is the
  # encrypted secret.
  single[1] = single[1] or 16
  single[2] = 0
  single[3] = 0
  single.setChecksum()
  let ems = recover([single.mnemonic]).valueOr:
    doAssert error == Slip39Error.Padding
    return false

  var groups: seq[tuple[threshold, count: int]]
  for _ in 0 .. f.takeBelow(4):
    let threshold = 1 + f.takeBelow(4)
    groups.add((threshold, if threshold == 1: 1 else: threshold + f.takeBelow(3)))
  let groupThreshold = 1 + f.takeBelow(groups.len)
  proc random(data: var openArray[byte]): bool {.raises: [], gcsafe.} =
    for b in data.mitems:
      b = f.takeByte
    true
  let shares = ems.split(groupThreshold, groups, random).get()

  var
    chosen: seq[string]
    chosenGroup: seq[int]
  let firstGroup = f.takeBelow(groups.len)
  for i in 0 ..< groupThreshold:
    let
      g = (firstGroup + i) mod groups.len
      firstMember = f.takeBelow(groups[g].count)
    for j in 0 ..< groups[g].threshold:
      chosen.add(shares[g][(firstMember + j) mod groups[g].count].phrase)
      chosenGroup.add(g)
  doAssert recover(chosen).get() == ems

  let i = f.takeBelow(chosen.len)
  doAssert recover(chosen & chosen[i]).get() == ems
  var fewer = chosen
  fewer.delete(i)
  doAssert recover(fewer).error in {
    Slip39Error.NoShares, Slip39Error.TooFewGroups, Slip39Error.TooFewMembers}

  # Change the value of one share, but not the padding in word 4
  var words: seq[uint16]
  for word in chosen[i].split(' '):
    words.add(uint16(slip39Wordlist.find(word)))
  let w = 5 + f.takeBelow(words.len - 8)
  words[w] = words[w] xor uint16(1 + f.takeBelow(1023))
  chosen[i] = words.mnemonic
  doAssert recover(chosen).error == Slip39Error.Checksum
  words.setChecksum()
  chosen[i] = words.mnemonic
  let altered = recover(chosen)
  if groupThreshold > 1 or groups[chosenGroup[i]].threshold > 1:
    doAssert altered.error == Slip39Error.Digest
  else:
    # With a single share there is nothing to compare it with
    doAssert altered.get() != ems
  true
