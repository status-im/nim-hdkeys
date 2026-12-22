# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  ../../hdkeys/bip38, ../../hdkeys/encoding/base58,
  ./fuzzing_helpers

const formats = [
  [1'u8, 0x42, 0xc0], [1'u8, 0x42, 0xe0], [1'u8, 0x43, 0x00],
  [1'u8, 0x43, 0x04], [1'u8, 0x43, 0x20], [1'u8, 0x43, 0x24]]

func expectedError(s: string): Bip38Error =
  let raw = seq[byte].decodeBase58Check(s).valueOr:
    return
      if error == Base58Error.Checksum: Bip38Error.Checksum
      else: Bip38Error.Encoding
  if raw.len != 39 or raw[0] != 1 or raw[1] notin [0x42'u8, 0x43]:
    return Bip38Error.Encoding
  if [raw[0], raw[1], raw[2]] notin formats:
    return Bip38Error.Flags
  # BIP-38 promises this for all valid texts
  doAssert s.len == 58 and s[0] == '6' and s[1] == 'P'
  doAssert encodeBase58Check(raw) == s
  Bip38Error.InvalidUtf8

proc checkText(s: string): bool =
  # Scrypt is too slow for fuzzing, so the passphrase is one that is rejected
  # after all checks of the text
  let error = decryptBip38(s, "\xff").error
  doAssert error == expectedError(s)
  error == Bip38Error.InvalidUtf8

proc fuzzBip38*(data: openArray[byte]): bool =
  ## Exactly the texts with a valid format get past the checks
  discard checkText(text(data))

  var
    f = FuzzInput.init(data)
    raw: seq[byte]
  let choice = f.takeBelow(formats.len + 2)
  if choice < formats.len:
    raw.add(formats[choice])
    raw.add(f.takeBytes(36))
  else:
    raw.add(f.takeBytes(f.takeBelow(60)))
  var s = encodeBase58Check(raw)
  result = checkText(s)

  # One wrong character is noticed, except by a chance of 2^-32
  if s.len > 0:
    let
      i = f.takeBelow(s.len)
      c = char(f.takeByte)
    if s[i] != c:
      s[i] = c
      doAssert not checkText(s)
