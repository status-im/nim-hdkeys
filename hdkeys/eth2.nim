# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Ethereum validator keys as in
## [EIP-2333](https://eips.ethereum.org/EIPS/eip-2333) and
## [EIP-2334](https://eips.ethereum.org/EIPS/eip-2334). Needs the package
## `blscurve`.

from std/strutils import split, startsWith
import
  results,
  ./curves/bls,
  ./secrets

export results, secrets

type
  Eth2Error* {.pure.} = enum
    SeedLength = "seed must have at least 32 bytes"
    PathSyntax = "path has a syntax error"
    PathNumber = "number in the path must be less than 2^32"
    PathPurpose = "path must start with m/12381"
    PathTooShort = "path must have at least four levels"
    PathTooLong = "path has more than 255 levels"
    NotMaster = "paths start at the master key"

  Eth2Path* = object
    ## A path such as `m/12381/3600/0/0/0`. Unlike in BIP-32 there are no
    ## hardened levels, and each level has 32 bits.
    indices: seq[uint32]

  Eth2PrivateKey* = object
    secret: SecretBytes
    master: bool

const
  purpose = 12381'u32
  coinType = 3600'u32
  minLevels = 4
  maxLevels = 255 ## As in BIP-32, since each level takes time

func withdrawalPath*(validator: uint32): Eth2Path =
  ## The path of the key that BLS withdrawal credentials refer to.
  Eth2Path(indices: @[purpose, coinType, validator, 0])

func signingPath*(validator: uint32): Eth2Path =
  ## The path of the key that a validator client uses.
  Eth2Path(indices: @[purpose, coinType, validator, 0, 0])

func parse*(T: type Eth2Path, s: string): Result[Eth2Path, Eth2Error] =
  if not s.startsWith("m/"):
    return err(Eth2Error.PathSyntax)
  var path: Eth2Path
  for level in s[2 .. ^1].split('/'):
    if level.len == 0:
      return err(Eth2Error.PathSyntax)
    var index = 0'u64
    for c in level:
      if c notin {'0' .. '9'}:
        return err(Eth2Error.PathSyntax)
      index = index * 10 + uint64(ord(c) - ord('0'))
      if index > high(uint32):
        return err(Eth2Error.PathNumber)
    if path.indices.len == maxLevels:
      return err(Eth2Error.PathTooLong)
    path.indices.add(uint32(index))
  if path.indices[0] != purpose:
    return err(Eth2Error.PathPurpose)
  if path.indices.len < minLevels:
    return err(Eth2Error.PathTooShort)
  ok(path)

func `$`*(path: Eth2Path): string =
  var res = "m"
  for index in path.indices:
    res.add('/')
    res.add($index)
  res

template data*(k: Eth2PrivateKey): openArray[byte] =
  ## The 32 bytes of the private key, the most significant one first, without a
  ## copy.
  k.secret.data

func `$`*(k: Eth2PrivateKey): string =
  ## Never shows the key.
  "Eth2PrivateKey"

func fromSeed*(
    T: type Eth2PrivateKey, seed: openArray[byte]
): Result[Eth2PrivateKey, Eth2Error] =
  ## The master key.
  var res = Eth2PrivateKey(secret: SecretBytes.init(32), master: true)
  if not blsMasterKey(seed, res.secret.data):
    return err(Eth2Error.SeedLength)
  ok(move(res))

func derive*(k: Eth2PrivateKey, index: uint32): Eth2PrivateKey =
  ## The child with this index.
  var res = Eth2PrivateKey(secret: k.secret)
  blsChildKey(res.secret.data, index)
  res

func derive*(k: Eth2PrivateKey, path: Eth2Path): Result[Eth2PrivateKey, Eth2Error] =
  if path.indices.len < minLevels: # A variable that was never assigned
    return err(Eth2Error.PathTooShort)
  if not k.master:
    return err(Eth2Error.NotMaster)
  var res = Eth2PrivateKey(secret: k.secret)
  for index in path.indices:
    blsChildKey(res.secret.data, index)
  ok(move(res))

func withdrawalKey*(
    k: Eth2PrivateKey, validator: uint32): Result[Eth2PrivateKey, Eth2Error] =
  k.derive(withdrawalPath(validator))

func signingKey*(
    k: Eth2PrivateKey, validator: uint32): Result[Eth2PrivateKey, Eth2Error] =
  k.derive(signingPath(validator))

func toPublic*(k: Eth2PrivateKey): array[48, byte] =
  ## The compressed public key.
  blsPublicKey(k.data)
