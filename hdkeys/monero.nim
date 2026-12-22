# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Keys and addresses of Monero. The curve code is included.
##
## A wallet has a spend key and a view key. The view key finds incoming payments
## and is usually derived from the spend key.
##
## Wallets do not agree on how to get the spend key from a seed, so there is one
## function for each way. The same phrase opens different wallets with them:
##
## - `MoneroWallet.fromTrezorSeed` here
## - `MoneroWallet.fromLedgerSeed` in `hdkeys/monero/ledger`
## - the official wallet has phrases of its own, see `hdkeys/monero/phrase25` and
##   `hdkeys/monero/polyseed`

import
  results, stew/[assign2, endians2],
  ./curves/ed,
  ./encoding/monero_base58,
  ./private/ed25519/[group, scalar],
  ./private/wipe,
  ./[hdkey, secrets]

export results, secrets

type
  MoneroError* {.pure.} = enum
    KeyLength = "key must have 32 bytes"
    SpendKey = "not a valid spend key"
    ViewKey = "view key must be greater than 0 and less than the group order"
    PublicKey = "public key is not a point of the prime-order group"
    WatchOnly = "a watch-only wallet has no spend key"
    SeedLength = "seed must have 16 to 64 bytes"
    AccountNumber = "account number must be less than 2^31"
    AddressEncoding = "text is not a Monero address"
    AddressChecksum = "checksum of the address does not match"
    AddressNetwork = "address is for another network"

  MoneroNetwork* {.pure.} = enum
    Mainnet
    Testnet
    Stagenet

  MoneroAddressKind* {.pure.} = enum
    Standard
    Integrated ## Standard address and payment ID in one text
    Subaddress

  MoneroAddress* = object
    publicSpendKey*, publicViewKey*: array[32, byte]
    case kind*: MoneroAddressKind
    of MoneroAddressKind.Integrated:
      paymentId*: array[8, byte]
    of MoneroAddressKind.Standard, MoneroAddressKind.Subaddress:
      discard

  MoneroWallet* = object
    spend: SecretBytes ## Has length 0 in a watch-only wallet
    view: SecretBytes
    publicSpend, publicView: array[32, byte]

const prefixes: array[MoneroNetwork, array[MoneroAddressKind, byte]] = [
  # Less than 128, so each is a single byte in the format for numbers that
  # Monero uses
  [18'u8, 19, 42],
  [53'u8, 54, 63],
  [24'u8, 25, 36],
]

func isValidPublicKey(key: openArray[byte]): bool =
  var point: GeP3
  geFromBytes(point, key).isOk and geIsInSubgroup(point)

func publicKey(secret: openArray[byte]): array[32, byte] =
  var
    point: GeP3
    res: array[32, byte]
  geScalarMultBase(point, secret)
  geToBytes(res, point)
  burnObject(point)
  res

func isWatchOnly*(w: MoneroWallet): bool =
  w.spend.len == 0

func spendKey*(w: MoneroWallet): Result[SecretBytes, MoneroError] =
  if w.isWatchOnly:
    return err(MoneroError.WatchOnly)
  ok(w.spend)

func viewKey*(w: MoneroWallet): lent SecretBytes =
  w.view

func publicSpendKey*(w: MoneroWallet): array[32, byte] =
  w.publicSpend

func publicViewKey*(w: MoneroWallet): array[32, byte] =
  w.publicView

func `$`*(w: MoneroWallet): string =
  ## Never shows the keys.
  if w.isWatchOnly: "MoneroWallet(watch-only)" else: "MoneroWallet"

func readSpendKey(key: openArray[byte]): Result[SecretBytes, MoneroError] =
  # The official wallet reduces spend keys from any source
  if key.len != 32:
    return err(MoneroError.KeyLength)
  var res = SecretBytes.init(key)
  scReduce32(res.data)
  if scIsZero(res.data):
    return err(MoneroError.SpendKey)
  ok(move(res))

func readViewKey(key: openArray[byte]): Result[SecretBytes, MoneroError] =
  if key.len != 32:
    return err(MoneroError.KeyLength)
  if scIsZero(key) or not scIsReduced(key):
    return err(MoneroError.ViewKey)
  ok(SecretBytes.init(key))

func fromKeys*(
    T: type MoneroWallet, spendKey, viewKey: openArray[byte]
): Result[MoneroWallet, MoneroError] =
  ## A wallet with a view key that is not derived from the spend key.
  var wallet = MoneroWallet(
    spend: ? readSpendKey(spendKey), view: ? readViewKey(viewKey))
  wallet.publicSpend = publicKey(wallet.spend.data)
  wallet.publicView = publicKey(wallet.view.data)
  ok(move(wallet))

func fromSpendKey*(
    T: type MoneroWallet, key: openArray[byte]
): Result[MoneroWallet, MoneroError] =
  ## A wallet as the official software creates it.
  let spend = ? readSpendKey(key)
  var view = SecretBytes.init(32)
  hashToScalar(view.data, spend.data)
  MoneroWallet.fromKeys(spend.data, view.data)

func watchOnly*(
    T: type MoneroWallet, viewKey, publicSpendKey: openArray[byte]
): Result[MoneroWallet, MoneroError] =
  ## A wallet that has all addresses and finds payments, but cannot spend them.
  if publicSpendKey.len != 32:
    return err(MoneroError.KeyLength)
  var wallet = MoneroWallet(view: ? readViewKey(viewKey))
  if not isValidPublicKey(publicSpendKey):
    return err(MoneroError.PublicKey)
  wallet.publicSpend.assign(publicSpendKey)
  wallet.publicView = publicKey(wallet.view.data)
  ok(move(wallet))

func trezorKey(
    seed: openArray[byte], account: uint32
): Result[ExtPrivateKey[Ed25519], MoneroError] =
  # Apart from `fromTrezorSeed` because functions with a `type` parameter are
  # generic. Callers of those would have to import the functions of the curve.
  if account.isHardened:
    return err(MoneroError.AccountNumber)
  let
    path = HdPath.init(
      [hardened(44), hardened(128), hardened(account)], absolute = true)
      .expect("path has 3 levels")
    master = ExtPrivateKey[Ed25519].fromSeed(seed).valueOr:
      return err(MoneroError.SeedLength)
  ok(master.derive(path).expect("ed25519 has no invalid keys"))

func fromTrezorSeed*(
    T: type MoneroWallet, seed: openArray[byte], account: uint32
): Result[MoneroWallet, MoneroError] =
  ## The wallet that a Trezor derives from a BIP-39 or SLIP-39 seed. The first
  ## account has number 0.
  let key = ? trezorKey(seed, account)
  MoneroWallet.fromSpendKey(key.data)

func encode*(a: MoneroAddress, net: MoneroNetwork): string =
  const unassigned = default(array[32, byte])
  doAssert a.publicSpendKey != unassigned and a.publicViewKey != unassigned,
    "address was never assigned"
  var data = @[prefixes[net][a.kind]]
  data.add(a.publicSpendKey)
  data.add(a.publicViewKey)
  if a.kind == MoneroAddressKind.Integrated:
    data.add(a.paymentId)
  encodeMoneroBase58Check(data)

func parse*(
    T: type MoneroAddress, s: string, net: MoneroNetwork
): Result[MoneroAddress, MoneroError] =
  let data = decodeMoneroBase58Check(s).valueOr:
    return err(
      if error == Base58Error.Checksum: MoneroError.AddressChecksum
      else: MoneroError.AddressEncoding)
  let prefix = prefixes[net].find(data[0])
  if prefix < 0:
    return err(MoneroError.AddressNetwork)
  let kind = MoneroAddressKind(prefix)
  if data.len != (if kind == MoneroAddressKind.Integrated: 73 else: 65):
    return err(MoneroError.AddressEncoding)

  var res = MoneroAddress(kind: kind)
  res.publicSpendKey.assign(data.toOpenArray(1, 32))
  res.publicViewKey.assign(data.toOpenArray(33, 64))
  if kind == MoneroAddressKind.Integrated:
    res.paymentId.assign(data.toOpenArray(65, 72))
  if not isValidPublicKey(res.publicSpendKey) or
      not isValidPublicKey(res.publicViewKey):
    return err(MoneroError.PublicKey)
  ok(res)

func subaddress(w: MoneroWallet, major, minor: uint32): MoneroAddress =
  const domain = "SubAddr\0"
  var
    data = SecretBytes.init(domain.len + 32 + 8)
    m = SecretBytes.init(32)
  data.data.toOpenArray(0, 7).assign(domain.toOpenArrayByte(0, 7))
  data.data.toOpenArray(8, 39).assign(w.view.data)
  data.data.toOpenArray(40, 43).assign(major.toBytesLE)
  data.data.toOpenArray(44, 47).assign(minor.toBytesLE)
  hashToScalar(m.data, data.data)

  # D = B + m * G
  var
    b, d: GeP3
    cached: GeCached
    sum: GeP1P1
    c: GeP2
  doAssert geFromBytes(b, w.publicSpend).isOk
  geScalarMultBase(d, m.data)
  geP3ToCached(cached, d)
  geAdd(sum, b, cached)
  geP1P1toP3(d, sum)
  # C = a * D
  geScalarMult(c, w.view.data, d)

  var address = MoneroAddress(kind: MoneroAddressKind.Subaddress)
  geToBytes(address.publicSpendKey, d)
  geToBytes(address.publicViewKey, c)
  burnObject(d)
  burnObject(cached)
  burnObject(sum)
  burnObject(c)
  address

func address*(
    w: MoneroWallet, net: MoneroNetwork, major = 0'u32, minor = 0'u32): string =
  ## The address with index `minor` of the account `major`. (0, 0) is the standard
  ## address, all others are subaddresses.
  let address =
    if major == 0 and minor == 0:
      MoneroAddress(
        kind: MoneroAddressKind.Standard,
        publicSpendKey: w.publicSpend,
        publicViewKey: w.publicView)
    else:
      w.subaddress(major, minor)
  address.encode(net)

func integratedAddress*(
    w: MoneroWallet, net: MoneroNetwork, paymentId: array[8, byte]): string =
  ## The standard address together with a payment ID, which tells the receiver
  ## what a payment is for.
  MoneroAddress(
    kind: MoneroAddressKind.Integrated,
    publicSpendKey: w.publicSpend,
    publicViewKey: w.publicView,
    paymentId: paymentId).encode(net)
