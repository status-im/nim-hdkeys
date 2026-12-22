#!/usr/bin/env bash
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

# Builds small projects that depend on this package with and without its
# features, and checks which packages they get. Needs nimble 0.26 or later.
#
# Everything is built twice, because nimble up to 0.28.1 ignores features of a
# package from the second build on (fixed by nim-lang/nimble#1972). Consumers
# therefore list the package of the backend as well, as the README asks for.

set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/hdkeys.XXXXXX")
trap 'rm -rf "$work"' EXIT

consumer() { # name, requirements, module to import, wanted packages, unwanted packages
  local dir="$work/$1" home="$work/home_$1" pkg found
  mkdir -p "$dir" "$home"
  cd "$dir"
  cat > "$1.nimble" <<EOF
version = "0.1.0"
author = "test"
description = "test"
license = "MIT"
bin = @["$1"]
requires $2
EOF
  echo "import $3" > "$1.nim"

  HOME="$home" nimble develop -y --developFile:nimble.develop --add:"$repo"
  for build in 1 2; do
    HOME="$home" XDG_CACHE_HOME="$home/cache" nimble build -y --useSystemNim
    "./$1"
    rm "$1"
    found=$(ls "$home/.nimble/pkgs2")
    for pkg in $4; do
      grep -q "^$pkg-" <<< "$found" || { echo "$1, build $build: $pkg is missing"; exit 1; }
    done
    for pkg in $5; do
      ! grep -q "^$pkg-" <<< "$found" || { echo "$1, build $build: $pkg is not needed"; exit 1; }
    done
  done
  echo "$1: ok"
}

unset NIMBLE_DIR
consumer base '"hdkeys"' 'hdkeys, hdkeys/[bip44, coins, slip39]' "" "secp256k1 blscurve"
consumer secp '"hdkeys[secp256k1]", "secp256k1"' \
  'hdkeys, hdkeys/[addresses, bip32, bip38, bip85]' "secp256k1" "blscurve"
consumer bls '"hdkeys[bls12381]", "blscurve"' 'hdkeys/eth2' "blscurve" "secp256k1"
consumer ed '"hdkeys[ed25519]"' 'hdkeys/monero, hdkeys/monero/[phrase25, polyseed]' \
  "" "secp256k1 blscurve"
