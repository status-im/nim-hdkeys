# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Types and constants for ed25519, copied from nim-libp2p.
##
## SPDX-License-Identifier: Apache-2.0 OR MIT
## Copyright (c) Status Research & Development GmbH

type
  Fe* = array[10, int32]
    ## Field element, as limbs of 26 and 25 bits in turn, lowest first

  GeP2* = object ## Projective: x = X/Z, y = Y/Z
    x*, y*, z*: Fe

  GeP3* = object ## Extended: as before, and XY = ZT
    x*, y*, z*, t*: Fe

  GeP1P1* = object ## Completed: x = X/Z, y = Y/T
    x*, y*, z*, t*: Fe

  GePrecomp* = object ## Affine point, prepared for additions
    yplusx*, yminusx*, xy2d*: Fe

  GeCached* = object ## Any point, prepared for additions
    yplusx*, yminusx*, z*, t2d*: Fe

const
  CurveOrder* = [ # 2^252 + 27742317777372353535851937790883648493
    0xED'u8, 0xD3'u8, 0xF5'u8, 0x5C'u8, 0x1A'u8, 0x63'u8, 0x12'u8, 0x58'u8, 0xD6'u8,
    0x9C'u8, 0xF7'u8, 0xA2'u8, 0xDE'u8, 0xF9'u8, 0xDE'u8, 0x14'u8, 0x00'u8, 0x00'u8,
    0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8,
    0x00'u8, 0x00'u8, 0x00'u8, 0x00'u8, 0x10'u8,
  ]

  DConst* = [ # d = -121665/121666
    -10913610'i32, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719,
    -18696448, -12055116,
  ]

  D2Const* = [ # 2d
    -21827239'i32, -5839606, -30745221, 13898782, 229458, 15978800, -12551817, -6495438,
    29715968, 9444199,
  ]

  SqrTm1* = [ # sqrt(-1)
    -32595792'i32, -7943725, 9377950, 3500415, 12389472, -272473, -25146209, -2005654,
    326686, 11406482,
  ]
