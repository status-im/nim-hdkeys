# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Wordlists of Monero's 25-word phrases.

from std/unicode import toLower
import ../../../private/[wipe, wordtable]

export wordtable.maxWordLen, wordtable.word, wordtable.find

type MoneroWordlist* = object
  ## One of the wordlists of the official Monero wallet. See
  ## `hdkeys/monero/wordlists/phrase25`.
  table*: WordTable[1626]
  keys: WordTable[1626]
    ## What the words are found by, in lower case: the first letters, or in the
    ## read-only list the whole word
  name*: string
  prefixLen: int ## In code points
  readOnly*: bool ## Different words can begin with the same `prefixLen` letters

func prefixSize(word: openArray[char], codePoints: int): int =
  ## Number of bytes of the first `codePoints` characters
  var count = 0
  for i, c in word:
    if (byte(c) and 0xc0) != 0x80:
      if count == codePoints:
        return i
      inc count
  word.len

template prefix*(list: MoneroWordlist, word: openArray[char]): openArray[char] =
  ## The part of a word that matters for the checksum.
  word.toOpenArray(0, prefixSize(word, list.prefixLen) - 1)

func init*(
    T: type MoneroWordlist, name, text, sha256Hex: string, prefixLen: int,
    readOnly = false): T =
  ## For use at compile time.
  let table = initWordTable(1626, text, sha256Hex)
  var keys: array[1626, string]
  for i, key in keys.mpairs:
    key = toLower(table.word(i))
    if not readOnly:
      key.setLen(prefixSize(key, prefixLen))
  MoneroWordlist(
    table: table,
    keys: initKeyTable(keys),
    name: name,
    prefixLen: prefixLen,
    readOnly: readOnly)

func find*(list: MoneroWordlist, word: openArray[char], whole = false): int =
  ## Number of the word, or -1. `word` has to be in lower case. The letters after
  ## the prefix are ignored unless `whole` is set, as in the official wallet.
  if list.readOnly:
    return list.keys.find(word)
  let i = list.keys.find(list.prefix(word))
  if i < 0 or not whole:
    return i
  var full = toLower(list.table.word(i))
  let isSame = full.toOpenArray(0, full.high) == word
  burn(full)
  if isSame: i else: -1
