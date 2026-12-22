# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Wordlists of Polyseed.

import ../../../private/[wipe, wordtable], ../../../wordlists/bip39_wordlist

export wordtable.maxWordLen, wordtable.word

type PolyseedWordlist* = object
  ## One of the wordlists of Polyseed. See `hdkeys/monero/wordlists/polyseed`.
  table*: WordTable[2048]
  keys: WordTable[2048] ## First letters of the words, if four are enough
  name*: string
  fourLetters: bool ## The first four letters of a word are enough
  accents: bool ## Has accents, which may be left out
  ideographicSpace*: bool ## Words are shown separated by U+3000

func isLetter(list: PolyseedWordlist, c: char): bool =
  ## Whether the character matters. Text is in NFKD, so accents are characters of
  ## their own.
  c < '\x80' or not list.accents

func firstLetters(
    list: PolyseedWordlist, word: openArray[char]
): tuple[letters: array[4, char], n: int] =
  # `result`, since a variable would leave a copy on the stack
  for c in word:
    if result.n < 4 and list.isLetter(c):
      result.letters[result.n] = c
      inc result.n

func init(
    T: type PolyseedWordlist, name: string, table: WordTable[2048],
    fourLetters, accents, ideographicSpace: bool): T =
  var list = PolyseedWordlist(
    table: table,
    name: name,
    fourLetters: fourLetters,
    accents: accents,
    ideographicSpace: ideographicSpace)
  if fourLetters:
    var keys: array[2048, string]
    for i, key in keys.mpairs:
      let first = list.firstLetters(table.word(i))
      for c in first.letters.toOpenArray(0, first.n - 1):
        key.add(c)
    list.keys = initKeyTable(keys)
  list

func init*(
    T: type PolyseedWordlist, name, text, sha256Hex: string,
    fourLetters = false, accents = false, ideographicSpace = false): T =
  ## For use at compile time.
  PolyseedWordlist.init(
    name, initWordTable(2048, text, sha256Hex), fourLetters, accents,
    ideographicSpace)

func init*(
    T: type PolyseedWordlist, list: Bip39Wordlist, fourLetters = false,
    accents = false): T =
  ## For use at compile time.
  PolyseedWordlist.init(
    list.name, list.table, fourLetters, accents, list.ideographicSpace)

func startsWith(list: PolyseedWordlist, full, word: openArray[char]): bool =
  ## Compare the letters only
  var i = 0
  for c in word:
    if list.isLetter(c):
      while i < full.len and not list.isLetter(full[i]):
        inc i
      if i == full.len or full[i] != c:
        return false
      inc i
  true

func find*(list: PolyseedWordlist, word: openArray[char]): int =
  ## Number of the word, or -1. `word` is in NFKD. If four letters are enough, it
  ## may be cut off anywhere after them, but extra letters are an error.
  if not list.fourLetters:
    return list.table.find(word)
  var first = list.firstLetters(word)
  let i = list.keys.find(first.letters.toOpenArray(0, first.n - 1))
  burn(first.letters)
  if i >= 0 and list.startsWith(list.table.word(i), word): i else: -1
