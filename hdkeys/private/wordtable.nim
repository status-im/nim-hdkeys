# hdkeys
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at http://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at http://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Word lookup shared by all phrase formats. Each format wraps it in its own
## type, so that a list cannot be passed to the wrong format.

from std/strutils import Whitespace
import std/algorithm, nimcrypto/sha2, stew/byteutils

type WordTable*[N: static int] = object
  text: string ## All words, each followed by a newline
  starts: array[N + 1, uint16] ## Offset of each word in `text`
  sorted: array[N, uint16] ## Word numbers in byte order of the words
  longest: int ## Length of the longest word

template word*[N: static int](t: WordTable[N], i: int): openArray[char] =
  ## Word number `i`, without a copy.
  t.text.toOpenArray(int(t.starts[i]), int(t.starts[i + 1]) - 2)

func maxWordLen*(t: WordTable): int =
  doAssert t.longest > 0, "wordlist was never assigned"
  t.longest

func cmpBytes(a, b: openArray[char]): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

func find*[N: static int](t: WordTable[N], word: openArray[char]): int =
  ## Number of the word, or -1.
  doAssert t.longest > 0, "wordlist was never assigned"
  var
    lo = 0
    hi = N - 1
  while lo <= hi:
    let
      mid = (lo + hi) div 2
      i = int(t.sorted[mid])
      c = cmpBytes(t.word(i), word)
    if c == 0:
      return i
    if c < 0:
      lo = mid + 1
    else:
      hi = mid - 1
  -1

func phrase*(
    t: WordTable, indices: openArray[uint16], space = " "): string =
  ## The words with these numbers. The string never grows, since that would leave
  ## parts of it in memory. The same goes for a variable instead of `result`,
  ## which would be copied with refc.
  result = newStringOfCap(indices.len * (t.maxWordLen + space.len))
  for i, index in indices:
    if i > 0:
      result.add(space)
    for c in t.word(int(index)):
      result.add(c)

iterator words*(text: string): tuple[first, last: int] =
  ## Position of each word. Any ASCII whitespace separates words.
  var pos = 0
  while true:
    while pos < text.len and text[pos] in Whitespace:
      inc pos
    if pos == text.len:
      break
    let first = pos
    while pos < text.len and text[pos] notin Whitespace:
      inc pos
    yield (first, pos - 1)

func countWords*(text: string): int =
  var count = 0
  for _ in text.words:
    inc count
  count

func sha256Hex*(text: string): string =
  var
    ctx: sha256
    digest: array[32, byte]
  ctx.init()
  ctx.update(text.toOpenArrayByte(0, text.high))
  discard ctx.finish(digest)
  toHex(digest)

func initWordTable*(N: static int, text, hash: string): WordTable[N] =
  ## For use at compile time. `text` has one word per line and must have the
  ## given hash, which protects the lists against accidental changes.
  doAssert text.len <= int(high(uint16)), "wordlist too long"
  doAssert sha256Hex(text) == hash, "wordlist was changed"
  var
    starts: array[N + 1, uint16]
    n = 0
  for i, c in text:
    if c == '\n':
      inc n
      doAssert n <= N, "too many words"
      starts[n] = uint16(i + 1)
  doAssert n == N and int(starts[N]) == text.len, "wrong number of words"

  var order = newSeq[tuple[word: string, i: int]](N)
  for i in 0 ..< N:
    order[i] = (text[int(starts[i]) .. int(starts[i + 1]) - 2], i)
  order.sort(proc(a, b: tuple[word: string, i: int]): int = cmp(a.word, b.word))
  var
    sorted: array[N, uint16]
    longest = 0
  for i in 0 ..< N:
    doAssert order[i].word.len > 0, "empty word"
    doAssert i == 0 or order[i - 1].word != order[i].word, "duplicate word"
    sorted[i] = uint16(order[i].i)
    longest = max(longest, order[i].word.len)
  WordTable[N](text: text, starts: starts, sorted: sorted, longest: longest)

func initKeyTable*[N: static int](keys: array[N, string]): WordTable[N] =
  ## For use at compile time. Fails if two keys are the same.
  var text: string
  for key in keys:
    text.add(key)
    text.add('\n')
  initWordTable(N, text, sha256Hex(text))
