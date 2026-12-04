## A small backtracking regular-expression matcher for the `pattern` keyword
## of the corpus's JSON Schemas.
##
## Why not `std/re`: it loads PCRE at run time, so a built checker would fail
## wherever `libpcre` is not on the library path, and the corpus tooling is
## meant to need nothing beyond the Nim standard library. The schemas use a
## small, declared subset of ECMA-262 regular expressions (the dialect JSON
## Schema specifies for `pattern`,
## https://json-schema.org/draft/2020-12/json-schema-core#section-6.4), and
## this module implements exactly that subset. Anything outside it is refused
## when the pattern is compiled, so a schema cannot silently use a construct
## this matcher would get wrong. `schemas/README.md` lists the subset.
##
## Supported: literals; `.`; `^` and `$` (whole-input anchors); bracket
## classes with ranges and negation (ASCII only); the escapes `\d`, `\s`, `\w`
## and an escaped punctuation character; groups `( … )` and `(?: … )`;
## alternation `|`; the greedy quantifiers `*`, `+`, `?`, `{n}`, `{n,}` and
## `{n,m}`. Matching is over bytes: a non-ASCII literal (such as `§`) matches
## its UTF-8 bytes in order, and classes never contain non-ASCII characters.
##
## Semantics follow JSON Schema: `search` succeeds when the pattern matches
## anywhere in the input; patterns anchor themselves with `^` and `$`.

type
  NodeKind = enum
    nkChar
    nkAny
    nkClass
    nkStart
    nkEnd
    nkGroup
    nkRepeat

  Node = ref object
    case kind: NodeKind
    of nkChar:
      ch: char
    of nkAny, nkStart, nkEnd:
      discard
    of nkClass:
      members: set[char]
      negated: bool
    of nkGroup:
      alternatives: seq[seq[Node]]
    of nkRepeat:
      inner: Node
      minCount: int
      maxCount: int ## -1 for unbounded

  Regex* = object
    root: Node
    source*: string

  RegexError* = object of ValueError

const
  digitSet = {'0' .. '9'}
  spaceSet = {' ', '\t', '\n', '\r', '\v', '\f'}
  wordSet = {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_'}
  escapablePunctuation = {
    '.', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '\\', '/', '-', '^', '$',
    '"', ':', ';', '=', '#', '@', '&', '%', '!', ',', '<', '>', '~', '`', '\'',
  }

type Parser = object
  src: string
  pos: int

proc fail(p: Parser, msg: string) {.noreturn.} =
  raise newException(RegexError, msg & " at offset " & $p.pos & " in /" & p.src & "/")

proc atEnd(p: Parser): bool =
  p.pos >= p.src.len

proc peek(p: Parser): char =
  p.src[p.pos]

proc parseAlternatives(p: var Parser): seq[seq[Node]]

proc parseEscapeInClass(p: var Parser): set[char] =
  ## After a backslash inside a class.
  if p.atEnd:
    p.fail("dangling backslash")
  let c = p.peek
  inc p.pos
  case c
  of 'd':
    digitSet
  of 's':
    spaceSet
  of 'w':
    wordSet
  elif c in escapablePunctuation:
    {c}
  else:
    p.fail("unsupported escape \\" & c)

proc parseClass(p: var Parser): Node =
  ## After '['.
  result = Node(kind: nkClass)
  if not p.atEnd and p.peek == '^':
    result.negated = true
    inc p.pos
  var first = true
  while true:
    if p.atEnd:
      p.fail("unterminated character class")
    var c = p.peek
    if c == ']' and not first:
      inc p.pos
      break
    first = false
    var lowSet: set[char]
    var low: char
    var single = true
    if c == '\\':
      inc p.pos
      lowSet = p.parseEscapeInClass()
      if card(lowSet) != 1:
        single = false
      else:
        for x in lowSet:
          low = x
    else:
      if ord(c) >= 128:
        p.fail("non-ASCII character in a class")
      inc p.pos
      low = c
      lowSet = {c}
    # A range `a-z`, unless the '-' is the last character of the class.
    if single and not p.atEnd and p.peek == '-' and p.pos + 1 < p.src.len and
        p.src[p.pos + 1] != ']':
      inc p.pos
      var high = p.peek
      if high == '\\':
        inc p.pos
        let hs = p.parseEscapeInClass()
        if card(hs) != 1:
          p.fail("a class escape cannot end a range")
        for x in hs:
          high = x
      else:
        if ord(high) >= 128:
          p.fail("non-ASCII character in a class")
        inc p.pos
      if high < low:
        p.fail("reversed range")
      result.members = result.members + {low .. high}
    else:
      result.members = result.members + lowSet

proc parseNumber(p: var Parser): int =
  var digits = ""
  while not p.atEnd and p.peek in digitSet:
    digits.add p.peek
    inc p.pos
  if digits.len == 0:
    p.fail("expected a number in a quantifier")
  for d in digits:
    result = result * 10 + (ord(d) - ord('0'))
    if result > 10_000:
      p.fail("quantifier bound too large")

proc parseAtom(p: var Parser): Node =
  let c = p.peek
  case c
  of '(':
    inc p.pos
    if p.pos + 1 < p.src.len and p.src[p.pos] == '?':
      if p.src[p.pos + 1] == ':':
        p.pos += 2
      else:
        p.fail("unsupported group syntax")
    let alts = p.parseAlternatives()
    if p.atEnd or p.peek != ')':
      p.fail("unterminated group")
    inc p.pos
    Node(kind: nkGroup, alternatives: alts)
  of '[':
    inc p.pos
    p.parseClass()
  of '.':
    inc p.pos
    Node(kind: nkAny)
  of '^':
    inc p.pos
    Node(kind: nkStart)
  of '$':
    inc p.pos
    Node(kind: nkEnd)
  of '\\':
    inc p.pos
    if p.atEnd:
      p.fail("dangling backslash")
    let e = p.peek
    inc p.pos
    case e
    of 'd':
      Node(kind: nkClass, members: digitSet)
    of 's':
      Node(kind: nkClass, members: spaceSet)
    of 'w':
      Node(kind: nkClass, members: wordSet)
    elif e in escapablePunctuation:
      Node(kind: nkChar, ch: e)
    else:
      p.fail("unsupported escape \\" & e)
  of '*', '+', '?', '{':
    p.fail("quantifier with nothing to repeat")
  of ')', '|':
    p.fail("unexpected " & c)
  else:
    inc p.pos
    Node(kind: nkChar, ch: c)

proc parseQuantified(p: var Parser): Node =
  result = p.parseAtom()
  if p.atEnd:
    return
  var lo, hi: int
  case p.peek
  of '*':
    lo = 0
    hi = -1
    inc p.pos
  of '+':
    lo = 1
    hi = -1
    inc p.pos
  of '?':
    lo = 0
    hi = 1
    inc p.pos
  of '{':
    inc p.pos
    lo = p.parseNumber()
    hi = lo
    if not p.atEnd and p.peek == ',':
      inc p.pos
      if not p.atEnd and p.peek == '}':
        hi = -1
      else:
        hi = p.parseNumber()
    if p.atEnd or p.peek != '}':
      p.fail("unterminated quantifier")
    inc p.pos
    if hi != -1 and hi < lo:
      p.fail("quantifier maximum below minimum")
  else:
    return
  if result.kind in {nkStart, nkEnd}:
    p.fail("an anchor cannot be repeated")
  if not p.atEnd and p.peek in {'*', '+', '?', '{'}:
    p.fail("lazy, possessive and stacked quantifiers are not supported")
  result = Node(kind: nkRepeat, inner: result, minCount: lo, maxCount: hi)

proc parseSequence(p: var Parser): seq[Node] =
  while not p.atEnd and p.peek notin {'|', ')'}:
    result.add p.parseQuantified()

proc parseAlternatives(p: var Parser): seq[seq[Node]] =
  result.add p.parseSequence()
  while not p.atEnd and p.peek == '|':
    inc p.pos
    result.add p.parseSequence()

proc compileRegex*(pattern: string): Regex =
  ## Compiles `pattern`, refusing any construct outside the supported subset.
  var p = Parser(src: pattern, pos: 0)
  let alts = p.parseAlternatives()
  if not p.atEnd:
    p.fail("unbalanced ')'")
  Regex(root: Node(kind: nkGroup, alternatives: alts), source: pattern)

# Matching: continuation-passing backtracking. `k` is called with the position
# after a successful match of the current node, and decides whether the rest
# of the pattern matches from there.

type Cont = proc(pos: int): bool {.closure.}

proc matchNode(n: Node, s: string, pos: int, k: Cont): bool

proc matchSeq(nodes: seq[Node], idx: int, s: string, pos: int, k: Cont): bool =
  if idx == nodes.len:
    return k(pos)
  matchNode(
    nodes[idx],
    s,
    pos,
    proc(next: int): bool =
      matchSeq(nodes, idx + 1, s, next, k),
  )

proc matchRepeat(n: Node, s: string, pos, count: int, k: Cont): bool =
  # Greedy: try one more repetition first, then stop. A repetition that
  # consumes nothing ends the loop, so `(a*)*` cannot recurse forever.
  if n.maxCount == -1 or count < n.maxCount:
    let more = matchNode(
      n.inner,
      s,
      pos,
      proc(next: int): bool =
        next != pos and matchRepeat(n, s, next, count + 1, k),
    )
    if more:
      return true
  count >= n.minCount and k(pos)

proc matchNode(n: Node, s: string, pos: int, k: Cont): bool =
  case n.kind
  of nkChar:
    pos < s.len and s[pos] == n.ch and k(pos + 1)
  of nkAny:
    pos < s.len and s[pos] notin {'\n', '\r'} and k(pos + 1)
  of nkClass:
    pos < s.len and ((s[pos] in n.members) != n.negated) and k(pos + 1)
  of nkStart:
    pos == 0 and k(pos)
  of nkEnd:
    pos == s.len and k(pos)
  of nkGroup:
    for alt in n.alternatives:
      if matchSeq(alt, 0, s, pos, k):
        return true
    false
  of nkRepeat:
    matchRepeat(n, s, pos, 0, k)

proc search*(r: Regex, s: string): bool =
  ## True when the pattern matches somewhere in `s` (JSON Schema semantics).
  for start in 0 .. s.len:
    if matchNode(
      r.root,
      s,
      start,
      proc(p: int): bool =
        true,
    ):
      return true
  false
