## JSON Canonicalization Scheme, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785).
##
## The semantics serialize canonical scope entries with RFC 8785 wherever a
## digest is taken (`docs/semantics.md` §2.2). This library takes one for the
## key under which a consumption store counts an entry's calls, and compares
## `request_digest` members with it, so two spellings of one JSON value
## (member order, number spelling, escapes) are one value.
##
## The rules implemented, by RFC 8785 section:
##
## - §3.2.2.2 strings: `"` and `\` escaped, U+0000 to U+001F as `\b \t \n
##   \f \r` or `\u00hh` in lower case, everything else literal UTF-8;
## - §3.2.2.3 numbers: the ECMAScript `Number.prototype.toString` spelling of
##   the IEEE 754 double the number denotes
##   (https://tc39.es/ecma262/#sec-numeric-types-number-tostring); NaN and the
##   infinities are refused;
## - §3.2.3 object members sorted by the UTF-16 code units of their names.
##
## A string that is not valid UTF-8 is refused (RFC 8785 §3.2.2.2 works on
## Unicode code points, which an invalid byte sequence does not denote).

import std/[algorithm, json, math, strutils, unicode]
import ./jsonvalues

type JcsError* = object of ValueError
  ## The value cannot be canonicalized: invalid UTF-8, or a number that is
  ## not finite.

proc utf16Units(s: string): seq[uint16] =
  ## The UTF-16 code units of `s`, for RFC 8785 §3.2.3's member order.
  for r in s.runes:
    let c = int32(r)
    if c >= 0x10000:
      let v = c - 0x10000
      result.add uint16(0xD800 + (v shr 10))
      result.add uint16(0xDC00 + (v and 0x3FF))
    else:
      result.add uint16(c)

proc cmpUtf16(a, b: string): int =
  let ua = utf16Units(a)
  let ub = utf16Units(b)
  for i in 0 ..< min(ua.len, ub.len):
    if ua[i] != ub[i]:
      return cmp(ua[i], ub[i])
  cmp(ua.len, ub.len)

proc addString(o: var string, s: string) =
  if validateUtf8(s) != -1:
    raise newException(JcsError, "a string is not valid UTF-8")
  o.add '"'
  for c in s:
    case c
    of '"':
      o.add "\\\""
    of '\\':
      o.add "\\\\"
    of '\b':
      o.add "\\b"
    of '\t':
      o.add "\\t"
    of '\n':
      o.add "\\n"
    of '\f':
      o.add "\\f"
    of '\r':
      o.add "\\r"
    of '\0' .. '\x07', '\x0B', '\x0E' .. '\x1F':
      o.add "\\u00"
      o.add toHex(ord(c), 2).toLowerAscii
    else:
      o.add c
  o.add '"'

proc esNumber*(x: float): string =
  ## ECMAScript `Number::toString(x)` for a finite double: the shortest digit
  ## string that round-trips (`$x` in Nim is shortest-round-trip), laid out by
  ## the ECMAScript rules for where the decimal point and the exponent go.
  if x.isNaN or x.classify in {fcInf, fcNegInf}:
    raise newException(JcsError, "RFC 8785 refuses NaN and the infinities")
  if x == 0.0:
    return "0" # -0 too (ECMA-262: "If x is -0, return "0"")
  if x < 0.0:
    return "-" & esNumber(-x)
  # Decompose Nim's shortest round-trip spelling into digits and an exponent.
  let r = $x
  var mant = r
  var exp10 = 0
  let ePos = r.find({'e', 'E'})
  if ePos >= 0:
    mant = r[0 ..< ePos]
    exp10 = parseInt(r[ePos + 1 .. ^1])
  var digits = ""
  var pointPos = -1
  for c in mant:
    if c == '.':
      pointPos = digits.len
    else:
      digits.add c
  if pointPos < 0:
    pointPos = digits.len
  # Strip leading zeros (adjusting the point) and trailing zeros.
  var lead = 0
  while lead < digits.len - 1 and digits[lead] == '0':
    inc lead
  digits = digits[lead .. ^1]
  pointPos -= lead
  var trail = digits.len
  while trail > 1 and digits[trail - 1] == '0':
    dec trail
  digits = digits[0 ..< trail]
  # ECMA-262 names: k digits, value = 0.d1d2..dk * 10^n.
  let k = digits.len
  let n = pointPos + exp10
  if k <= n and n <= 21:
    result = digits & repeat('0', n - k)
  elif 0 < n and n <= 21:
    result = digits[0 ..< n] & "." & digits[n .. ^1]
  elif -6 < n and n <= 0:
    result = "0." & repeat('0', -n) & digits
  else:
    let e = n - 1
    let sign = if e < 0: "-" else: "+"
    if k == 1:
      result = digits & "e" & sign & $abs(e)
    else:
      result = digits[0 .. 0] & "." & digits[1 .. ^1] & "e" & sign & $abs(e)

proc addCanonical(o: var string, n: JsonNode) =
  case n.kind
  of JNull:
    o.add "null"
  of JBool:
    o.add(if n.getBool: "true" else: "false")
  of JInt:
    # A JSON number is an IEEE 754 double under RFC 8785; an integer inside
    # the exactly representable range keeps its decimal spelling.
    # Compared without `abs`, which overflows on the lowest int64.
    let i = n.getBiggestInt
    if i >= -(1'i64 shl 53) and i <= (1'i64 shl 53):
      o.add $i
    else:
      o.add esNumber(float(i))
  of JFloat:
    o.add esNumber(n.getFloat)
  of JString:
    if n.isRawNumber:
      # A number literal std/json could not hold as an int64 or a float
      # (jsonvalues.nim). RFC 8785 §3.2.2.3 serializes every number as the
      # IEEE 754 double it denotes, so it is written as one, never quoted:
      # quoting it would make `99999999999999999999` and
      # `"99999999999999999999"` canonicalize alike.
      let x =
        try:
          parseFloat(n.getStr)
        except ValueError:
          raise newException(JcsError, "a number literal is not a double: " & n.getStr)
      o.add esNumber(x)
    else:
      o.addString(n.getStr)
  of JArray:
    o.add '['
    var first = true
    for e in n:
      if not first:
        o.add ','
      first = false
      o.addCanonical(e)
    o.add ']'
  of JObject:
    var keys: seq[string]
    for k in n.keys:
      keys.add k
    keys.sort(cmpUtf16)
    o.add '{'
    var first = true
    for k in keys:
      if not first:
        o.add ','
      first = false
      o.addString(k)
      o.add ':'
      o.addCanonical(n[k])
    o.add '}'

proc canonicalJson*(n: JsonNode): string {.raises: [JcsError].} =
  ## The RFC 8785 serialization of `n`.
  if n.isNil:
    raise newException(JcsError, "no value to canonicalize")
  try:
    result.addCanonical(n)
  except JcsError as e:
    raise e
  except CatchableError as e:
    raise newException(JcsError, e.msg)
