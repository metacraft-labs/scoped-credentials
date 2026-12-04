## Telling a JSON string from a number std/json holds as one.
##
## `std/json`'s `parseJson` turns an integer literal outside the 64-bit range
## (and a number literal `parseFloat` cannot read) into a node of kind
## `JString` holding the literal's digits, flagged with a private
## `isUnquoted` field so that `$` writes it back without quotes
## (https://nim-lang.org/docs/json.html#parseJson%2Cstring). Its kind is
## `JString`, so a reader that tests only the kind takes the number
## `99999999999999999999` for the string `"99999999999999999999"`: a registry
## entry, a canonical entry or a token claim that RFC 8259 says holds a number
## where a string is required would be read as valid. Every member this
## package reads as a string reads it through `isJsonString`, and RFC 8785
## (`jcs.nim`) serializes such a node as the number it is.
##
## `isUnquoted` is not exported, so the flag is read through `$`, which
## writes a real string quoted and a raw number bare. Only a string that
## could be a number literal (one beginning with `-` or a digit) pays for
## that.

import std/json

proc isRawNumber*(n: JsonNode): bool =
  ## Whether `n` is a number literal `std/json` holds as a `JString`.
  if n.isNil or n.kind != JString:
    return false
  let s = n.getStr
  if s.len == 0 or s[0] notin {'-', '0' .. '9'}:
    return false
  ($n)[0] != '"'

proc isJsonString*(n: JsonNode): bool =
  ## Whether `n` is a JSON string: a `JString` that was written quoted.
  not n.isNil and n.kind == JString and not n.isRawNumber
