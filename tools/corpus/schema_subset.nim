## A JSON Schema validator for the subset of draft 2020-12 that the corpus's
## schemas use (https://json-schema.org/draft/2020-12/json-schema-validation).
##
## The schemas are the corpus's normative formats, and they must stay readable
## by any off-the-shelf draft 2020-12 validator a port already has. They are
## therefore written in a declared subset of the vocabulary (listed in
## `SupportedKeywords` and in `schemas/README.md`), and this validator refuses
## a schema that uses anything else: `profileProblems` reports every keyword
## outside the subset and every `pattern` the matcher cannot compile, so an
## unsupported keyword can never be silently ignored, which would accept
## instances the schema means to refuse.
##
## `$ref` resolves within a document (`#/$defs/x`) and across the schema
## files of one directory (`canonical-entry.schema.json#/$defs/action`).

import std/[json, os, sets, strutils, tables, unicode, math, algorithm]
import ./miniregex

const SupportedKeywords* = [
  "$schema", "$id", "$ref", "$defs", "$comment", "title", "description", "type", "enum",
  "const", "properties", "required", "additionalProperties", "items", "minItems",
  "maxItems", "uniqueItems", "minLength", "maxLength", "pattern", "minimum", "maximum",
  "minProperties", "propertyNames", "oneOf", "anyOf", "allOf", "not", "if", "then",
  "else",
]

type
  SchemaStore* = object ## Every `*.schema.json` of one directory, by file name.
    dir*: string
    docs*: Table[string, JsonNode]
    regexes: Table[string, Regex]

  SchemaLoadError* = object of CatchableError

proc loadSchemaStore*(dir: string): SchemaStore =
  ## Loads every `*.schema.json` in `dir`. Raises `SchemaLoadError` when one
  ## does not parse, so a broken schema is never treated as an empty one.
  result.dir = dir
  var names: seq[string]
  for path in walkFiles(dir / "*.schema.json"):
    names.add path
  names.sort()
  if names.len == 0:
    raise newException(SchemaLoadError, "no *.schema.json files in " & dir)
  for path in names:
    try:
      result.docs[extractFilename(path)] = parseFile(path)
    except CatchableError as e:
      raise newException(SchemaLoadError, "cannot parse " & path & ": " & e.msg)

proc regexFor(store: var SchemaStore, pattern: string): Regex =
  if pattern notin store.regexes:
    store.regexes[pattern] = compileRegex(pattern)
  store.regexes[pattern]

proc isRawNumber(n: JsonNode): bool =
  ## Whether `n` is a number literal std/json holds as a `JString`: an
  ## integer outside the 64-bit range, which `parseJson` keeps as its digits
  ## in a `JString` flagged (privately) to be written back unquoted. Its kind
  ## alone would make `99999999999999999999` a string. `$` writes a real
  ## string quoted and such a number bare. The verifier package has the same
  ## test (nim/src/scoped_credentials/jsonvalues.nim); this tooling depends on
  ## the standard library only.
  if n.kind != JString:
    return false
  let s = n.getStr
  s.len > 0 and s[0] in {'-', '0' .. '9'} and ($n)[0] != '"'

proc jsonEqual*(a, b: JsonNode): bool =
  ## Equality as JSON Schema defines it for `enum`, `const` and `uniqueItems`:
  ## numbers by value (1 equals 1.0), objects regardless of member order.
  if a.kind in {JInt, JFloat} and b.kind in {JInt, JFloat}:
    return a.getFloat == b.getFloat
  if a.isRawNumber or b.isRawNumber:
    # A number beyond the 64-bit range equals another such number of the
    # same spelling, and never a string or a number std/json could hold.
    return a.isRawNumber and b.isRawNumber and a.getStr == b.getStr
  if a.kind != b.kind:
    return false
  case a.kind
  of JNull:
    true
  of JBool:
    a.getBool == b.getBool
  of JString:
    a.getStr == b.getStr
  of JArray:
    if a.len != b.len:
      return false
    for i in 0 ..< a.len:
      if not jsonEqual(a[i], b[i]):
        return false
    true
  of JObject:
    if a.len != b.len:
      return false
    for key, value in a:
      if not b.hasKey(key) or not jsonEqual(value, b[key]):
        return false
    true
  of JInt, JFloat:
    false # unreachable: handled above

proc typeMatches(instance: JsonNode, typeName: string): bool =
  case typeName
  of "null":
    instance.kind == JNull
  of "boolean":
    instance.kind == JBool
  of "string":
    instance.kind == JString and not instance.isRawNumber
  of "array":
    instance.kind == JArray
  of "object":
    instance.kind == JObject
  of "number":
    instance.kind in {JInt, JFloat} or instance.isRawNumber
  of "integer":
    instance.kind == JInt or
      (instance.kind == JFloat and instance.getFloat == floor(instance.getFloat)) or
      (instance.isRawNumber and instance.getStr.find({'.', 'e', 'E'}) < 0)
  else:
    false

proc resolvePointer(doc: JsonNode, pointer: string): JsonNode =
  ## RFC 6901 JSON Pointer; nil when it does not resolve.
  result = doc
  if pointer.len == 0:
    return
  if not pointer.startsWith("/"):
    return nil
  for raw in pointer[1 ..^ 1].split('/'):
    let token = raw.replace("~1", "/").replace("~0", "~")
    if result.kind == JObject and result.hasKey(token):
      result = result[token]
    elif result.kind == JArray and token.len > 0 and token.allCharsInSet(Digits):
      let i = parseInt(token)
      if i >= result.len:
        return nil
      result = result[i]
    else:
      return nil

proc resolveRef(store: SchemaStore, currentDoc, reference: string): (string, JsonNode) =
  ## Returns the document name the target lives in and the target schema.
  let hashAt = reference.find('#')
  let docName =
    if hashAt == 0:
      currentDoc
    elif hashAt < 0:
      reference
    else:
      reference[0 ..< hashAt]
  let pointer =
    if hashAt < 0:
      ""
    else:
      reference[hashAt + 1 ..^ 1]
  if docName notin store.docs:
    return (docName, nil)
  (docName, resolvePointer(store.docs[docName], pointer))

proc validateAt(
  store: var SchemaStore,
  instance, schema: JsonNode,
  docName, path: string,
  errors: var seq[string],
)

proc isValid(
    store: var SchemaStore, instance, schema: JsonNode, docName: string
): bool =
  var scratch: seq[string]
  store.validateAt(instance, schema, docName, "", scratch)
  scratch.len == 0

proc validateAt(
    store: var SchemaStore,
    instance, schema: JsonNode,
    docName, path: string,
    errors: var seq[string],
) =
  let where = if path.len == 0: "(root)" else: path
  if schema.kind == JBool:
    if not schema.getBool:
      errors.add where & ": no value is allowed here"
    return
  if schema.kind != JObject:
    errors.add where & ": schema is not an object (in " & docName & ")"
    return

  if schema.hasKey("$ref"):
    let (targetDoc, target) = store.resolveRef(docName, schema["$ref"].getStr)
    if target.isNil:
      errors.add where & ": unresolvable $ref " & schema["$ref"].getStr
    else:
      store.validateAt(instance, target, targetDoc, path, errors)

  if schema.hasKey("type"):
    let t = schema["type"]
    var names: seq[string]
    if t.kind == JString:
      names.add t.getStr
    else:
      for x in t:
        names.add x.getStr
    var ok = false
    for n in names:
      if typeMatches(instance, n):
        ok = true
    if not ok:
      errors.add where & ": expected type " & names.join(" or ") & ", got " &
        $instance.kind
      return

  if schema.hasKey("enum"):
    var found = false
    for option in schema["enum"]:
      if jsonEqual(option, instance):
        found = true
    if not found:
      errors.add where & ": " & $instance & " is not one of " & $schema["enum"]

  if schema.hasKey("const") and not jsonEqual(schema["const"], instance):
    errors.add where & ": expected " & $schema["const"] & ", got " & $instance

  case instance.kind
  of JString:
    if instance.isRawNumber:
      # A number beyond the 64-bit range: its bounds are compared through
      # the double it denotes, which orders it correctly against the
      # schemas' small bounds; the string keywords do not apply to it.
      try:
        let v = parseFloat(instance.getStr)
        if schema.hasKey("minimum") and v < schema["minimum"].getFloat:
          errors.add where & ": below the minimum " & $schema["minimum"]
        if schema.hasKey("maximum") and v > schema["maximum"].getFloat:
          errors.add where & ": above the maximum " & $schema["maximum"]
      except ValueError:
        errors.add where & ": " & instance.getStr &
          " is not a number this validator reads"
    else:
      let s = instance.getStr
      if schema.hasKey("minLength") and s.runeLen < schema["minLength"].getInt:
        errors.add where & ": shorter than " & $schema["minLength"].getInt
      if schema.hasKey("maxLength") and s.runeLen > schema["maxLength"].getInt:
        errors.add where & ": longer than " & $schema["maxLength"].getInt
      if schema.hasKey("pattern"):
        let pat = schema["pattern"].getStr
        if not store.regexFor(pat).search(s):
          errors.add where & ": " & escapeJson(s) & " does not match /" & pat & "/"
  of JInt, JFloat:
    let v = instance.getFloat
    if schema.hasKey("minimum") and v < schema["minimum"].getFloat:
      errors.add where & ": below the minimum " & $schema["minimum"]
    if schema.hasKey("maximum") and v > schema["maximum"].getFloat:
      errors.add where & ": above the maximum " & $schema["maximum"]
  of JArray:
    if schema.hasKey("minItems") and instance.len < schema["minItems"].getInt:
      errors.add where & ": fewer than " & $schema["minItems"].getInt & " items"
    if schema.hasKey("maxItems") and instance.len > schema["maxItems"].getInt:
      errors.add where & ": more than " & $schema["maxItems"].getInt & " items"
    if schema.hasKey("uniqueItems") and schema["uniqueItems"].getBool:
      block unique:
        for i in 0 ..< instance.len:
          for j in i + 1 ..< instance.len:
            if jsonEqual(instance[i], instance[j]):
              errors.add where & ": items " & $i & " and " & $j & " are equal"
              break unique
    if schema.hasKey("items"):
      for i in 0 ..< instance.len:
        store.validateAt(instance[i], schema["items"], docName, path & "/" & $i, errors)
  of JObject:
    if schema.hasKey("minProperties") and instance.len < schema["minProperties"].getInt:
      errors.add where & ": fewer than " & $schema["minProperties"].getInt & " members"
    if schema.hasKey("required"):
      for r in schema["required"]:
        if not instance.hasKey(r.getStr):
          errors.add where & ": missing required member '" & r.getStr & "'"
    let props =
      if schema.hasKey("properties"):
        schema["properties"]
      else:
        newJObject()
    for key, value in instance:
      let childPath = path & "/" & key
      if schema.hasKey("propertyNames"):
        store.validateAt(
          %key, schema["propertyNames"], docName, childPath & " (name)", errors
        )
      if props.hasKey(key):
        store.validateAt(value, props[key], docName, childPath, errors)
      elif schema.hasKey("additionalProperties"):
        let extra = schema["additionalProperties"]
        if extra.kind == JBool and not extra.getBool:
          errors.add where & ": member '" & key & "' is not allowed"
        else:
          store.validateAt(value, extra, docName, childPath, errors)
  else:
    discard

  if schema.hasKey("allOf"):
    for sub in schema["allOf"]:
      store.validateAt(instance, sub, docName, path, errors)
  if schema.hasKey("anyOf"):
    var any = false
    for sub in schema["anyOf"]:
      if store.isValid(instance, sub, docName):
        any = true
        break
    if not any:
      errors.add where & ": matches none of anyOf"
  if schema.hasKey("oneOf"):
    var matching = 0
    var firstErrors: seq[string]
    for sub in schema["oneOf"]:
      var sink: seq[string]
      store.validateAt(instance, sub, docName, path, sink)
      if sink.len == 0:
        inc matching
      elif firstErrors.len == 0 or sink.len < firstErrors.len:
        firstErrors = sink
    if matching != 1:
      errors.add where & ": matches " & $matching & " of oneOf (exactly one required)" &
      (
        if matching == 0 and firstErrors.len > 0: "; closest: " & firstErrors.join("; ")
        else: ""
      )
  if schema.hasKey("not") and store.isValid(instance, schema["not"], docName):
    errors.add where & ": matches a schema it must not match"
  if schema.hasKey("if"):
    if store.isValid(instance, schema["if"], docName):
      if schema.hasKey("then"):
        store.validateAt(instance, schema["then"], docName, path, errors)
    elif schema.hasKey("else"):
      store.validateAt(instance, schema["else"], docName, path, errors)

proc validate*(
    store: var SchemaStore, instance: JsonNode, reference: string
): seq[string] =
  ## Validates `instance` against the schema `reference` names
  ## (`registry-entry.schema.json`, or with a fragment); returns the problems
  ## found, empty when valid.
  let docName =
    if '#' in reference:
      reference[0 ..< reference.find('#')]
    else:
      reference
  let (targetDoc, target) = store.resolveRef(docName, reference)
  if target.isNil:
    return @["unresolvable schema reference " & reference]
  store.validateAt(instance, target, targetDoc, "", result)

proc profileProblems*(store: var SchemaStore): seq[string] =
  ## Every keyword outside `SupportedKeywords`, every `pattern` outside the
  ## matcher's subset, and every `$ref` that does not resolve, in every schema.
  let supported = toHashSet(SupportedKeywords)
  var pending: seq[(string, string, JsonNode)]
  for name, doc in store.docs:
    pending.add (name, "", doc)
  while pending.len > 0:
    let (docName, path, schema) = pending.pop()
    let where = docName & "#" & path
    if schema.kind == JBool:
      continue
    if schema.kind != JObject:
      result.add where & ": a schema must be an object or a boolean"
      continue
    for key, value in schema:
      if key notin supported:
        result.add where & ": unsupported keyword '" & key & "'"
      case key
      of "properties", "$defs":
        for sub, subSchema in value:
          pending.add (docName, path & "/" & key & "/" & sub, subSchema)
      of "additionalProperties", "items", "propertyNames", "not", "if", "then", "else":
        pending.add (docName, path & "/" & key, value)
      of "allOf", "anyOf", "oneOf":
        for i in 0 ..< value.len:
          pending.add (docName, path & "/" & key & "/" & $i, value[i])
      of "pattern":
        try:
          discard store.regexFor(value.getStr)
        except RegexError as e:
          result.add where & ": " & e.msg
      of "$ref":
        let (_, target) = store.resolveRef(docName, value.getStr)
        if target.isNil:
          result.add where & ": unresolvable $ref " & value.getStr
      else:
        discard
