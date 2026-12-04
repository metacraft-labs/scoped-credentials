## Loading the conformance corpus and checking it against its own rules.
##
## The rules are those of `docs/runner-contract.md` §2 and §6: every vector
## file validates against `schemas/vector-file.schema.json`, every identifier
## is unique and carries its suite's prefix, every vector names a section of
## `docs/semantics.md` and its rationale cites only sections that exist there,
## and the manifest's counts are the files' counts. Each check returns the
## problems it found as readable lines, empty when there are none, so a caller
## (the tests, or a port's CI) can print them all at once.

import std/[json, os, sets, strutils, tables, algorithm]
import ./schema_subset

export schema_subset

type
  Vector* = object
    suite*: string
    file*: string
    node*: JsonNode

  Corpus* = object
    root*: string
    manifest*: JsonNode
    files*: OrderedTable[string, JsonNode] ## suite name -> parsed file
    fixtures*: JsonNode ## vectors/fixtures/registries.json
    sections*: HashSet[string] ## section numbers of docs/semantics.md

const VectorSchema* = "vector-file.schema.json"

proc vectors*(c: Corpus): seq[Vector] =
  for suite, doc in c.files:
    if doc.kind == JObject and doc.hasKey("vectors") and doc["vectors"].kind == JArray:
      for v in doc["vectors"]:
        result.add Vector(suite: suite, file: suite & ".json", node: v)

proc statementSections*(path: string): HashSet[string] =
  ## Section numbers of the statement: `## 2. The scope grammar` gives "2",
  ## `### 2.1 The compact form` gives "2.1". Headings without a number are
  ## not citable.
  for line in lines(path):
    if not line.startsWith("#"):
      continue
    let text = line.strip(leading = true, trailing = false, chars = {'#'}).strip()
    var number = ""
    for ch in text:
      if ch in {'0' .. '9', '.'}:
        number.add ch
      else:
        break
    number = number.strip(chars = {'.'})
    if number.len > 0 and text.len > number.len and text[number.len] in {'.', ' '}:
      result.incl number

proc citedSections*(rationale: string): seq[string] =
  ## Every `§<number>` in a rationale, in order: the section sign followed by
  ## digits and dots, without a trailing dot (`§3.2.` at a sentence end is 3.2).
  const sign = "§"
  var at = rationale.find(sign)
  while at >= 0:
    var i = at + sign.len
    var number = ""
    while i < rationale.len and rationale[i] in {'0' .. '9', '.'}:
      number.add rationale[i]
      inc i
    number = number.strip(leading = false, chars = {'.'})
    if number.len > 0:
      result.add number
    at = rationale.find(sign, i)

proc loadCorpus*(root: string): Corpus =
  ## Reads the manifest, every suite file it names (and every other
  ## `vectors/*.json`, so an unlisted file is still checked), the fixtures and
  ## the statement's section numbers. Raises on a file that does not parse.
  result.root = root
  result.manifest = parseFile(root / "vectors" / "manifest.json")
  var names: seq[string]
  for path in walkFiles(root / "vectors" / "*.json"):
    let name = extractFilename(path)
    if name != "manifest.json":
      names.add name
  names.sort()
  for name in names:
    result.files[name.changeFileExt("")] = parseFile(root / "vectors" / name)
  result.fixtures = parseFile(root / "vectors" / "fixtures" / "registries.json")
  result.sections = statementSections(root / "docs" / "semantics.md")

proc schemaProblems*(c: Corpus, store: var SchemaStore): seq[string] =
  ## Every suite file against the vector schema, and the manifest against its own.
  for suite, doc in c.files:
    for e in store.validate(doc, VectorSchema):
      result.add "vectors/" & suite & ".json: " & e
    if doc.kind == JObject and doc.hasKey("suite") and doc["suite"].getStr != suite:
      result.add "vectors/" & suite & ".json: declares suite '" & doc["suite"].getStr &
        "'"
  for e in store.validate(c.manifest, "manifest.schema.json"):
    result.add "vectors/manifest.json: " & e

proc identityProblems*(vs: seq[Vector], sections: HashSet[string]): seq[string] =
  ## Unique identifiers with their suite's prefix; sections that exist; every
  ## citation in every rationale resolving to a section of the statement.
  var seen = initTable[string, string]()
  for v in vs:
    let id = v.node{"id"}.getStr
    let label = v.file & " " & (if id.len > 0: id else: "(no id)")
    if id.len == 0:
      result.add label & ": no identifier"
      continue
    if id in seen:
      result.add label & ": identifier already used in " & seen[id]
    else:
      seen[id] = v.file
    if not id.startsWith(v.suite & "-"):
      result.add label & ": identifier does not start with '" & v.suite & "-'"
    let section = v.node{"section"}.getStr
    if section notin sections:
      result.add label & ": section " & section &
        " is not a section of docs/semantics.md"
    let cites = citedSections(v.node{"rationale"}.getStr)
    if cites.len == 0:
      result.add label & ": rationale cites no section"
    for s in cites:
      if s notin sections:
        result.add label & ": rationale cites §" & s &
          ", which docs/semantics.md does not have"
    if section notin cites:
      result.add label & ": rationale does not cite its own section §" & section

proc manifestProblems*(c: Corpus): seq[string] =
  ## The manifest names exactly the suite files present, with their counts,
  ## and a total equal to their sum.
  let suites = c.manifest{"suites"}
  if suites.isNil or suites.kind != JObject:
    return @["vectors/manifest.json: no suites object"]
  var total = 0
  for suite, entry in suites:
    if suite notin c.files:
      result.add "manifest names suite '" & suite & "' but vectors/" & suite &
        ".json is missing"
      continue
    let actual = c.files[suite]{"vectors"}.len
    total += actual
    if entry{"count"}.getInt != actual:
      result.add "manifest counts " & $entry{"count"}.getInt & " vectors in " & suite &
        ", the file has " & $actual
    if entry{"file"}.getStr != suite & ".json":
      result.add "manifest names file '" & entry{"file"}.getStr & "' for suite " & suite
  for suite in c.files.keys:
    if not suites.hasKey(suite):
      result.add "vectors/" & suite & ".json is not in the manifest"
  if c.manifest{"total"}.getInt != total:
    result.add "manifest total " & $c.manifest{"total"}.getInt &
      " differs from the files' " & $total

proc referenceProblems*(c: Corpus): seq[string] =
  ## Registry names that are fixtures, and key-set names that are files.
  for v in c.vectors:
    let id = v.node{"id"}.getStr
    let inp = v.node{"input"}
    if inp.isNil:
      continue
    var registries: seq[JsonNode]
    if inp.hasKey("registry"):
      registries.add inp["registry"]
    if inp{"verifier"} != nil and inp["verifier"].hasKey("registry"):
      registries.add inp["verifier"]["registry"]
    for r in registries:
      for name in r:
        if not c.fixtures.hasKey(name.getStr):
          result.add id & ": registry '" & name.getStr &
            "' is not in vectors/fixtures/registries.json"
    let ks = inp{"key_set"}
    if ks != nil:
      for member in ["cached", "publisher"]:
        let n = ks{member}
        if n != nil and n.kind == JString and
            not fileExists(c.root / "keys" / n.getStr & ".jwks.json"):
          result.add id & ": key set '" & n.getStr & "' has no keys/" & n.getStr &
            ".jwks.json"

proc actionList*(store: SchemaStore): seq[string] =
  ## The eight stored actions, read from the canonical entry schema (the
  ## corpus's single list), plus the `write` input alias (§2.3).
  for a in store.docs["canonical-entry.schema.json"]["$defs"]["action"]["enum"]:
    result.add a.getStr
  result.add "write"

proc implicationProblems*(c: Corpus, actions: seq[string]): seq[string] =
  ## The implication suite holds every ordered pair of `actions` exactly once,
  ## and nothing else, so no pair is left to a port's default.
  let expected = actions.len * actions.len
  var seen = initTable[(string, string), string]()
  let known = toHashSet(actions)
  if "implication" notin c.files:
    return @["vectors/implication.json is missing"]
  for v in c.files["implication"]{"vectors"}:
    let held = v{"input"}{"held"}.getStr
    let required = v{"input"}{"required"}.getStr
    let id = v{"id"}.getStr
    if held notin known or required notin known:
      result.add id & ": (" & held & ", " & required &
        ") is not a pair of the action list"
      continue
    if (held, required) in seen:
      result.add id & ": pair (" & held & ", " & required & ") already in " &
        seen[(held, required)]
    else:
      seen[(held, required)] = id
  if seen.len != expected:
    result.add "implication suite has " & $seen.len & " distinct pairs; " & $actions.len &
      " actions need " & $expected
  for h in actions:
    for r in actions:
      if (h, r) notin seen:
        result.add "missing pair (held " & h & ", required " & r & ")"

proc registryEntryProblems*(
    store: var SchemaStore, entry: JsonNode
): (string, seq[string]) =
  ## The registry checker: the registry schema first, then the rule a schema
  ## cannot state (the entry lists its own authorization details type). Returns
  ## the stage that refused ("schema" or "checker") and the problems, or
  ## ("", @[]) for a valid entry.
  let schemaErrors = store.validate(entry, "registry-entry.schema.json")
  if schemaErrors.len > 0:
    return ("schema", schemaErrors)
  let own = "https://metacraft-labs.com/authz/" & entry["service"].getStr
  var listed = false
  for t in entry["authorization_details_types_supported"]:
    if t.getStr == own:
      listed = true
  if not listed:
    return ("checker", @["authorization_details_types_supported does not list " & own])
  ("", @[])

proc fixtureProblems*(c: Corpus, store: var SchemaStore): seq[string] =
  ## Every fixture registry entry passes the checker and is filed under its name.
  for name, entry in c.fixtures:
    let (stage, problems) = store.registryEntryProblems(entry)
    for p in problems:
      result.add "fixture " & name & " (" & stage & "): " & p
    if entry{"service"}.getStr != name:
      result.add "fixture " & name & " declares service '" & entry{"service"}.getStr &
        "'"
