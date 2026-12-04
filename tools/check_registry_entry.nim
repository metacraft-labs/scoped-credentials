## `scoped-credentials-check-registry`: the registry checker.
##
## Checks one or more vocabulary registry entries (docs/semantics.md §2.8)
## against `schemas/registry-entry.schema.json` and the cross-member rule a
## schema cannot state, and prints every problem. A service runs it on the
## entry it is about to publish; the corpus's tests run the same checks
## through `corpus.registryEntryProblems`.
##
## Usage: scoped-credentials-check-registry [--schemas DIR] FILE...
##
## Without `--schemas`, the schemas are looked up beside the installed
## executable (`../share/scoped-credentials/schemas`), then in `schemas/` of
## the current directory. Exit status: 0 when every entry is valid, 1 when one
## is refused, 2 on a usage or input error.

import std/[json, os, strutils]
import ./corpus/corpus

proc defaultSchemaDir(): string =
  let installed = getAppDir() / ".." / "share" / "scoped-credentials" / "schemas"
  if dirExists(installed):
    return installed
  if dirExists("schemas"):
    return "schemas"
  ""

proc run(args: seq[string]): int =
  var schemaDir = ""
  var files: seq[string]
  var i = 0
  while i < args.len:
    let a = args[i]
    if a == "--schemas":
      if i + 1 >= args.len:
        stderr.writeLine "--schemas needs a directory"
        return 2
      schemaDir = args[i + 1]
      i += 2
      continue
    if a.startsWith("--schemas="):
      schemaDir = a["--schemas=".len ..^ 1]
    elif a in ["-h", "--help"]:
      echo "usage: scoped-credentials-check-registry [--schemas DIR] FILE..."
      return 0
    else:
      files.add a
    inc i
  if files.len == 0:
    stderr.writeLine "usage: scoped-credentials-check-registry [--schemas DIR] FILE..."
    return 2
  if schemaDir.len == 0:
    schemaDir = defaultSchemaDir()
  if schemaDir.len == 0 or not fileExists(schemaDir / "registry-entry.schema.json"):
    stderr.writeLine "cannot find registry-entry.schema.json; pass --schemas DIR"
    return 2
  var store: SchemaStore
  try:
    store = loadSchemaStore(schemaDir)
  except SchemaLoadError as e:
    stderr.writeLine e.msg
    return 2
  result = 0
  for f in files:
    var entry: JsonNode
    try:
      entry = parseFile(f)
    except CatchableError as e:
      stderr.writeLine f & ": cannot parse: " & e.msg
      return 2
    let (stage, problems) = store.registryEntryProblems(entry)
    if problems.len == 0:
      echo f & ": valid"
    else:
      result = 1
      for p in problems:
        echo f & ": refused by the " & stage & ": " & p

when isMainModule:
  quit(run(commandLineParams()))
