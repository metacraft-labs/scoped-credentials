## The Nim side of the .NET port's differential test.
##
## It reads one JSON document on standard input, `{"cases": [{"suite",
## "input"}, …]}`, where each case is shaped like a corpus vector's `input`
## (`docs/runner-contract.md` §3), decides every case with the
## `scoped_credentials` package exactly as the corpus runner does
## (`corpus_runner.actualFor`), and writes `{"results": [<answer>, …]}` to
## standard output, one answer per case in order. A case the package raises on
## answers `{"error": <message>}`, which the test reports as a mismatch rather
## than skipping.
##
## Usage: differential_decide [--corpus DIR] < cases.json > results.json

import std/[json, os]
import ./corpus_runner

proc main(): int =
  var corpusDir = currentSourcePath().parentDir.parentDir.parentDir
  let args = commandLineParams()
  if args.len == 2 and args[0] == "--corpus":
    corpusDir = args[1]
  elif args.len != 0:
    stderr.writeLine "usage: differential_decide [--corpus DIR] < cases.json"
    return 2
  let c =
    try:
      loadCorpus(corpusDir)
    except CatchableError as e:
      stderr.writeLine "cannot load the corpus at ", corpusDir, ": ", e.msg
      return 2
  let doc =
    try:
      parseJson(stdin.readAll())
    except CatchableError as e:
      stderr.writeLine "the cases are not JSON: ", e.msg
      return 2
  var results = newJArray()
  for item in doc["cases"]:
    try:
      results.add c.actualFor(item["suite"].getStr, item["input"])
    except CatchableError as e:
      results.add %*{"error": e.msg}
  stdout.write($(%*{"results": results}))
  stdout.write("\n")
  0

when isMainModule:
  quit(main())
