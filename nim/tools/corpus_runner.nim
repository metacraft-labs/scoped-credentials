## The Nim port's corpus runner (`docs/runner-contract.md`).
##
## It reads every suite the manifest lists, hands each vector's input to the
## `scoped_credentials` package, compares the package's answer with the
## vector's expected result as §4 of the contract says, prints `PASS <id>` or
## `FAIL <id>: <what differed>` per vector and a count per suite, and writes
## the JSON report of §6. It exits 0 only when every vector passed and none of
## the contract's guards tripped: a suite with zero vectors, a suite whose
## count differs from the manifest's, a total below the manifest's, an
## identifier reported twice, or a suite name it does not know.
##
## Built with `-d:scopedCredentialsMutants`, it also runs the release check:
## `--mutants FILE` names the table that maps every `coverage` and
## `narrowing` vector to the mutant that implements its recorded mutation,
## and the run requires each mutant to turn its vector red.
##
## Usage: corpus_runner [--corpus DIR] [--report FILE] [--mutants FILE]

import std/[json, options, os, sets, strutils, tables]
import ../src/scoped_credentials

when defined(scopedCredentialsMutants):
  import ../src/scoped_credentials/mutants

const
  PortName = "scoped_credentials (Nim)"
  PortVersion = "0.1.0"
  KnownSuites = [
    "grammar", "canonical", "implication", "coverage", "narrowing", "tenant", "filter",
    "limits", "jwt", "challenge", "registry",
  ]
  FreeTextProblemMembers = ["title", "detail", "instance"]

type
  Corpus* = object
    root*: string
    manifest*: JsonNode
    fixtures*: JsonNode
    keySets*: Table[string, string] ## Key set name to its document.

  Outcome* = object
    passed*: bool
    detail*: string

proc loadCorpus*(root: string): Corpus =
  result.root = root
  result.manifest = parseFile(root / "vectors" / "manifest.json")
  result.fixtures = parseFile(root / "vectors" / "fixtures" / "registries.json")
  for f in walkFiles(root / "keys" / "*.jwks.json"):
    let name = f.extractFilename
    result.keySets[name[0 ..< name.len - ".jwks.json".len]] = readFile(f)

# ---------------------------------------------------------------------------
# Comparing (contract §4)
# ---------------------------------------------------------------------------

proc canonicalKey(n: JsonNode): string =
  ## A canonical object's identity after canonicalization (sorted actions).
  try:
    entryKey(parseCanonical(n))
  except RefusedError:
    "<unparsable " & $n & ">"

proc compare(expected, actual: JsonNode, path: string, inProblem = false): seq[string] =
  if expected.kind == JObject and actual.kind == JObject:
    for k, ev in expected.pairs:
      let p = path & "." & k
      if k == "required_scope" and ev.kind == JNull:
        continue # Not fixed by the corpus (statement §7): not compared.
      if not actual.hasKey(k):
        result.add p & ": missing"
        continue
      let av = actual[k]
      if k in ["entries", "uncovered"] and ev.kind == JArray and av.kind == JArray:
        var es, a: HashSet[string]
        for e in ev:
          es.incl canonicalKey(e)
        for e in av:
          a.incl canonicalKey(e)
        if es != a or ev.len != av.len:
          result.add p & ": expected the set " & $ev & ", got " & $av
      elif k in ["canonical", "required_authorization_details"]:
        if canonicalKey(ev) != canonicalKey(av):
          result.add p & ": expected " & $ev & ", got " & $av
      else:
        result.add compare(ev, av, p, inProblem or k == "problem")
    for k in actual.keys:
      if not expected.hasKey(k) and not (inProblem and k in FreeTextProblemMembers):
        result.add path & "." & k & ": not expected, got " & $actual[k]
  elif expected.kind == JArray and actual.kind == JArray:
    if expected.len != actual.len:
      result.add path & ": expected " & $expected & ", got " & $actual
    else:
      for i in 0 ..< expected.len:
        result.add compare(expected[i], actual[i], path & "[" & $i & "]", inProblem)
  elif expected != actual:
    result.add path & ": expected " & $expected & ", got " & $actual

# ---------------------------------------------------------------------------
# Playing the service (contract §3 and §4)
# ---------------------------------------------------------------------------

proc registryOf(c: Corpus, names: JsonNode): Registry =
  for n in names:
    result.add parseRegistryEntry(c.fixtures[n.getStr])

proc descriptorOf(req: JsonNode): RequestDescriptor =
  let service = req["service"].getStr
  if req["object_type"].kind == JNull:
    let m = if req["action"].getStr == "write": maWrite else: maRead
    return untemplatedRequest(service, m)
  var resources: seq[string]
  for r in req["resources"]:
    resources.add r.getStr
  let action = parseAction(req["action"].getStr)
  if action.isNone:
    raise newException(ValueError, "request action " & req["action"].getStr)
  templatedRequest(
    service, req["object_type"].getStr, action.get, resources, req.hasKey("collection")
  )

proc callbacksOf(records: JsonNode): ServiceCallbacks =
  ## The service records of a vector, keyed by a resource's last segment.
  let rec =
    if records.isNil:
      newJObject()
    else:
      records
  let attrs = rec{"attributes"}
  let after = rec{"attributes_after"}
  let owners = rec{"tenant_owners"}
  result.readAttribute = proc(
      resource, attribute: string, phase: FilterPhase
  ): Option[string] {.gcsafe, raises: [].} =
    let id = resource.segments[^1]
    var src = attrs
    if phase == fpAfterUpdate and not after.isNil and after.hasKey(id):
      src = after
    if src.isNil:
      return none(string)
    let v = src{id, attribute}
    if v.isNil or v.kind != JString:
      none(string)
    else:
      some(v.getStr)
  result.resolveTenant = proc(
      kind, tenant: string
  ): Option[string] {.gcsafe, raises: [].} =
    if owners.isNil:
      return none(string)
    let v = owners{tenant}
    if v.isNil or v.kind != JString:
      none(string)
    else:
      some(v.getStr)

proc decisionJson(ctx: CoverageContext, d: Decision, req: JsonNode): JsonNode =
  case d.kind
  of dkCovered:
    result = %*{"decision": "covered"}
    if req.hasKey("collection"):
      var visible = newJArray()
      for item in req["collection"]:
        if ctx.itemVisible(d, item.getStr):
          visible.add item
      result["visible"] = visible
  of dkInsufficientScope:
    result = %*{"decision": "insufficient_scope"}
    let rs = d.requiredScope
    result["required_scope"] =
      if rs.isSome:
        %rs.get
      else:
        newJNull()
    if d.approvalPerCall:
      result["approval"] = %"per_call"
    if d.filterMismatch.len > 0:
      result["filter_mismatch"] = %d.filterMismatch
  of dkRefused:
    result = %*{"decision": "refused", "reason": d.refusal.code}

proc refusedJson(r: Refusal): JsonNode =
  %*{"result": "refused", "reason": r.code}

proc runCoverage(c: Corpus, input: JsonNode): JsonNode =
  let ctx = CoverageContext(
    registry: c.registryOf(input["registry"]),
    selectedOrganization: input["selected_organization"].getStr,
    callbacks: callbacksOf(input{"service_records"}),
    credentialId: "corpus",
    credentialExpiresAt: high(BiggestInt),
  )
  let req = input["request"]
  let r = descriptorOf(req)
  let entries =
    try:
      parseEntryList(input["entries"])
    except RefusedError as e:
      return %*{"decision": "refused", "reason": e.refusal.code}
  decisionJson(ctx, ctx.decideClaim(entries, r), req)

proc runLimits(c: Corpus, input: JsonNode): JsonNode =
  let reg = c.registryOf(input["registry"])
  let store: ConsumptionStore =
    if input["consumption_store"].getBool:
      newMemoryConsumptionStore()
    else:
      nil
  var decisions = newJArray()
  for step in input["requests"]:
    let cred = input["credentials"][step["credential"].getInt]
    let req = step["request"]
    var r = descriptorOf(req)
    if step.hasKey("amount"):
      r.amount = some(parseAmount(step["amount"], "amount"))
    let ctx = CoverageContext(
      registry: reg,
      selectedOrganization: input["selected_organization"].getStr,
      callbacks: callbacksOf(input{"service_records"}),
      store: store,
      credentialId: cred["jti"].getStr,
      credentialExpiresAt: high(BiggestInt),
      now: step["now"].getBiggestInt,
    )
    try:
      let entries = parseEntryList(cred["entries"])
      decisions.add decisionJson(ctx, ctx.decideClaim(entries, r), req)
    except RefusedError as e:
      decisions.add %*{"decision": "refused", "reason": e.refusal.code}
  %*{"decisions": decisions}

proc runCanonical(c: Corpus, input: JsonNode): JsonNode =
  let reg = c.registryOf(input["registry"])
  var sets: array[2, seq[Entry]]
  for i, side in ["a", "b"]:
    try:
      sets[i] = canonicalizeEntries(reg, parseEntryList(input[side]))
    except RefusedError as e:
      return %*{"result": "refused", "side": side, "reason": e.refusal.code}
  if sameEntrySet(sets[0], sets[1]):
    %*{"result": "equal"}
  else:
    %*{"result": "not_equal"}

proc runNarrowing(c: Corpus, input: JsonNode): JsonNode =
  let reg = c.registryOf(input["registry"])
  var parent, child: seq[Entry]
  try:
    parent = parseEntryList(input["parent"]["entries"])
    child = parseEntryList(input["child"]["entries"])
  except RefusedError as e:
    return refusedJson(e.refusal)
  let r = checkNarrowing(
    reg,
    parent,
    input["parent"]["exp"].getBiggestInt,
    child,
    input["child"]["exp"].getBiggestInt,
  )
  case r.kind
  of nkSubset:
    result = %*{"result": "subset"}
  of nkRefused:
    result = refusedJson(r.refusal)
    if r.refusal.reason == rrNotSubset:
      var u = newJArray()
      for e in r.uncovered:
        u.add e.toJson
      result["uncovered"] = u

proc runJwt(c: Corpus, input: JsonNode): JsonNode =
  let v = input["verifier"]
  let ks = input["key_set"]
  var algorithms: seq[JwsAlgorithm]
  for a in v["algorithms"]:
    let (known, alg) = parseAlgorithm(a.getStr)
    if known:
      algorithms.add alg
  let cfg = TokenConfig(
    issuer: v["issuer"].getStr,
    audience: v["audience"].getStr,
    skew: v["skew"].getBiggestInt,
    maxActDepth: v["max_act_depth"].getInt,
    algorithms: algorithms,
  )
  let publisher = ks{"publisher"}
  let document =
    if publisher.isNil or publisher.kind == JNull:
      ""
    else:
      c.keySets.getOrDefault(publisher.getStr)
  var keysConfig = KeyCacheConfig(
    jwksUri: "https://issuer.corpus.invalid/jwks",
    cachePeriod: ks["cache_period"].getBiggestInt,
    refetchMinInterval: ks["refetch_min_interval"].getBiggestInt,
    fetcher: proc(uri: string): FetchResult {.gcsafe, raises: [].} =
      if document.len == 0:
        FetchResult(ok: false, error: "the issuer is unreachable")
      else:
        FetchResult(ok: true, body: document),
  )
  if v["profile"].getStr == "production":
    keysConfig.refusedThumbprints = @CorpusTestKeyThumbprints
  let cache = newKeyCache(keysConfig)
  if ks["cached"].kind != JNull:
    let last =
      if ks["last_refetch_at"].kind == JNull:
        none(BiggestInt)
      else:
        some(ks["last_refetch_at"].getBiggestInt)
    cache.seed(
      parseKeySet(c.keySets[ks["cached"].getStr]), ks["fetched_at"].getBiggestInt, last
    )
  let r = validateToken(
    cfg,
    c.registryOf(v["registry"]),
    cache,
    input["token"].getStr,
    input["now"].getBiggestInt,
  )
  if not r.ok:
    return refusedJson(r.refusal)
  let t = r.token
  var entries = newJArray()
  for e in t.entries:
    entries.add e.toJson
  %*{
    "result": "valid",
    "jti": t.jti,
    "parent_jti": (if t.parentJti.isSome: %t.parentJti.get
    else: newJNull()),
    "actor_chain": t.actorChain,
    "entries": entries,
    "refetches": r.keyFetches,
  }

proc runChallenge(input: JsonNode): JsonNode =
  var mismatch: seq[string]
  if input.hasKey("filter_mismatch"):
    for a in input["filter_mismatch"]:
      mismatch.add a.getStr
  let resp =
    refusalFor(input["problem_type"].getStr, descriptorOf(input["request"]), mismatch)
  %*{"www_authenticate": resp.wwwAuthenticate, "problem": resp.problem}

proc runRegistry(input: JsonNode): JsonNode =
  try:
    discard parseRegistryEntry(input["entry"])
    %*{"valid": true}
  except RegistryError as e:
    %*{"valid": false, "refused_by": $e.stage}

proc actualFor*(c: Corpus, suite: string, input: JsonNode): JsonNode =
  case suite
  of "grammar":
    try:
      %*{"result": "valid", "canonical": parseCompact(input["compact"].getStr).toJson}
    except RefusedError:
      %*{"result": "refused"}
  of "canonical":
    c.runCanonical(input)
  of "implication":
    let r = impliesWord(input["held"].getStr, input["required"].getStr)
    if r.isNone:
      raise newException(ValueError, "an implication vector names a non-action")
    %*{"implies": r.get}
  of "coverage", "tenant", "filter":
    c.runCoverage(input)
  of "narrowing":
    c.runNarrowing(input)
  of "limits":
    c.runLimits(input)
  of "jwt":
    c.runJwt(input)
  of "challenge":
    runChallenge(input)
  of "registry":
    runRegistry(input)
  else:
    raise newException(ValueError, "unknown suite " & suite)

proc runVector*(c: Corpus, suite: string, v: JsonNode): Outcome =
  ## Runs one vector. An exception is a failure, never a skip.
  try:
    let actual = c.actualFor(suite, v["input"])
    let diffs = compare(v["expected"], actual, "expected")
    if diffs.len == 0:
      Outcome(passed: true)
    else:
      Outcome(passed: false, detail: diffs.join("; "))
  except CatchableError as e:
    Outcome(passed: false, detail: "raised " & $e.name & ": " & e.msg)

proc suiteVectors*(c: Corpus, suite: string): seq[JsonNode] =
  let file = c.manifest["suites"][suite]["file"].getStr
  for v in parseFile(c.root / "vectors" / file)["vectors"]:
    result.add v

# ---------------------------------------------------------------------------
# The run (contract §6)
# ---------------------------------------------------------------------------

proc runCorpus*(c: Corpus, reportPath: string): int =
  ## Runs every suite; returns the exit status.
  var failures = 0
  var guardFailures: seq[string]
  var results = newJObject()
  var suites = newJObject()
  var seen: HashSet[string]
  var total = 0
  for suite, info in c.manifest["suites"].pairs:
    if suite notin KnownSuites:
      guardFailures.add "unknown suite " & suite
      continue
    var pass, fail = 0
    let vs = c.suiteVectors(suite)
    for v in vs:
      let id = v["id"].getStr
      if id in seen:
        guardFailures.add "identifier " & id & " reported twice"
      seen.incl id
      let o = c.runVector(suite, v)
      if o.passed:
        inc pass
        echo "PASS ", id
      else:
        inc fail
        echo "FAIL ", id, ": ", o.detail
      results[id] = %(if o.passed: "pass" else: "fail")
    total += vs.len
    failures += fail
    suites[suite] = %*{"pass": pass, "fail": fail}
    if vs.len == 0:
      guardFailures.add "suite " & suite & " has zero vectors"
    if vs.len != info["count"].getInt:
      guardFailures.add "suite " & suite & " has " & $vs.len &
        " vectors; the manifest says " & $info["count"].getInt
  echo ""
  for suite, counts in suites.pairs:
    echo alignLeft(suite, 12),
      " pass ", counts["pass"].getInt, " fail ", counts["fail"].getInt
  echo "total ",
    total,
    " vectors, ",
    failures,
    " failed (corpus ",
    c.manifest["corpus_version"].getStr,
    ")"
  if total < c.manifest["total"].getInt:
    guardFailures.add "ran " & $total & " vectors; the manifest's total is " &
      $c.manifest["total"].getInt
  if reportPath.len > 0:
    let report = %*{
      "corpus_version": c.manifest["corpus_version"].getStr,
      "port": {"name": PortName, "version": PortVersion},
      "results": results,
      "suites": suites,
    }
    writeFile(reportPath, report.pretty & "\n")
  for g in guardFailures:
    echo "GUARD ", g
  if failures > 0 or guardFailures.len > 0: 1 else: 0

when defined(scopedCredentialsMutants):
  proc runMutants*(c: Corpus, tablePath: string): int =
    ## The release check: every `coverage` and `narrowing` vector is mapped to
    ## the mutant of its recorded mutation, the recorded text matches, and
    ## switching the mutant on turns the vector red.
    let table = parseFile(tablePath)
    var problems: seq[string]
    var red, checked = 0
    for suite in ["coverage", "narrowing"]:
      for v in c.suiteVectors(suite):
        let id = v["id"].getStr
        if not table.hasKey(id):
          problems.add id & ": no mutant is mapped to its recorded mutation"
          continue
        let row = table[id]
        if row["mutation"].getStr != v["mutation"].getStr:
          problems.add id & ": the table's mutation text differs from the vector's"
          continue
        setActiveMutant(row["mutant"].getStr)
        let o = c.runVector(suite, v)
        setActiveMutant("")
        inc checked
        if o.passed:
          problems.add id & ": mutant " & row["mutant"].getStr &
            " leaves the vector green"
          echo "GREEN ", id, " under ", row["mutant"].getStr
        else:
          inc red
          echo "RED   ", id, " under ", row["mutant"].getStr, ": ", o.detail
    for id in table.keys:
      if not (id.startsWith("coverage-") or id.startsWith("narrowing-")):
        problems.add id & ": the table maps a vector outside coverage and narrowing"
    echo ""
    echo "mutants: ", checked, " applied, ", red, " turned their vector red"
    # The vacuity guard of the release check: it covers both suites whole.
    let expected =
      c.manifest["suites"]["coverage"]["count"].getInt +
      c.manifest["suites"]["narrowing"]["count"].getInt
    if checked != expected:
      problems.add "applied " & $checked & " mutants; the two suites have " & $expected &
        " vectors"
    for p in problems:
      echo "PROBLEM ", p
    if problems.len > 0: 1 else: 0

when isMainModule:
  proc main(): int =
    var corpusDir = currentSourcePath().parentDir.parentDir.parentDir
    var reportPath = ""
    var mutantsPath = ""
    var args = commandLineParams()
    var i = 0
    while i < args.len:
      let a = args[i]
      if a in ["--corpus", "--report", "--mutants"] and i + 1 < args.len:
        case a
        of "--corpus":
          corpusDir = args[i + 1]
        of "--report":
          reportPath = args[i + 1]
        else:
          mutantsPath = args[i + 1]
        i += 2
      else:
        stderr.writeLine "usage: corpus_runner [--corpus DIR] [--report FILE] [--mutants FILE]"
        return 2
    let c =
      try:
        loadCorpus(corpusDir)
      except CatchableError as e:
        stderr.writeLine "cannot load the corpus at ", corpusDir, ": ", e.msg
        return 2
    if mutantsPath.len > 0:
      when defined(scopedCredentialsMutants):
        return c.runMutants(mutantsPath)
      else:
        stderr.writeLine "--mutants needs a build with -d:scopedCredentialsMutants"
        return 2
    c.runCorpus(reportPath)

  quit(main())
