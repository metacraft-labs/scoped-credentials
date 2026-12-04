## A command-line tool built on `credential_contract`, for the tests: what a
## product CLI does with the package, and nothing else. It is compiled once
## per tool prefix (`-d:fixturePrefix=MCL -d:fixtureName=mcl`), with the
## plaintext store compiled in so two processes can share a stored pair
## without a desktop keyring (`<PREFIX>_CREDENTIAL_STORE=plaintext-file`).
##
##   fixture_cli probe [--requests N] [--json]
##     N requests to `GET /v1/probe`, the credential asked for before each.
##     With FIXTURE_SYNC_DIR set, after request i (not the last) it creates
##     `<dir>/after-<i>` and waits for `<dir>/go-<i>`, so a test can change
##     the credential source between two requests of one invocation.
##   fixture_cli forbidden [--json]
##     One request to `GET /v1/forbidden`, and the refusal reported exactly
##     as the package renders it.
##
## The API endpoint is FIXTURE_API; the selected profile's
## `credential_process` is FIXTURE_CREDENTIAL_PROCESS (this tool has no
## configuration file).

import std/[httpclient, json, options, os, strutils, tables]
import ../src/credential_contract

const
  fixturePrefix {.strdefine.} = "MCL"
  fixtureName {.strdefine.} = "mcl"

let tool = newTool(fixturePrefix, fixtureName, "9.9.9")

proc envTable(): Table[string, string] =
  for k, v in envPairs():
    result[k] = v

proc fail(p: Problem, code: ExitCode, json: bool) =
  if json:
    stdout.write failureJson(tool, p)
  else:
    stderr.writeLine failureHuman(p)
  quitWith(code)

proc failCredential(e: ref CredentialError, json: bool) =
  fail(
    localProblem(tool.localProblemNamespace, e.problem, e.title, e.msg),
    e.exitCode,
    json,
  )

proc waitForFile(path: string) =
  while not fileExists(path):
    sleep(20)

proc main() =
  let args = commandLineParams()
  if args.len == 0:
    quitWith(ecMalformed)
  let json = "--json" in args
  var requests = 1
  let at = args.find("--requests")
  if at >= 0:
    requests = parseInt(args[at + 1])
  let env = envTable()
  let endpoint = env.getOrDefault("FIXTURE_API", "")
  var store: Store
  try:
    store = pickStore(tool, env)
  except StoreUnavailable as e:
    fail(
      localProblem(
        tool.localProblemNamespace, "credential-store-unavailable",
        "Credential store unavailable", e.msg,
      ),
      ecLocalEnvironment,
      json,
    )
  var resolver = newResolver(
    newResolverConfig(
      tool,
      env,
      store,
      "default",
      env.getOrDefault("FIXTURE_CREDENTIAL_PROCESS", ""),
      timeoutMs = 5000,
    )
  )
  let path = if args[0] == "forbidden": "/v1/forbidden" else: "/v1/probe"
  let ua = tool.name & "/" & tool.version
  for i in 0 ..< requests:
    var cred: Credential
    try:
      cred = resolver.credentialFor(endpoint)
    except CredentialError as e:
      failCredential(e, json)
    var r: Reply
    try:
      r = request(endpoint & path, HttpGet, 5000, ua, bearer = cred.bearer)
    except TransportError as e:
      fail(
        localProblem(tool.localProblemNamespace, "unreachable", "Unreachable", e.msg),
        ecUnreachable,
        json,
      )
    if r.status != 200:
      var p = parseProblem(r.body, r.status)
      if p.isNone:
        fail(
          localProblem(
            tool.localProblemNamespace, "unintelligible-response",
            "Unintelligible response", "not a problem document",
          ),
          ecUnintelligible,
          json,
        )
      var problem = p.get
      problem.addAccessRequest(env)
      fail(
        problem, exitForProblem(problem.typeUri, problem.status.get(r.status))[0], json
      )
    let sync = env.getOrDefault("FIXTURE_SYNC_DIR", "")
    if sync.len > 0 and i < requests - 1:
      writeFile(sync / ("after-" & $i), "")
      waitForFile(sync / ("go-" & $i))
  if json:
    stdout.write $envelope(tool, true, %*{"requests": requests}, isError = false)
  quitWith(ecSuccess)

main()
