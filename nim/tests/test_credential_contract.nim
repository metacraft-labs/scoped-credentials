## The CLI credential contract (`credential_contract`), end to end and unit
## by unit.
##
## The end-to-end suites run real fixture tools built on the package
## (`fixture_cli.nim`, compiled here once per tool prefix) against a real
## local HTTP API and identity provider (`fixture_api.nim`), and read what
## that server recorded. Nothing the package does is mocked. The one
## substitution is the credential store: the fixture tools use the plaintext
## backend (compiled in only for tests) so that two processes can share one
## stored pair on a machine without a desktop keyring; the store's file
## format and locking are the package's own.
##
## Every negative assertion has a control in the same run that shows the
## same observation can come out the other way.

import
  std/[
    net, json, options, os, osproc, posix, sequtils, streams, strtabs, strutils, tables,
    tempfiles, times, unittest,
  ]
from std/httpclient import HttpGet
import ../src/credential_contract
import ../src/scoped_credentials/grammar as scGrammar
import ../src/scoped_credentials/refusal as scRefusal
import ./fixture_api

let repoRoot = currentSourcePath().parentDir.parentDir.parentDir
let work = createTempDir("credential-contract-", "")
var idCounter = 0

proc nextId(): int =
  ## A fresh suffix for a file name within this run.
  inc idCounter
  idCounter

# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

proc buildFixture(prefix, name: string): string =
  ## Compiles the fixture tool for one prefix, with its own nimcache so the
  ## three variants never share intermediate files.
  result = repoRoot / "build" / "tests" / ("fixture-cli-" & name)
  let cmd =
    "nim c --hints:off -d:fixturePrefix=" & prefix & " -d:fixtureName=" & name &
    " -d:credentialContractUnsafePlaintextStore" & " --nimcache:" &
    quoteShell(repoRoot / ".nimcache" / ("fixture-cli-" & name)) & " -o:" &
    quoteShell(result) & " " & quoteShell(
      repoRoot / "nim" / "tests" / "fixture_cli.nim"
    )
  let (output, code) = execCmdEx(cmd)
  if code != 0:
    echo output
    quit("the fixture tool for " & prefix & " did not compile", 1)

let mclBin = buildFixture("MCL", "mcl")
let ctBin = buildFixture("CODETRACER", "ct")
let isonimBin = buildFixture("ISONIM", "isonim")

const RequiredScope = "git.repo:read:org_8f3/col_2a91"

let forbiddenBody = block:
  # The refusal a scoped-credentials service sends, built by this
  # repository's verifier rather than written by hand.
  $scRefusal.problemDocument(
    "https://api.metacraft-labs.com/problems/insufficient-scope",
    some(scGrammar.parseCompact(RequiredScope)),
    acRead,
    false,
    newSeq[string](),
  )

let api = startFixtureApi(work / "api.log", forbiddenBody)

type Run = object
  code: int
  stdout: string
  stderr: string

proc run(bin: string, args: seq[string], env: Table[string, string]): Process =
  var e = newStringTable(modeCaseSensitive)
  e["PATH"] = getEnv("PATH")
  e["HOME"] = work / "home"
  e["XDG_CONFIG_HOME"] = work / "home" / "config"
  e["XDG_STATE_HOME"] = work / "home" / "state"
  e["FIXTURE_API"] = api.base
  for k, v in env:
    e[k] = v
  startProcess(bin, args = args, env = e, options = {})

proc finish(p: Process): Run =
  result.stdout = p.outputStream.readAll()
  result.stderr = p.errorStream.readAll()
  result.code = p.waitForExit()
  p.close()

proc invoke(bin: string, args: seq[string], env: Table[string, string]): Run =
  finish(run(bin, args, env))

proc invokeWithin(
    bin: string, args: seq[string], env: Table[string, string], seconds: float
): (Run, float) =
  ## `invoke`, failing the test instead of hanging when the tool has not
  ## exited within `seconds`; also returns how long the tool took to EXIT.
  ## That is measured apart from reading its output, which can take longer:
  ## a process the tool's helper left behind inherits this test's pipes to
  ## the tool (`startProcess` leaves copies of their write ends open in the
  ## child) and holds them open until it exits.
  let started = epochTime()
  let p = run(bin, args, env)
  while p.running:
    if epochTime() - started > seconds:
      p.kill()
      discard p.waitForExit()
      p.close()
      # Exit code -1 matches no expectation, so the caller's check fails.
      echo bin & " " & args.join(" ") & " did not exit within " & $seconds & " s"
      return (Run(code: -1), epochTime() - started)
    sleep(20)
  let exited = epochTime() - started
  (finish(p), exited)

proc writeWithMode(path, content: string, mode: int) =
  ## The way a broker replaces a token file: a sibling written, its mode set,
  ## then renamed over the original, so a reader never sees half a file.
  let tmp = path & ".writing"
  writeFile(tmp, content)
  doAssert chmod(cstring(tmp), Mode(mode)) == 0
  moveFile(tmp, path)

proc probes(): seq[string] =
  api.log.filterIt(it.startsWith("probe ")).mapIt(it["probe ".len .. ^1])

proc jsonToken(token: string, expiresAt: int64, endpoint = ""): string =
  $(
    %*{
      "access_token": token,
      "expires_at": expiresAt,
      "endpoint": (if endpoint.len > 0: endpoint else: api.base),
    }
  )

proc waitFor(path: string) =
  let deadline = epochTime() + 20
  while not fileExists(path):
    doAssert epochTime() < deadline, "timed out waiting for " & path
    sleep(20)

proc now(): int64 =
  getTime().toUnix

# ---------------------------------------------------------------------------
# token files
# ---------------------------------------------------------------------------

suite "the token file is the caller's, re-read on every invocation":
  setup:
    api.clearLog()
    let tokenFile = work / ("token-" & $now() & "-" & $nextId())
    let sync = createTempDir("sync-", "", work)

  test "test_token_file_is_reread_between_invocations":
    let env = {"MCL_TOKEN_FILE": tokenFile, "MCL_TOKEN_API": api.base}.toTable
    # Invocation 1: the bare form.
    writeWithMode(tokenFile, "tok-first\n", 0o600)
    check invoke(mclBin, @["probe"], env).code == 0
    # A writer (the broker) replaces the file between invocations.
    writeWithMode(tokenFile, "tok-second\n", 0o600)
    check invoke(mclBin, @["probe"], env).code == 0
    # Invocation 3 makes two requests. The JSON-form token it reads first
    # expires between them, and the writer replaces it meanwhile.
    let firstExpiry = now() + 2
    writeWithMode(tokenFile, jsonToken("tok-third", firstExpiry), 0o600)
    var env3 = env
    env3["FIXTURE_SYNC_DIR"] = sync
    let p = run(mclBin, @["probe", "--requests", "2"], env3)
    waitFor(sync / "after-0")
    writeWithMode(tokenFile, jsonToken("tok-fourth", now() + 600), 0o600)
    while now() <= firstExpiry:
      sleep(100)
    writeFile(sync / "go-0", "")
    check finish(p).code == 0
    check probes() == @["tok-first", "tok-second", "tok-third", "tok-fourth"]

  test "control: an unexpired token is not re-read within one invocation":
    # The re-read inside an invocation is tied to the expiry: the same
    # replacement, with the first token still valid, is not picked up until
    # the next invocation.
    writeWithMode(tokenFile, jsonToken("tok-still-valid", now() + 600), 0o600)
    let env = {"MCL_TOKEN_FILE": tokenFile, "FIXTURE_SYNC_DIR": sync}.toTable
    let p = run(mclBin, @["probe", "--requests", "2"], env)
    waitFor(sync / "after-0")
    writeWithMode(tokenFile, jsonToken("tok-replacement", now() + 600), 0o600)
    writeFile(sync / "go-0", "")
    check finish(p).code == 0
    check probes() == @["tok-still-valid", "tok-still-valid"]

  test "negative control: with MCL_TOKEN instead, both requests carry the same token":
    let env = {
      "MCL_TOKEN": "tok-env", "MCL_TOKEN_API": api.base, "FIXTURE_SYNC_DIR": sync
    }.toTable
    let p = run(mclBin, @["probe", "--requests", "2"], env)
    waitFor(sync / "after-0")
    sleep(1100) # past any second boundary an expiry could name
    writeFile(sync / "go-0", "")
    check finish(p).code == 0
    check probes() == @["tok-env", "tok-env"]

  test "a retry reads the token file again, whatever its expiry says":
    writeWithMode(tokenFile, jsonToken("tok-before-retry", now() + 600), 0o600)
    let env = {"MCL_TOKEN_FILE": tokenFile}.toTable
    let cfg = newResolverConfig(
      newTool("MCL", "mcl", "0"), env, Store(backend: beNone), "default"
    )
    var r = newResolver(cfg)
    check r.credentialFor(api.base).bearer == "tok-before-retry"
    writeWithMode(tokenFile, jsonToken("tok-after-retry", now() + 600), 0o600)
    check r.credentialFor(api.base).bearer == "tok-before-retry"
    check r.credentialForRetry(api.base).bearer == "tok-after-retry"

suite "a token file anyone but its owner can read is refused":
  setup:
    api.clearLog()
    let tokenFile = work / ("perm-" & $nextId())
    let env = {"MCL_TOKEN_FILE": tokenFile, "MCL_TOKEN_API": api.base}.toTable

  test "test_group_readable_token_file_is_refused":
    writeWithMode(tokenFile, "tok-perm\n", 0o640)
    let groupReadable = invoke(mclBin, @["probe", "--json"], env)
    check groupReadable.code == 10
    check parseJson(groupReadable.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:credential-source-refused"
    discard chmod(cstring(tokenFile), Mode(0o604))
    check invoke(mclBin, @["probe"], env).code == 10
    # A symbolic link is refused, whatever it names.
    let link = tokenFile & ".link"
    createSymlink(tokenFile, link)
    var linkEnv = env
    linkEnv["MCL_TOKEN_FILE"] = link
    check invoke(mclBin, @["probe"], linkEnv).code == 10
    discard chmod(cstring(tokenFile), Mode(0o600))
    let linked = invoke(mclBin, @["probe"], linkEnv)
    check linked.code == 10
    check "symbolic link" in linked.stderr
    check probes().len == 0
    # The same file, owner-only and named itself, is accepted in the same run.
    check invoke(mclBin, @["probe"], env).code == 0
    check probes() == @["tok-perm"]

  test "a directory, a missing file and an empty file are refused, nothing sent":
    createDir(tokenFile)
    check invoke(mclBin, @["probe"], env).code == 10
    removeDir(tokenFile)
    check invoke(mclBin, @["probe"], env).code == 10
    writeWithMode(tokenFile, "\n", 0o600)
    check invoke(mclBin, @["probe"], env).code == 10
    removeFile(tokenFile)
    # A FIFO: opening one for reading blocks until a writer appears, so it
    # must be refused without the tool waiting for one.
    doAssert mkfifo(cstring(tokenFile), Mode(0o600)) == 0
    check invokeWithin(mclBin, @["probe"], env, 10.0)[0].code == 10
    check probes().len == 0

# ---------------------------------------------------------------------------
# sources, their precedence and their binding
# ---------------------------------------------------------------------------

suite "the four sources":
  setup:
    api.clearLog()
    let tokenFile = work / ("src-" & $nextId())

  test "both environment sources set is refused with exit 10, nothing sent":
    writeWithMode(tokenFile, "tok-file\n", 0o600)
    let both = invoke(
      mclBin,
      @["probe", "--json"],
      {"MCL_TOKEN_FILE": tokenFile, "MCL_TOKEN": "tok-env", "MCL_TOKEN_API": api.base}.toTable,
    )
    check both.code == 10
    check parseJson(both.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:ambiguous-credential"
    check probes().len == 0
    # Control: each alone is accepted.
    check invoke(
      mclBin,
      @["probe"],
      {"MCL_TOKEN_FILE": tokenFile, "MCL_TOKEN_API": api.base}.toTable,
    ).code == 0
    check invoke(
      mclBin, @["probe"], {"MCL_TOKEN": "tok-env", "MCL_TOKEN_API": api.base}.toTable
    ).code == 0
    check probes() == @["tok-file", "tok-env"]

  test "a bare token is bound to <PREFIX>_TOKEN_API, the production endpoint when unset":
    # Unset: bound to the production endpoint, so this local API is refused.
    let unbound =
      invoke(mclBin, @["probe", "--json"], {"MCL_TOKEN": "tok-prod"}.toTable)
    check unbound.code == 10
    check parseJson(unbound.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:endpoint-mismatch"
    check "NOT sent" in parseJson(unbound.stdout)["error"]["detail"].getStr
    writeWithMode(tokenFile, "tok-bare-file\n", 0o600)
    check invoke(mclBin, @["probe"], {"MCL_TOKEN_FILE": tokenFile}.toTable).code == 10
    # Bound elsewhere: refused.
    check invoke(
      mclBin,
      @["probe"],
      {"MCL_TOKEN": "tok-x", "MCL_TOKEN_API": "http://127.0.0.1:1"}.toTable,
    ).code == 10
    check probes().len == 0
    # Control: bound here, sent here.
    check invoke(
      mclBin, @["probe"], {"MCL_TOKEN": "tok-here", "MCL_TOKEN_API": api.base}.toTable
    ).code == 0
    check probes() == @["tok-here"]

  test "a JSON-form credential is bound to its own endpoint member":
    writeWithMode(
      tokenFile,
      jsonToken("tok-elsewhere", now() + 600, "https://api.example.com"),
      0o600,
    )
    # MCL_TOKEN_API does not re-bind a JSON-form credential.
    check invoke(
      mclBin,
      @["probe"],
      {"MCL_TOKEN_FILE": tokenFile, "MCL_TOKEN_API": api.base}.toTable,
    ).code == 10
    writeWithMode(tokenFile, """{"access_token":"tok-no-endpoint"}""", 0o600)
    check invoke(mclBin, @["probe"], {"MCL_TOKEN_FILE": tokenFile}.toTable).code == 10
    check probes().len == 0
    writeWithMode(tokenFile, jsonToken("tok-bound-here", now() + 600), 0o600)
    check invoke(mclBin, @["probe"], {"MCL_TOKEN_FILE": tokenFile}.toTable).code == 0
    check probes() == @["tok-bound-here"]

  test "credential_process runs with no shell and is bound to its endpoint":
    let helper = work / ("helper-" & $nextId() & ".sh")
    let argvLog = helper & ".argv"
    writeFile(
      helper,
      "#!/bin/sh\nprintf '%s\\n' \"$@\" > " & quoteShell(argvLog) & "\nprintf '%s' " &
        quoteShell(jsonToken("tok-process", now() + 600)) & "\n",
    )
    doAssert chmod(cstring(helper), Mode(0o700)) == 0
    # A `$HOME` and a `;` reach the helper as literal words: no shell
    # expanded or split them.
    let command = quoteShell(helper) & " 'one word' \"$HOME\" ;"
    check invoke(mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": command}.toTable).code ==
      0
    check probes() == @["tok-process"]
    check readFile(argvLog).splitLines == @["one word", "$HOME", ";", ""]

  test "a credential_process document for another endpoint is refused, nothing sent":
    let helper = work / ("elsewhere-" & $nextId() & ".sh")
    writeFile(
      helper,
      "#!/bin/sh\nprintf '%s' " &
        quoteShell(
          jsonToken("tok-process-elsewhere", now() + 600, "https://api.example.com")
        ) & "\n",
    )
    doAssert chmod(cstring(helper), Mode(0o700)) == 0
    # MCL_TOKEN_API does not re-bind it either: only the document's endpoint.
    let r = invoke(
      mclBin,
      @["probe", "--json"],
      {"FIXTURE_CREDENTIAL_PROCESS": quoteShell(helper), "MCL_TOKEN_API": api.base}.toTable,
    )
    check r.code == 10
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:endpoint-mismatch"
    check probes().len == 0

  test "a credential_process that does not finish is refused within the timeout":
    # It prints a valid document, closes its standard output and keeps
    # running: the tool must stop waiting at its request timeout (5 s in the
    # fixture), not when the helper decides to exit.
    let hung = work / ("hung-" & $nextId() & ".sh")
    writeFile(
      hung,
      "#!/bin/sh\nprintf '%s' " & quoteShell(jsonToken("tok-hung", now() + 600)) &
        "\nexec 1>&-\nexec sleep 30\n",
    )
    doAssert chmod(cstring(hung), Mode(0o700)) == 0
    let (r, took) = invokeWithin(
      mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": quoteShell(hung)}.toTable, 15.0
    )
    check r.code == 10
    check took < 12.0
    check probes().len == 0

  test "control: a background process holding the helper's standard error is not waited for":
    # The helper prints its document and exits, leaving a background process
    # that inherited its standard error (as an agent a helper starts may).
    # The tool takes the document at once rather than waiting for that pipe.
    let spawner = work / ("spawner-" & $nextId() & ".sh")
    writeFile(
      spawner,
      "#!/bin/sh\nprintf '%s' " & quoteShell(jsonToken("tok-spawner", now() + 600)) &
        "\necho 'helper diagnostics' >&2\n(exec sleep 8 >/dev/null </dev/null &)\n",
    )
    doAssert chmod(cstring(spawner), Mode(0o700)) == 0
    let (r, took) = invokeWithin(
      mclBin,
      @["probe"],
      {"FIXTURE_CREDENTIAL_PROCESS": quoteShell(spawner)}.toTable,
      15.0,
    )
    check r.code == 0
    check took < 4.0
    check "helper diagnostics" in r.stderr
    check probes() == @["tok-spawner"]

  test "a failing or unintelligible credential_process is refused, nothing sent":
    let bad = work / ("bad-" & $nextId() & ".sh")
    writeFile(bad, "#!/bin/sh\necho tok-bare\n")
    doAssert chmod(cstring(bad), Mode(0o700)) == 0
    check invoke(
      mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": quoteShell(bad)}.toTable
    ).code == 10
    writeFile(bad, "#!/bin/sh\nexit 3\n")
    check invoke(
      mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": quoteShell(bad)}.toTable
    ).code == 10
    check invoke(
      mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": "/nonexistent/helper"}.toTable
    ).code == 10
    check invoke(
      mclBin, @["probe"], {"FIXTURE_CREDENTIAL_PROCESS": "'unterminated"}.toTable
    ).code == 10
    check probes().len == 0

# ---------------------------------------------------------------------------
# the stored pair and its refresh
# ---------------------------------------------------------------------------

proc storeRecord(
    access, refreshToken: string, expiresAt: int64, endpoint = "", issuer = ""
) =
  let path = work / "home" / "config" / "mcl" / "credentials.json"
  createDir(path.parentDir)
  let rec = CredentialRecord(
    endpoint: (if endpoint.len > 0: endpoint else: api.base),
    issuer: (if issuer.len > 0: issuer else: api.base),
    clientId: "fixture-client",
    accessToken: access,
    refreshToken: refreshToken,
    expiresAt: expiresAt,
    subject: "user-1",
    tier: "T1 (device grant)",
  )
  writeFile(path, $(%*{"default": $rec.toJson}))

proc storedRecord(): JsonNode =
  let path = work / "home" / "config" / "mcl" / "credentials.json"
  let doc = parseJson(readFile(path))
  if doc.hasKey("default"):
    parseJson(doc["default"].getStr)
  else:
    newJNull()

let storeEnv = {"MCL_CREDENTIAL_STORE": "plaintext-file"}.toTable

suite "a stored credential is renewed under an exclusive lock":
  setup:
    api.clearLog()

  test "two processes racing a refresh make ONE refresh request, and both get the new token":
    api.setRefreshGeneration(0)
    storeRecord("at-0", "rt-0", now() - 10)
    let a = run(mclBin, @["probe"], storeEnv)
    let b = run(mclBin, @["probe"], storeEnv)
    let ra = finish(a)
    let rb = finish(b)
    check ra.code == 0
    check rb.code == 0
    let refreshes = api.log.filterIt(it.startsWith("refresh "))
    check refreshes == @["refresh rt-0 ok"]
    check probes() == @["at-1", "at-1"]
    let rec = storedRecord()
    check rec["access_token"].getStr == "at-1"
    check rec["refresh_token"].getStr == "rt-1"
    check rec["expires_at"].getBiggestInt > now()

  test "a renewed credential with an absurd lifetime is stored and used":
    api.setRefreshGeneration(0)
    storeRecord("at-0", "rt-0", now() - 10)
    api.setAccessTtl(high(int))
    let r = invoke(mclBin, @["probe"], storeEnv)
    api.setAccessTtl(600)
    check r.code == 0
    check probes() == @["at-1"]
    let rec = storedRecord()
    check rec["refresh_token"].getStr == "rt-1"
    check rec["expires_at"].getBiggestInt > now()

  test "control: a stored credential that is not due is sent without a refresh":
    api.setRefreshGeneration(5)
    storeRecord("at-5", "rt-5", now() + 600)
    check invoke(mclBin, @["probe"], storeEnv).code == 0
    check api.log.filterIt(it.startsWith("refresh ")).len == 0
    check probes() == @["at-5"]

  test "a stored credential issued for another endpoint is refused, nothing sent":
    # The positive control is the previous test: the same record bound to
    # this API is sent to it.
    storeRecord("at-other", "rt-other", now() + 600, "http://127.0.0.1:1")
    let r = invoke(mclBin, @["probe", "--json"], storeEnv)
    check r.code == 10
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:endpoint-mismatch"
    check api.log.len == 0

  test "a credential due for renewal but for another endpoint is refused, and not renewed":
    # Its issuer is this API, so a renewal would be seen here. The first test
    # of this suite is the positive control.
    api.setRefreshGeneration(3)
    storeRecord("at-3", "rt-3", now() - 10, "http://127.0.0.1:1")
    let r = invoke(mclBin, @["probe", "--json"], storeEnv)
    check r.code == 10
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:endpoint-mismatch"
    check api.log.len == 0
    check storedRecord()["refresh_token"].getStr == "rt-3"

  test "429 or 503, then success: nothing sent meanwhile, and the user stays signed in":
    for status in [429, 503]:
      api.clearLog()
      api.setRefreshGeneration(0)
      storeRecord("at-0", "rt-0", now() - 10)
      api.failNextRefresh(status)
      let r = invoke(mclBin, @["probe", "--json"], storeEnv)
      check r.code == 8
      check "rt-0" notin r.stdout & r.stderr
      check storedRecord()["refresh_token"].getStr == "rt-0"
      # Before Retry-After no command asks again.
      check invoke(mclBin, @["probe"], storeEnv).code == 8
      check api.log.filterIt(it.startsWith("refresh ")) == @["refresh rt-0 failed"]
      # The expired access token was never sent.
      check probes().len == 0
      sleep(6100)
      check invoke(mclBin, @["probe"], storeEnv).code == 0
      check probes() == @["at-1"]

  test "503, then invalid_grant: the pair is cleared":
    api.setRefreshGeneration(7)
    storeRecord("at-old", "rt-spent", now() - 10)
    api.failNextRefresh(503)
    check invoke(mclBin, @["probe"], storeEnv).code == 8
    sleep(6100)
    check invoke(mclBin, @["probe"], storeEnv).code == 3
    check storedRecord().kind == JNull

  test "503 while the access token is still valid: it is used, and asked for once":
    # Due for renewal, and valid for ten seconds more. Its control is the
    # first of these tests: expired, the same answer sends nothing.
    api.setRefreshGeneration(0)
    storeRecord("at-0", "rt-0", now() + 10)
    api.failNextRefresh(503)
    check invoke(mclBin, @["probe", "--requests", "2"], storeEnv).code == 0
    check probes() == @["at-0", "at-0"]
    check api.log.filterIt(it.startsWith("refresh ")) == @["refresh rt-0 failed"]
    sleep(6100)

  test "control: another server error, or an answer that never came, ends the sign-in":
    for status in [500, -1]:
      storeRecord("at-old", "rt-0", now() - 10)
      api.failNextRefresh(status)
      let r = invoke(mclBin, @["probe"], storeEnv)
      check r.code == 3
      check "rt-0" notin r.stdout & r.stderr
      check storedRecord().kind == JNull

  test "an expired credential without a refresh token is not sent":
    storeRecord("at-0", "", now() - 10)
    check invoke(mclBin, @["probe"], storeEnv).code == 3
    check api.log.len == 0
    # Control: before its expiry it is.
    storeRecord("at-0", "", now() + 600)
    check invoke(mclBin, @["probe"], storeEnv).code == 0
    check probes() == @["at-0"]

  test "a new sign-in is not bound by what an issuer asked for the old pair":
    storeRecord("at-0", "rt-0", now() - 10)
    api.failNextRefresh(503)
    check invoke(mclBin, @["probe"], storeEnv).code == 8
    let locks = work / "home" / "state" / "mcl" / "locks"
    check toSeq(walkFiles(locks / "*.not-before")).len == 1
    let stateEnv = {"XDG_STATE_HOME": work / "home" / "state"}.toTable
    let store = Store(
      backend: defaultBackend,
      tool: newTool("MCL", "mcl", "0"),
      platform: PlatformOps(
        save: proc(account, secret: string) {.nimcall, raises: [StoreUnavailable].} =
          discard
      ),
    )
    replaceStored(store, stateEnv, "default", CredentialRecord())
    check toSeq(walkFiles(locks / "*.not-before")).len == 0

  test "an identity provider reached in clear over a network is refused, the pair kept":
    storeRecord("at-0", "rt-0", now() - 10, issuer = "http://0.0.0.0:1")
    let r = invoke(mclBin, @["probe", "--json"], storeEnv)
    check r.code == 10
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:insecure-endpoint"
    check storedRecord()["refresh_token"].getStr == "rt-0"

  test "without an absolute state directory nothing is renewed, and no lock is made here":
    storeRecord("at-0", "rt-0", now() - 10)
    var env = storeEnv
    env["XDG_STATE_HOME"] = "state"
    env["HOME"] = ""
    let r = invoke(mclBin, @["probe"], env)
    check r.code == 10
    check api.log.len == 0
    check not dirExists("state")

  test "an identity provider's address with a user part is refused, the pair kept":
    storeRecord("at-0", "rt-0", now() - 10)
    api.publishUserPart(true)
    let r = invoke(mclBin, @["probe", "--json"], storeEnv)
    api.publishUserPart(false)
    check r.code == 10
    check "token_endpoint" in r.stdout
    check "hidden-part" notin r.stdout & r.stderr
    check api.log == @["discovery"]
    check storedRecord()["refresh_token"].getStr == "rt-0"

  test "a token endpoint no connection is made to keeps the pair":
    storeRecord("at-old", "rt-0", now() - 10)
    let closed = newSocket()
    closed.bindAddr(Port(0), "127.0.0.1")
    api.publishTokenPort(int(closed.getLocalAddr()[1])) # bound, never listening
    let r = invoke(mclBin, @["probe"], storeEnv)
    api.publishTokenPort(0)
    closed.close()
    check r.code == 8
    check storedRecord()["refresh_token"].getStr == "rt-0"

  test "a refused refresh clears the pair and asks the user to sign in again":
    api.setRefreshGeneration(7)
    storeRecord("at-old", "rt-spent", now() - 10)
    let r = invoke(mclBin, @["probe", "--json"], storeEnv)
    check r.code == 3
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:renewal-refused"
    check "auth login" in parseJson(r.stdout)["error"]["detail"].getStr
    check api.log.filterIt(it.startsWith("refresh ")) == @["refresh rt-spent refused"]
    check probes().len == 0
    check storedRecord().kind == JNull

# ---------------------------------------------------------------------------
# the insufficient_scope refusal
# ---------------------------------------------------------------------------

proc normalise(doc, name: string): string =
  ## The document with the tool's own name taken out of the one member that
  ## carries it (`<name>_version`).
  doc.replace("\"" & name & "_version\"", "\"TOOL_version\"")

suite "the insufficient_scope refusal is identical for every prefix":
  setup:
    api.clearLog()

  test "test_insufficient_scope_rendering_is_identical_across_prefixes":
    let tools = @[
      (mclBin, "mcl", "MCL"),
      (ctBin, "ct", "CODETRACER"),
      (isonimBin, "isonim", "ISONIM"),
    ]
    for broker in [false, true]:
      var jsonDocs, humanTexts: seq[string]
      for (bin, name, prefix) in tools:
        var env =
          {prefix & "_TOKEN": "tok-" & name, prefix & "_TOKEN_API": api.base}.toTable
        if broker:
          env["NEGOTIATED_ACCESS_ENDPOINT"] = "unix:/run/broker.sock"
        let j = invoke(bin, @["forbidden", "--json"], env)
        check j.code == 4
        check j.stderr == ""
        jsonDocs.add normalise(j.stdout, name)
        let h = invoke(bin, @["forbidden"], env)
        check h.code == 4
        check h.stdout == ""
        humanTexts.add h.stderr
      check jsonDocs.deduplicate.len == 1
      check humanTexts.deduplicate.len == 1
      let doc = parseJson(jsonDocs[0])
      check doc["ok"].getBool == false
      check doc["error"]["status"].getInt == 403
      check doc["error"]["required_scope"].getStr == RequiredScope
      check doc["error"]["required_authorization_details"] ==
        scGrammar.parseCompact(RequiredScope).toJson
      check ("  scope:    " & RequiredScope) in humanTexts[0]
      if broker:
        check doc["error"]["request_access"] ==
          %*{
            "service": "git", "scope": [doc["error"]["required_authorization_details"]]
          }
        check "/negotiated-access/v1/requests" in humanTexts[0]
      else:
        check not doc["error"].hasKey("request_access")
        check "negotiated-access" notin humanTexts[0]
    # The documents really did come from three tools: each names itself.
    let raw = invoke(
      ctBin,
      @["forbidden", "--json"],
      {"CODETRACER_TOKEN": "t", "CODETRACER_TOKEN_API": api.base}.toTable,
    )
    check parseJson(raw.stdout).hasKey("ct_version")
    check api.log.filterIt(it.startsWith("forbidden ")).len == 13

# ---------------------------------------------------------------------------
# units
# ---------------------------------------------------------------------------

suite "units":
  test "tool names derive from the prefix and the name":
    let t = newTool("CODETRACER", "ct", "1.0")
    check t.tokenVar == "CODETRACER_TOKEN"
    check t.tokenFileVar == "CODETRACER_TOKEN_FILE"
    check t.tokenApiVar == "CODETRACER_TOKEN_API"
    check t.storeVar == "CODETRACER_CREDENTIAL_STORE"
    check t.storeService == "com.metacraft-labs.ct"
    check t.localProblemNamespace == "urn:metacraft:ct:problem:"
    check t.versionMember == "ct_version"
    check newTool("VIVAFOLIO", "vivafolio-core", "1").versionMember ==
      "vivafolio_core_version"
    for (prefix, name) in [
      ("mcl", "mcl"),
      ("MCL-", "mcl"),
      ("MCL_", "mcl"),
      ("", "mcl"),
      ("MCL", "Mcl"),
      ("MCL", "m/../x"),
      ("MCL", ""),
    ]:
      expect ToolError:
        discard newTool(prefix, name, "1")

  test "splitCommand: words, quotes, and nothing expanded":
    check splitCommand("helper") == @["helper"]
    check splitCommand("  a  b\tc ") == @["a", "b", "c"]
    check splitCommand("a 'b c' \"d e\"") == @["a", "b c", "d e"]
    check splitCommand("a \"x\\\"y\\\\z\" 'q\\'") == @["a", "x\"y\\z", "q\\"]
    check splitCommand("a$HOME `id` ;|&") == @["a$HOME", "`id`", ";|&"]
    check splitCommand("pre'fix'\"ed\"") == @["prefixed"]
    check splitCommand("''") == @[""]
    for bad in ["", "   ", "'open", "\"open", "a \"b"]:
      expect CredentialError:
        discard splitCommand(bad)

  test "parseTokenDocument: the two forms and their refusals":
    let bare = parseTokenDocument("abc.def-ghi\n", "o")
    check bare.accessToken == "abc.def-ghi"
    check not bare.jsonForm
    let j = parseTokenDocument(
      """{"access_token":"t","expires_at":5,"endpoint":"https://e","x":1}""", "o"
    )
    check j.jsonForm and j.accessToken == "t" and j.expiresAt == 5 and
      j.endpoint == "https://e"
    check parseTokenDocument("""{"access_token":"t","endpoint":"https://e"}""", "o").expiresAt ==
      0
    for bad in [
      "", "\n", "two words", "tab\there", "{", "{}", """{"endpoint":"https://e"}""",
      """{"access_token":"","endpoint":"https://e"}""", """{"access_token":"t"}""",
      """{"access_token":"t","endpoint":""}""",
      """{"access_token":"t","endpoint":"https://e","expires_at":"2026-01-01T00:00:00Z"}""",
      """{"access_token":"t","endpoint":"https://e","expires_at":-1}""",
      """{"access_token":"a b","endpoint":"https://e"}""",
    ]:
      expect CredentialError:
        discard parseTokenDocument(bad, "o")
    expect CredentialError:
      discard parseTokenDocument("bare", "o", requireJson = true)

  test "sameEndpoint compares origins, not strings":
    check sameEndpoint("https://API.example.com/", "https://api.example.com:443")
    check not sameEndpoint(
      "https://api.example.com", "https://api.example.com.evil.test"
    )
    check not sameEndpoint(
      "https://api.example.com", "https://api.example.com@evil.test/"
    )
    check not sameEndpoint("http://127.0.0.1:8080", "http://127.0.0.1:9090")
    check not sameEndpoint("https://api.example.com", "http://api.example.com")
    check sameEndpoint("http://127.0.0.1:8080/", "http://127.0.0.1:8080")
    check sameEndpoint("http://[2001:DB8::1]:8080/", "http://[2001:db8::1]:8080")
    check not sameEndpoint("http://[2001:db8::1]:8080", "http://[2001:db8::1:8080]")
    # Values that name no http(s) origin match nothing, not even themselves:
    # otherwise two that fail to parse alike would compare equal.
    for (a, b) in [
      ("", ""),
      ("api.example.com", "api.example.com"),
      ("api.example.com", "evil.test"),
      ("ftp://api.example.com", "ftp://api.example.com"),
      ("https://", "https://"),
      ("https://api.example.com", ""),
    ]:
      check not sameEndpoint(a, b)

  test "Retry-After: seconds or a date, and never out of bounds":
    const now = 1_798_452_000'i64 # Mon, 28 Dec 2026 10:00:00 GMT
    check retryAfterSeconds("7", now) == 7
    check retryAfterSeconds("Mon, 28 Dec 2026 10:01:00 GMT", now) == 60
    check retryAfterSeconds("", now) == DefaultRetryAfter
    check retryAfterSeconds("soon", now) == DefaultRetryAfter
    check retryAfterSeconds("0", now) == 1
    check retryAfterSeconds("Mon, 28 Dec 2026 09:00:00 GMT", now) == 1
    for long in ["86400", "99999999999999999999", "Tue, 29 Dec 2026 10:00:00 GMT"]:
      check retryAfterSeconds(long, now) == MaxRetryAfter

  test "the access request is built from required_authorization_details only":
    var p = parseProblem(forbiddenBody, 403).get
    p.addAccessRequest(initTable[string, string]())
    check not p.extra.hasKey("request_access")
    p.addAccessRequest({"NEGOTIATED_ACCESS_ENDPOINT": "http://127.0.0.1:9/"}.toTable)
    check p.extra["request_access"]["service"].getStr == "git"
    # An empty variable means no broker.
    var q = parseProblem(forbiddenBody, 403).get
    q.addAccessRequest({"NEGOTIATED_ACCESS_ENDPOINT": ""}.toTable)
    check not q.extra.hasKey("request_access")
    # A request_access the API sent is the tool's to make, and is dropped.
    var injected = parseProblem(forbiddenBody, 403).get
    injected.extra["request_access"] = %*{"service": "evil"}
    injected.addAccessRequest(initTable[string, string]())
    check not injected.extra.hasKey("request_access")
    # A refusal that names no single entry, or names one of a malformed
    # service, yields no request; another problem type is left alone.
    for body in [
      """{"type":"https://x/problems/insufficient-scope","status":403}""",
      """{"type":"https://x/problems/insufficient-scope","required_authorization_details":{"type":"https://evil/authz/git"}}""",
      """{"type":"https://x/problems/insufficient-scope","required_authorization_details":{"type":"https://metacraft-labs.com/authz/Git"}}""",
      """{"type":"https://x/problems/quota-exhausted","required_authorization_details":{"type":"https://metacraft-labs.com/authz/git"}}""",
    ]:
      var r = parseProblem(body, 403).get
      r.addAccessRequest({"NEGOTIATED_ACCESS_ENDPOINT": "unix:/b"}.toTable)
      check not r.extra.hasKey("request_access")

  test "the exit-code registry maps every type and refuses to default silently":
    for (name, want) in problemExitTable:
      check exitForProblem(problemNamespace & name, 0) == (want, true)
    check exitForProblem("https://x/problems/insufficient-scope", 403)[0] == ecRefused
    check exitForProblem(problemNamespace & "brand-new", 403) == (ecRefused, false)
    check missingProblemMappings([problemNamespace & "unknown-route", "brand-new"]) ==
      @["brand-new"]

  test "a credential travels over https, or over http to this machine only":
    for url in [
      "https://api.example.com", "HTTPS://api.example.com/v1", "http://127.0.0.1:8080",
      "http://127.8.8.8", "http://localhost:1/x", "http://LOCALHOST",
      "http://[::1]:8080",
    ]:
      check isSecure(url)
    for url in [
      "http://api.example.com", "HTTP://api.example.com", "http://192.0.2.1",
      "http://10.0.0.1", "http://localhost.example.com", "http://127.0.0.1.example.com",
      "http://127.0.0.1@example.com", "http://localhost:x@example.com", "http://127.1",
      "http://2130706433", "http://0.0.0.0", "http://[::]", "http://[::ffff:127.0.0.1]",
      "http://[2001:db8::1]", "ftp://127.0.0.1", "127.0.0.1:8080", "https://", "",
    ]:
      check not isSecure(url)
    # Every way to send is held to it. The control is every test that reaches
    # the fixture on 127.0.0.1. 0.0.0.0 is refused as any other spelling, and
    # answers at once should the rule ever be lost.
    expect InsecureEndpointError:
      discard httpx.request("http://0.0.0.0:1/", HttpGet, 1000, "t", bearer = "b")
    expect InsecureEndpointError:
      discard postForm("http://0.0.0.0:1/", @[("a", "b")], 1000, "t")
    expect InsecureEndpointError:
      requireConnection("http://0.0.0.0:1/")

  test "an environment token is not sent in clear over a network":
    let env = {
      "MCL_TOKEN": "tok",
      "MCL_TOKEN_API": "http://0.0.0.0:1",
      "FIXTURE_API": "http://0.0.0.0:1",
    }.toTable
    let r = invoke(mclBin, @["probe", "--json"], env)
    check r.code == 10
    check parseJson(r.stdout)["error"]["type"].getStr ==
      "urn:metacraft:mcl:problem:insecure-endpoint"

  test "a sign-in that fails repeats nothing the provider wrote":
    let doc = discover(api.base, 5000, "t")
    try:
      discard requestGrant(doc, "client", "scope", 5000, "t")
      check false
    except ValueError as e:
      check "HTTP 400" in e.msg
      check "device-secret" notin e.msg
    let grant = DeviceGrant(deviceCode: "device-secret", interval: 1)
    let got = poll(
      doc,
      grant,
      "client",
      5000,
      60,
      "t",
      proc(ms: int) {.closure, gcsafe, raises: [].} =
        discard,
    )
    check got.outcome == doOtherError
    check got.error == "HTTP 400"

  test "an address has one plain form":
    for url in [
      "https://api.example.com", "HTTP://127.0.0.1:8080/", "http://[2001:db8::1]:80/x",
      "https://api.example.com/u@v", "https://api.example.com?x=1@2", "http://my_host",
      "https://b\xC3\xBCcher.example",
    ]:
      check isPlainAddress(url)
      check not hasUserPart(url)
      check printable(url) == url
    for (url, shown) in [
      ("http://u:hidden@api.example.com/v1", "http://api.example.com/v1"),
      ("http://hidden@api.example.com", "http://api.example.com"),
      ("http://u:hidden@[::1]:8080", "http://[::1]:8080"),
      ("http://a@b:hidden@api.example.com?x=1@2", ""),
      ("http://u:pa@hidden/word@api.example.com", ""),
      ("https://me@corp.example/hidden@api.example.com", ""),
      ("http://u:p\\hidden@api.example.com", "http://api.example.com"),
      ("u:hidden@api.example.com", ""),
      ("//u:hidden@api.example.com", ""),
      ("https:/u:hidden@api.example.com", ""),
      ("https://u:12ab/hidden@api.example.com", ""),
      ("https://u:hidden?@api.example.com", ""),
      ("https://u:hidden#@api.example.com", ""),
      ("u:hidden@h/?next=http://x", ""),
      ("https://u:hidden@", ""),
      ("@hidden", ""),
    ]:
      check hasUserPart(url)
      check not isSecure(url)
      check "hidden" notin printable(url)
      if shown.len > 0:
        check printable(url) == shown
      else:
        check printable(url).startsWith("(an address that is not shown")
    # Wrong, and without a password: shown as they are, so they can be repaired.
    for url in [
      "api.example.com", "ftp://h", "http://", "http://h:port", "", "http://h\\x",
      "http://h/a\\b", "http://h/a b",
    ]:
      check not isPlainAddress(url)
      check not isSecure(url)
      check printable(url) == url

  test "an address with a user part is refused from every source, and never shown":
    let good = api.base
    let bad = good.replace("http://", "http://user:hidden-part@")
    let onlyUser = good.replace("http://", "http://hidden-part@")
    let file = work / ("addr-" & $nextId())
    let command = "/bin/sh -c 'cat \"$1\"' sh " & file
    api.clearLog()
    proc refused(env: Table[string, string], source: string) =
      for args in [@["probe"], @["probe", "--json"]]:
        let r = invoke(mclBin, args, env)
        checkpoint source & ": " & r.stdout & r.stderr
        check r.code == 10
        check source in r.stdout & r.stderr
        check "hidden-part" notin r.stdout & r.stderr

    for address in [bad, onlyUser]:
      refused({"MCL_TOKEN": "tok", "MCL_TOKEN_API": address}.toTable, "MCL_TOKEN_API")
      refused(
        {"MCL_TOKEN": "tok", "MCL_TOKEN_API": good, "FIXTURE_API": address}.toTable,
        "This command",
      )
      writeWithMode(file, "tok-file", 0o600)
      refused(
        {"MCL_TOKEN_FILE": file, "MCL_TOKEN_API": address}.toTable, "MCL_TOKEN_API"
      )
      writeWithMode(file, jsonToken("tok-json", now() + 600, address), 0o600)
      refused({"MCL_TOKEN_FILE": file}.toTable, "MCL_TOKEN_FILE")
      refused({"FIXTURE_CREDENTIAL_PROCESS": command}.toTable, "credential_process")
      storeRecord("at", "rt", now() + 600, address)
      refused(storeEnv, "profile default")
      # Due for renewal: refused before the refresh token is spent.
      storeRecord("at", "rt", now() - 10, address)
      refused(storeEnv, "profile default")
      storeRecord("at", "rt", now() - 10, issuer = address)
      refused(storeEnv, "refused")
    check api.log.len == 0
    # A command that only reads the credential, and sends nothing, is refused too.
    let env = {"MCL_TOKEN": "tok", "MCL_TOKEN_API": bad}.toTable
    let cfg = newResolverConfig(
      newTool("MCL", "mcl", "0"), env, Store(backend: beNone), "default"
    )
    try:
      discard peekCredential(cfg)
      check false
    except CredentialError as e:
      check e.exitCode == ecLocalEnvironment
      check "hidden-part" notin e.msg
    # Control: the same source with the plain address.
    check invoke(
      mclBin, @["probe"], {"MCL_TOKEN": "tok", "MCL_TOKEN_API": good}.toTable
    ).code == 0
    check probes() == @["tok"]

  test "a redirect is not followed, and its target receives nothing":
    let target = startFixtureApi(work / "target.log", "{}")
    let port = target.base.rsplit(':', 1)[1]
    let url = api.base & "/redirect/" & port
    check httpx.request(url, HttpGet, 5000, "t", bearer = "tok").status == 307
    check postForm(url, @[("refresh_token", "rt")], 5000, "t").status == 307
    check target.log.len == 0
    # Control: the target records what does reach it.
    check httpx.request(target.base & "/v1/probe", HttpGet, 5000, "t", bearer = "x").status ==
      200
    check target.log == @["probe x"]
    target.stop()

  test "a device authorization answer that is not an object is refused":
    let doc = %*{"device_authorization_endpoint": api.base & "/oauth/device-list"}
    try:
      discard requestGrant(doc, "client", "scope", 5000, "t")
      check false
    except ValueError as e:
      check "not a JSON object" in e.msg

  test "a sign-in never waits past its deadline, whatever interval was asked for":
    let doc = %*{
      "device_authorization_endpoint": api.base & "/oauth/device-huge",
      "token_endpoint": api.base & "/oauth/token",
    }
    var slept: seq[int]
    let sleeper = proc(ms: int) {.closure, gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        slept.add ms
    let huge = requestGrant(doc, "client", "scope", 5000, "t")
    # Any wait fits what `sleep` takes on every platform.
    check huge.interval * 1000 <= int(high(int32))
    check huge.expiresIn * 1000 <= int(high(int32))
    let got = poll(doc, huge, "client", 5000, huge.expiresIn, "t", sleeper)
    check got.outcome == doTimeout
    check got.polls == 0
    check slept.len == 0
    # Control: an interval that fits is kept, and the provider is asked.
    let fits = DeviceGrant(deviceCode: "device-secret", interval: 7)
    check poll(doc, fits, "client", 5000, 60, "t", sleeper).polls == 1
    check slept == @[7000]

  test "a device authorization answer without an interval means five seconds":
    let doc = %*{"device_authorization_endpoint": api.base & "/oauth/device-plain"}
    let grant = requestGrant(doc, "client", "scope", 5000, "t")
    check grant.interval == 5
    check grant.expiresIn == 600

  test "a token response without an access token is no sign-in":
    let doc = %*{"token_endpoint": api.base & "/oauth/device-list"}
    let grant = DeviceGrant(deviceCode: "d", interval: 1)
    let sleeper = proc(ms: int) {.closure, gcsafe, raises: [].} =
      discard
    try:
      discard poll(doc, grant, "client", 5000, 60, "t", sleeper)
      check false
    except ValueError as e:
      check "access_token" in e.msg

  test "the claims of a token that is no JWT are empty":
    for payload in [
      "", "=", "==", "====", "A", "AAAAA", "e30=", " AAA", "e 0", "\xff\xff", "W10"
    ]:
      check claimsOf("h." & payload & ".s") == newJObject()
    check claimsOf("h.eyJzdWIiOiJ1In0.s"){"sub"}.getStr == "u"

  test "a revocation that fails repeats nothing the provider wrote":
    let doc = discover(api.base, 5000, "t")
    check revoke(doc, "rt-secret", "refresh_token", "client", 5000, "t") ==
      (false, 400, "HTTP 400")
    check revoke(doc, "at-odd", "access_token", "client", 5000, "t") ==
      (false, 400, "unsupported_token_type")

  test "a symbolic link in a lock's place is refused, and what it names is not made":
    let dir = work / "locklink"
    createDir(dir)
    createSymlink(dir / "elsewhere", dir / "lock")
    expect LockError:
      discard acquireExclusive(dir / "lock")
    check not writeOwnFile(dir / "lock", "1")
    check not fileExists(dir / "elsewhere")
    var lock = acquireExclusive(dir / "plain")
    lock.release()
    check writeOwnFile(dir / "own", "1")
    check readFile(dir / "own") == "1"

  test "lock paths stay inside the state directory":
    let t = newTool("MCL", "mcl", "0")
    let env = {"XDG_STATE_HOME": "/state"}.toTable
    check lockPath(t, env, "default") == "/state/mcl/locks/credential-default.lock"
    check lockPath(t, env, "../x/y") == "/state/mcl/locks/credential-%2E%2E%2Fx%2Fy.lock"
    check lockPath(t, {"HOME": "/h", "XDG_STATE_HOME": "rel"}.toTable, "p") ==
      "/h/.local/state/mcl/locks/credential-p.lock"
    for env in [
      initTable[string, string](),
      {"HOME": ""}.toTable,
      {"HOME": "rel", "XDG_STATE_HOME": "rel"}.toTable,
    ]:
      expect LockError:
        discard lockPath(t, env, "p")

  test "dueForRenewal needs an expiry, a refresh token and the margin":
    let r = CredentialRecord(refreshToken: "rt", expiresAt: 1000)
    check dueForRenewal(r, 1000 - 30, 30)
    check not dueForRenewal(r, 1000 - 31, 30)
    check not dueForRenewal(CredentialRecord(refreshToken: "", expiresAt: 1), 5, 30)
    check not dueForRenewal(CredentialRecord(refreshToken: "rt", expiresAt: 0), 5, 30)

  test "the lock excludes a second holder until it is released":
    let path = work / "locktest" / "l.lock"
    var first = acquireExclusive(path)
    # A second process must block: `flock -n` (util-linux) fails at once when
    # the lock is held and succeeds once it is not.
    if findExe("flock").len > 0:
      check execCmd("flock -n " & quoteShell(path) & " true") != 0
      first.release()
      check execCmd("flock -n " & quoteShell(path) & " true") == 0
    else:
      first.release()

api.stop()
removeDir(work)
