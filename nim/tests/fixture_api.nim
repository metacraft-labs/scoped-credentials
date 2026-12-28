## A real HTTP API and identity provider for the credential-contract tests: a
## listening socket on 127.0.0.1, in its own thread, that records every
## request it answers to a log file the test reads.
##
## Routes:
##
## - `GET /v1/probe`: `200`, and records `probe <bearer>`;
## - `GET /v1/forbidden`: the `403` insufficient-scope refusal the test hands
##   it (built by this repository's verifier, `refusal.problemDocument`), and
##   records `forbidden <bearer>`;
## - `GET /.well-known/openid-configuration`: a discovery document naming
##   this server's token endpoint, and records `discovery`;
## - `POST /oauth/token` with `grant_type=refresh_token`: a refresh-token
##   grant with ROTATION ON USE, as an identity provider that rotates refresh
##   tokens behaves: only the current refresh token (`rt-<n>`) is accepted,
##   and it is answered, after a delay that widens the window in which two
##   clients can race, with `at-<n+1>` / `rt-<n+1>`. Any other refresh token
##   is refused with `400 invalid_grant`. Records `refresh <presented> ok` or
##   `refresh <presented> refused`. After `failNextRefresh` the next one is
##   answered with that status, or cut off without an answer, and recorded as
##   `refresh <presented> failed`.
##
## Requests are answered one at a time, so the log is in the order the server
## saw them. Nothing here is a mock of the package's own code: the package
## talks to it over a real socket, as it would to a real API.

import std/[atomics, net, os, strutils]

type
  ApiState = object
    port: Atomic[int]
    ready: Atomic[bool]
    stop: Atomic[bool]
    generation: Atomic[int] ## n of the current refresh token `rt-<n>`.
    userPart: Atomic[bool] ## Discovery names an address with a password.
    failNext: Atomic[int] ## The status of the next refresh; -1 cuts it off.
    tokenPort: Atomic[int] ## The port of the published token endpoint; 0: this one.
    refreshDelayMs: int
    accessTtl: Atomic[int]
    logPath: ptr UncheckedArray[char]
    logPathLen: int
    forbidden: ptr UncheckedArray[char]
    forbiddenLen: int

  FixtureApi* = ref object
    state: ptr ApiState
    thread: Thread[ptr ApiState]

proc toShared(s: string): (ptr UncheckedArray[char], int) =
  let p = cast[ptr UncheckedArray[char]](allocShared0(max(1, s.len)))
  for i, c in s:
    p[i] = c
  (p, s.len)

proc fromShared(p: ptr UncheckedArray[char], n: int): string =
  result = newString(n)
  for i in 0 ..< n:
    result[i] = p[i]

proc record(st: ptr ApiState, line: string) =
  let f = open(fromShared(st.logPath, st.logPathLen), fmAppend)
  try:
    f.writeLine line
  finally:
    f.close()

proc respond(client: Socket, status, contentType, body: string, extra = "") =
  client.send(
    "HTTP/1.1 " & status & "\r\nContent-Type: " & contentType & "\r\nContent-Length: " &
      $body.len & "\r\n" & extra & "Connection: close\r\n\r\n" & body
  )

proc formValue(body, name: string): string =
  for pair in body.split('&'):
    let eq = pair.find('=')
    if eq > 0 and pair[0 ..< eq] == name:
      return pair[eq + 1 .. ^1].replace("%2D", "-").replace("%5F", "_")
  ""

proc handle(st: ptr ApiState, client: Socket) =
  let requestLine = client.recvLine(timeout = 5000)
  if requestLine.len == 0:
    return # A connection that was only tried, and closed.
  var bearer = ""
  var contentLength = 0
  while true:
    let line = client.recvLine(timeout = 5000)
    if line.len == 0 or line == "\r\n":
      break
    let lower = line.toLowerAscii
    if lower.startsWith("authorization: bearer "):
      bearer = line["authorization: bearer ".len .. ^1].strip
    elif lower.startsWith("content-length:"):
      contentLength = parseInt(line["content-length:".len .. ^1].strip)
  let body =
    if contentLength > 0:
      client.recv(contentLength, timeout = 5000)
    else:
      ""
  let parts = requestLine.split(' ')
  let (meth, path) =
    if parts.len >= 2:
      (parts[0], parts[1])
    else:
      ("", "")
  let base = "http://127.0.0.1:" & $st.port.load
  if meth == "GET" and path == "/v1/probe":
    st.record("probe " & bearer)
    client.respond("200 OK", "application/json", """{"ok":true}""")
  elif path.startsWith("/redirect/"):
    # To the same machine's port the path names.
    st.record("redirect " & bearer)
    client.respond(
      "307 Temporary Redirect",
      "text/plain",
      "",
      "Location: http://127.0.0.1:" & path["/redirect/".len .. ^1] & "/v1/probe\r\n",
    )
  elif meth == "POST" and path == "/oauth/device-list":
    client.respond("200 OK", "application/json", "[]")
  elif meth == "POST" and path == "/oauth/device-plain":
    client.respond(
      "200 OK",
      "application/json",
      """{"device_code":"d","user_code":"u","verification_uri":"http://127.0.0.1/",""" &
        """"expires_in":600}""",
    )
  elif meth == "POST" and path == "/oauth/device-huge":
    client.respond(
      "200 OK",
      "application/json",
      """{"device_code":"d","user_code":"u","verification_uri":"http://127.0.0.1/",""" &
        """"expires_in":9223372036854775807,"interval":9223372036854775807}""",
    )
  elif meth == "GET" and path == "/v1/forbidden":
    st.record("forbidden " & bearer)
    client.respond(
      "403 Forbidden",
      "application/problem+json",
      fromShared(st.forbidden, st.forbiddenLen),
      "WWW-Authenticate: Bearer error=\"insufficient_scope\"\r\n",
    )
  elif meth == "GET" and path == "/.well-known/openid-configuration":
    st.record("discovery")
    if st.userPart.load:
      client.respond(
        "200 OK", "application/json",
        """{"token_endpoint":"http://user:hidden-part@127.0.0.1:1/token"}""",
      )
      return
    let tokenBase =
      if st.tokenPort.load > 0:
        "http://127.0.0.1:" & $st.tokenPort.load
      else:
        base
    client.respond(
      "200 OK",
      "application/json",
      """{"issuer":"""" & base & """","token_endpoint":"""" & tokenBase &
        """/oauth/token","revocation_endpoint":"""" & base &
        """/oauth/revoke","device_authorization_endpoint":"""" & base &
        """/oauth/device"}""",
    )
  elif meth == "POST" and (
    path == "/oauth/device" or
    (path == "/oauth/token" and "device_code" in formValue(body, "grant_type"))
  ):
    # A careless provider, which repeats what it was sent or keeps.
    client.respond(
      "400 Bad Request", "application/json", """{"error":"device-secret is unknown"}"""
    )
  elif meth == "POST" and path == "/oauth/revoke":
    let token = formValue(body, "token")
    client.respond(
      "400 Bad Request",
      "application/json",
      if token == "at-odd":
        """{"error":"unsupported_token_type"}"""
      else:
        """{"error":"""" & token & """ is unknown"}""",
    )
  elif meth == "POST" and path == "/oauth/token" and
      formValue(body, "grant_type") == "refresh_token":
    let presented = formValue(body, "refresh_token")
    if st.failNext.load != 0:
      let status = st.failNext.exchange(0)
      st.record("refresh " & presented & " failed")
      if status > 0:
        # The error text repeats the token, as a careless provider might.
        client.respond(
          $status & " Failed",
          "application/json",
          """{"error":"""" & presented & """"}""",
          "Retry-After: 5\r\n",
        )
      return
    let n = st.generation.load
    if presented == "rt-" & $n:
      sleep(st.refreshDelayMs)
      st.generation.store(n + 1)
      st.record("refresh " & presented & " ok")
      client.respond(
        "200 OK",
        "application/json",
        """{"access_token":"at-""" & $(n + 1) & """","refresh_token":"rt-""" & $(n + 1) &
          """","token_type":"Bearer","expires_in":""" & $st.accessTtl.load & "}",
      )
    else:
      st.record("refresh " & presented & " refused")
      client.respond(
        "400 Bad Request", "application/json", """{"error":"invalid_grant"}"""
      )
  else:
    st.record("unknown " & meth & " " & path & " " & bearer)
    client.respond("404 Not Found", "application/json", "{}")

proc serve(st: ptr ApiState) {.thread.} =
  let server = newSocket()
  server.setSockOpt(OptReuseAddr, true)
  server.bindAddr(Port(0), "127.0.0.1")
  server.listen()
  st.port.store(int(server.getLocalAddr()[1]))
  st.ready.store(true)
  while true:
    var client: Socket
    server.accept(client)
    if st.stop.load:
      client.close()
      break
    try:
      handle(st, client)
    except CatchableError:
      discard
    client.close()
  server.close()

proc startFixtureApi*(
    logPath, forbiddenBody: string, refreshDelayMs = 600, accessTtl = 600
): FixtureApi =
  ## Starts the server on a free port. `forbiddenBody` is the problem document
  ## `GET /v1/forbidden` answers with.
  let st = createShared(ApiState)
  (st.logPath, st.logPathLen) = toShared(logPath)
  (st.forbidden, st.forbiddenLen) = toShared(forbiddenBody)
  st.refreshDelayMs = refreshDelayMs
  st.accessTtl.store(accessTtl)
  writeFile(logPath, "")
  result = FixtureApi(state: st)
  createThread(result.thread, serve, st)
  while not st.ready.load:
    cpuRelax()

proc base*(a: FixtureApi): string =
  "http://127.0.0.1:" & $a.state.port.load

proc setRefreshGeneration*(a: FixtureApi, n: int) =
  ## Makes `rt-<n>` the one refresh token the server accepts.
  a.state.generation.store(n)

proc failNextRefresh*(a: FixtureApi, status: int) =
  ## Fails the next refresh with `status` (and `Retry-After: 5`), or cuts the
  ## connection once the request was read when `status` is -1.
  a.state.failNext.store(status)

proc setAccessTtl*(a: FixtureApi, seconds: int) =
  ## The `expires_in` of the next access tokens.
  a.state.accessTtl.store(seconds)

proc publishTokenPort*(a: FixtureApi, port: int) =
  ## Publishes a token endpoint on another port; 0 publishes this server's.
  a.state.tokenPort.store(port)

proc publishUserPart*(a: FixtureApi, on: bool) =
  ## Publishes a token endpoint with a user name and password in it.
  a.state.userPart.store(on)

proc log*(a: FixtureApi): seq[string] =
  ## Every request recorded so far, in order.
  for line in readFile(fromShared(a.state.logPath, a.state.logPathLen)).splitLines:
    if line.len > 0:
      result.add line

proc clearLog*(a: FixtureApi) =
  writeFile(fromShared(a.state.logPath, a.state.logPathLen), "")

proc stop*(a: FixtureApi) =
  a.state.stop.store(true)
  let wake = newSocket()
  try:
    wake.connect("127.0.0.1", Port(a.state.port.load))
  except CatchableError:
    discard
  wake.close()
  joinThread(a.thread)
  deallocShared(a.state.logPath)
  deallocShared(a.state.forbidden)
  deallocShared(a.state)
