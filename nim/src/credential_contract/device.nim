## The identity-provider client: discovery, the OAuth 2.0 device
## authorization grant (RFC 8628), the refresh-token grant (RFC 6749 §6) and
## token revocation (RFC 7009).
##
## The four token-endpoint errors of RFC 8628 §3.5 are handled SEPARATELY: a
## client that treats them alike either hammers the identity provider or
## reports a refusal as a timeout. `authorization_pending` keeps polling at
## the current interval; `slow_down` increases the interval by 5 seconds and
## keeps polling; `access_denied` and `expired_token` each end the flow with
## their own outcome.
##
## https://www.rfc-editor.org/rfc/rfc8628
## https://www.rfc-editor.org/rfc/rfc6749#section-6
## https://www.rfc-editor.org/rfc/rfc7009

import std/[base64, json, os, osproc, strtabs, strutils, times, httpclient]
import ./httpx

type
  DeviceOutcome* = enum
    doSuccess = "success"
    doAccessDenied = "access_denied"
    doExpired = "expired_token"
    doTimeout = "timeout"
    doOtherError = "error"

  DeviceGrant* = object
    deviceCode*: string
    userCode*: string
    verificationUri*: string
    verificationUriComplete*: string
    expiresIn*: int
    interval*: int

  PollResult* = object
    outcome*: DeviceOutcome
    error*: string
    tokens*: JsonNode
    pending*: int
    slowDowns*: int
    polls*: int

  RefreshOutcome* = enum
    roRenewed ## The issuer answered with a new token response.
    roRefused ## The issuer refused the refresh token, or answered without a token.

  RefreshResult* = object
    outcome*: RefreshOutcome
    tokens*: JsonNode ## The token response, on `roRenewed`.
    status*: int ## The HTTP status the token endpoint answered.
    error*: string ## Its `error` member, or a description, on `roRefused`.

proc namedError(body: string, status: int): string =
  ## What a message says of an answer that is an error: its `error` member when
  ## that is a code RFC 6749 §5.2, RFC 7009 §2.2.1 or RFC 8628 §3.5 defines, else
  ## the status. Any other text is the issuer's own, and could repeat a token or
  ## a device code.
  const known = [
    "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
    "unsupported_grant_type", "invalid_scope", "authorization_pending", "slow_down",
    "access_denied", "expired_token", "unsupported_token_type",
  ]
  try:
    let doc = parseJson(body)
    if doc.kind == JObject and doc{"error"}.getStr("") in known:
      return doc{"error"}.getStr
  except CatchableError:
    discard
  "HTTP " & $status

proc refuseUserPart(doc: JsonNode, name: string) {.raises: [InsecureEndpointError].} =
  ## Refuses an answer of the identity provider whose member `name` is an address
  ## with a user name or password.
  let address = doc{name}.getStr("")
  if hasUserPart(address):
    raise newException(
      InsecureEndpointError,
      "the identity provider's answer gives as " & name & " an address with a user " &
        "name or password in it, and it is refused: " & printable(address),
    )

proc discover*(
    issuer: string, timeoutMs: int, userAgent: string
): JsonNode {.raises: [TransportError, ValueError].} =
  ## The issuer's OpenID Provider Configuration
  ## (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig).
  ## Every endpoint is READ from it rather than assembled from the issuer.
  let url = issuer.strip(chars = {'/'}) & "/.well-known/openid-configuration"
  let r = httpx.request(url, HttpGet, timeoutMs, userAgent)
  r.raiseIfNotNow(url)
  if r.status != 200:
    raise newException(
      ValueError,
      "the identity provider at " & issuer & " did not serve a discovery " &
        "document (HTTP " & $r.status & ")",
    )
  try:
    result = parseJson(r.body)
  except CatchableError:
    raise newException(ValueError, "the discovery document at " & url & " is not JSON")
  if result.kind != JObject:
    raise newException(
      ValueError, "the discovery document at " & url & " is not a JSON object"
    )
  for name in ["token_endpoint", "revocation_endpoint", "device_authorization_endpoint"]:
    result.refuseUserPart(name)

const
  MaxLifetime = 10 * 365 * 24 * 3600
    ## Seconds. An access token that lives longer is taken to live this long,
    ## so that no sum with it overflows.
  MaxGrantTime = 24 * 3600
    ## Seconds. The same for a device code and its interval, which are waited
    ## for: `sleep` takes 32 bits of milliseconds on Windows.

proc expiryOf*(tokens: JsonNode, now: int64): int64 =
  ## When the access token of a token response expires, as Unix time; 0 when
  ## the response states no lifetime, which means unknown and not expired.
  let lifetime = tokens{"expires_in"}.getBiggestInt(0)
  if lifetime > 0:
    now + min(lifetime, MaxLifetime)
  else:
    0

proc requestGrant*(
    doc: JsonNode, clientId, scope: string, timeoutMs: int, userAgent: string
): DeviceGrant {.raises: [TransportError, ValueError].} =
  ## RFC 8628 §3.1 and §3.2.
  let ep = doc{"device_authorization_endpoint"}.getStr("")
  if ep.len == 0:
    raise newException(
      ValueError, "the identity provider publishes no device_authorization_endpoint"
    )
  let r =
    postForm(ep, @[("client_id", clientId), ("scope", scope)], timeoutMs, userAgent)
  if r.status != 200:
    raise newException(
      ValueError, "device authorization was refused: " & namedError(r.body, r.status)
    )
  var body: JsonNode
  try:
    body = parseJson(r.body)
  except CatchableError:
    raise newException(ValueError, "the device authorization response is not JSON")
  if body.kind != JObject:
    raise
      newException(ValueError, "the device authorization response is not a JSON object")
  # RFC 8628 §3.2 requires these; a response missing one is not a grant, and
  # proceeding on a partial one produces a poll loop with no device code. An
  # absent `interval` means 5 seconds.
  for f in ["device_code", "user_code", "verification_uri", "expires_in"]:
    if not body.hasKey(f):
      raise
        newException(ValueError, "the device authorization response is missing " & f)
  for name in ["verification_uri", "verification_uri_complete"]:
    body.refuseUserPart(name)
  result.deviceCode = body["device_code"].getStr
  result.userCode = body["user_code"].getStr
  result.verificationUri = body["verification_uri"].getStr
  # `verification_uri_complete` is OPTIONAL in §3.2.
  result.verificationUriComplete =
    body{"verification_uri_complete"}.getStr(result.verificationUri)
  result.expiresIn = clamp(body["expires_in"].getInt, 0, MaxGrantTime)
  result.interval = clamp(body{"interval"}.getInt(5), 1, MaxGrantTime)

proc scrubbedEnvironment*(scrub: openArray[string]): StringTableRef =
  ## This process's environment without the variables named in `scrub`: the
  ## environment of every process a tool starts, so a credential variable is
  ## never re-exported to it.
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs():
    if k in scrub:
      continue
    result[k] = v

proc openBrowser*(url: string, scrub: openArray[string]): string =
  ## Opens `url` in the system browser if one is available, and returns the
  ## launcher used, or "" if none was. The caller prints the URI and the code
  ## either way: the browser opened may not be the one the user is signed
  ## into. The browser's environment lacks every variable in `scrub` (the
  ## tool's credential variables).
  if getEnv("SSH_CONNECTION").len > 0 or getEnv("SSH_TTY").len > 0:
    # A remote shell's $DISPLAY, when set, points at a display the user is
    # not sitting in front of. RFC 8628 exists for exactly this case.
    if getEnv("DISPLAY").len == 0 and getEnv("WAYLAND_DISPLAY").len == 0:
      return ""
  let childEnv = scrubbedEnvironment(scrub)
  var candidates: seq[string]
  let fromEnv = getEnv("BROWSER")
  if fromEnv.len > 0:
    candidates.add fromEnv
  else:
    when defined(macosx):
      candidates.add "open"
    elif defined(windows):
      candidates.add "explorer.exe"
    else:
      candidates.add ["xdg-open", "gio", "www-browser"]
  for c in candidates:
    let exe = findExe(c)
    if exe.len == 0:
      continue
    try:
      # `poDaemon` detaches the browser from this process group, and `close`
      # releases the pipe handles without killing it: the approval happens
      # somewhere the tool is not, so the browser must outlive the command.
      let p = startProcess(
        exe, args = [url], env = childEnv, options = {poStdErrToStdOut, poDaemon}
      )
      close(p)
      return c
    except CatchableError:
      continue
  ""

proc poll*(
    doc: JsonNode,
    grant: DeviceGrant,
    clientId: string,
    timeoutMs: int,
    deadlineSecs: int,
    userAgent: string,
    sleepFn: proc(ms: int) {.closure, gcsafe, raises: [].} = nil,
): PollResult {.raises: [TransportError, ValueError].} =
  ## RFC 8628 §3.4 and §3.5. It never waits past the deadline: when the next
  ## request may only be sent after it, the outcome is `doTimeout`.
  let ep = doc{"token_endpoint"}.getStr("")
  if ep.len == 0:
    raise newException(ValueError, "the identity provider publishes no token_endpoint")
  var interval = grant.interval
  let deadline = epochTime() + float(deadlineSecs)
  result.tokens = newJNull()
  result.outcome = doTimeout
  while true:
    if epochTime() + float(interval) >= deadline:
      return
    if sleepFn != nil:
      sleepFn(interval * 1000)
    else:
      sleep(interval * 1000)
    inc result.polls
    let r = postForm(
      ep,
      @[
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", grant.deviceCode),
        ("client_id", clientId),
      ],
      timeoutMs,
      userAgent,
    )
    if r.status == 200:
      try:
        result.tokens = parseJson(r.body)
      except CatchableError:
        raise newException(ValueError, "the token response is not JSON")
      if result.tokens{"access_token"}.getStr("").len == 0:
        raise newException(ValueError, "the token response carries no access_token")
      result.outcome = doSuccess
      return
    let err = namedError(r.body, r.status)
    case err
    of "authorization_pending":
      inc result.pending
    of "slow_down":
      inc result.slowDowns
      interval += 5 # RFC 8628 §3.5: increase the interval, keep polling
    of "access_denied":
      result.outcome = doAccessDenied
      result.error = err
      return
    of "expired_token":
      result.outcome = doExpired
      result.error = err
      return
    else:
      result.outcome = doOtherError
      result.error = err
      return

proc refresh*(
    doc: JsonNode, refreshToken, clientId: string, timeoutMs: int, userAgent: string
): RefreshResult {.raises: [TransportError, ValueError].} =
  ## One refresh-token grant (RFC 6749 §6) at the token endpoint the
  ## discovery document publishes.
  ##
  ## A `NotConnectedError` means that nothing was sent. A `NotNowError` means
  ## that the issuer cannot serve the request now; it is taken not to have
  ## processed it. Every other refusal is `roRefused`, whatever its `error`
  ## code: an issuer that
  ## rotates refresh tokens may answer a spent one with `invalid_request`
  ## rather than `invalid_grant`, so the outcome must not depend on the code.
  ## A `TransportError` means the request may have been sent and its answer
  ## lost; the caller cannot know whether the token was spent.
  let ep = doc{"token_endpoint"}.getStr("")
  if ep.len == 0:
    raise newException(ValueError, "the identity provider publishes no token_endpoint")
  requireConnection(ep)
  let r = postForm(
    ep,
    @[
      ("grant_type", "refresh_token"),
      ("refresh_token", refreshToken),
      ("client_id", clientId),
    ],
    timeoutMs,
    userAgent,
  )
  r.raiseIfNotNow(ep)
  result.status = r.status
  var body: JsonNode
  try:
    body = parseJson(r.body)
  except CatchableError:
    body = newJNull()
  if r.status == 200 and body.kind == JObject and body{"access_token"}.getStr("").len > 0:
    result.outcome = roRenewed
    result.tokens = body
    return
  result.outcome = roRefused
  result.error =
    if r.status == 200:
      "the token response carried no access_token"
    else:
      namedError(r.body, r.status)

proc claimsOf*(jwt: string): JsonNode =
  ## The payload of a JWT, WITHOUT verifying it, for display only. A token
  ## that is not a JWT yields an empty object.
  var parts: seq[string]
  for p in jwt.split('.'):
    parts.add p
  if parts.len != 3:
    return newJObject()
  var seg = parts[1]
  # `base64.decode` skips white space and can then read past its input.
  if seg.len == 0 or not seg.allCharsInSet(Letters + Digits + {'-', '_'}):
    return newJObject()
  # base64url -> base64, then pad.
  seg = seg.replace('-', '+').replace('_', '/')
  while seg.len mod 4 != 0:
    seg.add '='
  try:
    let n = parseJson(base64.decode(seg))
    if n.kind == JObject:
      n
    else:
      newJObject()
  except CatchableError:
    newJObject()

proc revoke*(
    doc: JsonNode, token, hint, clientId: string, timeoutMs: int, userAgent: string
): (bool, int, string) {.raises: [TransportError].} =
  ## RFC 7009 revocation at the endpoint the discovery document publishes.
  let ep = doc{"revocation_endpoint"}.getStr("")
  if ep.len == 0:
    return (false, 0, "the identity provider publishes no revocation_endpoint")
  let r = postForm(
    ep,
    @[("token", token), ("token_type_hint", hint), ("client_id", clientId)],
    timeoutMs,
    userAgent,
  )
  (
    r.status == 200,
    r.status,
    if r.status == 200:
      ""
    else:
      namedError(r.body, r.status),
  )
