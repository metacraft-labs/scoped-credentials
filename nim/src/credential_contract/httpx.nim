## The HTTP transport, and the one place a transport failure is classified.
##
## Every failure to reach a host (name resolution, connection, TLS, timeout)
## is raised here as `TransportError` and nowhere else, so a tool has exactly
## one place that maps it to "unreachable" (exit `8`).

import std/[httpclient, net, strutils, times, uri, tables]

type
  TransportError* = object of CatchableError
  InsecureEndpointError* = object of TransportError
    ## The address is refused: it would carry a credential in clear over a
    ## network, or holds a user name or password. Nothing was sent.

  NotConnectedError* = object of TransportError
    ## No connection was made, so nothing was sent.

  NotNowError* = object of TransportError
    ## The host answered 429 (RFC 6585 §4) or 503 (RFC 9110 §15.6.4).
    retryAfter*: int ## Seconds to wait before asking again.

  Reply* = object
    status*: int
    body*: string
    headers*: Table[string, string] ## Lower-cased names.

func isPlainAddress*(url: string): bool =
  ## Whether `url` is an address in its one plain form: `http` or `https`, a
  ## host, perhaps a port, perhaps a path. No user name, no password, nothing a
  ## parser could read in two ways.
  let lower = url.toLowerAscii
  var i =
    if lower.startsWith("https://"):
      8
    elif lower.startsWith("http://"):
      7
    else:
      return false
  for c in url:
    if c <= ' ' or c in {'\x7F', '\\'}:
      return false
  let host = i
  if i < url.len and url[i] == '[':
    while i < url.len and url[i] != ']':
      inc i
      if i < url.len and url[i] notin HexDigits + {':', '.', ']'}:
        return false
    if i >= url.len or i - host < 3:
      return false
    inc i
  else:
    # Beyond ASCII: a host name in the user's own script.
    while i < url.len and url[i] in Letters + Digits + {'.', '-', '_', '\x80' .. '\xFF'}:
      inc i
    if i == host:
      return false
  if i < url.len and url[i] == ':':
    inc i
    let port = i
    while i < url.len and url[i] in Digits:
      inc i
    if i == port or i - port > 5:
      return false
  i == url.len or url[i] in {'/', '?', '#'}

func hasUserPart*(url: string): bool =
  ## Whether `url` holds a user name or password, or an `@` where it cannot be
  ## told what stands before it. An `@` in the path of a plain address is not one.
  '@' in url and not isPlainAddress(url)

func printable*(url: string): string =
  ## `url` for a message: without a user name and password.
  if not hasUserPart(url):
    return url
  let start = url.find("://")
  if start > 0:
    let rest = url[start + 3 .. ^1]
    var stop = rest.find({'/', '?', '#'})
    if stop < 0:
      stop = rest.len
    let at = rest[0 ..< stop].rfind('@')
    if at >= 0:
      let without = url[0 ..< start + 3] & rest[at + 1 .. ^1]
      if isPlainAddress(without) and '@' notin without:
        return without
  "(an address that is not shown, because a password may be in it)"

func isLoopback(host: string): bool =
  ## This machine: `localhost` (RFC 6761 §6.3), 127.0.0.0/8 or `::1`. Any other
  ## spelling is not recognised, and so refused.
  if host.toLowerAscii == "localhost":
    return true
  try:
    let ip = parseIpAddress(host)
    case ip.family
    of IpAddressFamily.IPv4:
      ip.address_v4[0] == 127
    of IpAddressFamily.IPv6:
      ip == IPv6_loopback()
  except ValueError:
    false

proc isSecure*(url: string): bool =
  ## Whether a credential may travel to `url`: over `https`, or over `http` to
  ## this machine. The address is a plain one (`isPlainAddress`).
  if not isPlainAddress(url):
    return false
  let u = parseUri(url)
  case u.scheme.toLowerAscii
  of "https":
    u.hostname.len > 0
  of "http":
    isLoopback(u.hostname)
  else:
    false

proc requireSecure(url: string) {.raises: [InsecureEndpointError].} =
  if hasUserPart(url):
    raise newException(
      InsecureEndpointError,
      printable(url) & " was given with a user name or password in it and is refused",
    )
  if not isSecure(url):
    raise newException(
      InsecureEndpointError,
      url & " is refused: a credential is sent over https only, or over http to " &
        "this machine",
    )

proc collect(resp: Response): Reply =
  result.status = resp.code.int
  result.headers = initTable[string, string]()
  for k, v in resp.headers.pairs:
    result.headers[k.toLowerAscii] = v
  result.body = resp.body

proc request*(
    url: string,
    httpMethod: HttpMethod,
    timeoutMs: int,
    userAgent: string,
    body = "",
    bearer = "",
    contentType = "",
    extra: seq[(string, string)] = @[],
): Reply {.raises: [TransportError].} =
  ## One request; nothing is retried. A redirect is NOT followed: the
  ## endpoint is a security boundary, and following a 30x to another host
  ## would carry the `Authorization` header to a host the caller never named.
  ##
  ## Every request is held to `isSecure`, those without a credential too: what
  ## an identity provider answers in clear decides where credentials go next.
  requireSecure(url)
  var hdrs = newHttpHeaders()
  if bearer.len > 0:
    hdrs["Authorization"] = "Bearer " & bearer
  if contentType.len > 0:
    hdrs["Content-Type"] = contentType
  hdrs["Accept"] = "application/json, application/problem+json"
  for (k, v) in extra:
    hdrs[k] = v
  var c: HttpClient
  try:
    c = newHttpClient(timeout = timeoutMs, userAgent = userAgent, maxRedirects = 0)
    let resp = c.request(url, httpMethod = httpMethod, body = body, headers = hdrs)
    result = collect(resp)
  except TimeoutError as e:
    raise newException(TransportError, "the request to " & url & " timed out: " & e.msg)
  # There is deliberately no `except SslError` arm: it exists only in a
  # `-d:ssl` build, and naming it would make this module compile in one build
  # and not the other. A TLS failure is a transport failure like any other;
  # the message names it.
  except Exception as e:
    # `Exception` rather than `CatchableError`: `std/httpclient` carries
    # callback hooks, so its inferred effect set is the root type, and a
    # narrower arm would leave this proc unable to declare its `raises`.
    raise newException(TransportError, url & " could not be reached: " & e.msg)
  finally:
    if c != nil:
      try:
        c.close()
      except Exception:
        discard

proc postForm*(
    url: string, fields: seq[(string, string)], timeoutMs: int, userAgent: string
): Reply {.raises: [TransportError].} =
  ## An `application/x-www-form-urlencoded` POST, as OAuth 2.0 token and
  ## revocation endpoints take (RFC 6749 §3.2, RFC 7009 §2.1).
  var parts: seq[string]
  for (k, v) in fields:
    parts.add encodeUrl(k) & "=" & encodeUrl(v)
  request(
    url,
    HttpPost,
    timeoutMs,
    userAgent,
    body = parts.join("&"),
    contentType = "application/x-www-form-urlencoded",
  )

const
  DefaultRetryAfter* = 5 ## Seconds, when a 429 or 503 names no time.
  MaxRetryAfter* = 600
    ## Seconds. A longer wait is cut to this, so that a mistaken header does
    ## not keep a user out for days.

proc retryAfterSeconds*(header: string, now: int64): int {.raises: [].} =
  ## The wait a `Retry-After` header asks for (RFC 9110 §10.2.3: seconds, or an
  ## HTTP date), between 1 and `MaxRetryAfter`.
  let value = header.strip
  var wait = int64(DefaultRetryAfter)
  if value.len > 0 and value.allCharsInSet(Digits):
    wait =
      if value.len > 9:
        MaxRetryAfter
      else:
        try:
          parseBiggestInt(value)
        except ValueError:
          MaxRetryAfter
  elif value.len > 0:
    try:
      wait = parse(value, "ddd, dd MMM yyyy HH:mm:ss 'GMT'", utc()).toTime.toUnix - now
    except CatchableError:
      discard
  int(clamp(wait, 1, MaxRetryAfter))

proc raiseIfNotNow*(r: Reply, url: string) {.raises: [NotNowError].} =
  if r.status notin [429, 503]:
    return
  let e = newException(NotNowError, url & " answered HTTP " & $r.status)
  e.retryAfter =
    retryAfterSeconds(r.headers.getOrDefault("retry-after", ""), getTime().toUnix)
  raise e

proc requireConnection*(
    url: string
) {.raises: [InsecureEndpointError, NotConnectedError].} =
  ## Connects to the URL's host and closes the connection again. A request that
  ## must not be sent twice is sent only after this, because a failure of the
  ## request itself does not say whether it was sent.
  requireSecure(url)
  try:
    let u = parseUri(url)
    let port =
      if u.port.len > 0:
        parseInt(u.port)
      elif u.scheme.toLowerAscii == "https":
        443
      else:
        80
    dial(u.hostname, Port(port)).close()
  except Exception as e:
    # `Exception` for the same reason as in `request`.
    raise newException(NotConnectedError, url & " could not be reached: " & e.msg)

proc sameEndpoint*(a, b: string): bool =
  ## Whether two endpoint URLs name the same origin: scheme, host and port,
  ## case-folded, with a trailing slash and a default port normalised away.
  ## So `https://api.example.com/` and `https://API.example.com:443` are one
  ## endpoint, and `https://api.example.com.evil.test` is not. The comparison
  ## is on the PARSED authority (RFC 3986 §3.2), because a prefix test would
  ## accept that last one and a userinfo prefix would smuggle a host past it.
  ##
  ## A value that is not an `http` or `https` URL with a host names no
  ## endpoint, and is the same as nothing, itself included: two values that
  ## both fail to parse (`api.example.com` without a scheme, an empty
  ## string) would otherwise normalise to the same empty origin and match.
  proc norm(u: string): string =
    let p = parseUri(u.strip(chars = {'/'}))
    let scheme = p.scheme.toLowerAscii
    if scheme notin ["http", "https"] or p.hostname.len == 0:
      return ""
    var port = p.port
    if port.len == 0 or (scheme == "https" and port == "443") or
        (scheme == "http" and port == "80"):
      port = ""
    # `parseUri` drops the brackets of an IPv6 address; without them the
    # address's last group and a port would read alike.
    let host = p.hostname.toLowerAscii
    scheme & "://" & (if ':' in host: "[" & host & "]" else: host) &
      (if port.len > 0: ":" & port else: "")

  let na = norm(a)
  na.len > 0 and na == norm(b)
