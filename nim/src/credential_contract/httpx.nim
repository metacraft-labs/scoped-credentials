## The HTTP transport, and the one place a transport failure is classified.
##
## Every failure to reach a host (name resolution, connection, TLS, timeout)
## is raised here as `TransportError` and nowhere else, so a tool has exactly
## one place that maps it to "unreachable" (exit `8`).

import std/[httpclient, net, strutils, uri, tables]

type
  TransportError* = object of CatchableError
  Reply* = object
    status*: int
    body*: string
    headers*: Table[string, string] ## Lower-cased names.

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
    scheme & "://" & p.hostname.toLowerAscii & (if port.len > 0: ":" & port
    else: "")

  let na = norm(a)
  na.len > 0 and na == norm(b)
