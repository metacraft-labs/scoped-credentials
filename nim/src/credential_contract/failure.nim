## The output of a failed command, identical for every tool built on this
## package, and the access request an insufficient-scope refusal suggests.
##
## Under `--json` a failure is one JSON document on standard output and
## nothing else:
##
## ```json
## {"ok": false, "error": {…the problem document…}, "<name>_version": "…"}
## ```
##
## `error` is the API's RFC 9457 problem document verbatim (or a local one).
## For an insufficient-scope refusal (`403`, problem type
## `…/insufficient-scope`, RFC 6750 §3.1) it therefore carries the API's
## `required_scope`, `required_authorization_details`, `approval` and
## `filter_mismatch` members as the API sent them, and the human form prints
## the required scope on its own line.
##
## When the environment variable `NEGOTIATED_ACCESS_ENDPOINT` is set (a
## Negotiated Access broker is serving the session), the tool adds one local
## member, `request_access`: the body of the access request the agent can
## send to the broker's `POST /negotiated-access/v1/requests` to ask for that
## scope,
##
## ```json
## {"service": "git", "scope": [{…required_authorization_details…}]}
## ```
##
## built only from `required_authorization_details` and never sent by the
## tool itself. The agent adds its own `request_id` and `reason`. When the
## variable is unset or empty, or the refusal does not name one entry, there
## is no such member, and a `request_access` member an API put in its own
## document is dropped, because it is the tool's to make.

import std/[json, strutils, tables]
import ./[exitcodes, problem, tool]

const
  AuthzTypePrefix* = "https://metacraft-labs.com/authz/"
    ## Every scope entry's `type` is this prefix followed by its service.
  NegotiatedAccessVar* = "NEGOTIATED_ACCESS_ENDPOINT"

func isServiceName(s: string): bool =
  if s.len == 0 or s[0] notin {'a' .. 'z'}:
    return false
  for c in s:
    if c notin {'a' .. 'z', '0' .. '9', '_'}:
      return false
  true

proc isInsufficientScope*(p: Problem): bool =
  shortProblemName(p.typeUri) == "insufficient-scope"

proc accessRequestBody*(p: Problem): JsonNode =
  ## The access-request body for the entry an insufficient-scope refusal
  ## names, or nil when it names none that can be asked for.
  if not p.isInsufficientScope or p.extra.isNil:
    return nil
  let entry = p.extra{"required_authorization_details"}
  if entry.isNil or entry.kind != JObject:
    return nil
  let t = entry{"type"}
  if t.isNil or t.kind != JString or not t.getStr.startsWith(AuthzTypePrefix):
    return nil
  let service = t.getStr[AuthzTypePrefix.len .. ^1]
  if not service.isServiceName:
    return nil
  %*{"service": service, "scope": [entry.copy]}

proc addAccessRequest*(p: var Problem, env: Table[string, string]) =
  ## Adds `request_access` to an insufficient-scope refusal when a broker is
  ## present; see the module comment.
  if p.extra.isNil:
    p.extra = newJObject()
  if not p.isInsufficientScope:
    return
  if p.extra.hasKey("request_access"):
    p.extra.delete("request_access")
  if env.getOrDefault(NegotiatedAccessVar, "").len == 0:
    return
  let body = accessRequestBody(p)
  if not body.isNil:
    p.extra["request_access"] = body

proc envelope*(t: Tool, ok: bool, payload: JsonNode, isError: bool): JsonNode =
  ## The top level of every `--json` document: `ok`, then `data` or `error`,
  ## then the tool's version under `<name>_version`.
  result = newJObject()
  result["ok"] = %ok
  if isError:
    result["error"] = payload
  else:
    result["data"] = payload
  result[t.versionMember] = %t.version

proc failureJson*(t: Tool, p: Problem): string =
  ## The `--json` failure document, exactly as written to standard output:
  ## one document and no trailing byte.
  $envelope(t, false, p.toJson, isError = true)

proc failureHuman*(p: Problem, color = false): string =
  ## The human failure text, for standard error.
  render(p, "error", color)
