## The refusal of a request the credential does not cover
## (`docs/semantics.md` §6.1).
##
## The service answers `403` with the problem type `…/insufficient-scope` of
## its own API, an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem
## document, and the header
## `WWW-Authenticate: Bearer error="insufficient_scope", scope="<compact>"`
## ([RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3)). The
## problem document's extension members are:
##
## - `required_scope`: the compact string of the smallest entry that covers
##   the request, built from the descriptor's single resource, with no filter;
## - `required_authorization_details`: the same entry in canonical form;
## - `approval`: `per_call` when the action is `pay`, `send` or `publish`;
## - `filter_mismatch`: the attribute names whose filter the resource failed,
##   sorted, never their values.
##
## The refusal names only what this request lacked: never the credential's
## other entries or its parent. When the smallest entry is not one compact
## string (several resources, no template, or a tenant outside the selected
## organisation; §7 of the statement), `required_scope` and
## `required_authorization_details` are left out and the challenge carries no
## `scope` parameter.

import std/[json, options, strutils]
import ./[coverage, grammar]

const
  InsufficientScopeStatus* = 403
  InsufficientScopeTitle* = "Insufficient scope"

type RefusalError* = object of ValueError ## A value that cannot be put in a challenge.

proc challengeValue(s: string): string =
  ## A quoted-string value of RFC 6750 §3. A compact string never contains
  ## `"` or `\`; anything that does is not one and is refused rather than
  ## escaped into the header.
  for c in s:
    if c in {'"', '\\'} or c < ' ' or c == '\x7F':
      raise newException(RefusalError, "a challenge value would need escaping")
  '"' & s & '"'

proc wwwAuthenticate*(
    requiredScope: Option[string]
): string {.raises: [RefusalError].} =
  ## The `WWW-Authenticate` value of an insufficient-scope refusal.
  result = "Bearer error=\"insufficient_scope\""
  if requiredScope.isSome:
    result.add ", scope="
    result.add challengeValue(requiredScope.get)

proc problemDocument*(
    problemType: string,
    requiredEntry: Option[Entry],
    action: Action,
    approvalPerCall: bool,
    filterMismatch: openArray[string],
): JsonNode =
  ## The RFC 9457 problem document of an insufficient-scope refusal.
  result = %*{
    "type": problemType,
    "status": InsufficientScopeStatus,
    "title": InsufficientScopeTitle,
  }
  if requiredEntry.isSome:
    var e = requiredEntry.get
    # The smallest entry has one action and no filter (§6.1).
    e.actions = {action}
    e.filter = @[]
    result["required_scope"] = %compactFor(e, $action)
    result["required_authorization_details"] = e.toJson
  if approvalPerCall:
    result["approval"] = %"per_call"
  if filterMismatch.len > 0:
    result["filter_mismatch"] = %filterMismatch

type InsufficientScopeResponse* = object
  status*: int
  wwwAuthenticate*: string
  problem*: JsonNode

proc insufficientScopeResponse*(
    problemType: string, d: Decision
): InsufficientScopeResponse {.raises: [RefusalError].} =
  ## The status, challenge and problem document for a decision of
  ## `dkInsufficientScope`.
  if d.kind != dkInsufficientScope:
    raise newException(RefusalError, "the decision is not insufficient scope")
  if not problemType.endsWith("/insufficient-scope"):
    raise newException(RefusalError, "the problem type is not …/insufficient-scope")
  InsufficientScopeResponse(
    status: InsufficientScopeStatus,
    wwwAuthenticate: wwwAuthenticate(d.requiredScope),
    problem: problemDocument(
      problemType, d.requiredEntry, d.request.action, d.approvalPerCall,
      d.filterMismatch,
    ),
  )

proc refusalFor*(
    problemType: string, r: RequestDescriptor, filterMismatch: openArray[string] = []
): InsufficientScopeResponse {.raises: [RefusalError].} =
  ## The refusal of a request with one resource of the selected organisation,
  ## built from the descriptor alone.
  if not r.templated or r.resources.len != 1:
    raise newException(RefusalError, "a descriptor with one resource is needed")
  var d = Decision(request: r, kind: dkInsufficientScope)
  d.requiredEntry = some(
    Entry(
      service: r.service,
      actions: {r.action},
      objectType: r.objectType,
      resources: @[r.resources[0]],
    )
  )
  d.approvalPerCall = r.action in HeldActions
  d.filterMismatch = @filterMismatch
  insufficientScopeResponse(problemType, d)
