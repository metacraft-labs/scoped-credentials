## Route templates and the request descriptor (`docs/semantics.md` §3.1).
##
## A route template declares the service, the object type, the action, and
## every place the request names a resource: path parameters, query
## parameters, body members and headers. From the template and one request the
## service computes the request descriptor that `coverage.decide` judges.
##
## Templates are closed: a request that carries a path parameter, a query
## parameter or a top-level body member the template does not declare is
## refused, because a resource named through an undeclared parameter would be
## acted on without being checked. A resource named in two places must agree.
## Headers are the exception: every request carries headers no template
## names (`Authorization` among them), so only the headers a template
## declares are read, and the others are not judged.
##
## Every value that names a resource segment must be an identifier (§2.1
## `idchar`). A `*` in a request is refused: it is a wildcard only in an
## entry, never in what a request names.
##
## A route without a template has the descriptor `(service, none,
## method_action, none, tenant)`, where `method_action` is `read` for a safe
## HTTP method ([RFC 9110 §9.2.1](https://www.rfc-editor.org/rfc/rfc9110#section-9.2.1))
## and `write` otherwise.

import std/[json, options, sets, strutils, tables]
import ./[coverage, grammar, jsonvalues, reasons, registry]

type
  ParamLocation* = enum
    plPath = "path"
    plQuery = "query"
    plHeader = "header"
    plBody = "body" ## A top-level member of a JSON request body.

  ParamRef* = object
    location*: ParamLocation
    name*: string ## Header names compare case-insensitively.

  SegmentSource* = object
    ## The places one segment of a resource may be named. At least one must
    ## be present in a request, and every one present must agree.
    places*: seq[ParamRef]

  ResourceSource* = object
    ## How a request names one resource: its tenant and the segments after
    ## it. `tenantIsSelectedOrganization` takes the tenant from the request's
    ## selected organisation, for a route whose URL does not repeat it.
    tenantIsSelectedOrganization*: bool
    tenant*: SegmentSource
    segments*: seq[SegmentSource]

  RouteTemplate* = object
    service*: string
    objectType*: string
    action*: Action
    resources*: seq[ResourceSource]
      ## At least one: an operation on a collection names the collection's
      ## owner, which is at least the tenant (§3.1).
    listing*: bool ## The route lists or searches the collection it names.
    otherParams*: seq[ParamRef] ## Parameters the route declares that name no resource.

  RequestParts* = object ## The parts of one request that can name a resource.
    path*: Table[string, string]
    query*: seq[(string, string)] ## In order; a name may repeat.
    headers*: seq[(string, string)]
    body*: JsonNode ## Nil when there is no JSON body.

  TemplateError* = object of CatchableError
    ## A template that contradicts the registry it is checked against.

const SafeMethods* = ["GET", "HEAD", "OPTIONS", "TRACE"] ## RFC 9110 §9.2.1.

func untemplatedDescriptor*(service, httpMethod: string): RequestDescriptor =
  ## The descriptor of a route without a template (§3.1).
  let m = if httpMethod.toUpperAscii in SafeMethods: maRead else: maWrite
  untemplatedRequest(service, m)

proc checkTemplate*(reg: Registry, t: RouteTemplate) {.raises: [TemplateError].} =
  ## Checks a template against the registry when the service starts, so that
  ## a template naming an unregistered type or an action its type does not
  ## use is found before any request is judged with it.
  proc bad(msg: string) =
    raise newException(TemplateError, "route template for " & t.service & ": " & msg)

  let svc = reg.lookup(t.service)
  if svc.isNone:
    bad("the service has no loaded registry entry")
  if t.objectType notin svc.get.objectTypes:
    bad("object type " & t.objectType & " is not registered")
  let spec = svc.get.spec(t.objectType)
  if t.action notin spec.actions:
    bad("action " & $t.action & " is not one the object type's routes use")
  if t.resources.len == 0:
    bad("a templated route names at least one resource")
  for r in t.resources:
    if r.segments.len > spec.segments.len:
      bad("a resource has more segments than the object type's resources")
    if not r.tenantIsSelectedOrganization and r.tenant.places.len == 0:
      bad("a resource's tenant is named nowhere")
    for s in r.segments:
      if s.places.len == 0:
        bad("a resource segment is named nowhere")

func sameName(loc: ParamLocation, a, b: string): bool =
  if loc == plHeader:
    cmpIgnoreCase(a, b) == 0
  else:
    a == b

func declared(t: RouteTemplate, loc: ParamLocation, name: string): bool =
  for p in t.otherParams:
    if p.location == loc and sameName(loc, p.name, name):
      return true
  for r in t.resources:
    for p in r.tenant.places:
      if p.location == loc and sameName(loc, p.name, name):
        return true
    for s in r.segments:
      for p in s.places:
        if p.location == loc and sameName(loc, p.name, name):
          return true
  false

proc valuesAt(req: RequestParts, p: ParamRef): seq[string] =
  ## Every value the request gives the parameter `p`.
  case p.location
  of plPath:
    if p.name in req.path:
      result.add req.path.getOrDefault(p.name)
  of plQuery:
    for (k, v) in req.query:
      if k == p.name:
        result.add v
  of plHeader:
    for (k, v) in req.headers:
      if cmpIgnoreCase(k, p.name) == 0:
        result.add v
  of plBody:
    if not req.body.isNil and req.body.kind == JObject and req.body.hasKey(p.name):
      let v = req.body[p.name]
      if v.isJsonString:
        result.add v.getStr
      else:
        # A resource is an identifier string; anything else cannot name one,
        # and is not silently skipped.
        refuse(rrMalformedIdentifier, "body member " & p.name & " is not a string")

proc segmentValue(req: RequestParts, s: SegmentSource, what: string): string =
  var found: HashSet[string]
  for p in s.places:
    for v in req.valuesAt(p):
      found.incl v
  if found.len == 0:
    refuse(rrMissingParameter, what & " is named nowhere in the request")
  if found.len > 1:
    refuse(rrParameterDisagreement, what & " is named with different values")
  for v in found:
    result = v
  if not result.isIdentifier:
    refuse(rrMalformedIdentifier, what & " is not an identifier")

proc describe*(
    t: RouteTemplate, req: RequestParts, selectedOrganization: string
): RequestDescriptor {.raises: [RefusedError].} =
  ## The request descriptor of `req` under the template `t` (§3.1).
  try:
    for name in req.path.keys:
      if not t.declared(plPath, name):
        refuse(rrUndeclaredParameter, "path parameter " & name & " is not declared")
    for (name, _) in req.query:
      if not t.declared(plQuery, name):
        refuse(rrUndeclaredParameter, "query parameter " & name & " is not declared")
    if not req.body.isNil and req.body.kind == JObject:
      for name in req.body.keys:
        if not t.declared(plBody, name):
          refuse(rrUndeclaredParameter, "body member " & name & " is not declared")
    var resources: seq[string]
    for i, r in t.resources:
      var parts: seq[string]
      if r.tenantIsSelectedOrganization:
        if not selectedOrganization.isIdentifier:
          refuse(
            rrMalformedIdentifier, "the selected organisation is not an identifier"
          )
        parts.add selectedOrganization
      else:
        parts.add req.segmentValue(r.tenant, "the tenant of resource " & $i)
      for j, s in r.segments:
        parts.add req.segmentValue(s, "segment " & $j & " of resource " & $i)
      let res = parts.join("/")
      if res notin resources:
        resources.add res
    templatedRequest(t.service, t.objectType, t.action, resources, t.listing)
  except RefusedError as e:
    raise e
  except CatchableError as e:
    refuse(rrMalformedIdentifier, e.msg)
