## The vocabulary registry (`docs/semantics.md` §2.8): what each service
## publishes about its scope vocabulary, and the verifier loads.
##
## `parseRegistryEntry` checks an entry against every rule of
## `schemas/registry-entry.schema.json` and the one cross-member rule a schema
## cannot state (the types-supported list names the service's own type), and
## refuses an entry that breaks any of them with `RegistryError`. An entry
## without `tenant_kind` is refused, never read as the default (§2.8).

import std/[algorithm, json, options, sets, strutils, tables]
import ./[grammar, jsonvalues]

type
  RegistryStage* = enum
    ## Which kind of rule an invalid entry broke: one a JSON Schema states
    ## (`structural`) or the cross-member rule (`crossMember`). A corpus
    ## runner reports them as the runner contract's `schema` and `checker`.
    rsStructural = "schema"
    rsCrossMember = "checker"

  RegistryError* = object of CatchableError
    stage*: RegistryStage

  LimitKind* = enum
    lkExpires = "expires"
    lkMaxAmount = "max_amount"
    lkMaxRequests = "max_requests"

  ObjectTypeSpec* = object ## One registered object type.
    segments*: seq[string]
      ## Names of a resource's segments after the tenant, outermost first.
    actions*: set[Action] ## The actions its routes use.
    filters*: Table[string, seq[string]] ## Declared attributes and values.
    limits*: set[LimitKind] ## The limits its routes enforce.

  RegistryEntry* = object
    service*: string
    tenantKind*: string
      ## What the tenant segment identifies (§2.4 rule 1). `organization`
      ## is an identity organisation, compared with the selected one
      ## directly; every other kind is resolved by the service.
    audiences*: seq[string]
    locations*: seq[string]
    typesSupported*: seq[string]
    objectTypes*: OrderedTable[string, ObjectTypeSpec]

  Registry* = object ## The registry entries a verifier has loaded, by service name.
    services*: Table[string, RegistryEntry]

const OrganizationTenantKind* = "organization"

proc fail(stage: RegistryStage, msg: string) {.noreturn.} =
  var e = newException(RegistryError, msg)
  e.stage = stage
  raise e

proc structural(msg: string) {.noreturn.} =
  fail(rsStructural, msg)

func isTenantKind(s: string): bool =
  ## `^[a-z][a-z0-9]*(-[a-z0-9]+)*$`
  if s.len == 0 or s[0] notin {'a' .. 'z'}:
    return false
  for part in s.split('-'):
    if part.len == 0 or not part.allCharsInSet({'a' .. 'z', '0' .. '9'}):
      return false
  true

proc requireMembers(n: JsonNode, what: string, required, allowed: openArray[string]) =
  if n.kind != JObject:
    structural(what & " is not an object")
  for k in n.keys:
    if k notin allowed:
      structural(what & " has an unknown member " & k)
  for k in required:
    if not n.hasKey(k):
      structural(what & " lacks the required member " & k)

proc uniqueStrings(n: JsonNode, what: string, minItems: int): seq[string] =
  if n.kind != JArray:
    structural(what & " is not an array")
  if n.len < minItems:
    structural(what & " has fewer than " & $minItems & " items")
  for v in n:
    if not v.isJsonString:
      structural(what & " holds a non-string")
    if v.getStr in result:
      structural(what & " repeats " & v.getStr)
    result.add v.getStr

proc parseObjectType(name: string, n: JsonNode): ObjectTypeSpec =
  let what = "object type " & name
  requireMembers(
    n, what, ["segments", "actions"], ["segments", "actions", "filters", "limits"]
  )
  for s in uniqueStrings(n["segments"], what & ".segments", 0):
    if not s.isServiceName: # a segment name is a `name`
      structural(what & " has a segment name that is not a lower-case name")
    result.segments.add s
  for a in uniqueStrings(n["actions"], what & ".actions", 1):
    let act = parseAction(a)
    if act.isNone:
      # `write` is an input alias, never a route's action (§2.8).
      structural(what & " declares action '" & a & "', which is not stored")
    result.actions.incl act.get
  if n.hasKey("filters"):
    let f = n["filters"]
    if f.kind != JObject or f.len == 0:
      structural(what & ".filters is not a non-empty object")
    for attr, vals in f.pairs:
      if not attr.isServiceName:
        structural(what & " declares a filter attribute that is not a lower-case name")
      let values = uniqueStrings(vals, what & ".filters." & attr, 1)
      for v in values:
        if not v.isIdentifier:
          structural(what & " declares a filter value that is not an identifier")
      result.filters[attr] = values
  if n.hasKey("limits"):
    for l in uniqueStrings(n["limits"], what & ".limits", 0):
      case l
      of "expires":
        result.limits.incl lkExpires
      of "max_amount":
        result.limits.incl lkMaxAmount
      of "max_requests":
        result.limits.incl lkMaxRequests
      else:
        structural(what & " declares an unknown limit " & l)

proc parseRegistryEntry*(n: JsonNode): RegistryEntry {.raises: [RegistryError].} =
  ## Parses and checks one registry entry (§2.8).
  try:
    if n.isNil:
      structural("no registry entry")
    const members = [
      "service", "tenant_kind", "audiences", "locations",
      "authorization_details_types_supported", "object_types",
    ]
    requireMembers(n, "the registry entry", members, members)
    if not n["service"].isJsonString or not n["service"].getStr.isServiceName:
      structural("service is not a lower-case name")
    result.service = n["service"].getStr
    if not n["tenant_kind"].isJsonString or not n["tenant_kind"].getStr.isTenantKind:
      structural("tenant_kind is not a lower-case hyphenated name")
    result.tenantKind = n["tenant_kind"].getStr
    for a in uniqueStrings(n["audiences"], "audiences", 1):
      if a.len == 0:
        structural("an audience is empty")
      result.audiences.add a
    for l in uniqueStrings(n["locations"], "locations", 1):
      if not l.startsWith("https://") or l.len == "https://".len or
          l.find(Whitespace) >= 0:
        structural("a location is not an https URI")
      result.locations.add l
    for t in uniqueStrings(
      n["authorization_details_types_supported"],
      "authorization_details_types_supported",
      1,
    ):
      if not t.startsWith(TypePrefix) or not t[TypePrefix.len .. ^1].isServiceName:
        structural("a supported type is not " & TypePrefix & "<name>")
      result.typesSupported.add t
    let ots = n["object_types"]
    if ots.kind != JObject or ots.len == 0:
      structural("object_types is not a non-empty object")
    for name, spec in ots.pairs:
      if not name.isObjectType:
        structural("object type name '" & name & "' is not dotted lower-case names")
      result.objectTypes[name] = parseObjectType(name, spec)
    # The cross-member rule: the service's own type is among those it
    # supports, so a token minted from this entry names a type it accepts.
    if TypePrefix & result.service notin result.typesSupported:
      fail(
        rsCrossMember,
        "authorization_details_types_supported does not list " & TypePrefix &
          result.service,
      )
  except RegistryError as e:
    raise e
  except CatchableError as e:
    structural(e.msg)

proc add*(r: var Registry, e: RegistryEntry) {.raises: [RegistryError].} =
  ## Loads `e`. Loading two entries for one service is refused: which of two
  ## vocabularies governs would otherwise depend on load order.
  if e.service in r.services:
    fail(rsCrossMember, "a registry entry for " & e.service & " is already loaded")
  r.services[e.service] = e

proc initRegistry*(
    entries: openArray[RegistryEntry]
): Registry {.raises: [RegistryError].} =
  for e in entries:
    result.add e

func lookup*(r: Registry, service: string): Option[RegistryEntry] =
  if service in r.services:
    some(r.services.getOrDefault(service))
  else:
    none(RegistryEntry)

func spec*(e: RegistryEntry, objectType: string): ObjectTypeSpec =
  ## The registered object type `objectType`; an empty spec when it is not
  ## registered, which declares nothing.
  e.objectTypes.getOrDefault(objectType)

func isDottedPrefix*(prefix, objectType: string): bool =
  ## Whether `prefix` equals `objectType` or is a prefix of it by whole
  ## dotted parts: `app` of `app.secret`, never `repo` of `repo_mirror`
  ## (§3.2 rule 2).
  objectType == prefix or (
    objectType.len > prefix.len and objectType.startsWith(prefix) and
    objectType[prefix.len] == '.'
  )

func coveredObjectTypes*(e: RegistryEntry, objectType: string): seq[string] =
  ## The registered object types an entry with `objectType` can cover: every
  ## type when `objectType` is "" (a coarse entry), else the type and its
  ## registered dotted extensions.
  for name in e.objectTypes.keys:
    if objectType.len == 0 or isDottedPrefix(objectType, name):
      result.add name

func maxPatternSegments*(e: RegistryEntry, objectType: string): int =
  ## The most segments, the tenant included, a resource of a type the entry
  ## can cover has. A pattern longer than this names no such resource
  ## (§2.5).
  for name in coveredObjectTypes(e, objectType):
    result = max(result, 1 + e.spec(name).segments.len)

func declaredFilterValues*(
    e: RegistryEntry, objectType, attribute: string
): Option[HashSet[string]] =
  ## The values `attribute` may take in a filter of an entry for
  ## `objectType`: those its object type declares, or, for a coarse entry,
  ## those any of the service's types declares. None when undeclared.
  var found = false
  var values: HashSet[string]
  let types =
    if objectType.len == 0:
      coveredObjectTypes(e, "")
    elif objectType in e.objectTypes:
      @[objectType]
    else:
      @[]
  for name in types:
    let spec = e.spec(name)
    if attribute in spec.filters:
      found = true
      for v in spec.filters.getOrDefault(attribute):
        values.incl v
  if found:
    some(values)
  else:
    none(HashSet[string])

func enforcesLimit*(e: RegistryEntry, objectType: string, limit: LimitKind): bool =
  ## Whether every route an entry for `objectType` can reach enforces
  ## `limit`: every registered type the entry can cover declares it. For a
  ## qualified entry that is its type and its registered dotted extensions
  ## (`app` reaches `app.secret`, §3.2 rule 2); for a coarse entry every type
  ## of the service. A reachable type that ignores the limit would widen it
  ## (§2.7).
  if objectType.len > 0 and objectType notin e.objectTypes:
    return false
  let types = coveredObjectTypes(e, objectType)
  for name in types:
    if limit notin e.spec(name).limits:
      return false
  types.len > 0

proc sortedServices*(r: Registry): seq[string] =
  for s in r.services.keys:
    result.add s
  result.sort()
