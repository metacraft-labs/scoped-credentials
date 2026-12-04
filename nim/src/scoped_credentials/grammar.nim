## The scope grammar: the compact form and the canonical form of a scope
## entry, without a registry.
##
## The rules are `docs/semantics.md` §2.1 (the compact form, ABNF per
## [RFC 5234](https://www.rfc-editor.org/rfc/rfc5234), case-sensitive) and §2.2
## (the canonical form, an [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)
## authorization details object). This module checks only what a string or an
## object says on its own: whether a service, object type, filter attribute or
## limit is *registered* is `canonical.nim`'s question, because it needs the
## registry.
##
## Everything that does not match is refused with `RefusedError`; a refused
## string is never read as a coarser one (§2.1), and an unknown member of a
## canonical object is refused rather than dropped, because it may be a
## restriction (§2.2).

import std/[algorithm, json, options, sets, strutils]
import ./[mutants, reasons]

const TypePrefix* = "https://metacraft-labs.com/authz/"
  ## Every entry's `type` is this prefix followed by its service name (§2.2).

type
  Action* = enum
    ## The eight stored actions (§2.3). `write` is an input alias only and is
    ## never one of them.
    acAdmin = "admin"
    acCreate = "create"
    acDelete = "delete"
    acPay = "pay"
    acPublish = "publish"
    acRead = "read"
    acSend = "send"
    acUpdate = "update"

  Amount* = object
    ## A `max_amount` limit, or the amount a request asks to move (§2.7).
    value*: BiggestInt
    unit*: string
    currency*: string ## Lower-case ISO 4217 code.

  Limits* = object ## The `limits` member (§2.7). At least one member is present.
    maxAmount*: Option[Amount]
    maxRequests*: Option[BiggestInt]
    expires*: Option[BiggestInt] ## Seconds since the epoch, as a JWT `exp`.

  FilterTerm* = object ## One attribute of a filter and its admitted values.
    attribute*: string
    values*: seq[string] ## Sorted, unique, never empty.

  Entry* = object
    ## One scope entry in canonical form (§2.2).
    ##
    ## Absent members are represented by empty values, which is unambiguous
    ## because §2.2 makes an empty `actions`, `resources` or `filter`
    ## malformed: an `Entry` this library built never holds an empty one
    ## that stands for a present member.
    service*: string ## The `<service>` of `type`.
    actions*: set[Action] ## Never empty.
    objectType*: string ## Dotted object type; "" when absent.
    resources*: seq[string]
      ## Resource patterns (§2.5), sorted and unique; empty when absent, which
      ## means every resource of the selected tenant.
    filter*: seq[FilterTerm] ## Sorted by attribute; empty when absent.
    limits*: Option[Limits]
    requestDigest*: JsonNode ## The `request_digest` member, nil when absent.
    locations*: seq[string] ## Sorted, unique; empty when absent.

func isName(s: string): bool =
  ## `name = LOWER *( LOWER / DIGIT / "_" )` (§2.1).
  if s.len == 0 or s[0] notin {'a' .. 'z'}:
    return false
  for c in s:
    if c notin {'a' .. 'z', '0' .. '9', '_'}:
      return false
  true

func isObjectType*(s: string): bool =
  ## One or more names joined by `.`.
  if s.len == 0:
    return false
  for part in s.split('.'):
    if not part.isName:
      return false
  true

func isServiceName*(s: string): bool =
  s.isName

const IdChars* = {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_', '.'}
  ## `idchar` of §2.1.

func isIdentifier*(s: string): bool =
  ## `1*idchar`: a tenant, a resource segment that is not `*`, a filter value.
  if s.len == 0:
    return false
  for c in s:
    if c notin IdChars:
      return false
  true

func isPatternSegment(s: string): bool =
  s == "*" or s.isIdentifier

func patternProblem(p: string): Option[RefusalReason] =
  ## Why `p` is not a resource pattern (§2.1 `resource`, §2.4 rule 3), or
  ## none. A `*` tenant is its own reason, so that a canonical object's
  ## cross-tenant pattern is reported as such.
  let parts = p.split('/')
  if parts[0] == "*":
    return some(rrCrossTenantPattern)
  if not parts[0].isIdentifier:
    return some(rrMalformedEntry)
  for i in 1 ..< parts.len:
    if not parts[i].isPatternSegment:
      return some(rrMalformedEntry)
  none(RefusalReason)

func isResource*(r: string): bool =
  ## A resource a request names: a tenant and identifier segments, no `*`.
  for part in r.split('/'):
    if not part.isIdentifier:
      return false
  true

func segments*(pattern: string): seq[string] =
  ## The `/`-separated segments of a pattern or resource, tenant first.
  pattern.split('/')

func tenantOf*(resource: string): string =
  ## The first segment of a resource or pattern (§2.4 rule 1).
  let i = resource.find('/')
  if i < 0:
    resource
  else:
    resource[0 ..< i]

func parseAction*(s: string): Option[Action] =
  ## A stored action word, case-sensitive. `write` is not one (see
  ## `expandAction`).
  for a in Action:
    if $a == s:
      return some(a)
  none(Action)

func expandAction*(s: string): Option[set[Action]] =
  ## An input action word: a stored action, or the `write` alias, which
  ## expands to `create`, `delete` and `update` (§2.3).
  if s == "write":
    return some({acCreate, acDelete, acUpdate})
  let a = parseAction(s)
  if a.isSome:
    return some({a.get})
  none(set[Action])

func sortedActions*(actions: set[Action]): seq[string] =
  ## The `actions` array of the canonical form: sorted (§2.2).
  for a in actions:
    result.add $a
  result.sort()

# ---------------------------------------------------------------------------
# The compact form (§2.1)
# ---------------------------------------------------------------------------

proc parseFilterText(text: string): seq[FilterTerm] =
  ## The inside of `[...]`: `attr "=" value *( "|" value )` terms joined by
  ## `;`. A repeated attribute or value is refused rather than merged: the
  ## canonical filter is an object of unique arrays (§2.2), and a string that
  ## cannot be written as one is not silently rewritten into one.
  if text.len == 0:
    refuse(rrMalformedEntry, "an empty filter")
  var seen: HashSet[string]
  for term in text.split(';'):
    let eq = term.find('=')
    if eq < 0:
      refuse(rrMalformedEntry, "a filter term has no '='")
    let attr = term[0 ..< eq]
    if not attr.isName:
      refuse(rrMalformedEntry, "a filter attribute is not a lower-case name")
    if attr in seen:
      refuse(rrMalformedEntry, "a filter names attribute " & attr & " twice")
    seen.incl attr
    var values: seq[string]
    for v in term[eq + 1 .. ^1].split('|'):
      if not v.isIdentifier:
        refuse(rrMalformedEntry, "a filter value is not an identifier")
      if v in values:
        refuse(rrMalformedEntry, "a filter value is repeated")
      values.add v
    values.sort()
    result.add FilterTerm(attribute: attr, values: values)
  result.sort(
    proc(a, b: FilterTerm): int =
      cmp(a.attribute, b.attribute)
  )

proc parseCompact*(s: string): Entry {.raises: [RefusedError].} =
  ## Parses one compact string into its canonical entry (§2.1, §2.2),
  ## expanding the `write` alias. Refuses, with `rrMalformedEntry`, every
  ## string that does not match the grammar exactly: no whitespace anywhere,
  ## no empty part, a tenant that is never `*`.
  try:
    var rest = s
    # The filter, if any, is the bracketed suffix; the brackets appear
    # nowhere else in the grammar.
    let open = rest.find('[')
    if open >= 0:
      if rest[^1] != ']' or rest.find(']') != rest.len - 1 or
          rest.find('[', open + 1) >= 0:
        refuse(rrMalformedEntry, "an unterminated or misplaced filter")
      try:
        result.filter = parseFilterText(rest[open + 1 .. ^2])
      except RefusedError as e:
        if not mutant("coverage-040"):
          raise e
      rest = rest[0 ..< open]
    elif rest.find(']') >= 0:
      refuse(rrMalformedEntry, "a ']' without a filter")
    let parts = rest.split(':')
    if parts.len < 2 or parts.len > 3:
      refuse(rrMalformedEntry, "a compact string is service[.type]:action[:resource]")
    let head = parts[0].split('.')
    if not head[0].isName:
      refuse(rrMalformedEntry, "the service is not a lower-case name")
    result.service = head[0]
    if head.len > 1:
      let ot = head[1 .. ^1].join(".")
      if not ot.isObjectType:
        refuse(rrMalformedEntry, "the object type is not dotted lower-case names")
      result.objectType = ot
    let acts = expandAction(parts[1])
    if acts.isNone:
      refuse(rrMalformedEntry, "unknown action '" & parts[1] & "'")
    result.actions = acts.get
    if mutant("narrowing-008") and parts[1] == "write":
      result.actions = {}
    if parts.len == 3:
      let p = parts[2]
      if p.len == 0 or patternProblem(p).isSome:
        # In a compact string every pattern problem, a `*` tenant included,
        # is a string that does not match the grammar.
        refuse(rrMalformedEntry, "the resource is not tenant *( '/' segment )")
      result.resources = @[p]
  except RefusedError as e:
    raise e
  except CatchableError as e:
    refuse(rrMalformedEntry, e.msg)

func compactFor*(entry: Entry, action: string): string =
  ## The compact spelling of `entry` with the single action word `action`
  ## (§2.1): its object type, its first resource pattern and its filter. An
  ## entry with several patterns has no single compact spelling; use
  ## `compactStrings` for it.
  result = entry.service
  if entry.objectType.len > 0:
    result.add '.'
    result.add entry.objectType
  result.add ':'
  result.add action
  if entry.resources.len > 0:
    result.add ':'
    result.add entry.resources[0]
  if entry.filter.len > 0:
    result.add '['
    var first = true
    for t in entry.filter:
      if not first:
        result.add ';'
      first = false
      result.add t.attribute
      result.add '='
      result.add t.values.join("|")
    result.add ']'

func compactStrings*(entry: Entry): seq[string] =
  ## The compact strings that denote `entry`'s actions, resources and filter,
  ## one per action and resource pattern (§2.1 names one action per string).
  ## `limits`, `request_digest` and `locations` have no compact spelling
  ## (§2.2) and are not represented.
  for a in entry.actions.sortedActions:
    if entry.resources.len <= 1:
      result.add compactFor(entry, a)
    else:
      for r in entry.resources:
        var one = entry
        one.resources = @[r]
        result.add compactFor(one, a)

# ---------------------------------------------------------------------------
# The canonical form (§2.2)
# ---------------------------------------------------------------------------

const KnownMembers = [
  "type", "actions", "object_type", "resources", "filter", "limits", "request_digest",
  "locations",
]

func toJson*(a: Amount): JsonNode =
  %*{"value": a.value, "unit": a.unit, "currency": a.currency}

func toJson*(l: Limits): JsonNode =
  result = newJObject()
  if l.maxAmount.isSome:
    result["max_amount"] = l.maxAmount.get.toJson
  if l.maxRequests.isSome:
    result["max_requests"] = %l.maxRequests.get
  if l.expires.isSome:
    result["expires"] = %l.expires.get

func filterJson*(filter: seq[FilterTerm]): JsonNode =
  result = newJObject()
  for t in filter:
    result[t.attribute] = %t.values

proc toJson*(e: Entry): JsonNode =
  ## The canonical object (§2.2): `actions` sorted, absent members absent.
  result = %*{"type": TypePrefix & e.service, "actions": e.actions.sortedActions}
  if e.objectType.len > 0:
    result["object_type"] = %e.objectType
  if e.resources.len > 0:
    result["resources"] = %e.resources
  if e.filter.len > 0:
    result["filter"] = filterJson(e.filter)
  if e.limits.isSome:
    result["limits"] = e.limits.get.toJson
  if not e.requestDigest.isNil:
    result["request_digest"] = e.requestDigest.copy
  if e.locations.len > 0:
    result["locations"] = %e.locations

proc requireUniqueStrings(n: JsonNode, what: string): seq[string] =
  ## A non-empty JSON array of unique strings, sorted.
  if n.kind != JArray:
    refuse(rrMalformedEntry, what & " is not an array")
  if n.len == 0:
    refuse(rrMalformedEntry, what & " is empty; an empty restriction is malformed")
  for v in n:
    if v.kind != JString:
      refuse(rrMalformedEntry, what & " holds a non-string")
    if v.getStr in result:
      refuse(rrMalformedEntry, what & " repeats " & v.getStr)
    result.add v.getStr
  result.sort()

proc requireInt(n: JsonNode, what: string, minimum: BiggestInt): BiggestInt =
  if n.kind != JInt:
    refuse(rrMalformedEntry, what & " is not an integer")
  result = n.getBiggestInt
  if result < minimum:
    refuse(rrMalformedEntry, what & " is below " & $minimum)

proc parseAmount*(n: JsonNode, what: string): Amount {.raises: [RefusedError].} =
  ## `{"value", "unit", "currency"}`, nothing else (§2.7).
  try:
    if n.kind != JObject:
      refuse(rrMalformedEntry, what & " is not an object")
    for k in n.keys:
      if k notin ["value", "unit", "currency"]:
        refuse(rrMalformedEntry, what & " has an unknown member " & k)
    for k in ["value", "unit", "currency"]:
      if not n.hasKey(k):
        refuse(rrMalformedEntry, what & " lacks " & k)
    result.value = requireInt(n["value"], what & ".value", 0)
    if n["unit"].kind != JString or not n["unit"].getStr.isName:
      refuse(rrMalformedEntry, what & ".unit is not a lower-case name")
    result.unit = n["unit"].getStr
    let cur = n["currency"]
    if cur.kind != JString or cur.getStr.len != 3 or
        not cur.getStr.allCharsInSet({'a' .. 'z'}):
      refuse(rrMalformedEntry, what & ".currency is not a lower-case ISO 4217 code")
    result.currency = cur.getStr
  except RefusedError as e:
    raise e
  except CatchableError as e:
    refuse(rrMalformedEntry, e.msg)

proc parseLimits(n: JsonNode): Limits =
  if n.kind != JObject or n.len == 0:
    refuse(rrMalformedEntry, "limits is not a non-empty object")
  for k in n.keys:
    case k
    of "max_amount":
      result.maxAmount = some(parseAmount(n[k], "limits.max_amount"))
    of "max_requests":
      result.maxRequests = some(requireInt(n[k], "limits.max_requests", 1))
    of "expires":
      result.expires = some(requireInt(n[k], "limits.expires", 0))
    else:
      # An unknown limit is an unknown restriction: dropping it widens.
      refuse(rrUnknownMember, "limits carries an unknown member " & k)

proc parseFilterJson(n: JsonNode): seq[FilterTerm] =
  if n.kind != JObject:
    refuse(rrMalformedEntry, "filter is not an object")
  if n.len == 0:
    refuse(rrMalformedEntry, "filter is an empty object")
  for attr, vals in n.pairs:
    if not attr.isName:
      refuse(rrMalformedEntry, "a filter attribute is not a lower-case name")
    let values = requireUniqueStrings(vals, "filter." & attr)
    for v in values:
      if not v.isIdentifier:
        refuse(rrMalformedEntry, "a filter value is not an identifier")
    result.add FilterTerm(attribute: attr, values: values)
  result.sort(
    proc(a, b: FilterTerm): int =
      cmp(a.attribute, b.attribute)
  )

proc parseCanonical*(n: JsonNode): Entry {.raises: [RefusedError].} =
  ## Parses one canonical object (§2.2) on its own, without a registry. A
  ## `type` outside `https://metacraft-labs.com/authz/<name>` names no
  ## service and is refused as `rrUnregisteredService`; `write` among
  ## `actions` is malformed, since it is never stored (§2.3).
  try:
    if n.isNil or n.kind != JObject:
      refuse(rrMalformedEntry, "an entry is not a JSON object")
    for k in n.keys:
      if k notin KnownMembers and not mutant("coverage-038"):
        refuse(rrUnknownMember, "an entry carries an unknown member " & k)
    if not n.hasKey("type") or n["type"].kind != JString:
      refuse(rrMalformedEntry, "an entry has no string type")
    let t = n["type"].getStr
    if not t.startsWith(TypePrefix) or not t[TypePrefix.len .. ^1].isServiceName:
      refuse(rrUnregisteredService, "type " & t & " names no service")
    result.service = t[TypePrefix.len .. ^1]
    if not n.hasKey("actions"):
      refuse(rrMalformedEntry, "an entry has no actions")
    for a in requireUniqueStrings(n["actions"], "actions"):
      if a == "write" and mutant("coverage-039"):
        result.actions.incl {acCreate, acDelete, acUpdate}
        continue
      let act = parseAction(a)
      if act.isNone:
        refuse(rrMalformedEntry, "actions holds '" & a & "', which is not stored")
      result.actions.incl act.get
    if n.hasKey("object_type"):
      let ot = n["object_type"]
      if ot.kind != JString or not ot.getStr.isObjectType:
        refuse(rrMalformedEntry, "object_type is not dotted lower-case names")
      result.objectType = ot.getStr
    if n.hasKey("resources"):
      let rs = requireUniqueStrings(n["resources"], "resources")
      for r in rs:
        let problem = patternProblem(r)
        if problem.isSome:
          refuse(problem.get, "resource pattern '" & r & "' is not valid")
      result.resources = rs
    if n.hasKey("filter"):
      result.filter = parseFilterJson(n["filter"])
    if n.hasKey("limits"):
      result.limits = some(parseLimits(n["limits"]))
    if n.hasKey("request_digest"):
      let d = n["request_digest"]
      # Its members are not fixed (docs/semantics.md §7): only its presence
      # as a non-empty object is checked, and it is compared whole.
      if d.kind != JObject or d.len == 0:
        refuse(rrMalformedEntry, "request_digest is not a non-empty object")
      result.requestDigest = d.copy
    if n.hasKey("locations"):
      let ls = requireUniqueStrings(n["locations"], "locations")
      for l in ls:
        if not l.startsWith("https://") or l.len == "https://".len or
            l.find(Whitespace) >= 0:
          refuse(rrMalformedEntry, "a location is not an https URI")
      result.locations = ls
  except RefusedError as e:
    raise e
  except CatchableError as e:
    refuse(rrMalformedEntry, e.msg)

proc parseEntry*(n: JsonNode): Entry {.raises: [RefusedError].} =
  ## A JSON string is a compact form, an object a canonical one.
  if not n.isNil and n.kind == JString:
    parseCompact(n.getStr)
  else:
    parseCanonical(n)
