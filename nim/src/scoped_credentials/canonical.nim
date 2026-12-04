## Canonicalizing a credential's entries against the registry
## (`docs/semantics.md` §2.2, §2.6, §2.7, §2.8).
##
## A token carries its entries as `authorization_details` (canonical objects)
## or as a `scope` claim of space-separated compact strings. Either becomes
## the same set of canonical entries here: each entry checked against the
## registry, and entries that differ only in their actions merged into one
## whose actions are the union (§2.2). The verifier decides on that set only;
## the order of the entries carries no meaning.
##
## Anything unknown is refused, never skipped: an unregistered service or
## object type, an undeclared filter attribute or value, a limit the service
## does not enforce (an ignored limit is a widened one). One refused entry
## refuses the whole credential.

import std/[algorithm, json, options, sets, strutils, tables]
import ./[grammar, jcs, jsonvalues, reasons, registry]

proc checkAgainstRegistry*(reg: Registry, e: Entry) {.raises: [RefusedError].} =
  ## Refuses `e` unless its service, object type, filter and limits are
  ## registered and declared (§2.2, §2.6, §2.7).
  let svc = reg.lookup(e.service)
  if svc.isNone:
    refuse(rrUnregisteredService, "no registry entry is loaded for " & e.service)
  let spec = svc.get
  if e.objectType.len > 0 and e.objectType notin spec.objectTypes:
    refuse(
      rrUnregisteredObjectType, e.service & " registers no object type " & e.objectType
    )
  for t in e.filter:
    let declared = declaredFilterValues(spec, e.objectType, t.attribute)
    if declared.isNone:
      refuse(
        rrUndeclaredFilterAttribute,
        "filter attribute " & t.attribute & " is not declared",
      )
    for v in t.values:
      if v notin declared.get:
        refuse(
          rrUndeclaredFilterValue,
          "filter value " & v & " of " & t.attribute & " is not declared",
        )
  if e.limits.isSome:
    let l = e.limits.get
    for (present, kind) in [
      (l.expires.isSome, lkExpires),
      (l.maxAmount.isSome, lkMaxAmount),
      (l.maxRequests.isSome, lkMaxRequests),
    ]:
      if present and not enforcesLimit(spec, e.objectType, kind):
        refuse(rrUnenforcedLimit, "limit " & $kind & " is not enforced for this entry")

proc mergeKey(e: Entry): string =
  ## Everything about an entry but its actions, as RFC 8785 JSON: entries
  ## with equal keys merge (§2.2).
  var j = e.toJson
  j.delete("actions")
  try:
    canonicalJson(j)
  except JcsError as err:
    refuse(rrMalformedEntry, err.msg)

proc entryKey*(e: Entry): string {.raises: [RefusedError].} =
  ## The RFC 8785 serialization of the whole canonical entry: its identity,
  ## for set comparison and as the key a consumption store counts it under.
  try:
    canonicalJson(e.toJson)
  except JcsError as err:
    refuse(rrMalformedEntry, err.msg)
  except CatchableError as err:
    refuse(rrMalformedEntry, err.msg)

proc mergeEntries*(entries: openArray[Entry]): seq[Entry] {.raises: [RefusedError].} =
  ## Merges entries that differ only in their actions (§2.2) and returns the
  ## set in a deterministic order (by RFC 8785 serialization), since order
  ## carries no meaning.
  var byKey: OrderedTable[string, Entry]
  try:
    for e in entries:
      let k = mergeKey(e)
      if k in byKey:
        byKey[k].actions = byKey[k].actions + e.actions
      else:
        byKey[k] = e
    var keyed: seq[(string, Entry)]
    for e in byKey.values:
      keyed.add (entryKey(e), e)
    keyed.sort(
      proc(a, b: (string, Entry)): int =
        cmp(a[0], b[0])
    )
    for (_, e) in keyed:
      result.add e
  except RefusedError as err:
    raise err
  except CatchableError as err:
    refuse(rrMalformedEntry, err.msg)

proc canonicalizeEntries*(
    reg: Registry, entries: openArray[Entry]
): seq[Entry] {.raises: [RefusedError].} =
  ## Checks every entry against the registry and merges the set.
  for e in entries:
    checkAgainstRegistry(reg, e)
  mergeEntries(entries)

proc parseScopeClaim*(scope: string): seq[Entry] {.raises: [RefusedError].} =
  ## The entries of a `scope` claim: compact strings separated by single
  ## spaces ([RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)).
  ## An empty claim carries no entry. An empty token (a doubled, leading or
  ## trailing space) is malformed, and a malformed string refuses the claim:
  ## it is never read as coarser (§2.1).
  if scope.len == 0:
    return @[]
  for token in scope.split(' '):
    if token.len == 0:
      refuse(rrMalformedEntry, "the scope claim has an empty token")
    result.add parseCompact(token)

proc parseAuthorizationDetails*(n: JsonNode): seq[Entry] {.raises: [RefusedError].} =
  ## The entries of an `authorization_details` claim: an array of canonical
  ## objects (RFC 9396 §2).
  if n.isNil or n.kind != JArray:
    refuse(rrMalformedEntry, "authorization_details is not an array")
  for item in n:
    result.add parseCanonical(item)

proc parseEntryList*(n: JsonNode): seq[Entry] {.raises: [RefusedError].} =
  ## A JSON string is a `scope` claim, an array a list of entries each of
  ## which is a compact string or a canonical object.
  if n.isNil:
    refuse(rrMalformedEntry, "no entries")
  if n.isRawNumber:
    refuse(rrMalformedEntry, "entries are neither a scope claim nor an array")
  case n.kind
  of JString:
    parseScopeClaim(n.getStr)
  of JArray:
    var r: seq[Entry]
    for item in n:
      r.add parseEntry(item)
    r
  else:
    refuse(rrMalformedEntry, "entries are neither a scope claim nor an array")

proc sameEntrySet*(a, b: openArray[Entry]): bool {.raises: [RefusedError].} =
  ## Whether two canonical sets are equal, compared as sets of RFC 8785
  ## serializations.
  var sa, sb: HashSet[string]
  for e in a:
    sa.incl entryKey(e)
  for e in b:
    sb.incl entryKey(e)
  sa == sb
