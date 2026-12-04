## Implication, coverage and narrowing (`docs/semantics.md` §2.3 to §2.7 and
## §3).
##
## `decide` answers whether a credential's canonical entries cover one
## request descriptor (§3.2). It holds no resource data: it asks the service,
## through `ServiceCallbacks`, for the attributes a filter names (§2.6) and
## for the organisation that owns a tenant of a kind other than
## `organization` (§2.4 rule 2), and it counts `max_requests` in the
## consumption store the service configured (§2.7).
##
## `checkNarrowing` answers whether a requested child entry set is a subset of
## its parent's (§3.5), and names every child entry that is not. It never
## answers with an intersection.
##
## The `mutant(...)` branches are the recorded mutations of the corpus's
## coverage and narrowing vectors (see `mutants.nim`); they are compiled out of
## every ordinary build.

import std/[algorithm, json, options, sets, strutils, tables]
import ./[canonical, grammar, jcs, limits, mutants, reasons, registry]

export limits

# ---------------------------------------------------------------------------
# Implication (§2.3)
# ---------------------------------------------------------------------------

const
  HeldActions* = {acPay, acPublish, acSend}
    ## Implied by no other action and approved per call (§2.3, §6.1).
  WriteExpansion* = {acCreate, acDelete, acUpdate}
    ## What the `write` alias stands for, and what a required `write` of an
    ## untemplated route accepts any one of.

func closure*(actions: set[Action]): set[Action] =
  ## The action set together with every action its members imply.
  result = actions
  for a in actions:
    case a
    of acRead:
      if mutant("coverage-011"):
        result = result + {acAdmin .. acUpdate}
      if mutant("narrowing-006"):
        result.incl acUpdate
    of acCreate, acDelete:
      result.incl acRead
    of acUpdate:
      if not mutant("coverage-012"):
        result.incl acRead
      if mutant("coverage-031"):
        result.incl acPublish
    of acAdmin:
      if mutant("coverage-004"):
        result.incl acRead
      elif mutant("coverage-025"):
        result = result + {acRead, acCreate, acUpdate}
      else:
        result = result + {acRead, acCreate, acUpdate, acDelete}
      if mutant("coverage-028", "narrowing-007"):
        result.incl acPay
    of acSend:
      if not mutant("coverage-030"):
        result.incl acRead
    of acPublish, acPay:
      result.incl acRead
  if WriteExpansion <= actions:
    if mutant("coverage-026"):
      result.incl acAdmin
    if mutant("coverage-027"):
      result.incl acPay

func impliesWord*(held, required: string): Option[bool] =
  ## Whether the input action word `held` implies `required` (§2.3): every
  ## action implies itself; a held `write` stands for its expansion; a
  ## required `write` (an untemplated route that is not safe) is implied by a
  ## set whose closure contains any of `create`, `update` or `delete`. None
  ## when either word is not an action.
  let h = expandAction(held)
  if h.isNone:
    return none(bool)
  let c = closure(h.get)
  if required == "write":
    return some((c * WriteExpansion).len > 0)
  let r = parseAction(required)
  if r.isNone:
    return none(bool)
  some(r.get in c)

# ---------------------------------------------------------------------------
# Resource patterns (§2.5)
# ---------------------------------------------------------------------------

func patternMatches*(pattern, resource: string): bool =
  ## Whether `pattern` matches `resource`: no more segments, and each segment
  ## equal or `*`, which matches exactly one non-empty segment (§2.5).
  let p = pattern.segments
  let r = resource.segments
  if mutant("coverage-013"):
    return p[0] == r[0]
  if mutant("coverage-010") and p.len >= r.len:
    return false
  if mutant("coverage-015") and p.len < 2:
    return false
  if mutant("coverage-017") and p.len != r.len:
    return false
  var n = p.len
  if p.len > r.len:
    if mutant("coverage-019") and p.len == r.len + 1 and p[^1] == "*":
      n = r.len
    elif mutant("coverage-014", "coverage-016"):
      n = r.len
    else:
      return false
  for i in 0 ..< n:
    if p[i] == "*" and not mutant("coverage-018"):
      if mutant("coverage-020") and i != r.len - 1:
        return false
      if r[i].len == 0:
        return false
    elif p[i] != r[i]:
      return false
  true

func patternCoversPattern*(parent, child: string): bool =
  ## Whether every resource `child` matches is matched by `parent` (§3.5): a
  ## `*` in the child is matched only by a `*` in the parent at the same
  ## position or by a shorter parent.
  let p = parent.segments
  let c = child.segments
  if mutant("narrowing-009"):
    return parent == child
  if mutant("narrowing-010"):
    return p[0] == c[0]
  if mutant("narrowing-014"):
    for i in 0 ..< c.len:
      if c[i] == "*" and (i >= p.len or p[i] != "*"):
        return false
  if p.len > c.len:
    return false
  let start = if mutant("narrowing-017"): 1 else: 0
  for i in start ..< p.len:
    if p[i] == "*" and not mutant("narrowing-011"):
      if mutant("narrowing-015") and i != c.len - 1:
        return false
    elif c[i] == "*":
      if not mutant("narrowing-012"):
        return false
    elif p[i] != c[i]:
      return false
  true

# ---------------------------------------------------------------------------
# The request descriptor and the service's callbacks (§3.1, §2.4, §2.6)
# ---------------------------------------------------------------------------

type
  MethodAction* = enum
    ## The action of a route without a template (§3.1): `read` for a safe
    ## HTTP method, `write` otherwise.
    maRead = "read"
    maWrite = "write"

  RequestDescriptor* = object
    ## What one request needs (§3.1). Build it with `routes.nim` from a route
    ## template, or with `templatedRequest` / `untemplatedRequest`.
    service*: string
    templated*: bool
    objectType*: string ## Templated only.
    action*: Action ## Templated only.
    methodAction*: MethodAction ## Untemplated only.
    resources*: seq[string]
      ## Templated: at least one resource, each a tenant and identifier
      ## segments. Untemplated: none.
    listing*: bool
      ## A list or search over the collection `resources[0]` names: a
      ## filtered entry covers it, and the service returns only the items
      ## that match (§2.6, "collections are filtered, not refused").
    amount*: Option[Amount] ## The amount a `pay` request moves, if any.
    requestDigest*: JsonNode
      ## The service's digest of this request, compared with a single-use
      ## entry's `request_digest`; nil when the service computes none.

  FilterPhase* = enum
    fpCurrent ## The resource's attribute as stored now.
    fpAfterUpdate ## The value the `update` being decided would write.

  AttributeReader* = proc(
    resource, attribute: string, phase: FilterPhase
  ): Option[string] {.gcsafe, raises: [].}
    ## Reads one attribute of one resource from the service's own records.
    ## None when the service cannot determine it, which never matches a
    ## filter (§2.6). For `fpAfterUpdate` an attribute the update leaves
    ## unchanged answers its current value.

  TenantResolver* =
    proc(tenantKind, tenant: string): Option[string] {.gcsafe, raises: [].}
    ## The identity organisation that owns `tenant`, a tenant of `tenantKind`
    ## other than `organization`, from the service's own records (§2.4 rules
    ## 2 and 4). None when the service does not know it, so nothing covers
    ## it.

  ServiceCallbacks* = object
    readAttribute*: AttributeReader ## Nil: no attribute is determinable.
    resolveTenant*: TenantResolver ## Nil: only `organization` tenants resolve.

  CoverageContext* = object
    registry*: Registry
    selectedOrganization*: string ## The one organisation the request acts for.
    callbacks*: ServiceCallbacks
    store*: ConsumptionStore ## Nil when the service configured none.
    credentialId*: string ## The credential's `jti`, which `max_requests` counts against.
    credentialExpiresAt*: BiggestInt ## When the credential expires (its `exp`).
    now*: BiggestInt ## Seconds since the epoch.

  DecisionKind* = enum
    dkCovered = "covered"
    dkInsufficientScope = "insufficient_scope"
    dkRefused = "refused"

  Decision* = object
    request*: RequestDescriptor
    case kind*: DecisionKind
    of dkCovered:
      matchedEntry*: Entry ## The entry that covered the request.
      listingFilters*: Option[seq[seq[FilterTerm]]]
        ## For a listing: none when an unfiltered entry covers it, so every
        ## item is visible; otherwise the filters of every covering entry, an
        ## item being visible when it matches any of them.
    of dkInsufficientScope:
      requiredEntry*: Option[Entry]
        ## The smallest entry that covers the request (§6.1), when the
        ## descriptor names one resource of the selected organisation; none
        ## otherwise (several resources, no template, or another tenant).
      approvalPerCall*: bool ## The action is `pay`, `send` or `publish`.
      filterMismatch*: seq[string]
        ## Sorted attribute names whose filter the resource failed, when a
        ## filter refused it; never their values.
    of dkRefused:
      refusal*: Refusal

func templatedRequest*(
    service, objectType: string,
    action: Action,
    resources: openArray[string],
    listing = false,
): RequestDescriptor =
  RequestDescriptor(
    service: service,
    templated: true,
    objectType: objectType,
    action: action,
    resources: @resources,
    listing: listing,
  )

func untemplatedRequest*(
    service: string, methodAction: MethodAction
): RequestDescriptor =
  RequestDescriptor(service: service, templated: false, methodAction: methodAction)

func requiredScope*(d: Decision): Option[string] =
  ## The compact string of `requiredEntry`.
  if d.kind == dkInsufficientScope and d.requiredEntry.isSome:
    let e = d.requiredEntry.get
    some(compactFor(e, $d.request.action))
  else:
    none(string)

# ---------------------------------------------------------------------------
# Coverage (§3.2)
# ---------------------------------------------------------------------------

type
  EntryVerdict = enum
    evNo ## A rule other than the filter or a count fails.
    evFilter ## Rules 1 to 4 hold and the filter refuses.
    evCovers
    evExhausted ## `max_requests` is used up.
    evNeedsStore ## `max_requests` and no store.
    evStoreDown

  Evaluation = object
    verdict: EntryVerdict
    mismatch: seq[string]

proc tenantResolves(ctx: CoverageContext, tenantKind, resource: string): bool =
  ## §2.4 rule 2: an `organization` tenant is compared with the selected
  ## organisation directly; any other kind is resolved by the service.
  let tenant = resource.tenantOf
  if tenantKind == OrganizationTenantKind:
    return tenant == ctx.selectedOrganization
  if ctx.callbacks.resolveTenant.isNil or tenantKind.len == 0:
    return false
  let owner = ctx.callbacks.resolveTenant(tenantKind, tenant)
  owner.isSome and owner.get == ctx.selectedOrganization

proc filterMismatch(
    ctx: CoverageContext, filter: seq[FilterTerm], resource: string, phase: FilterPhase
): seq[string] =
  for t in filter:
    let v =
      if ctx.callbacks.readAttribute.isNil:
        none(string)
      else:
        ctx.callbacks.readAttribute(resource, t.attribute, phase)
    if v.isNone or v.get notin t.values:
      result.add t.attribute

func sameJson(a, b: JsonNode): bool =
  try:
    canonicalJson(a) == canonicalJson(b)
  except JcsError:
    false

proc evaluate(
    ctx: CoverageContext,
    tenantKind: string,
    e: Entry,
    r: RequestDescriptor,
    consume: bool,
): Evaluation =
  result.verdict = evNo
  # Rule 1: the entry names the request's service.
  if e.service != r.service and not mutant("coverage-024"):
    return
  # Rule 2: the object type is absent, equal, or a dotted prefix.
  if not r.templated:
    if e.objectType.len > 0 and not mutant("coverage-006", "coverage-008"):
      return
  elif mutant("coverage-023") and e.resources.len > 0:
    discard
  elif mutant("coverage-009"):
    if e.objectType != r.objectType:
      return
  elif mutant("coverage-021"):
    if e.objectType.len > 0 and e.objectType != r.objectType:
      return
  elif mutant("coverage-022"):
    if e.objectType.len > 0 and not isDottedPrefix(e.objectType, r.objectType) and
        not isDottedPrefix(r.objectType, e.objectType):
      return
  elif mutant("coverage-042"):
    if not r.objectType.startsWith(e.objectType):
      return
  elif e.objectType.len > 0 and not isDottedPrefix(e.objectType, r.objectType):
    return
  # Rule 3: the action is in the closure of the entry's actions.
  let c = closure(e.actions)
  if r.templated:
    if mutant("coverage-029") and r.action == acPay:
      return
    let coarseAll =
      mutant("coverage-041") and e.objectType.len == 0 and e.resources.len == 0
    if r.action notin c and not coarseAll:
      return
  else:
    if mutant("coverage-001"):
      return
    case (if mutant("coverage-005"): maRead else: r.methodAction)
    of maRead:
      if acRead notin c:
        return
    of maWrite:
      if mutant("coverage-002"):
        return
      if mutant("coverage-003"):
        if not (WriteExpansion <= c):
          return
      elif (c * WriteExpansion).len == 0:
        return
  # Rule 4: the resources, each in the selected tenant.
  if mutant("coverage-032") and r.templated and r.resources.len > 1:
    return
  for res in r.resources:
    if not ctx.tenantResolves(tenantKind, res):
      return
  if e.resources.len > 0:
    if r.resources.len == 0 and not mutant("coverage-006", "coverage-007"):
      return
    for res in r.resources:
      var matched = false
      for p in e.resources:
        if patternMatches(p, res):
          matched = true
          break
      if not matched:
        return
  # A single-use entry covers only the request it was approved for.
  if not e.requestDigest.isNil:
    if r.requestDigest.isNil or not sameJson(e.requestDigest, r.requestDigest):
      return
  # Rule 5: the filter, evaluated by the service.
  if e.filter.len > 0:
    if not r.templated:
      # No resource to evaluate the filter on: covering would ignore it,
      # and a filter only narrows.
      return
    if not r.listing:
      var mismatch: HashSet[string]
      for res in r.resources:
        for a in ctx.filterMismatch(e.filter, res, fpCurrent):
          mismatch.incl a
        if r.action == acUpdate:
          # Guarded both ways: before and after the change (§2.6).
          for a in ctx.filterMismatch(e.filter, res, fpAfterUpdate):
            mismatch.incl a
      if mismatch.len > 0:
        result.verdict = evFilter
        for a in mismatch:
          result.mismatch.add a
        result.mismatch.sort()
        return
  # Rule 6: the limits.
  if e.limits.isSome:
    let l = e.limits.get
    if l.expires.isSome and ctx.now >= l.expires.get:
      return
    if l.maxAmount.isSome:
      let m = l.maxAmount.get
      if r.amount.isNone:
        return
      let a = r.amount.get
      if a.unit != m.unit or a.currency != m.currency or a.value > m.value:
        return
    if l.maxRequests.isSome and consume:
      if ctx.store.isNil:
        result.verdict = evNeedsStore
        return
      let key =
        try:
          entryKey(e)
        except RefusedError:
          return
      case ctx.store.tryConsume(
        ctx.credentialId, key, l.maxRequests.get, ctx.credentialExpiresAt, ctx.now
      )
      of crConsumed:
        discard
      of crExhausted:
        result.verdict = evExhausted
        return
      of crUnavailable:
        result.verdict = evStoreDown
        return
  result.verdict = evCovers

proc entryKeyOrEmpty(e: Entry): string =
  try:
    entryKey(e)
  except RefusedError:
    ""

proc insufficient(
    ctx: CoverageContext,
    tenantKind: string,
    r: RequestDescriptor,
    mismatch: HashSet[string],
): Decision =
  result = Decision(request: r, kind: dkInsufficientScope)
  if r.templated:
    result.approvalPerCall = r.action in HeldActions
    if r.resources.len == 1 and ctx.tenantResolves(tenantKind, r.resources[0]):
      result.requiredEntry = some(
        Entry(
          service: r.service,
          actions: {r.action},
          objectType: r.objectType,
          resources: @[r.resources[0]],
        )
      )
  for a in mismatch:
    result.filterMismatch.add a
  result.filterMismatch.sort()

proc decide*(
    ctx: CoverageContext, entries: openArray[Entry], r: RequestDescriptor
): Decision {.raises: [].} =
  ## Whether the canonical `entries` cover `r` (§3.2). A credential covers a
  ## request when one of its entries does on its own; nothing else in the
  ## credential is consulted. Entries without `max_requests` are tried
  ## first, so a call that an unlimited entry covers consumes nothing.
  let svc = ctx.registry.lookup(r.service)
  let tenantKind = if svc.isSome: svc.get.tenantKind else: ""
  var ordered: seq[Entry]
  for pass in 0 .. 1:
    for e in entries:
      let limited = e.limits.isSome and e.limits.get.maxRequests.isSome
      if (pass == 0) != limited:
        ordered.add e
  if mutant("coverage-034") and entries.len > 0:
    ordered = @[entries[0]]
  if mutant("coverage-035") and entries.len == 0:
    return Decision(request: r, kind: dkCovered)
  if mutant("coverage-033") and r.resources.len > 1:
    var all = true
    for res in r.resources:
      var one = r
      one.resources = @[res]
      var any = false
      for e in ordered:
        if ctx.evaluate(tenantKind, e, one, consume = false).verdict == evCovers:
          any = true
      all = all and any
    if all and ordered.len > 0:
      return Decision(request: r, kind: dkCovered, matchedEntry: ordered[0])
  var mismatch: HashSet[string]
  var needsStore, storeDown: bool
  for e in ordered:
    let ev = ctx.evaluate(tenantKind, e, r, consume = true)
    case ev.verdict
    of evCovers:
      result = Decision(request: r, kind: dkCovered, matchedEntry: e)
      if r.listing:
        var filters: seq[seq[FilterTerm]]
        var unfiltered = false
        for other in ordered:
          # Another entry with `max_requests` is left out: judging it without
          # consuming cannot tell whether its count is used up, and an
          # exhausted entry must not widen what the listing shows. The entry
          # that covered (and consumed) is always included.
          let limited = other.limits.isSome and other.limits.get.maxRequests.isSome
          if limited and entryKeyOrEmpty(other) != entryKeyOrEmpty(e):
            continue
          if ctx.evaluate(tenantKind, other, r, consume = false).verdict == evCovers:
            if other.filter.len == 0:
              unfiltered = true
            else:
              filters.add other.filter
        if not unfiltered:
          result.listingFilters = some(filters)
      return
    of evFilter:
      for a in ev.mismatch:
        mismatch.incl a
    of evNeedsStore:
      needsStore = true
    of evStoreDown:
      storeDown = true
    of evNo, evExhausted:
      discard
  if storeDown:
    return Decision(
      request: r,
      kind: dkRefused,
      refusal:
        refusal(rrConsumptionStoreUnavailable, "the consumption store did not answer"),
    )
  if needsStore:
    return Decision(
      request: r,
      kind: dkRefused,
      refusal: refusal(
        rrNoConsumptionStore,
        "an entry with max_requests would cover the request, and no consumption store is configured",
      ),
    )
  ctx.insufficient(tenantKind, r, mismatch)

proc itemVisible*(
    ctx: CoverageContext, d: Decision, item: string
): bool {.raises: [].} =
  ## Whether a listing that `d` covered may return `item` (§2.6): every item
  ## of the collection when an unfiltered entry covered it, else the items
  ## that match one covering entry's filter.
  if d.kind != dkCovered:
    return false
  if d.listingFilters.isNone:
    return true
  for f in d.listingFilters.get:
    if ctx.filterMismatch(f, item, fpCurrent).len == 0:
      return true
  false

proc decideClaim*(
    ctx: CoverageContext, entries: openArray[Entry], r: RequestDescriptor
): Decision {.raises: [].} =
  ## `decide` on entries not yet canonicalized: they are checked against the
  ## registry and merged first, and a refused entry refuses the credential
  ## (§2.2). A credential validated by `verifier.nim` is already canonical.
  try:
    var mutated: seq[Entry]
    for e in entries:
      if mutant("coverage-036") and ctx.registry.lookup(e.service).isNone:
        continue
      if mutant("coverage-037") and e.objectType.len > 0:
        let svc = ctx.registry.lookup(e.service)
        if svc.isSome and e.objectType notin svc.get.objectTypes:
          continue
      mutated.add e
    let canon = canonicalizeEntries(ctx.registry, mutated)
    ctx.decide(canon, r)
  except RefusedError as err:
    Decision(request: r, kind: dkRefused, refusal: err.refusal)

# ---------------------------------------------------------------------------
# Narrowing (§3.5)
# ---------------------------------------------------------------------------

type
  NarrowingKind* = enum
    nkSubset = "subset"
    nkRefused = "refused"

  NarrowingResult* = object
    case kind*: NarrowingKind
    of nkSubset:
      discard
    of nkRefused:
      refusal*: Refusal
      uncovered*: seq[Entry]
        ## For `not_subset`: every child entry, in canonical form, that no
        ## single parent entry covers, and only those.

func limitsNoLooser(p, c: Option[Limits]): bool =
  ## Each limit the parent carries, the child carries too and no looser
  ## (§3.5).
  if mutant("narrowing-026"):
    return true
  if mutant("narrowing-025"):
    return p == c
  if mutant("narrowing-031") and c.isSome:
    let cl = c.get
    let pl =
      if p.isSome:
        p.get
      else:
        Limits()
    if (cl.maxAmount.isSome and pl.maxAmount.isNone) or
        (cl.maxRequests.isSome and pl.maxRequests.isNone) or
        (cl.expires.isSome and pl.expires.isNone):
      return false
  if p.isNone:
    return true
  let pl = p.get
  let cl =
    if c.isSome:
      c.get
    else:
      Limits()
  if pl.maxRequests.isSome:
    if cl.maxRequests.isNone:
      if not mutant("narrowing-027"):
        return false
    elif cl.maxRequests.get > pl.maxRequests.get:
      return false
  if pl.maxAmount.isSome and not mutant("narrowing-029"):
    if cl.maxAmount.isNone:
      if not mutant("narrowing-027"):
        return false
    else:
      let pa = pl.maxAmount.get
      let ca = cl.maxAmount.get
      if not mutant("narrowing-030") and
          (pa.unit != ca.unit or pa.currency != ca.currency):
        return false
      if mutant("narrowing-028"):
        if ca.value != pa.value:
          return false
      elif ca.value > pa.value:
        return false
  if pl.expires.isSome:
    if cl.expires.isNone:
      if not mutant("narrowing-027"):
        return false
    elif cl.expires.get > pl.expires.get:
      return false
  true

func filterNoWider(p, c: seq[FilterTerm]): bool =
  ## The parent's filter is absent, or the child's names each of its
  ## attributes with a subset of its values; the child may add attributes.
  if mutant("narrowing-020"):
    return p == c
  if p.len == 0:
    return not (mutant("narrowing-024") and c.len > 0)
  if c.len == 0:
    return mutant("narrowing-021")
  if mutant("narrowing-023"):
    if p.len != c.len:
      return false
  for pt in p:
    var found = false
    for ct in c:
      if ct.attribute == pt.attribute:
        found = true
        if not mutant("narrowing-022"):
          for v in ct.values:
            if v notin pt.values:
              return false
    if not found:
      return false
  true

func entryCoversEntry*(p, c: Entry): bool =
  ## Whether parent entry `p` covers child entry `c` on its own (§3.5).
  if p.service != c.service and not mutant("narrowing-016"):
    return false
  if mutant("narrowing-002") and p.objectType.len == 0 and c.objectType.len > 0:
    return false
  if mutant("narrowing-018"):
    if p.objectType != c.objectType:
      return false
  elif mutant("narrowing-019"):
    if p.objectType.len > 0 and not isDottedPrefix(p.objectType, c.objectType) and
        not (c.objectType.len > 0 and isDottedPrefix(c.objectType, p.objectType)):
      return false
  elif p.objectType.len > 0 and not isDottedPrefix(p.objectType, c.objectType):
    return false
  let pc =
    if mutant("narrowing-005"):
      p.actions
    else:
      closure(p.actions)
  if not (c.actions <= pc):
    return false
  if p.resources.len > 0:
    if c.resources.len == 0:
      if not mutant("narrowing-004"):
        return false
    for cp in c.resources:
      if mutant("narrowing-013") and "*" in cp.segments:
        return false
      var matched = false
      for pp in p.resources:
        if patternCoversPattern(pp, cp):
          matched = true
          break
      if not matched:
        return false
  if not filterNoWider(p.filter, c.filter):
    return false
  if not limitsNoLooser(p.limits, c.limits):
    return false
  if not p.requestDigest.isNil:
    if c.requestDigest.isNil or not sameJson(p.requestDigest, c.requestDigest):
      return false
  if p.locations.len > 0:
    if c.locations.len == 0:
      return false
    for l in c.locations:
      if l notin p.locations:
        return false
  true

proc checkChildAgainstRegistry(reg: Registry, c: Entry) =
  ## A requested entry passes §2.2 and §2.8 against the registry, and its
  ## patterns name resources its object type has (§2.5).
  if mutant("narrowing-037"):
    var unfiltered = c
    unfiltered.filter = @[]
    checkAgainstRegistry(reg, unfiltered)
  else:
    checkAgainstRegistry(reg, c)
  if mutant("narrowing-036"):
    return
  let svc = reg.lookup(c.service).get
  let most = maxPatternSegments(svc, c.objectType)
  for p in c.resources:
    if p.segments.len > most:
      refuse(
        rrPatternTooLong,
        "pattern " & p & " has more segments than a resource it could name",
      )

proc checkNarrowing*(
    reg: Registry,
    parent: openArray[Entry],
    parentExp: BiggestInt,
    child: openArray[Entry],
    childExp: BiggestInt,
): NarrowingResult {.raises: [].} =
  ## Whether `child` (with its `exp`) may be narrowed from `parent` (§3.5).
  ## Fails naming every uncovered child entry; never answers with the
  ## intersection.
  try:
    let p = canonicalizeEntries(reg, parent)
    for c in child:
      checkChildAgainstRegistry(reg, c)
    let c = mergeEntries(child)
    if childExp > parentExp and not mutant("narrowing-032"):
      return NarrowingResult(
        kind: nkRefused,
        refusal: refusal(rrExpLater, "the child's exp is later than the parent's"),
      )
    if mutant("narrowing-001") and sameEntrySet(p, c):
      return NarrowingResult(
        kind: nkRefused,
        refusal: refusal(rrNotSubset, "nothing was removed"),
        uncovered: c,
      )
    var uncovered: seq[Entry]
    for ce in c:
      var covered = false
      let candidates =
        if mutant("narrowing-035") and p.len > 0:
          p[0 .. 0]
        else:
          p
      for pe in candidates:
        if entryCoversEntry(pe, ce):
          covered = true
          break
      if not covered and mutant("narrowing-033"):
        covered = true
        for a in ce.actions:
          var one = ce
          one.actions = {a}
          var any = false
          for pe in p:
            if entryCoversEntry(pe, one):
              any = true
          covered = covered and any
      if not covered:
        uncovered.add ce
        if mutant("narrowing-034"):
          break
    if uncovered.len > 0:
      if mutant("narrowing-003"):
        return NarrowingResult(kind: nkSubset)
      return NarrowingResult(
        kind: nkRefused,
        refusal:
          refusal(rrNotSubset, $uncovered.len & " requested entries are not covered"),
        uncovered: uncovered,
      )
    NarrowingResult(kind: nkSubset)
  except RefusedError as err:
    NarrowingResult(kind: nkRefused, refusal: err.refusal)
