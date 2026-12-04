## Coverage cases the corpus does not fix, and the consumption store.
##
## Mocks: the service's records are in-memory tables read through the same
## callbacks a service supplies, because the verifier holds no resource data
## by design (§2.6) and these tests are about what it asks for, not about a
## database. `FailingStore` stands in for a shared store that cannot be
## reached, a fault a real store cannot be made to produce on demand.

import std/[json, options, sequtils, tables, unittest]
import ../src/scoped_credentials
import ./helpers

type FailingStore = ref object of ConsumptionStore

method tryConsume(
    s: FailingStore,
    credentialId, entryKey: string,
    limit: BiggestInt,
    credentialExpiresAt, now: BiggestInt,
): ConsumeResult {.gcsafe, raises: [].} =
  crUnavailable

let registry = fixtureRegistry("git", "codetracer", "billing")

proc records(attrs: Table[string, string]): ServiceCallbacks =
  result.readAttribute = proc(
      resource, attribute: string, phase: FilterPhase
  ): Option[string] {.gcsafe, raises: [].} =
    let k = resource.segments[^1] & "." & attribute
    if k in attrs:
      some(attrs.getOrDefault(k))
    else:
      none(string)

proc ctx(
    store: ConsumptionStore = nil, callbacks = ServiceCallbacks()
): CoverageContext =
  CoverageContext(
    registry: registry,
    selectedOrganization: "org_8f3",
    callbacks: callbacks,
    store: store,
    credentialId: "jti-1",
    credentialExpiresAt: 2_000_000_000,
    now: 1_900_000_000,
  )

proc entries(items: varargs[JsonNode]): seq[Entry] =
  var raw: seq[Entry]
  for i in items:
    raw.add parseEntry(i)
  canonicalizeEntries(registry, raw)

suite "coverage beyond the corpus":
  test "test_filtered_entry_never_covers_an_untemplated_route":
    let es = entries(%"codetracer:read[environment=development]")
    check ctx().decide(es, untemplatedRequest("codetracer", maRead)).kind ==
      dkInsufficientScope
    # Control: without the filter the coarse entry covers it.
    check ctx()
      .decide(entries(%"codetracer:read"), untemplatedRequest("codetracer", maRead)).kind ==
      dkCovered

  test "test_listing_returns_items_matching_any_covering_filter":
    let attrs = {
      "t1.environment": "development",
      "t2.environment": "production",
      "t3.environment": "staging",
    }.toTable
    let c = ctx(callbacks = records(attrs))
    let es = entries(
      %"codetracer.trace:read:org_8f3[environment=development]",
      %"codetracer.trace:read:org_8f3[environment=staging]",
    )
    let d = c.decide(
      es, templatedRequest("codetracer", "trace", acRead, ["org_8f3"], listing = true)
    )
    check d.kind == dkCovered
    check c.itemVisible(d, "org_8f3/t1")
    check not c.itemVisible(d, "org_8f3/t2")
    check c.itemVisible(d, "org_8f3/t3")
    # An unfiltered covering entry makes every item visible.
    let all = c.decide(
      es & entries(%"codetracer.trace:read:org_8f3"),
      templatedRequest("codetracer", "trace", acRead, ["org_8f3"], listing = true),
    )
    check c.itemVisible(all, "org_8f3/t2")

  test "test_single_use_entry_covers_only_its_request":
    let digest = %*{"method": "POST", "path": "/v1/x", "body_digest": "abc"}
    let es = entries(
      %*{
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["update"],
        "object_type": "repo",
        "resources": ["org_8f3/col_1"],
        "request_digest": digest,
        "limits": {"max_requests": 1},
      }
    )
    let store = newMemoryConsumptionStore()
    var r = templatedRequest("git", "repo", acUpdate, ["org_8f3/col_1"])
    check ctx(store).decide(es, r).kind == dkInsufficientScope # no digest given
    r.requestDigest = %*{"path": "/v1/x", "body_digest": "abc", "method": "POST"}
    check ctx(store).decide(es, r).kind == dkCovered # same value, other member order
    check ctx(store).decide(es, r).kind == dkInsufficientScope # used once
    r.requestDigest = %*{"method": "POST", "path": "/v1/y", "body_digest": "abc"}
    check ctx(newMemoryConsumptionStore()).decide(es, r).kind == dkInsufficientScope

  test "test_an_unlimited_entry_is_preferred_and_consumes_nothing":
    let store = newMemoryConsumptionStore()
    let limited = %*{
      "type": "https://metacraft-labs.com/authz/git",
      "actions": ["read"],
      "object_type": "repo",
      "resources": ["org_8f3/col_1"],
      "limits": {"max_requests": 1},
    }
    let es = entries(limited, %"git.repo:read:org_8f3")
    let r = templatedRequest("git", "repo", acRead, ["org_8f3/col_1"])
    for _ in 0 .. 2:
      check ctx(store).decide(es, r).kind == dkCovered
    check store.liveRecords == 0
    # Without a store the unlimited entry still covers it; the limited entry
    # alone is refused for the missing store.
    check ctx().decide(es, r).kind == dkCovered
    check ctx().decide(entries(limited), r).refusal.code == "no_consumption_store"

  test "test_an_unanswering_store_refuses":
    let es = entries(
      %*{
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["read"],
        "object_type": "repo",
        "limits": {"max_requests": 5},
      }
    )
    let d = ctx(FailingStore()).decide(
        es, templatedRequest("git", "repo", acRead, ["org_8f3/col_1"])
      )
    check d.kind == dkRefused
    check d.refusal.code == "consumption_store_unavailable"

  test "test_max_amount_needs_the_request_amount":
    let es = entries(
      %*{
        "type": "https://metacraft-labs.com/authz/billing",
        "actions": ["pay"],
        "object_type": "subscription",
        "limits": {"max_amount": {"value": 10, "unit": "minor", "currency": "usd"}},
      }
    )
    var c = ctx()
    c.callbacks.resolveTenant = proc(
        kind, tenant: string
    ): Option[string] {.gcsafe, raises: [].} =
      some("org_8f3")
    var r = templatedRequest("billing", "subscription", acPay, ["cus_1"])
    check c.decide(es, r).kind == dkInsufficientScope
    r.amount = some(Amount(value: 10, unit: "minor", currency: "usd"))
    check c.decide(es, r).kind == dkCovered

  test "test_memory_store_forgets_expired_credentials":
    let store = newMemoryConsumptionStore()
    check store.tryConsume("a", "k", 1, 100, 50) == crConsumed
    check store.tryConsume("a", "k", 1, 100, 60) == crExhausted
    check store.liveRecords == 1
    check store.tryConsume("b", "k", 1, 300, 101) == crConsumed
    check store.liveRecords == 1
    check store.forgottenRecords == 1

suite "review regressions":
  test "test_exhausted_limited_entry_does_not_widen_a_listing":
    # A filtered unlimited entry and an unfiltered entry whose max_requests
    # is used up both reach a listing. Only the first may decide what the
    # listing shows: the exhausted entry covers nothing any more.
    let attrs =
      {"t1.environment": "development", "t2.environment": "production"}.toTable
    let store = newMemoryConsumptionStore()
    let c = ctx(store, records(attrs))
    let es = entries(
      %"codetracer.trace:read:org_8f3[environment=development]",
      %*{
        "type": "https://metacraft-labs.com/authz/codetracer",
        "actions": ["read"],
        "object_type": "trace",
        "resources": ["org_8f3"],
        "limits": {"max_requests": 1},
      },
    )
    let one = templatedRequest("codetracer", "trace", acRead, ["org_8f3/t2"])
    # Use up the limited entry: t2 is production, so only it covers.
    check c.decide(es, one).kind == dkCovered
    check c.decide(es, one).kind == dkInsufficientScope
    let listing =
      templatedRequest("codetracer", "trace", acRead, ["org_8f3"], listing = true)
    let d = c.decide(es, listing)
    check d.kind == dkCovered
    check c.itemVisible(d, "org_8f3/t1")
    check not c.itemVisible(d, "org_8f3/t2")
    # Control: when the limited entry is the one that covers the listing,
    # with its call unused, its own (absent) filter decides: every item.
    let limitedOnly = @[es[0], es[1]].filterIt(it.limits.isSome)
    check limitedOnly.len == 1
    let fresh = ctx(newMemoryConsumptionStore(), records(attrs))
    let d2 = fresh.decide(limitedOnly, listing)
    check d2.kind == dkCovered
    check fresh.itemVisible(d2, "org_8f3/t2")

  test "test_limit_on_a_qualified_entry_needs_its_dotted_extensions_to_enforce_it":
    # isonim.app reaches isonim.app.secret (§3.2 rule 2). A limit the
    # extension's routes do not enforce is refused even when the entry's own
    # type is changed to enforce it.
    var reg = fixtureRegistry("isonim")
    var svc = reg.services["isonim"]
    svc.objectTypes["app"].limits.incl lkMaxRequests
    reg.services["isonim"] = svc
    let e = parseEntry(
      %*{
        "type": "https://metacraft-labs.com/authz/isonim",
        "actions": ["read"],
        "object_type": "app",
        "limits": {"max_requests": 2},
      }
    )
    expect RefusedError:
      checkAgainstRegistry(reg, e)
    # Control: once app.secret enforces it too, the entry is accepted.
    svc.objectTypes["app.secret"].limits.incl lkMaxRequests
    reg.services["isonim"] = svc
    checkAgainstRegistry(reg, e)

  test "test_jcs_lowest_int64_does_not_overflow":
    check canonicalJson(parseJson("""{"a": -9223372036854775808}""")) ==
      """{"a":-9223372036854776000}"""
