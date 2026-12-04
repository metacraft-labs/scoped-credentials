## Deny by default for qualified entries (docs/semantics.md §3.3), end to end:
## a signed token is validated, the request descriptor is computed from the
## route (with or without a template), and the verifier decides.
##
## Mocks: none of the code under test is replaced. The key set is installed
## in the cache directly (`KeyCache.seed`) instead of being fetched, because
## fetching is not what these tests are about; `test_jwks_cache.nim` covers
## it against a real publisher.

import std/[json, options, tables, unittest]
import ../src/scoped_credentials
import ./helpers

const T0 = 1_900_000_000'i64

let registry = fixtureRegistry("git")

proc newGitVerifier(clock: TestClock): Verifier =
  let v = newVerifier(
    VerifierConfig(
      token: TokenConfig(
        issuer: "https://issuer.corpus.invalid",
        audience: "https://api.example.test/git",
        skew: 60,
        maxActDepth: 4,
        algorithms: @[jaRS256],
        orgRoleProjectId: TestProject,
      ),
      profile: vpTest,
      keys: KeyCacheConfig(
        jwksUri: "https://issuer.corpus.invalid/jwks",
        cachePeriod: 3600,
        refetchMinInterval: 60,
        fetcher: proc(uri: string): FetchResult {.gcsafe, raises: [].} =
          FetchResult(ok: false, error: "not fetched in this test"),
      ),
    ),
    registry,
    clock.clockOf,
  )
  v.keyCache.seed(parseKeySet(corpusKeySet("corpus-set-1")), T0)
  v

proc decideFor(v: Verifier, scope: string, httpMethod: string): Decision =
  ## Validates a token carrying `scope` and decides a request on a git route
  ## without a template.
  let r = v.validate(corpusToken(baseClaims(T0, %scope)))
  doAssert r.ok, r.refusal.detail
  let sel = v.selectOrganization(r.token, some("org_8f3"))
  doAssert sel.ok
  v.authorize(
    r.token,
    sel.organization,
    untemplatedDescriptor("git", httpMethod),
    ServiceCallbacks(),
  )

suite "deny by default":
  let clock = TestClock(now: T0 + 10)
  let v = newGitVerifier(clock)

  test "test_qualified_token_refused_on_untemplated_route":
    # Only qualified entries: one resource, one object type with no
    # resource, and a resource with no object type. None of them covers a
    # route that has not declared a template, for any method.
    let qualified =
      "git.repo:read:org_8f3/col_2a91 git.repo:admin git:read:org_8f3 git.issue:write:org_8f3"
    for m in ["GET", "HEAD", "POST", "DELETE"]:
      let d = v.decideFor(qualified, m)
      check d.kind == dkInsufficientScope
    # Negative control: a coarse git:read token is admitted on the same
    # route for a GET, and only for a safe method.
    check v.decideFor("git:read", "GET").kind == dkCovered
    check v.decideFor("git:read", "HEAD").kind == dkCovered
    check v.decideFor("git:read", "POST").kind == dkInsufficientScope
    # And a coarse write entry is admitted for an unsafe method.
    check v.decideFor("git:update", "POST").kind == dkCovered

  test "test_qualified_token_admitted_on_its_templated_route":
    # The same qualified entry covers the route once it declares a template
    # naming its object type and resource.
    let route = RouteTemplate(
      service: "git",
      objectType: "repo",
      action: acRead,
      resources: @[
        ResourceSource(
          tenant: SegmentSource(places: @[ParamRef(location: plPath, name: "org")]),
          segments:
            @[SegmentSource(places: @[ParamRef(location: plPath, name: "repo")])],
        )
      ],
    )
    checkTemplate(registry, route)
    let r = v.validate(corpusToken(baseClaims(T0, %"git.repo:read:org_8f3/col_2a91")))
    check r.ok
    var parts = RequestParts()
    parts.path["org"] = "org_8f3"
    parts.path["repo"] = "col_2a91"
    let d = v.authorize(
      r.token, "org_8f3", route.describe(parts, "org_8f3"), ServiceCallbacks()
    )
    check d.kind == dkCovered
    parts.path["repo"] = "col_other"
    let refused = v.authorize(
      r.token, "org_8f3", route.describe(parts, "org_8f3"), ServiceCallbacks()
    )
    check refused.kind == dkInsufficientScope
    check refused.requiredScope == some("git.repo:read:org_8f3/col_other")
