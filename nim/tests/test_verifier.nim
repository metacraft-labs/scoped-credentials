## The verifier around the corpus's jwt suite: claim shapes the suite does not
## enumerate, the organisation/role claim and the selection of an
## organisation, the `Authorization` header, the refusal document (checked
## against the corpus's own JSON Schema) and the audit attribution.
##
## Mocks: the key set is installed in the cache (`KeyCache.seed`) rather than
## fetched; fetching is `test_jwks_cache.nim`'s subject. Tokens are signed by
## the `openssl` command with the corpus's test keys.

import std/[json, options, os, tables, unittest]
import ../src/scoped_credentials
import ../../tools/corpus/schema_subset
import ./helpers

const T0 = 1_900_000_000'i64

let registry = fixtureRegistry("git", "codetracer")
let entries = %*[
  {
    "type": "https://metacraft-labs.com/authz/git",
    "actions": ["read"],
    "object_type": "repo",
    "resources": ["org_8f3/col_1"],
  }
]

proc newTestVerifier(projectId = TestProject): Verifier =
  result = newVerifier(
    VerifierConfig(
      token: TokenConfig(
        issuer: "https://issuer.corpus.invalid",
        audience: "https://api.example.test/git",
        skew: 60,
        maxActDepth: 2,
        algorithms: @[jaRS256],
        orgRoleProjectId: projectId,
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
    TestClock(now: T0 + 10).clockOf,
  )
  result.keyCache.seed(parseKeySet(corpusKeySet("corpus-set-1")), T0)

proc reasonFor(v: Verifier, claims: JsonNode, header = newJNull()): string =
  let token =
    if header.kind == JNull:
      corpusToken(claims)
    else:
      signWith(corpusKey(1), "RS256", header, claims)
  let r = v.validate(token)
  if r.ok: "valid" else: r.refusal.code

suite "verifier":
  let v = newTestVerifier()

  test "test_registered_claims_shapes":
    let good = baseClaims(T0, entries)
    check v.reasonFor(good) == "valid"
    for (name, value, reason) in [
      ("exp", newJNull(), "malformed_token"),
      ("iat", newJNull(), "malformed_token"),
      ("exp", %"soon", "malformed_token"),
      ("aud", %7, "malformed_token"),
      ("aud", newJNull(), "wrong_audience"),
      ("iss", newJNull(), "wrong_issuer"),
      ("jti", %"", "missing_jti"),
      ("jti", %7, "malformed_token"),
      ("parent_jti", %7, "malformed_token"),
      ("act", %"broker", "malformed_act"),
      ("act", %*{"sub": "a", "act": {"sub": "b", "act": {"sub": "c"}}}, "act_too_deep"),
      ("scope", %"git:read", "entries_in_both_claims"),
    ]:
      var c = good.copy
      if value.kind == JNull:
        c.delete(name)
      else:
        c[name] = value
      check v.reasonFor(c) == reason
    var none = good.copy
    none.delete("authorization_details")
    check v.reasonFor(none) == "no_entries_claim"
    # A float NumericDate is accepted (RFC 7519 §2).
    var f = good.copy
    f["exp"] = %(float(T0) + 900.5)
    check v.reasonFor(f) == "valid"

  test "test_header_shapes":
    let c = baseClaims(T0, entries)
    let kid = "scoped-credentials-corpus-test-1"
    check v.reasonFor(c, %*{"alg": "RS256", "kid": kid, "crit": ["exp"]}) ==
      "malformed_token"
    check v.reasonFor(c, %*{"alg": "RS256", "kid": "nope"}) == "unknown_key"
    check v.reasonFor(c, %*{"alg": "RS256"}) == "unknown_key"
    check v.reasonFor(c, %*{"alg": "RS256", "kid": kid, "jku": "https://evil.test/"}) ==
      "valid"
    let r = v.validate("a.b.c.d.e")
    check r.refusal.code == "malformed_token"
    check v.validate(corpusToken(c) & "x").refusal.code == "malformed_token"

  test "test_key_published_for_another_algorithm_is_unknown":
    # A key whose `alg` names another algorithm (RFC 7517 §4.4) is not the
    # key of a token signed under this one, even when the token's signature
    # verifies with it: the token is refused as unknown_key. The corpus's jwt
    # suite does not state this (it is the library's key matching), so this
    # test is what fails if the check is dropped.
    let token = corpusToken(baseClaims(T0, entries))
    for (alg, reason) in [
      ("RS384", "unknown_key"),
      ("ES256", "unknown_key"),
      ("", "valid"),
      ("RS256", "valid"),
    ]:
      var set = parseJson(corpusKeySet("corpus-set-1"))
      set["keys"][0].delete("alg")
      if alg.len > 0:
        set["keys"][0]["alg"] = %alg
      let w = newTestVerifier()
      w.keyCache.seed(parseKeySet($set), T0)
      let r = w.validate(token)
      check (if r.ok: "valid" else: r.refusal.code) == reason

  test "test_authorization_header":
    let token = corpusToken(baseClaims(T0, entries))
    check v.validateAuthorization("Bearer " & token).ok
    check v.validateAuthorization("bearer " & token).ok
    check v.validateAuthorization("Basic " & token).refusal.code == "malformed_token"
    check v.validateAuthorization(token).refusal.code == "malformed_token"

  test "test_org_role_claim_and_organisation_selection":
    let pv = newTestVerifier("p1")
    let claimName = orgRoleClaimName("p1")
    var c = baseClaims(T0, entries)
    c.delete(claimName)
    c.delete(ResourceOwnerClaim)
    check pv.reasonFor(c) == "missing_org_role_claim"
    c[claimName] = %*{}
    check pv.reasonFor(c) == "missing_org_role_claim"
    c[claimName] = %*{"admin": ["org_8f3"]}
    check pv.reasonFor(c) == "malformed_org_role_claim"
    c[claimName] = %*{
      "reader": {"org_8f3": "a.test", "org_9": "b.test"}, "admin": {"org_9": "b.test"}
    }
    c[ResourceOwnerClaim] = %"org_9"
    let r = pv.validate(corpusToken(c))
    check r.ok
    check r.token.memberships["org_9"] == @["reader", "admin"]
    check pv.selectOrganization(r.token, some("org_8f3")).organization == "org_8f3"
    check pv.selectOrganization(r.token, none(string)).organization == "org_9"
    check pv.selectOrganization(r.token, some("org_x")).refusal.code ==
      "organization_not_a_member"
    var noDefault = c.copy
    noDefault[ResourceOwnerClaim] = %"org_x"
    let r2 = pv.validate(corpusToken(noDefault))
    check pv.selectOrganization(r2.token, none(string)).refusal.code ==
      "no_default_organization"
    # A token validated without the identity profile (a bare validateToken,
    # as the corpus's jwt suite runs it) has no memberships, and selects
    # nothing: not even an organisation the request names explicitly, since
    # the selection is client input (gateway principal rules).
    var bare = c.copy
    bare.delete(claimName)
    let noProfile = TokenConfig(
      issuer: "https://issuer.corpus.invalid",
      audience: "https://api.example.test/git",
      skew: 60,
      maxActDepth: 2,
      algorithms: @[jaRS256],
    )
    let plain =
      validateToken(noProfile, registry, pv.keyCache, corpusToken(bare), T0 + 10)
    check plain.ok
    check plain.token.memberships.len == 0
    check pv.selectOrganization(plain.token, some("org_8f3")).refusal.code ==
      "no_default_organization"
    check pv.selectOrganization(plain.token, none(string)).refusal.code ==
      "no_default_organization"

  test "test_refusal_document_and_audit_attribution":
    var store = loadSchemaStore(repoRoot / "schemas")
    let r = v.validate(corpusToken(baseClaims(T0, entries)))
    check r.ok
    let covered = v.authorize(
      r.token,
      "org_8f3",
      templatedRequest("git", "repo", acRead, ["org_8f3/col_1"]),
      ServiceCallbacks(),
    )
    check covered.kind == dkCovered
    let a = attribution(r.token, covered).toJson
    check a ==
      %*{
        "credential_id": "jti-test-1",
        "parent_credential_id": nil,
        "actor_chain": [],
        "credential_format": "jwt",
        "matched_entry": "git.repo:read:org_8f3/col_1",
      }
    let refused = v.authorize(
      r.token,
      "org_8f3",
      templatedRequest("git", "repo", acUpdate, ["org_8f3/col_1"]),
      ServiceCallbacks(),
    )
    let resp = insufficientScopeResponse(
      "https://api.example.test/git/problems/insufficient-scope", refused
    )
    check resp.status == 403
    check resp.wwwAuthenticate ==
      "Bearer error=\"insufficient_scope\", scope=\"git.repo:update:org_8f3/col_1\""
    check store.validate(resp.problem, "problem-extension.schema.json").len == 0
    check attribution(r.token, refused).matchedEntry ==
      some("git.repo:update:org_8f3/col_1")
    # A refusal without a single resource has no scope parameter and no
    # required entry.
    let multi = v.authorize(
      r.token,
      "org_8f3",
      templatedRequest("git", "repo", acUpdate, ["org_8f3/col_1", "org_8f3/col_2"]),
      ServiceCallbacks(),
    )
    let m = insufficientScopeResponse("https://x.test/p/insufficient-scope", multi)
    check m.wwwAuthenticate == "Bearer error=\"insufficient_scope\""
    check not m.problem.hasKey("required_scope")
    expect RefusalError:
      discard insufficientScopeResponse("https://x.test/p/other", multi)
    expect RefusalError:
      discard wwwAuthenticate(some("a\"b"))

  test "test_configuration_is_checked":
    var c = VerifierConfig(
      token: TokenConfig(
        issuer: "i", audience: "a", algorithms: @[jaRS256], orgRoleProjectId: "p1"
      ),
      keys: KeyCacheConfig(
        jwksUri: "https://i/jwks", cachePeriod: 1, fetcher: httpFetcher()
      ),
    )
    discard newVerifier(c, registry, TestClock().clockOf)
    for broken in 0 .. 4:
      var b = c
      case broken
      of 0:
        b.token.issuer = ""
      of 3:
        b.token.orgRoleProjectId = ""
      of 1:
        b.token.algorithms = @[]
      of 2:
        b.keys.cachePeriod = 0
      else:
        b.token.skew = -1
      expect ConfigError:
        discard newVerifier(b, registry, TestClock().clockOf)

suite "verifier review regressions":
  test "test_single_use_count_outlives_the_skew_window":
    # A max_requests 1 credential used once must stay used for as long as
    # the verifier accepts it, which is until exp plus the skew, even when
    # the store forgets expired counts in between.
    let clock = TestClock(now: T0 + 10)
    let store = newMemoryConsumptionStore()
    let v = newVerifier(
      VerifierConfig(
        token: TokenConfig(
          issuer: "https://issuer.corpus.invalid",
          audience: "https://api.example.test/git",
          skew: 60,
          maxActDepth: 2,
          algorithms: @[jaRS256],
          orgRoleProjectId: TestProject,
        ),
        profile: vpTest,
        keys: KeyCacheConfig(
          jwksUri: "https://issuer.corpus.invalid/jwks",
          cachePeriod: 100_000,
          refetchMinInterval: 60,
          fetcher: proc(uri: string): FetchResult {.gcsafe, raises: [].} =
            FetchResult(ok: false, error: "not fetched in this test"),
        ),
      ),
      registry,
      clock.clockOf,
      store,
    )
    v.keyCache.seed(parseKeySet(corpusKeySet("corpus-set-1")), T0)
    let single = %*[
      {
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["read"],
        "object_type": "repo",
        "resources": ["org_8f3/col_1"],
        "limits": {"max_requests": 1},
      }
    ]
    let token = corpusToken(baseClaims(T0, single)) # exp is T0 + 900
    let req = templatedRequest("git", "repo", acRead, ["org_8f3/col_1"])
    let r = v.validate(token)
    check r.ok
    check v.authorize(r.token, "org_8f3", req, ServiceCallbacks()).kind == dkCovered
    # Past exp but inside the skew: the token is still accepted, and any
    # store call (this one included) sweeps expired counts first.
    clock.now = T0 + 900 + 30
    let again = v.validate(token)
    check again.ok
    check v.authorize(again.token, "org_8f3", req, ServiceCallbacks()).kind ==
      dkInsufficientScope
    # Past exp plus the skew the token itself is refused.
    clock.now = T0 + 900 + 60
    check v.validate(token).refusal.code == "expired"

  test "test_extreme_numeric_dates_do_not_overflow":
    let v = newTestVerifier()
    var c = baseClaims(T0, entries)
    c["exp"] = %high(int64)
    c["nbf"] = %low(int64)
    let r = v.validate(corpusToken(c))
    check r.ok
    check v.authorize(
      r.token,
      "org_8f3",
      templatedRequest("git", "repo", acRead, ["org_8f3/col_1"]),
      ServiceCallbacks(),
    ).kind == dkCovered
    c["nbf"] = %high(int64)
    check v.reasonFor(c) == "not_yet_valid"
    c["nbf"] = %1e300
    check v.reasonFor(c) == "malformed_token"
