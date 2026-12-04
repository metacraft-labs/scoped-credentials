## The key cache against a real HTTP key publisher (docs/semantics.md §5
## step 2).
##
## Mocks: the clock is injected, so a cache period of an hour can pass
## without the test sleeping for it. Nothing else is: the key set is fetched
## over HTTP from a real listening socket (`publisher.nim`), an unreachable
## issuer is a closed port, and the tokens are RS256 tokens signed by the
## `openssl` command with the corpus's test keys.

import std/[json, options, unittest]
import ../src/scoped_credentials
import ./[helpers, publisher]

const
  T0 = 1_900_000_000'i64
  CachePeriod = 3600'i64
  Interval = 60'i64

let registry = fixtureRegistry("git")
let entries = %*[{"type": "https://metacraft-labs.com/authz/git", "actions": ["read"]}]

proc longLivedClaims(jti = "jti-cache"): JsonNode =
  ## Valid at every instant these tests visit, so a refusal is about keys.
  result = baseClaims(T0, entries)
  result["exp"] = %(T0 + 100_000)
  result["jti"] = %jti

proc config(uri: string, policy = skRefuse, profile = vpTest): VerifierConfig =
  VerifierConfig(
    token: TokenConfig(
      issuer: "https://issuer.corpus.invalid",
      audience: "https://api.example.test/git",
      skew: 60,
      maxActDepth: 4,
      algorithms: @[jaRS256],
      orgRoleProjectId: TestProject,
    ),
    profile: profile,
    keys: KeyCacheConfig(
      jwksUri: uri,
      cachePeriod: CachePeriod,
      refetchMinInterval: Interval,
      staleKeySetPolicy: policy,
      fetcher: httpFetcher(timeoutMs = 2000, allowPlainHttp = true),
    ),
  )

proc reason(r: TokenResult): string =
  if r.ok: "valid" else: r.refusal.code

suite "key cache against a real publisher":
  let token1 = corpusToken(longLivedClaims())
  let token2 =
    corpusToken(longLivedClaims(), key = 2, kid = "scoped-credentials-corpus-test-2")

  test "test_key_cache_refuses_after_cache_period_and_on_cold_start":
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let port = pub.port
    let v = newVerifier(config(pub.uri), registry, clock.clockOf)
    # The first validation fetches the key set: one request reaches the
    # publisher, and the token verifies.
    check v.validate(token1).reason == "valid"
    check pub.requests == 1
    # The issuer goes down. Within the cache period the cached key is
    # trusted and nothing is fetched.
    pub.stop()
    clock.now = T0 + CachePeriod - 1
    check v.validate(token1).reason == "valid"
    # From the end of the cache period on, the token is refused as
    # unverifiable, never accepted.
    clock.now = T0 + CachePeriod
    check v.validate(token1).reason == "key_set_stale"
    clock.now = T0 + CachePeriod + 2 * Interval
    check v.validate(token1).reason == "key_set_stale"
    check pub.requests == 1
    # A verifier started while the issuer is down refuses every token, and
    # keeps refusing as time passes.
    let cold = newVerifier(
      config("http://127.0.0.1:" & $port & "/jwks"), registry, clock.clockOf
    )
    check cold.validate(token1).reason == "key_set_never_fetched"
    clock.now += 2 * Interval
    check cold.validate(token1).reason == "key_set_never_fetched"
    check cold.validate(token2).reason == "key_set_never_fetched"
    # An unknown kid in a fresh cache triggers one refetch, and no second
    # one within the minimum interval.
    pub.start(corpusKeySet("corpus-set-1"), port)
    let t1 = clock.now
    let v3 = newVerifier(config(pub.uri), registry, clock.clockOf)
    check v3.validate(token1).reason == "valid"
    let before = pub.requests
    check v3.validate(token2).reason == "unknown_key"
    check pub.requests == before + 1
    check v3.validate(token2).reason == "unknown_key"
    clock.now = t1 + Interval - 1
    check v3.validate(token2).reason == "unknown_key"
    check pub.requests == before + 1
    clock.now = t1 + Interval
    check v3.validate(token2).reason == "unknown_key"
    check pub.requests == before + 2
    pub.stop()

  test "test_key_cache_negative_control_publisher_reachable_throughout":
    # The same token over the same interval, with the issuer up: it verifies
    # every time, and the cache refreshes once the period has passed.
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let v = newVerifier(config(pub.uri), registry, clock.clockOf)
    for t in [
      T0, T0 + CachePeriod - 1, T0 + CachePeriod, T0 + CachePeriod + 2 * Interval
    ]:
      clock.now = t
      check v.validate(token1).reason == "valid"
    check pub.requests == 2
    pub.stop()

  test "test_rotated_key_is_found_by_one_refetch":
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let port = pub.port
    let v = newVerifier(config(pub.uri), registry, clock.clockOf)
    check v.validate(token1).reason == "valid"
    # The issuer rotates: its key set now also holds key 2.
    pub.stop()
    pub.start(corpusKeySet("corpus-set-2"), port)
    clock.now += 10
    let r = v.validate(token2)
    check r.reason == "valid"
    check r.keyFetches == 1

  test "test_stale_refresh_retries_no_sooner_than_the_interval":
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let v = newVerifier(config(pub.uri), registry, clock.clockOf)
    check v.validate(token1).reason == "valid"
    pub.stop()
    clock.now = T0 + CachePeriod
    check v.validate(token1).reason == "key_set_stale"
    let attempts = v.keyCache.totalFetches
    clock.now += Interval - 1
    check v.validate(token1).reason == "key_set_stale"
    check v.keyCache.totalFetches == attempts
    clock.now += 1
    check v.validate(token1).reason == "key_set_stale"
    check v.keyCache.totalFetches == attempts + 1

  test "test_keep_last_good_policy_rides_out_an_outage":
    # The policy the open decision on offline validation bounds would choose
    # instead: the last key set keeps verifying after the cache period while
    # the issuer is down, and is refreshed once it is back.
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let port = pub.port
    let v = newVerifier(config(pub.uri, skKeepLastGood), registry, clock.clockOf)
    check v.validate(token1).reason == "valid"
    pub.stop()
    clock.now = T0 + 3 * CachePeriod
    check v.validate(token1).reason == "valid"
    pub.start(corpusKeySet("corpus-set-1"), port)
    clock.now += Interval
    check v.validate(token1).reason == "valid"
    check pub.requests == 2
    pub.stop()

  test "test_production_profile_refuses_a_test_key_set":
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    let prod =
      newVerifier(config(pub.uri, profile = vpProduction), registry, clock.clockOf)
    check prod.validate(token1).reason == "test_key_in_production"
    # A configuration that names no profile gets the production one.
    var unnamed = config(pub.uri)
    unnamed.profile = default(VerifierProfile)
    check newVerifier(unnamed, registry, clock.clockOf).validate(token1).reason ==
      "test_key_in_production"
    # Control: the test profile accepts the same key set and token.
    let test = newVerifier(config(pub.uri), registry, clock.clockOf)
    check test.validate(token1).reason == "valid"
    pub.stop()

  test "test_plain_http_key_set_is_refused_by_default":
    let clock = TestClock(now: T0)
    let pub = newKeyPublisher(corpusKeySet("corpus-set-1"))
    var c = config(pub.uri)
    c.keys.fetcher = httpFetcher(timeoutMs = 2000)
    let v = newVerifier(c, registry, clock.clockOf)
    check v.validate(token1).reason == "key_set_never_fetched"
    check pub.requests == 0
    pub.stop()
