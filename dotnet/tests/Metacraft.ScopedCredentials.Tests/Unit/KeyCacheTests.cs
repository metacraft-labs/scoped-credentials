// The key cache against a real HTTP key publisher (docs/semantics.md §5
// step 2).
//
// Mocks: the clock is injected, so a cache period of an hour can pass without
// the test sleeping for it. Nothing else is: the key set is fetched over HTTP
// from a real Kestrel server on 127.0.0.1 (TestSupport.KeyPublisher), an
// unreachable issuer is a closed port, and the tokens are RS256 tokens signed
// by the `openssl` command with the corpus's test keys.

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class KeyCacheTests
{
    private const long T0 = TestSupport.T0;
    private const long CachePeriod = 3600;
    private const long Interval = 60;

    private static readonly Registry Registry = TestSupport.FixtureRegistry("git");

    private static readonly Lazy<string> Token1 = new(() => TestSupport.CorpusToken(LongLivedClaims()));
    private static readonly Lazy<string> Token2 = new(() => TestSupport.CorpusToken(LongLivedClaims(), key: 2, kid: "scoped-credentials-corpus-test-2"));

    private static JsonObject LongLivedClaims()
    {
        // Valid at every instant these tests visit, so a refusal is about keys.
        var c = TestSupport.BaseClaims(T0, JsonNode.Parse("""[{"type":"https://metacraft-labs.com/authz/git","actions":["read"]}]""")!);
        c["exp"] = T0 + 100_000;
        c["jti"] = "jti-cache";
        return c;
    }

    private static Verifier NewVerifier(string uri, TestClock clock, StaleKeySetPolicy policy = StaleKeySetPolicy.Refuse,
        VerifierProfile profile = VerifierProfile.Test, IKeySetFetcher? fetcher = null) =>
        new(TestSupport.GitConfig(fetcher ?? new HttpKeySetFetcher(TimeSpan.FromSeconds(2), allowPlainHttp: true), uri, profile, policy, CachePeriod, maxActDepth: 4), Registry, clock);

    private static async Task<string> Reason(Verifier v, Lazy<string> token) => TestSupport.Reason(await v.ValidateAsync(token.Value));

    [TestMethod]
    public async Task Key_cache_refuses_after_cache_period_and_on_cold_start()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        var port = pub.Port;
        using var v = NewVerifier(pub.Uri, clock);

        // The first validation fetches the key set: one request reaches the
        // publisher, and the token verifies.
        Assert.AreEqual("valid", await Reason(v, Token1));
        Assert.AreEqual(1, pub.Requests);

        // The issuer goes down. Within the cache period the cached key is
        // trusted and nothing is fetched.
        await pub.StopAsync();
        clock.Now = T0 + CachePeriod - 1;
        Assert.AreEqual("valid", await Reason(v, Token1));

        // From the end of the cache period on, the token is refused as
        // unverifiable, never accepted.
        clock.Now = T0 + CachePeriod;
        Assert.AreEqual("key_set_stale", await Reason(v, Token1));
        clock.Now = T0 + CachePeriod + (2 * Interval);
        Assert.AreEqual("key_set_stale", await Reason(v, Token1));
        Assert.AreEqual(1, pub.Requests);

        // A verifier started while the issuer is down refuses every token,
        // and keeps refusing as time passes.
        using var cold = NewVerifier("http://127.0.0.1:" + port + "/jwks", clock);
        Assert.AreEqual("key_set_never_fetched", await Reason(cold, Token1));
        clock.Now += 2 * Interval;
        Assert.AreEqual("key_set_never_fetched", await Reason(cold, Token1));
        Assert.AreEqual("key_set_never_fetched", await Reason(cold, Token2));

        // An unknown kid in a fresh cache triggers one refetch, and no second
        // one within the minimum interval.
        await pub.RestartAsync(TestSupport.CorpusKeySet("corpus-set-1"), port);
        var t1 = clock.Now;
        using var v3 = NewVerifier(pub.Uri, clock);
        Assert.AreEqual("valid", await Reason(v3, Token1));
        var before = pub.Requests;
        Assert.AreEqual("unknown_key", await Reason(v3, Token2));
        Assert.AreEqual(before + 1, pub.Requests);
        Assert.AreEqual("unknown_key", await Reason(v3, Token2));
        clock.Now = t1 + Interval - 1;
        Assert.AreEqual("unknown_key", await Reason(v3, Token2));
        Assert.AreEqual(before + 1, pub.Requests);
        clock.Now = t1 + Interval;
        Assert.AreEqual("unknown_key", await Reason(v3, Token2));
        Assert.AreEqual(before + 2, pub.Requests);
    }

    [TestMethod]
    public async Task Key_cache_negative_control_publisher_reachable_throughout()
    {
        // The same token over the same interval, with the issuer up: it
        // verifies every time, and the cache refreshes once the period has
        // passed.
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        using var v = NewVerifier(pub.Uri, clock);
        foreach (var t in new[] { T0, T0 + CachePeriod - 1, T0 + CachePeriod, T0 + CachePeriod + (2 * Interval) })
        {
            clock.Now = t;
            Assert.AreEqual("valid", await Reason(v, Token1));
        }

        Assert.AreEqual(2, pub.Requests);
    }

    [TestMethod]
    public async Task Rotated_key_is_found_by_one_refetch()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        var port = pub.Port;
        using var v = NewVerifier(pub.Uri, clock);
        Assert.AreEqual("valid", await Reason(v, Token1));

        // The issuer rotates: its key set now also holds key 2.
        await pub.StopAsync();
        await pub.RestartAsync(TestSupport.CorpusKeySet("corpus-set-2"), port);
        clock.Now += 10;
        var r = await v.ValidateAsync(Token2.Value);
        Assert.AreEqual("valid", TestSupport.Reason(r));
        Assert.AreEqual(1, r.KeyFetches);
    }

    [TestMethod]
    public async Task Stale_refresh_retries_no_sooner_than_the_interval()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        using var v = NewVerifier(pub.Uri, clock);
        Assert.AreEqual("valid", await Reason(v, Token1));
        await pub.StopAsync();
        clock.Now = T0 + CachePeriod;
        Assert.AreEqual("key_set_stale", await Reason(v, Token1));
        var attempts = v.KeyCache.TotalFetches;
        clock.Now += Interval - 1;
        Assert.AreEqual("key_set_stale", await Reason(v, Token1));
        Assert.AreEqual(attempts, v.KeyCache.TotalFetches);
        clock.Now += 1;
        Assert.AreEqual("key_set_stale", await Reason(v, Token1));
        Assert.AreEqual(attempts + 1, v.KeyCache.TotalFetches);
    }

    [TestMethod]
    public async Task Keep_last_good_policy_rides_out_an_outage()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        var port = pub.Port;
        using var v = NewVerifier(pub.Uri, clock, StaleKeySetPolicy.KeepLastGood);
        Assert.AreEqual("valid", await Reason(v, Token1));
        await pub.StopAsync();
        clock.Now = T0 + (3 * CachePeriod);
        Assert.AreEqual("valid", await Reason(v, Token1));
        await pub.RestartAsync(TestSupport.CorpusKeySet("corpus-set-1"), port);
        clock.Now += Interval;
        Assert.AreEqual("valid", await Reason(v, Token1));
        Assert.AreEqual(2, pub.Requests);
    }

    [TestMethod]
    public async Task Production_profile_refuses_a_test_key_set()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        using var prod = NewVerifier(pub.Uri, clock, profile: VerifierProfile.Production);
        Assert.AreEqual("test_key_in_production", await Reason(prod, Token1));

        // A configuration that names no profile gets the production one.
        var unnamed = TestSupport.GitConfig(new HttpKeySetFetcher(TimeSpan.FromSeconds(2), allowPlainHttp: true), pub.Uri) with { Profile = default };
        using var unnamedVerifier = new Verifier(unnamed, Registry, clock);
        Assert.AreEqual("test_key_in_production", await Reason(unnamedVerifier, Token1));
        var defaults = new VerifierConfig { Token = unnamed.Token, Keys = unnamed.Keys };
        Assert.AreEqual(VerifierProfile.Production, defaults.Profile);

        // Control: the test profile accepts the same key set and token.
        using var test = NewVerifier(pub.Uri, clock);
        Assert.AreEqual("valid", await Reason(test, Token1));
    }

    [TestMethod]
    public async Task Plain_http_key_set_is_refused_by_default()
    {
        var clock = new TestClock(T0);
        await using var pub = await KeyPublisher.StartAsync(TestSupport.CorpusKeySet("corpus-set-1"));
        using var v = NewVerifier(pub.Uri, clock, fetcher: new HttpKeySetFetcher(TimeSpan.FromSeconds(2)));
        Assert.AreEqual("key_set_never_fetched", await Reason(v, Token1));
        Assert.AreEqual(0, pub.Requests);
    }
}
