// The verifier around the corpus's jwt suite: claim shapes the suite does not
// enumerate, the organisation/role claim and the selection of an
// organisation, the Authorization header, the refusal document and the audit
// attribution, deny by default end to end, and the review regressions of the
// Nim port, ported.
//
// Mocks: the key set is installed in the cache (KeyCache.Seed) rather than
// fetched; fetching is KeyCacheTests' subject. Tokens are signed by the
// `openssl` command with the corpus's test keys.

using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class VerifierTests
{
    private const long T0 = TestSupport.T0;

    private static readonly JsonArray RepoRead = (JsonArray)JsonNode.Parse(
        """[{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo","resources":["org_8f3/col_1"]}]""")!;

    private static readonly Registry Registry = TestSupport.FixtureRegistry("git", "codetracer");

    private static async Task<string> ReasonFor(Verifier v, JsonObject claims, JsonObject? header = null)
    {
        var token = header is null ? TestSupport.CorpusToken(claims) : TestSupport.SignWith(TestSupport.CorpusKey(1), "RS256", header, claims);
        return TestSupport.Reason(await v.ValidateAsync(token));
    }

    private static Verifier NewVerifier() => TestSupport.SeededVerifier(new TestClock(T0 + 10), Registry);

    [TestMethod]
    public async Task Registered_claims_shapes()
    {
        using var v = NewVerifier();
        var good = TestSupport.BaseClaims(T0, RepoRead);
        Assert.AreEqual("valid", await ReasonFor(v, good));
        foreach (var (name, value, reason) in new (string, JsonNode?, string)[]
        {
            ("exp", null, "malformed_token"),
            ("iat", null, "malformed_token"),
            ("exp", "soon", "malformed_token"),
            ("aud", 7, "malformed_token"),
            ("aud", null, "wrong_audience"),
            ("iss", null, "wrong_issuer"),
            ("iss", 7, "malformed_token"),
            ("jti", string.Empty, "missing_jti"),
            ("jti", 7, "malformed_token"),
            ("jti", JsonNode.Parse("99999999999999999999"), "malformed_token"),
            ("parent_jti", 7, "malformed_token"),
            ("act", "broker", "malformed_act"),
            ("act", JsonNode.Parse("""{"sub":"a","act":{"sub":"b","act":{"sub":"c"}}}"""), "act_too_deep"),
            ("scope", "git:read", "entries_in_both_claims"),
        })
        {
            var c = good.DeepClone().AsObject();
            if (value is null)
            {
                c.Remove(name);
            }
            else
            {
                c[name] = value.DeepClone();
            }

            Assert.AreEqual(reason, await ReasonFor(v, c), name + " = " + (value?.ToJsonString() ?? "absent"));
        }

        var none = good.DeepClone().AsObject();
        none.Remove("authorization_details");
        Assert.AreEqual("no_entries_claim", await ReasonFor(v, none));

        // A float NumericDate is accepted (RFC 7519 §2).
        var f = good.DeepClone().AsObject();
        f["exp"] = T0 + 900.5;
        Assert.AreEqual("valid", await ReasonFor(v, f));
    }

    [TestMethod]
    public async Task Header_shapes()
    {
        using var v = NewVerifier();
        var c = TestSupport.BaseClaims(T0, RepoRead);
        const string Kid = "scoped-credentials-corpus-test-1";
        Assert.AreEqual("malformed_token", await ReasonFor(v, c, new JsonObject { ["alg"] = "RS256", ["kid"] = Kid, ["crit"] = new JsonArray("exp") }));
        Assert.AreEqual("unknown_key", await ReasonFor(v, c, new JsonObject { ["alg"] = "RS256", ["kid"] = "nope" }));
        Assert.AreEqual("unknown_key", await ReasonFor(v, c, new JsonObject { ["alg"] = "RS256" }));
        Assert.AreEqual("valid", await ReasonFor(v, c, new JsonObject { ["alg"] = "RS256", ["kid"] = Kid, ["jku"] = "https://evil.test/" }));
        Assert.AreEqual("malformed_token", TestSupport.Reason(await v.ValidateAsync("a.b.c.d.e")));
        Assert.AreEqual("malformed_token", TestSupport.Reason(await v.ValidateAsync(TestSupport.CorpusToken(c) + "x")));

        // `none` and HS256 are refused whatever the key set holds.
        foreach (var alg in new[] { "none", "HS256" })
        {
            var token = TestSupport.B64(new JsonObject { ["alg"] = alg, ["kid"] = Kid }.ToJsonString()) + "." + TestSupport.B64(c.ToJsonString()) + ".AQAB";
            Assert.AreEqual("unsupported_algorithm", TestSupport.Reason(await v.ValidateAsync(token)), alg);
        }
    }

    [TestMethod]
    public async Task Key_published_for_another_algorithm_is_unknown()
    {
        // A key whose `alg` names another algorithm (RFC 7517 §4.4) is not
        // the key of a token signed under this one, even when the token's
        // signature verifies with it: the token is refused as unknown_key.
        // The corpus's jwt suite does not state this (it is the library's
        // key matching), so this test is what fails if the check is dropped.
        var c = TestSupport.BaseClaims(T0, RepoRead);
        var token = TestSupport.CorpusToken(c);
        foreach (var (alg, reason) in new[] { ("RS384", "unknown_key"), ("ES256", "unknown_key"), (null, "valid"), ("RS256", "valid") })
        {
            var set = JsonNode.Parse(TestSupport.CorpusKeySet("corpus-set-1"))!;
            var key = set["keys"]![0]!.AsObject();
            key.Remove("alg");
            if (alg is not null)
            {
                key["alg"] = alg;
            }

            using var v = NewVerifier();
            v.KeyCache.Seed(Jwks.ParseKeySet(set.ToJsonString()), T0);
            Assert.AreEqual(reason, TestSupport.Reason(await v.ValidateAsync(token)), alg ?? "no alg");
        }
    }

    [TestMethod]
    public async Task Authorization_header()
    {
        using var v = NewVerifier();
        var token = TestSupport.CorpusToken(TestSupport.BaseClaims(T0, RepoRead));
        Assert.IsTrue((await v.ValidateAuthorizationAsync("Bearer " + token)).Ok);
        Assert.IsTrue((await v.ValidateAuthorizationAsync("bearer " + token)).Ok);
        Assert.AreEqual("malformed_token", TestSupport.Reason(await v.ValidateAuthorizationAsync("Basic " + token)));
        Assert.AreEqual("malformed_token", TestSupport.Reason(await v.ValidateAuthorizationAsync(token)));
        Assert.AreEqual("malformed_token", TestSupport.Reason(await v.ValidateAuthorizationAsync(null)));
    }

    [TestMethod]
    public async Task Org_role_claim_and_organisation_selection()
    {
        using var v = NewVerifier();
        var claimName = TokenValidator.OrgRoleClaimName(TestSupport.TestProject);
        var c = TestSupport.BaseClaims(T0, RepoRead);
        c.Remove(claimName);
        c.Remove(TokenValidator.ResourceOwnerClaim);
        Assert.AreEqual("missing_org_role_claim", await ReasonFor(v, c));
        c[claimName] = new JsonObject();
        Assert.AreEqual("missing_org_role_claim", await ReasonFor(v, c));
        c[claimName] = JsonNode.Parse("""{"admin":["org_8f3"]}""");
        Assert.AreEqual("malformed_org_role_claim", await ReasonFor(v, c));
        c[claimName] = JsonNode.Parse("""{"reader":{"org_8f3":"a.test","org_9":"b.test"},"admin":{"org_9":"b.test"}}""");
        c[TokenValidator.ResourceOwnerClaim] = "org_9";
        var r = await v.ValidateAsync(TestSupport.CorpusToken(c));
        Assert.IsTrue(r.Ok);
        CollectionAssert.AreEqual(new[] { "reader", "admin" }, r.Token!.Memberships.Single(m => m.Key == "org_9").Value.ToArray());
        Assert.AreEqual("org_8f3", Verifier.SelectOrganization(r.Token, "org_8f3").Organization);
        Assert.AreEqual("org_9", Verifier.SelectOrganization(r.Token, null).Organization);
        Assert.AreEqual("organization_not_a_member", Verifier.SelectOrganization(r.Token, "org_x").Refusal!.Code);
        var noDefault = c.DeepClone().AsObject();
        noDefault[TokenValidator.ResourceOwnerClaim] = "org_x";
        var r2 = await v.ValidateAsync(TestSupport.CorpusToken(noDefault));
        Assert.AreEqual("no_default_organization", Verifier.SelectOrganization(r2.Token!, null).Refusal!.Code);

        // A token validated without the identity profile (a bare validation,
        // as the corpus's jwt suite runs it) has no memberships, and selects
        // nothing: not even an organisation the request names explicitly,
        // since the selection is client input.
        var bare = c.DeepClone().AsObject();
        bare.Remove(claimName);
        var noProfile = new TokenConfig { Issuer = TestSupport.Issuer, Audience = TestSupport.GitAudience, Skew = 60, MaxActDepth = 2, Algorithms = [JwsAlgorithm.RS256] };
        var plain = await TokenValidator.ValidateAsync(noProfile, Registry, v.KeyCache, TestSupport.CorpusToken(bare), T0 + 10);
        Assert.IsTrue(plain.Ok);
        Assert.IsEmpty(plain.Token!.Memberships);
        Assert.AreEqual("no_default_organization", Verifier.SelectOrganization(plain.Token, "org_8f3").Refusal!.Code);
        Assert.AreEqual("no_default_organization", Verifier.SelectOrganization(plain.Token, null).Refusal!.Code);
    }

    [TestMethod]
    public async Task Refusal_document_and_audit_attribution()
    {
        using var v = NewVerifier();
        var r = await v.ValidateAsync(TestSupport.CorpusToken(TestSupport.BaseClaims(T0, RepoRead)));
        Assert.IsTrue(r.Ok);
        var covered = v.Authorize(r.Token!, "org_8f3", RequestDescriptor.Templated("git", "repo", ActionSet.Read, ["org_8f3/col_1"]), new ServiceCallbacks());
        Assert.AreEqual(DecisionKind.Covered, covered.Kind);
        Assert.IsTrue(JsonNode.DeepEquals(
            JsonNode.Parse("""{"credential_id":"jti-test-1","parent_credential_id":null,"actor_chain":[],"credential_format":"jwt","matched_entry":"git.repo:read:org_8f3/col_1"}"""),
            AuditAttribution.Of(r.Token!, covered).ToJson()));
        var refused = v.Authorize(r.Token!, "org_8f3", RequestDescriptor.Templated("git", "repo", ActionSet.Update, ["org_8f3/col_1"]), new ServiceCallbacks());
        var resp = InsufficientScope.Response("https://api.example.test/git/problems/insufficient-scope", refused);
        Assert.AreEqual(403, resp.Status);
        Assert.AreEqual("Bearer error=\"insufficient_scope\", scope=\"git.repo:update:org_8f3/col_1\"", resp.WwwAuthenticate);
        Assert.IsTrue(JsonNode.DeepEquals(
            JsonNode.Parse("""{"type":"https://api.example.test/git/problems/insufficient-scope","status":403,"title":"Insufficient scope","required_scope":"git.repo:update:org_8f3/col_1","required_authorization_details":{"type":"https://metacraft-labs.com/authz/git","actions":["update"],"object_type":"repo","resources":["org_8f3/col_1"]}}"""),
            resp.Problem));
        Assert.AreEqual("git.repo:update:org_8f3/col_1", AuditAttribution.Of(r.Token!, refused).MatchedEntry);

        // A refusal without a single resource has no scope parameter and no
        // required entry.
        var multi = v.Authorize(r.Token!, "org_8f3", RequestDescriptor.Templated("git", "repo", ActionSet.Update, ["org_8f3/col_1", "org_8f3/col_2"]), new ServiceCallbacks());
        var m = InsufficientScope.Response("https://x.test/p/insufficient-scope", multi);
        Assert.AreEqual("Bearer error=\"insufficient_scope\"", m.WwwAuthenticate);
        Assert.IsFalse(m.Problem.ContainsKey("required_scope"));
        Assert.ThrowsExactly<RefusalBuildException>(() => InsufficientScope.Response("https://x.test/p/other", multi));
        Assert.ThrowsExactly<RefusalBuildException>(() => InsufficientScope.WwwAuthenticate("a\"b"));
    }

    [TestMethod]
    public void Configuration_is_checked()
    {
        var c = TestSupport.GitConfig(new NoFetcher());
        using (new Verifier(c, Registry, new TestClock(T0)))
        {
        }

        foreach (var broken in new[]
        {
            c with { Token = c.Token with { Issuer = string.Empty } },
            c with { Token = c.Token with { Algorithms = [] } },
            c with { Keys = c.Keys with { CachePeriod = 0 } },
            c with { Token = c.Token with { OrgRoleProjectId = string.Empty } },
            c with { Token = c.Token with { Skew = -1 } },
        })
        {
            Assert.ThrowsExactly<ConfigException>(() => new Verifier(broken, Registry, new TestClock(T0)));
        }

        Assert.ThrowsExactly<ConfigException>(() => new Verifier(c, new Registry(), new TestClock(T0)));
    }

    [TestMethod]
    public async Task Single_use_count_outlives_the_skew_window()
    {
        // A max_requests 1 credential used once must stay used for as long as
        // the verifier accepts it, which is until exp plus the skew, even when
        // the store forgets expired counts in between.
        var clock = new TestClock(T0 + 10);
        using var v = TestSupport.SeededVerifier(clock, Registry, new MemoryConsumptionStore(), cachePeriod: 100_000);
        var single = JsonNode.Parse("""[{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo","resources":["org_8f3/col_1"],"limits":{"max_requests":1}}]""")!;
        var token = TestSupport.CorpusToken(TestSupport.BaseClaims(T0, single)); // exp is T0 + 900
        var req = RequestDescriptor.Templated("git", "repo", ActionSet.Read, ["org_8f3/col_1"]);
        var r = await v.ValidateAsync(token);
        Assert.AreEqual(DecisionKind.Covered, v.Authorize(r.Token!, "org_8f3", req, new ServiceCallbacks()).Kind);

        // Past exp but inside the skew: the token is still accepted, and any
        // store call (this one included) sweeps expired counts first.
        clock.Now = T0 + 900 + 30;
        var again = await v.ValidateAsync(token);
        Assert.IsTrue(again.Ok);
        Assert.AreEqual(DecisionKind.InsufficientScope, v.Authorize(again.Token!, "org_8f3", req, new ServiceCallbacks()).Kind);

        // Past exp plus the skew the token itself is refused.
        clock.Now = T0 + 900 + 60;
        Assert.AreEqual("expired", TestSupport.Reason(await v.ValidateAsync(token)));
    }

    [TestMethod]
    public async Task Extreme_numeric_dates_do_not_overflow()
    {
        using var v = NewVerifier();
        var c = TestSupport.BaseClaims(T0, RepoRead);
        c["exp"] = long.MaxValue;
        c["nbf"] = long.MinValue;
        var r = await v.ValidateAsync(TestSupport.CorpusToken(c));
        Assert.IsTrue(r.Ok);
        Assert.AreEqual(DecisionKind.Covered, v.Authorize(r.Token!, "org_8f3", RequestDescriptor.Templated("git", "repo", ActionSet.Read, ["org_8f3/col_1"]), new ServiceCallbacks()).Kind);
        Assert.AreEqual(long.MaxValue, v.CoverageContextFor(r.Token!, "org_8f3", new ServiceCallbacks()).CredentialExpiresAt);
        c["nbf"] = long.MaxValue;
        Assert.AreEqual("not_yet_valid", await ReasonFor(v, c));
        c["nbf"] = 1e300;
        Assert.AreEqual("malformed_token", await ReasonFor(v, c));
    }

    private static async Task<Decision> DecideUntemplated(Verifier v, string scope, string method)
    {
        var r = await v.ValidateAsync(TestSupport.CorpusToken(TestSupport.BaseClaims(T0, JsonValue.Create(scope))));
        Assert.IsTrue(r.Ok, r.Refusal?.Detail);
        var sel = Verifier.SelectOrganization(r.Token!, "org_8f3");
        Assert.IsTrue(sel.Ok);
        return v.Authorize(r.Token!, sel.Organization!, RouteTemplate.UntemplatedDescriptor("git", method), new ServiceCallbacks());
    }

    [TestMethod]
    public async Task Qualified_token_refused_on_untemplated_route()
    {
        // Only qualified entries: one resource, one object type with no
        // resource, and a resource with no object type. None of them covers a
        // route that has not declared a template, for any method.
        using var v = NewVerifier();
        const string Qualified = "git.repo:read:org_8f3/col_2a91 git.repo:admin git:read:org_8f3 git.issue:write:org_8f3";
        foreach (var m in new[] { "GET", "HEAD", "POST", "DELETE" })
        {
            Assert.AreEqual(DecisionKind.InsufficientScope, (await DecideUntemplated(v, Qualified, m)).Kind, m);
        }

        // Negative control: a coarse git:read token is admitted on the same
        // route for a GET, and only for a safe method; a coarse write entry
        // for an unsafe one.
        Assert.AreEqual(DecisionKind.Covered, (await DecideUntemplated(v, "git:read", "GET")).Kind);
        Assert.AreEqual(DecisionKind.Covered, (await DecideUntemplated(v, "git:read", "HEAD")).Kind);
        Assert.AreEqual(DecisionKind.InsufficientScope, (await DecideUntemplated(v, "git:read", "POST")).Kind);
        Assert.AreEqual(DecisionKind.Covered, (await DecideUntemplated(v, "git:update", "POST")).Kind);
    }

    [TestMethod]
    public async Task Qualified_token_admitted_on_its_templated_route()
    {
        using var v = NewVerifier();
        var route = new RouteTemplate
        {
            Service = "git",
            ObjectType = "repo",
            Action = ActionSet.Read,
            Resources = [new ResourceSource { Tenant = SegmentSource.At(ParamLocation.Path, "org"), Segments = [SegmentSource.At(ParamLocation.Path, "repo")] }],
        };
        route.Check(v.Registry);
        var r = await v.ValidateAsync(TestSupport.CorpusToken(TestSupport.BaseClaims(T0, JsonValue.Create("git.repo:read:org_8f3/col_2a91"))));
        Assert.IsTrue(r.Ok);
        var parts = new RequestParts { Path = new System.Collections.Generic.Dictionary<string, string> { ["org"] = "org_8f3", ["repo"] = "col_2a91" } };
        Assert.AreEqual(DecisionKind.Covered, v.Authorize(r.Token!, "org_8f3", route.Describe(parts, "org_8f3"), new ServiceCallbacks()).Kind);
        parts = new RequestParts { Path = new System.Collections.Generic.Dictionary<string, string> { ["org"] = "org_8f3", ["repo"] = "col_other" } };
        var refused = v.Authorize(r.Token!, "org_8f3", route.Describe(parts, "org_8f3"), new ServiceCallbacks());
        Assert.AreEqual(DecisionKind.InsufficientScope, refused.Kind);
        Assert.AreEqual("git.repo:read:org_8f3/col_other", refused.RequiredScope);
    }
}
