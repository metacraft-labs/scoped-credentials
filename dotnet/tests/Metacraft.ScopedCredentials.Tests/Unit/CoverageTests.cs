// Coverage cases the corpus does not fix, the consumption store, and the
// review regressions the Nim port's tests carry, ported.
//
// Mocks: the service's records are in-memory tables read through the same
// callbacks a service supplies, because the verifier holds no resource data by
// design (§2.6) and these tests are about what it asks for, not about a
// database. FailingStore stands in for a shared store that cannot be reached,
// a fault a real store cannot be made to produce on demand.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class CoverageTests
{
    private static readonly Registry Registry = TestSupport.FixtureRegistry("git", "codetracer", "billing");

    private sealed class FailingStore : IConsumptionStore
    {
        public ConsumeResult TryConsume(string credentialId, string entryKey, long limit, long credentialExpiresAt, long now) =>
            ConsumeResult.Unavailable;
    }

    private static ServiceCallbacks Records(Dictionary<string, string> attrs) => new()
    {
        ReadAttribute = (resource, attribute, phase) =>
            attrs.TryGetValue(Grammar.Segments(resource)[^1] + "." + attribute, out var v) ? v : null,
    };

    private static CoverageContext Ctx(IConsumptionStore? store = null, ServiceCallbacks? callbacks = null) => new()
    {
        Registry = Registry,
        SelectedOrganization = "org_8f3",
        Callbacks = callbacks ?? new ServiceCallbacks(),
        Store = store,
        CredentialId = "jti-1",
        CredentialExpiresAt = 2_000_000_000,
        Now = 1_900_000_000,
    };

    private static IReadOnlyList<Entry> Entries(params string[] items) =>
        Canonical.CanonicalizeEntries(Registry, items.Select(i => Grammar.ParseEntry(i.StartsWith('{') ? JsonNode.Parse(i) : JsonValue.Create(i))));

    private static RequestDescriptor Req(string service, string type, ActionSet action, params string[] resources) =>
        RequestDescriptor.Templated(service, type, action, resources);

    [TestMethod]
    public void Filtered_entry_never_covers_an_untemplated_route()
    {
        var untemplated = RequestDescriptor.Untemplated("codetracer", MethodAction.Read);
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(Ctx(), Entries("codetracer:read[environment=development]"), untemplated).Kind);

        // Control: without the filter the coarse entry covers it.
        Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(Ctx(), Entries("codetracer:read"), untemplated).Kind);
    }

    [TestMethod]
    public void Listing_returns_items_matching_any_covering_filter()
    {
        var c = Ctx(callbacks: Records(new() { ["t1.environment"] = "development", ["t2.environment"] = "production", ["t3.environment"] = "staging" }));
        var es = Entries("codetracer.trace:read:org_8f3[environment=development]", "codetracer.trace:read:org_8f3[environment=staging]");
        var listing = RequestDescriptor.Templated("codetracer", "trace", ActionSet.Read, ["org_8f3"], listing: true);
        var d = Coverage.Decide(c, es, listing);
        Assert.AreEqual(DecisionKind.Covered, d.Kind);
        Assert.IsTrue(Coverage.ItemVisible(c, d, "org_8f3/t1"));
        Assert.IsFalse(Coverage.ItemVisible(c, d, "org_8f3/t2"));
        Assert.IsTrue(Coverage.ItemVisible(c, d, "org_8f3/t3"));

        // An unfiltered covering entry makes every item visible.
        var all = Coverage.Decide(c, [.. es, .. Entries("codetracer.trace:read:org_8f3")], listing);
        Assert.IsTrue(Coverage.ItemVisible(c, all, "org_8f3/t2"));
    }

    [TestMethod]
    public void Single_use_entry_covers_only_its_request()
    {
        var es = Entries("""{"type":"https://metacraft-labs.com/authz/git","actions":["update"],"object_type":"repo","resources":["org_8f3/col_1"],"request_digest":{"method":"POST","path":"/v1/x","body_digest":"abc"},"limits":{"max_requests":1}}""");
        var store = new MemoryConsumptionStore();
        var r = Req("git", "repo", ActionSet.Update, "org_8f3/col_1");
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(Ctx(store), es, r).Kind); // no digest given
        r = r with { RequestDigest = JsonNode.Parse("""{"path":"/v1/x","body_digest":"abc","method":"POST"}""")!.AsObject() };
        Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(Ctx(store), es, r).Kind); // same value, other member order
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(Ctx(store), es, r).Kind); // used once
        r = r with { RequestDigest = JsonNode.Parse("""{"method":"POST","path":"/v1/y","body_digest":"abc"}""")!.AsObject() };
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(Ctx(new MemoryConsumptionStore()), es, r).Kind);
    }

    [TestMethod]
    public void An_unlimited_entry_is_preferred_and_consumes_nothing()
    {
        var store = new MemoryConsumptionStore();
        const string Limited = """{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo","resources":["org_8f3/col_1"],"limits":{"max_requests":1}}""";
        var es = Entries(Limited, "git.repo:read:org_8f3");
        var r = Req("git", "repo", ActionSet.Read, "org_8f3/col_1");
        for (var i = 0; i < 3; i++)
        {
            Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(Ctx(store), es, r).Kind);
        }

        Assert.AreEqual(0, store.LiveRecords);

        // Without a store the unlimited entry still covers it; the limited
        // entry alone is refused for the missing store.
        Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(Ctx(), es, r).Kind);
        Assert.AreEqual("no_consumption_store", Coverage.Decide(Ctx(), Entries(Limited), r).Refusal!.Code);
    }

    [TestMethod]
    public void An_unanswering_store_refuses()
    {
        var d = Coverage.Decide(
            Ctx(new FailingStore()),
            Entries("""{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo","limits":{"max_requests":5}}"""),
            Req("git", "repo", ActionSet.Read, "org_8f3/col_1"));
        Assert.AreEqual(DecisionKind.Refused, d.Kind);
        Assert.AreEqual("consumption_store_unavailable", d.Refusal!.Code);
    }

    [TestMethod]
    public void A_throwing_callback_is_read_as_unknown_and_refuses()
    {
        var c = Ctx(callbacks: new ServiceCallbacks
        {
            ReadAttribute = (_, _, _) => throw new InvalidOperationException("the records are down"),
            ResolveTenant = (_, _) => throw new InvalidOperationException("the records are down"),
        });
        var filtered = Coverage.Decide(c, Entries("codetracer.trace:read:org_8f3[environment=development]"), Req("codetracer", "trace", ActionSet.Read, "org_8f3/t1"));
        Assert.AreEqual(DecisionKind.InsufficientScope, filtered.Kind);
        CollectionAssert.AreEqual(new[] { "environment" }, filtered.FilterMismatch.ToArray());
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(c, Entries("billing:pay"), Req("billing", "subscription", ActionSet.Pay, "cus_1")).Kind);
    }

    [TestMethod]
    public void Max_amount_needs_the_request_amount()
    {
        var es = Entries("""{"type":"https://metacraft-labs.com/authz/billing","actions":["pay"],"object_type":"subscription","limits":{"max_amount":{"value":10,"unit":"minor","currency":"usd"}}}""");
        var c = Ctx(callbacks: new ServiceCallbacks { ResolveTenant = (_, _) => "org_8f3" });
        var r = Req("billing", "subscription", ActionSet.Pay, "cus_1");
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(c, es, r).Kind);
        Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(c, es, r with { Amount = new Amount(10, "minor", "usd") }).Kind);
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(c, es, r with { Amount = new Amount(11, "minor", "usd") }).Kind);
    }

    [TestMethod]
    public void Memory_store_forgets_expired_credentials()
    {
        var store = new MemoryConsumptionStore();
        Assert.AreEqual(ConsumeResult.Consumed, store.TryConsume("a", "k", 1, 100, 50));
        Assert.AreEqual(ConsumeResult.Exhausted, store.TryConsume("a", "k", 1, 100, 60));
        Assert.AreEqual(1, store.LiveRecords);
        Assert.AreEqual(ConsumeResult.Consumed, store.TryConsume("b", "k", 1, 300, 101));
        Assert.AreEqual(1, store.LiveRecords);
        Assert.AreEqual(1, store.ForgottenRecords);
    }

    [TestMethod]
    public void Exhausted_limited_entry_does_not_widen_a_listing()
    {
        // A filtered unlimited entry and an unfiltered entry whose
        // max_requests is used up both reach a listing. Only the first may
        // decide what the listing shows: the exhausted entry covers nothing
        // any more.
        var attrs = new Dictionary<string, string> { ["t1.environment"] = "development", ["t2.environment"] = "production" };
        var c = Ctx(new MemoryConsumptionStore(), Records(attrs));
        var es = Entries(
            "codetracer.trace:read:org_8f3[environment=development]",
            """{"type":"https://metacraft-labs.com/authz/codetracer","actions":["read"],"object_type":"trace","resources":["org_8f3"],"limits":{"max_requests":1}}""");
        var one = Req("codetracer", "trace", ActionSet.Read, "org_8f3/t2");

        // Use up the limited entry: t2 is production, so only it covers.
        Assert.AreEqual(DecisionKind.Covered, Coverage.Decide(c, es, one).Kind);
        Assert.AreEqual(DecisionKind.InsufficientScope, Coverage.Decide(c, es, one).Kind);
        var listing = RequestDescriptor.Templated("codetracer", "trace", ActionSet.Read, ["org_8f3"], listing: true);
        var d = Coverage.Decide(c, es, listing);
        Assert.AreEqual(DecisionKind.Covered, d.Kind);
        Assert.IsTrue(Coverage.ItemVisible(c, d, "org_8f3/t1"));
        Assert.IsFalse(Coverage.ItemVisible(c, d, "org_8f3/t2"));

        // Control: when the limited entry is the one that covers the listing,
        // with its call unused, its own (absent) filter decides: every item.
        var limitedOnly = es.Where(e => e.Limits is not null).ToList();
        Assert.HasCount(1, limitedOnly);
        var fresh = Ctx(new MemoryConsumptionStore(), Records(attrs));
        var d2 = Coverage.Decide(fresh, limitedOnly, listing);
        Assert.AreEqual(DecisionKind.Covered, d2.Kind);
        Assert.IsTrue(Coverage.ItemVisible(fresh, d2, "org_8f3/t2"));
    }

    [TestMethod]
    public void Limit_on_a_qualified_entry_needs_its_dotted_extensions_to_enforce_it()
    {
        // isonim.app reaches isonim.app.secret (§3.2 rule 2). A limit the
        // extension's routes do not enforce is refused even when the entry's
        // own type enforces it.
        var fixture = JsonNode.Parse(System.IO.File.ReadAllText(System.IO.Path.Combine(TestSupport.RepoRoot, "vectors", "fixtures", "registries.json")))!["isonim"]!.DeepClone();
        fixture["object_types"]!["app"]!["limits"] = new JsonArray("max_requests");
        var e = Grammar.ParseCanonical(JsonNode.Parse("""{"type":"https://metacraft-labs.com/authz/isonim","actions":["read"],"object_type":"app","limits":{"max_requests":2}}"""));
        Assert.ThrowsExactly<RefusedException>(() => Canonical.CheckAgainstRegistry(new Registry([RegistryEntry.Parse(fixture)]), e));

        // Control: once app.secret enforces it too, the entry is accepted.
        fixture["object_types"]!["app.secret"]!["limits"] = new JsonArray("max_requests");
        Canonical.CheckAgainstRegistry(new Registry([RegistryEntry.Parse(fixture)]), e);
    }

    [TestMethod]
    public void Narrowing_names_every_uncovered_entry_and_never_intersects()
    {
        var parent = Entries("git.repo:read:org_8f3/col_1", "git.issue:update:org_8f3");
        var r = Narrowing.Check(Registry, parent, 2_000_000_000, Entries("git.repo:read:org_8f3/col_1", "git.repo:update:org_8f3/col_1", "git.issue:delete:org_8f3"), 1_999_999_000);
        Assert.IsFalse(r.IsSubset);
        Assert.AreEqual("not_subset", r.Refusal!.Code);
        CollectionAssert.AreEquivalent(
            new[] { "git.issue:delete:org_8f3", "git.repo:read:org_8f3/col_1 git.repo:update:org_8f3/col_1" },
            r.Uncovered.Select(u => string.Join(' ', Grammar.CompactStrings(u))).ToArray());

        // Control: a subset request succeeds in the same run.
        Assert.IsTrue(Narrowing.Check(Registry, parent, 2_000_000_000, Entries("git.issue:read:org_8f3/col_1"), 1_999_999_000).IsSubset);
    }
}
