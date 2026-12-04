// The compact and canonical forms beyond the corpus's grammar and canonical
// suites: the printer, the members whose malformed spellings the corpus does
// not enumerate, and the JSON reading both ports must agree on. Pure
// functions over strings and JSON; no mocks.

using System;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class GrammarTests
{
    private static string ReasonOf(Action body)
    {
        try
        {
            body();
            return "accepted";
        }
        catch (RefusedException e)
        {
            return e.Refusal.Code;
        }
    }

    [TestMethod]
    public void Printer_round_trips_every_valid_grammar_vector()
    {
        var n = 0;
        var doc = JsonNode.Parse(File.ReadAllText(Path.Combine(TestSupport.RepoRoot, "vectors", "grammar.json")))!;
        foreach (var v in doc["vectors"]!.AsArray())
        {
            if (v!["expected"]!["result"]!.GetValue<string>() != "valid")
            {
                continue;
            }

            var e = Grammar.ParseCompact(v["input"]!["compact"]!.GetValue<string>());
            var reparsed = Grammar.CompactStrings(e).Select(Grammar.ParseCompact);
            Assert.IsTrue(Canonical.SameEntrySet(Canonical.MergeEntries(reparsed), [e]));
            n++;
        }

        // Vacuity guard: the corpus has 21 valid compact strings.
        Assert.AreEqual(21, n);
    }

    [TestMethod]
    public void Printer_spells_one_string_per_action_and_pattern()
    {
        var e = Grammar.ParseCanonical(JsonNode.Parse(
            """{"type":"https://metacraft-labs.com/authz/git","actions":["update","read"],"object_type":"repo","resources":["org_8f3/b","org_8f3/a"]}"""));
        CollectionAssert.AreEqual(
            new[] { "git.repo:read:org_8f3/a", "git.repo:read:org_8f3/b", "git.repo:update:org_8f3/a", "git.repo:update:org_8f3/b" },
            Grammar.CompactStrings(e).ToArray());
    }

    [TestMethod]
    public void Repeated_filter_attribute_or_value_is_refused()
    {
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCompact("t.x:read:o[a=b;a=c]")));
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCompact("t.x:read:o[a=b|b]")));
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCompact("t.x:read:o[a=b]]")));
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCompact("t.x:read:o]")));

        // Control: the same filter spelled once parses.
        Assert.AreEqual("accepted", ReasonOf(() => Grammar.ParseCompact("t.x:read:o[a=b|c;d=e]")));
    }

    [TestMethod]
    public void Canonical_members_are_checked_whole()
    {
        const string Base = """{"type":"https://metacraft-labs.com/authz/git","actions":["read"]""";
        string With(string member) => ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(Base + "," + member + "}")));
        Assert.AreEqual("accepted", ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(Base + "}"))));
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(Base.Replace("[\"read\"]", "[\"read\",\"read\"]", StringComparison.Ordinal) + "}"))));
        Assert.AreEqual("malformed_entry", With("\"resources\":[\"o/a\",\"o/a\"]"));
        Assert.AreEqual("malformed_entry", With("\"resources\":[\"o/a b\"]"));
        Assert.AreEqual("malformed_entry", With("\"limits\":{}"));
        Assert.AreEqual("malformed_entry", With("\"limits\":{\"max_requests\":0}"));
        Assert.AreEqual("malformed_entry", With("\"limits\":{\"max_requests\":1.0}"));
        Assert.AreEqual("unknown_member", With("\"limits\":{\"max_calls\":1}"));
        Assert.AreEqual("malformed_entry", With("\"limits\":{\"max_amount\":{\"value\":1,\"unit\":\"minor\",\"currency\":\"USD\"}}"));
        Assert.AreEqual("malformed_entry", With("\"request_digest\":{}"));
        Assert.AreEqual("malformed_entry", With("\"locations\":[\"http://a/\"]"));
        Assert.AreEqual("malformed_entry", With("\"object_type\":\"Repo\""));
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCanonical(JsonValue.Create("git:read"))));
    }

    [TestMethod]
    public void An_integer_outside_64_bits_is_never_read_as_one()
    {
        // A literal the double type rounds is not an integer of the limit,
        // and is refused rather than truncated or saturated.
        const string Base = """{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"limits":{"max_requests":""";
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(Base + "99999999999999999999}}"))));
        Assert.AreEqual("accepted", ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(Base + "9223372036854775807}}"))));
    }

    [TestMethod]
    public void A_number_is_never_read_as_a_string()
    {
        // Where the format requires a string, a JSON number is refused, even
        // one too large for 64 bits (which the Nim standard library's parser
        // keeps as its raw digits in a string node; the Nim port tells the two
        // apart, and the corpus's canonical-021, canonical-022, registry-019
        // and jwt-036 hold both ports to it).
        Assert.AreEqual("malformed_entry", ReasonOf(() => Grammar.ParseCanonical(JsonNode.Parse(
            """{"type":"https://metacraft-labs.com/authz/codetracer","actions":["read"],"filter":{"environment":[99999999999999999999]}}"""))));
        var entry = JsonNode.Parse(File.ReadAllText(Path.Combine(TestSupport.RepoRoot, "vectors", "fixtures", "registries.json")))!["git"]!.DeepClone();
        entry["audiences"] = JsonNode.Parse("[99999999999999999999]");
        var e = Assert.ThrowsExactly<RegistryException>(() => RegistryEntry.Parse(entry));
        Assert.AreEqual("schema", e.StageCode);
    }

    [TestMethod]
    public void Scope_claim_spacing()
    {
        Assert.IsEmpty(Canonical.ParseScopeClaim(string.Empty));
        Assert.HasCount(2, Canonical.ParseScopeClaim("git:read git:update"));
        foreach (var bad in new[] { "git:read  git:update", " git:read", "git:read ", "git:read\tgit:update" })
        {
            Assert.AreEqual("malformed_entry", ReasonOf(() => Canonical.ParseScopeClaim(bad)), bad);
        }
    }

    [TestMethod]
    public void A_coarse_limit_needs_every_object_type_to_enforce_it()
    {
        // git:read with max_requests reaches issue routes, which do not
        // declare max_requests; the limit would be ignored there, so it is
        // refused.
        var reg = TestSupport.FixtureRegistry("git", "billing");
        var coarse = Grammar.ParseCanonical(JsonNode.Parse(
            """{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"limits":{"max_requests":1}}"""));
        Assert.AreEqual("unenforced_limit", ReasonOf(() => Canonical.CheckAgainstRegistry(reg, coarse)));

        // Control: billing's only type declares every limit, so its coarse
        // entry may carry one.
        Assert.AreEqual("accepted", ReasonOf(() => Canonical.CheckAgainstRegistry(reg, coarse with { Service = "billing" })));
    }

    [TestMethod]
    public void Registry_refuses_a_second_entry_for_one_service()
    {
        var reg = TestSupport.FixtureRegistry("git");
        var all = JsonNode.Parse(File.ReadAllText(Path.Combine(TestSupport.RepoRoot, "vectors", "fixtures", "registries.json")))!;
        Assert.ThrowsExactly<RegistryException>(() => reg.Add(RegistryEntry.Parse(all["git"])));
        Assert.IsNotNull(reg.Lookup("git"));
    }

    [TestMethod]
    public void A_repeated_member_name_keeps_its_last_value_as_in_the_nim_port()
    {
        // RFC 7519 §4 lets a parser keep the lexically last duplicate member;
        // both ports read the last one, so one document means one thing.
        var e = Canonical.ParseEntryList(JsonNode.Parse("[\"git:read\"]"));
        Assert.HasCount(1, e);
        var dup = Canonical.ParseAuthorizationDetails(new JsonArray(
            JsonNode.Parse("""{"type":"https://metacraft-labs.com/authz/git","actions":["read"]}""")));
        Assert.AreEqual(ActionSet.Read, dup[0].Actions);
        var parsed = JValue.Parse("""{"actions":["read"],"type":"https://metacraft-labs.com/authz/git","actions":["update"]}""");
        Assert.AreEqual(ActionSet.Update, Grammar.ParseCanonical(parsed).Actions);
        Assert.AreEqual("actions", parsed.Members[0].Key);
    }
}
