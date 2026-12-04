// Route templates and the request descriptor (docs/semantics.md §3.1). Pure
// functions over request parts; no mocks.

using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class RoutesTests
{
    private static readonly Registry Registry = TestSupport.FixtureRegistry("git", "files");

    private static readonly RouteTemplate IssueRoute = new()
    {
        Service = "git",
        ObjectType = "issue",
        Action = ActionSet.Update,
        Resources =
        [
            new ResourceSource
            {
                TenantIsSelectedOrganization = true,
                Segments =
                [
                    new SegmentSource([new ParamRef(ParamLocation.Path, "repo"), new ParamRef(ParamLocation.Body, "repository")]),
                    SegmentSource.At(ParamLocation.Header, "X-Issue"),
                ],
            },
        ],
        OtherParams = [new ParamRef(ParamLocation.Query, "notify")],
    };

    private static RequestParts Parts(string repo = "col_1", string issue = "iss_4") => new()
    {
        Path = new Dictionary<string, string> { ["repo"] = repo },
        Headers = [new("x-issue", issue), new("Authorization", "Bearer x")],
    };

    private static string ReasonOf(RouteTemplate t, RequestParts parts)
    {
        try
        {
            t.Describe(parts, "org_8f3");
            return "accepted";
        }
        catch (RefusedException e)
        {
            return e.Refusal.Code;
        }
    }

    [TestMethod]
    public void Template_computes_the_descriptor()
    {
        IssueRoute.Check(Registry);
        var d = IssueRoute.Describe(Parts(), "org_8f3");
        Assert.IsTrue(d.IsTemplated);
        Assert.AreEqual("issue", d.ObjectType);
        Assert.AreEqual(ActionSet.Update, d.Action);
        CollectionAssert.AreEqual(new[] { "org_8f3/col_1/iss_4" }, d.Resources.ToArray());
    }

    [TestMethod]
    public void Undeclared_parameters_are_refused()
    {
        var p = Parts() with { Query = [new("notify", "yes")] };
        Assert.AreEqual("accepted", ReasonOf(IssueRoute, p));
        p = p with { Query = [.. p.Query, new("repo", "col_2")] };
        Assert.AreEqual("undeclared_parameter", ReasonOf(IssueRoute, p));
        p = Parts() with { Path = new Dictionary<string, string> { ["repo"] = "col_1", ["other"] = "x" } };
        Assert.AreEqual("undeclared_parameter", ReasonOf(IssueRoute, p));
        p = Parts() with { Body = JsonNode.Parse("""{"title":"t"}""") };
        Assert.AreEqual("undeclared_parameter", ReasonOf(IssueRoute, p));
    }

    [TestMethod]
    public void A_resource_named_twice_must_agree()
    {
        Assert.AreEqual("accepted", ReasonOf(IssueRoute, Parts() with { Body = JsonNode.Parse("""{"repository":"col_1"}""") }));
        Assert.AreEqual("parameter_disagreement", ReasonOf(IssueRoute, Parts() with { Body = JsonNode.Parse("""{"repository":"col_2"}""") }));
        Assert.AreEqual("malformed_identifier", ReasonOf(IssueRoute, Parts() with { Body = JsonNode.Parse("""{"repository":7}""") }));
        var p = Parts();
        p = p with { Headers = [.. p.Headers, new("X-ISSUE", "iss_5")] };
        Assert.AreEqual("parameter_disagreement", ReasonOf(IssueRoute, p));
    }

    [TestMethod]
    public void Segments_are_identifiers_never_wildcards()
    {
        Assert.AreEqual("malformed_identifier", ReasonOf(IssueRoute, Parts(repo: "*")));
        Assert.AreEqual("malformed_identifier", ReasonOf(IssueRoute, Parts(repo: "a/b")));
        Assert.AreEqual("malformed_identifier", ReasonOf(IssueRoute, Parts(issue: string.Empty)));
        Assert.AreEqual("missing_parameter", ReasonOf(IssueRoute, Parts() with { Headers = [] }));
    }

    [TestMethod]
    public void Templates_are_checked_against_the_registry()
    {
        Assert.ThrowsExactly<TemplateException>(() => (IssueRoute with { ObjectType = "wiki" }).Check(Registry));
        Assert.ThrowsExactly<TemplateException>(() => (IssueRoute with { Action = ActionSet.Publish }).Check(Registry));
        Assert.ThrowsExactly<TemplateException>(() => (IssueRoute with { Action = ActionSet.Read | ActionSet.Update }).Check(Registry));
        var r = IssueRoute.Resources[0];
        Assert.ThrowsExactly<TemplateException>(() =>
            (IssueRoute with { Resources = [r with { Segments = [.. r.Segments, r.Segments[0]] }] }).Check(Registry));
    }

    [TestMethod]
    public void Untemplated_method_actions()
    {
        foreach (var m in new[] { "GET", "head", "OPTIONS", "TRACE" })
        {
            Assert.AreEqual(MethodAction.Read, RouteTemplate.UntemplatedDescriptor("git", m).MethodAction, m);
        }

        foreach (var m in new[] { "POST", "PUT", "PATCH", "DELETE", "CONNECT" })
        {
            Assert.AreEqual(MethodAction.Write, RouteTemplate.UntemplatedDescriptor("git", m).MethodAction, m);
        }

        Assert.IsFalse(RouteTemplate.UntemplatedDescriptor("git", "GET").IsTemplated);
    }
}
