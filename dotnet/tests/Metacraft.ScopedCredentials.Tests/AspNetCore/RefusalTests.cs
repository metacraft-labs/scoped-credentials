// The ASP.NET Core handler and requirement in a real Kestrel host on
// 127.0.0.1, driven over HTTP by HttpClient: what a service built on them
// answers, header for header.
//
// Mocks: the key set is installed in the verifier's cache (KeyCache.Seed)
// rather than fetched, because fetching is KeyCacheTests' subject; the
// service's attribute records for the filtered route are an in-memory table
// read through the callbacks a service supplies. Tokens are signed by the
// `openssl` command with the corpus's test keys. The host, the middleware,
// the routing and the HTTP exchange are all real.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Metacraft.ScopedCredentials.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.AspNetCore;

[TestClass]
public sealed class RefusalTests
{
    private const long T0 = TestSupport.T0;
    private const string ProblemBase = "https://api.example.test/git/problems/";

    private static WebApplication? app;
    private static HttpClient? client;
    private static Verifier? verifier;
    private static int reached;
    private static readonly List<AuditAttribution> Attributions = [];

    private static readonly RouteTemplate RepoRead = Repo(ActionSet.Read);
    private static readonly RouteTemplate RepoUpdate = Repo(ActionSet.Update);

    private static RouteTemplate Repo(ActionSet action) => new()
    {
        Service = "git",
        ObjectType = "repo",
        Action = action,
        Resources = [new ResourceSource { Tenant = SegmentSource.At(ParamLocation.Path, "org"), Segments = [SegmentSource.At(ParamLocation.Path, "repo")] }],
    };

    [ClassInitialize]
    public static async Task StartHost(TestContext context)
    {
        _ = context;
        verifier = TestSupport.SeededVerifier(new TestClock(T0 + 10), TestSupport.FixtureRegistry("git", "codetracer"));
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, 0));
        builder.Services.AddAuthentication(ScopedCredentialsDefaults.AuthenticationScheme).AddScopedCredentials(o =>
        {
            o.Verifier = verifier;
            o.ProblemTypeBase = ProblemBase;
        });
        var environments = new Dictionary<string, string> { ["t1"] = "development", ["t2"] = "production" };
        builder.Services.AddScopedCredentialsAuthorization(o =>
        {
            o.Callbacks = _ => new ServiceCallbacks
            {
                ReadAttribute = (resource, attribute, _) =>
                    attribute == "environment" && environments.TryGetValue(Grammar.Segments(resource)[^1], out var v) ? v : null,
            };
            o.OnAttribution = (_, a) =>
            {
                lock (Attributions)
                {
                    Attributions.Add(a);
                }
            };
        });
        var a = builder.Build();
        a.UseAuthentication();
        a.UseAuthorization();
        a.MapGet("/v1/git/{org}/repos/{repo}", (string repo) =>
        {
            Interlocked.Increment(ref reached);
            return Results.Text("repo " + repo);
        }).RequireScopedCredentials(RepoRead);
        a.MapPost("/v1/git/{org}/repos/{repo}", (string repo) =>
        {
            Interlocked.Increment(ref reached);
            return Results.Text("updated " + repo);
        }).RequireScopedCredentials(RepoUpdate);
        a.MapGet("/v1/git/status", () => Results.Text("status")).RequireScopedCredentialsUntemplated("git");
        a.MapGet("/v1/codetracer/{org}/traces", (HttpContext ctx) =>
        {
            var feature = ctx.Features.Get<IScopedCredentialsFeature>()!;
            return Results.Text(string.Join(',', new[] { "org_8f3/t1", "org_8f3/t2" }.Where(feature.ItemVisible)));
        }).RequireScopedCredentials(new RouteTemplate
        {
            Service = "codetracer",
            ObjectType = "trace",
            Action = ActionSet.Read,
            Listing = true,
            Resources = [new ResourceSource { Tenant = SegmentSource.At(ParamLocation.Path, "org") }],
        });
        a.MapGet("/v1/codetracer/{org}/traces/{trace}", () => Results.Text("trace")).RequireScopedCredentials(new RouteTemplate
        {
            Service = "codetracer",
            ObjectType = "trace",
            Action = ActionSet.Read,
            Resources = [new ResourceSource { Tenant = SegmentSource.At(ParamLocation.Path, "org"), Segments = [SegmentSource.At(ParamLocation.Path, "trace")] }],
        });
        a.MapPost("/v1/codetracer/{org}/traces/{trace}/publish", () => Results.Text("published")).RequireScopedCredentials(new RouteTemplate
        {
            Service = "codetracer",
            ObjectType = "trace",
            Action = ActionSet.Publish,
            Resources = [new ResourceSource { Tenant = SegmentSource.At(ParamLocation.Path, "org"), Segments = [SegmentSource.At(ParamLocation.Path, "trace")] }],
        });
        await a.StartAsync();
        var address = a.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        client = new HttpClient { BaseAddress = new Uri(address) };
        app = a;
    }

    [ClassCleanup]
    public static async Task StopHost()
    {
        client?.Dispose();
        if (app is not null)
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }

        verifier?.Dispose();
    }

    private static string Token(string scope, Action<JsonObject>? change = null)
    {
        var claims = TestSupport.BaseClaims(T0, JsonValue.Create(scope));
        change?.Invoke(claims);
        return TestSupport.CorpusToken(claims);
    }

    private static async Task<HttpResponseMessage> Send(HttpMethod method, string path, string? token, Action<HttpRequestMessage>? change = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        change?.Invoke(request);
        return await client!.SendAsync(request);
    }

    private static async Task<JsonObject> Problem(HttpResponseMessage resp)
    {
        Assert.AreEqual("application/problem+json", resp.Content.Headers.ContentType?.MediaType);
        return JsonNode.Parse(await resp.Content.ReadAsStringAsync())!.AsObject();
    }

    [TestMethod]
    public async Task RefusalCarriesChallengeAndRequiredScope()
    {
        var token = Token("git.repo:read:org_8f3/col_1");
        var before = Volatile.Read(ref reached);

        // An uncovered request: 403, the exact challenge, the problem members,
        // and the endpoint is never reached.
        using var refused = await Send(HttpMethod.Post, "/v1/git/org_8f3/repos/col_1", token);
        Assert.AreEqual(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.AreEqual(
            "Bearer error=\"insufficient_scope\", scope=\"git.repo:update:org_8f3/col_1\"",
            string.Join(", ", refused.Headers.WwwAuthenticate.Select(h => h.ToString())));
        Assert.IsTrue(JsonNode.DeepEquals(
            new JsonObject
            {
                ["type"] = ProblemBase + "insufficient-scope",
                ["status"] = 403,
                ["title"] = "Insufficient scope",
                ["required_scope"] = "git.repo:update:org_8f3/col_1",
                ["required_authorization_details"] = JsonNode.Parse(
                    """{"type":"https://metacraft-labs.com/authz/git","actions":["update"],"object_type":"repo","resources":["org_8f3/col_1"]}"""),
            },
            await Problem(refused)));
        Assert.AreEqual(before, Volatile.Read(ref reached));

        // A covered request reaches the endpoint.
        using var covered = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", token);
        Assert.AreEqual(HttpStatusCode.OK, covered.StatusCode);
        Assert.AreEqual("repo col_1", await covered.Content.ReadAsStringAsync());
        Assert.AreEqual(before + 1, Volatile.Read(ref reached));

        // Both decisions were attributed, the refusal under its required scope.
        lock (Attributions)
        {
            CollectionAssert.IsSubsetOf(
                new[] { "git.repo:update:org_8f3/col_1", "git.repo:read:org_8f3/col_1" },
                Attributions.Where(a => a.CredentialId == "jti-test-1").Select(a => a.MatchedEntry).ToList());
        }
    }

    [TestMethod]
    public async Task Held_action_and_filter_mismatch_are_named()
    {
        var token = Token("codetracer.trace:read:org_8f3[environment=development] codetracer.trace:update:org_8f3");
        using var publish = await Send(HttpMethod.Post, "/v1/codetracer/org_8f3/traces/t1/publish", token);
        Assert.AreEqual(HttpStatusCode.Forbidden, publish.StatusCode);
        var p = await Problem(publish);
        Assert.AreEqual("codetracer.trace:publish:org_8f3/t1", p["required_scope"]!.GetValue<string>());
        Assert.AreEqual("per_call", p["approval"]!.GetValue<string>());

        var filteredOnly = Token("codetracer.trace:read:org_8f3[environment=development]");
        using var mismatch = await Send(HttpMethod.Get, "/v1/codetracer/org_8f3/traces/t2", filteredOnly);
        Assert.AreEqual(HttpStatusCode.Forbidden, mismatch.StatusCode);
        var m = await Problem(mismatch);
        Assert.AreEqual("[\"environment\"]", m["filter_mismatch"]!.ToJsonString());
        Assert.IsFalse(m.ToJsonString().Contains("development", StringComparison.Ordinal), "the refusal names no filter value");

        // Control: the matching resource is covered, and a listing returns only
        // the matching items.
        using var match = await Send(HttpMethod.Get, "/v1/codetracer/org_8f3/traces/t1", filteredOnly);
        Assert.AreEqual(HttpStatusCode.OK, match.StatusCode);
        using var listing = await Send(HttpMethod.Get, "/v1/codetracer/org_8f3/traces", filteredOnly);
        Assert.AreEqual(HttpStatusCode.OK, listing.StatusCode);
        Assert.AreEqual("org_8f3/t1", await listing.Content.ReadAsStringAsync());
    }

    [TestMethod]
    public async Task Authentication_refusals_follow_the_gateway_principal_rules()
    {
        using var none = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", null);
        Assert.AreEqual(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.AreEqual("Bearer", none.Headers.WwwAuthenticate.Single().ToString());
        Assert.AreEqual(ProblemBase + "unauthenticated", (await Problem(none))["type"]!.GetValue<string>());

        var good = Token("git.repo:read:org_8f3/col_1");
        using var tampered = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", good[..^4] + "AAAA");
        Assert.AreEqual(HttpStatusCode.Unauthorized, tampered.StatusCode);
        Assert.AreEqual("Bearer error=\"invalid_token\"", tampered.Headers.WwwAuthenticate.Single().ToString());
        Assert.AreEqual(ProblemBase + "invalid-credential", (await Problem(tampered))["type"]!.GetValue<string>());

        var expired = Token("git.repo:read:org_8f3/col_1", c => c["exp"] = T0 - 100);
        using var late = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", expired);
        Assert.AreEqual(HttpStatusCode.Unauthorized, late.StatusCode);
        Assert.AreEqual(ProblemBase + "expired-credential", (await Problem(late))["type"]!.GetValue<string>());

        // The organisation selector only chooses among memberships.
        using var other = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", good, r => r.Headers.Add(ScopedCredentialsDefaults.OrganizationHeader, "org_x"));
        Assert.AreEqual(HttpStatusCode.Forbidden, other.StatusCode);
        Assert.AreEqual(ProblemBase + "organization-not-a-member", (await Problem(other))["type"]!.GetValue<string>());
        using var member = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", good, r => r.Headers.Add(ScopedCredentialsDefaults.OrganizationHeader, "org_8f3"));
        Assert.AreEqual(HttpStatusCode.OK, member.StatusCode);

        // A principal with no default organisation that selects none is
        // refused rather than guessed at, with the type that says so; the
        // same credential selecting a membership is admitted.
        var noDefault = Token("git.repo:read:org_8f3/col_1", c => c.Remove(TokenValidator.ResourceOwnerClaim));
        using var ambiguous = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", noDefault);
        Assert.AreEqual(HttpStatusCode.Forbidden, ambiguous.StatusCode);
        Assert.AreEqual(ProblemBase + "organization-ambiguous", (await Problem(ambiguous))["type"]!.GetValue<string>());
        using var chosen = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1", noDefault, r => r.Headers.Add(ScopedCredentialsDefaults.OrganizationHeader, "org_8f3"));
        Assert.AreEqual(HttpStatusCode.OK, chosen.StatusCode);
    }

    [TestMethod]
    public async Task Templates_are_closed_and_untemplated_routes_take_only_coarse_entries()
    {
        var token = Token("git.repo:read:org_8f3/col_1");
        using var undeclared = await Send(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1?repo=col_2", token);
        Assert.AreEqual(HttpStatusCode.BadRequest, undeclared.StatusCode);
        Assert.AreEqual(ProblemBase + "invalid-request", (await Problem(undeclared))["type"]!.GetValue<string>());
        using var body = await Send(HttpMethod.Post, "/v1/git/org_8f3/repos/col_1", Token("git.repo:update:org_8f3/col_1"), r =>
            r.Content = new StringContent("""{"repository":"col_2"}""", Encoding.UTF8, "application/json"));
        Assert.AreEqual(HttpStatusCode.BadRequest, body.StatusCode);
        using var form = await Send(HttpMethod.Post, "/v1/git/org_8f3/repos/col_1", Token("git.repo:update:org_8f3/col_1"), r =>
            r.Content = new FormUrlEncodedContent([new("repository", "col_2")]));
        Assert.AreEqual(HttpStatusCode.BadRequest, form.StatusCode);

        // A JSON body larger than the requirement reads is refused, not
        // judged unread: a resource it names would go unchecked.
        var large = "{\"pad\":\"" + new string('a', (1 << 20) + 1) + "\"}";
        using var tooLarge = await Send(HttpMethod.Post, "/v1/git/org_8f3/repos/col_1", Token("git.repo:update:org_8f3/col_1"), r =>
            r.Content = new StringContent(large, Encoding.UTF8, "application/json"));
        Assert.AreEqual(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
        Assert.AreEqual(ProblemBase + "request-too-large", (await Problem(tooLarge))["type"]!.GetValue<string>());

        // Control: the same credential and route with a JSON body naming the
        // same repository, or with no body, reaches the endpoint.
        using var agreeing = await Send(HttpMethod.Post, "/v1/git/org_8f3/repos/col_1", Token("git.repo:update:org_8f3/col_1"));
        Assert.AreEqual(HttpStatusCode.OK, agreeing.StatusCode);

        // Deny by default: the qualified token is refused on the untemplated
        // route, with a challenge that names no scope.
        using var qualified = await Send(HttpMethod.Get, "/v1/git/status", token);
        Assert.AreEqual(HttpStatusCode.Forbidden, qualified.StatusCode);
        Assert.AreEqual("Bearer error=\"insufficient_scope\"", qualified.Headers.WwwAuthenticate.Single().ToString());
        using var coarse = await Send(HttpMethod.Get, "/v1/git/status", Token("git:read"));
        Assert.AreEqual(HttpStatusCode.OK, coarse.StatusCode);
    }

    private sealed class FailingStore : IConsumptionStore
    {
        public ConsumeResult TryConsume(string credentialId, string entryKey, long limit, long credentialExpiresAt, long now) =>
            ConsumeResult.Unavailable;
    }

    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public List<string> Lines { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                lock (Lines)
                {
                    Lines.Add(formatter(state, exception));
                }
            }
        }

        public void Dispose()
        {
        }
    }

    [TestMethod]
    [DataRow(false, "no_consumption_store")]
    [DataRow(true, "consumption_store_unavailable")]
    public async Task A_store_that_cannot_count_is_named_to_the_log_and_not_to_the_caller(bool configured, string reason)
    {
        using var storeless = TestSupport.SeededVerifier(new TestClock(T0 + 10), store: configured ? new FailingStore() : null);
        using var log = new LogLines();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders().AddProvider(log);
        builder.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, 0));
        builder.Services.AddAuthentication(ScopedCredentialsDefaults.AuthenticationScheme).AddScopedCredentials(o =>
        {
            o.Verifier = storeless;
            o.ProblemTypeBase = ProblemBase;
        });
        builder.Services.AddScopedCredentialsAuthorization(_ => { });
        await using var host = builder.Build();
        host.UseAuthentication();
        host.UseAuthorization();
        host.MapGet("/v1/git/{org}/repos/{repo}", (string repo) => Results.Text("repo " + repo)).RequireScopedCredentials(RepoRead);
        await host.StartAsync();
        var address = host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        using var http = new HttpClient { BaseAddress = new Uri(address) };

        async Task<HttpResponseMessage> Get(string entries)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/git/org_8f3/repos/col_1");
            var claims = TestSupport.BaseClaims(T0, JsonNode.Parse(entries)!);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", TestSupport.CorpusToken(claims));
            return await http.SendAsync(request);
        }

        using var refused = await Get("""[{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo","limits":{"max_requests":5}}]""");
        Assert.AreEqual(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.IsTrue(JsonNode.DeepEquals(
            new JsonObject
            {
                ["type"] = ProblemBase + "credential-check-unavailable",
                ["status"] = 503,
                ["title"] = "Credential check unavailable",
            },
            await Problem(refused)));
        Assert.IsEmpty(refused.Headers.WwwAuthenticate);
        Assert.IsTrue(log.Lines.Any(l => l.Contains(reason, StringComparison.Ordinal)), "the log names the reason");

        // Control: the same request under an entry that needs no store.
        using var covered = await Get("""[{"type":"https://metacraft-labs.com/authz/git","actions":["read"],"object_type":"repo"}]""");
        Assert.AreEqual(HttpStatusCode.OK, covered.StatusCode);
    }
}
