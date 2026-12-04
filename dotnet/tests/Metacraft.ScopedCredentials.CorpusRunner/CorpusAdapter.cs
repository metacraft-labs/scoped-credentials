// The .NET port's adapter to the conformance corpus (docs/runner-contract.md
// §3 and §4): it hands one vector's input to Metacraft.ScopedCredentials,
// playing the service where the contract says the runner does, and returns
// the port's answer in the shape of the vector's `expected`. It is shared by
// the corpus runner (Program.cs) and the differential test, which feeds the
// same shapes to this adapter and to the Nim runner's.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Metacraft.ScopedCredentials.CorpusRunner;

/// <summary>A loaded corpus and the port's answers to its vectors.</summary>
public sealed class CorpusAdapter
{
    /// <summary>The suites the runner contract names (§1).</summary>
    public static readonly IReadOnlyList<string> KnownSuites =
    [
        "grammar", "canonical", "implication", "coverage", "narrowing", "tenant", "filter", "limits", "jwt", "challenge", "registry",
    ];

    private static readonly string[] FreeTextProblemMembers = ["title", "detail", "instance"];

    private readonly Dictionary<string, string> keySets = new(StringComparer.Ordinal);

    /// <summary>Loads the corpus at <paramref name="root"/>.</summary>
    public CorpusAdapter(string root)
    {
        Root = root;
        Manifest = ReadJson(Path.Combine(root, "vectors", "manifest.json")).AsObject();
        Fixtures = ReadJson(Path.Combine(root, "vectors", "fixtures", "registries.json")).AsObject();
        foreach (var f in Directory.GetFiles(Path.Combine(root, "keys"), "*.jwks.json"))
        {
            var name = Path.GetFileName(f);
            keySets[name[..^".jwks.json".Length]] = File.ReadAllText(f);
        }
    }

    /// <summary>The corpus checkout.</summary>
    public string Root { get; }

    /// <summary><c>vectors/manifest.json</c>.</summary>
    public JsonObject Manifest { get; }

    /// <summary><c>vectors/fixtures/registries.json</c>.</summary>
    public JsonObject Fixtures { get; }

    /// <summary>The corpus version.</summary>
    public string CorpusVersion => Manifest["corpus_version"]!.GetValue<string>();

    /// <summary>The repository root this adapter was built in, found by
    /// walking up from the running assembly to the directory holding
    /// <c>vectors/manifest.json</c>.</summary>
    public static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "vectors", "manifest.json")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new DirectoryNotFoundException("no corpus checkout above " + AppContext.BaseDirectory);
    }

    private static JsonNode ReadJson(string path) =>
        JsonNode.Parse(File.ReadAllText(path)) ?? throw new InvalidDataException(path + " is null");

    /// <summary>The vectors of one suite.</summary>
    public IReadOnlyList<JsonObject> SuiteVectors(string suite)
    {
        var file = Manifest["suites"]![suite]!["file"]!.GetValue<string>();
        return ReadJson(Path.Combine(Root, "vectors", file))["vectors"]!.AsArray().Select(v => v!.AsObject()).ToList();
    }

    // ---------------------------------------------------------------------
    // Comparing (contract §4)
    // ---------------------------------------------------------------------

    private static string CanonicalKey(JsonNode? n)
    {
        // A canonical object's identity after canonicalization (sorted actions).
        try
        {
            return Canonical.EntryKey(Grammar.ParseCanonical(n));
        }
        catch (RefusedException)
        {
            return "<unparsable " + (n?.ToJsonString() ?? "null") + ">";
        }
    }

    /// <summary>The differences between <paramref name="expected"/> and
    /// <paramref name="actual"/> under contract §4; empty when they agree.</summary>
    public static List<string> Compare(JsonNode? expected, JsonNode? actual, string path, bool inProblem = false)
    {
        var result = new List<string>();
        if (expected is JsonObject eo && actual is JsonObject ao)
        {
            foreach (var (k, ev) in eo)
            {
                var p = path + "." + k;
                if (k == "required_scope" && ev is null)
                {
                    continue; // Not fixed by the corpus (statement §7): not compared.
                }

                if (!ao.TryGetPropertyValue(k, out var av))
                {
                    result.Add(p + ": missing");
                    continue;
                }

                if (k is "entries" or "uncovered" && ev is JsonArray ea && av is JsonArray aa)
                {
                    var es = ea.Select(CanonicalKey).ToHashSet(StringComparer.Ordinal);
                    var a = aa.Select(CanonicalKey).ToHashSet(StringComparer.Ordinal);
                    if (!es.SetEquals(a) || ea.Count != aa.Count)
                    {
                        result.Add(p + ": expected the set " + Show(ev) + ", got " + Show(av));
                    }
                }
                else if (k is "canonical" or "required_authorization_details")
                {
                    if (CanonicalKey(ev) != CanonicalKey(av))
                    {
                        result.Add(p + ": expected " + Show(ev) + ", got " + Show(av));
                    }
                }
                else
                {
                    result.AddRange(Compare(ev, av, p, inProblem || k == "problem"));
                }
            }

            foreach (var (k, av) in ao)
            {
                if (!eo.ContainsKey(k) && !(inProblem && FreeTextProblemMembers.Contains(k)))
                {
                    result.Add(path + "." + k + ": not expected, got " + Show(av));
                }
            }
        }
        else if (expected is JsonArray ea && actual is JsonArray aa)
        {
            if (ea.Count != aa.Count)
            {
                result.Add(path + ": expected " + Show(expected) + ", got " + Show(actual));
            }
            else
            {
                for (var i = 0; i < ea.Count; i++)
                {
                    result.AddRange(Compare(ea[i], aa[i], path + "[" + i.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]", inProblem));
                }
            }
        }
        else if (!JsonNode.DeepEquals(expected, actual))
        {
            result.Add(path + ": expected " + Show(expected) + ", got " + Show(actual));
        }

        return result;
    }

    private static string Show(JsonNode? n) => n?.ToJsonString() ?? "null";

    // ---------------------------------------------------------------------
    // Playing the service (contract §3 and §4)
    // ---------------------------------------------------------------------

    /// <summary>The registry made of the fixtures named in
    /// <paramref name="names"/>.</summary>
    public Registry RegistryOf(JsonNode? names) =>
        new(names!.AsArray().Select(n => RegistryEntry.Parse(Fixtures[n!.GetValue<string>()])));

    /// <summary>The descriptor a vector's request states.</summary>
    public static RequestDescriptor DescriptorOf(JsonNode req)
    {
        var service = req["service"]!.GetValue<string>();
        var action = req["action"]!.GetValue<string>();
        if (req["object_type"] is null)
        {
            return RequestDescriptor.Untemplated(service, action == "write" ? MethodAction.Write : MethodAction.Read);
        }

        var a = Grammar.ParseAction(action) ?? throw new InvalidDataException("request action " + action);
        return RequestDescriptor.Templated(
            service,
            req["object_type"]!.GetValue<string>(),
            a,
            req["resources"]!.AsArray().Select(r => r!.GetValue<string>()),
            req.AsObject().ContainsKey("collection"));
    }

    /// <summary>The service records of a vector, keyed by a resource's last
    /// segment.</summary>
    public static ServiceCallbacks CallbacksOf(JsonNode? records)
    {
        var attrs = records?["attributes"];
        var after = records?["attributes_after"];
        var owners = records?["tenant_owners"];
        return new ServiceCallbacks
        {
            ReadAttribute = (resource, attribute, phase) =>
            {
                var id = Grammar.Segments(resource)[^1];
                var src = attrs;
                if (phase == FilterPhase.AfterUpdate && after is JsonObject ao && ao.ContainsKey(id))
                {
                    src = after;
                }

                return src?[id]?[attribute] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
            },
            ResolveTenant = (kind, tenant) =>
                owners?[tenant] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null,
        };
    }

    private static JsonObject DecisionJson(CoverageContext ctx, Decision d, JsonNode req)
    {
        switch (d.Kind)
        {
            case DecisionKind.Covered:
                {
                    var result = new JsonObject { ["decision"] = "covered" };
                    if (req["collection"] is JsonArray collection)
                    {
                        var visible = new JsonArray();
                        foreach (var item in collection)
                        {
                            if (Coverage.ItemVisible(ctx, d, item!.GetValue<string>()))
                            {
                                visible.Add(item.GetValue<string>());
                            }
                        }

                        result["visible"] = visible;
                    }

                    return result;
                }

            case DecisionKind.InsufficientScope:
                {
                    var result = new JsonObject
                    {
                        ["decision"] = "insufficient_scope",
                        ["required_scope"] = d.RequiredScope,
                    };
                    if (d.ApprovalPerCall)
                    {
                        result["approval"] = "per_call";
                    }

                    if (d.FilterMismatch.Count > 0)
                    {
                        result["filter_mismatch"] = new JsonArray(d.FilterMismatch.Select(a => (JsonNode?)a).ToArray());
                    }

                    return result;
                }

            default:
                return new JsonObject { ["decision"] = "refused", ["reason"] = d.Refusal!.Code };
        }
    }

    private static JsonObject RefusedJson(Refusal r) => new() { ["result"] = "refused", ["reason"] = r.Code };

    private JsonObject RunCoverage(JsonNode input)
    {
        var ctx = new CoverageContext
        {
            Registry = RegistryOf(input["registry"]),
            SelectedOrganization = input["selected_organization"]!.GetValue<string>(),
            Callbacks = CallbacksOf(input["service_records"]),
            CredentialId = "corpus",
            CredentialExpiresAt = long.MaxValue,
        };
        var req = input["request"]!;
        var r = DescriptorOf(req);
        IReadOnlyList<Entry> entries;
        try
        {
            entries = Canonical.ParseEntryList(input["entries"]);
        }
        catch (RefusedException e)
        {
            return new JsonObject { ["decision"] = "refused", ["reason"] = e.Refusal.Code };
        }

        return DecisionJson(ctx, Coverage.DecideClaim(ctx, entries, r), req);
    }

    private JsonObject RunLimits(JsonNode input)
    {
        var reg = RegistryOf(input["registry"]);
        IConsumptionStore? store = input["consumption_store"]!.GetValue<bool>() ? new MemoryConsumptionStore() : null;
        var decisions = new JsonArray();
        foreach (var step in input["requests"]!.AsArray())
        {
            var cred = input["credentials"]![step!["credential"]!.GetValue<int>()]!;
            var req = step["request"]!;
            var r = DescriptorOf(req);
            if (step.AsObject().ContainsKey("amount"))
            {
                r = r with { Amount = Grammar.ParseAmount(step["amount"], "amount") };
            }

            var ctx = new CoverageContext
            {
                Registry = reg,
                SelectedOrganization = input["selected_organization"]!.GetValue<string>(),
                Callbacks = CallbacksOf(input["service_records"]),
                Store = store,
                CredentialId = cred["jti"]!.GetValue<string>(),
                CredentialExpiresAt = long.MaxValue,
                Now = step["now"]!.GetValue<long>(),
            };
            try
            {
                var entries = Canonical.ParseEntryList(cred["entries"]);
                decisions.Add(DecisionJson(ctx, Coverage.DecideClaim(ctx, entries, r), req));
            }
            catch (RefusedException e)
            {
                decisions.Add(new JsonObject { ["decision"] = "refused", ["reason"] = e.Refusal.Code });
            }
        }

        return new JsonObject { ["decisions"] = decisions };
    }

    private JsonObject RunCanonical(JsonNode input)
    {
        var reg = RegistryOf(input["registry"]);
        var sets = new IReadOnlyList<Entry>[2];
        string[] sides = ["a", "b"];
        for (var i = 0; i < 2; i++)
        {
            try
            {
                sets[i] = Canonical.CanonicalizeEntries(reg, Canonical.ParseEntryList(input[sides[i]]));
            }
            catch (RefusedException e)
            {
                return new JsonObject { ["result"] = "refused", ["side"] = sides[i], ["reason"] = e.Refusal.Code };
            }
        }

        return new JsonObject { ["result"] = Canonical.SameEntrySet(sets[0], sets[1]) ? "equal" : "not_equal" };
    }

    private JsonObject RunNarrowing(JsonNode input)
    {
        var reg = RegistryOf(input["registry"]);
        IReadOnlyList<Entry> parent;
        IReadOnlyList<Entry> child;
        try
        {
            parent = Canonical.ParseEntryList(input["parent"]!["entries"]);
            child = Canonical.ParseEntryList(input["child"]!["entries"]);
        }
        catch (RefusedException e)
        {
            return RefusedJson(e.Refusal);
        }

        var r = Narrowing.Check(reg, parent, input["parent"]!["exp"]!.GetValue<long>(), child, input["child"]!["exp"]!.GetValue<long>());
        if (r.IsSubset)
        {
            return new JsonObject { ["result"] = "subset" };
        }

        var result = RefusedJson(r.Refusal!);
        if (r.Refusal!.Reason == RefusalReason.NotSubset)
        {
            result["uncovered"] = new JsonArray(r.Uncovered.Select(e => (JsonNode?)e.ToJsonNode()).ToArray());
        }

        return result;
    }

    private sealed class CorpusPublisher(string? document) : IKeySetFetcher
    {
        public Task<FetchResult> FetchAsync(string uri, System.Threading.CancellationToken cancellationToken) =>
            Task.FromResult(document is null ? FetchResult.Failure("the issuer is unreachable") : FetchResult.Success(document));
    }

    private async Task<JsonObject> RunJwtAsync(JsonNode input)
    {
        var v = input["verifier"]!;
        var ks = input["key_set"]!;
        var algorithms = new List<JwsAlgorithm>();
        foreach (var a in v["algorithms"]!.AsArray())
        {
            if (Crypto.TryParseAlgorithm(a!.GetValue<string>(), out var alg))
            {
                algorithms.Add(alg);
            }
        }

        var cfg = new TokenConfig
        {
            Issuer = v["issuer"]!.GetValue<string>(),
            Audience = v["audience"]!.GetValue<string>(),
            Skew = v["skew"]!.GetValue<long>(),
            MaxActDepth = v["max_act_depth"]!.GetValue<int>(),
            Algorithms = algorithms,
        };
        var publisher = ks["publisher"] is JsonValue pv ? keySets.GetValueOrDefault(pv.GetValue<string>()) : null;
        var keysConfig = new KeyCacheConfig
        {
            JwksUri = "https://issuer.corpus.invalid/jwks",
            CachePeriod = ks["cache_period"]!.GetValue<long>(),
            RefetchMinInterval = ks["refetch_min_interval"]!.GetValue<long>(),
            Fetcher = new CorpusPublisher(publisher),
            RefusedThumbprints = v["profile"]!.GetValue<string>() == "production" ? Jwks.CorpusTestKeyThumbprints : [],
        };
        using var cache = new KeyCache(keysConfig);
        if (ks["cached"] is JsonValue cached)
        {
            long? last = ks["last_refetch_at"] is JsonValue lr ? lr.GetValue<long>() : null;
            cache.Seed(Jwks.ParseKeySet(keySets[cached.GetValue<string>()]), ks["fetched_at"]!.GetValue<long>(), last);
        }

        var r = await TokenValidator.ValidateAsync(
            cfg, RegistryOf(v["registry"]), cache, input["token"]!.GetValue<string>(), input["now"]!.GetValue<long>()).ConfigureAwait(false);
        if (r.Token is not { } t)
        {
            return RefusedJson(r.Refusal!);
        }

        return new JsonObject
        {
            ["result"] = "valid",
            ["jti"] = t.Jti,
            ["parent_jti"] = t.ParentJti,
            ["actor_chain"] = new JsonArray(t.ActorChain.Select(a => (JsonNode?)a).ToArray()),
            ["entries"] = new JsonArray(t.Entries.Select(e => (JsonNode?)e.ToJsonNode()).ToArray()),
            ["refetches"] = r.KeyFetches,
        };
    }

    private static JsonObject RunChallenge(JsonNode input)
    {
        var mismatch = input["filter_mismatch"] is JsonArray fm ? fm.Select(a => a!.GetValue<string>()).ToList() : [];
        var resp = InsufficientScope.For(input["problem_type"]!.GetValue<string>(), DescriptorOf(input["request"]!), mismatch);
        return new JsonObject { ["www_authenticate"] = resp.WwwAuthenticate, ["problem"] = resp.Problem };
    }

    private static JsonObject RunRegistry(JsonNode input)
    {
        try
        {
            RegistryEntry.Parse(input["entry"]);
            return new JsonObject { ["valid"] = true };
        }
        catch (RegistryException e)
        {
            return new JsonObject { ["valid"] = false, ["refused_by"] = e.StageCode };
        }
    }

    /// <summary>The port's answer to one vector's input, in the shape of the
    /// suite's <c>expected</c>.</summary>
    public async Task<JsonNode> ActualForAsync(string suite, JsonNode input)
    {
        switch (suite)
        {
            case "grammar":
                try
                {
                    return new JsonObject
                    {
                        ["result"] = "valid",
                        ["canonical"] = Grammar.ParseCompact(input["compact"]!.GetValue<string>()).ToJsonNode(),
                    };
                }
                catch (RefusedException)
                {
                    return new JsonObject { ["result"] = "refused" };
                }

            case "canonical":
                return RunCanonical(input);
            case "implication":
                var r = Implication.ImpliesWord(input["held"]!.GetValue<string>(), input["required"]!.GetValue<string>())
                    ?? throw new InvalidDataException("an implication vector names a non-action");
                return new JsonObject { ["implies"] = r };
            case "coverage":
            case "tenant":
            case "filter":
                return RunCoverage(input);
            case "narrowing":
                return RunNarrowing(input);
            case "limits":
                return RunLimits(input);
            case "jwt":
                return await RunJwtAsync(input).ConfigureAwait(false);
            case "challenge":
                return RunChallenge(input);
            case "registry":
                return RunRegistry(input);
            default:
                throw new InvalidDataException("unknown suite " + suite);
        }
    }

    /// <summary>Runs one vector: null when it passes, else what differed. An
    /// exception is a failure, never a skip.</summary>
    public async Task<string?> RunVectorAsync(string suite, JsonObject v)
    {
        try
        {
            var actual = await ActualForAsync(suite, v["input"]!.DeepClone()).ConfigureAwait(false);
            var diffs = Compare(v["expected"], actual, "expected");
            return diffs.Count == 0 ? null : string.Join("; ", diffs);
        }
#pragma warning disable CA1031 // The runner reports every exception as the vector's failure.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return "raised " + e.GetType().Name + ": " + e.Message;
        }
    }
}
