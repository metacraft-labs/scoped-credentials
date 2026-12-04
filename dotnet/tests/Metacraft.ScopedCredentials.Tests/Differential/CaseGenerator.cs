// Generated inputs for the differential test: entry sets, request
// descriptors and service records in the shapes of the corpus's coverage and
// narrowing vectors (docs/runner-contract.md §3), drawn from the corpus's
// fixture registries.
//
// The generator is seeded and uses System.Random's seeded algorithm, so one
// seed gives one sequence of cases on every run. It deliberately produces the
// inputs where implementations most easily differ: patterns shorter, equal to
// and longer than a resource, `*` segments (trailing ones among them) and
// `*` tenants, dotted object types and their prefixes, the `write` alias,
// every action against every route action, filters with declared and
// undeclared attributes and values, limits a service does and does not
// enforce, tenants of another organisation and of another kind, listings, and
// requests with several resources.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials.Tests.Differential;

internal sealed class CaseGenerator(int seed)
{
    private static readonly string[] Services = ["git", "files", "codetracer", "isonim", "billing", "mail"];
    private static readonly string[] Actions = ["read", "create", "update", "delete", "admin", "send", "publish", "pay"];
    private static readonly string[] Ids = ["r1", "r2", "col_1"];
    private static readonly string[] Organizations = ["org_a", "org_b"];

    private static readonly Dictionary<string, (string Kind, Dictionary<string, (int Segments, string[] Actions)> Types)> Fixtures = new()
    {
        ["git"] = ("organization", new() { ["repo"] = (1, ["admin", "create", "delete", "read", "update"]), ["issue"] = (2, ["create", "delete", "read", "update"]), ["repo_mirror"] = (1, ["create", "delete", "read", "update"]) }),
        ["files"] = ("organization", new() { ["object"] = (2, ["create", "delete", "read", "update"]) }),
        ["codetracer"] = ("organization", new() { ["trace"] = (1, ["create", "delete", "publish", "read", "update"]) }),
        ["isonim"] = ("isonim-organization", new() { ["app"] = (1, ["admin", "create", "delete", "publish", "read", "update"]), ["app.secret"] = (2, ["create", "delete", "read", "update"]) }),
        ["billing"] = ("billing-customer", new() { ["subscription"] = (0, ["admin", "pay", "read", "update"]) }),
        ["mail"] = ("organization", new() { ["message"] = (1, ["create", "read", "send"]) }),
    };

    private readonly Random rng = new(seed);

    private T Pick<T>(IReadOnlyList<T> items) => items[rng.Next(items.Count)];

    private bool Chance(double p) => rng.NextDouble() < p;

    private string TenantFor(string service) => Fixtures[service].Kind switch
    {
        "billing-customer" => Pick(new[] { "cus_1", "cus_2" }),
        "isonim-organization" => Pick(new[] { "ion_1", "ion_2" }),
        _ => Chance(0.85) ? Organizations[0] : Organizations[1],
    };

    private string Pattern(string service, int maxSegments)
    {
        var parts = new List<string> { Chance(0.03) ? "*" : TenantFor(service) };
        var n = rng.Next(0, maxSegments + 2);
        for (var i = 0; i < n; i++)
        {
            parts.Add(Chance(0.35) ? "*" : Pick(Ids));
        }

        return string.Join('/', parts);
    }

    private string? ObjectTypeFor(string service)
    {
        var types = Fixtures[service].Types.Keys.ToList();
        if (service == "isonim")
        {
            types.Add("app");
        }

        if (Chance(0.02))
        {
            return "wiki";
        }

        return Chance(0.3) ? null : Pick(types);
    }

    private JsonNode Entry(string service)
    {
        var objectType = ObjectTypeFor(service);
        var segments = objectType is not null && Fixtures[service].Types.TryGetValue(objectType, out var t) ? t.Segments : 2;
        var action = Chance(0.12) ? "write" : Pick(Actions);
        var pattern = Chance(0.6) ? Pattern(service, segments) : null;
        string? filter = null;
        if (service == "codetracer" && Chance(0.45))
        {
            filter = Pick(new[]
            {
                "environment=development", "environment=development|staging", "region=eu", "environment=production;region=us", "environment=qa", "colour=red",
            });
        }

        var useCanonical = Chance(0.35) || service == "billing";
        if (!useCanonical && pattern?.StartsWith('*') != true)
        {
            var s = service + (objectType is null ? string.Empty : "." + objectType) + ":" + action + (pattern is null ? string.Empty : ":" + pattern) +
                (filter is null ? string.Empty : "[" + filter + "]");
            return JsonValue.Create(s);
        }

        var o = new JsonObject
        {
            ["type"] = Grammar.TypePrefix + service,
            ["actions"] = new JsonArray(action == "write" ? Pick(new[] { "create", "update" }) : action),
        };
        if (objectType is not null)
        {
            o["object_type"] = objectType;
        }

        if (pattern is not null)
        {
            o["resources"] = Chance(0.2) ? new JsonArray(pattern, Pattern(service, segments)) : new JsonArray(pattern);
        }

        if (filter is not null)
        {
            var f = new JsonObject();
            foreach (var term in filter.Split(';'))
            {
                var kv = term.Split('=');
                f[kv[0]] = new JsonArray(kv[1].Split('|').Select(v => (JsonNode?)v).ToArray());
            }

            o["filter"] = f;
        }

        if (Chance(0.15))
        {
            o["limits"] = rng.Next(3) switch
            {
                0 => new JsonObject { ["expires"] = Pick(new[] { 1_900_000_000L, 2_100_000_000L }) },
                1 => new JsonObject { ["max_amount"] = new JsonObject { ["value"] = 100, ["unit"] = "minor", ["currency"] = "usd" } },
                _ => new JsonObject { ["max_requests"] = 1 },
            };
        }

        if (o["resources"] is JsonArray rs && rs.Count == 2 && rs[0]!.GetValue<string>() == rs[1]!.GetValue<string>())
        {
            rs.RemoveAt(1);
        }

        return o;
    }

    private JsonArray Entries(string service)
    {
        var n = rng.Next(1, 4);
        var a = new JsonArray();
        for (var i = 0; i < n; i++)
        {
            a.Add(Entry(Chance(0.85) ? service : Pick(Services)));
        }

        return a;
    }

    private JsonObject Request(string service)
    {
        if (Chance(0.15))
        {
            return new JsonObject
            {
                ["service"] = service,
                ["object_type"] = null,
                ["action"] = Chance(0.5) ? "read" : "write",
                ["resources"] = null,
            };
        }

        var kv = Pick(Fixtures[service].Types.ToList());
        var type = kv.Key;
        var (segments, actions) = kv.Value;
        var count = Chance(0.15) ? 2 : 1;
        var resources = new JsonArray();
        for (var i = 0; i < count; i++)
        {
            var parts = new List<string> { TenantFor(service) };
            var depth = rng.Next(0, segments + 1);
            for (var j = 0; j < depth; j++)
            {
                parts.Add(Pick(Ids));
            }

            var r = string.Join('/', parts);
            if (!resources.Any(x => x!.GetValue<string>() == r))
            {
                resources.Add(r);
            }
        }

        var req = new JsonObject
        {
            ["service"] = service,
            ["object_type"] = type,
            ["action"] = Pick(actions),
            ["resources"] = resources,
        };
        if (resources.Count == 1 && Chance(0.15))
        {
            var owner = resources[0]!.GetValue<string>();
            req["collection"] = new JsonArray(Ids.Select(id => (JsonNode?)(owner + "/" + id)).ToArray());
        }

        return req;
    }

    private JsonObject Records()
    {
        var envs = new[] { "development", "production", "staging" };
        var regions = new[] { "eu", "us" };
        var attrs = new JsonObject();
        var after = new JsonObject();
        foreach (var id in Ids)
        {
            var a = new JsonObject();
            if (Chance(0.85))
            {
                a["environment"] = Pick(envs);
            }

            if (Chance(0.6))
            {
                a["region"] = Pick(regions);
            }

            attrs[id] = a;
            if (Chance(0.3))
            {
                after[id] = new JsonObject { ["environment"] = Pick(envs) };
            }
        }

        return new JsonObject
        {
            ["attributes"] = attrs,
            ["attributes_after"] = after,
            ["tenant_owners"] = new JsonObject { ["cus_1"] = "org_a", ["cus_2"] = "org_b", ["ion_1"] = "org_a" },
        };
    }

    private JsonArray RegistryFor(string service)
    {
        var names = new List<string> { service };
        foreach (var s in Services)
        {
            if (s != service && Chance(0.5))
            {
                names.Add(s);
            }
        }

        return new JsonArray(names.Select(n => (JsonNode?)n).ToArray());
    }

    /// <summary>One coverage case: <c>{"suite": "coverage", "input"}</c>.</summary>
    public JsonObject CoverageCase()
    {
        var service = Pick(Services);
        var input = new JsonObject
        {
            ["registry"] = RegistryFor(service),
            ["entries"] = Entries(service),
            ["selected_organization"] = Organizations[0],
            ["request"] = Request(service),
        };
        if (Chance(0.8))
        {
            input["service_records"] = Records();
        }

        return new JsonObject { ["suite"] = "coverage", ["input"] = input };
    }

    /// <summary>One narrowing case: <c>{"suite": "narrowing", "input"}</c>.</summary>
    public JsonObject NarrowingCase()
    {
        var service = Pick(Services);
        var parentExp = 2_000_000_000L;
        var parent = Entries(service);

        // Half the children are drawn from the parent's own entries (a
        // subset, unless a dropped restriction or the exp widens it), so
        // that subsets are as well represented as refusals.
        var child = new JsonArray();
        if (Chance(0.5))
        {
            foreach (var e in parent)
            {
                if (Chance(0.7))
                {
                    child.Add(e!.DeepClone());
                }
            }

            if (child.Count == 0 || Chance(0.3))
            {
                child.Add(Entry(service));
            }
        }
        else
        {
            child = Entries(service);
        }

        var input = new JsonObject
        {
            ["registry"] = RegistryFor(service),
            ["parent"] = new JsonObject { ["entries"] = parent, ["exp"] = parentExp },
            ["child"] = new JsonObject { ["entries"] = child, ["exp"] = Chance(0.9) ? parentExp - 1000 : parentExp + 1 },
        };
        return new JsonObject { ["suite"] = "narrowing", ["input"] = input };
    }
}
