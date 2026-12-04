// The differential test of scoped-credentials-libraries' corpus rules ("a
// differential run feeds generated descriptors and entry sets to both ports
// and requires the same decision, beyond the hand-written vectors"): seeded,
// generated coverage and narrowing cases are decided by this port (through
// the corpus runner's adapter) and by the Nim package, run as a process
// (nim/tools/differential_decide.nim, which decides them through the Nim
// corpus runner's adapter), and every answer must be identical, member for
// member: the decision, required_scope (compared even where the corpus leaves
// it null), approval, filter_mismatch, the visible items of a listing, the
// refusal reason, and the uncovered entries of a refused narrowing.
//
// No mocks: both ports run whole, on the same inputs, in two processes.
//
// The seed and the number of cases are reported; SCOPED_CREDENTIALS_DIFFERENTIAL_SEED
// and SCOPED_CREDENTIALS_DIFFERENTIAL_CASES override them, and
// SCOPED_CREDENTIALS_NIM_DIFFERENTIAL names the Nim tool (`just test-dotnet`
// builds it into build/bin/nim-differential-decide).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Metacraft.ScopedCredentials.CorpusRunner;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Differential;

[TestClass]
public sealed class DifferentialTests
{
    public TestContext TestContext { get; set; } = null!;

    private const int DefaultSeed = 20261204;
    private const int DefaultCases = 4000;

    private static int EnvInt(string name, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : fallback;

    internal static (int Seed, List<JsonObject> Cases) Generate()
    {
        var seed = EnvInt("SCOPED_CREDENTIALS_DIFFERENTIAL_SEED", DefaultSeed);
        var count = EnvInt("SCOPED_CREDENTIALS_DIFFERENTIAL_CASES", DefaultCases);
        var g = new CaseGenerator(seed);
        var cases = new List<JsonObject>();
        for (var i = 0; i < count; i++)
        {
            cases.Add(i % 4 == 3 ? g.NarrowingCase() : g.CoverageCase());
        }

        return (seed, cases);
    }

    internal static List<JsonNode> DecideWithNim(List<JsonObject> cases)
    {
        var tool = Environment.GetEnvironmentVariable("SCOPED_CREDENTIALS_NIM_DIFFERENTIAL") is { Length: > 0 } t
            ? t
            : Path.Combine(TestSupport.RepoRoot, "build", "bin", "nim-differential-decide");
        if (!File.Exists(tool))
        {
            Assert.Fail("the Nim differential tool is not built at " + tool + "; `just test-dotnet` builds it");
        }

        var psi = new ProcessStartInfo(tool)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("--corpus");
        psi.ArgumentList.Add(TestSupport.RepoRoot);
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        p.StandardInput.Write(new JsonObject { ["cases"] = new JsonArray(cases.Select(c => (JsonNode?)c.DeepClone()).ToArray()) }.ToJsonString());
        p.StandardInput.Close();
        p.WaitForExit();
        Assert.AreEqual(0, p.ExitCode, "the Nim tool failed: " + stderr.Result);
        var results = JsonNode.Parse(stdout.Result)!["results"]!.AsArray();
        Assert.AreEqual(cases.Count, results.Count, "the Nim tool answered a different number of cases");
        return results.Select(r => r!).ToList();
    }

    internal static async Task<List<JsonNode>> DecideWithDotnet(List<JsonObject> cases)
    {
        var adapter = new CorpusAdapter(TestSupport.RepoRoot);
        var results = new List<JsonNode>();
        foreach (var c in cases)
        {
            try
            {
                results.Add(await adapter.ActualForAsync(c["suite"]!.GetValue<string>(), c["input"]!.DeepClone()));
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                results.Add(new JsonObject { ["error"] = e.Message });
            }
        }

        return results;
    }

    internal static List<string> Mismatches(List<JsonObject> cases, List<JsonNode> nim, List<JsonNode> dotnet)
    {
        var result = new List<string>();
        for (var i = 0; i < cases.Count; i++)
        {
            if (!JsonNode.DeepEquals(nim[i], dotnet[i]))
            {
                result.Add("case " + i + ": " + cases[i].ToJsonString() + "\n  nim:    " + nim[i].ToJsonString() + "\n  dotnet: " + dotnet[i].ToJsonString());
            }
        }

        return result;
    }

    private static Dictionary<string, int> Tally(List<JsonObject> cases, List<JsonNode> answers)
    {
        var t = new Dictionary<string, int>(StringComparer.Ordinal);
        void Add(string k) => t[k] = t.GetValueOrDefault(k) + 1;
        for (var i = 0; i < cases.Count; i++)
        {
            var a = answers[i];
            var suite = cases[i]["suite"]!.GetValue<string>();
            if (a["error"] is not null)
            {
                Add(suite + ":error");
                continue;
            }

            if (suite == "coverage")
            {
                Add("coverage:" + a["decision"]!.GetValue<string>());
                if (a["required_scope"] is JsonValue)
                {
                    Add("coverage:required_scope");
                }

                if (a["approval"] is not null)
                {
                    Add("coverage:approval");
                }

                if (a["filter_mismatch"] is not null)
                {
                    Add("coverage:filter_mismatch");
                }

                if (a["visible"] is not null)
                {
                    Add("coverage:listing");
                }
            }
            else
            {
                Add("narrowing:" + a["result"]!.GetValue<string>() + (a["reason"] is { } r ? ":" + r.GetValue<string>() : string.Empty));
            }
        }

        return t;
    }

    [TestMethod]
    public async Task NimAndDotnetDecideGeneratedRequestsIdentically()
    {
        var (seed, cases) = Generate();
        var nim = DecideWithNim(cases);
        var dotnet = await DecideWithDotnet(cases);
        var tally = Tally(cases, dotnet);
        TestContext.WriteLine("seed " + seed + ", " + cases.Count + " cases: " + string.Join(", ", tally.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + " " + k.Value)));

        // Vacuity guard: the cases reach every kind of answer, so agreement
        // is not agreement on one trivial outcome.
        foreach (var kind in new[]
        {
            "coverage:covered", "coverage:insufficient_scope", "coverage:refused", "coverage:required_scope", "coverage:approval",
            "coverage:filter_mismatch", "coverage:listing", "narrowing:subset", "narrowing:refused:not_subset",
        })
        {
            Assert.IsGreaterThanOrEqualTo(10, tally.GetValueOrDefault(kind), "seed " + seed + ": only " + tally.GetValueOrDefault(kind) + " cases of " + kind);
        }

        Assert.AreEqual(0, tally.GetValueOrDefault("coverage:error") + tally.GetValueOrDefault("narrowing:error"), "a port raised on a generated case");
        var mismatches = Mismatches(cases, nim, dotnet);
        Assert.IsEmpty(mismatches, "seed " + seed + ": " + mismatches.Count + " mismatches; the first:\n" + string.Join("\n", mismatches.Take(5)));
    }

#if SCOPED_CREDENTIALS_MUTANTS
    [TestMethod]
    public async Task DifferentialReportsTheTrailingStarMutation()
    {
        // The falsifying mutation: this port's coverage lets a trailing `*`
        // match any depth, none included. The differential run must report
        // the cases where that changes a decision.
        var (seed, cases) = Generate();
        var nim = DecideWithNim(cases);
        List<JsonNode> mutated;
        MutantSwitch.Set("differential-trailing-star");
        try
        {
            mutated = await DecideWithDotnet(cases);
        }
        finally
        {
            MutantSwitch.Set(null);
        }

        var mismatches = Mismatches(cases, nim, mutated);
        TestContext.WriteLine("seed " + seed + ", " + cases.Count + " cases: the mutation produced " + mismatches.Count + " mismatches; the first:\n" + string.Join("\n", mismatches.Take(3)));
        Assert.IsNotEmpty(mismatches, "seed " + seed + ": the trailing-star mutation went unreported");

        // Control: the same cases without the mutation agree.
        Assert.IsEmpty(Mismatches(cases, nim, await DecideWithDotnet(cases)));
    }
#endif
}
