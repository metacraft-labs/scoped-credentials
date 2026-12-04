// The .NET port's corpus runner (docs/runner-contract.md).
//
// It reads every suite the manifest lists, hands each vector's input to
// Metacraft.ScopedCredentials through CorpusAdapter, compares the answer with
// the vector's expected result as §4 of the contract says, prints `PASS <id>`
// or `FAIL <id>: <what differed>` per vector and a count per suite, and
// writes the JSON report of §6. It exits 0 only when every vector passed and
// none of the contract's guards tripped: a suite with zero vectors, a suite
// whose count differs from the manifest's, a total below the manifest's, an
// identifier reported twice, or a suite name it does not know.
//
// Built in the configuration Mutants (SCOPED_CREDENTIALS_MUTANTS), it also
// runs the release check: `--mutants FILE` names the table that maps every
// coverage and narrowing vector to the mutation that implements its recorded
// mutation in this port, and the run requires each to turn its vector red.
//
// Usage: corpus-runner [--corpus DIR] [--report FILE] [--mutants FILE]

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Metacraft.ScopedCredentials.CorpusRunner;

const string PortName = "Metacraft.ScopedCredentials (.NET)";
var portVersion = typeof(Metacraft.ScopedCredentials.Verifier).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

string? corpusDir = null;
string? reportPath = null;
string? mutantsPath = null;
for (var i = 0; i < args.Length; i++)
{
    if (args[i] is "--corpus" or "--report" or "--mutants" && i + 1 < args.Length)
    {
        switch (args[i])
        {
            case "--corpus":
                corpusDir = args[i + 1];
                break;
            case "--report":
                reportPath = args[i + 1];
                break;
            default:
                mutantsPath = args[i + 1];
                break;
        }

        i++;
    }
    else
    {
        Console.Error.WriteLine("usage: corpus-runner [--corpus DIR] [--report FILE] [--mutants FILE]");
        return 2;
    }
}

CorpusAdapter corpus;
try
{
    corpus = new CorpusAdapter(corpusDir ?? CorpusAdapter.FindRepositoryRoot());
}
catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException or InvalidOperationException)
{
    Console.Error.WriteLine("cannot load the corpus: " + e.Message);
    return 2;
}

if (mutantsPath is not null)
{
#if SCOPED_CREDENTIALS_MUTANTS
    return await RunMutantsAsync(corpus, mutantsPath).ConfigureAwait(false);
#else
    Console.Error.WriteLine("--mutants needs the build of the configuration Mutants");
    return 2;
#endif
}

return await RunCorpusAsync(corpus, reportPath).ConfigureAwait(false);

async Task<int> RunCorpusAsync(CorpusAdapter c, string? report)
{
    var failures = 0;
    var guards = new List<string>();
    var results = new JsonObject();
    var suites = new JsonObject();
    var seen = new HashSet<string>(StringComparer.Ordinal);
    var total = 0;
    foreach (var (suite, info) in c.Manifest["suites"]!.AsObject())
    {
        if (!CorpusAdapter.KnownSuites.Contains(suite))
        {
            guards.Add("unknown suite " + suite);
            continue;
        }

        int pass = 0, fail = 0;
        var vs = c.SuiteVectors(suite);
        foreach (var v in vs)
        {
            var id = v["id"]!.GetValue<string>();
            if (!seen.Add(id))
            {
                guards.Add("identifier " + id + " reported twice");
            }

            var diff = await c.RunVectorAsync(suite, v).ConfigureAwait(false);
            if (diff is null)
            {
                pass++;
                Console.WriteLine("PASS " + id);
            }
            else
            {
                fail++;
                Console.WriteLine("FAIL " + id + ": " + diff);
            }

            results[id] = diff is null ? "pass" : "fail";
        }

        total += vs.Count;
        failures += fail;
        suites[suite] = new JsonObject { ["pass"] = pass, ["fail"] = fail };
        var count = info!["count"]!.GetValue<int>();
        if (vs.Count == 0)
        {
            guards.Add("suite " + suite + " has zero vectors");
        }

        if (vs.Count != count)
        {
            guards.Add("suite " + suite + " has " + vs.Count + " vectors; the manifest says " + count);
        }
    }

    Console.WriteLine();
    foreach (var (suite, counts) in suites)
    {
        Console.WriteLine(suite.PadRight(12) + " pass " + counts!["pass"] + " fail " + counts["fail"]);
    }

    Console.WriteLine("total " + total + " vectors, " + failures + " failed (corpus " + c.CorpusVersion + ")");
    var manifestTotal = c.Manifest["total"]!.GetValue<int>();
    if (total < manifestTotal)
    {
        guards.Add("ran " + total + " vectors; the manifest's total is " + manifestTotal);
    }

    if (report is not null)
    {
        var doc = new JsonObject
        {
            ["corpus_version"] = c.CorpusVersion,
            ["port"] = new JsonObject { ["name"] = PortName, ["version"] = portVersion },
            ["results"] = results,
            ["suites"] = suites,
        };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(report))!);
        await File.WriteAllTextAsync(report, doc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n").ConfigureAwait(false);
    }

    foreach (var g in guards)
    {
        Console.WriteLine("GUARD " + g);
    }

    return failures > 0 || guards.Count > 0 ? 1 : 0;
}

#if SCOPED_CREDENTIALS_MUTANTS
async Task<int> RunMutantsAsync(CorpusAdapter c, string tablePath)
{
    // The release check: every coverage and narrowing vector is mapped to the
    // mutation of its recorded mutation, the recorded text matches, and
    // switching the mutation on turns the vector red.
    var table = JsonNode.Parse(await File.ReadAllTextAsync(tablePath).ConfigureAwait(false))!.AsObject();
    var problems = new List<string>();
    int red = 0, applied = 0;
    foreach (var suite in new[] { "coverage", "narrowing" })
    {
        foreach (var v in c.SuiteVectors(suite))
        {
            var id = v["id"]!.GetValue<string>();
            if (table[id] is not JsonObject row)
            {
                problems.Add(id + ": no mutant is mapped to its recorded mutation");
                continue;
            }

            if (row["mutation"]!.GetValue<string>() != v["mutation"]!.GetValue<string>())
            {
                problems.Add(id + ": the table's mutation text differs from the vector's");
                continue;
            }

            var mutant = row["mutant"]!.GetValue<string>();
            Metacraft.ScopedCredentials.MutantSwitch.Set(mutant);
            string? diff;
            try
            {
                diff = await c.RunVectorAsync(suite, v).ConfigureAwait(false);
            }
            finally
            {
                Metacraft.ScopedCredentials.MutantSwitch.Set(null);
            }

            applied++;
            if (diff is null)
            {
                problems.Add(id + ": mutant " + mutant + " leaves the vector green");
                Console.WriteLine("GREEN " + id + " under " + mutant);
            }
            else
            {
                red++;
                Console.WriteLine("RED   " + id + " under " + mutant + ": " + diff);
            }
        }
    }

    foreach (var (id, _) in table)
    {
        if (!id.StartsWith("coverage-", StringComparison.Ordinal) && !id.StartsWith("narrowing-", StringComparison.Ordinal))
        {
            problems.Add(id + ": the table maps a vector outside coverage and narrowing");
        }
    }

    Console.WriteLine();
    Console.WriteLine("mutants: " + applied + " applied, " + red + " turned their vector red");

    // The vacuity guard of the release check: it covers both suites whole.
    var expected = c.Manifest["suites"]!["coverage"]!["count"]!.GetValue<int>() + c.Manifest["suites"]!["narrowing"]!["count"]!.GetValue<int>();
    if (applied != expected)
    {
        problems.Add("applied " + applied + " mutants; the two suites have " + expected + " vectors");
    }

    foreach (var p in problems)
    {
        Console.WriteLine("PROBLEM " + p);
    }

    return problems.Count > 0 ? 1 : 0;
}
#endif
