// Shared by the tests: the corpus fixtures, an independent token signer, an
// injectable clock and a real HTTP key publisher.
//
// Tokens are signed by the `openssl` command-line tool, not by this library
// or by the platform API it verifies with: the library only verifies, and a
// test that signed with the code under test could not tell a verifier that
// accepts anything from one that works. The keys are the corpus's published
// test keys (keys/), and EC and Ed25519 keys `openssl genpkey` generates into
// a temporary directory. The Nim port's tests sign the same way.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Metacraft.ScopedCredentials.CorpusRunner;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Metacraft.ScopedCredentials.Tests;

/// <summary>An injectable clock in whole seconds, so a cache period can
/// elapse without the test sleeping.</summary>
internal sealed class TestClock(long now) : TimeProvider
{
    private long seconds = now;

    public long Now
    {
        get => Interlocked.Read(ref seconds);
        set => Interlocked.Exchange(ref seconds, value);
    }

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(Now);
}

/// <summary>A fetcher for tests that install the key set with
/// <see cref="KeyCache.Seed"/>: fetching is the key cache tests' subject.</summary>
internal sealed class NoFetcher : IKeySetFetcher
{
    public Task<FetchResult> FetchAsync(string uri, CancellationToken cancellationToken) =>
        Task.FromResult(FetchResult.Failure("not fetched in this test"));
}

internal static class TestSupport
{
    public const long T0 = 1_900_000_000;

    /// <summary>The identity provider project whose organisation/role claim
    /// the tests' tokens carry and their verifiers require.</summary>
    public const string TestProject = "p1";

    public const string Issuer = "https://issuer.corpus.invalid";

    public const string GitAudience = "https://api.example.test/git";

    public static readonly string RepoRoot = CorpusAdapter.FindRepositoryRoot();

    public static Registry FixtureRegistry(params string[] names)
    {
        var all = JsonNode.Parse(File.ReadAllText(Path.Combine(RepoRoot, "vectors", "fixtures", "registries.json")))!;
        return new Registry(names.Select(n => RegistryEntry.Parse(all[n])));
    }

    public static string CorpusKeySet(string name) => File.ReadAllText(Path.Combine(RepoRoot, "keys", name + ".jwks.json"));

    public static string CorpusKey(int n) => Path.Combine(RepoRoot, "keys", "TEST-ONLY-corpus-key-" + n + ".pem");

    public static string Run(string file, params string[] args)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("cannot start " + file);
        var output = p.StandardOutput.ReadToEnd();
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException("`" + file + " " + string.Join(' ', args) + "` failed: " + error);
        }

        return output;
    }

    public static string B64(string s) => Crypto.EncodeBase64Url(Encoding.UTF8.GetBytes(s));

    private static byte[] DerToRawEcdsa(byte[] der, int size)
    {
        // The JWS `r || s` of an OpenSSL DER ECDSA signature (RFC 7518 §3.4),
        // read with the few DER rules a signature uses.
        var i = 0;
        int ReadLen()
        {
            int n = der[i++];
            if ((n & 0x80) != 0)
            {
                var count = n & 0x7f;
                n = 0;
                for (var k = 0; k < count; k++)
                {
                    n = (n << 8) | der[i++];
                }
            }

            return n;
        }

        if (der[i++] != 0x30)
        {
            throw new InvalidDataException("not a DER sequence");
        }

        ReadLen();
        var result = new List<byte>();
        for (var part = 0; part < 2; part++)
        {
            if (der[i++] != 0x02)
            {
                throw new InvalidDataException("not a DER integer");
            }

            var n = ReadLen();
            var v = der[i..(i + n)];
            i += n;
            while (v.Length > size && v[0] == 0)
            {
                v = v[1..];
            }

            result.AddRange(new byte[size - v.Length]);
            result.AddRange(v);
        }

        return [.. result];
    }

    /// <summary>A compact JWS of <paramref name="claims"/> signed by
    /// <c>openssl</c> with <paramref name="keyPem"/> under
    /// <paramref name="alg"/>.</summary>
    public static string SignWith(string keyPem, string alg, JsonObject header, JsonObject claims)
    {
        var input = B64(header.ToJsonString()) + "." + B64(claims.ToJsonString());
        var dir = Directory.CreateTempSubdirectory("sc-sign");
        try
        {
            var inFile = Path.Combine(dir.FullName, "input");
            var sigFile = Path.Combine(dir.FullName, "sig");
            File.WriteAllText(inFile, input);
            switch (alg)
            {
                case "RS256":
                case "ES256":
                    Run("openssl", "dgst", "-sha256", "-sign", keyPem, "-out", sigFile, inFile);
                    break;
                case "EdDSA":
                    Run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", keyPem, "-in", inFile, "-out", sigFile);
                    break;
                default:
                    throw new ArgumentException("the test signer does not do " + alg, nameof(alg));
            }

            var sig = File.ReadAllBytes(sigFile);
            if (alg == "ES256")
            {
                sig = DerToRawEcdsa(sig, 32);
            }

            return input + "." + Crypto.EncodeBase64Url(sig);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    /// <summary>An RS256 token signed with corpus test key
    /// <paramref name="key"/> under <paramref name="kid"/>.</summary>
    public static string CorpusToken(JsonObject claims, int key = 1, string kid = "scoped-credentials-corpus-test-1") =>
        SignWith(CorpusKey(key), "RS256", new JsonObject { ["alg"] = "RS256", ["typ"] = "at+jwt", ["kid"] = kid }, claims);

    /// <summary>Claims valid at <paramref name="now"/> for the corpus issuer
    /// and the git audience, with the organisation/role claim of
    /// <see cref="TestProject"/> naming org_8f3 and that organisation as the
    /// default.</summary>
    public static JsonObject BaseClaims(long now, JsonNode entries, string audience = GitAudience)
    {
        var result = new JsonObject
        {
            ["iss"] = Issuer,
            ["sub"] = "user-1",
            ["aud"] = new JsonArray(audience),
            ["iat"] = now,
            ["nbf"] = now,
            ["exp"] = now + 900,
            ["jti"] = "jti-test-1",
            [TokenValidator.OrgRoleClaimName(TestProject)] = new JsonObject { ["reader"] = new JsonObject { ["org_8f3"] = "org-8f3.test" } },
            [TokenValidator.ResourceOwnerClaim] = "org_8f3",
        };
        if (entries is JsonValue)
        {
            result["scope"] = entries.DeepClone();
        }
        else
        {
            result["authorization_details"] = entries.DeepClone();
        }

        return result;
    }

    /// <summary>A fresh private key of <paramref name="kind"/> ("P-256" or
    /// "Ed25519") in <paramref name="dir"/>, and the raw public key bytes:
    /// <c>x || y</c> for P-256, <c>x</c> for Ed25519.</summary>
    public static (string Pem, byte[] Raw) GenerateKey(string dir, string kind)
    {
        var pem = Path.Combine(dir, kind + ".pem");
        if (kind == "P-256")
        {
            Run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", pem);
        }
        else
        {
            Run("openssl", "genpkey", "-algorithm", "ed25519", "-out", pem);
        }

        var der = Path.Combine(dir, kind + ".pub.der");
        Run("openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER", "-out", der);
        var spki = File.ReadAllBytes(der);

        // The public key is the tail of the SubjectPublicKeyInfo's BIT STRING.
        return (pem, kind == "P-256" ? spki[^64..] : spki[^32..]);
    }

    public static VerifierConfig GitConfig(
        IKeySetFetcher fetcher, string jwksUri = "https://issuer.corpus.invalid/jwks", VerifierProfile profile = VerifierProfile.Test,
        StaleKeySetPolicy policy = StaleKeySetPolicy.Refuse, long cachePeriod = 3600, int maxActDepth = 2) =>
        new()
        {
            Token = new TokenConfig
            {
                Issuer = Issuer,
                Audience = GitAudience,
                Skew = 60,
                MaxActDepth = maxActDepth,
                Algorithms = [JwsAlgorithm.RS256],
                OrgRoleProjectId = TestProject,
            },
            Profile = profile,
            Keys = new KeyCacheConfig
            {
                JwksUri = jwksUri,
                CachePeriod = cachePeriod,
                RefetchMinInterval = 60,
                StaleKeySetPolicy = policy,
                Fetcher = fetcher,
            },
        };

    /// <summary>A verifier over the git and codetracer fixtures with the
    /// corpus's first key set installed at <see cref="T0"/>.</summary>
    public static Verifier SeededVerifier(TestClock clock, Registry? registry = null, IConsumptionStore? store = null, long cachePeriod = 3600)
    {
        var v = new Verifier(GitConfig(new NoFetcher(), cachePeriod: cachePeriod), registry ?? FixtureRegistry("git", "codetracer"), clock, store);
        v.KeyCache.Seed(Jwks.ParseKeySet(CorpusKeySet("corpus-set-1")), T0);
        return v;
    }

    public static string Reason(TokenResult r) => r.Ok ? "valid" : r.Refusal!.Code;
}

/// <summary>A real HTTP key publisher: Kestrel on 127.0.0.1, answering every
/// request for <c>/jwks</c> with one JSON Web Key Set and counting the
/// requests it answered. Stopping it closes the listening socket, so the port
/// refuses connections exactly as an unreachable issuer's would; starting it
/// again on the same port brings the issuer back, possibly with another key
/// set (a rotation).</summary>
internal sealed class KeyPublisher : IAsyncDisposable
{
    private WebApplication? app;
    private int requests;

    public int Port { get; private set; }

    public string Uri => "http://127.0.0.1:" + Port + "/jwks";

    public int Requests => Volatile.Read(ref requests);

    public static async Task<KeyPublisher> StartAsync(string keySet, int port = 0)
    {
        var p = new KeyPublisher();
        await p.RestartAsync(keySet, port).ConfigureAwait(false);
        return p;
    }

    public async Task RestartAsync(string keySet, int port)
    {
        if (app is not null)
        {
            throw new InvalidOperationException("the publisher is running");
        }

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, port));
        var a = builder.Build();
        a.MapGet("/jwks", (HttpContext ctx) =>
        {
            Interlocked.Increment(ref requests);
            return Results.Text(keySet, "application/jwk-set+json");
        });
        await a.StartAsync().ConfigureAwait(false);
        var address = a.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        Port = new System.Uri(address).Port;
        app = a;
    }

    public async Task StopAsync()
    {
        if (app is { } a)
        {
            app = null;
            await a.StopAsync().ConfigureAwait(false);
            await a.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
