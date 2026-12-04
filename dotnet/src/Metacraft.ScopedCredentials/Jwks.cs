// The issuer's key set and its cache (docs/semantics.md §5 step 2).
//
// Keys come from the issuer's JSON Web Key Set (RFC 7517,
// https://www.rfc-editor.org/rfc/rfc7517) and are cached. The bounds are
// those of §5 step 2:
//
// - a key is trusted for the cache period after the last successful fetch of
//   the key set;
// - a token whose `kid` is not in a fresh cache triggers one refetch, at most
//   one per minimum interval;
// - after the cache period the key set is refreshed before use, and when it
//   cannot be fetched the token is refused as unverifiable (`key_set_stale`),
//   never accepted;
// - a verifier that holds no key set fetches one before its first
//   validation, and while it cannot, refuses every token
//   (`key_set_never_fetched`).
//
// What happens when the key set cannot be refreshed after the cache period is
// a trade between availability and revocation that belongs to whoever runs
// the service. StaleKeySetPolicy makes it a configuration value: Refuse is the
// behaviour above and the default; KeepLastGood keeps verifying with the last
// key set fetched until a refresh succeeds, so an issuer outage longer than
// the cache period does not stop the service, and a key the issuer removed
// during that outage stays trusted until it returns.
//
// A cold or stale cache whose last fetch failed retries no sooner than the
// minimum interval after it, so an unreachable issuer is not called, and
// waited for, once per request.
//
// A production configuration refuses a key set that holds any of the
// corpus's test keys, recognised by their RFC 7638 thumbprints
// (https://www.rfc-editor.org/rfc/rfc7638).
//
// All time arithmetic is done in 128 bits, so no clock or configuration
// value, however large, overflows it.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Metacraft.ScopedCredentials;

/// <summary>One usable verification key of a key set.</summary>
/// <param name="Kid">The key's <c>kid</c>, empty when absent.</param>
/// <param name="Alg">The key's <c>alg</c>, empty when absent.</param>
/// <param name="Key">The public key.</param>
/// <param name="Thumbprint">The RFC 7638 SHA-256 thumbprint, base64url.</param>
public sealed record Jwk(string Kid, string Alg, PublicKeyMaterial Key, string Thumbprint);

/// <summary>A parsed key set: the keys this library can use.</summary>
/// <param name="Keys">The keys.</param>
public sealed record KeySet(IReadOnlyList<Jwk> Keys);

/// <summary>A key set document that is refused.</summary>
public sealed class KeySetException : Exception
{
    /// <summary>Creates the exception.</summary>
    public KeySetException(string message)
        : base(message)
    {
    }
}

/// <summary>The outcome of one key set fetch.</summary>
/// <param name="Ok">Whether the fetch succeeded.</param>
/// <param name="Body">The key set document, when <paramref name="Ok"/>.</param>
/// <param name="Error">Why the fetch failed, when not <paramref name="Ok"/>.</param>
public sealed record FetchResult(bool Ok, string Body, string Error)
{
    /// <summary>A successful fetch.</summary>
    public static FetchResult Success(string body) => new(true, body, string.Empty);

    /// <summary>A failed fetch.</summary>
    public static FetchResult Failure(string error) => new(false, string.Empty, error);
}

/// <summary>Fetches a key set document. An implementation never throws for a
/// failed fetch; it answers <see cref="FetchResult.Failure"/> (an exception is
/// read as one).</summary>
public interface IKeySetFetcher
{
    /// <summary>Fetches the key set document at <paramref name="uri"/>.</summary>
    Task<FetchResult> FetchAsync(string uri, CancellationToken cancellationToken);
}

/// <summary>Fetches key sets over HTTPS with bounds on the whole fetch: the
/// time it may take, the size of the document, and no redirects.</summary>
public sealed class HttpKeySetFetcher : IKeySetFetcher, IDisposable
{
    /// <summary>A key set larger than this is refused: a key set holds a few
    /// keys.</summary>
    public const int MaxKeySetBytes = 1 << 20;

    private readonly HttpClient client;
    private readonly bool allowPlainHttp;
    private readonly TimeSpan timeout;

    /// <summary>Creates a fetcher with its own <see cref="HttpClient"/>.
    /// Plain <c>http</c> is refused unless <paramref name="allowPlainHttp"/>,
    /// which a test against a loopback publisher sets: a key set fetched over
    /// plain HTTP can be replaced by anyone on the path.</summary>
    public HttpKeySetFetcher(TimeSpan timeout, bool allowPlainHttp = false)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        client = new HttpClient(handler, disposeHandler: true)
        {
            // The buffer bound is enforced while the body is read, so a
            // misbehaving endpoint cannot make the fetch hold more than this.
            MaxResponseContentBufferSize = MaxKeySetBytes,
            Timeout = System.Threading.Timeout.InfiniteTimeSpan,
        };
        this.allowPlainHttp = allowPlainHttp;
        this.timeout = timeout;
    }

    /// <inheritdoc/>
    public async Task<FetchResult> FetchAsync(string uri, CancellationToken cancellationToken)
    {
        if (!allowPlainHttp && !uri.StartsWith("https://", StringComparison.Ordinal))
        {
            return FetchResult.Failure("the key set URI is not https");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        // The timeout bounds the whole fetch, connection and body included.
        cts.CancelAfter(timeout);
        try
        {
            using var resp = await client.GetAsync(new Uri(uri), HttpCompletionOption.ResponseContentRead, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return FetchResult.Failure("the key set answered " + ((int)resp.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            return FetchResult.Success(body);
        }
#pragma warning disable CA1031 // Every failure of the fetch is a failed fetch, never an exception on the request path.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return FetchResult.Failure(e.Message);
        }
    }

    /// <inheritdoc/>
    public void Dispose() => client.Dispose();
}

/// <summary>What to do when the key set cannot be refreshed after the cache
/// period.</summary>
public enum StaleKeySetPolicy
{
    /// <summary>Refuse every token once the cache period has passed
    /// unrefreshed (the default).</summary>
    Refuse,

    /// <summary>Keep using the last key set fetched until a refresh succeeds.</summary>
    KeepLastGood,
}

/// <summary>The configuration of a key cache.</summary>
public sealed record KeyCacheConfig
{
    /// <summary>The issuer's JWKS URI.</summary>
    public required string JwksUri { get; init; }

    /// <summary>Seconds a fetched key set is trusted; positive.</summary>
    public long CachePeriod { get; init; } = 3600;

    /// <summary>Seconds between two fetches; not negative.</summary>
    public long RefetchMinInterval { get; init; } = 60;

    /// <summary>What to do when the cache period has passed unrefreshed.</summary>
    public StaleKeySetPolicy StaleKeySetPolicy { get; init; } = StaleKeySetPolicy.Refuse;

    /// <summary>Keys whose presence refuses the key set
    /// (<c>test_key_in_production</c>).</summary>
    public IReadOnlyList<string> RefusedThumbprints { get; init; } = Array.Empty<string>();

    /// <summary>The fetcher.</summary>
    public required IKeySetFetcher Fetcher { get; init; }
}

/// <summary>The outcome of finding the key for one token.</summary>
/// <param name="Key">The key, or null when refused.</param>
/// <param name="Refusal">Why no key, when <paramref name="Key"/> is null.</param>
/// <param name="Fetches">Key set fetches this lookup made.</param>
public sealed record KeyLookup(Jwk? Key, Refusal? Refusal, int Fetches);

/// <summary>Key set parsing and the corpus's test key thumbprints.</summary>
public static class Jwks
{
    /// <summary>The RFC 7638 SHA-256 thumbprints of the conformance corpus's
    /// test keys (<c>keys/thumbprints.json</c>). Every key in that directory
    /// is published with its private half, so a key set holding one of them
    /// proves nothing.</summary>
    public static readonly IReadOnlyList<string> CorpusTestKeyThumbprints =
    [
        "2gzeUzoT2yl5JJFW3H5JKqJw3wOQGbDkcGymTuZc4_4",
        "lz1UlIPzAds9M5XcaikF-Uz7lUK1xW_asRJKpeP0XDI",
        "wnmEUzJSF80TxTLvXV1zdC9K1x-hqqRL0aYzmUSqeRA",
    ];

    private static string Member(JValue n, string name) =>
        n.Get(name) is { } v && v.TryString(out var s) ? s : string.Empty;

    private static byte[] B64Member(JValue n, string name)
    {
        var v = Member(n, name);
        if (v.Length == 0)
        {
            throw new KeySetException("a key lacks " + name);
        }

        try
        {
            return Crypto.DecodeBase64Url(v);
        }
        catch (Base64UrlException e)
        {
            throw new KeySetException("a key's " + name + " is not base64url: " + e.Message);
        }
    }

    /// <summary>RFC 7638 §3: the required members, sorted, with no
    /// whitespace, hashed with SHA-256. RFC 8785 serializes these
    /// string-valued members exactly so.</summary>
    private static string ThumbprintOf(params (string Name, string Value)[] members) =>
        Crypto.EncodeBase64Url(Crypto.Sha256(Encoding.UTF8.GetBytes(
            Jcs.Canonicalize(JValue.FromMembers(members.Select(m => new KeyValuePair<string, JValue>(m.Name, JValue.FromString(m.Value))))))));

    private static Jwk? ParseJwk(JValue n)
    {
        // One key, or null when it is not a verification key this library
        // can use (another `use`, no `verify` operation, an unsupported type
        // or curve). A key that claims to be usable and is malformed throws.
        if (n.Kind != JKind.Object)
        {
            throw new KeySetException("a key is not an object");
        }

        var kty = Member(n, "kty");
        if (n.Has("use") && Member(n, "use") != "sig")
        {
            return null;
        }

        if (n.Get("key_ops") is { } ops)
        {
            var verify = ops.Kind == JKind.Array && ops.Items.Any(o => o.TryString(out var s) && s == "verify");
            if (!verify)
            {
                return null;
            }
        }

        var kid = Member(n, "kid");
        var alg = Member(n, "alg");
        switch (kty)
        {
            case "RSA":
                {
                    var modulus = B64Member(n, "n");
                    var exponent = B64Member(n, "e");
                    var i = 0;
                    while (i < modulus.Length && modulus[i] == 0)
                    {
                        i++;
                    }

                    var bits = (modulus.Length - i) * 8;
                    if (bits < 2048)
                    {
                        // RFC 7518 §3.3: a key of 2048 bits or larger MUST be used.
                        throw new KeySetException("an RSA key is shorter than 2048 bits");
                    }

                    return new Jwk(kid, alg, PublicKeyMaterial.Rsa(modulus, exponent), ThumbprintOf(("e", Member(n, "e")), ("kty", "RSA"), ("n", Member(n, "n"))));
                }

            case "EC":
                {
                    var crv = Member(n, "crv");
                    var size = Crypto.CoordinateSize(crv);
                    if (size == 0)
                    {
                        return null;
                    }

                    var x = B64Member(n, "x");
                    var y = B64Member(n, "y");
                    if (x.Length != size || y.Length != size)
                    {
                        throw new KeySetException("an EC key's coordinates are not " + size.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes");
                    }

                    return new Jwk(kid, alg, PublicKeyMaterial.Ec(crv, x, y), ThumbprintOf(("crv", crv), ("kty", "EC"), ("x", Member(n, "x")), ("y", Member(n, "y"))));
                }

            case "OKP":
                {
                    if (Member(n, "crv") != "Ed25519")
                    {
                        return null;
                    }

                    var x = B64Member(n, "x");
                    if (x.Length != 32)
                    {
                        throw new KeySetException("an Ed25519 key is not 32 bytes");
                    }

                    return new Jwk(kid, alg, PublicKeyMaterial.Ed25519(x), ThumbprintOf(("crv", "Ed25519"), ("kty", "OKP"), ("x", Member(n, "x"))));
                }

            default:
                return null;
        }
    }

    /// <summary>Parses a JWKS document (RFC 7517 §5). Keys this library
    /// cannot use are left out; a malformed key refuses the document, so that
    /// a key set a publisher broke is not half-read.</summary>
    /// <exception cref="KeySetException">The document is refused.</exception>
    public static KeySet ParseKeySet(string document)
    {
        JValue n;
        try
        {
            n = JValue.Parse(document);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new KeySetException("not a JWKS: " + e.Message);
        }

        if (n.Kind != JKind.Object || n.Get("keys") is not { Kind: JKind.Array } keys)
        {
            throw new KeySetException("not a JWKS: no keys array");
        }

        var result = new List<Jwk>();
        var kids = new List<string>();
        foreach (var k in keys.Items)
        {
            JValue key = k;
            Jwk? jwk;
            try
            {
                jwk = ParseJwk(key);
            }
            catch (JcsException e)
            {
                throw new KeySetException("not a JWKS: " + e.Message);
            }

            if (jwk is null)
            {
                continue;
            }

            if (jwk.Kid.Length > 0 && kids.Contains(jwk.Kid, StringComparer.Ordinal))
            {
                throw new KeySetException("two keys share kid " + jwk.Kid);
            }

            kids.Add(jwk.Kid);
            result.Add(jwk);
        }

        return new KeySet(result);
    }
}

/// <summary>The cached key set of one issuer. Validations on several threads
/// share one cache and one fetch budget; a fetch runs while the cache is
/// held, so concurrent validations wait for it rather than each calling the
/// issuer.</summary>
public sealed class KeyCache : IDisposable
{
    private readonly KeyCacheConfig config;
    private readonly SemaphoreSlim gate = new(1, 1);
    private KeySet? keys;
    private long fetchedAt;
    private long? lastRefetchAt;
    private long? lastFailureAt;
    private int fetches;

    /// <summary>Creates a cache.</summary>
    /// <exception cref="KeySetException">The configuration cannot be enforced.</exception>
    public KeyCache(KeyCacheConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (string.IsNullOrEmpty(config.JwksUri))
        {
            throw new KeySetException("no key set URI");
        }

        if (config.CachePeriod <= 0 || config.RefetchMinInterval < 0)
        {
            throw new KeySetException("the cache period must be positive and the refetch interval not negative");
        }

        if (config.Fetcher is null)
        {
            throw new KeySetException("no key set fetcher");
        }

        this.config = config;
    }

    /// <summary>Fetches made by this cache since it was created.</summary>
    public int TotalFetches => Volatile.Read(ref fetches);

    /// <summary>Installs a key set as if it had been fetched at
    /// <paramref name="fetchedAtSeconds"/>, with the last refetch for an
    /// unknown <c>kid</c> at <paramref name="lastRefetchAtSeconds"/>: for a
    /// service restoring a cache it persisted, and for tests that start from
    /// a given cache state.</summary>
    public void Seed(KeySet keySet, long fetchedAtSeconds, long? lastRefetchAtSeconds = null)
    {
        gate.Wait();
        try
        {
            keys = keySet;
            fetchedAt = fetchedAtSeconds;
            lastRefetchAt = lastRefetchAtSeconds;
        }
        finally
        {
            gate.Release();
        }
    }

    private static bool Elapsed(long? since, long now, long interval) =>
        since is not { } s || (Int128)now - s >= interval;

    private async Task<bool> FetchAsync(long now, CancellationToken cancellationToken)
    {
        // One fetch; installs the key set on success. A document that does
        // not parse is a failed fetch, and the cached key set stays as it was.
        Interlocked.Increment(ref fetches);
        KeySet? parsed = null;
        try
        {
            var r = await config.Fetcher.FetchAsync(config.JwksUri, cancellationToken).ConfigureAwait(false);
            if (r.Ok)
            {
                parsed = Jwks.ParseKeySet(r.Body);
            }
        }
#pragma warning disable CA1031 // A fetcher that throws, or a document that does not parse, is a failed fetch.
        catch (Exception)
#pragma warning restore CA1031
        {
            parsed = null;
        }

        if (parsed is null)
        {
            lastFailureAt = now;
            return false;
        }

        keys = parsed;
        fetchedAt = now;
        return true;
    }

    private static Jwk? FindKey(KeySet ks, string kid) =>
        ks.Keys.FirstOrDefault(k => string.Equals(k.Kid, kid, StringComparison.Ordinal));

    private Refusal? RefusedKey(KeySet ks)
    {
        foreach (var k in ks.Keys)
        {
            if (config.RefusedThumbprints.Contains(k.Thumbprint, StringComparer.Ordinal))
            {
                return new Refusal(RefusalReason.TestKeyInProduction, "the key set holds a corpus test key (kid " + k.Kid + ")");
            }
        }

        return null;
    }

    /// <summary>Finds the key for a token's <c>kid</c> under the bounds of §5
    /// step 2, at <paramref name="now"/> (seconds since the epoch). Never
    /// throws for a refusal.</summary>
    public async Task<KeyLookup> LookupAsync(string kid, long now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(kid);
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        var before = Volatile.Read(ref fetches);
        try
        {
            KeyLookup Refused(RefusalReason reason, string detail) =>
                new(null, new Refusal(reason, detail), Volatile.Read(ref fetches) - before);

            var retry = Elapsed(lastFailureAt, now, config.RefetchMinInterval);
            if (keys is null)
            {
                if (!retry || !await FetchAsync(now, cancellationToken).ConfigureAwait(false))
                {
                    return Refused(RefusalReason.KeySetNeverFetched, "no key set has ever been fetched and the issuer cannot be reached");
                }
            }
            else if ((Int128)now - fetchedAt >= config.CachePeriod)
            {
                var refreshed = retry && await FetchAsync(now, cancellationToken).ConfigureAwait(false);
                if (!refreshed && config.StaleKeySetPolicy == StaleKeySetPolicy.Refuse)
                {
                    return Refused(RefusalReason.KeySetStale, "the key set is older than the cache period and cannot be refreshed");
                }
            }

            var ks = keys!;
            if (RefusedKey(ks) is { } testKey)
            {
                return new KeyLookup(null, testKey, Volatile.Read(ref fetches) - before);
            }

            var key = FindKey(ks, kid);
            if (key is null && kid.Length > 0 && Elapsed(lastRefetchAt, now, config.RefetchMinInterval))
            {
                lastRefetchAt = now;
                if (await FetchAsync(now, cancellationToken).ConfigureAwait(false))
                {
                    var fresh = keys!;
                    if (RefusedKey(fresh) is { } freshTestKey)
                    {
                        return new KeyLookup(null, freshTestKey, Volatile.Read(ref fetches) - before);
                    }

                    key = FindKey(fresh, kid);
                }
            }

            if (key is null)
            {
                return Refused(RefusalReason.UnknownKey, "no key with kid '" + kid + "' in the key set");
            }

            return new KeyLookup(key, null, Volatile.Read(ref fetches) - before);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <inheritdoc/>
    public void Dispose() => gate.Dispose();
}
