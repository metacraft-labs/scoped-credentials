// Validating a narrowed JWT (docs/semantics.md §4.1 and §5).
//
// The order is §5's, and each failure is a distinct reason:
//
// 1. Parse the JWS compact serialization (RFC 7515 §7.1,
//    https://www.rfc-editor.org/rfc/rfc7515#section-7.1): three strict
//    base64url segments, a JSON object header and payload. The algorithm must
//    be one the verifier is configured for; `none` and every symmetric (HS*)
//    algorithm are refused. A header with `crit` is refused, since this
//    library understands no critical extension (RFC 7515 §4.1.11). Nothing
//    else is taken from the header: no `jku`, `x5u` or embedded `jwk` ever
//    chooses the key.
// 2. Find the key and check the signature (Jwks.cs).
// 3. Check the registered claims (RFC 7519 §4.1,
//    https://www.rfc-editor.org/rfc/rfc7519#section-4.1): `iss` equals the
//    configured issuer; `aud` includes the verifier's audience; with skew s,
//    refused when now >= exp + s, when now < nbf - s, or when iat > now + s;
//    `jti` is present. `exp` and `iat` are required, as RFC 9068 §2.2
//    (https://www.rfc-editor.org/rfc/rfc9068#section-2.2) requires of every
//    JWT access token; `nbf` is optional. Exactly one of
//    `authorization_details` and `scope` carries the entries (§4.1). When the
//    identity profile is configured, the organisation/role claim must name at
//    least one organisation: a token without one has no tenant context.
// 4. Parse `act` (RFC 8693 §4.1,
//    https://www.rfc-editor.org/rfc/rfc8693#section-4.1): each level an
//    object with a string `sub`, nested no deeper than the configured bound;
//    the actor chain is each level's `sub`, outermost first.
// 5. Canonicalize the entries against the registry (Canonical.cs).
//
// Every comparison of a time is done in 128 bits, so no claim value, however
// large, overflows it.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Metacraft.ScopedCredentials;

/// <summary>How tokens are validated.</summary>
public sealed record TokenConfig
{
    /// <summary>Tokens longer than this many bytes are refused before any
    /// parsing, unless <see cref="MaxTokenBytes"/> says otherwise.</summary>
    public const int DefaultMaxTokenBytes = 64 * 1024;

    /// <summary>The issuer (<c>iss</c>).</summary>
    public required string Issuer { get; init; }

    /// <summary>This verifier's own audience.</summary>
    public required string Audience { get; init; }

    /// <summary>Seconds of clock skew tolerated (§5 step 3).</summary>
    public long Skew { get; init; }

    /// <summary>The deepest <c>act</c> nesting accepted (§5 step 4).</summary>
    public int MaxActDepth { get; init; }

    /// <summary>The algorithms this verifier accepts.</summary>
    public IReadOnlyList<JwsAlgorithm> Algorithms { get; init; } = Array.Empty<JwsAlgorithm>();

    /// <summary>When set, the token must carry the identity provider's
    /// organisation/role claim <c>urn:zitadel:iam:org:project:&lt;id&gt;:roles</c>
    /// for this project, naming at least one organisation.
    /// <see cref="Verifier"/> requires it, because the organisation a request
    /// acts for is chosen among those memberships; only a bare
    /// <see cref="TokenValidator.ValidateAsync"/> (the corpus's jwt suite) may
    /// leave it empty.</summary>
    public string OrgRoleProjectId { get; init; } = string.Empty;

    /// <summary>Longer tokens are refused before any parsing; 0 means
    /// <see cref="DefaultMaxTokenBytes"/>.</summary>
    public int MaxTokenBytes { get; init; }
}

/// <summary>A token that passed validation.</summary>
public sealed record ValidatedToken
{
    /// <summary>The JOSE header.</summary>
    public required JsonObject Header { get; init; }

    /// <summary>The whole payload, for claims this object does not name.</summary>
    public required JsonObject Claims { get; init; }

    /// <summary><c>sub</c>, empty when absent.</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary><c>jti</c>.</summary>
    public required string Jti { get; init; }

    /// <summary><c>parent_jti</c>, or null.</summary>
    public string? ParentJti { get; init; }

    /// <summary>Each <c>act</c> level's <c>sub</c>, outermost first.</summary>
    public IReadOnlyList<string> ActorChain { get; init; } = Array.Empty<string>();

    /// <summary>The audiences.</summary>
    public IReadOnlyList<string> Audiences { get; init; } = Array.Empty<string>();

    /// <summary><c>iat</c>, rounded down to whole seconds.</summary>
    public long IssuedAt { get; init; }

    /// <summary><c>exp</c>, rounded down to whole seconds.</summary>
    public long ExpiresAt { get; init; }

    /// <summary><c>client_id</c>, else <c>azp</c>, else empty.</summary>
    public string ClientId { get; init; } = string.Empty;

    /// <summary>Organisation id to the roles held there, from the
    /// organisation/role claim, in the claim's order; empty when the profile
    /// does not require it.</summary>
    public IReadOnlyList<KeyValuePair<string, IReadOnlyList<string>>> Memberships { get; init; } =
        Array.Empty<KeyValuePair<string, IReadOnlyList<string>>>();

    /// <summary><c>urn:zitadel:iam:user:resourceowner:id</c>, when present.</summary>
    public string? DefaultOrganization { get; init; }

    /// <summary>The entries: canonical, checked against the registry.</summary>
    public IReadOnlyList<Entry> Entries { get; init; } = Array.Empty<Entry>();

    /// <summary>Whether <paramref name="organization"/> is one of the memberships.</summary>
    public bool IsMemberOf(string organization) =>
        Memberships.Any(m => string.Equals(m.Key, organization, StringComparison.Ordinal));
}

/// <summary>The outcome of validating a token.</summary>
public sealed record TokenResult
{
    /// <summary>The token, when valid.</summary>
    public ValidatedToken? Token { get; init; }

    /// <summary>Why it is refused, when not.</summary>
    public Refusal? Refusal { get; init; }

    /// <summary>Key set fetches the validation made.</summary>
    public int KeyFetches { get; init; }

    /// <summary>Whether the token is valid.</summary>
    public bool Ok => Token is not null;
}

/// <summary>Token validation (§5 steps 1 to 5).</summary>
public static class TokenValidator
{
    /// <summary>The claim naming the principal's own organisation.</summary>
    public const string ResourceOwnerClaim = "urn:zitadel:iam:user:resourceowner:id";

    /// <summary>The organisation/role claim of a project.</summary>
    public static string OrgRoleClaimName(string projectId) => "urn:zitadel:iam:org:project:" + projectId + ":roles";

    private static RefusedException Refuse(RefusalReason reason, string detail) => new(reason, detail);

    private static JValue DecodeJsonSegment(string segment, string what)
    {
        byte[] raw;
        try
        {
            raw = Crypto.DecodeBase64Url(segment);
        }
        catch (Base64UrlException e)
        {
            throw Refuse(RefusalReason.MalformedToken, "the " + what + " is not base64url: " + e.Message);
        }

        JValue result;
        try
        {
            result = JValue.Parse(raw);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw Refuse(RefusalReason.MalformedToken, "the " + what + " is not JSON: " + e.Message);
        }

        if (result.Kind != JKind.Object)
        {
            throw Refuse(RefusalReason.MalformedToken, "the " + what + " is not a JSON object");
        }

        return result;
    }

    /// <summary>A NumericDate claim (RFC 7519 §2), rounded down to whole
    /// seconds, or null when absent.</summary>
    private static long? NumericDate(JValue claims, string name)
    {
        if (claims.Get(name) is not { } v)
        {
            return null;
        }

        switch (v.Kind)
        {
            case JKind.Int:
                return v.IntValue;
            case JKind.Float:
                var f = v.FloatValue;
                if (double.IsNaN(f) || double.IsInfinity(f))
                {
                    throw Refuse(RefusalReason.MalformedToken, name + " is not a number");
                }

                // A double outside the range of whole seconds this library
                // compares has no 64-bit value; no real date is anywhere near
                // it.
                if (f < -9.0e15 || f > 9.0e15)
                {
                    throw Refuse(RefusalReason.MalformedToken, name + " is out of range");
                }

                return (long)Math.Floor(f);
            default:
                throw Refuse(RefusalReason.MalformedToken, name + " is not a number");
        }
    }

    private static string? OptionalString(JValue claims, string name)
    {
        if (claims.Get(name) is not { } v)
        {
            return null;
        }

        if (!v.TryString(out var s))
        {
            throw Refuse(RefusalReason.MalformedToken, name + " is not a string");
        }

        return s;
    }

    /// <summary>The <c>sub</c> of each nested <c>act</c>, outermost first
    /// (§5 step 4).</summary>
    /// <exception cref="RefusedException">Malformed or too deep.</exception>
    public static IReadOnlyList<string> ParseActorChain(JsonObject claims, int maxDepth) =>
        ParseActorChain(JValue.FromNode(claims), maxDepth);

    internal static IReadOnlyList<string> ParseActorChain(JValue claims, int maxDepth)
    {
        var result = new List<string>();
        var level = claims.Get("act");
        while (level is not null)
        {
            if (level.Kind != JKind.Object)
            {
                throw Refuse(RefusalReason.MalformedAct, "an act level is not an object");
            }

            if (level.Get("sub") is not { } sub || !sub.TryString(out var s) || s.Length == 0)
            {
                throw Refuse(RefusalReason.MalformedAct, "an act level has no string sub");
            }

            result.Add(s);
            if (result.Count > maxDepth)
            {
                throw Refuse(RefusalReason.ActTooDeep, "act is nested deeper than " + maxDepth.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            level = level.Get("act");
        }

        return result;
    }

    private static List<KeyValuePair<string, IReadOnlyList<string>>> ParseMemberships(JValue claim)
    {
        // `{"<role>": {"<organisation id>": "<organisation domain>"}}`,
        // inverted to organisation id -> roles.
        if (claim.Kind != JKind.Object)
        {
            throw Refuse(RefusalReason.MalformedOrgRoleClaim, "the organisation/role claim is not an object");
        }

        var order = new List<string>();
        var roles = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (role, orgs) in claim.Members)
        {
            if (orgs.Kind != JKind.Object)
            {
                throw Refuse(RefusalReason.MalformedOrgRoleClaim, "role " + role + " does not map organisations");
            }

            foreach (var (org, domain) in orgs.Members)
            {
                if (org.Length == 0 || domain.Kind != JKind.String)
                {
                    throw Refuse(RefusalReason.MalformedOrgRoleClaim, "role " + role + " names a malformed organisation");
                }

                if (!roles.TryGetValue(org, out var list))
                {
                    list = [];
                    roles[org] = list;
                    order.Add(org);
                }

                list.Add(role);
            }
        }

        return order.Select(o => new KeyValuePair<string, IReadOnlyList<string>>(o, roles[o])).ToList();
    }

    private static ValidatedToken ValidateClaims(TokenConfig cfg, Registry registry, JValue header, JValue claims, long now)
    {
        // Step 3: the registered claims.
        if (OptionalString(claims, "iss") != cfg.Issuer)
        {
            throw Refuse(RefusalReason.WrongIssuer, "iss is not the configured issuer");
        }

        var audiences = new List<string>();
        if (claims.Get("aud") is { } aud)
        {
            switch (aud.Kind)
            {
                case JKind.String:
                    audiences.Add(aud.Str);
                    break;
                case JKind.Array:
                    foreach (var a in aud.Items)
                    {
                        if (!a.TryString(out var s))
                        {
                            throw Refuse(RefusalReason.MalformedToken, "aud holds a non-string");
                        }

                        audiences.Add(s);
                    }

                    break;
                default:
                    throw Refuse(RefusalReason.MalformedToken, "aud is neither a string nor an array");
            }
        }

        if (!audiences.Contains(cfg.Audience, StringComparer.Ordinal))
        {
            throw Refuse(RefusalReason.WrongAudience, "aud does not include this verifier's audience");
        }

        var exp = NumericDate(claims, "exp") ?? throw Refuse(RefusalReason.MalformedToken, "exp is required");
        if ((Int128)now - cfg.Skew >= exp)
        {
            throw Refuse(RefusalReason.Expired, "the token expired");
        }

        if (NumericDate(claims, "nbf") is { } nbf && (Int128)now + cfg.Skew < nbf)
        {
            throw Refuse(RefusalReason.NotYetValid, "the token is not yet valid");
        }

        var iat = NumericDate(claims, "iat") ?? throw Refuse(RefusalReason.MalformedToken, "iat is required");
        if (iat > (Int128)now + cfg.Skew)
        {
            throw Refuse(RefusalReason.IssuedInFuture, "the token was issued in the future");
        }

        if (!claims.Has("jti"))
        {
            throw Refuse(RefusalReason.MissingJti, "jti is required");
        }

        var jti = OptionalString(claims, "jti")!;
        if (jti.Length == 0)
        {
            throw Refuse(RefusalReason.MissingJti, "jti is empty");
        }

        var parentJti = OptionalString(claims, "parent_jti");
        var subject = OptionalString(claims, "sub") ?? string.Empty;
        var clientId = OptionalString(claims, "client_id");
        var azp = OptionalString(claims, "azp");
        var hasDetails = claims.Has("authorization_details");
        var hasScope = claims.Has("scope");
        if (hasDetails && hasScope)
        {
            throw Refuse(RefusalReason.EntriesInBothClaims, "both authorization_details and scope carry entries");
        }

        if (!hasDetails && !hasScope)
        {
            throw Refuse(RefusalReason.NoEntriesClaim, "neither authorization_details nor scope is present");
        }

        IReadOnlyList<KeyValuePair<string, IReadOnlyList<string>>> memberships = Array.Empty<KeyValuePair<string, IReadOnlyList<string>>>();
        string? defaultOrganization = null;
        if (cfg.OrgRoleProjectId.Length > 0)
        {
            var name = OrgRoleClaimName(cfg.OrgRoleProjectId);
            var claim = claims.Get(name) ?? throw Refuse(RefusalReason.MissingOrgRoleClaim, "no organisation/role claim for this project");
            var parsed = ParseMemberships(claim);
            if (parsed.Count == 0)
            {
                throw Refuse(RefusalReason.MissingOrgRoleClaim, "the organisation/role claim names no organisation");
            }

            memberships = parsed;
            defaultOrganization = OptionalString(claims, ResourceOwnerClaim);
        }

        // Step 4: the actor chain.
        var actorChain = ParseActorChain(claims, cfg.MaxActDepth);

        // Step 5: the entries, canonicalized against the registry.
        IReadOnlyList<Entry> raw;
        if (hasDetails)
        {
            raw = Canonical.ParseAuthorizationDetails(claims.Get("authorization_details")!);
        }
        else
        {
            if (!claims.Get("scope")!.TryString(out var scope))
            {
                throw Refuse(RefusalReason.MalformedEntry, "scope is not a string");
            }

            raw = Canonical.ParseScopeClaim(scope);
        }

        return new ValidatedToken
        {
            Header = (JsonObject)header.ToNode()!,
            Claims = (JsonObject)claims.ToNode()!,
            Subject = subject,
            Jti = jti,
            ParentJti = parentJti,
            ActorChain = actorChain,
            Audiences = audiences,
            IssuedAt = iat,
            ExpiresAt = exp,
            ClientId = clientId ?? azp ?? string.Empty,
            Memberships = memberships,
            DefaultOrganization = defaultOrganization,
            Entries = Canonical.CanonicalizeEntries(registry, raw),
        };
    }

    /// <summary>Validates <paramref name="token"/> at <paramref name="now"/>
    /// (seconds since the epoch), §5 steps 1 to 5. Never throws for a
    /// refusal.</summary>
    public static async Task<TokenResult> ValidateAsync(
        TokenConfig cfg, Registry registry, KeyCache keys, string token, long now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(token);
        var fetches = 0;
        try
        {
            // Step 1: parse.
            var limit = cfg.MaxTokenBytes > 0 ? cfg.MaxTokenBytes : TokenConfig.DefaultMaxTokenBytes;
            if (token.Length > limit || Encoding.UTF8.GetByteCount(token) > limit)
            {
                throw Refuse(RefusalReason.MalformedToken, "the token is longer than " + limit.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes");
            }

            var parts = token.Split('.');
            if (parts.Length != 3)
            {
                throw Refuse(RefusalReason.MalformedToken, "not a JWS compact serialization");
            }

            var header = DecodeJsonSegment(parts[0], "header");
            var claims = DecodeJsonSegment(parts[1], "payload");
            byte[] signature;
            try
            {
                signature = Crypto.DecodeBase64Url(parts[2]);
            }
            catch (Base64UrlException e)
            {
                throw Refuse(RefusalReason.MalformedToken, "the signature is not base64url: " + e.Message);
            }

            var alg = OptionalString(header, "alg") ?? throw Refuse(RefusalReason.MalformedToken, "the header has no alg");
            if (!Crypto.TryParseAlgorithm(alg, out var algorithm) || !cfg.Algorithms.Contains(algorithm))
            {
                throw Refuse(RefusalReason.UnsupportedAlgorithm, "algorithm " + alg + " is not accepted");
            }

            if (header.Has("crit"))
            {
                throw Refuse(RefusalReason.MalformedToken, "the header names critical extensions");
            }

            var kid = OptionalString(header, "kid") ?? string.Empty;

            // Step 2: the key and the signature.
            var found = await keys.LookupAsync(kid, now, cancellationToken).ConfigureAwait(false);
            fetches = found.Fetches;
            if (found.Key is not { } jwk)
            {
                return new TokenResult { Refusal = found.Refusal, KeyFetches = fetches };
            }

            if (jwk.Alg.Length > 0 && jwk.Alg != alg)
            {
                throw Refuse(RefusalReason.UnknownKey, "key " + kid + " is published for " + jwk.Alg);
            }

            var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            if (!Crypto.VerifySignature(algorithm, jwk.Key, signingInput, signature))
            {
                throw Refuse(RefusalReason.BadSignature, "the signature does not verify");
            }

            // Steps 3 to 5.
            return new TokenResult { Token = ValidateClaims(cfg, registry, header, claims, now), KeyFetches = fetches };
        }
        catch (RefusedException e)
        {
            return new TokenResult { Refusal = e.Refusal, KeyFetches = fetches };
        }
#pragma warning disable CA1031 // Anything else a token makes the parser do is a malformed token, never an exception on the request path.
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return new TokenResult { Refusal = new Refusal(RefusalReason.MalformedToken, e.Message), KeyFetches = fetches };
        }
    }
}
