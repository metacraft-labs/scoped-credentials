// The verifier a service holds: its configuration, the registry it loaded,
// the issuer's key cache and the consumption store, behind three calls.
//
// 1. ValidateAuthorizationAsync (or ValidateAsync on a bare token) validates
//    the credential of one request (docs/semantics.md §5 steps 1 to 5) and
//    returns the validated token, or the refusal.
// 2. SelectOrganization chooses the one organisation the request acts for
//    among the credential's memberships.
// 3. Authorize decides whether the credential covers the request descriptor
//    the service computed from its route template (§3.2), and returns
//    covered (with the matched entry, and for a listing the filters the
//    service applies to the items), insufficient scope (build the 403 with
//    InsufficientScope.Response) or a refusal.
//
// The verifier performs no network call on the request path except the
// bounded key set fetch of §5 step 2. It never terminates the process: every
// outcome is a value, and only a configuration it cannot work with throws,
// when it is built.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Metacraft.ScopedCredentials;

/// <summary>Which keys a verifier accepts. The default is
/// <see cref="Production"/>: a configuration that names no profile refuses
/// the corpus's test keys, and only one that asks for <see cref="Test"/>
/// accepts them.</summary>
public enum VerifierProfile
{
    /// <summary>Refuses a key set holding one of the corpus's test keys.</summary>
    Production = 0,

    /// <summary>Accepts any key set, the corpus's test keys included.</summary>
    Test = 1,
}

/// <summary>A verifier's configuration.</summary>
public sealed record VerifierConfig
{
    /// <summary>How tokens are validated.</summary>
    public required TokenConfig Token { get; init; }

    /// <summary>The key profile; <see cref="VerifierProfile.Production"/> by default.</summary>
    public VerifierProfile Profile { get; init; } = VerifierProfile.Production;

    /// <summary>The issuer's key set. A production profile adds
    /// <see cref="Jwks.CorpusTestKeyThumbprints"/> to its refused
    /// thumbprints.</summary>
    public required KeyCacheConfig Keys { get; init; }
}

/// <summary>A configuration a verifier cannot be built with.</summary>
public sealed class ConfigException : Exception
{
    /// <summary>Creates the exception.</summary>
    public ConfigException(string message)
        : base(message)
    {
    }
}

/// <summary>The fields of a principal a credential resolves to. How a
/// token's client maps to a principal type and credential tier is the
/// service's configuration, so <see cref="ClientId"/> is given rather than
/// interpreted.</summary>
public sealed record Principal
{
    /// <summary><c>sub</c>.</summary>
    public required string PrincipalId { get; init; }

    /// <summary><c>jti</c>, never the credential itself.</summary>
    public required string CredentialId { get; init; }

    /// <summary>The selected organisation.</summary>
    public required string CustomerId { get; init; }

    /// <summary><c>client_id</c>, else <c>azp</c>.</summary>
    public required string ClientId { get; init; }

    /// <summary>The canonical entries.</summary>
    public required IReadOnlyList<Entry> Entries { get; init; }
}

/// <summary>The organisation a request acts for, or why there is none.</summary>
/// <param name="Organization">The organisation, or null when refused.</param>
/// <param name="Refusal">Why, when <paramref name="Organization"/> is null.</param>
public sealed record OrganizationSelection(string? Organization, Refusal? Refusal)
{
    /// <summary>Whether an organisation was selected.</summary>
    public bool Ok => Organization is not null;
}

/// <summary>The verifier a service holds.</summary>
public sealed class Verifier : IDisposable
{
    private readonly TokenConfig tokenConfig;
    private readonly KeyCache keys;
    private readonly TimeProvider clock;
    private readonly IConsumptionStore? store;

    /// <summary>Builds a verifier, refusing a configuration that cannot be
    /// enforced. <paramref name="store"/> is the consumption store for
    /// <c>max_requests</c>; without one, an entry with <c>max_requests</c>
    /// refuses every request it would cover.</summary>
    /// <exception cref="ConfigException">The configuration cannot be enforced.</exception>
    public Verifier(VerifierConfig config, Registry registry, TimeProvider clock, IConsumptionStore? store = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(registry);
        var t = config.Token ?? throw new ConfigException("no token configuration");
        if (string.IsNullOrEmpty(t.Issuer) || string.IsNullOrEmpty(t.Audience))
        {
            throw new ConfigException("issuer and audience are required");
        }

        if (t.Skew < 0 || t.MaxActDepth < 0)
        {
            throw new ConfigException("skew and the act depth bound cannot be negative");
        }

        if (t.Algorithms.Count == 0)
        {
            throw new ConfigException("no algorithm is accepted");
        }

        if (string.IsNullOrEmpty(t.OrgRoleProjectId))
        {
            // The organisation a request acts for is chosen among the
            // memberships the token's organisation/role claim carries, and a
            // selection is never trusted on its own; without the claim there
            // is nothing to check a selection against.
            throw new ConfigException("the identity profile's organisation/role project id is required");
        }

        this.clock = clock ?? throw new ConfigException("no clock");
        if (registry.Count == 0)
        {
            throw new ConfigException("no registry entry is loaded");
        }

        var keysConfig = config.Keys ?? throw new ConfigException("no key set configuration");
        if (config.Profile == VerifierProfile.Production)
        {
            keysConfig = keysConfig with
            {
                RefusedThumbprints = keysConfig.RefusedThumbprints.Union(Jwks.CorpusTestKeyThumbprints, StringComparer.Ordinal).ToList(),
            };
        }

        try
        {
            keys = new KeyCache(keysConfig);
        }
        catch (KeySetException e)
        {
            throw new ConfigException(e.Message);
        }

        tokenConfig = t;
        Registry = registry;
        this.store = store;
    }

    /// <summary>The loaded registry.</summary>
    public Registry Registry { get; }

    /// <summary>The issuer's key cache.</summary>
    public KeyCache KeyCache => keys;

    /// <summary>The verifier's clock, in seconds since the epoch.</summary>
    public long Now() => clock.GetUtcNow().ToUnixTimeSeconds();

    /// <summary>Validates a bare token at the verifier's clock.</summary>
    public Task<TokenResult> ValidateAsync(string token, CancellationToken cancellationToken = default) =>
        TokenValidator.ValidateAsync(tokenConfig, Registry, keys, token, Now(), cancellationToken);

    /// <summary>Validates the credential of an <c>Authorization</c> header
    /// value: <c>Bearer &lt;token&gt;</c> (RFC 6750 §2.1,
    /// https://www.rfc-editor.org/rfc/rfc6750#section-2.1); the scheme is
    /// case-insensitive, and anything else is a malformed token.</summary>
    public Task<TokenResult> ValidateAuthorizationAsync(string? header, CancellationToken cancellationToken = default)
    {
        const string scheme = "bearer ";
        if (header is null || header.Length <= scheme.Length || !header[..scheme.Length].Equals(scheme, StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(new TokenResult
            {
                Refusal = new Refusal(RefusalReason.MalformedToken, "the Authorization header is not a Bearer credential"),
            });
        }

        return ValidateAsync(header[scheme.Length..], cancellationToken);
    }

    /// <summary>The organisation one request acts for. A requested
    /// organisation must be one of the credential's memberships; with none
    /// requested, the credential's default organisation is used if it is one
    /// of them, and otherwise the request is refused rather than guessed at.
    /// A credential with no membership selects nothing: the selection is
    /// client input and is never trusted on its own.</summary>
    public static OrganizationSelection SelectOrganization(ValidatedToken t, string? requested)
    {
        ArgumentNullException.ThrowIfNull(t);
        if (t.Memberships.Count == 0)
        {
            return new OrganizationSelection(null, new Refusal(RefusalReason.NoDefaultOrganization, "the credential carries no membership"));
        }

        if (requested is not null)
        {
            return t.IsMemberOf(requested)
                ? new OrganizationSelection(requested, null)
                : new OrganizationSelection(null, new Refusal(RefusalReason.OrganizationNotAMember, "the selected organisation is not a membership"));
        }

        if (t.DefaultOrganization is { } d && t.IsMemberOf(d))
        {
            return new OrganizationSelection(d, null);
        }

        return new OrganizationSelection(null, new Refusal(RefusalReason.NoDefaultOrganization, "no unambiguous default organisation"));
    }

    /// <summary>The principal fields of the credential acting for
    /// <paramref name="organization"/>.</summary>
    public static Principal PrincipalOf(ValidatedToken t, string organization)
    {
        ArgumentNullException.ThrowIfNull(t);
        return new Principal
        {
            PrincipalId = t.Subject,
            CredentialId = t.Jti,
            CustomerId = organization,
            ClientId = t.ClientId,
            Entries = t.Entries,
        };
    }

    /// <summary>The context <see cref="Authorize"/> decides in.</summary>
    public CoverageContext CoverageContextFor(ValidatedToken t, string organization, ServiceCallbacks callbacks)
    {
        ArgumentNullException.ThrowIfNull(t);

        // The last instant the verifier still accepts the credential is its
        // `exp` plus the tolerated skew (§5 step 3). A count forgotten any
        // earlier would let a single-use credential be used again inside the
        // skew window.
        var last = (Int128)t.ExpiresAt + tokenConfig.Skew;
        return new CoverageContext
        {
            Registry = Registry,
            SelectedOrganization = organization,
            Callbacks = callbacks ?? new ServiceCallbacks(),
            Store = store,
            CredentialId = t.Jti,
            CredentialExpiresAt = last > long.MaxValue ? long.MaxValue : (long)last,
            Now = Now(),
        };
    }

    /// <summary>Whether the validated credential <paramref name="t"/>
    /// covers <paramref name="request"/> for <paramref name="organization"/>
    /// (§3.2). Consumes one call from the store when the covering entry
    /// carries <c>max_requests</c>. Never throws.</summary>
    public Decision Authorize(ValidatedToken t, string organization, RequestDescriptor request, ServiceCallbacks callbacks) =>
        Coverage.Decide(CoverageContextFor(t, organization, callbacks), t.Entries, request);

    /// <inheritdoc/>
    public void Dispose() => keys.Dispose();
}
