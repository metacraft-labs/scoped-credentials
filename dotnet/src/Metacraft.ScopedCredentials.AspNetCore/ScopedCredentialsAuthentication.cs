// Authentication of the narrowed bearer token in ASP.NET Core.
//
// The handler validates the `Authorization: Bearer` credential with the
// service's Verifier (docs/semantics.md §5 steps 1 to 5), selects the one
// organisation the request acts for among the credential's memberships (the
// selector header, else the credential's default organisation; the selector
// is client input and only chooses among memberships the credential
// carries), and produces a ClaimsPrincipal. The validated token and the
// organisation are kept in the request's IScopedCredentialsFeature for the
// authorization requirement.
//
// A request with no credential is not authenticated (NoResult), so a route
// that needs none still runs; a route that needs one challenges it. A
// refused credential is answered with an RFC 9457 problem document
// (https://www.rfc-editor.org/rfc/rfc9457) and, for 401, the
// `WWW-Authenticate: Bearer` challenge RFC 6750 §3
// (https://www.rfc-editor.org/rfc/rfc6750#section-3) requires:
//
// | Refusal                                                  | Status | Problem type suffix          | error            |
// | -------------------------------------------------------- | ------ | ---------------------------- | ---------------- |
// | no credential                                            | 401    | unauthenticated              | (none)           |
// | not a Bearer credential, or a malformed one              | 401    | malformed-credential         | invalid_request  |
// | expired, not yet valid, issued in the future             | 401    | expired-credential           | invalid_token    |
// | the key set cannot be fetched (stale, never fetched)     | 503    | credential-check-unavailable | (no challenge)   |
// | the selected organisation is not a membership            | 403    | organization-not-a-member    | (no challenge)   |
// | none selected, and no default among the memberships      | 403    | organization-ambiguous       | (no challenge)   |
// | every other refusal (signature, key, issuer, audience …) | 401    | invalid-credential           | invalid_token    |
//
// The suffixes are those the Metacraft API gateway answers the same
// conditions with, so a client branches on one set of types whichever
// component refused. A request that selects no organisation from a principal
// with no unambiguous default is refused rather than guessed at, as
// organization-ambiguous; organization-not-a-member names a selection
// outside the memberships.
//
// The challenge never carries an error_description: the refusal's detail is
// for the service's logs, not for the caller.

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Metacraft.ScopedCredentials.AspNetCore;

/// <summary>Names this integration uses.</summary>
public static class ScopedCredentialsDefaults
{
    /// <summary>The authentication scheme.</summary>
    public const string AuthenticationScheme = "ScopedCredentials";

    /// <summary>The header a principal selects its organisation with.</summary>
    public const string OrganizationHeader = "MCL-Organization";

    /// <summary>The claim type of the selected organisation.</summary>
    public const string OrganizationClaim = "customer_id";

    /// <summary>The claim type of the credential identifier (<c>jti</c>).</summary>
    public const string CredentialIdClaim = "credential_id";

    /// <summary>The claim type of the token's client.</summary>
    public const string ClientIdClaim = "client_id";
}

/// <summary>The options of the scoped-credentials authentication scheme.</summary>
public sealed class ScopedCredentialsAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>The service's verifier. Required.</summary>
    public Verifier? Verifier { get; set; }

    /// <summary>The header a principal selects its organisation with.</summary>
    public string OrganizationHeader { get; set; } = ScopedCredentialsDefaults.OrganizationHeader;

    /// <summary>The base of the service's problem types, ending in
    /// <c>/</c>: a refusal's type is this followed by its suffix
    /// (<c>insufficient-scope</c>, <c>invalid-credential</c>, …). Required.</summary>
    public string ProblemTypeBase { get; set; } = string.Empty;

    /// <inheritdoc/>
    public override void Validate()
    {
        base.Validate();
        if (Verifier is null)
        {
            throw new InvalidOperationException("ScopedCredentialsAuthenticationOptions.Verifier is required");
        }

        if (!ProblemTypeBase.EndsWith('/'))
        {
            throw new InvalidOperationException("ScopedCredentialsAuthenticationOptions.ProblemTypeBase must end with '/'");
        }

        if (string.IsNullOrEmpty(OrganizationHeader))
        {
            throw new InvalidOperationException("ScopedCredentialsAuthenticationOptions.OrganizationHeader is required");
        }
    }
}

/// <summary>What the authentication handler established for one request,
/// and what the authorization requirement decided.</summary>
public interface IScopedCredentialsFeature
{
    /// <summary>The validated token, or null when authentication failed or
    /// found no credential.</summary>
    ValidatedToken? Token { get; }

    /// <summary>The organisation the request acts for, or null.</summary>
    string? Organization { get; }

    /// <summary>Why authentication refused the credential, or null.</summary>
    Refusal? AuthenticationRefusal { get; }

    /// <summary>The coverage decision, once the requirement was evaluated.</summary>
    Decision? Decision { get; }

    /// <summary>The audit attribution of the decision, once made.</summary>
    AuditAttribution? Attribution { get; }

    /// <summary>For a covered listing: whether the endpoint may return
    /// <paramref name="item"/> (§2.6). False before a covered decision.</summary>
    bool ItemVisible(string item);
}

/// <summary>The feature's implementation.</summary>
internal sealed class ScopedCredentialsFeature : IScopedCredentialsFeature
{
    public ValidatedToken? Token { get; set; }

    public string? Organization { get; set; }

    public Refusal? AuthenticationRefusal { get; set; }

    public Decision? Decision { get; set; }

    public AuditAttribution? Attribution { get; set; }

    public CoverageContext? CoverageContext { get; set; }

    /// <summary>The refusal the requirement made before deciding coverage
    /// (a request the route template refuses), or null.</summary>
    public Refusal? RequestRefusal { get; set; }

    /// <summary>Whether <see cref="RequestRefusal"/> is a JSON body larger
    /// than the requirement reads.</summary>
    public bool BodyTooLarge { get; set; }

    /// <summary>The problem type base of the scheme that authenticated.</summary>
    public string ProblemTypeBase { get; set; } = string.Empty;

    public bool ItemVisible(string item) =>
        Decision is { Kind: DecisionKind.Covered } d && CoverageContext is { } ctx && Coverage.ItemVisible(ctx, d, item);
}

/// <summary>Validates the narrowed bearer token and selects the
/// organisation.</summary>
public sealed class ScopedCredentialsAuthenticationHandler : AuthenticationHandler<ScopedCredentialsAuthenticationOptions>
{
    /// <summary>Creates the handler.</summary>
    public ScopedCredentialsAuthenticationHandler(
        IOptionsMonitor<ScopedCredentialsAuthenticationOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : base(options, logger, encoder)
    {
    }

    private ScopedCredentialsFeature Feature()
    {
        if (Context.Features.Get<IScopedCredentialsFeature>() is ScopedCredentialsFeature f)
        {
            return f;
        }

        var created = new ScopedCredentialsFeature { ProblemTypeBase = Options.ProblemTypeBase };
        Context.Features.Set<IScopedCredentialsFeature>(created);
        return created;
    }

    /// <inheritdoc/>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var feature = Feature();
        var header = Request.Headers.Authorization;
        if (header.Count == 0)
        {
            return AuthenticateResult.NoResult();
        }

        var verifier = Options.Verifier!;
        var result = header.Count == 1
            ? await verifier.ValidateAuthorizationAsync(header[0], Context.RequestAborted).ConfigureAwait(false)
            : new TokenResult { Refusal = new Refusal(RefusalReason.MalformedToken, "more than one Authorization header") };
        if (result.Token is not { } token)
        {
            feature.AuthenticationRefusal = result.Refusal;
            Logger.LogInformation("credential refused: {Reason}: {Detail}", result.Refusal!.Code, result.Refusal.Detail);
            return AuthenticateResult.Fail(result.Refusal.Code);
        }

        var selectors = Request.Headers[Options.OrganizationHeader];
        OrganizationSelection selection = selectors.Count switch
        {
            0 => Verifier.SelectOrganization(token, null),
            1 => Verifier.SelectOrganization(token, selectors[0]),
            _ => new OrganizationSelection(null, new Refusal(RefusalReason.OrganizationNotAMember, "the organisation is selected more than once")),
        };
        if (selection.Organization is not { } organization)
        {
            feature.AuthenticationRefusal = selection.Refusal;
            Logger.LogInformation("organisation refused: {Reason}: {Detail}", selection.Refusal!.Code, selection.Refusal.Detail);
            return AuthenticateResult.Fail(selection.Refusal.Code);
        }

        feature.Token = token;
        feature.Organization = organization;
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, token.Subject),
            new(ScopedCredentialsDefaults.CredentialIdClaim, token.Jti),
            new(ScopedCredentialsDefaults.OrganizationClaim, organization),
        };
        if (token.ClientId.Length > 0)
        {
            claims.Add(new Claim(ScopedCredentialsDefaults.ClientIdClaim, token.ClientId));
        }

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    /// <summary>The status, problem type suffix and RFC 6750 error code of a
    /// refused credential; a null error means no challenge parameters, and
    /// a status other than 401 no challenge at all.</summary>
    internal static (int Status, string Suffix, string? Error) Classify(Refusal? refusal) => refusal?.Reason switch
    {
        null => (401, "unauthenticated", null),
        RefusalReason.MalformedToken => (401, "malformed-credential", "invalid_request"),
        RefusalReason.Expired or RefusalReason.NotYetValid or RefusalReason.IssuedInFuture => (401, "expired-credential", "invalid_token"),
        RefusalReason.KeySetStale or RefusalReason.KeySetNeverFetched => (503, "credential-check-unavailable", null),
        RefusalReason.OrganizationNotAMember => (403, "organization-not-a-member", null),
        RefusalReason.NoDefaultOrganization => (403, "organization-ambiguous", null),
        _ => (401, "invalid-credential", "invalid_token"),
    };

    /// <inheritdoc/>
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var feature = Feature();
        var (status, suffix, error) = Classify(feature.AuthenticationRefusal);
        if (status == 401)
        {
            Response.Headers.WWWAuthenticate = error is null ? "Bearer" : "Bearer error=\"" + error + "\"";
        }

        await WriteProblemAsync(Context, status, Options.ProblemTypeBase + suffix, Title(suffix)).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    protected override Task HandleForbiddenAsync(AuthenticationProperties properties) =>
        WriteProblemAsync(Context, 403, Options.ProblemTypeBase + "forbidden", "Forbidden");

    private static string Title(string suffix) => suffix switch
    {
        "unauthenticated" => "Unauthenticated",
        "malformed-credential" => "Malformed credential",
        "expired-credential" => "Expired credential",
        "credential-check-unavailable" => "Credential check unavailable",
        "organization-not-a-member" => "Organization not a member",
        "organization-ambiguous" => "Organization ambiguous",
        _ => "Invalid credential",
    };

    internal static async Task WriteProblemAsync(HttpContext context, int status, string type, string title, JsonObject? document = null)
    {
        var problem = document ?? new JsonObject { ["type"] = type, ["status"] = status, ["title"] = title };
        context.Response.StatusCode = status;
        context.Response.ContentType = InsufficientScope.ProblemMediaType;
        await context.Response.WriteAsync(problem.ToJsonString(), context.RequestAborted).ConfigureAwait(false);
    }
}
