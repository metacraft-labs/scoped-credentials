// Authorization of one request in ASP.NET Core: the requirement takes the
// route's template (docs/semantics.md §3.1), computes the request descriptor
// from the request, asks the verifier whether the credential covers it (§3.2)
// and records the decision and its audit attribution (the record
// Metacraft.ScopedCredentials/Audit.cs describes;
// `IScopedCredentialsFeature.Attribution`). An uncovered
// request is answered by ScopedCredentialsAuthorizationResultHandler with the
// 403 refusal of §6.1: the exact `WWW-Authenticate` challenge and the problem
// document with `required_scope`, `required_authorization_details`,
// `approval` and `filter_mismatch`.
//
// What the requirement reads from a request:
//
// - path parameters: the route values the endpoint's route pattern declares,
//   and only those (an MVC route's `controller` and `action` are not
//   parameters the client chose);
// - every query parameter and header;
// - a JSON body (a `application/json` or `+json` content type), read whole up
//   to MaxBodyBytes and then rewound for the endpoint; a larger body is
//   refused (413) rather than judged unread, because a resource named in it
//   would be acted on without being checked;
// - a form body (`application/x-www-form-urlencoded` or
//   `multipart/form-data`) is refused (400): its fields are named parameters,
//   a template declares only JSON body members, and an undeclared parameter
//   is refused (§3.1). Any other body (a binary upload) names no parameter
//   and is not read.
//
// A request the template refuses (a parameter it does not declare, a
// resource named twice with different values, a segment that is not an
// identifier) is answered 400 `invalid-request`, and a JSON body larger than
// the requirement reads 413 `request-too-large` (the type the Metacraft API
// gateway gives a body over its limit); a refusal of the coverage decision
// itself because the calls of an entry with max_requests cannot be counted
// (no store is configured, or it does not answer) is answered 503
// `credential-check-unavailable`; which of the two it was goes to the log, not
// to the caller. Any other refused decision falls through to ASP.NET Core's
// own forbid, a 403: it is never answered as an outage.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Metacraft.ScopedCredentials.AspNetCore;

/// <summary>Requires the request's credential to cover the request its route
/// template describes.</summary>
public sealed class ScopedCredentialsRequirement : IAuthorizationRequirement
{
    /// <summary>A requirement for a templated route.</summary>
    public ScopedCredentialsRequirement(RouteTemplate template)
    {
        Template = template ?? throw new ArgumentNullException(nameof(template));
        Service = template.Service;
    }

    private ScopedCredentialsRequirement(string service)
    {
        Service = service;
    }

    /// <summary>The route's template, or null for a route without one.</summary>
    public RouteTemplate? Template { get; }

    /// <summary>The service the route belongs to.</summary>
    public string Service { get; }

    /// <summary>A requirement for a route of <paramref name="service"/>
    /// without a template: its descriptor is the method's action (§3.1), and
    /// only coarse entries cover it (§3.3).</summary>
    public static ScopedCredentialsRequirement Untemplated(string service) =>
        new(service ?? throw new ArgumentNullException(nameof(service)));
}

/// <summary>Options of the requirement's evaluation.</summary>
public sealed class ScopedCredentialsAuthorizationOptions
{
    /// <summary>The largest JSON body the requirement reads to find the
    /// resources a request names.</summary>
    public int MaxBodyBytes { get; set; } = 1 << 20;

    /// <summary>The service's records, for filters and for tenants of a kind
    /// other than <c>organization</c>; null when the service has none.</summary>
    public Func<HttpContext, ServiceCallbacks>? Callbacks { get; set; }

    /// <summary>Called with every decision's audit attribution, so the
    /// service can record it beside its own audit fields.</summary>
    public Action<HttpContext, AuditAttribution>? OnAttribution { get; set; }
}

/// <summary>Evaluates <see cref="ScopedCredentialsRequirement"/>.</summary>
public sealed class ScopedCredentialsAuthorizationHandler : AuthorizationHandler<ScopedCredentialsRequirement>
{
    private readonly IOptionsMonitor<ScopedCredentialsAuthenticationOptions> schemes;
    private readonly IOptions<ScopedCredentialsAuthorizationOptions> options;

    /// <summary>Creates the handler.</summary>
    public ScopedCredentialsAuthorizationHandler(
        IOptionsMonitor<ScopedCredentialsAuthenticationOptions> schemes, IOptions<ScopedCredentialsAuthorizationOptions> options)
    {
        this.schemes = schemes;
        this.options = options;
    }

    /// <inheritdoc/>
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, ScopedCredentialsRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(requirement);
        var http = context.Resource as HttpContext;
        if (http?.Features.Get<IScopedCredentialsFeature>() is not ScopedCredentialsFeature feature ||
            feature.Token is not { } token || feature.Organization is not { } organization)
        {
            // Not authenticated by this scheme: the requirement is not met,
            // and the authorization middleware challenges.
            return;
        }

        var verifier = schemes.Get(ScopedCredentialsDefaults.AuthenticationScheme).Verifier
            ?? throw new InvalidOperationException("the scoped-credentials scheme has no verifier");
        var opts = options.Value;
        RequestDescriptor descriptor;
        if (requirement.Template is { } template)
        {
            var (parts, refusal) = await ReadPartsAsync(http, opts.MaxBodyBytes).ConfigureAwait(false);
            if (refusal is not null)
            {
                feature.RequestRefusal = refusal;
                feature.BodyTooLarge = ReferenceEquals(refusal, TooLarge);
                context.Fail(new AuthorizationFailureReason(this, refusal.Code));
                return;
            }

            try
            {
                descriptor = template.Describe(parts!, organization);
            }
            catch (RefusedException e)
            {
                feature.RequestRefusal = e.Refusal;
                context.Fail(new AuthorizationFailureReason(this, e.Refusal.Code));
                return;
            }
        }
        else
        {
            descriptor = RouteTemplate.UntemplatedDescriptor(requirement.Service, http.Request.Method);
        }

        var callbacks = opts.Callbacks?.Invoke(http) ?? new ServiceCallbacks();
        var ctx = verifier.CoverageContextFor(token, organization, callbacks);
        var decision = Coverage.Decide(ctx, token.Entries, descriptor);
        feature.Decision = decision;
        feature.CoverageContext = ctx;
        feature.Attribution = AuditAttribution.Of(token, decision);
        opts.OnAttribution?.Invoke(http, feature.Attribution);
        if (decision.Kind == DecisionKind.Covered)
        {
            context.Succeed(requirement);
        }
        else
        {
            context.Fail(new AuthorizationFailureReason(this, decision.Kind == DecisionKind.InsufficientScope ? "insufficient_scope" : decision.Refusal!.Code));
        }
    }

    // A body too large to read is answered 413: the resources it may name
    // are named nowhere the requirement can see.
    private static readonly Refusal TooLarge = new(RefusalReason.MissingParameter, "the body is larger than the requirement reads");

    private static async Task<(RequestParts? Parts, Refusal? Refusal)> ReadPartsAsync(HttpContext http, int maxBodyBytes)
    {
        var declared = (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.Parameters.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase)
            ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var path = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in http.Request.RouteValues)
        {
            if (declared.Contains(k))
            {
                path[k] = Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
            }
        }

        var query = http.Request.Query.SelectMany(q => q.Value.Select(v => new KeyValuePair<string, string>(q.Key, v ?? string.Empty))).ToList();
        var headers = http.Request.Headers.SelectMany(h => h.Value.Select(v => new KeyValuePair<string, string>(h.Key, v ?? string.Empty))).ToList();
        JsonNode? body = null;
        if (http.Request.HasFormContentType)
        {
            return (null, new Refusal(RefusalReason.UndeclaredParameter, "a form body names parameters a template cannot declare"));
        }

        if (http.Request.HasJsonContentType())
        {
            if (http.Request.ContentLength > maxBodyBytes)
            {
                return (null, TooLarge);
            }

            http.Request.EnableBuffering(maxBodyBytes);
            using var buffer = new MemoryStream();
            var chunk = new byte[16 * 1024];
            int n;
            while ((n = await http.Request.Body.ReadAsync(chunk, http.RequestAborted).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + n > maxBodyBytes)
                {
                    http.Request.Body.Position = 0;
                    return (null, TooLarge);
                }

                buffer.Write(chunk, 0, n);
            }

            http.Request.Body.Position = 0;
            if (buffer.Length > 0)
            {
                try
                {
                    body = JsonNode.Parse(buffer.ToArray());
                }
                catch (JsonException e)
                {
                    return (null, new Refusal(RefusalReason.MalformedIdentifier, "the body is not JSON: " + e.Message));
                }
            }
        }

        return (new RequestParts { Path = path, Query = query, Headers = headers, Body = body }, null);
    }
}

/// <summary>Answers a request the requirement refused with the §6.1 refusal,
/// and every other authorization result as ASP.NET Core does.</summary>
public sealed class ScopedCredentialsAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler fallback = new();

    /// <inheritdoc/>
    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(authorizeResult);
        if (authorizeResult.Forbidden && context.Features.Get<IScopedCredentialsFeature>() is ScopedCredentialsFeature feature)
        {
            var typeBase = feature.ProblemTypeBase;
            if (feature.RequestRefusal is { } refused)
            {
                if (feature.BodyTooLarge)
                {
                    await ScopedCredentialsAuthenticationHandler.WriteProblemAsync(context, 413, typeBase + "request-too-large", "Request too large").ConfigureAwait(false);
                }
                else
                {
                    await ScopedCredentialsAuthenticationHandler.WriteProblemAsync(context, 400, typeBase + "invalid-request", "Invalid request").ConfigureAwait(false);
                }

                return;
            }

            switch (feature.Decision)
            {
                case { Kind: DecisionKind.InsufficientScope } d:
                    var response = InsufficientScope.Response(typeBase + "insufficient-scope", d);
                    context.Response.Headers.WWWAuthenticate = response.WwwAuthenticate;
                    await ScopedCredentialsAuthenticationHandler.WriteProblemAsync(context, response.Status, string.Empty, string.Empty, response.Problem).ConfigureAwait(false);
                    return;
                case { Kind: DecisionKind.Refused, Refusal: { Reason: RefusalReason.NoConsumptionStore or RefusalReason.ConsumptionStoreUnavailable } refusal }:
                    context.RequestServices.GetService<ILoggerFactory>()?.CreateLogger<ScopedCredentialsAuthorizationResultHandler>()
                        .LogError("credential check unavailable: {Reason}: {Detail}", refusal.Code, refusal.Detail);
                    await ScopedCredentialsAuthenticationHandler.WriteProblemAsync(context, 503, typeBase + "credential-check-unavailable", "Credential check unavailable").ConfigureAwait(false);
                    return;
            }
        }

        await fallback.HandleAsync(next, context, policy, authorizeResult).ConfigureAwait(false);
    }
}

/// <summary>Registration.</summary>
public static class ScopedCredentialsExtensions
{
    /// <summary>Adds the scoped-credentials authentication scheme.</summary>
    public static Microsoft.AspNetCore.Authentication.AuthenticationBuilder AddScopedCredentials(
        this Microsoft.AspNetCore.Authentication.AuthenticationBuilder builder, Action<ScopedCredentialsAuthenticationOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddScheme<ScopedCredentialsAuthenticationOptions, ScopedCredentialsAuthenticationHandler>(
            ScopedCredentialsDefaults.AuthenticationScheme, configure);
    }

    /// <summary>Adds the requirement's handler and the result handler that
    /// writes the §6.1 refusal.</summary>
    public static IServiceCollection AddScopedCredentialsAuthorization(
        this IServiceCollection services, Action<ScopedCredentialsAuthorizationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddAuthorization();
        services.AddOptions<ScopedCredentialsAuthorizationOptions>().Configure(o => configure?.Invoke(o));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IAuthorizationHandler, ScopedCredentialsAuthorizationHandler>());
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, ScopedCredentialsAuthorizationResultHandler>();
        return services;
    }

    /// <summary>The policy of a route: a credential of the scoped-credentials
    /// scheme that covers <paramref name="requirement"/>.</summary>
    public static AuthorizationPolicy Policy(ScopedCredentialsRequirement requirement) =>
        new AuthorizationPolicyBuilder(ScopedCredentialsDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .AddRequirements(requirement)
            .Build();

    /// <summary>Requires a credential that covers the request
    /// <paramref name="template"/> describes.</summary>
    public static TBuilder RequireScopedCredentials<TBuilder>(this TBuilder builder, RouteTemplate template)
        where TBuilder : IEndpointConventionBuilder =>
        builder.RequireAuthorization(Policy(new ScopedCredentialsRequirement(template)));

    /// <summary>Requires a credential that covers a request to a route of
    /// <paramref name="service"/> without a template.</summary>
    public static TBuilder RequireScopedCredentialsUntemplated<TBuilder>(this TBuilder builder, string service)
        where TBuilder : IEndpointConventionBuilder =>
        builder.RequireAuthorization(Policy(ScopedCredentialsRequirement.Untemplated(service)));
}
