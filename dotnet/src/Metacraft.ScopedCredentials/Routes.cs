// Route templates and the request descriptor (docs/semantics.md §3.1).
//
// A route template declares the service, the object type, the action, and
// every place the request names a resource: path parameters, query
// parameters, body members and headers. From the template and one request the
// service computes the request descriptor that Coverage.Decide judges.
//
// Templates are closed: a request that carries a path parameter, a query
// parameter or a top-level body member the template does not declare is
// refused, because a resource named through an undeclared parameter would be
// acted on without being checked. A resource named in two places must agree.
// Headers are the exception: every request carries headers no template names
// (Authorization among them), so only the headers a template declares are
// read, and the others are not judged.
//
// Every value that names a resource segment must be an identifier (§2.1
// `idchar`). A `*` in a request is refused: it is a wildcard only in an
// entry, never in what a request names.
//
// A route without a template has the descriptor `(service, none,
// method_action, none, tenant)`, where `method_action` is `read` for a safe
// HTTP method (RFC 9110 §9.2.1,
// https://www.rfc-editor.org/rfc/rfc9110#section-9.2.1) and `write`
// otherwise.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>Where a request parameter is.</summary>
public enum ParamLocation
{
    /// <summary>A path parameter.</summary>
    Path,

    /// <summary>A query parameter.</summary>
    Query,

    /// <summary>A header; names compare case-insensitively.</summary>
    Header,

    /// <summary>A top-level member of a JSON request body.</summary>
    Body,
}

/// <summary>One request parameter.</summary>
/// <param name="Location">Where it is.</param>
/// <param name="Name">Its name.</param>
public sealed record ParamRef(ParamLocation Location, string Name);

/// <summary>The places one segment of a resource may be named. At least one
/// must be present in a request, and every one present must agree.</summary>
/// <param name="Places">The places.</param>
public sealed record SegmentSource(IReadOnlyList<ParamRef> Places)
{
    /// <summary>A segment named in one place.</summary>
    public static SegmentSource At(ParamLocation location, string name) => new([new ParamRef(location, name)]);
}

/// <summary>How a request names one resource: its tenant and the segments
/// after it.</summary>
public sealed record ResourceSource
{
    /// <summary>Takes the tenant from the request's selected organisation,
    /// for a route whose URL does not repeat it.</summary>
    public bool TenantIsSelectedOrganization { get; init; }

    /// <summary>Where the tenant is named, unless
    /// <see cref="TenantIsSelectedOrganization"/>.</summary>
    public SegmentSource Tenant { get; init; } = new(Array.Empty<ParamRef>());

    /// <summary>Where each segment after the tenant is named.</summary>
    public IReadOnlyList<SegmentSource> Segments { get; init; } = Array.Empty<SegmentSource>();
}

/// <summary>The parts of one request that can name a resource.</summary>
public sealed record RequestParts
{
    /// <summary>Path parameters.</summary>
    public IReadOnlyDictionary<string, string> Path { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);

    /// <summary>Query parameters, in order; a name may repeat.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Query { get; init; } = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>Headers, in order.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = Array.Empty<KeyValuePair<string, string>>();

    /// <summary>The JSON request body; null when there is none.</summary>
    public JsonNode? Body { get; init; }
}

/// <summary>A route template that contradicts the registry it is checked
/// against.</summary>
public sealed class TemplateException : Exception
{
    /// <summary>Creates the exception.</summary>
    public TemplateException(string message)
        : base(message)
    {
    }
}

/// <summary>A route template (§3.1).</summary>
public sealed record RouteTemplate
{
    /// <summary>The safe HTTP methods of RFC 9110 §9.2.1.</summary>
    public static readonly IReadOnlyList<string> SafeMethods = ["GET", "HEAD", "OPTIONS", "TRACE"];

    /// <summary>The service.</summary>
    public required string Service { get; init; }

    /// <summary>The object type.</summary>
    public required string ObjectType { get; init; }

    /// <summary>The single action the route is classified under.</summary>
    public required ActionSet Action { get; init; }

    /// <summary>At least one: an operation on a collection names the
    /// collection's owner, which is at least the tenant (§3.1).</summary>
    public required IReadOnlyList<ResourceSource> Resources { get; init; }

    /// <summary>The route lists or searches the collection it names.</summary>
    public bool Listing { get; init; }

    /// <summary>Parameters the route declares that name no resource.</summary>
    public IReadOnlyList<ParamRef> OtherParams { get; init; } = Array.Empty<ParamRef>();

    /// <summary>The descriptor of a route without a template (§3.1).</summary>
    public static RequestDescriptor UntemplatedDescriptor(string service, string httpMethod)
    {
        ArgumentNullException.ThrowIfNull(httpMethod);
        var m = SafeMethods.Contains(httpMethod.ToUpperInvariant(), StringComparer.Ordinal) ? MethodAction.Read : MethodAction.Write;
        return RequestDescriptor.Untemplated(service, m);
    }

    /// <summary>Checks this template against the registry when the service
    /// starts, so that a template naming an unregistered type or an action
    /// its type does not use is found before any request is judged with
    /// it.</summary>
    /// <exception cref="TemplateException">The template is inconsistent.</exception>
    public void Check(Registry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        TemplateException Bad(string msg) => new("route template for " + Service + ": " + msg);

        var svc = registry.Lookup(Service) ?? throw Bad("the service has no loaded registry entry");
        if (!svc.HasObjectType(ObjectType))
        {
            throw Bad("object type " + ObjectType + " is not registered");
        }

        var spec = svc.Spec(ObjectType);
        if (System.Numerics.BitOperations.PopCount((uint)Action) != 1)
        {
            throw Bad("a route is classified under exactly one action");
        }

        if ((spec.Actions & Action) == 0)
        {
            throw Bad("action " + Grammar.ActionWord(Action) + " is not one the object type's routes use");
        }

        if (Resources.Count == 0)
        {
            throw Bad("a templated route names at least one resource");
        }

        foreach (var r in Resources)
        {
            if (r.Segments.Count > spec.Segments.Count)
            {
                throw Bad("a resource has more segments than the object type's resources");
            }

            if (!r.TenantIsSelectedOrganization && r.Tenant.Places.Count == 0)
            {
                throw Bad("a resource's tenant is named nowhere");
            }

            if (r.Segments.Any(s => s.Places.Count == 0))
            {
                throw Bad("a resource segment is named nowhere");
            }
        }
    }

    private static bool SameName(ParamLocation loc, string a, string b) =>
        loc == ParamLocation.Header ? string.Equals(a, b, StringComparison.OrdinalIgnoreCase) : string.Equals(a, b, StringComparison.Ordinal);

    private bool Declared(ParamLocation loc, string name)
    {
        bool Match(ParamRef p) => p.Location == loc && SameName(loc, p.Name, name);
        return OtherParams.Any(Match) ||
            Resources.Any(r => r.Tenant.Places.Any(Match) || r.Segments.Any(s => s.Places.Any(Match)));
    }

    private static List<string> ValuesAt(RequestParts req, JValue? bodyValue, ParamRef p)
    {
        var result = new List<string>();
        switch (p.Location)
        {
            case ParamLocation.Path:
                if (req.Path.TryGetValue(p.Name, out var v))
                {
                    result.Add(v);
                }

                break;
            case ParamLocation.Query:
                result.AddRange(req.Query.Where(q => q.Key == p.Name).Select(q => q.Value));
                break;
            case ParamLocation.Header:
                result.AddRange(req.Headers.Where(h => string.Equals(h.Key, p.Name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value));
                break;
            default:
                if (bodyValue is { Kind: JKind.Object } body && body.Get(p.Name) is { } member)
                {
                    // A resource is an identifier string; anything else cannot
                    // name one, and is not silently skipped.
                    if (!member.TryString(out var s))
                    {
                        throw new RefusedException(RefusalReason.MalformedIdentifier, "body member " + p.Name + " is not a string");
                    }

                    result.Add(s);
                }

                break;
        }

        return result;
    }

    private static string SegmentValue(RequestParts req, JValue? bodyValue, SegmentSource s, string what)
    {
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in s.Places)
        {
            found.UnionWith(ValuesAt(req, bodyValue, p));
        }

        if (found.Count == 0)
        {
            throw new RefusedException(RefusalReason.MissingParameter, what + " is named nowhere in the request");
        }

        if (found.Count > 1)
        {
            throw new RefusedException(RefusalReason.ParameterDisagreement, what + " is named with different values");
        }

        var result = found.First();
        if (!Grammar.IsIdentifier(result))
        {
            throw new RefusedException(RefusalReason.MalformedIdentifier, what + " is not an identifier");
        }

        return result;
    }

    /// <summary>The request descriptor of <paramref name="req"/> under this
    /// template (§3.1).</summary>
    /// <exception cref="RefusedException">The request names a resource
    /// through an undeclared parameter, names one inconsistently, or names a
    /// segment that is not an identifier.</exception>
    public RequestDescriptor Describe(RequestParts req, string selectedOrganization)
    {
        ArgumentNullException.ThrowIfNull(req);
        foreach (var name in req.Path.Keys)
        {
            if (!Declared(ParamLocation.Path, name))
            {
                throw new RefusedException(RefusalReason.UndeclaredParameter, "path parameter " + name + " is not declared");
            }
        }

        foreach (var (name, _) in req.Query)
        {
            if (!Declared(ParamLocation.Query, name))
            {
                throw new RefusedException(RefusalReason.UndeclaredParameter, "query parameter " + name + " is not declared");
            }
        }

        JValue? bodyValue;
        try
        {
            bodyValue = req.Body is null ? null : JValue.FromNode(req.Body);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or ArgumentException)
        {
            throw new RefusedException(RefusalReason.MalformedIdentifier, "the body is not JSON: " + e.Message);
        }

        if (bodyValue is { Kind: JKind.Object } body)
        {
            foreach (var (name, _) in body.Members)
            {
                if (!Declared(ParamLocation.Body, name))
                {
                    throw new RefusedException(RefusalReason.UndeclaredParameter, "body member " + name + " is not declared");
                }
            }
        }

        var resources = new List<string>();
        for (var i = 0; i < Resources.Count; i++)
        {
            var r = Resources[i];
            var parts = new List<string>();
            if (r.TenantIsSelectedOrganization)
            {
                if (!Grammar.IsIdentifier(selectedOrganization ?? string.Empty))
                {
                    throw new RefusedException(RefusalReason.MalformedIdentifier, "the selected organisation is not an identifier");
                }

                parts.Add(selectedOrganization!);
            }
            else
            {
                parts.Add(SegmentValue(req, bodyValue, r.Tenant, "the tenant of resource " + i.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            }

            for (var j = 0; j < r.Segments.Count; j++)
            {
                parts.Add(SegmentValue(
                    req,
                    bodyValue,
                    r.Segments[j],
                    "segment " + j.ToString(System.Globalization.CultureInfo.InvariantCulture) + " of resource " + i.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            }

            var res = string.Join('/', parts);
            if (!resources.Contains(res, StringComparer.Ordinal))
            {
                resources.Add(res);
            }
        }

        return RequestDescriptor.Templated(Service, ObjectType, Action, resources, Listing);
    }
}
