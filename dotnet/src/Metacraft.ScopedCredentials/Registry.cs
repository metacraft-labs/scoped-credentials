// The vocabulary registry (docs/semantics.md §2.8): what each service
// publishes about its scope vocabulary, and the verifier loads.
//
// RegistryEntry.Parse checks an entry against every rule of
// schemas/registry-entry.schema.json and the one cross-member rule a schema
// cannot state (the types-supported list names the service's own type), and
// refuses an entry that breaks any of them with RegistryException. An entry
// without `tenant_kind` is refused, never read as the default (§2.8).

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>Which kind of rule an invalid registry entry broke. A corpus
/// runner reports them as the runner contract's <c>schema</c> and
/// <c>checker</c>.</summary>
public enum RegistryStage
{
    /// <summary>A rule the JSON Schema states (<c>schema</c>).</summary>
    Structural,

    /// <summary>The cross-member rule (<c>checker</c>).</summary>
    CrossMember,
}

/// <summary>A registry entry that is refused.</summary>
public sealed class RegistryException : Exception
{
    /// <summary>Creates the exception.</summary>
    public RegistryException(RegistryStage stage, string message)
        : base(message)
    {
        Stage = stage;
    }

    /// <summary>Which kind of rule was broken.</summary>
    public RegistryStage Stage { get; }

    /// <summary>The runner contract's spelling of <see cref="Stage"/>.</summary>
    public string StageCode => Stage == RegistryStage.Structural ? "schema" : "checker";
}

/// <summary>The limits a route can enforce (§2.7).</summary>
[Flags]
public enum LimitKinds
{
    /// <summary>No limit.</summary>
    None = 0,

    /// <summary><c>expires</c>.</summary>
    Expires = 1,

    /// <summary><c>max_amount</c>.</summary>
    MaxAmount = 2,

    /// <summary><c>max_requests</c>.</summary>
    MaxRequests = 4,
}

/// <summary>One registered object type.</summary>
public sealed class ObjectTypeSpec
{
    internal static readonly ObjectTypeSpec Empty = new([], ActionSet.None, new Dictionary<string, IReadOnlyList<string>>(), LimitKinds.None);

    internal ObjectTypeSpec(
        IReadOnlyList<string> segments,
        ActionSet actions,
        IReadOnlyDictionary<string, IReadOnlyList<string>> filters,
        LimitKinds limits)
    {
        Segments = segments;
        Actions = actions;
        Filters = filters;
        Limits = limits;
    }

    /// <summary>Names of a resource's segments after the tenant, outermost first.</summary>
    public IReadOnlyList<string> Segments { get; }

    /// <summary>The actions its routes use.</summary>
    public ActionSet Actions { get; }

    /// <summary>Declared filter attributes and their values.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Filters { get; }

    /// <summary>The limits its routes enforce.</summary>
    public LimitKinds Limits { get; }
}

/// <summary>One service's registry entry (§2.8).</summary>
public sealed class RegistryEntry
{
    /// <summary>The tenant kind of an identity organisation.</summary>
    public const string OrganizationTenantKind = "organization";

    private RegistryEntry(
        string service,
        string tenantKind,
        IReadOnlyList<string> audiences,
        IReadOnlyList<string> locations,
        IReadOnlyList<string> typesSupported,
        IReadOnlyList<KeyValuePair<string, ObjectTypeSpec>> objectTypes)
    {
        Service = service;
        TenantKind = tenantKind;
        Audiences = audiences;
        Locations = locations;
        TypesSupported = typesSupported;
        ObjectTypes = objectTypes;
        objectTypeIndex = objectTypes.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
    }

    private readonly Dictionary<string, ObjectTypeSpec> objectTypeIndex;

    /// <summary>The service name.</summary>
    public string Service { get; }

    /// <summary>What the tenant segment identifies (§2.4 rule 1).
    /// <c>organization</c> is an identity organisation, compared with the
    /// selected one directly; every other kind is resolved by the
    /// service.</summary>
    public string TenantKind { get; }

    /// <summary>The service's API audiences.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>The service's API base URIs.</summary>
    public IReadOnlyList<string> Locations { get; }

    /// <summary>RFC 9396 <c>authorization_details_types_supported</c>.</summary>
    public IReadOnlyList<string> TypesSupported { get; }

    /// <summary>The object types, in the order the entry lists them.</summary>
    public IReadOnlyList<KeyValuePair<string, ObjectTypeSpec>> ObjectTypes { get; }

    /// <summary>Whether <paramref name="objectType"/> is registered.</summary>
    public bool HasObjectType(string objectType) => objectTypeIndex.ContainsKey(objectType);

    /// <summary>The registered object type, or an empty spec (which
    /// declares nothing) when it is not registered.</summary>
    public ObjectTypeSpec Spec(string objectType) =>
        objectTypeIndex.TryGetValue(objectType, out var s) ? s : ObjectTypeSpec.Empty;

    /// <summary>Parses and checks one registry entry (§2.8).</summary>
    /// <exception cref="RegistryException">The entry is refused.</exception>
    public static RegistryEntry Parse(JsonNode? node)
    {
        JValue v;
        try
        {
            v = JValue.FromNode(node);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new RegistryException(RegistryStage.Structural, e.Message);
        }

        return Parse(v);
    }

    /// <summary>Parses and checks one registry entry given as JSON text.</summary>
    /// <exception cref="RegistryException">The entry is refused.</exception>
    public static RegistryEntry Parse(string json)
    {
        JValue v;
        try
        {
            v = JValue.Parse(json);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new RegistryException(RegistryStage.Structural, e.Message);
        }

        return Parse(v);
    }

    private static readonly string[] EntryMembers =
    [
        "service", "tenant_kind", "audiences", "locations", "authorization_details_types_supported", "object_types",
    ];

    internal static RegistryEntry Parse(JValue n)
    {
        RequireMembers(n, "the registry entry", EntryMembers, EntryMembers);
        if (!n.Get("service")!.TryString(out var service) || !Grammar.IsServiceName(service))
        {
            throw Structural("service is not a lower-case name");
        }

        if (!n.Get("tenant_kind")!.TryString(out var tenantKind) || !IsTenantKind(tenantKind))
        {
            throw Structural("tenant_kind is not a lower-case hyphenated name");
        }

        var audiences = UniqueStrings(n.Get("audiences")!, "audiences", 1);
        if (audiences.Any(a => a.Length == 0))
        {
            throw Structural("an audience is empty");
        }

        var locations = UniqueStrings(n.Get("locations")!, "locations", 1);
        if (!locations.All(Grammar.IsHttpsLocation))
        {
            throw Structural("a location is not an https URI");
        }

        var types = UniqueStrings(n.Get("authorization_details_types_supported")!, "authorization_details_types_supported", 1);
        foreach (var t in types)
        {
            if (!t.StartsWith(Grammar.TypePrefix, StringComparison.Ordinal) || !Grammar.IsServiceName(t[Grammar.TypePrefix.Length..]))
            {
                throw Structural("a supported type is not " + Grammar.TypePrefix + "<name>");
            }
        }

        var ots = n.Get("object_types")!;
        if (ots.Kind != JKind.Object || ots.Members.Count == 0)
        {
            throw Structural("object_types is not a non-empty object");
        }

        var objectTypes = new List<KeyValuePair<string, ObjectTypeSpec>>();
        foreach (var (name, spec) in ots.Members)
        {
            if (!Grammar.IsObjectType(name))
            {
                throw Structural("object type name '" + name + "' is not dotted lower-case names");
            }

            objectTypes.Add(new(name, ParseObjectType(name, spec)));
        }

        // The cross-member rule: the service's own type is among those it
        // supports, so a token minted from this entry names a type it
        // accepts.
        if (!types.Contains(Grammar.TypePrefix + service, StringComparer.Ordinal))
        {
            throw new RegistryException(
                RegistryStage.CrossMember,
                "authorization_details_types_supported does not list " + Grammar.TypePrefix + service);
        }

        return new RegistryEntry(service, tenantKind, audiences, locations, types, objectTypes);
    }

    private static RegistryException Structural(string message) => new(RegistryStage.Structural, message);

    /// <summary><c>^[a-z][a-z0-9]*(-[a-z0-9]+)*$</c>.</summary>
    private static bool IsTenantKind(string s) =>
        s.Length > 0 && s[0] is >= 'a' and <= 'z' &&
        s.Split('-').All(part => part.Length > 0 && part.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9')));

    private static void RequireMembers(JValue n, string what, string[] required, string[] allowed)
    {
        if (n.Kind != JKind.Object)
        {
            throw Structural(what + " is not an object");
        }

        foreach (var k in n.Members)
        {
            if (!allowed.Contains(k.Key, StringComparer.Ordinal))
            {
                throw Structural(what + " has an unknown member " + k.Key);
            }
        }

        foreach (var k in required)
        {
            if (!n.Has(k))
            {
                throw Structural(what + " lacks the required member " + k);
            }
        }
    }

    private static List<string> UniqueStrings(JValue n, string what, int minItems)
    {
        if (n.Kind != JKind.Array)
        {
            throw Structural(what + " is not an array");
        }

        if (n.Items.Count < minItems)
        {
            throw Structural(what + " has fewer than " + minItems.ToString(System.Globalization.CultureInfo.InvariantCulture) + " items");
        }

        var result = new List<string>();
        foreach (var v in n.Items)
        {
            if (!v.TryString(out var s))
            {
                throw Structural(what + " holds a non-string");
            }

            if (result.Contains(s, StringComparer.Ordinal))
            {
                throw Structural(what + " repeats " + s);
            }

            result.Add(s);
        }

        return result;
    }

    private static readonly string[] ObjectTypeRequired = ["segments", "actions"];
    private static readonly string[] ObjectTypeAllowed = ["segments", "actions", "filters", "limits"];

    private static ObjectTypeSpec ParseObjectType(string name, JValue n)
    {
        var what = "object type " + name;
        RequireMembers(n, what, ObjectTypeRequired, ObjectTypeAllowed);
        var segments = new List<string>();
        foreach (var s in UniqueStrings(n.Get("segments")!, what + ".segments", 0))
        {
            if (!Grammar.IsServiceName(s))
            {
                // A segment name is a `name`.
                throw Structural(what + " has a segment name that is not a lower-case name");
            }

            segments.Add(s);
        }

        var actions = ActionSet.None;
        foreach (var a in UniqueStrings(n.Get("actions")!, what + ".actions", 1))
        {
            // `write` is an input alias, never a route's action (§2.8).
            var act = Grammar.ParseAction(a) ?? throw Structural(what + " declares action '" + a + "', which is not stored");
            actions |= act;
        }

        var filters = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        if (n.Get("filters") is { } f)
        {
            if (f.Kind != JKind.Object || f.Members.Count == 0)
            {
                throw Structural(what + ".filters is not a non-empty object");
            }

            foreach (var (attr, vals) in f.Members)
            {
                if (!Grammar.IsServiceName(attr))
                {
                    throw Structural(what + " declares a filter attribute that is not a lower-case name");
                }

                var values = UniqueStrings(vals, what + ".filters." + attr, 1);
                if (!values.All(Grammar.IsIdentifier))
                {
                    throw Structural(what + " declares a filter value that is not an identifier");
                }

                filters[attr] = values;
            }
        }

        var limits = LimitKinds.None;
        if (n.Get("limits") is { } ln)
        {
            foreach (var l in UniqueStrings(ln, what + ".limits", 0))
            {
                limits |= l switch
                {
                    "expires" => LimitKinds.Expires,
                    "max_amount" => LimitKinds.MaxAmount,
                    "max_requests" => LimitKinds.MaxRequests,
                    _ => throw Structural(what + " declares an unknown limit " + l),
                };
            }
        }

        return new ObjectTypeSpec(segments, actions, filters, limits);
    }

    /// <summary>Whether <paramref name="prefix"/> equals
    /// <paramref name="objectType"/> or is a prefix of it by whole dotted
    /// parts: <c>app</c> of <c>app.secret</c>, never <c>repo</c> of
    /// <c>repo_mirror</c> (§3.2 rule 2).</summary>
    public static bool IsDottedPrefix(string prefix, string objectType) =>
        string.Equals(objectType, prefix, StringComparison.Ordinal) ||
        (objectType.Length > prefix.Length && objectType.StartsWith(prefix, StringComparison.Ordinal) && objectType[prefix.Length] == '.');

    /// <summary>The registered object types an entry with
    /// <paramref name="objectType"/> can cover: every type when it is empty
    /// (a coarse entry), else the type and its registered dotted
    /// extensions.</summary>
    public IReadOnlyList<string> CoveredObjectTypes(string objectType) =>
        ObjectTypes.Select(p => p.Key).Where(name => objectType.Length == 0 || IsDottedPrefix(objectType, name)).ToList();

    /// <summary>The most segments, the tenant included, a resource of a type
    /// the entry can cover has. A pattern longer than this names no such
    /// resource (§2.5).</summary>
    public int MaxPatternSegments(string objectType)
    {
        var result = 0;
        foreach (var name in CoveredObjectTypes(objectType))
        {
            result = Math.Max(result, 1 + Spec(name).Segments.Count);
        }

        return result;
    }

    /// <summary>The values <paramref name="attribute"/> may take in a filter
    /// of an entry for <paramref name="objectType"/>: those its object type
    /// declares, or, for a coarse entry, those any of the service's types
    /// declares. Null when undeclared.</summary>
    public IReadOnlySet<string>? DeclaredFilterValues(string objectType, string attribute)
    {
        var found = false;
        var values = new HashSet<string>(StringComparer.Ordinal);
        IEnumerable<string> types = objectType.Length == 0
            ? CoveredObjectTypes(string.Empty)
            : HasObjectType(objectType) ? [objectType] : [];
        foreach (var name in types)
        {
            if (Spec(name).Filters.TryGetValue(attribute, out var vs))
            {
                found = true;
                values.UnionWith(vs);
            }
        }

        return found ? values : null;
    }

    /// <summary>Whether every route an entry for <paramref name="objectType"/>
    /// can reach enforces <paramref name="limit"/>: every registered type the
    /// entry can cover declares it. For a qualified entry that is its type
    /// and its registered dotted extensions (<c>app</c> reaches
    /// <c>app.secret</c>, §3.2 rule 2); for a coarse entry every type of the
    /// service. A reachable type that ignores the limit would widen it
    /// (§2.7).</summary>
    public bool EnforcesLimit(string objectType, LimitKinds limit)
    {
        if (objectType.Length > 0 && !HasObjectType(objectType))
        {
            return false;
        }

        var types = CoveredObjectTypes(objectType);
        return types.Count > 0 && types.All(name => (Spec(name).Limits & limit) != 0);
    }
}

/// <summary>The registry entries a verifier has loaded, by service name.</summary>
public sealed class Registry
{
    private readonly Dictionary<string, RegistryEntry> services = new(StringComparer.Ordinal);

    /// <summary>Creates a registry of <paramref name="entries"/>.</summary>
    /// <exception cref="RegistryException">Two entries name one service.</exception>
    public Registry(IEnumerable<RegistryEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        foreach (var e in entries)
        {
            Add(e);
        }
    }

    /// <summary>Creates an empty registry.</summary>
    public Registry()
    {
    }

    /// <summary>The number of loaded entries.</summary>
    public int Count => services.Count;

    /// <summary>The loaded service names, sorted.</summary>
    public IReadOnlyList<string> SortedServices => services.Keys.Order(StringComparer.Ordinal).ToList();

    /// <summary>Loads <paramref name="e"/>. Loading two entries for one
    /// service is refused: which of two vocabularies governs would otherwise
    /// depend on load order.</summary>
    /// <exception cref="RegistryException">Already loaded.</exception>
    public void Add(RegistryEntry e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (!services.TryAdd(e.Service, e))
        {
            throw new RegistryException(RegistryStage.CrossMember, "a registry entry for " + e.Service + " is already loaded");
        }
    }

    /// <summary>The entry for <paramref name="service"/>, or null.</summary>
    public RegistryEntry? Lookup(string service) => services.TryGetValue(service, out var e) ? e : null;
}
