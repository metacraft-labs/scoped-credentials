// Implication, coverage and the request descriptor (docs/semantics.md §2.3
// to §2.7 and §3.1 to §3.4).
//
// Coverage.Decide answers whether a credential's canonical entries cover one
// request descriptor (§3.2). It holds no resource data: it asks the service,
// through ServiceCallbacks, for the attributes a filter names (§2.6) and for
// the organisation that owns a tenant of a kind other than `organization`
// (§2.4 rule 2), and it counts `max_requests` in the consumption store the
// service configured (§2.7).
//
// The Mutants.On(...) branches are the recorded mutations of the corpus's
// coverage vectors (see Mutants.cs); they are constant false in every
// ordinary build.

using System;
using System.Collections.Generic;
using System.Linq;

namespace Metacraft.ScopedCredentials;

/// <summary>Implication between actions (§2.3).</summary>
public static class Implication
{
    /// <summary>Implied by no other action and approved per call (§2.3, §6.1).</summary>
    public const ActionSet HeldActions = ActionSet.Pay | ActionSet.Publish | ActionSet.Send;

    private const ActionSet AllActions = ActionSet.Admin | ActionSet.Create | ActionSet.Delete | ActionSet.Pay |
        ActionSet.Publish | ActionSet.Read | ActionSet.Send | ActionSet.Update;

    /// <summary>The action set together with every action its members imply.</summary>
    public static ActionSet Closure(ActionSet actions)
    {
        var result = actions;
        foreach (var (a, _) in Grammar.ActionWords)
        {
            if ((actions & a) == 0)
            {
                continue;
            }

            switch (a)
            {
                case ActionSet.Read:
                    if (Mutants.On("coverage-011"))
                    {
                        result |= AllActions;
                    }

                    if (Mutants.On("narrowing-006"))
                    {
                        result |= ActionSet.Update;
                    }

                    break;
                case ActionSet.Create:
                case ActionSet.Delete:
                    result |= ActionSet.Read;
                    break;
                case ActionSet.Update:
                    if (!Mutants.On("coverage-012"))
                    {
                        result |= ActionSet.Read;
                    }

                    if (Mutants.On("coverage-031"))
                    {
                        result |= ActionSet.Publish;
                    }

                    break;
                case ActionSet.Admin:
                    if (Mutants.On("coverage-004"))
                    {
                        result |= ActionSet.Read;
                    }
                    else if (Mutants.On("coverage-025"))
                    {
                        result |= ActionSet.Read | ActionSet.Create | ActionSet.Update;
                    }
                    else
                    {
                        result |= ActionSet.Read | ActionSet.Create | ActionSet.Update | ActionSet.Delete;
                    }

                    if (Mutants.On("coverage-028", "narrowing-007"))
                    {
                        result |= ActionSet.Pay;
                    }

                    break;
                case ActionSet.Send:
                    if (!Mutants.On("coverage-030"))
                    {
                        result |= ActionSet.Read;
                    }

                    break;
                default: // Publish, Pay
                    result |= ActionSet.Read;
                    break;
            }
        }

        if ((actions & Grammar.WriteExpansion) == Grammar.WriteExpansion)
        {
            if (Mutants.On("coverage-026"))
            {
                result |= ActionSet.Admin;
            }

            if (Mutants.On("coverage-027"))
            {
                result |= ActionSet.Pay;
            }
        }

        return result;
    }

    /// <summary>Whether the input action word <paramref name="held"/>
    /// implies <paramref name="required"/> (§2.3): every action implies
    /// itself; a held <c>write</c> stands for its expansion; a required
    /// <c>write</c> (an untemplated route that is not safe) is implied by a
    /// set whose closure contains any of <c>create</c>, <c>update</c> or
    /// <c>delete</c>. Null when either word is not an action.</summary>
    public static bool? ImpliesWord(string held, string required)
    {
        if (Grammar.ExpandAction(held) is not { } h)
        {
            return null;
        }

        var c = Closure(h);
        if (required == "write")
        {
            return (c & Grammar.WriteExpansion) != 0;
        }

        return Grammar.ParseAction(required) is { } r ? (c & r) != 0 : null;
    }
}

/// <summary>Resource patterns (§2.5).</summary>
public static class Patterns
{
    /// <summary>Whether <paramref name="pattern"/> matches
    /// <paramref name="resource"/>: no more segments, and each segment equal
    /// or <c>*</c>, which matches exactly one non-empty segment
    /// (§2.5).</summary>
    public static bool Matches(string pattern, string resource)
    {
        var p = Grammar.Segments(pattern);
        var r = Grammar.Segments(resource);
        if (Mutants.On("coverage-013"))
        {
            return p[0] == r[0];
        }

        if (Mutants.On("coverage-010") && p.Length >= r.Length)
        {
            return false;
        }

        if (Mutants.On("coverage-015") && p.Length < 2)
        {
            return false;
        }

        if (Mutants.On("coverage-017") && p.Length != r.Length)
        {
            return false;
        }

        var n = p.Length;
        if (p.Length > r.Length)
        {
            if (Mutants.On("coverage-019") && p.Length == r.Length + 1 && p[^1] == "*")
            {
                n = r.Length;
            }
            else if (Mutants.On("coverage-014", "coverage-016"))
            {
                n = r.Length;
            }
            else if (Mutants.On("differential-trailing-star") && p[^1] == "*" && p.Length - 1 <= r.Length)
            {
                // The differential test's falsifying mutation: a trailing
                // `*` matches any depth, none included.
                n = p.Length - 1;
            }
            else
            {
                return false;
            }
        }

        for (var i = 0; i < n; i++)
        {
            if (p[i] == "*" && !Mutants.On("coverage-018"))
            {
                if (Mutants.On("coverage-020") && i != r.Length - 1)
                {
                    return false;
                }

                if (r[i].Length == 0)
                {
                    return false;
                }
            }
            else if (p[i] != r[i])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Whether every resource <paramref name="child"/> matches is
    /// matched by <paramref name="parent"/> (§3.5): a <c>*</c> in the child
    /// is matched only by a <c>*</c> in the parent at the same position or by
    /// a shorter parent.</summary>
    public static bool CoversPattern(string parent, string child)
    {
        var p = Grammar.Segments(parent);
        var c = Grammar.Segments(child);
        if (Mutants.On("narrowing-009"))
        {
            return parent == child;
        }

        if (Mutants.On("narrowing-010"))
        {
            return p[0] == c[0];
        }

        if (Mutants.On("narrowing-014"))
        {
            for (var i = 0; i < c.Length; i++)
            {
                if (c[i] == "*" && (i >= p.Length || p[i] != "*"))
                {
                    return false;
                }
            }
        }

        if (p.Length > c.Length)
        {
            return false;
        }

        var start = Mutants.On("narrowing-017") ? 1 : 0;
        for (var i = start; i < p.Length; i++)
        {
            if (p[i] == "*" && !Mutants.On("narrowing-011"))
            {
                if (Mutants.On("narrowing-015") && i != c.Length - 1)
                {
                    return false;
                }
            }
            else if (c[i] == "*")
            {
                if (!Mutants.On("narrowing-012"))
                {
                    return false;
                }
            }
            else if (p[i] != c[i])
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>The action of a route without a template (§3.1): <c>read</c>
/// for a safe HTTP method, <c>write</c> otherwise.</summary>
public enum MethodAction
{
    /// <summary>A safe method.</summary>
    Read,

    /// <summary>Any other method.</summary>
    Write,
}

/// <summary>What one request needs (§3.1). Build it with
/// <see cref="RouteTemplate.Describe"/> from a route template, or with
/// <see cref="Templated"/> / <see cref="Untemplated"/>.</summary>
public sealed record RequestDescriptor
{
    private RequestDescriptor()
    {
    }

    /// <summary>The service.</summary>
    public string Service { get; init; } = string.Empty;

    /// <summary>Whether the route declares a template.</summary>
    public bool IsTemplated { get; init; }

    /// <summary>The object type; templated only.</summary>
    public string ObjectType { get; init; } = string.Empty;

    /// <summary>The single action; templated only.</summary>
    public ActionSet Action { get; init; }

    /// <summary>The method action; untemplated only.</summary>
    public MethodAction MethodAction { get; init; }

    /// <summary>Templated: at least one resource, each a tenant and
    /// identifier segments. Untemplated: none.</summary>
    public IReadOnlyList<string> Resources { get; init; } = Array.Empty<string>();

    /// <summary>A list or search over the collection <c>Resources[0]</c>
    /// names: a filtered entry covers it, and the service returns only the
    /// items that match (§2.6).</summary>
    public bool Listing { get; init; }

    /// <summary>The amount a <c>pay</c> request moves, if any.</summary>
    public Amount? Amount { get; init; }

    /// <summary>The service's digest of this request, compared with a
    /// single-use entry's <c>request_digest</c> under RFC 8785; null when the
    /// service computes none.</summary>
    public System.Text.Json.Nodes.JsonObject? RequestDigest
    {
        get => (System.Text.Json.Nodes.JsonObject?)RequestDigestValue?.ToNode();
        init => RequestDigestValue = value is null ? null : JValue.FromNode(value);
    }

    internal JValue? RequestDigestValue { get; init; }

    /// <summary>The descriptor of a templated route.</summary>
    public static RequestDescriptor Templated(
        string service, string objectType, ActionSet action, IEnumerable<string> resources, bool listing = false) =>
        new()
        {
            Service = service,
            IsTemplated = true,
            ObjectType = objectType,
            Action = action,
            Resources = resources.ToList(),
            Listing = listing,
        };

    /// <summary>The descriptor of a route without a template.</summary>
    public static RequestDescriptor Untemplated(string service, MethodAction methodAction) =>
        new() { Service = service, IsTemplated = false, MethodAction = methodAction };
}

/// <summary>Which value of an attribute a filter is evaluated on.</summary>
public enum FilterPhase
{
    /// <summary>The resource's attribute as stored now.</summary>
    Current,

    /// <summary>The value the <c>update</c> being decided would write.</summary>
    AfterUpdate,
}

/// <summary>Reads one attribute of one resource from the service's own
/// records. Null when the service cannot determine it, which never matches a
/// filter (§2.6). For <see cref="FilterPhase.AfterUpdate"/> an attribute the
/// update leaves unchanged answers its current value. An exception is read as
/// "cannot determine".</summary>
public delegate string? AttributeReader(string resource, string attribute, FilterPhase phase);

/// <summary>The identity organisation that owns <paramref name="tenant"/>, a
/// tenant of <paramref name="tenantKind"/> other than <c>organization</c>,
/// from the service's own records (§2.4 rules 2 and 4). Null when the
/// service does not know it, so nothing covers it. An exception is read as
/// "does not know".</summary>
public delegate string? TenantResolver(string tenantKind, string tenant);

/// <summary>What the verifier asks of the service.</summary>
public sealed record ServiceCallbacks
{
    /// <summary>Null: no attribute is determinable.</summary>
    public AttributeReader? ReadAttribute { get; init; }

    /// <summary>Null: only <c>organization</c> tenants resolve.</summary>
    public TenantResolver? ResolveTenant { get; init; }
}

/// <summary>What one coverage decision is made against.</summary>
public sealed record CoverageContext
{
    /// <summary>The loaded registry.</summary>
    public required Registry Registry { get; init; }

    /// <summary>The one organisation the request acts for.</summary>
    public required string SelectedOrganization { get; init; }

    /// <summary>The service's callbacks.</summary>
    public ServiceCallbacks Callbacks { get; init; } = new();

    /// <summary>The consumption store; null when the service configured none.</summary>
    public IConsumptionStore? Store { get; init; }

    /// <summary>The credential's <c>jti</c>, which <c>max_requests</c> counts against.</summary>
    public string CredentialId { get; init; } = string.Empty;

    /// <summary>The last instant the verifier accepts the credential
    /// (seconds since the epoch).</summary>
    public long CredentialExpiresAt { get; init; } = long.MaxValue;

    /// <summary>Seconds since the epoch.</summary>
    public long Now { get; init; }
}

/// <summary>The kind of a coverage decision.</summary>
public enum DecisionKind
{
    /// <summary>An entry covers the request.</summary>
    Covered,

    /// <summary>No entry covers it; answer with the §6.1 refusal.</summary>
    InsufficientScope,

    /// <summary>Refused for another reason (<see cref="Decision.Refusal"/>).</summary>
    Refused,
}

/// <summary>A coverage decision.</summary>
public sealed record Decision
{
    /// <summary>The request decided.</summary>
    public required RequestDescriptor Request { get; init; }

    /// <summary>The kind.</summary>
    public required DecisionKind Kind { get; init; }

    /// <summary>Covered: the entry that covered the request.</summary>
    public Entry? MatchedEntry { get; init; }

    /// <summary>Covered listing: null when an unfiltered entry covers it, so
    /// every item is visible; otherwise the filters of every covering entry,
    /// an item being visible when it matches any of them.</summary>
    public IReadOnlyList<IReadOnlyList<FilterTerm>>? ListingFilters { get; init; }

    /// <summary>Insufficient scope: the smallest entry that covers the
    /// request (§6.1), when the descriptor names one resource of the selected
    /// organisation; null otherwise (several resources, no template, or
    /// another tenant).</summary>
    public Entry? RequiredEntry { get; init; }

    /// <summary>Insufficient scope: the action is <c>pay</c>, <c>send</c> or
    /// <c>publish</c>.</summary>
    public bool ApprovalPerCall { get; init; }

    /// <summary>Insufficient scope: sorted attribute names whose filter the
    /// resource failed, when a filter refused it; never their values.</summary>
    public IReadOnlyList<string> FilterMismatch { get; init; } = Array.Empty<string>();

    /// <summary>Refused: why.</summary>
    public Refusal? Refusal { get; init; }

    /// <summary>The compact string of <see cref="RequiredEntry"/>, or null.</summary>
    public string? RequiredScope =>
        Kind == DecisionKind.InsufficientScope && RequiredEntry is not null
            ? Grammar.CompactFor(RequiredEntry, Grammar.ActionWord(Request.Action))
            : null;
}

/// <summary>The coverage decision (§3.2).</summary>
public static class Coverage
{
    private enum Verdict
    {
        No, // A rule other than the filter or a count fails.
        Filter, // Rules 1 to 4 hold and the filter refuses.
        Covers,
        Exhausted, // `max_requests` is used up.
        NeedsStore, // `max_requests` and no store.
        StoreDown,
    }

    private static bool TenantResolves(CoverageContext ctx, string tenantKind, string resource)
    {
        // §2.4 rule 2: an `organization` tenant is compared with the selected
        // organisation directly; any other kind is resolved by the service.
        var tenant = Grammar.TenantOf(resource);
        if (tenantKind == RegistryEntry.OrganizationTenantKind)
        {
            return tenant == ctx.SelectedOrganization;
        }

        if (ctx.Callbacks.ResolveTenant is not { } resolve || tenantKind.Length == 0)
        {
            return false;
        }

        string? owner;
        try
        {
            owner = resolve(tenantKind, tenant);
        }
#pragma warning disable CA1031 // A failing callback is an unknown owner: nothing covers it.
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }

        return owner is not null && owner == ctx.SelectedOrganization;
    }

    private static List<string> FilterMismatch(CoverageContext ctx, IReadOnlyList<FilterTerm> filter, string resource, FilterPhase phase)
    {
        var result = new List<string>();
        foreach (var t in filter)
        {
            string? v = null;
            if (ctx.Callbacks.ReadAttribute is { } read)
            {
                try
                {
                    v = read(resource, t.Attribute, phase);
                }
#pragma warning disable CA1031 // A failing callback cannot determine the attribute, which never matches.
                catch (Exception)
#pragma warning restore CA1031
                {
                    v = null;
                }
            }

            if (v is null || !t.Values.Contains(v, StringComparer.Ordinal))
            {
                result.Add(t.Attribute);
            }
        }

        return result;
    }

    internal static bool SameJson(JValue a, JValue b)
    {
        try
        {
            return Jcs.Canonicalize(a) == Jcs.Canonicalize(b);
        }
        catch (JcsException)
        {
            return false;
        }
    }

    private static (Verdict Verdict, List<string> Mismatch) Evaluate(
        CoverageContext ctx, string tenantKind, Entry e, RequestDescriptor r, bool consume)
    {
        var no = (Verdict.No, new List<string>());

        // Rule 1: the entry names the request's service.
        if (e.Service != r.Service && !Mutants.On("coverage-024"))
        {
            return no;
        }

        // Rule 2: the object type is absent, equal, or a dotted prefix.
        if (!r.IsTemplated)
        {
            if (e.ObjectType.Length > 0 && !Mutants.On("coverage-006", "coverage-008"))
            {
                return no;
            }
        }
        else if (Mutants.On("coverage-023") && e.Resources.Count > 0)
        {
            // The recorded mutation skips rule 2 for an entry with resources.
        }
        else if (Mutants.On("coverage-009"))
        {
            if (e.ObjectType != r.ObjectType)
            {
                return no;
            }
        }
        else if (Mutants.On("coverage-021"))
        {
            if (e.ObjectType.Length > 0 && e.ObjectType != r.ObjectType)
            {
                return no;
            }
        }
        else if (Mutants.On("coverage-022"))
        {
            if (e.ObjectType.Length > 0 && !RegistryEntry.IsDottedPrefix(e.ObjectType, r.ObjectType) &&
                !RegistryEntry.IsDottedPrefix(r.ObjectType, e.ObjectType))
            {
                return no;
            }
        }
        else if (Mutants.On("coverage-042"))
        {
            if (!r.ObjectType.StartsWith(e.ObjectType, StringComparison.Ordinal))
            {
                return no;
            }
        }
        else if (e.ObjectType.Length > 0 && !RegistryEntry.IsDottedPrefix(e.ObjectType, r.ObjectType))
        {
            return no;
        }

        // Rule 3: the action is in the closure of the entry's actions.
        var c = Implication.Closure(e.Actions);
        if (r.IsTemplated)
        {
            if (Mutants.On("coverage-029") && r.Action == ActionSet.Pay)
            {
                return no;
            }

            var coarseAll = Mutants.On("coverage-041") && e.ObjectType.Length == 0 && e.Resources.Count == 0;
            if ((c & r.Action) == 0 && !coarseAll)
            {
                return no;
            }
        }
        else
        {
            if (Mutants.On("coverage-001"))
            {
                return no;
            }

            var methodAction = Mutants.On("coverage-005") ? MethodAction.Read : r.MethodAction;
            if (methodAction == MethodAction.Read)
            {
                if ((c & ActionSet.Read) == 0)
                {
                    return no;
                }
            }
            else
            {
                if (Mutants.On("coverage-002"))
                {
                    return no;
                }

                if (Mutants.On("coverage-003"))
                {
                    if ((c & Grammar.WriteExpansion) != Grammar.WriteExpansion)
                    {
                        return no;
                    }
                }
                else if ((c & Grammar.WriteExpansion) == 0)
                {
                    return no;
                }
            }
        }

        // Rule 4: the resources, each in the selected tenant.
        if (Mutants.On("coverage-032") && r.IsTemplated && r.Resources.Count > 1)
        {
            return no;
        }

        foreach (var res in r.Resources)
        {
            if (!TenantResolves(ctx, tenantKind, res))
            {
                return no;
            }
        }

        if (e.Resources.Count > 0)
        {
            if (r.Resources.Count == 0 && !Mutants.On("coverage-006", "coverage-007"))
            {
                return no;
            }

            foreach (var res in r.Resources)
            {
                if (!e.Resources.Any(p => Patterns.Matches(p, res)))
                {
                    return no;
                }
            }
        }

        // A single-use entry covers only the request it was approved for.
        if (e.RequestDigestValue is not null &&
            (r.RequestDigestValue is null || !SameJson(e.RequestDigestValue, r.RequestDigestValue)))
        {
            return no;
        }

        // Rule 5: the filter, evaluated by the service.
        if (e.Filter.Count > 0)
        {
            if (!r.IsTemplated)
            {
                // No resource to evaluate the filter on: covering would
                // ignore it, and a filter only narrows.
                return no;
            }

            if (!r.Listing)
            {
                var mismatch = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var res in r.Resources)
                {
                    mismatch.UnionWith(FilterMismatch(ctx, e.Filter, res, FilterPhase.Current));
                    if (r.Action == ActionSet.Update)
                    {
                        // Guarded both ways: before and after the change (§2.6).
                        mismatch.UnionWith(FilterMismatch(ctx, e.Filter, res, FilterPhase.AfterUpdate));
                    }
                }

                if (mismatch.Count > 0)
                {
                    return (Verdict.Filter, mismatch.ToList());
                }
            }
        }

        // Rule 6: the limits.
        if (e.Limits is { } l)
        {
            if (l.Expires is { } expires && ctx.Now >= expires)
            {
                return no;
            }

            if (l.MaxAmount is { } m)
            {
                if (r.Amount is not { } a)
                {
                    return no;
                }

                if (a.Unit != m.Unit || a.Currency != m.Currency || a.Value > m.Value)
                {
                    return no;
                }
            }

            if (l.MaxRequests is { } maxRequests && consume)
            {
                if (ctx.Store is not { } store)
                {
                    return (Verdict.NeedsStore, new List<string>());
                }

                string key;
                try
                {
                    key = Canonical.EntryKey(e);
                }
                catch (RefusedException)
                {
                    return no;
                }

                ConsumeResult answer;
                try
                {
                    answer = store.TryConsume(ctx.CredentialId, key, maxRequests, ctx.CredentialExpiresAt, ctx.Now);
                }
#pragma warning disable CA1031 // A store that throws has not answered, which refuses.
                catch (Exception)
#pragma warning restore CA1031
                {
                    answer = ConsumeResult.Unavailable;
                }

                switch (answer)
                {
                    case ConsumeResult.Consumed:
                        break;
                    case ConsumeResult.Exhausted:
                        return (Verdict.Exhausted, new List<string>());
                    default:
                        return (Verdict.StoreDown, new List<string>());
                }
            }
        }

        return (Verdict.Covers, new List<string>());
    }

    private static string EntryKeyOrEmpty(Entry e)
    {
        try
        {
            return Canonical.EntryKey(e);
        }
        catch (RefusedException)
        {
            return string.Empty;
        }
    }

    private static Decision Insufficient(CoverageContext ctx, string tenantKind, RequestDescriptor r, IEnumerable<string> mismatch)
    {
        var approval = false;
        Entry? required = null;
        if (r.IsTemplated)
        {
            approval = (r.Action & Implication.HeldActions) != 0;
            if (r.Resources.Count == 1 && TenantResolves(ctx, tenantKind, r.Resources[0]))
            {
                required = new Entry
                {
                    Service = r.Service,
                    Actions = r.Action,
                    ObjectType = r.ObjectType,
                    Resources = [r.Resources[0]],
                };
            }
        }

        return new Decision
        {
            Request = r,
            Kind = DecisionKind.InsufficientScope,
            ApprovalPerCall = approval,
            RequiredEntry = required,
            FilterMismatch = mismatch.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
        };
    }

    private static bool HasMaxRequests(Entry e) => e.Limits?.MaxRequests is not null;

    /// <summary>Whether the canonical <paramref name="entries"/> cover
    /// <paramref name="r"/> (§3.2). A credential covers a request when one of
    /// its entries does on its own; nothing else in the credential is
    /// consulted. Entries without <c>max_requests</c> are tried first, so a
    /// call that an unlimited entry covers consumes nothing. Never
    /// throws.</summary>
    public static Decision Decide(CoverageContext ctx, IReadOnlyList<Entry> entries, RequestDescriptor r)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(r);
        var tenantKind = ctx.Registry.Lookup(r.Service)?.TenantKind ?? string.Empty;
        var ordered = entries.Where(e => !HasMaxRequests(e)).Concat(entries.Where(HasMaxRequests)).ToList();
        if (Mutants.On("coverage-034") && entries.Count > 0)
        {
            ordered = [entries[0]];
        }

        if (Mutants.On("coverage-035") && entries.Count == 0)
        {
            return new Decision { Request = r, Kind = DecisionKind.Covered };
        }

        if (Mutants.On("coverage-033") && r.Resources.Count > 1)
        {
            var all = true;
            foreach (var res in r.Resources)
            {
                var one = r with { Resources = [res] };
                var any = false;
                foreach (var e in ordered)
                {
                    if (Evaluate(ctx, tenantKind, e, one, consume: false).Verdict == Verdict.Covers)
                    {
                        any = true;
                    }
                }

                all = all && any;
            }

            if (all && ordered.Count > 0)
            {
                return new Decision { Request = r, Kind = DecisionKind.Covered, MatchedEntry = ordered[0] };
            }
        }

        var mismatch = new HashSet<string>(StringComparer.Ordinal);
        var needsStore = false;
        var storeDown = false;
        foreach (var e in ordered)
        {
            var (verdict, entryMismatch) = Evaluate(ctx, tenantKind, e, r, consume: true);
            switch (verdict)
            {
                case Verdict.Covers:
                    IReadOnlyList<IReadOnlyList<FilterTerm>>? listingFilters = null;
                    if (r.Listing)
                    {
                        var filters = new List<IReadOnlyList<FilterTerm>>();
                        var unfiltered = false;
                        foreach (var other in ordered)
                        {
                            // Another entry with `max_requests` is left out:
                            // judging it without consuming cannot tell whether
                            // its count is used up, and an exhausted entry must
                            // not widen what the listing shows. The entry that
                            // covered (and consumed) is always included.
                            if (HasMaxRequests(other) && EntryKeyOrEmpty(other) != EntryKeyOrEmpty(e))
                            {
                                continue;
                            }

                            if (Evaluate(ctx, tenantKind, other, r, consume: false).Verdict == Verdict.Covers)
                            {
                                if (other.Filter.Count == 0)
                                {
                                    unfiltered = true;
                                }
                                else
                                {
                                    filters.Add(other.Filter);
                                }
                            }
                        }

                        if (!unfiltered)
                        {
                            listingFilters = filters;
                        }
                    }

                    return new Decision { Request = r, Kind = DecisionKind.Covered, MatchedEntry = e, ListingFilters = listingFilters };
                case Verdict.Filter:
                    mismatch.UnionWith(entryMismatch);
                    break;
                case Verdict.NeedsStore:
                    needsStore = true;
                    break;
                case Verdict.StoreDown:
                    storeDown = true;
                    break;
                default:
                    break;
            }
        }

        if (storeDown)
        {
            return new Decision
            {
                Request = r,
                Kind = DecisionKind.Refused,
                Refusal = new Refusal(RefusalReason.ConsumptionStoreUnavailable, "the consumption store did not answer"),
            };
        }

        if (needsStore)
        {
            return new Decision
            {
                Request = r,
                Kind = DecisionKind.Refused,
                Refusal = new Refusal(
                    RefusalReason.NoConsumptionStore,
                    "an entry with max_requests would cover the request, and no consumption store is configured"),
            };
        }

        return Insufficient(ctx, tenantKind, r, mismatch);
    }

    /// <summary>Whether a listing that <paramref name="d"/> covered may
    /// return <paramref name="item"/> (§2.6): every item of the collection
    /// when an unfiltered entry covered it, else the items that match one
    /// covering entry's filter.</summary>
    public static bool ItemVisible(CoverageContext ctx, Decision d, string item)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        ArgumentNullException.ThrowIfNull(d);
        if (d.Kind != DecisionKind.Covered)
        {
            return false;
        }

        if (d.ListingFilters is null)
        {
            return true;
        }

        return d.ListingFilters.Any(f => FilterMismatch(ctx, f, item, FilterPhase.Current).Count == 0);
    }

    /// <summary><see cref="Decide"/> on entries not yet canonicalized: they
    /// are checked against the registry and merged first, and a refused
    /// entry refuses the credential (§2.2). A credential validated by the
    /// verifier is already canonical. Never throws.</summary>
    public static Decision DecideClaim(CoverageContext ctx, IEnumerable<Entry> entries, RequestDescriptor r)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        ArgumentNullException.ThrowIfNull(entries);
        try
        {
            var mutated = new List<Entry>();
            foreach (var e in entries)
            {
                if (Mutants.On("coverage-036") && ctx.Registry.Lookup(e.Service) is null)
                {
                    continue;
                }

                if (Mutants.On("coverage-037") && e.ObjectType.Length > 0 &&
                    ctx.Registry.Lookup(e.Service) is { } svc && !svc.HasObjectType(e.ObjectType))
                {
                    continue;
                }

                mutated.Add(e);
            }

            return Decide(ctx, Canonical.CanonicalizeEntries(ctx.Registry, mutated), r);
        }
        catch (RefusedException err)
        {
            return new Decision { Request = r, Kind = DecisionKind.Refused, Refusal = err.Refusal };
        }
    }
}
