// The scope grammar: the compact form and the canonical form of a scope
// entry, without a registry.
//
// The rules are docs/semantics.md §2.1 (the compact form, ABNF per RFC 5234,
// https://www.rfc-editor.org/rfc/rfc5234, case-sensitive) and §2.2 (the
// canonical form, an RFC 9396 authorization details object,
// https://www.rfc-editor.org/rfc/rfc9396). This file checks only what a
// string or an object says on its own: whether a service, object type,
// filter attribute or limit is registered is Canonical's question, because
// it needs the registry.
//
// Everything that does not match is refused with RefusedException; a refused
// string is never read as a coarser one (§2.1), and an unknown member of a
// canonical object is refused rather than dropped, because it may be a
// restriction (§2.2).

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>The eight stored actions (§2.3), as a set. <c>write</c> is an
/// input alias only and is never one of them. The member order is the
/// alphabetical order of the action words, the order of a canonical
/// <c>actions</c> array.</summary>
[Flags]
public enum ActionSet
{
    /// <summary>No action.</summary>
    None = 0,

    /// <summary><c>admin</c>.</summary>
    Admin = 1,

    /// <summary><c>create</c>.</summary>
    Create = 2,

    /// <summary><c>delete</c>.</summary>
    Delete = 4,

    /// <summary><c>pay</c>.</summary>
    Pay = 8,

    /// <summary><c>publish</c>.</summary>
    Publish = 16,

    /// <summary><c>read</c>.</summary>
    Read = 32,

    /// <summary><c>send</c>.</summary>
    Send = 64,

    /// <summary><c>update</c>.</summary>
    Update = 128,
}

/// <summary>A <c>max_amount</c> limit, or the amount a request asks to move
/// (§2.7).</summary>
/// <param name="Value">The amount, in <paramref name="Unit"/>.</param>
/// <param name="Unit">The unit of the value, such as <c>minor</c>.</param>
/// <param name="Currency">A lower-case ISO 4217 code.</param>
public sealed record Amount(long Value, string Unit, string Currency);

/// <summary>The <c>limits</c> member (§2.7). At least one member is present
/// in a parsed one.</summary>
public sealed record Limits
{
    /// <summary><c>max_amount</c>, or null.</summary>
    public Amount? MaxAmount { get; init; }

    /// <summary><c>max_requests</c>, or null.</summary>
    public long? MaxRequests { get; init; }

    /// <summary><c>expires</c>: seconds since the epoch, as a JWT <c>exp</c>; or null.</summary>
    public long? Expires { get; init; }
}

/// <summary>One attribute of a filter and its admitted values (sorted,
/// unique, never empty).</summary>
public sealed class FilterTerm
{
    /// <summary>Creates a term.</summary>
    public FilterTerm(string attribute, IReadOnlyList<string> values)
    {
        Attribute = attribute;
        Values = values;
    }

    /// <summary>The attribute name.</summary>
    public string Attribute { get; }

    /// <summary>The admitted values, sorted.</summary>
    public IReadOnlyList<string> Values { get; }

    internal static bool SameFilters(IReadOnlyList<FilterTerm> a, IReadOnlyList<FilterTerm> b) =>
        a.Count == b.Count && a.Zip(b).All(p =>
            string.Equals(p.First.Attribute, p.Second.Attribute, StringComparison.Ordinal) &&
            p.First.Values.SequenceEqual(p.Second.Values, StringComparer.Ordinal));
}

/// <summary>One scope entry in canonical form (§2.2).</summary>
/// <remarks>Absent members are represented by empty values, which is
/// unambiguous because §2.2 makes an empty <c>actions</c>,
/// <c>resources</c> or <c>filter</c> malformed: an <see cref="Entry"/> this
/// library built never holds an empty one that stands for a present
/// member.</remarks>
public sealed record Entry
{
    private static readonly IReadOnlyList<string> NoStrings = Array.Empty<string>();
    private static readonly IReadOnlyList<FilterTerm> NoTerms = Array.Empty<FilterTerm>();

    /// <summary>The <c>&lt;service&gt;</c> of <c>type</c>.</summary>
    public string Service { get; init; } = string.Empty;

    /// <summary>The stored actions; never empty in a parsed entry.</summary>
    public ActionSet Actions { get; init; }

    /// <summary>The dotted object type; empty when absent.</summary>
    public string ObjectType { get; init; } = string.Empty;

    /// <summary>Resource patterns (§2.5), sorted and unique; empty when
    /// absent, which means every resource of the selected tenant.</summary>
    public IReadOnlyList<string> Resources { get; init; } = NoStrings;

    /// <summary>The filter, sorted by attribute; empty when absent.</summary>
    public IReadOnlyList<FilterTerm> Filter { get; init; } = NoTerms;

    /// <summary>The limits, or null.</summary>
    public Limits? Limits { get; init; }

    /// <summary>The API base URIs, sorted and unique; empty when absent.</summary>
    public IReadOnlyList<string> Locations { get; init; } = NoStrings;

    /// <summary>The <c>request_digest</c> member, null when absent.</summary>
    internal JValue? RequestDigestValue { get; init; }

    /// <summary>The <c>request_digest</c> member as JSON, null when absent.
    /// Its members are not fixed by the semantics; it is compared whole,
    /// under RFC 8785.</summary>
    public JsonNode? RequestDigest => RequestDigestValue?.ToNode();

    /// <summary>The canonical object (§2.2): <c>actions</c> sorted, absent
    /// members absent.</summary>
    public JsonObject ToJsonNode() => (JsonObject)ToJValue().ToNode()!;

    /// <summary>The RFC 8785 serialization of the canonical object.</summary>
    public string CanonicalJson() => Jcs.Canonicalize(ToJValue());

    internal JValue ToJValue()
    {
        var m = new List<KeyValuePair<string, JValue>>
        {
            new("type", JValue.FromString(Grammar.TypePrefix + Service)),
            new("actions", JValue.FromStrings(Grammar.SortedActionWords(Actions))),
        };
        if (ObjectType.Length > 0)
        {
            m.Add(new("object_type", JValue.FromString(ObjectType)));
        }

        if (Resources.Count > 0)
        {
            m.Add(new("resources", JValue.FromStrings(Resources)));
        }

        if (Filter.Count > 0)
        {
            m.Add(new("filter", Grammar.FilterJValue(Filter)));
        }

        if (Limits is not null)
        {
            m.Add(new("limits", Grammar.LimitsJValue(Limits)));
        }

        if (RequestDigestValue is not null)
        {
            m.Add(new("request_digest", RequestDigestValue));
        }

        if (Locations.Count > 0)
        {
            m.Add(new("locations", JValue.FromStrings(Locations)));
        }

        return JValue.FromMembers(m);
    }
}

/// <summary>The compact and canonical forms (§2.1, §2.2).</summary>
public static class Grammar
{
    /// <summary>Every entry's <c>type</c> is this prefix followed by its
    /// service name (§2.2).</summary>
    public const string TypePrefix = "https://metacraft-labs.com/authz/";

    /// <summary>The stored actions in canonical order, with their words.</summary>
    internal static readonly (ActionSet Action, string Word)[] ActionWords =
    [
        (ActionSet.Admin, "admin"),
        (ActionSet.Create, "create"),
        (ActionSet.Delete, "delete"),
        (ActionSet.Pay, "pay"),
        (ActionSet.Publish, "publish"),
        (ActionSet.Read, "read"),
        (ActionSet.Send, "send"),
        (ActionSet.Update, "update"),
    ];

    /// <summary>What the <c>write</c> alias stands for (§2.3).</summary>
    public const ActionSet WriteExpansion = ActionSet.Create | ActionSet.Delete | ActionSet.Update;

    private static readonly string[] KnownMembers =
    [
        "type", "actions", "object_type", "resources", "filter", "limits", "request_digest", "locations",
    ];

    // ---------------------------------------------------------------------
    // Character classes of §2.1
    // ---------------------------------------------------------------------

    /// <summary><c>name = LOWER *( LOWER / DIGIT / "_" )</c> (§2.1).</summary>
    public static bool IsName(string s)
    {
        if (s.Length == 0 || s[0] is < 'a' or > 'z')
        {
            return false;
        }

        foreach (var c in s)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>One or more names joined by <c>.</c>.</summary>
    public static bool IsObjectType(string s) => s.Length > 0 && s.Split('.').All(IsName);

    /// <summary>A service name: a <c>name</c>.</summary>
    public static bool IsServiceName(string s) => IsName(s);

    /// <summary>Whether <paramref name="c"/> is an <c>idchar</c> of §2.1.</summary>
    public static bool IsIdChar(char c) =>
        c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_' or '.';

    /// <summary><c>1*idchar</c>: a tenant, a resource segment that is not
    /// <c>*</c>, a filter value.</summary>
    public static bool IsIdentifier(string s) => s.Length > 0 && s.All(IsIdChar);

    private static bool IsPatternSegment(string s) => s == "*" || IsIdentifier(s);

    /// <summary>Why <paramref name="p"/> is not a resource pattern (§2.1
    /// <c>resource</c>, §2.4 rule 3), or null. A <c>*</c> tenant is its own
    /// reason, so that a canonical object's cross-tenant pattern is reported
    /// as such.</summary>
    internal static RefusalReason? PatternProblem(string p)
    {
        var parts = p.Split('/');
        if (parts[0] == "*")
        {
            return RefusalReason.CrossTenantPattern;
        }

        if (!IsIdentifier(parts[0]))
        {
            return RefusalReason.MalformedEntry;
        }

        for (var i = 1; i < parts.Length; i++)
        {
            if (!IsPatternSegment(parts[i]))
            {
                return RefusalReason.MalformedEntry;
            }
        }

        return null;
    }

    /// <summary>A resource a request names: a tenant and identifier
    /// segments, no <c>*</c>.</summary>
    public static bool IsResource(string r) => r.Split('/').All(IsIdentifier);

    /// <summary>The <c>/</c>-separated segments of a pattern or resource,
    /// tenant first.</summary>
    public static string[] Segments(string pattern) => pattern.Split('/');

    /// <summary>The first segment of a resource or pattern (§2.4 rule 1).</summary>
    public static string TenantOf(string resource)
    {
        var i = resource.IndexOf('/', StringComparison.Ordinal);
        return i < 0 ? resource : resource[..i];
    }

    /// <summary>A stored action word, case-sensitive; null for anything
    /// else, <c>write</c> included.</summary>
    public static ActionSet? ParseAction(string s)
    {
        foreach (var (a, w) in ActionWords)
        {
            if (string.Equals(w, s, StringComparison.Ordinal))
            {
                return a;
            }
        }

        return null;
    }

    /// <summary>An input action word: a stored action, or the <c>write</c>
    /// alias, which expands to <c>create</c>, <c>delete</c> and
    /// <c>update</c> (§2.3). Null when not an action word.</summary>
    public static ActionSet? ExpandAction(string s) =>
        s == "write" ? WriteExpansion : ParseAction(s);

    /// <summary>The word of one stored action.</summary>
    public static string ActionWord(ActionSet single)
    {
        foreach (var (a, w) in ActionWords)
        {
            if (a == single)
            {
                return w;
            }
        }

        throw new ArgumentException("not a single action", nameof(single));
    }

    /// <summary>The <c>actions</c> array of the canonical form: sorted (§2.2).</summary>
    public static IReadOnlyList<string> SortedActionWords(ActionSet actions)
    {
        var r = new List<string>();
        foreach (var (a, w) in ActionWords)
        {
            if ((actions & a) != 0)
            {
                r.Add(w);
            }
        }

        return r;
    }

    // ---------------------------------------------------------------------
    // The compact form (§2.1)
    // ---------------------------------------------------------------------

    private static List<FilterTerm> ParseFilterText(string text)
    {
        // The inside of `[...]`: `attr "=" value *( "|" value )` terms joined
        // by `;`. A repeated attribute or value is refused rather than
        // merged: the canonical filter is an object of unique arrays (§2.2),
        // and a string that cannot be written as one is not silently
        // rewritten into one.
        if (text.Length == 0)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "an empty filter");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<FilterTerm>();
        foreach (var term in text.Split(';'))
        {
            var eq = term.IndexOf('=', StringComparison.Ordinal);
            if (eq < 0)
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a filter term has no '='");
            }

            var attr = term[..eq];
            if (!IsName(attr))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a filter attribute is not a lower-case name");
            }

            if (!seen.Add(attr))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a filter names attribute " + attr + " twice");
            }

            var values = new List<string>();
            foreach (var v in term[(eq + 1)..].Split('|'))
            {
                if (!IsIdentifier(v))
                {
                    throw new RefusedException(RefusalReason.MalformedEntry, "a filter value is not an identifier");
                }

                if (values.Contains(v, StringComparer.Ordinal))
                {
                    throw new RefusedException(RefusalReason.MalformedEntry, "a filter value is repeated");
                }

                values.Add(v);
            }

            values.Sort(StringComparer.Ordinal);
            result.Add(new FilterTerm(attr, values));
        }

        result.Sort((a, b) => string.CompareOrdinal(a.Attribute, b.Attribute));
        return result;
    }

    /// <summary>Parses one compact string into its canonical entry (§2.1,
    /// §2.2), expanding the <c>write</c> alias.</summary>
    /// <exception cref="RefusedException"><see cref="RefusalReason.MalformedEntry"/>
    /// for every string that does not match the grammar exactly: no
    /// whitespace anywhere, no empty part, a tenant that is never
    /// <c>*</c>.</exception>
    public static Entry ParseCompact(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var rest = s;
        IReadOnlyList<FilterTerm> filter = Array.Empty<FilterTerm>();

        // The filter, if any, is the bracketed suffix; the brackets appear
        // nowhere else in the grammar.
        var open = rest.IndexOf('[', StringComparison.Ordinal);
        if (open >= 0)
        {
            if (rest[^1] != ']' || rest.IndexOf(']', StringComparison.Ordinal) != rest.Length - 1 ||
                rest.IndexOf('[', open + 1) >= 0)
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "an unterminated or misplaced filter");
            }

            try
            {
                filter = ParseFilterText(rest[(open + 1)..^1]);
            }
            catch (RefusedException) when (Mutants.On("coverage-040"))
            {
                // The recorded mutation drops a filter it cannot parse.
            }

            rest = rest[..open];
        }
        else if (rest.Contains(']', StringComparison.Ordinal))
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "a ']' without a filter");
        }

        var parts = rest.Split(':');
        if (parts.Length is < 2 or > 3)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "a compact string is service[.type]:action[:resource]");
        }

        var head = parts[0].Split('.');
        if (!IsName(head[0]))
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "the service is not a lower-case name");
        }

        var objectType = string.Empty;
        if (head.Length > 1)
        {
            var ot = string.Join('.', head[1..]);
            if (!IsObjectType(ot))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "the object type is not dotted lower-case names");
            }

            objectType = ot;
        }

        var acts = ExpandAction(parts[1])
            ?? throw new RefusedException(RefusalReason.MalformedEntry, "unknown action '" + parts[1] + "'");
        if (Mutants.On("narrowing-008") && parts[1] == "write")
        {
            acts = ActionSet.None;
        }

        IReadOnlyList<string> resources = Array.Empty<string>();
        if (parts.Length == 3)
        {
            var p = parts[2];
            if (p.Length == 0 || PatternProblem(p) is not null)
            {
                // In a compact string every pattern problem, a `*` tenant
                // included, is a string that does not match the grammar.
                throw new RefusedException(RefusalReason.MalformedEntry, "the resource is not tenant *( '/' segment )");
            }

            resources = [p];
        }

        return new Entry
        {
            Service = head[0],
            ObjectType = objectType,
            Actions = acts,
            Resources = resources,
            Filter = filter,
        };
    }

    /// <summary>The compact spelling of <paramref name="entry"/> with the
    /// single action word <paramref name="action"/> (§2.1): its object type,
    /// its first resource pattern and its filter. An entry with several
    /// patterns has no single compact spelling; use
    /// <see cref="CompactStrings"/> for it.</summary>
    public static string CompactFor(Entry entry, string action)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var sb = new StringBuilder(entry.Service);
        if (entry.ObjectType.Length > 0)
        {
            sb.Append('.').Append(entry.ObjectType);
        }

        sb.Append(':').Append(action);
        if (entry.Resources.Count > 0)
        {
            sb.Append(':').Append(entry.Resources[0]);
        }

        if (entry.Filter.Count > 0)
        {
            sb.Append('[');
            sb.Append(string.Join(';', entry.Filter.Select(t => t.Attribute + "=" + string.Join('|', t.Values))));
            sb.Append(']');
        }

        return sb.ToString();
    }

    /// <summary>The compact strings that denote the entry's actions,
    /// resources and filter, one per action and resource pattern (§2.1 names
    /// one action per string). <c>limits</c>, <c>request_digest</c> and
    /// <c>locations</c> have no compact spelling (§2.2) and are not
    /// represented.</summary>
    public static IReadOnlyList<string> CompactStrings(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var result = new List<string>();
        foreach (var a in SortedActionWords(entry.Actions))
        {
            if (entry.Resources.Count <= 1)
            {
                result.Add(CompactFor(entry, a));
            }
            else
            {
                foreach (var r in entry.Resources)
                {
                    result.Add(CompactFor(entry with { Resources = [r] }, a));
                }
            }
        }

        return result;
    }

    // ---------------------------------------------------------------------
    // The canonical form (§2.2)
    // ---------------------------------------------------------------------

    internal static JValue FilterJValue(IReadOnlyList<FilterTerm> filter) =>
        JValue.FromMembers(filter.Select(t => new KeyValuePair<string, JValue>(t.Attribute, JValue.FromStrings(t.Values))));

    internal static JValue AmountJValue(Amount a) => JValue.FromMembers(
    [
        new("value", JValue.FromInt(a.Value)),
        new("unit", JValue.FromString(a.Unit)),
        new("currency", JValue.FromString(a.Currency)),
    ]);

    internal static JValue LimitsJValue(Limits l)
    {
        var m = new List<KeyValuePair<string, JValue>>();
        if (l.MaxAmount is not null)
        {
            m.Add(new("max_amount", AmountJValue(l.MaxAmount)));
        }

        if (l.MaxRequests is { } mr)
        {
            m.Add(new("max_requests", JValue.FromInt(mr)));
        }

        if (l.Expires is { } ex)
        {
            m.Add(new("expires", JValue.FromInt(ex)));
        }

        return JValue.FromMembers(m);
    }

    /// <summary>A non-empty JSON array of unique strings, sorted.</summary>
    private static List<string> RequireUniqueStrings(JValue n, string what, IComparer<string> order)
    {
        if (n.Kind != JKind.Array)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + " is not an array");
        }

        if (n.Items.Count == 0)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + " is empty; an empty restriction is malformed");
        }

        var result = new List<string>();
        foreach (var v in n.Items)
        {
            if (!v.TryString(out var s))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, what + " holds a non-string");
            }

            if (result.Contains(s, StringComparer.Ordinal))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, what + " repeats " + s);
            }

            result.Add(s);
        }

        result.Sort(order);
        return result;
    }

    private static long RequireInt(JValue n, string what, long minimum)
    {
        if (n.Kind != JKind.Int)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + " is not an integer");
        }

        if (n.IntValue < minimum)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + " is below " + minimum.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        return n.IntValue;
    }

    /// <summary>Parses an amount: <c>{"value", "unit", "currency"}</c>,
    /// nothing else (§2.7).</summary>
    /// <exception cref="RefusedException">Malformed.</exception>
    public static Amount ParseAmount(JsonNode? node, string what) => ParseAmount(JValue.FromNode(node), what);

    internal static Amount ParseAmount(JValue n, string what)
    {
        if (n.Kind != JKind.Object)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + " is not an object");
        }

        foreach (var k in n.Members)
        {
            if (k.Key is not ("value" or "unit" or "currency"))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, what + " has an unknown member " + k.Key);
            }
        }

        foreach (var k in new[] { "value", "unit", "currency" })
        {
            if (!n.Has(k))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, what + " lacks " + k);
            }
        }

        var value = RequireInt(n.Get("value")!, what + ".value", 0);
        if (!n.Get("unit")!.TryString(out var unit) || !IsName(unit))
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + ".unit is not a lower-case name");
        }

        if (!n.Get("currency")!.TryString(out var cur) || cur.Length != 3 || !cur.All(c => c is >= 'a' and <= 'z'))
        {
            throw new RefusedException(RefusalReason.MalformedEntry, what + ".currency is not a lower-case ISO 4217 code");
        }

        return new Amount(value, unit, cur);
    }

    private static Limits ParseLimits(JValue n)
    {
        if (n.Kind != JKind.Object || n.Members.Count == 0)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "limits is not a non-empty object");
        }

        var l = new Limits();
        foreach (var (k, v) in n.Members)
        {
            switch (k)
            {
                case "max_amount":
                    l = l with { MaxAmount = ParseAmount(v, "limits.max_amount") };
                    break;
                case "max_requests":
                    l = l with { MaxRequests = RequireInt(v, "limits.max_requests", 1) };
                    break;
                case "expires":
                    l = l with { Expires = RequireInt(v, "limits.expires", 0) };
                    break;
                default:
                    // An unknown limit is an unknown restriction: dropping it widens.
                    throw new RefusedException(RefusalReason.UnknownMember, "limits carries an unknown member " + k);
            }
        }

        return l;
    }

    private static List<FilterTerm> ParseFilterJson(JValue n)
    {
        if (n.Kind != JKind.Object)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "filter is not an object");
        }

        if (n.Members.Count == 0)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "filter is an empty object");
        }

        var result = new List<FilterTerm>();
        foreach (var (attr, vals) in n.Members)
        {
            if (!IsName(attr))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a filter attribute is not a lower-case name");
            }

            var values = RequireUniqueStrings(vals, "filter." + attr, StringComparer.Ordinal);
            if (!values.All(IsIdentifier))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a filter value is not an identifier");
            }

            result.Add(new FilterTerm(attr, values));
        }

        result.Sort((a, b) => string.CompareOrdinal(a.Attribute, b.Attribute));
        return result;
    }

    /// <summary>Whether <paramref name="s"/> holds one of the ASCII
    /// whitespace characters (space, tab, vertical tab, CR, LF, form
    /// feed).</summary>
    internal static bool HasAsciiWhitespace(string s) =>
        s.AsSpan().IndexOfAny(" \t\v\r\n\f") >= 0;

    /// <summary>Whether <paramref name="l"/> is an https URI with something
    /// after the scheme and no whitespace.</summary>
    internal static bool IsHttpsLocation(string l) =>
        l.StartsWith("https://", StringComparison.Ordinal) && l.Length != "https://".Length && !HasAsciiWhitespace(l);

    /// <summary>Parses one canonical object (§2.2) on its own, without a
    /// registry. A <c>type</c> outside
    /// <c>https://metacraft-labs.com/authz/&lt;name&gt;</c> names no service
    /// and is refused as <see cref="RefusalReason.UnregisteredService"/>;
    /// <c>write</c> among <c>actions</c> is malformed, since it is never
    /// stored (§2.3).</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static Entry ParseCanonical(JsonNode? node)
    {
        JValue v;
        try
        {
            v = JValue.FromNode(node);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, e.Message);
        }

        return ParseCanonical(v);
    }

    internal static Entry ParseCanonical(JValue n)
    {
        if (n.Kind != JKind.Object)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "an entry is not a JSON object");
        }

        foreach (var k in n.Members)
        {
            if (!KnownMembers.Contains(k.Key, StringComparer.Ordinal) && !Mutants.On("coverage-038"))
            {
                throw new RefusedException(RefusalReason.UnknownMember, "an entry carries an unknown member " + k.Key);
            }
        }

        if (n.Get("type") is not { } typeNode || !typeNode.TryString(out var t))
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "an entry has no string type");
        }

        if (!t.StartsWith(TypePrefix, StringComparison.Ordinal) || !IsServiceName(t[TypePrefix.Length..]))
        {
            throw new RefusedException(RefusalReason.UnregisteredService, "type " + t + " names no service");
        }

        var actionsNode = n.Get("actions") ?? throw new RefusedException(RefusalReason.MalformedEntry, "an entry has no actions");
        var actions = ActionSet.None;
        foreach (var a in RequireUniqueStrings(actionsNode, "actions", StringComparer.Ordinal))
        {
            if (a == "write" && Mutants.On("coverage-039"))
            {
                actions |= WriteExpansion;
                continue;
            }

            var act = ParseAction(a) ?? throw new RefusedException(RefusalReason.MalformedEntry, "actions holds '" + a + "', which is not stored");
            actions |= act;
        }

        var objectType = string.Empty;
        if (n.Get("object_type") is { } ot)
        {
            if (!ot.TryString(out var ots) || !IsObjectType(ots))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "object_type is not dotted lower-case names");
            }

            objectType = ots;
        }

        IReadOnlyList<string> resources = Array.Empty<string>();
        if (n.Get("resources") is { } rn)
        {
            var rs = RequireUniqueStrings(rn, "resources", StringComparer.Ordinal);
            foreach (var r in rs)
            {
                if (PatternProblem(r) is { } problem)
                {
                    throw new RefusedException(problem, "resource pattern '" + r + "' is not valid");
                }
            }

            resources = rs;
        }

        IReadOnlyList<FilterTerm> filter = Array.Empty<FilterTerm>();
        if (n.Get("filter") is { } fn)
        {
            filter = ParseFilterJson(fn);
        }

        Limits? limits = null;
        if (n.Get("limits") is { } ln)
        {
            limits = ParseLimits(ln);
        }

        JValue? digest = null;
        if (n.Get("request_digest") is { } d)
        {
            // Its members are not fixed (docs/semantics.md §7): only its
            // presence as a non-empty object is checked, and it is compared
            // whole.
            if (d.Kind != JKind.Object || d.Members.Count == 0)
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "request_digest is not a non-empty object");
            }

            digest = d;
        }

        IReadOnlyList<string> locations = Array.Empty<string>();
        if (n.Get("locations") is { } locs)
        {
            var ls = RequireUniqueStrings(locs, "locations", CodePointOrder.Instance);
            if (!ls.All(IsHttpsLocation))
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "a location is not an https URI");
            }

            locations = ls;
        }

        return new Entry
        {
            Service = t[TypePrefix.Length..],
            Actions = actions,
            ObjectType = objectType,
            Resources = resources,
            Filter = filter,
            Limits = limits,
            RequestDigestValue = digest,
            Locations = locations,
        };
    }

    /// <summary>A JSON string is a compact form, an object a canonical one.</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static Entry ParseEntry(JsonNode? node) => ParseEntry(JValue.FromNode(node));

    internal static Entry ParseEntry(JValue n) =>
        n.TryString(out var s) ? ParseCompact(s) : ParseCanonical(n);
}

/// <summary>Orders strings by Unicode code point, which is the byte order of
/// their UTF-8 encodings and so the order the Nim port sorts them in. It
/// differs from <see cref="StringComparer.Ordinal"/> (UTF-16 code units)
/// only for characters outside the Basic Multilingual Plane.</summary>
internal sealed class CodePointOrder : IComparer<string>
{
    public static readonly CodePointOrder Instance = new();

    public int Compare(string? x, string? y)
    {
        if (x is null || y is null)
        {
            return x is null ? (y is null ? 0 : -1) : 1;
        }

        var i = 0;
        var j = 0;
        while (i < x.Length && j < y.Length)
        {
            var a = CodePointAt(x, i, out var na);
            var b = CodePointAt(y, j, out var nb);
            if (a != b)
            {
                return a < b ? -1 : 1;
            }

            i += na;
            j += nb;
        }

        return (x.Length - i).CompareTo(y.Length - j);
    }

    /// <summary>The code point at <paramref name="i"/> (a lone surrogate as
    /// itself) and how many chars it spans.</summary>
    private static int CodePointAt(string s, int i, out int width)
    {
        if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
        {
            width = 2;
            return char.ConvertToUtf32(s[i], s[i + 1]);
        }

        width = 1;
        return s[i];
    }
}
