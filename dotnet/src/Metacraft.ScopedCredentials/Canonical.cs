// Canonicalizing a credential's entries against the registry
// (docs/semantics.md §2.2, §2.6, §2.7, §2.8).
//
// A token carries its entries as `authorization_details` (canonical objects)
// or as a `scope` claim of space-separated compact strings. Either becomes the
// same set of canonical entries here: each entry checked against the
// registry, and entries that differ only in their actions merged into one
// whose actions are the union (§2.2). The verifier decides on that set only;
// the order of the entries carries no meaning.
//
// Anything unknown is refused, never skipped: an unregistered service or
// object type, an undeclared filter attribute or value, a limit the service
// does not enforce (an ignored limit is a widened one). One refused entry
// refuses the whole credential.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>Canonicalization of entry sets against a registry.</summary>
public static class Canonical
{
    /// <summary>Refuses <paramref name="e"/> unless its service, object
    /// type, filter and limits are registered and declared (§2.2, §2.6,
    /// §2.7).</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static void CheckAgainstRegistry(Registry registry, Entry e)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(e);
        var spec = registry.Lookup(e.Service)
            ?? throw new RefusedException(RefusalReason.UnregisteredService, "no registry entry is loaded for " + e.Service);
        if (e.ObjectType.Length > 0 && !spec.HasObjectType(e.ObjectType))
        {
            throw new RefusedException(RefusalReason.UnregisteredObjectType, e.Service + " registers no object type " + e.ObjectType);
        }

        foreach (var t in e.Filter)
        {
            var declared = spec.DeclaredFilterValues(e.ObjectType, t.Attribute)
                ?? throw new RefusedException(RefusalReason.UndeclaredFilterAttribute, "filter attribute " + t.Attribute + " is not declared");
            foreach (var v in t.Values)
            {
                if (!declared.Contains(v))
                {
                    throw new RefusedException(RefusalReason.UndeclaredFilterValue, "filter value " + v + " of " + t.Attribute + " is not declared");
                }
            }
        }

        if (e.Limits is { } l)
        {
            foreach (var (present, kind, name) in new[]
            {
                (l.Expires is not null, LimitKinds.Expires, "expires"),
                (l.MaxAmount is not null, LimitKinds.MaxAmount, "max_amount"),
                (l.MaxRequests is not null, LimitKinds.MaxRequests, "max_requests"),
            })
            {
                if (present && !spec.EnforcesLimit(e.ObjectType, kind))
                {
                    throw new RefusedException(RefusalReason.UnenforcedLimit, "limit " + name + " is not enforced for this entry");
                }
            }
        }
    }

    /// <summary>Everything about an entry but its actions, as RFC 8785 JSON:
    /// entries with equal keys merge (§2.2).</summary>
    private static string MergeKey(Entry e) => EntryKey(e, withActions: false);

    /// <summary>The RFC 8785 serialization of the whole canonical entry: its
    /// identity, for set comparison and as the key a consumption store
    /// counts it under.</summary>
    /// <exception cref="RefusedException">The entry cannot be serialized.</exception>
    public static string EntryKey(Entry e) => EntryKey(e, withActions: true);

    private static string EntryKey(Entry e, bool withActions)
    {
        ArgumentNullException.ThrowIfNull(e);
        var j = e.ToJValue();
        if (!withActions)
        {
            j = JValue.FromMembers(j.Members.Where(m => m.Key != "actions"));
        }

        try
        {
            return Jcs.Canonicalize(j);
        }
        catch (JcsException err)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, err.Message);
        }
    }

    /// <summary>Merges entries that differ only in their actions (§2.2) and
    /// returns the set in a deterministic order (by RFC 8785 serialization),
    /// since order carries no meaning.</summary>
    /// <exception cref="RefusedException">An entry cannot be serialized.</exception>
    public static IReadOnlyList<Entry> MergeEntries(IEnumerable<Entry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var byKey = new Dictionary<string, Entry>(StringComparer.Ordinal);
        var order = new List<string>();
        foreach (var e in entries)
        {
            var k = MergeKey(e);
            if (byKey.TryGetValue(k, out var existing))
            {
                byKey[k] = existing with { Actions = existing.Actions | e.Actions };
            }
            else
            {
                byKey[k] = e;
                order.Add(k);
            }
        }

        var keyed = order.Select(k => (Key: EntryKey(byKey[k]), Entry: byKey[k])).ToList();

        // A stable sort, by the UTF-8 byte order of the serializations, as
        // the Nim port sorts them.
        return keyed.OrderBy(p => p.Key, CodePointOrder.Instance).Select(p => p.Entry).ToList();
    }

    /// <summary>Checks every entry against the registry and merges the set.</summary>
    /// <exception cref="RefusedException">An entry is refused.</exception>
    public static IReadOnlyList<Entry> CanonicalizeEntries(Registry registry, IEnumerable<Entry> entries)
    {
        var list = entries.ToList();
        foreach (var e in list)
        {
            CheckAgainstRegistry(registry, e);
        }

        return MergeEntries(list);
    }

    /// <summary>The entries of a <c>scope</c> claim: compact strings
    /// separated by single spaces (RFC 6749 §3.3,
    /// https://www.rfc-editor.org/rfc/rfc6749#section-3.3). An empty claim
    /// carries no entry. An empty token (a doubled, leading or trailing
    /// space) is malformed, and a malformed string refuses the claim: it is
    /// never read as coarser (§2.1).</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static IReadOnlyList<Entry> ParseScopeClaim(string scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var result = new List<Entry>();
        if (scope.Length == 0)
        {
            return result;
        }

        foreach (var token in scope.Split(' '))
        {
            if (token.Length == 0)
            {
                throw new RefusedException(RefusalReason.MalformedEntry, "the scope claim has an empty token");
            }

            result.Add(Grammar.ParseCompact(token));
        }

        return result;
    }

    /// <summary>The entries of an <c>authorization_details</c> claim: an
    /// array of canonical objects (RFC 9396 §2).</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static IReadOnlyList<Entry> ParseAuthorizationDetails(JsonNode? node) =>
        ParseAuthorizationDetails(FromNode(node));

    internal static IReadOnlyList<Entry> ParseAuthorizationDetails(JValue n)
    {
        if (n.Kind != JKind.Array)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, "authorization_details is not an array");
        }

        return n.Items.Select(Grammar.ParseCanonical).ToList();
    }

    /// <summary>A JSON string is a <c>scope</c> claim, an array a list of
    /// entries each of which is a compact string or a canonical
    /// object.</summary>
    /// <exception cref="RefusedException">Refused.</exception>
    public static IReadOnlyList<Entry> ParseEntryList(JsonNode? node) => ParseEntryList(FromNode(node));

    internal static IReadOnlyList<Entry> ParseEntryList(JValue n) => n.Kind switch
    {
        JKind.String => ParseScopeClaim(n.Str),
        JKind.Array => n.Items.Select(Grammar.ParseEntry).ToList(),
        _ => throw new RefusedException(RefusalReason.MalformedEntry, "entries are neither a scope claim nor an array"),
    };

    /// <summary>Whether two canonical sets are equal, compared as sets of
    /// RFC 8785 serializations.</summary>
    /// <exception cref="RefusedException">An entry cannot be serialized.</exception>
    public static bool SameEntrySet(IEnumerable<Entry> a, IEnumerable<Entry> b) =>
        new HashSet<string>(a.Select(EntryKey), StringComparer.Ordinal).SetEquals(b.Select(EntryKey));

    private static JValue FromNode(JsonNode? node)
    {
        try
        {
            return JValue.FromNode(node);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new RefusedException(RefusalReason.MalformedEntry, e.Message);
        }
    }
}
