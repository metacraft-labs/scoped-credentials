// Narrowing (docs/semantics.md §3.5): whether a requested child entry set is
// a subset of its parent's, naming every child entry that is not. It never
// answers with an intersection, because a caller who receives less than it
// asked for without being told cannot tell a narrowing it chose from one
// imposed on it.
//
// The Mutants.On(...) branches are the recorded mutations of the corpus's
// narrowing vectors (see Mutants.cs); they are constant false in every
// ordinary build.

using System;
using System.Collections.Generic;
using System.Linq;

namespace Metacraft.ScopedCredentials;

/// <summary>The outcome of a narrowing check.</summary>
public sealed record NarrowingResult
{
    /// <summary>Whether the child is a subset.</summary>
    public required bool IsSubset { get; init; }

    /// <summary>When not a subset: why.</summary>
    public Refusal? Refusal { get; init; }

    /// <summary>For <c>not_subset</c>: every child entry, in canonical form,
    /// that no single parent entry covers, and only those.</summary>
    public IReadOnlyList<Entry> Uncovered { get; init; } = Array.Empty<Entry>();
}

/// <summary>The narrowing check (§3.5).</summary>
public static class Narrowing
{
    private static bool LimitsNoLooser(Limits? p, Limits? c)
    {
        // Each limit the parent carries, the child carries too and no looser.
        if (Mutants.On("narrowing-026"))
        {
            return true;
        }

        if (Mutants.On("narrowing-025"))
        {
            return Equals(p, c);
        }

        if (Mutants.On("narrowing-031") && c is not null)
        {
            var pl0 = p ?? new Limits();
            if ((c.MaxAmount is not null && pl0.MaxAmount is null) ||
                (c.MaxRequests is not null && pl0.MaxRequests is null) ||
                (c.Expires is not null && pl0.Expires is null))
            {
                return false;
            }
        }

        if (p is null)
        {
            return true;
        }

        var cl = c ?? new Limits();
        if (p.MaxRequests is { } pmr)
        {
            if (cl.MaxRequests is not { } cmr)
            {
                if (!Mutants.On("narrowing-027"))
                {
                    return false;
                }
            }
            else if (cmr > pmr)
            {
                return false;
            }
        }

        if (p.MaxAmount is { } pa && !Mutants.On("narrowing-029"))
        {
            if (cl.MaxAmount is not { } ca)
            {
                if (!Mutants.On("narrowing-027"))
                {
                    return false;
                }
            }
            else
            {
                if (!Mutants.On("narrowing-030") && (pa.Unit != ca.Unit || pa.Currency != ca.Currency))
                {
                    return false;
                }

                if (Mutants.On("narrowing-028"))
                {
                    if (ca.Value != pa.Value)
                    {
                        return false;
                    }
                }
                else if (ca.Value > pa.Value)
                {
                    return false;
                }
            }
        }

        if (p.Expires is { } pe)
        {
            if (cl.Expires is not { } ce)
            {
                if (!Mutants.On("narrowing-027"))
                {
                    return false;
                }
            }
            else if (ce > pe)
            {
                return false;
            }
        }

        return true;
    }

    private static bool FilterNoWider(IReadOnlyList<FilterTerm> p, IReadOnlyList<FilterTerm> c)
    {
        // The parent's filter is absent, or the child's names each of its
        // attributes with a subset of its values; the child may add
        // attributes.
        if (Mutants.On("narrowing-020"))
        {
            return FilterTerm.SameFilters(p, c);
        }

        if (p.Count == 0)
        {
            return !(Mutants.On("narrowing-024") && c.Count > 0);
        }

        if (c.Count == 0)
        {
            return Mutants.On("narrowing-021");
        }

        if (Mutants.On("narrowing-023") && p.Count != c.Count)
        {
            return false;
        }

        foreach (var pt in p)
        {
            var found = false;
            foreach (var ct in c)
            {
                if (ct.Attribute == pt.Attribute)
                {
                    found = true;
                    if (!Mutants.On("narrowing-022") && ct.Values.Any(v => !pt.Values.Contains(v, StringComparer.Ordinal)))
                    {
                        return false;
                    }
                }
            }

            if (!found)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Whether parent entry <paramref name="p"/> covers child entry
    /// <paramref name="c"/> on its own (§3.5).</summary>
    public static bool EntryCoversEntry(Entry p, Entry c)
    {
        ArgumentNullException.ThrowIfNull(p);
        ArgumentNullException.ThrowIfNull(c);
        if (p.Service != c.Service && !Mutants.On("narrowing-016"))
        {
            return false;
        }

        if (Mutants.On("narrowing-002") && p.ObjectType.Length == 0 && c.ObjectType.Length > 0)
        {
            return false;
        }

        if (Mutants.On("narrowing-018"))
        {
            if (p.ObjectType != c.ObjectType)
            {
                return false;
            }
        }
        else if (Mutants.On("narrowing-019"))
        {
            if (p.ObjectType.Length > 0 && !RegistryEntry.IsDottedPrefix(p.ObjectType, c.ObjectType) &&
                !(c.ObjectType.Length > 0 && RegistryEntry.IsDottedPrefix(c.ObjectType, p.ObjectType)))
            {
                return false;
            }
        }
        else if (p.ObjectType.Length > 0 && !RegistryEntry.IsDottedPrefix(p.ObjectType, c.ObjectType))
        {
            return false;
        }

        var pc = Mutants.On("narrowing-005") ? p.Actions : Implication.Closure(p.Actions);
        if ((c.Actions & ~pc) != 0)
        {
            return false;
        }

        if (p.Resources.Count > 0)
        {
            if (c.Resources.Count == 0 && !Mutants.On("narrowing-004"))
            {
                return false;
            }

            foreach (var cp in c.Resources)
            {
                if (Mutants.On("narrowing-013") && Grammar.Segments(cp).Contains("*"))
                {
                    return false;
                }

                if (!p.Resources.Any(pp => Patterns.CoversPattern(pp, cp)))
                {
                    return false;
                }
            }
        }

        if (!FilterNoWider(p.Filter, c.Filter))
        {
            return false;
        }

        if (!LimitsNoLooser(p.Limits, c.Limits))
        {
            return false;
        }

        if (p.RequestDigestValue is not null &&
            (c.RequestDigestValue is null || !Coverage.SameJson(p.RequestDigestValue, c.RequestDigestValue)))
        {
            return false;
        }

        if (p.Locations.Count > 0)
        {
            if (c.Locations.Count == 0)
            {
                return false;
            }

            if (c.Locations.Any(l => !p.Locations.Contains(l, StringComparer.Ordinal)))
            {
                return false;
            }
        }

        return true;
    }

    private static void CheckChildAgainstRegistry(Registry registry, Entry c)
    {
        // A requested entry passes §2.2 and §2.8 against the registry, and its
        // patterns name resources its object type has (§2.5).
        Canonical.CheckAgainstRegistry(registry, Mutants.On("narrowing-037") ? c with { Filter = Array.Empty<FilterTerm>() } : c);
        if (Mutants.On("narrowing-036"))
        {
            return;
        }

        var most = registry.Lookup(c.Service)!.MaxPatternSegments(c.ObjectType);
        foreach (var p in c.Resources)
        {
            if (Grammar.Segments(p).Length > most)
            {
                throw new RefusedException(RefusalReason.PatternTooLong, "pattern " + p + " has more segments than a resource it could name");
            }
        }
    }

    /// <summary>Whether <paramref name="child"/> (with its <c>exp</c>) may
    /// be narrowed from <paramref name="parent"/> (§3.5). Fails naming every
    /// uncovered child entry; never answers with the intersection. Never
    /// throws.</summary>
    public static NarrowingResult Check(
        Registry registry, IEnumerable<Entry> parent, long parentExp, IEnumerable<Entry> child, long childExp)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(parent);
        ArgumentNullException.ThrowIfNull(child);
        try
        {
            var p = Canonical.CanonicalizeEntries(registry, parent);
            var childList = child.ToList();
            foreach (var ce in childList)
            {
                CheckChildAgainstRegistry(registry, ce);
            }

            var c = Canonical.MergeEntries(childList);
            if (childExp > parentExp && !Mutants.On("narrowing-032"))
            {
                return new NarrowingResult
                {
                    IsSubset = false,
                    Refusal = new Refusal(RefusalReason.ExpLater, "the child's exp is later than the parent's"),
                };
            }

            if (Mutants.On("narrowing-001") && Canonical.SameEntrySet(p, c))
            {
                return new NarrowingResult
                {
                    IsSubset = false,
                    Refusal = new Refusal(RefusalReason.NotSubset, "nothing was removed"),
                    Uncovered = c,
                };
            }

            var uncovered = new List<Entry>();
            foreach (var ce in c)
            {
                var candidates = Mutants.On("narrowing-035") && p.Count > 0 ? [p[0]] : p;
                var covered = candidates.Any(pe => EntryCoversEntry(pe, ce));
                if (!covered && Mutants.On("narrowing-033"))
                {
                    covered = Grammar.ActionWords
                        .Where(aw => (ce.Actions & aw.Action) != 0)
                        .All(aw => p.Any(pe => EntryCoversEntry(pe, ce with { Actions = aw.Action })));
                }

                if (!covered)
                {
                    uncovered.Add(ce);
                    if (Mutants.On("narrowing-034"))
                    {
                        break;
                    }
                }
            }

            if (uncovered.Count > 0)
            {
                if (Mutants.On("narrowing-003"))
                {
                    return new NarrowingResult { IsSubset = true };
                }

                return new NarrowingResult
                {
                    IsSubset = false,
                    Refusal = new Refusal(RefusalReason.NotSubset, uncovered.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " requested entries are not covered"),
                    Uncovered = uncovered,
                };
            }

            return new NarrowingResult { IsSubset = true };
        }
        catch (RefusedException err)
        {
            return new NarrowingResult { IsSubset = false, Refusal = err.Refusal };
        }
    }
}
