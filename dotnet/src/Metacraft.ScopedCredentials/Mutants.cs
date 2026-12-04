// Mutation hooks for the corpus runner's release check.
//
// The corpus records, for every vector, a mutation of an implementation that
// makes the vector fail (docs/runner-contract.md §2), and a port's release
// check re-applies the recorded mutations of the coverage and narrowing
// suites and requires each to turn its vector red. Each such mutation is a
// `Mutants.On("<id>")` branch at the place in the code it changes, under the
// same identifier as in the Nim port.
//
// In every ordinary build `On` is a constant false, so no switch exists at
// run time that could weaken a check, and the JIT removes the branches. Only
// the build of the configuration Mutants (which defines
// SCOPED_CREDENTIALS_MUTANTS, and which the release check alone builds) can
// select one, and it selects at most one at a time through
// MutantSwitch.Set.

#if SCOPED_CREDENTIALS_MUTANTS
using System;
using System.Threading;
#else
using System.Runtime.CompilerServices;
#endif

namespace Metacraft.ScopedCredentials;

#if SCOPED_CREDENTIALS_MUTANTS
/// <summary>The release check's switch: which recorded mutation is on. It
/// exists only in the build of the configuration Mutants.</summary>
public static class MutantSwitch
{
    // Flows with the logical call, so tests that run in parallel each see
    // their own selection. Static state is acceptable only because this
    // build exists solely to run the mutation check.
    private static readonly AsyncLocal<string?> ActiveId = new();

    /// <summary>The mutation that is on, or null.</summary>
    public static string? Active => ActiveId.Value;

    /// <summary>Switches on the mutation <paramref name="id"/>, or none when
    /// null.</summary>
    public static void Set(string? id) => ActiveId.Value = id;

    internal static bool IsOn(string id) =>
        ActiveId.Value is { Length: > 0 } a && string.Equals(a, id, StringComparison.Ordinal);
}
#endif

/// <summary>Whether a recorded mutation is on: always false outside the
/// release check's build.</summary>
internal static class Mutants
{
#if SCOPED_CREDENTIALS_MUTANTS
    public static bool On(string id) => MutantSwitch.IsOn(id);

    public static bool On(string id, string other) => MutantSwitch.IsOn(id) || MutantSwitch.IsOn(other);
#else
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool On(string id) => false;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool On(string id, string other) => false;
#endif
}
