// Consumption stores: where `max_requests` is counted (docs/semantics.md
// §2.7).
//
// `max_requests` is the number of calls a credential may make under one
// entry, counted against the credential's identifier (`jti`). A call counts
// only when the entry covers it, so the verifier asks the store to consume
// one call as the last step of deciding that an entry covers a request, and a
// request refused for any other reason consumes nothing.
//
// IConsumptionStore is the interface; MemoryConsumptionStore is the
// implementation for one process. A replicated service supplies a shared
// store (a database row per credential and entry, updated atomically):
// counting in each replica's memory would let each replica admit the full
// count. A store that cannot answer returns Unavailable, which the verifier
// turns into a refusal: an unanswered count may be an exhausted one.

using System;
using System.Collections.Generic;

namespace Metacraft.ScopedCredentials;

/// <summary>The answer of a consumption store.</summary>
public enum ConsumeResult
{
    /// <summary>The call is counted; it was within the limit.</summary>
    Consumed,

    /// <summary>The limit was already reached; nothing was counted.</summary>
    Exhausted,

    /// <summary>The store could not answer; nothing is known.</summary>
    Unavailable,
}

/// <summary>Where <c>max_requests</c> is counted.</summary>
public interface IConsumptionStore
{
    /// <summary>Counts one call of <paramref name="credentialId"/> under the
    /// entry <paramref name="entryKey"/>, if fewer than
    /// <paramref name="limit"/> were counted before, atomically.
    /// <paramref name="credentialExpiresAt"/> is the last instant the
    /// verifier accepts the credential, after which its record may be
    /// dropped; <paramref name="now"/> is the verifier's clock (seconds since
    /// the epoch). Must not throw: a store that cannot answer returns
    /// <see cref="ConsumeResult.Unavailable"/>.</summary>
    ConsumeResult TryConsume(string credentialId, string entryKey, long limit, long credentialExpiresAt, long now);
}

/// <summary>Counts in this process's memory, under a lock, so that two
/// threads cannot both take the last call. A record is forgotten once the
/// credential it counts for has expired, since an expired credential can
/// make no further call; the store's memory is therefore bounded by the
/// credentials live at once, not by every credential ever seen.</summary>
public sealed class MemoryConsumptionStore : IConsumptionStore
{
    private readonly object gate = new();
    private readonly Dictionary<(string Credential, string Entry), (long Used, long ForgetAfter)> counts = new();
    private int forgotten;

    /// <summary>How many (credential, entry) counts the store holds.</summary>
    public int LiveRecords
    {
        get
        {
            lock (gate)
            {
                return counts.Count;
            }
        }
    }

    /// <summary>How many counts were dropped because their credential
    /// expired: the observable end of a record's life.</summary>
    public int ForgottenRecords
    {
        get
        {
            lock (gate)
            {
                return forgotten;
            }
        }
    }

    /// <inheritdoc/>
    public ConsumeResult TryConsume(string credentialId, string entryKey, long limit, long credentialExpiresAt, long now)
    {
        lock (gate)
        {
            ForgetExpired(now);
            var k = (credentialId, entryKey);
            if (!counts.TryGetValue(k, out var r))
            {
                r = (0, credentialExpiresAt);
            }

            if (r.Used >= limit)
            {
                return ConsumeResult.Exhausted;
            }

            counts[k] = (r.Used + 1, Math.Max(r.ForgetAfter, credentialExpiresAt));
            return ConsumeResult.Consumed;
        }
    }

    private void ForgetExpired(long now)
    {
        var gone = new List<(string, string)>();
        foreach (var (k, r) in counts)
        {
            if (r.ForgetAfter < now)
            {
                gone.Add(k);
            }
        }

        foreach (var k in gone)
        {
            counts.Remove(k);
        }

        forgotten += gone.Count;
    }
}
