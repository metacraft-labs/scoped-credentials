// The audit attribution a service records for every request it verified a
// credential for.
//
// The fields answer, from the record alone, "which requests did this leaked
// credential make" and "which session's broker minted it":
//
// | Field                  | Source                                                                 |
// | ---------------------- | ---------------------------------------------------------------------- |
// | `credential_id`        | The token's `jti`                                                      |
// | `parent_credential_id` | `parent_jti`, or null                                                  |
// | `actor_chain`          | The `sub` of each nested `act`, outermost first                        |
// | `credential_format`    | `jwt`                                                                  |
// | `matched_entry`        | The compact string of the entry that covered the request, or the       |
// |                        | required scope when refused                                            |
//
// A matched entry with several actions or resource patterns is written as its
// compact strings separated by spaces, the spelling of a `scope` claim; its
// `limits`, `request_digest` and `locations` have no compact spelling and are
// not written. A refusal whose smallest entry is not one compact string
// records null. This is the Nim port's format, character for character, so an
// audit reader sees one format whichever port wrote the record.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>The format of a credential.</summary>
public enum CredentialFormat
{
    /// <summary>A JWT.</summary>
    Jwt,

    /// <summary>A Biscuit token.</summary>
    Biscuit,
}

/// <summary>The audit attribution of one request.</summary>
public sealed record AuditAttribution
{
    /// <summary>The token's <c>jti</c>.</summary>
    public required string CredentialId { get; init; }

    /// <summary><c>parent_jti</c>, or null.</summary>
    public string? ParentCredentialId { get; init; }

    /// <summary>The <c>sub</c> of each nested <c>act</c>, outermost first.</summary>
    public IReadOnlyList<string> ActorChain { get; init; } = Array.Empty<string>();

    /// <summary>The credential's format.</summary>
    public CredentialFormat CredentialFormat { get; init; } = CredentialFormat.Jwt;

    /// <summary>The matched entry or the required scope, or null.</summary>
    public string? MatchedEntry { get; init; }

    /// <summary>The <c>matched_entry</c> of a decision.</summary>
    public static string? MatchedEntryOf(Decision d)
    {
        ArgumentNullException.ThrowIfNull(d);
        return d.Kind switch
        {
            DecisionKind.Covered when d.MatchedEntry is not null => string.Join(' ', Grammar.CompactStrings(d.MatchedEntry)),
            DecisionKind.InsufficientScope => d.RequiredScope,
            _ => null,
        };
    }

    /// <summary>The attribution of one request decided for the token
    /// <paramref name="t"/>.</summary>
    public static AuditAttribution Of(ValidatedToken t, Decision d)
    {
        ArgumentNullException.ThrowIfNull(t);
        return new AuditAttribution
        {
            CredentialId = t.Jti,
            ParentCredentialId = t.ParentJti,
            ActorChain = t.ActorChain,
            CredentialFormat = CredentialFormat.Jwt,
            MatchedEntry = MatchedEntryOf(d),
        };
    }

    /// <summary>The fields, named as an audit record names them.</summary>
    public JsonObject ToJson() => new()
    {
        ["credential_id"] = CredentialId,
        ["actor_chain"] = new JsonArray(ActorChain.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray()),
        ["credential_format"] = CredentialFormat == CredentialFormat.Jwt ? "jwt" : "biscuit",
        ["parent_credential_id"] = ParentCredentialId,
        ["matched_entry"] = MatchedEntry,
    };
}
