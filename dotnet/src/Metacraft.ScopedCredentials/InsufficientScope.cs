// The refusal of a request the credential does not cover
// (docs/semantics.md §6.1).
//
// The service answers 403 with the problem type `…/insufficient-scope` of its
// own API, an RFC 9457 problem document
// (https://www.rfc-editor.org/rfc/rfc9457), and the header
// `WWW-Authenticate: Bearer error="insufficient_scope", scope="<compact>"`
// (RFC 6750 §3, https://www.rfc-editor.org/rfc/rfc6750#section-3). The
// problem document's extension members are:
//
// - `required_scope`: the compact string of the smallest entry that covers the
//   request, built from the descriptor's single resource, with no filter;
// - `required_authorization_details`: the same entry in canonical form;
// - `approval`: `per_call` when the action is `pay`, `send` or `publish`;
// - `filter_mismatch`: the attribute names whose filter the resource failed,
//   sorted, never their values.
//
// The refusal names only what this request lacked: never the credential's
// other entries or its parent. When the smallest entry is not one compact
// string (several resources, no template, or a tenant outside the selected
// organisation; §7 of the statement), `required_scope` and
// `required_authorization_details` are left out and the challenge carries no
// `scope` parameter, as in the Nim port.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>A value that cannot be put in a challenge, or a decision that is
/// not a refusal.</summary>
public sealed class RefusalBuildException : Exception
{
    /// <summary>Creates the exception.</summary>
    public RefusalBuildException(string message)
        : base(message)
    {
    }
}

/// <summary>The status, challenge and problem document of an
/// insufficient-scope refusal.</summary>
/// <param name="Status">403.</param>
/// <param name="WwwAuthenticate">The <c>WWW-Authenticate</c> value.</param>
/// <param name="Problem">The RFC 9457 problem document.</param>
public sealed record InsufficientScopeResponse(int Status, string WwwAuthenticate, JsonObject Problem);

/// <summary>Builders of the §6.1 refusal.</summary>
public static class InsufficientScope
{
    /// <summary>The status of the refusal.</summary>
    public const int Status = 403;

    /// <summary>The problem document's title.</summary>
    public const string Title = "Insufficient scope";

    /// <summary>The media type of the problem document (RFC 9457 §3).</summary>
    public const string ProblemMediaType = "application/problem+json";

    private static string ChallengeValue(string s)
    {
        // A quoted-string value of RFC 6750 §3. A compact string never
        // contains `"` or `\`; anything that does is not one and is refused
        // rather than escaped into the header.
        if (s.Any(c => c is '"' or '\\' or < ' ' or '\x7F'))
        {
            throw new RefusalBuildException("a challenge value would need escaping");
        }

        return "\"" + s + "\"";
    }

    /// <summary>The <c>WWW-Authenticate</c> value of an insufficient-scope
    /// refusal.</summary>
    /// <exception cref="RefusalBuildException">The scope cannot be quoted.</exception>
    public static string WwwAuthenticate(string? requiredScope) =>
        requiredScope is null
            ? "Bearer error=\"insufficient_scope\""
            : "Bearer error=\"insufficient_scope\", scope=" + ChallengeValue(requiredScope);

    /// <summary>The RFC 9457 problem document of an insufficient-scope
    /// refusal.</summary>
    public static JsonObject ProblemDocument(
        string problemType, Entry? requiredEntry, ActionSet action, bool approvalPerCall, IReadOnlyList<string> filterMismatch)
    {
        ArgumentNullException.ThrowIfNull(filterMismatch);
        var result = new JsonObject
        {
            ["type"] = problemType,
            ["status"] = Status,
            ["title"] = Title,
        };
        if (requiredEntry is not null)
        {
            // The smallest entry has one action and no filter (§6.1).
            var e = requiredEntry with { Actions = action, Filter = Array.Empty<FilterTerm>() };
            result["required_scope"] = Grammar.CompactFor(e, Grammar.ActionWord(action));
            result["required_authorization_details"] = e.ToJsonNode();
        }

        if (approvalPerCall)
        {
            result["approval"] = "per_call";
        }

        if (filterMismatch.Count > 0)
        {
            result["filter_mismatch"] = new JsonArray(filterMismatch.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray());
        }

        return result;
    }

    /// <summary>The status, challenge and problem document for a decision of
    /// <see cref="DecisionKind.InsufficientScope"/>.</summary>
    /// <exception cref="RefusalBuildException">The decision is not
    /// insufficient scope, or the problem type is not
    /// <c>…/insufficient-scope</c>.</exception>
    public static InsufficientScopeResponse Response(string problemType, Decision d)
    {
        ArgumentNullException.ThrowIfNull(problemType);
        ArgumentNullException.ThrowIfNull(d);
        if (d.Kind != DecisionKind.InsufficientScope)
        {
            throw new RefusalBuildException("the decision is not insufficient scope");
        }

        if (!problemType.EndsWith("/insufficient-scope", StringComparison.Ordinal))
        {
            throw new RefusalBuildException("the problem type is not …/insufficient-scope");
        }

        return new InsufficientScopeResponse(
            Status,
            WwwAuthenticate(d.RequiredScope),
            ProblemDocument(problemType, d.RequiredEntry, d.Request.Action, d.ApprovalPerCall, d.FilterMismatch));
    }

    /// <summary>The refusal of a request with one resource of the selected
    /// organisation, built from the descriptor alone.</summary>
    /// <exception cref="RefusalBuildException">The descriptor does not name
    /// exactly one resource of a templated route.</exception>
    public static InsufficientScopeResponse For(string problemType, RequestDescriptor r, IReadOnlyList<string>? filterMismatch = null)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (!r.IsTemplated || r.Resources.Count != 1)
        {
            throw new RefusalBuildException("a descriptor with one resource is needed");
        }

        var d = new Decision
        {
            Request = r,
            Kind = DecisionKind.InsufficientScope,
            RequiredEntry = new Entry
            {
                Service = r.Service,
                Actions = r.Action,
                ObjectType = r.ObjectType,
                Resources = [r.Resources[0]],
            },
            ApprovalPerCall = (r.Action & Implication.HeldActions) != 0,
            FilterMismatch = filterMismatch ?? Array.Empty<string>(),
        };
        return Response(problemType, d);
    }
}
