// Why a credential, an entry or a request was refused.
//
// Every refusal the library produces names exactly one RefusalReason. Its
// code (RefusalReasons.Code) is the reason code of the runner contract
// (docs/runner-contract.md §5), so a service can log it, and a corpus runner
// can compare it, without a translation table. The members after
// ConsumptionStoreUnavailable are this library's own: the corpus does not
// test them, and they never replace a corpus code for a case the corpus
// covers. The Nim port names the same reasons with the same codes.
//
// The library refuses by throwing RefusedException from its parsing and
// validation methods, and by returning a Refusal inside the result objects of
// its decision methods (Coverage.Decide, Narrowing.Check, Verifier.Validate).
// Nothing in the library terminates the process.

using System;

namespace Metacraft.ScopedCredentials;

/// <summary>Why something was refused. <see cref="RefusalReasons.Code"/>
/// gives the runner contract's code.</summary>
public enum RefusalReason
{
    /// <summary>An entry does not parse (§2.1) or is malformed (§2.2).</summary>
    MalformedEntry,

    /// <summary>An entry carries a member §2.2 does not define.</summary>
    UnknownMember,

    /// <summary>An entry's <c>type</c> names no loaded registry entry.</summary>
    UnregisteredService,

    /// <summary>An entry's <c>object_type</c> is not registered for its service.</summary>
    UnregisteredObjectType,

    /// <summary>A filter names an attribute its object type does not declare (§2.6).</summary>
    UndeclaredFilterAttribute,

    /// <summary>A filter admits a value its object type does not declare (§2.6).</summary>
    UndeclaredFilterValue,

    /// <summary>An entry carries a limit its service does not declare (§2.7).</summary>
    UnenforcedLimit,

    /// <summary>A pattern's tenant segment is <c>*</c> (§2.4 rule 3).</summary>
    CrossTenantPattern,

    /// <summary>A pattern names more segments than its object type's resources (§2.5).</summary>
    PatternTooLong,

    /// <summary><c>max_requests</c> with no consumption store configured (§2.7).</summary>
    NoConsumptionStore,

    /// <summary>A narrowing whose child is not a subset of its parent (§3.5).</summary>
    NotSubset,

    /// <summary>A narrowing whose child expires after its parent (§3.5).</summary>
    ExpLater,

    /// <summary>The token is not a JWS compact serialization of JSON objects, or a claim is malformed.</summary>
    MalformedToken,

    /// <summary>The token's algorithm is not one the verifier accepts.</summary>
    UnsupportedAlgorithm,

    /// <summary>No key of the key set verifies the token.</summary>
    UnknownKey,

    /// <summary>The signature does not verify.</summary>
    BadSignature,

    /// <summary>The key set is older than the cache period and cannot be refreshed.</summary>
    KeySetStale,

    /// <summary>No key set was ever fetched and the issuer cannot be reached.</summary>
    KeySetNeverFetched,

    /// <summary>A production verifier was offered a key set holding a corpus test key.</summary>
    TestKeyInProduction,

    /// <summary><c>iss</c> is not the configured issuer.</summary>
    WrongIssuer,

    /// <summary><c>aud</c> does not include the verifier's audience.</summary>
    WrongAudience,

    /// <summary>The token expired (allowing for the skew).</summary>
    Expired,

    /// <summary>The token is not yet valid (allowing for the skew).</summary>
    NotYetValid,

    /// <summary>The token was issued in the future (allowing for the skew).</summary>
    IssuedInFuture,

    /// <summary>The token has no <c>jti</c>, or an empty one.</summary>
    MissingJti,

    /// <summary>Both <c>authorization_details</c> and <c>scope</c> carry entries.</summary>
    EntriesInBothClaims,

    /// <summary>An <c>act</c> level is not an object with a string <c>sub</c>.</summary>
    MalformedAct,

    /// <summary><c>act</c> is nested deeper than the configured bound.</summary>
    ActTooDeep,

    /// <summary>This library's own: the consumption store could not answer.
    /// The request is refused, never covered, because an unanswered count may
    /// be an exhausted one.</summary>
    ConsumptionStoreUnavailable,

    /// <summary>This library's own: a token carries neither
    /// <c>authorization_details</c> nor <c>scope</c> (§4.1 requires exactly one).</summary>
    NoEntriesClaim,

    /// <summary>This library's own: the token carries no organisation/role
    /// claim for the configured project, so it has no tenant context.</summary>
    MissingOrgRoleClaim,

    /// <summary>This library's own: the organisation/role claim is malformed.</summary>
    MalformedOrgRoleClaim,

    /// <summary>This library's own: the selected organisation is not one of
    /// the credential's memberships.</summary>
    OrganizationNotAMember,

    /// <summary>This library's own: no organisation was selected and the
    /// credential names no unambiguous default among its memberships.</summary>
    NoDefaultOrganization,

    /// <summary>This library's own: a request names something through a
    /// parameter its route template does not declare (§3.1).</summary>
    UndeclaredParameter,

    /// <summary>This library's own: a resource is named in two places that
    /// disagree (§3.1).</summary>
    ParameterDisagreement,

    /// <summary>This library's own: a resource segment the template declares
    /// is named nowhere.</summary>
    MissingParameter,

    /// <summary>This library's own: a request parameter that names a resource
    /// segment is not an identifier (§2.1 <c>idchar</c>).</summary>
    MalformedIdentifier,
}

/// <summary>The reason codes of <see cref="RefusalReason"/>.</summary>
public static class RefusalReasons
{
    /// <summary>The reason code, as the runner contract spells it.</summary>
    public static string Code(this RefusalReason reason) => reason switch
    {
        RefusalReason.MalformedEntry => "malformed_entry",
        RefusalReason.UnknownMember => "unknown_member",
        RefusalReason.UnregisteredService => "unregistered_service",
        RefusalReason.UnregisteredObjectType => "unregistered_object_type",
        RefusalReason.UndeclaredFilterAttribute => "undeclared_filter_attribute",
        RefusalReason.UndeclaredFilterValue => "undeclared_filter_value",
        RefusalReason.UnenforcedLimit => "unenforced_limit",
        RefusalReason.CrossTenantPattern => "cross_tenant_pattern",
        RefusalReason.PatternTooLong => "pattern_too_long",
        RefusalReason.NoConsumptionStore => "no_consumption_store",
        RefusalReason.NotSubset => "not_subset",
        RefusalReason.ExpLater => "exp_later",
        RefusalReason.MalformedToken => "malformed_token",
        RefusalReason.UnsupportedAlgorithm => "unsupported_algorithm",
        RefusalReason.UnknownKey => "unknown_key",
        RefusalReason.BadSignature => "bad_signature",
        RefusalReason.KeySetStale => "key_set_stale",
        RefusalReason.KeySetNeverFetched => "key_set_never_fetched",
        RefusalReason.TestKeyInProduction => "test_key_in_production",
        RefusalReason.WrongIssuer => "wrong_issuer",
        RefusalReason.WrongAudience => "wrong_audience",
        RefusalReason.Expired => "expired",
        RefusalReason.NotYetValid => "not_yet_valid",
        RefusalReason.IssuedInFuture => "issued_in_future",
        RefusalReason.MissingJti => "missing_jti",
        RefusalReason.EntriesInBothClaims => "entries_in_both_claims",
        RefusalReason.MalformedAct => "malformed_act",
        RefusalReason.ActTooDeep => "act_too_deep",
        RefusalReason.ConsumptionStoreUnavailable => "consumption_store_unavailable",
        RefusalReason.NoEntriesClaim => "no_entries_claim",
        RefusalReason.MissingOrgRoleClaim => "missing_org_role_claim",
        RefusalReason.MalformedOrgRoleClaim => "malformed_org_role_claim",
        RefusalReason.OrganizationNotAMember => "organization_not_a_member",
        RefusalReason.NoDefaultOrganization => "no_default_organization",
        RefusalReason.UndeclaredParameter => "undeclared_parameter",
        RefusalReason.ParameterDisagreement => "parameter_disagreement",
        RefusalReason.MissingParameter => "missing_parameter",
        RefusalReason.MalformedIdentifier => "malformed_identifier",
        _ => throw new ArgumentOutOfRangeException(nameof(reason)),
    };
}

/// <summary>One refusal: its reason and a human-readable detail. The detail
/// is for logs and diagnostics; a service never shows it to the caller when
/// it could reveal more than the refused request lacked (§6.1).</summary>
/// <param name="Reason">Why.</param>
/// <param name="Detail">A diagnostic for logs.</param>
public sealed record Refusal(RefusalReason Reason, string Detail)
{
    /// <summary>The reason code, as the runner contract spells it.</summary>
    public string Code => Reason.Code();
}

/// <summary>Thrown by the parsing and validation methods; <see cref="Refusal"/>
/// carries the reason.</summary>
public sealed class RefusedException : Exception
{
    /// <summary>Creates the exception for <paramref name="reason"/>.</summary>
    public RefusedException(RefusalReason reason, string detail)
        : base(reason.Code() + ": " + detail)
    {
        Refusal = new Refusal(reason, detail);
    }

    /// <summary>The refusal.</summary>
    public Refusal Refusal { get; }
}
