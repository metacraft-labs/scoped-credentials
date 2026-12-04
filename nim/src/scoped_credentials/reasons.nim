## Why a credential, an entry or a request was refused.
##
## Every refusal the library produces names exactly one `RefusalReason`. The
## string value of each member is the reason code of the runner contract
## (`docs/runner-contract.md` §5), so a service can log it, and a corpus runner
## can compare it, without a translation table. Members after
## `rrConsumptionStoreUnavailable` are this library's own: the corpus does not
## test them, and they never replace a corpus code for a case the corpus
## covers.
##
## The library refuses by raising `RefusedError` from its parsing and
## validation procedures, and by returning a `Refusal` inside the result
## objects of its decision procedures (`coverage.decide`, `narrowing`,
## `verifier.validate`). Nothing in the library terminates the program.

type
  RefusalReason* = enum
    # --- Entries (docs/semantics.md §2) ---
    rrMalformedEntry = "malformed_entry"
      ## An entry does not parse (§2.1) or is malformed (§2.2).
    rrUnknownMember = "unknown_member"
      ## An entry carries a member §2.2 does not define.
    rrUnregisteredService = "unregistered_service"
      ## An entry's `type` names no loaded registry entry.
    rrUnregisteredObjectType = "unregistered_object_type"
      ## An entry's `object_type` is not registered for its service.
    rrUndeclaredFilterAttribute = "undeclared_filter_attribute" ## §2.6
    rrUndeclaredFilterValue = "undeclared_filter_value" ## §2.6
    rrUnenforcedLimit = "unenforced_limit"
      ## An entry carries a limit its service does not declare (§2.7).
    rrCrossTenantPattern = "cross_tenant_pattern"
      ## A pattern's tenant segment is `*` (§2.4 rule 3).
    rrPatternTooLong = "pattern_too_long"
      ## A pattern names more segments than its object type's resources (§2.5).
    rrNoConsumptionStore = "no_consumption_store"
      ## `max_requests` with no consumption store configured (§2.7).
    # --- Narrowing (§3.5) ---
    rrNotSubset = "not_subset"
    rrExpLater = "exp_later"
    # --- Tokens (§5 steps 1 and 2) ---
    rrMalformedToken = "malformed_token"
    rrUnsupportedAlgorithm = "unsupported_algorithm"
    rrUnknownKey = "unknown_key"
    rrBadSignature = "bad_signature"
    rrKeySetStale = "key_set_stale"
    rrKeySetNeverFetched = "key_set_never_fetched"
    rrTestKeyInProduction = "test_key_in_production"
    # --- Tokens (§5 step 3 and §4.1) ---
    rrWrongIssuer = "wrong_issuer"
    rrWrongAudience = "wrong_audience"
    rrExpired = "expired"
    rrNotYetValid = "not_yet_valid"
    rrIssuedInFuture = "issued_in_future"
    rrMissingJti = "missing_jti"
    rrEntriesInBothClaims = "entries_in_both_claims"
    # --- Tokens (§5 step 4) ---
    rrMalformedAct = "malformed_act"
    rrActTooDeep = "act_too_deep"
    # --- This library's own codes; the corpus fixes none of them ---
    rrConsumptionStoreUnavailable = "consumption_store_unavailable"
      ## The consumption store could not answer. The request is refused,
      ## never covered, because an unanswered count may be an exhausted one.
    rrNoEntriesClaim = "no_entries_claim"
      ## A token carries neither `authorization_details` nor `scope` (§4.1
      ## requires exactly one).
    rrMissingOrgRoleClaim = "missing_org_role_claim"
      ## The identity profile requires the organisation/role claim and the
      ## token carries none for the configured project: it has no tenant
      ## context.
    rrMalformedOrgRoleClaim = "malformed_org_role_claim"
    rrOrganizationNotAMember = "organization_not_a_member"
      ## The selected organisation is not one of the credential's
      ## memberships.
    rrNoDefaultOrganization = "no_default_organization"
      ## No organisation was selected and the credential names no
      ## unambiguous default among its memberships.
    rrUndeclaredParameter = "undeclared_parameter"
      ## A request names something through a parameter its route template
      ## does not declare (§3.1: templates are closed).
    rrParameterDisagreement = "parameter_disagreement"
      ## A resource is named in two places that disagree (§3.1).
    rrMissingParameter = "missing_parameter"
      ## A resource segment the template declares is named nowhere.
    rrMalformedIdentifier = "malformed_identifier"
      ## A request parameter that names a resource segment is not an
      ## identifier (§2.1 `idchar`); `*` in particular is never a wildcard in
      ## a request.

  Refusal* = object
    ## One refusal: its reason and a human-readable detail. The detail is for
    ## logs and diagnostics; a service never shows it to the caller when it
    ## could reveal more than the refused request lacked (§6.1).
    reason*: RefusalReason
    detail*: string

  RefusedError* = object of CatchableError
    ## Raised by the parsing and validation procedures. `refusal` carries the
    ## reason; `msg` repeats the detail.
    refusal*: Refusal

func refusal*(reason: RefusalReason, detail: string): Refusal =
  Refusal(reason: reason, detail: detail)

proc refuse*(reason: RefusalReason, detail: string) {.noreturn.} =
  ## Raises `RefusedError` for `reason`.
  var e = newException(RefusedError, $reason & ": " & detail)
  e.refusal = refusal(reason, detail)
  raise e

func code*(r: Refusal): string =
  ## The reason code, as the runner contract spells it.
  $r.reason
