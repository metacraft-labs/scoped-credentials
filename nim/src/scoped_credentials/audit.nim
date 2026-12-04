## The audit attribution a service records for every request it verified a
## credential for.
##
## The fields answer, from the record alone, "which requests did this leaked
## credential make" and "which session's broker minted it":
##
## | Field                  | Source                                                                  |
## | ---------------------- | ----------------------------------------------------------------------- |
## | `credential_id`        | The token's `jti`                                                       |
## | `parent_credential_id` | `parent_jti`, or null                                                   |
## | `actor_chain`          | The `sub` of each nested `act`, outermost first                         |
## | `credential_format`    | `jwt`                                                                   |
## | `matched_entry`        | The compact string of the entry that covered the request, or the       |
## |                        | required scope when refused                                             |
##
## A matched entry with several actions or resource patterns is written as
## its compact strings separated by spaces, the spelling of a `scope` claim;
## its `limits`, `request_digest` and `locations` have no compact spelling
## and are not written. A refusal whose smallest entry is not one compact
## string records null.

import std/[json, options, strutils]
import ./[coverage, grammar, jwt]

type
  CredentialFormat* = enum
    cfJwt = "jwt"
    cfBiscuit = "biscuit"

  AuditAttribution* = object
    credentialId*: string
    parentCredentialId*: Option[string]
    actorChain*: seq[string]
    credentialFormat*: CredentialFormat
    matchedEntry*: Option[string]

func matchedEntryOf*(d: Decision): Option[string] =
  case d.kind
  of dkCovered:
    some(compactStrings(d.matchedEntry).join(" "))
  of dkInsufficientScope:
    d.requiredScope
  of dkRefused:
    none(string)

func attribution*(t: ValidatedToken, d: Decision): AuditAttribution =
  ## The attribution of one request decided for the token `t`.
  AuditAttribution(
    credentialId: t.jti,
    parentCredentialId: t.parentJti,
    actorChain: t.actorChain,
    credentialFormat: cfJwt,
    matchedEntry: matchedEntryOf(d),
  )

func toJson*(a: AuditAttribution): JsonNode =
  ## The fields, named as an audit record names them.
  result = %*{
    "credential_id": a.credentialId,
    "actor_chain": a.actorChain,
    "credential_format": $a.credentialFormat,
  }
  result["parent_credential_id"] =
    if a.parentCredentialId.isSome:
      %a.parentCredentialId.get
    else:
      newJNull()
  result["matched_entry"] =
    if a.matchedEntry.isSome:
      %a.matchedEntry.get
    else:
      newJNull()
