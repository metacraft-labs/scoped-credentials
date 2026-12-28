# Scoped Credentials: the Semantics the Corpus Tests

This is the statement of the rules that the conformance corpus in this
repository tests. Every vector carries a rationale that cites a section of this
document as `§<number>`, and `just test` refuses a vector whose rationale cites
a section that does not exist here. The document is self-contained: it relies
only on the public standards it links.

Section numbers are stable. A section is never renumbered; a new rule gets a
new number. Changing what a section says changes expected results, which is a
major version of the corpus (see [the runner contract](./runner-contract.md#7-versions)).

Resource identifiers in the examples (`org_8f3`, `col_2a91`, `cus_41c`) are
illustrative. Real ones are the immutable identifiers each service assigns.

## 1. Terms

| Term                      | Meaning                                                                                                                                   |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| **scope entry**           | One permission: a set of actions on a set of resources of one service, with optional limits and an optional attribute filter              |
| **compact form**          | The string spelling of one scope entry with one action, such as `git.repo:update:org_8f3/col_2a91` (§2.1)                                 |
| **canonical form**        | The [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396) authorization details object a compact form denotes; what verifiers compare (§2.2) |
| **coarse entry**          | An entry with no object type and no resource, such as `git:read`                                                                          |
| **qualified entry**       | An entry with an object type, a resource, or both                                                                                         |
| **route template**        | What a service route declares about a request: service, object type, action, and where the request names its resources                    |
| **request descriptor**    | The service, object type, action, resources and tenant one request needs, computed from a route template (§3.1)                           |
| **selected organisation** | The one organisation a request acts for                                                                                                   |
| **narrowed credential**   | A credential derived from another; its authority is a subset of its parent's (§3.5)                                                       |
| **verifier**              | The library that validates a credential and decides whether it covers a request descriptor                                                |
| **registry entry**        | What a service publishes about its vocabulary: object types, actions, filters, limits and tenant kind (§2.8)                              |

## 2. The scope grammar

### 2.1 The compact form

```abnf
scope      = service [ "." objtype *( "." objtype ) ] ":" action [ ":" resource ] [ filter ]
service    = name
objtype    = name
name       = LOWER *( LOWER / DIGIT / "_" )
action     = "read" / "create" / "update" / "delete"
           / "send" / "publish" / "pay" / "admin"
           / "write"                                ; input alias, see §2.3
resource   = tenant *( "/" segment )
tenant     = 1*idchar                               ; never "*"
segment    = 1*idchar / "*"
idchar     = ALPHA / DIGIT / "-" / "_" / "."
filter     = "[" attr "=" value *( "|" value ) *( ";" attr "=" value *( "|" value ) ) "]"
attr       = name
value      = 1*idchar
LOWER      = %x61-7A
```

The notation is ABNF ([RFC 5234](https://www.rfc-editor.org/rfc/rfc5234)),
which is case-sensitive here: `name` admits lower-case letters only, and the
action words are lower case. Examples:

```text
git:read                                    coarse: every repository in the selected organisation
git.repo:read:org_8f3/col_2a91              one repository
git.repo:create:org_8f3                     create repositories in one organisation
git.repo:delete:org_8f3/*                   any one repository directly under org_8f3
billing.subscription:pay:cus_41c            change the plan of one billing customer
codetracer.trace:read:org_8f3[environment=development]
```

A string that does not match the grammar is refused wherever it appears: in a
token, in a route template, in a narrowing request, on a command line. A
refused string is never read as a coarser one, and no whitespace is allowed
anywhere in it.

### 2.2 The canonical form

A compact string denotes one RFC 9396 authorization details object with these
members:

| Member           | Content                                                                                                                                             | From the compact form              |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| `type`           | `https://metacraft-labs.com/authz/<service>`, an identifier that is never dereferenced                                                              | `service`                          |
| `actions`        | Array of actions, sorted, after alias expansion (§2.3)                                                                                              | `action`                           |
| `object_type`    | The dotted object type, absent for an entry with none                                                                                               | the `objtype` parts, joined by `.` |
| `resources`      | Array of resource patterns (§2.5), absent for "every resource of the selected tenant"                                                               | `resource`                         |
| `filter`         | Attribute filter (§2.6), absent for none                                                                                                            | `filter`                           |
| `limits`         | Limits (§2.7); no compact spelling                                                                                                                  | none                               |
| `request_digest` | Binds a single-use entry to one approved request; no compact spelling                                                                               | none                               |
| `locations`      | Array of API base URIs the entry is for ([RFC 9396 §2.2](https://www.rfc-editor.org/rfc/rfc9396#section-2.2)), taken from the registry entry (§2.8) | none                               |

So `git.repo:read:org_8f3/col_2a91` denotes:

```json
{
  "type": "https://metacraft-labs.com/authz/git",
  "actions": ["read"],
  "object_type": "repo",
  "resources": ["org_8f3/col_2a91"]
}
```

and `codetracer.trace:read:org_8f3[environment=development]` denotes an object
whose `filter` is `{"environment": ["development"]}`.

Several compact strings that differ only in their action, and are otherwise
identical, canonicalize to one object whose `actions` is the union of their
actions. Strings that differ in anything else stay separate objects.
Canonical objects are serialized with [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
JSON canonicalization wherever a digest is taken.

A token carries its entries either as `authorization_details` (canonical
objects) or as a `scope` claim of space-separated compact strings, never both
(§4.1). A verifier canonicalizes either to the same set of objects and decides
on that set only; the order of the entries carries no meaning.

**Unknown is refused.** An entry is refused, not ignored, when its `type` names
no registered service, its `object_type` is not one the service registers, or
it carries a member this section does not define: an unknown member may be a
restriction, and dropping a restriction widens. An entry whose `actions`
contains `write` (which is never stored, §2.3) or is empty, whose `resources`
is an empty array, or whose `filter` is an empty object, is malformed and
refused, because an empty restriction cannot be told apart from an absent one.
An absent `actions` is malformed too: every entry names its actions. An absent
`resources` means every resource of the selected tenant, and an absent `filter`
no attribute restriction. A reader never turns an empty member into an absent
one, neither when it parses an entry nor when it writes one: for `resources`
and `filter` that would turn a restriction that allows nothing into one that
allows everything.

### 2.3 Actions and implication

| Action                       | Implies                              | Notes                                                                      |
| ---------------------------- | ------------------------------------ | -------------------------------------------------------------------------- |
| `read`                       | nothing                              |                                                                            |
| `create`, `update`, `delete` | `read`                               |                                                                            |
| `write`                      | not stored                           | Input alias only: expands to `create`, `update` and `delete`               |
| `admin`                      | `read`, `create`, `update`, `delete` | Authority over the resource's members, roles, service accounts and sharing |
| `send`, `publish`, `pay`     | `read`                               | Implied by no other action, `admin` included                               |

The **closure** of an action set is the set itself together with every action
its members imply. One action implies another when the second is in the
closure of the first; every action implies itself.

`send` delivers a message or notification to a third party. `publish` makes
content readable by principals outside the tenant. `pay` creates or changes a
financial obligation. A service classifies each of its routes under exactly one
action.

`write` is also the action of a route that has no template and is not safe
(§3.1). Required in that sense, `write` is implied by an action set whose
closure contains any of `create`, `update` or `delete`. Held as an input
alias, `write` stands for its expansion, so its closure is `create`, `update`,
`delete` and `read`.

### 2.4 Tenants

1. The first segment of a resource is a tenant of the kind the service declares
   in its registry entry (`tenant_kind`, §2.8). The default kind is the
   identity organisation, and a service keyed on something else, such as a
   billing customer, declares that kind instead.
2. A request acts for exactly one selected organisation. An entry with no
   resource covers resources of that organisation only. An entry whose tenant
   is another organisation covers nothing for the request. A tenant of any
   other kind is related to the selected organisation by the service, from its
   own records; an entry or a request whose tenant the service does not
   resolve to the selected organisation is covered by nothing.
3. No pattern crosses a tenant: the tenant segment is never `*`, in a compact
   string or in a canonical object.
4. Which billing customers an organisation owns is the billing service's
   record, not the verifier's: the service resolves it as rule 2 says.

### 2.5 Resource patterns

A resource is a tenant followed by `/`-separated segments, each an immutable
identifier assigned by the service. Names that can be renamed are aliases and
never appear in an entry.

A pattern `P` matches a resource `r` when `P` has no more segments than `r` and
each segment of `P` equals the segment of `r` at the same position or is `*`.
So a pattern is a prefix: `org_8f3/ns_9` matches every resource below `ns_9`.
`*` matches exactly one non-empty segment and never a `/`.

A pattern that names more segments than a resource of its object type has
(§2.8) cannot name a resource of that type and is refused when a credential is
narrowed (§3.5).

### 2.6 The attribute filter

`filter` maps an attribute name to the set of values admitted:
`{"environment": ["development"]}`. Attributes are ANDed; values within one
attribute are ORed. An entry with a filter covers a resource only when the
service reads every named attribute from its own records and finds an admitted
value.

- **Attributes are declared.** A service declares, per object type, which
  attributes may appear in a filter and their value sets (§2.8). An undeclared
  attribute or value is refused.
- **The service evaluates them.** The verifier holds no resource data. It
  returns the filter the request must satisfy, and the service evaluates it. A
  resource whose attribute the service cannot determine does not match.
- **Collections are filtered, not refused.** A list or search under a filtered
  entry returns only the matching resources.
- **Changing a filtered attribute is guarded both ways.** An `update` that
  changes the value of an attribute named in the covering entry's filter is
  covered only if the resource matches the filter before and after the change.
- **A filter only narrows.** An entry without a filter covers every value.

### 2.7 Limits

`limits` has three optional members:

- `max_amount`: `value` (an integer), `unit` (the unit of `value`, such as
  `minor` for the currency's minor unit) and `currency` (a lower-case ISO 4217
  code); a request's amount must have the same unit and currency and a value
  no greater;
- `max_requests`: the number of calls the credential may make under this
  entry, counted against the credential's identifier (`jti`) in a consumption
  store; a call counts only when the entry covers it;
- `expires`: a time (seconds since the epoch, as a JWT `exp`) at and after
  which the entry covers nothing.

A service enforces the limits it declares in its registry entry and refuses a
credential whose entry carries a limit it does not enforce, because an ignored
limit is a widened one. A verifier asked to cover a request under an entry with
`max_requests` when no consumption store is configured refuses, and the
refusal is not insufficient scope (§6.1), because no added scope would cure a
missing store. The reason is for the service and its log; the caller learns only
that its credential could not be checked.

### 2.8 The vocabulary registry

Each service publishes a registry entry, and the verifier loads it. The entry
states the service name, its API audiences and base URIs, its tenant kind, the
RFC 9396 `authorization_details_types_supported` list, and per object type the
segments of its resources after the tenant, the actions its routes use, the
filter attributes and their value sets, and the limits it enforces. Its format
is [`schemas/registry-entry.schema.json`](../schemas/registry-entry.schema.json).

`tenant_kind` is required: an entry without it is refused by the registry
checker and by the verifier, never read as the default. Its value names what
the tenant segment identifies, for example `organization` (an identity
organisation, which a service still states explicitly) or `billing-customer`.
Whatever the kind, the tenant segment is never `*` (§2.4).

An object type's actions never include `write`, which is an input alias only
(§2.3).

## 3. Coverage and narrowing

### 3.1 The request descriptor

A route template declares the service, the object type, the action, and every
place the request names a resource. A request that names a resource through an
undeclared parameter is refused, and a resource named in two places must agree.

From the template and the request the service computes the request descriptor
`(service, object_type, action, resources, tenant)`, where `tenant` is the
selected organisation. A templated descriptor always names at least one
resource: an operation on a collection (listing it, creating in it) names the
collection's owner, which is at least the tenant. So an entry for one
repository does not cover listing or creating repositories in its
organisation, because its pattern is longer than the resource named.

A route with no template has the descriptor
`(service, none, method_action, none, tenant)`, where `method_action` is `read`
for a safe HTTP method and `write` otherwise.

### 3.2 When an entry covers a request

An entry `E` covers a descriptor `R` when all of these hold:

1. `E.type` names `R.service`.
2. `E.object_type` is absent, or equals `R.object_type`, or is a dotted prefix
   of it (`app` covers `app.secret`).
3. `R.action` is in the closure of `E.actions` (§2.3). For a route without a
   template, `write` means "one of `create`, `update`, `delete`".
4. `E.resources` is absent and every resource of `R` is in the selected
   tenant; or `R` names at least one resource and each resource of `R` is
   matched by some pattern of `E.resources` (§2.5). An entry with `resources`
   therefore never covers a route without a template.
5. `E.filter` is absent, or the service finds every resource of `R` matches it
   (§2.6).
6. `R` satisfies `E.limits` (§2.7).

A credential covers `R` when one of its entries does, on its own: two entries
that each cover part of a request do not together cover it. Nothing else in the
credential is consulted.

### 3.3 Deny by default for qualified entries

A qualified entry covers only routes that declare a template naming its object
type. A route without a template has no object type and names no resource, so
rules 2 and 4 of §3.2 admit only coarse entries to it. A credential holding
only qualified entries is therefore refused on every route that has not
declared a template.

### 3.4 Coarse entries keep their meaning

`git:read` covers every object type and every resource of the selected
organisation for reading, and `git:write` for creating, updating and deleting.
Two exceptions follow from §2.3:

- A route classified `pay`, `send` or `publish` is covered only by an entry
  that names that action. `billing:write` does not cover a checkout.
- A route classified `admin` is covered by `admin` only.

### 3.5 Narrowing

A narrowed credential's entry set `C` is a subset of its parent's set `P` when
every entry `c` of `C` is covered by one entry `p` of `P`, entry-wise:

- the same service;
- `p`'s object type is absent, equal to `c`'s, or a dotted prefix of it;
- `c`'s actions are in the closure of `p`'s;
- `p` has no `resources`, or `c` has `resources` and each pattern of `c` is
  matched by a pattern of `p`, where a `*` in `c` is matched only by a `*` in
  `p` at the same position or by a shorter `p`;
- `p`'s filter is absent, or `c`'s filter names each of `p`'s attributes with a
  subset of its values (it may add attributes);
- `c`'s limits are no looser than `p`'s: each limit `p` carries, `c` carries
  too, with a `max_requests` no greater, a `max_amount` of the same unit and
  currency and no greater value, and an `expires` no later.

The narrowed credential's `exp` is no later than its parent's. A requested
entry must also pass §2.2 and §2.8 against the registry: a pattern longer than
its object type's resources (§2.5), or an undeclared filter attribute or value,
is refused.

A request to narrow that is not a subset **fails**, naming the entries that are
not covered. It is never answered with the intersection, because a caller who
receives less than it asked for without being told cannot tell a narrowing it
chose from one imposed on it.

## 4. Tokens

### 4.1 The narrowed JWT

A narrowed credential is a JWT ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519))
access token signed as a JWS ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)).
Its claims include:

| Claim                              | Content                                                                                                                                                                               |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authorization_details` or `scope` | The entries (§2.2). Exactly one of the two is present                                                                                                                                 |
| `jti`                              | Required, unique per token                                                                                                                                                            |
| `parent_jti`                       | The `jti` of the credential it was narrowed from                                                                                                                                      |
| `act`                              | The [RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1) actor claim: `act.sub` is the principal that requested the narrowing; a nested `act` records an earlier actor |
| `aud`                              | The audiences of the services its entries name; a string or an array                                                                                                                  |
| `iss`, `iat`, `nbf`, `exp`         | As RFC 7519 defines them                                                                                                                                                              |

## 5. Validating a credential

A verifier validates a credential in this order, and each failure is a distinct
result (the reason codes are in [the runner contract](./runner-contract.md#5-reason-codes)):

1. **Parse** the JWS compact serialization. The algorithm must be one the
   verifier is configured for; `none` and every symmetric (`HS*`) algorithm
   are refused.
2. **Find the key and check the signature.** Keys come from the issuer's JSON
   Web Key Set ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) and are
   cached. A key is trusted for the cache period after its last successful
   fetch. A token whose `kid` is not in a fresh cache triggers one refetch,
   rate-limited to one per minimum interval; after the cache period, the cache
   is refreshed before use, and if the key set cannot be fetched the token is
   refused as unverifiable, never accepted. A verifier that holds no key set
   fetches it before its first validation, and while it cannot, it refuses
   every token. A production configuration refuses a key
   set that contains one of this corpus's test keys
   ([`keys/README.md`](../keys/README.md)).
3. **Check the registered claims**: `iss` equals the configured issuer; `aud`
   includes the verifier's audience; `exp`, `nbf` and `iat` within the
   configured skew `s` (refused when `now >= exp + s`, when `now < nbf - s`, or
   when `iat > now + s`); `jti` is present.
4. **Parse `act`**: each level is an object with a string `sub`, and the
   nesting is no deeper than the configured bound. The actor chain is the
   `sub` of each level, outermost first.
5. **Canonicalize the entries** (§2.2), refusing anything unknown or
   malformed.
6. **Decide coverage** (§3.2): covered, or insufficient scope (§6.1).

## 6. Refusals

### 6.1 The refusal

A request the credential does not cover is refused with status `403`, the
problem type `…/insufficient-scope` of the refusing API, and the header
`WWW-Authenticate: Bearer error="insufficient_scope", scope="<compact>"`
([RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)). The
problem document ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) carries
these extension members:

| Member                           | Content                                                                                                                                                                                  |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `required_scope`                 | The compact string of the smallest entry that covers this request: `<service>[.<object type>]:<action>[:<resource>]` built from the request descriptor's single resource, with no filter |
| `required_authorization_details` | The same entry in canonical form                                                                                                                                                         |
| `approval`                       | `per_call` when the action is `pay`, `send` or `publish`; absent otherwise                                                                                                               |
| `filter_mismatch`                | The attribute names whose filter the resource failed, sorted, when a filter refused it; never their values                                                                               |

The refusal names only what this request lacked. It never lists the
credential's other entries or its parent. The schema of these members is
[`schemas/problem-extension.schema.json`](../schemas/problem-extension.schema.json).

## 7. What this statement does not fix

The corpus asserts nothing on these points, and a vector never depends on
them:

- `required_scope` for a request whose descriptor names several resources, for
  a route without a template, or for a request whose tenant is not the
  selected organisation: the vectors record `null`, meaning "not compared".
- Which entry is reported as the matched one when several cover a request.
- The order of the values of one filter attribute, and of several resource
  patterns of one entry, in a canonical object: vectors use one order only.
- A limit carried by a coarse entry, the members and format of
  `request_digest` (it binds one approved request: its method, its path and
  a digest of its RFC 8785 canonical body), and the
  `insufficient_user_authentication` challenge.
