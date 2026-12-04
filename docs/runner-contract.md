# The Reference Runner Contract

How an implementation of [the semantics](./semantics.md) (a "port") reads the
corpus and reports its result. A port's runner is a thin adapter: it loads the
files described here, hands each vector's input to the port's own functions,
compares the port's answer with the vector's expected result exactly as §4
says, and reports one result per vector identifier as §6 says.

## 1. Layout

| Path                               | Contents                                                                                      |
| ---------------------------------- | --------------------------------------------------------------------------------------------- |
| `vectors/manifest.json`            | The corpus version, and for each suite its file and its vector count                          |
| `vectors/<suite>.json`             | One file per suite: `{"suite": …, "vectors": [ … ]}`                                          |
| `vectors/fixtures/registries.json` | The registry entries (§2.8 of the semantics) vectors refer to by service name                 |
| `keys/`                            | The test signing keys and key sets of the `jwt` suite ([`keys/README.md`](../keys/README.md)) |
| `schemas/`                         | The JSON Schemas; `vector-file.schema.json` is the format of every suite file                 |
| `docs/semantics.md`                | The statement every rationale cites                                                           |

The suites are `grammar`, `canonical`, `implication`, `coverage`, `narrowing`,
`tenant`, `filter`, `limits`, `jwt`, `challenge` and `registry`. A runner that
meets a suite name it does not know fails; it never skips it.

## 2. Every vector

```json
{
  "id": "coverage-012",
  "section": "3.1",
  "rationale": "§3.1: a listing names the organisation, and an entry for one repository is longer than that",
  "mutation": "Let a pattern match a resource shorter than itself.",
  "input": {},
  "expected": {}
}
```

- `id` is unique across the corpus and never reused for a different vector.
- `section` is the section of the semantics the vector tests; `rationale`
  cites it, and possibly others, as `§<number>`.
- `mutation` is a change to an implementation that makes the vector fail.
  Every vector carries one, so every vector is shown to discriminate; a port's
  release check re-applies the recorded mutations of the `coverage` and
  `narrowing` suites and requires each to turn its vector red.
- `input` and `expected` depend on the suite (§3).

## 3. Inputs and expected results, by suite

Common shapes:

- **entry**: a compact string (§2.1) or a canonical object (§2.2). A runner
  canonicalizes a list of entries as the `scope` claim or the
  `authorization_details` claim would be.
- **registry**: an array of service names, each the key of an entry in
  `vectors/fixtures/registries.json`. These are the registry entries the
  verifier has loaded; a service not listed is unregistered.
- **request**: a descriptor `{"service", "object_type", "action",
"resources"}`; `object_type` and `resources` are `null` for a route without a
  template, whose `action` is then `read` or `write`.
- **service_records**: what the runner, playing the service, knows:
  `attributes` (resource to attribute name to value), `attributes_after` (the
  values an `update` would write), and `tenant_owners` (a tenant of a kind
  other than `organization` to the organisation that owns it).
- **decision**: `{"decision": "covered"}`;
  `{"decision": "insufficient_scope", "required_scope": <compact or null>,
"approval": "per_call" (only when present), "filter_mismatch": [ … ] (only
when present)}`; or `{"decision": "refused", "reason": <code>}` (§5).

| Suite                          | `input`                                                                                                                                                                                                       | `expected`                                                                                                     |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `grammar`                      | `{"compact": <string>}`, parsed with no registry                                                                                                                                                              | `{"result": "valid", "canonical": <object>}` or `{"result": "refused"}`                                        |
| `canonical`                    | `{"registry", "a": <entries or scope claim>, "b": <…>}`, where a string is a `scope` claim and an array a list of entries                                                                                     | `{"result": "equal"}`, `{"result": "not_equal"}`, or `{"result": "refused", "side": "a" or "b", "reason"}`     |
| `implication`                  | `{"held": <action>, "required": <action>}`                                                                                                                                                                    | `{"implies": <boolean>}`                                                                                       |
| `coverage`, `tenant`, `filter` | `{"registry", "entries", "selected_organization", "request", "service_records"}`                                                                                                                              | a decision; for a filtered listing also `"visible"`, the resources of `request.collection` the service returns |
| `narrowing`                    | `{"registry", "parent": {"entries", "exp"}, "child": {"entries", "exp"}}`                                                                                                                                     | `{"result": "subset"}` or `{"result": "refused", "reason", "uncovered": [<canonical objects>]}`                |
| `limits`                       | `{"registry", "credentials": [{"jti", "entries"}], "selected_organization", "service_records" (optional), "consumption_store": <boolean>, "requests": [{"credential": <index>, "request", "now", "amount"}]}` | `{"decisions": [<decision>, …]}`, one per request, in order, against one store                                 |
| `jwt`                          | `{"token", "now", "verifier", "key_set"}` (below)                                                                                                                                                             | `{"result": "valid", "jti", "parent_jti", "actor_chain", "entries"}` or `{"result": "refused", "reason"}`      |
| `challenge`                    | `{"problem_type", "request"}` with one resource, and `filter_mismatch` when a filter refused                                                                                                                  | `{"www_authenticate": <exact header value>, "problem": <document>}`                                            |
| `registry`                     | `{"entry": <registry entry>}`                                                                                                                                                                                 | `{"valid": <boolean>}`; an invalid entry also names `"refused_by"`: `schema` or `checker`                      |

The `jwt` suite's `verifier` is `{"issuer", "audience", "skew", "max_act_depth",
"algorithms", "profile"}` (`profile` is `test` or `production`), and its
`key_set` is `{"cached": <key set name or null>, "fetched_at", "cache_period",
"last_refetch_at", "refetch_min_interval", "publisher": <key set name or
null>}`. A key set name is a file `keys/<name>.jwks.json`. `cached: null` is a
verifier that has never fetched; `publisher: null` is an unreachable issuer. A
valid result also reports `"refetches"`, the number of key-set fetches the
validation made.

## 4. Comparing

- JSON values compare structurally: object member order is irrelevant, array
  order matters, except that a set of entries (`entries`, `uncovered`) is
  compared as a set of canonical objects.
- A canonical object compares on its members after canonicalization (§2.2 of
  the semantics: sorted `actions`).
- `"required_scope": null` means the corpus does not fix it (§7 of the
  semantics): the runner does not compare it. Every other member of `expected`
  is compared, and a member the port returns that `expected` lacks is a
  failure, except in a problem document, where RFC 9457's `title`, `detail`
  and `instance` are free text and not compared.
- The runner plays the service: it evaluates the filter the verifier returns
  against `service_records`, resolves tenants through `tenant_owners`, and for
  `limits` keeps one in-memory consumption store for the whole request
  sequence (or none, when `consumption_store` is false). A vector without
  `service_records` gives the service no records: no attribute can be
  determined, and no tenant of a kind other than `organization` resolves to
  the selected organisation (§2.4 rule 2 of the semantics).

## 5. Reason codes

A refusal names one reason. The codes are:

| Code                                                                                                                                           | Meaning                                                                                           |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `malformed_entry`                                                                                                                              | An entry does not parse (§2.1) or is malformed (§2.2)                                             |
| `unknown_member`                                                                                                                               | An entry carries a member §2.2 does not define                                                    |
| `unregistered_service`                                                                                                                         | An entry's `type` is not `https://metacraft-labs.com/authz/<service>` for a loaded registry entry |
| `unregistered_object_type`                                                                                                                     | An entry's `object_type` is not registered for its service                                        |
| `undeclared_filter_attribute`, `undeclared_filter_value`                                                                                       | §2.6                                                                                              |
| `unenforced_limit`                                                                                                                             | An entry carries a limit its service does not declare (§2.7)                                      |
| `cross_tenant_pattern`                                                                                                                         | A pattern's tenant segment is `*` (§2.4 rule 3)                                                   |
| `pattern_too_long`                                                                                                                             | A pattern names more segments than its object type's resources (§2.5)                             |
| `no_consumption_store`                                                                                                                         | `max_requests` with no store configured (§2.7)                                                    |
| `not_subset`, `exp_later`                                                                                                                      | A narrowing that fails (§3.5)                                                                     |
| `malformed_token`, `unsupported_algorithm`, `unknown_key`, `bad_signature`, `key_set_stale`, `key_set_never_fetched`, `test_key_in_production` | Steps 1 and 2 of §5                                                                               |
| `wrong_issuer`, `wrong_audience`, `expired`, `not_yet_valid`, `issued_in_future`, `missing_jti`, `entries_in_both_claims`                      | Step 3 of §5 and §4.1                                                                             |
| `malformed_act`, `act_too_deep`                                                                                                                | Step 4 of §5                                                                                      |

## 6. Reporting

A runner prints one line per vector, `PASS <id>` or `FAIL <id>: <what
differed>`, and writes a JSON report valid under
[`schemas/runner-report.schema.json`](../schemas/runner-report.schema.json):
the corpus version it ran, the port's name and version, one result per vector
identifier (`pass` or `fail`), and a count per suite.

It exits `0` only when every vector passed, and fails, whatever the vectors
say, when:

- a suite in the manifest reports zero vectors, or a suite's count differs
  from the manifest's;
- the total is below the manifest's total;
- a vector identifier is reported twice, or not at all.

There is no "skipped": a vector a port cannot run is a failure.

## 7. Versions

The corpus version is `corpus_version` in `vectors/manifest.json`, under
[semantic versioning](https://semver.org/). Adding vectors whose expected
results follow from the current statement is a minor version. Changing an
expected result, or what a section of the statement says, is a major version.
A port's release names the corpus version it passes.
