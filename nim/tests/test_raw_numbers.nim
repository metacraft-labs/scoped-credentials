## A JSON number is never read as a string (RFC 8259 §6 and §7: a number and
## a string are different values).
##
## `std/json` holds an integer literal outside the 64-bit range as a node of
## kind `JString` carrying its digits (`jsonvalues.nim`), so a reader that
## tests only the kind took `99999999999999999999` for the string
## `"99999999999999999999"`: a registry entry whose `audiences` held such a
## number validated, a canonical entry naming one as a resource or a filter
## value parsed, and a token whose `jti`, `iss` or `act.sub` was one passed.
## The .NET port refused each. Every test below was red before the fix and
## has its quoted control in the same test, so a fix that refused the digits
## themselves would fail too.
##
## Mocks: none of the code under test is replaced. The verifier's key set is
## installed with `KeyCache.seed`, as in `test_verifier.nim`; tokens are
## signed by the `openssl` command with the corpus's test keys.

import std/[json, os, unittest]
import ../src/scoped_credentials
import ./helpers

const T0 = 1_900_000_000'i64
const Big = "99999999999999999999" # 2^66 > 10^20 - 1 > 2^63 - 1

proc big(): JsonNode =
  ## The integer `Big` as std/json parses it from a document.
  parseJson(Big)

proc arr(items: varargs[JsonNode]): JsonNode =
  result = newJArray()
  for i in items:
    result.add i

let registry = fixtureRegistry("git", "codetracer")

proc newTestVerifier(): Verifier =
  result = newVerifier(
    VerifierConfig(
      token: TokenConfig(
        issuer: "https://issuer.corpus.invalid",
        audience: "https://api.example.test/git",
        skew: 60,
        maxActDepth: 2,
        algorithms: @[jaRS256],
        orgRoleProjectId: TestProject,
      ),
      profile: vpTest,
      keys: KeyCacheConfig(
        jwksUri: "https://issuer.corpus.invalid/jwks",
        cachePeriod: 3600,
        refetchMinInterval: 60,
        fetcher: proc(uri: string): FetchResult {.gcsafe, raises: [].} =
          FetchResult(ok: false, error: "not fetched in this test"),
      ),
    ),
    registry,
    TestClock(now: T0 + 10).clockOf,
  )
  result.keyCache.seed(parseKeySet(corpusKeySet("corpus-set-1")), T0)

proc entryReason(n: JsonNode): string =
  try:
    discard parseCanonical(n)
    "valid"
  except RefusedError as e:
    e.refusal.code

suite "raw numbers":
  test "test_raw_number_is_not_a_string":
    check big().kind == JString # what std/json does, and why this file exists
    check big().isRawNumber
    check not big().isJsonString
    check (%Big).isJsonString
    check not (%Big).isRawNumber
    check not (%"-x").isRawNumber
    check (%"").isJsonString

  test "test_token_claims_holding_a_raw_number_are_refused":
    let v = newTestVerifier()
    let entries = %*[
      {
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["read"],
        "object_type": "repo",
        "resources": ["org_8f3/col_1"],
      }
    ]
    proc reasonFor(claims: JsonNode): string =
      let r = v.validate(corpusToken(claims))
      if r.ok: "valid" else: r.refusal.code

    for name in ["jti", "parent_jti", "sub", "iss", "aud"]:
      var c = baseClaims(T0, entries)
      c[name] = big()
      check reasonFor(c) == "malformed_token"
    var a = baseClaims(T0, entries)
    a["aud"] = %*["https://api.example.test/git"]
    a["aud"].add big()
    check reasonFor(a) == "malformed_token"
    var act = baseClaims(T0, entries)
    act["act"] = %*{"sub": big()}
    check reasonFor(act) == "malformed_act"
    var scope = baseClaims(T0, entries)
    scope.delete("authorization_details")
    scope["scope"] = big()
    check reasonFor(scope) == "malformed_entry"
    # Controls: the same digits as strings are ordinary claim values.
    var quoted = baseClaims(T0, entries)
    quoted["jti"] = %Big
    quoted["parent_jti"] = %Big
    quoted["sub"] = %Big
    check reasonFor(quoted) == "valid"

  test "test_canonical_entry_holding_a_raw_number_is_malformed":
    let base = %*{
      "type": "https://metacraft-labs.com/authz/codetracer",
      "actions": ["read"],
      "object_type": "trace",
    }
    var resources = base.copy
    resources["resources"] = %*["org_8f3"]
    resources["resources"].add big()
    check entryReason(resources) == "malformed_entry"
    var filter = base.copy
    filter["filter"] = %*{"environment": [big()]}
    check entryReason(filter) == "malformed_entry"
    var objectType = base.copy
    objectType["object_type"] = big()
    check entryReason(objectType) == "malformed_entry"
    var amount = base.copy
    amount["limits"] =
      %*{"max_amount": {"value": 1, "unit": "minor", "currency": big()}}
    check entryReason(amount) == "malformed_entry"
    # A raw number in an entry list is neither a compact string nor an object.
    expect RefusedError:
      discard parseAuthorizationDetails(arr(big()))
    # Controls: quoted, the resource and the filter value parse.
    var quotedResource = base.copy
    quotedResource["resources"] = %*["org_8f3/" & Big]
    check entryReason(quotedResource) == "valid"
    var quotedFilter = base.copy
    quotedFilter["filter"] = %*{"environment": [Big]}
    check entryReason(quotedFilter) == "valid"

  test "test_registry_entry_holding_a_raw_number_is_refused":
    let all = parseFile(repoRoot / "vectors" / "fixtures" / "registries.json")
    var entry = all["git"].copy
    entry["audiences"] = arr(big())
    expect RegistryError:
      discard parseRegistryEntry(entry)
    var service = all["git"].copy
    service["service"] = big()
    expect RegistryError:
      discard parseRegistryEntry(service)
    # Control: the same digits as a string are an audience.
    var quoted = all["git"].copy
    quoted["audiences"] = %*[Big]
    check parseRegistryEntry(quoted).audiences == @[Big]

  test "test_rfc_8785_writes_a_raw_number_as_a_number":
    # RFC 8785 §3.2.2.3: every number is serialized as the double it denotes.
    check canonicalJson(%*{"n": big()}) == """{"n":100000000000000000000}"""
    check canonicalJson(%*{"n": %Big}) == "{\"n\":\"" & Big & "\"}"
    check canonicalJson(%*{"n": big()}) != canonicalJson(%*{"n": %Big})

  test "test_route_body_member_holding_a_raw_number_is_refused":
    let route = RouteTemplate(
      service: "git",
      objectType: "repo",
      action: acUpdate,
      resources: @[
        ResourceSource(
          tenantIsSelectedOrganization: true,
          segments:
            @[SegmentSource(places: @[ParamRef(location: plBody, name: "repository")])],
        )
      ],
    )
    proc reasonOf(body: JsonNode): string =
      var parts: RequestParts
      parts.body = body
      try:
        discard route.describe(parts, "org_8f3")
        "accepted"
      except RefusedError as e:
        e.refusal.code

    check reasonOf(%*{"repository": big()}) == "malformed_identifier"
    check reasonOf(%*{"repository": "col_1"}) == "accepted"
