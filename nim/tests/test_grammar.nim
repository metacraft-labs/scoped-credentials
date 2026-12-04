## The compact and canonical forms beyond the corpus's grammar and canonical
## suites: the printer, and the members whose malformed spellings the corpus
## does not enumerate. Pure functions over strings and JSON; no mocks.

import std/[json, options, os, unittest]
import ../src/scoped_credentials
import ./helpers

proc reasonOf(body: proc()): string =
  try:
    body()
    "accepted"
  except RefusedError as e:
    e.refusal.code

suite "grammar":
  test "test_printer_round_trips_every_valid_grammar_vector":
    var n = 0
    for v in parseFile(repoRoot / "vectors" / "grammar.json")["vectors"]:
      if v["expected"]["result"].getStr != "valid":
        continue
      let e = parseCompact(v["input"]["compact"].getStr)
      var reparsed: seq[Entry]
      for s in compactStrings(e):
        reparsed.add parseCompact(s)
      check sameEntrySet(mergeEntries(reparsed), @[e])
      inc n
    # Vacuity guard: the corpus has 21 valid compact strings.
    check n == 21

  test "test_printer_spells_one_string_per_action_and_pattern":
    let e = parseCanonical(
      %*{
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["update", "read"],
        "object_type": "repo",
        "resources": ["org_8f3/b", "org_8f3/a"],
      }
    )
    check compactStrings(e) ==
      @[
        "git.repo:read:org_8f3/a", "git.repo:read:org_8f3/b",
        "git.repo:update:org_8f3/a", "git.repo:update:org_8f3/b",
      ]

  test "test_repeated_filter_attribute_or_value_is_refused":
    check reasonOf(
      proc() =
        discard parseCompact("t.x:read:o[a=b;a=c]")
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCompact("t.x:read:o[a=b|b]")
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCompact("t.x:read:o[a=b]]")
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCompact("t.x:read:o]")
    ) == "malformed_entry"
    # Control: the same filter spelled once parses.
    check reasonOf(
      proc() =
        discard parseCompact("t.x:read:o[a=b|c;d=e]")
    ) == "accepted"

  test "test_canonical_members_are_checked_whole":
    let base = %*{"type": "https://metacraft-labs.com/authz/git", "actions": ["read"]}
    proc with(k: string, v: JsonNode): JsonNode =
      result = base.copy
      result[k] = v

    check reasonOf(
      proc() =
        discard parseCanonical(base)
    ) == "accepted"
    check reasonOf(
      proc() =
        discard parseCanonical(with("actions", %["read", "read"]))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("resources", %["o/a", "o/a"]))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("resources", %["o/a b"]))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("limits", %*{}))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("limits", %*{"max_requests": 0}))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("limits", %*{"max_calls": 1}))
    ) == "unknown_member"
    check reasonOf(
      proc() =
        discard parseCanonical(
          with(
            "limits", %*{"max_amount": {"value": 1, "unit": "minor", "currency": "USD"}}
          )
        )
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("request_digest", %*{}))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("locations", %["http://a/"]))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(with("object_type", %"Repo"))
    ) == "malformed_entry"
    check reasonOf(
      proc() =
        discard parseCanonical(%"git:read")
    ) == "malformed_entry"

  test "test_scope_claim_spacing":
    check parseScopeClaim("").len == 0
    check parseScopeClaim("git:read git:update").len == 2
    for bad in [
      "git:read  git:update", " git:read", "git:read ", "git:read\tgit:update"
    ]:
      check reasonOf(
        proc() =
          discard parseScopeClaim(bad)
      ) == "malformed_entry"

  test "test_a_coarse_limit_needs_every_object_type_to_enforce_it":
    # git:read with max_requests reaches issue routes, which do not declare
    # max_requests; the limit would be ignored there, so it is refused.
    let reg = fixtureRegistry("git", "billing")
    let coarse = parseCanonical(
      %*{
        "type": "https://metacraft-labs.com/authz/git",
        "actions": ["read"],
        "limits": {"max_requests": 1},
      }
    )
    check reasonOf(
      proc() =
        checkAgainstRegistry(reg, coarse)
    ) == "unenforced_limit"
    # Control: billing's only type declares every limit, so its coarse entry
    # may carry one.
    var billing = coarse
    billing.service = "billing"
    check reasonOf(
      proc() =
        checkAgainstRegistry(reg, billing)
    ) == "accepted"

  test "test_registry_refuses_a_second_entry_for_one_service":
    var reg = fixtureRegistry("git")
    let all = parseFile(repoRoot / "vectors" / "fixtures" / "registries.json")
    expect RegistryError:
      reg.add parseRegistryEntry(all["git"])
    check reg.lookup("git").isSome
