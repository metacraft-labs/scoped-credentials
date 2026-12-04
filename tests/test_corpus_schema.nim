## Structural tests of the conformance corpus.
##
## They check the corpus against its own rules (docs/runner-contract.md §2 and
## §6), not any implementation of the semantics: those are each port's corpus
## runner. Everything runs against the real files of this checkout; there are
## no mocks. Each test also runs its check on a deliberately broken in-memory
## copy and requires the breakage to be reported, so a check that reports
## nothing whatever its input cannot pass.

import std/[json, os, sets, strutils, tables, unittest]
import ../tools/corpus/corpus
import ../tools/corpus/miniregex

let root = currentSourcePath().parentDir.parentDir

proc show(problems: seq[string]) =
  for p in problems:
    checkpoint p

suite "conformance corpus":
  var store = loadSchemaStore(root / "schemas")
  let c = loadCorpus(root)

  test "test_schemas_use_only_the_supported_profile":
    let problems = store.profileProblems()
    show problems
    check problems.len == 0
    # Control: a schema with a keyword outside the profile is reported.
    var broken = store
    broken.docs["probe.schema.json"] = %*{"type": "string", "format": "uri"}
    check broken.profileProblems().len == 1

  test "test_corpus_vectors_validate_against_their_schema":
    let vs = c.vectors
    var problems =
      c.schemaProblems(store) & identityProblems(vs, c.sections) & c.manifestProblems() &
      c.referenceProblems()
    show problems
    check problems.len == 0
    # Vacuity guards: every manifest suite has vectors, and the statement has
    # the sections the vectors cite.
    check vs.len == c.manifest["total"].getInt
    check vs.len >= 300
    check c.files.len == 11
    check "3.2" in c.sections and "2.8" in c.sections
    # Falsifiers, on in-memory copies: a rationale citing a section absent
    # from the statement, and an identifier reused, are each reported.
    var badCite = vs
    badCite[0].node = badCite[0].node.copy
    badCite[0].node["rationale"] =
      %(badCite[0].node["rationale"].getStr & "; see §9.9")
    let citeProblems = identityProblems(badCite, c.sections)
    check citeProblems.len == 1
    check "§9.9" in citeProblems.join("\n")
    var dup = vs
    dup.add dup[1]
    let dupProblems = identityProblems(dup, c.sections)
    check dupProblems.len == 1
    check "already used" in dupProblems.join("\n")
    # And the schema refuses a vector whose rationale cites nothing.
    var noCite = c.files["coverage"].copy
    noCite["vectors"][0]["rationale"] = %"covers the request without a citation"
    check store.validate(noCite, VectorSchema).len > 0
    # And a vector of any suite without its recorded mutation: every vector
    # is shown to discriminate, not only the coverage and narrowing ones.
    for suite in ["grammar", "jwt", "registry"]:
      var noMutation = c.files[suite].copy
      noMutation["vectors"][0].delete("mutation")
      checkpoint suite
      check store.validate(noMutation, VectorSchema).len > 0

  test "test_implication_suite_is_exhaustive":
    let actions = store.actionList()
    check actions.len == 9 # the eight stored actions and the write alias
    let problems = c.implicationProblems(actions)
    show problems
    check problems.len == 0
    # Vacuity guard: the expected count is computed from the action list, so
    # dropping any one pair is a shortfall.
    var short = c
    short.files["implication"] = c.files["implication"].copy
    short.files["implication"]["vectors"].elems.setLen(80)
    let shortProblems = short.implicationProblems(actions)
    check shortProblems.len == 2 # the count, and the missing pair named
    check "missing pair" in shortProblems.join("\n")

  test "test_registry_entry_without_tenant_kind_is_refused":
    # The registry suite carries the entry as a must-not-validate vector...
    var withoutKind: JsonNode = nil
    for v in c.files["registry"]["vectors"]:
      if not v["input"]["entry"].hasKey("tenant_kind") and
          not v["expected"]["valid"].getBool:
        withoutKind = v
    require withoutKind != nil
    check withoutKind["expected"]["refused_by"].getStr == "schema"
    # ...and the registry checker refuses it, naming the missing member.
    let (stage, problems) = store.registryEntryProblems(withoutKind["input"]["entry"])
    show problems
    check stage == "schema"
    check problems.len == 1
    check "tenant_kind" in problems.join("\n")
    # Negative control: the same entry with tenant_kind "organization"
    # validates in the same run, so the refusal is about the missing member.
    var withKind = withoutKind["input"]["entry"].copy
    withKind["tenant_kind"] = %"organization"
    let (controlStage, controlProblems) = store.registryEntryProblems(withKind)
    show controlProblems
    check controlStage == ""
    check controlProblems.len == 0

  test "test_registry_suite_and_fixtures_agree_with_the_checker":
    let fixtures = c.fixtureProblems(store)
    show fixtures
    check fixtures.len == 0
    var checked = 0
    for v in c.files["registry"]["vectors"]:
      let (stage, problems) = store.registryEntryProblems(v["input"]["entry"])
      let expectValid = v["expected"]["valid"].getBool
      checkpoint v["id"].getStr & ": " & problems.join("; ")
      check (problems.len == 0) == expectValid
      if not expectValid:
        check stage == v["expected"]["refused_by"].getStr
      inc checked
    check checked == c.files["registry"]["vectors"].len and checked > 0

  test "test_compact_schema_agrees_with_grammar_suite":
    # The compact-entry schema's pattern accepts exactly the grammar vectors
    # that expect a canonical object, and refuses exactly the others: the
    # schema and the suite state the same grammar.
    var valid, refused = 0
    for v in c.files["grammar"]["vectors"]:
      let s = v["input"]["compact"]
      let ok = store.validate(s, "compact-entry.schema.json").len == 0
      let expectValid = v["expected"]["result"].getStr == "valid"
      checkpoint v["id"].getStr & " " & s.getStr
      check ok == expectValid
      if expectValid:
        inc valid
      else:
        inc refused
    check valid > 10 and refused > 10

  test "test_regex_subset_refuses_what_it_does_not_implement":
    for bad in ["a(?=b)", "\\bword", "a{2,1}", "(a", "a)", "[z-a]", "a**", "\\1"]:
      expect RegexError:
        discard compileRegex(bad)
    check compileRegex("^a(b|c)*d{2}$").search("abcbdd")
    check not compileRegex("^a(b|c)*d{2}$").search("abcbd")
    check compileRegex("[^\\s]+").search("x")
    check not compileRegex("^[^\\s]+$").search("a b")
