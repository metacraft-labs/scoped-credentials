# Contributing to the corpus

## Adding a vector

1. Find the rule in [the semantics](../semantics.md). If no section settles
   the case, the vector cannot be written yet: the statement changes first,
   and a case it leaves open belongs in its §7.
2. Add the vector to `vectors/<suite>.json` with the next free identifier of
   that suite (`coverage-042`). Identifiers are never reused or renumbered.
3. Give it a `section` and a one-line `rationale` that cites that section, and
   any other it relies on, as `§<number>`.
4. Give it a `mutation`: a change to an implementation that makes this vector
   fail. Every vector has one, and the schema refuses a vector without it.
   Each port's release check re-applies the recorded mutations of the
   `coverage` and `narrowing` suites and requires them to turn their vectors
   red.
5. Update the suite's count and the total in `vectors/manifest.json`, and bump
   the corpus version: a new vector is a minor version, a changed expected
   result a major one.
6. Run `just test` and `just lint`.

A `coverage` or `narrowing` vector also needs its mutation in both
verifiers: in the Nim verifier a `mutant("<vector id>")` branch at the place
the mutation changes and a row in `nim/tools/mutants.json`, and in the .NET
port a `Mutants.On("<vector id>")` branch and a row in
`dotnet/tests/Metacraft.ScopedCredentials.CorpusRunner/mutants.json`, each
row with the vector's `mutation` text. `just test-nim corpus` and
`just test-dotnet corpus` each fail until their port has it. The release check
applies each mutant and requires its vector to fail, so a recorded mutation
that cannot fail its vector is found when the vector is added, not when a port
is released.

`jwt` vectors are not edited by hand: add them to
`scripts/generate_jwt_vectors.py` and run `just generate-jwt-vectors`.

## What the tests check

`tests/test_corpus_schema.nim` checks the corpus against its own rules, not
any implementation of them:

- every suite file validates against `schemas/vector-file.schema.json`, every
  identifier is unique and carries its suite's prefix, every rationale cites
  sections that exist, every vector records a mutation, and the manifest's
  counts are the files' counts;
- the `implication` suite holds every ordered pair of the eight actions and
  the `write` alias, the count computed from the action list in
  `schemas/canonical-entry.schema.json`;
- the registry checker refuses a registry entry without `tenant_kind`, and
  accepts the same entry with it;
- the registry suite's expectations and the fixtures agree with the checker;
- the compact-entry schema accepts exactly the `grammar` vectors expected to be
  valid;
- every schema keeps to the profile in `schemas/README.md`.

Each check is also run on a deliberately broken copy, which it must report.
