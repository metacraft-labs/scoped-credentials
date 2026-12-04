# AGENTS.md

The conformance corpus for scoped credentials: vectors (`vectors/`), JSON
Schemas (`schemas/`), the statement of the semantics every vector cites
(`docs/semantics.md`), the runner contract (`docs/runner-contract.md`), the
jwt suite's test keys (`keys/`), and the Nim tooling that checks the corpus
against its own rules (`tools/`, `tests/`).

## Repository class and branches

- A **product** repository: mainline `dev`, default branch `stable`. Feature
  work lands on `agents` by a fast-forward push and reaches `dev` through a
  promotion pull request. No CI runs on `agents`; run the gates below
  locally before pushing.
- It is **public**. File content, commit messages and links must never name
  or cite private repositories, plans, milestones, internal issue ids or local
  paths; `just check-public-boundary` (part of `just lint`) greps for them.
  The statement in `docs/semantics.md` is self-contained: a rule a vector
  needs is stated there, citing only public standards.

## Commands

Inside the dev shell (`nix develop`, or direnv):

```sh
just test      # the structural tests and the registry checker over the fixtures (a few seconds)
just lint      # nph, nim check, ruff, shellcheck, nixfmt, the jwt-suite drift check, the public-boundary check
just format    # nph, ruff format, nixfmt
just generate-jwt-vectors   # after changing scripts/generate_jwt_vectors.py
nix build .#default         # the corpus package, which also runs the tests
```

The complete suite takes a few seconds; run all of it while developing.

## Layout

| Path                              | Contents                                                                                               |
| --------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `docs/semantics.md`               | The rules; vectors cite its sections as `§<number>`                                                    |
| `docs/runner-contract.md`         | How a port reads vectors and reports results; the reason codes                                         |
| `docs/contributors/`              | How to add a vector                                                                                    |
| `schemas/`                        | Canonical entry, compact entry, registry entry, problem document, vector file, manifest, runner report |
| `vectors/`                        | One file per suite, `manifest.json`, and `fixtures/registries.json`                                    |
| `keys/`                           | Test keys, key sets and thumbprints for the jwt suite                                                  |
| `scripts/generate_jwt_vectors.py` | Writes the jwt suite and the key sets                                                                  |
| `tools/corpus/`                   | Schema validator (a declared subset of draft 2020-12), regex subset, corpus checks                     |
| `tools/check_registry_entry.nim`  | The registry checker                                                                                   |
| `tests/test_corpus_schema.nim`    | The structural tests                                                                                   |

## Rules that are easy to break

- A vector's expected result follows from `docs/semantics.md` as written. If
  the statement does not settle a case, do not write a vector for it: list it
  in §7 of the statement instead.
- Never renumber a section of the statement; vectors cite the numbers.
- Never hand-edit `vectors/jwt.json`, `keys/*.jwks.json` or
  `keys/thumbprints.json`: change the generator and regenerate.
- Changing an expected result is a major version of the corpus
  (`just bump-version`); adding vectors is a minor one.
- The schemas use only the keywords and regex constructs listed in
  `schemas/README.md`; the tests refuse anything else.
