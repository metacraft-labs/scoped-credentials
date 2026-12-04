# AGENTS.md

The conformance corpus for scoped credentials: vectors (`vectors/`), JSON
Schemas (`schemas/`), the statement of the semantics every vector cites
(`docs/semantics.md`), the runner contract (`docs/runner-contract.md`), the
jwt suite's test keys (`keys/`), and the Nim tooling that checks the corpus
against its own rules (`tools/`, `tests/`). It also holds the two verifiers
that pass it: the Nim package `scoped_credentials` (`nim/`) and its .NET port
`Metacraft.ScopedCredentials` with its ASP.NET Core integration (`dotnet/`),
each with its corpus runner.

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
just test-nim all           # the Nim verifier: its tests, every corpus vector, the mutation release check
just test-dotnet all        # the .NET port: its MSTest suite (with the differential test against the Nim
                            # package), every corpus vector, the mutation release check
just lint      # nph, nim check, ruff, shellcheck, nixfmt, dotnet format and a warning-free .NET build,
               # the jwt-suite drift check, the public-boundary check
just format    # nph, ruff format, nixfmt, dotnet format
just dotnet-lock            # after changing a NuGet dependency: rewrite the packages.lock.json files
just generate-jwt-vectors   # after changing scripts/generate_jwt_vectors.py
nix build .#default         # the corpus package, which also runs the tests
```

The complete suite takes a few seconds; run all of it while developing.

## Layout

| Path                                | Contents                                                                                                                                                                                                                                                       |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `docs/semantics.md`                 | The rules; vectors cite its sections as `§<number>`                                                                                                                                                                                                            |
| `docs/runner-contract.md`           | How a port reads vectors and reports results; the reason codes                                                                                                                                                                                                 |
| `docs/contributors/`                | How to add a vector                                                                                                                                                                                                                                            |
| `schemas/`                          | Canonical entry, compact entry, registry entry, problem document, vector file, manifest, runner report                                                                                                                                                         |
| `vectors/`                          | One file per suite, `manifest.json`, and `fixtures/registries.json`                                                                                                                                                                                            |
| `keys/`                             | Test keys, key sets and thumbprints for the jwt suite                                                                                                                                                                                                          |
| `scripts/generate_jwt_vectors.py`   | Writes the jwt suite and the key sets                                                                                                                                                                                                                          |
| `tools/corpus/`                     | Schema validator (a declared subset of draft 2020-12), regex subset, corpus checks                                                                                                                                                                             |
| `tools/check_registry_entry.nim`    | The registry checker                                                                                                                                                                                                                                           |
| `tests/test_corpus_schema.nim`      | The structural tests                                                                                                                                                                                                                                           |
| `nim/src/`                          | The Nim verifier, package `scoped_credentials` (`nim/scoped_credentials.nimble`), and the CLI credential contract, package `credential_contract` (`credential_contract.nimble` at the root, sources `nim/src/credential_contract/`)                            |
| `nim/tests/`                        | Their tests; `test_jwks_cache.nim` runs a local HTTP key publisher; `test_credential_contract.nim` builds `fixture_cli.nim` for three tool prefixes and runs them against `fixture_api.nim`, a local HTTP API and identity provider; the others are in-process |
| `nim/tools/corpus_runner.nim`       | The Nim corpus runner; `nim/tools/mutants.json` maps each coverage and narrowing vector to its mutant                                                                                                                                                          |
| `nim/tools/differential_decide.nim` | Decides generated cases with the Nim package for the .NET port's differential test                                                                                                                                                                             |
| `dotnet/src/`                       | The .NET port, `Metacraft.ScopedCredentials`, and `Metacraft.ScopedCredentials.AspNetCore`                                                                                                                                                                     |
| `dotnet/tests/`                     | The .NET corpus runner (with its `mutants.json`) and the MSTest suite: `Unit/`, `AspNetCore/`, `Differential/`                                                                                                                                                 |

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
- The Nim verifier passes every vector. A new `coverage` or `narrowing`
  vector also needs its recorded mutation in the verifier: a
  `mutant("<vector id>")` branch where the mutation changes the code, and a
  row in `nim/tools/mutants.json` repeating the vector's `mutation` text.
  `just test-nim corpus` fails until both exist and the mutant turns the
  vector red. The branches are compiled only with
  `-d:scopedCredentialsMutants`; never make one reachable any other way.
- The .NET port makes every decision the Nim verifier makes, and both pass
  every vector. A new `coverage` or `narrowing` vector also needs its
  mutation in the .NET port: a `Mutants.On("<vector id>")` branch, compiled
  only into the configuration `Mutants`, and a row in
  `dotnet/tests/Metacraft.ScopedCredentials.CorpusRunner/mutants.json`;
  `just test-dotnet corpus` fails until both exist. A change to either port's
  behaviour is made in both, in one commit; the differential test
  (`just test-dotnet`) fails on any disagreement.
- The verifier never terminates the program and holds no global state
  (`mutants.nim`'s switch, and `MutantSwitch` in .NET, exist only in the
  mutation builds). Signatures and digests are libcrypto's in Nim and
  System.Security.Cryptography's (NSec's for Ed25519) in .NET; never
  implement a cryptographic primitive here.
- NuGet dependencies are pinned by version (`dotnet/Directory.Packages.props`)
  and by hash (`packages.lock.json`, restored in locked mode); change them
  only with `just dotnet-lock`.
