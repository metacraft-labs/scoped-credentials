# scoped-credentials: the conformance corpus. Run `just` for the recipe list.
#
# Every recipe runs inside the dev shell (`nix develop`, or direnv with the
# committed `.envrc`), which provides nim, nph, python3, ruff, openssl,
# shellcheck and nixfmt.

set shell := ["bash", "-euo", "pipefail", "-c"]

checker := "build/bin/scoped-credentials-check-registry"

default:
    @just --list

# Build the registry checker into build/bin/.
build:
    nim c -d:release --hints:off -o:{{ checker }} tools/check_registry_entry.nim

# Run the corpus's structural tests (tests/test_*.nim) and the registry
# checker over the fixtures. They read only the files of this checkout.
test: build
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/tests
    failed=()
    for t in tests/test_*.nim; do
      name="$(basename "$t" .nim)"
      echo "=== $name"
      if ! nim c --hints:off -o:"build/tests/$name" "$t" || ! "build/tests/$name"; then
        failed+=("$name")
      fi
    done
    echo "=== registry checker on the fixtures"
    python3 -c 'import json,sys; [open(f"build/tests/fixture-{k}.json","w").write(json.dumps(v)) for k,v in json.load(open("vectors/fixtures/registries.json")).items()]'
    if ! "{{ checker }}" --schemas schemas build/tests/fixture-*.json; then
      failed+=("registry-checker")
    fi
    if [ "${#failed[@]}" -gt 0 ]; then
      echo "FAILED: ${failed[*]}" >&2
      exit 1
    fi
    echo "all corpus tests passed"

alias t := test

# The Nim verifier (nim/). `just test-nim` runs its tests (nim/tests/test_*.nim);
# `just test-nim corpus` runs the corpus runner over every vector and then the
# release check, which re-applies the recorded mutations of the coverage and
# narrowing suites and requires each to turn its vector red; `just test-nim
# all` runs both. The tests sign tokens with the `openssl` command and start a
# local HTTP key publisher on 127.0.0.1.
test-nim what="unit":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ what }}" in unit|corpus|all) ;; *) echo "test-nim: unit, corpus or all" >&2; exit 2 ;; esac
    mkdir -p build/tests build/bin
    failed=()
    if [ "{{ what }}" = unit ] || [ "{{ what }}" = all ]; then
      for t in nim/tests/test_*.nim; do
        name="$(basename "$t" .nim)"
        echo "=== nim $name"
        if ! nim c --hints:off -o:"build/tests/nim-$name" "$t" || ! "build/tests/nim-$name"; then
          failed+=("$name")
        fi
      done
    fi
    if [ "{{ what }}" = corpus ] || [ "{{ what }}" = all ]; then
      echo "=== nim corpus runner"
      runner=build/bin/nim-corpus-runner
      if ! nim c --hints:off -d:ssl -o:"$runner" nim/tools/corpus_runner.nim ||
        ! "$runner" --report build/nim-corpus-report.json; then
        failed+=("corpus")
      fi
      echo "=== nim release check: recorded mutations of coverage and narrowing"
      mutants=build/bin/nim-corpus-runner-mutants
      if ! nim c --hints:off -d:ssl -d:scopedCredentialsMutants -o:"$mutants" nim/tools/corpus_runner.nim ||
        ! "$mutants" --mutants nim/tools/mutants.json; then
        failed+=("release-check")
      fi
    fi
    if [ "${#failed[@]}" -gt 0 ]; then
      echo "FAILED: ${failed[*]}" >&2
      exit 1
    fi
    echo "all Nim verifier checks passed ({{ what }})"

# All linters and checks.
lint: lint-nim lint-python lint-shell lint-nix check-jwt-vectors check-public-boundary

# Formatting is nph's, and every module type-checks with no unused import.
lint-nim:
    nph --check tools tests nim
    for f in tools/check_registry_entry.nim tests/test_*.nim nim/src/scoped_credentials.nim nim/tools/corpus_runner.nim nim/tests/test_*.nim; do \
      nim check --hints:off --warningAsError:UnusedImport:on "$f"; \
    done
    nim check --hints:off --warningAsError:UnusedImport:on -d:scopedCredentialsMutants nim/tools/corpus_runner.nim

lint-python:
    ruff check scripts
    ruff format --check scripts

lint-shell:
    shellcheck scripts/*.sh

lint-nix:
    nixfmt --check flake.nix

# The jwt suite and the key sets are exactly what the generator writes.
check-jwt-vectors:
    python3 scripts/generate_jwt_vectors.py --check .

# Regenerate the jwt suite and the key sets after changing the generator.
generate-jwt-vectors:
    python3 scripts/generate_jwt_vectors.py .

# This repository is public: nothing in it names a private repository,
# plan or document.
check-public-boundary:
    bash scripts/check_public_boundary.sh

# Auto-format all source files.
format: format-nim format-python format-nix

alias fmt := format

format-nim:
    nph tools tests nim

format-python:
    ruff format scripts

format-nix:
    nixfmt flake.nix

# Set the corpus version: `just bump-version 0.2.0`. The manifest is the one
# place it is stated; the flake reads it from there.
bump-version new:
    python3 -c 'import json,sys; p="vectors/manifest.json"; m=json.load(open(p)); m["corpus_version"]=sys.argv[1]; open(p,"w").write(json.dumps(m, indent=2)+"\n")' "{{ new }}"
    grep -n corpus_version vectors/manifest.json

# Remove build outputs and the per-checkout nimcache.
clean:
    rm -rf build .nimcache
