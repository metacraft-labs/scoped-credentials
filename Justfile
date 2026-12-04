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

# All linters and checks.
lint: lint-nim lint-python lint-shell lint-nix check-jwt-vectors check-public-boundary

# Formatting is nph's, and every module type-checks with no unused import.
lint-nim:
    nph --check tools tests
    for f in tools/check_registry_entry.nim tests/test_*.nim; do \
      nim check --hints:off --warningAsError:UnusedImport:on "$f"; \
    done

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
    nph tools tests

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
