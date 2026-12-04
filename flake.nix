{
  description = "Conformance corpus for scoped credentials: vectors, schemas and the statement they test";

  inputs = {
    nixos-modules.url = "github:metacraft-labs/devops-modules";
    nixpkgs.follows = "nixos-modules/nixpkgs-unstable";
    flake-parts.follows = "nixos-modules/flake-parts";
    git-hooks.follows = "nixos-modules/git-hooks-nix";
  };

  outputs =
    inputs@{ flake-parts, nixos-modules, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        nixos-modules.modules.flake.git-hooks
      ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem =
        { pkgs, config, ... }:
        let
          # The corpus version, from the manifest every port reads it from.
          version = (builtins.fromJSON (builtins.readFile ./vectors/manifest.json)).corpus_version;

          # git-hooks.nix installs its hooks into `git rev-parse --show-toplevel`
          # of the directory the shell is entered from, so `nix develop
          # /path/to/this-repo` run inside another checkout would plant this
          # repository's hooks there. Install them only when that toplevel is
          # this repository, recognised by a `flake.nix` identical to the one
          # this shell was evaluated from; anything it cannot establish counts
          # as another repository, so it fails safe.
          ownRepoOnly = script: ''
            _own_repo_root="$(${pkgs.git}/bin/git rev-parse --show-toplevel 2>/dev/null || true)"
            if [ -n "$_own_repo_root" ] && [ -f "$_own_repo_root/flake.nix" ] \
              && [ "$(${pkgs.coreutils}/bin/sha256sum "$_own_repo_root/flake.nix" | ${pkgs.coreutils}/bin/cut -d' ' -f1)" \
                = "${builtins.hashFile "sha256" ./flake.nix}" ]; then
            ${script}
            fi
            unset _own_repo_root
          '';

          # The corpus files a port reads, and nothing else.
          corpusSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./config.nims
              ./docs
              ./keys
              ./schemas
              ./tests
              ./tools
              ./vectors
              ./LICENSE
              ./NOTICE
              ./README.md
            ];
          };
        in
        {
          pre-commit.settings.hooks = {
            check-license = {
              enable = true;
              name = "Check License File";
              entry = "bash -c 'if [ ! -f LICENSE ] && [ ! -f LICENSE-APACHE ] && [ ! -f LICENSE-MIT ]; then echo \"Error: No license file (LICENSE, LICENSE-APACHE, LICENSE-MIT) found in repository root!\"; exit 1; fi'";
              always_run = true;
              pass_filenames = false;
            };
            lint = {
              enable = true;
              name = "just lint";
              entry = "just lint";
              files = "\\.(nim|nims|nix|py|json|md|sh|cs|csproj|props|slnx)$";
              pass_filenames = false;
            };
          };

          # The corpus (docs, schemas, vectors, keys) under
          # share/scoped-credentials, and the registry checker in bin/.
          packages.default = config.packages.scoped-credentials-corpus;
          packages.scoped-credentials-corpus = pkgs.stdenv.mkDerivation {
            pname = "scoped-credentials-corpus";
            inherit version;
            src = corpusSrc;

            nativeBuildInputs = [ pkgs.nim2 ];

            # One compile, standard library only. `--nimcache` is passed
            # explicitly because config.nims would otherwise place it inside
            # the read-only source tree.
            buildPhase = ''
              runHook preBuild
              export HOME="$TMPDIR"
              nim c -d:release --hints:off --nimcache:"$TMPDIR/nimcache" \
                -o:build/bin/scoped-credentials-check-registry tools/check_registry_entry.nim
              runHook postBuild
            '';

            # The structural tests run against the files being packaged, so a
            # package is never built from a corpus that breaks its own rules.
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              nim c -r --hints:off --nimcache:"$TMPDIR/nimcache-tests" \
                -o:build/tests/test_corpus_schema tests/test_corpus_schema.nim
              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall
              install -Dm755 build/bin/scoped-credentials-check-registry \
                "$out/bin/scoped-credentials-check-registry"
              mkdir -p "$out/share/scoped-credentials"
              cp -r docs schemas vectors keys "$out/share/scoped-credentials/"
              install -Dm644 LICENSE "$out/share/doc/scoped-credentials/LICENSE"
              install -Dm644 NOTICE "$out/share/doc/scoped-credentials/NOTICE"
              runHook postInstall
            '';

            meta = {
              description = "Conformance corpus for scoped credentials";
              homepage = "https://github.com/metacraft-labs/scoped-credentials";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "scoped-credentials-check-registry";
            };
          };

          checks.corpus = config.packages.scoped-credentials-corpus;

          devShells.default = pkgs.mkShell {
            # Not `inputsFrom = [ config.pre-commit.devShell ]`: that shell's
            # hook installs the git hooks without `ownRepoOnly`.
            shellHook = ownRepoOnly config.pre-commit.installationScript;
            # The SDK's setup hook already turns telemetry and the first-run
            # banner off. Executables built with an apphost (the MSTest
            # runner, the corpus runner) find the runtime through DOTNET_ROOT.
            DOTNET_ROOT = "${pkgs.dotnet-sdk_9}/share/dotnet";
            packages = [
              pkgs.just
              pkgs.nim2
              pkgs.nph
              pkgs.nixfmt
              pkgs.python3
              pkgs.ruff
              pkgs.shellcheck
              # The jwt-suite generator signs with the openssl command.
              pkgs.openssl
              # The .NET port (dotnet/): the SDK of the .NET 9 line, pinned by
              # this flake's nixpkgs. Its NuGet dependencies are pinned by
              # dotnet/Directory.Packages.props and the packages.lock.json
              # files.
              pkgs.dotnet-sdk_9
              pkgs.git
              pkgs.coreutils
            ]
            ++ config.pre-commit.settings.enabledPackages
            ++ [ config.pre-commit.settings.package ];
          };
        };
    };
}
