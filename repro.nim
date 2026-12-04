## Reprobuild project file for `scoped-credentials`.
##
## Declares the development environment (this repository's flake dev shell)
## and the package, so that a port or a consumer built with reprobuild can
## name it in `uses:` and pin it through its `repro.lock`. The corpus's own
## tests run through `just test`.

import repro_project_dsl
import repro_dsl_stdlib/foreign_env

package scoped_credentials:
  devEnv:
    when not defined(windows):
      useFlakeDevShell()

  defaultToolProvisioning "path"
