## Mutation hooks for the corpus runner's release check.
##
## The corpus records, for every vector, a mutation of an implementation
## that makes the vector fail (`docs/runner-contract.md` §2), and a port's
## release check re-applies the recorded mutations of the `coverage` and
## `narrowing` suites and requires each to turn its vector red. Each such
## mutation is a `mutant("<id>")` branch at the place in the code it changes.
##
## In every ordinary build `mutant` is the constant `false`, so the branches
## are removed at compile time and no switch exists at run time that could
## weaken a check. Only a build with `-d:scopedCredentialsMutants` (the
## release check's own runner build, never a library consumer's) can select
## one, and it selects at most one at a time through `setActiveMutant`.

when defined(scopedCredentialsMutants):
  var activeMutantId {.threadvar.}: string
    ## The one mutant the release-check build has switched on. Module state
    ## is acceptable here only because this build exists solely to run the
    ## mutation check; an ordinary build has no such variable.

  proc setActiveMutant*(id: string) =
    activeMutantId = id

  proc activeMutant*(): string =
    activeMutantId

  proc mutant*(ids: varargs[string]): bool {.noSideEffect.} =
    ## Whether the release check has switched on one of `ids`. Declared free
    ## of side effects so that the `func`s it mutates stay `func`s; it only
    ## reads the switch.
    {.cast(noSideEffect).}:
      result = activeMutantId.len > 0 and activeMutantId in ids

else:
  template mutant*(ids: varargs[untyped]): bool =
    false
