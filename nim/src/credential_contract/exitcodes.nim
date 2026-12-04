## The exit-code taxonomy every tool built on this package shares.
##
## The mapping is TOTAL (every termination maps to exactly one code) and
## DISJOINT (no code means two things), and code `1` is a fallback, not a
## default: returning `1` where a specific code applies is a defect. For every
## problem type the API defines there is an entry in `problemExit`, and
## `missingProblemMappings` reports the ones with no entry, so a test fails on
## the absence instead of a script silently receiving `1`.

import std/[tables, strutils]

type ExitCode* = enum
  ## The codes, verbatim. `ord` is what the process exits with.
  ecSuccess = 0 ## Success
  ecFailed = 1 ## Attempted and failed, no more specific code
  ecMalformed = 2 ## Malformed invocation. NOTHING WAS SENT.
  ecNotAuthenticated = 3 ## No credential, or refused -- 401
  ecRefused = 4 ## Authenticated and not permitted -- 403
  ecNotFound = 5 ## No such resource or route -- 404
  ecRateLimited = 6 ## 429
  ecNotYetAvailable = 7 ## Specified but not deployed -- 501
  ecUnreachable = 8 ## Could not be reached, or 502/504
  ecUnintelligible = 9 ## Unparseable, or not the documented shape
  ecLocalEnvironment = 10
    ## Credential store, credential source or configuration. Nothing sent
  ecInterrupted = 130 ## 128 + SIGINT

const allExitCodes* = [
  ## Enumerated rather than iterated, because `ecInterrupted` is 130 and the
  ## enum therefore has a hole: `for c in ExitCode` does not compile for a
  ## non-contiguous enum.
  ecSuccess, ecFailed, ecMalformed, ecNotAuthenticated, ecRefused, ecNotFound,
  ecRateLimited, ecNotYetAvailable, ecUnreachable, ecUnintelligible, ecLocalEnvironment,
  ecInterrupted,
]

proc cExit(code: cint) {.importc: "exit", header: "<stdlib.h>", noreturn.}

proc quitWith*(code: ExitCode) {.noreturn.} =
  ## Ends the process with `code`. For a tool's entry point only: nothing
  ## else in this package terminates the process.
  ##
  ## Nim's `quit(n)` clamps at 127 for every `n >= 128` (measured on Nim
  ## 2.2.4: `quit(130)` exits 127), so the interrupt code 130 is unreachable
  ## through it. C's `exit` has no such clamp (POSIX keeps the low 8 bits) and
  ## flushes every `FILE*` stream, which Nim's `stdout` and `stderr` are.
  ## Codes below 128 still go through `quit`, so exit procedures keep running
  ## on every ordinary path.
  if ord(code) < 128:
    quit(ord(code))
  else:
    cExit(cint(ord(code)))

proc quitWith*(code: int) {.noreturn.} =
  ## The same, for an exit code held in a variable.
  if code < 128:
    quit(code)
  else:
    cExit(cint(code))

func exitClassName*(c: ExitCode): string =
  ## A `case` rather than an array indexed by the enum, because the enum is
  ## not contiguous. The compiler requires the `case` to be exhaustive, so a
  ## new code cannot be added without a name.
  case c
  of ecSuccess: "success"
  of ecFailed: "failed"
  of ecMalformed: "malformed-invocation"
  of ecNotAuthenticated: "not-authenticated"
  of ecRefused: "refused"
  of ecNotFound: "not-found"
  of ecRateLimited: "rate-limited"
  of ecNotYetAvailable: "not-yet-available"
  of ecUnreachable: "unreachable"
  of ecUnintelligible: "unintelligible-response"
  of ecLocalEnvironment: "local-environment"
  of ecInterrupted: "interrupted"

const problemNamespace* = "https://api.metacraft-labs.com/problems/"

const problemExitTable*: seq[(string, ExitCode)] = @[
  ## The API's closed problem-type registry, each type mapped to the code a
  ## script should branch on.
  ##
  ## `credential-check-unavailable` is `8` and not `3`: the API could not
  ## reach the component that decides, and a script must retry rather than
  ## re-authenticate. Classifying it as `3` would tell every CI job to mint a
  ## new token during an identity-provider outage.
  ("unauthenticated", ecNotAuthenticated),
  ("invalid-credential", ecNotAuthenticated),
  ("expired-credential", ecNotAuthenticated),
  ("malformed-credential", ecNotAuthenticated),
  ("insufficient-scope", ecRefused),
  ("quota-exhausted", ecRefused),
  ("organization-ambiguous", ecRefused),
  ("unknown-route", ecNotFound),
  ("rate-limited", ecRateLimited),
  ("service-not-yet-available", ecNotYetAvailable),
  ("upstream-unreachable", ecUnreachable),
  ("upstream-timeout", ecUnreachable),
  ("credential-check-unavailable", ecUnreachable),
  ("upstream-malformed-response", ecUnintelligible),
  ("request-too-large", ecMalformed),
]

let problemExit* = problemExitTable.toTable

proc shortProblemName*(typeUri: string): string =
  ## The last path segment of a problem `type`. The registry is keyed by the
  ## short name, so a change of host in the namespace does not silently drop
  ## every mapping.
  if typeUri.len == 0:
    return ""
  let cut = typeUri.rfind('/')
  if cut < 0:
    typeUri
  else:
    typeUri[cut + 1 .. ^1]

proc exitForProblem*(typeUri: string, status: int): (ExitCode, bool) =
  ## The code for a problem, and whether it came from the registry. A caller
  ## that sees `false` learns the type had no entry and fell through to the
  ## status, rather than reading a plausible `1`.
  let short = shortProblemName(typeUri)
  if short.len > 0 and problemExit.hasKey(short):
    return (problemExit[short], true)
  let byStatus =
    case status
    of 0:
      ecFailed
    of 401:
      ecNotAuthenticated
    of 403:
      ecRefused
    of 404:
      ecNotFound
    of 429:
      ecRateLimited
    of 501:
      ecNotYetAvailable
    of 502, 504:
      ecUnreachable
    else:
      if status >= 400: ecFailed else: ecSuccess
  (byStatus, false)

proc missingProblemMappings*(apiTypes: openArray[string]): seq[string] =
  ## Every type the API declares that has no entry. Non-empty is a defect.
  for t in apiTypes:
    let short = shortProblemName(t)
    if not problemExit.hasKey(short):
      result.add short
