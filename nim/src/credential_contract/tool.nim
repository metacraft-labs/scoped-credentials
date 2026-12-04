## The identity of the command-line tool a consumer builds on this package.
##
## Every name the contract derives -- the environment variables a credential
## is read from, the operating-system credential store item, the namespace of
## a locally generated problem document, the member of a `--json` document
## that names the tool's version, the per-user state directory -- is derived
## here from two strings: the tool's environment prefix (`MCL`, `CODETRACER`,
## `ISONIM`, ...) and its command name (`mcl`, `ct`, `isonim`, ...). Deriving
## them in one place is what makes two tools built on the package differ in
## those names and in nothing else.

import std/strutils

const ProductionEndpoint* = "https://api.metacraft-labs.com"
  ## The endpoint an environment credential is bound to when its tool's
  ## `<PREFIX>_TOKEN_API` is unset.

const DefaultPlaintextRule* = "a plaintext credential fallback is forbidden"

type
  Tool* = object
    prefix*: string ## Upper-case environment prefix, e.g. `MCL`.
    name*: string ## The command name, e.g. `mcl`.
    version*: string ## The tool's own version, reported in `--json` documents.
    storeService*: string
      ## The service name its credential is filed under in the operating
      ## system's credential store.
    defaultEndpoint*: string
      ## Where an environment credential goes when `<PREFIX>_TOKEN_API` is
      ## unset.
    plaintextRule*: string
      ## How the tool states the rule against a plaintext credential file,
      ## quoted when it refuses the plaintext backend.

  ToolError* = object of ValueError
    ## A prefix or a name the contract cannot derive names from.

func isPrefix(s: string): bool =
  if s.len == 0 or s[0] notin {'A' .. 'Z'}:
    return false
  for c in s:
    if c notin {'A' .. 'Z', '0' .. '9', '_'}:
      return false
  not s.endsWith("_")

func isCommandName(s: string): bool =
  if s.len == 0 or s[0] notin {'a' .. 'z'}:
    return false
  for c in s:
    if c notin {'a' .. 'z', '0' .. '9', '-'}:
      return false
  true

proc newTool*(
    prefix, name, version: string,
    storeService = "",
    defaultEndpoint = ProductionEndpoint,
    plaintextRule = DefaultPlaintextRule,
): Tool {.raises: [ToolError].} =
  ## A tool identity. `storeService` defaults to `com.metacraft-labs.<name>`.
  ## A prefix that is not upper-case letters, digits and inner underscores,
  ## or a name that is not lower-case letters, digits and hyphens, is refused:
  ## both are spliced into environment variable names and file paths.
  if not prefix.isPrefix:
    raise newException(
      ToolError, "a tool prefix is upper-case letters, digits and '_': " & prefix
    )
  if not name.isCommandName:
    raise newException(
      ToolError, "a tool name is lower-case letters, digits and '-': " & name
    )
  Tool(
    prefix: prefix,
    name: name,
    version: version,
    storeService:
      (if storeService.len > 0: storeService
      else: "com.metacraft-labs." & name),
    defaultEndpoint: defaultEndpoint,
    plaintextRule: plaintextRule,
  )

func envName*(t: Tool, suffix: string): string =
  ## `<PREFIX>_<suffix>`, e.g. `envName(t, "TOKEN_FILE")`.
  t.prefix & "_" & suffix

func tokenVar*(t: Tool): string =
  t.envName("TOKEN")

func tokenFileVar*(t: Tool): string =
  t.envName("TOKEN_FILE")

func tokenApiVar*(t: Tool): string =
  t.envName("TOKEN_API")

func storeVar*(t: Tool): string =
  t.envName("CREDENTIAL_STORE")

func credentialVars*(t: Tool): seq[string] =
  ## The variables that carry a credential. A process the tool starts never
  ## inherits them.
  @[t.tokenVar, t.tokenFileVar]

func localProblemNamespace*(t: Tool): string =
  ## The `type` prefix of a problem document the tool generates itself, for a
  ## failure that never reached an API.
  "urn:metacraft:" & t.name & ":problem:"

func versionMember*(t: Tool): string =
  ## The member of every `--json` document that carries the tool's version,
  ## e.g. `mcl_version`.
  t.name.replace('-', '_') & "_version"
