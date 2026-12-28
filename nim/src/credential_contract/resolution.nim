## Where a command's credential comes from, and where it may be sent.
##
## Four sources, highest first:
##
## | Source | Form | Read again |
## | --- | --- | --- |
## | `<PREFIX>_TOKEN_FILE` | a path to a file the caller (a broker) maintains: the bare token or the JSON document of `tokenfile.nim` | on every invocation, before a retry, and when the credential it held has expired |
## | `<PREFIX>_TOKEN` | the bare token | never: it cannot change during a run |
## | `credential_process` in the selected profile | a command run with no shell that prints the JSON document (`credprocess.nim`) | on every invocation that needs a credential, before a retry, and when the one it returned has expired |
## | the credential store | what `<tool> auth login` stored (`credstore.nim`) | renewed by its refresh token under the lock of `refresh.nim` |
##
## Rules:
##
## - Both environment sources set is refused (exit `10`): neither can be
##   preferred safely.
## - A token file must be readable by its owner only; a file readable by
##   another user, and every symbolic link, is refused (exit `10`).
## - The tool never writes a token file and never passes either variable to
##   a process it starts.
## - Every credential is BOUND to an endpoint and is never sent elsewhere:
##   the `endpoint` of the JSON form; `<PREFIX>_TOKEN_API` for the bare forms
##   (the tool's production endpoint when it is unset); the endpoint recorded
##   with a stored credential. A command addressing another endpoint is
##   refused (exit `10`) and nothing is sent.
## - A credential is never a command-line option.
## - Diagnostics name the source and the tier, never the bytes.
##
## Without any of the first three sources, a tool uses its stored credential
## exactly as it would without this module.

import std/[options, tables, times]
import ./[credprocess, credstore, errors, exitcodes, httpx, refresh, tokenfile, tool]

type
  CredentialSource* = enum
    csTokenFile
    csEnvToken
    csCredentialProcess
    csStore

  Credential* = object
    bearer*: string ## Never printed, logged or written by this package.
    kind*: CredentialSource
    source*: string
      ## How diagnostics name the source: `MCL_TOKEN_FILE`, `MCL_TOKEN`,
      ## `credential_process`, `credential store`.
    boundEndpoint*: string ## Where it may be sent. Never empty.
    boundBy*: string ## What says so, for diagnostics: a variable, a document.
    expiresAt*: int64 ## Seconds since the epoch; 0 when unknown.
    tier*: string ## What is known of its tier, for diagnostics.
    record*: Option[CredentialRecord] ## The stored record, for `csStore`.

  Clock* = proc(): int64 {.gcsafe, raises: [].} ## Seconds since the epoch.

  ResolverConfig* = object
    tool*: Tool
    env*: Table[string, string]
    store*: Store
    profile*: string
    credentialProcess*: string
      ## The selected profile's `credential_process`; "" when it has none.
    timeoutMs*: int
    clock*: Clock ## nil: the system clock.
    renewalMargin*: int ## Seconds; see `refresh.DefaultRenewalMargin`.

  Resolver* = object
    ## One command's credential. Created once per invocation; asked for the
    ## credential before every request.
    cfg*: ResolverConfig
    held: Option[Credential]

proc systemClock(): int64 {.gcsafe, raises: [].} =
  getTime().toUnix

proc newResolverConfig*(
    tool: Tool,
    env: Table[string, string],
    store: Store,
    profile: string,
    credentialProcess = "",
    timeoutMs = 30_000,
): ResolverConfig =
  ResolverConfig(
    tool: tool,
    env: env,
    store: store,
    profile: profile,
    credentialProcess: credentialProcess,
    timeoutMs: timeoutMs,
    clock: systemClock,
    renewalMargin: DefaultRenewalMargin,
  )

proc now(cfg: ResolverConfig): int64 =
  if cfg.clock != nil:
    cfg.clock()
  else:
    systemClock()

proc envSet(cfg: ResolverConfig, name: string): string =
  ## An empty variable is treated as unset.
  cfg.env.getOrDefault(name, "")

proc bareBinding(cfg: ResolverConfig): string =
  let api = cfg.envSet(cfg.tool.tokenApiVar)
  if api.len > 0: api else: cfg.tool.defaultEndpoint

proc fromTokenFile(cfg: ResolverConfig, path: string): Credential =
  let origin = cfg.tool.tokenFileVar
  let doc = parseTokenDocument(readOwnerOnlyFile(path, origin), origin)
  Credential(
    bearer: doc.accessToken,
    kind: csTokenFile,
    source: origin,
    boundEndpoint: (if doc.jsonForm: doc.endpoint else: cfg.bareBinding),
    boundBy: (
      if doc.jsonForm: "The document that " & origin & " names"
      else: cfg.tool.tokenApiVar
    ),
    expiresAt: doc.expiresAt,
    tier: "supplied by " & origin,
  )

proc fromCredentialProcess(cfg: ResolverConfig): Credential =
  let argv = splitCommand(cfg.credentialProcess)
  let output = runCredentialProcess(argv, cfg.tool.credentialVars, cfg.timeoutMs)
  let doc = parseTokenDocument(output, "credential_process", requireJson = true)
  Credential(
    bearer: doc.accessToken,
    kind: csCredentialProcess,
    source: "credential_process",
    boundEndpoint: doc.endpoint,
    boundBy: "The document of credential_process",
    expiresAt: doc.expiresAt,
    tier: "supplied by credential_process",
  )

proc addressRefused*(source, address: string): ref CredentialError =
  ## An address with a user name or password in it. The part has no use, no
  ## request sends it, and it would stand in whatever shows or stores the
  ## address. `source` says where to repair it.
  credentialError(
    ecLocalEnvironment,
    "address-with-user-part",
    "Address holds a user name or password",
    source & " gives an address with a user name or password in it. Remove that part: " &
      printable(address) & ". Nothing was sent or written.",
  )

proc requireBinding*(c: Credential, endpoint: string) {.raises: [CredentialError].} =
  ## Refuses, before anything is sent, a credential bound to another endpoint
  ## than the one the command addresses.
  if hasUserPart(c.boundEndpoint):
    raise
      addressRefused(if c.boundBy.len > 0: c.boundBy else: c.source, c.boundEndpoint)
  if hasUserPart(endpoint):
    raise addressRefused("This command", endpoint)
  if sameEndpoint(c.boundEndpoint, endpoint):
    if isSecure(endpoint):
      return
    raise credentialError(
      ecLocalEnvironment,
      "insecure-endpoint",
      "Endpoint is not secure",
      endpoint & " is refused: a credential is sent over https only, or over http to " &
        "this machine. It was NOT sent.",
    )
  raise credentialError(
    ecLocalEnvironment,
    "endpoint-mismatch",
    "Credential is for another endpoint",
    "The credential from " & c.source & " was issued for " & c.boundEndpoint &
      " and this command addresses " & endpoint &
      ". It was NOT sent. Using a different endpoint requires a credential " &
      "obtained for that endpoint.",
  )

proc fromStore(cfg: ResolverConfig, renewFor: Option[string]): Option[Credential] =
  ## `renewFor` is the endpoint the command addresses, or none to read only.
  let account = accountKey(cfg.profile)
  var rec: Option[CredentialRecord]
  try:
    rec = cfg.store.load(cfg.env, account)
  except StoreUnavailable as e:
    raise credentialError(
      ecLocalEnvironment, "credential-store-unavailable",
      "Credential store unavailable", e.msg,
    )
  if rec.isNone:
    return none(Credential)
  var r = rec.get
  let stored = "The stored credential of profile " & cfg.profile
  if renewFor.isSome:
    # Before the renewal: a command that may not use this credential must not
    # spend its refresh token either.
    requireBinding(
      Credential(source: "credential store", boundEndpoint: r.endpoint, boundBy: stored),
      renewFor.get,
    )
    if r.refreshToken.len == 0 and r.expiresAt > 0 and r.expiresAt <= cfg.now:
      raise credentialError(
        ecNotAuthenticated,
        "not-authenticated",
        "Not authenticated",
        "The stored credential for profile " & cfg.profile &
          " has expired and cannot be renewed. Run `" & cfg.tool.name & " auth login`.",
      )
  if renewFor.isSome and dueForRenewal(r, cfg.now, cfg.renewalMargin):
    let clock = if cfg.clock != nil: cfg.clock else: systemClock
    r =
      renewStored(cfg.store, cfg.env, account, clock, cfg.renewalMargin, cfg.timeoutMs)
  some(
    Credential(
      bearer: r.accessToken,
      kind: csStore,
      source: "credential store",
      boundEndpoint: r.endpoint,
      boundBy: stored,
      expiresAt: r.expiresAt,
      tier: r.tier,
      record: some(r),
    )
  )

proc readSources(cfg: ResolverConfig, renewFor: Option[string]): Option[Credential] =
  let file = cfg.envSet(cfg.tool.tokenFileVar)
  let token = cfg.envSet(cfg.tool.tokenVar)
  if file.len > 0 and token.len > 0:
    raise credentialError(
      ecLocalEnvironment,
      "ambiguous-credential",
      "Two credentials in the environment",
      "Both " & cfg.tool.tokenFileVar & " and " & cfg.tool.tokenVar &
        " are set, and neither can be preferred safely. Unset one of them. " &
        "Nothing was sent.",
    )
  if file.len > 0:
    return some(cfg.fromTokenFile(file))
  if token.len > 0:
    return some(
      Credential(
        bearer: token,
        kind: csEnvToken,
        source: cfg.tool.tokenVar,
        boundEndpoint: cfg.bareBinding,
        boundBy: cfg.tool.tokenApiVar,
        expiresAt: 0,
        tier: "supplied by " & cfg.tool.tokenVar,
      )
    )
  if cfg.credentialProcess.len > 0:
    return some(cfg.fromCredentialProcess)
  cfg.fromStore(renewFor)

proc resolveOnce(cfg: ResolverConfig, renewFor: Option[string]): Option[Credential] =
  result = cfg.readSources(renewFor)
  if result.isSome and hasUserPart(result.get.boundEndpoint):
    raise addressRefused(result.get.boundBy, result.get.boundEndpoint)

proc peekCredential*(
    cfg: ResolverConfig
): Option[Credential] {.raises: [CredentialError].} =
  ## The credential a command would use, read from its source without renewing
  ## it and without sending anything: for a purely local report such as
  ## `<tool> auth status`. `none` when there is no credential at all.
  try:
    resolveOnce(cfg, renewFor = none(string))
  except CredentialError as e:
    raise e
  except CatchableError as e:
    raise credentialError(
      ecLocalEnvironment, "local-environment", "Local environment", e.msg
    )

proc newResolver*(cfg: ResolverConfig): Resolver =
  Resolver(cfg: cfg)

proc needsFreshCopy(r: Resolver, c: Credential): bool =
  case c.kind
  of csEnvToken:
    false
  of csTokenFile, csCredentialProcess:
    c.expiresAt > 0 and r.cfg.now >= c.expiresAt
  of csStore:
    c.record.isSome and dueForRenewal(c.record.get, r.cfg.now, r.cfg.renewalMargin)

proc acquire(r: var Resolver, endpoint: string, force: bool): Credential =
  if force or r.held.isNone or r.needsFreshCopy(r.held.get):
    let got = resolveOnce(r.cfg, renewFor = some(endpoint))
    if got.isNone:
      r.held = none(Credential)
      raise credentialError(
        ecNotAuthenticated,
        "not-authenticated",
        "Not authenticated",
        "No credential for " & printable(endpoint) & " (profile " & r.cfg.profile & "). " &
          "Run `" & r.cfg.tool.name & " auth login`, or set " & r.cfg.tool.tokenFileVar &
          " or " & r.cfg.tool.tokenVar & ".",
      )
    r.held = got
  let c = r.held.get
  requireBinding(c, endpoint)
  c

proc credentialFor*(
    r: var Resolver, endpoint: string
): Credential {.raises: [CredentialError].} =
  ## The credential to present on the next request to `endpoint`. The first
  ## call of an invocation reads the source; a later call reads it again only
  ## when the credential held has expired (a stored one: when it is due for
  ## renewal). Raises, with nothing sent, when there is no credential or it
  ## is bound to another endpoint.
  try:
    r.acquire(endpoint, force = false)
  except CredentialError as e:
    raise e
  except CatchableError as e:
    raise credentialError(
      ecLocalEnvironment, "local-environment", "Local environment", e.msg
    )

proc credentialForRetry*(
    r: var Resolver, endpoint: string
): Credential {.raises: [CredentialError].} =
  ## The credential to present when REPEATING a request: the source is read
  ## again whatever the expiry says, so a credential a broker replaced after
  ## a refusal is the one the repeat carries.
  try:
    r.acquire(endpoint, force = true)
  except CredentialError as e:
    raise e
  except CatchableError as e:
    raise credentialError(
      ecLocalEnvironment, "local-environment", "Local environment", e.msg
    )
