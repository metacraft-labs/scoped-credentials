## The verifier a service holds: its configuration, the registry it loaded,
## the issuer's key cache and the consumption store, behind three calls.
##
## 1. `validateAuthorization` (or `validate` on a bare token) validates the
##    credential of one request (`docs/semantics.md` §5 steps 1 to 5) and
##    returns the validated token, or the refusal.
## 2. `selectOrganization` chooses the one organisation the request acts for
##    among the credential's memberships.
## 3. `authorize` decides whether the credential covers the request
##    descriptor the service computed from its route template (§3.2), and
##    returns `covered` (with the matched entry, and for a listing the filters
##    the service applies to the items), `insufficient scope` (build the
##    `403` with `refusal.insufficientScopeResponse`) or a refusal.
##
## The verifier performs no network call on the request path except the
## bounded key set fetch of §5 step 2. It never terminates the program: every
## outcome is a value, and only a configuration it cannot work with raises,
## when it is built.

import std/[options, strutils, tables]
import ./[coverage, crypto, grammar, jwks, jwt, reasons, registry]

export coverage, jwks, jwt, reasons

type
  VerifierProfile* = enum
    ## The default (the zero value) is `vpProduction`: a configuration that
    ## names no profile refuses the corpus's test keys, and only one that
    ## asks for `vpTest` accepts them.
    vpProduction = "production"
      ## Refuses a key set holding one of the corpus's test keys.
    vpTest = "test" ## Accepts any key set, the corpus's test keys included.

  VerifierConfig* = object
    token*: TokenConfig
    profile*: VerifierProfile
    keys*: KeyCacheConfig
      ## The issuer's key set. A production profile adds
      ## `CorpusTestKeyThumbprints` to its refused thumbprints.

  ConfigError* = object of CatchableError

  Verifier* = ref object
    tokenConfig: TokenConfig
    registry: Registry
    keys: KeyCache
    clock: Clock
    store: ConsumptionStore

  Principal* = object
    ## The fields of a principal a credential resolves to. How a token's
    ## client maps to a principal type and credential tier is the service's
    ## configuration, so `clientId` is given rather than interpreted.
    principalId*: string ## `sub`.
    credentialId*: string ## `jti`, never the credential itself.
    customerId*: string ## The selected organisation.
    clientId*: string
    entries*: seq[Entry]

  OrganizationSelection* = object
    case ok*: bool
    of true:
      organization*: string
    of false:
      refusal*: Refusal

proc newVerifier*(
    config: VerifierConfig,
    registry: Registry,
    clock: Clock,
    store: ConsumptionStore = nil,
): Verifier {.raises: [ConfigError].} =
  ## Builds a verifier, refusing a configuration that cannot be enforced.
  ## `store` is the consumption store for `max_requests`; without one, an
  ## entry with `max_requests` refuses every request it would cover.
  let t = config.token
  if t.issuer.len == 0 or t.audience.len == 0:
    raise newException(ConfigError, "issuer and audience are required")
  if t.skew < 0 or t.maxActDepth < 0:
    raise newException(ConfigError, "skew and the act depth bound cannot be negative")
  if t.algorithms.len == 0:
    raise newException(ConfigError, "no algorithm is accepted")
  if t.orgRoleProjectId.len == 0:
    # The organisation a request acts for is chosen among the memberships
    # the token's organisation/role claim carries, and a selection is never
    # trusted on its own; without the claim there is nothing to check a
    # selection against.
    raise newException(
      ConfigError, "the identity profile's organisation/role project id is required"
    )
  if clock.isNil:
    raise newException(ConfigError, "no clock")
  if registry.services.len == 0:
    raise newException(ConfigError, "no registry entry is loaded")
  var keysConfig = config.keys
  if config.profile == vpProduction:
    for tp in CorpusTestKeyThumbprints:
      if tp notin keysConfig.refusedThumbprints:
        keysConfig.refusedThumbprints.add tp
  let cache =
    try:
      newKeyCache(keysConfig)
    except KeySetError as e:
      raise newException(ConfigError, e.msg)
  Verifier(tokenConfig: t, registry: registry, keys: cache, clock: clock, store: store)

func registry*(v: Verifier): Registry =
  v.registry

func keyCache*(v: Verifier): KeyCache =
  v.keys

proc validate*(v: Verifier, token: string): TokenResult {.raises: [].} =
  ## Validates a bare token at the verifier's clock.
  validateToken(v.tokenConfig, v.registry, v.keys, token, v.clock())

proc validateAuthorization*(v: Verifier, header: string): TokenResult {.raises: [].} =
  ## Validates the credential of an `Authorization` header value:
  ## `Bearer <token>` ([RFC 6750 §2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1));
  ## the scheme is case-insensitive, and anything else is a malformed token.
  const scheme = "bearer "
  if header.len <= scheme.len or header[0 ..< scheme.len].toLowerAscii != scheme:
    return TokenResult(
      ok: false,
      refusal:
        refusal(rrMalformedToken, "the Authorization header is not a Bearer credential"),
    )
  v.validate(header[scheme.len .. ^1])

proc selectOrganization*(
    v: Verifier, t: ValidatedToken, requested: Option[string]
): OrganizationSelection {.raises: [].} =
  ## The organisation one request acts for. A requested organisation must be
  ## one of the credential's memberships; with none requested, the
  ## credential's default organisation is used if it is one of them, and
  ## otherwise the request is refused rather than guessed at. A credential
  ## with no membership selects nothing: the selection is client input and
  ## is never trusted on its own.
  if t.memberships.len == 0:
    return OrganizationSelection(
      ok: false,
      refusal: refusal(rrNoDefaultOrganization, "the credential carries no membership"),
    )
  if requested.isSome:
    if requested.get in t.memberships:
      return OrganizationSelection(ok: true, organization: requested.get)
    return OrganizationSelection(
      ok: false,
      refusal: refusal(
        rrOrganizationNotAMember, "the selected organisation is not a membership"
      ),
    )
  if t.defaultOrganization.isSome and t.defaultOrganization.get in t.memberships:
    return OrganizationSelection(ok: true, organization: t.defaultOrganization.get)
  OrganizationSelection(
    ok: false,
    refusal: refusal(rrNoDefaultOrganization, "no unambiguous default organisation"),
  )

proc principal*(t: ValidatedToken, organization: string): Principal =
  Principal(
    principalId: t.subject,
    credentialId: t.jti,
    customerId: organization,
    clientId: t.clientId,
    entries: t.entries,
  )

proc coverageContext*(
    v: Verifier, t: ValidatedToken, organization: string, callbacks: ServiceCallbacks
): CoverageContext =
  CoverageContext(
    registry: v.registry,
    selectedOrganization: organization,
    callbacks: callbacks,
    store: v.store,
    credentialId: t.jti,
    # The last instant the verifier still accepts the credential is its
    # `exp` plus the tolerated skew (§5 step 3). A count forgotten any
    # earlier would let a single-use credential be used again inside the
    # skew window.
    credentialExpiresAt:
      if t.expiresAt > high(BiggestInt) - v.tokenConfig.skew:
        high(BiggestInt)
      else:
        t.expiresAt + v.tokenConfig.skew,
    now: v.clock(),
  )

proc authorize*(
    v: Verifier,
    t: ValidatedToken,
    organization: string,
    request: RequestDescriptor,
    callbacks: ServiceCallbacks,
): Decision {.raises: [].} =
  ## Whether the validated credential `t` covers `request` for
  ## `organization` (§3.2). Consumes one call from the store when the
  ## covering entry carries `max_requests`.
  v.coverageContext(t, organization, callbacks).decide(t.entries, request)
