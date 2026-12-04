## Validating a narrowed JWT (`docs/semantics.md` §4.1 and §5).
##
## The order is §5's, and each failure is a distinct reason:
##
## 1. **Parse** the JWS compact serialization
##    ([RFC 7515 §7.1](https://www.rfc-editor.org/rfc/rfc7515#section-7.1)):
##    three strict base64url segments, a JSON object header and payload. The
##    algorithm must be one the verifier is configured for; `none` and every
##    symmetric (`HS*`) algorithm are refused. A header with `crit` is
##    refused, since this library understands no critical extension
##    (RFC 7515 §4.1.11). Nothing else is taken from the header: no `jku`,
##    `x5u` or embedded `jwk` ever chooses the key.
## 2. **Find the key and check the signature** (`jwks.nim`).
## 3. **Check the registered claims**
##    ([RFC 7519 §4.1](https://www.rfc-editor.org/rfc/rfc7519#section-4.1)):
##    `iss` equals the configured issuer; `aud` includes the verifier's
##    audience; with skew `s`, refused when `now >= exp + s`, when
##    `now < nbf - s`, or when `iat > now + s`; `jti` is present. `exp` and
##    `iat` are required, as [RFC 9068 §2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2)
##    requires of every JWT access token; `nbf` is optional. Exactly one of
##    `authorization_details` and `scope` carries the entries (§4.1). When
##    the identity profile is configured, the organisation/role claim must
##    name at least one organisation: a token without one has no tenant
##    context.
## 4. **Parse `act`** ([RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1)):
##    each level an object with a string `sub`, nested no deeper than the
##    configured bound; the actor chain is each level's `sub`, outermost
##    first.
## 5. **Canonicalize the entries** against the registry (`canonical.nim`).

import std/[json, math, options, strutils, tables]
import ./[canonical, crypto, grammar, jsonvalues, jwks, reasons, registry]

type
  TokenConfig* = object
    issuer*: string
    audience*: string ## This verifier's own audience.
    skew*: BiggestInt ## Seconds of clock skew tolerated (§5 step 3).
    maxActDepth*: int ## The deepest `act` nesting accepted (§5 step 4).
    algorithms*: seq[JwsAlgorithm] ## The algorithms this verifier accepts.
    orgRoleProjectId*: string
      ## When set, the token must carry the identity provider's
      ## organisation/role claim `urn:zitadel:iam:org:project:<id>:roles`
      ## for this project, naming at least one organisation. `newVerifier`
      ## requires it, because the organisation a request acts for is chosen
      ## among those memberships; only a bare `validateToken` (the corpus's
      ## jwt suite) may leave it empty.
    maxTokenBytes*: int ## Longer tokens are refused before any parsing.

  ValidatedToken* = object
    header*: JsonNode
    claims*: JsonNode ## The whole payload, for claims this object does not name.
    subject*: string ## `sub`, "" when absent.
    jti*: string
    parentJti*: Option[string]
    actorChain*: seq[string] ## Each `act` level's `sub`, outermost first.
    audiences*: seq[string]
    issuedAt*: BiggestInt
    expiresAt*: BiggestInt
    clientId*: string ## `client_id`, else `azp`, else "".
    memberships*: OrderedTable[string, seq[string]]
      ## Organisation id to the roles held there, from the organisation/role
      ## claim; empty when the profile does not require it.
    defaultOrganization*: Option[string]
      ## `urn:zitadel:iam:user:resourceowner:id`, when present.
    entries*: seq[Entry] ## Canonical, checked against the registry.

  TokenResult* = object
    keyFetches*: int ## Key set fetches the validation made.
    case ok*: bool
    of true:
      token*: ValidatedToken
    of false:
      refusal*: Refusal

const
  DefaultMaxTokenBytes* = 64 * 1024
  ResourceOwnerClaim* = "urn:zitadel:iam:user:resourceowner:id"

func orgRoleClaimName*(projectId: string): string =
  "urn:zitadel:iam:org:project:" & projectId & ":roles"

proc decodeJsonSegment(segment, what: string): JsonNode =
  let raw =
    try:
      decodeBase64Url(segment)
    except Base64Error as e:
      refuse(rrMalformedToken, "the " & what & " is not base64url: " & e.msg)
  try:
    result = parseJson(raw)
  except CatchableError as e:
    refuse(rrMalformedToken, "the " & what & " is not JSON: " & e.msg)
  if result.kind != JObject:
    refuse(rrMalformedToken, "the " & what & " is not a JSON object")

proc numericDate(claims: JsonNode, name: string): Option[BiggestInt] =
  ## A NumericDate claim (RFC 7519 §2), rounded down to whole seconds.
  if not claims.hasKey(name):
    return none(BiggestInt)
  let v = claims[name]
  case v.kind
  of JInt:
    some(v.getBiggestInt)
  of JFloat:
    let f = v.getFloat
    if f.classify notin {fcNormal, fcZero, fcSubnormal, fcNegZero}:
      refuse(rrMalformedToken, name & " is not a number")
    # A double outside the range of whole seconds this library compares has
    # no int64 value (the conversion would be undefined); no real date is
    # anywhere near it.
    if f < -9.0e15 or f > 9.0e15:
      refuse(rrMalformedToken, name & " is out of range")
    some(BiggestInt(floor(f)))
  else:
    refuse(rrMalformedToken, name & " is not a number")

proc optionalString(claims: JsonNode, name: string): Option[string] =
  if not claims.hasKey(name):
    return none(string)
  if not claims[name].isJsonString:
    refuse(rrMalformedToken, name & " is not a string")
  some(claims[name].getStr)

proc parseActorChain*(
    claims: JsonNode, maxDepth: int
): seq[string] {.raises: [RefusedError].} =
  ## The `sub` of each nested `act`, outermost first (§5 step 4).
  if not claims.hasKey("act"):
    return @[]
  var level = claims{"act"}
  while not level.isNil:
    if level.kind != JObject:
      refuse(rrMalformedAct, "an act level is not an object")
    let sub = level{"sub"}
    if sub.isNil or not sub.isJsonString or sub.getStr.len == 0:
      refuse(rrMalformedAct, "an act level has no string sub")
    result.add sub.getStr
    if result.len > maxDepth:
      refuse(rrActTooDeep, "act is nested deeper than " & $maxDepth)
    level = level{"act"}

proc parseMemberships(claim: JsonNode): OrderedTable[string, seq[string]] =
  ## `{"<role>": {"<organisation id>": "<organisation domain>"}}`, inverted
  ## to organisation id -> roles.
  if claim.kind != JObject:
    refuse(rrMalformedOrgRoleClaim, "the organisation/role claim is not an object")
  for role, orgs in claim.pairs:
    if orgs.kind != JObject:
      refuse(rrMalformedOrgRoleClaim, "role " & role & " does not map organisations")
    for org, domain in orgs.pairs:
      if org.len == 0 or not domain.isJsonString:
        refuse(
          rrMalformedOrgRoleClaim, "role " & role & " names a malformed organisation"
        )
      result.mgetOrPut(org, @[]).add role

proc validateClaims(
    cfg: TokenConfig, reg: Registry, header, claims: JsonNode, now: BiggestInt
): ValidatedToken =
  result.header = header
  result.claims = claims
  # Step 3: the registered claims.
  if claims.optionalString("iss") != some(cfg.issuer):
    refuse(rrWrongIssuer, "iss is not the configured issuer")
  if claims.hasKey("aud"):
    let aud = claims["aud"]
    if aud.isRawNumber:
      refuse(rrMalformedToken, "aud is neither a string nor an array")
    case aud.kind
    of JString:
      result.audiences = @[aud.getStr]
    of JArray:
      for a in aud:
        if not a.isJsonString:
          refuse(rrMalformedToken, "aud holds a non-string")
        result.audiences.add a.getStr
    else:
      refuse(rrMalformedToken, "aud is neither a string nor an array")
  if cfg.audience notin result.audiences:
    refuse(rrWrongAudience, "aud does not include this verifier's audience")
  let exp = claims.numericDate("exp")
  if exp.isNone:
    refuse(rrMalformedToken, "exp is required")
  # Each comparison moves the skew to the side of `now`, which is a real
  # clock reading, so that no claim value, however large, overflows it.
  if now - cfg.skew >= exp.get:
    refuse(rrExpired, "the token expired")
  let nbf = claims.numericDate("nbf")
  if nbf.isSome and now + cfg.skew < nbf.get:
    refuse(rrNotYetValid, "the token is not yet valid")
  let iat = claims.numericDate("iat")
  if iat.isNone:
    refuse(rrMalformedToken, "iat is required")
  if iat.get > now + cfg.skew:
    refuse(rrIssuedInFuture, "the token was issued in the future")
  result.expiresAt = exp.get
  result.issuedAt = iat.get
  if not claims.hasKey("jti"):
    refuse(rrMissingJti, "jti is required")
  let jti = claims.optionalString("jti").get
  if jti.len == 0:
    refuse(rrMissingJti, "jti is empty")
  result.jti = jti
  result.parentJti = claims.optionalString("parent_jti")
  result.subject = claims.optionalString("sub").get("")
  result.clientId =
    claims.optionalString("client_id").get(claims.optionalString("azp").get(""))
  let hasDetails = claims.hasKey("authorization_details")
  let hasScope = claims.hasKey("scope")
  if hasDetails and hasScope:
    refuse(rrEntriesInBothClaims, "both authorization_details and scope carry entries")
  if not hasDetails and not hasScope:
    refuse(rrNoEntriesClaim, "neither authorization_details nor scope is present")
  if cfg.orgRoleProjectId.len > 0:
    let name = orgRoleClaimName(cfg.orgRoleProjectId)
    if not claims.hasKey(name):
      refuse(rrMissingOrgRoleClaim, "no organisation/role claim for this project")
    result.memberships = parseMemberships(claims[name])
    if result.memberships.len == 0:
      refuse(rrMissingOrgRoleClaim, "the organisation/role claim names no organisation")
    result.defaultOrganization = claims.optionalString(ResourceOwnerClaim)
  # Step 4: the actor chain.
  result.actorChain = parseActorChain(claims, cfg.maxActDepth)
  # Step 5: the entries, canonicalized against the registry.
  let raw =
    if hasDetails:
      parseAuthorizationDetails(claims["authorization_details"])
    else:
      if not claims["scope"].isJsonString:
        refuse(rrMalformedEntry, "scope is not a string")
      parseScopeClaim(claims["scope"].getStr)
  result.entries = canonicalizeEntries(reg, raw)

proc validateToken*(
    cfg: TokenConfig, reg: Registry, keys: KeyCache, token: string, now: BiggestInt
): TokenResult {.raises: [].} =
  ## Validates `token` at time `now` (§5 steps 1 to 5).
  var fetches = 0
  try:
    # Step 1: parse.
    let limit = if cfg.maxTokenBytes > 0: cfg.maxTokenBytes else: DefaultMaxTokenBytes
    if token.len > limit:
      refuse(rrMalformedToken, "the token is longer than " & $limit & " bytes")
    let parts = token.split('.')
    if parts.len != 3:
      refuse(rrMalformedToken, "not a JWS compact serialization")
    let header = decodeJsonSegment(parts[0], "header")
    let claims = decodeJsonSegment(parts[1], "payload")
    let signature =
      try:
        decodeBase64Url(parts[2])
      except Base64Error as e:
        refuse(rrMalformedToken, "the signature is not base64url: " & e.msg)
    let alg = header.optionalString("alg")
    if alg.isNone:
      refuse(rrMalformedToken, "the header has no alg")
    let (known, algorithm) = parseAlgorithm(alg.get)
    if not known or algorithm notin cfg.algorithms:
      refuse(rrUnsupportedAlgorithm, "algorithm " & alg.get & " is not accepted")
    if header.hasKey("crit"):
      refuse(rrMalformedToken, "the header names critical extensions")
    let kid = header.optionalString("kid").get("")
    # Step 2: the key and the signature.
    let found = keys.lookup(kid, now)
    fetches = found.fetches
    if not found.found:
      return TokenResult(ok: false, refusal: found.refusal, keyFetches: fetches)
    let jwk = found.key
    if jwk.alg.len > 0 and jwk.alg != alg.get:
      refuse(rrUnknownKey, "key " & kid & " is published for " & jwk.alg)
    let signingInput = parts[0] & "." & parts[1]
    let valid =
      try:
        verifySignature(algorithm, jwk.key, signingInput, signature)
      except CryptoError as e:
        refuse(rrBadSignature, "the signature could not be checked: " & e.msg)
    if not valid:
      refuse(rrBadSignature, "the signature does not verify")
    # Steps 3 to 5.
    TokenResult(
      ok: true,
      token: validateClaims(cfg, reg, header, claims, now),
      keyFetches: fetches,
    )
  except RefusedError as e:
    TokenResult(ok: false, refusal: e.refusal, keyFetches: fetches)
  except CatchableError as e:
    TokenResult(
      ok: false, refusal: refusal(rrMalformedToken, e.msg), keyFetches: fetches
    )
