## The issuer's key set and its cache (`docs/semantics.md` §5 step 2).
##
## Keys come from the issuer's JSON Web Key Set
## ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) and are cached. The
## bounds are those of §5 step 2:
##
## - a key is trusted for the cache period after the last successful fetch of
##   the key set;
## - a token whose `kid` is not in a fresh cache triggers one refetch, at most
##   one per minimum interval;
## - after the cache period the key set is refreshed before use, and when it
##   cannot be fetched the token is refused as unverifiable (`key_set_stale`),
##   never accepted;
## - a verifier that holds no key set fetches one before its first
##   validation, and while it cannot, refuses every token
##   (`key_set_never_fetched`).
##
## What happens when the key set cannot be refreshed after the cache period is
## a trade between availability and revocation that belongs to whoever runs
## the service. `StaleKeySetPolicy` makes it a configuration value: `skRefuse`
## is the behaviour above and the default; `skKeepLastGood` keeps verifying
## with the last key set fetched until a refresh succeeds, so an issuer outage
## longer than the cache period does not stop the service, and a key the
## issuer removed during that outage stays trusted until it returns.
##
## A cold or stale cache whose last fetch failed retries no sooner than the
## minimum interval after it, so an unreachable issuer is not called, and
## waited for, once per request.
##
## A production configuration refuses a key set that holds any of the corpus's
## test keys, recognised by their [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)
## thumbprints (`CorpusTestKeyThumbprints`).

import std/[httpclient, json, locks, options, strutils]
import ./[crypto, jsonvalues, reasons]

const CorpusTestKeyThumbprints* = [
  "2gzeUzoT2yl5JJFW3H5JKqJw3wOQGbDkcGymTuZc4_4",
  "lz1UlIPzAds9M5XcaikF-Uz7lUK1xW_asRJKpeP0XDI",
  "wnmEUzJSF80TxTLvXV1zdC9K1x-hqqRL0aYzmUSqeRA",
]
  ## The RFC 7638 SHA-256 thumbprints of the conformance corpus's test keys
  ## (`keys/thumbprints.json`). Every key in that directory is published with
  ## its private half, so a key set holding one of them proves nothing.

type
  Jwk* = object ## One usable verification key of a key set.
    kid*: string
    alg*: string ## The key's `alg` member, "" when absent.
    key*: PublicKey
    thumbprint*: string ## RFC 7638 SHA-256 thumbprint, base64url.

  KeySet* = object
    keys*: seq[Jwk]

  FetchResult* = object
    ok*: bool
    body*: string ## The key set document, when `ok`.
    error*: string ## Why the fetch failed, when not `ok`.

  KeySetFetcher* = proc(uri: string): FetchResult {.gcsafe, raises: [].}
    ## Fetches the key set document at `uri`. A service that runs an event
    ## loop supplies its own; `httpFetcher` is the blocking default.

  Clock* = proc(): BiggestInt {.gcsafe, raises: [].}
    ## Seconds since the epoch. Injected, so a test lets a cache period pass
    ## without sleeping.

  StaleKeySetPolicy* = enum
    skRefuse ## Refuse every token once the cache period has passed unrefreshed.
    skKeepLastGood ## Keep using the last key set fetched until a refresh succeeds.

  KeyCacheConfig* = object
    jwksUri*: string
    cachePeriod*: BiggestInt ## Seconds a fetched key set is trusted.
    refetchMinInterval*: BiggestInt ## Seconds between two fetches.
    staleKeySetPolicy*: StaleKeySetPolicy
    refusedThumbprints*: seq[string]
      ## Keys whose presence refuses the key set (`test_key_in_production`).
    fetcher*: KeySetFetcher

  KeyCache* = ref object
    ## The cached key set of one issuer, guarded by a lock, so that
    ## validations on several threads share one cache and one fetch budget
    ## (sharing it between threads also needs `--mm:atomicArc`, as for any
    ## `ref`). A fetch runs while the lock is held: concurrent validations
    ## wait for it rather than each calling the issuer.
    config: KeyCacheConfig
    lock: Lock
    keys: Option[KeySet]
    fetchedAt: Option[BiggestInt]
    lastRefetchAt: Option[BiggestInt]
      ## The last refetch for an unknown `kid`, which §5 step 2 rate-limits.
    lastFailureAt: Option[BiggestInt]
      ## The last fetch that failed. A cold or stale cache retries no sooner
      ## than the minimum interval after it, so an unreachable issuer is not
      ## called, and waited for, once per request.
    fetches: int

  KeyLookup* = object ## The outcome of finding the key for one token.
    found*: bool
    key*: Jwk
    refusal*: Refusal ## When not `found`.
    fetches*: int ## Key set fetches this lookup made.

  KeySetError* = object of CatchableError

# ---------------------------------------------------------------------------
# Parsing a key set
# ---------------------------------------------------------------------------

proc member(n: JsonNode, name: string): string =
  if n.hasKey(name) and n[name].isJsonString:
    n[name].getStr
  else:
    ""

proc b64Member(n: JsonNode, name: string): string =
  let v = n.member(name)
  if v.len == 0:
    raise newException(KeySetError, "a key lacks " & name)
  try:
    decodeBase64Url(v)
  except Base64Error as e:
    raise newException(KeySetError, "a key's " & name & " is not base64url: " & e.msg)

proc thumbprintOf(members: JsonNode): string =
  ## RFC 7638 §3: the required members, sorted, with no whitespace, hashed
  ## with SHA-256. `$` of a JSON object built in sorted order is exactly that
  ## serialization for these string-valued members.
  try:
    encodeBase64Url(sha256($members))
  except CryptoError as e:
    raise newException(KeySetError, e.msg)

proc parseJwk(n: JsonNode): Option[Jwk] =
  ## One key, or none when it is not a verification key this library can
  ## use (another `use`, no `verify` operation, an unsupported type or
  ## curve). A key that claims to be usable and is malformed raises.
  if n.kind != JObject:
    raise newException(KeySetError, "a key is not an object")
  let kty = n.member("kty")
  if n.hasKey("use") and n.member("use") != "sig":
    return none(Jwk)
  if n.hasKey("key_ops"):
    let ops = n["key_ops"]
    var verify = false
    if ops.kind == JArray:
      for o in ops:
        if o.isJsonString and o.getStr == "verify":
          verify = true
    if not verify:
      return none(Jwk)
  var jwk = Jwk(kid: n.member("kid"), alg: n.member("alg"))
  case kty
  of "RSA":
    let modulus = b64Member(n, "n")
    let exponent = b64Member(n, "e")
    var bits = 0
    var i = 0
    while i < modulus.len and modulus[i] == '\0':
      inc i
    if i < modulus.len:
      bits = (modulus.len - i) * 8
    if bits < 2048:
      # RFC 7518 §3.3: a key of 2048 bits or larger MUST be used.
      raise newException(KeySetError, "an RSA key is shorter than 2048 bits")
    jwk.key = rsaPublicKey(modulus, exponent)
    jwk.thumbprint =
      thumbprintOf(%*{"e": n.member("e"), "kty": "RSA", "n": n.member("n")})
  of "EC":
    let crv = n.member("crv")
    let size = coordinateSize(crv)
    if size == 0:
      return none(Jwk)
    let x = b64Member(n, "x")
    let y = b64Member(n, "y")
    if x.len != size or y.len != size:
      raise
        newException(KeySetError, "an EC key's coordinates are not " & $size & " bytes")
    jwk.key = ecPublicKey(crv, x, y)
    jwk.thumbprint =
      thumbprintOf(%*{"crv": crv, "kty": "EC", "x": n.member("x"), "y": n.member("y")})
  of "OKP":
    if n.member("crv") != "Ed25519":
      return none(Jwk)
    let x = b64Member(n, "x")
    if x.len != 32:
      raise newException(KeySetError, "an Ed25519 key is not 32 bytes")
    jwk.key = ed25519PublicKey(x)
    jwk.thumbprint =
      thumbprintOf(%*{"crv": "Ed25519", "kty": "OKP", "x": n.member("x")})
  else:
    return none(Jwk)
  some(jwk)

proc parseKeySet*(document: string): KeySet {.raises: [KeySetError].} =
  ## Parses a JWKS document (RFC 7517 §5). Keys this library cannot use are
  ## left out; a malformed key refuses the document, so that a key set a
  ## publisher broke is not half-read.
  try:
    let n = parseJson(document)
    if n.kind != JObject or not n.hasKey("keys") or n["keys"].kind != JArray:
      raise newException(KeySetError, "not a JWKS: no keys array")
    var kids: seq[string]
    for k in n["keys"]:
      let jwk = parseJwk(k)
      if jwk.isSome:
        if jwk.get.kid.len > 0 and jwk.get.kid in kids:
          raise newException(KeySetError, "two keys share kid " & jwk.get.kid)
        kids.add jwk.get.kid
        result.keys.add jwk.get
  except KeySetError as e:
    raise e
  except CatchableError as e:
    raise newException(KeySetError, "not a JWKS: " & e.msg)

# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

const MaxKeySetBytes* = 1 shl 20
  ## A key set larger than this is refused: a key set holds a few keys.

proc httpFetcher*(timeoutMs = 5000, allowPlainHttp = false): KeySetFetcher =
  ## A blocking fetcher over `std/httpclient`. `https` needs the consumer to
  ## build with `-d:ssl`. Plain `http` is refused unless `allowPlainHttp`,
  ## which a test against a loopback publisher sets: a key set fetched over
  ## plain HTTP can be replaced by anyone on the path.
  ##
  ## Its limits are `std/httpclient`'s: the body is read whole before
  ## `MaxKeySetBytes` is checked, and `timeoutMs` bounds each read, not the
  ## whole fetch, which runs while the cache's lock is held. So it bounds
  ## neither the memory nor the time a misbehaving key set endpoint can
  ## take. A service that must bound them against its issuer path supplies
  ## its own `KeySetFetcher`.
  result = proc(uri: string): FetchResult {.gcsafe, raises: [].} =
    if not allowPlainHttp and not uri.startsWith("https://"):
      return FetchResult(ok: false, error: "the key set URI is not https")
    try:
      let client = newHttpClient(timeout = timeoutMs, maxRedirects = 0)
      defer:
        client.close()
      let resp = client.get(uri)
      if not resp.code.is2xx:
        return FetchResult(ok: false, error: "the key set answered " & $resp.code)
      let body = resp.body
      if body.len > MaxKeySetBytes:
        return FetchResult(ok: false, error: "the key set is larger than allowed")
      FetchResult(ok: true, body: body)
    except CatchableError as e:
      FetchResult(ok: false, error: e.msg)
    except Exception as e:
      FetchResult(ok: false, error: e.msg)

# ---------------------------------------------------------------------------
# The cache
# ---------------------------------------------------------------------------

proc newKeyCache*(config: KeyCacheConfig): KeyCache {.raises: [KeySetError].} =
  if config.jwksUri.len == 0:
    raise newException(KeySetError, "no key set URI")
  if config.cachePeriod <= 0 or config.refetchMinInterval < 0:
    raise newException(KeySetError, "the cache period must be positive")
  if config.fetcher.isNil:
    raise newException(KeySetError, "no key set fetcher")
  result = KeyCache(config: config)
  initLock(result.lock)

proc seed*(
    c: KeyCache, keys: KeySet, fetchedAt: BiggestInt, lastRefetchAt = none(BiggestInt)
) =
  ## Installs a key set as if it had been fetched at `fetchedAt`, with the
  ## last refetch for an unknown `kid` at `lastRefetchAt`: for a service
  ## restoring a cache it persisted, and for tests that start from a given
  ## cache state.
  withLock c.lock:
    c.keys = some(keys)
    c.fetchedAt = some(fetchedAt)
    c.lastRefetchAt = lastRefetchAt

proc totalFetches*(c: KeyCache): int =
  ## Fetches made by this cache since it was created.
  withLock c.lock:
    result = c.fetches

func elapsed(since: Option[BiggestInt], now, interval: BiggestInt): bool =
  since.isNone or now - since.get >= interval

proc fetch(c: KeyCache, now: BiggestInt, made: var int): bool =
  ## One fetch; installs the key set on success. A document that does not
  ## parse is a failed fetch, and the cached key set stays as it was.
  inc made
  inc c.fetches
  let r = c.config.fetcher(c.config.jwksUri)
  var parsed = none(KeySet)
  if r.ok:
    try:
      parsed = some(parseKeySet(r.body))
    except KeySetError:
      discard
  if parsed.isNone:
    c.lastFailureAt = some(now)
    return false
  c.keys = parsed
  c.fetchedAt = some(now)
  true

proc findKey(ks: KeySet, kid: string): Option[Jwk] =
  for k in ks.keys:
    if k.kid == kid:
      return some(k)
  none(Jwk)

proc lookup*(c: KeyCache, kid: string, now: BiggestInt): KeyLookup {.raises: [].} =
  ## Finds the key for a token's `kid` under the bounds of §5 step 2.
  {.cast(gcsafe).}:
    acquire(c.lock)
    try:
      var made = 0
      template refused(reason: RefusalReason, detail: string): KeyLookup =
        KeyLookup(found: false, refusal: refusal(reason, detail), fetches: made)

      let retry = elapsed(c.lastFailureAt, now, c.config.refetchMinInterval)
      if c.keys.isNone:
        if not retry or not c.fetch(now, made):
          return refused(
            rrKeySetNeverFetched,
            "no key set has ever been fetched and the issuer cannot be reached",
          )
      elif now >= c.fetchedAt.get + c.config.cachePeriod:
        let refreshed = retry and c.fetch(now, made)
        if not refreshed and c.config.staleKeySetPolicy == skRefuse:
          return refused(
            rrKeySetStale,
            "the key set is older than the cache period and cannot be refreshed",
          )
      let ks = c.keys.get
      for k in ks.keys:
        if k.thumbprint in c.config.refusedThumbprints:
          return refused(
            rrTestKeyInProduction,
            "the key set holds a corpus test key (kid " & k.kid & ")",
          )
      var key = findKey(ks, kid)
      if key.isNone and kid.len > 0 and
          elapsed(c.lastRefetchAt, now, c.config.refetchMinInterval):
        c.lastRefetchAt = some(now)
        if c.fetch(now, made):
          let fresh = c.keys.get
          for k in fresh.keys:
            if k.thumbprint in c.config.refusedThumbprints:
              return refused(
                rrTestKeyInProduction,
                "the key set holds a corpus test key (kid " & k.kid & ")",
              )
          key = findKey(fresh, kid)
      if key.isNone:
        return refused(rrUnknownKey, "no key with kid '" & kid & "' in the key set")
      KeyLookup(found: true, key: key.get, fetches: made)
    finally:
      release(c.lock)
