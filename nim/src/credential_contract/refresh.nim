## Renewal of a stored credential by its refresh token, under an exclusive
## lock on the stored pair.
##
## Refresh tokens rotate on use: each renews once, and the issuer refuses it
## after that. Several processes of one tool share one stored pair (two
## commands run at once, a script running ten), so without coordination two
## of them present the same refresh token, the second is refused, and the
## user is signed out by their own tools. So a process that finds the stored
## access token due for renewal:
##
## 1. takes an exclusive cross-process lock on the pair (`filelock.nim`);
## 2. holding it, reads the pair AGAIN, and exchanges only if the access
##    token it reads is still due, so one exchange serves every process that
##    was waiting;
## 3. replaces the stored pair as a whole, never one token of it, before it
##    releases the lock.
##
## A refused refresh, or an exchange whose response was lost (sent, and no
## answer read), leaves no token that can renew: the pair is cleared and the
## user signs in again. The pair is kept, and a later command tries again, when
## nothing was sent (the issuer's discovery document cannot be fetched, or no
## connection to its token endpoint is made) and when the issuer answers 429 or
## 503. It is then taken not to have processed the request; if it did, the next
## renewal is refused and clears the pair. `Retry-After` is honoured across
## commands: until that time none of them asks again. While the pair is kept, a
## stored access token is used until its own expiry and never after it.
##
## A failure after the connection was made is a lost response, a failed TLS
## handshake included, because the transport does not tell them apart.

import std/[json, options, os, strutils, tables, times]
import ./[credstore, device, errors, exitcodes, filelock, httpx, tool]

const DefaultRenewalMargin* = 30
  ## Seconds before its expiry at which a stored access token is due for
  ## renewal, so a token is not sent in its last moments.

proc dueForRenewal*(r: CredentialRecord, now: int64, margin: int): bool =
  ## A record is due when it states an expiry, carries a refresh token, and
  ## expires within `margin` seconds.
  r.expiresAt > 0 and r.refreshToken.len > 0 and r.expiresAt - now <= margin

proc stateDir*(tool: Tool, env: Table[string, string]): string {.raises: [LockError].} =
  ## The tool's per-user state directory: `$XDG_STATE_HOME/<name>` (default
  ## `~/.local/state/<name>`) on Linux and macOS, `%LOCALAPPDATA%\<name>` on
  ## Windows. It holds lock files and nothing secret.
  ##
  ## A relative path is no such directory
  ## (https://specifications.freedesktop.org/basedir-spec/latest/): commands run
  ## in two folders would then hold two different locks on one stored pair. With
  ## no absolute one the tool refuses, and never uses the current folder.
  when defined(windows):
    const (first, home, below) = ("LOCALAPPDATA", "USERPROFILE", "AppData" / "Local")
  else:
    const (first, home, below) = ("XDG_STATE_HOME", "HOME", ".local" / "state")
  let own = env.getOrDefault(first, "")
  if own.isAbsolute:
    return own / tool.name
  let base = env.getOrDefault(home, "")
  if not base.isAbsolute:
    raise newException(
      LockError,
      "neither " & first & " nor " & home & " names an absolute directory, so there " &
        "is no place for the lock on the stored credential",
    )
  base / below / tool.name

proc lockPath*(
    tool: Tool, env: Table[string, string], account: string
): string {.raises: [LockError].} =
  ## The lock file of one stored pair. The account (a profile name) is
  ## percent-encoded into a file name, so no profile name reaches outside
  ## the lock directory.
  var safe = ""
  for c in account:
    if c in {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '-', '_'}:
      safe.add c
    else:
      safe.add '%' & toHex(ord(c), 2)
  stateDir(tool, env) / "locks" / ("credential-" & safe & ".lock")

proc storeFailure(e: ref StoreUnavailable): ref CredentialError =
  credentialError(
    ecLocalEnvironment, "credential-store-unavailable", "Credential store unavailable",
    e.msg,
  )

proc clearAndSignIn(
    store: Store, env: Table[string, string], account, problem, title, why: string
): ref CredentialError =
  ## Clears the stored pair (it can no longer renew) and returns the error
  ## that tells the user to sign in again.
  try:
    store.clear(env, account)
  except StoreUnavailable as e:
    return storeFailure(e)
  credentialError(
    ecNotAuthenticated,
    problem,
    title,
    why & " The stored credential could no longer be renewed and was removed. Run `" &
      store.tool.name & " auth login` to sign in again.",
  )

proc notBeforePath(lock: string): string =
  ## Beside the lock file: the time before which the issuer asked not to be
  ## asked again, in seconds since the epoch. Not secret.
  lock & ".not-before"

proc readNotBefore(lock: string, now: int64): int64 =
  ## 0 when there is no such time, or it has passed, or it is further away than
  ## this module ever writes (a clock was set back).
  try:
    let t = parseBiggestInt(readFile(notBeforePath(lock)).strip)
    if t > now and t <= now + MaxRetryAfter:
      return t
  except CatchableError:
    discard

proc writeNotBefore(lock: string, t: int64) =
  ## Best effort: without it the next command asks the issuer again.
  discard writeOwnFile(notBeforePath(lock), $t)

proc insecure(e: ref InsecureEndpointError): ref CredentialError =
  credentialError(
    ecLocalEnvironment,
    "insecure-endpoint",
    "Endpoint is not secure",
    "The identity provider's address " & e.msg & ". The stored credential was kept.",
  )

proc keepOrRaise(
    rec: CredentialRecord, now: int64, why: string
): CredentialRecord {.raises: [CredentialError].} =
  ## The kept pair's access token while it is valid, else "unreachable".
  if rec.expiresAt > now:
    return rec
  raise credentialError(
    ecUnreachable,
    "unreachable",
    "The identity provider cannot renew the credential now",
    why & ". The stored credential was kept; renewal can be retried.",
  )

proc renewStored*(
    store: Store,
    env: Table[string, string],
    account: string,
    now: proc(): int64 {.gcsafe, raises: [].},
    margin: int,
    timeoutMs: int,
): CredentialRecord {.raises: [CredentialError].} =
  ## Returns the stored record after renewal: renewed by this process, or by
  ## another process that held the lock first, or unchanged if it is no
  ## longer due, or unchanged and still valid when the issuer cannot renew it
  ## now. The steps are the module comment's.
  var path: string
  var lock: FileLock
  try:
    path = lockPath(store.tool, env, account)
    lock = acquireExclusive(path)
  except LockError as e:
    raise credentialError(
      ecLocalEnvironment, "credential-lock-unavailable", "Credential lock unavailable",
      e.msg,
    )
  try:
    var current: Option[CredentialRecord]
    try:
      current = store.load(env, account)
    except StoreUnavailable as e:
      raise storeFailure(e)
    if current.isNone:
      raise credentialError(
        ecNotAuthenticated,
        "not-authenticated",
        "Not authenticated",
        "The stored credential for profile " & account &
          " was removed while this command waited to renew it. Run `" & store.tool.name &
          " auth login`.",
      )
    let rec = current.get
    if not dueForRenewal(rec, now(), margin):
      # Another process renewed it while this one waited for the lock.
      return rec
    let notBefore = readNotBefore(path, now())
    if notBefore > 0:
      return keepOrRaise(
        rec,
        now(),
        "It asked not to be asked again before " &
          fromUnix(notBefore).utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"),
      )
    let ua = store.tool.name & "/" & store.tool.version
    var doc: JsonNode
    try:
      doc = discover(rec.issuer, timeoutMs, ua)
    except InsecureEndpointError as e:
      raise insecure(e)
    except NotNowError as e:
      writeNotBefore(path, now() + e.retryAfter)
      return keepOrRaise(rec, now(), e.msg)
    except TransportError as e:
      return keepOrRaise(rec, now(), e.msg)
    except ValueError as e:
      raise credentialError(
        ecUnintelligible,
        "unintelligible-response",
        "Unintelligible discovery document",
        e.msg & " The stored credential was kept.",
      )
    var answer: RefreshResult
    try:
      answer = refresh(doc, rec.refreshToken, rec.clientId, timeoutMs, ua)
    except NotNowError as e:
      writeNotBefore(path, now() + e.retryAfter)
      return keepOrRaise(rec, now(), e.msg)
    except InsecureEndpointError as e:
      raise insecure(e)
    except NotConnectedError as e:
      return keepOrRaise(rec, now(), e.msg)
    except TransportError as e:
      raise clearAndSignIn(
        store,
        env,
        account,
        "renewal-lost",
        "Renewal failed",
        "The renewal request may have reached the identity provider and its " &
          "answer was lost (" & e.msg & "), so the refresh token may be spent.",
      )
    except ValueError as e:
      raise credentialError(
        ecUnintelligible,
        "unintelligible-response",
        "Unintelligible discovery document",
        e.msg & " The stored credential was kept.",
      )
    if answer.outcome == roRefused:
      raise clearAndSignIn(
        store,
        env,
        account,
        "renewal-refused",
        "Renewal refused",
        "The identity provider refused to renew the credential (" & answer.error & ").",
      )
    let t = answer.tokens
    var renewed = rec
    renewed.accessToken = t{"access_token"}.getStr("")
    # The pair is replaced as a whole. An issuer that rotates refresh tokens
    # refuses the one just presented, so a response without a new one leaves
    # the record with none, and the next expiry asks the user to sign in.
    renewed.refreshToken = t{"refresh_token"}.getStr("")
    renewed.idToken = t{"id_token"}.getStr("")
    renewed.tokenType = t{"token_type"}.getStr(rec.tokenType)
    renewed.scope = t{"scope"}.getStr(rec.scope)
    let expiresIn = t{"expires_in"}.getBiggestInt(0)
    renewed.expiresAt =
      if expiresIn > 0:
        now() + expiresIn
      else:
        0
    try:
      store.save(env, account, renewed)
    except StoreUnavailable as e:
      raise storeFailure(e)
    renewed
  finally:
    lock.release()

proc withPairLocked(
    store: Store,
    env: Table[string, string],
    account: string,
    body: proc(path: string) {.closure, raises: [StoreUnavailable].},
) {.raises: [CredentialError].} =
  var path: string
  var lock: FileLock
  try:
    path = lockPath(store.tool, env, account)
    lock = acquireExclusive(path)
  except LockError as e:
    raise credentialError(
      ecLocalEnvironment, "credential-lock-unavailable", "Credential lock unavailable",
      e.msg,
    )
  try:
    body(path)
  except StoreUnavailable as e:
    raise storeFailure(e)
  finally:
    lock.release()

proc replaceStored*(
    store: Store, env: Table[string, string], account: string, r: CredentialRecord
) {.raises: [CredentialError].} =
  ## Stores a new pair (a sign-in) under the same lock as a renewal, so a
  ## renewal that started before the sign-in cannot write the old pair's
  ## successor over the new one.
  withPairLocked(store, env, account) do(path: string):
    store.save(env, account, r)
    # What an issuer asked for the old pair does not bind the new one.
    discard tryRemoveFile(notBeforePath(path))

proc clearStored*(
    store: Store, env: Table[string, string], account: string
) {.raises: [CredentialError].} =
  ## Removes the stored pair (a sign-out) under the same lock as a renewal.
  withPairLocked(store, env, account) do(path: string):
    store.clear(env, account)
