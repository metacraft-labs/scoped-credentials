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
## user signs in again. An issuer that cannot be reached at all (its
## discovery document cannot be fetched, so nothing was sent) leaves the pair
## as it was. A transport failure of the refresh request itself counts as a
## lost response even when the request never left (a refused connection):
## the transport does not tell the two apart, and keeping a refresh token
## that may be spent would sign the user out later instead of now.

import std/[json, options, os, strutils, tables]
import ./[credstore, device, errors, exitcodes, filelock, httpx, tool]

const DefaultRenewalMargin* = 30
  ## Seconds before its expiry at which a stored access token is due for
  ## renewal, so a token is not sent in its last moments.

proc dueForRenewal*(r: CredentialRecord, now: int64, margin: int): bool =
  ## A record is due when it states an expiry, carries a refresh token, and
  ## expires within `margin` seconds.
  r.expiresAt > 0 and r.refreshToken.len > 0 and r.expiresAt - now <= margin

proc stateDir*(tool: Tool, env: Table[string, string]): string =
  ## The tool's per-user state directory: `$XDG_STATE_HOME/<name>` (default
  ## `~/.local/state/<name>`) on Linux and macOS, `%LOCALAPPDATA%\<name>` on
  ## Windows. It holds lock files and nothing secret.
  when defined(windows):
    let base = env.getOrDefault("LOCALAPPDATA", "")
    if base.len > 0:
      base / tool.name
    else:
      env.getOrDefault("USERPROFILE", ".") / "AppData" / "Local" / tool.name
  else:
    let xdg = env.getOrDefault("XDG_STATE_HOME", "")
    if xdg.len > 0:
      xdg / tool.name
    else:
      env.getOrDefault("HOME", ".") / ".local" / "state" / tool.name

proc lockPath*(tool: Tool, env: Table[string, string], account: string): string =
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
  ## longer due. The steps are the module comment's.
  var lock: FileLock
  try:
    lock = acquireExclusive(lockPath(store.tool, env, account))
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
    let ua = store.tool.name & "/" & store.tool.version
    var doc: JsonNode
    try:
      doc = discover(rec.issuer, timeoutMs, ua)
    except TransportError as e:
      raise credentialError(
        ecUnreachable,
        "unreachable",
        "The identity provider could not be reached",
        e.msg & " The stored credential was kept; renewal can be retried.",
      )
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
    body: proc() {.closure, raises: [StoreUnavailable].},
) {.raises: [CredentialError].} =
  var lock: FileLock
  try:
    lock = acquireExclusive(lockPath(store.tool, env, account))
  except LockError as e:
    raise credentialError(
      ecLocalEnvironment, "credential-lock-unavailable", "Credential lock unavailable",
      e.msg,
    )
  try:
    body()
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
  withPairLocked(store, env, account) do():
    store.save(env, account, r)

proc clearStored*(
    store: Store, env: Table[string, string], account: string
) {.raises: [CredentialError].} =
  ## Removes the stored pair (a sign-out) under the same lock as a renewal.
  withPairLocked(store, env, account) do():
    store.clear(env, account)
