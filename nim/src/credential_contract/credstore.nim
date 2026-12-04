## The operating system's credential store: one record per profile, one
## backend per platform, and no plaintext fallback.
##
## | Platform | Backend |
## | --- | --- |
## | Linux, BSD | the freedesktop.org Secret Service over D-Bus, via libsecret |
## | macOS | Keychain Services, a generic password item |
## | Windows | the Credential Manager (DPAPI, to the user account) |
##
## THE WHOLE RECORD IS ONE SECRET. Access token, refresh token, expiry,
## issuer, client id, subject and the endpoint the credential was issued for
## are stored as one JSON document under one key. Splitting them would put the
## two tokens in separate items with no atomic write between them, and a
## half-rotated pair is a credential that neither works nor can be renewed.
##
## If no store is available the tool REFUSES TO STORE and says so
## (`StoreUnavailable`, exit `10`). A fallback to a file is the failure this
## rule exists to prevent. The single code path that writes credential bytes
## to a file is compiled only under `-d:credentialContractUnsafePlaintextStore`:
## it is the positive control a credential-leak scan needs (a real login,
## through the same code, leaving a real token in a real file) and is never a
## supported mode. A build without the define refuses it.

import std/[json, options, os, tables]
import ./tool
import ./credstore/storetypes
export storetypes

when defined(linux) or defined(bsd):
  import ./credstore/libsecret
elif defined(macosx):
  import ./credstore/keychain
elif defined(windows):
  import ./credstore/wincred

type
  CredentialRecord* = object
    endpoint*: string ## The API endpoint this credential is FOR.
    issuer*: string
    clientId*: string
    accessToken*: string
    refreshToken*: string
    idToken*: string
    tokenType*: string
    scope*: string
    expiresAt*: int64 ## Seconds since the epoch; 0 when unknown.
    subject*: string
    tier*: string

  Backend* = enum
    beLibsecret = "libsecret"
    beKeychain = "keychain"
    beWincred = "wincred"
    bePlaintextFile = "plaintext-file"
    beNone = "none"

  PlatformOps* = object
    ## A consumer's own binding of the platform backend, for a tool that must
    ## keep the exact items an earlier release of it wrote. All three are nil
    ## for the package's own binding, which files under `Tool.storeService`.
    save*: proc(account, secret: string) {.nimcall, raises: [StoreUnavailable].}
    load*: proc(account: string): Option[string] {.nimcall, raises: [StoreUnavailable].}
    clear*: proc(account: string) {.nimcall, raises: [StoreUnavailable].}

  Store* = object
    backend*: Backend
    tool*: Tool
    platform*: PlatformOps

const defaultBackend* =
  when defined(macosx):
    beKeychain
  elif defined(windows):
    beWincred
  else:
    beLibsecret

const plaintextStoreCompiledIn* = defined(credentialContractUnsafePlaintextStore)

proc describe*(s: Store): string =
  $s.backend

proc pickStore*(
    tool: Tool, env: Table[string, string], platform = PlatformOps()
): Store {.raises: [StoreUnavailable].} =
  ## The backend `<PREFIX>_CREDENTIAL_STORE` selects, or the platform's own.
  ##
  ## The variable exists for tests: `none` is a machine with no credential
  ## store, so the exit-10 refusal is drivable on a machine whose store works;
  ## `plaintext-file` is the forbidden design, compiled in only as the
  ## leak scan's positive control.
  let raw = env.getOrDefault(tool.storeVar, "")
  let backend =
    if raw.len == 0 or raw == "auto":
      defaultBackend
    else:
      case raw
      of "libsecret":
        beLibsecret
      of "keychain":
        beKeychain
      of "wincred":
        beWincred
      of "none":
        beNone
      of "plaintext-file":
        bePlaintextFile
      else:
        raise newException(
          StoreUnavailable, tool.storeVar & " names no backend this build has: " & raw
        )
  Store(backend: backend, tool: tool, platform: platform)

proc plaintextPath(s: Store, env: Table[string, string]): string {.used, raises: [].} =
  # `getOrDefault` rather than `[]`: `[]` would add `KeyError` to the effect
  # set of every procedure below, and their `raises` lists are what keep "the
  # store refused" from being confused with any other failure.
  let xdg = env.getOrDefault("XDG_CONFIG_HOME", "")
  let base =
    if xdg.len > 0:
      xdg
    else:
      env.getOrDefault("HOME", ".") / ".config"
  base / s.tool.name / "credentials.json"

proc noPlaintext(s: Store): ref StoreUnavailable =
  newException(
    StoreUnavailable,
    "this build has no plaintext credential backend: " & s.tool.plaintextRule &
      ", and the backend is compiled in only under " &
      "-d:credentialContractUnsafePlaintextStore",
  )

proc noPlatformBackend(): ref StoreUnavailable =
  newException(
    StoreUnavailable, "no credential store backend is implemented for this platform"
  )

proc noStore(): ref StoreUnavailable =
  newException(StoreUnavailable, "no credential store is available on this machine")

when plaintextStoreCompiledIn:
  proc plaintextWarn(s: Store) {.raises: [].} =
    # A failure to WARN must not be reported as a failure to STORE: the two
    # say opposite things about whether a credential reached the disk.
    try:
      stderr.writeLine s.tool.name &
        ": WARNING: storing credentials in PLAINTEXT on disk (" & s.tool.storeVar &
        "=plaintext-file). This build was made with " &
        "-d:credentialContractUnsafePlaintextStore; it is the positive control " &
        "for the credential-leak scan and never a supported mode."
    except IOError:
      discard

  proc plaintextDoc(p: string): JsonNode {.raises: [StoreUnavailable].} =
    try:
      if not fileExists(p):
        return newJObject()
      result = parseJson(readFile(p))
      if result.kind != JObject:
        result = newJObject()
    except CatchableError as e:
      raise newException(StoreUnavailable, e.msg)

  proc plaintextWrite(p: string, doc: JsonNode) {.raises: [StoreUnavailable].} =
    # Written to a sibling and renamed over the original, so a reader never
    # sees half a document, and created owner-only.
    try:
      createDir(p.parentDir)
      let tmp = p & ".tmp-" & $getCurrentProcessId()
      writeFile(tmp, doc.pretty)
      setFilePermissions(tmp, {fpUserRead, fpUserWrite})
      moveFile(tmp, p)
    except Exception as e:
      # `Exception`: `moveFile`'s inferred effect set is the root type.
      raise newException(StoreUnavailable, e.msg)

proc backendSave(
    s: Store, env: Table[string, string], account, secret: string
) {.raises: [StoreUnavailable].} =
  case s.backend
  of beNone:
    raise noStore()
  of bePlaintextFile:
    when plaintextStoreCompiledIn:
      s.plaintextWarn()
      let p = s.plaintextPath(env)
      var doc = plaintextDoc(p)
      doc[account] = %secret
      plaintextWrite(p, doc)
    else:
      raise noPlaintext(s)
  else:
    if s.platform.save != nil:
      s.platform.save(account, secret)
    else:
      when defined(linux) or defined(bsd):
        lsSave(s.tool.storeService, account, secret)
      elif defined(macosx):
        kcSave(s.tool.storeService, account, secret)
      elif defined(windows):
        wcSave(s.tool.storeService, account, secret)
      else:
        raise noPlatformBackend()

proc backendLoad(
    s: Store, env: Table[string, string], account: string
): Option[string] {.raises: [StoreUnavailable].} =
  case s.backend
  of beNone:
    raise noStore()
  of bePlaintextFile:
    when plaintextStoreCompiledIn:
      let doc = plaintextDoc(s.plaintextPath(env))
      let item = doc{account}
      if not item.isNil and item.kind == JString:
        return some(item.getStr)
      return none(string)
    else:
      raise noPlaintext(s)
  else:
    if s.platform.load != nil:
      s.platform.load(account)
    else:
      when defined(linux) or defined(bsd):
        lsLoad(s.tool.storeService, account)
      elif defined(macosx):
        kcLoad(s.tool.storeService, account)
      elif defined(windows):
        wcLoad(s.tool.storeService, account)
      else:
        raise noPlatformBackend()

proc backendClear(
    s: Store, env: Table[string, string], account: string
) {.raises: [StoreUnavailable].} =
  case s.backend
  of beNone:
    raise noStore()
  of bePlaintextFile:
    when plaintextStoreCompiledIn:
      let p = s.plaintextPath(env)
      var doc = plaintextDoc(p)
      if doc.hasKey(account):
        var kept = newJObject()
        for k, v in doc.pairs:
          if k != account:
            kept[k] = v
        plaintextWrite(p, kept)
    else:
      raise noPlaintext(s)
  else:
    if s.platform.clear != nil:
      s.platform.clear(account)
    else:
      when defined(linux) or defined(bsd):
        lsClear(s.tool.storeService, account)
      elif defined(macosx):
        kcClear(s.tool.storeService, account)
      elif defined(windows):
        wcClear(s.tool.storeService, account)
      else:
        raise noPlatformBackend()

proc accountKey*(profile: string): string =
  ## ONE CREDENTIAL PER PROFILE, and the endpoint lives in the RECORD rather
  ## than in the key. A profile names an endpoint and a stored credential
  ## together. Keying by endpoint as well would make a lookup for another
  ## endpoint miss, so the endpoint-binding check could never fire for a
  ## stored credential and the user would be told to sign in rather than told
  ## that the credential they hold is for another endpoint.
  profile

proc toJson*(r: CredentialRecord): JsonNode =
  %*{
    "endpoint": r.endpoint,
    "issuer": r.issuer,
    "client_id": r.clientId,
    "access_token": r.accessToken,
    "refresh_token": r.refreshToken,
    "id_token": r.idToken,
    "token_type": r.tokenType,
    "scope": r.scope,
    "expires_at": r.expiresAt,
    "subject": r.subject,
    "tier": r.tier,
  }

proc fromJson*(n: JsonNode): CredentialRecord =
  CredentialRecord(
    endpoint: n{"endpoint"}.getStr(""),
    issuer: n{"issuer"}.getStr(""),
    clientId: n{"client_id"}.getStr(""),
    accessToken: n{"access_token"}.getStr(""),
    refreshToken: n{"refresh_token"}.getStr(""),
    idToken: n{"id_token"}.getStr(""),
    tokenType: n{"token_type"}.getStr(""),
    scope: n{"scope"}.getStr(""),
    expiresAt: n{"expires_at"}.getBiggestInt(0),
    subject: n{"subject"}.getStr(""),
    tier: n{"tier"}.getStr(""),
  )

proc save*(
    s: Store, env: Table[string, string], account: string, r: CredentialRecord
) {.raises: [StoreUnavailable].} =
  ## Replaces the whole record.
  backendSave(s, env, account, $r.toJson)

proc load*(
    s: Store, env: Table[string, string], account: string
): Option[CredentialRecord] {.raises: [StoreUnavailable].} =
  let blob = backendLoad(s, env, account)
  if blob.isNone:
    return none(CredentialRecord)
  try:
    let n = parseJson(blob.get)
    if n.kind != JObject:
      raise newException(ValueError, "not an object")
    some(fromJson(n))
  except CatchableError:
    # A stored blob that is not a record is a LOCAL ENVIRONMENT failure, not
    # an authentication failure: telling the user to sign in again would hide
    # a corrupted item that signing in again will not repair.
    raise newException(
      StoreUnavailable,
      "the stored credential for " & account & " is not a credential record; " &
        "the store item is corrupt. Remove it and sign in again.",
    )

proc clear*(
    s: Store, env: Table[string, string], account: string
) {.raises: [StoreUnavailable].} =
  backendClear(s, env, account)
