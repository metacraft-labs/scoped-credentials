## Linux: the freedesktop.org Secret Service API over D-Bus
## (https://specifications.freedesktop.org/secret-service-spec/latest/),
## reached through libsecret -- its reference client library -- loaded at run
## time.
##
## libsecret is opened with `dlopen` at the moment a credential is stored or
## read, not linked: a tool must not need a shared library beyond the base
## system to start, and a machine without libsecret still runs every command
## that does not touch the store.
##
## THE SECRET NEVER TOUCHES A COMMAND LINE. `secret_password_store_sync` takes
## the password as a C string argument to an in-process call; no subprocess is
## spawned and nothing is written to `/proc/<pid>/cmdline`.
##
## There is no plaintext fallback: every failure here raises
## `StoreUnavailable`, and nothing in this file opens a file for writing.
##
## The item is identified by the attributes `service` (the tool's
## `storeService`) and `account`, under a schema of the same name, so one
## tool's items never match another's in the same collection.

import std/[dynlib, options, strutils]
import ./storetypes

const
  libsecretCandidates = ["libsecret-1.so.0", "libsecret-1.so"]
  libglibCandidates = ["libglib-2.0.so.0", "libglib-2.0.so"]
  # SECRET_SCHEMA_NONE: the schema's own name is stored as an attribute and
  # matched on lookup, which keeps a tool's items apart from every other
  # application's in the same collection.
  secretSchemaNone = cint(0)
  secretSchemaAttributeString = cint(0)
  # SECRET_COLLECTION_DEFAULT.  The user's unlocked default collection -- the
  # login keyring on a desktop session.
  collectionDefault = "default"

type
  SecretSchemaAttribute = object
    name: cstring
    attrType: cint

  SecretSchema = object
    ## Mirrors `struct _SecretSchema` in libsecret's `secret-schema.h`:
    ## `name`, `flags`, a 32-element attribute array, then eight private
    ## members.  The private tail is declared so the struct this file passes is
    ## the size libsecret expects; libsecret reads `attributes` until it finds
    ## one with a NULL name, so the zeroed remainder terminates it.
    name: cstring
    flags: cint
    attributes: array[32, SecretSchemaAttribute]
    reserved: cint
    reserved1, reserved2, reserved3, reserved4: pointer
    reserved5, reserved6, reserved7: pointer

  GError = object
    domain: uint32
    code: cint
    message: cstring

  StoreSyncProc = proc(
    schema: ptr SecretSchema,
    collection, label, password: cstring,
    cancellable: pointer,
    error: ptr ptr GError,
  ): cint {.cdecl, varargs, gcsafe, raises: [].}
  LookupSyncProc = proc(
    schema: ptr SecretSchema, cancellable: pointer, error: ptr ptr GError
  ): cstring {.cdecl, varargs, gcsafe, raises: [].}
  ClearSyncProc = proc(
    schema: ptr SecretSchema, cancellable: pointer, error: ptr ptr GError
  ): cint {.cdecl, varargs, gcsafe, raises: [].}
  FreeProc = proc(p: pointer) {.cdecl, gcsafe, raises: [].}

  Lib = object
    handle: LibHandle
    storeSync: StoreSyncProc
    lookupSync: LookupSyncProc
    clearSync: ClearSyncProc
    passwordFree: FreeProc
    errorFree: FreeProc

var cached: ptr Lib = nil

proc buildSchema(service: string): SecretSchema =
  ## `service` must outlive every call the schema is passed to: the schema
  ## holds a pointer to its bytes.
  result.name = cstring(service)
  result.flags = secretSchemaNone
  result.attributes[0].name = cstring("service")
  result.attributes[0].attrType = secretSchemaAttributeString
  result.attributes[1].name = cstring("account")
  result.attributes[1].attrType = secretSchemaAttributeString
  # attributes[2..31] stay zeroed; a NULL `name` is libsecret's terminator.

proc openLib(): ptr Lib {.raises: [StoreUnavailable].} =
  if cached != nil:
    return cached
  var h: LibHandle = nil
  var tried: seq[string]
  for cand in libsecretCandidates:
    tried.add cand
    h = loadLib(cand)
    if h != nil:
      break
  if h == nil:
    raise newException(
      StoreUnavailable,
      "libsecret could not be loaded (tried " & tried.join(", ") & "). " &
        "The Secret Service is how this machine stores credentials; there is no " &
        "plaintext fallback.",
    )
  var lib = cast[ptr Lib](alloc0(sizeof(Lib)))
  lib.handle = h
  let store = symAddr(h, "secret_password_store_sync")
  let lookup = symAddr(h, "secret_password_lookup_sync")
  let clear = symAddr(h, "secret_password_clear_sync")
  let pfree = symAddr(h, "secret_password_free")
  if store == nil or lookup == nil or clear == nil or pfree == nil:
    dealloc(lib)
    raise newException(
      StoreUnavailable,
      "the libsecret found on this machine does not export the synchronous " &
        "password API; refusing to store.",
    )
  lib.storeSync = cast[StoreSyncProc](store)
  lib.lookupSync = cast[LookupSyncProc](lookup)
  lib.clearSync = cast[ClearSyncProc](clear)
  lib.passwordFree = cast[FreeProc](pfree)
  # GError is glib's, not libsecret's.  Freeing it is a courtesy in a process
  # that is about to exit, so a glib that will not load is not an error.
  lib.errorFree = nil
  for cand in libglibCandidates:
    let gh = loadLib(cand)
    if gh != nil:
      let ef = symAddr(gh, "g_error_free")
      if ef != nil:
        lib.errorFree = cast[FreeProc](ef)
      break
  cached = lib
  cached

proc takeError(lib: ptr Lib, err: ptr GError): string =
  if err == nil:
    return ""
  result =
    if err.message != nil:
      $err.message
    else:
      "unknown libsecret error"
  if lib.errorFree != nil:
    lib.errorFree(err)

proc lsSave*(service, account, secret: string) {.raises: [StoreUnavailable].} =
  let lib = openLib()
  var schema = buildSchema(service)
  var err: ptr GError = nil
  let label = service & " (" & account & ")"
  let rc = lib.storeSync(
    addr schema,
    cstring(collectionDefault),
    cstring(label),
    cstring(secret),
    nil,
    addr err,
    cstring("service"),
    cstring(service),
    cstring("account"),
    cstring(account),
    nil,
  )
  if rc == 0:
    raise newException(
      StoreUnavailable,
      "the Secret Service refused to store the credential: " & takeError(lib, err),
    )

proc lsLoad*(service, account: string): Option[string] {.raises: [StoreUnavailable].} =
  let lib = openLib()
  var schema = buildSchema(service)
  var err: ptr GError = nil
  let got = lib.lookupSync(
    addr schema,
    nil,
    addr err,
    cstring("service"),
    cstring(service),
    cstring("account"),
    cstring(account),
    nil,
  )
  if err != nil:
    raise newException(
      StoreUnavailable, "the Secret Service refused the lookup: " & takeError(lib, err)
    )
  if got == nil:
    return none(string)
  result = some($got)
  lib.passwordFree(cast[pointer](got))

proc lsClear*(service, account: string) {.raises: [StoreUnavailable].} =
  let lib = openLib()
  var schema = buildSchema(service)
  var err: ptr GError = nil
  discard lib.clearSync(
    addr schema,
    nil,
    addr err,
    cstring("service"),
    cstring(service),
    cstring("account"),
    cstring(account),
    nil,
  )
  if err != nil:
    raise newException(
      StoreUnavailable,
      "the Secret Service refused the deletion: " & takeError(lib, err),
    )
