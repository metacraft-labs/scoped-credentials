## Windows: the Credential Manager, through `advapi32`
## (https://learn.microsoft.com/en-us/windows/win32/api/wincred/).
##
## The Credential Manager encrypts with the data-protection interface (DPAPI)
## to the user account. DPAPI itself has no enumeration, no naming and no
## deletion, so the store is `CredWriteW` / `CredReadW` / `CredDeleteW`.
##
## UNEXECUTED. No Windows host was available. This module is type-checked for
## its target (`nim check --os:windows`), which is less than running it.
##
## An item is a generic credential whose target name is `<service>:<account>`.
## A consumer that must keep the exact target names an earlier release of it
## wrote builds the target itself and uses the target-level procedures.

import std/[options, widestrs]
import ./storetypes

when not defined(windows):
  {.error: "wincred.nim is the Windows backend and must not be compiled elsewhere".}

type
  DWORD = uint32
  FILETIME = object
    dwLowDateTime, dwHighDateTime: DWORD

  CREDENTIALW = object
    Flags: DWORD
    Type: DWORD
    TargetName: ptr Utf16Char
    Comment: ptr Utf16Char
    LastWritten: FILETIME
    CredentialBlobSize: DWORD
    CredentialBlob: ptr byte
    Persist: DWORD
    AttributeCount: DWORD
    Attributes: pointer
    TargetAlias: ptr Utf16Char
    UserName: ptr Utf16Char

const
  CRED_TYPE_GENERIC = DWORD(1)
  # The credential belongs to this user on this machine and survives logoff.
  # `CRED_PERSIST_SESSION` would lose it at logout, and a CI agent that must
  # re-authenticate on every boot is a CI agent that stores a token in a file
  # instead.
  CRED_PERSIST_LOCAL_MACHINE = DWORD(2)
  ERROR_NOT_FOUND = DWORD(1168)

proc CredWriteW(
  cred: ptr CREDENTIALW, flags: DWORD
): int32 {.stdcall, dynlib: "advapi32.dll", importc: "CredWriteW".}

proc CredReadW(
  target: ptr Utf16Char, credType, flags: DWORD, cred: ptr ptr CREDENTIALW
): int32 {.stdcall, dynlib: "advapi32.dll", importc: "CredReadW".}

proc CredDeleteW(
  target: ptr Utf16Char, credType, flags: DWORD
): int32 {.stdcall, dynlib: "advapi32.dll", importc: "CredDeleteW".}

proc CredFree(p: pointer) {.stdcall, dynlib: "advapi32.dll", importc: "CredFree".}
proc GetLastError(): DWORD {.stdcall, dynlib: "kernel32.dll", importc: "GetLastError".}

proc wcSaveTarget*(
    target: var WideCStringObj, user, secret: string
) {.raises: [StoreUnavailable].} =
  ## Stores `secret` under the target name `target`, for `user`.
  var userW = newWideCString(user)
  # The blob is the credential record's UTF-8 bytes, opaque to the store.  It is
  # NOT re-encoded to UTF-16: the record is JSON, whose transport encoding is
  # UTF-8 by RFC 8259, and a round trip through a second encoding is a place for
  # a lone surrogate to turn a readable credential into an unreadable one.
  var blob = secret
  var cred = CREDENTIALW(
    Flags: 0,
    Type: CRED_TYPE_GENERIC,
    TargetName: cast[ptr Utf16Char](addr target[0]),
    Comment: nil,
    CredentialBlobSize: DWORD(blob.len),
    CredentialBlob: (if blob.len > 0: cast[ptr byte](addr blob[0]) else: nil),
    Persist: CRED_PERSIST_LOCAL_MACHINE,
    AttributeCount: 0,
    Attributes: nil,
    TargetAlias: nil,
    UserName: cast[ptr Utf16Char](addr userW[0]),
  )
  if CredWriteW(addr cred, 0) == 0:
    raise newException(
      StoreUnavailable,
      "the Windows Credential Manager refused to store the credential " &
        "(GetLastError " & $GetLastError() & "); refusing to store. There is " &
        "no plaintext fallback.",
    )

proc wcLoadTarget*(
    target: var WideCStringObj
): Option[string] {.raises: [StoreUnavailable].} =
  var out1: ptr CREDENTIALW = nil
  if CredReadW(cast[ptr Utf16Char](addr target[0]), CRED_TYPE_GENERIC, 0, addr out1) == 0:
    let err = GetLastError()
    if err == ERROR_NOT_FOUND:
      return none(string)
    raise newException(
      StoreUnavailable,
      "the Windows Credential Manager refused the lookup (GetLastError " & $err & ")",
    )
  if out1 == nil:
    return none(string)
  let n = int(out1.CredentialBlobSize)
  var s = newString(n)
  if n > 0:
    copyMem(addr s[0], out1.CredentialBlob, n)
  CredFree(out1)
  some(s)

proc wcClearTarget*(target: var WideCStringObj) {.raises: [StoreUnavailable].} =
  if CredDeleteW(cast[ptr Utf16Char](addr target[0]), CRED_TYPE_GENERIC, 0) == 0:
    let err = GetLastError()
    if err != ERROR_NOT_FOUND:
      raise newException(
        StoreUnavailable,
        "the Windows Credential Manager refused the deletion (GetLastError " & $err & ")",
      )

proc wcSave*(service, account, secret: string) {.raises: [StoreUnavailable].} =
  var target = newWideCString(service & ":" & account)
  wcSaveTarget(target, account, secret)

proc wcLoad*(service, account: string): Option[string] {.raises: [StoreUnavailable].} =
  var target = newWideCString(service & ":" & account)
  wcLoadTarget(target)

proc wcClear*(service, account: string) {.raises: [StoreUnavailable].} =
  var target = newWideCString(service & ":" & account)
  wcClearTarget(target)
