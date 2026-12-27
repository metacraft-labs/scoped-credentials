## macOS: Keychain Services, called directly
## (https://developer.apple.com/documentation/security/keychain_services).
##
## WHY THIS FILE DOES NOT SHELL OUT TO `security`: that command takes the
## secret only as an argument (`-w <secret>`, or `-X <hex>`) and offers no
## stdin path, so storing a credential would put it on a command line, which
## another process of the same user can read through `ps`. `SecItemAdd` is a
## library call and has no such exposure.
##
## WHAT HAS AND HAS NOT BEEN DONE TO IT. It compiles and links on macOS
## against Security and CoreFoundation; nothing in this file has been EXECUTED.
## `nim check --os:macosx` on another host checks less: it does not see a name
## that the C compiler finds undeclared.
##
## An item is a generic password identified by (service, account). A consumer
## that must keep the exact items an earlier release of it wrote builds the
## `KeychainItem` itself (`itemFor`) and uses the item-level procedures; the
## string-level ones file under `service` directly.

import std/options
import ./storetypes

when not defined(macosx):
  {.error: "keychain.nim is the macOS backend and must not be compiled elsewhere".}

{.passL: "-framework Security -framework CoreFoundation".}

type
  CFTypeRef = pointer
  CFStringRef = pointer
  CFDataRef = pointer
  CFDictionaryRef = pointer
  CFMutableDictionaryRef = pointer
  CFAllocatorRef = pointer
  CFIndex = int
  OSStatus = int32
  CFStringEncoding = uint32

const
  kCFStringEncodingUTF8 = CFStringEncoding(0x08000100)
  errSecSuccess = OSStatus(0)
  errSecItemNotFound = OSStatus(-25300)
  errSecDuplicateItem = OSStatus(-25299)

# CoreFoundation.  `kCFTypeDictionaryKeyCallBacks` and its value counterpart are
# structs, not pointers, so they are imported as variables and their ADDRESS is
# what `CFDictionaryCreateMutable` takes.  Passing nil there produces a
# dictionary that neither retains nor releases its members, which is a
# use-after-free waiting for the first `CFRelease`.
#
# No `nodecl` on any of them: no C header is included here, so Nim's own `extern`
# is the only declaration the C compiler sees.
var
  kCFTypeDictionaryKeyCallBacks {.importc.}: byte
  kCFTypeDictionaryValueCallBacks {.importc.}: byte

  kSecClass {.importc.}: CFStringRef
  kSecClassGenericPassword {.importc.}: CFStringRef
  kSecAttrService {.importc.}: CFStringRef
  kSecAttrAccount {.importc.}: CFStringRef
  kSecAttrAccessible {.importc.}: CFStringRef
  kSecAttrAccessibleWhenUnlocked {.importc.}: CFStringRef
  kSecValueData {.importc.}: CFStringRef
  kSecReturnData {.importc.}: CFStringRef
  kSecMatchLimit {.importc.}: CFStringRef
  kSecMatchLimitOne {.importc.}: CFStringRef
  kCFBooleanTrue {.importc.}: CFTypeRef

proc CFStringCreateWithBytes(
  alloc: CFAllocatorRef,
  bytes: ptr uint8,
  numBytes: CFIndex,
  encoding: CFStringEncoding,
  isExternalRepresentation: bool,
): CFStringRef {.importc, cdecl.}

proc CFDataCreate(
  alloc: CFAllocatorRef, bytes: ptr uint8, length: CFIndex
): CFDataRef {.importc, cdecl.}

proc CFDataGetBytePtr(data: CFDataRef): ptr uint8 {.importc, cdecl.}
proc CFDataGetLength(data: CFDataRef): CFIndex {.importc, cdecl.}
proc CFDictionaryCreateMutable(
  alloc: CFAllocatorRef, capacity: CFIndex, keyCallBacks, valueCallBacks: pointer
): CFMutableDictionaryRef {.importc, cdecl.}

proc CFDictionarySetValue(
  d: CFMutableDictionaryRef, key, value: pointer
) {.importc, cdecl.}

proc CFRelease(cf: CFTypeRef) {.importc, cdecl.}

proc SecItemAdd(
  attributes: CFDictionaryRef, result: ptr CFTypeRef
): OSStatus {.importc, cdecl.}

proc SecItemCopyMatching(
  query: CFDictionaryRef, result: ptr CFTypeRef
): OSStatus {.importc, cdecl.}

proc SecItemUpdate(
  query: CFDictionaryRef, attributesToUpdate: CFDictionaryRef
): OSStatus {.importc, cdecl.}

proc SecItemDelete(query: CFDictionaryRef): OSStatus {.importc, cdecl.}

proc cfStr*(s: string): CFStringRef =
  ## CFStringCreateWithBytes rather than CFStringCreateWithCString, because the
  ## length is explicit: a credential is arbitrary bytes and must not be
  ## truncated at the first NUL.
  if s.len == 0:
    CFStringCreateWithBytes(nil, nil, 0, kCFStringEncodingUTF8, false)
  else:
    CFStringCreateWithBytes(
      nil,
      cast[ptr uint8](unsafeAddr s[0]),
      CFIndex(s.len),
      kCFStringEncodingUTF8,
      false,
    )

proc cfData(s: string): CFDataRef =
  if s.len == 0:
    CFDataCreate(nil, nil, 0)
  else:
    CFDataCreate(nil, cast[ptr uint8](unsafeAddr s[0]), CFIndex(s.len))

proc newDict(): CFMutableDictionaryRef =
  CFDictionaryCreateMutable(
    nil, 0, addr kCFTypeDictionaryKeyCallBacks, addr kCFTypeDictionaryValueCallBacks
  )

type KeychainItem* = object
  ## The (service, account) pair that identifies one generic-password item.
  ## Both strings are owned by the item; `release` frees them.
  svc: CFStringRef
  acc: CFStringRef

proc itemFor*(svc: CFStringRef, account: string): KeychainItem =
  ## An item for the service string `svc` (from `cfStr`), which the item
  ## takes ownership of.
  KeychainItem(svc: svc, acc: cfStr(account))

proc release*(item: KeychainItem) =
  CFRelease(item.svc)
  CFRelease(item.acc)

proc baseQuery(item: KeychainItem): CFMutableDictionaryRef =
  ## The (class, service, account) query that identifies the item. The
  ## dictionary retains the two strings; the caller releases the dictionary.
  let q = newDict()
  CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword)
  CFDictionarySetValue(q, kSecAttrService, item.svc)
  CFDictionarySetValue(q, kSecAttrAccount, item.acc)
  q

proc kcSave*(item: KeychainItem, secret: string) {.raises: [StoreUnavailable].} =
  let q = baseQuery(item)
  let data = cfData(secret)
  # Accessible only while the device is unlocked.  On the file-based login
  # keychain this attribute is inert; on the data-protection keychain it is the
  # difference between a secret readable from a locked device and one that is
  # not.  Setting it costs nothing on the platform that ignores it.
  CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleWhenUnlocked)
  CFDictionarySetValue(q, kSecValueData, data)
  var status = SecItemAdd(q, nil)
  if status == errSecDuplicateItem:
    # An existing item is UPDATED rather than deleted and re-added.  Deleting
    # first opens a window in which the user has no credential at all, and a
    # crash inside it loses a refresh token that cannot be re-derived.
    let query2 = baseQuery(item)
    let upd = newDict()
    CFDictionarySetValue(upd, kSecValueData, data)
    status = SecItemUpdate(query2, upd)
    CFRelease(upd)
    CFRelease(query2)
  CFRelease(data)
  CFRelease(q)
  if status != errSecSuccess:
    raise newException(
      StoreUnavailable,
      "the macOS Keychain refused to store the credential (OSStatus " & $status &
        "); refusing to store. There is no plaintext fallback.",
    )

proc kcLoad*(item: KeychainItem): Option[string] {.raises: [StoreUnavailable].} =
  let q = baseQuery(item)
  CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue)
  CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne)
  var found: CFTypeRef = nil
  let status = SecItemCopyMatching(q, addr found)
  CFRelease(q)
  if status == errSecItemNotFound:
    return none(string)
  if status != errSecSuccess:
    raise newException(
      StoreUnavailable,
      "the macOS Keychain refused the lookup (OSStatus " & $status & ")",
    )
  if found == nil:
    return none(string)
  let n = int(CFDataGetLength(found))
  var out0 = newString(n)
  if n > 0:
    copyMem(addr out0[0], CFDataGetBytePtr(found), n)
  CFRelease(found)
  some(out0)

proc kcClear*(item: KeychainItem) {.raises: [StoreUnavailable].} =
  let q = baseQuery(item)
  let status = SecItemDelete(q)
  CFRelease(q)
  if status != errSecSuccess and status != errSecItemNotFound:
    raise newException(
      StoreUnavailable,
      "the macOS Keychain refused the deletion (OSStatus " & $status & ")",
    )

proc kcSave*(service, account, secret: string) {.raises: [StoreUnavailable].} =
  let item = itemFor(cfStr(service), account)
  try:
    kcSave(item, secret)
  finally:
    release(item)

proc kcLoad*(service, account: string): Option[string] {.raises: [StoreUnavailable].} =
  let item = itemFor(cfStr(service), account)
  try:
    result = kcLoad(item)
  finally:
    release(item)

proc kcClear*(service, account: string) {.raises: [StoreUnavailable].} =
  let item = itemFor(cfStr(service), account)
  try:
    kcClear(item)
  finally:
    release(item)
