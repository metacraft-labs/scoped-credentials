## A credential document a caller supplies: the contents of the file
## `<PREFIX>_TOKEN_FILE` names, or the standard output of a
## `credential_process`.
##
## Two forms. The BARE form is the token itself, optionally followed by a
## line break. The JSON form (RFC 8259) is an object:
##
## ```json
## {"access_token": "…", "expires_at": 1767225600, "endpoint": "https://api.example.com"}
## ```
##
## `access_token` and `endpoint` are required: the endpoint is the only
## place a JSON-form credential records where it may be sent, and a document
## without one is refused rather than sent somewhere by default.
## `expires_at` is optional, a whole number of seconds since the Unix epoch;
## past it, the tool reads the source again before its next request. Other
## members are ignored.
##
## A token file is the caller's (typically a broker's): the tool only reads
## it, and refuses one that another user could read or replace.

import std/[json, strutils]
import ./[errors, exitcodes]

when defined(posix):
  import std/posix

  var noFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const MaxDocumentBytes* = 1 shl 20
  ## A credential document longer than this is refused unread.

type TokenDocument* = object
  accessToken*: string
  expiresAt*: int64 ## Seconds since the epoch; 0 when the document gives none.
  endpoint*: string ## The JSON form's `endpoint`; "" for the bare form.
  jsonForm*: bool

proc refused(origin, detail: string): ref CredentialError =
  credentialError(
    ecLocalEnvironment,
    "credential-source-refused",
    "Credential source refused",
    origin & ": " & detail & ". Nothing was sent.",
  )

func isTokenChar(c: char): bool =
  ## A bearer token is printable ASCII without spaces (RFC 6750 §2.1's
  ## b64token is narrower; this admits every token a provider issues and
  ## refuses anything that would corrupt an `Authorization` header).
  c > ' ' and c < '\x7F'

proc parseTokenDocument*(
    text, origin: string, requireJson = false
): TokenDocument {.raises: [CredentialError].} =
  ## Parses either form. `origin` names the source in every refusal.
  ## `requireJson` refuses the bare form (a `credential_process` must print
  ## the JSON form).
  let body = text.strip(leading = true, trailing = true)
  if body.len == 0:
    raise refused(origin, "it holds no credential")
  if body[0] != '{':
    if requireJson:
      raise refused(origin, "its output is not the JSON credential document")
    for c in body:
      if not c.isTokenChar:
        raise
          refused(origin, "the bare token contains whitespace or a control character")
    return TokenDocument(accessToken: body, jsonForm: false)
  var doc: JsonNode
  try:
    doc = parseJson(body)
  except CatchableError:
    raise refused(origin, "it starts like a JSON document and is not one")
  if doc.kind != JObject:
    raise refused(origin, "the JSON form is not an object")
  result.jsonForm = true
  let at = doc{"access_token"}
  if at.isNil or at.kind != JString or at.getStr.len == 0:
    raise refused(origin, "the JSON form has no access_token string")
  for c in at.getStr:
    if not c.isTokenChar:
      raise
        refused(origin, "the access_token contains whitespace or a control character")
  result.accessToken = at.getStr
  let ep = doc{"endpoint"}
  if ep.isNil or ep.kind != JString or ep.getStr.len == 0:
    raise refused(
      origin,
      "the JSON form has no endpoint, so it does not say where the credential " &
        "may be sent",
    )
  result.endpoint = ep.getStr
  let exp = doc{"expires_at"}
  if not exp.isNil:
    if exp.kind != JInt or exp.getBiggestInt < 0:
      raise refused(
        origin, "expires_at is not a whole number of seconds since the Unix epoch"
      )
    result.expiresAt = exp.getBiggestInt

proc readOwnerOnlyFile*(path, origin: string): string {.raises: [CredentialError].} =
  ## The contents of the token file `path`, refusing a file that anyone but
  ## its owner could read or write, a file this user does not own, anything
  ## that is not a regular file, and a symbolic link, whatever it names.
  ##
  ## The checks are made on the file DESCRIPTOR that is then read (`fstat`
  ## after `open`), not on the path, so the file cannot be swapped between
  ## the check and the read.
  ##
  ## `O_NONBLOCK`: opening a FIFO for reading otherwise blocks until a writer
  ## appears, so a path naming one would hang the tool before `fstat` could
  ## refuse it. The flag has no effect on reading a regular file.
  when defined(posix):
    let fd = posix.open(
      cstring(path), O_RDONLY or O_CLOEXEC or O_NOCTTY or O_NONBLOCK or noFollow
    )
    if fd < 0 and errno == ELOOP:
      raise refused(
        origin, path & " is a symbolic link; name the file itself, not a link to it"
      )
    if fd < 0:
      raise
        refused(origin, "the file " & path & " cannot be opened: " & $strerror(errno))
    try:
      var st: Stat
      if fstat(fd, st) != 0:
        raise refused(
          origin, "the file " & path & " cannot be examined: " & $strerror(errno)
        )
      if not S_ISREG(st.st_mode):
        raise refused(origin, path & " is not a regular file")
      if st.st_uid != geteuid():
        raise refused(origin, path & " is owned by another user")
      if (st.st_mode.int and 0o077) != 0:
        raise refused(
          origin,
          path & " is accessible to users other than its owner (mode " &
            toOct(st.st_mode.int and 0o777, 3) & "); a token file must be " &
            "readable by its owner only (chmod 600)",
        )
      if st.st_size > MaxDocumentBytes:
        raise refused(origin, path & " is larger than a credential document can be")
      var buf = newString(int(st.st_size) + 1)
      var total = 0
      while true:
        if total == buf.len:
          buf.setLen(buf.len * 2)
        let n = posix.read(fd, addr buf[total], buf.len - total)
        if n < 0:
          if errno == EINTR:
            continue
          raise
            refused(origin, "the file " & path & " cannot be read: " & $strerror(errno))
        if n == 0:
          break
        total += n
        if total > MaxDocumentBytes:
          raise refused(origin, path & " is larger than a credential document can be")
      buf.setLen(total)
      result = buf
    finally:
      discard posix.close(fd)
  else:
    # Fail closed: this release cannot establish on Windows that only the
    # owner can read the file (that needs the file's security descriptor),
    # so it refuses the source rather than reading a file it cannot vouch for.
    raise refused(
      origin,
      "this build cannot verify that " & path & " is readable by its owner " &
        "only on this platform, so it does not read token files here",
    )
