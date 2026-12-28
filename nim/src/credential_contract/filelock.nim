## An exclusive, cross-process lock on a file, held for the length of one
## critical section.
##
## POSIX: `flock(2)` with `LOCK_EX` on a file opened for this purpose. Windows:
## `LockFileEx` with `LOCKFILE_EXCLUSIVE_LOCK`. Both locks belong to the open
## file description and are released by the kernel when the holder exits or
## dies, so a crashed holder never leaves the lock held: the next process
## acquires it at once.
##
## https://man7.org/linux/man-pages/man2/flock.2.html
## https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex

import std/os

type
  LockError* = object of CatchableError ## The lock file could not be created or locked.

  FileLock* = object
    path*: string
    when defined(windows):
      handle: int
    else:
      fd: cint
    held: bool

when defined(windows):
  import std/widestrs

  type Overlapped {.pure.} = object
    internal, internalHigh: uint
    offset, offsetHigh: uint32
    hEvent: int

  const
    GENERIC_READ = 0x80000000'u32
    GENERIC_WRITE = 0x40000000'u32
    FILE_SHARE_READ = 0x1'u32
    FILE_SHARE_WRITE = 0x2'u32
    OPEN_ALWAYS = 4'u32
    FILE_ATTRIBUTE_NORMAL = 0x80'u32
    LOCKFILE_EXCLUSIVE_LOCK = 0x2'u32
    INVALID_HANDLE_VALUE = -1

  proc CreateFileW(
    name: WideCString,
    access, share: uint32,
    security: pointer,
    disposition, flags: uint32,
    templ: int,
  ): int {.stdcall, dynlib: "kernel32", importc: "CreateFileW".}

  proc LockFileEx(
    h: int, flags, reserved, lenLow, lenHigh: uint32, ov: ptr Overlapped
  ): int32 {.stdcall, dynlib: "kernel32", importc: "LockFileEx".}

  proc UnlockFileEx(
    h: int, reserved, lenLow, lenHigh: uint32, ov: ptr Overlapped
  ): int32 {.stdcall, dynlib: "kernel32", importc: "UnlockFileEx".}

  proc CloseHandle(
    h: int
  ): int32 {.stdcall, dynlib: "kernel32", importc: "CloseHandle".}

  proc GetLastError(): uint32 {.stdcall, dynlib: "kernel32", importc: "GetLastError".}
else:
  import std/posix

  const LOCK_EX = cint(2)
  const LOCK_UN = cint(8)
  proc flock(fd, op: cint): cint {.importc: "flock", header: "<sys/file.h>".}
  var noFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

proc acquireExclusive*(path: string): FileLock {.raises: [LockError].} =
  ## Blocks until this process holds the exclusive lock on `path`, creating
  ## the file (owner-only) and its directory if needed. The file holds no
  ## data; only its lock matters. A symbolic link in its place is refused, so
  ## nobody can have another file created or locked through it.
  try:
    createDir(path.parentDir)
  except CatchableError as e:
    raise newException(LockError, "cannot create " & path.parentDir & ": " & e.msg)
  result.path = path
  when defined(windows):
    let h = CreateFileW(
      newWideCString(path),
      GENERIC_READ or GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE,
      nil,
      OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h == INVALID_HANDLE_VALUE:
      raise newException(
        LockError, "cannot open " & path & " (GetLastError " & $GetLastError() & ")"
      )
    var ov: Overlapped
    if LockFileEx(
      h, LOCKFILE_EXCLUSIVE_LOCK, 0, 0xFFFFFFFF'u32, 0xFFFFFFFF'u32, addr ov
    ) == 0:
      let err = GetLastError()
      discard CloseHandle(h)
      raise
        newException(LockError, "cannot lock " & path & " (GetLastError " & $err & ")")
    result.handle = h
  else:
    let fd =
      posix.open(cstring(path), O_RDWR or O_CREAT or O_CLOEXEC or noFollow, Mode(0o600))
    if fd < 0:
      raise newException(LockError, "cannot open " & path & ": " & $strerror(errno))
    while true:
      if flock(fd, LOCK_EX) == 0:
        break
      if errno == EINTR:
        continue
      let msg = $strerror(errno)
      discard posix.close(fd)
      raise newException(LockError, "cannot lock " & path & ": " & msg)
    result.fd = fd
  result.held = true

proc writeOwnFile*(path, content: string): bool {.raises: [].} =
  ## Replaces a small file beside a lock, owner-only and never through a symbolic
  ## link. Whether it was written.
  when defined(windows):
    try:
      writeFile(path, content)
      true
    except CatchableError:
      false
  else:
    let fd = posix.open(
      cstring(path),
      O_WRONLY or O_CREAT or O_TRUNC or O_CLOEXEC or noFollow,
      Mode(0o600),
    )
    if fd < 0:
      return false
    let written = posix.write(fd, cstring(content), content.len)
    discard posix.close(fd)
    written == content.len

proc release*(l: var FileLock) {.raises: [].} =
  ## Releases the lock. Idempotent.
  if not l.held:
    return
  when defined(windows):
    var ov: Overlapped
    discard UnlockFileEx(l.handle, 0, 0xFFFFFFFF'u32, 0xFFFFFFFF'u32, addr ov)
    discard CloseHandle(l.handle)
  else:
    discard flock(l.fd, LOCK_UN)
    discard posix.close(l.fd)
  l.held = false
