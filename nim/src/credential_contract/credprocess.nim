## `credential_process`: a command, named in the selected profile, that
## prints the JSON credential document (`tokenfile.nim`) on its standard
## output, in the manner of git's credential helpers
## (https://git-scm.com/docs/gitcredentials).
##
## THE COMMAND IS RUN WITH NO SHELL. The configured string is split into
## words (`splitCommand`) and the first word is executed directly, found on
## `PATH` if it has no directory part. Nothing is expanded: no variables, no
## globs, no pipes, no redirections, no `~`. A word is a run of characters
## without unquoted whitespace; single quotes take everything up to the next
## single quote literally; double quotes do the same except that a backslash
## escapes `"` or `\`. An unterminated quote is refused.
##
## The command's environment lacks the tool's credential variables, its
## standard input is empty, and it must finish within the tool's request
## timeout. Its standard error is passed through as diagnostics.

import std/[os, osproc, streams, strutils, times]
import ./[device, errors, exitcodes]

when defined(posix):
  import std/posix

const MaxOutputBytes = 1 shl 20

proc refused(detail: string): ref CredentialError =
  credentialError(
    ecLocalEnvironment,
    "credential-source-refused",
    "Credential source refused",
    "credential_process: " & detail & ". Nothing was sent.",
  )

proc splitCommand*(command: string): seq[string] {.raises: [CredentialError].} =
  ## The words of `command`, by the rules in the module comment.
  var word = ""
  var inWord = false
  var i = 0
  while i < command.len:
    let c = command[i]
    case c
    of ' ', '\t', '\n', '\r':
      if inWord:
        result.add word
        word = ""
        inWord = false
    of '\'':
      inWord = true
      let close = command.find('\'', i + 1)
      if close < 0:
        raise refused("the command has an unterminated single quote")
      word.add command[i + 1 ..< close]
      i = close
    of '"':
      inWord = true
      inc i
      var closed = false
      while i < command.len:
        if command[i] == '\\' and i + 1 < command.len and command[i + 1] in {'"', '\\'}:
          word.add command[i + 1]
          i += 2
          continue
        if command[i] == '"':
          closed = true
          break
        word.add command[i]
        inc i
      if not closed:
        raise refused("the command has an unterminated double quote")
    else:
      inWord = true
      word.add c
    inc i
  if inWord:
    result.add word
  if result.len == 0:
    raise refused("the command is empty")

proc runCredentialProcess*(
    argv: seq[string], scrub: openArray[string], timeoutMs: int
): string {.raises: [CredentialError].} =
  ## Runs `argv` with no shell and returns its standard output. Refuses a
  ## command that cannot be started, exits non-zero, does not finish within
  ## `timeoutMs`, or prints more than a credential document can be.
  var p: Process
  try:
    p = startProcess(
      argv[0],
      args = argv[1 .. ^1],
      env = scrubbedEnvironment(scrub),
      options = {poUsePath},
    )
  except CatchableError as e:
    raise refused("the command " & argv[0].quoteShell & " cannot be started: " & e.msg)
  try:
    try:
      p.inputStream.close()
    except CatchableError:
      discard
    var output = ""
    var errText = ""
    let deadline = epochTime() + timeoutMs.float / 1000.0
    when defined(posix):
      # Read BOTH pipes with one deadline, until the helper has EXITED and
      # what it wrote has been taken. A helper that never closes its standard
      # output, or closes it and does not exit, must not hang the tool: a
      # blocking read of either pipe would wait for the helper rather than for
      # the deadline. `select` then `read` on the raw descriptors returns
      # whatever is available, where a buffered stream read would wait for a
      # full buffer.
      #
      # The end is the helper's exit, not end-of-file on its pipes: a
      # background process the helper started (an agent it spawned) inherits
      # the pipes and may hold them open for its whole life. `startProcess`
      # also leaves its own copies of the pipes' write ends open in the child
      # beside descriptors 1 and 2 (Nim 2.2.4, `std/osproc`), so even a
      # background process that redirects its standard output keeps the pipe
      # open. Once the helper has exited, whatever is already in the pipes is
      # taken without waiting for more. Standard error beyond
      # `MaxOutputBytes` is dropped, not refused: it is diagnostics.
      let outFd = cint(p.outputHandle)
      let errFd = cint(p.errorHandle)
      var outOpen = true
      var errOpen = true
      var buf: array[4096, char]
      var draining = false
      while outOpen or errOpen:
        if not draining and not p.running:
          draining = true
        if draining and (epochTime() >= deadline or errText.len >= MaxOutputBytes):
          break # a background process still writing is not waited for
        let left =
          if draining:
            0.0
          else:
            deadline - epochTime()
        if left <= 0 and not draining:
          p.kill()
          raise refused("the command did not finish within " & $timeoutMs & " ms")
        # Wake at least every 50 ms to see whether the helper has exited.
        let wait = min(left, 0.05)
        var rfds: TFdSet
        FD_ZERO(rfds)
        if outOpen:
          FD_SET(outFd, rfds)
        if errOpen:
          FD_SET(errFd, rfds)
        var tv = Timeval(
          tv_sec: posix.Time(int(wait)),
          tv_usec: Suseconds(int((wait - float(int(wait))) * 1_000_000)),
        )
        let ready = select(max(outFd, errFd) + 1, addr rfds, nil, nil, addr tv)
        if ready < 0:
          if errno == EINTR:
            continue
          raise refused("waiting for the command's output failed: " & $strerror(errno))
        if ready == 0:
          if draining:
            break # the helper has exited and nothing more is waiting
          continue
        for (fd, isOut) in [(outFd, true), (errFd, false)]:
          if not (if isOut: outOpen else: errOpen) or FD_ISSET(fd, rfds) == 0:
            continue
          let n = posix.read(fd, addr buf[0], buf.len)
          if n < 0:
            if errno == EINTR:
              continue
            raise refused("reading the command's output failed: " & $strerror(errno))
          if n == 0:
            if isOut:
              outOpen = false
            else:
              errOpen = false
            continue
          if isOut:
            let start = output.len
            output.setLen(start + n)
            copyMem(addr output[start], addr buf[0], n)
            if output.len > MaxOutputBytes:
              p.kill()
              raise
                refused("the command printed more than a credential document can be")
          elif errText.len < MaxOutputBytes:
            let start = errText.len
            errText.setLen(start + n)
            copyMem(addr errText[start], addr buf[0], n)
    else:
      # Windows: blocking reads; the timeout applies to the exit below.
      output = p.outputStream.readAll()
      errText =
        try:
          p.errorStream.readAll()
        except CatchableError:
          ""
    if errText.len > 0:
      try:
        stderr.write errText
      except CatchableError:
        discard
    let left = max(1, int((deadline - epochTime()) * 1000))
    let code = p.waitForExit(timeout = left)
    if code != 0:
      raise refused("the command exited with status " & $code)
    result = output
  except CredentialError as e:
    raise e
  except CatchableError as e:
    raise refused("running the command failed: " & e.msg)
  finally:
    try:
      p.close()
    except CatchableError:
      discard
