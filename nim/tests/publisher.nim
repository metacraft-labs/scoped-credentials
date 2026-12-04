## A real HTTP key publisher for the key cache tests: a listening socket on
## 127.0.0.1, in its own thread, that answers every request with one JSON Web
## Key Set and counts the requests it answered.
##
## Stopping it closes the listening socket, so the port refuses connections
## exactly as an unreachable issuer's would; starting it again on the same
## port brings the issuer back, possibly with another key set (a rotation).

import std/[atomics, net]

type
  PublisherState = object
    port: Atomic[int]
    ready: Atomic[bool]
    stop: Atomic[bool]
    requests: Atomic[int]
    body: ptr UncheckedArray[char]
    bodyLen: int

  KeyPublisher* = ref object
    state: ptr PublisherState
    thread: Thread[ptr PublisherState]
    running: bool
    served: int ## Requests answered by earlier runs.

proc serve(st: ptr PublisherState) {.thread.} =
  var body = newString(st.bodyLen)
  for i in 0 ..< st.bodyLen:
    body[i] = st.body[i]
  let server = newSocket()
  server.setSockOpt(OptReuseAddr, true)
  server.bindAddr(Port(st.port.load), "127.0.0.1")
  server.listen()
  st.port.store(int(server.getLocalAddr()[1]))
  st.ready.store(true)
  while true:
    var client: Socket
    server.accept(client)
    if st.stop.load:
      client.close()
      break
    try:
      while true:
        let line = client.recvLine(timeout = 2000)
        if line.len == 0 or line == "\r\n":
          break
      # Counted before the answer is sent: counted after, a client that has
      # read the answer could read the count before this thread updated it,
      # and a test comparing counts would fail at random.
      discard st.requests.fetchAdd(1)
      client.send(
        "HTTP/1.1 200 OK\r\nContent-Type: application/jwk-set+json\r\nContent-Length: " &
          $body.len & "\r\nConnection: close\r\n\r\n" & body
      )
    except CatchableError:
      discard
    client.close()
  server.close()

proc start*(p: KeyPublisher, keySet: string, port = 0) =
  ## Serves `keySet` on `port` (0: any free port).
  doAssert not p.running
  let st = createShared(PublisherState)
  st.body = cast[ptr UncheckedArray[char]](allocShared0(max(1, keySet.len)))
  for i, c in keySet:
    st.body[i] = c
  st.bodyLen = keySet.len
  st.port.store(port)
  p.state = st
  createThread(p.thread, serve, st)
  while not st.ready.load:
    cpuRelax()
  p.running = true

proc port*(p: KeyPublisher): int =
  p.state.port.load

proc uri*(p: KeyPublisher): string =
  "http://127.0.0.1:" & $p.port & "/jwks"

proc requests*(p: KeyPublisher): int =
  ## Requests answered since the publisher was created.
  p.served + (if p.running: p.state.requests.load else: 0)

proc stop*(p: KeyPublisher) =
  ## Closes the listening socket: the port refuses connections from now on.
  doAssert p.running
  p.state.stop.store(true)
  let wake = newSocket()
  try:
    wake.connect("127.0.0.1", Port(p.port))
  except CatchableError:
    discard
  wake.close()
  joinThread(p.thread)
  p.served += p.state.requests.load
  deallocShared(p.state.body)
  deallocShared(p.state)
  p.running = false

proc newKeyPublisher*(keySet: string): KeyPublisher =
  result = KeyPublisher()
  result.start(keySet)
