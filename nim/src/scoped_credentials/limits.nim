## Consumption stores: where `max_requests` is counted (`docs/semantics.md`
## §2.7).
##
## `max_requests` is the number of calls a credential may make under one
## entry, counted against the credential's identifier (`jti`). A call counts
## only when the entry covers it, so the verifier asks the store to consume
## one call as the last step of deciding that an entry covers a request, and
## a request refused for any other reason consumes nothing.
##
## `ConsumptionStore` is the interface; `MemoryConsumptionStore` is the
## implementation for one process. A replicated service supplies a shared
## store (a database row per credential and entry, updated atomically):
## counting in each replica's memory would let each replica admit the full
## count. A store that cannot answer returns `crUnavailable`, which the
## verifier turns into a refusal: an unanswered count may be an exhausted one.

import std/[locks, tables]

type
  ConsumeResult* = enum
    crConsumed ## The call is counted; it was within the limit.
    crExhausted ## The limit was already reached; nothing was counted.
    crUnavailable ## The store could not answer; nothing is known.

  ConsumptionStore* = ref object of RootObj
    ## The interface a service's store implements.

  CountRecord = object
    used: BiggestInt
    forgetAfter: BiggestInt

  MemoryConsumptionStore* = ref object of ConsumptionStore
    ## Counts in this process's memory, guarded by a lock so that two
    ## threads cannot both take the last call (sharing the store between
    ## threads also needs a memory manager with atomic reference counts,
    ## `--mm:atomicArc`; under the default ORC keep it to one thread, as an
    ## async service does). A record is forgotten once the
    ## credential it counts for has expired, since an expired credential can
    ## make no further call; the store's memory is therefore bounded by the
    ## credentials live at once, not by every credential ever seen.
    lock: Lock
    counts: Table[(string, string), CountRecord]
    forgotten: int

method tryConsume*(
    s: ConsumptionStore,
    credentialId, entryKey: string,
    limit: BiggestInt,
    credentialExpiresAt, now: BiggestInt,
): ConsumeResult {.base, gcsafe, raises: [].} =
  ## Counts one call of `credentialId` under the entry `entryKey`, if fewer
  ## than `limit` were counted before, atomically. `credentialExpiresAt` is
  ## when the credential stops being valid, after which its record may be
  ## dropped; `now` is the verifier's clock.
  crUnavailable

proc newMemoryConsumptionStore*(): MemoryConsumptionStore =
  result = MemoryConsumptionStore()
  initLock(result.lock)

proc forgetExpired(s: MemoryConsumptionStore, now: BiggestInt) =
  var gone: seq[(string, string)]
  for k, r in s.counts:
    if r.forgetAfter < now:
      gone.add k
  for k in gone:
    s.counts.del k
  s.forgotten += gone.len

method tryConsume*(
    s: MemoryConsumptionStore,
    credentialId, entryKey: string,
    limit: BiggestInt,
    credentialExpiresAt, now: BiggestInt,
): ConsumeResult {.gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    acquire(s.lock)
    try:
      s.forgetExpired(now)
      let k = (credentialId, entryKey)
      var r =
        s.counts.getOrDefault(k, CountRecord(used: 0, forgetAfter: credentialExpiresAt))
      if r.used >= limit:
        result = crExhausted
      else:
        r.used += 1
        r.forgetAfter = max(r.forgetAfter, credentialExpiresAt)
        s.counts[k] = r
        result = crConsumed
    finally:
      release(s.lock)

proc liveRecords*(s: MemoryConsumptionStore): int =
  ## How many (credential, entry) counts the store holds.
  withLock s.lock:
    result = s.counts.len

proc forgottenRecords*(s: MemoryConsumptionStore): int =
  ## How many counts were dropped because their credential expired: the
  ## observable end of a record's life.
  withLock s.lock:
    result = s.forgotten
