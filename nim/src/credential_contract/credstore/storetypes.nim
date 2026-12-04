## The error every credential-store backend raises, in its own module so a
## backend can import it without importing its siblings.

type StoreUnavailable* = object of CatchableError
  ## The store could not be used. There is NO plaintext fallback: every
  ## backend raises this rather than writing anything anywhere, and a tool
  ## exits `10` (local environment) on it.
