## `scoped_credentials`: a verifier for scoped credentials.
##
## It parses and prints the compact form of a scope entry, canonicalizes
## entries against the vocabulary registry, decides implication, coverage and
## narrowing, validates a narrowed JWT against the issuer's cached key set,
## and builds the `403` refusal and the audit attribution. The rules it
## implements are the statement in `docs/semantics.md` of the repository this
## package is published from, and it passes that repository's conformance
## corpus (`nim/tools/corpus_runner.nim`).
##
## A service typically:
##
## 1. loads its registry entry (`registry.parseRegistryEntry`) and checks its
##    route templates against it (`routes.checkTemplate`) at start-up;
## 2. builds a `Verifier` with its issuer configuration (the issuer, its
##    audience, the accepted algorithms and the identity provider project
##    whose organisation/role claim names the credential's memberships, which
##    is required), a clock and a consumption store
##    (`limits.newMemoryConsumptionStore` for one process). A configuration
##    that names no profile is `vpProduction`, which refuses the corpus's test
##    keys;
## 3. per request: `validateAuthorization`, `selectOrganization`, computes the
##    descriptor with `routes.describe`, then `authorize`, and answers a
##    `dkInsufficientScope` decision with `refusal.insufficientScopeResponse`
##    and records `audit.attribution`.

import
  scoped_credentials/[
    audit, canonical, coverage, crypto, grammar, jcs, jsonvalues, jwks, jwt, limits,
    reasons, refusal, registry, routes, verifier,
  ]

export
  audit, canonical, coverage, crypto, grammar, jcs, jsonvalues, jwks, jwt, limits,
  reasons, refusal, registry, routes, verifier
