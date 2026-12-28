# scoped-credentials

The conformance corpus for **scoped credentials**: language-neutral test
vectors, JSON Schemas and the statement of the rules they test. Every
implementation of the scope grammar and its verifier passes the same corpus,
so two implementations in two languages decide every request the same way.

**Documentation:** [the semantics](./docs/semantics.md) (what is tested) ·
[the runner contract](./docs/runner-contract.md) (how an implementation runs
the corpus) · [the schemas](./schemas/README.md) · [the test keys](./keys/README.md)

A scoped credential carries **scope entries** such as
`git.repo:update:org_8f3/col_2a91`: an action on a set of resources of one
service, optionally limited by an attribute filter and by limits. The corpus
fixes, by example, how such an entry is written and canonicalized, which
actions imply which, when an entry covers a request, when a credential may be
narrowed into another, how a token carrying entries is validated, and what a
refusal says.

## What is in it

| Suite         | What a vector states                                                                               |
| ------------- | -------------------------------------------------------------------------------------------------- |
| `grammar`     | A compact string, and its canonical object or its refusal                                          |
| `canonical`   | Two inputs that must canonicalize equal, or must not, or a refusal                                 |
| `implication` | Every ordered pair of the eight actions and the `write` alias, and whether one implies the other   |
| `coverage`    | Entries, a selected organisation and a request, and the decision                                   |
| `narrowing`   | A parent and a requested child, and subset or refusal                                              |
| `tenant`      | Cross-tenant patterns and requests, and their refusal                                              |
| `filter`      | Filtered entries, resource attributes before and after an update, and the decision                 |
| `limits`      | Entries with limits, a sequence of requests against a consumption store, and each decision         |
| `jwt`         | A token signed with the corpus's test keys, a key-set state and a clock, and the validation result |
| `challenge`   | A refusal, and the exact `WWW-Authenticate` value and problem document                             |
| `registry`    | Registry entries that validate against the registry schema, and ones that must not                 |

`vectors/manifest.json` gives the corpus version and the count of every suite.

## Using it

Check the corpus out (or install the Nix package, which puts it under
`share/scoped-credentials/`) and write a runner for your implementation as
[the runner contract](./docs/runner-contract.md) describes: it reads each
suite file, feeds each vector's input to your code, and reports `pass` or
`fail` per vector identifier.

```sh
nix build github:metacraft-labs/scoped-credentials
ls result/share/scoped-credentials        # docs  keys  schemas  vectors
```

The package also installs `scoped-credentials-check-registry`, which checks a
service's vocabulary registry entry before the service publishes it:

```console
$ scoped-credentials-check-registry my-service.registry.json
my-service.registry.json: valid
```

## The Nim verifier

`nim/` holds `scoped_credentials`, a Nimble package that implements the
semantics: the compact and canonical forms, implication, coverage and
narrowing, route templates, the consumption store for `max_requests`, JWT
validation against the issuer's cached key set, the `403` refusal and the
audit attribution. It depends on the Nim standard library and OpenSSL's
libcrypto. Its corpus runner passes every vector:

```sh
just test-nim corpus   # every vector, then the mutation release check
just test-nim          # the package's own tests
```

## The CLI credential contract

`credential_contract` (`credential_contract.nimble`, sources in
`nim/src/credential_contract/`) is how a command-line tool finds, renews,
presents and reports a credential, the same way in every tool that uses it.
A tool names itself once, by an environment prefix and a command name
(`newTool("MCL", "mcl", version)`), and gets:

- the credential from four sources, highest first: `<PREFIX>_TOKEN_FILE` (a
  file a broker maintains, readable by its owner only; name the file itself,
  not a link to it; it holds the bare token
  or `{"access_token", "expires_at", "endpoint"}`), `<PREFIX>_TOKEN`, the
  profile's `credential_process` (a command run with no shell that prints that
  JSON document), and the operating system's credential store. Both
  environment sources set is refused. A token file and `credential_process`
  are read again on every invocation, before a retry, and when the credential
  they gave has expired;
- every credential bound to an endpoint (the JSON document's `endpoint`,
  `<PREFIX>_TOKEN_API` for a bare token, the recorded endpoint of a stored
  one) and never sent anywhere else;
- the credential store over the Secret Service, Keychain Services or the
  Windows Credential Manager, with no plaintext fallback;
- renewal of a stored credential by its refresh token under an exclusive
  cross-process lock, so commands run at once make one exchange and a
  refresh token the issuer has exchanged or refused is not presented again;
- the RFC 8628 device grant, RFC 7009 revocation, RFC 9457 problem documents,
  one exit-code table, and failure output that is identical in every tool,
  including the `403` insufficient-scope refusal and, when
  `NEGOTIATED_ACCESS_ENDPOINT` names a Negotiated Access broker, the
  `request_access` body that asks the broker for the missing scope.

Each module's comment states its rules. `just test-nim` runs its tests, which
build fixture tools on the package for three prefixes and drive them against
a local HTTP API and identity provider.

## The .NET port

`dotnet/` holds `Metacraft.ScopedCredentials`, the same verifier for .NET 9,
ported rather than bound, and `Metacraft.ScopedCredentials.AspNetCore`, an
authentication handler for the bearer token and an authorization requirement
that takes a route template and answers an uncovered request with the `403`
refusal. Its corpus runner passes every vector, and a differential test feeds
generated requests to both ports and requires identical answers. See
[dotnet/README.md](./dotnet/README.md).

```sh
just test-dotnet corpus   # every vector, then the mutation release check
just test-dotnet          # MSTest: unit tests, a real Kestrel host, the differential test
```

## Contributing

See [docs/contributors/](./docs/contributors/README.md) for how vectors are
added and checked, and [AGENTS.md](./AGENTS.md) for the commands.

## License

[Apache-2.0](./LICENSE). The keys under `keys/` are test keys, published so that
the signed vectors can be checked; they protect nothing.
