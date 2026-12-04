# Metacraft.ScopedCredentials

A verifier for **scoped credentials** for .NET 9: the scope grammar and its
canonical form, implication, coverage and narrowing, route templates and the
request descriptor, a consumption store for `max_requests`, JWT validation
against the issuer's cached key set, the `403` refusal and the audit
attribution. `Metacraft.ScopedCredentials.AspNetCore` adds an ASP.NET Core
authentication handler for the bearer token and an authorization requirement
that takes a route template.

It is the .NET port of the Nim package `scoped_credentials` in the same
repository: a port, not a binding. No native code of the Nim package is
loaded; the two decide alike because both pass the repository's conformance
corpus, and a differential test feeds both thousands of generated requests
and requires identical answers. The rules are
[the semantics](https://github.com/metacraft-labs/scoped-credentials/blob/dev/docs/semantics.md).

## Dependencies

- .NET 9 (`net9.0`).
- [NSec.Cryptography](https://nsec.rocks/) 24.4.0, for Ed25519 (`EdDSA`)
  signatures only: .NET 9 has no Ed25519 API. RSA and ECDSA are
  `System.Security.Cryptography`'s. `none` and the symmetric `HS*` algorithms
  are never supported.
- `Metacraft.ScopedCredentials.AspNetCore` needs the ASP.NET Core shared
  framework.

## Using it in an ASP.NET Core service

```csharp
var registry = new Registry([RegistryEntry.Parse(File.ReadAllText("git.registry.json"))]);
var verifier = new Verifier(
    new VerifierConfig
    {
        Token = new TokenConfig
        {
            Issuer = "https://issuer.example",
            Audience = "https://api.example/git",
            Skew = 60,
            MaxActDepth = 4,
            Algorithms = [JwsAlgorithm.RS256, JwsAlgorithm.ES256],
            OrgRoleProjectId = "<identity provider project id>",
        },
        Keys = new KeyCacheConfig
        {
            JwksUri = "https://issuer.example/oauth/v2/keys",
            Fetcher = new HttpKeySetFetcher(TimeSpan.FromSeconds(5)),
        },
    },
    registry,
    TimeProvider.System,
    new MemoryConsumptionStore()); // a replicated service supplies a shared IConsumptionStore

builder.Services.AddAuthentication(ScopedCredentialsDefaults.AuthenticationScheme)
    .AddScopedCredentials(o =>
    {
        o.Verifier = verifier;
        o.ProblemTypeBase = "https://api.example/git/problems/";
    });
builder.Services.AddScopedCredentialsAuthorization();

app.UseAuthentication();
app.UseAuthorization();
app.MapPost("/v1/git/{org}/repos/{repo}", Update).RequireScopedCredentials(new RouteTemplate
{
    Service = "git",
    ObjectType = "repo",
    Action = ActionSet.Update,
    Resources = [new ResourceSource
    {
        Tenant = SegmentSource.At(ParamLocation.Path, "org"),
        Segments = [SegmentSource.At(ParamLocation.Path, "repo")],
    }],
});
```

A request the credential does not cover is answered `403` with
`WWW-Authenticate: Bearer error="insufficient_scope", scope="git.repo:update:org_8f3/col_1"`
and an RFC 9457 problem document naming `required_scope`,
`required_authorization_details`, `approval` and `filter_mismatch`. The
decision and its audit attribution are on the request's
`IScopedCredentialsFeature`.

A verifier configuration that names no profile is the production one, which
refuses a key set holding one of the corpus's published test keys.

## Tests

In the repository's dev shell (`nix develop`):

```sh
just test-dotnet          # MSTest: unit tests, the handler on a real Kestrel host, the differential test
just test-dotnet corpus   # every corpus vector, then the mutation release check
just test-dotnet all      # both
just lint-dotnet          # dotnet format, and a warning-free build of both configurations
```

## License

[Apache-2.0](https://github.com/metacraft-labs/scoped-credentials/blob/dev/LICENSE).
