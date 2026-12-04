# Test keys

**Every key in this directory is a test key.** The keys were generated for
this corpus and are published with it, private halves included, so that
anyone can check, and regenerate, the signed tokens of the `jwt` suite. They
protect nothing. Never configure a verifier to trust them outside a test.

| File | What it is |
| --- | --- |
| `TEST-ONLY-corpus-key-1.pem` | RSA 2048 private key, `kid` `scoped-credentials-corpus-test-1`; signs most `jwt` vectors |
| `TEST-ONLY-corpus-key-2.pem` | RSA 2048 private key, `kid` `scoped-credentials-corpus-test-2`; the rotated key, published only in `corpus-set-2` |
| `TEST-ONLY-corpus-attacker.pem` | RSA 2048 private key in no key set; forges a signature under key 1's `kid` |
| `corpus-set-1.jwks.json` | A JSON Web Key Set ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) holding key 1 |
| `corpus-set-2.jwks.json` | A key set holding keys 1 and 2 |
| `thumbprints.json` | The [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) SHA-256 thumbprints of all three keys |

The issuer the `jwt` vectors name, `https://issuer.corpus.invalid`, is under the
`.invalid` top-level domain, which [RFC 6761 §6.4](https://www.rfc-editor.org/rfc/rfc6761#section-6.4)
reserves so that it can never resolve.

**A production verifier refuses these keys.** A verifier in its production
configuration refuses a key set that contains a key whose thumbprint is in
`thumbprints.json`, with the reason `test_key_in_production`; the `jwt` suite
has a vector for it ([the semantics, §5](../docs/semantics.md#5-validating-a-credential)).
A port embeds the thumbprints from this file in its production configuration.

The key sets and the thumbprints are written by
`scripts/generate_jwt_vectors.py`; `just check-jwt-vectors` fails when the
committed files differ from what it writes.
