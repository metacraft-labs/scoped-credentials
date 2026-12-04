#!/usr/bin/env python3
"""Generate the jwt suite of the conformance corpus and its key sets.

The jwt suite needs tokens signed with the corpus's test keys
(keys/TEST-ONLY-*.pem), so its vectors cannot be written by hand. This script
holds each vector's claims, key-set state and expected result as literal data,
signs the tokens with `openssl` (RS256, RSASSA-PKCS1-v1_5 with SHA-256, which
is deterministic), and writes:

- vectors/jwt.json, the suite;
- keys/<name>.jwks.json, the key sets the vectors name;
- keys/thumbprints.json, the RFC 7638 thumbprints of every test key, which a
  production verifier configuration refuses (docs/semantics.md §5 step 2).

Because RS256 signatures are deterministic, running it again reproduces the
committed files byte for byte; `just check-jwt-vectors` (part of `just lint`)
does exactly that and fails on any difference, so the committed suite cannot
drift from the data below.

Usage: generate_jwt_vectors.py [--check] <repository root>

References: JWS (RFC 7515), JWK (RFC 7517), JWA (RFC 7518 §3.3 for RS256),
JWT (RFC 7519), JWK thumbprint (RFC 7638), the act claim (RFC 8693 §4.1).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
import sys
from pathlib import Path

ISSUER = "https://issuer.corpus.invalid"
GIT_AUD = "https://api.example.test/git"
T = "https://metacraft-labs.com/authz/"
NOW = 1900000300
IAT = 1900000000
EXP = 1900000900
SKEW = 60

KEYS = {
    "key-1": "scoped-credentials-corpus-test-1",
    "key-2": "scoped-credentials-corpus-test-2",
    "attacker": "scoped-credentials-corpus-test-attacker",
}
# The attacker key is in no key set: it forges signatures under key-1's kid.
KEY_SETS = {
    "corpus-set-1": ["key-1"],
    "corpus-set-2": ["key-1", "key-2"],
}

# The mutation recorded with each vector: a change to an implementation that
# makes that vector fail (docs/runner-contract.md §2). Every vector has one.
MUTATIONS = {
    "jwt-001": "Drop parent_jti from a valid result.",
    "jwt-002": "Keep scope-claim entries that differ only in action as separate objects.",
    "jwt-003": "Read authorization_details and ignore the scope claim when both are present.",
    "jwt-004": "Refuse a token that carries no act claim.",
    "jwt-005": "Refuse only when now is strictly after exp plus the skew.",
    "jwt-006": "Refuse once now reaches exp, ignoring the skew.",
    "jwt-007": "Ignore nbf when validating a token.",
    "jwt-008": "Refuse a token unless now is strictly after nbf minus the skew.",
    "jwt-009": "Ignore iat when validating a token.",
    "jwt-010": "Ignore aud when validating a token.",
    "jwt-011": "Require aud to be an array.",
    "jwt-012": "Require aud to name the verifier's audience and nothing else.",
    "jwt-013": "Ignore iss when validating a token.",
    "jwt-014": "Treat jti as optional.",
    "jwt-015": "Report a kid still unknown after the refetch as bad_signature.",
    "jwt-016": "Refuse an unknown kid without refetching the key set.",
    "jwt-017": "Refetch for an unknown kid whatever the time since the last refetch.",
    "jwt-018": "Keep trusting a stale cached key when the issuer cannot be reached.",
    "jwt-019": "Refuse every token after the cache period without trying to refresh the key set.",
    "jwt-020": "Refetch the key set on every validation, so an unreachable issuer refuses the token.",
    "jwt-021": "Skip signature verification when no key set was ever fetched.",
    "jwt-022": "Refuse every token until an earlier validation has fetched the key set.",
    "jwt-023": "Report the actor chain innermost first.",
    "jwt-024": "Refuse act nesting equal to the configured bound.",
    "jwt-025": "Ignore the act nesting bound.",
    "jwt-026": "Skip an act level whose sub is not a string.",
    "jwt-027": "Accept alg none as an unsigned token.",
    "jwt-028": "Verify HS256 with the public key as the HMAC secret.",
    "jwt-029": "Take the algorithm from the token's header instead of the configured list.",
    "jwt-030": "Accept a token whose kid is known without checking its signature.",
    "jwt-031": "Check the signature over the header only.",
    "jwt-032": "Ignore the test-key thumbprints in the production profile.",
    "jwt-033": "Report a string that is not a JWS as bad_signature.",
    "jwt-034": "Ignore members the canonical form does not define.",
    "jwt-035": "Drop a malformed compact string from the scope claim and keep the rest.",
    "jwt-036": "Read an integer literal outside the 64-bit range as the string of its digits.",
}


def b64u(data: bytes) -> str:
    """Base64url without padding (RFC 7515 §2)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def openssl(args: list[str], stdin: bytes | None = None) -> bytes:
    """Run openssl, raising with its stderr on failure."""
    done = subprocess.run(
        ["openssl", *args], input=stdin, capture_output=True, check=False
    )
    if done.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed: {done.stderr.decode(errors='replace')}"
        )
    return done.stdout


def key_path(root: Path, name: str) -> Path:
    return root / "keys" / f"TEST-ONLY-corpus-{name}.pem"


def public_jwk(root: Path, name: str) -> dict:
    """The RSA public JWK (RFC 7518 §6.3.1) of one test key."""
    text = openssl(
        ["pkey", "-in", str(key_path(root, name)), "-noout", "-text_pub"]
    ).decode()
    lines = text.splitlines()
    hex_digits: list[str] = []
    exponent = None
    in_modulus = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Modulus:"):
            in_modulus = True
            continue
        if stripped.startswith("Exponent:"):
            in_modulus = False
            exponent = int(stripped.split()[1])
            continue
        if in_modulus:
            hex_digits.append(stripped.replace(":", ""))
    if exponent is None or not hex_digits:
        raise RuntimeError(f"could not read the public key of {name}")
    modulus = int("".join(hex_digits), 16)
    n = modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")
    e = exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")
    return {
        "kty": "RSA",
        "kid": KEYS[name],
        "use": "sig",
        "alg": "RS256",
        "n": b64u(n),
        "e": b64u(e),
    }


def thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint: SHA-256 over the required members, sorted, no whitespace."""
    required = {"e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]}
    return b64u(
        hashlib.sha256(
            json.dumps(required, separators=(",", ":"), sort_keys=True).encode()
        ).digest()
    )


def sign(root: Path, header: dict, claims: dict, key: str) -> str:
    """A JWS compact serialization signed RS256 with a test key."""
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    signature = openssl(
        ["dgst", "-sha256", "-sign", str(key_path(root, key))], signing_input.encode()
    )
    return f"{signing_input}.{b64u(signature)}"


def entry(actions, object_type=None, resources=None, service="git") -> dict:
    o = {"type": T + service, "actions": sorted(actions)}
    if object_type:
        o["object_type"] = object_type
    if resources:
        o["resources"] = resources
    return o


READ_ONE = entry(["read"], "repo", ["org_8f3/col_2a91"])


def base_claims(**changes) -> dict:
    claims = {
        "iss": ISSUER,
        "sub": "user-1",
        "aud": [GIT_AUD],
        "iat": IAT,
        "nbf": IAT,
        "exp": EXP,
        "jti": "jti-child-1",
        "parent_jti": "jti-parent-1",
        "act": {"sub": "broker-1"},
        "authorization_details": [READ_ONE],
    }
    for k, v in changes.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = v
    return claims


def header(kid="key-1", alg="RS256") -> dict:
    return {"alg": alg, "typ": "at+jwt", "kid": KEYS[kid]}


def verifier(**changes) -> dict:
    v = {
        "issuer": ISSUER,
        "audience": GIT_AUD,
        "skew": SKEW,
        "max_act_depth": 4,
        "algorithms": ["RS256"],
        "profile": "test",
        "registry": ["git"],
    }
    v.update(changes)
    return v


def key_set(**changes) -> dict:
    k = {
        "cached": "corpus-set-1",
        "fetched_at": IAT,
        "cache_period": 3600,
        "last_refetch_at": None,
        "refetch_min_interval": 60,
        "publisher": "corpus-set-1",
    }
    k.update(changes)
    return k


def valid(
    jti="jti-child-1",
    parent="jti-parent-1",
    chain=("broker-1",),
    entries=(READ_ONE,),
    refetches=0,
) -> dict:
    return {
        "result": "valid",
        "jti": jti,
        "parent_jti": parent,
        "actor_chain": list(chain),
        "entries": list(entries),
        "refetches": refetches,
    }


def refused(reason: str) -> dict:
    return {"result": "refused", "reason": reason}


def nested_act(depth: int) -> dict:
    """An act claim `depth` levels deep; the outermost actor is broker-<depth>."""
    act: dict = {"sub": "broker-1"}
    for level in range(2, depth + 1):
        act = {"sub": f"broker-{level}", "act": act}
    return act


def build(root: Path) -> tuple[dict, dict, dict]:
    jwks = {
        name: {"keys": [public_jwk(root, k) for k in members]}
        for name, members in KEY_SETS.items()
    }
    thumbs = {KEYS[k]: thumbprint(public_jwk(root, k)) for k in KEYS}

    vectors: list[dict] = []

    def add(section, rationale, token, expected, now=NOW, ver=None, ks=None):
        vector_id = f"jwt-{len(vectors) + 1:03d}"
        vectors.append(
            {
                "id": vector_id,
                "section": section,
                "rationale": rationale,
                "mutation": MUTATIONS[vector_id],
                "input": {
                    "token": token,
                    "now": now,
                    "verifier": ver or verifier(),
                    "key_set": ks or key_set(),
                },
                "expected": expected,
            }
        )

    good = sign(root, header(), base_claims(), "key-1")
    add(
        "5",
        "§5 and §4.1: a token signed by a cached key, within its lifetime, with jti, parent_jti and act, is valid",
        good,
        valid(),
    )
    add(
        "2.2",
        "§2.2 and §5 step 5: a scope claim of compact strings canonicalizes, merging entries that differ only in action",
        sign(
            root,
            header(),
            base_claims(
                authorization_details=None,
                scope="git.repo:read:org_8f3/col_2a91 git.repo:update:org_8f3/col_2a91",
            ),
            "key-1",
        ),
        valid(entries=(entry(["read", "update"], "repo", ["org_8f3/col_2a91"]),)),
    )
    add(
        "4.1",
        "§4.1: exactly one of authorization_details and scope is present",
        sign(root, header(), base_claims(scope="git:read"), "key-1"),
        refused("entries_in_both_claims"),
    )
    add(
        "4.1",
        "§4.1: a token narrowed from nothing has no parent_jti and no act, and the actor chain is empty",
        sign(root, header(), base_claims(parent_jti=None, act=None), "key-1"),
        valid(parent=None, chain=()),
    )
    add(
        "5",
        "§5 step 3: a token is refused once now reaches exp plus the skew",
        good,
        refused("expired"),
        now=EXP + SKEW,
    )
    add(
        "5",
        "§5 step 3: a token is still valid one second before exp plus the skew",
        good,
        valid(),
        now=EXP + SKEW - 1,
    )
    add(
        "5",
        "§5 step 3: a token is refused before nbf minus the skew",
        sign(root, header(), base_claims(nbf=NOW + SKEW + 1), "key-1"),
        refused("not_yet_valid"),
    )
    add(
        "5",
        "§5 step 3: a token is valid at exactly nbf minus the skew",
        sign(root, header(), base_claims(nbf=NOW + SKEW), "key-1"),
        valid(),
    )
    add(
        "5",
        "§5 step 3: a token issued later than now plus the skew is refused",
        sign(
            root,
            header(),
            base_claims(nbf=None, iat=NOW + SKEW + 1, exp=NOW + 900),
            "key-1",
        ),
        refused("issued_in_future"),
    )
    add(
        "5",
        "§5 step 3: aud must include the verifier's audience",
        sign(
            root,
            header(),
            base_claims(aud=["https://api.example.test/billing"]),
            "key-1",
        ),
        refused("wrong_audience"),
    )
    add(
        "5",
        "§5 step 3 and §4.1: aud may be a single string",
        sign(root, header(), base_claims(aud=GIT_AUD), "key-1"),
        valid(),
    )
    add(
        "5",
        "§5 step 3 and §4.1: a token naming several audiences, the verifier's among them, is valid",
        sign(
            root,
            header(),
            base_claims(aud=["https://api.example.test/billing", GIT_AUD]),
            "key-1",
        ),
        valid(),
    )
    add(
        "5",
        "§5 step 3: iss must equal the configured issuer",
        sign(
            root,
            header(),
            base_claims(iss="https://other-issuer.corpus.invalid"),
            "key-1",
        ),
        refused("wrong_issuer"),
    )
    add(
        "5",
        "§5 step 3 and §4.1: jti is required",
        sign(root, header(), base_claims(jti=None), "key-1"),
        refused("missing_jti"),
    )
    rotated = sign(root, header(kid="key-2"), base_claims(), "key-2")
    add(
        "5",
        "§5 step 2: an unknown kid triggers one refetch; a key set that still lacks it refuses the token",
        rotated,
        refused("unknown_key"),
    )
    add(
        "5",
        "§5 step 2: an unknown kid triggers one refetch, and a rotated key found by it verifies the token",
        rotated,
        valid(refetches=1),
        ks=key_set(publisher="corpus-set-2"),
    )
    add(
        "5",
        "§5 step 2: the refetch for an unknown kid is rate-limited; within the interval none is made",
        rotated,
        refused("unknown_key"),
        ks=key_set(publisher="corpus-set-2", last_refetch_at=NOW - 10),
    )
    add(
        "5",
        "§5 step 2: after the cache period, with the issuer unreachable, the token is refused as unverifiable",
        good,
        refused("key_set_stale"),
        ks=key_set(fetched_at=NOW - 3600, publisher=None),
    )
    add(
        "5",
        "§5 step 2: after the cache period the key set is refreshed before use",
        good,
        valid(refetches=1),
        ks=key_set(fetched_at=NOW - 3600),
    )
    add(
        "5",
        "§5 step 2: one second inside the cache period the cached key is trusted without a fetch",
        good,
        valid(),
        ks=key_set(fetched_at=NOW - 3599, publisher=None),
    )
    add(
        "5",
        "§5 step 2: a verifier that never fetched the key set and cannot reach the issuer refuses every token",
        good,
        refused("key_set_never_fetched"),
        ks=key_set(cached=None, fetched_at=None, publisher=None),
    )
    add(
        "5",
        "§5 step 2: a verifier with no key set fetches it before its first validation",
        good,
        valid(refetches=1),
        ks=key_set(cached=None, fetched_at=None),
    )
    add(
        "5",
        "§5 step 4 and §4.1: the actor chain lists each nested act's sub, outermost first",
        sign(root, header(), base_claims(act=nested_act(2)), "key-1"),
        valid(chain=("broker-2", "broker-1")),
    )
    add(
        "5",
        "§5 step 4: nesting at the configured bound is accepted",
        sign(root, header(), base_claims(act=nested_act(4)), "key-1"),
        valid(chain=("broker-4", "broker-3", "broker-2", "broker-1")),
    )
    add(
        "5",
        "§5 step 4: nesting deeper than the configured bound is refused",
        sign(root, header(), base_claims(act=nested_act(5)), "key-1"),
        refused("act_too_deep"),
    )
    add(
        "5",
        "§5 step 4: an act level without a string sub is malformed",
        sign(
            root,
            header(),
            base_claims(act={"sub": "broker-2", "act": {"client_id": "x"}}),
            "key-1",
        ),
        refused("malformed_act"),
    )
    none_header = b64u(
        json.dumps({"alg": "none", "typ": "at+jwt"}, separators=(",", ":")).encode()
    )
    payload = b64u(json.dumps(base_claims(), separators=(",", ":")).encode())
    add(
        "5",
        "§5 step 1: the none algorithm is refused",
        f"{none_header}.{payload}.",
        refused("unsupported_algorithm"),
    )
    hs_header = b64u(json.dumps(header(alg="HS256"), separators=(",", ":")).encode())
    hs_input = f"{hs_header}.{payload}"
    public_pem = openssl(["pkey", "-in", str(key_path(root, "key-1")), "-pubout"])
    hs_sig = b64u(hmac.new(public_pem, hs_input.encode(), hashlib.sha256).digest())
    add(
        "5",
        "§5 step 1: a symmetric algorithm is refused, so the public key can never serve as an HMAC secret",
        f"{hs_input}.{hs_sig}",
        refused("unsupported_algorithm"),
    )
    add(
        "5",
        "§5 step 1: an algorithm the verifier is not configured for is refused",
        good,
        refused("unsupported_algorithm"),
        ver=verifier(algorithms=["ES256"]),
    )
    add(
        "5",
        "§5 step 2: a signature by a key outside the key set, under a known kid, is refused",
        sign(root, header(kid="key-1"), base_claims(), "attacker"),
        refused("bad_signature"),
    )
    g_header, _, g_sig = good.split(".")
    tampered = b64u(
        json.dumps(
            base_claims(authorization_details=[entry(["admin"])]), separators=(",", ":")
        ).encode()
    )
    add(
        "5",
        "§5 step 2: claims changed after signing break the signature",
        f"{g_header}.{tampered}.{g_sig}",
        refused("bad_signature"),
    )
    add(
        "5",
        "§5 step 2: a production configuration refuses a key set holding a corpus test key",
        good,
        refused("test_key_in_production"),
        ver=verifier(profile="production"),
    )
    add(
        "5",
        "§5 step 1: a string that is not a JWS compact serialization is refused",
        "not.a-token",
        refused("malformed_token"),
    )
    add(
        "2.2",
        "§2.2 and §5 step 5: an entry with an unknown member refuses the token",
        sign(
            root,
            header(),
            base_claims(authorization_details=[dict(READ_ONE, mode="hold")]),
            "key-1",
        ),
        refused("unknown_member"),
    )
    add(
        "2.1",
        "§2.1 and §5 step 5: a malformed compact string in the scope claim refuses the token",
        sign(
            root,
            header(),
            base_claims(authorization_details=None, scope="git.repo:read:*/col_2a91"),
            "key-1",
        ),
        refused("malformed_entry"),
    )
    add(
        "5",
        "§5 step 4: each act level has a string sub; the JSON number 99999999999999999999, too large for a 64-bit integer, is not one",
        sign(
            root,
            header(),
            base_claims(act={"sub": 99999999999999999999}),
            "key-1",
        ),
        refused("malformed_act"),
    )
    unused = sorted(set(MUTATIONS) - {v["id"] for v in vectors})
    if unused:
        raise SystemExit(f"mutations recorded for vectors that do not exist: {unused}")
    return {"suite": "jwt", "vectors": vectors}, jwks, thumbs


def render(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    check = "--check" in argv
    rest = [a for a in argv if a != "--check"]
    if len(rest) != 1:
        print(
            "usage: generate_jwt_vectors.py [--check] <repository root>",
            file=sys.stderr,
        )
        return 2
    root = Path(rest[0])
    suite, jwks, thumbs = build(root)
    outputs = {root / "vectors" / "jwt.json": render(suite)}
    for name, keyset in jwks.items():
        outputs[root / "keys" / f"{name}.jwks.json"] = render(keyset)
    outputs[root / "keys" / "thumbprints.json"] = render(
        {
            "description": "RFC 7638 SHA-256 thumbprints of every corpus test key. A production verifier refuses these.",
            "thumbprints": thumbs,
        }
    )
    stale = []
    for path, text in outputs.items():
        if check:
            if not path.exists() or path.read_text() != text:
                stale.append(str(path))
        else:
            path.write_text(text)
    if stale:
        print(
            "generated jwt files differ from the committed ones (run `just generate-jwt-vectors`):",
            file=sys.stderr,
        )
        for path in stale:
            print(f"  {path}", file=sys.stderr)
        return 1
    print(
        f"jwt suite: {len(suite['vectors'])} vectors{' (up to date)' if check else ' written'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
