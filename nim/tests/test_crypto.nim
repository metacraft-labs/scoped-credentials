## Signature verification, base64url and key sets. Signatures are made by
## the `openssl` command with keys it generates, so the verifier is checked
## against an independent signer; nothing is mocked.

import std/[json, os, strutils, tempfiles, unittest]
import ../src/scoped_credentials
import ./helpers

suite "crypto":
  let dir = createTempDir("sc-crypto", "")

  test "test_base64url_is_strict":
    check decodeBase64Url("AQAB") == "\x01\x00\x01"
    check decodeBase64Url("") == ""
    for bad in ["AQAB=", "AQ+B", "AQ/B", "A", "AR", "AQA B"]:
      expect Base64Error:
        discard decodeBase64Url(bad)
    check encodeBase64Url("\xfb\xff") == "-_8"

  test "test_rfc_7638_thumbprint_example":
    # RFC 7638 §3.1: the example key and its thumbprint.
    let ks = parseKeySet(
      $(
        %*{
          "keys": [
            {
              "kty": "RSA",
              "n":
                "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
              "e": "AQAB",
              "alg": "RS256",
              "kid": "2011-04-29",
            }
          ]
        }
      )
    )
    check ks.keys[0].thumbprint == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

  test "test_embedded_thumbprints_are_the_corpus_test_keys":
    let published = parseFile(repoRoot / "keys" / "thumbprints.json")["thumbprints"]
    var expected: seq[string]
    for _, v in published.pairs:
      expected.add v.getStr
    check expected.len == 3
    for t in expected:
      check t in CorpusTestKeyThumbprints
    let ks = parseKeySet(corpusKeySet("corpus-set-2"))
    check ks.keys.len == 2
    for k in ks.keys:
      check k.thumbprint == published[k.kid].getStr

  test "test_rsa_es256_and_eddsa_verify_and_refuse_tampering":
    let claims = %*{"jti": "x"}
    let (ecPem, ecRaw) = generateKey(dir, "P-256")
    let (edPem, edRaw) = generateKey(dir, "Ed25519")
    let rsaKey = parseKeySet(corpusKeySet("corpus-set-1")).keys[0].key
    let ecKey = ecPublicKey("P-256", ecRaw[0 ..< 32], ecRaw[32 .. ^1])
    let edKey = ed25519PublicKey(edRaw)
    for (alg, pem, key) in [
      (jaRS256, corpusKey(1), rsaKey), (jaES256, ecPem, ecKey), (jaEdDSA, edPem, edKey)
    ]:
      let token = signWith(pem, $alg, %*{"alg": $alg}, claims)
      let parts = token.split('.')
      let input = parts[0] & "." & parts[1]
      let sig = decodeBase64Url(parts[2])
      check verifySignature(alg, key, input, sig)
      # A changed signing input, a changed signature, and the right signature
      # under a key of another kind are each refused.
      check not verifySignature(alg, key, input & "x", sig)
      var flipped = sig
      flipped[^1] = char(uint8(flipped[^1]) xor 1)
      check not verifySignature(alg, key, input, flipped)
      check not verifySignature(alg, key, input, "")
    check not verifySignature(jaES256, rsaKey, "a", "b")
    check not verifySignature(jaRS256, ecKey, "a", "b")

  test "test_ec_point_off_the_curve_is_refused":
    let (_, raw) = generateKey(dir, "P-256")
    var y = raw[32 .. ^1]
    y[^1] = char(uint8(y[^1]) xor 1)
    let bad = ecPublicKey("P-256", raw[0 ..< 32], y)
    check not verifySignature(jaES256, bad, "a", repeat('\x01', 64))

  test "test_key_set_documents":
    # A short RSA key, two keys under one kid, and a non-JWKS are refused;
    # a key for encryption or of an unsupported curve is left out.
    expect KeySetError:
      discard
        parseKeySet("""{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}""")
    let one = parseFile(repoRoot / "keys" / "corpus-set-1.jwks.json")["keys"][0]
    expect KeySetError:
      discard parseKeySet($(%*{"keys": [one, one]}))
    expect KeySetError:
      discard parseKeySet("[]")
    var enc = one.copy
    enc["use"] = %"enc"
    check parseKeySet($(%*{"keys": [enc]})).keys.len == 0
    check parseKeySet("""{"keys":[{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}]}""").keys.len ==
      0

  removeDir(dir)
