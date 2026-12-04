// Signature verification, base64url and key sets. Signatures are made by the
// `openssl` command with keys it generates, so the verifier is checked
// against an independent signer; nothing is mocked.

using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class CryptoTests
{
    [TestMethod]
    public void Base64url_is_strict()
    {
        CollectionAssert.AreEqual(new byte[] { 1, 0, 1 }, Crypto.DecodeBase64Url("AQAB"));
        Assert.IsEmpty(Crypto.DecodeBase64Url(string.Empty));
        foreach (var bad in new[] { "AQAB=", "AQ+B", "AQ/B", "A", "AR", "AQA B" })
        {
            Assert.ThrowsExactly<Base64UrlException>(() => Crypto.DecodeBase64Url(bad), bad);
        }

        Assert.AreEqual("-_8", Crypto.EncodeBase64Url(new byte[] { 0xfb, 0xff }));
    }

    [TestMethod]
    public void Rfc_7638_thumbprint_example()
    {
        // RFC 7638 §3.1: the example key and its thumbprint.
        var ks = Jwks.ParseKeySet(
            """{"keys":[{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}]}""");
        Assert.AreEqual("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", ks.Keys[0].Thumbprint);
    }

    [TestMethod]
    public void Embedded_thumbprints_are_the_corpus_test_keys()
    {
        var published = JsonNode.Parse(File.ReadAllText(Path.Combine(TestSupport.RepoRoot, "keys", "thumbprints.json")))!["thumbprints"]!.AsObject();
        Assert.AreEqual(3, published.Count);
        foreach (var (_, t) in published)
        {
            CollectionAssert.Contains(Jwks.CorpusTestKeyThumbprints.ToList(), t!.GetValue<string>());
        }

        var ks = Jwks.ParseKeySet(TestSupport.CorpusKeySet("corpus-set-2"));
        Assert.HasCount(2, ks.Keys);
        foreach (var k in ks.Keys)
        {
            Assert.AreEqual(published[k.Kid]!.GetValue<string>(), k.Thumbprint);
        }
    }

    [TestMethod]
    public void Rsa_es256_and_eddsa_verify_and_refuse_tampering()
    {
        var dir = Directory.CreateTempSubdirectory("sc-crypto");
        try
        {
            var claims = new JsonObject { ["jti"] = "x" };
            var (ecPem, ecRaw) = TestSupport.GenerateKey(dir.FullName, "P-256");
            var (edPem, edRaw) = TestSupport.GenerateKey(dir.FullName, "Ed25519");
            var rsaKey = Jwks.ParseKeySet(TestSupport.CorpusKeySet("corpus-set-1")).Keys[0].Key;
            var ecKey = PublicKeyMaterial.Ec("P-256", ecRaw[..32], ecRaw[32..]);
            var edKey = PublicKeyMaterial.Ed25519(edRaw);
            foreach (var (alg, pem, key) in new[]
            {
                (JwsAlgorithm.RS256, TestSupport.CorpusKey(1), rsaKey),
                (JwsAlgorithm.ES256, ecPem, ecKey),
                (JwsAlgorithm.EdDSA, edPem, edKey),
            })
            {
                var token = TestSupport.SignWith(pem, alg.ToString(), new JsonObject { ["alg"] = alg.ToString() }, claims);
                var parts = token.Split('.');
                var input = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
                var sig = Crypto.DecodeBase64Url(parts[2]);
                Assert.IsTrue(Crypto.VerifySignature(alg, key, input, sig), alg.ToString());

                // A changed signing input, a changed signature, and an empty
                // one are each refused.
                Assert.IsFalse(Crypto.VerifySignature(alg, key, [.. input, (byte)'x'], sig));
                var flipped = (byte[])sig.Clone();
                flipped[^1] ^= 1;
                Assert.IsFalse(Crypto.VerifySignature(alg, key, input, flipped));
                Assert.IsFalse(Crypto.VerifySignature(alg, key, input, []));
            }

            // The right kind of signature under a key of another kind.
            Assert.IsFalse(Crypto.VerifySignature(JwsAlgorithm.ES256, rsaKey, "a"u8.ToArray(), "b"u8.ToArray()));
            Assert.IsFalse(Crypto.VerifySignature(JwsAlgorithm.RS256, ecKey, "a"u8.ToArray(), "b"u8.ToArray()));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [TestMethod]
    public void Ec_point_off_the_curve_is_refused()
    {
        var dir = Directory.CreateTempSubdirectory("sc-crypto");
        try
        {
            var (_, raw) = TestSupport.GenerateKey(dir.FullName, "P-256");
            var y = raw[32..];
            y[^1] ^= 1;
            var bad = PublicKeyMaterial.Ec("P-256", raw[..32], y);
            Assert.IsFalse(Crypto.VerifySignature(JwsAlgorithm.ES256, bad, "a"u8.ToArray(), Enumerable.Repeat((byte)1, 64).ToArray()));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [TestMethod]
    public void Key_set_documents()
    {
        // A short RSA key, two keys under one kid, and a non-JWKS are
        // refused; a key for encryption or of an unsupported curve is left
        // out.
        Assert.ThrowsExactly<KeySetException>(() => Jwks.ParseKeySet("""{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}"""));
        var one = JsonNode.Parse(TestSupport.CorpusKeySet("corpus-set-1"))!["keys"]![0]!;
        Assert.ThrowsExactly<KeySetException>(() => Jwks.ParseKeySet(new JsonObject { ["keys"] = new JsonArray(one.DeepClone(), one.DeepClone()) }.ToJsonString()));
        Assert.ThrowsExactly<KeySetException>(() => Jwks.ParseKeySet("[]"));
        var enc = one.DeepClone().AsObject();
        enc["use"] = "enc";
        Assert.IsEmpty(Jwks.ParseKeySet(new JsonObject { ["keys"] = new JsonArray(enc) }.ToJsonString()).Keys);
        Assert.IsEmpty(Jwks.ParseKeySet("""{"keys":[{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}]}""").Keys);
    }
}
