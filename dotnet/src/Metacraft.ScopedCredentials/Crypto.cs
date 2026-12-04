// Signature verification and SHA-256.
//
// No cryptographic primitive is implemented here. RSA and ECDSA signatures
// are verified by System.Security.Cryptography (the platform's OpenSSL on
// Linux, CommonCrypto/Security on macOS, CNG on Windows), Ed25519 by NSec
// (libsodium), because .NET 9 has no Ed25519 API. What this file writes
// itself is encoding, not cryptography: base64url without padding (RFC 7515
// §2, https://www.rfc-editor.org/rfc/rfc7515#section-2), decoded strictly:
// the URL-safe alphabet only, no padding, and the canonical encoding only, so
// one byte string has exactly one spelling.
//
// The supported algorithms (RFC 7518 §3.1,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.1, and RFC 8037 §3.1,
// https://www.rfc-editor.org/rfc/rfc8037#section-3.1) are the asymmetric ones
// an issuer publishes keys for: RS256, RS384, RS512, ES256, ES384, ES512 and
// EdDSA (Ed25519). `none` and the symmetric HS* algorithms are never
// supported: a verifier that accepted HS256 could be handed a token whose
// HMAC key is the issuer's published public key. The Nim port supports the
// same list.

using System;
using System.Security.Cryptography;
using System.Text;

namespace Metacraft.ScopedCredentials;

/// <summary>A JWS algorithm this library verifies.</summary>
public enum JwsAlgorithm
{
    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256.</summary>
    RS256,

    /// <summary>RSASSA-PKCS1-v1_5 with SHA-384.</summary>
    RS384,

    /// <summary>RSASSA-PKCS1-v1_5 with SHA-512.</summary>
    RS512,

    /// <summary>ECDSA on P-256 with SHA-256.</summary>
    ES256,

    /// <summary>ECDSA on P-384 with SHA-384.</summary>
    ES384,

    /// <summary>ECDSA on P-521 with SHA-512.</summary>
    ES512,

    /// <summary>EdDSA with Ed25519.</summary>
    EdDSA,
}

/// <summary>The kind of a verification key.</summary>
public enum KeyKind
{
    /// <summary>RSA.</summary>
    Rsa,

    /// <summary>An elliptic-curve key on a NIST curve.</summary>
    Ec,

    /// <summary>An Ed25519 key.</summary>
    Ed25519,
}

/// <summary>A base64url string that is not the strict encoding.</summary>
public sealed class Base64UrlException : FormatException
{
    /// <summary>Creates the exception.</summary>
    public Base64UrlException(string message)
        : base(message)
    {
    }
}

/// <summary>A verification key, held as its public parameters. It is turned
/// into a platform key only to verify, so that a key the platform refuses
/// (an EC point off its curve) refuses the signatures made with it rather
/// than the whole key set, as in the Nim port.</summary>
public sealed class PublicKeyMaterial
{
    private PublicKeyMaterial(KeyKind kind, string curve, byte[] a, byte[] b)
    {
        Kind = kind;
        Curve = curve;
        first = a;
        second = b;
    }

    private readonly byte[] first;
    private readonly byte[] second;

    /// <summary>The kind.</summary>
    public KeyKind Kind { get; }

    /// <summary>"P-256", "P-384", "P-521" for EC; "Ed25519" for OKP; empty for RSA.</summary>
    public string Curve { get; }

    /// <summary>From the raw big-endian magnitudes of <c>n</c> and <c>e</c>
    /// (RFC 7518 §6.3.1).</summary>
    public static PublicKeyMaterial Rsa(byte[] modulus, byte[] exponent) =>
        new(KeyKind.Rsa, string.Empty, Magnitude(modulus), Magnitude(exponent));

    /// <summary>A big-endian magnitude without leading zero bytes (one zero
    /// byte for zero), as DER and the platform's RSA import read it.</summary>
    private static byte[] Magnitude(byte[] value)
    {
        var i = 0;
        while (i < value.Length - 1 && value[i] == 0)
        {
            i++;
        }

        return value.Length == 0 ? [0] : value[i..];
    }

    /// <summary>From the raw coordinates, each exactly
    /// <see cref="Crypto.CoordinateSize"/> bytes.</summary>
    public static PublicKeyMaterial Ec(string curve, byte[] x, byte[] y) =>
        new(KeyKind.Ec, curve, (byte[])x.Clone(), (byte[])y.Clone());

    /// <summary>From the raw 32-byte public key (RFC 8037 §2).</summary>
    public static PublicKeyMaterial Ed25519(byte[] x) =>
        new(KeyKind.Ed25519, "Ed25519", (byte[])x.Clone(), []);

    internal bool VerifyRsa(byte[] data, byte[] signature, HashAlgorithmName hash)
    {
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = first, Exponent = second });
        return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
    }

    internal bool VerifyEc(byte[] data, byte[] signature, HashAlgorithmName hash)
    {
        var curve = Curve switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521,
        };
        using var ec = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = first, Y = second } });
        return ec.VerifyData(data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    internal bool VerifyEd25519(byte[] data, byte[] signature)
    {
        var alg = NSec.Cryptography.SignatureAlgorithm.Ed25519;
        if (!NSec.Cryptography.PublicKey.TryImport(alg, first, NSec.Cryptography.KeyBlobFormat.RawPublicKey, out var key) || key is null)
        {
            return false;
        }

        return alg.Verify(key, data, signature);
    }
}

/// <summary>Encodings, digests and signature verification.</summary>
public static class Crypto
{
    /// <summary>Whether <paramref name="s"/> names a supported algorithm,
    /// and which. Case-sensitive, as RFC 7515 §4.1.1's values are.</summary>
    public static bool TryParseAlgorithm(string s, out JwsAlgorithm alg)
    {
        foreach (var a in Enum.GetValues<JwsAlgorithm>())
        {
            if (string.Equals(a.ToString(), s, StringComparison.Ordinal))
            {
                alg = a;
                return true;
            }
        }

        alg = JwsAlgorithm.RS256;
        return false;
    }

    /// <summary>base64url without padding.</summary>
    public static string EncodeBase64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict base64url without padding: any other character, a
    /// length that cannot be a base64 encoding, or a non-canonical final
    /// character (unused bits set) is refused.</summary>
    /// <exception cref="Base64UrlException">Not the strict encoding.</exception>
    public static byte[] DecodeBase64Url(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        foreach (var c in s)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_'))
            {
                throw new Base64UrlException("not base64url without padding");
            }
        }

        if (s.Length % 4 == 1)
        {
            throw new Base64UrlException("not a base64url length");
        }

        var t = new StringBuilder(s.Replace('-', '+').Replace('_', '/'));
        while (t.Length % 4 != 0)
        {
            t.Append('=');
        }

        byte[] result;
        try
        {
            result = Convert.FromBase64String(t.ToString());
        }
        catch (FormatException e)
        {
            throw new Base64UrlException(e.Message);
        }

        if (EncodeBase64Url(result) != s)
        {
            throw new Base64UrlException("not the canonical base64url encoding");
        }

        return result;
    }

    /// <summary>The SHA-256 digest of <paramref name="data"/>.</summary>
    public static byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    /// <summary>The byte length of one coordinate on
    /// <paramref name="curve"/> (RFC 7518 §6.2.1.2), 0 for an unsupported
    /// curve.</summary>
    public static int CoordinateSize(string curve) => curve switch
    {
        "P-256" => 32,
        "P-384" => 48,
        "P-521" => 66,
        _ => 0,
    };

    /// <summary>Whether <paramref name="key"/> is the kind of key
    /// <paramref name="alg"/> verifies with (RFC 7518 §3.1).</summary>
    public static bool AlgorithmFits(JwsAlgorithm alg, PublicKeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return alg switch
        {
            JwsAlgorithm.RS256 or JwsAlgorithm.RS384 or JwsAlgorithm.RS512 => key.Kind == KeyKind.Rsa,
            JwsAlgorithm.ES256 => key.Kind == KeyKind.Ec && key.Curve == "P-256",
            JwsAlgorithm.ES384 => key.Kind == KeyKind.Ec && key.Curve == "P-384",
            JwsAlgorithm.ES512 => key.Kind == KeyKind.Ec && key.Curve == "P-521",
            _ => key.Kind == KeyKind.Ed25519,
        };
    }

    /// <summary>Whether <paramref name="signature"/> is
    /// <paramref name="key"/>'s signature over
    /// <paramref name="signingInput"/> under <paramref name="alg"/>. False
    /// for every invalid signature, a key that does not fit the algorithm,
    /// or a key the platform refuses to import.</summary>
    public static bool VerifySignature(JwsAlgorithm alg, PublicKeyMaterial key, byte[] signingInput, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(signingInput);
        ArgumentNullException.ThrowIfNull(signature);
        if (!AlgorithmFits(alg, key) || signature.Length == 0)
        {
            return false;
        }

        try
        {
            switch (alg)
            {
                case JwsAlgorithm.ES256:
                case JwsAlgorithm.ES384:
                case JwsAlgorithm.ES512:
                    if (signature.Length != 2 * CoordinateSize(key.Curve))
                    {
                        return false;
                    }

                    return key.VerifyEc(signingInput, signature, HashOf(alg));
                case JwsAlgorithm.EdDSA:
                    return signature.Length == 64 && key.VerifyEd25519(signingInput, signature);
                default:
                    return key.VerifyRsa(signingInput, signature, HashOf(alg));
            }
        }
        catch (CryptographicException)
        {
            // A key the platform refuses (an EC point off its curve, an RSA
            // modulus it cannot use) verifies nothing.
            return false;
        }
    }

    private static HashAlgorithmName HashOf(JwsAlgorithm alg) => alg switch
    {
        JwsAlgorithm.RS256 or JwsAlgorithm.ES256 => HashAlgorithmName.SHA256,
        JwsAlgorithm.RS384 or JwsAlgorithm.ES384 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };
}
