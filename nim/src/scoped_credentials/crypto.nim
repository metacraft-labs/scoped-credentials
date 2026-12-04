## Signature verification and SHA-256, through OpenSSL's libcrypto.
##
## No cryptographic primitive is implemented here. Signatures are verified by
## libcrypto's EVP interface (`EVP_DigestVerifyInit` and `EVP_DigestVerify`,
## https://docs.openssl.org/3.0/man3/EVP_DigestVerifyInit/), digests by
## `EVP_Digest`. What this module writes itself is encoding, not cryptography:
##
## - base64url without padding ([RFC 7515 §2](https://www.rfc-editor.org/rfc/rfc7515#section-2)),
##   decoded strictly: the URL-safe alphabet only, no padding, and the
##   canonical encoding only, so one byte string has exactly one spelling;
## - the DER `SubjectPublicKeyInfo` of a JSON Web Key
##   ([RFC 5280 §4.1.2.7](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7);
##   RSA per [RFC 3279 §2.3.1](https://www.rfc-editor.org/rfc/rfc3279#section-2.3.1),
##   EC per [RFC 5480 §2](https://www.rfc-editor.org/rfc/rfc5480#section-2),
##   Ed25519 per [RFC 8410 §4](https://www.rfc-editor.org/rfc/rfc8410#section-4)),
##   which `d2i_PUBKEY` decodes and checks (an EC point off its curve is
##   refused there);
## - the DER `ECDSA-Sig-Value` a JWS ECDSA signature's raw `r || s` becomes
##   ([RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)), built
##   with libcrypto's own `ECDSA_SIG` functions.
##
## libcrypto is linked, as the standard library's `std/openssl` links it: a
## verifier that cannot check signatures must not start, rather than start and
## refuse every token for a reason that looks like a forgery.
##
## The supported algorithms ([RFC 7518 §3.1](https://www.rfc-editor.org/rfc/rfc7518#section-3.1),
## [RFC 8037 §3.1](https://www.rfc-editor.org/rfc/rfc8037#section-3.1)) are the
## asymmetric ones an issuer publishes keys for: RS256, RS384, RS512, ES256,
## ES384, ES512 and EdDSA (Ed25519). `none` and the symmetric HS* algorithms
## are never supported: a verifier that accepted HS256 could be handed a token
## whose HMAC key is the issuer's published public key.

import std/[base64, strutils]

{.passL: "-lcrypto".}

type
  EvpPkey = pointer
  EvpMdCtx = pointer
  EvpMd = pointer
  EcdsaSig = pointer
  BigNum = pointer

proc d2i_PUBKEY(
  a: ptr EvpPkey, pp: ptr ptr uint8, length: clong
): EvpPkey {.importc, cdecl.}

proc EVP_PKEY_free(k: EvpPkey) {.importc, cdecl.}
proc EVP_MD_CTX_new(): EvpMdCtx {.importc, cdecl.}
proc EVP_MD_CTX_free(c: EvpMdCtx) {.importc, cdecl.}
proc EVP_sha256(): EvpMd {.importc, cdecl.}
proc EVP_sha384(): EvpMd {.importc, cdecl.}
proc EVP_sha512(): EvpMd {.importc, cdecl.}
proc EVP_DigestVerifyInit(
  ctx: EvpMdCtx, pctx: pointer, md: EvpMd, e: pointer, pkey: EvpPkey
): cint {.importc, cdecl.}

proc EVP_DigestVerify(
  ctx: EvpMdCtx, sig: ptr uint8, siglen: csize_t, tbs: ptr uint8, tbslen: csize_t
): cint {.importc, cdecl.}

proc EVP_Digest(
  data: pointer,
  count: csize_t,
  md: ptr uint8,
  size: ptr cuint,
  typ: EvpMd,
  impl: pointer,
): cint {.importc, cdecl.}

proc ECDSA_SIG_new(): EcdsaSig {.importc, cdecl.}
proc ECDSA_SIG_free(s: EcdsaSig) {.importc, cdecl.}
proc ECDSA_SIG_set0(s: EcdsaSig, r, s2: BigNum): cint {.importc, cdecl.}
proc i2d_ECDSA_SIG(s: EcdsaSig, pp: ptr ptr uint8): cint {.importc, cdecl.}
proc BN_bin2bn(s: ptr uint8, len: cint, ret: BigNum): BigNum {.importc, cdecl.}
proc BN_free(a: BigNum) {.importc, cdecl.}
proc ERR_clear_error() {.importc, cdecl.}

type
  JwsAlgorithm* = enum
    jaRS256 = "RS256"
    jaRS384 = "RS384"
    jaRS512 = "RS512"
    jaES256 = "ES256"
    jaES384 = "ES384"
    jaES512 = "ES512"
    jaEdDSA = "EdDSA"

  KeyKind* = enum
    kkRsa
    kkEc
    kkEd25519

  PublicKey* = object
    ## A verification key, as the DER SubjectPublicKeyInfo libcrypto reads.
    kind*: KeyKind
    curve*: string ## "P-256", "P-384", "P-521" for EC; "Ed25519" for OKP.
    spki*: string

  CryptoError* = object of CatchableError
    ## libcrypto could not run a check (allocation failure, an internal
    ## error). Never a verdict about a token.

  Base64Error* = object of ValueError

func parseAlgorithm*(s: string): (bool, JwsAlgorithm) =
  ## Whether `s` names a supported algorithm, and which.
  for a in JwsAlgorithm:
    if $a == s:
      return (true, a)
  (false, jaRS256)

# ---------------------------------------------------------------------------
# base64url (RFC 7515 §2, RFC 4648 §5)
# ---------------------------------------------------------------------------

func encodeBase64Url*(data: string): string =
  ## base64url without padding.
  result = encode(data, safe = true)
  while result.len > 0 and result[^1] == '=':
    result.setLen(result.len - 1)

proc decodeBase64Url*(s: string): string {.raises: [Base64Error].} =
  ## Strict base64url without padding: any other character, a length that
  ## cannot be a base64 encoding, or a non-canonical final character (unused
  ## bits set) is refused.
  for c in s:
    if c notin {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '-', '_'}:
      raise newException(Base64Error, "not base64url without padding")
  if s.len mod 4 == 1:
    raise newException(Base64Error, "not a base64url length")
  var t = s.replace('-', '+').replace('_', '/')
  while t.len mod 4 != 0:
    t.add '='
  try:
    result = decode(t)
  except ValueError as e:
    raise newException(Base64Error, e.msg)
  if encodeBase64Url(result) != s:
    raise newException(Base64Error, "not the canonical base64url encoding")

# ---------------------------------------------------------------------------
# Digests
# ---------------------------------------------------------------------------

proc sha256*(data: string): string {.raises: [CryptoError].} =
  ## The SHA-256 digest of `data`, raw bytes.
  result = newString(32)
  var size: cuint = 0
  let p =
    if data.len > 0:
      unsafeAddr data[0]
    else:
      nil
  if EVP_Digest(
    p, csize_t(data.len), cast[ptr uint8](addr result[0]), addr size, EVP_sha256(), nil
  ) != 1 or size != 32:
    ERR_clear_error()
    raise newException(CryptoError, "EVP_Digest(SHA-256) failed")

# ---------------------------------------------------------------------------
# DER for SubjectPublicKeyInfo
# ---------------------------------------------------------------------------

func derLength(n: int): string =
  if n < 0x80:
    result = $char(n)
  else:
    var body = ""
    var v = n
    while v > 0:
      body = $char(v and 0xff) & body
      v = v shr 8
    result = $char(0x80 or body.len) & body

func derTlv(tag: int, body: string): string =
  $char(tag) & derLength(body.len) & body

func derUnsignedInteger(magnitude: string): string =
  ## A DER INTEGER for a non-negative magnitude: minimal, with a leading zero
  ## byte when the top bit is set (DER integers are two's complement).
  var i = 0
  while i < magnitude.len - 1 and magnitude[i] == '\0':
    inc i
  var m = magnitude[i .. ^1]
  if m.len == 0:
    m = "\0"
  if (uint8(m[0]) and 0x80'u8) != 0:
    m = "\0" & m
  derTlv(0x02, m)

const
  OidRsaEncryption = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
    ## 1.2.840.113549.1.1.1
  OidEcPublicKey = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" ## 1.2.840.10045.2.1
  OidP256 = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07" ## 1.2.840.10045.3.1.7
  OidP384 = "\x06\x05\x2b\x81\x04\x00\x22" ## 1.3.132.0.34
  OidP521 = "\x06\x05\x2b\x81\x04\x00\x23" ## 1.3.132.0.35
  OidEd25519 = "\x06\x03\x2b\x65\x70" ## 1.3.101.112

func spki(algorithmIdentifier, publicKeyBits: string): string =
  # A BIT STRING's content starts with its count of unused trailing bits: 0.
  derTlv(0x30, derTlv(0x30, algorithmIdentifier) & derTlv(0x03, "\0" & publicKeyBits))

func rsaPublicKey*(modulus, exponent: string): PublicKey =
  ## From the raw big-endian magnitudes of `n` and `e` (RFC 7518 §6.3.1).
  let rsaKey = derTlv(0x30, derUnsignedInteger(modulus) & derUnsignedInteger(exponent))
  PublicKey(kind: kkRsa, spki: spki(OidRsaEncryption & "\x05\x00", rsaKey))

func coordinateSize*(curve: string): int =
  ## The byte length of one coordinate on `curve` (RFC 7518 §6.2.1.2), 0
  ## for an unsupported curve.
  case curve
  of "P-256": 32
  of "P-384": 48
  of "P-521": 66
  else: 0

func ecPublicKey*(curve, x, y: string): PublicKey =
  ## From the raw coordinates, each exactly `coordinateSize(curve)` bytes.
  let oid =
    case curve
    of "P-256": OidP256
    of "P-384": OidP384
    else: OidP521
  PublicKey(kind: kkEc, curve: curve, spki: spki(OidEcPublicKey & oid, "\x04" & x & y))

func ed25519PublicKey*(x: string): PublicKey =
  ## From the raw 32-byte public key (RFC 8037 §2).
  PublicKey(kind: kkEd25519, curve: "Ed25519", spki: spki(OidEd25519, x))

func algorithmFits*(alg: JwsAlgorithm, key: PublicKey): bool =
  ## Whether `key` is the kind of key `alg` verifies with (RFC 7518 §3.1).
  case alg
  of jaRS256, jaRS384, jaRS512:
    key.kind == kkRsa
  of jaES256:
    key.kind == kkEc and key.curve == "P-256"
  of jaES384:
    key.kind == kkEc and key.curve == "P-384"
  of jaES512:
    key.kind == kkEc and key.curve == "P-521"
  of jaEdDSA:
    key.kind == kkEd25519

proc ecdsaDer(raw: string, size: int): string =
  ## The DER ECDSA-Sig-Value of a JWS ECDSA signature `r || s`.
  let sig = ECDSA_SIG_new()
  if sig.isNil:
    raise newException(CryptoError, "ECDSA_SIG_new failed")
  defer:
    ECDSA_SIG_free(sig)
  let r = BN_bin2bn(cast[ptr uint8](unsafeAddr raw[0]), cint(size), nil)
  let s = BN_bin2bn(cast[ptr uint8](unsafeAddr raw[size]), cint(size), nil)
  if r.isNil or s.isNil or ECDSA_SIG_set0(sig, r, s) != 1:
    if not r.isNil:
      BN_free(r)
    if not s.isNil:
      BN_free(s)
    raise newException(CryptoError, "ECDSA_SIG_set0 failed")
  let n = i2d_ECDSA_SIG(sig, nil)
  if n <= 0:
    raise newException(CryptoError, "i2d_ECDSA_SIG failed")
  result = newString(n)
  var p = cast[ptr uint8](addr result[0])
  if i2d_ECDSA_SIG(sig, addr p) != n:
    raise newException(CryptoError, "i2d_ECDSA_SIG failed")

proc verifySignature*(
    alg: JwsAlgorithm, key: PublicKey, signingInput, signature: string
): bool {.raises: [CryptoError].} =
  ## Whether `signature` is `key`'s signature over `signingInput` under
  ## `alg`. False for every invalid signature, a key that does not fit the
  ## algorithm, or a key libcrypto refuses to decode. Raises only when
  ## libcrypto cannot run the check at all.
  if not algorithmFits(alg, key) or signature.len == 0 or key.spki.len == 0:
    return false
  defer:
    # Leave no error on libcrypto's thread-local queue for an unrelated
    # caller (a TLS connection) to misread as its own.
    ERR_clear_error()
  var sig = signature
  case alg
  of jaES256, jaES384, jaES512:
    let size = coordinateSize(key.curve)
    if signature.len != 2 * size:
      return false
    sig = ecdsaDer(signature, size)
  of jaEdDSA:
    if signature.len != 64:
      return false
  else:
    discard
  var der = key.spki
  var p = cast[ptr uint8](addr der[0])
  let pkey = d2i_PUBKEY(nil, addr p, clong(der.len))
  if pkey.isNil:
    return false
  defer:
    EVP_PKEY_free(pkey)
  let ctx = EVP_MD_CTX_new()
  if ctx.isNil:
    raise newException(CryptoError, "EVP_MD_CTX_new failed")
  defer:
    EVP_MD_CTX_free(ctx)
  let md =
    case alg
    of jaRS256, jaES256:
      EVP_sha256()
    of jaRS384, jaES384:
      EVP_sha384()
    of jaRS512, jaES512:
      EVP_sha512()
    of jaEdDSA:
      nil # Ed25519 hashes internally (RFC 8032), so no digest is set.
  if EVP_DigestVerifyInit(ctx, nil, md, nil, pkey) != 1:
    return false
  let tbs =
    if signingInput.len > 0:
      cast[ptr uint8](unsafeAddr signingInput[0])
    else:
      nil
  # Only 1 is a valid signature: 0 is an invalid one and a negative value an
  # error, and treating an error as success would accept a forgery.
  EVP_DigestVerify(
    ctx, cast[ptr uint8](addr sig[0]), csize_t(sig.len), tbs, csize_t(signingInput.len)
  ) == 1
