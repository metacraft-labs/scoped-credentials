# Package

version = "0.1.0"
author = "Metacraft Labs"
description =
  "Verifier for scoped credentials: the scope grammar, coverage, narrowing, JWT validation and refusals"
license = "Apache-2.0"
srcDir = "src"
installExt = @["nim"]

# Dependencies

# Nothing beyond the Nim standard library. Signatures and digests are
# libcrypto's (OpenSSL 1.1.1 or 3.x), linked as the standard library's
# std/openssl links it; the repository's flake pins the OpenSSL the tests and
# CI build against.
requires "nim >= 2.2.0"
