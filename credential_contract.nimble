# Package

version = "0.1.0"
author = "Metacraft Labs"
description =
  "The credential contract of a command-line tool: credential sources, the operating-system store, refresh under a lock, and identical refusal output"
license = "Apache-2.0"
srcDir = "nim/src"
installDirs = @["credential_contract"]
installFiles = @["credential_contract.nim"]

# Dependencies

# Nothing beyond the Nim standard library. The platform credential stores are
# reached at run time (libsecret by dlopen) or through the platform's own
# frameworks (Security.framework, advapi32); nothing is linked that is not
# part of the base system. The manifest sits at the repository root, beside
# the verifier's in nim/, because Nimble reads one manifest per directory;
# both packages' sources share nim/src.
requires "nim >= 2.2.0"
