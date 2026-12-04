## `credential_contract`: how a command-line tool finds, renews, presents and
## reports a credential, the same way in every tool that uses it.
##
## A tool names itself once (`tool.newTool("MCL", "mcl", version)`) and gets:
##
## - `resolution`: the credential from its four sources (`<PREFIX>_TOKEN_FILE`,
##   `<PREFIX>_TOKEN`, the profile's `credential_process`, the credential
##   store), read again on every invocation and before a retry, and bound to
##   the endpoint it was issued for;
## - `credstore`: the operating system's credential store (Secret Service,
##   Keychain, Credential Manager), with no plaintext fallback;
## - `refresh`: renewal of a stored credential by its refresh token under an
##   exclusive cross-process lock, so concurrent commands make one exchange;
## - `device`: the identity-provider client (discovery, RFC 8628 device
##   grant, refresh, RFC 7009 revocation);
## - `problem`, `exitcodes`, `failure`: RFC 9457 problem documents, the
##   exit-code taxonomy, and failure output that is identical in every tool,
##   including the insufficient-scope refusal and the access request it
##   suggests to a Negotiated Access broker;
## - `httpx`: the HTTP transport and the endpoint comparison.
##
## Each module's own comment states its rules.

import
  credential_contract/[
    credprocess, credstore, device, errors, exitcodes, failure, filelock, httpx,
    problem, refresh, resolution, tokenfile, tool,
  ]

export
  credprocess, credstore, device, errors, exitcodes, failure, filelock, httpx, problem,
  refresh, resolution, tokenfile, tool
