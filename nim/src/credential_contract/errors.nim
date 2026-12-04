## The one error type the credential contract raises to its consumer: a
## failure that ends the command, with the exit code and the local problem
## document it maps to.

import ./exitcodes

type CredentialError* = object of CatchableError
  ## A credential could not be found, read, renewed or sent. Nothing was sent
  ## to the API endpoint the command addresses, unless `problem` says so.
  exitCode*: ExitCode ## The code the tool exits with.
  problem*: string ## The local problem name, appended to the tool's problem namespace.
  title*: string ## The problem title.

proc credentialError*(
    code: ExitCode, problem, title, detail: string
): ref CredentialError =
  result = newException(CredentialError, detail)
  result.exitCode = code
  result.problem = problem
  result.title = title
