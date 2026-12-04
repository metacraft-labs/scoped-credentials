## RFC 9457 problem documents: the API's, kept verbatim, and the ones a tool
## generates itself for a failure that never reached the API.
##
## A locally generated problem uses the same member set -- `type`, `title`,
## `status`, `detail`, `instance` -- with `type` under the tool's own
## namespace (`Tool.localProblemNamespace`) and `status` absent when no HTTP
## exchange occurred, so a consumer's error handling does not fork on where a
## failure happened. https://www.rfc-editor.org/rfc/rfc9457

import std/[json, options, strutils]

type Problem* = object ## `status` is `none` when no HTTP exchange occurred.
  typeUri*: string
  title*: string
  status*: Option[int]
  detail*: string
  instance*: string
  reason*: string ## Printed when present; not an RFC 9457 member.
  extra*: JsonNode ## Every other member the API sent, kept verbatim, in order.

proc localProblem*(namespace, name, title, detail: string): Problem =
  ## A failure that never reached the API: `type` is `namespace & name`.
  Problem(
    typeUri: namespace & name,
    title: title,
    status: none(int),
    detail: detail,
    instance: "",
    reason: "",
    extra: newJObject(),
  )

proc parseProblem*(body: string, status: int): Option[Problem] =
  ## The API's problem document, kept verbatim. A body that is not an RFC 9457
  ## document yields `none`, and the caller reports an unintelligible response
  ## rather than inventing members the API did not send.
  var doc: JsonNode
  try:
    doc = parseJson(body)
  except CatchableError:
    return none(Problem)
  if doc.kind != JObject:
    return none(Problem)
  # A JSON object that carries none of the identifying members is not a
  # problem document, and reading one as if it were is how a refusal body gets
  # mistaken for an answer.
  if not (doc.hasKey("type") or doc.hasKey("title") or doc.hasKey("detail")):
    return none(Problem)
  var p = Problem(extra: newJObject())
  p.typeUri = doc{"type"}.getStr("")
  p.title = doc{"title"}.getStr("")
  p.detail = doc{"detail"}.getStr("")
  p.instance = doc{"instance"}.getStr("")
  p.reason = doc{"reason"}.getStr("")
  if doc.hasKey("status") and doc["status"].kind == JInt:
    p.status = some(doc["status"].getInt)
  else:
    p.status = some(status)
  for k, v in doc.pairs:
    if k notin ["type", "title", "status", "detail", "instance", "reason"]:
      p.extra[k] = v
  some(p)

proc toJson*(p: Problem): JsonNode =
  ## The document, members in a fixed order: the RFC 9457 members, `reason`,
  ## then every extension member in the order it arrived.
  result = newJObject()
  result["type"] = %p.typeUri
  result["title"] = %p.title
  if p.status.isSome:
    result["status"] = %p.status.get
  result["detail"] = %p.detail
  if p.instance.len > 0:
    result["instance"] = %p.instance
  if p.reason.len > 0:
    result["reason"] = %p.reason
  if not p.extra.isNil:
    for k, v in p.extra.pairs:
      result[k] = v

proc render*(p: Problem, prefix: string, color = false): string =
  ## The human form, for standard error: a headline and one labelled line per
  ## member a person acts on -- the reason, the detail, the type, the request
  ## identifier support asks for, and, for an insufficient-scope refusal, the
  ## scope that was missing and the access request a broker would accept
  ## (`failure.addAccessRequest`). Failures are named, never collapsed into
  ## one message.
  ##
  ## Colour is confined to the headline and the labels, never to a value, so
  ## a `type` or a scope copied out of a terminal carries no escape bytes.
  const red = "\e[1;31m"
  const dim = "\e[2m"
  const off = "\e[0m"
  var lines: seq[string]
  let headline = if p.title.len > 0: p.title else: "request failed"
  lines.add (
    if color: red & prefix & ": " & headline & off else: prefix & ": " & headline
  )
  proc field(label, value: string): string =
    if color:
      "  " & dim & label & off & "  " & value
    else:
      "  " & label & "  " & value

  if p.reason.len > 0:
    lines.add field("reason: ", p.reason)
  if p.detail.len > 0:
    lines.add field("detail: ", p.detail)
  if p.typeUri.len > 0:
    lines.add field("type:   ", p.typeUri)
  if p.instance.len > 0:
    lines.add field("request:", p.instance)
  if not p.extra.isNil:
    let scope = p.extra{"required_scope"}
    if not scope.isNil and scope.kind == JString and scope.getStr.len > 0:
      lines.add field("scope:  ", scope.getStr)
    let access = p.extra{"request_access"}
    if not access.isNil and access.kind == JObject:
      lines.add field(
        "access: ",
        "ask the broker at NEGOTIATED_ACCESS_ENDPOINT: POST " &
          "/negotiated-access/v1/requests " & $access,
      )
  lines.join("\n")
