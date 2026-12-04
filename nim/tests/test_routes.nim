## Route templates and the request descriptor (docs/semantics.md §3.1). Pure
## functions over request parts; no mocks.

import std/[json, options, tables, unittest]
import ../src/scoped_credentials
import ./helpers

proc reasonOf(t: RouteTemplate, parts: RequestParts): string =
  try:
    discard t.describe(parts, "org_8f3")
    "accepted"
  except RefusedError as e:
    e.refusal.code

let registry = fixtureRegistry("git", "files")

let issueRoute = RouteTemplate(
  service: "git",
  objectType: "issue",
  action: acUpdate,
  resources: @[
    ResourceSource(
      tenantIsSelectedOrganization: true,
      segments: @[
        SegmentSource(
          places: @[
            ParamRef(location: plPath, name: "repo"),
            ParamRef(location: plBody, name: "repository"),
          ]
        ),
        SegmentSource(places: @[ParamRef(location: plHeader, name: "X-Issue")]),
      ],
    )
  ],
  otherParams: @[ParamRef(location: plQuery, name: "notify")],
)

proc parts(repo = "col_1", issue = "iss_4"): RequestParts =
  result.path["repo"] = repo
  result.headers = @[("x-issue", issue), ("Authorization", "Bearer x")]

suite "routes":
  test "test_template_computes_the_descriptor":
    checkTemplate(registry, issueRoute)
    let d = issueRoute.describe(parts(), "org_8f3")
    check d.templated
    check d.objectType == "issue"
    check d.action == acUpdate
    check d.resources == @["org_8f3/col_1/iss_4"]

  test "test_undeclared_parameters_are_refused":
    var p = parts()
    p.query = @[("notify", "yes")]
    check issueRoute.reasonOf(p) == "accepted"
    p.query.add ("repo", "col_2")
    check issueRoute.reasonOf(p) == "undeclared_parameter"
    p = parts()
    p.path["other"] = "x"
    check issueRoute.reasonOf(p) == "undeclared_parameter"
    p = parts()
    p.body = %*{"title": "t"}
    check issueRoute.reasonOf(p) == "undeclared_parameter"

  test "test_a_resource_named_twice_must_agree":
    var p = parts()
    p.body = %*{"repository": "col_1"}
    check issueRoute.reasonOf(p) == "accepted"
    p.body = %*{"repository": "col_2"}
    check issueRoute.reasonOf(p) == "parameter_disagreement"
    p.body = %*{"repository": 7}
    check issueRoute.reasonOf(p) == "malformed_identifier"
    p = parts()
    p.headers.add ("X-ISSUE", "iss_5")
    check issueRoute.reasonOf(p) == "parameter_disagreement"

  test "test_segments_are_identifiers_never_wildcards":
    check issueRoute.reasonOf(parts(repo = "*")) == "malformed_identifier"
    check issueRoute.reasonOf(parts(repo = "a/b")) == "malformed_identifier"
    check issueRoute.reasonOf(parts(issue = "")) == "malformed_identifier"
    var p = parts()
    p.headers = @[]
    check issueRoute.reasonOf(p) == "missing_parameter"

  test "test_templates_are_checked_against_the_registry":
    var t = issueRoute
    t.objectType = "wiki"
    expect TemplateError:
      checkTemplate(registry, t)
    t = issueRoute
    t.action = acPublish
    expect TemplateError:
      checkTemplate(registry, t)
    t = issueRoute
    t.resources[0].segments.add t.resources[0].segments[0]
    expect TemplateError:
      checkTemplate(registry, t)

  test "test_untemplated_method_actions":
    for m in ["GET", "head", "OPTIONS", "TRACE"]:
      check untemplatedDescriptor("git", m).methodAction == maRead
    for m in ["POST", "PUT", "PATCH", "DELETE", "CONNECT"]:
      check untemplatedDescriptor("git", m).methodAction == maWrite
    check not untemplatedDescriptor("git", "GET").templated
