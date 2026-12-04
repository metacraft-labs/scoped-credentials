## RFC 8785 canonicalization, against the examples RFC 8785 publishes
## (https://www.rfc-editor.org/rfc/rfc8785#appendix-B for numbers, §3.2.3 for
## member order). No mocks.

import std/[json, unittest]
import ../src/scoped_credentials

suite "RFC 8785":
  test "test_numbers_follow_ecmascript":
    # (IEEE 754 value, RFC 8785 Appendix B serialization)
    let cases = [
      (0.0, "0"),
      (-0.0, "0"),
      (5e-324, "5e-324"),
      (1.7976931348623157e308, "1.7976931348623157e+308"),
      (9007199254740992.0, "9007199254740992"),
      (295147905179352830000.0, "295147905179352830000"),
      (1e21, "1e+21"),
      (1e23, "1e+23"),
      (999999999999999700000.0, "999999999999999700000"),
      (0.000001, "0.000001"),
      (1e-7, "1e-7"),
      (333333333.3333333, "333333333.3333333"),
      (-1.0, "-1"),
      (4.5, "4.5"),
      (0.002, "0.002"),
      (100.0, "100"),
    ]
    for (x, s) in cases:
      check esNumber(x) == s
    expect JcsError:
      discard esNumber(NaN)
    expect JcsError:
      discard esNumber(Inf)

  test "test_members_sort_by_utf16_code_units":
    # RFC 8785 §3.2.3's example: a surrogate pair (U+1F600) sorts before
    # U+FB33, though its code point is larger.
    let n = %*{
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\u{1F600}": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    check canonicalJson(n) ==
      "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\u{1F600}\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"

  test "test_strings_escape_only_what_rfc_8785_escapes":
    check canonicalJson(%"a\"b\\c\b\f\n\r\t\x01\x1F\x7F/é") ==
      "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f\x7F/é\""
    expect JcsError:
      discard canonicalJson(%"\xff\xfe")

  test "test_structure_has_no_whitespace":
    check canonicalJson(
      parseJson("""{ "b" : [1, true, null, {"z": 1, "a": 2}], "a": "x" }""")
    ) == """{"a":"x","b":[1,true,null,{"a":2,"z":1}]}"""
