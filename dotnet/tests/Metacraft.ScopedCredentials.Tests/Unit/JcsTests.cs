// RFC 8785 canonicalization, against the examples RFC 8785 publishes
// (https://www.rfc-editor.org/rfc/rfc8785#appendix-B for numbers, §3.2.3 for
// member order). No mocks.

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Metacraft.ScopedCredentials.Tests.Unit;

[TestClass]
public sealed class JcsTests
{
    [TestMethod]
    [DataRow(0.0, "0")]
    [DataRow(-0.0, "0")]
    [DataRow(5e-324, "5e-324")]
    [DataRow(1.7976931348623157e308, "1.7976931348623157e+308")]
    [DataRow(9007199254740992.0, "9007199254740992")]
    [DataRow(295147905179352830000.0, "295147905179352830000")]
    [DataRow(1e21, "1e+21")]
    [DataRow(1e23, "1e+23")]
    [DataRow(999999999999999700000.0, "999999999999999700000")]
    [DataRow(0.000001, "0.000001")]
    [DataRow(1e-7, "1e-7")]
    [DataRow(333333333.3333333, "333333333.3333333")]
    [DataRow(-1.0, "-1")]
    [DataRow(4.5, "4.5")]
    [DataRow(0.002, "0.002")]
    [DataRow(100.0, "100")]
    public void Numbers_follow_ecmascript(double x, string expected) => Assert.AreEqual(expected, Jcs.EsNumber(x));

    [TestMethod]
    public void Nan_and_the_infinities_are_refused()
    {
        Assert.ThrowsExactly<JcsException>(() => Jcs.EsNumber(double.NaN));
        Assert.ThrowsExactly<JcsException>(() => Jcs.EsNumber(double.PositiveInfinity));
    }

    [TestMethod]
    public void Members_sort_by_utf16_code_units()
    {
        // RFC 8785 §3.2.3's example: a surrogate pair (U+1F600) sorts before
        // U+FB33, though its code point is larger.
        const string Input = "{\"\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"1\":\"One\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\"}";
        Assert.AreEqual(
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
            Jcs.Canonicalize(Input));
    }

    [TestMethod]
    public void Strings_escape_only_what_rfc_8785_escapes()
    {
        Assert.AreEqual(
            "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f\x7F/é\"",
            Jcs.Canonicalize("\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f\\u007f/é\""));
        Assert.ThrowsExactly<JcsException>(() => Jcs.Canonicalize("\"\\ud800\""));
    }

    [TestMethod]
    public void Structure_has_no_whitespace() =>
        Assert.AreEqual(
            """{"a":"x","b":[1,true,null,{"a":2,"z":1}]}""",
            Jcs.Canonicalize("""{ "b" : [1, true, null, {"z": 1, "a": 2}], "a": "x" }"""));

    [TestMethod]
    public void Lowest_int64_does_not_overflow() =>
        Assert.AreEqual("""{"a":-9223372036854776000}""", Jcs.Canonicalize("""{"a": -9223372036854775808}"""));
}
