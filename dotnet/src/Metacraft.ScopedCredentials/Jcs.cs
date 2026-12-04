// JSON Canonicalization Scheme, RFC 8785 (https://www.rfc-editor.org/rfc/rfc8785).
//
// The semantics serialize canonical scope entries with RFC 8785 wherever a
// digest is taken. This library takes one for the key under which a
// consumption store counts an entry's calls and for an entry's identity in
// set comparison, and compares `request_digest` members with it, so two
// spellings of one JSON value (member order, number spelling, escapes) are
// one value.
//
// The rules implemented, by RFC 8785 section:
//
// - §3.2.2.2 strings: `"` and `\` escaped, U+0000 to U+001F as `\b \t \n
//   \f \r` or `\u00hh` in lower case, everything else literal UTF-8;
// - §3.2.2.3 numbers: the ECMAScript Number.prototype.toString spelling of
//   the IEEE 754 double the number denotes
//   (https://tc39.es/ecma262/#sec-numeric-types-number-tostring); NaN and
//   the infinities are refused;
// - §3.2.3 object members sorted by the UTF-16 code units of their names.
//
// A string holding an unpaired surrogate is refused: RFC 8785 works on
// Unicode code points, which an unpaired surrogate does not denote.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Metacraft.ScopedCredentials;

/// <summary>A value RFC 8785 cannot canonicalize: an unpaired surrogate, or
/// a number that is not finite.</summary>
public sealed class JcsException : Exception
{
    /// <summary>Creates the exception.</summary>
    public JcsException(string message)
        : base(message)
    {
    }
}

/// <summary>RFC 8785 JSON canonicalization.</summary>
public static class Jcs
{
    /// <summary>The RFC 8785 serialization of a JSON document given as
    /// text.</summary>
    /// <exception cref="JcsException">The value cannot be canonicalized or
    /// is not JSON.</exception>
    public static string Canonicalize(string json)
    {
        JValue v;
        try
        {
            v = JValue.Parse(json);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or ArgumentException)
        {
            throw new JcsException("not JSON: " + e.Message);
        }

        return Canonicalize(v);
    }

    internal static string Canonicalize(JValue v)
    {
        var sb = new StringBuilder();
        Append(sb, v);
        return sb.ToString();
    }

    /// <summary>ECMAScript Number::toString(x) for a finite double: the
    /// shortest digit string that round-trips, laid out by the ECMAScript
    /// rules for where the decimal point and the exponent go.</summary>
    /// <exception cref="JcsException">NaN or an infinity.</exception>
    public static string EsNumber(double x)
    {
        if (double.IsNaN(x) || double.IsInfinity(x))
        {
            throw new JcsException("RFC 8785 refuses NaN and the infinities");
        }

        if (x == 0.0)
        {
            return "0"; // -0 too (ECMA-262: "If x is -0, return "0"").
        }

        if (x < 0.0)
        {
            return "-" + EsNumber(-x);
        }

        // .NET's "R" is the shortest round-trip spelling ("1E+21", "1E-06",
        // "100", "0.5"). Decompose it into digits and an exponent.
        var r = x.ToString("R", CultureInfo.InvariantCulture);
        var mant = r;
        var exp10 = 0;
        var ePos = r.IndexOfAny(['e', 'E']);
        if (ePos >= 0)
        {
            mant = r[..ePos];
            exp10 = int.Parse(r[(ePos + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }

        var digits = new StringBuilder();
        var pointPos = -1;
        foreach (var c in mant)
        {
            if (c == '.')
            {
                pointPos = digits.Length;
            }
            else
            {
                digits.Append(c);
            }
        }

        if (pointPos < 0)
        {
            pointPos = digits.Length;
        }

        var d = digits.ToString();
        var lead = 0;
        while (lead < d.Length - 1 && d[lead] == '0')
        {
            lead++;
        }

        d = d[lead..];
        pointPos -= lead;
        var trail = d.Length;
        while (trail > 1 && d[trail - 1] == '0')
        {
            trail--;
        }

        d = d[..trail];

        // ECMA-262 names: k digits, value = 0.d1d2..dk * 10^n.
        var k = d.Length;
        var n = pointPos + exp10;
        if (k <= n && n <= 21)
        {
            return d + new string('0', n - k);
        }

        if (0 < n && n <= 21)
        {
            return d[..n] + "." + d[n..];
        }

        if (-6 < n && n <= 0)
        {
            return "0." + new string('0', -n) + d;
        }

        var e = n - 1;
        var sign = e < 0 ? "-" : "+";
        var magnitude = Math.Abs(e).ToString(CultureInfo.InvariantCulture);
        return k == 1 ? d + "e" + sign + magnitude : d[..1] + "." + d[1..] + "e" + sign + magnitude;
    }

    private static void Append(StringBuilder o, JValue n)
    {
        switch (n.Kind)
        {
            case JKind.Null:
                o.Append("null");
                break;
            case JKind.Bool:
                o.Append(n.BoolValue ? "true" : "false");
                break;
            case JKind.Int:
                // A JSON number is an IEEE 754 double under RFC 8785; an integer
                // inside the exactly representable range keeps its decimal
                // spelling. Compared without Math.Abs, which overflows on the
                // lowest long.
                var i = n.IntValue;
                if (i >= -(1L << 53) && i <= 1L << 53)
                {
                    o.Append(i.ToString(CultureInfo.InvariantCulture));
                }
                else
                {
                    o.Append(EsNumber(i));
                }

                break;
            case JKind.Float:
                o.Append(EsNumber(n.FloatValue));
                break;
            case JKind.OutOfRangeInteger:
                o.Append(EsNumber(double.Parse(n.Str, NumberStyles.Float, CultureInfo.InvariantCulture)));
                break;
            case JKind.String:
                AppendString(o, n.Str);
                break;
            case JKind.Array:
                o.Append('[');
                for (var j = 0; j < n.Items.Count; j++)
                {
                    if (j > 0)
                    {
                        o.Append(',');
                    }

                    Append(o, n.Items[j]);
                }

                o.Append(']');
                break;
            default:
                var members = new List<KeyValuePair<string, JValue>>(n.Members);

                // UTF-16 code units: exactly what an ordinal comparison of
                // .NET strings compares.
                members.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
                o.Append('{');
                for (var j = 0; j < members.Count; j++)
                {
                    if (j > 0)
                    {
                        o.Append(',');
                    }

                    AppendString(o, members[j].Key);
                    o.Append(':');
                    Append(o, members[j].Value);
                }

                o.Append('}');
                break;
        }
    }

    private static void AppendString(StringBuilder o, string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i]))
            {
                if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1]))
                {
                    throw new JcsException("a string holds an unpaired surrogate");
                }

                i++;
            }
            else if (char.IsLowSurrogate(s[i]))
            {
                throw new JcsException("a string holds an unpaired surrogate");
            }
        }

        o.Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"':
                    o.Append("\\\"");
                    break;
                case '\\':
                    o.Append("\\\\");
                    break;
                case '\b':
                    o.Append("\\b");
                    break;
                case '\t':
                    o.Append("\\t");
                    break;
                case '\n':
                    o.Append("\\n");
                    break;
                case '\f':
                    o.Append("\\f");
                    break;
                case '\r':
                    o.Append("\\r");
                    break;
                default:
                    if (c < 0x20)
                    {
                        o.Append("\\u00");
                        o.Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        o.Append(c);
                    }

                    break;
            }
        }

        o.Append('"');
    }
}
