// The JSON model the library reads every input through.
//
// System.Text.Json's own trees do not keep the two distinctions the
// semantics depend on: whether a number was written as an integer or as a
// floating-point literal (a limit's `max_requests` must be an integer, a
// NumericDate claim may be either, RFC 7519 §2), and which of two members
// with the same name governs. This model keeps both:
//
// - a number literal without `.`, `e` or `E` that fits a 64-bit signed
//   integer is an integer; one that does not fit is an out-of-range integer,
//   which every reader refuses (no claim, limit or digest member can hold
//   one); every other number literal is a double;
// - an object keeps the LAST of two members with the same name, at the
//   position of the first, which is what RFC 7519 §4 permits a JWT parser to
//   do ("use a JSON parser that returns only the lexically last duplicate
//   member name") and what the Nim port's parser does, so both ports read
//   one document the same way.
//
// The model is immutable once built and never shared with a caller.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Metacraft.ScopedCredentials;

/// <summary>The kind of a <see cref="JValue"/>.</summary>
internal enum JKind
{
    Null,
    Bool,
    Int,
    Float,
    OutOfRangeInteger,
    String,
    Array,
    Object,
}

/// <summary>An immutable JSON value that keeps integer literals apart from
/// floating-point ones and resolves duplicate member names last-wins.</summary>
internal sealed class JValue
{
    private static readonly IReadOnlyList<JValue> NoItems = System.Array.Empty<JValue>();
    private static readonly IReadOnlyList<KeyValuePair<string, JValue>> NoMembers =
        System.Array.Empty<KeyValuePair<string, JValue>>();

    private JValue(JKind kind)
    {
        Kind = kind;
        Items = NoItems;
        Members = NoMembers;
        Str = string.Empty;
    }

    public static JValue Null { get; } = new(JKind.Null);

    public JKind Kind { get; }

    public bool BoolValue { get; private init; }

    public long IntValue { get; private init; }

    public double FloatValue { get; private init; }

    /// <summary>The string of a string value, or the literal of an
    /// out-of-range integer.</summary>
    public string Str { get; private init; }

    public IReadOnlyList<JValue> Items { get; private init; }

    /// <summary>The members of an object, in the order of their first
    /// occurrence, each with its last value.</summary>
    public IReadOnlyList<KeyValuePair<string, JValue>> Members { get; private init; }

    public int Count => Kind == JKind.Array ? Items.Count : Members.Count;

    public static JValue FromBool(bool b) => new(JKind.Bool) { BoolValue = b };

    public static JValue FromInt(long i) => new(JKind.Int) { IntValue = i };

    public static JValue FromFloat(double d) => new(JKind.Float) { FloatValue = d };

    public static JValue FromString(string s) => new(JKind.String) { Str = s };

    public static JValue FromArray(IEnumerable<JValue> items) =>
        new(JKind.Array) { Items = new List<JValue>(items) };

    public static JValue FromStrings(IEnumerable<string> items)
    {
        var list = new List<JValue>();
        foreach (var s in items)
        {
            list.Add(FromString(s));
        }

        return new JValue(JKind.Array) { Items = list };
    }

    /// <summary>An object from members; a repeated name keeps its last
    /// value at its first position.</summary>
    public static JValue FromMembers(IEnumerable<KeyValuePair<string, JValue>> members)
    {
        var list = new List<KeyValuePair<string, JValue>>();
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var m in members)
        {
            if (index.TryGetValue(m.Key, out var at))
            {
                list[at] = m;
            }
            else
            {
                index[m.Key] = list.Count;
                list.Add(m);
            }
        }

        return new JValue(JKind.Object) { Members = list };
    }

    /// <summary>Parses JSON text. Throws <see cref="JsonException"/> on text
    /// that is not one JSON value.</summary>
    public static JValue Parse(string text)
    {
        using var doc = JsonDocument.Parse(text, DocumentOptions);
        return FromElement(doc.RootElement);
    }

    /// <summary>Parses UTF-8 JSON bytes. Throws <see cref="JsonException"/>
    /// on bytes that are not one JSON value.</summary>
    public static JValue Parse(ReadOnlyMemory<byte> utf8)
    {
        using var doc = JsonDocument.Parse(utf8, DocumentOptions);
        return FromElement(doc.RootElement);
    }

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 64,
    };

    public static JValue FromElement(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Null:
                return Null;
            case JsonValueKind.True:
                return FromBool(true);
            case JsonValueKind.False:
                return FromBool(false);
            case JsonValueKind.String:
                return FromString(e.GetString()!);
            case JsonValueKind.Number:
                return FromNumberLiteral(e.GetRawText());
            case JsonValueKind.Array:
                {
                    var items = new List<JValue>();
                    foreach (var item in e.EnumerateArray())
                    {
                        items.Add(FromElement(item));
                    }

                    return new JValue(JKind.Array) { Items = items };
                }

            case JsonValueKind.Object:
                {
                    var members = new List<KeyValuePair<string, JValue>>();
                    foreach (var p in e.EnumerateObject())
                    {
                        members.Add(new KeyValuePair<string, JValue>(p.Name, FromElement(p.Value)));
                    }

                    return FromMembers(members);
                }

            default:
                throw new JsonException("not a JSON value");
        }
    }

    /// <summary>The model of a <see cref="JsonNode"/> (null is JSON null),
    /// read through its serialization so that a number keeps the literal
    /// it would be written with.</summary>
    public static JValue FromNode(JsonNode? node) =>
        node is null ? Null : Parse(node.ToJsonString());

    private static JValue FromNumberLiteral(string raw)
    {
        if (raw.AsSpan().IndexOfAny(".eE") < 0)
        {
            if (long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var i))
            {
                return FromInt(i);
            }

            return new JValue(JKind.OutOfRangeInteger) { Str = raw };
        }

        // A literal beyond the range of a double reads as an infinity, which
        // every reader of a number refuses.
        return FromFloat(double.Parse(raw, NumberStyles.Float, CultureInfo.InvariantCulture));
    }

    /// <summary>The member <paramref name="name"/> of an object, or null
    /// when absent or when this is not an object.</summary>
    public JValue? Get(string name)
    {
        if (Kind != JKind.Object)
        {
            return null;
        }

        foreach (var m in Members)
        {
            if (string.Equals(m.Key, name, StringComparison.Ordinal))
            {
                return m.Value;
            }
        }

        return null;
    }

    public bool Has(string name) => Get(name) is not null;

    /// <summary>The value as a <see cref="JsonNode"/> (null for JSON null).
    /// An out-of-range integer is written as the double it denotes.</summary>
    public JsonNode? ToNode()
    {
        switch (Kind)
        {
            case JKind.Null:
                return null;
            case JKind.Bool:
                return JsonValue.Create(BoolValue);
            case JKind.Int:
                return JsonValue.Create(IntValue);
            case JKind.Float:
                return JsonValue.Create(FloatValue);
            case JKind.OutOfRangeInteger:
                return JsonValue.Create(double.Parse(Str, NumberStyles.Float, CultureInfo.InvariantCulture));
            case JKind.String:
                return JsonValue.Create(Str);
            case JKind.Array:
                {
                    var a = new JsonArray();
                    foreach (var item in Items)
                    {
                        a.Add(item.ToNode());
                    }

                    return a;
                }

            default:
                {
                    var o = new JsonObject();
                    foreach (var m in Members)
                    {
                        o[m.Key] = m.Value.ToNode();
                    }

                    return o;
                }
        }
    }

    /// <summary>A compact JSON spelling, for diagnostics.</summary>
    public override string ToString()
    {
        var node = ToNode();
        return node is null ? "null" : node.ToJsonString();
    }

    /// <summary>Whether the value is a string; its value in <paramref name="s"/>.</summary>
    public bool TryString(out string s)
    {
        s = Kind == JKind.String ? Str : string.Empty;
        return Kind == JKind.String;
    }

    internal static string Describe(JKind kind) => kind switch
    {
        JKind.Null => "null",
        JKind.Bool => "a boolean",
        JKind.Int => "an integer",
        JKind.Float => "a number",
        JKind.OutOfRangeInteger => "an out-of-range integer",
        JKind.String => "a string",
        JKind.Array => "an array",
        _ => "an object",
    };
}
