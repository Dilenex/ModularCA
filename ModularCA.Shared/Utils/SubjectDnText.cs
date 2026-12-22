using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace ModularCA.Shared.Utils;

/// <summary>
/// A certificate subject as text, written and read the way BouncyCastle's parser
/// (<c>new X509Name(string)</c>, which CSR generation and issuance use) reads it. Subjects are
/// passed around as text (setup's pending console subject, request rows, the request profile
/// check), and joining values unescaped broke on a value with <c>,</c> or <c>+</c>, or one that
/// starts with <c>#</c>, and silently dropped <c>"</c> and <c>\</c>.
/// <para>
/// <see cref="Write(IEnumerable{KeyValuePair{string, string}})"/> escapes each value with
/// backslashes so the parser gives back exactly that value; a value with no special character is
/// written as it is, so the text, and the certificate made from it, are what they were.
/// <see cref="Read"/> reads the same escapes, the quoted form (<c>O="Example, Inc."</c>) that
/// setup wrote before, hex escapes, and multi-valued RDNs, as the parser does.
/// </para>
/// </summary>
public static class SubjectDnText
{
    /// <summary>
    /// The subject <paramref name="attributes"/> make, in their order, each as
    /// <c>TYPE=value</c> joined by commas, every value escaped (<see cref="EscapeValue"/>). Types
    /// are written as given; empty values are written empty, so callers leave out what they do
    /// not want.
    /// </summary>
    /// <param name="attributes">Attribute type (<c>CN</c>, <c>O</c>, an OID) and value pairs.</param>
    public static string Write(IEnumerable<KeyValuePair<string, string>> attributes)
        => string.Join(",", attributes.Select(a => $"{a.Key}={EscapeValue(a.Value ?? string.Empty)}"));

    /// <summary><see cref="Write(IEnumerable{KeyValuePair{string, string}})"/> for attribute and value tuples.</summary>
    /// <param name="attributes">Attribute type and value pairs, in subject order.</param>
    public static string Write(params (string Type, string Value)[] attributes)
        => Write(attributes.Select(a => new KeyValuePair<string, string>(a.Type, a.Value)));

    /// <summary>
    /// <paramref name="value"/> escaped so BouncyCastle's parser and its default value converter
    /// give back exactly <paramref name="value"/>: a backslash before each of <c>, + " \ &lt; &gt; ; =</c>,
    /// before a leading <c>#</c> (else read as hex-encoded DER), and before each leading and
    /// trailing blank character, a space, tab or no-break space among them (else trimmed, which
    /// would leave a following <c>#</c> leading). A value that starts with a backslash gets one
    /// more, which the converter drops. Every other character, non-ASCII letters included, is
    /// written as it is.
    /// </summary>
    /// <param name="value">The value as the certificate is to hold it.</param>
    public static string EscapeValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0)
            return value;
        var text = value[0] == '\\' ? "\\" + value : value;
        var first = 0;
        while (first < text.Length && char.IsWhiteSpace(text[first])) first++;
        var last = text.Length - 1;
        while (last >= 0 && char.IsWhiteSpace(text[last])) last--;

        var sb = new StringBuilder(text.Length + 8);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '='
                || (c == '#' && i == 0)
                || (char.IsWhiteSpace(c) && (i < first || i > last)))
                sb.Append('\\');
            sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>
    /// The attributes of <paramref name="subject"/> in order, each type as written (trimmed) and
    /// each value as BouncyCastle's parser and default converter would encode it: escapes and
    /// hex escapes resolved, quotes removed, unescaped spaces at either end trimmed, one leading
    /// backslash dropped, and a hex-encoded value (<c>#04...</c>) decoded when it holds a string.
    /// Unlike the parser it never throws: text it cannot read is skipped, as the reader this
    /// replaced skipped it, and in text written before values were escaped, a <c>+</c> not
    /// followed by an attribute type stays part of the value (<c>O=A+B Corp</c> reads as
    /// <c>A+B Corp</c>). Empty for null or blank text.
    /// </summary>
    /// <param name="subject">The subject as text.</param>
    public static List<KeyValuePair<string, string>> Read(string? subject)
    {
        var result = new List<KeyValuePair<string, string>>();
        if (string.IsNullOrWhiteSpace(subject))
            return result;

        foreach (var rdn in Split(subject, ','))
        {
            var entries = new List<(string Type, string Raw)>();
            foreach (var part in Split(rdn, '+'))
            {
                var eq = IndexOfUnescaped(part, '=');
                var type = eq > 0 ? part[..eq].Trim() : string.Empty;
                if (IsAttributeType(type))
                    entries.Add((type, part[(eq + 1)..]));
                else if (entries.Count > 0)
                    entries[^1] = (entries[^1].Type, entries[^1].Raw + "+" + part);
            }
            foreach (var (type, raw) in entries)
                result.Add(new(type, Converted(Unescape(raw))));
        }
        return result;
    }

    /// <summary>
    /// <see cref="Read"/> as a case-insensitive dictionary keyed by the type in upper case; a type
    /// given more than once keeps its last value.
    /// </summary>
    /// <param name="subject">The subject as text.</param>
    public static Dictionary<string, string> ReadByType(string? subject)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (type, value) in Read(subject))
            result[type.ToUpperInvariant()] = value;
        return result;
    }

    /// <summary>
    /// The values of <paramref name="name"/> as its DER encoding holds them, in order, each with
    /// its attribute type: the string of each string value, and <c>#</c> and the hex of the DER of
    /// any other. Encoding runs BouncyCastle's value converter, so a value it cannot encode throws here.
    /// </summary>
    /// <param name="name">The name.</param>
    public static List<KeyValuePair<DerObjectIdentifier, string>> EncodedValues(X509Name name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var result = new List<KeyValuePair<DerObjectIdentifier, string>>();
        foreach (var rdn in Asn1Sequence.GetInstance(name.ToAsn1Object()))
        {
            foreach (var element in Asn1Set.GetInstance(rdn))
            {
                var attribute = Asn1Sequence.GetInstance(element);
                var type = DerObjectIdentifier.GetInstance(attribute[0]);
                var encodable = attribute[1].ToAsn1Object();
                var value = encodable is IAsn1String text && encodable is not DerUniversalString
                    ? text.GetString()
                    : "#" + Org.BouncyCastle.Utilities.Encoders.Hex.ToHexString(encodable.GetEncoded());
                result.Add(new(type, value));
            }
        }
        return result;
    }

    /// <summary>
    /// The attributes of <paramref name="name"/> in order, each named by BouncyCastle's symbol
    /// (<c>CN</c>, <c>O</c>, <c>ST</c>; the OID when it has none), with its value as encoded
    /// (<see cref="EncodedValues"/>).
    /// </summary>
    /// <param name="name">The name.</param>
    public static List<KeyValuePair<string, string>> FieldsOf(X509Name name)
        => EncodedValues(name)
            .Select(a => new KeyValuePair<string, string>(
                X509Name.DefaultSymbols.TryGetValue(a.Key, out var symbol) ? symbol : a.Key.Id, a.Value))
            .ToList();

    /// <summary>
    /// The attributes of <paramref name="name"/> whose text holds characters outside ASCII that its
    /// encoding does not: a country, a serial number, an email address and a domain component are
    /// written as ASCII-only strings, with '?' for each other character. Each is given with the text
    /// it was to hold. Empty when every value is carried as given, as in a name read from its encoding.
    /// Each value is compared within its own relative name, never with a twin elsewhere in the name.
    /// Encoding a relative name with more than one attribute sorts them, so there a value counts as
    /// lost when its ASCII-only form is present and its text is not present once for each time it was
    /// given, or may come from a hex-encoded twin.
    /// </summary>
    /// <param name="name">The name.</param>
    public static List<KeyValuePair<DerObjectIdentifier, string>> NotCarried(X509Name name)
    {
        var types = name.GetOidList();
        var values = name.GetValueList();
        var lost = new List<KeyValuePair<DerObjectIdentifier, string>>();
        if (values.All(v => (v ?? string.Empty).All(char.IsAscii)))
            return lost;
        var encoded = EncodedValues(name);
        var start = 0;
        foreach (var rdn in Asn1Sequence.GetInstance(name.ToAsn1Object()))
        {
            var end = start + Asn1Set.GetInstance(rdn).Count;
            for (var i = start; i < end; i++)
            {
                // A value outside ASCII is never hex-encoded DER, so a leading '#' is text here.
                var given = values[i] ?? string.Empty;
                if (given.All(char.IsAscii))
                    continue;
                var twins = Enumerable.Range(start, end - start).Where(j => types[j].Equals(types[i])).ToList();
                var carried = encoded.Skip(start).Take(end - start).Where(a => a.Key.Equals(types[i])).Select(a => a.Value).ToList();
                var text = given.StartsWith('\\') && !carried.Contains(given) ? given[1..] : given;
                var present = carried.Count(v => v == text);
                var asciiOnly = Encoding.ASCII.GetString(Encoding.ASCII.GetBytes(text));
                if (present == 0 || (carried.Contains(asciiOnly)
                    && (present < twins.Count(j => values[j] == given) || twins.Any(j => values[j].StartsWith('#')))))
                    lost.Add(new(types[i], text));
            }
            start = end;
        }
        return lost;
    }

    /// <summary>
    /// Whether <paramref name="exception"/> is how BouncyCastle refuses a name it cannot parse or
    /// encode. Its converter throws a bare <see cref="Exception"/> for a value written with '#' that
    /// is not the hex of a DER value.
    /// </summary>
    /// <param name="exception">What parsing or encoding the name threw.</param>
    public static bool IsNameRefusal(Exception exception)
        => exception is ArgumentException or InvalidOperationException or FormatException or IOException
            || exception.GetType() == typeof(Exception);

    /// <summary>
    /// Why a subject attribute <paramref name="type"/> with <paramref name="value"/>, written by
    /// <see cref="Write(ValueTuple{string, string}[])"/>, would not reach a certificate as given
    /// through BouncyCastle's parser and converter, or null when it would: the parser refuses it
    /// (an unknown type, a common name over 64 characters), or what it encodes differs.
    /// </summary>
    /// <param name="type">The attribute type, such as <c>O</c>.</param>
    /// <param name="value">The value.</param>
    public static string? WhyNotCarried(string type, string value)
    {
        ArgumentNullException.ThrowIfNull(type);
        ArgumentNullException.ThrowIfNull(value);
        try
        {
            var encoded = EncodedValues(new X509Name(Write((type, value))));
            if (encoded.Count != 1)
                return $"it reads back as {encoded.Count} attributes";
            if (!string.Equals(encoded[0].Value, value, StringComparison.Ordinal))
                return $"it reads back as '{encoded[0].Value}'";
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// <paramref name="value"/> as BouncyCastle's default converter takes it in
    /// <c>new X509Name(oids, values)</c>, so that the name encodes <paramref name="value"/>: a value
    /// that starts with <c>#</c> or <c>\</c> gets a leading backslash, which the converter drops,
    /// and is otherwise unchanged. The converter reads a leading <c>#</c> as hex-encoded DER and
    /// drops a leading backslash. (BouncyCastle 2.7's <c>GetValueList</c> gives a leading <c>#</c>
    /// back without the backslash, so its values are not all in this form.)
    /// </summary>
    /// <param name="value">The value as the certificate is to hold it.</param>
    public static string AsConverterInput(string value)
        => value.Length > 0 && value[0] is '#' or '\\' ? "\\" + value : value;

    /// <summary>
    /// Splits <paramref name="text"/> at each <paramref name="separator"/> that is neither escaped
    /// nor inside quotes, as BouncyCastle's <c>X509NameTokenizer</c> does, except that a dangling
    /// escape or quote ends the last part instead of throwing. Blank parts are left out.
    /// </summary>
    private static List<string> Split(string text, char separator)
    {
        var parts = new List<string>();
        var start = 0;
        bool quoted = false, escaped = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (escaped) escaped = false;
            else if (c == '"') quoted = !quoted;
            else if (quoted) { }
            else if (c == '\\') escaped = true;
            else if (c == separator)
            {
                parts.Add(text[start..i]);
                start = i + 1;
            }
        }
        parts.Add(text[start..]);
        return parts.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
    }

    /// <summary>The index of the first <paramref name="target"/> in <paramref name="text"/> that is neither escaped nor quoted; -1 when none.</summary>
    private static int IndexOfUnescaped(string text, char target)
    {
        bool quoted = false, escaped = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (escaped) escaped = false;
            else if (c == '"') quoted = !quoted;
            else if (quoted) { }
            else if (c == '\\') escaped = true;
            else if (c == target) return i;
        }
        return -1;
    }

    /// <summary>Whether <paramref name="type"/> is an attribute type as a subject writes one: a name (<c>CN</c>, <c>emailAddress</c>) or an OID, with or without <c>OID.</c>.</summary>
    private static bool IsAttributeType(string type)
    {
        if (type.Length == 0)
            return false;
        var oid = type.StartsWith("OID.", StringComparison.OrdinalIgnoreCase) ? type[4..] : type;
        if (oid.Length > 0 && char.IsAsciiDigit(oid[0]))
            return oid.All(c => char.IsAsciiDigit(c) || c == '.');
        return char.IsAsciiLetter(type[0]) && type.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');
    }

    /// <summary>
    /// A value's text with its escapes and quotes resolved, as BouncyCastle's
    /// <c>IetfUtilities.Unescape</c> does it, step for step: an escaped character is kept, two
    /// escaped hex digits are one character, quotes toggle and are dropped (a backslash inside
    /// them is literal), unescaped spaces at the start are dropped and at the end trimmed, and a
    /// leading <c>\#</c> is kept for the converter. Text with no backslash or quote is trimmed.
    /// </summary>
    private static string Unescape(string text)
    {
        if (text.Length < 1)
            return text;
        if (text.IndexOf('\\') < 0 && text.IndexOf('"') < 0)
            return text.Trim();

        bool escaped = false, quoted = false;
        var buf = new StringBuilder(text.Length);
        var start = 0;
        if (text[0] == '\\' && text.Length > 1 && text[1] == '#')
        {
            start = 2;
            buf.Append("\\#");
        }

        var nonWhiteSpaceEncountered = false;
        var lastEscaped = 0;
        var hex1 = (char)0;
        for (var i = start; i != text.Length; i++)
        {
            var c = text[i];
            if (c != ' ')
                nonWhiteSpaceEncountered = true;

            if (c == '"')
            {
                if (!escaped) quoted = !quoted;
                else buf.Append(c);
                escaped = false;
            }
            else if (c == '\\' && !(escaped || quoted))
            {
                escaped = true;
                lastEscaped = buf.Length;
            }
            else
            {
                if (c == ' ' && !escaped && !nonWhiteSpaceEncountered)
                    continue;
                if (escaped && char.IsAsciiHexDigit(c))
                {
                    if (hex1 != 0)
                    {
                        buf.Append((char)(Convert.ToInt32(hex1.ToString(), 16) * 16 + Convert.ToInt32(c.ToString(), 16)));
                        escaped = false;
                        hex1 = (char)0;
                        continue;
                    }
                    hex1 = c;
                    continue;
                }
                buf.Append(c);
                escaped = false;
            }
        }

        if (buf.Length > 0)
        {
            while (buf.Length > 0 && buf[^1] == ' ' && lastEscaped != buf.Length - 1)
                buf.Length--;
        }
        return buf.ToString();
    }

    /// <summary>
    /// A value as BouncyCastle's default converter encodes it: one that starts with <c>#</c> is
    /// hex-encoded DER, read here as its string when it holds one (kept as written otherwise); one
    /// that starts with a backslash loses it.
    /// </summary>
    private static string Converted(string value)
    {
        if (value.Length > 0 && value[0] == '#')
        {
            try
            {
                var decoded = Asn1Object.FromByteArray(Org.BouncyCastle.Utilities.Encoders.Hex.Decode(value[1..]));
                return decoded is IAsn1String text && decoded is not DerUniversalString ? text.GetString() : value;
            }
            catch (Exception ex) when (ex is IOException or FormatException or ArgumentException or InvalidOperationException)
            {
                return value;
            }
        }
        return value.Length > 0 && value[0] == '\\' ? value[1..] : value;
    }
}
