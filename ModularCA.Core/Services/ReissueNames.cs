using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace ModularCA.Core.Services;

/// <summary>
/// Whether a reissue keeps the names of the certificate it replaces: the same subject and the same
/// subject alternative names. Only differences that cannot change what a name identifies are let
/// through; any other difference is a change, so a no-op edit is not a change and a real one is
/// never hidden.
/// </summary>
/// <remarks>
/// <para>
/// The subject is compared as the ordered list of its relative distinguished names, each a set of
/// attributes (its OID and its value): the order of the names counts, the order of attributes
/// inside one multi-valued name does not. Values are compared exactly, except that ASCII letters
/// are compared ignoring case in the attributes whose matching rule ignores case: common name,
/// organization, organizational unit, locality, state, country, street and domain component, and
/// the domain of an email address. Nothing else is folded or normalized: a dotless i, a long s or
/// a Kelvin sign is not its ASCII look-alike, and the local part of an email address and the serial
/// number are compared exactly.
/// </para>
/// <para>
/// Subject alternative names are compared as a set, each keyed from the GeneralName the certificate
/// builder encodes for it (<see cref="SanGeneralNames.Parse"/>: <c>RFC822</c> is <c>EMAIL</c>), so
/// the comparison and the certificate can never read one entry differently. A DNS name is compared
/// as its encoded text, ignoring the case of ASCII letters and a trailing dot. An email address
/// keeps its local part exactly and compares its domain as a DNS name. An IP address is compared by
/// the octets the builder encodes. A URI and a UPN are compared by their encoding. A DNS name, email
/// address or URI with a character outside ASCII (which the builder cannot encode faithfully), and
/// an entry that cannot be read, make the lists differ, so they can only read as changed. Repeating
/// a name changes nothing.
/// </para>
/// </remarks>
public static class ReissueNames
{
    /// <summary>The attribute types whose values are compared ignoring the case of ASCII letters.</summary>
    private static readonly HashSet<string> CaseIgnoringTypes = new(StringComparer.Ordinal)
    {
        X509Name.CN.Id, X509Name.O.Id, X509Name.OU.Id, X509Name.L.Id, X509Name.ST.Id, X509Name.C.Id,
        X509Name.Street.Id, X509Name.DC.Id,
    };

    /// <summary>
    /// Whether <paramref name="newSubject"/> and <paramref name="newSansJson"/> are the names of
    /// <paramref name="predecessor"/>.
    /// </summary>
    /// <param name="predecessor">The certificate the reissue replaces; its encoded certificate is read when stored, its subject text and stored SAN list otherwise.</param>
    /// <param name="newSubject">The subject the replacement would carry.</param>
    /// <param name="newSansJson">The subject alternative names it would carry, a JSON array of <c>TYPE:value</c> strings.</param>
    public static bool Same(Shared.Entities.CertificateEntity predecessor, X509Name newSubject, string? newSansJson)
    {
        ArgumentNullException.ThrowIfNull(predecessor);
        ArgumentNullException.ThrowIfNull(newSubject);
        var oldSubject = SubjectOf(predecessor);
        var oldSans = SansOf(predecessor);
        if (oldSubject == null || oldSans == null)
            return false;
        return SameSubject(oldSubject, newSubject)
            && SameSans(oldSans, RequestProfileEnforcement.ReadSans(newSansJson));
    }

    /// <summary>
    /// The predecessor's subject alternative names as <c>TYPE:value</c> strings: from its encoded
    /// certificate when stored (as <see cref="SubjectOf"/> reads the subject), else from its stored
    /// SAN list. Null when neither reads, a stored list that is not valid JSON included, so the
    /// names can only read as changed, never as none.
    /// </summary>
    private static List<string>? SansOf(Shared.Entities.CertificateEntity certificate)
    {
        try
        {
            if (certificate.RawCertificate is { Length: > 0 } raw)
            {
                var parsed = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(raw);
                var extension = parsed.CertificateStructure.TbsCertificate.Extensions?.GetExtension(X509Extensions.SubjectAlternativeName);
                return extension == null
                    ? []
                    : GeneralNames.GetInstance(extension.GetParsedValue()).GetNames().Select(UpnSanEncoding.Describe).ToList();
            }
        }
        catch (Exception)
        {
            // Read from the stored list below.
        }
        if (string.IsNullOrWhiteSpace(certificate.SubjectAlternativeNamesJson))
            return [];
        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<List<string>>(certificate.SubjectAlternativeNamesJson) is null
                ? null
                : UpnSanEncoding.DeserializeStoredSans(certificate.SubjectAlternativeNamesJson);
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    /// <summary>Whether two subjects carry the same names in the same order (see the remarks of <see cref="ReissueNames"/>).</summary>
    /// <param name="a">One subject.</param>
    /// <param name="b">The other.</param>
    public static bool SameSubject(X509Name a, X509Name b)
    {
        var left = Rdns(a);
        var right = Rdns(b);
        if (left == null || right == null || left.Count != right.Count)
            return false;
        for (var i = 0; i < left.Count; i++)
            if (!left[i].SetEquals(right[i]))
                return false;
        return true;
    }

    /// <summary>Whether two lists of <c>TYPE:value</c> subject alternative names name the same set (see the remarks of <see cref="ReissueNames"/>).</summary>
    /// <param name="a">One list.</param>
    /// <param name="b">The other.</param>
    public static bool SameSans(IEnumerable<string> a, IEnumerable<string> b)
    {
        var left = a.Select(SanKey).ToList();
        var right = b.Select(SanKey).ToList();
        if (left.Contains(null) || right.Contains(null))
            return false;
        return left.ToHashSet(StringComparer.Ordinal).SetEquals(right!);
    }

    /// <summary>The predecessor's subject: from its encoded certificate when stored, else from its subject text; null when neither reads.</summary>
    private static X509Name? SubjectOf(Shared.Entities.CertificateEntity certificate)
    {
        try
        {
            if (certificate.RawCertificate is { Length: > 0 } raw)
                return new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(raw).SubjectDN;
        }
        catch (Exception)
        {
            // Read from the subject text below.
        }
        try
        {
            return new X509Name(certificate.SubjectDN ?? string.Empty);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The relative distinguished names of <paramref name="name"/> in order, each as its set of attribute keys; null when it cannot be read.</summary>
    private static List<HashSet<string>>? Rdns(X509Name name)
    {
        try
        {
            var result = new List<HashSet<string>>();
            foreach (var rdn in Asn1Sequence.GetInstance(name.ToAsn1Object()))
            {
                var attributes = new HashSet<string>(StringComparer.Ordinal);
                foreach (var element in Asn1Set.GetInstance(rdn))
                {
                    var attribute = Asn1Sequence.GetInstance(element);
                    var type = DerObjectIdentifier.GetInstance(attribute[0]).Id;
                    var encodable = attribute[1].ToAsn1Object();
                    var value = encodable is IAsn1String text && encodable is not DerUniversalString
                        ? text.GetString()
                        : "#" + Convert.ToHexString(encodable.GetEncoded());
                    attributes.Add(type + "=" + FoldValue(type, value));
                }
                result.Add(attributes);
            }
            return result;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string FoldValue(string type, string value)
    {
        if (CaseIgnoringTypes.Contains(type))
            return AsciiLower(value);
        if (type == X509Name.EmailAddress.Id)
            return EmailKey(value) ?? "?" + value;
        return value;
    }

    /// <summary>
    /// One subject alternative name as a comparable key, read from the GeneralName
    /// <see cref="SanGeneralNames.Parse"/> builds for it: the octets for an IP address, the text
    /// for a DNS name or email address, the encoding for any other type. Null when the entry cannot
    /// be read, or when its text holds a character outside ASCII that the encoding cannot carry.
    /// </summary>
    internal static string? SanKey(string entry)
    {
        try
        {
            var name = SanGeneralNames.Parse(entry, out var type, out var value);
            var key = type switch
            {
                "IP" => Convert.ToHexString(Asn1OctetString.GetInstance(name.Name).GetOctets()),
                "DNS" => value.All(char.IsAscii) ? DnsKey(EncodedText(name)) : null,
                "EMAIL" => value.All(char.IsAscii) ? EmailKey(EncodedText(name)) : null,
                "URI" => value.All(char.IsAscii) ? Convert.ToHexString(name.GetEncoded()) : null,
                _ => Convert.ToHexString(name.GetEncoded()),
            };
            return key == null ? null : type + ":" + key;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The text a DNS name or email GeneralName carries, as encoded.</summary>
    private static string EncodedText(GeneralName name) => ((IAsn1String)name.Name).GetString();

    /// <summary>
    /// An ASCII DNS name with ASCII letters in lower case and no trailing dot; a wildcard's first
    /// label is kept. Null when the name is empty or holds a character outside ASCII, so a name the
    /// certificate cannot carry as given is never read as the same name.
    /// </summary>
    private static string? DnsKey(string name)
    {
        var host = name.EndsWith('.') ? name[..^1] : name;
        var wildcard = host.StartsWith("*.", StringComparison.Ordinal);
        if (wildcard)
            host = host[2..];
        if (host.Length == 0 || !host.All(char.IsAscii))
            return null;
        return (wildcard ? "*." : string.Empty) + AsciiLower(host);
    }

    /// <summary>An email address with its local part as given and its domain as a DNS name (<see cref="DnsKey"/>); null when the domain does not read.</summary>
    private static string? EmailKey(string address)
    {
        var at = address.LastIndexOf('@');
        if (at < 0)
            return null;
        return DnsKey(address[(at + 1)..]) is string domain ? address[..(at + 1)] + domain : null;
    }

    /// <summary><paramref name="value"/> with the ASCII letters A to Z in lower case and every other character as it is.</summary>
    private static string AsciiLower(string value)
        => string.Create(value.Length, value, static (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                var c = source[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
            }
        });
}
