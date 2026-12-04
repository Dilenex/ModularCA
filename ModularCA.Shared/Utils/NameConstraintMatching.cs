using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkix;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Whether a certificate's names fall inside the permitted subtrees and outside the excluded
/// subtrees of one CA's NameConstraints extension (RFC 5280 §4.2.1.10), through BouncyCastle's
/// <see cref="PkixNameConstraintValidator"/>. The one matcher of the product: issuance
/// (<c>NameConstraintEnforcer</c>) asks it before a certificate is signed, and the managed path
/// validator (<c>ManagedChainValidator</c>) asks it of a certificate that is presented.
/// </summary>
/// <remarks>
/// DNS matching is BouncyCastle's, which is the rule the console and <see cref="NameConstraintRules"/>
/// describe: <c>example.com</c> covers the host and every subdomain, <c>.example.com</c> the
/// subdomains only, on label boundaries, ignoring case.
/// </remarks>
public static class NameConstraintMatching
{
    /// <summary>One name of a certificate, in the form its check takes.</summary>
    /// <param name="Label">The name as a message gives it.</param>
    /// <param name="Tag">The GeneralName tag the name is checked as.</param>
    /// <param name="General">A subject alternative name; null for the subject DN and its emailAddress values.</param>
    /// <param name="Dn">The subject DN; null otherwise.</param>
    /// <param name="SubjectEmail">An emailAddress value of the subject DN; null otherwise.</param>
    public sealed record SubjectName(string Label, int Tag, GeneralName? General, Asn1Sequence? Dn, string? SubjectEmail);

    /// <summary>
    /// The names of <paramref name="subject"/> that are checked: the subject DN and its
    /// emailAddress values as rfc822 names, when the subject is not empty.
    /// </summary>
    public static List<SubjectName> SubjectNamesOf(X509Name subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        var names = new List<SubjectName>();
        var dn = Asn1Sequence.GetInstance(subject.ToAsn1Object());
        if (dn.Count > 0)
        {
            names.Add(new SubjectName($"Subject DN '{subject}'", GeneralName.DirectoryName, null, dn, null));
            foreach (var email in subject.GetValueList(X509Name.EmailAddress))
                names.Add(new SubjectName($"Subject emailAddress '{email}'", GeneralName.Rfc822Name, null, null, email));
        }
        return names;
    }

    /// <summary>
    /// Why <paramref name="names"/> do not satisfy one CA's constraints, as a sentence naming the
    /// offending name, the CA and the subtrees concerned; null when every name is inside the
    /// permitted subtrees of its type and outside the excluded ones.
    /// </summary>
    /// <param name="caSubject">The CA certificate's subject, for the message.</param>
    /// <param name="permitted">Its permitted subtrees; empty when it has none.</param>
    /// <param name="excluded">Its excluded subtrees; empty when it has none.</param>
    /// <param name="names">The names of the certificate under the CA.</param>
    public static string? Violation(
        string caSubject, IReadOnlyList<GeneralSubtree> permitted, IReadOnlyList<GeneralSubtree> excluded, IReadOnlyList<SubjectName> names)
    {
        ArgumentNullException.ThrowIfNull(permitted);
        ArgumentNullException.ThrowIfNull(excluded);
        ArgumentNullException.ThrowIfNull(names);
        var validator = Validator(permitted, excluded);
        foreach (var name in names)
        {
            if (!Passes(() => CheckPermitted(validator, name)))
            {
                var subtrees = permitted.Where(s => s.Base.TagNo == name.Tag).Select(s => Describe(s.Base));
                return $"{name.Label} is not within the permitted {TypeLabel(name.Tag)} subtrees "
                    + $"[{string.Join(", ", subtrees)}] of CA '{caSubject}'.";
            }
            if (!Passes(() => CheckExcluded(validator, name)))
            {
                var culprit = excluded.Where(s => s.Base.TagNo == name.Tag)
                    .FirstOrDefault(s => !Passes(() => CheckExcluded(Validator([], [s]), name)));
                return $"{name.Label} falls within the excluded subtree "
                    + $"{(culprit != null ? Describe(culprit.Base) : TypeLabel(name.Tag))} of CA '{caSubject}'.";
            }
        }
        return null;
    }

    private static PkixNameConstraintValidator Validator(IReadOnlyList<GeneralSubtree> permitted, IReadOnlyList<GeneralSubtree> excluded)
    {
        var validator = new PkixNameConstraintValidator();
        if (permitted.Count > 0)
            validator.IntersectPermittedSubtree(new DerSequence(permitted.ToArray<Asn1Encodable>()));
        foreach (var subtree in excluded)
            validator.AddExcludedSubtree(subtree);
        return validator;
    }

    private static void CheckPermitted(PkixNameConstraintValidator validator, SubjectName name)
    {
        if (name.Dn != null) validator.CheckPermittedDN(name.Dn);
        else if (name.SubjectEmail != null) validator.CheckPermittedEmail(name.SubjectEmail);
        else validator.CheckPermittedName(name.General!);
    }

    private static void CheckExcluded(PkixNameConstraintValidator validator, SubjectName name)
    {
        if (name.Dn != null) validator.CheckExcludedDN(name.Dn);
        else if (name.SubjectEmail != null) validator.CheckExcludedEmail(name.SubjectEmail);
        else validator.CheckExcludedName(name.General!);
    }

    private static bool Passes(Action check)
    {
        try
        {
            check();
            return true;
        }
        catch (PkixNameConstraintValidatorException)
        {
            return false;
        }
    }

    /// <summary>The short name of a GeneralName type, as messages and stored subtrees give it.</summary>
    public static string TypeLabel(int tag) => tag switch
    {
        GeneralName.DnsName => "DNS",
        GeneralName.IPAddress => "IP",
        GeneralName.Rfc822Name => "EMAIL",
        GeneralName.UniformResourceIdentifier => "URI",
        GeneralName.DirectoryName => "DN",
        GeneralName.OtherName => "otherName",
        _ => $"[{tag}]",
    };

    /// <summary>A subtree's base in the <c>TYPE:value</c> form signing profiles store it in.</summary>
    public static string Describe(GeneralName name) => name.TagNo switch
    {
        GeneralName.DirectoryName => $"DN:{X509Name.GetInstance(name.Name)}",
        GeneralName.IPAddress when name.Name is Asn1OctetString octets => $"IP:{IpRange(octets.GetOctets())}",
        _ => $"{TypeLabel(name.TagNo)}:{name.Name}",
    };

    /// <summary>An IP subtree's address and mask as <c>address/prefix</c>, or <c>address/mask</c> when the mask is not contiguous.</summary>
    private static string IpRange(byte[] octets)
    {
        if (octets.Length is not (8 or 32))
            return Convert.ToHexString(octets);
        var half = octets.Length / 2;
        var address = new System.Net.IPAddress(octets[..half]);
        var mask = octets[half..];
        var prefix = 0;
        var ended = false;
        foreach (var b in mask)
            for (var bit = 7; bit >= 0; bit--)
            {
                var set = ((b >> bit) & 1) == 1;
                if (set && ended)
                    return $"{address}/{new System.Net.IPAddress(mask)}";
                if (set) prefix++;
                else ended = true;
            }
        return $"{address}/{prefix}";
    }
}
