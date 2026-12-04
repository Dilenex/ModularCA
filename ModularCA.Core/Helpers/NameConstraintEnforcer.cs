using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Core.Helpers;

/// <summary>
/// Enforces the NameConstraints extension (RFC 5280 §4.2.1.10) of every CA certificate in a
/// certification path on the names of a certificate about to be issued under it, through
/// <see cref="NameConstraintMatching"/> (BouncyCastle's name constraint matcher): the subject DN
/// (when not empty), the subject's emailAddress attributes as rfc822 names, and every subject
/// alternative name.
/// </summary>
/// <remarks>
/// <para>
/// Each CA's constraints are checked on their own. A name inside the permitted subtrees of every
/// CA and outside the excluded subtrees of all of them is exactly a name inside the intersection
/// of the permitted subtrees and outside their union, which is the state RFC 5280 §6.1.4 (g)
/// accumulates, and checking per CA lets a refusal name the CA and the subtree.
/// </para>
/// <para>
/// DNS matching is BouncyCastle's, which is the rule the console and <see cref="NameConstraintRules"/>
/// describe: <c>example.com</c> covers the host and every subdomain, <c>.example.com</c> the
/// subdomains only, on label boundaries, ignoring case.
/// </para>
/// </remarks>
public static class NameConstraintEnforcer
{
    /// <summary>The name constraints one CA certificate of the path carries.</summary>
    /// <param name="CaSubject">The CA certificate's subject, for messages.</param>
    /// <param name="Permitted">Its permitted subtrees; empty when it has none.</param>
    /// <param name="Excluded">Its excluded subtrees; empty when it has none.</param>
    public sealed record CaConstraints(string CaSubject, IReadOnlyList<GeneralSubtree> Permitted, IReadOnlyList<GeneralSubtree> Excluded);

    /// <summary>
    /// The constraints of each certificate in <paramref name="path"/> that carries any, in path order.
    /// </summary>
    /// <exception cref="InvalidOperationException">A certificate carries a NameConstraints extension that cannot be parsed.</exception>
    public static List<CaConstraints> Collect(IEnumerable<X509Certificate> path)
    {
        var result = new List<CaConstraints>();
        foreach (var ca in path)
            if (Read(ca) is { } constraints)
                result.Add(constraints);
        return result;
    }

    /// <summary>
    /// The constraints <paramref name="ca"/> carries, or null when it has no NameConstraints
    /// extension. An extension that cannot be parsed throws: a constraint that cannot be read is
    /// one no certificate can be shown to satisfy, so issuance under it is refused.
    /// </summary>
    /// <exception cref="InvalidOperationException">The extension cannot be parsed.</exception>
    public static CaConstraints? Read(X509Certificate ca)
    {
        var ext = ca.GetExtensionValue(X509Extensions.NameConstraints);
        if (ext == null)
            return null;
        try
        {
            var nc = NameConstraints.GetInstance(X509ExtensionUtilities.FromExtensionValue(ext));
            return new CaConstraints(ca.SubjectDN.ToString(), Subtrees(nc.PermittedSubtreesValue), Subtrees(nc.ExcludedSubtreesValue));
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"The CA certificate '{ca.SubjectDN}' carries a NameConstraints extension that cannot be parsed, so compliance "
                + "cannot be verified. Issuance is refused rather than proceeding unconstrained.", ex);
        }
    }

    /// <summary>One half of a NameConstraints extension as a list; empty when that half is absent.</summary>
    private static List<GeneralSubtree> Subtrees(GeneralSubtrees? subtrees)
        => subtrees == null ? [] : [.. subtrees.GetElements()];

    /// <summary>
    /// Refuses, with a <see cref="CertificatePolicyViolationException"/> carrying
    /// <see cref="ErrorCodes.NameConstraintViolation"/>, a certificate whose subject DN, subject
    /// emailAddress or SAN falls outside the permitted subtrees or inside the excluded subtrees of
    /// any CA in <paramref name="constraints"/>. The message names the offending name, the CA and
    /// the subtrees concerned.
    /// </summary>
    /// <param name="constraints">The constraints of the path, from <see cref="Collect"/>.</param>
    /// <param name="subject">The subject DN of the certificate being issued.</param>
    /// <param name="sans">Its SANs as stored, <c>TYPE:value</c>.</param>
    /// <exception cref="InvalidOperationException">A SAN entry cannot be parsed (<see cref="SanGeneralNames.Parse"/>).</exception>
    public static void Enforce(IReadOnlyList<CaConstraints> constraints, X509Name subject, IEnumerable<string> sans)
    {
        if (constraints.Count == 0)
            return;

        var names = NamesOf(subject, sans);
        foreach (var ca in constraints)
        {
            if (NameConstraintMatching.Violation(ca.CaSubject, ca.Permitted, ca.Excluded, names) is { } message)
                throw Violation(message);
        }
    }

    /// <summary>The names <see cref="Enforce"/> checks: subject DN and its emailAddress values when the subject is not empty, then every SAN.</summary>
    private static List<NameConstraintMatching.SubjectName> NamesOf(X509Name subject, IEnumerable<string> sans)
    {
        var names = NameConstraintMatching.SubjectNamesOf(subject);
        foreach (var entry in sans)
        {
            if (string.IsNullOrWhiteSpace(entry))
                continue;
            var general = SanGeneralNames.Parse(entry, out var type, out var value);
            names.Add(new NameConstraintMatching.SubjectName($"SAN {type}:{value}", general.TagNo, general, null, null));
        }
        return names;
    }

    private static CertificatePolicyViolationException Violation(string message)
        => new([$"[NameConstraints] {message}"], ErrorCodes.NameConstraintViolation);

    /// <summary>A subtree's base in the <c>TYPE:value</c> form signing profiles store it in.</summary>
    public static string Describe(GeneralName name) => NameConstraintMatching.Describe(name);
}
