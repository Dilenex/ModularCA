using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace ModularCA.Shared.Utils;

/// <summary>
/// How a CA's own service certificates (TSA, OCSP responder, CMP signer) are named: the CA's
/// common name, a space and the role's words. Shared so the main service, which names them, and
/// the signer, which recognizes a CA's own OCSP responder certificate, read the same name.
/// </summary>
public static class InfrastructureNames
{
    /// <summary>The role's words for a CA's delegated OCSP responder certificate.</summary>
    public const string OcspResponderCertType = "OCSP Responder";

    /// <summary>The longest common name a certificate may carry (X.520 ub-common-name).</summary>
    public const int CommonNameLimit = 64;

    /// <summary>
    /// The common name of a service certificate: the CA's common name, a space and
    /// <paramref name="certType"/>. A CA name too long for the two to fit in 64 characters is cut
    /// to what fits, so a CA with a long name still gets its service certificates.
    /// </summary>
    public static string CommonName(string caCommonName, string certType)
    {
        var room = CommonNameLimit - certType.Length - 1;
        if (caCommonName.Length <= room)
            return $"{caCommonName} {certType}";
        if (room <= 0)
            return certType.Length <= CommonNameLimit ? certType : certType[..CommonNameLimit];
        if (char.IsHighSurrogate(caCommonName[room - 1]))
            room--;
        return $"{caCommonName[..room].TrimEnd()} {certType}";
    }

    /// <summary>The first common name in <paramref name="name"/>, or <paramref name="fallback"/> when it has none.</summary>
    public static string FirstCommonName(X509Name name, string fallback)
    {
        var oids = name.GetOidList();
        var values = name.GetValueList();
        for (var i = 0; i < oids.Count; i++)
            if (oids[i] is DerObjectIdentifier oid && oid.Equals(X509Name.CN))
                return values[i]?.ToString() ?? fallback;
        return fallback;
    }
}
