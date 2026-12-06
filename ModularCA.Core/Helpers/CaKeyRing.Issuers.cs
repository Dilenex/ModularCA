using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Helpers;

/// <summary>
/// The certificates of a CA that a certificate it issued may name as its issuer, over every key
/// it has had: what the journal's certificate merge and the adoption of a supplied certificate
/// verify a certificate against.
/// </summary>
public static partial class CaKeyRing
{
    /// <summary>A CA certificate a certificate of the CA may name as its issuer.</summary>
    /// <param name="Id">Its certificate row.</param>
    /// <param name="Certificate">The certificate.</param>
    /// <param name="CertHash">The SHA-256 of its DER, lower-case hex.</param>
    /// <param name="KeyHash">The SHA-256 of its SubjectPublicKeyInfo, lower-case hex: the key's <c>KeyId</c>.</param>
    /// <param name="Primary">Whether the CA signs under it: not a link or cross-certificate (<see cref="CaCertificateEntity.KindPrimary"/>, or a certificate the history does not list).</param>
    /// <param name="Current">Whether it is the certificate the CA row names.</param>
    public sealed record CaIssuer(Guid Id, X509Certificate Certificate, string CertHash, string KeyHash, bool Primary, bool Current);

    /// <summary>
    /// Every certificate of CA <paramref name="caId"/> a certificate it issued may name: its
    /// current certificate <paramref name="currentId"/>, those its history lists (renewals,
    /// earlier key generations, links and cross-certificates), and those over the current key the
    /// history does not list yet. A row that does not parse is left out.
    /// </summary>
    /// <param name="db">The context to read through.</param>
    /// <param name="caId">The CA.</param>
    /// <param name="currentId">The certificate its row names.</param>
    /// <param name="ct">Cancellation.</param>
    public static async Task<List<CaIssuer>> IssuersAsync(ModularCADbContext db, Guid caId, Guid currentId, CancellationToken ct = default)
    {
        var history = await db.CaCertificates.AsNoTracking()
            .Where(h => h.CertificateAuthorityId == caId)
            .Select(h => new { h.CertificateId, h.Kind })
            .ToListAsync(ct);
        var ids = history.Select(h => h.CertificateId).Append(currentId).ToHashSet();
        var current = await db.Certificates.AsNoTracking().Where(c => c.CertificateId == currentId).Select(c => new { c.RawCertificate, c.Pem }).FirstOrDefaultAsync(ct);
        if (current != null && ParseStored(current.RawCertificate, current.Pem) is { } currentCertificate)
            ids.UnionWith(await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, currentId, currentCertificate, ct));

        var rows = await db.Certificates.AsNoTracking()
            .Where(c => ids.Contains(c.CertificateId))
            .Select(c => new { c.CertificateId, c.RawCertificate, c.Pem })
            .ToListAsync(ct);
        var issuers = new List<CaIssuer>();
        foreach (var row in rows)
        {
            if (ParseStored(row.RawCertificate, row.Pem) is not { } certificate)
                continue;
            var kind = history.FirstOrDefault(h => h.CertificateId == row.CertificateId)?.Kind;
            issuers.Add(new CaIssuer(row.CertificateId, certificate,
                Convert.ToHexStringLower(SHA256.HashData(certificate.GetEncoded())),
                Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded())),
                kind is null or CaCertificateEntity.KindPrimary, row.CertificateId == currentId));
        }
        return issuers;
    }

    /// <summary>
    /// The certificate among <paramref name="issuers"/> that issued <paramref name="certificate"/>:
    /// one the CA signs under (<see cref="CaIssuer.Primary"/>), whose subject is the
    /// certificate's issuer name and whose key verifies its signature. Of several over the same
    /// key, the current certificate first, then the newest. Null when no key of the CA verifies it.
    /// </summary>
    /// <param name="issuers">The CA's certificates (<see cref="IssuersAsync"/>).</param>
    /// <param name="certificate">The certificate to place.</param>
    public static CaIssuer? VerifyingIssuer(IEnumerable<CaIssuer> issuers, X509Certificate certificate)
    {
        foreach (var issuer in issuers
                     .Where(i => i.Primary && i.Certificate.SubjectDN.Equivalent(certificate.IssuerDN, true))
                     .OrderByDescending(i => i.Current).ThenByDescending(i => i.Certificate.NotBefore))
        {
            try
            {
                SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(issuer.Certificate));
                return issuer;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Another key of the CA; the next is tried.
            }
        }
        return null;
    }

    /// <summary>Parses a stored certificate from its DER or PEM; null when it does not parse.</summary>
    internal static X509Certificate? ParseStored(byte[]? raw, string? pem)
    {
        try
        {
            return raw is { Length: > 0 } ? new X509CertificateParser().ReadCertificate(raw)
                : !string.IsNullOrWhiteSpace(pem) ? CertificateUtil.ParseFromPem(pem) : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }
}
