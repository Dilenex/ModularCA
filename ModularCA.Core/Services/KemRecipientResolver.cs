using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services;

/// <summary>A certificate a server-generated key may be encrypted to, as the resolver found it.</summary>
/// <param name="Entity">The certificate's row.</param>
/// <param name="Certificate">The certificate, parsed.</param>
/// <param name="Algorithm">Its ML-KEM parameter set (<c>ML-KEM-768</c> or <c>ML-KEM-1024</c>).</param>
public sealed record KemRecipient(CertificateEntity Entity, X509Certificate Certificate, string Algorithm);

/// <summary>The resolver's answer: the recipient, or a sentence saying why not.</summary>
/// <param name="Recipient">The recipient, when accepted.</param>
/// <param name="Refusal">Why the certificate is not accepted, when it is not.</param>
public sealed record KemRecipientResolution(KemRecipient? Recipient, string? Refusal);

/// <summary>One certificate the account may have a key encrypted to, for a picker.</summary>
/// <param name="SerialNumber">The serial, as stored.</param>
/// <param name="Subject">The subject DN.</param>
/// <param name="Algorithm">The ML-KEM parameter set.</param>
/// <param name="NotAfter">The end of its validity.</param>
public sealed record KemRecipientCandidate(string SerialNumber, string Subject, string Algorithm, DateTime NotAfter);

/// <summary>
/// Decides whether a certificate may receive a private key the CA generated, encrypted to its
/// ML-KEM key (roadmap Q2.3; owner decisions K3 and K4). Accepted only when this instance issued
/// it (a request row of this instance names it as issued); the calling account is that request's
/// requester; it is not revoked (a certificate on hold included) and is within its validity by
/// this instance's records; its key is ML-KEM-768 or ML-KEM-1024 with keyEncipherment; and its
/// request row records <see cref="RequestKeyProof.KemChallenge"/>, a key the CA never held. An
/// unknown serial, one another account holds and one this instance did not issue all answer
/// <see cref="NotHeldRefusal"/>, so a serial cannot be probed.
/// </summary>
public sealed class KemRecipientResolver
{
    /// <summary>The one answer for an unknown serial, another account's certificate and a certificate not issued here.</summary>
    public const string NotHeldRefusal = "No certificate with that serial is held by your account on this instance.";

    /// <summary>The answer for a revoked certificate, a certificate on hold included.</summary>
    public const string RevokedRefusal = "That certificate is revoked; a key is not encrypted to a revoked certificate.";

    /// <summary>The answer for a certificate outside its validity.</summary>
    public const string ValidityRefusal = "That certificate is not within its validity; a key is not encrypted to it.";

    /// <summary>The answer for a certificate whose key is not ML-KEM.</summary>
    public const string NotKemRefusal = "That certificate's key is not ML-KEM; a key is encrypted only to an ML-KEM-768 or ML-KEM-1024 certificate.";

    /// <summary>The answer for an ML-KEM-512 certificate (owner decision K4).</summary>
    public const string MlKem512Refusal =
        "An ML-KEM-512 certificate is not accepted as a recipient: RFC 9936 pairs ML-KEM-512 with AES-128 key wrap, and keys are delivered under AES-256 only. Use an ML-KEM-768 or ML-KEM-1024 certificate.";

    /// <summary>The answer for a certificate without keyEncipherment.</summary>
    public const string NoKeyEnciphermentRefusal = "That certificate does not carry keyEncipherment, so it may not receive a key.";

    /// <summary>The answer for a certificate whose key the CA generated, or whose possession was not proven by its holder.</summary>
    public const string NotHolderKeyRefusal =
        "That certificate's key was not made and proven by its holder (the CA generated it, or no challenge proved it), so encrypting to it would protect nothing. Use a certificate for an ML-KEM key you made yourself.";

    private readonly ModularCADbContext _db;
    private readonly TimeProvider _time;

    /// <summary>Creates a resolver over the instance's records.</summary>
    /// <param name="db">The database.</param>
    /// <param name="time">The clock validity is measured by; the system clock when null.</param>
    public KemRecipientResolver(ModularCADbContext db, TimeProvider? time = null)
    {
        _db = db;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>The certificate <paramref name="serial"/> names, if <paramref name="accountId"/> may have a key encrypted to it; otherwise why not.</summary>
    /// <param name="accountId">The calling account.</param>
    /// <param name="serial">The recipient certificate's serial, in either stored form.</param>
    public async Task<KemRecipientResolution> ResolveAsync(Guid accountId, string? serial)
    {
        if (string.IsNullOrWhiteSpace(serial))
            return new KemRecipientResolution(null, NotHeldRefusal);
        var certificate = await _db.Certificates.AsNoTracking().ResolveBySerialOrNullAsync(serial.Trim());
        if (certificate == null || certificate.AdoptedAt != null)
            return new KemRecipientResolution(null, NotHeldRefusal);
        var request = await _db.CertificateRequests.AsNoTracking()
            .Where(r => r.IssuedCertificateId == certificate.CertificateId)
            .OrderByDescending(r => r.SubmittedAt)
            .FirstOrDefaultAsync();
        if (request == null || request.RequestorUserId != accountId)
            return new KemRecipientResolution(null, NotHeldRefusal);
        return Judge(certificate, request);
    }

    /// <summary>
    /// The certificates <paramref name="accountId"/> may have a key encrypted to, newest first: the
    /// account's own requests proven by challenge, each through the same checks as <see cref="ResolveAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<KemRecipientCandidate>> EligibleAsync(Guid accountId, CancellationToken cancellationToken = default)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        var rows = await _db.CertificateRequests.AsNoTracking()
            .Where(r => r.RequestorUserId == accountId && r.ProofOfPossession == RequestKeyProof.KemChallenge
                        && r.IssuedCertificate != null && !r.IssuedCertificate.Revoked
                        && r.IssuedCertificate.NotBefore <= now && r.IssuedCertificate.NotAfter > now)
            .Select(r => new { Request = r, Certificate = r.IssuedCertificate! })
            .ToListAsync(cancellationToken);
        return rows
            .Where(r => r.Certificate.AdoptedAt == null && Judge(r.Certificate, r.Request).Recipient != null)
            .GroupBy(r => r.Certificate.CertificateId).Select(g => g.First())
            .OrderByDescending(r => r.Certificate.NotAfter)
            .Select(r => new KemRecipientCandidate(r.Certificate.SerialNumber, r.Certificate.SubjectDN, r.Request.KeyAlgorithm, r.Certificate.NotAfter))
            .ToList();
    }

    /// <summary>The checks after ownership, in order: revocation, validity, key type and set, key usage, proof.</summary>
    private KemRecipientResolution Judge(CertificateEntity entity, CertRequestEntity request)
    {
        if (entity.Revoked)
            return new KemRecipientResolution(null, RevokedRefusal);
        var now = _time.GetUtcNow().UtcDateTime;
        if (entity.NotBefore > now || entity.NotAfter <= now)
            return new KemRecipientResolution(null, ValidityRefusal);

        X509Certificate certificate;
        try
        {
            certificate = CertificateUtil.ParseFromPem(entity.Pem);
        }
        catch (Exception)
        {
            return new KemRecipientResolution(null, NotKemRefusal);
        }
        if (KeyCodec.PublicKeyOf(certificate) is not MLKemPublicKeyParameters key)
            return new KemRecipientResolution(null, NotKemRefusal);
        var algorithm = MlKem.NameOf(key);
        if (algorithm == "ML-KEM-512")
            return new KemRecipientResolution(null, MlKem512Refusal);
        if (certificate.GetKeyUsage() is not { } usage || !usage[2])
            return new KemRecipientResolution(null, NoKeyEnciphermentRefusal);
        if (request.ProofOfPossession != RequestKeyProof.KemChallenge)
            return new KemRecipientResolution(null, NotHolderKeyRefusal);
        return new KemRecipientResolution(new KemRecipient(entity, certificate, algorithm), null);
    }
}
