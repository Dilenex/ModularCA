using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Services;

/// <summary>
/// Shared mTLS client-certificate chain validation. Replaces the
/// ad-hoc "trust any cert whose thumbprint matches" model used by the login-path
/// mTLS controllers with a full X509Chain build against either:
/// <list type="bullet">
///   <item>the CA identified by <c>MtlsCredential.SigningCaId</c> (when the caller knows
///         which enrolled credential is being asserted), or</item>
///   <item>the system-wide trusted CA list loaded from <c>Mtls.TrustedCaCertPaths</c>
///         (fallback for early-handshake chain validation).</item>
/// </list>
/// Each call builds a fresh chain; OCSP/CRL checks honor
/// <see cref="ModularCA.Shared.Entities.SecurityPolicyEntity.RequireMtlsOcspCheck"/> — fail-closed when enabled, fail-open
/// with an audit warning when not.
/// </summary>
public static class MtlsChainValidator
{
    /// <summary>
    /// Builds a chain for <paramref name="clientCert"/> rooted at <paramref name="expectedCa"/>.
    /// Returns <c>true</c> when the chain is valid (and optionally the OCSP/CRL check
    /// passes). Writes the outcome to <paramref name="chainErrors"/> for audit.
    /// <para>
    /// The chain build itself now lives in
    /// <see cref="ModularCA.Shared.Utils.X509ChainValidationUtil.ValidateAgainstAnchor(X509Certificate2, X509Certificate2, bool, out string?)"/> so the
    /// mTLS login path and the EST re-enrollment path share one implementation. EST lives in
    /// <c>ModularCA.Core</c>, which cannot reference this assembly, so the chain core was pulled
    /// down into <c>ModularCA.Shared</c>; this method stays as the login path's entry point and
    /// is behaviourally unchanged.
    /// </para>
    /// <para>
    /// A post-quantum chain (<see cref="PlatformChainBuild.IsPostQuantumChain"/>) is decided there
    /// by the managed validator, and with <paramref name="requireRevocationCheck"/> it is refused:
    /// this entry point says nothing of a revocation gate of the caller's. A certificate over an
    /// ML-KEM key is refused before any chain is built (<see cref="KeyAlgorithmPolicy.ClientCertificateKeyRefusal"/>).
    /// </para>
    /// </summary>
    public static bool ValidateAgainstCa(
        X509Certificate2 clientCert,
        X509Certificate2 expectedCa,
        bool requireRevocationCheck,
        out string? chainErrors)
    {
        chainErrors = KeyAlgorithmPolicy.ClientCertificateKeyRefusal(clientCert);
        if (chainErrors != null)
            return false;
        return X509ChainValidationUtil.ValidateAgainstAnchor(
            clientCert, expectedCa, requireRevocationCheck, out chainErrors);
    }

    /// <summary>
    /// Loads the signing CA's <see cref="X509Certificate2"/> from the DB for the given
    /// mTLS credential, then validates <paramref name="clientCert"/>'s chain against it, and,
    /// when that fails, against the head of each key generation of the CA that is still in
    /// service (<see cref="CaKeyRing.InServiceHeadsAsync"/>; none while the CA has one key).
    /// Returns <c>true</c> on success.
    /// <para>
    /// With <paramref name="requireRevocationCheck"/> set and an intermediate signing CA, the CA's
    /// own issuers up to its root are loaded as well where this instance holds them
    /// (<see cref="AnchorIssuerPath"/>) and handed to the validator, which needs a complete chain
    /// to check revocation on every platform. They do not change which certificates count as
    /// issued by the signing CA. Without the revocation requirement nothing more is read than
    /// before.
    /// </para>
    /// <para>
    /// Every caller has already refused a credential whose certificate this instance's records
    /// show revoked, on hold or not on record, or under a CA that is not in good standing
    /// (<see cref="MtlsCredentialStatus.FindForAuthenticationAsync"/>), and says so to the
    /// validator. For a post-quantum chain, which the operating system's engine is not asked
    /// about and so cannot be checked online, those records are then what decides revocation
    /// when <paramref name="requireRevocationCheck"/> is set; for every other chain the online
    /// check is made as before. A certificate over an ML-KEM key is refused before anything is read.
    /// </para>
    /// </summary>
    /// <param name="db">The context to read the signing CA through.</param>
    /// <param name="signingCaId">The CA recorded as the signer of the credential being asserted.</param>
    /// <param name="clientCert">The certificate the client presented.</param>
    /// <param name="requireRevocationCheck">When true, perform online revocation checking and fail closed.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<bool> ValidateAgainstCredentialCaAsync(
        ModularCADbContext db,
        Guid signingCaId,
        X509Certificate2 clientCert,
        bool requireRevocationCheck,
        CancellationToken ct = default)
    {
        if (KeyAlgorithmPolicy.ClientCertificateKeyRefusal(clientCert) != null)
            return false;

        // The CA's current certificate, then the head of every key it no longer issues with but
        // keeps in service (CaKeyRing): a credential issued before a re-key chains to that one.
        foreach (var anchorId in await CaKeyRing.InServiceHeadsAsync(db, signingCaId, ct))
        {
            if (await ValidateAgainstAnchorCertificateAsync(db, anchorId, clientCert, requireRevocationCheck, ct))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Validates <paramref name="clientCert"/> against the CA certificate row
    /// <paramref name="anchorId"/>, with the CA's own issuers when <paramref name="requireRevocationCheck"/>
    /// is set, as <see cref="ValidateAgainstCredentialCaAsync"/> describes. False when the row or its
    /// certificate is missing.
    /// </summary>
    private static async Task<bool> ValidateAgainstAnchorCertificateAsync(
        ModularCADbContext db, Guid anchorId, X509Certificate2 clientCert, bool requireRevocationCheck, CancellationToken ct)
    {
        if (!requireRevocationCheck)
        {
            var caCertRow = await db.Certificates
                .AsNoTracking()
                .Where(c => c.CertificateId == anchorId)
                .Select(c => new { c.RawCertificate })
                .FirstOrDefaultAsync(ct);

            if (caCertRow?.RawCertificate == null) return false;

            using var anchor = X509CertificateLoader.LoadCertificate(caCertRow.RawCertificate);
            return ValidateAgainstCa(clientCert, anchor, requireRevocationCheck: false, out _);
        }

        // The whole row this time: the walk up to the root follows its issuer links.
        var caCertFull = await db.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == anchorId, ct);

        if (caCertFull?.RawCertificate == null) return false;

        using var caCert = X509CertificateLoader.LoadCertificate(caCertFull.RawCertificate);
        using var caIssuers = await AnchorIssuerPath.LoadAsync(db, caCertFull, requireRevocationCheck: true);
        return X509ChainValidationUtil.ValidateAgainstAnchor(
            clientCert, caCert, caIssuers.Certificates, requireRevocationCheck: true,
            revocationDecidedByCallerRecords: true, out _);
    }
}
