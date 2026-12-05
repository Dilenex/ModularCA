using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Database;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The signer's backstop for PQC Only mode (<c>docs/plans/pqc-only-design.md</c>, slice 5): what
/// the signer refuses as <see cref="SigningRefusalReason.PqcOnly"/> in a scope in the mode even
/// when the node skipped its own guard.
/// </summary>
/// <remarks>
/// <para>
/// What the signer establishes itself: the scope of a CA key, from the CA row that owns the
/// signing certificate (<see cref="ClassifyAsync"/>), not from the context; whether that scope is
/// in the mode, through <see cref="EffectivePolicyResolver"/> over its own database scope; the
/// subject key, parsed from the TBSCertificate it is asked to sign; the signing key, from the
/// certificate whose private key it holds; and the path above the signing CA, walked from the
/// recorded issuer link (or the CA row's parent) and verified signature by signature, so a link
/// that does not hold is a refusal. What it takes from the node: the scope a new CA's key was
/// generated for (the context's stated space or the instance, held to the ceremony or the
/// scope's waiver by <see cref="JudgeCeremonyAsync"/>), and every row in the database, which the
/// node writes, the mode's own start among them.
/// </para>
/// <para>
/// The Web TLS exemption (decision D4). The signer admits a certificate with a classical subject
/// key in a scope in the mode only when all of these hold, each read by the signer: the
/// certificate is not a CA certificate; its extended key usage names TLS server authentication
/// and nothing but server and client authentication; its key is RSA or ECDSA as the exemption
/// means (<see cref="PqcOnlyPolicy.IsClassicalWebTlsKey"/>); and the database holds a request that
/// is not yet issued (pending or approved), is an infrastructure request under the Web TLS
/// certificate profile, issues from the signing CA's certificate, and carries in its PKCS#10 the
/// very subject key of the certificate. There is no flag on the wire for it. A node that can
/// write the database can still write such a request row: it can then have a TLS server
/// certificate for an RSA or ECDSA key of its choosing signed by any CA in the mode, with any
/// subject and names; it cannot have a CA certificate, a certificate for any other usage, or a
/// classical key certified without a matching request row.
/// </para>
/// </remarks>
public sealed partial class InProcessSigningService
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    private const string SystemSigningCaLabel = "system-signing-ca";

    /// <summary>The verdict on a CA certificate's path, kept for <see cref="ClassificationTtl"/>.</summary>
    private readonly ConcurrentDictionary<Guid, (string? Finding, DateTime ExpiresAt)> _pqcPaths = new();

    /// <summary>
    /// Refuses to generate a key for a scope in the mode that is not a post-quantum signing key
    /// (<see cref="PqcOnlyPolicy.AdmitsCaKey"/>): every key the signer generates signs something,
    /// a CA's or a delegated signer's. The scopes are the one the context states and the scope of
    /// the CA it names, read from that CA's row; an SSH CA key is always the instance's.
    /// </summary>
    private async Task<SigningRefusedException?> JudgePqcOnlyKeyGenerationAsync(KeySpec spec, SigningContext context, bool ssh, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var scopes = ssh ? new List<Guid?> { null } : await ContextScopesAsync(db, context.SpaceId, context.InstanceScope, context.CaId, cancellationToken);
        if (await InPqcOnlyModeAsync(db, scopes, cancellationToken) is not { } mode || PqcOnlyPolicy.AdmitsCaKey(spec.Algorithm))
            return null;
        return PqcOnlyRefusal(mode, ssh
            ? $"no post-quantum SSH key type exists, so the signer generates no SSH CA key ({spec.Algorithm}) there"
            : $"the key asked for ({spec.Algorithm}) is not a post-quantum signing key, so the signer generates none there");
    }

    /// <summary>
    /// Refuses a certificate signature in a scope in the mode whose subject key, signing key or
    /// verified path is not post-quantum, unless it is the console's Web TLS certificate
    /// (<see cref="AdmitsWebTlsAsync"/>). Judged for a CA key under
    /// <see cref="SigningPurpose.Certificate"/> (its CA's scope, and for a <c>cA=TRUE</c>
    /// certificate the scope the new CA's key was generated for) and for a generated key that signs
    /// a certificate (the scope it was generated for; the path is its certifying parent's). Runs
    /// before the bytes are judged otherwise, so a refusal leaves no generated key marked certified.
    /// Anything that is not a TBSCertificate is left to <see cref="JudgeData"/>.
    /// </summary>
    private async Task<SigningRefusedException?> JudgePqcOnlySignatureAsync(Resolution resolved, KeyRef key, byte[] data, SigningContext context,
        CancellationToken cancellationToken)
    {
        var owner = resolved.Owner;
        var pending = resolved.Pending;
        if (pending == null && (owner is not { Kind: KeyKind.Ca } || context.Purpose != SigningPurpose.Certificate))
            return null;
        if (pending != null && SignedDataTypes.CertificationRequestInfo(data) != null)
            return null;
        var tbs = SignedDataTypes.TbsCertificate(data);
        if (tbs == null)
            return null;

        AsymmetricKeyParameter subjectKey;
        bool isCa;
        try
        {
            subjectKey = KeyCodec.PublicKey(tbs.SubjectPublicKeyInfo);
            isCa = SignedDataTypes.Shape(tbs).IsCa;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
        var subjectSpki = SignedDataTypes.Spki(tbs.SubjectPublicKeyInfo);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        List<Guid?> scopes;
        AsymmetricKeyParameter signingKey;
        Guid? pathFrom;
        if (pending != null)
        {
            scopes = await ContextScopesAsync(db, pending.SpaceId, pending.InstanceScope, pending.CaId, cancellationToken);
            signingKey = KeyCodec.PublicKey(pending.PublicKeyDer);
            pathFrom = pending.CertifiedBy;
        }
        else
        {
            scopes = [owner!.SpaceId];
            if (isCa && FindPending(subjectSpki) is { } newCa)
                scopes.AddRange(await ContextScopesAsync(db, newCa.SpaceId, newCa.InstanceScope, newCa.CaId, cancellationToken));
            signingKey = KeyCodec.PublicKeyOf(owner.Certificate);
            pathFrom = key.CertificateId;
        }
        if (await InPqcOnlyModeAsync(db, scopes, cancellationToken) is not { } mode)
            return null;

        if (!PqcOnlyPolicy.IsPostQuantum(subjectKey))
        {
            if (pending == null && !isCa && await AdmitsWebTlsAsync(db, key.CertificateId, tbs, subjectSpki, subjectKey, cancellationToken))
                return null;
            return PqcOnlyRefusal(mode, $"the certificate's subject key ({AlgorithmFamily.Describe(subjectKey)}) is not post-quantum");
        }
        if (!PqcOnlyPolicy.IsPostQuantum(signingKey))
            return PqcOnlyRefusal(mode, $"the key that would sign the certificate ({AlgorithmFamily.Describe(signingKey)}) is not post-quantum");
        if (pathFrom is Guid start && await ClassicalPathAsync(db, start, cancellationToken) is { } finding)
            return PqcOnlyRefusal(mode, finding);
        return null;
    }

    /// <summary>
    /// Refuses the renewal of a CA certificate in a scope in the mode (the renewed CA's or its
    /// parent's) when the renewed CA's key, the signing key or the signing CA's verified path is not
    /// post-quantum (decision D5). The system signing CA is outside the mode (decision D6): its own
    /// renewal is admitted when the renewed CA is an instance root labelled as it and its key is
    /// the one the default keystore's row pins as the system signer.
    /// </summary>
    private async Task<SigningRefusedException?> JudgePqcOnlyRenewalAsync(ModularCADbContext db, CachedOwner owner, KeyRef key,
        CertificateAuthorityEntity renewed, X509Certificate current, CancellationToken cancellationToken)
    {
        if (await InPqcOnlyModeAsync(db, [renewed.SpaceId, owner.SpaceId], cancellationToken) is not { } mode)
            return null;
        if (renewed.SpaceId == null && renewed.Id == owner.CaId
            && string.Equals(renewed.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase)
            && current.IssuerDN.Equivalent(current.SubjectDN, true)
            && string.Equals(KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore), KeystoreService.ComputeSpkiSha256Hex(current), StringComparison.OrdinalIgnoreCase))
            return null;
        var renewedKey = KeyCodec.PublicKeyOf(current);
        if (!PqcOnlyPolicy.IsPostQuantum(renewedKey))
            return PqcOnlyRefusal(mode, $"CA {renewed.Id} has a key ({AlgorithmFamily.Describe(renewedKey)}) that is not post-quantum, and a classical CA in the mode is not renewed");
        var signingKey = KeyCodec.PublicKeyOf(owner.Certificate);
        if (!PqcOnlyPolicy.IsPostQuantum(signingKey))
            return PqcOnlyRefusal(mode, $"the key that would sign the renewal ({AlgorithmFamily.Describe(signingKey)}) is not post-quantum");
        return await ClassicalPathAsync(db, key.CertificateId, cancellationToken) is { } finding ? PqcOnlyRefusal(mode, finding) : null;
    }

    /// <summary>Refuses an SSH certificate while the instance is in the mode (decision D7): no SSH CA key type is post-quantum.</summary>
    private async Task<SigningRefusedException?> JudgePqcOnlySshAsync(CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        return await InPqcOnlyModeAsync(db, [null], cancellationToken) is { } mode
            ? PqcOnlyRefusal(mode, "no post-quantum SSH key type exists, so SSH CAs sign nothing new")
            : null;
    }

    /// <summary>
    /// The scopes a key belongs to: the space stated, or the instance when it is stated, and the
    /// space of the CA named, read from that CA's row (a deleted one included). Empty when none is
    /// known, which only a key that never signs a certificate can have.
    /// </summary>
    private static async Task<List<Guid?>> ContextScopesAsync(ModularCADbContext db, Guid? spaceId, bool instanceScope, Guid? caId, CancellationToken cancellationToken)
    {
        var scopes = new List<Guid?>();
        if (spaceId != null)
            scopes.Add(spaceId);
        else if (instanceScope)
            scopes.Add(null);
        if (caId is Guid id)
        {
            var ca = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.Id == id).Select(c => new { c.SpaceId }).FirstOrDefaultAsync(cancellationToken);
            if (ca != null)
                scopes.Add(ca.SpaceId);
        }
        return scopes;
    }

    /// <summary>The policy of the first of <paramref name="scopes"/> in the mode, or null; a space that names no live space counts as in it.</summary>
    private static async Task<EffectivePolicy?> InPqcOnlyModeAsync(ModularCADbContext db, IEnumerable<Guid?> scopes, CancellationToken cancellationToken)
    {
        var resolver = new EffectivePolicyResolver(db);
        foreach (var spaceId in scopes.Distinct())
        {
            var policy = await resolver.ResolveAsync(spaceId, cancellationToken);
            if (policy.IsPqcOnly)
                return policy;
        }
        return null;
    }

    /// <summary>
    /// What is not post-quantum on the path above the CA certificate <paramref name="certificateId"/>,
    /// that certificate included, or null: walked by the recorded issuer link, or the CA row's
    /// parent where a row records none, to a self-issued root, each certificate's signature verified
    /// under the next one's key. A key that is not post-quantum, a link whose signature does not
    /// verify, a missing certificate and a path that reaches no root within 16 steps are findings.
    /// </summary>
    private async Task<string?> ClassicalPathAsync(ModularCADbContext db, Guid certificateId, CancellationToken cancellationToken)
    {
        if (_pqcPaths.TryGetValue(certificateId, out var kept) && kept.ExpiresAt > DateTime.UtcNow)
            return kept.Finding;
        var finding = await WalkPathAsync(db, certificateId, cancellationToken);
        _pqcPaths[certificateId] = (finding, DateTime.UtcNow + ClassificationTtl);
        return finding;
    }

    private static async Task<string?> WalkPathAsync(ModularCADbContext db, Guid certificateId, CancellationToken cancellationToken)
    {
        var visited = new HashSet<Guid>();
        var row = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certificateId, cancellationToken);
        var certificate = row == null ? null : TryParse(row);
        if (row == null || certificate == null)
            return $"the CA certificate {certificateId} is not on record, so its path cannot be read";
        for (var step = 0; step < 16; step++)
        {
            if (!visited.Add(row.CertificateId))
                break;
            var key = KeyCodec.PublicKeyOf(certificate);
            if (!PqcOnlyPolicy.IsPostQuantum(key))
                return $"the CA certificate '{certificate.SubjectDN}' on the path has a key ({AlgorithmFamily.Describe(key)}) that is not post-quantum";
            if (certificate.IssuerDN.Equivalent(certificate.SubjectDN, true))
                return null;

            var nextId = row.IssuerCertificateId is Guid linked && linked != row.CertificateId ? linked : (Guid?)null;
            nextId ??= await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.CertificateId == row.CertificateId && c.ParentCa != null)
                .Select(c => c.ParentCa!.CertificateId)
                .FirstOrDefaultAsync(cancellationToken);
            var parentRow = nextId is Guid next ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == next, cancellationToken) : null;
            var parent = parentRow == null ? null : TryParse(parentRow);
            if (parentRow == null || parent == null)
                return $"the issuer of the CA certificate '{certificate.SubjectDN}' is not on record, so its path to a root cannot be read";
            try
            {
                SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(parent));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return $"the CA certificate '{certificate.SubjectDN}' does not verify under the key of '{parent.SubjectDN}', its recorded issuer";
            }
            (row, certificate) = (parentRow, parent);
        }
        return $"the path above the CA certificate {certificateId} reaches no root";
    }

    /// <summary>
    /// Whether the certificate is the console's Web TLS certificate as the signer can tell it: see
    /// the remarks on this class. <paramref name="caCertificateId"/> is the signing CA's certificate.
    /// </summary>
    private static async Task<bool> AdmitsWebTlsAsync(ModularCADbContext db, Guid caCertificateId, TbsCertificateStructure tbs, byte[] subjectSpki,
        AsymmetricKeyParameter subjectKey, CancellationToken cancellationToken)
    {
        if (!PqcOnlyPolicy.IsClassicalWebTlsKey(subjectKey) || !ServesTlsOnly(tbs))
            return false;
        var requests = await db.CertificateRequests.AsNoTracking()
            .Where(r => r.IsInfrastructureCert && r.IssuedCertificateId == null && (r.Status == "Pending" || r.Status == "Approved")
                && r.CertProfile != null && r.CertProfile.Name == SystemCertProfiles.WebTls
                && r.SigningProfile != null && r.SigningProfile.IssuerId == caCertificateId)
            .Select(r => new { r.CSR, Profile = r.CertProfile!.Name })
            .ToListAsync(cancellationToken);
        foreach (var request in requests)
        {
            if (!PqcOnlyPolicy.IsWebTlsCertificate(true, request.Profile, subjectKey))
                continue;
            if (RequestSpki(request.CSR) is { } spki && spki.AsSpan().SequenceEqual(subjectSpki))
                return true;
        }
        return false;
    }

    /// <summary>Whether the certificate's extended key usage names TLS server authentication and nothing but server and client authentication.</summary>
    private static bool ServesTlsOnly(TbsCertificateStructure tbs)
    {
        try
        {
            if (tbs.Extensions?.GetExtension(X509Extensions.ExtendedKeyUsage) is not { } extension)
                return false;
            var usages = ExtendedKeyUsage.GetInstance(Asn1Object.FromByteArray(extension.Value.GetOctets())).GetAllUsages()
                .Select(u => u.Id).ToList();
            return usages.Contains(ServerAuthentication) && usages.All(u => u is ServerAuthentication or ClientAuthentication);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>The DER SubjectPublicKeyInfo of the PKCS#10 in a request's <c>CSR</c> column (PEM), or null when it holds none.</summary>
    private static byte[]? RequestSpki(string? csr)
    {
        if (string.IsNullOrWhiteSpace(csr) || !csr.Contains("CERTIFICATE REQUEST", StringComparison.Ordinal))
            return null;
        try
        {
            using var reader = new StringReader(csr);
            return new PemReader(reader).ReadObject() is Pkcs10CertificationRequest request
                ? request.GetCertificationRequestInfo().SubjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der)
                : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>A PQC Only refusal naming the scope from <paramref name="mode"/> and what was found.</summary>
    private static SigningRefusedException PqcOnlyRefusal(EffectivePolicy mode, string found)
    {
        var where = !mode.Found ? $"space {mode.SpaceId}, which the signer cannot find, so PQC Only is assumed"
            : $"{mode.Describe()} is PQC Only since {mode.PqcOnlySince:yyyy-MM-dd HH:mm} UTC";
        return new SigningRefusedException(SigningRefusalReason.PqcOnly,
            $"PQC Only: {where}, and {found}. The signer refuses it whatever the node decided.");
    }
}
