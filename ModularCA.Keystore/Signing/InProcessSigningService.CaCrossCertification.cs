using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The signer's half of cross-certification between two roots of this instance
/// (<c>docs/plans/ca-rekey-design.md</c>, section 8): one root's active key signs a
/// <c>cA=TRUE</c> certificate over the other root's active key, under
/// <see cref="SigningPurpose.CaCrossCertification"/> and nothing else.
/// </summary>
public sealed partial class InProcessSigningService
{
    /// <summary>Extensions a cross-certificate never carries: it maps no policy and constrains none.</summary>
    private static readonly HashSet<string> CrossRefusedExtensions = new(StringComparer.Ordinal)
    {
        X509Extensions.PolicyMappings.Id,
        X509Extensions.PolicyConstraints.Id,
        X509Extensions.InhibitAnyPolicy.Id,
    };

    /// <summary>
    /// What a CA key signs under <see cref="SigningPurpose.CaCrossCertification"/>: a
    /// cross-certificate over another root's active key, and nothing else. The key and the context
    /// have passed <see cref="JudgeSign"/>: the signing key is an active key of the CA the context
    /// names (<see cref="JudgeKeyState"/> refuses every other state for this purpose).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The signing CA must be a root of this instance, not the system signing CA, whose current
    /// certificate is over the signing key and is not revoked
    /// (<see cref="SigningRefusalReason.CaMismatch"/> or <see cref="SigningRefusalReason.PurposeNotPermitted"/>).
    /// </para>
    /// <para>
    /// The subject key must be the active key of another root of this instance, read from that
    /// root's current certificate, recorded active by the database and by the signer, and held by
    /// the signer; anything else is <see cref="SigningRefusalReason.EvidenceRequired"/>. This is
    /// what keeps the purpose from certifying a key from outside the instance or an intermediate's.
    /// </para>
    /// <para>
    /// The certificate: <c>cA=TRUE</c>; the signing root's subject as issuer and the subject
    /// root's subject, byte for byte (two roots with one name are refused); every extension of the
    /// subject root's current certificate with the same criticality and value, and no other, except
    /// basic constraints, the authority key identifier and where the issuer is found (CRL
    /// distribution points, authority information access); the subject key identifier is thus the
    /// subject's own; an authority key identifier that identifies the signing key; basic
    /// constraints of the subject's criticality with a path length present, no wider than the
    /// subject's own and below the signing root's; no policy mapping, policy constraint or inhibit
    /// any-policy; a serial of its own; a validity that ends after the signer's clock, starts no
    /// later than a few minutes after it, lies within the signing root's certificate and ends no
    /// later than the subject root's.
    /// </para>
    /// <para>
    /// The ceremony (<see cref="JudgeCrossCeremonyAsync"/>), then once only: a cross-certificate
    /// over this key by this key that is on record and not withdrawn, or any under the same
    /// ceremony, is refused. PQC Only (<c>docs/plans/pqc-only-design.md</c>, section 1: a
    /// cross-certificate is in both roots' scopes): with either scope in the mode, a classical
    /// signing key or a classical subject key is refused.
    /// </para>
    /// </remarks>
    private async Task<SigningRefusedException?> JudgeCaCrossCertificationAsync(
        CachedOwner owner, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken)
    {
        var tbs = SignedDataTypes.TbsCertificate(data);
        if (tbs == null)
            return Untyped(SigningPurpose.CaCrossCertification, "a DER TBSCertificate");
        var refusal = JudgeCertificateShape(tbs, algorithm, out var shape);
        if (refusal != null)
            return refusal;
        if (!shape!.IsCa)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A cross-certificate is a CA certificate; this one does not assert cA=TRUE.");

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var issuer = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == owner.CaId && !c.IsSshCa, cancellationToken);
        if (issuer == null)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch, $"The signing key belongs to no X.509 CA of this instance; it signs no cross-certificate.");
        if (issuer.ParentCaId != null)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"CA {issuer.Id} is an intermediate; cross-certification is between two roots of this instance.");
        if (IsSystemSigningCa(issuer.Label))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"CA {issuer.Id} is the system signing CA. It issues nothing for relying parties and takes part in no cross-certification.");
        var issuerRow = issuer.CertificateId is Guid issuerHeadId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == issuerHeadId, cancellationToken)
            : null;
        var issuerCurrent = issuerRow == null ? null : TryParse(issuerRow);
        var signingKeyId = KeyIdOf(owner.Certificate);
        if (issuerCurrent == null || signingKeyId == null || KeyIdOf(issuerCurrent) != signingKeyId)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The signing key is not the key of the current certificate of CA {issuer.Id}; a root cross-certifies with its current, active key.");
        if (issuerRow!.Revoked)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, $"The current certificate of CA {issuer.Id} is revoked; it cross-certifies nothing.");
        if (!tbs.Issuer.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(issuerCurrent.SubjectDN.GetEncoded(Asn1Encodable.Der)))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The certificate names issuer '{tbs.Issuer}'; a cross-certificate names the signing root's subject, '{issuerCurrent.SubjectDN}', byte for byte.");

        var subjectKeyId = Convert.ToHexStringLower(SHA256.HashData(shape.SubjectPublicKeyInfo));
        var notAnotherRoot = new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
            "A cross-certificate certifies only the current, active key of another root of this instance; the subject key of this certificate is not one.");
        if (subjectKeyId == signingKeyId)
            return notAnotherRoot;
        var (subject, subjectRow, subjectCurrent) = await RootOfKeyAsync(db, subjectKeyId, issuer.Id, cancellationToken);
        if (subject == null || subjectRow == null || subjectCurrent == null)
            return notAnotherRoot;
        if (IsSystemSigningCa(subject.Label))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"CA {subject.Id} is the system signing CA. It issues nothing for relying parties and takes part in no cross-certification.");
        if (subjectRow.Revoked)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, $"The current certificate of CA {subject.Id} is revoked; it is cross-certified by no one.");
        var generations = await ListedGenerationsAsync(db, [subject.Id], cancellationToken);
        var subjectGeneration = generations.FirstOrDefault(g => g.KeyId == subjectKeyId);
        if (generations.Count > 0 && subjectGeneration?.State != CaKeyGenerationEntity.StateActive)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key of the current certificate of CA {subject.Id} is not its active key generation; a cross-certificate certifies a root's active key.");
        if (AppliedState(subjectGeneration?.State, (await RecordedStateAsync(subjectKeyId)).State) is { } applied && applied != CaKeyGenerationEntity.StateActive)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer recorded the key of CA {subject.Id} as {applied}; a cross-certificate certifies an active key only.");
        if (!HoldsKeyId(subjectKeyId))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The signer does not hold the key of CA {subject.Id}; a cross-certificate certifies only a root of this instance whose key the signer holds.");

        var subjectDer = subjectCurrent.SubjectDN.GetEncoded(Asn1Encodable.Der);
        if (!tbs.Subject.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(subjectDer))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A cross-certificate names the subject root's own subject, '{subjectCurrent.SubjectDN}', byte for byte; this one names '{tbs.Subject}'.");
        if (subjectDer.AsSpan().SequenceEqual(issuerCurrent.SubjectDN.GetEncoded(Asn1Encodable.Der)))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"CA {issuer.Id} and CA {subject.Id} have the same subject; a cross-certificate between them would be self-issued and break path building.");

        var signingSpki = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate));
        if (JudgeCrossExtensions(tbs.Extensions, subjectCurrent.CertificateStructure.TbsCertificate.Extensions, subject.Id, signingSpki) is { } extensionRefusal)
            return extensionRefusal;
        var subjectPathLength = subjectCurrent.GetBasicConstraints();
        if (shape.PathLength == null)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A cross-certificate carries a path length, so the other root's hierarchy is bounded where it is trusted through it.");
        if (subjectPathLength >= 0 && subjectPathLength != int.MaxValue && shape.PathLength.CompareTo(Org.BouncyCastle.Math.BigInteger.ValueOf(subjectPathLength)) > 0)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A cross-certificate does not widen the path length: CA {subject.Id} has {subjectPathLength}, and the certificate carries {shape.PathLength}.");
        var issuerPathLength = issuerCurrent.GetBasicConstraints();
        if (issuerPathLength >= 0 && issuerPathLength != int.MaxValue && (issuerPathLength == 0 || shape.PathLength.IntValue >= issuerPathLength))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"CA {issuer.Id} has a path length of {issuerPathLength}; a CA certificate it signs carries a path length below it.");
        if (tbs.SerialNumber.Value.Equals(subjectCurrent.SerialNumber) || tbs.SerialNumber.Value.Equals(issuerCurrent.SerialNumber))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A cross-certificate has a serial of its own; this one repeats the serial of one of the two roots' certificates.");

        var now = DateTime.UtcNow;
        var notBefore = tbs.StartDate.ToDateTime().ToUniversalTime();
        var notAfter = tbs.EndDate.ToDateTime().ToUniversalTime();
        if (notAfter <= notBefore || notAfter <= now || notBefore > now + RenewalStartSkew)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The cross-certificate would be valid from {notBefore:O} to {notAfter:O}; it starts now and ends after the signer's clock ({now:O}).");
        var issuerNotBefore = issuerCurrent.NotBefore.ToUniversalTime();
        var issuerNotAfter = issuerCurrent.NotAfter.ToUniversalTime();
        var subjectNotAfter = subjectCurrent.NotAfter.ToUniversalTime();
        if (notBefore < issuerNotBefore || notAfter > issuerNotAfter || notAfter > subjectNotAfter)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The cross-certificate would be valid from {notBefore:O} to {notAfter:O}; it lies within the signing root's certificate ({issuerNotBefore:O} to {issuerNotAfter:O}) and ends no later than the subject root's ({subjectNotAfter:O}).");

        if (await CaNotIssuingAsync(db, subject.Id, "cross-certificate", cancellationToken) is { } subjectStopped)
            return subjectStopped;
        if (await JudgeCrossCeremonyAsync(db, issuer, subject, notAfter, shape.PathLength.IntValue, context, cancellationToken) is { } ceremonyRefusal)
            return ceremonyRefusal;
        if (await db.CaCertificates.AsNoTracking().AnyAsync(h => h.Kind == CaCertificateEntity.KindCross && h.KeyId == subjectKeyId && h.SignerKeyId == signingKeyId
                && (h.WithdrawnAt == null || (context.CeremonyId != null && h.CeremonyId == context.CeremonyId)), cancellationToken))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A cross-certificate of CA {subject.Id} by CA {issuer.Id} over these keys is already on record{(context.CeremonyId == null ? " and in service" : " or was signed under this ceremony")}; withdraw it before another is signed.");

        if (await InPqcOnlyModeAsync(db, [issuer.SpaceId, subject.SpaceId], cancellationToken) is { } mode)
        {
            var signingKey = KeyCodec.PublicKeyOf(owner.Certificate);
            if (!PqcOnlyPolicy.IsPostQuantum(signingKey))
                return PqcOnlyRefusal(mode, $"the cross-certificate of CA {subject.Id} would be signed by a classical key ({AlgorithmFamily.Describe(signingKey)})");
            var subjectKey = KeyCodec.PublicKey(shape.SubjectPublicKeyInfo);
            if (!PqcOnlyPolicy.IsPostQuantum(subjectKey))
                return PqcOnlyRefusal(mode, $"the cross-certificate signed by CA {issuer.Id} would certify a classical key ({AlgorithmFamily.Describe(subjectKey)})");
        }
        return null;
    }

    /// <summary>
    /// The root of this instance, other than <paramref name="exceptCaId"/>, whose current
    /// certificate is over the key <paramref name="keyId"/>: an X.509 root CA row with a
    /// certificate that parses. All three null when there is none.
    /// </summary>
    private static async Task<(CertificateAuthorityEntity? Ca, CertificateEntity? Row, X509Certificate? Current)> RootOfKeyAsync(
        ModularCADbContext db, string keyId, Guid exceptCaId, CancellationToken cancellationToken)
    {
        var roots = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.ParentCaId == null && !c.IsSshCa && c.CertificateId != null && c.Id != exceptCaId)
            .ToListAsync(cancellationToken);
        var heads = roots.Select(r => r.CertificateId!.Value).ToList();
        var rows = await db.Certificates.AsNoTracking().Where(c => heads.Contains(c.CertificateId)).ToListAsync(cancellationToken);
        foreach (var root in roots)
        {
            var row = rows.FirstOrDefault(c => c.CertificateId == root.CertificateId);
            var current = row == null ? null : TryParse(row);
            if (current != null && KeyIdOf(current) == keyId && current.IssuerDN.Equivalent(current.SubjectDN, true))
                return (root, row, current);
        }
        return (null, null, null);
    }

    /// <summary>
    /// Holds a cross-certificate's extensions to those of the subject root's current certificate:
    /// each present with the same criticality and value, and none added, except basic constraints
    /// (present, with the criticality the subject's has; its path length is judged by the caller),
    /// the authority key identifier, which must be there and identify <paramref name="issuerKey"/>,
    /// and the CRL distribution points and authority information access, which may differ, be
    /// added or be left out. A policy mapping, policy constraint or inhibit any-policy extension is
    /// refused even where the subject's certificate has one.
    /// </summary>
    private static SigningRefusedException? JudgeCrossExtensions(X509Extensions? offered, X509Extensions? current, Guid subjectCaId, SubjectPublicKeyInfo issuerKey)
    {
        var basic = X509Extensions.BasicConstraints;
        bool Compared(DerObjectIdentifier oid) => !IssuerLocatorExtensions.Contains(oid.Id) && !oid.Equals(basic);

        foreach (var oid in offered?.GetExtensionOids() ?? [])
        {
            if (CrossRefusedExtensions.Contains(oid.Id))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A cross-certificate maps and constrains no policy: extension {oid.Id} is refused.");
        }
        foreach (var oid in current?.GetExtensionOids() ?? [])
        {
            if (!Compared(oid) || CrossRefusedExtensions.Contains(oid.Id))
                continue;
            var was = current!.GetExtension(oid);
            var now = offered?.GetExtension(oid);
            if (now == null)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A cross-certificate repeats the subject root's extensions: extension {oid.Id} of CA {subjectCaId} is missing.");
            if (now.IsCritical != was.IsCritical || !now.Value.GetOctets().AsSpan().SequenceEqual(was.Value.GetOctets()))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A cross-certificate repeats the subject root's extensions: extension {oid.Id} differs from the one CA {subjectCaId} has.");
        }
        foreach (var oid in offered?.GetExtensionOids() ?? [])
        {
            if (Compared(oid) && current?.GetExtension(oid) == null)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A cross-certificate adds no extension: {oid.Id} is not in the certificate CA {subjectCaId} has.");
        }

        var hadBasic = current?.GetExtension(basic);
        var hasBasic = offered?.GetExtension(basic);
        if (hasBasic == null || (hadBasic != null && hadBasic.IsCritical != hasBasic.IsCritical))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A cross-certificate carries basic constraints with the criticality the certificate of CA {subjectCaId} has.");

        var hasAki = offered?.GetExtension(X509Extensions.AuthorityKeyIdentifier);
        byte[]? carried = null;
        if (hasAki != null)
        {
            try
            {
                carried = AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(hasAki.Value.GetOctets())).KeyIdentifier?.GetOctets();
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
            {
                carried = null;
            }
        }
        if (carried == null || !carried.AsSpan().SequenceEqual(X509ExtensionUtilities.CreateSubjectKeyIdentifier(issuerKey).GetKeyIdentifier()))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A cross-certificate carries an authority key identifier that names the key signing it by the SHA-1 of its bits.");
        return null;
    }

    /// <summary>
    /// The ceremony a cross-certificate is signed under. A ceremony the context names must exist,
    /// be approved and unexpired, be a <c>CrossCertifyCa</c> ceremony of the instance, and have
    /// agreed to these two roots in this direction, to their current certificates, to exactly
    /// <paramref name="pathLength"/> and to exactly <paramref name="notAfter"/>; anything else is
    /// <see cref="SigningRefusalReason.CeremonyNotApproved"/>. With none named, each root's scope
    /// must waive a key ceremony (<see cref="JudgeCeremonyRequirementAsync"/>).
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeCrossCeremonyAsync(ModularCADbContext db, CertificateAuthorityEntity issuer,
        CertificateAuthorityEntity subject, DateTime notAfter, int pathLength, SigningContext context, CancellationToken cancellationToken)
    {
        if (context.CeremonyId is not Guid ceremonyId)
            return await JudgeCeremonyRequirementAsync(db, issuer.SpaceId, cancellationToken)
                ?? await JudgeCeremonyRequirementAsync(db, subject.SpaceId, cancellationToken);

        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == ceremonyId, cancellationToken);
        if (ceremony == null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"No ceremony {ceremonyId} exists; the signer cross-certifies under a ceremony it can verify.");
        if (!string.Equals(ceremony.Status, "Approved", StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} is {ceremony.Status}, not Approved.");
        if (ceremony.ExpiresAt <= DateTime.UtcNow)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} expired at {ceremony.ExpiresAt:O}; its approval no longer stands.");
        if (!string.Equals(ceremony.OperationType, CrossCertifyCeremonyParameters.OperationType, StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is a {ceremony.OperationType} ceremony; a cross-certificate is signed only under a {CrossCertifyCeremonyParameters.OperationType} ceremony.");
        if (ceremony.SpaceId != null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved for {DescribeScope(ceremony.SpaceId)}; a cross-certification joins two scopes and is approved for the instance.");
        CrossCertifyCeremonyParameters? parameters;
        try
        {
            parameters = string.IsNullOrEmpty(ceremony.ParametersJson) ? null : CeremonyParametersJson.Read<CrossCertifyCeremonyParameters>(ceremony.ParametersJson);
        }
        catch (System.Text.Json.JsonException)
        {
            parameters = null;
        }
        if (parameters == null || !Guid.TryParse(ceremony.TargetEntityId, out var target) || target != parameters.SubjectCaId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} carries no readable cross-certification.");

        int? planned = null;
        if (parameters.IssuerCaId == issuer.Id && parameters.SubjectCaId == subject.Id)
            planned = parameters.SubjectPathLength;
        else if (parameters.Reverse && parameters.SubjectCaId == issuer.Id && parameters.IssuerCaId == subject.Id)
            planned = parameters.IssuerPathLength;
        if (planned == null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} did not approve a cross-certificate of CA {subject.Id} by CA {issuer.Id}.");
        var heads = parameters.IssuerCaId == issuer.Id
            ? (Issuer: parameters.IssuerCertificateId, Subject: parameters.SubjectCertificateId)
            : (Issuer: parameters.SubjectCertificateId, Subject: parameters.IssuerCertificateId);
        if (heads.Issuer != issuer.CertificateId || heads.Subject != subject.CertificateId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved for other certificates of CA {issuer.Id} and CA {subject.Id} than their current ones.");
        if (planned != pathLength)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} approved a path length of {planned}; this cross-certificate carries {pathLength}.");
        var approved = DateTime.SpecifyKind(parameters.NotAfter, DateTimeKind.Utc);
        if (Math.Abs((approved - notAfter).TotalSeconds) >= 1)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} approved a cross-certificate valid until {approved:O}; this one would be valid until {notAfter:O}.");
        return null;
    }
}
