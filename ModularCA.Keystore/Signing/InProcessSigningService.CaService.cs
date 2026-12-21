using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The rule for a CA taken out of service, held by the signer too, so it does not rest on the
/// node alone: "A disabled CA stops issuing, but continues responding and revoking through the
/// protocols it has enabled." A CA is out of service when it is disabled or deleted, in a
/// disabled or deleted space, or beneath a CA that is (<see cref="CaServiceHierarchy"/>, the
/// walk the node runs too). The signer reads the CA rows and spaces itself, from the database it
/// already reads for classification and ceremonies, never from the request's context; two small
/// queries for each signature it judges, never cached.
/// </summary>
public sealed partial class InProcessSigningService
{
    /// <summary>
    /// Refuses a signature that would issue for a CA out of service
    /// (<see cref="CaNotIssuingRefusal"/>), before the bytes are judged further:
    /// <list type="bullet">
    /// <item>a CA key signing under <see cref="SigningPurpose.Certificate"/>,
    /// <see cref="SigningPurpose.CaCertificateRenewal"/>, <see cref="SigningPurpose.CaRekey"/> or
    /// <see cref="SigningPurpose.CaCrossCertification"/> for a CA out of service, except that CA's
    /// own OCSP responder certificate (<see cref="IsOwnOcspResponderCertificateAsync"/>);</item>
    /// <item>a TSA key timestamping for a CA out of service;</item>
    /// <item>a certificate over the new key of a re-key of a CA out of service, and a CA
    /// certificate over a key generated for a new CA in a space that is off.</item>
    /// </list>
    /// CRLs, OCSP responses, SCEP and CMP protection are not judged here: a CA out of service
    /// keeps revoking and answering. The CA a renewal or a cross-certificate is for is judged
    /// where the signer finds it (<see cref="CaNotIssuingAsync"/>). A CA with no row the signer
    /// can read is refused as not issuing; a read that fails is refused as
    /// <see cref="StandingUnread"/>, never let through.
    /// </summary>
    private async Task<SigningRefusedException?> JudgeCaServiceAsync(Resolution resolved, byte[] data, SigningContext context, CancellationToken cancellationToken)
    {
        if (resolved.Refusal != null)
            return null;
        var owner = resolved.Owner;
        var timestamps = owner is { Kind: KeyKind.Tsa, CaId: not null } && context.Purpose == SigningPurpose.Tsa;
        var caSigns = owner is { Kind: KeyKind.Ca, CaId: not null } && context.Purpose is SigningPurpose.Certificate
            or SigningPurpose.CaCertificateRenewal or SigningPurpose.CaRekey or SigningPurpose.CaCrossCertification;
        var tbs = caSigns || resolved.Pending is { MayBecomeCa: true } ? SignedDataTypes.TbsCertificate(data) : null;
        // The key a CA certificate would be over: the pending key signing its own, or the one a CA key certifies.
        var subjectKey = tbs == null ? null : resolved.Pending ?? FindPending(SignedDataTypes.Spki(tbs.SubjectPublicKeyInfo));
        if (!timestamps && !caSigns && subjectKey is not { MayBecomeCa: true })
            return null;

        try
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            var hierarchy = await CaServiceHierarchy.LoadAsync(db, cancellationToken);

            if (timestamps && Stopped(hierarchy, owner!.CaId!.Value, "timestamp") is { } tsaRefusal)
                return tsaRefusal;
            if (caSigns && Stopped(hierarchy, owner!.CaId!.Value, "certificate") is { } refusal)
            {
                if (hierarchy.Nodes.ContainsKey(owner.CaId.Value) && context.Purpose == SigningPurpose.Certificate && tbs != null
                    && await IsOwnOcspResponderCertificateAsync(db, owner, tbs, subjectKey, cancellationToken))
                    return null;
                return refusal;
            }
            if (subjectKey is { MayBecomeCa: true } && tbs != null)
            {
                if (subjectKey.RekeyOfCaId is Guid rekeyed && Stopped(hierarchy, rekeyed, "certificate over its new key") is { } rekeyRefusal)
                    return rekeyRefusal;
                if (subjectKey.RekeyOfCaId == null && subjectKey.SpaceId is Guid space && hierarchy.OffSpaces.TryGetValue(space, out var off))
                    return CaNotIssuingRefusal.Create(
                        $"The signer refused: the space {space} the new CA would belong to was {(off.Deleted ? "deleted" : "disabled")}, so no CA certificate is signed for it.");
            }
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return StandingUnread(owner?.CaId ?? subjectKey?.RekeyOfCaId, ex);
        }
    }

    /// <summary>
    /// The refusal of a signature that would issue for CA <paramref name="caId"/> while it is out
    /// of service or has no row, or null while it issues; read afresh through <paramref name="db"/>.
    /// A failed read is refused too (<see cref="StandingUnread"/>).
    /// </summary>
    /// <param name="db">The database the signer reads.</param>
    /// <param name="caId">The CA the signature would issue for.</param>
    /// <param name="what">What would be signed, for the message: "renewal of its certificate".</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    private async Task<SigningRefusedException?> CaNotIssuingAsync(ModularCADbContext db, Guid caId, string what, CancellationToken cancellationToken)
    {
        try
        {
            return Stopped(await CaServiceHierarchy.LoadAsync(db, cancellationToken), caId, what);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return StandingUnread(caId, ex);
        }
    }

    /// <summary>
    /// The refusal for CA <paramref name="caId"/> when <paramref name="hierarchy"/> holds it out
    /// of service, or holds no row for it at all: the signer issues only for a CA it can see in
    /// service. Null while it issues.
    /// </summary>
    private static SigningRefusedException? Stopped(CaServiceHierarchy hierarchy, Guid caId, string what)
    {
        if (!hierarchy.Nodes.ContainsKey(caId))
            return CaNotIssuingRefusal.Create($"The signer refused: CA {caId} has no row the signer can read, so it signs no {what}.");
        var stop = hierarchy.StopOf(caId);
        return stop.OutOfService ? NotIssuing(caId, stop, what) : null;
    }

    /// <summary>
    /// The refusal when the signer could not read whether a CA is in service: it signs nothing
    /// it would have to judge, logged as an error. Not a <see cref="CaNotIssuingRefusal"/>, so the
    /// log, the audit and the node tell it from a CA that is not issuing.
    /// </summary>
    private SigningRefusedException StandingUnread(Guid? caId, Exception ex)
    {
        _logger.LogError(ex, "Signer: could not read whether CA {CaId} is in service; the signature is refused", caId);
        return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
            $"The signer could not read whether CA {caId} is in service ({ex.GetType().Name}), so it signs nothing it would have to judge for it. Try again once the database answers.");
    }

    /// <summary>The refusal of activating a new key of CA <paramref name="caId"/> while it is out of service, or null.</summary>
    private async Task<SigningRefusedException?> CaNotIssuingActivationAsync(Guid caId, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        return await CaNotIssuingAsync(scope.ServiceProvider.GetRequiredService<ModularCADbContext>(), caId, "activation of a new key", cancellationToken);
    }

    /// <summary>The refusal for CA <paramref name="caId"/>, stopped as <paramref name="stop"/> says, naming no other CA or space.</summary>
    private static SigningRefusedException NotIssuing(Guid caId, CaServiceHierarchy.Stop stop, string what)
    {
        var why = stop.Kind switch
        {
            CaServiceHierarchy.StopKind.Self => stop.SelfDeleted ? "it was deleted" : "it is disabled",
            CaServiceHierarchy.StopKind.OwnSpace => stop.Space!.Deleted ? "the space that holds it was deleted" : "the space that holds it is disabled",
            CaServiceHierarchy.StopKind.ParentDeleted => "a CA above it was deleted",
            CaServiceHierarchy.StopKind.ParentSpace => "a CA above it is in a disabled space",
            _ => "a CA above it is disabled",
        };
        return CaNotIssuingRefusal.Create(
            $"The signer refused: CA {caId} is not issuing ({why}), so it signs no {what}. It still signs CRLs and OCSP answers.");
    }

    /// <summary>
    /// Whether a certificate CA <paramref name="owner"/> would sign while out of service is its own
    /// delegated OCSP responder certificate, the one certificate such a CA still signs, as far as
    /// the signer can see it, mirroring the node's own exception: OCSP is on for the instance and
    /// not switched off for the CA; the subject key is a delegated key this signer generated for
    /// that CA and holds uncommitted; the certificate is not a CA, carries no CA key usage, no
    /// name constraints and no alternative names; its extended key usage is OCSP signing and
    /// nothing else; and its subject is the CA's responder subject, derived from the CA's own
    /// certificate as the node derives it (<see cref="OwnOcspResponderSubjects"/>). A TSA or CMP
    /// certificate, or one with any other usage, is refused.
    /// </summary>
    private static async Task<bool> IsOwnOcspResponderCertificateAsync(
        ModularCADbContext db, CachedOwner owner, TbsCertificateStructure tbs, PendingKey? subjectKey, CancellationToken cancellationToken)
    {
        if (subjectKey is not { MayBecomeCa: false } || subjectKey.CaId != owner.CaId)
            return false;
        try
        {
            var shape = SignedDataTypes.Shape(tbs);
            if (shape.IsCa || shape.CaKeyUsages || shape.NameConstraints || !shape.OcspSigning)
                return false;
            var extensions = tbs.Extensions!;
            if (extensions.GetExtension(X509Extensions.SubjectAlternativeName) != null)
                return false;
            var usages = ExtendedKeyUsage.GetInstance(Asn1Object.FromByteArray(extensions.GetExtension(X509Extensions.ExtendedKeyUsage).Value.GetOctets())).GetAllUsages();
            if (usages.Count != 1 || usages[0].Id != KeyPurposeID.id_kp_OCSPSigning.Id)
                return false;
            if (!OwnOcspResponderSubjects(owner.Certificate).Any(s => tbs.Subject.Equivalent(s, true)))
                return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }

        var flag = ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName("OCSP");
        if (!await db.FeatureFlags.AsNoTracking().AnyAsync(f => f.Name == flag && f.Enabled, cancellationToken))
            return false;
        var caId = owner.CaId!.Value;
        return !await db.CaProtocolConfigs.AsNoTracking().AnyAsync(pc => pc.CaId == caId && pc.Protocol == "OCSP" && !pc.IsEnabled, cancellationToken);
    }

    /// <summary>
    /// The subjects a CA's OCSP responder certificate may carry: <c>CN=</c> the CA's common name
    /// and "OCSP Responder" (<see cref="InfrastructureNames.CommonName"/>), alone, or appended to
    /// the first directory-name subtree the CA's own name constraints permit, the two forms the
    /// node chooses between.
    /// </summary>
    private static IEnumerable<X509Name> OwnOcspResponderSubjects(X509Certificate caCert)
    {
        const string certType = InfrastructureNames.OcspResponderCertType;
        var cn = InfrastructureNames.CommonName(InfrastructureNames.FirstCommonName(caCert.SubjectDN, certType), certType);
        yield return new X509Name(new List<DerObjectIdentifier> { X509Name.CN }, new List<string> { cn });

        var constraints = caCert.CertificateStructure.TbsCertificate.Extensions?.GetExtension(X509Extensions.NameConstraints);
        if (constraints == null)
            yield break;
        var permitted = NameConstraints.GetInstance(Asn1Object.FromByteArray(constraints.Value.GetOctets())).PermittedSubtreesValue;
        var directory = permitted?.GetElements().FirstOrDefault(s => s.Base.TagNo == GeneralName.DirectoryName);
        if (directory == null)
            yield break;
        var prefix = X509Name.GetInstance(directory.Base.Name);
        var oids = prefix.GetOidList().ToList();
        var values = prefix.GetValueList().ToList();
        oids.Add(X509Name.CN);
        values.Add(cn);
        yield return new X509Name(oids, values);
    }
}
