using ModularCA.Shared.Errors;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Authorization;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;
using System.Text.Json;

namespace ModularCA.Core.Services;

/// <summary>
/// Creates Certificate Authorities at runtime: has the signer generate the key, signs the CA
/// certificate through it (self-signed for a root, by the parent for an intermediate), persists
/// the rows, and commits the key to its certificate so the signer holds and registers it.
/// </summary>
/// <remarks>
/// No private key passes through this service. A new key is generated inside the signer under
/// the ceremony context and held pending there: it signs the CA certificate or CSR and the
/// CA's infrastructure certificates under that context only, and is written nowhere. Once the
/// database transaction that names the CA has committed, each key is committed to its
/// certificate row, which is when the signer appends it to the keystore and registers the
/// identity. A failure anywhere before that retires the pending keys, so nothing usable is left
/// behind; a failure while committing compensates the rows as a failed keystore write always has.
/// </remarks>
public class CaCreationService(
    ModularCADbContext db,
    ICrlService crlService,
    ICaServiceUrlService caServiceUrls,
    ICsrService csrService,
    ICertificateIssuanceService issuanceService,
    SystemConfig systemConfig,
    ILogger<CaCreationService> logger,
    ISigningService signer,
    IAuditService? audit = null,
    ModularCA.Shared.Modes.IInstanceModeGate? modeGate = null)
{
    /// <summary>The PQC Only guard over this service's database context.</summary>
    private readonly PqcOnlyGuard pqcOnly = new(db);

    /// <summary>
    /// Asked before the signer is asked to generate a key: a key operation waits for full mode.
    /// Null (bootstrap, tests) is an instance nobody set a mode on.
    /// </summary>
    private void RequireFullModeForKeyOperation(string what)
        => ModularCA.Shared.Modes.InstanceModeGate.ThrowIfRefused(modeGate, ModularCA.Shared.Modes.ModeOperation.Frozen, what);

    /// <summary>The caller identity CA creation asks the signer under; the signer audits it with every decision.</summary>
    /// <summary>
    /// What the signer is told, for its journal, about a certificate signed while a CA is
    /// created or its delegated signers are reissued: the space it belongs to and, when a
    /// ceremony licensed it, that ceremony as what it answers. It rides the ceremony context
    /// and is read only when that context signs a certificate.
    /// </summary>
    private static IssuanceOrigin CaCreationOrigin(Guid? spaceId, Guid? ceremonyId) => new(
        Answers: new IssuanceAnswers(ModularCA.Journal.AnswersKind.None, ceremonyId?.ToString("D")),
        Belongs: spaceId is Guid space ? new IssuanceBelongs(Space: space.ToString("D")) : null,
        Protocol: "CaCreation");

    private const string SignerCaller = nameof(CaCreationService);

    /// <summary>
    /// Whether the signer holds the key of certificate <paramref name="certificateId"/> among
    /// the keys of <paramref name="ca"/>. Asked before a CA is used as a parent or as the issuer
    /// of a new infrastructure certificate, so a missing key is reported as it was when the
    /// keystore was consulted directly. An SSH CA key the signer lists is never that key
    /// (<see cref="X509SignerKeys"/>).
    /// </summary>
    private async Task<bool> SignerHoldsKeyAsync(CertificateAuthorityEntity ca, Guid certificateId)
    {
        var keys = await signer.ListKeysAsync(SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, ca.Id, ca.SpaceId));
        return X509SignerKeys.Holds(keys, certificateId);
    }

    /// <summary>
    /// Retires pending keys after a failure, best-effort: the failure that is being unwound is
    /// the one to report, and a key that cannot be retired is logged, not thrown.
    /// </summary>
    private async Task RetireQuietlyAsync(SigningContext ceremony, params KeyRef?[] keys)
    {
        foreach (var key in keys)
        {
            if (key == null) continue;
            try
            {
                await signer.RetireKeyAsync(key, ceremony);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Pending key {Key} could not be retired after a failed CA operation.", key);
            }
        }
    }

    /// <summary>
    /// Commits each generated key to its certificate in order. If one fails, the keys not yet
    /// committed are retired, and the failure propagates for the caller to compensate.
    /// </summary>
    private async Task CommitKeysAsync(SigningContext ceremony, IReadOnlyList<(KeyRef Key, Guid CertificateId)> keys)
    {
        for (var i = 0; i < keys.Count; i++)
        {
            try
            {
                await signer.CommitKeyAsync(keys[i].Key, keys[i].CertificateId, ceremony);
            }
            catch
            {
                await RetireQuietlyAsync(ceremony, keys.Skip(i).Select(k => (KeyRef?)k.Key).ToArray());
                throw;
            }
        }
    }
    // Shared helper used by the root/intermediate builders below to
    // synthesize the CDP / AIA URL lists a new CA will carry in its own cert.
    // For roots (self-signed) we don't emit any — there is no issuer to point at.
    // For intermediates we resolve the PARENT CA's service URLs so the cert's AIA
    // points back at the issuing CA and its CDP references the parent's CRL. The
    // list is then deduped and sanitized before being injected into the generator.
    private async Task<ResolvedCaServiceUrls> ResolveParentServiceUrlsAsync(Guid parentCaCertificateId)
    {
        try
        {
            return await caServiceUrls.ResolveForCaAsync(parentCaCertificateId);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Failed to resolve parent CA service URLs for CDP/AIA; skipping extensions.");
            return new ResolvedCaServiceUrls(new List<string>(), new List<string>(), new List<string>());
        }
    }

    /// <summary>
    /// Adds the CRL distribution points and the authority information access (OCSP and CA
    /// issuers) that <paramref name="resolved"/> holds to a CA certificate being built; an
    /// extension with no URL is left out. Shared with the renewal of a CA certificate.
    /// </summary>
    public static void AddCdpAndAiaFromResolved(X509V3CertificateGenerator certGen, ResolvedCaServiceUrls resolved)
    {
        var cdpUrls = resolved.CdpUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var ocspUrls = resolved.OcspUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var caIssuerUrls = resolved.CaIssuerUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        if (cdpUrls.Count > 0)
        {
            var distributionPoints = cdpUrls.Select(url =>
                new DistributionPoint(
                    new DistributionPointName(
                        new GeneralNames(new GeneralName(GeneralName.UniformResourceIdentifier, url))),
                    null, null))
                .ToArray();
            certGen.AddExtension(X509Extensions.CrlDistributionPoints, false, new CrlDistPoint(distributionPoints));
        }

        var accessDescriptions = new List<AccessDescription>();
        foreach (var ocspUrl in ocspUrls)
        {
            accessDescriptions.Add(new AccessDescription(
                AccessDescription.IdADOcsp,
                new GeneralName(GeneralName.UniformResourceIdentifier, ocspUrl)));
        }
        foreach (var caIssuerUrl in caIssuerUrls)
        {
            accessDescriptions.Add(new AccessDescription(
                AccessDescription.IdADCAIssuers,
                new GeneralName(GeneralName.UniformResourceIdentifier, caIssuerUrl)));
        }

        if (accessDescriptions.Count > 0)
        {
            certGen.AddExtension(X509Extensions.AuthorityInfoAccess, false,
                new AuthorityInformationAccess(accessDescriptions.ToArray()));
        }
    }

    /// <summary>
    /// Throws <see cref="ArgumentException"/> when a new CA may not have this key: today an RSA key
    /// under 3072 bits (<see cref="CaKeyPolicy"/>). The last check before a CA key is generated,
    /// behind the ones the admin API makes before it opens a ceremony.
    /// </summary>
    private static void EnsureNewCaKeyAllowed(string keyAlgorithm, int keySize)
    {
        if (CaKeyPolicy.RefusalForNewCa(keyAlgorithm, keySize) is { } refusal)
            throw new ArgumentException(refusal);
    }

    /// <summary>
    /// Refuses a new CA key the certificate policy forbids or has sunset for CA certificates
    /// (<see cref="AlgorithmPolicyEvaluation"/>), as issuance refuses it. An intermediate meets
    /// the policy when its certificate is issued; a root is self-signed and meets it only here,
    /// so a root is checked before its key is generated, and a ceremony before it is opened. A
    /// key the key policy does not know is left to the check that names it.
    /// </summary>
    /// <param name="keyAlgorithm">The new CA's key algorithm.</param>
    /// <param name="keySize">Its key size or curve size.</param>
    /// <exception cref="ModularCA.Shared.Errors.CertificatePolicyViolationException">The policy refuses the key.</exception>
    public void EnsureCertPolicyAdmitsCaKey(string keyAlgorithm, int keySize)
    {
        keyAlgorithm = ProductNameOf(keyAlgorithm);
        if (!KeyAlgorithmPolicy.IsAllowed(keyAlgorithm, keySize))
            return;
        var refusals = AlgorithmPolicyEvaluation.Evaluate(systemConfig.CertPolicy, keyAlgorithm,
                KeyAlgorithmPolicy.FormatKeySizeForProfile(keyAlgorithm, keySize),
                KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize), isCaCertificate: true, DateTime.UtcNow)
            .Where(finding => finding.Blocks)
            .Select(finding => $"[{finding.Rule}] {finding.Message}")
            .ToList();
        if (refusals.Count > 0)
            throw new ModularCA.Shared.Errors.CertificatePolicyViolationException(refusals);
    }

    /// <summary>
    /// The earliest sunset date the certificate policy sets for the key or signature algorithm
    /// of CA certificate <paramref name="certificate"/>, or null when no rule names it or the
    /// policy is off. A link certificate of a root re-key ends no later than this, since it
    /// carries the earlier key.
    /// </summary>
    /// <param name="certificate">A CA certificate.</param>
    public DateTime? CaSunsetOf(Org.BouncyCastle.X509.X509Certificate certificate)
        => systemConfig.CertPolicy.Enabled
            ? SchedulerJobs.ComplianceScanJob.OutlivedSunset(certificate, DateTime.MaxValue, AlgorithmSunsetRule.ParseAll(systemConfig.CertPolicy.AlgorithmSunsetRules))?.Date
            : null;

    /// <summary>
    /// Creates a new self-signed root CA. Generates a key pair, builds and self-signs the
    /// CA certificate, stores it in DB and keystore, creates the CertificateAuthorityEntity,
    /// seeds protocol configs, and registers the new CA in the runtime registry.
    /// Optional <paramref name="nameConstraintsPermittedJson"/> and
    /// <paramref name="nameConstraintsExcludedJson"/> are baked into the cert via the
    /// NameConstraints extension AND copied onto the per-CA signing profile so the same
    /// constraints flow through to every leaf the CA later issues.
    /// <paramref name="ceremonyId"/> is the approved key ceremony this creation executes, when
    /// the space required one; the signer verifies it before it generates or commits a key.
    /// An invalid or reserved label, or a label or name another CA of the instance has
    /// (soft-deleted CAs included), is refused before any key is generated, and so is an RSA key
    /// under 3072 bits (<see cref="CaKeyPolicy.RefusalForNewCa(string, int)"/>, an
    /// <see cref="ArgumentException"/>) and a key the certificate policy forbids or has sunset
    /// for CA certificates (<see cref="EnsureCertPolicyAdmitsCaKey"/>).
    /// </summary>
    public async Task<CertificateAuthorityEntity> CreateRootAsync(
        string subjectCN, string? subjectO, string? subjectOU,
        string? subjectL, string? subjectST, string? subjectC,
        string keyAlgorithm, int keySize, int validityYears, string? label,
        Guid? spaceId,
        string? publicBaseUrl = null,
        string? nameConstraintsPermittedJson = null,
        string? nameConstraintsExcludedJson = null,
        Guid? ceremonyId = null)
    {
        EnsureNewCaKeyAllowed(keyAlgorithm, keySize);
        EnsureCertPolicyAdmitsCaKey(keyAlgorithm, keySize);
        return await CreateRootWithoutKeyRuleAsync(subjectCN, subjectO, subjectOU, subjectL, subjectST, subjectC,
            keyAlgorithm, keySize, validityYears, label, spaceId, publicBaseUrl,
            nameConstraintsPermittedJson, nameConstraintsExcludedJson, ceremonyId);
    }

    /// <summary>
    /// <see cref="CreateRootAsync"/> without the rule for a new CA's key (<see cref="CaKeyPolicy"/>);
    /// everything else is the same. Not reachable from the API: it exists so that tests can stand
    /// up a CA as an install made before 0.4.5 may hold one, with an RSA 2048 key, without the
    /// rule itself being loosened. PQC Only mode is enforced here, for both, before the key is
    /// generated (<see cref="PqcOnlyGuard.EnsureNewCaAsync"/>): a root in a scope in the mode must
    /// have a post-quantum key. A public base URL that is not an absolute http or https URL is
    /// refused before that (<see cref="EnsurePublicBaseUrl"/>).
    /// </summary>
    internal async Task<CertificateAuthorityEntity> CreateRootWithoutKeyRuleAsync(
        string subjectCN, string? subjectO, string? subjectOU,
        string? subjectL, string? subjectST, string? subjectC,
        string keyAlgorithm, int keySize, int validityYears, string? label,
        Guid? spaceId,
        string? publicBaseUrl = null,
        string? nameConstraintsPermittedJson = null,
        string? nameConstraintsExcludedJson = null,
        Guid? ceremonyId = null)
    {
        keyAlgorithm = ProductNameOf(keyAlgorithm);
        EnsurePublicBaseUrl(publicBaseUrl);
        await EnsureNamingAsync(subjectCN, label);
        await pqcOnly.EnsureNewCaAsync(spaceId, keyAlgorithm, parentCertificate: null, parentSpaceId: null, parentName: null);

        // The key is generated inside the signer and held pending under this ceremony context:
        // it signs only under it until it is committed to the certificate row, and is retired
        // if anything fails before then. The ceremony's id rides the context so the signer can
        // verify the approval itself.
        var ceremony = SigningContext.ForScope(SignerCaller, SigningPurpose.Ceremony, spaceId, ceremonyId: ceremonyId) with { Issuance = CaCreationOrigin(spaceId, ceremonyId) };
        RequireFullModeForKeyOperation("Generating a CA key");
        var generated = await signer.GenerateKeyAsync(
            new KeySpec(keyAlgorithm, KeyAlgorithmPolicy.FormatKeySizeForProfile(keyAlgorithm, keySize)), ceremony);
        X509Certificate newCaCert;
        CertificateEntity certEntity;
        try
        {
            (newCaCert, certEntity) = await SelfSignRootAsync(generated, ceremony,
                subjectCN, subjectO, subjectOU, subjectL, subjectST, subjectC,
                keyAlgorithm, keySize, validityYears, nameConstraintsPermittedJson, nameConstraintsExcludedJson);
        }
        catch
        {
            await RetireQuietlyAsync(ceremony, generated.Key);
            throw;
        }

        try
        {
            return await PersistAndRegisterAsync(
                certEntity, newCaCert, generated.Key, ceremony, subjectCN, label,
                spaceId: spaceId,
                caType: "Root", parentCaId: null,
                parentCertificateId: null,
                publicBaseUrl: publicBaseUrl,
                nameConstraintsPermittedJson: nameConstraintsPermittedJson,
                nameConstraintsExcludedJson: nameConstraintsExcludedJson);
        }
        catch
        {
            await RemoveUnregisteredRootAsync(certEntity.CertificateId);
            throw;
        }
    }

    /// <summary>
    /// Builds the self-signed root certificate over the public half of the generated key, signs
    /// it through the signer with the pending key under the ceremony context, and stores its
    /// row. Self-signed roots cannot go through the pipeline (no parent signing profile).
    /// </summary>
    private async Task<(X509Certificate Certificate, CertificateEntity Entity)> SelfSignRootAsync(
        GeneratedKey generated, SigningContext ceremony,
        string subjectCN, string? subjectO, string? subjectOU,
        string? subjectL, string? subjectST, string? subjectC,
        string keyAlgorithm, int keySize, int validityYears,
        string? nameConstraintsPermittedJson, string? nameConstraintsExcludedJson)
    {
        var publicKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var subjectDN = BuildSubjectDN(subjectCN, subjectO, subjectOU, subjectL, subjectST, subjectC);

        // 17 bytes with a forced 0x00 high byte guarantees a positive
        // BigInteger while preserving a full 128 bits of randomness in the magnitude.
        var serialBytes = new byte[17];
        serialBytes[0] = 0x00;
        RandomNumberGenerator.Fill(serialBytes.AsSpan(1));
        var serial = new BigInteger(1, serialBytes);
        var notBefore = CertificateValidityUtil.DefaultNotBefore();
        var notAfter = DateTime.UtcNow.AddYears(validityYears);

        var certGen = new X509V3CertificateGenerator();
        certGen.SetSerialNumber(serial);
        certGen.SetIssuerDN(subjectDN);   // Self-signed: issuer = subject
        certGen.SetSubjectDN(subjectDN);
        certGen.SetNotBefore(notBefore);
        certGen.SetNotAfter(notAfter);
        certGen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(publicKey));

        certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));

        var subPubKeyInfo = SubjectPublicKeyInfo.GetInstance(generated.PublicKeyDer);
        certGen.AddExtension(X509Extensions.SubjectKeyIdentifier, false,
            X509ExtensionUtilities.CreateSubjectKeyIdentifier(subPubKeyInfo));

        // AKI = own SKI for self-signed
        certGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(subPubKeyInfo));

        // Routed through the shared rules rather than trusting the literal above. This is the
        // third place in the solution that builds a cA=TRUE certificate (the others being
        // BouncyCastleCertificateAuthority for the bootstrap root and CertificateBuilderService
        // for intermediates), and it is the path an operator actually takes to create a root at
        // runtime. The bits here are hardcoded and correct today, so both calls are no-ops — the
        // point is that a later edit to this list cannot silently produce a non-compliant root.
        const string rootUsageDescription = "digitalSignature, keyCertSign, cRLSign";
        var rootUsageFlags = CaCertificateRules.ApplyRequiredKeyUsages(
            isCa: true,
            KeyUsage.KeyCertSign | KeyUsage.CrlSign | KeyUsage.DigitalSignature,
            out _);
        CaCertificateRules.EnsureKeyUsagesPermitted(true, rootUsageFlags, new[] { rootUsageDescription });

        certGen.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(rootUsageFlags));

        // NameConstraints (critical) — bake the operator-supplied permitted /
        // excluded subtree lists into the CA cert at build time. The same JSON payloads
        // are also copied onto the per-CA signing profile in PersistAndRegisterAsync so
        // downstream issuance honours the same constraints.
        var nameConstraints = CertificateBuilderService.BuildNameConstraints(nameConstraintsPermittedJson, nameConstraintsExcludedJson);
        if (nameConstraints != null)
        {
            certGen.AddExtension(X509Extensions.NameConstraints, true, nameConstraints);
        }

        // Self-sign through the signer with the pending key. Route through KeyAlgorithmPolicy so
        // the curve/hash pairing is centralised (P-256→SHA-256, P-384→SHA-384, P-521→SHA-512).
        var sigAlgName = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize);
        var signatureFactory = new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.FromName(sigAlgName), ceremony);
        var newCaCert = certGen.Generate(signatureFactory);

        // Build and store the cert entity directly, then register the CA.
        var certEntity = BuildCaCertEntity(newCaCert, parentCertificateId: null);
        db.Certificates.Add(certEntity);
        await db.SaveChangesAsync();
        return (newCaCert, certEntity);
    }

    /// <summary>
    /// Whether the CA certificate <paramref name="caCertificate"/> may sign the certificate of
    /// another CA: it is a CA certificate, and its basic constraints either carry no path length or
    /// one of at least 1. An intermediate this product creates carries path length 0, so it signs
    /// end-entity certificates only. The signer holds a CA to its path length and refuses the
    /// certificate of a CA under one; this is the same rule asked before a ceremony is opened or a
    /// key generated, so the refusal names the reason and leaves nothing behind.
    /// </summary>
    /// <param name="caCertificate">The would-be parent's own certificate.</param>
    public static bool MaySignSubordinateCa(X509Certificate caCertificate)
        // BouncyCastle: -1 when not a CA, int.MaxValue for a CA without a path length, else the path length.
        => caCertificate.GetBasicConstraints() > 0;

    /// <summary>What a caller is told when <see cref="MaySignSubordinateCa"/> refuses the parent named <paramref name="parentName"/>.</summary>
    /// <param name="parentName">The parent CA's name.</param>
    public static string ParentCannotSignCaMessage(string? parentName)
        => $"The CA '{parentName}' cannot sign another CA: its certificate allows only end-entity certificates under it "
         + "(path length 0). Choose a root CA as the parent.";

    /// <summary>
    /// Creates a new intermediate CA signed by the specified parent CA. Generates a key pair,
    /// builds the CA certificate signed by the parent, stores it in DB and keystore,
    /// creates the CertificateAuthorityEntity, seeds protocol configs, and registers at runtime.
    /// Optional <paramref name="nameConstraintsPermittedJson"/> /
    /// <paramref name="nameConstraintsExcludedJson"/> are baked into the cert's NameConstraints
    /// extension AND copied onto the per-CA signing profile so downstream issuance honours
    /// the same constraints. <paramref name="ceremonyId"/> is the approved key ceremony this
    /// creation executes, when the space required one; the signer verifies it before it
    /// generates or commits a key. A parent that is disabled, deleted, in a disabled space,
    /// beneath a disabled CA (<see cref="CaServiceRule"/>), revoked or outside its validity is refused (see <see cref="Helpers.IssuingCaGuard"/>) before any key is generated,
    /// as is an invalid or reserved label, or a label or name another CA of the instance has, and
    /// an RSA key under 3072 bits (<see cref="CaKeyPolicy.RefusalForNewCa(string, int)"/>). A
    /// <paramref name="certProfileId"/> that <see cref="CertProfileScope"/> does not admit for the
    /// parent and the new CA's space is reported as not found, like a missing one. A key the
    /// parent's signing profile or the CA certificate profile does not list is refused before any
    /// key is generated too, naming the profile and the list (<see cref="EnsureProfilesAdmitCaKey"/>).
    /// A Composite ML-DSA key is taken by either of its names and kept by its product name.
    /// In a PQC Only scope (the new CA's or the parent's), a key that is not post-quantum and a
    /// parent whose chain is not are refused before any key is generated
    /// (<see cref="PqcOnlyGuard.EnsureNewCaAsync"/>), and issuance judges the certificate again.
    /// So is a public base URL that is not an absolute http or https URL (<see cref="EnsurePublicBaseUrl"/>).
    /// </summary>
    public async Task<CertificateAuthorityEntity> CreateIntermediateAsync(
        CertificateAuthorityEntity parentCa, CertificateEntity parentCert,
        string subjectCN, string? subjectO, string? subjectOU,
        string? subjectL, string? subjectST, string? subjectC,
        string keyAlgorithm, int keySize, int validityYears, string? label,
        Guid? spaceId,
        string? publicBaseUrl = null,
        Guid? certProfileId = null,
        string? nameConstraintsPermittedJson = null,
        string? nameConstraintsExcludedJson = null,
        Guid? ceremonyId = null)
    {
        EnsureNewCaKeyAllowed(keyAlgorithm, keySize);
        keyAlgorithm = ProductNameOf(keyAlgorithm);
        EnsurePublicBaseUrl(publicBaseUrl);
        await EnsureNamingAsync(subjectCN, label);

        var parentBcCert = CertificateUtil.ParseFromPem(parentCert.Pem);
        if (parentCa.IsDeleted || !parentCa.IsEnabled)
            throw new ConfigurationValidationException(
                $"The parent CA '{parentCa.Name}' is disabled or deleted and cannot sign an intermediate.", ErrorCodes.IssuingCaDisabled);
        if (await CaServiceRule.StatusAsync(db, parentCa) is { OutOfService: true } parentState)
            throw new ConfigurationValidationException(
                $"The parent CA '{parentCa.Name}' cannot sign an intermediate. {parentState.Sentence(causeVisible: false)}", ErrorCodes.IssuingCaDisabled);
        await IssuingCaGuard.EnsureUsableAsync(db, parentCert, parentBcCert, requireAuthority: true, DateTime.UtcNow);
        if (!MaySignSubordinateCa(parentBcCert))
            throw new ConfigurationValidationException(ParentCannotSignCaMessage(parentCa.Name), ErrorCodes.ParentCaCannotSignCa);
        if (!await SignerHoldsKeyAsync(parentCa, parentCert.CertificateId))
            throw new InvalidOperationException("Parent CA private key not found in keystore");
        await pqcOnly.EnsureNewCaAsync(spaceId, keyAlgorithm, parentCert, parentCa.SpaceId, parentCa.Name);

        // Resolve parent CA's signing profile for the issuance pipeline
        var parentSigningProfile = await db.SigningProfiles
            .FirstOrDefaultAsync(sp => sp.IssuerId == parentCert.CertificateId)
            ?? throw new InvalidOperationException("Parent CA signing profile not found.");

        // Look up the CA cert profile — use the operator-selected profile or fall back to default
        CertProfileEntity caCertProfile;
        if (certProfileId.HasValue)
        {
            await EnsureCaCertProfileAdmittedAsync(certProfileId, parentCa.Id, spaceId);
            caCertProfile = await db.CertProfiles.FirstAsync(cp => cp.Id == certProfileId.Value);
        }
        else
        {
            caCertProfile = await db.CertProfiles.FirstOrDefaultAsync(cp => cp.IsCaProfile && cp.Name == SystemCertProfiles.MainCa)
                ?? throw new InvalidOperationException("Default CA Certificate Profile not found. Run bootstrap to seed profiles.");
        }

        EnsureProfilesAdmitCaKey(keyAlgorithm, keySize, parentCa.Name, parentSigningProfile, caCertProfile);

        // The issuance pipeline reads the signing profile from the database by id, so the only
        // way to hand it the intermediate's name constraints and pathLen is to stamp them onto
        // the parent's profile for the duration of the call.
        //
        // This was described as "in-memory only", and it was not. parentSigningProfile is tracked
        // (no AsNoTracking above), and both GenerateInfrastructureCsrAsync and
        // IssueCertificateAsync call SaveChangesAsync on this same scoped context — so the
        // temporary values were committed. The old restore then set the fields back in memory and
        // marked the entry Unchanged, which tells EF there is nothing to write, so the correct
        // values were never persisted. Creating a single intermediate therefore left the parent
        // CA's signing profile permanently holding MaxPathLength = 0 and the intermediate's name
        // constraints, silently changing policy for every certificate that profile signed
        // afterwards.
        //
        // The restore is now in a finally block and is actually saved, so a failure part-way
        // through issuance cannot leave the mutation behind either.
        //
        // A window remains: between the stamp and the restore, a concurrent request reading this
        // profile from its own DbContext sees the temporary values. Closing that properly means
        // threading the constraints through the issuance pipeline as explicit parameters rather
        // than smuggling them via a shared row — worth doing, but a wider change than this fix.
        var origPermitted = parentSigningProfile.NameConstraintsPermitted;
        var origExcluded = parentSigningProfile.NameConstraintsExcluded;
        var origMaxPath = parentSigningProfile.MaxPathLength;

        // The intermediate's key is generated inside the signer and held pending under this
        // ceremony context; it signs the CSR under it, and is retired if anything fails before
        // it is committed to the issued certificate. The ceremony's id rides the context so the
        // signer can verify the approval itself.
        var ceremony = SigningContext.ForScope(SignerCaller, SigningPurpose.Ceremony, spaceId, ceremonyId: ceremonyId) with { Issuance = CaCreationOrigin(spaceId, ceremonyId) };
        RequireFullModeForKeyOperation("Generating a CA key");
        var generated = await signer.GenerateKeyAsync(
            new KeySpec(keyAlgorithm, KeyAlgorithmPolicy.FormatKeySizeForProfile(keyAlgorithm, keySize)), ceremony);

        IssuanceResult result;
        Guid csrId;
        CertificateEntity? certEntity;
        try
        {
        try
        {
            if (!string.IsNullOrWhiteSpace(nameConstraintsPermittedJson))
                parentSigningProfile.NameConstraintsPermitted = nameConstraintsPermittedJson;
            if (!string.IsNullOrWhiteSpace(nameConstraintsExcludedJson))
                parentSigningProfile.NameConstraintsExcluded = nameConstraintsExcludedJson;
            parentSigningProfile.MaxPathLength = 0; // pathLenConstraint=0 for intermediates

            // Build subject DN
            var subjectDnStr = BuildSubjectDnText(subjectCN, subjectO, subjectOU, subjectL, subjectST, subjectC);

            // Generate the CSR over the pending key, signed through the signer, and issue it
            // through the standard pipeline: the parent is a registered CA whose key the signer
            // holds, so issuance resolves it by row like any other certificate.
            var csrSigner = new SigningServiceSignatureFactory(signer, generated.Key,
                SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize)), ceremony);
            csrId = await csrService.GenerateInfrastructureCsrAsync(
                subjectDnStr, keyAlgorithm, keySize, caCertProfile.Id, parentSigningProfile.Id,
                KeyCodec.PublicKey(generated.PublicKeyDer), csrSigner);

            var notBefore = CertificateValidityUtil.DefaultNotBefore();
            var notAfter = notBefore.AddYears(validityYears);
            if (notAfter > parentBcCert.NotAfter)
            {
                logger.LogWarning(
                    "Intermediate CA '{Name}' requested validity until {Requested:O} but parent CA expires {ParentExpiry:O}; clamping to parent expiry.",
                    subjectCN, notAfter, parentBcCert.NotAfter);
                notAfter = parentBcCert.NotAfter;
            }

            result = await issuanceService.IssueCaCertificateAsync(csrId, notBefore, notAfter, spaceId);
        }
        finally
        {
            // Restore AND persist. Marking the entry Unchanged (the old behaviour) discards the
            // restore instead of writing it.
            parentSigningProfile.NameConstraintsPermitted = origPermitted;
            parentSigningProfile.NameConstraintsExcluded = origExcluded;
            parentSigningProfile.MaxPathLength = origMaxPath;
            await db.SaveChangesAsync();
        }

        // Retrieve the stored cert entity via the CSR
        var csrEntity = await db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == csrId);
        certEntity = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == csrEntity!.IssuedCertificateId);
        if (certEntity == null)
            throw new InvalidOperationException("Issued intermediate CA certificate not found in database.");
        }
        catch
        {
            await RetireQuietlyAsync(ceremony, generated.Key);
            throw;
        }

        var newCaCert = CertificateUtil.ParseFromPem(result.Pem);

        return await PersistAndRegisterAsync(
            certEntity, newCaCert, generated.Key, ceremony, subjectCN, label,
            spaceId: spaceId,
            caType: "Intermediate", parentCaId: parentCa.Id,
            parentCertificateId: parentCert.CertificateId,
            publicBaseUrl: publicBaseUrl,
            nameConstraintsPermittedJson: nameConstraintsPermittedJson,
            nameConstraintsExcludedJson: nameConstraintsExcludedJson);
    }

    // ---- Shared helpers ----

    /// <summary>
    /// Persists the signed CA certificate to DB and keystore, creates the CA entity,
    /// creates a per-CA signing profile linked to existing cert profiles, seeds default
    /// protocol configs using that signing profile, creates a CRL schedule, generates
    /// and stores a TSA signer certificate, and registers in the runtime registry.
    /// When <paramref name="nameConstraintsPermittedJson"/> or
    /// <paramref name="nameConstraintsExcludedJson"/> are provided, the per-CA signing
    /// profile is created with those columns populated so leaf issuance through this CA
    /// inherits the same name constraints that were baked into the CA cert itself.
    /// </summary>
    /// <summary>
    /// Removes the certificate row of a self-signed root whose CA was never registered. The row is
    /// saved before the registering transaction opens, so a failed creation left it behind with
    /// no CA, no key and no way to revoke it. A row a registered CA points at is kept: the failure
    /// came after the registration. Best effort: the creation's own failure is the one reported.
    /// </summary>
    private async Task RemoveUnregisteredRootAsync(Guid certificateId)
    {
        try
        {
            db.ChangeTracker.Clear();
            var row = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == certificateId);
            if (row == null || await db.CertificateAuthorities.AnyAsync(c => c.CertificateId == certificateId)) return;
            db.Certificates.Remove(row);
            await db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "The certificate row of an unregistered root {CertificateId} could not be removed", certificateId);
        }
    }

    /// <summary>
    /// Creates a CA entity, its first certificate history row and first key generation
    /// (<see cref="CaKeyRing.InitialGeneration"/>), per-CA signing profile, authorization groups, CRL schedule,
    /// service URLs, TSA/OCSP certs, and protocol configs for an already-issued CA certificate.
    /// The cert must already be stored in the database (via the issuance pipeline or direct
    /// insert for self-signed roots). The keys are committed to the signer after DB commit:
    /// <paramref name="caKey"/> is the pending key the signer generated under
    /// <paramref name="ceremony"/>, and the infrastructure keys are generated the same way here.
    /// A null <paramref name="spaceId"/> creates an instance CA, whose groups are prefixed
    /// <c>system_</c>, as bootstrap names the system signing CA's. The per-CA signing profile of a
    /// CA in a PQC Only scope is seeded with the post-quantum algorithms of the seeded list alone
    /// (<see cref="PqcOnlyPolicy.Narrow"/>).
    /// </summary>
    private async Task<CertificateAuthorityEntity> PersistAndRegisterAsync(
        CertificateEntity certEntity,
        X509Certificate newCaCert,
        KeyRef caKey,
        SigningContext ceremony,
        string name,
        string? label,
        Guid? spaceId,
        string caType,
        Guid? parentCaId,
        Guid? parentCertificateId,
        string? publicBaseUrl = null,
        string? nameConstraintsPermittedJson = null,
        string? nameConstraintsExcludedJson = null)
    {
        // Validate the space exists and is enabled; the instance always is.
        string spaceSlug = "system";
        if (spaceId is Guid tid)
        {
            var space = await db.Spaces.FindAsync(tid);
            if (space == null || !space.IsEnabled)
                throw new ResourceNotFoundException(
                    "Space", $"Space '{tid}' not found or is disabled.", tid.ToString());
            spaceSlug = space.Slug;
        }

        // Validate the label against a strict char set BEFORE any DB work so we
        // never persist a CA whose label can escape CDP/AIA URLs or the /ca/{label} route.
        var caLabel = label ?? ToSafeLabel(name);
        CaLabelRules.Validate(caLabel);
        await CaLabelRules.EnsureUniqueAsync(db, caLabel, name);

        var inPqcOnlyMode = await pqcOnly.InModeAsync([spaceId]) != null;
        var seededAlgorithms = inPqcOnlyMode
            ? PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms)
            : KeyAlgorithmPolicy.SeededKeyAlgorithms;

        CertificateAuthorityEntity caEntity;
        SigningProfileEntity signingProfile;
        X509Certificate tsaCert;
        Guid tsaCertificateId;
        X509Certificate ocspCert;
        Guid ocspCertificateId;
        KeyRef? tsaKey = null;
        KeyRef? ocspKey = null;
        var leadsNotFollowed = new List<ProtocolDefault>();

        // Wrap every DB write in a single transaction so a mid-flight failure
        // leaves no orphan rows. The keys stay pending in the signer (file I/O is not
        // transactional) until after commit, when each is committed to its certificate. A
        // commit failure rolls back the DB and retires the pending keys, so the keystore is never
        // touched. If the DB commit succeeds but a key cannot be committed, the signer's append
        // path leaves a .bak of the prior file in place and the catch-handler below unwinds the
        // DB rows.
        await using var tx = await db.Database.BeginTransactionAsync();
        try
        {
            // A new CA issues itself a timestamp signer and an OCSP responder from these two
            // profiles. One that lists no usage would give it a responder that cannot answer.
            await EnsureInfrastructureProfileSuitsAsync(null, InfrastructureCertProfiles.Tsa);
            await EnsureInfrastructureProfileSuitsAsync(null, InfrastructureCertProfiles.OcspResponder);

            // For self-signed roots, link IssuerCertificateId back to the cert's own row.
            // For intermediates (issued via the pipeline), IssuerCertificateId is already set
            // by CertificateIssuanceService.
            if (parentCertificateId == null)
            {
                certEntity.IssuerCertificateId = certEntity.CertificateId;
                await db.SaveChangesAsync();
            }

            // Create a per-CA signing profile. NameConstraints are populated from the operator-
            // supplied JSON arrays so leaf issuance through this CA carries the same constraints
            // that were just baked into the CA cert above.
            signingProfile = new SigningProfileEntity
            {
                Name = $"{name} Signing Profile",
                Description = $"Default signing profile for {name}",
                IssuerId = certEntity.CertificateId,
                // The subject keys this CA may sign, for a sub-CA and an end-entity certificate
                // alike (the certificate profile narrows it further). It does not limit the key
                // the CA itself holds. The six SLH-DSA SHA2 sets are listed, so an intermediate
                // can be created under this CA with any set the forms offer. Narrowed in PQC Only.
                AllowedAlgorithms = JsonSerializer.Serialize(seededAlgorithms),
                // ServerAuth, ClientAuth — plus the two EKUs this CA needs to issue its OWN
                // infrastructure certificates.
                //
                // IssueInfrastructureCertAsync issues this CA's OCSP responder and TSA
                // certificates through this very signing profile, and issuance intersects the
                // cert profile's requested EKU against this allow-list. With only ServerAuth and
                // ClientAuth here, the intersection for "OCSP Responder Certificate Profile"
                // (which asks for OCSPSigning) was empty, the EKU was silently dropped, and the
                // CA issued itself a responder certificate lacking id-kp-OCSPSigning — which
                // OcspResponderService then refuses to use. Every CA created at runtime answered
                // OCSP with "unauthorized" as a result. Bootstrap-created CAs were unaffected
                // because their signing profile is seeded from the full EKU list.
                // Matches the six EKUs the bootstrap seeder grants its root
                // (BootstrapModularCA.cs: allowedRootCaExtendedOids). A CA created through the
                // admin UI should be able to issue exactly what a bootstrap-created CA can —
                // anything narrower silently drops usages the cert profile asked for, which the
                // operator only discovers when a certificate turns out to lack them.
                AllowedEKUs = JsonSerializer.Serialize(new[]
                {
                    "1.3.6.1.5.5.7.3.1",  // serverAuth
                    "1.3.6.1.5.5.7.3.2",  // clientAuth
                    "1.3.6.1.5.5.7.3.3",  // codeSigning
                    "1.3.6.1.5.5.7.3.4",  // emailProtection
                    "1.3.6.1.5.5.7.3.8",  // timeStamping   — also this CA's own TSA certificate
                    "1.3.6.1.5.5.7.3.9",  // OCSPSigning    — also this CA's own OCSP responder
                }),
                NameConstraintsPermitted = string.IsNullOrWhiteSpace(nameConstraintsPermittedJson) ? null : nameConstraintsPermittedJson,
                NameConstraintsExcluded = string.IsNullOrWhiteSpace(nameConstraintsExcludedJson) ? null : nameConstraintsExcludedJson,
                IsDefault = true,
            };
            db.SigningProfiles.Add(signingProfile);
            await db.SaveChangesAsync();

            // [CA-CREATE-DIAG] Capture certEntity.CertificateId and the signing profile's IssuerId at the
            // moment the profile is written, so we can see whether certEntity.CertificateId later changes
            // before it's assigned to the CA entity (which would explain IssuerId != CA.CertificateId).
            logger.LogWarning(
                "[CA-CREATE-DIAG] After signing-profile save for '{Name}': certEntity.CertificateId={CertId} signingProfile.Id={SpId} signingProfile.IssuerId={IssuerId}",
                name, certEntity.CertificateId, signingProfile.Id, signingProfile.IssuerId);

            // Link the leaf profiles CertProfileScope admits for the new CA: unbound ones, and
            // its space's profiles bound to no CA.
            var eligibleCertProfiles = await db.CertProfiles
                .Where(cp => !cp.IsCaProfile
                    && ((cp.SpaceId == null && cp.CertificateAuthorityId == null)
                        || (spaceId != null && cp.SpaceId == spaceId && cp.CertificateAuthorityId == null)))
                .ToListAsync();
            foreach (var cp in eligibleCertProfiles)
            {
                db.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity
                {
                    CertProfileId = cp.Id,
                    SigningProfileId = signingProfile.Id,
                });
            }
            await db.SaveChangesAsync();

            // Create CertificateAuthorityEntity
            caEntity = new CertificateAuthorityEntity
            {
                CertificateId = certEntity.CertificateId,
                Name = name,
                Label = caLabel,
                Type = caType,
                IsDefault = false,
                IsEnabled = true,
                ParentCaId = parentCaId,
                SpaceId = spaceId,
            };
            db.CertificateAuthorities.Add(caEntity);
            // The first entry of the CA's certificate history and its first key generation, in the
            // transaction that creates it.
            var createdAt = DateTime.UtcNow;
            if (CaCertificateHistory.InitialRow(caEntity.Id, certEntity, createdAt, ceremony.CeremonyId) is { } firstCertificate)
                db.CaCertificates.Add(firstCertificate);
            if (CaKeyRing.InitialGeneration(caEntity, certEntity, createdAt) is { } firstKey)
                db.CaKeyGenerations.Add(firstKey);
            await db.SaveChangesAsync();

            // Auto-generate per-CA authorization groups for all capability templates
            var templates = new[]
            {
                ("admin", "Administrator"),
                ("operator", "Operator"),
                ("auditor", "Auditor"),
                ("user", "Requester")
            };

            // Namespace group names with the space slug so two spaces can
            // have CAs with the same label without colliding on the CaGroups.Name index.
            var groupsCreated = 0;
            foreach (var (suffix, templateName) in templates)
            {
                // `{spaceSlug}_{caLabel}_{role}` — underscore separators
                // between the three segments remove the hyphen-boundary ambiguity in names
                // like `modularca_modularca-root-cert-1_admin`.
                var groupName = $"{spaceSlug}_{caLabel}_{suffix}";
                // Collisions here are NOT a silent skip anymore — they indicate
                // leftover groups or a reserved-name clash and must abort the creation so
                // the transaction rolls back rather than leaving a CA with fewer auth groups
                // than expected.
                if (await db.CaGroups.AnyAsync(g => g.Name == groupName))
                {
                    throw new ResourceConflictException(
                        $"Auto-generated group name '{groupName}' already exists. " +
                        $"Refusing to create CA '{name}' with fewer than {templates.Length} authorization groups.", ErrorCodes.NameAlreadyTaken);
                }

                var group = new CaGroupEntity
                {
                    Name = groupName,
                    DisplayName = $"{name} {templateName}",
                    CertificateAuthorityId = caEntity.Id,
                    TemplateName = templateName,
                    IsSystemGroup = false,
                    IsAutoGenerated = true,
                    RequiredQuorum = 1,
                    SpaceId = spaceId,
                    CreatedAt = DateTime.UtcNow
                };
                db.CaGroups.Add(group);
                groupsCreated++;
            }
            if (groupsCreated > 0)
                await db.SaveChangesAsync();

            // Seed capability grants and role assignments for each auto-generated group
            var autoGroups = await db.CaGroups
                .Where(g => g.CertificateAuthorityId == caEntity.Id && g.IsAutoGenerated)
                .ToListAsync();
            foreach (var group in autoGroups)
            {
                RoleAssignmentHelper.AssignBuiltInRoleToGroup(db, group, group.TemplateName!);
            }

            logger.LogInformation("Auto-generated {Count} authorization groups for CA '{Name}' (label={Label})", groupsCreated, name, caLabel);

            // Create CRL schedule for this CA (initial CRL generated after registry registration below)
            await CreateCrlScheduleAsync(certEntity, newCaCert, generateInitial: false);

            // Persist the per-CA public base URL; CDP/OCSP/AIA are auto-generated at cert-build time.
            // Intermediates inherit the parent CA's base URL when the operator didn't supply one.
            await CreateServiceUrlsAsync(certEntity, publicBaseUrl, parentCertificateId);

            // Issue TSA signer and OCSP responder certs through the standard CSR pipeline. The
            // new CA signs them with its pending key under the ceremony context: its row is not
            // committed yet, so the signer could not attribute a signature to it by row.
            (tsaCert, tsaCertificateId, tsaKey) = await IssueInfrastructureCertAsync(
                newCaCert, caKey, ceremony, caEntity, signingProfile,
                InfrastructureCertProfiles.Tsa, logger);

            (ocspCert, ocspCertificateId, ocspKey) = await IssueInfrastructureCertAsync(
                newCaCert, caKey, ceremony, caEntity, signingProfile,
                InfrastructureCertProfiles.OcspResponder, logger);

            // As on reissue: what came out is what a relying party sees.
            EnsureIssuedCertCarriesEku(tsaCert, IdKpTimeStampingOid, "TSA", creatingCa: true);
            EnsureIssuedCertCarriesEku(ocspCert, IdKpOcspSigningOid, "OCSP Responder", creatingCa: true);

            // Seed the protocol configurations from the defaults for the CA's scope (the space's,
            // else the instance's, else the built-in rule), with the per-CA signing profile and the
            // default's request profile, which holds the protocol's requests to its rules; a default
            // that names no certificate profile gives the one that request profile designates. A
            // protocol that cannot run on this CA's key starts off whatever its default says, and
            // so do SCEP and MSAE in a scope in PQC Only mode.
            // With no leaf profile at all there is nothing to issue under, and no row is written.
            var protocolDefaults = await ProtocolDefaults.ResolveAsync(db, spaceId, caEntity.Id);
            if (protocolDefaults.Any(d => d.CertProfileId != null))
            {
                var caKeyAlgorithm = CertificateUtil.ParseCertificate(newCaCert).KeyAlgorithm;
                foreach (var protocolDefault in protocolDefaults)
                {
                    db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
                    {
                        CaId = caEntity.Id,
                        Protocol = protocolDefault.Protocol,
                        IsEnabled = ProtocolDefaults.StartsEnabled(protocolDefault, caKeyAlgorithm, inPqcOnlyMode),
                        SigningProfileId = signingProfile.Id,
                        CertProfileId = protocolDefault.CertProfileId,
                        RequestProfileId = protocolDefault.RequestProfileId,
                    });
                    if (protocolDefault.RequestProfileLeadNotFollowed)
                    {
                        leadsNotFollowed.Add(protocolDefault);
                        logger.LogWarning(
                            "{Protocol} on new CA '{Name}' (label {Label}): request profile '{RequestProfile}' names no certificate profile this CA can use, so it was given '{CertProfile}', which that request profile does not allow. Its requests still issue.",
                            protocolDefault.Protocol, name, caLabel, protocolDefault.RequestProfileName, protocolDefault.CertProfileName);
                    }
                }
                await db.SaveChangesAsync();
            }

            await tx.CommitAsync();
        }
        catch (Exception ex)
        {
            // Roll back the DB transaction and discard every pending key: nothing was written to
            // the keystore, and a pending key signs under nothing but this ceremony.
            try { await tx.RollbackAsync(); } catch { /* best-effort */ }
            await RetireQuietlyAsync(ceremony, caKey, tsaKey, ocspKey);
            if (ex is DbUpdateException dbEx && CaLabelRules.IsNameRace(dbEx))
                throw CaLabelRules.NameRaceConflict(caLabel, name);
            throw;
        }

        // DB is committed. Now commit the keys to their certificates: the signer appends each
        // key and certificate to the keystore files and registers the identity, so the CA signs
        // and its responder and TSA answer without a restart.
        try
        {
            await CommitKeysAsync(ceremony, new[]
            {
                (caKey, certEntity.CertificateId),
                (tsaKey, tsaCertificateId),
                (ocspKey, ocspCertificateId),
            });

            logger.LogInformation("Keystore updated with {Type} CA key and cert for {Subject}", caType, name);

            // Emit keystore-mutation audit events. Two entries land in the
            // audit log — one for ca-certs.keystore (new CA private key + TSA private key)
            // and one for ca-trust.keystore (new CA cert + TSA cert). Actor defaults to the
            // system process because CA creation may run under a scheduled workflow or the
            // bootstrap path where there is no authenticated user. Forensic responders need
            // a reliable "who touched the keystore, and when" signal and this is the only
            // runtime emission point for the private-key store.
            if (audit != null)
            {
                try
                {
                    await audit.LogAsync(
                        AuditActionType.KeystoreKeyAdded,
                        actorUserId: null,
                        actorUsername: "system",
                        targetEntityType: "Keystore",
                        targetEntityId: "ca-certs.keystore",
                        details: new
                        {
                            Action = "AppendEntries",
                            CaLabel = caLabel,
                            CaSubject = newCaCert.SubjectDN?.ToString(),
                            CaType = caType,
                            EntryCount = 3,
                            IncludesTsaKey = true,
                            IncludesOcspKey = true,
                        },
                        certificateAuthorityId: caEntity.Id,
                        spaceId: caEntity.SpaceId);

                    await audit.LogAsync(
                        AuditActionType.KeystoreKeyAdded,
                        actorUserId: null,
                        actorUsername: "system",
                        targetEntityType: "Keystore",
                        targetEntityId: "ca-trust.keystore",
                        details: new
                        {
                            Action = "AppendEntries",
                            CaLabel = caLabel,
                            CaSubject = newCaCert.SubjectDN?.ToString(),
                            CaType = caType,
                            EntryCount = 3,
                        },
                        certificateAuthorityId: caEntity.Id,
                        spaceId: caEntity.SpaceId);

                    // A protocol whose request profile could not lead: the pair it was given is one
                    // that request profile does not allow, so the record of the creation says so.
                    foreach (var notFollowed in leadsNotFollowed)
                        await audit.LogAsync(
                            AuditActionType.ProtocolConfigUpdated,
                            actorUserId: null,
                            actorUsername: "system",
                            targetEntityType: "ProtocolConfig",
                            targetEntityId: $"{caEntity.Id}/{notFollowed.Protocol}",
                            details: new
                            {
                                Action = "CreatedWithCa",
                                CaLabel = caLabel,
                                notFollowed.Protocol,
                                RequestProfile = notFollowed.RequestProfileName,
                                CertProfile = notFollowed.CertProfileName,
                                RequestProfileAllowsCertProfile = false,
                                Note = "The request profile names no certificate profile this CA can use; the built-in profile was used. Requests still issue.",
                            },
                            certificateAuthorityId: caEntity.Id,
                            spaceId: caEntity.SpaceId);
                }
                catch (Exception auditEx)
                {
                    // Audit failure must not break CA creation; AuditService already applies
                    // the FailMode policy. Log-and-continue here is intentional.
                    logger.LogWarning(auditEx,
                        "Keystore audit emission failed for CA '{Name}' (keystore mutation already succeeded)", name);
                }
            }
        }
        catch (Exception ksEx)
        {
            // Keystore write failed after DB commit. Best-effort unwind of the DB
            // rows we just committed so the operator can retry. The .bak file(s) from the
            // atomic-rename path above preserve the pre-image even if the ca-certs.keystore
            // write partially succeeded and the ca-trust.keystore write failed.
            logger.LogError(ksEx,
                "Keystore append failed after DB commit for CA '{Name}'; attempting compensating DB cleanup", name);
            try
            {
                await CompensatePostCommitFailureAsync(certEntity.CertificateId, caEntity.Id, signingProfile.Id);
            }
            catch (Exception compEx)
            {
                logger.LogError(compEx,
                    "Compensating cleanup after keystore failure also failed for CA '{Name}' — manual intervention required", name);
            }
            throw;
        }

        // Committing each key registered its identity with the runtime registry, so the CA signs
        // and its responder and TSA answer without a restart; the initial CRL below needs that.
        // Generate the initial CRL now that the CA key is in the registry.
        try
        {
            await crlService.GenerateCrlAsync(certEntity.CertificateId);
            logger.LogInformation("Initial CRL generated for CA '{Name}'", name);
        }
        catch (Exception ex)
        {
            // A failed INITIAL CRL is non-fatal: the CA is fully persisted, its key is registered,
            // and the CRL scheduler will render one on its next run. We deliberately do NOT unregister
            // the signer here. Unregistering removes a perfectly usable CA key from the runtime
            // registry, which makes the brand-new CA immediately unusable as a signing parent
            // ("Parent CA private key not found in keystore" when creating a sub-CA under it) until the
            // app restarts and reloads the key from the keystore file. A missing first CRL is the far
            // smaller problem and self-heals; an unusable CA does not.
            logger.LogWarning(ex, "Could not generate initial CRL for CA '{Name}' (will be generated on next scheduler run; signer remains registered)", name);
        }

        logger.LogInformation("{Type} CA '{Name}' (label={Label}) created and registered at runtime", caType, name, caLabel);

        // [CA-CREATE-DIAG] Temporary: prove whether the signing profile we just wrote is findable by the
        // SAME predicate the intermediate-creation path uses (sp.IssuerId == parentCert.CertificateId).
        // In memory IssuerId and caEntity.CertificateId are the identical GUID (see assignments above), so
        // if this round-trip lookup against the DB returns FOUND=false, the two char(36) columns compare
        // unequal despite identical text — i.e. a GUID-storage / collation mismatch — which is the systemic
        // cause of "Parent CA signing profile not found". AsNoTracking forces a real DB round-trip rather
        // than an identity-map hit. Remove once the cause is confirmed.
        try
        {
            var roundTripProfileId = await db.SigningProfiles.AsNoTracking()
                .Where(sp => sp.IssuerId == caEntity.CertificateId)
                .Select(sp => (Guid?)sp.Id)
                .FirstOrDefaultAsync();
            logger.LogWarning(
                "[CA-CREATE-DIAG] CA '{Name}': wrote signingProfile.Id={SpId} IssuerId={IssuerId}; caEntity.Id={CaId} CertificateId={CaCertId}. " +
                "Round-trip lookup by (IssuerId == CertificateId) FOUND={Found} (matchedProfileId={Matched}).",
                name, signingProfile.Id, signingProfile.IssuerId, caEntity.Id, caEntity.CertificateId,
                roundTripProfileId != null, roundTripProfileId);
        }
        catch (Exception diagEx)
        {
            logger.LogWarning(diagEx, "[CA-CREATE-DIAG] round-trip signing-profile lookup threw for CA '{Name}'", name);
        }

        return caEntity;
    }

    /// <summary>
    /// Validate a CA label against a strict alphabet before it is ever embedded
    /// in a URL, filesystem path, or DB row. Allowed: lowercase letters, digits, hyphens,
    /// must start with a letter or digit, 1-63 chars.
    /// </summary>
    /// <summary>
    /// Builds a CertificateEntity for a CA certificate (root or intermediate).
    /// Does NOT add to DB — caller is responsible for persisting.
    /// </summary>
    internal static CertificateEntity BuildCaCertEntity(X509Certificate cert, Guid? parentCertificateId)
    {
        byte[] sha1hash = SHA1.HashData(cert.GetEncoded());
        byte[] sha256hash = SHA256.HashData(cert.GetEncoded());
        var thumbprints = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            { "SHA 1", BitConverter.ToString(sha1hash).Replace("-", "").ToUpperInvariant() },
            { "SHA 256", BitConverter.ToString(sha256hash).Replace("-", "").ToUpperInvariant() }
        });

        return new CertificateEntity
        {
            SerialNumber = CertificateUtil.FormatSerialNumber(cert.SerialNumber),
            SubjectDN = cert.SubjectDN.ToString(),
            Pem = CertificateUtil.ExportCertificateToPem(cert),
            Issuer = cert.IssuerDN.ToString(),
            NotBefore = cert.NotBefore,
            NotAfter = cert.NotAfter,
            Thumbprints = thumbprints,
            IsCA = true,
            Revoked = false,
            RevocationReason = string.Empty,
            SubjectAlternativeNamesJson = "[]",
            KeyUsagesJson = JsonSerializer.Serialize(new[] { "Digital Signature", "Key Certificate Signing", "CRL Signing" }),
            ExtendedKeyUsagesJson = "[]",
            RawCertificate = cert.GetEncoded(),
            IssuerCertificateId = parentCertificateId,
        };
    }


    /// <summary>
    /// Reissues a CA's delegated OCSP responder and/or TSA certificate, repoints the CA (and the
    /// copy its active key generation keeps, <see cref="CaKeyRing.MirrorActiveAsync"/>) at the
    /// new certificate, writes the new key into the keystore, and registers the identity with the
    /// runtime registry.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This capability was missing, and its absence turned an ordinary maintenance action into an
    /// outage. <c>CertificateAuthorityEntity.OcspResponderCertificateId</c> and
    /// <c>TsaCertificateId</c> were written in exactly two places — bootstrap, and CA creation —
    /// so reissuing a responder through the GENERIC certificate-reissue flow revoked the old
    /// certificate, issued a replacement, and left the CA still pointing at the revoked one.
    /// </para>
    /// <para>
    /// The OCSP resolver loads the responder with a query that filters on <c>!c.Revoked</c>, gets
    /// null, and returns <c>ResponderInvalid</c> — which deliberately refuses to fall back to
    /// CA-direct signing, because a configured responder means the operator intended it to be
    /// used. Every OCSP request for that CA then answers <c>unauthorized</c>, and a restart does
    /// not help: the stale pointer is in the database, not in the in-memory registry.
    /// </para>
    /// <para>
    /// Reissue is therefore the whole operation — issue, repoint, persist the key, register — not
    /// just the issuance. Each of those four steps is a way this has already gone wrong.
    /// </para>
    /// </remarks>
    /// <param name="caId">
    /// The CA whose infrastructure certificates should be reissued. For a CA out of service
    /// (<see cref="CaServiceRule"/>) only the OCSP responder may be, and only while OCSP is on for
    /// the instance and for it (<see cref="CaServiceRule.OwnOcspResponderExceptionAsync"/>);
    /// anything else is refused with <c>IssuingCaDisabled</c>, in words that name no CA or space
    /// above it.
    /// </param>
    /// <param name="reissueOcsp">Reissue the delegated OCSP responder.</param>
    /// <param name="reissueTsa">Reissue the TSA signer.</param>
    /// <param name="reissueCmpSigner">
    /// Issue or reissue the dedicated CMP message-signing certificate. Unlike the other two this
    /// is not issued at CA creation: most CAs never serve CMP, and a signer that exists is a
    /// signer that must be rotated. Without one, signature-protected CMP responses are signed
    /// with the CA certificate, which OpenSSL rejects as a message signer.
    /// </param>
    /// <param name="revokeSuperseded">
    /// Revoke the certificate being replaced when it is still valid. Default true: two
    /// simultaneously-valid responders for one CA is not a state worth having to reason about.
    /// An already-revoked predecessor is left alone, because re-revoking would overwrite a real
    /// revocation date and reason with "Superseded" and lose why it was revoked; that is judged
    /// under the predecessor's row lock (<see cref="CertificateRowLock"/>).
    /// </param>
    public async Task<InfrastructureReissueResult> ReissueInfrastructureCertsAsync(
        Guid caId,
        bool reissueOcsp,
        bool reissueTsa,
        bool revokeSuperseded = true,
        bool reissueCmpSigner = false)
    {
        if (!reissueOcsp && !reissueTsa && !reissueCmpSigner)
            throw new ArgumentException("Nothing to reissue: select the OCSP responder, the TSA, the CMP signer, or any combination.");

        var caEntity = await db.CertificateAuthorities.FirstOrDefaultAsync(c => c.Id == caId && !c.IsDeleted)
            ?? throw new ResourceNotFoundException(
                "Certificate authority", "Certificate authority not found.", caId.ToString());

        if (caEntity.IsSshCa)
            throw new ConfigurationValidationException("SSH CAs have no OCSP responder, TSA or CMP signer certificate.");

        // A CA out of service signs one certificate only: its own OCSP responder, while OCSP is on
        // for the instance and for it (CaServiceRule.OwnOcspResponderExceptionAsync, judged again
        // where it is signed). A refusal names no CA or space above; the audit does.
        var service = await CaServiceRule.StatusAsync(db, caEntity);
        if (service.OutOfService)
        {
            if (reissueTsa || reissueCmpSigner)
                throw new ConfigurationValidationException(
                    $"This CA is not issuing, so its timestamp and CMP signer certificates cannot be reissued. {service.Sentence(causeVisible: false)} Only its OCSP responder certificate can be, so that it keeps answering.",
                    ErrorCodes.IssuingCaDisabled);
            if (!await CaServiceRule.InstanceOcspEnabledAsync(db))
                throw new ConfigurationValidationException(
                    $"This CA is not issuing, and OCSP is switched off for the instance, so its OCSP responder certificate is not reissued. {service.Sentence(causeVisible: false)}",
                    ErrorCodes.IssuingCaDisabled);
            if (await CaServiceRule.OcspSwitchedOffAsync(db, caEntity.Id))
                throw new ConfigurationValidationException(
                    $"This CA is not issuing, and OCSP is switched off for it, so its OCSP responder certificate is not reissued. {service.Sentence(causeVisible: false)}",
                    ErrorCodes.IssuingCaDisabled);
        }

        var caCertEntity = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == caEntity.CertificateId)
            ?? throw new InvalidOperationException("CA certificate row not found.");
        if (caCertEntity.Revoked)
            throw new ConfigurationValidationException(
                "This CA is revoked. Reissuing its responder would produce a certificate no relying party will accept.", ErrorCodes.IssuingCaRevoked);
        // Decision D5: a classical CA in a PQC Only scope does not reissue its delegated signers.
        await pqcOnly.EnsureInfrastructureReissueAsync(caEntity, caCertEntity);

        var caCert = CertificateUtil.ParseFromPem(caCertEntity.Pem);

        // The CA's own signing key must be held by the signer — the new certificates are signed
        // with it.
        if (!await SignerHoldsKeyAsync(caEntity, caCertEntity.CertificateId))
            throw new ConfigurationValidationException(
                "No private key is available for this CA, so it cannot sign a new responder certificate.", ErrorCodes.IssuingCaKeyUnavailable);
        var caKey = new KeyRef(caCertEntity.CertificateId);
        var caSigningContext = SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, caEntity.Id, caEntity.SpaceId);
        // Reissuing a CA's delegated signers is an operator's action on an existing CA, not a
        // ceremony: the keys are generated under the infrastructure context and can never become CA keys.
        var ceremony = SigningContext.ForCa(SignerCaller, SigningPurpose.Infrastructure, caEntity.Id, caEntity.SpaceId) with { Issuance = CaCreationOrigin(caEntity.SpaceId, null) };

        // A CA's signing profile is linked by IssuerId pointing at the CA's certificate, the same
        // way the creation path resolves a parent's profile.
        var signingProfile = await db.SigningProfiles
            .FirstOrDefaultAsync(sp => sp.IssuerId == caEntity.CertificateId)
            ?? throw new ConfigurationValidationException(
                "Signing profile for this CA not found. The CA cannot issue an infrastructure "
                + "certificate until a signing profile is linked to it.");

        // Check the profile permits what we are about to mint BEFORE issuing or revoking
        // anything. Reissuing into a profile that forbids the usage produced a certificate that
        // could never work, having already revoked the one it replaced.
        EnsureSigningProfilePermitsInfrastructureEkus(signingProfile, reissueOcsp, reissueTsa);
        // The certificate profiles must ask for the usage too: issuance emits what they list.
        if (reissueTsa)
            await EnsureInfrastructureProfileSuitsAsync(caEntity, InfrastructureCertProfiles.Tsa);
        if (reissueOcsp)
            await EnsureInfrastructureProfileSuitsAsync(caEntity, InfrastructureCertProfiles.OcspResponder);

        // The default CMP signer profile is created on first use so installs that predate it
        // need no migration; the seeder creates the same row on fresh installs.
        if (reissueCmpSigner)
        {
            if (caEntity.CmpSignerCertProfileId == null)
                await EnsureCmpSignerProfileAsync();
            await EnsureInfrastructureProfileSuitsAsync(caEntity, InfrastructureCertProfiles.CmpSigner);
        }

        // Captured before IssueInfrastructureCertAsync overwrites them.
        var previousOcspId = caEntity.OcspResponderCertificateId;
        var previousTsaId = caEntity.TsaCertificateId;
        var previousCmpId = caEntity.CmpSigningCertificateId;

        X509Certificate? newTsaCert = null, newOcspCert = null, newCmpCert = null;
        var newKeys = new List<(KeyRef Key, Guid CertificateId)>();

        // Each issue below saves a certificate and moves the CA's pointer to it. One transaction
        // over all of them, so a failure leaves no new certificate and no moved pointer.
        await using var transaction = db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync()
            : null;
        try
        {
            // IssueInfrastructureCertAsync chooses the new subject key's algorithm from the CA
            // certificate's public key; the CA key itself stays with the signer.
            if (reissueTsa)
            {
                var (cert, certificateId, key) = await IssueInfrastructureCertAsync(
                    caCert, caKey, caSigningContext, caEntity, signingProfile,
                    InfrastructureCertProfiles.Tsa, logger);
                newTsaCert = cert;
                newKeys.Add((key, certificateId));
            }

            if (reissueOcsp)
            {
                var (cert, certificateId, key) = await IssueInfrastructureCertAsync(
                    caCert, caKey, caSigningContext, caEntity, signingProfile,
                    InfrastructureCertProfiles.OcspResponder, logger);
                newOcspCert = cert;
                newKeys.Add((key, certificateId));
            }
            if (reissueCmpSigner)
            {
                var (cert, certificateId, key) = await IssueInfrastructureCertAsync(
                    caCert, caKey, caSigningContext, caEntity, signingProfile,
                    InfrastructureCertProfiles.CmpSigner, logger);
                newCmpCert = cert;
                newKeys.Add((key, certificateId));
            }

            // What came out of issuance is the only thing that matters to a relying party, so
            // check the certificate itself and not just the profile it was issued under.
            if (newTsaCert != null) EnsureIssuedCertCarriesEku(newTsaCert, IdKpTimeStampingOid, "TSA");
            if (newOcspCert != null) EnsureIssuedCertCarriesEku(newOcspCert, IdKpOcspSigningOid, "OCSP Responder");
            // The CMP signer needs no EKU, but it is useless without digitalSignature: that bit is
            // the whole reason it exists rather than the CA certificate signing directly.
            if (newCmpCert != null) EnsureIssuedCertCarriesDigitalSignature(newCmpCert, CmpSignerCertType);

            if (transaction != null)
                await transaction.CommitAsync();
        }
        catch
        {
            // A failure above leaves nothing behind: the certificates and the moved pointers are
            // rolled back, the pointers are put back on the tracked row as well, and the pending
            // keys are retired and were never written anywhere.
            if (transaction != null)
            {
                try { await transaction.RollbackAsync(); } catch { /* the original failure is the one to report */ }
            }
            caEntity.OcspResponderCertificateId = previousOcspId;
            caEntity.TsaCertificateId = previousTsaId;
            caEntity.CmpSigningCertificateId = previousCmpId;
            try
            {
                await CaKeyRing.MirrorActiveAsync(db, caEntity);
                await db.SaveChangesAsync();
            }
            catch { /* as above */ }
            await RetireQuietlyAsync(ceremony, newKeys.Select(k => (KeyRef?)k.Key).ToArray());
            throw;
        }

        // Commit the keys to their certificates after issuance. The signer appends each key and
        // certificate to the keystore files and registers the identity, so the responder works
        // immediately: without the registration the key would be in the keystore FILE but not in
        // the singleton the resolver consults, and OCSP would answer unauthorized until a restart.
        await CommitKeysAsync(ceremony, newKeys);

        var supersededRevoked = new List<string>();
        if (revokeSuperseded)
        {
            // Each predecessor is judged under its row lock, so a revocation committed meanwhile stands.
            var oldIds = new[] { (previousOcspId, reissueOcsp), (previousTsaId, reissueTsa), (previousCmpId, reissueCmpSigner) }
                .Where(p => p.Item2 && p.Item1 != null).Select(p => p.Item1!.Value).ToList();
            await using var revocation = await CertificateRowLock.BeginAsync(db);
            var olds = oldIds.Count == 0 ? [] : await db.Certificates.Where(c => oldIds.Contains(c.CertificateId)).ToListAsync();
            await CertificateRowLock.LockAsync(db, olds);
            foreach (var oldId in oldIds)
            {
                var old = olds.FirstOrDefault(c => c.CertificateId == oldId);
                if (old == null || old.Revoked) continue;
                old.Revoked = true;
                old.RevocationDate = DateTime.UtcNow;
                old.RevocationReason = nameof(RevocationReason.Superseded);
                supersededRevoked.Add(old.SerialNumber);
            }
            if (supersededRevoked.Count > 0)
                await db.SaveChangesAsync();
            if (revocation != null)
                await revocation.CommitAsync();
        }

        logger.LogInformation(
            "Infrastructure certificates reissued for CA {Label}: ocsp={Ocsp} tsa={Tsa} cmp={Cmp} supersededRevoked={Count}",
            caEntity.Label, reissueOcsp, reissueTsa, reissueCmpSigner, supersededRevoked.Count);

        return new InfrastructureReissueResult(
            caEntity.Label ?? caEntity.Name,
            newOcspCert == null ? null : CertificateUtil.FormatSerialNumber(newOcspCert.SerialNumber),
            newTsaCert == null ? null : CertificateUtil.FormatSerialNumber(newTsaCert.SerialNumber),
            supersededRevoked,
            newCmpCert == null ? null : CertificateUtil.FormatSerialNumber(newCmpCert.SerialNumber),
            service.OutOfService ? $"{CaServiceRule.OwnOcspResponderException} {service.Sentence()}" : null);
    }

    /// <summary>
    /// Outcome of <see cref="CaCreationService.ReissueInfrastructureCertsAsync"/>.
    /// </summary>
    /// <param name="CaLabel">The CA that was operated on.</param>
    /// <param name="NewOcspResponderSerial">Serial of the new OCSP responder, or null if not reissued.</param>
    /// <param name="NewTsaSerial">Serial of the new TSA certificate, or null if not reissued.</param>
    /// <param name="SupersededSerialsRevoked">
    /// Serials of predecessors revoked as Superseded. Excludes ones that were already revoked.
    /// </param>
    /// <param name="NewCmpSignerSerial">Serial of the new CMP signer, or null if not reissued.</param>
    /// <param name="OutOfServiceException">
    /// For an OCSP responder certificate issued for a CA that is not issuing, the words the audit
    /// records (<see cref="CaServiceRule.OwnOcspResponderException"/> and why the CA is not
    /// issuing); null for a CA in service.
    /// </param>
    public record InfrastructureReissueResult(
        string CaLabel,
        string? NewOcspResponderSerial,
        string? NewTsaSerial,
        IReadOnlyList<string> SupersededSerialsRevoked,
        string? NewCmpSignerSerial = null,
        string? OutOfServiceException = null);



    // OIDs the infrastructure certificates are useless without.
    private const string IdKpOcspSigningOid = "1.3.6.1.5.5.7.3.9";
    private const string IdKpTimeStampingOid = "1.3.6.1.5.5.7.3.8";

    /// <summary>Name of the seeded certificate profile the CMP signer is issued under unless the CA names another.</summary>
    public const string CmpSignerProfileName = SystemCertProfiles.CmpSigner;

    /// <summary>What a CMP signer is called in its subject and in refusals.</summary>
    internal const string CmpSignerCertType = "CMP Signer";

    /// <summary>
    /// Creates the CMP signer certificate profile when an install predates it.
    /// </summary>
    /// <remarks>
    /// The seeder creates this row on fresh installs; existing installs would otherwise need a
    /// data migration that hand-writes a CertProfiles row, and every column that row needs is
    /// easier to get right here, with the same catalog lookup the seeder uses. Keep the two in
    /// step: <c>BootstrapProfileSeeder</c> is the other copy.
    /// </remarks>
    private async Task EnsureCmpSignerProfileAsync()
    {
        if (await db.CertProfiles.AnyAsync(cp => cp.Name == CmpSignerProfileName))
            return;

        var catalog = (await db.OIDOptions
                .Where(o => o.KeyUsage == "Standard")
                .Select(o => new { o.OID, o.FriendlyName })
                .ToListAsync())
            .Select(o => ((string?)o.OID, (string?)o.FriendlyName));
        var lookup = UsageCatalogResolver.BuildLookup(catalog, e => e.FriendlyName!);
        var digitalSignature = UsageCatalogResolver.Resolve(lookup, "Digital Signature")
            ?? throw new ConfigurationValidationException(
                "The OID catalog has no 'digitalSignature' key usage, so the CMP signer profile cannot be created. " +
                "Apply the OID catalog backfill migration and try again.");

        // Mirrors the OCSP responder profile the seeder writes, minus the EKU.
        var ocspTemplate = await db.CertProfiles.AsNoTracking()
            .FirstOrDefaultAsync(cp => cp.Name == SystemCertProfiles.OcspResponder);

        db.CertProfiles.Add(new CertProfileEntity
        {
            Name = CmpSignerProfileName,
            Description = "Profile for dedicated CMP message-signing certificates (RFC 4210 section 5.1.3.3). digitalSignature only; no EKU.",
            IsCaProfile = false,
            KeyUsages = JsonSerializer.Serialize(new[] { digitalSignature }),
            ExtendedKeyUsages = "[]",
            AllowedKeyAlgorithms = ocspTemplate?.AllowedKeyAlgorithms ?? "[]",
            AllowedKeySizes = ocspTemplate?.AllowedKeySizes ?? "[]",
            AllowedSignatureAlgorithms = ocspTemplate?.AllowedSignatureAlgorithms ?? "[]",
            ValidityPeriodMin = "P1D",
            ValidityPeriodMax = "P10Y",
            CanBeDeleted = false,
            CreatedAt = DateTime.UtcNow,
        });
        await db.SaveChangesAsync();
        logger.LogInformation("Certificate profile '{Name}' created on first use.", CmpSignerProfileName);
    }

    /// <summary>
    /// Confirms an issued CMP signer carries the digitalSignature key usage, without which no
    /// client will accept it as a message signer. Same failure shape as the EKU check: the
    /// predecessor is left in place and the operator is told what to fix.
    /// </summary>
    internal static void EnsureIssuedCertCarriesDigitalSignature(X509Certificate cert, string certType)
    {
        if (CertificateUtil.CarriesDigitalSignature(cert))
            return;
        throw new ConfigurationValidationException(
            $"The reissued {certType} certificate was created without the digitalSignature key usage, " +
            "so no CMP client would accept it as a message signer. The previous certificate has been " +
            $"left in place. Check the '{CmpSignerProfileName}' certificate profile and the signing " +
            "profile's allowed key usages, then reissue again.", ErrorCodes.SigningProfileMissingRequiredEku);
    }

    /// <summary>
    /// Confirms the CA's signing profile actually permits the EKU an infrastructure certificate
    /// needs, before anything is issued or revoked.
    /// <para>
    /// Issuance intersects the certificate profile's EKUs with the signing profile's
    /// <c>AllowedEKUs</c> (see <c>IssuanceValidationService.SetupAllowedExtendedOids</c>), and a
    /// usage absent from the signing profile is silently dropped rather than refused. A CA whose
    /// signing profile omits <c>id-kp-OCSPSigning</c> therefore yields a responder certificate
    /// with no OCSP-signing EKU — which the OCSP resolver rejects, so the CA answers
    /// <c>unauthorized</c> exactly as if it had no responder at all.
    /// </para>
    /// <para>
    /// This check exists because reissue without it made things worse, not better: the
    /// predecessors were revoked and replaced with a certificate that could never work. Verifying
    /// first means a CA in this state is left exactly as it was, with a message saying what to fix.
    /// </para>
    /// </summary>
    private static void EnsureSigningProfilePermitsInfrastructureEkus(
        SigningProfileEntity signingProfile, bool needsOcsp, bool needsTsa)
    {
        // An empty AllowedEKUs means "no restriction" downstream, so it is not a failure here.
        List<string> allowed;
        try
        {
            allowed = JsonSerializer.Deserialize<List<string>>(
                string.IsNullOrWhiteSpace(signingProfile.AllowedEKUs) ? "[]" : signingProfile.AllowedEKUs,
                SafeJsonOptions.Default) ?? new List<string>();
        }
        catch (JsonException)
        {
            // A profile we cannot parse is not one we can clear, and guessing here would put us
            // back to issuing a certificate that might not work.
            throw new ConfigurationValidationException(
                "This CA's signing profile has an unreadable AllowedEKUs value, so it cannot be " +
                "confirmed to permit the extended key usages an OCSP responder or TSA needs. " +
                "Fix the profile before reissuing.", ErrorCodes.SigningProfileEkusUnreadable);
        }

        if (allowed.Count == 0)
            return;

        var missing = new List<string>();
        // Compare canonically: the same usage is stored as an OID by the seeder, as a camelCase
        // catalog name by the UI, and as a display name by older bootstrap paths.
        bool Permits(string oid, string friendly) =>
            allowed.Any(a => UsageCatalogResolver.Canonicalize(a) == UsageCatalogResolver.Canonicalize(oid)
                          || UsageCatalogResolver.Canonicalize(a) == UsageCatalogResolver.Canonicalize(friendly)
                          || string.Equals(a.Trim(), oid, StringComparison.Ordinal));

        if (needsOcsp && !Permits(IdKpOcspSigningOid, "OCSPSigning"))
            missing.Add($"OCSP signing ({IdKpOcspSigningOid})");
        if (needsTsa && !Permits(IdKpTimeStampingOid, "timeStamping"))
            missing.Add($"time stamping ({IdKpTimeStampingOid})");

        if (missing.Count > 0)
        {
            throw new ConfigurationValidationException(
                $"This CA's signing profile does not permit {string.Join(" or ", missing)}, so a reissued " +
                "certificate would be issued without that extended key usage and would not work — " +
                "OCSP would keep answering 'unauthorized'. Nothing has been changed. Add the usage to " +
                $"the signing profile '{signingProfile.Name}' (Allowed EKUs) and reissue again. " +
                "CAs created before this was corrected carry a narrower AllowedEKUs list than the " +
                "bootstrap default and hit this.", ErrorCodes.SigningProfileMissingRequiredEku);
        }
    }

    /// <summary>
    /// Confirms a freshly issued infrastructure certificate carries the EKU it needs.
    /// <para>
    /// The pre-flight check above reads the signing profile; this reads the certificate that
    /// actually came out. They are not the same assertion — issuance also consults the OIDOptions
    /// catalog and the effective certificate profile, either of which can drop a usage — and the
    /// only one that matters to a relying party is what is in the certificate.
    /// </para>
    /// </summary>
    /// <param name="cert">The certificate that was issued.</param>
    /// <param name="requiredOid">The extended key usage it needs.</param>
    /// <param name="certType">What it is, for the refusal.</param>
    /// <param name="creatingCa">True when it was issued for a CA being created, which is then not created; false for a reissue.</param>
    private static void EnsureIssuedCertCarriesEku(X509Certificate cert, string requiredOid, string certType, bool creatingCa = false)
    {
        // BouncyCastle returns IList of DerObjectIdentifier here, not strings.
        var ekus = cert.GetExtendedKeyUsage();
        if (ekus != null && ekus.Cast<object>().Any(o => string.Equals(o?.ToString(), requiredOid, StringComparison.Ordinal)))
            return;

        if (creatingCa)
            throw new ConfigurationValidationException(
                $"The new CA's {certType} certificate came out without the required extended key usage ({requiredOid}), so it " +
                "would not work, and the CA has not been created. Check the certificate profile it is issued under, including what " +
                "that profile inherits, and the signing profile's Allowed EKUs, then create the CA again.", ErrorCodes.SigningProfileMissingRequiredEku);
        throw new ConfigurationValidationException(
            $"The reissued {certType} certificate was created without the required extended key usage " +
            $"({requiredOid}), so it would not work. The previous certificate has been left in place " +
            "and still points at this CA. Check the signing profile's Allowed EKUs and the " +
            $"'{certType}' certificate profile, then reissue again.", ErrorCodes.SigningProfileMissingRequiredEku);
    }

    /// <summary>
    /// Confirms, before a CA is created or its certificates reissued, that the profile
    /// <paramref name="role"/> is issued under can do the job: the profile <paramref name="ca"/>
    /// names, or the seeded default when it names none or is not created yet (null), with what it
    /// inherits. Issuance emits exactly what the profile lists and an empty list is legitimate there, so a profile
    /// that has lost the usage yields a certificate that cannot do its job, with no error. A
    /// profile the CA names must also be one it may issue under. A profile that does not exist
    /// is left to issuance, which says so.
    /// </summary>
    private async Task EnsureInfrastructureProfileSuitsAsync(CertificateAuthorityEntity? ca, InfrastructureCertRole role)
    {
        var chosenId = ca == null ? null : InfrastructureCertProfiles.ChosenId(ca, role);
        var profile = await InfrastructureCertProfiles.ResolveAsync(db, chosenId, role);
        if (profile == null)
            return;

        var parent = await InfrastructureCertProfiles.ParentOfAsync(db, profile);
        var reason = ca != null && chosenId != null
            ? InfrastructureCertProfiles.WhyNotChoosable(profile, role, ca, parent, db)
            : InfrastructureCertProfiles.WhyUnsuitable(profile, role, parent, db);
        if (reason != null)
            throw new ConfigurationValidationException(reason + " Nothing has been changed.", ErrorCodes.SigningProfileMissingRequiredEku);
    }

    /// <summary>
    /// Refuses, before any key is generated, a CA whose label (given, or derived from
    /// <paramref name="name"/>) is invalid or reserved, or whose label or name another CA of the
    /// instance already has, soft-deleted CAs included.
    /// </summary>
    /// <summary>
    /// Applies <see cref="CaLabelRules"/> to a new CA named <paramref name="name"/> with
    /// <paramref name="label"/> (derived from the name when null): <see cref="ArgumentException"/>
    /// for an invalid or reserved label or a name with a comma, which code that reads a subject as
    /// text takes to end there (setup refuses one too), <see cref="ResourceConflictException"/> for
    /// a label or name another CA has. Ceremony initiation calls it so a bad name is refused before anyone approves.
    /// </summary>
    public async Task EnsureNamingAsync(string name, string? label)
    {
        if (name.Contains(','))
            throw new ArgumentException($"A CA's name may not hold a comma: '{name.Trim()}'. Leave the comma out; a comma in the organization is fine.");
        var caLabel = label ?? ToSafeLabel(name);
        CaLabelRules.Validate(caLabel);
        await CaLabelRules.EnsureUniqueAsync(db, caLabel, name);
    }

    /// <summary>
    /// The leaf profile a new CA's protocol configurations use where neither a default nor its
    /// request profile names one (<see cref="ProtocolDefaults.BuiltInLeafProfileAsync"/>): of the non-CA profiles
    /// <see cref="CertProfileScope"/> admits for CA <paramref name="caId"/> of
    /// <paramref name="spaceId"/>, never one the application keeps for its own certificates, the
    /// Main Certificate Profile when it is among them, else the first by name then id; null when
    /// there is none.
    /// </summary>
    internal static Task<CertProfileEntity?> DefaultLeafProfileAsync(ModularCADbContext db, Guid caId, Guid? spaceId)
        => ProtocolDefaults.BuiltInLeafProfileAsync(db, caId, spaceId);

    /// <summary>
    /// Throws <see cref="ResourceNotFoundException"/> when CA certificate profile
    /// <paramref name="certProfileId"/> is missing, not a CA profile, or not admitted for a child
    /// CA of <paramref name="spaceId"/> under <paramref name="parentCaId"/>. Admitted are an
    /// unbound profile, one bound to the parent CA (the CA that issues the child's certificate),
    /// and one space-wide in the child's space; out of scope reads as missing, so there is no
    /// existence oracle.
    /// </summary>
    public async Task EnsureCaCertProfileAdmittedAsync(Guid? certProfileId, Guid parentCaId, Guid? spaceId)
    {
        if (certProfileId is not Guid id)
            return;
        var profile = await db.CertProfiles.AsNoTracking()
            .Where(cp => cp.Id == id && cp.IsCaProfile)
            .Select(cp => new { cp.SpaceId, cp.CertificateAuthorityId })
            .FirstOrDefaultAsync();
        var admitted = profile != null
            && ((profile.SpaceId == null && profile.CertificateAuthorityId == null)
                || profile.CertificateAuthorityId == parentCaId
                || (profile.CertificateAuthorityId == null && profile.SpaceId == spaceId));
        if (!admitted)
            throw new ResourceNotFoundException(
                "Certificate profile", $"CA Certificate Profile '{id}' not found or is not a CA profile.", id.ToString());
    }

    /// <summary>
    /// A Composite ML-DSA algorithm by its product name, whichever of its names was given
    /// (<c>id-MLDSA65-ECDSA-P384-SHA512</c> becomes <c>MLDSA65-ECDSA-P384-SHA512</c>): profile
    /// lists and stored rows hold the product name. Any other algorithm is returned as given.
    /// </summary>
    private static string ProductNameOf(string keyAlgorithm)
        => string.IsNullOrWhiteSpace(keyAlgorithm) ? keyAlgorithm : CompositeMlDsaAlgorithm.FindByName(keyAlgorithm.Trim())?.ProductName ?? keyAlgorithm;

    /// <summary>
    /// Refuses, before any key is generated, an intermediate CA whose key the profiles its
    /// certificate is issued under do not list: the parent CA's signing profile
    /// (<c>AllowedAlgorithms</c>) and the CA certificate profile (<c>AllowedKeyAlgorithms</c>, and
    /// <c>AllowedSignatureAlgorithms</c> for the signature the new key puts on its own request).
    /// An empty list restricts nothing and is not looked at; issuance checks the effective
    /// profile again. The refusal names the profile and its
    /// <see cref="RequestValidationException.Remediation"/> the list to change, which is what an
    /// install whose profiles predate an algorithm needs to be told.
    /// </summary>
    /// <param name="keyAlgorithm">The new CA's key algorithm.</param>
    /// <param name="keySize">Its RSA size or ECDSA curve size; ignored for every other algorithm.</param>
    /// <param name="parentName">The parent CA's name, for the refusal.</param>
    /// <param name="parentSigningProfile">The parent CA's signing profile.</param>
    /// <param name="caCertProfile">The CA certificate profile the new CA's certificate is issued under.</param>
    /// <exception cref="ProfileValidationException">A list does not name the key or its signature.</exception>
    internal static void EnsureProfilesAdmitCaKey(
        string keyAlgorithm, int keySize, string? parentName, SigningProfileEntity parentSigningProfile, CertProfileEntity caCertProfile)
    {
        keyAlgorithm = ProductNameOf(keyAlgorithm);
        if (!KeyAlgorithmPolicy.IsAllowed(keyAlgorithm, keySize))
            return;
        static bool Lists(List<string> list, string value) => list.Count == 0 || list.Contains(value, StringComparer.OrdinalIgnoreCase);

        var signed = ProfileConstraintReader.ReadList(parentSigningProfile.AllowedAlgorithms);
        if (!Lists(signed, keyAlgorithm))
            throw new ProfileValidationException("Key algorithm", keyAlgorithm, signed, $"signing profile \"{parentSigningProfile.Name}\"",
                $"That signing profile belongs to the parent CA \"{parentName}\". In Profiles, open it and add {keyAlgorithm} to its allowed algorithms "
                + "(AllowedAlgorithms), then create this CA again.");

        var signature = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize);
        var keys = ProfileConstraintReader.ReadList(caCertProfile.AllowedKeyAlgorithms);
        var signatures = ProfileConstraintReader.ReadList(caCertProfile.AllowedSignatureAlgorithms);
        if (!Lists(keys, keyAlgorithm))
            throw new ProfileValidationException("Key algorithm", keyAlgorithm, keys, $"CA certificate profile \"{caCertProfile.Name}\"",
                $"In Profiles, open the certificate profile \"{caCertProfile.Name}\" and add {keyAlgorithm} under Keys and signatures: to its key algorithms "
                + $"(AllowedKeyAlgorithms){(Lists(signatures, signature) ? string.Empty : $" and {signature} to its signature algorithms (AllowedSignatureAlgorithms)")}, "
                + "then create this CA again.");
        if (!Lists(signatures, signature))
            throw new ProfileValidationException("Signature algorithm", signature, signatures, $"CA certificate profile \"{caCertProfile.Name}\"",
                $"In Profiles, open the certificate profile \"{caCertProfile.Name}\" and add {signature} under Keys and signatures, to its signature algorithms "
                + "(AllowedSignatureAlgorithms), then create this CA again.");
    }

    /// <summary>
    /// <see cref="EnsureProfilesAdmitCaKey"/> for a creation that has not started: the parent CA
    /// <paramref name="parentCaId"/>'s signing profile and the CA certificate profile
    /// <paramref name="certProfileId"/> (the default one when null) are read and asked. A parent
    /// or a profile that is not found is left to the creation itself to refuse. Ceremony
    /// initiation calls it so nobody approves a CA whose key the profiles would refuse.
    /// </summary>
    /// <exception cref="ProfileValidationException">A list does not name the key or its signature.</exception>
    public async Task EnsureProfilesAdmitCaKeyAsync(Guid parentCaId, Guid? certProfileId, string keyAlgorithm, int keySize)
    {
        var parent = await db.CertificateAuthorities.AsNoTracking()
            .Where(ca => ca.Id == parentCaId)
            .Select(ca => new { ca.Name, ca.CertificateId })
            .FirstOrDefaultAsync();
        if (parent == null)
            return;
        var signingProfile = await db.SigningProfiles.AsNoTracking().FirstOrDefaultAsync(sp => sp.IssuerId == parent.CertificateId);
        var caCertProfile = certProfileId is Guid id
            ? await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(cp => cp.Id == id && cp.IsCaProfile)
            : await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(cp => cp.IsCaProfile && cp.Name == SystemCertProfiles.MainCa);
        if (signingProfile == null || caCertProfile == null)
            return;
        EnsureProfilesAdmitCaKey(keyAlgorithm, keySize, parent.Name, signingProfile, caCertProfile);
    }

    /// <summary>
    /// The PQC Only check of a CA creation that has not started
    /// (<see cref="PqcOnlyGuard.EnsureNewCaAsync"/>): the new CA's key, and for an intermediate the
    /// chain of the parent CA <paramref name="parentCaId"/>. A parent that is not found is left to the
    /// creation itself to refuse. Ceremony initiation calls it so nobody approves a CA the mode
    /// would refuse; execution checks again.
    /// </summary>
    /// <param name="spaceId">The new CA's space; null for an instance CA.</param>
    /// <param name="keyAlgorithm">The new CA's key algorithm.</param>
    /// <param name="parentCaId">The parent CA of an intermediate; null for a root.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the CA.</exception>
    public async Task EnsurePqcOnlyAdmitsNewCaAsync(Guid? spaceId, string keyAlgorithm, Guid? parentCaId)
    {
        keyAlgorithm = ProductNameOf(keyAlgorithm);
        if (parentCaId is not Guid parentId)
        {
            await pqcOnly.EnsureNewCaAsync(spaceId, keyAlgorithm, parentCertificate: null, parentSpaceId: null, parentName: null);
            return;
        }
        var parent = await db.CertificateAuthorities.AsNoTracking().Include(ca => ca.Certificate).FirstOrDefaultAsync(ca => ca.Id == parentId);
        if (parent?.Certificate == null)
            return;
        await pqcOnly.EnsureNewCaAsync(spaceId, keyAlgorithm, parent.Certificate, parent.SpaceId, parent.Name);
    }

    private static string ToSafeLabel(string name)
    {
        // Replace spaces with hyphens, lowercase, strip anything outside the allowed set,
        // collapse consecutive hyphens and trim leading/trailing hyphens to match the pattern.
        var lowered = name.ToLowerInvariant().Replace(' ', '-');
        var filtered = new string(lowered.Where(c => char.IsLetterOrDigit(c) || c == '-').ToArray());
        while (filtered.Contains("--"))
            filtered = filtered.Replace("--", "-");
        return filtered.Trim('-');
    }

    /// <summary>
    /// Compensation helper used when the keystore write fails after the DB
    /// transaction has already committed. Deletes the CA row, its key generation, its signing profile, any
    /// per-CA groups we auto-created, the CRL schedule, and the service URL row. Best
    /// effort: if any step fails the caller logs it for manual cleanup.
    /// </summary>
    private async Task CompensatePostCommitFailureAsync(Guid certificateId, Guid caEntityId, Guid signingProfileId)
    {
        // Remove auto-generated CA groups
        var groups = await db.CaGroups.Where(g => g.CertificateAuthorityId == caEntityId).ToListAsync();
        if (groups.Count > 0) db.CaGroups.RemoveRange(groups);

        // Remove protocol configs
        var protoConfigs = await db.CaProtocolConfigs.Where(p => p.CaId == caEntityId).ToListAsync();
        if (protoConfigs.Count > 0) db.CaProtocolConfigs.RemoveRange(protoConfigs);

        // Remove CRL config
        var crlConfigs = await db.CrlConfigurations.Where(c => c.CaCertificateId == certificateId).ToListAsync();
        if (crlConfigs.Count > 0) db.CrlConfigurations.RemoveRange(crlConfigs);

        // Remove service URLs
        var serviceUrls = await db.CaServiceUrls.Where(s => s.CaCertificateId == certificateId).ToListAsync();
        if (serviceUrls.Count > 0) db.CaServiceUrls.RemoveRange(serviceUrls);

        // Remove cert-profile links
        var links = await db.AllowedCertProfileSigningProfiles.Where(l => l.SigningProfileId == signingProfileId).ToListAsync();
        if (links.Count > 0) db.AllowedCertProfileSigningProfiles.RemoveRange(links);

        // Remove TSA cert row if any
        var ca = await db.CertificateAuthorities.FirstOrDefaultAsync(c => c.Id == caEntityId);
        Guid? tsaCertId = ca?.TsaCertificateId;
        Guid? cmpCertId = ca?.CmpSigningCertificateId;

        // Remove the CA's key generation, CA entity + signing profile + cert row
        var generations = await db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == caEntityId).ToListAsync();
        if (generations.Count > 0) db.CaKeyGenerations.RemoveRange(generations);
        if (ca != null) db.CertificateAuthorities.Remove(ca);

        var profile = await db.SigningProfiles.FirstOrDefaultAsync(p => p.Id == signingProfileId);
        if (profile != null) db.SigningProfiles.Remove(profile);

        if (tsaCertId != null)
        {
            var tsaCert = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == tsaCertId.Value);
            if (tsaCert != null) db.Certificates.Remove(tsaCert);
        }
        if (cmpCertId != null)
        {
            var cmpCert = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == cmpCertId.Value);
            if (cmpCert != null) db.Certificates.Remove(cmpCert);
        }

        var cert = await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == certificateId);
        if (cert != null) db.Certificates.Remove(cert);

        await db.SaveChangesAsync();
    }

    /// <summary>
    /// Creates a CRL (Certificate Revocation List) schedule for the given CA certificate.
    /// Configures a full CRL generated every 6 hours with a 1-hour overlap period,
    /// plus a delta CRL interval of every hour.
    /// </summary>
    /// <summary>
    /// Creates the CRL schedule configuration for a new CA.
    /// The initial CRL is generated separately after the CA key is registered in the runtime registry.
    /// </summary>
    private async Task CreateCrlScheduleAsync(CertificateEntity caCertEntity, X509Certificate newCaCert, bool generateInitial = false)
    {
        db.CrlConfigurations.Add(new CrlConfigurationEntity
        {
            Name = $"{caCertEntity.SubjectDN} CRL Schedule",
            Description = "Auto-created CRL schedule for new CA",
            IssuerDN = newCaCert.SubjectDN.ToString(),
            CaCertificateId = caCertEntity.CertificateId,
            UpdateInterval = "0 */6 * * *",
            DeltaInterval = "0 * * * *",
            IsDelta = false,
            Enabled = true,
            OverlapPeriod = TimeSpan.FromHours(1),
            LastGenerated = DateTime.UtcNow,
        });
        await db.SaveChangesAsync();
        logger.LogInformation("CRL schedule created for CA '{Subject}'", caCertEntity.SubjectDN);

        if (generateInitial)
        {
            try
            {
                await crlService.GenerateCrlAsync(caCertEntity.CertificateId);
                logger.LogInformation("Initial CRL generated for CA '{Subject}'", caCertEntity.SubjectDN);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Could not generate initial CRL for CA '{Subject}'", caCertEntity.SubjectDN);
            }
        }
    }

    /// <summary>
    /// Persists the per-CA public base URL. CDP, OCSP, and AIA endpoints are always computed on
    /// the fly by <see cref="ICaServiceUrlService.ResolveForCaAsync"/> (<c>{base}/crl/{label}</c>,
    /// <c>{base}/ocsp</c>, <c>{base}/ca/{label}</c>), so the admin can swap the host later
    /// without touching anything else. The base URL is resolved with the following precedence so
    /// that a new CA never silently ends up with no service URLs (and therefore no CDP/AIA in the
    /// certs it issues):
    /// <list type="number">
    ///   <item>the operator-supplied <paramref name="publicBaseUrl"/>, when present;</item>
    ///   <item>for intermediates, the <b>parent CA's</b> public base URL (resolved via
    ///         <paramref name="parentCertificateId"/>) — a child CA shares its parent's
    ///         distribution host by default rather than appearing "lacking" next to its root;</item>
    ///   <item>the default derived from <c>SystemConfig.Https.PublicDomain</c> + <c>Http.PublicPort</c>.</item>
    /// </list>
    /// Roots have no parent, so step 2 is skipped for them.
    /// </summary>
    private async Task CreateServiceUrlsAsync(CertificateEntity caCertEntity, string? publicBaseUrl, Guid? parentCertificateId)
    {
        if (await db.CaServiceUrls.AnyAsync(s => s.CaCertificateId == caCertEntity.CertificateId))
            return;

        string? normalizedBase;
        if (!string.IsNullOrWhiteSpace(publicBaseUrl))
        {
            normalizedBase = publicBaseUrl.TrimEnd('/');
        }
        else
        {
            // Intermediates inherit the parent CA's public base URL when the operator left it blank,
            // so a child CA gets the same CDP/OCSP/AIA host as its root instead of no service URLs.
            string? inherited = null;
            if (parentCertificateId != null)
            {
                inherited = await db.CaServiceUrls
                    .Where(s => s.CaCertificateId == parentCertificateId.Value)
                    .Select(s => s.PublicBaseUrl)
                    .FirstOrDefaultAsync();
            }

            normalizedBase = !string.IsNullOrWhiteSpace(inherited)
                ? inherited.TrimEnd('/')
                : DeriveDefaultPublicBaseUrl();
        }

        db.CaServiceUrls.Add(new CaServiceUrlEntity
        {
            CaCertificateId = caCertEntity.CertificateId,
            PublicBaseUrl = normalizedBase,
        });
        await db.SaveChangesAsync();
        logger.LogInformation(
            "Service URLs created for CA '{Subject}' (base={BaseUrl}, CDP/OCSP/AIA auto-generated at build time)",
            caCertEntity.SubjectDN,
            normalizedBase ?? "<none>");
    }

    /// <summary>
    /// Issues an infrastructure certificate (TSA, OCSP responder or CMP signer) through the
    /// standard CSR pipeline. The subject key is generated inside the signer and held pending:
    /// at CA creation (<paramref name="caSigningContext"/> is the creation ceremony's) under a
    /// ceremony context naming the CA and carrying the ceremony id; on a reissue under the CA's
    /// infrastructure context, which needs no ceremony and must match the context the caller
    /// commits and retires under. The CSR is signed through the signer with it;
    /// the certificate is issued via <see cref="ICertificateIssuanceService"/> with the CA
    /// named explicitly (<paramref name="caKey"/> under <paramref name="caSigningContext"/>),
    /// since at CA creation the CA's row is not committed yet. Links the issued certificate to
    /// the CA entity and returns it with its row id and the pending key's reference, for the
    /// caller to commit once its rows are committed. The pending key is retired if issuance fails.
    /// The subject is "{CA CN} {certType}", within the CA's own DN constraints (<see cref="InfrastructureSubject"/>).
    /// The certificate profile is the one the CA names for <paramref name="role"/>, or the
    /// seeded default when it names none (<see cref="InfrastructureCertProfiles.ResolveAsync"/>).
    /// A key or signature algorithm that profile does not allow is refused naming the certificate
    /// and the profile (<see cref="ProfileValidationException.ForServiceCertificate"/>).
    /// </summary>
    private async Task<(X509Certificate cert, Guid certificateId, KeyRef key)> IssueInfrastructureCertAsync(
        X509Certificate caCert,
        KeyRef caKey,
        SigningContext caSigningContext,
        CertificateAuthorityEntity caEntity,
        SigningProfileEntity signingProfile,
        InfrastructureCertRole role,
        ILogger logger)
    {
        var certType = role.CertType;
        // Resolve key algorithm to match the parent CA
        var (alg, sizeOrCurve) = ResolveTsaKeyAlgorithmForParent(KeyCodec.PublicKeyOf(caCert));
        var subjectDn = ServiceSubject(caCert, role);

        var certProfile = await InfrastructureCertProfiles.ResolveAsync(db, InfrastructureCertProfiles.ChosenId(caEntity, role), role)
            ?? throw new InvalidOperationException($"Infrastructure cert profile '{role.DefaultProfileName}' not found. Run bootstrap to seed it.");

        var keyContext = caSigningContext.Purpose == SigningPurpose.Ceremony
            ? SigningContext.ForScope(SignerCaller, SigningPurpose.Ceremony, caEntity.SpaceId, caEntity.Id, caSigningContext.CeremonyId)
            : SigningContext.ForCa(SignerCaller, SigningPurpose.Infrastructure, caEntity.Id, caEntity.SpaceId);
        RequireFullModeForKeyOperation("Generating an OCSP, CMP or timestamp signing key");
        var generated = await signer.GenerateKeyAsync(
            new KeySpec(alg, KeyAlgorithmPolicy.FormatKeySizeForProfile(alg, sizeOrCurve)), keyContext);
        try
        {
            var csrSigner = new SigningServiceSignatureFactory(signer, generated.Key,
                SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithm(alg, sizeOrCurve)), keyContext);
            var csrId = await csrService.GenerateInfrastructureCsrAsync(
                subjectDn, alg, sizeOrCurve, certProfile.Id, signingProfile.Id,
                KeyCodec.PublicKey(generated.PublicKeyDer), csrSigner);

            // Issue through the standard pipeline with the CA named explicitly
            var notBefore = CertificateValidityUtil.DefaultNotBefore();
            var notAfter = InfrastructureNotAfter(notBefore, certProfile.ValidityPeriodMax, caCert.NotAfter);

            var result = await issuanceService.IssueServiceCertificateAsync(
                csrId, notBefore, notAfter, caCert, caKey, caSigningContext, role.Key);

            var issuedCert = CertificateUtil.ParseFromPem(result.Pem);

            // Link to the CA entity
            var csrEntity = await db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == csrId);
            var issuedCertificateId = csrEntity?.IssuedCertificateId
                ?? throw new InvalidOperationException($"Issued {certType} certificate is not recorded on its request.");
            if (role == InfrastructureCertProfiles.Tsa)
                caEntity.TsaCertificateId = issuedCertificateId;
            else if (role == InfrastructureCertProfiles.OcspResponder)
                caEntity.OcspResponderCertificateId = issuedCertificateId;
            else if (role == InfrastructureCertProfiles.CmpSigner)
                caEntity.CmpSigningCertificateId = issuedCertificateId;
            await CaKeyRing.MirrorActiveAsync(db, caEntity);
            await db.SaveChangesAsync();

            // {Subject} is the full Subject DN, which already begins with "CN=" — don't prefix another
            // "CN=" here or the log reads "(CN=CN=... TSA)".
            logger.LogInformation("{CertType} certificate issued for CA '{CaName}' via standard pipeline (subject={Subject})",
                certType, caEntity.Name, issuedCert.SubjectDN);

            return (issuedCert, issuedCertificateId, generated.Key);
        }
        catch (ProfileValidationException refused) when (refused.ProfileKind == ProfileValidationException.CertificateProfileKind)
        {
            await RetireQuietlyAsync(keyContext, generated.Key);
            throw refused.ForServiceCertificate(ServiceCertificateWords(role), caEntity.Name, certProfile.Name,
                certProfile.InheritanceEnabled && certProfile.InheritsFromId != null);
        }
        catch
        {
            await RetireQuietlyAsync(keyContext, generated.Key);
            throw;
        }
    }

    /// <summary>What a refusal calls the certificate of <paramref name="role"/>.</summary>
    private static string ServiceCertificateWords(InfrastructureCertRole role)
        => role == InfrastructureCertProfiles.Tsa ? "timestamp signer"
         : role == InfrastructureCertProfiles.OcspResponder ? "OCSP responder"
         : "CMP signer";

    /// <summary>
    /// The common name of an infrastructure certificate: the CA's common name, a space and
    /// <paramref name="certType"/>, cut to fit 64 characters (<see cref="InfrastructureNames.CommonName"/>,
    /// which the signer reads too).
    /// </summary>
    public static string InfrastructureCommonName(string caCommonName, string certType)
        => InfrastructureNames.CommonName(caCommonName, certType);

    /// <summary>
    /// The subject of <paramref name="caCert"/>'s <paramref name="role"/> certificate: the CA's
    /// common name followed by the role's words (<see cref="InfrastructureCommonName"/>), placed
    /// within the CA's DN constraints (<see cref="InfrastructureSubject"/>). The issuance seam
    /// compares a request against it before the one exception for a CA out of service applies.
    /// </summary>
    public static string ServiceSubject(X509Certificate caCert, InfrastructureCertRole role)
    {
        var certType = role.CertType;
        return InfrastructureSubject(caCert, InfrastructureCommonName(InfrastructureNames.FirstCommonName(caCert.SubjectDN, certType), certType));
    }

    /// <summary>
    /// The subject of an infrastructure certificate (TSA, OCSP responder, CMP signer) of
    /// <paramref name="caCert"/>: <c>CN=</c><paramref name="commonName"/>, unless the CA's own
    /// name constraints permit DN subtrees and that subject is in none of them. Then it is the
    /// first permitted DN subtree with the CN appended, since a DN subtree matches a subject that
    /// begins with its RDNs (RFC 5280 §4.2.1.10); without that, a CA constrained to a DN subtree
    /// could not issue its own TSA certificate and its creation rolled back.
    /// </summary>
    internal static string InfrastructureSubject(X509Certificate caCert, string commonName)
    {
        var plain = new X509Name(new List<Org.BouncyCastle.Asn1.DerObjectIdentifier> { X509Name.CN }, new List<string> { commonName });
        var constraints = NameConstraintEnforcer.Read(caCert);
        var dnSubtrees = constraints?.Permitted.Where(s => s.Base.TagNo == GeneralName.DirectoryName).ToList();
        if (constraints == null || dnSubtrees is not { Count: > 0 })
            return plain.ToString();
        try
        {
            NameConstraintEnforcer.Enforce([constraints], plain, []);
            return plain.ToString();
        }
        catch (CertificatePolicyViolationException)
        {
            var prefix = X509Name.GetInstance(dnSubtrees[0].Base.Name);
            var oids = prefix.GetOidList().ToList();
            var values = prefix.GetValueList().ToList();
            oids.Add(X509Name.CN);
            values.Add(commonName);
            return new X509Name(oids, values).ToString();
        }
    }

    /// <summary>
    /// Refuses a public base URL <see cref="PublicBaseUrlRules"/> does not accept, before any key
    /// is generated. Empty is accepted: the CA then inherits its parent's or the instance's.
    /// </summary>
    /// <exception cref="InvalidRequestException">The URL is not an absolute http or https URL with a host and nothing after its path (<see cref="ErrorCodes.PublicBaseUrlInvalid"/>).</exception>
    internal static void EnsurePublicBaseUrl(string? publicBaseUrl)
    {
        if (PublicBaseUrlRules.Error(publicBaseUrl) is string invalid)
            throw new InvalidRequestException(invalid, ErrorCodes.PublicBaseUrlInvalid);
    }

    /// <summary>
    /// Derives the default public base URL from <c>SystemConfig.Https.PublicDomain</c> and
    /// <c>Http.Port</c>/<c>Http.PublicPort</c>. CDP/OCSP/AIA are served over HTTP, so the
    /// base URL uses the HTTP scheme. Returns null when PublicDomain is not configured.
    /// </summary>
    private string? DeriveDefaultPublicBaseUrl()
    {
        if (string.IsNullOrWhiteSpace(systemConfig.Https.PublicDomain))
            return null;

        return systemConfig.Https.GetPublicHttpBaseUrl(
            systemConfig.Http.Port,
            systemConfig.Http.PublicPort);
    }

    // NOTE: CreateAndStoreTsaCertificateAsync and CreateAndStoreOcspResponderCertificateAsync
    // have been replaced by IssueInfrastructureCertAsync which routes through the standard
    // CSR → profile validation → CertificateIssuanceService pipeline.

    /// <summary>The lifetime an infrastructure certificate is asked for, before the profile and the CA shorten it.</summary>
    public const int InfrastructureLifetimeYears = 10;

    /// <summary>
    /// When an infrastructure certificate starting at <paramref name="notBefore"/> ends:
    /// <see cref="InfrastructureLifetimeYears"/> later, or sooner at its profile's longest
    /// validity (<paramref name="profileValidityMax"/>, an ISO 8601 duration) or at the CA's own
    /// expiry. Issuance refuses a date past the profile's maximum, so a CA that names a profile
    /// shorter than ten years could not issue the certificate at all until the lifetime followed
    /// the profile. A maximum that cannot be read is left to issuance, which reports it.
    /// </summary>
    internal static DateTime InfrastructureNotAfter(DateTime notBefore, string? profileValidityMax, DateTime caNotAfter)
    {
        var notAfter = notBefore.AddYears(InfrastructureLifetimeYears);
        if (!string.IsNullOrWhiteSpace(profileValidityMax))
        {
            try
            {
                var longest = notBefore.Add(Iso8601ParserUtil.ParseIso8601(profileValidityMax));
                if (longest < notAfter)
                    notAfter = longest;
            }
            catch (FormatException)
            {
            }
        }
        return notAfter > caNotAfter ? caNotAfter : notAfter;
    }

    /// <summary>
    /// The key a CA's own certificates are given, as words: the same family as the CA's key
    /// (<c>RSA 3072</c>, <c>ECDSA P-256</c>, <c>Ed25519</c>, <c>ML-DSA-87</c> and so on). It
    /// follows the CA and not the certificate profile. Under an ML-DSA or SLH-DSA CA it is the
    /// CA's own parameter set; under a Composite ML-DSA CA it is ML-DSA of the composite's own
    /// level, not a composite key.
    /// </summary>
    public static string InfrastructureKeyFor(X509Certificate caCert)
    {
        var (algorithm, sizeOrCurve) = ResolveTsaKeyAlgorithmForParent(KeyCodec.PublicKeyOf(caCert));
        return sizeOrCurve == 0 ? algorithm : $"{algorithm} {KeyAlgorithmPolicy.FormatKeySizeForProfile(algorithm, sizeOrCurve)}";
    }

    /// <summary>
    /// The key algorithm a Composite ML-DSA CA's own certificates are given, to generate the
    /// key with: ML-DSA of the composite's own level, by the rule of
    /// <see cref="InfrastructureKeyFor"/>. Null when <paramref name="caKey"/> is not a composite
    /// key. Setup asks this for the helper keys it makes itself under a composite root.
    /// </summary>
    /// <param name="caKey">The CA's key, public or private.</param>
    public static string? CompositeInfrastructureKeyAlgorithm(AsymmetricKeyParameter caKey)
        => caKey is CompositeMlDsaPublicKey or CompositeMlDsaPrivateKey ? ResolveTsaKeyAlgorithmForParent(caKey).alg : null;

    /// <summary>
    /// The key algorithm a post-quantum CA's own certificates are given, to generate the key
    /// with, by the rule of <see cref="InfrastructureKeyFor"/>: the CA's own parameter set under
    /// ML-DSA or SLH-DSA, ML-DSA of the composite's level under Composite ML-DSA. Null when
    /// <paramref name="caKey"/> is classical. Setup asks this for the helper keys it makes itself.
    /// </summary>
    /// <param name="caKey">The CA's key, public or private.</param>
    public static string? PostQuantumInfrastructureKeyAlgorithm(AsymmetricKeyParameter caKey)
        => AlgorithmFamily.OfKey(caKey) is AlgorithmFamily.PostQuantum or AlgorithmFamily.Composite
            ? ResolveTsaKeyAlgorithmForParent(caKey).alg
            : null;

    /// <summary>
    /// Choose an infrastructure key algorithm compatible with the parent CA, from the parent
    /// certificate's public key (the private key stays with the signer). For classical CAs
    /// (RSA, ECDSA, Ed25519, Ed448) the TSA gets the same family. For PQC CAs (ML-DSA, SLH-DSA)
    /// it gets the CA's own parameter set (ML-DSA-87 under an ML-DSA-87 CA,
    /// SLH-DSA-SHAKE-192S under an SLH-DSA-SHAKE-192S CA), so the time-stamp and OCSP chains
    /// are as strong as the CA end to end.
    /// <para>
    /// A Composite ML-DSA CA (RFC 10073) gives its OCSP responder and its timestamp signer an
    /// ML-DSA key of the composite's own level (ML-DSA-65 under <c>MLDSA65-*</c>, and so on),
    /// not a composite key: a timestamp token is a CMS signature and there is no published
    /// standard yet for a composite signature in CMS, and the OCSP responder does not sign with
    /// a composite key yet. The CA still signs these certificates with its composite key.
    /// </para>
    /// </summary>
    private static (string alg, int sizeOrCurve) ResolveTsaKeyAlgorithmForParent(AsymmetricKeyParameter parentKey)
    {
        return parentKey switch
        {
            CompositeMlDsaPublicKey composite => (MlDsaOfLevel(composite.Algorithm.MlDsaParameterSet), 0),
            CompositeMlDsaPrivateKey composite => (MlDsaOfLevel(composite.Algorithm.MlDsaParameterSet), 0),
            RsaKeyParameters => ("RSA", 3072),
            ECPublicKeyParameters or ECPrivateKeyParameters => ("ECDSA", 256), // P-256
            Ed25519PublicKeyParameters or Ed25519PrivateKeyParameters => ("Ed25519", 0),
            Ed448PublicKeyParameters or Ed448PrivateKeyParameters => ("Ed448", 0),
            MLDsaPublicKeyParameters or MLDsaPrivateKeyParameters
                or SlhDsaPublicKeyParameters or SlhDsaPrivateKeyParameters => (KeyAlgorithmPolicy.DetectKeyAlgorithm(parentKey), 0),
            // Safe default for any key type not enumerated above.
            _ => ("ECDSA", 256)
        };
    }

    /// <summary>The ML-DSA key algorithm name of a composite algorithm's ML-DSA parameter set.</summary>
    private static string MlDsaOfLevel(CompositeMlDsaParameterSet parameterSet) => parameterSet switch
    {
        CompositeMlDsaParameterSet.MlDsa44 => "ML-DSA-44",
        CompositeMlDsaParameterSet.MlDsa65 => "ML-DSA-65",
        CompositeMlDsaParameterSet.MlDsa87 => "ML-DSA-87",
        _ => throw new InvalidOperationException("Unknown ML-DSA parameter set."),
    };

    /// <summary>
    /// The subject of a CA created here, parsed from <see cref="BuildSubjectDnText"/> as the CSR
    /// service parses an intermediate's, so a root and an intermediate given the same fields get
    /// the same subject.
    /// </summary>
    internal static X509Name BuildSubjectDN(string cn, string? o, string? ou, string? l, string? st, string? c)
        => new(BuildSubjectDnText(cn, o, ou, l, st, c));

    /// <summary>
    /// The subject of a CA created here as text: CN, then O, OU, L, ST and C when given, each
    /// value trimmed and escaped (<see cref="SubjectDnText"/>), so a value with <c>,</c>, <c>+</c>,
    /// <c>"</c>, <c>\</c> or a leading <c>#</c> reaches the certificate as given. Values with no
    /// such character are written as before, and give the same certificate.
    /// </summary>
    internal static string BuildSubjectDnText(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var parts = new List<(string Type, string Value)> { ("CN", (cn ?? string.Empty).Trim()) };
        if (!string.IsNullOrWhiteSpace(o)) parts.Add(("O", o.Trim()));
        if (!string.IsNullOrWhiteSpace(ou)) parts.Add(("OU", ou.Trim()));
        if (!string.IsNullOrWhiteSpace(l)) parts.Add(("L", l.Trim()));
        if (!string.IsNullOrWhiteSpace(st)) parts.Add(("ST", st.Trim()));
        if (!string.IsNullOrWhiteSpace(c)) parts.Add(("C", c.Trim()));
        return SubjectDnText.Write([.. parts]);
    }

}
