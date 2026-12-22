using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using System.Text.Json;
using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services;

/// <summary>
/// Manages CSR generation, upload, and retrieval with key pair creation and database storage.
/// </summary>
public class CsrService : ICsrService
{
    private readonly ModularCADbContext _dbContext;
    private readonly IHeldKeyService _heldKeys;
    private readonly PqcOnlyGuard _pqcOnly;
    private readonly CompromisedKeyGuard _compromisedKeys;

    /// <summary>
    /// Initializes a new instance of <see cref="CsrService"/>. With <paramref name="audit"/>, a
    /// request refused for a compromised key is audited.
    /// </summary>
    public CsrService(ModularCADbContext dbContext, IHeldKeyService heldKeys, IAuditService? audit = null)
    {
        _dbContext = dbContext;
        _heldKeys = heldKeys;
        _pqcOnly = new PqcOnlyGuard(dbContext);
        _compromisedKeys = new CompromisedKeyGuard(dbContext, audit);
    }

    /// <summary>The CA that issues under <paramref name="signingProfileId"/>, with its space; nulls when none does.</summary>
    private async Task<(Guid? CaId, Guid? SpaceId)> IssuingScopeAsync(Guid signingProfileId)
    {
        var ca = await (from p in _dbContext.SigningProfiles.AsNoTracking()
                        join c in _dbContext.CertificateAuthorities.AsNoTracking() on p.IssuerId equals c.CertificateId
                        where p.Id == signingProfileId
                        select new { c.Id, c.SpaceId }).FirstOrDefaultAsync();
        return (ca?.Id, ca?.SpaceId);
    }

    /// <summary>
    /// The status a request made by hand under <paramref name="requestProfileId"/> and
    /// <paramref name="certProfileId"/> starts in (<see cref="RequestProfileEnforcement.InitialStatusByHandAsync"/>):
    /// every request this service stores names a person's account as its requester, and is one
    /// made by hand. The infrastructure requests (<c>GenerateInfrastructureCsrAsync</c>) do not
    /// ask here.
    /// </summary>
    private Task<string> InitialStatusAsync(Guid? requestProfileId, Guid certProfileId)
        => new RequestProfileEnforcement(_dbContext, new ProfileResolutionService(_dbContext, NullLogger<ProfileResolutionService>.Instance))
            .InitialStatusByHandAsync(requestProfileId, certProfileId);

    /// <summary>
    /// Generates a new CSR with a fresh key pair based on the requested parameters, validates the key
    /// parameters against the signing and certificate profiles, and stores the CSR entity in the
    /// database with the private key held on it under Data Protection, for delivery as PKCS#12
    /// once the certificate is issued. A profile outside the issuing CA's scope is refused.
    /// A Composite ML-DSA key (RFC 10073) is generated whole and signs the request with both
    /// halves (<see cref="CertificationRequests.CreateSelfSigned"/>). An ML-KEM key, which signs
    /// nothing, goes to <see cref="GenerateKeyEstablishmentRequestAsync"/> and the CSR returned
    /// is empty. A CA in a PQC Only scope refuses a key that is not post-quantum, and a CA whose
    /// chain is not post-quantum refuses every request, before any key is generated
    /// (<see cref="PqcOnlyGuard.EnsureRequestAsync"/>).
    /// </summary>
    public async Task<GeneratedCsr> GenerateCsrAsync(CreateCsrRequest request, Guid userId)
    {
        if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(request.KeyAlgorithm))
        {
            var requestId = await GenerateKeyEstablishmentRequestAsync(new KeyEstablishmentRequest
            {
                SubjectDn = request.SubjectName,
                SubjectAlternativeNames = request.SubjectAlternativeNames ?? [],
                KeyAlgorithm = request.KeyAlgorithm,
                CertProfileId = request.CertificateProfileId,
                SigningProfileId = request.SigningProfileId,
                RequestProfileId = request.RequestProfileId,
            }, userId);
            return new GeneratedCsr(string.Empty, requestId, KeyHeld: true);
        }

        // Load cert and signing profiles
        var certProfile = await _dbContext.CertProfiles.FindAsync(request.CertificateProfileId);
        var signingProfile = await _dbContext.SigningProfiles.FindAsync(request.SigningProfileId);

        if (certProfile == null)
            throw new Exception("Certificate profile not found.");
        if (signingProfile == null)
            throw new Exception("Signing profile not found.");

        await EnsureProfileInScopeAsync(certProfile, signingProfile);

        var user = await _dbContext.Users
            .Where(c => c.Id == userId)
            .FirstOrDefaultAsync();
        if (user == null)
            throw new Exception($"User with ID {userId} not found for assignment to CSR.");

        if (!IsValidKeyParameters(request.KeyAlgorithm, request.KeySize, request.SignatureAlgorithm, signingProfile, certProfile))
            throw new Exception("Invalid key parameters.");

        // Enforce global key-algorithm policy (RSA ≥ 2048, NIST curves, approved PQC).
        // This is defence-in-depth on top of the profile validator above.
        if (!KeyAlgorithmPolicy.IsAllowed(request.KeyAlgorithm, request.KeySize))
            throw new Exception($"Key algorithm '{request.KeyAlgorithm}' with size/curve '{request.KeySize}' is not permitted by KeyAlgorithmPolicy.");
        await _pqcOnly.EnsureRequestAsync(signingProfile.IssuerId, request.KeyAlgorithm);

        // Generate keypair
        var keyPair = KeyGenerationUtil.GenerateKeyPair(request.KeyAlgorithm, request.KeySize);

        // Build subject
        var subject = new X509Name(request.SubjectName);

        // Prepare extension list
        var extGen = new X509ExtensionsGenerator();

        // Key Usage
        if (!string.IsNullOrWhiteSpace(certProfile.KeyUsages))
        {
            var usageFlags = X509KeyUsageUtil.ParseKeyUsages(certProfile.KeyUsages);
            extGen.AddExtension(X509Extensions.KeyUsage, true, new X509KeyUsage(usageFlags));
        }

        List<string> ekuOidsFromJson = JsonSerializer.Deserialize<List<string>>(certProfile.ExtendedKeyUsages)!;

        var ekuDbOids = _dbContext.OIDOptions
            .ToList()
            .Where(o => ekuOidsFromJson.Contains(o.OID))
            .Select(o => o.OID)
            .Select(o =>

            new DerObjectIdentifier(o)
            )
            .ToArray();

        var ekuSeq = new DerSequence(ekuDbOids);
        extGen.AddExtension(X509Extensions.ExtendedKeyUsage, false, ekuSeq);
        var extensions = extGen.Generate();

        // Wrap extensions in a CSR attribute
        var attr = new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions));
        var attributes = new DerSet(attr);

        // Do NOT silently fall back to SHA256WITHRSA when the caller omits the signature
        // algorithm — that causes algorithm confusion for non-RSA keys. Require the caller to
        // supply a signature algorithm (the profile validator above already requires it to be
        // non-empty), otherwise derive the canonical one from the key algorithm + size/curve.
        var signatureAlgorithm = !string.IsNullOrWhiteSpace(request.SignatureAlgorithm)
            ? request.SignatureAlgorithm
            : KeyAlgorithmPolicy.ResolveSignatureAlgorithm(request.KeyAlgorithm, request.KeySize);

        // Create CSR
        var csr = CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName(signatureAlgorithm), subject, keyPair, attributes);

        // PEM encode CSR
        string csrPem;
        using (var sw = new StringWriter())
        {
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(csr);
            csrPem = sw.ToString();
        }

        // Convert SAN dictionary to JSON
        var sanJson = JsonSerializer.Serialize(request.SubjectAlternativeNames);


        // Store CSR and references to cert/signing profiles
        var entity = new CertRequestEntity
        {
            Subject = request.SubjectName,
            SubjectAlternativeNames = sanJson,
            CSR = csrPem,
            KeyAlgorithm = request.KeyAlgorithm,
            KeySize = request.KeySize,
            SignatureAlgorithm = signatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            CertProfileId = certProfile.Id,
            CertProfile = certProfile,
            SigningProfileId = signingProfile.Id,
            SigningProfile = signingProfile,
            RequestorUserId = user.Id,
            RequestorUser = user,
            RequestProfileId = request.RequestProfileId,
            Status = await InitialStatusAsync(request.RequestProfileId, certProfile.Id),
        };

        // The key is held on the row, wrapped, until the certificate is issued and the holder
        // downloads the PKCS#12; it is deleted then. It is never returned in clear and never
        // stored anywhere else.
        _heldKeys.Hold(entity, keyPair.Private, request.KeyAlgorithm);

        _dbContext.CertificateRequests.Add(entity);
        await _dbContext.SaveChangesAsync();

        MetricsService.CsrSubmissionsTotal.WithLabels("generated").Inc();

        // entity.Id is populated by SaveChangesAsync above, so the row needs no re-query.
        //
        // This used to re-select the row by matching on the CSR PEM and then block on the Task with
        // .Result — which stalled a thread-pool thread inside an async method, evaluated the task
        // twice, and, because the same PEM can legitimately appear on more than one row, could
        // return the id of a different request than the one just written.
        return new GeneratedCsr(csrPem, entity.Id, KeyHeld: true);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The checks are those a server-generated request with a PKCS#10 meets, in the same order:
    /// both profiles exist and are in the issuing CA's scope, the requester exists, the key is
    /// allowed by both profiles (<see cref="IsValidKeyParameters"/>, which for ML-KEM wants the
    /// certificate profile to list it by name) and by the system key policy
    /// (<see cref="KeyAlgorithmPolicy.IsAllowedSubjectKey"/>). Then the effective profile's usages
    /// must fit a key that only enciphers (<see cref="KeyEstablishmentProfileFit"/>), and each
    /// subject alternative name must be one issuance encodes. A CA in a PQC Only scope whose chain
    /// is not post-quantum refuses the request (<see cref="PqcOnlyGuard.EnsureRequestAsync"/>).
    /// Only then is the key generated.
    /// </remarks>
    public async Task<Guid> GenerateKeyEstablishmentRequestAsync(KeyEstablishmentRequest request, Guid userId)
    {
        var (entity, algorithm) = await PrepareKeyEstablishmentRowAsync(request, userId);
        var keyPair = MlKem.GenerateKeyPair(algorithm);
        entity.SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(keyPair.Public).GetDerEncoded();
        entity.ProofOfPossession = RequestKeyProof.ServerGenerated;

        // As every key the CA generates: held on the row, wrapped, until it is delivered once.
        _heldKeys.Hold(entity, keyPair.Private, algorithm);

        _dbContext.CertificateRequests.Add(entity);
        await _dbContext.SaveChangesAsync();

        MetricsService.CsrSubmissionsTotal.WithLabels("generated").Inc();
        return entity.Id;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key's parameter set is read from the key, not from <paramref name="request"/>: its
    /// <see cref="KeyEstablishmentRequest.KeyAlgorithm"/> is overwritten. Then every check of
    /// <see cref="GenerateKeyEstablishmentRequestAsync"/> runs, in the same order and with the same
    /// refusals. <paramref name="spendProof"/> is called last, after every check and before the
    /// save, so a request the profiles refuse leaves the challenge unspent for a corrected retry.
    /// A key revoked as compromised under any certificate of the instance is refused before the
    /// challenge is spent (<see cref="CompromisedKeyGuard"/>).
    /// </remarks>
    public async Task<Guid> SubmitKeyEstablishmentRequestAsync(KeyEstablishmentRequest request, byte[] subjectPublicKeyInfoDer, Guid userId, Func<Task<bool>> spendProof)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfoDer);
        ArgumentNullException.ThrowIfNull(spendProof);
        var key = KeyCodec.PublicKey(subjectPublicKeyInfoDer);
        if (key is not MLKemPublicKeyParameters mlKem)
            throw new InvalidRequestException("A request proven by an ML-KEM challenge is for an ML-KEM key only.");
        request.KeyAlgorithm = MlKem.NameOf(mlKem);

        var (entity, _) = await PrepareKeyEstablishmentRowAsync(request, userId);
        var (kemCaId, kemSpaceId) = await IssuingScopeAsync(request.SigningProfileId);
        var requester = await _dbContext.Users.AsNoTracking().Where(u => u.Id == userId).Select(u => u.Username).FirstOrDefaultAsync();
        await _compromisedKeys.EnsureNotCompromisedAsync(mlKem, "KeyEstablishmentRequest", default, kemCaId, kemSpaceId, userId, requester);
        entity.SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(mlKem).GetDerEncoded();
        entity.ProofOfPossession = RequestKeyProof.KemChallenge;

        if (!await spendProof())
            throw new InvalidRequestException(
                KemPossessionChallenge.RefusalPrefix + "this challenge was already used; ask for a new one.", ErrorCodes.KemChallengeFailed);

        _dbContext.CertificateRequests.Add(entity);
        await _dbContext.SaveChangesAsync();

        MetricsService.CsrSubmissionsTotal.WithLabels("uploaded").Inc();
        return entity.Id;
    }

    /// <summary>
    /// The pending request row for an ML-KEM key, every check made and no key on it yet: the
    /// refusals <see cref="GenerateKeyEstablishmentRequestAsync"/> documents, in its order.
    /// </summary>
    /// <returns>The unsaved row and the parameter set as <see cref="MlKem.Names"/> spells it.</returns>
    private async Task<(CertRequestEntity Entity, string Algorithm)> PrepareKeyEstablishmentRowAsync(KeyEstablishmentRequest request, Guid userId)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!KeyAlgorithmPolicy.IsKeyEstablishmentOnly(request.KeyAlgorithm))
            throw new InvalidRequestException($"'{request.KeyAlgorithm}' is not an ML-KEM parameter set (ML-KEM-512, ML-KEM-768 or ML-KEM-1024).");
        var algorithm = MlKemName(request.KeyAlgorithm);
        if (string.IsNullOrWhiteSpace(request.SubjectDn))
            throw new InvalidRequestException("Subject DN must contain at least one field.");

        var certProfile = await _dbContext.CertProfiles.FindAsync(request.CertProfileId)
            ?? throw new InvalidRequestException("Certificate profile not found.");
        var signingProfile = await _dbContext.SigningProfiles.FindAsync(request.SigningProfileId)
            ?? throw new InvalidRequestException("Signing profile not found.");
        await EnsureProfileInScopeAsync(certProfile, signingProfile);

        var user = await _dbContext.Users.Where(c => c.Id == userId).FirstOrDefaultAsync()
            ?? throw new InvalidRequestException($"User with ID {userId} not found for assignment to the request.");

        if (!IsValidKeyParameters(algorithm, string.Empty, string.Empty, signingProfile, certProfile))
            throw new InvalidRequestException("Invalid key parameters.");
        if (!KeyAlgorithmPolicy.IsAllowedSubjectKey(algorithm, null))
            throw new InvalidRequestException($"Key algorithm '{algorithm}' is not permitted by KeyAlgorithmPolicy.");
        await _pqcOnly.EnsureRequestAsync(signingProfile.IssuerId, algorithm);

        var resolver = new ProfileResolutionService(_dbContext, NullLogger<ProfileResolutionService>.Instance);
        var effective = await resolver.ResolveCertProfileAsync(certProfile.Id);
        var validation = new IssuanceValidationService(_dbContext, NullLogger<IssuanceValidationService>.Instance);
        validation.ValidateAgainstCertProfile(algorithm, string.Empty, string.Empty, effective);
        if (KeyEstablishmentProfileFit.Refusal(algorithm, effective, signingProfile, validation) is { } unfit)
            throw unfit;

        foreach (var san in request.SubjectAlternativeNames)
            SanGeneralNames.Parse(san, out _, out _);
        var subject = new X509Name(request.SubjectDn);

        var entity = new CertRequestEntity
        {
            Subject = subject.ToString(),
            SubjectAlternativeNames = JsonSerializer.Serialize(request.SubjectAlternativeNames),
            CSR = string.Empty,
            KeyAlgorithm = algorithm,
            KeySize = string.Empty,
            SignatureAlgorithm = string.Empty,
            SubmittedAt = DateTime.UtcNow,
            CertProfileId = certProfile.Id,
            CertProfile = certProfile,
            SigningProfileId = signingProfile.Id,
            SigningProfile = signingProfile,
            RequestorUserId = user.Id,
            RequestorUser = user,
            RequestedNotBefore = request.RequestedNotBefore,
            RequestedNotAfter = request.RequestedNotAfter,
            RequestProfileId = request.RequestProfileId,
            Status = await InitialStatusAsync(request.RequestProfileId, certProfile.Id),
        };
        if (request.SubjectOverrides is { Count: > 0 } subjectOverrides)
            entity.SubjectOverrides = JsonSerializer.Serialize(subjectOverrides);
        if (request.SanOverrides is { Count: > 0 } sanOverrides)
            entity.SanOverrides = Helpers.SanOverrideJson.Serialize(sanOverrides);
        return (entity, algorithm);
    }

    /// <summary>The ML-KEM parameter set as <see cref="MlKem.Names"/> spells it, whatever the case it was given in.</summary>
    private static string MlKemName(string algorithm)
        => MlKem.Names.First(name => string.Equals(name, algorithm.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Generates a CSR for an infrastructure certificate (TSA signer, OCSP responder).
    /// The private key is NOT encrypted onto the CSR entity — the caller writes it to the keystore.
    /// The CSR is auto-approved and marked as infrastructure so it bypasses quota enforcement.
    /// The key signs its own request through <see cref="PrivateKeySignatureFactory"/>, so a
    /// Composite ML-DSA key signs with both halves; a renewal with a new key comes through here.
    /// </summary>
    public async Task<(Guid csrId, Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair keyPair)> GenerateInfrastructureCsrAsync(
        string subjectDn, string keyAlgorithm, int keySizeOrCurve,
        Guid certProfileId, Guid signingProfileId,
        List<string>? sans = null,
        bool isInfrastructure = true,
        Guid? requestorUserId = null)
    {
        var (certProfile, signingProfile, signatureAlgorithm, keySizeStr) =
            await ValidateInfrastructureKeyParametersAsync(keyAlgorithm, keySizeOrCurve, certProfileId, signingProfileId);

        var keyPair = KeyAlgorithmPolicy.GenerateKeyPair(keyAlgorithm, keySizeOrCurve);
        var csrSigner = new PrivateKeySignatureFactory(SignatureAlgorithm.FromName(signatureAlgorithm), keyPair.Private);
        var csrId = await StoreInfrastructureCsrAsync(subjectDn, keyAlgorithm, keySizeStr, signatureAlgorithm,
            certProfile, signingProfile, keyPair.Public, csrSigner, sans, isInfrastructure, requestorUserId);
        return (csrId, keyPair);
    }

    /// <inheritdoc />
    public async Task<Guid> GenerateInfrastructureCsrAsync(
        string subjectDn, string keyAlgorithm, int keySizeOrCurve,
        Guid certProfileId, Guid signingProfileId,
        AsymmetricKeyParameter publicKey, ISignatureFactory csrSigner,
        List<string>? sans = null,
        bool isInfrastructure = true,
        Guid? requestorUserId = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(csrSigner);
        var (certProfile, signingProfile, signatureAlgorithm, keySizeStr) =
            await ValidateInfrastructureKeyParametersAsync(keyAlgorithm, keySizeOrCurve, certProfileId, signingProfileId);
        return await StoreInfrastructureCsrAsync(subjectDn, keyAlgorithm, keySizeStr, signatureAlgorithm,
            certProfile, signingProfile, publicKey, csrSigner, sans, isInfrastructure, requestorUserId);
    }

    /// <summary>
    /// Resolves the profiles an infrastructure CSR is issued under and checks the key algorithm
    /// and size against the key policy and both profiles, as the CSR generators share it, and
    /// refuses a profile outside the issuing CA's scope.
    /// </summary>
    private async Task<(CertProfileEntity CertProfile, SigningProfileEntity SigningProfile, string SignatureAlgorithm, string KeySizeStr)>
        ValidateInfrastructureKeyParametersAsync(string keyAlgorithm, int keySizeOrCurve, Guid certProfileId, Guid signingProfileId)
    {
        var certProfile = await _dbContext.CertProfiles.FindAsync(certProfileId)
            ?? throw new InvalidOperationException("Infrastructure cert profile not found.");
        var signingProfile = await _dbContext.SigningProfiles.FindAsync(signingProfileId)
            ?? throw new InvalidOperationException("Signing profile not found.");

        await EnsureProfileInScopeAsync(certProfile, signingProfile);

        // Resolve the string key size for profile validation (e.g. 256 → "P-256" for ECDSA)
        var keySizeStr = KeyAlgorithmPolicy.FormatKeySizeForProfile(keyAlgorithm, keySizeOrCurve);

        if (!KeyAlgorithmPolicy.IsAllowed(keyAlgorithm, keySizeOrCurve))
            throw new InvalidOperationException($"Key algorithm '{keyAlgorithm}' with size '{keySizeOrCurve}' is not permitted.");

        var signatureAlgorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySizeOrCurve);

        if (!IsValidKeyParameters(keyAlgorithm, keySizeStr, signatureAlgorithm, signingProfile, certProfile))
            throw new InvalidOperationException($"Key parameters ({keyAlgorithm}/{keySizeStr}) not allowed by profiles.");

        return (certProfile, signingProfile, signatureAlgorithm, keySizeStr);
    }

    /// <summary>
    /// Builds the PKCS#10 request for <paramref name="publicKey"/> with the cert profile's
    /// extensions and the SANs, signs it with <paramref name="csrSigner"/>, and stores it
    /// approved. Shared by the key-generating and signer-backed generators. Each SAN is a
    /// <c>TYPE:value</c> entry of any type issuance encodes (DNS, IP, EMAIL, URI, UPN); an entry
    /// with no type or another type throws <see cref="InvalidOperationException"/> before anything
    /// is stored.
    /// </summary>
    private async Task<Guid> StoreInfrastructureCsrAsync(
        string subjectDn, string keyAlgorithm, string keySizeStr, string signatureAlgorithm,
        CertProfileEntity certProfile, SigningProfileEntity signingProfile,
        AsymmetricKeyParameter publicKey, ISignatureFactory csrSigner,
        List<string>? sans, bool isInfrastructure, Guid? requestorUserId)
    {
        // Build PKCS#10 CSR with extensions from the cert profile
        var subject = new X509Name(subjectDn);
        var extGen = new X509ExtensionsGenerator();

        if (!string.IsNullOrWhiteSpace(certProfile.KeyUsages))
        {
            var usageFlags = X509KeyUsageUtil.ParseKeyUsages(certProfile.KeyUsages);
            extGen.AddExtension(X509Extensions.KeyUsage, true, new X509KeyUsage(usageFlags));
        }

        var ekuOidsFromJson = JsonSerializer.Deserialize<List<string>>(certProfile.ExtendedKeyUsages) ?? new();
        if (ekuOidsFromJson.Count > 0)
        {
            var ekuDerOids = ekuOidsFromJson.Select(o => new DerObjectIdentifier(o)).ToArray();
            extGen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new DerSequence(ekuDerOids));
        }

        // Add SANs if provided (Web TLS certs, renewals). Every type issuance can encode is built
        // (SanGeneralNames.Parse); an entry with no TYPE: prefix or an unknown type is refused rather
        // than dropped, which used to lose EMAIL, URI and UPN names from every renewal.
        var sanList = new List<string>();
        if (sans != null && sans.Count > 0)
        {
            var sanNames = new List<Org.BouncyCastle.Asn1.X509.GeneralName>();
            foreach (var entry in sans)
            {
                if (string.IsNullOrWhiteSpace(entry)) continue;
                sanNames.Add(SanGeneralNames.Parse(entry, out var type, out var value));
                sanList.Add($"{type}:{value}");
            }
            if (sanNames.Count > 0)
            {
                extGen.AddExtension(X509Extensions.SubjectAlternativeName, false,
                    new Org.BouncyCastle.Asn1.X509.GeneralNames(sanNames.ToArray()));
            }
        }

        var extensions = extGen.Generate();
        var attr = new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions));
        var attributes = new DerSet(attr);

        var csr = CertificationRequests.Create(csrSigner, subject, publicKey, attributes);

        string csrPem;
        using (var sw = new StringWriter())
        {
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(csr);
            csrPem = sw.ToString();
        }

        var entity = new CertRequestEntity
        {
            Subject = subjectDn,
            SubjectAlternativeNames = sanList.Count > 0 ? JsonSerializer.Serialize(sanList) : "[]",
            CSR = csrPem,
            KeyAlgorithm = keyAlgorithm,
            KeySize = keySizeStr,
            SignatureAlgorithm = signatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            Status = "Approved",
            // The infrastructure flag is a POLICY EXEMPTION, not a bookkeeping label: at
            // issuance it skips the space/CA quota, the minimum-validity check, and the
            // space validity ceiling. Auto-renewal used this method for ordinary
            // subscriber certificates and therefore renewed them straight past limits their
            // original issuance had been held to — a profile capped at 398 days renewing to its
            // P3Y profile maximum — while also detaching the certificate from its owner, who
            // then lost self-service on it (CertificateAccessEvaluator excludes infrastructure
            // requests). Callers must now say so explicitly.
            IsInfrastructureCert = isInfrastructure,
            CertProfileId = certProfile.Id,
            CertProfile = certProfile,
            SigningProfileId = signingProfile.Id,
            SigningProfile = signingProfile,
            RequestorUserId = requestorUserId,
        };

        _dbContext.CertificateRequests.Add(entity);
        await _dbContext.SaveChangesAsync();

        return entity.Id;
    }

    /// <summary>
    /// Uploads an externally-generated PEM-encoded CSR, validates its key parameters against the
    /// signing and certificate profiles, and stores the CSR entity in the database.
    /// </summary>
    public async Task<string> UploadCsrAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId)
    {
        return await UploadCsrAsync(pem, certProfileId, signingProfileId, userId, null, null);
    }

    /// <summary>
    /// Uploads an externally-generated PEM-encoded CSR with optional subject and SAN overrides,
    /// validates its key parameters against the signing and certificate profiles, and stores the
    /// CSR entity in the database with override metadata for use during issuance. A CSR that
    /// cannot be read, or is not signed by its own key (both halves, for a Composite ML-DSA key),
    /// is refused with <see cref="InvalidRequestException"/>. A profile
    /// outside the issuing CA's scope is refused. <paramref name="requestProfileId"/> is recorded
    /// as the request profile the request was made under; the caller has checked the request
    /// against it (<see cref="RequestProfileEnforcement"/>), and issuance checks again. A CA in a
    /// PQC Only scope refuses a CSR whose key is not post-quantum, and a CA whose chain is not
    /// refuses every CSR, before the row is written (<see cref="PqcOnlyGuard.EnsureRequestAsync"/>).
    /// A CSR for a key that a certificate of the instance was revoked for as compromised, under any
    /// CA, is refused before the row is written (<see cref="CompromisedKeyGuard"/>,
    /// <see cref="ErrorCodes.KeyRevokedForCompromise"/>); issuance checks again. Answers the CSR
    /// as stored; <see cref="UploadCsrForIdAsync"/> answers the stored request's id instead.
    /// </summary>
    public async Task<string> UploadCsrAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId,
        Dictionary<string, string>? subjectOverrides, List<Shared.Models.Csr.SanOverride>? sanOverrides,
        DateTime? requestedNotBefore = null, DateTime? requestedNotAfter = null, Guid? requestProfileId = null)
    {
        await UploadCsrForIdAsync(pem, certProfileId, signingProfileId, userId, subjectOverrides, sanOverrides,
            requestedNotBefore, requestedNotAfter, requestProfileId);
        return pem;
    }

    /// <summary>
    /// Stores an uploaded CSR as <see cref="UploadCsrAsync(string, Guid, Guid, Guid, Dictionary{string, string}?, List{Shared.Models.Csr.SanOverride}?, DateTime?, DateTime?, Guid?)"/>
    /// does, with the same checks, and answers the id of the request it stored, so a caller that
    /// acts on the request next acts on exactly that row.
    /// </summary>
    public async Task<Guid> UploadCsrForIdAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId,
        Dictionary<string, string>? subjectOverrides, List<Shared.Models.Csr.SanOverride>? sanOverrides,
        DateTime? requestedNotBefore = null, DateTime? requestedNotAfter = null, Guid? requestProfileId = null)
    {
        // Load cert and signing profiles
        var certProfile = await _dbContext.CertProfiles.FindAsync(certProfileId);
        var signingProfile = await _dbContext.SigningProfiles.FindAsync(signingProfileId);

        if (certProfile == null)
            throw new Exception($"Certificate profile not found (ID: {certProfileId}).");
        if (signingProfile == null)
            throw new Exception($"Signing profile not found (ID: {signingProfileId}).");

        await EnsureProfileInScopeAsync(certProfile, signingProfile);
        // Parse CSR
        var user = await _dbContext.Users
            .Where(c => c.Id == userId)
            .FirstOrDefaultAsync();
        if (user == null)
            throw new Exception($"User associated with ID {userId} not found for assignment to CSR.");

        // Read, and signed by its own key: a refusal the API answers 400.
        var parsedCsr = CertificateUtil.ParseSignedCsr(pem);

        if (!IsValidKeyParameters(parsedCsr.KeyAlgorithm, parsedCsr.KeySize, parsedCsr.SignatureAlgorithm, signingProfile, certProfile))
            throw new Exception("Invalid key parameters.");

        // CLM-017: enforce global key-algorithm policy on uploaded CSRs (defence-in-depth
        // matching the check in GenerateCsrAsync). Without this, an externally-generated
        // CSR with a weak or disallowed key algorithm could bypass the system policy.
        if (!KeyAlgorithmPolicy.IsAllowed(parsedCsr.KeyAlgorithm, parsedCsr.KeySize))
            throw new InvalidOperationException(
                $"The CSR's key algorithm ({parsedCsr.KeyAlgorithm} {parsedCsr.KeySize}-bit) is not permitted by the system key policy.");
        await _pqcOnly.EnsureRequestAsync(signingProfile.IssuerId, parsedCsr.KeyAlgorithm);
        if (parsedCsr.PublicKeyDer != null)
        {
            var (caId, spaceId) = await IssuingScopeAsync(signingProfile.Id);
            await _compromisedKeys.EnsureNotCompromisedAsync(parsedCsr.PublicKeyDer, "CsrUpload", default, caId, spaceId, user.Id, user.Username);
        }

        var sanList = JsonSerializer.Serialize(parsedCsr.SubjectAlternativeNames);

        // Store CSR and references to cert/signing profiles
        var entity = new CertRequestEntity
        {
            Subject = parsedCsr.SubjectName,
            SubjectAlternativeNames = sanList,
            CSR = pem,
            KeyAlgorithm = parsedCsr.KeyAlgorithm,
            KeySize = parsedCsr.KeySize,
            SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
            SubmittedAt = DateTime.UtcNow,
            CertProfileId = certProfile.Id,
            CertProfile = certProfile,
            SigningProfileId = signingProfile.Id,
            SigningProfile = signingProfile,
            RequestorUserId = user.Id,
            RequestorUser = user,
            RequestedNotBefore = requestedNotBefore,
            RequestedNotAfter = requestedNotAfter,
            RequestProfileId = requestProfileId,
            Status = await InitialStatusAsync(requestProfileId, certProfile.Id),
        };

        // Store overrides if provided
        if (subjectOverrides != null && subjectOverrides.Count > 0)
            entity.SubjectOverrides = JsonSerializer.Serialize(subjectOverrides);
        if (sanOverrides != null && sanOverrides.Count > 0)
            entity.SanOverrides = Helpers.SanOverrideJson.Serialize(sanOverrides);

        _dbContext.CertificateRequests.Add(entity);
        await _dbContext.SaveChangesAsync();

        MetricsService.CsrSubmissionsTotal.WithLabels("uploaded").Inc();

        return entity.Id;
    }

    /// <summary>
    /// Refuses, before a CSR is stored, a leaf certificate profile outside the scope of the CA the
    /// signing profile issues from (<see cref="Authorization.CertProfileScope"/>), and any request
    /// against a signing profile whose CA has been deleted: issuance would refuse it
    /// (<see cref="Helpers.IssuingCaGuard"/>), so storing it only leaves a request that can never
    /// be issued. A signing profile whose CA is not registered yet (the CA creation seam) is left
    /// to issuance, which checks again.
    /// </summary>
    private async Task EnsureProfileInScopeAsync(CertProfileEntity certProfile, SigningProfileEntity signingProfile)
    {
        if (signingProfile.IssuerId is not Guid issuerId)
            return;
        var ca = await _dbContext.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == issuerId)
            .Select(c => new { c.Id, c.SpaceId })
            .FirstOrDefaultAsync();
        if (ca == null)
        {
            if (await _dbContext.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                    .AnyAsync(c => c.CertificateId == issuerId && c.IsDeleted))
                throw new ConfigurationValidationException(
                    $"The CA that signing profile '{signingProfile.Name}' issues from has been deleted. Choose another signing profile.",
                    ErrorCodes.IssuingCaDisabled);
            return;
        }
        if (!certProfile.IsCaProfile)
            Authorization.CertProfileScope.Ensure(certProfile.SpaceId, certProfile.CertificateAuthorityId, ca.Id, ca.SpaceId);
    }

    /// <summary>
    /// Validates that the requested key algorithm, key size, and signature algorithm are permitted
    /// by the signing profile's allowed algorithms and the certificate profile's allowed key sizes
    /// and signature algorithms. A Composite ML-DSA algorithm has no size of its own, but its RSA
    /// half is held to the certificate profile's smallest RSA size
    /// (<see cref="IssuanceValidationService.EnsureCompositeRsaHalfMeetsMinimum"/>). An ML-KEM key
    /// has neither a size nor a signature algorithm; the certificate profile must list it by name
    /// (<see cref="IssuanceValidationService.ValidateKeyEstablishmentKey"/>).
    /// </summary>
    /// <remarks>
    /// <c>internal</c> rather than <c>private</c> so the empty-allow-list semantic can be pinned
    /// directly; ModularCA.Core already grants InternalsVisibleTo to the test assembly.
    /// </remarks>
    internal static bool IsValidKeyParameters(string algorithm, string keySize, string signatureAlgorithm, SigningProfileEntity signingProfile, CertProfileEntity certProfile)
    {
        // Deserialize allowed values from signing profile and cert profile
        var validKeyAlgorithms = JsonSerializer.Deserialize<List<string>>(signingProfile.AllowedAlgorithms);
        var validKeySizes = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedKeySizes);
        var validSignatureAlgorithms = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedSignatureAlgorithms);

        // Check presence
        if (validKeyAlgorithms == null || validKeySizes == null || validSignatureAlgorithms == null)
            return false;

        // An ML-KEM key has no size and signs nothing: the signing profile's list as for any key,
        // and the certificate profile must list it by name, an empty list included.
        if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(algorithm))
        {
            if (validKeyAlgorithms.Count > 0 && !validKeyAlgorithms.Contains(algorithm, StringComparer.OrdinalIgnoreCase))
                throw new ProfileValidationException("Key algorithm", algorithm, validKeyAlgorithms, "signing profile");
            IssuanceValidationService.ValidateKeyEstablishmentKey(algorithm,
                JsonSerializer.Deserialize<List<string>>(string.IsNullOrWhiteSpace(certProfile.AllowedKeyAlgorithms) ? "[]" : certProfile.AllowedKeyAlgorithms) ?? [],
                certProfile.Name);
            return true;
        }

        // An EMPTY allow-list means "unrestricted", not "permit nothing".
        //
        // That is the semantic every other reader of these three columns applies — see
        // IssuanceValidationService.ValidateAgainstCertProfile / ValidateAgainstSigningProfile,
        // which gate each check on `?.Count > 0`. This method did not, so an empty list rejected
        // every CSR while issuance would have accepted anything: a profile could not be submitted
        // against at all, and the error named an empty allow-list. The two paths now agree.
        if (validKeyAlgorithms.Count > 0
            && !validKeyAlgorithms.Contains(algorithm, StringComparer.OrdinalIgnoreCase))
            throw new ProfileValidationException("Key algorithm", algorithm, validKeyAlgorithms, "signing profile");

        // keySize validation only applies to RSA and ECDSA; EdDSA/PQC ignore it
        if (!IsKeySizeIgnored(algorithm) && validKeySizes.Count > 0 && !validKeySizes.Contains(keySize))
            throw new ProfileValidationException("Key size", keySize, validKeySizes, "certificate profile");
        IssuanceValidationService.EnsureCompositeRsaHalfMeetsMinimum(algorithm, validKeySizes);

        if (validSignatureAlgorithms.Count > 0
            && !validSignatureAlgorithms.Contains(signatureAlgorithm, StringComparer.OrdinalIgnoreCase))
            throw new ProfileValidationException("Signature algorithm", signatureAlgorithm, validSignatureAlgorithms, "certificate profile");

        // Compatibility: for hash-then-sign (RSA/ECDSA) sig alg contains key alg name.
        // For EdDSA/PQC the signature algorithm IS the key algorithm.
        if (!IsSignatureAlgorithmCompatible(algorithm, signatureAlgorithm))
            throw new ProfileValidationException("Signature algorithm", signatureAlgorithm, [algorithm], "key algorithm it must match");

        if (!IsKeyAlgorithmAndSizeCompatible(algorithm, keySize))
            throw new ProfileValidationException("Key size", keySize, [algorithm], "key algorithm it must match");

        return true;
    }
    private static bool IsKeyAlgorithmAndSizeCompatible(string algorithm, string keySizeOrCurve)
    {
        switch (algorithm.ToUpperInvariant())
        {
            case "RSA":
                return keySizeOrCurve is "2048" or "3072" or "4096" or "7680" or "8192";
            case "ECDSA":
                var validCurves = new[] { "P-256", "P-384", "P-521", "secp256r1", "secp384r1", "secp521r1" };
                return validCurves.Contains(keySizeOrCurve, StringComparer.OrdinalIgnoreCase);
            case "ED25519":
            case "ED448":
            case "ML-DSA" or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" or "DILITHIUM":
            case "SLH-DSA" or "SPHINCSPLUS":
            case var a when a.StartsWith("SLH-DSA-"):
            case var c when CompositeMlDsaAlgorithm.FindByName(c) is not null:
                return true;
            default:
                return false;
        }
    }

    private static bool IsKeySizeIgnored(string algorithm) =>
        algorithm.ToUpperInvariant() switch
        {
            "ED25519" or "ED448" => true,
            "ML-DSA" or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" or "DILITHIUM" => true,
            "SLH-DSA" or "SPHINCSPLUS" => true,
            var a when a.StartsWith("SLH-DSA-") => true,
            var c when CompositeMlDsaAlgorithm.FindByName(c) is not null => true,
            _ => false
        };

    private static bool IsSignatureAlgorithmCompatible(string algorithm, string signatureAlgorithm) =>
        algorithm.ToUpperInvariant() switch
        {
            // Hash-then-sign: sig alg contains key alg name (e.g., "SHA256withRSA" contains "RSA")
            "RSA" or "ECDSA" => signatureAlgorithm.Contains(algorithm, StringComparison.OrdinalIgnoreCase),
            // For EdDSA/PQC the signature algorithm IS the key algorithm
            _ => signatureAlgorithm.Equals(algorithm, StringComparison.OrdinalIgnoreCase)
        };

    /// <summary>
    /// Returns all pending (unapproved) certificate signing requests. When
    /// <paramref name="accessibleCaIds"/> is provided, results are filtered to CSRs whose
    /// signing profile's issuer certificate belongs to one of the accessible CAs (CLM-022).
    /// A request waiting for approval carries the approvals it needs
    /// (<see cref="RequestApprovals.RequiredCountAsync"/>). Each names its CA, its request profile
    /// and its certificate profile, and an issued one the serial and current status of its
    /// certificate (<see cref="IssuedCertificateStatusOf"/>). Each carries the names issuing it
    /// gives (<see cref="CertificateIssuanceService.NamesToIssue(CertRequestEntity)"/>, overrides
    /// applied), and one that replaces a certificate that certificate's names, so an approver sees
    /// what will be signed.
    /// </summary>
    public async Task<List<CertRequestDto>> GetPendingRequests(List<Guid>? accessibleCaIds = null)
    {
        // When scoping is requested, pre-compute the set of signing profile IDs whose
        // issuer certificate belongs to one of the accessible CAs. A non-null empty set means
        // "no CA at all" and must yield nothing; it used to be read as "no scoping", which
        // handed a caller with no accessible CA every request in the system.
        HashSet<Guid>? allowedSigningProfileIds = null;
        if (accessibleCaIds != null)
        {
            // Resolve which certificate IDs belong to the accessible CAs.
            var caCertIds = await _dbContext.CertificateAuthorities
                .AsNoTracking()
                .Where(ca => accessibleCaIds.Contains(ca.Id) && ca.CertificateId != null)
                .Select(ca => ca.CertificateId!.Value)
                .ToListAsync();
            var caCertIdSet = new HashSet<Guid>(caCertIds);

            // Match signing profiles whose IssuerId (certificate FK) is in the set.
            var spIds = await _dbContext.Set<SigningProfileEntity>()
                .AsNoTracking()
                .Where(sp => sp.IssuerId != null && caCertIdSet.Contains(sp.IssuerId.Value))
                .Select(sp => sp.Id)
                .ToListAsync();
            allowedSigningProfileIds = new HashSet<Guid>(spIds);
        }

        var query = _dbContext.CertificateRequests
            .Include(r => r.RequestorUser)
            .Where(r => !r.IsInfrastructureCert);

        if (allowedSigningProfileIds != null)
        {
            query = query.Where(r => r.SigningProfileId.HasValue
                && allowedSigningProfileIds.Contains(r.SigningProfileId.Value));
        }

        var pendingRequests = await query
            .OrderByDescending(r => r.SubmittedAt)
            .ToListAsync();

        // A requester whose account was deleted and retained is hidden from the join above; its
        // request still says who made it.
        var hiddenIds = pendingRequests.Where(r => r.RequestorUser == null && r.RequestorUserId != null)
            .Select(r => r.RequestorUserId!.Value).Distinct().ToList();
        var deletedRequestors = hiddenIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await _dbContext.Users.IgnoreQueryFilters().AsNoTracking()
                .Where(u => hiddenIds.Contains(u.Id))
                .ToDictionaryAsync(u => u.Id, u => u.Username + " (deleted)");

        var requestProfileIds = pendingRequests.Select(r => r.RequestProfileId).OfType<Guid>().Distinct().ToList();
        var requestProfileNames = await _dbContext.RequestProfiles.AsNoTracking()
            .Where(p => requestProfileIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name);
        var certProfileIds = pendingRequests.Select(r => r.CertProfileId).OfType<Guid>().Distinct().ToList();
        var certProfileNames = await _dbContext.CertProfiles.AsNoTracking()
            .Where(p => certProfileIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Name);
        var signingProfileIds = pendingRequests.Select(r => r.SigningProfileId).OfType<Guid>().Distinct().ToList();
        var caNames = (await (
                from sp in _dbContext.SigningProfiles.AsNoTracking()
                join ca in _dbContext.CertificateAuthorities.AsNoTracking() on sp.IssuerId equals ca.CertificateId
                where signingProfileIds.Contains(sp.Id)
                select new { sp.Id, ca.Name, CaId = ca.Id }).ToListAsync())
            .GroupBy(x => x.Id).ToDictionary(g => g.Key, g => (g.First().Name, g.First().CaId));

        var issuedIds = pendingRequests.Select(r => r.IssuedCertificateId).OfType<Guid>().Distinct().ToList();
        var issued = issuedIds.Count == 0
            ? new Dictionary<Guid, (string Serial, bool Revoked, DateTime NotAfter)>()
            : (await _dbContext.Certificates.AsNoTracking()
                .Where(c => issuedIds.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.Revoked, c.NotAfter })
                .ToListAsync())
                .ToDictionary(c => c.CertificateId, c => (Serial: c.SerialNumber, c.Revoked, c.NotAfter));
        var supersededIds = pendingRequests.Select(r => r.SupersedesCertificateId).OfType<Guid>().Distinct().ToList();
        var superseded = supersededIds.Count == 0
            ? new Dictionary<Guid, (string Serial, string Subject, string? Sans)>()
            : (await _dbContext.Certificates.AsNoTracking()
                .Where(c => supersededIds.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.SubjectAlternativeNamesJson })
                .ToListAsync())
                .ToDictionary(c => c.CertificateId, c => (Serial: c.SerialNumber, Subject: c.SubjectDN, Sans: (string?)c.SubjectAlternativeNamesJson));
        var now = DateTime.UtcNow;

        var profiles = new ProfileResolutionService(_dbContext, NullLogger<ProfileResolutionService>.Instance);
        var requireApproval = await new RequestProfileEnforcement(_dbContext, profiles).RequireApprovalAsync(
            pendingRequests.Where(r => r.Status == "Pending").Select(r => r.RequestProfileId).OfType<Guid>());
        var results = new List<CertRequestDto>();
        foreach (var pendingRequest in pendingRequests)
        {
            // SubjectAlternativeNames can be null/empty (a CSR with no SANs) or, rarely, malformed —
            // an empty string is NOT valid JSON, so deserializing it throws and 500s the whole list.
            // Treat null/empty/invalid as "no SANs" rather than failing the request.
            List<string> sans;
            if (string.IsNullOrWhiteSpace(pendingRequest.SubjectAlternativeNames))
            {
                sans = new List<string>();
            }
            else
            {
                try { sans = JsonSerializer.Deserialize<List<string>>(pendingRequest.SubjectAlternativeNames) ?? new List<string>(); }
                catch (JsonException) { sans = new List<string>(); }
            }

            (string Name, Guid CaId)? issuingCa = pendingRequest.SigningProfileId is { } sp && caNames.TryGetValue(sp, out var found) ? found : null;

            // The names the certificate gets, by the rule issuance applies.
            var effective = CertificateIssuanceService.NamesToShow(pendingRequest, sans);
            var replacedCertificate = pendingRequest.SupersedesCertificateId is { } sid && superseded.TryGetValue(sid, out var replacedRow) ? replacedRow : ((string Serial, string Subject, string? Sans)?)null;
            var request = new CertRequestDto
            {
                RequestId = pendingRequest.Id,
                SubjectName = pendingRequest.Subject,
                SubjectAlternativeNames = sans,
                SignatureAlgorithm = pendingRequest.SignatureAlgorithm,
                KeyAlgorithm = pendingRequest.KeyAlgorithm,
                KeySize = pendingRequest.KeySize,
                Status = pendingRequest.Status,
                SubmittedAt = pendingRequest.SubmittedAt,
                RequestedNotBefore = pendingRequest.RequestedNotBefore,
                RequestedNotAfter = pendingRequest.RequestedNotAfter,
                SigningProfileId = pendingRequest.SigningProfileId ?? Guid.Empty,
                CertificateProfileId = pendingRequest.CertProfileId ?? Guid.Empty,
                RequestorUserId = pendingRequest.RequestorUserId ?? Guid.Empty,
                RequestorUsername = pendingRequest.RequestorUser?.Username
                    ?? (pendingRequest.RequestorUserId is { } hidden ? deletedRequestors.GetValueOrDefault(hidden) : null),
                RejectionReason = pendingRequest.RejectionReason,
                IssuedCertificateId = pendingRequest.IssuedCertificateId,
                IssuedCertificateSerial = pendingRequest.IssuedCertificateId is { } ic && issued.TryGetValue(ic, out var cert) ? cert.Serial : null,
                IssuedCertificateStatus = pendingRequest.IssuedCertificateId is { } ics && issued.TryGetValue(ics, out var state)
                    ? IssuedCertificateStatusOf(state.Revoked, state.NotAfter, now) : null,
                KeyHeld = pendingRequest.HeldPrivateKey != null,
                HeldKeyDeliveredAt = pendingRequest.HeldKeyDeliveredAt,
                RequestProfileId = pendingRequest.RequestProfileId,
                RequestProfileName = pendingRequest.RequestProfileId is { } rp ? requestProfileNames.GetValueOrDefault(rp) : null,
                CertificateProfileName = pendingRequest.CertProfileId is { } cp ? certProfileNames.GetValueOrDefault(cp) : null,
                CertificateAuthorityName = issuingCa?.Name,
                CertificateAuthorityId = issuingCa?.CaId,
                ApprovalCount = pendingRequest.ApprovalCount,
                RequiredCount = pendingRequest.Status is "PendingApproval" or "PartiallyApproved"
                    ? await RequestApprovals.RequiredCountAsync(_dbContext, profiles, pendingRequest)
                    : null,
                RenewalOfCertificateId = pendingRequest.RenewalOfCertificateId,
                SupersedesCertificateId = pendingRequest.SupersedesCertificateId,
                SupersedesCertificateSerial = replacedCertificate?.Serial,
                SupersedesCertificateSubject = replacedCertificate?.Subject,
                SupersedesCertificateSubjectAlternativeNames = replacedCertificate is { } rc ? UpnSanEncoding.DeserializeStoredSans(rc.Sans) : null,
                HasNameOverrides = CertificateIssuanceService.HasNameOverrides(pendingRequest),
                EffectiveSubjectName = effective?.Subject,
                EffectiveSubjectAlternativeNames = effective?.Sans,
                RequiresApproval = RequestProfileEnforcement.AwaitsApproval(pendingRequest.Status, pendingRequest.RequestProfileId, requireApproval),
            };

            results.Add(request);
        }
        return results;
    }

    /// <summary>
    /// A certificate's status as the certificate list reads it: "revoked" when revoked, otherwise
    /// "expired" once <paramref name="notAfter"/> has passed, otherwise "active".
    /// </summary>
    /// <param name="revoked">Whether the certificate is revoked.</param>
    /// <param name="notAfter">When it expires, in UTC.</param>
    /// <param name="now">The time that decides "expired", in UTC.</param>
    public static string IssuedCertificateStatusOf(bool revoked, DateTime notAfter, DateTime now)
        => revoked ? "revoked" : notAfter < now ? "expired" : "active";

}
