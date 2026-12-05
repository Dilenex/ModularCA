using Microsoft.AspNetCore.DataProtection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.PostQuantum.Kem;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>Where PQC Only mode is on, as a row of the enforcement matrix sets it.</summary>
public enum PqcScope
{
    /// <summary>The whole instance.</summary>
    Instance,

    /// <summary>The space the CAs under test belong to.</summary>
    ThisSpace,

    /// <summary>Nowhere.</summary>
    Off,

    /// <summary>Another space only.</summary>
    OtherSpace,
}

/// <summary>The family of a subject key.</summary>
public enum SubjectFamily
{
    /// <summary>ECDSA P-256.</summary>
    Classical,

    /// <summary>ML-DSA-44.</summary>
    MlDsa,

    /// <summary>SLH-DSA-SHA2-128F.</summary>
    SlhDsa,

    /// <summary>MLDSA65-ECDSA-P256-SHA512.</summary>
    Composite,

    /// <summary>ML-KEM-768, an encryption certificate.</summary>
    MlKem,
}

/// <summary>The issuing CA of a row.</summary>
public enum IssuerKind
{
    /// <summary>An ML-DSA-65 issuing CA under an ML-DSA-65 root.</summary>
    PostQuantum,

    /// <summary>An ECDSA P-256 root.</summary>
    Classical,

    /// <summary>An ML-DSA-65 issuing CA under the ECDSA P-256 root.</summary>
    PostQuantumUnderClassical,
}

/// <summary>
/// One space of CAs for the PQC Only enforcement tests, made with the mode off by the product's
/// own <see cref="CaCreationService"/>: an ML-DSA-65 root with an ML-DSA-65 issuing CA, and an
/// ECDSA P-256 root with an ML-DSA-65 issuing CA. The issuing CAs' signing profiles take ML-KEM
/// keys, an encryption profile exists for them, and a Web TLS certificate profile exists. A test
/// sets the mode with <see cref="SetMode"/>, as no endpoint can yet.
/// </summary>
internal sealed class PqcOnlyWorld
{
    /// <summary>The start every row that turns the mode on gives it.</summary>
    public static readonly DateTime Since = new(2026, 12, 4, 0, 0, 0, DateTimeKind.Utc);

    private const string EmailProtection = "1.3.6.1.5.5.7.3.4";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    private PqcOnlyWorld(NameConstraintIssuanceTests.IssuanceWorld w) => W = w;

    /// <summary>The issuance world underneath.</summary>
    public NameConstraintIssuanceTests.IssuanceWorld W { get; }

    public CertificateAuthorityEntity PqRoot { get; private set; } = null!;
    public CertificateAuthorityEntity PqIssuing { get; private set; } = null!;
    public CertificateAuthorityEntity ClassicalRoot { get; private set; } = null!;
    public CertificateAuthorityEntity PqUnderClassical { get; private set; } = null!;

    /// <summary>The certificate profile an ML-KEM key is issued under.</summary>
    public Guid KemProfileId { get; private set; }

    /// <summary>The Web TLS certificate profile, by the name the Web TLS paths find it by.</summary>
    public Guid WebTlsProfileId { get; private set; }

    /// <summary>A holder account for requests made through <see cref="CsrService"/>.</summary>
    public UserEntity Holder { get; private set; } = null!;

    /// <summary>The space the CAs belong to.</summary>
    public Guid ThisSpace => W.SpaceId;

    /// <summary>A space no CA of the world belongs to.</summary>
    public Guid OtherSpace => W.World.SpaceB;

    /// <summary>Request intake over the world's database.</summary>
    public CsrService Requests => new(W.Db, new HeldKeyService(W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));

    public static async Task<PqcOnlyWorld> CreateAsync()
    {
        var world = new PqcOnlyWorld(new NameConstraintIssuanceTests.IssuanceWorld());
        var w = world.W;
        MlKemServerKeyTests.Desk.AddCatalog(w.Db);
        world.Holder = new UserEntity { Id = Guid.NewGuid(), Username = "pqc-holder", Email = "pqc-holder@example.test" };
        w.Db.Users.Add(world.Holder);
        w.Db.SaveChanges();

        world.PqRoot = await world.CreateRootAsync("PQC Only PQ Root", Pq.MlDsa65, 0);
        world.PqIssuing = await world.CreateIntermediateAsync(world.PqRoot, "PQC Only PQ Issuing", Pq.MlDsa65, 0);
        world.ClassicalRoot = await world.CreateRootAsync("PQC Only Classical Root", "ECDSA", 256);
        world.PqUnderClassical = await world.CreateIntermediateAsync(world.ClassicalRoot, "PQC Only PQ Under Classical", Pq.MlDsa65, 0);

        foreach (var ca in new[] { world.PqIssuing, world.ClassicalRoot, world.PqUnderClassical })
        {
            var signing = world.SigningProfileOf(ca);
            var allowed = System.Text.Json.JsonSerializer.Deserialize<List<string>>(signing.AllowedAlgorithms ?? "[]") ?? [];
            signing.AllowedAlgorithms = System.Text.Json.JsonSerializer.Serialize(allowed.Union(MlKem.Names));
        }
        world.KemProfileId = world.AddProfile("PQC Only Encryption", "[\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", System.Text.Json.JsonSerializer.Serialize(MlKem.Names));
        world.WebTlsProfileId = world.AddProfile(SystemCertProfiles.WebTls, "[\"Digital Signature\"]", $"[\"{ServerAuth}\"]", "[]", exactName: true);
        w.Db.SaveChanges();
        return world;
    }

    /// <summary>A root of <paramref name="algorithm"/> in <paramref name="spaceId"/> (this space by default).</summary>
    public Task<CertificateAuthorityEntity> CreateRootAsync(string name, string algorithm, int keySize, Guid? spaceId = null)
        => W.Creation.CreateRootAsync(name, "Example Lab", null, null, null, "US", algorithm, keySize, 20, null, spaceId ?? ThisSpace);

    /// <summary>An intermediate of <paramref name="algorithm"/> under <paramref name="parent"/> in <paramref name="spaceId"/> (this space by default).</summary>
    public Task<CertificateAuthorityEntity> CreateIntermediateAsync(CertificateAuthorityEntity parent, string name, string algorithm, int keySize, Guid? spaceId = null)
        => W.Creation.CreateIntermediateAsync(parent, CertificateRowOf(parent), name, "Example Lab", null, null, null, "US",
            algorithm, keySize, 10, null, spaceId ?? ThisSpace);

    /// <summary>A root of <paramref name="algorithm"/> in <paramref name="spaceId"/>, or an instance root when it is null.</summary>
    public Task<CertificateAuthorityEntity> CreateRootInAsync(Guid? spaceId, string name, string algorithm, int keySize)
        => W.Creation.CreateRootAsync(name, "Example Lab", null, null, null, "US", algorithm, keySize, 20, null, spaceId);

    /// <summary>An intermediate of <paramref name="algorithm"/> under <paramref name="parent"/> in <paramref name="spaceId"/>, or an instance CA when it is null.</summary>
    public Task<CertificateAuthorityEntity> CreateIntermediateInAsync(Guid? spaceId, CertificateAuthorityEntity parent, string name, string algorithm, int keySize)
        => W.Creation.CreateIntermediateAsync(parent, CertificateRowOf(parent), name, "Example Lab", null, null, null, "US",
            algorithm, keySize, 10, null, spaceId);

    /// <summary>Lets <paramref name="ca"/>'s signing profile issue ML-KEM keys besides what CA creation seeded.</summary>
    public void AllowMlKem(CertificateAuthorityEntity ca)
    {
        var signing = SigningProfileOf(ca);
        var allowed = System.Text.Json.JsonSerializer.Deserialize<List<string>>(signing.AllowedAlgorithms ?? "[]") ?? [];
        signing.AllowedAlgorithms = System.Text.Json.JsonSerializer.Serialize(allowed.Union(MlKem.Names));
        W.Db.SaveChanges();
    }

    /// <summary>Sets the start of PQC Only for a space, or for the instance when <paramref name="spaceId"/> is null; null turns it off.</summary>
    public void SetSince(Guid? spaceId, DateTime? since)
    {
        if (spaceId is Guid id)
            W.Db.Spaces.Single(s => s.Id == id).PqcOnlySince = since;
        else
        {
            var policy = W.Db.SecurityPolicies.FirstOrDefault();
            if (policy == null)
                W.Db.SecurityPolicies.Add(policy = new SecurityPolicyEntity());
            policy.PqcOnlySince = since;
        }
        W.Db.SaveChanges();
    }

    /// <summary>The current certificate row of <paramref name="ca"/>.</summary>
    public CertificateEntity CertificateRowOf(CertificateAuthorityEntity ca) => W.Db.Certificates.Single(c => c.CertificateId == ca.CertificateId);

    /// <summary>The signing profile CA creation seeded for <paramref name="ca"/>.</summary>
    public SigningProfileEntity SigningProfileOf(CertificateAuthorityEntity ca) => W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);

    /// <summary>The issuing CA a row names.</summary>
    public CertificateAuthorityEntity Issuer(IssuerKind kind) => kind switch
    {
        IssuerKind.PostQuantum => PqIssuing,
        IssuerKind.Classical => ClassicalRoot,
        _ => PqUnderClassical,
    };

    /// <summary>Turns PQC Only on where <paramref name="scope"/> says, and off everywhere else.</summary>
    public void SetMode(PqcScope scope)
    {
        var policy = W.Db.SecurityPolicies.FirstOrDefault();
        if (policy == null)
            W.Db.SecurityPolicies.Add(policy = new SecurityPolicyEntity());
        policy.PqcOnlySince = scope == PqcScope.Instance ? Since : null;
        W.Db.Spaces.Single(s => s.Id == ThisSpace).PqcOnlySince = scope == PqcScope.ThisSpace ? Since : null;
        W.Db.Spaces.Single(s => s.Id == OtherSpace).PqcOnlySince = scope == PqcScope.OtherSpace ? Since : null;
        W.Db.SaveChanges();
    }

    /// <summary>Whether <paramref name="scope"/> puts the world's space in the mode.</summary>
    public static bool InMode(PqcScope scope) => scope is PqcScope.Instance or PqcScope.ThisSpace;

    /// <summary>
    /// What the mode answers for a certificate of <paramref name="family"/> from an issuer of
    /// <paramref name="issuer"/> under <paramref name="scope"/>: the refusal's code, or null when
    /// the mode admits it. The key is judged before the chain.
    /// </summary>
    public static string? ExpectedRefusal(PqcScope scope, SubjectFamily family, IssuerKind issuer)
    {
        if (!InMode(scope))
            return null;
        if (family == SubjectFamily.Classical)
            return ErrorCodes.PqcOnlyKeyNotPostQuantum;
        return issuer == IssuerKind.PostQuantum ? null : ErrorCodes.PqcOnlyChainNotPostQuantum;
    }

    /// <summary>A fresh key pair of a signing family.</summary>
    public static AsymmetricCipherKeyPair KeysOf(SubjectFamily family) => family switch
    {
        SubjectFamily.Classical => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"),
        SubjectFamily.MlDsa => KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", ""),
        SubjectFamily.SlhDsa => KeyAlgorithmPolicy.GenerateKeyPair(Pq.SlhDsa128F, ""),
        SubjectFamily.Composite => KeyAlgorithmPolicy.GenerateKeyPair(CompositeLane.MlDsa65EcdsaP256, ""),
        _ => MlKem.GenerateKeyPair("ML-KEM-768"),
    };

    /// <summary>
    /// Writes an approved request of <paramref name="family"/> under <paramref name="ca"/>'s signing
    /// profile, as a request made before the mode was turned on is: a PKCS#10 for a signing key, the
    /// public key of a key the CA generated for ML-KEM.
    /// </summary>
    public Guid AddApprovedRequest(CertificateAuthorityEntity ca, SubjectFamily family, string name)
    {
        var keys = KeysOf(family);
        var row = new CertRequestEntity
        {
            Id = Guid.NewGuid(),
            Status = "Approved",
            SigningProfileId = SigningProfileOf(ca).Id,
            RequestorUserId = Holder.Id,
        };
        if (family == SubjectFamily.MlKem)
        {
            row.CSR = string.Empty;
            row.SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(keys.Public).GetDerEncoded();
            row.ProofOfPossession = RequestKeyProof.ServerGenerated;
            row.Subject = $"CN={name}";
            row.SubjectAlternativeNames = $"[\"EMAIL:{name}@example.test\"]";
            row.KeyAlgorithm = "ML-KEM-768";
            row.KeySize = string.Empty;
            row.SignatureAlgorithm = string.Empty;
            row.CertProfileId = KemProfileId;
        }
        else
        {
            row.CSR = CompositeLane.Pem(CompositeLane.Csr(keys, $"{name}.example.test"));
            row.Subject = $"CN={name}.example.test";
            row.SubjectAlternativeNames = $"[\"DNS:{name}.example.test\"]";
            row.KeyAlgorithm = KeyAlgorithmPolicy.DetectKeyAlgorithm(keys.Public);
            row.KeySize = family == SubjectFamily.Classical ? "P-256" : string.Empty;
            row.SignatureAlgorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public);
            row.CertProfileId = W.LeafProfileId;
        }
        W.Db.CertificateRequests.Add(row);
        W.Db.SaveChanges();
        return row.Id;
    }

    /// <summary>Issues the approved request <paramref name="requestId"/> as the console does.</summary>
    public Task<ModularCA.Shared.Models.IssuanceResult> IssueAsync(Guid requestId)
        => W.Issuance.IssueCertificateAsync(requestId, null, DateTime.UtcNow.AddDays(30));

    /// <summary>A certificate profile with these usages and key algorithms.</summary>
    public Guid AddProfile(string name, string keyUsages, string extendedKeyUsages, string keyAlgorithms, bool exactName = false)
    {
        var profile = new CertProfileEntity
        {
            Name = exactName ? name : $"{name} {Guid.NewGuid():N}"[..40], KeyUsages = keyUsages, ExtendedKeyUsages = extendedKeyUsages,
            AllowedKeyAlgorithms = keyAlgorithms, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]", ValidityPeriodMax = "P2Y",
        };
        W.Db.CertProfiles.Add(profile);
        W.Db.SaveChanges();
        return profile.Id;
    }

    /// <summary>The refusal's code, or null when <paramref name="act"/> does not throw a request-validation refusal.</summary>
    public static async Task<string?> RefusalOfAsync(Func<Task> act)
    {
        try
        {
            await act();
            return null;
        }
        catch (RequestValidationException refusal)
        {
            return refusal.Code;
        }
    }
}
