using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A hierarchy to re-key: a root and an intermediate made by the product's own creation service
/// over the in-process signer (or the one <c>signerOver</c> makes), with a journal, and the
/// intermediate given a public base URL as a re-key requires.
/// </summary>
internal sealed class RekeyWorld : IAsyncDisposable
{
    /// <summary>The public base URL the intermediate is given.</summary>
    public const string BaseUrl = "http://pki.example.test";

    private RekeyWorld(Func<SignerTestWorld, SignerJournal?, ISigningService>? signerOver, bool journal)
    {
        Journal = journal ? new SignerJournal(() => Sandbox.Options(), new SignerJournalSettings(Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance) : null;
        W = new NameConstraintIssuanceTests.IssuanceWorld(Journal, signerOver);
    }

    public JournalSandbox Sandbox { get; } = new();
    public SignerJournal? Journal { get; }
    public NameConstraintIssuanceTests.IssuanceWorld W { get; }
    public RecordingCrls Crls { get; } = RecordingCrls.Create();
    public CertificateAuthorityEntity Root { get; private set; } = null!;
    public CertificateAuthorityEntity Issuing { get; private set; } = null!;

    /// <summary>
    /// A root (ECDSA P-256) and an intermediate of <paramref name="issuingAlgorithm"/> beneath it
    /// in the world's space, which waives ceremonies; the intermediate has a public base URL.
    /// </summary>
    public static async Task<RekeyWorld> CreateAsync(string issuingAlgorithm = "ECDSA", int issuingSize = 256,
        Func<SignerTestWorld, SignerJournal?, ISigningService>? signerOver = null, bool journal = true, string rootAlgorithm = "ECDSA", int rootSize = 256)
    {
        var world = new RekeyWorld(signerOver, journal);
        var w = world.W;
        world.Root = await w.Creation.CreateRootAsync("Rekey Root", "Acme", null, null, null, "US", rootAlgorithm, rootSize, 10, null, w.SpaceId);
        world.Issuing = await w.Creation.CreateIntermediateAsync(world.Root, w.Db.Certificates.Single(c => c.CertificateId == world.Root.CertificateId),
            "Rekey Issuing", "Acme", null, null, null, "US", issuingAlgorithm, issuingSize, 5, null, w.SpaceId);
        world.SetBaseUrl(world.Issuing);
        return world;
    }

    /// <summary>Gives the CA's current certificate the world's public base URL.</summary>
    public void SetBaseUrl(CertificateAuthorityEntity ca)
    {
        using var db = W.World.OpenDb();
        var current = db.CertificateAuthorities.Single(c => c.Id == ca.Id).CertificateId!.Value;
        var row = db.CaServiceUrls.SingleOrDefault(u => u.CaCertificateId == current);
        if (row == null)
            db.CaServiceUrls.Add(new CaServiceUrlEntity { CaCertificateId = current, PublicBaseUrl = BaseUrl });
        else
            row.PublicBaseUrl = BaseUrl;
        db.SaveChanges();
    }

    /// <summary>
    /// The re-key service over the world, signing through <paramref name="signer"/> (the world's
    /// when null), with <paramref name="crls"/> as its CRL service (the recorder when null), and
    /// <paramref name="stampCache"/> and <paramref name="audit"/> for the sessions a retirement ends,
    /// logging to <paramref name="logger"/> (nowhere when null).
    /// </summary>
    public CaRekeyService Rekey(ISigningService? signer = null, ModularCA.Shared.Modes.IInstanceModeGate? gate = null, ICrlService? crls = null,
        Microsoft.Extensions.Caching.Distributed.IDistributedCache? stampCache = null, IAuditService? audit = null,
        Microsoft.Extensions.Logging.ILogger<CaRekeyService>? logger = null)
    {
        W.Db.ChangeTracker.Clear();
        // A stop is simulated a moment after the stage began, so a pending generation is resumed at once.
        return new CaRekeyService(W.Db, signer ?? W.Signer, W.World.Keystore, new CaServiceUrlService(W.Db), crls ?? Crls.AsService, W.Creation,
            logger ?? NullLogger<CaRekeyService>.Instance, gate, stampCache: stampCache, audit: audit) { PendingResumeAfter = TimeSpan.Zero };
    }

    /// <summary>
    /// The cross-certification service over the world, signing through <paramref name="signer"/>
    /// (the world's when null), with <paramref name="crls"/> as its CRL service (the recorder when null).
    /// </summary>
    public CaCrossCertificationService Cross(ISigningService? signer = null, ModularCA.Shared.Modes.IInstanceModeGate? gate = null, ICrlService? crls = null)
    {
        W.Db.ChangeTracker.Clear();
        return new CaCrossCertificationService(W.Db, signer ?? W.Signer, new CaServiceUrlService(W.Db), crls ?? Crls.AsService,
            NullLogger<CaCrossCertificationService>.Instance, gate);
    }

    /// <summary>The CRLs <see cref="SignedCrls"/> generated, newest per CA certificate, kept across signers as a database keeps them.</summary>
    public Dictionary<Guid, CrlBlob> StoredCrls { get; } = [];

    /// <summary>
    /// A CRL service that signs real CRLs through <paramref name="signer"/> (the world's when null):
    /// the product's needs PostgreSQL, and a retirement needs a signed last CRL.
    /// </summary>
    public ICrlService SignedCrls(ISigningService? signer = null) => new SignedCrlService(this, signer ?? W.Signer);

    /// <summary>The re-key service with <see cref="SignedCrls"/>, both signing through <paramref name="signer"/> (the world's when null).</summary>
    public CaRekeyService Retirement(ISigningService? signer = null,
        Microsoft.Extensions.Caching.Distributed.IDistributedCache? stampCache = null, IAuditService? audit = null,
        Microsoft.Extensions.Logging.ILogger<CaRekeyService>? logger = null)
        => Rekey(signer, crls: SignedCrls(signer), stampCache: stampCache, audit: audit, logger: logger);

    /// <summary>The renewal service over the world (it re-certifies a CA after its parent's re-key).</summary>
    public CaCertificateRenewalService Renewal()
    {
        W.Db.ChangeTracker.Clear();
        return new CaCertificateRenewalService(W.Db, W.Signer, W.World.Keystore, new CaServiceUrlService(W.Db), Crls.AsService,
            NullLogger<CaCertificateRenewalService>.Instance);
    }

    /// <summary>Plans and stages a re-key of <paramref name="ca"/> with no ceremony, as a scope that waives ceremonies does.</summary>
    public async Task<CaRekeyStageResult> StageAsync(CertificateAuthorityEntity ca, string algorithm = "ECDSA", int size = 384, int years = 3,
        ISigningService? signer = null, bool activateOnExecute = false)
    {
        var plan = await Rekey().PlanAsync(ca.Id, algorithm, size, years, DateTime.UtcNow);
        return await Rekey(signer).StageAsync(ca.Id, plan.ToParameters(activateOnExecute, null), null, "tester");
    }

    public CertificateAuthorityEntity Ca(Guid id)
    {
        using var db = W.World.OpenDb();
        return db.CertificateAuthorities.Single(c => c.Id == id);
    }

    public X509Certificate Certificate(Guid? id)
    {
        using var db = W.World.OpenDb();
        return new X509Certificate(db.Certificates.Single(c => c.CertificateId == id).RawCertificate);
    }

    public List<CaKeyGenerationEntity> Generations(Guid caId)
    {
        using var db = W.World.OpenDb();
        return db.CaKeyGenerations.AsNoTracking().Where(g => g.CertificateAuthorityId == caId).OrderBy(g => g.Generation).ToList();
    }

    /// <summary>Issues a leaf under the CA's current signing profile; returns its row and certificate.</summary>
    public async Task<(CertificateEntity Row, X509Certificate Certificate)> LeafAsync(CertificateAuthorityEntity ca, string name)
    {
        W.Db.ChangeTracker.Clear();
        var result = await W.IssueLeafAsync(Ca(ca.Id), $"CN={name}", [$"DNS:{name}.acme.test"]);
        var certificate = CertificateUtil.ParseFromPem(result.Pem);
        var serial = CertificateUtil.FormatSerialNumber(certificate.SerialNumber);
        W.Db.ChangeTracker.Clear();
        return (W.Db.Certificates.AsNoTracking().Single(c => c.SerialNumber == serial), certificate);
    }

    /// <summary>The key operations in the world's journal, oldest first.</summary>
    public List<KeyOperationPayload> KeyOperations()
        => Sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation).Select(r => KeyOperationPayload.Decode(r.Record.Payload)).ToList();

    /// <summary>What the responder answers for <paramref name="serial"/> asked with <paramref name="issuer"/> as the CA certificate: the status and the signed response.</summary>
    public async Task<(object? Status, BasicOcspResp Response)> OcspAsync(X509Certificate issuer, BigInteger serial)
    {
        using var db = W.World.OpenDb();
        var responder = new OcspResponderService(db, W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), W.Signer);
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, serial));
#pragma warning restore CS0618
        var response = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), null, new OcspProcessingResult()));
        Assert.Equal(OcspRespStatus.Successful, response.Status);
        var basic = (BasicOcspResp)response.GetResponseObject();
        return (Assert.Single(basic.Responses).GetCertStatus(), basic);
    }

    /// <summary>A CRL numbered <paramref name="number"/> listing <paramref name="revoked"/>, signed by the key of <paramref name="key"/> for <paramref name="ca"/>.</summary>
    public X509Crl SignCrl(CertificateAuthorityEntity ca, Guid key, long number, params BigInteger[] revoked)
    {
        var caCertificate = Certificate(key);
        var now = DateTime.UtcNow;
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(caCertificate.SubjectDN);
        generator.SetThisUpdate(now);
        generator.SetNextUpdate(now.AddHours(6));
        foreach (var serial in revoked)
            generator.AddCrlEntry(serial, now.AddMinutes(-1), CrlReason.KeyCompromise);
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(number)));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCertificate))));
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caCertificate)));
        var context = SigningContext.ForCa("rekey-test", SigningPurpose.Crl, ca.Id, ca.SpaceId);
        return new X509CrlParser().ReadCrl(generator.Generate(new SigningServiceSignatureFactory(W.Signer, new KeyRef(key), algorithm, context)).GetEncoded());
    }

    /// <summary>Has the key of <paramref name="key"/> sign a leaf for <paramref name="ca"/>, under <see cref="SigningPurpose.Certificate"/>.</summary>
    public Task<byte[]> SignLeafAsync(CertificateAuthorityEntity ca, Guid key)
    {
        var issuer = Certificate(key);
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuer));
        var tbs = TypedSigningData.Certificate(issuer.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);
        return W.Signer.SignAsync(new KeyRef(key), algorithm, tbs, SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, ca.Id, ca.SpaceId));
    }

    public async ValueTask DisposeAsync()
    {
        if (Journal != null)
            await Journal.DisposeAsync();
        Sandbox.Dispose();
    }
}

/// <summary>A CRL service that records which CA certificates a CRL was asked for, and generates none.</summary>
internal class RecordingCrls : DispatchProxy
{
    /// <summary>The CA certificates <c>GenerateCrlAsync</c> was asked for, in order.</summary>
    public List<Guid> Generated { get; } = [];

    public static RecordingCrls Create() => (RecordingCrls)(object)Create<ICrlService, RecordingCrls>();

    /// <summary>This recorder as the service it stands in for.</summary>
    public ICrlService AsService => (ICrlService)(object)this;

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        if (targetMethod!.Name == nameof(ICrlService.GenerateCrlAsync))
        {
            Generated.Add((Guid)args![0]!);
            return Task.FromResult(string.Empty);
        }
        var type = targetMethod.ReturnType;
        if (type == typeof(Task)) return Task.CompletedTask;
        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
        {
            var inner = type.GetGenericArguments()[0];
            return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner).Invoke(null, [inner.IsValueType ? Activator.CreateInstance(inner) : null]);
        }
        return type.IsValueType && type != typeof(void) ? Activator.CreateInstance(type) : null;
    }
}

/// <summary>
/// A CRL service for the in-memory world, whose product CRL service needs PostgreSQL: a full CRL
/// of a CA certificate lists every unexpired revoked certificate issued under any certificate over
/// the same key, is numbered above the last, and is signed through the signer it is given; a final
/// CRL is marked so and runs until the latest notAfter it lists, as the product's does.
/// </summary>
internal sealed class SignedCrlService(RekeyWorld world, ISigningService signer) : ICrlService
{
    private static long _last;

    /// <inheritdoc />
    public async Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        => CertificateUtil.ConvertDerToPem((await SignAsync(caCertificateId, false)).Der, "X509 CRL");

    /// <inheritdoc />
    public Task<CrlBlob> GenerateFinalCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => SignAsync(caCertificateId, true);

    /// <inheritdoc />
    public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

    /// <inheritdoc />
    public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        => Task.FromResult(world.StoredCrls.TryGetValue(caCertificateId, out var blob) ? CertificateUtil.ConvertDerToPem(blob.Der, "X509 CRL") : null);

    /// <inheritdoc />
    public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);

    /// <inheritdoc />
    public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        => Task.FromResult(world.StoredCrls.TryGetValue(caCertificateId, out var blob) ? blob : null);

    /// <inheritdoc />
    public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);

    private async Task<CrlBlob> SignAsync(Guid head, bool final)
    {
        using var db = world.W.World.OpenDb();
        var caCertificate = new X509Certificate(db.Certificates.Single(c => c.CertificateId == head).RawCertificate);
        var caId = db.CaCertificates.Where(h => h.CertificateId == head).Select(h => (Guid?)h.CertificateAuthorityId).FirstOrDefault()
                   ?? db.CertificateAuthorities.Single(c => c.CertificateId == head).Id;
        var ca = db.CertificateAuthorities.Single(c => c.Id == caId);
        var keyId = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCertificate)).GetDerEncoded()));
        var issuers = db.CaCertificates.Where(h => h.CertificateAuthorityId == caId && h.KeyId == keyId).Select(h => h.CertificateId).ToList();
        if (!issuers.Contains(head))
            issuers.Add(head);
        var now = DateTime.UtcNow;
        var revoked = db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value) && !issuers.Contains(c.CertificateId) && c.Revoked && c.NotAfter > now)
            .ToList();
        var latest = revoked.Select(c => (DateTime?)DateTime.SpecifyKind(c.NotAfter, DateTimeKind.Utc)).Max();
        var nextUpdate = final && latest > now ? latest.Value : now.AddHours(6);
        // Above any number signed before, a test's own included (one more than the last at most).
        var number = Interlocked.Add(ref _last, 2) + DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond;

        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(caCertificate.SubjectDN);
        generator.SetThisUpdate(now);
        generator.SetNextUpdate(nextUpdate);
        foreach (var row in revoked)
            generator.AddCrlEntry(new BigInteger(row.SerialNumber, 16), row.RevocationDate ?? now,
                (int)Enum.Parse<ModularCA.Shared.Enums.RevocationReason>(row.RevocationReason ?? nameof(ModularCA.Shared.Enums.RevocationReason.Unspecified)));
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(number)));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCertificate))));
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caCertificate)));
        var context = SigningContext.ForCa("rekey-test", SigningPurpose.Crl, ca.Id, ca.SpaceId);
        if (final)
            context = FinalCrl.Mark(context);
        var signerAsync = new SigningServiceSignatureFactory(signer, new KeyRef(head), algorithm, context);
        var der = await Task.Run(() => generator.Generate(signerAsync).GetEncoded());
        var blob = new CrlBlob(der, now, nextUpdate, number);
        world.StoredCrls[head] = blob;
        return blob;
    }
}

/// <summary>The process stopping at a step: thrown by <see cref="StoppingSigner"/>, and not caught by the code under test as a refusal.</summary>
internal sealed class ProcessStopped(string where) : Exception($"The process stopped {where}.");

/// <summary>
/// A signer that forwards every call to another, and stops the process (throws
/// <see cref="ProcessStopped"/>) before or after the call <see cref="StopAt"/> names, once.
/// </summary>
internal class StoppingSigner : DispatchProxy
{
    private ISigningService _inner = null!;

    /// <summary>The method to stop at, whether to stop after it ran (true) or before (false), and which calls of it; null forwards everything.</summary>
    public (string Method, bool After, Func<object?[], bool>? When)? StopAt { get; set; }

    /// <summary>A signer over <paramref name="inner"/> that stops once at <paramref name="method"/>, before or after it, for the calls <paramref name="when"/> picks (every call when null).</summary>
    public static ISigningService Over(ISigningService inner, string method, bool after, Func<object?[], bool>? when = null)
    {
        var proxy = Create<ISigningService, StoppingSigner>();
        var control = (StoppingSigner)(object)proxy;
        control._inner = inner;
        control.StopAt = (method, after, when);
        return proxy;
    }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        var stop = StopAt is { } at && at.Method == targetMethod!.Name && (at.When == null || at.When(args!));
        var after = stop && StopAt!.Value.After;
        if (stop)
            StopAt = null;
        var type = targetMethod!.ReturnType;
        if (stop && !after)
            return Failed(type, new ProcessStopped($"before {targetMethod.Name}"));
        object? result;
        try
        {
            result = targetMethod.Invoke(_inner, args);
        }
        catch (TargetInvocationException ex)
        {
            throw ex.InnerException!;
        }
        if (!stop)
            return result;
        if (type == typeof(Task))
            return StopAfter((Task)result!, targetMethod.Name);
        // A call that returns a value is awaited too, so what it did (a journal record) is done before the stop.
        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
            return typeof(StoppingSigner).GetMethod(nameof(StopAfterWithResult), BindingFlags.NonPublic | BindingFlags.Static)!
                .MakeGenericMethod(type.GetGenericArguments()[0]).Invoke(null, [result, targetMethod.Name]);
        return Failed(type, new ProcessStopped($"after {targetMethod.Name}"));
    }

    private static async Task StopAfter(Task call, string name)
    {
        await call;
        throw new ProcessStopped($"after {name}");
    }

    private static async Task<T> StopAfterWithResult<T>(Task<T> call, string name)
    {
        await call;
        throw new ProcessStopped($"after {name}");
    }

    private static object? Failed(Type type, Exception ex)
    {
        if (type == typeof(Task)) return Task.FromException(ex);
        if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
            return typeof(Task).GetMethods().Single(m => m.Name == nameof(Task.FromException) && m.IsGenericMethod)
                .MakeGenericMethod(type.GetGenericArguments()[0]).Invoke(null, [ex]);
        throw ex;
    }
}
