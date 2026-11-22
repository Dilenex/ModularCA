using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Est;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// EST's proof that a presented client certificate was issued by the CA being enrolled against
/// (<c>EstService.VerifyPresentedCertificateAsync</c>, shared by enrollment and re-enrollment), for
/// an issuing CA under a root with the <c>RequireMtlsOcspCheck</c> policy on: the CA's stored
/// issuers have to reach the validator for the online check to be possible at all.
/// </summary>
public sealed class EstIntermediateRevocationTests
{
    /// <summary>Resolves every request to the one CA and signing profile it was built with.</summary>
    private sealed class FixedResolver(CertificateAuthorityEntity ca, Guid signingProfileId) : ICaResolverService
    {
        public Task<ResolvedCaContext> ResolveAsync(string? caLabel, string protocol)
            => Task.FromResult(new ResolvedCaContext { Ca = ca, SigningProfileId = signingProfileId });

        public Task<ResolvedCaContext> ResolveByTemplateAsync(string templateName) => throw new NotSupportedException();

        public Task<CertificateAuthorityEntity?> ResolveCaEntityAsync(string? caLabel) => throw new NotSupportedException();
    }

    /// <summary>
    /// Runs the verification and returns the reason it rejected with, or null when it accepted.
    /// </summary>
    private static async Task<string?> RejectionAsync(ModularCADbContext db, StoredIntermediateCa pki, X509Certificate2 clientCert, bool requireRevocationCheck)
    {
        var ca = db.CertificateAuthorities.Single(c => c.Id == pki.IssuingCaId);
        var policy = new StubSecurityPolicyService(new SecurityPolicyEntity { RequireMtlsOcspCheck = requireRevocationCheck });
        var service = new EstService(db, null!, new FixedResolver(ca, pki.SigningProfile.Id), null!, null!, policy, null!, NullLogger<EstService>.Instance);
        var verify = typeof(EstService).GetMethod("VerifyPresentedCertificateAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;

        Func<string, Task> reject = reason => throw new InvalidOperationException(reason);
        try
        {
            var verified = await (Task<Guid>)verify.Invoke(service, [clientCert, "lab", reject])!;
            Assert.Equal(pki.IssuingCertificateId, verified);
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    /// <summary>
    /// Whether re-enrollment rejects a revoked client certificate as revoked, before and after
    /// <paramref name="upgrade"/>, when the certificate is recorded twice: revoked on a row in the
    /// minimal form of 0.4.5 and good on a row in whole octets (<see cref="SerialRecordedTwice"/>).
    /// Any other rejection fails.
    /// </summary>
    /// <param name="upgrade">The upgrade to 0.4.6, applied to this fixture's database.</param>
    internal static async Task<(bool Before, bool After)> RejectedAcrossAsync(SerialUpgrade upgrade)
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, _) = pki.IssueClient(serial: [0x02, 0xC0, 0x6F, 0x12]);
        var row = StoredIntermediateCa.Row(Guid.NewGuid(), leaf, isCa: false, issuerId: pki.IssuingCertificateId);
        row.SerialNumber = "02C06F12";
        db.Certificates.Add(row);
        var pair = SerialRecordedTwice.Record(db, row);

        var before = Revoked(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));
        await upgrade(db, pair.Revoked, pair.Duplicate);
        return (before, Revoked(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false)));

        static bool Revoked(string? rejection)
        {
            if (rejection == null)
                return false;
            Assert.Equal("Client certificate has been revoked and cannot be used for enrollment.", rejection);
            return true;
        }
    }

    /// <summary>Puts <paramref name="leaf"/> on record as issuance leaves it: a good row under the issuing CA.</summary>
    private static CertificateEntity Record(ModularCADbContext db, StoredIntermediateCa pki, X509Certificate2 leaf)
    {
        var row = StoredIntermediateCa.Row(Guid.NewGuid(), leaf, isCa: false, issuerId: pki.IssuingCertificateId);
        row.SerialNumber = ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(leaf.SerialNumber);
        db.Certificates.Add(row);
        db.SaveChanges();
        return row;
    }

    /// <summary>Records <paramref name="storedSerial"/> as revoked with no certificate row, under CA certificate <paramref name="caCertificateId"/>.</summary>
    private static void Tombstone(ModularCADbContext db, Guid caCertificateId, Guid caId, string storedSerial)
    {
        db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
        {
            CaCertificateId = caCertificateId,
            CertificateAuthorityId = caId,
            IssuerDN = "CN=issuer",
            SerialNumber = storedSerial,
            RevocationDate = DateTime.UtcNow,
            RevocationReason = "KeyCompromise",
            ListedUntil = DateTime.UtcNow.AddYears(1),
            Note = "Issued after the backup that was restored.",
            CreatedByUsername = "admin",
        });
        db.SaveChanges();
    }

    /// <summary>
    /// A serial revoked with no certificate row, which is what a restore from an older backup
    /// leaves, is rejected as revoked: with a first octet below 0x10 and with the top bit set.
    /// The same serial recorded as revoked for another CA does not touch a good certificate here.
    /// </summary>
    [Theory]
    [InlineData(new byte[] { 0x0A, 0x1B, 0x2C, 0x3D }, "0A1B2C3D")]
    [InlineData(new byte[] { 0x00, 0xFF, 0x01, 0x02 }, "FF0102")]
    public async Task A_serial_revoked_without_its_certificate_is_rejected_as_revoked(byte[] serial, string stored)
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, _) = pki.IssueClient(serial: serial);
        Assert.Equal(stored, ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(leaf.SerialNumber));

        // Recorded for another CA (the root): the certificate here is on record and good.
        var row = Record(db, pki, leaf);
        Tombstone(db, pki.RootCertificateId, Guid.NewGuid(), stored);
        Assert.Null(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));

        // The row is gone, as after a restore, and the serial is recorded as revoked for this CA.
        db.Certificates.Remove(row);
        Tombstone(db, pki.IssuingCertificateId, pki.IssuingCaId, stored);
        Assert.Equal(
            "Client certificate has been revoked and cannot be used for enrollment.",
            await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));
    }

    /// <summary>
    /// A certificate the CA signed and has no record of is not known to be good, so it is not a
    /// credential: the rule the mTLS gate and MSAE renewal apply.
    /// </summary>
    [Fact]
    public async Task A_certificate_the_CA_has_no_record_of_is_rejected()
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, _) = pki.IssueClient(serial: [0x0A, 0x55, 0x66, 0x77]);

        Assert.Equal(
            "Client certificate is not on record with the CA being enrolled against and cannot be used for enrollment.",
            await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));

        Record(db, pki, leaf);
        Assert.Null(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));
    }

    [Fact]
    public async Task A_certificate_of_an_issuing_CA_is_accepted_with_the_online_check_required()
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, crlUrl) = pki.IssueClient();
        Record(db, pki, leaf);

        Assert.Null(await RejectionAsync(db, pki, leaf, requireRevocationCheck: true));
        Assert.True(pki.Crls.RequestsFor(crlUrl) > 0, "the certificate's CRL was never fetched, so its revocation was not checked");
    }

    [Fact]
    public async Task A_certificate_its_CRL_lists_is_rejected_with_the_online_check_required()
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, _) = pki.IssueClient(revoked: true);

        Assert.Equal(
            "Client certificate does not chain to the CA being enrolled against.",
            await RejectionAsync(db, pki, leaf, requireRevocationCheck: true));
    }

    /// <summary>
    /// The revocation this instance recorded for the client certificate is found whatever the
    /// serial's first octet. The row holds the serial in whole octets, written as text; the
    /// certificate gives it as .NET renders it. Below 0x10 is where the two once disagreed, and
    /// a miss here read as "not revoked": a revoked client certificate could enroll again.
    /// </summary>
    [Theory]
    [InlineData(new byte[] { 0x02, 0xC0, 0x6F, 0x12 }, "02C06F12")]
    [InlineData(new byte[] { 0x0A, 0x1B, 0x2C, 0x3D }, "0A1B2C3D")]
    [InlineData(new byte[] { 0x00, 0xFF, 0x01, 0x02 }, "FF0102")]
    [InlineData(new byte[] { 0x7A, 0x1B, 0x2C, 0x3D }, "7A1B2C3D")]
    public async Task A_certificate_this_instance_revoked_is_rejected_whatever_its_serials_first_octet(byte[] serial, string stored)
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db);
        var (leaf, _) = pki.IssueClient(serial: serial);
        var row = StoredIntermediateCa.Row(Guid.NewGuid(), leaf, isCa: false, issuerId: pki.IssuingCertificateId);
        Assert.Equal(stored, ModularCA.Shared.Utils.CertificateUtil.NormalizeSerialForLookup(leaf.SerialNumber));
        row.SerialNumber = stored;
        db.Certificates.Add(row);
        db.SaveChanges();

        Assert.Null(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));

        row.Revoked = true;
        row.RevocationReason = "KeyCompromise";
        row.RevocationDate = DateTime.UtcNow;
        db.SaveChanges();

        Assert.Equal(
            "Client certificate has been revoked and cannot be used for enrollment.",
            await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));
    }

    [Fact]
    public async Task Without_the_root_stored_the_required_online_check_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        using var pki = new StoredIntermediateCa(db, storeRoot: false);
        var (leaf, _) = pki.IssueClient();
        Record(db, pki, leaf);

        Assert.Equal(
            "Client certificate does not chain to the CA being enrolled against.",
            await RejectionAsync(db, pki, leaf, requireRevocationCheck: true));
        Assert.Null(await RejectionAsync(db, pki, leaf, requireRevocationCheck: false));
    }
}
