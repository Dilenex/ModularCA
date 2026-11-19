using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Core.Helpers;

/// <summary>
/// Places that compare serial text and have no larger test of their own, each on a serial whose
/// first octet is below 0x10: the case the minimal form of 0.4.5 (<c>2C06F</c>) and whole octets
/// (<c>02C06F</c>) write differently, about one serial in sixteen. Rows hold the serial as text
/// written here, not through the formatter, so a test fails if the code looks under another form.
/// </summary>
public class SerialComparisonPathTests
{
    private const string Stored = "02C06F12AB";
    private static readonly BigInteger Number = new(Stored, 16);

    private static CertificateEntity Row(string serial, string issuer = "CN=Issuing CA") => new()
    {
        CertificateId = Guid.NewGuid(), SerialNumber = serial, Issuer = issuer, SubjectDN = "CN=leaf", Pem = "",
        RawCertificate = [1, 2, 3], NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
    };

    /// <summary>
    /// ACME revocation asks which account owns the certificate presented. The controller hands
    /// over the serial as the formatter writes it; an older caller's minimal form and lower case
    /// name the same order.
    /// </summary>
    [Theory]
    [InlineData("02C06F12AB")]
    [InlineData("2C06F12AB")]
    [InlineData("02c06f12ab")]
    public async Task The_acme_account_that_owns_a_certificate_is_found_by_its_serial(string asked)
    {
        using var db = InMemoryDbContextFactory.Create();
        var certificate = Row(Stored);
        var accountId = Guid.NewGuid();
        db.Certificates.AddRange(certificate, Row("C06F12AB"));
        db.AcmeOrders.Add(new AcmeOrderEntity { AccountId = accountId, CertificateId = certificate.CertificateId, Status = "valid" });
        await db.SaveChangesAsync();
        var service = new AcmeOrderService(db, null!, null!, null!);

        Assert.Equal(Stored, CertificateUtil.FormatSerialNumber(Number));
        Assert.Equal(accountId, await service.GetAccountIdForCertificateSerialAsync(asked));
        Assert.Equal(accountId, await service.GetAccountIdForCertificateSerialAsync(CertificateUtil.FormatSerialNumber(Number), [1, 2, 3]));
        // Another certificate's bytes under the same serial are not this account's.
        Assert.Null(await service.GetAccountIdForCertificateSerialAsync(asked, [9, 9, 9]));
        Assert.Null(await service.GetAccountIdForCertificateSerialAsync("02C06F12AC"));
    }

    /// <summary>
    /// The channel a certificate was issued through is read from the protocol audit records by
    /// serial. Those records are not rewritten: one written by 0.4.5 names the serial in the
    /// minimal form, one written since in whole octets, and the certificate row is in whole
    /// octets either way.
    /// </summary>
    [Theory]
    [InlineData("2C06F12AB")]      // an audit record of 0.4.5 or earlier
    [InlineData("02C06F12AB")]     // an audit record of 0.4.6
    public async Task The_issuance_channel_is_read_from_an_audit_record_in_either_form(string auditedSerial)
    {
        using var db = InMemoryDbContextFactory.Create();
        await using var audit = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);
        var certificate = Row(Stored);
        var other = Row("7711");
        db.Certificates.AddRange(certificate, other);
        await db.SaveChangesAsync();
        audit.AuditEst.Add(new AuditEstEntity { Operation = "simpleenroll", CertificateSerial = auditedSerial, Success = true });
        // A different serial that only shares the digits after the first is not this certificate.
        audit.AuditScep.Add(new AuditScepEntity { Operation = "PKCSReq", CertificateSerial = "C06F12AB", Success = true });
        await audit.SaveChangesAsync();

        var channels = await CertificateLifecycle.ResolveIssuanceChannelsAsync(db, audit,
            [(certificate.CertificateId, certificate.SerialNumber), (other.CertificateId, other.SerialNumber)]);

        Assert.Equal(CertificateLifecycle.Channels.Est, channels[certificate.CertificateId]);
        Assert.False(channels.ContainsKey(other.CertificateId));
    }

    /// <summary>
    /// A request that names its certificate twice, in the URL and in the body, is one request
    /// when the two are the same number: an old link carries the minimal form and the console
    /// sends whole octets. The revoke, hold, release and reissue endpoints use this comparison.
    /// </summary>
    [Theory]
    [InlineData("2C06F12AB", "02C06F12AB", true)]
    [InlineData("02c06f12ab", "02C06F12AB", true)]
    [InlineData("02:C0:6F:12:AB", "2c06f12ab", true)]
    [InlineData("02C06F12AB", "02C06F12AC", false)]
    [InlineData("02C06F12AB", "C06F12AB", false)]
    [InlineData("02C06F12AB", "", false)]
    public void The_serial_in_the_url_and_the_serial_in_the_body_agree_when_they_are_one_number(string route, string body, bool agree)
        => Assert.Equal(agree, CertificateUtil.SameSerial(route, body));

    /// <summary>
    /// The certificate list's search and its serial filter match part of a serial. The term has
    /// no leading zeros, so a serial typed in either form is contained in the stored one.
    /// </summary>
    [Theory]
    [InlineData("02C06F12AB")]
    [InlineData("2C06F12AB")]
    [InlineData("02:c0:6f")]
    [InlineData("2c06f")]
    [InlineData("6F12")]
    public async Task A_search_term_in_either_form_is_part_of_the_stored_serial(string typed)
    {
        using var db = InMemoryDbContextFactory.Create();
        var certificate = Row(Stored);
        db.Certificates.AddRange(certificate, Row("7711"));
        await db.SaveChangesAsync();

        var term = CertificateUtil.SerialSearchTerm(typed)!;
        var found = await db.Certificates.Where(c => c.SerialNumber.Contains(term)).ToListAsync();

        Assert.Equal(certificate.CertificateId, Assert.Single(found).CertificateId);
    }

    /// <summary>
    /// One place writes a serial number as hex: <c>CertificateUtil.FormatSerialNumber</c>. A
    /// second writer (<c>BigInteger.ToString(16)</c> gives the minimal form) is how two forms of
    /// one serial come to be compared, so product code has none. Comments may name the method.
    /// </summary>
    [Fact]
    public void Product_code_formats_a_serial_as_hex_in_one_place_only()
    {
        var root = RepoRoot();
        var offenders = new List<string>();
        foreach (var project in Directory.GetDirectories(root, "ModularCA.*"))
        {
            foreach (var file in Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '/');
                if (relative.Contains("/obj/", StringComparison.Ordinal) || relative.Contains("/bin/", StringComparison.Ordinal)
                    || relative.Contains("/Migrations/", StringComparison.Ordinal) || relative == "ModularCA.Shared/Utils/CertificateUtil.cs")
                    continue;
                var lines = File.ReadAllLines(file);
                for (var i = 0; i < lines.Length; i++)
                {
                    var line = lines[i].TrimStart();
                    if (line.StartsWith("//", StringComparison.Ordinal))
                        continue;
                    if (line.Contains(".ToString(16)", StringComparison.Ordinal))
                        offenders.Add($"{relative}:{i + 1}");
                }
            }
        }

        Assert.True(offenders.Count == 0,
            "A number is written as hex with ToString(16), which is the minimal form. Use CertificateUtil.FormatSerialNumber for a serial: "
            + string.Join(", ", offenders));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;

        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
