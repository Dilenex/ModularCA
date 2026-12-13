using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The parts of CRL generation that run without PostgreSQL: the extensions of one CRL entry, the
/// reading of a base full CRL's entries a delta is built against, and the match of an issuing
/// CA's row to a trusted authority. The CRL service itself runs on PostgreSQL
/// (<see cref="ModularCA.Tests.Database.PostgresRevocationConsistencyTests"/>).
/// </summary>
public sealed class CrlEntrySelectionTests
{
    private static readonly DateTime Invalid = new(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);

    // ── The entry extensions (RFC 5280 §5.3.1) ─────────────────────────────────────────────

    [Fact]
    public void An_unspecified_reason_with_an_invalidity_date_carries_no_reason_code()
    {
        foreach (var reason in new[] { null, nameof(RevocationReason.Unspecified) })
        {
            var extensions = CrlService.BuildEntryExtensions(reason, Invalid)!;
            Assert.Null(extensions.GetExtension(X509Extensions.ReasonCode));
            Assert.NotNull(extensions.GetExtension(X509Extensions.InvalidityDate));
        }
    }

    [Fact]
    public void Another_reason_with_an_invalidity_date_carries_both()
    {
        var extensions = CrlService.BuildEntryExtensions(nameof(RevocationReason.KeyCompromise), Invalid)!;
        Assert.Equal(CrlReason.KeyCompromise, DerEnumerated.GetInstance(extensions.GetExtension(X509Extensions.ReasonCode).GetParsedValue()).IntValueExact);
        Assert.NotNull(extensions.GetExtension(X509Extensions.InvalidityDate));
        Assert.Null(CrlService.BuildEntryExtensions(nameof(RevocationReason.KeyCompromise), null));
    }

    // ── What a delta leaves out ─────────────────────────────────────────────────────────────

    /// <summary>
    /// A delta leaves out a serial its base lists with the same reason, and lists every other:
    /// one the base does not list at all, whatever its date, and one the base lists on hold that
    /// is now revoked for good. An entry with no reasonCode extension is unspecified, whichever
    /// way it was written.
    /// </summary>
    [Fact]
    public void A_delta_lists_what_its_base_does_not_list_with_the_same_reason()
    {
        var ca = TestCaMaterial.CreateCa("CN=Delta Base CA");
        var now = DateTime.UtcNow;
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(ca.Certificate.SubjectDN);
        generator.SetThisUpdate(now);
        generator.SetNextUpdate(now.AddHours(6));
        generator.AddCrlEntry(BigInteger.ValueOf(1), now, CrlReason.KeyCompromise);
        generator.AddCrlEntry(BigInteger.ValueOf(2), now, CrlReason.Unspecified);
        generator.AddCrlEntry(BigInteger.ValueOf(3), now, CrlService.BuildEntryExtensions(nameof(RevocationReason.Unspecified), Invalid));
        generator.AddCrlEntry(BigInteger.ValueOf(4), now, CrlReason.CertificateHold);
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.One));
        var crl = new X509CrlParser().ReadCrl(generator.Generate(new Asn1SignatureFactory("SHA256WITHRSA", ca.KeyPair.Private)).GetEncoded());

        var reasons = CrlService.BaseEntryReasons(crl.GetRevokedCertificates());

        Assert.Equal(4, reasons.Count);
        Assert.True(CrlService.ListedInBase(reasons, BigInteger.ValueOf(1), nameof(RevocationReason.KeyCompromise)));
        Assert.True(CrlService.ListedInBase(reasons, BigInteger.ValueOf(2), null));
        Assert.True(CrlService.ListedInBase(reasons, BigInteger.ValueOf(3), nameof(RevocationReason.Unspecified)));
        Assert.True(CrlService.ListedInBase(reasons, BigInteger.ValueOf(4), nameof(RevocationReason.CertificateHold)));
        Assert.False(CrlService.ListedInBase(reasons, BigInteger.ValueOf(4), nameof(RevocationReason.KeyCompromise)));
        Assert.False(CrlService.ListedInBase(reasons, BigInteger.ValueOf(5), nameof(RevocationReason.Superseded)));
        Assert.Empty(CrlService.BaseEntryReasons(null));

        // Dated after the base, it is listed even when the base already lists it, as deltas always have.
        Assert.False(CrlService.BelongsInDelta(reasons, now, BigInteger.ValueOf(1), nameof(RevocationReason.KeyCompromise), now.AddMinutes(-1)));
        Assert.True(CrlService.BelongsInDelta(reasons, now, BigInteger.ValueOf(1), nameof(RevocationReason.KeyCompromise), now.AddMinutes(1)));
        Assert.True(CrlService.BelongsInDelta(reasons, now, BigInteger.ValueOf(5), nameof(RevocationReason.Superseded), now.AddHours(-2)));
        Assert.True(CrlService.BelongsInDelta(reasons, now, BigInteger.ValueOf(4), nameof(RevocationReason.KeyCompromise), now.AddHours(-2)));
    }

    // ── The issuing CA's certificate, matched without a substring ──────────────────────────

    private static CertificateEntity RowOf(TestCaMaterial ca, bool withCertificate) => new()
    {
        CertificateId = Guid.NewGuid(),
        SerialNumber = CertificateUtil.FormatSerialNumber(ca.Certificate.SerialNumber),
        SubjectDN = ca.SubjectDn,
        Issuer = ca.SubjectDn,
        IsCA = true,
        Pem = withCertificate ? CertificateUtil.ConvertDerToPem(ca.Certificate.GetEncoded(), "CERTIFICATE") : string.Empty,
    };

    /// <summary>
    /// A legacy row (no stored DER) is matched to the trusted authority with an equivalent name
    /// and its key: "CN=Issuing" used to match "CN=Issuing 2", whose name contains it, and a
    /// certificate of another key generation with the same name.
    /// </summary>
    [Fact]
    public void The_issuer_is_matched_by_equivalent_name_and_key_never_by_substring()
    {
        var issuing = TestCaMaterial.CreateCa("CN=Issuing");
        var issuing2 = TestCaMaterial.CreateCa("CN=Issuing 2");
        var otherGeneration = TestCaMaterial.CreateCa("CN=Issuing");
        var row = RowOf(issuing, withCertificate: true);

        Assert.Null(CertificateIssuanceService.MatchTrustedAuthority(row, [issuing2.Certificate]));
        Assert.Null(CertificateIssuanceService.MatchTrustedAuthority(row, [issuing2.Certificate, otherGeneration.Certificate]));
        Assert.Same(issuing.Certificate, CertificateIssuanceService.MatchTrustedAuthority(row, [issuing2.Certificate, otherGeneration.Certificate, issuing.Certificate]));
    }

    /// <summary>A row whose certificate cannot be read is matched by equivalent name and its serial.</summary>
    [Fact]
    public void A_row_without_its_certificate_is_matched_by_name_and_serial()
    {
        var issuing = TestCaMaterial.CreateCa("CN=Issuing");
        var issuing2 = TestCaMaterial.CreateCa("CN=Issuing 2");
        var row = RowOf(issuing, withCertificate: false);
        row.SerialNumber = "0A";

        Assert.Null(CertificateIssuanceService.MatchTrustedAuthority(row, [issuing2.Certificate, issuing.Certificate]));
        row.SerialNumber = CertificateUtil.FormatSerialNumber(issuing.Certificate.SerialNumber);
        Assert.Same(issuing.Certificate, CertificateIssuanceService.MatchTrustedAuthority(row, [issuing2.Certificate, issuing.Certificate]));
    }
}
