using System.Text.Json;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The rows setup writes for the Issuing CA, on an in-memory context, in the order both setup
/// paths write them (<see cref="Setup"/> follows <c>BootstrapService.RunFromSetupRequest</c> and
/// <c>BootstrapModularCA.RunCore</c> call for call from the profiles to the infrastructure rows).
/// The Web TLS certificate's signing profile is resolved by the first start's own
/// <see cref="WebTlsProvisioningService.ResolveSigningProfileAsync"/>: the Issuing CA's when it
/// was made, the root's when it was not. Also: the default CA, the groups and the first
/// administrator's membership, the protocol rows of both CAs, the breach scan under PQC Only,
/// the audit record, a runtime intermediate compared field by field, and the two setup paths
/// read as text.
/// </summary>
[Collection(BootstrapAuditLogCollection.Name)]
public sealed class BootstrapIssuingCaRowTests : IDisposable
{
    private readonly string _logs = Path.Combine(Path.GetTempPath(), $"mca-bootstrap-audit-{Guid.NewGuid():N}");
    private readonly string _configDir = Directory.CreateTempSubdirectory("mca-issuing-ca-").FullName;

    public BootstrapIssuingCaRowTests() => BootstrapAuditLog.LogDirectory = _logs;

    public void Dispose()
    {
        BootstrapAuditLog.LogDirectory = null;
        try { if (Directory.Exists(_logs)) Directory.Delete(_logs, recursive: true); } catch { /* best effort */ }
        try { Directory.Delete(_configDir, recursive: true); } catch { /* best effort */ }
    }

    private static readonly string[] CaUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"];
    private static readonly string[] Issuable = ["Server Authentication", "Client Authentication", "Code Signing", "Email Protection", "Time Stamping", "OCSP Signer"];

    internal sealed record Seeded(
        ModularCADbContext Db, SpaceEntity Space, CertificateAuthorityEntity Root, CertificateAuthorityEntity? Issuing,
        SigningProfileEntity RootSigning, SigningProfileEntity? IssuingSigning, CertProfileEntity WebTls, IssuingCaMaterial? Material);

    /// <summary>The rows the setup paths write, with or without an Issuing CA, in their order.</summary>
    internal static Seeded Setup(string configDir, bool issuingCa, bool pqcOnly = false, string rootAlgorithm = "ECDSA", int rootKeySize = 384,
        bool multipleAdministrators = false, string organization = "Example")
    {
        var db = InMemoryDbContextFactory.Create();
        var setupStartedAt = DateTime.UtcNow;
        var lists = SetupAlgorithmLists.For(pqcOnly);
        var space = BootstrapModularCA.EnsureBootstrapSpaces(db, organization, null);
        BootstrapProfileSeeder.SeedBuiltInRoles(db);
        BootstrapProfileSeeder.CreateSystemGroups(db);
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());

        var standardJson = BootstrapProfileSeeder.SetupAllowedStandardOidsJson(CaUsages, db);
        var extendedJson = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson([], db);
        BootstrapProfileSeeder.CreateCertProfile(db, "Main CA Certificate Profile", "CA", CaUsages, [], false, true,
            JsonSerializer.Serialize(lists.CaKeys), JsonSerializer.Serialize(lists.CaKeySizes), JsonSerializer.Serialize(lists.Signatures), "P5Y", "P25Y");
        var caCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(db, "Main CA Certificate Profile");
        var issuableJson = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(Issuable, db);

        IssuingCaPlan? plan = null;
        if (issuingCa)
        {
            var (algorithm, keySize) = KeyFamilyDefaults.IssuingCaKey(rootAlgorithm, rootKeySize);
            plan = new IssuingCaPlan(KeyFamilyDefaults.IssuingCaName(organization), algorithm, keySize, 10);
            BootstrapIssuingCa.EnsureUsable(plan, "Example CA R1", pqcOnly, "issuingCa.", 10);
        }
        BootstrapProfileSeeder.CreateSigningProfile(db, "Example CA R1 Signing Profile", "root", null,
            JsonSerializer.Serialize(plan == null ? lists.RootSigningKeys : lists.CaKeys), issuableJson);
        var signing = BootstrapProfileSeeder.GetSigningProfileFromDb(db, "Example CA R1 Signing Profile");
        BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, caCertProfile, signing);

        var root = BootstrapIssuingCaTests.Root(rootAlgorithm, rootKeySize, organization: organization);
        var (systemAlgorithm, systemKeySize) = BootstrapCertCreator.SystemSigningKeyFor(root.Key, rootAlgorithm, rootKeySize);
        var (system, _, _) = BootstrapCertCreator.CreateSelfSignedCertificate(new CertificateRequestModel
        {
            CommonName = BootstrapCertCreator.SystemSigningCaName, Organization = "ModularCA", Country = "US",
            KeyAlgorithm = systemAlgorithm, KeySize = systemKeySize, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(100),
            IsCA = true, KeyUsages = [.. CaUsages], ExtendedKeyUsages = [],
        });
        var rootPem = CertificateUtil.ExportCertificateToPem(root.Certificate);
        var tsaKeys = BootstrapCertCreator.GenerateInfrastructureKeyPair(root.Key);
        var tsa = BootstrapCertCreator.SignTsaCertificate(tsaKeys, root.Certificate, root.Key);
        var ocspKeys = BootstrapCertCreator.GenerateInfrastructureKeyPair(root.Key);
        var ocsp = BootstrapCertCreator.SignOcspResponderCertificate(ocspKeys, root.Certificate, root.Key);
        var material = plan == null ? null
            : BootstrapIssuingCa.Create(plan, root.Certificate, root.Key, BootstrapIssuingCa.LabelOf(rootPem), BootstrapIssuingCaTests.BaseUrl, pqcOnly);

        var rootRow = BootstrapCertCreator.CreateCertificateEntry(db, rootPem, root.Certificate, standardJson, extendedJson, caCertProfile, signing);
        BootstrapCertCreator.CreateCertificateEntry(db, CertificateUtil.ExportCertificateToPem(system), system, standardJson, extendedJson,
            caCertProfile, signing, issuerCertificateId: rootRow.CertificateId);
        signing.Issuer = rootRow;
        signing.IssuerId = rootRow.CertificateId;
        db.SaveChanges();

        var issuingSigning = material == null ? null
            : BootstrapIssuingCa.PersistCertificate(db, material, rootRow, signing, caCertProfile, standardJson, extendedJson,
                JsonSerializer.Serialize(lists.RootSigningKeys), issuableJson);
        var leafSigning = issuingSigning ?? signing;

        BootstrapProfileSeeder.CreateCertProfile(db, "Main Certificate Profile", "leaf", ["Digital Signature", "Key Encipherment"],
            ["Server Authentication", "Client Authentication", "Email Protection"], false, false,
            JsonSerializer.Serialize(lists.EndEntityKeys), JsonSerializer.Serialize(lists.EndEntityKeySizes), JsonSerializer.Serialize(lists.EndEntitySignatures), "P47D", "P397D");
        var leaf = BootstrapProfileSeeder.GetCertProfileFromDb(db, "Main Certificate Profile");
        BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, leaf, leafSigning);
        BootstrapProfileSeeder.SeedInfrastructureCertProfiles(db, lists);
        var tsaProfile = BootstrapProfileSeeder.GetCertProfileFromDb(db, "TSA Certificate Profile");
        var ocspProfile = BootstrapProfileSeeder.GetCertProfileFromDb(db, "OCSP Responder Certificate Profile");
        var webTls = BootstrapProfileSeeder.GetCertProfileFromDb(db, "Web TLS Certificate Profile");
        BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, tsaProfile, signing);
        BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, ocspProfile, signing);
        if (issuingSigning != null)
        {
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, tsaProfile, issuingSigning);
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, ocspProfile, issuingSigning);
        }
        BootstrapProfileSeeder.LinkCertProfileToSigningProfile(db, webTls, leafSigning);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, leafSigning, lists);

        var rootEntity = BootstrapCertCreator.GetCertificateFromDb(db, root.Certificate.SubjectDN.ToString());
        var systemEntity = BootstrapCertCreator.GetCertificateFromDb(db, system.SubjectDN.ToString());
        BootstrapCertCreator.CreateCrlSchedule(db, rootEntity);
        BootstrapCertCreator.CreateCrlSchedule(db, systemEntity);
        BootstrapCertCreator.CreateCertificateAuthority(db, rootEntity, type: "Root", isDefault: material == null, spaceId: space.Id);
        BootstrapCertCreator.CreateCertificateAuthority(db, systemEntity, type: "Root", isDefault: false, label: "system-signing-ca", spaceId: null);
        var rootCa = BootstrapCertCreator.GetCertificateAuthorityFromDb(db, rootEntity.CertificateId);
        var systemCa = BootstrapCertCreator.GetCertificateAuthorityFromDb(db, systemEntity.CertificateId);
        BootstrapProfileSeeder.CreateCaGroups(db, rootCa, space.Id);
        BootstrapProfileSeeder.CreateCaGroups(db, systemCa, null);
        var issuing = issuingSigning == null ? null : BootstrapIssuingCa.PersistAuthority(db, issuingSigning, rootCa, space.Id);

        var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db, pqcOnly);
        if (pqcOnly)
            BootstrapProfileSeeder.SeedEncryptionProfiles(db, leafSigning);
        BootstrapProfileSeeder.SeedProtocolConfigs(db, rootCa, signing, leaf, requestProfiles, true, pqcOnly, enrollment: issuing == null);
        if (issuing != null)
            BootstrapIssuingCa.SeedProtocolsAndServiceUrls(db, issuing, issuingSigning!, leaf, requestProfiles, true, pqcOnly, BootstrapIssuingCaTests.BaseUrl);
        BootstrapProfileSeeder.SeedSystemCaProtocolConfigs(db, systemCa);
        BootstrapProfileSeeder.SeedCaServiceUrls(db, rootEntity, BootstrapIssuingCaTests.BaseUrl, rootCa.Label!);
        BootstrapProfileSeeder.SeedCaServiceUrls(db, systemEntity, BootstrapIssuingCaTests.BaseUrl, systemCa.Label!);

        BootstrapProfileSeeder.SeedPasswordPolicy(db);
        BootstrapProfileSeeder.SeedSecurityPolicy(db);
        BootstrapModularCA.ApplyAdministratorChoice(db, space, multipleAdministrators);
        PqcOnlySetup.ApplyMode(db, pqcOnly, setupStartedAt);
        BootstrapProfileSeeder.CreateInitialUser(db, configDir, null, TextWriter.Null);

        BootstrapCertCreator.StoreTsaCertificate(tsa, tsaKeys, db, signing, leaf, rootCa);
        BootstrapCertCreator.StoreOcspResponderCertificate(ocsp, ocspKeys, db, signing, leaf, rootCa);
        if (material != null)
        {
            BootstrapIssuingCa.StoreInfrastructureCertificates(db, material, issuing!, issuingSigning!, leaf);
            BootstrapIssuingCa.RecordCreation(material, issuing!, rootCa);
        }
        return new Seeded(db, space, rootCa, issuing, signing, issuingSigning, webTls, material);
    }

    private IEnumerable<string> AuditLines()
        => Directory.Exists(_logs) ? Directory.GetFiles(_logs, "bootstrap-audit-*.jsonl").SelectMany(File.ReadAllLines) : [];

    [Fact]
    public async Task The_web_tls_certificate_is_signed_by_the_issuing_ca_at_the_first_start()
    {
        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;

        var chosen = await WebTlsProvisioningService.ResolveSigningProfileAsync(db, s.WebTls.Id);

        Assert.NotNull(chosen);
        Assert.Equal(s.IssuingSigning!.Id, chosen!.Id);
        Assert.Equal(s.Issuing!.CertificateId, chosen.IssuerId);
        Assert.Equal(s.Issuing.Id, (await new CaResolverService(db).ResolveCaEntityAsync(null))!.Id);
    }

    [Fact]
    public async Task Without_an_issuing_ca_the_root_signs_it_as_before()
    {
        var s = Setup(_configDir, issuingCa: false);
        using var db = s.Db;

        Assert.Equal(s.RootSigning.Id, (await WebTlsProvisioningService.ResolveSigningProfileAsync(db, s.WebTls.Id))!.Id);
        Assert.True(s.Root.IsDefault);
        Assert.Equal(s.Root.Id, (await new CaResolverService(db).ResolveCaEntityAsync(null))!.Id);
        Assert.Single(db.CertificateAuthorities.Where(c => c.Type == "Root" && c.SpaceId != null));
        Assert.DoesNotContain(db.CertificateAuthorities, c => c.Type == "Intermediate");
        var protocols = db.CaProtocolConfigs.Where(p => p.CaId == s.Root.Id).ToDictionary(p => p.Protocol, p => p.IsEnabled);
        Assert.True(protocols["ACME"] && protocols["EST"] && protocols["CMP"] && protocols["OCSP"]);
        var mainLeaf = db.CertProfiles.Single(p => p.Name == "Main Certificate Profile");
        Assert.Contains(db.AllowedCertProfileSigningProfiles, l => l.SigningProfileId == s.RootSigning.Id && l.CertProfileId == mainLeaf.Id);
        Assert.Equal(JsonSerializer.Serialize(SetupAlgorithmLists.Classical.RootSigningKeys), s.RootSigning.AllowedAlgorithms);
        Assert.DoesNotContain(AuditLines(), l => l.Contains("CaCreated"));
    }

    [Fact]
    public void The_issuing_ca_is_the_default_under_the_root_in_the_organizations_space()
    {
        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;
        var issuing = s.Issuing!;

        Assert.True(issuing.IsDefault);
        Assert.False(db.CertificateAuthorities.Single(c => c.Id == s.Root.Id).IsDefault);
        Assert.Single(db.CertificateAuthorities.Where(c => c.IsDefault));
        Assert.Equal("Intermediate", issuing.Type);
        Assert.Equal(s.Root.Id, issuing.ParentCaId);
        Assert.Equal(s.Space.Id, issuing.SpaceId);
        Assert.Equal("Example Issuing CA 1", issuing.Name);
        Assert.Equal("example-issuing-ca-1", issuing.Label);

        var row = db.Certificates.Single(c => c.CertificateId == issuing.CertificateId);
        Assert.Equal(s.Root.CertificateId, row.IssuerCertificateId);
        Assert.True(row.IsCA);
        Assert.False(row.HasExportablePrivateKey());
        Assert.Single(db.CrlConfigurations.Where(c => c.CaCertificateId == row.CertificateId));
        Assert.Single(db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == issuing.Id));
        Assert.Equal(BootstrapIssuingCaTests.BaseUrl, db.CaServiceUrls.Single(u => u.CaCertificateId == row.CertificateId).PublicBaseUrl);

        Assert.True(s.IssuingSigning!.IsDefault);
        Assert.Equal(row.CertificateId, s.IssuingSigning.IssuerId);
        foreach (var helperId in new[] { issuing.TsaCertificateId, issuing.OcspResponderCertificateId })
        {
            Assert.NotNull(helperId);
            Assert.Equal(row.CertificateId, db.Certificates.Single(c => c.CertificateId == helperId).IssuerCertificateId);
        }
    }

    [Fact]
    public void Its_groups_exist_and_the_first_administrator_joins_its_administrator_group()
    {
        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;

        var groups = db.CaGroups.Where(g => g.CertificateAuthorityId == s.Issuing!.Id).Select(g => g.Name).OrderBy(n => n).ToList();
        Assert.Equal(new[] { "admin", "auditor", "operator", "user" }.Select(r => $"{s.Space.Slug}_example-issuing-ca-1_{r}").OrderBy(n => n), groups);
        var admin = db.CaGroups.Single(g => g.Name == $"{s.Space.Slug}_example-issuing-ca-1_admin");
        Assert.Single(db.CaGroupMembers.Where(m => m.GroupId == admin.Id));
    }

    [Fact]
    public void The_roots_enrollment_rows_are_off_but_ocsp_and_the_issuing_cas_are_on()
    {
        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;

        var root = db.CaProtocolConfigs.Where(p => p.CaId == s.Root.Id).ToList();
        Assert.Equal(["ACME", "CMP", "EST", "MSAE", "OCSP", "SCEP"], root.Select(p => p.Protocol).OrderBy(p => p));
        Assert.Equal(["OCSP"], root.Where(p => p.IsEnabled).Select(p => p.Protocol));
        Assert.False(root.Single(p => p.Protocol == "ACME").AcmeAllowPrivateAddressValidation);
        Assert.All(root, p => Assert.Equal(s.RootSigning.Id, p.SigningProfileId));

        var issuing = db.CaProtocolConfigs.Where(p => p.CaId == s.Issuing!.Id).ToDictionary(p => p.Protocol);
        Assert.True(issuing["ACME"].IsEnabled && issuing["EST"].IsEnabled && issuing["CMP"].IsEnabled && issuing["OCSP"].IsEnabled && issuing["MSAE"].IsEnabled);
        Assert.False(issuing["SCEP"].IsEnabled);
        Assert.True(issuing["ACME"].AcmeAllowPrivateAddressValidation);
        Assert.All(issuing.Values, p => Assert.Equal(s.IssuingSigning!.Id, p.SigningProfileId));
        Assert.Single(AuditLines(), l => l.Contains("AcmeAllowPrivateAddressValidation"));
    }

    [Fact]
    public void Under_an_rsa_root_scep_stays_on_through_the_issuing_ca()
    {
        var s = Setup(_configDir, issuingCa: true, rootAlgorithm: "RSA", rootKeySize: 3072);
        using var db = s.Db;

        Assert.True(db.CaProtocolConfigs.Single(p => p.CaId == s.Issuing!.Id && p.Protocol == "SCEP").IsEnabled);
    }

    [Fact]
    public void The_leaf_profiles_go_to_the_issuing_ca_and_the_root_keeps_its_own()
    {
        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;
        string ProfileName(Guid id) => db.CertProfiles.Single(p => p.Id == id).Name;

        var rootLinks = db.AllowedCertProfileSigningProfiles.Where(l => l.SigningProfileId == s.RootSigning.Id).Select(l => l.CertProfileId).ToList().Select(ProfileName).OrderBy(n => n);
        Assert.Equal(["Main CA Certificate Profile", "OCSP Responder Certificate Profile", "TSA Certificate Profile"], rootLinks);
        var issuingLinks = db.AllowedCertProfileSigningProfiles.Where(l => l.SigningProfileId == s.IssuingSigning!.Id).Select(l => l.CertProfileId).ToList().Select(ProfileName).ToList();
        Assert.Contains("Main Certificate Profile", issuingLinks);
        Assert.Contains("Web TLS Certificate Profile", issuingLinks);
        Assert.Contains("TSA Certificate Profile", issuingLinks);
        Assert.DoesNotContain("Main CA Certificate Profile", issuingLinks);
        Assert.All(StandardCertProfiles.All, p => Assert.Contains(p.Name, issuingLinks));

        Assert.Equal(JsonSerializer.Serialize(SetupAlgorithmLists.Classical.CaKeys), s.RootSigning.AllowedAlgorithms);
        Assert.Equal(s.RootSigning.AllowedEKUs, s.IssuingSigning!.AllowedEKUs);
    }

    [Fact]
    public async Task Under_pqc_only_the_breach_scan_finds_nothing_and_the_console_exemption_moves_to_the_issuing_ca()
    {
        var s = Setup(_configDir, issuingCa: true, pqcOnly: true, rootAlgorithm: "ML-DSA-65", rootKeySize: 0);
        using var db = s.Db;

        Assert.Empty(await new PqcOnlyBreachScan(db).ScanAsync());
        var issuingKeys = JsonSerializer.Deserialize<List<string>>(s.IssuingSigning!.AllowedAlgorithms)!;
        Assert.Contains("ECDSA", issuingKeys);
        Assert.Contains("ML-KEM-768", issuingKeys);
        var rootKeys = JsonSerializer.Deserialize<List<string>>(s.RootSigning.AllowedAlgorithms)!;
        Assert.DoesNotContain("ECDSA", rootKeys);
        Assert.DoesNotContain("ML-KEM-768", rootKeys);
        var encryption = db.CertProfiles.Single(p => p.Name == BootstrapProfileSeeder.EncryptionCertProfileName);
        Assert.Contains(db.AllowedCertProfileSigningProfiles, l => l.CertProfileId == encryption.Id && l.SigningProfileId == s.IssuingSigning.Id);
        Assert.Equal(s.IssuingSigning.Id, (await WebTlsProvisioningService.ResolveSigningProfileAsync(db, s.WebTls.Id))!.Id);
    }

    [Fact]
    public async Task Under_pqc_only_a_classical_issuing_ca_would_be_found_by_the_breach_scan()
    {
        // The scan is the guard the PQC Only refusal backs: a classical Issuing CA under the
        // post-quantum root is exactly what it reports.
        var s = Setup(_configDir, issuingCa: true, pqcOnly: true, rootAlgorithm: "ML-DSA-65", rootKeySize: 0);
        using var db = s.Db;
        var root = db.Certificates.Single(c => c.CertificateId == s.Root.CertificateId);
        var classical = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", 384);
        var (rootCert, rootKey) = BootstrapIssuingCaTests.Root("ML-DSA-65", 0);
        var certificate = BootstrapIssuingCa.SignCertificate(new IssuingCaPlan("Classical Issuing", "ECDSA", 384, 5), classical.Public, rootCert, rootKey, "example-ca-r1", null);
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), Pem = CertificateUtil.ExportCertificateToPem(certificate),
            RawCertificate = certificate.GetEncoded(), IsCA = true, IssuerCertificateId = root.CertificateId,
        });
        db.SaveChanges();

        Assert.Contains(await new PqcOnlyBreachScan(db).ScanAsync(), b => b.Subject.Contains("Classical Issuing"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Its_creation_is_audited_and_ceremonies_neither_block_it_nor_are_turned_off(bool multipleAdministrators)
    {
        var s = Setup(_configDir, issuingCa: true, multipleAdministrators: multipleAdministrators);
        using var db = s.Db;

        var line = Assert.Single(AuditLines(), l => l.Contains("\"CaCreated\""));
        using var json = JsonDocument.Parse(line);
        Assert.Equal("CertificateAuthority", json.RootElement.GetProperty("targetEntityType").GetString());
        Assert.Equal(s.Issuing!.Id.ToString(), json.RootElement.GetProperty("targetEntityId").GetString());
        var details = json.RootElement.GetProperty("details");
        Assert.Equal("Example Issuing CA 1", details.GetProperty("Name").GetString());
        Assert.Equal("Intermediate", details.GetProperty("Type").GetString());
        Assert.Equal("ECDSA", details.GetProperty("Algorithm").GetString());
        Assert.Equal(s.Root.Id.ToString(), details.GetProperty("ParentCaId").GetString());
        Assert.DoesNotContain(details.EnumerateObject(), p => p.Name.Contains("key", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(Convert.ToBase64String(s.Material!.PrivateKeyDer), line);
        Assert.DoesNotContain(Convert.ToHexString(s.Material.PrivateKeyDer), line, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(multipleAdministrators, db.SecurityPolicies.Single().RequireKeyCeremony);
        Assert.Equal(multipleAdministrators, db.Spaces.Single(sp => sp.Id == s.Space.Id).RequireKeyCeremony);
        Assert.Empty(db.KeyCeremonies);
    }

    [Fact]
    public async Task An_organization_with_a_comma_goes_through_setup()
    {
        var s = Setup(_configDir, issuingCa: true, organization: "Example, Inc.");
        using var db = s.Db;

        Assert.Equal("Example Inc. Issuing CA 1", s.Issuing!.Name);
        Assert.Equal("example-inc-issuing-ca-1", s.Issuing.Label);
        Assert.Equal("Example CA R1", s.Root.Name);
        Assert.DoesNotContain(',', s.Space.Slug);
        Assert.Equal(s.IssuingSigning!.Id, (await WebTlsProvisioningService.ResolveSigningProfileAsync(db, s.WebTls.Id))!.Id);
        var issuingCertificate = CertificateUtil.ParseFromPem(db.Certificates.Single(c => c.CertificateId == s.Issuing.CertificateId).Pem);
        Assert.Equal(["Example, Inc."], issuingCertificate.SubjectDN.GetValueList(X509Name.O));

        // The Web TLS subject passes the seeded request profile's check, and the text it leaves for
        // the first start parses back to the organization.
        var validation = new RequestProfileValidationService(db,
            new ProfileResolutionService(db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance));
        var profile = db.RequestProfiles.Single(r => r.Name == "Web TLS (Internal)");
        var subject = BootstrapService.WebTlsSubjectDn(new ModularCA.Shared.Models.Setup.SetupWebTlsCertificate
        {
            CommonName = "ca.example.test", Organization = "Example, Inc.", Country = "US",
        });
        var (valid, error, normalized) = await validation.ValidateAsync(profile.Id, subject, "[\"DNS:ca.example.test\"]");
        Assert.True(valid, error);
        Assert.Equal(["Example, Inc."], new X509Name(normalized ?? subject).GetValueList(X509Name.O));
    }

    /// <summary>
    /// The Issuing CA against an intermediate the running node creates (<see cref="CaCreationService.CreateIntermediateAsync"/>):
    /// the same extensions, criticality, key usage, path length and subject attributes, and the
    /// same kind of rows. It differs where setup means it to: it is the default CA.
    /// </summary>
    [Fact]
    public async Task It_matches_an_intermediate_the_node_creates()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        BootstrapProfileSeeder.LoadOidsToDb(w.Db, YamlOIDLoader.GetDefaultOIDConfig());
        var caProfile = w.Db.CertProfiles.Single(p => p.Name == "Main CA Certificate Profile");
        caProfile.KeyUsages = BootstrapProfileSeeder.SetupAllowedStandardOidsJson(CaUsages, w.Db);
        w.Db.SaveChanges();
        var runtimeRoot = await w.Creation.CreateRootAsync("Parity Root", "Example", null, null, null, "US", "ECDSA", 384, 10, null, w.SpaceId);
        var runtime = await w.Creation.CreateIntermediateAsync(runtimeRoot, w.Db.Certificates.Single(c => c.CertificateId == runtimeRoot.CertificateId),
            "Parity Issuing", "Example", null, null, null, "US", "ECDSA", 384, 10, null, w.SpaceId);
        var runtimeCert = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == runtime.CertificateId).Pem);

        var bootstrapCert = BootstrapIssuingCaTests.IssuingUnder(BootstrapIssuingCaTests.Root("ECDSA", 384), "ECDSA", 384, baseUrl: null).Certificate;

        Assert.Equal(runtimeCert.GetCriticalExtensionOids().OrderBy(o => o), bootstrapCert.GetCriticalExtensionOids().OrderBy(o => o));
        Assert.Equal(runtimeCert.GetNonCriticalExtensionOids().OrderBy(o => o), bootstrapCert.GetNonCriticalExtensionOids().OrderBy(o => o));
        Assert.Equal(runtimeCert.GetKeyUsage(), bootstrapCert.GetKeyUsage());
        Assert.Equal(runtimeCert.GetBasicConstraints(), bootstrapCert.GetBasicConstraints());
        Assert.Equal(runtimeCert.GetExtendedKeyUsage(), bootstrapCert.GetExtendedKeyUsage());
        Assert.Equal(runtimeCert.SubjectDN.GetOidList(), bootstrapCert.SubjectDN.GetOidList());
        Assert.Equal(runtimeCert.Version, bootstrapCert.Version);

        var s = Setup(_configDir, issuingCa: true);
        using var db = s.Db;
        var issuing = s.Issuing!;
        Assert.Equal(runtime.Type, issuing.Type);
        Assert.Equal(runtimeRoot.Id, runtime.ParentCaId);
        Assert.Equal(w.SpaceId, runtime.SpaceId);
        Assert.False(runtime.IsDefault);
        Assert.True(issuing.IsDefault);
        var runtimeSigning = w.Db.SigningProfiles.Single(p => p.IssuerId == runtime.CertificateId);
        Assert.Equal(runtimeSigning.IsDefault, s.IssuingSigning!.IsDefault);
        Assert.Equal(JsonSerializer.Deserialize<List<string>>(runtimeSigning.AllowedEKUs!)!.OrderBy(e => e),
            JsonSerializer.Deserialize<List<string>>(s.IssuingSigning.AllowedEKUs!)!.OrderBy(e => e));
        Assert.Equal(w.Db.CaGroups.Where(g => g.CertificateAuthorityId == runtime.Id).Select(g => g.TemplateName).ToList().OrderBy(t => t),
            db.CaGroups.Where(g => g.CertificateAuthorityId == issuing.Id).Select(g => g.TemplateName).ToList().OrderBy(t => t));
        Assert.NotNull(runtime.TsaCertificateId);
        Assert.NotNull(runtime.OcspResponderCertificateId);
        Assert.NotNull(issuing.TsaCertificateId);
        Assert.NotNull(issuing.OcspResponderCertificateId);
        Assert.Equal(w.Db.CaKeyGenerations.Count(g => g.CertificateAuthorityId == runtime.Id), db.CaKeyGenerations.Count(g => g.CertificateAuthorityId == issuing.Id));
        Assert.Equal(w.Db.CaProtocolConfigs.Where(p => p.CaId == runtime.Id).Select(p => p.Protocol).ToList().OrderBy(p => p),
            db.CaProtocolConfigs.Where(p => p.CaId == issuing.Id).Select(p => p.Protocol).ToList().OrderBy(p => p));
    }

    // ── The two setup paths, read as text ──────────────────────────────────────────────────

    private static string Source(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, relative.Replace('/', Path.DirectorySeparatorChar)));
    }

    public static TheoryData<string> Paths() => new() { "ModularCA.Bootstrap/BootstrapService.cs", "ModularCA.Bootstrap/BootstrapModularCA.cs" };

    /// <summary>
    /// Both paths link the Web TLS, leaf and standard profiles to the CA that issues (the Issuing
    /// CA's signing profile when there is one), make the root the default only without one, keep
    /// its enrollment rows off, and add the Issuing CA's keys before the keystore files are written.
    /// </summary>
    [Theory]
    [MemberData(nameof(Paths))]
    public void Each_setup_path_makes_the_issuing_ca_the_same_way(string relative)
    {
        var text = Source(relative);
        string[] required =
        [
            "BootstrapIssuingCa.PlanFrom(",
            "BootstrapIssuingCa.EnsureUsable(issuingPlan,",
            "var leafSigningProfile = issuingSigningProfile ?? signingProfile;",
            "LinkCertProfileToSigningProfile(dbContext, webTlsCertProfile, leafSigningProfile);",
            "LinkCertProfileToSigningProfile(dbContext, nonCaCertProfile, leafSigningProfile);",
            "SeedStandardCertProfiles(dbContext, leafSigningProfile, lists);",
            "SeedEncryptionProfiles(dbContext, leafSigningProfile);",
            "type: \"Root\", isDefault: issuing == null,",
            "enrollment: issuingCa == null);",
            "BootstrapIssuingCa.PersistAuthority(",
            "BootstrapIssuingCa.SeedProtocolsAndServiceUrls(",
            "BootstrapIssuingCa.StoreInfrastructureCertificates(",
            "BootstrapIssuingCa.RecordCreation(",
            "keystoreEntries.AddRange(BootstrapIssuingCa.KeystoreEntries(issuing, secondaryPasses));",
        ];
        foreach (var call in required)
            Assert.True(text.Contains(call, StringComparison.Ordinal), $"{relative} must contain: {call}");
        Assert.DoesNotContain("LinkCertProfileToSigningProfile(dbContext, webTlsCertProfile, signingProfile);", text);

        int At(string s) => text.IndexOf(s, StringComparison.Ordinal);
        Assert.True(At("BootstrapIssuingCa.EnsureUsable(issuingPlan,") < At("ProvisionAsync("), $"{relative}: the Issuing CA must be refused before the databases are provisioned");
        Assert.True(At("keystoreEntries.AddRange(BootstrapIssuingCa.KeystoreEntries(") < At("BootstrapKeystoreWriter.WriteCertsToKeystore("), $"{relative}: its keys must be written with the root's");
        Assert.True(At("BootstrapIssuingCa.PersistAuthority(") < System.Text.RegularExpressions.Regex.Match(text, @"CreateInitialUser\w*\(dbContext").Index, $"{relative}: its groups must exist before the first administrator");
        Assert.True(At("var publicBaseUrl = BootstrapServiceUrlBuilder.Build(") < At("BootstrapIssuingCa.Create("), $"{relative}: the service URLs must be known before it is made");
        Assert.True(At("BootstrapIssuingCa.StoreInfrastructureCertificates(") < At("WriteConfigFile("), $"{relative}: everything is written before the configuration");
    }
}
