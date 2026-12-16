using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Core.Services.Msae;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Msae;

/// <summary>
/// The setup kit carries exactly what a customer's domain administrator needs and nothing secret:
/// the values Windows records for the policy server come from the CA, and the forest binding and
/// CA must belong to the same space. The root file is the self-signed certificate at the top of
/// the CA's verified chain, never an intermediate.
/// </summary>
public class MsaeSetupKitServiceTests
{
    private static (MsaeSetupKitService Service, CertificateAuthorityEntity Ca, KerberosRealmEntity Realm, Guid OtherSpaceRealm) Build(bool withRoot = true, string spn = "HTTP/ca.msp.example")
    {
        var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Customer A", Slug = "customer-a" };
        db.Spaces.Add(space);
        CertificateEntity? root = null;
        if (withRoot)
        {
            using var self = TestCertificates.CreateCa("CN=Customer A Issuing");
            root = StoredIntermediateCa.Row(Guid.NewGuid(), self, isCa: true, issuerId: null);
            root.IssuerCertificateId = root.CertificateId;
            db.Certificates.Add(root);
        }
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Customer A Issuing", Label = "customer-a-issuing", SpaceId = space.Id, CertificateId = root?.CertificateId, IsEnabled = true };
        db.CertificateAuthorities.Add(ca);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "svc-enroll", Email = "x@y", PasswordHash = "x" };
        db.Users.Add(user);
        var realm = new KerberosRealmEntity { Id = Guid.NewGuid(), SpaceId = space.Id, Realm = "CORP.CUSTOMER-A.LOCAL", DnsDomain = "corp.customer-a.local", ServicePrincipal = spn, EnrollmentUserId = user.Id, IsEnabled = true };
        db.KerberosRealms.Add(realm);
        var other = new KerberosRealmEntity { Id = Guid.NewGuid(), SpaceId = Guid.NewGuid(), Realm = "CORP.CUSTOMER-B.LOCAL", DnsDomain = "corp.customer-b.local", ServicePrincipal = "HTTP/ca.msp.example", EnrollmentUserId = user.Id, IsEnabled = true };
        db.KerberosRealms.Add(other);
        db.SaveChanges();
        var config = new SystemConfig { Https = { PublicDomain = "ca.msp.example", PublicPort = 443 } };
        return (new MsaeSetupKitService(db, config, new PublicNameResolver(config)), ca, realm, other.Id);
    }

    [Fact]
    public async Task A_service_principal_naming_the_public_domain_is_the_name_in_the_kit()
    {
        var (service, ca, realm, _) = Build(spn: "HTTP/CA.MSP.Example@CORP.CUSTOMER-A.LOCAL");
        var files = (await service.FilesAsync(ca.Id, realm.Id))!;

        var check = files.Single(f => f.Name == "3-client-check.ps1").Content;
        Assert.Contains("https://ca.msp.example/msae/customer-a-issuing/whoami", check);
        Assert.Contains("klist get \"HTTP/ca.msp.example\"", check);
    }

    [Fact]
    public async Task A_service_principal_naming_an_unknown_host_falls_back_to_the_public_domain()
    {
        var (service, ca, realm, _) = Build(spn: "HTTP/ca.customer-a.example");
        var files = (await service.FilesAsync(ca.Id, realm.Id))!;
        var gpo = files.Single(f => f.Name == "2-gpo-policy-server.ps1").Content;
        Assert.Contains("$CepUrl       = 'https://ca.msp.example/msae/customer-a-issuing/cep'", gpo);
        Assert.Contains("HTTP/ca.customer-a.example", files.Single(f => f.Name == "1-ad-service-account.ps1").Content);
    }

    [Fact]
    public async Task The_kit_carries_the_scripts_the_root_and_the_values_windows_records()
    {
        var (service, ca, realm, _) = Build();
        var files = (await service.FilesAsync(ca.Id, realm.Id))!;

        Assert.Equal(["README.md", "1-ad-service-account.ps1", "2-gpo-policy-server.ps1", "3-client-check.ps1", "customer-a-issuing-root.cer"], files.Select(f => f.Name));

        var gpo = files.Single(f => f.Name == "2-gpo-policy-server.ps1").Content;
        Assert.Contains("$CepUrl       = 'https://ca.msp.example/msae/customer-a-issuing/cep'", gpo);
        Assert.Contains($"$PolicyId     = '{{{ca.Id.ToString().ToUpperInvariant()}}}'", gpo);
        Assert.Contains("$FriendlyName = 'Customer A Issuing (ModularCA)'", gpo);
        Assert.Contains("[string]$Domain = 'corp.customer-a.local'", gpo);
        Assert.Contains("-ValueName AuthFlags    -Type DWord  -Value 2", gpo);   // Kerberos

        var ad = files.Single(f => f.Name == "1-ad-service-account.ps1").Content;
        Assert.Contains("CORP.CUSTOMER-A.LOCAL", ad);
        Assert.Contains("HTTP/ca.msp.example", ad);
        Assert.DoesNotContain("AccountPassword (ConvertTo-SecureString '", ad);   // no secret in the kit

        var check = files.Single(f => f.Name == "3-client-check.ps1").Content;
        Assert.Contains("https://ca.msp.example/msae/customer-a-issuing/whoami", check);
        Assert.Contains("klist get \"HTTP/ca.msp.example\"", check);
        Assert.Contains("*Customer A Issuing*", check);

        Assert.Contains("-----BEGIN CERTIFICATE-----", files.Single(f => f.Name == "customer-a-issuing-root.cer").Content);
        var readme = files.Single(f => f.Name == "README.md").Content;
        Assert.Contains("canonical name", readme);
        Assert.Contains("psexec -s", readme);
    }

    [Fact]
    public async Task The_zip_holds_the_same_files_and_a_ca_without_a_stored_root_omits_the_cer()
    {
        var (service, ca, realm, _) = Build();
        using var zip = new ZipArchive(new MemoryStream((await service.BuildAsync(ca.Id, realm.Id))!), ZipArchiveMode.Read);
        Assert.Equal(5, zip.Entries.Count);
        using var reader = new StreamReader(zip.GetEntry("2-gpo-policy-server.ps1")!.Open());
        Assert.Contains("Set-GPRegistryValue", await reader.ReadToEndAsync());

        var (bare, bareCa, bareRealm, _) = Build(withRoot: false);
        var files = (await bare.FilesAsync(bareCa.Id, bareRealm.Id))!;
        Assert.DoesNotContain(files, f => f.Name.EndsWith(".cer"));
    }

    [Fact]
    public async Task A_forest_bound_to_another_space_gets_no_kit_for_this_ca()
    {
        var (service, ca, realm, otherRealm) = Build();
        Assert.Null(await service.BuildAsync(ca.Id, otherRealm));
        Assert.Null(await service.BuildAsync(Guid.NewGuid(), realm.Id));
        Assert.Null(await service.BuildAsync(ca.Id, Guid.NewGuid()));
    }

    /// <summary>
    /// A space with a root CA and an Issuing CA under it, both with real certificates stored the
    /// way the product stores them, and a forest bound to the space. <paramref name="mutate"/>
    /// may change the stored rows before they are saved.
    /// </summary>
    private static (MsaeSetupKitService Service, Guid IssuingCaId, Guid RealmId, X509Certificate2 Root, X509Certificate2 Issuing) BuildHierarchy(
        bool storeRoot = true, bool rootIsCa = true, Action<ModularCADbContext, CertificateEntity, CertificateEntity?>? mutate = null)
    {
        var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Customer A", Slug = "customer-a" };
        db.Spaces.Add(space);
        var root = TestCertificates.CreateCa("CN=Customer A Root CA, O=Customer A");
        var issuing = TestCertificates.IssueIntermediate(root, "CN=Customer A Issuing CA, O=Customer A");

        CertificateEntity? rootRow = null;
        Guid? rootCaId = null;
        if (storeRoot)
        {
            rootRow = StoredIntermediateCa.Row(Guid.NewGuid(), root, isCa: true, issuerId: null);
            rootRow.IssuerCertificateId = rootRow.CertificateId;
            db.Certificates.Add(rootRow);
            if (rootIsCa)
            {
                rootCaId = Guid.NewGuid();
                db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = rootCaId.Value, Name = "Customer A Root CA", Label = "customer-a-root-ca", Type = "Root", SpaceId = space.Id, CertificateId = rootRow.CertificateId, IsEnabled = true });
            }
        }
        var issuingRow = StoredIntermediateCa.Row(Guid.NewGuid(), issuing, isCa: true, issuerId: rootRow?.CertificateId);
        db.Certificates.Add(issuingRow);
        var issuingCa = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Customer A Issuing CA", Label = "customer-a-issuing", Type = "Issuing", SpaceId = space.Id, CertificateId = issuingRow.CertificateId, ParentCaId = rootCaId, IsEnabled = true, IsDefault = true };
        db.CertificateAuthorities.Add(issuingCa);
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "svc-enroll", Email = "x@y", PasswordHash = "x" };
        db.Users.Add(user);
        var realm = new KerberosRealmEntity { Id = Guid.NewGuid(), SpaceId = space.Id, Realm = "CORP.CUSTOMER-A.LOCAL", DnsDomain = "corp.customer-a.local", ServicePrincipal = "HTTP/ca.msp.example", EnrollmentUserId = user.Id, IsEnabled = true };
        db.KerberosRealms.Add(realm);
        mutate?.Invoke(db, issuingRow, rootRow);
        db.SaveChanges();
        var config = new SystemConfig { Https = { PublicDomain = "ca.msp.example", PublicPort = 443 } };
        return (new MsaeSetupKitService(db, config, new PublicNameResolver(config)), issuingCa.Id, realm.Id, root, issuing);
    }

    private static string Colonised(X509Certificate2 certificate)
        => string.Join(':', Convert.ToHexString(SHA256.HashData(certificate.RawData)).Chunk(2).Select(pair => new string(pair)));

    [Fact]
    public async Task An_issuing_ca_ships_the_root_above_it_named_after_the_root_and_never_its_own_certificate()
    {
        var (service, caId, realmId, root, issuing) = BuildHierarchy();
        using (root) using (issuing)
        {
            var files = (await service.FilesAsync(caId, realmId))!;

            var cer = Assert.Single(files, f => f.Name.EndsWith(".cer"));
            Assert.Equal("customer-a-root-ca-root.cer", cer.Name);
            using var shipped = X509Certificate2.CreateFromPem(cer.Content);
            Assert.Equal(root.Thumbprint, shipped.Thumbprint);
            Assert.NotEqual(issuing.Thumbprint, shipped.Thumbprint);

            var readme = files.Single(f => f.Name == "README.md").Content;
            Assert.Contains("`customer-a-root-ca-root.cer` is the root CA certificate (CN=Customer A Root CA, O=Customer A)", readme);
            Assert.Contains(Colonised(root), readme);
            Assert.Contains("Customer A Issuing CA is an intermediate CA under that root. Its certificate need not be installed", readme);
            Assert.DoesNotContain("No root certificate", readme);
        }
    }

    [Fact]
    public async Task A_root_ca_ships_its_own_certificate_under_its_own_label_with_no_intermediate_note()
    {
        var (service, ca, realm, _) = Build();
        var files = (await service.FilesAsync(ca.Id, realm.Id))!;

        var cer = Assert.Single(files, f => f.Name.EndsWith(".cer"));
        Assert.Equal("customer-a-issuing-root.cer", cer.Name);
        var readme = files.Single(f => f.Name == "README.md").Content;
        Assert.Contains("`customer-a-issuing-root.cer` is the root CA certificate", readme);
        Assert.DoesNotContain("intermediate", readme);
    }

    [Fact]
    public async Task A_root_stored_without_a_ca_of_this_instance_is_named_after_its_common_name()
    {
        var (service, caId, realmId, root, issuing) = BuildHierarchy(rootIsCa: false);
        using (root) using (issuing)
        {
            var files = (await service.FilesAsync(caId, realmId))!;
            var cer = Assert.Single(files, f => f.Name.EndsWith(".cer"));
            Assert.Equal("customer-a-root-ca-root.cer", cer.Name);
            using var shipped = X509Certificate2.CreateFromPem(cer.Content);
            Assert.Equal(root.Thumbprint, shipped.Thumbprint);
        }
    }

    [Fact]
    public async Task A_link_not_signed_by_the_certificate_stored_as_its_issuer_ships_no_root()
    {
        // The row stored as the root carries the same name but another key, so it did not sign the Issuing CA.
        using var impostor = TestCertificates.CreateCa("CN=Customer A Root CA, O=Customer A");
        var (service, caId, realmId, root, issuing) = BuildHierarchy(mutate: (_, _, rootRow) =>
        {
            rootRow!.Pem = impostor.ExportCertificatePem();
            rootRow.RawCertificate = impostor.RawData;
        });
        using (root) using (issuing)
        {
            var files = (await service.FilesAsync(caId, realmId))!;

            Assert.DoesNotContain(files, f => f.Name.EndsWith(".cer"));
            var readme = files.Single(f => f.Name == "README.md").Content;
            Assert.Contains("No root certificate is in this kit: the certificate stored as the issuer of CN=Customer A Issuing CA, O=Customer A did not sign it.", readme);
            Assert.Contains("Do not publish Customer A Issuing CA's own certificate there in its place: it is not a root.", readme);
        }
    }

    [Fact]
    public async Task An_issuing_ca_whose_root_is_not_stored_ships_no_root_and_says_what_is_missing()
    {
        var (service, caId, realmId, root, issuing) = BuildHierarchy(storeRoot: false);
        using (root) using (issuing)
        {
            var files = (await service.FilesAsync(caId, realmId))!;

            Assert.DoesNotContain(files, f => f.Name.EndsWith(".cer"));
            var readme = files.Single(f => f.Name == "README.md").Content;
            Assert.Contains("No root certificate is in this kit: the certificate that issued CN=Customer A Issuing CA, O=Customer A (CN=Customer A Root CA, O=Customer A) is not stored on this server.", readme);
            Assert.Contains("download the kit again", readme);
        }
    }
}
