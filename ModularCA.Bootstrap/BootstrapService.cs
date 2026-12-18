using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Npgsql;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using System.Text.Json;
using static ModularCA.Keystore.Services.KeystoreService;

namespace ModularCA.Bootstrap;

/// <summary>
/// Service wrapper around the bootstrap procedure that can be called from both
/// the CLI (BootstrapModularCA.Run) and the web setup wizard (SetupController).
/// Accepts a <see cref="SetupRequest"/> and performs all CA initialization steps
/// without any console I/O.
/// </summary>
public class BootstrapService
{
    /// <summary>
    /// Executes the full bootstrap procedure using values from a web setup request.
    /// Returns a <see cref="SetupResponse"/> with success/error info and the generated admin password.
    /// The databases are provisioned as SqlRoot (a PostgreSQL superuser, checked first) through
    /// <see cref="BootstrapDatabaseSetup.ProvisionAsync"/>; the keystores are deleted only after
    /// that succeeds; both schemas are applied and the data seeded as the runtime roles; the
    /// ownership rule is proved before any configuration is written. A refusal, a runtime role
    /// refused by pg_hba, or an MCA- coded validation failure is returned verbatim (none carries
    /// a secret); anything else returns only a correlation id. A request with an empty section is
    /// refused first (<see cref="BootstrapInputSections.EnsureSetupSectionsPresent"/>), then a Web
    /// TLS SAN of a type the certificate cannot carry (<see cref="BootstrapCertCreator.EnsureWebTlsSansSupported"/>).
    /// <c>Admin.MultipleAdministrators</c> decides whether key ceremonies start on and whether
    /// self-approval is allowed (<see cref="BootstrapModularCA.ApplyAdministratorChoice"/>).
    /// <c>Features.AcmeAllowPrivateAddressValidation</c> lets the first CA's http-01 validator
    /// reach private addresses when ACME is on. <c>PqcOnly</c> is checked and its defaults applied
    /// first (<see cref="PqcOnlySetup.PrepareSetupRequest"/>); in the mode the profiles get the
    /// lists of <see cref="SetupAlgorithmLists.PqcOnly"/>, the SCEP request profile and protocol row
    /// are not seeded, MSAE's row starts off, the encryption profiles are seeded
    /// (<see cref="BootstrapProfileSeeder.SeedEncryptionProfiles"/>), and the instance's
    /// <c>PqcOnlySince</c> is the time setup began (<see cref="PqcOnlySetup.ApplyMode"/>).
    /// Unless <c>issuingCa.create</c> is false, an Issuing CA is made under the root
    /// (<see cref="BootstrapIssuingCa"/>): the default CA, linked to the leaf and Web TLS profiles,
    /// with the root's enrollment protocol rows off and its OCSP row on; a root name with a comma or
    /// an Issuing CA that could not be made is refused before anything is changed. The response names
    /// the root, its label and the Issuing CA.
    /// The audit records the steps queued (keystore writes, those choices, the Issuing CA's
    /// creation) are written into the audit database once db.yaml is written (<see cref="BootstrapAuditDrain.RunAsync"/>).
    /// When <paramref name="serviceProvider"/> is supplied, the method resolves
    /// <see cref="IWhitelistService"/> after seeding and calls <c>ReloadAsync</c> so the live
    /// singleton snapshot picks up the freshly-seeded rows before the wizard returns.
    /// </summary>
    public static SetupResponse RunFromSetupRequest(SetupRequest request, IServiceProvider? serviceProvider = null)
    {
        var warnings = new List<string>();

        try
        {
            BootstrapInputSections.EnsureSetupSectionsPresent(request);
            BootstrapCertCreator.EnsureWebTlsSansSupported(request.WebTlsCertificate.Sans);
            BootstrapInputSections.EnsureWebTlsSubjectUsable(request.WebTlsCertificate);
            PqcOnlySetup.PrepareSetupRequest(request);
            // A root name with a comma and an Issuing CA setup could not make are refused here, before anything is changed.
            var rootCommonName = request.RootCa.CommonName ?? "ModularCA";
            BootstrapCertCreator.EnsureCommonNameUsable("root CA", rootCommonName, "rootCa.commonName");
            var issuingPlan = BootstrapIssuingCa.PlanFrom(request);
            BootstrapIssuingCa.EnsureUsable(issuingPlan, rootCommonName, request.PqcOnly, "issuingCa.", request.RootCa.ValidityYears);
            BootstrapIssuingCa.ReportNameFallback(issuingPlan, "issuingCa.");
            // The start of PQC Only, when asked for: before any certificate exists, so every one setup makes is in the period.
            var setupStartedAt = DateTime.UtcNow;
            var lists = SetupAlgorithmLists.For(request.PqcOnly);

            // === Build a BootstrapConfig-equivalent from the SetupRequest ===
            var configDir = Path.Combine(AppContext.BaseDirectory, "config");
            var keystoreDir = Path.Combine(AppContext.BaseDirectory, "keystores");
            string certPath = Path.Combine(keystoreDir, "ca-certs.keystore");
            string trustPath = Path.Combine(keystoreDir, "ca-trust.keystore");
            var OIDPath = Path.Combine(configDir, "OIDSeed.yaml");
            var OIDConfig = YamlOIDLoader.Load(OIDPath);

            // Map SetupRequest to the structures BootstrapModularCA helpers expect
            var bootstrapConfig = MapToBootstrapConfig(request);

            // setup-database.yaml is the authoritative source for DB connection parameters
            // once SaveDatabaseCredentials has run. The Initialize payload may carry stale
            // defaults if the browser refreshed between save and initialize (React state
            // reseeds from initialData), so prefer the on-disk file and fall back to the
            // request only when the file is absent.
            var setupDbYamlPath = Path.Combine(configDir, "setup-database.yaml");
            var persistedSetupDb = YamlSetupDatabaseLoader.Load(setupDbYamlPath);

            // Honor the operator-selected TLS mode from whichever
            // source is authoritative. Unparseable values clamp back to Require so a typo
            // can't silently disable TLS.
            var effectiveSslModeRaw = !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlApp?.SslMode)
                ? persistedSetupDb.SqlApp.SslMode
                : (!string.IsNullOrWhiteSpace(persistedSetupDb?.SqlRoot?.SslMode)
                    ? persistedSetupDb.SqlRoot.SslMode
                    : request.Database.SslMode);
            var selectedSslMode = PostgresConnection.ParseSslMode(effectiveSslModeRaw);
            var selectedSslModeString = selectedSslMode.ToString();

            // Prefer values from setup-database.yaml for every DB field. Fall back to the
            // request payload for any field the file lacks (covers the edge case where
            // the file exists but is partially populated).
            string RootHost() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlRoot?.Host) ? persistedSetupDb.SqlRoot.Host : request.Database.RootHost;
            int RootPort() => (persistedSetupDb?.SqlRoot?.Port ?? 0) > 0 ? persistedSetupDb!.SqlRoot.Port : request.Database.RootPort;
            string RootUser() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlRoot?.Username) ? persistedSetupDb.SqlRoot.Username : request.Database.RootUsername;
            string RootPass() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlRoot?.Password) ? persistedSetupDb.SqlRoot.Password : request.Database.RootPassword;
            string AppDb() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlApp?.Database) ? persistedSetupDb.SqlApp.Database : request.Database.AppDatabase;
            string AppUser() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlApp?.Username) ? persistedSetupDb.SqlApp.Username : request.Database.AppUsername;
            string AuditDb() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlAudit?.Database) ? persistedSetupDb.SqlAudit.Database : request.Database.AuditDatabase;
            string AuditUser() => !string.IsNullOrWhiteSpace(persistedSetupDb?.SqlAudit?.Username) ? persistedSetupDb.SqlAudit.Username : request.Database.AuditUsername;

            var setupDbConfig = new YamlSetupDatabaseLoader.SetupDatabaseConfig
            {
                SqlRoot = new YamlSetupDatabaseLoader.SqlConnectionConfig
                {
                    Host = RootHost(),
                    Port = RootPort(),
                    Username = RootUser(),
                    Password = RootPass(),
                    Database = AppDb(),
                    SslMode = selectedSslModeString
                },
                SqlApp = new YamlSetupDatabaseLoader.SqlConnectionConfig
                {
                    Host = RootHost(),
                    Port = RootPort(),
                    Username = AppUser(),
                    Database = AppDb(),
                    SslMode = selectedSslModeString
                },
                SqlAudit = new YamlSetupDatabaseLoader.SqlConnectionConfig
                {
                    Host = RootHost(),
                    Port = RootPort(),
                    Username = AuditUser(),
                    Database = AuditDb(),
                    SslMode = selectedSslModeString
                }
            };

            // SqlRoot only, never a fallback to SqlApp: provisioning needs a superuser.
            var rootConfig = setupDbConfig.SqlRoot;

            // === Provision, fail-fast, then delete the keystores, then the schema as the runtime roles ===
            // The application database is dropped and recreated deliberately: the wizard only runs
            // when IsConfigured() is false, so there is no install to protect. The audit database
            // is preserved unless the operator ticked the wipe box.
            var wipeAudit = request.Database.WipeAuditDatabase;
            var databases = BootstrapDatabaseSetup.ProvisionAsync(
                rootConfig, setupDbConfig, wipeAudit, selectedSslModeString, selectedSslModeString,
                Console.WriteLine).GetAwaiter().GetResult();
            BootstrapModularCA.DeleteArtifacts(certPath, trustPath);
            BootstrapDatabaseSetup.ApplySchemasAsync(databases, Console.WriteLine).GetAwaiter().GetResult();

            using var dbContext = BootstrapModularCA.CreateDbContext(PostgresConnection.Build(databases.App));

            // === Spaces ===
            var orgName = request.Organization.Name;
            if (string.IsNullOrWhiteSpace(orgName)) orgName = request.RootCa.Organization;
            if (string.IsNullOrWhiteSpace(orgName)) orgName = "Default";
            var orgSpace = BootstrapModularCA.EnsureBootstrapSpaces(
                dbContext, orgName, request.Organization.Description);

            // === Built-in Roles & System Groups ===
            BootstrapProfileSeeder.SeedBuiltInRoles(dbContext);
            BootstrapProfileSeeder.CreateSystemGroups(dbContext);

            // === OID Loading ===
            BootstrapProfileSeeder.LoadOidsToDb(dbContext, OIDConfig);

            // What the CA may put in the certificates it ISSUES. Kept at all six so that
            // "reissue infrastructure certificates" can rotate this CA's own OCSP responder and
            // TSA — see the signing-profile comment below.
            var allowedRootCaExtendedOids = new[] { "Server Authentication", "Client Authentication", "Code Signing", "Email Protection", "Time Stamping", "OCSP Signer" };

            // What the CA's own certificate asserts — a different question from the list above.
            //
            // No EKU: RFC 5280 §4.2.1.12 makes an EKU on a CA constrain every certificate beneath
            // it, so a smartcardLogon or kdcAuthentication leaf under a root carrying the
            // six-entry list fails EKU-nesting in Windows CryptoAPI with CERT_E_WRONG_USAGE.
            // CA/B BR §7.1.2.1.2 forbids extKeyUsage on a root outright.
            //
            // No keyEncipherment: RFC 5480 §3 forbids that bit for id-ecPublicKey and RFC 8410 §5
            // for Ed25519. A CA key signs; it never encrypts.
            //
            // Matches what CaCreationService emits for runtime-created CAs.
            var rootCaCertificateStandardOids = new[] { "Digital Signature", "Key Certificate Signing", "CRL Signing" };
            var rootCaCertificateExtendedOids = Array.Empty<string>();

            var RootCaStandardOidsJson = BootstrapProfileSeeder.SetupAllowedStandardOidsJson(rootCaCertificateStandardOids, dbContext);
            var RootCaExtendedOidsJson = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(rootCaCertificateExtendedOids, dbContext);

            var KeyAlgorithmsJson = JsonSerializer.Serialize(lists.CaKeys);
            var KeySizesJson = JsonSerializer.Serialize(lists.CaKeySizes);
            var SignatureAlgorithmsJson = JsonSerializer.Serialize(lists.Signatures);

            // === CA Certificate Profile & Signing Profile ===
            BootstrapProfileSeeder.CreateCertProfile(dbContext, "Main CA Certificate Profile", "Default cert profile for self-signed CA certificates",
                rootCaCertificateStandardOids, rootCaCertificateExtendedOids, false, true,
                KeyAlgorithmsJson, KeySizesJson, SignatureAlgorithmsJson, "P5Y", "P25Y");
            var caCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(dbContext, "Main CA Certificate Profile");
            // The signing profile must permit the CA's OWN infrastructure EKUs, not just the
            // leaf ones. This used the three-entry leaf list, so the signing profile bound to
            // the bootstrap-created root permitted serverAuth/clientAuth/emailProtection only —
            // and "reissue infrastructure certificates" resolves the profile by
            // sp.IssuerId == caEntity.CertificateId, hits exactly this profile, and
            // EnsureSigningProfilePermitsInfrastructureEkus refuses for both OCSP signing and
            // time stamping. The primary CA's OCSP responder and TSA could therefore never be
            // rotated, including after a responder key compromise. It was invisible until the
            // first reissue because bootstrap issues those two certificates through
            // BootstrapCertCreator, which hardcodes the EKU and bypasses the profile.
            // CaCreationService seeds all six for runtime-created CAs; this now matches.
            // allowedCertExtendedOids remains the LEAF list, still used by the non-CA cert profile below.
            var allowedCertExtendedOids = new[] { "Server Authentication", "Client Authentication", "Email Protection" };
            var CertExtendedOidsJson = BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(allowedRootCaExtendedOids, dbContext);
            var caCn = request.RootCa.CommonName ?? "ModularCA";
            var signingProfileName = $"{caCn} Signing Profile";
            // Under an Issuing CA the root signs CA and infrastructure certificates only, so its
            // profile admits CA keys; the console exemption and ML-KEM go to the Issuing CA's.
            BootstrapProfileSeeder.CreateSigningProfile(dbContext, signingProfileName, $"Default signing profile for {caCn}",
                null, JsonSerializer.Serialize(issuingPlan == null ? lists.RootSigningKeys : lists.CaKeys), CertExtendedOidsJson);
            var signingProfile = BootstrapProfileSeeder.GetSigningProfileFromDb(dbContext, signingProfileName);
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, caCertProfile, signingProfile);

            var theOUs = !string.IsNullOrWhiteSpace(request.RootCa.OrganizationalUnit)
                ? request.RootCa.OrganizationalUnit
                : string.Empty;

            // Auto-generate service URLs — use explicit Network.PublicDomain if provided,
            // otherwise derive from the cert's DNS SANs as a fallback. PublicDomain and ports
            // are network-deployment concerns, owned by SetupNetwork.
            // Shares its derivation with the CLI — see BootstrapServiceUrlBuilder. The SAN fallback
            // here dropped the port (giving port 80 against a listener on 8080) and the
            // no-domain fallback aimed plain HTTP at the HTTPS port; the builder does neither.
            // Computed before the CAs are made: the Issuing CA's certificate carries the root's URLs.
            var publicBaseUrl = BootstrapServiceUrlBuilder.Build(
                publicDomain: request.Network.PublicDomain,
                dnsSans: request.WebTlsCertificate.Sans,
                httpPort: request.Network.HttpPublicPort ?? request.Network.HttpPort);

            // === Self-Signed CA Certificate ===
            // SetupRootCa.KeySize is operator-supplied as a string so Ed25519/PQC can
            // ride along without a bogus "0" int default, and PQC variants (e.g. "128f"
            // vs "128s") survive the DTO round-trip. Resolve the family + variant to
            // the fully-qualified BouncyCastle algorithm name, then convert keySize to
            // the int form the cert-request pipeline expects.
            var rootCaAlgorithm = SetupKeySizeParser.ResolveAlgorithm(request.RootCa.Algorithm, request.RootCa.KeySize);
            var rootCaKeySizeInt = SetupKeySizeParser.ParseToInt(request.RootCa.Algorithm, request.RootCa.KeySize);
            // The wizard endpoint refused this before any setup work; this is the check of last resort.
            BootstrapCertCreator.EnsureRootKeyAcceptable(rootCaAlgorithm, rootCaKeySizeInt);

            var caCertRequest = BootstrapCertCreator.CreateCertificateRequest(
                request.RootCa.CommonName ?? "ModularCA",
                request.RootCa.Organization ?? string.Empty,
                theOUs,
                request.RootCa.Locality ?? string.Empty,
                request.RootCa.State ?? string.Empty,
                request.RootCa.Country ?? string.Empty,
                rootCaAlgorithm,
                rootCaKeySizeInt,
                DateTime.UtcNow,
                DateTime.UtcNow.AddYears(request.RootCa.ValidityYears),
                signingProfile.Id,
                rootCaCertificateStandardOids,
                rootCaCertificateExtendedOids,
                dbContext);

            var (signedCaCert, caPrivKey, caPrivateKeyDer) = BootstrapCertCreator.CreateSelfSignedCertificate(caCertRequest);

            // === ModularCA System Signing CA ===
            var (systemAlgorithm, systemKeySize) = BootstrapCertCreator.SystemSigningKeyFor(caPrivKey, rootCaAlgorithm, rootCaKeySizeInt);
            var sysCertRequest = BootstrapCertCreator.CreateCertificateRequest(
                "ModularCA System Signing CA", "ModularCA", string.Empty,
                request.RootCa.Locality ?? string.Empty, request.RootCa.State ?? string.Empty, request.RootCa.Country ?? string.Empty,
                systemAlgorithm, systemKeySize,
                DateTime.UtcNow, DateTime.UtcNow.AddYears(100),
                signingProfile.Id, rootCaCertificateStandardOids, rootCaCertificateExtendedOids, dbContext);
            var (signedSysCert, sysPrivKey, sysPrivateKeyDer) = BootstrapCertCreator.CreateSelfSignedCertificate(sysCertRequest);

            var caCertPem = KeystoreService.ExportCertificateToPem(signedCaCert);
            var sysCertPem = KeystoreService.ExportCertificateToPem(signedSysCert);

            if (!Directory.Exists(keystoreDir))
                Directory.CreateDirectory(keystoreDir);

            // === Keystore Logic ===
            var keystorePasswords = new Dictionary<string, string>
            {
                { "ca-certs.keystore", GenerateRandomPassphrase.Generate() },
                { "ca-trust.keystore", GenerateRandomPassphrase.Generate() }
            };

            var keystoreFilePasswords = new Dictionary<string, string>
            {
                { "ca-certs.keystore", GenerateRandomPassphrase.Generate() },
                { "ca-trust.keystore", GenerateRandomPassphrase.Generate() }
            };

            var secondaryPasses = new Dictionary<string, string>
            {
                { "ca-certs.keystore", keystoreFilePasswords["ca-certs.keystore"] },
                { "ca-trust.keystore", keystoreFilePasswords["ca-trust.keystore"] }
            };

            // === TSA Certificate ===
            var tsaKeyPair = BootstrapCertCreator.GenerateInfrastructureKeyPair(caPrivKey);
            var tsaPrivateKeyDer = KeyCodec.PrivateKeyInfoOf(tsaKeyPair.Private).GetDerEncoded();
            var signedTsaCert = BootstrapCertCreator.SignTsaCertificate(tsaKeyPair, signedCaCert, caPrivKey);

            // OCSP responder key pair + cert
            var ocspKeyPair = BootstrapCertCreator.GenerateInfrastructureKeyPair(caPrivKey);
            var ocspPrivateKeyDer = KeyCodec.PrivateKeyInfoOf(ocspKeyPair.Private).GetDerEncoded();
            var signedOcspCert = BootstrapCertCreator.SignOcspResponderCertificate(ocspKeyPair, signedCaCert, caPrivKey);

            // === Issuing CA: certificate, TSA and OCSP responder, signed before anything is persisted ===
            var issuing = issuingPlan == null ? null
                : BootstrapIssuingCa.Create(issuingPlan, signedCaCert, caPrivKey, BootstrapIssuingCa.LabelOf(caCertPem), publicBaseUrl, request.PqcOnly);

            var keystoreEntries = new List<AddKeystoreEntry>
            {
                new AddKeystoreEntry("ca-trust.keystore", signedCaCert.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
                new AddKeystoreEntry("ca-trust.keystore", signedSysCert.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
                new AddKeystoreEntry("ca-trust.keystore", signedTsaCert.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
                new AddKeystoreEntry("ca-trust.keystore", signedOcspCert.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
                new AddKeystoreEntry("ca-certs.keystore", caPrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
                new AddKeystoreEntry("ca-certs.keystore", sysPrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
                new AddKeystoreEntry("ca-certs.keystore", tsaPrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
                new AddKeystoreEntry("ca-certs.keystore", ocspPrivateKeyDer, secondaryPasses["ca-certs.keystore"])
            };
            if (issuing != null)
                keystoreEntries.AddRange(BootstrapIssuingCa.KeystoreEntries(issuing, secondaryPasses));

            // === Feature Flags ===
            var defaultFlags = new List<FeatureFlagEntity>
            {
                new FeatureFlagEntity { Name = "CRL.Enabled", Enabled = request.Features.Crl, Description = "Enable CRL generation and distribution" },
                new FeatureFlagEntity { Name = "OCSP.Enabled", Enabled = request.Features.Ocsp, Description = "Enable OCSP responder" },
                new FeatureFlagEntity { Name = "ACME.Enabled", Enabled = request.Features.Acme, Description = "Enable ACME protocol endpoints" },
                new FeatureFlagEntity { Name = "EST.Enabled", Enabled = request.Features.Est, Description = "Enable EST protocol endpoints" },
                new FeatureFlagEntity { Name = "SCEP.Enabled", Enabled = request.Features.Scep, Description = "Enable SCEP protocol endpoints" },
                new FeatureFlagEntity { Name = "CMP.Enabled", Enabled = request.Features.Cmp, Description = "Enable CMP protocol endpoints" },
                new FeatureFlagEntity { Name = "MSAE.Enabled", Enabled = request.Features.Msae, Description = "Enable Windows autoenrollment (MSAE) endpoints" },
            };
            // Read at startup, so each takes effect at the next start (RequiresRestart).
            defaultFlags.AddRange(StartupFeatureFlags.Seeds());

            // Pass the System Signing CA cert so its SPKI SHA-256 is stored on
            // the Keystores rows and future keystore loads pin-verify the file signature.
            BootstrapKeystoreWriter.WriteCertsToKeystore(keystorePasswords, secondaryPasses, keystoreEntries, sysPrivKey, dbContext, signedSysCert);

            // Generate backup encryption key
            var backupKeyPath = Path.Combine(configDir, "backup.key");
            if (!File.Exists(backupKeyPath))
            {
                var backupKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32); // 256-bit key
                FileSecurityUtil.WriteOwnerOnly(backupKeyPath, backupKey);
                Console.WriteLine("✓ Backup encryption key generated");
            }

            // === Store Certificates in DB ===
            // The TSA child cert was signed BEFORE any DB persistence in order to
            // bundle its key into the keystore writes above. Persist the CA + TSA DB rows here
            // in one pass so they are adjacent to each other — if any of these SaveChanges calls
            // fail, the entire bootstrap is aborted (the caller of this method wraps the work in
            // a try/catch that re-throws on failure and the DbContext is dropped on return).
            var rootCaEntry = BootstrapCertCreator.CreateCertificateEntry(dbContext, caCertPem, signedCaCert, RootCaStandardOidsJson, RootCaExtendedOidsJson, caCertProfile, signingProfile);
            // The system signing CA is self-signed: its row names itself as issuer, not the root.
            BootstrapCertCreator.CreateCertificateEntry(dbContext, sysCertPem, signedSysCert, RootCaStandardOidsJson, RootCaExtendedOidsJson, caCertProfile, signingProfile);

            // Update signing profile issuer now that the root CA entry exists
            signingProfile.Issuer = rootCaEntry;
            signingProfile.IssuerId = rootCaEntry.CertificateId;
            dbContext.SaveChanges();

            // The Issuing CA's certificate row and signing profile. The leaf profiles are linked to
            // the CA that issues them: the Issuing CA when there is one. The Web TLS link is what
            // makes it sign the console certificate at the first start
            // (WebTlsProvisioningService.ResolveSigningProfileAsync takes the profiles linked to it).
            var issuingSigningProfile = issuing == null ? null
                : BootstrapIssuingCa.PersistCertificate(dbContext, issuing, rootCaEntry, signingProfile, caCertProfile,
                    RootCaStandardOidsJson, RootCaExtendedOidsJson, JsonSerializer.Serialize(lists.RootSigningKeys), CertExtendedOidsJson);
            var leafSigningProfile = issuingSigningProfile ?? signingProfile;

            // === Non-CA Certificate Profile ===
            var allowedCertStandardOids = new[] { "Digital Signature", "Key Encipherment" };
            // End-entity keys: one SLH-DSA set, and the signatures those keys sign requests with. A
            // CA of any seeded key still issues under it: the list is checked against the request.
            BootstrapProfileSeeder.CreateCertProfile(dbContext, "Main Certificate Profile", "Default cert profile for non-CA certificates",
                allowedCertStandardOids, allowedCertExtendedOids, false, false,
                JsonSerializer.Serialize(lists.EndEntityKeys), JsonSerializer.Serialize(lists.EndEntityKeySizes), JsonSerializer.Serialize(lists.EndEntitySignatures), "P47D", "P397D");
            var nonCaCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(dbContext, "Main Certificate Profile");
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, nonCaCertProfile, leafSigningProfile);

            // Seed infrastructure cert profiles (TSA, OCSP) and link to signing profile
            BootstrapProfileSeeder.SeedInfrastructureCertProfiles(dbContext, lists);
            var tsaCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(dbContext, "TSA Certificate Profile");
            var ocspCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(dbContext, "OCSP Responder Certificate Profile");
            var webTlsCertProfile = BootstrapProfileSeeder.GetCertProfileFromDb(dbContext, "Web TLS Certificate Profile");
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, tsaCertProfile, signingProfile);
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, ocspCertProfile, signingProfile);
            if (issuingSigningProfile != null)
            {
                BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, tsaCertProfile, issuingSigningProfile);
                BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, ocspCertProfile, issuingSigningProfile);
            }
            BootstrapProfileSeeder.LinkCertProfileToSigningProfile(dbContext, webTlsCertProfile, leafSigningProfile);
            BootstrapProfileSeeder.SeedStandardCertProfiles(dbContext, leafSigningProfile, lists);

            BootstrapProfileSeeder.AddFeatureFlagsToDb(dbContext, defaultFlags);

            // === IP Whitelist defaults ===
            BootstrapProfileSeeder.SeedWhitelists(dbContext);

            var caCertEntity = BootstrapCertCreator.GetCertificateFromDb(dbContext, signedCaCert.SubjectDN.ToString());
            var sysCertEntity = BootstrapCertCreator.GetCertificateFromDb(dbContext, signedSysCert.SubjectDN.ToString());

            BootstrapCertCreator.CreateCrlSchedule(dbContext, caCertEntity);
            BootstrapCertCreator.CreateCrlSchedule(dbContext, sysCertEntity);

            BootstrapKeystoreWriter.WriteKeystorePasswordsToFile(configDir, keystorePasswords, keystoreFilePasswords);

            // The root is the default CA only when setup makes no Issuing CA.
            BootstrapCertCreator.CreateCertificateAuthority(dbContext, caCertEntity, type: "Root", isDefault: issuing == null, spaceId: orgSpace.Id);
            // The system signing CA is an instance CA: no space.
            BootstrapCertCreator.CreateCertificateAuthority(dbContext, sysCertEntity, type: "Root", isDefault: false, label: "system-signing-ca", spaceId: null);

            var caCertCaEntity = BootstrapCertCreator.GetCertificateAuthorityFromDb(dbContext, caCertEntity.CertificateId);
            var sysCertCaEntity = BootstrapCertCreator.GetCertificateAuthorityFromDb(dbContext, sysCertEntity.CertificateId);

            // === CA-Scoped Groups ===
            BootstrapProfileSeeder.CreateCaGroups(dbContext, caCertCaEntity, orgSpace.Id);
            BootstrapProfileSeeder.CreateCaGroups(dbContext, sysCertCaEntity, null);

            // The Issuing CA's CRL schedule, CA row (the default, under the root, in the organization's
            // space) and groups, before the first administrator, who joins its administrator group.
            var issuingCa = issuingSigningProfile == null ? null
                : BootstrapIssuingCa.PersistAuthority(dbContext, issuingSigningProfile, caCertCaEntity, orgSpace.Id);

            // mTLS signing is only available on space groups AND must point at a
            // non-system, non-Root issuing/intermediate CA. Bootstrap clears any legacy
            // mTLS assignment on system groups (handles upgrade-in-place) but does NOT
            // auto-assign one on space groups — admins configure it via the admin UI once
            // they've created an issuing CA under the Root. Root CAs don't sign
            // end-entity certs directly.
            foreach (var systemGroup in dbContext.CaGroups.Where(g => g.IsSystemGroup && g.MtlsSigningCaId != null))
                systemGroup.MtlsSigningCaId = null;
            dbContext.SaveChanges();

            // === Seed request profiles and per-CA protocol configs ===
            // Only a first setup, which seeds the request profiles, gives the defaults for new CAs one.
            var freshRequestProfiles = !dbContext.RequestProfiles.Any();
            var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(dbContext, request.PqcOnly);
            if (request.PqcOnly)
                BootstrapProfileSeeder.SeedEncryptionProfiles(dbContext, leafSigningProfile);
            // Under an Issuing CA the root's enrollment rows exist but are off; its OCSP row stays on.
            BootstrapProfileSeeder.SeedProtocolConfigs(dbContext, caCertCaEntity, signingProfile, nonCaCertProfile, requestProfiles,
                request.Features.Acme && request.Features.AcmeAllowPrivateAddressValidation, request.PqcOnly, enrollment: issuingCa == null);
            if (issuingCa != null)
                BootstrapIssuingCa.SeedProtocolsAndServiceUrls(dbContext, issuingCa, issuingSigningProfile!, nonCaCertProfile, requestProfiles,
                    request.Features.Acme && request.Features.AcmeAllowPrivateAddressValidation, request.PqcOnly, publicBaseUrl);
            // CAs created later hold their protocols' requests to the same request profiles.
            if (freshRequestProfiles)
                BootstrapProfileSeeder.SeedProtocolDefaults(dbContext, requestProfiles);
            // System CA: every protocol hardcoded disabled. Belt-and-suspenders alongside
            // ReservedCaLabelGuardMiddleware; even if the guard is lifted, the DB row says "off".
            BootstrapProfileSeeder.SeedSystemCaProtocolConfigs(dbContext, sysCertCaEntity);

            // The service URLs of the root and the system signing CA (publicBaseUrl, computed above).
            if (publicBaseUrl == null)
            {
                // The operator set the HTTP port to 0, which the wizard offers and Kestrel honours.
                // Publishing "http://host:0" was the old behaviour and is worse than publishing
                // nothing, because a CDP that cannot be fetched fails revocation checking outright.
                warnings.Add(
                    "Plain HTTP is disabled (HTTP port 0), so no CRL, OCSP or AIA URL was published. " +
                    "Certificates will be issued without a distribution point. Set an HTTP port and " +
                    "re-run setup, or add service URLs for this CA afterwards, to publish one." +
                    (issuingCa == null ? "" : " If you add them afterwards, renew the Issuing CA as well: its certificate carries the root's URLs as they were at setup."));
            }
            else
            {
                BootstrapProfileSeeder.SeedCaServiceUrls(dbContext, caCertEntity, publicBaseUrl, caCertCaEntity.Label ?? "default");
                BootstrapProfileSeeder.SeedCaServiceUrls(dbContext, sysCertEntity, publicBaseUrl, sysCertCaEntity.Label ?? "system-signing-ca");
            }

            BootstrapProfileSeeder.SeedPasswordPolicy(dbContext);
            BootstrapProfileSeeder.SeedSecurityPolicy(
                dbContext,
                request.Security?.MaxFailedLoginAttempts,
                request.Security?.LockoutMinutes);
            BootstrapModularCA.ApplyAdministratorChoice(dbContext, orgSpace, request.Admin.MultipleAdministrators);
            PqcOnlySetup.ApplyMode(dbContext, request.PqcOnly, setupStartedAt);
            BootstrapProfileSeeder.SeedLdapPublisherPolicy(dbContext);
            BootstrapProfileSeeder.SeedProtocolRateLimits(dbContext);
            BootstrapProfileSeeder.SeedDefaultSshProfiles(dbContext);
            BootstrapProfileSeeder.SeedNotificationPreferences(dbContext);

            // === Create initial admin user ===
            var adminUsername = string.IsNullOrWhiteSpace(request.Admin.Username) ? "superadmin" : request.Admin.Username;
            var adminEmail = request.Admin.Email;
            var adminPassword = !string.IsNullOrWhiteSpace(request.Admin.Password)
                ? CreateInitialUserWithPassword(dbContext, adminUsername, request.Admin.Password, adminEmail)
                : CreateInitialUserWithUsername(dbContext, adminUsername, adminEmail);

            caCertEntity.CertificateAuthority = caCertCaEntity;
            sysCertEntity.CertificateAuthority = sysCertCaEntity;
            dbContext.SaveChanges();

            // ── Web TLS certificate profile resolution ──────────────────────────────
            // The Web TLS cert is issued at the first start (WebTlsProvisioningService) using:
            //   • Request profile: the seeded "Web TLS (Internal)" profile — purpose-built for
            //                      the management-UI cert. Permits O/OU/L/ST/C because the
            //                      operator's own CA is the validation authority, unlike
            //                      "Web Server (ACME)" which (correctly) forbids those fields
            //                      for public DV enrollment per CABF BR §7.1.4.2.2.
            //   • Cert profile:    "Web TLS Certificate Profile"
            //   • Signing profile: one linked to that cert profile, chosen by
            //                      WebTlsProvisioningService.ResolveSigningProfileAsync. Setup links
            //                      it to the Issuing CA's signing profile, or to the root's when it
            //                      made no Issuing CA, so that CA signs it.
            // The operator's wizard input is validated against the request profile's SubjectDnRules
            // and SanRules here, before the configuration is written, so they fail fast if they
            // picked a CN/SAN that violates the enrollment policy.
            var webTlsRequestProfile = dbContext.RequestProfiles
                .FirstOrDefault(rp => rp.Name == "Web TLS (Internal)")
                ?? throw new InvalidOperationException(
                    "Seed profile 'Web TLS (Internal)' not found — cannot issue Web TLS certificate.");

            var mainCertProfile = dbContext.CertProfiles
                .FirstOrDefault(cp => cp.Name == "Main Certificate Profile")
                ?? throw new InvalidOperationException(
                    "Seed profile 'Main Certificate Profile' not found — cannot issue Web TLS certificate.");

            // Non-system CA = a CA setup made other than the system signing CA: the Issuing CA, which
            // is the default when there is one, else the root. This only checks that it has a signing
            // profile; it does not decide which CA signs the certificate.
            var nonSystemCa = dbContext.CertificateAuthorities
                .Where(ca => ca.Label != "system-signing-ca")
                .OrderByDescending(ca => ca.IsDefault)
                .ThenBy(ca => ca.Name)
                .ThenBy(ca => ca.Id)
                .FirstOrDefault()
                ?? throw new InvalidOperationException(
                    "No non-system CA found — cannot resolve a Web TLS signing profile.");

            // Resolve the signing profile bound to that CA. SigningProfileEntity.IssuerId references
            // the CA's CertificateEntity, so we match on that. Fall back to the protocol-config default
            // for ACME if an IssuerId match doesn't turn one up.
            var webTlsSigningProfile = dbContext.SigningProfiles
                .FirstOrDefault(sp => sp.IssuerId == nonSystemCa.CertificateId);
            if (webTlsSigningProfile == null)
            {
                var acmeProtocolConfig = dbContext.CaProtocolConfigs
                    .FirstOrDefault(pc => pc.CaId == nonSystemCa.Id && pc.Protocol == "ACME");
                if (acmeProtocolConfig?.SigningProfileId != null)
                {
                    webTlsSigningProfile = dbContext.SigningProfiles
                        .FirstOrDefault(sp => sp.Id == acmeProtocolConfig.SigningProfileId);
                }
            }
            if (webTlsSigningProfile == null)
                throw new InvalidOperationException(
                    $"CA '{nonSystemCa.Name}' has no resolvable signing profile — cannot issue Web TLS certificate.");

            // Build the subject DN and SAN list from the wizard input, then validate against
            // the ACME request profile's SubjectDnRules / SanRules before issuing.
            var webTlsRequest = request.WebTlsCertificate;
            var subjectDn = WebTlsSubjectDn(webTlsRequest);

            var sansJson = JsonSerializer.Serialize(webTlsRequest.Sans ?? new List<string>());

            // RequestProfileValidationService now resolves the request profile through the
            // inheritance clamp rather than reading the raw row, so it needs the resolution
            // service. Bootstrap has no DI container, so construct it directly.
            var validationService = new RequestProfileValidationService(
                dbContext,
                new ProfileResolutionService(
                    dbContext,
                    Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance));
            var (isValid, validationError, normalizedDn) = validationService
                .ValidateAsync(webTlsRequestProfile.Id, subjectDn, sansJson)
                .GetAwaiter()
                .GetResult();
            if (!isValid)
                throw new InvalidOperationException(
                    $"Web TLS certificate inputs failed 'Web TLS (Internal)' request profile validation: {validationError}");

            // Use the normalized DN returned by the validator when available — it may have fixed
            // values applied or defaults filled in per the request profile rules.
            var effectiveSubjectDn = !string.IsNullOrWhiteSpace(normalizedDn) ? normalizedDn! : subjectDn;

            // === Store TSA signer certificate in DB ===
            BootstrapCertCreator.StoreTsaCertificate(signedTsaCert, tsaKeyPair, dbContext, signingProfile, nonCaCertProfile, caCertCaEntity);

            // === Store OCSP responder certificate in DB ===
            BootstrapCertCreator.StoreOcspResponderCertificate(signedOcspCert, ocspKeyPair, dbContext, signingProfile, nonCaCertProfile, caCertCaEntity);

            // === The Issuing CA's TSA and OCSP responder rows, and the record of its creation ===
            if (issuing != null)
            {
                BootstrapIssuingCa.StoreInfrastructureCertificates(dbContext, issuing, issuingCa!, issuingSigningProfile!, nonCaCertProfile);
                BootstrapIssuingCa.RecordCreation(issuing, issuingCa!, caCertCaEntity);
            }

            // === Build pending web TLS config for Stage 2 provisioning ===
            var pendingSubjectDn = effectiveSubjectDn;
            var pendingSans = webTlsRequest.Sans ?? new List<string>();
            var pendingValidityDays = webTlsRequest.ValidityDays;

            // === Prove the ownership rule, then write config.yaml and db.yaml ===
            BootstrapDatabaseSetup.VerifyOwnershipAsync(databases, Console.WriteLine).GetAwaiter().GetResult();
            var (appUserPassword, auditUserPassword) = (databases.App.Password, databases.Audit.Password);

            BootstrapDatabaseSetup.WriteConfigFile(configDir, rootConfig, setupDbConfig, bootstrapConfig, appUserPassword, auditUserPassword,
                pfxPassword: "", // No PFX yet — Stage 2 generates it
                httpsPort: request.Network.HttpsPort,
                httpPort: request.Network.HttpPort,
                publicDomain: request.Network.PublicDomain,
                httpsPublicPort: request.Network.HttpsPublicPort ?? request.Network.HttpsPort,
                httpPublicPort: request.Network.HttpPublicPort ?? request.Network.HttpPort,
                security: request.Security,
                network: request.Network,
                pendingSubjectDn: pendingSubjectDn,
                pendingSans: pendingSans,
                pendingValidityDays: pendingValidityDays,
                pendingKeyAlgorithm: webTlsRequest.KeyAlgorithm,
                pendingKeySize: webTlsRequest.KeySize);

            // === Write db.yaml with generated app credentials ===
            // The instances bootstrap just connected with, carrying the operator-selected TLS mode.
            var dbYamlPath = Path.Combine(configDir, "db.yaml");
            YamlDbConfigLoader.Write(dbYamlPath, new YamlDbConfigLoader.DbYamlConfig
            {
                App = new YamlDbConfigLoader.DbInstanceConfig
                {
                    Host = databases.App.Host,
                    Port = databases.App.Port,
                    Database = databases.App.Database,
                    Username = databases.App.Username,
                    Password = appUserPassword,
                    SslMode = databases.App.SslMode
                },
                Audit = new YamlDbConfigLoader.DbInstanceConfig
                {
                    Host = databases.Audit.Host,
                    Port = databases.Audit.Port,
                    Database = databases.Audit.Database,
                    Username = databases.Audit.Username,
                    Password = auditUserPassword,
                    SslMode = databases.Audit.SslMode
                }
            });

            // === Write the queued setup records into the audit trail ===
            // Keystore writes and setup decisions were queued in logs/bootstrap-audit-*.jsonl,
            // which a container replaced after setup does not keep. Setup writes them itself;
            // the file is the fallback the node replays.
            BootstrapAuditDrain.RunAsync(
                () => new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
                    .UseNpgsql(PostgresConnection.Build(databases.Audit)).Options),
                Console.Out, BootstrapAuditReplayService.PendingDirectory(AppContext.BaseDirectory)).GetAwaiter().GetResult();

            // === Copy baseline policy files ===
            SeedPolicyFiles(configDir);

            // ICF-10: Delete setup-database.yaml — root credentials are no longer needed
            // after bootstrap creates the dedicated app/audit PostgreSQL roles.
            var setupDbPath = Path.Combine(configDir, "setup-database.yaml");
            if (File.Exists(setupDbPath))
            {
                File.Delete(setupDbPath);
                Console.WriteLine("✓ setup-database.yaml deleted (root credentials no longer needed).");
            }

            // Promote the freshly-seeded whitelist rules from the DB into the live IWhitelistService snapshot.
            // Without this, the service stays on the pre-bootstrap hardcoded fallback until the next app restart.
            if (serviceProvider != null)
            {
                try
                {
                    var whitelistService = serviceProvider.GetService<IWhitelistService>();
                    if (whitelistService != null)
                    {
                        whitelistService.ReloadAsync().GetAwaiter().GetResult();
                        Console.WriteLine("✓ IWhitelistService snapshot reloaded from seeded rules.");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"(!) IWhitelistService reload failed: {ex.Message} — service will refresh on next app restart.");
                }
            }

            return new SetupResponse
            {
                Success = true,
                Message = "ModularCA setup completed successfully.",
                AdminUsername = adminUsername,
                AdminPassword = adminPassword,
                RootCaName = caCertCaEntity.Name,
                RootCaLabel = caCertCaEntity.Label,
                RootCaSha256Fingerprint = CertificateUtil.Sha256Fingerprint(signedCaCert),
                IssuingCaName = issuingCa?.Name,
                Warnings = warnings
            };
        }
        catch (PostgresLayoutRefusedException ex)
        {
            // Refused before any change. The reasons name roles, databases and the statement to
            // run, never a password, so they reach the wizard verbatim.
            Serilog.Log.Warning("Bootstrap setup refused: {Reasons}", string.Join(" ", ex.Reasons));
            return new SetupResponse { Success = false, Message = ex.Message, Warnings = warnings };
        }
        catch (BootstrapLoginRefusedException ex)
        {
            Serilog.Log.Warning(ex, "Bootstrap setup stopped: a runtime role could not log in");
            return new SetupResponse { Success = false, Message = ex.Message, Warnings = warnings };
        }
        catch (ModularCA.Shared.Errors.RequestValidationException ex)
        {
            Serilog.Log.Warning(ex, "Bootstrap setup refused [{Code}]", ex.Code);
            return new SetupResponse
            {
                Success = false,
                Message = $"Setup refused [{ex.Code}]: {ex.Message} {ex.Remediation}".TrimEnd(),
                Warnings = warnings
            };
        }
        catch (Exception ex)
        {
            // Log the full exception server-side only.
            // Do NOT include exception detail in the SetupResponse returned to the wizard —
            // the SPA renders Message verbatim and the raw exception often contains the
            // connection string (root DB password) and admin-password material. Return a
            // stable correlation id instead; operators look up the full stack in Serilog.
            var correlationId = Guid.NewGuid().ToString("N").Substring(0, 12);
            Serilog.Log.Error(ex,
                "Bootstrap setup failed (correlationId={CorrelationId})", correlationId);
            return new SetupResponse
            {
                Success = false,
                Message = $"Setup failed — check server logs (correlationId={correlationId})",
                Warnings = warnings
            };
        }
    }

    /// <summary>
    /// The Web TLS certificate's subject as text, CN, OU, O, L, ST, C, for the request profile's
    /// check and the pending configuration the first start issues from: each value given,
    /// trimmed and escaped (<see cref="SubjectDnText"/>), so the request profile check and the
    /// subject parser of the first start read back the values as typed (an organization such as
    /// "Example, Inc.", "A+B Corp" or "#1 Cleaners").
    /// </summary>
    internal static string WebTlsSubjectDn(SetupWebTlsCertificate webTls)
        => SubjectDnText.Write(BootstrapInputSections.WebTlsSubjectFields(webTls)
            .Select(f => new KeyValuePair<string, string>(f.Type, f.Value)));

    /// <summary>
    /// Maps a <see cref="SetupRequest"/> to the <see cref="YamlBootstrapLoader.BootstrapConfig"/>
    /// format expected by the existing bootstrap helper methods.
    /// Database credentials are handled separately via <see cref="YamlSetupDatabaseLoader.SetupDatabaseConfig"/>.
    /// </summary>
    private static YamlBootstrapLoader.BootstrapConfig MapToBootstrapConfig(SetupRequest request)
    {
        return new YamlBootstrapLoader.BootstrapConfig
        {
            CA = new YamlBootstrapLoader.CaConfig
            {
                Algorithm = SetupKeySizeParser.ResolveAlgorithm(request.RootCa.Algorithm, request.RootCa.KeySize),
                KeySize = SetupKeySizeParser.ParseToInt(request.RootCa.Algorithm, request.RootCa.KeySize),
                DefaultKeyFamily = request.RootCa.DefaultKeyFamily,
                PqcOnly = request.PqcOnly,
                ValidityYears = request.RootCa.ValidityYears,
                Subject = new YamlBootstrapLoader.CaSubjectConfig
                {
                    CN = request.RootCa.CommonName,
                    O = request.RootCa.Organization,
                    OU = !string.IsNullOrWhiteSpace(request.RootCa.OrganizationalUnit) ? new List<string> { request.RootCa.OrganizationalUnit } : null,
                    L = request.RootCa.Locality,
                    ST = request.RootCa.State,
                    C = request.RootCa.Country
                }
            },
            Features = new YamlBootstrapLoader.FeaturesConfig
            {
                CRL = request.Features.Crl,
                OCSP = request.Features.Ocsp,
                ACME = request.Features.Acme,
                EST = request.Features.Est,
                SCEP = request.Features.Scep,
                CMP = request.Features.Cmp,
                MSAE = request.Features.Msae
            },
            HttpsApi = new YamlBootstrapLoader.HttpsApiConfig
            {
                CN = request.WebTlsCertificate.CommonName,
                SANs = request.WebTlsCertificate.Sans,
                Port = request.Network.HttpsPort,
                ValidityDays = request.WebTlsCertificate.ValidityDays
            }
        };
    }

    /// <summary>
    /// Creates the initial admin user with the specified username and a generated password.
    /// Returns the generated password for display to the administrator. The user's password
    /// source is Local, so break-glass sign-in never depends on the directory.
    /// </summary>
    private static string CreateInitialUserWithUsername(ModularCADbContext db, string username, string? email = null)
    {
        var policy = db.PasswordPolicies.FirstOrDefault() ?? new PasswordPolicyEntity();
        var minLen = Math.Max(policy.MinLength, 16);
        string password;
        int attempts = 0;
        do
        {
            password = ModularCA.Auth.Utils.PasswordUtil.Generate(minLen);
            attempts++;
            if (attempts > 100)
                throw new InvalidOperationException("Failed to generate a password meeting policy after 100 attempts.");
        }
        while (!BootstrapProfileSeeder.MeetsPolicy(password, policy));

        var initialUser = new UserEntity
        {
            Username = username,
            Email = email ?? string.Empty,
            PasswordHash = ModularCA.Auth.Utils.PasswordUtil.HashPassword(password),
            CreatedAt = DateTime.UtcNow,
            // The generated password is delivered by printing it to the operator's terminal —
            // the only channel available during a headless bootstrap, but one that leaves the
            // secret in scrollback, screen recordings and anything that captures stdout.
            // Requiring a change on first login bounds how long that copy is worth anything.
            // AuthController answers 403 { requirePasswordChange } and the pre-JWT
            // /auth/change-password endpoint clears the flag.
            PasswordChangeOnNextLogon = true,
            // Break-glass: checked against the local hash only, never the directory.
            PasswordSource = ModularCA.Shared.Enums.PasswordSource.Local,
        };
        db.Users.Add(initialUser);
        db.SaveChanges();

        // Assign to system-super group
        var systemSuperGroup = db.CaGroups.First(g => g.Name == "system-super");
        db.CaGroupMembers.Add(new CaGroupMemberEntity
        {
            GroupId = systemSuperGroup.Id,
            UserId = initialUser.Id,
            AddedAt = DateTime.UtcNow,
        });

        // Assign to system-admin group
        var systemAdminGroup = db.CaGroups.First(g => g.Name == "system-admin");
        db.CaGroupMembers.Add(new CaGroupMemberEntity
        {
            GroupId = systemAdminGroup.Id,
            UserId = initialUser.Id,
            AddedAt = DateTime.UtcNow,
        });
        db.SaveChanges();

        // Assign to all CA-level admin groups
        var caAdminGroups = db.CaGroups
            .Where(g => g.Grants.Any(gr => gr.Capability == Shared.Authorization.Capabilities.CaManage) && !g.IsSystemGroup)
            .ToList();
        foreach (var group in caAdminGroups)
        {
            db.CaGroupMembers.Add(new CaGroupMemberEntity
            {
                GroupId = group.Id,
                UserId = initialUser.Id,
                AddedAt = DateTime.UtcNow,
            });
        }
        db.SaveChanges();

        return password;
    }

    /// <summary>
    /// Creates the initial admin user with a user-provided password (from the setup wizard). The
    /// user's password source is Local, so break-glass sign-in never depends on the directory.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the supplied password does not satisfy the password policy seeded moments
    /// earlier by <c>SeedPasswordPolicy</c>.
    /// </exception>
    private static string CreateInitialUserWithPassword(ModularCADbContext db, string username, string password, string? email = null)
    {
        // Validate against the same policy the generated-password path loops on. Without this
        // the wizard's admin password was checked NOWHERE on the server: setupui validates in
        // the browser only, and anyone can POST the setup request directly. The most privileged
        // account in the install could therefore be created with a one-character password, while
        // every subsequent password change was policy-enforced.
        var policy = db.PasswordPolicies.FirstOrDefault() ?? new PasswordPolicyEntity();
        if (!BootstrapProfileSeeder.MeetsPolicy(password, policy))
        {
            throw new InvalidOperationException(
                "The administrator password does not meet the configured password policy " +
                $"(minimum length {policy.MinLength}" +
                (policy.RequireUppercase ? ", uppercase" : string.Empty) +
                (policy.RequireLowercase ? ", lowercase" : string.Empty) +
                (policy.RequireDigit ? ", digit" : string.Empty) +
                (policy.RequireSymbol ? ", symbol" : string.Empty) +
                "). Choose a stronger password and run setup again.");
        }

        var initialUser = new UserEntity
        {
            Username = username,
            Email = email ?? string.Empty,
            PasswordHash = ModularCA.Auth.Utils.PasswordUtil.HashPassword(password),
            CreatedAt = DateTime.UtcNow,
            // Break-glass: checked against the local hash only, never the directory.
            PasswordSource = ModularCA.Shared.Enums.PasswordSource.Local,
        };
        db.Users.Add(initialUser);
        db.SaveChanges();

        // Assign to system-super group
        var systemSuperGroup = db.CaGroups.First(g => g.Name == "system-super");
        db.CaGroupMembers.Add(new CaGroupMemberEntity
        {
            GroupId = systemSuperGroup.Id,
            UserId = initialUser.Id,
            AddedAt = DateTime.UtcNow,
        });

        // Assign to system-admin group
        var systemAdminGroup = db.CaGroups.First(g => g.Name == "system-admin");
        db.CaGroupMembers.Add(new CaGroupMemberEntity
        {
            GroupId = systemAdminGroup.Id,
            UserId = initialUser.Id,
            AddedAt = DateTime.UtcNow,
        });
        db.SaveChanges();

        // Assign to all CA-level admin groups
        var caAdminGroups = db.CaGroups
            .Where(g => g.Grants.Any(gr => gr.Capability == Shared.Authorization.Capabilities.CaManage) && !g.IsSystemGroup)
            .ToList();
        foreach (var group in caAdminGroups)
        {
            db.CaGroupMembers.Add(new CaGroupMemberEntity
            {
                GroupId = group.Id,
                UserId = initialUser.Id,
                AddedAt = DateTime.UtcNow,
            });
        }
        db.SaveChanges();

        return password;
    }

    /// <summary>
    /// Copies baseline policy YAML files from .yaml.example templates if the active files don't exist yet.
    /// </summary>
    private static void SeedPolicyFiles(string configDir)
    {
        var policiesDir = Path.Combine(configDir, "policies");
        Directory.CreateDirectory(policiesDir);

        var policyFiles = new[] { "cert-profiles.yaml", "signing-profiles.yaml", "request-profiles.yaml" };
        foreach (var fileName in policyFiles)
        {
            var targetPath = Path.Combine(policiesDir, fileName);
            if (File.Exists(targetPath))
                continue;

            var examplePath = Path.Combine(policiesDir, $"{fileName}.example");
            if (!File.Exists(examplePath))
                examplePath = Path.Combine(AppContext.BaseDirectory, "config", "policies", $"{fileName}.example");

            if (File.Exists(examplePath))
                File.Copy(examplePath, targetPath);
        }
    }
}
