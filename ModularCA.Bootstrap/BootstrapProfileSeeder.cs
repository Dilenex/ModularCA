using ModularCA.Core.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using System.Text.Json;

namespace ModularCA.Bootstrap;

/// <summary>
/// Seeds certificate profiles, signing profiles, OIDs, request profiles,
/// protocol configurations, service URLs, feature flags, password policies,
/// notification preferences, and the initial superadmin user into the database.
/// </summary>
public static class BootstrapProfileSeeder
{
    /// <summary>
    /// Loads standard and extended OID seed data from the parsed YAML config into the database.
    /// Skips loading if OIDs are already present.
    /// </summary>
    public static void LoadOidsToDb(ModularCADbContext db, YamlOIDLoader.OIDSeedConfig OIDConfig)
    {
        // Reconcile each category independently rather than skipping the whole table when any row
        // exists.
        //
        // The old guard was `if (db.OIDOptions.Any()) return;`, which cannot tell a fully seeded
        // catalog from a half-seeded one. A deployment that acquired Extended rows and no Standard
        // rows — from an interrupted first run, or from a hand-written config/OIDSeed.yaml with
        // only an ExtendedKeyUsage section — was then permanently stuck: this is a first-run
        // operation, so it never ran again to finish the job.
        //
        // That failure is not quiet at issuance, which is the one mercy. IssuanceValidationService
        // resolves the profile's key usages against this table, finds nothing, and refuses rather
        // than emitting a certificate with no KeyUsage extension (which is unrestricted for every
        // usage). So the symptom is every enrollment failing with MCA-POL-000 and a message about
        // spelling — pointing at the profile, when the profile is fine and the catalog is empty.
        //
        // 20260829080000_SeedSmartCardAndKdcEkus exists because this same guard already stranded
        // two extended usages once. Fixing the guard is the general form of that migration.
        var seeded = 0;
        seeded += SeedCategory(db, "Standard", OIDConfig.OID.StandardKeyUsage);
        seeded += SeedCategory(db, "Extended", OIDConfig.OID.ExtendedKeyUsage);

        Console.WriteLine(seeded == 0
            ? "✓ OID catalog already complete."
            : $"✓ OID catalog reconciled — {seeded} entr{(seeded == 1 ? "y" : "ies")} added.");
    }

    /// <summary>
    /// Adds any entries of one category that the catalog does not already have, keyed by OID.
    /// </summary>
    /// <remarks>
    /// Keyed on OID rather than friendly name because OID is the primary key and the stable
    /// identity: an operator who renamed an entry keeps their name, and a duplicate insert is
    /// impossible rather than merely unlikely. Returns the number added so the caller can say
    /// whether it did anything, which is the difference between "already complete" and "silently
    /// did nothing" in a bootstrap log.
    /// </remarks>
    /// <param name="db">Database context.</param>
    /// <param name="category">"Standard" or "Extended", matching <c>OIDOptionEntity.KeyUsage</c>.</param>
    /// <param name="entries">Friendly name to OID, from the seed config or its built-in defaults.</param>
    private static int SeedCategory(
        ModularCADbContext db, string category, Dictionary<string, string>? entries)
    {
        if (entries == null || entries.Count == 0)
            return 0;

        var present = db.OIDOptions
            .Where(o => o.KeyUsage == category)
            .Select(o => o.OID)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var added = 0;
        foreach (var (friendlyName, oid) in entries)
        {
            if (string.IsNullOrWhiteSpace(oid) || present.Contains(oid))
                continue;

            db.OIDOptions.Add(new OIDOptionEntity
            {
                OID = oid,
                FriendlyName = friendlyName,
                IsDefaultEntry = true,
                KeyUsage = category,
            });
            added++;
        }

        // One SaveChanges for the category rather than one per row: the original saved inside the
        // loop, so an interruption partway through left exactly the half-seeded catalog this
        // method now has to repair.
        if (added > 0) db.SaveChanges();
        return added;
    }

    /// <summary>
    /// Returns the list of friendly names for the requested standard key-usage OIDs
    /// that exist in the database.
    /// </summary>
    public static List<string> SetupAllowedStandardOids(string[] allowedStandardOids, ModularCADbContext db)
    {
        // Resolves by friendly name OR OID, ignoring case and separators. This was an ordinal
        // HashSet.Contains against the catalog's FriendlyName, and its callers pass display names
        // ("Digital Signature") while the catalog stores camelCase ("digitalSignature") — zero
        // overlap, so every call returned an empty list and the root CA was issued with no
        // KeyUsage extension. See UsageCatalogResolver for the full history.
        var catalog = db.OIDOptions
            .Where(o => o.KeyUsage == "Standard")
            .Select(o => new { o.OID, o.FriendlyName })
            .ToList()
            .Select(o => ((string?)o.OID, (string?)o.FriendlyName));

        // The certificate builder parses friendly names for KeyUsage, so return those.
        var lookup = UsageCatalogResolver.BuildLookup(catalog, e => e.FriendlyName!);

        var resolved = allowedStandardOids
            .Select(u => UsageCatalogResolver.Resolve(lookup, u))
            .Where(n => n != null)
            .Select(n => n!)
            .Distinct()
            .ToList();

        WarnOnUnresolved(allowedStandardOids, lookup, "standard key usage");
        return resolved;
    }

    /// <summary>
    /// Bootstrap seeds the profiles a CA issues from, so a usage silently vanishing here is
    /// permanent for the life of the installation. Say so loudly rather than seeding an empty
    /// list — the original defect was invisible precisely because nothing complained.
    /// </summary>
    private static void WarnOnUnresolved(string[] requested, Dictionary<string, string> lookup, string kind)
    {
        var unresolved = requested
            .Where(u => UsageCatalogResolver.Resolve(lookup, u) == null)
            .ToList();
        if (unresolved.Count == 0) return;

        Console.WriteLine(
            $"(!) {kind}(s) not found in the OID catalog and omitted from the seeded profile: " +
            string.Join(", ", unresolved));
        Console.WriteLine(
            "    Check config/OIDSeed.yaml, or the built-in defaults in YamlOIDLoader if it is absent.");
    }

    /// <summary>
    /// Returns a JSON-serialized list of friendly names for the requested standard key-usage OIDs.
    /// </summary>
    public static string SetupAllowedStandardOidsJson(string[] allowedStandardOids, ModularCADbContext db)
    {
        var allowedStandard = SetupAllowedStandardOids(allowedStandardOids, db);
        var allowedStandardJson = JsonSerializer.Serialize(allowedStandard);
        return allowedStandardJson;
    }

    /// <summary>
    /// Returns the list of OID values for the requested extended key-usage OIDs
    /// that exist in the database.
    /// </summary>
    public static List<string> SetupAllowedExtendedOids(string[] allowedExtendedOids, ModularCADbContext db)
    {
        var catalog = db.OIDOptions
            .Where(o => o.KeyUsage == "Extended")
            .Select(o => new { o.OID, o.FriendlyName })
            .ToList()
            .Select(o => ((string?)o.OID, (string?)o.FriendlyName));

        // The certificate builder emits OIDs for ExtendedKeyUsage, so return those.
        var lookup = UsageCatalogResolver.BuildLookup(catalog, e => e.Oid!);

        var resolved = allowedExtendedOids
            .Select(u => UsageCatalogResolver.Resolve(lookup, u))
            .Where(o => o != null)
            .Select(o => o!)
            .Distinct()
            .ToList();

        WarnOnUnresolved(allowedExtendedOids, lookup, "extended key usage");
        return resolved;
    }

    /// <summary>
    /// Returns a JSON-serialized list of OID values for the requested extended key-usage OIDs.
    /// </summary>
    public static string SetupAllowedExtendedOidsJson(string[] allowedExtendedOids, ModularCADbContext db)
    {
        var allowedExtended = SetupAllowedExtendedOids(allowedExtendedOids, db);
        var allowedExtendedJson = JsonSerializer.Serialize(allowedExtended);
        return allowedExtendedJson;
    }

    /// <summary>
    /// Creates a certificate profile entity with allowed key algorithms, key sizes,
    /// signature algorithms, key usages, extended key usages, and validity bounds. An end-entity
    /// profile is given the seeded default validity its maximum allows
    /// (<see cref="StandardCertProfiles.SeededDefaultFor"/>).
    /// </summary>
    public static void CreateCertProfile(ModularCADbContext db, string certProfileName, string certProfileDescription,
        string[] keyUsage, string[] extendedKeyUsage, bool canBeDeleted, bool isCaProfile,
        string allowedKeyAlgorithmsJson, string allowedKeySizesJson, string allowedSignatureAlgorithmsJson,
        string validityPeriodMin, string validityPeriodMax)
    {

        if (db.CertProfiles.Any(c => c.Name == certProfileName))
        {
            throw new InvalidOperationException($"A certificate profile with the name '{certProfileName}' already exists.");
        }
        var StandardKeyOidsJson = SetupAllowedStandardOidsJson(keyUsage, db);
        var ExtendedKeyOidsJson = SetupAllowedExtendedOidsJson(extendedKeyUsage, db);
        var certProfile = new CertProfileEntity
        {
            Id = Guid.NewGuid(),
            Name = certProfileName,
            IsCaProfile = isCaProfile,
            Description = certProfileDescription,
            KeyUsages = StandardKeyOidsJson,
            ExtendedKeyUsages = ExtendedKeyOidsJson,
            AllowedKeyAlgorithms = allowedKeyAlgorithmsJson,
            AllowedKeySizes = allowedKeySizesJson,
            AllowedSignatureAlgorithms = allowedSignatureAlgorithmsJson,
            ValidityPeriodMin = validityPeriodMin,
            ValidityPeriodMax = validityPeriodMax,
            ValidityPeriodDefault = StandardCertProfiles.SeededDefaultFor(certProfileName, isCaProfile, validityPeriodMax),
            CreatedAt = DateTime.UtcNow,
            CanBeDeleted = canBeDeleted
        };
        db.CertProfiles.Add(certProfile);
        db.SaveChanges();
        Console.WriteLine($"✓ Certificate profile '{certProfile.Name}' inserted into database.");
    }

    /// <summary>
    /// Creates a signing profile entity with allowed algorithms, allowed EKUs, and an optional issuer.
    /// After creation, link to a cert profile via <see cref="LinkCertProfileToSigningProfile"/>.
    /// </summary>
    public static void CreateSigningProfile(ModularCADbContext db, string signingProfileName, string signingProfileDescription,
        CertificateEntity? issuer, string allowedAlgorithmsJson, string allowedEKUsJson)
    {
        if (db.SigningProfiles.Any(sp => sp.Name == signingProfileName))
        {
            throw new InvalidOperationException($"A signing profile with the name '{signingProfileName}' already exists.");
        }

        var signingProfile = new SigningProfileEntity
        {
            Name = signingProfileName,
            Description = signingProfileDescription,
            AllowedAlgorithms = allowedAlgorithmsJson,
            AllowedEKUs = allowedEKUsJson,
            Issuer = issuer!,
            IssuerId = issuer?.CertificateId
        };

        db.SigningProfiles.Add(signingProfile);
        db.SaveChanges();
        Console.WriteLine($"✓ Signing profile '{signingProfile.Name}' inserted into database.");
    }

    /// <summary>
    /// Inserts a row into the AllowedCertProfileSigningProfiles join table,
    /// linking a cert profile to a signing profile for authorized use.
    /// </summary>
    public static void LinkCertProfileToSigningProfile(ModularCADbContext db, CertProfileEntity certProfile, SigningProfileEntity signingProfile)
    {
        db.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity
        {
            CertProfileId = certProfile.Id,
            SigningProfileId = signingProfile.Id
        });
        db.SaveChanges();
        Console.WriteLine($"✓ Linked cert profile '{certProfile.Name}' to signing profile '{signingProfile.Name}'.");
    }

    /// <summary>
    /// Retrieves a signing profile entity by name from the database.
    /// Throws if not found.
    /// </summary>
    public static SigningProfileEntity GetSigningProfileFromDb(ModularCADbContext db, string signingProfileName)
    {
        var signingProfile = db.SigningProfiles
            .FirstOrDefault(p => p.Name == signingProfileName);
        return signingProfile ?? throw new InvalidOperationException($"Signing profile '{signingProfileName}' not found.");
    }

    /// <summary>
    /// Retrieves a certificate profile entity by name from the database.
    /// Throws if not found.
    /// </summary>
    public static CertProfileEntity GetCertProfileFromDb(ModularCADbContext db, string certProfileName)
    {
        var certProfile = db.CertProfiles
            .FirstOrDefault(p => p.Name == certProfileName);
        return certProfile ?? throw new InvalidOperationException($"Cert profile '{certProfileName}' not found.");
    }

    /// <summary>The name of the one built-in request profile for website and service TLS, ACME's.</summary>
    public const string WebTlsRequestProfileName = "Web TLS";

    /// <summary>
    /// The subject rules setup holds the names typed for the console's own TLS certificate to
    /// (<see cref="ModularCA.Core.Services.RequestProfileValidationService.ValidateAgainstRules"/>).
    /// No request profile issues that certificate, so these are not one: CN required and any
    /// hostname or IP literal, and the organization fields allowed, since your own CA vouches for
    /// them rather than a domain challenge.
    /// </summary>
    public static readonly string ConsoleWebTlsSubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
    {
        new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
        new() { Field = "O", Requirement = "Optional", MaxLength = 64 },
        new() { Field = "OU", Requirement = "Optional", MaxLength = 64 },
        new() { Field = "L", Requirement = "Optional", MaxLength = 64 },
        new() { Field = "ST", Requirement = "Optional", MaxLength = 64 },
        new() { Field = "C", Requirement = "Optional", MaxLength = 2 },
    });

    /// <summary>The SAN rules for the console's own TLS certificate (<see cref="ConsoleWebTlsSubjectDnRules"/>): DNS and IP, at least one.</summary>
    public static readonly string ConsoleWebTlsSanRules = JsonSerializer.Serialize(new
    {
        allowedTypes = new[] { "DNS", "IP" },
        required = true,
        rules = new Dictionary<string, object>
        {
            ["DNS"] = new { regex = (string?)null, maxCount = 100 },
            ["IP"] = new { regex = (string?)null, maxCount = 10 },
        }
    });

    /// <summary>
    /// The seeded request profiles' keys and the exact names each was seeded under, the current
    /// name first: Web TLS was Web Server (ACME) before 0.5.0.
    /// </summary>
    private static readonly (string Key, string[] Names)[] SeededNames =
    [
        ("WebServer", [WebTlsRequestProfileName, "Web Server (ACME)"]),
        ("EnterpriseServer", ["Enterprise Server (EST)"]),
        ("MdmDevice", ["MDM Device (SCEP)"]),
        ("EnterpriseUser", ["Enterprise User (CMP)"]),
        ("CodeSigning", ["Code Signing"]),
    ];

    /// <summary>
    /// An install's request profiles keyed as <see cref="SeedDefaultRequestProfiles"/> keys the
    /// ones it seeds: each seeded key goes to the profile with its exact current name, else its
    /// earlier name, and every other profile is keyed by its own name. The first match wins and a
    /// profile that matches nothing new is never a reason to throw: a look-alike name an operator
    /// chose is keyed by its name, and a second profile of a name already taken is left out.
    /// </summary>
    /// <param name="existing">The install's request profiles.</param>
    public static Dictionary<string, RequestProfileEntity> ExistingByKey(IReadOnlyList<RequestProfileEntity> existing)
    {
        var byKey = new Dictionary<string, RequestProfileEntity>();
        var keyed = new HashSet<RequestProfileEntity>();
        foreach (var (key, names) in SeededNames)
            foreach (var name in names)
                if (existing.FirstOrDefault(rp => rp.Name == name) is { } match)
                {
                    byKey[key] = match;
                    keyed.Add(match);
                    break;
                }
        foreach (var rp in existing)
            if (!keyed.Contains(rp))
                byKey.TryAdd(rp.Name, rp);
        return byKey;
    }

    /// <summary>
    /// Seeds the default request profiles with best-practice DN/SAN rules: Web TLS, the one
    /// website and service profile, which ACME uses; Enterprise Server (EST), MDM Device (SCEP)
    /// and Enterprise User (CMP), which their protocols use; and Code Signing. Only Code Signing
    /// requires approval: over a protocol, the protocol's own check stands in for an approver, and
    /// a request made by hand under a profile EST, SCEP or CMP uses still waits for one
    /// (<see cref="ModularCA.Core.Services.RequestProfileEnforcement.ByHandNeedsApprovalAsync"/>);
    /// Web TLS needs none either way. Returns a dictionary keyed by profile short name for protocol config assignment. With
    /// <paramref name="pqcOnly"/> the SCEP profile, MDM Device (SCEP), is not seeded: SCEP enrolls
    /// RSA keys only, and a PQC Only setup does not turn it on. Each defaults to its certificate
    /// profile (<see cref="StandardCertProfiles.DefaultForRequestProfile"/>); Enterprise Server (EST)
    /// defaults to TLS Server and Client and also allows TLS Server
    /// (<see cref="StandardCertProfiles.AlsoAllowedForRequestProfile"/>).
    /// </summary>
    public static Dictionary<string, RequestProfileEntity> SeedDefaultRequestProfiles(ModularCADbContext db, bool pqcOnly = false)
    {
        if (db.RequestProfiles.Any())
        {
            Console.WriteLine("✓ Request profiles already seeded.");
            return ExistingByKey(db.RequestProfiles.ToList());
        }

        var profiles = new Dictionary<string, RequestProfileEntity>();

        // 1. Web TLS — websites and services, over ACME or by hand. ACME cannot wait for an
        //    approver, and its domain challenge is the check, so it needs none.
        var webServer = new RequestProfileEntity
        {
            Name = WebTlsRequestProfileName,
            Description = "TLS certificates for websites and services, issued over ACME or requested by hand. The CN must be a domain name and SANs are required. Over ACME, the domain challenge is the check.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", Regex = @"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$", MaxLength = 64 },
                new() { Field = "O", Requirement = "Forbidden" },
                new() { Field = "OU", Requirement = "Forbidden" },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = new[] { "DNS", "IP" },
                required = true,
                rules = new Dictionary<string, object>
                {
                    ["DNS"] = new { regex = (string?)null, maxCount = 100 },
                    ["IP"] = new { regex = (string?)null, maxCount = 10 },
                }
            }),
            AllowedCertProfileIds = "[]",
            RequireApproval = false,
        };
        db.RequestProfiles.Add(webServer);
        profiles["WebServer"] = webServer;

        // 2. Enterprise Server (EST) — internal TLS with org fields
        var enterpriseServer = new RequestProfileEntity
        {
            Name = "Enterprise Server (EST)",
            Description = "Internal server certificates with organization fields. SANs required. Over EST, the client's authentication is the check.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
                new() { Field = "O", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "OU", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "L", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "ST", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "C", Requirement = "Optional", MaxLength = 2 },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = new[] { "DNS", "IP" },
                required = true,
                rules = new Dictionary<string, object>
                {
                    ["DNS"] = new { regex = (string?)null, maxCount = 50 },
                    ["IP"] = new { regex = (string?)null, maxCount = 10 },
                }
            }),
            AllowedCertProfileIds = "[]",
            RequireApproval = false,
        };
        db.RequestProfiles.Add(enterpriseServer);
        profiles["EnterpriseServer"] = enterpriseServer;

        // 3. MDM Device (SCEP) — locked down for mobile/IoT
        var mdmDevice = new RequestProfileEntity
        {
            Name = "MDM Device (SCEP)",
            Description = "Mobile and IoT device certificates. Organization fields fixed by policy. Over SCEP, the challenge password is the check.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
                new() { Field = "O", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "OU", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "C", Requirement = "Optional", MaxLength = 2 },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = new[] { "DNS" },
                required = false,
                rules = new Dictionary<string, object>
                {
                    ["DNS"] = new { regex = (string?)null, maxCount = 5 },
                }
            }),
            AllowedCertProfileIds = "[]",
            RequireApproval = false,
        };
        if (!pqcOnly)
        {
            db.RequestProfiles.Add(mdmDevice);
            profiles["MdmDevice"] = mdmDevice;
        }

        // 4. Enterprise User (CMP) — no approval: CMP here has no pollReq, so it refuses a profile
        //    that requires approval rather than leave a request nobody can collect
        var enterpriseUser = new RequestProfileEntity
        {
            Name = "Enterprise User (CMP)",
            Description = "User certificates for authentication and email. Over CMP, the message protection (shared secret or signature) is the check.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
                new() { Field = "O", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "OU", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "C", Requirement = "Optional", MaxLength = 2 },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = new[] { "Email" },
                required = false,
                rules = new Dictionary<string, object>
                {
                    ["Email"] = new { regex = (string?)null, maxCount = 3 },
                }
            }),
            AllowedCertProfileIds = "[]",
            RequireApproval = false,
        };
        db.RequestProfiles.Add(enterpriseUser);
        profiles["EnterpriseUser"] = enterpriseUser;

        // 5. Code Signing — strict, always reviewed
        var codeSigning = new RequestProfileEntity
        {
            Name = "Code Signing",
            Description = "Code signing certificates. No SANs. Each request waits for an approver other than the requester.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
                new() { Field = "O", Requirement = "Required", MaxLength = 64 },
                new() { Field = "C", Requirement = "Required", MaxLength = 2 },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = Array.Empty<string>(),
                required = false,
                rules = new Dictionary<string, object>()
            }),
            AllowedCertProfileIds = "[]",
            RequireApproval = true,
        };
        db.RequestProfiles.Add(codeSigning);
        profiles["CodeSigning"] = codeSigning;

        // Each seeded request profile defaults to the certificate profile made for it, and the
        // protocol configurations seeded with it take that profile (SeedProtocolConfigs), so every
        // seeded pair is one the request profile allows. With a default alone the request profile
        // allows that one profile wherever the pair is checked (console requests, tokens, protocol
        // configuration saves), while a protocol still issues under the profile its own
        // configuration names. EST also allows TLS Server, its default before TLS Server and
        // Client (StandardCertProfiles.AlsoAllowedForRequestProfile).
        foreach (var profile in profiles.Values)
        {
            if (StandardCertProfiles.DefaultForRequestProfile.TryGetValue(profile.Name, out var certProfileName))
                profile.DefaultCertProfileId = LeafProfileId(db, certProfileName);
            if (StandardCertProfiles.AlsoAllowedForRequestProfile.TryGetValue(profile.Name, out var alsoAllowed)
                && LeafProfileId(db, alsoAllowed) is Guid alsoAllowedId)
                profile.AllowedCertProfileIds = JsonSerializer.Serialize(new[] { alsoAllowedId });
        }

        db.SaveChanges();
        Console.WriteLine($"✓ {profiles.Count} default request profiles seeded ({string.Join(", ", profiles.Values.Select(p => p.Name))}).");
        return profiles;
    }

    /// <summary>The id of the end-entity certificate profile named <paramref name="name"/>, or null when there is none.</summary>
    private static Guid? LeafProfileId(ModularCADbContext db, string name)
        => db.CertProfiles.Where(c => c.Name == name && !c.IsCaProfile).Select(c => (Guid?)c.Id).FirstOrDefault();

    /// <summary>The certificate profile a PQC Only setup seeds for ML-KEM encryption certificates.</summary>
    public const string EncryptionCertProfileName = "Encryption (ML-KEM)";

    /// <summary>The request profile a PQC Only setup seeds for ML-KEM encryption keys, defaulting to <see cref="EncryptionCertProfileName"/>.</summary>
    public const string EncryptionRequestProfileName = "Encryption Key (ML-KEM)";

    /// <summary>
    /// Seeds, for a PQC Only setup, the profiles an ML-KEM encryption certificate is issued under:
    /// the certificate profile <see cref="EncryptionCertProfileName"/> (key usage keyEncipherment,
    /// extended key usage emailProtection, keys ML-KEM-768 and ML-KEM-1024, at most a year and by
    /// default 365 days), linked
    /// to <paramref name="signingProfile"/>, and the request profile
    /// <see cref="EncryptionRequestProfileName"/> that defaults to it, for the console and the API,
    /// whose requests wait for an approver other than the requester: no protocol configuration
    /// names it. Those are the usages the checks of ML-KEM issuance
    /// require (<see cref="SubjectKeyUsageRules.KeyEstablishmentProfileRefusal"/>), so the profile
    /// issues under a signing profile that lists the two sets and emailProtection. Idempotent:
    /// a profile whose name exists is left as it is.
    /// </summary>
    /// <param name="db">The bootstrap context, its OID catalog loaded.</param>
    /// <param name="signingProfile">The root's signing profile.</param>
    public static void SeedEncryptionProfiles(ModularCADbContext db, SigningProfileEntity signingProfile)
    {
        var certProfile = db.CertProfiles.FirstOrDefault(c => c.Name == EncryptionCertProfileName);
        if (certProfile == null)
        {
            certProfile = new CertProfileEntity
            {
                Name = EncryptionCertProfileName,
                Description = "Encryption certificates for ML-KEM keys (FIPS 203): key encipherment and email protection only. Issued from the console or the API.",
                IsCaProfile = false,
                KeyUsages = SetupAllowedStandardOidsJson(["Key Encipherment"], db),
                ExtendedKeyUsages = SetupAllowedExtendedOidsJson(["Email Protection"], db),
                AllowedKeyAlgorithms = JsonSerializer.Serialize(SetupAlgorithmLists.EncryptionKeys),
                AllowedKeySizes = "[]",
                AllowedSignatureAlgorithms = "[]",
                ValidityPeriodMin = StandardCertProfiles.ValidityPeriodMin,
                ValidityPeriodMax = "P1Y",
                ValidityPeriodDefault = StandardCertProfiles.SeededDefaultFor(EncryptionCertProfileName, false, "P1Y"),
                CanBeDeleted = true,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(certProfile);
            db.SaveChanges();
            LinkCertProfileToSigningProfile(db, certProfile, signingProfile);
            Console.WriteLine($"✓ Certificate profile '{certProfile.Name}' seeded.");
        }

        if (db.RequestProfiles.Any(r => r.Name == EncryptionRequestProfileName))
            return;
        db.RequestProfiles.Add(new RequestProfileEntity
        {
            Name = EncryptionRequestProfileName,
            Description = "ML-KEM encryption keys, generated by the CA or held by their holder, for the console and the API. No enrollment protocol uses it. Each request waits for an approver other than the requester.",
            SubjectDnRules = JsonSerializer.Serialize(new SubjectDnFieldRule[]
            {
                new() { Field = "CN", Requirement = "Required", MaxLength = 64 },
                new() { Field = "O", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "OU", Requirement = "Optional", MaxLength = 64 },
                new() { Field = "C", Requirement = "Optional", MaxLength = 2 },
            }),
            SanRules = JsonSerializer.Serialize(new
            {
                allowedTypes = new[] { "Email" },
                required = false,
                rules = new Dictionary<string, object>
                {
                    ["Email"] = new { regex = (string?)null, maxCount = 3 },
                }
            }),
            AllowedCertProfileIds = "[]",
            DefaultCertProfileId = certProfile.Id,
            RequireApproval = true,
        });
        db.SaveChanges();
        Console.WriteLine($"✓ Request profile '{EncryptionRequestProfileName}' seeded.");
    }

    /// <summary>
    /// Seeds per-CA protocol configuration records (ACME, EST, SCEP, CMP, MSAE, OCSP)
    /// so the multi-CA routing infrastructure works out of the box after bootstrap.
    /// <paramref name="acmeAllowPrivateAddressValidation"/> is the setup answer for a CA whose
    /// ACME clients sit on a private network: true lets its http-01 validator reach private
    /// addresses, and is written to the bootstrap audit log. A protocol that cannot run on the
    /// CA's key starts switched off, as it does on a CA created later: SCEP on a key that is not
    /// RSA (<see cref="ModularCA.Shared.Enrollment.ProtocolCompatibility"/>). A key that cannot
    /// be read switches nothing off. With <paramref name="pqcOnly"/> no SCEP row is seeded (SCEP
    /// enrolls RSA keys only) and the MSAE row starts off. With <paramref name="enrollment"/> false
    /// (a root under which setup made an Issuing CA) every row is written and only OCSP may start
    /// on, and the ACME private-address answer is not applied: the root's revocation answers keep
    /// working, and an administrator can turn its enrollment protocols on later. ACME, EST, SCEP
    /// and CMP take the certificate profile their request profile designates, its default first,
    /// when the CA can use it (<see cref="ModularCA.Core.Services.ProtocolDefaults.RequestProfileLeadAsync(ModularCADbContext, Guid, Guid, Guid?, CancellationToken)"/>),
    /// and <paramref name="certProfile"/> only when it designates none the CA can use, with a
    /// warning when it designates some, since that pair is one it does not allow; MSAE and
    /// OCSP, which have no request profile here, take <paramref name="certProfile"/>.
    /// </summary>
    public static void SeedProtocolConfigs(ModularCADbContext db, CertificateAuthorityEntity ca,
        SigningProfileEntity signingProfile, CertProfileEntity certProfile,
        Dictionary<string, RequestProfileEntity>? requestProfiles = null,
        bool acmeAllowPrivateAddressValidation = false,
        bool pqcOnly = false,
        bool enrollment = true)
    {
        acmeAllowPrivateAddressValidation &= enrollment;
        var protocols = pqcOnly
            ? new[] { "ACME", "EST", "CMP", "MSAE", "OCSP" }
            : new[] { "ACME", "EST", "SCEP", "CMP", "MSAE", "OCSP" };
        var caKeyAlgorithm = ModularCA.Shared.Enrollment.ProtocolCompatibility.KeyAlgorithmOf(
            ca.Certificate ?? (ca.CertificateId is Guid certificateId
                ? db.Certificates.FirstOrDefault(c => c.CertificateId == certificateId)
                : null));
        foreach (var protocol in protocols)
        {
            Guid? requestProfileId = null;
            var protocolCertProfile = certProfile;
            if (requestProfiles != null && RequestProfileKeyFor(protocol) is { } key && requestProfiles.TryGetValue(key, out var rp))
            {
                requestProfileId = rp.Id;
                if (ModularCA.Core.Services.ProtocolDefaults.RequestProfileLeads(protocol))
                {
                    var lead = ModularCA.Core.Services.ProtocolDefaults.RequestProfileLeadAsync(db, rp.Id, ca.Id, ca.SpaceId).GetAwaiter().GetResult();
                    if (lead.Profile != null)
                        protocolCertProfile = lead.Profile;
                    else if (lead.CannotFollow)
                        Console.WriteLine($"[WARNING] {protocol} on CA '{ca.Name}': request profile '{rp.Name}' names no certificate profile this CA can use, "
                            + $"so it was seeded with '{certProfile.Name}', which that request profile does not allow. Its requests still issue; choose an allowed profile under Protocol Config.");
                }
            }

            var config = new CaProtocolConfigEntity
            {
                CaId = ca.Id,
                Protocol = protocol,
                IsEnabled = (enrollment || protocol == "OCSP")
                    && !(pqcOnly && protocol == "MSAE")
                    && ModularCA.Shared.Enrollment.ProtocolCompatibility.RefusalForEnabling(protocol, caKeyAlgorithm) == null,
                SigningProfileId = signingProfile.Id,
                CertProfileId = protocolCertProfile.Id,
                RequestProfileId = requestProfileId,
                AcmeAllowPrivateAddressValidation = protocol == "ACME" && acmeAllowPrivateAddressValidation
            };
            db.CaProtocolConfigs.Add(config);
        }
        db.SaveChanges();
        Console.WriteLine(enrollment
            ? $"✓ Protocol configs seeded for CA '{ca.Name}' ({string.Join(", ", protocols)})."
            : $"✓ Protocol configs seeded for CA '{ca.Name}' ({string.Join(", ", protocols)}); only OCSP is on, enrollment goes to the Issuing CA.");

        if (acmeAllowPrivateAddressValidation)
        {
            BootstrapAuditLog.LogSetupDecision(
                ModularCA.Shared.Enums.AuditActionType.ProtocolConfigUpdated, "ProtocolConfig", $"{ca.Id}/ACME",
                new
                {
                    SetupChoice = "AcmeAllowPrivateAddressValidation",
                    AcmeAllowPrivateAddressValidation = true,
                    CaId = ca.Id,
                    CaName = ca.Name,
                });
            Console.WriteLine($"✓ ACME http-01 validation may reach private addresses for CA '{ca.Name}'.");
        }
    }

    /// <summary>
    /// The key in <see cref="SeedDefaultRequestProfiles"/>'s answer of the request profile a
    /// protocol is given at setup, or null for a protocol given none (MSAE, whose templates name
    /// their own, and OCSP, which issues nothing).
    /// </summary>
    public static string? RequestProfileKeyFor(string protocol) => protocol switch
    {
        "ACME" => "WebServer",
        "EST" => "EnterpriseServer",
        "SCEP" => "MdmDevice",
        "CMP" => "EnterpriseUser",
        _ => null,
    };

    /// <summary>
    /// Seeds the instance's protocol defaults for new CAs on a fresh install (the callers ask only
    /// when this setup seeded the request profiles), so a CA created
    /// later holds its protocols' requests to the same seeded request profiles setup gives the
    /// first CA (<see cref="RequestProfileKeyFor"/>). One row per protocol that has such a profile,
    /// switched on and naming no certificate profile, so a new CA's protocol takes the one its
    /// request profile designates, as the first CA's do, when that CA can use it
    /// (<see cref="ModularCA.Core.Services.ProtocolDefaults.ResolveAsync"/>). The
    /// seeded request profiles are unbound, so every CA can use them, in any space. Nothing is
    /// written when the instance already has a protocol default of its own: an install that has
    /// been set up keeps what it has, and a request profile is never given to a default that has
    /// none, since that would start refusing or holding requests that are issued today.
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="requestProfiles">The seeded request profiles.</param>
    public static void SeedProtocolDefaults(ModularCADbContext db, Dictionary<string, RequestProfileEntity> requestProfiles)
    {
        if (db.ProtocolDefaults.Any(d => d.SpaceId == null))
        {
            Console.WriteLine("✓ Protocol defaults for new CAs already set; left as they are.");
            return;
        }
        var seeded = new List<string>();
        foreach (var protocol in new[] { "ACME", "EST", "SCEP", "CMP" })
        {
            if (RequestProfileKeyFor(protocol) is not { } key || !requestProfiles.TryGetValue(key, out var profile)
                || profile.CertificateAuthorityId != null)
                continue;
            db.ProtocolDefaults.Add(new ProtocolDefaultEntity
            {
                SpaceId = null,
                Protocol = protocol,
                IsEnabled = true,
                RequestProfileId = profile.Id,
            });
            seeded.Add($"{protocol}: {profile.Name}");
        }
        db.SaveChanges();
        if (seeded.Count > 0)
            Console.WriteLine($"✓ Protocol defaults for new CAs seeded with request profiles ({string.Join(", ", seeded)}).");
    }

    /// <summary>
    /// Seeds per-CA protocol configuration records for a system-only CA with every
    /// protocol hardcoded <c>IsEnabled=false</c>. This is
    /// a belt-and-suspenders layer alongside <see cref="ModularCA.API.Middleware.ReservedCaLabelGuardMiddleware"/>:
    /// even if the reserved-label guard is ever removed or bypassed, the per-CA
    /// enablement check still refuses every enrollment request for the system CA.
    /// No signing / cert / request profiles are attached — these configs are not
    /// intended to be flipped on via the admin API (which also refuses the label).
    /// </summary>
    public static void SeedSystemCaProtocolConfigs(ModularCADbContext db, CertificateAuthorityEntity systemCa)
    {
        var protocols = new[] { "ACME", "EST", "SCEP", "CMP", "MSAE", "OCSP" };
        foreach (var protocol in protocols)
        {
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                CaId = systemCa.Id,
                Protocol = protocol,
                IsEnabled = false,
            });
        }
        db.SaveChanges();
        Console.WriteLine($"✓ Protocol configs seeded DISABLED for system CA '{systemCa.Name}' — protocols are off by design.");
    }

    /// <summary>
    /// Seeds CaServiceUrls for a CA. The <paramref name="publicBaseUrl"/> is persisted on the row;
    /// <c>CaServiceUrlService.ResolveForCaAsync</c> auto-generates
    /// <c>{base}/crl/{label}</c>, <c>{base}/ocsp</c>, and <c>{base}/ca/{label}</c> at cert-build
    /// time. Operators edit the base URL via <c>AdminCaServiceUrlController</c> later. URLs are
    /// expected to be HTTP (not HTTPS) so clients can fetch CRLs and OCSP responses without the
    /// chicken-and-egg TLS validation problem.
    /// </summary>
    public static void SeedCaServiceUrls(ModularCADbContext db, CertificateEntity caCertEntity, string publicBaseUrl, string caLabel)
    {
        if (db.CaServiceUrls.Any(s => s.CaCertificateId == caCertEntity.CertificateId))
            return;

        var baseUrl = publicBaseUrl.TrimEnd('/');

        db.CaServiceUrls.Add(new CaServiceUrlEntity
        {
            CaCertificateId = caCertEntity.CertificateId,
            PublicBaseUrl = baseUrl,
        });
        db.SaveChanges();
        Console.WriteLine($"✓ Service URLs seeded for CA '{caCertEntity.SubjectDN}' (base={baseUrl}, CDP/OCSP/AIA auto-generated at build time)");
    }

    /// <summary>
    /// Adds a list of feature flag entities to the database, skipping any that already exist.
    /// </summary>
    public static void AddFeatureFlagsToDb(ModularCADbContext db, List<FeatureFlagEntity> featureFlagEntry)
    {
        foreach (var flag in featureFlagEntry)
        {
            if (!db.FeatureFlags.Any(f => f.Name == flag.Name))
                db.FeatureFlags.Add(flag);
            db.SaveChanges();
            Console.WriteLine($"✓ Feature flag '{flag.Name}' added to database.");
        }
    }

    /// <summary>
    /// Seeds the built-in IP access rules on first bootstrap: the System catch-all, named
    /// <c>Default</c>; Setup, Api, Admin, Auth and Public; and the OCSP, CRL and CA certificate
    /// rules for every CA. Each description is one plain sentence; the console lists the paths a
    /// rule covers in its details. System / Setup / Api / Admin use
    /// <see cref="WhitelistDefaults.InternalOnlyCidrs"/> (RFC1918 + loopback + IPv6
    /// unique/link-local), matching the pre-bootstrap hardcoded fallback byte-for-byte.
    /// Auth defaults to <see cref="WhitelistDefaults.AllAddressesCidrs"/> so remote
    /// admin login works out of the box — the Admin rule still gates the admin API
    /// and SPA, so a public deployment can't reach /admin or /api/v1/admin even if
    /// Auth is fully open.
    /// <para>
    /// All rows are flagged <c>IsSystemDefault = true</c>; the admin API refuses to
    /// delete them but allows their CIDRs and enabled flag to be edited. Idempotent
    /// via <c>db.Whitelists.Any()</c>.
    /// </para>
    /// </summary>
    public static void SeedWhitelists(ModularCADbContext db)
    {
        if (db.Whitelists.Any())
        {
            Console.WriteLine("(i) Whitelists already seeded — skipping.");
            return;
        }

        var now = DateTime.UtcNow;
        var rows = new[]
        {
            new WhitelistEntity
            {
                Name = "Default",
                Description = "Decides every request that no more specific rule covers.",
                Scope = WhitelistScope.System,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "Setup Wizard",
                Description = "Who can reach the setup wizard.",
                Scope = WhitelistScope.Setup,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "Direct API Protocol Routes",
                Description = "Who can use the long protocol addresses; clients normally use the short ones.",
                Scope = WhitelistScope.Api,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "Admin Surface",
                Description = "Who can reach the admin console and its API.",
                Scope = WhitelistScope.Admin,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.InternalOnlyCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "Auth Endpoints",
                Description = "Who can sign in; the admin console keeps its own rule.",
                Scope = WhitelistScope.Auth,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            // ── Global per-protocol baseline ────────────────────────────
            // These three cover the PKI-universal "must be public" endpoints
            // — relying parties can't validate certs without OCSP/CRL, and
            // clients can't build chains without the CA cert download. Seeded
            // at Protocol scope with CaId=null so they apply across every CA
            // without operators having to enumerate rules per-CA. Enrollment
            // protocols (ACME/EST/SCEP/CMP) and TSA remain unseeded — those
            // are deployment-specific and operators open them explicitly.
            new WhitelistEntity
            {
                Name = "Public Portal",
                Description = "Who can reach the public portal, where relying parties fetch CA certificates.",
                Scope = WhitelistScope.Public,
                CertificateAuthorityId = null,
                Protocol = null,
                CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "OCSP (global)",
                Description = "Who can check certificate status with every CA's OCSP responder.",
                Scope = WhitelistScope.Protocol,
                CertificateAuthorityId = null,
                Protocol = "OCSP",
                CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "CRL (global)",
                Description = "Who can download every CA's CRL.",
                Scope = WhitelistScope.Protocol,
                CertificateAuthorityId = null,
                Protocol = "CRL",
                CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
            new WhitelistEntity
            {
                Name = "CA cert download (global)",
                Description = "Who can download every CA's certificate, which clients need to build chains.",
                Scope = WhitelistScope.Protocol,
                CertificateAuthorityId = null,
                Protocol = "CA",
                CidrList = WhitelistDefaults.AllAddressesCidrs.ToList(),
                IsEnabled = true,
                IsSystemDefault = true,
                CreatedAt = now,
                UpdatedAt = now,
            },
        };

        db.Whitelists.AddRange(rows);
        db.SaveChanges();
        Console.WriteLine("✓ IP access rules seeded (Default, Setup, Api, Admin, Auth, Public + OCSP/CRL/CA global — 9 built-in rules).");
    }

    /// <summary>
    /// Seeds the default password policy into the database if none exists.
    /// </summary>
    public static void SeedPasswordPolicy(ModularCADbContext db)
    {
        if (db.PasswordPolicies.Any()) return;
        db.PasswordPolicies.Add(new PasswordPolicyEntity());
        db.SaveChanges();
        Console.WriteLine("✓ Default password policy created.");
    }

    /// <summary>
    /// Seeds the default runtime security policy (session/lockout, MFA, OCSP) if none exists.
    /// Setup-wizard values (<paramref name="maxFailedLoginAttempts"/>, <paramref name="lockoutMinutes"/>)
    /// override the entity defaults when provided, so operator choices from the wizard land in DB
    /// rather than config.yaml (where they used to silently vanish after the yaml migration).
    /// </summary>
    public static void SeedSecurityPolicy(
        ModularCADbContext db,
        int? maxFailedLoginAttempts = null,
        int? lockoutMinutes = null)
    {
        if (db.SecurityPolicies.Any()) return;
        var entity = new SecurityPolicyEntity();
        if (maxFailedLoginAttempts is int mfa && mfa >= 1) entity.MaxFailedLoginAttempts = mfa;
        if (lockoutMinutes is int lm && lm >= 0) entity.LockoutMinutes = lm;
        db.SecurityPolicies.Add(entity);
        db.SaveChanges();
        Console.WriteLine($"✓ Default security policy created (MaxFailedLoginAttempts={entity.MaxFailedLoginAttempts}, LockoutMinutes={entity.LockoutMinutes}).");
    }

    /// <summary>
    /// Seeds the default LDAP publisher policy (master gate + tunables) if none exists.
    /// </summary>
    public static void SeedLdapPublisherPolicy(ModularCADbContext db)
    {
        if (db.LdapPublisherPolicies.Any()) return;
        db.LdapPublisherPolicies.Add(new LdapPublisherPolicyEntity());
        db.SaveChanges();
        Console.WriteLine("✓ Default LDAP publisher policy created.");
    }

    /// <summary>
    /// Seeds default per-protocol rate-limit rows if none exist. Covers every
    /// enrollment / revocation / timestamping protocol with sensible per-IP per-minute
    /// defaults. The middleware falls back to its own built-in defaults for protocols
    /// not listed here (CRL/CA/HEALTH/short-URL variants) and for rows an operator
    /// may later DELETE via the admin API.
    /// </summary>
    public static void SeedProtocolRateLimits(ModularCADbContext db)
    {
        if (db.ProtocolRateLimits.Any()) return;
        db.ProtocolRateLimits.AddRange(
            // Enrollment protocols — moderate throughput.
            new ProtocolRateLimitEntity { Protocol = "EST", MaxRequests = 100, WindowMinutes = 1 },
            new ProtocolRateLimitEntity { Protocol = "SCEP", MaxRequests = 50, WindowMinutes = 1 },
            new ProtocolRateLimitEntity { Protocol = "CMP", MaxRequests = 100, WindowMinutes = 1 },
            new ProtocolRateLimitEntity { Protocol = "ACME", MaxRequests = 200, WindowMinutes = 1 },
            // OCSP is queried continuously by relying parties — looser cap.
            new ProtocolRateLimitEntity { Protocol = "OCSP", MaxRequests = 1000, WindowMinutes = 1 },
            // RFC 3161 timestamping.
            new ProtocolRateLimitEntity { Protocol = "TSA", MaxRequests = 500, WindowMinutes = 1 });
        db.SaveChanges();
        Console.WriteLine("✓ Default protocol rate limits created (EST/SCEP/CMP/ACME/OCSP/TSA).");
    }

    /// <summary>
    /// Seeds a notification preference row for each event the notification page lists
    /// (<see cref="ModularCA.Core.Services.NotificationEvents.All"/>), with its default e-mail
    /// switch. Idempotent: an event that already has a row keeps it as it is.
    /// </summary>
    public static void SeedNotificationPreferences(ModularCADbContext db)
    {
        var existing = db.NotificationPreferences.Select(p => p.EventType).ToHashSet(StringComparer.Ordinal);
        var prefs = ModularCA.Core.Services.NotificationEvents.All
            .Where(e => !existing.Contains(e.EventType))
            .Select(e => new NotificationPreferenceEntity { EventType = e.EventType, Enabled = e.DefaultEnabled, Description = e.Description })
            .ToList();
        if (prefs.Count == 0) return;

        db.NotificationPreferences.AddRange(prefs);
        db.SaveChanges();
        Console.WriteLine($"✓ {prefs.Count} notification preferences seeded.");
    }

    /// <summary>
    /// Seeds the purpose-specific end-entity certificate profiles
    /// (<see cref="StandardCertProfiles"/>: TLS server, TLS server and client, device client, user
    /// authentication and email, code signing) and links each to <paramref name="signingProfile"/>.
    /// Each gets the seeded default validity its maximum allows (<see cref="StandardCertProfiles.SeededDefaultFor"/>).
    /// Idempotent: a profile whose name exists is left as it is. An install that predates these
    /// gets them from migrations <c>StandardCertProfiles</c> and <c>TlsServerAndClientAndDefaultValidity</c>,
    /// with no default validity. Each allows the keys of
    /// <see cref="KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms"/>, with SLH-DSA-SHA2-128F as
    /// the one SLH-DSA set, and the signatures those keys sign their requests with
    /// (<see cref="SetupAlgorithmLists.EndEntitySignatures"/>); a CA of any key issues under them,
    /// since the list is checked against the request's own signature. With
    /// <paramref name="lists"/>, the end-entity keys, sizes and signatures it gives (a PQC Only
    /// setup's, <see cref="SetupAlgorithmLists.PqcOnly"/>).
    /// </summary>
    public static void SeedStandardCertProfiles(ModularCADbContext db, SigningProfileEntity signingProfile, SetupAlgorithmLists? lists = null)
    {
        lists ??= SetupAlgorithmLists.Classical;
        var keyAlgorithms = JsonSerializer.Serialize(lists.EndEntityKeys);
        var keySizes = JsonSerializer.Serialize(lists.EndEntityKeySizes);
        var sigAlgorithms = JsonSerializer.Serialize(lists.EndEntitySignatures);

        foreach (var standard in StandardCertProfiles.All)
        {
            if (db.CertProfiles.Any(c => c.Name == standard.Name))
                continue;
            var profile = new CertProfileEntity
            {
                Name = standard.Name,
                Description = standard.Description,
                IsCaProfile = false,
                KeyUsages = SetupAllowedStandardOidsJson(standard.KeyUsages, db),
                ExtendedKeyUsages = SetupAllowedExtendedOidsJson(standard.ExtendedKeyUsages, db),
                AllowedKeyAlgorithms = keyAlgorithms,
                AllowedKeySizes = keySizes,
                AllowedSignatureAlgorithms = sigAlgorithms,
                ValidityPeriodMin = StandardCertProfiles.ValidityPeriodMin,
                ValidityPeriodMax = standard.ValidityPeriodMax,
                ValidityPeriodDefault = StandardCertProfiles.SeededDefaultFor(standard.Name, false, standard.ValidityPeriodMax),
                CanBeDeleted = true,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(profile);
            db.SaveChanges();
            LinkCertProfileToSigningProfile(db, profile, signingProfile);
            Console.WriteLine($"✓ Certificate profile '{profile.Name}' seeded.");
        }
    }

    /// <summary>
    /// Seeds system-wide certificate profiles for infrastructure certs (TSA signer, OCSP responder).
    /// These profiles enforce EKU, key algorithm, and validity constraints on auto-generated infra certs.
    /// Idempotent — skips profiles that already exist, so one made by an earlier version keeps the
    /// lists it has. New ones take <see cref="KeyAlgorithmPolicy.SeededKeyAlgorithms"/>, or with
    /// <paramref name="lists"/> its CA lists, and for the Web TLS profile its Web TLS lists
    /// (a PQC Only setup's keep RSA and ECDSA for the console certificate, <see cref="SetupAlgorithmLists"/>).
    /// </summary>
    public static void SeedInfrastructureCertProfiles(ModularCADbContext db, SetupAlgorithmLists? lists = null)
    {
        lists ??= SetupAlgorithmLists.Classical;
        var keyAlgorithms = JsonSerializer.Serialize(lists.CaKeys);
        var keySizes = JsonSerializer.Serialize(lists.CaKeySizes);
        var sigAlgorithms = JsonSerializer.Serialize(lists.Signatures);

        // TSA Certificate Profile
        if (!db.CertProfiles.Any(c => c.Name == "TSA Certificate Profile"))
        {
            var tsaKeyUsages = SetupAllowedStandardOidsJson(new[] { "Digital Signature" }, db);
            var tsaEkus = SetupAllowedExtendedOidsJson(new[] { "Time Stamping" }, db);
            var tsaProfile = new CertProfileEntity
            {
                Name = "TSA Certificate Profile",
                Description = "Profile for TSA signer certificates (RFC 3161). EKU marked critical.",
                IsCaProfile = false,
                KeyUsages = tsaKeyUsages,
                ExtendedKeyUsages = tsaEkus,
                AllowedKeyAlgorithms = keyAlgorithms,
                AllowedKeySizes = keySizes,
                AllowedSignatureAlgorithms = sigAlgorithms,
                ValidityPeriodMin = "P1D",
                ValidityPeriodMax = "P10Y",
                CanBeDeleted = false,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(tsaProfile);
            db.SaveChanges();
            Console.WriteLine($"✓ Certificate profile '{tsaProfile.Name}' seeded.");
        }

        // OCSP Responder Certificate Profile
        if (!db.CertProfiles.Any(c => c.Name == "OCSP Responder Certificate Profile"))
        {
            var ocspKeyUsages = SetupAllowedStandardOidsJson(new[] { "Digital Signature" }, db);
            var ocspEkus = SetupAllowedExtendedOidsJson(new[] { "OCSP Signer" }, db);
            var ocspProfile = new CertProfileEntity
            {
                Name = "OCSP Responder Certificate Profile",
                Description = "Profile for delegated OCSP responder certificates (RFC 6960). Auto-adds id-pkix-ocsp-nocheck.",
                IsCaProfile = false,
                KeyUsages = ocspKeyUsages,
                ExtendedKeyUsages = ocspEkus,
                AllowedKeyAlgorithms = keyAlgorithms,
                AllowedKeySizes = keySizes,
                AllowedSignatureAlgorithms = sigAlgorithms,
                ValidityPeriodMin = "P1D",
                ValidityPeriodMax = "P10Y",
                CanBeDeleted = false,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(ocspProfile);
            db.SaveChanges();
            Console.WriteLine($"✓ Certificate profile '{ocspProfile.Name}' seeded.");
        }

        // CMP Signer Certificate Profile.
        //
        // RFC 4210 section 5.1.3.3 signature protection needs a signer with the digitalSignature
        // key usage and no particular EKU. The CA certificate cannot serve: its key usage is
        // keyCertSign and cRLSign, and OpenSSL refuses it as a message signer. Existing installs
        // get this profile on first use from CaCreationService.EnsureCmpSignerProfileAsync, which
        // creates the same row; keep the two in step.
        if (!db.CertProfiles.Any(c => c.Name == "CMP Signer Certificate Profile"))
        {
            var cmpKeyUsages = SetupAllowedStandardOidsJson(new[] { "Digital Signature" }, db);
            var cmpProfile = new CertProfileEntity
            {
                Name = "CMP Signer Certificate Profile",
                Description = "Profile for dedicated CMP message-signing certificates (RFC 4210 section 5.1.3.3). digitalSignature only; no EKU.",
                IsCaProfile = false,
                KeyUsages = cmpKeyUsages,
                ExtendedKeyUsages = "[]",
                AllowedKeyAlgorithms = keyAlgorithms,
                AllowedKeySizes = keySizes,
                AllowedSignatureAlgorithms = sigAlgorithms,
                ValidityPeriodMin = "P1D",
                ValidityPeriodMax = "P10Y",
                CanBeDeleted = false,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(cmpProfile);
            db.SaveChanges();
            Console.WriteLine($"✓ Certificate profile '{cmpProfile.Name}' seeded.");
        }

        // Web TLS Certificate Profile
        if (!db.CertProfiles.Any(c => c.Name == "Web TLS Certificate Profile"))
        {
            var tlsKeyUsages = SetupAllowedStandardOidsJson(new[] { "Digital Signature", "Key Encipherment" }, db);
            var tlsEkus = SetupAllowedExtendedOidsJson(new[] { "Server Authentication" }, db);
            var tlsProfile = new CertProfileEntity
            {
                Name = "Web TLS Certificate Profile",
                Description = "Profile for the management UI/API TLS certificate. CA/B Forum BR max 397 days.",
                IsCaProfile = false,
                KeyUsages = tlsKeyUsages,
                ExtendedKeyUsages = tlsEkus,
                AllowedKeyAlgorithms = JsonSerializer.Serialize(lists.WebTlsKeys),
                AllowedKeySizes = JsonSerializer.Serialize(lists.WebTlsKeySizes),
                AllowedSignatureAlgorithms = JsonSerializer.Serialize(lists.WebTlsSignatures),
                ValidityPeriodMin = "P30D",
                ValidityPeriodMax = "P397D",
                // TlsRenewalJob renews the console's certificate on its own: no expiry warning.
                ExpiryNeverWarn = true,
                CanBeDeleted = false,
                CreatedAt = DateTime.UtcNow,
            };
            db.CertProfiles.Add(tlsProfile);
            db.SaveChanges();
            Console.WriteLine($"✓ Certificate profile '{tlsProfile.Name}' seeded.");
        }
    }

    /// <summary>
    /// Seeds the four built-in roles (Administrator, Operator, Auditor, Requester) if they don't exist.
    /// Must be called before any group or user role assignments are created.
    /// </summary>
    public static void SeedBuiltInRoles(ModularCADbContext db)
    {
        var templates = new[]
        {
            ("Administrator", "Full system and CA management access", Capabilities.AdministratorTemplate),
            ("Operator", "Approves, issues and revokes certificates, and approves CA key ceremonies", Capabilities.OperatorTemplate),
            ("Auditor", "Read-only access to certificates, profiles, and audit logs", Capabilities.AuditorTemplate),
            ("Requester", "Certificate request and view access", Capabilities.RequesterTemplate),
        };

        var created = 0;
        foreach (var (name, description, caps) in templates)
        {
            if (db.Roles.Any(r => r.Name == name && r.IsBuiltIn))
                continue;

            var role = new RoleEntity
            {
                Name = name,
                Description = description,
                IsBuiltIn = true,
                SpaceId = null, // system-wide
            };
            db.Roles.Add(role);
            db.SaveChanges();

            foreach (var cap in caps)
            {
                db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = cap });
            }
            db.SaveChanges();
            created++;
        }
        if (created > 0)
            Console.WriteLine($"✓ {created} built-in role(s) seeded.");
    }

    /// <summary>
    /// Assigns a built-in role to a group. Creates both a RoleAssignment and direct
    /// CapabilityGrant rows (for backward compatibility with existing queries).
    /// Delegates to <see cref="RoleAssignmentHelper.AssignBuiltInRoleToGroup"/> in
    /// ModularCA.Database so the same logic is available to Core services without a
    /// circular project reference.
    /// </summary>
    public static void AssignBuiltInRoleToGroup(ModularCADbContext db, CaGroupEntity group, string templateName)
        => RoleAssignmentHelper.AssignBuiltInRoleToGroup(db, group, templateName);

    /// <summary>
    /// Creates the four system-wide authorization groups (system-super, system-admin, system-operator, system-auditor).
    /// Must be called before any users are created. System groups are instance groups: they
    /// have no space.
    /// </summary>
    /// <param name="db">The bootstrap database context.</param>
    public static void CreateSystemGroups(ModularCADbContext db)
    {
        // Tuple: (name, displayName, templateName, isTierSuper). Only system-super carries
        // the super-tier flag; every other system group is a regular system tier (admin /
        // operator / auditor) distinguished by IsSystemGroup && !IsSystemTierSuper.
        var systemGroups = new[]
        {
            ("system-super", "System Super Admin", "Administrator", true),
            ("system-admin", "System Admin", "Administrator", false),
            ("system-operator", "System Operator", "Operator", false),
            ("system-auditor", "System Auditor", "Auditor", false),
        };

        var created = 0;
        foreach (var (name, displayName, templateName, isTierSuper) in systemGroups)
        {
            if (db.CaGroups.Any(g => g.Name == name))
                continue;

            var group = new CaGroupEntity
            {
                Name = name,
                DisplayName = displayName,
                TemplateName = templateName,
                IsSystemGroup = true,
                IsSystemTierSuper = isTierSuper,
                IsAutoGenerated = true,
                SpaceId = null,
            };
            db.CaGroups.Add(group);
            db.SaveChanges();

            AssignBuiltInRoleToGroup(db, group, templateName);
            created++;
        }
        Console.WriteLine($"✓ System groups created ({created} new, {systemGroups.Length - created} existing).");
    }

    /// <summary>
    /// Creates the four CA-scoped authorization groups (admin, operator, auditor, user) for the given CA.
    /// Must be called after the CA entity and its space are created in the database.
    /// Groups inherit the CA's space ID; an instance CA's (null) groups are prefixed <c>system_</c>,
    /// the names they had under the system tenant before 0.4.0, so fresh and upgraded installs match.
    /// </summary>
    /// <param name="db">The bootstrap database context.</param>
    /// <param name="caEntity">The certificate authority entity to create groups for.</param>
    /// <param name="spaceId">The space ID to assign to each CA-scoped group, or null for an instance CA.</param>
    public static void CreateCaGroups(ModularCADbContext db, CertificateAuthorityEntity caEntity, Guid? spaceId)
    {
        var caLabel = caEntity.Label ?? caEntity.Name.ToLowerInvariant().Replace(' ', '-');
        var caName = caEntity.Name;

        if (db.CaGroups.Any(g => g.CertificateAuthorityId == caEntity.Id))
        {
            Console.WriteLine($"✓ CA groups already exist for '{caName}'.");
            return;
        }

        var templateRoles = new[]
        {
            ("Administrator", "admin", "Admin"),
            ("Operator", "operator", "Operator"),
            ("Auditor", "auditor", "Auditor"),
            ("Requester", "user", "User")
        };

        // Namespace the group names with the space slug so two spaces with
        // the same CA label can't collide on the CaGroups.Name unique index. Without this,
        // two "default" CAs in separate spaces would both want to create "default-admin".
        var spaceSlug = "system";
        if (spaceId is Guid tid)
        {
            var space = db.Spaces.FirstOrDefault(t => t.Id == tid)
                ?? throw new InvalidOperationException($"Space '{tid}' not found — cannot create CA groups.");
            spaceSlug = space.Slug;
        }

        var created = new List<string>();
        foreach (var (templateName, suffix, displaySuffix) in templateRoles)
        {
            // Group-name format is `{spaceSlug}_{caLabel}_{role}`.
            // Underscore separators between the three segments make the boundaries
            // unambiguous even when spaceSlug or caLabel contains hyphens of their own
            // (e.g. `modularca_modularca-root-cert-1_admin` is clearly space=modularca,
            // CA=modularca-root-cert-1, role=admin).
            var groupName = $"{spaceSlug}_{caLabel}_{suffix}";
            // Fail LOUDLY on collision. A leftover group from a previous failed
            // bootstrap (or a manual insert) must not silently grant access to the new CA.
            // The caller is expected to run --reset or resolve the conflict manually.
            var existing = db.CaGroups.FirstOrDefault(g => g.Name == groupName);
            if (existing != null)
            {
                if (existing.CertificateAuthorityId != caEntity.Id)
                {
                    throw new InvalidOperationException(
                        $"Group '{groupName}' already exists but is bound to a different CA " +
                        $"(existing CAId={existing.CertificateAuthorityId}, new CAId={caEntity.Id}). " +
                        "Refusing to bootstrap with a partial auth-group set — run --reset or delete the stale group.");
                }
                // Same CA — this is a re-run idempotency case, continue.
                continue;
            }

            var group = new CaGroupEntity
            {
                Name = groupName,
                DisplayName = $"{caName} {displaySuffix}",
                CertificateAuthorityId = caEntity.Id,
                TemplateName = templateName,
                IsSystemGroup = false,
                IsAutoGenerated = true,
                SpaceId = spaceId,
            };
            db.CaGroups.Add(group);
            db.SaveChanges();

            AssignBuiltInRoleToGroup(db, group, templateName);
            created.Add(groupName);
        }
        if (created.Count > 0)
        {
            db.SaveChanges();
            Console.WriteLine($"✓ CA groups created for '{caName}' ({string.Join(", ", created)}).");
        }
        else
        {
            Console.WriteLine($"✓ CA groups for '{caName}' already covered by existing groups.");
        }
    }

    /// <summary>The name of the seeded user certificate profile that permits no forwarding.</summary>
    public const string SshUserCertStandardName = "SSH User Cert - Standard";

    /// <summary>The name of the seeded user certificate profile that adds agent and port forwarding.</summary>
    public const string SshUserCertForwardingName = "SSH User Cert - Forwarding";

    /// <summary>The name of the seeded request profile for user certificates.</summary>
    public const string SshUserRequestDefaultName = "SSH User Request - Default";

    /// <summary>
    /// Seeds the default SSH certificate and request profiles on an install that has no SSH
    /// certificate profile; an install that has one is left exactly as it is. The lifetimes
    /// follow one rule (<c>docs/architecture/ssh-defaults.md</c>): the key holds the hard
    /// ceiling, the request profile the everyday number, and the signing and certificate
    /// profiles in between are left at the ceiling.
    /// </summary>
    /// <remarks>
    /// Two user certificate profiles of 24 hours, both taking any valid login name
    /// (<see cref="SshLoginNameRules.Pattern"/>) and at most three: Standard allows
    /// <c>permit-pty</c> and <c>permit-user-rc</c>; Forwarding allows the five <c>permit-*</c>
    /// extensions and requires agent and port forwarding. One host certificate profile of 8760
    /// hours. A user request profile of 12 hours over Standard only, and a host request profile
    /// of 8760 hours. Forwarding is attached to no request profile: an administrator adds it
    /// where forwarding is wanted. Signing profiles are created with each SSH CA key. Each of
    /// the five carries its certificate type (<see cref="SshProfileCertificateType"/>): the user
    /// profiles <c>user</c>, the host profiles <c>host</c>.
    /// </remarks>
    public static void SeedDefaultSshProfiles(ModularCADbContext db)
    {
        if (db.SshCertProfiles.Any())
        {
            Console.WriteLine("✓ SSH CA profiles already seeded.");
            return;
        }

        var readable = new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        var loginNames = JsonSerializer.Serialize(new[] { SshLoginNameRules.Pattern }, readable);

        var userCertProfile = new SshCertProfileEntity
        {
            Name = SshUserCertStandardName,
            Description = "Standard user certificate profile. Any valid login name, a terminal, no forwarding.",
            AllowedPrincipalPatterns = loginNames,
            MaxPrincipals = 3,
            AllowedExtensions = "[\"permit-pty\",\"permit-user-rc\"]",
            RequiredExtensions = "[]",
            MaxValidityHours = 24,
            CertificateType = SshProfileCertificateType.User,
        };
        db.SshCertProfiles.Add(userCertProfile);

        db.SshCertProfiles.Add(new SshCertProfileEntity
        {
            Name = SshUserCertForwardingName,
            Description = "As Standard, with agent and port forwarding on every certificate. Not attached to a request profile: add it where forwarding is wanted.",
            AllowedPrincipalPatterns = loginNames,
            MaxPrincipals = 3,
            AllowedExtensions = "[\"permit-pty\",\"permit-agent-forwarding\",\"permit-port-forwarding\",\"permit-X11-forwarding\",\"permit-user-rc\"]",
            RequiredExtensions = "[\"permit-port-forwarding\",\"permit-agent-forwarding\"]",
            MaxValidityHours = 24,
            CertificateType = SshProfileCertificateType.User,
        });

        var hostCertProfile = new SshCertProfileEntity
        {
            Name = "SSH Host Cert - Standard",
            Description = "Standard host certificate profile. Allows FQDN principals.",
            AllowedPrincipalPatterns = "[\"^[a-z0-9][a-z0-9.-]+$\"]", // hostname/FQDN pattern
            MaxPrincipals = 10,
            AllowedExtensions = "[]",
            RequiredExtensions = "[]",
            MaxValidityHours = 8760,
            CertificateType = SshProfileCertificateType.Host,
        };
        db.SshCertProfiles.Add(hostCertProfile);

        var userRequestProfile = new SshRequestProfileEntity
        {
            Name = SshUserRequestDefaultName,
            Description = "Default request profile for SSH user certificates. No approval required.",
            RequireApproval = false,
            MaxValidityHours = 12,
            CertificateType = SshProfileCertificateType.User,
        };
        db.SshRequestProfiles.Add(userRequestProfile);

        var hostRequestProfile = new SshRequestProfileEntity
        {
            Name = "SSH Host Request - Default",
            Description = "Default request profile for SSH host certificates. No approval required.",
            RequireApproval = false,
            MaxValidityHours = 8760, // 1 year
            CertificateType = SshProfileCertificateType.Host,
        };
        db.SshRequestProfiles.Add(hostRequestProfile);
        db.SaveChanges();

        userRequestProfile.AllowedSshCertProfileIds = JsonSerializer.Serialize(new[] { userCertProfile.Id });
        hostRequestProfile.AllowedSshCertProfileIds = JsonSerializer.Serialize(new[] { hostCertProfile.Id });
        db.SaveChanges();

        Console.WriteLine("✓ Default SSH CA profiles seeded (3 cert, 2 request). Signing profiles are created with SSH CA keys.");
    }

    /// <summary>The first administrator's username on a headless bootstrap.</summary>
    public const string InitialUsername = "superadmin";

    /// <summary>
    /// Creates the initial superadmin user and hands it over without a secret reaching standard
    /// output, which under systemd or Podman is the journal. Two ways:
    /// <list type="bullet">
    /// <item>With <c>Administration.ClaimTokenSha256</c> in bootstrap.yaml, the account has no
    /// usable password and a one-time claim is recorded (expiring after
    /// <c>ClaimTokenLifetimeHours</c>, seven days by default); whoever holds the token sets the
    /// password at the console's claim page. Only that the account waits to be claimed, and until
    /// when, is printed. A leftover <c>initial-admin-password</c> file is deleted, since it would
    /// hold a password that no longer works.</item>
    /// <item>Without it, a password meeting the seeded policy is generated and written to the
    /// owner-only file <c>initial-admin-password</c> in <paramref name="configDir"/>
    /// (<see cref="InitialAdminPasswordFile"/>), before the account is created; only the file's path
    /// is printed. The account must change the password at first sign-in, and the application then
    /// deletes the file.</item>
    /// </list>
    /// The user joins system-super, system-admin and every CA-level admin group. Its password
    /// source is Local, so break-glass sign-in never depends on the directory.
    /// </summary>
    /// <param name="db">The application database, with the policies and system groups seeded.</param>
    /// <param name="configDir">The config directory, where the password file goes.</param>
    /// <param name="administration">bootstrap.yaml's Administration section; null or without a claim hash for a generated password.</param>
    /// <param name="output">Where progress is written; standard output when null.</param>
    /// <param name="now">The current time (UTC), for the claim's expiry; the clock when null.</param>
    /// <returns>How the account is handed over, for the closing banner.</returns>
    public static InitialAdminHandover CreateInitialUser(
        ModularCADbContext db, string configDir, YamlBootstrapLoader.AdministrationConfig? administration = null,
        TextWriter? output = null, DateTime? now = null)
    {
        output ??= Console.Out;
        var at = now ?? DateTime.UtcNow;
        var claimed = ModularCA.Auth.Services.AccountClaims.TryParseHashHex(administration?.ClaimTokenSha256, out var claimHash);
        if (!claimed && !string.IsNullOrWhiteSpace(administration?.ClaimTokenSha256))
        {
            // EnsureClaimTokenUsable refuses this before anything changes; this is the backstop for
            // a caller that skipped it, so a bad hash never silently falls back to a password.
            throw new InvalidOperationException("Administration.ClaimTokenSha256 is not a SHA-256 in hex.");
        }

        string? passwordFile = null;
        string passwordHash;
        if (claimed)
        {
            passwordHash = string.Empty;
            if (InitialAdminPasswordFile.TryDeleteIfHolds(configDir, _ => true, out var deleteError))
                output.WriteLine($"✓ Removed a leftover {InitialAdminPasswordFile.FileName} from an earlier install.");
            else if (deleteError != null)
                output.WriteLine($"[WARNING] Could not remove the leftover {InitialAdminPasswordFile.PathIn(configDir)} ({deleteError}). Delete it by hand.");
        }
        else
        {
            var password = GeneratePassword(db);
            // Written before the account exists, so a config directory that cannot take the file
            // stops the bootstrap with no account whose password nobody has.
            passwordFile = InitialAdminPasswordFile.Write(configDir, password);
            passwordHash = ModularCA.Auth.Utils.PasswordUtil.HashPassword(password);
        }

        var initialUser = new UserEntity
        {
            Username = InitialUsername,
            PasswordHash = passwordHash,
            CreatedAt = at,
            // A generated password has been on disk, so it is changed at first sign-in, which
            // bounds how long the file's copy is worth anything. AuthController answers 403
            // { requirePasswordChange } and the pre-JWT /auth/change-password endpoint clears the
            // flag (and deletes the file). A claimed account's password is chosen by the holder of
            // the token, so there is nothing to change; with no password it cannot sign in at all
            // until claimed.
            PasswordChangeOnNextLogon = !claimed,
            // Break-glass: the first administrator's password is checked against the local hash
            // only, so it signs in through an LDAP outage and in direct-bind mode.
            PasswordSource = ModularCA.Shared.Enums.PasswordSource.Local,
        };
        db.Users.Add(initialUser);
        db.SaveChanges();

        var caAdminGroupCount = AssignInitialUserGroups(db, initialUser);
        output.WriteLine($"✓ Initial user '{initialUser.Username}' created.");
        output.WriteLine($"  Assigned to: system-admin + {caAdminGroupCount} CA admin group(s).");

        if (claimed)
        {
            var lifetime = administration!.ClaimTokenLifetimeHours is int hours
                ? TimeSpan.FromHours(hours)
                : ModularCA.Auth.Services.AccountClaims.DefaultLifetime;
            var expiresAt = at + lifetime;
            ModularCA.Auth.Services.AccountClaims.IssueAsync(
                db, initialUser, claimHash, expiresAt, ModularCA.Auth.Services.AccountClaims.IssuedByBootstrap, at)
                .GetAwaiter().GetResult();
            output.WriteLine($"✓ '{initialUser.Username}' has no password and is waiting to be claimed with the claim token");
            output.WriteLine($"  whose hash bootstrap.yaml gives. The claim expires {expiresAt:yyyy-MM-dd HH:mm} UTC.");
            return InitialAdminHandover.ByClaim(initialUser.Username, expiresAt) with { UserId = initialUser.Id };
        }

        output.WriteLine($"✓ The initial password of '{initialUser.Username}' is in {passwordFile}, readable by this account only.");
        output.WriteLine("  Read it, sign in, and change the password when asked. The file is deleted when you do;");
        output.WriteLine("  if it is still there afterwards, delete it.");
        return InitialAdminHandover.ByPasswordFile(initialUser.Username, passwordFile!) with { UserId = initialUser.Id };
    }

    /// <summary>
    /// Generates a password of at least 16 characters that meets the seeded password policy.
    /// </summary>
    private static string GeneratePassword(ModularCADbContext db)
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
                throw new InvalidOperationException("Failed to generate a password meeting policy after 100 attempts. Check dictionary settings.");
        }
        while (!MeetsPolicy(password, policy));
        return password;
    }

    /// <summary>
    /// Adds the first administrator to system-super (which allows self-approval of CSRs),
    /// system-admin and every CA-level admin group. Returns how many CA-level groups it joined.
    /// </summary>
    private static int AssignInitialUserGroups(ModularCADbContext db, UserEntity initialUser)
    {
        // Assign to system-super group (allows self-approval of CSRs)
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
            .Where(g => g.TemplateName == "Administrator" && !g.IsSystemGroup)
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
        return caAdminGroups.Count;
    }

    /// <summary>
    /// Checks whether a password meets all constraints defined by the given password policy.
    /// <para>
    /// Delegates to <see cref="ModularCA.Auth.Services.PasswordPolicyService.Validate"/> rather
    /// than reimplementing the rules. This method used to carry its own copy of length,
    /// complexity and dictionary checking, and the duplication is how the gap arose: the
    /// runtime enforced the full policy on every password change, while the bootstrap
    /// wizard's admin password was validated by neither copy.
    /// </para>
    /// </summary>
    internal static bool MeetsPolicy(string password, PasswordPolicyEntity policy)
        => ModularCA.Auth.Services.PasswordPolicyService.Validate(password, policy).Count == 0;
}
