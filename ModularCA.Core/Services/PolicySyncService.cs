using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace ModularCA.Core.Services;

/// <summary>
/// GitOps-style policy synchronization service that imports profile definitions
/// from YAML files into the database. Sync is additive: new profiles are created,
/// existing profiles are updated when changed, and profiles are never deleted.
/// </summary>
public class PolicySyncService : IPolicySyncService
{
    private readonly ModularCADbContext _db;
    private readonly ILogger<PolicySyncService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="PolicySyncService"/>.
    /// </summary>
    /// <param name="db">The application database context.</param>
    /// <param name="logger">Logger for sync operation diagnostics.</param>
    public PolicySyncService(ModularCADbContext db, ILogger<PolicySyncService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<PolicySyncResult> SyncFromDirectoryAsync(string directoryPath)
    {
        var aggregate = new PolicySyncResult();

        if (!Directory.Exists(directoryPath))
        {
            aggregate.Errors.Add($"Policy directory not found: {directoryPath}");
            return aggregate;
        }

        var fileMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "cert-profiles.yaml", "cert" },
            { "signing-profiles.yaml", "signing" },
            { "request-profiles.yaml", "request" }
        };

        foreach (var (fileName, profileType) in fileMap)
        {
            var filePath = Path.Combine(directoryPath, fileName);
            if (!File.Exists(filePath))
            {
                _logger.LogDebug("Skipping {FileName} — file not found in {Directory}", fileName, directoryPath);
                continue;
            }

            try
            {
                var yamlContent = await File.ReadAllTextAsync(filePath);
                var result = await SyncFromYamlAsync(yamlContent, profileType);
                aggregate.Created += result.Created;
                aggregate.Updated += result.Updated;
                aggregate.Unchanged += result.Unchanged;
                aggregate.ExpiryWarningsRecomputed += result.ExpiryWarningsRecomputed;
                aggregate.Errors.AddRange(result.Errors);
            }
            catch (Exception ex)
            {
                var error = $"Error processing {fileName}: {ex.Message}";
                _logger.LogError(ex, "Error processing {FileName}", fileName);
                aggregate.Errors.Add(error);
            }
        }

        return aggregate;
    }

    /// <inheritdoc />
    public async Task<PolicySyncResult> SyncFromYamlAsync(string yamlContent, string profileType)
    {
        return profileType.ToLowerInvariant() switch
        {
            "cert" => await SyncCertProfilesAsync(yamlContent),
            "signing" => await SyncSigningProfilesAsync(yamlContent),
            "request" => await SyncRequestProfilesAsync(yamlContent),
            _ => new PolicySyncResult { Errors = { $"Unknown profile type: {profileType}. Expected: cert, signing, or request." } }
        };
    }

    /// <summary>
    /// Parses and synchronizes certificate profile definitions from YAML content. An expiry
    /// warning key an entry leaves out keeps the profile's current value (<see cref="ExpiryOf"/>),
    /// so a file written before 0.4.3 does not reset settings made in the console. An entry whose
    /// resulting expiry warning settings <see cref="ExpiryWarningRule.Problem"/> refuses is skipped
    /// with an error. When an updated profile's expiry warning settings change, the warning instants
    /// of its live certificates, and of those of the profiles inheriting from it, are re-computed in
    /// the same transaction as the save (<see cref="CertificateExpiry.SaveAndRecomputeAsync"/>).
    /// An entry that would create or update a profile with a key usage or extended key usage the
    /// OID catalog does not hold, or with <c>anyExtendedKeyUsage</c>, is skipped with an error
    /// naming the usage (<see cref="UsageProblemAsync"/>); the other entries are synced. So is an
    /// end-entity profile whose key usages would leave every key it allows nothing it can perform
    /// (<see cref="KeyUsageProblemAsync"/>, <c>MCA-CFG-024</c>) or that has the key usages of a CA
    /// (<c>MCA-PRF-004</c>). So is an entry that PQC Only's
    /// save rule refuses in a scope in the mode (<see cref="PqcOnlyProblemAsync"/>, <c>MCA-POL-006</c>):
    /// one that adds a classical key or signature algorithm, or creates a profile with no key algorithm.
    /// So is one whose default validity the console would refuse
    /// (<see cref="CertProfileService.ValidityDefaultProblemAsync"/>, <c>MCA-PRF-003</c>); an entry
    /// without <c>validityPeriodDefault</c> keeps the profile's current default. So is one whose key
    /// usages or extended key usages are blank text or a JSON <c>null</c> (<see cref="NormalizeUsageLists"/>).
    /// </summary>
    private async Task<PolicySyncResult> SyncCertProfilesAsync(string yamlContent)
    {
        var result = new PolicySyncResult();
        var deserializer = BuildDeserializer();

        CertProfileYamlRoot root;
        try
        {
            root = deserializer.Deserialize<CertProfileYamlRoot>(yamlContent);
        }
        catch (Exception ex)
        {
            result.Errors.Add($"YAML parse error for cert profiles: {ex.Message}");
            return result;
        }

        if (root?.Profiles == null || root.Profiles.Count == 0)
        {
            _logger.LogDebug("No cert profiles found in YAML content");
            return result;
        }

        var existingProfiles = await _db.CertProfiles
            .Where(p => p.CertificateAuthorityId == null)
            .ToListAsync();
        var expiryChanged = new List<Guid>();
        // The catalog may have gained rows since this service last synced.
        _usageCatalog = null;

        foreach (var yamlProfile in root.Profiles)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(yamlProfile.Name))
                {
                    result.Errors.Add("Cert profile entry missing required 'name' field");
                    continue;
                }
                if (NormalizeUsageLists(yamlProfile) is string listProblem)
                {
                    result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {listProblem}");
                    continue;
                }

                var existing = existingProfiles.FirstOrDefault(p =>
                    string.Equals(p.Name, yamlProfile.Name, StringComparison.OrdinalIgnoreCase));

                var expiry = ExpiryOf(yamlProfile, existing);
                var validityDefault = yamlProfile.Has(nameof(CertProfileYamlEntry.ValidityPeriodDefault))
                    ? (string.IsNullOrWhiteSpace(yamlProfile.ValidityPeriodDefault) ? null : yamlProfile.ValidityPeriodDefault.Trim())
                    : existing?.ValidityPeriodDefault;
                if (await CertProfileService.ValidityDefaultProblemAsync(_db, new CertProfileEntity
                    {
                        Id = existing?.Id ?? Guid.Empty,
                        Name = existing?.Name ?? yamlProfile.Name,
                        IsCaProfile = yamlProfile.IsCaProfile,
                        ValidityPeriodMin = yamlProfile.ValidityPeriodMin,
                        ValidityPeriodMax = yamlProfile.ValidityPeriodMax,
                        ValidityPeriodDefault = validityDefault,
                        SpaceId = existing?.SpaceId,
                        InheritsFromId = existing?.InheritsFromId,
                        InheritanceEnabled = existing?.InheritanceEnabled ?? false,
                    }) is string defaultProblem)
                {
                    result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {defaultProblem} ({ErrorCodes.ValidityDefaultInvalid})");
                    continue;
                }
                if (ExpiryWarningRule.Problem(expiry.WarningPercent, expiry.WarningMaxWindow,
                        expiry.AlertPercent, expiry.AlertMaxWindow) is string expiryProblem)
                {
                    result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {expiryProblem}");
                    continue;
                }

                if (existing == null)
                {
                    if (await UsageProblemAsync(yamlProfile, null) is string usageProblem)
                    {
                        result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {usageProblem}");
                        continue;
                    }
                    var entity = new CertProfileEntity
                    {
                        Name = yamlProfile.Name,
                        Description = yamlProfile.Description ?? string.Empty,
                        IsCaProfile = yamlProfile.IsCaProfile,
                        KeyUsages = yamlProfile.KeyUsages ?? string.Empty,
                        ExtendedKeyUsages = yamlProfile.ExtendedKeyUsages ?? "[]",
                        AllowedKeyAlgorithms = yamlProfile.AllowedKeyAlgorithms ?? "[]",
                        AllowedKeySizes = yamlProfile.AllowedKeySizes ?? "[]",
                        AllowedSignatureAlgorithms = yamlProfile.AllowedSignatureAlgorithms ?? "[]",
                        ValidityPeriodMin = yamlProfile.ValidityPeriodMin,
                        ValidityPeriodMax = yamlProfile.ValidityPeriodMax,
                        ValidityPeriodDefault = validityDefault,
                        CtEnabled = yamlProfile.CtEnabled
                    };
                    ApplyExpiryWarnings(entity, expiry);
                    if (await KeyUsageProblemAsync(entity) is string keyUsageProblem)
                    {
                        result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {keyUsageProblem}");
                        continue;
                    }
                    if (await PqcOnlyProblemAsync("certificate profile", entity.Name, null, isNew: true,
                            [new("key algorithms", null, entity.AllowedKeyAlgorithms), new("signature algorithms", null, entity.AllowedSignatureAlgorithms)]) is string pqcOnlyProblem)
                    {
                        result.Errors.Add($"Cert profile '{yamlProfile.Name}' was not synced: {pqcOnlyProblem}");
                        continue;
                    }
                    _db.CertProfiles.Add(entity);
                    result.Created++;
                    _logger.LogInformation("Creating cert profile: {Name}", yamlProfile.Name);
                }
                else if (HasCertProfileChanged(existing, yamlProfile, expiry, validityDefault))
                {
                    // The same guards as an edit in the console: a profile the application finds by
                    // name keeps its kind, and one a CA issues its own certificates from keeps the usage.
                    if (SystemCertProfiles.PurposeOf(existing.Name) is string purpose && yamlProfile.IsCaProfile != existing.IsCaProfile)
                    {
                        result.Errors.Add($"Cert profile '{existing.Name}' was not updated: it cannot change between a CA and an end-entity profile: {purpose}.");
                        continue;
                    }
                    var changed = new CertProfileEntity
                    {
                        Id = existing.Id,
                        Name = existing.Name,
                        IsCaProfile = yamlProfile.IsCaProfile,
                        KeyUsages = yamlProfile.KeyUsages ?? string.Empty,
                        ExtendedKeyUsages = yamlProfile.ExtendedKeyUsages ?? "[]",
                        InheritsFromId = existing.InheritsFromId,
                        InheritanceEnabled = existing.InheritanceEnabled,
                    };
                    if (await InfrastructureCertProfiles.WhyUsagesWouldBeLostAsync(_db, existing, changed) is string why)
                    {
                        result.Errors.Add($"Cert profile '{existing.Name}' was not updated: {why}");
                        continue;
                    }
                    if (await UsageProblemAsync(yamlProfile, existing) is string usageProblem)
                    {
                        result.Errors.Add($"Cert profile '{existing.Name}' was not updated: {usageProblem}");
                        continue;
                    }
                    changed.AllowedKeyAlgorithms = yamlProfile.AllowedKeyAlgorithms ?? "[]";
                    if (await KeyUsageProblemAsync(changed) is string keyUsageProblem)
                    {
                        result.Errors.Add($"Cert profile '{existing.Name}' was not updated: {keyUsageProblem}");
                        continue;
                    }
                    if (await PqcOnlyProblemAsync("certificate profile", existing.Name, existing.SpaceId, isNew: false,
                            [new("key algorithms", existing.AllowedKeyAlgorithms, changed.AllowedKeyAlgorithms),
                             new("signature algorithms", existing.AllowedSignatureAlgorithms, yamlProfile.AllowedSignatureAlgorithms ?? "[]")]) is string pqcOnlyProblem)
                    {
                        result.Errors.Add($"Cert profile '{existing.Name}' was not updated: {pqcOnlyProblem}");
                        continue;
                    }

                    existing.Description = yamlProfile.Description ?? string.Empty;
                    existing.IsCaProfile = yamlProfile.IsCaProfile;
                    existing.KeyUsages = yamlProfile.KeyUsages ?? string.Empty;
                    existing.ExtendedKeyUsages = yamlProfile.ExtendedKeyUsages ?? "[]";
                    existing.AllowedKeyAlgorithms = yamlProfile.AllowedKeyAlgorithms ?? "[]";
                    existing.AllowedKeySizes = yamlProfile.AllowedKeySizes ?? "[]";
                    existing.AllowedSignatureAlgorithms = yamlProfile.AllowedSignatureAlgorithms ?? "[]";
                    existing.ValidityPeriodMin = yamlProfile.ValidityPeriodMin;
                    existing.ValidityPeriodMax = yamlProfile.ValidityPeriodMax;
                    existing.ValidityPeriodDefault = validityDefault;
                    existing.CtEnabled = yamlProfile.CtEnabled;
                    if (ExpiryValues.Of(existing) != expiry)
                        expiryChanged.Add(existing.Id);
                    ApplyExpiryWarnings(existing, expiry);
                    existing.UpdatedAt = DateTime.UtcNow;
                    existing.Revision++;
                    result.Updated++;
                    _logger.LogInformation("Updating cert profile: {Name}", yamlProfile.Name);
                }
                else
                {
                    result.Unchanged++;
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add($"Error syncing cert profile '{yamlProfile.Name}': {ex.Message}");
            }
        }

        result.ExpiryWarningsRecomputed += await CertificateExpiry.SaveAndRecomputeAsync(_db, expiryChanged, DateTime.UtcNow);
        return result;
    }

    /// <summary>
    /// Why the key usages or extended key usages of <paramref name="yaml"/> are not a list, or null:
    /// blank text or a JSON <c>null</c>, which issuance refuses to read as no usages. An array
    /// with no entries is rewritten as <c>[]</c>. A key left out is not judged.
    /// </summary>
    private static string? NormalizeUsageLists(CertProfileYamlEntry yaml)
    {
        static bool NoList(string? value) => !string.IsNullOrEmpty(value) && value.Trim() is "" or "null";
        static string? Normalized(string? value)
        {
            try
            {
                return !string.IsNullOrEmpty(value) && System.Text.Json.JsonSerializer.Deserialize<List<string?>>(value) is { Count: 0 } ? "[]" : value;
            }
            catch (System.Text.Json.JsonException)
            {
                // A comma-separated list, or text the usage check refuses.
                return value;
            }
        }

        if (NoList(yaml.KeyUsages))
            return "keyUsages is blank or null. Give the usages as a JSON array, or [] for none.";
        if (NoList(yaml.ExtendedKeyUsages))
            return "extendedKeyUsages is blank or null. Give the usages as a JSON array, or [] for none.";
        yaml.KeyUsages = Normalized(yaml.KeyUsages);
        yaml.ExtendedKeyUsages = Normalized(yaml.ExtendedKeyUsages);
        return null;
    }

    /// <summary>The OID catalog's usage rows, read at most once per cert profile sync.</summary>
    private CertProfileUsageCatalog? _usageCatalog;

    /// <summary>
    /// What is wrong with the usages <paramref name="yaml"/> would write, or null: the check the
    /// console's create and update run (<see cref="CertProfileUsageCatalog"/>), with the
    /// <c>MCA-PRF-002</c> code appended so the sync's error can be looked up like the API's.
    /// As there, the entries <paramref name="existing"/> already stores are not checked again:
    /// a profile written before the check keeps syncing its other fields, and only a usage the
    /// file adds must be in the catalog. A new profile (<paramref name="existing"/> null) is
    /// checked in full. The catalog is read only when an entry needs it.
    /// </summary>
    private async Task<string?> UsageProblemAsync(CertProfileYamlEntry yaml, CertProfileEntity? existing)
    {
        if (CertProfileUsageCatalog.NothingToResolve(
                yaml.KeyUsages, yaml.ExtendedKeyUsages, existing?.KeyUsages, existing?.ExtendedKeyUsages))
            return null;

        _usageCatalog ??= await CertProfileUsageCatalog.LoadAsync(_db);
        return _usageCatalog.Problem(yaml.KeyUsages, yaml.ExtendedKeyUsages, existing?.KeyUsages, existing?.ExtendedKeyUsages) is string problem
            ? $"{problem} ({ErrorCodes.CertProfileUsageNotInCatalog})"
            : null;
    }

    /// <summary>
    /// Why <paramref name="candidate"/>, as the file would write it, could issue no certificate,
    /// or null: the check the console's create and update run (<see cref="CertProfileKeyUsageCheck"/>),
    /// with its code appended so the sync's error can be looked up like the API's. The catalog is read at most once per sync, and not for a CA profile.
    /// </summary>
    private async Task<string?> KeyUsageProblemAsync(CertProfileEntity candidate)
    {
        if (candidate.IsCaProfile)
            return null;
        _usageCatalog ??= await CertProfileUsageCatalog.LoadAsync(_db);
        return await CertProfileKeyUsageCheck.RefusalAsync(_db, candidate, _usageCatalog) is { } refusal
            ? $"{refusal.Message} {refusal.Remediation} ({refusal.Code})"
            : null;
    }

    /// <summary>
    /// Why PQC Only refuses what the file would save, or null: the save rule the console's profile
    /// saves apply (<see cref="PqcOnly.PqcOnlyProfileRule.EnsureSaveAsync"/>), with its message,
    /// its remediation and its code (<c>MCA-POL-006</c>) appended so the sync's error can be looked
    /// up like the API's. A profile is owned by <paramref name="ownerSpaceId"/> (null: the
    /// instance); the sync never moves a profile between scopes, so an update is judged against
    /// what the profile already lists, and a classical entry it keeps is not refused.
    /// </summary>
    /// <param name="profileKind">"certificate profile" or "signing profile".</param>
    /// <param name="name">The profile's name.</param>
    /// <param name="ownerSpaceId">The scope that owns the profile.</param>
    /// <param name="isNew">Whether the file creates the profile.</param>
    /// <param name="lists">The key algorithm list first, then any other algorithm list, before and after.</param>
    private async Task<string?> PqcOnlyProblemAsync(string profileKind, string name, Guid? ownerSpaceId, bool isNew,
        IReadOnlyList<PqcOnly.PqcOnlyProfileRule.AlgorithmList> lists)
    {
        try
        {
            await new PqcOnly.PqcOnlyProfileRule(_db).EnsureSaveAsync(profileKind, name, ownerSpaceId, isNew, lists);
            return null;
        }
        catch (ConfigurationValidationException refusal) when (refusal.Code == ErrorCodes.PqcOnlyProfileClassical)
        {
            return $"{refusal.Message} {refusal.Remediation} ({refusal.Code})";
        }
    }

    /// <summary>Every expiry warning setting of a certificate profile, windows blank as null.</summary>
    private sealed record ExpiryValues(int? WarningPercent, string? WarningMaxWindow, int? AlertPercent, string? AlertMaxWindow,
        bool NeverWarn, bool OverridesParent)
    {
        /// <summary>The settings <paramref name="profile"/> stores.</summary>
        public static ExpiryValues Of(CertProfileEntity profile) => new(
            profile.ExpiryWarningPercent, Blank(profile.ExpiryWarningMaxWindow), profile.ExpiryAlertPercent, Blank(profile.ExpiryAlertMaxWindow),
            profile.ExpiryNeverWarn, profile.ExpiryWarningOverridesParent);
    }

    /// <summary>
    /// The expiry warning settings a synced entry leaves on the profile: each key the entry carries,
    /// and for each key it leaves out, the value <paramref name="existing"/> has (the default for a
    /// new profile). A key given as null (<c>~</c>) clears a percent or a window, as does an empty window.
    /// </summary>
    private static ExpiryValues ExpiryOf(CertProfileYamlEntry yaml, CertProfileEntity? existing)
    {
        var current = existing == null ? new ExpiryValues(null, null, null, null, false, false) : ExpiryValues.Of(existing);
        return new ExpiryValues(
            yaml.Has(nameof(yaml.ExpiryWarningPercent)) ? yaml.ExpiryWarningPercent : current.WarningPercent,
            yaml.Has(nameof(yaml.ExpiryWarningMaxWindow)) ? Blank(yaml.ExpiryWarningMaxWindow) : current.WarningMaxWindow,
            yaml.Has(nameof(yaml.ExpiryAlertPercent)) ? yaml.ExpiryAlertPercent : current.AlertPercent,
            yaml.Has(nameof(yaml.ExpiryAlertMaxWindow)) ? Blank(yaml.ExpiryAlertMaxWindow) : current.AlertMaxWindow,
            yaml.ExpiryNeverWarn ?? current.NeverWarn,
            yaml.ExpiryWarningOverridesParent ?? current.OverridesParent);
    }

    /// <summary>Writes <paramref name="expiry"/> onto <paramref name="profile"/>.</summary>
    private static void ApplyExpiryWarnings(CertProfileEntity profile, ExpiryValues expiry)
    {
        profile.ExpiryWarningPercent = expiry.WarningPercent;
        profile.ExpiryWarningMaxWindow = expiry.WarningMaxWindow;
        profile.ExpiryAlertPercent = expiry.AlertPercent;
        profile.ExpiryAlertMaxWindow = expiry.AlertMaxWindow;
        profile.ExpiryNeverWarn = expiry.NeverWarn;
        profile.ExpiryWarningOverridesParent = expiry.OverridesParent;
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    /// <summary>
    /// Parses and synchronizes signing profile definitions from YAML content. A profile whose
    /// name constraints <see cref="NameConstraintRules"/> refuses, or whose policy OIDs
    /// <see cref="CertificatePolicyRules"/> refuses, is skipped with an error. YAML carries no
    /// policy qualifiers, so a synced profile keeps the ones it has. An update that adds a classical
    /// key algorithm to a profile owned by a scope in PQC Only mode (the scope of the CA it issues
    /// from) is skipped with the save rule's error (<see cref="PqcOnlyProblemAsync"/>,
    /// <c>MCA-POL-006</c>). A profile the file creates issues from no CA, so no scope owns it.
    /// </summary>
    private async Task<PolicySyncResult> SyncSigningProfilesAsync(string yamlContent)
    {
        var result = new PolicySyncResult();
        var deserializer = BuildDeserializer();

        SigningProfileYamlRoot root;
        try
        {
            root = deserializer.Deserialize<SigningProfileYamlRoot>(yamlContent);
        }
        catch (Exception ex)
        {
            result.Errors.Add($"YAML parse error for signing profiles: {ex.Message}");
            return result;
        }

        if (root?.Profiles == null || root.Profiles.Count == 0)
        {
            _logger.LogDebug("No signing profiles found in YAML content");
            return result;
        }

        var existingProfiles = await _db.SigningProfiles.ToListAsync();

        foreach (var yamlProfile in root.Profiles)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(yamlProfile.Name))
                {
                    result.Errors.Add("Signing profile entry missing required 'name' field");
                    continue;
                }

                // The same check the admin API applies at save, so a policy file cannot store
                // constraints the certificate builder will refuse when it issues a CA certificate.
                if ((NameConstraintRules.JsonError(yamlProfile.NameConstraintsPermitted, "nameConstraintsPermitted")
                    ?? NameConstraintRules.JsonError(yamlProfile.NameConstraintsExcluded, "nameConstraintsExcluded")) is string ncError)
                {
                    result.Errors.Add($"Signing profile '{yamlProfile.Name}' not synced: {ncError}");
                    continue;
                }
                if (CertificatePolicyRules.PolicyOidsError(yamlProfile.PolicyOids) is string policyError)
                {
                    result.Errors.Add($"Signing profile '{yamlProfile.Name}' not synced: {policyError}");
                    continue;
                }

                var existing = existingProfiles.FirstOrDefault(p =>
                    string.Equals(p.Name, yamlProfile.Name, StringComparison.OrdinalIgnoreCase));

                if (existing == null)
                {
                    var entity = new SigningProfileEntity
                    {
                        Name = yamlProfile.Name,
                        Description = yamlProfile.Description ?? string.Empty,
                        AllowedAlgorithms = yamlProfile.AllowedAlgorithms ?? "[]",
                        AllowedEKUs = yamlProfile.AllowedEKUs ?? "[]",
                        IsDefault = yamlProfile.IsDefault,
                        MaxPathLength = yamlProfile.MaxPathLength,
                        NameConstraintsPermitted = yamlProfile.NameConstraintsPermitted,
                        NameConstraintsExcluded = yamlProfile.NameConstraintsExcluded,
                        PolicyOids = yamlProfile.PolicyOids,
                        InhibitAnyPolicy = yamlProfile.InhibitAnyPolicy
                    };
                    _db.SigningProfiles.Add(entity);
                    result.Created++;
                    _logger.LogInformation("Creating signing profile: {Name}", yamlProfile.Name);
                }
                else if (HasSigningProfileChanged(existing, yamlProfile))
                {
                    var rule = new PqcOnly.PqcOnlyProfileRule(_db);
                    if (rule.SigningProfileOwner(existing.IssuerId) is (true, var owner)
                        && await PqcOnlyProblemAsync("signing profile", existing.Name, owner, isNew: false,
                            [new("key algorithms", existing.AllowedAlgorithms, yamlProfile.AllowedAlgorithms ?? "[]")]) is string pqcOnlyProblem)
                    {
                        result.Errors.Add($"Signing profile '{existing.Name}' not synced: {pqcOnlyProblem}");
                        continue;
                    }
                    existing.Description = yamlProfile.Description ?? string.Empty;
                    existing.AllowedAlgorithms = yamlProfile.AllowedAlgorithms ?? "[]";
                    existing.AllowedEKUs = yamlProfile.AllowedEKUs ?? "[]";
                    existing.IsDefault = yamlProfile.IsDefault;
                    existing.MaxPathLength = yamlProfile.MaxPathLength;
                    existing.NameConstraintsPermitted = yamlProfile.NameConstraintsPermitted;
                    existing.NameConstraintsExcluded = yamlProfile.NameConstraintsExcluded;
                    existing.PolicyOids = yamlProfile.PolicyOids;
                    existing.InhibitAnyPolicy = yamlProfile.InhibitAnyPolicy;
                    existing.UpdatedAt = DateTime.UtcNow;
                    existing.Revision++;
                    result.Updated++;
                    _logger.LogInformation("Updating signing profile: {Name}", yamlProfile.Name);
                }
                else
                {
                    result.Unchanged++;
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add($"Error syncing signing profile '{yamlProfile.Name}': {ex.Message}");
            }
        }

        await _db.SaveChangesAsync();
        return result;
    }

    /// <summary>
    /// Parses and synchronizes request profile definitions from YAML content. An entry whose rules
    /// fail <see cref="NormalizeRequestProfileRules"/> is reported in the result's errors and skipped.
    /// </summary>
    private async Task<PolicySyncResult> SyncRequestProfilesAsync(string yamlContent)
    {
        var result = new PolicySyncResult();
        var deserializer = BuildDeserializer();

        RequestProfileYamlRoot root;
        try
        {
            root = deserializer.Deserialize<RequestProfileYamlRoot>(yamlContent);
        }
        catch (Exception ex)
        {
            result.Errors.Add($"YAML parse error for request profiles: {ex.Message}");
            return result;
        }

        if (root?.Profiles == null || root.Profiles.Count == 0)
        {
            _logger.LogDebug("No request profiles found in YAML content");
            return result;
        }

        var existingProfiles = await _db.RequestProfiles
            .Where(p => p.CertificateAuthorityId == null)
            .ToListAsync();

        foreach (var yamlProfile in root.Profiles)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(yamlProfile.Name))
                {
                    result.Errors.Add("Request profile entry missing required 'name' field");
                    continue;
                }

                if (NormalizeRequestProfileRules(yamlProfile) is string rulesError)
                {
                    result.Errors.Add($"Request profile '{yamlProfile.Name}': {rulesError}");
                    continue;
                }

                var existing = existingProfiles.FirstOrDefault(p =>
                    string.Equals(p.Name, yamlProfile.Name, StringComparison.OrdinalIgnoreCase));

                if (existing == null)
                {
                    var entity = new RequestProfileEntity
                    {
                        Name = yamlProfile.Name,
                        Description = yamlProfile.Description,
                        RequireApproval = yamlProfile.RequireApproval,
                        RequiredApprovalCount = yamlProfile.RequiredApprovalCount,
                        SubjectDnRules = yamlProfile.SubjectDnRules ?? "[]",
                        SanRules = yamlProfile.SanRules ?? "{}",
                        AllowedCertProfileIds = yamlProfile.AllowedCertProfileIds ?? "[]"
                    };
                    _db.RequestProfiles.Add(entity);
                    result.Created++;
                    _logger.LogInformation("Creating request profile: {Name}", yamlProfile.Name);
                }
                else if (HasRequestProfileChanged(existing, yamlProfile))
                {
                    existing.Description = yamlProfile.Description;
                    existing.RequireApproval = yamlProfile.RequireApproval;
                    existing.RequiredApprovalCount = yamlProfile.RequiredApprovalCount;
                    existing.SubjectDnRules = yamlProfile.SubjectDnRules ?? "[]";
                    existing.SanRules = yamlProfile.SanRules ?? "{}";
                    existing.AllowedCertProfileIds = yamlProfile.AllowedCertProfileIds ?? "[]";
                    existing.UpdatedAt = DateTime.UtcNow;
                    result.Updated++;
                    _logger.LogInformation("Updating request profile: {Name}", yamlProfile.Name);
                }
                else
                {
                    result.Unchanged++;
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add($"Error syncing request profile '{yamlProfile.Name}': {ex.Message}");
            }
        }

        await _db.SaveChangesAsync();
        return result;
    }

    /// <summary>
    /// Checks a YAML request profile's rule JSON as the admin API does
    /// (<see cref="RequestProfileRules.Normalize"/>) and rewrites it in the stored form, so a
    /// lower-case requirement, a camelCase property name or an unknown field or SAN type cannot be
    /// synced into a profile that silently enforces nothing, and refuses a fixed or default value a
    /// certificate cannot carry (<see cref="RequestProfileEnforcement.SuppliedValueError"/>) and an
    /// allowed certificate profile list that is not a JSON array of ids. Returns why it cannot be synced, or null.
    /// </summary>
    private static string? NormalizeRequestProfileRules(RequestProfileYamlEntry yaml)
    {
        var options = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        List<SubjectDnFieldRule>? dnRules = null;
        SanRules? sanRules = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(yaml.SubjectDnRules))
                dnRules = System.Text.Json.JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(yaml.SubjectDnRules, options) ?? [];
            if (!string.IsNullOrWhiteSpace(yaml.SanRules))
                sanRules = System.Text.Json.JsonSerializer.Deserialize<SanRules>(yaml.SanRules, options) ?? new SanRules();
        }
        catch (System.Text.Json.JsonException ex)
        {
            return $"subjectDnRules must be a JSON array of rules and sanRules a JSON object: {ex.Message}";
        }
        if (RequestProfileRules.Normalize(dnRules, sanRules) is string error)
            return error;
        if (RequestProfileEnforcement.SuppliedValueError(dnRules) is string valueError)
            return valueError;
        // A list that cannot be read allows nothing and makes every request under no request
        // profile need an approver, so it is refused here rather than stored.
        if (RequestProfileCertProfiles.AllowedListUnreadable(yaml.AllowedCertProfileIds))
            return "allowedCertProfileIds must be a JSON array of certificate profile ids.";
        if (dnRules != null)
            yaml.SubjectDnRules = System.Text.Json.JsonSerializer.Serialize(dnRules);
        if (sanRules != null)
            yaml.SanRules = System.Text.Json.JsonSerializer.Serialize(sanRules);
        return null;
    }

    /// <summary>
    /// Compares an existing cert profile entity to a YAML definition, whose expiry warning settings
    /// are <paramref name="expiry"/> (<see cref="ExpiryOf"/>) and whose default validity is
    /// <paramref name="validityDefault"/>, to detect changes.
    /// </summary>
    private static bool HasCertProfileChanged(CertProfileEntity existing, CertProfileYamlEntry yaml, ExpiryValues expiry, string? validityDefault)
    {
        return existing.Description != (yaml.Description ?? string.Empty)
            || existing.IsCaProfile != yaml.IsCaProfile
            || existing.KeyUsages != (yaml.KeyUsages ?? string.Empty)
            || existing.ExtendedKeyUsages != (yaml.ExtendedKeyUsages ?? "[]")
            || existing.AllowedKeyAlgorithms != (yaml.AllowedKeyAlgorithms ?? "[]")
            || existing.AllowedKeySizes != (yaml.AllowedKeySizes ?? "[]")
            || existing.AllowedSignatureAlgorithms != (yaml.AllowedSignatureAlgorithms ?? "[]")
            || existing.ValidityPeriodMin != yaml.ValidityPeriodMin
            || existing.ValidityPeriodMax != yaml.ValidityPeriodMax
            || existing.ValidityPeriodDefault != validityDefault
            || existing.CtEnabled != yaml.CtEnabled
            || ExpiryValues.Of(existing) != expiry;
    }

    /// <summary>
    /// Compares an existing signing profile entity to a YAML definition to detect changes.
    /// </summary>
    private static bool HasSigningProfileChanged(SigningProfileEntity existing, SigningProfileYamlEntry yaml)
    {
        return existing.Description != (yaml.Description ?? string.Empty)
            || existing.AllowedAlgorithms != (yaml.AllowedAlgorithms ?? "[]")
            || existing.AllowedEKUs != (yaml.AllowedEKUs ?? "[]")
            || existing.IsDefault != yaml.IsDefault
            || existing.MaxPathLength != yaml.MaxPathLength
            || existing.NameConstraintsPermitted != yaml.NameConstraintsPermitted
            || existing.NameConstraintsExcluded != yaml.NameConstraintsExcluded
            || existing.PolicyOids != yaml.PolicyOids
            || existing.InhibitAnyPolicy != yaml.InhibitAnyPolicy;
    }

    /// <summary>
    /// Compares an existing request profile entity to a YAML definition to detect changes.
    /// </summary>
    private static bool HasRequestProfileChanged(RequestProfileEntity existing, RequestProfileYamlEntry yaml)
    {
        return existing.Description != yaml.Description
            || existing.RequireApproval != yaml.RequireApproval
            || existing.RequiredApprovalCount != yaml.RequiredApprovalCount
            || existing.SubjectDnRules != (yaml.SubjectDnRules ?? "[]")
            || existing.SanRules != (yaml.SanRules ?? "{}")
            || existing.AllowedCertProfileIds != (yaml.AllowedCertProfileIds ?? "[]");
    }

    /// <summary>
    /// Builds a YamlDotNet deserializer configured for camelCase property naming.
    /// </summary>
    private static IDeserializer BuildDeserializer()
    {
        return new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build();
    }

    #region YAML deserialization models

    /// <summary>Root object for cert-profiles.yaml.</summary>
    private class CertProfileYamlRoot
    {
        public List<CertProfileYamlEntry> Profiles { get; set; } = new();
    }

    /// <summary>
    /// A single certificate profile entry in YAML. The expiry warning keys are optional: one left
    /// out keeps the profile's current value, which <see cref="Has"/> tells apart from one given as null.
    /// </summary>
    private class CertProfileYamlEntry
    {
        private readonly HashSet<string> _present = [];
        private int? _expiryWarningPercent, _expiryAlertPercent;
        private string? _expiryWarningMaxWindow, _expiryAlertMaxWindow, _validityPeriodDefault;

        /// <summary>Whether the entry carries the property <paramref name="name"/>, even as null.</summary>
        public bool Has(string name) => _present.Contains(name);

        public string Name { get; set; } = string.Empty;
        public string? Description { get; set; }
        public bool IsCaProfile { get; set; }
        public string? KeyUsages { get; set; }
        public string? ExtendedKeyUsages { get; set; }
        public string? AllowedKeyAlgorithms { get; set; }
        public string? AllowedKeySizes { get; set; }
        public string? AllowedSignatureAlgorithms { get; set; }
        public string? ValidityPeriodMin { get; set; }
        public string? ValidityPeriodMax { get; set; }
        /// <summary>The validity a request that names none gets, ISO 8601; null or empty for the maximum, absent to keep the current value.</summary>
        public string? ValidityPeriodDefault
        {
            get => _validityPeriodDefault;
            set { _validityPeriodDefault = value; _present.Add(nameof(ValidityPeriodDefault)); }
        }
        public bool CtEnabled { get; set; }
        /// <summary>Soft expiry warning percent of the lifetime (1-100); null for the default, absent to keep the current value.</summary>
        public int? ExpiryWarningPercent
        {
            get => _expiryWarningPercent;
            set { _expiryWarningPercent = value; _present.Add(nameof(ExpiryWarningPercent)); }
        }
        /// <summary>Longest soft warning window, ISO 8601; null or empty for no cap, absent to keep the current value.</summary>
        public string? ExpiryWarningMaxWindow
        {
            get => _expiryWarningMaxWindow;
            set { _expiryWarningMaxWindow = value; _present.Add(nameof(ExpiryWarningMaxWindow)); }
        }
        /// <summary>Expiry alert percent of the lifetime (1-100); null for the default, absent to keep the current value.</summary>
        public int? ExpiryAlertPercent
        {
            get => _expiryAlertPercent;
            set { _expiryAlertPercent = value; _present.Add(nameof(ExpiryAlertPercent)); }
        }
        /// <summary>Longest alert window, ISO 8601; null or empty for no cap, absent to keep the current value.</summary>
        public string? ExpiryAlertMaxWindow
        {
            get => _expiryAlertMaxWindow;
            set { _expiryAlertMaxWindow = value; _present.Add(nameof(ExpiryAlertMaxWindow)); }
        }
        /// <summary>The certificates are renewed automatically: never warn of their expiry. Absent to keep the current value.</summary>
        public bool? ExpiryNeverWarn { get; set; }
        /// <summary>The expiry warning settings set here override the parent's instead of being held to them. Absent to keep the current value.</summary>
        public bool? ExpiryWarningOverridesParent { get; set; }
    }

    /// <summary>Root object for signing-profiles.yaml.</summary>
    private class SigningProfileYamlRoot
    {
        public List<SigningProfileYamlEntry> Profiles { get; set; } = new();
    }

    /// <summary>A single signing profile entry in YAML.</summary>
    private class SigningProfileYamlEntry
    {
        public string Name { get; set; } = string.Empty;
        public string? Description { get; set; }
        public string? AllowedAlgorithms { get; set; }
        public string? AllowedEKUs { get; set; }
        public bool IsDefault { get; set; }
        public int? MaxPathLength { get; set; }
        public string? NameConstraintsPermitted { get; set; }
        public string? NameConstraintsExcluded { get; set; }
        public string? PolicyOids { get; set; }
        public bool InhibitAnyPolicy { get; set; }
    }

    /// <summary>Root object for request-profiles.yaml.</summary>
    private class RequestProfileYamlRoot
    {
        public List<RequestProfileYamlEntry> Profiles { get; set; } = new();
    }

    /// <summary>A single request profile entry in YAML.</summary>
    private class RequestProfileYamlEntry
    {
        public string Name { get; set; } = string.Empty;
        public string? Description { get; set; }
        public bool RequireApproval { get; set; }
        public int RequiredApprovalCount { get; set; } = 1;
        public string? SubjectDnRules { get; set; }
        public string? SanRules { get; set; }
        public string? AllowedCertProfileIds { get; set; }
    }

    #endregion
}
