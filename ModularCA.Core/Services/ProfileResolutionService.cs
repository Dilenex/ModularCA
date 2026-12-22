using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using System.Text.Json;
using System.Xml;

namespace ModularCA.Core.Services;

/// <summary>
/// Resolves effective profile values by merging CA-scoped profiles with their
/// inherited parent profiles. Validates that child overrides are equal or
/// stricter than parent constraints to maintain policy hierarchies.
/// </summary>
public class ProfileResolutionService : IProfileResolutionService
{
    private readonly ModularCADbContext _db;
    private readonly ILogger<ProfileResolutionService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ProfileResolutionService"/>.
    /// </summary>
    /// <param name="db">Database context for profile lookups.</param>
    /// <param name="logger">Logger instance.</param>
    public ProfileResolutionService(ModularCADbContext db, ILogger<ProfileResolutionService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// How many ancestors resolution follows above a profile. Inheritance chains are a few levels
    /// deep (system baseline, space, CA); the bound only stops a chain the database should never
    /// hold from costing a query per row.
    /// </summary>
    internal const int MaxInheritanceDepth = 16;

    /// <summary>
    /// The effective profile: <paramref name="certProfileId"/>'s row merged with its parent's
    /// effective values (<see cref="EffectiveParentOfAsync(CertProfileEntity, CancellationToken)"/>),
    /// so every ancestor's restriction holds, not only the parent's stored row.
    /// </summary>
    /// <inheritdoc />
    public async Task<EffectiveCertProfile> ResolveCertProfileAsync(Guid certProfileId)
    {
        var child = await _db.CertProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == certProfileId);

        if (child == null)
            throw new InvalidOperationException($"Cert profile '{certProfileId}' not found.");

        return ResolveLoaded(child, await EffectiveParentOfAsync(child));
    }

    /// <summary>
    /// The effective profile: <paramref name="requestProfileId"/>'s row merged with its parent's
    /// effective values (<see cref="EffectiveParentOfAsync(RequestProfileEntity, CancellationToken)"/>),
    /// so every ancestor's restriction holds, not only the parent's stored row.
    /// </summary>
    /// <inheritdoc />
    public async Task<EffectiveRequestProfile> ResolveRequestProfileAsync(Guid requestProfileId)
    {
        var child = await _db.RequestProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == requestProfileId);

        if (child == null)
            throw new InvalidOperationException($"Request profile '{requestProfileId}' not found.");

        return ResolveLoaded(child, await EffectiveParentOfAsync(child));
    }

    /// <summary>
    /// The effective profile of <paramref name="child"/> merged with <paramref name="parent"/> when
    /// the child inherits from it, standalone otherwise or when the parent is missing. The parent
    /// must already carry its own effective values, as
    /// <see cref="EffectiveParentOf(RequestProfileEntity, Func{Guid, RequestProfileEntity?})"/>
    /// returns it; a stored row would clamp against one level only. Reads nothing from the database.
    /// </summary>
    /// <param name="child">The request profile to resolve.</param>
    /// <param name="parent">The parent <paramref name="child"/> inherits from, with its effective values, or null when there is none.</param>
    internal EffectiveRequestProfile ResolveLoaded(RequestProfileEntity child, RequestProfileEntity? parent)
        => !child.InheritanceEnabled || child.InheritsFromId == null || parent == null || parent.Id != child.InheritsFromId
            ? MapRequestProfileStandalone(child)
            : MergeRequestProfiles(child, parent);

    /// <summary>
    /// The effective profile of <paramref name="child"/>, its ancestors read through
    /// <paramref name="rowOf"/> (<see cref="EffectiveParentOf(RequestProfileEntity, Func{Guid, RequestProfileEntity?})"/>).
    /// Reads nothing from the database.
    /// </summary>
    /// <param name="child">The request profile to resolve.</param>
    /// <param name="rowOf">The stored row of a profile id, or null when there is none.</param>
    internal EffectiveRequestProfile ResolveChain(RequestProfileEntity child, Func<Guid, RequestProfileEntity?> rowOf)
        => ResolveLoaded(child, EffectiveParentOf(child, rowOf));

    /// <summary>
    /// The effective certificate profile of <paramref name="child"/> merged with
    /// <paramref name="parent"/> when the child inherits from it, standalone otherwise or when the
    /// parent is missing. The parent must already carry its own effective values, as
    /// <see cref="EffectiveParentOf(CertProfileEntity, Func{Guid, CertProfileEntity?})"/> returns
    /// it; a stored row would clamp against one level only. Reads nothing from the database.
    /// </summary>
    /// <param name="child">The certificate profile to resolve.</param>
    /// <param name="parent">The parent <paramref name="child"/> inherits from, with its effective values, or null when there is none.</param>
    internal EffectiveCertProfile ResolveLoaded(CertProfileEntity child, CertProfileEntity? parent)
        => !child.InheritanceEnabled || child.InheritsFromId == null || parent == null || parent.Id != child.InheritsFromId
            ? MapCertProfileStandalone(child)
            : MergeCertProfiles(child, parent);

    /// <summary>
    /// The effective certificate profile of <paramref name="child"/>, its ancestors read through
    /// <paramref name="rowOf"/> (<see cref="EffectiveParentOf(CertProfileEntity, Func{Guid, CertProfileEntity?})"/>).
    /// Reads nothing from the database.
    /// </summary>
    /// <param name="child">The certificate profile to resolve.</param>
    /// <param name="rowOf">The stored row of a profile id, or null when there is none.</param>
    internal EffectiveCertProfile ResolveChain(CertProfileEntity child, Func<Guid, CertProfileEntity?> rowOf)
        => ResolveLoaded(child, EffectiveParentOf(child, rowOf));

    /// <summary>
    /// The profile <paramref name="child"/> inherits from, carrying its effective values: each
    /// ancestor, from the top of the chain down, merged with the one above it, so the result holds
    /// every ancestor's restriction. Its identity, scope and inheritance columns are the parent's
    /// own. Null when <paramref name="child"/> inherits from nothing or its parent is missing. The
    /// chain ends at a missing parent, at a profile already seen (a cycle, which is logged), or after
    /// <see cref="MaxInheritanceDepth"/> ancestors; the profile it ends at stands alone.
    /// </summary>
    /// <param name="child">The certificate profile whose parent is wanted.</param>
    /// <param name="rowOf">The stored row of a profile id, or null when there is none.</param>
    internal CertProfileEntity? EffectiveParentOf(CertProfileEntity child, Func<Guid, CertProfileEntity?> rowOf)
    {
        var ancestors = Ancestors(child.Id, child, p => p.InheritanceEnabled ? p.InheritsFromId : null, p => p.Id, rowOf, "Cert");
        if (ancestors.Count == 0)
            return null;
        var effective = ancestors[^1];
        for (var i = ancestors.Count - 2; i >= 0; i--)
            effective = AsRow(MergeCertProfiles(ancestors[i], effective), ancestors[i]);
        return effective;
    }

    /// <summary>
    /// The request profile <paramref name="child"/> inherits from, carrying its effective values, as
    /// <see cref="EffectiveParentOf(CertProfileEntity, Func{Guid, CertProfileEntity?})"/> builds it
    /// for certificate profiles.
    /// </summary>
    /// <param name="child">The request profile whose parent is wanted.</param>
    /// <param name="rowOf">The stored row of a profile id, or null when there is none.</param>
    internal RequestProfileEntity? EffectiveParentOf(RequestProfileEntity child, Func<Guid, RequestProfileEntity?> rowOf)
    {
        var ancestors = Ancestors(child.Id, child, p => p.InheritanceEnabled ? p.InheritsFromId : null, p => p.Id, rowOf, "Request");
        if (ancestors.Count == 0)
            return null;
        var effective = ancestors[^1];
        for (var i = ancestors.Count - 2; i >= 0; i--)
            effective = AsRow(MergeRequestProfiles(ancestors[i], effective), ancestors[i]);
        return effective;
    }

    /// <summary>
    /// <see cref="EffectiveParentOf(CertProfileEntity, Func{Guid, CertProfileEntity?})"/> with the
    /// ancestors read from the database (<see cref="LoadCertAncestorsAsync"/>).
    /// <paramref name="child"/> itself is taken as given, so a change not yet saved is judged.
    /// </summary>
    /// <param name="child">The certificate profile whose parent is wanted.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<CertProfileEntity?> EffectiveParentOfAsync(CertProfileEntity child, CancellationToken ct = default)
    {
        var rows = await LoadCertAncestorsAsync(_db, child, ct);
        return EffectiveParentOf(child, id => rows.GetValueOrDefault(id));
    }

    /// <summary>
    /// <see cref="EffectiveParentOf(RequestProfileEntity, Func{Guid, RequestProfileEntity?})"/> with
    /// the ancestors read from the database. <paramref name="child"/> itself is taken as given.
    /// </summary>
    /// <param name="child">The request profile whose parent is wanted.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<RequestProfileEntity?> EffectiveParentOfAsync(RequestProfileEntity child, CancellationToken ct = default)
    {
        var rows = await LoadRequestAncestorsAsync(_db, child, ct);
        return EffectiveParentOf(child, id => rows.GetValueOrDefault(id));
    }

    /// <summary>
    /// The stored rows of <paramref name="child"/>'s ancestors, by id, read one level at a time up
    /// to <see cref="MaxInheritanceDepth"/>, stopping at a missing parent or a profile already read.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="child">The certificate profile whose ancestors are wanted.</param>
    /// <param name="ct">Cancellation token.</param>
    internal static async Task<Dictionary<Guid, CertProfileEntity>> LoadCertAncestorsAsync(ModularCADbContext db, CertProfileEntity child, CancellationToken ct = default)
    {
        var rows = new Dictionary<Guid, CertProfileEntity>();
        var next = child.InheritanceEnabled ? child.InheritsFromId : null;
        while (next is Guid id && id != child.Id && !rows.ContainsKey(id) && rows.Count < MaxInheritanceDepth)
        {
            var row = await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, ct);
            if (row == null)
                break;
            rows[id] = row;
            next = row.InheritanceEnabled ? row.InheritsFromId : null;
        }
        return rows;
    }

    /// <summary>
    /// The stored rows of <paramref name="child"/>'s ancestors, by id, read as
    /// <see cref="LoadCertAncestorsAsync"/> reads certificate profiles.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="child">The request profile whose ancestors are wanted.</param>
    /// <param name="ct">Cancellation token.</param>
    internal static async Task<Dictionary<Guid, RequestProfileEntity>> LoadRequestAncestorsAsync(ModularCADbContext db, RequestProfileEntity child, CancellationToken ct = default)
    {
        var rows = new Dictionary<Guid, RequestProfileEntity>();
        var next = child.InheritanceEnabled ? child.InheritsFromId : null;
        while (next is Guid id && id != child.Id && !rows.ContainsKey(id) && rows.Count < MaxInheritanceDepth)
        {
            var row = await db.RequestProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, ct);
            if (row == null)
                break;
            rows[id] = row;
            next = row.InheritanceEnabled ? row.InheritsFromId : null;
        }
        return rows;
    }

    /// <summary>
    /// The ancestors of <paramref name="child"/>, nearest first, read through <paramref name="rowOf"/>:
    /// up to a profile that inherits from nothing, a missing parent (logged), a profile already in
    /// the chain (a cycle, logged) or <see cref="MaxInheritanceDepth"/> ancestors.
    /// </summary>
    private List<T> Ancestors<T>(Guid childId, T child, Func<T, Guid?> parentIdOf, Func<T, Guid> idOf, Func<Guid, T?> rowOf, string kind)
        where T : class
    {
        var chain = new List<T>();
        var seen = new HashSet<Guid> { childId };
        var current = child;
        while (parentIdOf(current) is Guid parentId)
        {
            if (!seen.Add(parentId))
            {
                _logger.LogWarning("{Kind} profile '{ProfileId}' inherits in a cycle through '{ParentId}'. The chain stops there.",
                    kind, idOf(current), parentId);
                break;
            }
            if (chain.Count >= MaxInheritanceDepth)
            {
                _logger.LogWarning("{Kind} profile '{ChildId}' has more than {Max} ancestors. The chain stops at '{ProfileId}'.",
                    kind, childId, MaxInheritanceDepth, idOf(current));
                break;
            }
            var parent = rowOf(parentId);
            if (parent == null)
            {
                _logger.LogWarning("{Kind} profile '{ProfileId}' references non-existent parent '{ParentId}'. Treating it as standalone.",
                    kind, idOf(current), parentId);
                break;
            }
            chain.Add(parent);
            current = parent;
        }
        return chain;
    }

    /// <summary>
    /// <paramref name="profile"/> as a parent row for the profiles that inherit from it: its own
    /// identity, scope and inheritance columns, with the effective values it has under
    /// <paramref name="parent"/> (<see cref="ResolveLoaded(CertProfileEntity, CertProfileEntity?)"/>).
    /// </summary>
    /// <param name="profile">The certificate profile.</param>
    /// <param name="parent">Its parent with its effective values, or null when it inherits from none.</param>
    internal CertProfileEntity EffectiveRow(CertProfileEntity profile, CertProfileEntity? parent)
        => AsRow(ResolveLoaded(profile, parent), profile);

    /// <summary>
    /// <paramref name="stored"/> with its constraint values replaced by <paramref name="effective"/>'s:
    /// the parent row a child merges against. Identity, scope and inheritance columns stay the stored ones.
    /// </summary>
    private static CertProfileEntity AsRow(EffectiveCertProfile effective, CertProfileEntity stored) => new()
    {
        Id = stored.Id,
        Name = stored.Name,
        Description = stored.Description,
        CertificateAuthorityId = stored.CertificateAuthorityId,
        SpaceId = stored.SpaceId,
        InheritsFromId = stored.InheritsFromId,
        InheritanceEnabled = stored.InheritanceEnabled,
        CanBeDeleted = stored.CanBeDeleted,
        Revision = stored.Revision,
        ProfileHash = stored.ProfileHash,
        CreatedAt = stored.CreatedAt,
        UpdatedAt = stored.UpdatedAt,
        IsCaProfile = effective.IsCaProfile,
        KeyUsages = effective.KeyUsages,
        ExtendedKeyUsages = effective.ExtendedKeyUsages,
        ValidityPeriodMin = effective.ValidityPeriodMin,
        ValidityPeriodMax = effective.ValidityPeriodMax,
        ValidityPeriodDefault = effective.ValidityPeriodDefault,
        AllowedKeyAlgorithms = effective.AllowedKeyAlgorithms,
        AllowedKeySizes = effective.AllowedKeySizes,
        AllowedSignatureAlgorithms = effective.AllowedSignatureAlgorithms,
        CtEnabled = effective.CtEnabled,
        CtLogIds = effective.CtLogIds,
        AllowWildcard = effective.AllowWildcard,
        ExpiryWarningPercent = effective.ExpiryWarningPercent,
        ExpiryWarningMaxWindow = effective.ExpiryWarningMaxWindow,
        ExpiryAlertPercent = effective.ExpiryAlertPercent,
        ExpiryAlertMaxWindow = effective.ExpiryAlertMaxWindow,
        ExpiryNeverWarn = effective.ExpiryNeverWarn,
        ExpiryWarningOverridesParent = stored.ExpiryWarningOverridesParent,
    };

    /// <summary>
    /// <paramref name="stored"/> with its constraint values replaced by <paramref name="effective"/>'s,
    /// as <see cref="AsRow(EffectiveCertProfile, CertProfileEntity)"/> does for certificate profiles.
    /// </summary>
    private static RequestProfileEntity AsRow(EffectiveRequestProfile effective, RequestProfileEntity stored) => new()
    {
        Id = stored.Id,
        Name = stored.Name,
        Description = stored.Description,
        CertificateAuthorityId = stored.CertificateAuthorityId,
        InheritsFromId = stored.InheritsFromId,
        InheritanceEnabled = stored.InheritanceEnabled,
        CreatedAt = stored.CreatedAt,
        UpdatedAt = stored.UpdatedAt,
        SubjectDnRules = effective.SubjectDnRules,
        SanRules = effective.SanRules,
        AllowedCertProfileIds = effective.AllowedCertProfileIds,
        DefaultCertProfileId = effective.DefaultCertProfileId,
        RequireApproval = effective.RequireApproval,
        RequiredApprovalCount = effective.RequiredApprovalCount,
    };

    /// <summary>
    /// A resolver for <see cref="ResolveLoaded(RequestProfileEntity, RequestProfileEntity?)"/>,
    /// <see cref="ResolveLoaded(CertProfileEntity, CertProfileEntity?)"/> and their counterparts over a
    /// row lookup only, for code that reads the rows itself (the upgrade check reads them by column
    /// name, before the model applies). It has no database: its other methods must not be called,
    /// and certificate profile usages are compared by spelling alone, without the usage catalog.
    /// </summary>
    /// <param name="logger">Where the inheritance clamps log what they override.</param>
    internal static ProfileResolutionService ForLoadedRows(ILogger<ProfileResolutionService> logger) => new(null!, logger);

    /// <summary>
    /// What makes <paramref name="childProfileId"/> looser than the profile it inherits from, judged
    /// against that parent's effective values (<see cref="EffectiveParentOfAsync(CertProfileEntity, CancellationToken)"/>),
    /// so a limit the parent only inherits from further up binds the child too. A default validity
    /// outside the child's own effective limits is reported as the save refuses it
    /// (<see cref="ValidityDefaultRule.Problem"/>).
    /// </summary>
    /// <inheritdoc />
    public async Task<List<string>> ValidateCertProfileInheritanceAsync(Guid childProfileId)
    {
        var errors = new List<string>();

        var child = await _db.CertProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == childProfileId);

        if (child == null)
        {
            errors.Add($"Cert profile '{childProfileId}' not found.");
            return errors;
        }

        if (!child.InheritanceEnabled || child.InheritsFromId == null)
            return errors; // No inheritance, nothing to validate

        // The parent as issuance sees it, its own ancestors applied: its stored row would let a
        // child pass a limit the parent only inherits.
        var parent = await EffectiveParentOfAsync(child);

        if (parent == null)
        {
            errors.Add($"Parent cert profile '{child.InheritsFromId}' not found.");
            return errors;
        }

        // ValidityPeriodMax: child must be <= parent
        ValidateMaxDuration(child.ValidityPeriodMax, parent.ValidityPeriodMax,
            "ValidityPeriodMax", errors);

        // ValidityPeriodMin: child must be >= parent (stricter minimum)
        ValidateMinDuration(child.ValidityPeriodMin, parent.ValidityPeriodMin,
            "ValidityPeriodMin", errors);

        // ValidityPeriodDefault: within the child's own effective limits, as the save refuses it.
        var effective = MergeCertProfiles(child, parent);
        if (ValidityDefaultRule.Problem(child.ValidityPeriodDefault, child.Name, child.IsCaProfile,
                effective.ValidityPeriodMin, effective.ValidityPeriodMax) is string defaultProblem)
            errors.Add($"ValidityPeriodDefault: {defaultProblem}");

        // JSON array subset checks
        ValidateJsonArraySubset(child.KeyUsages, parent.KeyUsages,
            "KeyUsages", errors, BuildUsageComparisonKey("Standard"), CertProfileUsageValidation.StoredListUnreadable);
        ValidateJsonArraySubset(child.ExtendedKeyUsages, parent.ExtendedKeyUsages,
            "ExtendedKeyUsages", errors, BuildUsageComparisonKey("Extended"), CertProfileUsageValidation.StoredListUnreadable);
        ValidateJsonArraySubset(child.AllowedKeyAlgorithms, parent.AllowedKeyAlgorithms,
            "AllowedKeyAlgorithms", errors);
        ValidateJsonArraySubset(child.AllowedKeySizes, parent.AllowedKeySizes,
            "AllowedKeySizes", errors);
        ValidateJsonArraySubset(child.AllowedSignatureAlgorithms, parent.AllowedSignatureAlgorithms,
            "AllowedSignatureAlgorithms", errors);

        // Expiry warning: unless the child overrides, each value must warn no later than the parent's.
        var expirySources = new Dictionary<string, string>();
        ExpiryWarningRule.Merge(child, parent, expirySources, (field, own, used) =>
            errors.Add($"{field}: child value '{own}' would warn later than parent ('{used ?? "no cap"}')."));

        return errors;
    }

    /// <summary>
    /// What makes <paramref name="childProfileId"/> looser than the request profile it inherits from,
    /// judged against that parent's effective values (<see cref="EffectiveParentOfAsync(RequestProfileEntity, CancellationToken)"/>).
    /// A required approval count of 0 inherits the parent's, as resolution reads it, and is not an error. A child
    /// may list the parent's default beside its allowed list (<see cref="AllowedWithDefault"/>).
    /// </summary>
    /// <inheritdoc />
    public async Task<List<string>> ValidateRequestProfileInheritanceAsync(Guid childProfileId)
    {
        var errors = new List<string>();

        var child = await _db.RequestProfiles
            .AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == childProfileId);

        if (child == null)
        {
            errors.Add($"Request profile '{childProfileId}' not found.");
            return errors;
        }

        if (!child.InheritanceEnabled || child.InheritsFromId == null)
            return errors;

        // The parent as issuance sees it, its own ancestors applied.
        var parent = await EffectiveParentOfAsync(child);

        if (parent == null)
        {
            errors.Add($"Parent request profile '{child.InheritsFromId}' not found.");
            return errors;
        }

        // AllowedCertProfileIds: child must be a subset of what the parent designates
        ValidateJsonArraySubset(child.AllowedCertProfileIds, AllowedWithDefault(parent),
            "AllowedCertProfileIds", errors);

        // RequiredApprovalCount: child must be >= parent (stricter); 0 inherits the parent's.
        if (child.RequiredApprovalCount > 0 && child.RequiredApprovalCount < parent.RequiredApprovalCount)
        {
            errors.Add(
                $"RequiredApprovalCount: child value ({child.RequiredApprovalCount}) " +
                $"is less strict than parent ({parent.RequiredApprovalCount}).");
        }

        return errors;
    }

    // ── Mapping helpers (standalone — no merge) ──────────────────────────

    /// <summary>
    /// Maps a standalone cert profile entity to an effective profile with all fields marked as "overridden".
    /// </summary>
    private static EffectiveCertProfile MapCertProfileStandalone(CertProfileEntity entity)
    {
        return new EffectiveCertProfile
        {
            SourceProfileId = entity.Id,
            ParentProfileId = null,
            Name = entity.Name,
            Description = entity.Description,
            IsCaProfile = entity.IsCaProfile,
            KeyUsages = entity.KeyUsages,
            ExtendedKeyUsages = entity.ExtendedKeyUsages,
            ValidityPeriodMin = entity.ValidityPeriodMin,
            ValidityPeriodMax = entity.ValidityPeriodMax,
            ValidityPeriodDefault = entity.ValidityPeriodDefault,
            AllowedKeyAlgorithms = entity.AllowedKeyAlgorithms,
            AllowedKeySizes = entity.AllowedKeySizes,
            AllowedSignatureAlgorithms = entity.AllowedSignatureAlgorithms,
            CtEnabled = entity.CtEnabled,
            CtLogIds = entity.CtLogIds,
            AllowWildcard = entity.AllowWildcard,
            ExpiryWarningPercent = entity.ExpiryWarningPercent,
            ExpiryWarningMaxWindow = entity.ExpiryWarningMaxWindow,
            ExpiryAlertPercent = entity.ExpiryAlertPercent,
            ExpiryAlertMaxWindow = entity.ExpiryAlertMaxWindow,
            ExpiryNeverWarn = entity.ExpiryNeverWarn,
            ExpiryWarningOverridesParent = entity.ExpiryWarningOverridesParent,
            FieldSources = new Dictionary<string, string>() // Empty — all fields are "own"
        };
    }

    /// <summary>
    /// Maps a standalone request profile entity to an effective profile with no inheritance.
    /// </summary>
    private static EffectiveRequestProfile MapRequestProfileStandalone(RequestProfileEntity entity)
    {
        return new EffectiveRequestProfile
        {
            SourceProfileId = entity.Id,
            ParentProfileId = null,
            Name = entity.Name,
            Description = entity.Description,
            SubjectDnRules = entity.SubjectDnRules,
            SanRules = entity.SanRules,
            AllowedCertProfileIds = entity.AllowedCertProfileIds,
            DefaultCertProfileId = entity.DefaultCertProfileId,
            RequireApproval = entity.RequireApproval,
            RequiredApprovalCount = entity.RequiredApprovalCount,
            FieldSources = new Dictionary<string, string>()
        };
    }

    // ── Merge helpers ────────────────────────────────────────────────────

    /// <summary>
    /// Merges a child cert profile with its parent, producing an effective profile
    /// where child overrides take precedence and unset child fields inherit from parent.
    /// CLM-002: Enforces that CA profile overrides are equal or stricter than the
    /// parent (system) profile. If a CA profile attempts to weaken a constraint,
    /// the stricter parent value is used and a warning is logged. The expiry warning settings
    /// follow <see cref="ExpiryWarningRule.Merge"/>: clamped the same way unless the child declares
    /// <see cref="CertProfileEntity.ExpiryWarningOverridesParent"/>. The default validity is the
    /// child's, or the parent's when the child sets none, held within the merged minimum and maximum.
    /// </summary>
    private EffectiveCertProfile MergeCertProfiles(CertProfileEntity child, CertProfileEntity parent)
    {
        var sources = new Dictionary<string, string>();

        // CLM-002: Enforce boolean restrictions — a child may narrow, never widen.
        //
        // The IsCaProfile clamp was inverted in both directions. It forced a child to TRUE when
        // the parent was a CA profile and the child was not — but a leaf profile inheriting from
        // a CA profile is narrowing, which is exactly what this model is supposed to permit, and
        // forcing it back to true silently turned a leaf-issuing profile into one that stamps
        // basicConstraints cA=TRUE. Meanwhile the genuine escalation — a leaf-only parent with a
        // child claiming IsCaProfile — was not checked at all, so a space admin editing a
        // CA-scoped profile that inherits from the system "TLS Server" profile could set
        // IsCaProfile and have CertificateBuilderService emit cA=TRUE plus keyCertSign|cRLSign,
        // minting a sub-CA from a leaf-only policy.
        //
        // Note AllowWildcard immediately below already had the direction right, which is the
        // clearest evidence this was a slip rather than a deliberate asymmetry.
        var effectiveIsCaProfile = child.IsCaProfile;
        if (!parent.IsCaProfile && child.IsCaProfile)
        {
            _logger.LogWarning(
                "CLM-002: Cert profile '{ChildId}' attempts to set IsCaProfile which parent '{ParentId}' does not permit. Using parent value (false).",
                child.Id, parent.Id);
            effectiveIsCaProfile = false;
        }

        var effectiveAllowWildcard = child.AllowWildcard;
        if (!parent.AllowWildcard && child.AllowWildcard)
        {
            _logger.LogWarning(
                "CLM-002: Cert profile '{ChildId}' attempts to enable AllowWildcard which parent '{ParentId}' disables. Using parent value (false).",
                child.Id, parent.Id);
            effectiveAllowWildcard = false;
        }

        var effectiveCtEnabled = child.CtEnabled;
        if (parent.CtEnabled && !child.CtEnabled)
        {
            _logger.LogWarning(
                "CLM-002: Cert profile '{ChildId}' attempts to disable CtEnabled which parent '{ParentId}' requires. Using parent value (true).",
                child.Id, parent.Id);
            effectiveCtEnabled = true;
        }

        // CLM-002: Enforce ValidityPeriodMax — child must be <= parent (shorter or equal)
        var mergedValidityMax = MergeNullableString(child.ValidityPeriodMax, parent.ValidityPeriodMax, nameof(EffectiveCertProfile.ValidityPeriodMax), sources);
        mergedValidityMax = ClampMaxDuration(mergedValidityMax, parent.ValidityPeriodMax,
            nameof(EffectiveCertProfile.ValidityPeriodMax), child.Id, parent.Id);

        // CLM-002: Enforce ValidityPeriodMin — child must be >= parent (larger or equal)
        var mergedValidityMin = MergeNullableString(child.ValidityPeriodMin, parent.ValidityPeriodMin, nameof(EffectiveCertProfile.ValidityPeriodMin), sources);
        mergedValidityMin = ClampMinDuration(mergedValidityMin, parent.ValidityPeriodMin,
            nameof(EffectiveCertProfile.ValidityPeriodMin), child.Id, parent.Id);

        // The default is the child's or the parent's, held within the merged limits: a child's
        // default is bounded by its own effective maximum and minimum, not by the parent's default.
        var mergedValidityDefault = MergeNullableString(child.ValidityPeriodDefault, parent.ValidityPeriodDefault, nameof(EffectiveCertProfile.ValidityPeriodDefault), sources);
        mergedValidityDefault = ClampMaxDuration(mergedValidityDefault, mergedValidityMax,
            nameof(EffectiveCertProfile.ValidityPeriodDefault), child.Id, parent.Id);
        mergedValidityDefault = ClampMinDuration(mergedValidityDefault, mergedValidityMin,
            nameof(EffectiveCertProfile.ValidityPeriodDefault), child.Id, parent.Id);

        // CLM-002: Enforce JSON array subset — child must be a subset of parent
        var mergedKeyAlgorithms = ClampJsonArraySubset(
            MergeJsonArray(child.AllowedKeyAlgorithms, parent.AllowedKeyAlgorithms, nameof(EffectiveCertProfile.AllowedKeyAlgorithms), sources),
            parent.AllowedKeyAlgorithms, nameof(EffectiveCertProfile.AllowedKeyAlgorithms), child.Id, parent.Id,
            parentUnreadable: NotAStringList);
        var mergedKeySizes = ClampJsonArraySubset(
            MergeJsonArray(child.AllowedKeySizes, parent.AllowedKeySizes, nameof(EffectiveCertProfile.AllowedKeySizes), sources),
            parent.AllowedKeySizes, nameof(EffectiveCertProfile.AllowedKeySizes), child.Id, parent.Id,
            parentUnreadable: NotAStringList);
        var mergedSigAlgorithms = ClampJsonArraySubset(
            MergeJsonArray(child.AllowedSignatureAlgorithms, parent.AllowedSignatureAlgorithms, nameof(EffectiveCertProfile.AllowedSignatureAlgorithms), sources),
            parent.AllowedSignatureAlgorithms, nameof(EffectiveCertProfile.AllowedSignatureAlgorithms), child.Id, parent.Id,
            parentUnreadable: NotAStringList);

        // KeyUsages and ExtendedKeyUsages were the two constrained lists that went straight to
        // MergeJsonArray with no clamp, so a non-empty child list was taken verbatim and could
        // name usages the parent never allowed — a CA-scoped child inheriting from a system
        // profile limited to serverAuth could add codeSigning, or add the KeyUsage bits that make
        // a certificate a signing authority. ValidateCertProfileInheritanceAsync does check the
        // subset, but it is only reachable from an admin preview endpoint; issuance calls
        // ResolveCertProfileAsync, which is this path. A parent list that cannot be read is passed
        // on as it is, so issuance refuses rather than the child's list escaping it.
        // Blank text and a JSON null count as unreadable here: read as "no usages", they would
        // issue with no usage extension at all.
        var mergedKeyUsages = ClampJsonArraySubset(
            MergeUsageList(child.KeyUsages, parent.KeyUsages, nameof(EffectiveCertProfile.KeyUsages), sources),
            parent.KeyUsages, nameof(EffectiveCertProfile.KeyUsages), child.Id, parent.Id,
            BuildUsageComparisonKey("Standard"), parentUnreadable: CertProfileUsageValidation.StoredListUnreadable);
        var mergedExtendedKeyUsages = ClampJsonArraySubset(
            MergeUsageList(child.ExtendedKeyUsages, parent.ExtendedKeyUsages, nameof(EffectiveCertProfile.ExtendedKeyUsages), sources),
            parent.ExtendedKeyUsages, nameof(EffectiveCertProfile.ExtendedKeyUsages), child.Id, parent.Id,
            BuildUsageComparisonKey("Extended"), parentUnreadable: CertProfileUsageValidation.StoredListUnreadable);

        // CLM-002 for the expiry warning: a child warns no later than its parent unless it
        // declares that its settings override the parent's.
        var expiry = ExpiryWarningRule.Merge(child, parent, sources, (field, own, used) =>
            _logger.LogWarning(
                "CLM-002: Cert profile '{ChildId}' {Field} '{ChildVal}' would warn later than parent '{ParentId}' allows. Using '{ParentVal}'.",
                child.Id, field, own, parent.Id, used ?? "the parent's setting"));

        var result = new EffectiveCertProfile
        {
            SourceProfileId = child.Id,
            ParentProfileId = parent.Id,

            ExpiryWarningPercent = expiry.WarningPercent,
            ExpiryWarningMaxWindow = expiry.WarningMaxWindow,
            ExpiryAlertPercent = expiry.AlertPercent,
            ExpiryAlertMaxWindow = expiry.AlertMaxWindow,
            ExpiryNeverWarn = expiry.NeverWarn,
            ExpiryWarningOverridesParent = child.ExpiryWarningOverridesParent,

            // Identity fields always come from the child
            Name = child.Name,
            Description = child.Description,

            // Boolean fields — clamped above
            IsCaProfile = effectiveIsCaProfile,
            CtEnabled = effectiveCtEnabled,
            AllowWildcard = effectiveAllowWildcard,

            // JSON array fields — clamped above
            KeyUsages = mergedKeyUsages,
            ExtendedKeyUsages = mergedExtendedKeyUsages,

            // String fields: merge with fallback to parent
            ValidityPeriodMin = mergedValidityMin,
            ValidityPeriodMax = mergedValidityMax,
            ValidityPeriodDefault = mergedValidityDefault,
            CtLogIds = MergeNullableString(child.CtLogIds, parent.CtLogIds, nameof(EffectiveCertProfile.CtLogIds), sources),

            // JSON array fields — clamped above
            AllowedKeyAlgorithms = mergedKeyAlgorithms,
            AllowedKeySizes = mergedKeySizes,
            AllowedSignatureAlgorithms = mergedSigAlgorithms,

            FieldSources = sources
        };

        // Mark identity fields
        sources[nameof(EffectiveCertProfile.Name)] = "overridden";
        sources[nameof(EffectiveCertProfile.Description)] = "overridden";

        // Mark boolean fields
        sources[nameof(EffectiveCertProfile.IsCaProfile)] = "overridden";
        sources[nameof(EffectiveCertProfile.CtEnabled)] = "overridden";

        return result;
    }

    /// <summary>
    /// Merges a child request profile with its parent, producing an effective profile
    /// where child overrides take precedence and unset child fields inherit from parent.
    /// CLM-002: Enforces that CA request profile overrides are equal or stricter than
    /// the parent. If a CA profile attempts to weaken a constraint, the stricter parent
    /// value is used and a warning is logged. The allowed certificate profiles are held to the
    /// parent's allowed list plus its default (<see cref="AllowedWithDefault"/>); a child list none
    /// of which the parent designates takes that set rather than an empty, unrestricted list.
    /// </summary>
    private EffectiveRequestProfile MergeRequestProfiles(RequestProfileEntity child, RequestProfileEntity parent)
    {
        var sources = new Dictionary<string, string>();

        // CLM-002: Enforce RequireApproval — if parent requires approval, child cannot disable it
        var effectiveRequireApproval = child.RequireApproval;
        if (parent.RequireApproval && !child.RequireApproval)
        {
            _logger.LogWarning(
                "CLM-002: Request profile '{ChildId}' attempts to disable RequireApproval which parent '{ParentId}' requires. Using parent value (true).",
                child.Id, parent.Id);
            effectiveRequireApproval = true;
        }

        // CLM-002: Enforce RequiredApprovalCount — child must be >= parent (stricter)
        var effectiveApprovalCount = child.RequiredApprovalCount > 0 ? child.RequiredApprovalCount : parent.RequiredApprovalCount;
        if (child.RequiredApprovalCount > 0 && child.RequiredApprovalCount < parent.RequiredApprovalCount)
        {
            _logger.LogWarning(
                "CLM-002: Request profile '{ChildId}' RequiredApprovalCount ({ChildVal}) is less strict than parent '{ParentId}' ({ParentVal}). Using parent value.",
                child.Id, child.RequiredApprovalCount, parent.Id, parent.RequiredApprovalCount);
            effectiveApprovalCount = parent.RequiredApprovalCount;
        }

        // CLM-002: Enforce AllowedCertProfileIds — child must be a subset of what the parent
        // designates: its allowed list and its default, or the default alone when the list is
        // empty. A child list
        // nothing of which survives takes that set, never an empty (unrestricted) list, and a
        // parent list that cannot be read is taken as it is, which the pair rule reads as
        // allowing nothing.
        var mergedCertProfileIds = ClampJsonArraySubset(
            MergeJsonArray(child.AllowedCertProfileIds, parent.AllowedCertProfileIds, nameof(EffectiveRequestProfile.AllowedCertProfileIds), sources),
            AllowedWithDefault(parent), nameof(EffectiveRequestProfile.AllowedCertProfileIds), child.Id, parent.Id,
            parentUnreadable: ModularCA.Core.Helpers.RequestProfileCertProfiles.AllowedListUnreadable);

        var result = new EffectiveRequestProfile
        {
            SourceProfileId = child.Id,
            ParentProfileId = parent.Id,

            // Identity fields always come from the child
            Name = child.Name,
            Description = child.Description,

            // Boolean fields — clamped above
            RequireApproval = effectiveRequireApproval,

            // Name rules: merged, never looser than the parent's
            SubjectDnRules = RequestProfileInheritance.MergeSubjectRules(child.SubjectDnRules, parent.SubjectDnRules),
            SanRules = RequestProfileInheritance.MergeSanRules(child.SanRules, parent.SanRules),
            AllowedCertProfileIds = mergedCertProfileIds,

            // Guid? field: use child if set and the parent allows it, else parent
            DefaultCertProfileId = ClampDefaultCertProfile(child, parent),

            // Int field — clamped above
            RequiredApprovalCount = effectiveApprovalCount,

            FieldSources = sources
        };

        // Mark identity fields
        sources[nameof(EffectiveRequestProfile.Name)] = "overridden";
        sources[nameof(EffectiveRequestProfile.Description)] = "overridden";

        // Mark boolean fields
        sources[nameof(EffectiveRequestProfile.RequireApproval)] = "overridden";

        // Mark the name rules and DefaultCertProfileId
        sources[nameof(EffectiveRequestProfile.SubjectDnRules)] = IsEmptyJsonArray(child.SubjectDnRules) ? "inherited" : "overridden";
        sources[nameof(EffectiveRequestProfile.SanRules)] =
            string.IsNullOrWhiteSpace(child.SanRules) || child.SanRules.Trim() == "{}" ? "inherited" : "overridden";
        sources[nameof(EffectiveRequestProfile.DefaultCertProfileId)] =
            result.DefaultCertProfileId == child.DefaultCertProfileId && child.DefaultCertProfileId != null ? "overridden" : "inherited";

        // Mark RequiredApprovalCount
        sources[nameof(EffectiveRequestProfile.RequiredApprovalCount)] =
            child.RequiredApprovalCount > 0 ? "overridden" : "inherited";

        return result;
    }

    /// <summary>
    /// Whether <paramref name="json"/> does not read as a JSON array of strings, as issuance
    /// reads the key algorithm, key size and signature algorithm lists (an unreadable one fails
    /// the issuance there).
    /// </summary>
    private static bool NotAStringList(string json)
    {
        try
        {
            JsonSerializer.Deserialize<List<string>>(json);
            return false;
        }
        catch (JsonException)
        {
            return true;
        }
    }

    /// <summary>
    /// The certificate profiles <paramref name="parent"/> lets a child list: its allowed list with
    /// its default added. A parent with a default and an empty list designates only that default,
    /// so a child is held to it. With no default, an empty list stays empty, which means no
    /// restriction; an unreadable list is returned as it is.
    /// </summary>
    internal static string AllowedWithDefault(RequestProfileEntity parent)
    {
        var allowed = parent.AllowedCertProfileIds;
        if (parent.DefaultCertProfileId is not Guid designatedDefault)
            return allowed;
        if (string.IsNullOrWhiteSpace(allowed) || IsEmptyJsonArray(allowed))
            return JsonSerializer.Serialize(new[] { designatedDefault.ToString() });
        try
        {
            var items = JsonSerializer.Deserialize<List<string>>(allowed) ?? [];
            if (items.Count == 0)
                return JsonSerializer.Serialize(new[] { designatedDefault.ToString() });
            if (items.Any(i => string.Equals(i, designatedDefault.ToString(), StringComparison.OrdinalIgnoreCase)))
                return allowed;
            items.Add(designatedDefault.ToString());
            return JsonSerializer.Serialize(items);
        }
        catch (JsonException)
        {
            return allowed;
        }
    }

    /// <summary>
    /// CLM-002: the child's default certificate profile when the parent designates it or
    /// designates none, otherwise the parent's: a child's default would otherwise add a
    /// certificate profile the parent does not allow.
    /// </summary>
    private Guid? ClampDefaultCertProfile(RequestProfileEntity child, RequestProfileEntity parent)
    {
        if (child.DefaultCertProfileId is not Guid childDefault)
            return parent.DefaultCertProfileId;
        var designated = Helpers.RequestProfileCertProfiles.DesignatedIds(parent.DefaultCertProfileId, parent.AllowedCertProfileIds);
        if (designated.Count == 0 || designated.Contains(childDefault))
            return childDefault;
        _logger.LogWarning(
            "CLM-002: Request profile '{ChildId}' default certificate profile '{ChildVal}' is not one parent '{ParentId}' designates. Using parent value.",
            child.Id, childDefault, parent.Id);
        return parent.DefaultCertProfileId;
    }

    // ── Field merge primitives ───────────────────────────────────────────

    /// <summary>
    /// Merges a non-nullable string field. If the child value is non-empty, it overrides; otherwise inherits from parent.
    /// </summary>
    private static string MergeString(string? child, string? parent, string fieldName, Dictionary<string, string> sources)
    {
        if (!string.IsNullOrEmpty(child))
        {
            sources[fieldName] = "overridden";
            return child;
        }
        sources[fieldName] = "inherited";
        return parent ?? string.Empty;
    }


    /// <summary>
    /// Merges a nullable string field. If the child value is non-empty, it overrides; otherwise inherits from parent.
    /// </summary>
    private static string? MergeNullableString(string? child, string? parent, string fieldName, Dictionary<string, string> sources)
    {
        if (!string.IsNullOrEmpty(child))
        {
            sources[fieldName] = "overridden";
            return child;
        }
        sources[fieldName] = parent != null ? "inherited" : "inherited";
        return parent;
    }

    /// <summary>
    /// Merges a JSON array field. Treats an empty array or null/empty as "not set" (inherit from
    /// parent). Any non-empty array in the child is treated as an override.
    /// <para>
    /// KeyUsages and ExtendedKeyUsages used to route through <see cref="MergeString"/> instead,
    /// which tests only <c>string.IsNullOrEmpty</c> — and <c>"[]"</c> is a two-character string, so
    /// an empty child array counted as a deliberate override and the parent's list was discarded.
    /// Downstream, <c>IssuanceValidationService.SetupAllowedExtendedOids</c> short-circuits on an
    /// empty cert-profile list and emits no EKU extension at all, so an empty array anywhere in the
    /// chain silently stripped EKUs from every certificate issued under that profile — no error, no
    /// log. Emptiness is now decided by parsing rather than by an exact <c>"[]"</c> compare, so a
    /// whitespace variant such as <c>"[ ]"</c> cannot reintroduce it.
    /// </para>
    /// <para>
    /// TRADE-OFF, deliberate: a child cannot express "explicitly none" while its parent declares
    /// some. That is the safer reading — <c>ValidateJsonArraySubset</c> already treats an empty
    /// child as trivially valid, so the alternative lets a profile silently drop to no-usages while
    /// passing every check. An explicit clear should be a distinct marker, not an empty array that
    /// is indistinguishable from an unset field.
    /// </para>
    /// </summary>
    private static string MergeJsonArray(string child, string parent, string fieldName, Dictionary<string, string> sources)
    {
        // Empty child array means "inherit all from parent" (permissive inheritance).
        // Non-empty child array intersects with parent array (restrictive inheritance).
        if (!IsEmptyJsonArray(child))
        {
            sources[fieldName] = "overridden";
            return child;
        }
        sources[fieldName] = "inherited";
        return parent;
    }

    /// <summary>
    /// <see cref="MergeJsonArray"/> for a usage list. A child list that is blank text or a JSON
    /// <c>null</c> (<see cref="CertProfileUsageValidation.StoredListUnreadable"/>) inherits the
    /// parent's usages when the parent lists any, and otherwise stays as it is, so issuance
    /// refuses it rather than issuing with no usage extension.
    /// </summary>
    private static string MergeUsageList(string child, string parent, string fieldName, Dictionary<string, string> sources)
    {
        var merged = MergeJsonArray(child, parent, fieldName, sources);
        if (!CertProfileUsageValidation.StoredListUnreadable(child) || !IsEmptyJsonArray(merged))
            return merged;
        sources[fieldName] = "overridden";
        return child;
    }

    /// <summary>
    /// True when <paramref name="value"/> carries no entries: null, whitespace, or a JSON array with
    /// zero elements. Malformed JSON counts as NON-empty so a corrupt value surfaces downstream
    /// rather than being silently replaced by the parent's list.
    /// </summary>
    private static bool IsEmptyJsonArray(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(value);
            return parsed is null || parsed.Count == 0;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // ── Validation helpers ───────────────────────────────────────────────

    /// <summary>
    /// Validates that the child's maximum duration does not exceed the parent's maximum duration.
    /// Uses <see cref="XmlConvert.ToTimeSpan"/> to parse ISO 8601 duration strings.
    /// </summary>
    private static void ValidateMaxDuration(string? childValue, string? parentValue, string fieldName, List<string> errors)
    {
        if (string.IsNullOrEmpty(childValue) || string.IsNullOrEmpty(parentValue))
            return; // No constraint to validate

        try
        {
            var childSpan = XmlConvert.ToTimeSpan(childValue);
            var parentSpan = XmlConvert.ToTimeSpan(parentValue);

            if (childSpan > parentSpan)
            {
                errors.Add(
                    $"{fieldName}: child value '{childValue}' ({childSpan.TotalDays:F0}d) " +
                    $"exceeds parent '{parentValue}' ({parentSpan.TotalDays:F0}d).");
            }
        }
        catch (FormatException)
        {
            errors.Add($"{fieldName}: unable to parse duration values (child='{childValue}', parent='{parentValue}').");
        }
    }

    /// <summary>
    /// Validates that the child's minimum duration is not shorter than the parent's minimum duration.
    /// A shorter minimum would weaken the parent's constraint, allowing certificates with
    /// validity periods below what the parent policy intended.
    /// Uses <see cref="XmlConvert.ToTimeSpan"/> to parse ISO 8601 duration strings.
    /// </summary>
    private static void ValidateMinDuration(string? childValue, string? parentValue, string fieldName, List<string> errors)
    {
        if (string.IsNullOrEmpty(childValue) || string.IsNullOrEmpty(parentValue))
            return; // No constraint to validate

        try
        {
            var childSpan = XmlConvert.ToTimeSpan(childValue);
            var parentSpan = XmlConvert.ToTimeSpan(parentValue);

            if (childSpan < parentSpan)
            {
                errors.Add(
                    $"{fieldName}: child value '{childValue}' ({childSpan.TotalDays:F0}d) " +
                    $"is shorter than parent '{parentValue}' ({parentSpan.TotalDays:F0}d).");
            }
        }
        catch (FormatException)
        {
            errors.Add($"{fieldName}: unable to parse duration values (child='{childValue}', parent='{parentValue}').");
        }
    }

    /// <summary>
    /// Validates that the child's JSON array values are a subset of the parent's values.
    /// Empty child arrays are treated as "inherit all" and pass validation.
    /// Empty parent arrays are treated as "no restriction" so any child value is allowed.
    /// A list <paramref name="unreadable"/> says cannot be read, on either side, is an error.
    /// </summary>
    private static void ValidateJsonArraySubset(string childJson, string parentJson, string fieldName, List<string> errors,
        Func<string, string>? comparisonKey = null, Func<string, bool>? unreadable = null)
    {
        if (unreadable != null && (unreadable(childJson) || unreadable(parentJson)))
        {
            errors.Add($"{fieldName}: unable to parse JSON array values for subset comparison.");
            return;
        }

        if (string.IsNullOrEmpty(childJson) || childJson == "[]")
            return; // Child inherits, no override to validate

        if (string.IsNullOrEmpty(parentJson) || parentJson == "[]")
            return; // Parent has no restriction, child can set anything

        try
        {
            var childItems = JsonSerializer.Deserialize<List<string>>(childJson) ?? new List<string>();
            var parentItems = JsonSerializer.Deserialize<List<string>>(parentJson) ?? new List<string>();
            if (parentItems.Count == 0)
                return; // Parent has no restriction, however the empty list is written

            var key = comparisonKey ?? (item => item);
            var parentSet = new HashSet<string>(parentItems.Select(key), StringComparer.OrdinalIgnoreCase);
            var violations = childItems.Where(item => !parentSet.Contains(key(item))).ToList();

            if (violations.Count > 0)
            {
                errors.Add(
                    $"{fieldName}: child contains values not in parent: [{string.Join(", ", violations)}]. " +
                    $"Parent allows: [{string.Join(", ", parentItems)}].");
            }
        }
        catch (JsonException)
        {
            errors.Add($"{fieldName}: unable to parse JSON array values for subset comparison.");
        }
    }

    /// <summary>
    /// Builds a function that reduces any accepted spelling of a key usage to one comparison key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The subset comparisons below were ordinal string matches, and the two sides of the
    /// comparison are written by different producers: the bootstrap seeder stores <b>OIDs</b>
    /// ("1.3.6.1.5.5.7.3.1") on the system profiles that act as parents, while the admin UI's
    /// cert-profile editor writes <b>friendly names</b> ("smartcardLogon") on the CA-scoped
    /// children. Nothing matched.
    /// </para>
    /// <para>
    /// The consequence was not a dropped entry, it was an inverted one. When no child value
    /// matched, the clamp treated the child's list as entirely disallowed and fell back to the
    /// parent's list — so a child profile requesting <c>clientAuth, smartcardLogon</c> under the
    /// six-EKU bootstrap parent produced a certificate carrying the parent's six and not the two
    /// that were asked for. The profile plainly listed Smart Card Logon; the certificate did not
    /// have it.
    /// </para>
    /// <para>
    /// This is the third time this codebase has paid for comparing usage spellings directly —
    /// see <see cref="UsageCatalogResolver"/> and <c>IssuanceValidationService.SetupAllowedExtendedOids</c>
    /// — so the comparison goes through the same catalog those use. Entries absent from the
    /// catalog fall back to <see cref="UsageCatalogResolver.Canonicalize"/> so two spellings of an
    /// unknown usage still agree with each other.
    /// </para>
    /// </remarks>
    /// <param name="keyUsageKind">The OIDOptions discriminator: "Standard" or "Extended".</param>
    private Func<string, string> BuildUsageComparisonKey(string keyUsageKind)
    {
        if (_db == null)
            return raw => UsageCatalogResolver.Canonicalize(raw);
        var catalog = _db.OIDOptions
            .Where(o => o.KeyUsage == keyUsageKind)
            .Select(o => new { o.OID, o.FriendlyName })
            .ToList();

        var lookup = UsageCatalogResolver.BuildLookup(
            catalog.Select(e => ((string?)e.OID, (string?)e.FriendlyName)),
            e => e.Oid!);

        return raw => UsageCatalogResolver.Resolve(lookup, raw) ?? UsageCatalogResolver.Canonicalize(raw);
    }

    // ── CLM-002: Merge-time clamping helpers ────────────────────────────────

    /// <summary>
    /// CLM-002: Clamps a maximum duration so that the merged value does not exceed
    /// the parent's maximum. If the merged value is longer than the parent allows,
    /// the parent value is used and a warning is logged.
    /// </summary>
    private string? ClampMaxDuration(string? mergedValue, string? parentValue, string fieldName, Guid childId, Guid parentId)
    {
        if (string.IsNullOrEmpty(mergedValue) || string.IsNullOrEmpty(parentValue))
            return mergedValue;

        try
        {
            var mergedSpan = XmlConvert.ToTimeSpan(mergedValue);
            var parentSpan = XmlConvert.ToTimeSpan(parentValue);

            if (mergedSpan > parentSpan)
            {
                _logger.LogWarning(
                    "CLM-002: Profile '{ChildId}' {Field} '{MergedVal}' exceeds parent '{ParentId}' limit '{ParentVal}'. Clamping to parent value.",
                    childId, fieldName, mergedValue, parentId, parentValue);
                return parentValue;
            }
        }
        catch (FormatException)
        {
            _logger.LogWarning(
                "CLM-002: Unable to parse {Field} durations for profile '{ChildId}' (merged='{MergedVal}', parent='{ParentVal}'). Keeping merged value.",
                fieldName, childId, mergedValue, parentValue);
        }

        return mergedValue;
    }

    /// <summary>
    /// CLM-002: Clamps a minimum duration so that the merged value is not shorter
    /// than the parent's minimum. If the merged value is shorter than the parent requires,
    /// the parent value is used and a warning is logged.
    /// </summary>
    private string? ClampMinDuration(string? mergedValue, string? parentValue, string fieldName, Guid childId, Guid parentId)
    {
        if (string.IsNullOrEmpty(mergedValue) || string.IsNullOrEmpty(parentValue))
            return mergedValue;

        try
        {
            var mergedSpan = XmlConvert.ToTimeSpan(mergedValue);
            var parentSpan = XmlConvert.ToTimeSpan(parentValue);

            if (mergedSpan < parentSpan)
            {
                _logger.LogWarning(
                    "CLM-002: Profile '{ChildId}' {Field} '{MergedVal}' is shorter than parent '{ParentId}' minimum '{ParentVal}'. Clamping to parent value.",
                    childId, fieldName, mergedValue, parentId, parentValue);
                return parentValue;
            }
        }
        catch (FormatException)
        {
            _logger.LogWarning(
                "CLM-002: Unable to parse {Field} durations for profile '{ChildId}' (merged='{MergedVal}', parent='{ParentVal}'). Keeping merged value.",
                fieldName, childId, mergedValue, parentValue);
        }

        return mergedValue;
    }

    /// <summary>
    /// CLM-002: Clamps a JSON array so that the merged value is a subset of the parent's
    /// allowed values. Any items in the merged set that are not in the parent set are
    /// removed and a warning is logged. When <paramref name="parentUnreadable"/> says the
    /// parent's list cannot be read as its consumers read it, that list is returned as it is, so
    /// the child is held to a list that allows nothing rather than left unclamped or wider. Any
    /// other parent list with no entries, however it is written, restricts nothing, and the
    /// child's list stands.
    /// </summary>
    private string ClampJsonArraySubset(string mergedJson, string parentJson, string fieldName, Guid childId, Guid parentId,
        Func<string, string>? comparisonKey = null, Func<string, bool>? parentUnreadable = null)
    {
        if (string.IsNullOrEmpty(parentJson))
            return mergedJson; // Parent has no restriction

        if (parentUnreadable != null && parentUnreadable(parentJson))
        {
            _logger.LogWarning(
                "CLM-002: Parent '{ParentId}' {Field} cannot be read; profile '{ChildId}' is held to it and allows nothing.",
                parentId, fieldName, childId);
            return parentJson;
        }

        if (IsEmptyJsonArray(parentJson) || IsEmptyJsonArray(mergedJson))
            return mergedJson;

        try
        {
            var mergedItems = JsonSerializer.Deserialize<List<string>>(mergedJson) ?? new List<string>();
            var parentItems = JsonSerializer.Deserialize<List<string>>(parentJson) ?? new List<string>();

            // Compare on a canonical key, not the raw string — see BuildUsageComparisonKey. The
            // items themselves are returned unchanged; only the comparison is normalized, so
            // downstream resolution still sees whatever spelling the profile author used.
            var key = comparisonKey ?? (item => item);
            var parentSet = new HashSet<string>(parentItems.Select(key), StringComparer.OrdinalIgnoreCase);
            var violations = mergedItems.Where(item => !parentSet.Contains(key(item))).ToList();

            if (violations.Count > 0)
            {
                _logger.LogWarning(
                    "CLM-002: Profile '{ChildId}' {Field} contains values not allowed by parent '{ParentId}': [{Violations}]. Removing non-subset items.",
                    childId, fieldName, parentId, string.Join(", ", violations));

                var clamped = mergedItems.Where(item => parentSet.Contains(key(item))).ToList();

                // A child whose list is entirely disallowed by the parent leaves nothing behind,
                // and an empty list does NOT mean "nothing is permitted" downstream — every
                // consumer reads it as "no restriction configured"
                // (IssuanceValidationService gates on `validKeySizes?.Count > 0`). Serializing the
                // empty result would therefore turn the parent's restriction into no restriction
                // at all: parent allows only 4096, child asks for only 2048, and issuance then
                // accepts any key size, including sizes neither profile ever listed.
                //
                // Fall back to the parent's list. The child asked for values it may not have, so
                // the parent's restriction is the binding one — never wider than the parent, which
                // is the invariant this whole method exists to hold.
                if (clamped.Count == 0)
                {
                    _logger.LogWarning(
                        "CLM-002: Profile '{ChildId}' {Field} is disjoint from parent '{ParentId}' — no value survives the clamp. " +
                        "Falling back to the parent's list; an empty list would read as 'no restriction'.",
                        childId, fieldName, parentId);
                    return parentJson;
                }

                return JsonSerializer.Serialize(clamped);
            }
        }
        catch (JsonException)
        {
            _logger.LogWarning(
                "CLM-002: Unable to parse {Field} JSON arrays for profile '{ChildId}'. Keeping merged value.",
                fieldName, childId);
        }

        return mergedJson;
    }
}
