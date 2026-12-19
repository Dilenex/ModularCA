using System.Data;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.ProfileUsage;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>The six kinds of profile, as <see cref="ProfileUsage"/> reads them.</summary>
public enum ProfileKind
{
    /// <summary>An X.509 certificate profile.</summary>
    Certificate,
    /// <summary>An X.509 signing profile.</summary>
    Signing,
    /// <summary>An X.509 request profile.</summary>
    Request,
    /// <summary>An SSH signing profile.</summary>
    SshSigning,
    /// <summary>An SSH certificate profile.</summary>
    SshCertificate,
    /// <summary>An SSH request profile.</summary>
    SshRequest,
}

/// <summary>
/// The one place that answers "what uses this profile", for the six kinds of profile, and the
/// delete every profile delete route goes through (<see cref="DeleteAsync"/>).
/// <para>
/// Live users are what would break or silently change if the profile went: a CA's own
/// certificates, a CA's protocols, protocol defaults for new CAs (a certificate profile or a
/// request profile one names), certificate templates, request profiles
/// (default and allowed lists, JSON without a foreign key), signing profiles' allowed lists,
/// profiles inheriting from it, usable enrollment tokens, open requests, bulk reissue runs, and
/// a CA's only signing profile. Past requests and issued certificates are history: they keep
/// naming the profile, so a profile with history is kept rather than have those records
/// rewritten (the requests' keys are NO ACTION, so the database would refuse it anyway).
/// </para>
/// <para>
/// A user the caller may not see (another space) is counted in
/// <see cref="ProfileUsageModel.HiddenUsers"/>, never named, in the list and in a refusal.
/// </para>
/// <para>
/// OCSP issues nothing under a profile, so an OCSP configuration or default that names one is no
/// user. A protocol switched off for its CA or instance-wide is still a user, marked
/// <see cref="ProfileUserModel.Off"/>: it names the profile and keeps it from deletion.
/// </para>
/// </summary>
public static class ProfileUsage
{
    /// <summary>The request statuses that still lead to approval or issuance.</summary>
    public static readonly string[] OpenRequestStatuses = ["Pending", "PendingApproval", "PartiallyApproved", "Approved"];

    /// <summary>How many users a refusal names before it says "and N more".</summary>
    public const int NamedInRefusal = 5;

    private static readonly string[] LiveBulkReissueStates =
        [BulkReissueStates.Planning, BulkReissueStates.Planned, BulkReissueStates.Running, BulkReissueStates.Canceling];

    /// <summary>The protocol that issues nothing under a profile: a configuration or default of it that names one is no user.</summary>
    private const string NoProfileProtocol = "OCSP";

    /// <summary>A user found, with the scope that decides whether the caller may see it.</summary>
    private sealed record Found(ProfileUserModel User, Guid? SpaceId, bool Unscoped = false);

    /// <summary>The noun of a kind in a sentence ("certificate profile").</summary>
    public static string Noun(ProfileKind kind) => kind switch
    {
        ProfileKind.Certificate => "certificate profile",
        ProfileKind.Signing => "signing profile",
        ProfileKind.Request => "request profile",
        ProfileKind.SshSigning => "SSH signing profile",
        ProfileKind.SshCertificate => "SSH certificate profile",
        _ => "SSH request profile",
    };

    /// <summary>
    /// What uses profile <paramref name="id"/> of <paramref name="kind"/>, with the reason it
    /// cannot be deleted (null when it can). Null when the profile does not exist.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="kind">The kind of profile.</param>
    /// <param name="id">The profile.</param>
    /// <param name="caVisible">Whether the caller may see a thing of the given space (null for the instance); null to name everything.</param>
    /// <param name="protocolOn">Whether a protocol is switched on instance-wide, by its name ("EST"); null takes every protocol as on.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<ProfileUsageModel?> ForAsync(ModularCADbContext db, ProfileKind kind, Guid id,
        Func<Guid?, bool>? caVisible = null, CancellationToken ct = default, Func<string, bool>? protocolOn = null)
    {
        var name = await NameAsync(db, kind, id, ct);
        if (name == null)
            return null;

        var usage = new ProfileUsageModel();
        var on = protocolOn ?? (_ => true);
        var found = kind switch
        {
            ProfileKind.Certificate => await CertificateUsersAsync(db, id, name, usage, on, ct),
            ProfileKind.Signing => await SigningUsersAsync(db, id, usage, on, ct),
            ProfileKind.Request => await RequestUsersAsync(db, id, usage, on, ct),
            _ => await SshUsersAsync(db, kind, id, ct),
        };

        foreach (var f in found)
        {
            if (caVisible == null || f.Unscoped || caVisible(f.SpaceId))
                usage.Users.Add(f.User);
            else
                usage.HiddenUsers++;
        }
        usage.DeleteBlockedReason = BlockedReason(kind, name, usage);
        return usage;
    }

    /// <summary>
    /// Whether a protocol is switched on instance-wide, by its feature flag, for
    /// <see cref="ForAsync"/>'s <c>protocolOn</c>; null, every protocol taken as on, without flags.
    /// </summary>
    /// <param name="flags">The feature flags, or null.</param>
    public static Func<string, bool>? ProtocolOn(IFeatureFlagService? flags) =>
        flags == null ? null : protocol => flags.IsEnabled(ProtocolCompatibility.FeatureFlagName(protocol));

    /// <summary>
    /// Which of <paramref name="ids"/> (X.509 profiles of <paramref name="kind"/>) anything uses
    /// now, by the users <see cref="ForAsync"/> lists, history aside: the "In use" mark of a
    /// profile list, in a fixed number of queries whatever the number of profiles. Users in spaces
    /// the caller cannot see count, as <see cref="ProfileUsageModel.HiddenUsers"/> do; a protocol
    /// switched off counts, as it keeps the profile from deletion.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="kind">Certificate, Signing or Request; any other kind gives an empty set.</param>
    /// <param name="ids">The profiles of the list.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<HashSet<Guid>> InUseAsync(ModularCADbContext db, ProfileKind kind, IReadOnlyCollection<Guid> ids, CancellationToken ct = default)
    {
        var wanted = ids.Distinct().ToList();
        var used = new HashSet<Guid>();
        if (wanted.Count == 0)
            return used;
        var now = DateTime.UtcNow;
        var liveCas = db.CertificateAuthorities.AsNoTracking().Select(ca => ca.Id);

        switch (kind)
        {
            case ProfileKind.Certificate:
            {
                foreach (var p in await db.CertProfiles.AsNoTracking().Where(p => wanted.Contains(p.Id)).Select(p => new { p.Id, p.Name }).ToListAsync(ct))
                    if (SystemCertProfiles.PurposeOf(p.Name) != null)
                        used.Add(p.Id);
                var infra = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                    .Where(ca => (ca.TsaCertProfileId != null && wanted.Contains(ca.TsaCertProfileId.Value))
                        || (ca.OcspResponderCertProfileId != null && wanted.Contains(ca.OcspResponderCertProfileId.Value))
                        || (ca.CmpSignerCertProfileId != null && wanted.Contains(ca.CmpSignerCertProfileId.Value)))
                    .Select(ca => new { ca.TsaCertProfileId, ca.OcspResponderCertProfileId, ca.CmpSignerCertProfileId })
                    .ToListAsync(ct);
                used.UnionWith(infra.SelectMany(ca => new[] { ca.TsaCertProfileId, ca.OcspResponderCertProfileId, ca.CmpSignerCertProfileId }).OfType<Guid>());
                used.UnionWith(await db.CaProtocolConfigs.AsNoTracking()
                    .Where(c => c.CertProfileId != null && wanted.Contains(c.CertProfileId.Value) && c.Protocol != NoProfileProtocol && liveCas.Contains(c.CaId))
                    .Select(c => c.CertProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.ProtocolDefaults.AsNoTracking()
                    .Where(d => d.CertProfileId != null && wanted.Contains(d.CertProfileId.Value) && d.Protocol != NoProfileProtocol)
                    .Select(d => d.CertProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateTemplates.AsNoTracking()
                    .Where(t => wanted.Contains(t.CertProfileId) && liveCas.Contains(t.CaId))
                    .Select(t => t.CertProfileId).ToListAsync(ct));
                used.UnionWith(await db.AllowedCertProfileSigningProfiles.AsNoTracking()
                    .Where(l => wanted.Contains(l.CertProfileId)).Select(l => l.CertProfileId).ToListAsync(ct));
                used.UnionWith(await db.CertProfiles.AsNoTracking()
                    .Where(p => p.InheritsFromId != null && wanted.Contains(p.InheritsFromId.Value))
                    .Select(p => p.InheritsFromId!.Value).ToListAsync(ct));
                foreach (var r in await db.RequestProfiles.AsNoTracking().Select(p => new { p.DefaultCertProfileId, p.AllowedCertProfileIds }).ToListAsync(ct))
                {
                    if (r.DefaultCertProfileId is Guid d && wanted.Contains(d))
                        used.Add(d);
                    used.UnionWith(GuidList(r.AllowedCertProfileIds).Where(wanted.Contains));
                }
                used.UnionWith(await db.EnrollmentTokens.AsNoTracking()
                    .Where(t => t.CertProfileId != null && wanted.Contains(t.CertProfileId.Value) && !t.IsRevoked && t.UsesRemaining > 0 && t.ExpiresAt > now)
                    .Select(t => t.CertProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateRequests.AsNoTracking()
                    .Where(r => r.CertProfileId != null && wanted.Contains(r.CertProfileId.Value) && OpenRequestStatuses.Contains(r.Status))
                    .Select(r => r.CertProfileId!.Value).ToListAsync(ct));
                break;
            }
            case ProfileKind.Signing:
            {
                // A CA's only signing profile: its issuer has no other.
                var issuers = await db.SigningProfiles.AsNoTracking().Where(p => p.IssuerId != null)
                    .Select(p => new { p.Id, IssuerId = p.IssuerId!.Value }).ToListAsync(ct);
                var only = issuers.GroupBy(p => p.IssuerId).Where(g => g.Count() == 1).Select(g => g.Single())
                    .Where(p => wanted.Contains(p.Id)).ToList();
                if (only.Count > 0)
                {
                    var onlyIssuers = only.Select(p => p.IssuerId).ToList();
                    var withCa = (await db.CertificateAuthorities.AsNoTracking()
                        .Where(ca => ca.CertificateId != null && onlyIssuers.Contains(ca.CertificateId.Value))
                        .Select(ca => ca.CertificateId!.Value).ToListAsync(ct)).ToHashSet();
                    used.UnionWith(only.Where(p => withCa.Contains(p.IssuerId)).Select(p => p.Id));
                }
                used.UnionWith(await db.CaProtocolConfigs.AsNoTracking()
                    .Where(c => c.SigningProfileId != null && wanted.Contains(c.SigningProfileId.Value) && c.Protocol != NoProfileProtocol && liveCas.Contains(c.CaId))
                    .Select(c => c.SigningProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateTemplates.AsNoTracking()
                    .Where(t => wanted.Contains(t.SigningProfileId) && liveCas.Contains(t.CaId))
                    .Select(t => t.SigningProfileId).ToListAsync(ct));
                used.UnionWith(await db.SigningProfiles.AsNoTracking()
                    .Where(p => p.InheritsFromId != null && wanted.Contains(p.InheritsFromId.Value))
                    .Select(p => p.InheritsFromId!.Value).ToListAsync(ct));
                used.UnionWith(await db.EnrollmentTokens.AsNoTracking()
                    .Where(t => t.SigningProfileId != null && wanted.Contains(t.SigningProfileId.Value) && !t.IsRevoked && t.UsesRemaining > 0 && t.ExpiresAt > now)
                    .Select(t => t.SigningProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.BulkReissueRuns.AsNoTracking()
                    .Where(r => r.TargetSigningProfileId != null && wanted.Contains(r.TargetSigningProfileId.Value) && LiveBulkReissueStates.Contains(r.State))
                    .Select(r => r.TargetSigningProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateRequests.AsNoTracking()
                    .Where(r => r.SigningProfileId != null && wanted.Contains(r.SigningProfileId.Value) && OpenRequestStatuses.Contains(r.Status))
                    .Select(r => r.SigningProfileId!.Value).ToListAsync(ct));
                break;
            }
            case ProfileKind.Request:
            {
                used.UnionWith(await db.CaProtocolConfigs.AsNoTracking()
                    .Where(c => c.RequestProfileId != null && wanted.Contains(c.RequestProfileId.Value) && c.Protocol != NoProfileProtocol && liveCas.Contains(c.CaId))
                    .Select(c => c.RequestProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.ProtocolDefaults.AsNoTracking()
                    .Where(d => d.RequestProfileId != null && wanted.Contains(d.RequestProfileId.Value) && d.Protocol != NoProfileProtocol)
                    .Select(d => d.RequestProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateTemplates.AsNoTracking()
                    .Where(t => t.RequestProfileId != null && wanted.Contains(t.RequestProfileId.Value) && liveCas.Contains(t.CaId))
                    .Select(t => t.RequestProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.RequestProfiles.AsNoTracking()
                    .Where(p => p.InheritsFromId != null && wanted.Contains(p.InheritsFromId.Value))
                    .Select(p => p.InheritsFromId!.Value).ToListAsync(ct));
                used.UnionWith(await db.EnrollmentTokens.AsNoTracking()
                    .Where(t => t.RequestProfileId != null && wanted.Contains(t.RequestProfileId.Value) && !t.IsRevoked && t.UsesRemaining > 0 && t.ExpiresAt > now)
                    .Select(t => t.RequestProfileId!.Value).ToListAsync(ct));
                used.UnionWith(await db.CertificateRequests.AsNoTracking()
                    .Where(r => r.RequestProfileId != null && wanted.Contains(r.RequestProfileId.Value) && OpenRequestStatuses.Contains(r.Status))
                    .Select(r => r.RequestProfileId!.Value).ToListAsync(ct));
                break;
            }
        }
        return used;
    }

    /// <summary>
    /// Deletes profile <paramref name="id"/> of <paramref name="kind"/> through
    /// <paramref name="remove"/> (which removes the row and saves), unless anything still uses it
    /// (<see cref="ResourceConflictException"/> with <paramref name="code"/>, naming the users).
    /// <para>
    /// On PostgreSQL the check and the delete run in one transaction holding
    /// <c>SELECT ... FOR UPDATE</c> on the profile row. A write that adds a foreign key to the
    /// row takes <c>FOR KEY SHARE</c> on it, which conflicts: such a write committed before the
    /// lock is seen by the check, and one after it waits and then fails on the deleted row, so
    /// no foreign-key user is added between the check and the delete. A JSON list (a request
    /// profile's allowed certificate profiles, an SSH request profile's allowed lists) takes no
    /// such lock; one saved in that instant keeps an id that names nothing, which issuance
    /// cannot pick. A foreign key the check does not know of that still refuses the delete
    /// answers 409 too, not 500.
    /// </para>
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="kind">The kind of profile.</param>
    /// <param name="id">The profile.</param>
    /// <param name="remove">Removes the profile (and anything that goes with it) and saves.</param>
    /// <param name="caVisible">Whether the caller may see a thing of the given space; null to name everything.</param>
    /// <param name="code">The error code of a refusal.</param>
    /// <returns>False when the profile does not exist.</returns>
    public static async Task<bool> DeleteAsync(ModularCADbContext db, ProfileKind kind, Guid id, Func<Task> remove,
        Func<Guid?, bool>? caVisible, string code, CancellationToken ct = default)
    {
        var postgres = db.Database.IsNpgsql();
        await using var transaction = postgres && db.Database.CurrentTransaction == null
            ? await db.Database.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct)
            : null;
        if (postgres)
            await db.Database.ExecuteSqlRawAsync(LockSql(kind), [id], ct);

        var usage = await ForAsync(db, kind, id, caVisible, ct);
        if (usage == null)
            return false;
        if (usage.DeleteBlockedReason is string reason)
            throw new ResourceConflictException(reason, code, Remediation(usage));

        try
        {
            await remove();
        }
        catch (DbUpdateException ex) when (PostgresErrorUtil.IsForeignKeyViolation(ex))
        {
            throw new ResourceConflictException(
                $"The {Noun(kind)} was not deleted: something still refers to it.", code,
                "Look at what uses it on its page, and try again.");
        }
        if (transaction != null)
            await transaction.CommitAsync(ct);
        return true;
    }

    /// <summary>The row lock of <see cref="DeleteAsync"/>; constant SQL per kind, the id a parameter.</summary>
    private static string LockSql(ProfileKind kind) => kind switch
    {
        ProfileKind.Certificate => """SELECT 1 FROM "CertProfiles" WHERE "Id" = {0} FOR UPDATE""",
        ProfileKind.Signing => """SELECT 1 FROM "SigningProfiles" WHERE "Id" = {0} FOR UPDATE""",
        ProfileKind.Request => """SELECT 1 FROM "RequestProfiles" WHERE "Id" = {0} FOR UPDATE""",
        ProfileKind.SshSigning => """SELECT 1 FROM "SshSigningProfiles" WHERE "Id" = {0} FOR UPDATE""",
        ProfileKind.SshCertificate => """SELECT 1 FROM "SshCertProfiles" WHERE "Id" = {0} FOR UPDATE""",
        _ => """SELECT 1 FROM "SshRequestProfiles" WHERE "Id" = {0} FOR UPDATE""",
    };

    /// <summary>The profile's name, or null when it does not exist.</summary>
    private static Task<string?> NameAsync(ModularCADbContext db, ProfileKind kind, Guid id, CancellationToken ct) => kind switch
    {
        ProfileKind.Certificate => db.CertProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
        ProfileKind.Signing => db.SigningProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
        ProfileKind.Request => db.RequestProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
        ProfileKind.SshSigning => db.SshSigningProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
        ProfileKind.SshCertificate => db.SshCertProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
        _ => db.SshRequestProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.Name).FirstOrDefaultAsync(ct),
    };

    // ---- the users of each kind ----------------------------------------------------------------

    private static async Task<List<Found>> CertificateUsersAsync(ModularCADbContext db, Guid id, string name, ProfileUsageModel usage, Func<string, bool> protocolOn, CancellationToken ct)
    {
        usage.SystemPurpose = SystemCertProfiles.PurposeOf(name);
        var found = new List<Found>();

        // A CA's own certificates. Soft-deleted CAs count: their rows still hold the RESTRICT key.
        var infraCas = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(ca => ca.TsaCertProfileId == id || ca.OcspResponderCertProfileId == id || ca.CmpSignerCertProfileId == id)
            .OrderBy(ca => ca.Name)
            .ToListAsync(ct);
        foreach (var ca in infraCas)
            foreach (var role in InfrastructureCertProfiles.All.Where(r => InfrastructureCertProfiles.ChosenId(ca, r) == id))
                found.Add(new(new() { Kind = ProfileUserKinds.CaCertificate, Id = ca.Id, Name = CaName(ca.Name, ca.IsDeleted), Detail = $"{role.CertType} certificate" }, ca.SpaceId));

        var protocols = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.CertProfileId == id && c.Protocol != NoProfileProtocol)
            .Select(c => new { c.CaId, c.Protocol, c.IsEnabled }).ToListAsync(ct);
        var defaults = await db.ProtocolDefaults.AsNoTracking().Where(d => d.CertProfileId == id && d.Protocol != NoProfileProtocol).Select(d => new { d.SpaceId, d.Protocol }).ToListAsync(ct);
        var templates = await db.CertificateTemplates.AsNoTracking().Where(t => t.CertProfileId == id).Select(t => new { t.Id, t.Name, t.CaId }).ToListAsync(ct);
        var signing = await (from l in db.AllowedCertProfileSigningProfiles.AsNoTracking()
                             join s in db.SigningProfiles.AsNoTracking() on l.SigningProfileId equals s.Id
                             where l.CertProfileId == id
                             select new { s.Id, s.Name, s.IssuerId }).ToListAsync(ct);
        var children = await db.CertProfiles.AsNoTracking().Where(p => p.InheritsFromId == id)
            .Select(p => new { p.Id, p.Name, p.SpaceId, p.CertificateAuthorityId, p.InheritanceEnabled }).ToListAsync(ct);
        var requestProfiles = (await db.RequestProfiles.AsNoTracking()
                .Select(p => new { p.Id, p.Name, p.CertificateAuthorityId, p.DefaultCertProfileId, p.AllowedCertProfileIds }).ToListAsync(ct))
            .Select(p => new { p.Id, p.Name, p.CertificateAuthorityId, IsDefault = p.DefaultCertProfileId == id, IsAllowed = GuidList(p.AllowedCertProfileIds).Contains(id) })
            .Where(p => p.IsDefault || p.IsAllowed)
            .ToList();

        var cas = await CasAsync(db, protocols.Select(p => p.CaId)
            .Concat(templates.Select(t => t.CaId))
            .Concat(requestProfiles.Select(p => p.CertificateAuthorityId).OfType<Guid>())
            .Concat(children.Select(c => c.CertificateAuthorityId).OfType<Guid>()), ct);
        var issuers = await IssuersAsync(db, signing.Select(s => s.IssuerId), ct);
        var spaces = await SpaceNamesAsync(db, defaults.Select(d => d.SpaceId), ct);

        foreach (var p in protocols)
            if (cas.TryGetValue(p.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Protocol, Id = p.CaId, Name = ca.Name, Detail = p.Protocol, Off = !p.IsEnabled || !protocolOn(p.Protocol) }, ca.SpaceId));
        foreach (var d in defaults)
            found.Add(DefaultUser(d.SpaceId, d.Protocol, spaces, protocolOn));
        foreach (var t in templates)
            if (cas.TryGetValue(t.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Template, Id = t.Id, Name = t.Name }, ca.SpaceId));
        foreach (var p in requestProfiles)
            found.Add(ScopedByCa(new()
            {
                Kind = ProfileUserKinds.RequestProfile, Id = p.Id, Name = p.Name,
                Detail = p.IsDefault && p.IsAllowed ? "default and allowed" : p.IsDefault ? "default" : "allowed",
            }, p.CertificateAuthorityId, cas));
        foreach (var s in signing)
            found.Add(ScopedByIssuer(new() { Kind = ProfileUserKinds.SigningProfile, Id = s.Id, Name = s.Name, Detail = "allowed" }, s.IssuerId, issuers));
        foreach (var c in children)
        {
            var user = new ProfileUserModel { Kind = ProfileUserKinds.ChildCertProfile, Id = c.Id, Name = c.Name, Detail = c.InheritanceEnabled ? null : "inheritance off" };
            found.Add(c.SpaceId == null && c.CertificateAuthorityId == null
                ? new(user, null, Unscoped: true)
                : new(user, c.SpaceId ?? (c.CertificateAuthorityId is Guid caId && cas.TryGetValue(caId, out var ca) ? ca.SpaceId : null)));
        }

        var now = DateTime.UtcNow;
        usage.EnrollmentTokens = await db.EnrollmentTokens.CountAsync(t => t.CertProfileId == id && !t.IsRevoked && (t.MaxUses <= 0 || t.UsesRemaining > 0) && t.ExpiresAt > now, ct);
        usage.OpenRequests = await db.CertificateRequests.CountAsync(r => r.CertProfileId == id && OpenRequestStatuses.Contains(r.Status), ct);
        usage.PastRequests = await db.CertificateRequests.CountAsync(r => r.CertProfileId == id && !OpenRequestStatuses.Contains(r.Status), ct);
        usage.IssuedCertificates = await db.Certificates.CountAsync(c => c.CertProfileId == id, ct);
        return found;
    }

    private static async Task<List<Found>> SigningUsersAsync(ModularCADbContext db, Guid id, ProfileUsageModel usage, Func<string, bool> protocolOn, CancellationToken ct)
    {
        var found = new List<Found>();
        var issuerId = await db.SigningProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => p.IssuerId).FirstOrDefaultAsync(ct);
        if (issuerId is Guid issuer && !await db.SigningProfiles.AnyAsync(p => p.IssuerId == issuer && p.Id != id, ct))
        {
            var ca = await db.CertificateAuthorities.AsNoTracking().Where(c => c.CertificateId == issuer)
                .Select(c => new { c.Id, c.Name, c.SpaceId }).FirstOrDefaultAsync(ct);
            if (ca != null)
                found.Add(new(new() { Kind = ProfileUserKinds.IssuingCa, Id = ca.Id, Name = ca.Name, Detail = "its only signing profile" }, ca.SpaceId));
        }

        var protocols = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.SigningProfileId == id && c.Protocol != NoProfileProtocol)
            .Select(c => new { c.CaId, c.Protocol, c.IsEnabled }).ToListAsync(ct);
        var templates = await db.CertificateTemplates.AsNoTracking().Where(t => t.SigningProfileId == id).Select(t => new { t.Id, t.Name, t.CaId }).ToListAsync(ct);
        var children = await db.SigningProfiles.AsNoTracking().Where(p => p.InheritsFromId == id)
            .Select(p => new { p.Id, p.Name, p.IssuerId, p.InheritanceEnabled }).ToListAsync(ct);
        var cas = await CasAsync(db, protocols.Select(p => p.CaId).Concat(templates.Select(t => t.CaId)), ct);
        var issuers = await IssuersAsync(db, children.Select(c => c.IssuerId), ct);

        foreach (var p in protocols)
            if (cas.TryGetValue(p.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Protocol, Id = p.CaId, Name = ca.Name, Detail = p.Protocol, Off = !p.IsEnabled || !protocolOn(p.Protocol) }, ca.SpaceId));
        foreach (var t in templates)
            if (cas.TryGetValue(t.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Template, Id = t.Id, Name = t.Name }, ca.SpaceId));
        foreach (var c in children)
            found.Add(ScopedByIssuer(new() { Kind = ProfileUserKinds.ChildSigningProfile, Id = c.Id, Name = c.Name, Detail = c.InheritanceEnabled ? null : "inheritance off" }, c.IssuerId, issuers));

        var now = DateTime.UtcNow;
        usage.EnrollmentTokens = await db.EnrollmentTokens.CountAsync(t => t.SigningProfileId == id && !t.IsRevoked && (t.MaxUses <= 0 || t.UsesRemaining > 0) && t.ExpiresAt > now, ct);
        usage.BulkReissueRuns = await db.BulkReissueRuns.CountAsync(r => r.TargetSigningProfileId == id && LiveBulkReissueStates.Contains(r.State), ct);
        usage.OpenRequests = await db.CertificateRequests.CountAsync(r => r.SigningProfileId == id && OpenRequestStatuses.Contains(r.Status), ct);
        usage.PastRequests = await db.CertificateRequests.CountAsync(r => r.SigningProfileId == id && !OpenRequestStatuses.Contains(r.Status), ct);
        usage.IssuedCertificates = await db.Certificates.CountAsync(c => c.SigningProfileId == id, ct);
        return found;
    }

    private static async Task<List<Found>> RequestUsersAsync(ModularCADbContext db, Guid id, ProfileUsageModel usage, Func<string, bool> protocolOn, CancellationToken ct)
    {
        var found = new List<Found>();
        var protocols = await db.CaProtocolConfigs.AsNoTracking().Where(c => c.RequestProfileId == id && c.Protocol != NoProfileProtocol)
            .Select(c => new { c.CaId, c.Protocol, c.IsEnabled }).ToListAsync(ct);
        var defaults = await db.ProtocolDefaults.AsNoTracking().Where(d => d.RequestProfileId == id && d.Protocol != NoProfileProtocol).Select(d => new { d.SpaceId, d.Protocol }).ToListAsync(ct);
        var templates = await db.CertificateTemplates.AsNoTracking().Where(t => t.RequestProfileId == id).Select(t => new { t.Id, t.Name, t.CaId }).ToListAsync(ct);
        var children = await db.RequestProfiles.AsNoTracking().Where(p => p.InheritsFromId == id)
            .Select(p => new { p.Id, p.Name, p.CertificateAuthorityId, p.InheritanceEnabled }).ToListAsync(ct);
        var cas = await CasAsync(db, protocols.Select(p => p.CaId).Concat(templates.Select(t => t.CaId))
            .Concat(children.Select(c => c.CertificateAuthorityId).OfType<Guid>()), ct);
        var spaces = await SpaceNamesAsync(db, defaults.Select(d => d.SpaceId), ct);

        foreach (var p in protocols)
            if (cas.TryGetValue(p.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Protocol, Id = p.CaId, Name = ca.Name, Detail = p.Protocol, Off = !p.IsEnabled || !protocolOn(p.Protocol) }, ca.SpaceId));
        foreach (var d in defaults)
            found.Add(DefaultUser(d.SpaceId, d.Protocol, spaces, protocolOn));
        foreach (var t in templates)
            if (cas.TryGetValue(t.CaId, out var ca) && !ca.Deleted)
                found.Add(new(new() { Kind = ProfileUserKinds.Template, Id = t.Id, Name = t.Name }, ca.SpaceId));
        foreach (var c in children)
            found.Add(ScopedByCa(new() { Kind = ProfileUserKinds.ChildRequestProfile, Id = c.Id, Name = c.Name, Detail = c.InheritanceEnabled ? null : "inheritance off" }, c.CertificateAuthorityId, cas));

        var now = DateTime.UtcNow;
        usage.EnrollmentTokens = await db.EnrollmentTokens.CountAsync(t => t.RequestProfileId == id && !t.IsRevoked && (t.MaxUses <= 0 || t.UsesRemaining > 0) && t.ExpiresAt > now, ct);
        usage.OpenRequests = await db.CertificateRequests.CountAsync(r => r.RequestProfileId == id && OpenRequestStatuses.Contains(r.Status), ct);
        usage.PastRequests = await db.CertificateRequests.CountAsync(r => r.RequestProfileId == id && !OpenRequestStatuses.Contains(r.Status), ct);
        return found;
    }

    /// <summary>
    /// The users of an SSH profile: the SSH request profiles that list it. Rows of the SSH
    /// certificate template table do not count: nothing reads them and no page or endpoint can
    /// remove one, so they go with the profile. SSH certificates do not record their profiles, so
    /// SSH profiles have no history.
    /// </summary>
    private static async Task<List<Found>> SshUsersAsync(ModularCADbContext db, ProfileKind kind, Guid id, CancellationToken ct)
    {
        var found = new List<Found>();
        if (kind != ProfileKind.SshRequest)
        {
            var lists = await db.SshRequestProfiles.AsNoTracking()
                .Select(p => new { p.Id, p.Name, p.CertificateAuthorityId, List = kind == ProfileKind.SshSigning ? p.AllowedSshSigningProfileIds : p.AllowedSshCertProfileIds })
                .ToListAsync(ct);
            var listing = lists.Where(p => GuidList(p.List).Contains(id)).ToList();
            var cas = await CasAsync(db, listing.Select(p => p.CertificateAuthorityId).OfType<Guid>(), ct);
            foreach (var p in listing)
            {
                var user = new ProfileUserModel { Kind = ProfileUserKinds.SshRequestProfile, Id = p.Id, Name = p.Name, Detail = "allowed" };
                // An SSH request profile with no CA is shown only to an instance-wide caller.
                found.Add(p.CertificateAuthorityId is Guid caId && cas.TryGetValue(caId, out var ca) ? new(user, ca.SpaceId) : new(user, null));
            }
        }
        return found;
    }

    // ---- helpers -------------------------------------------------------------------------------

    private sealed record CaRow(string Name, Guid? SpaceId, bool Deleted);

    /// <summary>The CAs of <paramref name="ids"/>, soft-deleted ones included and marked.</summary>
    private static async Task<Dictionary<Guid, CaRow>> CasAsync(ModularCADbContext db, IEnumerable<Guid> ids, CancellationToken ct)
    {
        var wanted = ids.Distinct().ToList();
        if (wanted.Count == 0)
            return [];
        return await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(ca => wanted.Contains(ca.Id))
            .ToDictionaryAsync(ca => ca.Id, ca => new CaRow(CaName(ca.Name, ca.IsDeleted), ca.SpaceId, ca.IsDeleted), ct);
    }

    /// <summary>The live CAs whose certificates are the given issuers, by certificate id.</summary>
    private static async Task<Dictionary<Guid, CaRow>> IssuersAsync(ModularCADbContext db, IEnumerable<Guid?> issuerIds, CancellationToken ct)
    {
        var wanted = issuerIds.OfType<Guid>().Distinct().ToList();
        if (wanted.Count == 0)
            return [];
        return (await db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.CertificateId != null && wanted.Contains(ca.CertificateId.Value))
                .Select(ca => new { CertificateId = ca.CertificateId!.Value, ca.Name, ca.SpaceId })
                .ToListAsync(ct))
            .GroupBy(ca => ca.CertificateId)
            .ToDictionary(g => g.Key, g => new CaRow(g.First().Name, g.First().SpaceId, false));
    }

    /// <summary>The names of the given spaces (null ones left out), soft-deleted ones included.</summary>
    private static async Task<Dictionary<Guid, string>> SpaceNamesAsync(ModularCADbContext db, IEnumerable<Guid?> spaceIds, CancellationToken ct)
    {
        var wanted = spaceIds.OfType<Guid>().Distinct().ToList();
        if (wanted.Count == 0)
            return [];
        return await db.Spaces.IgnoreQueryFilters().AsNoTracking()
            .Where(s => wanted.Contains(s.Id))
            .ToDictionaryAsync(s => s.Id, s => s.Name, ct);
    }

    /// <summary>
    /// A protocol default for new CAs as a user, seen with its space (the instance's by an
    /// instance-wide caller); marked off while the protocol is switched off instance-wide.
    /// </summary>
    private static Found DefaultUser(Guid? spaceId, string protocol, Dictionary<Guid, string> spaces, Func<string, bool> protocolOn) =>
        new(new()
        {
            Kind = ProfileUserKinds.ProtocolDefault,
            Name = spaceId is Guid s ? spaces.GetValueOrDefault(s, "a space") : "the instance",
            Detail = protocol,
            Off = !protocolOn(protocol),
        }, spaceId);

    /// <summary>A profile bound to a CA is seen with the CA's space; an unbound one by everyone who sees profiles.</summary>
    private static Found ScopedByCa(ProfileUserModel user, Guid? caId, Dictionary<Guid, CaRow> cas) =>
        caId is not Guid id ? new(user, null, Unscoped: true)
        : cas.TryGetValue(id, out var ca) ? new(user, ca.SpaceId)
        : new(user, null);

    /// <summary>A signing profile is seen with its issuing CA's space; one with no issuer by everyone who sees profiles.</summary>
    private static Found ScopedByIssuer(ProfileUserModel user, Guid? issuerId, Dictionary<Guid, CaRow> issuers) =>
        issuerId is not Guid id ? new(user, null, Unscoped: true)
        : issuers.TryGetValue(id, out var ca) ? new(user, ca.SpaceId)
        : new(user, null);

    private static string CaName(string name, bool deleted) => deleted ? $"{name} (deleted)" : name;

    /// <summary>A stored JSON array of ids, read leniently: anything unreadable is no ids.</summary>
    private static HashSet<Guid> GuidList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return [];
        try
        {
            return (JsonSerializer.Deserialize<List<string>>(json) ?? [])
                .Select(s => Guid.TryParse(s, out var g) ? g : Guid.Empty)
                .Where(g => g != Guid.Empty)
                .ToHashSet();
        }
        catch (JsonException)
        {
            return [];
        }
    }

    // ---- the refusal ---------------------------------------------------------------------------

    /// <summary>One user in a sentence: "request profile 'Servers'", "ACME on Issuing CA".</summary>
    public static string Describe(ProfileUserModel user) => user.Kind switch
    {
        ProfileUserKinds.CaCertificate => $"{user.Name}, for its {user.Detail}",
        ProfileUserKinds.IssuingCa => $"{user.Name}, as its only signing profile",
        ProfileUserKinds.Protocol => $"{user.Detail} on {user.Name}{(user.Off ? " (off)" : "")}",
        ProfileUserKinds.ProtocolDefault => $"the {user.Detail} default for new CAs of {user.Name}{(user.Off ? " (off)" : "")}",
        ProfileUserKinds.Template => $"template '{user.Name}'",
        ProfileUserKinds.RequestProfile => $"request profile '{user.Name}'",
        ProfileUserKinds.SigningProfile => $"signing profile '{user.Name}'",
        ProfileUserKinds.ChildCertProfile => $"certificate profile '{user.Name}', which inherits from it",
        ProfileUserKinds.ChildSigningProfile => $"signing profile '{user.Name}', which inherits from it",
        ProfileUserKinds.ChildRequestProfile => $"request profile '{user.Name}', which inherits from it",
        ProfileUserKinds.SshRequestProfile => $"SSH request profile '{user.Name}'",
        _ => user.Name,
    };

    private static string Count(int n, string one, string many) => n == 1 ? $"1 {one}" : $"{n} {many}";

    /// <summary>
    /// Why the profile cannot be deleted, or null: its system purpose, then up to
    /// <see cref="NamedInRefusal"/> users by name and "N more", then the users in spaces the
    /// caller cannot see, then what is only counted; and its history, when it has any.
    /// </summary>
    private static string? BlockedReason(ProfileKind kind, string name, ProfileUsageModel usage)
    {
        var head = $"The {Noun(kind)} '{name}' cannot be deleted";
        if (usage.SystemPurpose is string purpose)
            return $"{head}: {purpose}.";

        var parts = usage.Users.Take(NamedInRefusal).Select(Describe).ToList();
        if (usage.Users.Count > NamedInRefusal)
            parts.Add($"{usage.Users.Count - NamedInRefusal} more");
        if (usage.HiddenUsers > 0)
            parts.Add($"{usage.HiddenUsers} in spaces you cannot see");
        if (usage.OpenRequests > 0)
            parts.Add(Count(usage.OpenRequests, "request waiting for approval or issuance", "requests waiting for approval or issuance"));
        if (usage.EnrollmentTokens > 0)
            parts.Add(Count(usage.EnrollmentTokens, "enrollment credential", "enrollment credentials"));
        if (usage.BulkReissueRuns > 0)
            parts.Add(Count(usage.BulkReissueRuns, "bulk reissue run", "bulk reissue runs"));

        var history = new List<string>();
        if (usage.PastRequests > 0)
            history.Add(Count(usage.PastRequests, "past request", "past requests"));
        if (usage.IssuedCertificates > 0)
            history.Add(Count(usage.IssuedCertificates, "certificate", "certificates"));

        if (parts.Count == 0 && history.Count == 0)
            return null;
        var sentence = parts.Count > 0 ? $"{head}: it is used by {JoinAnd(parts)}." : $"{head}.";
        if (history.Count > 0)
        {
            var one = usage.PastRequests + usage.IssuedCertificates == 1;
            sentence += $" {JoinAnd(history)} {(one ? "names" : "name")} it, and a profile with history is kept so those records stay true.";
        }
        return sentence;
    }

    private static string Remediation(ProfileUsageModel usage) =>
        usage.SystemPurpose != null
            ? "Create a profile of your own for any other use."
            : usage.Users.Count + usage.HiddenUsers + usage.OpenRequests + usage.EnrollmentTokens + usage.BulkReissueRuns > 0
                ? "Point each of these at another profile, or let them finish, then delete it."
                : "Take it out of use instead: remove it from request profiles and protocols, or rename it to show it is retired.";

    private static string JoinAnd(IReadOnlyList<string> parts) => parts.Count switch
    {
        1 => parts[0],
        2 => $"{parts[0]} and {parts[1]}",
        _ => $"{string.Join(", ", parts.Take(parts.Count - 1))} and {parts[^1]}",
    };
}
