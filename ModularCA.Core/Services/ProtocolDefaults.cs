using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>What one protocol starts with on a new CA, and where that came from.</summary>
/// <param name="Protocol">The protocol, upper case.</param>
/// <param name="Enabled">Whether the protocol is switched on for a new CA.</param>
/// <param name="CertProfileId">The certificate profile it issues under; null when no leaf profile exists at all.</param>
/// <param name="CertProfileName">That profile's name.</param>
/// <param name="Source">
/// The row that decided: <see cref="ProtocolDefaults.SourceSpace"/>,
/// <see cref="ProtocolDefaults.SourceInstance"/>, or <see cref="ProtocolDefaults.SourceBuiltIn"/>
/// when no row is stored.
/// </param>
/// <param name="StoredCertProfileId">
/// The profile the deciding row names, when it names one that can still be used; null when the
/// row leaves the choice to the built-in rule, or there is no row.
/// </param>
public sealed record ProtocolDefault(
    string Protocol, bool Enabled, Guid? CertProfileId, string? CertProfileName, string Source, Guid? StoredCertProfileId);

/// <summary>
/// What each protocol starts with on a CA created at run time
/// (<see cref="ProtocolDefaultEntity"/>): a space's row, else the instance's row, else the
/// built-in rule. Read once, when the CA is created; a CA that exists is never changed by it.
/// </summary>
public static class ProtocolDefaults
{
    /// <summary>The protocols that have a per-CA configuration, in the order a new CA's rows are written.</summary>
    public static readonly IReadOnlyList<string> Protocols = ["ACME", "EST", "SCEP", "CMP", "MSAE", "OCSP"];

    /// <summary>The default is the space's own row.</summary>
    public const string SourceSpace = "space";

    /// <summary>The default is the instance's row.</summary>
    public const string SourceInstance = "instance";

    /// <summary>No row is stored: the protocol is on, under the built-in choice of profile.</summary>
    public const string SourceBuiltIn = "builtIn";

    /// <summary>
    /// The leaf profile the built-in rule prefers, by the name the setup wizard gives it. It can
    /// be renamed or deleted; the rule then takes the first leaf profile by name.
    /// </summary>
    public const string PreferredLeafProfileName = "Main Certificate Profile";

    /// <summary>The canonical name of <paramref name="protocol"/>, or null when it is not one of <see cref="Protocols"/>.</summary>
    public static string? Canonical(string? protocol)
        => Protocols.FirstOrDefault(p => string.Equals(p, protocol?.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Whether the protocol issues certificates under a profile. OCSP issues none.</summary>
    public static bool TakesProfile(string protocol) => !string.Equals(protocol, "OCSP", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether a certificate profile may be a default for the scope: a leaf profile, not one of
    /// the profiles the application finds by name for its own certificates
    /// (<see cref="SystemCertProfiles"/>), bound to no CA, and either instance-wide or of the
    /// space itself. An instance default takes instance-wide profiles only.
    /// </summary>
    /// <param name="profile">The profile.</param>
    /// <param name="spaceId">The scope: a space, or null for the instance.</param>
    public static bool MayBeDefault(CertProfileEntity profile, Guid? spaceId)
        => !profile.IsCaProfile
           && !SystemCertProfiles.IsNameBound(profile.Name)
           && profile.CertificateAuthorityId == null
           && (profile.SpaceId == null || profile.SpaceId == spaceId);

    /// <summary>
    /// The leaf profile the built-in rule gives a new CA <paramref name="caId"/> of
    /// <paramref name="spaceId"/>: of the leaf profiles <c>CertProfileScope</c> admits for it,
    /// leaving out those the application finds by name for its own certificates (the CMP signer,
    /// OCSP responder, TSA and Web TLS profiles), <see cref="PreferredLeafProfileName"/> when it
    /// is among them, else the first by name then id. Null when there is none.
    /// </summary>
    public static async Task<CertProfileEntity?> BuiltInLeafProfileAsync(
        ModularCADbContext db, Guid caId, Guid? spaceId, CancellationToken cancellationToken = default)
    {
        var reserved = SystemCertProfiles.Names.ToArray();
        return await db.CertProfiles
            .Where(cp => !cp.IsCaProfile
                && !reserved.Contains(cp.Name)
                && ((cp.SpaceId == null && cp.CertificateAuthorityId == null)
                    || (cp.SpaceId == spaceId && (cp.CertificateAuthorityId == null || cp.CertificateAuthorityId == caId))))
            .OrderBy(cp => cp.Name == PreferredLeafProfileName ? 0 : 1).ThenBy(cp => cp.Name).ThenBy(cp => cp.Id)
            .FirstOrDefaultAsync(cancellationToken);
    }

    /// <summary>
    /// What each protocol starts with on a CA created in <paramref name="spaceId"/> (null: an
    /// instance CA): for each of <see cref="Protocols"/>, the space's row when it has one, else
    /// the instance's, else on under the built-in profile. A row whose profile is gone, or can no
    /// longer be a default for the scope, keeps its switch and takes the built-in profile.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="spaceId">The space the CA belongs to, or null.</param>
    /// <param name="caId">The new CA's id, so a profile bound to it counts for the built-in rule; empty when there is no CA yet.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<IReadOnlyList<ProtocolDefault>> ResolveAsync(
        ModularCADbContext db, Guid? spaceId, Guid caId = default, CancellationToken cancellationToken = default)
    {
        var rows = await db.ProtocolDefaults.AsNoTracking()
            .Include(d => d.CertProfile)
            .Where(d => d.SpaceId == null || d.SpaceId == spaceId)
            .ToListAsync(cancellationToken);
        var builtIn = await BuiltInLeafProfileAsync(db, caId, spaceId, cancellationToken);

        var resolved = new List<ProtocolDefault>(Protocols.Count);
        foreach (var protocol in Protocols)
        {
            var row = (spaceId != null ? rows.FirstOrDefault(d => d.SpaceId == spaceId && d.Protocol == protocol) : null)
                ?? rows.FirstOrDefault(d => d.SpaceId == null && d.Protocol == protocol);
            var source = row == null ? SourceBuiltIn : row.SpaceId == null ? SourceInstance : SourceSpace;
            var stored = row?.CertProfile != null && TakesProfile(protocol) && MayBeDefault(row.CertProfile, spaceId)
                ? row.CertProfile
                : null;
            var profile = stored ?? builtIn;
            resolved.Add(new ProtocolDefault(protocol, row?.IsEnabled ?? true, profile?.Id, profile?.Name, source, stored?.Id));
        }
        return resolved;
    }

    /// <summary>
    /// Whether a new CA with key <paramref name="caKeyAlgorithm"/> starts with the protocol on:
    /// the default's switch, and off whatever the default says when the protocol cannot run on
    /// that key (SCEP on a CA whose key is not RSA; <see cref="ProtocolCompatibility"/>).
    /// </summary>
    public static bool StartsEnabled(ProtocolDefault @default, string? caKeyAlgorithm)
        => @default.Enabled && ProtocolCompatibility.RefusalForEnabling(@default.Protocol, caKeyAlgorithm) == null;
}
