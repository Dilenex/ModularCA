using Microsoft.EntityFrameworkCore;
using ModularCA.Database;

namespace ModularCA.Core.Services;

/// <summary>
/// What disabling a CA or a space does to certificate sign-in, worked out before the change is
/// saved. A client certificate signs in only while the CA that signed it is in good standing
/// (<see cref="ModularCA.Core.Helpers.MtlsIssuerStanding"/>: in service, its certificate and those
/// above it neither revoked nor on hold), so a disable that puts the CAs
/// groups name for mTLS, or the CAs that signed enrolled credentials, out of service stops those
/// certificates. Where <c>Mtls.RequiredPaths</c> requires a client certificate on the console's
/// paths, a disable that leaves no such CA in service shuts those paths for everyone, the request
/// that would enable it again included.
/// </summary>
/// <param name="SigningCasStopping">The mTLS signing CAs (named by a group or by an enrolled credential) that vouch now and would not after.</param>
/// <param name="GroupsAffected">The groups whose mTLS signing CA is among them.</param>
/// <param name="CredentialsAffected">The enrolled client certificates (unrevoked, unexpired) signed by one of them.</param>
/// <param name="LeavesNoMtlsSigningCa">True when at least one mTLS signing CA vouches now and none would after.</param>
public sealed record MtlsDisableImpact(int SigningCasStopping, int GroupsAffected, int CredentialsAffected, bool LeavesNoMtlsSigningCa)
{
    /// <summary>Nothing changes for certificate sign-in.</summary>
    public static readonly MtlsDisableImpact None = new(0, 0, 0, false);

    /// <summary>
    /// The impact of disabling the CA <paramref name="caId"/> or the space
    /// <paramref name="spaceId"/>, read from the database as it is now.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="caId">The CA about to be disabled, or null.</param>
    /// <param name="spaceId">The space about to be disabled, or null.</param>
    /// <param name="ct">Cancels the reads.</param>
    public static async Task<MtlsDisableImpact> OfDisablingAsync(ModularCADbContext db, Guid? caId, Guid? spaceId, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        var groupCas = await db.CaGroups.AsNoTracking()
            .Where(g => g.MtlsSigningCaId != null)
            .Select(g => g.MtlsSigningCaId!.Value)
            .ToListAsync(ct);
        var credentialCas = await db.MtlsCredentials.AsNoTracking()
            .Where(c => !c.IsRevoked && c.ExpiresAt > now)
            .Select(c => c.SigningCaId)
            .ToListAsync(ct);
        if (groupCas.Count == 0 && credentialCas.Count == 0)
            return None;

        // A CA vouches for client certificates only while sign-in would accept it: in service, and
        // neither its certificate nor one above it revoked or on hold.
        var before = await ModularCA.Core.Helpers.MtlsIssuerStanding.LoadAsync(db, ct);
        var after = await ModularCA.Core.Helpers.MtlsIssuerStanding.LoadAssumingAsync(db, caId, spaceId, ct);
        static bool Vouches(ModularCA.Core.Helpers.MtlsIssuerStanding standing, Guid id)
            => standing.RefusalFor(id, null) == ModularCA.Core.Helpers.MtlsCredentialRefusal.None;
        var signing = groupCas.Concat(credentialCas).ToHashSet();
        var stopping = signing.Where(id => Vouches(before, id) && !Vouches(after, id)).ToHashSet();
        var anyBefore = signing.Any(id => Vouches(before, id));
        var anyAfter = signing.Any(id => Vouches(after, id));
        return new MtlsDisableImpact(
            stopping.Count,
            groupCas.Count(stopping.Contains),
            credentialCas.Count(stopping.Contains),
            anyBefore && !anyAfter);
    }

    /// <summary>
    /// Whether the disable must be acknowledged before it is made: mTLS is on, <c>Mtls.RequiredPaths</c>
    /// lists a path, and the disable leaves no mTLS signing CA in service.
    /// </summary>
    /// <param name="mtlsEnabled">Whether mTLS sign-in is on (<c>Mtls.Enabled</c>).</param>
    /// <param name="requiredPaths">The paths that require a client certificate (<c>Mtls.RequiredPaths</c>).</param>
    public bool NeedsAcknowledgement(bool mtlsEnabled, IReadOnlyCollection<string>? requiredPaths)
        => LeavesNoMtlsSigningCa && mtlsEnabled && requiredPaths is { Count: > 0 };

    /// <summary>The refusal of an unacknowledged disable that leaves certificate-required paths with no CA to vouch for anyone.</summary>
    public const string AcknowledgementRefusal =
        "This would leave no CA in service that signs client certificates for sign-in, and Mtls.RequiredPaths requires one: every client certificate would be refused on those paths, "
        + "including the request that enables it again. Send acknowledgeMtlsSignInStops: true to disable it anyway.";
}
