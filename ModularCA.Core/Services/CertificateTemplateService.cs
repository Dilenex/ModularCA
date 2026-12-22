using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertificateTemplates;

namespace ModularCA.Core.Services;

/// <summary>
/// A template refused because of what it names or asks for. The message says what is wrong and
/// what to change; <see cref="Code"/> is the <see cref="ErrorCodes"/> entry the API returns.
/// </summary>
public sealed class CertificateTemplateRefusedException(string message, string code) : ArgumentException(message)
{
    /// <summary>The error code of the refusal.</summary>
    public string Code { get; } = code;
}

/// <summary>
/// Database-backed CRUD service for certificate templates: a CA, signing profile, cert profile
/// and optional request profile under one name. Templates are what Windows autoenrollment
/// (MSAE) offers and issues from; every enabled template is offered, under an OID it keeps.
/// </summary>
public class CertificateTemplateService
{
    private readonly ModularCADbContext _db;
    private readonly string? _templateOidArc;

    /// <summary>
    /// Initializes the service with the application database context.
    /// </summary>
    public CertificateTemplateService(ModularCADbContext db, Microsoft.Extensions.Options.IOptions<Msae.MsaeOptions>? msaeOptions = null)
    {
        _templateOidArc = msaeOptions?.Value?.TemplateOidArc;
        _db = db;
    }

    /// <summary>
    /// Returns certificate templates with resolved CA and profile names, optionally only those
    /// issued by one CA or one space's CAs, and only those of <paramref name="visibleCaIds"/>
    /// when it is given (the caller's fence).
    /// </summary>
    /// <param name="caId">When set, only templates whose issuing CA this is.</param>
    /// <param name="spaceId">When set, only templates whose issuing CA belongs to this space.</param>
    /// <param name="visibleCaIds">When set, only templates of these CAs; null admits every CA.</param>
    public async Task<List<CertificateTemplateDto>> GetAllAsync(Guid? caId = null, Guid? spaceId = null, IReadOnlyCollection<Guid>? visibleCaIds = null)
    {
        var entities = await _db.CertificateTemplates
            .AsNoTracking()
            .Where(t => caId == null || t.CaId == caId)
            .Where(t => spaceId == null || t.Ca.SpaceId == spaceId)
            .Where(t => visibleCaIds == null || visibleCaIds.Contains(t.CaId))
            .Include(t => t.Ca)
            .Include(t => t.CertProfile)
            .Include(t => t.SigningProfile)
            .Include(t => t.RequestProfile)
            .OrderBy(t => t.Name)
            .ToListAsync();

        return entities.Select(MapToDto).ToList();
    }

    /// <summary>
    /// Retrieves a single certificate template by ID with resolved names. Returns null if not found.
    /// </summary>
    public async Task<CertificateTemplateDto?> GetByIdAsync(Guid id)
    {
        var entity = await _db.CertificateTemplates
            .AsNoTracking()
            .Include(t => t.Ca)
            .Include(t => t.CertProfile)
            .Include(t => t.SigningProfile)
            .Include(t => t.RequestProfile)
            .FirstOrDefaultAsync(t => t.Id == id);

        if (entity == null)
            return null;

        return MapToDto(entity);
    }

    /// <summary>
    /// Retrieves a single certificate template by its unique name. Returns null if not found.
    /// </summary>
    public async Task<CertificateTemplateDto?> GetByNameAsync(string name)
    {
        var entity = await _db.CertificateTemplates
            .AsNoTracking()
            .Include(t => t.Ca)
            .Include(t => t.CertProfile)
            .Include(t => t.SigningProfile)
            .Include(t => t.RequestProfile)
            .FirstOrDefaultAsync(t => t.Name == name);

        if (entity == null)
            return null;

        return MapToDto(entity);
    }

    /// <summary>
    /// The CA of template <paramref name="id"/>, or null when there is no such template.
    /// </summary>
    public Task<Guid?> CaOfAsync(Guid id)
        => _db.CertificateTemplates.AsNoTracking().Where(t => t.Id == id).Select(t => (Guid?)t.CaId).FirstOrDefaultAsync();

    /// <summary>
    /// Creates a new certificate template. It is offered to Windows under the OID the request
    /// names, or one generated from its id. Throws <see cref="CertificateTemplateRefusedException"/>
    /// for profiles that do not fit the CA (<see cref="EnsureFitsCaAsync"/>), an unusable OID, or
    /// <c>offerToWindows: false</c> on an enabled template.
    /// </summary>
    public async Task<CertificateTemplateDto> CreateAsync(CreateCertificateTemplateRequest request)
    {
        EnsureOfferNotRefused(request);
        await EnsureFitsCaAsync(request);
        var entity = new CertificateTemplateEntity
        {
            Name = request.Name,
            Description = request.Description,
            CaId = request.CaId,
            RequestProfileId = request.RequestProfileId,
            CertProfileId = request.CertProfileId,
            SigningProfileId = request.SigningProfileId,
            IsEnabled = request.IsEnabled,
            MsaeMajorVersion = request.MsaeMajorVersion ?? 100,
            MsaeMinorVersion = request.MsaeMinorVersion ?? 0,
            MsaeMachineType = request.MsaeMachineType,
        };
        AssignOid(entity, request.MsaeTemplateOid);
        _db.CertificateTemplates.Add(entity);
        await SaveUniqueAsync(entity);

        // Reload with navigations to return resolved names
        return (await GetByIdAsync(entity.Id))!;
    }

    /// <summary>
    /// Updates an existing certificate template by ID. Throws <see cref="KeyNotFoundException"/>
    /// if not found, and <see cref="CertificateTemplateRefusedException"/> as on create.
    /// </summary>
    /// <remarks>
    /// The template keeps its OID unless the request names another, so Windows clients go on
    /// seeing the same template. Any change to what it issues, or to its kind, raises the minor
    /// version, as Active Directory Certificate Services does on every edit: the client sees a
    /// changed template at its next policy refresh. The major version, which makes every holder
    /// enroll again when it rises, changes only when the request raises it; a lower one is refused.
    /// </remarks>
    public async Task<CertificateTemplateDto> UpdateAsync(Guid id, UpdateCertificateTemplateRequest request)
    {
        var entity = await _db.CertificateTemplates.FindAsync(id)
            ?? throw new KeyNotFoundException("Certificate template not found");
        EnsureOfferNotRefused(request);
        // One that stopped fitting its CA can still be switched off as it is.
        var sameIssuance = entity.CaId == request.CaId && entity.CertProfileId == request.CertProfileId
            && entity.SigningProfileId == request.SigningProfileId && entity.RequestProfileId == request.RequestProfileId;
        if (request.IsEnabled || !sameIssuance)
            await EnsureFitsCaAsync(request);
        if (request.MsaeMajorVersion is int major && major < entity.MsaeMajorVersion)
            throw new CertificateTemplateRefusedException(
                $"The template's major version is {entity.MsaeMajorVersion}; it cannot go down to {major}. Leave it out to keep it, or raise it to make every holder enroll again.",
                ErrorCodes.ConfigurationRefused);

        var changed = entity.Name != request.Name
            || !sameIssuance
            || entity.MsaeMachineType != request.MsaeMachineType;

        entity.Name = request.Name;
        entity.Description = request.Description;
        entity.CaId = request.CaId;
        entity.RequestProfileId = request.RequestProfileId;
        entity.CertProfileId = request.CertProfileId;
        entity.SigningProfileId = request.SigningProfileId;
        entity.IsEnabled = request.IsEnabled;
        entity.MsaeMachineType = request.MsaeMachineType;
        if (request.MsaeMajorVersion is int raised && raised > entity.MsaeMajorVersion)
        {
            entity.MsaeMajorVersion = raised;
            entity.MsaeMinorVersion = 0;
        }
        else if (changed)
        {
            entity.MsaeMinorVersion++;
        }
        AssignOid(entity, request.MsaeTemplateOid);

        await SaveUniqueAsync(entity);

        // Reload with navigations to return resolved names
        return (await GetByIdAsync(entity.Id))!;
    }

    /// <summary>
    /// Refuses <c>offerToWindows: false</c> on an enabled template: every enabled template is
    /// offered since 0.4.7, and a caller that still asks for one that is not would otherwise get
    /// a template Windows clients see. Disabling the template keeps it from them.
    /// </summary>
    private static void EnsureOfferNotRefused(CreateCertificateTemplateRequest request)
    {
        if (request.OfferToWindows == false && request.IsEnabled)
            throw new CertificateTemplateRefusedException(
                "offerToWindows is no longer read: every enabled template is offered to Windows clients. To keep this template from them, send isEnabled false.",
                ErrorCodes.TemplateOfferRetired);
    }

    /// <summary>
    /// Throws <see cref="CertificateTemplateRefusedException"/> unless what the template names
    /// fits its CA: the CA exists and is an X.509 CA, the signing profile issues from the CA's
    /// current certificate, the certificate profile is in the CA's scope and is neither a CA
    /// profile nor one the system keeps for its own certificates, and a request profile, if any,
    /// is unbound or bound to this CA and allows the certificate profile
    /// (<see cref="RequestProfileCertProfiles.CheckAsync"/>, MCA-CFG-022), as enrollment requires.
    /// </summary>
    private async Task EnsureFitsCaAsync(CreateCertificateTemplateRequest request)
    {
        var ca = await _db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == request.CaId).Select(c => new { c.Id, c.Name, c.SpaceId, c.CertificateId, c.IsSshCa }).FirstOrDefaultAsync()
            ?? throw new CertificateTemplateRefusedException("Certificate authority not found. Choose one of your X.509 CAs.", ErrorCodes.ResourceNotFound);
        if (ca.IsSshCa)
            throw new CertificateTemplateRefusedException($"'{ca.Name}' is an SSH CA; Windows templates issue from an X.509 CA. Choose another CA.", ErrorCodes.TemplateProfileNotForCa);

        var signing = await _db.SigningProfiles.AsNoTracking()
            .Where(p => p.Id == request.SigningProfileId).Select(p => new { p.Name, p.IssuerId }).FirstOrDefaultAsync()
            ?? throw new CertificateTemplateRefusedException("Signing profile not found. Choose one of the CA's signing profiles.", ErrorCodes.ResourceNotFound);
        if (!ProtocolRunnability.SigningProfileIssuesFrom(signing.IssuerId, ca.CertificateId))
            throw new CertificateTemplateRefusedException(
                $"Signing profile '{signing.Name}' does not issue from '{ca.Name}', so the template could never issue. Choose one of the CA's own signing profiles.",
                ErrorCodes.TemplateProfileNotForCa);

        var profile = await _db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == request.CertProfileId)
            ?? throw new CertificateTemplateRefusedException("Certificate profile not found. Choose a profile for end-entity certificates.", ErrorCodes.ResourceNotFound);
        if (!Authorization.CertProfileScope.Admits(profile.SpaceId, profile.CertificateAuthorityId, ca.Id, ca.SpaceId))
            throw new CertificateTemplateRefusedException(
                $"Certificate profile '{profile.Name}' belongs to another scope than '{ca.Name}'. Choose a profile of the CA's space, one bound to the CA, or an instance-wide one.",
                ErrorCodes.CertProfileOutOfScope);
        if (profile.IsCaProfile)
            throw new CertificateTemplateRefusedException(
                $"Certificate profile '{profile.Name}' is for CA certificates; a Windows client must not be issued one. Choose a profile for end-entity certificates.",
                ErrorCodes.TemplateProfileNotForCa);
        if (await InfrastructureCertProfiles.WhyInfrastructureAsync(_db, profile) is string infrastructure)
            throw new CertificateTemplateRefusedException(
                $"{infrastructure} A template cannot issue under it: choose a profile for end-entity certificates.",
                ErrorCodes.InfrastructureProfileAsDefault);

        if (request.RequestProfileId is Guid requestProfileId)
        {
            var bound = await _db.RequestProfiles.AsNoTracking()
                .Where(p => p.Id == requestProfileId).Select(p => new { p.Name, p.CertificateAuthorityId }).FirstOrDefaultAsync()
                ?? throw new CertificateTemplateRefusedException("Request profile not found. Choose another, or none.", ErrorCodes.ResourceNotFound);
            if (!RequestProfileEnforcement.BindingAdmits(bound.CertificateAuthorityId, ca.Id))
                throw new CertificateTemplateRefusedException(
                    $"Request profile '{bound.Name}' is bound to another CA than '{ca.Name}'. Choose an unbound request profile, one bound to this CA, or none.",
                    ErrorCodes.TemplateProfileNotForCa);
            var pair = await RequestProfileCertProfiles.CheckAsync(_db, requestProfileId, profile.Id,
                await RequestProfileCertProfiles.UsableIdsAsync(_db, ca.Id, ca.SpaceId));
            if (pair.Refusal != null)
                throw new CertificateTemplateRefusedException(pair.Refusal, ErrorCodes.RequestProfileRefused);
        }
    }

    /// <summary>
    /// Deletes a certificate template by ID. Returns true if deleted, false if not found.
    /// </summary>
    public async Task<bool> DeleteAsync(Guid id)
    {
        var entity = await _db.CertificateTemplates.FindAsync(id);
        if (entity == null)
            return false;

        _db.CertificateTemplates.Remove(entity);
        await _db.SaveChangesAsync();
        return true;
    }

    /// <summary>
    /// Gives the template the OID it is offered to Windows under: <paramref name="requested"/>
    /// when one is supplied, else the one it already has, else one generated from its id. Throws
    /// <see cref="CertificateTemplateRefusedException"/> for an OID that is not dotted-decimal or
    /// has an arc Windows cannot read.
    /// </summary>
    private void AssignOid(CertificateTemplateEntity entity, string? requested)
    {
        var oid = string.IsNullOrWhiteSpace(requested)
            ? entity.MsaeTemplateOid ?? Msae.MsaeTemplateOids.FromTemplateId(entity.Id, _templateOidArc)
            : requested.Trim();
        if (!Msae.MsaeTemplateOids.IsValid(oid))
            throw new CertificateTemplateRefusedException(
                $"'{oid}' is not an object identifier Windows can use: dotted decimal, e.g. 1.3.6.1.4.1.311.21.8.1, with no arc above {long.MaxValue}. Leave it blank to have one generated.",
                ErrorCodes.ConfigurationRefused);
        entity.MsaeTemplateOid = oid;
    }

    /// <summary>
    /// Saves <paramref name="entity"/>, or throws <see cref="CertificateTemplateRefusedException"/>
    /// when another template has its name or OID. Both are unique over the whole instance, so the
    /// other template may belong to a CA the caller cannot see; the message does not say whose it is.
    /// </summary>
    private async Task SaveUniqueAsync(CertificateTemplateEntity entity)
    {
        var others = _db.CertificateTemplates.AsNoTracking().Where(t => t.Id != entity.Id);
        if (await others.AnyAsync(t => t.Name == entity.Name))
            throw new CertificateTemplateRefusedException(
                $"The template name '{entity.Name}' is already taken on this instance. Choose another name.",
                ErrorCodes.NameAlreadyTaken);
        if (await others.AnyAsync(t => t.MsaeTemplateOid == entity.MsaeTemplateOid))
            throw new CertificateTemplateRefusedException(
                $"The template OID '{entity.MsaeTemplateOid}' is already used on this instance. Leave it blank to have one generated.",
                ErrorCodes.NameAlreadyTaken);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
        {
            throw new CertificateTemplateRefusedException(
                "Another template was just saved with this name or OID. Choose another and save again.",
                ErrorCodes.NameAlreadyTaken);
        }
    }

    /// <summary>
    /// Maps a <see cref="CertificateTemplateEntity"/> to a <see cref="CertificateTemplateDto"/>
    /// with resolved navigation property names.
    /// </summary>
    private static CertificateTemplateDto MapToDto(CertificateTemplateEntity entity) => new()
    {
        OfferedToWindows = entity.IsEnabled && entity.MsaeTemplateOid != null,
        MsaeTemplateOid = entity.MsaeTemplateOid,
        MsaeMajorVersion = entity.MsaeMajorVersion,
        MsaeMinorVersion = entity.MsaeMinorVersion,
        MsaeMachineType = entity.MsaeMachineType,
        Id = entity.Id,
        Name = entity.Name,
        Description = entity.Description,
        CaId = entity.CaId,
        CaName = entity.Ca?.Name,
        RequestProfileId = entity.RequestProfileId,
        RequestProfileName = entity.RequestProfile?.Name,
        CertProfileId = entity.CertProfileId,
        CertProfileName = entity.CertProfile?.Name,
        SigningProfileId = entity.SigningProfileId,
        SigningProfileName = entity.SigningProfile?.Name,
        IsEnabled = entity.IsEnabled,
        CreatedAt = entity.CreatedAt,
    };
}
