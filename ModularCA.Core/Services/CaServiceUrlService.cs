using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// Database-backed service for managing per-CA public base URLs and computing the resulting
/// CDP, OCSP, and AIA URLs at cert-build time. The data model only stores the base URL — the
/// three endpoint URLs are always derived as <c>{base}/crl/{label}</c>, <c>{base}/ocsp</c>, and
/// <c>{base}/ca/{label}</c> by appending the standard short-URL paths from
/// <c>PublicShortUrlController</c>; for a key of the CA's generation 2 or later the label is
/// <c>{label}.g{n}</c> (<see cref="CaKeyRing.PathSegment"/>).
/// </summary>
public class CaServiceUrlService(ModularCADbContext db) : ICaServiceUrlService
{
    private readonly ModularCADbContext _db = db;

    /// <inheritdoc />
    public async Task<CaServiceUrlEntity?> GetByCaCertificateIdAsync(Guid caCertificateId)
    {
        return await _db.CaServiceUrls
            .FirstOrDefaultAsync(s => s.CaCertificateId == caCertificateId);
    }

    /// <inheritdoc />
    public async Task<List<CaServiceUrlEntity>> GetAllAsync()
    {
        return await _db.CaServiceUrls
            .Include(s => s.CaCertificate)
            .ToListAsync();
    }

    /// <inheritdoc />
    /// <remarks>
    /// A value <see cref="PublicBaseUrlRules"/> refuses is refused here with
    /// <see cref="ErrorCodes.PublicBaseUrlInvalid"/> (400), before anything is stored. A value
    /// stored before the rule existed is left as it is until it is next saved.
    /// </remarks>
    /// <exception cref="InvalidRequestException">The URL is not an absolute http or https URL with a host and nothing after its path.</exception>
    public async Task<CaServiceUrlEntity> CreateOrUpdateAsync(
        Guid caCertificateId,
        string? publicBaseUrl)
    {
        if (PublicBaseUrlRules.Error(publicBaseUrl) is string invalid)
            throw new InvalidRequestException(invalid, ErrorCodes.PublicBaseUrlInvalid);
        publicBaseUrl = publicBaseUrl?.Trim();

        var existing = await _db.CaServiceUrls
            .FirstOrDefaultAsync(s => s.CaCertificateId == caCertificateId);

        var normalizedBase = string.IsNullOrWhiteSpace(publicBaseUrl)
            ? null
            : publicBaseUrl.TrimEnd('/');

        if (existing != null)
        {
            existing.PublicBaseUrl = normalizedBase;
            existing.UpdatedAt = DateTime.UtcNow;
            _db.CaServiceUrls.Update(existing);
        }
        else
        {
            existing = new CaServiceUrlEntity
            {
                CaCertificateId = caCertificateId,
                PublicBaseUrl = normalizedBase,
            };
            _db.CaServiceUrls.Add(existing);
        }

        await _db.SaveChangesAsync();
        return existing;
    }

    /// <inheritdoc />
    public async Task<ResolvedCaServiceUrls> ResolveForCaAsync(Guid caCertificateId)
    {
        var entity = await _db.CaServiceUrls
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.CaCertificateId == caCertificateId);
        if (entity == null || string.IsNullOrWhiteSpace(entity.PublicBaseUrl))
            return new ResolvedCaServiceUrls(new List<string>(), new List<string>(), new List<string>());

        var baseUrl = entity.PublicBaseUrl.TrimEnd('/');

        // The CA's label is the preferred path segment for /crl/ and /ca/ since
        // PublicShortUrlController.ResolveCaCertAsync accepts both label and serial. Label is
        // human-readable and stable across reissue. Fall back to the certificate serial only if
        // the label is missing for some reason (shouldn't happen for a properly bootstrapped CA).
        // A key of generation 2 or later is named {label}.g{n}: the label alone stays with the
        // key the CA was created with, whose certificates carry it (CaKeyRing.PathSegment).
        var head = await CaKeyRing.HeadAsync(_db, caCertificateId);
        var caSerial = await _db.Certificates
            .AsNoTracking()
            .Where(c => c.CertificateId == caCertificateId)
            .Select(c => c.SerialNumber)
            .FirstOrDefaultAsync();

        var identifier = !string.IsNullOrEmpty(head?.Label) ? CaKeyRing.PathSegment(head.Label, head.Generation) : caSerial;
        if (string.IsNullOrEmpty(identifier))
            return new ResolvedCaServiceUrls(new List<string>(), new List<string>(), new List<string>());

        return new ResolvedCaServiceUrls(
            CdpUrls: new List<string> { $"{baseUrl}/crl/{identifier}" },
            OcspUrls: new List<string> { $"{baseUrl}/ocsp" },
            CaIssuerUrls: new List<string> { $"{baseUrl}/ca/{identifier}" });
    }

    /// <inheritdoc />
    public async Task<bool> DeleteAsync(Guid caCertificateId)
    {
        var existing = await _db.CaServiceUrls
            .FirstOrDefaultAsync(s => s.CaCertificateId == caCertificateId);

        if (existing == null)
            return false;

        _db.CaServiceUrls.Remove(existing);
        await _db.SaveChangesAsync();
        return true;
    }
}
