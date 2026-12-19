using System.Collections.Concurrent;
using System.Formats.Asn1;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Crl;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Database-backed service for managing CRL generation configurations and schedules. A CA
    /// certificate has one full schedule and at most one delta schedule; a schedule under which
    /// CRLs were published is not deleted.
    /// </summary>
    public class CrlConfigurationService(ModularCADbContext db) : ICrlConfigurationService
    {
        private readonly ModularCADbContext _db = db;

        /// <summary>
        /// Scoped lookup by <paramref name="caCertificateId"/>: its full schedule, or, when an
        /// install holds two, the one CRL generation uses (<see cref="CrlScheduleOrder.Preferred"/>).
        /// </summary>
        public async Task<CrlConfigurationDto> GetByCaAsync(Guid caCertificateId)
        {
            var config = await CrlScheduleOrder.Preferred(_db.CrlConfigurations
                .Where(c => c.CaCertificateId == caCertificateId && !c.IsDelta))
                .FirstOrDefaultAsync()
                ?? throw new InvalidOperationException($"CRL config not found for CA {caCertificateId}.");

            return ToDto(config);
        }

        /// <summary>
        /// Changes a schedule's intervals, overlap and description. Turning it from full to delta,
        /// or back, is refused (<see cref="ErrorCodes.CrlScheduleDuplicate"/>) when the CA
        /// certificate already has a schedule of the other kind.
        /// </summary>
        /// <exception cref="ResourceConflictException">The change would give the CA certificate a second schedule of one kind.</exception>
        public async Task UpdateAsync(UpdateCrlConfigurationRequest r)
        {
            CrlValidity.EnsureOverlap(r.OverlapPeriod);
            var nextUpdate = NCrontab.CrontabSchedule.Parse(r.UpdateInterval)
                .GetNextOccurrence(DateTime.UtcNow);
            var config = await _db.CrlConfigurations
                .Where(c => c.TaskId == r.TaskId)
                .FirstOrDefaultAsync()
                ?? throw new InvalidOperationException("CRL config not found.");

            if (r.IsDelta != config.IsDelta)
                await EnsureNoScheduleOfKindAsync(config.CaCertificateId, r.IsDelta, except: config.TaskId);

            config.Description = r.Description;
            config.UpdateInterval = r.UpdateInterval;
            config.OverlapPeriod = r.OverlapPeriod;
            config.IsDelta = r.IsDelta;
            config.DeltaInterval = r.DeltaInterval;
            config.NextUpdateUtc = nextUpdate;

            await _db.SaveChangesAsync();
        }

        /// <summary>
        /// Creates a schedule. A second full schedule for the same CA certificate, or a second
        /// delta one, is refused (<see cref="ErrorCodes.CrlScheduleDuplicate"/>): change the
        /// existing one instead. Re-key and renewal write their schedule rows themselves and do
        /// not come through here.
        /// </summary>
        /// <exception cref="ResourceConflictException">The CA certificate already has a schedule of this kind.</exception>
        public async Task<CrlConfigurationDto> CreateAsync(CreateCrlConfigurationRequest r)
        {
            CrlValidity.EnsureOverlap(r.OverlapPeriod);
            await EnsureNoScheduleOfKindAsync(r.CaCertificateId, r.IsDelta, except: null);

            var nextUpdate = NCrontab.CrontabSchedule.Parse(r.UpdateInterval)
                .GetNextOccurrence(DateTime.UtcNow);
            var config = new CrlConfigurationEntity
            {
                Name = r.Name,
                Description = r.Description,
                UpdateInterval = r.UpdateInterval,
                OverlapPeriod = r.OverlapPeriod,
                IsDelta = r.IsDelta,
                DeltaInterval = r.DeltaInterval,
                NextUpdateUtc = nextUpdate,
                CaCertificateId = r.CaCertificateId,
                // A schedule that joins a CA certificate whose earlier one signed CRLs carries on
                // from its counter rather than counting from the issuer's rows alone.
                LastCrlNumber = await CrlScheduleOrder.HighestCounterAsync(_db, r.CaCertificateId),
            };
            _db.CrlConfigurations.Add(config);
            await _db.SaveChangesAsync();
            return ToDto(config);
        }

        /// <summary>
        /// Deletes a schedule under which no CRL was ever published, such as a duplicate made by
        /// mistake. One with CRLs is refused (<see cref="ErrorCodes.CrlScheduleHasCrls"/>): they are
        /// kept under it, and the database would refuse the delete anyway. Disable it instead.
        /// </summary>
        /// <exception cref="ResourceConflictException">CRLs were published under the schedule.</exception>
        public async Task DeleteAsync(Guid id)
        {
            var config = await _db.CrlConfigurations
                .Where(c => c.TaskId == id)
                .FirstOrDefaultAsync()
                ?? throw new InvalidOperationException("CRL config not found.");
            if (await _db.Crls.AnyAsync(c => c.TaskId == id))
                throw new ResourceConflictException(
                    $"The CRL schedule '{config.Name}' has published CRLs and cannot be deleted. Disable it instead; its last CRL stays published until its next update.",
                    ErrorCodes.CrlScheduleHasCrls);
            _db.CrlConfigurations.Remove(config);
            await _db.SaveChangesAsync();
        }

        public async Task SetEnabledAsync(Guid id, bool enabled)
        {
            var config = await _db.CrlConfigurations
                .Where(c => c.TaskId == id)
                .FirstOrDefaultAsync()
                ?? throw new InvalidOperationException("CRL config not found.");
            config.Enabled = enabled;
            await _db.SaveChangesAsync();
        }

        public async Task<CrlConfigurationDto> GetByIdAsync(Guid id)
        {
            var config = await _db.CrlConfigurations
                .Where(c => c.TaskId == id)
                .FirstOrDefaultAsync()
                ?? throw new InvalidOperationException("CRL config not found.");
            var dto = ToDto(config);
            dto.CaName = await _db.CertificateAuthorities
                .Where(ca => ca.CertificateId == config.CaCertificateId)
                .Select(ca => ca.Name)
                .FirstOrDefaultAsync();
            return dto;
        }

        public async Task<IEnumerable<CrlConfigurationDto>> GetAllAsync()
        {
            var configs = await _db.CrlConfigurations.ToListAsync();

            // Resolve CA names for display
            var caCertIds = configs.Select(c => c.CaCertificateId).Distinct().ToList();
            var caNames = await _db.CertificateAuthorities
                .Where(ca => ca.CertificateId != null && caCertIds.Contains(ca.CertificateId.Value))
                .ToDictionaryAsync(ca => ca.CertificateId!.Value, ca => ca.Name);

            return configs.Select(c =>
            {
                var dto = ToDto(c);
                dto.CaName = caNames.GetValueOrDefault(c.CaCertificateId);
                return dto;
            }).ToList();
        }

        /// <inheritdoc />
        /// <remarks>
        /// Read from the stored rows: nothing is signed by a read. The entry count is read from the
        /// stored DER by walking its outer structure only, and remembered per CRL row and number,
        /// so a page that lists many CAs reads each CRL's bytes once per new CRL.
        /// </remarks>
        public async Task<List<CaCrlStatusDto>> GetCurrentAsync(IReadOnlyCollection<Guid>? caIds, Func<Guid, bool>? mayReadRunError = null)
        {
            var casQuery = _db.CertificateAuthorities.AsNoTracking()
                .Where(ca => !ca.IsDeleted && !ca.IsSshCa && ca.CertificateId != null);
            if (caIds != null)
                casQuery = casQuery.Where(ca => caIds.Contains(ca.Id));
            var cas = await casQuery
                .OrderBy(ca => ca.Name)
                .Select(ca => new { ca.Id, ca.Name, ca.Label, ca.IsEnabled, CertificateId = ca.CertificateId!.Value })
                .ToListAsync();
            if (cas.Count == 0)
                return [];
            var caIdList = cas.Select(ca => ca.Id).ToList();

            // The active key's certificate, then each earlier key that still answers revocation.
            var heads = cas.Select(ca => (CaId: ca.Id, CertificateId: ca.CertificateId, Generation: (int?)null)).ToList();
            if (CaKeyRing.IsMapped(_db))
            {
                var earlier = await _db.CaKeyGenerations.AsNoTracking()
                    .Where(g => caIdList.Contains(g.CertificateAuthorityId) && g.State == CaKeyGenerationEntity.StateRevocationOnly)
                    .OrderByDescending(g => g.Generation)
                    .Select(g => new { g.CertificateAuthorityId, g.HeadCertificateId, g.Generation })
                    .ToListAsync();
                foreach (var g in earlier)
                    if (!heads.Any(h => h.CertificateId == g.HeadCertificateId))
                        heads.Add((g.CertificateAuthorityId, g.HeadCertificateId, g.Generation));
            }
            var headIds = heads.Select(h => h.CertificateId).Distinct().ToList();

            var certificates = await _db.Certificates.AsNoTracking()
                .Where(c => headIds.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.SerialNumber, c.NotAfter })
                .ToDictionaryAsync(c => c.CertificateId);
            var schedules = await _db.CrlConfigurations.AsNoTracking()
                .Where(c => headIds.Contains(c.CaCertificateId))
                .ToListAsync();
            var crls = await _db.Crls.AsNoTracking()
                .Where(c => !c.IsDelta && c.Task != null && headIds.Contains(c.Task.CaCertificateId))
                .Select(c => new { c.Id, c.CrlNumber, c.ThisUpdate, c.NextUpdate, CaCertificateId = c.Task!.CaCertificateId })
                .ToListAsync();
            var latest = crls
                .GroupBy(c => c.CaCertificateId)
                .ToDictionary(g => g.Key, g => g.OrderByDescending(c => c.CrlNumber).First());
            var latestDelta = await LatestDeltasAsync(schedules);
            // Each schedule's last run, as the scheduler records it per row ("CrlExport:{TaskId}").
            var runNames = schedules.Select(s => $"CrlExport:{s.TaskId}").ToList();
            var runs = await _db.SchedulerJobStates.AsNoTracking()
                .Where(j => runNames.Contains(j.JobName))
                .Select(j => new { j.JobName, j.LastRunUtc, j.LastResult, j.LastError })
                .ToDictionaryAsync(j => j.JobName);
            var distributionPoints = await DistributionPointsAsync(
                heads, cas.ToDictionary(ca => ca.Id, ca => ca.Label), certificates.ToDictionary(c => c.Key, c => c.Value.SerialNumber));
            var crlOff = (await _db.CaProtocolConfigs.AsNoTracking()
                    .Where(p => caIdList.Contains(p.CaId) && p.Protocol == "CRL" && !p.IsEnabled)
                    .Select(p => p.CaId)
                    .ToListAsync())
                .ToHashSet();

            var counts = await EntryCountsAsync(latest.Values
                .Where(c => c.Id is Guid)
                .Select(c => (c.Id!.Value, c.CrlNumber))
                .ToList());

            var rows = new List<CaCrlStatusDto>();
            foreach (var (caId, certificateId, generation) in heads)
            {
                var ca = cas.First(c => c.Id == caId);
                var own = schedules.Where(s => s.CaCertificateId == certificateId).ToList();
                var full = own.Where(s => !s.IsDelta).AsQueryable();
                var schedule = CrlScheduleOrder.Preferred(full).FirstOrDefault();
                certificates.TryGetValue(certificateId, out var certificate);
                latest.TryGetValue(certificateId, out var crl);
                var published = latestDelta.TryGetValue(certificateId, out var delta);
                var run = schedule != null && runs.TryGetValue($"CrlExport:{schedule.TaskId}", out var r) ? r : null;
                rows.Add(new CaCrlStatusDto
                {
                    CaId = caId,
                    CaName = ca.Name,
                    CaEnabled = ca.IsEnabled,
                    CrlServed = !crlOff.Contains(caId),
                    CaCertificateId = certificateId,
                    CaCertificateSerial = certificate?.SerialNumber,
                    CaCertificateNotAfter = certificate == null ? null : Utc(certificate.NotAfter),
                    KeyGeneration = generation,
                    ScheduleId = schedule?.TaskId,
                    ScheduleName = schedule?.Name,
                    ScheduleEnabled = schedule?.Enabled,
                    UpdateInterval = schedule?.UpdateInterval,
                    NextRunUtc = schedule is { Enabled: true } ? Utc(schedule.NextUpdateUtc) : null,
                    FullScheduleCount = own.Count(s => !s.IsDelta),
                    HasDelta = own.Any(s => s.IsDelta || !string.IsNullOrWhiteSpace(s.DeltaInterval)),
                    CrlNumber = crl?.CrlNumber,
                    EntryCount = crl?.Id is Guid crlId && counts.TryGetValue((crlId, crl.CrlNumber), out var n) ? n : null,
                    ThisUpdate = crl == null ? null : Utc(crl.ThisUpdate),
                    NextUpdate = crl == null ? null : Utc(crl.NextUpdate),
                    DeltaCrlNumber = published ? delta.CrlNumber : null,
                    DeltaNextUpdate = published ? (DateTime?)Utc(delta.NextUpdate) : null,
                    LastRunUtc = run?.LastRunUtc is DateTime ran ? Utc(ran) : null,
                    LastRunResult = run?.LastResult,
                    // The error text is a server message: only a caller who manages the CA reads it.
                    LastRunError = mayReadRunError?.Invoke(caId) == true ? run?.LastError : null,
                    DistributionPointUrl = distributionPoints.GetValueOrDefault(certificateId),
                });
            }
            return rows;
        }

        /// <summary>
        /// The current delta CRL of each CA certificate the schedules belong to: the highest delta
        /// number under any of its schedules, found in the database per schedule, then its row.
        /// </summary>
        private async Task<Dictionary<Guid, (long CrlNumber, DateTime NextUpdate)>> LatestDeltasAsync(List<CrlConfigurationEntity> schedules)
        {
            var result = new Dictionary<Guid, (long, DateTime)>();
            if (schedules.Count == 0)
                return result;
            var taskIds = schedules.Select(s => s.TaskId).ToList();
            var highest = await _db.Crls.AsNoTracking()
                .Where(c => c.IsDelta && taskIds.Contains(c.TaskId))
                .GroupBy(c => c.TaskId)
                .Select(g => new { TaskId = g.Key, CrlNumber = g.Max(c => c.CrlNumber) })
                .ToListAsync();
            if (highest.Count == 0)
                return result;
            var caCertificateOf = schedules.ToDictionary(s => s.TaskId, s => s.CaCertificateId);
            var latestTasks = highest
                .GroupBy(h => caCertificateOf[h.TaskId])
                .Select(g => g.OrderByDescending(h => h.CrlNumber).First())
                .ToList();
            var wantedTasks = latestTasks.Select(h => h.TaskId).ToList();
            var wantedNumbers = latestTasks.Select(h => h.CrlNumber).Distinct().ToList();
            var rows = await _db.Crls.AsNoTracking()
                .Where(c => c.IsDelta && wantedTasks.Contains(c.TaskId) && wantedNumbers.Contains(c.CrlNumber))
                .Select(c => new { c.TaskId, c.CrlNumber, c.NextUpdate })
                .ToListAsync();
            foreach (var h in latestTasks)
                if (rows.FirstOrDefault(r => r.TaskId == h.TaskId && r.CrlNumber == h.CrlNumber) is { } row)
                    result[caCertificateOf[h.TaskId]] = (row.CrlNumber, row.NextUpdate);
            return result;
        }

        /// <summary>
        /// The CRL distribution point of each listed key's certificate, as
        /// <see cref="CaServiceUrlService.ResolveForCaAsync"/> gives it one certificate at a time
        /// (<c>{base}/crl/{label}</c>, <c>{label}.g{n}</c> for a later key, the serial where the CA
        /// has no label), read for the whole list in at most three queries. A certificate whose CA
        /// has no public base URL has none.
        /// </summary>
        private async Task<Dictionary<Guid, string>> DistributionPointsAsync(
            List<(Guid CaId, Guid CertificateId, int? Generation)> heads, IReadOnlyDictionary<Guid, string?> labels, IReadOnlyDictionary<Guid, string> serials)
        {
            var result = new Dictionary<Guid, string>();
            var headIds = heads.Select(h => h.CertificateId).Distinct().ToList();
            var bases = (await _db.CaServiceUrls.AsNoTracking()
                    .Where(s => headIds.Contains(s.CaCertificateId))
                    .Select(s => new { s.CaCertificateId, s.PublicBaseUrl })
                    .ToListAsync())
                .GroupBy(s => s.CaCertificateId)
                .ToDictionary(g => g.Key, g => g.First().PublicBaseUrl);
            if (!bases.Values.Any(b => !string.IsNullOrWhiteSpace(b)))
                return result;

            var caIds = heads.Select(h => h.CaId).Distinct().ToList();
            var mapped = CaKeyRing.IsMapped(_db);
            var active = mapped
                ? await _db.CaKeyGenerations.AsNoTracking()
                    .Where(g => caIds.Contains(g.CertificateAuthorityId) && g.State == CaKeyGenerationEntity.StateActive)
                    .Select(g => new { g.CertificateAuthorityId, g.Generation })
                    .ToListAsync()
                : [];
            var retained = mapped
                ? await _db.CaKeyGenerations.AsNoTracking()
                    .Where(g => headIds.Contains(g.HeadCertificateId) && g.State != CaKeyGenerationEntity.StateActive)
                    .Select(g => new { g.HeadCertificateId, g.Generation })
                    .ToListAsync()
                : [];

            foreach (var (caId, certificateId, generation) in heads)
            {
                if (!bases.TryGetValue(certificateId, out var baseUrl) || string.IsNullOrWhiteSpace(baseUrl))
                    continue;
                var label = labels.GetValueOrDefault(caId);
                // The active key is the CA's own certificate; an earlier key is found by its head, newest generation first.
                int? keyGeneration = generation == null
                    ? active.FirstOrDefault(a => a.CertificateAuthorityId == caId)?.Generation ?? 1
                    : retained.Where(r => r.HeadCertificateId == certificateId).Select(r => (int?)r.Generation).Max();
                var identifier = !string.IsNullOrEmpty(label) && keyGeneration is int n
                    ? CaKeyRing.PathSegment(label, n)
                    : serials.GetValueOrDefault(certificateId);
                if (string.IsNullOrEmpty(identifier))
                    continue;
                result[certificateId] = $"{baseUrl.TrimEnd('/')}/crl/{identifier}";
            }
            return result;
        }

        /// <summary>The entries of each CRL row at that number, from the cache or read once from its DER.</summary>
        private async Task<Dictionary<(Guid Id, long Number), int?>> EntryCountsAsync(List<(Guid Id, long Number)> wanted)
        {
            var result = new Dictionary<(Guid, long), int?>();
            var missing = new List<Guid>();
            foreach (var key in wanted)
            {
                if (EntryCountCache.TryGetValue(key, out var cached))
                    result[key] = cached;
                else
                    missing.Add(key.Id);
            }
            if (missing.Count == 0)
                return result;

            var raw = await _db.Crls.AsNoTracking()
                .Where(c => c.Id != null && missing.Contains(c.Id.Value))
                .Select(c => new { Id = c.Id!.Value, c.CrlNumber, c.RawData })
                .ToListAsync();
            if (EntryCountCache.Count > EntryCountCacheLimit)
                EntryCountCache.Clear();
            foreach (var row in raw)
            {
                var count = CountEntries(row.RawData);
                EntryCountCache[(row.Id, row.CrlNumber)] = count;
                result[(row.Id, row.CrlNumber)] = count;
            }
            return result;
        }

        /// <summary>
        /// Entry counts already read, by CRL row and number. A row is updated in place with each new
        /// CRL and its number rises, so an entry is never stale; the cache is emptied past its limit.
        /// </summary>
        private static readonly ConcurrentDictionary<(Guid Id, long Number), int?> EntryCountCache = new();

        private const int EntryCountCacheLimit = 4096;

        /// <summary>
        /// How many revoked certificates a DER CRL lists (RFC 5280 §5.1), found by stepping over the
        /// outer fields without parsing the entries, or null when the bytes are not a CRL. Public so
        /// the anonymous CA list counts a CRL the same way as the console's CRL status.
        /// </summary>
        public static int? CountEntries(byte[]? der)
        {
            if (der == null || der.Length == 0)
                return null;
            try
            {
                var tbs = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().ReadSequence();
                if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
                    tbs.ReadEncodedValue();
                tbs.ReadEncodedValue(); // signature
                tbs.ReadEncodedValue(); // issuer
                tbs.ReadEncodedValue(); // thisUpdate
                if (tbs.HasData && (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) || tbs.PeekTag().HasSameClassAndValue(Asn1Tag.GeneralizedTime)))
                    tbs.ReadEncodedValue(); // nextUpdate
                if (!tbs.HasData || !tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
                    return 0;
                var entries = tbs.ReadSequence();
                var count = 0;
                while (entries.HasData)
                {
                    entries.ReadEncodedValue();
                    count++;
                }
                return count;
            }
            catch (AsnContentException)
            {
                return null;
            }
        }

        /// <summary>
        /// Refuses a schedule of the kind <paramref name="isDelta"/> names when the CA certificate
        /// already has one, other than <paramref name="except"/>.
        /// </summary>
        private async Task EnsureNoScheduleOfKindAsync(Guid caCertificateId, bool isDelta, Guid? except)
        {
            var existing = await _db.CrlConfigurations.AsNoTracking()
                .Where(c => c.CaCertificateId == caCertificateId && c.IsDelta == isDelta && (except == null || c.TaskId != except))
                .Select(c => c.Name)
                .FirstOrDefaultAsync();
            if (existing != null)
                throw new ResourceConflictException(
                    $"This CA certificate already has a {(isDelta ? "delta" : "full")} CRL schedule, '{existing}'. A CA has one full schedule and at most one delta schedule: change the existing one instead.",
                    ErrorCodes.CrlScheduleDuplicate);
        }

        private static DateTime Utc(DateTime value) => DateTime.SpecifyKind(value, DateTimeKind.Utc);

        private static CrlConfigurationDto ToDto(CrlConfigurationEntity c) => new()
        {
            Id = c.TaskId,
            Name = c.Name,
            Description = c.Description,
            Enabled = c.Enabled,
            UpdateInterval = c.UpdateInterval,
            OverlapPeriod = c.OverlapPeriod,
            IsDelta = c.IsDelta,
            DeltaInterval = c.DeltaInterval,
            LastGenerated = c.LastGenerated,
            NextUpdateUtc = c.NextUpdateUtc,
            CaCertificateId = c.CaCertificateId,
        };
    }

}
