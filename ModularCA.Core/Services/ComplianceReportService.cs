using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using System.Globalization;
using System.Text;

namespace ModularCA.Core.Services;

/// <summary>
/// Generates compliance reports by querying the certificate inventory, vulnerability findings,
/// CA hierarchy, and health scores. Supports optional CA-scoped filtering and CSV export.
/// </summary>
public class ComplianceReportService : IComplianceReportService
{
    private readonly ModularCADbContext _db;
    private readonly ICertHealthScoreService _healthScoreService;
    private readonly ILogger<ComplianceReportService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ComplianceReportService"/> class.
    /// </summary>
    /// <param name="db">Database context for certificate, CA, and vulnerability queries.</param>
    /// <param name="healthScoreService">Service for calculating per-certificate health scores.</param>
    /// <param name="logger">Logger for diagnostic output.</param>
    public ComplianceReportService(
        ModularCADbContext db,
        ICertHealthScoreService healthScoreService,
        ILogger<ComplianceReportService> logger)
    {
        _db = db;
        _healthScoreService = healthScoreService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ComplianceReport> GenerateReportAsync(ComplianceReportRequest request)
    {
        // Compliance reports aggregate the full certificate history for
        // a space, which may legitimately exceed the default 30s command timeout on busy
        // installs. Bump to 5 minutes for this call only.
        _db.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));

        var now = DateTime.UtcNow;
        var report = new ComplianceReport
        {
            GeneratedAt = now,
            FromDate = request.FromDate,
            ToDate = request.ToDate,
            CaId = request.CaId
        };

        var allCerts = await (await ScopedCertificatesAsync(_db, request.CaId, request.SpaceId)).ToListAsync();
        // The counts, the algorithm distribution and the expiry forecast are of end-entity
        // certificates, as on Certificate Inventory and System Health. CA certificates are counted
        // apart, and stay in the findings, the history and the rows of the export.
        var endEntity = allCerts.Where(c => !c.IsCA).ToList();

        report.Inventory = InventoryOf(endEntity, now);
        report.CaCertificates = InventoryOf(allCerts.Where(c => c.IsCA).ToList(), now);

        // --- Algorithm Distribution ---
        report.AlgorithmDistribution = BuildAlgorithmDistribution(endEntity);

        // --- Vulnerability Summary ---
        var certIds = allCerts.Select(c => c.CertificateId).ToList();
        var unresolvedVulns = await _db.CertComplianceFindings
            .AsNoTracking()
            .Where(v => certIds.Contains(v.CertificateId) && !v.IsResolved)
            .ToListAsync();

        report.VulnerabilitySummary = new VulnerabilitySummary
        {
            TotalUnresolved = unresolvedVulns.Count,
            BySeverity = unresolvedVulns
                .GroupBy(v => v.Severity)
                .ToDictionary(g => g.Key, g => g.Count()),
            ByType = unresolvedVulns
                .GroupBy(v => v.Type)
                .ToDictionary(g => g.Key, g => g.Count())
        };

        // --- Policy Violations (active critical/warning vulnerabilities on active certs) ---
        var activeCertIds = allCerts
            .Where(c => !c.Revoked && c.NotAfter >= now)
            .Select(c => c.CertificateId)
            .ToHashSet();

        var activeViolations = unresolvedVulns
            .Where(v => activeCertIds.Contains(v.CertificateId)
                && (v.Severity == "Critical" || v.Severity == "Warning"));

        var certLookup = allCerts.ToDictionary(c => c.CertificateId);
        report.PolicyViolations = activeViolations.Select(v =>
        {
            certLookup.TryGetValue(v.CertificateId, out var cert);
            return new PolicyViolationEntry
            {
                SerialNumber = cert?.SerialNumber ?? string.Empty,
                SubjectDN = cert?.SubjectDN ?? string.Empty,
                ViolationType = v.Type,
                Severity = v.Severity,
                Description = v.Description
            };
        }).ToList();

        // --- Expiry Forecast (from now, active end-entity certs only) ---
        var activeCerts = endEntity.Where(c => !c.Revoked && c.NotAfter >= now).ToList();
        report.ExpiryForecast = new ExpiryForecast
        {
            Within30Days = activeCerts.Count(c => c.NotAfter <= now.AddDays(30)),
            Within60Days = activeCerts.Count(c => c.NotAfter <= now.AddDays(60)),
            Within90Days = activeCerts.Count(c => c.NotAfter <= now.AddDays(90)),
            Within180Days = activeCerts.Count(c => c.NotAfter <= now.AddDays(180)),
            Within365Days = activeCerts.Count(c => c.NotAfter <= now.AddDays(365))
        };

        // --- Revocation History (within reporting period) ---
        report.RevocationHistory = allCerts
            .Where(c => c.Revoked
                && c.RevocationDate.HasValue
                && c.RevocationDate.Value >= request.FromDate
                && c.RevocationDate.Value <= request.ToDate)
            .Select(c => new RevocationHistoryEntry
            {
                SerialNumber = c.SerialNumber,
                SubjectDN = c.SubjectDN,
                Issuer = c.Issuer,
                RevocationDate = c.RevocationDate,
                RevocationReason = c.RevocationReason ?? string.Empty,
                IsCA = c.IsCA
            })
            .OrderByDescending(r => r.RevocationDate)
            .ToList();

        // --- Issuance History (within reporting period) ---
        report.IssuanceHistory = allCerts
            .Where(c => c.NotBefore >= request.FromDate && c.NotBefore <= request.ToDate)
            .Select(c => new IssuanceHistoryEntry
            {
                SerialNumber = c.SerialNumber,
                SubjectDN = c.SubjectDN,
                Issuer = c.Issuer,
                NotBefore = c.NotBefore,
                NotAfter = c.NotAfter,
                IsCA = c.IsCA
            })
            .OrderByDescending(i => i.NotBefore)
            .ToList();

        // --- CA Hierarchy ---
        var caQuery = _db.CertificateAuthorities
            .AsNoTracking()
            .Include(ca => ca.Certificate)
            .AsQueryable();

        if (request.CaId.HasValue)
            caQuery = caQuery.Where(ca => ca.Id == request.CaId.Value);
        if (request.SpaceId.HasValue)
            caQuery = caQuery.Where(ca => ca.SpaceId == request.SpaceId.Value);

        var cas = await caQuery.ToListAsync();
        report.CaHierarchy = cas.Select(ca => new CaHierarchyEntry
        {
            CaId = ca.Id,
            Name = ca.Name,
            Type = ca.Type,
            IsEnabled = ca.IsEnabled,
            ParentCaId = ca.ParentCaId,
            SubjectDN = ca.Certificate?.SubjectDN ?? string.Empty
        }).ToList();

        // --- Certificate Rows for CSV ---
        var vulnCountByCert = unresolvedVulns
            .GroupBy(v => v.CertificateId)
            .ToDictionary(g => g.Key, g => g.Count());

        // Compute health scores in bulk; a certificate that is not graded (revoked) has none.
        var healthScores = new Dictionary<Guid, int>();
        if (certIds.Count > 0)
        {
            try
            {
                var scores = await _healthScoreService.CalculateBulkScoresAsync(certIds);
                foreach (var s in scores.Where(s => s.Graded))
                    healthScores[s.CertificateId] = s.Score;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to compute bulk health scores for compliance report");
            }
        }

        report.CertificateRows = allCerts.Select(c =>
        {
            var (algo, keySize) = ExtractAlgorithmInfo(c);
            vulnCountByCert.TryGetValue(c.CertificateId, out var vulnCount);

            return new CertificateReportRow
            {
                SerialNumber = c.SerialNumber,
                SubjectDN = c.SubjectDN,
                Issuer = c.Issuer,
                Algorithm = algo,
                KeySize = keySize,
                NotBefore = c.NotBefore,
                NotAfter = c.NotAfter,
                Status = StatusOf(c, now),
                HealthScore = healthScores.TryGetValue(c.CertificateId, out var health) ? health : null,
                VulnerabilityCount = vulnCount,
                IsCA = c.IsCA
            };
        }).ToList();

        return report;
    }

    /// <summary>
    /// The certificates a report covers: every certificate, or with <paramref name="caId"/> those the
    /// CA issued, and with <paramref name="spaceId"/> those a CA of the space issued. CA certificates
    /// are included. Shared with the findings endpoints so the page and its findings cover one scope.
    /// </summary>
    /// <param name="db">Database context.</param>
    /// <param name="caId">Optional issuing CA.</param>
    /// <param name="spaceId">Optional space.</param>
    /// <returns>An untracked query over the certificates in scope.</returns>
    public static async Task<IQueryable<CertificateEntity>> ScopedCertificatesAsync(ModularCADbContext db, Guid? caId, Guid? spaceId)
    {
        var certQuery = db.Certificates.AsNoTracking().AsQueryable();

        // By the CA's own certificates, never its subject DN alone: a CA in another space can share
        // the DN. A legacy row without an issuer link matches by DN only when the DN is this CA's
        // alone. A CA that cannot be resolved reports nothing rather than everything.
        if (caId.HasValue)
        {
            var caCertIds = await IssuerChainResolver.CaCertificateIdsAsync(db, caId.Value);
            if (caCertIds.Count == 0)
            {
                certQuery = certQuery.Where(c => false);
            }
            else
            {
                var legacyIssuerDn = await IssuerChainResolver.UnambiguousIssuerDnAsync(db, caCertIds[0]);
                certQuery = certQuery.Where(c =>
                    (c.IssuerCertificateId != null && caCertIds.Contains(c.IssuerCertificateId.Value))
                    || (c.IssuerCertificateId == null && legacyIssuerDn != null && c.Issuer == legacyIssuerDn));
            }
        }

        // A space by the issuer link alone: a legacy row with none is left out of a space's report.
        if (spaceId.HasValue)
        {
            var owners = await IssuerChainResolver.ResolveCaCertificateOwnersAsync(db);
            var spaceIssuerIds = owners.Where(o => o.Value.SpaceId == spaceId.Value).Select(o => o.Key).ToList();
            certQuery = certQuery.Where(c => c.IssuerCertificateId != null && spaceIssuerIds.Contains(c.IssuerCertificateId.Value));
        }

        return certQuery;
    }

    /// <summary>
    /// Counts <paramref name="certs"/> by state, each in exactly one: revoked, then expired (not
    /// revoked, past its NotAfter), then active.
    /// </summary>
    /// <param name="certs">The certificates to count.</param>
    /// <param name="now">The instant the states are taken at.</param>
    /// <returns>The counts.</returns>
    internal static CertificateInventory InventoryOf(IReadOnlyCollection<CertificateEntity> certs, DateTime now) => new()
    {
        Total = certs.Count,
        Active = certs.Count(c => StatusOf(c, now) == "Active"),
        Expired = certs.Count(c => StatusOf(c, now) == "Expired"),
        Revoked = certs.Count(c => c.Revoked)
    };

    /// <summary>
    /// The counts of <see cref="InventoryOf"/>, end-entity and CA certificates apart, taken in the
    /// database with one grouped query instead of loading the rows. The Compliance page shows them
    /// under its findings.
    /// </summary>
    /// <param name="certs">The certificates to count, as <see cref="ScopedCertificatesAsync"/> gives them.</param>
    /// <param name="now">The instant the states are taken at.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The end-entity counts and the CA certificate counts.</returns>
    public static async Task<(CertificateInventory EndEntity, CertificateInventory CaCertificates)> InventoryCountsAsync(
        IQueryable<CertificateEntity> certs, DateTime now, CancellationToken ct = default)
    {
        // State: 2 revoked, 1 expired, 0 active, in the order StatusOf decides them.
        var groups = await certs
            .GroupBy(c => new { c.IsCA, State = c.Revoked ? 2 : c.NotAfter < now ? 1 : 0 })
            .Select(g => new { g.Key.IsCA, g.Key.State, Count = g.Count() })
            .ToListAsync(ct);

        CertificateInventory Of(bool ca)
        {
            int Count(int state) => groups.Where(g => g.IsCA == ca && g.State == state).Sum(g => g.Count);
            var inventory = new CertificateInventory { Active = Count(0), Expired = Count(1), Revoked = Count(2) };
            inventory.Total = inventory.Active + inventory.Expired + inventory.Revoked;
            return inventory;
        }

        return (Of(false), Of(true));
    }

    /// <summary>A certificate's state: Revoked, else Expired, else Active.</summary>
    private static string StatusOf(CertificateEntity c, DateTime now)
        => c.Revoked ? "Revoked" : c.NotAfter < now ? "Expired" : "Active";

    /// <inheritdoc />
    public Task<byte[]> ExportCsvAsync(ComplianceReport report)
    {
        var sb = new StringBuilder();

        // Header row. Type is last so a reader of the earlier columns by position is unaffected.
        sb.AppendLine("Serial,Subject,Issuer,Algorithm,KeySize,NotBefore,NotAfter,Status,HealthScore,Findings,Type");

        foreach (var row in report.CertificateRows)
        {
            sb.Append(CsvEscape(row.SerialNumber)).Append(',');
            sb.Append(CsvEscape(row.SubjectDN)).Append(',');
            sb.Append(CsvEscape(row.Issuer)).Append(',');
            sb.Append(CsvEscape(row.Algorithm)).Append(',');
            sb.Append(CsvEscape(row.KeySize)).Append(',');
            sb.Append(row.NotBefore.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append(',');
            sb.Append(row.NotAfter.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvEscape(row.Status)).Append(',');
            sb.Append(row.HealthScore?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append(',');
            sb.Append(row.VulnerabilityCount.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.AppendLine(row.IsCA ? "CA" : "End entity");
        }

        return Task.FromResult(Encoding.UTF8.GetBytes(sb.ToString()));
    }

    /// <summary>
    /// Builds a distribution of certificates grouped by algorithm and key size.
    /// </summary>
    private List<AlgorithmDistributionEntry> BuildAlgorithmDistribution(List<CertificateEntity> certs)
    {
        var groups = new Dictionary<(string Algo, string Size), int>();
        foreach (var cert in certs)
        {
            var (algo, keySize) = ExtractAlgorithmInfo(cert);
            var key = (algo, keySize);
            if (groups.ContainsKey(key))
                groups[key]++;
            else
                groups[key] = 1;
        }

        return groups.Select(g => new AlgorithmDistributionEntry
        {
            Algorithm = g.Key.Algo,
            KeySize = g.Key.Size,
            Count = g.Value
        })
        .OrderByDescending(e => e.Count)
        .ToList();
    }

    /// <summary>
    /// Extracts algorithm name and key size from a certificate entity by parsing
    /// its raw certificate or PEM data via BouncyCastle (<see cref="KeyAlgorithmOf"/>).
    /// </summary>
    private (string Algorithm, string KeySize) ExtractAlgorithmInfo(CertificateEntity cert)
    {
        try
        {
            X509Certificate? x509 = null;

            if (cert.RawCertificate != null && cert.RawCertificate.Length > 0)
                x509 = new X509Certificate(cert.RawCertificate);
            else if (!string.IsNullOrWhiteSpace(cert.Pem))
                x509 = ModularCA.Shared.Utils.CertificateUtil.ParseFromPem(cert.Pem);

            return x509 == null ? ("Unknown", string.Empty) : KeyAlgorithmOf(x509);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to extract algorithm info for certificate {Serial}", cert.SerialNumber);
            return ("Unknown", string.Empty);
        }
    }

    /// <summary>
    /// The algorithm of a certificate's own key and its size: bits for RSA and DSA, the curve for
    /// ECDSA. An algorithm whose strength is its parameter set (ML-DSA, SLH-DSA, ML-KEM, Ed25519,
    /// Ed448, Composite ML-DSA) is named by that set and has no size: the size is empty. Any other
    /// key is named by its algorithm OID.
    /// </summary>
    /// <param name="x509">The certificate.</param>
    /// <returns>The algorithm and the size, empty when the algorithm has none.</returns>
    public static (string Algorithm, string KeySize) KeyAlgorithmOf(X509Certificate x509)
    {
        var pubKey = KeyCodec.PublicKeyOf(x509);
        return pubKey switch
        {
            RsaKeyParameters rsa => ("RSA", rsa.Modulus.BitLength.ToString(CultureInfo.InvariantCulture)),
            ECPublicKeyParameters ec => ("ECDSA", MapEcCurveOidToFriendlyName(ec)),
            DsaPublicKeyParameters dsa => ("DSA", dsa.Parameters?.P?.BitLength.ToString(CultureInfo.InvariantCulture) ?? string.Empty),
            Ed25519PublicKeyParameters => ("Ed25519", string.Empty),
            Ed448PublicKeyParameters => ("Ed448", string.Empty),
            MLDsaPublicKeyParameters mlDsa => (mlDsa.Parameters.Name, string.Empty),
            SlhDsaPublicKeyParameters slhDsa => (slhDsa.Parameters.Name, string.Empty),
            MLKemPublicKeyParameters mlKem => (ModularCA.Shared.Signing.Kem.MlKem.NameOf(mlKem), string.Empty),
            ModularCA.Shared.Signing.Composite.CompositeMlDsaPublicKey composite => (composite.Algorithm.ProductName, string.Empty),
            _ => (x509.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id, string.Empty),
        };
    }

    /// <summary>
    /// Maps a BouncyCastle EC curve OID to the friendly NIST/SEC name the rest of the
    /// codebase uses (<c>P-256</c>, <c>P-384</c>, <c>P-521</c>). Falls back to the
    /// SEC/ANSI name via <c>ECNamedCurveTable</c>, then to a bit-size fallback so the
    /// compliance report never surfaces raw <c>1.2.840.10045.*</c> OIDs to operators.
    /// </summary>
    private static string MapEcCurveOidToFriendlyName(ECPublicKeyParameters ec)
    {
        var oid = ec.PublicKeyParamSet?.Id;
        switch (oid)
        {
            case "1.2.840.10045.3.1.1": return "P-192";   // secp192r1 / prime192v1
            case "1.3.132.0.33":        return "P-224";   // secp224r1
            case "1.2.840.10045.3.1.7": return "P-256";   // secp256r1 / prime256v1
            case "1.3.132.0.34":        return "P-384";   // secp384r1
            case "1.3.132.0.35":        return "P-521";   // secp521r1
            case "1.3.132.0.10":        return "secp256k1";
        }

        if (ec.PublicKeyParamSet != null)
        {
            var secName = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable.GetName(ec.PublicKeyParamSet);
            if (!string.IsNullOrEmpty(secName)) return secName;
        }

        return $"{ec.Parameters.Curve.FieldSize}-bit";
    }

    /// <summary>
    /// Escapes a value for safe inclusion in a CSV field.
    /// Neutralizes spreadsheet formula injection (a leading =,+,-,@,tab,CR that Excel/Sheets would
    /// execute as a formula) by prefixing a single quote, then wraps in double quotes if the value
    /// contains commas, quotes, or newlines. The bulk reissue report writes its CSV through it too.
    /// </summary>
    internal static string CsvEscape(string value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        // OWASP CSV injection defense: a leading formula-trigger char is escaped with a single quote.
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            value = "'" + value;

        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
            return "\"" + value.Replace("\"", "\"\"") + "\"";

        return value;
    }
}
