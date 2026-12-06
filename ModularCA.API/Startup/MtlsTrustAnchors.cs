using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using Serilog;

namespace ModularCA.API.Startup;

/// <summary>
/// The CA certificates that anchor client-certificate validation for mTLS, loaded at start and
/// shared by the TLS handshake on the mTLS auth subdomain and by <c>MtlsMiddleware</c>, so both
/// trust the same set. A set seeded from the database is read again when the CA certificates
/// change while the node runs (<see cref="CaCertificatesChanged"/>: a re-key activated, a CA
/// re-certified or renewed), so the new certificates are trusted without a restart; configured
/// paths are read at start only.
/// </summary>
public sealed class MtlsTrustAnchors : ICaCertificateChangeListener
{
    /// <summary>
    /// The anchors that loaded at start. Filled before the node serves and not changed after;
    /// what is trusted now is <see cref="Current"/>.
    /// </summary>
    public List<X509Certificate2> Certificates { get; } = [];

    /// <summary>Opens the application database for a refresh; null when the set was not seeded from it.</summary>
    private Func<ModularCADbContext>? _openDb;

    /// <summary>The set the last refresh read, swapped whole; null until one succeeds.</summary>
    private volatile IReadOnlyList<X509Certificate2>? _refreshed;

    /// <summary>
    /// The anchors trusted now: those the last successful refresh read, else those loaded at
    /// start. Read once per handshake or request; a refresh replaces the list, never changes it.
    /// </summary>
    public IReadOnlyList<X509Certificate2> Current => _refreshed ?? Certificates;

    /// <summary>One line per configured path or database row that did not load, and why.</summary>
    public List<string> Failures { get; } = [];

    /// <summary>
    /// Loads the anchors. Each <see cref="MtlsConfig.TrustedCaCertPaths"/> entry is read, a relative
    /// path resolved against the application base directory, not the working directory, which
    /// differs between a console run, a systemd unit and a Windows service. When none loads, mTLS
    /// is on, this is not setup mode and <paramref name="appConnStr"/> is given, the certificates
    /// of the CAs groups name as their mTLS signing CA (<c>CaGroups.MtlsSigningCaId</c>) are used
    /// instead, each CA's current certificate and the head of every key generation of it still in
    /// service for revocation (<see cref="ModularCA.Core.Helpers.CaKeyRing.RetainedHeads"/>):
    /// every client certificate the mTLS login issues comes from one of them. Paths win
    /// when any loads, since an operator who lists them is asserting a narrower or external trust
    /// set. Failures are recorded, reported to the console and the log, and never thrown.
    /// </summary>
    /// <param name="config">The configuration.</param>
    /// <param name="appConnStr">The application database, or null to read the configured paths only.</param>
    /// <param name="isSetupMode">True while the setup wizard runs; the database is not read then.</param>
    public static MtlsTrustAnchors Load(SystemConfig config, string? appConnStr, bool isSetupMode)
    {
        var anchors = new MtlsTrustAnchors();
        foreach (var path in config.Mtls.TrustedCaCertPaths ?? [])
        {
            if (string.IsNullOrWhiteSpace(path))
                continue;
            var anchorPath = Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);
            try
            {
                if (!File.Exists(anchorPath))
                {
                    anchors.Failures.Add($"{path} — file not found (resolved to {anchorPath})");
                    continue;
                }
                anchors.Certificates.Add(X509CertificateLoader.LoadCertificateFromFile(anchorPath));
            }
            catch (Exception ex)
            {
                anchors.Failures.Add($"{path} — {ex.GetType().Name}: {ex.Message}");
            }
        }

        if (anchors.Failures.Count > 0)
        {
            Console.WriteLine("[mTLS WARNING] One or more Mtls.TrustedCaCertPaths entries could not be loaded:");
            foreach (var failure in anchors.Failures)
                Console.WriteLine($"               {failure}");
            Log.Warning("[SECURITY] {Count} configured mTLS trust anchor(s) failed to load: {Failures}",
                anchors.Failures.Count, string.Join(" | ", anchors.Failures));
        }

        if (anchors.Certificates.Count == 0 && !isSetupMode && config.Mtls.Enabled && !string.IsNullOrEmpty(appConnStr))
        {
            var options = new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(appConnStr).Options;
            anchors.SeedFromDatabase(() => new ModularCADbContext(options), announce: true);
        }
        return anchors;
    }

    /// <summary>
    /// A set seeded from the database <paramref name="openDb"/> opens (a new context each time),
    /// as <see cref="Load"/> seeds one when no configured path loads, and refreshed from it.
    /// </summary>
    /// <param name="openDb">Opens a short-lived context on the application database.</param>
    public static MtlsTrustAnchors FromDatabase(Func<ModularCADbContext> openDb)
    {
        var anchors = new MtlsTrustAnchors();
        anchors.SeedFromDatabase(openDb, announce: false);
        return anchors;
    }

    /// <summary>
    /// Reads the database-seeded set again and, when it reads at least one anchor, makes it
    /// <see cref="Current"/>. A set from configured paths, or one never seeded from the database,
    /// is left as it is. A read that fails or finds none keeps the set there was: an empty set
    /// would refuse every client certificate. Never throws.
    /// </summary>
    /// <returns>Whether the set was replaced.</returns>
    public bool Refresh()
    {
        if (_openDb is not { } openDb)
            return false;
        var fresh = new MtlsTrustAnchors();
        fresh.SeedFromDatabase(openDb, announce: false);
        if (fresh.Certificates.Count == 0)
        {
            Log.Warning("[mTLS] The trust anchors were not refreshed and the previous {Count} are kept: {Reason}",
                Current.Count, fresh.Failures.Count > 0 ? string.Join(" | ", fresh.Failures) : "the database names no mTLS signing CA certificate.");
            return false;
        }
        _refreshed = fresh.Certificates;
        Log.Information("[mTLS] Trust anchors refreshed from the enrolled mTLS signing CAs: {Count} certificate(s).", fresh.Certificates.Count);
        return true;
    }

    /// <inheritdoc />
    public void CaCertificatesChanged() => Refresh();

    private void SeedFromDatabase(Func<ModularCADbContext> openDb, bool announce)
    {
        _openDb = openDb;
        try
        {
            using var db = openDb();
            var mtlsCaIds = db.CaGroups.AsNoTracking()
                .Where(g => g.MtlsSigningCaId != null)
                .Select(g => g.MtlsSigningCaId!.Value)
                .Distinct()
                .ToList();
            var caCertIds = db.CertificateAuthorities.AsNoTracking()
                .Where(ca => mtlsCaIds.Contains(ca.Id) && ca.CertificateId != null)
                .Select(ca => ca.CertificateId!.Value)
                .Distinct()
                .ToList();
            // A client certificate issued before its CA was re-keyed chains to the head of a key
            // the CA no longer issues with, which stays in service for revocation.
            foreach (var (_, head) in ModularCA.Core.Helpers.CaKeyRing.RetainedHeads(db, mtlsCaIds))
                if (!caCertIds.Contains(head))
                    caCertIds.Add(head);
            var raws = db.Certificates.AsNoTracking()
                .Where(c => caCertIds.Contains(c.CertificateId))
                .Select(c => c.RawCertificate)
                .ToList();

            foreach (var raw in raws)
            {
                if (raw == null || raw.Length == 0)
                    continue;
                try
                {
                    Certificates.Add(X509CertificateLoader.LoadCertificate(raw));
                }
                catch (Exception ex)
                {
                    Failures.Add($"database-seeded anchor — {ex.GetType().Name}: {ex.Message}");
                }
            }

            if (announce && Certificates.Count > 0)
                Console.WriteLine($"[mTLS] Seeded {Certificates.Count} trust anchor(s) from enrolled mTLS signing CAs (Mtls.TrustedCaCertPaths is empty).");
        }
        catch (Exception ex)
        {
            // Not the same as "no anchors exist": the startup refusal names the cause.
            Failures.Add($"database anchor lookup failed — {ex.GetType().Name}: {ex.Message}");
            Log.Warning(ex, "[SECURITY] Could not read enrolled mTLS signing CAs for trust-anchor seeding.");
        }
    }
}
