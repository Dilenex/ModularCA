using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Authorization;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// Answers which keys the CA may generate for a request under one signing profile and
/// certificate profile, so a request form offers only keys that will be accepted.
/// </summary>
public interface IServerKeyOptionsService
{
    /// <summary>
    /// Resolves the accepted and refused server-generated keys for a profile pair.
    /// </summary>
    /// <param name="signingProfileId">The signing profile the request would name.</param>
    /// <param name="certProfileId">The certificate profile the request would name.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>
    /// The answer, or null when either profile does not exist or the certificate profile is
    /// outside the scope of the signing profile's CA.
    /// </returns>
    Task<ServerKeyOptions?> ResolveAsync(Guid signingProfileId, Guid certProfileId, CancellationToken cancellationToken = default);
}

/// <summary>
/// Loads the profile pair and hands it to <see cref="ServerKeyOptionsResolver"/>, then names the
/// key a form pre-selects by the instance's <c>CertPolicy.DefaultKeyFamily</c>
/// (<see cref="ServerKeyOptionsResolver.PreferredOf"/>). With no configuration given (tests),
/// the default is classical. When the signing profile's CA is in a scope in PQC Only mode, the
/// classical keys are refused and the default family is post-quantum, whatever the instance's.
/// </summary>
public sealed class ServerKeyOptionsService(
    ModularCADbContext db,
    IProfileResolutionService profileResolver,
    IssuanceValidationService validation,
    ModularCA.Shared.Models.Config.SystemConfig? systemConfig = null) : IServerKeyOptionsService
{
    /// <inheritdoc />
    public async Task<ServerKeyOptions?> ResolveAsync(Guid signingProfileId, Guid certProfileId, CancellationToken cancellationToken = default)
    {
        var signingProfile = await db.SigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == signingProfileId, cancellationToken);
        var certProfile = await db.CertProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == certProfileId, cancellationToken);
        if (signingProfile == null || certProfile == null)
            return null;

        string? issuingCaName = null;
        Guid? issuingSpaceId = null;
        if (signingProfile.IssuerId is Guid issuerId)
        {
            var ca = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.CertificateId == issuerId)
                .Select(c => new { c.Id, c.SpaceId, c.Name })
                .FirstOrDefaultAsync(cancellationToken);
            if (ca != null && !CertProfileScope.Admits(certProfile.SpaceId, certProfile.CertificateAuthorityId, ca.Id, ca.SpaceId))
                return null;
            issuingCaName = ca?.Name;
            issuingSpaceId = ca?.SpaceId;
        }
        var pqcOnly = (await new EffectivePolicyResolver(db).ResolveAsync(issuingSpaceId, cancellationToken)).IsPqcOnly;

        var effective = await profileResolver.ResolveCertProfileAsync(certProfileId);
        var extendedKeyUsages = ProfileConstraintReader.ReadList(effective.ExtendedKeyUsages);
        var names = await ProfileConstraintReader.ExtendedKeyUsageNamesAsync(db, extendedKeyUsages, cancellationToken);
        var family = pqcOnly
            ? ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum
            : systemConfig?.CertPolicy?.DefaultKeyFamily ?? ModularCA.Shared.Models.Config.DefaultKeyFamily.Classical;
        var resolved = ServerKeyOptionsResolver.Resolve(signingProfile, certProfile, effective, validation, pqcOnly);
        return resolved with
        {
            Preferred = ServerKeyOptionsResolver.PreferredOf(resolved.Options, family),
            DefaultKeyFamily = family.ToString(),
            PqcOnly = pqcOnly,
            Constraints = new ProfilePairConstraints(
                issuingCaName,
                ProfileConstraintReader.ReadList(signingProfile.NameConstraintsPermitted),
                ProfileConstraintReader.ReadList(signingProfile.NameConstraintsExcluded),
                ProfileConstraintReader.ReadList(effective.KeyUsages),
                names,
                effective.ValidityPeriodMin,
                effective.ValidityPeriodMax,
                ModularCA.Shared.Utils.ValidityDefaultRule.InForce(effective.ValidityPeriodDefault, effective.Name, effective.IsCaProfile, effective.ValidityPeriodMax),
                effective.AllowWildcard),
        };
    }
}

/// <summary>Reads the list columns of a profile for display beside a picker.</summary>
public static class ProfileConstraintReader
{
    /// <summary>
    /// A profile's stored list: a JSON array, or for older rows a comma-separated list. An
    /// unreadable or empty value is an empty list.
    /// </summary>
    public static List<string> ReadList(string? stored)
    {
        if (string.IsNullOrWhiteSpace(stored))
            return [];
        var trimmed = stored.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                return (System.Text.Json.JsonSerializer.Deserialize<List<string>>(trimmed, SafeJsonOptions.Default) ?? [])
                    .Where(v => !string.IsNullOrWhiteSpace(v))
                    .ToList();
            }
            catch (System.Text.Json.JsonException)
            {
                return [];
            }
        }
        return trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    /// <summary>Each extended key usage with the OID catalog's name for it; a value the catalog does not hold names itself.</summary>
    public static async Task<List<NamedUsage>> ExtendedKeyUsageNamesAsync(
        ModularCADbContext db, IReadOnlyList<string> values, CancellationToken cancellationToken = default)
    {
        if (values.Count == 0)
            return [];
        var catalog = await db.OIDOptions.AsNoTracking()
            .Where(o => values.Contains(o.OID))
            .Select(o => new { o.OID, o.FriendlyName })
            .ToListAsync(cancellationToken);
        return values
            .Select(v => new NamedUsage(v, catalog.FirstOrDefault(o => o.OID == v)?.FriendlyName is { Length: > 0 } name ? name : v))
            .ToList();
    }
}

/// <summary>
/// Decides which of the keys the CA can generate a profile pair accepts, by running each one
/// through the checks a server-generated request meets: the system key policy, the submission
/// check (<see cref="CsrService.IsValidKeyParameters"/>, against the stored profiles) and the two
/// issuance checks (<see cref="IssuanceValidationService"/>, against the effective certificate
/// profile). The signature tested is the one the CA signs the generated request with.
/// </summary>
public static class ServerKeyOptionsResolver
{
    /// <summary>
    /// Every key the request handlers can generate, in the order a form offers them. A null
    /// size is an algorithm whose name is also its parameter set.
    /// </summary>
    public static readonly IReadOnlyList<(string Algorithm, string? KeySize)> Catalog =
    [
        ("RSA", "2048"), ("RSA", "3072"), ("RSA", "4096"), ("RSA", "7680"), ("RSA", "8192"),
        ("ECDSA", "P-256"), ("ECDSA", "P-384"), ("ECDSA", "P-521"),
        ("Ed25519", null), ("Ed448", null),
        ("ML-DSA-44", null), ("ML-DSA-65", null), ("ML-DSA-87", null),
        ("SLH-DSA-SHA2-128F", null),
    ];

    /// <summary>
    /// The Composite ML-DSA algorithms (RFC 10073) a certificate profile's key algorithms name,
    /// by product name in the library's order, each with no size: a composite is one algorithm.
    /// They join <see cref="Catalog"/> for that profile only, so a form offers a composite key
    /// exactly when the profile lists it; a profile that lists no key algorithms (unrestricted)
    /// offers none.
    /// </summary>
    /// <param name="effective">The certificate profile after inheritance.</param>
    public static IReadOnlyList<(string Algorithm, string? KeySize)> CompositesListedBy(EffectiveCertProfile effective)
    {
        var listed = ProfileConstraintReader.ReadList(effective.AllowedKeyAlgorithms);
        return CompositeMlDsaAlgorithm.All
            .Where(c => c.IsSupported && listed.Any(name => CompositeMlDsaAlgorithm.FindByName(name.Trim()) == c))
            .Select(c => (c.ProductName, (string?)null))
            .ToList();
    }

    /// <summary>
    /// The SLH-DSA parameter sets (FIPS 205) a certificate profile's key algorithms name beyond
    /// the one in <see cref="Catalog"/>, SLH-DSA-SHA2-128F: any of the other eleven of
    /// <see cref="KeyAlgorithmPolicy.SeededSlhDsaSets"/>, in that list's order, each with no size.
    /// They join <see cref="Catalog"/> for that profile only, as the composites do, so a form
    /// offers such a key exactly when the profile lists it.
    /// </summary>
    /// <param name="effective">The certificate profile after inheritance.</param>
    public static IReadOnlyList<(string Algorithm, string? KeySize)> SlhDsaSetsListedBy(EffectiveCertProfile effective)
    {
        var listed = ProfileConstraintReader.ReadList(effective.AllowedKeyAlgorithms);
        return KeyAlgorithmPolicy.SeededSlhDsaSets
            .Where(set => !Catalog.Any(c => c.Algorithm == set)
                && listed.Any(name => string.Equals(name.Trim(), set, StringComparison.OrdinalIgnoreCase)))
            .Select(set => (set, (string?)null))
            .ToList();
    }

    /// <summary>
    /// The ML-KEM parameter sets (FIPS 203) a certificate profile's key algorithms name, in the
    /// order of <see cref="MlKem.Names"/>, each with no size. Nothing seeds them and an empty list
    /// does not stand for them: a form offers an ML-KEM key exactly when the profile lists it.
    /// </summary>
    /// <param name="effective">The certificate profile after inheritance.</param>
    public static IReadOnlyList<(string Algorithm, string? KeySize)> MlKemListedBy(EffectiveCertProfile effective)
    {
        var listed = ProfileConstraintReader.ReadList(effective.AllowedKeyAlgorithms);
        return MlKem.Names
            .Where(name => listed.Any(entry => string.Equals(entry.Trim(), name, StringComparison.OrdinalIgnoreCase)))
            .Select(name => (name, (string?)null))
            .ToList();
    }

    /// <summary>
    /// The key a request form pre-selects among the accepted ones: the first, as always, or
    /// ML-DSA-65 when the instance's default key family is post-quantum and the pair accepts it.
    /// A pair that does not accept ML-DSA-65 keeps its first key: the default never overrides a
    /// profile. An ML-KEM key is never pre-selected, so a pair that accepts only ML-KEM keys
    /// pre-selects nothing. Null when no other key is accepted.
    /// </summary>
    /// <param name="options">The accepted keys, in catalog order.</param>
    /// <param name="family">The instance's <c>CertPolicy.DefaultKeyFamily</c>.</param>
    public static ServerKeyOption? PreferredOf(IReadOnlyList<ServerKeyOption> options, ModularCA.Shared.Models.Config.DefaultKeyFamily family)
        => (family == ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum
                ? options.FirstOrDefault(o => KeyFamilyDefaults.IsPostQuantumDefault(o.Algorithm))
                : null)
            ?? options.FirstOrDefault(o => !KeyAlgorithmPolicy.IsKeyEstablishmentOnly(o.Algorithm));

    /// <summary>Why a classical key is refused for a CA in a scope in PQC Only mode.</summary>
    public const string PqcOnlyRefusal = "Not post-quantum: this CA's scope is PQC Only, so it issues only ML-DSA, SLH-DSA, Composite ML-DSA and ML-KEM keys.";

    /// <summary>
    /// Sorts <see cref="Catalog"/>, and the SLH-DSA sets, composites and ML-KEM sets the
    /// certificate profile lists (<see cref="SlhDsaSetsListedBy"/>, <see cref="CompositesListedBy"/>,
    /// <see cref="MlKemListedBy"/>), into the keys the pair accepts and the keys it refuses. An
    /// ML-KEM key has no signature algorithm (the option's is empty), and is refused, with the
    /// remediation, where the profile's usages do not fit a key that only enciphers
    /// (<see cref="KeyEstablishmentProfileFit"/>).
    /// </summary>
    /// <param name="signingProfile">The signing profile as stored.</param>
    /// <param name="certProfile">The certificate profile as stored; submission checks this row.</param>
    /// <param name="effective">The certificate profile after inheritance; issuance checks this.</param>
    /// <param name="validation">The issuance checks.</param>
    /// <param name="pqcOnly">
    /// Whether the signing profile's CA is in a scope in PQC Only mode: every key that is not
    /// post-quantum (<see cref="PqcOnlyPolicy.IsPostQuantum(string?)"/>) is refused, with
    /// <see cref="PqcOnlyRefusal"/>, before the profiles are asked. The profiles' lists are read as
    /// they are, so a list the mode narrows to nothing offers nothing.
    /// </param>
    public static ServerKeyOptions Resolve(
        SigningProfileEntity signingProfile,
        CertProfileEntity certProfile,
        EffectiveCertProfile effective,
        IssuanceValidationService validation,
        bool pqcOnly = false)
    {
        var options = new List<ServerKeyOption>();
        var refused = new List<ServerKeyRefusal>();
        foreach (var (algorithm, keySize) in Catalog.Concat(SlhDsaSetsListedBy(effective)).Concat(CompositesListedBy(effective)).Concat(MlKemListedBy(effective)))
        {
            if (pqcOnly && !PqcOnlyPolicy.IsPostQuantum(algorithm))
            {
                refused.Add(new ServerKeyRefusal(algorithm, keySize, PqcOnlyRefusal));
                continue;
            }
            var reason = Refusal(algorithm, keySize, signingProfile, certProfile, effective, validation, out var signature);
            if (reason == null)
                options.Add(new ServerKeyOption(algorithm, keySize, signature));
            else
                refused.Add(new ServerKeyRefusal(algorithm, keySize, reason));
        }
        return new ServerKeyOptions(signingProfile.Name, effective.Name, options, refused);
    }

    private static string? Refusal(
        string algorithm,
        string? keySize,
        SigningProfileEntity signingProfile,
        CertProfileEntity certProfile,
        EffectiveCertProfile effective,
        IssuanceValidationService validation,
        out string signature)
    {
        signature = string.Empty;
        if (effective.IsCaProfile)
            return "A CA certificate profile cannot be used for a certificate request.";
        if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(algorithm))
        {
            try
            {
                if (!CsrService.IsValidKeyParameters(algorithm, string.Empty, string.Empty, signingProfile, certProfile))
                    return "The allow-lists of the profiles could not be read.";
                validation.ValidateAgainstCertProfile(algorithm, string.Empty, string.Empty, effective);
                validation.ValidateAgainstSigningProfile(algorithm, string.Empty, signingProfile);
                return KeyEstablishmentProfileFit.Refusal(algorithm, effective, signingProfile, validation) is { } unfit
                    ? $"{unfit.Message} {unfit.Remediation}"
                    : null;
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }
        if (!KeyAlgorithmPolicy.IsAllowed(algorithm, keySize ?? algorithm))
            return "Not permitted by the system key policy.";

        signature = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(algorithm, keySize ?? algorithm);
        // A parsed request reports no size for an algorithm that has none.
        var parsedSize = keySize ?? string.Empty;
        try
        {
            if (!CsrService.IsValidKeyParameters(algorithm, parsedSize, signature, signingProfile, certProfile))
                return "The allow-lists of the profiles could not be read.";
            validation.ValidateAgainstCertProfile(algorithm, parsedSize, signature, effective);
            validation.ValidateAgainstSigningProfile(algorithm, signature, signingProfile);
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
        return null;
    }
}
