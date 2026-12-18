using ModularCA.Database;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;

namespace ModularCA.Bootstrap;

/// <summary>
/// The algorithm lists setup seeds into the profiles it makes. Out of PQC Only mode they are the
/// lists setup has always used (<see cref="Classical"/>); in the mode they are derived from the
/// same lists with <see cref="PqcOnlyPolicy.Narrow"/> (<see cref="PqcOnly"/>), with two
/// additions: the root's signing profile also lists the two ML-KEM sets the encryption profile
/// issues, and it and the Web TLS certificate profile keep RSA and ECDSA for the console's own
/// certificate, the mode's one named exception (decision D4). Issuance checks a key against both
/// the certificate profile and the signing profile, so without them the console certificate with
/// an RSA or ECDSA key, and the ECDSA replacement the node issues at start when the certificate
/// file is gone, would be refused by the profiles.
/// </summary>
/// <param name="CaKeys">Key algorithms of the CA certificate profile and the TSA, OCSP responder and CMP signer profiles.</param>
/// <param name="CaKeySizes">Key sizes of those profiles; empty in the mode, where no listed key has a size.</param>
/// <param name="Signatures">Signature algorithms of every certificate profile but the Web TLS one.</param>
/// <param name="EndEntityKeys">Key algorithms of the main end-entity profile and the standard profiles.</param>
/// <param name="EndEntityKeySizes">Key sizes of those profiles; empty in the mode.</param>
/// <param name="RootSigningKeys">Subject keys the root's own signing profile admits.</param>
/// <param name="WebTlsKeys">Key algorithms of the Web TLS certificate profile.</param>
/// <param name="WebTlsKeySizes">Key sizes of the Web TLS certificate profile.</param>
/// <param name="WebTlsSignatures">Signature algorithms of the Web TLS certificate profile.</param>
public sealed record SetupAlgorithmLists(
    IReadOnlyList<string> CaKeys,
    IReadOnlyList<string> CaKeySizes,
    IReadOnlyList<string> Signatures,
    IReadOnlyList<string> EndEntityKeys,
    IReadOnlyList<string> EndEntityKeySizes,
    IReadOnlyList<string> RootSigningKeys,
    IReadOnlyList<string> WebTlsKeys,
    IReadOnlyList<string> WebTlsKeySizes,
    IReadOnlyList<string> WebTlsSignatures)
{
    /// <summary>
    /// Signature algorithms of the main end-entity profile and the standard profiles:
    /// <see cref="Signatures"/> without the ones only a key those profiles do not allow makes.
    /// A profile's signature list is checked against the signature a request carries from its
    /// own key, so a signature named after a key algorithm (an SLH-DSA set, a composite) that is
    /// not in <see cref="EndEntityKeys"/> can never match, and the console would list it as a
    /// stored value with no effect. Only new installs are seeded from this.
    /// </summary>
    public IReadOnlyList<string> EndEntitySignatures =>
        Signatures.Where(s => EndEntityKeys.Contains(s, StringComparer.OrdinalIgnoreCase) || !CaKeys.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

    /// <summary>The keys of the console certificate's exemption, which the mode keeps where that certificate is issued.</summary>
    public static readonly IReadOnlyList<string> ConsoleExemptionKeys = ["RSA", "ECDSA"];

    /// <summary>The ML-KEM sets the encryption profile of a PQC Only setup issues.</summary>
    public static readonly IReadOnlyList<string> EncryptionKeys = ["ML-KEM-768", "ML-KEM-1024"];

    /// <summary>The lists setup seeds outside the mode, as it always has.</summary>
    public static SetupAlgorithmLists Classical { get; } = new(
        KeyAlgorithmPolicy.SeededKeyAlgorithms, KeyAlgorithmPolicy.SeededKeySizes, KeyAlgorithmPolicy.SeededSignatureAlgorithms,
        KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, KeyAlgorithmPolicy.SeededKeySizes,
        KeyAlgorithmPolicy.SeededKeyAlgorithms,
        KeyAlgorithmPolicy.SeededKeyAlgorithms, KeyAlgorithmPolicy.SeededKeySizes, KeyAlgorithmPolicy.SeededSignatureAlgorithms);

    /// <summary>
    /// The lists of a PQC Only setup: the three ML-DSA sets, the twelve SLH-DSA sets and the six
    /// console composites for a CA's own profiles and every signature list; ML-DSA-44, -65, -87
    /// and SLH-DSA-SHA2-128F for the end-entity profiles; no key sizes. The root's signing profile
    /// adds ML-KEM-768 and ML-KEM-1024 and the exemption's RSA and ECDSA; the Web TLS profile
    /// keeps RSA and ECDSA with their sizes and signature algorithms.
    /// </summary>
    public static SetupAlgorithmLists PqcOnly { get; } = BuildPqcOnly();

    /// <summary>The lists for a setup in the mode or out of it.</summary>
    /// <param name="pqcOnly">Whether setup is in PQC Only mode.</param>
    public static SetupAlgorithmLists For(bool pqcOnly) => pqcOnly ? PqcOnly : Classical;

    private static SetupAlgorithmLists BuildPqcOnly()
    {
        var caKeys = PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms);
        var signatures = PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        var exemptionSignatures = PqcOnlyPolicy.Classical(KeyAlgorithmPolicy.SeededSignatureAlgorithms)
            .Where(s => s.Contains("RSA", StringComparison.OrdinalIgnoreCase) || s.Contains("ECDSA", StringComparison.OrdinalIgnoreCase))
            .ToList();
        return new SetupAlgorithmLists(
            caKeys, [], signatures,
            PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms), [],
            [.. caKeys, .. EncryptionKeys, .. ConsoleExemptionKeys],
            [.. ConsoleExemptionKeys, .. caKeys], KeyAlgorithmPolicy.SeededKeySizes, [.. exemptionSignatures, .. signatures]);
    }
}

/// <summary>
/// What a PQC Only setup refuses and what it sets (<c>docs/plans/pqc-only-design.md</c>, section 6),
/// for the setup wizard (<see cref="SetupRequest.PqcOnly"/>) and bootstrap.yaml (<c>CA.PqcOnly</c>).
/// Every refusal is a <see cref="ConfigurationValidationException"/> raised before anything is
/// changed, naming the field as the input names it. A setup out of the mode is not touched.
/// </summary>
public static class PqcOnlySetup
{
    /// <summary>
    /// Checks a wizard request in the mode and applies its defaults: refuses an explicit
    /// <c>rootCa.defaultKeyFamily</c> of <c>Classical</c>, makes a family left out
    /// <c>PostQuantum</c> (so a root key left out is ML-DSA-65), then refuses a root key that a
    /// PQC Only CA may not have, a Web TLS key the mode would refuse, and SCEP or MSAE turned on.
    /// Safe to call twice. Does nothing when <see cref="SetupRequest.PqcOnly"/> is false.
    /// </summary>
    /// <param name="request">The wizard's setup request, its sections present.</param>
    /// <exception cref="ConfigurationValidationException">The mode refuses the request.</exception>
    public static void PrepareSetupRequest(SetupRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.PqcOnly)
            return;
        EnsureDefaultKeyFamily(request.RootCa.DefaultKeyFamily, request.RootCa.DefaultKeyFamilyGiven, "rootCa.defaultKeyFamily");
        request.RootCa.UsePostQuantumDefault();
        EnsureRootKey(SetupKeySizeParser.ResolveAlgorithm(request.RootCa.Algorithm, request.RootCa.KeySize), "rootCa.keyAlgorithm");
        EnsureWebTlsKey(request.WebTlsCertificate.KeyAlgorithm, request.WebTlsCertificate.KeySize, "webTlsCertificate.keyAlgorithm");
        EnsureProtocols(request.Features.Scep, request.Features.Msae, "features.enableScep", "features.enableMsae");
    }

    /// <summary>
    /// Checks a bootstrap.yaml in the mode (<c>CA.PqcOnly</c>): the same refusals as
    /// <see cref="PrepareSetupRequest"/>, by the file's keys. A <c>DefaultKeyFamily</c> left out
    /// already reads as <c>PostQuantum</c> there. The Web TLS key is checked only when
    /// <c>HttpsApi.KeyAlgorithm</c> is given: left out, the first start issues ECDSA P-256, the
    /// exemption's key. Does nothing when <c>CA.PqcOnly</c> is false.
    /// </summary>
    /// <param name="config">The loaded bootstrap.yaml, its sections present.</param>
    /// <exception cref="ConfigurationValidationException">The mode refuses the file.</exception>
    public static void EnsureBootstrapAdmitted(YamlBootstrapLoader.BootstrapConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (!config.CA.PqcOnly)
            return;
        EnsureDefaultKeyFamily(config.CA.DefaultKeyFamily, config.CA.DefaultKeyFamilyGiven, "bootstrap.yaml's CA.DefaultKeyFamily");
        EnsureRootKey(config.CA.Algorithm, "bootstrap.yaml's CA.Algorithm");
        if (config.HttpsApi.KeyAlgorithm is { } webTlsKey)
            EnsureWebTlsKey(webTlsKey, WebTlsKeySize(webTlsKey, config.HttpsApi.KeySize), "bootstrap.yaml's HttpsApi.KeyAlgorithm");
        EnsureProtocols(config.Features.SCEP, config.Features.MSAE, "bootstrap.yaml's Features.SCEP", "bootstrap.yaml's Features.MSAE");
    }

    /// <summary>
    /// The size of the Web TLS key bootstrap.yaml names: <c>HttpsApi.KeySize</c> when given, else
    /// 2048 for RSA, 256 for ECDSA, 0 for anything else.
    /// </summary>
    /// <param name="algorithm">The key algorithm.</param>
    /// <param name="keySize">The size the file gives, or null.</param>
    public static int WebTlsKeySize(string algorithm, int? keySize)
        => keySize ?? algorithm.Trim().ToUpperInvariant() switch
        {
            "RSA" => 2048,
            "ECDSA" => 256,
            _ => 0,
        };

    /// <summary>
    /// Refuses, before anything is changed, a bootstrap.yaml <c>HttpsApi.KeyAlgorithm</c> the
    /// console's certificate may not have (<c>WebTlsKeyPolicy</c>: RSA, ECDSA or ML-DSA), with the
    /// reason the reissue endpoint gives. A key left out is not judged.
    /// </summary>
    /// <param name="httpsApi">bootstrap.yaml's HttpsApi section.</param>
    /// <exception cref="ConfigurationValidationException">The key is not one the Web TLS certificate may have.</exception>
    public static void EnsureBootstrapWebTlsKeyUsable(YamlBootstrapLoader.HttpsApiConfig httpsApi)
    {
        ArgumentNullException.ThrowIfNull(httpsApi);
        if (httpsApi.KeyAlgorithm is not { } algorithm)
            return;
        if (ModularCA.Core.Services.WebTlsKeyPolicy.Refusal(algorithm, WebTlsKeySize(algorithm, httpsApi.KeySize)) is { } refusal)
            throw new ConfigurationValidationException("bootstrap.yaml's HttpsApi.KeyAlgorithm: " + refusal, ErrorCodes.RequestInvalid,
                "Change HttpsApi.KeyAlgorithm and HttpsApi.KeySize, or leave them out for ECDSA P-256; nothing was changed.");
    }

    /// <summary>
    /// Starts PQC Only mode for the instance when <paramref name="pqcOnly"/> is true: the
    /// security policy's <c>PqcOnlySince</c> becomes <paramref name="since"/>, and the choice is
    /// written to the bootstrap audit log as <c>PqcOnlyTurnedOn</c>. The security policy must be
    /// seeded first. Returns whether the mode is on afterwards.
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="pqcOnly">Whether setup is in the mode.</param>
    /// <param name="since">When setup began, before any certificate was made.</param>
    public static bool ApplyMode(ModularCADbContext db, bool pqcOnly, DateTime since)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (!pqcOnly)
            return false;
        var policy = db.SecurityPolicies.FirstOrDefault()
            ?? throw new InvalidOperationException("The security policy must be seeded before PQC Only is turned on.");
        policy.PqcOnlySince = since;
        db.SaveChanges();
        BootstrapAuditLog.LogSetupDecision(
            ModularCA.Shared.Enums.AuditActionType.PqcOnlyTurnedOn, "SecurityPolicy", "instance",
            new { SetupChoice = "PqcOnly", Scope = "instance", Since = since });
        Console.WriteLine($"✓ PQC Only is on for the whole instance since {since:yyyy-MM-dd HH:mm:ss} UTC.");
        return true;
    }

    /// <summary>
    /// Refuses, in the mode, an Issuing CA key that a PQC Only CA may not have, naming
    /// <paramref name="field"/> as the input names it, with <c>MCA-POL-002</c>. The key that
    /// follows a post-quantum root is post-quantum, so only a key the input names can be refused.
    /// Called through <see cref="BootstrapIssuingCa.EnsureUsable"/> before any setup work.
    /// </summary>
    /// <param name="algorithm">The Issuing CA's key algorithm in full.</param>
    /// <param name="field">The field, such as <c>issuingCa.keyAlgorithm</c>.</param>
    /// <exception cref="ConfigurationValidationException">The key is not post-quantum.</exception>
    public static void EnsureIssuingCaKey(string? algorithm, string field)
    {
        if (!PqcOnlyPolicy.AdmitsCaKey(algorithm))
            throw new ConfigurationValidationException(
                $"PQC Only is on, so the Issuing CA's key must be post-quantum, and {field} is {algorithm}.",
                ErrorCodes.PqcOnlyKeyNotPostQuantum,
                $"Choose ML-DSA, SLH-DSA or Composite ML-DSA for {field}, or leave it out to follow the root, or set up without PQC Only; nothing was changed.");
    }

    private static void EnsureDefaultKeyFamily(DefaultKeyFamily family, bool given, string field)
    {
        if (given && family != DefaultKeyFamily.PostQuantum)
            throw new ConfigurationValidationException(
                $"PQC Only is on, so the default key family must be PostQuantum, and {field} is {family}.",
                ErrorCodes.PqcOnlyKeyNotPostQuantum,
                $"Leave {field} out, or set it to PostQuantum; nothing was changed.");
    }

    private static void EnsureRootKey(string? algorithm, string field)
    {
        if (!PqcOnlyPolicy.AdmitsCaKey(algorithm))
            throw new ConfigurationValidationException(
                $"PQC Only is on, so the root CA's key must be post-quantum, and {field} is {algorithm}.",
                ErrorCodes.PqcOnlyKeyNotPostQuantum,
                $"Choose ML-DSA (ML-DSA-65 when left out), SLH-DSA or Composite ML-DSA for the root, or set up without PQC Only; nothing was changed.");
    }

    private static void EnsureWebTlsKey(string? algorithm, int size, string field)
    {
        if (PqcOnlyPolicy.IsPostQuantum(algorithm) || PqcOnlyPolicy.IsClassicalWebTlsKey(algorithm, size))
            return;
        throw new ConfigurationValidationException(
            $"PQC Only is on, and the console certificate's key ({field}: {algorithm}) is neither post-quantum nor an RSA or ECDSA key, "
            + "the mode's one exception, so the mode would refuse to issue it.",
            ErrorCodes.PqcOnlyKeyNotPostQuantum,
            "Choose ML-DSA, ECDSA or RSA for the console certificate; nothing was changed.");
    }

    private static void EnsureProtocols(bool scep, bool msae, string scepField, string msaeField)
    {
        if (scep)
            throw new ConfigurationValidationException(
                $"PQC Only is on, and SCEP enrolls RSA keys only, so setup does not turn it on: {scepField} is true.",
                ErrorCodes.PqcOnlyProtocolUnavailable,
                $"Set {scepField} to false, and enroll with ACME, EST or CMP and a post-quantum key; nothing was changed.");
        if (msae)
            throw new ConfigurationValidationException(
                $"PQC Only is on, and Windows autoenrollment (MSAE) starts off in a PQC Only setup: {msaeField} is true.",
                ErrorCodes.PqcOnlyProtocolUnavailable,
                $"Set {msaeField} to false. Turn it on later in the CA's protocol settings, which say what it needs under PQC Only; nothing was changed.");
    }
}
