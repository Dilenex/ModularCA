using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Central key-algorithm policy for ModularCA. Single source of truth for:
/// <list type="bullet">
/// <item>which key algorithm + size/curve combinations are allowed to be used for CA and leaf certs</item>
/// <item>resolving a signature algorithm name from a key algorithm + size/curve (with curve-matched hash)</item>
/// <item>generating an allowed key pair (delegating to <see cref="KeyGenerationUtil"/>)</item>
/// </list>
/// This policy is enforced at request entry (controllers) AND at the generation chokepoint
/// so no caller can downgrade to weak algorithms. RSA is restricted to 2048/3072/4096/7680/8192
/// (CABF BR floor at 2048; 7680 is NIST SP 800-57's 192-bit-strength tier; 8192 is the
/// power-of-two future-proof option common on offline roots). ECDSA curves are restricted to
/// NIST P-256/P-384/P-521; Ed25519/Ed448 and FIPS 204/205 PQC are allowed; all other
/// algorithms (DSA, GOST, legacy RSA sizes, non-NIST curves) are rejected with
/// <see cref="ArgumentException"/>. A Composite ML-DSA key (RFC 10073) is allowed for every
/// algorithm <see cref="CompositeMlDsaAlgorithm"/> supports, under its product name
/// (<c>MLDSA65-ECDSA-P384-SHA512</c>), which is its signature algorithm name too. The seeded
/// lists name the six of <see cref="ConsoleCompositeAlgorithms"/> for the keys a CA holds; an
/// end-entity profile allows a composite subject key only where an administrator adds it.
/// <para>
/// An ML-KEM key (FIPS 203) is a subject key only (<see cref="IsAllowedSubjectKey"/>,
/// <see cref="IsKeyEstablishmentOnly(string?)"/>): it does not sign, so <see cref="IsAllowed(string, string?)"/>
/// and <see cref="GenerateKeyPair(string, string)"/>, which CA creation, the signer, infrastructure
/// keys, Web TLS and bootstrap call, refuse it. No seeded list names it.
/// </para>
/// </summary>
public static class KeyAlgorithmPolicy
{
    private static volatile Func<string?> _rsaPadding = () => null;

    /// <summary>
    /// The subject keys <see cref="IsAllowedPublicKey"/> accepts, as a refusal names them.
    /// </summary>
    public const string AllowedPublicKeysText =
        "RSA 2048, 3072, 4096, 7680 or 8192; ECDSA P-256, P-384 or P-521; Ed25519; Ed448; ML-DSA; SLH-DSA; Composite ML-DSA; "
        + "ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (encryption certificates only)";

    /// <summary>
    /// The keys a new CA may have, as a refusal of any other names them. The RSA floor is
    /// <see cref="CaKeyPolicy.MinRsaBitsForNewCa"/>, on its own and as the RSA half of a composite,
    /// and a new CA does not take Ed448 (<see cref="CaKeyPolicy.Ed448Refusal"/>).
    /// </summary>
    public const string AllowedCaKeysText =
        "RSA 3072/4096/7680/8192, ECDSA P-256/P-384/P-521, Ed25519, ML-DSA-44/65/87, SLH-DSA-*, "
        + "Composite ML-DSA by name (MLDSA65-ECDSA-P384-SHA512; an RSA half of 3072 bits or more)";

    /// <summary>
    /// What the certificate list's key algorithm filter is given to find every Composite ML-DSA
    /// key: a composite name starts with its ML-DSA level (<c>MLDSA65-</c>), so no prefix stands
    /// for the family as <c>ML-DSA</c> and <c>SLH-DSA</c> do for theirs.
    /// </summary>
    public const string CompositeFamilyName = "Composite ML-DSA";

    /// <summary>
    /// The Composite ML-DSA algorithms (RFC 10073) the consoles and the setup wizard offer for a
    /// CA, by product name, in the order the forms list them: ML-DSA-65 with ECDSA P-256 and
    /// P-384, ML-DSA-87 with ECDSA P-384, ML-DSA-65 with Ed25519, and ML-DSA-65 with RSA 3072 and
    /// 4096 (RSASSA-PSS). The API accepts every algorithm <see cref="CompositeMlDsaAlgorithm"/>
    /// supports; these are the ones a seeded CA profile lists. Held equal to
    /// <c>shared/common/src/compositeMlDsa.ts</c> by <c>CompositeConsoleListTests</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> ConsoleCompositeAlgorithms =
    [
        "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512",
        "MLDSA65-Ed25519-SHA512", "MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA4096-PSS-SHA512",
    ];

    /// <summary>The composite the forms pre-select when the family is chosen: ML-DSA-65 with ECDSA P-384.</summary>
    public const string DefaultConsoleCompositeAlgorithm = "MLDSA65-ECDSA-P384-SHA512";

    /// <summary>
    /// The SLH-DSA parameter sets a seeded profile lists and the consoles and the setup wizard
    /// offer: the twelve of FIPS 205, the six SHA2 sets and then the six SHAKE sets. The "S"
    /// (small signature) sets take seconds per key and per signature. A profile that already
    /// exists is never rewritten from this list, so an install whose profiles were seeded with
    /// the SHA2 sets alone lists a SHAKE set only where an administrator adds it. Held equal to
    /// <c>shared/common/src/slhDsa.ts</c> by <c>SlhDsaSetListTests</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> SeededSlhDsaSets =
    [
        "SLH-DSA-SHA2-128F", "SLH-DSA-SHA2-128S",
        "SLH-DSA-SHA2-192F", "SLH-DSA-SHA2-192S",
        "SLH-DSA-SHA2-256F", "SLH-DSA-SHA2-256S",
        "SLH-DSA-SHAKE-128F", "SLH-DSA-SHAKE-128S",
        "SLH-DSA-SHAKE-192F", "SLH-DSA-SHAKE-192S",
        "SLH-DSA-SHAKE-256F", "SLH-DSA-SHAKE-256S",
    ];

    /// <summary>
    /// The key algorithms a CA's own profiles are seeded with: a CA's signing profile
    /// (<c>AllowedAlgorithms</c>, the subject keys the CA may sign), the CA certificate profile
    /// and the infrastructure certificate profiles (<c>AllowedKeyAlgorithms</c>), whose
    /// certificates a CA issues to itself. The end-entity profiles take the narrower
    /// <see cref="SeededEndEntityKeyAlgorithms"/>. The six composites of
    /// <see cref="ConsoleCompositeAlgorithms"/> are listed so that an intermediate CA can be
    /// created with one under any CA. A profile that already exists is never rewritten from this
    /// list.
    /// </summary>
    public static readonly IReadOnlyList<string> SeededKeyAlgorithms =
    [
        "RSA", "ECDSA", "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        .. SeededSlhDsaSets,
        .. ConsoleCompositeAlgorithms,
    ];

    /// <summary>
    /// The key algorithms an end-entity certificate profile is seeded with
    /// (<c>AllowedKeyAlgorithms</c>): those of <see cref="SeededKeyAlgorithms"/> with one SLH-DSA
    /// set, SLH-DSA-SHA2-128F, and no Composite ML-DSA algorithm. A CA may hold any of the twelve
    /// seeded sets or a composite of <see cref="ConsoleCompositeAlgorithms"/> and issues under
    /// these profiles; a server, user or device certificate with another SLH-DSA key or with a
    /// composite key needs an administrator to add the algorithm.
    /// </summary>
    public static readonly IReadOnlyList<string> SeededEndEntityKeyAlgorithms =
        ["RSA", "ECDSA", "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128F"];

    /// <summary>The key sizes and curves a certificate profile is seeded with (<c>AllowedKeySizes</c>).</summary>
    public static readonly IReadOnlyList<string> SeededKeySizes =
        ["2048", "3072", "4096", "7680", "8192", "P-256", "P-384", "P-521"];

    /// <summary>
    /// The signature algorithms a certificate profile is seeded with
    /// (<c>AllowedSignatureAlgorithms</c>): what a request may be signed with by its own key.
    /// EdDSA, ML-DSA, SLH-DSA and Composite ML-DSA sign under their key algorithm's own name, so
    /// the tail of this list follows <see cref="SeededKeyAlgorithms"/>.
    /// </summary>
    public static readonly IReadOnlyList<string> SeededSignatureAlgorithms =
    [
        "SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
        "SHA256withRSAandMGF1", "SHA384withRSAandMGF1", "SHA512withRSAandMGF1",
        "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA",
        "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        .. SeededSlhDsaSets,
        .. ConsoleCompositeAlgorithms,
    ];

    /// <summary>
    /// The rule name a certificate-policy refusal of a subject key carries, as <c>[KeyAlgorithmPolicy]</c>
    /// at the start of the violation.
    /// </summary>
    public const string RuleName = "KeyAlgorithmPolicy";

    /// <summary>
    /// When <c>true</c>, RSA signature algorithms resolve to RSA-PSS (RSASSA-PSS with MGF1)
    /// instead of PKCS#1 v1.5. Asked on every use of the padding setting given to
    /// <see cref="FollowRsaPadding"/>, so a change to it applies to the next signature; PSS
    /// until a setting is given.
    /// </summary>
    public static bool UseRsaPss => IsPss(_rsaPadding());

    /// <summary>
    /// Makes <see cref="UseRsaPss"/> follow <paramref name="padding"/>, which returns
    /// <see cref="ModularCA.Shared.Models.Config.CertPolicyConfig.RsaSignaturePadding"/> as it
    /// stands when asked. Called once at startup.
    /// </summary>
    public static void FollowRsaPadding(Func<string?> padding) => _rsaPadding = padding;

    /// <summary>
    /// Whether a configured RSA signature padding means PSS: <c>"PSS"</c> in any case, or
    /// nothing configured. Any other value (<c>"v15"</c>) means PKCS#1 v1.5.
    /// </summary>
    public static bool IsPss(string? padding) => padding?.Equals("PSS", StringComparison.OrdinalIgnoreCase) ?? true;

    /// <summary>
    /// Returns true if the given key algorithm + size/curve is allowed by the CA policy.
    /// Accepts RSA 2048/3072/4096/7680/8192, ECDSA P-256/P-384/P-521 (curve name or bit size),
    /// Ed25519, Ed448, ML-DSA-44/65/87, all SLH-DSA-SHA2/SHAKE parameter sets, and every
    /// Composite ML-DSA algorithm the library supports, whatever size or curve is given with it.
    /// </summary>
    public static bool IsAllowed(string algorithm, string? sizeOrCurve)
    {
        if (string.IsNullOrWhiteSpace(algorithm)) return false;
        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is { } composite)
            return composite.IsSupported;
        switch (algorithm.ToUpperInvariant())
        {
            case "RSA":
                return sizeOrCurve is "2048" or "3072" or "4096" or "7680" or "8192";
            case "ECDSA":
                if (string.IsNullOrWhiteSpace(sizeOrCurve)) return false;
                return sizeOrCurve is "P-256" or "P-384" or "P-521"
                    or "secp256r1" or "secp384r1" or "secp521r1"
                    or "256" or "384" or "521";
            case "ED25519":
            case "ED448":
                return true;
            case "ML-DSA":
            case "ML-DSA-44":
            case "ML-DSA-65":
            case "ML-DSA-87":
            case "DILITHIUM":
                return true;
            case "SLH-DSA":
            case "SPHINCSPLUS":
            case "SLH-DSA-SHA2-128F":
            case "SLH-DSA-SHA2-128S":
            case "SLH-DSA-SHA2-192F":
            case "SLH-DSA-SHA2-192S":
            case "SLH-DSA-SHA2-256F":
            case "SLH-DSA-SHA2-256S":
            case "SLH-DSA-SHAKE-128F":
            case "SLH-DSA-SHAKE-128S":
            case "SLH-DSA-SHAKE-192F":
            case "SLH-DSA-SHAKE-192S":
            case "SLH-DSA-SHAKE-256F":
            case "SLH-DSA-SHAKE-256S":
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// Integer-size overload of <see cref="IsAllowed(string, string)"/> for callers that deal
    /// with <see cref="int"/> key sizes (e.g. <c>CertificateRequestModel.KeySize</c>). ECDSA
    /// integer sizes are interpreted as bit sizes (256/384/521).
    /// </summary>
    public static bool IsAllowed(string algorithm, int sizeOrCurve)
        => IsAllowed(algorithm, sizeOrCurve.ToString());

    /// <summary>
    /// Whether <paramref name="algorithm"/> names a key that establishes a shared secret and does
    /// not sign: one of the ML-KEM parameter sets (<see cref="MlKem.Names"/>). Such a key has no
    /// signature algorithm, cannot sign its own PKCS#10, and is never a CA, infrastructure or
    /// Web TLS key.
    /// </summary>
    public static bool IsKeyEstablishmentOnly(string? algorithm) => MlKem.IsMlKem(algorithm);

    /// <summary>Whether <paramref name="key"/> is an ML-KEM key, public or private.</summary>
    public static bool IsKeyEstablishmentOnly(AsymmetricKeyParameter? key) => key is MLKemKeyParameters;

    /// <summary>
    /// Whether an end-entity certificate may certify a key of <paramref name="algorithm"/> and
    /// <paramref name="sizeOrCurve"/>: every key <see cref="IsAllowed(string, string?)"/> allows,
    /// and an ML-KEM key. Only the paths that make a subject key ask this; CA creation, the
    /// signer, infrastructure keys, Web TLS and bootstrap ask <see cref="IsAllowed(string, string?)"/>.
    /// </summary>
    public static bool IsAllowedSubjectKey(string algorithm, string? sizeOrCurve)
        => IsKeyEstablishmentOnly(algorithm) || IsAllowed(algorithm, sizeOrCurve);

    /// <summary>
    /// Generates a subject key pair <see cref="IsAllowedSubjectKey"/> allows: an ML-KEM key through
    /// <see cref="MlKem.GenerateKeyPair"/>, any other through <see cref="GenerateKeyPair(string, string)"/>.
    /// </summary>
    /// <exception cref="ArgumentException">The algorithm and size are not allowed.</exception>
    public static AsymmetricCipherKeyPair GenerateSubjectKeyPair(string algorithm, string sizeOrCurve)
        => IsKeyEstablishmentOnly(algorithm)
            ? MlKem.GenerateKeyPair(algorithm)
            : GenerateKeyPair(algorithm, sizeOrCurve);

    /// <summary>
    /// Why <paramref name="certificate"/> cannot authenticate a TLS client or sign in, or null
    /// when its key is not the reason: an ML-KEM key cannot sign the handshake. The TLS stack
    /// stops such a certificate first; this is the product's own refusal behind it.
    /// </summary>
    /// <param name="certificate">The certificate a client presented.</param>
    public static string? ClientCertificateKeyRefusal(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return MlKem.NameOfOid(certificate.PublicKey.Oid?.Value) is { } name
            ? $"The client certificate's key is {name}, which cannot sign, so it cannot authenticate a TLS client or sign in."
            : null;
    }

    /// <summary>The sentence a refusal gives when a key-establishment key is asked to sign.</summary>
    public static string CannotSignText(string algorithm)
        => $"{algorithm} is a key-establishment (KEM) algorithm: an ML-KEM key does not sign, so it has no signature algorithm "
           + "and cannot sign a certificate request, a certificate, a CRL or a TLS handshake.";

    /// <summary>
    /// Whether a subject public key is allowed by <see cref="IsAllowedSubjectKey"/>, judged
    /// from the key itself rather than from the algorithm and size a request row records:
    /// the RSA modulus length, the named EC curve (or explicit parameters equal to one), the
    /// EdDSA type, the ML-DSA/SLH-DSA/ML-KEM parameter set, or the Composite ML-DSA algorithm. An
    /// EC key on any other curve is refused, including one whose order merely has the same bit
    /// length as an allowed curve. An ML-KEM key is allowed here as the subject key of an
    /// encryption certificate; what it may be used for is <see cref="SubjectKeyUsageRules"/>'s, and
    /// a CA certificate over it is refused by <see cref="CaCertificateRules"/>.
    /// </summary>
    /// <param name="publicKey">The key the certificate would certify.</param>
    /// <param name="description">The key as the refusal should name it, e.g. <c>RSA 1024</c>.</param>
    public static bool IsAllowedPublicKey(AsymmetricKeyParameter publicKey, out string description)
    {
        switch (publicKey)
        {
            case RsaKeyParameters rsa:
                description = $"RSA {rsa.Modulus.BitLength}";
                return IsAllowed("RSA", rsa.Modulus.BitLength);
            case ECPublicKeyParameters ec:
                var curve = AllowedEcCurveName(ec);
                description = curve != null ? $"ECDSA {curve}" : $"ECDSA on curve {ec.PublicKeyParamSet?.Id ?? "with explicit parameters"}";
                return curve != null && IsAllowed("ECDSA", curve);
            case Ed25519PublicKeyParameters:
                description = "Ed25519";
                return IsAllowed("Ed25519", (string?)null);
            case Ed448PublicKeyParameters:
                description = "Ed448";
                return IsAllowed("Ed448", (string?)null);
            case MLDsaPublicKeyParameters mlDsa:
                description = mlDsa.Parameters.Name;
                return IsAllowed(mlDsa.Parameters.Name, (string?)null);
            case SlhDsaPublicKeyParameters slhDsa:
                description = slhDsa.Parameters.Name;
                return IsAllowed(slhDsa.Parameters.Name, (string?)null);
            case CompositeMlDsaPublicKey composite:
                description = composite.Algorithm.ProductName;
                return IsAllowed(composite.Algorithm.ProductName, (string?)null);
            case MLKemPublicKeyParameters mlKem:
                description = MlKem.NameOf(mlKem);
                return IsAllowedSubjectKey(description, null);
            default:
                description = publicKey?.GetType().Name ?? "no key";
                return false;
        }
    }

    /// <summary>
    /// Refuses a subject key <see cref="IsAllowedPublicKey"/> does not allow, with a
    /// <see cref="ModularCA.Shared.Errors.CertificatePolicyViolationException"/> (MCA-POL-000)
    /// whose one violation is tagged <c>[KeyAlgorithmPolicy]</c> and names the key and the keys
    /// allowed. Issuance applies it to every certificate; a protocol may apply it earlier, before
    /// it spends anything on the request.
    /// </summary>
    /// <param name="subjectPublicKey">The key the certificate would certify.</param>
    /// <exception cref="ModularCA.Shared.Errors.CertificatePolicyViolationException">The key is not allowed.</exception>
    public static void EnsureSubjectKeyAllowed(AsymmetricKeyParameter subjectPublicKey)
    {
        if (!IsAllowedPublicKey(subjectPublicKey, out var description))
            throw new ModularCA.Shared.Errors.CertificatePolicyViolationException(
                [$"[{RuleName}] The subject key ({description}) is not permitted by the system key policy. " +
                 $"Allowed: {AllowedPublicKeysText}."]);
    }

    /// <summary>The NIST curves the policy allows, by OID, with the names it knows them by.</summary>
    private static readonly (string Oid, string Name)[] AllowedEcCurves =
    [
        ("1.2.840.10045.3.1.7", "P-256"),
        ("1.3.132.0.34", "P-384"),
        ("1.3.132.0.35", "P-521"),
    ];

    /// <summary>
    /// The allowed curve an EC key is on, by its named-curve OID or, for explicit parameters, by
    /// comparing them to each allowed curve; null when it is on none of them.
    /// </summary>
    private static string? AllowedEcCurveName(ECPublicKeyParameters ec)
    {
        if (ec.PublicKeyParamSet != null)
            return AllowedEcCurves.FirstOrDefault(c => c.Oid == ec.PublicKeyParamSet.Id).Name;

        foreach (var (oid, name) in AllowedEcCurves)
        {
            var named = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable.GetByOid(new Org.BouncyCastle.Asn1.DerObjectIdentifier(oid));
            if (named != null && named.Curve.Equals(ec.Parameters.Curve)
                && named.G.Equals(ec.Parameters.G) && named.N.Equals(ec.Parameters.N))
                return name;
        }
        return null;
    }

    /// <summary>
    /// Resolves the canonical BouncyCastle signature algorithm name for the given key algorithm
    /// and size/curve. Pairs ECDSA curves with NIST-recommended hashes (P-256→SHA-256,
    /// P-384→SHA-384, P-521→SHA-512) per SP 800-57. For EdDSA and PQC the signature algorithm
    /// name equals the key algorithm name, and so it does for Composite ML-DSA, which resolves to
    /// the algorithm's product name. Throws <see cref="ArgumentException"/> on unknown
    /// or disallowed combinations, and for an ML-KEM name with a sentence saying such a key does
    /// not sign (<see cref="CannotSignText"/>).
    /// </summary>
    public static string ResolveSignatureAlgorithm(string algorithm, string? sizeOrCurve)
    {
        if (IsKeyEstablishmentOnly(algorithm))
            throw new ArgumentException(CannotSignText(algorithm.Trim().ToUpperInvariant()));
        if (!IsAllowed(algorithm, sizeOrCurve))
            throw new ArgumentException($"Key algorithm '{algorithm}' with size/curve '{sizeOrCurve}' is not permitted by KeyAlgorithmPolicy.");

        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is { } composite)
            return composite.ProductName;

        switch (algorithm.ToUpperInvariant())
        {
            case "RSA":
                return UseRsaPss ? "SHA256withRSAandMGF1" : "SHA256withRSA";
            case "ECDSA":
                return (sizeOrCurve ?? string.Empty) switch
                {
                    "P-384" or "secp384r1" or "384" => "SHA384withECDSA",
                    "P-521" or "secp521r1" or "521" => "SHA512withECDSA",
                    _ => "SHA256withECDSA",
                };
            case "ED25519":
                return "Ed25519";
            case "ED448":
                return "Ed448";
            case "ML-DSA":
            case "DILITHIUM":
                return "ML-DSA-65";
            case "ML-DSA-44":
                return "ML-DSA-44";
            case "ML-DSA-65":
                return "ML-DSA-65";
            case "ML-DSA-87":
                return "ML-DSA-87";
            case "SLH-DSA":
            case "SPHINCSPLUS":
                return "SLH-DSA-SHA2-128F";
            default:
                // SLH-DSA-* variants
                return algorithm.ToUpperInvariant();
        }
    }

    /// <summary>
    /// Integer-size overload of <see cref="ResolveSignatureAlgorithm(string, string)"/>.
    /// </summary>
    public static string ResolveSignatureAlgorithm(string algorithm, int sizeOrCurve)
        => ResolveSignatureAlgorithm(algorithm, sizeOrCurve.ToString());

    /// <summary>
    /// Generates a key pair after policy validation. Delegates to <see cref="KeyGenerationUtil.GenerateKeyPair"/>.
    /// Throws <see cref="ArgumentException"/> if the algorithm + size/curve is not allowed. A
    /// Composite ML-DSA name gives a <see cref="CompositeMlDsaPrivateKey"/> and its public key.
    /// </summary>
    public static AsymmetricCipherKeyPair GenerateKeyPair(string algorithm, string sizeOrCurve)
    {
        if (!IsAllowed(algorithm, sizeOrCurve))
            throw new ArgumentException($"Key algorithm '{algorithm}' with size/curve '{sizeOrCurve}' is not permitted by KeyAlgorithmPolicy.");
        return KeyGenerationUtil.GenerateKeyPair(algorithm, NormalizeCurve(algorithm, sizeOrCurve));
    }

    /// <summary>
    /// Converts a numeric key size to the string format used by certificate profiles.
    /// ECDSA: 256→"P-256", 384→"P-384", 521→"P-521". RSA/others: numeric string.
    /// </summary>
    public static string FormatKeySizeForProfile(string algorithm, int sizeOrCurve) =>
        algorithm.ToUpperInvariant() switch
        {
            "ECDSA" => sizeOrCurve switch
            {
                256 => "P-256",
                384 => "P-384",
                521 => "P-521",
                _ => sizeOrCurve.ToString(),
            },
            _ => sizeOrCurve.ToString(),
        };

    /// <summary>
    /// Integer-size overload of <see cref="GenerateKeyPair(string, string)"/>. Integer ECDSA
    /// sizes are mapped to canonical curve names (256→P-256, 384→P-384, 521→P-521).
    /// </summary>
    public static AsymmetricCipherKeyPair GenerateKeyPair(string algorithm, int sizeOrCurve)
        => GenerateKeyPair(algorithm, FormatKeySizeForProfile(algorithm, sizeOrCurve));

    /// <summary>
    /// The modulus length of the RSA half of a Composite ML-DSA algorithm, by any of its names,
    /// or null when <paramref name="algorithm"/> is not a composite with an RSA half. A minimum
    /// set for RSA keys holds for this half too: it is there to stand if ML-DSA does not.
    /// </summary>
    public static int? CompositeRsaHalfBits(string? algorithm)
    {
        if (string.IsNullOrWhiteSpace(algorithm) || CompositeMlDsaAlgorithm.FindByName(algorithm.Trim()) is not { } composite)
            return null;
        return composite.TraditionalKind is CompositeTraditionalKind.RsaPss or CompositeTraditionalKind.RsaPkcs1
            ? composite.RsaModulusBits
            : null;
    }

    /// <summary>
    /// The RSA minimum a profile's list of key sizes sets: the smallest RSA size it names, or
    /// null when it names none, as an empty list and a list of curves alone do.
    /// </summary>
    public static int? RsaMinimumOf(IEnumerable<string>? allowedKeySizes)
    {
        int? minimum = null;
        foreach (var entry in allowedKeySizes ?? [])
        {
            if (int.TryParse(entry, out var bits) && bits >= 1024 && (minimum is null || bits < minimum))
                minimum = bits;
        }
        return minimum;
    }

    /// <summary>
    /// The object identifiers of pure ML-DSA (FIPS 204: 44, 65, 87) and pure SLH-DSA (FIPS 205,
    /// the twelve sets), <c>2.16.840.1.101.3.4.3.17</c> to <c>.31</c>. Each names both a public
    /// key and the signature made with it. The pre-hash variants are not among them: RFC 9881 and
    /// RFC 9909 keep those out of certificates.
    /// </summary>
    public static readonly IReadOnlySet<string> PostQuantumOids =
        Enumerable.Range(17, 15).Select(arc => $"2.16.840.1.101.3.4.3.{arc}").ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Detects the key algorithm name from a BouncyCastle key parameter (e.g. "RSA", "ECDSA",
    /// "Ed25519"). An ML-DSA or SLH-DSA key is named by its parameter set ("ML-DSA-87",
    /// "SLH-DSA-SHA2-192F"), an ML-KEM key by its parameter set ("ML-KEM-768"), and a Composite
    /// ML-DSA key by its product name ("MLDSA65-ECDSA-P384-SHA512").
    /// </summary>
    public static string DetectKeyAlgorithm(AsymmetricKeyParameter key) => key switch
    {
        MLKemKeyParameters mlKem => MlKem.NameOf(mlKem),
        RsaKeyParameters or RsaPrivateCrtKeyParameters => "RSA",
        ECPublicKeyParameters or ECPrivateKeyParameters => "ECDSA",
        Ed25519PublicKeyParameters or Ed25519PrivateKeyParameters => "Ed25519",
        Ed448PublicKeyParameters or Ed448PrivateKeyParameters => "Ed448",
        MLDsaPublicKeyParameters mlDsa => mlDsa.Parameters.Name.ToUpperInvariant(),
        MLDsaPrivateKeyParameters mlDsa => mlDsa.Parameters.Name.ToUpperInvariant(),
        SlhDsaPublicKeyParameters slhDsa => slhDsa.Parameters.Name.ToUpperInvariant(),
        SlhDsaPrivateKeyParameters slhDsa => slhDsa.Parameters.Name.ToUpperInvariant(),
        CompositeMlDsaPublicKey composite => composite.Algorithm.ProductName,
        CompositeMlDsaPrivateKey composite => composite.Algorithm.ProductName,
        _ => "Unknown"
    };

    /// <summary>
    /// Detects the key size from a BouncyCastle key parameter. Returns the numeric size
    /// (RSA bit length, ECDSA curve bit size, 0 for fixed-size algorithms).
    /// </summary>
    public static int DetectKeySize(AsymmetricKeyParameter key) => key switch
    {
        RsaKeyParameters rsa => rsa.Modulus.BitLength,
        ECPublicKeyParameters ec => ec.Parameters.Curve.FieldSize,
        ECPrivateKeyParameters ec => ec.Parameters.Curve.FieldSize,
        _ => 0
    };

    /// <summary>
    /// Resolves the signature algorithm that should be used when the supplied
    /// <paramref name="publicKey"/> is acting as the signing key (e.g. a CA signing its own CRL).
    /// This is distinct from the signature algorithm recorded on the CA's own certificate, which
    /// describes how the CA's parent signed the CA — using that for CRL signing breaks every
    /// subordinate whose own key type differs from its parent's. Routes through
    /// <see cref="ResolveSignatureAlgorithm(string, string)"/> so curve→hash pairing stays in one
    /// place. An ML-KEM key, which does not sign, is refused with <see cref="NotSupportedException"/>.
    /// </summary>
    public static string ResolveSignatureAlgorithmForKey(AsymmetricKeyParameter publicKey)
    {
        if (publicKey == null) throw new ArgumentNullException(nameof(publicKey));

        switch (publicKey)
        {
            case RsaKeyParameters:
                // Size doesn't matter for RSA sig-alg resolution — all RSA sizes
                // use the same hash. Pass "2048" as a placeholder to satisfy IsAllowed.
                return ResolveSignatureAlgorithm("RSA", "2048");

            case ECPublicKeyParameters ec:
            {
                var curve = ResolveEcCurveName(ec);
                return ResolveSignatureAlgorithm("ECDSA", curve);
            }

            case ECPrivateKeyParameters ecPriv:
            {
                var curve = ResolveEcCurveName(ecPriv.Parameters, ecPriv.AlgorithmName);
                return ResolveSignatureAlgorithm("ECDSA", curve);
            }

            case Ed25519PublicKeyParameters:
            case Ed25519PrivateKeyParameters:
                return "Ed25519";

            case Ed448PublicKeyParameters:
            case Ed448PrivateKeyParameters:
                return "Ed448";

            case MLDsaPublicKeyParameters mlDsaPub:
                return ResolveMlDsaName(mlDsaPub.Parameters.Name);

            case MLDsaPrivateKeyParameters mlDsaPriv:
                return ResolveMlDsaName(mlDsaPriv.Parameters.Name);

            case SlhDsaPublicKeyParameters slhDsaPub:
                return ResolveSlhDsaName(slhDsaPub.Parameters.Name);

            case SlhDsaPrivateKeyParameters slhDsaPriv:
                return ResolveSlhDsaName(slhDsaPriv.Parameters.Name);

            case CompositeMlDsaPublicKey compositePub:
                return ResolveSignatureAlgorithm(compositePub.Algorithm.ProductName, (string?)null);

            case CompositeMlDsaPrivateKey compositePriv:
                return ResolveSignatureAlgorithm(compositePriv.Algorithm.ProductName, (string?)null);

            case MLKemKeyParameters mlKem:
                throw new NotSupportedException(CannotSignText(MlKem.NameOf(mlKem)));

            default:
                throw new NotSupportedException(
                    $"Cannot resolve signature algorithm for key type {publicKey.GetType().FullName}");
        }
    }

    private static string ResolveEcCurveName(ECPublicKeyParameters ec)
        => ResolveEcCurveName(ec.Parameters, ec.AlgorithmName);

    private static string ResolveEcCurveName(ECDomainParameters parameters, string? algorithmName)
    {
        // BouncyCastle's AlgorithmName is often "ECDSA"; curve resolution is via Parameters.N or
        // the named-curve table. We normalise to the canonical P-256/P-384/P-521 labels the policy
        // accepts. Falls through to the bit length of the order when the curve isn't recognised.
        if (parameters != null)
        {
            // Use the order bit length as the canonical discriminator. secp256r1/P-256 has a
            // 256-bit order, secp384r1/P-384 a 384-bit order, secp521r1/P-521 a 521-bit order.
            var bits = parameters.N?.BitLength ?? 0;
            return bits switch
            {
                256 => "P-256",
                384 => "P-384",
                521 => "P-521",
                _ => throw new NotSupportedException(
                    $"Unsupported ECDSA curve (order bit length {bits})."),
            };
        }

        // Fallback: some providers set AlgorithmName to the curve label itself.
        if (!string.IsNullOrWhiteSpace(algorithmName))
            return algorithmName!;

        throw new NotSupportedException("Cannot determine ECDSA curve for key.");
    }

    private static string ResolveMlDsaName(string? parameterSetName)
    {
        // BouncyCastle parameter names look like "ML-DSA-65"; pass them straight through after
        // the allow-list check so ResolveSignatureAlgorithm picks the matching branch.
        var name = (parameterSetName ?? "ML-DSA-65").ToUpperInvariant();
        return ResolveSignatureAlgorithm(name, null);
    }

    private static string ResolveSlhDsaName(string? parameterSetName)
    {
        var name = (parameterSetName ?? "SLH-DSA-SHA2-128F").ToUpperInvariant();
        return ResolveSignatureAlgorithm(name, null);
    }

    /// <summary>
    /// Normalises ECDSA integer or OpenSSL-style curve names to the canonical P-xxx form that
    /// <see cref="KeyGenerationUtil"/> expects. Non-ECDSA inputs are returned unchanged.
    /// </summary>
    private static string NormalizeCurve(string algorithm, string sizeOrCurve)
    {
        if (!string.Equals(algorithm, "ECDSA", StringComparison.OrdinalIgnoreCase))
            return sizeOrCurve;
        return sizeOrCurve switch
        {
            "secp256r1" or "256" => "P-256",
            "secp384r1" or "384" => "P-384",
            "secp521r1" or "521" => "P-521",
            _ => sizeOrCurve,
        };
    }
}
