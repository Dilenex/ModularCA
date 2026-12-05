using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Shared.Utils;

/// <summary>
/// What an end-entity certificate's key usage may say, given the key it certifies. A certificate
/// profile lists the usages its certificates carry, and the seeded profiles list
/// <c>keyEncipherment</c> beside <c>digitalSignature</c>, which is right for an RSA key and for
/// no other: up to 0.4.5 every certificate carried the bit whatever its key.
/// <list type="bullet">
///   <item>RSA: every usage. The key signs, and it enciphers.</item>
///   <item>ECDSA: not <c>keyEncipherment</c> or <c>dataEncipherment</c> (RFC 5480 §3). It can agree a key, so <c>keyAgreement</c> stays.</item>
///   <item>Ed25519, Ed448, ML-DSA, SLH-DSA, Composite ML-DSA: signature keys only, so not <c>keyAgreement</c> either (RFC 8410 §5 for the first two, RFC 10073 for the last).</item>
///   <item>ML-KEM: <c>keyEncipherment</c> and nothing else (RFC 9935 §5). A profile that does not list it is refused for such a key, and so is one whose extended usages say the key authenticates by signing (<see cref="EnsureExtendedUsagesFitKey"/>).</item>
/// </list>
/// The bits are left out of the certificate, not refused: the profile is the same for every key
/// its policy allows, and the key decides which of its usages apply. A request whose profile
/// leaves such a key nothing at all is refused, since the certificate would say the key may do
/// nothing (<see cref="ForSubjectKey"/>, when the certificate is built). A profile whose usages
/// leave every key its policy allows nothing is refused when it is saved
/// (<see cref="ProfileRefusal"/>); one that leaves only some of them nothing is saved, and the
/// certificate for such a key is refused when it is built. CA certificates are
/// <see cref="CaCertificateRules"/>'s and are not touched here.
/// </summary>
public static class SubjectKeyUsageRules
{
    /// <summary>The usages only a key that can encipher may carry.</summary>
    public const int EnciphermentMask = KeyUsage.KeyEncipherment | KeyUsage.DataEncipherment;

    /// <summary>The one usage an ML-KEM key may carry (RFC 9935 §5).</summary>
    public const int KeyEstablishmentUsage = KeyUsage.KeyEncipherment;

    /// <summary>Every <see cref="KeyUsage"/> bit RFC 5280 §4.2.1.3 defines.</summary>
    public const int AllUsages = KeyUsage.DigitalSignature | KeyUsage.NonRepudiation | KeyUsage.KeyEncipherment
        | KeyUsage.DataEncipherment | KeyUsage.KeyAgreement | KeyUsage.KeyCertSign | KeyUsage.CrlSign
        | KeyUsage.EncipherOnly | KeyUsage.DecipherOnly;

    /// <summary>The usages an ML-KEM key cannot perform: every bit but <see cref="KeyEstablishmentUsage"/>.</summary>
    public const int KeyEstablishmentUnusableMask = AllUsages & ~KeyEstablishmentUsage;

    /// <summary>
    /// The extended key usages that say a key authenticates by signing, by OID with the name a
    /// refusal gives them. A certificate over an ML-KEM key may carry none of them: the key
    /// cannot sign a TLS handshake, code, a timestamp, an OCSP response, a document, or a
    /// Kerberos or IKE exchange. emailProtection and deployment-specific usages are not here.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> SigningExtendedUsages = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["1.3.6.1.5.5.7.3.1"] = "serverAuth",
        ["1.3.6.1.5.5.7.3.2"] = "clientAuth",
        ["1.3.6.1.5.5.7.3.3"] = "codeSigning",
        ["1.3.6.1.5.5.7.3.8"] = "timeStamping",
        ["1.3.6.1.5.5.7.3.9"] = "OCSPSigning",
        ["1.3.6.1.5.5.7.3.17"] = "ipsecIKE",
        ["1.3.6.1.5.5.7.3.36"] = "documentSigning",
        ["1.3.6.1.5.2.3.4"] = "pkinitClientAuth",
        ["1.3.6.1.5.2.3.5"] = "pkinitKDC",
        ["1.3.6.1.4.1.311.20.2.2"] = "smartcardLogon",
        ["1.3.6.1.4.1.311.10.3.12"] = "Microsoft documentSigning",
    };

    /// <summary>The usages <paramref name="subjectPublicKey"/> cannot perform, as <see cref="KeyUsage"/> bits; 0 for an RSA key.</summary>
    public static int UnusableMask(AsymmetricKeyParameter subjectPublicKey) => subjectPublicKey switch
    {
        RsaKeyParameters => 0,
        ECPublicKeyParameters => EnciphermentMask,
        MLKemPublicKeyParameters => KeyEstablishmentUnusableMask,
        _ => EnciphermentMask | KeyUsage.KeyAgreement,
    };

    /// <summary>
    /// The key usage bits an end-entity certificate for <paramref name="subjectPublicKey"/>
    /// carries: <paramref name="keyUsageFlags"/> without the usages the key cannot perform.
    /// Unchanged for a CA certificate and for an RSA key.
    /// </summary>
    /// <param name="isCa">Whether the certificate being built is a CA.</param>
    /// <param name="subjectPublicKey">The key the certificate certifies.</param>
    /// <param name="keyUsageFlags">The bits resolved from the profile.</param>
    /// <param name="requestedNames">The usage names the bits were resolved from, quoted in a refusal.</param>
    /// <param name="removed">The bits left out; 0 when none were.</param>
    /// <exception cref="ConfigurationValidationException">
    /// The profile's usages leave the key none it can perform; for an ML-KEM key, the profile does
    /// not list keyEncipherment, even when it lists no usage at all.
    /// </exception>
    public static int ForSubjectKey(
        bool isCa, AsymmetricKeyParameter subjectPublicKey, int keyUsageFlags, IEnumerable<string> requestedNames, out int removed)
    {
        removed = 0;
        if (!isCa && subjectPublicKey is MLKemPublicKeyParameters mlKem && (keyUsageFlags & KeyEstablishmentUsage) == 0)
            throw KeyEstablishmentWithoutKeyEnciphermentRefusal(MlKem.NameOf(mlKem), requestedNames);
        if (isCa || keyUsageFlags == 0)
            return keyUsageFlags;

        removed = keyUsageFlags & UnusableMask(subjectPublicKey);
        var kept = keyUsageFlags & ~removed;
        if (kept == 0)
            throw new ConfigurationValidationException(
                "The certificate profile's key usages (" + string.Join(", ", requestedNames)
                + ") leave this key nothing it can do: only an RSA key can encipher, and the key here is "
                + DescribeKey(subjectPublicKey) + ".",
                ErrorCodes.KeyUsageUnusableForKey,
                "Add digitalSignature to the certificate profile's key usages, or request an RSA key.");
        return kept;
    }

    /// <summary>
    /// The usages a key of <paramref name="algorithm"/> cannot perform, as <see cref="KeyUsage"/>
    /// bits, by the names a certificate profile's <c>AllowedKeyAlgorithms</c> lists: the same
    /// answer <see cref="UnusableMask"/> gives for such a key. Null for a name this does not
    /// know, which a profile check leaves unjudged.
    /// </summary>
    /// <param name="algorithm">A key algorithm name, in any case: RSA, ECDSA, Ed25519, Ed448, ML-DSA-44, SLH-DSA-SHA2-128F, MLDSA65-ECDSA-P384-SHA512 and so on.</param>
    public static int? UnusableMaskForAlgorithm(string? algorithm)
    {
        var name = algorithm?.Trim().ToUpperInvariant() ?? string.Empty;
        if (MlKem.IsMlKem(name))
            return KeyEstablishmentUnusableMask;
        if (CompositeMlDsaAlgorithm.FindByName(name) is not null)
            return EnciphermentMask | KeyUsage.KeyAgreement;
        if (name == "RSA")
            return 0;
        if (name is "ECDSA" or "EC")
            return EnciphermentMask;
        if (name is "ED25519" or "ED448" or "ML-DSA" or "SLH-DSA" or "DILITHIUM"
            || name.StartsWith("ML-DSA-", StringComparison.Ordinal) || name.StartsWith("SLH-DSA-", StringComparison.Ordinal))
            return EnciphermentMask | KeyUsage.KeyAgreement;
        return null;
    }

    /// <summary>
    /// The algorithms of <paramref name="allowedKeyAlgorithms"/> for which
    /// <paramref name="keyUsageFlags"/> leave nothing: an end-entity certificate for such a key is
    /// refused with <see cref="ErrorCodes.KeyUsageUnusableForKey"/> when it is built. Empty when
    /// the flags are 0. A name <see cref="UnusableMaskForAlgorithm"/> does not know is not listed.
    /// </summary>
    /// <param name="keyUsageFlags">The profile's key usages, as <see cref="KeyUsage"/> bits.</param>
    /// <param name="allowedKeyAlgorithms">The key algorithms the profile allows.</param>
    public static IReadOnlyList<string> AlgorithmsLeftWithNothing(int keyUsageFlags, IEnumerable<string> allowedKeyAlgorithms)
    {
        if (keyUsageFlags == 0)
            return [];
        return allowedKeyAlgorithms
            .Where(a => UnusableMaskForAlgorithm(a) is int unusable && (keyUsageFlags & ~unusable) == 0)
            .Select(a => a.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// The refusal of an end-entity certificate profile whose key usages leave every key its
    /// policy allows nothing it can perform, or null when the profile may be saved. Such a profile
    /// can issue no certificate at all: each would be refused by <see cref="ForSubjectKey"/> with
    /// <see cref="ErrorCodes.KeyUsageUnusableForKey"/>. Not refused: a CA profile, a profile with
    /// no key usages, one that allows any key (an empty list, RSA among them), one that allows a
    /// key the usages leave something, and one that allows an algorithm this does not know.
    /// </summary>
    /// <param name="isCaProfile">Whether the profile issues CA certificates.</param>
    /// <param name="keyUsageFlags">The profile's key usages after inheritance, as <see cref="KeyUsage"/> bits.</param>
    /// <param name="keyUsageNames">The usage names the bits were resolved from, quoted in the refusal.</param>
    /// <param name="allowedKeyAlgorithms">The key algorithms the profile allows after inheritance.</param>
    public static ConfigurationValidationException? ProfileRefusal(
        bool isCaProfile, int keyUsageFlags, IEnumerable<string> keyUsageNames, IReadOnlyCollection<string> allowedKeyAlgorithms)
    {
        if (isCaProfile || keyUsageFlags == 0)
            return null;
        var allowed = allowedKeyAlgorithms.Where(a => !string.IsNullOrWhiteSpace(a)).ToList();
        if (allowed.Count == 0)
            return null;
        var leftWithNothing = AlgorithmsLeftWithNothing(keyUsageFlags, allowed);
        if (allowed.Any(a => !leftWithNothing.Contains(a.Trim(), StringComparer.OrdinalIgnoreCase)))
            return null;
        return new ConfigurationValidationException(
            "The certificate profile's key usages (" + string.Join(", ", keyUsageNames)
            + ") leave every key it allows (" + string.Join(", ", leftWithNothing)
            + ") nothing it can do: only an RSA key can encipher, and only an RSA or ECDSA key can agree a key. "
            + "Every certificate issued from it would be refused.",
            ErrorCodes.KeyUsageUnusableForKey,
            "Add digitalSignature to the certificate profile's key usages, or allow RSA keys.");
    }

    /// <summary>
    /// Refuses a certificate over an ML-KEM key whose extended key usages include one of
    /// <see cref="SigningExtendedUsages"/>: such a certificate would say the key authenticates by
    /// signing, which it cannot. No-op for a CA certificate (refused over an ML-KEM key by
    /// <see cref="CaCertificateRules.EnsureCaKeyCanSign"/>) and for any other key.
    /// </summary>
    /// <param name="isCa">Whether the certificate being built is a CA.</param>
    /// <param name="subjectPublicKey">The key the certificate certifies.</param>
    /// <param name="extendedOids">The extended key usage OIDs the certificate would carry.</param>
    /// <exception cref="ConfigurationValidationException">An ML-KEM key with a signing extended usage.</exception>
    public static void EnsureExtendedUsagesFitKey(bool isCa, AsymmetricKeyParameter subjectPublicKey, IEnumerable<string> extendedOids)
    {
        if (isCa || subjectPublicKey is not MLKemPublicKeyParameters mlKem)
            return;
        if (KeyEstablishmentExtendedUsageRefusal(MlKem.NameOf(mlKem), extendedOids) is { } refusal)
            throw refusal;
    }

    /// <summary>
    /// Why a certificate profile cannot issue a certificate over an ML-KEM key, as the profile
    /// save, the key options of a request form and the request itself say it, or null when it
    /// can: its key usages must include keyEncipherment, and its extended key usages must include
    /// none of <see cref="SigningExtendedUsages"/>.
    /// </summary>
    /// <param name="algorithm">The ML-KEM parameter set, or the family name, as the refusal names it.</param>
    /// <param name="keyUsageFlags">The profile's key usages after inheritance, as <see cref="KeyUsage"/> bits.</param>
    /// <param name="keyUsageNames">The usage names the bits were resolved from, quoted in the refusal.</param>
    /// <param name="extendedOids">The profile's extended key usages, as OIDs.</param>
    public static ConfigurationValidationException? KeyEstablishmentProfileRefusal(
        string algorithm, int keyUsageFlags, IEnumerable<string> keyUsageNames, IEnumerable<string> extendedOids)
    {
        if ((keyUsageFlags & KeyEstablishmentUsage) == 0)
            return KeyEstablishmentWithoutKeyEnciphermentRefusal(algorithm, keyUsageNames);
        return KeyEstablishmentExtendedUsageRefusal(algorithm, extendedOids);
    }

    private static ConfigurationValidationException KeyEstablishmentWithoutKeyEnciphermentRefusal(string algorithm, IEnumerable<string> keyUsageNames)
    {
        var names = keyUsageNames.ToList();
        return new ConfigurationValidationException(
            $"An {algorithm} key can only encipher keys (RFC 9935), and the certificate profile's key usages ("
            + (names.Count == 0 ? "none" : string.Join(", ", names)) + ") do not include keyEncipherment.",
            ErrorCodes.KeyUsageUnusableForKey,
            "Add keyEncipherment to the certificate profile's key usages. The certificate will carry it and no other key usage.");
    }

    private static ConfigurationValidationException? KeyEstablishmentExtendedUsageRefusal(string algorithm, IEnumerable<string> extendedOids)
    {
        var signing = extendedOids
            .Select(oid => oid.Trim())
            .Where(SigningExtendedUsages.ContainsKey)
            .Distinct(StringComparer.Ordinal)
            .Select(oid => $"{SigningExtendedUsages[oid]} ({oid})")
            .ToList();
        if (signing.Count == 0)
            return null;
        return new ConfigurationValidationException(
            $"An {algorithm} key cannot sign, so its certificate cannot carry an extended key usage that authenticates by signing: "
            + string.Join(", ", signing) + ".",
            ErrorCodes.KeyUsageUnusableForKey,
            "Remove " + string.Join(", ", signing) + " from the certificate profile's extended key usages. "
            + "An ML-KEM certificate is for encryption, such as emailProtection; it cannot be used for TLS, sign-in or signing.");
    }

    private static string DescribeKey(AsymmetricKeyParameter key) => key switch
    {
        ECPublicKeyParameters => "ECDSA",
        Ed25519PublicKeyParameters => "Ed25519",
        Ed448PublicKeyParameters => "Ed448",
        _ => "a signature-only key",
    };
}
