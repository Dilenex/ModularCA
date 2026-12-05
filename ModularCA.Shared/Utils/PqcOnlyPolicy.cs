using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Utils;

/// <summary>
/// What "post-quantum" means for PQC Only mode (<c>docs/plans/pqc-only-design.md</c>, section 1):
/// the one predicate the node, the signer, bootstrap and the reports ask, built on the existing
/// classification (<see cref="AlgorithmFamily"/>) and the key policy's list of known names
/// (<see cref="KeyAlgorithmPolicy.IsAllowedSubjectKey"/>), so it holds no list of its own.
/// <para>
/// Admitted: ML-DSA-44, -65 and -87, the twelve SLH-DSA sets and the family names the key policy
/// takes for them (<c>ML-DSA</c>, <c>DILITHIUM</c>, <c>SLH-DSA</c>, <c>SPHINCSPLUS</c>);
/// ML-KEM-512, -768 and -1024, which are subject keys only and never a CA key
/// (<see cref="AdmitsCaKey"/>); and every Composite ML-DSA algorithm while
/// <see cref="AdmitsComposite"/> is true. Not admitted: anything classical, and every name that
/// is null, blank, unknown or symmetric (<c>HMAC-SHA256</c>, <c>AES-256</c>, <c>ML-DSA-99</c>):
/// the rule fails closed.
/// </para>
/// <para>
/// Mirrored for the consoles in <c>shared/common/src/pqcOnly.ts</c>; <c>PqcOnlyConsoleListTests</c>
/// holds the two equal.
/// </para>
/// </summary>
public static class PqcOnlyPolicy
{
    /// <summary>
    /// Whether a Composite ML-DSA algorithm (RFC 10073) counts as post-quantum: true, by the
    /// owner's decision D1. A code constant rather than a setting, so the meaning of a period
    /// already passed in the mode never changes.
    /// </summary>
    public const bool AdmitsComposite = true;

    /// <summary>
    /// The rule name a PQC Only refusal carries, as <c>[PqcOnly]</c> at the start of each
    /// violation of a <see cref="ModularCA.Shared.Errors.CertificatePolicyViolationException"/>.
    /// </summary>
    public const string RuleName = "PqcOnly";

    /// <summary>The algorithms a PQC Only refusal tells a requester to use instead.</summary>
    public const string AdmittedText = "ML-DSA, SLH-DSA or Composite ML-DSA (and ML-KEM for an encryption certificate)";

    /// <summary>
    /// Whether <paramref name="algorithm"/>, a key or signature algorithm by name in any case,
    /// is post-quantum for PQC Only: a pure post-quantum name the key policy knows, or a
    /// Composite ML-DSA name while <see cref="AdmitsComposite"/> is true. False for null, blank,
    /// unknown, symmetric and classical names.
    /// </summary>
    /// <param name="algorithm">The name, as a profile list, a request row or a ceremony names it.</param>
    public static bool IsPostQuantum(string? algorithm)
    {
        var name = algorithm?.Trim();
        return AlgorithmFamily.OfName(name) switch
        {
            AlgorithmFamily.Composite => AdmitsComposite,
            AlgorithmFamily.PostQuantum => KeyAlgorithmPolicy.IsAllowedSubjectKey(name!, null),
            _ => false,
        };
    }

    /// <summary>
    /// Whether <paramref name="key"/>, public or private, is post-quantum for PQC Only, judged by
    /// the key itself (<see cref="KeyAlgorithmPolicy.DetectKeyAlgorithm"/>). False for null and
    /// for a key type the product does not know.
    /// </summary>
    /// <param name="key">The key, or null.</param>
    public static bool IsPostQuantum(AsymmetricKeyParameter? key)
        => key != null && IsPostQuantum(KeyAlgorithmPolicy.DetectKeyAlgorithm(key));

    /// <summary>
    /// Whether <paramref name="algorithm"/> may be the key of a CA in a PQC Only scope: post-quantum
    /// (<see cref="IsPostQuantum(string?)"/>) and able to sign, so never ML-KEM.
    /// </summary>
    /// <param name="algorithm">The CA's key algorithm.</param>
    public static bool AdmitsCaKey(string? algorithm)
        => IsPostQuantum(algorithm) && !MlKem.IsMlKem(algorithm);

    /// <summary>
    /// Whether <paramref name="certificate"/> is signed with a post-quantum algorithm, by the
    /// object identifier of its signature (<see cref="AlgorithmFamily.OfSignatureOn"/>): pure ML-DSA
    /// or SLH-DSA, or Composite ML-DSA while <see cref="AdmitsComposite"/> is true.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    public static bool IsSignedPostQuantum(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return AlgorithmFamily.OfSignatureOn(certificate) switch
        {
            AlgorithmFamily.Composite => AdmitsComposite,
            AlgorithmFamily.PostQuantum => true,
            _ => false,
        };
    }

    /// <summary>
    /// Whether a certificate is the console's Web TLS certificate as decision D4 exempts it, by the
    /// facts on record that the signer and the breach scan read: it is issued from an
    /// infrastructure request (<paramref name="isInfrastructureRequest"/>) under the Web TLS
    /// certificate profile (<see cref="SystemCertProfiles.WebTls"/>, by exact name), and its key is
    /// classical in the way the exemption means (<see cref="IsClassicalWebTlsKey"/>). A console
    /// certificate with a post-quantum key needs no exemption and is not one. The key alone never
    /// decides it.
    /// </summary>
    /// <param name="isInfrastructureRequest">Whether the request the certificate is issued from is an infrastructure request.</param>
    /// <param name="certProfileName">The name of the certificate profile that request names.</param>
    /// <param name="subjectKey">The key the certificate certifies.</param>
    public static bool IsWebTlsCertificate(bool isInfrastructureRequest, string? certProfileName, AsymmetricKeyParameter? subjectKey)
        => isInfrastructureRequest
            && string.Equals(certProfileName, SystemCertProfiles.WebTls, StringComparison.Ordinal)
            && IsClassicalWebTlsKey(subjectKey);

    /// <summary>
    /// Whether <paramref name="key"/> is a classical key the console's Web TLS certificate may keep
    /// under the exemption: RSA of 2048, 3072, 4096, 7680 or 8192 bits, or ECDSA on P-256, P-384 or
    /// P-521. The one place the exemption's "RSA or ECDSA" is written for the signer and the scan.
    /// </summary>
    /// <param name="key">The certificate's key, or null.</param>
    public static bool IsClassicalWebTlsKey(AsymmetricKeyParameter? key)
        => key != null && IsClassicalWebTlsKey(KeyAlgorithmPolicy.DetectKeyAlgorithm(key), KeyAlgorithmPolicy.DetectKeySize(key));

    /// <summary>
    /// <see cref="IsClassicalWebTlsKey(AsymmetricKeyParameter?)"/> for a key named by algorithm and
    /// size, as a request row or a form names it (an ECDSA curve as 256, 384 or 521).
    /// </summary>
    /// <param name="algorithm">The key algorithm, in any case.</param>
    /// <param name="size">The RSA modulus length in bits, or the ECDSA curve size.</param>
    public static bool IsClassicalWebTlsKey(string? algorithm, int size) => algorithm?.Trim().ToUpperInvariant() switch
    {
        "RSA" => size is 2048 or 3072 or 4096 or 7680 or 8192,
        "ECDSA" => size is 256 or 384 or 521,
        _ => false,
    };

    /// <summary>
    /// The entries of <paramref name="allowList"/> that are post-quantum, in their order: what an
    /// allow-list means in a PQC Only scope. Null or empty gives an empty list.
    /// </summary>
    /// <param name="allowList">A profile's list of key or signature algorithms.</param>
    public static IReadOnlyList<string> Narrow(IEnumerable<string>? allowList)
        => (allowList ?? []).Where(IsPostQuantum).ToList();

    /// <summary>
    /// The entries of <paramref name="allowList"/> that <see cref="Narrow"/> drops, in their order:
    /// the classical ones and every name that is not known to be post-quantum.
    /// </summary>
    /// <param name="allowList">A profile's list of key or signature algorithms.</param>
    public static IReadOnlyList<string> Classical(IEnumerable<string>? allowList)
        => (allowList ?? []).Where(name => !IsPostQuantum(name)).ToList();
}
