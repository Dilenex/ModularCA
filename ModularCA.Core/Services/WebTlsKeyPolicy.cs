using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// The keys the Web TLS certificate may have. It is the console's own server certificate, so its
/// key must be one that browsers can use and that the server can load and present: RSA, ECDSA,
/// or ML-DSA (44, 65 or 87). Only some browsers can open the console over an ML-DSA certificate
/// (in December 2026, Edge 158 on Windows 11 build 26300 was seen to and Firefox 161 was not), so
/// the console warns before one is chosen, and the server presents each new certificate in a test
/// handshake before it is put in service (<see cref="WebTlsCertificateFile.ServerContextFor"/>).
/// SLH-DSA and Composite ML-DSA have not been tested in any browser and are refused; Ed25519 and
/// Ed448 are refused by browsers, and the runtime cannot load their private keys. One rule for
/// the paths that issue the certificate: the reissue endpoint refuses any other key with a 400,
/// the scheduled renewal keeps the key the certificate has when this rule allows it, and the
/// replacement at start after a restore keeps a classical key only (<see cref="IsClassical"/>).
/// </summary>
public static class WebTlsKeyPolicy
{
    /// <summary>The allowed keys, as a refusal names them.</summary>
    public const string AllowedText = "RSA 2048, 3072, 4096, 7680 or 8192; ECDSA P-256, P-384 or P-521; ML-DSA-44, ML-DSA-65 or ML-DSA-87";

    /// <summary>
    /// Whether <paramref name="algorithm"/> with <paramref name="size"/> is a key the Web TLS
    /// certificate may have: a classical key (<see cref="IsClassical"/>), or ML-DSA by parameter
    /// set (<see cref="MlDsaParameterSet"/>).
    /// </summary>
    public static bool IsAllowed(string? algorithm, int size) => IsClassical(algorithm, size) || MlDsaParameterSet(algorithm, size) != null;

    /// <summary>
    /// Whether <paramref name="algorithm"/> with <paramref name="size"/> is a classical key the
    /// Web TLS certificate may have: RSA of 2048, 3072, 4096, 7680 or 8192 bits, or ECDSA on
    /// P-256, P-384 or P-521 (given as 256, 384 or 521). The PQC Only exemption for the console
    /// certificate covers these keys alone, and the list is written once, in
    /// <see cref="PqcOnlyPolicy.IsClassicalWebTlsKey(string?, int)"/>, which the signer and the
    /// breach scan read as well.
    /// </summary>
    public static bool IsClassical(string? algorithm, int size) => PqcOnlyPolicy.IsClassicalWebTlsKey(algorithm, size);

    /// <summary>
    /// The ML-DSA parameter set (<c>ML-DSA-44</c>, <c>ML-DSA-65</c> or <c>ML-DSA-87</c>) that
    /// <paramref name="algorithm"/> with <paramref name="size"/> gives the key generator, or null
    /// when it is not ML-DSA. A parameter set by name gives itself, whatever the size. The family
    /// names <c>ML-DSA</c> and <c>Dilithium</c> give ML-DSA-65, as the key generator resolves them,
    /// and only with no size or a size of 65: with 44 or 87 the key generated would not be the one
    /// asked for, so they give null.
    /// </summary>
    public static string? MlDsaParameterSet(string? algorithm, int size) => algorithm?.Trim().ToUpperInvariant() switch
    {
        "ML-DSA-44" => "ML-DSA-44",
        "ML-DSA-65" => "ML-DSA-65",
        "ML-DSA-87" => "ML-DSA-87",
        "ML-DSA" or "DILITHIUM" when size is 0 or 65 => "ML-DSA-65",
        _ => null,
    };

    /// <summary>
    /// Whether <paramref name="algorithm"/> names a post-quantum signature scheme: ML-DSA or
    /// SLH-DSA, as a family name, a parameter set (<c>ML-DSA-65</c>, <c>SLH-DSA-SHA2-128F</c>) or
    /// one of the older names the key generator still takes.
    /// </summary>
    public static bool IsPostQuantum(string? algorithm)
    {
        var name = algorithm?.Trim().ToUpperInvariant() ?? string.Empty;
        return name.StartsWith("ML-DSA", StringComparison.Ordinal) || name.StartsWith("SLH-DSA", StringComparison.Ordinal)
            || name is "DILITHIUM" or "SPHINCSPLUS";
    }

    /// <summary>
    /// Why the Web TLS certificate may not have this key, as the reissue endpoint answers it, or
    /// null when it may (<see cref="IsAllowed"/>). SLH-DSA and Composite ML-DSA are refused because
    /// they have not been tested in any browser; an ML-DSA family name with the size of another
    /// parameter set is asked to name the set; any other key gets the general reason.
    /// </summary>
    public static string? Refusal(string? algorithm, int size)
    {
        if (IsAllowed(algorithm, size))
            return null;
        var name = algorithm?.Trim() ?? string.Empty;
        var upper = name.ToUpperInvariant();
        const string Lockout = "so reissuing with it could lock every administrator out of the console";
        if (upper is "ML-DSA" or "DILITHIUM")
            return $"Key algorithm '{algorithm}' with size '{size}' does not name one ML-DSA parameter set for the Web TLS certificate: "
                + $"name it as ML-DSA-44, ML-DSA-65 or ML-DSA-87. Allowed: {AllowedText}.";
        if (upper.StartsWith("SLH-DSA", StringComparison.Ordinal) || upper == "SPHINCSPLUS")
            return $"Key algorithm '{algorithm}' is not permitted for the Web TLS certificate. It is the console's own server "
                + $"certificate, and an SLH-DSA server certificate has not been tested in any browser, {Lockout}. Allowed: {AllowedText}.";
        if (name.Length > 0 && CompositeMlDsaAlgorithm.FindByName(name) != null)
            return $"Key algorithm '{algorithm}' is not permitted for the Web TLS certificate. It is the console's own server "
                + $"certificate, and Composite ML-DSA is experimental and has not been tested in any browser, {Lockout}. Allowed: {AllowedText}.";
        return $"Key algorithm '{algorithm}' with size '{size}' is not permitted for the Web TLS certificate. It is the console's "
            + $"own server certificate, and browsers and the server must both be able to use its key. Allowed: {AllowedText}.";
    }
}
