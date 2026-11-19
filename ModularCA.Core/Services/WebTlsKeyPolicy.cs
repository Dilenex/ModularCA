namespace ModularCA.Core.Services;

/// <summary>
/// The keys the Web TLS certificate may have. It is the console's own server certificate, so its
/// key must be one that browsers accept and that the server can load: RSA or ECDSA. No browser
/// accepts a post-quantum (ML-DSA, SLH-DSA) server certificate, so one in service would lock
/// every administrator out of the console; Ed25519 and Ed448 are refused by browsers too, and
/// the runtime cannot load their private keys. One rule for the paths that issue the
/// certificate: the reissue endpoint refuses any other key with a 400, and the scheduled renewal
/// and the replacement at start after a restore never choose one.
/// </summary>
public static class WebTlsKeyPolicy
{
    /// <summary>The allowed keys, as a refusal names them.</summary>
    public const string AllowedText = "RSA 2048, 3072, 4096, 7680 or 8192; ECDSA P-256, P-384 or P-521";

    /// <summary>
    /// Whether <paramref name="algorithm"/> with <paramref name="size"/> is a key the Web TLS
    /// certificate may have: RSA of 2048, 3072, 4096, 7680 or 8192 bits, or ECDSA on P-256, P-384
    /// or P-521 (given as 256, 384 or 521).
    /// </summary>
    public static bool IsAllowed(string? algorithm, int size) => algorithm?.Trim().ToUpperInvariant() switch
    {
        "RSA" => size is 2048 or 3072 or 4096 or 7680 or 8192,
        "ECDSA" => size is 256 or 384 or 521,
        _ => false,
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
    /// null when it may (<see cref="IsAllowed"/>).
    /// </summary>
    public static string? Refusal(string? algorithm, int size)
    {
        if (IsAllowed(algorithm, size))
            return null;
        if (IsPostQuantum(algorithm))
            return $"Key algorithm '{algorithm}' is not permitted for the Web TLS certificate. It is the console's own server "
                + "certificate and no browser accepts a post-quantum one, so reissuing with it would lock every administrator "
                + $"out of the console. Allowed: {AllowedText}.";
        return $"Key algorithm '{algorithm}' with size '{size}' is not permitted for the Web TLS certificate. It is the console's "
            + $"own server certificate, and browsers and the server must both be able to use its key. Allowed: {AllowedText}.";
    }
}
