namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// One row of the algorithm table of RFC 10073 §7, written out a second time for the tests. The
/// fields are plain text and numbers so that nothing here depends on the product's types.
/// </summary>
/// <param name="Name">The algorithm name.</param>
/// <param name="Oid">The object identifier in dotted form.</param>
/// <param name="Label">The label.</param>
/// <param name="PreHash">The pre-hash: <c>SHA256</c>, <c>SHA512</c> or <c>SHAKE256</c>.</param>
/// <param name="MlDsa">The ML-DSA parameter set: 44, 65 or 87.</param>
/// <param name="Traditional">The traditional scheme: <c>RSA-PSS</c>, <c>RSA-PKCS15</c>, <c>ECDSA</c>, <c>Ed25519</c> or <c>Ed448</c>.</param>
/// <param name="RsaBits">The RSA modulus size in bits, or zero.</param>
/// <param name="TraditionalHash">The hash of the traditional scheme, or an empty string.</param>
/// <param name="PssSalt">The RSASSA-PSS salt length in bytes, or zero.</param>
/// <param name="Curve">The curve name, or an empty string.</param>
internal sealed record PinnedCompositeAlgorithm(
    string Name,
    string Oid,
    string Label,
    string PreHash,
    int MlDsa,
    string Traditional,
    int RsaBits,
    string TraditionalHash,
    int PssSalt,
    string Curve)
{
    /// <summary>The fixed ML-DSA public key length in bytes.</summary>
    public int MlDsaPublicKeyLength => MlDsa switch { 44 => 1312, 65 => 1952, 87 => 2592, _ => throw new InvalidOperationException() };

    /// <summary>The fixed ML-DSA signature length in bytes.</summary>
    public int MlDsaSignatureLength => MlDsa switch { 44 => 2420, 65 => 3309, 87 => 4627, _ => throw new InvalidOperationException() };
}

/// <summary>
/// The constants of RFC 10073 as the tests pin them: a second copy, so a constant that drifts in
/// the product fails a test.
/// </summary>
internal static class CompositePinned
{
    /// <summary>The prefix <c>CompositeAlgorithmSignatures2025</c> as hexadecimal.</summary>
    public const string PrefixHex = "436F6D706F73697465416C676F726974686D5369676E61747572657332303235";

    /// <summary>The eighteen algorithms in the order of their object identifiers.</summary>
    public static readonly PinnedCompositeAlgorithm[] Rows =
    {
        new("id-MLDSA44-RSA2048-PSS-SHA256", "1.3.6.1.5.5.7.6.37", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", "SHA256", 44, "RSA-PSS", 2048, "SHA256", 32, ""),
        new("id-MLDSA44-RSA2048-PKCS15-SHA256", "1.3.6.1.5.5.7.6.38", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", "SHA256", 44, "RSA-PKCS15", 2048, "SHA256", 0, ""),
        new("id-MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", "COMPSIG-MLDSA44-Ed25519-SHA512", "SHA512", 44, "Ed25519", 0, "", 0, ""),
        new("id-MLDSA44-ECDSA-P256-SHA256", "1.3.6.1.5.5.7.6.40", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", "SHA256", 44, "ECDSA", 0, "SHA256", 0, "secp256r1"),
        new("id-MLDSA65-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.41", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", "SHA512", 65, "RSA-PSS", 3072, "SHA256", 32, ""),
        new("id-MLDSA65-RSA3072-PKCS15-SHA512", "1.3.6.1.5.5.7.6.42", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", "SHA512", 65, "RSA-PKCS15", 3072, "SHA256", 0, ""),
        new("id-MLDSA65-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.43", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", "SHA512", 65, "RSA-PSS", 4096, "SHA384", 48, ""),
        new("id-MLDSA65-RSA4096-PKCS15-SHA512", "1.3.6.1.5.5.7.6.44", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", "SHA512", 65, "RSA-PKCS15", 4096, "SHA384", 0, ""),
        new("id-MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", "SHA512", 65, "ECDSA", 0, "SHA256", 0, "secp256r1"),
        new("id-MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", "SHA512", 65, "ECDSA", 0, "SHA384", 0, "secp384r1"),
        new("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "1.3.6.1.5.5.7.6.47", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", "SHA512", 65, "ECDSA", 0, "SHA256", 0, "brainpoolP256r1"),
        new("id-MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", "COMPSIG-MLDSA65-Ed25519-SHA512", "SHA512", 65, "Ed25519", 0, "", 0, ""),
        new("id-MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", "SHA512", 87, "ECDSA", 0, "SHA384", 0, "secp384r1"),
        new("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "1.3.6.1.5.5.7.6.50", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", "SHA512", 87, "ECDSA", 0, "SHA384", 0, "brainpoolP384r1"),
        new("id-MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", "COMPSIG-MLDSA87-Ed448-SHAKE256", "SHAKE256", 87, "Ed448", 0, "", 0, ""),
        new("id-MLDSA87-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.52", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", "SHA512", 87, "RSA-PSS", 3072, "SHA256", 32, ""),
        new("id-MLDSA87-RSA4096-PSS-SHA512", "1.3.6.1.5.5.7.6.53", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", "SHA512", 87, "RSA-PSS", 4096, "SHA384", 48, ""),
        new("id-MLDSA87-ECDSA-P521-SHA512", "1.3.6.1.5.5.7.6.54", "COMPSIG-MLDSA87-ECDSA-P521-SHA512", "SHA512", 87, "ECDSA", 0, "SHA512", 0, "secp521r1"),
    };

    /// <summary>Every algorithm name, as theory data.</summary>
    public static IEnumerable<object[]> AllNames => Rows.Select(row => new object[] { row.Name });

    /// <summary>The names of the algorithms whose traditional component is RSA or ECDSA, as theory data.</summary>
    public static IEnumerable<object[]> RsaAndEcdsaNames =>
        Rows.Where(row => row.Traditional is "RSA-PSS" or "RSA-PKCS15" or "ECDSA").Select(row => new object[] { row.Name });

    /// <summary>The names of the algorithms whose traditional component is ECDSA, as theory data.</summary>
    public static IEnumerable<object[]> EcdsaNames =>
        Rows.Where(row => row.Traditional == "ECDSA").Select(row => new object[] { row.Name });

    /// <summary>The names of the algorithms whose traditional component is RSA, as theory data.</summary>
    public static IEnumerable<object[]> RsaNames =>
        Rows.Where(row => row.RsaBits != 0).Select(row => new object[] { row.Name });

    /// <summary>Returns the pinned row with the given name.</summary>
    public static PinnedCompositeAlgorithm Row(string name) => Rows.Single(row => row.Name == name);
}
