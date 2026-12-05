namespace ModularCA.Shared.Entities;

/// <summary>
/// The values of <see cref="CertRequestEntity.ProofOfPossession"/>: how possession of the key in
/// <see cref="CertRequestEntity.SubjectPublicKeyInfo"/> was established, for a request that holds
/// a public key and no PKCS#10. Null on every other row: a PKCS#10 proves possession by its own
/// signature, and a CMP request of 0.4.6 and earlier keeps its key in the <c>CSR</c> column.
/// </summary>
public static class RequestKeyProof
{
    /// <summary>The CA generated the key and holds it for delivery: nobody else had it to prove.</summary>
    public const string ServerGenerated = "ServerGenerated";

    /// <summary>
    /// The holder decapsulated a challenge encapsulated to the key and answered with an HMAC under
    /// the shared secret (the product's own challenge). The CA never held the private key.
    /// </summary>
    public const string KemChallenge = "KemChallenge";

    /// <summary>CMP: the certificate went back encrypted to the key and the holder confirmed it (not built yet).</summary>
    public const string CmpEncryptedCert = "CmpEncryptedCert";

    /// <summary>The longest value the column holds.</summary>
    public const int MaxLength = 32;
}
