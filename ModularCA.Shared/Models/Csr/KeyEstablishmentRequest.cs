namespace ModularCA.Shared.Models.Csr;

/// <summary>
/// A request for a certificate over an ML-KEM key the CA generates (FIPS 203). Such a key cannot
/// sign, so no PKCS#10 is made: the request row holds the key's SubjectPublicKeyInfo and the
/// names below, and the private key is held for one PKCS#12 delivery as for any key the CA
/// generates.
/// </summary>
public sealed class KeyEstablishmentRequest
{
    /// <summary>The subject distinguished name, already escaped (<c>CN=mail-01.example.test,O=Example</c>).</summary>
    public string SubjectDn { get; set; } = string.Empty;

    /// <summary>The subject alternative names, each <c>TYPE:value</c> (<c>EMAIL:user@example.test</c>).</summary>
    public List<string> SubjectAlternativeNames { get; set; } = [];

    /// <summary>The subject fields as the form gave them, kept as the request's subject overrides; null for none.</summary>
    public Dictionary<string, string>? SubjectOverrides { get; set; }

    /// <summary>The names as the form gave them, kept as the request's SAN overrides; null for none.</summary>
    public List<SanOverride>? SanOverrides { get; set; }

    /// <summary>The parameter set: ML-KEM-512, ML-KEM-768 or ML-KEM-1024.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>The certificate profile; it must list the parameter set by name.</summary>
    public Guid CertProfileId { get; set; }

    /// <summary>The signing profile.</summary>
    public Guid SigningProfileId { get; set; }

    /// <summary>The request profile the request is made under, which the caller has checked.</summary>
    public Guid? RequestProfileId { get; set; }

    /// <summary>The validity window asked for, which issuance falls back to; null to let the profile decide.</summary>
    public DateTime? RequestedNotBefore { get; set; }

    /// <inheritdoc cref="RequestedNotBefore"/>
    public DateTime? RequestedNotAfter { get; set; }
}
