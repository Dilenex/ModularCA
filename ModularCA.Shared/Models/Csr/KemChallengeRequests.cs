using System.ComponentModel.DataAnnotations;

namespace ModularCA.Shared.Models.Csr;

/// <summary>
/// Body of <c>POST /api/v1/user/requests/kem/challenge</c>: the ML-KEM public key a holder made
/// and wants to prove possession of.
/// </summary>
public sealed class KemChallengeRequest
{
    /// <summary>The SubjectPublicKeyInfo, as PEM (<c>-----BEGIN PUBLIC KEY-----</c>) or as base64 DER.</summary>
    [Required, MaxLength(8192)]
    public string SubjectPublicKeyInfo { get; set; } = string.Empty;
}

/// <summary>
/// Body of <c>POST /api/v1/user/requests/kem</c>: a request for a certificate over the holder's
/// ML-KEM key, with the answer to the challenge. The names and profiles are those of the CSR
/// upload, without the CSR: the subject and names are given whole as the overrides.
/// </summary>
public sealed class KemRequestSubmission
{
    /// <summary>The token the challenge endpoint returned, exactly as returned.</summary>
    [Required, MaxLength(1024)]
    public string Token { get; set; } = string.Empty;

    /// <summary>The same SubjectPublicKeyInfo the challenge was made for, as PEM or base64 DER.</summary>
    [Required, MaxLength(8192)]
    public string SubjectPublicKeyInfo { get; set; } = string.Empty;

    /// <summary>
    /// HMAC-SHA-256 keyed with the decapsulated shared secret over the token's ASCII bytes, as 64
    /// hexadecimal characters (or base64 of the 32 bytes).
    /// </summary>
    [Required, MaxLength(128)]
    public string Proof { get; set; } = string.Empty;

    /// <summary>The certificate profile; it must list the key's ML-KEM parameter set by name.</summary>
    public Guid CertificateProfileId { get; set; }

    /// <summary>The signing profile.</summary>
    public Guid SigningProfileId { get; set; }

    /// <summary>The request profile the request is made under; required.</summary>
    public Guid? RequestProfileId { get; set; }

    /// <summary>The subject fields (CN, O, OU and so on). There is no CSR to override: this is the whole subject.</summary>
    public Dictionary<string, string>? SubjectOverrides { get; set; }

    /// <summary>The subject alternative names. There is no CSR to override: these are all the names.</summary>
    public List<SanOverride>? SanOverrides { get; set; }
}
