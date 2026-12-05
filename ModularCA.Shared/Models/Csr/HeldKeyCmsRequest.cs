using System.ComponentModel.DataAnnotations;

namespace ModularCA.Shared.Models.Csr;

/// <summary>
/// Body of the <c>key-cms</c> route of a request: the held key is delivered encrypted to this
/// ML-KEM certificate of the caller's own instead of as a PKCS#12 under a password.
/// </summary>
public class HeldKeyCmsRequest
{
    /// <summary>The serial of the caller's own ML-KEM-768 or ML-KEM-1024 certificate, proven by challenge.</summary>
    [Required, MaxLength(128)]
    public string RecipientSerial { get; set; } = string.Empty;
}
