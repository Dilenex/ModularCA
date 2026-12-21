using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One component of a certificate's composite ML-DSA key, by fingerprint
/// (<see cref="Signing.KeyFingerprint.ComponentsOf"/>), indexed: a certificate with a composite
/// key has two rows, any other has none. It lets a key be matched against the components of every
/// composite key of the instance with one lookup, so a compromised composite key compromises its
/// components and a compromised component compromises the composites that contain it. Written with
/// <see cref="CertificateEntity.SubjectPublicKeySha256"/>, and removed with the certificate.
/// </summary>
[Table("CertificateKeyComponents")]
public class CertificateKeyComponentEntity
{
    /// <summary>The certificate whose key this is a component of.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>The component's fingerprint (32 bytes).</summary>
    [MaxLength(Signing.KeyFingerprint.Length)]
    public byte[] KeySha256 { get; set; } = [];
}
