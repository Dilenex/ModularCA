namespace ModularCA.Shared.Models;

/// <summary>
/// The parameters of a <c>CrossCertifyCa</c> ceremony (<c>docs/plans/ca-rekey-design.md</c>,
/// section 8), locked when it is opened: the two roots, the certificate each had at that moment,
/// which directions are issued, the path length of each cross-certificate and their common end of
/// validity. The signer reads them itself and signs a cross-certificate under the ceremony only
/// for these two roots, these current certificates, a planned direction, its path length and this
/// expiry. The ceremony is the instance's (<see cref="SpaceId"/> is always null): it joins two
/// scopes, and its quorum is the stricter of theirs.
/// </summary>
public class CrossCertifyCeremonyParameters
{
    /// <summary>The operation type of the ceremony that carries these parameters.</summary>
    public const string OperationType = "CrossCertifyCa";

    /// <summary>The root whose key is certified by the other: the CA the request was made for.</summary>
    public Guid SubjectCaId { get; set; }

    /// <summary>The subject root's name, for display.</summary>
    public string SubjectCaName { get; set; } = string.Empty;

    /// <summary>The subject root's current certificate when cross-certification was planned.</summary>
    public Guid SubjectCertificateId { get; set; }

    /// <summary>Serial number of that certificate, for display and audit.</summary>
    public string SubjectSerialNumber { get; set; } = string.Empty;

    /// <summary>The space that owns the subject root, or null for the instance.</summary>
    public Guid? SubjectSpaceId { get; set; }

    /// <summary>The root whose key signs the cross-certificate over the subject's key.</summary>
    public Guid IssuerCaId { get; set; }

    /// <summary>The issuing root's name, for display.</summary>
    public string IssuerCaName { get; set; } = string.Empty;

    /// <summary>The issuing root's current certificate when cross-certification was planned.</summary>
    public Guid IssuerCertificateId { get; set; }

    /// <summary>Serial number of that certificate, for display and audit.</summary>
    public string IssuerSerialNumber { get; set; } = string.Empty;

    /// <summary>The space that owns the issuing root, or null for the instance.</summary>
    public Guid? IssuerSpaceId { get; set; }

    /// <summary>The path length of the cross-certificate over the subject's key, signed by the issuer.</summary>
    public int SubjectPathLength { get; set; }

    /// <summary>
    /// Whether the subject also certifies the issuer's key (both directions). When true,
    /// <see cref="IssuerPathLength"/> is the path length of that second cross-certificate.
    /// </summary>
    public bool Reverse { get; set; }

    /// <summary>The path length of the cross-certificate over the issuer's key, signed by the subject; null when <see cref="Reverse"/> is false.</summary>
    public int? IssuerPathLength { get; set; }

    /// <summary>The end of validity of each cross-certificate, UTC, to the second.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>What the initiator was told, for the approvers to read before they approve.</summary>
    public List<RenewalAdvisory> Advisories { get; set; } = [];

    /// <summary>The reasons of the warnings among <see cref="Advisories"/> that the initiator acknowledged.</summary>
    public List<string> Acknowledged { get; set; } = [];

    /// <summary>The ceremony's scope: always null, the instance, since it joins two scopes. <see cref="Guid.Empty"/> reads as null.</summary>
    public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
    private Guid? _spaceId;
}
