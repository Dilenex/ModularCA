namespace ModularCA.Shared.Models;

/// <summary>
/// The parameters of a <c>RekeyCa</c> ceremony (<c>docs/plans/ca-rekey-design.md</c>, section
/// 2), locked when it is opened: which CA, which certificate it had at that moment, the new key's
/// algorithm and size, and the exact end of validity of the certificate over the new key. The
/// signer reads them itself: it generates the new key only of this algorithm and size, and signs
/// its certificate only for this CA, this current certificate and this expiry. The same JSON is
/// kept on the key generation the re-key makes (<c>CaKeyGenerations.PlanJson</c>), so a re-key run
/// without a ceremony has the same durable record.
/// </summary>
public class RekeyCaCeremonyParameters
{
    /// <summary>The operation type of the ceremony that carries these parameters.</summary>
    public const string OperationType = "RekeyCa";

    /// <summary>The CA whose key is replaced.</summary>
    public Guid CaId { get; set; }

    /// <summary>The CA's name, for display.</summary>
    public string CaName { get; set; } = string.Empty;

    /// <summary>The CA's current certificate when the re-key was planned. A CA whose certificate changed since then is not re-keyed under these parameters.</summary>
    public Guid CurrentCertificateId { get; set; }

    /// <summary>Serial number of that certificate, for display and audit.</summary>
    public string CurrentSerialNumber { get; set; } = string.Empty;

    /// <summary>The new key's algorithm, as the product names it (<c>RSA</c>, <c>ECDSA</c>, <c>ML-DSA-65</c>, a Composite ML-DSA product name).</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>The new key's RSA size or ECDSA curve size; 0 for an algorithm that has none.</summary>
    public int KeySize { get; set; }

    /// <summary>The end of validity of the certificate over the new key, UTC, to the second.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>
    /// Whether the new key becomes the CA's active key as soon as it is staged. False, the
    /// default, stages it and leaves activation to a separate call, so relying parties can be
    /// given the new certificate first.
    /// </summary>
    public bool ActivateOnExecute { get; set; }

    /// <summary>
    /// For a root: whether the earlier key certifies the new one (<c>NewWithOld</c>), the link a
    /// relying party that trusts only the earlier root follows to the new key. True for a root
    /// unless PQC Only refuses a certificate signed by a classical key; false for an intermediate,
    /// whose parent certifies the new key.
    /// </summary>
    public bool IssueNewWithOld { get; set; }

    /// <summary>
    /// For a root: whether the new key certifies the earlier one (<c>OldWithNew</c>), the link a
    /// relying party that trusts only the new root follows to what the earlier key signed. The
    /// initiator's choice (decision D2: on by default), and false where PQC Only refuses a
    /// certificate whose key is classical.
    /// </summary>
    public bool IssueOldWithNew { get; set; }

    /// <summary>For a root: the latest end of validity of either link certificate, UTC, to the second; also never after the earlier root certificate. Null for an intermediate.</summary>
    public DateTime? LinkNotAfter { get; set; }

    /// <summary>What the initiator was told about the re-key, for the approvers to read before they approve.</summary>
    public List<RenewalAdvisory> Advisories { get; set; } = [];

    /// <summary>The reasons of the warnings among <see cref="Advisories"/> that the initiator acknowledged.</summary>
    public List<string> Acknowledged { get; set; } = [];

    /// <summary>Space that owns the CA, or null for an instance CA. <see cref="Guid.Empty"/> reads as null.</summary>
    public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
    private Guid? _spaceId;
}
