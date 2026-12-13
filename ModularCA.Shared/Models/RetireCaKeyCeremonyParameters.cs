namespace ModularCA.Shared.Models;

/// <summary>
/// The parameters of a <c>RetireCaKey</c> ceremony (<c>docs/plans/ca-rekey-design.md</c>, section
/// 6), locked when it is opened: which CA, which of its key generations, and that generation's key
/// and head certificate. The signer reads them itself and retires only this key of this CA under
/// the ceremony; a ceremony for another generation, or for a key the generation no longer has,
/// retires nothing.
/// </summary>
public class RetireCaKeyCeremonyParameters
{
    /// <summary>The operation type of the ceremony that carries these parameters.</summary>
    public const string OperationType = "RetireCaKey";

    /// <summary>The CA whose earlier key is retired.</summary>
    public Guid CaId { get; set; }

    /// <summary>The CA's name, for display.</summary>
    public string CaName { get; set; } = string.Empty;

    /// <summary>The key generation retired: one in the revocation-only state.</summary>
    public int Generation { get; set; }

    /// <summary>The generation's key id: SHA-256 of its SubjectPublicKeyInfo, lower-case hex.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The generation's head certificate, the certificate the signer is asked to retire the key of.</summary>
    public Guid HeadCertificateId { get; set; }

    /// <summary>Serial number of that certificate, for display and audit.</summary>
    public string HeadSerialNumber { get; set; } = string.Empty;

    /// <summary>How many certificates the key issued were still valid and unrevoked when retirement was planned: each is revoked by it.</summary>
    public int StillValid { get; set; }

    /// <summary>
    /// How many unexpired certificates not revoked for good sat below the child CA certificates
    /// the retirement revokes when it was planned: what servers that still send a child's earlier
    /// certificate in their chain hold. Counted again at execution.
    /// </summary>
    public int ValidBelow { get; set; }

    /// <summary>
    /// Whether the initiator acknowledged that the chains through those child CA certificates stop
    /// validating once they are revoked. A retirement that finds any such certificate at execution
    /// proceeds only with it.
    /// </summary>
    public bool AcknowledgeOldChains { get; set; }

    /// <summary>Space that owns the CA, or null for an instance CA. <see cref="Guid.Empty"/> reads as null.</summary>
    public Guid? SpaceId { get => _spaceId; set => _spaceId = value == Guid.Empty ? null : value; }
    private Guid? _spaceId;
}
