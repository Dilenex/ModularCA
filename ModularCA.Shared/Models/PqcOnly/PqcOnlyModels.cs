namespace ModularCA.Shared.Models.PqcOnly;

/// <summary>
/// The reason codes a PQC Only impact preview lists (<see cref="PqcOnlyImpact.Reasons"/>). Turning
/// the mode on is refused with <c>MCA-CFG-029</c> until the request's
/// <see cref="PqcOnlyChangeRequest.Acknowledge"/> names each code the preview lists.
/// </summary>
public static class PqcOnlyImpactReasons
{
    /// <summary>CAs in scope with a classical key: they stop issuing and are not renewed.</summary>
    public const string ClassicalCas = "ClassicalCas";

    /// <summary>Post-quantum CAs in scope with a classical CA above them: they stop issuing.</summary>
    public const string ClassicalChainCas = "ClassicalChainCas";

    /// <summary>Profiles whose key list holds no post-quantum algorithm: nothing can be issued under them.</summary>
    public const string ProfilesWithoutKey = "ProfilesWithoutKey";

    /// <summary>Enabled protocols in scope that will refuse requests with classical keys.</summary>
    public const string ProtocolsRefuseClassical = "ProtocolsRefuseClassical";

    /// <summary>Pending certificate requests with a classical key: they are refused at issuance.</summary>
    public const string PendingRequests = "PendingRequests";

    /// <summary>Open CA-creation ceremonies with a classical key or parent: they fail when executed.</summary>
    public const string CaCeremonies = "CaCeremonies";

    /// <summary>Automatic renewals due within 90 days that will fail.</summary>
    public const string AutoRenewals = "AutoRenewals";

    /// <summary>SSH CAs, which stop signing under the instance's own mode.</summary>
    public const string SshCas = "SshCas";
}

/// <summary>
/// The PQC Only state the caller may see: the instance's, and that of each space they may see.
/// </summary>
public sealed class PqcOnlyState
{
    /// <summary>When the instance's mode started, UTC; null while it is off.</summary>
    public DateTime? InstanceSince { get; set; }

    /// <summary>The pending ceremony that would turn the instance's mode off, if any.</summary>
    public Guid? InstanceTurnOffCeremonyId { get; set; }

    /// <summary>The spaces the caller may see, by name.</summary>
    public List<PqcOnlySpaceState> Spaces { get; set; } = new();

    /// <summary>Whether the caller may change the mode: a system administrator.</summary>
    public bool CanChange { get; set; }

    /// <summary>Whether the caller is a system-super, who may turn the mode off without a ceremony.</summary>
    public bool CanTurnOffDirectly { get; set; }
}

/// <summary>One space's PQC Only state.</summary>
public sealed class PqcOnlySpaceState
{
    /// <summary>The space.</summary>
    public Guid SpaceId { get; set; }

    /// <summary>The space's name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>When the space's own mode started, UTC; null when the space's own flag is off.</summary>
    public DateTime? OwnSince { get; set; }

    /// <summary>
    /// When the space's mode started, UTC, the instance's included: the earlier of the two starts;
    /// null while the space is not in the mode.
    /// </summary>
    public DateTime? Since { get; set; }

    /// <summary>Where the mode comes from: <c>instance</c>, <c>space</c>, <c>both</c>, or null while it is off.</summary>
    public string? Source { get; set; }

    /// <summary>The pending ceremony that would turn the space's own flag off, if any.</summary>
    public Guid? TurnOffCeremonyId { get; set; }
}

/// <summary>Body of <c>PUT /api/v1/admin/pqc-only</c> and <c>PUT /api/v1/admin/pqc-only/spaces/{spaceId}</c>.</summary>
public sealed class PqcOnlyChangeRequest
{
    /// <summary>True to turn the mode on, false to turn it off.</summary>
    public bool On { get; set; }

    /// <summary>
    /// The reason codes of the impact preview the caller has read (<see cref="PqcOnlyImpactReasons"/>).
    /// Turning on is refused with 409 until every code the preview lists is named here; turning off
    /// ignores it.
    /// </summary>
    public List<string> Acknowledge { get; set; } = new();
}

/// <summary>
/// What turning PQC Only on for a scope does to what already exists there
/// (<c>docs/plans/pqc-only-design.md</c>, section 4). Every list is capped at
/// <see cref="ItemLimit"/> items; each count is the full number.
/// </summary>
public sealed class PqcOnlyImpact
{
    /// <summary>The most items each list carries.</summary>
    public const int ItemLimit = 100;

    /// <summary>The space the preview is for; null for the instance.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>"the instance", or the space's name.</summary>
    public string Scope { get; set; } = string.Empty;

    /// <summary>
    /// Whether the scope is already in the mode, its own or through the instance. Turning it on then
    /// changes nothing that is enforced, and no acknowledgment is asked.
    /// </summary>
    public bool AlreadyInMode { get; set; }

    /// <summary>The reason codes the turn-on request must acknowledge (<see cref="PqcOnlyImpactReasons"/>); empty when none.</summary>
    public List<string> Reasons { get; set; } = new();

    /// <summary>CAs with a classical key, which stop issuing and are not renewed.</summary>
    public List<PqcOnlyCaImpact> ClassicalCas { get; set; } = new();

    /// <summary>The number of CAs with a classical key.</summary>
    public int ClassicalCaCount { get; set; }

    /// <summary>Post-quantum CAs with a classical CA above them, which stop issuing.</summary>
    public List<PqcOnlyCaImpact> ClassicalChainCas { get; set; } = new();

    /// <summary>The number of post-quantum CAs with a classical CA above them.</summary>
    public int ClassicalChainCaCount { get; set; }

    /// <summary>Profiles whose key list holds no post-quantum algorithm.</summary>
    public List<PqcOnlyProfileImpact> Profiles { get; set; } = new();

    /// <summary>The number of profiles whose key list holds no post-quantum algorithm.</summary>
    public int ProfileCount { get; set; }

    /// <summary>Enabled protocols in scope, and what the mode does to each.</summary>
    public List<PqcOnlyProtocolImpact> Protocols { get; set; } = new();

    /// <summary>The number of enabled protocols in scope.</summary>
    public int ProtocolCount { get; set; }

    /// <summary>Pending requests with a classical key, refused at issuance.</summary>
    public List<PqcOnlyRequestImpact> PendingRequests { get; set; } = new();

    /// <summary>The number of pending requests with a classical key.</summary>
    public int PendingRequestCount { get; set; }

    /// <summary>Open CA-creation ceremonies with a classical key or parent, which fail when executed.</summary>
    public List<PqcOnlyCeremonyImpact> Ceremonies { get; set; } = new();

    /// <summary>The number of open CA-creation ceremonies that will fail.</summary>
    public int CeremonyCount { get; set; }

    /// <summary>Automatic renewals due within 90 days that will fail.</summary>
    public List<PqcOnlyRenewalImpact> AutoRenewals { get; set; } = new();

    /// <summary>The number of automatic renewals due within 90 days that will fail.</summary>
    public int AutoRenewalCount { get; set; }

    /// <summary>Whether automatic renewal is switched on for the instance; when off, no renewal is listed.</summary>
    public bool AutoRenewalEnabled { get; set; }

    /// <summary>SSH CA keys, which stop signing under the instance's own mode; empty for a space.</summary>
    public List<PqcOnlySshImpact> SshCas { get; set; } = new();

    /// <summary>
    /// The console's TLS certificate when a CA in scope issued it: the one certificate outside the
    /// mode (decision D4). Listed for information; it needs no acknowledgment.
    /// </summary>
    public PqcOnlyConsoleCertificate? ConsoleCertificate { get; set; }
}

/// <summary>A CA the mode stops.</summary>
public sealed class PqcOnlyCaImpact
{
    /// <summary>The CA.</summary>
    public Guid CaId { get; set; }

    /// <summary>The CA's name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The CA's space; null for an instance CA.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>The CA's key, as a table names it (<c>RSA 4096</c>).</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>Whether the CA is enabled.</summary>
    public bool IsEnabled { get; set; }

    /// <summary>When the CA's certificate expires.</summary>
    public DateTime? NotAfter { get; set; }

    /// <summary>
    /// When the CA's OCSP responder certificate expires; null when it has none. It is not reissued
    /// (decision D5): after this date the CA answers OCSP <c>unauthorized</c> unless direct signing
    /// is allowed, while its CRLs carry on.
    /// </summary>
    public DateTime? OcspResponderNotAfter { get; set; }

    /// <summary>The number of unexpired, unrevoked certificates the CA issued.</summary>
    public int LiveCertificates { get; set; }

    /// <summary>For a post-quantum CA under a classical one, the classical CA's certificate subject; null otherwise.</summary>
    public string? ClassicalAbove { get; set; }
}

/// <summary>A profile whose key list holds no post-quantum algorithm.</summary>
public sealed class PqcOnlyProfileImpact
{
    /// <summary>The profile.</summary>
    public Guid ProfileId { get; set; }

    /// <summary>The profile's name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary><c>certificate</c> or <c>signing</c>.</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary>The key algorithms it lists, none of them post-quantum.</summary>
    public List<string> KeyAlgorithms { get; set; } = new();
}

/// <summary>An enabled protocol in scope and what the mode does to it.</summary>
public sealed class PqcOnlyProtocolImpact
{
    /// <summary>The CA the protocol serves.</summary>
    public Guid CaId { get; set; }

    /// <summary>The CA's name.</summary>
    public string CaName { get; set; } = string.Empty;

    /// <summary>The protocol, e.g. <c>ACME</c>.</summary>
    public string Protocol { get; set; } = string.Empty;

    /// <summary>What happens to its requests, as a sentence.</summary>
    public string Effect { get; set; } = string.Empty;
}

/// <summary>A pending request with a classical key.</summary>
public sealed class PqcOnlyRequestImpact
{
    /// <summary>The request.</summary>
    public Guid RequestId { get; set; }

    /// <summary>The requested subject.</summary>
    public string Subject { get; set; } = string.Empty;

    /// <summary>The request's key algorithm.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>The CA the request names.</summary>
    public string CaName { get; set; } = string.Empty;
}

/// <summary>An open CA-creation ceremony that will fail when executed.</summary>
public sealed class PqcOnlyCeremonyImpact
{
    /// <summary>The ceremony.</summary>
    public Guid CeremonyId { get; set; }

    /// <summary><c>CreateRootCA</c> or <c>CreateIntermediateCA</c>.</summary>
    public string OperationType { get; set; } = string.Empty;

    /// <summary>The ceremony's status, <c>Pending</c> or <c>Approved</c>.</summary>
    public string Status { get; set; } = string.Empty;

    /// <summary>The new CA's common name.</summary>
    public string SubjectCn { get; set; } = string.Empty;

    /// <summary>The new CA's key algorithm.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>Why it will fail, as a sentence.</summary>
    public string Reason { get; set; } = string.Empty;
}

/// <summary>A certificate whose automatic renewal, due within 90 days, will fail.</summary>
public sealed class PqcOnlyRenewalImpact
{
    /// <summary>The certificate.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>Its serial number.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Its subject.</summary>
    public string Subject { get; set; } = string.Empty;

    /// <summary>When it expires.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>The CA that issued it.</summary>
    public string CaName { get; set; } = string.Empty;

    /// <summary>Why the renewal will fail, as a sentence.</summary>
    public string Reason { get; set; } = string.Empty;
}

/// <summary>An SSH CA key, which stops signing under the instance's mode (decision D7).</summary>
public sealed class PqcOnlySshImpact
{
    /// <summary>The SSH CA key.</summary>
    public Guid SshCaKeyId { get; set; }

    /// <summary>Its name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Its key type, e.g. <c>ed25519</c>.</summary>
    public string KeyType { get; set; } = string.Empty;

    /// <summary>Whether it is enabled.</summary>
    public bool IsEnabled { get; set; }
}

/// <summary>The console's TLS certificate, the one certificate outside the mode (decision D4).</summary>
public sealed class PqcOnlyConsoleCertificate
{
    /// <summary>The certificate.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>Its serial number.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>Its subject.</summary>
    public string Subject { get; set; } = string.Empty;

    /// <summary>Its key, as a table names it (<c>ECDSA P-256</c>).</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>The CA that issued it, when known.</summary>
    public string? CaName { get; set; }

    /// <summary>When it expires.</summary>
    public DateTime NotAfter { get; set; }
}
