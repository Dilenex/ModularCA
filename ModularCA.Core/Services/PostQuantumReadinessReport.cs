namespace ModularCA.Core.Services;

/// <summary>
/// The post-quantum readiness report: what on this instance rests on classical
/// public-key cryptography, counted from the instance's own records. It is the contract of
/// <c>GET /api/v1/admin/post-quantum/readiness</c>: within one <see cref="SchemaVersion"/> a
/// field is added, never renamed or given another meaning. Every group carries a
/// <c>Basis</c> that says what was counted and from where. A family is one of the
/// <see cref="ModularCA.Shared.Utils.AlgorithmFamily"/> values. Version 2 added
/// <see cref="PqcOnly"/>. Version 3 removed <c>roadmapItem</c> from each protocol row and added
/// <see cref="ReadinessCertificateGroup.ByKeyAndSigner"/>; every other field is unchanged.
/// </summary>
public sealed class PostQuantumReadinessReport
{
    /// <summary>The version of the field names below.</summary>
    public const int CurrentSchemaVersion = 3;

    /// <summary>The version of this document's field names.</summary>
    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    /// <summary>When the counts were taken, UTC. An answer may be up to <see cref="PostQuantumReadinessCache.Lifetime"/> old.</summary>
    public DateTime GeneratedAt { get; init; }

    /// <summary>Whose view this is.</summary>
    public ReadinessScope Scope { get; init; } = new();

    /// <summary>The headline figures.</summary>
    public ReadinessSummary Summary { get; init; } = new();

    /// <summary>The X.509 certificate authorities, by the family of their key.</summary>
    public ReadinessCaGroup Cas { get; init; } = new();

    /// <summary>The live end-entity certificates, by key, by signing algorithm and by expiry.</summary>
    public ReadinessCertificateGroup Certificates { get; init; } = new();

    /// <summary>Stored private keys not yet on the passphrase-derived wrap; null in a scoped view.</summary>
    public ReadinessStoredKeyGroup? StoredKeys { get; init; }

    /// <summary>The instance's own keys; null in a scoped view.</summary>
    public ReadinessInstanceKeyGroup? InstanceKeys { get; init; }

    /// <summary>The SSH CA keys, by key type.</summary>
    public ReadinessSshGroup SshCas { get; init; } = new();

    /// <summary>The protocols and features that are classical by design today.</summary>
    public ReadinessProtocolGroup Protocols { get; init; } = new();

    /// <summary>What the algorithm policy already forbids or sunsets.</summary>
    public ReadinessPolicyGroup AlgorithmPolicy { get; init; } = new();

    /// <summary>PQC Only mode, for the instance and each space in view (schema version 2).</summary>
    public ReadinessPqcOnlyGroup PqcOnly { get; init; } = new();
}

/// <summary>
/// PQC Only mode as the report reads it (<c>docs/plans/pqc-only-design.md</c>, section 8): for
/// the instance and each space in view, whether the mode is on and since when, the CAs it stops,
/// the classical certificates issued before it, and the breaches the last compliance scan found.
/// </summary>
public sealed class ReadinessPqcOnlyGroup
{
    /// <summary>What was read, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>Whether the instance or any space in view is in the mode.</summary>
    public bool AnyOn { get; init; }

    /// <summary>The instance first, then each space in view by name.</summary>
    public List<ReadinessPqcOnlyScope> Scopes { get; init; } = [];

    /// <summary>
    /// The console's current Web TLS certificate, the one certificate outside the mode (decision
    /// D4); null in a scoped view and when there is none.
    /// </summary>
    public ReadinessPqcOnlyConsoleCertificate? ConsoleCertificate { get; init; }

    /// <summary>The compliance scan the breaches come from.</summary>
    public ReadinessPqcOnlyBreachScan BreachScan { get; init; } = new();
}

/// <summary>The PQC Only state of the instance or of one space.</summary>
public sealed class ReadinessPqcOnlyScope
{
    /// <summary>The space; null for the instance.</summary>
    public Guid? SpaceId { get; init; }

    /// <summary>The space's name, or <c>instance</c>.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Whether the scope is in the mode now.</summary>
    public bool On { get; init; }

    /// <summary>The start of the current continuous period in the mode; for a space, the earlier of its own and the instance's.</summary>
    public DateTime? Since { get; init; }

    /// <summary>Where the mode comes from: <c>instance</c>, <c>space</c> or <c>both</c>; null while it is off.</summary>
    public string? Source { get; init; }

    /// <summary>The scope's CAs that the mode stops, each counted once; zero while it is off.</summary>
    public int StoppedCaCount { get; init; }

    /// <summary>Those CAs, at most <see cref="ReadinessPqcOnlyScope.ItemLimit"/>: classical keys first, then classical chains, by name.</summary>
    public List<ReadinessPqcOnlyStoppedCa> StoppedCas { get; init; } = [];

    /// <summary>
    /// Live end-entity certificates of the scope's CAs issued before <see cref="Since"/> that the
    /// mode would not issue now: their request row records a key that is not post-quantum, or none,
    /// or their CA is stopped. Zero while the mode is off.
    /// </summary>
    public int ClassicalBeforeMode { get; init; }

    /// <summary>When the last of <see cref="ClassicalBeforeMode"/> expires; null when there is none.</summary>
    public DateTime? ClassicalBeforeModeLastExpiry { get; init; }

    /// <summary>Unresolved breach findings of the scope's certificates, from the last compliance scan.</summary>
    public int Breaches { get; init; }

    /// <summary>Those findings, at most <see cref="ItemLimit"/>, oldest first.</summary>
    public List<ReadinessPqcOnlyBreach> BreachItems { get; init; } = [];

    /// <summary>The most items a list of a scope carries.</summary>
    public const int ItemLimit = 50;
}

/// <summary>A CA the mode stops: it issues nothing new in its scope.</summary>
public sealed class ReadinessPqcOnlyStoppedCa
{
    /// <summary>Its key is not post-quantum.</summary>
    public const string ClassicalKey = "classicalKey";

    /// <summary>Its key is post-quantum and a CA above it on its recorded path is not.</summary>
    public const string ClassicalChain = "classicalChain";

    /// <summary>The CA's id.</summary>
    public Guid CaId { get; init; }

    /// <summary>The CA's name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary><see cref="ClassicalKey"/> or <see cref="ClassicalChain"/>.</summary>
    public string Stopped { get; init; } = ClassicalKey;

    /// <summary>The CA's key, such as <c>ECDSA P-256</c>, read from its certificate.</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>For a classical chain, the subject of the first certificate above it whose key is classical; or the path's last certificate when the path does not reach a root.</summary>
    public string? ClassicalAbove { get; init; }

    /// <summary>Whether the CA is enabled.</summary>
    public bool Enabled { get; init; }

    /// <summary>When the CA's current certificate expires.</summary>
    public DateTime NotAfter { get; init; }

    /// <summary>Live end-entity certificates issued under any certificate the CA has had.</summary>
    public int LiveCertificates { get; init; }

    /// <summary>When the last of them expires; null when there is none.</summary>
    public DateTime? LastExpiry { get; init; }

    /// <summary>When the CA's delegated OCSP responder certificate expires, which is not renewed (decision D5); null when it has none.</summary>
    public DateTime? OcspResponderNotAfter { get; init; }
}

/// <summary>One unresolved breach finding.</summary>
public sealed class ReadinessPqcOnlyBreach
{
    /// <summary>The certificate.</summary>
    public Guid CertificateId { get; init; }

    /// <summary>Its serial number.</summary>
    public string SerialNumber { get; init; } = string.Empty;

    /// <summary>Its subject.</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary>When the compliance scan first found it.</summary>
    public DateTime DetectedAt { get; init; }

    /// <summary>What was found, as the finding says it.</summary>
    public string Description { get; init; } = string.Empty;
}

/// <summary>The console's Web TLS certificate, the one certificate outside the mode.</summary>
public sealed class ReadinessPqcOnlyConsoleCertificate
{
    /// <summary>The certificate.</summary>
    public Guid CertificateId { get; init; }

    /// <summary>Its serial number.</summary>
    public string SerialNumber { get; init; } = string.Empty;

    /// <summary>Its subject.</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary>Its key, such as <c>ECDSA P-256</c>, read from the certificate.</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>The CA that issued it; null when that CA is not on record.</summary>
    public string? CaName { get; init; }

    /// <summary>When it expires.</summary>
    public DateTime NotAfter { get; init; }

    /// <summary>Whether its issuing CA is in a scope in the mode, where the exemption is what admits it.</summary>
    public bool IssuedInMode { get; init; }
}

/// <summary>The compliance scan the breach counts come from.</summary>
public sealed class ReadinessPqcOnlyBreachScan
{
    /// <summary>What the breaches are and when they are found.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>Whether the compliance scan is switched on (<c>ComplianceScan.Enabled</c>).</summary>
    public bool Enabled { get; init; }

    /// <summary>When the compliance scan last ran, as its schedule records it; null when it has not.</summary>
    public DateTime? LastRunAt { get; init; }
}

/// <summary>Whose view a report is.</summary>
public sealed class ReadinessScope
{
    /// <summary>A caller with instance-wide access sees every CA and the instance's own rows.</summary>
    public const string Instance = "instance";

    /// <summary>Any other caller sees the CAs they hold <c>cert.view</c> on and no instance row.</summary>
    public const string Scoped = "scoped";

    /// <summary><see cref="Instance"/> or <see cref="Scoped"/>.</summary>
    public string Visibility { get; init; } = Scoped;

    /// <summary>The CA the caller narrowed the report to, or null.</summary>
    public Guid? CaId { get; init; }

    /// <summary>The space the caller narrowed the report to, or null.</summary>
    public Guid? SpaceId { get; init; }
}

/// <summary>The headline figures of a report.</summary>
public sealed class ReadinessSummary
{
    /// <summary>CAs whose key is classical.</summary>
    public int CasClassical { get; init; }

    /// <summary>CAs whose key is ML-DSA or SLH-DSA.</summary>
    public int CasPostQuantum { get; init; }

    /// <summary>CAs whose key is Composite ML-DSA.</summary>
    public int CasComposite { get; init; }

    /// <summary>CAs whose certificate could not be read.</summary>
    public int CasUnknown { get; init; }

    /// <summary>Live certificates whose key or whose signing algorithm is classical.</summary>
    public int LiveCertificatesClassical { get; init; }

    /// <summary>Live certificates whose key and signing algorithm are both post-quantum or composite.</summary>
    public int LiveCertificatesPostQuantum { get; init; }

    /// <summary>Live certificates that are not known to be classical and whose key or issuer is not on record.</summary>
    public int LiveCertificatesUnknown { get; init; }

    /// <summary>Of <see cref="LiveCertificatesClassical"/>, those that expire three years from now or later.</summary>
    public int ClassicalCertificatesBeyond3Years { get; init; }

    /// <summary>Stored keys still wrapped with RSA-OAEP; null in a scoped view.</summary>
    public int? StoredKeysRsaWrapped { get; init; }
}

/// <summary>Live certificates, counted by when they expire.</summary>
public class ReadinessExpiryCounts
{
    /// <summary>All of them.</summary>
    public int Total { get; set; }

    /// <summary>Those that expire less than one year from now.</summary>
    public int Within1Year { get; set; }

    /// <summary>Those that expire one year from now or later, and less than three.</summary>
    public int OneToThreeYears { get; set; }

    /// <summary>Those that expire three years from now or later.</summary>
    public int Beyond3Years { get; set; }

    /// <summary>Those still valid after <see cref="ReadinessCertificateGroup.ReferenceDate"/>; null when there is no such date.</summary>
    public int? AfterReferenceDate { get; set; }
}

/// <summary>The live certificates of one algorithm.</summary>
public sealed class ReadinessAlgorithmCounts : ReadinessExpiryCounts
{
    /// <summary>The algorithm, or <see cref="NotRecorded"/>.</summary>
    public string Algorithm { get; init; } = NotRecorded;

    /// <summary>What <see cref="Algorithm"/> holds when the records name none.</summary>
    public const string NotRecorded = "Not recorded";

    /// <summary>The algorithm's family.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The ML-DSA half of a composite; null otherwise.</summary>
    public string? PostQuantumHalf { get; init; }

    /// <summary>The classical half of a composite; null otherwise.</summary>
    public string? ClassicalHalf { get; init; }
}

/// <summary>The live certificates with one family of subject key under one family of signing algorithm.</summary>
public sealed class ReadinessFamilyCounts : ReadinessExpiryCounts
{
    /// <summary>The family of the certificates' own keys.</summary>
    public string SubjectKeyFamily { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The family of the algorithm that signed them.</summary>
    public string SignedByFamily { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>
    /// How the cell is counted in the summary: <c>classical</c> when either family is,
    /// <c>postQuantum</c> when both are post-quantum or composite, otherwise <c>unknown</c>.
    /// </summary>
    public string Exposure { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;
}

/// <summary>The live end-entity certificates.</summary>
public sealed class ReadinessCertificateGroup
{
    /// <summary>What was counted, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>The start of the "one to three years" bucket: one year from <see cref="PostQuantumReadinessReport.GeneratedAt"/>.</summary>
    public DateTime OneYearFrom { get; init; }

    /// <summary>The start of the "beyond three years" bucket.</summary>
    public DateTime ThreeYearsFrom { get; init; }

    /// <summary>The date <see cref="ReadinessExpiryCounts.AfterReferenceDate"/> counts against, or null.</summary>
    public DateTime? ReferenceDate { get; init; }

    /// <summary>Where <see cref="ReferenceDate"/> came from: <c>request</c>, <c>sunsetRule</c> or <c>none</c>.</summary>
    public string ReferenceSource { get; init; } = "none";

    /// <summary>Every live certificate.</summary>
    public ReadinessExpiryCounts All { get; init; } = new();

    /// <summary>Those whose key or signing algorithm is classical.</summary>
    public ReadinessExpiryCounts Classical { get; init; } = new();

    /// <summary>Those whose key and signing algorithm are both post-quantum or composite.</summary>
    public ReadinessExpiryCounts PostQuantum { get; init; } = new();

    /// <summary>The rest: not known to be classical, with the key or the issuer not on record.</summary>
    public ReadinessExpiryCounts Unknown { get; init; } = new();

    /// <summary>By the algorithm of the certificate's own key.</summary>
    public List<ReadinessAlgorithmCounts> BySubjectKey { get; init; } = [];

    /// <summary>By the algorithm of the key that signed the certificate.</summary>
    public List<ReadinessAlgorithmCounts> BySigningAlgorithm { get; init; } = [];

    /// <summary>By the two families together.</summary>
    public List<ReadinessFamilyCounts> ByFamily { get; init; } = [];

    /// <summary>By the algorithm of the certificate's own key and the algorithm that signed it together.</summary>
    public List<ReadinessKeySignerCounts> ByKeyAndSigner { get; init; } = [];
}

/// <summary>The live certificates with one key algorithm, signed with one algorithm.</summary>
public sealed class ReadinessKeySignerCounts : ReadinessExpiryCounts
{
    /// <summary>The algorithm of the certificates' own key, or <see cref="ReadinessAlgorithmCounts.NotRecorded"/>.</summary>
    public string Algorithm { get; init; } = ReadinessAlgorithmCounts.NotRecorded;

    /// <summary>The family of <see cref="Algorithm"/>.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The ML-DSA half of a composite key; null otherwise.</summary>
    public string? PostQuantumHalf { get; init; }

    /// <summary>The classical half of a composite key; null otherwise.</summary>
    public string? ClassicalHalf { get; init; }

    /// <summary>The key of the CA certificate that signed them, or <see cref="ReadinessAlgorithmCounts.NotRecorded"/>.</summary>
    public string SignedByAlgorithm { get; init; } = ReadinessAlgorithmCounts.NotRecorded;

    /// <summary>The family of <see cref="SignedByAlgorithm"/>.</summary>
    public string SignedByFamily { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The ML-DSA half of a composite signing key; null otherwise.</summary>
    public string? SignedByPostQuantumHalf { get; init; }

    /// <summary>The classical half of a composite signing key; null otherwise.</summary>
    public string? SignedByClassicalHalf { get; init; }

    /// <summary>How the row is counted in the summary, as <see cref="ReadinessFamilyCounts.Exposure"/>.</summary>
    public string Exposure { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;
}

/// <summary>One X.509 certificate authority.</summary>
public sealed class ReadinessCa
{
    /// <summary>The CA's id.</summary>
    public Guid Id { get; init; }

    /// <summary>The CA's name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The CA's label.</summary>
    public string? Label { get; init; }

    /// <summary>The CA's space; null for an instance CA.</summary>
    public Guid? SpaceId { get; init; }

    /// <summary><c>root</c> for a self-issued certificate, otherwise <c>intermediate</c>; null when the certificate could not be read.</summary>
    public string? Kind { get; init; }

    /// <summary>True for the system signing CA.</summary>
    public bool IsSystemSigning { get; init; }

    /// <summary>Whether the CA is enabled.</summary>
    public bool Enabled { get; init; }

    /// <summary>The key of the CA's current certificate, such as <c>RSA 4096</c>; null when it could not be read.</summary>
    public string? KeyAlgorithm { get; init; }

    /// <summary>The key's family.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The ML-DSA half of a composite key; null otherwise.</summary>
    public string? PostQuantumHalf { get; init; }

    /// <summary>The classical half of a composite key; null otherwise.</summary>
    public string? ClassicalHalf { get; init; }

    /// <summary>The algorithm the CA's current certificate is signed with: its issuer's, or its own for a root.</summary>
    public string? SignedByAlgorithm { get; init; }

    /// <summary>The family of <see cref="SignedByAlgorithm"/>.</summary>
    public string SignedByFamily { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>When the CA's current certificate expires.</summary>
    public DateTime? NotAfter { get; init; }

    /// <summary>Live end-entity certificates issued under any certificate the CA has had.</summary>
    public int LiveCertificates { get; init; }

    /// <summary>Where the key is kept: <c>Software</c> or <c>Pkcs11</c>.</summary>
    public string KeyStorage { get; init; } = string.Empty;
}

/// <summary>The X.509 certificate authorities.</summary>
public sealed class ReadinessCaGroup
{
    /// <summary>What was counted, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>All of them.</summary>
    public int Total { get; init; }

    /// <summary>Those with a classical key.</summary>
    public int Classical { get; init; }

    /// <summary>Those with an ML-DSA or SLH-DSA key.</summary>
    public int PostQuantum { get; init; }

    /// <summary>Those with a Composite ML-DSA key.</summary>
    public int Composite { get; init; }

    /// <summary>Those whose certificate could not be read.</summary>
    public int Unknown { get; init; }

    /// <summary>Each CA: classical first, then composite, post-quantum and unknown, by name.</summary>
    public List<ReadinessCa> Items { get; init; } = [];
}

/// <summary>Stored end-entity private keys that are not on the passphrase-derived wrap.</summary>
public sealed class ReadinessStoredKeyGroup
{
    /// <summary>What was counted, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>Rows that hold a stored key with no wrap marker.</summary>
    public int AwaitingRewrap { get; init; }

    /// <summary>Of those, the ones on certificate rows.</summary>
    public int OnCertificates { get; init; }

    /// <summary>Of those, the ones on request rows.</summary>
    public int OnRequests { get; init; }

    /// <summary>Of those, the ones whose wrapping CA key is RSA: still wrapped with RSA-OAEP.</summary>
    public int RsaWrapped { get; init; }

    /// <summary>Of those, the ones whose wrapping CA the database does not name.</summary>
    public int WrapNotKnown { get; init; }
}

/// <summary>One key of the instance's own.</summary>
public sealed class ReadinessInstanceKey
{
    /// <summary>
    /// Which key: <c>systemSigningKey</c>, <c>journalCheckpointKey</c>, <c>webTlsKey</c>,
    /// <c>signerChannelIdentity</c> or <c>sessionTokenKey</c>.
    /// </summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>The algorithm, such as <c>ECDSA P-384</c>; null when it could not be read.</summary>
    public string? Algorithm { get; init; }

    /// <summary>The algorithm's family.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The algorithm that signed the key's certificate; null when the key has none or it could not be read.</summary>
    public string? SignedByAlgorithm { get; init; }

    /// <summary>The family of <see cref="SignedByAlgorithm"/>; null with it.</summary>
    public string? SignedByFamily { get; init; }

    /// <summary>When the key's certificate expires; null when it has none.</summary>
    public DateTime? NotAfter { get; init; }

    /// <summary>False when this instance does not use the key, as a single-process instance has no signer channel.</summary>
    public bool InUse { get; init; } = true;

    /// <summary>
    /// How the algorithm is known: <c>certificate</c> (read from the key's certificate),
    /// <c>rule</c> (follows from another key by a fixed rule; not read from the key) or
    /// <c>construction</c> (the product makes it one way only).
    /// </summary>
    public string Source { get; init; } = string.Empty;

    /// <summary>What rests on the key, in one sentence.</summary>
    public string RestsOnIt { get; init; } = string.Empty;
}

/// <summary>Secrets sealed under a key derived from the system signing key.</summary>
public sealed class ReadinessSealedSecrets
{
    /// <summary>What was counted, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>Sealed secrets the database holds: secret settings and CMP shared secrets.</summary>
    public int OnRecord { get; init; }

    /// <summary>
    /// Of those, the ones sealed under the system signing key alone; null while nothing tells
    /// them apart (<see cref="ISealedSecretReadiness"/>).
    /// </summary>
    public int? UnderSignerKeyAlone { get; init; }
}

/// <summary>The instance's own keys.</summary>
public sealed class ReadinessInstanceKeyGroup
{
    /// <summary>What was read, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>The keys.</summary>
    public List<ReadinessInstanceKey> Items { get; init; } = [];

    /// <summary>The secrets that rest on the system signing key.</summary>
    public ReadinessSealedSecrets SealedSecrets { get; init; } = new();
}

/// <summary>The SSH CA keys of one type and size.</summary>
public sealed class ReadinessSshKeyType
{
    /// <summary>The OpenSSH key type, such as <c>ssh-ed25519</c>.</summary>
    public string KeyType { get; init; } = string.Empty;

    /// <summary>The algorithm, such as <c>ECDSA P-256</c>.</summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>The algorithm's family.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Classical;

    /// <summary>How many SSH CA keys are of the type.</summary>
    public int Count { get; init; }

    /// <summary>Of those, the enabled ones.</summary>
    public int Enabled { get; init; }
}

/// <summary>The SSH CA keys.</summary>
public sealed class ReadinessSshGroup
{
    /// <summary>What was counted, and from where.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>All of them.</summary>
    public int Total { get; init; }

    /// <summary>Those of a classical key type.</summary>
    public int Classical { get; init; }

    /// <summary>By key type.</summary>
    public List<ReadinessSshKeyType> Items { get; init; } = [];
}

/// <summary>One protocol or feature that is classical by design today.</summary>
public sealed class ReadinessProtocol
{
    /// <summary>Enabled on this instance, or on a CA the caller sees.</summary>
    public const string StateEnabled = "enabled";

    /// <summary>Not enabled.</summary>
    public const string StateDisabled = "disabled";

    /// <summary>The report does not measure it, or nothing has been measured yet.</summary>
    public const string StateNotMeasured = "notMeasured";

    /// <summary>Measured on this instance: the row carries what was found.</summary>
    public const string StateMeasured = "measured";

    /// <summary>The caller's scope does not show it.</summary>
    public const string StateNotVisible = "notVisible";

    /// <summary>
    /// Which one: <c>scep</c>, <c>acmeAccountKeys</c>, <c>dpop</c>, <c>passkeys</c>,
    /// <c>tlsKeyExchange</c>, <c>hsm</c> or <c>windowsAutoenrollment</c>.
    /// </summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>Its name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Why it is classical.</summary>
    public string ClassicalBecause { get; init; } = string.Empty;

    /// <summary>What it waits on before it can be post-quantum.</summary>
    public string WaitsOn { get; init; } = string.Empty;

    /// <summary>One of the <c>State</c> constants.</summary>
    public string State { get; init; } = StateNotMeasured;

    /// <summary>A count that goes with the state, or null.</summary>
    public int? Count { get; init; }

    /// <summary>What <see cref="Count"/> counts, or null.</summary>
    public string? CountOf { get; init; }

    /// <summary>
    /// For <c>tlsKeyExchange</c>, shown to a caller with instance-wide access: what the first
    /// handshake of each kind of connection negotiated in the process that built the report.
    /// Null for every other row and every other caller.
    /// </summary>
    public List<ReadinessTlsSession>? TlsSessions { get; init; }
}

/// <summary>What is known of the TLS session of one kind of connection of the process that built the report.</summary>
public sealed class ReadinessTlsSession
{
    /// <summary>Which kind: <c>console</c>, <c>signer</c>, <c>database</c>, <c>smtp</c>, <c>ldap</c> or <c>outboundHttp</c>.</summary>
    public string Kind { get; init; } = string.Empty;

    /// <summary>
    /// <c>observed</c> (the fields below say what), <c>awaiting</c> (no connection yet),
    /// <c>noTls</c> (a connection without TLS), <c>notInUse</c> or <c>notObservable</c>.
    /// </summary>
    public string State { get; init; } = Shared.Net.TlsObservation.StateAwaiting;

    /// <summary>The protocol version, such as <c>TLS 1.3</c>; null unless observed.</summary>
    public string? Protocol { get; init; }

    /// <summary>The cipher suite; null unless observed.</summary>
    public string? CipherSuite { get; init; }

    /// <summary>The key-exchange group; null when it was not learned.</summary>
    public string? KeyExchangeGroup { get; init; }

    /// <summary>Why the group is null; null when it is named.</summary>
    public string? KeyExchangeGroupNote { get; init; }

    /// <summary><c>postQuantumHybrid</c>, <c>postQuantum</c>, <c>classical</c> or <c>notKnown</c>; null unless observed.</summary>
    public string? Classification { get; init; }

    /// <summary>When the state was recorded; null while awaiting.</summary>
    public DateTime? ObservedAt { get; init; }

    /// <summary>A sentence that goes with the state, or null.</summary>
    public string? Detail { get; init; }
}

/// <summary>The protocols and features that are classical by design today.</summary>
public sealed class ReadinessProtocolGroup
{
    /// <summary>What the list is, and where each state comes from.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>The fixed list.</summary>
    public List<ReadinessProtocol> Items { get; init; } = [];
}

/// <summary>One entry of the algorithm policy: a forbidden algorithm or a sunset rule.</summary>
public sealed class ReadinessPolicyRule
{
    /// <summary>An entry of the forbidden-algorithm list.</summary>
    public const string KindForbidden = "forbidden";

    /// <summary>A sunset rule.</summary>
    public const string KindSunset = "sunset";

    /// <summary><see cref="KindForbidden"/> or <see cref="KindSunset"/>.</summary>
    public string Kind { get; init; } = KindSunset;

    /// <summary>The algorithm the entry names.</summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>The algorithm's family.</summary>
    public string Family { get; init; } = Shared.Utils.AlgorithmFamily.Unknown;

    /// <summary>The sunset date; null for a forbidden algorithm.</summary>
    public DateTime? Date { get; init; }

    /// <summary>The entry applies to every certificate.</summary>
    public const string ScopeAll = "all";

    /// <summary>The entry applies to CA certificates only.</summary>
    public const string ScopeCa = "ca";

    /// <summary>The entry applies to end-entity certificates only.</summary>
    public const string ScopeEndEntity = "endEntity";

    /// <summary>The certificates the entry applies to: <see cref="ScopeAll"/>, <see cref="ScopeCa"/> or <see cref="ScopeEndEntity"/>.</summary>
    public string Scope { get; init; } = ScopeAll;

    /// <summary>A rule's scope as <see cref="Scope"/> carries it.</summary>
    /// <param name="scope">The rule's scope.</param>
    public static string ScopeName(Shared.Utils.AlgorithmRuleScope scope) => scope switch
    {
        Shared.Utils.AlgorithmRuleScope.CaCertificates => ScopeCa,
        Shared.Utils.AlgorithmRuleScope.EndEntityCertificates => ScopeEndEntity,
        _ => ScopeAll,
    };

    /// <summary>Whether issuance refuses the algorithm now, for the certificates of <see cref="Scope"/>.</summary>
    public bool InEffect { get; init; }

    /// <summary>
    /// For a sunset rule on a classical algorithm that applies to end-entity certificates: the
    /// live end-entity certificates the rule names that are still valid after its date. Null for
    /// any other entry, a rule for CA certificates only among them, and for a rule past the
    /// <see cref="PostQuantumReadinessService.MaxCountedSunsetDates"/> earliest dates.
    /// </summary>
    public int? LiveCertificatesAfter { get; init; }
}

/// <summary>What the algorithm policy already forbids or sunsets.</summary>
public sealed class ReadinessPolicyGroup
{
    /// <summary>What was read, and how a rule is matched to a certificate.</summary>
    public string Basis { get; init; } = string.Empty;

    /// <summary>Whether the certificate policy is enforced at issuance (<c>CertPolicy.Enabled</c>).</summary>
    public bool Enforced { get; init; }

    /// <summary>The forbidden algorithms, then the sunset rules by date.</summary>
    public List<ReadinessPolicyRule> Rules { get; init; } = [];

    /// <summary>The earliest sunset date of a classical algorithm, or null when no rule names one.</summary>
    public DateTime? EarliestClassicalSunset { get; init; }

    /// <summary>
    /// Live certificates that a sunset rule on a classical algorithm names and that are still
    /// valid after that rule's date, each counted once. Null when no rule names a classical algorithm.
    /// </summary>
    public int? CertificatesOutlivingClassicalSunset { get; init; }
}
