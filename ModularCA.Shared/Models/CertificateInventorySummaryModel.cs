namespace ModularCA.Shared.Models;

/// <summary>
/// The counts behind Certificate Inventory, returned by <c>GET /api/v1/admin/certificates/inventory-summary</c>:
/// every end-entity certificate the caller may view in the requested scope, counted on the server and
/// scoped exactly like the certificate list, so each count equals the list it links to.
/// </summary>
/// <remarks>
/// Each certificate is in exactly one state: revoked, else expired (past its NotAfter), else active.
/// The expiring bands and the expiry timeline follow whole local days and months of <see cref="TimeZone"/>.
/// </remarks>
public class CertificateInventorySummaryModel
{
    /// <summary>The server time the summary was computed against.</summary>
    public DateTime GeneratedAt { get; set; }

    /// <summary>The IANA time zone the bands and months were counted in: the one asked for, or UTC.</summary>
    public string TimeZone { get; set; } = "UTC";

    /// <summary>Every end-entity certificate in scope.</summary>
    public int Total { get; set; }

    /// <summary>
    /// How many of <see cref="Total"/> are a CA's service certificates (OCSP responder, timestamp
    /// signer, CMP signer), which every count here includes.
    /// </summary>
    public int ServiceCertificates { get; set; }

    /// <summary>Not revoked and not expired.</summary>
    public int Active { get; set; }

    /// <summary>Expired and not revoked.</summary>
    public int Expired { get; set; }

    /// <summary>Revoked, whatever their expiry.</summary>
    public int Revoked { get; set; }

    /// <summary>Active certificates that expire by the end of the local day 30 days from today.</summary>
    public int Expiring0To30Days { get; set; }

    /// <summary>Active certificates that expire on local days 31 to 60 from today.</summary>
    public int Expiring31To60Days { get; set; }

    /// <summary>Active certificates that expire on local days 61 to 90 from today.</summary>
    public int Expiring61To90Days { get; set; }

    /// <summary>
    /// Active certificates by key, as the certificate list names a key (<c>keyAlgorithm</c> and
    /// <c>keySize</c>), largest count first.
    /// </summary>
    public List<CertificateKeyCountModel> Keys { get; set; } = new();

    /// <summary>
    /// Active certificates by the local month they expire in, from the current month for 12 months,
    /// every month present; the current month leaves out certificates that have already expired.
    /// </summary>
    public List<CertificateExpiryMonthModel> ExpiryTimeline { get; set; } = new();

    /// <summary>Counts per issuing CA, largest first; a row with no CA holds certificates whose issuer resolves to none.</summary>
    public List<CertificateInventoryByCaModel> ByCa { get; set; } = new();

    /// <summary>The 10 certificates whose validity started last.</summary>
    public List<CertificateInventoryItemModel> RecentlyIssued { get; set; } = new();

    /// <summary>The 10 certificates revoked last.</summary>
    public List<CertificateInventoryItemModel> RecentlyRevoked { get; set; } = new();
}

/// <summary>How many active certificates have one key, named as the certificate list names it.</summary>
public class CertificateKeyCountModel
{
    /// <summary>The key algorithm: RSA, ECDSA, DSA, Ed25519, Ed448, an ML-DSA, SLH-DSA or ML-KEM parameter set, or a composite name; empty when unreadable.</summary>
    public string KeyAlgorithm { get; set; } = string.Empty;

    /// <summary>Bits for RSA and DSA, the field size for ECDSA; empty for a key named by its parameter set.</summary>
    public string KeySize { get; set; } = string.Empty;

    /// <summary>Number of active certificates with this key.</summary>
    public int Count { get; set; }
}

/// <summary>Active certificates that expire in one local month.</summary>
public class CertificateExpiryMonthModel
{
    /// <summary>The month as <c>yyyy-MM</c>.</summary>
    public string Period { get; set; } = string.Empty;

    /// <summary>The year.</summary>
    public int Year { get; set; }

    /// <summary>The month, 1 to 12.</summary>
    public int Month { get; set; }

    /// <summary>Number of active certificates that expire in the month.</summary>
    public int Count { get; set; }
}

/// <summary>Certificate counts for one issuing CA.</summary>
public class CertificateInventoryByCaModel
{
    /// <summary>The issuing CA, or null for certificates whose issuer resolves to no CA.</summary>
    public Guid? CaId { get; set; }

    /// <summary>The CA's label.</summary>
    public string? CaLabel { get; set; }

    /// <summary>The CA's name.</summary>
    public string? CaName { get; set; }

    /// <summary>Every certificate of the CA in scope.</summary>
    public int Total { get; set; }

    /// <summary>Not revoked and not expired.</summary>
    public int Active { get; set; }

    /// <summary>Active certificates in their expiry warning, as the certificate list's <c>status=expiring</c> finds them.</summary>
    public int InExpiryWarning { get; set; }

    /// <summary>Revoked, whatever their expiry.</summary>
    public int Revoked { get; set; }
}

/// <summary>One certificate on Certificate Inventory's recently issued or recently revoked table.</summary>
public class CertificateInventoryItemModel
{
    /// <summary>The certificate's id.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>The serial number as stored.</summary>
    public string SerialNumber { get; set; } = string.Empty;

    /// <summary>The subject DN.</summary>
    public string SubjectDN { get; set; } = string.Empty;

    /// <summary>The issuer DN.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>When the validity starts.</summary>
    public DateTime NotBefore { get; set; }

    /// <summary>When the validity ends.</summary>
    public DateTime NotAfter { get; set; }

    /// <summary>The revocation reason, when revoked.</summary>
    public string? RevocationReason { get; set; }

    /// <summary>When the certificate was revoked, when it was.</summary>
    public DateTime? RevocationDate { get; set; }
}
