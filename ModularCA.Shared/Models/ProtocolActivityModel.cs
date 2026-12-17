namespace ModularCA.Shared.Models;

/// <summary>
/// How many enrollment protocol audit records the caller may read were written since
/// <see cref="Since"/>, per protocol, returned by <c>GET /api/v1/admin/audit/protocol-activity</c>.
/// Each count covers the same records the protocol's audit list shows the caller: a CA-scoped
/// auditor counts only the records of their CAs.
/// </summary>
public class ProtocolActivityModel
{
    /// <summary>The start of the period counted (UTC); records at or after it are counted.</summary>
    public DateTime Since { get; set; }

    /// <summary>The length of the period counted, in hours.</summary>
    public int Hours { get; set; }

    /// <summary>EST audit records in the period.</summary>
    public int Est { get; set; }

    /// <summary>SCEP audit records in the period.</summary>
    public int Scep { get; set; }

    /// <summary>CMP audit records in the period.</summary>
    public int Cmp { get; set; }

    /// <summary>ACME audit records in the period.</summary>
    public int Acme { get; set; }

    /// <summary>MSAE (Windows autoenrollment) audit records in the period.</summary>
    public int Msae { get; set; }
}
