namespace ModularCA.Shared.Models.CertificateTemplates;

/// <summary>
/// Request model for creating a new certificate template that bundles
/// a CA, signing profile, cert profile, and optional request profile.
/// </summary>
public class CreateCertificateTemplateRequest
{
    /// <summary>
    /// Unique human-readable name for the template (max 100 characters).
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Optional description explaining the purpose of this template.
    /// </summary>
    public string? Description { get; set; }

    /// <summary>
    /// The Certificate Authority that will issue certificates using this template.
    /// </summary>
    public Guid CaId { get; set; }

    /// <summary>
    /// Optional request profile controlling subject/SAN validation and approval behavior.
    /// </summary>
    public Guid? RequestProfileId { get; set; }

    /// <summary>
    /// The certificate profile defining key usage, extensions, and certificate content.
    /// </summary>
    public Guid CertProfileId { get; set; }

    /// <summary>
    /// The signing profile defining algorithm and validity period.
    /// </summary>
    public Guid SigningProfileId { get; set; }

    /// <summary>
    /// Whether this template is active and available for enrollment. Defaults to true.
    /// </summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>
    /// No longer read as a switch: since 0.4.7 every enabled template is offered to Windows
    /// clients. Left out, null or true is accepted and changes nothing; false on an enabled
    /// template is refused (400, <c>MCA-CFG-038</c>) rather than silently offering a template the
    /// caller asked to keep from Windows. Send <see cref="IsEnabled"/> false instead.
    /// </summary>
    public bool? OfferToWindows { get; set; }

    /// <summary>
    /// The OID to offer the template under. Leave blank to have one generated, or on an update to
    /// keep the one it has; set it to keep the OID of a template migrated from Active Directory
    /// Certificate Services. A changed OID is a new template to every Windows client.
    /// </summary>
    public string? MsaeTemplateOid { get; set; }

    /// <summary>
    /// Major version reported to Windows clients; a higher one makes every holder enroll again.
    /// Null keeps the stored one (100 for a new template); an update may raise it, not lower it.
    /// </summary>
    public int? MsaeMajorVersion { get; set; }

    /// <summary>
    /// Minor version reported to Windows clients, read on create only (default 0). An update
    /// raises it by one whenever what the template issues changes, and resets it when the major
    /// version rises.
    /// </summary>
    public int? MsaeMinorVersion { get; set; }

    /// <summary>True for a computer template, false for a user template.</summary>
    public bool MsaeMachineType { get; set; } = true;
}
