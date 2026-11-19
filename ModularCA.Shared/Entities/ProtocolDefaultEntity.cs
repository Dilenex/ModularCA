using System.ComponentModel.DataAnnotations;

namespace ModularCA.Shared.Entities;

/// <summary>
/// What one protocol starts with on a CA created from now on: whether it is switched on, and
/// which certificate profile it issues under. A row with no space is the instance's default; a
/// row with a space is that space's, and replaces the instance's for a CA created in the space.
/// A CA that already exists is never changed by a row here: its own configuration is
/// <see cref="CaProtocolConfigEntity"/>.
/// </summary>
public class ProtocolDefaultEntity
{
    /// <summary>The row's id.</summary>
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The space the default belongs to; null for the instance's default.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>The space the default belongs to, when it has one.</summary>
    public virtual SpaceEntity? Space { get; set; }

    /// <summary>The protocol, upper case: <c>ACME</c>, <c>EST</c>, <c>SCEP</c>, <c>CMP</c>, <c>MSAE</c> or <c>OCSP</c>.</summary>
    [MaxLength(16)]
    public string Protocol { get; set; } = string.Empty;

    /// <summary>Whether the protocol is switched on for a new CA.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>
    /// The certificate profile the protocol issues under on a new CA; null leaves the choice to
    /// the built-in rule. A profile that is deleted leaves null behind.
    /// </summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>The certificate profile, when one is named.</summary>
    public virtual CertProfileEntity? CertProfile { get; set; }

    /// <summary>When the row was last written.</summary>
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}
