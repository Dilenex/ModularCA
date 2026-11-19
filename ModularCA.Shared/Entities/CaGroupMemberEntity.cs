using System.ComponentModel.DataAnnotations;

namespace ModularCA.Shared.Entities;

/// <summary>
/// Represents a user's membership in a CA authorization group.
/// </summary>
public class CaGroupMemberEntity
{
    /// <summary>Primary key.</summary>
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The group this membership belongs to.</summary>
    public Guid GroupId { get; set; }

    /// <summary>The user who is a member of the group.</summary>
    public Guid UserId { get; set; }

    /// <summary>Timestamp when the user was added to the group.</summary>
    public DateTime AddedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// The user who added this member, if known. Null for a membership LDAP group sync wrote, and
    /// for one written with no acting user (the bootstrap). It records who, not how: what LDAP
    /// group sync may remove is decided by <see cref="Origin"/>, not by this.
    /// </summary>
    public Guid? AddedByUserId { get; set; }

    /// <summary>
    /// What wrote this membership, when that is recorded: <see cref="CaGroupMemberOrigin.LdapSync"/>
    /// for one LDAP group sync wrote, null for every other (an administrator's add, account
    /// creation, a ceremony, the bootstrap). LDAP group sync removes only memberships with the
    /// <see cref="CaGroupMemberOrigin.LdapSync"/> origin, so a null origin is always kept. No
    /// endpoint returns it.
    /// </summary>
    [MaxLength(CaGroupMemberOrigin.MaxLength)]
    public string? Origin { get; set; }

    // Navigation

    /// <summary>The group this membership belongs to.</summary>
    public virtual CaGroupEntity Group { get; set; } = null!;

    /// <summary>The user who is a member.</summary>
    public virtual UserEntity User { get; set; } = null!;
}

/// <summary>The values of <see cref="CaGroupMemberEntity.Origin"/>.</summary>
public static class CaGroupMemberOrigin
{
    /// <summary>The longest value the <c>CaGroupMembers.Origin</c> column holds.</summary>
    public const int MaxLength = 32;

    /// <summary>
    /// Written by LDAP group sync from the directory's groups: the only memberships sync removes.
    /// The <c>GroupMemberOrigin</c> migration, which added the column, writes the same text.
    /// </summary>
    public const string LdapSync = "ldap-sync";
}
