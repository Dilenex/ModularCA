using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One step the control role ran once after a migration, outside a transaction, where a
/// migration cannot run it (see <c>PostMigrationSteps</c>). A row means the step completed; a
/// step with no row is tried again at the next start.
/// </summary>
[Table("PostMigrationSteps")]
public class PostMigrationStepEntity
{
    /// <summary>The step's fixed name.</summary>
    [Key]
    [MaxLength(100)]
    public string Name { get; set; } = string.Empty;

    /// <summary>When the step completed, or when the migration found it had nothing to do.</summary>
    public DateTime CompletedAt { get; set; } = DateTime.UtcNow;
}
