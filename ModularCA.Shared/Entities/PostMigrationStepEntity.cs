using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace ModularCA.Shared.Entities;

/// <summary>
/// One step the control role runs once after a migration, outside a transaction, where a
/// migration cannot run it (see <c>PostMigrationSteps</c>). A row with <see cref="CompletedAt"/>
/// set means the step completed. A row without it records attempts that failed: a start does not
/// try the step again, and <c>--run-maintenance</c> runs it. A step with no row has not been tried.
/// </summary>
[Table("PostMigrationSteps")]
public class PostMigrationStepEntity
{
    /// <summary>The step's fixed name.</summary>
    [Key]
    [MaxLength(100)]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// When the step completed, or when the migration found it had nothing to do; null while it is
    /// outstanding after a failed attempt.
    /// </summary>
    public DateTime? CompletedAt { get; set; }

    /// <summary>How many times a start or <c>--run-maintenance</c> ran the step, whether it completed or not.</summary>
    public int Attempts { get; set; }

    /// <summary>When the step was last run, or null when no run was recorded.</summary>
    public DateTime? LastAttemptAt { get; set; }

    /// <summary>Why the last run did not complete, or null when it did or none failed.</summary>
    [MaxLength(1000)]
    public string? LastFailure { get; set; }
}
