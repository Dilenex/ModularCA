namespace ModularCA.Shared.Models.Config;

/// <summary>
/// Request body for <c>PUT /api/v1/admin/config/backup</c>. Every member is nullable and
/// <c>null</c> means "not sent, leave it alone".
/// </summary>
/// <remarks>
/// The endpoint used to bind <see cref="BackupConfig"/>, so a body that left out
/// <c>verifyOnSchedule</c> got the property's default (true) and turned scheduled verification on.
/// </remarks>
public class BackupUpdateRequest
{
    /// <summary>Cron expression for the automatic backup schedule. An empty string is ignored.</summary>
    public string? Schedule { get; set; }

    /// <summary>Directory where backup archives are stored. An empty string is ignored.</summary>
    public string? OutputPath { get; set; }

    /// <summary>Maximum number of backup archives to retain. 0 or less is ignored.</summary>
    public int? RetentionCount { get; set; }

    /// <summary>Age in days after which a missing backup raises an alert. 0 or less is ignored.</summary>
    public int? MaxBackupAgeDays { get; set; }

    /// <summary>Whether the scheduler verifies backups on each cycle.</summary>
    public bool? VerifyOnSchedule { get; set; }

    /// <summary>How many of the newest archives each verification pass checks. 0 or less is ignored.</summary>
    public int? VerifyCount { get; set; }

    /// <summary>The fewest days an archive is kept whatever the retention count. 0 or less is ignored.</summary>
    public int? MinimumRetentionDays { get; set; }
}
