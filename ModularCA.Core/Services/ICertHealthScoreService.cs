namespace ModularCA.Core.Services;

/// <summary>
/// Calculates a health score (0-100) for certificates based on key strength,
/// algorithm safety, validity period, revocation status, and vulnerability findings.
/// </summary>
public interface ICertHealthScoreService
{
    /// <summary>
    /// Calculates the health score for a single certificate identified by its primary key.
    /// </summary>
    /// <param name="certificateId">The unique identifier of the certificate.</param>
    /// <returns>A <see cref="CertHealthScore"/> containing the numeric score, letter grade, and contributing factors.</returns>
    Task<CertHealthScore> CalculateScoreAsync(Guid certificateId);

    /// <summary>
    /// Calculates health scores for multiple certificates in a single batch.
    /// </summary>
    /// <param name="certificateIds">The list of certificate identifiers to evaluate.</param>
    /// <returns>A list of <see cref="CertHealthScore"/> results, one per certificate.</returns>
    Task<List<CertHealthScore>> CalculateBulkScoresAsync(List<Guid> certificateIds);
}

/// <summary>
/// Represents the overall health assessment of a single certificate.
/// </summary>
public class CertHealthScore
{
    /// <summary>The certificate this score applies to.</summary>
    public Guid CertificateId { get; set; }

    /// <summary>Numeric health score from 0 (worst) to 100 (best).</summary>
    public int Score { get; set; }

    /// <summary>
    /// Letter grade derived from the score: A (90-100), B (80-89), C (70-79), D (60-69), F (&lt;60).
    /// Empty when <see cref="Graded"/> is false.
    /// </summary>
    public string Grade { get; set; } = string.Empty;

    /// <summary>
    /// False for a revoked certificate: the grade describes certificates in use, so a revoked one has
    /// no grade and is left out of every summary. Its score and factors are still reported.
    /// </summary>
    public bool Graded { get; set; } = true;

    /// <summary>Individual factors that contributed to point deductions.</summary>
    public List<CertHealthFactor> Factors { get; set; } = new();
}

/// <summary>
/// A single factor that reduced a certificate's health score.
/// </summary>
public class CertHealthFactor
{
    /// <summary>Short name of the factor (e.g. "WeakRsaKey", "Sha1Signature").</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Number of points deducted for this factor (always positive).</summary>
    public int Points { get; set; }

    /// <summary>Human-readable explanation of the issue.</summary>
    public string Description { get; set; } = string.Empty;

    /// <summary>Severity level: Critical, Warning, or Info.</summary>
    public string Severity { get; set; } = string.Empty;
}

/// <summary>
/// The health of a set of certificates: the average score and the grade counts of the graded ones.
/// A revoked certificate is not graded (<see cref="CertHealthScore.Graded"/>) and is counted only in
/// <see cref="NotGraded"/>. An expired certificate is graded.
/// </summary>
public class CertHealthSummary
{
    /// <summary>Graded certificates.</summary>
    public int Total { get; set; }

    /// <summary>Certificates left out because they are not graded (revoked).</summary>
    public int NotGraded { get; set; }

    /// <summary>Average score of the graded certificates, to one decimal; 0 when none is graded.</summary>
    public double AverageScore { get; set; }

    /// <summary>Graded certificates by grade.</summary>
    public CertGradeDistribution Distribution { get; set; } = new();

    /// <summary>Summarizes <paramref name="scores"/>, leaving out those not graded.</summary>
    /// <param name="scores">One score per certificate.</param>
    /// <returns>The summary.</returns>
    public static CertHealthSummary Of(IEnumerable<CertHealthScore> scores)
    {
        var all = scores.ToList();
        var graded = all.Where(s => s.Graded).ToList();
        return new CertHealthSummary
        {
            Total = graded.Count,
            NotGraded = all.Count - graded.Count,
            AverageScore = graded.Count > 0 ? Math.Round(graded.Average(s => s.Score), 1, MidpointRounding.AwayFromZero) : 0,
            Distribution = new CertGradeDistribution
            {
                A = graded.Count(s => s.Grade == "A"),
                B = graded.Count(s => s.Grade == "B"),
                C = graded.Count(s => s.Grade == "C"),
                D = graded.Count(s => s.Grade == "D"),
                F = graded.Count(s => s.Grade == "F"),
            },
        };
    }
}

/// <summary>Counts of graded certificates by grade.</summary>
public class CertGradeDistribution
{
    /// <summary>Grade A (90-100).</summary>
    public int A { get; set; }

    /// <summary>Grade B (80-89).</summary>
    public int B { get; set; }

    /// <summary>Grade C (70-79).</summary>
    public int C { get; set; }

    /// <summary>Grade D (60-69).</summary>
    public int D { get; set; }

    /// <summary>Grade F (below 60).</summary>
    public int F { get; set; }
}
