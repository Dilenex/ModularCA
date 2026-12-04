using Microsoft.Extensions.Logging;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Evaluates system-wide certificate policy rules at issuance time.
    /// Checks key size, forbidden algorithms, SAN requirements and algorithm sunset rules as
    /// configured in <see cref="CertPolicyConfig"/>. The algorithm rules look at the
    /// certificate's own key and the signature on its request, never at the issuing CA's key,
    /// and may be scoped to CA or to end-entity certificates
    /// (<see cref="AlgorithmPolicyEvaluation"/>).
    /// </summary>
    public class CertPolicyService : ICertPolicyService
    {
        private readonly CertPolicyConfig _config;
        private readonly ILogger<CertPolicyService> _logger;

        /// <summary>
        /// Initializes a new instance of <see cref="CertPolicyService"/>.
        /// </summary>
        /// <param name="systemConfig">The system configuration containing certificate policy settings.</param>
        /// <param name="logger">Logger instance for recording policy evaluation results.</param>
        public CertPolicyService(SystemConfig systemConfig, ILogger<CertPolicyService> logger)
        {
            _config = systemConfig.CertPolicy;
            _logger = logger;
        }

        /// <summary>
        /// Evaluates all configured certificate policy rules against the given issuance context.
        /// Returns a list of violations. Error-level violations block issuance; Warning-level
        /// violations are logged but allowed.
        /// </summary>
        /// <param name="context">The certificate issuance context containing key, algorithm, validity, and SAN information.</param>
        /// <returns>A list of policy violations, possibly empty if all rules pass.</returns>
        public List<PolicyViolation> Evaluate(CertificateIssuanceContext context)
        {
            var violations = new List<PolicyViolation>();

            if (!_config.Enabled)
                return violations;

            var algorithmFindings = AlgorithmPolicyEvaluation.Evaluate(_config, context.KeyAlgorithm, context.KeySize,
                context.SignatureAlgorithm, context.IsCaCertificate, DateTime.UtcNow,
                rule => _logger.LogWarning("Invalid algorithm sunset rule: \"{Rule}\". Expected \"[CA:|EndEntity:]AlgorithmSpec:YYYY-MM-DD\".", rule));

            CheckMinRsaKeySize(context, violations);
            AddAlgorithmFindings(algorithmFindings.Where(f => f.Rule == "ForbiddenAlgorithm"), violations);
            CheckRequireSans(context, violations);
            AddAlgorithmFindings(algorithmFindings.Where(f => f.Rule != "ForbiddenAlgorithm"), violations);

            return violations;
        }

        /// <summary>
        /// Checks whether the RSA key size meets the minimum configured requirement.
        /// Applies when the key algorithm is RSA and the key size is a numeric value, and to the
        /// RSA half of a Composite ML-DSA key, whose size the algorithm's name fixes.
        /// </summary>
        private void CheckMinRsaKeySize(CertificateIssuanceContext context, List<PolicyViolation> violations)
        {
            if (KeyAlgorithmPolicy.CompositeRsaHalfBits(context.KeyAlgorithm) is int rsaHalf)
            {
                if (rsaHalf < _config.MinRsaKeySize)
                {
                    violations.Add(new PolicyViolation
                    {
                        Rule = "MinRsaKeySize",
                        Severity = "Error",
                        Message = $"The RSA half of {context.KeyAlgorithm} is {rsaHalf} bits, below the minimum required {_config.MinRsaKeySize} bits."
                    });
                }
                return;
            }

            if (!string.Equals(context.KeyAlgorithm, "RSA", StringComparison.OrdinalIgnoreCase))
                return;

            if (int.TryParse(context.KeySize, out var keyBits) && keyBits < _config.MinRsaKeySize)
            {
                violations.Add(new PolicyViolation
                {
                    Rule = "MinRsaKeySize",
                    Severity = "Error",
                    Message = $"RSA key size {keyBits} bits is below the minimum required {_config.MinRsaKeySize} bits."
                });
            }
        }

        /// <summary>
        /// Adds the findings of the forbidden-algorithm list and the sunset rules
        /// (<see cref="AlgorithmPolicyEvaluation.Evaluate"/>) as violations: a refusal as an
        /// error, the warning in the 90 days before a sunset as a warning.
        /// </summary>
        private static void AddAlgorithmFindings(IEnumerable<AlgorithmPolicyFinding> findings, List<PolicyViolation> violations)
        {
            foreach (var finding in findings)
            {
                violations.Add(new PolicyViolation
                {
                    Rule = finding.Rule,
                    Severity = finding.Blocks ? "Error" : "Warning",
                    Message = finding.Message,
                });
            }
        }

        /// <summary>
        /// Checks whether Subject Alternative Names are present when required by policy.
        /// </summary>
        private void CheckRequireSans(CertificateIssuanceContext context, List<PolicyViolation> violations)
        {
            if (!_config.RequireSans)
                return;

            if (context.SubjectAlternativeNames == null || context.SubjectAlternativeNames.Count == 0)
            {
                violations.Add(new PolicyViolation
                {
                    Rule = "RequireSans",
                    Severity = "Warning",
                    Message = "Certificate has no Subject Alternative Names. SANs are recommended by policy."
                });
            }
        }
    }
}
