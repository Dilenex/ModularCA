using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Every refusal finalize can raise is answered with the RFC 8555 problem type that fits it, a
/// fixed detail that names no profile, limit or internal id, and the order left ready where a
/// corrected CSR may succeed or invalid where nothing can. Before, every refusal that was not a
/// certificate-policy, CSR or validity refusal was 403 <c>orderNotReady</c>, the order invalid.
/// </summary>
public class AcmeProblemTableTests
{
    private const string Internal = "Secret-Profile P90D 9f1c";

    public static TheoryData<string, int, string, bool> Table() => new()
    {
        { "order-expired", 403, "orderNotReady", false },
        { "order-not-ready", 403, "orderNotReady", false },
        { "order-at-another-ca", 403, "unauthorized", false },
        { "ca-not-addressable", 403, "unauthorized", false },
        { "csr-not-for-order", 400, "badCSR", true },
        { "caa", 400, "rejectedIdentifier", false },
        { "approval", 403, "unauthorized", false },
        { "configuration-fault", 500, "serverInternal", false },
        { "refused-name", 400, "rejectedIdentifier", true },
        { "refused-key", 400, "badPublicKey", true },
        { "refused-malformed", 400, "badCSR", true },
        { "refused-protocol-off", 403, "unauthorized", false },
        { "validity", 400, "malformed", false },
        { "window-unusable", 400, "malformed", false },
        { "csr-unreadable", 400, "badCSR", true },
        { "csr-ml-kem", 400, "badCSR", true },
        { "profile-key", 400, "badPublicKey", true },
        { "profile-signature", 400, "badSignatureAlgorithm", true },
        { "policy-key", 400, "badPublicKey", true },
        { "policy-other", 400, "badCSR", true },
        { "policy-sans", 400, "badCSR", true },
        { "policy-key-usage", 403, "unauthorized", false },
        { "policy-unlisted", 403, "unauthorized", false },
        { "policy-name-constraints", 400, "rejectedIdentifier", true },
        { "policy-pqc-chain", 403, "unauthorized", false },
        { "quota", 403, "unauthorized", false },
        { "ca-revoked", 403, "unauthorized", false },
        { "ca-key-unavailable", 500, "serverInternal", false },
        { "profile-gone", 500, "serverInternal", false },
        { "unrecognized", 403, "orderNotReady", false },
    };

    private static Exception Refusal(string kind) => kind switch
    {
        "order-expired" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderExpired, Internal),
        "order-not-ready" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderNotReady, Internal),
        "order-at-another-ca" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.OrderAtAnotherCa, Internal),
        "ca-not-addressable" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CaNotAddressable, Internal),
        "csr-not-for-order" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CsrNotForOrder, Internal),
        "caa" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.CaaForbids, Internal),
        "approval" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.ApprovalRequired, Internal),
        "configuration-fault" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.ConfigurationFault, Internal),
        "refused-name" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused, Internal, EnrollmentRefusalReason.NameRejectedByProfile),
        "refused-key" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused, Internal, EnrollmentRefusalReason.KeyRejectedByProfile),
        "refused-malformed" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused, Internal, EnrollmentRefusalReason.MalformedRequest),
        "refused-protocol-off" => new AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind.Refused, Internal, EnrollmentRefusalReason.ProtocolDisabledOnCa),
        "validity" => new ConfigurationValidationException(Internal, ErrorCodes.ValidityExceedsProfileMaximum),
        "window-unusable" => new InvalidRequestException(Internal, ErrorCodes.ValidityWindowUnusable),
        "csr-unreadable" => new InvalidRequestException(Internal, ErrorCodes.CsrUnreadable),
        "csr-ml-kem" => new InvalidRequestException(Internal, ErrorCodes.CsrKeyCannotSign),
        "profile-key" => new ProfileValidationException("Key algorithm", "RSA-1024", ["ECDSA"], "certificate profile Secret-Profile"),
        "profile-signature" => new ProfileValidationException("Signature algorithm", "SHA1withRSA", ["SHA256withRSA"], "signing profile Secret-Profile"),
        "policy-key" => new CertificatePolicyViolationException(["[KeyAlgorithmPolicy] The subject key (RSA 1024) " + Internal]),
        "policy-other" => new CertificatePolicyViolationException(["[ForbiddenAlgorithm] " + Internal]),
        "policy-sans" => new CertificatePolicyViolationException(["[RequireSans] " + Internal]),
        "policy-key-usage" => new CertificatePolicyViolationException(["[KeyUsage] " + Internal]),
        "policy-unlisted" => new CertificatePolicyViolationException(["[ForbiddenAlgorithm] x", "[ExtendedKeyUsage] " + Internal]),
        "policy-name-constraints" => new CertificatePolicyViolationException(["[NameConstraints] " + Internal], ErrorCodes.NameConstraintViolation),
        "policy-pqc-chain" => new CertificatePolicyViolationException([Internal], ErrorCodes.PqcOnlyChainNotPostQuantum),
        "quota" => new ResourceConflictException(Internal, ErrorCodes.QuotaExceeded),
        "ca-revoked" => new ConfigurationValidationException(Internal, ErrorCodes.IssuingCaRevoked),
        "ca-key-unavailable" => new ConfigurationValidationException(Internal, ErrorCodes.IssuingCaKeyUnavailable),
        "profile-gone" => new ResourceNotFoundException("Certificate profile", Internal),
        _ => new InvalidOperationException(Internal),
    };

    [Theory]
    [MemberData(nameof(Table))]
    public void Each_finalize_refusal_has_its_problem_type_status_and_order_state(string kind, int status, string type, bool staysReady)
    {
        var problem = AcmeProblems.ForFinalize(Refusal(kind));

        Assert.Equal(status, problem.Status);
        Assert.Equal("urn:ietf:params:acme:error:" + type, problem.Type);
        Assert.Equal(staysReady, problem.OrderStaysReady);
        Assert.False(string.IsNullOrWhiteSpace(problem.Detail));
        foreach (var word in Internal.Split(' '))
            Assert.DoesNotContain(word, problem.Detail);
        Assert.Equal(kind == "unrecognized", problem.Unclassified);
    }

    [Fact]
    public void A_refusal_of_the_orders_dates_at_new_order_is_the_same_problem_as_at_finalize()
    {
        Assert.Equal(AcmeProblems.Validity, AcmeProblems.ForFinalize(new ConfigurationValidationException(Internal, ErrorCodes.ValidityBelowProfileMinimum)));
        Assert.Equal((400, "urn:ietf:params:acme:error:malformed"), (AcmeProblems.Validity.Status, AcmeProblems.Validity.Type));
    }
}
