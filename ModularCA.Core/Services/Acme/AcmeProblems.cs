using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.Acme;

/// <summary>Why the order service refused a finalize, for the problem document the client is answered with.</summary>
public enum AcmeFinalizeRefusalKind
{
    /// <summary>The order, or one of its authorizations, has expired.</summary>
    OrderExpired,

    /// <summary>The order is not ready: pending, already processing, valid or invalid.</summary>
    OrderNotReady,

    /// <summary>The order was placed at another CA than the one finalizing it.</summary>
    OrderAtAnotherCa,

    /// <summary>The finalizing CA cannot be addressed by its label, so it finalizes nothing.</summary>
    CaNotAddressable,

    /// <summary>The CSR names something the order does not, or carries no public key.</summary>
    CsrNotForOrder,

    /// <summary>A CAA record does not authorize this CA for one of the order's names.</summary>
    CaaForbids,

    /// <summary>The CA's ACME request profile requires an approver, which ACME cannot wait for.</summary>
    ApprovalRequired,

    /// <summary>The enrollment pipeline refused the request; <see cref="AcmeFinalizeRefusalException.Reason"/> says why.</summary>
    Refused,

    /// <summary>The CA's configuration leaves nothing to issue from (a profile missing).</summary>
    ConfigurationFault,
}

/// <summary>
/// A finalize the order service refused, with the kind of refusal. Derived from
/// <see cref="InvalidOperationException"/>, which is what these refusals were before, so a caller
/// that does not tell them apart still catches them. The message is for the log and the ACME audit
/// tab; the client is answered by <see cref="AcmeProblems.ForFinalize"/>.
/// </summary>
public sealed class AcmeFinalizeRefusalException(AcmeFinalizeRefusalKind kind, string message, EnrollmentRefusalReason? reason = null)
    : InvalidOperationException(message)
{
    /// <summary>What kind of refusal this is.</summary>
    public AcmeFinalizeRefusalKind Kind { get; } = kind;

    /// <summary>For <see cref="AcmeFinalizeRefusalKind.Refused"/>, the pipeline's reason.</summary>
    public EnrollmentRefusalReason? Reason { get; } = reason;
}

/// <summary>
/// An RFC 8555 problem document for a refused ACME request: the HTTP status, the error type, a
/// fixed detail that names no profile, limit or internal identifier, and, for a finalize, whether
/// the order stays <c>ready</c> (the client may finalize it again with a corrected CSR) or becomes
/// <c>invalid</c> (nothing the client sends can make this order succeed).
/// </summary>
/// <param name="Status">The HTTP status.</param>
/// <param name="Type">The error type, <c>urn:ietf:params:acme:error:…</c>.</param>
/// <param name="Detail">What the client is told.</param>
/// <param name="OrderStaysReady">For a finalize, whether the order goes back to ready instead of invalid.</param>
/// <param name="Unclassified">
/// True when the table does not know the refusal: logged as an error and audited as a failure,
/// not as a refusal.
/// </param>
public sealed record AcmeProblem(int Status, string Type, string Detail, bool OrderStaysReady, bool Unclassified = false);

/// <summary>
/// Which problem document each refusal of an ACME request is answered with. One table for the
/// controller, which renders it, and the order service, which leaves the order ready or invalid by
/// it, so the answer and the order's state cannot disagree.
/// </summary>
/// <remarks>
/// <para>
/// A refusal the client can correct in its CSR (an unreadable CSR, a name or key the order or the
/// policy does not take, a name the CA's request profile will not put in a certificate, which the
/// client may leave out since a CSR may carry fewer of the order's names) leaves the order
/// <c>ready</c>. A refusal no CSR can correct (the order's own validity dates, the CA's state or
/// configuration, CAA, an approval gate) leaves it <c>invalid</c>, and the client places a new
/// order. A refusal of the order's state answers <c>orderNotReady</c> and changes nothing.
/// </para>
/// <para>
/// <c>serverInternal</c> (500) is for a fault of this server only: a CA configuration that leaves
/// nothing to issue from, a record that is gone, a CA key the signer does not hold. Anything not
/// recognized here is answered as before: 403 <c>orderNotReady</c>, the order invalid.
/// </para>
/// </remarks>
public static class AcmeProblems
{
    private const string Prefix = "urn:ietf:params:acme:error:";

    /// <summary>The request message was malformed.</summary>
    public const string Malformed = Prefix + "malformed";

    /// <summary>The CSR is unacceptable.</summary>
    public const string BadCsr = Prefix + "badCSR";

    /// <summary>The JWS or CSR's public key is not one the server accepts.</summary>
    public const string BadPublicKey = Prefix + "badPublicKey";

    /// <summary>The CSR's signature algorithm is not one the server accepts.</summary>
    public const string BadSignatureAlgorithm = Prefix + "badSignatureAlgorithm";

    /// <summary>The server will not issue a certificate for the identifier.</summary>
    public const string RejectedIdentifier = Prefix + "rejectedIdentifier";

    /// <summary>The client lacks authorization for the action.</summary>
    public const string Unauthorized = Prefix + "unauthorized";

    /// <summary>The order is not ready to be finalized.</summary>
    public const string OrderNotReady = Prefix + "orderNotReady";

    /// <summary>The server experienced an internal error.</summary>
    public const string ServerInternal = Prefix + "serverInternal";

    private static AcmeProblem Ready(int status, string type, string detail) => new(status, type, detail, true);
    private static AcmeProblem Invalid(int status, string type, string detail) => new(status, type, detail, false);

    private static readonly AcmeProblem CaCannotIssue = Invalid(403, Unauthorized, "This CA cannot issue this certificate now.");
    private static readonly AcmeProblem ServerFault = Invalid(500, ServerInternal, "The CA could not process the order. Try again later or contact the CA's operator.");
    private static readonly AcmeProblem Unrecognized = new(403, OrderNotReady, "Order cannot be finalized in its current state.", false, Unclassified: true);

    /// <summary>
    /// A validity window issuance refuses: the order's <c>notBefore</c> and <c>notAfter</c> (or the
    /// default when it names none) are outside what the CA issues. At newOrder the order is not
    /// created; at finalize it is invalid, since the dates are the order's and no CSR changes them.
    /// </summary>
    public static AcmeProblem Validity { get; } = Invalid(400, Malformed,
        "The certificate's validity period (the order's notBefore and notAfter, or the default when it names none) is outside what this CA issues.");

    /// <summary>
    /// A CSR for a key revoked as compromised under any CA of the instance: <c>badPublicKey</c>,
    /// the order left ready for a CSR with a new key. It names no certificate and no holder.
    /// </summary>
    public static AcmeProblem KeyCompromised { get; } = Ready(400, BadPublicKey,
        "The CSR's public key belongs to a certificate that was revoked because its key was compromised. Generate a new key pair and send a new CSR.");

    /// <summary>The problem document a finalize refusal is answered with; see the class remarks.</summary>
    /// <param name="refusal">What the order service, the pipeline or issuance threw.</param>
    public static AcmeProblem ForFinalize(Exception refusal) => refusal switch
    {
        AcmeFinalizeRefusalException acme => ForOrderService(acme),
        CertificatePolicyViolationException policy => ForPolicyRefusal(policy),
        RequestValidationException validity when ErrorCodes.IsValidityRefusal(validity.Code) => Validity,
        InvalidRequestException compromised when compromised.Code == ErrorCodes.KeyRevokedForCompromise => KeyCompromised,
        InvalidRequestException csr when csr.Code == ErrorCodes.CsrKeyCannotSign => Ready(400, BadCsr,
            "The CSR asks to certify an ML-KEM key, which cannot sign; ACME certifies signature keys only."),
        InvalidRequestException => Ready(400, BadCsr,
            "The CSR could not be read, is not signed by the key it asks to have certified, or carries a name that cannot be read."),
        ProfileValidationException key when key.Parameter.Contains("Signature", StringComparison.OrdinalIgnoreCase) => Ready(400, BadSignatureAlgorithm,
            "The CSR is signed with an algorithm this CA does not accept for this certificate."),
        ProfileValidationException => Ready(400, BadPublicKey,
            "The CSR's public key is not one this CA accepts for this certificate."),
        ResourceConflictException quota when quota.Code == ErrorCodes.QuotaExceeded => Invalid(403, Unauthorized,
            "This CA has issued as many certificates as it may; it issues no more now."),
        ConfigurationValidationException config when config.Code == ErrorCodes.IssuingCaKeyUnavailable => ServerFault,
        ConfigurationValidationException => CaCannotIssue,
        ResourceNotFoundException => ServerFault,
        LicensingException => CaCannotIssue,
        RequestValidationException => CaCannotIssue,
        _ => Unrecognized,
    };

    /// <summary>
    /// A certificate-policy refusal: PQC Only's key refusal is <c>badPublicKey</c> naming the keys
    /// the CA takes, its chain refusal (the CA issues nothing in the mode) <c>unauthorized</c> with
    /// 403 and the order invalid; a name outside the CA's name constraints <c>rejectedIdentifier</c>;
    /// any other refusal of the subject key <c>badPublicKey</c>, a subject that is more than one
    /// common name <c>badCSR</c> saying so, and a forbidden or sunset algorithm or missing SANs
    /// <c>badCSR</c>: those leave the order ready for a corrected CSR. Any other policy refusal (a
    /// profile's key usages or extended key usages) is the CA's: 403 <c>unauthorized</c>, the order
    /// invalid.
    /// </summary>
    /// <param name="refusal">The refusal.</param>
    public static AcmeProblem ForPolicyRefusal(CertificatePolicyViolationException refusal)
    {
        if (refusal.Code == ErrorCodes.PqcOnlyKeyNotPostQuantum)
            return Ready(400, BadPublicKey,
                "This CA issues only post-quantum certificates (PQC Only), and the CSR's public key is not post-quantum. "
                + "Send a CSR for an ML-DSA, SLH-DSA or Composite ML-DSA key.");
        if (refusal.Code == ErrorCodes.PqcOnlyChainNotPostQuantum)
            return Invalid(403, Unauthorized,
                "This CA does not issue certificates now: its scope is PQC Only and the CA or a CA above it is not post-quantum. "
                + "Use another CA's ACME directory.");
        if (refusal.Code == ErrorCodes.NameConstraintViolation)
            return Ready(400, RejectedIdentifier,
                "A name the CSR asks for is outside the names this CA may certify; leave it out or use another CA.");
        if (refusal.Violations.Any(v => v.StartsWith($"[{AcmeOrderService.CsrSubjectRuleName}]", StringComparison.Ordinal)))
            return Ready(400, BadCsr,
                "The CSR's subject must be empty or a single common name; send the names to certify as DNS subject alternative names.");
        if (RefusesSubjectKey(refusal))
            return Ready(400, BadPublicKey,
                $"The CSR's public key is not permitted by the key policy. Allowed: {KeyAlgorithmPolicy.AllowedPublicKeysText}.");
        // Only a refusal of something the CSR carries (its algorithms, its names) is one a corrected
        // CSR can get past. Any other (a profile's key usages, say) is the CA's, and the order is
        // invalid.
        return refusal.Violations.Count > 0 && refusal.Violations.All(v => CsrCorrectableRules.Any(rule => v.StartsWith($"[{rule}]", StringComparison.Ordinal)))
            ? Ready(400, BadCsr, "The CSR is not permitted by the certificate policy.")
            : CaCannotIssue;
    }

    /// <summary>The certificate-policy rules about what the CSR itself carries, which a corrected CSR can satisfy.</summary>
    private static readonly string[] CsrCorrectableRules = ["ForbiddenAlgorithm", "AlgorithmSunset", "RequireSans"];

    /// <summary>
    /// Whether a certificate-policy refusal is of the subject key: PQC Only's key refusal, the
    /// key policy, or the minimum RSA size.
    /// </summary>
    /// <param name="refusal">The refusal.</param>
    public static bool RefusesSubjectKey(CertificatePolicyViolationException refusal)
        => refusal.Code == ErrorCodes.PqcOnlyKeyNotPostQuantum
            || refusal.Violations.Any(v =>
                v.StartsWith($"[{KeyAlgorithmPolicy.RuleName}]", StringComparison.Ordinal)
                || v.StartsWith("[MinRsaKeySize]", StringComparison.Ordinal));

    private static AcmeProblem ForOrderService(AcmeFinalizeRefusalException refusal) => refusal.Kind switch
    {
        AcmeFinalizeRefusalKind.OrderExpired => Invalid(403, OrderNotReady, "The order has expired; place a new order."),
        AcmeFinalizeRefusalKind.OrderNotReady => Invalid(403, OrderNotReady, "Order cannot be finalized in its current state."),
        AcmeFinalizeRefusalKind.OrderAtAnotherCa => Invalid(403, Unauthorized, "The order was not placed at this CA and is not finalized here."),
        AcmeFinalizeRefusalKind.CaNotAddressable => Invalid(403, Unauthorized, "This CA does not finalize orders now."),
        AcmeFinalizeRefusalKind.CsrNotForOrder => Ready(400, BadCsr,
            "The CSR must name only DNS names the order carries, with a common name, if any, that is one of them."),
        AcmeFinalizeRefusalKind.CaaForbids => Invalid(400, RejectedIdentifier,
            "A CAA record does not authorize this CA to issue for one of the order's names."),
        AcmeFinalizeRefusalKind.ApprovalRequired => Invalid(403, Unauthorized,
            "This CA requires an approver for this certificate, which an ACME order cannot wait for."),
        AcmeFinalizeRefusalKind.ConfigurationFault => ServerFault,
        AcmeFinalizeRefusalKind.Refused => refusal.Reason switch
        {
            EnrollmentRefusalReason.NameRejectedByProfile or EnrollmentRefusalReason.NameNotAuthorizedForCaller => Ready(400, RejectedIdentifier,
                "The CA will not issue a certificate with a name or subject the CSR asks for; leave it out or use another CA."),
            EnrollmentRefusalReason.KeyRejectedByProfile => Ready(400, BadPublicKey,
                "The CSR's public key is not one this CA accepts for this certificate."),
            EnrollmentRefusalReason.KeyCompromised => KeyCompromised,
            EnrollmentRefusalReason.MalformedRequest or EnrollmentRefusalReason.ProofOfPossessionInvalid => Ready(400, BadCsr,
                "The CSR could not be read, or is not signed by the key it asks to have certified."),
            _ => CaCannotIssue,
        },
        _ => Unrecognized,
    };
}
