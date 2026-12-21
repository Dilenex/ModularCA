using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Errors;

namespace ModularCA.API.Middleware;

/// <summary>
/// Translates <see cref="RequestValidationException"/> into a 4xx
/// <c>application/problem+json</c> response, so a request the profile or the certificate policy
/// does not permit gets a clean, actionable error instead of a 500 with a stack trace.
/// </summary>
/// <remarks>
/// Mirrors <see cref="ConcurrencyConflictMiddleware"/> and <see cref="AuditFailClosedMiddleware"/>:
/// catches the single exception family it owns and re-throws everything else. A middleware
/// rather than a per-controller catch because issuance reaches these checks from several entry
/// points (admin issue, admin issue-with-key, admin upload, user upload, the enrollment
/// protocols) and all of them want the same answer.
/// <para>
/// Deriving a new exception from <see cref="RequestValidationException"/> is all that is needed
/// to have it reported correctly here.
/// </para>
/// </remarks>
public sealed class RequestValidationMiddleware(
    RequestDelegate next,
    ILogger<RequestValidationMiddleware> logger)
{
    /// <summary>
    /// Invokes the pipeline and converts a propagated <see cref="RequestValidationException"/>
    /// into an RFC 7807 problem-details response carrying the exception's own status. A
    /// <see cref="CeremonyQuorumUnreachableException"/> gets the body
    /// <see cref="ModularCA.API.Services.CeremonyRefusalResponse"/> builds. The signer's PQC Only
    /// refusal (<see cref="ModularCA.Shared.Signing.SigningRefusalReason.PqcOnly"/>) is answered as
    /// the certificate-policy refusal <see cref="ModularCA.Core.Services.PqcOnly.PqcOnlySignerRefusal"/>
    /// makes of it: 400, <c>MCA-POL-002</c>. The signer's refusal to issue for a CA out of service
    /// (<see cref="ModularCA.Shared.Signing.CaNotIssuingRefusal"/>) is answered as the node's own
    /// refusal of a disabled issuing CA: <c>IssuingCaDisabled</c>, with one fixed sentence; the signer's
    /// own words, which may name a CA the caller cannot see, are logged. A revocation the signer's journal did not record
    /// (<see cref="RevocationNotJournaledException"/>) is answered 503 with a Retry-After, its code
    /// and <c>mayReappear</c>. Every other signer refusal propagates as before.
    /// </summary>
    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context);
        }
        catch (ModularCA.Shared.Modes.InstanceModeException ex) when (!context.Response.HasStarted)
        {
            // The instance's mode refused below the request filter (the CRL signer, a key
            // operation). Same answer as the filter gives: 503, the mode, and what still works.
            logger.LogInformation(
                "Request refused by the instance's mode on {Method} {Path}: {Message}",
                context.Request.Method, context.Request.Path, ex.Message);
            context.Response.Clear();
            context.Response.StatusCode = ex.Status;
            context.Response.Headers.RetryAfter = "60";
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(new
            {
                type = "about:blank",
                title = ex.Title,
                status = ex.Status,
                detail = ex.Message,
                error = ex.Message,
                code = ex.Code,
                mode = ModularCA.Shared.Modes.InstanceModeGate.NameOf(ex.Mode),
                remediation = ex.Remediation,
                correlationId = context.Items.TryGetValue("CorrelationId", out var modeCid) && modeCid is string modeCorrelation
                    ? modeCorrelation
                    : context.TraceIdentifier,
            }));
        }
        catch (RevocationNotJournaledException ex) when (!context.Response.HasStarted)
        {
            // A requested revocation, hold or release the signer's journal did not record: nothing
            // was changed, and the same request succeeds once the journal records again.
            logger.LogWarning(
                "Revocation refused on {Method} {Path}: the signer's journal did not record it ({Message})",
                context.Request.Method, context.Request.Path, ex.Message);
            context.Response.Clear();
            context.Response.StatusCode = ex.Status;
            context.Response.Headers.RetryAfter = "30";
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(new
            {
                type = "about:blank",
                title = ex.Title,
                status = ex.Status,
                detail = ex.Message,
                error = ex.Message,
                code = ex.Code,
                remediation = ex.Remediation,
                mayReappear = ex.MayReappear,
                correlationId = context.Items.TryGetValue("CorrelationId", out var journalCid) && journalCid is string journalCorrelation
                    ? journalCorrelation
                    : context.TraceIdentifier,
            }));
        }
        catch (RequestValidationException ex)
        {
            await WriteRefusalAsync(context, ex);
        }
        catch (ModularCA.Shared.Signing.SigningRefusedException ex) when (ModularCA.Core.Services.PqcOnly.PqcOnlySignerRefusal.Is(ex) && !context.Response.HasStarted)
        {
            // The signer refused under PQC Only what the node's own guard let through: answered
            // as the guard answers, 400 with an MCA-POL code, not as an unexpected error.
            await WriteRefusalAsync(context, ModularCA.Core.Services.PqcOnly.PqcOnlySignerRefusal.AsPolicyViolation(ex));
        }
        catch (ModularCA.Shared.Signing.SigningRefusedException ex) when (ModularCA.Shared.Signing.CaNotIssuingRefusal.Is(ex) && !context.Response.HasStarted)
        {
            // The signer refused to issue for a CA out of service that the node's own guard let through.
            logger.LogWarning("The signer refused to issue for a CA that is not issuing: {Detail}", ModularCA.Shared.Signing.CaNotIssuingRefusal.Detail(ex));
            await WriteRefusalAsync(context, new ConfigurationValidationException(
                ModularCA.Shared.Signing.CaNotIssuingRefusal.ClientMessage, ErrorCodes.IssuingCaDisabled));
        }
    }

    /// <summary>
    /// Writes <paramref name="ex"/> as an RFC 7807 problem-details response carrying its own
    /// status, or rethrows it when the response has started.
    /// </summary>
    private async Task WriteRefusalAsync(HttpContext context, RequestValidationException ex)
    {
        var correlationId =
            context.Items.TryGetValue("CorrelationId", out var cid) && cid is string s
                ? s
                : context.TraceIdentifier;

        // Information, not Error: the server is fine, the request asked for something that
        // is not allowed. Logging these at Error level trains operators to scroll past the
        // stream that also carries genuine failures.
        logger.LogInformation(
            "Request rejected by validation on {Method} {Path} (correlationId={CorrelationId}): {Message}",
            context.Request.Method, context.Request.Path, correlationId, ex.Message);

        if (context.Response.HasStarted)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex).Throw();
        }

        var status = ex.Status;

        context.Response.Clear();
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/problem+json";

        var type = TypeUriFor(status);

        object payload = ex is CeremonyQuorumUnreachableException unreachable
            ? await ModularCA.API.Services.CeremonyRefusalResponse.BuildAsync(context, unreachable, correlationId)
            : ex switch
        {
            ProfileValidationException profile => new
            {
                type,
                title = profile.Title,
                status,
                detail = profile.Message,
                parameter = profile.Parameter,
                supplied = profile.SuppliedValue,
                allowed = profile.AllowedValues,
                code = ex.Code,
                remediation = ex.Remediation,
                correlationId
            },
            CertificatePolicyViolationException policy => new
            {
                type,
                title = policy.Title,
                status,
                detail = policy.Message,
                violations = policy.Violations,
                code = ex.Code,
                remediation = ex.Remediation,
                correlationId
            },
            ResourceNotFoundException notFound => new
            {
                type,
                title = notFound.Title,
                status,
                detail = notFound.Message,
                resourceKind = notFound.ResourceKind,
                identifier = notFound.Identifier,
                code = ex.Code,
                remediation = ex.Remediation,
                correlationId
            },
            _ => new
            {
                type,
                title = ex.Title,
                status,
                detail = ex.Message,
                code = ex.Code,
                remediation = ex.Remediation,
                correlationId
            }
        };

        await context.Response.WriteAsync(JsonSerializer.Serialize(payload));
    }

    /// <summary>
    /// Returns the problem-type URI for a status code.
    /// </summary>
    /// <remarks>
    /// Every response used to carry the RFC 7231 §6.5.1 link, which is specifically "400 Bad
    /// Request". Once the family gained 404 and 409 members that link became wrong on exactly
    /// the responses a client is most likely to branch on, so the URI now follows the status.
    /// </remarks>
    private static string TypeUriFor(int status) => status switch
    {
        400 => "https://tools.ietf.org/html/rfc7231#section-6.5.1",
        403 => "https://tools.ietf.org/html/rfc7231#section-6.5.3",
        404 => "https://tools.ietf.org/html/rfc7231#section-6.5.4",
        409 => "https://tools.ietf.org/html/rfc7231#section-6.5.8",
        _ => "about:blank",
    };
}
