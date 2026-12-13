using DnsClient;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Checks CAA DNS records to determine whether this CA is authorized to issue certificates
/// for a given domain, per RFC 8659. When <see cref="AcmeConfig.EnforceCaa"/> is false
/// (the default for internal CAs), all issuance is permitted without DNS queries.
/// </summary>
/// <remarks>
/// A lookup that fails (SERVFAIL, REFUSED, a timeout or any other error) denies issuance: RFC 8659
/// §3 lets a CA treat only an empty answer as the absence of CAA records. NXDOMAIN and an empty
/// NOERROR answer (NODATA) are empty answers, and the walk moves on to the parent domain. DnsClient
/// 1.8 returns a DNS error response code as a response with <see cref="IDnsQueryResponse.HasError"/>
/// set (its <c>ThrowDnsErrors</c> option is off by default) and throws
/// <see cref="DnsResponseException"/> for a timeout; both are failures here.
/// </remarks>
public class CaaCheckService : ICaaCheckService
{
    private readonly AcmeConfig _acmeConfig;
    private readonly ILogger<CaaCheckService> _logger;
    private readonly Func<string, Task<IDnsQueryResponse>> _queryCaa;

    /// <summary>
    /// The CA identity string to match against the issuer domain name of CAA <c>issue</c> /
    /// <c>issuewild</c> property values.
    /// </summary>
    private const string CaIdentity = "modularca";

    /// <summary>Creates the service over a recursive resolver from the host's configuration.</summary>
    public CaaCheckService(SystemConfig config, ILogger<CaaCheckService> logger)
        : this(config, logger, null)
    {
    }

    /// <summary>
    /// Creates the service over <paramref name="queryCaa"/>, which answers a CAA query for a
    /// name; null queries a recursive resolver from the host's configuration.
    /// </summary>
    internal CaaCheckService(SystemConfig config, ILogger<CaaCheckService> logger, Func<string, Task<IDnsQueryResponse>>? queryCaa)
    {
        _acmeConfig = config.Acme;
        _logger = logger;
        if (queryCaa == null)
        {
            var lookup = new LookupClient(new LookupClientOptions
            {
                UseCache = false,
                Timeout = TimeSpan.FromSeconds(5),
                Retries = 1,
            });
            queryCaa = name => lookup.QueryAsync(name, QueryType.CAA);
        }
        _queryCaa = queryCaa;
    }

    /// <inheritdoc />
    public async Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard)
    {
        if (!_acmeConfig.EnforceCaa)
            return true;

        try
        {
            var propertyTag = isWildcard ? "issuewild" : "issue";

            // Walk up the domain hierarchy checking for CAA records (RFC 8659 §3)
            var currentDomain = domain;
            while (!string.IsNullOrEmpty(currentDomain) && currentDomain.Contains('.'))
            {
                var result = await _queryCaa(currentDomain);
                if (result.HasError && result.Header.ResponseCode != DnsHeaderResponseCode.NotExistentDomain)
                {
                    _logger.LogWarning(
                        "CAA lookup for {Name} failed with {ResponseCode} while checking {Domain}; denying issuance",
                        currentDomain, result.Header.ResponseCode, domain);
                    return false;
                }

                var caaRecords = result.HasError
                    ? new List<DnsClient.Protocol.CaaRecord>()
                    : result.Answers.CaaRecords().ToList();

                if (caaRecords.Count > 0)
                {
                    // Check for matching tag
                    var matchingRecords = caaRecords
                        .Where(r => string.Equals(r.Tag, propertyTag, StringComparison.OrdinalIgnoreCase))
                        .ToList();

                    // If no records with the specific tag, fall back to "issue" for wildcard checks
                    if (matchingRecords.Count == 0 && isWildcard)
                    {
                        matchingRecords = caaRecords
                            .Where(r => string.Equals(r.Tag, "issue", StringComparison.OrdinalIgnoreCase))
                            .ToList();
                    }

                    // If there are matching records, check if our CA is authorized
                    if (matchingRecords.Count > 0)
                    {
                        var isAllowed = matchingRecords.Any(r =>
                            string.Equals(IssuerDomainName(r.Value), CaIdentity, StringComparison.OrdinalIgnoreCase));

                        if (!isAllowed)
                        {
                            _logger.LogWarning(
                                "CAA record for {Domain} does not authorize CA identity '{CaIdentity}' (tag: {Tag})",
                                currentDomain, CaIdentity, propertyTag);
                        }

                        return isAllowed;
                    }

                    // CAA records exist but none with issue/issuewild tag — issuance is allowed
                    return true;
                }

                // Move up to parent domain
                var dotIndex = currentDomain.IndexOf('.');
                currentDomain = dotIndex >= 0 ? currentDomain[(dotIndex + 1)..] : string.Empty;
            }

            // No CAA records found at any level — issuance is allowed
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "CAA lookup failed for domain {Domain}; denying issuance as a precaution", domain);
            // Fail-closed: deny issuance when CAA cannot be verified
            return false;
        }
    }

    /// <summary>
    /// The issuer domain name of an <c>issue</c> or <c>issuewild</c> property value (RFC 8659
    /// §4.2): the part before the first <c>;</c>, without surrounding whitespace. Parameters
    /// such as <c>accounturi</c> follow the <c>;</c>; a value that is only <c>;</c> names no
    /// issuer.
    /// </summary>
    /// <param name="value">The property value.</param>
    internal static string IssuerDomainName(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;
        var semicolon = value.IndexOf(';');
        return (semicolon >= 0 ? value[..semicolon] : value).Trim();
    }
}
