using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using DnsClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// Manages ACME challenge lifecycle including HTTP-01 and DNS-01 validation.
/// The http-01 validator resolves
/// A/AAAA records itself and connects directly to each resolved address
/// (up to <c>Acme.Http01.MaxAddresses</c>) with the Host header pinned to
/// the challenged identifier. Auto-redirect is disabled; a single redirect
/// hop is permitted only to the same identifier's apex and only to the
/// <c>/.well-known/acme-challenge/{token}</c> path. Private address space
/// is rejected unless the per-CA
/// <c>CaProtocolConfigEntity.AcmeAllowPrivateAddressValidation</c> flag is
/// set on the ACME protocol config row for the order's CA. When that flag is
/// set the validator additionally resolves the identifier through the OS hosts
/// file (/etc/hosts or the Windows hosts file) and tries those addresses first,
/// since the DNS-protocol resolver never consults it — letting internal
/// deployments map identifiers locally. The
/// dns-01 validator runs on a cache-disabled recursive resolver.
/// </summary>
public class AcmeChallengeService(
    ModularCADbContext db,
    IHttpClientFactory httpClientFactory,
    IServiceScopeFactory scopeFactory,
    IAcmeAccountRateLimiter accountLimiter,
    IProtocolAuditService protocolAudit,
    SystemConfig config) : IAcmeChallengeService
{
    private readonly ModularCADbContext _db = db;
    private readonly IHttpClientFactory _httpClientFactory = httpClientFactory;
    private readonly IServiceScopeFactory _scopeFactory = scopeFactory;
    private readonly IAcmeAccountRateLimiter _accountLimiter = accountLimiter;
    private readonly IProtocolAuditService _protocolAudit = protocolAudit;
    private readonly SystemConfig _config = config;

    /// <summary>
    /// Records a failed validation against the account that
    /// owns the challenge. Fails silently if the account can't be resolved —
    /// this is a best-effort counter, not a hard dependency of the validator. The budget it
    /// counts against is enforced in <see cref="RespondAsync"/>, before the next validation starts.
    /// </summary>
    private async Task RecordFailedValidationAsync(Guid challengeId)
    {
        try
        {
            var accountId = await _db.AcmeChallenges
                .Where(c => c.Id == challengeId)
                .Select(c => (Guid?)c.Authorization!.Order!.AccountId)
                .FirstOrDefaultAsync();
            if (accountId.HasValue)
                await _accountLimiter.TryRecordFailedValidationAsync(accountId.Value);
        }
        catch
        {
            // Best-effort only.
        }
    }

    /// <summary>The challenge object, its URL under the path of its order's CA.</summary>
    public async Task<AcmeChallengeDto?> GetByIdAsync(Guid challengeId, string baseUrl)
    {
        var entity = await _db.AcmeChallenges
            .Include(c => c.Authorization)
                .ThenInclude(a => a!.Order)
            .FirstOrDefaultAsync(c => c.Id == challengeId);
        return entity == null ? null : MapToDto(entity, baseUrl);
    }

    /// <summary>
    /// Marks a pending challenge processing and validates it in the background; returns the
    /// challenge object, its URL under the path of its order's CA. Refuses, with
    /// <see cref="InvalidOperationException"/>, a challenge whose authorization or order has
    /// passed its expiry, and marks a still-pending authorization expired. Refuses, with
    /// <see cref="AcmeRateLimitedException"/>, a challenge of an account that has spent its
    /// failed-validation budget (<see cref="IAcmeAccountRateLimiter.FailedValidationRetryAfterAsync"/>);
    /// the challenge stays pending.
    /// </summary>
    public async Task<AcmeChallengeDto> RespondAsync(Guid challengeId, string accountThumbprint, string baseUrl)
    {
        var entity = await _db.AcmeChallenges
            .Include(c => c.Authorization)
                .ThenInclude(a => a!.Order)
            .Where(c => c.Id == challengeId)
            .FirstOrDefaultAsync()
            ?? throw new InvalidOperationException("Challenge not found.");

        if (entity.Status != nameof(AcmeChallengeStatus.Pending))
            return MapToDto(entity, baseUrl);

        // An authorization or order past its expiry is not validated, whether or not the cleanup
        // sweep has reached it yet; the controller answers the refusal as malformed.
        var now = DateTime.UtcNow;
        if (entity.Authorization is { } authz
            && (authz.ExpiresAt <= now || (authz.Order != null && authz.Order.ExpiresAt <= now)))
        {
            if (authz.Status == nameof(AcmeAuthorizationStatus.Pending))
            {
                authz.Status = nameof(AcmeAuthorizationStatus.Expired);
                await _db.SaveChangesAsync();
            }
            throw new InvalidOperationException("The challenge's authorization or order has expired.");
        }

        // The failed-validation budget is spent before any outbound fetch; the challenge stays
        // pending so the client can respond again once the window has moved.
        if (entity.Authorization?.Order?.AccountId is Guid accountId
            && await _accountLimiter.FailedValidationRetryAfterAsync(accountId) is TimeSpan retryAfter)
        {
            throw new AcmeRateLimitedException(
                "Account has exceeded the failed-validation rate limit. Try again later.", retryAfter);
        }

        // Stamp AttemptCount + NextAttemptAt so the cleanup
        // reconciler can rescue challenges stuck in Processing after a crash.
        // The value is a deadline beyond which AcmeCleanupJob will re-run this
        // challenge.
        entity.Status = nameof(AcmeChallengeStatus.Processing);
        entity.AttemptCount += 1;
        entity.NextAttemptAt = DateTime.UtcNow
            .AddMinutes(Math.Max(1, _config.Acme.ChallengeProcessingTimeoutMinutes));
        await _db.SaveChangesAsync();

        // Fire validation asynchronously in a new DI scope so the DbContext
        // outlives the original request scope.
        var authorizationId = entity.AuthorizationId;
        _ = Task.Run(async () =>
        {
            using var scope = _scopeFactory.CreateScope();
            var scopedChallengeService = scope.ServiceProvider.GetRequiredService<IAcmeChallengeService>();
            var scopedAuthzService = scope.ServiceProvider.GetRequiredService<IAcmeAuthorizationService>();
            var scopedDb = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();

            try
            {
                if (entity.Type == "http-01")
                    await scopedChallengeService.ValidateHttp01Async(challengeId, accountThumbprint);
                else if (entity.Type == "dns-01")
                    await scopedChallengeService.ValidateDns01Async(challengeId, accountThumbprint);
                else
                {
                    await MarkChallengeInvalidAsync(scopedDb, challengeId, "Unsupported challenge type.");
                    return;
                }

                // Evaluate authorization/order status after challenge validation
                await scopedAuthzService.EvaluateAsync(authorizationId);
            }
            catch (Exception ex)
            {
                await MarkChallengeInvalidAsync(scopedDb, challengeId, ex.Message);
            }
        });

        return MapToDto(entity, baseUrl);
    }

    /// <summary>
    /// Reconciles challenges stuck in <c>Processing</c> beyond
    /// the configured timeout. Called by <c>AcmeCleanupJob</c> on each cycle.
    /// Challenges that still have retries left are re-queued (by re-invoking
    /// http-01/dns-01 with the known account thumbprint if recoverable); those
    /// that have exhausted attempts are transitioned to <c>Invalid</c>.
    /// </summary>
    public async Task<int> ReconcileStuckChallengesAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var processing = nameof(AcmeChallengeStatus.Processing);
        var maxAttempts = Math.Max(1, _config.Acme.ChallengeMaxAttempts);

        var stuck = await _db.AcmeChallenges
            .Where(c => c.Status == processing && c.NextAttemptAt != null && c.NextAttemptAt <= now)
            .ToListAsync(cancellationToken);

        if (stuck.Count == 0) return 0;

        var processed = 0;
        foreach (var c in stuck)
        {
            if (c.AttemptCount >= maxAttempts)
            {
                c.Status = nameof(AcmeChallengeStatus.Invalid);
                c.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
                {
                    Type = "urn:ietf:params:acme:error:serverInternal",
                    Detail = $"Challenge exceeded {maxAttempts} validation attempts.",
                    Status = 500
                });
            }
            else
            {
                // Push out the next retry with linear backoff; the client is
                // still expected to re-POST the challenge, but we unfreeze the
                // stuck state so the server can accept that retry.
                c.Status = nameof(AcmeChallengeStatus.Pending);
                c.NextAttemptAt = null;
            }
            processed++;
        }

        await _db.SaveChangesAsync(cancellationToken);
        return processed;
    }

    /// <summary>
    /// Quick check used by <c>AcmeCleanupJob</c> to avoid
    /// scanning the table when there's nothing to reconcile.
    /// </summary>
    public async Task<bool> HasStuckChallengesAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var processing = nameof(AcmeChallengeStatus.Processing);
        return await _db.AcmeChallenges
            .AnyAsync(c => c.Status == processing && c.NextAttemptAt != null && c.NextAttemptAt <= now, cancellationToken);
    }

    /// <summary>
    /// Looks up the per-CA ACME protocol config row for the given CA label and
    /// returns its <c>AcmeAllowPrivateAddressValidation</c> setting. Defaults to
    /// false (the secure default — refuse RFC 1918) when the label is missing
    /// or no protocol config row exists for that CA + ACME pair.
    /// </summary>
    private async Task<bool> ResolveAllowPrivateAddressesAsync(string? caLabel)
    {
        if (string.IsNullOrEmpty(caLabel)) return false;

        return await _db.CaProtocolConfigs
            .Join(_db.CertificateAuthorities, pc => pc.CaId, ca => ca.Id, (pc, ca) => new { pc, ca })
            .Where(x => x.ca.Label == caLabel && x.pc.Protocol == "ACME")
            .Select(x => x.pc.AcmeAllowPrivateAddressValidation)
            .FirstOrDefaultAsync();
    }

    /// <summary>
    /// Hardened http-01 validator. Resolves A/AAAA
    /// records explicitly via <see cref="LookupClient"/>, caps the total number
    /// of addresses attempted at <c>Acme.Http01.MaxAddresses</c>, rejects
    /// private address space unless the per-CA
    /// <c>CaProtocolConfigEntity.AcmeAllowPrivateAddressValidation</c> is set,
    /// pins the Host header to the challenged identifier, and handles
    /// a single HTTP redirect manually (same-apex + well-known path only).
    /// Fails closed if any address returns a conflicting key authorization.
    /// </summary>
    public async Task ValidateHttp01Async(Guid challengeId, string accountThumbprint)
    {
        var entity = await _db.AcmeChallenges
            .Include(c => c.Authorization)
                .ThenInclude(a => a!.Order)
            .Where(c => c.Id == challengeId)
            .FirstOrDefaultAsync()
            ?? throw new InvalidOperationException("Challenge not found.");

        var domain = entity.Authorization!.IdentifierValue;
        var token = entity.Token;
        var expectedKeyAuthz = $"{token}.{accountThumbprint}";
        var wellKnownPath = $"/.well-known/acme-challenge/{token}";

        var http01 = _config.Acme.Http01 ?? new AcmeHttp01Config();
        // Per-CA toggle replaces the previous global Acme.Http01.AllowPrivateAddresses.
        // Look up the CA's ACME protocol config via the order's CaLabel.
        var allowPrivate = await ResolveAllowPrivateAddressesAsync(entity.Authorization?.Order?.CaLabel);
        var maxAddresses = Math.Clamp(http01.MaxAddresses, 1, 8);
        var perRequestTimeout = TimeSpan.FromSeconds(Math.Clamp(http01.TimeoutSeconds, 3, 30));

        try
        {
            // Resolve the domain explicitly so we can iterate the answer set
            // and pin Host ourselves. Cache disabled.
            var lookup = new LookupClient(new LookupClientOptions
            {
                UseCache = false,
                Recursion = true,
                Timeout = TimeSpan.FromSeconds(5),
                Retries = 1
            });

            var addresses = new List<IPAddress>();
            foreach (var qt in new[] { QueryType.A, QueryType.AAAA })
            {
                var result = await lookup.QueryAsync(domain, qt);
                foreach (var ans in result.Answers)
                {
                    switch (ans)
                    {
                        case DnsClient.Protocol.ARecord a when !addresses.Contains(a.Address):
                            addresses.Add(a.Address);
                            break;
                        case DnsClient.Protocol.AaaaRecord aaaa when !addresses.Contains(aaaa.Address):
                            addresses.Add(aaaa.Address);
                            break;
                    }
                }
            }

            // For internal/air-gapped deployments the operator may map the identifier
            // in the machine hosts file rather than DNS. DnsClient (like dig) speaks the
            // DNS protocol directly and never consults the OS hosts file, so when this
            // CA has private-address validation enabled we also resolve via the platform
            // hosts file (/etc/hosts on Unix, %SystemRoot%\System32\drivers\etc\hosts on
            // Windows) and try those addresses first — they take precedence over a DNS
            // answer that may point elsewhere.
            if (allowPrivate)
            {
                var hostsAddresses = await ResolveFromHostsFileAsync(domain);
                // Insert in reverse so the file's first-listed address ends up first.
                for (var i = hostsAddresses.Count - 1; i >= 0; i--)
                {
                    addresses.Remove(hostsAddresses[i]);
                    addresses.Insert(0, hostsAddresses[i]);
                }
            }

            if (addresses.Count == 0)
                throw new InvalidOperationException(
                    $"No A/AAAA records for {domain} from DNS{(allowPrivate ? " or the hosts file" : "")}.");

            // Reject private address space unless explicitly allowed.
            if (!allowPrivate)
            {
                var firstBad = addresses.FirstOrDefault(IsPrivateAddress);
                if (firstBad != null)
                    throw new InvalidOperationException($"Refusing to validate challenge against private address {firstBad} for {domain}. Enable AcmeAllowPrivateAddressValidation on this CA's ACME protocol config to allow internal validation.");
            }

            var attempted = addresses.Take(maxAddresses).ToList();
            var results = new List<(IPAddress addr, bool ok, bool conflicting, string detail)>();

            foreach (var address in attempted)
            {
                var (ok, conflictingBody, detail) = await FetchKeyAuthzAsync(address, domain, wellKnownPath, expectedKeyAuthz, perRequestTimeout, allowPrivate);
                results.Add((address, ok, conflictingBody, detail));
            }

            // Fail closed on any conflicting body that is non-empty and not
            // the expected key authorization (RFC 8555 §10.2 - defend against
            // split-horizon).
            var conflicting = results.FirstOrDefault(r => r.conflicting);
            if (conflicting.addr != null)
            {
                entity.Status = nameof(AcmeChallengeStatus.Invalid);
                entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
                {
                    Type = "urn:ietf:params:acme:error:incorrectResponse",
                    Detail = $"Address {conflicting.addr} returned a conflicting key authorization.",
                    Status = 403
                });
            }
            else if (results.Any(r => r.ok))
            {
                entity.Status = nameof(AcmeChallengeStatus.Valid);
                entity.ValidatedAt = DateTime.UtcNow;
            }
            else
            {
                // Report the actual per-address outcome (HTTP status, empty body,
                // or connection failure) rather than a blanket "mismatch", which
                // misleads operators when the real cause is a 404 or unreachable :80.
                var perAddress = string.Join("; ", results.Select(r => $"{r.addr} → {r.detail}"));
                entity.Status = nameof(AcmeChallengeStatus.Invalid);
                entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
                {
                    Type = "urn:ietf:params:acme:error:incorrectResponse",
                    Detail = $"No resolved address served the expected key authorization at http://{domain}{wellKnownPath}. Per-address results: {perAddress}",
                    Status = 403
                });
            }
        }
        catch (Exception ex)
        {
            entity.Status = nameof(AcmeChallengeStatus.Invalid);
            entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
            {
                Type = "urn:ietf:params:acme:error:connection",
                Detail = $"Failed to validate http-01 for {domain}: {ex.Message}",
                Status = 400
            });
        }
        finally
        {
            entity.NextAttemptAt = null;
        }

        await _db.SaveChangesAsync();

        await LogChallengeOutcomeAsync(entity, "ChallengeHttp01");

        if (entity.Status == nameof(AcmeChallengeStatus.Invalid))
            await RecordFailedValidationAsync(challengeId);
    }

    /// <summary>
    /// Records a challenge validation outcome on the ACME audit tab so operators see
    /// every validation attempt — success or failure with its reason — not just issuance.
    /// The failure detail is pulled from the challenge's stored problem document. The row is
    /// stamped with the label, id and space of the CA the order's account is bound to.
    /// </summary>
    private async Task LogChallengeOutcomeAsync(AcmeChallengeEntity entity, string operation)
    {
        var success = entity.Status == nameof(AcmeChallengeStatus.Valid);
        var accountId = entity.Authorization?.Order?.AccountId;
        var ca = accountId is Guid id ? await AcmeCaPolicy.BoundCaAsync(_db, id) : null;
        await _protocolAudit.LogAcmeAsync(
            operation,
            entity.Authorization?.Order?.AccountId,
            entity.Authorization?.OrderId,
            subjectDN: null,
            certSerial: null,
            identifiers: entity.Authorization?.IdentifierValue,
            revocationReason: null,
            sourceIp: null,
            success: success,
            errorMessage: success ? null : DeserializeError(entity.ErrorJson)?.Detail,
            caLabel: ca?.Label ?? entity.Authorization?.Order?.CaLabel,
            certificateAuthorityId: ca?.Id,
            spaceId: ca?.SpaceId);
    }

    /// <summary>
    /// The most of an http-01 response body that is read, in bytes. A key authorization is a
    /// token and a thumbprint, well under 200 bytes; a body longer than this is a mismatch and the
    /// rest of it is never read.
    /// </summary>
    internal const int MaxKeyAuthorizationBodyBytes = 4096;

    /// <summary>
    /// Connect to a specific resolved address while
    /// presenting the Host header of the challenged identifier. Uses a
    /// per-challenge <see cref="SocketsHttpHandler"/> with a
    /// <see cref="SocketsHttpHandler.ConnectCallback"/> that ignores DNS and
    /// connects directly to the target IP. A single redirect hop is permitted
    /// and validated.
    /// <para>
    /// One deadline of <paramref name="perRequestTimeout"/> covers the whole fetch: connecting,
    /// the headers, the redirect hop and its name lookup, and reading the body, which
    /// <see cref="HttpClient.Timeout"/> alone does not cover once the headers are in. At most
    /// <see cref="MaxKeyAuthorizationBodyBytes"/> of a body are read
    /// (<see cref="ReadBoundedBodyAsync"/>); a longer one is a conflicting answer.
    /// </para>
    /// </summary>
    /// <returns>
    /// Whether the address served the expected key authorization; whether it served something
    /// else that counts as a conflicting answer (a non-empty body that is not the key
    /// authorization, or one over the size limit); and a short description of the outcome.
    /// </returns>
    internal static async Task<(bool ok, bool conflicting, string detail)> FetchKeyAuthzAsync(
        IPAddress targetAddress,
        string identifier,
        string wellKnownPath,
        string expectedKeyAuthz,
        TimeSpan perRequestTimeout,
        bool allowPrivateAddresses,
        int port = 80)
    {
        using var deadline = new CancellationTokenSource(perRequestTimeout);
        var ct = deadline.Token;
        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                MaxConnectionsPerServer = 2,
                ConnectTimeout = perRequestTimeout,
                PooledConnectionLifetime = TimeSpan.FromSeconds(5),
                ConnectCallback = async (ctx, connectCt) =>
                {
                    var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(targetAddress, ctx.DnsEndPoint.Port, connectCt);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }
            };

            using var client = new HttpClient(handler) { Timeout = perRequestTimeout };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("ModularCA-ACME/1.0");

            // Initial request: http://{identifier}{wellKnownPath} but connects to targetAddress.
            var uri = new UriBuilder("http", identifier, port, wellKnownPath).Uri;
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);

            if ((int)resp.StatusCode >= 300 && (int)resp.StatusCode < 400)
            {
                // Single manual redirect hop, allow-listed.
                var location = resp.Headers.Location;
                if (location == null)
                    return (false, false, $"HTTP {(int)resp.StatusCode} redirect without Location header");

                if (!location.IsAbsoluteUri)
                    location = new Uri(uri, location);

                if (location.Scheme != "http" && location.Scheme != "https")
                    return (false, false, $"redirect to disallowed scheme '{location.Scheme}'");

                // Path must remain on the well-known challenge path.
                if (!string.Equals(location.AbsolutePath, wellKnownPath, StringComparison.Ordinal))
                    return (false, false, $"redirect changed path to '{location.AbsolutePath}'");

                // Host must be the identifier itself, or share the same
                // registrable apex (simple eTLD+1 suffix match — rejects
                // bare IPs and mismatched domains).
                if (!IsHostAllowed(location.Host, identifier))
                    return (false, false, $"redirect to disallowed host '{location.Host}'");

                // Re-resolve the redirect target address and enforce the same
                // private-address policy as the original.
                IPAddress? redirectAddr = null;
                if (IPAddress.TryParse(location.Host, out var directIp))
                {
                    redirectAddr = directIp;
                }
                else
                {
                    try
                    {
                        var entries = await Dns.GetHostAddressesAsync(location.Host, ct);
                        redirectAddr = entries.FirstOrDefault();
                    }
                    catch when (!ct.IsCancellationRequested) { /* handled below */ }
                }
                if (redirectAddr == null) return (false, false, $"redirect host '{location.Host}' did not resolve");

                if (!allowPrivateAddresses && IsPrivateAddress(redirectAddr))
                    return (false, false, $"redirect target {redirectAddr} is a private address");

                using var redirectHandler = new SocketsHttpHandler
                {
                    AllowAutoRedirect = false,
                    MaxConnectionsPerServer = 2,
                    ConnectTimeout = perRequestTimeout,
                    PooledConnectionLifetime = TimeSpan.FromSeconds(5),
                    ConnectCallback = async (ctx, connectCt) =>
                    {
                        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                        try
                        {
                            await socket.ConnectAsync(redirectAddr, ctx.DnsEndPoint.Port, connectCt);
                            return new NetworkStream(socket, ownsSocket: true);
                        }
                        catch
                        {
                            socket.Dispose();
                            throw;
                        }
                    }
                };
                using var redirectClient = new HttpClient(redirectHandler) { Timeout = perRequestTimeout };
                redirectClient.DefaultRequestHeaders.UserAgent.ParseAdd("ModularCA-ACME/1.0");
                using var redirectReq = new HttpRequestMessage(HttpMethod.Get, location);
                using var redirectResp = await redirectClient.SendAsync(redirectReq, HttpCompletionOption.ResponseHeadersRead, ct);
                if (!redirectResp.IsSuccessStatusCode)
                    return (false, false, $"redirect target returned HTTP {(int)redirectResp.StatusCode}");
                return CompareBody(await ReadBoundedBodyAsync(redirectResp.Content, MaxKeyAuthorizationBodyBytes, ct), expectedKeyAuthz);
            }

            if (!resp.IsSuccessStatusCode)
                return (false, false, $"HTTP {(int)resp.StatusCode}");

            return CompareBody(await ReadBoundedBodyAsync(resp.Content, MaxKeyAuthorizationBodyBytes, ct), expectedKeyAuthz);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return (false, false, $"no complete answer within {perRequestTimeout.TotalSeconds:0.#} s");
        }
        catch (Exception ex)
        {
            return (false, false, $"connection failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Holds a fetched body to the expected key authorization. A body over the size limit
    /// (<paramref name="body"/> null) and a non-empty body that is not the key authorization are
    /// conflicting answers; an empty body is not.
    /// </summary>
    private static (bool ok, bool conflicting, string detail) CompareBody(string? body, string expectedKeyAuthz)
    {
        if (body == null)
            return (false, true, $"body longer than {MaxKeyAuthorizationBodyBytes} bytes");
        body = body.Trim();
        return (body == expectedKeyAuthz, body.Length > 0 && body != expectedKeyAuthz, DescribeBody(body, expectedKeyAuthz));
    }

    /// <summary>
    /// Reads at most <paramref name="maxBytes"/> of <paramref name="content"/> as UTF-8, or
    /// returns null when it is longer: a declared length over the limit is refused before any of
    /// the body is read, and an undeclared one is read only one byte past the limit.
    /// <paramref name="ct"/> bounds the time the read may take.
    /// </summary>
    internal static async Task<string?> ReadBoundedBodyAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long declared && declared > maxBytes)
            return null;

        await using var stream = await content.ReadAsStreamAsync(ct);
        var buffer = new byte[maxBytes + 1];
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total), ct);
            if (read == 0) break;
            total += read;
        }
        return total > maxBytes ? null : Encoding.UTF8.GetString(buffer, 0, total);
    }

    /// <summary>
    /// Produces a short diagnostic describing how a fetched body compares to the
    /// expected key authorization: <c>ok</c>, <c>empty body (HTTP 200)</c>, or
    /// <c>content mismatch</c>. Used to build an actionable validation error.
    /// </summary>
    private static string DescribeBody(string body, string expectedKeyAuthz) =>
        body == expectedKeyAuthz ? "ok"
        : string.IsNullOrWhiteSpace(body) ? "empty body (HTTP 200)"
        : "content mismatch";

    /// <summary>
    /// Resolves <paramref name="host"/> against the operating-system hosts file
    /// (<c>/etc/hosts</c> on Unix, <c>%SystemRoot%\System32\drivers\etc\hosts</c> on
    /// Windows) and returns every matching A/AAAA address. The DNS-protocol resolver
    /// used for validation never consults the hosts file, so internal deployments that
    /// map the identifier locally would otherwise be unreachable. Comments
    /// (<c>#</c>...) are stripped and hostname matching is case- and trailing-dot
    /// insensitive. Returns an empty list on any read/parse error (best-effort).
    /// </summary>
    private static async Task<List<IPAddress>> ResolveFromHostsFileAsync(string host)
    {
        var matches = new List<IPAddress>();
        try
        {
            var path = OperatingSystem.IsWindows()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts")
                : "/etc/hosts";
            if (!File.Exists(path)) return matches;

            var target = host.TrimEnd('.').ToLowerInvariant();
            foreach (var raw in await File.ReadAllLinesAsync(path))
            {
                var line = raw;
                var hash = line.IndexOf('#');
                if (hash >= 0) line = line[..hash];
                line = line.Trim();
                if (line.Length == 0) continue;

                // Format: <IP> <hostname> [aliases...] separated by whitespace.
                var tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length < 2 || !IPAddress.TryParse(tokens[0], out var ip)) continue;

                for (var i = 1; i < tokens.Length; i++)
                {
                    if (string.Equals(tokens[i].TrimEnd('.'), target, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!matches.Contains(ip)) matches.Add(ip);
                        break;
                    }
                }
            }
        }
        catch
        {
            // Best-effort: hosts file unreadable/missing — fall back to DNS only.
        }
        return matches;
    }

    /// <summary>
    /// Allow only redirects to the same identifier or
    /// something that shares the same last-two-label apex (simple eTLD+1
    /// heuristic). Bare IPs are rejected outright.
    /// </summary>
    private static bool IsHostAllowed(string redirectHost, string challengedIdentifier)
    {
        if (IPAddress.TryParse(redirectHost, out _))
            return false; // redirect to bare IP — reject

        redirectHost = redirectHost.TrimEnd('.').ToLowerInvariant();
        var orig = challengedIdentifier.TrimEnd('.').ToLowerInvariant();

        if (redirectHost == orig) return true;

        static string Apex(string host)
        {
            var parts = host.Split('.');
            return parts.Length >= 2 ? $"{parts[^2]}.{parts[^1]}" : host;
        }

        return Apex(redirectHost) == Apex(orig);
    }

    /// <summary>
    /// Rejects addresses a public ACME deployment must not be tricked into validating against:
    /// IPv4 private (RFC 1918), loopback, link-local, CGNAT, <c>0.0.0.0/8</c>, the IETF protocol
    /// block <c>192.0.0.0/24</c>, the documentation and benchmarking ranges, multicast and the
    /// reserved <c>240.0.0.0/4</c> (with <c>255.255.255.255</c>); IPv6 unspecified, loopback,
    /// link-local, site-local, ULA, multicast, discard-only <c>100::/64</c>, documentation
    /// <c>2001:db8::/32</c> and the local-use NAT64 prefix <c>64:ff9b:1::/48</c>. An IPv6
    /// address that carries an IPv4 address (IPv4-mapped <c>::ffff:0:0/96</c>, IPv4-translated
    /// <c>::ffff:0:0:0/96</c>, IPv4-compatible <c>::/96</c>, NAT64 <c>64:ff9b::/96</c> and 6to4
    /// <c>2002::/16</c>) is judged by the IPv4 address it carries.
    /// </summary>
    private static bool IsPrivateAddress(IPAddress ip)
    {
        // An IPv4-mapped address reports AddressFamily.InterNetworkV6, so it used to take the
        // IPv6 branch and match none of its patterns, and ::ffff:169.254.169.254 was treated as
        // public. The same holds for every other prefix that carries an IPv4 address.
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return IsPrivateIPv4(ip.GetAddressBytes());

        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
            return true;

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6Any)) return true;
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return true;

        var b = ip.GetAddressBytes();
        // fc00::/7 ULA
        if ((b[0] & 0xFE) == 0xFC) return true;
        // fe80::/10 link-local (also caught by IsIPv6LinkLocal)
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;
        // 100::/64 discard-only
        if (b[0] == 0x01 && b[1] == 0x00 && AllZero(b, 2, 6)) return true;
        // 2001:db8::/32 documentation
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return true;
        // 64:ff9b:1::/48 local-use NAT64: the IPv4 address's position depends on the operator's
        // prefix length, and it is local by definition
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4] == 0x00 && b[5] == 0x01) return true;

        // 64:ff9b::/96 NAT64, the IPv4 address in the last four octets
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && AllZero(b, 4, 8))
            return IsPrivateIPv4(b[12..16]);
        // ::ffff:0:0:0/96 IPv4-translated
        if (AllZero(b, 0, 8) && b[8] == 0xFF && b[9] == 0xFF && b[10] == 0x00 && b[11] == 0x00)
            return IsPrivateIPv4(b[12..16]);
        // ::/96 IPv4-compatible (deprecated)
        if (AllZero(b, 0, 12))
            return IsPrivateIPv4(b[12..16]);
        // 2002::/16 6to4, the IPv4 address in octets 2 to 5
        if (b[0] == 0x20 && b[1] == 0x02)
            return IsPrivateIPv4(b[2..6]);

        return false;
    }

    /// <summary>Whether four IPv4 octets fall in a range <see cref="IsPrivateAddress"/> rejects.</summary>
    private static bool IsPrivateIPv4(byte[] b) =>
        b[0] == 0                                           // 0.0.0.0/8
        || b[0] == 10                                       // 10.0.0.0/8
        || (b[0] == 100 && (b[1] & 0xC0) == 64)             // 100.64.0.0/10 CGNAT
        || b[0] == 127                                      // 127.0.0.0/8
        || (b[0] == 169 && b[1] == 254)                     // 169.254.0.0/16 link-local
        || (b[0] == 172 && (b[1] & 0xF0) == 16)             // 172.16.0.0/12
        || (b[0] == 192 && b[1] == 0 && b[2] == 0)          // 192.0.0.0/24 IETF protocol assignments
        || (b[0] == 192 && b[1] == 0 && b[2] == 2)          // 192.0.2.0/24 documentation
        || (b[0] == 192 && b[1] == 168)                     // 192.168.0.0/16
        || (b[0] == 198 && (b[1] & 0xFE) == 18)             // 198.18.0.0/15 benchmarking
        || (b[0] == 198 && b[1] == 51 && b[2] == 100)       // 198.51.100.0/24 documentation
        || (b[0] == 203 && b[1] == 0 && b[2] == 113)        // 203.0.113.0/24 documentation
        || b[0] >= 224;                                     // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255

    private static bool AllZero(byte[] bytes, int start, int count)
    {
        for (var i = start; i < start + count; i++)
            if (bytes[i] != 0) return false;
        return true;
    }

    /// <summary>
    /// DNS-01 validator uses an explicit
    /// <see cref="LookupClientOptions"/> with caching disabled and recursion
    /// enabled, so a stale cached TXT record can't pass validation after the
    /// record is removed. Multi-perspective DNS remains a future improvement
    /// and is tracked in the code comment below.
    /// </summary>
    public async Task ValidateDns01Async(Guid challengeId, string accountThumbprint)
    {
        var entity = await _db.AcmeChallenges
            .Include(c => c.Authorization)
                .ThenInclude(a => a!.Order)
            .Where(c => c.Id == challengeId)
            .FirstOrDefaultAsync()
            ?? throw new InvalidOperationException("Challenge not found.");

        var domain = entity.Authorization!.IdentifierValue;
        var keyAuthz = $"{entity.Token}.{accountThumbprint}";
        var expectedHash = Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(keyAuthz)));

        var dnsName = $"_acme-challenge.{domain}";

        try
        {
            // Disable DnsClient's internal cache and enforce
            // recursion. Future work: add multi-perspective lookups per CA/BR
            // §3.2.2.4.7 by querying multiple external resolvers and requiring
            // agreement.
            var lookup = new LookupClient(new LookupClientOptions
            {
                UseCache = false,
                Recursion = true,
                Timeout = TimeSpan.FromSeconds(5),
                Retries = 1
            });
            var result = await lookup.QueryAsync(dnsName, QueryType.TXT);
            var txtRecords = result.Answers.TxtRecords()
                .SelectMany(r => r.Text)
                .ToList();

            if (txtRecords.Contains(expectedHash))
            {
                entity.Status = nameof(AcmeChallengeStatus.Valid);
                entity.ValidatedAt = DateTime.UtcNow;
            }
            else
            {
                entity.Status = nameof(AcmeChallengeStatus.Invalid);
                entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
                {
                    Type = "urn:ietf:params:acme:error:dns",
                    Detail = $"No matching TXT record found at {dnsName}.",
                    Status = 400
                });
            }
        }
        catch (Exception ex)
        {
            entity.Status = nameof(AcmeChallengeStatus.Invalid);
            entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
            {
                Type = "urn:ietf:params:acme:error:dns",
                Detail = $"DNS lookup failed for {dnsName}: {ex.Message}",
                Status = 400
            });
        }

        entity.NextAttemptAt = null;
        await _db.SaveChangesAsync();

        await LogChallengeOutcomeAsync(entity, "ChallengeDns01");

        if (entity.Status == nameof(AcmeChallengeStatus.Invalid))
            await RecordFailedValidationAsync(challengeId);
    }

    private static async Task MarkChallengeInvalidAsync(ModularCADbContext db, Guid challengeId, string detail)
    {
        var entity = await db.AcmeChallenges.FindAsync(challengeId);
        if (entity == null) return;

        entity.Status = nameof(AcmeChallengeStatus.Invalid);
        entity.ErrorJson = System.Text.Json.JsonSerializer.Serialize(new AcmeErrorResponse
        {
            Type = "urn:ietf:params:acme:error:serverInternal",
            Detail = detail,
            Status = 500
        });
        await db.SaveChangesAsync();
    }

    public async Task<Guid?> GetAuthorizationIdForChallengeAsync(Guid challengeId)
    {
        var entity = await _db.AcmeChallenges.FindAsync(challengeId);
        return entity?.AuthorizationId;
    }

    /// <summary>
    /// Retrieves the account ID that owns the order containing this challenge's authorization.
    /// </summary>
    public async Task<Guid?> GetAccountIdForChallengeAsync(Guid challengeId)
    {
        var challenge = await _db.AcmeChallenges
            .Include(c => c.Authorization)
                .ThenInclude(a => a!.Order)
            .FirstOrDefaultAsync(c => c.Id == challengeId);
        return challenge?.Authorization?.Order?.AccountId;
    }

    /// <summary>
    /// The challenge object. Its URL is under the path of the order's CA
    /// (<see cref="AcmeCaPolicy.PathPrefix"/>), so <see cref="AcmeChallengeEntity.Authorization"/>
    /// and its order must be loaded.
    /// </summary>
    private static AcmeChallengeDto MapToDto(AcmeChallengeEntity entity, string baseUrl) => new()
    {
        Id = entity.Id,
        Type = entity.Type,
        Url = $"{baseUrl}{AcmeCaPolicy.PathPrefix(entity.Authorization?.Order?.CaLabel)}/challenge/{entity.Id}",
        Token = entity.Token,
        Status = entity.Status.ToLowerInvariant(),
        ValidatedAt = entity.ValidatedAt,
        // Surface the stored validation-failure problem document (RFC 8555 §8) so the
        // challenge object carries the reason it went invalid.
        Error = DeserializeError(entity.ErrorJson)
    };

    /// <summary>
    /// Deserializes a challenge's stored <c>ErrorJson</c> into an
    /// <see cref="AcmeErrorResponse"/> for inclusion in the challenge object.
    /// Returns null when absent or unparseable so a malformed record never breaks
    /// the response.
    /// </summary>
    private static AcmeErrorResponse? DeserializeError(string? errorJson)
    {
        if (string.IsNullOrWhiteSpace(errorJson)) return null;
        try { return System.Text.Json.JsonSerializer.Deserialize<AcmeErrorResponse>(errorJson); }
        catch (System.Text.Json.JsonException) { return null; }
    }

    private static string Base64UrlEncode(byte[] input)
    {
        return Convert.ToBase64String(input)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
