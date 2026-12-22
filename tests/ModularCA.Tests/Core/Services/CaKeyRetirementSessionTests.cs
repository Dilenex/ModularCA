using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Core.Helpers;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Retiring a CA key ends the sessions of the holders of client certificates beneath a child CA
/// certificate it revokes, as a revocation of that certificate through the revocation service
/// does, and drops their cached stamps. It ended sessions only for a leaf the key issued itself, so
/// a holder beneath a revoked child CA certificate, whom certificate sign-in then refuses, kept
/// every session it had.
/// </summary>
public sealed class CaKeyRetirementSessionTests
{
    private sealed class CapturingAudit : IAuditService
    {
        public List<(string Action, string? Actor, string? Target)> Rows { get; } = [];
        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Rows.Add((actionType, actorUsername, targetEntityId));
            return Task.CompletedTask;
        }
    }

    private static void AddAccount(RekeyWorld world, Guid userId, string name, CertificateEntity? leaf, Guid signingCaId)
    {
        using var db = world.W.World.OpenDb();
        db.Users.Add(new UserEntity { Id = userId, Username = name, Email = $"{name}@example.test", SecurityStamp = "before" });
        if (leaf != null)
            db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                UserId = userId, CertificateId = leaf.CertificateId, SigningCaId = signingCaId, Thumbprint = Guid.NewGuid().ToString("N"),
                SerialNumber = leaf.SerialNumber, ExpiresAt = DateTime.UtcNow.AddDays(30),
            });
        db.RefreshTokens.Add(new RefreshTokenEntity { UserId = userId, Token = Guid.NewGuid().ToString("N"), ExpiresAt = DateTime.UtcNow.AddDays(1) });
        db.SaveChanges();
    }

    private static (bool TokensRevoked, string Stamp) Sessions(RekeyWorld world, Guid userId)
    {
        using var db = world.W.World.OpenDb();
        return (db.RefreshTokens.AsNoTracking().Where(t => t.UserId == userId).All(t => t.IsRevoked),
            db.Users.AsNoTracking().Single(u => u.Id == userId).SecurityStamp);
    }

    /// <summary>
    /// A root re-keyed, its child recertified, then the root's earlier key retired with the old
    /// chains acknowledged: the child's earlier certificate is revoked, the holder of a client
    /// certificate issued beneath it is signed out (refresh tokens revoked, stamp rotated, cached
    /// stamp dropped, one <c>UserSessionsEnded</c> row by the actor), and an account with no
    /// certificate keeps its session.
    /// </summary>
    [Fact]
    public async Task Retiring_a_key_signs_out_holders_beneath_a_child_CA_certificate_it_revokes()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var childBefore = world.Issuing.CertificateId!.Value;
        var (leaf, _) = await world.LeafAsync(world.Issuing, "holder-leaf");
        var holder = Guid.NewGuid();
        var bystander = Guid.NewGuid();
        AddAccount(world, holder, "holder", leaf, world.Issuing.Id);
        AddAccount(world, bystander, "bystander", null, world.Issuing.Id);
        world.SetBaseUrl(world.Root);
        await world.StageAsync(world.Root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(world.Root.Id, "tester");
        await world.Renewal().RecertifyAsync(world.Issuing.Id, null, null, "tester");
        Assert.Equal((false, "before"), Sessions(world, holder));

        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        await cache.SetStringAsync(UserSessionTermination.StampCacheKey(holder), "cached");
        await cache.SetStringAsync(UserSessionTermination.StampCacheKey(bystander), "cached");
        var audit = new CapturingAudit();

        var result = await world.Retirement(stampCache: cache, audit: audit)
            .RetireKeyAsync(world.Root.Id, 1, null, "tester", acknowledgeOldChains: true);

        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        using (var db = world.W.World.OpenDb())
            Assert.True(db.Certificates.AsNoTracking().Single(c => c.CertificateId == childBefore).Revoked);
        var (revoked, stamp) = Sessions(world, holder);
        Assert.True(revoked);
        Assert.NotEqual("before", stamp);
        Assert.Null(await cache.GetStringAsync(UserSessionTermination.StampCacheKey(holder)));
        Assert.Equal((false, "before"), Sessions(world, bystander));
        Assert.Equal("cached", await cache.GetStringAsync(UserSessionTermination.StampCacheKey(bystander)));
        var row = Assert.Single(audit.Rows, r => r.Action == AuditActionType.UserSessionsEnded);
        Assert.Equal(("tester", holder.ToString()), (row.Actor, row.Target));
    }

    /// <summary>Keeps the messages of warnings and worse.</summary>
    private sealed class WarningLog : Microsoft.Extensions.Logging.ILogger<ModularCA.Core.Services.CaRekeyService>
    {
        public List<string> Warnings { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= Microsoft.Extensions.Logging.LogLevel.Warning)
                Warnings.Add(formatter(state, exception));
        }
    }

    /// <summary>
    /// A retirement that ends sessions on a service built without the stamp cache or the audit
    /// service says so in the log, rather than leaving the cached stamps and the audit trail
    /// silently behind.
    /// </summary>
    [Fact]
    public async Task Ending_sessions_without_the_cache_or_the_audit_is_logged()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var (leaf, _) = await world.LeafAsync(world.Issuing, "holder-leaf");
        AddAccount(world, Guid.NewGuid(), "holder", leaf, world.Issuing.Id);
        world.SetBaseUrl(world.Root);
        await world.StageAsync(world.Root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(world.Root.Id, "tester");
        await world.Renewal().RecertifyAsync(world.Issuing.Id, null, null, "tester");
        var log = new WarningLog();

        await world.Retirement(logger: log).RetireKeyAsync(world.Root.Id, 1, null, "tester", acknowledgeOldChains: true);

        Assert.Contains(log.Warnings, w => w.Contains("no stamp cache", StringComparison.Ordinal));
        Assert.Contains(log.Warnings, w => w.Contains("no audit service", StringComparison.Ordinal));
    }
}
