using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// Turning PQC Only off through a policy-change ceremony (<see cref="SpacePolicyChangeService"/>
/// with <c>pqcOnlyOff</c>): initiation snapshots the scope's own start, and execution is refused,
/// changing nothing, when that start has changed (the drift guard) or, for a space, while the
/// instance is in the mode.
/// </summary>
public sealed class PqcOnlyTurnOffCeremonyTests
{
    private static readonly DateTime Since = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);

    private sealed class Desk
    {
        public ModularCADbContext Db { get; } = InMemoryDbContextFactory.Create();
        public Guid Space { get; } = Guid.NewGuid();
        public Guid Initiator { get; } = Guid.NewGuid();

        public Desk(DateTime? spaceSince, DateTime? instanceSince)
        {
            Db.SecurityPolicies.Add(new SecurityPolicyEntity { CeremonyRequiredApprovals = 1, PqcOnlySince = instanceSince });
            Db.Spaces.Add(new SpaceEntity { Id = Space, Name = "Quantum", Slug = "quantum", CeremonyRequiredApprovals = 1, PqcOnlySince = spaceSince });
            Db.SaveChanges();
        }

        public SpacePolicyChangeService Service
            => new(Db, new KeyCeremonyService(Db, new RecordingAuditService(), quorumGuard: new OpenQuorumGuard()),
                NullLogger<SpacePolicyChangeService>.Instance, new OpenQuorumGuard());

        public async Task<Guid> OpenAndApproveAsync(Guid? spaceId)
        {
            var id = await Service.InitiateChangeAsync(spaceId, null, null, Initiator, "initiator", pqcOnlyOff: true);
            (await Db.KeyCeremonies.SingleAsync(k => k.Id == id)).Status = "Approved";
            await Db.SaveChangesAsync();
            return id;
        }
    }

    [Fact]
    public async Task Initiation_snapshots_the_start_and_names_the_change()
    {
        var desk = new Desk(Since, null);

        var id = await desk.Service.InitiateChangeAsync(desk.Space, null, null, desk.Initiator, "initiator", pqcOnlyOff: true);

        var ceremony = await desk.Db.KeyCeremonies.AsNoTracking().SingleAsync(k => k.Id == id);
        Assert.Equal(CeremonyType.SpacePolicyChange, ceremony.CeremonyType);
        Assert.Equal("Turn PQC Only off for space 'Quantum'", ceremony.Description);
        Assert.Equal(Since, CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(ceremony.ParametersJson)!.PqcOnlyOff!.CurrentSince);
    }

    [Fact]
    public async Task Initiation_is_refused_when_the_scopes_own_flag_is_off()
    {
        var desk = new Desk(null, Since);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            desk.Service.InitiateChangeAsync(desk.Space, null, null, desk.Initiator, "initiator", pqcOnlyOff: true));
        Assert.Empty(desk.Db.KeyCeremonies);
    }

    [Theory]
    [InlineData("turned off directly")]
    [InlineData("turned off and on again")]
    public async Task Execution_is_refused_when_the_start_changed_since_initiation(string what)
    {
        var desk = new Desk(Since, null);
        var id = await desk.OpenAndApproveAsync(desk.Space);
        var later = what == "turned off directly" ? (DateTime?)null : Since.AddHours(3);
        (await desk.Db.Spaces.SingleAsync()).PqcOnlySince = later;
        await desk.Db.SaveChangesAsync();

        var refusal = await Assert.ThrowsAsync<ResourceConflictException>(() => desk.Service.ApplyApprovedChangeAsync(id));

        Assert.Contains("since the ceremony was opened", refusal.Message);
        Assert.Equal(later, (await desk.Db.Spaces.AsNoTracking().SingleAsync()).PqcOnlySince);
    }

    [Fact]
    public async Task Execution_for_a_space_is_refused_while_the_instance_is_in_the_mode()
    {
        var desk = new Desk(Since, null);
        var id = await desk.OpenAndApproveAsync(desk.Space);
        (await desk.Db.SecurityPolicies.SingleAsync()).PqcOnlySince = Since.AddHours(1);
        await desk.Db.SaveChangesAsync();

        var refusal = await Assert.ThrowsAsync<ResourceConflictException>(() => desk.Service.ApplyApprovedChangeAsync(id));

        Assert.Equal(ErrorCodes.PqcOnlyInheritedFromInstance, refusal.Code);
        Assert.Equal(Since, (await desk.Db.Spaces.AsNoTracking().SingleAsync()).PqcOnlySince);
    }

    [Fact]
    public async Task Execution_matches_the_start_to_the_microsecond_postgresql_keeps()
    {
        var precise = Since.AddTicks(1234567);
        var desk = new Desk(precise, null);
        var id = await desk.OpenAndApproveAsync(desk.Space);
        (await desk.Db.Spaces.SingleAsync()).PqcOnlySince = precise.AddTicks(-(precise.Ticks % 10));
        await desk.Db.SaveChangesAsync();

        var result = await desk.Service.ApplyApprovedChangeAsync(id);

        Assert.NotNull(result.PqcOnlyEndedSince);
        Assert.Null((await desk.Db.Spaces.AsNoTracking().SingleAsync()).PqcOnlySince);
    }
}
