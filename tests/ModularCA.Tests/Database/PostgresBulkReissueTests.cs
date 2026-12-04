using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.BulkReissue;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The bulk reissue against a real PostgreSQL database: the keyset paging, the grouped totals,
/// the partial unique index and the advisory lock behave there as in production, and the
/// in-memory provider has none of the last two. Every step gets a context and an issuance
/// service of its own, as the worker gives it. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public class PostgresBulkReissueTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private static readonly BulkReissueActor Alice = new(null, "alice");

    /// <summary>
    /// A plan over more certificates than one batch and a run over more than one batch, on real
    /// rows: the plan counts every certificate once, the run reissues exactly what the plan would,
    /// revokes what it replaced, and the report's totals and its CSV are the rows.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_plan_and_its_run_on_real_rows_count_and_reissue_every_certificate_once() =>
        OnPostgresAsync(async (world, _) =>
        {
            var holder = Guid.NewGuid();
            await using (var db = world.Open())
            {
                db.Users.Add(new UserEntity { Id = holder, Username = "holder", Email = "holder@example.test" });
                await db.SaveChangesAsync();
            }
            var held = new List<Guid>();
            for (var i = 0; i < BulkReissueService.RunBatchSize + 5; i++)
            {
                var request = await world.AddApprovedRequestAsync($"CN=held-{i}.example.test");
                await using var db = world.Open();
                (await db.CertificateRequests.SingleAsync(r => r.Id == request)).RequestorUserId = holder;
                await db.SaveChangesAsync();
                held.Add(await world.IssueAsync(request));
            }
            // Rows with no request behind them, enough for the plan to take more than one step.
            await using (var db = world.Open())
            {
                for (var i = 0; i < BulkReissueService.PlanBatchSize; i++)
                    db.Certificates.Add(new CertificateEntity
                    {
                        CertificateId = Guid.NewGuid(), SerialNumber = $"00{Guid.NewGuid():N}".ToUpperInvariant(), SubjectDN = $"CN=unheld-{i}",
                        Issuer = "CN=Race Test CA, O=ModularCA", IssuerCertificateId = world.CaCertificateId,
                        NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30), CertProfileId = world.LeafProfileId,
                        ExpiryWarningAt = DateTime.UtcNow.AddDays(20), ExpiryAlertAt = DateTime.UtcNow.AddDays(25),
                    });
                await db.SaveChangesAsync();
            }

            Guid planId;
            await using (var db = world.Open())
                planId = (await Service(world, db).CreatePlanAsync(world.CaId, new BulkReissuePlanRequest { RevokeSuperseded = true }, Alice)).Id;
            var planSteps = await StepUntilDoneAsync(world, planId);
            Assert.True(planSteps >= 2, $"The plan took {planSteps} step(s).");

            await using (var db = world.Open())
            {
                var plan = await db.BulkReissueRuns.AsNoTracking().SingleAsync(r => r.Id == planId);
                Assert.Equal((BulkReissueStates.Planned, held.Count + BulkReissueService.PlanBatchSize, held.Count, BulkReissueService.PlanBatchSize),
                    (plan.State, plan.Selected, plan.WouldReissue, plan.PlanRefused));
                Assert.Equal(plan.Selected, await db.BulkReissueItems.CountAsync(i => i.RunId == planId));
                var totals = BulkReissueService.ReadTotals(plan.PlanTotalsJson);
                Assert.Equal(BulkReissueService.PlanBatchSize, totals.ByReason[BulkReissueReasons.NoStoredRequest]);
                Assert.Equal([world.SigningProfileId], totals.SigningProfileIds);
                // The dry run issued nothing.
                Assert.Equal(held.Count, await world.CountSignaturesAsync(db));

                await Service(world, db).StartRunAsync(planId, Alice);
            }
            var runSteps = await StepUntilDoneAsync(world, planId);
            Assert.True(runSteps >= 2, $"The run took {runSteps} step(s).");

            await using (var db = world.Open())
            {
                var run = await db.BulkReissueRuns.AsNoTracking().SingleAsync(r => r.Id == planId);
                Assert.Equal((BulkReissueStates.Completed, held.Count, 0, 0, 0), (run.State, run.Reissued, run.RunRefused, run.Skipped, run.Failed));
                Assert.Equal(held.Count * 2, await world.CountSignaturesAsync(db));
                var rows = await db.BulkReissueItems.AsNoTracking().Where(i => i.RunId == planId && i.Outcome != null).ToListAsync();
                Assert.Equal(held.ToHashSet(), rows.Select(r => r.CertificateId).ToHashSet());
                Assert.Equal(held.Count, rows.Select(r => r.NewCertificateId).Distinct().Count());
                Assert.Equal(held.Count, await db.Certificates.CountAsync(c => held.Contains(c.CertificateId) && c.Revoked && c.IsReissued && c.RevocationReason == "Superseded"));
                Assert.Equal(held.Count, await db.CertificateRequests.CountAsync(r => r.RenewalOfCertificateId != null && held.Contains(r.RenewalOfCertificateId.Value)));
                var report = BulkReissueService.ReadTotals(run.RunTotalsJson);
                Assert.Equal(new Dictionary<string, int> { [BulkReissueRunOutcomes.Reissued] = held.Count }, report.ByOutcome);

                using var csv = new MemoryStream();
                await Service(world, db).WriteCsvAsync(planId, csv);
                var lines = Encoding.UTF8.GetString(csv.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                Assert.Equal(run.Selected + 1, lines.Length);

                // A second run of the plan is refused.
                Assert.Equal(ErrorCodes.BulkReissuePlanState,
                    (await Assert.ThrowsAsync<ResourceConflictException>(() => Service(world, db).StartRunAsync(planId, Alice))).Code);
            }
        });

    /// <summary>
    /// Two nodes and one run: while one node holds the source CA's advisory lock the other's
    /// worker passes the run by and moves nothing; when the lock is released its next step goes
    /// on. A run of another CA is not held up.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task While_one_node_holds_the_source_cas_lock_another_nodes_worker_steps_nothing() =>
        OnPostgresAsync(async (world, provider) =>
        {
            Guid planId;
            await using (var db = world.Open())
                planId = (await Service(world, db).CreatePlanAsync(world.CaId, new BulkReissuePlanRequest(), Alice)).Id;
            var worker = new BulkReissueWorker(provider.GetRequiredService<IServiceScopeFactory>(), NullLogger<BulkReissueWorker>.Instance);

            await using var nodeA = world.Open();
            var held = await StartupPassLock.TryTakeAsync(nodeA, BulkReissueService.LockClass, BulkReissueService.LockKey(world.CaId), CancellationToken.None);
            Assert.NotNull(held);
            await using (var nodeB = world.Open())
            {
                Assert.Null(await StartupPassLock.TryTakeAsync(nodeB, BulkReissueService.LockClass, BulkReissueService.LockKey(world.CaId), CancellationToken.None));
                // The lock is the CA's: another CA's is free.
                await using var other = await StartupPassLock.TryTakeAsync(nodeB, BulkReissueService.LockClass, BulkReissueService.LockKey(Guid.NewGuid()), CancellationToken.None);
                Assert.NotNull(other);
            }

            Assert.Equal(BulkReissueStep.Waiting, await worker.StepUnderLockAsync(planId, world.CaId, CancellationToken.None));
            Assert.True(await worker.RunPendingAsync(CancellationToken.None));
            await using (var db = world.Open())
                Assert.Equal(BulkReissueStates.Planning, (await db.BulkReissueRuns.AsNoTracking().SingleAsync(r => r.Id == planId)).State);

            await held!.DisposeAsync();
            Assert.False(await worker.RunPendingAsync(CancellationToken.None));
            await using (var db = world.Open())
                Assert.Equal(BulkReissueStates.Planned, (await db.BulkReissueRuns.AsNoTracking().SingleAsync(r => r.Id == planId)).State);
        });

    /// <summary>The service a step would get: over <paramref name="db"/>, with the world's issuance over the same context.</summary>
    private static BulkReissueService Service(PostgresIssuanceRaceTests.RaceWorld world, ModularCADbContext db) => new(
        db, world.Issuance(db), NameConstraintIssuanceTests.IssuanceWorld.RevokingRevocation.Over(db),
        new QuotaService(db, new RecordingAlertService(), NullLogger<QuotaService>.Instance),
        new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance),
        world.Signer, new RecordingAuditService(), new NoopNotificationService(), NullLogger<BulkReissueService>.Instance)
    {
        Delay = (_, _) => Task.CompletedTask,
    };

    private static async Task<int> StepUntilDoneAsync(PostgresIssuanceRaceTests.RaceWorld world, Guid id)
    {
        for (var steps = 1; ; steps++)
        {
            await using var db = world.Open();
            if (await Service(world, db).StepAsync(id) != BulkReissueStep.More)
                return steps;
            Assert.True(steps < 100, "The bulk reissue did not end.");
        }
    }

    private static async Task OnPostgresAsync(Func<PostgresIssuanceRaceTests.RaceWorld, IServiceProvider, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_bulk");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            PostgresIssuanceRaceTests.RaceWorld? world = null;
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            services.AddScoped(sp => Service(world!, sp.GetRequiredService<ModularCADbContext>()));
            await using var provider = services.BuildServiceProvider();
            world = new PostgresIssuanceRaceTests.RaceWorld(connection, provider.GetRequiredService<IServiceScopeFactory>());
            await world.SeedAsync();
            await scenario(world, provider);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
