using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Npgsql;
using System.Text.Json;
using Xunit;
using F = ModularCA.Tests.Shared.CeremonyParametersFixtures;
using RenameMigration = ModularCA.Database.Migrations.RenameTenantToSpace;

namespace ModularCA.Tests.Database;

/// <summary>
/// A <see cref="FactAttribute"/> that runs only when <see cref="Variable"/> is set, and is
/// otherwise reported as skipped with the reason.
/// </summary>
public sealed class RequiresEnvironmentFactAttribute : FactAttribute
{
    /// <summary>The environment variable that must hold a value for the test to run.</summary>
    public string Variable { get; }

    /// <summary>Skips the test unless <paramref name="variable"/> is set.</summary>
    public RequiresEnvironmentFactAttribute(string variable)
    {
        Variable = variable;
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(variable)))
            Skip = $"Opt-in: set {variable} to run.";
    }
}

/// <summary>
/// Opt-in upgrade tests against a real PostgreSQL server. Skipped unless an environment variable
/// names a server.
/// </summary>
/// <remarks>
/// <para>
/// <c>MODULARCA_TEST_PG</c> holds a connection string to a server where the user may create and
/// drop databases (the <c>Database</c> in it is only used to connect). The fresh-install test
/// creates two throwaway databases, applies the frozen baselines only, seeds the 0.3.x shape
/// with SQL written against the baseline schema (not through the current model, which later
/// migrations change), then applies the later migrations one stage at a time through the same
/// code the control role uses, checking each stage in SQL at that stage's migration. The
/// databases are dropped afterwards.
/// </para>
/// <para>
/// <c>MODULARCA_TEST_PG_REHEARSAL</c> holds a connection string to a copy of a real
/// application database, restored from a dump of staging. That test migrates the copy to latest
/// and checks that nothing was lost. It changes the database it is pointed at, so point it only
/// at a disposable restore. <c>MODULARCA_TEST_PG_REHEARSAL_AUDIT</c> optionally does the same
/// for the audit database. See docs/architecture/postgresql-migration.md.
/// </para>
/// <para>
/// The tests are in nested classes, one per subject, so xUnit runs the groups beside each other
/// (a class is a collection, and the tests of one collection run one after another). This class
/// holds what they share: the names, the seed SQL and the helpers. A filter on
/// <c>PostgresUpgradeHarnessTests</c> still selects them all.
/// </para>
/// </remarks>
public class PostgresUpgradeHarnessTests
{
    /// <summary>The application context's frozen baseline, applied by production on 2026-09-19.</summary>
    public const string AppBaseline = "20260919181506_InitialCreate";

    /// <summary>The audit context's frozen baseline, applied by production on 2026-09-19.</summary>
    public const string AuditBaseline = "20260919181510_InitialAuditSchema";

    /// <summary>The name of the 0.4.0 S2 migration that retires tenant hostnames.</summary>
    public const string RetireTenantHostnames = "RetireTenantHostnames";

    /// <summary>The name of the 0.4.0 S3 migration that folds the system tenant into the instance.</summary>
    public const string FoldSystemTenant = "FoldSystemTenant";

    /// <summary>The 0.4.0 S4 migration's name, without its timestamp.</summary>
    public const string InstanceUniqueCaNames = "InstanceUniqueCaNames";

    /// <summary>The 0.4.0 S6 migration that renames tenant to space, without its timestamp.</summary>
    public const string RenameTenantToSpace = "RenameTenantToSpace";

    /// <summary>The 0.4.0 migration that binds each ACME account to a CA, without its timestamp.</summary>
    public const string BindAcmeAccountsToCa = "BindAcmeAccountsToCa";

    /// <summary>The 0.4.1 migration that adds named API keys, the one before <see cref="SshKeyStorage"/>, without its timestamp.</summary>
    public const string ApiKeys = "ApiKeys";

    /// <summary>The 0.4.2 migration that records where each SSH CA key is held, without its timestamp.</summary>
    public const string SshKeyStorage = "SshKeyStorage";

    /// <summary>The 0.4.2 migration that adds the summary of an SSH certificate decision to the signer's audit, without its timestamp.</summary>
    public const string SignerAuditSummary = "SignerAuditSummary";

    /// <summary>The 0.4.2 migration that adds the record of each SSH CA key imported from a file, without its timestamp.</summary>
    public const string SshKeyImports = "SshKeyImports";

    /// <summary>The 0.4.2 migration that adds SSH login name grants and who a certificate is for, without its timestamp.</summary>
    public const string SshLoginNames = "SshLoginNames";

    /// <summary>The 0.4.2 migration that adds when an SSH certificate was revoked, without its timestamp.</summary>
    public const string SshCertificateRevokedAt = "SshCertificateRevokedAt";

    /// <summary>The 0.4.2 migration that adds the advisory review date of an SSH CA key, without its timestamp.</summary>
    public const string SshCaKeyReviewBy = "SshCaKeyReviewBy";

    /// <summary>The 0.4.2 migration that adds the certificate type of an SSH request profile and an SSH certificate profile, without its timestamp.</summary>
    public const string SshProfileCertificateType = "SshProfileCertificateType";

    /// <summary>The 0.4.2 migration that lets a CA name the profiles of its own certificates, without its timestamp.</summary>
    public const string CaInfrastructureCertProfiles = "CaInfrastructureCertProfiles";

    /// <summary>The 0.4.2 migration that adds the purpose-specific certificate profiles to an install that predates them, without its timestamp.</summary>
    public const string StandardCertProfilesMigration = "StandardCertProfiles";

    /// <summary>The 0.4.2 migration that adds retiring a certificate and dismissing its expiry warning, without its timestamp.</summary>
    public const string CertificateRetireAndDismiss = "CertificateRetireAndDismiss";

    /// <summary>The 0.4.3 migration that adds profile-driven expiry warnings, without its timestamp.</summary>
    public const string ProfileExpiryWarnings = "ProfileExpiryWarnings";

    /// <summary>The 0.4.4 migration that adds each account's password source, without its timestamp.</summary>
    public const string UserPasswordSource = "UserPasswordSource";

    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string RehearsalVariable = "MODULARCA_TEST_PG_REHEARSAL";
    private const string RehearsalAuditVariable = "MODULARCA_TEST_PG_REHEARSAL_AUDIT";

    /// <summary>
    /// <c>BulkReissue</c> (0.4.7): the tables of the bulk reissue appear, empty, and nothing
    /// else changes. The model reads and writes them; the unique index over the runs under way
    /// lets one run at a time for a source CA and frees the CA when the run ends; the rows of a
    /// run go with it; and the partial indexes carry the predicates the model declares.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class BulkReissue
    {
        /// <summary>The migration before <c>BulkReissue</c>.</summary>
        private const string Before = "StoredKeyWrapMarker";
        private const string Migration = "BulkReissue";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_tables_appear_empty_and_one_run_at_a_time_holds_a_source_ca()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM information_schema.tables WHERE table_name IN ('BulkReissueRuns', 'BulkReissueItems')"));
                var tablesBefore = await TextAsync(app, "SELECT count(*)::text FROM information_schema.tables WHERE table_schema = 'public'");
                var columnsBefore = await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'");

                await MigrateThroughAsync(app, Migration);

                Assert.Equal((int.Parse(tablesBefore) + 2).ToString(), await TextAsync(app, "SELECT count(*)::text FROM information_schema.tables WHERE table_schema = 'public'"));
                Assert.Equal(columnsBefore, await TextAsync(app,
                    "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public' AND table_name NOT IN ('BulkReissueRuns', 'BulkReissueItems')"));
                Assert.Empty(await app.BulkReissueRuns.AsNoTracking().ToListAsync());
                Assert.Empty(await app.BulkReissueItems.AsNoTracking().ToListAsync());

                // A plan and its rows, written and read through the model.
                var sourceCa = Guid.NewGuid();
                var first = new BulkReissueRunEntity { SourceCaId = sourceCa, TargetCaId = sourceCa, State = BulkReissueStates.Running, CreatedAt = DateTime.UtcNow, CertificatesPerMinute = 600, CreatedBy = "alice" };
                var certificate = Guid.NewGuid();
                app.BulkReissueRuns.Add(first);
                app.BulkReissueItems.AddRange(
                    new BulkReissueItemEntity { RunId = first.Id, CertificateId = certificate, Plan = BulkReissuePlanOutcomes.WouldReissue },
                    new BulkReissueItemEntity { RunId = first.Id, CertificateId = Guid.NewGuid(), Plan = BulkReissuePlanOutcomes.Refused, PlanReason = "KeyNotAllowed", Detail = new string('x', BulkReissueItemEntity.DetailMaxLength) });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();
                var read = await app.BulkReissueRuns.AsNoTracking().Include(r => r.Items).SingleAsync();
                Assert.Equal((BulkReissueStates.Running, 2, "{}"), (read.State, read.Items.Count, read.ParametersJson));
                Assert.Equal(DateTimeKind.Utc, read.CreatedAt.Kind);

                // A second run of the same source CA is refused by the database; one of another CA is not.
                app.BulkReissueRuns.Add(new BulkReissueRunEntity { SourceCaId = sourceCa, TargetCaId = sourceCa, State = BulkReissueStates.Canceling, CreatedAt = DateTime.UtcNow });
                var refused = await Assert.ThrowsAsync<DbUpdateException>(() => app.SaveChangesAsync());
                Assert.Equal(PostgresErrorCodes.UniqueViolation, Assert.IsType<PostgresException>(refused.InnerException).SqlState);
                app.ChangeTracker.Clear();
                app.BulkReissueRuns.Add(new BulkReissueRunEntity { SourceCaId = Guid.NewGuid(), TargetCaId = sourceCa, State = BulkReissueStates.Running, CreatedAt = DateTime.UtcNow });
                // Plans of the same CA that are not running are as many as asked for.
                app.BulkReissueRuns.Add(new BulkReissueRunEntity { SourceCaId = sourceCa, TargetCaId = sourceCa, State = BulkReissueStates.Planned, CreatedAt = DateTime.UtcNow });
                app.BulkReissueRuns.Add(new BulkReissueRunEntity { SourceCaId = sourceCa, TargetCaId = sourceCa, State = BulkReissueStates.Planning, CreatedAt = DateTime.UtcNow });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                // When the run has ended the CA is free for the next.
                var ended = await app.BulkReissueRuns.SingleAsync(r => r.Id == first.Id);
                ended.State = BulkReissueStates.Completed;
                await app.SaveChangesAsync();
                var next = await app.BulkReissueRuns.SingleAsync(r => r.SourceCaId == sourceCa && r.State == BulkReissueStates.Planned);
                next.State = BulkReissueStates.Running;
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                // One row for a certificate in a plan; the same certificate in another plan is another row.
                await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
                    $"INSERT INTO \"BulkReissueItems\" (\"RunId\", \"CertificateId\", \"Plan\") VALUES ('{first.Id}', '{certificate}', 'WouldReissue')"));
                await ExecAsync(app, $"INSERT INTO \"BulkReissueItems\" (\"RunId\", \"CertificateId\", \"Plan\") VALUES ('{next.Id}', '{certificate}', 'WouldReissue')");

                foreach (var (table, index, predicate) in new[]
                {
                    ("BulkReissueRuns", "IX_BulkReissueRuns_OneActivePerSourceCa", "'Running'"),
                    ("BulkReissueRuns", "IX_BulkReissueRuns_Work", "'Planning'"),
                    ("BulkReissueItems", "IX_BulkReissueItems_Pending", "\"Outcome\" IS NULL"),
                })
                {
                    var definition = await TextAsync(app, $"SELECT indexdef FROM pg_indexes WHERE tablename = '{table}' AND indexname = '{index}'");
                    Assert.Contains(" WHERE ", definition);
                    Assert.Contains(predicate, definition);
                }
                Assert.Contains("UNIQUE", await TextAsync(app, "SELECT indexdef FROM pg_indexes WHERE indexname = 'IX_BulkReissueRuns_OneActivePerSourceCa'"));

                // The rows of a run go with the run.
                await ExecAsync(app, $"DELETE FROM \"BulkReissueRuns\" WHERE \"Id\" = '{first.Id}'");
                Assert.Equal(1, await app.BulkReissueItems.AsNoTracking().CountAsync());

                // The migration has no SQL of its own: it writes no row.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                Assert.Empty(assembly.CreateMigration(type, app.Database.ProviderName!).UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    private static readonly Guid SystemTenant = Guid.Parse("00000000-0000-0000-0000-00000000a001");
    private static readonly Guid OrgTenant = Guid.Parse("00000000-0000-0000-0000-00000000a002");
    private static readonly Guid RootCa = Guid.Parse("00000000-0000-0000-0000-00000000b001");
    private static readonly Guid SystemGroup = Guid.Parse("00000000-0000-0000-0000-00000000c001");
    private static readonly Guid OrgAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c002");
    private static readonly Guid CaAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c003");
    private static readonly Guid Operator = Guid.Parse("00000000-0000-0000-0000-00000000d001");
    private static readonly Guid SysCa = Guid.Parse("00000000-0000-0000-0000-00000000b002");
    private static readonly Guid SshCa = Guid.Parse("00000000-0000-0000-0000-00000000b003");
    private static readonly Guid SysAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c004");
    private static readonly Guid SysOperatorGroup = Guid.Parse("00000000-0000-0000-0000-00000000c005");
    private static readonly Guid SysAuditorGroup = Guid.Parse("00000000-0000-0000-0000-00000000c006");
    private static readonly Guid SysCaAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c007");
    private static readonly Guid SshAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c008");
    private static readonly Guid OrgSystemAdmin = Guid.Parse("00000000-0000-0000-0000-00000000c009");
    private static readonly Guid OrgSystemOperator = Guid.Parse("00000000-0000-0000-0000-00000000c00a");
    private static readonly Guid OrgSystemAuditor = Guid.Parse("00000000-0000-0000-0000-00000000c00b");
    private static readonly Guid OrgSystemUser = Guid.Parse("00000000-0000-0000-0000-00000000c00c");
    private static readonly Guid BuiltInRole = Guid.Parse("00000000-0000-0000-0000-00000000e001");
    private static readonly Guid CustomRole = Guid.Parse("00000000-0000-0000-0000-00000000e002");
    private static readonly Guid SysAdminRoleAssignment = Guid.Parse("00000000-0000-0000-0000-00000000e003");
    private static readonly Guid CaScopedGrant = Guid.Parse("00000000-0000-0000-0000-00000000e004");
    private static readonly Guid Realm = Guid.Parse("00000000-0000-0000-0000-00000000e005");
    private static readonly Guid BoundProfile = Guid.Parse("00000000-0000-0000-0000-00000000e006");
    private static readonly Guid Token = Guid.Parse("00000000-0000-0000-0000-00000000e007");
    private static readonly Guid ExecutedCeremony = Guid.Parse("00000000-0000-0000-0000-00000000e008");
    private static readonly Guid ServiceIdentity = Guid.Parse("00000000-0000-0000-0000-00000000d002");
    private static readonly Guid ForeignSigningProfile = Guid.Parse("00000000-0000-0000-0000-00000000e009");
    private static readonly Guid OrgOperatorGroup = Guid.Parse("00000000-0000-0000-0000-00000000c00d");
    private static readonly Guid OrgAuditorGroup = Guid.Parse("00000000-0000-0000-0000-00000000c00e");
    private static readonly Guid OrgUserGroup = Guid.Parse("00000000-0000-0000-0000-00000000c00f");
    private static readonly Guid MismatchedOrgGroup = Guid.Parse("00000000-0000-0000-0000-00000000c010");
    private static readonly Guid ControlledCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f001");
    private static readonly Guid CaCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f002");
    private static readonly Guid SshCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f003");
    private static readonly Guid RevokeCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f004");
    private static readonly Guid PolicyCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f005");
    private static readonly Guid InstancePolicyCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f006");
    private static readonly Guid QuorumCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f007");
    private static readonly Guid BadCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f008");
    private static readonly Guid NulCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f009");
    private static readonly Guid NulSshCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f00a");
    private static readonly Guid SecondOrgTenant = Guid.Parse("00000000-0000-0000-0000-00000000a004");
    private static readonly Guid SecondRootCa = Guid.Parse("00000000-0000-0000-0000-00000000b004");
    private static readonly Guid SecondOrgAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c011");
    private static readonly Guid SecondOrgUserGroup = Guid.Parse("00000000-0000-0000-0000-00000000c012");
    private static readonly Guid SecondCaAdminGroup = Guid.Parse("00000000-0000-0000-0000-00000000c013");
    private static readonly Guid AcmeProfile = Guid.Parse("00000000-0000-0000-0000-00000000e00a");
    private static readonly Guid SecondProfile = Guid.Parse("00000000-0000-0000-0000-00000000e00b");
    private static readonly Guid AcmeCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f00b");
    private static readonly Guid SecondCeremony = Guid.Parse("00000000-0000-0000-0000-00000000f00c");
    private static readonly Guid MixedCaseCa = Guid.Parse("00000000-0000-0000-0000-00000000b005");
    private static readonly Guid ZetaDefaultCa = Guid.Parse("00000000-0000-0000-0000-00000000b006");
    private static readonly Guid RetiredDefaultCa = Guid.Parse("00000000-0000-0000-0000-00000000b007");
    private static readonly Guid DisabledDefaultCa = Guid.Parse("00000000-0000-0000-0000-00000000b008");
    private static readonly Guid ReservedDefaultCa = Guid.Parse("00000000-0000-0000-0000-00000000b009");
    private static readonly Guid SshDefaultCa = Guid.Parse("00000000-0000-0000-0000-00000000b00a");
    private static readonly Guid MixedCaseAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac01");
    private static readonly Guid PaddedAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac02");
    private static readonly Guid RetiredAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac03");
    private static readonly Guid GoneAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac04");
    private static readonly Guid LabelLessAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac05");
    private static readonly Guid BlankLabelAccount = Guid.Parse("00000000-0000-0000-0000-00000000ac06");

    /// <summary>The seeded organisation tenant.</summary>
    internal static Guid OrgTenantId => OrgTenant;

    /// <summary>The seeded organisation's root CA.</summary>
    internal static Guid RootCaId => RootCa;

    /// <summary>
    /// A second organisation tenant, Initech, with a policy unlike Acme's and the system tenant's:
    /// its root CA, two <c>org-initech-*</c> groups (the operator in one) and its CA's group. For
    /// each organisation, a profile bound to its root CA and an open ceremony scoped to it. Run
    /// after <see cref="SeedFoldSql"/>.
    /// </summary>
    internal static string SeedSecondOrganisationSql => $$"""

        INSERT INTO "Tenants" ("Id","Name","Slug","Description","IsEnabled","IsSystemTenant","CanBeDeleted","CreatedAt",
            "MaxCertificateAuthorities","MaxCertificatesTotal","MaxUsers","MaxValidityDays","ValidityCeilingBehavior",
            "RequireKeyCeremony","CeremonyRequiredApprovals","UserCeremonyRequiredApprovals","IsDeleted")
        VALUES ('{{SecondOrgTenant}}','Initech','initech','Second organisation',true,false,true,now(),0,0,0,397,0,true,4,3,false);

        INSERT INTO "CertificateAuthorities" ("Id","Name","Label","IsDefault","Type","IsEnabled","KeyStorageType","IsSshCa","TenantId","IsDeleted")
        VALUES ('{{SecondRootCa}}','Initech Root CA','initech-root',false,'Root',true,'Software',false,'{{SecondOrgTenant}}',false);

        INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
            "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
        VALUES ('{{SecondOrgAdminGroup}}','org-initech-admin','Org Initech Admin',NULL,'Administrator',false,false,true,1,0,0,now(),'{{SecondOrgTenant}}'),
               ('{{SecondOrgUserGroup}}','org-initech-user','Organisation Initech User',NULL,'Requester',false,false,true,1,0,0,now(),'{{SecondOrgTenant}}'),
               ('{{SecondCaAdminGroup}}','ca-initech-root-admin','CA initech-root Admin','{{SecondRootCa}}','Administrator',false,false,true,1,0,0,now(),'{{SecondOrgTenant}}');

        INSERT INTO "CaGroupMembers" ("Id","GroupId","UserId","AddedAt")
        VALUES (gen_random_uuid(),'{{SecondOrgAdminGroup}}','{{Operator}}',now());

        INSERT INTO "CertProfiles" ("Id","Name","Description","IsCaProfile","KeyUsages","ExtendedKeyUsages","AllowedKeyAlgorithms",
            "AllowedKeySizes","AllowedSignatureAlgorithms","CreatedAt","Revision","UpdatedAt","CanBeDeleted","ProfileHash","CtEnabled",
            "AllowWildcard","InheritanceEnabled","TenantId","CertificateAuthorityId")
        VALUES ('{{AcmeProfile}}','Acme Leaf','bound to the Acme root',false,'[]','[]','[]','[]','[]',now(),1,now(),true,'',false,false,false,'{{OrgTenant}}','{{RootCa}}'),
               ('{{SecondProfile}}','Initech Leaf','bound to the Initech root',false,'[]','[]','[]','[]','[]',now(),1,now(),true,'',false,false,false,'{{SecondOrgTenant}}','{{SecondRootCa}}');

        INSERT INTO "KeyCeremonies" ("Id","OperationType","Description","TargetEntityId","InitiatedByUserId","InitiatedByUsername",
            "RequiredApprovals","CurrentApprovals","Status","CreatedAt","ExpiresAt","ParametersJson","ApprovalsJson","TenantId")
        VALUES ('{{AcmeCeremony}}','RevokeCa','x','{{RootCa}}','{{Operator}}','operator',2,0,'Pending',now(),now() + interval '1 day',
                   '{"TenantId":"{{OrgTenant}}"}','[]','{{OrgTenant}}'),
               ('{{SecondCeremony}}','RevokeCa','x','{{SecondRootCa}}','{{Operator}}','operator',4,0,'Pending',now(),now() + interval '1 day',
                   '{"tenantId":"{{SecondOrgTenant}}"}','[]','{{SecondOrgTenant}}');
        """;

    /// <summary>The upgrade from the 0.3.x shape as a whole: stage by stage, through the dry run and the startup gate, and what stops it.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Four)]
    public sealed class Stages
    {
        /// <summary>
        /// The upgrade, one stage at a time: each stage's assertions run at that stage's migration, in
        /// SQL against that stage's names, so a later rename cannot break an earlier stage's checks.
        /// The audit database is seeded at its baseline with records hashed by the real
        /// <see cref="AuditHashChainService.ComputeHash"/>: the instance chain and two tenant chains,
        /// which the control role's start then seals. Before the S6 rename, open ceremonies in every
        /// stored shape and casing, the space's <c>org-*</c> groups and a signer audit row are added;
        /// after it, an LDAP mapping that still names an <c>org-*</c> group is synced.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Baseline_with_a_030_shape_migrates_stage_by_stage()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var suffix = Guid.NewGuid().ToString("N")[..12];
            var appName = $"modularca_upgrade_app_{suffix}";
            var auditName = $"modularca_upgrade_audit_{suffix}";

            await CreateDatabaseAsync(server, appName);
            await CreateDatabaseAsync(server, auditName);
            try
            {
                await using (var app = CreateApp(WithDatabase(server, appName)))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    Assert.Equal([AppBaseline], await app.Database.GetAppliedMigrationsAsync());

                    await ExecAsync(app, Seed030Sql + SeedFoldSql);
                    Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"TenantHostnames\""));
                    Assert.Equal(12, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\""));

                    await MigrateThroughAsync(app, RetireTenantHostnames);
                    Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'TenantHostnames'"));

                    await MigrateThroughAsync(app, FoldSystemTenant);
                    await AssertFoldedAsync(app);

                    await MigrateThroughAsync(app, InstanceUniqueCaNames);
                    await AssertInstanceUniqueAsync(app);

                    await ExecAsync(app, SeedRenameSql);
                    var before = await RowValuesAsync(app, renamed: false);
                    await MigrateThroughAsync(app, RenameTenantToSpace);
                    await AssertRenamedAsync(app, before);

                    await MigrateToLatestAsync(app, "application");
                    await AssertCatalogMatchesModelAsync(app);
                    await AssertLegacyLdapMappingStillGrantsAsync(app);
                }

                await using (var audit = CreateAudit(WithDatabase(server, auditName)))
                {
                    await audit.GetService<IMigrator>().MigrateAsync(AuditBaseline);
                    Assert.Equal([AuditBaseline], await audit.Database.GetAppliedMigrationsAsync());
                    await SeedAuditChainsAsync(audit, AuditTenantChains);

                    await MigrateToLatestAsync(audit, "audit");
                    await AssertAuditChainsSealedAsync(audit, AuditTenantChains);
                }
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
                await DropDatabaseAsync(server, auditName);
            }
        }

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_tenant_hostname_row_stops_the_upgrade_with_3_through_the_startup_gate_and_nothing_is_applied()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var suffix = Guid.NewGuid().ToString("N")[..12];
            var appName = $"modularca_upgrade_app_{suffix}";

            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                await using (var app = CreateApp(connection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    // Fixture SQL written in this file from its own constants; nothing in it comes from input.
                    var seed = Seed030Sql + SeedTenantHostnameSql;
                    await app.Database.ExecuteSqlRawAsync(seed);
                }

                using var log = new CapturedSerilog();
                var exit = await SchemaStartupApi.EnforceAllAsync(
                    [("application", DatabaseKind.Application, Instance(connection))], true, new SchemaConfig { WaitSeconds = 1 });

                Assert.Equal(3, exit);
                Assert.True(log.Events.Any(e => e.Text.Contains("This instance has 1 tenant hostname(s)", StringComparison.Ordinal)),
                    string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}")));
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal([AppBaseline], await app.Database.GetAppliedMigrationsAsync());
                    Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"TenantHostnames\""));
                }
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A 0.3.x database where a later migration refuses (<c>InstanceUniqueCaNames</c> P1, a label
        /// two CAs share) after <c>RetireTenantHostnames</c> and <c>FoldSystemTenant</c> pass: the dry
        /// run lists P1 with its message and P2 (the same label, also shared up to case) as also found,
        /// skips the rest of the migration, whose unique index the duplicate breaks, then stops at
        /// <c>RenameTenantToSpace</c>, which renames an index the skipped steps would have created. It
        /// applies nothing and leaves no lock behind; then <c>--upgrade-check</c> and the control
        /// role's start both refuse with 3 and list the same, still applying nothing.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_later_refusal_is_caught_by_the_dry_run_and_nothing_is_applied()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var p1 = RefusedUniqueness().Single(r => (string)r[0] == "P1");
            var expected = (string)p1[2];
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                string refusing, rename;
                await using (var app = CreateApp(connection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql + (string)p1[1]);
                    refusing = MigrationId(app, InstanceUniqueCaNames);
                    rename = MigrationId(app, RenameTenantToSpace);

                    var result = await SchemaVersionGate.DryRunPendingAsync(app);

                    Assert.False(result.Passed);
                    Assert.Equal([(refusing, "P1", false), (refusing, "P2", true)], result.Refusals.Select(r => (r.Migration, r.Check, r.AlsoFound)));
                    Assert.Contains(expected, result.Refusals[0].Message);
                    var skip = Assert.Single(result.Skipped);
                    Assert.Equal((refusing, PostgresErrorCodes.UniqueViolation), (skip.Migration, SchemaFailure.SqlState(skip.Error)));
                    Assert.Equal(rename, result.Migration);
                    Assert.True(result.Stopped);
                    Assert.Equal([MigrationId(app, RetireTenantHostnames), MigrationId(app, FoldSystemTenant)], result.Rehearsed);
                    await AssertNothingAppliedAsync(app);
                }
                await AssertNoLockHeldAsync(connection);

                var output = new StringWriter();
                var target = ("application", DatabaseKind.Application, Instance(connection));
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync([target], new SchemaConfig(), output));
                var report = output.ToString();
                Assert.Contains($"UPGRADE CHECK: REFUSED (application: migration {refusing} refuses; then migration {rename} fails, "
                    + "and the checks after it could not run). Nothing was changed.", report);
                Assert.Contains($"1 of 2: migration {refusing} (P1) refuses: {expected}", report);
                Assert.Contains($"2 of 2, also found: migration {refusing} (P2) refuses: ", report);
                Assert.Contains($"Skipped: the rest of migration {refusing}, from command 6 of ", report);
                Assert.Contains("which may follow from the steps skipped above. The checks after this point could not run.", report);
                Assert.Contains("nothing was applied", report);

                using var log = new CapturedSerilog();
                Assert.Equal(3, await SchemaStartupApi.EnforceAllAsync([target], true, new SchemaConfig { WaitSeconds = 1 }));
                var events = string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}"));
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, expected), events);
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, $"1 of 2: migration {refusing} (P1) refuses: "), events);
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, $"2 of 2, also found: migration {refusing} (P2) refuses: "), events);
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, "nothing was applied to either database"), events);
                await using (var app = CreateApp(connection))
                    await AssertNothingAppliedAsync(app);
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A refusal raised after the renames of its own migration (<c>RenameTenantToSpace</c> P2, a
        /// taken group name), followed by its knock-on (the group rename then breaks the unique index
        /// on group names): the dry run reports the refusal and the skipped rest of the migration, not a
        /// crash and not a second problem, and rolls back the renames and every earlier migration with
        /// them. <c>--upgrade-check</c> lists the same and exits 3; nothing stopped it early.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_refusal_after_renames_in_the_same_migration_leaves_every_name_as_it_was()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var taken = RefusedRenames().Single(r => (string)r[0] == "P2 taken");
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                string rename;
                List<string> before;
                await using (var app = CreateApp(connection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql + (string)taken[1]);
                    rename = MigrationId(app, RenameTenantToSpace);
                    before = await FingerprintAsync(app);

                    var result = await SchemaVersionGate.DryRunPendingAsync(app);

                    Assert.False(result.Passed);
                    Assert.False(result.Stopped);
                    Assert.Null(result.Migration);
                    Assert.Equal(result.Pending.Where(id => id != rename), result.Rehearsed);
                    var refusal = Assert.Single(result.Refusals);
                    Assert.Equal((rename, "P2", false), (refusal.Migration, refusal.Check, refusal.AlsoFound));
                    Assert.Contains((string)taken[2], refusal.Message);
                    var skip = Assert.Single(result.Skipped);
                    Assert.Equal((rename, PostgresErrorCodes.UniqueViolation), (skip.Migration, SchemaFailure.SqlState(skip.Error)));
                    await AssertNothingAppliedAsync(app);
                }
                await AssertNoLockHeldAsync(connection);

                var output = new StringWriter();
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync(
                    [("application", DatabaseKind.Application, Instance(connection))], new SchemaConfig(), output));
                var report = output.ToString();
                Assert.Contains($"UPGRADE CHECK: REFUSED (application: migration {rename} refuses). Nothing was changed.", report);
                Assert.Contains($"1 of 1: migration {rename} (P2) refuses: {(string)taken[2]}", report);
                Assert.Contains($"Skipped: the rest of migration {rename}, from command ", report);
                Assert.Contains("Those steps depend on fixing that refusal; they are checked once it is fixed.", report);
                Assert.DoesNotContain("could not run", report);
                Assert.DoesNotContain("also found", report);
                await using (var app = CreateApp(connection))
                    Assert.Equal(before, await FingerprintAsync(app));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// Two independent refusals in different migrations, a tenant hostname
        /// (<c>RetireTenantHostnames</c>) and a label two CAs share (<c>InstanceUniqueCaNames</c> P1):
        /// one <c>--upgrade-check</c> run lists both, numbered, the second as also found, exits 3, and
        /// leaves every row and catalog entry of the database as it was. The control role's start
        /// refuses with the same list in the journal, still changing nothing.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task One_upgrade_check_lists_refusals_from_different_migrations_and_changes_nothing()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var p1 = RefusedUniqueness().Single(r => (string)r[0] == "P1");
            const string hostnames = "This instance has 1 tenant hostname(s), which 0.4.0 no longer serves.";
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                string retire, unique;
                List<string> before;
                await using (var app = CreateApp(connection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql + SeedTenantHostnameSql + (string)p1[1]);
                    retire = MigrationId(app, RetireTenantHostnames);
                    unique = MigrationId(app, InstanceUniqueCaNames);
                    before = await FingerprintAsync(app);

                    var result = await SchemaVersionGate.DryRunPendingAsync(app);

                    Assert.Equal([(retire, null, false), (unique, "P1", true), (unique, "P2", true)],
                        result.Refusals.Select(r => (r.Migration, r.Check, r.AlsoFound)));
                    Assert.StartsWith(hostnames, result.Refusals[0].Message);
                    Assert.Contains((string)p1[2], result.Refusals[1].Message);
                    Assert.Equal(unique, Assert.Single(result.Skipped).Migration);
                    Assert.Equal([MigrationId(app, FoldSystemTenant)], result.Rehearsed);
                    Assert.Equal(before, await FingerprintAsync(app));
                }

                var output = new StringWriter();
                var target = ("application", DatabaseKind.Application, Instance(connection));
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync([target], new SchemaConfig(), output));
                var report = output.ToString();
                Assert.Contains("found 3 refusal(s); fix each, then check again:", report);
                Assert.Contains($"1 of 3: migration {retire} refuses: {hostnames}", report);
                Assert.Contains($"2 of 3, also found: migration {unique} (P1) refuses: {(string)p1[2]}", report);
                Assert.Contains($"3 of 3, also found: migration {unique} (P2) refuses: ", report);
                Assert.Contains("\"Also found\" refusals came after an earlier refusal", report);
                Assert.Contains($"UPGRADE CHECK: REFUSED (application: migrations {retire}, {unique} refuse; then migration ", report);
                Assert.Single(report.Split('\n'), l => l.StartsWith("UPGRADE CHECK: ", StringComparison.Ordinal));
                await using (var app = CreateApp(connection))
                    Assert.Equal(before, await FingerprintAsync(app));

                using var log = new CapturedSerilog();
                Assert.Equal(3, await SchemaStartupApi.EnforceAllAsync([target], true, new SchemaConfig { WaitSeconds = 1 }));
                var events = string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}"));
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, $"1 of 3: migration {retire} refuses: {hostnames}"), events);
                Assert.True(log.Has(Serilog.Events.LogEventLevel.Fatal, $"2 of 3, also found: migration {unique} (P1) refuses: {(string)p1[2]}"), events);
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(before, await FingerprintAsync(app));
                    await AssertNothingAppliedAsync(app);
                }
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// An error that is not a refusal, with no refusal before it (an index of the name
        /// <c>InstanceUniqueCaNames</c> creates already exists): the dry run stops there and says the
        /// checks after it could not run, so the refusal <c>RenameTenantToSpace</c> P2 would raise
        /// later (a taken group name) is not reported, and nothing is changed.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task An_error_with_no_refusal_before_it_stops_the_check_and_says_the_rest_could_not_run()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var taken = RefusedRenames().Single(r => (string)r[0] == "P2 taken");
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                string unique;
                List<string> before;
                await using (var app = CreateApp(connection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql + (string)taken[1]
                        + "CREATE INDEX \"IX_CertificateAuthorities_LabelLower\" ON \"CertificateAuthorities\" (\"Name\");");
                    unique = MigrationId(app, InstanceUniqueCaNames);
                    before = await FingerprintAsync(app);

                    var result = await SchemaVersionGate.DryRunPendingAsync(app);

                    Assert.Empty(result.Refusals);
                    Assert.Empty(result.Skipped);
                    Assert.True(result.Stopped);
                    Assert.Equal(unique, result.Migration);
                    Assert.Equal(6, result.Command);
                    Assert.Equal(PostgresErrorCodes.DuplicateTable, SchemaFailure.SqlState(result.Error!));
                    Assert.Equal([MigrationId(app, RetireTenantHostnames), MigrationId(app, FoldSystemTenant)], result.Rehearsed);
                }

                var output = new StringWriter();
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync(
                    [("application", DatabaseKind.Application, Instance(connection))], new SchemaConfig(), output));
                var report = output.ToString();
                Assert.Contains($"The dry run of the application database failed at migration {unique}, command 6 of ", report);
                Assert.Contains("The checks after this point could not run.", report);
                Assert.Contains($"UPGRADE CHECK: REFUSED (application: migration {unique} fails). Nothing was changed.", report);
                Assert.DoesNotContain((string)taken[2], report);
                await using (var app = CreateApp(connection))
                    Assert.Equal(before, await FingerprintAsync(app));
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A clean 0.3.x database: the dry run passes and leaves it unchanged, the audit database's
        /// dry run passes, <c>--upgrade-check</c> exits 0 still changing nothing, refuses an integration
        /// key scoped to the system tenant (but not one scoped to the instance), and the control role's
        /// start then applies every migration.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_clean_030_database_passes_the_dry_run_unchanged_then_the_control_role_upgrades_it()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var suffix = Guid.NewGuid().ToString("N")[..12];
            var appName = $"modularca_upgrade_app_{suffix}";
            var auditName = $"modularca_upgrade_audit_{suffix}";
            await CreateDatabaseAsync(server, appName);
            await CreateDatabaseAsync(server, auditName);
            try
            {
                var appConnection = WithDatabase(server, appName);
                var auditConnection = WithDatabase(server, auditName);
                int pending, auditPending;
                List<string> before;
                await using (var app = CreateApp(appConnection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql);
                    pending = app.Database.GetMigrations().Count() - 1;
                    before = await FingerprintAsync(app);

                    var result = await SchemaVersionGate.DryRunPendingAsync(app);

                    Assert.True(result.Passed, result.Error?.ToString());
                    Assert.Empty(result.Refusals);
                    Assert.Empty(result.Skipped);
                    Assert.False(result.Stopped);
                    Assert.Equal(pending, result.Rehearsed.Count);
                    Assert.Equal(result.Pending, result.Rehearsed);
                    await AssertNothingAppliedAsync(app);
                }
                await using (var audit = CreateAudit(auditConnection))
                {
                    await audit.GetService<IMigrator>().MigrateAsync(AuditBaseline);
                    var result = await SchemaVersionGate.DryRunPendingAsync(audit);
                    Assert.True(result.Passed, result.Error?.ToString());
                    Assert.Equal(audit.Database.GetMigrations().Skip(1), result.Rehearsed);
                    auditPending = result.Rehearsed.Count;
                    Assert.Equal([AuditBaseline], await audit.Database.GetAppliedMigrationsAsync());
                }
                await AssertNoLockHeldAsync(appConnection);

                var targets = new[]
                {
                    ("application", DatabaseKind.Application, Instance(appConnection)),
                    ("audit", DatabaseKind.Audit, Instance(auditConnection)),
                };
                var output = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output));
                var report = output.ToString();
                Assert.Contains($"UPGRADE CHECK: PASS ({pending + auditPending} pending migration(s) would apply cleanly). Nothing was changed.", report);
                Assert.Contains($"would apply {auditPending} migration(s) cleanly.", report);
                Assert.DoesNotContain("REFUSED", report);
                Assert.Contains($"dry run: passed; {pending} migration(s) ran in one transaction and were rolled back.", report);

                // An integration key scoped to the system tenant is refused, read-only, with its remedy;
                // one scoped to the instance or an organisation is not.
                output = new StringWriter();
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output,
                    [("IntegrationApi.SpaceId", SystemTenant.ToString()), ("CertManager.SpaceId", OrgTenant.ToString())]));
                report = output.ToString();
                Assert.Contains("UPGRADE CHECK: REFUSED (configuration: IntegrationApi.SpaceId scoped to the system tenant). Nothing was changed.", report);
                Assert.Contains("Set IntegrationApi.SpaceId to 'instance'", report);
                Assert.DoesNotContain("CertManager.SpaceId (named", report);
                output = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output,
                    [("IntegrationApi.SpaceId", "instance"), ("CertManager.SpaceId", OrgTenant.ToString())]));
                Assert.Contains("no integration key is scoped to the system tenant or to a space that does not exist.", output.ToString());

                // Before the fold, a GUID that names no tenant at all is refused too.
                output = new StringWriter();
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output,
                    [("CertManager.SpaceId", Guid.NewGuid().ToString())]));
                Assert.Contains("UPGRADE CHECK: REFUSED (configuration: CertManager.SpaceId scoped to no existing space). Nothing was changed.", output.ToString());

                await using (var app = CreateApp(appConnection))
                {
                    await AssertNothingAppliedAsync(app);
                    Assert.Equal(before, await FingerprintAsync(app));
                }

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(appConnection))
                    Assert.Equal(SchemaVerdict.Current, SchemaVersionGate.Evaluate(await SchemaVersionGate.ReadAsync(app), appliesMigrations: true));
                await AssertNoLockHeldAsync(appConnection);

                // After the fold, as an enrollment host checks once the control host has upgraded: the
                // system tenant is gone, so its id, like any id naming no space, is refused read-only
                // with the remedy; the instance and an existing space pass.
                List<string> folded;
                await using (var app = CreateApp(appConnection))
                    folded = await FingerprintAsync(app);
                output = new StringWriter();
                Assert.Equal(3, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output,
                    [("IntegrationApi.SpaceId", SystemTenant.ToString()), ("CertManager.SpaceId", OrgTenant.ToString())]));
                report = output.ToString();
                Assert.Contains("UPGRADE CHECK: REFUSED (configuration: IntegrationApi.SpaceId scoped to no existing space). Nothing was changed.", report);
                Assert.Contains($"IntegrationApi.SpaceId (named IntegrationApi.TenantId before 0.4.0) is {SystemTenant}, which names no existing space", report);
                Assert.Contains("set IntegrationApi.SpaceId to 'instance'", report);
                Assert.Contains("otherwise set it to an existing space's id", report);
                Assert.DoesNotContain("CertManager.SpaceId (named", report);
                output = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output,
                    [("IntegrationApi.SpaceId", "instance"), ("CertManager.SpaceId", OrgTenant.ToString())]));
                Assert.Contains("no integration key is scoped to the system tenant or to a space that does not exist.", output.ToString());
                await using (var app = CreateApp(appConnection))
                    Assert.Equal(folded, await FingerprintAsync(app));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
                await DropDatabaseAsync(server, auditName);
            }
        }

        /// <summary>
        /// A 0.3.x database with the system tenant and two organisation tenants, each with a root CA,
        /// groups, a CA-bound profile and an open ceremony: the dry run passes unchanged,
        /// <c>--upgrade-check</c> exits 0, and the control role's start upgrades it. Each organisation
        /// is then a space with its own rows and policy, the instance has the system tenant's policy,
        /// and the three retired audit chains seal and verify.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Two_organisations_become_two_spaces_each_keeping_its_own_rows_and_policy()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var suffix = Guid.NewGuid().ToString("N")[..12];
            var appName = $"modularca_upgrade_app_{suffix}";
            var auditName = $"modularca_upgrade_audit_{suffix}";
            Guid[] chains = [OrgTenant, SecondOrgTenant, SystemTenant];
            await CreateDatabaseAsync(server, appName);
            await CreateDatabaseAsync(server, auditName);
            try
            {
                var appConnection = WithDatabase(server, appName);
                var auditConnection = WithDatabase(server, auditName);
                await using (var app = CreateApp(appConnection))
                {
                    await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                    await ExecAsync(app, Seed030Sql + SeedFoldSql + SeedSecondOrganisationSql);
                    var result = await SchemaVersionGate.DryRunPendingAsync(app);
                    Assert.True(result.Passed, result.Error?.ToString());
                    await AssertNothingAppliedAsync(app);
                }
                await using (var audit = CreateAudit(auditConnection))
                {
                    await audit.GetService<IMigrator>().MigrateAsync(AuditBaseline);
                    await SeedAuditChainsAsync(audit, chains);
                }

                var targets = new[]
                {
                    ("application", DatabaseKind.Application, Instance(appConnection)),
                    ("audit", DatabaseKind.Audit, Instance(auditConnection)),
                };
                var output = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output));
                Assert.Contains("UPGRADE CHECK: PASS", output.ToString());
                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));

                await using (var app = CreateApp(appConnection))
                    await AssertTwoSpacesAsync(app);
                await using (var audit = CreateAudit(auditConnection))
                    await AssertAuditChainsSealedAsync(audit, chains);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
                await DropDatabaseAsync(server, auditName);
            }
        }

        /// <summary>
        /// The audit context's dry run on an empty database rehearses the history table, the baseline
        /// and every migration after it, and leaves the database empty.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_audit_dry_run_rehearses_its_baseline_on_an_empty_database_and_leaves_it_empty()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var auditName = $"modularca_upgrade_audit_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, auditName);
            try
            {
                await using var audit = CreateAudit(WithDatabase(server, auditName));
                var result = await SchemaVersionGate.DryRunPendingAsync(audit);

                Assert.True(result.Passed, result.Error?.ToString());
                Assert.Equal(audit.Database.GetMigrations(), result.Rehearsed);
                Assert.Equal(AuditBaseline, result.Rehearsed[0]);
                Assert.Equal(DatabasePresence.Empty, (await SchemaVersionGate.ReadAsync(audit)).Presence);
                Assert.Equal(0, await ScalarAsync(audit, "SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace"));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, auditName);
            }
        }
    }

    /// <summary>The tenant-to-space rename: the preconditions that refuse it, and stored parameters it must survive.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Six)]
    public sealed class Renames
    {
        /// <summary>
        /// Each S6 precondition refuses its own shape, names it, and rolls back: S6 is not recorded,
        /// the tables keep their tenant names and the groups their old ones.
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [MemberData(nameof(RefusedRenames), MemberType = typeof(PostgresUpgradeHarnessTests))]
        public async Task A_precondition_refuses_the_rename_and_nothing_of_it_is_applied(string precondition, string offendingSql, string expected)
        {
            var failure = await FoldAsync(Seed030Sql + SeedFoldSql + offendingSql, RenameTenantToSpace, async app =>
            {
                var applied = await app.Database.GetAppliedMigrationsAsync();
                Assert.DoesNotContain(applied, m => m.EndsWith("_" + RenameTenantToSpace, StringComparison.Ordinal));
                Assert.Contains(applied, m => m.EndsWith("_" + InstanceUniqueCaNames, StringComparison.Ordinal));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'Tenants' AND relnamespace = 'public'::regnamespace"));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'Spaces' AND relnamespace = 'public'::regnamespace"));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroups\" WHERE \"Id\" = '{OrgAdminGroup}' AND \"Name\" = 'org-acme-admin'"));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"KeyCeremonies\" WHERE \"Id\" = '{ExecutedCeremony}' AND \"ParametersJson\" LIKE '%\"tenantId\"%'"));
            });

            Assert.NotNull(failure);
            Assert.EndsWith("_" + RenameTenantToSpace, failure!.Migration, StringComparison.Ordinal);
            var raised = Assert.IsType<PostgresException>(failure.Error.GetBaseException());
            Assert.True(raised.MessageText.Contains(expected, StringComparison.Ordinal), $"{precondition}: {raised.MessageText}");
        }

        /// <summary>
        /// A closed ceremony whose stored names hold the JSON escape <c>\u0000</c>, which jsonb rejects,
        /// does not block the rename: each such escape becomes U+FFFD, here and in a ceremony naming no
        /// tenant, an escaped backslash before <c>u0000</c> is left alone, and the row reads.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_nul_escape_in_stored_parameters_is_neutralised_and_the_rename_succeeds()
        {
            var identity = F.Legacy.ControlledUserChange.Replace(@"""Identity"":null", """
                "Identity":{"FirstName":"Bob\u0000\u0000","LastName":"O\\u0000Neil","DisplayName":"x\\\u0000y"}
                """, StringComparison.Ordinal);
            Assert.NotEqual(F.Legacy.ControlledUserChange, identity);
            const string ssh = """{"Name":"a\u0000b","KeyType":"ed25519"}""";
            var seed = $"""
                INSERT INTO "KeyCeremonies" ("Id","OperationType","Description","TargetEntityId","InitiatedByUserId","InitiatedByUsername",
                    "RequiredApprovals","CurrentApprovals","Status","CreatedAt","ExpiresAt","ParametersJson","ApprovalsJson","TenantId")
                VALUES ('{NulCeremony}','ControlledUserChange','x','','{Operator}','operator',1,1,'Executed',now(),now(),'{identity}','[]','{OrgTenant}'),
                       ('{NulSshCeremony}','CreateSshCa','x','','{Operator}','operator',1,0,'Rejected',now(),now(),'{ssh}','[]',NULL);
                """;

            var failure = await FoldAsync(Seed030Sql + SeedFoldSql + seed, RenameTenantToSpace, async app =>
            {
                Assert.Contains(await app.Database.GetAppliedMigrationsAsync(), m => m.EndsWith("_" + RenameTenantToSpace, StringComparison.Ordinal));
                var fffd = (char)0xFFFD;
                var stored = await TextAsync(app,
                    $"SELECT \"ParametersJson\" FROM \"KeyCeremonies\" WHERE \"Id\" = '{NulCeremony}' AND \"Status\" = 'Executed' AND (\"ParametersJson\"::jsonb ->> 'SpaceId') = '{F.SpaceA}'");
                var controlled = CeremonyParametersJson.Read<ControlledUserChangeParameters>(stored)!;
                Assert.Equal((F.SpaceA, F.SpaceB), (controlled.SpaceId, controlled.MintedTierSpaceId));
                Assert.Equal($"Bob{fffd}{fffd}", controlled.Identity!.FirstName);
                Assert.Equal(@"O\u0000Neil", controlled.Identity.LastName);
                Assert.Equal(@"x\" + fffd + "y", controlled.Identity.DisplayName);

                var other = await TextAsync(app, $"SELECT \"ParametersJson\" FROM \"KeyCeremonies\" WHERE \"Id\" = '{NulSshCeremony}' AND \"Status\" = 'Rejected'");
                Assert.Equal($"a{fffd}b", CeremonyParametersJson.Read<SshKeyCeremonyParameters>(other)!.Name);
                Assert.Equal(0, await ScalarAsync(app,
                    $"SELECT count(*) FROM \"KeyCeremonies\" WHERE \"ParametersJson\" ~ '{RenameMigration.NulEscapePattern}'"));
            });
            Assert.Null(failure);
        }
    }

    /// <summary>The preconditions that refuse the instance-unique CA names migration.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Two)]
    public sealed class Uniqueness
    {
        /// <summary>
        /// Each S4 precondition refuses its own shape (P1-P3 counting soft-deleted CAs, P4 and P5 only
        /// enabled rows), names the offenders, and rolls back: S4 is not recorded and the old
        /// indexes and the quota columns are still there.
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [MemberData(nameof(RefusedUniqueness), MemberType = typeof(PostgresUpgradeHarnessTests))]
        public async Task A_precondition_refuses_the_upgrade_and_nothing_of_it_is_applied(string precondition, string offendingSql, string expected)
        {
            var failure = await FoldAsync(Seed030Sql + SeedFoldSql + offendingSql, InstanceUniqueCaNames, async app =>
            {
                Assert.DoesNotContain(await app.Database.GetAppliedMigrationsAsync(), m => m.EndsWith("_" + InstanceUniqueCaNames, StringComparison.Ordinal));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = 'IX_CertificateAuthorities_TenantId_Label'"));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = 'IX_CertificateAuthorities_Label'"));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name = 'MaxUsers'"));
            });

            Assert.NotNull(failure);
            Assert.EndsWith("_" + InstanceUniqueCaNames, failure!.Migration, StringComparison.Ordinal);
            var raised = Assert.IsType<PostgresException>(failure.Error.GetBaseException());
            foreach (var fragment in expected.Split('|'))
                Assert.True(raised.MessageText.Contains(fragment, StringComparison.Ordinal), $"{precondition}: {raised.MessageText}");
        }
    }

    /// <summary>
    /// <c>CaCertificates</c> (0.4.5): the table of the certificates a CA has had starts empty and
    /// nothing else moves, so a CA that was never renewed is what it was before the upgrade.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class CaCertificates
    {
        /// <summary>The migration before <c>CaCertificates</c>.</summary>
        private const string Before = "SignerFactQueue";
        private const string Migration = "CaCertificates";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task An_existing_ca_keeps_its_certificate_and_the_history_table_starts_empty()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var migrator = CreateApp(WithDatabase(server, appName));
                await using var app = CreateAppBeforeStoredKeyWrap(WithDatabase(server, appName));
                await MigrateThroughAsync(migrator, Before);

                // A CA as an install made before the table holds it: a certificate row and the CA row that names it.
                var material = ModularCA.Tests.TestUtils.TestCaMaterial.CreateCa("CN=Upgraded Root, O=ModularCA");
                var certificateId = Guid.NewGuid();
                var caId = Guid.NewGuid();
                app.Certificates.Add(new ModularCA.Shared.Entities.CertificateEntity
                {
                    CertificateId = certificateId,
                    SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(material.Certificate.SerialNumber),
                    SubjectDN = material.SubjectDn, Issuer = material.SubjectDn, IsCA = true,
                    Pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(material.Certificate.GetEncoded(), "CERTIFICATE"),
                    RawCertificate = material.Certificate.GetEncoded(),
                    NotBefore = material.Certificate.NotBefore, NotAfter = material.Certificate.NotAfter,
                });
                await app.SaveChangesAsync();
                app.CertificateAuthorities.Add(new ModularCA.Shared.Entities.CertificateAuthorityEntity
                {
                    Id = caId, Name = "Upgraded Root", Label = "upgraded-root", CertificateId = certificateId, IsEnabled = true,
                });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM information_schema.tables WHERE table_name = 'CaCertificates'"));

                await MigrateThroughAsync(migrator, Migration);

                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM \"CaCertificates\""));
                Assert.Equal(certificateId, (await app.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == caId)).CertificateId);
                // With no row, the CA's one certificate is the one its row names, and it owns it.
                Assert.Equal(caId, ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(app, certificateId)?.CaId);
                Assert.Equal(new[] { certificateId }, await ModularCA.Core.Helpers.IssuerChainResolver.CaCertificateIdsAsync(app, caId));

                await MigrateToLatestAsync(migrator, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>SerialNumbersInWholeOctets</c> (0.4.6): every column of the application database that
    /// holds an X.509 serial is rewritten from the minimal form of 0.4.5 to whole octets, a row
    /// already in the new form is left, and running it again changes nothing. A serial recorded
    /// twice under a unique index stops the upgrade, with the rows named, before anything is written.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class SerialNumbersInWholeOctets
    {
        /// <summary>A migration this one does not depend on being next to: where a 0.4.5 install stands.</summary>
        private const string Before = "CaCertificates";
        private const string Migration = "SerialNumbersInWholeOctets";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Every_serial_column_is_rewritten_to_whole_octets_once()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var migrator = CreateApp(WithDatabase(server, appName));
                await using var app = CreateAppBeforeStoredKeyWrap(WithDatabase(server, appName));
                await MigrateThroughAsync(migrator, Before);
                app.SuppressSignerFacts = true;

                // Certificates as 0.4.5 and earlier builds wrote them, and some already in the new form.
                const string issuer = "CN=Issuing CA, O=ModularCA";
                const string other = "CN=Other CA, O=ModularCA";
                var caCertificateId = Guid.NewGuid();
                var certificates = new (string Was, string Issuer, string Becomes)[]
                {
                    ("2C06F", issuer, "02C06F"),         // first octet below 0x10: the one in sixteen
                    ("E879", issuer, "E879"),            // already whole octets
                    ("0A1B", issuer, "0A1B"),            // already rewritten
                    ("00FF01", issuer, "FF01"),          // the DER zero octet an older build kept
                    ("ab12c", issuer, "0AB12C"),         // lower case
                    ("0", issuer, "00"),
                    ("-F", issuer, "-0F"),               // a negative serial from outside keeps its sign
                    ("07C1", issuer, "07C1"),
                    ("7C1", other, "07C1"),              // the same serial under another issuer is another certificate
                    ("003D2", issuer, "03D2"),           // any number of zeros in front
                };
                var ids = new List<Guid>();
                for (var i = 0; i < certificates.Length; i++)
                {
                    // Ids in ascending order, so "the lower id" is the earlier row of the list.
                    var id = new Guid($"00000000-0000-4000-8000-{i + 1:D12}");
                    ids.Add(id);
                    app.Certificates.Add(new ModularCA.Shared.Entities.CertificateEntity
                    {
                        CertificateId = id, SerialNumber = certificates[i].Was, SubjectDN = $"CN=leaf-{i}", Issuer = certificates[i].Issuer,
                        Pem = "-", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
                        EncryptionCertSerialNumber = i == 0 ? "2c06f" : null,
                    });
                }
                app.Certificates.Add(new ModularCA.Shared.Entities.CertificateEntity
                {
                    CertificateId = caCertificateId, SerialNumber = "1A2B3", SubjectDN = issuer, Issuer = issuer, IsCA = true,
                    Pem = "-", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(300),
                });
                await app.SaveChangesAsync();

                var caId = Guid.NewGuid();
                var userId = Guid.NewGuid();
                app.CertificateAuthorities.Add(new ModularCA.Shared.Entities.CertificateAuthorityEntity
                {
                    Id = caId, Name = "Issuing CA", Label = "issuing-ca", CertificateId = caCertificateId, IsEnabled = true,
                });
                app.Users.Add(new ModularCA.Shared.Entities.UserEntity { Id = userId, Username = "maya", Email = "maya@example.test", IsActive = true, SecurityStamp = "s" });
                await app.SaveChangesAsync();

                var requestId = Guid.NewGuid();
                app.CertificateRequests.Add(new ModularCA.Shared.Entities.CertRequestEntity { Id = requestId, Subject = "CN=leaf", CSR = "-", EncryptionCertSerialNumber = "A1B" });
                var tombstones = new (string Was, string Becomes)[] { ("9AB", "09AB"), ("C0DE", "C0DE"), ("05D1", "05D1"), ("a1b", "0A1B") };
                var tombstoneIds = new List<Guid>();
                for (var i = 0; i < tombstones.Length; i++)
                {
                    var id = new Guid($"00000000-0000-4000-9000-{i + 1:D12}");
                    tombstoneIds.Add(id);
                    app.RevokedSerialTombstones.Add(new ModularCA.Shared.Entities.RevokedSerialTombstoneEntity
                    {
                        Id = id, CaCertificateId = caCertificateId, CertificateAuthorityId = caId, IssuerDN = issuer, SerialNumber = tombstones[i].Was,
                        RevocationDate = DateTime.UtcNow, RevocationReason = "KeyCompromise", ListedUntil = DateTime.UtcNow.AddDays(30), Note = "lost", CreatedByUsername = "maya",
                    });
                }
                var anchorId = Guid.NewGuid();
                var anchorWithoutSerial = Guid.NewGuid();
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchorId, SubjectDN = "CN=Outside Root", Issuer = "CN=Outside Root", SerialNumber = "F", Pem = "-" });
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchorWithoutSerial, SubjectDN = "CN=No Serial", Issuer = "CN=No Serial", SerialNumber = null, Pem = "-" });
                // Anchors with no issuer recorded are outside the unique index: the same number twice is rewritten twice.
                var anchorsWithoutIssuer = new[] { Guid.NewGuid(), Guid.NewGuid() };
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchorsWithoutIssuer[0], SubjectDN = "CN=No Issuer", Issuer = null, SerialNumber = "5E1", Pem = "-" });
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchorsWithoutIssuer[1], SubjectDN = "CN=No Issuer", Issuer = null, SerialNumber = "05E1", Pem = "-" });
                var credentialId = Guid.NewGuid();
                app.MtlsCredentials.Add(new ModularCA.Shared.Entities.MtlsCredentialEntity
                {
                    Id = credentialId, UserId = userId, SigningCaId = caId, Thumbprint = "AA", SerialNumber = "3e7", ExpiresAt = DateTime.UtcNow.AddDays(30),
                });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                await MigrateThroughAsync(migrator, Migration);
                await AssertWholeAsync();

                // Run again on a database that is now in the new form: nothing is written.
                var migration = TheMigration(migrator);
                // (A check writes no rows and reports -1; a rewrite reports the rows it wrote.)
                foreach (var operation in migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                    Assert.Equal(MigrationCheckLabels.Raises(operation.Sql) ? -1 : 0, await app.Database.ExecuteSqlRawAsync(operation.Sql));
                await AssertWholeAsync();

                // Down takes every serial to the minimal form 0.4.5 compares with, and up again brings it back.
                foreach (var operation in migration.DownOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                    await app.Database.ExecuteSqlRawAsync(operation.Sql);
                Assert.Equal("2C06F", await SerialAsync("Certificates", "CertificateId", ids[0]));
                Assert.Equal("2C06F", await TextAsync(app, $"SELECT \"EncryptionCertSerialNumber\" FROM \"Certificates\" WHERE \"CertificateId\" = '{ids[0]}'"));
                Assert.Equal("FF01", await SerialAsync("Certificates", "CertificateId", ids[3]));
                Assert.Equal("0", await SerialAsync("Certificates", "CertificateId", ids[5]));
                Assert.Equal("-F", await SerialAsync("Certificates", "CertificateId", ids[6]));
                Assert.Equal("9AB", await SerialAsync("RevokedSerialTombstones", "Id", tombstoneIds[0]));
                Assert.Equal("F", await SerialAsync("TrustAnchors", "Id", anchorId));
                Assert.Equal("3E7", await SerialAsync("MtlsCredentials", "Id", credentialId));
                foreach (var operation in migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                    await app.Database.ExecuteSqlRawAsync(operation.Sql);
                await AssertWholeAsync();

                // A rewritten row is found by the form an old link carries, and its serial is what the code now formats.
                var found = await ModularCA.Core.Helpers.CertificateSerialLookup.ResolveBySerialAsync(app.Certificates.AsNoTracking(), "2c06f");
                Assert.Equal(ids[0], found.Certificate?.CertificateId);
                Assert.Equal(ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(new Org.BouncyCastle.Math.BigInteger("2C06F", 16)),
                    await SerialAsync("Certificates", "CertificateId", ids[0]));

                await MigrateToLatestAsync(migrator, "application");

                async Task AssertWholeAsync()
                {
                    for (var i = 0; i < certificates.Length; i++)
                        Assert.Equal(certificates[i].Becomes, await SerialAsync("Certificates", "CertificateId", ids[i]));
                    Assert.Equal("01A2B3", await SerialAsync("Certificates", "CertificateId", caCertificateId));
                    Assert.Equal("02C06F", await TextAsync(app, $"SELECT \"EncryptionCertSerialNumber\" FROM \"Certificates\" WHERE \"CertificateId\" = '{ids[0]}'"));
                    Assert.Equal("", await TextAsync(app, $"SELECT \"EncryptionCertSerialNumber\" FROM \"Certificates\" WHERE \"CertificateId\" = '{ids[1]}'"));
                    Assert.Equal("0A1B", await TextAsync(app, $"SELECT \"EncryptionCertSerialNumber\" FROM \"CertificateRequests\" WHERE \"Id\" = '{requestId}'"));
                    for (var i = 0; i < tombstones.Length; i++)
                        Assert.Equal(tombstones[i].Becomes, await SerialAsync("RevokedSerialTombstones", "Id", tombstoneIds[i]));
                    Assert.Equal("0F", await SerialAsync("TrustAnchors", "Id", anchorId));
                    Assert.Equal("", await SerialAsync("TrustAnchors", "Id", anchorWithoutSerial));
                    foreach (var id in anchorsWithoutIssuer)
                        Assert.Equal("05E1", await SerialAsync("TrustAnchors", "Id", id));
                    Assert.Equal("03E7", await SerialAsync("MtlsCredentials", "Id", credentialId));
                }

                Task<string> SerialAsync(string table, string key, Guid id)
                    => TextAsync(app, $"SELECT \"SerialNumber\"::text FROM \"{table}\" WHERE \"{key}\" = '{id}'");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// One number in two spellings under one issuer (or, for a tombstone, one CA certificate)
        /// cannot be rewritten: both rows would hold the same text. The migration refuses rather
        /// than leave one of them in a form the revocation checks do not ask for, where a revoked
        /// row would read as "not revoked". Each table refuses by itself, names its rows by id
        /// with the serial each holds, and writes nothing; once one row of each pair is gone the
        /// same upgrade goes through and the row kept is in whole octets, still revoked.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_serial_recorded_twice_stops_the_upgrade_and_names_the_rows()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var migrator = CreateApp(WithDatabase(server, appName));
                await using var app = CreateAppBeforeStoredKeyWrap(WithDatabase(server, appName));
                await MigrateThroughAsync(migrator, Before);
                app.SuppressSignerFacts = true;

                const string issuer = "CN=Issuing CA, O=ModularCA";
                var caCertificateId = new Guid("00000000-0000-4000-a000-000000000001");
                var caId = Guid.NewGuid();
                app.Certificates.Add(Certificate(caCertificateId, "1A2B3", issuer, isCa: true));
                await app.SaveChangesAsync();
                app.CertificateAuthorities.Add(new ModularCA.Shared.Entities.CertificateAuthorityEntity
                {
                    Id = caId, Name = "Issuing CA", Label = "issuing-ca", CertificateId = caCertificateId, IsEnabled = true,
                });

                // The same certificate recorded twice: revoked in the form 0.4.5 wrote, good in the new form.
                var revoked = new Guid("00000000-0000-4000-8000-000000000001");
                var duplicate = new Guid("00000000-0000-4000-8000-000000000002");
                var alone = new Guid("00000000-0000-4000-8000-000000000003");
                var zeroOctet = new Guid("00000000-0000-4000-8000-000000000004");
                var zeroOctetTwin = new Guid("00000000-0000-4000-8000-000000000005");
                var revokedRow = Certificate(revoked, "7C1", issuer);
                revokedRow.Revoked = true;
                revokedRow.RevocationReason = "KeyCompromise";
                revokedRow.RevocationDate = DateTime.UtcNow.AddDays(-2);
                app.Certificates.AddRange(
                    revokedRow,
                    Certificate(duplicate, "07C1", issuer),
                    Certificate(alone, "2C06F", issuer),
                    Certificate(zeroOctet, "00FF01", issuer),      // the DER zero octet, and the same number without it
                    Certificate(zeroOctetTwin, "ff01", issuer));

                var tombstone = new Guid("00000000-0000-4000-9000-000000000001");
                var tombstoneTwin = new Guid("00000000-0000-4000-9000-000000000002");
                foreach (var (id, serial) in new[] { (tombstone, "5D1"), (tombstoneTwin, "05D1") })
                    app.RevokedSerialTombstones.Add(new ModularCA.Shared.Entities.RevokedSerialTombstoneEntity
                    {
                        Id = id, CaCertificateId = caCertificateId, CertificateAuthorityId = caId, IssuerDN = issuer, SerialNumber = serial,
                        RevocationDate = DateTime.UtcNow, RevocationReason = "KeyCompromise", ListedUntil = DateTime.UtcNow.AddDays(30), Note = "lost", CreatedByUsername = "maya",
                    });

                var anchor = new Guid("00000000-0000-4000-b000-000000000001");
                var anchorTwin = new Guid("00000000-0000-4000-b000-000000000002");
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchor, SubjectDN = "CN=Outside Root", Issuer = "CN=Outside Root", SerialNumber = "F", Pem = "-" });
                app.TrustAnchors.Add(new ModularCA.Shared.Entities.TrustAnchorEntity { Id = anchorTwin, SubjectDN = "CN=Outside Root", Issuer = "CN=Outside Root", SerialNumber = "0F", Pem = "-" });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                // P1: the certificates. Two groups, each with its rows and what they hold; the row with no twin is not named.
                var refusal = await RefusalAsync();
                Assert.Contains("The Certificates table holds 2 serial number(s) stored more than once under one issuer", refusal);
                Assert.Contains($"{revoked} (7C1) and {duplicate} (07C1)", refusal);
                Assert.Contains($"{zeroOctet} (00FF01) and {zeroOctetTwin} (ff01)", refusal);
                Assert.DoesNotContain(alone.ToString(), refusal);
                Assert.Contains("if any row of a group is revoked, the row kept must be revoked", refusal);
                await AssertUntouchedAsync();

                // The remedy the message gives, keeping the revoked row of the pair.
                Assert.Equal(2, await app.Certificates.Where(c => c.CertificateId == duplicate || c.CertificateId == zeroOctetTwin).ExecuteDeleteAsync());

                // P2: the tombstones.
                refusal = await RefusalAsync();
                Assert.Contains("The RevokedSerialTombstones table holds 1 revoked serial(s) stored more than once for one CA certificate", refusal);
                Assert.Contains($"{tombstone} (5D1) and {tombstoneTwin} (05D1)", refusal);
                await AssertUntouchedAsync();
                Assert.Equal(1, await app.RevokedSerialTombstones.Where(t => t.Id == tombstoneTwin).ExecuteDeleteAsync());

                // P3: the trust anchors.
                refusal = await RefusalAsync();
                Assert.Contains("The TrustAnchors table holds 1 serial number(s) stored more than once under one issuer", refusal);
                Assert.Contains($"{anchor} (F) and {anchorTwin} (0F)", refusal);
                await AssertUntouchedAsync();
                Assert.Equal(1, await app.TrustAnchors.Where(t => t.Id == anchorTwin).ExecuteDeleteAsync());

                // Nothing recorded twice any more: the same upgrade goes through, and every row is in whole octets.
                await MigrateThroughAsync(migrator, Migration);
                Assert.Equal("07C1", await SerialAsync("Certificates", "CertificateId", revoked));
                Assert.Equal("true", await TextAsync(app, $"SELECT \"Revoked\"::text FROM \"Certificates\" WHERE \"CertificateId\" = '{revoked}'"));
                Assert.Equal("02C06F", await SerialAsync("Certificates", "CertificateId", alone));
                Assert.Equal("FF01", await SerialAsync("Certificates", "CertificateId", zeroOctet));
                Assert.Equal("05D1", await SerialAsync("RevokedSerialTombstones", "Id", tombstone));
                Assert.Equal("0F", await SerialAsync("TrustAnchors", "Id", anchor));

                await MigrateToLatestAsync(migrator, "application");

                // The upgrade as the control role runs it: refused, with the migration named and nothing committed by it.
                async Task<string> RefusalAsync()
                {
                    var state = await SchemaVersionGate.ReadAsync(migrator);
                    var failure = await SchemaVersionGate.ApplyPendingThroughAsync(migrator, state, MigrationId(migrator, Migration));
                    Assert.NotNull(failure);
                    Assert.Equal(MigrationId(migrator, Migration), failure.Migration);
                    Assert.Empty(failure.CommittedInThisRun);
                    Assert.DoesNotContain(MigrationId(migrator, Migration), (await SchemaVersionGate.ReadAsync(migrator)).Applied);
                    return SchemaVersionGate.MigrationFailedMessage("application", failure.Migration, failure.Error);
                }

                // A refusal writes nothing: not the rows of the table that refused, and not a row of any other.
                async Task AssertUntouchedAsync()
                {
                    Assert.Equal("7C1", await SerialAsync("Certificates", "CertificateId", revoked));
                    Assert.Equal("2C06F", await SerialAsync("Certificates", "CertificateId", alone));
                    Assert.Equal("00FF01", await SerialAsync("Certificates", "CertificateId", zeroOctet));
                    Assert.Equal("5D1", await SerialAsync("RevokedSerialTombstones", "Id", tombstone));
                    Assert.Equal("F", await SerialAsync("TrustAnchors", "Id", anchor));
                }

                Task<string> SerialAsync(string table, string key, Guid id)
                    => TextAsync(app, $"SELECT \"SerialNumber\"::text FROM \"{table}\" WHERE \"{key}\" = '{id}'");

                static ModularCA.Shared.Entities.CertificateEntity Certificate(Guid id, string serial, string issuerDn, bool isCa = false) => new()
                {
                    CertificateId = id, SerialNumber = serial, SubjectDN = isCa ? issuerDn : $"CN=leaf-{id:N}", Issuer = issuerDn, IsCA = isCa,
                    Pem = "-", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
                };
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>This build's migration, with the operations it runs.</summary>
        private static Microsoft.EntityFrameworkCore.Migrations.Migration TheMigration(ModularCADbContext db)
        {
            var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<Microsoft.EntityFrameworkCore.Migrations.IMigrationsAssembly>(db);
            var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
            return assembly.CreateMigration(type, db.Database.ProviderName!);
        }
    }

    /// <summary>
    /// <c>GroupMemberOrigin</c> (0.4.6): a membership gets an origin. Of the rows that exist, the
    /// migration marks as LDAP group sync's own only those nobody is recorded as having given,
    /// held by a directory account, in a group sync removes from. Every other row keeps a null
    /// origin, and sync keeps it.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class GroupMemberOrigin
    {
        /// <summary>The migration before <c>GroupMemberOrigin</c>.</summary>
        private const string Before = "SerialNumbersInWholeOctets";
        private const string Migration = "GroupMemberOrigin";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Only_a_directory_accounts_unattributed_rows_in_synced_groups_become_syncs_own()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                app.SuppressSignerFacts = true;

                var space = Guid.NewGuid();
                // Written through the model of before PqcOnlyMode: the schema here has no PqcOnlySince column.
                await using (var older = CreateAppBeforePqcOnlyMode(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Spaces.Add(new SpaceEntity { Id = space, Name = "Acme", Slug = "acme" });
                    await older.SaveChangesAsync();
                }
                var accounts = new List<UserEntity>();
                Guid Account(string name, ModularCA.Shared.Enums.PasswordSource source)
                {
                    var id = Guid.NewGuid();
                    accounts.Add(new UserEntity { Id = id, Username = name, Email = $"{name}@example.test", PasswordSource = source });
                    return id;
                }
                var directory = Account("dana", ModularCA.Shared.Enums.PasswordSource.Directory);
                var local = Account("lou", ModularCA.Shared.Enums.PasswordSource.Local);
                var inherit = Account("ines", ModularCA.Shared.Enums.PasswordSource.Inherit);
                var administrator = Account("ada", ModularCA.Shared.Enums.PasswordSource.Local);
                await AddUsersAsync(WithDatabase(server, appName), accounts.ToArray());

                Guid Group(string name, string? template = "Requester", bool auto = true, bool system = false, bool super = false, bool inSpace = true)
                {
                    var id = Guid.NewGuid();
                    app.CaGroups.Add(new CaGroupEntity
                    {
                        Id = id, Name = name, DisplayName = name, TemplateName = template, IsAutoGenerated = auto,
                        IsSystemGroup = system, IsSystemTierSuper = super, SpaceId = inSpace ? space : null,
                    });
                    return id;
                }
                var synced = Group("space-acme-user");
                var syncedToo = Group("space-acme-auditor", "Auditor");
                var byHand = Group("space-acme-by-hand");
                var manual = Group("acme-custom", template: null, auto: false);
                var system = Group("system-auditor", "Auditor", system: true, inSpace: false);
                var administrators = Group("space-acme-admin", "Administrator");
                var operators = Group("space-acme-operator", "OPERATOR");
                var granted = Group("space-acme-granted");
                var roled = Group("space-acme-roled");
                var grantedOnResource = Group("space-acme-one-profile");
                await app.SaveChangesAsync();

                // Controlled by capability: a direct grant, and a role assigned to the group. A
                // grant on one resource confers no tier, so that group is one sync removes from.
                app.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = granted, Capability = "ca.manage" });
                app.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = grantedOnResource, Capability = "ca.manage", ResourceType = "CertProfile", ResourceId = Guid.NewGuid() });
                var role = new RoleEntity { Name = "acme-managers" };
                app.Roles.Add(role);
                app.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = "system.manage" });
                app.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = role.Id, GroupId = roled, SpaceId = space });
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                // Memberships as builds before the column wrote them: in SQL, since this build's model has the column.
                var rows = new (Guid User, Guid Group, Guid? AddedBy, bool Marked, string What)[]
                {
                    (directory, synced, null, true, "a directory account, nobody recorded, a synced group"),
                    (directory, syncedToo, null, true, "the same in a second group"),
                    (directory, grantedOnResource, null, true, "a group whose only ca.manage is on one resource"),
                    (directory, byHand, administrator, false, "given by an administrator"),
                    (local, synced, null, false, "a local account"),
                    (inherit, synced, null, false, "an account the directory has not been seen to accept"),
                    (directory, manual, null, false, "a group that is not auto-generated"),
                    (directory, system, null, false, "a system group"),
                    (directory, administrators, null, false, "an Administrator group"),
                    (directory, operators, null, false, "an Operator group, whatever the case of its template"),
                    (directory, granted, null, false, "a group granted ca.manage"),
                    (directory, roled, null, false, "a group with a system.manage role"),
                };
                var ids = new List<Guid>();
                foreach (var row in rows)
                {
                    var id = Guid.NewGuid();
                    ids.Add(id);
                    await ExecAsync(app,
                        "INSERT INTO \"CaGroupMembers\" (\"Id\", \"GroupId\", \"UserId\", \"AddedAt\", \"AddedByUserId\") "
                        + $"VALUES ('{id}', '{row.Group}', '{row.User}', now(), {(row.AddedBy is { } by ? $"'{by}'" : "NULL")})");
                }

                await MigrateThroughAsync(app, Migration);
                await AssertMarkedAsync();

                // Run again: nothing is left to mark.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                var backfill = Assert.Single(assembly.CreateMigration(type, app.Database.ProviderName!).UpOperations
                    .OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());
                Assert.Contains($"'{CaGroupMemberOrigin.LdapSync}'", backfill.Sql);
                Assert.Equal(0, await app.Database.ExecuteSqlRawAsync(backfill.Sql));
                await AssertMarkedAsync();

                // The directory now gives none of these groups: sync takes away the marked rows and no other.
                // Through the model of before SessionsNotValidBefore: sync reads accounts, and the schema here has no such column.
                await using (var syncDb = CreateAppBeforeSessionsNotValidBefore(WithDatabase(server, appName)))
                {
                    syncDb.SuppressSignerFacts = true;
                    var sync = new LdapGroupSyncService(syncDb, new SystemConfig(), null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
                    foreach (var user in new[] { directory, local, inherit })
                    {
                        await sync.SyncUserGroupsAsync(user, ["CN=Elsewhere,DC=acme,DC=example"]);
                        syncDb.ChangeTracker.Clear();
                    }
                }
                for (var i = 0; i < rows.Length; i++)
                    Assert.True(rows[i].Marked == (await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroupMembers\" WHERE \"Id\" = '{ids[i]}'") == 0), rows[i].What);

                await MigrateToLatestAsync(app, "application");

                async Task AssertMarkedAsync()
                {
                    for (var i = 0; i < rows.Length; i++)
                        Assert.True(
                            (rows[i].Marked ? CaGroupMemberOrigin.LdapSync : "")
                                == await TextAsync(app, $"SELECT coalesce(\"Origin\", '') FROM \"CaGroupMembers\" WHERE \"Id\" = '{ids[i]}'"),
                            rows[i].What);
                }
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>RemoveBootstrapCaKeyCopies</c> (0.4.6): the copy of a CA private key that bootstrap
    /// wrote to a CA's certificate row is removed. Every CA row loses all three key columns, a
    /// partial set included; an end-entity row keeps its stored key; a second run writes nothing.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Six)]
    public sealed class RemoveBootstrapCaKeyCopies
    {
        /// <summary>The migration before <c>RemoveBootstrapCaKeyCopies</c>.</summary>
        private const string Before = "ProtocolDefaults";
        private const string Migration = "RemoveBootstrapCaKeyCopies";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Ca_rows_lose_the_key_copy_and_end_entity_rows_keep_theirs()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var migrator = CreateApp(WithDatabase(server, appName));
                await using var app = CreateAppBeforeStoredKeyWrap(WithDatabase(server, appName));
                await MigrateThroughAsync(migrator, Before);
                app.SuppressSignerFacts = true;

                CertificateEntity Row(string name, bool isCa, bool key, bool iv, bool wrap)
                {
                    var row = new CertificateEntity
                    {
                        SubjectDN = $"CN={name}", Issuer = $"CN={name}", SerialNumber = Convert.ToHexString(Guid.NewGuid().ToByteArray()),
                        Pem = "", IsCA = isCa, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
                        EncryptedPrivateKey = key ? [1, 2, 3] : null,
                        AesKeyEncryptionIv = iv ? [4, 5, 6] : null,
                        EncryptedAesForPrivateKey = wrap ? [7, 8, 9] : null,
                    };
                    app.Certificates.Add(row);
                    return row;
                }
                var root = Row("root", isCa: true, key: true, iv: true, wrap: true);
                var partial = Row("partial", isCa: true, key: true, iv: false, wrap: false);
                var clear = Row("clear", isCa: true, key: false, iv: false, wrap: false);
                var leaf = Row("leaf", isCa: false, key: true, iv: true, wrap: true);
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();

                await MigrateThroughAsync(migrator, Migration);

                var after = await app.Certificates.AsNoTracking().IgnoreQueryFilters().ToDictionaryAsync(c => c.CertificateId);
                foreach (var ca in new[] { root, partial, clear })
                {
                    Assert.Null(after[ca.CertificateId].EncryptedPrivateKey);
                    Assert.Null(after[ca.CertificateId].AesKeyEncryptionIv);
                    Assert.Null(after[ca.CertificateId].EncryptedAesForPrivateKey);
                    Assert.False(after[ca.CertificateId].HasExportablePrivateKey());
                }
                Assert.Equal(leaf.EncryptedPrivateKey, after[leaf.CertificateId].EncryptedPrivateKey);
                Assert.Equal(leaf.AesKeyEncryptionIv, after[leaf.CertificateId].AesKeyEncryptionIv);
                Assert.Equal(leaf.EncryptedAesForPrivateKey, after[leaf.CertificateId].EncryptedAesForPrivateKey);

                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(migrator);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                var update = Assert.Single(assembly.CreateMigration(type, app.Database.ProviderName!).UpOperations
                    .OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());
                Assert.Equal(0, await app.Database.ExecuteSqlRawAsync(update.Sql));

                await MigrateToLatestAsync(migrator, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        private const string StepRows = "SELECT count(*) FROM \"PostMigrationSteps\" WHERE \"Name\" = 'CompactCertificatesAfterCaKeyCopyRemoval'";
        private const string TableFile = "SELECT relfilenode::bigint FROM pg_class WHERE oid = '\"Certificates\"'::regclass";

        /// <summary>
        /// The control role's start that applies the migration to a database with certificates
        /// then rewrites <c>Certificates</c> once and records it: a later start leaves the table's
        /// file alone, and a start that finds no record rewrites it again.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_start_that_upgrades_rewrites_the_table_once()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                (string, DatabaseKind, DbInstance)[] targets = [("application", DatabaseKind.Application, Instance(connection))];
                await using (var migrator = CreateApp(connection))
                await using (var app = CreateAppBeforeStoredKeyWrap(connection))
                {
                    await MigrateThroughAsync(migrator, Before);
                    app.SuppressSignerFacts = true;
                    app.Certificates.Add(new CertificateEntity
                    {
                        SubjectDN = "CN=root", Issuer = "CN=root", SerialNumber = Convert.ToHexString(Guid.NewGuid().ToByteArray()),
                        Pem = "", IsCA = true, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
                        EncryptedPrivateKey = [1, 2, 3], AesKeyEncryptionIv = [4, 5, 6], EncryptedAesForPrivateKey = [7, 8, 9],
                    });
                    await app.SaveChangesAsync();
                }
                NpgsqlConnection.ClearAllPools();

                using (var log = new CapturedSerilog())
                {
                    Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                    Assert.True(log.Events.Any(e => e.Text.Contains("VACUUM FULL", StringComparison.Ordinal)),
                        string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}")));
                }
                long file;
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(1, await ScalarAsync(app, StepRows));
                    file = await ScalarAsync(app, TableFile);
                }

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(file, await ScalarAsync(app, TableFile));
                    await app.Database.ExecuteSqlRawAsync("DELETE FROM \"PostMigrationSteps\"");
                }

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(connection))
                {
                    Assert.NotEqual(file, await ScalarAsync(app, TableFile));
                    Assert.Equal(1, await ScalarAsync(app, StepRows));
                }
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A database with no certificate is recorded as done by the migration that adds the
        /// record, so a new install's first start rewrites nothing; and a process that does not
        /// apply migrations never runs the step.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_database_with_no_certificate_is_never_rewritten_and_only_the_control_role_rewrites()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                (string, DatabaseKind, DbInstance)[] targets = [("application", DatabaseKind.Application, Instance(connection))];
                long file;
                await using (var app = CreateApp(connection))
                {
                    await MigrateThroughAsync(app, Before);
                    await MigrateToLatestAsync(app, "application");
                    Assert.Equal(1, await ScalarAsync(app, StepRows));
                    file = await ScalarAsync(app, TableFile);
                }
                NpgsqlConnection.ClearAllPools();

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(file, await ScalarAsync(app, TableFile));
                    await app.Database.ExecuteSqlRawAsync("DELETE FROM \"PostMigrationSteps\"");
                }

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, false, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(file, await ScalarAsync(app, TableFile));
                    Assert.Equal(0, await ScalarAsync(app, StepRows));
                }
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        private const string CompletedRows = StepRows + " AND \"CompletedAt\" IS NOT NULL";
        private const string StepAttempts =
            "SELECT coalesce(sum(\"Attempts\"), 0) FROM \"PostMigrationSteps\" WHERE \"Name\" = 'CompactCertificatesAfterCaKeyCopyRemoval'";

        /// <summary>
        /// A run that fails, here on a lock it cannot get within the lock timeout, is recorded with
        /// its reason and the start goes on; the next start leaves the table alone and says the
        /// step is outstanding. <c>--run-maintenance</c> refuses while a node holds its lock on the
        /// database, then runs the step and records it completed, and a second run has nothing to do.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_failed_run_is_recorded_not_retried_by_a_start_and_run_by_the_flag()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                var unpooled = new NpgsqlConnectionStringBuilder(connection) { Pooling = false }.ConnectionString;
                (string Name, DatabaseKind Kind, DbInstance Instance) application = ("application", DatabaseKind.Application, Instance(connection));
                (string, DatabaseKind, DbInstance)[] targets = [application];
                await SeedCaKeyCopyAsync(connection);
                NpgsqlConnection.ClearAllPools();
                var before = new StringWriter();
                await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig { WaitSeconds = 1 }, before, readOnly: true);
                Assert.Contains($"{PostMigrationSteps.CompactCertificates} is pending", before.ToString(), StringComparison.Ordinal);
                Assert.Contains("exclusive lock on Certificates", before.ToString(), StringComparison.Ordinal);
                await using (var migrator = CreateApp(connection))
                    await MigrateToLatestAsync(migrator, "application");
                NpgsqlConnection.ClearAllPools();
                long file;
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(0, await ScalarAsync(app, StepRows));
                    file = await ScalarAsync(app, TableFile);
                }

                await using (var holder = new NpgsqlConnection(unpooled))
                {
                    await holder.OpenAsync();
                    await using var transaction = await holder.BeginTransactionAsync();
                    await using (var hold = new NpgsqlCommand("LOCK TABLE \"Certificates\" IN ACCESS SHARE MODE", holder, transaction))
                        await hold.ExecuteNonQueryAsync();
                    using var log = new CapturedSerilog();
                    Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1, MigrationLockTimeoutSeconds = 1 }));
                    Assert.True(log.Events.Any(e => e.Text.Contains("did not complete", StringComparison.Ordinal) && e.Text.Contains("55P03", StringComparison.Ordinal)),
                        string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}")));
                    await transaction.RollbackAsync();
                }
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(1, await ScalarAsync(app, StepRows));
                    Assert.Equal(0, await ScalarAsync(app, CompletedRows));
                    Assert.Equal(1, await ScalarAsync(app, StepAttempts));
                    Assert.Equal(file, await ScalarAsync(app, TableFile));
                }

                using (var log = new CapturedSerilog())
                {
                    Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                    Assert.True(log.Events.Any(e => e.Text.Contains("is outstanding", StringComparison.Ordinal)
                            && e.Text.Contains("--run-maintenance", StringComparison.Ordinal)),
                        string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}")));
                    Assert.DoesNotContain(log.Events, e => e.Text.Contains("Rewriting the Certificates table", StringComparison.Ordinal));
                }
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(1, await ScalarAsync(app, StepAttempts));
                    Assert.Equal(file, await ScalarAsync(app, TableFile));
                }
                var outstanding = new StringWriter();
                await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig { WaitSeconds = 1 }, outstanding, readOnly: true);
                Assert.Contains($"{PostMigrationSteps.CompactCertificates} is outstanding", outstanding.ToString(), StringComparison.Ordinal);

                await using (var node = new NpgsqlConnection(unpooled))
                {
                    await node.OpenAsync();
                    Assert.True(await RestoreLock.TryAsync(node, RestoreLock.NodeKey, shared: true));
                    var refused = new StringWriter();
                    Assert.Equal(SchemaStartupApi.ExitCode, await SchemaStartupApi.RunMaintenanceAsync(application, new SchemaConfig { WaitSeconds = 1 }, refused));
                    Assert.StartsWith($"{SchemaStartupApi.MaintenanceMarker} REFUSED", LastLine(refused), StringComparison.Ordinal);
                }
                await using (var app = CreateApp(connection))
                    Assert.Equal(1, await ScalarAsync(app, StepAttempts));

                var report = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.RunMaintenanceAsync(application, new SchemaConfig { WaitSeconds = 1 }, report));
                Assert.StartsWith($"{SchemaStartupApi.MaintenanceMarker} DONE", LastLine(report), StringComparison.Ordinal);
                Assert.Contains("Certificates is ", report.ToString(), StringComparison.Ordinal);
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(1, await ScalarAsync(app, CompletedRows));
                    Assert.Equal(2, await ScalarAsync(app, StepAttempts));
                    Assert.NotEqual(file, await ScalarAsync(app, TableFile));
                }

                var again = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.RunMaintenanceAsync(application, new SchemaConfig { WaitSeconds = 1 }, again));
                Assert.StartsWith($"{SchemaStartupApi.MaintenanceMarker} NOTHING TO DO", LastLine(again), StringComparison.Ordinal);
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A session whose snapshot is older than the transaction that cleared the key copies would
        /// make the rewrite keep the old row versions: the start that applies the migration defers
        /// the step, without rewriting or recording it, and names the kind of holder. Once the
        /// snapshot has ended, the next start rewrites the table and records it.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_snapshot_older_than_the_migration_defers_the_rewrite_unrecorded()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                var unpooled = new NpgsqlConnectionStringBuilder(connection) { Pooling = false }.ConnectionString;
                (string, DatabaseKind, DbInstance)[] targets = [("application", DatabaseKind.Application, Instance(connection))];
                await SeedCaKeyCopyAsync(connection);
                NpgsqlConnection.ClearAllPools();

                await using (var holder = new NpgsqlConnection(unpooled))
                {
                    await holder.OpenAsync();
                    await using var transaction = await holder.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead);
                    await using (var snapshot = new NpgsqlCommand("SELECT 1", holder, transaction))
                        await snapshot.ExecuteScalarAsync();
                    using var log = new CapturedSerilog();
                    Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                    var events = string.Join(Environment.NewLine, log.Events.Select(e => $"{e.Level}: {e.Text}"));
                    Assert.True(log.Events.Any(e => e.Text.Contains("is deferred", StringComparison.Ordinal)
                        && e.Text.Contains("a database session (1)", StringComparison.Ordinal)), events);
                    Assert.DoesNotContain(log.Events, e => e.Text.Contains("Rewriting the Certificates table", StringComparison.Ordinal));
                    await transaction.RollbackAsync();
                }
                long file;
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(0, await ScalarAsync(app, StepRows));
                    file = await ScalarAsync(app, TableFile);
                }

                Assert.Null(await SchemaStartupApi.EnforceAllAsync(targets, true, new SchemaConfig { WaitSeconds = 1 }));
                await using (var app = CreateApp(connection))
                {
                    Assert.Equal(1, await ScalarAsync(app, CompletedRows));
                    Assert.NotEqual(file, await ScalarAsync(app, TableFile));
                }
                await AssertNoLockHeldAsync(connection);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>A database at the migration before this one, with a CA row that still holds the key copy.</summary>
        private static async Task SeedCaKeyCopyAsync(string connection)
        {
            await using var migrator = CreateApp(connection);
            await using var app = CreateAppBeforeStoredKeyWrap(connection);
            await MigrateThroughAsync(migrator, Before);
            app.SuppressSignerFacts = true;
            app.Certificates.Add(new CertificateEntity
            {
                SubjectDN = "CN=root", Issuer = "CN=root", SerialNumber = Convert.ToHexString(Guid.NewGuid().ToByteArray()),
                Pem = "", IsCA = true, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddYears(1),
                EncryptedPrivateKey = [1, 2, 3], AesKeyEncryptionIv = [4, 5, 6], EncryptedAesForPrivateKey = [7, 8, 9],
            });
            await app.SaveChangesAsync();
        }

        /// <summary>The last non-empty line written to <paramref name="output"/>.</summary>
        private static string LastLine(StringWriter output) =>
            output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault() ?? "";
    }

    /// <summary>
    /// Needs no server: the context the earlier upgrade tests write certificate and request rows
    /// through (<see cref="CreateAppBeforeStoredKeyWrap"/>) maps no <c>PrivateKeyWrap</c> column,
    /// so its statements run against a schema that has none, and the real context maps it.
    /// </summary>
    public sealed class ModelBeforeStoredKeyWrap
    {
        [Fact]
        public void The_context_of_before_the_marker_reads_and_writes_no_marker_column()
        {
            const string nowhere = "Host=localhost;Database=none;Username=none;Password=none";
            using var before = CreateAppBeforeStoredKeyWrap(nowhere);
            using var current = CreateApp(nowhere);

            Assert.Null(before.Model.FindEntityType(typeof(CertificateEntity))!.FindProperty(nameof(CertificateEntity.PrivateKeyWrap)));
            Assert.Null(before.Model.FindEntityType(typeof(CertRequestEntity))!.FindProperty(nameof(CertRequestEntity.PrivateKeyWrap)));
            Assert.DoesNotContain("PrivateKeyWrap", before.Certificates.ToQueryString());
            Assert.DoesNotContain("PrivateKeyWrap", before.CertificateRequests.ToQueryString());
            Assert.Contains("\"EncryptedAesForPrivateKey\"", before.Certificates.ToQueryString());

            Assert.Contains("\"PrivateKeyWrap\"", current.Certificates.ToQueryString());
            Assert.Contains("\"PrivateKeyWrap\"", current.CertificateRequests.ToQueryString());
            Assert.Empty(before.Database.GetMigrations());
            Assert.Contains(current.Database.GetMigrations(), m => m.EndsWith("_StoredKeyWrapMarker", StringComparison.Ordinal));
        }

        /// <summary>
        /// The two columns of <c>RequestSubjectPublicKey</c>: neither context of before maps them, so a
        /// test that reads request rows at an earlier schema reads none of them; the real one does.
        /// </summary>
        [Fact]
        public void The_contexts_of_before_the_request_key_columns_read_and_write_neither_column()
        {
            const string nowhere = "Host=localhost;Database=none;Username=none;Password=none";
            using var beforeWrap = CreateAppBeforeStoredKeyWrap(nowhere);
            using var beforeKey = CreateAppBeforeRequestSubjectPublicKey(nowhere);
            using var current = CreateApp(nowhere);

            foreach (var before in new[] { beforeWrap, beforeKey })
            {
                var request = before.Model.FindEntityType(typeof(CertRequestEntity))!;
                Assert.Null(request.FindProperty(nameof(CertRequestEntity.SubjectPublicKeyInfo)));
                Assert.Null(request.FindProperty(nameof(CertRequestEntity.ProofOfPossession)));
                Assert.DoesNotContain("SubjectPublicKeyInfo", before.CertificateRequests.ToQueryString());
                Assert.DoesNotContain("ProofOfPossession", before.CertificateRequests.ToQueryString());
                Assert.Empty(before.Database.GetMigrations());
            }
            Assert.Contains("\"PrivateKeyWrap\"", beforeKey.CertificateRequests.ToQueryString());
            Assert.Contains("\"SubjectPublicKeyInfo\"", current.CertificateRequests.ToQueryString());
            Assert.Contains("\"ProofOfPossession\"", current.CertificateRequests.ToQueryString());
            Assert.Contains(current.Database.GetMigrations(), m => m.EndsWith("_RequestSubjectPublicKey", StringComparison.Ordinal));
        }

        /// <summary>
        /// The columns of <c>RequestSupersedesCertificate</c>: no context of before maps them, so a test
        /// that reads or writes request or certificate rows at an earlier schema names no such
        /// column; the real one does.
        /// </summary>
        [Fact]
        public void No_context_of_before_maps_the_superseded_certificate_column()
        {
            const string nowhere = "Host=localhost;Database=none;Username=none;Password=none";
            ModularCADbContext[] befores =
            [
                CreateAppBeforeStoredKeyWrap(nowhere), CreateAppBeforeRequestSubjectPublicKey(nowhere),
                CreateAppBeforeEnrollmentCredentialTargets(nowhere), CreateAppBeforePqcOnlyMode(nowhere),
                CreateAppBeforeCaKeyGenerations(nowhere), CreateAppBeforeRekeyLinkCertificates(nowhere),
                CreateAppBeforeSystemKeyNextPin(nowhere), CreateAppBeforeCrossCertificates(nowhere),
                CreateAppBeforeJournalRestore(nowhere), CreateAppBeforeSessionsNotValidBefore(nowhere),
            ];
            using var current = CreateApp(nowhere);
            try
            {
                foreach (var before in befores)
                {
                    Assert.Null(before.Model.FindEntityType(typeof(CertRequestEntity))!.FindProperty(nameof(CertRequestEntity.SupersedesCertificateId)));
                    Assert.DoesNotContain("SupersedesCertificateId", before.CertificateRequests.ToQueryString());
                    Assert.Null(before.Model.FindEntityType(typeof(CertificateEntity))!.FindProperty(nameof(CertificateEntity.KeptValidAfterReissue)));
                    Assert.DoesNotContain("KeptValidAfterReissue", before.Certificates.ToQueryString());
                }
                Assert.Contains("\"SupersedesCertificateId\"", current.CertificateRequests.ToQueryString());
                Assert.Contains("\"KeptValidAfterReissue\"", current.Certificates.ToQueryString());
                Assert.Contains(current.Database.GetMigrations(), m => m.EndsWith("_RequestSupersedesCertificate", StringComparison.Ordinal));
            }
            finally
            {
                foreach (var before in befores)
                    before.Dispose();
            }
        }

        /// <summary>
        /// <c>RequestSupersedesCertificate</c>, read without a database: the kept-valid column is not
        /// null with a false default, and its one data change sets it on the rows marked reissued and
        /// not revoked; Down drops it.
        /// </summary>
        [Fact]
        public void The_kept_valid_column_is_backfilled_for_reissued_rows_that_are_not_revoked()
        {
            using var current = CreateApp("Host=localhost;Database=none;Username=none;Password=none");
            var assembly = current.GetService<IMigrationsAssembly>();
            var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith("_RequestSupersedesCertificate", StringComparison.Ordinal));
            var migration = assembly.CreateMigration(type, current.Database.ProviderName!);

            var column = Assert.Single(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.AddColumnOperation>(),
                c => c.Name == "KeptValidAfterReissue");
            Assert.Equal(("Certificates", false, false), (column.Table, column.IsNullable, (bool)column.DefaultValue!));
            var sql = Assert.Single(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>()).Sql;
            Assert.Equal("UPDATE \"Certificates\" SET \"KeptValidAfterReissue\" = true WHERE \"IsReissued\" AND NOT \"Revoked\";", sql);
            Assert.Contains(migration.DownOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.DropColumnOperation>(),
                d => (d.Table, d.Name) == ("Certificates", "KeptValidAfterReissue"));
        }

        /// <summary>
        /// <c>WebTlsRequestsLeaveTheSystemProfile</c>, read without a database: one statement that
        /// moves request profiles, requests people made and their certificates off the console's
        /// profile, leaves the system's own rows, and does nothing without both profiles.
        /// </summary>
        [Fact]
        public void Requests_under_the_console_profile_move_to_tls_server_and_system_rows_stay()
        {
            using var current = CreateApp("Host=localhost;Database=none;Username=none;Password=none");
            var assembly = current.GetService<IMigrationsAssembly>();
            var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith("_WebTlsRequestsLeaveTheSystemProfile", StringComparison.Ordinal));
            var migration = assembly.CreateMigration(type, current.Database.ProviderName!);

            var sql = Assert.Single(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>()).Sql;
            Assert.Single(migration.UpOperations);
            Assert.Contains("IF web IS NULL OR tls IS NULL THEN RETURN; END IF;", sql);
            Assert.Contains("\"SpaceId\" IS NULL AND \"CertificateAuthorityId\" IS NULL", sql);
            Assert.Contains("UPDATE \"RequestProfiles\" SET \"DefaultCertProfileId\" = tls WHERE \"DefaultCertProfileId\" = web;", sql);
            Assert.Contains("WHERE \"CertProfileId\" = web AND NOT \"IsInfrastructureCert\";", sql);
            Assert.Contains("AND NOT EXISTS (SELECT 1 FROM \"CertificateRequests\" r", sql);
            Assert.Empty(migration.DownOperations);
        }

        /// <summary>
        /// <c>WebTlsInternalDescription</c>, read without a database: one statement that rewrites
        /// only the description 0.4.5 seeded, on the profile of that name.
        /// </summary>
        [Fact]
        public void The_seeded_description_of_web_tls_internal_is_replaced_where_unedited()
        {
            using var current = CreateApp("Host=localhost;Database=none;Username=none;Password=none");
            var assembly = current.GetService<IMigrationsAssembly>();
            var (_, type) = Assert.Single(assembly.Migrations, m => m.Key.EndsWith("_WebTlsInternalDescription", StringComparison.Ordinal));
            var migration = assembly.CreateMigration(type, current.Database.ProviderName!);

            var sql = Assert.Single(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>()).Sql;
            Assert.Single(migration.UpOperations);
            Assert.Contains("WHERE \"Name\" = 'Web TLS (Internal)'", sql);
            Assert.Contains("AND \"Description\" = 'Management UI Web TLS certificate (bootstrap + admin reissue).", sql);
            Assert.DoesNotContain("Management UI", sql[..sql.IndexOf("WHERE", StringComparison.Ordinal)]);
        }
    }

    /// <summary>
    /// <c>RequestSubjectPublicKey</c> (0.4.7): <c>CertificateRequests</c> gains a nullable
    /// <c>SubjectPublicKeyInfo</c> (bytea) and a nullable <c>ProofOfPossession</c> (32 characters),
    /// and nothing else changes. Rows from before (a PKCS#10, a CMP marker, an empty request) keep
    /// every byte and read with both columns null, each as the one reader of a request's key reads
    /// it; a request for an ML-KEM key is written and read through the model.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class RequestSubjectPublicKey
    {
        /// <summary>The migration before <c>RequestSubjectPublicKey</c>.</summary>
        private const string Before = "BulkReissue";
        private const string Migration = "RequestSubjectPublicKey";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Rows_from_before_read_as_before_and_a_request_for_an_ml_kem_key_is_written_and_read()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                Assert.Equal("0", await TextAsync(app,
                    "SELECT count(*)::text FROM information_schema.columns WHERE table_name = 'CertificateRequests' AND column_name IN ('SubjectPublicKeyInfo', 'ProofOfPossession')"));
                var columnsBefore = await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'");

                // Rows as 0.4.7 before this migration holds them, written in SQL: the model has the new columns and the schema here does not.
                var pkcs10 = Guid.NewGuid();
                var cmp = Guid.NewGuid();
                var empty = Guid.NewGuid();
                const string cmpMarker = "-----CMP-PUBKEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END CMP-PUBKEY-----";
                await ExecAsync(app, $"""
                    INSERT INTO "CertificateRequests" ("Id", "CSR", "Subject", "SubmittedAt", "Status", "KeyAlgorithm", "KeySize", "SignatureAlgorithm",
                                                       "ApprovalCount", "IsInfrastructureCert")
                    VALUES ('{pkcs10}', '-----BEGIN CERTIFICATE REQUEST-----', 'CN=pkcs10', now(), 'Issued', 'ECDSA', 'P-256', 'SHA256withECDSA', 0, false),
                           ('{cmp}', '{cmpMarker}', 'CN=cmp', now(), 'Issued', 'ECDSA', 'P-256', 'SHA256withECDSA', 0, false),
                           ('{empty}', '', 'CN=empty', now(), 'Pending', 'RSA', '2048', 'SHA256WITHRSA', 0, false);
                    """);

                await MigrateThroughAsync(app, Migration);

                Assert.Equal((int.Parse(columnsBefore) + 2).ToString(), await TextAsync(app,
                    "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'"));
                Assert.Equal("bytea YES", await TextAsync(app,
                    "SELECT data_type || ' ' || is_nullable FROM information_schema.columns WHERE table_name = 'CertificateRequests' AND column_name = 'SubjectPublicKeyInfo'"));
                Assert.Equal("character varying 32 YES", await TextAsync(app,
                    "SELECT data_type || ' ' || character_maximum_length || ' ' || is_nullable FROM information_schema.columns WHERE table_name = 'CertificateRequests' AND column_name = 'ProofOfPossession'"));

                await using var requests = CreateAppBeforeEnrollmentCredentialTargets(WithDatabase(server, appName));
                var rows = await requests.CertificateRequests.AsNoTracking().ToDictionaryAsync(r => r.Id);
                Assert.All(rows.Values, r => Assert.Null(r.SubjectPublicKeyInfo));
                Assert.All(rows.Values, r => Assert.Null(r.ProofOfPossession));
                Assert.Equal("-----BEGIN CERTIFICATE REQUEST-----", rows[pkcs10].CSR);
                Assert.Equal(cmpMarker, rows[cmp].CSR);
                Assert.Equal(CertificateRequestKeyKind.Pkcs10, CertificateRequestKey.Read(rows[pkcs10]).Kind);
                Assert.Equal(CertificateRequestKeyKind.LegacyCmp, CertificateRequestKey.Read(rows[cmp]).Kind);
                Assert.Equal(CertificateRequestKeyKind.None, CertificateRequestKey.Read(rows[empty]).Kind);

                // A request for an ML-KEM key, through the model.
                var spki = ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(
                    ModularCA.Shared.Signing.Kem.MlKem.GenerateKeyPair("ML-KEM-768").Public).GetDerEncoded();
                var kem = new CertRequestEntity
                {
                    CSR = string.Empty, Subject = "CN=kem", Status = "Pending", KeyAlgorithm = "ML-KEM-768", KeySize = "", SignatureAlgorithm = "",
                    SubjectPublicKeyInfo = spki, ProofOfPossession = RequestKeyProof.ServerGenerated,
                };
                requests.CertificateRequests.Add(kem);
                await requests.SaveChangesAsync();
                requests.ChangeTracker.Clear();
                var read = await requests.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == kem.Id);
                Assert.Equal(spki, read.SubjectPublicKeyInfo);
                Assert.Equal(RequestKeyProof.ServerGenerated, read.ProofOfPossession);
                Assert.Equal(CertificateRequestKeyKind.PublicKey, CertificateRequestKey.Read(read).Kind);

                // The migration has no SQL of its own: it writes no row.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                Assert.Empty(assembly.CreateMigration(type, app.Database.ProviderName!).UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>PqcOnlyMode</c> (0.4.7): <c>Spaces</c> and <c>SecurityPolicy</c> each gain a nullable
    /// <c>PqcOnlySince</c> (timestamp with time zone), and nothing else changes. Rows from before
    /// read with the mode off; a start written through the model reads back as the same UTC
    /// instant, and the resolver merges the instance's start into a space's.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class PqcOnlyMode
    {
        /// <summary>The migration before <c>PqcOnlyMode</c>.</summary>
        private const string Before = "RequestSubjectPublicKey";
        private const string Migration = "PqcOnlyMode";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Rows_from_before_read_with_the_mode_off_and_a_start_is_written_and_merged()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                Assert.Equal("0", await TextAsync(app,
                    "SELECT count(*)::text FROM information_schema.columns WHERE column_name = 'PqcOnlySince'"));
                var columnsBefore = await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'");

                // A space and the instance's policy row as the schema before holds them.
                var space = Guid.NewGuid();
                await using (var older = CreateAppBeforePqcOnlyMode(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Spaces.Add(new SpaceEntity { Id = space, Name = "Acme", Slug = "acme", MaxValidityDays = 397 });
                    older.SecurityPolicies.Add(new SecurityPolicyEntity { CeremonyRequiredApprovals = 3 });
                    await older.SaveChangesAsync();
                }

                await MigrateThroughAsync(app, Migration);

                Assert.Equal((int.Parse(columnsBefore) + 2).ToString(), await TextAsync(app,
                    "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'"));
                foreach (var table in new[] { "Spaces", "SecurityPolicy" })
                    Assert.Equal("timestamp with time zone YES", await TextAsync(app,
                        $"SELECT data_type || ' ' || is_nullable FROM information_schema.columns WHERE table_name = '{table}' AND column_name = 'PqcOnlySince'"));

                var spaceRow = await app.Spaces.AsNoTracking().SingleAsync(s => s.Id == space);
                var policyRow = await app.SecurityPolicies.AsNoTracking().SingleAsync();
                Assert.Null(spaceRow.PqcOnlySince);
                Assert.Null(policyRow.PqcOnlySince);
                Assert.Equal((397, 3), (spaceRow.MaxValidityDays, policyRow.CeremonyRequiredApprovals));
                var resolver = new EffectivePolicyResolver(app);
                Assert.Null((await resolver.ResolveAsync(space)).PqcOnlySince);
                Assert.Null((await resolver.ResolveAsync(null)).PqcOnlySource);

                // Turned on for the instance, then for the space a day later: the space reads the earlier start.
                var instanceStart = new DateTime(2026, 12, 4, 10, 0, 0, DateTimeKind.Utc);
                var tracked = await app.SecurityPolicies.SingleAsync();
                tracked.PqcOnlySince = instanceStart;
                var trackedSpace = await app.Spaces.SingleAsync(s => s.Id == space);
                trackedSpace.PqcOnlySince = instanceStart.AddDays(1);
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();
                var read = await app.Spaces.AsNoTracking().SingleAsync(s => s.Id == space);
                Assert.Equal(instanceStart.AddDays(1), read.PqcOnlySince);
                Assert.Equal(DateTimeKind.Utc, read.PqcOnlySince!.Value.Kind);
                var merged = await new EffectivePolicyResolver(app).ResolveAsync(space);
                Assert.Equal((instanceStart, EffectivePolicy.PqcOnlyBoth), (merged.PqcOnlySince, merged.PqcOnlySource));

                // The migration has no SQL of its own: it writes no row.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                Assert.Empty(assembly.CreateMigration(type, app.Database.ProviderName!).UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>CaKeyGenerations</c> (0.4.7): <c>CaCertificates</c> gains <c>Kind</c>, <c>Primary</c> on
    /// every row from before, and the table of the keys each CA has had appears, empty. Until the
    /// start-time pass writes a CA's generation 1, every reader takes the CA's one key from its
    /// row; the pass gives a root, an intermediate and a root renewed once each one active
    /// generation over the key of its current certificate, with every certificate of that key
    /// attributed to it, and changes nothing when run again. The database holds one active
    /// generation per CA and the six states.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class CaKeyGenerations
    {
        /// <summary>The migration before <c>CaKeyGenerations</c>.</summary>
        private const string Before = "PqcOnlyMode";
        private const string Migration = "CaKeyGenerations";

        /// <summary>A certificate row as an install of before holds it.</summary>
        private static CertificateEntity Row(Org.BouncyCastle.X509.X509Certificate certificate, Guid? issuerCertificateId, bool isCa = true)
        {
            var row = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(),
                SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
                SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), IsCA = isCa,
                Pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
                RawCertificate = certificate.GetEncoded(),
                NotBefore = certificate.NotBefore, NotAfter = certificate.NotAfter,
            };
            row.IssuerCertificateId = issuerCertificateId ?? row.CertificateId;
            return row;
        }

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Each_ca_from_before_gets_one_active_generation_over_its_key_with_its_certificates()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM information_schema.tables WHERE table_name = 'CaKeyGenerations'"));

                // A root with its OCSP responder, an intermediate under it, and a root renewed once
                // over the same key, with the history the renewal wrote.
                var root = TestCaMaterial.CreateCa("CN=Upgrade Root, O=ModularCA");
                var renewedRoot = TestCaMaterial.CreateCa("CN=Upgrade Renewed Root, O=ModularCA");
                var rootRow = Row(root.Certificate, null);
                var responderRow = Row(root.Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(4), "CN=Upgrade Root OCSP, O=ModularCA"), rootRow.CertificateId, isCa: false);
                var intermediateRow = Row(root.Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(3), "CN=Upgrade Intermediate, O=ModularCA", isCa: true), rootRow.CertificateId);
                var firstRow = Row(renewedRoot.Certificate, null);
                var renewalRow = Row(renewedRoot.Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(2), renewedRoot.SubjectDn, renewedRoot.KeyPair.Public, isCa: true), null);
                var rootCa = Guid.NewGuid();
                var intermediateCa = Guid.NewGuid();
                var renewedCa = Guid.NewGuid();
                var renewedKey = ModularCA.Core.Helpers.CaKeyRing.KeyIdOf(renewedRoot.Certificate)!;
                var renewedOn = new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc);
                await using (var older = CreateAppBeforeCaKeyGenerations(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Certificates.AddRange(rootRow, responderRow, intermediateRow, firstRow, renewalRow);
                    await older.SaveChangesAsync();
                    older.CertificateAuthorities.Add(new CertificateAuthorityEntity
                    {
                        Id = rootCa, Name = "Upgrade Root", Label = "upgrade-root", Type = "Root", CertificateId = rootRow.CertificateId,
                        OcspResponderCertificateId = responderRow.CertificateId, IsEnabled = true,
                    });
                    await older.SaveChangesAsync();
                    older.CertificateAuthorities.AddRange(
                        new CertificateAuthorityEntity
                        {
                            Id = intermediateCa, Name = "Upgrade Intermediate", Label = "upgrade-intermediate", Type = "Intermediate",
                            CertificateId = intermediateRow.CertificateId, ParentCaId = rootCa, IsEnabled = true,
                        },
                        new CertificateAuthorityEntity
                        {
                            Id = renewedCa, Name = "Upgrade Renewed Root", Label = "upgrade-renewed-root", Type = "Root",
                            CertificateId = renewalRow.CertificateId, IsEnabled = true,
                        });
                    older.CaCertificates.AddRange(
                        new CaCertificateEntity
                        {
                            CertificateAuthorityId = renewedCa, CertificateId = firstRow.CertificateId, KeyId = renewedKey,
                            Origin = CaCertificateEntity.OriginInitial, ActivatedAt = renewedOn.AddYears(-1), SupersededAt = renewedOn,
                        },
                        new CaCertificateEntity
                        {
                            CertificateAuthorityId = renewedCa, CertificateId = renewalRow.CertificateId, KeyId = renewedKey,
                            Origin = CaCertificateEntity.OriginRenewal, ActivatedAt = renewedOn,
                        });
                    await older.SaveChangesAsync();
                }

                await MigrateThroughAsync(app, Migration);
                // The model of the schema at this migration, before RekeyLinkCertificates.
                await using var at = CreateAppBeforeRekeyLinkCertificates(WithDatabase(server, appName));

                // Every row from before is a certificate its CA signs under; no generation is written by the migration.
                Assert.Equal("Primary:2", await TextAsync(app, "SELECT string_agg(DISTINCT \"Kind\", ',') || ':' || count(*)::text FROM \"CaCertificates\""));
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM \"CaKeyGenerations\""));

                // Before the pass, each CA has the one key its row names.
                Assert.Equal(new[] { renewalRow.CertificateId }, await ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsAsync(at, renewedCa));
                Assert.Equal(renewalRow.CertificateId, await ModularCA.Core.Helpers.IssuerChainResolver.CurrentSameKeyCertificateIdAsync(at, firstRow.CertificateId));
                Assert.Equal(rootRow.CertificateId, await ModularCA.Core.Helpers.CaKeyRing.ResolveLabelAsync(at, "upgrade-root"));

                // The start-time pass: the history's first rows for the two CAs that had none, then the generations.
                Assert.Equal(2, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureInitialRowsAsync(at));
                Assert.Equal(3, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureGenerationRowsAsync(at));
                Assert.Equal(0, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureGenerationRowsAsync(at));
                at.ChangeTracker.Clear();

                foreach (var (caId, head, material, certificates) in new[]
                         {
                             (rootCa, rootRow.CertificateId, root.Certificate, new[] { rootRow.CertificateId }),
                             (intermediateCa, intermediateRow.CertificateId, new Org.BouncyCastle.X509.X509Certificate(intermediateRow.RawCertificate!), new[] { intermediateRow.CertificateId }),
                             (renewedCa, renewalRow.CertificateId, renewedRoot.Certificate, new[] { firstRow.CertificateId, renewalRow.CertificateId }),
                         })
                {
                    var generation = Assert.Single(await ModularCA.Core.Helpers.CaKeyRing.GenerationsAsync(at, caId));
                    Assert.Equal((1, CaKeyGenerationEntity.StateActive, head, ModularCA.Core.Helpers.CaKeyRing.KeyIdOf(material), "Software"),
                        (generation.Generation, generation.State, generation.HeadCertificateId, generation.KeyId, generation.KeyStorageType));
                    Assert.Equal("RSA 2048", generation.KeyAlgorithm);
                    Assert.Equal(certificates, await ModularCA.Core.Helpers.CaKeyRing.CertificateIdsAsync(at, generation));
                    foreach (var certificate in certificates)
                        Assert.Equal(generation.Id, (await ModularCA.Core.Helpers.CaKeyRing.GenerationOfCertificateAsync(at, certificate))?.Id);
                    Assert.Equal(new[] { head }, await ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsAsync(at, caId));
                }
                Assert.Equal(responderRow.CertificateId, (await ModularCA.Core.Helpers.CaKeyRing.ActiveAsync(at, rootCa))!.OcspResponderCertificateId);
                Assert.Equal(renewedOn.AddYears(-1), (await ModularCA.Core.Helpers.CaKeyRing.ActiveAsync(at, renewedCa))!.ActivatedAt);

                // With one generation each, the answers are the ones of before the pass.
                Assert.Equal(renewalRow.CertificateId, await ModularCA.Core.Helpers.IssuerChainResolver.CurrentSameKeyCertificateIdAsync(at, firstRow.CertificateId));
                Assert.Equal(rootRow.CertificateId, await ModularCA.Core.Helpers.CaKeyRing.ResolveLabelAsync(at, "upgrade-root"));

                // One active generation per CA, and only the six states.
                var second = await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
                    "INSERT INTO \"CaKeyGenerations\" (\"Id\",\"CertificateAuthorityId\",\"Generation\",\"KeyId\",\"KeyAlgorithm\",\"State\",\"HeadCertificateId\",\"KeyStorageType\") "
                    + $"VALUES (gen_random_uuid(),'{rootCa}',2,'{new string('a', 64)}','RSA 2048','Active','{rootRow.CertificateId}','Software')"));
                Assert.Equal(PostgresErrorCodes.UniqueViolation, second.SqlState);
                var unknownState = await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
                    "INSERT INTO \"CaKeyGenerations\" (\"Id\",\"CertificateAuthorityId\",\"Generation\",\"KeyId\",\"KeyAlgorithm\",\"State\",\"HeadCertificateId\",\"KeyStorageType\") "
                    + $"VALUES (gen_random_uuid(),'{rootCa}',2,'{new string('a', 64)}','RSA 2048','Current','{rootRow.CertificateId}','Software')"));
                Assert.Equal(PostgresErrorCodes.CheckViolation, unknownState.SqlState);

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>RekeyLinkCertificates</c> (0.4.7): <c>CaKeyGenerations</c> gains <c>LinkInChains</c>,
    /// true on every row from before, and <c>CaCertificates</c> gains <c>SignerKeyId</c> and
    /// <c>WithdrawnAt</c>, null on every row from before, so nothing from before is a link
    /// certificate's or withdrawn, and the active key's chain answers as before. A generation the
    /// model writes with <c>LinkInChains</c> off keeps it off.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class RekeyLinkCertificates
    {
        /// <summary>The migration before <c>RekeyLinkCertificates</c>.</summary>
        private const string Before = "CaKeyGenerations";
        private const string Migration = "RekeyLinkCertificates";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Rows_from_before_keep_their_meaning_and_gain_the_defaults()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                var columnsBefore = int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'"));

                var root = TestCaMaterial.CreateCa("CN=Upgrade Link Root, O=ModularCA");
                var rootRow = new CertificateEntity
                {
                    CertificateId = Guid.NewGuid(),
                    SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(root.Certificate.SerialNumber),
                    SubjectDN = root.Certificate.SubjectDN.ToString(), Issuer = root.Certificate.IssuerDN.ToString(), IsCA = true,
                    Pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(root.Certificate.GetEncoded(), "CERTIFICATE"),
                    RawCertificate = root.Certificate.GetEncoded(),
                    NotBefore = root.Certificate.NotBefore, NotAfter = root.Certificate.NotAfter,
                };
                rootRow.IssuerCertificateId = rootRow.CertificateId;
                var caId = Guid.NewGuid();
                await using (var older = CreateAppBeforeRekeyLinkCertificates(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Certificates.Add(rootRow);
                    await older.SaveChangesAsync();
                    older.CertificateAuthorities.Add(new CertificateAuthorityEntity
                    {
                        Id = caId, Name = "Upgrade Link Root", Label = "upgrade-link-root", Type = "Root", CertificateId = rootRow.CertificateId, IsEnabled = true,
                    });
                    await older.SaveChangesAsync();
                    Assert.Equal(1, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureInitialRowsAsync(older));
                    Assert.Equal(1, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureGenerationRowsAsync(older));
                }

                await MigrateThroughAsync(app, Migration);
                app.ChangeTracker.Clear();

                Assert.Equal(columnsBefore + 3, int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'")));
                Assert.Equal("true", await TextAsync(app, $"SELECT \"LinkInChains\"::text FROM \"CaKeyGenerations\" WHERE \"CertificateAuthorityId\" = '{caId}'"));
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM \"CaCertificates\" WHERE \"SignerKeyId\" IS NOT NULL OR \"WithdrawnAt\" IS NOT NULL"));

                // The active key's answers are the ones of before; a root with one key has no rollover set and no bridge.
                await using (var atThisSchema = CreateAppBeforeCrossCertificates(WithDatabase(server, appName)))
                {
                    Assert.Equal(new[] { rootRow.CertificateId }, await ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsAsync(atThisSchema, caId));
                    Assert.Empty(await ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync(atThisSchema, caId, DateTime.UtcNow));
                    Assert.Null(await ModularCA.Core.Helpers.CaKeyRing.ChainBridgeAsync(atThisSchema, rootRow.CertificateId, DateTime.UtcNow));
                    Assert.Equal(new[] { rootRow.CertificateId }, (await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(atThisSchema, rootRow.CertificateId)).Select(c => c.CertificateId));
                }

                // A row written with the switch off keeps it off (the column's default is true).
                var generation = await app.CaKeyGenerations.SingleAsync(g => g.CertificateAuthorityId == caId);
                app.CaKeyGenerations.Add(new CaKeyGenerationEntity
                {
                    Id = Guid.NewGuid(), CertificateAuthorityId = caId, Generation = 2, KeyId = new string('b', 64), KeyAlgorithm = generation.KeyAlgorithm,
                    State = CaKeyGenerationEntity.StateAbandoned, HeadCertificateId = rootRow.CertificateId, KeyStorageType = generation.KeyStorageType,
                    LinkInChains = false,
                });
                await app.SaveChangesAsync();
                Assert.Equal("false", await TextAsync(app, $"SELECT \"LinkInChains\"::text FROM \"CaKeyGenerations\" WHERE \"CertificateAuthorityId\" = '{caId}' AND \"Generation\" = 2"));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>SystemKeyNextPin</c> (0.4.7): <c>Keystores</c> gains a nullable
    /// <c>NextSigningCaSpkiSha256</c>, the system key a move is under way to. A row from before
    /// keeps its pin, its version 2 MAC and its count, and has no next pin, so no move is under
    /// way after the upgrade and the loaders verify every file under the pin alone, as before.
    /// A next pin the model writes is stored and read back.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class SystemKeyNextPin
    {
        /// <summary>The migration before <c>SystemKeyNextPin</c>.</summary>
        private const string Before = "RekeyLinkCertificates";
        private const string Migration = "SystemKeyNextPin";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_row_from_before_keeps_its_pin_and_mac_and_has_no_move_under_way()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                var columnsBefore = int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'"));
                // A 0.4.6 row: a 33-byte version 2 MAC (0x02 and the HMAC) and a count.
                await ExecAsync(app, """
                    INSERT INTO "Keystores" ("Name", "Passblob", "ScryptN", "ScryptR", "ScryptP", "Salt", "CreatedAt", "Enabled",
                                             "SigningCaSpkiSha256", "SigningCaSpkiSha256Mac", "EntryCount")
                    VALUES ('ca-certs.keystore', '\x0102030405', 65536, 8, 1, 'c2FsdA==', now(), true,
                            '9f2c4a1b8e7d6350f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708', decode('02' || repeat('cd', 32), 'hex'), 4);
                    """);

                await MigrateThroughAsync(app, Migration);
                app.ChangeTracker.Clear();

                Assert.Equal(columnsBefore + 1, int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'")));
                Assert.Equal("YES", await TextAsync(app, "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'Keystores' AND column_name = 'NextSigningCaSpkiSha256'"));
                var row = await app.Keystores.AsNoTracking().SingleAsync();
                Assert.Null(row.NextSigningCaSpkiSha256);
                Assert.Equal("9f2c4a1b8e7d6350f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708", row.SigningCaSpkiSha256);
                Assert.Equal(new byte[] { 0x02 }.Concat(Enumerable.Repeat((byte)0xcd, 32)).ToArray(), row.SigningCaSpkiSha256Mac);
                Assert.Equal(4, row.EntryCount);
                Assert.Null(ModularCA.Keystore.Services.KeystoreService.GetNextSignerSpki(app, "ca-certs.keystore"));

                var tracked = await app.Keystores.SingleAsync();
                tracked.NextSigningCaSpkiSha256 = new string('e', 64);
                await app.SaveChangesAsync();
                app.ChangeTracker.Clear();
                Assert.Equal(new string('e', 64), await TextAsync(app, "SELECT \"NextSigningCaSpkiSha256\" FROM \"Keystores\""));

                // The migration has no SQL of its own: it writes no row and changes no pin.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                var migration = assembly.CreateMigration(type, app.Database.ProviderName!);
                Assert.Empty(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>CrossCertificates</c> (0.4.7): <c>CaCertificates</c> gains a nullable
    /// <c>IssuerCertificateAuthorityId</c> and an <c>InChains</c> that is false on every row from
    /// before, so nothing from before is a cross-certificate or served as one, and a re-keyed
    /// root's chain and rollover set answer as before. A cross-certificate the model writes keeps
    /// its issuing CA and its switch.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class CrossCertificates
    {
        /// <summary>The migration before <c>CrossCertificates</c>.</summary>
        private const string Before = "SystemKeyNextPin";
        private const string Migration = "CrossCertificates";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Rows_from_before_are_no_cross_certificates_and_the_chains_answer_as_before()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                var columnsBefore = int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'"));

                var root = TestCaMaterial.CreateCa("CN=Upgrade Cross Root, O=ModularCA");
                var rootRow = new CertificateEntity
                {
                    CertificateId = Guid.NewGuid(),
                    SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(root.Certificate.SerialNumber),
                    SubjectDN = root.Certificate.SubjectDN.ToString(), Issuer = root.Certificate.IssuerDN.ToString(), IsCA = true,
                    Pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(root.Certificate.GetEncoded(), "CERTIFICATE"),
                    RawCertificate = root.Certificate.GetEncoded(),
                    NotBefore = root.Certificate.NotBefore, NotAfter = root.Certificate.NotAfter,
                };
                rootRow.IssuerCertificateId = rootRow.CertificateId;
                var caId = Guid.NewGuid();
                await using (var older = CreateAppBeforeCrossCertificates(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Certificates.Add(rootRow);
                    await older.SaveChangesAsync();
                    older.CertificateAuthorities.Add(new CertificateAuthorityEntity
                    {
                        Id = caId, Name = "Upgrade Cross Root", Label = "upgrade-cross-root", Type = "Root", CertificateId = rootRow.CertificateId, IsEnabled = true,
                    });
                    await older.SaveChangesAsync();
                    Assert.Equal(1, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureInitialRowsAsync(older));
                    Assert.Equal(1, await ModularCA.Core.Helpers.CaCertificateHistory.EnsureGenerationRowsAsync(older));
                }

                await MigrateThroughAsync(app, Migration);
                app.ChangeTracker.Clear();
                await using var at = CreateAppBeforeJournalRestore(WithDatabase(server, appName));

                Assert.Equal(columnsBefore + 2, int.Parse(await TextAsync(app, "SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'")));
                Assert.Equal("YES", await TextAsync(app, "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'CaCertificates' AND column_name = 'IssuerCertificateAuthorityId'"));
                Assert.Equal("0", await TextAsync(app, "SELECT count(*)::text FROM \"CaCertificates\" WHERE \"InChains\" OR \"IssuerCertificateAuthorityId\" IS NOT NULL"));

                // The chain and the rollover set are the ones of before: a root with one key and no cross-certificate has no bridge.
                Assert.Empty(await ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync(at, caId, DateTime.UtcNow));
                Assert.Empty(await ModularCA.Core.Helpers.CaKeyRing.CrossCertificatesAsync(at, caId, DateTime.UtcNow));
                Assert.Null(await ModularCA.Core.Helpers.CaKeyRing.ChainBridgeAsync(at, rootRow.CertificateId, DateTime.UtcNow));
                Assert.Equal(new[] { rootRow.CertificateId }, (await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(at, rootRow.CertificateId)).Select(c => c.CertificateId));

                // A cross row the model writes keeps its issuing CA and its switch.
                var issuerCaId = Guid.NewGuid();
                var history = await at.CaCertificates.AsNoTracking().SingleAsync(h => h.CertificateAuthorityId == caId);
                var crossCertificate = TestCaMaterial.CreateCa("CN=Upgrade Cross Stand-in, O=ModularCA").Certificate;
                var crossRow = new CertificateEntity
                {
                    CertificateId = Guid.NewGuid(),
                    SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(crossCertificate.SerialNumber),
                    SubjectDN = crossCertificate.SubjectDN.ToString(), Issuer = crossCertificate.IssuerDN.ToString(), IsCA = true,
                    Pem = ModularCA.Shared.Utils.CertificateUtil.ConvertDerToPem(crossCertificate.GetEncoded(), "CERTIFICATE"),
                    RawCertificate = crossCertificate.GetEncoded(),
                    NotBefore = crossCertificate.NotBefore, NotAfter = crossCertificate.NotAfter, IssuerCertificateId = rootRow.CertificateId,
                };
                at.SuppressSignerFacts = true;
                at.Certificates.Add(crossRow);
                at.CaCertificates.Add(new CaCertificateEntity
                {
                    CertificateAuthorityId = caId, CertificateId = crossRow.CertificateId,
                    KeyId = history.KeyId, Origin = CaCertificateEntity.OriginCrossCertification, Kind = CaCertificateEntity.KindCross,
                    SignerKeyId = new string('c', 64), IssuerCertificateAuthorityId = issuerCaId, InChains = true, ActivatedAt = DateTime.UtcNow,
                });
                await at.SaveChangesAsync();
                at.ChangeTracker.Clear();
                Assert.Equal($"{issuerCaId}|true", await TextAsync(app,
                    "SELECT \"IssuerCertificateAuthorityId\"::text || '|' || \"InChains\"::text FROM \"CaCertificates\" WHERE \"Kind\" = 'Cross'"));
                // Its issuing CA is no CA of the instance, so it is served as no bridge.
                Assert.Null(await ModularCA.Core.Helpers.CaKeyRing.ChainBridgeAsync(at, rootRow.CertificateId, DateTime.UtcNow));

                // The migration has no SQL of its own: it writes no row.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                var migration = assembly.CreateMigration(type, app.Database.ProviderName!);
                Assert.Empty(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>RequestSupersedesCertificate</c> (0.5.0): <c>Certificates</c> gains
    /// <c>KeptValidAfterReissue</c>, set on the rows from before that are marked reissued and not
    /// revoked, which issuance renewed before it read the flag; a reissued row that is revoked,
    /// and a row never reissued, read false.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class RequestSupersedesCertificate
    {
        /// <summary>The migration before <c>RequestSupersedesCertificate</c>.</summary>
        private const string Before = "SessionsNotValidBefore";
        private const string Migration = "RequestSupersedesCertificate";

        private static CertificateEntity Leaf(string serial, bool reissued, bool revoked) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = serial, SubjectDN = $"CN=upgrade-{serial}", Issuer = "CN=Upgrade Root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----",
            NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30), IsReissued = reissued, Revoked = revoked,
        };

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_reissued_certificate_left_valid_before_stays_renewable_and_no_other_row_does()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                await using (var older = CreateAppBeforeSessionsNotValidBefore(WithDatabase(server, appName)))
                {
                    older.SuppressSignerFacts = true;
                    older.Certificates.AddRange(
                        Leaf("0A01", reissued: true, revoked: false),
                        Leaf("0A02", reissued: true, revoked: true),
                        Leaf("0A03", reissued: false, revoked: false));
                    await older.SaveChangesAsync();
                }

                await MigrateThroughAsync(app, Migration);

                Assert.Equal("0A01=true,0A02=false,0A03=false", await TextAsync(app,
                    "SELECT string_agg(\"SerialNumber\" || '=' || \"KeptValidAfterReissue\"::text, ',' ORDER BY \"SerialNumber\") FROM \"Certificates\""));
                Assert.Equal("NO", await TextAsync(app,
                    "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'Certificates' AND column_name = 'KeptValidAfterReissue'"));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>StoredKeyWrapMarker</c> (0.4.7): <c>Certificates</c> and <c>CertificateRequests</c> gain
    /// a nullable <c>PrivateKeyWrap</c> and a partial index over the rows that hold a stored key
    /// with no marker. Rows from before keep every byte of their stored key and have no marker,
    /// which is what makes the start-time re-wrap find them; the migration itself changes no key.
    /// A row the model marks leaves the index's set.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class StoredKeyWrapMarker
    {
        /// <summary>The migration before <c>StoredKeyWrapMarker</c>: where a 0.4.6 install stands.</summary>
        private const string Before = "KeystoreEntryCount";
        private const string Migration = "StoredKeyWrapMarker";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Rows_from_before_keep_their_stored_key_and_have_no_marker_and_the_indexes_cover_them()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                // The request rows are read through the model of before RequestSubjectPublicKey, the
                // schema this test stops at; the certificate rows through it too, since later migrations add columns to them.
                await using var requests = CreateAppBeforeRequestSubjectPublicKey(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);

                // Rows as 0.4.6 holds them, written in SQL: the model has the new column and the schema here does not.
                var stored = Guid.NewGuid();
                var plain = Guid.NewGuid();
                var request = Guid.NewGuid();
                var plainRequest = Guid.NewGuid();
                await ExecAsync(app, $"""
                    INSERT INTO "Certificates" ("CertificateId", "SerialNumber", "SubjectDN", "Issuer", "Pem", "SubjectAlternativeNamesJson", "KeyUsagesJson",
                                                "ExtendedKeyUsagesJson", "NotBefore", "NotAfter", "IsCA", "IsReissued", "Revoked", "CreatedAt",
                                                "ExpiryWarningAt", "ExpiryAlertAt",
                                                "EncryptedPrivateKey", "AesKeyEncryptionIv", "EncryptedAesForPrivateKey", "EncryptionCertSerialNumber")
                    VALUES ('{stored}', '0A01', 'CN=stored', 'CN=Issuing', '', '[]', '[]', '[]', now(), now() + interval '30 days', false, false, false, now(),
                            now(), now(), '\x010203', '\x040506', decode(repeat('07', 256), 'hex'), '01'),
                           ('{plain}', '0A02', 'CN=plain', 'CN=Issuing', '', '[]', '[]', '[]', now(), now() + interval '30 days', false, false, false, now(),
                            now(), now(), NULL, NULL, NULL, NULL);
                    INSERT INTO "CertificateRequests" ("Id", "CSR", "Subject", "SubmittedAt", "Status", "KeyAlgorithm", "KeySize", "SignatureAlgorithm",
                                                       "ApprovalCount", "IsInfrastructureCert",
                                                       "EncryptedPrivateKey", "AesKeyEncryptionIv", "EncryptedAesForPrivateKey", "EncryptionCertSerialNumber")
                    VALUES ('{request}', '-', 'CN=stored', now(), 'Pending', 'RSA', '2048', 'SHA256WITHRSA', 0, false,
                            '\x0a0b0c', '\x0d0e0f', decode(repeat('11', 256), 'hex'), '01'),
                           ('{plainRequest}', '-', 'CN=plain', now(), 'Pending', 'RSA', '2048', 'SHA256WITHRSA', 0, false, NULL, NULL, NULL, NULL);
                    """);

                await MigrateThroughAsync(app, Migration);

                var certificate = await requests.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == stored);
                Assert.Null(certificate.PrivateKeyWrap);
                Assert.Equal(new byte[] { 1, 2, 3 }, certificate.EncryptedPrivateKey);
                Assert.Equal(new byte[] { 4, 5, 6 }, certificate.AesKeyEncryptionIv);
                Assert.Equal(Enumerable.Repeat((byte)7, 256).ToArray(), certificate.EncryptedAesForPrivateKey);
                Assert.Equal("01", certificate.EncryptionCertSerialNumber);
                var requestRow = await requests.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == request);
                Assert.Null(requestRow.PrivateKeyWrap);
                Assert.Equal(new byte[] { 0x0a, 0x0b, 0x0c }, requestRow.EncryptedPrivateKey);
                Assert.Equal(Enumerable.Repeat((byte)0x11, 256).ToArray(), requestRow.EncryptedAesForPrivateKey);

                // What the start-time re-wrap asks for: the rows with a stored key and no marker, and no other.
                Assert.Equal(stored, await StoredKeyRewrap.Awaiting(requests.Certificates.AsNoTracking()).Select(c => c.CertificateId).SingleAsync());
                Assert.Equal(request, await StoredKeyRewrap.Awaiting(requests.CertificateRequests.AsNoTracking()).Select(r => r.Id).SingleAsync());

                // The partial indexes, with the predicate the model declares.
                foreach (var (table, index, column) in new[]
                {
                    ("Certificates", "IX_Certificates_StoredKeyAwaitingRewrap", "CertificateId"),
                    ("CertificateRequests", "IX_CertificateRequests_StoredKeyAwaitingRewrap", "Id"),
                })
                {
                    var definition = await TextAsync(app, $"SELECT indexdef FROM pg_indexes WHERE tablename = '{table}' AND indexname = '{index}'");
                    Assert.Contains($"(\"{column}\")", definition);
                    Assert.Contains(" WHERE ", definition);
                    Assert.Contains("\"EncryptedAesForPrivateKey\" IS NOT NULL", definition);
                    Assert.Contains("\"PrivateKeyWrap\" IS NULL", definition);
                }

                // A marked row is written and read through the model, and is no longer awaited.
                var tracked = await requests.Certificates.SingleAsync(c => c.CertificateId == stored);
                tracked.PrivateKeyWrap = StoredKeyWrap.Passphrase;
                var trackedRequest = await requests.CertificateRequests.SingleAsync(r => r.Id == request);
                trackedRequest.PrivateKeyWrap = StoredKeyWrap.Passphrase;
                await app.SaveChangesAsync();
                await requests.SaveChangesAsync();
                app.ChangeTracker.Clear();
                requests.ChangeTracker.Clear();
                Assert.Equal("Passphrase", await TextAsync(app, $"SELECT \"PrivateKeyWrap\" FROM \"Certificates\" WHERE \"CertificateId\" = '{stored}'"));
                Assert.Equal("Passphrase", await TextAsync(app, $"SELECT \"PrivateKeyWrap\" FROM \"CertificateRequests\" WHERE \"Id\" = '{request}'"));
                Assert.False(await StoredKeyRewrap.Awaiting(requests.Certificates.AsNoTracking()).AnyAsync());
                Assert.False(await StoredKeyRewrap.Awaiting(requests.CertificateRequests.AsNoTracking()).AnyAsync());

                // The migration has no SQL of its own: it writes no row and changes no key.
                var assembly = Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<IMigrationsAssembly>(app);
                var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
                var migration = assembly.CreateMigration(type, app.Database.ProviderName!);
                Assert.Empty(migration.UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>());

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>KeystoreEntryCount</c> (0.4.6): <c>Keystores</c> gains a nullable <c>EntryCount</c>.
    /// A row as 0.4.5 stored it, with its version 1 pin MAC, keeps every value and has no count:
    /// the signer records the count and the version 2 MAC at the first load, which the keystore
    /// tests cover. The model reads the row, and the count is stored and read back.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class KeystoreEntryCount
    {
        /// <summary>The migration before <c>KeystoreEntryCount</c>.</summary>
        private const string Before = "RemoveBootstrapCaKeyCopies";
        private const string Migration = "KeystoreEntryCount";

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_row_from_before_keeps_its_values_and_has_no_count_until_the_signer_records_one()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                // The row is read through the model of before SystemKeyNextPin, the schema this test stops at.
                await using var keystores = CreateAppBeforeSystemKeyNextPin(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                // A 0.4.5 row: a 32-byte version 1 MAC and no count column.
                await ExecAsync(app, """
                    INSERT INTO "Keystores" ("Name", "Passblob", "ScryptN", "ScryptR", "ScryptP", "Salt", "CreatedAt", "Enabled",
                                             "SigningCaSpkiSha256", "SigningCaSpkiSha256Mac")
                    VALUES ('ca-certs.keystore', '\x0102030405', 65536, 8, 1, 'c2FsdA==', now(), true,
                            '9f2c4a1b8e7d6350f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708', decode(repeat('ab', 32), 'hex'));
                    """);

                await MigrateThroughAsync(app, Migration);

                var row = await keystores.Keystores.AsNoTracking().SingleAsync();
                Assert.Null(row.EntryCount);
                Assert.Equal("ca-certs.keystore", row.Name);
                Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, row.Passblob);
                Assert.Equal(65536, row.ScryptN);
                Assert.Equal("9f2c4a1b8e7d6350f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708", row.SigningCaSpkiSha256);
                Assert.Equal(Enumerable.Repeat((byte)0xab, 32).ToArray(), row.SigningCaSpkiSha256Mac);

                var tracked = await keystores.Keystores.SingleAsync();
                tracked.EntryCount = 7;
                await keystores.SaveChangesAsync();
                keystores.ChangeTracker.Clear();
                Assert.Equal(7, await ScalarAsync(app, "SELECT \"EntryCount\" FROM \"Keystores\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>
    /// <c>TighterDefaults</c> (0.4.5): an installed instance keeps every setting it has stored, and
    /// only a new install gets the new defaults.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Two)]
    public sealed class TighterDefaults
    {
        /// <summary>The migration before <c>TighterDefaults</c>: where a 0.4.4 install stands.</summary>
        private const string Before = "InstanceIncarnation";
        private const string Migration = "TighterDefaults";

        /// <summary>A security policy row as 0.4.4 stores it, with the maximum session lifetime in days.</summary>
        private static string SecurityPolicy(int maxSessionLifetimeDays) => $"""
            INSERT INTO "SecurityPolicy" (
                "Id", "MaxFailedLoginAttempts", "LockoutMinutes", "SessionIdleTimeoutMinutes", "MaxConcurrentSessions",
                "MaxSessionLifetimeDays", "LoginResponseDelayMs", "LoginBanner", "LoginBannerTitle",
                "AllowSystemSuperSelfApproval", "RequireMtlsOcspCheck", "StepUpTokenTtlSeconds", "MfaSessionTtlSeconds",
                "WebAuthnChallengeTtlSeconds", "RequireWebAuthnUserVerification", "StepUpFailureThreshold",
                "StepUpFailureWindowSeconds", "AllowCaDirectSigning", "RequireNoCheckExtension", "RequireSignedRequests",
                "DefaultGoodResponseTtlMinutes", "DefaultRevokedResponseTtlMinutes", "MaxSingleRequestsPerRequest",
                "KeystoreScryptN", "KeystoreScryptR", "KeystoreScryptP", "UserQuorum", "RequireKeyCeremony",
                "CeremonyRequiredApprovals", "MaxValidityDays", "ValidityCeilingBehavior", "UserCeremonyRequiredApprovals",
                "UpdatedAt")
            VALUES (gen_random_uuid(), 7, 20, 45, 3,
                {maxSessionLifetimeDays}, 500, 'banner', NULL,
                false, false, 90, 300,
                120, true, 5,
                300, false, false, false,
                60, 15, 4,
                65536, 8, 1, 1, true,
                2, 0, 0, NULL,
                now());
            """;

        /// <summary>A password policy row as 0.4.4 stores it: no <c>UseBundledBlocklist</c> column yet.</summary>
        private static string PasswordPolicy(int minLength, int maxAgeDays, bool classes, string? dictionaryPath) => $"""
            INSERT INTO "PasswordPolicy" (
                "Id", "MinLength", "MaxLength", "RequireUppercase", "RequireLowercase", "RequireDigit", "RequireSymbol",
                "MinUppercase", "MinLowercase", "MinDigits", "MinSpecial", "MaxAgeDays", "HistoryCount",
                "DictionaryPath", "DictionaryIsHashed", "UpdatedAt")
            VALUES (gen_random_uuid(), {minLength}, 128, {classes}, {classes}, {classes}, {classes},
                1, 0, 2, 0, {maxAgeDays}, 4,
                {(dictionaryPath == null ? "NULL" : $"'{dictionaryPath}'")}, false, now());
            """;

        private const string AUser =
            "INSERT INTO \"Users\" (\"Id\",\"Username\",\"Email\",\"PasswordHash\",\"PasswordNeverExpires\",\"PasswordChangeOnNextLogon\",\"FirstName\","
            + "\"LastName\",\"IsActive\",\"IsServiceIdentity\",\"IsLocked\",\"FailedLoginAttempts\",\"CreatedAt\",\"SecurityStamp\",\"IsDeleted\") "
            + "VALUES (gen_random_uuid(),'superadmin','superadmin@acme.example','not-a-hash',false,false,'','',true,false,false,0,now(),'stamp',false); ";

        private const string PasswordPolicyRow =
            "SELECT \"MinLength\" || '|' || \"MaxLength\" || '|' || \"RequireUppercase\" || '|' || \"RequireLowercase\" || '|' || \"RequireDigit\" || '|' || "
            + "\"RequireSymbol\" || '|' || \"MinUppercase\" || '|' || \"MinLowercase\" || '|' || \"MinDigits\" || '|' || \"MinSpecial\" || '|' || \"MaxAgeDays\" || '|' || "
            + "\"HistoryCount\" || '|' || coalesce(\"DictionaryPath\", '-') || '|' || \"DictionaryIsHashed\" || '|' || \"UseBundledBlocklist\" FROM \"PasswordPolicy\"";

        /// <summary>Runs <paramref name="act"/> over a database migrated to 0.4.4 and seeded with <paramref name="seedSql"/>.</summary>
        private static Task UpgradeAsync(string seedSql, Func<ModularCADbContext, Task> act)
            => UpgradeAsync(seedSql, (app, _) => act(app));

        /// <summary>
        /// As the other overload, for an <paramref name="act"/> that writes rows through the model:
        /// it is also given the database's connection string, to open a context whose model fits
        /// the schema at this migration.
        /// </summary>
        private static async Task UpgradeAsync(string seedSql, Func<ModularCADbContext, string, Task> act)
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, Before);
                if (seedSql.Length > 0) await ExecAsync(app, seedSql);
                await MigrateThroughAsync(app, Migration);
                await act(app, WithDatabase(server, appName));
                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The stored 14 days become 336 hours, which is 14 days; every other column of the row is
        /// as it was, and the entity reads the value in hours.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_stored_session_maximum_keeps_its_length_in_hours()
        {
            await UpgradeAsync(SecurityPolicy(14) + AUser, async app =>
            {
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
                Assert.Equal(14 * 24, await ScalarAsync(app, "SELECT \"MaxSessionLifetimeHours\" FROM \"SecurityPolicy\""));
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'SecurityPolicy' AND column_name = 'MaxSessionLifetimeDays'"));
                Assert.Equal("7|20|45|3|banner", await TextAsync(app,
                    "SELECT \"MaxFailedLoginAttempts\" || '|' || \"LockoutMinutes\" || '|' || \"SessionIdleTimeoutMinutes\" || '|' || \"MaxConcurrentSessions\" || '|' || \"LoginBanner\" FROM \"SecurityPolicy\""));
                // One column, projected: the schema here has no PqcOnlySince column for the whole row to read.
                var storedHours = await app.SecurityPolicies.AsNoTracking().Select(p => p.MaxSessionLifetimeHours).SingleAsync();
                Assert.Equal(336, storedHours);
                Assert.Equal(TimeSpan.FromDays(14), TimeSpan.FromHours(storedHours));
            });
        }

        [RequiresEnvironmentTheory(ServerVariable)]
        [InlineData(0, 0)]          // no maximum stays no maximum
        [InlineData(1, 24)]
        [InlineData(30, 720)]
        [InlineData(365, 8760)]
        public async Task Any_stored_number_of_days_becomes_that_many_times_24_hours(int days, int hours)
        {
            await UpgradeAsync(SecurityPolicy(days) + AUser, async app =>
                Assert.Equal(hours, await ScalarAsync(app, "SELECT \"MaxSessionLifetimeHours\" FROM \"SecurityPolicy\"")));
        }

        /// <summary>
        /// The stored password policy is untouched, whatever it holds, and the bundled blocklist is
        /// off for it: an install that did not check it before does not start to.
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [InlineData(12, 90, true, null, "12|128|true|true|true|true|1|0|2|0|90|4|-|false|false")]
        [InlineData(8, 0, false, "/opt/modularca/config/password-dictionaries/ours.txt",
            "8|128|false|false|false|false|1|0|2|0|0|4|/opt/modularca/config/password-dictionaries/ours.txt|false|false")]
        public async Task The_stored_password_policy_is_kept_and_the_bundled_blocklist_stays_off(
            int minLength, int maxAgeDays, bool classes, string? dictionaryPath, string expected)
        {
            await UpgradeAsync(SecurityPolicy(14) + PasswordPolicy(minLength, maxAgeDays, classes, dictionaryPath) + AUser, async app =>
            {
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"PasswordPolicy\""));
                Assert.Equal(expected, await TextAsync(app, PasswordPolicyRow));
                var stored = await app.PasswordPolicies.AsNoTracking().SingleAsync();
                Assert.False(stored.UseBundledBlocklist);
                Assert.Equal(minLength, stored.MinLength);
            });
        }

        /// <summary>
        /// An installed instance with no password policy row has been running on the old entity
        /// defaults; it gets them as a row, so the new defaults do not reach it through the
        /// missing-row fallback.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task An_installed_instance_without_a_password_policy_row_gets_the_defaults_it_ran_on()
        {
            await UpgradeAsync(SecurityPolicy(14) + AUser, async app =>
            {
                Assert.Equal("12|128|true|true|true|true|0|0|0|0|90|0|-|false|false", await TextAsync(app, PasswordPolicyRow));
                var policy = await new ModularCA.Auth.Services.PasswordPolicyService(app).GetPolicyAsync();
                Assert.Equal((12, 90, true, false), (policy.MinLength, policy.MaxAgeDays, policy.RequireSymbol, policy.UseBundledBlocklist));
            });
        }

        /// <summary>
        /// A fresh database gets no row from the migration, so bootstrap seeds the new defaults:
        /// 12 hours, and the NIST SP 800-63B password policy with the bundled blocklist on.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_new_install_is_seeded_with_the_new_defaults()
        {
            await UpgradeAsync("", async (app, connectionString) =>
            {
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"PasswordPolicy\""));

                // Seeded through the model of before PqcOnlyMode: the schema here has no PqcOnlySince column.
                await using (var older = CreateAppBeforePqcOnlyMode(connectionString))
                {
                    ModularCA.Bootstrap.BootstrapProfileSeeder.SeedSecurityPolicy(older);
                    ModularCA.Bootstrap.BootstrapProfileSeeder.SeedPasswordPolicy(older);
                }

                Assert.Equal(12, await ScalarAsync(app, "SELECT \"MaxSessionLifetimeHours\" FROM \"SecurityPolicy\""));
                Assert.Equal(30, await ScalarAsync(app, "SELECT \"SessionIdleTimeoutMinutes\" FROM \"SecurityPolicy\""));
                Assert.Equal("15|128|false|false|false|false|0|0|0|0|0|0|-|false|true", await TextAsync(app, PasswordPolicyRow));
            });
        }

        /// <summary>
        /// Rolling the migration back turns hours into days, rounded up so that the 12 hours of a
        /// new install become one day and not "no maximum".
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [InlineData(14, null, 14)]      // an upgraded install, untouched since
        [InlineData(14, 12, 1)]         // lowered to 12 hours after the upgrade
        [InlineData(14, 25, 2)]
        [InlineData(14, 0, 0)]
        public async Task Rolling_back_gives_days_again_rounded_up(int daysBefore, int? hoursSetAfter, int daysAfter)
        {
            await UpgradeAsync(SecurityPolicy(daysBefore) + PasswordPolicy(12, 90, true, null) + AUser, async app =>
            {
                if (hoursSetAfter is int hours)
                    await ExecAsync(app, $"UPDATE \"SecurityPolicy\" SET \"MaxSessionLifetimeHours\" = {hours}");

                await app.GetService<Microsoft.EntityFrameworkCore.Migrations.IMigrator>().MigrateAsync(MigrationId(app, Before));

                Assert.Equal(daysAfter, await ScalarAsync(app, "SELECT \"MaxSessionLifetimeDays\" FROM \"SecurityPolicy\""));
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'PasswordPolicy' AND column_name = 'UseBundledBlocklist'"));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"PasswordPolicy\" WHERE \"MinLength\" = 12 AND \"MaxAgeDays\" = 90"));
            });
        }
    }

    /// <summary>What each later migration adds or backfills on rows written before it.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Five)]
    public sealed class Backfills
    {
        /// <summary>
        /// The <c>BindAcmeAccountsToCa</c> backfill, seeded at the stage before it with
        /// <see cref="SeedAcmeAccountsSql"/>: a label binds to the CA with that label ignoring case
        /// and surrounding blanks, a soft-deleted CA's included; a label naming no CA leaves the
        /// account unbound; a label-less or blank account binds to the CA
        /// <c>CaResolverService.DefaultCandidates</c> puts first, passing over deleted, disabled,
        /// <c>system-</c> and SSH CAs marked default and breaking the tie between two defaults by name.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_acme_account_backfill_binds_by_label_ignoring_case_and_label_less_accounts_to_the_default()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                await ExecAsync(app, Seed030Sql + SeedFoldSql);
                await MigrateThroughAsync(app, RenameTenantToSpace);

                await ExecAsync(app, SeedAcmeAccountsSql);
                await MigrateThroughAsync(app, BindAcmeAccountsToCa);

                async Task<string> BoundTo(Guid account) => await TextAsync(app,
                    $"SELECT coalesce(\"CertificateAuthorityId\"::text, '') FROM \"AcmeAccounts\" WHERE \"Id\" = '{account}'");
                Assert.Equal(MixedCaseCa.ToString(), await BoundTo(MixedCaseAccount));
                Assert.Equal(RootCa.ToString(), await BoundTo(PaddedAccount));
                Assert.Equal(RetiredDefaultCa.ToString(), await BoundTo(RetiredAccount));
                Assert.Equal("", await BoundTo(GoneAccount));
                Assert.Equal(RootCa.ToString(), await BoundTo(LabelLessAccount));
                Assert.Equal(RootCa.ToString(), await BoundTo(BlankLabelAccount));
                Assert.Equal(6, await ScalarAsync(app, "SELECT count(*) FROM \"AcmeAccounts\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SshKeyStorage</c> backfill, seeded at the stage before it: an SSH CA key row that
        /// has a key file path becomes <c>LegacyFile</c>, so its key waits for the import into the
        /// signer; a row with an empty path is left at the column default, <c>Signer</c>. Afterwards
        /// the path may be null, and a row written without a storage gets <c>Signer</c>.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_key_storage_backfill_marks_rows_with_a_key_file_as_legacy_files()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, ApiKeys);

                var ca = Guid.NewGuid();
                var withFile = Guid.NewGuid();
                var withoutFile = Guid.NewGuid();
                var added = Guid.NewGuid();
                const string columns = "\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"PrivateKeyPath\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\"";
                await ExecAsync(app,
                    "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                    + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,NULL,false); "
                    + $"INSERT INTO \"SshCaKeys\" ({columns}) "
                    + $"VALUES ('{withFile}','Ops SSH','ed25519','ssh-ed25519 AAAA','config/ssh-ca-keys/{withFile}','{ca}',true,false,24,true,now()), "
                    + $"('{withoutFile}','Ops SSH empty','ed25519','ssh-ed25519 AAAA','','{ca}',true,false,24,false,now());");

                await MigrateThroughAsync(app, SshKeyStorage);

                async Task<string> Storage(Guid key) => await TextAsync(app, $"SELECT \"KeyStorage\" FROM \"SshCaKeys\" WHERE \"Id\" = '{key}'");
                Assert.Equal("LegacyFile", await Storage(withFile));
                Assert.Equal("Signer", await Storage(withoutFile));
                Assert.Equal($"config/ssh-ca-keys/{withFile}", await TextAsync(app, $"SELECT \"PrivateKeyPath\" FROM \"SshCaKeys\" WHERE \"Id\" = '{withFile}'"));

                await ExecAsync(app,
                    $"INSERT INTO \"SshCaKeys\" ({columns}) "
                    + $"VALUES ('{added}','Ops SSH new','ed25519','ssh-ed25519 AAAA',NULL,'{ca}',true,false,24,true,now());");
                Assert.Equal("Signer", await Storage(added));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshCaKeys\" WHERE \"PrivateKeyPath\" IS NULL"));
                Assert.Equal(3, await ScalarAsync(app, "SELECT count(*) FROM \"SshCaKeys\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SignerAuditSummary</c> column, seeded at the stage before it: the signer's audit
        /// rows written before the column keep every value they had and have no summary; the column
        /// takes a summary of the longest length the signer writes, and no longer; and a row of an
        /// operation that has none is still written without one.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_signer_audit_summary_column_is_added_empty_and_old_rows_are_unchanged()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SshKeyStorage);
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'SignerAudit' AND column_name = 'Summary'"));

                var signed = Guid.NewGuid();
                var refused = Guid.NewGuid();
                var ca = Guid.NewGuid();
                var key = Guid.NewGuid();
                var hash = new string('a', 64);
                await ExecAsync(app,
                    "INSERT INTO \"SignerAudit\" (\"Id\",\"At\",\"Operation\",\"Caller\",\"Purpose\",\"KeyCertificateId\",\"Keystore\",\"CaId\",\"SpaceId\",\"EffectiveScope\",\"Algorithm\",\"Outcome\",\"Reason\",\"DataHash\") "
                    + $"VALUES ('{signed}','2026-10-01T12:00:00Z','Sign','control','Certificate','{key}','ca-certs.keystore','{ca}',NULL,'instance','SHA256withRSA','allowed',NULL,'{hash}'), "
                    + $"('{refused}','2026-10-01T12:00:01Z','CommitKey','control','Ceremony','{key}','ssh-ca.keystore','{ca}',NULL,'instance',NULL,'refused','No SSH CA key row exists.',NULL);");
                const string everyOldColumn = "\"Id\"::text || '|' || to_char(\"At\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '|' || \"Operation\" || '|' || \"Caller\" || '|' || \"Purpose\" || '|' || "
                    + "\"KeyCertificateId\"::text || '|' || \"Keystore\" || '|' || \"CaId\"::text || '|' || coalesce(\"SpaceId\"::text,'-') || '|' || \"EffectiveScope\" || '|' || "
                    + "coalesce(\"Algorithm\",'-') || '|' || \"Outcome\" || '|' || coalesce(\"Reason\",'-') || '|' || coalesce(\"DataHash\",'-')";
                async Task<string> Row(Guid id) => await TextAsync(app, $"SELECT {everyOldColumn} FROM \"SignerAudit\" WHERE \"Id\" = '{id}'");
                var signedBefore = await Row(signed);
                var refusedBefore = await Row(refused);

                await MigrateThroughAsync(app, SignerAuditSummary);

                Assert.Equal(signedBefore, await Row(signed));
                Assert.Equal(refusedBefore, await Row(refused));
                Assert.Equal(2, await ScalarAsync(app, "SELECT count(*) FROM \"SignerAudit\" WHERE \"Summary\" IS NULL"));
                Assert.Equal("YES", await TextAsync(app,
                    "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'SignerAudit' AND column_name = 'Summary'"));
                Assert.Equal(ModularCA.Shared.Entities.SignerAuditEntity.SummaryMaxLength, await ScalarAsync(app,
                    "SELECT character_maximum_length FROM information_schema.columns WHERE table_name = 'SignerAudit' AND column_name = 'Summary'"));

                // A row with the longest summary the column holds goes in, one character more does
                // not, and a row of an operation with no summary is written as before.
                var longest = new string('x', ModularCA.Shared.Entities.SignerAuditEntity.SummaryMaxLength);
                var withSummary = Guid.NewGuid();
                const string newColumns = "\"Id\",\"At\",\"Operation\",\"Caller\",\"Purpose\",\"Keystore\",\"Outcome\",\"Summary\"";
                await ExecAsync(app,
                    $"INSERT INTO \"SignerAudit\" ({newColumns}) VALUES ('{withSummary}',now(),'SignSsh','control','SshCertificate','ssh-ca.keystore','allowed','{longest}');");
                Assert.Equal(longest, await TextAsync(app, $"SELECT \"Summary\" FROM \"SignerAudit\" WHERE \"Id\" = '{withSummary}'"));
                await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
                    $"INSERT INTO \"SignerAudit\" ({newColumns}) VALUES ('{Guid.NewGuid()}',now(),'SignSsh','control','SshCertificate','ssh-ca.keystore','allowed','{longest}x');"));
                await ExecAsync(app,
                    $"INSERT INTO \"SignerAudit\" (\"Id\",\"At\",\"Operation\",\"Caller\",\"Purpose\",\"Outcome\") VALUES ('{Guid.NewGuid()}',now(),'Sign','control','Crl','allowed');");
                Assert.Equal(3, await ScalarAsync(app, "SELECT count(*) FROM \"SignerAudit\" WHERE \"Summary\" IS NULL"));
                Assert.Equal(4, await ScalarAsync(app, "SELECT count(*) FROM \"SignerAudit\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SshKeyImports</c> table, seeded at the stage before it: it is added empty, the SSH
        /// CA key rows are untouched, it takes one record per key and no second one, and a record
        /// outlives its key row, since the notice it is read for is about the past.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_key_imports_table_is_added_empty_and_holds_one_record_per_key()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SignerAuditSummary);
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM information_schema.tables WHERE table_name = 'SshKeyImports'"));

                var ca = Guid.NewGuid();
                var key = Guid.NewGuid();
                await ExecAsync(app,
                    "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                    + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,NULL,false); "
                    + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"PrivateKeyPath\",\"KeyStorage\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\") "
                    + $"VALUES ('{key}','Ops SSH','ed25519','ssh-ed25519 AAAA','config/ssh-ca-keys/{key}','LegacyFile','{ca}',true,false,24,true,now());");

                await MigrateThroughAsync(app, SshKeyImports);

                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"SshKeyImports\""));
                Assert.Equal("LegacyFile", await TextAsync(app, $"SELECT \"KeyStorage\" FROM \"SshCaKeys\" WHERE \"Id\" = '{key}'"));
                Assert.Equal($"config/ssh-ca-keys/{key}", await TextAsync(app, $"SELECT \"PrivateKeyPath\" FROM \"SshCaKeys\" WHERE \"Id\" = '{key}'"));

                const string columns = "\"SshCaKeyId\",\"Name\",\"Fingerprint\",\"FilePath\",\"ImportedAt\"";
                await ExecAsync(app, $"INSERT INTO \"SshKeyImports\" ({columns}) VALUES ('{key}','Ops SSH','SHA256:abc','/opt/modularca/config/ssh-ca-keys/{key}',now());");
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshKeyImports\" WHERE \"FileRemovedAt\" IS NULL AND \"AuditedAt\" IS NULL"));
                await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
                    $"INSERT INTO \"SshKeyImports\" ({columns}) VALUES ('{key}','Ops SSH again','SHA256:abc','/elsewhere',now());"));
                Assert.Equal(1024, await ScalarAsync(app,
                    "SELECT character_maximum_length FROM information_schema.columns WHERE table_name = 'SshKeyImports' AND column_name = 'FilePath'"));

                // No foreign key: the record stays when its key row goes.
                await ExecAsync(app, $"DELETE FROM \"SshCaKeys\" WHERE \"Id\" = '{key}';");
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshKeyImports\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SshLoginNames</c> backfill, seeded at the stage before it. A user certificate whose
        /// key id is exactly its issuer's username gets that user as its subject. A key id that was
        /// typed, one that differs from the username in case, a host certificate, and a certificate
        /// with no issuer keep no subject. No certificate is revoked, none gets grounds, every
        /// existing SSH CA key lets everyone log in as their own username, and no grant is made.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_login_names_backfill_gives_a_subject_only_where_the_key_id_is_the_issuer_s_username()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SshKeyImports);
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM information_schema.tables WHERE table_name = 'SshLoginNameGrants'"));

                var ca = Guid.NewGuid();
                var key = Guid.NewGuid();
                var alice = Guid.NewGuid();
                var own = Guid.NewGuid();
                var typed = Guid.NewGuid();
                var otherCase = Guid.NewGuid();
                var host = Guid.NewGuid();
                var noIssuer = Guid.NewGuid();
                var revoked = Guid.NewGuid();
                const string certificateColumns = "\"Id\",\"SshCaKeyId\",\"CertificateType\",\"KeyId\",\"SerialNumber\",\"Principals\",\"ValidAfter\",\"ValidBefore\","
                    + "\"PublicKey\",\"SignedCertificate\",\"IsRevoked\",\"IssuedByUserId\",\"CreatedAt\"";
                string Certificate(Guid id, string type, string keyId, int serial, string issuer, bool isRevoked = false)
                    => $"('{id}','{key}','{type}','{keyId}',{serial},'[\"root\"]',now(),now() + interval '1 day','ssh-ed25519 AAAA','ssh-ed25519-cert-v01@openssh.com AAAA',"
                        + $"{(isRevoked ? "true" : "false")},{issuer},now())";
                await ExecAsync(app,
                    "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                    + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,NULL,false); "
                    + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"KeyStorage\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\") "
                    + $"VALUES ('{key}','Ops SSH','ed25519','ssh-ed25519 AAAA','Signer','{ca}',true,true,24,true,now()); "
                    + "INSERT INTO \"Users\" (\"Id\",\"Username\",\"Email\",\"PasswordHash\",\"PasswordNeverExpires\",\"PasswordChangeOnNextLogon\",\"FirstName\","
                    + "\"LastName\",\"IsActive\",\"IsServiceIdentity\",\"IsLocked\",\"FailedLoginAttempts\",\"CreatedAt\",\"SecurityStamp\",\"IsDeleted\") "
                    + $"VALUES ('{alice}','alice','alice@acme.example','not-a-hash',false,false,'A','Lice',true,false,false,0,now(),'stamp',false); "
                    + $"INSERT INTO \"SshCertificates\" ({certificateColumns}) VALUES "
                    + Certificate(own, "user", "alice", 1, $"'{alice}'") + ", "
                    + Certificate(typed, "user", "alice-laptop", 2, $"'{alice}'") + ", "
                    + Certificate(otherCase, "user", "Alice", 3, $"'{alice}'") + ", "
                    + Certificate(host, "host", "alice", 4, $"'{alice}'") + ", "
                    + Certificate(noIssuer, "user", "alice", 5, "NULL") + ", "
                    + Certificate(revoked, "user", "alice", 6, $"'{alice}'", isRevoked: true) + ";");

                await MigrateThroughAsync(app, SshLoginNames);

                async Task<string> Subject(Guid certificate)
                    => await TextAsync(app, $"SELECT coalesce(\"SubjectUserId\"::text, 'none') FROM \"SshCertificates\" WHERE \"Id\" = '{certificate}'");
                Assert.Equal(alice.ToString(), await Subject(own));
                Assert.Equal(alice.ToString(), await Subject(revoked));
                Assert.Equal("none", await Subject(typed));
                Assert.Equal("none", await Subject(otherCase));
                Assert.Equal("none", await Subject(host));
                Assert.Equal("none", await Subject(noIssuer));

                Assert.Equal(6, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertificates\" WHERE \"LoginNameGrounds\" IS NULL"));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertificates\" WHERE \"IsRevoked\""));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"SshCaKeys\" WHERE \"Id\" = '{key}' AND \"AllowOwnUsername\""));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"SshLoginNameGrants\""));

                // Deleting the user leaves the certificates, with no subject.
                await ExecAsync(app, $"UPDATE \"SshCertificates\" SET \"IssuedByUserId\" = NULL; DELETE FROM \"Users\" WHERE \"Id\" = '{alice}';");
                Assert.Equal(6, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertificates\" WHERE \"SubjectUserId\" IS NULL"));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SshCertificateRevokedAt</c> column, seeded at the stage before it. It is added
        /// empty and may stay empty: a certificate that was already revoked stays revoked and gets
        /// no time, since none was recorded, and no other column of any row changes. The partial
        /// index a KRL's state is read from covers the revoked rows only, and the index on the key
        /// alone is still there. Afterwards a row takes a time.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_certificate_revoked_at_column_is_added_empty_and_a_revoked_row_keeps_no_time()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SshLoginNames);
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'SshCertificates' AND column_name = 'RevokedAt'"));

                var ca = Guid.NewGuid();
                var key = Guid.NewGuid();
                var live = Guid.NewGuid();
                var revoked = Guid.NewGuid();
                var expiredAndRevoked = Guid.NewGuid();
                const string certificateColumns = "\"Id\",\"SshCaKeyId\",\"CertificateType\",\"KeyId\",\"SerialNumber\",\"Principals\",\"ValidAfter\",\"ValidBefore\","
                    + "\"PublicKey\",\"SignedCertificate\",\"IsRevoked\",\"CreatedAt\"";
                string Certificate(Guid id, int serial, bool isRevoked, string validBefore)
                    => $"('{id}','{key}','user','alice',{serial},'[\"alice\"]','2026-10-01T12:00:00Z',{validBefore},'ssh-ed25519 AAAA','ssh-ed25519-cert-v01@openssh.com AAAA',"
                        + $"{(isRevoked ? "true" : "false")},'2026-10-01T12:00:00Z')";
                await ExecAsync(app,
                    "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                    + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,NULL,false); "
                    + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"KeyStorage\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\") "
                    + $"VALUES ('{key}','Ops SSH','ed25519','ssh-ed25519 AAAA','Signer','{ca}',true,true,24,true,now()); "
                    + $"INSERT INTO \"SshCertificates\" ({certificateColumns}) VALUES "
                    + Certificate(live, 1, false, "now() + interval '1 day'") + ", "
                    + Certificate(revoked, 2, true, "now() + interval '1 day'") + ", "
                    + Certificate(expiredAndRevoked, 3, true, "'2026-10-02T12:00:00Z'") + ";");
                const string everyOldColumn = "\"Id\"::text || '|' || \"SshCaKeyId\"::text || '|' || \"CertificateType\" || '|' || \"KeyId\" || '|' || \"SerialNumber\"::text || '|' || "
                    + "\"Principals\" || '|' || to_char(\"ValidAfter\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') || '|' || "
                    + "to_char(\"ValidBefore\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') || '|' || \"PublicKey\" || '|' || \"SignedCertificate\" || '|' || "
                    + "\"IsRevoked\"::text || '|' || coalesce(\"SubjectUserId\"::text,'-') || '|' || coalesce(\"LoginNameGrounds\",'-') || '|' || "
                    + "to_char(\"CreatedAt\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US')";
                async Task<string> Row(Guid id) => await TextAsync(app, $"SELECT {everyOldColumn} FROM \"SshCertificates\" WHERE \"Id\" = '{id}'");
                var before = new[] { await Row(live), await Row(revoked), await Row(expiredAndRevoked) };

                await MigrateThroughAsync(app, SshCertificateRevokedAt);

                Assert.Equal(before, new[] { await Row(live), await Row(revoked), await Row(expiredAndRevoked) });
                Assert.Equal("YES", await TextAsync(app,
                    "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'SshCertificates' AND column_name = 'RevokedAt'"));
                Assert.Equal("timestamp with time zone", await TextAsync(app,
                    "SELECT data_type FROM information_schema.columns WHERE table_name = 'SshCertificates' AND column_name = 'RevokedAt'"));
                Assert.Equal(3, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertificates\" WHERE \"RevokedAt\" IS NULL"));
                Assert.Equal(2, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertificates\" WHERE \"IsRevoked\""));

                var partial = await TextAsync(app, "SELECT indexdef FROM pg_indexes WHERE indexname = 'IX_SshCertificates_SshCaKeyId_RevokedAt'");
                Assert.Contains("(\"SshCaKeyId\", \"RevokedAt\")", partial);
                Assert.Contains("WHERE \"IsRevoked\"", partial);
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM pg_indexes WHERE indexname = 'IX_SshCertificates_SshCaKeyId'"));

                // From here on a revocation has a time, and the newest of a key is what its KRL is dated by.
                await ExecAsync(app, $"UPDATE \"SshCertificates\" SET \"IsRevoked\" = true, \"RevokedAt\" = '2026-10-08T09:30:00Z' WHERE \"Id\" = '{live}';");
                Assert.Equal("2026-10-08T09:30:00", await TextAsync(app,
                    $"SELECT to_char(max(\"RevokedAt\") AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') FROM \"SshCertificates\" WHERE \"SshCaKeyId\" = '{key}' AND \"IsRevoked\""));
                Assert.Equal(3, await ScalarAsync(app, $"SELECT count(*) FROM \"SshCertificates\" WHERE \"SshCaKeyId\" = '{key}' AND \"IsRevoked\""));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// The <c>SshCaKeyReviewBy</c> column and its backfill, seeded at the stage before it. Every
        /// existing key gets a review date counted from when it was created: two years for a key
        /// that signs user certificates, alone or with host certificates, and five for a host-only
        /// key. A key whose date is then already past, and a disabled key, get theirs all the same
        /// and are otherwise untouched: no other column of a key changes, and no signing profile,
        /// certificate profile, request profile or certificate row is edited, here or by any later
        /// migration, beyond the certificate type <c>SshProfileCertificateType</c> adds to a profile.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_ca_key_review_date_is_set_from_each_key_s_creation_and_no_profile_or_other_column_changes()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SshCertificateRevokedAt);
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'SshCaKeys' AND column_name = 'ReviewBy'"));

                var userKey = Guid.NewGuid();
                var bothKey = Guid.NewGuid();
                var hostKey = Guid.NewGuid();
                var oldKey = Guid.NewGuid();
                var disabledKey = Guid.NewGuid();
                var leapKey = Guid.NewGuid();
                var signingProfile = Guid.NewGuid();
                var certProfile = Guid.NewGuid();
                var requestProfile = Guid.NewGuid();
                var certificate = Guid.NewGuid();
                var sql = new System.Text.StringBuilder();
                void Key(Guid id, string name, bool user, bool host, int hours, bool enabled, string createdAt)
                {
                    var ca = Guid.NewGuid();
                    sql.Append("INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                        + $"VALUES ('{ca}','{name}','{name.ToLowerInvariant().Replace(' ', '-')}',false,'SSH',{(enabled ? "true" : "false")},'Software',true,NULL,false); "
                        + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"KeyStorage\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"AllowOwnUsername\",\"IsEnabled\",\"CreatedAt\") "
                        + $"VALUES ('{id}','{name}','ed25519','ssh-ed25519 AAAA','Signer','{ca}',{(user ? "true" : "false")},{(host ? "true" : "false")},{hours},true,{(enabled ? "true" : "false")},'{createdAt}'); ");
                }
                Key(userKey, "Users SSH", user: true, host: false, 720, enabled: true, "2026-03-01T08:15:30.123456Z");
                Key(bothKey, "Both SSH", user: true, host: true, 720, enabled: true, "2026-03-01T08:15:30Z");
                Key(hostKey, "Hosts SSH", user: false, host: true, 8760, enabled: true, "2026-03-01T08:15:30Z");
                Key(oldKey, "Old SSH", user: true, host: false, 24, enabled: true, "2021-06-30T23:30:00Z");
                Key(disabledKey, "Disabled SSH", user: true, host: false, 24, enabled: false, "2025-01-01T00:00:00Z");
                Key(leapKey, "Leap SSH", user: true, host: false, 24, enabled: true, "2024-02-29T23:30:00Z");
                sql.Append("INSERT INTO \"SshSigningProfiles\" (\"Id\",\"Name\",\"SshCaKeyId\",\"MaxValidityHours\",\"AllowUserCerts\",\"AllowHostCerts\",\"SourceAddressRestrictions\",\"DefaultExtensions\",\"CreatedAt\") "
                    + $"VALUES ('{signingProfile}','Users SSH - User Signing','{userKey}',24,true,false,'[]','[\"permit-pty\",\"permit-agent-forwarding\",\"permit-port-forwarding\"]','2026-03-01T08:15:30Z'); "
                    + "INSERT INTO \"SshCertProfiles\" (\"Id\",\"Name\",\"AllowedPrincipalPatterns\",\"MaxPrincipals\",\"AllowedExtensions\",\"RequiredExtensions\",\"MaxValidityHours\",\"CreatedAt\") "
                    + $"VALUES ('{certProfile}','SSH User Cert - Standard','[\"^[a-z_][a-z0-9_-]{{0,31}}$\"]',5,"
                    + "'[\"permit-pty\",\"permit-agent-forwarding\",\"permit-port-forwarding\",\"permit-X11-forwarding\",\"permit-user-rc\"]','[]',24,'2026-03-01T08:15:30Z'); "
                    + "INSERT INTO \"SshRequestProfiles\" (\"Id\",\"Name\",\"AllowedSshSigningProfileIds\",\"AllowedSshCertProfileIds\",\"RequireApproval\",\"MaxValidityHours\",\"CreatedAt\") "
                    + $"VALUES ('{requestProfile}','SSH User Request - Default','[]','[\"{certProfile}\"]',false,24,'2026-03-01T08:15:30Z'); "
                    + "INSERT INTO \"SshCertificates\" (\"Id\",\"SshCaKeyId\",\"CertificateType\",\"KeyId\",\"SerialNumber\",\"Principals\",\"ValidAfter\",\"ValidBefore\",\"PublicKey\",\"SignedCertificate\",\"IsRevoked\",\"CreatedAt\") "
                    + $"VALUES ('{certificate}','{oldKey}','user','alice',1,'[\"alice\"]',now(),now() + interval '1 day','ssh-ed25519 AAAA','ssh-ed25519-cert-v01@openssh.com AAAA',false,now());");
                await ExecAsync(app, sql.ToString());

                const string everyOldKeyColumn = "\"Id\"::text || '|' || \"Name\" || '|' || \"KeyType\" || '|' || coalesce(\"KeySize\"::text,'-') || '|' || \"PublicKey\" || '|' || "
                    + "coalesce(\"PrivateKeyPath\",'-') || '|' || \"KeyStorage\" || '|' || \"CertificateAuthorityId\"::text || '|' || \"IsUserCa\"::text || '|' || \"IsHostCa\"::text || '|' || "
                    + "\"MaxValidityHours\"::text || '|' || \"AllowOwnUsername\"::text || '|' || \"IsEnabled\"::text || '|' || to_char(\"CreatedAt\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US')";
                async Task<string> Keys() => await TextAsync(app, $"SELECT string_agg({everyOldKeyColumn}, E'\\n' ORDER BY \"Id\") FROM \"SshCaKeys\"");
                // Every column but the profile type, which SshProfileCertificateType adds later and sets on the profiles a new install seeds.
                async Task<string> Rows(string table) => await TextAsync(app,
                    $"SELECT string_agg((to_jsonb(t) - 'CertificateType')::text, E'\\n' ORDER BY t.\"Id\") FROM \"{table}\" t");
                var keysBefore = await Keys();
                var signingBefore = await Rows("SshSigningProfiles");
                var certProfilesBefore = await Rows("SshCertProfiles");
                var requestProfilesBefore = await Rows("SshRequestProfiles");
                var certificatesBefore = await Rows("SshCertificates");

                await MigrateThroughAsync(app, SshCaKeyReviewBy);

                Assert.Equal("YES", await TextAsync(app,
                    "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'SshCaKeys' AND column_name = 'ReviewBy'"));
                Assert.Equal("timestamp with time zone", await TextAsync(app,
                    "SELECT data_type FROM information_schema.columns WHERE table_name = 'SshCaKeys' AND column_name = 'ReviewBy'"));
                async Task<string> ReviewBy(Guid key) => await TextAsync(app,
                    $"SELECT to_char(\"ReviewBy\" AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') FROM \"SshCaKeys\" WHERE \"Id\" = '{key}'");
                Assert.Equal("2028-03-01T08:15:30.123456", await ReviewBy(userKey));
                Assert.Equal("2028-03-01T08:15:30.000000", await ReviewBy(bothKey));
                Assert.Equal("2031-03-01T08:15:30.000000", await ReviewBy(hostKey));
                Assert.Equal("2023-06-30T23:30:00.000000", await ReviewBy(oldKey));
                Assert.Equal("2027-01-01T00:00:00.000000", await ReviewBy(disabledKey));
                Assert.Equal("2026-02-28T23:30:00.000000", await ReviewBy(leapKey));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"SshCaKeys\" WHERE \"ReviewBy\" IS NULL"));

                // The same rule as a key created from now on is given.
                Assert.Equal(new DateTime(2028, 3, 1, 8, 15, 30, DateTimeKind.Utc),
                    ModularCA.Shared.Utils.SshCaKeyDefaults.ReviewBy(new DateTime(2026, 3, 1, 8, 15, 30, DateTimeKind.Utc), isUserCa: true, isHostCa: true));
                Assert.Equal(new DateTime(2031, 3, 1, 8, 15, 30, DateTimeKind.Utc),
                    ModularCA.Shared.Utils.SshCaKeyDefaults.ReviewBy(new DateTime(2026, 3, 1, 8, 15, 30, DateTimeKind.Utc), isUserCa: false, isHostCa: true));
                Assert.Equal(new DateTime(2026, 2, 28, 23, 30, 0, DateTimeKind.Utc),
                    ModularCA.Shared.Utils.SshCaKeyDefaults.ReviewBy(new DateTime(2024, 2, 29, 23, 30, 0, DateTimeKind.Utc), isUserCa: true, isHostCa: false));

                // A key long past its date is as enabled as it was, and its certificate as live.
                Assert.Equal(keysBefore, await Keys());
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"SshCaKeys\" WHERE \"Id\" = '{oldKey}' AND \"IsEnabled\" AND \"ReviewBy\" < now()"));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"SshCertificates\" WHERE \"Id\" = '{certificate}' AND NOT \"IsRevoked\""));

                await MigrateToLatestAsync(app, "application");

                // No migration edits what a profile allows: the profiles of an existing install stay as seeded before,
                // and gain only the certificate type their seeded names stand for.
                Assert.Equal(keysBefore, await Keys());
                Assert.Equal(signingBefore, await Rows("SshSigningProfiles"));
                Assert.Equal(certProfilesBefore, await Rows("SshCertProfiles"));
                Assert.Equal(requestProfilesBefore, await Rows("SshRequestProfiles"));
                Assert.Equal(certificatesBefore, await Rows("SshCertificates"));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertProfiles\""));

                // The column takes a date and takes none.
                await ExecAsync(app, $"UPDATE \"SshCaKeys\" SET \"ReviewBy\" = '2030-01-01T00:00:00Z' WHERE \"Id\" = '{userKey}'; UPDATE \"SshCaKeys\" SET \"ReviewBy\" = NULL WHERE \"Id\" = '{hostKey}';");
                Assert.Equal("2030-01-01T00:00:00.000000", await ReviewBy(userKey));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshCaKeys\" WHERE \"ReviewBy\" IS NULL"));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }
    }

    /// <summary>The migrations that seed or change profiles and accounts, and what the upgrade check reports about them.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Three)]
    public sealed class Profiles
    {
        /// <summary>
        /// The <c>SshProfileCertificateType</c> columns and their backfill, seeded at the stage before
        /// them. The three certificate profiles and two request profiles a new install seeds get
        /// their type, found by their exact names: <c>user</c> for the user profiles, <c>host</c> for
        /// the host profiles. Every other profile stays without one, a name that only resembles a
        /// seeded one and a seeded name in another letter case included, and no other column of any
        /// profile changes.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_ssh_profile_certificate_type_is_set_on_the_seeded_names_only_and_every_other_profile_stays_without_one()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            const string typesOf = "SELECT string_agg(\"Name\"::text || '=' || coalesce(\"CertificateType\", 'none'), E'\\n' ORDER BY \"Name\"::text COLLATE \"C\") FROM \"{0}\"";
            const string columnCount = "SELECT count(*) FROM information_schema.columns WHERE table_name = '{0}' AND column_name = 'CertificateType'";

            static string Seed(string[] certProfiles, string[] requestProfiles)
            {
                var sql = new System.Text.StringBuilder();
                foreach (var name in certProfiles)
                    sql.Append("INSERT INTO \"SshCertProfiles\" (\"Id\",\"Name\",\"AllowedPrincipalPatterns\",\"MaxPrincipals\",\"AllowedExtensions\",\"RequiredExtensions\",\"MaxValidityHours\",\"CreatedAt\") "
                        + $"VALUES ('{Guid.NewGuid()}','{name}','[]',5,'[\"permit-pty\"]','[]',24,'2026-03-01T08:15:30Z'); ");
                foreach (var name in requestProfiles)
                    sql.Append("INSERT INTO \"SshRequestProfiles\" (\"Id\",\"Name\",\"AllowedSshSigningProfileIds\",\"AllowedSshCertProfileIds\",\"RequireApproval\",\"MaxValidityHours\",\"CreatedAt\") "
                        + $"VALUES ('{Guid.NewGuid()}','{name}','[]','[]',false,24,'2026-03-01T08:15:30Z'); ");
                return sql.ToString();
            }

            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, SshCaKeyReviewBy);
                Assert.Equal(0, await ScalarAsync(app, string.Format(columnCount, "SshCertProfiles")));
                Assert.Equal(0, await ScalarAsync(app, string.Format(columnCount, "SshRequestProfiles")));

                await ExecAsync(app, Seed(
                    ["SSH User Cert - Standard", "SSH User Cert - Forwarding", "SSH Host Cert - Standard", "Ops users", "SSH User Cert - Standard 2", "SSH Host Cert"],
                    ["SSH User Request - Default", "SSH Host Request - Default", "Developers", "SSH Host Request - Default (copy)"]));
                async Task<string> Rows(string table) => await TextAsync(app,
                    $"SELECT string_agg((to_jsonb(t) - 'CertificateType')::text, E'\\n' ORDER BY t.\"Id\") FROM \"{table}\" t");
                var certProfilesBefore = await Rows("SshCertProfiles");
                var requestProfilesBefore = await Rows("SshRequestProfiles");

                await MigrateThroughAsync(app, SshProfileCertificateType);

                foreach (var table in new[] { "SshCertProfiles", "SshRequestProfiles" })
                {
                    Assert.Equal("YES", await TextAsync(app, $"SELECT is_nullable FROM information_schema.columns WHERE table_name = '{table}' AND column_name = 'CertificateType'"));
                    Assert.Equal("character varying", await TextAsync(app, $"SELECT data_type FROM information_schema.columns WHERE table_name = '{table}' AND column_name = 'CertificateType'"));
                    Assert.Equal(10, await ScalarAsync(app, $"SELECT character_maximum_length FROM information_schema.columns WHERE table_name = '{table}' AND column_name = 'CertificateType'"));
                }

                Assert.Equal(
                    "Ops users=none\nSSH Host Cert=none\nSSH Host Cert - Standard=host\nSSH User Cert - Forwarding=user\nSSH User Cert - Standard=user\nSSH User Cert - Standard 2=none",
                    await TextAsync(app, string.Format(typesOf, "SshCertProfiles")));
                Assert.Equal(
                    "Developers=none\nSSH Host Request - Default=host\nSSH Host Request - Default (copy)=none\nSSH User Request - Default=user",
                    await TextAsync(app, string.Format(typesOf, "SshRequestProfiles")));

                // Nothing else about a profile changed, here or in any later migration.
                Assert.Equal(certProfilesBefore, await Rows("SshCertProfiles"));
                Assert.Equal(requestProfilesBefore, await Rows("SshRequestProfiles"));
                await MigrateToLatestAsync(app, "application");
                Assert.Equal(certProfilesBefore, await Rows("SshCertProfiles"));
                Assert.Equal(requestProfilesBefore, await Rows("SshRequestProfiles"));
                Assert.Equal(3, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertProfiles\" WHERE \"CertificateType\" IS NOT NULL"));
                Assert.Equal(2, await ScalarAsync(app, "SELECT count(*) FROM \"SshRequestProfiles\" WHERE \"CertificateType\" IS NOT NULL"));

                // The column takes either type and takes none.
                await ExecAsync(app, "UPDATE \"SshCertProfiles\" SET \"CertificateType\" = 'host' WHERE \"Name\" = 'Ops users'; "
                    + "UPDATE \"SshRequestProfiles\" SET \"CertificateType\" = NULL WHERE \"Name\" = 'SSH User Request - Default';");
                Assert.Equal(4, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertProfiles\" WHERE \"CertificateType\" IS NOT NULL"));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SshRequestProfiles\" WHERE \"CertificateType\" IS NOT NULL"));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }

            // The names are matched exactly: a seeded name in another letter case is another profile, and gets no type.
            var otherCase = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, otherCase);
            try
            {
                await using var app = CreateApp(WithDatabase(server, otherCase));
                await MigrateThroughAsync(app, SshCaKeyReviewBy);
                await ExecAsync(app, Seed(
                    ["ssh user cert - standard", "SSH USER CERT - FORWARDING", "Ssh Host Cert - Standard"],
                    ["ssh user request - default", "SSH HOST REQUEST - DEFAULT"]));

                await MigrateToLatestAsync(app, "application");

                Assert.Equal(3, await ScalarAsync(app, "SELECT count(*) FROM \"SshCertProfiles\" WHERE \"CertificateType\" IS NULL"));
                Assert.Equal(2, await ScalarAsync(app, "SELECT count(*) FROM \"SshRequestProfiles\" WHERE \"CertificateType\" IS NULL"));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, otherCase);
            }
        }

        /// <summary>
        /// The <c>StandardCertProfiles</c> migration on an install that predates the profiles: each
        /// is added as <see cref="ModularCA.Shared.Utils.StandardCertProfiles"/> defines it, except
        /// one whose name the install already uses in any letter case; each added profile is linked
        /// to the signing profiles the main profile is linked to; and a seeded request profile gets
        /// its default only where it has neither a default nor an allowed list. Nothing else of any
        /// profile changes, and an empty database is left empty for bootstrap.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_standard_certificate_profiles_are_added_to_an_install_that_predates_them_and_nothing_is_overwritten()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            Guid main = Guid.NewGuid(), webTls = Guid.NewGuid(), ownCodeSigning = Guid.NewGuid(), linked = Guid.NewGuid(), unlinked = Guid.NewGuid();

            string CertProfile(Guid id, string name) =>
                "INSERT INTO \"CertProfiles\" (\"Id\",\"Name\",\"Description\",\"IsCaProfile\",\"KeyUsages\",\"ExtendedKeyUsages\",\"AllowedKeyAlgorithms\",\"AllowedKeySizes\","
                + "\"AllowedSignatureAlgorithms\",\"CreatedAt\",\"Revision\",\"UpdatedAt\",\"CanBeDeleted\",\"ProfileHash\",\"CtEnabled\",\"AllowWildcard\",\"InheritanceEnabled\") "
                + $"VALUES ('{id}','{name}','',false,'[]','[]','[]','[]','[]','2026-03-01T08:15:30Z',0,'2026-03-01T08:15:30Z',true,'',false,false,false); ";
            string SigningProfile(Guid id, string name) =>
                "INSERT INTO \"SigningProfiles\" (\"Id\",\"Name\",\"Description\",\"AllowedAlgorithms\",\"AllowedEKUs\",\"CreatedAt\",\"UpdatedAt\",\"Revision\","
                + "\"ExtendedKeyUsageCritical\",\"InheritanceEnabled\",\"InhibitAnyPolicy\",\"IsDefault\") "
                + $"VALUES ('{id}','{name}','','[]','[]','2026-03-01T08:15:30Z','2026-03-01T08:15:30Z',0,false,false,false,false); ";
            string RequestProfile(string name, string defaultId = "NULL", string allowed = "[]") =>
                "INSERT INTO \"RequestProfiles\" (\"Id\",\"Name\",\"SubjectDnRules\",\"SanRules\",\"AllowedCertProfileIds\",\"DefaultCertProfileId\",\"RequireApproval\","
                + "\"RequiredApprovalCount\",\"CreatedAt\",\"UpdatedAt\",\"InheritanceEnabled\") "
                + $"VALUES ('{Guid.NewGuid()}','{name}','[]','{{}}','{allowed}',{defaultId},false,1,'2026-03-01T08:15:30Z','2026-03-01T08:15:30Z',false); ";

            const string defaults = "SELECT string_agg(r.\"Name\"::text || '=' || coalesce(c.\"Name\"::text, 'none'), E'\\n' ORDER BY r.\"Name\"::text COLLATE \"C\") "
                + "FROM \"RequestProfiles\" r LEFT JOIN \"CertProfiles\" c ON c.\"Id\" = r.\"DefaultCertProfileId\"";

            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, CaInfrastructureCertProfiles);
                await ExecAsync(app,
                    CertProfile(main, "Main Certificate Profile") + CertProfile(webTls, "Web TLS Certificate Profile") + CertProfile(ownCodeSigning, "code signing")
                    + SigningProfile(linked, "Issuing Signing Profile") + SigningProfile(unlinked, "Other Signing Profile")
                    + $"INSERT INTO \"AllowedCertProfileSigningProfiles\" (\"Id\",\"CertProfileId\",\"SigningProfileId\") VALUES ('{Guid.NewGuid()}','{main}','{linked}'); "
                    + RequestProfile("Web Server (ACME)") + RequestProfile("Web TLS (Internal)")
                    + RequestProfile("Enterprise Server (EST)", $"'{main}'")
                    + RequestProfile("MDM Device (SCEP)", allowed: $"[\"{main}\"]")
                    + RequestProfile("Enterprise User (CMP)") + RequestProfile("Code Signing") + RequestProfile("Custom"));
                async Task<string> Untouched(string strip = "") => await TextAsync(app,
                    $"SELECT string_agg((to_jsonb(t){strip})::text, E'\\n' ORDER BY t.\"Id\") FROM \"CertProfiles\" t WHERE t.\"Id\" IN "
                    + $"('{main}','{webTls}','{ownCodeSigning}')")
                    + await TextAsync(app, "SELECT string_agg((to_jsonb(t) - 'DefaultCertProfileId' - 'UpdatedAt')::text, E'\\n' ORDER BY t.\"Id\") FROM \"RequestProfiles\" t");
                var before = await Untouched();
                // ProfileExpiryWarnings (0.4.3) adds the expiry warning columns and sets the Web TLS profile to never warn;
                // TlsServerAndClientAndDefaultValidity (0.4.7) adds the default validity column, empty.
                const string expiryColumns = " - 'ExpiryWarningPercent' - 'ExpiryWarningMaxWindow' - 'ExpiryAlertPercent' - 'ExpiryAlertMaxWindow'"
                    + " - 'ExpiryNeverWarn' - 'ExpiryWarningOverridesParent' - 'UpdatedAt' - 'ValidityPeriodDefault'";
                var beforeExpiry = await Untouched(expiryColumns);

                await MigrateThroughAsync(app, StandardCertProfilesMigration);

                // A request records its request profile from here on; nothing already stored names one.
                Assert.Equal("YES", await TextAsync(app, "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'CertificateRequests' AND column_name = 'RequestProfileId'"));

                // The install's own "code signing" stands; the three other profiles are added as defined.
                Assert.Equal("Device Client\nMain Certificate Profile\nTLS Server\nUser Authentication and Email\nWeb TLS Certificate Profile\ncode signing",
                    await TextAsync(app, "SELECT string_agg(\"Name\"::text, E'\\n' ORDER BY \"Name\"::text COLLATE \"C\") FROM \"CertProfiles\""));
                // TLS Server and Client came later, with its own migration.
                foreach (var standard in ModularCA.Shared.Utils.StandardCertProfiles.All.Where(p => p.Name != ModularCA.Shared.Utils.StandardCertProfiles.CodeSigning
                             && p.Name != ModularCA.Shared.Utils.StandardCertProfiles.TlsServerAndClient))
                {
                    var row = System.Text.Json.JsonDocument.Parse(await TextAsync(app, $"SELECT to_jsonb(t)::text FROM \"CertProfiles\" t WHERE t.\"Name\" = '{standard.Name}'")).RootElement;
                    Assert.Equal(standard.Description, row.GetProperty("Description").GetString());
                    Assert.Equal(standard.KeyUsages, System.Text.Json.JsonSerializer.Deserialize<string[]>(row.GetProperty("KeyUsages").GetString()!));
                    Assert.Equal(standard.ExtendedKeyUsageOids, System.Text.Json.JsonSerializer.Deserialize<string[]>(row.GetProperty("ExtendedKeyUsages").GetString()!));
                    Assert.Equal(ModularCA.Shared.Utils.StandardCertProfiles.ValidityPeriodMin, row.GetProperty("ValidityPeriodMin").GetString());
                    Assert.Equal(standard.ValidityPeriodMax, row.GetProperty("ValidityPeriodMax").GetString());
                    Assert.False(row.GetProperty("IsCaProfile").GetBoolean());
                    Assert.True(row.GetProperty("CanBeDeleted").GetBoolean());
                    Assert.Equal(System.Text.Json.JsonValueKind.Null, row.GetProperty("SpaceId").ValueKind);
                    Assert.Equal(System.Text.Json.JsonValueKind.Null, row.GetProperty("CertificateAuthorityId").ValueKind);
                }

                // Linked where the main profile is linked, and nowhere else.
                Assert.Equal(4, await ScalarAsync(app, $"SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\" WHERE \"SigningProfileId\" = '{linked}'"));
                Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\" WHERE \"SigningProfileId\" = '{unlinked}'"));
                Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\" WHERE \"CertProfileId\" = '{ownCodeSigning}'"));

                // A default only where the profile had neither a default nor an allowed list, and only from an added profile.
                Assert.Equal(
                    "Code Signing=none\nCustom=none\nEnterprise Server (EST)=Main Certificate Profile\nEnterprise User (CMP)=User Authentication and Email\n"
                    + "MDM Device (SCEP)=none\nWeb Server (ACME)=TLS Server\nWeb TLS (Internal)=Web TLS Certificate Profile",
                    await TextAsync(app, defaults));
                Assert.Equal(before, await Untouched());

                await MigrateToLatestAsync(app, "application");
                Assert.Equal(beforeExpiry, await Untouched(expiryColumns));
                // TlsServerAndClientAndDefaultValidity adds TLS Server and Client beside the TLS Server added here.
                Assert.Equal(7, await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\""));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }

            // An empty database stays empty: bootstrap seeds the profiles itself.
            var empty = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, empty);
            try
            {
                await using var app = CreateApp(WithDatabase(server, empty));
                await MigrateToLatestAsync(app, "application");
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\""));
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"RequestProfiles\""));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, empty);
            }
        }

        /// <summary>
        /// The <c>ProfileExpiryWarnings</c> backfill: every existing end-entity certificate gets its
        /// warning at 30 % and its alert at 10 % of its lifetime left, every CA certificate 30 and 7
        /// days before it expires (never before it became valid), as <see cref="ModularCA.Shared.Utils.ExpiryWarningRule"/>
        /// computes them with no profile settings; the instance's Web TLS certificate profile is set to
        /// never warn and its certificates warn at their expiry; every other profile keeps the
        /// defaults; and the stored value of the retired <c>ComplianceScan.ExpiringWithinDays</c>
        /// setting is removed while the others stay.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_expiry_warning_backfill_gives_leaves_30_and_10_percent_cas_30_and_7_days_and_the_web_tls_profile_never_warns()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            Guid main = Guid.NewGuid(), webTls = Guid.NewGuid();
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, CertificateRetireAndDismiss);

                string CertProfile(Guid id, string name) =>
                    "INSERT INTO \"CertProfiles\" (\"Id\",\"Name\",\"Description\",\"IsCaProfile\",\"KeyUsages\",\"ExtendedKeyUsages\",\"AllowedKeyAlgorithms\",\"AllowedKeySizes\","
                    + "\"AllowedSignatureAlgorithms\",\"CreatedAt\",\"Revision\",\"UpdatedAt\",\"CanBeDeleted\",\"ProfileHash\",\"CtEnabled\",\"AllowWildcard\",\"InheritanceEnabled\") "
                    + $"VALUES ('{id}','{name}','',false,'[]','[]','[]','[]','[]','2026-03-01T08:15:30Z',0,'2026-03-01T08:15:30Z',true,'',false,false,false); ";
                string Cert(string serial, string notBefore, string notAfter, bool isCa, Guid? profile) =>
                    "INSERT INTO \"Certificates\" (\"CertificateId\",\"SerialNumber\",\"Pem\",\"SubjectDN\",\"Issuer\",\"SubjectAlternativeNamesJson\",\"KeyUsagesJson\","
                    + "\"ExtendedKeyUsagesJson\",\"NotBefore\",\"NotAfter\",\"IsCA\",\"IsReissued\",\"Revoked\",\"CreatedAt\",\"CertProfileId\") "
                    + $"VALUES ('{Guid.NewGuid()}','{serial}','','CN={serial}','CN=Upgrade CA','[]','[]','[]','{notBefore}','{notAfter}',{(isCa ? "true" : "false")},false,false,"
                    + $"'2026-03-01T08:15:30Z',{(profile is Guid p ? $"'{p}'" : "NULL")}); ";
                string Setting(string key, string json) =>
                    "INSERT INTO \"Settings\" (\"Key\",\"ValueJson\",\"Version\",\"Revision\",\"UpdatedAt\",\"ActorName\",\"Source\") "
                    + $"VALUES ('{key}','{json}',1,1,'2026-10-01T00:00:00Z','system','import'); ";

                await ExecAsync(app,
                    CertProfile(main, "Main Certificate Profile") + CertProfile(webTls, "Web TLS Certificate Profile")
                    + Cert("leaf-90d", "2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", false, main)
                    + Cert("leaf-10h", "2026-01-01T00:00:00Z", "2026-01-01T10:00:00Z", false, null)
                    + Cert("leaf-backwards", "2026-02-01T00:00:00Z", "2026-01-01T00:00:00Z", false, null)
                    + Cert("ca-10y", "2020-01-01T00:00:00Z", "2030-01-01T00:00:00Z", true, null)
                    + Cert("ca-3d", "2026-01-01T00:00:00Z", "2026-01-04T00:00:00Z", true, null)
                    + Cert("console-tls", "2026-01-01T00:00:00Z", "2027-02-02T00:00:00Z", false, webTls)
                    + Setting("ComplianceScan_ExpiringWithinDays", "30") + Setting("ComplianceScan_WarnOverValidityDays", "825"));

                await MigrateThroughAsync(app, ProfileExpiryWarnings);

                async Task<string> Instants(string serial) => await TextAsync(app,
                    "SELECT to_char(\"ExpiryWarningAt\" AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' / ' || to_char(\"ExpiryAlertAt\" AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') "
                    + $"FROM \"Certificates\" WHERE \"SerialNumber\" = '{serial}'");
                // 90 days: 27 and 9 days before 1 April.
                Assert.Equal("2026-03-05 00:00:00 / 2026-03-23 00:00:00", await Instants("leaf-90d"));
                // 10 hours: 3 hours and 1 hour before.
                Assert.Equal("2026-01-01 07:00:00 / 2026-01-01 09:00:00", await Instants("leaf-10h"));
                Assert.Equal("2026-01-01 00:00:00 / 2026-01-01 00:00:00", await Instants("leaf-backwards"));
                Assert.Equal("2029-12-02 00:00:00 / 2029-12-25 00:00:00", await Instants("ca-10y"));
                Assert.Equal("2026-01-01 00:00:00 / 2026-01-01 00:00:00", await Instants("ca-3d"));
                Assert.Equal("2027-02-02 00:00:00 / 2027-02-02 00:00:00", await Instants("console-tls"));

                // The rule gives the same instants, to the microsecond.
                foreach (var serial in new[] { "leaf-90d", "leaf-10h", "ca-10y" })
                {
                    // Only the columns the rule reads: the schema here is at the migration under
                    // test, and the entity has gained columns since.
                    var row = await app.Certificates.AsNoTracking().Where(c => c.SerialNumber == serial)
                        .Select(c => new { c.NotBefore, c.NotAfter, c.IsCA, c.ExpiryWarningAt, c.ExpiryAlertAt }).SingleAsync();
                    var (warningAt, alertAt) = ModularCA.Shared.Utils.ExpiryWarningRule.Compute(row.NotBefore, row.NotAfter, row.IsCA, null);
                    Assert.True(Math.Abs((warningAt - row.ExpiryWarningAt).TotalMilliseconds) < 1, serial);
                    Assert.True(Math.Abs((alertAt - row.ExpiryAlertAt).TotalMilliseconds) < 1, serial);
                }

                Assert.Equal("Web TLS Certificate Profile", await TextAsync(app,
                    "SELECT string_agg(\"Name\"::text, ',' ORDER BY \"Name\"::text) FROM \"CertProfiles\" WHERE \"ExpiryNeverWarn\""));
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM \"CertProfiles\" WHERE \"ExpiryWarningPercent\" IS NOT NULL OR \"ExpiryAlertPercent\" IS NOT NULL "
                    + "OR \"ExpiryWarningMaxWindow\" IS NOT NULL OR \"ExpiryAlertMaxWindow\" IS NOT NULL OR \"ExpiryWarningOverridesParent\""));
                Assert.Equal("ComplianceScan_WarnOverValidityDays", await TextAsync(app, "SELECT string_agg(\"Key\"::text, ',') FROM \"Settings\""));

                await MigrateToLatestAsync(app, "application");
                Assert.Equal("2026-03-05 00:00:00 / 2026-03-23 00:00:00", await Instants("leaf-90d"));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// <c>UserPasswordSource</c> gives every existing account, the bootstrap administrator
        /// included, the password source <c>Inherit</c>, so every account signs in by the instance LDAP
        /// setting exactly as before; a row inserted without the column later gets it too.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Every_existing_account_gets_the_password_source_inherit()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            Guid admin = Guid.NewGuid(), operatorUser = Guid.NewGuid(), later = Guid.NewGuid();
            string User(Guid id, string name) =>
                "INSERT INTO \"Users\" (\"Id\",\"Username\",\"Email\",\"PasswordHash\",\"PasswordNeverExpires\",\"PasswordChangeOnNextLogon\",\"FirstName\","
                + "\"LastName\",\"IsActive\",\"IsServiceIdentity\",\"IsLocked\",\"FailedLoginAttempts\",\"CreatedAt\",\"SecurityStamp\",\"IsDeleted\") "
                + $"VALUES ('{id}','{name}','{name}@acme.example','not-a-hash',false,false,'','',true,false,false,0,now(),'stamp',false); ";
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, ProfileExpiryWarnings);
                await ExecAsync(app, User(admin, "superadmin") + User(operatorUser, "operator"));

                await MigrateThroughAsync(app, UserPasswordSource);

                Assert.Equal("operator=Inherit,superadmin=Inherit", await TextAsync(app,
                    "SELECT string_agg(\"Username\"::text || '=' || \"PasswordSource\", ',' ORDER BY \"Username\"::text COLLATE \"C\") FROM \"Users\""));
                await ExecAsync(app, User(later, "later"));
                Assert.Equal("Inherit", await TextAsync(app, $"SELECT \"PasswordSource\" FROM \"Users\" WHERE \"Id\" = '{later}'"));
                await using (var older = CreateAppBeforeSessionsNotValidBefore(WithDatabase(server, appName)))
                    Assert.Equal(ModularCA.Shared.Enums.PasswordSource.Inherit,
                        (await older.Users.AsNoTracking().SingleAsync(u => u.Id == admin)).PasswordSource);

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// <c>OperatorRoleUsesProfiles</c> gives <c>profile.use</c> to the built-in Operator role
        /// and to every group made from the Operator template, once each, and to nothing else: not
        /// a custom role, not another built-in role, not another template's group, not a group
        /// that already holds it. A grant naming one profile does not count as holding it.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_operator_role_and_the_groups_made_from_it_gain_profile_use_once()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, "DropUnreadSettingColumns");

                RoleEntity Role(string name, bool builtIn, params string[] caps)
                {
                    var role = new RoleEntity { Name = name, Description = name, IsBuiltIn = builtIn };
                    app.Roles.Add(role);
                    foreach (var cap in caps)
                        app.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = cap });
                    return role;
                }
                CaGroupEntity Group(string name, string? template, params (string Capability, string? ResourceType)[] grants)
                {
                    var group = new CaGroupEntity { Name = name, DisplayName = name, TemplateName = template };
                    app.CaGroups.Add(group);
                    foreach (var (capability, resourceType) in grants)
                        app.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability, ResourceType = resourceType });
                    return group;
                }
                var builtInOperator = Role("Operator", true, "cert.revoke", "profile.view");
                var builtInAuditor = Role("Auditor", true, "cert.view");
                var customOperator = Role("Operations", false, "cert.revoke");
                var plainGroup = Group("ca-operator", "Operator", ("cert.revoke", null));
                var alreadyGroup = Group("space-operator", "Operator", ("profile.use", null));
                var namedGroup = Group("named-operator", "Operator", ("profile.use", "SigningProfile"));
                var auditorGroup = Group("ca-auditor", "Auditor", ("cert.view", null));
                var customGroup = Group("custom", null, ("cert.revoke", null));
                await app.SaveChangesAsync();

                await MigrateThroughAsync(app, "OperatorRoleUsesProfiles");

                Task<long> RoleHas(RoleEntity role) => ScalarAsync(app,
                    $"SELECT count(*) FROM \"RoleCapabilities\" WHERE \"RoleId\" = '{role.Id}' AND \"Capability\" = 'profile.use' AND \"ResourceType\" IS NULL");
                Task<long> GroupHas(CaGroupEntity group) => ScalarAsync(app,
                    $"SELECT count(*) FROM \"CapabilityGrants\" WHERE \"GroupId\" = '{group.Id}' AND \"Capability\" = 'profile.use' AND \"ResourceType\" IS NULL");
                Assert.Equal(1, await RoleHas(builtInOperator));
                Assert.Equal(0, await RoleHas(builtInAuditor));
                Assert.Equal(0, await RoleHas(customOperator));
                Assert.Equal(1, await GroupHas(plainGroup));
                Assert.Equal(1, await GroupHas(alreadyGroup));
                Assert.Equal(1, await GroupHas(namedGroup));
                Assert.Equal(0, await GroupHas(auditorGroup));
                Assert.Equal(0, await GroupHas(customGroup));
                // The grant naming a profile type is still there beside the new one.
                Assert.Equal(2, await ScalarAsync(app,
                    $"SELECT count(*) FROM \"CapabilityGrants\" WHERE \"GroupId\" = '{namedGroup.Id}' AND \"Capability\" = 'profile.use'"));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// <c>OperatorApprovesWithoutManaging</c>: a <c>cert.approve</c> no unrestricted
        /// <c>cert.revoke</c> stands beside (in the same role, group, or user grant scope) is
        /// deleted, with the badge source naming it, since it approved nothing before and would
        /// approve requests now; then <c>cert.approve</c> is added beside every
        /// unrestricted <c>cert.revoke</c> and <c>ca.approve</c> beside every unrestricted
        /// <c>ca.manage</c>, on roles, group grants and user grants at the same scope, and an access
        /// badge that kept such a user grant keeps the new one; then <c>ca.manage</c> leaves the
        /// built-in Operator role and every group made from the Operator template, custom ones
        /// included, and the role says what it does now. A limited row is left alone. A second run
        /// changes nothing, and Down gives <c>ca.manage</c> back and removes every <c>ca.approve</c>.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Operators_approve_without_managing_and_every_holder_keeps_what_it_could_do()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, "EnrollmentCredentialTargets");

                RoleEntity Role(string name, bool builtIn, params (string Capability, string? ResourceType)[] caps)
                {
                    var role = new RoleEntity { Name = name, Description = name, IsBuiltIn = builtIn };
                    app.Roles.Add(role);
                    foreach (var (capability, resourceType) in caps)
                        app.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = capability, ResourceType = resourceType });
                    return role;
                }
                CaGroupEntity Group(string name, string? template, params string[] grants)
                {
                    var group = new CaGroupEntity { Name = name, DisplayName = name, TemplateName = template };
                    app.CaGroups.Add(group);
                    foreach (var capability in grants)
                        app.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability });
                    return group;
                }
                var builtInOperator = Role("Operator", true, ("cert.revoke", null), ("cert.approve", null), ("ca.manage", null), ("profile.use", null));
                builtInOperator.Description = "Operational certificate and token management";
                var builtInAdmin = Role("Administrator", true, ("system.manage", null), ("ca.manage", null), ("cert.revoke", null), ("cert.approve", null));
                var builtInAuditor = Role("Auditor", true, ("cert.view", null));
                var customManager = Role("CA runners", false, ("ca.manage", null), ("cert.revoke", null));
                var limitedRevoker = Role("Limited", false, ("cert.revoke", "CertProfile"));
                var approverOnlyRole = Role("Approvers", false, ("cert.approve", null), ("cert.view", null));
                var operatorGroup = Group("acme_root_operator", "Operator", "cert.revoke", "cert.approve", "ca.manage");
                var customOperatorGroup = Group("night-shift", "Operator", "cert.revoke", "ca.manage");
                var adminGroup = Group("acme_root_admin", "Administrator", "ca.manage", "cert.revoke", "cert.approve");
                var plainGroup = Group("ca-runners", null, "ca.manage");
                var auditorGroup = Group("acme_root_auditor", "Auditor", "cert.view");
                var approverOnlyGroup = Group("approvers", null, "cert.approve");
                var space = new SpaceEntity { Name = "Acme", Slug = "acme" };
                app.Spaces.Add(space);
                await app.SaveChangesAsync();

                Guid holder = Guid.NewGuid(), other = Guid.NewGuid();
                await ExecAsync(app, string.Concat(new[] { (holder, "holder"), (other, "other") }.Select(u =>
                    "INSERT INTO \"Users\" (\"Id\",\"Username\",\"Email\",\"PasswordHash\",\"PasswordNeverExpires\",\"PasswordChangeOnNextLogon\",\"FirstName\","
                    + "\"LastName\",\"IsActive\",\"IsServiceIdentity\",\"IsLocked\",\"FailedLoginAttempts\",\"CreatedAt\",\"SecurityStamp\",\"IsDeleted\") "
                    + $"VALUES ('{u.Item1}','{u.Item2}','{u.Item2}@acme.example','not-a-hash',false,false,'','',true,false,false,0,now(),'stamp',false); ")));
                var spaceGrant = new UserCapabilityGrantEntity { UserId = holder, Capability = "ca.manage", SpaceId = space.Id };
                app.UserCapabilityGrants.AddRange(
                    spaceGrant,
                    new UserCapabilityGrantEntity { UserId = holder, Capability = "cert.revoke" },
                    new UserCapabilityGrantEntity { UserId = other, Capability = "cert.revoke", ResourceType = "CertProfile", ResourceId = Guid.NewGuid() });
                var badge = new AccessBadgeEntity { UserId = holder, Name = "space work" };
                badge.Sources.Add(new AccessBadgeSourceEntity { BadgeId = badge.Id, Kind = AccessBadgeSourceKind.CapabilityGrant, SourceId = spaceGrant.Id });
                app.AccessBadges.Add(badge);
                var orphanApprove = new UserCapabilityGrantEntity { UserId = other, Capability = "cert.approve" };
                app.UserCapabilityGrants.Add(orphanApprove);
                var orphanBadge = new AccessBadgeEntity { UserId = other, Name = "approving" };
                orphanBadge.Sources.Add(new AccessBadgeSourceEntity { BadgeId = orphanBadge.Id, Kind = AccessBadgeSourceKind.CapabilityGrant, SourceId = orphanApprove.Id });
                app.AccessBadges.Add(orphanBadge);
                await app.SaveChangesAsync();

                await MigrateThroughAsync(app, "OperatorApprovesWithoutManaging");

                Task<string> Caps(string table, string key, Guid id) => TextAsync(app,
                    $"SELECT coalesce(string_agg(\"Capability\"::text || coalesce(':' || \"ResourceType\", ''), ',' ORDER BY \"Capability\"::text), '') FROM \"{table}\" WHERE \"{key}\" = '{id}'");
                Assert.Equal("ca.approve,cert.approve,cert.revoke,profile.use", await Caps("RoleCapabilities", "RoleId", builtInOperator.Id));
                Assert.Equal("ca.approve,ca.manage,cert.approve,cert.revoke,system.manage", await Caps("RoleCapabilities", "RoleId", builtInAdmin.Id));
                Assert.Equal("cert.view", await Caps("RoleCapabilities", "RoleId", builtInAuditor.Id));
                Assert.Equal("ca.approve,ca.manage,cert.approve,cert.revoke", await Caps("RoleCapabilities", "RoleId", customManager.Id));
                Assert.Equal("cert.revoke:CertProfile", await Caps("RoleCapabilities", "RoleId", limitedRevoker.Id));
                Assert.Equal("cert.view", await Caps("RoleCapabilities", "RoleId", approverOnlyRole.Id));
                Assert.Equal("", await Caps("CapabilityGrants", "GroupId", approverOnlyGroup.Id));
                Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"AccessBadgeSources\" WHERE \"BadgeId\" = '{orphanBadge.Id}'"));
                Assert.Equal("ca.approve,cert.approve,cert.revoke", await Caps("CapabilityGrants", "GroupId", operatorGroup.Id));
                Assert.Equal("ca.approve,cert.approve,cert.revoke", await Caps("CapabilityGrants", "GroupId", customOperatorGroup.Id));
                Assert.Equal("ca.approve,ca.manage,cert.approve,cert.revoke", await Caps("CapabilityGrants", "GroupId", adminGroup.Id));
                Assert.Equal("ca.approve,ca.manage", await Caps("CapabilityGrants", "GroupId", plainGroup.Id));
                Assert.Equal("cert.view", await Caps("CapabilityGrants", "GroupId", auditorGroup.Id));
                Assert.Equal("Approves, issues and revokes certificates, and approves CA key ceremonies",
                    await TextAsync(app, $"SELECT \"Description\" FROM \"Roles\" WHERE \"Id\" = '{builtInOperator.Id}'"));

                Task<string> UserGrants(Guid user) => TextAsync(app,
                    "SELECT string_agg(\"Capability\"::text || '@' || coalesce(\"SpaceId\"::text, 'instance') || coalesce(':' || \"ResourceType\", ''), ',' ORDER BY \"Capability\"::text) "
                    + $"FROM \"UserCapabilityGrants\" WHERE \"UserId\" = '{user}'");
                Assert.Equal($"ca.approve@{space.Id},ca.manage@{space.Id},cert.approve@instance,cert.revoke@instance", await UserGrants(holder));
                Assert.Equal("cert.revoke@instance:CertProfile", await UserGrants(other));
                Assert.Equal("ca.approve,ca.manage", await TextAsync(app,
                    "SELECT string_agg(g.\"Capability\"::text, ',' ORDER BY g.\"Capability\"::text) FROM \"AccessBadgeSources\" s "
                    + $"JOIN \"UserCapabilityGrants\" g ON g.\"Id\" = s.\"SourceId\" WHERE s.\"BadgeId\" = '{badge.Id}' AND s.\"Kind\" = 3"));

                // A second run changes nothing.
                const string Snapshot =
                    "SELECT (SELECT count(*) FROM \"RoleCapabilities\")::text || '/' || (SELECT count(*) FROM \"CapabilityGrants\")::text || '/' "
                    + "|| (SELECT count(*) FROM \"UserCapabilityGrants\")::text || '/' || (SELECT count(*) FROM \"AccessBadgeSources\")::text";
                var before = await TextAsync(app, Snapshot);
                foreach (var operation in new ModularCA.Database.Migrations.OperatorApprovesWithoutManaging().UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                    await ExecAsync(app, operation.Sql);
                Assert.Equal(before, await TextAsync(app, Snapshot));

                // Down gives ca.manage back to the Operator rows and takes every ca.approve away.
                await app.GetService<IMigrator>().MigrateAsync(MigrationId(app, "EnrollmentCredentialTargets"));
                Assert.Equal("ca.manage,cert.approve,cert.revoke,profile.use", await Caps("RoleCapabilities", "RoleId", builtInOperator.Id));
                Assert.Equal("ca.manage,cert.approve,cert.revoke", await Caps("CapabilityGrants", "GroupId", operatorGroup.Id));
                Assert.Equal("ca.manage,cert.approve,cert.revoke", await Caps("CapabilityGrants", "GroupId", customOperatorGroup.Id));
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT (SELECT count(*) FROM \"RoleCapabilities\" WHERE \"Capability\" = 'ca.approve') + (SELECT count(*) FROM \"CapabilityGrants\" WHERE \"Capability\" = 'ca.approve') "
                    + "+ (SELECT count(*) FROM \"UserCapabilityGrants\" WHERE \"Capability\" = 'ca.approve')"));
                Assert.Equal("ca.manage", await TextAsync(app,
                    "SELECT string_agg(g.\"Capability\"::text, ',') FROM \"AccessBadgeSources\" s "
                    + $"JOIN \"UserCapabilityGrants\" g ON g.\"Id\" = s.\"SourceId\" WHERE s.\"BadgeId\" = '{badge.Id}' AND s.\"Kind\" = 3"));
                Assert.Equal("Operational certificate and token management",
                    await TextAsync(app, $"SELECT \"Description\" FROM \"Roles\" WHERE \"Id\" = '{builtInOperator.Id}'"));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary><c>OperatorApprovesWithoutManaging</c> leaves an empty database empty.</summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_operator_migration_leaves_an_empty_database_empty()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, "EnrollmentCredentialTargets");
                const string Rows =
                    "SELECT (SELECT count(*) FROM \"Roles\") + (SELECT count(*) FROM \"RoleCapabilities\") + (SELECT count(*) FROM \"CapabilityGrants\") "
                    + "+ (SELECT count(*) FROM \"UserCapabilityGrants\") + (SELECT count(*) FROM \"AccessBadgeSources\")";
                Assert.Equal(0, await ScalarAsync(app, Rows));
                await MigrateThroughAsync(app, "OperatorApprovesWithoutManaging");
                Assert.Equal(0, await ScalarAsync(app, Rows));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A fresh install and one upgraded from 0.4.6 end with the same built-in rows: each built-in
        /// role's description and capabilities, and each built-in group's template, grants and roles.
        /// The upgraded one is seeded as 0.4.6's seeder wrote it (ca.manage on the Operator rows, no
        /// ca.approve anywhere) and then migrated.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_fresh_install_and_an_upgraded_one_end_with_the_same_built_in_rows()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            const string BuiltInRows =
                "SELECT string_agg(line, E'\\n' ORDER BY line) FROM ("
                + "SELECT 'role ' || r.\"Name\"::text || ' [' || coalesce(r.\"Description\", '') || '] ' "
                + "|| coalesce((SELECT string_agg(c.\"Capability\"::text || coalesce(':' || c.\"ResourceType\", ''), ',' ORDER BY c.\"Capability\"::text) "
                + "FROM \"RoleCapabilities\" c WHERE c.\"RoleId\" = r.\"Id\"), '') AS line FROM \"Roles\" r WHERE r.\"IsBuiltIn\" "
                + "UNION ALL SELECT 'group ' || g.\"Name\"::text || ' ' || coalesce(g.\"TemplateName\", '') || ' ' "
                + "|| coalesce((SELECT string_agg(c.\"Capability\"::text || coalesce(':' || c.\"ResourceType\", ''), ',' ORDER BY c.\"Capability\"::text) "
                + "FROM \"CapabilityGrants\" c WHERE c.\"GroupId\" = g.\"Id\"), '') || ' roles ' "
                + "|| coalesce((SELECT string_agg(o.\"Name\"::text, ',' ORDER BY o.\"Name\"::text) FROM \"RoleAssignments\" a JOIN \"Roles\" o ON o.\"Id\" = a.\"RoleId\" "
                + "WHERE a.\"GroupId\" = g.\"Id\"), '') FROM \"CaGroups\" g WHERE g.\"IsAutoGenerated\") x";
            const string As046 =
                "DELETE FROM \"RoleCapabilities\" WHERE \"Capability\" = 'ca.approve'; "
                + "DELETE FROM \"CapabilityGrants\" WHERE \"Capability\" = 'ca.approve'; "
                + "INSERT INTO \"RoleCapabilities\" (\"Id\",\"RoleId\",\"Capability\") SELECT gen_random_uuid(), \"Id\", 'ca.manage' FROM \"Roles\" WHERE \"Name\" = 'Operator' AND \"IsBuiltIn\"; "
                + "INSERT INTO \"CapabilityGrants\" (\"Id\",\"GroupId\",\"Capability\",\"GrantedAt\") SELECT gen_random_uuid(), \"Id\", 'ca.manage', now() FROM \"CaGroups\" WHERE \"TemplateName\" = 'Operator'; "
                + "UPDATE \"Roles\" SET \"Description\" = 'Operational certificate and token management' WHERE \"Name\" = 'Operator' AND \"IsBuiltIn\";";

            var freshName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var upgradedName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, freshName);
            await CreateDatabaseAsync(server, upgradedName);
            try
            {
                string fresh, upgraded;
                await using (var app = CreateApp(WithDatabase(server, freshName)))
                {
                    await MigrateToLatestAsync(app, "application");
                    ModularCA.Bootstrap.BootstrapProfileSeeder.SeedBuiltInRoles(app);
                    ModularCA.Bootstrap.BootstrapProfileSeeder.CreateSystemGroups(app);
                    fresh = await TextAsync(app, BuiltInRows);
                }
                await using (var app = CreateApp(WithDatabase(server, upgradedName)))
                {
                    await MigrateThroughAsync(app, "EnrollmentCredentialTargets");
                    ModularCA.Bootstrap.BootstrapProfileSeeder.SeedBuiltInRoles(app);
                    ModularCA.Bootstrap.BootstrapProfileSeeder.CreateSystemGroups(app);
                    await ExecAsync(app, As046);
                    Assert.Contains("role Operator [Operational certificate and token management]", await TextAsync(app, BuiltInRows));
                    await MigrateToLatestAsync(app, "application");
                    upgraded = await TextAsync(app, BuiltInRows);
                }
                Assert.Equal(fresh, upgraded);
                Assert.Contains("role Operator [Approves, issues and revokes certificates, and approves CA key ceremonies]", fresh);
                Assert.DoesNotContain("group system-operator Operator ca.manage", fresh);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, freshName);
                await DropDatabaseAsync(server, upgradedName);
            }
        }

        /// <summary>
        /// <c>BuiltInGroupsHoldTheirRole</c>: a built-in group made from one of the four templates
        /// that does not hold the built-in role of that name gains it, at the group's own space and
        /// CA, only where its grants are exactly the role's capabilities (resource limits included).
        /// A group with an extra grant, a missing grant, no template, or made by hand is left alone,
        /// and a group that already holds the role keeps its one assignment. A group whose space id names
        /// no space is skipped without failing the upgrade. What every group can do
        /// (its grants and the capabilities of its roles) is the same before and after Up, after a
        /// second run, and after Down, which removes only what Up added.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task Built_in_groups_gain_their_role_only_where_their_grants_are_its_capabilities()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, "OperatorApprovesWithoutManaging");

                var profileId = Guid.NewGuid();
                RoleEntity Role(string name, bool builtIn, params (string Capability, string? ResourceType)[] caps)
                {
                    var role = new RoleEntity { Name = name, Description = name, IsBuiltIn = builtIn };
                    app.Roles.Add(role);
                    foreach (var (capability, resourceType) in caps)
                        app.RoleCapabilities.Add(new RoleCapabilityEntity
                        {
                            RoleId = role.Id, Capability = capability, ResourceType = resourceType,
                            ResourceId = resourceType == null ? null : profileId,
                        });
                    return role;
                }
                var space = new SpaceEntity { Name = "Acme", Slug = "acme" };
                app.Spaces.Add(space);
                CaGroupEntity Group(string name, string? template, bool builtIn, bool system, params (string Capability, string? ResourceType)[] grants)
                {
                    var group = new CaGroupEntity
                    {
                        Name = name, DisplayName = name, TemplateName = template, IsAutoGenerated = builtIn,
                        IsSystemGroup = system, SpaceId = system ? null : space.Id,
                    };
                    app.CaGroups.Add(group);
                    foreach (var (capability, resourceType) in grants)
                        app.CapabilityGrants.Add(new CapabilityGrantEntity
                        {
                            GroupId = group.Id, Capability = capability, ResourceType = resourceType,
                            ResourceId = resourceType == null ? null : profileId,
                        });
                    return group;
                }
                var operatorRole = Role("Operator", true, ("cert.approve", null), ("cert.revoke", null), ("profile.use", null));
                Role("Administrator", true, ("system.manage", null), ("ca.manage", null));
                Role("Auditor", true, ("cert.view", null), ("profile.view", "SigningProfile"));
                Role("Requester", true, ("cert.request", null));
                Role("Operations", false, ("cert.revoke", null));

                var spaceOperator = Group("space-acme-operator", "Operator", true, false, ("cert.approve", null), ("cert.revoke", null), ("profile.use", null));
                var spaceUser = Group("space-acme-user", "Requester", true, false, ("cert.request", null));
                var spaceAuditor = Group("space-acme-auditor", "Auditor", true, false, ("cert.view", null), ("profile.view", "SigningProfile"));
                var widerAdmin = Group("space-acme-admin", "Administrator", true, false, ("system.manage", null), ("ca.manage", null), ("cert.view", null));
                var narrowedAuditor = Group("space-acme-auditor-2", "Auditor", true, false, ("cert.view", null));
                var unlimitedAuditor = Group("space-acme-auditor-3", "Auditor", true, false, ("cert.view", null), ("profile.view", null));
                var customOperator = Group("night-shift", "Operator", false, false, ("cert.approve", null), ("cert.revoke", null), ("profile.use", null));
                var noTemplate = Group("space-acme-misc", null, true, false);
                var systemOperator = Group("system-operator", "Operator", true, true, ("cert.approve", null), ("cert.revoke", null), ("profile.use", null));
                // A space id no space has (CaGroups.SpaceId has no foreign key): skipped, never an aborted upgrade.
                var orphaned = Group("space-gone-operator", "Operator", true, false, ("cert.approve", null), ("cert.revoke", null), ("profile.use", null));
                orphaned.SpaceId = Guid.NewGuid();
                await app.SaveChangesAsync();
                var heldAlready = new RoleAssignmentEntity { RoleId = operatorRole.Id, GroupId = systemOperator.Id };
                app.RoleAssignments.Add(heldAlready);
                await app.SaveChangesAsync();

                const string Effective =
                    "SELECT string_agg(line, E'\\n' ORDER BY line) FROM ("
                    + "SELECT g.\"Name\"::text || ' ' || c.\"Capability\"::text || coalesce(':' || c.\"ResourceType\", '') AS line "
                    + "FROM \"CaGroups\" g JOIN \"CapabilityGrants\" c ON c.\"GroupId\" = g.\"Id\" "
                    + "UNION SELECT g.\"Name\"::text || ' ' || c.\"Capability\"::text || coalesce(':' || c.\"ResourceType\", '') "
                    + "FROM \"CaGroups\" g JOIN \"RoleAssignments\" a ON a.\"GroupId\" = g.\"Id\" JOIN \"RoleCapabilities\" c ON c.\"RoleId\" = a.\"RoleId\") x";
                Task<string> Roles(CaGroupEntity group) => TextAsync(app,
                    "SELECT coalesce(string_agg(o.\"Name\"::text, ',' ORDER BY o.\"Name\"::text), '') FROM \"RoleAssignments\" a "
                    + $"JOIN \"Roles\" o ON o.\"Id\" = a.\"RoleId\" WHERE a.\"GroupId\" = '{group.Id}'");
                var before = await TextAsync(app, Effective);

                await MigrateThroughAsync(app, "BuiltInGroupsHoldTheirRole");

                Assert.Equal("Operator", await Roles(spaceOperator));
                Assert.Equal("Requester", await Roles(spaceUser));
                Assert.Equal("Auditor", await Roles(spaceAuditor));
                Assert.Equal("", await Roles(widerAdmin));
                Assert.Equal("", await Roles(narrowedAuditor));
                Assert.Equal("", await Roles(unlimitedAuditor));
                Assert.Equal("", await Roles(customOperator));
                Assert.Equal("", await Roles(noTemplate));
                Assert.Equal("Operator", await Roles(systemOperator));
                Assert.Equal("", await Roles(orphaned));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"RoleAssignments\" WHERE \"GroupId\" = '{systemOperator.Id}' AND \"Id\" = '{heldAlready.Id}'"));
                Assert.Equal(1, await ScalarAsync(app,
                    $"SELECT count(*) FROM \"RoleAssignments\" WHERE \"GroupId\" = '{spaceOperator.Id}' AND \"SpaceId\" = '{space.Id}' "
                    + "AND \"CertificateAuthorityId\" IS NULL AND \"UserId\" IS NULL"));
                Assert.Equal(before, await TextAsync(app, Effective));

                // A second run changes nothing.
                var count = await ScalarAsync(app, "SELECT count(*) FROM \"RoleAssignments\"");
                foreach (var operation in new ModularCA.Database.Migrations.BuiltInGroupsHoldTheirRole().UpOperations.OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                    await ExecAsync(app, operation.Sql);
                Assert.Equal(count, await ScalarAsync(app, "SELECT count(*) FROM \"RoleAssignments\""));
                Assert.Equal(4, count);

                // Down removes what Up added and nothing else.
                await app.GetService<IMigrator>().MigrateAsync(MigrationId(app, "OperatorApprovesWithoutManaging"));
                Assert.Equal("", await Roles(spaceOperator));
                Assert.Equal("", await Roles(spaceUser));
                Assert.Equal("", await Roles(spaceAuditor));
                Assert.Equal("Operator", await Roles(systemOperator));
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"RoleAssignments\""));
                Assert.Equal(before, await TextAsync(app, Effective));

                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary><c>BuiltInGroupsHoldTheirRole</c> leaves an empty database empty.</summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_built_in_group_role_migration_leaves_an_empty_database_empty()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, "OperatorApprovesWithoutManaging");
                const string Rows = "SELECT (SELECT count(*) FROM \"RoleAssignments\") + (SELECT count(*) FROM \"CapabilityGrants\")";
                Assert.Equal(0, await ScalarAsync(app, Rows));
                await MigrateThroughAsync(app, "BuiltInGroupsHoldTheirRole");
                Assert.Equal(0, await ScalarAsync(app, Rows));
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        /// <summary>
        /// A fresh install and one whose first space's groups were made before they held their role
        /// (grants only, as bootstrap wrote them until 0.4.7) end with the same built-in rows once
        /// the upgraded one is migrated: each built-in group's template, grants and roles.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_first_space_from_before_ends_like_a_fresh_one()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            const string BuiltInGroups =
                "SELECT string_agg(line, E'\\n' ORDER BY line) FROM ("
                + "SELECT 'group ' || g.\"Name\"::text || ' ' || coalesce(g.\"TemplateName\", '') || ' ' "
                + "|| coalesce((SELECT string_agg(c.\"Capability\"::text || coalesce(':' || c.\"ResourceType\", ''), ',' ORDER BY c.\"Capability\"::text) "
                + "FROM \"CapabilityGrants\" c WHERE c.\"GroupId\" = g.\"Id\"), '') || ' roles ' "
                + "|| coalesce((SELECT string_agg(o.\"Name\"::text || '@' || coalesce(a.\"SpaceId\"::text, '-') || '/' || coalesce(a.\"CertificateAuthorityId\"::text, '-'), ',' ORDER BY o.\"Name\"::text) "
                + "FROM \"RoleAssignments\" a JOIN \"Roles\" o ON o.\"Id\" = a.\"RoleId\" "
                + "WHERE a.\"GroupId\" = g.\"Id\"), '') AS line FROM \"CaGroups\" g WHERE g.\"IsAutoGenerated\") x";
            var spaceId = Guid.NewGuid();

            async Task<string> Seed(ModularCADbContext app)
            {
                ModularCA.Bootstrap.BootstrapProfileSeeder.SeedBuiltInRoles(app);
                ModularCA.Bootstrap.BootstrapProfileSeeder.CreateSystemGroups(app);
                var space = new SpaceEntity { Id = spaceId, Name = "Acme", Slug = "acme" };
                app.Spaces.Add(space);
                await app.SaveChangesAsync();
                ModularCA.Bootstrap.BootstrapModularCA.CreateSpaceGroups(app, space);
                return await TextAsync(app, BuiltInGroups);
            }

            var freshName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var upgradedName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, freshName);
            await CreateDatabaseAsync(server, upgradedName);
            try
            {
                string fresh, upgraded;
                await using (var app = CreateApp(WithDatabase(server, freshName)))
                {
                    await MigrateToLatestAsync(app, "application");
                    fresh = await Seed(app);
                }
                await using (var app = CreateApp(WithDatabase(server, upgradedName)))
                {
                    await MigrateThroughAsync(app, "OperatorApprovesWithoutManaging");
                    await Seed(app);
                    // As bootstrap left the first space before 0.4.7: grants only, no role.
                    await ExecAsync(app,
                        "DELETE FROM \"RoleAssignments\" WHERE \"GroupId\" IN "
                        + $"(SELECT \"Id\" FROM \"CaGroups\" WHERE \"SpaceId\" = '{spaceId}' AND \"CertificateAuthorityId\" IS NULL);");
                    Assert.Contains("group space-acme-operator Operator ", await TextAsync(app, BuiltInGroups));
                    Assert.Matches("group space-acme-operator Operator [^\\n]* roles (\\n|$)", await TextAsync(app, BuiltInGroups));
                    await MigrateToLatestAsync(app, "application");
                    upgraded = await TextAsync(app, BuiltInGroups);
                }
                Assert.Equal(fresh, upgraded);
                Assert.Contains($" roles Operator@{spaceId}/-", fresh);
                Assert.Contains($" roles Requester@{spaceId}/-", fresh);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, freshName);
                await DropDatabaseAsync(server, upgradedName);
            }
        }

        /// <summary>
        /// The SSH part of <c>--upgrade-check</c> against a database from before the SSH keystore:
        /// every key file there and holding its key is clean, with the count; a file that is gone
        /// refuses the upgrade, naming the SSH CA, its row and the path, until the file is back or
        /// the SSH CA is disabled; and the user signing profiles whose certificates will carry fewer
        /// permits are noted without refusing anything. Nothing is applied and no file is touched.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_upgrade_check_reports_the_ssh_ca_key_files_and_the_signing_profiles_that_relied_on_default_extensions()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            var install = Path.Combine(Path.GetTempPath(), $"mca-upgrade-ssh-{Guid.NewGuid():N}");
            await CreateDatabaseAsync(server, appName);
            try
            {
                var connection = WithDatabase(server, appName);
                await using var app = CreateApp(connection);
                await MigrateThroughAsync(app, ApiKeys);
                var targets = new[] { ("application", DatabaseKind.Application, Instance(connection)) };
                async Task<(int Exit, string Report)> CheckAsync()
                {
                    var output = new StringWriter();
                    var exit = await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output, installDirectory: install);
                    return (exit, output.ToString());
                }

                // No SSH CA at all.
                var (exit, report) = await CheckAsync();
                Assert.Equal(0, exit);
                Assert.Contains("SSH CA keys: key files on this host", report);
                Assert.Contains("ok: no SSH CA key is a file on a node; nothing to import.", report);
                Assert.DoesNotContain("SSH signing profiles", report);

                // One SSH CA with its key file where its row says, relative as an older install could record it, and two user profiles.
                var ca = Guid.NewGuid();
                var key = Guid.NewGuid();
                var keys = Path.Combine(install, "config", "ssh-ca-keys");
                Directory.CreateDirectory(keys);
                var keyFile = Path.Combine(keys, key.ToString());
                File.Copy(ModularCA.Tests.Ssh.SshFixtures.PathOf("ca-ed25519.testkey"), keyFile);
                var publicKey = ModularCA.Tests.Ssh.SshFixtures.Text("ca-ed25519.pub").Trim();
                var narrow = Guid.NewGuid();
                var complete = Guid.NewGuid();
                const string profileColumns = "\"Id\",\"Name\",\"SshCaKeyId\",\"MaxValidityHours\",\"AllowUserCerts\",\"AllowHostCerts\",\"SourceAddressRestrictions\",\"DefaultExtensions\",\"CreatedAt\"";
                await ExecAsync(app,
                    "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"SpaceId\",\"IsDeleted\") "
                    + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,NULL,false); "
                    + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"PrivateKeyPath\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\") "
                    + $"VALUES ('{key}','Ops SSH','ed25519','{publicKey}','config/ssh-ca-keys/{key}','{ca}',true,false,24,true,now()); "
                    + $"INSERT INTO \"SshSigningProfiles\" ({profileColumns}) VALUES "
                    + $"('{narrow}','Ops SSH - User Signing','{key}',24,true,false,'[]','[\"permit-pty\"]',now()), "
                    + $"('{complete}','Ops SSH - Everything','{key}',24,true,false,'[]','[\"permit-X11-forwarding\",\"permit-agent-forwarding\",\"permit-port-forwarding\",\"permit-pty\",\"permit-user-rc\"]',now());");

                (exit, report) = await CheckAsync();
                Assert.Equal(0, exit);
                Assert.Contains("ok: 1 SSH CA key(s) will be imported into the signer at first start and their files deleted; "
                    + "archives made before this upgrade still contain them in plaintext", report);
                Assert.Contains("SSH signing profiles", report);
                Assert.Contains("note: 1 SSH signing profile(s) for user certificates relied on the extensions", report);
                Assert.Contains($"'Ops SSH - User Signing' ({narrow}): names permit-pty; certificates from it will no longer carry "
                    + "permit-X11-forwarding, permit-agent-forwarding, permit-port-forwarding, permit-user-rc", report);
                Assert.DoesNotContain("Ops SSH - Everything", report);
                Assert.DoesNotContain("REFUSED", report);
                Assert.Contains("UPGRADE CHECK: PASS", report);

                // The key file is gone: the upgrade is refused, by name, row and path, and the note is still only a note.
                var bytes = File.ReadAllBytes(keyFile);
                File.Delete(keyFile);
                (exit, report) = await CheckAsync();
                Assert.Equal(3, exit);
                Assert.Contains("REFUSED: 1 SSH CA key file(s) are missing or do not hold their SSH CA's key.", report);
                Assert.Contains($"'Ops SSH' ({key}), expected at {keyFile}", report);
                Assert.Contains("run this check on that host", report);
                Assert.Contains("UPGRADE CHECK: REFUSED (SSH CA keys: 1 key file(s) missing or not matching). Nothing was changed.", report);

                // Disabling the SSH CA is the other way out.
                await ExecAsync(app, $"UPDATE \"SshCaKeys\" SET \"IsEnabled\" = false WHERE \"Id\" = '{key}'; UPDATE \"CertificateAuthorities\" SET \"IsEnabled\" = false WHERE \"Id\" = '{ca}';");
                (exit, report) = await CheckAsync();
                Assert.Equal(0, exit);
                Assert.Contains("1 disabled SSH CA key(s) have no usable key file and stay as they are", report);

                // Nothing was applied, and the check read the key file without changing it.
                await ExecAsync(app, $"UPDATE \"SshCaKeys\" SET \"IsEnabled\" = true WHERE \"Id\" = '{key}'; UPDATE \"CertificateAuthorities\" SET \"IsEnabled\" = true WHERE \"Id\" = '{ca}';");
                File.WriteAllBytes(keyFile, bytes);
                (exit, _) = await CheckAsync();
                Assert.Equal(0, exit);
                Assert.Equal(bytes, File.ReadAllBytes(keyFile));
                Assert.Equal(0, await ScalarAsync(app,
                    "SELECT count(*) FROM information_schema.columns WHERE table_name = 'SshCaKeys' AND column_name = 'KeyStorage'"));

                // After the upgrade the same check still finds the key awaiting its import, and words the note for a change that has happened.
                await MigrateToLatestAsync(app, "application");
                (exit, report) = await CheckAsync();
                Assert.Equal(0, exit);
                Assert.Contains("ok: 1 SSH CA key(s) will be imported into the signer at first start", report);
                Assert.Contains("name fewer permits than every user certificate carried by default", report);
                Assert.DoesNotContain("will be narrower than before", report);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
                try { Directory.Delete(install, true); } catch (IOException) { }
            }
        }

        /// <summary>
        /// The request profile part of <c>--upgrade-check</c>: the certificates a protocol issued are
        /// found in the audit database, their requests in the application database, and the ones the
        /// request profile that protocol uses now would refuse are noted, without refusing the
        /// upgrade. Old audit rows and protocols switched off are left out.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task The_upgrade_check_notes_the_protocol_certificates_their_request_profile_would_now_refuse()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var suffix = Guid.NewGuid().ToString("N")[..12];
            var appName = $"modularca_upgrade_app_{suffix}";
            var auditName = $"modularca_upgrade_audit_{suffix}";
            await CreateDatabaseAsync(server, appName);
            await CreateDatabaseAsync(server, auditName);
            try
            {
                var appConnection = WithDatabase(server, appName);
                var auditConnection = WithDatabase(server, auditName);
                await using var app = CreateApp(appConnection);
                await using var audit = CreateAudit(auditConnection);
                await MigrateToLatestAsync(app, "application");
                await MigrateToLatestAsync(audit, "audit");

                var ca = new CertificateAuthorityEntity { Name = "Issuing", Label = "issuing-ca", Type = "Root", KeyStorageType = "Software", IsEnabled = true };
                var sanRules = JsonSerializer.Serialize(new
                {
                    allowedTypes = new[] { "DNS", "IP" },
                    required = true,
                    rules = new Dictionary<string, object> { ["DNS"] = new { regex = (string?)null, maxCount = 10 } },
                });
                var profile = new RequestProfileEntity
                {
                    Name = "Enterprise Server (EST)",
                    SubjectDnRules = """[{"Field":"CN","Requirement":"Required","MaxLength":64}]""",
                    SanRules = sanRules,
                };
                app.CertificateAuthorities.Add(ca);
                app.RequestProfiles.Add(profile);
                app.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", IsEnabled = true, RequestProfileId = profile.Id });
                app.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "CMP", IsEnabled = false, RequestProfileId = profile.Id });
                CertificateEntity Certificate(string serial) => new()
                {
                    SerialNumber = serial, SubjectDN = "CN=x", Issuer = "CN=Issuing", Pem = "", SubjectAlternativeNamesJson = "[]",
                    KeyUsagesJson = "[]", ExtendedKeyUsagesJson = "[]", NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
                };
                var withSan = Certificate("0A1B");
                var withoutSan = Certificate("0C2D");
                var fromCmp = Certificate("0E3F");
                var old = Certificate("0F40");
                app.Certificates.AddRange(withSan, withoutSan, fromCmp, old);
                CertRequestEntity Request(CertificateEntity certificate, string subject, params string[] sans) => new()
                {
                    CSR = "", Subject = subject, SubjectAlternativeNames = JsonSerializer.Serialize(sans), Status = "Issued",
                    IssuedCertificateId = certificate.CertificateId,
                };
                app.CertificateRequests.AddRange(
                    Request(withSan, "CN=printer1", "DNS:printer1"),
                    Request(withoutSan, "CN=printer2"),
                    Request(fromCmp, "CN=printer3"),
                    Request(old, "CN=printer4"));
                await app.SaveChangesAsync();

                AuditEstEntity Est(string serial, int daysAgo) => new()
                {
                    Timestamp = DateTime.UtcNow.AddDays(-daysAgo), Operation = "simpleenroll", CertificateSerial = serial, CaLabel = "issuing-ca", Success = true,
                };
                audit.AuditEst.AddRange(Est("0a1b", 3), Est("0c2d", 2), Est("0f40", 120));
                audit.AuditCmp.Add(new AuditCmpEntity
                {
                    Timestamp = DateTime.UtcNow.AddDays(-1), MessageType = "ir", CertificateSerial = "0E3F", CaLabel = "issuing-ca", Success = true,
                });
                await audit.SaveChangesAsync();

                var targets = new[]
                {
                    ("application", DatabaseKind.Application, Instance(appConnection)),
                    ("audit", DatabaseKind.Audit, Instance(auditConnection)),
                };
                var output = new StringWriter();
                Assert.Equal(0, await SchemaStartupApi.UpgradeCheckAsync(targets, new SchemaConfig(), output));
                var report = output.ToString();

                Assert.Contains("Request profiles", report);
                Assert.True(report.Contains("note: 2 certificate(s) issued through enrollment protocols in the last 90 days were checked", StringComparison.Ordinal), report);
                Assert.Contains("1 would be refused if requested again:", report);
                Assert.Contains("EST on 'issuing-ca', request profile 'Enterprise Server (EST)': 1 certificate(s)", report);
                Assert.Contains("'CN=printer2':", report);
                Assert.DoesNotContain("printer1", report);
                Assert.DoesNotContain("printer3", report);
                Assert.DoesNotContain("printer4", report);
                Assert.Contains("UPGRADE CHECK: PASS", report);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
                await DropDatabaseAsync(server, auditName);
            }
        }
    }

    /// <summary>
    /// <c>TlsServerAndClientAndDefaultValidity</c>: the default validity column, empty on every row,
    /// and the TLS Server and Client profile, added beside an untouched TLS Server row and pointed at
    /// by nothing. No request profile, protocol configuration, protocol default, enrollment token or
    /// template row changes, and what the application resolves from them (a new CA's protocol
    /// defaults, a new token's defaults, the certificate profile an enrollment issues under, whether
    /// an unattended renewal is held for approval) is the same before and after; a second run adds
    /// nothing; Down removes what Up added while nothing uses it; an empty database stays empty; and
    /// a fresh install differs from an untouched upgrade only in the EST request profile and the
    /// default validity.
    /// </summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Four)]
    public sealed class TlsServerAndClientAndDefaultValidity
    {
        private const string Before = "BuiltInGroupsHoldTheirRole";
        private const string Migration = "TlsServerAndClientAndDefaultValidity";
        private const string Added = "md5('modularca:cert-profile:tls-server-and-client')::uuid";
        private const string ServerAuth = "[\"1.3.6.1.5.5.7.3.1\"]";

        /// <summary>The ids a seeded install has.</summary>
        private sealed class Seeded
        {
            public Guid Tls { get; } = Guid.NewGuid();
            public Guid Main { get; } = Guid.NewGuid();
            public Guid Linked { get; } = Guid.NewGuid();
            public Guid AlsoLinked { get; } = Guid.NewGuid();
            public Guid Unlinked { get; } = Guid.NewGuid();
            public Guid SpaceA { get; } = Guid.NewGuid();
            public Guid SpaceB { get; } = Guid.NewGuid();
            public Guid CaA { get; } = Guid.NewGuid();
            public Guid CaB { get; } = Guid.NewGuid();
            public Guid Est { get; } = Guid.NewGuid();
            public Guid Acme { get; } = Guid.NewGuid();
        }

        /// <summary>One way an install differs from the untouched one.</summary>
        private sealed class SeedShape
        {
            public bool TlsServer { get; set; } = true;
            public string TlsName { get; set; } = "TLS Server";
            public string TlsEkus { get; set; } = ServerAuth;
            public bool TlsIsCa { get; set; }
            public bool TlsBound { get; set; }
            public bool TlsInherits { get; set; }
            public string? CollidingName { get; set; }
            public bool EstRequiresApproval { get; set; }
            public bool CaBEstOnMain { get; set; }
        }

        private static string Sql(Guid? id) => id is Guid g ? $"'{g}'" : "NULL";

        /// <summary>A certificate profile row as the schema before the migration holds it, every column off its default.</summary>
        private static string CertProfile(Guid id, string name, string ekus = ServerAuth, bool isCa = false,
            Guid? spaceId = null, Guid? caId = null, Guid? inheritsFrom = null) =>
            "INSERT INTO \"CertProfiles\" (\"Id\",\"Name\",\"Description\",\"IsCaProfile\",\"KeyUsages\",\"ExtendedKeyUsages\",\"ValidityPeriodMin\",\"ValidityPeriodMax\","
            + "\"AllowedKeyAlgorithms\",\"AllowedKeySizes\",\"AllowedSignatureAlgorithms\",\"CreatedAt\",\"Revision\",\"UpdatedAt\",\"CanBeDeleted\",\"ProfileHash\","
            + "\"CtEnabled\",\"AllowWildcard\",\"CtLogIds\",\"InheritanceEnabled\",\"InheritsFromId\",\"SpaceId\",\"CertificateAuthorityId\","
            + "\"ExpiryWarningPercent\",\"ExpiryWarningMaxWindow\",\"ExpiryAlertPercent\",\"ExpiryAlertMaxWindow\",\"ExpiryNeverWarn\",\"ExpiryWarningOverridesParent\") "
            + $"VALUES ('{id}','{name}','',{(isCa ? "true" : "false")},'[\"digitalSignature\",\"keyEncipherment\"]','{ekus}','P2D','P200D',"
            + "'[\"ML-DSA-65\",\"ECDSA\"]','[\"P-256\"]','[\"ML-DSA-65\",\"SHA256withECDSA\"]','2026-03-01T08:15:30Z',3,'2026-03-01T08:15:30Z',true,'h',"
            + $"true,true,'[\"{Guid.Empty}\"]',{(inheritsFrom != null ? "true" : "false")},{Sql(inheritsFrom)},{Sql(spaceId)},{Sql(caId)},"
            + "40,'P30D',12,'P7D',false,true); ";

        /// <summary>
        /// An install as 0.4.7-dev.1.12 left it, at <see cref="Before"/>: TLS Server linked to two
        /// signing profiles, two spaces each with a CA whose EST issues TLS Server under the EST
        /// request profile (which defaults to TLS Server), an instance EST default that names the
        /// request profile and no certificate profile, a space default, an enrollment token and a
        /// Windows template. <paramref name="change"/> alters one thing before the rows are written.
        /// </summary>
        private static async Task SeedAsync(ModularCADbContext app, Seeded s, Action<SeedShape>? change = null)
        {
            var shape = new SeedShape();
            change?.Invoke(shape);
            app.Spaces.AddRange(new SpaceEntity { Id = s.SpaceA, Name = "Acme", Slug = "acme" }, new SpaceEntity { Id = s.SpaceB, Name = "Globex", Slug = "globex" });
            app.CertificateAuthorities.AddRange(
                new CertificateAuthorityEntity { Id = s.CaA, Name = "Acme Issuing", Label = "acme-issuing", Type = "Root", KeyStorageType = "Software", IsEnabled = true, SpaceId = s.SpaceA },
                new CertificateAuthorityEntity { Id = s.CaB, Name = "Globex Issuing", Label = "globex-issuing", Type = "Root", KeyStorageType = "Software", IsEnabled = true, SpaceId = s.SpaceB });
            app.SigningProfiles.AddRange(
                new SigningProfileEntity { Id = s.Linked, Name = "Acme Signing", AllowedAlgorithms = "[]", AllowedEKUs = "[]" },
                new SigningProfileEntity { Id = s.AlsoLinked, Name = "Globex Signing", AllowedAlgorithms = "[]", AllowedEKUs = "[]" },
                new SigningProfileEntity { Id = s.Unlinked, Name = "Other Signing", AllowedAlgorithms = "[]", AllowedEKUs = "[]" });
            await app.SaveChangesAsync();

            var sql = CertProfile(s.Main, "Main Certificate Profile", "[\"1.3.6.1.5.5.7.3.1\",\"1.3.6.1.5.5.7.3.2\"]");
            if (shape.TlsServer)
                sql += CertProfile(s.Tls, shape.TlsName, shape.TlsEkus, shape.TlsIsCa, caId: shape.TlsBound ? s.CaA : null,
                    inheritsFrom: shape.TlsInherits ? s.Main : null);
            if (shape.CollidingName is string colliding)
                sql += CertProfile(Guid.NewGuid(), colliding, spaceId: s.SpaceB);
            await ExecAsync(app, sql);

            var issued = shape.TlsServer ? s.Tls : s.Main;
            if (shape.TlsServer)
                app.AllowedCertProfileSigningProfiles.AddRange(
                    new AllowedCertProfileSigningProfileEntity { CertProfileId = s.Tls, SigningProfileId = s.Linked },
                    new AllowedCertProfileSigningProfileEntity { CertProfileId = s.Tls, SigningProfileId = s.AlsoLinked });
            app.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity { CertProfileId = s.Main, SigningProfileId = s.Unlinked });
            app.RequestProfiles.AddRange(
                new RequestProfileEntity
                {
                    Id = s.Est, Name = "Enterprise Server (EST)", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = shape.TlsServer ? s.Tls : null,
                    RequireApproval = shape.EstRequiresApproval,
                },
                new RequestProfileEntity { Id = s.Acme, Name = "Web Server (ACME)", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = shape.TlsServer ? s.Tls : null });
            app.CaProtocolConfigs.AddRange(
                new CaProtocolConfigEntity { CaId = s.CaA, Protocol = "EST", IsEnabled = true, SigningProfileId = s.Linked, CertProfileId = issued, RequestProfileId = s.Est },
                new CaProtocolConfigEntity { CaId = s.CaB, Protocol = "EST", IsEnabled = true, SigningProfileId = s.AlsoLinked, CertProfileId = shape.CaBEstOnMain ? s.Main : issued, RequestProfileId = s.Est },
                new CaProtocolConfigEntity { CaId = s.CaA, Protocol = "ACME", IsEnabled = true, SigningProfileId = s.Linked, CertProfileId = issued, RequestProfileId = s.Acme });
            app.ProtocolDefaults.AddRange(
                new ProtocolDefaultEntity { SpaceId = null, Protocol = "EST", IsEnabled = true, RequestProfileId = s.Est },
                new ProtocolDefaultEntity { SpaceId = s.SpaceA, Protocol = "EST", IsEnabled = true, RequestProfileId = s.Est, CertProfileId = issued });
            var user = new UserEntity { Username = "maya", Email = "maya@example.test", IsActive = true, SecurityStamp = "s" };
            await AddUsersAsync(app.Database.GetConnectionString()!, user);
            app.EnrollmentTokens.Add(new EnrollmentTokenEntity
            {
                Token = "token-hash", CreatedByUserId = user.Id, ExpiresAt = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc), NamedTarget = true,
                RequestProfileId = s.Est, CertProfileId = issued, SigningProfileId = s.Linked, CertificateAuthorityId = s.CaA, SpaceId = s.SpaceA,
            });
            app.CertificateTemplates.Add(new CertificateTemplateEntity
            {
                Name = "Workstation", CaId = s.CaA, CertProfileId = issued, SigningProfileId = s.Linked,
                RequestProfileId = s.Est, IsEnabled = true, MsaeTemplateOid = "2.25.11",
            });
            await app.SaveChangesAsync();
            app.ChangeTracker.Clear();
        }

        /// <summary>Every row of the tables the migration must never change.</summary>
        private const string Protected =
            "SELECT concat_ws(E'\\n', "
            + "(SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"RequestProfiles\" t), "
            + "(SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"CaProtocolConfigs\" t), "
            + "(SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"ProtocolDefaults\" t), "
            + "(SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"EnrollmentTokens\" t), "
            + "(SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"CertificateTemplates\" t))";

        /// <summary>The certificate profiles other than <paramref name="except"/>, without the new column.</summary>
        private static string Existing(string except) =>
            "SELECT string_agg((to_jsonb(t) - 'ValidityPeriodDefault')::text, E'\\n' ORDER BY t.\"Id\") FROM \"CertProfiles\" t "
            + $"WHERE t.\"Id\" <> {except}";

        private const string Nothing = "'00000000-0000-0000-0000-000000000000'";

        private const string ColumnCount =
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'CertProfiles' AND column_name = 'ValidityPeriodDefault'";

        /// <summary>
        /// What the application resolves from the seeded rows, one line each: the certificate profile
        /// a new CA's EST and ACME get from the protocol defaults, in a space with a default of its
        /// own and in one without; what a new enrollment token at each CA is given, with and without
        /// the EST request profile named; the certificate profile an EST enrollment issues under for
        /// each CA's configuration; and whether an unattended renewal of a TLS Server certificate
        /// made under no request profile is held for approval.
        /// </summary>
        private static async Task<string> ResolvesAsync(ModularCADbContext app, Seeded s)
        {
            app.ChangeTracker.Clear();
            var resolver = new ProfileResolutionService(app, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProfileResolutionService>.Instance);
            var lines = new List<string>();
            foreach (var space in new Guid?[] { s.SpaceA, s.SpaceB, null })
                foreach (var d in (await ProtocolDefaults.ResolveAsync(app, space, Guid.NewGuid())).Where(d => d.Protocol is "EST" or "ACME").OrderBy(d => d.Protocol))
                    lines.Add($"new CA in {space?.ToString() ?? "instance"} {d.Protocol}: {d.CertProfileId} from request profile {d.CertProfileFromRequestProfile}");
            foreach (var caId in new[] { s.CaA, s.CaB })
            {
                var ca = app.CertificateAuthorities.AsNoTracking().Single(c => c.Id == caId);
                var page = await EnrollmentTokenRules.PageDefaultsAsync(app, ca);
                var named = await EnrollmentTokenRules.PageDefaultsAsync(app, ca, s.Est);
                lines.Add($"token at {caId}: {page.CertProfileId}/{page.RequestProfileId}; naming EST: {named.CertProfileId}/{named.RequestProfileId}");
                var config = app.CaProtocolConfigs.AsNoTracking().Single(c => c.CaId == caId && c.Protocol == "EST");
                var issued = await new RequestProfileValidationService(app, resolver).ResolveCertProfileIdAsync(null, config.CertProfileId!.Value, config.RequestProfileId);
                lines.Add($"EST at {caId} issues {issued.CertProfileId} {issued.Error}");
            }
            var held = await new RequestProfileEnforcement(app, resolver).UnattendedIssuanceNeedsApprovalAsync(null, s.Tls);
            lines.Add($"unattended renewal of TLS Server held: {held}");
            return string.Join("\n", lines);
        }

        /// <summary>
        /// <see cref="ResolvesAsync"/> on a database still at <see cref="Before"/>: the model reads the
        /// new column, so it is added, empty, for the reading and dropped again, leaving the schema
        /// as it was for Up.
        /// </summary>
        private static async Task<string> ResolvesBeforeAsync(ModularCADbContext app, Seeded s)
        {
            await ExecAsync(app, "ALTER TABLE \"CertProfiles\" ADD COLUMN \"ValidityPeriodDefault\" character varying(50) NULL;");
            var resolves = await ResolvesAsync(app, s);
            await ExecAsync(app, "ALTER TABLE \"CertProfiles\" DROP COLUMN \"ValidityPeriodDefault\";");
            app.ChangeTracker.Clear();
            return resolves;
        }

        private static async Task InDatabaseAsync(Func<ModularCADbContext, Task> body)
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await body(app);
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        [RequiresEnvironmentFact(ServerVariable)]
        public Task An_untouched_upgrade_adds_the_profile_and_no_row_or_resolution_changes() => InDatabaseAsync(async app =>
        {
            var s = new Seeded();
            await MigrateThroughAsync(app, Before);
            await SeedAsync(app, s);
            var protectedBefore = await TextAsync(app, Protected);
            var existingBefore = await TextAsync(app, Existing(Nothing));
            var resolvesBefore = await ResolvesBeforeAsync(app, s);
            // As 0.4.7-dev.1.12 resolves: TLS Server everywhere.
            Assert.Contains($"new CA in {s.SpaceB} EST: {s.Tls} from request profile True", resolvesBefore);
            Assert.Contains($"EST at {s.CaA} issues {s.Tls}", resolvesBefore);

            await MigrateThroughAsync(app, Migration);

            // The column: nullable, 50 characters, empty on every row, the added one included.
            Assert.Equal("YES", await TextAsync(app, "SELECT is_nullable FROM information_schema.columns WHERE table_name = 'CertProfiles' AND column_name = 'ValidityPeriodDefault'"));
            Assert.Equal(50, await ScalarAsync(app, "SELECT character_maximum_length FROM information_schema.columns WHERE table_name = 'CertProfiles' AND column_name = 'ValidityPeriodDefault'"));
            Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\" WHERE \"ValidityPeriodDefault\" IS NOT NULL"));

            // The profile: TLS Server's limits, lists and settings, server and client authentication, instance-wide.
            var added = JsonDocument.Parse(await TextAsync(app, $"SELECT to_jsonb(t)::text FROM \"CertProfiles\" t WHERE t.\"Id\" = {Added}")).RootElement;
            var tls = JsonDocument.Parse(await TextAsync(app, $"SELECT to_jsonb(t)::text FROM \"CertProfiles\" t WHERE t.\"Id\" = '{s.Tls}'")).RootElement;
            var standard = Assert.Single(ModularCA.Shared.Utils.StandardCertProfiles.All, p => p.Name == ModularCA.Shared.Utils.StandardCertProfiles.TlsServerAndClient);
            Assert.Equal(standard.Name, added.GetProperty("Name").GetString());
            Assert.Equal(standard.Description, added.GetProperty("Description").GetString());
            Assert.Equal(standard.KeyUsages, JsonSerializer.Deserialize<string[]>(added.GetProperty("KeyUsages").GetString()!));
            Assert.Equal(standard.ExtendedKeyUsageOids, JsonSerializer.Deserialize<string[]>(added.GetProperty("ExtendedKeyUsages").GetString()!));
            foreach (var copied in new[] { "ValidityPeriodMin", "ValidityPeriodMax", "AllowedKeyAlgorithms", "AllowedKeySizes", "AllowedSignatureAlgorithms",
                         "CtEnabled", "AllowWildcard", "CtLogIds", "ExpiryWarningPercent", "ExpiryWarningMaxWindow", "ExpiryAlertPercent", "ExpiryAlertMaxWindow", "ExpiryNeverWarn" })
                Assert.Equal(tls.GetProperty(copied).ToString(), added.GetProperty(copied).ToString());
            Assert.False(added.GetProperty("IsCaProfile").GetBoolean());
            Assert.True(added.GetProperty("CanBeDeleted").GetBoolean());
            Assert.False(added.GetProperty("InheritanceEnabled").GetBoolean());
            foreach (var unscoped in new[] { "SpaceId", "CertificateAuthorityId", "InheritsFromId", "ValidityPeriodDefault" })
                Assert.Equal(JsonValueKind.Null, added.GetProperty(unscoped).ValueKind);

            // Linked where TLS Server is linked, the signing profiles of both spaces, and nowhere else.
            Assert.Equal(new[] { s.Linked.ToString(), s.AlsoLinked.ToString() }.Order(),
                (await TextsAsync(app, $"SELECT \"SigningProfileId\"::text FROM \"AllowedCertProfileSigningProfiles\" WHERE \"CertProfileId\" = {Added}")).Order());

            // Nothing points at it: no request profile, configuration, default, token or template changed,
            // nor any other profile, and everything resolves as before.
            Assert.Equal(protectedBefore, await TextAsync(app, Protected));
            Assert.Equal(existingBefore, await TextAsync(app, Existing(Added)));
            Assert.Equal(resolvesBefore, await ResolvesAsync(app, s));

            // A second run adds nothing.
            const string Counts = "SELECT (SELECT count(*) FROM \"CertProfiles\") * 1000 + (SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\")";
            var afterUp = await ScalarAsync(app, Counts);
            foreach (var operation in new ModularCA.Database.Migrations.TlsServerAndClientAndDefaultValidity().UpOperations
                         .OfType<Microsoft.EntityFrameworkCore.Migrations.Operations.SqlOperation>())
                await ExecAsync(app, operation.Sql);
            Assert.Equal(afterUp, await ScalarAsync(app, Counts));

            // Down removes the profile and its links, and drops the column; nothing else moves.
            await app.GetService<IMigrator>().MigrateAsync(MigrationId(app, Before));
            Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"CertProfiles\" WHERE \"Id\" = {Added}"));
            Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\" WHERE \"CertProfileId\" = {Added}"));
            Assert.Equal(0, await ScalarAsync(app, ColumnCount));
            Assert.Equal(protectedBefore, await TextAsync(app, Protected));
            Assert.Equal(existingBefore, await TextAsync(app, "SELECT string_agg(to_jsonb(t)::text, E'\\n' ORDER BY t.\"Id\") FROM \"CertProfiles\" t"));

            // Up again ends as the first time did.
            await MigrateToLatestAsync(app, "application");
            Assert.Equal(afterUp, await ScalarAsync(app, Counts));
            Assert.Equal(resolvesBefore, await ResolvesAsync(app, s));
        });

        /// <summary>
        /// Each change an administrator may have made: a TLS Server changed in kind, scope,
        /// inheritance or name, or a profile of the new name in any letter case and any space, adds
        /// nothing; a TLS Server with edited usages, an EST request profile that requires approval,
        /// or a CA whose EST issues another profile gets the profile added alone. In every case no
        /// request profile, configuration, default, token, template or existing profile row changes,
        /// and what resolves from them, a renewal's approval hold included, is the same as before.
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [InlineData("no TLS Server", false)]
        [InlineData("TLS Server renamed", false)]
        [InlineData("TLS Server a CA profile", false)]
        [InlineData("TLS Server bound to a CA", false)]
        [InlineData("TLS Server inherits", false)]
        [InlineData("a profile of the name in another space", false)]
        [InlineData("TLS Server usages edited", true)]
        [InlineData("EST request profile requires approval", true)]
        [InlineData("a CA's EST issues another profile", true)]
        public Task Each_administrator_change_decides_whether_the_profile_is_added_and_no_row_or_resolution_changes(string change, bool profileAdded) => InDatabaseAsync(async app =>
        {
            var s = new Seeded();
            await MigrateThroughAsync(app, Before);
            await SeedAsync(app, s, shape =>
            {
                switch (change)
                {
                    case "no TLS Server": shape.TlsServer = false; break;
                    case "TLS Server renamed": shape.TlsName = "TLS Servers"; break;
                    case "TLS Server a CA profile": shape.TlsIsCa = true; break;
                    case "TLS Server bound to a CA": shape.TlsBound = true; break;
                    case "TLS Server inherits": shape.TlsInherits = true; break;
                    case "a profile of the name in another space": shape.CollidingName = "tls server AND client"; break;
                    case "TLS Server usages edited": shape.TlsEkus = "[\"1.3.6.1.5.5.7.3.1\",\"1.3.6.1.5.5.7.3.3\"]"; break;
                    case "EST request profile requires approval": shape.EstRequiresApproval = true; break;
                    case "a CA's EST issues another profile": shape.CaBEstOnMain = true; break;
                    default: throw new ArgumentOutOfRangeException(nameof(change), change, null);
                }
            });
            var protectedBefore = await TextAsync(app, Protected);
            var existingBefore = await TextAsync(app, Existing(Nothing));
            var profilesBefore = await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\"");
            var resolvesBefore = await ResolvesBeforeAsync(app, s);
            if (change == "EST request profile requires approval")
                Assert.Contains("unattended renewal of TLS Server held: True", resolvesBefore);

            await MigrateThroughAsync(app, Migration);

            Assert.Equal(profileAdded ? 1 : 0, await ScalarAsync(app, $"SELECT count(*) FROM \"CertProfiles\" WHERE \"Id\" = {Added}"));
            Assert.Equal(profilesBefore + (profileAdded ? 1 : 0), await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\""));
            Assert.Equal(profileAdded || change == "a profile of the name in another space" ? 1 : 0,
                await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\" WHERE lower(\"Name\"::text) = 'tls server and client'"));
            Assert.Equal(protectedBefore, await TextAsync(app, Protected));
            Assert.Equal(existingBefore, await TextAsync(app, Existing(Added)));
            Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CertProfiles\" WHERE \"ValidityPeriodDefault\" IS NOT NULL"));
            Assert.Equal(resolvesBefore, await ResolvesAsync(app, s));
        });

        /// <summary>
        /// Down keeps the profile, with its links, once something uses it (here a CA's EST moved to it
        /// after the upgrade), and drops the column.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public Task Down_keeps_the_profile_while_a_configuration_uses_it_and_drops_the_column() => InDatabaseAsync(async app =>
        {
            var s = new Seeded();
            await MigrateThroughAsync(app, Before);
            await SeedAsync(app, s);
            await MigrateThroughAsync(app, Migration);
            await ExecAsync(app, $"UPDATE \"CaProtocolConfigs\" SET \"CertProfileId\" = {Added} WHERE \"CaId\" = '{s.CaA}' AND \"Protocol\" = 'EST';");

            await app.GetService<IMigrator>().MigrateAsync(MigrationId(app, Before));

            Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CertProfiles\" WHERE \"Id\" = {Added}"));
            Assert.Equal(2, await ScalarAsync(app, $"SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\" WHERE \"CertProfileId\" = {Added}"));
            Assert.Equal(0, await ScalarAsync(app, ColumnCount));
            await MigrateToLatestAsync(app, "application");
        });

        /// <summary>An empty database stays empty: bootstrap seeds the profile itself.</summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public Task The_migration_leaves_an_empty_database_empty() => InDatabaseAsync(async app =>
        {
            await MigrateThroughAsync(app, Before);
            const string Rows = "SELECT (SELECT count(*) FROM \"CertProfiles\") + (SELECT count(*) FROM \"RequestProfiles\") "
                + "+ (SELECT count(*) FROM \"AllowedCertProfileSigningProfiles\")";
            Assert.Equal(0, await ScalarAsync(app, Rows));
            await MigrateThroughAsync(app, Migration);
            Assert.Equal(0, await ScalarAsync(app, Rows));
        });

        /// <summary>
        /// A fresh install and one upgraded from 0.4.7-dev.1.12 (TLS Server, its signing profile link
        /// and the EST request profile seeded as that version's bootstrap wrote them, through the same
        /// catalog and lists) end with the same TLS Server, TLS Server and Client and links. They differ
        /// in exactly two things: a new install's EST request profile defaults to TLS Server and Client
        /// and allows TLS Server, where an upgraded one still defaults to TLS Server with no allowed
        /// list; and a new install's default validity is 365 days where an upgraded one's is empty.
        /// </summary>
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_fresh_install_and_an_untouched_upgrade_differ_only_in_the_EST_request_profile_and_the_default_validity()
        {
            const string Rows =
                "SELECT string_agg((to_jsonb(t) - 'Id' - 'CreatedAt' - 'UpdatedAt' - 'ValidityPeriodDefault')::text, E'\\n' ORDER BY t.\"Name\"::text COLLATE \"C\") "
                + "FROM \"CertProfiles\" t WHERE t.\"Name\" IN ('TLS Server', 'TLS Server and Client')";
            const string Defaults =
                "SELECT string_agg(t.\"Name\"::text || '=' || coalesce(t.\"ValidityPeriodDefault\", 'none'), ',' ORDER BY t.\"Name\"::text COLLATE \"C\") "
                + "FROM \"CertProfiles\" t WHERE t.\"Name\" IN ('TLS Server', 'TLS Server and Client')";
            const string Est =
                "SELECT d.\"Name\"::text || ' allows ' || coalesce((SELECT string_agg(a.\"Name\"::text, ',') FROM \"CertProfiles\" a "
                + "WHERE r.\"AllowedCertProfileIds\" LIKE '%' || a.\"Id\"::text || '%'), '') "
                + "FROM \"RequestProfiles\" r JOIN \"CertProfiles\" d ON d.\"Id\" = r.\"DefaultCertProfileId\" WHERE r.\"Name\" = 'Enterprise Server (EST)'";
            const string EstRest =
                "SELECT (to_jsonb(r) - 'Id' - 'CreatedAt' - 'UpdatedAt' - 'DefaultCertProfileId' - 'AllowedCertProfileIds' - 'Description' - 'SubjectDnRules' - 'SanRules')::text "
                + "FROM \"RequestProfiles\" r WHERE r.\"Name\" = 'Enterprise Server (EST)'";
            const string Links =
                "SELECT c.\"Name\"::text FROM \"AllowedCertProfileSigningProfiles\" l JOIN \"CertProfiles\" c ON c.\"Id\" = l.\"CertProfileId\" "
                + "WHERE c.\"Name\" IN ('TLS Server', 'TLS Server and Client')";

            async Task<(string Rows, string Defaults, string Est, string EstRest, List<string> Links)> ReadAsync(ModularCADbContext app)
                => (await TextAsync(app, Rows), await TextAsync(app, Defaults), await TextAsync(app, Est), await TextAsync(app, EstRest), await TextsAsync(app, Links));

            (string Rows, string Defaults, string Est, string EstRest, List<string> Links) fresh = default, upgraded = default;
            await InDatabaseAsync(async app =>
            {
                await MigrateToLatestAsync(app, "application");
                ModularCA.Bootstrap.BootstrapProfileSeeder.LoadOidsToDb(app, ModularCA.Shared.Utils.YamlOIDLoader.GetDefaultOIDConfig());
                var signing = new SigningProfileEntity { Name = "Root Signing", AllowedAlgorithms = "[]", AllowedEKUs = "[]" };
                app.SigningProfiles.Add(signing);
                await app.SaveChangesAsync();
                ModularCA.Bootstrap.BootstrapProfileSeeder.SeedStandardCertProfiles(app, signing);
                ModularCA.Bootstrap.BootstrapProfileSeeder.SeedDefaultRequestProfiles(app);
                fresh = await ReadAsync(app);
            });
            await InDatabaseAsync(async app =>
            {
                await MigrateThroughAsync(app, Before);
                ModularCA.Bootstrap.BootstrapProfileSeeder.LoadOidsToDb(app, ModularCA.Shared.Utils.YamlOIDLoader.GetDefaultOIDConfig());
                var signing = new SigningProfileEntity { Name = "Root Signing", AllowedAlgorithms = "[]", AllowedEKUs = "[]" };
                app.SigningProfiles.Add(signing);
                await app.SaveChangesAsync();
                var tls = Guid.NewGuid();
                var standard = Assert.Single(ModularCA.Shared.Utils.StandardCertProfiles.All, p => p.Name == ModularCA.Shared.Utils.StandardCertProfiles.TlsServer);
                var lists = ModularCA.Bootstrap.SetupAlgorithmLists.Classical;
                await ExecAsync(app,
                    "INSERT INTO \"CertProfiles\" (\"Id\",\"Name\",\"Description\",\"IsCaProfile\",\"KeyUsages\",\"ExtendedKeyUsages\",\"ValidityPeriodMin\",\"ValidityPeriodMax\","
                    + "\"AllowedKeyAlgorithms\",\"AllowedKeySizes\",\"AllowedSignatureAlgorithms\",\"CreatedAt\",\"Revision\",\"UpdatedAt\",\"CanBeDeleted\",\"ProfileHash\","
                    + "\"CtEnabled\",\"AllowWildcard\",\"InheritanceEnabled\",\"ExpiryNeverWarn\",\"ExpiryWarningOverridesParent\") VALUES ("
                    + $"'{tls}','{standard.Name}','{standard.Description}',false,"
                    + $"'{ModularCA.Bootstrap.BootstrapProfileSeeder.SetupAllowedStandardOidsJson(standard.KeyUsages, app)}',"
                    + $"'{ModularCA.Bootstrap.BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(standard.ExtendedKeyUsages, app)}',"
                    + $"'{ModularCA.Shared.Utils.StandardCertProfiles.ValidityPeriodMin}','{standard.ValidityPeriodMax}',"
                    + $"'{JsonSerializer.Serialize(lists.EndEntityKeys)}','{JsonSerializer.Serialize(lists.EndEntityKeySizes)}','{JsonSerializer.Serialize(lists.EndEntitySignatures)}',"
                    + "now(),0,now(),true,'',false,false,false,false,false);");
                app.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity { CertProfileId = tls, SigningProfileId = signing.Id });
                // As the 0.4.7-dev.1.12 seeder wrote it, but for its name rules, which are compared elsewhere.
                app.RequestProfiles.Add(new RequestProfileEntity { Name = "Enterprise Server (EST)", SubjectDnRules = "[]", SanRules = "{}", DefaultCertProfileId = tls });
                await app.SaveChangesAsync();
                await MigrateToLatestAsync(app, "application");
                upgraded = await ReadAsync(app);
            });

            Assert.Equal(fresh.Rows, upgraded.Rows);
            Assert.Equal(fresh.Links, upgraded.Links);
            Assert.Equal(["TLS Server", "TLS Server and Client"], fresh.Links);
            Assert.Equal(fresh.EstRest, upgraded.EstRest);
            // The two differences.
            Assert.Equal("TLS Server and Client allows TLS Server", fresh.Est);
            Assert.Equal("TLS Server allows ", upgraded.Est);
            Assert.Equal("TLS Server=P365D,TLS Server and Client=P365D", fresh.Defaults);
            Assert.Equal("TLS Server=none,TLS Server and Client=none", upgraded.Defaults);
        }
    }

    /// <summary>Folding the system tenant into the instance: a fresh database, a missing policy row, the preconditions that refuse it, and the rehearsal on a restored dump.</summary>
    [Trait("Category", "PostgreSQL")]
    [Trait(TestTier.Name, TestTier.Slow)]
    [Collection(PostgresLane.Six)]
    public sealed class Folds
    {
        [RequiresEnvironmentFact(ServerVariable)]
        public async Task A_fresh_database_migrates_and_the_fold_changes_nothing()
        {
            var server = Environment.GetEnvironmentVariable(ServerVariable)!;
            var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
            await CreateDatabaseAsync(server, appName);
            try
            {
                await using var app = CreateApp(WithDatabase(server, appName));
                await MigrateThroughAsync(app, FoldSystemTenant);
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"Tenants\""));
                // Bootstrap seeds the policy with the wizard's values; the fold must not pre-empt it.
                Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
                await MigrateToLatestAsync(app, "application");
            }
            finally
            {
                NpgsqlConnection.ClearAllPools();
                await DropDatabaseAsync(server, appName);
            }
        }

        [RequiresEnvironmentFact(ServerVariable)]
        public async Task An_upgrade_without_a_security_policy_row_gets_one_with_the_system_tenants_values()
        {
            var failure = await FoldAsync(Seed030Sql, FoldSystemTenant, async app =>
            {
                var defaults = new ModularCA.Shared.Entities.SecurityPolicyEntity();
                Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
                Assert.Equal(1, await ScalarAsync(app,
                    $"SELECT count(*) FROM \"SecurityPolicy\" WHERE \"MaxFailedLoginAttempts\" = {defaults.MaxFailedLoginAttempts} "
                    + $"AND \"KeystoreScryptN\" = {defaults.KeystoreScryptN} AND \"UserQuorum\" = {defaults.UserQuorum} "
                    + "AND \"RequireKeyCeremony\" AND \"CeremonyRequiredApprovals\" = 3 AND \"UserCeremonyRequiredApprovals\" = 2"));
            });
            Assert.Null(failure);
        }

        /// <summary>
        /// Each precondition refuses its own shape, names it, and rolls back: the fold is not
        /// recorded and the system tenant is still there.
        /// </summary>
        [RequiresEnvironmentTheory(ServerVariable)]
        [MemberData(nameof(RefusedFolds), MemberType = typeof(PostgresUpgradeHarnessTests))]
        public async Task A_precondition_refuses_the_fold_and_nothing_is_applied(string precondition, string offendingSql, string expected)
        {
            var failure = await FoldAsync(Seed030Sql + SeedFoldSql + offendingSql, FoldSystemTenant, async app =>
            {
                Assert.DoesNotContain(await app.Database.GetAppliedMigrationsAsync(), m => m.EndsWith("_" + FoldSystemTenant, StringComparison.Ordinal));
                Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"Tenants\" WHERE \"Id\" = '{SystemTenant}'"));
                Assert.Equal(4, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\" WHERE \"Name\" LIKE 'org-system-%'"));
            });

            Assert.NotNull(failure);
            Assert.EndsWith("_" + FoldSystemTenant, failure!.Migration, StringComparison.Ordinal);
            var raised = Assert.IsType<PostgresException>(failure.Error.GetBaseException());
            Assert.True(raised.MessageText.Contains(expected, StringComparison.Ordinal), $"{precondition}: {raised.MessageText}");
        }

        [RequiresEnvironmentFact(RehearsalVariable)]
        public async Task A_restored_dump_migrates_to_latest_without_losing_rows()
        {
            await using var app = CreateApp(Environment.GetEnvironmentVariable(RehearsalVariable)!);
            var ownership = await SchemaOwnership.ProbeAsync(app.Database.GetDbConnection(), DatabaseKind.Application);
            Assert.True(ownership.IsSound,
                "The rehearsal copy does not reproduce staging's ownership; restore it with pg_restore --role=<service role> "
                + "and connect as the service role. " + SchemaOwnership.RefusalMessage(ownership, null));

            var before = await CountsAsync(app);
            await MigrateThroughAsync(app, InstanceUniqueCaNames);
            var after = await CountsAsync(app);

            // The fold removes the system tenant and its four org-system-* groups, and nothing else.
            Assert.Equal(before with { Tenants = before.Tenants - 1, Groups = before.Groups - 4 }, after);
            Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name = 'IsSystemTenant'"));
            Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\" WHERE \"Name\" LIKE 'org-system-%'"));
            Assert.Equal(0, await ScalarAsync(app,
                "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name IN ('MaxCertificateAuthorities','MaxCertificatesTotal','MaxUsers')"));
            Assert.Equal(2, await ScalarAsync(app,
                "SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname IN ('IX_CertificateAuthorities_Label','IX_CertificateAuthorities_Name') AND indexdef LIKE 'CREATE UNIQUE INDEX%'"));
            await MigrateToLatestAsync(app, "application");

            var auditConnection = Environment.GetEnvironmentVariable(RehearsalAuditVariable);
            if (!string.IsNullOrWhiteSpace(auditConnection))
            {
                await using var audit = CreateAudit(auditConnection);
                var auditOwnership = await SchemaOwnership.ProbeAsync(audit.Database.GetDbConnection(), DatabaseKind.Audit);
                Assert.True(auditOwnership.IsSound, SchemaOwnership.RefusalMessage(auditOwnership, null));
                await MigrateToLatestAsync(audit, "audit");
            }
        }
    }

    /// <summary>
    /// What <see cref="SeedSecondOrganisationSql"/> must become at the latest names: two spaces
    /// with their settings as they were; each one's CAs, groups (renamed <c>space-&lt;slug&gt;-*</c>,
    /// members kept), profiles and open ceremony on that space; the instance CAs and groups on the
    /// instance; and the instance policy equal to the system tenant's, read through the resolver.
    /// </summary>
    private static async Task AssertTwoSpacesAsync(ModularCADbContext app)
    {
        var refuse = (int)ModularCA.Shared.Enums.ValidityCeilingBehavior.Refuse;
        var shorten = (int)ModularCA.Shared.Enums.ValidityCeilingBehavior.Shorten;
        Assert.Equal(
            $"{OrgTenant}|Acme|acme|true|false|2|-|825|{refuse}; {SecondOrgTenant}|Initech|initech|true|true|4|3|397|{shorten}",
            await TextAsync(app, """
                SELECT string_agg(concat_ws('|', "Id", "Name", "Slug", "IsEnabled"::text, "RequireKeyCeremony"::text, "CeremonyRequiredApprovals",
                    coalesce("UserCeremonyRequiredApprovals"::text, '-'), "MaxValidityDays", "ValidityCeilingBehavior"), '; ' ORDER BY "Id") FROM "Spaces"
                """));

        Assert.Equal($"acme-root={OrgTenant}; initech-root={SecondOrgTenant}; ops-ssh=instance; system-signing-ca=instance",
            await TextAsync(app, """SELECT string_agg("Label"::text || '=' || coalesce("SpaceId"::text, 'instance'), '; ' ORDER BY "Label"::text COLLATE "C") FROM "CertificateAuthorities" """));

        async Task<string> Groups(string where) => await TextAsync(app,
            $"SELECT string_agg(\"Name\" || '=' || \"DisplayName\", '; ' ORDER BY \"Name\"::text COLLATE \"C\") FROM \"CaGroups\" WHERE {where}");
        Assert.Equal("ca-acme-root-admin=CA acme-root Admin; space-acme-admin=Space Acme Admin", await Groups($"\"SpaceId\" = '{OrgTenant}'"));
        Assert.Equal("ca-initech-root-admin=CA initech-root Admin; space-initech-admin=Space Initech Admin; space-initech-user=Space Initech User",
            await Groups($"\"SpaceId\" = '{SecondOrgTenant}'"));
        Assert.Equal(6, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\" WHERE \"SpaceId\" IS NULL"));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\" WHERE \"Name\" LIKE 'org-%'"));
        Assert.Equal(3, await ScalarAsync(app,
            $"SELECT count(*) FROM \"CaGroupMembers\" WHERE \"UserId\" = '{Operator}' AND \"GroupId\" IN ('{OrgAdminGroup}','{CaAdminGroup}','{SecondOrgAdminGroup}')"));

        foreach (var (profile, space, ca) in new[] { (AcmeProfile, OrgTenant, RootCa), (SecondProfile, SecondOrgTenant, SecondRootCa) })
            Assert.Equal(1, await ScalarAsync(app,
                $"SELECT count(*) FROM \"CertProfiles\" WHERE \"Id\" = '{profile}' AND \"SpaceId\" = '{space}' AND \"CertificateAuthorityId\" = '{ca}'"));
        foreach (var (ceremony, space, key) in new[] { (AcmeCeremony, OrgTenant, "SpaceId"), (SecondCeremony, SecondOrgTenant, "spaceId") })
            Assert.Equal(1, await ScalarAsync(app,
                $"SELECT count(*) FROM \"KeyCeremonies\" WHERE \"Id\" = '{ceremony}' AND \"SpaceId\" = '{space}' AND \"Status\" = 'Pending' "
                + $"AND (\"ParametersJson\"::jsonb ->> '{key}') = '{space}'"));

        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
        var resolver = new EffectivePolicyResolver(app);
        static (bool, int, int, ModularCA.Shared.Enums.ValidityCeilingBehavior, int?) Values(EffectivePolicy? p) =>
            (p!.RequireKeyCeremony, p.CeremonyRequiredApprovals, p.MaxValidityDays, p.ValidityCeilingBehavior, p.UserCeremonyRequiredApprovals);
        Assert.Equal((true, 3, 0, ModularCA.Shared.Enums.ValidityCeilingBehavior.Shorten, (int?)2), Values(await resolver.ResolveAsync(null)));
        Assert.Equal(Values(await resolver.ResolveAsync(null)), Values(await resolver.ResolveForCaAsync(SysCa)));
        Assert.Equal((false, 2, 825, ModularCA.Shared.Enums.ValidityCeilingBehavior.Refuse, (int?)null), Values(await resolver.ResolveForCaAsync(RootCa)));
        Assert.Equal((true, 4, 397, ModularCA.Shared.Enums.ValidityCeilingBehavior.Shorten, (int?)3), Values(await resolver.ResolveForCaAsync(SecondRootCa)));
    }

    /// <summary>
    /// The application database still holds only the baseline: the history, the table
    /// <c>RetireTenantHostnames</c> drops, the column <c>FoldSystemTenant</c> drops, and the table
    /// and column <c>RenameTenantToSpace</c> renames.
    /// </summary>
    private static async Task AssertNothingAppliedAsync(DbContext app)
    {
        Assert.Equal([AppBaseline], (await SchemaVersionGate.ReadAsync(app)).Applied);
        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'TenantHostnames' AND relnamespace = 'public'::regnamespace"));
        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name = 'IsSystemTenant'"));
        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Users' AND column_name = 'ServiceScopeTenantId'"));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Users' AND column_name = 'ServiceScopeSpaceId'"));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM pg_catalog.pg_class WHERE relname = 'Spaces' AND relnamespace = 'public'::regnamespace"));
    }

    /// <summary>
    /// Everything in <c>public</c>, so two reads compare equal only when nothing changed: every
    /// relation with its kind and index definition, every column with its type, nullability and
    /// default, every constraint's definition, and an md5 of each table's rows as text, in a stable
    /// order.
    /// </summary>
    private static async Task<List<string>> FingerprintAsync(DbContext db)
    {
        var lines = await TextsAsync(db, """
            SELECT 'relation ' || c.relname::text || ' ' || c.relkind::text || ' ' || coalesce(pg_catalog.pg_get_indexdef(c.oid), '')
              FROM pg_catalog.pg_class c WHERE c.relnamespace = 'public'::regnamespace
            UNION ALL
            SELECT 'column ' || c.relname || '.' || a.attname || ' ' || pg_catalog.format_type(a.atttypid, a.atttypmod) || ' '
                   || a.attnotnull::text || ' ' || coalesce(pg_catalog.pg_get_expr(d.adbin, d.adrelid), '')
              FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
              LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
             WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0 AND NOT a.attisdropped
            UNION ALL
            SELECT 'constraint ' || conname || ' ' || pg_catalog.pg_get_constraintdef(oid)
              FROM pg_catalog.pg_constraint WHERE connamespace = 'public'::regnamespace
            """);
        foreach (var table in await TextsAsync(db, "SELECT quote_ident(relname) FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p')"))
            lines.Add($"rows {table} " + await TextAsync(db, $"SELECT md5(coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), '')) FROM {table} t"));
        return lines;
    }

    /// <summary>
    /// No client session holds a lock in the database, and a new connection takes ACCESS EXCLUSIVE
    /// on the history and the tables the migrations alter at once.
    /// </summary>
    private static async Task AssertNoLockHeldAsync(string connectionString)
    {
        await using var probe = new NpgsqlConnection(connectionString);
        await probe.OpenAsync();
        await using (var held = new NpgsqlCommand("""
            SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
             WHERE l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
               AND a.backend_type = 'client backend' AND l.pid <> pg_backend_pid()
            """, probe))
            Assert.Equal(0L, Convert.ToInt64(await held.ExecuteScalarAsync()));
        await using var transaction = await probe.BeginTransactionAsync();
        var tables = await TextsOnAsync(probe, transaction, """
            SELECT quote_ident(relname) FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p')
            """);
        await using (var lockAll = new NpgsqlCommand(
            $"SET LOCAL lock_timeout = '5s'; LOCK TABLE {string.Join(", ", tables)} IN ACCESS EXCLUSIVE MODE", probe, transaction))
            await lockAll.ExecuteNonQueryAsync();
        await transaction.RollbackAsync();
    }

    /// <summary>The first column of every row of <paramref name="sql"/> on an open connection.</summary>
    private static async Task<List<string>> TextsOnAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, string sql)
    {
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        var values = new List<string>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
            values.Add(reader.GetString(0));
        return values;
    }

    /// <summary>
    /// What the fold must leave, read in SQL at the fold's own stage: no system tenant and the
    /// column gone; every row that named it on the instance (a null tenant); the org-system-*
    /// groups, their grants and roles gone; the instance policy equal to the SYSTEM tenant's
    /// values (scopes are independent, nothing merged) and the organisation's unchanged; and
    /// RESTRICT on the tenant foreign keys.
    /// </summary>
    private static async Task AssertFoldedAsync(DbContext app)
    {
        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"Tenants\""));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name = 'IsSystemTenant'"));
        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"Tenants\" WHERE \"Id\" = '{OrgTenant}' AND NOT \"RequireKeyCeremony\" AND \"CeremonyRequiredApprovals\" = 2 "
            + $"AND \"UserCeremonyRequiredApprovals\" IS NULL AND \"MaxValidityDays\" = 825 AND \"ValidityCeilingBehavior\" = {(int)ModularCA.Shared.Enums.ValidityCeilingBehavior.Refuse}"));

        Assert.Equal(1, await ScalarAsync(app, "SELECT count(*) FROM \"SecurityPolicy\""));
        Assert.Equal(1, await ScalarAsync(app,
            "SELECT count(*) FROM \"SecurityPolicy\" WHERE \"RequireKeyCeremony\" AND \"CeremonyRequiredApprovals\" = 3 "
            + $"AND \"UserCeremonyRequiredApprovals\" = 2 AND \"MaxValidityDays\" = 0 AND \"ValidityCeilingBehavior\" = {(int)ModularCA.Shared.Enums.ValidityCeilingBehavior.Shorten} "
            + "AND \"UserQuorum\" = 1"));

        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CertificateAuthorities\" WHERE \"Id\" = '{RootCa}' AND \"TenantId\" = '{OrgTenant}'"));
        Assert.Equal(2, await ScalarAsync(app, $"SELECT count(*) FROM \"CertificateAuthorities\" WHERE \"Id\" IN ('{SysCa}','{SshCa}') AND \"TenantId\" IS NULL"));

        Assert.Equal(8, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\""));
        Assert.Equal(6, await ScalarAsync(app,
            $"SELECT count(*) FROM \"CaGroups\" WHERE \"TenantId\" IS NULL AND \"Id\" IN ('{SystemGroup}','{SysAdminGroup}','{SysOperatorGroup}','{SysAuditorGroup}','{SysCaAdminGroup}','{SshAdminGroup}')"));
        Assert.Equal(2, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroups\" WHERE \"TenantId\" = '{OrgTenant}' AND \"Id\" IN ('{OrgAdminGroup}','{CaAdminGroup}')"));
        Assert.Equal(0, await ScalarAsync(app,
            $"SELECT count(*) FROM \"CaGroups\" WHERE \"Id\" IN ('{OrgSystemAdmin}','{OrgSystemOperator}','{OrgSystemAuditor}','{OrgSystemUser}')"));
        Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"CapabilityGrants\" WHERE \"GroupId\" IN ('{OrgSystemAdmin}','{OrgSystemOperator}')"));
        Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM \"RoleAssignments\" WHERE \"GroupId\" = '{OrgSystemAdmin}'"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CapabilityGrants\" WHERE \"GroupId\" = '{SysAdminGroup}'"));

        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"KerberosRealms\" WHERE \"Id\" = '{Realm}' AND \"TenantId\" IS NULL"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"Roles\" WHERE \"Id\" = '{CustomRole}' AND \"TenantId\" IS NULL"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"RoleAssignments\" WHERE \"Id\" = '{SysAdminRoleAssignment}' AND \"TenantId\" IS NULL"));
        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"UserCapabilityGrants\" WHERE \"Id\" = '{CaScopedGrant}' AND \"TenantId\" IS NULL AND \"CertificateAuthorityId\" = '{SysCa}'"));
        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"CertProfiles\" WHERE \"Id\" = '{BoundProfile}' AND \"TenantId\" IS NULL AND \"CertificateAuthorityId\" = '{SysCa}'"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"EnrollmentTokens\" WHERE \"Id\" = '{Token}' AND \"TenantId\" IS NULL"));
        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"KeyCeremonies\" WHERE \"Id\" = '{ExecutedCeremony}' AND \"TenantId\" IS NULL AND strpos(\"ParametersJson\", '{SystemTenant}') > 0"));
        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"Users\" WHERE \"Id\" = '{ServiceIdentity}' AND \"ServiceScopeTenantId\" IS NULL AND \"ServiceScopeCaId\" = '{SysCa}'"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"Users\" WHERE \"Id\" = '{Operator}'"));
        Assert.Equal(2, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroupMembers\" WHERE \"UserId\" = '{Operator}'"));

        foreach (var fk in new[] { "FK_CertificateAuthorities_Tenants_TenantId", "FK_KerberosRealms_Tenants_TenantId", "FK_Roles_Tenants_TenantId",
                     "FK_RoleAssignments_Tenants_TenantId", "FK_UserCapabilityGrants_Tenants_TenantId" })
            Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = '{fk}' AND confdeltype = 'r'"));
    }

    /// <summary>
    /// What 0.4.0 S4 must leave, read in SQL at its own stage: plain unique indexes on CA Label and
    /// Name over all rows, the raw unique index on lower(Label), the non-unique TenantId index
    /// behind the foreign key, none of the four per-tenant and instance-only indexes, and no tenant
    /// quota columns. A space CA may not take an instance CA's label, nor a CA a deleted CA's name.
    /// </summary>
    private static async Task AssertInstanceUniqueAsync(DbContext app)
    {
        foreach (var index in new[] { "IX_CertificateAuthorities_Label", "IX_CertificateAuthorities_Name" })
            Assert.Equal(1, await ScalarAsync(app,
                $"SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = '{index}' AND indexdef LIKE 'CREATE UNIQUE INDEX%' AND indexdef NOT LIKE '% WHERE %'"));
        Assert.Equal(1, await ScalarAsync(app,
            "SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = 'IX_CertificateAuthorities_TenantId' AND indexdef NOT LIKE 'CREATE UNIQUE INDEX%'"));
        Assert.Equal(1, await ScalarAsync(app,
            "SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = 'IX_CertificateAuthorities_LabelLower' AND indexdef LIKE 'CREATE UNIQUE INDEX%' AND indexdef LIKE '%lower(%'"));
        foreach (var index in new[] { "IX_CertificateAuthorities_TenantId_Label", "IX_CertificateAuthorities_TenantId_Name",
                     "IX_CertificateAuthorities_Label_Instance", "IX_CertificateAuthorities_Name_Instance" })
            Assert.Equal(0, await ScalarAsync(app, $"SELECT count(*) FROM pg_catalog.pg_indexes WHERE indexname = '{index}'"));
        Assert.Equal(0, await ScalarAsync(app,
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'Tenants' AND column_name IN ('MaxCertificateAuthorities','MaxCertificatesTotal','MaxUsers')"));

        var duplicate = await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
            "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"TenantId\",\"IsDeleted\") "
            + $"VALUES (gen_random_uuid(),'Another','system-signing-ca',false,'Root',true,'Software',false,'{OrgTenant}',false)"));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, duplicate.SqlState);

        await ExecAsync(app, $"UPDATE \"CertificateAuthorities\" SET \"IsDeleted\" = true WHERE \"Id\" = '{SshCa}'");
        var reused = await Assert.ThrowsAsync<PostgresException>(() => ExecAsync(app,
            "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"TenantId\",\"IsDeleted\") "
            + "VALUES (gen_random_uuid(),'Ops SSH','ops-ssh-2',false,'SSH',true,'Software',true,NULL,false)"));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, reused.SqlState);
    }

    /// <summary>The tables S6 renames a column of, the column, and the columns whose values S6 may change.</summary>
    private static readonly (string Table, string Column, string[] Changed)[] RenamedColumns =
    [
        ("CaGroups", "TenantId", ["Name", "DisplayName"]), ("CertProfiles", "TenantId", []), ("CertificateAuthorities", "TenantId", []),
        ("EnrollmentTokens", "TenantId", []), ("KerberosRealms", "TenantId", []), ("KeyCeremonies", "TenantId", ["ParametersJson", "OperationType"]),
        ("RoleAssignments", "TenantId", []), ("Roles", "TenantId", []), ("SignerAudit", "TenantId", []),
        ("UserCapabilityGrants", "TenantId", []), ("Users", "ServiceScopeTenantId", []),
    ];

    /// <summary>
    /// Every row of every table S6 touches, as jsonb text in a stable order, read before the rename
    /// with the old column given its new name, or after it as it is, so the two compare equal when
    /// no value moved. Columns S6 rewrites on purpose are left out; their checks are explicit.
    /// </summary>
    private static async Task<List<string>> RowValuesAsync(DbContext app, bool renamed)
    {
        var values = new List<string>();
        foreach (var (table, column, changed) in RenamedColumns)
        {
            var newColumn = column.Replace("Tenant", "Space", StringComparison.Ordinal);
            var except = string.Concat(changed.Select(c => $" - '{c}'"));
            var row = renamed
                ? $"(to_jsonb(t){except})"
                : $"((to_jsonb(t) - '{column}'{except}) || jsonb_build_object('{newColumn}', t.\"{column}\"))";
            values.Add(table + ": " + await TextAsync(app, $"SELECT coalesce(string_agg({row}::text, ' ; ' ORDER BY t.\"Id\"), '') FROM \"{table}\" t"));
        }
        values.Add("Spaces: " + await TextAsync(app,
            $"SELECT coalesce(string_agg(to_jsonb(t)::text, ' ; ' ORDER BY t.\"Id\"), '') FROM \"{(renamed ? "Spaces" : "Tenants")}\" t"));
        return values;
    }

    /// <summary>
    /// What 0.4.0 S6 must leave, read at its own stage: every value where it was under the new
    /// names; no catalog name or definition in <c>public</c> that says tenant (an index's own
    /// column names are left out: PostgreSQL keeps them from the index's creation through a
    /// column rename, and its definition, which is checked, uses the new name); every stored
    /// ceremony read by the real classes with its space ids, equal to its 0.4.0 shape; no
    /// <c>TenantPolicyChange</c> left; the space's <c>org-*</c> groups renamed as new spaces name
    /// them, with their members, and nothing else renamed; old signer audit rows keeping their token.
    /// </summary>
    private static async Task AssertRenamedAsync(DbContext app, List<string> before)
    {
        Assert.Equal(before, await RowValuesAsync(app, renamed: true));

        Assert.Equal("", await TextAsync(app, """
            SELECT coalesce(string_agg(n, ', ' ORDER BY n), '') FROM (
                SELECT c.relname::text AS n FROM pg_catalog.pg_class c WHERE c.relnamespace = 'public'::regnamespace
                UNION ALL SELECT a.attname::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind NOT IN ('i', 'I') AND a.attnum > 0 AND NOT a.attisdropped
                UNION ALL SELECT conname::text FROM pg_catalog.pg_constraint WHERE connamespace = 'public'::regnamespace
                UNION ALL SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE connamespace = 'public'::regnamespace
                UNION ALL SELECT indexdef FROM pg_catalog.pg_indexes WHERE schemaname = 'public'
                UNION ALL SELECT tgname::text FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid WHERE c.relnamespace = 'public'::regnamespace
                UNION ALL SELECT viewname::text FROM pg_catalog.pg_views WHERE schemaname = 'public'
                UNION ALL SELECT proname::text FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace
            ) x WHERE n ILIKE '%tenant%'
            """));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"KeyCeremonies\" WHERE \"ParametersJson\" ILIKE '%tenantid%' OR \"OperationType\" ILIKE '%tenant%'"));
        Assert.Equal(2, await ScalarAsync(app, "SELECT count(*) FROM \"KeyCeremonies\" WHERE \"OperationType\" = 'SpacePolicyChange'"));

        async Task<string> Parameters(Guid id) => await TextAsync(app, $"SELECT \"ParametersJson\" FROM \"KeyCeremonies\" WHERE \"Id\" = '{id}'");
        foreach (var (id, current) in new[]
                 {
                     (ControlledCeremony, F.ControlledUserChange), (CaCeremony, F.KeyCeremony), (SshCeremony, F.SshKeyCeremony),
                     (RevokeCeremony, F.RevokeCa), (PolicyCeremony, F.SpacePolicyChange), (InstancePolicyCeremony, F.InstancePolicyChange),
                     (QuorumCeremony, F.CaUserQuorumChange),
                 })
            Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(
                System.Text.Json.Nodes.JsonNode.Parse(await Parameters(id)), System.Text.Json.Nodes.JsonNode.Parse(current)), $"ceremony {id}");

        var controlled = CeremonyParametersJson.Read<ControlledUserChangeParameters>(await Parameters(ControlledCeremony))!;
        Assert.Equal((F.SpaceA, F.SpaceB), (controlled.SpaceId, controlled.MintedTierSpaceId));
        Assert.Equal(F.SpaceA, CeremonyParametersJson.Read<KeyCeremonyParameters>(await Parameters(CaCeremony))!.SpaceId);
        Assert.Equal(F.SpaceA, CeremonyParametersJson.Read<SshKeyCeremonyParameters>(await Parameters(SshCeremony))!.SpaceId);
        Assert.Equal(F.SpaceA, CeremonyParametersJson.ReadSpaceId(await Parameters(SshCeremony)));
        Assert.Equal(F.SpaceA, CeremonyParametersJson.Read<RevokeCaCeremonyParameters>(await Parameters(RevokeCeremony))!.SpaceId);
        Assert.Equal(F.SpaceA, CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(await Parameters(PolicyCeremony))!.SpaceId);
        Assert.Equal(F.SpaceA, CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(await Parameters(QuorumCeremony))!.SpaceId);
        var instance = CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(await Parameters(InstancePolicyCeremony))!;
        Assert.Null(instance.SpaceId);
        Assert.Equal(F.InstanceCa, Assert.Single(instance.CaUserQuorums).CaId);
        Assert.Equal(SystemTenant, CeremonyParametersJson.ReadSpaceId(await Parameters(ExecutedCeremony)));

        Assert.Equal(
            "ca-acme-root-admin=CA acme-root Admin; org-globex-admin=Org Globex Admin; space-acme-admin=Space Acme Admin; "
            + "space-acme-auditor=Space Acme Auditor; space-acme-operator=Space Acme Operator; space-acme-user=Acme PKI users",
            await TextAsync(app, $"SELECT string_agg(\"Name\" || '=' || \"DisplayName\", '; ' ORDER BY \"Name\"::text COLLATE \"C\") FROM \"CaGroups\" WHERE \"SpaceId\" = '{OrgTenant}'"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroups\" WHERE \"Id\" = '{OrgAdminGroup}' AND \"Name\" = 'space-acme-admin'"));
        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroupMembers\" WHERE \"GroupId\" = '{OrgAdminGroup}' AND \"UserId\" = '{Operator}'"));
        Assert.Equal(0, await ScalarAsync(app, "SELECT count(*) FROM \"CaGroups\" WHERE \"Name\" LIKE 'space-%' AND \"SpaceId\" IS NULL"));

        Assert.Equal(1, await ScalarAsync(app,
            $"SELECT count(*) FROM \"SignerAudit\" WHERE \"SpaceId\" = '{OrgTenant}' AND \"EffectiveScope\" = '{ModularCA.Shared.Entities.SignerAuditEntity.TenantScope}'"));
    }

    /// <summary>
    /// The model at this build's latest migration names exactly what the catalog has: every table,
    /// column, primary, unique, foreign and check constraint, and index. The raw
    /// <c>IX_CertificateAuthorities_LabelLower</c>, outside the model, is the only extra index.
    /// </summary>
    private static async Task AssertCatalogMatchesModelAsync(ModularCADbContext app)
    {
        var model = app.GetService<Microsoft.EntityFrameworkCore.Metadata.IDesignTimeModel>().Model.GetRelationalModel();
        var tables = model.Tables.ToList();
        Assert.Equal(tables.Select(t => t.Name).Order(StringComparer.Ordinal),
            await TextsAsync(app, "SELECT relname::text FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p') AND relname <> '__EFMigrationsHistory'"));

        foreach (var table in tables)
            Assert.Equal(table.Columns.Select(c => c.Name).Where(n => n != "xmin").Order(StringComparer.Ordinal),
                await TextsAsync(app, $"SELECT attname::text FROM pg_catalog.pg_attribute WHERE attrelid = 'public.\"{table.Name}\"'::regclass AND attnum > 0 AND NOT attisdropped"));

        var keys = tables.SelectMany(t => t.UniqueConstraints.Select(u => u.Name)
            .Concat(t.PrimaryKey is { } pk ? [pk.Name] : [])
            .Concat(t.ForeignKeyConstraints.Select(f => f.Name))
            .Concat(t.CheckConstraints.Select(c => c.Name!))).Distinct().Order(StringComparer.Ordinal);
        Assert.Equal(keys, await TextsAsync(app,
            "SELECT conname::text FROM pg_catalog.pg_constraint WHERE connamespace = 'public'::regnamespace AND contype IN ('p','u','f','c') AND conrelid <> 'public.\"__EFMigrationsHistory\"'::regclass"));

        var indexes = tables.SelectMany(t => t.Indexes.Select(i => i.Name).Concat(t.UniqueConstraints.Select(u => u.Name)))
            .Append("IX_CertificateAuthorities_LabelLower").Distinct().Order(StringComparer.Ordinal);
        Assert.Equal(indexes, await TextsAsync(app,
            "SELECT indexname::text FROM pg_catalog.pg_indexes WHERE schemaname = 'public' AND tablename <> '__EFMigrationsHistory'"));
    }

    /// <summary>
    /// An LDAP mapping written before 0.4.0 names the space's old <c>org-acme-user</c> group, which
    /// the rename made <c>space-acme-user</c>: sync still grants it, and warns.
    /// </summary>
    private static async Task AssertLegacyLdapMappingStillGrantsAsync(ModularCADbContext app)
    {
        var config = new SystemConfig();
        config.LdapAuth.GroupToRoleMappings = """{"CN=PKI Users,DC=acme,DC=example":"org-acme-user"}""";
        var log = new ModularCA.Tests.Core.Services.LdapSpaceGroupRenameTests.CapturingLogger();
        LdapGroupSyncService.WarnedRenamedGroups.TryRemove("org-acme-user", out _);
        await new LdapGroupSyncService(app, config, null!, log).SyncUserGroupsAsync(Operator, ["CN=PKI Users,DC=acme,DC=example"]);

        Assert.Equal(1, await ScalarAsync(app, $"SELECT count(*) FROM \"CaGroupMembers\" WHERE \"GroupId\" = '{OrgUserGroup}' AND \"UserId\" = '{Operator}'"));
        Assert.Contains(log.Warnings, w => w.Contains("org-acme-user") && w.Contains("space-acme-user"));
    }

    public static TheoryData<string, string, string> RefusedRenames() => new()
    {
        { "P1 not JSON", BadCeremonySql("""{"tenantId": "6d1f3c2a-4b5e-4f60-8a71-0b2c3d4e5f60" """),
            $"The stored parameters of these key ceremonies could not be read as a JSON object with one tenant key each: {BadCeremony} (Executed). " },
        { "P1 not an object", BadCeremonySql("""["tenantId"]"""), $"one tenant key each: {BadCeremony} (Executed)." },
        { "P1 both keys", BadCeremonySql("""{"TenantId":"6d1f3c2a-4b5e-4f60-8a71-0b2c3d4e5f60","SpaceId":"7e2a4d3b-5c6f-4071-9b82-1c3d4e5f6071"}"""),
            $"one tenant key each: {BadCeremony} (Executed)." },
        { "P2 taken", $"""
            INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
                "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
            VALUES (gen_random_uuid(),'space-acme-admin','Hand-made',NULL,NULL,false,false,false,1,0,0,now(),'{OrgTenant}');
            """, "This instance has 1 space group(s) that cannot take their 0.4.0 name: org-acme-admin -> space-acme-admin." },
        { "P2 too long", $"""
            INSERT INTO "Tenants" ("Id","Name","Slug","IsEnabled","IsSystemTenant","CanBeDeleted","CreatedAt","MaxCertificateAuthorities",
                "MaxCertificatesTotal","MaxUsers","MaxValidityDays","ValidityCeilingBehavior","RequireKeyCeremony","CeremonyRequiredApprovals","IsDeleted")
            VALUES ('00000000-0000-0000-0000-00000000a003','Long','{new string('l', 187)}',true,false,true,now(),0,0,0,0,0,true,2,true);
            INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
                "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
            VALUES (gen_random_uuid(),'org-{new string('l', 187)}-operator','Org Long Operator',NULL,'Operator',false,false,true,1,0,0,now(),'00000000-0000-0000-0000-00000000a003');
            """, $"org-{new string('l', 187)}-operator -> space-{new string('l', 187)}-operator" },
    };

    /// <summary>An executed ceremony whose stored parameters are <paramref name="parametersJson"/>, at the baseline's names.</summary>
    private static string BadCeremonySql(string parametersJson) => $"""
        INSERT INTO "KeyCeremonies" ("Id","OperationType","Description","TargetEntityId","InitiatedByUserId","InitiatedByUsername",
            "RequiredApprovals","CurrentApprovals","Status","CreatedAt","ExpiresAt","ParametersJson","ApprovalsJson","TenantId")
        VALUES ('{BadCeremony}','RevokeCa','x','','{Operator}','operator',1,1,'Executed',now(),now(),'{parametersJson}','[]',NULL);
        """;

    public static TheoryData<string, string, string> RefusedUniqueness() => new()
    {
        { "P1", $"UPDATE \"CertificateAuthorities\" SET \"Label\" = 'acme-root' WHERE \"Id\" = '{SshCa}';",
            "This instance has 1 CA label(s) used by more than one CA, counting soft-deleted CAs: acme-root (Acme), acme-root (instance)." },
        { "P1 across spaces", SeedSecondOrganisationSql + $"UPDATE \"CertificateAuthorities\" SET \"Label\" = 'acme-root' WHERE \"Id\" = '{SecondRootCa}';",
            "This instance has 1 CA label(s) used by more than one CA, counting soft-deleted CAs: acme-root (Acme), acme-root (Initech)." },
        { "P1 deleted", "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"TenantId\",\"IsDeleted\") "
            + $"VALUES (gen_random_uuid(),'Old Root','acme-root',false,'Root',false,'Software',false,'{SystemTenant}',true);",
            "acme-root (Acme), acme-root (instance, deleted)" },
        { "P2", $"UPDATE \"CertificateAuthorities\" SET \"Label\" = 'Acme-Root' WHERE \"Id\" = '{SshCa}';",
            "This instance has 1 CA label(s) that differ from another CA's label only in case, counting soft-deleted CAs: |acme-root (Acme)|Acme-Root (instance)" },
        { "P3", $"UPDATE \"CertificateAuthorities\" SET \"Name\" = 'Acme Root CA' WHERE \"Id\" = '{SshCa}';",
            "This instance has 1 CA name(s) used by more than one CA, counting soft-deleted CAs: Acme Root CA (Acme), Acme Root CA (instance)." },
        { "P4", SeedForeignProtocolConfigsSql,
            "This instance has 1 enabled protocol configuration(s) whose signing profile does not issue from the configuration's CA: acme-root EST uses 'Orphan Signing'. |point the protocol at that CA's own signing profile, or disable the protocol" },
        { "P5", SeedForeignTemplatesSql,
            "This instance has 1 enabled certificate template(s) whose signing profile does not issue from the template's CA: 'Workstation' on acme-root uses 'Orphan Signing'. |From 0.4.0 MSAE refuses such a template." },
    };

    public static TheoryData<string, string, string> RefusedFolds() => new()
    {
        { "P1", $"INSERT INTO \"Tenants\" (\"Id\",\"Name\",\"Slug\",\"IsEnabled\",\"IsSystemTenant\",\"CanBeDeleted\",\"CreatedAt\",\"MaxCertificateAuthorities\",\"MaxCertificatesTotal\",\"MaxUsers\",\"MaxValidityDays\",\"ValidityCeilingBehavior\",\"RequireKeyCeremony\",\"CeremonyRequiredApprovals\",\"IsDeleted\") VALUES (gen_random_uuid(),'System 2','system-2',true,true,false,now(),0,0,0,0,0,true,2,true);",
            "This instance has 2 system tenant(s)" },
        { "P3", SeedSecurityPolicySql, "This instance has 2 SecurityPolicy rows" },
        { "P4", $"INSERT INTO \"KeyCeremonies\" (\"Id\",\"OperationType\",\"Description\",\"TargetEntityId\",\"InitiatedByUserId\",\"InitiatedByUsername\",\"RequiredApprovals\",\"CurrentApprovals\",\"Status\",\"CreatedAt\",\"ExpiresAt\",\"ParametersJson\",\"ApprovalsJson\",\"TenantId\") VALUES (gen_random_uuid(),'ControlledUserChange','x','','{Operator}','operator',1,0,'Pending',now(),now() + interval '1 day','{{\"MintedTierTenantId\":\"{SystemTenant.ToString().ToUpperInvariant()}\"}}','[]',NULL);",
            "This instance has 1 open ceremony(ies) that name the system tenant" },
        { "P5", $"INSERT INTO \"UserCapabilityGrants\" (\"Id\",\"UserId\",\"Capability\",\"TenantId\",\"GrantedAt\") VALUES (gen_random_uuid(),'{Operator}','system.manage','{SystemTenant}',now());",
            "This instance has 1 capability(ies) and 0 role assignment(s)" },
        { "P6", $"UPDATE \"Users\" SET \"ServiceScopeCaId\" = NULL WHERE \"Id\" = '{ServiceIdentity}';",
            "service identity(ies) scoped to the whole system tenant (svc-signing)" },
        { "P7", $"INSERT INTO \"CaGroupMembers\" (\"Id\",\"GroupId\",\"UserId\",\"AddedAt\") VALUES (gen_random_uuid(),'{OrgSystemAdmin}','{Operator}',now());",
            "have 1 member(s) and 0 access badge source(s)" },
        { "P8", $"UPDATE \"CaGroups\" SET \"TenantId\" = '{OrgTenant}' WHERE \"Id\" = '{SysCaAdminGroup}';",
            "system_system-signing-ca_admin" },
        { "P9", $"INSERT INTO \"CertProfiles\" (\"Id\",\"Name\",\"Description\",\"IsCaProfile\",\"KeyUsages\",\"ExtendedKeyUsages\",\"AllowedKeyAlgorithms\",\"AllowedKeySizes\",\"AllowedSignatureAlgorithms\",\"CreatedAt\",\"Revision\",\"UpdatedAt\",\"CanBeDeleted\",\"ProfileHash\",\"CtEnabled\",\"AllowWildcard\",\"InheritanceEnabled\",\"TenantId\") VALUES (gen_random_uuid(),'Loose System Profile','',false,'[]','[]','[]','[]','[]',now(),1,now(),true,'',false,false,false,'{SystemTenant}');",
            "certificate profile(s) on the system tenant that are bound to no CA (Loose System Profile)" },
    };

    /// <summary>
    /// Applies the baseline, runs <paramref name="seedSql"/>, applies the later migrations through
    /// the one named <paramref name="through"/> with the control role's code, runs
    /// <paramref name="check"/> at that stage, and returns the failure, if any.
    /// </summary>
    private static async Task<MigrationFailure?> FoldAsync(string seedSql, string through, Func<ModularCADbContext, Task> check)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var appName = $"modularca_upgrade_app_{Guid.NewGuid().ToString("N")[..12]}";
        await CreateDatabaseAsync(server, appName);
        try
        {
            MigrationFailure? failure;
            await using (var app = CreateApp(WithDatabase(server, appName)))
            {
                await app.GetService<IMigrator>().MigrateAsync(AppBaseline);
                await ExecAsync(app, seedSql);
                failure = await SchemaVersionGate.ApplyPendingThroughAsync(app, await SchemaVersionGate.ReadAsync(app), MigrationId(app, through));
            }
            await using (var app = CreateApp(WithDatabase(server, appName)))
                await check(app);
            return failure;
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await DropDatabaseAsync(server, appName);
        }
    }

    /// <summary>
    /// Brings <paramref name="db"/> to the latest migration through the control role's code path
    /// and asserts the schema is then current.
    /// </summary>
    private static async Task MigrateToLatestAsync(DbContext db, string name)
    {
        var state = await SchemaVersionGate.ReadAsync(db);
        Assert.Empty(state.Unknown);
        var failure = await SchemaVersionGate.ApplyPendingAsync(db, state);
        Assert.True(failure is null,
            failure is { } f ? SchemaVersionGate.MigrationFailedMessage(name, f.Migration, f.Error) : null);

        var after = await SchemaVersionGate.ReadAsync(db);
        Assert.Equal(SchemaVerdict.Current, SchemaVersionGate.Evaluate(after, appliesMigrations: false));
    }

    /// <summary>
    /// Applies the later migrations through the one named <paramref name="name"/> (no timestamp)
    /// with the control role's code, and asserts it is then the newest applied.
    /// </summary>
    private static async Task MigrateThroughAsync(DbContext db, string name)
    {
        var id = MigrationId(db, name);
        var state = await SchemaVersionGate.ReadAsync(db);
        Assert.Empty(state.Unknown);
        var failure = await SchemaVersionGate.ApplyPendingThroughAsync(db, state, id);
        Assert.True(failure is null,
            failure is { } f ? SchemaVersionGate.MigrationFailedMessage("application", f.Migration, f.Error) : null);
        Assert.Equal(id, (await SchemaVersionGate.ReadAsync(db)).Applied[^1]);
    }

    /// <summary>The full id of this build's migration named <paramref name="name"/>.</summary>
    private static string MigrationId(DbContext db, string name) =>
        Assert.Single(db.Database.GetMigrations(), m => m.EndsWith("_" + name, StringComparison.Ordinal));

    /// <summary>Row counts in SQL, so they read the same at any stage of the schema that still has these names.</summary>
    private static async Task<(long Tenants, long Cas, long Groups, long Users, long Members, long Certificates)> CountsAsync(DbContext db) => (
        await ScalarAsync(db, "SELECT count(*) FROM \"Tenants\""),
        await ScalarAsync(db, "SELECT count(*) FROM \"CertificateAuthorities\""),
        await ScalarAsync(db, "SELECT count(*) FROM \"CaGroups\""),
        await ScalarAsync(db, "SELECT count(*) FROM \"Users\""),
        await ScalarAsync(db, "SELECT count(*) FROM \"CaGroupMembers\""),
        await ScalarAsync(db, "SELECT count(*) FROM \"Certificates\""));

    /// <summary>The retired chains' tenants: one organisation and the system tenant.</summary>
    private static readonly Guid[] AuditTenantChains = [OrgTenant, SystemTenant];

    /// <summary>
    /// Writes, in SQL against the baseline audit schema, three instance-chain records and two
    /// records on each of <paramref name="tenantChains"/>, each hashed by the real
    /// <see cref="AuditHashChainService.ComputeHash"/> and linked to the one before it.
    /// </summary>
    private static async Task SeedAuditChainsAsync(DbContext audit, IReadOnlyList<Guid> tenantChains)
    {
        var start = new DateTime(2026, 9, 1, 8, 0, 0, DateTimeKind.Utc);
        var rows = new List<ModularCA.Shared.Entities.AuditLogEntity>();
        foreach (var (tenant, count) in new (Guid?, int)[] { (null, 3) }.Concat(tenantChains.Select(t => ((Guid?)t, 2))))
        {
            string? previous = null;
            for (var i = 0; i < count; i++)
            {
                var row = new ModularCA.Shared.Entities.AuditLogEntity
                {
                    Id = Guid.NewGuid(),
                    Timestamp = start.AddMinutes(rows.Count).AddTicks(10 * (rows.Count + 1)),
                    ActorUserId = Operator,
                    ActorUsername = "operator",
                    ActionType = tenant is null ? "UserLogin" : "CertificateIssued",
                    TargetEntityType = tenant is null ? "User" : "Certificate",
                    TargetEntityId = Guid.NewGuid().ToString(),
                    DetailsJson = $$"""{"seq":{{i}}}""",
                    SourceIp = "192.0.2.10",
                    Success = true,
                    CertificateAuthorityId = tenant is null ? null : RootCa,
                    TenantId = tenant,
                    PreviousRecordHash = previous,
                    HashVersion = AuditHashChainService.CurrentHashVersion,
                };
                row.RecordHash = AuditHashChainService.ComputeHash(row, previous);
                previous = row.RecordHash;
                rows.Add(row);
            }
        }

        var connection = (NpgsqlConnection)audit.Database.GetDbConnection();
        await audit.Database.OpenConnectionAsync();
        try
        {
            foreach (var r in rows)
            {
                await using var command = new NpgsqlCommand(
                    "INSERT INTO \"AuditLogs\" (\"Id\",\"Timestamp\",\"ActorUserId\",\"ActorUsername\",\"ActionType\",\"TargetEntityType\",\"TargetEntityId\","
                    + "\"DetailsJson\",\"SourceIp\",\"Success\",\"ErrorMessage\",\"CertificateAuthorityId\",\"TenantId\",\"RecordHash\",\"HashVersion\",\"PreviousRecordHash\") "
                    + "VALUES (@id,@ts,@actor,@actorName,@action,@targetType,@targetId,@details,@ip,@success,@error,@ca,@tenant,@hash,@version,@previous)", connection);
                command.Parameters.AddWithValue("id", r.Id);
                command.Parameters.AddWithValue("ts", r.Timestamp);
                command.Parameters.AddWithValue("actor", (object?)r.ActorUserId ?? DBNull.Value);
                command.Parameters.AddWithValue("actorName", (object?)r.ActorUsername ?? DBNull.Value);
                command.Parameters.AddWithValue("action", r.ActionType);
                command.Parameters.AddWithValue("targetType", (object?)r.TargetEntityType ?? DBNull.Value);
                command.Parameters.AddWithValue("targetId", (object?)r.TargetEntityId ?? DBNull.Value);
                command.Parameters.AddWithValue("details", (object?)r.DetailsJson ?? DBNull.Value);
                command.Parameters.AddWithValue("ip", (object?)r.SourceIp ?? DBNull.Value);
                command.Parameters.AddWithValue("success", r.Success);
                command.Parameters.AddWithValue("error", DBNull.Value);
                command.Parameters.AddWithValue("ca", (object?)r.CertificateAuthorityId ?? DBNull.Value);
                command.Parameters.AddWithValue("tenant", (object?)r.TenantId ?? DBNull.Value);
                command.Parameters.AddWithValue("hash", r.RecordHash!);
                command.Parameters.AddWithValue("version", r.HashVersion!.Value);
                command.Parameters.AddWithValue("previous", (object?)r.PreviousRecordHash ?? DBNull.Value);
                await command.ExecuteNonQueryAsync();
            }
        }
        finally
        {
            await audit.Database.CloseConnectionAsync();
        }
    }

    /// <summary>
    /// Seals the retired chains as the control role's start does after the fold, then asserts
    /// that exactly <paramref name="tenantChains"/> were sealed, every chain verifies with no
    /// break, and each retired chain reports <see cref="RetiredChainState.Sealed"/>.
    /// </summary>
    private static async Task AssertAuditChainsSealedAsync(AuditDbContext audit, IReadOnlyList<Guid> tenantChains)
    {
        var chains = new AuditHashChainService();
        Assert.Equal(tenantChains.OrderBy(g => g), (await chains.SealRetiredChainsAsync(audit)).OrderBy(g => g));

        var instance = await chains.VerifyAsync(audit, null);
        Assert.Empty(instance.Breaks);
        Assert.Equal(3 + tenantChains.Count, instance.RecordsVerified);
        foreach (var tenant in tenantChains)
        {
            var retired = await chains.VerifyAsync(audit, tenant);
            Assert.Empty(retired.Breaks);
            Assert.True(retired.Sealed);
            Assert.Equal(3, retired.RecordsVerified);
            Assert.Equal(RetiredChainState.Sealed, (await chains.CheckRetiredChainAsync(audit, tenant)).State);
        }
    }

    /// <summary>
    /// Runs <paramref name="sql"/> as written, on the context's connection. Not through
    /// <c>ExecuteSqlRaw</c>, which reads braces (JSON in a seed) as format placeholders.
    /// </summary>
    internal static async Task ExecAsync(DbContext db, string sql)
    {
        var connection = db.Database.GetDbConnection();
        await db.Database.OpenConnectionAsync();
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            await command.ExecuteNonQueryAsync();
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }

    /// <summary>The first column of the first row of <paramref name="sql"/>, as text; empty for SQL null.</summary>
    private static async Task<string> TextAsync(DbContext db, string sql)
    {
        var connection = db.Database.GetDbConnection();
        await db.Database.OpenConnectionAsync();
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            return await command.ExecuteScalarAsync() is string text ? text : "";
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }

    /// <summary>The first column of every row of <paramref name="sql"/>, in ordinal order.</summary>
    private static async Task<List<string>> TextsAsync(DbContext db, string sql)
    {
        var connection = db.Database.GetDbConnection();
        await db.Database.OpenConnectionAsync();
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            var values = new List<string>();
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
                values.Add(reader.GetString(0));
            return values.Order(StringComparer.Ordinal).ToList();
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }

    /// <summary>The first column of the first row of <paramref name="sql"/>.</summary>
    internal static async Task<long> ScalarAsync(DbContext db, string sql)
    {
        var connection = db.Database.GetDbConnection();
        await db.Database.OpenConnectionAsync();
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = sql;
            return Convert.ToInt64(await command.ExecuteScalarAsync());
        }
        finally
        {
            await db.Database.CloseConnectionAsync();
        }
    }

    /// <summary>A <c>db.yaml</c> instance for <paramref name="connectionString"/>.</summary>
    private static DbInstance Instance(string connectionString)
    {
        var b = new NpgsqlConnectionStringBuilder(connectionString);
        return new DbInstance
        {
            Host = b.Host ?? "localhost", Port = b.Port, Database = b.Database!, Username = b.Username ?? "postgres",
            Password = b.Password ?? "", SslMode = b.SslMode.ToString(),
        };
    }

    private static ModularCADbContext CreateApp(string connectionString) =>
        new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    /// <summary>
    /// The application context as it was before <c>StoredKeyWrapMarker</c> (0.4.7), for a test
    /// that writes or reads <c>Certificates</c> or <c>CertificateRequests</c> through the model
    /// while the schema is at an earlier migration: its model has no <c>PrivateKeyWrap</c>
    /// column on either table, and none of the later <c>RequestSubjectPublicKey</c> columns. It is
    /// a context type of its own, so it finds no migration: such a test migrates with
    /// <see cref="CreateApp"/> over the same database.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeStoredKeyWrap(string connectionString) =>
        new AppBeforeStoredKeyWrap(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeStoredKeyWrap(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.PrivateKeyWrap);
            modelBuilder.Entity<CertRequestEntity>().Ignore(r => r.PrivateKeyWrap);
            AppBeforeRequestSubjectPublicKey.IgnoreRequestKeyColumns(modelBuilder);
            AppBeforePqcOnlyMode.IgnorePqcOnlyColumns(modelBuilder);
            AppBeforeRekeyLinkCertificates.IgnoreRekeyLinkColumns(modelBuilder);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
            AppBeforeCaKeyGenerations.IgnoreCaKeyGenerations(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>RequestSubjectPublicKey</c> (0.4.7), for a
    /// test that writes or reads <c>CertificateRequests</c> through the model while the schema is
    /// at <c>StoredKeyWrapMarker</c> or <c>BulkReissue</c>: its model has no
    /// <c>SubjectPublicKeyInfo</c> or <c>ProofOfPossession</c> column. A context type of its own,
    /// as <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeRequestSubjectPublicKey(string connectionString) =>
        new AppBeforeRequestSubjectPublicKey(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeRequestSubjectPublicKey(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the two columns of <c>RequestSubjectPublicKey</c> out of a model.</summary>
        public static void IgnoreRequestKeyColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CertRequestEntity>().Ignore(r => r.SubjectPublicKeyInfo);
            modelBuilder.Entity<CertRequestEntity>().Ignore(r => r.ProofOfPossession);
            AppBeforeEnrollmentCredentialTargets.IgnoreCredentialTargetColumns(modelBuilder);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnoreRequestKeyColumns(modelBuilder);
            AppBeforePqcOnlyMode.IgnorePqcOnlyColumns(modelBuilder);
            AppBeforeRekeyLinkCertificates.IgnoreRekeyLinkColumns(modelBuilder);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
            AppBeforeCaKeyGenerations.IgnoreCaKeyGenerations(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>EnrollmentCredentialTargets</c> (0.4.7), for a
    /// test that reads or writes <c>CertificateRequests</c> through the model at an earlier schema:
    /// its model has no <c>EnrollmentTokenId</c> column. A context type of its own, as
    /// <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeEnrollmentCredentialTargets(string connectionString) =>
        new AppBeforeEnrollmentCredentialTargets(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeEnrollmentCredentialTargets(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the request column of <c>EnrollmentCredentialTargets</c>, and the later request columns, out of a model.</summary>
        public static void IgnoreCredentialTargetColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CertRequestEntity>().Ignore(r => r.EnrollmentTokenId);
            AppBeforeJournalRestore.IgnoreSupersedesCertificate(modelBuilder);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnoreCredentialTargetColumns(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>PqcOnlyMode</c> (0.4.7), for a test that
    /// writes or reads <c>Spaces</c> or <c>SecurityPolicy</c> through the model while the schema
    /// is at an earlier migration: its model has no <c>PqcOnlySince</c> column on either table.
    /// A context type of its own, as <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforePqcOnlyMode(string connectionString) =>
        new AppBeforePqcOnlyMode(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforePqcOnlyMode(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the two columns of <c>PqcOnlyMode</c> out of a model.</summary>
        public static void IgnorePqcOnlyColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<SpaceEntity>().Ignore(s => s.PqcOnlySince);
            modelBuilder.Entity<SecurityPolicyEntity>().Ignore(p => p.PqcOnlySince);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnorePqcOnlyColumns(modelBuilder);
            AppBeforeRekeyLinkCertificates.IgnoreRekeyLinkColumns(modelBuilder);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
            AppBeforeCaKeyGenerations.IgnoreCaKeyGenerations(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>CaKeyGenerations</c> (0.4.7), for a test that
    /// writes or reads <c>CaCertificates</c> through the model while the schema is at an earlier
    /// migration: its model has no <c>CaKeyGenerations</c> table and no <c>CaCertificates.Kind</c>
    /// column, and <c>CaKeyRing</c> reads it as a model without generations. A context type of its
    /// own, as <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeCaKeyGenerations(string connectionString) =>
        new AppBeforeCaKeyGenerations(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeCaKeyGenerations(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the table and the column of <c>CaKeyGenerations</c> out of a model.</summary>
        public static void IgnoreCaKeyGenerations(ModelBuilder modelBuilder)
        {
            modelBuilder.Ignore<CaKeyGenerationEntity>();
            modelBuilder.Entity<CaCertificateEntity>().Ignore(h => h.Kind);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            AppBeforeRekeyLinkCertificates.IgnoreRekeyLinkColumns(modelBuilder);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
            IgnoreCaKeyGenerations(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>RekeyLinkCertificates</c> (0.4.7), for a test
    /// that reads <c>CaKeyGenerations</c> or <c>CaCertificates</c> through the model while the
    /// schema is at <c>CaKeyGenerations</c>: its model has no <c>LinkInChains</c>,
    /// <c>SignerKeyId</c> or <c>WithdrawnAt</c> column. A context type of its own, as
    /// <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeRekeyLinkCertificates(string connectionString) =>
        new AppBeforeRekeyLinkCertificates(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeRekeyLinkCertificates(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the three columns of <c>RekeyLinkCertificates</c> out of a model.</summary>
        public static void IgnoreRekeyLinkColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CaKeyGenerationEntity>().Ignore(g => g.LinkInChains);
            modelBuilder.Entity<CaCertificateEntity>().Ignore(h => h.SignerKeyId);
            modelBuilder.Entity<CaCertificateEntity>().Ignore(h => h.WithdrawnAt);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnoreRekeyLinkColumns(modelBuilder);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>SystemKeyNextPin</c> (0.4.7), for a test that
    /// writes or reads <c>Keystores</c> through the model while the schema is at an earlier
    /// migration: its model has no <c>NextSigningCaSpkiSha256</c> column. A context type of its
    /// own, as <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeSystemKeyNextPin(string connectionString) =>
        new AppBeforeSystemKeyNextPin(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeSystemKeyNextPin(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.Entity<KeystoreEntryEntity>().Ignore(k => k.NextSigningCaSpkiSha256);
            AppBeforeCrossCertificates.IgnoreCrossColumns(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>CrossCertificates</c> (0.4.7), for a test that
    /// writes or reads <c>CaCertificates</c> through the model while the schema is at an earlier
    /// migration: its model has no <c>IssuerCertificateAuthorityId</c> or <c>InChains</c> column.
    /// A context type of its own, as <see cref="CreateAppBeforeStoredKeyWrap"/> is.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeCrossCertificates(string connectionString) =>
        new AppBeforeCrossCertificates(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeCrossCertificates(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves the two columns of <c>CrossCertificates</c> out of a model.</summary>
        public static void IgnoreCrossColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CaCertificateEntity>().Ignore(h => h.IssuerCertificateAuthorityId);
            modelBuilder.Entity<CaCertificateEntity>().Ignore(h => h.InChains);
            AppBeforeJournalRestore.IgnoreJournalRestoreColumns(modelBuilder);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnoreCrossColumns(modelBuilder);
        }
    }

    /// <summary>
    /// The application model as it stood before <c>CertificatesRestoredFromJournal</c>, for the
    /// tests that stop at an earlier migration: without the columns that migration adds.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeJournalRestore(string connectionString) =>
        new AppBeforeJournalRestore(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeJournalRestore(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        /// <summary>Leaves out the columns <c>CertificatesRestoredFromJournal</c> adds.</summary>
        public static void IgnoreJournalRestoreColumns(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.JournalRestoredAt);
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.JournalRestoredSeq);
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.JournalRestoreNote);
            modelBuilder.Entity<CertificateAuthorityEntity>().Ignore(c => c.JournalCertificatesThroughSeq);
            modelBuilder.Entity<CertificateAuthorityEntity>().Ignore(c => c.JournalCertificatesThroughHash);
            IgnoreKeyFingerprints(modelBuilder);
        }

        /// <summary>Leaves out the columns and the table <c>CertificateKeyFingerprints</c> adds.</summary>
        public static void IgnoreKeyFingerprints(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.SubjectPublicKeySha256);
            modelBuilder.Entity<CertComplianceFindingEntity>().Ignore(f => f.SourceCertificateId);
            modelBuilder.Ignore<CertificateKeyComponentEntity>();
            IgnoreSessionsNotValidBefore(modelBuilder);
        }

        /// <summary>Leaves out the column <c>SessionsNotValidBefore</c> adds, and those of the later migrations.</summary>
        public static void IgnoreSessionsNotValidBefore(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<UserEntity>().Ignore(u => u.SessionsNotValidBefore);
            IgnoreSupersedesCertificate(modelBuilder);
        }

        /// <summary>Leaves out the request and certificate columns <c>RequestSupersedesCertificate</c> adds.</summary>
        public static void IgnoreSupersedesCertificate(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<CertRequestEntity>().Ignore(r => r.SupersedesCertificateId);
            modelBuilder.Entity<CertificateEntity>().Ignore(c => c.KeptValidAfterReissue);
        }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            IgnoreJournalRestoreColumns(modelBuilder);
        }
    }

    /// <summary>
    /// The application context as it was before <c>SessionsNotValidBefore</c>, for a test that
    /// writes or reads <c>Users</c> through the model while the schema is at an earlier migration.
    /// </summary>
    private static ModularCADbContext CreateAppBeforeSessionsNotValidBefore(string connectionString) =>
        new AppBeforeSessionsNotValidBefore(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connectionString).Options);

    private sealed class AppBeforeSessionsNotValidBefore(DbContextOptions<ModularCADbContext> options) : ModularCADbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            AppBeforeJournalRestore.IgnoreSessionsNotValidBefore(modelBuilder);
        }
    }

    /// <summary>Stores accounts through the model of before <c>SessionsNotValidBefore</c>.</summary>
    private static async Task AddUsersAsync(string connectionString, params UserEntity[] users)
    {
        await using var older = CreateAppBeforeSessionsNotValidBefore(connectionString);
        older.SuppressSignerFacts = true;
        older.Users.AddRange(users);
        await older.SaveChangesAsync();
    }

    private static AuditDbContext CreateAudit(string connectionString) =>
        new(new DbContextOptionsBuilder<AuditDbContext>().UseNpgsql(connectionString).Options);

    private static string WithDatabase(string connectionString, string database) =>
        new NpgsqlConnectionStringBuilder(connectionString) { Database = database, Pooling = false }.ConnectionString;

    private static async Task CreateDatabaseAsync(string server, string name)
    {
        await using var connection = new NpgsqlConnection(server);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand($"CREATE DATABASE \"{name}\"", connection);
        await command.ExecuteNonQueryAsync();
    }

    private static async Task DropDatabaseAsync(string server, string name)
    {
        await using var connection = new NpgsqlConnection(server);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)", connection);
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>
    /// An enabled SSH CA in the seeded organisation, written against the baseline schema, with one
    /// enabled key whose row names the key file <c>config/ssh-ca-keys/&lt;key id&gt;</c>. Run
    /// after <see cref="Seed030Sql"/>.
    /// </summary>
    /// <param name="ca">The id the SSH CA gets.</param>
    /// <param name="key">The id its key gets.</param>
    /// <param name="publicKey">The key's public half, in OpenSSH form.</param>
    internal static string SeedSshCaWithKeyFileSql(Guid ca, Guid key, string publicKey) =>
        "INSERT INTO \"CertificateAuthorities\" (\"Id\",\"Name\",\"Label\",\"IsDefault\",\"Type\",\"IsEnabled\",\"KeyStorageType\",\"IsSshCa\",\"TenantId\",\"IsDeleted\") "
        + $"VALUES ('{ca}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,'{OrgTenant}',false); "
        + "INSERT INTO \"SshCaKeys\" (\"Id\",\"Name\",\"KeyType\",\"PublicKey\",\"PrivateKeyPath\",\"CertificateAuthorityId\",\"IsUserCa\",\"IsHostCa\",\"MaxValidityHours\",\"IsEnabled\",\"CreatedAt\") "
        + $"VALUES ('{key}','Ops SSH','ed25519','{publicKey}','config/ssh-ca-keys/{key}','{ca}',true,false,24,true,now());";

    /// <summary>
    /// A 0.3.x instance as bootstrap leaves it, written against the baseline schema: the system
    /// tenant and one organisation tenant, a root CA in the organisation, a system group, a
    /// tenant-wide and a CA-scoped group, and one operator in two of them.
    /// </summary>
    internal static string Seed030Sql => $"""
        INSERT INTO "Tenants" ("Id","Name","Slug","Description","IsEnabled","IsSystemTenant","CanBeDeleted","CreatedAt",
            "MaxCertificateAuthorities","MaxCertificatesTotal","MaxUsers","MaxValidityDays","ValidityCeilingBehavior",
            "RequireKeyCeremony","CeremonyRequiredApprovals","UserCeremonyRequiredApprovals","IsDeleted")
        VALUES ('{SystemTenant}','System','system','Internal system tenant',true,true,false,now(),0,0,0,0,0,true,3,2,false),
               ('{OrgTenant}','Acme','acme','Primary tenant for Acme',true,false,false,now(),0,0,0,825,1,false,2,NULL,false);

        INSERT INTO "CertificateAuthorities" ("Id","Name","Label","IsDefault","Type","IsEnabled","KeyStorageType","IsSshCa","TenantId","IsDeleted")
        VALUES ('{RootCa}','Acme Root CA','acme-root',true,'Root',true,'Software',false,'{OrgTenant}',false);

        INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
            "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
        VALUES ('{SystemGroup}','system-super','System Super',NULL,'Administrator',true,true,true,1,0,0,now(),'{SystemTenant}'),
               ('{OrgAdminGroup}','org-acme-admin','Org Acme Admin',NULL,'Administrator',false,false,true,1,0,0,now(),'{OrgTenant}'),
               ('{CaAdminGroup}','ca-acme-root-admin','CA acme-root Admin','{RootCa}','Administrator',false,false,true,1,0,0,now(),'{OrgTenant}');

        INSERT INTO "Users" ("Id","Username","Email","PasswordHash","PasswordNeverExpires","PasswordChangeOnNextLogon","FirstName",
            "LastName","IsActive","IsServiceIdentity","IsLocked","FailedLoginAttempts","CreatedAt","SecurityStamp","IsDeleted")
        VALUES ('{Operator}','operator','operator@acme.example','not-a-hash',false,false,'Op','Erator',true,false,false,0,now(),'stamp',false);

        INSERT INTO "CaGroupMembers" ("Id","GroupId","UserId","AddedAt")
        VALUES (gen_random_uuid(),'{OrgAdminGroup}','{Operator}',now()),
               (gen_random_uuid(),'{CaAdminGroup}','{Operator}',now());
        """;

    /// <summary>
    /// Everything the 0.4.0 S3 fold moves, on top of <see cref="Seed030Sql"/>: the security policy
    /// row, the system signing CA and an SSH CA with their groups, the other system groups with a
    /// group role, the four <c>org-system-*</c> groups with grants and a role but no members, a
    /// Kerberos realm and a custom role on the system tenant, a CA-scoped user grant, a CA-bound
    /// profile, an enrollment token, an executed ceremony whose parameters name the system tenant,
    /// and a CA-scoped service identity.
    /// </summary>
    internal static string SeedFoldSql => SeedSecurityPolicySql + $$"""

        INSERT INTO "CertificateAuthorities" ("Id","Name","Label","IsDefault","Type","IsEnabled","KeyStorageType","IsSshCa","TenantId","IsDeleted")
        VALUES ('{{SysCa}}','System Signing CA','system-signing-ca',false,'Root',true,'Software',false,'{{SystemTenant}}',false),
               ('{{SshCa}}','Ops SSH','ops-ssh',false,'SSH',true,'Software',true,'{{SystemTenant}}',false);

        INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
            "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
        VALUES ('{{SysAdminGroup}}','system-admin','System Admin',NULL,'Administrator',true,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{SysOperatorGroup}}','system-operator','System Operator',NULL,'Operator',true,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{SysAuditorGroup}}','system-auditor','System Auditor',NULL,'Auditor',true,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{SysCaAdminGroup}}','system_system-signing-ca_admin','System Signing CA Admin','{{SysCa}}','Administrator',false,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{SshAdminGroup}}','ops-ssh-admin','Ops SSH Admin','{{SshCa}}','Administrator',false,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{OrgSystemAdmin}}','org-system-admin','Org System Admin',NULL,'Administrator',false,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{OrgSystemOperator}}','org-system-operator','Org System Operator',NULL,'Operator',false,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{OrgSystemAuditor}}','org-system-auditor','Org System Auditor',NULL,'Auditor',false,false,true,1,0,0,now(),'{{SystemTenant}}'),
               ('{{OrgSystemUser}}','org-system-user','Org System User',NULL,'Requester',false,false,true,1,0,0,now(),'{{SystemTenant}}');

        INSERT INTO "CapabilityGrants" ("Id","GroupId","Capability","GrantedAt")
        VALUES (gen_random_uuid(),'{{SysAdminGroup}}','system.manage',now()),
               (gen_random_uuid(),'{{OrgSystemAdmin}}','system.manage',now()),
               (gen_random_uuid(),'{{OrgSystemOperator}}','ca.manage',now());

        INSERT INTO "Roles" ("Id","Name","IsBuiltIn","CreatedAt","TenantId")
        VALUES ('{{BuiltInRole}}','Administrator',true,now(),NULL),
               ('{{CustomRole}}','Signing Custodian',false,now(),'{{SystemTenant}}');

        INSERT INTO "RoleAssignments" ("Id","RoleId","GroupId","TenantId","AssignedAt")
        VALUES ('{{SysAdminRoleAssignment}}','{{BuiltInRole}}','{{SysAdminGroup}}','{{SystemTenant}}',now()),
               (gen_random_uuid(),'{{BuiltInRole}}','{{OrgSystemAdmin}}','{{SystemTenant}}',now());

        INSERT INTO "UserCapabilityGrants" ("Id","UserId","Capability","TenantId","CertificateAuthorityId","GrantedAt")
        VALUES ('{{CaScopedGrant}}','{{Operator}}','ca.manage','{{SystemTenant}}','{{SysCa}}',now());

        INSERT INTO "KerberosRealms" ("Id","TenantId","Realm","DnsDomain","ServicePrincipal","EnrollmentUserId","AllowMachines","AllowUsers","IsEnabled","CreatedAt")
        VALUES ('{{Realm}}','{{SystemTenant}}','CORP.EXAMPLE','corp.example','HTTP/ca.example','{{Operator}}',true,true,true,now());

        INSERT INTO "CertProfiles" ("Id","Name","Description","IsCaProfile","KeyUsages","ExtendedKeyUsages","AllowedKeyAlgorithms",
            "AllowedKeySizes","AllowedSignatureAlgorithms","CreatedAt","Revision","UpdatedAt","CanBeDeleted","ProfileHash","CtEnabled",
            "AllowWildcard","InheritanceEnabled","TenantId","CertificateAuthorityId")
        VALUES ('{{BoundProfile}}','System Signing Leaf','bound to the signing CA',false,'[]','[]','[]','[]','[]',now(),1,now(),true,'',false,false,false,'{{SystemTenant}}','{{SysCa}}');

        INSERT INTO "EnrollmentTokens" ("Id","Token","CreatedByUserId","CreatedAt","ExpiresAt","MaxUses","UsesRemaining","IsRevoked","UsedForCmp","TenantId","CertificateAuthorityId")
        VALUES ('{{Token}}','token-hash','{{Operator}}',now(),now() + interval '1 day',1,1,false,false,'{{SystemTenant}}','{{SysCa}}');

        INSERT INTO "KeyCeremonies" ("Id","OperationType","Description","TargetEntityId","InitiatedByUserId","InitiatedByUsername",
            "RequiredApprovals","CurrentApprovals","Status","CreatedAt","ExpiresAt","ParametersJson","ApprovalsJson","TenantId")
        VALUES ('{{ExecutedCeremony}}','CreateRootCA','created long ago','','{{Operator}}','operator',2,2,'Executed',now(),now(),
            '{"tenantId":"{{SystemTenant}}"}','[]','{{SystemTenant}}');

        INSERT INTO "Users" ("Id","Username","Email","PasswordHash","PasswordNeverExpires","PasswordChangeOnNextLogon","FirstName",
            "LastName","IsActive","IsServiceIdentity","IsLocked","FailedLoginAttempts","CreatedAt","SecurityStamp","IsDeleted",
            "ServiceScopeTenantId","ServiceScopeCaId")
        VALUES ('{{ServiceIdentity}}','svc-signing','svc-signing@service-identity.invalid','',false,false,'','',true,true,false,0,now(),'stamp',false,
            '{{SystemTenant}}','{{SysCa}}');
        """;

    /// <summary>
    /// What the 0.4.0 S6 rename carries across, at the names of the stage before it: an open
    /// ceremony in every stored parameter shape, in the pre-0.4.0 casing each writer used (the
    /// legacy fixtures), the policy changes with operation type <c>TenantPolicyChange</c>; the
    /// space's other three <c>org-acme-*</c> groups, one display name in the long form and one
    /// customised, and a tenant-wide group whose name does not follow the space's slug; and a
    /// signer audit row with the old scope token. Run after <see cref="SeedFoldSql"/> at that stage.
    /// </summary>
    internal static string SeedRenameSql => $$"""
        INSERT INTO "KeyCeremonies" ("Id","OperationType","Description","TargetEntityId","InitiatedByUserId","InitiatedByUsername",
            "RequiredApprovals","CurrentApprovals","Status","CreatedAt","ExpiresAt","ParametersJson","ApprovalsJson","TenantId","CeremonyType")
        VALUES ('{{ControlledCeremony}}','ControlledUserChange','x','','{{Operator}}','operator',1,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.ControlledUserChange}}','[]','{{OrgTenant}}',2),
               ('{{CaCeremony}}','CreateIntermediateCA','x','','{{Operator}}','operator',2,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.KeyCeremony}}','[]','{{OrgTenant}}',0),
               ('{{SshCeremony}}','CreateSshCa','x','','{{Operator}}','operator',2,1,'Approved',now(),now() + interval '1 day','{{F.Legacy.SshKeyCeremony}}','[]','{{OrgTenant}}',0),
               ('{{RevokeCeremony}}','RevokeCa','x','{{RootCa}}','{{Operator}}','operator',2,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.RevokeCa}}','[]','{{OrgTenant}}',0),
               ('{{PolicyCeremony}}','TenantPolicyChange','x','{{OrgTenant}}','{{Operator}}','operator',3,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.TenantPolicyChange}}','[]','{{OrgTenant}}',1),
               ('{{InstancePolicyCeremony}}','InstancePolicyChange','x','instance','{{Operator}}','operator',3,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.InstancePolicyChange}}','[]',NULL,3),
               ('{{QuorumCeremony}}','TenantPolicyChange','x','{{OrgTenant}}','{{Operator}}','operator',2,0,'Pending',now(),now() + interval '1 day','{{F.Legacy.CaUserQuorumChange}}','[]','{{OrgTenant}}',1);

        INSERT INTO "CaGroups" ("Id","Name","DisplayName","CertificateAuthorityId","TemplateName","IsSystemGroup","IsSystemTierSuper",
            "IsAutoGenerated","RequiredQuorum","MaxCertificates","MaxPendingRequests","CreatedAt","TenantId")
        VALUES ('{{OrgOperatorGroup}}','org-acme-operator','Org Acme Operator',NULL,'Operator',false,false,true,1,0,0,now(),'{{OrgTenant}}'),
               ('{{OrgAuditorGroup}}','org-acme-auditor','Organisation Acme Auditor',NULL,'Auditor',false,false,true,1,0,0,now(),'{{OrgTenant}}'),
               ('{{OrgUserGroup}}','org-acme-user','Acme PKI users',NULL,'Requester',false,false,true,1,0,0,now(),'{{OrgTenant}}'),
               ('{{MismatchedOrgGroup}}','org-globex-admin','Org Globex Admin',NULL,'Administrator',false,false,false,1,0,0,now(),'{{OrgTenant}}');

        INSERT INTO "SignerAudit" ("Id","At","Operation","Caller","Purpose","Outcome","CaId","TenantId","EffectiveScope")
        VALUES (gen_random_uuid(),now(),'Sign','control','Certificate','allowed','{{RootCa}}','{{OrgTenant}}','tenant');
        """;

    /// <summary>
    /// ACME accounts and the CAs they name, at the names of the stage before
    /// <c>BindAcmeAccountsToCa</c>. Beside the root CA (default, "Acme Root CA"): a CA labelled
    /// <c>mixed-case</c>; a second default named to sort after the root; and defaults named to sort
    /// before it that the label-less resolution must pass over: soft-deleted (labelled
    /// <c>retired</c>), disabled, <c>system-</c> labelled and SSH. Accounts label <c>Mixed-CASE</c>,
    /// <c> acme-root </c>, <c>retired</c>, <c>gone</c> (no CA), nothing, and blanks. Run after
    /// <see cref="SeedFoldSql"/>.
    /// </summary>
    internal static string SeedAcmeAccountsSql => $"""

        INSERT INTO "CertificateAuthorities" ("Id","Name","Label","IsDefault","Type","IsEnabled","KeyStorageType","IsSshCa","SpaceId","IsDeleted")
        VALUES ('{MixedCaseCa}','Mixed Case CA','mixed-case',false,'Root',true,'Software',false,'{OrgTenant}',false),
               ('{ZetaDefaultCa}','Zeta Default CA','zeta',true,'Root',true,'Software',false,'{OrgTenant}',false),
               ('{RetiredDefaultCa}','Aaa Retired CA','retired',true,'Root',true,'Software',false,'{OrgTenant}',true),
               ('{DisabledDefaultCa}','Aab Disabled CA','disabled',true,'Root',false,'Software',false,'{OrgTenant}',false),
               ('{ReservedDefaultCa}','Aac Reserved CA','system-reserved',true,'Root',true,'Software',false,NULL,false),
               ('{SshDefaultCa}','Aad SSH CA','aad-ssh',true,'SSH',true,'Software',true,NULL,false);

        INSERT INTO "AcmeAccounts" ("Id","JwkJson","JwkThumbprint","ContactsJson","Status","TermsOfServiceAgreed","CreatedAt","CaLabel")
        VALUES ('{MixedCaseAccount}','jwk','thumb-mixed','[]','Valid',true,now(),'Mixed-CASE'),
               ('{PaddedAccount}','jwk','thumb-padded','[]','Valid',true,now(),' acme-root '),
               ('{RetiredAccount}','jwk','thumb-retired','[]','Valid',true,now(),'retired'),
               ('{GoneAccount}','jwk','thumb-gone','[]','Valid',true,now(),'gone'),
               ('{LabelLessAccount}','jwk','thumb-label-less','[]','Valid',true,now(),NULL),
               ('{BlankLabelAccount}','jwk','thumb-blank','[]','Valid',true,now(),'   ');
        """;

    /// <summary>The one security policy row bootstrap seeds, at the entity's defaults.</summary>
    internal static string SeedSecurityPolicySql => """

        INSERT INTO "SecurityPolicy" ("Id","MaxFailedLoginAttempts","LockoutMinutes","SessionIdleTimeoutMinutes","MaxConcurrentSessions",
            "MaxSessionLifetimeDays","LoginResponseDelayMs","AllowSystemSuperSelfApproval","RequireMtlsOcspCheck","StepUpTokenTtlSeconds",
            "MfaSessionTtlSeconds","WebAuthnChallengeTtlSeconds","RequireWebAuthnUserVerification","StepUpFailureThreshold",
            "StepUpFailureWindowSeconds","AllowCaDirectSigning","RequireNoCheckExtension","RequireSignedRequests",
            "DefaultGoodResponseTtlMinutes","DefaultRevokedResponseTtlMinutes","MaxSingleRequestsPerRequest","KeystoreScryptN",
            "KeystoreScryptR","KeystoreScryptP","UserQuorum","UpdatedAt")
        VALUES (gen_random_uuid(),5,15,30,3,14,500,false,false,90,300,120,true,5,300,false,false,false,60,15,4,65536,8,1,1,now());
        """;

    /// <summary>A signing profile that issues from no CA.</summary>
    internal static string SeedOrphanSigningProfileSql => $"""

        INSERT INTO "SigningProfiles" ("Id","Name","Description","AllowedAlgorithms","AllowedEKUs","IsDefault","CreatedAt","Revision",
            "UpdatedAt","ExtendedKeyUsageCritical","InhibitAnyPolicy","InheritanceEnabled","IssuerId")
        VALUES ('{ForeignSigningProfile}','Orphan Signing','','[]','[]',false,now(),1,now(),false,false,false,NULL);
        """;

    /// <summary>
    /// An enabled EST and a disabled SCEP configuration of the root CA naming
    /// <see cref="SeedOrphanSigningProfileSql"/>'s profile: the enabled one is what the 0.4.0 S4
    /// migration's P4 refuses. Run after <see cref="Seed030Sql"/> and that seed.
    /// </summary>
    internal static string SeedForeignProtocolConfigsSql => SeedOrphanSigningProfileSql + $"""

        INSERT INTO "CaProtocolConfigs" ("Id","CaId","Protocol","IsEnabled","IsPublicVisible","SigningProfileId","CertProfileId",
            "EstRequireClientCert","EstHttpAuthEnabled","ScepChallengeRequired","CmpRequireSignature","AcmeRequireEab",
            "AcmeAllowPrivateAddressValidation","OcspSignResponses","MsaeAllowUsernameToken","MsaeAllowKerberos")
        VALUES (gen_random_uuid(),'{RootCa}','EST',true,true,'{ForeignSigningProfile}',NULL,false,false,false,false,false,false,false,false,false),
               (gen_random_uuid(),'{RootCa}','SCEP',false,true,'{ForeignSigningProfile}',NULL,false,false,false,false,false,false,false,false,false);
        """;

    /// <summary>
    /// An enabled and a disabled certificate template of the root CA naming
    /// <see cref="SeedOrphanSigningProfileSql"/>'s profile: the enabled one is what P5 refuses.
    /// Run after <see cref="SeedFoldSql"/>, whose bound profile they use.
    /// </summary>
    internal static string SeedForeignTemplatesSql => SeedOrphanSigningProfileSql + $"""

        INSERT INTO "CertificateTemplates" ("Id","Name","CaId","CertProfileId","SigningProfileId","IsEnabled","MsaeMajorVersion",
            "MsaeMinorVersion","MsaeMachineType","CreatedAt")
        VALUES (gen_random_uuid(),'Workstation','{RootCa}','{BoundProfile}','{ForeignSigningProfile}',true,100,0,true,now()),
               (gen_random_uuid(),'Retired','{RootCa}','{BoundProfile}','{ForeignSigningProfile}',false,100,0,true,now());
        """;

    /// <summary>
    /// One tenant hostname on the organisation tenant, issued by its root CA, with no certificate
    /// yet and routed nowhere: the row the 0.4.0 S2 migration refuses to drop. Run after
    /// <see cref="Seed030Sql"/>.
    /// </summary>
    internal static string SeedTenantHostnameSql => $"""

        INSERT INTO "TenantHostnames" ("Id","TenantId","Hostname","IssuingCaId","CertificateId","CreatedAt","Notes","NodeUpstream")
        VALUES (gen_random_uuid(),'{OrgTenant}','ca.acme.example','{RootCa}',NULL,now(),NULL,NULL);
        """;
}
