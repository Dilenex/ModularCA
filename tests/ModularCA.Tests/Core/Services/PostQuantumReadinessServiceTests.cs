using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The post-quantum readiness report over the in-memory database: every number of the document
/// for <see cref="PostQuantumReadinessWorld"/>, the scoped and narrowed views, an empty instance,
/// and the cache. <c>PostgresPostQuantumReadinessTests</c> runs the same scenarios on PostgreSQL.
/// </summary>
public sealed class PostQuantumReadinessServiceTests
{
    [Fact]
    public async Task Every_number_of_the_whole_instance_report()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PostQuantumReadinessScenarios.Every_number_of_the_whole_instance_report(db);
    }

    [Fact]
    public async Task A_scoped_caller_gets_their_cas_and_no_instance_row()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PostQuantumReadinessScenarios.A_scoped_caller_gets_their_cas_and_no_instance_row(db);
    }

    [Fact]
    public async Task A_report_narrowed_to_a_space_or_a_ca_counts_only_that()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PostQuantumReadinessScenarios.A_report_narrowed_to_a_space_or_a_ca_counts_only_that(db);
    }

    [Fact]
    public async Task A_date_asked_for_replaces_the_sunset_date_as_the_reference()
    {
        using var db = InMemoryDbContextFactory.Create();
        await PostQuantumReadinessScenarios.A_date_asked_for_replaces_the_sunset_date_as_the_reference(db);
    }

    [Fact]
    public async Task An_empty_instance_reports_zeros_and_no_reference_date()
    {
        using var db = InMemoryDbContextFactory.Create();
        var report = await new PostQuantumReadinessService(db, new SystemConfig(), time: new FixedTimeProvider(PostQuantumReadinessWorld.Now))
            .ReadAsync(PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(PostQuantumReadinessReport.CurrentSchemaVersion, report.SchemaVersion);
        Assert.Equal(PostQuantumReadinessWorld.Now, report.GeneratedAt);
        Assert.Equal(0, report.Cas.Total);
        Assert.Empty(report.Cas.Items);
        Assert.Equal(0, report.Certificates.All.Total);
        Assert.Null(report.Certificates.All.AfterReferenceDate);
        Assert.Null(report.Certificates.ReferenceDate);
        Assert.Equal("none", report.Certificates.ReferenceSource);
        Assert.Empty(report.Certificates.BySubjectKey);
        Assert.Empty(report.Certificates.BySigningAlgorithm);
        Assert.Empty(report.Certificates.ByFamily);
        Assert.Empty(report.Certificates.ByKeyAndSigner);
        Assert.Equal(0, report.StoredKeys!.AwaitingRewrap);
        Assert.Equal(0, report.Summary.StoredKeysRsaWrapped);
        Assert.Equal(0, report.SshCas.Total);
        Assert.Empty(report.SshCas.Items);

        // No system signing CA and no Web TLS certificate: said as not read, never guessed.
        var system = Assert.Single(report.InstanceKeys!.Items, k => k.Key == "systemSigningKey");
        Assert.Null(system.Algorithm);
        Assert.Equal(AlgorithmFamily.Unknown, system.Family);
        var checkpoint = Assert.Single(report.InstanceKeys.Items, k => k.Key == "journalCheckpointKey");
        Assert.Null(checkpoint.Algorithm);
        Assert.Equal(AlgorithmFamily.Unknown, checkpoint.Family);
        Assert.False(Assert.Single(report.InstanceKeys.Items, k => k.Key == "webTlsKey").InUse);
        Assert.Equal(0, report.InstanceKeys.SealedSecrets.OnRecord);

        // The shipped policy forbids two signature algorithms and has no sunset rule.
        Assert.Equal(["SHA1WithRSA", "MD5WithRSA"], report.AlgorithmPolicy.Rules.Select(r => r.Algorithm));
        Assert.All(report.AlgorithmPolicy.Rules, r => Assert.Equal(ReadinessPolicyRule.KindForbidden, r.Kind));
        Assert.Null(report.AlgorithmPolicy.EarliestClassicalSunset);
        Assert.Null(report.AlgorithmPolicy.CertificatesOutlivingClassicalSunset);
        Assert.Equal(7, report.Protocols.Items.Count);
        Assert.All(report.Protocols.Items.Where(p => p.Key is "scep" or "acmeAccountKeys" or "windowsAutoenrollment" or "hsm"),
            p => Assert.Equal(ReadinessProtocol.StateDisabled, p.State));
    }

    [Fact]
    public async Task No_text_of_the_report_names_an_internal_plan_item()
    {
        using var db = InMemoryDbContextFactory.Create();
        var world = PostQuantumReadinessWorld.Seed(db);

        var report = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance);
        var json = System.Text.Json.JsonSerializer.Serialize(report, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));

        Assert.DoesNotContain("roadmap", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"\bQ\d+\.\d+", json);
        Assert.All(report.Protocols.Items, p => Assert.False(string.IsNullOrWhiteSpace(p.WaitsOn)));
    }

    [Fact]
    public async Task A_report_is_kept_for_the_cache_lifetime_per_scope_and_reference_date()
    {
        using var db = InMemoryDbContextFactory.Create();
        var world = PostQuantumReadinessWorld.Seed(db);
        var clock = new FixedTimeProvider(PostQuantumReadinessWorld.Now);
        var service = world.Service(new PostQuantumReadinessCache(), time: clock);

        var first = await service.ReadAsync(PostQuantumReadinessScope.WholeInstance);
        clock.Now = clock.Now.Add(PostQuantumReadinessCache.Lifetime - TimeSpan.FromSeconds(1));
        Assert.Same(first, await service.ReadAsync(PostQuantumReadinessScope.WholeInstance));

        // Another scope, another narrowing and another reference date are other reports.
        var scoped = await service.ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing]));
        Assert.NotSame(first, scoped);
        Assert.Same(scoped, await service.ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing])));
        Assert.NotSame(scoped, await service.ReadAsync(PostQuantumReadinessScope.Of([world.PqRoot])));
        Assert.NotSame(first, await service.ReadAsync(PostQuantumReadinessScope.WholeInstance with { SpaceId = world.SpaceTwo }));
        Assert.NotSame(first, await service.ReadAsync(PostQuantumReadinessScope.WholeInstance, new DateTime(2035, 1, 1)));

        clock.Now = clock.Now.AddSeconds(2);
        var later = await service.ReadAsync(PostQuantumReadinessScope.WholeInstance);
        Assert.NotSame(first, later);
        Assert.Equal(clock.Now.UtcDateTime, later.GeneratedAt);
    }

    [Fact]
    public async Task The_cache_builds_a_report_once_for_callers_that_ask_together_and_stays_bounded()
    {
        var cache = new PostQuantumReadinessCache();
        var now = PostQuantumReadinessWorld.Now;
        var builds = 0;
        var release = new TaskCompletionSource();
        async Task<PostQuantumReadinessReport> Slow()
        {
            Interlocked.Increment(ref builds);
            await release.Task;
            return new PostQuantumReadinessReport { GeneratedAt = now };
        }

        // Two callers of one scope at once: the second waits for the first and is given its report.
        var first = cache.GetOrBuildAsync("scope", now, Slow);
        var second = cache.GetOrBuildAsync("scope", now, Slow);
        release.SetResult();
        Assert.Same(await first, await second);
        Assert.Equal(1, builds);

        // A build that fails is not kept, and does not hold the next one up.
        await Assert.ThrowsAsync<InvalidOperationException>(() => cache.GetOrBuildAsync("fails", now, () => throw new InvalidOperationException()));
        Assert.NotNull(await cache.GetOrBuildAsync("fails", now, () => Task.FromResult(new PostQuantumReadinessReport())));

        // Past the most it keeps, it starts over rather than grow.
        for (var i = 0; i < PostQuantumReadinessCache.MaxEntries + 5; i++)
            await cache.GetOrBuildAsync($"key-{i}", now, () => Task.FromResult(new PostQuantumReadinessReport()));
        var rebuilt = 0;
        await cache.GetOrBuildAsync("scope", now, () => { rebuilt++; return Task.FromResult(new PostQuantumReadinessReport()); });
        Assert.Equal(1, rebuilt);

        // A waiting caller that gives up is released.
        var held = new TaskCompletionSource();
        var building = cache.GetOrBuildAsync("held", now, async () => { await held.Task; return new PostQuantumReadinessReport(); });
        using var gaveUp = new CancellationTokenSource();
        var waiting = cache.GetOrBuildAsync("other", now, () => Task.FromResult(new PostQuantumReadinessReport()), gaveUp.Token);
        gaveUp.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        held.SetResult();
        await building;
    }

    [Fact]
    public async Task The_sealed_secret_extension_point_fills_the_count_it_is_asked_for()
    {
        using var db = InMemoryDbContextFactory.Create();
        var world = PostQuantumReadinessWorld.Seed(db);

        var report = await world.Service(sealedSecrets: new SealedSecrets(1)).ReadAsync(PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(2, report.InstanceKeys!.SealedSecrets.OnRecord);
        Assert.Equal(1, report.InstanceKeys.SealedSecrets.UnderSignerKeyAlone);
        Assert.DoesNotContain("was not read", report.InstanceKeys.SealedSecrets.Basis);
    }

    private sealed class SealedSecrets(int? count) : ISealedSecretReadiness
    {
        public Task<int?> CountUnderSignerKeyAloneAsync(CancellationToken cancellationToken = default) => Task.FromResult(count);
    }

    /// <summary>The checkpoint key's algorithm is the one the signer's own rule makes, for every family of system key.</summary>
    [Theory]
    [InlineData("RSA", "2048")]
    [InlineData("ECDSA", "P-256")]
    [InlineData("ECDSA", "P-384")]
    [InlineData("ECDSA", "P-521")]
    [InlineData("Ed25519", "")]
    [InlineData("Ed448", "")]
    [InlineData("ML-DSA-44", "")]
    [InlineData("ML-DSA-87", "")]
    [InlineData("SLH-DSA-SHA2-128F", "")]
    [InlineData(PostQuantumReadinessWorld.Composite, "")]
    public void The_checkpoint_key_algorithm_follows_the_signers_rule(string algorithm, string size)
    {
        var system = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size).Public;

        var made = SignerJournalKeys.Generate(system).Public;

        Assert.Equal(AlgorithmFamily.Describe(made), PostQuantumReadinessService.CheckpointKeyAlgorithm(system));
    }

    [Theory]
    [InlineData(AlgorithmFamily.Classical, AlgorithmFamily.Classical, AlgorithmFamily.Classical)]
    [InlineData(AlgorithmFamily.PostQuantum, AlgorithmFamily.Classical, AlgorithmFamily.Classical)]
    [InlineData(AlgorithmFamily.Classical, AlgorithmFamily.Composite, AlgorithmFamily.Classical)]
    [InlineData(AlgorithmFamily.Unknown, AlgorithmFamily.Classical, AlgorithmFamily.Classical)]
    [InlineData(AlgorithmFamily.Classical, AlgorithmFamily.Unknown, AlgorithmFamily.Classical)]
    [InlineData(AlgorithmFamily.PostQuantum, AlgorithmFamily.PostQuantum, AlgorithmFamily.PostQuantum)]
    [InlineData(AlgorithmFamily.Composite, AlgorithmFamily.PostQuantum, AlgorithmFamily.PostQuantum)]
    [InlineData(AlgorithmFamily.Composite, AlgorithmFamily.Composite, AlgorithmFamily.PostQuantum)]
    [InlineData(AlgorithmFamily.PostQuantum, AlgorithmFamily.Unknown, AlgorithmFamily.Unknown)]
    [InlineData(AlgorithmFamily.Unknown, AlgorithmFamily.Composite, AlgorithmFamily.Unknown)]
    [InlineData(AlgorithmFamily.Unknown, AlgorithmFamily.Unknown, AlgorithmFamily.Unknown)]
    public void A_certificate_is_classical_when_its_key_or_its_signer_is(string subjectKey, string signedBy, string expected)
        => Assert.Equal(expected, PostQuantumReadinessService.Exposure(subjectKey, signedBy));

    [Theory]
    [InlineData("rsa", "RSA")]
    [InlineData("EC", "ECDSA")]
    [InlineData("ed25519", "Ed25519")]
    [InlineData("ml-dsa-65", "ML-DSA-65")]
    [InlineData("id-MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-P384-SHA512")]
    [InlineData("", "Not recorded")]
    [InlineData("Unknown", "Not recorded")]
    [InlineData(null, "Not recorded")]
    [InlineData("GOST", "GOST")]
    public void A_recorded_key_algorithm_has_one_spelling(string? recorded, string expected)
        => Assert.Equal(expected, PostQuantumReadinessService.KeyAlgorithmName(recorded));
}

/// <summary>
/// The readiness report scenarios, provider-neutral: each seeds <see cref="PostQuantumReadinessWorld"/>
/// into the context it is given and asserts the report over it.
/// </summary>
internal static class PostQuantumReadinessScenarios
{
    private static void Counts(ReadinessExpiryCounts counts, int total, int within1Year, int oneToThreeYears, int beyond3Years, int? afterReference)
    {
        Assert.Equal((total, within1Year, oneToThreeYears, beyond3Years, afterReference),
            (counts.Total, counts.Within1Year, counts.OneToThreeYears, counts.Beyond3Years, counts.AfterReferenceDate));
    }

    internal static async Task Every_number_of_the_whole_instance_report(ModularCADbContext db)
    {
        var world = PostQuantumReadinessWorld.Seed(db);

        var report = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(3, report.SchemaVersion);
        Assert.Equal(PostQuantumReadinessWorld.Now, report.GeneratedAt);
        Assert.Equal(ReadinessScope.Instance, report.Scope.Visibility);
        Assert.Null(report.Scope.CaId);
        Assert.Null(report.Scope.SpaceId);

        // ---- the CAs: the deleted one and the SSH CA are not among them ----
        Assert.Equal((6, 3, 1, 1, 1), (report.Cas.Total, report.Cas.Classical, report.Cas.PostQuantum, report.Cas.Composite, report.Cas.Unknown));
        Assert.Equal(
            ["Classic Issuing CA", "Classic Root CA", "ModularCA System Signing CA", "Composite Root CA", "PQ Root CA", "Unreadable CA"],
            report.Cas.Items.Select(ca => ca.Name));
        Assert.False(string.IsNullOrWhiteSpace(report.Cas.Basis));

        var issuing = report.Cas.Items[0];
        Assert.Equal((world.ClassicIssuing, "classic-issuing", (Guid?)world.SpaceOne), (issuing.Id, issuing.Label, issuing.SpaceId));
        Assert.Equal(("RSA 2048", AlgorithmFamily.Classical, "intermediate", 7), (issuing.KeyAlgorithm, issuing.Family, issuing.Kind, issuing.LiveCertificates));
        Assert.Equal(AlgorithmFamily.Classical, issuing.SignedByFamily);
        Assert.Contains("ECDSA", issuing.SignedByAlgorithm, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc), issuing.NotAfter);
        Assert.False(issuing.IsSystemSigning);
        Assert.True(issuing.Enabled);
        Assert.Null(issuing.PostQuantumHalf);

        var root = report.Cas.Items[1];
        Assert.Equal(("ECDSA P-256", AlgorithmFamily.Classical, "root", 0, "Pkcs11"), (root.KeyAlgorithm, root.Family, root.Kind, root.LiveCertificates, root.KeyStorage));

        var system = report.Cas.Items[2];
        Assert.True(system.IsSystemSigning);
        Assert.Equal(("ECDSA P-384", AlgorithmFamily.Classical, "root", 0), (system.KeyAlgorithm, system.Family, system.Kind, system.LiveCertificates));
        Assert.Null(system.SpaceId);

        var composite = report.Cas.Items[3];
        Assert.Equal((PostQuantumReadinessWorld.Composite, AlgorithmFamily.Composite, "root", 1), (composite.KeyAlgorithm, composite.Family, composite.Kind, composite.LiveCertificates));
        Assert.Equal(("ML-DSA-65", "ECDSA P-384"), (composite.PostQuantumHalf, composite.ClassicalHalf));
        Assert.Equal((PostQuantumReadinessWorld.Composite, AlgorithmFamily.Composite), (composite.SignedByAlgorithm, composite.SignedByFamily));

        var pq = report.Cas.Items[4];
        Assert.Equal(("ML-DSA-65", AlgorithmFamily.PostQuantum, "root", 3), (pq.KeyAlgorithm, pq.Family, pq.Kind, pq.LiveCertificates));
        Assert.Equal(AlgorithmFamily.PostQuantum, pq.SignedByFamily);

        var unreadable = report.Cas.Items[5];
        Assert.Equal((null, AlgorithmFamily.Unknown, null, null), (unreadable.KeyAlgorithm, unreadable.Family, unreadable.Kind, unreadable.NotAfter));

        // ---- the live certificates: 14, of 16 rows that are not CA certificates ----
        var certificates = report.Certificates;
        Assert.Equal(PostQuantumReadinessWorld.Now.AddYears(1), certificates.OneYearFrom);
        Assert.Equal(PostQuantumReadinessWorld.Now.AddYears(3), certificates.ThreeYearsFrom);
        Assert.Equal(PostQuantumReadinessWorld.RsaSunset, certificates.ReferenceDate);
        Assert.Equal("sunsetRule", certificates.ReferenceSource);
        Counts(certificates.All, 14, 5, 4, 5, 9);
        Counts(certificates.Classical, 10, 4, 3, 3, 6);
        Counts(certificates.PostQuantum, 2, 0, 1, 1, 2);
        Counts(certificates.Unknown, 2, 1, 0, 1, 1);

        Assert.Equal(["RSA", "ECDSA", PostQuantumReadinessWorld.Composite, "ML-DSA-65", "ML-DSA-44", "Not recorded"],
            certificates.BySubjectKey.Select(r => r.Algorithm));
        Assert.Equal(
            [AlgorithmFamily.Classical, AlgorithmFamily.Classical, AlgorithmFamily.Composite, AlgorithmFamily.PostQuantum, AlgorithmFamily.PostQuantum, AlgorithmFamily.Unknown],
            certificates.BySubjectKey.Select(r => r.Family));
        Counts(certificates.BySubjectKey[0], 6, 4, 1, 1, 2);
        Counts(certificates.BySubjectKey[1], 2, 0, 1, 1, 2);
        Counts(certificates.BySubjectKey[2], 1, 0, 0, 1, 1);
        Assert.Equal(("ML-DSA-65", "ECDSA P-384"), (certificates.BySubjectKey[2].PostQuantumHalf, certificates.BySubjectKey[2].ClassicalHalf));
        Counts(certificates.BySubjectKey[3], 2, 0, 2, 0, 2);
        Counts(certificates.BySubjectKey[4], 1, 0, 0, 1, 1);
        Counts(certificates.BySubjectKey[5], 2, 1, 0, 1, 1);

        Assert.Equal(["RSA 2048", "Ed25519", PostQuantumReadinessWorld.Composite, "ML-DSA-65", "Not recorded"],
            certificates.BySigningAlgorithm.Select(r => r.Algorithm));
        Assert.Equal(
            [AlgorithmFamily.Classical, AlgorithmFamily.Classical, AlgorithmFamily.Composite, AlgorithmFamily.PostQuantum, AlgorithmFamily.Unknown],
            certificates.BySigningAlgorithm.Select(r => r.Family));
        Counts(certificates.BySigningAlgorithm[0], 7, 2, 3, 2, 5);
        Counts(certificates.BySigningAlgorithm[1], 1, 1, 0, 0, 0);
        Counts(certificates.BySigningAlgorithm[2], 1, 0, 0, 1, 1);
        Assert.Equal(("ML-DSA-65", "ECDSA P-384"), (certificates.BySigningAlgorithm[2].PostQuantumHalf, certificates.BySigningAlgorithm[2].ClassicalHalf));
        Counts(certificates.BySigningAlgorithm[3], 3, 1, 1, 1, 2);
        Counts(certificates.BySigningAlgorithm[4], 2, 1, 0, 1, 1);

        var cells = certificates.ByFamily.ToDictionary(c => (c.SubjectKeyFamily, c.SignedByFamily), c => (c.Total, c.Exposure));
        Assert.Equal(new Dictionary<(string, string), (int, string)>
        {
            [(AlgorithmFamily.Classical, AlgorithmFamily.Classical)] = (6, AlgorithmFamily.Classical),
            [(AlgorithmFamily.Classical, AlgorithmFamily.PostQuantum)] = (1, AlgorithmFamily.Classical),
            [(AlgorithmFamily.Classical, AlgorithmFamily.Unknown)] = (1, AlgorithmFamily.Classical),
            [(AlgorithmFamily.Composite, AlgorithmFamily.Composite)] = (1, AlgorithmFamily.PostQuantum),
            [(AlgorithmFamily.PostQuantum, AlgorithmFamily.Classical)] = (1, AlgorithmFamily.Classical),
            [(AlgorithmFamily.PostQuantum, AlgorithmFamily.PostQuantum)] = (1, AlgorithmFamily.PostQuantum),
            [(AlgorithmFamily.PostQuantum, AlgorithmFamily.Unknown)] = (1, AlgorithmFamily.Unknown),
            [(AlgorithmFamily.Unknown, AlgorithmFamily.Classical)] = (1, AlgorithmFamily.Classical),
            [(AlgorithmFamily.Unknown, AlgorithmFamily.PostQuantum)] = (1, AlgorithmFamily.Unknown),
        }, cells);

        // By key and signer together: the same certificates, each pair once, classical rows first.
        var pairs = certificates.ByKeyAndSigner;
        Assert.Equal(pairs.Count, pairs.Select(r => (r.Algorithm, r.SignedByAlgorithm)).Distinct().Count());
        static (int, int, int, int, int?) Sum(IEnumerable<ReadinessExpiryCounts> rows) => rows.Aggregate((0, 0, 0, 0, (int?)0),
            (a, r) => (a.Item1 + r.Total, a.Item2 + r.Within1Year, a.Item3 + r.OneToThreeYears, a.Item4 + r.Beyond3Years, a.Item5 + r.AfterReferenceDate));
        static (int, int, int, int, int?) Of(ReadinessExpiryCounts r) => (r.Total, r.Within1Year, r.OneToThreeYears, r.Beyond3Years, r.AfterReferenceDate);
        Assert.Equal(Of(certificates.All), Sum(pairs));
        foreach (var row in certificates.BySubjectKey)
            Assert.Equal(Of(row), Sum(pairs.Where(p => p.Algorithm == row.Algorithm)));
        foreach (var row in certificates.BySigningAlgorithm)
            Assert.Equal(Of(row), Sum(pairs.Where(p => p.SignedByAlgorithm == row.Algorithm)));
        Assert.All(pairs, p => Assert.Equal(PostQuantumReadinessService.Exposure(p.Family, p.SignedByFamily), p.Exposure));
        Assert.Equal(pairs.OrderBy(p => p.Exposure == AlgorithmFamily.Classical ? 0 : 1).Select(p => p.Exposure), pairs.Select(p => p.Exposure));
        var compositePair = Assert.Single(pairs, p => p.Algorithm == PostQuantumReadinessWorld.Composite);
        Assert.Equal((PostQuantumReadinessWorld.Composite, "ML-DSA-65", "ECDSA P-384", "ML-DSA-65", "ECDSA P-384"),
            (compositePair.SignedByAlgorithm, compositePair.PostQuantumHalf, compositePair.ClassicalHalf, compositePair.SignedByPostQuantumHalf, compositePair.SignedByClassicalHalf));
        Assert.All(pairs.Where(p => p.Family != AlgorithmFamily.Composite), p => Assert.Null(p.PostQuantumHalf));

        // ---- the summary ----
        var summary = report.Summary;
        Assert.Equal((3, 1, 1, 1), (summary.CasClassical, summary.CasPostQuantum, summary.CasComposite, summary.CasUnknown));
        Assert.Equal((10, 2, 2, 3), (summary.LiveCertificatesClassical, summary.LiveCertificatesPostQuantum, summary.LiveCertificatesUnknown,
            summary.ClassicalCertificatesBeyond3Years));
        Assert.Equal(1, summary.StoredKeysRsaWrapped);

        // ---- the stored keys ----
        var stored = report.StoredKeys!;
        Assert.Equal((2, 1, 1, 1, 1), (stored.AwaitingRewrap, stored.OnCertificates, stored.OnRequests, stored.RsaWrapped, stored.WrapNotKnown));

        // ---- the instance's own keys ----
        var keys = report.InstanceKeys!.Items.ToDictionary(k => k.Key);
        Assert.Equal(["systemSigningKey", "journalCheckpointKey", "webTlsKey", "signerChannelIdentity", "sessionTokenKey"], report.InstanceKeys.Items.Select(k => k.Key));
        Assert.Equal(("ECDSA P-384", AlgorithmFamily.Classical, "certificate", true),
            (keys["systemSigningKey"].Algorithm, keys["systemSigningKey"].Family, keys["systemSigningKey"].Source, keys["systemSigningKey"].InUse));
        Assert.Equal(("ECDSA P-384", AlgorithmFamily.Classical, "rule"),
            (keys["journalCheckpointKey"].Algorithm, keys["journalCheckpointKey"].Family, keys["journalCheckpointKey"].Source));
        Assert.Equal(("ECDSA P-256", AlgorithmFamily.Classical, AlgorithmFamily.Classical, true),
            (keys["webTlsKey"].Algorithm, keys["webTlsKey"].Family, keys["webTlsKey"].SignedByFamily, keys["webTlsKey"].InUse));
        Assert.Contains("ECDSA", keys["webTlsKey"].SignedByAlgorithm, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new DateTime(2049, 1, 1, 0, 0, 0, DateTimeKind.Utc), keys["webTlsKey"].NotAfter);
        Assert.Equal(("ECDSA P-256", AlgorithmFamily.Classical, false, "construction"),
            (keys["signerChannelIdentity"].Algorithm, keys["signerChannelIdentity"].Family, keys["signerChannelIdentity"].InUse, keys["signerChannelIdentity"].Source));
        Assert.Equal(("HMAC-SHA256", AlgorithmFamily.Symmetric), (keys["sessionTokenKey"].Algorithm, keys["sessionTokenKey"].Family));
        Assert.All(report.InstanceKeys.Items, k => Assert.False(string.IsNullOrWhiteSpace(k.RestsOnIt)));
        Assert.Equal((2, (int?)null), (report.InstanceKeys.SealedSecrets.OnRecord, report.InstanceKeys.SealedSecrets.UnderSignerKeyAlone));
        Assert.Contains("was not read", report.InstanceKeys.SealedSecrets.Basis);

        // ---- the SSH CA keys ----
        Assert.Equal((3, 3), (report.SshCas.Total, report.SshCas.Classical));
        Assert.Equal(
            [("ecdsa-sha2-nistp384", "ECDSA P-384", 1, 0), ("ssh-ed25519", "Ed25519", 1, 1), ("ssh-rsa", "RSA 3072", 1, 1)],
            report.SshCas.Items.Select(k => (k.KeyType, k.Algorithm, k.Count, k.Enabled)));
        Assert.All(report.SshCas.Items, k => Assert.Equal(AlgorithmFamily.Classical, k.Family));

        // ---- the protocols ----
        Assert.Equal(["scep", "acmeAccountKeys", "dpop", "passkeys", "tlsKeyExchange", "hsm", "windowsAutoenrollment"], report.Protocols.Items.Select(p => p.Key));
        var protocols = report.Protocols.Items.ToDictionary(p => p.Key, p => (p.State, p.Count));
        Assert.Equal((ReadinessProtocol.StateEnabled, 1), protocols["scep"]);
        Assert.Equal((ReadinessProtocol.StateDisabled, 1), protocols["acmeAccountKeys"]);
        Assert.Equal((ReadinessProtocol.StateEnabled, null), protocols["dpop"]);
        Assert.Equal((ReadinessProtocol.StateEnabled, 2), protocols["passkeys"]);
        Assert.Equal((ReadinessProtocol.StateNotMeasured, null), protocols["tlsKeyExchange"]);
        Assert.Equal((ReadinessProtocol.StateEnabled, 2), protocols["hsm"]);
        Assert.Equal((ReadinessProtocol.StateDisabled, 0), protocols["windowsAutoenrollment"]);
        Assert.All(report.Protocols.Items, p =>
        {
            Assert.False(string.IsNullOrWhiteSpace(p.Name));
            Assert.False(string.IsNullOrWhiteSpace(p.ClassicalBecause));
            Assert.False(string.IsNullOrWhiteSpace(p.WaitsOn));
        });

        // ---- the algorithm policy: two forbidden algorithms, then the sunset rules by date; the unreadable rule is left out ----
        var policy = report.AlgorithmPolicy;
        Assert.True(policy.Enforced);
        Assert.Equal(
            new (string, string, string, DateTime?, bool, int?)[]
            {
                (ReadinessPolicyRule.KindForbidden, "SHA1WithRSA", AlgorithmFamily.Classical, null, true, null),
                (ReadinessPolicyRule.KindForbidden, "MD5WithRSA", AlgorithmFamily.Classical, null, true, null),
                (ReadinessPolicyRule.KindSunset, "RSA-2048", AlgorithmFamily.Classical, PostQuantumReadinessWorld.RsaSunset, false, 1),
                (ReadinessPolicyRule.KindSunset, "ECDSA", AlgorithmFamily.Classical, PostQuantumReadinessWorld.EcdsaSunset, false, 1),
                (ReadinessPolicyRule.KindSunset, "ML-DSA-44", AlgorithmFamily.PostQuantum, new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc), false, null),
            },
            policy.Rules.Select(r => (r.Kind, r.Algorithm, r.Family, r.Date, r.InEffect, r.LiveCertificatesAfter)));
        Assert.Equal(PostQuantumReadinessWorld.RsaSunset, policy.EarliestClassicalSunset);
        Assert.Equal(2, policy.CertificatesOutlivingClassicalSunset);

        foreach (var basis in new[] { report.Certificates.Basis, stored.Basis, report.InstanceKeys.Basis, report.SshCas.Basis, report.Protocols.Basis, policy.Basis })
            Assert.False(string.IsNullOrWhiteSpace(basis));
    }

    internal static async Task A_scoped_caller_gets_their_cas_and_no_instance_row(ModularCADbContext db)
    {
        var world = PostQuantumReadinessWorld.Seed(db);

        var report = await world.Service().ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing]));

        Assert.Equal(ReadinessScope.Scoped, report.Scope.Visibility);
        var ca = Assert.Single(report.Cas.Items);
        Assert.Equal((world.ClassicIssuing, 7), (ca.Id, ca.LiveCertificates));
        Assert.Equal((1, 1, 0, 0, 0), (report.Cas.Total, report.Cas.Classical, report.Cas.PostQuantum, report.Cas.Composite, report.Cas.Unknown));
        Counts(report.Certificates.All, 7, 2, 3, 2, 5);
        Counts(report.Certificates.Classical, 7, 2, 3, 2, 5);
        Counts(report.Certificates.PostQuantum, 0, 0, 0, 0, 0);
        Counts(report.Certificates.Unknown, 0, 0, 0, 0, 0);
        Assert.Equal(["RSA 2048"], report.Certificates.BySigningAlgorithm.Select(r => r.Algorithm));
        Assert.Contains("in scope", report.Certificates.Basis);

        Assert.Null(report.StoredKeys);
        Assert.Null(report.InstanceKeys);
        Assert.Null(report.Summary.StoredKeysRsaWrapped);
        Assert.Equal(0, report.SshCas.Total);
        Assert.Empty(report.SshCas.Items);

        var protocols = report.Protocols.Items.ToDictionary(p => p.Key, p => (p.State, p.Count));
        // SCEP is enabled on a CA this caller does not see.
        Assert.Equal((ReadinessProtocol.StateDisabled, 0), protocols["scep"]);
        Assert.Equal((ReadinessProtocol.StateEnabled, null), protocols["passkeys"]);
        Assert.Equal((ReadinessProtocol.StateNotVisible, 0), protocols["hsm"]);

        // The sunset rules are counted over the caller's certificates.
        Assert.Equal(2, report.AlgorithmPolicy.CertificatesOutlivingClassicalSunset);

        // A caller who also holds the SSH CA sees its keys; one who holds nothing sees nothing.
        var withSsh = await world.Service().ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing, world.SshCa]));
        Assert.Equal(3, withSsh.SshCas.Total);
        Assert.Equal((ReadinessProtocol.StateEnabled, 1), withSsh.Protocols.Items.Where(p => p.Key == "hsm").Select(p => (p.State, p.Count)).Single());
        var nothing = await world.Service().ReadAsync(PostQuantumReadinessScope.Of([]));
        Assert.Empty(nothing.Cas.Items);
        Assert.Equal(0, nothing.Certificates.All.Total);
        Assert.Empty(nothing.Certificates.BySubjectKey);
        Assert.Null(nothing.InstanceKeys);
    }

    internal static async Task A_report_narrowed_to_a_space_or_a_ca_counts_only_that(ModularCADbContext db)
    {
        var world = PostQuantumReadinessWorld.Seed(db);

        var space = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance with { SpaceId = world.SpaceTwo });
        Assert.Equal((ReadinessScope.Instance, (Guid?)world.SpaceTwo), (space.Scope.Visibility, space.Scope.SpaceId));
        Assert.Equal(["Composite Root CA", "PQ Root CA"], space.Cas.Items.Select(ca => ca.Name));
        Counts(space.Certificates.All, 4, 1, 1, 2, 3);
        Counts(space.Certificates.Classical, 1, 0, 0, 1, 1);
        Counts(space.Certificates.PostQuantum, 2, 0, 1, 1, 2);
        Counts(space.Certificates.Unknown, 1, 1, 0, 0, 0);
        // The instance's own rows belong to no space, and an instance-wide caller keeps them.
        Assert.NotNull(space.InstanceKeys);
        Assert.Equal(2, space.StoredKeys!.AwaitingRewrap);
        Assert.Equal(0, space.SshCas.Total);

        var ca = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance with { CaId = world.PqRoot });
        Assert.Equal(world.PqRoot, Assert.Single(ca.Cas.Items).Id);
        Counts(ca.Certificates.All, 3, 1, 1, 1, 2);

        // A scoped caller who names a CA they do not hold gets nothing of it.
        var others = await world.Service().ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing]) with { CaId = world.PqRoot });
        Assert.Empty(others.Cas.Items);
        Assert.Equal(0, others.Certificates.All.Total);
        var otherSpace = await world.Service().ReadAsync(PostQuantumReadinessScope.Of([world.ClassicIssuing]) with { SpaceId = world.SpaceTwo });
        Assert.Empty(otherSpace.Cas.Items);
        Assert.Equal(0, otherSpace.Certificates.All.Total);
    }

    internal static async Task A_date_asked_for_replaces_the_sunset_date_as_the_reference(ModularCADbContext db)
    {
        var world = PostQuantumReadinessWorld.Seed(db);

        var report = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance, new DateTime(2030, 6, 1, 15, 30, 0));

        Assert.Equal(new DateTime(2030, 6, 1, 0, 0, 0, DateTimeKind.Utc), report.Certificates.ReferenceDate);
        Assert.Equal("request", report.Certificates.ReferenceSource);
        // Still valid after 1 June 2030: L4, L8, P2, C1 and N2.
        Counts(report.Certificates.All, 14, 5, 4, 5, 5);
        Counts(report.Certificates.Classical, 10, 4, 3, 3, 3);
        Counts(report.Certificates.PostQuantum, 2, 0, 1, 1, 1);
        Counts(report.Certificates.Unknown, 2, 1, 0, 1, 1);
        // The sunset rules keep their own dates.
        Assert.Equal(2, report.AlgorithmPolicy.CertificatesOutlivingClassicalSunset);
        Assert.Equal([1, 1], report.AlgorithmPolicy.Rules.Where(r => r.LiveCertificatesAfter != null).Select(r => r.LiveCertificatesAfter!.Value));

        // With no sunset rule and no date, nothing is counted against a date.
        world.Config.CertPolicy.AlgorithmSunsetRules = [];
        var none = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance);
        Assert.Null(none.Certificates.ReferenceDate);
        Assert.Equal("none", none.Certificates.ReferenceSource);
        Assert.Null(none.Certificates.All.AfterReferenceDate);
        Assert.All(none.Certificates.BySubjectKey, r => Assert.Null(r.AfterReferenceDate));
        Assert.Null(none.AlgorithmPolicy.CertificatesOutlivingClassicalSunset);

        // A policy that is not enforced still lists its rules, none in effect.
        world.Config.CertPolicy.Enabled = false;
        world.Config.CertPolicy.AlgorithmSunsetRules = ["RSA:2020-01-01"];
        var off = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance);
        Assert.False(off.AlgorithmPolicy.Enforced);
        Assert.All(off.AlgorithmPolicy.Rules, r => Assert.False(r.InEffect));
        // Every live certificate with an RSA key outlives a date in the past: L1, L2, L3, P2, D1 and N1.
        Assert.Equal(6, off.AlgorithmPolicy.CertificatesOutlivingClassicalSunset);
        world.Config.CertPolicy.Enabled = true;
        var on = await world.Service().ReadAsync(PostQuantumReadinessScope.WholeInstance);
        Assert.True(Assert.Single(on.AlgorithmPolicy.Rules, r => r.Kind == ReadinessPolicyRule.KindSunset).InEffect);
    }
}
