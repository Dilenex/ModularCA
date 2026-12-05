using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The readiness report's PQC Only group (schema version 2): the state of each scope, the CAs the
/// mode stops by their key or by the walk of their chain, the classical certificates issued before
/// the mode, the console certificate as the one exception, and what a scoped caller sees.
/// </summary>
public sealed class PqcOnlyReadinessTests
{
    private static PostQuantumReadinessService Service(PqcOnlyWorld p) => new(p.W.Db, new SystemConfig());

    [Fact]
    public async Task A_space_in_the_mode_lists_its_stopped_cas_what_was_issued_before_and_the_console_certificate()
    {
        var p = await PqcOnlyWorld.CreateAsync();
        var underClassical = p.AddApprovedRequest(p.PqUnderClassical, SubjectFamily.MlDsa, "before-chain");
        await p.IssueAsync(underClassical);
        var console = (await p.Requests.GenerateInfrastructureCsrAsync("CN=console.example.test", "ECDSA", 256, p.WebTlsProfileId,
            p.SigningProfileOf(p.PqIssuing).Id, ["DNS:console.example.test"], isInfrastructure: true)).csrId;
        await p.W.Issuance.IssueWebTlsCertificateAsync(console, null, DateTime.UtcNow.AddDays(90));
        await Task.Delay(20);
        var since = DateTime.UtcNow;
        p.SetSince(p.ThisSpace, since);

        var report = await Service(p).ReadAsync(PostQuantumReadinessScope.WholeInstance);

        var group = report.PqcOnly;
        Assert.True(group.AnyOn);
        Assert.False(group.Scopes[0].On);
        Assert.Null(group.Scopes[0].SpaceId);
        var space = group.Scopes.Single(s => s.SpaceId == p.ThisSpace);
        Assert.True(space.On);
        Assert.Equal(since, space.Since!.Value, TimeSpan.FromMilliseconds(1));
        Assert.Equal("space", space.Source);
        // The signer world's own classical CAs of the space are stopped too.
        Assert.Equal(space.StoppedCas.Count, space.StoppedCaCount);
        Assert.True(space.StoppedCaCount >= 2);
        var classical = space.StoppedCas.Single(c => c.CaId == p.ClassicalRoot.Id);
        Assert.Equal(ReadinessPqcOnlyStoppedCa.ClassicalKey, classical.Stopped);
        Assert.Equal("ECDSA P-256", classical.Key);
        Assert.NotNull(classical.OcspResponderNotAfter);
        var chain = space.StoppedCas.Single(c => c.CaId == p.PqUnderClassical.Id);
        Assert.Equal(ReadinessPqcOnlyStoppedCa.ClassicalChain, chain.Stopped);
        Assert.Contains("PQC Only Classical Root", chain.ClassicalAbove);
        Assert.True(chain.LiveCertificates >= 1);
        Assert.NotNull(chain.LastExpiry);
        Assert.DoesNotContain(space.StoppedCas, c => c.CaId == p.PqIssuing.Id || c.CaId == p.PqRoot.Id);
        Assert.True(space.ClassicalBeforeMode >= 2, "the console certificate's ECDSA key and the leaf of a stopped CA");
        Assert.Equal(0, space.Breaches);
        Assert.Null(group.BreachScan.LastRunAt);

        var consoleCertificate = Assert.IsType<ReadinessPqcOnlyConsoleCertificate>(group.ConsoleCertificate);
        Assert.Equal("ECDSA P-256", consoleCertificate.Key);
        Assert.Equal(p.PqIssuing.Name, consoleCertificate.CaName);
        Assert.True(consoleCertificate.IssuedInMode);
    }

    [Fact]
    public async Task A_classical_certificate_issued_before_the_mode_is_counted_and_a_post_quantum_one_is_not()
    {
        var p = await PqcOnlyWorld.CreateAsync();
        var since = DateTime.UtcNow.AddMinutes(10);
        p.SetSince(p.ThisSpace, since);
        var before = (await Service(p).ReadAsync(PostQuantumReadinessScope.WholeInstance)).PqcOnly.Scopes.Single(s => s.SpaceId == p.ThisSpace);

        p.SetSince(p.ThisSpace, null);
        await p.IssueAsync(p.AddApprovedRequest(p.PqIssuing, SubjectFamily.Classical, "before-ecdsa"));
        await p.IssueAsync(p.AddApprovedRequest(p.PqIssuing, SubjectFamily.MlDsa, "before-mldsa"));
        p.SetSince(p.ThisSpace, since);
        var after = (await Service(p).ReadAsync(PostQuantumReadinessScope.WholeInstance)).PqcOnly.Scopes.Single(s => s.SpaceId == p.ThisSpace);

        Assert.Equal(before.ClassicalBeforeMode + 1, after.ClassicalBeforeMode);
        Assert.NotNull(after.ClassicalBeforeModeLastExpiry);
    }

    [Fact]
    public async Task A_scoped_caller_sees_the_spaces_of_its_cas_and_no_console_certificate()
    {
        var p = await PqcOnlyWorld.CreateAsync();
        p.SetMode(PqcScope.ThisSpace);

        var report = await Service(p).ReadAsync(PostQuantumReadinessScope.Of([p.PqIssuing.Id]));

        Assert.Equal([null, p.ThisSpace], report.PqcOnly.Scopes.Select(s => s.SpaceId));
        var space = report.PqcOnly.Scopes[1];
        Assert.True(space.On);
        Assert.Equal(0, space.StoppedCaCount);
        Assert.Null(report.PqcOnly.ConsoleCertificate);
    }

    [Fact]
    public async Task With_the_mode_off_everywhere_nothing_is_stopped()
    {
        var p = await PqcOnlyWorld.CreateAsync();
        p.SetMode(PqcScope.Off);

        var report = await Service(p).ReadAsync(PostQuantumReadinessScope.WholeInstance);

        Assert.Equal(PostQuantumReadinessReport.CurrentSchemaVersion, report.SchemaVersion);
        Assert.False(report.PqcOnly.AnyOn);
        Assert.All(report.PqcOnly.Scopes, s => Assert.False(s.On));
        Assert.All(report.PqcOnly.Scopes, s => Assert.Equal(0, s.StoppedCaCount + s.ClassicalBeforeMode + s.Breaches));
    }
}
