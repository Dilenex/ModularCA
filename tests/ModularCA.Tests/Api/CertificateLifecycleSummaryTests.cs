using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Drives <c>AdminCertificateController.GetLifecycleSummary</c> and the list's <c>replaced</c>
/// filter over in-memory rows: scope, the replacement rule both ways, and counts that do not
/// depend on the list's paging. The same scenarios run against PostgreSQL in
/// <c>PostgresLifecycleQueryTests</c>.
/// </summary>
public sealed class CertificateLifecycleSummaryTests
{
    [Fact]
    public async Task Another_spaces_certificates_are_not_counted()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.Another_spaces_certificates_are_not_counted(db);
    }

    [Fact]
    public async Task A_reissue_link_or_flag_marks_the_predecessor_replaced()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.A_reissue_link_or_flag_marks_the_predecessor_replaced(db);
    }

    [Fact]
    public async Task A_newer_valid_certificate_with_the_same_subject_and_san_set_replaces_regardless_of_order_and_case()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.A_newer_valid_certificate_with_the_same_subject_and_san_set_replaces_regardless_of_order_and_case(db);
    }

    [Fact]
    public async Task Counts_do_not_depend_on_the_list_page()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.Counts_do_not_depend_on_the_list_page(db);
    }

    [Fact]
    public async Task A_retired_or_dismissed_certificate_needs_no_attention()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.A_retired_or_dismissed_certificate_needs_no_attention(db);
    }

    [Fact]
    public async Task Expiry_warnings_follow_each_certificates_stored_instants()
    {
        using var db = InMemoryDbContextFactory.Create();
        await CertificateLifecycleScenarios.Expiry_warnings_follow_each_certificates_stored_instants(db);
    }

    [Fact]
    public void San_set_key_ignores_order_case_and_duplicates()
    {
        Assert.Equal(
            CertificateLifecycle.SanSetKey("[\"DNS:B.example\",\"DNS:a.example\",\"dns:a.example\"]"),
            CertificateLifecycle.SanSetKey("[\"DNS:a.example\",\"DNS:b.example\"]"));
        Assert.NotEqual(CertificateLifecycle.SanSetKey("[\"DNS:a.example\"]"), CertificateLifecycle.SanSetKey("[\"DNS:b.example\"]"));
    }
}

/// <summary>
/// The lifecycle summary and <c>replaced</c> filter scenarios, provider-neutral: each seeds its
/// rows into the context it is given and drives the controller over it.
/// </summary>
internal static class CertificateLifecycleScenarios
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminCertificateController";
    private static readonly Guid Operator = Guid.NewGuid();

    private sealed record Ca(CertificateAuthorityEntity Entity, CertificateEntity Cert);

    private static Ca SeedCa(ModularCADbContext db, string name, Guid? spaceId = null)
    {
        var cert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..16], SubjectDN = $"CN={name} CA",
            Issuer = $"CN={name} CA", IsCA = true, NotBefore = DateTime.UtcNow.AddYears(-1), NotAfter = DateTime.UtcNow.AddYears(5),
        };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = $"{name} CA", Label = name.ToLowerInvariant(), SpaceId = spaceId ?? Guid.NewGuid(),
            CertificateId = cert.CertificateId,
        };
        // PostgreSQL enforces the CA's foreign key to its space; the in-memory provider does not.
        var space = ca.SpaceId!.Value;
        if (db.Database.IsRelational() && !db.Spaces.Any(s => s.Id == space))
            db.Spaces.Add(new SpaceEntity { Id = space, Name = $"{name} space", Slug = $"{name.ToLowerInvariant()}-{space:N}"[..20] });
        db.Certificates.Add(cert);
        db.CertificateAuthorities.Add(ca);
        db.SaveChanges();
        return new Ca(ca, cert);
    }

    private static CertificateEntity Leaf(ModularCADbContext db, Ca ca, string cn, double notBeforeDays, double notAfterDays,
        string[]? sans = null, bool revoked = false, bool reissued = false, bool neverWarn = false)
    {
        var leaf = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = Guid.NewGuid().ToString("N")[..20],
            SubjectDN = $"CN={cn}",
            Issuer = ca.Cert.SubjectDN,
            IssuerCertificateId = ca.Cert.CertificateId,
            SubjectAlternativeNamesJson = JsonSerializer.Serialize(sans ?? [$"DNS:{cn}"]),
            NotBefore = DateTime.UtcNow.AddDays(notBeforeDays),
            NotAfter = DateTime.UtcNow.AddDays(notAfterDays),
            Revoked = revoked,
            IsReissued = reissued,
        };
        if (neverWarn)
            (leaf.ExpiryWarningAt, leaf.ExpiryAlertAt) = (leaf.NotAfter, leaf.NotAfter);
        db.Certificates.Add(leaf);
        db.SaveChanges();
        return leaf;
    }

    private static object NewController(ModularCADbContext db, ICaGroupAuthorizationService groupAuth)
    {
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed(ControllerName),
            new CertificateStore(db), new CurrentUserStub(Operator), new AccessStub(), db, null,
            new RecordingAlertService(), null, new RecordingAuditService(), groupAuth)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        return controller;
    }

    private static async Task<CertificateLifecycleSummaryModel> SummaryAsync(object controller, Guid? caId = null, Guid? spaceId = null)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("GetLifecycleSummary")!.Invoke(controller, [caId, spaceId])!;
        return Assert.IsType<CertificateLifecycleSummaryModel>(Assert.IsType<OkObjectResult>(result).Value);
    }

    private static async Task<JsonElement> HistogramTotalsAsync(object controller)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("ExpiryHistogram")!.Invoke(controller, [null, null, null, null, null])!;
        var json = JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value);
        return JsonDocument.Parse(json).RootElement.GetProperty("totals");
    }

    private static async Task<(int Total, List<CertificateInfoModel> Items)> ListAsync(object controller, string? status, string? replaced,
        int page = 1, int pageSize = 100)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("ListCertificates")!.Invoke(controller,
            [null, null, null, null, null, null, null, status, null, null, null, null, null, null, page, pageSize, replaced, null])!;
        var value = Assert.IsType<OkObjectResult>(result).Value!;
        var total = (int)value.GetType().GetProperty("total")!.GetValue(value)!;
        var items = ((IEnumerable<CertificateInfoModel>)value.GetType().GetProperty("items")!.GetValue(value)!).ToList();
        return (total, items);
    }

    /// <summary>The scenario behind <c>CertificateLifecycleSummaryTests.Another_spaces_certificates_are_not_counted</c>, on any provider.</summary>
    internal static async Task Another_spaces_certificates_are_not_counted(ModularCADbContext db)
    {
        var mine = SeedCa(db, "Mine");
        var theirs = SeedCa(db, "Theirs");
        Leaf(db, mine, "mine-expired.example", -60, -2);
        Leaf(db, mine, "mine-active.example", -10, 200);
        Leaf(db, theirs, "theirs-expired.example", -60, -3);
        Leaf(db, theirs, "theirs-soon.example", -60, 3);

        var scoped = NewController(db, new GroupAuthStub([mine.Entity.Id]));
        var summary = await SummaryAsync(scoped);
        Assert.Equal(2, summary.Total);
        Assert.Equal(1, summary.Expired);
        Assert.Equal(0, summary.ExpiringWithin30Days);
        Assert.Equal(new[] { "mine-expired.example" }, summary.Attention.Select(a => a.CommonName));
        Assert.Equal("mine", Assert.Single(summary.Attention).CaLabel);
        Assert.Equal(mine.Entity.Id, Assert.Single(summary.ByCa).CaId);

        var named = await SummaryAsync(scoped, spaceId: theirs.Entity.SpaceId);
        Assert.Equal(0, named.Total);
        Assert.Empty(named.Attention);

        var system = NewController(db, new GroupAuthStub([], system: true));
        var mineOnly = await SummaryAsync(system, spaceId: mine.Entity.SpaceId);
        Assert.Equal(2, mineOnly.Total);
        Assert.DoesNotContain(mineOnly.Attention, a => a.CommonName.StartsWith("theirs"));
        Assert.Equal(4, (await SummaryAsync(system)).Total);
    }

    /// <summary>The scenario behind <c>CertificateLifecycleSummaryTests.A_reissue_link_or_flag_marks_the_predecessor_replaced</c>, on any provider.</summary>
    internal static async Task A_reissue_link_or_flag_marks_the_predecessor_replaced(ModularCADbContext db)
    {
        var ca = SeedCa(db, "Link");
        var predecessor = Leaf(db, ca, "old.example", -100, -5);
        var successor = Leaf(db, ca, "renamed.example", -6, 300);
        db.CertificateRequests.Add(new CertRequestEntity
        {
            Subject = successor.SubjectDN, Status = "Issued", IssuedCertificateId = successor.CertificateId,
            RenewalOfCertificateId = predecessor.CertificateId,
        });
        var flagged = Leaf(db, ca, "flagged.example", -100, -4, reissued: true);
        var orphan = Leaf(db, ca, "orphan.example", -100, -3);
        db.SaveChanges();

        var controller = NewController(db, new GroupAuthStub([], system: true));
        var summary = await SummaryAsync(controller);
        Assert.Equal(3, summary.Expired);
        Assert.Equal(2, summary.ExpiredReplaced);
        Assert.Equal(1, summary.ExpiredNotReplaced);
        Assert.Equal(1, summary.RecentlyExpiredNotReplaced);
        Assert.Equal(orphan.CertificateId, Assert.Single(summary.Attention).CertificateId);

        var (_, items) = await ListAsync(controller, "expired", null);
        var listed = items.Single(i => i.CertificateId == predecessor.CertificateId);
        Assert.True(listed.Replaced);
        Assert.Equal(successor.SerialNumber, listed.ReplacedBySerial);
        var flaggedItem = items.Single(i => i.CertificateId == flagged.CertificateId);
        Assert.True(flaggedItem.Replaced);
        Assert.Null(flaggedItem.ReplacedBySerial);
        Assert.False(items.Single(i => i.CertificateId == orphan.CertificateId).Replaced);
    }

    /// <summary>The scenario behind <c>CertificateLifecycleSummaryTests.A_newer_valid_certificate_with_the_same_subject_and_san_set_replaces_regardless_of_order_and_case</c>, on any provider.</summary>
    internal static async Task A_newer_valid_certificate_with_the_same_subject_and_san_set_replaces_regardless_of_order_and_case(ModularCADbContext db)
    {
        var ca = SeedCa(db, "Match");
        var other = SeedCa(db, "Other");
        var replaced = Leaf(db, ca, "www.example", -100, -2, ["DNS:www.example", "DNS:api.example"]);
        var successor = Leaf(db, ca, "www.example", -10, 80, ["dns:API.example", "DNS:www.example"]);
        var differentSans = Leaf(db, ca, "mail.example", -100, -2, ["DNS:mail.example"]);
        Leaf(db, ca, "mail.example", -10, 80, ["DNS:mail.example", "DNS:smtp.example"]);
        var revokedSuccessor = Leaf(db, ca, "vpn.example", -100, -2);
        Leaf(db, ca, "vpn.example", -10, 80, revoked: true);
        var otherCa = Leaf(db, ca, "db.example", -100, -2);
        Leaf(db, other, "db.example", -10, 80);
        var expiredSuccessor = Leaf(db, ca, "ftp.example", -100, -20);
        Leaf(db, ca, "ftp.example", -30, -1);

        var controller = NewController(db, new GroupAuthStub([], system: true));
        var (_, items) = await ListAsync(controller, "expired", null);
        string? By(CertificateEntity c) => items.Single(i => i.CertificateId == c.CertificateId) is { Replaced: true } i ? i.ReplacedBySerial : null;

        Assert.Equal(successor.SerialNumber, By(replaced));
        Assert.Null(By(differentSans));
        Assert.Null(By(revokedSuccessor));
        Assert.Null(By(otherCa));
        Assert.Null(By(expiredSuccessor));

        var (yesTotal, yes) = await ListAsync(controller, "expired", "yes");
        Assert.Equal(1, yesTotal);
        Assert.Equal(replaced.CertificateId, Assert.Single(yes).CertificateId);
        var (noTotal, no) = await ListAsync(controller, "expired", "no");
        Assert.Equal(5, noTotal);
        Assert.DoesNotContain(no, i => i.CertificateId == replaced.CertificateId);

        var summary = await SummaryAsync(controller);
        Assert.Equal(1, summary.ExpiredReplaced);
        Assert.Equal(noTotal, summary.ExpiredNotReplaced);
    }

    /// <summary>The scenario behind <c>CertificateLifecycleSummaryTests.Counts_do_not_depend_on_the_list_page</c>, on any provider.</summary>
    internal static async Task Counts_do_not_depend_on_the_list_page(ModularCADbContext db)
    {
        var ca = SeedCa(db, "Paged");
        for (var i = 0; i < 30; i++) Leaf(db, ca, $"expired-{i}.example", -100, -1 - i * 0.5);
        for (var i = 0; i < 12; i++) Leaf(db, ca, $"soon-{i}.example", -60, 1 + i * 2);
        for (var i = 0; i < 8; i++) Leaf(db, ca, $"fine-{i}.example", -10, 200);
        Leaf(db, ca, "ancient.example", -400, -200);

        var controller = NewController(db, new GroupAuthStub([], system: true));
        var (_, firstPage) = await ListAsync(controller, null, null, page: 1, pageSize: 5);
        Assert.Equal(5, firstPage.Count);

        var summary = await SummaryAsync(controller);
        Assert.Equal(51, summary.Total);
        Assert.Equal(31, summary.Expired);
        Assert.Equal(20, summary.Active);
        Assert.Equal(4, summary.ExpiringWithin7Days);
        Assert.Equal(12, summary.ExpiringWithin30Days);
        // Every soon-N (60 days back, 1 to 23 ahead) has less than 30 % of its life left; those
        // with at most 10 % left (soon-0, -1, -2) are in their alert.
        Assert.Equal(12, summary.InExpiryWarning);
        Assert.Equal(12, summary.InExpiryWarningNotReplaced);
        Assert.Equal(3, summary.InExpiryAlert);
        Assert.Equal(3, summary.InExpiryAlertNotReplaced);
        Assert.Equal(1, summary.ExpiredUnchecked);
        Assert.Equal(30, summary.ExpiredNotReplaced);
        Assert.Equal(30, summary.RecentlyExpiredNotReplaced);
        Assert.Equal(42, summary.AttentionTotal);
        Assert.Equal(20, summary.Attention.Count);
        Assert.Equal("expired-0.example", summary.Attention[0].CommonName);
        Assert.All(summary.Attention, a => Assert.Equal("expired", a.State));
        Assert.Equal(51, Assert.Single(summary.ByCa).Total);

        var (expiredTotal, _) = await ListAsync(controller, "expired", null, pageSize: 5);
        Assert.Equal(summary.Expired, expiredTotal);
    }

    /// <summary>
    /// The scenario behind <c>CertificateLifecycleSummaryTests.A_retired_or_dismissed_certificate_needs_no_attention</c>,
    /// on any provider: retiring a certificate and dismissing another's expiry warning through the
    /// controller take both off the attention list and out of the not-replaced counts and the
    /// <c>replaced=no</c> list; undoing either brings it back; a revoked certificate is refused.
    /// </summary>
    internal static async Task A_retired_or_dismissed_certificate_needs_no_attention(ModularCADbContext db)
    {
        var ca = SeedCa(db, "Handled");
        var retired = Leaf(db, ca, "retired.example", -100, -2);
        var dismissed = Leaf(db, ca, "dismissed.example", -60, 3);
        var open = Leaf(db, ca, "open.example", -60, 5);
        var revoked = Leaf(db, ca, "revoked.example", -60, 4, revoked: true);

        var controller = NewController(db, new GroupAuthStub([], system: true));
        Task<IActionResult> Call(string action, params object?[] args)
            => (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;

        Assert.IsType<OkObjectResult>(await Call("RetireCertificate", retired.SerialNumber, null));
        Assert.IsType<OkObjectResult>(await Call("DismissExpiryWarning", dismissed.SerialNumber));
        Assert.IsType<BadRequestObjectResult>(await Call("RetireCertificate", revoked.SerialNumber, null));
        Assert.IsType<NotFoundObjectResult>(await Call("DismissExpiryWarning", "00"));

        var summary = await SummaryAsync(controller);
        Assert.Equal(open.CertificateId, Assert.Single(summary.Attention).CertificateId);
        Assert.Equal(0, summary.ExpiredNotReplaced);
        Assert.Equal(1, summary.ExpiringWithin30DaysNotReplaced);
        Assert.Equal(2, summary.ExpiringWithin30Days);
        Assert.Equal(2, summary.InExpiryWarning);
        Assert.Equal(1, summary.InExpiryWarningNotReplaced);
        Assert.Equal(2, summary.RetiredOrDismissed);

        var (_, notReplaced) = await ListAsync(controller, null, "no");
        Assert.Equal(new[] { open.CertificateId, revoked.CertificateId }.Order(), notReplaced.Select(i => i.CertificateId).Order());
        var (_, all) = await ListAsync(controller, null, null);
        Assert.NotNull(all.Single(i => i.CertificateId == retired.CertificateId).RetiredAt);
        Assert.Equal("operator", all.Single(i => i.CertificateId == dismissed.CertificateId).ExpiryWarningDismissedBy);

        Assert.IsType<OkObjectResult>(await Call("UndoRetireCertificate", retired.SerialNumber));
        Assert.IsType<OkObjectResult>(await Call("RestoreExpiryWarning", dismissed.SerialNumber));
        var restored = await SummaryAsync(controller);
        Assert.Equal(3, restored.AttentionTotal);
        Assert.Equal(0, restored.RetiredOrDismissed);
    }

    /// <summary>
    /// The scenario behind <c>CertificateLifecycleSummaryTests.Expiry_warnings_follow_each_certificates_stored_instants</c>,
    /// on any provider: a fresh 10-hour certificate needs no attention (it used to from birth);
    /// short-lived ones near their end are in their warning or alert; a 3-year one warns months
    /// ahead; a never-warn certificate stays out until it expires and is then expired, not
    /// replaced; the list's <c>expiring</c> and <c>alert</c> statuses return exactly the summary's
    /// counts, alone and with <c>replaced=no</c>, and the chart's <c>expiringSoon</c> matches.
    /// </summary>
    internal static async Task Expiry_warnings_follow_each_certificates_stored_instants(ModularCADbContext db)
    {
        const double hour = 1.0 / 24;
        var ca = SeedCa(db, "Expiry");
        var fresh = Leaf(db, ca, "fresh.example", -0.1 * hour, 9.9 * hour);
        var warned = Leaf(db, ca, "warned.example", -8 * hour, 2 * hour);
        var alerted = Leaf(db, ca, "alerted.example", -9.5 * hour, 0.5 * hour);
        var longLived = Leaf(db, ca, "long.example", -900, 200);
        var notYet = Leaf(db, ca, "not-yet.example", -10, 80);
        var quiet = Leaf(db, ca, "quiet.example", -89, 1, neverWarn: true);
        var quietExpired = Leaf(db, ca, "quiet-expired.example", -91, -1, neverWarn: true);
        Leaf(db, ca, "warned.example", -1 * hour, 24 * hour - 1 * hour);

        var controller = NewController(db, new GroupAuthStub([], system: true));
        var summary = await SummaryAsync(controller);

        Assert.Equal(3, summary.InExpiryWarning);
        Assert.Equal(1, summary.InExpiryAlert);
        Assert.Equal(2, summary.InExpiryWarningNotReplaced);
        Assert.Equal(1, summary.InExpiryAlertNotReplaced);
        var attention = summary.Attention.Select(a => a.CommonName).ToList();
        Assert.Equal(new[] { "quiet-expired.example", "alerted.example", "long.example" }, attention);
        Assert.DoesNotContain(fresh.CertificateId, summary.Attention.Select(a => a.CertificateId));
        Assert.DoesNotContain(quiet.CertificateId, summary.Attention.Select(a => a.CertificateId));
        Assert.DoesNotContain(notYet.CertificateId, summary.Attention.Select(a => a.CertificateId));
        var item = summary.Attention.Single(a => a.CertificateId == alerted.CertificateId);
        Assert.Equal("expiring", item.State);
        Assert.True(item.ExpiryAlertAt <= DateTime.UtcNow);
        // PostgreSQL keeps microseconds, the entity ticks.
        Assert.True(Math.Abs((longLived.ExpiryWarningAt - summary.Attention.Single(a => a.CertificateId == longLived.CertificateId).ExpiryWarningAt).TotalMilliseconds) < 1);
        Assert.Equal(1, summary.ExpiredNotReplaced);
        Assert.Contains(quietExpired.CertificateId, summary.Attention.Select(a => a.CertificateId));

        var (expiringTotal, expiring) = await ListAsync(controller, "expiring", null);
        Assert.Equal(summary.InExpiryWarning, expiringTotal);
        Assert.Equal(new[] { warned.CertificateId, alerted.CertificateId, longLived.CertificateId }.Order(), expiring.Select(i => i.CertificateId).Order());
        Assert.All(expiring, i => Assert.True(i.ExpiryWarningAt <= DateTime.UtcNow));
        var (expiringOpen, _) = await ListAsync(controller, "expiring", "no");
        Assert.Equal(summary.InExpiryWarningNotReplaced, expiringOpen);
        var (alertTotal, alerts) = await ListAsync(controller, "alert", null);
        Assert.Equal(summary.InExpiryAlert, alertTotal);
        Assert.Equal(alerted.CertificateId, Assert.Single(alerts).CertificateId);
        var (alertOpen, _) = await ListAsync(controller, "alert", "no");
        Assert.Equal(summary.InExpiryAlertNotReplaced, alertOpen);

        var (_, all) = await ListAsync(controller, null, null);
        var quietItem = all.Single(i => i.CertificateId == quiet.CertificateId);
        Assert.Equal(quietItem.NotAfter, quietItem.ExpiryWarningAt);

        var totals = await HistogramTotalsAsync(controller);
        Assert.Equal(summary.InExpiryWarning, totals.GetProperty("expiringSoon").GetInt32());
        Assert.Equal(summary.Active - summary.InExpiryWarning, totals.GetProperty("active").GetInt32());
    }

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class AccessStub : ICertificateAccessEvaluator
    {
        public bool CanViewCertificate(Guid userId, Guid certificateId) => true;
        public bool CanManageCertificate(Guid userId, Guid certificateId) => false;
    }

    private sealed class GroupAuthStub(List<Guid> caIds, bool system = false) : ICaGroupAuthorizationService
    {
        public Task<bool> HasSystemCapabilityAsync(Guid userId, string capability) => Task.FromResult(system);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability) => Task.FromResult(caIds);
        public Task<List<Guid>> GetAccessibleCaIdsAsync(Guid userId, string capability, Guid? spaceId) => Task.FromResult(caIds);
        public Task<bool> HasCaCapabilityAsync(Guid userId, Guid caId, string capability) => throw new NotSupportedException();
        public Task<bool> HasSpaceCapabilityAsync(Guid userId, Guid spaceId, string capability) => throw new NotSupportedException();
        public Task<List<Guid>> GetSpaceIdsWithCapabilityAsync(Guid userId, string capability) => throw new NotSupportedException();
        public Task<bool> IsSystemAdminAsync(Guid userId) => throw new NotSupportedException();
        public Task<List<CaGroupEntity>> GetUserGroupsAsync(Guid userId) => throw new NotSupportedException();
        public Task<SpaceFence> GetFenceAsync(Guid userId) => throw new NotSupportedException();
        public Task<EffectiveCapabilities> GetEffectiveCapabilitiesAsync(Guid userId) => throw new NotSupportedException();
        public Task<bool> HasResourceCapabilityAsync(Guid userId, string capability, string resourceType, Guid resourceId) => throw new NotSupportedException();
        public Task<(List<Guid> ResourceIds, bool HasWildcard)> GetGrantedResourceIdsAsync(Guid userId, string capabilityPrefix, string resourceType) => throw new NotSupportedException();
    }
}
