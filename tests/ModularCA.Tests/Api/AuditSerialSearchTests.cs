using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// The audit search by target finds a certificate serial's records in the form 0.4.6 writes
/// (whole octets, which is also how a typed serial is now recorded) and in the minimal form of
/// 0.4.5 and earlier, whichever spelling the search is typed in: upper or lower case, with or
/// without the leading zero, or pasted with colons or spaces. Recorded rows are not rewritten.
/// A record written before 0.4.6 with the serial exactly as a caller typed it (lower case,
/// separators, extra zeros) is found only by that same text.
/// </summary>
public sealed class AuditSerialSearchTests
{
    private const string Audit = "Admin.AdminAuditController";

    [Theory]
    [InlineData("02C06F")]
    [InlineData("2C06F")]
    [InlineData("02c06f")]
    [InlineData("02:c0:6f")]
    [InlineData("02 C0 6F")]
    public async Task A_search_for_a_serial_finds_its_records_in_both_stored_forms(string asked)
    {
        var w = new World();
        var audit = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);
        var since = new AuditLogEntity { ActionType = AuditActionType.CertificateRevoked, TargetEntityType = "Certificate", TargetEntityId = "02C06F" };
        var before = new AuditLogEntity { ActionType = AuditActionType.CertificateHeld, TargetEntityType = "Certificate", TargetEntityId = "2C06F", Timestamp = DateTime.UtcNow.AddDays(-30) };
        var other = new AuditLogEntity { ActionType = AuditActionType.CertificateRevoked, TargetEntityType = "Certificate", TargetEntityId = "02C06E" };
        audit.AuditLogs.AddRange(since, before, other);
        audit.SaveChanges();
        w.Services[typeof(AuditDbContext)] = audit;
        var auditor = w.User("sys-auditor", w.Group("system-auditor", null, null, Capabilities.AuditorTemplate, system: true));

        var (status, body) = await SendAsync(w, auditor, Get(Audit, "GetAuditLogs", "/api/v1/admin/audit",
            ("targetEntityType", "Certificate"), ("targetEntityId", asked), ("page", 1), ("pageSize", 50)));

        Assert.Equal(200, status);
        using var json = JsonDocument.Parse(body);
        var found = Rows(json.RootElement).Select(r => Property(r, "Id").GetGuid()).ToHashSet();
        Assert.Equal(new HashSet<Guid> { since.Id, before.Id }, found);
    }

    /// <summary>A target that is not hex (a GUID with its dashes, a name) is matched exactly as given.</summary>
    [Fact]
    public async Task A_target_that_is_not_a_serial_is_matched_as_given()
    {
        var w = new World();
        var audit = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);
        var id = Guid.NewGuid().ToString();
        var row = new AuditLogEntity { ActionType = AuditActionType.CertificateRevoked, TargetEntityType = "Certificate", TargetEntityId = id };
        audit.AuditLogs.AddRange(row, new AuditLogEntity { ActionType = AuditActionType.CertificateRevoked, TargetEntityType = "Certificate", TargetEntityId = id.Replace("-", "") });
        audit.SaveChanges();
        w.Services[typeof(AuditDbContext)] = audit;
        var auditor = w.User("sys-auditor", w.Group("system-auditor", null, null, Capabilities.AuditorTemplate, system: true));

        var (status, body) = await SendAsync(w, auditor, Get(Audit, "GetAuditLogs", "/api/v1/admin/audit",
            ("targetEntityId", id), ("page", 1), ("pageSize", 50)));

        Assert.Equal(200, status);
        using var json = JsonDocument.Parse(body);
        Assert.Equal(row.Id, Property(Assert.Single(Rows(json.RootElement)), "Id").GetGuid());
    }

    /// <summary>The rows of a list response, whether it is an array or an object that holds one.</summary>
    private static IEnumerable<JsonElement> Rows(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray().ToList();
        return root.EnumerateObject().Single(p => p.Value.ValueKind == JsonValueKind.Array).Value.EnumerateArray().ToList();
    }

    /// <summary>A property by name, whatever case the serializer gave it.</summary>
    private static JsonElement Property(JsonElement row, string name)
        => row.EnumerateObject().Single(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;
}
