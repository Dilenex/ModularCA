using DnsClient;
using DnsClient.Protocol;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// RFC 8659 for the CAA check, over a fake resolver. A lookup error (SERVFAIL, REFUSED, a timeout)
/// was read as "no CAA record" and the walk went on to the parent, so a domain whose CAA could not
/// be read was issued for; it denies now, and only NXDOMAIN or an empty answer counts as no record.
/// An <c>issue</c> value with parameters (<c>"modularca; accounturi=..."</c>) never matched,
/// because the whole value was compared; the issuer domain name before the <c>;</c> is.
/// </summary>
public class CaaCheckServiceTests
{
    /// <summary>A DNS answer: a response code and the CAA records it carries.</summary>
    private sealed class Answer(DnsHeaderResponseCode code, params CaaRecord[] records) : IDnsQueryResponse
    {
        public IReadOnlyList<DnsQuestion> Questions { get; } = [];
        public IReadOnlyList<DnsResourceRecord> Additionals { get; } = [];
        public IEnumerable<DnsResourceRecord> AllRecords => records;
        public string AuditTrail => string.Empty;
        public IReadOnlyList<DnsResourceRecord> Answers { get; } = records;
        public IReadOnlyList<DnsResourceRecord> Authorities { get; } = [];
        public string ErrorMessage => code.ToString();
        public bool HasError => code != DnsHeaderResponseCode.NoError;
        public DnsResponseHeader Header { get; } = new(1, (ushort)code, 1, records.Length, 0, 0);
        public int MessageSize => 0;
        public NameServer NameServer => new(System.Net.IPAddress.Loopback);
        public DnsQuerySettings Settings => null!;
    }

    private static CaaRecord Caa(string name, string tag, string value, byte flags = 0)
        => new(new ResourceRecordInfo(name, ResourceRecordType.CAA, QueryClass.IN, 300, 0), flags, tag, value);

    /// <summary>A service enforcing CAA over <paramref name="zone"/>; a name not in it is NXDOMAIN.</summary>
    private static (CaaCheckService Service, List<string> Asked) Over(Dictionary<string, Func<Answer>> zone)
    {
        var asked = new List<string>();
        var config = new SystemConfig();
        config.Acme.EnforceCaa = true;
        var service = new CaaCheckService(config, NullLogger<CaaCheckService>.Instance, name =>
        {
            asked.Add(name);
            return Task.FromResult<IDnsQueryResponse>(zone.TryGetValue(name, out var answer)
                ? answer()
                : new Answer(DnsHeaderResponseCode.NotExistentDomain));
        });
        return (service, asked);
    }

    [Theory]
    [InlineData(DnsHeaderResponseCode.ServerFailure)]
    [InlineData(DnsHeaderResponseCode.Refused)]
    [InlineData(DnsHeaderResponseCode.FormatError)]
    public async Task A_lookup_error_denies_issuance_and_the_walk_stops(DnsHeaderResponseCode code)
    {
        var (service, asked) = Over(new()
        {
            ["host.example.com"] = () => new Answer(code),
        });

        Assert.False(await service.IsIssuanceAllowedAsync("host.example.com", isWildcard: false));
        Assert.Equal(["host.example.com"], asked);
    }

    /// <summary>A parent's failure denies as well: the relevant RRset could not be found.</summary>
    [Fact]
    public async Task A_lookup_error_at_a_parent_denies_issuance()
    {
        var (service, _) = Over(new()
        {
            ["host.example.com"] = () => new Answer(DnsHeaderResponseCode.NoError),
            ["example.com"] = () => new Answer(DnsHeaderResponseCode.ServerFailure),
        });

        Assert.False(await service.IsIssuanceAllowedAsync("host.example.com", isWildcard: false));
    }

    /// <summary>A timeout surfaces from DnsClient as an exception, and denies.</summary>
    [Fact]
    public async Task A_timeout_denies_issuance()
    {
        var config = new SystemConfig();
        config.Acme.EnforceCaa = true;
        var service = new CaaCheckService(config, NullLogger<CaaCheckService>.Instance,
            _ => throw new DnsResponseException(DnsResponseCode.ConnectionTimeout, "timed out"));

        Assert.False(await service.IsIssuanceAllowedAsync("host.example.com", isWildcard: false));
    }

    /// <summary>NXDOMAIN and NODATA at every level are no record, and issuance is allowed.</summary>
    [Fact]
    public async Task No_record_at_any_level_allows_issuance_after_walking_to_the_top()
    {
        var (service, asked) = Over(new()
        {
            ["example.com"] = () => new Answer(DnsHeaderResponseCode.NoError),
        });

        Assert.True(await service.IsIssuanceAllowedAsync("a.host.example.com", isWildcard: false));
        Assert.Equal(["a.host.example.com", "host.example.com", "example.com"], asked);
    }

    [Theory]
    [InlineData("modularca", true)]
    [InlineData("ModularCA", true)]
    [InlineData("modularca; accounturi=https://ca.example/acme/acct/1", true)]
    [InlineData(" modularca ;validationmethods=http-01", true)]
    [InlineData("letsencrypt.org; accounturi=https://acme.example/acct/1", false)]
    [InlineData(";", false)]
    [InlineData("", false)]
    [InlineData("modularca.evil.example", false)]
    public async Task The_issuer_domain_name_before_the_parameters_is_compared(string value, bool allowed)
    {
        var (service, _) = Over(new()
        {
            ["example.com"] = () => new Answer(DnsHeaderResponseCode.NoError, Caa("example.com", "issue", value)),
        });

        Assert.Equal(allowed, await service.IsIssuanceAllowedAsync("host.example.com", isWildcard: false));
    }

    /// <summary>For a wildcard, issuewild decides when present, with its parameters parsed the same way.</summary>
    [Fact]
    public async Task Issuewild_with_parameters_decides_for_a_wildcard()
    {
        var (service, _) = Over(new()
        {
            ["example.com"] = () => new Answer(DnsHeaderResponseCode.NoError,
                Caa("example.com", "issue", ";"),
                Caa("example.com", "issuewild", "modularca; accounturi=https://ca.example/acme/acct/1")),
        });

        Assert.True(await service.IsIssuanceAllowedAsync("example.com", isWildcard: true));
        Assert.False(await service.IsIssuanceAllowedAsync("example.com", isWildcard: false));
    }

    [Fact]
    public async Task Nothing_is_looked_up_when_caa_is_not_enforced()
    {
        var asked = 0;
        var service = new CaaCheckService(new SystemConfig(), NullLogger<CaaCheckService>.Instance, _ =>
        {
            asked++;
            return Task.FromResult<IDnsQueryResponse>(new Answer(DnsHeaderResponseCode.ServerFailure));
        });

        Assert.True(await service.IsIssuanceAllowedAsync("host.example.com", isWildcard: false));
        Assert.Equal(0, asked);
    }
}
