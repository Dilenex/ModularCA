using ModularCA.Core.Services.Updates;
using Xunit;

namespace ModularCA.Tests.Updates;

/// <summary>
/// The order of release versions the console's software update compares a package with the
/// running build by: the core numerically, a release above its pre-releases, pre-release parts as
/// SemVer orders them. The host helper's version_cmp mirrors it (packaging/tests/apply-update-test.sh).
/// </summary>
public class ReleaseVersionTests
{
    [Theory]
    [InlineData("1.2.0", "1.1.9", 1)]
    [InlineData("1.10.0", "1.9.0", 1)]
    [InlineData("2.0.0", "1.99.99", 1)]
    [InlineData("0.4.8", "0.4.8", 0)]
    [InlineData("1.0.0", "1.0.0-rc.1", 1)]
    [InlineData("1.0.0-rc.1", "1.0.0", -1)]
    [InlineData("1.0.0-alpha", "1.0.0-alpha.1", -1)]
    [InlineData("1.0.0-alpha.1", "1.0.0-alpha.beta", -1)]
    [InlineData("1.0.0-alpha.beta", "1.0.0-beta", -1)]
    [InlineData("1.0.0-beta.2", "1.0.0-beta.11", -1)]
    [InlineData("1.0.0-beta.11", "1.0.0-rc.1", -1)]
    [InlineData("0.4.7-dev.1.4", "0.4.7-dev.1.10", -1)]
    [InlineData("0.4.7-dev.1.4", "0.4.7", -1)]
    [InlineData("0.4.7", "0.4.6-dev.9", 1)]
    [InlineData("0.5.0-dev.1.1", "0.4.7-dev.1.16", 1)]
    [InlineData("0.5.0-dev.1.1", "0.4.5", 1)]
    [InlineData("0.5.0", "0.4.7-dev.1.16", 1)]
    [InlineData("0.4.8+abc", "0.4.8+def", 0)]
    public void Versions_compare_in_release_order(string left, string right, int expected)
    {
        var a = ReleaseVersion.Parse(left);
        var b = ReleaseVersion.Parse(right);

        Assert.Equal(expected, Math.Sign(a.CompareTo(b)));
        Assert.Equal(-expected, Math.Sign(b.CompareTo(a)));
        Assert.Equal(expected == 0, a.Equals(b));
    }

    [Theory]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("1.0")]
    [InlineData("01.0.0")]
    [InlineData("1.00.0")]
    [InlineData("1.0.0-")]
    [InlineData("1.0.0-01")]
    [InlineData("1.0.0-rc..1")]
    [InlineData("1.0.0-rc/1")]
    [InlineData("v1.0.0")]
    [InlineData("1.0.0-1234567890")]
    [InlineData("1234567890.0.0")]
    public void Malformed_versions_are_refused(string text)
        => Assert.False(ReleaseVersion.TryParse(text, out _));

    [Fact]
    public void Build_metadata_is_not_part_of_the_text()
    {
        var version = ReleaseVersion.Parse("0.4.8-rc.1+9221ac9f");

        Assert.Equal("0.4.8-rc.1", version.Text);
        Assert.Equal(["rc", "1"], version.PreRelease);
        Assert.True(version.IsPreRelease);
    }
}
