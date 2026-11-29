using ModularCA.Keystore.Config;
using ModularCA.Shared.Signing;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// Covers how <see cref="KeystoreYamlLoader"/> reads <c>MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE</c>.
/// The variable must be a JSON map with a non-blank string for each keystore it names. A single
/// literal can never open a bootstrapped install, because <c>ca-certs.keystore</c> and
/// <c>ca-trust.keystore</c> have different secondaries, so it is refused with a message naming the
/// JSON form, as are blank values, entries that are not strings and JSON that does not parse.
/// The value is passed in rather than set on the process, so no other test sees it.
/// </summary>
public sealed class SecondaryPassphraseEnvTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"mca-secondary-env-{Guid.NewGuid():N}");
    private readonly string _yamlPath;

    public SecondaryPassphraseEnvTests()
    {
        Directory.CreateDirectory(_directory);
        _yamlPath = Path.Combine(_directory, "keystore.yaml");
        File.WriteAllLines(_yamlPath, [$"{KeyRef.DefaultKeystore}: from-the-yaml-certs", $"{KeyRef.TrustKeystore}: from-the-yaml-trust"]);
    }

    public void Dispose()
    {
        try { Directory.Delete(_directory, recursive: true); } catch { }
    }

    private string Load(string keystore, string? env) => KeystoreYamlLoader.LoadSecondaryPassphrase(_yamlPath, keystore, env);

    [Fact]
    public void A_json_map_supplies_each_keystore_its_own_secondary_and_ssh_and_journal_share_ca_certs()
    {
        const string env = "{\"ca-certs.keystore\":\"env-certs\",\"ca-trust.keystore\":\"env-trust\"}";
        Assert.Equal("env-certs", Load(KeyRef.DefaultKeystore, env));
        Assert.Equal("env-trust", Load(KeyRef.TrustKeystore, env));
        Assert.Equal("env-certs", Load(KeyRef.SshKeystore, env));
        Assert.Equal("env-certs", Load(KeyRef.JournalKeystore, env));
    }

    [Fact]
    public void A_keystore_the_map_does_not_name_falls_back_to_the_yaml()
    {
        Assert.Equal("from-the-yaml-trust", Load(KeyRef.TrustKeystore, "{\"ca-certs.keystore\":\"env-certs\"}"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void An_unset_or_empty_variable_reads_the_yaml(string? env)
    {
        Assert.Equal("from-the-yaml-certs", Load(KeyRef.DefaultKeystore, env));
    }

    [Theory]
    [InlineData("one-literal-for-every-keystore")]
    [InlineData("  padded-literal")]
    [InlineData("[\"an\",\"array\"]")]
    public void A_single_value_is_refused_and_the_message_names_the_json_form_and_not_the_value(string env)
    {
        var ex = Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, env));
        Assert.Contains("single value", ex.Message, StringComparison.Ordinal);
        Assert.Contains("{\"ca-certs.keystore\":", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(env.Trim(), ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("\t \n")]
    public void A_whitespace_only_variable_is_refused(string env)
    {
        var ex = Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, env));
        Assert.Contains("whitespace", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"ca-certs.keystore\":\"\"}")]
    [InlineData("{\"ca-certs.keystore\":\"   \"}")]
    public void A_blank_entry_is_refused_rather_than_used(string env)
    {
        var ex = Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, env));
        Assert.Contains("empty or whitespace", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"ca-certs.keystore\":42}")]
    [InlineData("{\"ca-certs.keystore\":null}")]
    [InlineData("{\"ca-certs.keystore\":{\"nested\":\"x\"}}")]
    public void An_entry_that_is_not_a_string_is_refused(string env)
    {
        var ex = Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, env));
        Assert.Contains("is not a string", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"ca-certs.keystore\":\"secret-value-in-broken-json\"")]
    [InlineData("{ca-certs.keystore: secret-value-in-broken-json}")]
    public void Json_that_does_not_parse_is_refused_without_quoting_it(string env)
    {
        var ex = Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, env));
        Assert.Contains("does not parse", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-value-in-broken-json", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_blank_yaml_value_is_still_refused()
    {
        File.WriteAllLines(_yamlPath, [$"{KeyRef.DefaultKeystore}: \"  \""]);
        Assert.Throws<InvalidDataException>(() => Load(KeyRef.DefaultKeystore, null));
    }
}
