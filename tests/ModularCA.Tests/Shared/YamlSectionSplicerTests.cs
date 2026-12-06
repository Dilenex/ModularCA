using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// Replacing one section of config.yaml and nothing else.
/// <para>
/// Two tools now update that file after a deployment exists — the database migration writes its
/// DB section, the signer identity command writes its Signer section — and both must leave every
/// other section exactly as the operator left it. Bootstrap rewrites the whole file, which is
/// right on a first install and wrong ever after.
/// </para>
/// </summary>
public class YamlSectionSplicerTests
{
    private const string Config = """
        Https:
          PublicDomain: ca4.example.net
          PublicPort: 443

        Signer:
          Mode: InProcess
          Listen: 127.0.0.1:8446

        Features:
          MSAE: true
        """;

    [Fact]
    public void The_named_section_is_replaced_and_the_others_are_untouched()
    {
        var result = YamlSectionSplicer.Replace(Config, "Signer", new SignerConfig
        {
            Mode = SignerConfig.RemoteMode,
            Endpoint = "https://127.0.0.1:8446",
            PinnedClientSpki = "sha256/abc",
        });

        Assert.Contains("PublicDomain: ca4.example.net", result);
        Assert.Contains("MSAE: true", result);
        Assert.Contains("Mode: Remote", result);
        Assert.Contains("PinnedClientSpki: sha256/abc", result);
        Assert.DoesNotContain("Mode: InProcess", result);
    }

    [Fact]
    public void A_section_that_is_absent_is_appended()
    {
        var result = YamlSectionSplicer.Replace("Features:\n  MSAE: true\n", "Signer",
            new SignerConfig { Mode = SignerConfig.RemoteMode });

        Assert.StartsWith("Features:", result);
        Assert.Contains("Signer:", result);
        Assert.Contains("Mode: Remote", result);
    }

    [Fact]
    public void The_block_boundary_is_the_next_top_level_key_not_the_next_blank_line()
    {
        // A section with blank lines inside it is still one section. Ending the block at the
        // first blank line would leave the tail of the old section behind, under the new one,
        // where the loader would read whichever came last.
        const string withGap = """
            Signer:
              Mode: InProcess

              Listen: 127.0.0.1:8446
            Features:
              MSAE: true
            """;

        var result = YamlSectionSplicer.Replace(withGap, "Signer", new SignerConfig { Mode = SignerConfig.RemoteMode });

        Assert.DoesNotContain("Mode: InProcess", result);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(result, @"(?m)^\s+Listen:"));
        Assert.Contains("MSAE: true", result);
    }

    [Fact]
    public void A_key_that_merely_starts_with_the_section_name_is_not_the_section()
    {
        // "DB:" must not match "DBBackup:", or a splice aimed at one would eat the other.
        const string tricky = "DBBackup:\n  Enabled: true\nDB:\n  App:\n    Host: old\n";

        var result = YamlSectionSplicer.Replace(tricky, "DB",
            new DbConfig { App = new DbInstance { Host = "new" } });

        Assert.Contains("DBBackup:", result);
        Assert.Contains("Enabled: true", result);
        Assert.Contains("Host: new", result);
        Assert.DoesNotContain("Host: old", result);
    }

    [Fact]
    public void The_result_loads_back_as_the_node_reads_it()
    {
        // Proof that the rendering matches the loader, which is the only thing that matters:
        // a section that looks right and loads wrong is the failure mode this exists to prevent.
        var directory = Path.Combine(Path.GetTempPath(), "mca-splice-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "config.yaml");
        try
        {
            File.WriteAllText(path, YamlSectionSplicer.Replace(Config, "Signer", new SignerConfig
            {
                Mode = SignerConfig.RemoteMode,
                Endpoint = "https://127.0.0.1:8446",
                ClientCertificate = "config/signer-client.pfx",
                PinnedServerSpki = "sha256/server",
                PinnedClientSpki = "sha256/client",
                Listen = "127.0.0.1:8446",
            }));

            var loaded = YamlConfigLoader.Load(path);

            Assert.True(loaded.Signer.IsRemote);
            Assert.Equal("sha256/server", loaded.Signer.PinnedServerSpki);
            Assert.Equal("sha256/client", loaded.Signer.PinnedClientSpki);
            Assert.Equal("ca4.example.net", loaded.Https.PublicDomain);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void SetKey_replaces_one_line_and_keeps_every_other_line_and_comment()
    {
        const string yaml = "# operator note\nSigner:\n  Mode: \"Remote\"  # the node's half\n  PinnedServerSpki: \"aa\"\n  Journal:\n    Checks: \"warn\"\n\nHttps:\n  PublicPort: 443\n";

        var result = YamlSectionSplicer.SetKey(yaml, "Signer", "PinnedServerSpki", "aa, bb");

        Assert.Equal("# operator note\nSigner:\n  Mode: \"Remote\"  # the node's half\n  PinnedServerSpki: \"aa, bb\"\n  Journal:\n    Checks: \"warn\"\n\nHttps:\n  PublicPort: 443\n", result);
    }

    [Fact]
    public void SetKey_adds_a_missing_key_at_the_end_of_its_section_and_a_missing_section_at_the_end()
    {
        const string yaml = "Signer:\n    Listen: \"127.0.0.1:8446\"\n\nFeatures:\n  MSAE: true\n";

        var added = YamlSectionSplicer.SetKey(yaml, "Signer", "PinnedClientSpki", "cc");
        Assert.Equal("Signer:\n    Listen: \"127.0.0.1:8446\"\n    PinnedClientSpki: \"cc\"\n\nFeatures:\n  MSAE: true\n", added);

        var appended = YamlSectionSplicer.SetKey("Features:\n  MSAE: true\n", "Signer", "PinnedClientSpki", "cc");
        Assert.Equal("Features:\n  MSAE: true\n\nSigner:\n  PinnedClientSpki: \"cc\"\n", appended);
    }

    [Fact]
    public void SetKey_replaces_a_value_spread_over_several_lines_and_refuses_a_flow_style_section()
    {
        const string yaml = "Signer:\n  PinnedServerSpki: >-\n    aa,\n    bb\n  Mode: Remote\n";

        Assert.Equal("Signer:\n  PinnedServerSpki: \"cc\"\n  Mode: Remote\n", YamlSectionSplicer.SetKey(yaml, "Signer", "PinnedServerSpki", "cc"));
        Assert.Throws<InvalidOperationException>(() => YamlSectionSplicer.SetKey("Signer: { Mode: Remote }\n", "Signer", "PinnedServerSpki", "cc"));
    }

    [Fact]
    public void A_pin_set_written_by_SetKey_loads_back_as_written_and_a_single_pin_config_loads_unchanged()
    {
        var directory = Path.Combine(Path.GetTempPath(), "mca-splice-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "config.yaml");
        var one = new string('a', 64);
        var two = new string('b', 64);
        try
        {
            File.WriteAllText(path, $"Signer:\n  Mode: Remote\n  PinnedServerSpki: \"{one}\"\n");
            Assert.Equal(one, YamlConfigLoader.Load(path).Signer.PinnedServerSpki);

            File.WriteAllText(path, YamlSectionSplicer.SetKey(File.ReadAllText(path), "Signer", "PinnedServerSpki", $"{one}, {two}"));

            var loaded = YamlConfigLoader.Load(path).Signer;
            Assert.True(loaded.IsRemote);
            Assert.Equal($"{one}, {two}", loaded.PinnedServerSpki);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
