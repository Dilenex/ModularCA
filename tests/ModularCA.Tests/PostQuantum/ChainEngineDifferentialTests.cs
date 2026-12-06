using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The managed path validator against the operating system's chain engine, on classical chains,
/// where the engine can be trusted: the fault matrix (<see cref="ChainMatrix"/>) over ECDSA
/// P-256, ECDSA P-384 and RSA CA keys, each chain put to both.
/// <para>
/// The managed validator's answer is held to the matrix on every platform. The engine's answer
/// is measured and printed. On Windows, where it was measured, it must equal the managed answer
/// for every chain but the ones in <see cref="EngineDiffers"/>, each a place where the engine
/// accepts and the validator keeps the stricter answer. No other operating system was available
/// to measure, so elsewhere a difference is printed and does not fail the test.
/// </para>
/// </summary>
public sealed class ChainEngineDifferentialTests(ITestOutputHelper output)
{
    /// <summary>
    /// Chains the Windows engine accepts and the validator refuses, with what the engine does.
    /// In each the validator keeps the stricter answer: RFC 5280's in the first two groups, its
    /// own path-building rule in the third. Keyed by the case name. There is no chain the engine
    /// refuses and the validator accepts.
    /// </summary>
    private static readonly Dictionary<string, string> EngineDiffers = new(StringComparer.Ordinal)
    {
        // The engine does not ask a self-signed trust anchor to be a CA by its extensions: a root
        // with no basicConstraints is accepted (one with cA false is not). RFC 5280 section
        // 6.1.4 (k) asks it of every certificate that issues another, and the validator asks it
        // of the anchor too, as the engine itself does for an intermediate.
        ["root anchor: root has no basicConstraints"] = NoBasicConstraints,
        ["through the pool: root has no basicConstraints"] = NoBasicConstraints,

        // When the anchor is an intermediate CA, the engine's chain stops short of a root, and it
        // then leaves the name constraints of the last certificate, the anchor itself, unapplied:
        // a leaf outside the anchor's permitted subtrees, or inside its excluded ones, is
        // accepted. The same constraints on a root anchor, or on an intermediate below one, it
        // does apply. RFC 5280 section 6.1.4 (g) applies a CA's constraints to everything under
        // it, and so does the validator.
        ["intermediate anchor: permitted DNS subtree violated"] = AnchorConstraints,
        ["intermediate anchor: excluded DNS subtree violated"] = AnchorConstraints,
        ["intermediate anchor: permitted directoryName subtree violated"] = AnchorConstraints,
        ["intermediate anchor: excluded directoryName subtree violated"] = AnchorConstraints,
        ["intermediate anchor: permitted iPAddress subtree violated"] = AnchorConstraints,
        ["intermediate anchor: excluded iPAddress subtree violated"] = AnchorConstraints,
        ["intermediate anchor: permitted rfc822Name subtree violated"] = AnchorConstraints,
        ["intermediate anchor: permitted uniformResourceIdentifier subtree violated"] = AnchorConstraints,

    };

    private const string NoBasicConstraints = "the engine accepts a self-signed anchor that has no basicConstraints";
    private const string AnchorConstraints = "the engine does not apply the name constraints of an intermediate CA that is the anchor";

    public static TheoryData<string> ClassicalCaKeys() => ["P-256", "P-384", "RSA"];

    [Theory]
    [MemberData(nameof(ClassicalCaKeys))]
    public void The_managed_validator_and_the_platform_engine_agree_on_classical_chains(string caAlgorithm)
    {
        var failures = new List<string>();
        foreach (var chain in ChainMatrix.Build(caAlgorithm))
        {
            var managed = ManagedChainValidator.Validate(chain.Leaf, chain.Anchor, chain.Pool, DateTime.UtcNow, chain.RequiredEku, leafWithoutEkuIsUnrestricted: true);

            using var leaf = ChainForge.Net(chain.Leaf);
            using var anchor = ChainForge.Net(chain.Anchor);
            var pool = chain.Pool.Select(ChainForge.Net).ToList();
            bool engine;
            string? engineErrors;
            try
            {
                engine = X509ChainValidationUtil.ValidateWithPlatformEngine(
                    leaf, anchor, anchorIssuers: null, requireRevocationCheck: false, out engineErrors, pool, chain.RequiredEku);
            }
            finally
            {
                pool.ForEach(c => c.Dispose());
            }

            output.WriteLine($"{caAlgorithm} | {chain.Name} | expected: {Word(chain.Valid)} | managed: {Word(managed.IsValid)} | engine: {Word(engine)}"
                + (managed.IsValid ? "" : $" | managed says: {managed.Reason}") + (engine ? "" : $" | engine says: {engineErrors}"));

            if (managed.IsValid != chain.Valid)
                failures.Add($"{chain.Name}: the managed validator {Word(managed.IsValid)} a chain it is expected to answer otherwise ({managed.Reason})");
            if (!managed.IsValid && chain.Reason != null && managed.Reason?.Contains(chain.Reason, StringComparison.Ordinal) != true)
                failures.Add($"{chain.Name}: the refusal does not name its cause ('{chain.Reason}'): {managed.Reason}");

            if (!OperatingSystem.IsWindows())
                continue; // Printed above; the engine was measured on Windows alone.
            var differs = EngineDiffers.TryGetValue(chain.Name, out var why);
            if (differs)
                output.WriteLine($"    kept stricter than the engine: {why}");
            if (differs && (engine == managed.IsValid || !engine))
                failures.Add($"{chain.Name}: listed as a chain the engine accepts and the validator refuses, and it is not (engine {Word(engine)}, managed {Word(managed.IsValid)})");
            if (!differs && engine != managed.IsValid)
                failures.Add($"{chain.Name}: the engine {Word(engine)} and the managed validator {Word(managed.IsValid)} ({engineErrors ?? managed.Reason})");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    /// <summary>
    /// A classical root re-keyed from ECDSA P-256 to ECDSA P-384, with its two self-issued links
    /// (RFC 4210 section 4.4): a leaf under each key, anchored at either root certificate, with and
    /// without the link in the pool. The managed validator gives the expected answer everywhere;
    /// on Windows the engine gives the same.
    /// </summary>
    [Fact]
    public void The_managed_validator_and_the_platform_engine_agree_on_a_rekeyed_classical_root()
    {
        const int caUsage = Org.BouncyCastle.Asn1.X509.KeyUsage.KeyCertSign | Org.BouncyCastle.Asn1.X509.KeyUsage.CrlSign;
        CertSpec Ca(string name) => new() { Subject = $"O=Example Lab,CN={name}", IsCa = true, KeyUsage = caUsage, NotAfter = DateTime.UtcNow.AddDays(3650) };
        CertSpec End(string name) => new() { Subject = $"O=Example Lab,CN={name}", KeyUsage = Org.BouncyCastle.Asn1.X509.KeyUsage.DigitalSignature, Eku = [ChainForge.ClientAuth] };
        var oldKeys = ChainForge.Keys("P-256", "root");
        var newKeys = ChainForge.Keys("P-384", "root-new");
        var oldWithOld = ChainForge.Issue(Ca("Rekeyed Root"), oldKeys.Public, "O=Example Lab,CN=Rekeyed Root", oldKeys);
        var newWithNew = ChainForge.Issue(Ca("Rekeyed Root"), newKeys.Public, "O=Example Lab,CN=Rekeyed Root", newKeys);
        var newWithOld = ChainForge.Issue(Ca("Rekeyed Root"), newKeys.Public, "O=Example Lab,CN=Rekeyed Root", oldKeys);
        var oldWithNew = ChainForge.Issue(Ca("Rekeyed Root"), oldKeys.Public, "O=Example Lab,CN=Rekeyed Root", newKeys);
        var newIssuingKeys = ChainForge.Keys("P-256", "issuing");
        var oldIssuingKeys = ChainForge.Keys("P-256", "other");
        var newIssuing = ChainForge.Issue(Ca("Rekeyed Issuing"), newIssuingKeys.Public, "O=Example Lab,CN=Rekeyed Root", newKeys);
        var oldIssuing = ChainForge.Issue(Ca("Rekeyed Issuing"), oldIssuingKeys.Public, "O=Example Lab,CN=Rekeyed Root", oldKeys);
        var newLeaf = ChainForge.Issue(End("device-new"), ChainForge.Keys("P-256", "leaf").Public, "O=Example Lab,CN=Rekeyed Issuing", newIssuingKeys);
        var oldLeaf = ChainForge.Issue(End("device-old"), ChainForge.Keys("P-256", "leaf").Public, "O=Example Lab,CN=Rekeyed Issuing", oldIssuingKeys);

        var cases = new (string Name, Org.BouncyCastle.X509.X509Certificate Leaf, Org.BouncyCastle.X509.X509Certificate Anchor, Org.BouncyCastle.X509.X509Certificate[] Pool, bool Valid)[]
        {
            ("new-key leaf, new anchor", newLeaf, newWithNew, [newIssuing], true),
            ("new-key leaf, old anchor, NewWithOld in the pool", newLeaf, oldWithOld, [newIssuing, newWithOld], true),
            ("new-key leaf, old anchor, no link", newLeaf, oldWithOld, [newIssuing], false),
            ("old-key leaf, old anchor", oldLeaf, oldWithOld, [oldIssuing], true),
            ("old-key leaf, new anchor, OldWithNew in the pool", oldLeaf, newWithNew, [oldIssuing, oldWithNew], true),
            ("old-key leaf, new anchor, no link", oldLeaf, newWithNew, [oldIssuing], false),
        };
        var failures = new List<string>();
        foreach (var chain in cases)
        {
            var managed = ManagedChainValidator.Validate(chain.Leaf, chain.Anchor, chain.Pool, DateTime.UtcNow, ChainForge.ClientAuth, leafWithoutEkuIsUnrestricted: true);
            using var leaf = ChainForge.Net(chain.Leaf);
            using var anchor = ChainForge.Net(chain.Anchor);
            var pool = chain.Pool.Select(ChainForge.Net).ToList();
            bool engine;
            string? engineErrors;
            try
            {
                engine = X509ChainValidationUtil.ValidateWithPlatformEngine(leaf, anchor, anchorIssuers: null, requireRevocationCheck: false, out engineErrors, pool, ChainForge.ClientAuth);
            }
            finally
            {
                pool.ForEach(c => c.Dispose());
            }
            output.WriteLine($"{chain.Name} | expected: {Word(chain.Valid)} | managed: {Word(managed.IsValid)} | engine: {Word(engine)}"
                + (managed.IsValid ? "" : $" | managed says: {managed.Reason}") + (engine ? "" : $" | engine says: {engineErrors}"));
            if (managed.IsValid != chain.Valid)
                failures.Add($"{chain.Name}: the managed validator {Word(managed.IsValid)} ({managed.Reason})");
            if (OperatingSystem.IsWindows() && engine != managed.IsValid)
                failures.Add($"{chain.Name}: the engine {Word(engine)} and the managed validator {Word(managed.IsValid)} ({engineErrors ?? managed.Reason})");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    private static string Word(bool valid) => valid ? "accepts" : "refuses";
}
