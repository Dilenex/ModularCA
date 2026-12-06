using System.Diagnostics;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Ingress;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Xunit;
using Xunit.Abstractions;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The managed path validator (<see cref="ManagedChainValidator"/>) and the routing that sends a
/// post-quantum chain to it: the fault matrix (<see cref="ChainMatrix"/>) under post-quantum CAs
/// through the product's routed entry points, each check on its own, a hostile pool of
/// intermediates, and which engine decides which chain. Nothing here depends on the platform:
/// the certificates are minted in memory and the validator is managed code.
/// </summary>
public sealed class ManagedChainValidatorTests(ITestOutputHelper output)
{
    private const int CaUsage = KeyUsage.KeyCertSign | KeyUsage.CrlSign;

    private static readonly DateTime Now = DateTime.UtcNow;

    // ── Minting ─────────────────────────────────────────────────────────────────────────────

    private static CertSpec Ca(string commonName, Action<CertSpec>? change = null)
    {
        var spec = new CertSpec { Subject = $"O=Example Lab,CN={commonName}", IsCa = true, KeyUsage = CaUsage, NotAfter = DateTime.UtcNow.AddDays(3650) };
        change?.Invoke(spec);
        return spec;
    }

    private static CertSpec End(string commonName, Action<CertSpec>? change = null)
    {
        var spec = new CertSpec { Subject = $"O=Example Lab,CN={commonName}", KeyUsage = KeyUsage.DigitalSignature, Eku = [ChainForge.ClientAuth] };
        change?.Invoke(spec);
        return spec;
    }

    private static BcCertificate SelfSigned(CertSpec spec, AsymmetricCipherKeyPair keys) => ChainForge.Issue(spec, keys.Public, spec.Subject, keys);

    private static BcCertificate Under(BcCertificate issuer, AsymmetricCipherKeyPair issuerKeys, CertSpec spec, AsymmetricCipherKeyPair keys)
        => ChainForge.Issue(spec, keys.Public, issuer.SubjectDN.ToString(), issuerKeys);

    private static AsymmetricCipherKeyPair Key(string role) => ChainForge.Keys("P-256", role);

    private static ManagedChainResult Validate(BcCertificate leaf, BcCertificate anchor, params BcCertificate[] pool)
        => ManagedChainValidator.Validate(leaf, anchor, pool, DateTime.UtcNow);

    private static void AssertRefused(ManagedChainResult result, string because)
    {
        Assert.False(result.IsValid, "the chain was accepted");
        Assert.Contains(because, result.Reason);
        Assert.Empty(result.Path);
    }

    // ── The fault matrix under post-quantum CAs, through the routed entry points ────────────

    public static TheoryData<string> PostQuantumCaKeys() =>
        [Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Rsa3072Pss, Pq.SlhDsa128F];

    private static bool SharedCaAccepts(X509Certificate2 anchor, X509Certificate2 certificate, X509Certificate2Collection? sent)
    {
        var policy = Activator.CreateInstance(IngressApi.TrustPolicy, new X509Certificate2Collection { anchor }, false)!;
        return (bool)IngressApi.Call(policy, "Accept", Enum.Parse(IngressApi.TrustMode, "SharedCa"), certificate,
            SslPolicyErrors.RemoteCertificateChainErrors, null, sent)!;
    }

    /// <summary>
    /// The chain through the product's entry point that takes its shape: the shared validator
    /// (one anchor, nothing else), the EST handshake validator (a usage), the ingress's shared-CA
    /// policy (intermediates) or the mTLS handshake validator (intermediates and a usage).
    /// </summary>
    private static (bool Valid, string Through) Routed(ChainCase chain)
    {
        using var leaf = ChainForge.Net(chain.Leaf);
        using var anchor = ChainForge.Net(chain.Anchor);
        var sent = new X509Certificate2Collection();
        foreach (var certificate in chain.Pool)
            sent.Add(ChainForge.Net(certificate));
        try
        {
            if (chain.Pool.Count == 0 && chain.RequiredEku == null)
                return (X509ChainValidationUtil.ValidateAgainstAnchor(leaf, anchor, requireRevocationCheck: false, out _), "the shared validator");
            if (chain.Pool.Count == 0)
                return (EstClientCertValidator.IsIssuedByEstCa(leaf, [anchor], [], out _), "the EST handshake validator");
            if (chain.RequiredEku == null)
                return (SharedCaAccepts(anchor, leaf, sent), "the ingress's shared-CA policy");
            return (MtlsHandshakeValidator.IsTrusted(leaf, [anchor], sent, out _), "the mTLS handshake validator");
        }
        finally
        {
            foreach (var certificate in sent)
                certificate.Dispose();
        }
    }

    /// <summary>
    /// Every chain of the matrix under a CA key that is ML-DSA, SLH-DSA or Composite ML-DSA gets
    /// the answer the matrix expects, through the entry point the product would take, and the
    /// operating system's engine is not asked once.
    /// </summary>
    [Theory]
    [MemberData(nameof(PostQuantumCaKeys))]
    public void The_fault_matrix_under_a_post_quantum_ca_through_the_routed_entry_points(string caAlgorithm)
    {
        var failures = new List<string>();
        var clock = Stopwatch.StartNew();
        var chains = ChainMatrix.Build(caAlgorithm);
        output.WriteLine($"{caAlgorithm}: {chains.Count} chains minted in {clock.Elapsed.TotalSeconds:F1} s");
        foreach (var chain in chains)
        {
            Assert.Equal(ChainForge.ClientAuth, chain.RequiredEku ?? ChainForge.ClientAuth);
            var engines = new List<ChainEngine>();
            (bool Valid, string Through) routed;
            using (PlatformChainBuild.ObserveEngines(engines.Add))
                routed = Routed(chain);
            var managed = ManagedChainValidator.Validate(chain.Leaf, chain.Anchor, chain.Pool, DateTime.UtcNow, chain.RequiredEku, leafWithoutEkuIsUnrestricted: true);

            if (routed.Valid != chain.Valid)
                failures.Add($"{chain.Name}: {routed.Through} answered {routed.Valid}; expected {chain.Valid}");
            if (managed.IsValid != chain.Valid)
                failures.Add($"{chain.Name}: the managed validator answered {managed.IsValid} ({managed.Reason}); expected {chain.Valid}");
            if (!managed.IsValid && chain.Reason != null && managed.Reason?.Contains(chain.Reason, StringComparison.Ordinal) != true)
                failures.Add($"{chain.Name}: the refusal does not name its cause ('{chain.Reason}'): {managed.Reason}");
            if (engines.Count == 0 || engines.Contains(ChainEngine.Platform))
                failures.Add($"{chain.Name}: through {routed.Through} the engines asked were [{string.Join(",", engines)}]");
        }
        output.WriteLine($"{caAlgorithm}: validated in {clock.Elapsed.TotalSeconds:F1} s in all");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    public static TheoryData<string> CompositeCaKeys() => [CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Rsa3072Pss];

    /// <summary>
    /// A composite link needs both halves: a certificate under a composite CA with a bit of the
    /// ML-DSA half of its signature changed is refused, and so is one with a bit of the classical
    /// half changed, at the leaf and at an intermediate.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeCaKeys))]
    public void A_composite_link_with_either_half_of_its_signature_spoiled_is_refused(string caAlgorithm)
    {
        var rootKeys = ChainForge.Keys(caAlgorithm, "root");
        var issuingKeys = ChainForge.Keys(caAlgorithm, "issuing");
        var root = SelfSigned(Ca("Halves Root"), rootKeys);
        var issuing = Under(root, rootKeys, Ca("Halves Issuing"), issuingKeys);
        var leaf = Under(issuing, issuingKeys, End("device-01"), Key("leaf"));
        Assert.True(Validate(leaf, root, issuing).IsValid);

        foreach (var mlDsaHalf in new[] { true, false })
        {
            var spoiledLeaf = ChainForge.WithSignatureBitFlipped(leaf, firstByte: mlDsaHalf);
            AssertRefused(Validate(spoiledLeaf, root, issuing), "does not verify");
            AssertRefused(Validate(spoiledLeaf, issuing), "does not verify");
            AssertRefused(Validate(leaf, root, ChainForge.WithSignatureBitFlipped(issuing, firstByte: mlDsaHalf)), "does not verify");

            using var netLeaf = ChainForge.Net(spoiledLeaf);
            using var netIssuing = ChainForge.Net(issuing);
            var engines = new List<ChainEngine>();
            using (PlatformChainBuild.ObserveEngines(engines.Add))
                Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(netLeaf, netIssuing, requireRevocationCheck: false, out var errors), errors);
            Assert.Equal(new[] { ChainEngine.Managed }, engines.Distinct());
        }
    }

    /// <summary>
    /// A certificate that names one signature algorithm outside and another inside is refused,
    /// whatever its signature: the seam refuses it, and the validator reports that.
    /// </summary>
    [Fact]
    public void A_certificate_whose_outer_and_inner_signature_algorithms_differ_is_refused()
    {
        var rootKeys = ChainForge.Keys(Pq.MlDsa65, "root");
        var root = SelfSigned(Ca("Mismatch Root"), rootKeys);
        var leaf = Under(root, rootKeys, End("device-01"), Key("leaf"));
        Assert.True(Validate(leaf, root).IsValid);

        var structure = leaf.CertificateStructure;
        var otherAlgorithm = new AlgorithmIdentifier(new DerObjectIdentifier("2.16.840.1.101.3.4.3.19"));
        var relabeled = new BcCertificate(X509CertificateStructure.GetInstance(
            new DerSequence(structure.TbsCertificate, otherAlgorithm, structure.Signature)));
        Assert.NotEqual(relabeled.CertificateStructure.SignatureAlgorithm.Algorithm.Id, relabeled.CertificateStructure.TbsCertificate.Signature.Algorithm.Id);

        var refused = Validate(relabeled, root);
        output.WriteLine(refused.Reason);
        AssertRefused(refused, "does not verify");

        using var netLeaf = ChainForge.Net(relabeled);
        using var netRoot = ChainForge.Net(root);
        Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(netLeaf, netRoot, requireRevocationCheck: false, out _));
    }

    // ── Each check on its own ───────────────────────────────────────────────────────────────

    [Fact]
    public void Validity_is_judged_at_the_time_given()
    {
        var rootKeys = Key("root");
        var root = SelfSigned(Ca("Time Root", s => { s.NotBefore = Now.AddDays(-100); s.NotAfter = Now.AddDays(100); }), rootKeys);
        var leaf = Under(root, rootKeys, End("device-01", s => { s.NotBefore = Now.AddDays(-10); s.NotAfter = Now.AddDays(10); }), Key("leaf"));

        Assert.True(ManagedChainValidator.Validate(leaf, root, null, Now).IsValid);
        AssertRefused(ManagedChainValidator.Validate(leaf, root, null, Now.AddDays(-11)), "is not valid before");
        AssertRefused(ManagedChainValidator.Validate(leaf, root, null, Now.AddDays(11)), "expired at");
        AssertRefused(ManagedChainValidator.Validate(leaf, root, null, Now.AddDays(-101)), "is not valid before");
        // The anchor's own validity counts: the leaf is in date and the root is not.
        var longLeaf = Under(root, rootKeys, End("device-02", s => { s.NotBefore = Now.AddDays(-10); s.NotAfter = Now.AddDays(500); }), Key("leaf"));
        AssertRefused(ManagedChainValidator.Validate(longLeaf, root, null, Now.AddDays(200)), "Time Root' expired at");
    }

    [Fact]
    public void A_required_usage_needs_the_extension_unless_absence_is_said_to_be_unrestricted()
    {
        var rootKeys = Key("root");
        var root = SelfSigned(Ca("Usage Root"), rootKeys);
        var without = Under(root, rootKeys, End("device-01", s => s.Eku = null), Key("leaf"));
        var forClients = Under(root, rootKeys, End("device-02"), Key("leaf"));
        var forServers = Under(root, rootKeys, End("device-03", s => s.Eku = [ChainForge.ServerAuth]), Key("leaf"));
        var forAnything = Under(root, rootKeys, End("device-04", s => s.Eku = [ManagedChainValidator.AnyExtendedKeyUsageOid]), Key("leaf"));

        Assert.True(ManagedChainValidator.Validate(without, root, null, Now).IsValid);
        AssertRefused(ManagedChainValidator.Validate(without, root, null, Now, ChainForge.ClientAuth), "has no extendedKeyUsage extension");
        Assert.True(ManagedChainValidator.Validate(without, root, null, Now, ChainForge.ClientAuth, leafWithoutEkuIsUnrestricted: true).IsValid);
        Assert.True(ManagedChainValidator.Validate(forClients, root, null, Now, ChainForge.ClientAuth).IsValid);
        Assert.True(ManagedChainValidator.Validate(forAnything, root, null, Now, ChainForge.ClientAuth).IsValid);
        AssertRefused(ManagedChainValidator.Validate(forServers, root, null, Now, ChainForge.ClientAuth), "is not for the required usage");
        AssertRefused(ManagedChainValidator.Validate(forServers, root, null, Now, ChainForge.ClientAuth, leafWithoutEkuIsUnrestricted: true), "is not for the required usage");
    }

    /// <summary>
    /// Certificate policies are not processed. certificatePolicies and inhibitAnyPolicy, critical
    /// or not, change no answer while no policy is required, and are accepted (the product issues
    /// both, inhibitAnyPolicy always critical). policyConstraints, which can make a policy
    /// mandatory, is refused critical or not, and a critical policyMappings is refused.
    /// </summary>
    [Fact]
    public void Policy_extensions_are_accepted_where_they_change_nothing_and_refused_where_they_could()
    {
        var rootKeys = Key("root");
        var issuingKeys = Key("issuing");
        var root = SelfSigned(Ca("Policy Root"), rootKeys);
        var policies = new CertificatePolicies(new PolicyInformation(new DerObjectIdentifier("2.999.1.1")));
        var mappings = new DerSequence(new DerSequence(new DerObjectIdentifier("2.999.1.1"), new DerObjectIdentifier("2.999.1.2")));
        var requireExplicit = new DerSequence(new DerTaggedObject(false, 0, DerInteger.ValueOf(0)));

        BcCertificate Issuing(string oid, bool critical, Asn1Encodable value)
            => Under(root, rootKeys, Ca("Policy Issuing", s => s.Extensions.Add((oid, critical, value))), issuingKeys);
        BcCertificate LeafOf(BcCertificate issuing, Action<CertSpec>? change = null) => Under(issuing, issuingKeys, End("device-01", change), Key("leaf"));

        foreach (var critical in new[] { true, false })
        {
            var withPolicies = Issuing(X509Extensions.CertificatePolicies.Id, critical, policies);
            Assert.True(Validate(LeafOf(withPolicies), root, withPolicies).IsValid);
            var inhibits = Issuing(X509Extensions.InhibitAnyPolicy.Id, critical, DerInteger.ValueOf(0));
            Assert.True(Validate(LeafOf(inhibits, s => s.Extensions.Add((X509Extensions.InhibitAnyPolicy.Id, critical, DerInteger.ValueOf(0)))), root, inhibits).IsValid);

            var constrains = Issuing(X509Extensions.PolicyConstraints.Id, critical, requireExplicit);
            AssertRefused(Validate(LeafOf(constrains), root, constrains), "policyConstraints extension, which is not supported");
            AssertRefused(Validate(LeafOf(constrains), constrains), "policyConstraints extension, which is not supported");
        }
        var maps = Issuing(X509Extensions.PolicyMappings.Id, true, mappings);
        AssertRefused(Validate(LeafOf(maps), root, maps), "critical policyMappings extension, which is not supported");
        var mapsQuietly = Issuing(X509Extensions.PolicyMappings.Id, false, mappings);
        Assert.True(Validate(LeafOf(mapsQuietly), root, mapsQuietly).IsValid);
    }

    /// <summary>
    /// A name form the validator does not match (here registeredID and otherName) that a CA
    /// constrains refuses a certificate below that carries a name of that form, and only such a
    /// certificate. A subtree with a minimum is refused outright.
    /// </summary>
    [Fact]
    public void A_constrained_name_form_that_is_not_matched_refuses_a_certificate_that_carries_it()
    {
        var rootKeys = Key("root");
        var registered = new GeneralName(GeneralName.RegisteredID, new DerObjectIdentifier("2.999.7"));
        var other = new GeneralName(GeneralName.OtherName, new DerSequence(new DerObjectIdentifier("2.999.8"), new DerTaggedObject(true, 0, new DerUtf8String("x"))));

        foreach (var form in new[] { registered, other })
        {
            var root = SelfSigned(Ca("Forms Root", s => s.Permitted.Add(new GeneralSubtree(form))), rootKeys);
            var plain = Under(root, rootKeys, End("device-01", s => s.Sans.Add(ChainForge.Dns("host.example.test"))), Key("leaf"));
            var carries = Under(root, rootKeys, End("device-02", s => { s.Sans.Add(ChainForge.Dns("host.example.test")); s.Sans.Add(form); }), Key("leaf"));
            Assert.True(Validate(plain, root).IsValid);
            AssertRefused(Validate(carries, root), "which is not matched here");

            var unconstrained = SelfSigned(Ca("Forms Root", s => s.Permitted.Add(ChainForge.Subtree("DNS:example.test"))), rootKeys);
            Assert.True(Validate(Under(unconstrained, rootKeys, End("device-02", s => { s.Sans.Add(ChainForge.Dns("host.example.test")); s.Sans.Add(form); }), Key("leaf")), unconstrained).IsValid);
        }

        var withMinimum = SelfSigned(Ca("Forms Root", s => s.Permitted.Add(
            new GeneralSubtree(ChainForge.Dns("example.test"), DerInteger.ValueOf(1), null))), rootKeys);
        AssertRefused(Validate(Under(withMinimum, rootKeys, End("device-01", s => s.Sans.Add(ChainForge.Dns("host.example.test"))), Key("leaf")), withMinimum),
            "a minimum or a maximum");
    }

    [Fact]
    public void An_email_address_in_the_subject_is_held_to_an_rfc822_constraint()
    {
        var rootKeys = Key("root");
        var root = SelfSigned(Ca("Mail Root", s => s.Permitted.Add(ChainForge.Subtree("EMAIL:example.test"))), rootKeys);
        var inside = Under(root, rootKeys, new CertSpec { Subject = "O=Example Lab,CN=person,E=person@example.test" }, Key("leaf"));
        var outside = Under(root, rootKeys, new CertSpec { Subject = "O=Example Lab,CN=person,E=person@elsewhere.test" }, Key("leaf"));

        Assert.True(Validate(inside, root).IsValid);
        AssertRefused(Validate(outside, root), "Subject emailAddress 'person@elsewhere.test' is not within the permitted EMAIL");
    }

    /// <summary>
    /// RFC 5280 section 6.1.4: a self-issued CA certificate (a CA's key rollover certificate) is
    /// not counted against a path length and is not held to name constraints, where the same
    /// certificate under another name is.
    /// </summary>
    [Fact]
    public void A_self_issued_intermediate_is_not_counted_and_not_constrained()
    {
        var rootKeys = Key("root");
        var oldKeys = Key("issuing");
        var newKeys = Key("other");
        var root = SelfSigned(Ca("Rollover Root"), rootKeys);
        var issuing = Under(root, rootKeys, Ca("Rollover Issuing", s =>
        {
            s.PathLength = 0;
            s.Excluded.Add(ChainForge.Subtree("DN:O=Example Lab,CN=Rollover Issuing"));
        }), oldKeys);
        var rolledOver = Under(issuing, oldKeys, Ca("Rollover Issuing"), newKeys);
        var leaf = Under(rolledOver, newKeys, new CertSpec { Subject = "O=Example Lab,CN=device-01" }, Key("leaf"));
        Assert.True(Validate(leaf, root, issuing, rolledOver).IsValid, Validate(leaf, root, issuing, rolledOver).Reason);

        var renamed = Under(issuing, oldKeys, Ca("Rollover Second"), newKeys);
        var leafOfRenamed = Under(renamed, newKeys, new CertSpec { Subject = "O=Example Lab,CN=device-01" }, Key("leaf"));
        AssertRefused(Validate(leafOfRenamed, root, issuing, renamed), "pathLenConstraint");

        // The leaf is held to the constraint even when it is self-issued.
        var constrainedRoot = SelfSigned(Ca("Rollover Root", s => s.Excluded.Add(ChainForge.Subtree("DN:O=Example Lab,CN=Rollover Root"))), rootKeys);
        var selfIssuedLeaf = Under(constrainedRoot, rootKeys, Ca("Rollover Root"), newKeys);
        AssertRefused(Validate(selfIssuedLeaf, constrainedRoot), "excluded subtree DN");
    }

    /// <summary>
    /// A root re-keyed from a classical key to ML-DSA (RFC 4210 section 4.4): OldWithOld,
    /// NewWithNew and the two self-issued links. A leaf under each key is accepted with either
    /// root certificate as the anchor when the link is in the pool, and not without it. The links
    /// are not counted against the root's path length of 1, and the root's name constraints,
    /// repeated in the link, still bind the leaf.
    /// </summary>
    [Fact]
    public void A_rekeyed_roots_four_certificates_serve_either_anchor_through_a_self_issued_link()
    {
        var oldKeys = Key("root");
        var newKeys = ChainForge.Keys(Pq.MlDsa65, "root-new");
        CertSpec RootSpec() => Ca("Rekeyed Root", s => { s.PathLength = 1; s.Permitted.Add(ChainForge.Subtree("DNS:example.test")); });
        var oldWithOld = SelfSigned(RootSpec(), oldKeys);
        var newWithNew = SelfSigned(RootSpec(), newKeys);
        var newWithOld = Under(oldWithOld, oldKeys, RootSpec(), newKeys);
        var oldWithNew = Under(newWithNew, newKeys, RootSpec(), oldKeys);
        Assert.Equal(newWithOld.SubjectDN.ToString(), newWithOld.IssuerDN.ToString());

        var newIssuingKeys = Key("issuing");
        var newIssuing = Under(newWithNew, newKeys, Ca("Rekeyed Issuing", s => s.PathLength = 0), newIssuingKeys);
        var newLeaf = Under(newIssuing, newIssuingKeys, End("device-new", s => s.Sans.Add(ChainForge.Dns("new.example.test"))), Key("leaf"));
        var oldIssuingKeys = Key("other");
        var oldIssuing = Under(oldWithOld, oldKeys, Ca("Rekeyed Issuing", s => s.PathLength = 0), oldIssuingKeys);
        var oldLeaf = Under(oldIssuing, oldIssuingKeys, End("device-old", s => s.Sans.Add(ChainForge.Dns("old.example.test"))), Key("leaf"));

        Assert.True(Validate(newLeaf, newWithNew, newIssuing).IsValid);
        var bridged = Validate(newLeaf, oldWithOld, newIssuing, newWithOld, oldWithNew, newWithNew);
        Assert.True(bridged.IsValid, bridged.Reason);
        Assert.Equal(new[] { newLeaf, newIssuing, newWithOld, oldWithOld }, bridged.Path);
        AssertRefused(Validate(newLeaf, oldWithOld, newIssuing), "does not verify");

        Assert.True(Validate(oldLeaf, oldWithOld, oldIssuing).IsValid);
        var back = Validate(oldLeaf, newWithNew, oldIssuing, oldWithNew, newWithOld, oldWithOld);
        Assert.True(back.IsValid, back.Reason);
        Assert.Equal(new[] { oldLeaf, oldIssuing, oldWithNew, newWithNew }, back.Path);
        Assert.False(Validate(oldLeaf, newWithNew, oldIssuing).IsValid);

        // The same links under another name are counted: the root's path length of 1 is exceeded.
        var renamed = Under(oldWithOld, oldKeys, Ca("Rekeyed Second", s => s.PathLength = 1), newKeys);
        var underRenamed = Under(renamed, newKeys, Ca("Rekeyed Issuing", s => s.PathLength = 0), newIssuingKeys);
        var leafOfRenamed = Under(underRenamed, newIssuingKeys, End("device-new", s => s.Sans.Add(ChainForge.Dns("new.example.test"))), Key("leaf"));
        AssertRefused(Validate(leafOfRenamed, oldWithOld, underRenamed, renamed), "pathLenConstraint");

        var outside = Under(newIssuing, newIssuingKeys, End("device-out", s => s.Sans.Add(ChainForge.Dns("host.elsewhere.test"))), Key("leaf"));
        Assert.False(Validate(outside, oldWithOld, newIssuing, newWithOld).IsValid);
        Assert.False(Validate(outside, newWithNew, newIssuing).IsValid);
    }

    /// <summary>
    /// The path ends at the anchor certificate itself. A self-signed certificate with the anchor's
    /// name and another key, offered as an intermediate, does not stand in for it, with key
    /// identifiers in the certificates and without.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_certificate_that_only_bears_the_anchors_name_does_not_end_a_path(bool keyIdentifiers)
    {
        var rootKeys = Key("root");
        var impostorKeys = Key("other");
        var root = SelfSigned(Ca("Named Root", s => s.KeyIdentifiers = keyIdentifiers), rootKeys);
        var impostor = SelfSigned(Ca("Named Root", s => s.KeyIdentifiers = keyIdentifiers), impostorKeys);
        var leafOfImpostor = Under(impostor, impostorKeys, End("device-01", s => s.KeyIdentifiers = keyIdentifiers), Key("leaf"));

        Assert.True(Validate(leafOfImpostor, impostor).IsValid);
        AssertRefused(Validate(leafOfImpostor, root), "does not verify");
        AssertRefused(Validate(leafOfImpostor, root, impostor), "does not verify");
    }

    [Fact]
    public void A_valid_answer_carries_the_path_from_the_certificate_to_the_anchor()
    {
        var rootKeys = Key("root");
        var issuingKeys = Key("issuing");
        var root = SelfSigned(Ca("Path Root"), rootKeys);
        var issuing = Under(root, rootKeys, Ca("Path Issuing"), issuingKeys);
        var stray = SelfSigned(Ca("Path Stray"), Key("other"));
        var leaf = Under(issuing, issuingKeys, End("device-01"), Key("leaf"));

        var result = ManagedChainValidator.Validate(leaf, root, [stray, issuing, leaf, root, issuing], Now);
        Assert.True(result.IsValid, result.Reason);
        Assert.Null(result.Reason);
        Assert.Equal(new[] { leaf, issuing, root }, result.Path);
        Assert.Equal(new[] { root }, Validate(root, root).Path);
    }

    [Fact]
    public void Several_anchors_are_each_tried_and_the_one_the_path_ends_at_is_returned()
    {
        var rootKeys = ChainForge.Keys(Pq.MlDsa65, "root");
        var root = SelfSigned(Ca("Several Root"), rootKeys);
        var unrelated = SelfSigned(Ca("Several Other"), Key("other"));
        var leaf = Under(root, rootKeys, End("device-01"), Key("leaf"));
        using var netLeaf = ChainForge.Net(leaf);
        using var netRoot = ChainForge.Net(root);
        using var netUnrelated = ChainForge.Net(unrelated);

        var result = ManagedChainValidator.Validate(netLeaf, [netUnrelated, netRoot], null, Now);
        Assert.True(result.IsValid, result.Reason);
        Assert.Same(netRoot, result.Anchor);
        Assert.Equal(2, result.Path.Count);

        var refused = ManagedChainValidator.Validate(netLeaf, [netUnrelated], null, Now);
        Assert.False(refused.IsValid);
        Assert.Null(refused.Anchor);
        var none = ManagedChainValidator.Validate(netLeaf, [], null, Now);
        Assert.False(none.IsValid);
        Assert.Contains("No trusted CA certificate was supplied", none.Reason);
    }

    // ── A hostile pool ──────────────────────────────────────────────────────────────────────

    private static ManagedChainResult Timed(Func<ManagedChainResult> validate, ITestOutputHelper output, string what)
    {
        var clock = Stopwatch.StartNew();
        var result = validate();
        output.WriteLine($"{what}: {(result.IsValid ? "valid" : $"refused ({result.Reason})")} in {clock.ElapsedMilliseconds} ms");
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), $"{what} took {clock.Elapsed}");
        return result;
    }

    [Fact]
    public void A_pool_over_the_cap_is_refused_without_a_search()
    {
        var rootKeys = Key("root");
        var root = SelfSigned(Ca("Crowd Root"), rootKeys);
        var leaf = Under(root, rootKeys, End("device-01"), Key("leaf"));
        var crowd = Enumerable.Range(0, 200)
            .Select(i => SelfSigned(Ca("Crowd Root", s => s.KeyIdentifiers = false), ChainForge.Keys("P-256", $"crowd-{i % 4}")))
            .ToArray();
        Assert.Equal(200, crowd.Select(c => Convert.ToHexString(c.GetEncoded())).Distinct().Count());

        var refused = Timed(() => Validate(leaf, root, crowd), output, "200 certificates of one name");
        AssertRefused(refused, $"More than {ManagedChainValidator.MaxPoolSize} intermediate certificates were supplied");

        // Through the entry point that takes what a TLS peer sent.
        using var netLeaf = ChainForge.Net(leaf);
        using var netRoot = ChainForge.Net(ChainForge.Issue(Ca("Crowd Root"), ChainForge.Keys(Pq.MlDsa65, "root").Public, "O=Example Lab,CN=Crowd Root", ChainForge.Keys(Pq.MlDsa65, "root")));
        var sent = new X509Certificate2Collection();
        foreach (var certificate in crowd)
            sent.Add(ChainForge.Net(certificate));
        var clock = Stopwatch.StartNew();
        Assert.False(MtlsHandshakeValidator.IsTrusted(netLeaf, [netRoot], sent, out var refusal));
        Assert.Contains("More than", refusal);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20));
        foreach (var certificate in sent)
            certificate.Dispose();
    }

    /// <summary>
    /// A full pool of certificates that all bear the issuer's name, none with a key identifier to
    /// tell them apart: the search tries each, finds the one that signed, and answers.
    /// </summary>
    [Fact]
    public void A_full_pool_of_one_name_still_finds_the_issuer()
    {
        var rootKeys = Key("root");
        var issuingKeys = Key("issuing");
        var root = SelfSigned(Ca("Namesakes Root", s => s.KeyIdentifiers = false), rootKeys);
        var issuing = Under(root, rootKeys, Ca("Namesakes Issuing", s => s.KeyIdentifiers = false), issuingKeys);
        var leaf = Under(issuing, issuingKeys, End("device-01", s => s.KeyIdentifiers = false), Key("leaf"));
        var namesakes = Enumerable.Range(0, ManagedChainValidator.MaxPoolSize - 1)
            .Select(i => Under(root, rootKeys, Ca("Namesakes Issuing", s => s.KeyIdentifiers = false), ChainForge.Keys("P-256", $"crowd-{i}")))
            .ToList();

        var found = Timed(() => ManagedChainValidator.Validate(leaf, root, [.. namesakes, issuing], Now), output, "the issuer last among 31 namesakes");
        Assert.True(found.IsValid, found.Reason);
        Assert.Equal(new[] { leaf, issuing, root }, found.Path);

        var absent = Timed(() => ManagedChainValidator.Validate(leaf, root, namesakes, Now), output, "31 namesakes and no issuer");
        AssertRefused(absent, "does not verify");
    }

    /// <summary>
    /// Cross-certificates that make a cycle (A certified by B, B certified by A): the search does
    /// not go round. With a way out of the cycle to the anchor it finds the path; without one it
    /// refuses.
    /// </summary>
    [Fact]
    public void A_cycle_of_cross_certificates_ends()
    {
        var rootKeys = Key("root");
        var aKeys = Key("issuing");
        var bKeys = Key("other");
        var root = SelfSigned(Ca("Cycle Root"), rootKeys);
        var aByB = ChainForge.Issue(Ca("Cycle A"), aKeys.Public, "O=Example Lab,CN=Cycle B", bKeys);
        var bByA = ChainForge.Issue(Ca("Cycle B"), bKeys.Public, "O=Example Lab,CN=Cycle A", aKeys);
        var bByRoot = Under(root, rootKeys, Ca("Cycle B"), bKeys);
        var leaf = ChainForge.Issue(End("device-01"), Key("leaf").Public, "O=Example Lab,CN=Cycle A", aKeys);

        var refused = Timed(() => Validate(leaf, root, aByB, bByA), output, "a cycle with no way out");
        Assert.False(refused.IsValid);
        var found = Timed(() => Validate(leaf, root, bByA, aByB, bByRoot), output, "a cycle with a way out");
        Assert.True(found.IsValid, found.Reason);
        Assert.Equal(new[] { leaf, aByB, bByRoot, root }, found.Path);
    }

    /// <summary>
    /// Six CAs that have each certified the other five: thirty certificates in which every path
    /// can be extended five ways at every step. The search is abandoned at its bound and refuses.
    /// </summary>
    [Fact]
    public void A_mesh_of_cross_certificates_is_abandoned_at_the_bound()
    {
        var keys = Enumerable.Range(0, 6).Select(i => ChainForge.Keys("P-256", $"mesh-{i}")).ToArray();
        var mesh = new List<BcCertificate>();
        for (var subject = 0; subject < keys.Length; subject++)
            for (var issuer = 0; issuer < keys.Length; issuer++)
                if (subject != issuer)
                    mesh.Add(ChainForge.Issue(Ca($"Mesh {subject}"), keys[subject].Public, $"O=Example Lab,CN=Mesh {issuer}", keys[issuer]));
        var root = SelfSigned(Ca("Mesh Root"), Key("root"));
        var leaf = ChainForge.Issue(End("device-01"), Key("leaf").Public, "O=Example Lab,CN=Mesh 0", keys[0]);

        var refused = Timed(() => ManagedChainValidator.Validate(leaf, root, mesh, Now), output, "a mesh of 30 cross-certificates");
        Assert.False(refused.IsValid);
        Assert.Contains("abandoned", refused.Reason);
    }

    [Fact]
    public void A_path_is_followed_to_eight_certificates_below_the_anchor_and_no_further()
    {
        BcCertificate Chain(int below, out List<BcCertificate> pool, out BcCertificate root)
        {
            var issuerKeys = Key("root");
            root = SelfSigned(Ca("Depth Root"), issuerKeys);
            var issuer = root;
            pool = [];
            for (var i = 1; i < below; i++)
            {
                var keys = ChainForge.Keys("P-256", $"depth-{i}");
                issuer = Under(issuer, issuerKeys, Ca($"Depth {i}"), keys);
                issuerKeys = keys;
                pool.Add(issuer);
            }
            return Under(issuer, issuerKeys, End("device-01"), Key("leaf"));
        }

        var atTheBound = Chain(ManagedChainValidator.MaxCertificatesBelowAnchor, out var pool, out var root);
        var valid = ManagedChainValidator.Validate(atTheBound, root, pool, Now);
        Assert.True(valid.IsValid, valid.Reason);
        Assert.Equal(ManagedChainValidator.MaxCertificatesBelowAnchor + 1, valid.Path.Count);

        var beyond = Chain(ManagedChainValidator.MaxCertificatesBelowAnchor + 1, out pool, out root);
        AssertRefused(ManagedChainValidator.Validate(beyond, root, pool, Now), "is not followed");
    }

    // ── Which engine decides ────────────────────────────────────────────────────────────────

    private static List<ChainEngine> Engines(Action validate)
    {
        var engines = new List<ChainEngine>();
        using (PlatformChainBuild.ObserveEngines(engines.Add))
            validate();
        return engines;
    }

    [Fact]
    public void The_predicate_reads_the_signature_algorithm_and_the_key_algorithm_of_each_certificate()
    {
        var classicalKeys = Key("root");
        var mlDsaKeys = ChainForge.Keys(Pq.MlDsa65, "root");
        var compositeKeys = ChainForge.Keys(CompositeLane.MlDsa65EcdsaP384, "root");
        using var classical = ChainForge.Net(SelfSigned(Ca("Classical"), classicalKeys));
        using var edwards = ChainForge.Net(SelfSigned(Ca("Edwards"), ChainForge.Keys("Ed25519", "root")));
        using var signedByMlDsa = ChainForge.Net(ChainForge.Issue(End("leaf"), Key("leaf").Public, "CN=x", mlDsaKeys));
        using var signedByComposite = ChainForge.Net(ChainForge.Issue(End("leaf"), Key("leaf").Public, "CN=x", compositeKeys));
        using var slhKeyClassicallySigned = ChainForge.Net(ChainForge.Issue(End("leaf"), ChainForge.Keys(Pq.SlhDsa128F, "leaf").Public, "CN=x", classicalKeys));
        using var compositeKeyClassicallySigned = ChainForge.Net(ChainForge.Issue(End("leaf"), compositeKeys.Public, "CN=x", classicalKeys));

        Assert.False(PlatformChainBuild.IsPostQuantum(classical));
        Assert.False(PlatformChainBuild.IsPostQuantum(edwards));
        Assert.True(PlatformChainBuild.IsPostQuantum(signedByMlDsa));
        Assert.True(PlatformChainBuild.IsPostQuantum(signedByComposite));
        Assert.True(PlatformChainBuild.IsPostQuantum(slhKeyClassicallySigned));
        Assert.True(PlatformChainBuild.IsPostQuantum(compositeKeyClassicallySigned));

        Assert.False(PlatformChainBuild.IsPostQuantumChain(classical, [classical, edwards], [edwards]));
        Assert.False(PlatformChainBuild.IsPostQuantumChain(classical, null));
        Assert.True(PlatformChainBuild.IsPostQuantumChain(signedByMlDsa, [classical]));
        Assert.True(PlatformChainBuild.IsPostQuantumChain(classical, [classical, signedByComposite]));
        Assert.True(PlatformChainBuild.IsPostQuantumChain(classical, [classical], [edwards, compositeKeyClassicallySigned]));
    }

    /// <summary>
    /// A classical chain never reaches the managed validator and a post-quantum chain never
    /// reaches the operating system's engine, at each routed entry point, by what the engines
    /// themselves report. The certificate and the trusted CA certificates choose the engine. What
    /// a peer sent does not: it counts only when the path that validates runs through a
    /// post-quantum certificate, and any other path is left to the operating system's engine, so
    /// a peer cannot take a classical chain away from that engine by sending a stray certificate.
    /// </summary>
    [Fact]
    public void Each_entry_point_asks_one_engine_and_the_right_one()
    {
        var classicalKeys = Key("root");
        var classicalRoot = SelfSigned(Ca("Routing Classical"), classicalKeys);
        var classicalLeaf = Under(classicalRoot, classicalKeys, End("device-01"), Key("leaf"));
        var pqKeys = ChainForge.Keys(CompositeLane.MlDsa65Ed25519, "root");
        var pqRoot = SelfSigned(Ca("Routing Composite"), pqKeys);
        var pqLeaf = Under(pqRoot, pqKeys, End("device-02"), Key("leaf"));

        using var netClassicalRoot = ChainForge.Net(classicalRoot);
        using var netClassicalLeaf = ChainForge.Net(classicalLeaf);
        using var netPqRoot = ChainForge.Net(pqRoot);
        using var netPqLeaf = ChainForge.Net(pqLeaf);
        var bystander = new X509Certificate2Collection { netPqRoot };

        var platform = new[] { ChainEngine.Platform };
        var managed = new[] { ChainEngine.Managed };

        // Classical: the platform's engine, and it accepts.
        Assert.Equal(platform, Engines(() => Assert.True(X509ChainValidationUtil.ValidateAgainstAnchor(netClassicalLeaf, netClassicalRoot, false, out _))).Distinct());
        Assert.Equal(platform, Engines(() => Assert.True(EstClientCertValidator.IsIssuedByEstCa(netClassicalLeaf, [netClassicalRoot], [], out _))).Distinct());
        Assert.Equal(platform, Engines(() => Assert.True(MtlsHandshakeValidator.IsTrusted(netClassicalLeaf, [netClassicalRoot], null, out _))).Distinct());
        Assert.Equal(platform, Engines(() => Assert.True(SharedCaAccepts(netClassicalRoot, netClassicalLeaf, null))).Distinct());

        // Post-quantum: the managed validator, and it accepts.
        Assert.Equal(managed, Engines(() => Assert.True(X509ChainValidationUtil.ValidateAgainstAnchor(netPqLeaf, netPqRoot, false, out _))).Distinct());
        Assert.Equal(managed, Engines(() => Assert.True(EstClientCertValidator.IsIssuedByEstCa(netPqLeaf, [netPqRoot], [], out _))).Distinct());
        Assert.Equal(managed, Engines(() => Assert.True(MtlsHandshakeValidator.IsTrusted(netPqLeaf, [netPqRoot], null, out _))).Distinct());
        Assert.Equal(managed, Engines(() => Assert.True(SharedCaAccepts(netPqRoot, netPqLeaf, null))).Distinct());

        // A post-quantum certificate among the trusted ones: the managed validator.
        Assert.Equal(managed, Engines(() => Assert.True(MtlsHandshakeValidator.IsTrusted(netClassicalLeaf, [netPqRoot, netClassicalRoot], null, out _))).Distinct());

        // A classical chain with a stray post-quantum certificate sent by the peer: the path
        // that validates has none, so the platform's engine is the one that answers.
        Assert.Equal(ChainEngine.Platform, Engines(() => Assert.True(MtlsHandshakeValidator.IsTrusted(netClassicalLeaf, [netClassicalRoot], bystander, out _))).Last());
        Assert.Equal(ChainEngine.Platform, Engines(() => Assert.True(SharedCaAccepts(netClassicalRoot, netClassicalLeaf, bystander))).Last());
        Assert.Equal(platform, Engines(() => Assert.True(EstClientCertValidator.IsIssuedByEstCa(netClassicalLeaf, [netClassicalRoot], [netPqRoot], out _))).Distinct());

        // A classical leaf and a classical anchor with a post-quantum CA between them, sent by
        // the peer: the path runs through it, and the managed validator alone answers.
        var betweenKeys = ChainForge.Keys(CompositeLane.MlDsa65Ed25519, "between");
        var between = Under(classicalRoot, classicalKeys, Ca("Routing Between"), betweenKeys);
        var issuingKeys = Key("issuing");
        var issuing = Under(between, betweenKeys, Ca("Routing Issuing"), issuingKeys);
        using var netDeepLeaf = ChainForge.Net(Under(issuing, issuingKeys, End("device-03"), Key("leaf")));
        using var netBetween = ChainForge.Net(between);
        using var netIssuing = ChainForge.Net(issuing);
        var sent = new X509Certificate2Collection { netIssuing, netBetween };
        Assert.False(PlatformChainBuild.IsPostQuantum(netDeepLeaf));
        Assert.Equal(managed, Engines(() => Assert.True(MtlsHandshakeValidator.IsTrusted(netDeepLeaf, [netClassicalRoot], sent, out _))).Distinct());
        Assert.Equal(managed, Engines(() => Assert.True(SharedCaAccepts(netClassicalRoot, netDeepLeaf, sent))).Distinct());

        Assert.Equal(managed, Engines(() => Assert.True(
            X509ChainValidationUtil.ValidateAgainstAnchor(netClassicalLeaf, netClassicalRoot, [netPqRoot], requireRevocationCheck: true, revocationDecidedByCallerRecords: true, out _))).Distinct());
        // The certificates above the anchor are in play only for a revocation check.
        Assert.Equal(platform, Engines(() => Assert.True(
            X509ChainValidationUtil.ValidateAgainstAnchor(netClassicalLeaf, netClassicalRoot, [netPqRoot], requireRevocationCheck: false, out _))).Distinct());
    }

    // ── Revocation ──────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The operating system's engine is what fetches CRLs and OCSP answers, so a post-quantum
    /// chain cannot be checked online. A caller that requires the check and says nothing of
    /// records of its own is refused, with that reason; one that reads revocation from this
    /// instance's records is answered on issuance, which a bad chain still fails.
    /// </summary>
    [Fact]
    public void A_required_online_revocation_check_of_a_post_quantum_chain_is_refused_unless_the_caller_has_records()
    {
        var rootKeys = ChainForge.Keys(CompositeLane.MlDsa65Ed25519, "root");
        var root = SelfSigned(Ca("Revocation Root"), rootKeys);
        using var netRoot = ChainForge.Net(root);
        using var good = ChainForge.Net(Under(root, rootKeys, End("device-01"), Key("leaf")));
        using var bad = ChainForge.Net(ChainForge.WithSignatureBitFlipped(Under(root, rootKeys, End("device-01"), Key("leaf"))));

        Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(good, netRoot, requireRevocationCheck: true, out var errors));
        Assert.Contains(ManagedChainValidator.OnlineRevocationUnavailable, errors);
        Assert.StartsWith("RevocationStatusUnknown:", errors);
        Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(good, netRoot, null, requireRevocationCheck: true, out errors));
        Assert.Contains(ManagedChainValidator.OnlineRevocationUnavailable, errors);

        Assert.True(X509ChainValidationUtil.ValidateAgainstAnchor(good, netRoot, null, requireRevocationCheck: true, revocationDecidedByCallerRecords: true, out errors), errors);
        Assert.Null(errors);
        Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(bad, netRoot, null, requireRevocationCheck: true, revocationDecidedByCallerRecords: true, out errors));
        Assert.Contains("does not verify", errors);
        Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(bad, netRoot, requireRevocationCheck: true, out errors));
        Assert.Contains("does not verify", errors);
    }
}
