using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using X509Certificate2 = System.Security.Cryptography.X509Certificates.X509Certificate2;

namespace ModularCA.Shared.Signing;

/// <summary>What <see cref="ManagedChainValidator"/> answered for one certificate.</summary>
public sealed class ManagedChainResult
{
    internal ManagedChainResult(bool isValid, string? reason, IReadOnlyList<X509Certificate> path, int rank, X509Certificate2? anchor = null)
    {
        IsValid = isValid;
        Reason = reason;
        Path = path;
        Rank = rank;
        Anchor = anchor;
    }

    /// <summary>Whether a valid path leads from the certificate to the trust anchor.</summary>
    public bool IsValid { get; }

    /// <summary>Why not, as a sentence for a log or an audit record; null when <see cref="IsValid"/>.</summary>
    public string? Reason { get; }

    /// <summary>The validated path, the certificate first and the trust anchor last; empty when not valid.</summary>
    public IReadOnlyList<X509Certificate> Path { get; }

    /// <summary>
    /// The trust anchor the path ends at, as the caller supplied it, when the certificate was
    /// validated against several (<see cref="ManagedChainValidator.Validate(X509Certificate2, IEnumerable{X509Certificate2}, IEnumerable{X509Certificate2}?, DateTime, string?, bool)"/>); null otherwise.
    /// </summary>
    public X509Certificate2? Anchor { get; }

    /// <summary>How far the search got before it failed; the failure reported is the furthest one.</summary>
    internal int Rank { get; }

    internal ManagedChainResult WithAnchor(X509Certificate2 anchor) => new(IsValid, Reason, Path, Rank, anchor);
}

/// <summary>
/// Certification path validation (RFC 5280 §6) in managed code, for chains the operating
/// system's engine cannot be asked about: every signature is verified through
/// <see cref="SignatureVerification.VerifyCertificate"/>, so a link signed with ML-DSA, SLH-DSA
/// or Composite ML-DSA (both halves) is verified here on every platform. BouncyCastle's own path
/// validator is not used: it verifies with its own key handling, which cannot read a composite
/// key.
/// </summary>
/// <remarks>
/// <para>
/// A path runs from the certificate up to one trust anchor certificate and ends there. The anchor
/// may be an intermediate CA: nothing above it is consulted. A path is complete only when a
/// certificate's issuer is the anchor certificate itself, never another certificate with the
/// anchor's name. Intermediates come from the pool the caller supplies and from nowhere else:
/// nothing is fetched and no system store is read.
/// </para>
/// <para>
/// Checked, each failing closed: the signature of every certificate below the anchor; the
/// validity period of every certificate, the anchor included; that every issuer, the anchor
/// included, is a CA (basicConstraints present with cA true, keyUsage with keyCertSign when
/// present, pathLenConstraint respected); the name constraints of every CA on every certificate
/// below it (<see cref="NameConstraintMatching"/>); that no certificate carries a critical
/// extension that is not processed here; and the extended key usage the caller requires.
/// Revocation is not checked here.
/// </para>
/// <para>
/// Certificate policies are not processed: no caller requires a policy, so certificatePolicies
/// and inhibitAnyPolicy, which only shape the policy tree, change no answer and are accepted,
/// critical or not. An extension that can make a policy mandatory (policyConstraints, critical
/// or not) or that rewrites policies and is critical (policyMappings) is refused as unsupported.
/// </para>
/// </remarks>
public static class ManagedChainValidator
{
    /// <summary>The most certificates a path may have below the anchor, the validated certificate included.</summary>
    public const int MaxCertificatesBelowAnchor = 8;

    /// <summary>The most intermediate certificates a caller may supply; a larger pool is refused unread.</summary>
    public const int MaxPoolSize = 32;

    /// <summary>The most signatures one validation verifies before the search is abandoned.</summary>
    public const int MaxSignatureChecks = 128;

    /// <summary>The most candidate issuers one validation looks at before the search is abandoned.</summary>
    public const int MaxSearchSteps = 1024;

    /// <summary>The most complete paths one validation checks before the search is abandoned.</summary>
    public const int MaxCompletePaths = 16;

    /// <summary>anyExtendedKeyUsage (RFC 5280 §4.2.1.12).</summary>
    public const string AnyExtendedKeyUsageOid = "2.5.29.37.0";

    /// <summary>The refusal a caller gives when it was asked for an online revocation check of a post-quantum chain.</summary>
    public const string OnlineRevocationUnavailable = "online revocation checking is not available for a post-quantum chain";

    private const int RankNoIssuer = 0;
    private const int RankTooLong = 1;
    private const int RankSignature = 2;
    private const int RankPath = 3;
    private const int RankRefused = 4;

    private static readonly HashSet<string> ProcessedCriticalExtensions = new(StringComparer.Ordinal)
    {
        X509Extensions.BasicConstraints.Id,
        X509Extensions.KeyUsage.Id,
        X509Extensions.ExtendedKeyUsage.Id,
        X509Extensions.SubjectAlternativeName.Id,
        X509Extensions.NameConstraints.Id,
        X509Extensions.CertificatePolicies.Id,
        // Issued critical by this product (a signing profile with InhibitAnyPolicy). With no
        // policy required and policyConstraints refused, it cannot change the answer.
        X509Extensions.InhibitAnyPolicy.Id,
    };

    private static readonly HashSet<int> MatchedNameForms =
    [
        GeneralName.Rfc822Name, GeneralName.DnsName, GeneralName.DirectoryName,
        GeneralName.UniformResourceIdentifier, GeneralName.IPAddress,
    ];

    /// <summary>
    /// Validates <paramref name="leaf"/> against each of <paramref name="anchors"/> in turn
    /// (<see cref="Validate(X509Certificate, X509Certificate, IEnumerable{X509Certificate}?, DateTime, string?, bool)"/>)
    /// and returns the first valid answer, with the anchor it ends at; otherwise the failure that
    /// got furthest. A certificate that cannot be read is refused when it is the leaf and left out
    /// when it is an anchor or an intermediate.
    /// </summary>
    /// <param name="leaf">The certificate to validate.</param>
    /// <param name="anchors">The trust anchors; each is tried on its own.</param>
    /// <param name="intermediates">Candidate intermediates, in any order; null for none.</param>
    /// <param name="validationTimeUtc">The instant validity periods are judged at, UTC.</param>
    /// <param name="requiredLeafEku">The extended key usage the path must be good for, as a dotted object identifier; null for none.</param>
    /// <param name="leafWithoutEkuIsUnrestricted">Whether a leaf with no extendedKeyUsage extension satisfies <paramref name="requiredLeafEku"/>.</param>
    public static ManagedChainResult Validate(
        X509Certificate2 leaf,
        IEnumerable<X509Certificate2> anchors,
        IEnumerable<X509Certificate2>? intermediates,
        DateTime validationTimeUtc,
        string? requiredLeafEku = null,
        bool leafWithoutEkuIsUnrestricted = false)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(anchors);
        PlatformChainBuild.Observe(ChainEngine.Managed);

        if (Read(leaf) is not { } leafCertificate)
            return Refused("The certificate could not be read.");
        var pool = new List<X509Certificate>();
        foreach (var intermediate in intermediates ?? [])
        {
            // Enough to be refused as over the cap; the rest is not read.
            if (pool.Count >= 2 * MaxPoolSize)
                break;
            if (intermediate != null && Read(intermediate) is { } readable)
                pool.Add(readable);
        }

        ManagedChainResult? best = null;
        foreach (var anchor in anchors)
        {
            if (Read(anchor) is not { } anchorCertificate)
                continue;
            var result = Validate(leafCertificate, anchorCertificate, pool, validationTimeUtc, requiredLeafEku, leafWithoutEkuIsUnrestricted);
            if (result.IsValid)
                return result.WithAnchor(anchor);
            if (best == null || result.Rank > best.Rank)
                best = result;
        }
        return best ?? Refused("No trusted CA certificate was supplied to validate the certificate against.");
    }

    /// <summary>
    /// Validates the path from <paramref name="leaf"/> to <paramref name="anchor"/>, building it
    /// through <paramref name="intermediates"/> where the anchor did not issue the leaf itself.
    /// Never throws for a certificate it cannot process: that is a refusal with the reason.
    /// </summary>
    /// <param name="leaf">The certificate to validate. When it is the anchor itself, the anchor alone is checked.</param>
    /// <param name="anchor">The one trust anchor; the path ends at it and nothing above it is consulted.</param>
    /// <param name="intermediates">Candidate intermediates, in any order; null for none. More than <see cref="MaxPoolSize"/> are refused.</param>
    /// <param name="validationTimeUtc">The instant validity periods are judged at, UTC.</param>
    /// <param name="requiredLeafEku">
    /// The extended key usage the path must be good for, as a dotted object identifier; null for
    /// none. The leaf must carry it or anyExtendedKeyUsage, and so must every CA certificate of
    /// the path that carries an extendedKeyUsage extension at all.
    /// </param>
    /// <param name="leafWithoutEkuIsUnrestricted">
    /// Whether a leaf with no extendedKeyUsage extension satisfies <paramref name="requiredLeafEku"/>
    /// (RFC 5280 §4.2.1.12: absent means unrestricted). False requires the extension.
    /// </param>
    public static ManagedChainResult Validate(
        X509Certificate leaf,
        X509Certificate anchor,
        IEnumerable<X509Certificate>? intermediates,
        DateTime validationTimeUtc,
        string? requiredLeafEku = null,
        bool leafWithoutEkuIsUnrestricted = false)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(anchor);
        PlatformChainBuild.Observe(ChainEngine.Managed);

        try
        {
            var search = new Search(leaf, anchor, validationTimeUtc, requiredLeafEku, leafWithoutEkuIsUnrestricted);
            if (search.Leaf.Der.AsSpan().SequenceEqual(search.Anchor.Der))
                return search.CheckComplete([search.Anchor]) is { } failure
                    ? new ManagedChainResult(false, failure, [], RankPath)
                    : new ManagedChainResult(true, null, [anchor], RankPath);

            if (!search.TakePool(intermediates))
                return Refused($"More than {MaxPoolSize} intermediate certificates were supplied; the certificate was refused without a search.");
            return search.Run();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A structure BouncyCastle cannot read partway through a check. Not validated is the only safe answer.
            return Refused($"The certificate path could not be checked: {ex.Message}");
        }
    }

    private static ManagedChainResult Refused(string reason) => new(false, reason, [], RankRefused);

    private static X509Certificate? Read(X509Certificate2 certificate)
    {
        try
        {
            return new X509Certificate(certificate.RawData);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    /// <summary>One certificate of a search, with what is read from it once.</summary>
    private sealed class Node(X509Certificate certificate, int index)
    {
        private AsymmetricKeyParameter? _key;
        private string? _keyFailure;

        public X509Certificate Certificate { get; } = certificate;
        public int Index { get; } = index;
        public byte[] Der { get; } = certificate.GetEncoded();
        public string Subject => Certificate.SubjectDN.ToString();
        public bool SelfIssued => Certificate.SubjectDN.Equivalent(Certificate.IssuerDN, true);

        public AsymmetricKeyParameter? Key(out string? failure)
        {
            if (_key == null && _keyFailure == null)
            {
                try
                {
                    _key = KeyCodec.PublicKeyOf(Certificate);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    _keyFailure = ex.Message;
                }
            }
            failure = _keyFailure;
            return _key;
        }
    }

    /// <summary>One validation: the bounded search for a path, and the checks of a complete one.</summary>
    private sealed class Search
    {
        private readonly DateTime _time;
        private readonly string? _requiredEku;
        private readonly bool _leafWithoutEkuIsUnrestricted;
        private readonly List<Node> _pool = [];
        private readonly List<Node> _path = [];
        private readonly Dictionary<(int Certificate, int Issuer), string?> _signatures = [];
        private int _signatureChecks;
        private int _steps;
        private int _completePaths;
        private bool _abandoned;
        private string _failure;
        private int _rank = -1;
        private int _deadEnd;

        public Search(X509Certificate leaf, X509Certificate anchor, DateTime validationTimeUtc, string? requiredEku, bool leafWithoutEkuIsUnrestricted)
        {
            Leaf = new Node(leaf, 0);
            Anchor = new Node(anchor, 1);
            _time = Utc(validationTimeUtc);
            _requiredEku = requiredEku;
            _leafWithoutEkuIsUnrestricted = leafWithoutEkuIsUnrestricted;
            _failure = $"No certificate supplied is the issuer '{leaf.IssuerDN}' of '{leaf.SubjectDN}', so no path leads to the trusted CA certificate '{anchor.SubjectDN}'.";
        }

        public Node Leaf { get; }
        public Node Anchor { get; }

        /// <summary>Takes the pool without the leaf, the anchor and repeats; false when it is over the cap.</summary>
        public bool TakePool(IEnumerable<X509Certificate>? intermediates)
        {
            foreach (var certificate in intermediates ?? [])
            {
                if (certificate == null)
                    continue;
                var node = new Node(certificate, _pool.Count + 2);
                if (Same(node, Leaf) || Same(node, Anchor) || _pool.Any(known => Same(known, node)))
                    continue;
                if (_pool.Count == MaxPoolSize)
                    return false;
                _pool.Add(node);
            }
            return true;
        }

        public ManagedChainResult Run()
        {
            _path.Add(Leaf);
            if (Extend())
                return new ManagedChainResult(true, null, [.. _path.Select(n => n.Certificate), Anchor.Certificate], RankPath);
            return new ManagedChainResult(false, _failure, [], _rank < 0 ? RankNoIssuer : _rank);
        }

        private static bool Same(Node a, Node b) => a.Der.AsSpan().SequenceEqual(b.Der);

        private static DateTime Utc(DateTime time)
            => time.Kind == DateTimeKind.Local ? time.ToUniversalTime() : DateTime.SpecifyKind(time, DateTimeKind.Utc);

        private void Note(int rank, string failure)
        {
            if (rank > _rank)
            {
                _rank = rank;
                _failure = failure;
            }
        }

        private void Abandon(string failure)
        {
            _abandoned = true;
            Note(RankRefused, failure);
        }

        /// <summary>Extends the path from its last certificate to the anchor, depth first; true when a valid path stands in <see cref="_path"/>.</summary>
        private bool Extend()
        {
            var current = _path[^1];
            if (Issued(Anchor, current))
            {
                if (++_completePaths > MaxCompletePaths)
                {
                    Abandon($"The search for a certificate path was abandoned after {MaxCompletePaths} complete paths failed validation.");
                    return false;
                }
                if (CheckComplete([.. _path, Anchor]) is not { } failure)
                    return true;
                Note(RankPath, failure);
            }
            if (_abandoned)
                return false;

            if (_path.Count == MaxCertificatesBelowAnchor)
            {
                Note(RankTooLong, $"A certificate path of more than {MaxCertificatesBelowAnchor} certificates below the trusted CA certificate is not followed.");
                return false;
            }
            var followed = false;
            foreach (var candidate in _pool)
            {
                if (_path.Contains(candidate) || !Issued(candidate, current))
                {
                    if (_abandoned)
                        return false;
                    continue;
                }
                followed = true;
                _path.Add(candidate);
                if (Extend())
                    return true;
                _path.RemoveAt(_path.Count - 1);
                if (_abandoned)
                    return false;
            }
            if (!followed && _rank <= RankNoIssuer && _path.Count > _deadEnd)
            {
                _deadEnd = _path.Count;
                _rank = RankNoIssuer;
                _failure = $"No certificate supplied is the issuer '{current.Certificate.IssuerDN}' of '{current.Subject}', "
                    + $"so no path leads to the trusted CA certificate '{Anchor.Subject}'.";
            }
            return false;
        }

        /// <summary>Whether <paramref name="issuer"/> issued <paramref name="certificate"/>: by name and by signature. A key identifier is an aid to finding an issuer (RFC 5280 section 4.2.1.1) and decides nothing here.</summary>
        private bool Issued(Node issuer, Node certificate)
        {
            if (!issuer.Certificate.SubjectDN.Equivalent(certificate.Certificate.IssuerDN, true))
                return false;
            if (++_steps > MaxSearchSteps)
            {
                Abandon($"The search for a certificate path was abandoned after {MaxSearchSteps} candidate issuers.");
                return false;
            }

            if (!_signatures.TryGetValue((certificate.Index, issuer.Index), out var failure))
            {
                if (++_signatureChecks > MaxSignatureChecks)
                {
                    Abandon($"The search for a certificate path was abandoned after {MaxSignatureChecks} signature checks.");
                    return false;
                }
                failure = SignatureFailure(certificate, issuer);
                _signatures[(certificate.Index, issuer.Index)] = failure;
            }
            if (failure == null)
                return true;
            Note(RankSignature, $"The signature on the certificate '{certificate.Subject}' does not verify under the key of '{issuer.Subject}': {failure}");
            return false;
        }

        private static string? SignatureFailure(Node certificate, Node issuer)
        {
            if (issuer.Key(out var keyFailure) is not { } key)
                return $"the issuer's key cannot be read ({keyFailure})";
            try
            {
                SignatureVerification.VerifyCertificate(certificate.Certificate, key);
                return null;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return string.IsNullOrWhiteSpace(ex.Message) ? ex.GetType().Name : ex.Message.Trim();
            }
        }

        /// <summary>
        /// The checks of a complete path, the leaf first and the anchor last, whose signatures
        /// have verified. Returns why the path is not valid, or null when it is.
        /// </summary>
        public string? CheckComplete(IReadOnlyList<Node> path)
        {
            foreach (var node in path)
            {
                if (UnprocessedExtension(node) is { } extension)
                    return extension;
                if (_time < Utc(node.Certificate.NotBefore))
                    return $"The certificate '{node.Subject}' is not valid before {Utc(node.Certificate.NotBefore):u}.";
                if (_time > Utc(node.Certificate.NotAfter))
                    return $"The certificate '{node.Subject}' expired at {Utc(node.Certificate.NotAfter):u}.";
            }

            for (var i = 1; i < path.Count; i++)
            {
                if (NotAnIssuer(path, i) is { } notAnIssuer)
                    return notAnIssuer;
            }
            for (var i = 1; i < path.Count; i++)
            {
                if (NameConstraintFailure(path, i) is { } constraint)
                    return constraint;
            }
            return UsageFailure(path);
        }

        private static string? UnprocessedExtension(Node node)
        {
            if (node.Certificate.GetExtensionValue(X509Extensions.PolicyConstraints) != null)
                return $"The certificate '{node.Subject}' carries a policyConstraints extension, which is not supported: certificate policies are not processed.";
            foreach (var oid in node.Certificate.GetCriticalExtensionOids() ?? new HashSet<string>())
            {
                if (oid == X509Extensions.PolicyMappings.Id)
                    return $"The certificate '{node.Subject}' carries a critical policyMappings extension, which is not supported: certificate policies are not processed.";
                if (!ProcessedCriticalExtensions.Contains(oid))
                    return $"The certificate '{node.Subject}' carries a critical extension that is not known here ({oid}).";
            }
            return null;
        }

        /// <summary>Why the certificate at <paramref name="index"/> may not have issued the one below it; null when it may.</summary>
        private static string? NotAnIssuer(IReadOnlyList<Node> path, int index)
        {
            var node = path[index];
            if (node.Certificate.GetExtensionValue(X509Extensions.BasicConstraints) is not { } value)
                return $"The certificate '{node.Subject}' issued a certificate of the path and has no basicConstraints extension, so it is not a CA certificate.";
            var basicConstraints = BasicConstraints.GetInstance(X509ExtensionUtilities.FromExtensionValue(value));
            if (!basicConstraints.IsCA())
                return $"The certificate '{node.Subject}' issued a certificate of the path and is not a CA certificate (basicConstraints cA is false).";

            var keyUsage = node.Certificate.GetKeyUsage();
            if (keyUsage != null && !(keyUsage.Length > 5 && keyUsage[5]))
                return $"The CA certificate '{node.Subject}' has a keyUsage extension without keyCertSign, so it may not sign certificates.";

            if (basicConstraints.PathLenConstraint is { } pathLength)
            {
                // RFC 5280 §6.1.4 (l): the leaf is not counted, nor is a self-issued CA certificate.
                var below = 0;
                for (var i = 1; i < index; i++)
                {
                    if (!path[i].SelfIssued)
                        below++;
                }
                if (pathLength.CompareTo(BigInteger.ValueOf(below)) < 0)
                    return $"The CA certificate '{node.Subject}' allows {pathLength} CA certificate(s) below it (pathLenConstraint) and the path has {below}.";
            }
            return null;
        }

        /// <summary>Why a certificate below the CA at <paramref name="index"/> breaks that CA's name constraints; null when none does.</summary>
        private static string? NameConstraintFailure(IReadOnlyList<Node> path, int index)
        {
            var ca = path[index];
            if (ca.Certificate.GetExtensionValue(X509Extensions.NameConstraints) is not { } value)
                return null;

            List<GeneralSubtree> permitted, excluded;
            try
            {
                var constraints = NameConstraints.GetInstance(X509ExtensionUtilities.FromExtensionValue(value));
                permitted = constraints.PermittedSubtreesValue is { } p ? [.. p.GetElements()] : [];
                excluded = constraints.ExcludedSubtreesValue is { } e ? [.. e.GetElements()] : [];
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return $"The CA certificate '{ca.Subject}' carries a nameConstraints extension that cannot be read ({ex.Message}), so no certificate can be shown to satisfy it.";
            }
            foreach (var subtree in permitted.Concat(excluded))
            {
                if ((subtree.MinimumObject?.Value.SignValue ?? 0) != 0 || subtree.MaximumObject != null)
                    return $"The CA certificate '{ca.Subject}' carries a name constraint with a minimum or a maximum, which is not supported.";
            }
            var constrainedForms = permitted.Concat(excluded).Select(s => s.Base.TagNo).ToHashSet();
            List<GeneralSubtree> matchedPermitted = [.. permitted.Where(s => MatchedNameForms.Contains(s.Base.TagNo))];
            List<GeneralSubtree> matchedExcluded = [.. excluded.Where(s => MatchedNameForms.Contains(s.Base.TagNo))];

            for (var i = 0; i < index; i++)
            {
                var below = path[i];
                // RFC 5280 §6.1.3 (b): not applied to a self-issued certificate, unless it is the last of the path.
                if (i != 0 && below.SelfIssued)
                    continue;

                var names = NameConstraintMatching.SubjectNamesOf(below.Certificate.SubjectDN);
                if (below.Certificate.GetExtensionValue(X509Extensions.SubjectAlternativeName) is { } alternativeNames)
                {
                    foreach (var name in GeneralNames.GetInstance(X509ExtensionUtilities.FromExtensionValue(alternativeNames)).GetNames())
                    {
                        if (MatchedNameForms.Contains(name.TagNo))
                            names.Add(new NameConstraintMatching.SubjectName($"SAN {Label(name)}", name.TagNo, name, null, null));
                        else if (constrainedForms.Contains(name.TagNo))
                            return $"The certificate '{below.Subject}' carries a name of the form {NameConstraintMatching.TypeLabel(name.TagNo)}, "
                                + $"which CA '{ca.Subject}' constrains and which is not matched here.";
                    }
                }
                if (NameConstraintMatching.Violation(ca.Subject, matchedPermitted, matchedExcluded, names) is { } violation)
                    return $"The certificate '{below.Subject}' breaks a name constraint: {violation}";
            }
            return null;
        }

        private static string Label(GeneralName name)
            => name.TagNo == GeneralName.IPAddress && name.Name is Org.BouncyCastle.Asn1.Asn1OctetString octets && octets.GetOctets().Length is 4 or 16
                ? $"IP:{new System.Net.IPAddress(octets.GetOctets())}"
                : NameConstraintMatching.Describe(name);

        /// <summary>Why the path is not good for the usage the caller requires; null when it is, or none is required.</summary>
        private string? UsageFailure(IReadOnlyList<Node> path)
        {
            if (_requiredEku == null)
                return null;
            for (var i = 0; i < path.Count; i++)
            {
                var usages = path[i].Certificate.GetExtendedKeyUsage();
                if (usages == null)
                {
                    if (i == 0 && !_leafWithoutEkuIsUnrestricted)
                        return $"The certificate '{path[i].Subject}' has no extendedKeyUsage extension and the usage {_requiredEku} is required.";
                    continue;
                }
                if (usages.Any(u => u.Id == _requiredEku || u.Id == AnyExtendedKeyUsageOid))
                    continue;
                return i == 0
                    ? $"The certificate '{path[i].Subject}' is not for the required usage {_requiredEku} (extendedKeyUsage)."
                    : $"The CA certificate '{path[i].Subject}' restricts the certificates below it to usages that do not include {_requiredEku} (extendedKeyUsage).";
            }
            return null;
        }
    }
}
