using System.Text.RegularExpressions;
using Xunit;

namespace ModularCA.Tests.Architecture;

/// <summary>
/// PQC Only mode is enforced on the node where certificates are signed (<c>PqcOnlyGuard</c>). Most
/// certificates are signed through <c>CertificateIssuanceService.BuildSignedAsync</c>, but not all:
/// a root's self-signature, a CA certificate's renewal and a sign-in credential are signed by their
/// own code. This test reads the source tree and finds every place a signature factory is made,
/// through the signer (<c>SigningServiceSignatureFactory</c>) or with a key in hand
/// (<c>PrivateKeySignatureFactory</c>). Each sits in a method listed here: one that signs a
/// TBSCertificate and calls the guard before it signs (or is reached only from a method that
/// does), one that signs something other than a certificate, or bootstrap, listed with the reason
/// it is outside this slice. A new place fails the test until it is classified.
/// </summary>
public class PqcOnlyChokepointGuardTests
{
    /// <summary>What a signature made at a site is.</summary>
    private enum Signs
    {
        /// <summary>A TBSCertificate: the site must be guarded.</summary>
        Certificate,

        /// <summary>A request, a CRL, an OCSP answer, a timestamp or a protocol message.</summary>
        NotACertificate,

        /// <summary>A certificate the mode does not reach in this slice, with the reason.</summary>
        OutsideTheMode,
    }

    /// <summary>
    /// A method that makes a signature factory. For a certificate, <paramref name="GuardedInFile"/>
    /// and <paramref name="GuardedIn"/> name the method that calls the guard: the site itself, or
    /// the one method every call of the site comes from.
    /// </summary>
    private sealed record Site(string File, string Method, Signs Signs, string Reason, string? GuardedInFile = null, string? GuardedIn = null);

    private const string Issuance = "ModularCA.Core/Services/CertificateIssuanceService.cs";
    private const string Creation = "ModularCA.Core/Services/CaCreationService.cs";

    private static readonly Site[] Sites =
    [
        new("ModularCA.Core/Services/CertificateBuilderService.cs", "BuildCertificateAsync", Signs.Certificate,
            "every certificate the issuance pipeline signs: leaves, intermediates, infrastructure certificates, reissues",
            Issuance, "BuildSignedAsync"),
        new(Creation, "SelfSignRootAsync", Signs.Certificate,
            "a root's self-signed certificate; the guard runs before its key is generated",
            Creation, "CreateRootWithoutKeyRuleAsync"),
        new("ModularCA.Core/Services/CaCertificateRenewalService.cs", "IssueAsync", Signs.Certificate,
            "a CA's renewed or re-certified certificate (decision D5)",
            "ModularCA.Core/Services/CaCertificateRenewalService.cs", "IssueAsync"),
        new("ModularCA.Core/Services/CaRekeyService.cs", "SignRekeyCertificateAsync", Signs.Certificate,
            "the certificate over a CA's new key, signed by its parent (CA re-key)",
            "ModularCA.Core/Services/CaRekeyService.cs", "SignRekeyCertificateAsync"),
        new("ModularCA.Core/Services/CaRekeyService.cs", "SelfSignRootCertificateAsync", Signs.Certificate,
            "a re-keyed root's certificate over its new key, signed by that key",
            "ModularCA.Core/Services/CaRekeyService.cs", "SelfSignRootCertificateAsync"),
        new("ModularCA.Core/Services/CaRekeyService.cs", "SignLinkAsync", Signs.Certificate,
            "a root re-key's link certificate, signed by one of its keys over the other",
            "ModularCA.Core/Services/CaRekeyService.cs", "SignLinkAsync"),
        new("ModularCA.Core/Services/CaCrossCertificationService.cs", "SignCrossAsync", Signs.Certificate,
            "a cross-certificate, one root's key certified by another root of the instance",
            "ModularCA.Core/Services/CaCrossCertificationService.cs", "SignCrossAsync"),
        new("ModularCA.API/Controllers/v1/Auth/MtlsController.cs", "Enroll", Signs.Certificate,
            "a sign-in credential, whose RSA 2048 key the controller generates itself",
            "ModularCA.API/Controllers/v1/Auth/MtlsController.cs", "Enroll"),

        new(Creation, "CreateIntermediateAsync", Signs.NotACertificate,
            "the new CA's PKCS#10, signed with its pending key; the certificate is issued through BuildSignedAsync"),
        new(Creation, "IssueInfrastructureCertAsync", Signs.NotACertificate,
            "an OCSP, timestamp or CMP signer's PKCS#10; the certificate is issued through BuildSignedAsync"),
        new("ModularCA.Core/Services/CsrService.cs", "GenerateInfrastructureCsrAsync", Signs.NotACertificate,
            "a PKCS#10 over a key the node generated; the certificate is issued through BuildSignedAsync"),
        new("ModularCA.Shared/Signing/CertificationRequests.cs", "CreateSelfSigned", Signs.NotACertificate,
            "the helper that signs a PKCS#10 with its own key"),
        new("ModularCA.Core/Services/CrlService.cs", "GenerateCrlOnceAsync", Signs.NotACertificate,
            "a CRL, which a classical CA in a PQC Only scope keeps signing"),
        new("ModularCA.Core/Services/CrlService.cs", "GenerateDeltaCrlOnceAsync", Signs.NotACertificate,
            "a delta CRL, as for a CRL"),
        new("ModularCA.Core/Services/Ocsp/OcspResponderService.cs", "ProcessOcspRequestAsync", Signs.NotACertificate,
            "an OCSP answer, which a classical CA in a PQC Only scope keeps signing"),
        new("ModularCA.Core/Services/TimestampService.cs", "ProcessTimestampRequestAsync", Signs.NotACertificate,
            "a timestamp token, a signature and not a certificate"),
        new("ModularCA.Core/Services/Cmp/CmpService.cs", "BuildPkiMessage", Signs.NotACertificate,
            "a CMP message's protection"),

        new("ModularCA.Core/Implementations/BouncyCastleCertificateAuthority.cs", "CreateSelfSignedCACertificate", Signs.OutsideTheMode,
            "bootstrap's root; setup in PQC Only is slice 6 of the design"),
        new("ModularCA.Bootstrap/BootstrapCertCreator.cs", "SignTsaCertificate", Signs.OutsideTheMode,
            "bootstrap's timestamp signer, which follows the root's key; setup is slice 6"),
        new("ModularCA.Bootstrap/BootstrapCertCreator.cs", "SignOcspResponderCertificate", Signs.OutsideTheMode,
            "bootstrap's OCSP responder, which follows the root's key; setup is slice 6"),
        new("ModularCA.Bootstrap/BootstrapIssuingCa.cs", "SignCertificate", Signs.OutsideTheMode,
            "bootstrap's Issuing CA, signed by the root; setup refuses a classical key for it in PQC Only (PqcOnlySetup.EnsureIssuingCaKey)"),
    ];

    /// <summary>Where a signature factory is made.</summary>
    private static readonly Regex Factory = new(
        @"new\s+SigningServiceSignatureFactory\s*\(|new\s+PrivateKeySignatureFactory\s*\(|PrivateKeySignatureFactory\.ForKey\s*\(");

    /// <summary>A call of the PQC Only guard.</summary>
    private static readonly Regex GuardCall = new(@"(?:\b_?pqcOnly|PqcOnlyGuard\([^)]*\))\.Ensure\w+Async\(");

    /// <summary>
    /// A member declaration: access and other modifiers, a type, a name and an opening parenthesis.
    /// Only lines at a member's indentation count, so a local function inside a method does not.
    /// </summary>
    private static readonly Regex Declaration = new(
        @"^(?<indent>\s*)(?:(?:public|private|internal|protected|static|async|override|virtual|sealed|new|extern|unsafe)\s+)+[\w<>\[\]?,.() ]*?\s(?<name>\w+)\s*(?:<[^>()]*>)?\s*\(");

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>Every product source file, relative to the root with forward slashes, without build output and migrations.</summary>
    private static List<(string Relative, string[] Lines)> ProductSources()
    {
        var root = RepoRoot();
        var sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateDirectories(root, "ModularCA.*")
            .SelectMany(project => Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{sep}obj{sep}") && !file.Contains($"{sep}bin{sep}") && !file.Contains($"{sep}Migrations{sep}"))
            .Select(file => (Path.GetRelativePath(root, file).Replace('\\', '/'), File.ReadAllLines(file)))
            .OrderBy(f => f.Item1, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>The member declarations of a file, with their line numbers, at the file's member indentation.</summary>
    private static List<(int Line, string Name)> Members(string[] lines)
    {
        var fileScoped = lines.Any(l => Regex.IsMatch(l, @"^namespace\s+[\w.]+\s*;"));
        var indent = fileScoped ? 4 : 8;
        var members = new List<(int, string)>();
        for (var i = 0; i < lines.Length; i++)
        {
            var match = Declaration.Match(lines[i]);
            if (match.Success && match.Groups["indent"].Value.Replace("\t", "    ").Length == indent)
                members.Add((i, match.Groups["name"].Value));
        }
        return members;
    }

    /// <summary>The member a line belongs to: the last declaration at or above it.</summary>
    private static string? EnclosingMember(List<(int Line, string Name)> members, int line)
        => members.LastOrDefault(m => m.Line <= line).Name;

    /// <summary>The lines of a member, from its declaration to the next.</summary>
    private static (int Start, int End)? BodyOf(string[] lines, string member)
    {
        var members = Members(lines);
        var index = members.FindIndex(m => m.Name == member);
        if (index < 0)
            return null;
        var start = members[index].Line;
        var end = index + 1 < members.Count ? members[index + 1].Line : lines.Length;
        return (start, end);
    }

    private static bool IsComment(string line) => line.TrimStart().StartsWith("//", StringComparison.Ordinal);

    [Fact]
    public void Every_signature_factory_sits_in_a_classified_method()
    {
        var used = new HashSet<Site>();
        var findings = new List<string>();
        foreach (var (relative, lines) in ProductSources())
        {
            if (relative == "ModularCA.Shared/Signing/PrivateKeySignatureFactory.cs" || relative == "ModularCA.Shared/Signing/SigningServiceSignatureFactory.cs")
                continue;
            var members = Members(lines);
            for (var i = 0; i < lines.Length; i++)
            {
                if (IsComment(lines[i]) || !Factory.IsMatch(lines[i]))
                    continue;
                var member = EnclosingMember(members, i);
                var site = Sites.FirstOrDefault(s => s.File == relative && s.Method == member);
                if (site != null)
                    used.Add(site);
                else
                    findings.Add($"{relative}:{i + 1} (in {member ?? "no method"}): {lines[i].Trim()}");
            }
        }

        Assert.True(findings.Count == 0,
            "A signature factory is made in a method this test does not know. If it signs a TBSCertificate, call PqcOnlyGuard before "
            + "it signs and add it to Sites as a certificate; otherwise add it with what it signs:\n" + string.Join("\n", findings));
        var stale = Sites.Where(s => !used.Contains(s)).Select(s => $"{s.File}: {s.Method}").ToList();
        Assert.True(stale.Count == 0, "Sites lists methods that no longer make a signature factory; remove them:\n" + string.Join("\n", stale));
    }

    [Fact]
    public void Every_certificate_site_is_guarded_before_it_signs()
    {
        var sources = ProductSources().ToDictionary(s => s.Relative, s => s.Lines, StringComparer.Ordinal);
        foreach (var site in Sites.Where(s => s.Signs == Signs.Certificate))
        {
            Assert.True(sources.ContainsKey(site.GuardedInFile!), $"{site.GuardedInFile} is not a product source");
            var guardedLines = sources[site.GuardedInFile!];
            var body = BodyOf(guardedLines, site.GuardedIn!);
            Assert.True(body != null, $"{site.GuardedInFile} declares no {site.GuardedIn}");
            var (start, end) = body!.Value;

            var guard = Enumerable.Range(start, end - start).FirstOrDefault(i => !IsComment(guardedLines[i]) && GuardCall.IsMatch(guardedLines[i]), -1);
            Assert.True(guard >= 0, $"{site.GuardedInFile}: {site.GuardedIn} does not call PqcOnlyGuard ({site.Reason})");

            // What the guard must come before: the factory itself, or the call into the site.
            var signing = site.GuardedInFile == site.File && site.GuardedIn == site.Method
                ? new Regex(Factory.ToString())
                : new Regex($@"\b{Regex.Escape(site.Method)}\s*\(");
            var signs = Enumerable.Range(start + 1, end - start - 1).FirstOrDefault(i => !IsComment(guardedLines[i]) && signing.IsMatch(guardedLines[i]), -1);
            Assert.True(signs > guard, $"{site.GuardedInFile}: {site.GuardedIn} signs, or calls {site.Method}, before it calls PqcOnlyGuard");

            if (site.GuardedInFile == site.File && site.GuardedIn == site.Method)
                continue;
            // Every call of the site comes from the guarded method.
            var call = new Regex($@"\b{Regex.Escape(site.Method)}\s*\(");
            foreach (var (relative, lines) in sources)
            {
                var members = Members(lines);
                for (var i = 0; i < lines.Length; i++)
                {
                    if (IsComment(lines[i]) || lines[i].TrimStart().StartsWith("///", StringComparison.Ordinal) || !call.IsMatch(lines[i]))
                        continue;
                    var member = EnclosingMember(members, i);
                    var isDeclaration = members.Any(m => m.Line == i && m.Name == site.Method);
                    var isOwnOverload = relative == site.File && member == site.Method;
                    Assert.True(isDeclaration || isOwnOverload || (relative == site.GuardedInFile && member == site.GuardedIn),
                        $"{relative}:{i + 1} calls {site.Method} from {member}, which is not {site.GuardedIn}: a certificate would be signed past the guard");
                }
            }
        }
    }

    [Fact]
    public void Only_the_web_tls_paths_claim_the_web_tls_exemption()
    {
        // The exemption is named and passed, never inferred: these are the places that may name it.
        string[] allowed =
        [
            "ModularCA.Core/Services/PqcOnly/PqcOnlyGuard.cs",
            "ModularCA.Core/Services/CertificateIssuanceService.cs",
            "ModularCA.Shared/Interfaces/ICertificateIssuanceService.cs",
            "ModularCA.Core/Services/WebTlsProvisioningService.cs",
            "ModularCA.Core/Services/SchedulerJobs/TlsRenewalJob.cs",
            "ModularCA.API/Controllers/v1/Admin/AdminWebTlsController.cs",
        ];
        var claim = new Regex(@"IssueWebTlsCertificateAsync\s*\(|PqcOnlyExemption\.WebTls");
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (relative, lines) in ProductSources())
        {
            foreach (var line in lines.Where(l => !IsComment(l) && !l.TrimStart().StartsWith("///", StringComparison.Ordinal) && claim.IsMatch(l)))
            {
                Assert.True(allowed.Contains(relative), $"{relative} claims the Web TLS exemption: {line.Trim()}");
                found.Add(relative);
            }
        }
        Assert.Equal(allowed.Order(StringComparer.Ordinal), found.Order(StringComparer.Ordinal));
        var issuance = File.ReadAllText(Path.Combine(RepoRoot(), Issuance));
        Assert.Single(Regex.Matches(issuance, @"PqcOnlyExemption\.WebTls\)"));
    }

    [Fact]
    public void The_sources_and_the_members_are_actually_found()
    {
        var sources = ProductSources();
        Assert.True(sources.Count > 500, $"only {sources.Count} product source files were found");
        var byName = sources.ToDictionary(s => s.Relative, s => s.Lines, StringComparer.Ordinal);
        foreach (var site in Sites)
        {
            Assert.True(byName.ContainsKey(site.File), site.File);
            Assert.NotNull(BodyOf(byName[site.File], site.Method));
        }
        // A file-scoped and a block-scoped namespace are both read.
        Assert.NotNull(BodyOf(byName[Issuance], "BuildSignedAsync"));
        Assert.NotNull(BodyOf(byName[Creation], "CreateRootWithoutKeyRuleAsync"));
    }
}
