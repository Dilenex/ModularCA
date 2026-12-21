using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Routing;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Every admin route that changes something asks for step-up MFA, or is named here with the
/// reason it does not. Step-up was added route by route, so a route added later, or a second
/// route to the same change, could be left without it: four routes that change a certificate's
/// access list were, beside two gated ones that do the same.
/// </summary>
public class StepUpGuardTests
{
    private const string Filter = "RequireStepUpAttribute";

    private const string ChangesNothing = "changes nothing: it validates, tests or reports";
    private const string RoutineIssuance = "routine issuance: left open when approving and rejecting were gated (owner, 2026-10-06)";

    /// <summary>Admin mutations that deliberately ask for no step-up, as Controller.Action → why.</summary>
    private static readonly Dictionary<string, string> DeliberatelyOpen = new(StringComparer.Ordinal)
    {
        ["AdminCertProfileController.ValidateInheritance"] = ChangesNothing,
        ["AdminRequestProfileController.ValidateInheritance"] = ChangesNothing,
        ["AdminCertSignRequestController.ParseCsr"] = ChangesNothing,
        ["AdminCertSignRequestController.ValidateAgainstProfile"] = ChangesNothing,
        ["AdminPolicyController.CheckPolicy"] = ChangesNothing,
        ["AdminWhitelistController.LockoutCheck"] = ChangesNothing,
        ["AdminPqcOnlyController.PreviewInstance"] = ChangesNothing,
        ["AdminPqcOnlyController.PreviewSpace"] = ChangesNothing,
        ["AdminComplianceController.ExportCsv"] = ChangesNothing,
        ["AdminComplianceController.GenerateReport"] = ChangesNothing,
        ["AdminLdapPublishersController.TestConnection"] = ChangesNothing,
        ["AdminNotificationController.SendTestEmail"] = "sends a test message to the configured address",
        ["AdminNotificationController.TestWebhook"] = "sends a test message to the configured webhook",

        ["AdminCertSignRequestController.Generate"] = "creates a request, which is no certificate until it is approved",
        ["AdminCertSignRequestController.UploadCsrRequest"] = "creates a request, which is no certificate until it is approved",
        ["AdminCertSignRequestController.Cancel"] = "withdraws a pending request (owner, 2026-10-06)",
        ["AdminIssuanceController.IssueCertificate"] = "follows through on an approval, which is gated (owner, 2026-10-06)",
        ["AdminIssuanceController.IssueWithServerKey"] = RoutineIssuance,
        ["AdminCertificateController.RenewCertificate"] = RoutineIssuance,
        ["AdminBulkReissueController.CreatePlan"] = "a dry run: it issues, revokes and notifies nothing, and the run of the plan asks for step-up",
        ["AdminBulkReissueController.Cancel"] = "stops a bulk reissue or discards its plan; it issues and revokes nothing and undoes nothing",

        ["AdminEnrollmentTokenController.RevokeToken"] = "takes an enrollment credential away",
        ["AdminCertificateController.AddCertificateTag"] = "a label on a certificate; trust is unchanged",
        ["AdminCertificateController.RemoveCertificateTag"] = "a label on a certificate; trust is unchanged",
        ["AdminCertificateController.DismissExpiryWarning"] = "silences an expiry warning; trust is unchanged",
        ["AdminCertificateController.RestoreExpiryWarning"] = "brings an expiry warning back; trust is unchanged",
        ["AdminCertificateController.ClearRenewalFlag"] = "accepts a review flag for a stated reason, as a compliance finding is accepted; trust is unchanged",
        ["AdminComplianceController.Accept"] = "accepts a compliance finding for a stated reason; the certificate and the health score are unchanged",
        ["AdminComplianceController.Reopen"] = "undoes an acceptance, so the finding counts as open again",
        ["AdminLdapController.SyncAll"] = "re-reads the directory; grants nothing the directory does not",
        ["AdminLdapController.SyncUser"] = "re-reads the directory; grants nothing the directory does not",
        ["AdminNotificationController.UpdatePreference"] = "who is told about an event",
        ["AdminQuotaController.UpdateQuota"] = "a group's issuance quota",
        ["AdminSshController.SetReviewBy"] = "moves an SSH CA key's advisory review date: a reminder that signs, refuses and revokes nothing (owner, 2026-10-08)",
    };

    /// <summary>Admin mutations with neither the step-up filter nor a step-up check in their body, as Controller.Action → route.</summary>
    private static SortedDictionary<string, string> UngatedMutations()
    {
        var found = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var controller in ApiAssembly.ControllerTypes())
        {
            var classAttributes = controller.GetCustomAttributes(true);
            var classRoute = classAttributes.OfType<RouteAttribute>().FirstOrDefault()?.Template ?? string.Empty;
            if (!classRoute.StartsWith("api/v1/admin", StringComparison.OrdinalIgnoreCase))
                continue;

            string? source = null;
            foreach (var action in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                var actionAttributes = action.GetCustomAttributes(true);
                var verbs = actionAttributes.OfType<HttpMethodAttribute>().Where(a => a is not HttpGetAttribute and not HttpHeadAttribute).ToList();
                if (verbs.Count == 0 || classAttributes.Concat(actionAttributes).OfType<IAllowAnonymous>().Any())
                    continue;
                if (actionAttributes.Any(a => a.GetType().Name == Filter))
                    continue;

                source ??= SourceOf(controller);
                if (BodyOf(source, action.Name).Contains("ValidateStepUpTokenAsync", StringComparison.Ordinal))
                    continue;

                found[$"{controller.Name}.{action.Name}"] = (classRoute + "/" + (verbs[0].Template ?? string.Empty)).TrimEnd('/');
            }
        }
        return found;
    }

    private static string SourceOf(Type controller)
    {
        var files = Directory.GetFiles(Path.Combine(RepoRoot(), "ModularCA.API", "Controllers"), controller.Name + ".cs", SearchOption.AllDirectories);
        Assert.True(files.Length == 1, $"{controller.Name}: expected one source file, found {files.Length}");
        return File.ReadAllText(files[0]);
    }

    /// <summary>The text of every overload of an action, each from its signature to the next action's verb attribute.</summary>
    private static string BodyOf(string source, string action)
    {
        var bodies = new List<string>();
        foreach (Match signature in Regex.Matches(source, @"public\s+[^\r\n(]*\b" + Regex.Escape(action) + @"\s*\("))
        {
            var next = Regex.Match(source[signature.Index..], @"^\s*\[Http\w+", RegexOptions.Multiline);
            bodies.Add(next.Success ? source.Substring(signature.Index, next.Index) : source[signature.Index..]);
        }
        Assert.True(bodies.Count > 0, $"No source found for action {action}");
        return string.Join("\n", bodies);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;

        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>
    /// Every route of the API as (verb, path): each controller route template combined with each
    /// action's verb template, as ASP.NET Core combines them (an action template that starts with
    /// <c>/</c> or <c>~/</c> stands alone).
    /// </summary>
    private static HashSet<(string Verb, string Path)> RouteTable()
    {
        var table = new HashSet<(string, string)>();
        foreach (var controller in ApiAssembly.ControllerTypes())
        {
            var classRoutes = controller.GetCustomAttributes<RouteAttribute>(true).Select(r => r.Template).DefaultIfEmpty(string.Empty).ToList();
            foreach (var action in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
                foreach (var verb in action.GetCustomAttributes<HttpMethodAttribute>(true))
                    foreach (var method in verb.HttpMethods)
                    {
                        var template = verb.Template ?? string.Empty;
                        if (template.StartsWith('/') || template.StartsWith("~/", StringComparison.Ordinal))
                            table.Add((method, "/" + template.TrimStart('~', '/')));
                        else
                            foreach (var classRoute in classRoutes)
                                table.Add((method, ("/" + classRoute + "/" + template).TrimEnd('/')));
                    }
        }
        return table;
    }

    /// <summary>
    /// The sentence every step-up refusal ends with names routes that exist, as POST: the
    /// refusals once named <c>/api/v1/auth/mfa/verify-stepup</c>, a prefix with no route. The
    /// sentence is one constant, and no other server text names a route under
    /// <c>/api/v1/auth/mfa/</c> that the route table does not hold.
    /// </summary>
    [Fact]
    public void The_step_up_refusal_names_routes_that_exist()
    {
        var table = RouteTable();
        var instruction = (string)ApiAssembly.TypeNamed("ModularCA.API.Filters.StepUpRefusal")
            .GetField("Instruction", BindingFlags.Public | BindingFlags.Static)!.GetRawConstantValue()!;
        var named = Regex.Matches(instruction, "/api/v1/[A-Za-z0-9/_-]*[A-Za-z0-9]").Select(m => m.Value).ToList();

        Assert.Equal(
            ["/api/v1/auth/mfa/verify-stepup/totp", "/api/v1/auth/mfa/verify-stepup/webauthn-options", "/api/v1/auth/mfa/verify-stepup/webauthn"],
            named);
        Assert.All(named, path => Assert.True(table.Contains(("POST", path)), $"POST {path} is not a route"));

        var unknown = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var file in Directory.GetFiles(Path.Combine(RepoRoot(), "ModularCA.API"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") || file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
                continue;
            foreach (var line in File.ReadLines(file).Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)))
                foreach (Match literal in Regex.Matches(line, "\"(?:[^\"\\\\]|\\\\.)*\""))
                    foreach (Match m in Regex.Matches(literal.Value, "/api/v1/auth/mfa/[A-Za-z0-9/_-]*[A-Za-z0-9]"))
                        if (!table.Any(r => r.Path == m.Value))
                            unknown.Add($"{Path.GetFileName(file)}: {m.Value}");
        }
        Assert.True(unknown.Count == 0, "Server text names routes under /api/v1/auth/mfa/ that do not exist:\n" + string.Join("\n", unknown));
    }

    [Fact]
    public void Every_admin_mutation_asks_for_step_up_or_says_why_not()
    {
        var ungated = UngatedMutations();

        var missing = ungated.Where(e => !DeliberatelyOpen.ContainsKey(e.Key)).Select(e => $"{e.Key}  ({e.Value})").ToList();
        Assert.True(missing.Count == 0,
            "Admin routes that change something with no step-up and no declared reason. Add [RequireStepUp], or name the route in DeliberatelyOpen:\n"
            + string.Join("\n", missing));

        var stale = DeliberatelyOpen.Keys.Where(k => !ungated.ContainsKey(k)).ToList();
        Assert.True(stale.Count == 0, "Listed as open, but gated or gone:\n" + string.Join("\n", stale));
    }
}
