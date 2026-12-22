using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The API's OpenAPI document, generated with the host's own generator settings
/// (<c>ApiSwagger.Configure</c>) over every controller. The test project does not reference
/// Swashbuckle, so the generator is loaded beside the API assembly and driven by reflection.
/// </summary>
public class OpenApiDocumentTests
{
    private static readonly Lazy<JsonDocument> Document = new(Generate);

    /// <summary>
    /// Every path parameter of every operation is named in its path, which OpenAPI requires. The
    /// Kerberos realm controller serves a space route with <c>{spaceId}</c> and an instance route
    /// without it; both are documented, each with the parameters its path names.
    /// </summary>
    [Fact]
    public void Every_path_parameter_is_named_in_its_path_and_both_realm_routes_are_documented()
    {
        var paths = Document.Value.RootElement.GetProperty("paths");
        var unbound = new List<string>();
        foreach (var path in paths.EnumerateObject())
        {
            foreach (var operation in path.Value.EnumerateObject())
            {
                if (!operation.Value.TryGetProperty("parameters", out var parameters))
                    continue;
                foreach (var parameter in parameters.EnumerateArray())
                {
                    if (parameter.GetProperty("in").GetString() == "path"
                        && !path.Name.Contains("{" + parameter.GetProperty("name").GetString() + "}", StringComparison.OrdinalIgnoreCase))
                        unbound.Add($"{operation.Name.ToUpperInvariant()} {path.Name}: {parameter.GetProperty("name").GetString()}");
                }
            }
        }
        Assert.Empty(unbound);

        string[] PathParameters(string path, string method) =>
            paths.GetProperty(path).GetProperty(method).TryGetProperty("parameters", out var p)
                ? p.EnumerateArray().Where(x => x.GetProperty("in").GetString() == "path").Select(x => x.GetProperty("name").GetString()!).OrderBy(n => n).ToArray()
                : [];
        Assert.Equal(["spaceId"], PathParameters("/api/v1/admin/spaces/{spaceId}/kerberos-realms", "get"));
        Assert.Empty(PathParameters("/api/v1/admin/instance/kerberos-realms", "get"));
        Assert.Empty(PathParameters("/api/v1/admin/instance/kerberos-realms", "post"));
        Assert.Equal(["id", "spaceId"], PathParameters("/api/v1/admin/spaces/{spaceId}/kerberos-realms/{id}", "put"));
        Assert.Equal(["id"], PathParameters("/api/v1/admin/instance/kerberos-realms/{id}", "put"));
        Assert.Equal(["id", "kvno"], PathParameters("/api/v1/admin/instance/kerberos-realms/{id}/keys/{kvno}/retire", "post"));
    }

    /// <summary>
    /// The number of operations that declare no success (2xx) response shape: actions whose 200
    /// answers differ in shape between branches, empty 200 bodies, redirects, FIDO2 options sent
    /// through the library's own JSON, and the like. The documentation's API reference says so on
    /// each such card. It may only go down.
    /// </summary>
    private const int OperationsWithoutSuccessShapeBaseline = 53;

    /// <summary>
    /// A ratchet on response shapes: an action added without a declared success response shape
    /// fails this, and one that gains a shape asks for the baseline to be lowered. A declared 204
    /// counts as a shape (it has no body), as the documentation's generator counts it.
    /// </summary>
    [Fact]
    public void Operations_without_a_declared_success_response_shape_do_not_grow()
    {
        var count = 0;
        foreach (var path in Document.Value.RootElement.GetProperty("paths").EnumerateObject())
        {
            foreach (var operation in path.Value.EnumerateObject())
            {
                var declared = operation.Value.TryGetProperty("responses", out var responses)
                    && responses.EnumerateObject().Any(r => r.Name == "204" || (r.Name.StartsWith('2')
                        && r.Value.TryGetProperty("content", out var content)
                        && content.EnumerateObject().Any(c => c.Value.TryGetProperty("schema", out _))));
                if (!declared) count++;
            }
        }
        Assert.True(count <= OperationsWithoutSuccessShapeBaseline,
            $"{count} operations declare no success response shape, more than the baseline of {OperationsWithoutSuccessShapeBaseline}. " +
            "Declare the new action's response type ([ProducesResponseType] or ActionResult<T>).");
        Assert.True(count == OperationsWithoutSuccessShapeBaseline,
            $"Only {count} operations declare no success response shape now. Lower OperationsWithoutSuccessShapeBaseline to {count}.");
    }

    /// <summary>
    /// The audit actions answer each row as its entity serialized with the API's options, with
    /// the audit database's space column renamed (AdminAuditController.Present), and document
    /// that with records that copy the entity's fields. A field added to or removed from an
    /// entity fails here until its record follows, so the reference never shows a stale audit row.
    /// </summary>
    [Theory]
    [InlineData("AuditLogRecord", typeof(ModularCA.Shared.Entities.AuditLogEntity), "chainId")]
    [InlineData("AuditEstRecord", typeof(ModularCA.Shared.Entities.AuditEstEntity), "spaceId")]
    [InlineData("AuditScepRecord", typeof(ModularCA.Shared.Entities.AuditScepEntity), "spaceId")]
    [InlineData("AuditCmpRecord", typeof(ModularCA.Shared.Entities.AuditCmpEntity), "spaceId")]
    [InlineData("AuditAcmeRecord", typeof(ModularCA.Shared.Entities.AuditAcmeEntity), "spaceId")]
    [InlineData("AuditMsaeRecord", typeof(ModularCA.Shared.Entities.AuditMsaeEntity), "spaceId")]
    [InlineData("AuditNetworkRecord", typeof(ModularCA.Shared.Entities.AuditNetworkEntity), "spaceId")]
    public void An_audit_record_schema_names_every_field_its_entity_serializes(string schema, Type entity, string spaceKeyAs)
    {
        var expected = JsonSerializer.SerializeToNode(Activator.CreateInstance(entity), new JsonSerializerOptions(JsonSerializerDefaults.Web))!
            .AsObject()
            .Select(p => p.Key == "tenantId" ? spaceKeyAs : p.Key)
            .Order(StringComparer.Ordinal);
        var documented = Document.Value.RootElement.GetProperty("components").GetProperty("schemas")
            .GetProperty(schema).GetProperty("properties").EnumerateObject()
            .Select(p => p.Name)
            .Order(StringComparer.Ordinal);
        Assert.Equal(expected, documented);
    }

    /// <summary>
    /// The string fields of a success answer whose name says they hold a secret, each with why it
    /// may be there: masked (it reads <c>***</c> or <c>(env)</c>, never the value), issued once to
    /// the caller who asked for it, or a session or challenge token issued to the caller.
    /// </summary>
    private static readonly Dictionary<string, string> SecretNamedFieldsAnswered = new(StringComparer.Ordinal)
    {
        ["ConfigEmailView.password"] = "masked",
        ["ConfigEmailView.oAuth2AccessToken"] = "masked",
        ["ConfigEmailView.oAuth2ClientSecret"] = "masked",
        ["ConfigHttpsView.certificatePassword"] = "masked",
        ["ConfigJwtView.secret"] = "masked",
        ["ConfigLdapAuthView.bindPassword"] = "masked",
        ["ConfigWebhookEndpointView.secret"] = "masked",
        ["ConfigCertManagerView.apiKey"] = "masked",
        ["ConfigIntegrationApiView.apiKey"] = "masked",
        ["LdapPublisherDetail.password"] = "masked",
        ["LdapPublisherSummary.password"] = "masked",
        ["EnrollmentTokenListItem.token"] = "always null: only a hash is stored",
        ["EnrollmentTokenListItem.lastFourOfToken"] = "the last four characters of a CMP secret, to tell credentials apart",
        ["TotpSetupStarted.secret"] = "issued once: the enrolling account's own TOTP secret",
        ["KerberosRealmKeyAddedResult.password"] = "issued once: the generated service key password",
        ["AcmeEabKeyCreation.hmacKey"] = "issued once",
        ["EnrollmentTokenCmpSecretCreated.sharedSecret"] = "issued once",
        ["EnrollmentTokenCreated.token"] = "issued once",
        ["SetupResponse.adminPassword"] = "issued once, at setup",
        ["UserManagerPasswordReset.newPassword"] = "issued once: the reset password",
        ["LoginResponse.token"] = "session token issued to the caller",
        ["LoginResponse.refreshToken"] = "session token issued to the caller",
        ["StepUpTokenIssued.mfaToken"] = "step-up token issued to the caller",
        ["AuthCertLoginChallenge.mfaToken"] = "sign-in challenge issued to the caller",
        ["AccessBadgeSwitchResponse.token"] = "session token issued to the caller",
        ["CsrKemChallengeAnswer.token"] = "challenge issued to the caller",
        ["BackupRestorePreview.confirmationToken"] = "confirmation token issued to the caller",
        ["AcmeChallengeDto.token"] = "the public ACME challenge token (RFC 8555)",
    };

    /// <summary>
    /// No success answer declares a string field named like a secret (a password, a secret, an
    /// API or HMAC key, a private key, a PIN, a token, a connection string, encrypted key material)
    /// unless it is listed above with its reason. A config section, entity or settings class
    /// answered raw, with its secret in clear, fails here once its shape is declared; and a
    /// listed field that is no longer answered must leave the list.
    /// </summary>
    [Fact]
    public void A_success_answer_declares_no_secret_field_but_the_masked_and_issued_ones()
    {
        var root = Document.Value.RootElement;
        var schemas = root.GetProperty("components").GetProperty("schemas");
        var reached = new HashSet<string>(StringComparer.Ordinal);
        void Walk(JsonElement schema)
        {
            if (schema.ValueKind == JsonValueKind.Array) { foreach (var s in schema.EnumerateArray()) Walk(s); return; }
            if (schema.ValueKind != JsonValueKind.Object) return;
            if (schema.TryGetProperty("$ref", out var r))
            {
                var name = r.GetString()!["#/components/schemas/".Length..];
                if (reached.Add(name)) Walk(schemas.GetProperty(name));
                return;
            }
            foreach (var p in schema.EnumerateObject()) Walk(p.Value);
        }
        foreach (var path in root.GetProperty("paths").EnumerateObject())
            foreach (var operation in path.Value.EnumerateObject())
                if (operation.Value.ValueKind == JsonValueKind.Object && operation.Value.TryGetProperty("responses", out var responses))
                    foreach (var response in responses.EnumerateObject().Where(r => r.Name.StartsWith('2')))
                        Walk(response.Value);

        var secretName = new System.Text.RegularExpressions.Regex("(password|secret|apikey|hmac|privatekey|^pin$|pin$|token$|connectionstring|encrypted|keywrap)",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var found = new List<string>();
        foreach (var name in reached)
        {
            if (!schemas.GetProperty(name).TryGetProperty("properties", out var properties)) continue;
            foreach (var property in properties.EnumerateObject())
            {
                var isString = property.Value.TryGetProperty("type", out var t) && t.GetString() == "string"
                    && !(property.Value.TryGetProperty("format", out var f) && f.GetString() == "date-time");
                if (isString && secretName.IsMatch(property.Name) && !property.Name.EndsWith("Path", StringComparison.Ordinal) && !property.Name.EndsWith("Url", StringComparison.Ordinal))
                    found.Add($"{name}.{property.Name}");
            }
        }

        var unexplained = found.Where(f => !SecretNamedFieldsAnswered.ContainsKey(f)).Order(StringComparer.Ordinal).ToList();
        Assert.True(unexplained.Count == 0,
            "These success answers declare a field named like a secret. Mask it, leave it out, or list it with its reason:\n  " + string.Join("\n  ", unexplained));
        var stale = SecretNamedFieldsAnswered.Keys.Except(found).Order(StringComparer.Ordinal).ToList();
        Assert.True(stale.Count == 0, "No longer answered; remove from the list:\n  " + string.Join("\n  ", stale));
    }

    /// <summary>The access record (<c>x-modularca-access</c>) of one operation, as compact JSON.</summary>
    private static string Access(string path, string method) =>
        JsonSerializer.Serialize(Document.Value.RootElement.GetProperty("paths").GetProperty(path).GetProperty(method).GetProperty("x-modularca-access"));

    /// <summary>
    /// Every operation records who may call it. An anonymous controller is anonymous; an action
    /// with no policy is for any signed-in account; a class-level policy stacks with the action's
    /// own, each with the capability it demands; a capability checked after binding and a step-up
    /// attribute are named.
    /// </summary>
    [Fact]
    public void Every_operation_records_who_may_call_it()
    {
        foreach (var path in Document.Value.RootElement.GetProperty("paths").EnumerateObject())
            foreach (var operation in path.Value.EnumerateObject())
                Assert.True(operation.Value.TryGetProperty("x-modularca-access", out _), $"{operation.Name} {path.Name} has no access record");

        Assert.Equal("""{"access":"anonymous"}""", Access("/api/v1/public/info", "get"));
        Assert.Equal("""{"access":"signed-in"}""", Access("/api/v1/auth/logout", "post"));
        Assert.Equal(
            """{"access":"restricted","policies":[{"name":"SystemAuditor","capability":"audit.view","scope":"system"},{"name":"SystemOperator","capability":"ca.manage","scope":"system"}]}""",
            Access("/api/v1/admin/compliance/{id}/accept", "post"));
        Assert.Equal(
            """{"access":"restricted","capabilities":[{"capability":"ca.manage","on":"AnyCa"}],"stepUp":"create-eab-key"}""",
            Access("/api/v1/admin/acme/eab-keys", "post"));
    }

    /// <summary>
    /// The path prefixes where an action with a plain <c>[Authorize]</c> checks rights in its own
    /// code and must declare its rule with <c>[AccessRule]</c>; the docs generator holds the same
    /// list (<c>DECLARED_RULE_AREAS</c> in modularca.docsui/build/apiReference.mjs).
    /// </summary>
    private static readonly string[] DeclaredRuleAreas = ["/api/v1/admin/", "/api/v1/user/"];

    /// <summary>Every operation of the document with its path, method and access record.</summary>
    private static IEnumerable<(string Path, string Method, JsonElement Access)> Operations()
    {
        foreach (var path in Document.Value.RootElement.GetProperty("paths").EnumerateObject())
            foreach (var operation in path.Value.EnumerateObject())
                if (operation.Value.TryGetProperty("x-modularca-access", out var access))
                    yield return (path.Name, operation.Name.ToUpperInvariant(), access);
    }

    /// <summary>
    /// An admin or user action whose attributes demand only a sign-in declares who its code lets
    /// call it, so the API reference never shows "Any signed-in account" above remarks that say
    /// otherwise; and a rule is declared only where the attributes say no more than a sign-in.
    /// </summary>
    [Fact]
    public void An_action_that_checks_rights_in_its_own_code_declares_its_rule()
    {
        var undeclared = new List<string>();
        var misplaced = new List<string>();
        foreach (var (path, method, access) in Operations())
        {
            var signedIn = access.GetProperty("access").GetString() == "signed-in";
            var declared = access.TryGetProperty("rule", out _);
            if (signedIn && !declared && DeclaredRuleAreas.Any(path.StartsWith))
                undeclared.Add($"{method} {path}");
            if (declared && !signedIn)
                misplaced.Add($"{method} {path}");
        }
        Assert.True(undeclared.Count == 0, "Put [AccessRule] on: " + string.Join(", ", undeclared));
        Assert.True(misplaced.Count == 0, "A rule beside a policy or [AllowAnonymous]: " + string.Join(", ", misplaced));

        var defaults = JsonDocument.Parse(Access("/api/v1/admin/protocol-defaults/{protocol}", "put")).RootElement;
        Assert.Equal("signed-in", defaults.GetProperty("access").GetString());
        Assert.Equal("Depends on the scope", defaults.GetProperty("rule").GetProperty("badge").GetString());
        Assert.Contains("ca.manage", defaults.GetProperty("rule").GetProperty("text").GetString());
        Assert.False(JsonDocument.Parse(Access("/api/v1/me", "get")).RootElement.TryGetProperty("rule", out _));
    }

    /// <summary>
    /// A declared rule fits a card's badge (<c>AccessRuleAttribute.MaxBadgeLength</c>), is a
    /// sentence, and names only capabilities that exist, so a renamed
    /// capability cannot leave the reference naming the old one.
    /// </summary>
    [Fact]
    public void A_declared_rule_fits_its_badge_and_names_only_capabilities_that_exist()
    {
        var known = ModularCA.Shared.Authorization.Capabilities.All.ToHashSet(StringComparer.Ordinal);
        var maxBadge = (int)ApiAssembly.TypeNamed("ModularCA.API.Filters.AccessRuleAttribute").GetField("MaxBadgeLength")!.GetValue(null)!;
        foreach (var (path, method, access) in Operations())
        {
            if (!access.TryGetProperty("rule", out var rule))
                continue;
            var badge = rule.GetProperty("badge").GetString() ?? "";
            var text = rule.GetProperty("text").GetString() ?? "";
            Assert.True(badge.Length > 0 && badge.Length <= maxBadge, $"{method} {path}: the badge \"{badge}\" is empty or longer than {maxBadge} characters.");
            Assert.True(text.Length > 0 && char.IsUpper(text[0]) && text.EndsWith('.'), $"{method} {path}: the rule is not a sentence ending with a period.");
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(badge + " " + text, @"\b[a-z]+\.[a-z]+\b"))
                Assert.True(known.Contains(m.Value), $"{method} {path}: the rule names \"{m.Value}\", which is not a capability.");
        }
    }

    /// <summary>The document's version is the product's, from the repo-root VERSION file.</summary>
    [Fact]
    public void The_document_version_is_the_product_version()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "VERSION")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        Assert.Equal(File.ReadAllText(Path.Combine(dir!.FullName, "VERSION")).Trim(),
            Document.Value.RootElement.GetProperty("info").GetProperty("version").GetString());
    }

    private sealed class Outer<T>
    {
        public sealed class Inner { }
    }

    /// <summary>Calls <c>ApiSwagger.SchemaId</c>.</summary>
    private static string SchemaId(Type type) =>
        (string)ApiAssembly.TypeNamed("ModularCA.API.Startup.ApiSwagger")
            .GetMethod("SchemaId", BindingFlags.NonPublic | BindingFlags.Static)!
            .Invoke(null, [type])!;

    /// <summary>
    /// A type nested in a generic type is generic but its name has no arity suffix, and an array's
    /// name ends in brackets; both get the id Swashbuckle's default selector gives them.
    /// </summary>
    [Fact]
    public void A_schema_id_names_a_type_nested_in_a_generic_and_an_array_as_the_default_does()
    {
        Assert.Equal("Int32Inner", SchemaId(typeof(Outer<int>.Inner)));
        Assert.Equal("StringArray", SchemaId(typeof(string[])));
        Assert.Equal("StringArrayArray", SchemaId(typeof(string[][])));
        Assert.Equal("StringArrayList", SchemaId(typeof(List<string[]>)));
        Assert.Equal("StringInt32ArrayDictionary", SchemaId(typeof(Dictionary<string, int[]>)));
        Assert.Equal("Int32", SchemaId(typeof(int)));
    }

    private static JsonDocument Generate()
    {
        var api = ApiAssembly.Instance;
        var apiDir = Path.GetDirectoryName(api.Location)!;
        // MVC loads the API's dependencies by name while it scans the controllers; resolve them
        // beside the API, which is where the test project does not look.
        System.Runtime.Loader.AssemblyLoadContext.Default.Resolving += (context, name) =>
            File.Exists(Path.Combine(apiDir, name.Name + ".dll")) ? context.LoadFromAssemblyPath(Path.Combine(apiDir, name.Name + ".dll")) : null;
        Assembly Beside(string name) => Assembly.LoadFrom(Path.Combine(apiDir, name + ".dll"));
        var gen = Beside("Swashbuckle.AspNetCore.SwaggerGen");
        var swagger = Beside("Swashbuckle.AspNetCore.Swagger");
        var openApi = Beside("Microsoft.OpenApi");

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<Microsoft.AspNetCore.Hosting.IWebHostEnvironment>(new Host());
        services.AddControllers().AddApplicationPart(api);
        var optionsType = gen.GetType("Swashbuckle.AspNetCore.SwaggerGen.SwaggerGenOptions", throwOnError: true)!;
        var configure = Delegate.CreateDelegate(typeof(Action<>).MakeGenericType(optionsType),
            ApiAssembly.TypeNamed("ModularCA.API.Startup.ApiSwagger").GetMethod("Configure")!);
        gen.GetType("Microsoft.Extensions.DependencyInjection.SwaggerGenServiceCollectionExtensions", throwOnError: true)!
            .GetMethod("AddSwaggerGen", [typeof(IServiceCollection), configure.GetType()])!
            .Invoke(null, [services, configure]);

        using var provider = services.BuildServiceProvider();
        var providerType = swagger.GetType("Swashbuckle.AspNetCore.Swagger.ISwaggerProvider", throwOnError: true)!;
        var document = providerType.GetMethod("GetSwagger")!.Invoke(provider.GetRequiredService(providerType), ["v1", null, null])!;

        using var text = new StringWriter();
        var writer = Activator.CreateInstance(openApi.GetTypes().Single(t => t.Name == "OpenApiJsonWriter"), text)!;
        Method(document, "SerializeAsV3").Invoke(document, [writer]);
        var flush = Method(writer, "FlushAsync");
        ((Task)flush.Invoke(writer, flush.GetParameters().Select(_ => (object?)CancellationToken.None).ToArray())!).GetAwaiter().GetResult();
        return JsonDocument.Parse(text.ToString());
    }

    /// <summary>The first method named <paramref name="name"/> on the object's type or one of its interfaces.</summary>
    private static MethodInfo Method(object target, string name) =>
        target.GetType().GetInterfaces().Prepend(target.GetType())
            .SelectMany(t => t.GetMethods())
            .First(m => m.Name == name);

    private sealed class Host : Microsoft.AspNetCore.Hosting.IWebHostEnvironment
    {
        public string WebRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider WebRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
        public string ApplicationName { get; set; } = "ModularCA.API";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public string EnvironmentName { get; set; } = "Development";
    }
}
