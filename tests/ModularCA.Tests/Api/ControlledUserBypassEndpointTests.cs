using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Management;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Drives the real admin controllers (loaded from the API build output, as the other endpoint
/// tests do) to pin the controlled-user ceremony bypass fixes: account resets of a privileged
/// user, deleting a controlled group with members, changing a controlled capability on an
/// assigned role, and writing user-approval quorums without a ceremony.
/// </summary>
public sealed class ControlledUserBypassEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    // ---- plumbing ----------------------------------------------------------------------------

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class RecordingSpacePolicy : ISpacePolicyChangeService
    {
        public List<(Guid? SpaceId, bool UserQuorumIncluded, int? ProposedUserQuorum, IReadOnlyList<CaUserQuorumChange>? Cas)> Calls { get; } = new();

        public bool IsDowngrade(bool currentRequireKeyCeremony, int currentCeremonyRequiredApprovals,
            bool? proposedRequireKeyCeremony, int? proposedCeremonyRequiredApprovals) => false;

        public Task<Guid> InitiateChangeAsync(Guid? spaceId, bool? proposedRequireKeyCeremony, int? proposedCeremonyRequiredApprovals,
            Guid initiatorUserId, string initiatorUsername, bool userQuorumIncluded = false, int? proposedUserQuorum = null,
            IReadOnlyList<CaUserQuorumChange>? caUserQuorums = null, bool pqcOnlyOff = false)
        {
            Calls.Add((spaceId, userQuorumIncluded, proposedUserQuorum, caUserQuorums));
            return Task.FromResult(Guid.NewGuid());
        }

        public Task EnsureChangeApprovableAsync(Guid? spaceId, Guid initiatorUserId) => Task.CompletedTask;

        public Task<SpacePolicyChangeAppliedResult> ApplyApprovedChangeAsync(Guid ceremonyId) => throw new NotSupportedException();
    }

    private static IDistributedCache NewCache() => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private static string SeedStepUp(IDistributedCache cache, Guid actor, string op, Guid target)
    {
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{actor}:{op}:{target}", token);
        return token;
    }

    private static object New(string typeName, Guid actor, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
        };
        ModularCA.Auth.Authorization.SpaceFence.Store(http, ModularCA.Auth.Authorization.SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static async Task<IActionResult> Call(object controller, string method, params object?[] args)
        => await (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, args)!;

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    // ---- account administration --------------------------------------------------------------

    private static object UserManager(ControlledUserWorld w, Guid actor, IDistributedCache cache, object? updateValidator = null)
        => New(Ns + "Management.AdminUserManagerController", actor,
            w.Db, new ModularCA.Auth.Services.UserManagementService(w.Db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Services.UserManagementService>.Instance,
                new ModularCA.Shared.Models.Config.SystemConfig(), null!, new ControlledUserBypassGuardTests.AllowAllPasswords()),
            new CurrentUserStub(actor), new RecordingAuditService(), cache, new RecordingAlertService(),
            null, updateValidator, w.Controlled, GroupAuth(w));

    private static ModularCA.Auth.Authorization.CaGroupAuthorizationService GroupAuth(ControlledUserWorld w)
        => new(w.Db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.CaGroupAuthorizationService>.Instance);

    [Fact]
    public async Task A_system_admin_cannot_reset_a_supers_password_or_mfa()
    {
        var w = new ControlledUserWorld();
        var cache = NewCache();
        var controller = UserManager(w, w.SystemAdmin, cache);

        var pw = await Call(controller, "ResetUserPassword", w.Super, SeedStepUp(cache, w.SystemAdmin, StepUpOps.ResetPassword, w.Super));
        Assert.Equal(403, Status(pw));

        w.Db.TotpSecrets.Add(new TotpSecretEntity { UserId = w.Super, IsVerified = true });
        w.Db.SaveChanges();
        var mfa = await Call(controller, "ResetUserMfa", w.Super, SeedStepUp(cache, w.SystemAdmin, StepUpOps.ResetMfa, w.Super));
        Assert.Equal(403, Status(mfa));
        Assert.True(w.Db.TotpSecrets.Any(t => t.UserId == w.Super));
    }

    [Fact]
    public async Task A_super_may_reset_a_system_admins_mfa()
    {
        var w = new ControlledUserWorld();
        var cache = NewCache();
        var controller = UserManager(w, w.Super, cache);

        var mfa = await Call(controller, "ResetUserMfa", w.SystemAdmin, SeedStepUp(cache, w.Super, StepUpOps.ResetMfa, w.SystemAdmin));
        Assert.Equal(200, Status(mfa));
    }

    [Fact]
    public async Task A_system_admin_cannot_deactivate_a_super()
    {
        var w = new ControlledUserWorld();
        var cache = NewCache();
        var validator = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.UpdateUserRequestValidator"));
        var controller = UserManager(w, w.SystemAdmin, cache, validator);

        var result = await Call(controller, "UpdateUser", w.Super, new UpdateUserRequest { IsActive = false },
            SeedStepUp(cache, w.SystemAdmin, StepUpOps.UpdateUser, w.Super));
        Assert.Equal(403, Status(result));
        Assert.True(w.Db.Users.Single(u => u.Id == w.Super).IsActive);
    }

    [Fact]
    public async Task A_system_operator_or_auditor_cannot_reset_a_system_admins_password_or_mfa()
    {
        var w = new ControlledUserWorld();
        foreach (var actor in new[] { w.Operator, w.Auditor })
        {
            var cache = NewCache();
            var controller = UserManager(w, actor, cache);
            Assert.Equal(403, Status(await Call(controller, "ResetUserPassword", w.SystemAdmin, SeedStepUp(cache, actor, StepUpOps.ResetPassword, w.SystemAdmin))));
            Assert.Equal(403, Status(await Call(controller, "ResetUserMfa", w.SystemAdmin, SeedStepUp(cache, actor, StepUpOps.ResetMfa, w.SystemAdmin))));
        }
    }

    [Fact]
    public async Task A_ca_admin_cannot_reset_a_holder_of_system_manage_by_direct_grant()
    {
        var w = new ControlledUserWorld();
        var holder = w.User("granted");
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = holder, Capability = Capabilities.SystemManage });
        w.Db.SaveChanges();
        var cache = NewCache();

        var controller = UserManager(w, w.A1AdminUser, cache);
        Assert.Equal(403, Status(await Call(controller, "ResetUserPassword", holder, SeedStepUp(cache, w.A1AdminUser, StepUpOps.ResetPassword, holder))));
    }

    // ---- control characters ------------------------------------------------------------------

    private static (bool Valid, string Errors) Validate(string validatorName, object request)
    {
        var validator = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users." + validatorName))!;
        var result = validator.GetType().GetMethod("Validate", [request.GetType()])!.Invoke(validator, [request])!;
        var errors = (System.Collections.IEnumerable)result.GetType().GetProperty("Errors")!.GetValue(result)!;
        return ((bool)result.GetType().GetProperty("IsValid")!.GetValue(result)!,
            string.Join("; ", errors.Cast<object>().Select(e => e.GetType().GetProperty("ErrorMessage")!.GetValue(e))));
    }

    public static TheoryData<string, int> ControlCharacters()
    {
        var data = new TheoryData<string, int>();
        foreach (var field in new[] { "Username", "Email", "FirstName", "LastName", "DisplayName" })
            foreach (var code in new[] { 0x00, 0x09, 0x0A, 0x1F, 0x7F })
                data.Add(field, code);
        return data;
    }

    [Theory]
    [MemberData(nameof(ControlCharacters))]
    public void Every_name_field_refuses_a_control_character_on_create_and_update(string field, int code)
    {
        var value = field == "Email" ? $"bob{(char)code}@example.com" : $"bob{(char)code}x";

        var update = new UpdateUserRequest();
        typeof(UpdateUserRequest).GetProperty(field)!.SetValue(update, value);
        var (updateValid, updateErrors) = Validate("UpdateUserRequestValidator", update);
        Assert.False(updateValid);
        Assert.Contains("must not contain control characters", updateErrors);

        var create = NewUser("bob");
        create.FirstName = "Bob";
        create.LastName = "Smith";
        typeof(CreateUserRequest).GetProperty(field)!.SetValue(create, value);
        var (createValid, createErrors) = Validate("CreateUserRequestValidator", create);
        Assert.False(createValid);
        Assert.Contains("must not contain control characters", createErrors);
    }

    [Fact]
    public void Names_without_control_characters_still_pass()
    {
        var update = new UpdateUserRequest { Username = "bob.smith", Email = "bob@example.com", FirstName = "Zoë", LastName = "O'Neil-Smith", DisplayName = "Zoë O'Neil" };
        Assert.True(Validate("UpdateUserRequestValidator", update).Valid);
        var create = NewUser("bob");
        create.FirstName = "Zoë";
        create.LastName = "O'Neil";
        create.DisplayName = null;
        Assert.True(Validate("CreateUserRequestValidator", create).Valid);
    }

    [Fact]
    public async Task An_update_with_a_nul_in_a_name_is_refused_with_400_and_opens_no_ceremony()
    {
        var w = new ControlledUserWorld();
        var cache = NewCache();
        var validator = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.UpdateUserRequestValidator"));
        var controller = UserManager(w, w.Super, cache, validator);
        var ceremonies = w.Db.KeyCeremonies.Count();

        var result = await Call(controller, "UpdateUser", w.SystemAdmin, new UpdateUserRequest { FirstName = "Bob" + (char)0 },
            SeedStepUp(cache, w.Super, StepUpOps.UpdateUser, w.SystemAdmin));

        Assert.Equal(400, Status(result));
        Assert.Equal(ceremonies, w.Db.KeyCeremonies.Count());
        Assert.DoesNotContain((char)0, w.Db.Users.Single(u => u.Id == w.SystemAdmin).FirstName ?? "");
    }

    // ---- user creation -----------------------------------------------------------------------

    private static object Creator(ControlledUserWorld w, Guid actor, IDistributedCache cache)
    {
        var users = new ModularCA.Auth.Services.UserManagementService(w.Db, Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Services.UserManagementService>.Instance,
            new ModularCA.Shared.Models.Config.SystemConfig(), null!, new ControlledUserBypassGuardTests.AllowAllPasswords());
        var validator = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.CreateUserRequestValidator"));
        return New(Ns + "Management.AdminUserManagerController", actor,
            w.Db, users, new CurrentUserStub(actor), new RecordingAuditService(), cache, new RecordingAlertService(),
            validator, null, w.Controlled, GroupAuth(w));
    }

    private static string SeedCreateStepUp(IDistributedCache cache, Guid actor)
    {
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{actor}:{StepUpOps.CreateUser}", token);
        return token;
    }

    private static CreateUserRequest NewUser(string name, params Guid[] groups) => new()
    {
        Username = name, Email = $"{name}@example.com", Password = "Str0ng!Passw0rd", GroupIds = groups.ToList(),
    };

    [Fact]
    public async Task Creating_a_user_in_a_controlled_group_is_super_only()
    {
        var w = new ControlledUserWorld();
        var cache = NewCache();

        var asAdmin = Creator(w, w.SystemAdmin, cache);
        Assert.Equal(403, Status(await Call(asAdmin, "CreateUser", NewUser("puppet", w.A1Admin.Id), SeedCreateStepUp(cache, w.SystemAdmin))));
        Assert.False(w.Db.Users.Any(u => u.Username == "puppet"));

        Assert.Equal(200, Status(await Call(asAdmin, "CreateUser", NewUser("requester", w.A1Requester.Id), SeedCreateStepUp(cache, w.SystemAdmin))));

        var asSuper = Creator(w, w.Super, cache);
        Assert.Equal(200, Status(await Call(asSuper, "CreateUser", NewUser("newadmin", w.A1Admin.Id), SeedCreateStepUp(cache, w.Super))));
        var created = w.Db.Users.Single(u => u.Username == "newadmin").Id;
        Assert.True(w.Db.CaGroupMembers.Any(m => m.UserId == created && m.GroupId == w.A1Admin.Id));

        Assert.Equal(200, Status(await Call(asAdmin, "CreateUser", NewUser("nogroups"), SeedCreateStepUp(cache, w.SystemAdmin))));
        var bare = w.Db.Users.Single(u => u.Username == "nogroups").Id;
        Assert.False(w.Db.CaGroupMembers.Any(m => m.UserId == bare));
    }

    // ---- last-user guard ---------------------------------------------------------------------

    private static object Groups(ControlledUserWorld w, Guid actor)
        => New(Ns + "AdminGroupController", actor, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), NewCache(), null, w.Controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));

    [Fact]
    public async Task A_super_may_remove_the_only_system_admin_because_the_super_still_dominates()
    {
        var w = new ControlledUserWorld();

        Assert.Equal(200, Status(await Call(Groups(w, w.Super), "RemoveMember", w.SystemAdminGroup.Id, w.SystemAdmin)));
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == w.SystemAdminGroup.Id && m.UserId == w.SystemAdmin));
    }

    [Fact]
    public async Task A_lone_super_may_remove_the_only_space_admin()
    {
        var w = new ControlledUserWorld();
        var spaceAdmin = w.User("space-admin", w.SpaceAdminA);
        w.Db.Users.Single(u => u.Id == w.SystemAdmin).IsActive = false;
        w.Db.SaveChanges();

        Assert.Equal(200, Status(await Call(Groups(w, w.Super), "RemoveMember", w.SpaceAdminA.Id, spaceAdmin)));
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == w.SpaceAdminA.Id && m.UserId == spaceAdmin));
    }

    [Fact]
    public async Task A_group_holding_a_system_manage_role_is_controlled_for_deletion()
    {
        var w = new ControlledUserWorld();
        var custom = w.Group("custom-with-role", w.SpaceA, w.CaA1, "Requester");
        w.Db.SaveChanges();
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = w.Role(Capabilities.SystemManage).Id, GroupId = custom.Id });
        w.User("member", custom);

        Assert.Equal(403, Status(await Call(Groups(w, w.SystemAdmin), "Delete", custom.Id)));
        Assert.True(w.Db.CaGroups.Any(g => g.Id == custom.Id));
    }

    // ---- stored secrets and a changed server -------------------------------------------------

    private sealed class PlainProtector : ModularCA.Shared.Interfaces.ILdapSecretProtector
    {
        public string Protect(string? plaintext) => plaintext ?? string.Empty;
        public string Unprotect(string? stored) => stored ?? string.Empty;
    }

    [Fact]
    public async Task A_publisher_host_change_needs_the_password_re_entered()
    {
        var w = new ControlledUserWorld();
        var publisher = new LdapConfigurationEntity { Id = Guid.NewGuid(), Host = "ldap.example", Port = 636, UseSsl = true, Password = "stored", CertificateAuthorityId = w.CaA1 };
        w.Db.LdapConfigurations.Add(publisher);
        w.Db.SaveChanges();
        object Controller() => New(Ns + "AdminLdapPublishersController", w.SystemAdmin, w.Db, new CurrentUserStub(w.SystemAdmin),
            new RecordingAuditService(), new PlainProtector(), CreateLogger(ApiAssembly.TypeNamed(Ns + "AdminLdapPublishersController")));

        var redacted = Body(Ns + "UpdateLdapPublisherRequest", ("Host", "evil.example"), ("Password", "***"));
        Assert.Equal(400, Status(await Call(Controller(), "Update", w.CaA1, publisher.Id, redacted)));
        var portOnly = Body(Ns + "UpdateLdapPublisherRequest", ("Port", (int?)389));
        Assert.Equal(400, Status(await Call(Controller(), "Update", w.CaA1, publisher.Id, portOnly)));
        Assert.Equal("ldap.example", w.Db.LdapConfigurations.Single(c => c.Id == publisher.Id).Host);

        var withPassword = Body(Ns + "UpdateLdapPublisherRequest", ("Host", "new.example"), ("Password", "fresh"));
        Assert.Equal(200, Status(await Call(Controller(), "Update", w.CaA1, publisher.Id, withPassword)));
        Assert.Equal("new.example", w.Db.LdapConfigurations.Single(c => c.Id == publisher.Id).Host);
    }

    private static object CreateLogger(Type category)
        => Activator.CreateInstance(typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>).MakeGenericType(category))!;

    private static object Config(ControlledUserWorld w, Guid actor, ModularCA.Shared.Models.Config.SystemConfig config)
        => New(Ns + "AdminConfigController", actor, config, null, new RecordingAuditService(), new CurrentUserStub(actor), NewCache(),
            new RecordingAlertService(), null, null, null, null, null);

    [Fact]
    public async Task An_email_server_change_needs_the_stored_secret_re_entered()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Email.SmtpHost = "smtp.example";
        config.Email.SmtpPort = 587;
        config.Email.Password = "stored";
        config.Email.OAuth2TokenUrl = "https://login.example/token";
        config.Email.OAuth2ClientSecret = "secret";
        var controller = Config(w, w.SystemAdmin, config);

        var host = Body(Ns + "EmailConfigUpdateRequest", ("SmtpHost", "evil.example"), ("Password", "***"));
        Assert.Equal(400, Status(await Call(controller, "UpdateEmail", host)));
        var tokenUrl = Body(Ns + "EmailConfigUpdateRequest", ("OAuth2TokenUrl", "https://evil.example/token"));
        Assert.Equal(400, Status(await Call(controller, "UpdateEmail", tokenUrl)));
        Assert.Equal("smtp.example", config.Email.SmtpHost);
        Assert.Equal("https://login.example/token", config.Email.OAuth2TokenUrl);
    }

    /// <summary>
    /// The OAuth2 access token, and the client secret whose token goes to the SMTP server too, are
    /// guarded as the password is: a host change, a port change or TLS turned off keeping either is
    /// 400 naming it, and nothing changes; re-entering or removing each lets the change through.
    /// </summary>
    [Theory]
    [InlineData("OAuth2AccessToken", "OAuth2 access token")]
    [InlineData("OAuth2ClientSecret", "OAuth2 client secret")]
    public async Task An_email_server_change_needs_a_stored_oauth2_secret_re_entered(string secret, string words)
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Email.SmtpHost = "smtp.example";
        config.Email.SmtpPort = 587;
        config.Email.UseTls = true;
        config.Email.OAuth2TokenUrl = "https://login.example/token";
        typeof(ModularCA.Shared.Models.Config.EmailConfig).GetProperty(secret)!.SetValue(config.Email, "stored");
        var dir = Path.Combine(Path.GetTempPath(), $"mca-email-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        using var cleanup = new DirectoryCleanup(dir);
        var controller = WithServices(Config(w, w.SystemAdmin, config), MovedTo(new MovedSettingsStore(), Path.Combine(dir, "config.yaml"), config));

        foreach (var change in new[] { ("SmtpHost", (object)"evil.example"), ("SmtpPort", (object)2525), ("UseTls", (object)false) })
        {
            var kept = Body(Ns + "EmailConfigUpdateRequest", change, (secret, "***"));
            var refused = await Call(controller, "UpdateEmail", kept);
            Assert.Equal(400, Status(refused));
            Assert.Contains(words, System.Text.Json.JsonSerializer.Serialize(((Microsoft.AspNetCore.Mvc.ObjectResult)refused).Value));
            var leftOut = Body(Ns + "EmailConfigUpdateRequest", change);
            Assert.Equal(400, Status(await Call(controller, "UpdateEmail", leftOut)));
        }
        Assert.Equal(("smtp.example", 587, true), (config.Email.SmtpHost, config.Email.SmtpPort, config.Email.UseTls));

        var removed = Body(Ns + "EmailConfigUpdateRequest", ("SmtpHost", "other.example"), (secret, ""));
        Assert.Equal(200, Status(await Call(controller, "UpdateEmail", removed)));
        Assert.Equal("other.example", config.Email.SmtpHost);
        typeof(ModularCA.Shared.Models.Config.EmailConfig).GetProperty(secret)!.SetValue(config.Email, "stored");
        var reentered = Body(Ns + "EmailConfigUpdateRequest", ("SmtpHost", "new.example"), (secret, "fresh"));
        Assert.Equal(200, Status(await Call(controller, "UpdateEmail", reentered)));
        Assert.Equal(("new.example", "fresh"), (config.Email.SmtpHost, (string)typeof(ModularCA.Shared.Models.Config.EmailConfig).GetProperty(secret)!.GetValue(config.Email)!));
    }

    /// <summary>Deletes a test's folder when disposed.</summary>
    private sealed class DirectoryCleanup(string path) : IDisposable
    {
        public void Dispose()
        {
            try { Directory.Delete(path, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>
    /// The configuration controller on a host whose environment set the secrets at
    /// <paramref name="envPaths"/>, as <c>EnvVarConfigOverlay.Apply</c> records them.
    /// </summary>
    private static object ConfigWithEnvironment(ControlledUserWorld w, Guid actor, ModularCA.Shared.Models.Config.SystemConfig config, params string[] envPaths)
    {
        var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
        var sourced = (HashSet<string>)typeof(ModularCA.Shared.Utils.EnvVarConfigOverlay)
            .GetField("_envSourcedPaths", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(overlay)!;
        foreach (var path in envPaths)
            sourced.Add(path);
        return New(Ns + "AdminConfigController", actor, config, null, new RecordingAuditService(), new CurrentUserStub(actor), NewCache(),
            new RecordingAlertService(), null, overlay, null, null, null);
    }

    /// <summary>
    /// While an SMTP secret comes from the environment, the server's host, port, TLS and the OAuth2
    /// token URL are not changed from the console, even with the secret "re-entered": the
    /// environment's value would replace it at the next start and go to the new server. Other
    /// fields still save.
    /// </summary>
    [Theory]
    [InlineData("Password", "Email.Password", "password")]
    [InlineData("OAuth2AccessToken", "Email.OAuth2AccessToken", "OAuth2 access token")]
    [InlineData("OAuth2ClientSecret", "Email.OAuth2ClientSecret", "OAuth2 client secret")]
    public async Task An_email_secret_from_the_environment_pins_the_server(string secret, string path, string words)
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Email.SmtpHost = "smtp.example";
        config.Email.SmtpPort = 587;
        config.Email.UseTls = true;
        config.Email.OAuth2TokenUrl = "https://login.example/token";
        typeof(ModularCA.Shared.Models.Config.EmailConfig).GetProperty(secret)!.SetValue(config.Email, "from-environment");
        var dir = Path.Combine(Path.GetTempPath(), $"mca-email-env-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        using var cleanup = new DirectoryCleanup(dir);
        var controller = WithServices(ConfigWithEnvironment(w, w.SystemAdmin, config, path), MovedTo(new MovedSettingsStore(), Path.Combine(dir, "config.yaml"), config));

        foreach (var change in new[] { ("SmtpHost", (object)"evil.example"), ("SmtpPort", (object)2525), ("UseTls", (object)false), ("OAuth2TokenUrl", (object)"https://evil.example/token") })
        {
            var refused = await Call(controller, "UpdateEmail", Body(Ns + "EmailConfigUpdateRequest", change, (secret, "re-entered")));
            Assert.Equal(400, Status(refused));
            var text = System.Text.Json.JsonSerializer.Serialize(((ObjectResult)refused).Value);
            Assert.Contains("environment", text);
            Assert.Contains(words, text);
        }
        Assert.Equal(("smtp.example", 587, true, "https://login.example/token"),
            (config.Email.SmtpHost, config.Email.SmtpPort, config.Email.UseTls, config.Email.OAuth2TokenUrl));

        Assert.Equal(200, Status(await Call(controller, "UpdateEmail", Body(Ns + "EmailConfigUpdateRequest", ("FromName", "Certificates")))));
        Assert.Equal("Certificates", config.Email.FromName);
    }

    /// <summary>A host that differs only in case or surrounding spaces is the same server: no secret needs re-entering.</summary>
    [Fact]
    public async Task An_email_host_differing_only_in_case_or_spaces_is_not_a_change()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Email.SmtpHost = "smtp.example";
        config.Email.SmtpPort = 587;
        config.Email.Password = "stored";
        var dir = Path.Combine(Path.GetTempPath(), $"mca-email-host-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        using var cleanup = new DirectoryCleanup(dir);
        var controller = WithServices(Config(w, w.SystemAdmin, config), MovedTo(new MovedSettingsStore(), Path.Combine(dir, "config.yaml"), config));

        Assert.Equal(200, Status(await Call(controller, "UpdateEmail", Body(Ns + "EmailConfigUpdateRequest", ("SmtpHost", " SMTP.Example "), ("Password", "***")))));
        Assert.Equal("SMTP.Example", config.Email.SmtpHost);
        Assert.Equal("stored", config.Email.Password);
    }

    [Fact]
    public async Task Turning_email_tls_off_needs_the_stored_password_re_entered()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Email.SmtpHost = "smtp.example";
        config.Email.SmtpPort = 587;
        config.Email.UseTls = true;
        config.Email.Password = "stored";
        var controller = Config(w, w.SystemAdmin, config);

        var downgrade = Body(Ns + "EmailConfigUpdateRequest", ("SmtpHost", "smtp.example"), ("SmtpPort", 587), ("UseTls", false), ("Password", "***"));
        Assert.Equal(400, Status(await Call(controller, "UpdateEmail", downgrade)));
        Assert.True(config.Email.UseTls);
    }

    private static ModularCA.Shared.Models.Config.SystemConfig LdapConfig()
    {
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.LdapAuth.Enabled = true;
        config.LdapAuth.Host = "dc.example";
        config.LdapAuth.Port = 636;
        config.LdapAuth.UseSsl = true;
        config.LdapAuth.SearchBaseDn = "dc=example";
        config.LdapAuth.BindDn = "cn=svc,dc=example";
        config.LdapAuth.BindPassword = "stored";
        config.LdapAuth.GroupSearchBaseDn = "ou=groups,dc=example";
        return config;
    }

    /// <summary>
    /// The stored LDAP settings as the console PUTs them back (the bind password as its
    /// placeholder), with <paramref name="edits"/> applied.
    /// </summary>
    private static object LdapUpdate(ModularCA.Shared.Models.Config.SystemConfig config, params (string Name, object? Value)[] edits)
    {
        var c = config.LdapAuth;
        var fields = new Dictionary<string, object?>
        {
            ["Enabled"] = c.Enabled, ["Host"] = c.Host, ["Port"] = c.Port, ["UseSsl"] = c.UseSsl, ["SearchBaseDn"] = c.SearchBaseDn,
            ["SearchFilter"] = c.SearchFilter, ["BindDn"] = c.BindDn, ["BindPassword"] = "***", ["GroupSyncEnabled"] = c.GroupSyncEnabled,
            ["AutoProvisionUsers"] = c.AutoProvisionUsers, ["GroupSearchBaseDn"] = c.GroupSearchBaseDn, ["GroupSearchFilter"] = c.GroupSearchFilter,
            ["GroupMemberAttribute"] = c.GroupMemberAttribute, ["GroupToRoleMappings"] = c.GroupToRoleMappings,
        };
        foreach (var (name, value) in edits)
            fields[name] = value;
        return Body(Ns + "LdapAuthConfigUpdateRequest", fields.Select(f => (f.Key, f.Value)).ToArray());
    }

    /// <summary>An LDAP settings body bound from <paramref name="json"/> as the host binds it.</summary>
    private static object LdapJson(string json)
        => System.Text.Json.JsonSerializer.Deserialize(json, ApiAssembly.TypeNamed(Ns + "LdapAuthConfigUpdateRequest"),
            new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;

    /// <summary>
    /// An admin config controller for <paramref name="actor"/> whose saves go to a config.yaml
    /// in a directory of the test's own, which <paramref name="cleanup"/> deletes.
    /// </summary>
    private static object ConfigSaving(ControlledUserWorld w, Guid actor, ModularCA.Shared.Models.Config.SystemConfig config, out Action cleanup)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"mca-ldap-auth-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        cleanup = () => Directory.Delete(dir, recursive: true);
        var controller = Config(w, actor, config);
        ((ControllerBase)controller).HttpContext.RequestServices =
            SavingTo(Path.Combine(dir, "config.yaml"), config, new ModularCA.Shared.Utils.EnvVarConfigOverlay());
        return controller;
    }

    /// <summary>
    /// A deleted account retained for its history keeps its username. The directory still knowing
    /// that name does not bring the account back: a directory sign-in under it provisions nothing.
    /// </summary>
    [Fact]
    public async Task A_directory_sign_in_does_not_provision_a_deleted_accounts_name_again()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        config.LdapAuth.AutoProvisionUsers = true;
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        w.Db.Users.Add(new UserEntity { Username = "left-the-company", Email = "left@x", IsDeleted = true, IsActive = false });
        w.Db.SaveChanges();

        Assert.Null(await sync.AutoProvisionUserAsync("left-the-company", null));
        Assert.Equal(1, Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.IgnoreQueryFilters(w.Db.Users).Count(u => u.Username == "left-the-company"));
        Assert.NotNull(await sync.AutoProvisionUserAsync("a-newcomer", null));
    }

    [Fact]
    public async Task Ldap_auth_identity_settings_are_super_only_and_a_server_change_needs_the_bind_password()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        var identityEdits = new (string Name, object? Value)[]
        {
            ("Host", "evil.example"),
            ("Port", 389),
            ("UseSsl", false),
            ("BindDn", "cn=attacker,dc=evil"),
            ("BindPassword", "attacker-chosen"),
            ("SearchBaseDn", "dc=evil"),
            ("SearchFilter", "(uid={0})"),
            ("GroupSearchBaseDn", "ou=evil"),
            ("GroupSearchFilter", "(member={0})"),
            ("GroupMemberAttribute", "isMemberOf"),
            ("GroupToRoleMappings", "{}"),
        };
        foreach (var actor in new[] { w.Operator, w.SystemAdmin })
            foreach (var edit in identityEdits)
            {
                var refused = await Call(Config(w, actor, config), "UpdateLdapAuth", LdapUpdate(config, edit), sync, w.Controlled);
                Assert.Equal(403, Status(refused));
                Assert.Contains("system-super", JsonText(refused));
            }
        Assert.Equal("dc.example", config.LdapAuth.Host);
        Assert.Equal("cn=svc,dc=example", config.LdapAuth.BindDn);
        Assert.Equal("stored", config.LdapAuth.BindPassword);
        Assert.Equal("dc=example", config.LdapAuth.SearchBaseDn);
        Assert.Null(config.LdapAuth.GroupToRoleMappings);

        // A super may change the server, but the stored bind password is never sent to a new one.
        Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapUpdate(config, ("Host", "dc2.example")), sync, w.Controlled)));
        Assert.Equal("dc.example", config.LdapAuth.Host);
    }

    /// <summary>
    /// While the LDAP bind password comes from the environment, the directory server is not
    /// changed from the console, even with a bind password entered: the environment's would
    /// replace it at the next start and go to the new server.
    /// </summary>
    [Fact]
    public async Task An_ldap_bind_password_from_the_environment_pins_the_server()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        foreach (var edit in new[] { ("Host", (object?)"dc2.example"), ("Port", (object?)389), ("UseSsl", (object?)false) })
        {
            var refused = await Call(ConfigWithEnvironment(w, w.Super, config, "LdapAuth.BindPassword"), "UpdateLdapAuth",
                LdapUpdate(config, edit, ("BindPassword", "entered")), sync, w.Controlled);
            Assert.Equal(400, Status(refused));
            Assert.Contains("environment", JsonText(refused));
        }
        Assert.Equal(("dc.example", 636, true, "stored"), (config.LdapAuth.Host, config.LdapAuth.Port, config.LdapAuth.UseSsl, config.LdapAuth.BindPassword));
    }

    /// <summary>
    /// An LDAP host that differs only in case or surrounding spaces is the same server: it needs
    /// neither the bind password re-entered nor a system super, and is saved trimmed.
    /// </summary>
    [Fact]
    public async Task An_ldap_host_differing_only_in_case_or_spaces_is_not_a_change()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        var controller = ConfigSaving(w, w.SystemAdmin, config, out var cleanup);
        try
        {
            Assert.Equal(200, Status(await Call(controller, "UpdateLdapAuth", LdapUpdate(config, ("Host", " DC.Example ")), sync, w.Controlled)));
        }
        finally
        {
            cleanup();
        }
        Assert.Equal(("DC.Example", "stored"), (config.LdapAuth.Host, config.LdapAuth.BindPassword));
    }

    [Fact]
    public async Task A_non_super_may_turn_ldap_sign_in_off_but_not_on()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        var controller = ConfigSaving(w, w.SystemAdmin, config, out var cleanup);
        try
        {
            var off = await Call(controller, "UpdateLdapAuth", LdapUpdate(config, ("Enabled", false), ("GroupSyncEnabled", true)), sync, w.Controlled);
            Assert.Equal(200, Status(off));
            Assert.False(config.LdapAuth.Enabled);
            Assert.True(config.LdapAuth.GroupSyncEnabled);
        }
        finally
        {
            cleanup();
        }

        Assert.Equal(403, Status(await Call(Config(w, w.SystemAdmin, config), "UpdateLdapAuth", LdapUpdate(config, ("Enabled", true)), sync, w.Controlled)));
        Assert.False(config.LdapAuth.Enabled);
    }

    /// <summary>
    /// A save of the LDAP settings changes only what its body names. It used to reset every field
    /// left out to its default: a body that only switched group sync off also turned LDAP sign-in
    /// off, moved the port to 389 and put the default search filters back.
    /// </summary>
    [Fact]
    public async Task A_field_left_out_of_the_ldap_save_keeps_its_stored_value()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        config.LdapAuth.GroupSyncEnabled = true;
        config.LdapAuth.AutoProvisionUsers = true;
        config.LdapAuth.SearchFilter = "(uid={0})";
        config.LdapAuth.GroupSearchFilter = "(uniqueMember={0})";
        config.LdapAuth.GroupMemberAttribute = "isMemberOf";
        config.LdapAuth.GroupToRoleMappings = "{}";
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        var controller = ConfigSaving(w, w.Super, config, out var cleanup);
        try
        {
            var saved = await Call(controller, "UpdateLdapAuth", LdapJson("""{"groupSyncEnabled": false}"""), sync, w.Controlled);
            Assert.Equal(200, Status(saved));
            Assert.DoesNotContain("stored", JsonText(saved));
        }
        finally
        {
            cleanup();
        }

        var c = config.LdapAuth;
        Assert.False(c.GroupSyncEnabled);
        Assert.True(c.Enabled);
        Assert.Equal("dc.example", c.Host);
        Assert.Equal(636, c.Port);
        Assert.True(c.UseSsl);
        Assert.Equal("dc=example", c.SearchBaseDn);
        Assert.Equal("(uid={0})", c.SearchFilter);
        Assert.Equal("cn=svc,dc=example", c.BindDn);
        Assert.Equal("stored", c.BindPassword);
        Assert.True(c.AutoProvisionUsers);
        Assert.Equal("ou=groups,dc=example", c.GroupSearchBaseDn);
        Assert.Equal("(uniqueMember={0})", c.GroupSearchFilter);
        Assert.Equal("isMemberOf", c.GroupMemberAttribute);
        Assert.Equal("{}", c.GroupToRoleMappings);
    }

    /// <summary>
    /// A port outside 1 to 65535 is refused, and a save that fails leaves the running settings as
    /// they were instead of applying what was not stored.
    /// </summary>
    [Fact]
    public async Task A_refused_or_failed_ldap_save_changes_nothing()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson("""{"port": 0, "groupSyncEnabled": true}"""), sync, w.Controlled)));
        Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson("""{"port": 70000}"""), sync, w.Controlled)));
        Assert.Equal(636, config.LdapAuth.Port);
        Assert.False(config.LdapAuth.GroupSyncEnabled);

        // This controller has no settings services, so its save fails (500) after the change was applied.
        var failed = await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson("""{"groupSyncEnabled": true, "searchFilter": "(cn={0})"}"""), sync, w.Controlled);
        Assert.Equal(500, Status(failed));
        Assert.False(config.LdapAuth.GroupSyncEnabled);
        Assert.Equal("(&(objectClass=user)(sAMAccountName={0}))", config.LdapAuth.SearchFilter);
    }

    /// <summary>
    /// A settings store nothing may call. The settings have not been moved into a store in these
    /// tests, so a save writes the file only; the store is there because the endpoint asks the
    /// request's services for one before it saves through them.
    /// </summary>
    public class UnusedSettingsStore : DispatchProxy
    {
        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => throw new InvalidOperationException($"The settings store was called ({targetMethod?.Name}); the store is not in use here.");
    }

    /// <summary>
    /// The services a request carries for saving settings, with <c>config.yaml</c> at
    /// <paramref name="configPath"/>. Without them a settings endpoint fails and saves nothing;
    /// it used to save the whole configuration to <c>config/config.yaml</c> under the
    /// application directory, which for a test is the output directory every test shares.
    /// </summary>
    private static IServiceProvider SavingTo(string configPath, ModularCA.Shared.Models.Config.SystemConfig config, ModularCA.Shared.Utils.EnvVarConfigOverlay overlay)
        => new ServiceCollection()
            .AddSingleton(new ModularCA.Core.Services.Settings.SettingsPersistence(config, overlay, configPath))
            .AddSingleton(DispatchProxy.Create<ModularCA.Shared.Settings.ISettingsStore, UnusedSettingsStore>())
            .BuildServiceProvider();

    [Fact]
    public async Task Ldap_group_mapping_and_search_changes_are_super_only()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        // The two accepted changes below are saved. They go to a file of this test's own.
        var saved = Path.Combine(Path.GetTempPath(), $"mca-ldap-save-{Guid.NewGuid():N}");
        Directory.CreateDirectory(saved);
        var savedConfig = Path.Combine(saved, "config.yaml");
        var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
        var services = SavingTo(savedConfig, config, overlay);
        object Ldap(Guid actor)
        {
            var controller = New(Ns + "AdminLdapController", actor, sync, config, new RecordingAuditService(), new CurrentUserStub(actor));
            ((ControllerBase)controller).HttpContext.RequestServices = services;
            return controller;
        }
        try
        {
            await LdapGroupChangesAsync(w, config, Ldap);
            Assert.Contains("ou=people,dc=example", File.ReadAllText(savedConfig));
        }
        finally
        {
            Directory.Delete(saved, recursive: true);
        }
    }

    /// <summary>
    /// A request without the settings services fails with 500, the change is put back, and
    /// nothing is written to the directory every test shares, where the whole configuration used
    /// to go. Before the settings move to the store, a <c>config.yaml</c> that cannot be written
    /// is a failed save too: 500, and nothing changes.
    /// </summary>
    [Fact]
    public async Task An_ldap_change_fails_without_the_settings_services_and_with_a_file_it_cannot_write_before_the_move()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
        object Ldap() => New(Ns + "AdminLdapController", w.Super, sync, config, new RecordingAuditService(), new CurrentUserStub(w.Super));
        object Change() => Body(Ns + "UpdateGroupMappingsRequest", ("GroupSearchBaseDn", "ou=people,dc=example"));

        // The old fallback wrote here whenever config/ existed.
        Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "config"));
        var shared = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        var before = File.Exists(shared) ? File.ReadAllBytes(shared) : null;

        Assert.Equal(500, Status(await Call(Ldap(), "UpdateGroupMappings", Change(), w.Controlled)));
        Assert.Equal(before, File.Exists(shared) ? File.ReadAllBytes(shared) : null);
        Assert.Equal("ou=groups,dc=example", config.LdapAuth.GroupSearchBaseDn);

        // A file that cannot be written (its path is a directory), before the move.
        var unwritable = Path.Combine(Path.GetTempPath(), $"mca-ldap-unwritable-{Guid.NewGuid():N}");
        Directory.CreateDirectory(unwritable);
        try
        {
            var controller = Ldap();
            ((ControllerBase)controller).HttpContext.RequestServices = SavingTo(unwritable, config, overlay);
            Assert.Equal(500, Status(await Call(controller, "UpdateGroupMappings", Change(), w.Controlled)));
            Assert.Equal("ou=groups,dc=example", config.LdapAuth.GroupSearchBaseDn);
            Assert.Empty(Directory.GetFileSystemEntries(unwritable));
        }
        finally
        {
            Directory.Delete(unwritable, recursive: true);
        }
    }

    /// <summary>
    /// The group-mapping save checks everything before it changes anything. It used to switch
    /// group sync and auto-provisioning in the running settings first, so a save refused with 400
    /// for its search base, filter or mappings left them changed though nothing was stored.
    /// </summary>
    [Fact]
    public async Task A_refused_group_mapping_save_changes_nothing()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
        object Ldap() => New(Ns + "AdminLdapController", w.Super, sync, config, new RecordingAuditService(), new CurrentUserStub(w.Super));

        foreach (var (name, value) in new (string, object?)[]
                 {
                     ("GroupSearchBaseDn", "no-equals-sign"),
                     ("GroupSearchFilter", "(member=fixed)"),
                     ("GroupSearchFilter", "(member={0}"),
                     ("GroupToRoleMappings", "not json"),
                 })
        {
            var refused = await Call(Ldap(), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupSyncEnabled", (bool?)true), ("AutoProvisionUsers", (bool?)true), (name, value)), w.Controlled);
            Assert.Equal(400, Status(refused));
            Assert.False(config.LdapAuth.GroupSyncEnabled, name);
            Assert.False(config.LdapAuth.AutoProvisionUsers, name);
        }
        Assert.Equal("ou=groups,dc=example", config.LdapAuth.GroupSearchBaseDn);
        Assert.Equal("(&(objectClass=group)(member={0}))", config.LdapAuth.GroupSearchFilter);
        Assert.Null(config.LdapAuth.GroupToRoleMappings);
    }

    /// <summary>
    /// A settings store for these tests, after the settings have moved to the database: it keeps
    /// what is written, can refuse a write or fail to be read back after one, and lets a test hold
    /// a write part way with <see cref="OnWrite"/> (given the attempt's number, from 1, refused ones counted).
    /// </summary>
    private sealed class MovedSettingsStore : ModularCA.Shared.Settings.ISettingsStore
    {
        private readonly Dictionary<string, ModularCA.Shared.Settings.StoredSetting> _settings = new();
        public Dictionary<string, ModularCA.Shared.Settings.StoredSecret> Secrets { get; } = new();
        public List<string> WrittenKeys { get; } = new();
        public Action<ModularCA.Shared.Models.Config.SystemConfig>? OnApplySecrets { get; set; }
        public int Writes { get; private set; }
        public bool FailReadAfterWrite { get; set; }
        public Func<int, Task>? OnWrite { get; set; }
        private bool _justWritten;
        private int _attempts;

        public Task<ModularCA.Shared.Settings.SettingsSnapshot> LoadAsync(CancellationToken cancellationToken = default)
        {
            var justWritten = _justWritten;
            _justWritten = false;
            if (FailReadAfterWrite && justWritten)
                throw new InvalidOperationException("The settings store cannot be reached.");
            return Task.FromResult(new ModularCA.Shared.Settings.SettingsSnapshot(Writes,
                new Dictionary<string, ModularCA.Shared.Settings.StoredSetting>(_settings),
                new Dictionary<string, ModularCA.Shared.Settings.StoredSecret>(Secrets), DateTime.UtcNow));
        }

        public async Task<ModularCA.Shared.Settings.SettingsWriteResult> WriteAsync(ModularCA.Shared.Settings.SettingsChange change, CancellationToken cancellationToken = default)
        {
            _attempts++;
            if (OnWrite != null)
                await OnWrite(_attempts);
            Writes++;
            _justWritten = true;
            WrittenKeys.AddRange(change.Set.Keys);
            foreach (var (key, value) in change.Set)
            {
                if (ModularCA.Shared.Settings.SettingsCatalog.Find(key)?.Class == ModularCA.Shared.Settings.SettingClass.Secret)
                    Secrets[key] = new ModularCA.Shared.Settings.StoredSecret(key, ModularCA.Shared.Settings.SettingSecretKind.Wrapped, [1], 1, Writes, DateTime.UtcNow, "test", "Api");
                else
                    _settings[key] = new ModularCA.Shared.Settings.StoredSetting(key, value?.ToJsonString(), 1, Writes, DateTime.UtcNow, "test", "Api");
            }
            return new ModularCA.Shared.Settings.SettingsWriteResult(Writes, change.Set.Keys.ToList());
        }

        public Task<IReadOnlyList<string>> ApplySecretsAsync(ModularCA.Shared.Settings.SettingsSnapshot snapshot, ModularCA.Shared.Models.Config.SystemConfig config,
            CancellationToken cancellationToken = default, IReadOnlySet<string>? exceptKeys = null)
        {
            OnApplySecrets?.Invoke(config);
            return Task.FromResult<IReadOnlyList<string>>([]);
        }

        public Task MarkImportedAsync(string importedBy, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<ModularCA.Shared.Settings.SettingHistoryEntry>> HistoryAsync(string key, int limit = 50, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<ModularCA.Shared.Settings.SettingHistoryEntry>>([]);
    }

    /// <summary>The services of a request on a node whose settings are in <paramref name="store"/>, with config.yaml at <paramref name="configPath"/>.</summary>
    private static IServiceProvider MovedTo(MovedSettingsStore store, string configPath, ModularCA.Shared.Models.Config.SystemConfig config)
    {
        var persistence = new ModularCA.Core.Services.Settings.SettingsPersistence(config, new ModularCA.Shared.Utils.EnvVarConfigOverlay(), configPath);
        persistence.Use(new ModularCA.Shared.Settings.SettingsSnapshot(0, new Dictionary<string, ModularCA.Shared.Settings.StoredSetting>(),
            new Dictionary<string, ModularCA.Shared.Settings.StoredSecret>(), DateTime.UtcNow));
        return new ServiceCollection().AddSingleton(persistence).AddSingleton<ModularCA.Shared.Settings.ISettingsStore>(store).BuildServiceProvider();
    }

    private static object WithServices(object controller, IServiceProvider services)
    {
        ((ControllerBase)controller).HttpContext.RequestServices = services;
        return controller;
    }

    /// <summary>
    /// A change the settings store took stands though config.yaml cannot be written afterwards,
    /// or the store cannot be read back: it is saved. Both LDAP saves used to answer 500 and put
    /// the running settings back, so LDAP sign-in, switched off in the store, stayed on in the
    /// running instance, and every retry did the same.
    /// </summary>
    [Fact]
    public async Task A_change_the_store_took_stands_when_config_yaml_or_reading_back_fails()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        var unwritable = Path.Combine(Path.GetTempPath(), $"mca-ldap-moved-{Guid.NewGuid():N}");
        Directory.CreateDirectory(unwritable);
        try
        {
            var store = new MovedSettingsStore();
            var services = MovedTo(store, unwritable, config);
            object Ldap(Guid actor) => WithServices(New(Ns + "AdminLdapController", actor, sync, config, new RecordingAuditService(), new CurrentUserStub(actor)), services);

            Assert.Equal(200, Status(await Call(WithServices(Config(w, w.Super, config), services), "UpdateLdapAuth", LdapJson("""{"enabled": false}"""), sync, w.Controlled)));
            Assert.False(config.LdapAuth.Enabled);
            Assert.Equal(1, store.Writes);

            Assert.Equal(200, Status(await Call(Ldap(w.SystemAdmin), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupSyncEnabled", (bool?)true)), w.Controlled)));
            Assert.True(config.LdapAuth.GroupSyncEnabled);
            Assert.Equal(2, store.Writes);
            Assert.Empty(Directory.GetFileSystemEntries(unwritable));

            store.FailReadAfterWrite = true;
            Assert.Equal(200, Status(await Call(WithServices(Config(w, w.Super, config), services), "UpdateLdapAuth", LdapJson("""{"autoProvisionUsers": true}"""), sync, w.Controlled)));
            Assert.True(config.LdapAuth.AutoProvisionUsers);
            Assert.Equal(200, Status(await Call(Ldap(w.SystemAdmin), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupSyncEnabled", (bool?)false)), w.Controlled)));
            Assert.False(config.LdapAuth.GroupSyncEnabled);
        }
        finally
        {
            Directory.Delete(unwritable, recursive: true);
        }
    }

    /// <summary>
    /// Settings saves take turns, and a refused one puts back only what it changed. A second save
    /// waits while the first is being stored; when the store refuses the first, its change goes
    /// and a value another writer set meanwhile on another setting stays; then the second runs.
    /// </summary>
    [Fact]
    public async Task Two_settings_saves_take_turns_and_a_refused_one_puts_back_only_its_own_change()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        var dir = Path.Combine(Path.GetTempPath(), $"mca-ldap-turns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var store = new MovedSettingsStore
            {
                OnWrite = async n =>
                {
                    if (n != 1) return;
                    entered.SetResult();
                    await release.Task;
                    throw new ModularCA.Shared.Settings.SettingsRefusedException(ModularCA.Shared.Settings.SettingsRefusal.Busy, "Other changes got in first.");
                },
            };
            var services = MovedTo(store, Path.Combine(dir, "config.yaml"), config);

            var first = Call(WithServices(Config(w, w.Super, config), services), "UpdateLdapAuth", LdapJson("""{"groupSyncEnabled": true}"""), sync, w.Controlled);
            try
            {
                Assert.Same(entered.Task, await Task.WhenAny(entered.Task, first, Task.Delay(TimeSpan.FromSeconds(30))));
            }
            catch
            {
                release.TrySetResult();
                throw;
            }
            Assert.True(config.LdapAuth.GroupSyncEnabled);
            config.Email.FromName = "set meanwhile";

            var second = Call(WithServices(New(Ns + "AdminLdapController", w.SystemAdmin, sync, config, new RecordingAuditService(), new CurrentUserStub(w.SystemAdmin)), services),
                "UpdateGroupMappings", Body(Ns + "UpdateGroupMappingsRequest", ("AutoProvisionUsers", (bool?)true)), w.Controlled);
            bool waited;
            try
            {
                await Task.Delay(300);
                waited = !second.IsCompleted && !config.LdapAuth.AutoProvisionUsers;
            }
            finally
            {
                release.TrySetResult();
            }
            Assert.True(waited);
            Assert.Equal(409, Status(await first));
            Assert.Equal(200, Status(await second));
            Assert.False(config.LdapAuth.GroupSyncEnabled);
            Assert.True(config.LdapAuth.AutoProvisionUsers);
            Assert.Equal("set meanwhile", config.Email.FromName);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>
    /// A settings save outside LDAP follows the same rule: a save the store refuses puts back what
    /// the action changed (here the metrics path).
    /// </summary>
    [Fact]
    public async Task A_refused_settings_save_puts_back_what_the_action_changed()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var dir = Path.Combine(Path.GetTempPath(), $"mca-settings-refused-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var store = new MovedSettingsStore { OnWrite = _ => throw new ModularCA.Shared.Settings.SettingsRefusedException(ModularCA.Shared.Settings.SettingsRefusal.UnknownKey, "Refused.") };
            var body = new ModularCA.Shared.Models.Config.MetricsConfig { Path = "/elsewhere" };
            var refused = await Call(WithServices(Config(w, w.SystemAdmin, config), MovedTo(store, Path.Combine(dir, "config.yaml"), config)), "UpdateMetrics", body);
            Assert.Equal(400, Status(refused));
            Assert.Equal("/metrics", config.Metrics.Path);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>
    /// The bind password: anything but the placeholder counts as changing it, so a non-super gets
    /// 403 whether or not the guess matches the stored one; a placeholder that does not stand for
    /// the stored password cannot be set as one (400); and a super who changes the server with the
    /// password left out is asked for it (400), whichever field says so.
    /// </summary>
    [Fact]
    public async Task The_bind_password_answers_alike_for_a_right_and_a_wrong_guess_and_is_not_a_placeholder()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        foreach (var guess in new[] { "stored", "wrong" })
            Assert.Equal(403, Status(await Call(Config(w, w.SystemAdmin, config), "UpdateLdapAuth", LdapJson($$"""{"bindPassword": "{{guess}}"}"""), sync, w.Controlled)));

        Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson("""{"bindPassword": "(env)"}"""), sync, w.Controlled)));
        foreach (var partial in new[] { """{"host": "dc2.example"}""", """{"useSsl": false}""", """{"port": 389}""" })
            Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson(partial), sync, w.Controlled)));
        Assert.Equal("dc.example", config.LdapAuth.Host);
        Assert.True(config.LdapAuth.UseSsl);
        Assert.Equal(636, config.LdapAuth.Port);
        Assert.Equal("stored", config.LdapAuth.BindPassword);

        config.LdapAuth.BindPassword = null;
        foreach (var placeholder in new[] { "***", "(env)" })
            Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapJson($$"""{"bindPassword": "{{placeholder}}"}"""), sync, w.Controlled)));
        Assert.Null(config.LdapAuth.BindPassword);
    }

    /// <summary>A config controller with a log level switch, auditing to <paramref name="audit"/>.</summary>
    private static object ConfigWithLevel(Guid actor, ModularCA.Shared.Models.Config.SystemConfig config, Serilog.Core.LoggingLevelSwitch level, RecordingAuditService audit)
        => New(Ns + "AdminConfigController", actor, config, null, audit, new CurrentUserStub(actor), NewCache(),
            new RecordingAlertService(), level, null, null, null, null);

    private static string NoSuchDirectory() => Path.Combine(Path.GetTempPath(), $"mca-no-such-dir-{Guid.NewGuid():N}", "config.yaml");

    private static object PropertyOf(object value, string name) => value.GetType().GetProperty(name)!.GetValue(value)!;

    /// <summary>
    /// After the move, a request that changes an instance-wide setting and a setting this host
    /// keeps in config.yaml, when the file cannot be written: the instance-wide one is stored and
    /// stands (the log level applies), the host-local one is put back, the answer is 500 naming
    /// it, and one failed audit record names both.
    /// </summary>
    [Fact]
    public async Task A_host_local_setting_that_config_yaml_cannot_take_is_not_saved()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var store = new MovedSettingsStore();
        var audit = new RecordingAuditService();
        var level = new Serilog.Core.LoggingLevelSwitch(Serilog.Events.LogEventLevel.Information);
        var controller = WithServices(ConfigWithLevel(w.SystemAdmin, config, level, audit), MovedTo(store, NoSuchDirectory(), config));

        var result = await Call(controller, "UpdateLogging", new ModularCA.Shared.Models.Config.LoggingUpdateRequest { MinLevel = "Debug", VerboseErrors = true });

        Assert.Equal(500, Status(result));
        Assert.Contains("Logging.VerboseErrors", JsonText(result));
        Assert.Contains("config.yaml on this host could not be written", JsonText(result));
        Assert.False(config.Logging.VerboseErrors);
        Assert.Equal("Debug", config.Logging.MinLevel);
        Assert.Equal(1, store.Writes);
        Assert.Equal(Serilog.Events.LogEventLevel.Debug, level.MinimumLevel);
        var failed = Assert.Single(audit.Failed);
        Assert.Equal(AuditActionType.ConfigUpdated, failed.Action);
        Assert.Equal(new[] { "Logging.VerboseErrors" }, (IEnumerable<string>)PropertyOf(failed.Details!, "NotSaved"));
        Assert.Equal(new[] { "Logging.MinLevel" }, (IEnumerable<string>)PropertyOf(failed.Details!, "Saved"));
        Assert.Single(audit.Entries);
    }

    /// <summary>
    /// When the store took a change and cannot be read back, config.yaml is still written, so a
    /// host-local setting of the same request is saved; before the move, a config.yaml that cannot
    /// be written fails the save and changes nothing.
    /// </summary>
    [Fact]
    public async Task The_file_is_written_after_a_failed_read_back_and_an_unwritable_file_before_the_move_changes_nothing()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var dir = Path.Combine(Path.GetTempPath(), $"mca-read-back-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "config.yaml");
            var store = new MovedSettingsStore { FailReadAfterWrite = true };
            var level = new Serilog.Core.LoggingLevelSwitch();
            var saved = await Call(WithServices(ConfigWithLevel(w.SystemAdmin, config, level, new RecordingAuditService()), MovedTo(store, path, config)),
                "UpdateLogging", new ModularCA.Shared.Models.Config.LoggingUpdateRequest { MinLevel = "Warning", VerboseErrors = true });
            Assert.Equal(200, Status(saved));
            Assert.Equal(1, store.Writes);
            Assert.True(config.Logging.VerboseErrors);
            Assert.Matches("(?i)verbose_?errors:\\s*true", File.ReadAllText(path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }

        var before = new ModularCA.Shared.Models.Config.SystemConfig();
        var refused = await Call(WithServices(ConfigWithLevel(w.SystemAdmin, before, new Serilog.Core.LoggingLevelSwitch(), new RecordingAuditService()),
            ModularCA.Tests.TestUtils.SettingsSaving.Unwritable(before)), "UpdateLogging", new ModularCA.Shared.Models.Config.LoggingUpdateRequest { VerboseErrors = true, MinLevel = "Error" });
        Assert.Equal(500, Status(refused));
        Assert.False(before.Logging.VerboseErrors);
        Assert.Equal("Information", before.Logging.MinLevel);
    }

    /// <summary>A refused save leaves the log level as it was: the level switch is set only once the level is saved.</summary>
    [Fact]
    public async Task A_refused_logging_save_leaves_the_log_level_alone()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var dir = Path.Combine(Path.GetTempPath(), $"mca-level-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var store = new MovedSettingsStore { OnWrite = _ => throw new ModularCA.Shared.Settings.SettingsRefusedException(ModularCA.Shared.Settings.SettingsRefusal.UnknownKey, "Refused.") };
            var level = new Serilog.Core.LoggingLevelSwitch(Serilog.Events.LogEventLevel.Information);
            var refused = await Call(WithServices(ConfigWithLevel(w.SystemAdmin, config, level, new RecordingAuditService()), MovedTo(store, Path.Combine(dir, "config.yaml"), config)),
                "UpdateLogging", new ModularCA.Shared.Models.Config.LoggingUpdateRequest { MinLevel = "Debug" });
            Assert.Equal(400, Status(refused));
            Assert.Equal("Information", config.Logging.MinLevel);
            Assert.Equal(Serilog.Events.LogEventLevel.Information, level.MinimumLevel);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>
    /// Secrets read from the store onto the running configuration wait for a settings change in
    /// progress, so a change that then ends without a save puts back only what it changed and the
    /// secrets stay as read; before, a change begun earlier blanked them when it put itself back.
    /// </summary>
    [Fact]
    public async Task Secrets_read_from_the_store_wait_for_a_settings_change_and_survive_its_end()
    {
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var key = ModularCA.Shared.Settings.SettingsCatalog.Definitions.Single(d => d.Path == "LdapAuth.BindPassword").Key;
        var store = new MovedSettingsStore { OnApplySecrets = c => c.LdapAuth.BindPassword = "from-the-store" };
        store.Secrets[key] = new ModularCA.Shared.Settings.StoredSecret(key, ModularCA.Shared.Settings.SettingSecretKind.Wrapped, [1, 2, 3], 1, 1, DateTime.UtcNow, "test", "Api");
        var services = MovedTo(store, NoSuchDirectory(), config);
        var persistence = services.GetRequiredService<ModularCA.Core.Services.Settings.SettingsPersistence>();
        var http = new DefaultHttpContext { RequestServices = services };
        var begin = ApiAssembly.TypeNamed(Ns + "ConfigSave").GetMethod("BeginAsync", BindingFlags.Public | BindingFlags.Static)!;
        var beginning = (Task)begin.Invoke(null, [http, config, new CurrentUserStub(Guid.NewGuid()), null])!;
        await beginning;
        var change = (IAsyncDisposable)beginning.GetType().GetProperty("Result")!.GetValue(beginning)!;

        config.LdapAuth.Host = "changed-by-the-request";
        var secrets = ModularCA.Core.Services.Settings.SettingsRuntime.CompleteSecretsAsync(store, config, persistence,
            new HashSet<string>(), mayMove: false, new HashSet<string>());
        await Task.Delay(200);
        Assert.False(secrets.IsCompleted);
        Assert.Null(config.LdapAuth.BindPassword);

        await change.DisposeAsync();
        await secrets;
        Assert.Equal("from-the-store", config.LdapAuth.BindPassword);
        Assert.Equal(string.Empty, config.LdapAuth.Host);
    }

    /// <summary>
    /// A secret stored by a save whose store cannot be read back stays out of config.yaml, there
    /// and in a later file write, and is not stored again by the next save as a new change.
    /// </summary>
    [Fact]
    public async Task A_secret_stored_before_a_failed_read_back_never_reaches_config_yaml()
    {
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var dir = Path.Combine(Path.GetTempPath(), $"mca-secret-read-back-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "config.yaml");
            var store = new MovedSettingsStore { FailReadAfterWrite = true };
            var environment = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
            var persistence = new ModularCA.Core.Services.Settings.SettingsPersistence(config, environment, path);
            persistence.Use(new ModularCA.Shared.Settings.SettingsSnapshot(0, new Dictionary<string, ModularCA.Shared.Settings.StoredSetting>(),
                    new Dictionary<string, ModularCA.Shared.Settings.StoredSecret>(), DateTime.UtcNow),
                ModularCA.Core.Services.Settings.SettingsRuntime.SecretBaseline(config, environment.EnvSourcedPaths));
            var actor = new ModularCA.Shared.Settings.SettingsActor(null, "test");

            config.LdapAuth.BindPassword = "first-stored-secret";
            var unfinished = await Assert.ThrowsAsync<ModularCA.Shared.Settings.SettingsSaveUnfinishedException>(() => persistence.SaveAsync(store, actor));
            Assert.False(unfinished.FileNotWritten);
            var key = ModularCA.Shared.Settings.SettingsCatalog.Definitions.Single(d => d.Path == "LdapAuth.BindPassword").Key;
            Assert.Contains(key, store.WrittenKeys);
            Assert.DoesNotContain("first-stored-secret", File.ReadAllText(path));

            config.Logging.VerboseErrors = true;
            persistence.WriteFile();
            Assert.DoesNotContain("first-stored-secret", File.ReadAllText(path));

            store.FailReadAfterWrite = false;
            store.WrittenKeys.Clear();
            config.Logging.MinLevel = "Debug";
            await persistence.SaveAsync(store, actor);
            Assert.DoesNotContain(key, store.WrittenKeys);
            Assert.DoesNotContain("first-stored-secret", File.ReadAllText(path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>A settings save that cannot have the gate for 15 seconds answers 409 and changes nothing.</summary>
    [Fact]
    [Trait(TestTier.Name, TestTier.Slow)]
    public async Task A_settings_save_that_waits_too_long_for_another_answers_409()
    {
        var w = new ControlledUserWorld();
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        var services = ModularCA.Tests.TestUtils.SettingsSaving.Writable(config);
        var persistence = services.GetRequiredService<ModularCA.Core.Services.Settings.SettingsPersistence>();
        await using (await persistence.HoldAsync(null))
        {
            var busy = await Call(WithServices(ConfigWithLevel(w.SystemAdmin, config, new Serilog.Core.LoggingLevelSwitch(), new RecordingAuditService()), services),
                "UpdateLogging", new ModularCA.Shared.Models.Config.LoggingUpdateRequest { VerboseErrors = true });
            Assert.Equal(409, Status(busy));
            Assert.Contains("Another settings save is in progress", JsonText(busy));
        }
        Assert.False(config.Logging.VerboseErrors);
    }

    private static async Task LdapGroupChangesAsync(ControlledUserWorld w, ModularCA.Shared.Models.Config.SystemConfig config, Func<Guid, object> Ldap)
    {
        foreach (var actor in new[] { w.Operator, w.SystemAdmin })
        {
            Assert.Equal(403, Status(await Call(Ldap(actor), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupToRoleMappings", "{}")), w.Controlled)));
            Assert.Equal(403, Status(await Call(Ldap(actor), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupSearchBaseDn", "ou=evil,dc=example")), w.Controlled)));
            Assert.Equal(403, Status(await Call(Ldap(actor), "UpdateGroupMappings",
                Body(Ns + "UpdateGroupMappingsRequest", ("GroupSearchFilter", "(member={0})")), w.Controlled)));
        }
        Assert.Null(config.LdapAuth.GroupToRoleMappings);
        Assert.Equal("ou=groups,dc=example", config.LdapAuth.GroupSearchBaseDn);

        Assert.Equal(200, Status(await Call(Ldap(w.SystemAdmin), "UpdateGroupMappings",
            Body(Ns + "UpdateGroupMappingsRequest", ("GroupSyncEnabled", (bool?)true), ("AutoProvisionUsers", (bool?)true)), w.Controlled)));
        Assert.True(config.LdapAuth.GroupSyncEnabled);
        Assert.Equal(200, Status(await Call(Ldap(w.Super), "UpdateGroupMappings",
            Body(Ns + "UpdateGroupMappingsRequest", ("GroupSearchBaseDn", "ou=people,dc=example")), w.Controlled)));
        Assert.Equal("ou=people,dc=example", config.LdapAuth.GroupSearchBaseDn);
    }

    private static string JsonText(IActionResult result) => System.Text.Json.JsonSerializer.Serialize(((ObjectResult)result).Value);

    // ---- group deletion ----------------------------------------------------------------------

    [Fact]
    public async Task Deleting_a_controlled_group_with_members_is_super_only()
    {
        var w = new ControlledUserWorld();
        var custom = w.Group("custom-a1-admins", w.SpaceA, w.CaA1, "Administrator");
        w.User("member", custom);

        var asAdmin = New(Ns + "AdminGroupController", w.SystemAdmin,
            w.Db, new CurrentUserStub(w.SystemAdmin), new RecordingAuditService(), NewCache(), null, w.Controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        Assert.Equal(403, Status(await Call(asAdmin, "Delete", custom.Id)));
        Assert.True(w.Db.CaGroups.Any(g => g.Id == custom.Id));

        var asSuper = New(Ns + "AdminGroupController", w.Super,
            w.Db, new CurrentUserStub(w.Super), new RecordingAuditService(), NewCache(), null, w.Controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        Assert.Equal(200, Status(await Call(asSuper, "Delete", custom.Id)));
        Assert.False(w.Db.CaGroups.Any(g => g.Id == custom.Id));
    }

    // ---- roles -------------------------------------------------------------------------------

    private static RoleEntity Role(ControlledUserWorld w, bool builtIn = false, bool assigned = true, params string[] caps)
    {
        var role = new RoleEntity { Name = $"role-{Guid.NewGuid():N}", IsBuiltIn = builtIn };
        w.Db.Roles.Add(role);
        foreach (var c in caps)
            w.Db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = c });
        if (assigned)
            w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = role.Id, UserId = w.Plain });
        w.Db.SaveChanges();
        return role;
    }

    private static object Roles(ControlledUserWorld w, Guid actor)
        => New(Ns + "AdminRoleController", actor, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), w.Controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));

    private static object AddCap(string capability) => Body(Ns + "AddRoleCapabilityRequest", ("Capability", capability));

    [Fact]
    public async Task Built_in_roles_refuse_added_capabilities()
    {
        var w = new ControlledUserWorld();
        var role = Role(w, builtIn: true, assigned: false);
        Assert.Equal(400, Status(await Call(Roles(w, w.Super), "AddCapability", role.Id, AddCap(Capabilities.CaManage))));
    }

    [Fact]
    public async Task Adding_a_controlled_capability_to_an_assigned_role_is_super_only()
    {
        var w = new ControlledUserWorld();
        var assigned = Role(w);
        var unassigned = Role(w, assigned: false);

        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "AddCapability", assigned.Id, AddCap(Capabilities.SystemManage))));
        Assert.False(w.Db.RoleCapabilities.Any(c => c.RoleId == assigned.Id));

        Assert.Equal(200, Status(await Call(Roles(w, w.SystemAdmin), "AddCapability", unassigned.Id, AddCap(Capabilities.SystemManage))));
        // The role is held at instance scope, so ca.manage on it is the controlled system-operator tier.
        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "AddCapability", assigned.Id, AddCap(Capabilities.CaManage))));
        Assert.False(w.Db.RoleCapabilities.Any(c => c.RoleId == assigned.Id));
        Assert.Equal(200, Status(await Call(Roles(w, w.Super), "AddCapability", assigned.Id, AddCap(Capabilities.CaManage))));
        Assert.Equal(200, Status(await Call(Roles(w, w.Super), "AddCapability", assigned.Id, AddCap(Capabilities.SystemManage))));
    }

    [Fact]
    public async Task Removing_a_controlled_capability_from_an_assigned_role_is_super_only()
    {
        var w = new ControlledUserWorld();
        var role = Role(w, caps: new[] { Capabilities.SystemManage });
        var update = Body(Ns + "UpdateRoleRequest");
        var list = Activator.CreateInstance(typeof(List<>).MakeGenericType(ApiAssembly.TypeNamed(Ns + "RoleCapabilityInput")))!;
        update.GetType().GetProperty("Capabilities")!.SetValue(update, list);

        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "Update", role.Id, update)));
        var capId = w.Db.RoleCapabilities.Single(c => c.RoleId == role.Id).Id;
        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "RemoveCapability", role.Id, capId)));
        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "Delete", role.Id)));
        Assert.True(w.Db.Roles.Any(r => r.Id == role.Id));
        Assert.True(w.Db.RoleCapabilities.Any(c => c.RoleId == role.Id));

        Assert.Equal(200, Status(await Call(Roles(w, w.Super), "Delete", role.Id)));
    }

    private static object CapabilityList(params (string Capability, string? ResourceType, Guid? ResourceId)[] caps)
    {
        var itemType = ApiAssembly.TypeNamed(Ns + "RoleCapabilityInput");
        var list = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(itemType))!;
        foreach (var (cap, rt, rid) in caps)
        {
            var item = Activator.CreateInstance(itemType)!;
            itemType.GetProperty("Capability")!.SetValue(item, cap);
            itemType.GetProperty("ResourceType")!.SetValue(item, rt);
            itemType.GetProperty("ResourceId")!.SetValue(item, rid);
            list.Add(item);
        }
        return list;
    }

    [Fact]
    public async Task Swapping_a_role_wide_controlled_capability_for_a_resource_scoped_one_is_a_removal()
    {
        var w = new ControlledUserWorld();
        var role = Role(w, caps: new[] { Capabilities.SystemManage });
        var update = Body(Ns + "UpdateRoleRequest");
        update.GetType().GetProperty("Capabilities")!.SetValue(update,
            CapabilityList((Capabilities.SystemManage, "Certificate", Guid.NewGuid())));

        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "Update", role.Id, update)));
        Assert.True(w.Db.RoleCapabilities.Any(c => c.RoleId == role.Id && c.ResourceType == null && c.Capability == Capabilities.SystemManage));

        // A resource-scoped binding confers no tier, so adding one is not gated; one of a controlled
        // capability grants nothing anywhere either, so it is refused as unusable, not as a promotion.
        var scoped = Body(Ns + "AddRoleCapabilityRequest", ("Capability", Capabilities.SystemManage), ("ResourceType", "Certificate"), ("ResourceId", (Guid?)Guid.NewGuid()));
        var refused = await Call(Roles(w, w.SystemAdmin), "AddCapability", role.Id, scoped);
        Assert.Equal(400, Status(refused));
        Assert.Contains(ModularCA.Shared.Errors.ErrorCodes.RoleCapabilityLimitUnusable, System.Text.Json.JsonSerializer.Serialize(((ObjectResult)refused).Value));
    }

    [Fact]
    public async Task A_role_awaiting_a_ceremony_gated_assignment_counts_as_assigned()
    {
        var w = new ControlledUserWorld();
        var role = Role(w, assigned: false, caps: new[] { Capabilities.CaManage });
        w.Db.KeyCeremonies.Add(new KeyCeremonyEntity
        {
            OperationType = "ControlledUserChange", Status = "Pending", ExpiresAt = DateTime.UtcNow.AddHours(1),
            ParametersJson = System.Text.Json.JsonSerializer.Serialize(new ControlledUserChangeParameters
            {
                ChangeType = "AssignRole", TargetUserId = w.Plain, RoleId = role.Id, SpaceId = w.SpaceA,
            }),
        });
        w.Db.SaveChanges();

        Assert.Equal(403, Status(await Call(Roles(w, w.SystemAdmin), "AddCapability", role.Id, AddCap(Capabilities.SystemManage))));
        Assert.False(w.Db.RoleCapabilities.Any(c => c.RoleId == role.Id && c.Capability == Capabilities.SystemManage));
    }

    // ---- instance operator rank --------------------------------------------------------------

    private static ModularCA.Auth.Authorization.ControlledUserCeremonyService WithCeremonies(ControlledUserWorld w)
        => new(w.Db, new KeyCeremonyService(w.Db, new RecordingAuditService()), null!,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.ControlledUserCeremonyService>.Instance);

    [Fact]
    public async Task Granting_or_assigning_instance_ca_manage_opens_a_ceremony_unless_a_super_acts()
    {
        var w = new ControlledUserWorld();
        var controlled = WithCeremonies(w);
        object Grants(Guid actor) => New(Ns + "AdminUserGrantController", actor, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        object Assignments(Guid actor) => New(Ns + "AdminRoleAssignmentController", actor, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), controlled,
            ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        var role = w.Role(Capabilities.CaManage);
        var grant = Body(Ns + "CreateUserGrantRequest", ("UserId", w.Plain), ("Capability", Capabilities.CaManage));
        var assign = Body(Ns + "CreateRoleAssignmentRequest", ("RoleId", role.Id), ("UserId", (Guid?)w.Plain));

        Assert.Equal(202, Status(await Call(Grants(w.SystemAdmin), "Create", grant)));
        Assert.Equal(202, Status(await Call(Assignments(w.SystemAdmin), "Create", assign)));
        Assert.False(w.Db.UserCapabilityGrants.Any(g => g.UserId == w.Plain));
        Assert.False(w.Db.RoleAssignments.Any(ra => ra.RoleId == role.Id));
        var opened = w.Db.KeyCeremonies.Where(c => c.OperationType == "ControlledUserChange").ToList();
        Assert.Equal(2, opened.Count);
        Assert.All(opened, c =>
        {
            Assert.Null(c.SpaceId);
            // ca.manage at instance scope mints the system-manager tier (system-operator before 0.4.7).
            Assert.Equal(new ControlledTier(ControlledTierLevel.SystemManager, null), controlled.DescribeCeremony(c).Minted);
        });

        Assert.Equal(201, Status(await Call(Grants(w.Super), "Create", grant)));
        Assert.Equal(201, Status(await Call(Assignments(w.Super), "Create", assign)));
        Assert.True(w.Db.UserCapabilityGrants.Any(g => g.UserId == w.Plain && g.Capability == Capabilities.CaManage && g.SpaceId == null));
        Assert.True(w.Db.RoleAssignments.Any(ra => ra.RoleId == role.Id && ra.UserId == w.Plain));
    }

    [Fact]
    public async Task A_pending_deletion_whose_target_gained_instance_ca_manage_expires_at_execute()
    {
        var w = new ControlledUserWorld();
        var audit = new RecordingAuditService();
        var ceremonies = new KeyCeremonyService(w.Db, audit);
        var controlled = new ModularCA.Auth.Authorization.ControlledUserCeremonyService(w.Db, ceremonies, null!,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.ControlledUserCeremonyService>.Instance);
        var groupAuth = new ModularCA.Auth.Authorization.CaGroupAuthorizationService(w.Db,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.CaGroupAuthorizationService>.Instance);
        object Controller(Guid actor, IDistributedCache cache) => New(Ns + "AdminKeyCeremonyController", actor,
            ceremonies, new CurrentUserStub(actor), audit, cache, new RecordingAlertService(), null, w.Db, groupAuth, null, null, null, controlled);

        var target = w.User("a1-target", w.A1Admin);
        var approver = w.User("a1-approver", w.A1Admin);
        var minted = (await controlled.GetDeletionTierAsync(target))!.Value;
        Assert.Equal(ControlledTierLevel.CaAdmin, minted.Level);
        var id = await controlled.InitiateChangeAsync(
            new ControlledUserChangeParameters { ChangeType = "DeleteUser", TargetUserId = target, TargetUsername = "a1-target" },
            minted, w.A1AdminUser, "a1admin");
        var cache = NewCache();
        Assert.Equal(200, Status(await Call(Controller(approver, cache), "Approve", id,
            SeedStepUp(cache, approver, StepUpOps.ApproveCeremony, id))));
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);

        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = target, Capability = Capabilities.CaManage });
        w.Db.SaveChanges();

        Assert.Equal(409, Status(await Call(Controller(w.A1AdminUser, cache), "Execute", id,
            SeedStepUp(cache, w.A1AdminUser, StepUpOps.ExecuteCeremony, id))));
        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
        Assert.True(w.Db.Users.Any(u => u.Id == target));
    }

    // ---- ceremony scoping --------------------------------------------------------------------

    /// <summary>How many ceremonies one page of the list holds, the <c>items</c> of its answer.</summary>
    private static int Count(IActionResult result)
    {
        var page = ((ObjectResult)result).Value!;
        return ((System.Collections.IEnumerable)page.GetType().GetProperty("items")!.GetValue(page)!).Cast<object>().Count();
    }

    [Fact]
    public async Task A_ca_admin_reaches_and_approves_only_the_controlled_user_ceremonies_of_their_ca()
    {
        var w = new ControlledUserWorld();
        var audit = new RecordingAuditService();
        var ceremonies = new KeyCeremonyService(w.Db, audit);
        var controlled = new ModularCA.Auth.Authorization.ControlledUserCeremonyService(w.Db, ceremonies, null!,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.ControlledUserCeremonyService>.Instance);
        var groupAuth = new ModularCA.Auth.Authorization.CaGroupAuthorizationService(w.Db,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Auth.Authorization.CaGroupAuthorizationService>.Instance);
        object Controller(Guid actor, IDistributedCache cache) => New(Ns + "AdminKeyCeremonyController", actor,
            ceremonies, new CurrentUserStub(actor), audit, cache, new RecordingAlertService(), null, w.Db, groupAuth, null, null, null, controlled);

        var initiator = w.User("a1-initiator", w.A1Admin);
        var a2Admin = w.User("a2-admin", w.A2Admin);
        var minted = controlled.ClassifyCapabilityGrant(Capabilities.SystemManage, w.CaA1)!.Value;
        Guid Start() => controlled.InitiateCapabilityGrantAsync(w.Plain, "plain", Capabilities.SystemManage, null, w.CaA1, null, null,
            minted, initiator, "a1-initiator").GetAwaiter().GetResult();

        var id = Start();
        Assert.Equal(w.SpaceA, w.Db.KeyCeremonies.Single(c => c.Id == id).SpaceId);

        // Another CA's admin in the same space neither sees nor reaches it.
        Assert.Equal(403, Status(await Call(Controller(a2Admin, NewCache()), "GetById", id)));
        Assert.Equal(0, Count(await Call(Controller(a2Admin, NewCache()), "List", (string?)null, (string?)null, (string?)null, 1, 100)));

        // The CA's own admin, who holds no space-wide ca.manage, sees and approves it.
        Assert.Equal(200, Status(await Call(Controller(w.A1AdminUser, NewCache()), "GetById", id)));
        Assert.Equal(1, Count(await Call(Controller(w.A1AdminUser, NewCache()), "List", (string?)null, (string?)null, (string?)null, 1, 100)));
        var cache = NewCache();
        Assert.Equal(200, Status(await Call(Controller(w.A1AdminUser, cache), "Approve", id,
            SeedStepUp(cache, w.A1AdminUser, StepUpOps.ApproveCeremony, id))));
        Assert.Equal(200, Status(await Call(Controller(w.A1AdminUser, cache), "Execute", id,
            SeedStepUp(cache, w.A1AdminUser, StepUpOps.ExecuteCeremony, id))));
        Assert.True(w.Db.UserCapabilityGrants.Any(g => g.UserId == w.Plain && g.CertificateAuthorityId == w.CaA1));

        // An approval that goes stale before execution is refused with 409 and the ceremony expires.
        var approver = w.User("a1-approver", w.A1Admin);
        var second = Start();
        Assert.Equal(200, Status(await Call(Controller(approver, cache), "Approve", second,
            SeedStepUp(cache, approver, StepUpOps.ApproveCeremony, second))));
        w.Db.Users.Single(u => u.Id == approver).IsActive = false;
        w.Db.SaveChanges();
        Assert.Equal(409, Status(await Call(Controller(initiator, cache), "Execute", second,
            SeedStepUp(cache, initiator, StepUpOps.ExecuteCeremony, second))));
        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == second).Status);
    }

    // ---- an actor whose account cannot be loaded ---------------------------------------------

    /// <summary>
    /// A token that passed authentication and the route policy, for an account the action then
    /// cannot load: disabled or deleted while the request was in flight.
    /// </summary>
    private sealed class UnloadedUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User => null;
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    [Fact]
    public async Task A_grant_or_revocation_by_an_unloaded_actor_is_refused_not_applied_without_a_ceremony()
    {
        var w = new ControlledUserWorld();
        object Grants() => New(Ns + "AdminUserGrantController", w.SystemAdmin, w.Db, new UnloadedUserStub(w.SystemAdmin),
            new RecordingAuditService(), WithCeremonies(w), ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));

        var grant = Body(Ns + "CreateUserGrantRequest", ("UserId", w.Plain), ("Capability", Capabilities.SystemManage));
        Assert.Equal(401, Status(await Call(Grants(), "Create", grant)));
        Assert.False(w.Db.UserCapabilityGrants.Any(g => g.UserId == w.Plain));

        var held = new UserCapabilityGrantEntity { UserId = w.A1AdminUser, Capability = Capabilities.SystemManage };
        w.Db.UserCapabilityGrants.Add(held);
        w.Db.SaveChanges();
        Assert.Equal(401, Status(await Call(Grants(), "Delete", held.Id)));
        Assert.True(w.Db.UserCapabilityGrants.Any(g => g.Id == held.Id));
        Assert.Empty(w.Db.KeyCeremonies);
    }

    [Fact]
    public async Task A_role_assignment_or_unassignment_by_an_unloaded_actor_is_refused_not_applied_without_a_ceremony()
    {
        var w = new ControlledUserWorld();
        object Assignments() => New(Ns + "AdminRoleAssignmentController", w.SystemAdmin, w.Db, new UnloadedUserStub(w.SystemAdmin),
            new RecordingAuditService(), WithCeremonies(w), ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        var role = w.Role(Capabilities.SystemManage);

        var assign = Body(Ns + "CreateRoleAssignmentRequest", ("RoleId", role.Id), ("UserId", (Guid?)w.Plain));
        Assert.Equal(401, Status(await Call(Assignments(), "Create", assign)));
        Assert.False(w.Db.RoleAssignments.Any(ra => ra.RoleId == role.Id && ra.UserId == w.Plain));

        var held = new RoleAssignmentEntity { RoleId = role.Id, UserId = w.A1AdminUser };
        w.Db.RoleAssignments.Add(held);
        w.Db.SaveChanges();
        Assert.Equal(401, Status(await Call(Assignments(), "Delete", held.Id)));
        Assert.True(w.Db.RoleAssignments.Any(ra => ra.Id == held.Id));
        Assert.Empty(w.Db.KeyCeremonies);
    }

    [Fact]
    public async Task A_membership_change_by_an_unloaded_actor_is_refused_on_every_group_endpoint()
    {
        var w = new ControlledUserWorld();
        object Groups() => New(Ns + "AdminGroupController", w.SystemAdmin, w.Db, new UnloadedUserStub(w.SystemAdmin), new RecordingAuditService(),
            NewCache(), null, w.Controlled, ModularCA.Tests.Core.Services.SshServices.LoginNames(w.Db, new RecordingAuditService()));
        var peer = w.User("a1-peer", w.A1Admin);

        Assert.Equal(401, Status(await Call(Groups(), "AddMember", w.A1Admin.Id, Body(Ns + "AddGroupMemberRequest", ("UserId", w.Plain)))));
        Assert.Equal(401, Status(await Call(Groups(), "AddMembersBulk", w.A1Admin.Id,
            Body(Ns + "AddGroupMembersBulkRequest", ("UserIds", new List<Guid> { w.Plain })))));
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == w.A1Admin.Id && m.UserId == w.Plain));

        Assert.Equal(401, Status(await Call(Groups(), "RemoveMember", w.A1Admin.Id, peer)));
        Assert.Equal(401, Status(await Call(Groups(), "RemoveMembersBulk", w.A1Admin.Id,
            Body(Ns + "RemoveGroupMembersBulkRequest", ("UserIds", new List<Guid> { peer })))));
        Assert.True(w.Db.CaGroupMembers.Any(m => m.GroupId == w.A1Admin.Id && m.UserId == peer));
        Assert.Empty(w.Db.KeyCeremonies);
    }

    // ---- user-approval quorum ----------------------------------------------------------------

    private static object Quorum(ControlledUserWorld w, Guid actor, ISpacePolicyChangeService policy)
        => New(Ns + "AdminUserQuorumController", actor, w.Db, new CurrentUserStub(actor), new RecordingAuditService(), policy, w.Controlled);

    [Fact]
    public async Task A_non_super_quorum_change_opens_a_space_policy_ceremony()
    {
        var w = new ControlledUserWorld();
        // A third account that could approve a change in space A, so that a quorum of 3 can be met.
        w.User("space-a-admin", w.SpaceAdminA);
        var policy = new RecordingSpacePolicy();
        var controller = Quorum(w, w.SystemAdmin, policy);

        Assert.Equal(202, Status(await Call(controller, "SetSpace", w.SpaceA, Body(Ns + "QuorumValueRequest", ("Quorum", (int?)3)))));
        Assert.Null(w.Db.Spaces.Single(t => t.Id == w.SpaceA).UserCeremonyRequiredApprovals);

        Assert.Equal(202, Status(await Call(controller, "SetCa", w.CaA1, Body(Ns + "QuorumValueRequest", ("Quorum", (int?)1)))));
        Assert.Null(w.Db.CertificateAuthorities.Single(c => c.Id == w.CaA1).UserCeremonyRequiredApprovals);

        Assert.Equal(2, policy.Calls.Count);
        Assert.True(policy.Calls[0].UserQuorumIncluded);
        Assert.Equal(3, policy.Calls[0].ProposedUserQuorum);
        Assert.Equal(w.SpaceA, policy.Calls[1].SpaceId);
        Assert.Equal(w.CaA1, Assert.Single(policy.Calls[1].Cas!).CaId);
    }

    [Fact]
    public async Task A_super_quorum_change_applies_directly()
    {
        var w = new ControlledUserWorld();
        // A third account that could approve a change in space A, so that a quorum of 3 can be met.
        w.User("space-a-admin", w.SpaceAdminA);
        var policy = new RecordingSpacePolicy();
        var controller = Quorum(w, w.Super, policy);

        Assert.Equal(200, Status(await Call(controller, "SetSpace", w.SpaceA, Body(Ns + "QuorumValueRequest", ("Quorum", (int?)3)))));
        Assert.Equal(3, w.Db.Spaces.Single(t => t.Id == w.SpaceA).UserCeremonyRequiredApprovals);
        Assert.Empty(policy.Calls);
    }
}
