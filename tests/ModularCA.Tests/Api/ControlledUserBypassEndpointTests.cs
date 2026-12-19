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

    /// <summary>The stored LDAP settings with <paramref name="edit"/> applied, as the console PUTs them.</summary>
    private static ModularCA.Shared.Models.Config.LdapAuthConfig LdapUpdate(ModularCA.Shared.Models.Config.SystemConfig config,
        Action<ModularCA.Shared.Models.Config.LdapAuthConfig> edit)
    {
        var c = config.LdapAuth;
        var update = new ModularCA.Shared.Models.Config.LdapAuthConfig
        {
            Enabled = c.Enabled, Host = c.Host, Port = c.Port, UseSsl = c.UseSsl, SearchBaseDn = c.SearchBaseDn, SearchFilter = c.SearchFilter,
            BindDn = c.BindDn, BindPassword = "***", GroupSyncEnabled = c.GroupSyncEnabled, AutoProvisionUsers = c.AutoProvisionUsers,
            GroupSearchBaseDn = c.GroupSearchBaseDn, GroupSearchFilter = c.GroupSearchFilter, GroupMemberAttribute = c.GroupMemberAttribute,
            GroupToRoleMappings = c.GroupToRoleMappings,
        };
        edit(update);
        return update;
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

        var identityEdits = new Action<ModularCA.Shared.Models.Config.LdapAuthConfig>[]
        {
            u => u.Host = "evil.example",
            u => u.Port = 389,
            u => u.UseSsl = false,
            u => u.BindDn = "cn=attacker,dc=evil",
            u => u.BindPassword = "attacker-chosen",
            u => u.SearchBaseDn = "dc=evil",
            u => u.SearchFilter = "(uid={0})",
            u => u.GroupSearchBaseDn = "ou=evil",
            u => u.GroupSearchFilter = "(member={0})",
            u => u.GroupMemberAttribute = "isMemberOf",
            u => u.GroupToRoleMappings = "{}",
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
        Assert.Equal(400, Status(await Call(Config(w, w.Super, config), "UpdateLdapAuth", LdapUpdate(config, u => u.Host = "dc2.example"), sync, w.Controlled)));
        Assert.Equal("dc.example", config.LdapAuth.Host);
    }

    [Fact]
    public async Task A_non_super_may_turn_ldap_sign_in_off_but_not_on()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);

        var off = await Call(Config(w, w.SystemAdmin, config), "UpdateLdapAuth", LdapUpdate(config, u => { u.Enabled = false; u.GroupSyncEnabled = true; }), sync, w.Controlled);
        Assert.NotEqual(403, Status(off));
        Assert.False(config.LdapAuth.Enabled);
        Assert.True(config.LdapAuth.GroupSyncEnabled);

        Assert.Equal(403, Status(await Call(Config(w, w.SystemAdmin, config), "UpdateLdapAuth", LdapUpdate(config, u => u.Enabled = true), sync, w.Controlled)));
        Assert.False(config.LdapAuth.Enabled);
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
            var controller = New(Ns + "AdminLdapController", actor, sync, config, new RecordingAuditService(), new CurrentUserStub(actor), overlay);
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
    /// The LDAP endpoint tolerates a <c>config.yaml</c> it cannot write: the change applies in
    /// memory and the request succeeds. A request without the settings services is not that
    /// case. It fails, and nothing is written to the directory every test shares, where the
    /// whole configuration used to go.
    /// </summary>
    [Fact]
    public async Task An_ldap_change_fails_without_the_settings_services_and_is_accepted_with_a_file_it_cannot_write()
    {
        var w = new ControlledUserWorld();
        var config = LdapConfig();
        var sync = new LdapGroupSyncService(w.Db, config, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<LdapGroupSyncService>.Instance);
        var overlay = new ModularCA.Shared.Utils.EnvVarConfigOverlay();
        object Ldap() => New(Ns + "AdminLdapController", w.Super, sync, config, new RecordingAuditService(), new CurrentUserStub(w.Super), overlay);
        object Change() => Body(Ns + "UpdateGroupMappingsRequest", ("GroupSearchBaseDn", "ou=people,dc=example"));

        // The old fallback wrote here whenever config/ existed.
        Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "config"));
        var shared = Path.Combine(AppContext.BaseDirectory, "config", "config.yaml");
        var before = File.Exists(shared) ? File.ReadAllBytes(shared) : null;

        var missing = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => Call(Ldap(), "UpdateGroupMappings", Change(), w.Controlled));
        Assert.Equal("ModularCA.API.Controllers.v1.Admin.SettingsServicesMissingException", missing.GetType().FullName);
        Assert.Contains("Nothing was written", missing.Message);
        Assert.Equal(before, File.Exists(shared) ? File.ReadAllBytes(shared) : null);

        // A file that cannot be written (its path is a directory) is still tolerated.
        var unwritable = Path.Combine(Path.GetTempPath(), $"mca-ldap-unwritable-{Guid.NewGuid():N}");
        Directory.CreateDirectory(unwritable);
        try
        {
            var controller = Ldap();
            ((ControllerBase)controller).HttpContext.RequestServices = SavingTo(unwritable, config, overlay);
            Assert.Equal(200, Status(await Call(controller, "UpdateGroupMappings", Change(), w.Controlled)));
            Assert.Empty(Directory.GetFileSystemEntries(unwritable));
        }
        finally
        {
            Directory.Delete(unwritable, recursive: true);
        }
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
        var policy = new RecordingSpacePolicy();
        var controller = Quorum(w, w.Super, policy);

        Assert.Equal(200, Status(await Call(controller, "SetSpace", w.SpaceA, Body(Ns + "QuorumValueRequest", ("Quorum", (int?)3)))));
        Assert.Equal(3, w.Db.Spaces.Single(t => t.Id == w.SpaceA).UserCeremonyRequiredApprovals);
        Assert.Empty(policy.Calls);
    }
}
