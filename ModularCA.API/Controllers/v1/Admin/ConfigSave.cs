using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// A settings endpoint was asked to save and its request carries no
/// <see cref="SettingsPersistence"/>, or no <see cref="ISettingsStore"/> for a save that needs
/// one. The product registers both for every request in every start mode, so this is a fault in
/// how the process was put together and never the state of a file or a database: nothing was
/// saved, and callers that tolerate a file they cannot write must not tolerate this.
/// </summary>
public sealed class SettingsServicesMissingException(string message) : InvalidOperationException(message);

/// <summary>
/// How a settings endpoint saves the configuration it has just changed in memory. Every one of
/// them goes through here, so there is one answer to where a setting is kept: the settings store
/// for an instance-wide setting once the settings have been moved there, and <c>config.yaml</c>
/// for the rest. Both are reached through the request's <see cref="SettingsPersistence"/>, which
/// knows the file this process reads and what the store holds.
/// </summary>
/// <remarks>
/// A request without those services used to fall back to writing the whole configuration to
/// <c>config/config.yaml</c> under the application directory, as settings were saved before there
/// was a store. In the product that could not happen: the persistence is a singleton and the
/// store a scoped service of the one host that maps controllers, setup mode included. It
/// happened in tests that built a controller by hand, where it wrote a real file into the
/// directory every test shares. It is now a failure: an error is logged and
/// <see cref="SettingsServicesMissingException"/> is thrown, with nothing written.
/// </remarks>
internal static class ConfigSave
{
    /// <summary>
    /// Saves the configuration: the instance-wide settings that changed to the settings store
    /// when it is in use, and the file. The caller named in the store's history is
    /// <paramref name="currentUser"/>. <paramref name="config"/> and
    /// <paramref name="environment"/> are the caller's own; the save itself uses the ones the
    /// request's <see cref="SettingsPersistence"/> was made with, which in the product are the
    /// same two singletons.
    /// </summary>
    /// <exception cref="SettingsRefusedException">The store refused the change; the file was not written.</exception>
    /// <exception cref="SettingsServicesMissingException">The request carries no settings persistence or no settings store; nothing was saved.</exception>
    public static async Task SaveAsync(HttpContext? http, SystemConfig config, EnvVarConfigOverlay environment, ICurrentUserService currentUser)
    {
        var persistence = http?.RequestServices?.GetService<SettingsPersistence>();
        var store = http?.RequestServices?.GetService<ISettingsStore>();
        if (http == null || persistence == null || store == null)
            throw Missing(http, persistence == null ? nameof(SettingsPersistence) : nameof(ISettingsStore));

        await currentUser.EnsureLoadedAsync();
        var actor = new SettingsActor(currentUser.User?.Id, currentUser.User?.Username ?? "unknown",
            http.Connection.RemoteIpAddress?.ToString());
        await persistence.SaveAsync(store, actor, cancellationToken: http.RequestAborted);
    }

    /// <summary>
    /// Writes the file only, for a change to settings that belong to the host.
    /// <paramref name="config"/> and <paramref name="environment"/> are the caller's own, as in
    /// <see cref="SaveAsync"/>.
    /// </summary>
    /// <exception cref="SettingsServicesMissingException">The request carries no settings persistence; nothing was written.</exception>
    public static void WriteFile(HttpContext? http, SystemConfig config, EnvVarConfigOverlay environment)
    {
        var persistence = http?.RequestServices?.GetService<SettingsPersistence>();
        if (persistence == null)
            throw Missing(http, nameof(SettingsPersistence));
        persistence.WriteFile();
    }

    /// <summary>
    /// Logs, as an error, that a save was asked for without the service
    /// <paramref name="service"/>, and returns the exception to throw. The message names no path
    /// and no value, so a caller may show it.
    /// </summary>
    private static SettingsServicesMissingException Missing(HttpContext? http, string service)
    {
        var path = http?.Request?.Path.Value ?? "(no request)";
        Serilog.Log.Error("A settings change at {Path} could not be saved: the request has no {Service}. "
            + "Nothing was written. This is a fault in how the process registers its services, not in config.yaml or the database.",
            path, service);
        return new SettingsServicesMissingException(
            $"The settings could not be saved: the request has no {service}. Nothing was written.");
    }
}
