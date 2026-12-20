using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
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
/// How a settings endpoint changes and saves the running configuration. Every one of them goes
/// through here, so there is one answer to where a setting is kept: the settings store for an
/// instance-wide setting once the settings have been moved there, and <c>config.yaml</c> for the
/// rest. Both are reached through the request's <see cref="SettingsPersistence"/>, which knows
/// the file this process reads and what the store holds, and owns the one gate every writer of
/// the running configuration holds (<see cref="SettingsPersistence.HoldAsync"/>).
/// </summary>
/// <remarks>
/// A request without those services used to fall back to writing the whole configuration to
/// <c>config/config.yaml</c> under the application directory. In the product that could not
/// happen; it happened in tests that built a controller by hand. It is now a failure: an error is
/// logged and <see cref="SettingsServicesMissingException"/> is thrown, with nothing written.
/// </remarks>
internal static class ConfigSave
{
    /// <summary>The request's settings persistence, or null when it carries none.</summary>
    private static SettingsPersistence? Persistence(HttpContext? http) => http?.RequestServices?.GetService<SettingsPersistence>();

    /// <summary>
    /// Takes the settings gate for a writer that changes the running configuration itself (and
    /// then calls <see cref="SaveAsync"/> or <see cref="WriteFile"/>): the gate, or the 409 to
    /// answer when another settings save kept it for <see cref="SettingsPersistence.HoldWait"/>.
    /// A request without the settings services gets no gate; its save then fails.
    /// </summary>
    public static async Task<(IAsyncDisposable? Hold, IActionResult? Busy)> HoldAsync(HttpContext http)
    {
        if (Persistence(http) is not { } persistence)
            return (null, null);
        try
        {
            return (await persistence.HoldAsync(SettingsPersistence.HoldWait, http.RequestAborted), null);
        }
        catch (SettingsRefusedException ex) when (ex.Reason == SettingsRefusal.Busy)
        {
            return (null, new ObjectResult(new { error = ex.Message }) { StatusCode = 409 });
        }
    }

    /// <summary>
    /// Saves the configuration; the caller holds the gate (<see cref="HoldAsync"/>). A store that
    /// took the change and could not be read back is logged, not thrown: the change stands.
    /// </summary>
    /// <exception cref="SettingsRefusedException">The store refused the change; the file was not written.</exception>
    /// <exception cref="SettingsSaveUnfinishedException">config.yaml on this host could not be written after the store took its part.</exception>
    /// <exception cref="SettingsServicesMissingException">The request carries no settings persistence or no settings store; nothing was saved.</exception>
    public static async Task SaveAsync(HttpContext? http, SystemConfig config, EnvVarConfigOverlay environment, ICurrentUserService currentUser)
    {
        try
        {
            await SaveHoldingGateAsync(http, currentUser);
        }
        catch (SettingsSaveUnfinishedException ex) when (!ex.FileNotWritten)
        {
            LogUnfinished(ex);
        }
    }

    /// <summary>
    /// Starts a change to the running configuration: takes the gate and notes every setting as it
    /// is now. When the gate cannot be had in time, the change carries <see cref="SettingsChange.Busy"/>
    /// (409), which the action answers before it changes anything. Otherwise make the change, then
    /// call <see cref="SettingsChange.SaveAsync"/>. When the scope ends without a save (a refusal
    /// returned part way, an exception), every setting the change touched is put back as it was.
    /// </summary>
    public static async Task<SettingsChange> BeginAsync(HttpContext http, SystemConfig config, ICurrentUserService currentUser, IAuditService? audit)
    {
        var (hold, busy) = await HoldAsync(http);
        if (busy != null)
            return new SettingsChange(busy);
        return new SettingsChange(http, config, currentUser, audit, Persistence(http), hold, ConfigSnapshot.Take(config));
    }

    /// <summary>
    /// Writes the file only, for a change to settings that belong to the host; the caller holds
    /// the gate (<see cref="HoldAsync"/>).
    /// </summary>
    /// <exception cref="SettingsServicesMissingException">The request carries no settings persistence; nothing was written.</exception>
    public static void WriteFile(HttpContext? http, SystemConfig config, EnvVarConfigOverlay environment)
    {
        var persistence = Persistence(http) ?? throw Missing(http, nameof(SettingsPersistence));
        persistence.WriteFile();
    }

    /// <summary>Saves through the request's services; the caller holds the gate.</summary>
    private static async Task SaveHoldingGateAsync(HttpContext? http, ICurrentUserService currentUser)
    {
        var persistence = Persistence(http);
        var store = http?.RequestServices?.GetService<ISettingsStore>();
        if (http == null || persistence == null || store == null)
            throw Missing(http, persistence == null ? nameof(SettingsPersistence) : nameof(ISettingsStore));

        await currentUser.EnsureLoadedAsync();
        var actor = new SettingsActor(currentUser.User?.Id, currentUser.User?.Username ?? "unknown",
            http.Connection.RemoteIpAddress?.ToString());
        await persistence.SaveAsync(store, actor, cancellationToken: http.RequestAborted);
    }

    /// <summary>Logs a save whose change stands though a step after it failed.</summary>
    private static void LogUnfinished(SettingsSaveUnfinishedException ex)
        => Serilog.Log.Warning(ex.InnerException, "{Message} The change applies.", ex.Message);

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

    /// <summary>
    /// One change to the running configuration, begun by <see cref="BeginAsync"/>. It holds the
    /// gate until its save is settled or it is disposed.
    /// </summary>
    public sealed class SettingsChange : IAsyncDisposable
    {
        private readonly HttpContext? _http;
        private readonly SystemConfig? _config;
        private readonly ICurrentUserService? _currentUser;
        private readonly IAuditService? _audit;
        private readonly SettingsPersistence? _persistence;
        private readonly ConfigSnapshot? _before;
        private IAsyncDisposable? _hold;
        private bool _settled;

        /// <summary>The 409 to answer, before changing anything, when the gate could not be had in time; null otherwise.</summary>
        public IActionResult? Busy { get; }

        /// <summary>A change that never began: another settings save kept the gate.</summary>
        internal SettingsChange(IActionResult busy)
        {
            Busy = busy;
            _settled = true;
        }

        /// <summary>Holds the request, the configuration, the gate and the settings as they were when the change began.</summary>
        internal SettingsChange(HttpContext http, SystemConfig config, ICurrentUserService currentUser, IAuditService? audit,
            SettingsPersistence? persistence, IAsyncDisposable? hold, ConfigSnapshot before)
        {
            _http = http;
            _config = config;
            _currentUser = currentUser;
            _audit = audit;
            _persistence = persistence;
            _hold = hold;
            _before = before;
        }

        /// <summary>
        /// Saves the change and releases the gate. Returns null when the change is kept, or the
        /// answer to give when it is not: 400 for a value the settings store refuses, 409 when
        /// other changes kept getting in first, 500 with a <c>correlationId</c> for any other
        /// failure, a request without the settings services included; what the change touched is
        /// put back. When config.yaml on this host cannot be written after the store took its part,
        /// the instance-wide settings stand and the settings this host keeps in its file are put
        /// back: 500 naming them, and a failed audit record that names both.
        /// </summary>
        public async Task<IActionResult?> SaveAsync()
        {
            var changed = _before!.ChangedKeys(_config!);
            IActionResult? answer = null;
            object? notSavedRecord = null;
            try
            {
                await SaveHoldingGateAsync(_http, _currentUser!);
            }
            catch (SettingsSaveUnfinishedException ex) when (!ex.FileNotWritten)
            {
                LogUnfinished(ex);
            }
            catch (SettingsSaveUnfinishedException ex)
            {
                var notSaved = changed.Where(k => _persistence == null || !_persistence.IsStored(k)).Order(StringComparer.Ordinal).ToList();
                if (notSaved.Count == 0)
                {
                    LogUnfinished(ex);
                }
                else
                {
                    _before.Restore(_config!, notSaved);
                    var saved = changed.Except(notSaved).Order(StringComparer.Ordinal).ToList();
                    var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(_http!);
                    Serilog.Log.Error(ex.InnerException, "config.yaml could not be written; settings not saved: {Settings} (correlationId={CorrelationId})",
                        string.Join(", ", notSaved), correlationId);
                    answer = new ObjectResult(new
                    {
                        error = $"config.yaml on this host could not be written, so these settings were not saved and are unchanged: {string.Join(", ", notSaved)}."
                            + (saved.Count > 0 ? $" Saved to the database: {string.Join(", ", saved)}." : string.Empty)
                            + $" The server log has the cause under correlation id {correlationId}.",
                        correlationId,
                    }) { StatusCode = 500 };
                    notSavedRecord = new { NotSaved = notSaved, Saved = saved };
                }
            }
            catch (SettingsRefusedException ex)
            {
                _before.Restore(_config!, changed);
                answer = new ObjectResult(new { error = ex.Message }) { StatusCode = ex.Reason == SettingsRefusal.Busy ? 409 : 400 };
            }
            catch (Exception ex)
            {
                _before.Restore(_config!, changed);
                var correlationId = ModularCA.API.Middleware.CorrelationIdMiddleware.Of(_http!);
                Serilog.Log.Error(ex, "Saving the configuration failed (correlationId={CorrelationId})", correlationId);
                answer = new ObjectResult(new
                {
                    error = $"Failed to save the configuration. The server log has the cause under correlation id {correlationId}.",
                    correlationId,
                }) { StatusCode = 500 };
            }
            await SettleAsync();

            if (notSavedRecord != null && _audit != null)
                await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser!.User?.Id, _currentUser.User?.Username, "Config", "config.yaml",
                    notSavedRecord, _http!.Connection.RemoteIpAddress?.ToString(), success: false,
                    errorMessage: "config.yaml on this host could not be written; the settings it keeps were not saved.");
            return answer;
        }

        /// <summary>Puts back what the change touched unless its save was settled, and releases the gate.</summary>
        public async ValueTask DisposeAsync()
        {
            if (_settled)
                return;
            try
            {
                _before!.Restore(_config!, _before.ChangedKeys(_config!));
            }
            finally
            {
                await SettleAsync();
            }
        }

        /// <summary>Releases the gate once.</summary>
        private async ValueTask SettleAsync()
        {
            _settled = true;
            if (_hold is { } hold)
            {
                _hold = null;
                await hold.DisposeAsync();
            }
        }
    }
}

/// <summary>
/// Every setting of a <see cref="SystemConfig"/> as it was at one moment, so that what a change
/// touched, and only that, can be found and put back. A setting is a property of a section (such
/// as <c>LdapAuth.Host</c>), or a section itself; the database section is left out. Strings and
/// values are compared as they are; an object setting keeps a copy of itself, compared through
/// JSON made for the comparison and dropped after it, so no serialized secret is kept.
/// </summary>
internal sealed class ConfigSnapshot
{
    private static readonly JsonSerializerOptions Json = new() { ReferenceHandler = System.Text.Json.Serialization.ReferenceHandler.IgnoreCycles };

    private static readonly PropertyInfo[] Sections = typeof(SystemConfig)
        .GetProperties(BindingFlags.Public | BindingFlags.Instance)
        .Where(p => p.CanRead && p.CanWrite && p.GetIndexParameters().Length == 0 && p.Name != nameof(SystemConfig.DB))
        .ToArray();

    private readonly Dictionary<string, Entry> _sections = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (PropertyInfo Section, Entry Setting)> _settings = new(StringComparer.Ordinal);

    /// <summary>One property's value then; for an object, a copy of it too (none when it does not copy).</summary>
    private sealed record Entry(PropertyInfo Property, object? Value, object? Copy, bool Copied);

    /// <summary>Notes every setting of <paramref name="config"/> as it is now.</summary>
    public static ConfigSnapshot Take(SystemConfig config)
    {
        var snapshot = new ConfigSnapshot();
        foreach (var section in Sections)
        {
            var value = section.GetValue(config);
            snapshot._sections[section.Name] = new Entry(section, value, null, false);
            if (value == null || !IsObject(section.PropertyType))
                continue;
            foreach (var property in Settable(section.PropertyType))
            {
                var setting = property.GetValue(value);
                var (copied, copy) = IsObject(property.PropertyType) ? Clone(setting, property.PropertyType) : (false, null);
                snapshot._settings[section.Name + "." + property.Name] = (section, new Entry(property, setting, copy, copied));
            }
        }
        return snapshot;
    }

    /// <summary>The settings (and replaced sections) of <paramref name="config"/> that differ from this snapshot.</summary>
    public HashSet<string> ChangedKeys(SystemConfig config)
    {
        var changed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, entry) in _sections)
        {
            var now = entry.Property.GetValue(config);
            if (IsObject(entry.Property.PropertyType) ? !ReferenceEquals(now, entry.Value) : !Equals(now, entry.Value))
                changed.Add(name);
        }
        foreach (var (key, (section, entry)) in _settings)
        {
            if (section.GetValue(config) is { } owner && Differs(entry.Property.GetValue(owner), entry))
                changed.Add(key);
        }
        return changed;
    }

    /// <summary>Puts back, in <paramref name="config"/>, the sections and settings named by <paramref name="keys"/>.</summary>
    public void Restore(SystemConfig config, IEnumerable<string> keys)
    {
        var wanted = keys.ToHashSet(StringComparer.Ordinal);
        foreach (var (name, entry) in _sections)
        {
            if (wanted.Contains(name))
                entry.Property.SetValue(config, entry.Value);
        }
        foreach (var (key, (section, entry)) in _settings)
        {
            if (!wanted.Contains(key) || section.GetValue(config) is not { } owner)
                continue;
            var now = entry.Property.GetValue(owner);
            if (!Differs(now, entry))
                continue;
            if (!IsObject(entry.Property.PropertyType) || !entry.Copied)
            {
                entry.Property.SetValue(owner, entry.Value);
                continue;
            }
            // The object noted, unless it was itself changed in place: then its copy.
            var changedInPlace = ReferenceEquals(now, entry.Value) || !SameJson(entry.Value, entry.Copy);
            entry.Property.SetValue(owner, changedInPlace ? entry.Copy : entry.Value);
        }
    }

    /// <summary>Whether <paramref name="now"/> differs from the value <paramref name="entry"/> noted.</summary>
    private static bool Differs(object? now, Entry entry)
    {
        if (!IsObject(entry.Property.PropertyType))
            return !Equals(now, entry.Value);
        return !ReferenceEquals(now, entry.Value) || (entry.Copied && !SameJson(now, entry.Copy));
    }

    /// <summary>Whether values of <paramref name="type"/> are objects that can be changed in place (not a string or a value type).</summary>
    private static bool IsObject(Type type) => !type.IsValueType && type != typeof(string);

    /// <summary>The public read-write properties of <paramref name="type"/>.</summary>
    private static IEnumerable<PropertyInfo> Settable(Type type)
        => type.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.CanRead && p.CanWrite && p.GetSetMethod() != null && p.GetIndexParameters().Length == 0);

    /// <summary>A copy of <paramref name="value"/> made through JSON, or none when it does not round-trip.</summary>
    private static (bool Copied, object? Copy) Clone(object? value, Type type)
    {
        if (value == null)
            return (true, null);
        try
        {
            return (true, JsonSerializer.Deserialize(JsonSerializer.Serialize(value, type, Json), type, Json));
        }
        catch (Exception ex) when (ex is NotSupportedException or InvalidOperationException or JsonException)
        {
            return (false, null);
        }
    }

    /// <summary>Whether two values serialize alike; the JSON exists only for this comparison.</summary>
    private static bool SameJson(object? a, object? b)
    {
        if (ReferenceEquals(a, b))
            return true;
        if (a == null || b == null)
            return false;
        try
        {
            // Compared as JSON trees, so a dictionary that enumerates in another order is still alike.
            return System.Text.Json.Nodes.JsonNode.DeepEquals(
                JsonSerializer.SerializeToNode(a, a.GetType(), Json), JsonSerializer.SerializeToNode(b, b.GetType(), Json));
        }
        catch (Exception ex) when (ex is NotSupportedException or InvalidOperationException or JsonException)
        {
            return false;
        }
    }
}
