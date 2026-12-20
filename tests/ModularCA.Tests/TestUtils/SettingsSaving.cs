using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services.Settings;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Utils;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// The settings services a request needs for a settings endpoint to save, for tests that check
/// what an endpoint changes. The settings have not moved to a store. <see cref="Writable"/> saves
/// to a <c>config.yaml</c> of its own, under a directory deleted when the test run ends, so a save
/// that cannot write its file fails the test; <see cref="Unwritable"/> names a file in a directory
/// that does not exist, for the tests about that case.
/// </summary>
internal static class SettingsSaving
{
    private static readonly Lazy<string> Root = new(() =>
    {
        var directory = Path.Combine(Path.GetTempPath(), $"mca-settings-saving-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try { Directory.Delete(directory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        };
        return directory;
    });

    /// <summary>A provider with the settings services for <paramref name="config"/>, saving to a file of its own.</summary>
    public static IServiceProvider Writable(SystemConfig config) => AddWritable(new ServiceCollection(), config).BuildServiceProvider();

    /// <summary>Adds the settings services for <paramref name="config"/>, saving to a file of its own, to <paramref name="services"/>.</summary>
    public static IServiceCollection AddWritable(IServiceCollection services, SystemConfig config)
        => Add(services, config, Path.Combine(Root.Value, $"{Guid.NewGuid():N}.yaml"));

    /// <summary>A provider whose <c>config.yaml</c> cannot be written: its directory does not exist.</summary>
    public static IServiceProvider Unwritable(SystemConfig config)
        => Add(new ServiceCollection(), config, Path.Combine(Path.GetTempPath(), $"mca-no-such-dir-{Guid.NewGuid():N}", "config.yaml")).BuildServiceProvider();

    private static IServiceCollection Add(IServiceCollection services, SystemConfig config, string configPath)
        => services
            .AddSingleton(new SettingsPersistence(config, new EnvVarConfigOverlay(), configPath))
            .AddSingleton(DispatchProxy.Create<ISettingsStore, NoStore>());

    /// <summary>A settings store nothing may call: the settings have not moved to one here.</summary>
    public class NoStore : DispatchProxy
    {
        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => throw new InvalidOperationException($"The settings store was called ({targetMethod?.Name}); none is in use here.");
    }
}
