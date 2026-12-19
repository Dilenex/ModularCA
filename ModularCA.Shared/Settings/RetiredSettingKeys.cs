namespace ModularCA.Shared.Settings;

/// <summary>
/// Keys of settings an earlier build had and this one does not. A row stored under one is not a
/// problem to warn about at every start: the control role clears it once, logging
/// <see cref="Notice"/>, and it is passed over afterwards. <see cref="ISettingsStore.WriteAsync"/>
/// accepts clearing one and nothing else.
/// </summary>
public static class RetiredSettingKeys
{
    /// <summary>The access-token lifetime; fixed since 0.4.7 (<see cref="ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes"/>).</summary>
    public const string JwtExpirationMinutes = "JWT_ExpirationMinutes";

    private static readonly Dictionary<string, (string Path, string Notice)> Retired = new(StringComparer.Ordinal)
    {
        [JwtExpirationMinutes] = ("JWT.ExpirationMinutes",
            $"JWT.ExpirationMinutes is no longer a setting; access tokens last {ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes} minutes."),
    };

    /// <summary>Every retired key.</summary>
    public static IReadOnlyCollection<string> All => Retired.Keys;

    /// <summary>Whether <paramref name="key"/> is a retired setting's key.</summary>
    public static bool IsRetired(string? key) => key != null && Retired.ContainsKey(key);

    /// <summary>The line logged when a stored row under <paramref name="key"/> is cleared, or null for any other key.</summary>
    public static string? Notice(string key) => Retired.TryGetValue(key, out var retired) ? retired.Notice : null;

    /// <summary>
    /// A definition for clearing the row stored under <paramref name="key"/>, or null for any other
    /// key: an instance-wide setting that is never applied to a configuration.
    /// </summary>
    public static SettingDefinition? ForClearing(string key) =>
        Retired.TryGetValue(key, out var retired)
            ? new SettingDefinition(key, retired.Path, retired.Path[..retired.Path.IndexOf('.')], typeof(int), false,
                SettingClass.InstanceWide, SettingReload.Live, SettingSecretKind.None)
            : null;
}
