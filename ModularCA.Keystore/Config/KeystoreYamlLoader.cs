using System.Text;
using System.Text.Json;
using YamlDotNet.RepresentationModel;

namespace ModularCA.Keystore.Config
{
    /// <summary>
    /// Loads per-keystore secondary passphrases. Resolution order is:
    /// (1) the <c>MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE</c> environment variable when set, as a
    /// JSON map of <c>{"keystoreName": "passphrase"}</c>; and (2) the on-disk YAML file at
    /// <c>config/keystore.yaml</c> as a bootstrap-only fallback.
    /// </summary>
    /// <remarks>
    /// The on-disk YAML file is required to bootstrap a brand new install (the
    /// secondary passphrase is generated before any operator can set an env var). After
    /// bootstrap the operator should export <c>MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE</c>
    /// and remove or tighten <c>config/keystore.yaml</c>. The runtime path logs a one-time
    /// startup banner indicating which source supplied the passphrase so operators can
    /// verify the env var is being honored.
    /// <para>
    /// The environment variable used to accept a single literal applied to every keystore. That
    /// form can never open a bootstrapped install, because <c>ca-certs.keystore</c> and
    /// <c>ca-trust.keystore</c> have independent secondaries, and the mismatch surfaced as a pin
    /// MAC failure recorded as tampering. It is refused now, as are a blank or whitespace-only
    /// value, an entry that is not a string, and a value that starts like JSON but does not parse.
    /// </para>
    /// </remarks>
    public static class KeystoreYamlLoader
    {
        /// <summary>
        /// Environment variable name consulted before reading the on-disk YAML file. Its value is
        /// a JSON object naming each keystore
        /// (<c>{"ca-certs.keystore": "...", "ca-trust.keystore": "..."}</c>); any other form is refused.
        /// </summary>
        public const string SecondaryPassphraseEnvVar = "MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE";

        private static int _bannerLogged;

        /// <summary>
        /// Retrieves the secondary passphrase for the specified keystore name.
        /// Environment variable wins over the on-disk YAML file: the keystore's entry in the
        /// variable's JSON map, else the string assigned to the keystore name in the YAML file.
        /// An empty variable counts as unset. Throws <see cref="InvalidDataException"/> for a
        /// variable that is not a JSON map, for a map entry that is not a non-blank string, and
        /// for a blank YAML value; <see cref="KeyNotFoundException"/> if no source contains a
        /// passphrase for the keystore. <c>ssh-ca.keystore</c> has no entry of
        /// its own in either source: it shares the secondary passphrase of
        /// <c>ca-certs.keystore</c>, and that is the entry looked up for it.
        /// </summary>
        /// <param name="yamlPath">Filesystem path to the keystore.yaml fallback file.</param>
        /// <param name="keystoreName">The keystore identifier (file name) to look up.</param>
        public static string LoadSecondaryPassphrase(string yamlPath, string keystoreName)
            => LoadSecondaryPassphrase(yamlPath, keystoreName, Environment.GetEnvironmentVariable(SecondaryPassphraseEnvVar));

        /// <summary>
        /// <see cref="LoadSecondaryPassphrase(string, string)"/> with the value of
        /// <see cref="SecondaryPassphraseEnvVar"/> supplied by the caller, so tests can exercise
        /// the variable without setting it for the whole process.
        /// </summary>
        /// <param name="yamlPath">Filesystem path to the keystore.yaml fallback file.</param>
        /// <param name="keystoreName">The keystore identifier (file name) to look up.</param>
        /// <param name="envValue">The environment variable's value, or null when it is unset.</param>
        internal static string LoadSecondaryPassphrase(string yamlPath, string keystoreName, string? envValue)
        {
            var key = Path.GetFileName(keystoreName);
            if (string.Equals(key, ModularCA.Shared.Signing.KeyRef.SshKeystore, StringComparison.Ordinal)
                || string.Equals(key, ModularCA.Shared.Signing.KeyRef.JournalKeystore, StringComparison.Ordinal))
                key = ModularCA.Shared.Signing.KeyRef.DefaultKeystore;

            // Source 1: environment variable. Empty means unset; anything else must be the JSON map.
            if (!string.IsNullOrEmpty(envValue))
            {
                var resolved = TryResolveFromEnv(envValue, key);
                if (resolved != null)
                {
                    LogBannerOnce("environment variable " + SecondaryPassphraseEnvVar);
                    return resolved;
                }
                // Env var is set but does not contain this specific keystore — fall through
                // to the YAML file. Do NOT throw; the env var may legitimately scope only
                // to a subset of keystores during a phased rollout.
            }

            // Source 2: on-disk YAML (bootstrap fallback)
            if (!File.Exists(yamlPath))
                throw new FileNotFoundException(
                    $"Secondary passphrase for '{key}' could not be resolved: env var '{SecondaryPassphraseEnvVar}' " +
                    $"is unset (or does not contain this keystore) and YAML fallback '{yamlPath}' does not exist.");

            using var reader = new StreamReader(yamlPath, Encoding.UTF8);

            var yaml = new YamlStream();
            yaml.Load(reader);

            if (yaml.Documents.Count == 0)
                throw new InvalidDataException("YAML file is empty or malformed");

            var root = (YamlMappingNode)yaml.Documents[0].RootNode;

            foreach (var entry in root.Children)
            {
                var currentKey = ((YamlScalarNode)entry.Key).Value;
                if (currentKey == key)
                {
                    LogBannerOnce("on-disk file " + yamlPath);
                    // Refuse to return an empty / whitespace-only passphrase.
                    // A blank value in YAML (operator typo or a partially-written file)
                    // used to silently become the empty string, which produced a
                    // deterministic scrypt key — a catastrophic misconfiguration. Now the
                    // loader fails loud so the operator must fix the file.
                    var raw = ((YamlScalarNode)entry.Value).Value;
                    if (string.IsNullOrWhiteSpace(raw))
                        throw new InvalidDataException(
                            $"Secondary passphrase for '{key}' in {yamlPath} is empty or whitespace. " +
                            "A blank passphrase produces a deterministic key and is refused. " +
                            $"Set {SecondaryPassphraseEnvVar} or populate the YAML with a real value.");
                    return raw;
                }
            }

            throw new KeyNotFoundException($"Secondary passphrase for '{key}' not found in {yamlPath}");
        }

        /// <summary>
        /// Says which secondary passphrase cannot be resolved, of the two bootstrap keystores
        /// (<c>ca-certs.keystore</c>, which <c>ssh-ca.keystore</c> and <c>journal.keystore</c>
        /// share, and <c>ca-trust.keystore</c>), or null when both resolve. Any failure to resolve
        /// one counts, so a caller can only refuse on it. The reason is the loader's message,
        /// which never carries a passphrase. The command-line restore checks this before it
        /// changes anything.
        /// </summary>
        /// <param name="yamlPath">Filesystem path to the keystore.yaml fallback file.</param>
        public static string? DescribeUnresolvedBootstrapSecondary(string yamlPath)
        {
            foreach (var name in new[] { ModularCA.Shared.Signing.KeyRef.DefaultKeystore, ModularCA.Shared.Signing.KeyRef.TrustKeystore })
            {
                try
                {
                    LoadSecondaryPassphrase(yamlPath, name);
                }
                catch (Exception ex)
                {
                    return $"The secondary passphrase for '{name}' cannot be resolved: {ex.Message}";
                }
            }
            return null;
        }

        /// <summary>The form the environment variable must take, quoted in every refusal.</summary>
        private const string EnvJsonForm = "{\"ca-certs.keystore\":\"<secondary>\",\"ca-trust.keystore\":\"<secondary>\"}";

        /// <summary>
        /// Parses the env var value as a JSON map (<c>{"name":"value"}</c>) and returns the entry for
        /// <paramref name="keystoreName"/>, or <c>null</c> when the map has none. Every other shape
        /// is an <see cref="InvalidDataException"/> that names the JSON form: whitespace only, a
        /// value that is not a JSON object (the single literal this used to apply to every
        /// keystore), JSON that does not parse, an entry that is not a string, and an entry that is
        /// blank or whitespace, which would derive a deterministic key. No message carries any part
        /// of the value.
        /// </summary>
        private static string? TryResolveFromEnv(string envValue, string keystoreName)
        {
            if (string.IsNullOrWhiteSpace(envValue))
                throw new InvalidDataException(
                    $"{SecondaryPassphraseEnvVar} is set to whitespace only. Unset it, or set it to a JSON object naming each keystore: {EnvJsonForm}.");
            if (!envValue.TrimStart().StartsWith('{'))
                throw new InvalidDataException(
                    $"{SecondaryPassphraseEnvVar} is set to a single value. ca-certs.keystore and ca-trust.keystore have different secondary "
                    + $"passphrases, so one value cannot open both. Set it to a JSON object naming each keystore: {EnvJsonForm}.");

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(envValue);
            }
            catch (JsonException ex)
            {
                // The parser's own message can quote the input, so only the position is reported.
                throw new InvalidDataException(
                    $"{SecondaryPassphraseEnvVar} starts as a JSON object but does not parse (line {ex.LineNumber}, byte {ex.BytePositionInLine}). "
                    + $"Expected: {EnvJsonForm}.");
            }
            using (doc)
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    throw new InvalidDataException($"{SecondaryPassphraseEnvVar} is not a JSON object. Expected: {EnvJsonForm}.");
                if (!doc.RootElement.TryGetProperty(keystoreName, out var node))
                    return null;
                if (node.ValueKind != JsonValueKind.String)
                    throw new InvalidDataException(
                        $"The entry for '{keystoreName}' in {SecondaryPassphraseEnvVar} is not a string ({node.ValueKind}). Expected: {EnvJsonForm}.");
                var value = node.GetString();
                if (string.IsNullOrWhiteSpace(value))
                    throw new InvalidDataException(
                        $"The entry for '{keystoreName}' in {SecondaryPassphraseEnvVar} is empty or whitespace. "
                        + "A blank passphrase produces a deterministic key and is refused.");
                return value;
            }
        }

        private static void LogBannerOnce(string source)
        {
            if (System.Threading.Interlocked.Exchange(ref _bannerLogged, 1) == 0)
            {
                Console.WriteLine($"[STARTUP] Keystore secondary passphrase loaded from {source}");
            }
        }
    }
}
