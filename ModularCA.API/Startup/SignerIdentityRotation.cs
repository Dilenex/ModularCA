using System.Security.Cryptography.X509Certificates;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Signer.Identity;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--role signer --rekey-identity prepare|promote|finish --apply &lt;node config.yaml&gt;</c>:
/// replaces the signer channel's identity (the identity CA, the signer's server certificate and
/// the node's client certificate) without a moment in which either process refuses what the other
/// presents (<c>docs/plans/ca-rekey-design.md</c>, section 9.2).
/// <list type="bullet">
/// <item><b>prepare</b> writes a new identity CA, server certificate and client certificate beside
/// the live ones as <c>.next</c> files, then adds the new server pin to the node's
/// <c>Signer.PinnedServerSpki</c> and the new client pin to the signer's
/// <c>Signer.PinnedClientSpki</c>. Each process, restarted in either order, still presents its
/// old certificate and also accepts the other's new one.</item>
/// <item><b>promote</b> gives each <c>.next</c> file the live name in one replace, keeping the
/// old file as <c>.bak</c> (the identity CA first, then the server certificate, then the client
/// certificate). Each process, restarted in either order, presents its new certificate, which
/// the other already accepts.</item>
/// <item><b>finish</b> takes the old pins out of both sets.</item>
/// </list>
/// Both processes are restarted after each step before the next one is run. Each step is
/// idempotent: one already done changes nothing and says so, and one stopped part way is completed
/// by running it again; a stop after any single file write leaves both processes able to start
/// and admit each other. A step run out of order is refused (promote with nothing prepared, finish
/// while <c>.next</c> files remain). <c>--apply</c> is required: the command must see both sides
/// to keep that promise. Every run leaves a tool event in the signer's audit journal
/// (<see cref="SignerToolJournal.IdentityRotationStep"/>) when the signer has its own directory.
/// </summary>
public static class SignerIdentityRotation
{
    /// <summary>The step that writes the new identity beside the live one and adds its pins.</summary>
    public const string Prepare = "prepare";

    /// <summary>The step that gives the new identity the live file names.</summary>
    public const string Promote = "promote";

    /// <summary>The step that removes the old pins.</summary>
    public const string Finish = "finish";

    /// <summary>The suffix of a file a rotation has prepared and not yet promoted.</summary>
    public const string NextSuffix = ".next";

    /// <summary>The suffix of the file a promote replaced.</summary>
    public const string BackupSuffix = ".bak";

    /// <summary>
    /// Runs the step the arguments name and returns the exit code: 0 when the step is done, now or
    /// before; 1 when it was refused or failed. <paramref name="afterWrite"/>, for the tests, is
    /// called after each file the step writes, with the file's path.
    /// </summary>
    /// <param name="args">The command line.</param>
    /// <param name="signer">The signer's settings, for the identity files' paths and passwords.</param>
    /// <param name="paths">The signer's layout: its own directory or the shared one.</param>
    /// <param name="output">Where progress goes.</param>
    /// <param name="error">Where refusals go.</param>
    /// <param name="afterWrite">Called after each file written; null in production.</param>
    public static int Run(IReadOnlyList<string> args, SignerConfig signer, SignerPaths paths, TextWriter output, TextWriter error, Action<string>? afterWrite = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        var step = SignerIdentityCommands.ValueOf(args, SignerIdentityCommands.RekeyFlag)?.Trim().ToLowerInvariant();
        var applyTo = SignerIdentityCommands.ValueOf(args, SignerIdentityCommands.ApplyFlag);
        if (step is not (Prepare or Promote or Finish) || applyTo == null)
        {
            error.WriteLine($"Usage: {SignerIdentityCommands.RoleArgs(paths)} {SignerIdentityCommands.RekeyFlag} {Prepare}|{Promote}|{Finish} "
                + $"{SignerIdentityCommands.ApplyFlag} <node config.yaml> [{SignerIdentityCommands.IdentityKeyFlag} ecdsa-p256|ecdsa-p384] "
                + $"[{SignerIdentityCommands.HostFlag} <name-or-address>] [{SignerIdentityCommands.ClientPasswordFlag} <password>]");
            if (step is Prepare or Promote or Finish)
                error.WriteLine($"        {SignerIdentityCommands.ApplyFlag} is required: the rotation writes the node's side and the signer's, and must read both to keep the channel working.");
            return 1;
        }

        var journal = SignerToolJournal.Open(paths, message => error.WriteLine($"[WARNING] {message}"));
        try
        {
            using var context = Context.Open(args, signer, paths, applyTo);
            var (code, outcome) = step switch
            {
                Prepare => RunPrepare(args, context, output, afterWrite),
                Promote => RunPromote(context, output, afterWrite),
                _ => RunFinish(context, output, afterWrite),
            };
            if (code != 0)
            {
                error.WriteLine($"[FATAL] {outcome}");
                error.WriteLine("        Nothing was changed.");
            }
            SignerToolJournal.IdentityRotationStep(journal, step, code == 0, outcome);
            return code;
        }
        catch (Exception ex) when (ex is RotationRefused or ArgumentException or IOException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException or InvalidOperationException or YamlDotNet.Core.YamlException)
        {
            error.WriteLine($"[FATAL] {ex.Message}");
            SignerToolJournal.IdentityRotationStep(journal, step, false, ex is RotationRefused ? "refused: " + ex.Message : $"failed: {ex.GetType().Name}");
            return 1;
        }
    }

    /// <summary>
    /// Whether <paramref name="server"/> was issued by the identity CA's <c>.next</c> or
    /// <c>.bak</c> file while a promote is half done (a <c>.next</c> file of the identity CA or of
    /// the server certificate remains): the CA has taken its new name and the server certificate
    /// not yet, or the reverse. That is a state a stop in the middle of a promote leaves, and
    /// <c>--init-identity</c>, which the pod runs at every start, accepts it.
    /// </summary>
    internal static bool IssuedByCaBeingPromoted(X509Certificate2 server, string caPath, string serverPath, string caPassword)
    {
        if (!File.Exists(serverPath + NextSuffix) && !File.Exists(caPath + NextSuffix))
            return false;
        foreach (var candidate in new[] { caPath + NextSuffix, caPath + BackupSuffix })
        {
            if (!File.Exists(candidate))
                continue;
            try
            {
                using var ca = Pkcs12Files.Load(candidate, caPassword);
                if (SignerIdentityCommands.IssuedBy(server, ca))
                    return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
            }
        }
        return false;
    }

    /// <summary>
    /// prepare: the <c>.next</c> files (made, or kept when an earlier run made them), then the new
    /// pins added, the node's set first. Refused while a promote is half done, while the sets hold
    /// pins besides the live certificates' and nothing is prepared (an unfinished rotation), and
    /// when the live certificates are not both pinned.
    /// </summary>
    private static (int, string) RunPrepare(IReadOnlyList<string> args, Context c, TextWriter output, Action<string>? afterWrite)
    {
        var caNext = c.CaPath + NextSuffix;
        var serverNext = c.ServerPath + NextSuffix;
        var clientNext = c.ClientPath + NextSuffix;
        if (!File.Exists(caNext) && (File.Exists(serverNext) || File.Exists(clientNext)))
            return (1, $"A promote is half done ({Describe(serverNext, clientNext)} remain, the identity CA has its new name): run {Promote} again to complete it.");
        var liveServerPin = SpkiPin.Compute(c.Server);
        var liveClientPin = SpkiPin.Compute(c.Client);
        if (!c.NodePins.Contains(liveServerPin) || !c.SignerPins.Contains(liveClientPin))
            return (1, LiveNotPinned(c));
        if (!File.Exists(caNext) && (c.NodePins.Count > 1 || c.SignerPins.Count > 1))
            return (1, $"The pin sets hold pins besides the live certificates' ({c.NodeConfigPath}: {c.NodePins.Count}, {c.SignerConfigPath}: {c.SignerPins.Count}): "
                + $"a rotation was promoted and not finished. Run {Finish} first.");

        SignerIdentityKeyAlgorithm algorithm;
        if (args.Any(a => a.Equals(SignerIdentityCommands.IdentityKeyFlag, StringComparison.OrdinalIgnoreCase)))
        {
            if (!SignerIdentity.TryParseKeyAlgorithm(SignerIdentityCommands.ValueOf(args, SignerIdentityCommands.IdentityKeyFlag), out algorithm, out var problem))
                return (1, $"{SignerIdentityCommands.IdentityKeyFlag}: {problem}");
        }
        else
        {
            algorithm = SignerIdentity.KeyAlgorithmOf(c.Server) ?? SignerIdentityKeyAlgorithm.EcdsaP256;
        }
        var host = SignerIdentityCommands.ValueOf(args, SignerIdentityCommands.HostFlag) ?? SignerIdentityCommands.DialHostOf(c.Server);
        if (string.IsNullOrWhiteSpace(host))
            return (1, $"The live server certificate names no host; pass {SignerIdentityCommands.HostFlag} <name-or-address>.");

        var written = new List<string>();
        var now = DateTimeOffset.UtcNow;
        X509Certificate2 ca;
        if (File.Exists(caNext))
        {
            ca = Pkcs12Files.Load(caNext, c.Signer.IdentityCaPassword);
            if (!ca.HasPrivateKey || !string.Equals(ca.Subject, SignerIdentity.IdentityCaSubject, StringComparison.Ordinal))
                throw new RotationRefused($"{caNext} is not an identity CA with its key. Remove the {NextSuffix} files and run {Prepare} again.");
        }
        else
        {
            ca = SignerIdentity.CreateIdentityCa(now, algorithm);
            Write(caNext, ca, null, c.Signer.IdentityCaPassword, written, afterWrite);
        }
        using (ca)
        {
            using var server = Prepared(serverNext, c.Signer.ServerCertificatePassword, ca,
                () => SignerIdentity.IssueServerCertificate(ca, host, now, algorithm), written, afterWrite);
            using var client = Prepared(clientNext, c.ClientPassword, ca,
                () => SignerIdentity.IssueClientCertificate(ca, now, algorithm), written, afterWrite);

            var newServerPin = SpkiPin.Compute(server);
            var newClientPin = SpkiPin.Compute(client);
            written.AddRange(c.WritePins(With(c.NodePins, newServerPin), With(c.SignerPins, newClientPin), afterWrite));

            if (written.Count == 0)
            {
                output.WriteLine($"Prepare is already done; nothing was changed. The new identity is in the {NextSuffix} files and both pin sets hold its pins.");
                output.WriteLine($"Restart the signer and the node, in either order, if that was not done since; then run {Promote}.");
                return (0, $"already done; new server pin {newServerPin}, new client pin {newClientPin}");
            }
            output.WriteLine("Prepared the new signer channel identity.");
            foreach (var file in written)
                output.WriteLine($"  Wrote {file}");
            output.WriteLine($"  New server pin, added to {c.NodeConfigPath}: {newServerPin}");
            output.WriteLine($"  New client pin, added to {c.SignerConfigPath}: {newClientPin}");
            output.WriteLine();
            output.WriteLine("Restart the signer and the node, in either order: each still presents its current certificate and now also");
            output.WriteLine($"accepts the other's new one. Then run  {c.RoleArgs} {SignerIdentityCommands.RekeyFlag} {Promote} {SignerIdentityCommands.ApplyFlag} {c.NodeConfigPath}");
            return (0, $"prepared; new server pin {newServerPin}, new client pin {newClientPin}; {written.Count} file(s) written");
        }
    }

    /// <summary>
    /// promote: each remaining <c>.next</c> file replaces its live file, which is kept as
    /// <c>.bak</c>, identity CA first. Refused when nothing is prepared, and when the prepared
    /// identity is incomplete or its pins are not in both sets; with no <c>.next</c> file and an
    /// old pin still in a set, it is already done.
    /// </summary>
    private static (int, string) RunPromote(Context c, TextWriter output, Action<string>? afterWrite)
    {
        var files = new[] { c.CaPath, c.ServerPath, c.ClientPath };
        if (!files.Any(f => File.Exists(f + NextSuffix)))
        {
            if (c.NodePins.Count > 1 || c.SignerPins.Count > 1)
            {
                output.WriteLine("Promote is already done; nothing was changed. The live files are the new identity, and the old pins are still accepted.");
                output.WriteLine($"Restart the signer and the node, in either order, if that was not done since; then run {Finish}.");
                return (0, "already done");
            }
            return (1, $"Nothing is prepared: there is no {NextSuffix} file beside {c.CaPath}, {c.ServerPath} or {c.ClientPath}. Run {Prepare} first.");
        }

        using var ca = LoadNextOrLive(c.CaPath, c.Signer.IdentityCaPassword);
        using var server = LoadNextOrLive(c.ServerPath, c.Signer.ServerCertificatePassword);
        using var client = LoadNextOrLive(c.ClientPath, c.ClientPassword);
        if (!server.HasPrivateKey || !client.HasPrivateKey || !SignerIdentityCommands.IssuedBy(server, ca) || !SignerIdentityCommands.IssuedBy(client, ca))
            return (1, $"Prepare is not complete: the identity CA, server certificate and client certificate it writes are not all there. Run {Prepare} again.");
        var serverPin = SpkiPin.Compute(server);
        var clientPin = SpkiPin.Compute(client);
        if (!c.NodePins.Contains(serverPin) || !c.SignerPins.Contains(clientPin))
            return (1, $"Prepare is not complete: the new pins are not in both sets ({c.NodeConfigPath}, {c.SignerConfigPath}). Run {Prepare} again, then restart both processes.");

        var promoted = new List<string>();
        foreach (var live in files)
        {
            var next = live + NextSuffix;
            if (!File.Exists(next))
                continue;
            if (File.Exists(live))
                File.Replace(next, live, live + BackupSuffix, ignoreMetadataErrors: true);
            else
                File.Move(next, live);
            promoted.Add(live);
            afterWrite?.Invoke(live);
        }

        output.WriteLine("Promoted the new signer channel identity.");
        foreach (var file in promoted)
            output.WriteLine($"  {file}  (the old file is kept as {Path.GetFileName(file)}{BackupSuffix})");
        output.WriteLine();
        output.WriteLine("Restart the signer and the node, in either order: each now presents its new certificate, which the other");
        output.WriteLine($"already accepts. Then run  {c.RoleArgs} {SignerIdentityCommands.RekeyFlag} {Finish} {SignerIdentityCommands.ApplyFlag} {c.NodeConfigPath}");
        return (0, $"promoted {promoted.Count} file(s); server pin {serverPin}, client pin {clientPin}");
    }

    /// <summary>
    /// finish: each set is cut to the live certificate's pin, the node's first. Refused while a
    /// <c>.next</c> file remains (promote has not run) and when a live certificate's pin is
    /// missing from its set; with nothing else in either set, it is already done.
    /// </summary>
    private static (int, string) RunFinish(Context c, TextWriter output, Action<string>? afterWrite)
    {
        var remaining = new[] { c.CaPath, c.ServerPath, c.ClientPath }.Select(f => f + NextSuffix).Where(File.Exists).ToList();
        if (remaining.Count > 0)
            return (1, $"{Finish} comes after {Promote}: {Describe(remaining.ToArray())} remain. Run {Promote}, restart both processes, then {Finish}.");
        var serverPin = SpkiPin.Compute(c.Server);
        var clientPin = SpkiPin.Compute(c.Client);
        if (!c.NodePins.Contains(serverPin) || !c.SignerPins.Contains(clientPin))
            return (1, LiveNotPinned(c));
        var removed = c.NodePins.Where(p => p != serverPin).Concat(c.SignerPins.Where(p => p != clientPin)).ToList();
        if (removed.Count == 0)
        {
            output.WriteLine("Finish is already done; nothing was changed. Each pin set holds the live certificate's pin alone.");
            return (0, "already done");
        }
        var written = c.WritePins([serverPin], [clientPin], afterWrite);
        output.WriteLine("Finished the signer channel identity rotation: the old pins are removed.");
        foreach (var file in written)
            output.WriteLine($"  Wrote {file}");
        output.WriteLine("Restart the signer and the node, in either order, for them to stop accepting the old certificates.");
        return (0, $"finished; removed pin(s) {string.Join(", ", removed)}");
    }

    /// <summary>The refusal when a live certificate's pin is not in the other side's set: the channel as it stands does not work.</summary>
    private static string LiveNotPinned(Context c)
        => $"The live certificates are not both pinned ({c.ServerPath} in {c.NodeConfigPath}, {c.ClientPath} in {c.SignerConfigPath}): "
            + $"the channel as it stands does not work. Put it right first, with {c.RoleArgs} {SignerIdentityCommands.IssueNodeFlag} {SignerIdentityCommands.ApplyFlag} {c.NodeConfigPath}.";

    /// <summary>
    /// A prepared certificate: the one at <paramref name="path"/> when an earlier run wrote it,
    /// which must carry its key and be issued by <paramref name="ca"/>, or a new one from
    /// <paramref name="issue"/>, written there.
    /// </summary>
    private static X509Certificate2 Prepared(string path, string password, X509Certificate2 ca, Func<X509Certificate2> issue, List<string> written, Action<string>? afterWrite)
    {
        if (File.Exists(path))
        {
            var existing = Pkcs12Files.Load(path, password);
            if (existing.HasPrivateKey && SignerIdentityCommands.IssuedBy(existing, ca))
                return existing;
            existing.Dispose();
            throw new RotationRefused($"{path} was not issued by the prepared identity CA. Remove the {NextSuffix} files and run {Prepare} again.");
        }
        var issued = issue();
        Write(path, issued, [ca], password, written, afterWrite);
        return issued;
    }

    /// <summary>Writes one identity file in one rename and reports it.</summary>
    private static void Write(string path, X509Certificate2 certificate, IEnumerable<X509Certificate2>? chain, string password, List<string> written, Action<string>? afterWrite)
    {
        Pkcs12Files.WriteAtomically(path, certificate, chain, password);
        written.Add(path);
        afterWrite?.Invoke(path);
    }

    /// <summary>The <c>.next</c> file of <paramref name="live"/> when there is one, otherwise the live file.</summary>
    private static X509Certificate2 LoadNextOrLive(string live, string password)
        => Pkcs12Files.Load(File.Exists(live + NextSuffix) ? live + NextSuffix : live, password);

    /// <summary>A set with <paramref name="pin"/> added at the end when it is not in it.</summary>
    private static IReadOnlyList<string> With(IReadOnlyList<string> pins, string pin)
        => pins.Contains(pin) ? pins : [.. pins, pin];

    /// <summary>The names of the files that exist among <paramref name="paths"/>, for a message.</summary>
    private static string Describe(params string[] paths)
        => string.Join(", ", paths.Where(File.Exists).Select(Path.GetFileName));

    /// <summary>A step refused for a reason the operator can put right; nothing was written for it.</summary>
    private sealed class RotationRefused(string message) : Exception(message);

    /// <summary>
    /// What a step reads: where each side's settings and identity files are, the live
    /// certificates, and the two pin sets as the files hold them now.
    /// </summary>
    private sealed class Context : IDisposable
    {
        /// <summary>Releases the live certificates.</summary>
        public void Dispose()
        {
            Ca.Dispose();
            Server.Dispose();
            Client.Dispose();
        }

        public required SignerConfig Signer { get; init; }
        public required string RoleArgs { get; init; }
        public required string NodeConfigPath { get; init; }
        public required string SignerConfigPath { get; init; }
        public required string CaPath { get; init; }
        public required string ServerPath { get; init; }
        public required string ClientPath { get; init; }
        public required string ClientPassword { get; init; }
        public required X509Certificate2 Ca { get; init; }
        public required X509Certificate2 Server { get; init; }
        public required X509Certificate2 Client { get; init; }
        public required IReadOnlyList<string> NodePins { get; init; }
        public required IReadOnlyList<string> SignerPins { get; init; }

        private bool OneFile => string.Equals(Path.GetFullPath(NodeConfigPath), Path.GetFullPath(SignerConfigPath), StringComparison.Ordinal);

        /// <summary>
        /// Reads both sides. The node's file is the one given with <c>--apply</c>; the signer's is
        /// <c>signer.yaml</c> in its own directory, or the same file in the shared layout, which must
        /// then be the one the signer reads. The node's client certificate is where the node's
        /// <c>Signer.ClientCertificate</c> says, relative to the directory above its config directory.
        /// </summary>
        public static Context Open(IReadOnlyList<string> args, SignerConfig signer, SignerPaths paths, string applyTo)
        {
            if (!File.Exists(applyTo))
                throw new RotationRefused($"{SignerIdentityCommands.ApplyFlag}: no config.yaml at {applyTo}.");
            string signerConfigPath;
            if (paths.IsDedicated)
            {
                signerConfigPath = paths.ConfigPath;
                if (!File.Exists(signerConfigPath))
                    throw new RotationRefused($"The signer's settings are read from {signerConfigPath}, which does not exist.");
            }
            else
            {
                signerConfigPath = applyTo;
                if (!string.Equals(Path.GetFullPath(applyTo), Path.GetFullPath(paths.ConfigPath), StringComparison.Ordinal))
                    throw new RotationRefused($"In the shared layout the signer reads {paths.ConfigPath}; give that file to {SignerIdentityCommands.ApplyFlag}.");
            }

            var node = YamlConfigLoader.Load(applyTo, _ => { }).Signer;
            var signerSide = signerConfigPath == applyTo ? node : YamlConfigLoader.Load(signerConfigPath, _ => { }).Signer;
            if (!node.IsRemote)
                throw new RotationRefused($"{applyTo} does not name a remote signer; set the channel up first with {SignerIdentityCommands.IssueNodeFlag} {SignerIdentityCommands.ApplyFlag}.");
            var nodePins = SpkiPin.NormalizeSet(node.PinnedServerSpki)
                ?? throw new RotationRefused($"Signer.PinnedServerSpki in {applyTo} is not a SHA-256 SPKI pin or a set of them.");
            var signerPins = SpkiPin.NormalizeSet(signerSide.PinnedClientSpki)
                ?? throw new RotationRefused($"Signer.PinnedClientSpki in {signerConfigPath} is not a SHA-256 SPKI pin or a set of them.");

            var caPath = paths.ResolveFile(signer.IdentityCa);
            var serverPath = paths.ResolveFile(signer.ServerCertificate);
            var nodeBase = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(applyTo))) ?? ".";
            var clientPath = SignerConfig.ResolvePath(node.ClientCertificate, nodeBase);
            var clientPassword = SignerIdentityCommands.ValueOf(args, SignerIdentityCommands.ClientPasswordFlag) ?? node.ClientCertificatePassword;
            foreach (var path in new[] { caPath, serverPath, clientPath })
            {
                if (!File.Exists(path))
                    throw new RotationRefused($"No live identity file at {path}. Set the channel up first with "
                        + $"{SignerIdentityCommands.InitFlag} and {SignerIdentityCommands.IssueNodeFlag} {SignerIdentityCommands.ApplyFlag}.");
            }

            return new Context
            {
                Signer = signer,
                RoleArgs = SignerIdentityCommands.RoleArgs(paths),
                NodeConfigPath = applyTo,
                SignerConfigPath = signerConfigPath,
                CaPath = caPath,
                ServerPath = serverPath,
                ClientPath = clientPath,
                ClientPassword = clientPassword,
                Ca = Pkcs12Files.Load(caPath, signer.IdentityCaPassword),
                Server = Pkcs12Files.Load(serverPath, signer.ServerCertificatePassword),
                Client = Pkcs12Files.Load(clientPath, clientPassword),
                NodePins = nodePins,
                SignerPins = signerPins,
            };
        }

        /// <summary>
        /// Writes the two sets where they differ from what the files hold: the node's
        /// <c>PinnedServerSpki</c>, then the signer's <c>PinnedClientSpki</c> (one write when both
        /// are in one file). Only that key's line changes (<see cref="YamlSectionSplicer.SetKey"/>);
        /// each file is loaded back and put back as it was when it does not read as written.
        /// Returns the files written.
        /// </summary>
        public List<string> WritePins(IReadOnlyList<string> nodePins, IReadOnlyList<string> signerPins, Action<string>? afterWrite)
        {
            var written = new List<string>();
            var nodeChanged = !SameSet(nodePins, NodePins);
            var signerChanged = !SameSet(signerPins, SignerPins);
            if (OneFile)
            {
                if (nodeChanged || signerChanged)
                    WriteFile(NodeConfigPath, nodeChanged ? nodePins : null, signerChanged ? signerPins : null, written, afterWrite);
                return written;
            }
            if (nodeChanged)
                WriteFile(NodeConfigPath, nodePins, null, written, afterWrite);
            if (signerChanged)
                WriteFile(SignerConfigPath, null, signerPins, written, afterWrite);
            return written;
        }

        private static void WriteFile(string path, IReadOnlyList<string>? serverPins, IReadOnlyList<string>? clientPins, List<string> written, Action<string>? afterWrite)
        {
            var original = File.ReadAllText(path);
            var text = original;
            if (serverPins != null)
                text = YamlSectionSplicer.SetKey(text, "Signer", "PinnedServerSpki", SpkiPin.FormatSet(serverPins));
            if (clientPins != null)
                text = YamlSectionSplicer.SetKey(text, "Signer", "PinnedClientSpki", SpkiPin.FormatSet(clientPins));
            ConfigYamlWriter.WriteKeepingAccess(path, text);
            var reloaded = YamlConfigLoader.Load(path, _ => { }).Signer;
            if ((serverPins != null && !SameSet(SpkiPin.NormalizeSet(reloaded.PinnedServerSpki), serverPins))
                || (clientPins != null && !SameSet(SpkiPin.NormalizeSet(reloaded.PinnedClientSpki), clientPins)))
            {
                ConfigYamlWriter.WriteKeepingAccess(path, original);
                throw new IOException($"{path} did not load back with the pins as written; it was put back as it was.");
            }
            written.Add(path);
            afterWrite?.Invoke(path);
        }

        private static bool SameSet(IReadOnlyList<string>? a, IReadOnlyList<string> b)
            => a != null && a.Count == b.Count && a.All(b.Contains);
    }
}
