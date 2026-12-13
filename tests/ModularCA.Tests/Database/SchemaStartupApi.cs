using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace ModularCA.Tests.Database;

/// <summary>
/// <c>ModularCA.API.Startup.SchemaStartup</c>, reached through the API build output the way the
/// endpoint tests reach controllers: the test project does not reference the host.
/// </summary>
internal static class SchemaStartupApi
{
    private const string Namespace = "ModularCA.API.Startup.";

    private static Type Startup => ApiAssembly.TypeNamed(Namespace + "SchemaStartup");

    /// <summary><c>SchemaStartup.ExitCode</c>: the operator must act.</summary>
    public static int ExitCode => (int)Startup.GetField("ExitCode")!.GetRawConstantValue()!;

    /// <summary><c>SchemaStartup.AppliedThenFailedExitCode</c>: the operator must act, and a migration had been applied.</summary>
    public static int AppliedThenFailedExitCode => (int)Startup.GetField("AppliedThenFailedExitCode")!.GetRawConstantValue()!;

    /// <summary>Calls <c>SchemaStartup.ExitAfter</c>: the code the schema step stops with, given whether it changed a database.</summary>
    public static int ExitAfter(int exit, bool changedADatabase) =>
        (int)Startup.GetMethod("ExitAfter", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [exit, changedADatabase])!;

    /// <summary><c>SchemaStartup.TempFailExitCode</c>: the service manager retries.</summary>
    public static int TempFailExitCode => (int)Startup.GetField("TempFailExitCode")!.GetRawConstantValue()!;

    /// <summary><c>SchemaStartup.PendingNotRehearsedExitCode</c>: the read-only upgrade check found migrations pending.</summary>
    public static int PendingNotRehearsedExitCode => (int)Startup.GetField("PendingNotRehearsedExitCode")!.GetRawConstantValue()!;

    /// <summary><c>SchemaStartup.PendingNotRehearsedMarker</c>: what the read-only upgrade check's "pending" line starts with.</summary>
    public static string PendingNotRehearsedMarker => (string)Startup.GetField("PendingNotRehearsedMarker")!.GetRawConstantValue()!;

    /// <summary>
    /// Calls <c>SchemaStartup.EnforceAllAsync</c> with no systemd notifier and returns its exit
    /// code, or null when the process would continue starting.
    /// </summary>
    public static Task<int?> EnforceAllAsync(
        IReadOnlyList<(string Name, DatabaseKind Kind, DbInstance Instance)> targets,
        bool appliesMigrations, SchemaConfig config, CancellationToken ct = default) =>
        EnforceAllAsync(targets, appliesMigrations, config, null, ct);

    /// <summary>
    /// Calls <c>SchemaStartup.EnforceAllAsync</c> with <paramref name="notifier"/>, an
    /// <c>ISystemdNotifier</c> such as <see cref="RecordingNotifier.Create"/> returns.
    /// </summary>
    public static async Task<int?> EnforceAllAsync(
        IReadOnlyList<(string Name, DatabaseKind Kind, DbInstance Instance)> targets,
        bool appliesMigrations, SchemaConfig config, object? notifier, CancellationToken ct = default)
    {
        var targetType = ApiAssembly.TypeNamed(Namespace + "SchemaTarget");
        var array = Array.CreateInstance(targetType, targets.Count);
        for (var i = 0; i < targets.Count; i++)
            array.SetValue(Activator.CreateInstance(targetType, targets[i].Name, targets[i].Kind, targets[i].Instance), i);
        var method = Startup.GetMethod("EnforceAllAsync", BindingFlags.Public | BindingFlags.Static)!;
        return await (Task<int?>)method.Invoke(null, [array, appliesMigrations, config, notifier, ct])!;
    }

    /// <summary>
    /// Calls <c>SchemaStartup.TakeServingLockAsync</c>, the first step of a start, with no systemd
    /// notifier: null when the start goes on, or the exit code it stops with.
    /// </summary>
    public static async Task<int?> TakeServingLockAsync(
        ServingDatabaseLock servingLock, DbInstance instance, SchemaConfig config, CancellationToken ct = default) =>
        await (Task<int?>)Startup.GetMethod("TakeServingLockAsync", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [servingLock, instance, config, null, ct])!;

    /// <summary>
    /// Calls <c>SchemaStartup.ExitWhenRestoreFoundBeside</c> with a stand-in for the process exit,
    /// so a test sees the status the process would end with.
    /// </summary>
    public static void ExitWhenRestoreFoundBeside(ServingDatabaseLock servingLock, string holder, Action<int> exit) =>
        Startup.GetMethod("ExitWhenRestoreFoundBeside", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [servingLock, holder, exit]);

    /// <summary>The <c>ISystemdNotifier</c> type <c>EnforceAllAsync</c> takes.</summary>
    public static Type NotifierType =>
        Startup.GetMethod("EnforceAllAsync", BindingFlags.Public | BindingFlags.Static)!.GetParameters()[3].ParameterType;

    /// <summary>Calls <c>SchemaStartup.UseHeartbeatInterval</c> for the calling async flow.</summary>
    public static void UseHeartbeatInterval(TimeSpan? interval) =>
        Startup.GetMethod("UseHeartbeatInterval", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [interval]);

    /// <summary>Calls <c>SchemaStartup.CheckOwnershipAsync</c>, the <c>--db-ownership check</c> verb.</summary>
    public static async Task<int> CheckOwnershipAsync(
        IReadOnlyList<(string Name, DatabaseKind Kind, DbInstance Instance)> targets, CancellationToken ct = default)
    {
        var targetType = ApiAssembly.TypeNamed(Namespace + "SchemaTarget");
        var array = Array.CreateInstance(targetType, targets.Count);
        for (var i = 0; i < targets.Count; i++)
            array.SetValue(Activator.CreateInstance(targetType, targets[i].Name, targets[i].Kind, targets[i].Instance), i);
        var method = Startup.GetMethod("CheckOwnershipAsync", BindingFlags.Public | BindingFlags.Static)!;
        return await (Task<int>)method.Invoke(null, [array, ct])!;
    }

    /// <summary>
    /// Calls <c>SchemaStartup.UpgradeCheckAsync</c>, the <c>--upgrade-check</c> verb, writing its report to
    /// <paramref name="output"/>, with the integration keys' configured <paramref name="scopes"/> when given,
    /// and the SSH CA key files looked for under <paramref name="installDirectory"/> when one is given.
    /// With <paramref name="readOnly"/> it is <c>--upgrade-check --read-only</c>: no dry run.
    /// </summary>
    public static async Task<int> UpgradeCheckAsync(
        IReadOnlyList<(string Name, DatabaseKind Kind, DbInstance Instance)> targets, SchemaConfig config, TextWriter output,
        IReadOnlyList<(string Key, string Value)>? scopes = null, string? installDirectory = null, bool readOnly = false,
        CancellationToken ct = default)
    {
        var targetType = ApiAssembly.TypeNamed(Namespace + "SchemaTarget");
        var array = Array.CreateInstance(targetType, targets.Count);
        for (var i = 0; i < targets.Count; i++)
            array.SetValue(Activator.CreateInstance(targetType, targets[i].Name, targets[i].Kind, targets[i].Instance), i);
        var method = Startup.GetMethod("UpgradeCheckAsync", BindingFlags.Public | BindingFlags.Static)!;
        return await (Task<int>)method.Invoke(null, [array, config, output, scopes, installDirectory, readOnly, ct])!;
    }

    /// <summary>
    /// Calls <c>SchemaStartup.RunMaintenanceAsync</c>, the <c>--run-maintenance</c> verb, on
    /// <paramref name="application"/>, writing its report to <paramref name="output"/>.
    /// </summary>
    public static async Task<int> RunMaintenanceAsync(
        (string Name, DatabaseKind Kind, DbInstance Instance) application, SchemaConfig config, TextWriter output, CancellationToken ct = default)
    {
        var target = Activator.CreateInstance(ApiAssembly.TypeNamed(Namespace + "SchemaTarget"), application.Name, application.Kind, application.Instance);
        var method = Startup.GetMethod("RunMaintenanceAsync", BindingFlags.Public | BindingFlags.Static)!;
        return await (Task<int>)method.Invoke(null, [target, config, output, ct])!;
    }

    /// <summary><c>SchemaStartup.MaintenanceMarker</c>: what the last line of <c>--run-maintenance</c> starts with.</summary>
    public static string MaintenanceMarker => (string)Startup.GetField("MaintenanceMarker")!.GetRawConstantValue()!;

    /// <summary>Calls <c>SchemaStartup.RecordFromJson</c>: a step's record from its row as <c>to_jsonb</c> gives it.</summary>
    public static PostMigrationStepRecord RecordFromJson(string json) =>
        (PostMigrationStepRecord)Startup.GetMethod("RecordFromJson", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [json])!;

    /// <summary>Calls <c>SchemaStartup.UpgradeCheckExitCode</c> with <c>UpgradeReadiness</c> values named by <paramref name="readiness"/>.</summary>
    public static int UpgradeCheckExitCode(params string[] readiness)
    {
        var type = ApiAssembly.TypeNamed(Namespace + "UpgradeReadiness");
        var values = Array.CreateInstance(type, readiness.Length);
        for (var i = 0; i < readiness.Length; i++)
            values.SetValue(Enum.Parse(type, readiness[i]), i);
        return (int)Startup.GetMethod("UpgradeCheckExitCode", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [values])!;
    }

    /// <summary>
    /// Calls <c>SchemaStartup.UpgradeCheckVerdict</c> with one finding per entry of
    /// <paramref name="findings"/> (readiness named as in <c>UpgradeReadiness</c>).
    /// </summary>
    public static string UpgradeCheckVerdict(params (string Readiness, string Summary, int Pending)[] findings)
    {
        var findingType = ApiAssembly.TypeNamed(Namespace + "SchemaStartup+UpgradeFinding");
        var readinessType = ApiAssembly.TypeNamed(Namespace + "UpgradeReadiness");
        var list = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(findingType))!;
        foreach (var (readiness, summary, pending) in findings)
            list.Add(Activator.CreateInstance(findingType, "db", Enum.Parse(readinessType, readiness), summary, "detail", pending));
        return (string)Startup.GetMethod("UpgradeCheckVerdict", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [list])!;
    }

    /// <summary>
    /// Calls <c>SchemaStartup.UseContextFactory</c>: for the calling async flow, the startup check
    /// builds its contexts with <paramref name="factory"/> (kind, connection string, command
    /// timeout), or with the real contexts again when it is null.
    /// </summary>
    public static void UseContextFactory(Func<DatabaseKind, string, int, Microsoft.EntityFrameworkCore.DbContext>? factory) =>
        Startup.GetMethod("UseContextFactory", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [factory]);

    /// <summary>The gate-read connection string the startup check reads with.</summary>
    public static string GateReadConnectionString(DbInstance instance) =>
        (string)Startup.GetMethod("GateReadConnectionString", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [instance])!;

    /// <summary>The connection string <c>--upgrade-check --read-only</c> reads with.</summary>
    public static string ReadOnlyCheckConnectionString(DbInstance instance) =>
        (string)Startup.GetMethod("ReadOnlyCheckConnectionString", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [instance])!;

    /// <summary>The migration connection string the control role migrates with.</summary>
    public static string MigrationConnectionString(DbInstance instance, SchemaConfig config) =>
        (string)Startup.GetMethod("MigrationConnectionString", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [instance, config])!;
}

/// <summary>
/// An enabled <c>ISystemdNotifier</c>, built at run time because the test project does not
/// reference the systemd hosting package, that records every notification it is sent.
/// </summary>
public class RecordingNotifier : DispatchProxy
{
    private readonly ConcurrentQueue<string> _sent = new();

    /// <summary>Every notification so far, as the text systemd would receive.</summary>
    public IReadOnlyList<string> Sent => _sent.ToList();

    /// <summary>A new recording notifier, typed as the notifier interface <c>EnforceAllAsync</c> takes.</summary>
    public static object Create() => DispatchProxy.Create(SchemaStartupApi.NotifierType, typeof(RecordingNotifier));

    /// <inheritdoc/>
    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        switch (targetMethod?.Name)
        {
            case "get_IsEnabled":
                return true;
            case "Notify":
                _sent.Enqueue(args?[0]?.ToString() ?? "");
                return null;
            default:
                return null;
        }
    }
}

/// <summary>
/// Keeps every Serilog event logged by the async flow that created it, from its creation to its
/// disposal. The product logs through the static <see cref="Log"/>, which is one logger for the
/// process; the first capture replaces it, for the rest of the run, with a logger that hands each
/// event to the capture of the flow that logged it and drops an event logged outside any
/// capture. So a test that captures sees its own events only, whatever else is running, and
/// tests that capture need not run one at a time.
/// </summary>
internal sealed class CapturedSerilog : IDisposable, ILogEventSink
{
    private static readonly AsyncLocal<CapturedSerilog?> Current = new();
    private static readonly object InstallLock = new();
    private static bool _installed;

    private readonly CapturedSerilog? _outer;
    private readonly ConcurrentQueue<LogEvent> _events = new();

    /// <summary>Starts capturing what this async flow, and whatever it starts, logs.</summary>
    public CapturedSerilog()
    {
        lock (InstallLock)
        {
            if (!_installed)
            {
                Log.Logger = new LoggerConfiguration().MinimumLevel.Verbose().WriteTo.Sink(new FlowRouter()).CreateLogger();
                _installed = true;
            }
        }
        _outer = Current.Value;
        Current.Value = this;
    }

    /// <summary>Every event so far, rendered, with its level.</summary>
    public IReadOnlyList<(LogEventLevel Level, string Text)> Events =>
        _events.Select(e => (e.Level, e.RenderMessage())).ToList();

    /// <summary>Whether an event at <paramref name="level"/> contains <paramref name="text"/>.</summary>
    public bool Has(LogEventLevel level, string text) => Events.Any(e => e.Level == level && e.Text.Contains(text, StringComparison.Ordinal));

    /// <inheritdoc/>
    public void Emit(LogEvent logEvent) => _events.Enqueue(logEvent);

    /// <summary>Stops capturing; the flow's events go to the capture that was open before this one, if any.</summary>
    public void Dispose() => Current.Value = _outer;

    /// <summary>The process-wide sink: gives each event to the capture of the flow that logged it.</summary>
    private sealed class FlowRouter : ILogEventSink
    {
        /// <inheritdoc/>
        public void Emit(LogEvent logEvent) => Current.Value?.Emit(logEvent);
    }
}

/// <summary>
/// A loopback listener that speaks just enough of the PostgreSQL wire protocol to refuse every
/// connection with one error: it declines TLS and GSS encryption, reads the startup message and
/// answers with an ErrorResponse carrying <c>sqlState</c>. Lets the startup check's connect-phase
/// classification run without a server.
/// </summary>
internal sealed class RefusingPostgres : IAsyncDisposable
{
    private const int SslRequestCode = 80877103;
    private const int GssEncRequestCode = 80877104;

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly string _sqlState;
    private readonly string _message;
    private readonly Task _loop;
    private int _connections;

    /// <summary>Starts listening; every connection is refused with <paramref name="sqlState"/>.</summary>
    public RefusingPostgres(string sqlState, string message)
    {
        _sqlState = sqlState;
        _message = message;
        _listener.Start();
        _loop = AcceptAsync();
    }

    /// <summary>The loopback port it listens on.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>How many connections it has answered.</summary>
    public int Connections => Volatile.Read(ref _connections);

    /// <summary>A <c>db.yaml</c> instance pointing at this listener, without TLS.</summary>
    public DbInstance Instance(string database, string username) => new()
    {
        Host = "127.0.0.1", Port = Port, Database = database, Username = username, Password = "not-used", SslMode = "Disable",
    };

    /// <summary>Accepts connections until disposed.</summary>
    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = ServeAsync(client);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>Declines encryption requests, reads the startup message, and sends the error.</summary>
    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                while (true)
                {
                    var length = await ReadInt32Async(stream);
                    var code = await ReadInt32Async(stream);
                    await ReadExactlyAsync(stream, length - 8);
                    if (code is SslRequestCode or GssEncRequestCode)
                    {
                        stream.WriteByte((byte)'N');
                        await stream.FlushAsync(_stop.Token);
                        continue;
                    }
                    break;
                }
                Interlocked.Increment(ref _connections);
                await stream.WriteAsync(ErrorResponse(), _stop.Token);
                await stream.FlushAsync(_stop.Token);
            }
            catch (Exception)
            {
            }
        }
    }

    /// <summary>An ErrorResponse message with severity FATAL, the SQLSTATE and the message.</summary>
    private byte[] ErrorResponse()
    {
        var body = new MemoryStream();
        void Field(char type, string value)
        {
            body.WriteByte((byte)type);
            var bytes = Encoding.UTF8.GetBytes(value);
            body.Write(bytes);
            body.WriteByte(0);
        }
        Field('S', "FATAL");
        Field('V', "FATAL");
        Field('C', _sqlState);
        Field('M', _message);
        body.WriteByte(0);
        var payload = body.ToArray();
        var message = new byte[1 + 4 + payload.Length];
        message[0] = (byte)'E';
        var length = IPAddress.HostToNetworkOrder(4 + payload.Length);
        BitConverter.GetBytes(length).CopyTo(message, 1);
        payload.CopyTo(message, 5);
        return message;
    }

    /// <summary>Reads a big-endian 32-bit integer.</summary>
    private async Task<int> ReadInt32Async(NetworkStream stream)
    {
        var bytes = await ReadExactlyAsync(stream, 4);
        return IPAddress.NetworkToHostOrder(BitConverter.ToInt32(bytes, 0));
    }

    /// <summary>Reads exactly <paramref name="count"/> bytes.</summary>
    private async Task<byte[]> ReadExactlyAsync(NetworkStream stream, int count)
    {
        var buffer = new byte[Math.Max(0, count)];
        await stream.ReadExactlyAsync(buffer, _stop.Token);
        return buffer;
    }

    /// <summary>Stops listening.</summary>
    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try { await _loop; } catch (Exception) { }
        _stop.Dispose();
    }
}
