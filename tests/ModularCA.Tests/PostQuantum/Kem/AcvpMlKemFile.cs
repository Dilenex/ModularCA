using System.Text.Json;
using Org.BouncyCastle.Security;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>One test case of a NIST ACVP ML-KEM file, with the hex fields it carries decoded.</summary>
/// <param name="GroupId">The <c>tgId</c> of its group.</param>
/// <param name="ParameterSet">The group's <c>parameterSet</c> (<c>ML-KEM-768</c>).</param>
/// <param name="Function">The group's <c>function</c>, or <c>keyGen</c> for the key generation file.</param>
/// <param name="TcId">The case's <c>tcId</c>.</param>
/// <param name="Fields">The case's hex fields (<c>d</c>, <c>z</c>, <c>ek</c>, <c>dk</c>, <c>m</c>, <c>c</c>, <c>k</c>), decoded.</param>
/// <param name="Passed">The case's <c>testPassed</c>, for a validation case; null for any other.</param>
/// <param name="Reason">The case's <c>reason</c>, when it gives one.</param>
internal sealed record AcvpMlKemCase(
    int GroupId, string ParameterSet, string Function, int TcId, IReadOnlyDictionary<string, byte[]> Fields, bool? Passed, string? Reason)
{
    /// <summary>A decoded hex field.</summary>
    public byte[] this[string name] => Fields[name];

    /// <summary>For a theory's display name.</summary>
    public override string ToString() => $"{ParameterSet} {Function} tc{TcId}";
}

/// <summary>
/// The two NIST ACVP files for FIPS 203 in <c>PostQuantum/Kem/Vectors</c> (their README says where
/// they come from): key generation, and encapsulation and decapsulation with the key checks.
/// Each file is an "internal projection": every case carries its inputs and the expected answer.
/// </summary>
internal static class AcvpMlKemFile
{
    /// <summary>Where the build copies the vectors, next to the test assembly.</summary>
    public static string Folder { get; } = Path.Combine(AppContext.BaseDirectory, "PostQuantum", "Kem", "Vectors");

    /// <summary>The 75 key generation cases.</summary>
    public static IReadOnlyList<AcvpMlKemCase> KeyGeneration { get; } = Load("acvp-ml-kem-keygen-fips203.json");

    /// <summary>The 165 cases of the encapsulation and decapsulation file.</summary>
    public static IReadOnlyList<AcvpMlKemCase> EncapDecap { get; } = Load("acvp-ml-kem-encapdecap-fips203.json");

    /// <summary>The cases of <see cref="EncapDecap"/> whose group's function is <paramref name="function"/>.</summary>
    public static IEnumerable<AcvpMlKemCase> Of(string function) => EncapDecap.Where(c => c.Function == function);

    private static IReadOnlyList<AcvpMlKemCase> Load(string file)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(Folder, file)));
        var root = document.RootElement;
        var cases = new List<AcvpMlKemCase>();
        foreach (var group in root.GetProperty("testGroups").EnumerateArray())
        {
            var groupId = group.GetProperty("tgId").GetInt32();
            var parameterSet = group.GetProperty("parameterSet").GetString()!;
            var function = group.TryGetProperty("function", out var f) ? f.GetString()! : root.GetProperty("mode").GetString()!;
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                var fields = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                bool? passed = null;
                string? reason = null;
                foreach (var property in test.EnumerateObject())
                {
                    switch (property.Name)
                    {
                        case "tcId":
                        case "deferred":
                            break;
                        case "testPassed":
                            passed = property.Value.GetBoolean();
                            break;
                        case "reason":
                            reason = property.Value.GetString();
                            break;
                        default:
                            fields[property.Name] = Convert.FromHexString(property.Value.GetString()!);
                            break;
                    }
                }
                cases.Add(new AcvpMlKemCase(groupId, parameterSet, function, test.GetProperty("tcId").GetInt32(), fields, passed, reason));
            }
        }
        return cases;
    }
}

/// <summary>
/// A <see cref="SecureRandom"/> that hands out one fixed value, once, and records what it was
/// asked for: how ML-KEM encapsulation is made deterministic for a known-answer test without
/// reaching into the library's internals.
/// </summary>
internal sealed class FixedSecureRandom(byte[] value) : SecureRandom
{
    /// <summary>The length of each request made, in order.</summary>
    public List<int> Requests { get; } = [];

    /// <inheritdoc />
    public override void NextBytes(byte[] buffer) => NextBytes(buffer.AsSpan());

    /// <inheritdoc />
    public override void NextBytes(byte[] buffer, int start, int length) => NextBytes(buffer.AsSpan(start, length));

    /// <inheritdoc />
    public override void NextBytes(Span<byte> buffer)
    {
        Requests.Add(buffer.Length);
        if (Requests.Count > 1 || buffer.Length != value.Length)
            throw new InvalidOperationException($"Asked for {buffer.Length} bytes (request {Requests.Count}); this random holds one value of {value.Length}.");
        value.CopyTo(buffer);
    }
}
