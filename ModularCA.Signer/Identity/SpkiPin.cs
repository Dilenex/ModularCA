using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ModularCA.Signer.Identity;

/// <summary>
/// The pin each side of the signer channel holds for the other: SHA-256 over the DER-encoded
/// SubjectPublicKeyInfo of the peer's certificate, as lower-case hex, which is the form the
/// keystore already pins its signing CA in. There is no trust-store lookup on either side; a
/// peer whose public key is not pinned is refused at the handshake whatever chain it presents.
/// Each side holds a set of pins (<see cref="NormalizeSet"/>), one pin in steady state and two
/// while the channel identity is rotated (<c>--rekey-identity</c>).
/// </summary>
public static class SpkiPin
{
    private const string Prefix = "sha256:";
    private static readonly char[] SetSeparators = [',', ';', '\n', '\r'];

    /// <summary>Computes the pin of <paramref name="certificate"/>: 64 lower-case hex characters.</summary>
    public static string Compute(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexStringLower(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>
    /// Brings a configured pin to the form <see cref="Compute"/> produces: an optional
    /// <c>sha256:</c> prefix, colons and whitespace are dropped, the case is lowered. Returns
    /// null for a value that is not 32 hex bytes, which is a pin that matches nothing.
    /// </summary>
    public static string? Normalize(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured)) return null;
        var value = configured.Trim();
        if (value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
            value = value[Prefix.Length..];
        value = value.Replace(":", string.Empty).Replace(" ", string.Empty).ToLowerInvariant();
        if (value.Length != 64) return null;
        foreach (var c in value)
        {
            if (!Uri.IsHexDigit(c)) return null;
        }
        return value;
    }

    /// <summary>
    /// Brings a configured pin set to the form <see cref="Compute"/> produces, each pin as
    /// <see cref="Normalize"/> brings it, in the order given and without repeats. The pins of a
    /// set are separated by commas, semicolons or line breaks, or by spaces when an entry is not
    /// one pin as a whole (a single pin written with spaces between its bytes stays one pin).
    /// One pin alone, the form every configuration before 0.4.7 holds, is a set of one. Returns
    /// null when there is no pin, or when any entry is not a pin: a set with a bad entry matches
    /// nothing, as a bad single pin always did.
    /// </summary>
    public static IReadOnlyList<string>? NormalizeSet(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured)) return null;
        var pins = new List<string>();
        foreach (var entry in configured.Split(SetSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (Normalize(entry) is { } whole)
            {
                Add(whole);
                continue;
            }
            var parts = entry.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return null;
            foreach (var part in parts)
            {
                if (Normalize(part) is not { } pin) return null;
                Add(pin);
            }
        }
        return pins.Count == 0 ? null : pins;

        void Add(string pin)
        {
            if (!pins.Contains(pin, StringComparer.Ordinal)) pins.Add(pin);
        }
    }

    /// <summary>Writes a pin set as one configuration value: the pins separated by a comma and a space.</summary>
    public static string FormatSet(IEnumerable<string> pins)
    {
        ArgumentNullException.ThrowIfNull(pins);
        return string.Join(", ", pins);
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> carries the pinned public key. A null certificate,
    /// or a pin that does not normalise, matches nothing. The comparison is constant-time. The
    /// value is one pin; a configured set goes through <see cref="NormalizeSet"/> and the overload
    /// that takes the set.
    /// </summary>
    public static bool Matches(X509Certificate2? certificate, string? pin)
    {
        if (certificate == null) return false;
        var expected = Normalize(pin);
        if (expected == null) return false;
        var actual = Compute(certificate);
        return CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(actual), Convert.FromHexString(expected));
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> carries one of the pinned public keys. A null
    /// certificate, a null or empty set, or a set with an entry that does not normalise matches
    /// nothing. Every pin of the set is compared, each in constant time.
    /// </summary>
    public static bool Matches(X509Certificate2? certificate, IReadOnlyCollection<string>? pins)
    {
        if (certificate == null || pins == null || pins.Count == 0) return false;
        var actual = Convert.FromHexString(Compute(certificate));
        var matched = false;
        foreach (var pin in pins)
        {
            if (Normalize(pin) is not { } expected) return false;
            matched |= CryptographicOperations.FixedTimeEquals(actual, Convert.FromHexString(expected));
        }
        return matched;
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> carries one of the public keys of the configured pin
    /// set <paramref name="configured"/> (<see cref="NormalizeSet"/>). A set that does not
    /// normalise matches nothing.
    /// </summary>
    public static bool MatchesSet(X509Certificate2? certificate, string? configured)
        => Matches(certificate, NormalizeSet(configured));
}
