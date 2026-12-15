using System.Text.RegularExpressions;

namespace ModularCA.Core.Services.Updates;

/// <summary>
/// A ModularCA version as the <c>VERSION</c> file writes it (<c>0.4.5</c>, <c>0.4.6-rc.1.2</c>,
/// <c>0.4.7-dev.1.4</c>), ordered for the software update: the numeric core first; then a release
/// outranks every pre-release of its own core; then the pre-release's dot-separated parts one by
/// one, numerically where both are numbers, a number below a word, words in ordinal order, and a
/// shorter list below a longer one it begins. So <c>0.4.7-dev.1.4</c> &lt; <c>0.4.7-rc.1.1</c>
/// &lt; <c>0.4.7</c>. Build metadata after a <c>+</c> (the commit an assembly carries) is ignored.
/// The host helper, <c>modularca-apply-update.sh</c>, orders versions the same way.
/// </summary>
public sealed partial class ReleaseVersion : IComparable<ReleaseVersion>, IEquatable<ReleaseVersion>
{
    /// <summary>
    /// The accepted form. A pre-release part is letters and digits only, so the version in a
    /// release file name (<c>modularca-&lt;version&gt;-linux-x64.tar.gz</c>) has one reading.
    /// Numbers have no leading zero and at most nine digits.
    /// </summary>
    [GeneratedRegex(@"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?(?:\+[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex Form();

    /// <summary>A version read by <see cref="TryParse"/>.</summary>
    private ReleaseVersion(int major, int minor, int patch, string[] preRelease, string text)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
        PreRelease = preRelease;
        Text = text;
    }

    /// <summary>The first number of the core.</summary>
    public int Major { get; }

    /// <summary>The second number of the core.</summary>
    public int Minor { get; }

    /// <summary>The third number of the core.</summary>
    public int Patch { get; }

    /// <summary>The pre-release parts; empty for a release.</summary>
    public IReadOnlyList<string> PreRelease { get; }

    /// <summary>The version as written, without build metadata.</summary>
    public string Text { get; }

    /// <summary>Whether this is a pre-release (it has a <c>-</c> part).</summary>
    public bool IsPreRelease => PreRelease.Count > 0;

    /// <summary>Reads <paramref name="text"/>; false when it is not a version of the accepted form.</summary>
    /// <param name="text">The text to read, surrounding white space allowed.</param>
    /// <param name="version">The version read, or null.</param>
    public static bool TryParse(string? text, out ReleaseVersion? version)
    {
        version = null;
        if (text is null)
            return false;
        var match = Form().Match(text.Trim());
        if (!match.Success)
            return false;
        var pre = match.Groups[4].Success ? match.Groups[4].Value.Split('.') : [];
        if (pre.Any(p => IsNumeric(p) && (p.Length > 9 || (p.Length > 1 && p[0] == '0'))))
            return false;
        var core = $"{match.Groups[1].Value}.{match.Groups[2].Value}.{match.Groups[3].Value}";
        version = new ReleaseVersion(int.Parse(match.Groups[1].Value), int.Parse(match.Groups[2].Value), int.Parse(match.Groups[3].Value),
            pre, pre.Length == 0 ? core : $"{core}-{string.Join('.', pre)}");
        return true;
    }

    /// <summary>Reads <paramref name="text"/>, or throws.</summary>
    /// <param name="text">The text to read.</param>
    /// <exception cref="FormatException">It is not a version of the accepted form.</exception>
    public static ReleaseVersion Parse(string text)
        => TryParse(text, out var version) ? version! : throw new FormatException($"'{text}' is not a version.");

    /// <inheritdoc />
    public int CompareTo(ReleaseVersion? other)
    {
        if (other is null)
            return 1;
        var core = Major != other.Major ? Major.CompareTo(other.Major)
            : Minor != other.Minor ? Minor.CompareTo(other.Minor)
            : Patch.CompareTo(other.Patch);
        if (core != 0)
            return core;
        if (PreRelease.Count == 0 || other.PreRelease.Count == 0)
        {
            if (PreRelease.Count == other.PreRelease.Count)
                return 0;
            return PreRelease.Count == 0 ? 1 : -1;
        }
        for (var i = 0; i < Math.Min(PreRelease.Count, other.PreRelease.Count); i++)
        {
            var part = ComparePart(PreRelease[i], other.PreRelease[i]);
            if (part != 0)
                return part;
        }
        return PreRelease.Count.CompareTo(other.PreRelease.Count);
    }

    /// <summary>One pre-release part against another: numbers numerically, a number below a word, words ordinally.</summary>
    private static int ComparePart(string a, string b)
    {
        bool aNumeric = IsNumeric(a), bNumeric = IsNumeric(b);
        if (aNumeric && bNumeric)
            return long.Parse(a).CompareTo(long.Parse(b));
        if (aNumeric != bNumeric)
            return aNumeric ? -1 : 1;
        return Math.Sign(string.CompareOrdinal(a, b));
    }

    /// <summary>Whether <paramref name="part"/> is all digits.</summary>
    private static bool IsNumeric(string part) => part.Length > 0 && part.All(char.IsAsciiDigit);

    /// <inheritdoc />
    public bool Equals(ReleaseVersion? other) => other is not null && CompareTo(other) == 0;

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as ReleaseVersion);

    /// <inheritdoc />
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Text);

    /// <inheritdoc />
    public override string ToString() => Text;

    /// <summary>Whether <paramref name="left"/> is ordered after <paramref name="right"/>.</summary>
    public static bool operator >(ReleaseVersion left, ReleaseVersion right) => left.CompareTo(right) > 0;

    /// <summary>Whether <paramref name="left"/> is ordered before <paramref name="right"/>.</summary>
    public static bool operator <(ReleaseVersion left, ReleaseVersion right) => left.CompareTo(right) < 0;

    /// <summary>Whether <paramref name="left"/> is ordered after or with <paramref name="right"/>.</summary>
    public static bool operator >=(ReleaseVersion left, ReleaseVersion right) => left.CompareTo(right) >= 0;

    /// <summary>Whether <paramref name="left"/> is ordered before or with <paramref name="right"/>.</summary>
    public static bool operator <=(ReleaseVersion left, ReleaseVersion right) => left.CompareTo(right) <= 0;
}
