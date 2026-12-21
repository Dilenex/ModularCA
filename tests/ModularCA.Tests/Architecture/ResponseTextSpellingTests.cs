using System.Text.RegularExpressions;
using Xunit;

namespace ModularCA.Tests.Architecture;

/// <summary>
/// The sentences the API answers with use American spelling, as the generated API reference
/// does (its gate is <c>BRITISH_SPELLINGS</c> in <c>modularca.docsui/build/apiReference.mjs</c>).
/// The reference gate reads summaries and schemas only, so a British word in an error message
/// ("your organisation's directory") went out unchecked. This reads every string literal in
/// the controllers. <c>cancelled</c> and <c>cancelling</c> are left out: <c>Cancelled</c> is a
/// stored status the messages name.
/// </summary>
public sealed partial class ResponseTextSpellingTests
{
    private static readonly Dictionary<string, string> British = new(StringComparer.OrdinalIgnoreCase)
    {
        ["acknowledgement"] = "acknowledgment", ["analyse"] = "analyze", ["analysed"] = "analyzed",
        ["authorise"] = "authorize", ["authorised"] = "authorized", ["authorisation"] = "authorization",
        ["behaviour"] = "behavior", ["catalogue"] = "catalog", ["centre"] = "center", ["colour"] = "color",
        ["defence"] = "defense", ["enrol"] = "enroll", ["enrolment"] = "enrollment", ["enrolments"] = "enrollments",
        ["favour"] = "favor", ["fulfil"] = "fulfill", ["honour"] = "honor", ["honoured"] = "honored",
        ["initialise"] = "initialize", ["initialised"] = "initialized", ["labelled"] = "labeled",
        ["labelling"] = "labeling", ["licence"] = "license", ["licences"] = "licenses", ["modelled"] = "modeled",
        ["normalise"] = "normalize", ["normalised"] = "normalized", ["organisation"] = "organization",
        ["organisations"] = "organizations", ["organisational"] = "organizational", ["prioritise"] = "prioritize",
        ["recognise"] = "recognize", ["recognised"] = "recognized", ["sanitise"] = "sanitize",
        ["sanitised"] = "sanitized", ["serialise"] = "serialize", ["serialised"] = "serialized",
        ["signalled"] = "signaled", ["summarise"] = "summarize", ["synchronise"] = "synchronize",
        ["totalled"] = "totaled", ["utilise"] = "utilize",
    };

    [GeneratedRegex("""\$?@?"((?:[^"\\\n]|\\.)*)" """, RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex Literal();

    [GeneratedRegex("[A-Za-z]+")]
    private static partial Regex Word();

    [Fact]
    public void No_controller_answers_with_a_British_spelling()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        var controllers = Path.Combine(dir!.FullName, "ModularCA.API", "Controllers");

        var found = new List<string>();
        foreach (var file in Directory.EnumerateFiles(controllers, "*.cs", SearchOption.AllDirectories))
        {
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                if (lines[i].TrimStart().StartsWith("//", StringComparison.Ordinal))
                    continue;
                foreach (Match literal in Literal().Matches(lines[i]))
                    foreach (Match word in Word().Matches(literal.Groups[1].Value))
                        if (British.TryGetValue(word.Value, out var american))
                            found.Add($"{Path.GetRelativePath(dir.FullName, file)}:{i + 1} says \"{word.Value}\": write \"{american}\".");
            }
        }

        Assert.Empty(found);
    }
}
