using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;

namespace ModularCA.Bootstrap;

/// <summary>
/// Refuses a bootstrap input that lacks a section the procedure reads. The models give every
/// section a default, but a deserializer still writes null for one that is present and empty: a
/// setup request body with <c>"admin": null</c>, or a <c>bootstrap.yaml</c> with a bare
/// <c>HttpsApi:</c> key. Such an input used to fail halfway through with a null reference; it is
/// now refused before anything is changed, naming the section. Sections the procedure treats as
/// optional (the setup request's <c>security</c>, bootstrap.yaml's <c>Administration</c> and
/// <c>Acme</c>) are not required here. The Issuing CA's section (<c>issuingCa</c>,
/// <c>IssuingCA</c>) may be left out, which gives its defaults, but not given empty.
/// </summary>
public static class BootstrapInputSections
{
    /// <summary>
    /// Throws <see cref="InvalidRequestException"/> naming every section of the setup request
    /// that is null, by its JSON name.
    /// </summary>
    /// <param name="request">The wizard's setup request.</param>
    public static void EnsureSetupSectionsPresent(SetupRequest request)
    {
        var missing = new List<string>();
        if (request.Organization is null) missing.Add("organization");
        if (request.RootCa is null) missing.Add("rootCa");
        if (request.IssuingCa is null) missing.Add("issuingCa");
        if (request.Admin is null) missing.Add("admin");
        if (request.Features is null) missing.Add("features");
        if (request.WebTlsCertificate is null) missing.Add("webTlsCertificate");
        if (request.Database is null) missing.Add("database");
        if (request.Network is null) missing.Add("network");
        Refuse("The setup request", missing);
    }

    /// <summary>
    /// Throws <see cref="InvalidRequestException"/> naming every section of bootstrap.yaml that
    /// is null, by its YAML key.
    /// </summary>
    /// <param name="config">The loaded bootstrap.yaml.</param>
    public static void EnsureBootstrapSectionsPresent(YamlBootstrapLoader.BootstrapConfig config)
    {
        var missing = new List<string>();
        if (config.CA is null) missing.Add("CA");
        if (config.IssuingCA is null) missing.Add("IssuingCA");
        if (config.HttpsApi is null) missing.Add("HttpsApi");
        if (config.Features is null) missing.Add("Features");
        Refuse("bootstrap.yaml", missing);
    }

    /// <summary>
    /// Throws <see cref="InvalidRequestException"/> when bootstrap.yaml's
    /// <c>Administration.ClaimTokenSha256</c> is given but is not a SHA-256 in hex (64 hex digits),
    /// or <c>Administration.ClaimTokenLifetimeHours</c> is given but is not between 1 and 8760.
    /// A wrong hash would leave the first administrator with no password and a claim nobody can
    /// redeem, so it is refused before anything is changed. A missing or empty hash is not a claim
    /// and passes: the bootstrap then generates a password.
    /// </summary>
    /// <param name="administration">bootstrap.yaml's Administration section, or null when it is absent.</param>
    public static void EnsureClaimTokenUsable(YamlBootstrapLoader.AdministrationConfig? administration)
    {
        if (string.IsNullOrWhiteSpace(administration?.ClaimTokenSha256)) return;
        if (!ModularCA.Auth.Services.AccountClaims.TryParseHashHex(administration.ClaimTokenSha256, out _))
            throw new InvalidRequestException(
                "bootstrap.yaml's Administration.ClaimTokenSha256 is not a SHA-256: it must be 64 hex digits.",
                ErrorCodes.RequestInvalid,
                "Put the hash of the claim token there, never the token itself. ModularCA.API --new-claim-token prints a token and the line to use; nothing was changed.");
        var maxHours = (int)ModularCA.Auth.Services.AccountClaims.MaxLifetime.TotalHours;
        if (administration.ClaimTokenLifetimeHours is int hours && (hours < 1 || hours > maxHours))
            throw new InvalidRequestException(
                $"bootstrap.yaml's Administration.ClaimTokenLifetimeHours is {hours}: it must be between 1 and {maxHours}.",
                ErrorCodes.RequestInvalid,
                "Leave it out for seven days; nothing was changed.");
    }

    /// <summary>
    /// Throws <see cref="InvalidRequestException"/> when bootstrap.yaml's <c>HttpsApi.Country</c>
    /// is given but is not two letters, which the console certificate's subject needs and which
    /// would otherwise fail at the first start. Not read when <c>SubjectDn</c> is given.
    /// </summary>
    /// <param name="httpsApi">bootstrap.yaml's HttpsApi section.</param>
    public static void EnsureWebTlsCountryUsable(YamlBootstrapLoader.HttpsApiConfig httpsApi)
    {
        if (!string.IsNullOrWhiteSpace(httpsApi.SubjectDn) || string.IsNullOrWhiteSpace(httpsApi.Country)) return;
        var country = httpsApi.Country.Trim();
        if (country.Length != 2 || !country.All(char.IsAsciiLetter))
            throw new InvalidRequestException(
                $"bootstrap.yaml's HttpsApi.Country is '{country}': it must be a two-letter country code.",
                ErrorCodes.RequestInvalid,
                "Use a code such as US, or leave it out; nothing was changed.");
    }

    /// <summary>
    /// The console certificate's subject fields of a wizard request, in subject order (CN, OU, O,
    /// L, ST, C), each trimmed, blank ones left out, with the field as the request names it
    /// (<c>webTlsCertificate.organization</c>). <see cref="BootstrapService.WebTlsSubjectDn"/>
    /// writes the subject from them.
    /// </summary>
    /// <param name="webTls">The request's webTlsCertificate section.</param>
    public static List<(string Field, string Type, string Value)> WebTlsSubjectFields(SetupWebTlsCertificate webTls)
        => SubjectFields(
            ("webTlsCertificate.commonName", "CN", webTls.CommonName),
            ("webTlsCertificate.organizationalUnit", "OU", webTls.OrganizationalUnit),
            ("webTlsCertificate.organization", "O", webTls.Organization),
            ("webTlsCertificate.locality", "L", webTls.Locality),
            ("webTlsCertificate.state", "ST", webTls.State),
            ("webTlsCertificate.country", "C", webTls.Country));

    /// <summary>
    /// The console certificate's subject fields of bootstrap.yaml's <c>HttpsApi</c>, as
    /// <see cref="WebTlsSubjectFields(SetupWebTlsCertificate)"/> gives them, each named as the
    /// file names it (<c>bootstrap.yaml's HttpsApi.Organization</c>). Not read when
    /// <c>SubjectDn</c> is given.
    /// </summary>
    /// <param name="httpsApi">bootstrap.yaml's HttpsApi section.</param>
    public static List<(string Field, string Type, string Value)> WebTlsSubjectFields(YamlBootstrapLoader.HttpsApiConfig httpsApi)
        => SubjectFields(
            ("bootstrap.yaml's HttpsApi.CN", "CN", httpsApi.CN),
            ("bootstrap.yaml's HttpsApi.OrganizationalUnit", "OU", httpsApi.OrganizationalUnit),
            ("bootstrap.yaml's HttpsApi.Organization", "O", httpsApi.Organization),
            ("bootstrap.yaml's HttpsApi.Locality", "L", httpsApi.Locality),
            ("bootstrap.yaml's HttpsApi.State", "ST", httpsApi.State),
            ("bootstrap.yaml's HttpsApi.Country", "C", httpsApi.Country));

    /// <summary>
    /// Throws <see cref="InvalidRequestException"/>, naming the field, when the console
    /// certificate's subject the wizard request gives would not reach the certificate as typed:
    /// a value the subject parser refuses or changes (<see cref="SubjectDnText.WhyNotCarried"/>),
    /// or a final subject (<see cref="BootstrapService.WebTlsSubjectDn"/>) that does not parse back
    /// to the values. Called before anything is changed; the first start would otherwise fall back
    /// to its temporary certificate for good.
    /// </summary>
    /// <param name="webTls">The request's webTlsCertificate section.</param>
    public static void EnsureWebTlsSubjectUsable(SetupWebTlsCertificate webTls)
        => EnsureSubjectSurvives(WebTlsSubjectFields(webTls), BootstrapService.WebTlsSubjectDn(webTls), null);

    /// <summary>
    /// <see cref="EnsureWebTlsSubjectUsable(SetupWebTlsCertificate)"/> for bootstrap.yaml's
    /// <c>HttpsApi</c>, against the subject the first start is left
    /// (<see cref="BootstrapModularCA.PendingWebTlsSubject"/>). A <c>SubjectDn</c> given whole must
    /// parse, or it is refused naming <c>HttpsApi.SubjectDn</c>.
    /// </summary>
    /// <param name="httpsApi">bootstrap.yaml's HttpsApi section.</param>
    public static void EnsureWebTlsSubjectUsable(YamlBootstrapLoader.HttpsApiConfig httpsApi)
        => EnsureSubjectSurvives(
            string.IsNullOrWhiteSpace(httpsApi.SubjectDn) ? WebTlsSubjectFields(httpsApi) : [],
            BootstrapModularCA.PendingWebTlsSubject(httpsApi),
            string.IsNullOrWhiteSpace(httpsApi.SubjectDn) ? null : "bootstrap.yaml's HttpsApi.SubjectDn");

    /// <summary>The fields given, trimmed, in order, blank ones left out.</summary>
    private static List<(string Field, string Type, string Value)> SubjectFields(params (string Field, string Type, string? Value)[] fields)
        => fields.Where(f => !string.IsNullOrWhiteSpace(f.Value)).Select(f => (f.Field, f.Type, f.Value!.Trim())).ToList();

    /// <summary>
    /// Refuses each of <paramref name="fields"/> the subject parser would not carry as given, then
    /// <paramref name="subject"/> unless it parses (as <c>new X509Name(string)</c> at the first
    /// start does) and, when <paramref name="fields"/> are given, back to their values in order.
    /// <paramref name="wholeField"/> names a subject given whole.
    /// </summary>
    private static void EnsureSubjectSurvives(List<(string Field, string Type, string Value)> fields, string subject, string? wholeField)
    {
        const string Remedy = "Change the value or leave it out; nothing was changed.";
        foreach (var (field, type, value) in fields)
        {
            if (SubjectDnText.WhyNotCarried(type, value) is { } why)
                throw new InvalidRequestException(
                    $"The console certificate's subject cannot carry {field} '{value}': {why}.", ErrorCodes.RequestInvalid, Remedy);
        }

        List<KeyValuePair<Org.BouncyCastle.Asn1.DerObjectIdentifier, string>> parsed;
        try
        {
            parsed = SubjectDnText.EncodedValues(new Org.BouncyCastle.Asn1.X509.X509Name(subject));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new InvalidRequestException(
                $"The console certificate's subject '{subject}'{(wholeField == null ? string.Empty : $" ({wholeField})")} does not parse: {ex.Message}",
                ErrorCodes.RequestInvalid, wholeField == null ? Remedy : "Correct it, or leave it out to use the separate fields; nothing was changed.");
        }
        if (wholeField != null)
            return;
        for (var i = 0; i < fields.Count; i++)
        {
            if (i >= parsed.Count || !string.Equals(parsed[i].Value, fields[i].Value, StringComparison.Ordinal))
                throw new InvalidRequestException(
                    $"The console certificate's subject cannot carry {fields[i].Field} '{fields[i].Value}': it reads back as '{(i < parsed.Count ? parsed[i].Value : string.Empty)}'.",
                    ErrorCodes.RequestInvalid, Remedy);
        }
    }

    /// <summary>
    /// Refuses a bootstrap.yaml whose <c>Hub.AffiliationTokenSha256</c> is not a SHA-256: 64 hex
    /// digits. The likeliest mistake is the token itself in place of its hash, and an instance
    /// started with that would refuse its own hub, so it is refused before anything is changed.
    /// A missing or empty value passes: the instance then holds no hash.
    /// </summary>
    /// <param name="hub">bootstrap.yaml's Hub section, or null when it is absent.</param>
    public static void EnsureHubTokenUsable(YamlBootstrapLoader.HubBootstrapConfig? hub)
    {
        if (string.IsNullOrWhiteSpace(hub?.AffiliationTokenSha256)) return;
        if (!ModularCA.Auth.Services.AccountClaims.TryParseHashHex(hub.AffiliationTokenSha256, out _))
            throw new InvalidRequestException(
                "bootstrap.yaml's Hub.AffiliationTokenSha256 is not a SHA-256: it must be 64 hex digits.",
                ErrorCodes.RequestInvalid,
                "Put the hash of the hub's affiliation token there, never the token itself. ModularCA.API --new-hub-token prints a token and the line to use; nothing was changed.");
    }

    /// <summary>The hash as the instance stores it: lower-case hex, or empty when bootstrap.yaml gives none.</summary>
    /// <param name="hub">bootstrap.yaml's Hub section, or null when it is absent.</param>
    public static string HubTokenHash(YamlBootstrapLoader.HubBootstrapConfig? hub)
        => string.IsNullOrWhiteSpace(hub?.AffiliationTokenSha256) ? "" : hub.AffiliationTokenSha256.Trim().ToLowerInvariant();

    private static void Refuse(string source, List<string> missing)
    {
        if (missing.Count == 0) return;
        var noun = missing.Count == 1 ? "section" : "sections";
        throw new InvalidRequestException(
            $"{source} has an empty {noun}: {string.Join(", ", missing)}.",
            ErrorCodes.RequestInvalid,
            "Fill in or remove each empty section; nothing was changed.");
    }
}
