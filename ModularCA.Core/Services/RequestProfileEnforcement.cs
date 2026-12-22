using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using System.Text.Json;

namespace ModularCA.Core.Services;

/// <summary>
/// Holds a certificate request to the request profile it was made under, at each step: when
/// it is submitted through the console or its API, when it is approved, and when it is issued.
/// The enrollment protocols check their requests on arrival through
/// <see cref="RequestProfileValidationService"/>; this is the same rule set, applied without
/// rewriting the names, so it can be asked again at any later step.
/// </summary>
/// <param name="db">The application database.</param>
/// <param name="profiles">Resolves a request profile with its inheritance applied.</param>
public sealed class RequestProfileEnforcement(ModularCADbContext db, IProfileResolutionService profiles)
{
    private static readonly Dictionary<string, DerObjectIdentifier> FieldOids = new(StringComparer.OrdinalIgnoreCase)
    {
        ["CN"] = X509Name.CN,
        ["O"] = X509Name.O,
        ["OU"] = X509Name.OU,
        ["C"] = X509Name.C,
        ["ST"] = X509Name.ST,
        ["L"] = X509Name.L,
        ["E"] = X509Name.EmailAddress,
        ["SERIALNUMBER"] = X509Name.SerialNumber,
        ["DC"] = X509Name.DC,
        ["UID"] = X509Name.UID,
        ["T"] = X509Name.T,
        ["STREET"] = X509Name.Street,
    };

    /// <summary>
    /// Whether a request profile bound to <paramref name="requestProfileCaId"/> may be used with a
    /// signing profile that issues from <paramref name="issuingCaId"/>: an unbound request profile
    /// goes with any signing profile, a bound one only with a signing profile of its own CA.
    /// <paramref name="issuingCaId"/> is null for a signing profile with no issuer, or whose
    /// issuer is no live CA's certificate. <see cref="SettleSubmissionAsync"/> refuses a
    /// submission on this rule, and the self-service lists offer only what it admits.
    /// </summary>
    /// <param name="requestProfileCaId">The CA the request profile is bound to, or null.</param>
    /// <param name="issuingCaId">The CA the signing profile issues from, or null.</param>
    public static bool BindingAdmits(Guid? requestProfileCaId, Guid? issuingCaId)
        => requestProfileCaId == null || requestProfileCaId == issuingCaId;

    /// <summary>
    /// Checks a request submitted through the console or its API before it is stored, and
    /// returns the subject fields the profile supplies: each field it fixes, and each field it
    /// gives a default for that the request left out. The caller adds them to the request. The
    /// request profile must exist and, when it is bound to a CA, be bound to the CA of
    /// <paramref name="signingProfileId"/>; the certificate profile must be one the request
    /// profile names (<see cref="RequestProfileCertProfiles.WhyNotAllowedAsync"/>, the rule tokens and
    /// protocol configurations share; the refusal names only the allowed profiles the signing
    /// profile's CA can use); and the names,
    /// with the supplied fields in place, must satisfy the profile's rules. A request profile
    /// that names no certificate profile takes any for an operator and none for a self-service
    /// requester. Throws <see cref="ConfigurationValidationException"/>
    /// (<see cref="ErrorCodes.RequestProfileRefused"/>) otherwise. Before any of that, a
    /// certificate profile the system keeps for its own certificates is refused to everyone
    /// (<see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>,
    /// <see cref="ErrorCodes.InfrastructureProfileAsDefault"/>): only person-submitted requests
    /// come through here. A value the profile supplies that a certificate cannot carry
    /// (<see cref="NotCarriedError(string, string)"/>) refuses the request too.
    /// </summary>
    /// <param name="requestProfileId">The request profile the request is made under.</param>
    /// <param name="certProfileId">The certificate profile the request names.</param>
    /// <param name="signingProfileId">The signing profile the request names.</param>
    /// <param name="selfService">True for a requester's own request, false for an operator's.</param>
    /// <param name="subject">The subject fields as the certificate would carry them, before the profile's own values.</param>
    /// <param name="sans">The subject alternative names, each as <c>TYPE:value</c>.</param>
    public async Task<Dictionary<string, string>> SettleSubmissionAsync(
        Guid requestProfileId, Guid certProfileId, Guid signingProfileId, bool selfService,
        IReadOnlyList<KeyValuePair<string, string>> subject, IReadOnlyList<string> sans)
    {
        await InfrastructureCertProfiles.EnsureRequestableAsync(db, certProfileId);
        return await SettleCheckedAsync(requestProfileId, certProfileId, signingProfileId, selfService, subject, sans);
    }

    /// <summary><see cref="SettleSubmissionAsync"/> once the certificate profile has passed <see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>.</summary>
    private async Task<Dictionary<string, string>> SettleCheckedAsync(
        Guid requestProfileId, Guid certProfileId, Guid signingProfileId, bool selfService,
        IReadOnlyList<KeyValuePair<string, string>> subject, IReadOnlyList<string> sans)
    {
        EnsureAsciiWhereIa5(subject, sans);
        var profile = await LoadAsync(requestProfileId)
            ?? throw new ConfigurationValidationException("The request profile does not exist.", ErrorCodes.RequestProfileRefused);

        var boundCaId = await db.RequestProfiles.AsNoTracking()
            .Where(p => p.Id == requestProfileId)
            .Select(p => p.CertificateAuthorityId)
            .FirstOrDefaultAsync();
        if (boundCaId != null)
        {
            var issuerId = await db.SigningProfiles.AsNoTracking()
                .Where(sp => sp.Id == signingProfileId)
                .Select(sp => sp.IssuerId)
                .FirstOrDefaultAsync();
            var caId = issuerId == null ? (Guid?)null : await db.CertificateAuthorities.AsNoTracking()
                .Where(ca => ca.CertificateId == issuerId)
                .Select(ca => (Guid?)ca.Id)
                .FirstOrDefaultAsync();
            if (!BindingAdmits(boundCaId, caId))
                throw Refused(profile, "it belongs to another CA than the signing profile issues from");
        }

        var designated = RequestProfileCertProfiles.DesignatedIds(profile.DefaultCertProfileId, profile.AllowedCertProfileIds);
        if (designated.Count == 0 && selfService)
            throw Refused(profile, "it names no certificate profile, so it cannot be used for a self-service request until an administrator sets one");
        if (designated.Count > 0
            && await RequestProfileCertProfiles.WhyNotAllowedAsync(db, profile.DefaultCertProfileId, profile.AllowedCertProfileIds, certProfileId,
                await UsableForSigningProfileAsync(signingProfileId)) is string notAllowed)
            throw Refused(profile, notAllowed);

        var (settled, supplied) = Settle(profile, subject);
        foreach (var (field, value) in supplied)
            if (NotCarriedError(field, value) is string notCarried)
                throw Refused(profile, $"the value it supplies for '{field}' cannot be issued: {notCarried.TrimEnd('.')}");
        if (WhyNamesRefused(profile, settled, sans) is string why)
            throw Refused(profile, why);
        return supplied;
    }

    /// <summary>
    /// <see cref="SettleSubmissionAsync"/> for a request whose key the CA generates: the subject
    /// is the fields the caller typed, each named as a rule names one (any other name is refused,
    /// <see cref="SubjectNameOf"/>, and so is a value the certificate would not carry as typed), and
    /// the checks run on the name they build. Returns the
    /// subject to build the CSR from (<see cref="SubjectDnOf"/>), with the profile's own values in place.
    /// </summary>
    public async Task<Dictionary<string, string>> SettleKeyRequestAsync(
        Guid requestProfileId, Guid certProfileId, Guid signingProfileId, bool selfService,
        IReadOnlyDictionary<string, string> subject, IEnumerable<SanOverride>? sans)
    {
        // The rules are asked of the name the fields build, so a field named any other way than a
        // rule names it cannot pass one by.
        var supplied = await SettleSubmissionAsync(requestProfileId, certProfileId, signingProfileId, selfService,
            FieldsOf(SubjectNameOf(subject)), SanStrings(sans));
        var settled = new Dictionary<string, string>(subject, StringComparer.OrdinalIgnoreCase);
        foreach (var (field, value) in supplied)
        {
            foreach (var key in settled.Keys.Where(k => Canonical(k) == field).ToList())
                settled.Remove(key);
            settled[field] = value;
        }
        return settled;
    }

    /// <summary>
    /// <see cref="SettleSubmissionAsync"/> for an uploaded CSR: the names are the CSR's with the
    /// caller's overrides applied, as issuance will apply them. The caller's overrides are first
    /// held to the by-hand rules and put in stored form (<see cref="StoredSubjectOverrides"/>).
    /// The subject issuance would build must carry each of its values as given
    /// (<see cref="EnsureCarried"/>), the CSR's own among them: overrides encode those again.
    /// Returns the subject overrides to store: the caller's, with the profile's own values added. A CSR that cannot be read is
    /// left to the upload, which refuses it; a certificate profile the system keeps for its own
    /// certificates is refused first, whatever the CSR.
    /// </summary>
    public async Task<Dictionary<string, string>?> SettleUploadAsync(
        Guid requestProfileId, Guid certProfileId, Guid signingProfileId, bool selfService,
        string csrPem, Dictionary<string, string>? subjectOverrides, List<SanOverride>? sanOverrides)
    {
        await InfrastructureCertProfiles.EnsureRequestableAsync(db, certProfileId);
        // The caller's overrides, held to the by-hand rules and stored as text.
        subjectOverrides = subjectOverrides is { Count: > 0 } ? StoredSubjectOverrides(subjectOverrides, refuseEmpty: true) : subjectOverrides;
        X509Name csrSubject;
        List<string> csrSans;
        try
        {
            using var reader = new StringReader(csrPem);
            if (new PemReader(reader).ReadObject() is not Pkcs10CertificationRequest csr)
                return subjectOverrides;
            csrSans = CertificateUtil.ParseCsr(csrPem).SubjectAlternativeNames ?? [];
            var asStored = new CertRequestEntity { SubjectAlternativeNames = JsonSerializer.Serialize(csrSans) };
            csrSubject = CertificateBuilderService.SubjectOf(csr, asStored);
        }
        catch (Exception e) when (e is IOException or FormatException or ArgumentException or InvalidOperationException
            or Org.BouncyCastle.Security.GeneralSecurityException or Org.BouncyCastle.Security.SecurityUtilityException)
        {
            // A key that does not decode (InvalidKeyException for a Composite ML-DSA key) is a CSR that cannot be read.
            return subjectOverrides;
        }
        // Outside the catch: an override issuance would refuse is refused here, never taken for a CSR that cannot be read.
        var subject = CarriedSubject(csrSubject, subjectOverrides);

        var sans = sanOverrides is { Count: > 0 } ? SanStrings(sanOverrides) : csrSans;
        var supplied = await SettleCheckedAsync(requestProfileId, certProfileId, signingProfileId, selfService, FieldsOf(subject), sans);
        if (supplied.Count == 0)
            return subjectOverrides;
        var overrides = new Dictionary<string, string>(subjectOverrides ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var (field, value) in supplied)
        {
            foreach (var key in overrides.Keys.Where(k => Canonical(k) == field).ToList())
                overrides.Remove(key);
            // Overrides hold the value converter's input form, so a profile's value is text.
            overrides[field] = SubjectDnText.AsConverterInput(value);
        }
        CarriedSubject(csrSubject, overrides);
        return overrides;
    }

    /// <summary>
    /// <see cref="SettleSubmissionAsync"/> for a request made from a subject DN string. The string
    /// is held to plain fields: each attribute one a rule names, one to a relative name, and each
    /// value text as written (none hex-encoded with '#', none beginning with '#') that a
    /// certificate can carry (<see cref="EnsureCarried"/>), so the checks
    /// read what the certificate will carry. Returns the
    /// subject DN to build the CSR from, with the profile's own values in place.
    /// </summary>
    public async Task<string> SettleSubjectNameAsync(
        Guid requestProfileId, Guid certProfileId, Guid signingProfileId, bool selfService,
        string subjectName, IReadOnlyList<string>? sans)
    {
        X509Name subject;
        try
        {
            subject = new X509Name(subjectName);
        }
        catch (Exception e) when (SubjectDnText.IsNameRefusal(e))
        {
            throw new InvalidRequestException($"The subject '{subjectName}' is not a distinguished name.");
        }
        EnsureCarried(subject);
        EnsureWrittenAsFields(subject);
        var supplied = await SettleSubmissionAsync(requestProfileId, certProfileId, signingProfileId, selfService, FieldsOf(subject), sans ?? []);
        if (supplied.Count == 0)
            return ReadingBackAs(subjectName, subject);
        var settled = CertificateIssuanceService.ApplySubjectOverrides(subject,
            JsonSerializer.Serialize(supplied.ToDictionary(f => f.Key, f => SubjectDnText.AsConverterInput(f.Value))));
        return ReadingBackAs(settled.ToString(), settled);
    }

    /// <summary>
    /// <paramref name="text"/>, once it is known to parse to the attributes of
    /// <paramref name="name"/>, the name that was checked: the CSR is built by parsing the text
    /// again, and BouncyCastle's parser trims a value and reads one that then begins with '#' as
    /// encoded bytes, so a string that reads back differently is refused with
    /// <see cref="InvalidRequestException"/> rather than built.
    /// </summary>
    /// <param name="text">The distinguished name string to be returned.</param>
    /// <param name="name">The name the checks ran on.</param>
    private static string ReadingBackAs(string text, X509Name name)
    {
        List<KeyValuePair<DerObjectIdentifier, string>> readBack;
        try
        {
            readBack = SubjectDnText.EncodedValues(new X509Name(text));
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or FormatException)
        {
            readBack = [];
        }
        if (!SubjectDnText.EncodedValues(name).SequenceEqual(readBack))
            throw new InvalidRequestException(
                "A subject value does not read back as given once written as a distinguished name. Remove leading or trailing spaces and special characters.",
                ErrorCodes.RequestInvalid);
        return text;
    }

    /// <summary>
    /// Refuses a request made by hand whose email address, DNS name or URI (a subject alternative
    /// name, or the subject's E or DC) is outside ASCII (<see cref="SanShapeValidator.NotAsciiError"/>):
    /// the certificate carries each as IA5 text and would name something else. Throws
    /// <see cref="InvalidRequestException"/> (<see cref="ErrorCodes.SubjectDnOverrideInvalid"/> for
    /// the subject, <see cref="ErrorCodes.SanOverrideInvalid"/> for a name).
    /// </summary>
    internal static void EnsureAsciiWhereIa5(IReadOnlyList<KeyValuePair<string, string>> subject, IReadOnlyList<string> sans)
    {
        foreach (var (field, value) in subject)
            if (SanShapeValidator.SubjectFieldShape(field, value) is string subjectError)
                throw new InvalidRequestException(subjectError, ErrorCodes.SubjectDnOverrideInvalid);
        foreach (var san in sans)
        {
            var colon = san.IndexOf(':');
            if (colon <= 0) continue;
            var type = san[..colon].Trim().ToUpperInvariant();
            if (type is "DNS" or "EMAIL" or "RFC822" or "URI" && SanShapeValidator.NotAsciiError(type, san[(colon + 1)..].Trim()) is string sanError)
                throw new InvalidRequestException(sanError, ErrorCodes.SanOverrideInvalid);
        }
    }

    /// <summary>
    /// Refuses, with <see cref="InvalidRequestException"/>
    /// (<see cref="ErrorCodes.SubjectDnOverrideInvalid"/>), a subject with a value its certificate
    /// would not carry as given (<see cref="NotCarriedError(X509Name)"/>), or one that cannot be
    /// encoded at all. A name read from its encoding, as a CSR's is, always passes.
    /// </summary>
    /// <param name="subject">The subject as it would be encoded.</param>
    internal static void EnsureCarried(X509Name subject)
    {
        string? error;
        try
        {
            error = NotCarriedError(subject);
        }
        catch (Exception e) when (SubjectDnText.IsNameRefusal(e))
        {
            error = $"The subject cannot be issued: {e.Message}";
        }
        if (error != null)
            throw new InvalidRequestException(error, ErrorCodes.SubjectDnOverrideInvalid);
    }

    /// <summary>
    /// Why <paramref name="subject"/> would not be carried as given, naming the first field whose
    /// characters its string type cannot hold (<see cref="SubjectDnText.NotCarried"/>), or null.
    /// </summary>
    /// <param name="subject">The subject as it would be encoded.</param>
    internal static string? NotCarriedError(X509Name subject)
    {
        foreach (var (oid, text) in SubjectDnText.NotCarried(subject))
        {
            var field = FieldNameOf(oid);
            return SanShapeValidator.SubjectFieldShape(field, text)
                ?? $"The subject field '{field}' cannot hold '{text}': a certificate carries it as ASCII text only. Give it without other characters.";
        }
        return null;
    }

    /// <summary>
    /// <see cref="NotCarriedError(X509Name)"/> for one field, named as a rule names it, and its
    /// text; also why the field cannot be encoded with it at all (a country that is not two
    /// characters, a common name over 64). Null for a field no rule names. BouncyCastle refuses such
    /// text with an <see cref="ArgumentException"/>, broken surrogate pairs included.
    /// </summary>
    /// <param name="field">The field.</param>
    /// <param name="value">Its text.</param>
    internal static string? NotCarriedError(string field, string value)
    {
        if (!FieldOids.TryGetValue(Canonical(field), out var oid))
            return null;
        try
        {
            return NotCarriedError(new X509Name([oid], [SubjectDnText.AsConverterInput(value)]));
        }
        catch (ArgumentException e)
        {
            return $"The subject field '{Canonical(field)}' cannot hold '{value}': {e.Message}";
        }
    }

    /// <summary>
    /// Why a request profile with <paramref name="rules"/> cannot be saved: the first fixed or
    /// default value the certificate cannot carry (<see cref="NotCarriedError(string, string)"/>),
    /// naming its rule and field; null when there is none. Every request the value is supplied to
    /// would be refused.
    /// </summary>
    /// <param name="rules">The profile's subject rules, or null.</param>
    public static string? SuppliedValueError(IReadOnlyList<SubjectDnFieldRule>? rules)
    {
        for (var i = 0; i < (rules?.Count ?? 0); i++)
        {
            foreach (var (name, value) in new[] { ("fixedValue", rules![i]?.FixedValue), ("defaultValue", rules[i]?.DefaultValue) })
                if (!string.IsNullOrEmpty(value) && NotCarriedError(rules[i].Field, value) is string error)
                    return $"subjectDnRules[{i}] ({Canonical(rules[i].Field)}): {name}: {error}";
        }
        return null;
    }

    /// <summary>
    /// <paramref name="csrSubject"/> with <paramref name="overrides"/> applied as issuance applies
    /// them, once it is known to carry each value as given (<see cref="EnsureCarried"/>). A subject
    /// that cannot be built is refused with <see cref="InvalidRequestException"/>.
    /// </summary>
    /// <param name="csrSubject">The CSR's subject.</param>
    /// <param name="overrides">The overrides as they would be stored, or null.</param>
    private static X509Name CarriedSubject(X509Name csrSubject, Dictionary<string, string>? overrides)
    {
        try
        {
            var subject = CertificateIssuanceService.ApplySubjectOverrides(
                csrSubject, overrides is { Count: > 0 } ? JsonSerializer.Serialize(overrides) : null);
            EnsureCarried(subject);
            return subject;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            throw new InvalidRequestException($"The subject cannot be issued: {e.Message}", ErrorCodes.RequestInvalid);
        }
    }

    private static List<string> SanStrings(IEnumerable<SanOverride>? sans)
        => (sans ?? [])
            .Where(s => !string.IsNullOrWhiteSpace(s.Value))
            .Select(s => SanOverrideJson.Format(s.Type ?? string.Empty, s.Value))
            .ToList();

    /// <summary>
    /// The subject overrides an enrollment protocol's request needs for its certificate to carry
    /// what the profile settled when the request arrived: each field the profile fixes or gives
    /// a default for, and the common name of <paramref name="settledSubject"/> when the subject
    /// issuance would build has none. Issuance builds the subject from the CSR, so without these
    /// the profile's values were checked and then left out of the certificate. Null when nothing is
    /// needed, or when the request holds no PKCS#10 CSR (CMP, whose subject is the stored one).
    /// </summary>
    /// <param name="profile">The effective request profile.</param>
    /// <param name="csrPem">The request's CSR.</param>
    /// <param name="sansJson">The request's SANs, as stored.</param>
    /// <param name="settledSubject">The subject the protocol's own validation settled on, as stored on the request.</param>
    public static string? ProtocolSubjectOverrides(EffectiveRequestProfile profile, string? csrPem, string? sansJson, string? settledSubject)
    {
        if (string.IsNullOrWhiteSpace(csrPem) || csrPem.Contains(CmpPublicKeyMarker, StringComparison.Ordinal))
            return null;
        var commonName = RequestProfileValidationService.ParseSubjectDn(settledSubject ?? string.Empty).GetValueOrDefault("CN");
        List<KeyValuePair<string, string>> fields;
        try
        {
            using var reader = new StringReader(csrPem);
            if (new PemReader(reader).ReadObject() is not Pkcs10CertificationRequest csr)
                return null;
            fields = FieldsOf(CertificateBuilderService.SubjectOf(csr, new CertRequestEntity { SubjectAlternativeNames = sansJson }));
        }
        catch (Exception e) when (e is IOException or FormatException or ArgumentException or InvalidOperationException)
        {
            return null;
        }

        var (settled, supplied) = Settle(profile, fields);
        if (!string.IsNullOrEmpty(commonName) && !settled.Any(f => Canonical(f.Key) == "CN"))
            supplied["CN"] = commonName;
        // Overrides hold the value converter's input form, so each value is text.
        return supplied.Count == 0 ? null
            : JsonSerializer.Serialize(supplied.ToDictionary(f => f.Key, f => SubjectDnText.AsConverterInput(f.Value)));
    }

    /// <summary>
    /// Subject overrides that make the certificate carry exactly <paramref name="settledSubject"/>,
    /// whatever the CSR's own subject says: every field of the settled subject, marked with
    /// <see cref="CertificateIssuanceService.ReplaceSubjectKey"/> so issuance drops the CSR's
    /// components instead of keeping those the overrides do not name. Used when a protocol settled
    /// the subject itself (<see cref="ModularCA.Shared.Enrollment.EnrollmentRequestMaterial.SubjectReplacesCsr"/>).
    /// A field that appears more than once keeps its last value. A value its field cannot carry
    /// (<see cref="SubjectDnText.NotCarried"/>) is kept as given, so issuance refuses it.
    /// </summary>
    /// <param name="settledSubject">The subject as the request row records it.</param>
    /// <returns>The overrides, as the request row stores them.</returns>
    public static string ReplacingSubjectOverrides(string? settledSubject)
    {
        var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [CertificateIssuanceService.ReplaceSubjectKey] = "replace",
        };
        // Each value in the converter's input form: a text value as text, a leading '#' included,
        // and any other value as the hex of its DER, so the subject is carried as settled.
        var subject = new X509Name(settledSubject ?? string.Empty);
        foreach (var rdn in Asn1Sequence.GetInstance(subject.ToAsn1Object()))
        {
            foreach (var element in Asn1Set.GetInstance(rdn))
            {
                var attribute = Asn1Sequence.GetInstance(element);
                var oid = DerObjectIdentifier.GetInstance(attribute[0]);
                var value = attribute[1].ToAsn1Object();
                overrides[FieldNameOf(oid)] = value is IAsn1String text && value is not DerUniversalString
                    ? SubjectDnText.AsConverterInput(text.GetString())
                    : "#" + Org.BouncyCastle.Utilities.Encoders.Hex.ToHexString(value.GetEncoded());
            }
        }
        foreach (var (oid, text) in SubjectDnText.NotCarried(subject))
            overrides[FieldNameOf(oid)] = SubjectDnText.AsConverterInput(text);
        return JsonSerializer.Serialize(overrides);
    }

    /// <summary>The marker of a CMP request, which stores a public key where the others store a CSR.</summary>
    private const string CmpPublicKeyMarker = CertificateRequestKey.CmpMarker;

    /// <summary>
    /// Why the stored request <paramref name="request"/> no longer satisfies the request profile
    /// it was made under, or null when it does, when it was made under none, or when its names
    /// cannot be read here (issuance reads them again and decides). The names are the ones the
    /// certificate would carry: the request's own with its overrides applied. A value the
    /// certificate would not carry as given (<see cref="NotCarriedError(X509Name)"/>) is a refusal.
    /// </summary>
    public async Task<string?> WhyRefusedAsync(CertRequestEntity request)
    {
        if (request.RequestProfileId is not Guid profileId)
            return null;
        X509Name subject;
        try
        {
            subject = CertificateIssuanceService.ApplySubjectOverrides(StoredSubject(request), request.SubjectOverrides);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or IOException or FormatException)
        {
            return null;
        }
        return await WhyRefusedAsync(profileId, subject,
            CertificateIssuanceService.ApplySanOverrides(request.SubjectAlternativeNames, request.SanOverrides));
    }

    /// <summary>
    /// Refuses, at issuance, a request whose final names do not satisfy the request profile it
    /// was made under (<see cref="ConfigurationValidationException"/>,
    /// <see cref="ErrorCodes.RequestProfileRefused"/>). A request made under no profile passes.
    /// </summary>
    /// <param name="request">The request being issued.</param>
    /// <param name="subject">The subject the certificate will carry, overrides applied.</param>
    /// <param name="sansJson">The subject alternative names it will carry, as a JSON array of <c>TYPE:value</c>.</param>
    public async Task EnsureSatisfiedAsync(CertRequestEntity request, X509Name subject, string? sansJson)
    {
        if (request.RequestProfileId is not Guid profileId)
            return;
        if (await WhyRefusedAsync(profileId, subject, sansJson) is string why)
            throw new ConfigurationValidationException(why, ErrorCodes.RequestProfileRefused);
    }

    /// <summary>
    /// Refuses to move <paramref name="request"/> to <paramref name="issuingCaId"/> when the
    /// request profile it was made under is bound to another CA (<see cref="BindingAdmits"/>),
    /// with <see cref="ErrorCodes.RequestProfileRefused"/>. A request made under no profile, or
    /// under one that no longer exists, passes here: the names are still held to it at issuance.
    /// </summary>
    /// <param name="request">The request whose certificate is reissued under another signing profile.</param>
    /// <param name="issuingCaId">The CA that would sign.</param>
    public async Task EnsureBindingAdmitsAsync(CertRequestEntity request, Guid issuingCaId)
    {
        if (request.RequestProfileId is not Guid profileId)
            return;
        var bound = await db.RequestProfiles.AsNoTracking()
            .Where(p => p.Id == profileId)
            .Select(p => new { p.Name, p.CertificateAuthorityId })
            .FirstOrDefaultAsync();
        if (bound != null && !BindingAdmits(bound.CertificateAuthorityId, issuingCaId))
            throw new ConfigurationValidationException(
                $"The request profile '{bound.Name}' does not permit this request: it belongs to another CA than the signing profile issues from.",
                ErrorCodes.RequestProfileRefused);
    }

    /// <summary>
    /// Whether a certificate issued, renewed or reissued without a person asking for it has to
    /// wait for approval instead: its request was made under a request profile that requires
    /// approval, or, when it was made under none, a request profile that requires approval
    /// designates its certificate profile (<see cref="ApprovalByDesignationAsync"/>). The
    /// scheduled renewal and the bulk reissue ask here and hold such a certificate for approval;
    /// cert-manager and a protocol whose CA configuration names no request profile ask here and
    /// refuse the request before a row is written.
    /// </summary>
    /// <param name="requestProfileId">The request profile the certificate's request was made under, if any.</param>
    /// <param name="certProfileId">The certificate profile it was issued under.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <param name="caId">
    /// The CA that would issue, when the caller knows it: a request profile whose allowed list
    /// cannot be read then counts only when it is unbound or bound to that CA. Null counts every one.
    /// </param>
    public async Task<bool> UnattendedIssuanceNeedsApprovalAsync(Guid? requestProfileId, Guid certProfileId,
        CancellationToken cancellationToken = default, Guid? caId = null)
    {
        if (requestProfileId != null)
            return await InitialStatusAsync(requestProfileId) != PendingStatus;
        return await ApprovalByDesignationAsync(certProfileId, byHand: false, caId, cancellationToken);
    }

    /// <summary>
    /// Whether a request made under no request profile needs approval for its certificate
    /// profile: some request profile designates <paramref name="certProfileId"/>, as its default
    /// or among the profiles it allows (<see cref="RequestProfileCertProfiles.DesignatedIds"/>),
    /// that with inheritance applied requires approval, or, for a request made by hand
    /// (<paramref name="byHand"/>), that EST, SCEP or CMP uses (<see cref="ProtocolProfileIdsAsync"/>).
    /// A profile whose inheritance cannot be resolved is read from its own row. Such a profile
    /// whose allowed list cannot be read is taken to designate every certificate profile, so the
    /// answer is that approval is needed, when it could serve <paramref name="caId"/> (unbound, or
    /// bound to that CA) or no CA is given.
    /// </summary>
    /// <param name="certProfileId">The request's certificate profile.</param>
    /// <param name="byHand">Whether the request is made by hand, in the console or through the request API.</param>
    /// <param name="caId">The CA that would issue, when known.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    private async Task<bool> ApprovalByDesignationAsync(Guid certProfileId, bool byHand, Guid? caId = null, CancellationToken cancellationToken = default)
    {
        var rows = await db.RequestProfiles.AsNoTracking()
            .Select(rp => new { rp.Id, rp.RequireApproval, rp.DefaultCertProfileId, rp.AllowedCertProfileIds, rp.CertificateAuthorityId })
            .ToListAsync(cancellationToken);
        var protocolUsed = byHand ? await ProtocolProfileIdsAsync(cancellationToken) : [];
        foreach (var row in rows)
        {
            bool requires;
            Guid? defaultId;
            string? allowed;
            try
            {
                var effective = await profiles.ResolveRequestProfileAsync(row.Id);
                requires = effective.RequireApproval;
                (defaultId, allowed) = (effective.DefaultCertProfileId, effective.AllowedCertProfileIds);
            }
            catch (InvalidOperationException)
            {
                requires = row.RequireApproval;
                (defaultId, allowed) = (row.DefaultCertProfileId, row.AllowedCertProfileIds);
            }
            var servesCa = caId == null || row.CertificateAuthorityId == null || row.CertificateAuthorityId == caId;
            if ((requires || protocolUsed.Contains(row.Id))
                && ((servesCa && RequestProfileCertProfiles.AllowedListUnreadable(allowed))
                    || RequestProfileCertProfiles.DesignatedIds(defaultId, allowed).Contains(certProfileId)))
                return true;
        }
        return false;
    }

    /// <summary>
    /// The status a new request made under <paramref name="requestProfileId"/> starts in:
    /// <c>PendingApproval</c> when its effective profile requires approval, <c>Pending</c>
    /// otherwise, under no profile, or under one that no longer exists.
    /// </summary>
    /// <param name="requestProfileId">The request profile the request is made under.</param>
    public async Task<string> InitialStatusAsync(Guid? requestProfileId)
        => requestProfileId is Guid id && await LoadAsync(id) is { RequireApproval: true } ? PendingApprovalStatus : PendingStatus;

    /// <summary>
    /// Whether open requests made under each of <paramref name="requestProfileIds"/> need approval
    /// before they are issued: true for a profile whose effective rules require approval, false for
    /// one that requires none or no longer exists (<see cref="InitialStatusAsync"/>).
    /// </summary>
    /// <param name="requestProfileIds">The request profiles, each once.</param>
    public async Task<Dictionary<Guid, bool>> RequireApprovalAsync(IEnumerable<Guid> requestProfileIds)
    {
        var answer = new Dictionary<Guid, bool>();
        foreach (var id in requestProfileIds.Distinct())
            answer[id] = await InitialStatusAsync(id) != PendingStatus;
        return answer;
    }

    /// <summary>
    /// Whether a request in <paramref name="status"/> waits for approval before it can be issued:
    /// <c>PendingApproval</c> and <c>PartiallyApproved</c> always (a request made by hand that
    /// needed approval was stored so, <see cref="InitialStatusByHandAsync"/>), and <c>Pending</c>
    /// when its request profile now requires approval (issuance refuses it until it is approved,
    /// <see cref="EnsureApprovedAsync"/>). A <c>Pending</c> request under a profile that requires
    /// none waits only to be issued.
    /// </summary>
    /// <param name="status">The request's status.</param>
    /// <param name="requestProfileId">The request profile it was made under, or null.</param>
    /// <param name="profileRequiresApproval">The answer of <see cref="RequireApprovalAsync"/> for the request profiles in question.</param>
    public static bool AwaitsApproval(string status, Guid? requestProfileId, IReadOnlyDictionary<Guid, bool> profileRequiresApproval)
        => status is "PendingApproval" or "PartiallyApproved"
            || (status == PendingStatus && requestProfileId is Guid id && profileRequiresApproval.TryGetValue(id, out var requires) && requires);

    /// <summary>
    /// Refuses to issue <paramref name="request"/> while its request profile requires approval
    /// and the request has not been approved, whichever route it arrived by and whatever status
    /// it was stored with. Throws <see cref="ConfigurationValidationException"/>
    /// (<see cref="ErrorCodes.RequestProfileRefused"/>). A request made by hand that needs
    /// approval for another reason (<see cref="ByHandNeedsApprovalAsync"/>) is stored as
    /// <c>PendingApproval</c>, which issuance does not take until it is approved.
    /// </summary>
    /// <param name="request">The request about to be issued.</param>
    public async Task EnsureApprovedAsync(CertRequestEntity request)
    {
        if (request.RequestProfileId is not Guid id || request.Status == ApprovedStatus)
            return;
        if (await LoadAsync(id) is { RequireApproval: true } profile)
            throw new ConfigurationValidationException(
                $"The request profile '{profile.Name}' requires approval, and this request has not been approved.", ErrorCodes.RequestProfileRefused);
    }

    /// <summary>
    /// The protocols whose own check stands in for an approver: a client credential (EST's
    /// authentication, SCEP's challenge password, CMP's message protection) that a request made by
    /// hand under the same request profile does not pass. ACME is not one of them: its request
    /// profile, the generic Web TLS, needs no approval by hand either.
    /// </summary>
    public static readonly IReadOnlyList<string> ProtocolsStandingInForApproval = ["EST", "SCEP", "CMP"];

    /// <summary>
    /// The request profiles a protocol of <see cref="ProtocolsStandingInForApproval"/> uses: named
    /// by a CA's configuration of that protocol (switched on or not) or by a default for new CAs,
    /// together with every ancestor and every descendant of a named profile along its inheritance
    /// links, so a request made by hand under a parent or a child of the profile a protocol names
    /// is held as one under that profile is.
    /// </summary>
    public async Task<HashSet<Guid>> ProtocolProfileIdsAsync(CancellationToken cancellationToken = default)
    {
        var named = await NamedByProtocolAsync(cancellationToken);
        if (named.Count == 0)
            return named;
        var links = await db.RequestProfiles.AsNoTracking()
            .Select(rp => new { rp.Id, rp.InheritsFromId })
            .ToListAsync(cancellationToken);
        var parentOf = links.Where(l => l.InheritsFromId != null).ToDictionary(l => l.Id, l => l.InheritsFromId!.Value);
        var childrenOf = links.Where(l => l.InheritsFromId != null).ToLookup(l => l.InheritsFromId!.Value, l => l.Id);
        var used = new HashSet<Guid>(named);
        foreach (var id in named)
        {
            // Up the chain; the set stops a cycle.
            for (var at = id; parentOf.TryGetValue(at, out var parent) && used.Add(parent);)
                at = parent;
            var below = new Queue<Guid>([id]);
            while (below.Count > 0)
                foreach (var child in childrenOf[below.Dequeue()])
                    if (used.Add(child))
                        below.Enqueue(child);
        }
        return used;
    }

    /// <summary>
    /// The request profiles a CA's configuration of a protocol of
    /// <see cref="ProtocolsStandingInForApproval"/> (switched on or not) or a default for new CAs names.
    /// </summary>
    private async Task<HashSet<Guid>> NamedByProtocolAsync(CancellationToken cancellationToken)
    {
        var protocols = ProtocolsStandingInForApproval.ToList();
        var configured = await db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.RequestProfileId != null && protocols.Contains(c.Protocol.ToUpper()))
            .Select(c => c.RequestProfileId!.Value)
            .ToListAsync(cancellationToken);
        var defaults = await db.ProtocolDefaults.AsNoTracking()
            .Where(d => d.RequestProfileId != null && protocols.Contains(d.Protocol.ToUpper()))
            .Select(d => d.RequestProfileId!.Value)
            .ToListAsync(cancellationToken);
        return [.. configured, .. defaults];
    }

    /// <summary>
    /// Whether a request made by hand (in the console, or through the management or self-service
    /// request API) needs an approver other than the requester: its request profile requires
    /// approval; or a protocol whose own check stands in for an approver uses that profile
    /// (<see cref="ProtocolProfileIdsAsync"/>), a check a request made by hand skips; or, made
    /// under no request profile, a request profile that requires approval or that such a protocol
    /// uses designates its certificate profile (<see cref="ApprovalByDesignationAsync"/>). The answer is recorded as
    /// the request's status when it is stored (<see cref="InitialStatusByHandAsync"/>), so only the
    /// places a person submits through ask here. Nothing
    /// a protocol, the scheduled renewal, the bulk reissue, the integration API, cert-manager or
    /// the public enrollment page submits is asked here.
    /// </summary>
    /// <param name="requestProfileId">The request profile it is made under, or null.</param>
    /// <param name="certProfileId">Its certificate profile, or null.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task<bool> ByHandNeedsApprovalAsync(Guid? requestProfileId, Guid? certProfileId, CancellationToken cancellationToken = default)
    {
        if (requestProfileId is Guid id)
            return await InitialStatusAsync(id) != PendingStatus
                || (await ProtocolProfileIdsAsync(cancellationToken)).Contains(id);
        return certProfileId is Guid cp && await ApprovalByDesignationAsync(cp, byHand: true, cancellationToken: cancellationToken);
    }

    /// <summary>
    /// The status a request made by hand starts in: <c>PendingApproval</c> when it needs an
    /// approver (<see cref="ByHandNeedsApprovalAsync"/>), <c>Pending</c> otherwise. Issuance takes
    /// a <c>PendingApproval</c> request only once it is approved, so the status records the rule.
    /// </summary>
    /// <param name="requestProfileId">The request profile it is made under, or null.</param>
    /// <param name="certProfileId">Its certificate profile, or null.</param>
    public async Task<string> InitialStatusByHandAsync(Guid? requestProfileId, Guid? certProfileId)
        => await ByHandNeedsApprovalAsync(requestProfileId, certProfileId) ? PendingApprovalStatus : PendingStatus;

    private const string PendingStatus = "Pending";
    private const string PendingApprovalStatus = "PendingApproval";
    private const string ApprovedStatus = "Approved";

    private async Task<string?> WhyRefusedAsync(Guid profileId, X509Name subject, string? sansJson)
    {
        var profile = await LoadAsync(profileId);
        if (profile == null)
            return "The request profile this request was made under no longer exists.";
        if (NotCarriedError(subject) is string notCarried)
            return Message(profile, notCarried.TrimEnd('.'));
        return WhyNamesRefused(profile, FieldsOf(subject), ReadSans(sansJson)) is string why
            ? Message(profile, why)
            : null;
    }

    /// <summary>
    /// The certificate profiles the CA <paramref name="signingProfileId"/> issues from can use
    /// (<see cref="RequestProfileCertProfiles.UsableIdsAsync"/>), so a refusal names no profile of
    /// another scope; instance-wide ones only for a signing profile that issues from no live CA.
    /// </summary>
    private async Task<HashSet<Guid>> UsableForSigningProfileAsync(Guid signingProfileId)
    {
        var issuerId = await db.SigningProfiles.AsNoTracking()
            .Where(sp => sp.Id == signingProfileId).Select(sp => sp.IssuerId).FirstOrDefaultAsync();
        var ca = issuerId == null ? null : await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == issuerId).Select(c => new { c.Id, c.SpaceId }).FirstOrDefaultAsync();
        return await RequestProfileCertProfiles.UsableIdsAsync(db, ca?.Id ?? Guid.Empty, ca?.SpaceId);
    }

    private async Task<EffectiveRequestProfile?> LoadAsync(Guid requestProfileId)
    {
        try
        {
            return await profiles.ResolveRequestProfileAsync(requestProfileId);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static string Message(EffectiveRequestProfile profile, string why)
        => RequestProfileCertProfiles.RefusalMessage(profile.Name, why);

    private static ConfigurationValidationException Refused(EffectiveRequestProfile profile, string why)
        => new(Message(profile, why), ErrorCodes.RequestProfileRefused);

    /// <summary>
    /// The subject a stored request asks for, before overrides: its CSR's, or its recorded subject
    /// when it holds no CSR (a CMP request, or a request for an ML-KEM key; <see cref="CertificateRequestKey"/>).
    /// </summary>
    private static X509Name StoredSubject(CertRequestEntity request)
    {
        if (CertificateRequestKey.Read(request).Kind == CertificateRequestKeyKind.Pkcs10)
        {
            using var reader = new StringReader(request.CSR);
            if (new PemReader(reader).ReadObject() is Pkcs10CertificationRequest csr)
                return CertificateBuilderService.SubjectOf(csr, request);
        }
        return new X509Name(request.Subject ?? string.Empty);
    }

    /// <summary>
    /// The subject name built from <paramref name="fields"/>, in their order, a field with a blank
    /// value left out. Each field must be named as a request profile rule names one
    /// (<see cref="RequestProfileRules.SubjectFields"/>; emailAddress and EMAIL for E, in any case);
    /// any other name, an OID among them, is refused with <see cref="InvalidRequestException"/>, and
    /// so is a value its field cannot carry as given (<see cref="NotCarriedError(string, string)"/>).
    /// The values are taken trimmed, never parsed as part of a name, and encode as that text, a
    /// leading '#' or backslash included; the name's string escapes them, so it reads back the same.
    /// </summary>
    /// <param name="fields">The subject fields, each a name and a value.</param>
    public static X509Name SubjectNameOf(IEnumerable<KeyValuePair<string, string>> fields)
    {
        var oids = new List<DerObjectIdentifier>();
        var values = new List<string>();
        foreach (var (key, value) in fields)
        {
            if (!FieldOids.TryGetValue(Canonical(key), out var oid))
                throw new InvalidRequestException(
                    $"The subject field '{key}' is not one a certificate request can name. Use one of: {string.Join(", ", RequestProfileRules.SubjectFields)}.",
                    ErrorCodes.RequestInvalid);
            if (string.IsNullOrWhiteSpace(value)) continue;
            // Taken trimmed, as a name parsed from its string is: a value with a leading tab or
            // no-break space would otherwise read back as something else from SubjectDnOf.
            var text = value.Trim();
            if (NotCarriedError(key, text) is string notCarried)
                throw new InvalidRequestException(notCarried, ErrorCodes.SubjectDnOverrideInvalid);
            oids.Add(oid);
            // In the converter's input form, so a leading '#' or backslash is text.
            values.Add(SubjectDnText.AsConverterInput(text));
        }
        return new X509Name(oids, values);
    }

    /// <summary>
    /// Refuses, with <see cref="InvalidRequestException"/>, a subject parsed from a string that is
    /// not plain fields: an attribute no rule names (an OID among them), more than one attribute
    /// in a relative name, an empty value, a value with blank characters at either end, a value
    /// that is not the text written for it (one hex-encoded with '#', or one that begins with a
    /// backslash), or one that begins with '#', which a string reads as encoded bytes unless escaped.
    /// </summary>
    /// <param name="subject">The subject as parsed.</param>
    private static void EnsureWrittenAsFields(X509Name subject)
    {
        var written = subject.GetValueList();
        var encoded = SubjectDnText.EncodedValues(subject);
        foreach (var rdn in Asn1Sequence.GetInstance(subject.ToAsn1Object()))
            if (Asn1Set.GetInstance(rdn).Count != 1)
                throw new InvalidRequestException(
                    "The subject puts more than one attribute in one relative name ('+'). Give each field on its own.",
                    ErrorCodes.RequestInvalid);
        for (var i = 0; i < encoded.Count; i++)
        {
            var (oid, value) = encoded[i];
            if (!FieldOids.ContainsValue(oid))
                throw new InvalidRequestException(
                    $"The subject attribute '{oid.Id}' is not one a certificate request can name. Use one of: {string.Join(", ", RequestProfileRules.SubjectFields)}.",
                    ErrorCodes.RequestInvalid);
            if (value.Length == 0)
                throw new InvalidRequestException(
                    "A field in the subject has no value. Give it a value or leave the field out.",
                    ErrorCodes.RequestInvalid);
            // Quoted or escaped, a value can keep leading or trailing whitespace through one parse
            // and lose it in the next, which then reads a leading '#' as encoded bytes.
            if (!string.Equals(value.Trim(), value, StringComparison.Ordinal))
                throw new InvalidRequestException(
                    "A value in the subject begins or ends with a space or other blank character. Remove it.",
                    ErrorCodes.RequestInvalid);
            if (value.StartsWith('#') || !string.Equals(value, written[i], StringComparison.Ordinal))
                throw new InvalidRequestException(
                    "A value in the subject begins with '#' or is written as encoded bytes. Give each value as plain text.",
                    ErrorCodes.RequestInvalid);
        }
    }

    /// <summary>
    /// The distinguished name string of <see cref="SubjectNameOf"/>, each value escaped, for a
    /// request built from subject fields; empty when no field has a value. A value the certificate
    /// would not carry as given is refused, as there.
    /// </summary>
    /// <param name="fields">The subject fields, each a name and a value.</param>
    public static string SubjectDnOf(IEnumerable<KeyValuePair<string, string>> fields)
    {
        var name = SubjectNameOf(fields);
        if (name.GetOidList().Count == 0)
            return string.Empty;
        // The string is parsed again to build the CSR, so it must read back as the name checked.
        return ReadingBackAs(name.ToString(), name);
    }

    /// <summary>
    /// Subject fields a person gave, as a request row stores them for issuance to apply
    /// (<see cref="CertificateIssuanceService.ApplySubjectOverrides"/>): each named as a rule names
    /// it, any other name refused; each value trimmed, held to what issuance's
    /// <see cref="DnComponentSanitizer"/> accepts, and in the value converter's input form, so
    /// it is text and a leading '#' is never read as encoded bytes; an email address or domain
    /// component outside ASCII refused (<see cref="EnsureAsciiWhereIa5"/>), and so is any other
    /// value its field cannot carry as given, a country or a serial number (<see cref="EnsureCarried"/>). Throws
    /// <see cref="InvalidRequestException"/>.
    /// </summary>
    /// <param name="fields">The fields as given.</param>
    /// <param name="refuseEmpty">
    /// Whether a field with no value is refused (an override, which would blank the field) or
    /// left out (a subject typed field by field, where a blank field is one not filled in).
    /// </param>
    public static Dictionary<string, string> StoredSubjectOverrides(IEnumerable<KeyValuePair<string, string>> fields, bool refuseEmpty)
    {
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var text = new List<KeyValuePair<string, string>>();
        foreach (var (key, value) in fields)
        {
            var field = Canonical(key);
            if (!FieldOids.ContainsKey(field))
                throw new InvalidRequestException(
                    $"The subject field '{key}' is not one a certificate request can name. Use one of: {string.Join(", ", RequestProfileRules.SubjectFields)}.",
                    ErrorCodes.RequestInvalid);
            var trimmed = (value ?? string.Empty).Trim();
            if (trimmed.Length == 0)
            {
                if (refuseEmpty)
                    throw new InvalidRequestException(
                        $"The subject field '{key}' has no value. Give it a value or leave the field out.", ErrorCodes.RequestInvalid);
                continue;
            }
            // What issuance's sanitizer would refuse (length, control and BIDI characters), refused now.
            try
            {
                DnComponentSanitizer.Sanitize(field, trimmed, DnComponentSanitizer.GetMaxLength(field));
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidRequestException(e.Message, ErrorCodes.RequestInvalid);
            }
            if (!stored.TryAdd(field, SubjectDnText.AsConverterInput(trimmed)))
                throw new InvalidRequestException(
                    $"The subject field '{field}' is given more than once. Give each field once.", ErrorCodes.RequestInvalid);
            text.Add(new(field, trimmed));
        }
        EnsureAsciiWhereIa5(text, []);
        foreach (var (field, value) in text)
            if (NotCarriedError(field, value) is string error)
                throw new InvalidRequestException(error, ErrorCodes.SubjectDnOverrideInvalid);
        return stored;
    }

    /// <summary>
    /// The fields of <paramref name="subject"/> in order, each named as a request profile rule
    /// names it (a field with no such name is named by its OID), with its value as the
    /// certificate carries it (<see cref="SubjectDnText.EncodedValues"/>): the text of a string
    /// value, '#' and the hex of the DER of any other. Every rule reads these values. Each
    /// attribute of a relative name with more than one is a field of its own. A
    /// character an ASCII-only string type cannot hold reads as '?' here;
    /// <see cref="EnsureCarried"/> and <see cref="NotCarriedError(X509Name)"/> refuse such a subject.
    /// </summary>
    public static List<KeyValuePair<string, string>> FieldsOf(X509Name subject)
        => SubjectDnText.EncodedValues(subject).Select(a => new KeyValuePair<string, string>(FieldNameOf(a.Key), a.Value)).ToList();

    /// <summary>The name a rule uses for the attribute <paramref name="oid"/>, or the OID when no rule names it.</summary>
    /// <param name="oid">The attribute type.</param>
    private static string FieldNameOf(DerObjectIdentifier oid)
        => FieldOids.FirstOrDefault(f => f.Value.Equals(oid)).Key ?? oid.Id;

    /// <summary>The field name a rule or a request uses, as rules are stored: upper case, emailAddress as E.</summary>
    private static string Canonical(string? field)
    {
        var upper = (field ?? string.Empty).Trim().ToUpperInvariant();
        return upper is "EMAILADDRESS" or "EMAIL" ? "E" : upper;
    }

    private static List<SubjectDnFieldRule> RulesOf(EffectiveRequestProfile profile)
        => JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(
            string.IsNullOrWhiteSpace(profile.SubjectDnRules) ? "[]" : profile.SubjectDnRules, SafeJsonOptions.Stored) ?? [];

    /// <summary>A request's stored subject alternative names, a JSON array of <c>TYPE:value</c> strings, as a list.</summary>
    internal static List<string> ReadSans(string? sansJson)
        => string.IsNullOrWhiteSpace(sansJson)
            ? []
            : JsonSerializer.Deserialize<List<string>>(sansJson, SafeJsonOptions.Default) ?? [];

    /// <summary>Whether <paramref name="profile"/> requires the subject field <paramref name="field"/> without fixing its value.</summary>
    internal static bool Requires(EffectiveRequestProfile profile, string field)
        => RulesOf(profile).Any(r => Canonical(r.Field) == Canonical(field)
            && string.IsNullOrEmpty(r.FixedValue) && RequestProfileRules.IsRequired(r.Requirement));

    /// <summary>
    /// <paramref name="subject"/> with the profile's own values in place: a field the profile
    /// fixes carries the fixed value once, and a field it gives a default for carries the
    /// default when the request left it out. Also returns just those supplied fields.
    /// </summary>
    internal static (List<KeyValuePair<string, string>> Settled, Dictionary<string, string> Supplied) Settle(
        EffectiveRequestProfile profile, IReadOnlyList<KeyValuePair<string, string>> subject)
    {
        var settled = subject.Where(f => !string.IsNullOrWhiteSpace(f.Value)).ToList();
        var supplied = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in RulesOf(profile))
        {
            var field = Canonical(rule.Field);
            if (!string.IsNullOrEmpty(rule.FixedValue))
            {
                var present = settled.Where(f => Canonical(f.Key) == field).ToList();
                if (present.Count > 0 && present.All(f => f.Value == rule.FixedValue))
                    continue;
                settled.RemoveAll(f => Canonical(f.Key) == field);
                settled.Add(new(field, rule.FixedValue));
                supplied[field] = rule.FixedValue;
            }
            else if (!string.IsNullOrEmpty(rule.DefaultValue) && !settled.Any(f => Canonical(f.Key) == field))
            {
                settled.Add(new(field, rule.DefaultValue));
                supplied[field] = rule.DefaultValue;
            }
        }
        return (settled, supplied);
    }

    /// <summary>
    /// Why the names do not satisfy the profile's rules, or null when they do. Nothing is
    /// rewritten: a field the profile fixes must carry exactly the fixed value, a required field
    /// must be present, a forbidden one absent, and every value must match its field's pattern
    /// and length. The subject alternative names are checked as the protocols check them.
    /// </summary>
    internal static string? WhyNamesRefused(
        EffectiveRequestProfile profile, IReadOnlyList<KeyValuePair<string, string>> subject, IReadOnlyList<string> sans)
    {
        foreach (var rule in RulesOf(profile))
        {
            var field = Canonical(rule.Field);
            var values = subject.Where(f => Canonical(f.Key) == field && !string.IsNullOrEmpty(f.Value)).Select(f => f.Value).ToList();

            if (!string.IsNullOrEmpty(rule.FixedValue))
            {
                if (values.Count == 0 || values.Any(v => v != rule.FixedValue))
                    return $"subject field '{rule.Field}' must be '{rule.FixedValue}'";
            }
            else if (RequestProfileRules.IsRequired(rule.Requirement))
            {
                if (values.Count == 0)
                    return $"subject field '{rule.Field}' is required";
            }
            else if (RequestProfileRules.IsForbidden(rule.Requirement) && values.Count > 0)
            {
                return $"subject field '{rule.Field}' is not allowed";
            }

            foreach (var value in values)
            {
                if (!string.IsNullOrEmpty(rule.Regex) && !ProfileRegex.IsMatch(value, rule.Regex))
                    return $"subject field '{rule.Field}' value '{value}' does not match the pattern '{rule.Regex}'";
                if (rule.MaxLength.HasValue && value.Length > rule.MaxLength.Value)
                    return $"subject field '{rule.Field}' is longer than {rule.MaxLength} characters";
            }
        }

        var sanRules = RequestProfileValidationService.ReadSanRules(profile.SanRules);
        if (sanRules == null)
            return null;
        if (sans.Count == 0)
            return sanRules.Required ? "at least one subject alternative name is required" : null;
        return RequestProfileValidationService.ValidateSans(sans.ToList(), sanRules)?.TrimEnd('.');
    }
}
