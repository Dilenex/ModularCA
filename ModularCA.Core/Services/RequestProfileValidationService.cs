using ModularCA.Database;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using System.Text.Json;

using ModularCA.Core.Models;
namespace ModularCA.Core.Services
{
    /// <summary>
    /// Validates certificate requests against a Request Profile's subject DN rules,
    /// SAN constraints, and allowed cert profiles.
    /// </summary>
    public class RequestProfileValidationService
    {
        private readonly ModularCADbContext _db;

        private readonly IProfileResolutionService _profileResolution;

        public RequestProfileValidationService(ModularCADbContext db, IProfileResolutionService profileResolution)
        {
            _db = db;
            _profileResolution = profileResolution;
        }

        /// <summary>
        /// Loads the request profile with inheritance applied.
        /// <para>
        /// Both entry points here used to read the raw <c>RequestProfileEntity</c> straight from
        /// the database, which skipped the CLM-002 clamping in
        /// <c>ProfileResolutionService.ResolveRequestProfileAsync</c> entirely. That method had
        /// exactly one caller in the whole repository — an admin preview endpoint — so
        /// <c>MergeRequestProfiles</c> was effectively dead code at runtime and the "stricter
        /// only" guarantee did not hold on any enrollment path. A CA-scoped request profile whose
        /// parent set <c>RequireApproval = true</c> could set it to false, and every EST, SCEP,
        /// CMP and ACME enrollment under it issued without approval.
        /// </para>
        /// <para>
        /// Returns null when the profile does not exist, matching the previous FindAsync
        /// behaviour so callers keep their "no profile = no validation" semantics.
        /// </para>
        /// </summary>
        private async Task<EffectiveRequestProfile?> LoadEffectiveAsync(Guid requestProfileId)
        {
            try
            {
                return await _profileResolution.ResolveRequestProfileAsync(requestProfileId);
            }
            catch (InvalidOperationException)
            {
                return null; // profile not found
            }
        }

        /// <summary>
        /// Resolves the certificate profile a request is issued under, held to the request profile
        /// by the one rule the console's saves and submissions use
        /// (<see cref="Helpers.RequestProfileCertProfiles.WhyNotAllowedAsync"/>, MCA-CFG-022): a
        /// request profile that designates certificate profiles (its default and its allowed list)
        /// allows only those, one that designates none allows any.
        /// 1. The requester's explicit choice, when it is allowed.
        /// 2. Otherwise the protocol's configured profile (CaProtocolConfig.CertProfileId, or an
        ///    MSAE template's), when it is allowed.
        /// 3. Otherwise, when no protocol profile is given, the request profile's default, when it
        ///    is allowed (a request profile whose allowed list does not read allows none).
        /// A choice or a configured profile the request profile does not allow is refused
        /// (<c>NotAllowed</c>, with the MCA-CFG-022 sentence); nothing else is put in its place,
        /// so a request is never issued under a profile the administrator did not choose. A
        /// request profile that does not exist bounds nothing.
        /// </summary>
        /// <param name="requesterChoice">The certificate profile the requester asked for, or null.</param>
        /// <param name="protocolDefaultId">The protocol's configured certificate profile, or <see cref="Guid.Empty"/> for none.</param>
        /// <param name="requestProfileId">The request profile the request is held to, or null.</param>
        /// <param name="ca">The CA (and its space) the request is for, when known: a refusal then names only the allowed profiles that CA can use.</param>
        /// <returns>The profile; or null with why, and whether that is because the request profile does not allow it.</returns>
        public async Task<(Guid? CertProfileId, string? Error, bool NotAllowed)> ResolveCertProfileIdAsync(
            Guid? requesterChoice,
            Guid protocolDefaultId,
            Guid? requestProfileId,
            (Guid CaId, Guid? SpaceId)? ca = null)
        {
            var profile = requestProfileId != null ? await LoadEffectiveAsync(requestProfileId.Value) : null;

            // The CA's usable profiles are read only for a refusal, to filter the names it shows.
            async Task<string?> RefusalAsync(Guid certProfileId)
            {
                if (profile == null || await Helpers.RequestProfileCertProfiles.WhyNotAllowedAsync(
                        _db, profile.DefaultCertProfileId, profile.AllowedCertProfileIds, certProfileId) == null)
                    return null;
                var usable = ca is { } scope
                    ? await Helpers.RequestProfileCertProfiles.UsableIdsAsync(_db, scope.CaId, scope.SpaceId)
                    : null;
                var why = await Helpers.RequestProfileCertProfiles.WhyNotAllowedAsync(
                    _db, profile.DefaultCertProfileId, profile.AllowedCertProfileIds, certProfileId, usable);
                return Helpers.RequestProfileCertProfiles.RefusalMessage(profile.Name, why!);
            }

            // 1. Requester's choice
            if (requesterChoice != null)
                return await RefusalAsync(requesterChoice.Value) is string refused ? (null, refused, true) : (requesterChoice, null, false);

            // 2. The protocol's configured profile
            if (protocolDefaultId != Guid.Empty)
                return await RefusalAsync(protocolDefaultId) is string refused ? (null, refused, true) : (protocolDefaultId, null, false);

            // 3. Request profile default
            if (profile?.DefaultCertProfileId is Guid requestProfileDefault)
                return await RefusalAsync(requestProfileDefault) is string refused ? (null, refused, true) : (requestProfileDefault, null, false);

            return (null, "No certificate profile could be resolved", false);
        }

        /// <summary>
        /// Validates a certificate request against the specified request profile.
        /// Returns (isValid, errorMessage, modifiedSubject) where modifiedSubject has
        /// fixed values applied and defaults filled in.
        /// Profile-supplied regexes are evaluated through <see cref="ProfileRegex"/> rather than
        /// the static <c>Regex.IsMatch</c>: this method is on the hot path for every enrollment
        /// protocol (ACME/EST/SCEP/CMP/public enrollment), so an untimed match against an
        /// operator-authored pattern with nested quantifiers would let an unauthenticated
        /// requester burn a CPU core per request. The helper bounds the match and fails closed.
        /// </summary>
        /// <summary>
        /// Whether the profile pins SAN <em>values</em> of the given type to an explicit pattern,
        /// as opposed to merely allowing the type.
        /// </summary>
        /// <remarks>
        /// Callers use this to tell "the operator has declared which names may appear here" from
        /// "nothing constrains this name at all". A profile that lists <c>DNS</c> in
        /// <c>AllowedTypes</c> but sets no regex for it permits every hostname in existence, which
        /// is a fine default for a CA whose callers are already name-bound by their client
        /// certificate and an open door for one whose callers are bound only by a username.
        /// Returns false when the profile is missing or its SAN rules cannot be read — an
        /// unreadable rule is not a constraint.
        /// </remarks>
        public async Task<bool> ConstrainsSanValuesAsync(Guid requestProfileId, string sanType)
        {
            var profile = await LoadEffectiveAsync(requestProfileId);
            if (profile == null) return false;

            try
            {
                var sanRules = ReadSanRules(profile.SanRules);
                if (sanRules?.Rules == null) return false;
                foreach (var (type, rule) in sanRules.Rules)
                {
                    if (string.Equals(type, sanType, StringComparison.OrdinalIgnoreCase))
                        return !string.IsNullOrWhiteSpace(rule.Regex);
                }
            }
            catch (JsonException)
            {
                return false;
            }
            return false;
        }

        /// <summary>
        /// Whether the effective profile requires <paramref name="field"/> in the subject and
        /// supplies no fixed or default value for it, so a request without the field is refused.
        /// False when the profile is missing or its subject rules cannot be read.
        /// </summary>
        public async Task<bool> RequiresSubjectFieldAsync(Guid requestProfileId, string field)
        {
            var profile = await LoadEffectiveAsync(requestProfileId);
            if (profile == null) return false;

            try
            {
                var rules = JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(profile.SubjectDnRules, SafeJsonOptions.Stored) ?? new();
                return rules.Any(rule =>
                    string.Equals(rule.Field, field, StringComparison.OrdinalIgnoreCase)
                    && RequestProfileRules.IsRequired(rule.Requirement)
                    && string.IsNullOrEmpty(rule.FixedValue)
                    && string.IsNullOrEmpty(rule.DefaultValue));
            }
            catch (JsonException)
            {
                return false;
            }
        }

        /// <summary>
        /// Validates a subject DN and SANs against the effective request profile: each subject rule's
        /// requirement (compared ignoring case, <see cref="RequestProfileRules"/>), fixed and default
        /// values, pattern and length, then the SAN rules. Returns the subject with fixed and default
        /// values applied.
        /// </summary>
        public async Task<(bool IsValid, string? Error, string? ModifiedSubject)> ValidateAsync(
            Guid requestProfileId,
            string subjectDn,
            string? sansJson)
        {
            var profile = await LoadEffectiveAsync(requestProfileId);
            if (profile == null)
                return (true, null, subjectDn); // No profile = no validation
            return ValidateAgainstRules(profile.SubjectDnRules, profile.SanRules, subjectDn, sansJson);
        }

        /// <summary>
        /// <see cref="ValidateAsync"/>'s check against rules given as stored (subject rules as a JSON
        /// array of <see cref="SubjectDnFieldRule"/>, SAN rules as a request profile stores them)
        /// rather than against a request profile: for setup, which holds the names typed for the
        /// console's own certificate to fixed rules, since no request profile issues it.
        /// </summary>
        /// <param name="subjectDnRules">The subject rules, as stored.</param>
        /// <param name="sanRulesJson">The SAN rules, as stored, or null for none.</param>
        /// <param name="subjectDn">The subject to check.</param>
        /// <param name="sansJson">The SANs, a JSON array of <c>TYPE:value</c>, or null.</param>
        public static (bool IsValid, string? Error, string? ModifiedSubject) ValidateAgainstRules(
            string? subjectDnRules,
            string? sanRulesJson,
            string subjectDn,
            string? sansJson)
        {
            // Parse the subject DN into components
            var dnComponents = ParseSubjectDn(subjectDn);
            var rules = JsonSerializer.Deserialize<List<SubjectDnFieldRule>>(string.IsNullOrWhiteSpace(subjectDnRules) ? "[]" : subjectDnRules, SafeJsonOptions.Stored) ?? new();

            // Validate each rule
            foreach (var rule in rules)
            {
                var value = dnComponents.GetValueOrDefault(rule.Field.ToUpperInvariant());

                // Compared ignoring case: a rule stored as "required" used to enforce nothing.
                if (RequestProfileRules.IsRequired(rule.Requirement))
                {
                    if (string.IsNullOrEmpty(value) && string.IsNullOrEmpty(rule.FixedValue) && string.IsNullOrEmpty(rule.DefaultValue))
                        return (false, $"Subject field '{rule.Field}' is required", null);
                }
                else if (RequestProfileRules.IsForbidden(rule.Requirement))
                {
                    if (!string.IsNullOrEmpty(value))
                        return (false, $"Subject field '{rule.Field}' is not allowed", null);
                }

                // Apply fixed value
                if (!string.IsNullOrEmpty(rule.FixedValue))
                    dnComponents[rule.Field.ToUpperInvariant()] = rule.FixedValue;
                // Apply default if missing
                else if (string.IsNullOrEmpty(value) && !string.IsNullOrEmpty(rule.DefaultValue))
                    dnComponents[rule.Field.ToUpperInvariant()] = rule.DefaultValue;

                // Get the effective value after fixed/default
                var effectiveValue = dnComponents.GetValueOrDefault(rule.Field.ToUpperInvariant());

                // Regex check
                if (!string.IsNullOrEmpty(rule.Regex) && !string.IsNullOrEmpty(effectiveValue))
                {
                    // ProfileRegex applies a bounded match timeout and fails closed: a hostile or
                    // uncompilable profile pattern reads as "no match" and rejects the request
                    // rather than pinning a core (ReDoS) or waving the value through.
                    if (!ProfileRegex.IsMatch(effectiveValue, rule.Regex))
                        return (false, $"Subject field '{rule.Field}' value '{effectiveValue}' does not match pattern '{rule.Regex}'", null);
                }

                // Max length check
                if (rule.MaxLength.HasValue && !string.IsNullOrEmpty(effectiveValue) && effectiveValue.Length > rule.MaxLength.Value)
                    return (false, $"Subject field '{rule.Field}' exceeds max length {rule.MaxLength}", null);
            }

            // Validate SANs. An empty list is no SAN at all: the pipeline hands "[]" for a
            // request that carries none, which used to skip the required check.
            var sanRules = ReadSanRules(sanRulesJson);
            if (sanRules != null)
            {
                var sans = string.IsNullOrEmpty(sansJson) ? new() : JsonSerializer.Deserialize<List<string>>(sansJson) ?? new();
                if (sans.Count == 0)
                {
                    if (sanRules.Required)
                        return (false, "At least one Subject Alternative Name is required", null);
                }
                else if (ValidateSans(sans, sanRules) is string sanError)
                {
                    return (false, sanError, null);
                }
            }

            // Rebuild the modified subject DN
            var modifiedSubject = RebuildSubjectDn(dnComponents);
            return (true, null, modifiedSubject);
        }

        /// <summary>
        /// Parses a subject DN string like "CN=foo,O=bar,C=US" into a dictionary keyed by the
        /// attribute in upper case, each value as the subject parser would encode it
        /// (<see cref="SubjectDnText.ReadByType"/>): backslash escapes, the quoted form
        /// (<c>O="Acme, Inc."</c>) and multi-valued RDNs are read; a field given twice keeps its last value.
        /// </summary>
        internal static Dictionary<string, string> ParseSubjectDn(string dn)
            => SubjectDnText.ReadByType(dn);

        /// <summary>
        /// Rebuilds a subject DN string from a dictionary of components, in the order CN, OU, O,
        /// L, ST, C, DC, E, SERIALNUMBER, then any remaining, empty values left out. Each value is
        /// escaped (<see cref="SubjectDnText.EscapeValue"/>), so the subject parser gives back the
        /// value as given; a value with no special character is written as it was.
        /// </summary>
        internal static string RebuildSubjectDn(Dictionary<string, string> components)
        {
            var orderedFields = new[] { "CN", "OU", "O", "L", "ST", "C", "DC", "E", "SERIALNUMBER" };

            var parts = new List<KeyValuePair<string, string>>();
            foreach (var field in orderedFields)
            {
                if (components.TryGetValue(field, out var value) && !string.IsNullOrEmpty(value))
                    parts.Add(new(field, value));
            }
            foreach (var kvp in components)
            {
                if (!string.IsNullOrEmpty(kvp.Value) &&
                    !orderedFields.Contains(kvp.Key, StringComparer.OrdinalIgnoreCase))
                    parts.Add(new(kvp.Key, kvp.Value));
            }

            return SubjectDnText.Write(parts);
        }

        /// <summary>
        /// Reads a profile's stored SAN rules whatever the case of their keys. Bootstrap writes
        /// them in camel case and the console in Pascal case; read case-sensitively, the seeded
        /// rules bound to nothing and every seeded profile fell back to "DNS and IP, none
        /// required, no per-type rule".
        /// </summary>
        internal static SanRules? ReadSanRules(string? sanRulesJson)
            => JsonSerializer.Deserialize<SanRules>(string.IsNullOrWhiteSpace(sanRulesJson) ? "{}" : sanRulesJson, SafeJsonOptions.Stored);

        /// <summary>Whether two SAN type names mean the same type: any case, and EMAIL or RFC822 for Email.</summary>
        private static bool SameSanType(string? a, string? b)
        {
            static string Canonical(string? type)
            {
                var upper = (type ?? string.Empty).Trim().ToUpperInvariant();
                return upper is "RFC822" or "RFC822NAME" ? "EMAIL" : upper;
            }
            return Canonical(a) == Canonical(b);
        }

        /// <summary>
        /// Validates a list of SANs against the SAN rules.
        /// SANs are stored as "TYPE:value" (e.g., "DNS:example.com", "IP:1.2.3.4"). A type the
        /// profile does not list is refused, and a profile that lists none allows none. Per-type rules
        /// are found whatever the case of their key (<see cref="RequestProfileRules.TryGetSanRule"/>).
        /// Returns an error string if validation fails, null if valid.
        /// Per-type patterns run through <see cref="ProfileRegex"/> so a pathological profile
        /// pattern cannot be turned into a denial of service by a crafted SAN value, and so a
        /// pattern that times out or fails to compile rejects the SAN instead of accepting it.
        /// </summary>
        internal static string? ValidateSans(List<string> sans, SanRules rules)
        {
            // Count SANs per type for maxCount validation
            var typeCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            foreach (var san in sans)
            {
                var colonIndex = san.IndexOf(':');
                if (colonIndex <= 0)
                    return $"Invalid SAN format: '{san}' (expected TYPE:value)";

                var sanType = san.Substring(0, colonIndex).Trim().ToUpperInvariant();
                var sanValue = san.Substring(colonIndex + 1).Trim();

                // A profile that lists no type allows none, as the console shows it ("None")
                // and as its own preview answers. An empty list used to allow every type.
                if (rules.AllowedTypes == null || rules.AllowedTypes.Count == 0)
                    return $"SAN type '{sanType}' is not allowed. The profile allows no subject alternative names";
                if (!rules.AllowedTypes.Any(t => SameSanType(t, sanType)))
                    return $"SAN type '{sanType}' is not allowed. Allowed types: {string.Join(", ", rules.AllowedTypes)}";

                // Track count per type
                typeCounts.TryGetValue(sanType, out var count);
                typeCounts[sanType] = count + 1;

                // Apply per-type rules
                if (RequestProfileRules.TryGetSanRule(rules, sanType, out var typeRule))
                {
                    // Regex validation
                    // Bounded, fail-closed match — see the subject-DN rule check in ValidateAsync.
                    if (!string.IsNullOrEmpty(typeRule.Regex) && !ProfileRegex.IsMatch(sanValue, typeRule.Regex))
                        return $"SAN value '{sanValue}' (type {sanType}) does not match pattern '{typeRule.Regex}'";
                }
            }

            // Check max count per type
            if (rules.Rules != null)
            {
                foreach (var kvp in typeCounts)
                {
                    if (RequestProfileRules.TryGetSanRule(rules, kvp.Key, out var typeRule) && kvp.Value > typeRule.MaxCount)
                        return $"Too many SANs of type '{kvp.Key}': {kvp.Value} (max {typeRule.MaxCount})";
                }
            }

            return null;
        }
    }
}
