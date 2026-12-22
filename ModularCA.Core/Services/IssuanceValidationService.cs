using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using System.Text.Json;
using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Validates certificate issuance parameters against certificate profiles and signing profiles.
    /// Handles soft constraints (cert profile) and hard constraints (signing profile), as well as
    /// OID resolution and key-usage parsing.
    /// </summary>
    public class IssuanceValidationService
    {
        private readonly ModularCADbContext _db;
        private readonly ILogger<IssuanceValidationService> _logger;

        /// <summary>
        /// Initializes a new instance of <see cref="IssuanceValidationService"/>.
        /// </summary>
        /// <param name="db">Database context used for OID option lookups.</param>
        /// <param name="logger">Logger used to report usages dropped by the OIDOptions filter.</param>
        public IssuanceValidationService(ModularCADbContext db, ILogger<IssuanceValidationService> logger)
        {
            _db = db;
            _logger = logger;
        }

        /// <summary>
        /// Validates the key algorithm, key size, and signature algorithm against the soft constraints
        /// defined in the effective certificate profile (AllowedKeyAlgorithms, AllowedKeySizes, AllowedSignatureAlgorithms).
        /// Throws <see cref="ProfileValidationException"/> if any constraint is violated, so a
        /// protocol answers its own refusal and the API a 400. A Composite ML-DSA key is one
        /// algorithm name with no size of its own; the smallest RSA size the profile names still
        /// holds for its RSA half (<see cref="EnsureCompositeRsaHalfMeetsMinimum"/>). A composite
        /// key the profile does not list is refused with the list to add it to as the remediation.
        /// An ML-KEM key (<see cref="ValidateKeyEstablishmentKey"/>) is allowed only where the
        /// profile lists it by name, an empty list included, and has no size or signature algorithm.
        /// </summary>
        /// <param name="algorithm">The key algorithm from the CSR (e.g. RSA, ECDSA).</param>
        /// <param name="keySize">The key size or curve name from the CSR.</param>
        /// <param name="signatureAlgorithm">The signature algorithm from the CSR.</param>
        /// <param name="certProfile">The resolved effective certificate profile containing allowed values.</param>
        /// <exception cref="ProfileValidationException">The profile does not permit the key or the signature algorithm.</exception>
        public void ValidateAgainstCertProfile(string algorithm, string keySize, string signatureAlgorithm, EffectiveCertProfile certProfile)
        {
            var validAlgorithms = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedKeyAlgorithms ?? "[]", SafeJsonOptions.Default);
            var validKeySizes = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedKeySizes ?? "[]", SafeJsonOptions.Default);
            var validSigAlgs = JsonSerializer.Deserialize<List<string>>(certProfile.AllowedSignatureAlgorithms ?? "[]", SafeJsonOptions.Default);

            if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(algorithm))
            {
                ValidateKeyEstablishmentKey(algorithm, validAlgorithms ?? [], certProfile.Name);
                return;
            }

            if (validAlgorithms?.Count > 0 && !validAlgorithms.Contains(algorithm, StringComparer.OrdinalIgnoreCase))
                throw new ProfileValidationException("Key algorithm", algorithm, validAlgorithms, "certificate profile",
                    CompositeMlDsaAlgorithm.FindByName(algorithm) is null
                        ? null
                        : $"A Composite ML-DSA key is allowed only where the certificate profile lists it by name. To allow it, add {algorithm} to the key "
                          + $"algorithms and to the signature algorithms of the certificate profile \"{certProfile.Name}\".");
            if (!IsKeySizeIgnored(algorithm) && validKeySizes?.Count > 0 && !validKeySizes.Contains(keySize))
                throw new ProfileValidationException("Key size", keySize, validKeySizes, "certificate profile");
            EnsureCompositeRsaHalfMeetsMinimum(algorithm, validKeySizes);
            if (validSigAlgs?.Count > 0 && !validSigAlgs.Contains(signatureAlgorithm, StringComparer.OrdinalIgnoreCase))
                throw new ProfileValidationException("Signature algorithm", signatureAlgorithm, validSigAlgs, "certificate profile");
        }

        /// <summary>
        /// Refuses an ML-KEM key a certificate profile does not list by name. Nothing seeds ML-KEM,
        /// and an empty list, which allows every signature key, does not allow it: a profile offers
        /// an encryption certificate only where an administrator has said so.
        /// </summary>
        /// <param name="algorithm">The ML-KEM parameter set.</param>
        /// <param name="allowedKeyAlgorithms">The certificate profile's key algorithms.</param>
        /// <param name="profileName">The profile, as the remediation names it.</param>
        /// <exception cref="ProfileValidationException">The profile does not list the parameter set.</exception>
        public static void ValidateKeyEstablishmentKey(string algorithm, IReadOnlyList<string> allowedKeyAlgorithms, string? profileName)
        {
            if (allowedKeyAlgorithms.Any(a => string.Equals(a?.Trim(), algorithm.Trim(), StringComparison.OrdinalIgnoreCase)))
                return;
            throw new ProfileValidationException("Key algorithm", algorithm, allowedKeyAlgorithms.ToList(), "certificate profile",
                $"An ML-KEM key is allowed only where the certificate profile lists it by name. To allow it, add {algorithm} to the key "
                + $"algorithms of the certificate profile \"{profileName}\", with keyEncipherment in its key usages.");
        }

        /// <summary>
        /// Refuses a Composite ML-DSA key whose RSA half is smaller than the smallest RSA size a
        /// certificate profile's key sizes name. A list that names no RSA size sets no minimum,
        /// and a key that is not a composite with an RSA half is not looked at.
        /// </summary>
        /// <param name="algorithm">The key algorithm, a composite by its product name.</param>
        /// <param name="allowedKeySizes">The certificate profile's key sizes.</param>
        /// <exception cref="ProfileValidationException">The RSA half is under the profile's RSA minimum.</exception>
        public static void EnsureCompositeRsaHalfMeetsMinimum(string algorithm, IEnumerable<string>? allowedKeySizes)
        {
            if (KeyAlgorithmPolicy.CompositeRsaHalfBits(algorithm) is not int rsaHalf
                || KeyAlgorithmPolicy.RsaMinimumOf(allowedKeySizes) is not int minimum
                || rsaHalf >= minimum)
                return;
            throw new ProfileValidationException(
                $"Key size of the RSA half of {algorithm}", rsaHalf.ToString(System.Globalization.CultureInfo.InvariantCulture),
                [$"RSA {minimum} or larger"], "certificate profile");
        }

        /// <summary>
        /// Validates the key algorithm against the hard constraints defined in the signing profile
        /// (AllowedAlgorithms) and verifies signature algorithm compatibility.
        /// Throws <see cref="ProfileValidationException"/> if any constraint is violated. An
        /// ML-KEM key has no signature algorithm, so only the list is checked for it.
        /// </summary>
        /// <param name="algorithm">The key algorithm from the CSR.</param>
        /// <param name="signatureAlgorithm">The signature algorithm from the CSR.</param>
        /// <param name="signingProfile">The signing profile containing hard constraints.</param>
        /// <exception cref="ProfileValidationException">The signing profile does not permit the key algorithm, or the signature algorithm is not the key's.</exception>
        public void ValidateAgainstSigningProfile(string algorithm, string signatureAlgorithm, SigningProfileEntity signingProfile)
        {
            var allowedAlgorithms = JsonSerializer.Deserialize<List<string>>(signingProfile.AllowedAlgorithms ?? "[]", SafeJsonOptions.Default);
            if (allowedAlgorithms?.Count > 0 && !allowedAlgorithms.Contains(algorithm, StringComparer.OrdinalIgnoreCase))
                throw new ProfileValidationException("Key algorithm", algorithm, allowedAlgorithms, $"signing profile \"{signingProfile.Name}\"");

            if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(algorithm))
                return;
            if (!IsSignatureAlgorithmCompatible(algorithm, signatureAlgorithm))
                throw new ProfileValidationException("Signature algorithm", signatureAlgorithm, [algorithm], "key algorithm it must match");
        }

        /// <summary>
        /// The latest NotAfter the effective certificate profile permits for a certificate starting
        /// at <paramref name="notBefore"/>: that start plus <c>ValidityPeriodMax</c> (default
        /// <c>P1Y</c>). With no requested start it is measured from now, so the default skew
        /// backdate applied at issuance is not counted against the profile.
        /// <para>
        /// The maximum bounds the certificate's lifetime. It used to be measured from now whatever
        /// the start, so an explicitly backdated notBefore, which issuance honours as given, gave a
        /// certificate up to the backdate longer than the profile allows.
        /// </para>
        /// </summary>
        /// <param name="notBefore">The requested NotBefore, or null when the pipeline chooses the start.</param>
        /// <param name="certProfile">The resolved effective certificate profile with validity constraints.</param>
        /// <returns>The latest permitted NotAfter, as UTC.</returns>
        public DateTime MaximumNotAfter(DateTime? notBefore, EffectiveCertProfile certProfile)
        {
            var from = CertificateValidityUtil.AsUtc(notBefore) ?? DateTime.UtcNow;
            return from.Add(Iso8601ParserUtil.ParseIso8601(certProfile.ValidityPeriodMax ?? "P1Y"));
        }

        /// <summary>
        /// The NotAfter a certificate starting at <paramref name="notBefore"/> gets when its request
        /// names none: that start plus the effective profile's default validity in force
        /// (<see cref="ValidityDefaultRule.InForce"/>: its own default, else 365 days for an end-entity
        /// profile whose maximum allows it), raised to its minimum and never later than
        /// <see cref="MaximumNotAfter"/>. A CA profile, a profile the application finds by name and
        /// one whose maximum is shorter than 365 days with no default give <see cref="MaximumNotAfter"/>.
        /// Measured from now with no requested start, as the maximum is. Callers issuing a CA or
        /// service certificate use the maximum.
        /// </summary>
        /// <param name="notBefore">The requested NotBefore, or null when the pipeline chooses the start.</param>
        /// <param name="certProfile">The resolved effective certificate profile.</param>
        /// <returns>The default NotAfter, as UTC.</returns>
        public DateTime DefaultNotAfter(DateTime? notBefore, EffectiveCertProfile certProfile)
        {
            var maximum = MaximumNotAfter(notBefore, certProfile);
            if (ValidityDefaultRule.InForce(certProfile.ValidityPeriodDefault, certProfile.Name, certProfile.IsCaProfile, certProfile.ValidityPeriodMax) is not string inForce)
                return maximum;
            var from = CertificateValidityUtil.AsUtc(notBefore) ?? DateTime.UtcNow;
            var chosen = from.Add(Iso8601ParserUtil.ParseIso8601(inForce));
            if (!string.IsNullOrWhiteSpace(certProfile.ValidityPeriodMin))
            {
                var floor = from.Add(Iso8601ParserUtil.ParseIso8601(certProfile.ValidityPeriodMin));
                if (chosen < floor)
                    chosen = floor;
            }
            return chosen < maximum ? chosen : maximum;
        }

        /// <summary>
        /// Checks that the requested NotAfter date does not exceed the maximum validity period
        /// defined by the effective certificate profile, measured from the certificate's start
        /// (<see cref="MaximumNotAfter"/>), so <c>notAfter - notBefore</c> never exceeds
        /// <c>ValidityPeriodMax</c>. A null <paramref name="notAfter"/> is treated as "use the
        /// profile default" and is always considered within bounds: the issuance pipeline
        /// substitutes <see cref="DefaultNotAfter"/>, or for a CA or service certificate
        /// <see cref="MaximumNotAfter"/>, in that case.
        /// </summary>
        /// <param name="notBefore">The requested NotBefore date, or null when the pipeline chooses the start.</param>
        /// <param name="notAfter">The requested NotAfter date, or null to use the profile default.</param>
        /// <param name="certProfile">The resolved effective certificate profile with validity constraints.</param>
        /// <returns><c>true</c> if the date is within the allowed range or null; otherwise <c>false</c>.</returns>
        public bool NotBeyondMaximumDate(DateTime? notBefore, DateTime? notAfter, EffectiveCertProfile certProfile)
        {
            // A null notAfter used to silently return false because
            // `null <= maxDate` evaluates to false in C#'s nullable relational
            // semantics. Any caller that relied on "defaults to profile max" (ACME,
            // several API routes) received a spurious rejection. Null now short-
            // circuits to true.
            if (notAfter == null)
                return true;
            return CertificateValidityUtil.AsUtc(notAfter.Value) <= MaximumNotAfter(notBefore, certProfile);
        }

        /// <summary>
        /// Checks that the requested certificate validity duration (<c>notAfter - notBefore</c>)
        /// meets the effective certificate profile's minimum validity period. When either date
        /// is null, the defaults used by the issuance pipeline are substituted: <c>notBefore</c>
        /// defaults to <see cref="DateTime.UtcNow"/>, and <c>notAfter</c> defaults to
        /// <see cref="DefaultNotAfter"/>. The default for <c>ValidityPeriodMin</c> is
        /// <c>P0D</c> (no floor) so profiles that don't explicitly set a minimum never reject
        /// issuance on duration alone.
        /// </summary>
        /// <param name="notBefore">The requested NotBefore date (may be null — defaults to now).</param>
        /// <param name="notAfter">The requested NotAfter date (may be null — defaults to <see cref="DefaultNotAfter"/>).</param>
        /// <param name="certProfile">The resolved effective certificate profile with validity constraints.</param>
        /// <returns><c>true</c> if the resulting duration is &gt;= the profile's minimum; otherwise <c>false</c>.</returns>
        public bool ValidityDurationMeetsMinimum(DateTime? notBefore, DateTime? notAfter, EffectiveCertProfile certProfile)
        {
            var from = notBefore ?? DateTime.UtcNow;
            var to = notAfter ?? DefaultNotAfter(from, certProfile);
            var duration = to - from;
            var minDuration = Iso8601ParserUtil.ParseIso8601(certProfile.ValidityPeriodMin ?? "P0D");
            return duration >= minDuration;
        }

        /// <summary>
        /// Returns <c>true</c> when the key algorithm uses a fixed key size that should not be validated
        /// (e.g. Ed25519, ML-DSA, SLH-DSA, and every Composite ML-DSA algorithm).
        /// </summary>
        /// <param name="algorithm">The key algorithm name.</param>
        /// <returns><c>true</c> if key size validation should be skipped.</returns>
        public bool IsKeySizeIgnored(string algorithm) =>
            algorithm.ToUpperInvariant() switch
            {
                "ED25519" or "ED448" => true,
                "ML-DSA" or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" or "DILITHIUM" => true,
                "SLH-DSA" or "SPHINCSPLUS" => true,
                var a when a.StartsWith("SLH-DSA-") => true,
                var c when CompositeMlDsaAlgorithm.FindByName(c) is not null => true,
                _ => false
            };

        /// <summary>
        /// Checks whether the given signature algorithm is compatible with the key algorithm.
        /// </summary>
        /// <param name="algorithm">The key algorithm (e.g. RSA, ECDSA, Ed25519).</param>
        /// <param name="signatureAlgorithm">The signature algorithm from the CSR.</param>
        /// <returns><c>true</c> if compatible.</returns>
        public bool IsSignatureAlgorithmCompatible(string algorithm, string signatureAlgorithm) =>
            algorithm.ToUpperInvariant() switch
            {
                "RSA" or "ECDSA" => signatureAlgorithm.Contains(algorithm, StringComparison.OrdinalIgnoreCase),
                _ => signatureAlgorithm.Equals(algorithm, StringComparison.OrdinalIgnoreCase)
            };

        /// <summary>
        /// Checks whether the key algorithm and size/curve combination is valid. A Composite
        /// ML-DSA algorithm has no size or curve of its own, so any value is valid with it.
        /// </summary>
        /// <param name="algorithm">The key algorithm.</param>
        /// <param name="keySizeOrCurve">The key size (for RSA) or curve name (for ECDSA).</param>
        /// <returns><c>true</c> if the combination is valid.</returns>
        public bool IsKeyAlgorithmAndSizeCompatible(string algorithm, string keySizeOrCurve)
        {
            switch (algorithm.ToUpperInvariant())
            {
                case "RSA":
                    return keySizeOrCurve is "2048" or "3072" or "4096" or "7680" or "8192";
                case "ECDSA":
                    var validCurves = new[] { "P-256", "P-384", "P-521", "secp256r1", "secp384r1", "secp521r1" };
                    return validCurves.Contains(keySizeOrCurve, StringComparer.OrdinalIgnoreCase);
                case "ED25519":
                case "ED448":
                case "ML-DSA" or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" or "DILITHIUM":
                case "SLH-DSA" or "SPHINCSPLUS":
                case var a when a.StartsWith("SLH-DSA-"):
                case var c when CompositeMlDsaAlgorithm.FindByName(c) is not null:
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>
        /// Collapses a key-usage identifier to a comparison key: lowercase, with every non
        /// alphanumeric character removed. Lets "Server Auth", "serverAuth" and "server_auth" all
        /// resolve to the same catalog entry, which is what makes the profile tolerant of the three
        /// spellings that have historically been written into it.
        /// </summary>
        private static string NormalizeUsageKey(string value) => UsageCatalogResolver.Normalize(value);

        /// <summary>
        /// Resolves the effective extended key usages by intersecting the cert profile EKUs
        /// with the signing profile's hard-constraint AllowedEKUs, then filtering against
        /// the OID options table.
        /// <para>
        /// Fails closed. The signing profile restricts whenever its AllowedEKUs lists anything,
        /// whether or not those entries resolve in the catalog. Under a restricting signing profile
        /// an empty cert-profile list is refused unless <paramref name="allowNoExtendedKeyUsage"/>
        /// is set, because an empty result emits no ExtendedKeyUsage extension and a leaf without
        /// one is valid for every purpose (RFC 5280 §4.2.1.12).
        /// </para>
        /// </summary>
        /// <param name="certProfileEkus">JSON array of EKU OIDs from the certificate profile.</param>
        /// <param name="signingProfileAllowedEkus">JSON array of allowed EKU OIDs from the signing profile.</param>
        /// <param name="diagnostics">
        /// Optional collector for advisories raised while resolving. Passed in rather than
        /// injected: the only production callers are the two issuance paths, and threading one
        /// parameter through them is cheaper and far easier to reason about than a request-scoped
        /// ambient service that would also have to be a no-op for bootstrap, the CLI and the
        /// background renewal jobs. Null means nobody is listening, which is the correct
        /// behaviour for callers that only want the resolved list.
        /// </param>
        /// <param name="allowNoExtendedKeyUsage">
        /// True when the certificate may legitimately carry no ExtendedKeyUsage extension even
        /// though the signing profile restricts: a CA certificate (which must not carry one, see
        /// <c>CaCertificateRules.EnsureNoExtendedKeyUsage</c>) or a system-issued infrastructure
        /// certificate such as the CMP signer. False for every caller-requested leaf.
        /// </param>
        /// <returns>List of validated EKU OID strings.</returns>
        public List<string> SetupAllowedExtendedOids(
            string certProfileEkus,
            string signingProfileAllowedEkus,
            ICollection<Diagnostic>? diagnostics = null,
            bool allowNoExtendedKeyUsage = false)
        {
            var certEkus = CertProfileUsageList(certProfileEkus, "extended key usages");
            if (certEkus.Count == 0)
            {
                // An empty cert-profile list asks for no EKU extension, which leaves a leaf valid
                // for every purpose. That is only consistent with a signing profile that restricts
                // nothing. Under one that does, this used to return an empty list and escape the
                // allow-list entirely.
                if (!allowNoExtendedKeyUsage && ListsAnyUsage(ParseUsageList(signingProfileAllowedEkus)))
                {
                    throw new CertificatePolicyViolationException(
                    [
                        "[ExtendedKeyUsage] The certificate profile lists no extended key usages, but the "
                        + "signing profile's AllowedEKUs restricts them. Issuing would emit no ExtendedKeyUsage "
                        + "extension at all, which leaves the certificate valid for every purpose and outside "
                        + "the signing profile's allow-list. Add the intended usages to the certificate profile."
                    ]);
                }
                return new List<string>();
            }

            // anyExtendedKeyUsage (OID 2.5.29.37.0) MUST NOT appear in
            // publicly-trusted subscriber certificates per RFC 5280 §4.2.1.12 and
            // CA/B Forum BR §7.1.2.2. Reject it unconditionally regardless of what
            // the profile or OIDOptions table says — a mis-configured profile
            // otherwise mints certs that silently bypass every downstream EKU check.
            const string AnyExtendedKeyUsageOid = "2.5.29.37.0";
            if (certEkus.Any(e => string.Equals(e, AnyExtendedKeyUsageOid, StringComparison.Ordinal)))
            {
                throw new InvalidOperationException(
                    "Certificate profile contains anyExtendedKeyUsage (OID 2.5.29.37.0), which is forbidden. " +
                    "Remove it from the profile's ExtendedKeyUsages list.");
            }

            var sigEkus = ParseUsageList(signingProfileAllowedEkus);
            if (sigEkus.Any(e => string.Equals(e, AnyExtendedKeyUsageOid, StringComparison.Ordinal)))
            {
                throw new InvalidOperationException(
                    "Signing profile AllowedEKUs contains anyExtendedKeyUsage (OID 2.5.29.37.0), which is forbidden.");
            }

            // Canonicalise BOTH lists to OIDs before doing anything else.
            //
            // The same usage reaches this method under three different spellings depending on who
            // wrote the profile: the bootstrap seeder stores OIDs ("1.3.6.1.5.5.7.3.1"), the
            // OIDOptions catalog also carries a friendly name ("serverAuth"), and the admin UI's
            // cert-profile editor wrote display labels ("Server Auth"). Only the first matched the
            // old exact-OID filter, so ANY cert profile edited in the UI silently lost every EKU —
            // for manual issuance and every protocol alike. Resolving by OID or by friendly name
            // (ignoring case and separators) accepts all three spellings, which also heals rows
            // already written with labels without a data migration.
            var extendedCatalog = _db.OIDOptions
                .Where(o => o.KeyUsage == "Extended")
                .Select(o => new { o.OID, o.FriendlyName })
                .ToList();

            var byOid = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in extendedCatalog)
            {
                byOid[entry.OID] = entry.OID;
                if (!string.IsNullOrWhiteSpace(entry.FriendlyName))
                    byOid[NormalizeUsageKey(entry.FriendlyName)] = entry.OID;
            }

            string? ResolveEku(string raw)
            {
                if (string.IsNullOrWhiteSpace(raw)) return null;
                if (byOid.TryGetValue(raw.Trim(), out var direct)) return direct;
                return byOid.TryGetValue(NormalizeUsageKey(raw), out var viaName) ? viaName : null;
            }

            var unresolved = certEkus.Where(e => ResolveEku(e) == null).ToList();
            if (unresolved.Count > 0)
            {
                _logger.LogWarning(
                    "Extended key usage(s) {Unresolved} on the certificate profile match no OIDOptions row with "
                    + "KeyUsage='Extended' (by OID or friendly name), so they were omitted from the issued "
                    + "certificate. Add them to OIDOptions or correct the profile.",
                    string.Join(", ", unresolved));
            }

            var certOids = certEkus.Select(ResolveEku).Where(o => o != null).Select(o => o!).Distinct().ToList();
            var sigOids = sigEkus.Select(ResolveEku).Where(o => o != null).Select(o => o!).ToHashSet(StringComparer.OrdinalIgnoreCase);

            // The signing profile restricts because it lists something, not because what it lists
            // resolved. Keying this on the resolved set let an allow-list of only misspelled or
            // uncatalogued entries collapse to empty and read as "no restriction".
            var signingProfileRestricts = ListsAnyUsage(sigEkus);

            var allowedExtended = certOids
                .Where(oid => !string.Equals(oid, AnyExtendedKeyUsageOid, StringComparison.Ordinal))
                .Where(oid => !signingProfileRestricts || sigOids.Contains(oid))
                .ToList();

            // Usages the signing profile's hard constraint removed. Distinct from an unresolved
            // entry: this is policy working as designed, but it still explains a certificate that
            // lacks an EKU the cert profile plainly lists.
            //
            // This is the drop that started the error-reporting work. It was detected here and
            // written to the log, and the log is not where the operator who just clicked Issue is
            // looking. The certificate came out missing smartcardLogon, Windows answered
            // CERT_E_WRONG_USAGE, and nothing on screen joined the two. Detection was never the
            // problem; the finding had no route to the caller.
            if (signingProfileRestricts)
            {
                var droppedByPolicy = certOids.Where(o => !sigOids.Contains(o)).ToList();
                if (droppedByPolicy.Count > 0)
                {
                    var dropped = string.Join(", ", droppedByPolicy);
                    _logger.LogInformation(
                        "Extended key usage(s) {DroppedOids} were requested by the certificate profile but are not "
                        + "permitted by the signing profile's AllowedEKUs, so they were omitted.",
                        dropped);

                    diagnostics?.Add(Diagnostic.Warning(
                        ErrorCodes.ExtendedKeyUsageDropped,
                        "Extended key usage dropped",
                        $"The certificate profile requested {dropped}, but the signing profile's "
                        + "AllowedEKUs does not permit it, so it was omitted from the issued "
                        + "certificate.",
                        remediation: "Add it to the signing profile's Allowed EKUs and reissue, "
                                   + "or remove it from the certificate profile so the two agree.",
                        field: "extendedKeyUsages"));
                }
            }

            // A profile that ASKED for extended key usages must not end up with none.
            //
            // The builder emits the EKU extension only when this list is non-empty, and a
            // certificate with no ExtendedKeyUsage extension is unconstrained: per RFC 5280
            // §4.2.1.12 the absence of the extension means the key may be used for any purpose.
            // So "every requested EKU was unresolvable, or every one was removed by the signing
            // profile" silently produced a certificate STRICTLY MORE powerful than the one the
            // operator asked for — a misspelled EKU in a profile widened it to everything.
            //
            // The empty-input case is different and legitimate (a CA profile that deliberately
            // restricts nothing), and returns above before reaching here.
            if (allowedExtended.Count == 0)
            {
                throw new CertificatePolicyViolationException(
                [
                    "[ExtendedKeyUsage] The certificate profile requests extended key usages "
                    + $"({string.Join(", ", certEkus)}) but none of them survived resolution and the signing "
                    + "profile's AllowedEKUs. Issuing would emit no ExtendedKeyUsage extension at all, which "
                    + "leaves the certificate valid for every purpose. Correct the profile's spelling or widen "
                    + "the signing profile rather than issuing an unconstrained certificate."
                ]);
            }

            return allowedExtended;
        }

        /// <summary>
        /// A certificate profile's usage list as <see cref="ParseUsageList"/> reads it. One that cannot
        /// be read, blank text and a JSON <c>null</c> included
        /// (<see cref="CertProfileUsageValidation.StoredListUnreadable"/>; a child held to a parent
        /// list that cannot be read, among them), refuses the
        /// issuance with <see cref="UnreadableCertProfileUsages"/>, never reads as no usages.
        /// </summary>
        /// <param name="json">The profile's list.</param>
        /// <param name="what">What the list holds, for the message.</param>
        private static List<string> CertProfileUsageList(string? json, string what)
            => CertProfileUsageValidation.StoredListUnreadable(json) ? throw UnreadableCertProfileUsages(what) : ParseUsageList(json);

        /// <summary>The refusal of an issuance under a certificate profile whose <paramref name="what"/> cannot be read.</summary>
        /// <param name="what">What the list holds, for the message.</param>
        private static ConfigurationValidationException UnreadableCertProfileUsages(string what)
            => new($"The certificate profile's {what}, or those of a profile it inherits from, cannot be read. Correct the profile before issuing under it.",
                ErrorCodes.ConfigurationRefused);

        /// <summary>
        /// Parses a JSON array of usage identifiers as stored on a profile. Null, whitespace and a
        /// JSON <c>null</c> are an empty list; malformed JSON throws.
        /// </summary>
        /// <param name="json">The stored JSON array, or null.</param>
        private static List<string> ParseUsageList(string? json)
            => string.IsNullOrWhiteSpace(json)
                ? new List<string>()
                : JsonSerializer.Deserialize<List<string>>(json, SafeJsonOptions.Default) ?? new List<string>();

        /// <summary>
        /// True when <paramref name="usages"/> holds at least one non-blank entry, which is what
        /// makes a signing profile's AllowedEKUs a restriction.
        /// </summary>
        /// <param name="usages">The parsed usage list.</param>
        private static bool ListsAnyUsage(IEnumerable<string?> usages)
            => usages.Any(u => !string.IsNullOrWhiteSpace(u));

        /// <summary>
        /// Resolves the allowed standard (non-extended) key usages from the certificate profile's
        /// KeyUsages field, filtering against the OID options table. An array with no entries gives
        /// none, and the certificate then carries no KeyUsage extension; a list that is missing,
        /// blank, a JSON <c>null</c> or not an array of strings refuses the issuance
        /// (<see cref="UnreadableCertProfileUsages"/>).
        /// </summary>
        /// <param name="allowedStandardOids">JSON array of standard key usage friendly names from the certificate profile.</param>
        /// <returns>List of validated standard key usage friendly names.</returns>
        public List<string> SetupAllowedStandardOids(string allowedStandardOids)
        {
            if (string.IsNullOrEmpty(allowedStandardOids))
                throw UnreadableCertProfileUsages("key usages");
            var standardOidsDeserialize = CertProfileUsageList(allowedStandardOids, "key usages");
            // Resolve by friendly name OR OID, ignoring case and separators — same reasoning as
            // SetupAllowedExtendedOids. The admin UI's cert-profile editor wrote display labels
            // ("Digital Signature") while the catalog stores "digitalSignature", so a UI-edited
            // profile matched nothing and the certificate was issued with NO KeyUsage extension.
            // The builder consumes friendly names (KeyUsageFriendlyNames.ParseMany), so that is what
            // this returns.
            var standardCatalog = _db.OIDOptions
                .Where(o => o.KeyUsage == "Standard")
                .Select(o => new { o.OID, o.FriendlyName })
                .ToList();

            var byName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in standardCatalog)
            {
                if (string.IsNullOrWhiteSpace(entry.FriendlyName)) continue;
                byName[entry.FriendlyName] = entry.FriendlyName;
                byName[NormalizeUsageKey(entry.FriendlyName)] = entry.FriendlyName;
                if (!string.IsNullOrWhiteSpace(entry.OID))
                    byName[entry.OID] = entry.FriendlyName;
            }

            string? ResolveUsage(string raw)
            {
                if (string.IsNullOrWhiteSpace(raw)) return null;
                if (byName.TryGetValue(raw.Trim(), out var direct)) return direct;
                return byName.TryGetValue(NormalizeUsageKey(raw), out var viaNorm) ? viaNorm : null;
            }

            var unresolvedUsages = standardOidsDeserialize.Where(u => ResolveUsage(u) == null).ToList();
            if (unresolvedUsages.Count > 0)
            {
                _logger.LogWarning(
                    "Key usage(s) {Unresolved} on the certificate profile match no OIDOptions row with "
                    + "KeyUsage='Standard' (by friendly name or OID), so they were omitted from the issued "
                    + "certificate.",
                    string.Join(", ", unresolvedUsages));
            }

            var allowedStandard = standardOidsDeserialize
                .Select(ResolveUsage)
                .Where(n => n != null)
                .Select(n => n!)
                .Distinct()
                .ToList();

            // A profile that ASKED for key usages must not end up with none — the same rule the
            // extended-key-usage path enforces above, and for the same reason.
            //
            // CertificateBuilderService emits the KeyUsage extension only when the resolved bit
            // set is non-zero, and a certificate with NO KeyUsage extension is unrestricted:
            // RFC 5280 §4.2.1.3 makes the extension the thing that narrows what a key may do, so
            // its absence narrows nothing. A profile whose usages all failed to resolve — one
            // spelling that no longer matches an OIDOptions row is enough, and PolicySyncService
            // writes KeyUsages verbatim from YAML with no catalog validation — therefore issued
            // a certificate STRICTLY MORE powerful than the one the operator described.
            //
            // The empty-input case is different and legitimate (a profile that deliberately
            // constrains nothing) and returns above before reaching here.
            if (standardOidsDeserialize.Count > 0 && allowedStandard.Count == 0)
            {
                throw new CertificatePolicyViolationException(
                [
                    "[KeyUsage] The certificate profile requests key usages "
                    + $"({string.Join(", ", standardOidsDeserialize)}) but none of them resolve against the "
                    + "OIDOptions catalog. Issuing would emit no KeyUsage extension at all, which leaves the "
                    + "certificate unrestricted for every usage. Correct the profile's spelling or add the "
                    + "missing catalog entries rather than issuing an unconstrained certificate."
                ]);
            }

            return allowedStandard;
        }

        /// <summary>
        /// Converts a key usage friendly name to the corresponding BouncyCastle <see cref="KeyUsage"/> bit flag.
        /// Delegates to the shared <see cref="KeyUsageFriendlyNames.Parse(string)"/> helper so the
        /// friendly-name map lives in exactly one place. Fails closed on unknown names.
        /// </summary>
        /// <param name="name">The key usage friendly name (e.g. "Digital Signature", "Key Encipherment").</param>
        /// <returns>The integer bit flag.</returns>
        /// <exception cref="InvalidOperationException">Thrown when <paramref name="name"/> is unrecognized.</exception>
        public int ParseKeyUsage(string name) => KeyUsageFriendlyNames.Parse(name);
    }
}
