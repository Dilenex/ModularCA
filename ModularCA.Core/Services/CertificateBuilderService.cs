using Microsoft.Extensions.Logging;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Net;
using System.Text.Json;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Builds signed X.509 certificates using BouncyCastle. Takes validated issuance parameters,
    /// constructs the certificate with all required extensions (BasicConstraints, SKI, AKI,
    /// KeyUsage, EKU, SANs, CDP, AIA, policies), and signs with the CA key through the signer:
    /// the builder holds a <see cref="KeyRef"/> and a <see cref="SigningContext"/>, never a key.
    /// </summary>
    public class CertificateBuilderService
    {
        private readonly ICaServiceUrlService _caServiceUrlService;
        private readonly ISigningService _signer;
        private readonly ILogger<CertificateBuilderService> _logger;

        /// <summary>
        /// Initializes a new instance of <see cref="CertificateBuilderService"/>.
        /// </summary>
        /// <param name="caServiceUrlService">Service for resolving AIA and CDP URLs per CA.</param>
        /// <param name="signer">The signer that holds every CA key.</param>
        /// <param name="logger">Logger instance.</param>
        public CertificateBuilderService(ICaServiceUrlService caServiceUrlService, ISigningService signer, ILogger<CertificateBuilderService> logger)
        {
            _caServiceUrlService = caServiceUrlService;
            _signer = signer ?? throw new ArgumentNullException(nameof(signer));
            _logger = logger;
        }

        /// <summary>
        /// Builds and signs an X.509 certificate using the provided parameters, signing with the
        /// CA key <paramref name="caKey"/> through the signer under <paramref name="signingContext"/>.
        /// Adds all standard extensions: BasicConstraints (with path length from signing profile for CA certs),
        /// SKI, AKI, KeyUsage, EKU, SANs, CDP, AIA, and policies.
        /// </summary>
        /// <param name="serialNumber">The serial number for the new certificate.</param>
        /// <param name="issuerCert">The issuing CA certificate.</param>
        /// <param name="caKey">The reference to the issuing CA key; the signer resolves it from the same certificate row.</param>
        /// <param name="signingContext">Who is asking and for which CA and space; the signer holds the key to it.</param>
        /// <param name="subjectDn">The subject distinguished name.</param>
        /// <param name="subjectPublicKey">The subject public key from the CSR.</param>
        /// <param name="validFrom">The NotBefore date.</param>
        /// <param name="validTo">The NotAfter date.</param>
        /// <param name="standardOids">Resolved standard key usage friendly names.</param>
        /// <param name="extendedOids">Resolved extended key usage OID strings.</param>
        /// <param name="subjectAlternativeNames">JSON array of SANs (e.g. ["DNS:example.com"]).</param>
        /// <param name="caCertificateId">The CA certificate ID for CDP/AIA lookup.</param>
        /// <param name="signingProfile">The signing profile for policy extensions.</param>
        /// <param name="isCa">Whether the certificate being issued is a CA certificate (controls BasicConstraints and path length).</param>
        /// <returns>The signed <see cref="X509Certificate"/>.</returns>
        public Task<X509Certificate> BuildCertificateAsync(
            BigInteger serialNumber,
            X509Certificate issuerCert,
            KeyRef caKey,
            SigningContext signingContext,
            X509Name subjectDn,
            AsymmetricKeyParameter subjectPublicKey,
            DateTime validFrom,
            DateTime validTo,
            List<string> standardOids,
            List<string> extendedOids,
            string? subjectAlternativeNames,
            Guid caCertificateId,
            SigningProfileEntity? signingProfile,
            bool isCa = false,
            bool allowWildcardSans = false,
            IReadOnlyList<RequestedExtension>? additionalExtensions = null)
        {
            ArgumentNullException.ThrowIfNull(caKey);
            ArgumentNullException.ThrowIfNull(signingContext);
            return BuildCertificateAsync(
                serialNumber, issuerCert,
                algorithm => new SigningServiceSignatureFactory(_signer, caKey, algorithm, signingContext),
                subjectDn, subjectPublicKey, validFrom, validTo, standardOids, extendedOids,
                subjectAlternativeNames, caCertificateId, signingProfile, isCa, allowWildcardSans, additionalExtensions);
        }

        /// <summary>id-kp-timeStamping, the one extended key usage a timestamp authority's certificate carries.</summary>
        internal const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";

        /// <summary>
        /// Whether the ExtendedKeyUsage extension of a certificate with <paramref name="extendedOids"/>
        /// is written critical: when the signing profile says so
        /// (<see cref="SigningProfileEntity.ExtendedKeyUsageCritical"/>), and always when the one
        /// usage is id-kp-timeStamping. RFC 3161 section 2.3 requires a timestamp authority's
        /// certificate to carry exactly that usage in a critical extension, and the token generator
        /// refuses a certificate that does not, so a CA created at run time, whose signing profile
        /// leaves the flag off, issued itself a TSA certificate its TSA could not sign with.
        /// </summary>
        /// <param name="extendedOids">The extended key usage OIDs the certificate will carry.</param>
        /// <param name="signingProfile">The signing profile the certificate is issued under, when there is one.</param>
        internal static bool ExtendedKeyUsageIsCritical(IReadOnlyList<string> extendedOids, SigningProfileEntity? signingProfile)
            => (signingProfile?.ExtendedKeyUsageCritical ?? false)
               || (extendedOids.Count == 1 && extendedOids[0] == TimeStampingEkuOid);

        /// <summary>
        /// Builds and signs an X.509 certificate with whatever <paramref name="signerFor"/> returns
        /// for the algorithm the issuer key signs with. The ExtendedKeyUsage extension is critical
        /// as <see cref="ExtendedKeyUsageIsCritical"/> decides. This is the seam for a CA whose key the
        /// signer does not hold yet: CA creation issues the infrastructure certificates of a new
        /// root before the root is registered, and passes a factory over the key it just
        /// generated. It goes away when CA creation generates keys inside the signer; every other
        /// caller uses the <see cref="KeyRef"/> overload. A CA certificate over an ML-KEM key, an
        /// ML-KEM certificate whose profile lacks keyEncipherment, and one with an extended usage
        /// that authenticates by signing are refused before anything is signed.
        /// </summary>
        /// <param name="serialNumber">The serial number for the new certificate.</param>
        /// <param name="issuerCert">The issuing CA certificate.</param>
        /// <param name="signerFor">Produces the signature factory for the algorithm the issuer key requires.</param>
        /// <param name="subjectDn">The subject distinguished name.</param>
        /// <param name="subjectPublicKey">The subject public key from the CSR.</param>
        /// <param name="validFrom">The NotBefore date.</param>
        /// <param name="validTo">The NotAfter date.</param>
        /// <param name="standardOids">Resolved standard key usage friendly names.</param>
        /// <param name="extendedOids">Resolved extended key usage OID strings.</param>
        /// <param name="subjectAlternativeNames">JSON array of SANs (e.g. ["DNS:example.com"]).</param>
        /// <param name="caCertificateId">The CA certificate ID for CDP/AIA lookup.</param>
        /// <param name="signingProfile">The signing profile for policy extensions.</param>
        /// <param name="isCa">Whether the certificate being issued is a CA certificate (controls BasicConstraints and path length).</param>
        /// <returns>The signed <see cref="X509Certificate"/>.</returns>
        public async Task<X509Certificate> BuildCertificateAsync(
            BigInteger serialNumber,
            X509Certificate issuerCert,
            Func<SignatureAlgorithm, ISignatureFactory> signerFor,
            X509Name subjectDn,
            AsymmetricKeyParameter subjectPublicKey,
            DateTime validFrom,
            DateTime validTo,
            List<string> standardOids,
            List<string> extendedOids,
            string? subjectAlternativeNames,
            Guid caCertificateId,
            SigningProfileEntity? signingProfile,
            bool isCa = false,
            bool allowWildcardSans = false,
            IReadOnlyList<RequestedExtension>? additionalExtensions = null)
        {
            ArgumentNullException.ThrowIfNull(signerFor);
            var issuerPublicKey = KeyCodec.PublicKeyOf(issuerCert);

            var certGen = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(serialNumber);
            certGen.SetIssuerDN(issuerCert.SubjectDN);
            certGen.SetSubjectDN(subjectDn);
            // Normalize the Kind before handing these to BouncyCastle. SetNotBefore/SetNotAfter
            // call ToUniversalTime(), which for a DateTimeKind.Unspecified value assumes LOCAL time
            // and adds the host's UTC offset. Requested windows are read back from MySQL by EF as
            // Unspecified, so an issuance that honoured the window recorded on the request produced
            // a certificate that was not valid until now-plus-the-server-offset — six hours on the
            // affected host, rejected by every relying party until then.
            certGen.SetNotBefore(CertificateValidityUtil.AsUtc(validFrom));
            certGen.SetNotAfter(CertificateValidityUtil.AsUtc(validTo));
            var leafPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(subjectPublicKey);
            certGen.SetSubjectPublicKeyInfo(leafPublicKeyInfo);

            // === Extensions ===

            // BasicConstraints — CA certificate with optional path length, or leaf
            if (isCa)
            {
                if (signingProfile?.MaxPathLength != null && signingProfile.MaxPathLength >= 0)
                {
                    certGen.AddExtension(X509Extensions.BasicConstraints, true,
                        new BasicConstraints(signingProfile.MaxPathLength.Value));
                }
                else
                {
                    certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
                }
            }
            else
            {
                certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            }

            // Subject Key Identifier (hash of the leaf cert's public key)
            certGen.AddExtension(X509Extensions.SubjectKeyIdentifier, false,
                X509ExtensionUtilities.CreateSubjectKeyIdentifier(leafPublicKeyInfo));

            // Authority Key Identifier (hash of the CA's public key — links leaf to CA)
            var caPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(issuerPublicKey);
            certGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
                X509ExtensionUtilities.CreateAuthorityKeyIdentifier(caPublicKeyInfo));

            // KeyUsage — fails closed on unknown friendly names via the shared helper.
            int usageFlags = 0;
            if (standardOids.Count != 0)
            {
                usageFlags = KeyUsageFriendlyNames.ParseMany(standardOids);
            }

            // A CA certificate must never assert keyEncipherment / dataEncipherment / keyAgreement.
            // Refused rather than quietly stripped: extensions are inside the signature and cannot
            // be corrected after issuance, so a reintroduction should be a failed creation and not
            // a non-compliant intermediate nobody notices for a year. Shared with the bootstrap
            // self-signed path so both builders enforce one rule set.
            CaCertificateRules.EnsureKeyUsagesPermitted(isCa, usageFlags, standardOids);
            CaCertificateRules.EnsureCaKeyCanSign(isCa, subjectPublicKey);
            SubjectKeyUsageRules.EnsureExtendedUsagesFitKey(isCa, subjectPublicKey, extendedOids);

            // An end-entity certificate says only what its key can do. The profile's list is the
            // same for every key its policy allows, and the seeded profiles name keyEncipherment,
            // which only an RSA key performs: for any other key the bit is left out here.
            usageFlags = SubjectKeyUsageRules.ForSubjectKey(isCa, subjectPublicKey, usageFlags, standardOids, out var unusableBits);
            if (unusableBits != 0)
                _logger.LogDebug(
                    "Key usages the subject key cannot perform were left out of the certificate (mask 0x{Removed:X}).", unusableBits);

            // When building a CA certificate, always normalise in keyCertSign and cRLSign.
            // These bits are MANDATORY on any BasicConstraints.cA=TRUE certificate (RFC 5280
            // §4.2.1.3) — a CA cert without keyCertSign makes every chain it signs fail path
            // validation. Adding them is therefore by-design correctness, not an error: a CA
            // profile that simply doesn't restate the implied CA bits (or has them intersected
            // away by restrictive profile inheritance) is still valid, and the cert is always
            // built correctly. Logged at debug only so this expected normalisation doesn't emit
            // a misleading warning on every single CA creation.
            usageFlags = CaCertificateRules.ApplyRequiredKeyUsages(isCa, usageFlags, out var addedCaBits);
            if (addedCaBits != 0)
            {
                _logger.LogDebug(
                    "Normalising mandatory CA key usages onto CA certificate (added mask 0x{Missing:X}: keyCertSign/cRLSign per RFC 5280 §4.2.1.3).",
                    addedCaBits);
            }

            if (usageFlags != 0)
            {
                certGen.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(usageFlags));
            }

            // Subject Alternative Names — strict prefix-split, one switch per type,
            // hard error on unknown/unsupported types. Replaces the old Contains()
            // classifier that silently dropped URI / EMAIL / RID / DirName entries.
            if (!string.IsNullOrWhiteSpace(subjectAlternativeNames))
            {
                var sanList = JsonSerializer.Deserialize<List<string>>(subjectAlternativeNames, SafeJsonOptions.Default);
                if (sanList != null && sanList.Count > 0)
                {
                    var sanNames = new List<GeneralName>();
                    foreach (var entry in sanList)
                    {
                        if (string.IsNullOrWhiteSpace(entry)) continue;
                        var idx = entry.IndexOf(':');
                        if (idx < 1)
                            throw new InvalidOperationException(
                                $"SAN entry '{entry}' is missing a TYPE:value prefix (expected DNS:, IP:, URI:, EMAIL:).");
                        var type = entry[..idx].Trim().ToUpperInvariant();
                        var value = entry[(idx + 1)..].Trim();

                        switch (type)
                        {
                            case "DNS":
                                DnComponentSanitizer.ValidateDnsName(value, allowWildcardSans);
                                sanNames.Add(SanGeneralNames.Build(type, value));
                                break;
                            case "IP":
                                var ipValue = value;
                                // BouncyCastle stores IP SANs as hex-encoded DER octets (e.g. "#0a090d01").
                                // Convert to dotted-decimal / colon-hex notation for re-encoding.
                                if (ipValue.StartsWith('#') && (ipValue.Length == 9 || ipValue.Length == 33))
                                {
                                    var hexBytes = Convert.FromHexString(ipValue[1..]);
                                    ipValue = new IPAddress(hexBytes).ToString();
                                }
                                if (!IPAddress.TryParse(ipValue, out _))
                                    throw new InvalidOperationException($"IP SAN '{value}' is not a valid IP literal.");
                                sanNames.Add(SanGeneralNames.Build(type, ipValue));
                                break;
                            case "URI":
                                DnComponentSanitizer.ValidateUri(value);
                                sanNames.Add(SanGeneralNames.Build(type, value));
                                break;
                            case "EMAIL":
                            case "RFC822":
                                DnComponentSanitizer.ValidateEmail(value);
                                sanNames.Add(SanGeneralNames.Build(type, value));
                                break;
                            case "UPN":
                                // Microsoft otherName (1.3.6.1.4.1.311.20.2.3). This is the name
                                // Windows maps a smart-card logon certificate to an Active
                                // Directory account by, so it is an identity claim rather than a
                                // network name — see UpnSanEncoding and ValidateUpn.
                                DnComponentSanitizer.ValidateUpn(value);
                                sanNames.Add(SanGeneralNames.Build(type, value));
                                break;
                            default:
                                throw new InvalidOperationException(
                                    $"Unsupported SAN type '{type}' in entry '{entry}'. " +
                                    $"Supported types: {SanGeneralNames.SupportedTypes}.");
                        }
                    }
                    if (sanNames.Count > 0)
                    {
                        var sanBuilder = new GeneralNames(sanNames.ToArray());
                        certGen.AddExtension(X509Extensions.SubjectAlternativeName, false, sanBuilder);
                    }
                }
            }

            // ExtendedKeyUsage — anyExtendedKeyUsage (2.5.29.37.0) is explicitly filtered out
            // in IssuanceValidationService.SetupAllowedExtendedOids, so by the time we get here
            // the list is already safe. Criticality is sourced from the signing profile's
            // ExtendedKeyUsageCritical flag (RFC 5280 §4.2.1.12 recommends critical when the
            // cert's purpose is restricted). Default false for backwards compat.
            //
            // An EKU on a CA constrains every certificate beneath it, so a CA-flagged profile that
            // lists EKUs is refused here rather than emitted. This is the runtime counterpart to
            // the identical refusal on the bootstrap self-signed path: previously only the latter
            // enforced it, leaving every admin-created intermediate able to carry an EKU silently.
            CaCertificateRules.EnsureNoExtendedKeyUsage(isCa, extendedOids);

            bool hasOcspSigningEku = false;
            if (extendedOids.Count != 0)
            {
                var usages = extendedOids.Select(u => new DerObjectIdentifier(u)).ToList();
                var ekuCritical = ExtendedKeyUsageIsCritical(extendedOids, signingProfile);
                certGen.AddExtension(X509Extensions.ExtendedKeyUsage, ekuCritical, new ExtendedKeyUsage(usages));
                hasOcspSigningEku = extendedOids.Contains("1.3.6.1.5.5.7.3.9");
            }

            // Any cert carrying id-kp-OCSPSigning EKU must
            // also carry id-pkix-ocsp-nocheck (OID 1.3.6.1.5.5.7.48.1.5, non-
            // critical, NULL value) per RFC 6960 §4.2.2.2.1 so relying parties
            // don't loop back to the same responder to revocation-check it.
            // Emit unconditionally — even if the operator didn't ask for it,
            // it's safe (the extension only applies to responder-signer certs)
            // and correctness is more important than operator intent here.
            if (hasOcspSigningEku)
            {
                certGen.AddExtension(
                    new DerObjectIdentifier("1.3.6.1.5.5.7.48.1.5"),
                    critical: false,
                    extensionValue: DerNull.Instance);
            }

            // CDP and AIA extensions
            await AddCdpAndAiaExtensionsAsync(certGen, caCertificateId);

            // Name constraints, policy, and path length extensions from signing profile
            AddPolicyExtensions(certGen, signingProfile, isCa);

            // Extensions the request itself asked for, after every profile-driven one so a request
            // can never pre-empt the profile's say on an OID it governs.
            AddRequestedExtensions(certGen, additionalExtensions);

            // === Sign through the signer, with the algorithm the issuer key type requires ===
            var signer = signerFor(SignatureAlgorithm.ForPublicKey(issuerPublicKey));
            return certGen.Generate(signer);
        }

        /// <summary>
        /// Resolves the subject DN from a PKCS#10 CSR, falling back to the first DNS SAN
        /// stored on the CSR entity when the CSR itself has an empty subject.
        /// </summary>
        /// <param name="csr">The parsed PKCS#10 certification request.</param>
        /// <param name="csrEntity">The CSR database entity (used for SAN fallback).</param>
        /// <returns>The resolved X509Name for the certificate subject.</returns>
        /// <summary>
        /// Extension OIDs the certificate and signing profiles decide. A request asking for one of
        /// these is refused rather than silently overridden or duplicated.
        /// </summary>
        private static readonly HashSet<string> ProfileGovernedExtensionOids = new(StringComparer.Ordinal)
        {
            X509Extensions.BasicConstraints.Id, X509Extensions.SubjectKeyIdentifier.Id, X509Extensions.AuthorityKeyIdentifier.Id,
            X509Extensions.KeyUsage.Id, X509Extensions.ExtendedKeyUsage.Id, X509Extensions.SubjectAlternativeName.Id,
            X509Extensions.CrlDistributionPoints.Id, X509Extensions.AuthorityInfoAccess.Id, X509Extensions.NameConstraints.Id,
            X509Extensions.CertificatePolicies.Id, X509Extensions.InhibitAnyPolicy.Id, X509Extensions.PolicyConstraints.Id,
            X509Extensions.IssuerAlternativeName.Id, X509Extensions.SubjectDirectoryAttributes.Id,
            "1.3.6.1.5.5.7.48.1.5",   // OCSP no-check, emitted by the builder itself
        };

        /// <summary>
        /// Adds the extensions a request asked for (<see cref="CertRequestEntity.AdditionalExtensions"/>).
        /// Refuses an OID the profiles govern, a malformed OID, a duplicate, or a value that is not DER.
        /// </summary>
        private static void AddRequestedExtensions(X509V3CertificateGenerator certGen, IReadOnlyList<RequestedExtension>? extensions)
        {
            if (extensions == null || extensions.Count == 0) return;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var ext in extensions)
            {
                DerObjectIdentifier oid;
                try { oid = new DerObjectIdentifier(ext.Oid); }
                catch (FormatException) { throw new InvalidRequestException($"Requested extension OID '{ext.Oid}' is not a valid object identifier."); }
                if (ProfileGovernedExtensionOids.Contains(oid.Id))
                    throw new InvalidRequestException($"Requested extension {oid.Id} is decided by the certificate profile and cannot be supplied by the request.");
                if (!seen.Add(oid.Id))
                    throw new InvalidRequestException($"Requested extension {oid.Id} appears more than once.");
                Asn1Object value;
                try { value = Asn1Object.FromByteArray(ext.Value); }
                catch (Exception e) when (e is IOException or FormatException or ArgumentException)
                { throw new InvalidRequestException($"Requested extension {oid.Id} does not carry a DER value."); }
                certGen.AddExtension(oid, ext.Critical, value);
            }
        }

        public X509Name ResolveSubjectDn(Pkcs10CertificationRequest csr, CertRequestEntity csrEntity)
            => SubjectOf(csr, csrEntity);

        /// <summary>
        /// The subject a request asks for before any override: the CSR's own, or, when the CSR
        /// carries none (common with ACME), a common name taken from the request's first DNS SAN.
        /// </summary>
        internal static X509Name SubjectOf(Pkcs10CertificationRequest csr, CertRequestEntity csrEntity)
        {
            var csrSubject = csr.GetCertificationRequestInfo().Subject;
            if (csrSubject != null && csrSubject.ToString().Length > 0)
                return csrSubject;

            // CSR has no subject DN (common with ACME/certbot) — default CN to the first DNS SAN
            if (!string.IsNullOrWhiteSpace(csrEntity.SubjectAlternativeNames))
            {
                var sans = JsonSerializer.Deserialize<List<string>>(csrEntity.SubjectAlternativeNames, SafeJsonOptions.Default);
                var firstDns = sans?.FirstOrDefault(s => s.StartsWith("DNS:", StringComparison.OrdinalIgnoreCase));
                if (firstDns != null)
                {
                    var dnsValue = firstDns[(firstDns.IndexOf(':') + 1)..].Trim();
                    // Sanitize the default CN derived from a SAN so
                    // control chars / BIDI overrides / over-length SANs can't
                    // seed a hostile subject DN.
                    dnsValue = DnComponentSanitizer.Sanitize("CN", dnsValue, DnComponentSanitizer.CommonNameMaxLength);
                    // Built from the value, never parsed from text: a name with ',' '+' or '='
                    // stays one common name rather than adding attributes.
                    return new X509Name([X509Name.CN], [SubjectDnText.AsConverterInput(dnsValue)]);
                }
            }

            return csrSubject ?? new X509Name("");
        }

        /// <summary>
        /// Adds CRL Distribution Points (CDP) and Authority Information Access (AIA) extensions
        /// to the certificate being generated. Delegates all URL resolution to
        /// <see cref="ICaServiceUrlService.ResolveForCaAsync"/>, which merges the CA's stored
        /// <c>PublicBaseUrl</c> with any custom URL lists — relative entries get prefixed, empty
        /// lists fall back to the standard short-URL pattern (<c>{base}/crl/{label}</c>,
        /// <c>{base}/ocsp</c>, <c>{base}/ca/{label}</c>).
        /// </summary>
        /// <param name="certGen">The certificate generator to add extensions to.</param>
        /// <param name="caCertificateId">The CA certificate ID to look up service URLs for.</param>
        internal async Task AddCdpAndAiaExtensionsAsync(X509V3CertificateGenerator certGen, Guid caCertificateId)
        {
            var resolved = await _caServiceUrlService.ResolveForCaAsync(caCertificateId);

            // Dedupe on each URL list before emitting extension entries
            // so configuration drift between the CA entity and the custom URL list
            // doesn't produce a cert with repeated CDP / AIA entries.
            var cdpUrls = resolved.CdpUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var ocspUrls = resolved.OcspUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var caIssuerUrls = resolved.CaIssuerUrls.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            // CRL Distribution Points (CDP)
            if (cdpUrls.Count > 0)
            {
                var distributionPoints = cdpUrls.Select(url =>
                    new DistributionPoint(
                        new DistributionPointName(
                            new GeneralNames(new GeneralName(GeneralName.UniformResourceIdentifier, url))),
                        null, null))
                    .ToArray();

                certGen.AddExtension(X509Extensions.CrlDistributionPoints, false, new CrlDistPoint(distributionPoints));
            }

            // Authority Information Access (AIA) — OCSP + CA Issuers
            var accessDescriptions = new List<AccessDescription>();

            foreach (var ocspUrl in ocspUrls)
            {
                accessDescriptions.Add(new AccessDescription(
                    AccessDescription.IdADOcsp,
                    new GeneralName(GeneralName.UniformResourceIdentifier, ocspUrl)));
            }

            foreach (var caIssuerUrl in caIssuerUrls)
            {
                accessDescriptions.Add(new AccessDescription(
                    AccessDescription.IdADCAIssuers,
                    new GeneralName(GeneralName.UniformResourceIdentifier, caIssuerUrl)));
            }

            if (accessDescriptions.Count > 0)
            {
                certGen.AddExtension(X509Extensions.AuthorityInfoAccess, false,
                    new AuthorityInformationAccess(accessDescriptions.ToArray()));
            }
        }

        /// <summary>
        /// Adds name constraints, certificate policies, and inhibit-any-policy extensions
        /// from the signing profile configuration.
        /// </summary>
        /// <param name="certGen">The certificate generator to add extensions to.</param>
        /// <param name="profile">The signing profile containing policy configuration.</param>
        /// <param name="isCa">Whether the certificate being issued is a CA certificate.</param>
        private static void AddPolicyExtensions(X509V3CertificateGenerator certGen, SigningProfileEntity? profile, bool isCa)
        {
            if (profile == null) return;

            // NameConstraints (critical) — only for CA certs
            if (isCa && (!string.IsNullOrWhiteSpace(profile.NameConstraintsPermitted)
                      || !string.IsNullOrWhiteSpace(profile.NameConstraintsExcluded)))
            {
                var permitted = ParseSubtrees(profile.NameConstraintsPermitted);
                var excluded = ParseSubtrees(profile.NameConstraintsExcluded);
                if (permitted != null || excluded != null)
                {
                    certGen.AddExtension(X509Extensions.NameConstraints, true,
                        new NameConstraints(SubtreesOrNull(permitted), SubtreesOrNull(excluded)));
                }
            }

            // CertificatePolicies — emit one PolicyInformation per OID, optionally with
            // CpsUri and UserNotice qualifier sequences sourced from PolicyQualifiersJson.
            // The qualifiers JSON shape is { "<oid>": { "cpsUri": "...", "userNotice": "...", "critical": false } }.
            // Missing keys mean "no qualifiers, non-critical". The extension itself is marked
            // critical when any per-OID `critical` flag is true.
            if (!string.IsNullOrWhiteSpace(profile.PolicyOids))
            {
                var oids = JsonSerializer.Deserialize<List<string>>(profile.PolicyOids, SafeJsonOptions.Default);
                if (oids != null && oids.Count > 0)
                {
                    var qualifierMap = ParsePolicyQualifiers(profile.PolicyQualifiersJson);
                    var policies = oids.Select(o => BuildPolicyInformation(o, qualifierMap)).ToArray();
                    var critical = qualifierMap.Values.Any(q => q.Critical);
                    certGen.AddExtension(X509Extensions.CertificatePolicies, critical,
                        new CertificatePolicies(policies));
                }
            }

            // InhibitAnyPolicy
            if (profile.InhibitAnyPolicy)
            {
                certGen.AddExtension(X509Extensions.InhibitAnyPolicy, true,
                    DerInteger.ValueOf(0));
            }
        }

        /// <summary>
        /// Parsed per-OID qualifier metadata for the CertificatePolicies extension. Built from
        /// <see cref="SigningProfileEntity.PolicyQualifiersJson"/> by <see cref="ParsePolicyQualifiers"/>
        /// and consumed by <see cref="BuildPolicyInformation"/>. Named with a "Config" suffix so it
        /// does not collide with BouncyCastle's <c>Org.BouncyCastle.Asn1.X509.PolicyQualifierInfo</c>.
        /// </summary>
        private readonly record struct PolicyQualifierConfig(string? CpsUri, string? UserNotice, bool Critical);

        /// <summary>
        /// Parses the per-OID qualifier metadata stored on the signing profile. Shape:
        /// <c>{ "&lt;oid&gt;": { "cpsUri": "...", "userNotice": "...", "critical": false } }</c>.
        /// Missing keys map to a default "no qualifiers, non-critical" record so callers can
        /// look up any OID safely. Malformed JSON returns an empty map.
        /// </summary>
        private static Dictionary<string, PolicyQualifierConfig> ParsePolicyQualifiers(string? json)
        {
            var result = new Dictionary<string, PolicyQualifierConfig>(StringComparer.Ordinal);
            if (string.IsNullOrWhiteSpace(json)) return result;

            try
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Object) return result;
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    var oid = prop.Name;
                    var value = prop.Value;
                    string? cpsUri = null;
                    string? userNotice = null;
                    bool critical = false;
                    if (value.ValueKind == JsonValueKind.Object)
                    {
                        if (value.TryGetProperty("cpsUri", out var cpsEl) && cpsEl.ValueKind == JsonValueKind.String)
                            cpsUri = cpsEl.GetString();
                        if (value.TryGetProperty("userNotice", out var unEl) && unEl.ValueKind == JsonValueKind.String)
                            userNotice = unEl.GetString();
                        if (value.TryGetProperty("critical", out var critEl) &&
                            (critEl.ValueKind == JsonValueKind.True || critEl.ValueKind == JsonValueKind.False))
                            critical = critEl.GetBoolean();
                    }
                    result[oid] = new PolicyQualifierConfig(cpsUri, userNotice, critical);
                }
            }
            catch (JsonException)
            {
                // Tolerated: a malformed qualifier blob downgrades to "no qualifiers" rather than
                // failing issuance entirely. The signing-profile editor in the admin UI is the
                // place to validate the JSON shape before persisting.
            }
            return result;
        }

        /// <summary>
        /// Builds a <see cref="PolicyInformation"/> for the given OID, attaching CPS-URI and
        /// UserNotice qualifier sequences when the qualifier map carries them. Returns a
        /// qualifier-less PolicyInformation when no entry exists.
        /// </summary>
        private static PolicyInformation BuildPolicyInformation(string oid, IReadOnlyDictionary<string, PolicyQualifierConfig> qualifiers)
        {
            var policyOid = new DerObjectIdentifier(oid);
            if (!qualifiers.TryGetValue(oid, out var info))
                return new PolicyInformation(policyOid);

            var qualifierList = new List<PolicyQualifierInfo>();
            if (!string.IsNullOrWhiteSpace(info.CpsUri))
            {
                qualifierList.Add(new PolicyQualifierInfo(
                    PolicyQualifierID.IdQtCps,
                    new DerIA5String(info.CpsUri)));
            }
            if (!string.IsNullOrWhiteSpace(info.UserNotice))
            {
                // RFC 5280 §4.2.1.4 UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText OPTIONAL }
                // We only emit explicitText. UTF8String is the modern choice; IA5String is also legal.
                var notice = new UserNotice(null, new DisplayText(DisplayText.ContentTypeUtf8String, info.UserNotice));
                qualifierList.Add(new PolicyQualifierInfo(
                    PolicyQualifierID.IdQtUnotice,
                    notice));
            }

            if (qualifierList.Count == 0)
                return new PolicyInformation(policyOid);

            return new PolicyInformation(policyOid, new DerSequence(qualifierList.ToArray()));
        }

        /// <summary>
        /// Public helper that builds a <see cref="NameConstraints"/> ASN.1 structure from a pair
        /// of JSON arrays in the same format the signing-profile entity uses
        /// (<c>["DNS:.example.com", "IP:10.0.0.0/8", "EMAIL:example.com"]</c>). Returns
        /// <c>null</c> when both inputs are null/empty so callers can treat the whole
        /// extension as optional. Used by <c>CaCreationService</c> to attach
        /// NameConstraints at CA-creation time, before the per-CA signing profile exists.
        /// Throws <see cref="InvalidOperationException"/> on an entry <see cref="NameConstraintRules"/> refuses.
        /// </summary>
        /// <param name="permittedJson">JSON array of permitted general-name entries.</param>
        /// <param name="excludedJson">JSON array of excluded general-name entries.</param>
        /// <returns>A populated <see cref="NameConstraints"/> instance, or <c>null</c> if neither input has content.</returns>
        public static NameConstraints? BuildNameConstraints(string? permittedJson, string? excludedJson)
        {
            var permitted = ParseSubtrees(permittedJson);
            var excluded = ParseSubtrees(excludedJson);
            if (permitted == null && excluded == null)
                return null;
            return new NameConstraints(SubtreesOrNull(permitted), SubtreesOrNull(excluded));
        }

        /// <summary>
        /// Parses a JSON array of general name entries (e.g. "DNS:example.com") into GeneralSubtree objects
        /// for use in NameConstraints extensions, through <see cref="NameConstraintRules.ParseJson"/>: the
        /// parser the save-time checks run. Null for a blank field or an empty array. An invalid entry
        /// throws <see cref="InvalidOperationException"/> instead of being dropped, since dropping it
        /// would encode a constraint other than the one configured.
        /// </summary>
        private static GeneralSubtree[]? ParseSubtrees(string? json) => NameConstraintRules.ParseJson(json);

        /// <summary>
        /// The subtrees as the <see cref="GeneralSubtrees"/> a <see cref="NameConstraints"/> takes,
        /// or null to leave that half of the extension out.
        /// </summary>
        private static GeneralSubtrees? SubtreesOrNull(GeneralSubtree[]? subtrees)
            => subtrees == null ? null : new GeneralSubtrees(subtrees);
    }
}
