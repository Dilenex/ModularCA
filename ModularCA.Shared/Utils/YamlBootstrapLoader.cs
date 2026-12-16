using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace ModularCA.Shared.Utils
{
    /// <summary>
    /// Loads CA bootstrap configuration from bootstrap.yaml for unattended setup.
    /// Database credentials are handled separately by <see cref="YamlSetupDatabaseLoader"/> and <see cref="YamlDbConfigLoader"/>.
    /// </summary>
    public static class YamlBootstrapLoader
    {
        /// <summary>
        /// Deserializes a bootstrap.yaml file into a <see cref="BootstrapConfig"/>.
        /// </summary>
        public static BootstrapConfig Load(string path)
        {
            var yaml = File.ReadAllText(path);
            var deserializer = new DeserializerBuilder()
                .WithNamingConvention(PascalCaseNamingConvention.Instance)
                .IgnoreUnmatchedProperties()
                .Build();

            return deserializer.Deserialize<BootstrapConfig>(yaml);
        }

        public class BootstrapConfig
        {
            public CaConfig CA { get; set; } = new();

            /// <summary>The Issuing CA made under the root. A file without the section gets one with the defaults.</summary>
            public IssuingCaConfig IssuingCA { get; set; } = new();

            public SigningProfileConfig SigningProfile { get; set; } = new();
            public HttpsApiConfig HttpsApi { get; set; } = new();
            public FeaturesConfig Features { get; set; } = new();
            public AdministrationConfig Administration { get; set; } = new();
            public AcmeBootstrapConfig Acme { get; set; } = new();
            public HubBootstrapConfig Hub { get; set; } = new();
        }

        /// <summary>What a ModularCA Hub gives the instance it makes. Absent on an instance with no hub.</summary>
        public class HubBootstrapConfig
        {
            /// <summary>
            /// The SHA-256 of the hub's affiliation token, as 64 hex digits; never the token. The
            /// hub makes the token and keeps it. The bootstrap stores this hash with the
            /// instance's settings, and from then on every request on the hub's local connection
            /// must carry the token. Absent or empty, the instance holds none and that check is
            /// off until one is given (<c>--set-hub-token-hash</c>, or over the connection).
            /// </summary>
            public string? AffiliationTokenSha256 { get; set; }
        }

        /// <summary>ACME settings applied to the first CA at bootstrap.</summary>
        public class AcmeBootstrapConfig
        {
            /// <summary>
            /// Whether the first CA's http-01 validator may fetch challenges from private, loopback
            /// and link-local addresses, and resolve names through this host's hosts file. An
            /// internal CA needs it; false (the default, and the key being absent) refuses them.
            /// It changes nothing unless <see cref="FeaturesConfig.ACME"/> is on.
            /// </summary>
            public bool AllowPrivateAddressValidation { get; set; }
        }

        /// <summary>
        /// Who will administer the instance, which decides whether key ceremonies start on, and how
        /// the first administrator gets in: by a claim token, or by a generated password left in an
        /// owner-only file.
        /// </summary>
        public class AdministrationConfig
        {
            /// <summary>
            /// Whether more than one person will administer this CA. False starts key ceremonies
            /// off for the instance policy and the first space, because a lone administrator could
            /// never get one approved, and lets a system super-administrator approve their own
            /// certificate requests; true starts ceremonies on and self-approval off. Null (the key
            /// is absent) keeps the defaults: ceremonies on, self-approval off.
            /// </summary>
            public bool? MultipleAdministrators { get; set; }

            /// <summary>
            /// The lowercase hex SHA-256 of a one-time claim token, for handing over the first
            /// administrator (<c>superadmin</c>) without the instance ever making its password. Given,
            /// the bootstrap creates the account with no password and records the claim; whoever
            /// holds the token sets the password once at the console's claim page
            /// (<c>POST /api/v1/auth/claim</c>), and nothing secret is printed or written. The file
            /// carries only the hash, never the token: generate both with
            /// <c>ModularCA.API --new-claim-token</c>, or hash 32 random bytes encoded base64url
            /// yourself (<c>printf %s "$token" | sha256sum</c>). Null (the key is absent) generates a
            /// password instead and leaves it in the owner-only file <c>config/initial-admin-password</c>.
            /// </summary>
            public string? ClaimTokenSha256 { get; set; }

            /// <summary>
            /// How many hours after the bootstrap the claim of <see cref="ClaimTokenSha256"/> expires.
            /// Null (the key is absent) is 168, seven days. At most 8760, a year. Ignored without
            /// <see cref="ClaimTokenSha256"/>.
            /// </summary>
            public int? ClaimTokenLifetimeHours { get; set; }
        }

        /// <summary>
        /// Feature flags written into the database during bootstrap.
        /// ACME/EST/SCEP/CMP default to <c>false</c> so a first-run install does not expose
        /// enrollment protocols the operator has not explicitly opted into; CRL/OCSP remain
        /// on because a working PKI cannot function without them.
        /// </summary>
        public class FeaturesConfig
        {
            public bool CRL { get; set; } = true;
            public bool OCSP { get; set; } = true;
            public bool ACME { get; set; } = false;
            public bool EST { get; set; } = false;
            public bool SCEP { get; set; } = false;
            public bool CMP { get; set; } = false;
            /// <summary>Windows autoenrollment (MS-WSTEP). Off by default like the other enrollment protocols.</summary>
            public bool MSAE { get; set; } = false;
        }

        /// <summary>
        /// Web TLS certificate configuration loaded from bootstrap.yaml. Controls the
        /// certificate issued for the management UI / API listener at the end of bootstrap.
        /// Class name is retained for backwards compatibility with existing bootstrap.yaml files.
        /// </summary>
        public class HttpsApiConfig
        {
            /// <summary>Common Name (CN) — primary DNS name or hostname of the management UI.</summary>
            public string CN { get; set; } = "ModularCA API";

            /// <summary>Organization (O) — subject DN component. Optional.</summary>
            public string? Organization { get; set; }

            /// <summary>Organizational Unit (OU) — subject DN component. Optional.</summary>
            public string? OrganizationalUnit { get; set; }

            /// <summary>Locality / city (L) — subject DN component. Optional.</summary>
            public string? Locality { get; set; }

            /// <summary>State / province (ST) — subject DN component. Optional.</summary>
            public string? State { get; set; }

            /// <summary>Country (C) — 2-letter ISO-3166 code for the subject DN. Optional.</summary>
            public string? Country { get; set; }

            /// <summary>
            /// Pre-computed full subject DN string. When non-empty this takes precedence over
            /// the individual CN / O / OU / L / ST / C fields in the issuer pipeline. The setup
            /// wizard populates this with the DN that was validated against the ACME request
            /// profile so the issued cert exactly matches what the operator approved.
            /// </summary>
            public string? SubjectDn { get; set; }

            /// <summary>Subject Alternative Names. Each entry is typed as "DNS:host" or "IP:addr".</summary>
            public List<string> SANs { get; set; } = new() { "DNS:localhost", "IP:127.0.0.1" };

            /// <summary>
            /// The bare hostname or IP address clients reach this instance by, written to
            /// <c>Https.PublicDomain</c> in config.yaml. ACME directory URLs, redirects, the
            /// WebAuthn origin and the CRL, OCSP and AIA URLs in issued certificates are built
            /// from it. Null (the key is absent) takes the first <c>DNS:</c> entry of
            /// <see cref="SANs"/> that is not <c>localhost</c>, or <c>localhost</c> when there is
            /// none. A value no SAN covers is added to the certificate's SANs.
            /// </summary>
            public string? PublicDomain { get; set; }

            /// <summary>HTTPS port the management UI listens on.</summary>
            public int Port { get; set; } = 8443;

            /// <summary>
            /// Plain-HTTP port used for CRL, OCSP and AIA distribution. Set to 0 to disable plain
            /// HTTP, in which case no CDP/AIA URL is embedded in issued certificates.
            /// <para>
            /// This was previously hardcoded as <c>8080</c> where config.yaml is written and not
            /// represented here at all, so the AIA/CDP builder had nothing correct to read and
            /// pointed at the TLS port instead. It is a config field now so the listener and the
            /// URLs embedded in certificates come from one value.
            /// </para>
            /// </summary>
            public int HttpPort { get; set; } = 8080;

            /// <summary>
            /// Web TLS certificate validity in days. Default 397 — the CA/Browser Forum maximum
            /// for publicly-trusted server certificates (effective 2020). The issuing signing
            /// profile may enforce a shorter ceiling.
            /// </summary>
            public int ValidityDays { get; set; } = 397;

            /// <summary>
            /// The key algorithm of the Web TLS certificate the first start issues: <c>ECDSA</c>,
            /// <c>RSA</c>, or <c>ML-DSA-44</c>, <c>ML-DSA-65</c> or <c>ML-DSA-87</c>, the keys the
            /// console's own certificate may have. Null (the key is absent) leaves the choice to the
            /// first start, which issues ECDSA P-256, as before this key existed.
            /// </summary>
            public string? KeyAlgorithm { get; set; }

            /// <summary>
            /// The size of <see cref="KeyAlgorithm"/>: bits for RSA (2048 when absent), the curve
            /// size for ECDSA (256 when absent); not read for ML-DSA.
            /// </summary>
            public int? KeySize { get; set; }
        }

        /// <summary>The root CA of an unattended bootstrap.</summary>
        public class CaConfig
        {
            /// <summary>
            /// The root's key algorithm. Left out, it is the default of <see cref="DefaultKeyFamily"/>:
            /// RSA, or ML-DSA-65 (<see cref="KeyFamilyDefaults.BootstrapRootKey"/>).
            /// </summary>
            public string Algorithm
            {
                get => _algorithm ?? KeyFamilyDefaults.BootstrapRootKey(DefaultKeyFamily).Algorithm;
                set => _algorithm = value;
            }
            private string? _algorithm;

            /// <summary>
            /// The root's key size, read for RSA and ECDSA. Left out, it is 4096, or the size of
            /// the default key when <see cref="Algorithm"/> is left out too.
            /// </summary>
            public int KeySize
            {
                get => _keySize ?? (_algorithm == null ? KeyFamilyDefaults.BootstrapRootKey(DefaultKeyFamily).KeySize : 4096);
                set => _keySize = value;
            }
            private int? _keySize;

            /// <summary>
            /// What the instance pre-selects for keys from then on, written to
            /// <c>CertPolicy.DefaultKeyFamily</c>: <c>Classical</c> (the default, and the key
            /// being absent) or <c>PostQuantum</c>. It decides the root key only when
            /// <see cref="Algorithm"/> is left out. With <see cref="PqcOnly"/> the key being absent
            /// is <c>PostQuantum</c>, so the root key left out is ML-DSA-65.
            /// </summary>
            public ModularCA.Shared.Models.Config.DefaultKeyFamily DefaultKeyFamily
            {
                get => _defaultKeyFamily ?? (PqcOnly ? ModularCA.Shared.Models.Config.DefaultKeyFamily.PostQuantum : ModularCA.Shared.Models.Config.DefaultKeyFamily.Classical);
                set => _defaultKeyFamily = value;
            }
            private ModularCA.Shared.Models.Config.DefaultKeyFamily? _defaultKeyFamily;

            /// <summary>Whether the file named <see cref="DefaultKeyFamily"/> rather than leaving it to its default.</summary>
            [YamlIgnore]
            public bool DefaultKeyFamilyGiven => _defaultKeyFamily != null;

            /// <summary>
            /// Whether the instance starts in PQC Only mode (<c>CA.PqcOnly</c>):
            /// <c>SecurityPolicy.PqcOnlySince</c> is set to the time the bootstrap began, and the
            /// seeded lists are post-quantum. With it, an explicit <c>DefaultKeyFamily: Classical</c>,
            /// a root key that is not post-quantum, an <c>HttpsApi.KeyAlgorithm</c> that is neither
            /// post-quantum nor RSA or ECDSA, and <c>Features.SCEP</c> or <c>Features.MSAE</c> set
            /// to true are refused before anything is changed. False (the default, and the key
            /// being absent) changes nothing.
            /// </summary>
            public bool PqcOnly { get; set; }

            public int ValidityYears { get; set; } = 10;
            public CaSubjectConfig Subject { get; set; } = new();
        }

        /// <summary>
        /// The Issuing CA of an unattended bootstrap: an intermediate CA under the root, which signs
        /// the Web TLS certificate and is the default CA for new certificates and the enrollment
        /// protocols.
        /// </summary>
        public class IssuingCaConfig
        {
            /// <summary>
            /// Whether the bootstrap makes the Issuing CA. True by default, also when the file has no
            /// <c>IssuingCA</c> section. False leaves the root signing directly, and the other keys
            /// are not read.
            /// </summary>
            public bool Create { get; set; } = true;

            /// <summary>
            /// Its common name. Absent, it is <see cref="KeyFamilyDefaults.IssuingCaName"/> of
            /// <c>CA.Subject.O</c>.
            /// </summary>
            public string? CN { get; set; }

            /// <summary>
            /// Its key algorithm, spelled as <see cref="CaConfig.Algorithm"/>. Absent, the key follows
            /// the root's (<see cref="KeyFamilyDefaults.IssuingCaKey"/>) and <see cref="KeySize"/> is
            /// not read.
            /// </summary>
            public string? Algorithm { get; set; }

            /// <summary>Its key size, read for RSA (4096 when absent) and ECDSA (384 when absent).</summary>
            public int? KeySize { get; set; }

            /// <summary>Its validity in years, shortened to end with the root. 10 when absent.</summary>
            public int ValidityYears { get; set; } = 10;

            /// <summary>The key to make: the one named, or the one that follows the root's.</summary>
            /// <param name="rootAlgorithm">The root's algorithm.</param>
            /// <param name="rootKeySize">The root's key size; 0 for an algorithm that has none.</param>
            /// <returns>The algorithm, and its size: 0 for an algorithm that has none.</returns>
            public (string Algorithm, int KeySize) ResolveKey(string rootAlgorithm, int rootKeySize)
            {
                if (string.IsNullOrWhiteSpace(Algorithm))
                    return KeyFamilyDefaults.IssuingCaKey(rootAlgorithm, rootKeySize);
                var named = Algorithm.Trim();
                if (named.Equals("RSA", StringComparison.OrdinalIgnoreCase)) return ("RSA", KeySize ?? 4096);
                if (named.Equals("ECDSA", StringComparison.OrdinalIgnoreCase)) return ("ECDSA", KeySize ?? 384);
                return (named, 0);
            }
        }

        public class CaSubjectConfig
        {
            public string? CN { get; set; }
            public string? O { get; set; }
            public List<string>? OU { get; set; }
            public List<string>? DC { get; set; }
            public string? L { get; set; }
            public string? ST { get; set; }
            public string? C { get; set; }
        }

        public class SigningProfileConfig
        {
            public string Name { get; set; } = "default";
            public bool IsCa { get; set; } = true;
            public List<string>? KeyUsages { get; set; }
            public List<string>? ExtendedKeyUsages { get; set; }
        }
    }
}
