using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;
using static ModularCA.Keystore.Services.KeystoreService;

namespace ModularCA.Bootstrap;

/// <summary>
/// What setup is to make for the Issuing CA, its defaults applied.
/// </summary>
/// <param name="CommonName">Its common name, which is also its CA name.</param>
/// <param name="KeyAlgorithm">Its key algorithm in full (<c>ECDSA</c>, <c>ML-DSA-65</c>, a composite's product name).</param>
/// <param name="KeySize">Its key size: bits for RSA, the curve size for ECDSA, 0 otherwise.</param>
/// <param name="ValidityYears">The validity asked for, in years, before it is shortened to end with the root.</param>
public sealed record IssuingCaPlan(string CommonName, string KeyAlgorithm, int KeySize, int ValidityYears)
{
    /// <summary>Its label, derived from the common name as the root's is (<see cref="BootstrapCertCreator.LabelFor"/>).</summary>
    public string Label => BootstrapCertCreator.LabelFor(CommonName);

    /// <summary>Whether setup made the name up (<see cref="KeyFamilyDefaults.IssuingCaName"/>) because the input gave none.</summary>
    public bool NameDefaulted { get; init; }

    /// <summary>
    /// The name made from the organization's name, when it would have been refused and
    /// <see cref="KeyFamilyDefaults.FallbackIssuingCaName"/> stands in for it; null otherwise.
    /// </summary>
    public string? RefusedDefaultName { get; init; }

    /// <summary>Why <see cref="RefusedDefaultName"/> would have been refused; null when it is null.</summary>
    public string? RefusedDefaultNameReason { get; init; }
}

/// <summary>
/// The Issuing CA's certificate and keys, and those of its timestamp signer and OCSP responder,
/// as <see cref="BootstrapIssuingCa.Create"/> makes them, before anything is written. The private
/// keys leave only through <see cref="BootstrapIssuingCa.KeystoreEntries"/>, into the keystore
/// files; <see cref="ToString"/> names the certificate and nothing else.
/// </summary>
public sealed class IssuingCaMaterial
{
    internal IssuingCaMaterial(IssuingCaPlan plan, X509Certificate certificate, byte[] privateKeyDer,
        X509Certificate tsaCertificate, AsymmetricCipherKeyPair tsaKeyPair, byte[] tsaPrivateKeyDer,
        X509Certificate ocspCertificate, AsymmetricCipherKeyPair ocspKeyPair, byte[] ocspPrivateKeyDer)
    {
        Plan = plan;
        Certificate = certificate;
        PrivateKeyDer = privateKeyDer;
        TsaCertificate = tsaCertificate;
        TsaKeyPair = tsaKeyPair;
        TsaPrivateKeyDer = tsaPrivateKeyDer;
        OcspCertificate = ocspCertificate;
        OcspKeyPair = ocspKeyPair;
        OcspPrivateKeyDer = ocspPrivateKeyDer;
    }

    /// <summary>What it was made from.</summary>
    public IssuingCaPlan Plan { get; }

    /// <summary>The Issuing CA's certificate, signed by the root.</summary>
    public X509Certificate Certificate { get; }

    /// <summary>The Issuing CA's timestamp signer certificate, which it signed.</summary>
    public X509Certificate TsaCertificate { get; }

    /// <summary>The Issuing CA's OCSP responder certificate, which it signed.</summary>
    public X509Certificate OcspCertificate { get; }

    internal byte[] PrivateKeyDer { get; }
    internal AsymmetricCipherKeyPair TsaKeyPair { get; }
    internal byte[] TsaPrivateKeyDer { get; }
    internal AsymmetricCipherKeyPair OcspKeyPair { get; }
    internal byte[] OcspPrivateKeyDer { get; }

    /// <summary>The certificate's subject; never a key.</summary>
    public override string ToString() => $"Issuing CA {Certificate.SubjectDN}";
}

/// <summary>
/// The Issuing CA first-time setup makes under the root, for both setup paths: the wizard
/// (<see cref="BootstrapService"/>) and <c>bootstrap.yaml</c> (<see cref="BootstrapModularCA"/>).
/// It is an intermediate CA with path length 0 in the organization's space; it signs the Web TLS
/// certificate and is the default CA for certificates and the enrollment protocols. It is made
/// here rather than through <see cref="CaCreationService"/>, which needs the signer and the
/// services of a running node. Its refusals (<see cref="EnsureUsable"/>) run before any setup
/// work; its keys go into the keystore files with the root's (<see cref="KeystoreEntries"/>).
/// </summary>
public static class BootstrapIssuingCa
{
    /// <summary>The shortest validity, in years, an Issuing CA may be asked for.</summary>
    public const int MinValidityYears = 1;

    /// <summary>The longest validity, in years, an Issuing CA may be asked for.</summary>
    public const int MaxValidityYears = 50;

    /// <summary>The longest common name a certificate may carry (X.520 ub-common-name).</summary>
    private const int CommonNameLimit = 64;

    /// <summary>
    /// The plan of a wizard request, or null when it asks for no Issuing CA (<c>create: false</c>).
    /// Call it after <see cref="PqcOnlySetup.PrepareSetupRequest"/>, so the root key it follows is
    /// final. The name left out is <see cref="KeyFamilyDefaults.IssuingCaName"/> of the
    /// organization's name, which falls back to <see cref="KeyFamilyDefaults.FallbackIssuingCaName"/>
    /// when that would be refused (<see cref="ReportNameFallback"/> says so); a name given is kept as
    /// given, to be refused by <see cref="EnsureUsable"/> if it must be. The key left out follows
    /// the root's (<see cref="SetupIssuingCa.ResolveKey"/>).
    /// </summary>
    /// <param name="request">The wizard's setup request, its sections present.</param>
    public static IssuingCaPlan? PlanFrom(SetupRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var section = request.IssuingCa;
        if (section is null || !section.Create)
            return null;
        var rootAlgorithm = SetupKeySizeParser.ResolveAlgorithm(request.RootCa.Algorithm, request.RootCa.KeySize);
        var rootKeySize = SetupKeySizeParser.ParseToInt(request.RootCa.Algorithm, request.RootCa.KeySize);
        var (algorithm, keySize) = section.ResolveKey(rootAlgorithm, rootKeySize);
        return Plan(section.CommonName, request.Organization?.Name, algorithm, keySize, section.ValidityYears);
    }

    /// <summary>
    /// The plan of a <c>bootstrap.yaml</c>, or null when its <c>IssuingCA.Create</c> is false. A
    /// file without the section gets the defaults: the name
    /// <see cref="KeyFamilyDefaults.IssuingCaName"/> of <c>CA.Subject.O</c>, which falls back to
    /// <see cref="KeyFamilyDefaults.FallbackIssuingCaName"/> when that would be refused, and the key
    /// that follows the root's (<see cref="YamlBootstrapLoader.IssuingCaConfig.ResolveKey"/>). A
    /// name given is kept as given.
    /// </summary>
    /// <param name="config">The loaded bootstrap.yaml, its sections present.</param>
    public static IssuingCaPlan? PlanFrom(YamlBootstrapLoader.BootstrapConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var section = config.IssuingCA ?? new YamlBootstrapLoader.IssuingCaConfig();
        if (!section.Create)
            return null;
        var (algorithm, keySize) = section.ResolveKey(config.CA.Algorithm, config.CA.KeySize);
        return Plan(section.CN, config.CA.Subject?.O, algorithm, keySize, section.ValidityYears);
    }

    /// <summary>The plan with the name given, trimmed, or the one made from <paramref name="organization"/> when none is.</summary>
    private static IssuingCaPlan Plan(string? givenName, string? organization, string algorithm, int keySize, int validityYears)
    {
        if (!string.IsNullOrWhiteSpace(givenName))
            return new IssuingCaPlan(givenName.Trim(), algorithm, keySize, validityYears);
        var (name, refused, why) = KeyFamilyDefaults.IssuingCaNameFor(organization);
        return new IssuingCaPlan(name, algorithm, keySize, validityYears)
        {
            NameDefaulted = true,
            RefusedDefaultName = refused,
            RefusedDefaultNameReason = why,
        };
    }

    /// <summary>
    /// Says, on the console and in the setup log, that the Issuing CA's name made from the
    /// organization would have been refused and <see cref="KeyFamilyDefaults.FallbackIssuingCaName"/>
    /// is used, naming the field that chooses another. Says nothing otherwise.
    /// </summary>
    /// <param name="plan">The plan, or null when no Issuing CA is made.</param>
    /// <param name="fieldPrefix">How the input names the section: <c>issuingCa.</c> or <c>bootstrap.yaml's IssuingCA.</c>.</param>
    public static void ReportNameFallback(IssuingCaPlan? plan, string fieldPrefix)
    {
        if (plan?.RefusedDefaultName is not { } refused)
            return;
        var nameField = fieldPrefix + (fieldPrefix.StartsWith("bootstrap.yaml", StringComparison.Ordinal) ? "CN" : "commonName");
        Console.WriteLine($"(i) The Issuing CA is named '{plan.CommonName}': '{refused}', from the organization, cannot be a CA name ({plan.RefusedDefaultNameReason}). Set {nameField} to choose another.");
        Serilog.Log.Information(
            "Setup: the Issuing CA is named {IssuingCaName}; {RefusedName}, from the organization, cannot be a CA name ({Reason}). Set {Field} to choose another",
            plan.CommonName, refused, plan.RefusedDefaultNameReason, nameField);
    }

    /// <summary>
    /// Throws <see cref="ConfigurationValidationException"/> when setup could not make the Issuing
    /// CA of <paramref name="plan"/>, before any setup work: a validity outside
    /// <see cref="MinValidityYears"/> to <see cref="MaxValidityYears"/> years or a root valid for
    /// less than a year; an empty common name, one longer than 64 characters, or one with a comma
    /// (<see cref="BootstrapCertCreator.EnsureCommonNameUsable"/>); a label
    /// that is invalid or reserved; a name equal to the root's or the system signing CA's, or a
    /// label equal to either ignoring case; a key a new CA may not have
    /// (<see cref="BootstrapCertCreator.EnsureCaKeyAcceptable"/>); and with
    /// <paramref name="pqcOnly"/> a key that is not post-quantum (<see cref="PqcOnlySetup.EnsureIssuingCaKey"/>). Does
    /// nothing for a null plan. Each message names the field as the input names it, after
    /// <paramref name="fieldPrefix"/>; when setup made the name up (<see cref="IssuingCaPlan.NameDefaulted"/>)
    /// and it is the root's, the message also says how to make no Issuing CA
    /// (<c>IssuingCA: Create: false</c>, <c>issuingCa.create</c>).
    /// </summary>
    /// <param name="plan">The plan, or null when no Issuing CA is made.</param>
    /// <param name="rootCommonName">The root's common name.</param>
    /// <param name="pqcOnly">Whether setup is in PQC Only mode.</param>
    /// <param name="fieldPrefix">How the input names the section: <c>issuingCa.</c> or <c>bootstrap.yaml's IssuingCA.</c>.</param>
    /// <param name="rootValidityYears">The root's validity in years, when known.</param>
    public static void EnsureUsable(IssuingCaPlan? plan, string rootCommonName, bool pqcOnly, string fieldPrefix, int? rootValidityYears = null)
    {
        if (plan is null)
            return;
        ArgumentNullException.ThrowIfNull(rootCommonName);
        var nameField = fieldPrefix + (fieldPrefix.StartsWith("bootstrap.yaml", StringComparison.Ordinal) ? "CN" : "commonName");
        var keyField = fieldPrefix + (fieldPrefix.StartsWith("bootstrap.yaml", StringComparison.Ordinal) ? "Algorithm" : "keyAlgorithm");
        var optOut = fieldPrefix.StartsWith("bootstrap.yaml", StringComparison.Ordinal)
            ? "set IssuingCA: Create: false in bootstrap.yaml to make no Issuing CA"
            : "set issuingCa.create to false to make no Issuing CA";
        var validityField = fieldPrefix + (fieldPrefix.StartsWith("bootstrap.yaml", StringComparison.Ordinal) ? "ValidityYears" : "validityYears");

        if (plan.ValidityYears < MinValidityYears || plan.ValidityYears > MaxValidityYears)
            throw new ConfigurationValidationException(
                $"The Issuing CA's validity ({validityField}) is {plan.ValidityYears} years; it must be between {MinValidityYears} and {MaxValidityYears}.",
                ErrorCodes.RequestInvalid,
                "A validity longer than the root's is shortened to end with the root. Nothing was changed.");
        if (rootValidityYears is int rootYears && rootYears < MinValidityYears)
            throw new ConfigurationValidationException(
                $"The root CA's validity is {rootYears} years, so no Issuing CA can be made under it.",
                ErrorCodes.RequestInvalid,
                "Give the root a validity of at least one year. Nothing was changed.");

        var name = plan.CommonName.Trim();
        if (name.Length == 0)
            throw new ConfigurationValidationException($"The Issuing CA's name ({nameField}) is empty.", ErrorCodes.RequestInvalid,
                "Give it a name, or leave the field out for the default. Nothing was changed.");
        if (name.Length > CommonNameLimit)
            throw new ConfigurationValidationException(
                $"The Issuing CA's name ({nameField}) is {name.Length} characters; a certificate's common name holds at most {CommonNameLimit}.",
                ErrorCodes.RequestInvalid, "Choose a shorter name. Nothing was changed.");
        BootstrapCertCreator.EnsureCommonNameUsable("Issuing CA", name, nameField);

        var label = BootstrapCertCreator.LabelFor(name);
        var root = rootCommonName.Trim();
        if (string.Equals(name, root, StringComparison.Ordinal)
            || string.Equals(label, BootstrapCertCreator.LabelFor(root), StringComparison.OrdinalIgnoreCase))
            throw new ConfigurationValidationException(
                $"The Issuing CA's {(plan.NameDefaulted ? "generated " : string.Empty)}name '{name}' (label '{label}') is the root CA's, '{root}'. CA names and labels are unique across the instance.",
                ErrorCodes.NameAlreadyTaken,
                plan.NameDefaulted
                    ? $"Set {nameField} to another name, such as '{root} S1', or {optOut}. Nothing was changed."
                    : $"Choose another name for {nameField}, such as '{root} S1'. Nothing was changed.");
        if (string.Equals(name, BootstrapCertCreator.SystemSigningCaName, StringComparison.Ordinal)
            || string.Equals(label, BootstrapCertCreator.SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase))
            throw new ConfigurationValidationException(
                $"The Issuing CA's name '{name}' (label '{label}') is reserved for the system signing CA.",
                ErrorCodes.NameAlreadyTaken, $"Choose another name for {nameField}. Nothing was changed.");
        BootstrapCertCreator.EnsureCaLabelUsable(name, "Issuing CA");

        BootstrapCertCreator.EnsureCaKeyAcceptable(plan.KeyAlgorithm, plan.KeySize, "Issuing CA");
        if (pqcOnly)
            PqcOnlySetup.EnsureIssuingCaKey(plan.KeyAlgorithm, keyField);
    }

    /// <summary>
    /// Makes the Issuing CA's key and certificate, signed by the root, and its timestamp signer
    /// and OCSP responder, which it signs (<see cref="BootstrapCertCreator.SignTsaCertificate"/>,
    /// <see cref="BootstrapCertCreator.SignOcspResponderCertificate"/>). Nothing is written. The
    /// certificate is built as <see cref="SignCertificate"/> says. Checks the plan again first
    /// (<see cref="EnsureUsable"/>), as a last resort.
    /// </summary>
    /// <param name="plan">What to make.</param>
    /// <param name="rootCertificate">The root's certificate.</param>
    /// <param name="rootKey">The root's private key.</param>
    /// <param name="rootLabel">The root's label, the path of its CRL and certificate URLs.</param>
    /// <param name="publicBaseUrl">The plain-HTTP base of the service URLs; null when HTTP is off.</param>
    /// <param name="pqcOnly">Whether setup is in PQC Only mode.</param>
    public static IssuingCaMaterial Create(IssuingCaPlan plan, X509Certificate rootCertificate, AsymmetricKeyParameter rootKey,
        string rootLabel, string? publicBaseUrl, bool pqcOnly)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(rootCertificate);
        ArgumentNullException.ThrowIfNull(rootKey);
        EnsureUsable(plan, CommonNameOf(rootCertificate), pqcOnly, "issuingCa.");

        var keyPair = KeyAlgorithmPolicy.GenerateKeyPair(plan.KeyAlgorithm, plan.KeySize);
        var certificate = SignCertificate(plan, keyPair.Public, rootCertificate, rootKey, rootLabel, publicBaseUrl);
        var privateKeyDer = KeyCodec.PrivateKeyInfoOf(keyPair.Private).GetDerEncoded();

        var tsaKeyPair = BootstrapCertCreator.GenerateInfrastructureKeyPair(keyPair.Private);
        var tsaPrivateKeyDer = KeyCodec.PrivateKeyInfoOf(tsaKeyPair.Private).GetDerEncoded();
        var tsaCertificate = BootstrapCertCreator.SignTsaCertificate(tsaKeyPair, certificate, keyPair.Private);

        var ocspKeyPair = BootstrapCertCreator.GenerateInfrastructureKeyPair(keyPair.Private);
        var ocspPrivateKeyDer = KeyCodec.PrivateKeyInfoOf(ocspKeyPair.Private).GetDerEncoded();
        var ocspCertificate = BootstrapCertCreator.SignOcspResponderCertificate(ocspKeyPair, certificate, keyPair.Private);

        Console.WriteLine($"✓ Issuing CA certificate '{certificate.SubjectDN}' signed by '{rootCertificate.SubjectDN}'.");
        return new IssuingCaMaterial(plan, certificate, privateKeyDer,
            tsaCertificate, tsaKeyPair, tsaPrivateKeyDer, ocspCertificate, ocspKeyPair, ocspPrivateKeyDer);
    }

    /// <summary>
    /// Builds and signs the Issuing CA's certificate with the root's key:
    /// <list type="bullet">
    /// <item>subject: its common name, then the root's other subject attributes, in the root's order,
    /// built from attribute and value lists rather than parsed from text;</item>
    /// <item>issuer: the root certificate's subject, as encoded there;</item>
    /// <item>basic constraints critical, CA with path length 0; key usage critical,
    /// digitalSignature, keyCertSign and cRLSign (<see cref="CaCertificateRules"/>); no extended
    /// key usage, name constraints or policies;</item>
    /// <item>subject key identifier of its key, authority key identifier of the root's;</item>
    /// <item>the root's CRL distribution point and authority information access
    /// (<c>{base}/crl/{rootLabel}</c>, <c>{base}/ocsp</c>, <c>{base}/ca/{rootLabel}</c>), left out
    /// when <paramref name="publicBaseUrl"/> is null;</item>
    /// <item>valid from now less the skew allowance, not before the root's start, for
    /// <see cref="IssuingCaPlan.ValidityYears"/> years, ending at the latest five minutes before the root.</item>
    /// </list>
    /// </summary>
    /// <param name="plan">What to make.</param>
    /// <param name="publicKey">The Issuing CA's public key.</param>
    /// <param name="rootCertificate">The root's certificate.</param>
    /// <param name="rootKey">The root's private key, which signs.</param>
    /// <param name="rootLabel">The root's label.</param>
    /// <param name="publicBaseUrl">The plain-HTTP base of the service URLs; null when HTTP is off.</param>
    internal static X509Certificate SignCertificate(IssuingCaPlan plan, AsymmetricKeyParameter publicKey,
        X509Certificate rootCertificate, AsymmetricKeyParameter rootKey, string rootLabel, string? publicBaseUrl)
    {
        var (notBefore, notAfter) = Validity(plan.ValidityYears, rootCertificate.NotBefore, rootCertificate.NotAfter, DateTime.UtcNow);

        var serialBytes = new byte[16];
        RandomNumberGenerator.Fill(serialBytes);
        serialBytes[0] &= 0x7F;

        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(new BigInteger(1, serialBytes));
        generator.SetIssuerDN(rootCertificate.SubjectDN);
        generator.SetSubjectDN(SubjectUnder(rootCertificate, plan.CommonName.Trim()));
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(notAfter);
        var subjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(publicKey);
        generator.SetSubjectPublicKeyInfo(subjectPublicKeyInfo);

        CaCertificateRules.EnsureCaKeyCanSign(true, publicKey);
        CaCertificateRules.EnsureNoExtendedKeyUsage(true, []);
        string[] usageNames = ["Digital Signature", "Key Certificate Signing", "CRL Signing"];
        var usages = KeyUsage.DigitalSignature | KeyUsage.KeyCertSign | KeyUsage.CrlSign;
        CaCertificateRules.EnsureKeyUsagesPermitted(true, usages, usageNames);
        usages = CaCertificateRules.ApplyRequiredKeyUsages(true, usages, out _);

        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(0));
        generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(usages));
        generator.AddExtension(X509Extensions.SubjectKeyIdentifier, false,
            X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectPublicKeyInfo));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
            X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(rootCertificate))));
        CaCreationService.AddCdpAndAiaFromResolved(generator, RootServiceUrls(publicBaseUrl, rootLabel));

        return generator.Generate(PrivateKeySignatureFactory.ForKey(rootKey));
    }

    /// <summary>
    /// The Issuing CA's validity: from <paramref name="now"/> less
    /// <see cref="CertificateValidityUtil.SkewAllowance"/>, raised to the root's start, for
    /// <paramref name="validityYears"/> years, and ending no later than five minutes before the root does.
    /// </summary>
    /// <param name="validityYears">The validity asked for, in years.</param>
    /// <param name="rootNotBefore">The root's start.</param>
    /// <param name="rootNotAfter">The root's end.</param>
    /// <param name="now">The present, UTC.</param>
    internal static (DateTime NotBefore, DateTime NotAfter) Validity(int validityYears, DateTime rootNotBefore, DateTime rootNotAfter, DateTime now)
    {
        var notBefore = CertificateValidityUtil.ClampToIssuer(
            CertificateValidityUtil.AsUtc(now) - CertificateValidityUtil.SkewAllowance, CertificateValidityUtil.AsUtc(rootNotBefore), out _);
        var notAfter = notBefore.AddYears(validityYears);
        var latest = CertificateValidityUtil.AsUtc(rootNotAfter) - CertificateValidityUtil.SkewAllowance;
        if (notAfter > latest)
            notAfter = latest;
        if (notAfter <= notBefore)
            throw new ConfigurationValidationException(
                "The root CA's certificate ends too soon for an Issuing CA to be made under it.", ErrorCodes.RequestInvalid);
        return (notBefore, notAfter);
    }

    /// <summary>The root's service URLs as the Issuing CA's certificate carries them; none when <paramref name="publicBaseUrl"/> is null.</summary>
    /// <param name="publicBaseUrl">The plain-HTTP base of the service URLs, or null.</param>
    /// <param name="rootLabel">The root's label.</param>
    internal static ResolvedCaServiceUrls RootServiceUrls(string? publicBaseUrl, string rootLabel)
    {
        if (string.IsNullOrWhiteSpace(publicBaseUrl))
            return new ResolvedCaServiceUrls([], [], []);
        var baseUrl = publicBaseUrl.TrimEnd('/');
        return new ResolvedCaServiceUrls([$"{baseUrl}/crl/{rootLabel}"], [$"{baseUrl}/ocsp"], [$"{baseUrl}/ca/{rootLabel}"]);
    }

    /// <summary>
    /// The subject of a CA certificate under <paramref name="rootCertificate"/>: a CN of
    /// <paramref name="commonName"/> (UTF8String), then every relative name of the root's subject
    /// other than its CN, copied as encoded there, in order. Nothing is parsed from text, so an
    /// organization such as "Example, Inc." is carried as it is.
    /// </summary>
    internal static X509Name SubjectUnder(X509Certificate rootCertificate, string commonName)
    {
        var names = new List<Asn1Encodable>
        {
            new DerSet(new DerSequence(X509Name.CN, new DerUtf8String(commonName))),
        };
        foreach (var element in Asn1Sequence.GetInstance(rootCertificate.SubjectDN.ToAsn1Object()))
        {
            var relativeName = Asn1Set.GetInstance(element);
            var isCommonName = relativeName.Count > 0 && relativeName.Cast<Asn1Encodable>()
                .All(entry => X509Name.CN.Equals(Asn1Sequence.GetInstance(entry)[0]));
            if (!isCommonName)
                names.Add(relativeName);
        }
        return X509Name.GetInstance(new DerSequence(names.ToArray()));
    }

    /// <summary>
    /// The label setup gives the CA of <paramref name="certificatePem"/>: the label
    /// <see cref="BootstrapCertCreator.CreateCertificateAuthority"/> derives from the same certificate.
    /// </summary>
    /// <param name="certificatePem">The root's certificate, PEM.</param>
    public static string LabelOf(string certificatePem)
        => BootstrapCertCreator.LabelFor(BootstrapCertCreator.CommonNameOfPem(certificatePem));

    /// <summary>The common name of a certificate's subject, read from its attribute list; empty when it has none.</summary>
    internal static string CommonNameOf(X509Certificate certificate)
    {
        var values = certificate.SubjectDN.GetValueList(X509Name.CN);
        return values.Count > 0 ? values[0] : string.Empty;
    }

    /// <summary>
    /// The six keystore entries of <paramref name="material"/>, as the root's are written: the
    /// Issuing CA's, its timestamp signer's and its OCSP responder's certificates to
    /// <c>ca-trust.keystore</c>, and their private keys to <c>ca-certs.keystore</c>, each under
    /// the file's secondary passphrase.
    /// </summary>
    /// <param name="material">What <see cref="Create"/> made.</param>
    /// <param name="secondaryPasses">The secondary passphrase of each keystore file, by file name.</param>
    public static List<AddKeystoreEntry> KeystoreEntries(IssuingCaMaterial material, IReadOnlyDictionary<string, string> secondaryPasses)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(secondaryPasses);
        return
        [
            new AddKeystoreEntry("ca-trust.keystore", material.Certificate.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
            new AddKeystoreEntry("ca-trust.keystore", material.TsaCertificate.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
            new AddKeystoreEntry("ca-trust.keystore", material.OcspCertificate.GetEncoded(), secondaryPasses["ca-trust.keystore"]),
            new AddKeystoreEntry("ca-certs.keystore", material.PrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
            new AddKeystoreEntry("ca-certs.keystore", material.TsaPrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
            new AddKeystoreEntry("ca-certs.keystore", material.OcspPrivateKeyDer, secondaryPasses["ca-certs.keystore"]),
        ];
    }

    /// <summary>
    /// Writes the Issuing CA's certificate row, issued by the root (<c>IssuerCertificateId</c> is
    /// the root's row) under the root's signing profile and the CA certificate profile, and its
    /// own signing profile: <c>"{name} Signing Profile"</c>, the default, its issuer the new row,
    /// admitting <paramref name="allowedAlgorithmsJson"/> and <paramref name="allowedEkusJson"/>.
    /// Returns the signing profile, which the leaf profiles are linked to.
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="material">What <see cref="Create"/> made.</param>
    /// <param name="rootCertificate">The root's certificate row.</param>
    /// <param name="rootSigningProfile">The root's signing profile, which signed the certificate.</param>
    /// <param name="caCertProfile">The CA certificate profile.</param>
    /// <param name="keyUsagesJson">The key usages to record on the row, as the root's are recorded.</param>
    /// <param name="extendedKeyUsagesJson">The extended key usages to record on the row: none.</param>
    /// <param name="allowedAlgorithmsJson">The subject keys its signing profile admits.</param>
    /// <param name="allowedEkusJson">The extended key usages its signing profile admits.</param>
    public static SigningProfileEntity PersistCertificate(ModularCADbContext db, IssuingCaMaterial material,
        CertificateEntity rootCertificate, SigningProfileEntity rootSigningProfile, CertProfileEntity caCertProfile,
        string keyUsagesJson, string extendedKeyUsagesJson, string allowedAlgorithmsJson, string allowedEkusJson)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(material);
        var row = BootstrapCertCreator.CreateCertificateEntry(db, CertificateUtil.ExportCertificateToPem(material.Certificate),
            material.Certificate, keyUsagesJson, extendedKeyUsagesJson, caCertProfile, rootSigningProfile,
            issuerCertificateId: rootCertificate.CertificateId);

        var name = material.Plan.CommonName.Trim();
        var signingProfileName = $"{name} Signing Profile";
        BootstrapProfileSeeder.CreateSigningProfile(db, signingProfileName, $"Default signing profile for {name}",
            row, allowedAlgorithmsJson, allowedEkusJson);
        var signingProfile = BootstrapProfileSeeder.GetSigningProfileFromDb(db, signingProfileName);
        signingProfile.IsDefault = true;
        db.SaveChanges();
        return signingProfile;
    }

    /// <summary>
    /// Writes the Issuing CA's CRL schedule and its CA row (type <c>Intermediate</c>, the root its
    /// parent, in <paramref name="spaceId"/>, the default CA, with its first key generation,
    /// <see cref="BootstrapCertCreator.CreateCertificateAuthority"/>), and its four CA groups.
    /// Called after the root's CA row and before the first administrator is created, who joins
    /// every CA administrator group. Returns the CA row.
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="signingProfile">What <see cref="PersistCertificate"/> returned.</param>
    /// <param name="rootCa">The root's CA row.</param>
    /// <param name="spaceId">The organization's space.</param>
    public static CertificateAuthorityEntity PersistAuthority(ModularCADbContext db, SigningProfileEntity signingProfile,
        CertificateAuthorityEntity rootCa, Guid spaceId)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(signingProfile);
        ArgumentNullException.ThrowIfNull(rootCa);
        var row = db.Certificates.First(c => c.CertificateId == signingProfile.IssuerId);
        BootstrapCertCreator.CreateCrlSchedule(db, row);
        BootstrapCertCreator.CreateCertificateAuthority(db, row, type: "Intermediate", isDefault: true,
            parentCaId: rootCa.Id, spaceId: spaceId, who: "Issuing CA");
        var ca = BootstrapCertCreator.GetCertificateAuthorityFromDb(db, row.CertificateId);
        BootstrapProfileSeeder.CreateCaGroups(db, ca, spaceId);
        row.CertificateAuthority = ca;
        db.SaveChanges();
        return ca;
    }

    /// <summary>
    /// Seeds the Issuing CA's protocol configurations as the root's are seeded when it is the only
    /// CA, its signing profile on each, and its service URLs under its own label when
    /// <paramref name="publicBaseUrl"/> is set.
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="ca">The Issuing CA's row.</param>
    /// <param name="signingProfile">Its signing profile.</param>
    /// <param name="leafCertProfile">The main end-entity certificate profile.</param>
    /// <param name="requestProfiles">The seeded request profiles.</param>
    /// <param name="acmeAllowPrivateAddressValidation">The setup's answer for ACME clients on a private network, when ACME is on.</param>
    /// <param name="pqcOnly">Whether setup is in PQC Only mode.</param>
    /// <param name="publicBaseUrl">The plain-HTTP base of the service URLs; null when HTTP is off.</param>
    public static void SeedProtocolsAndServiceUrls(ModularCADbContext db, CertificateAuthorityEntity ca, SigningProfileEntity signingProfile,
        CertProfileEntity leafCertProfile, Dictionary<string, RequestProfileEntity> requestProfiles,
        bool acmeAllowPrivateAddressValidation, bool pqcOnly, string? publicBaseUrl)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(ca);
        BootstrapProfileSeeder.SeedProtocolConfigs(db, ca, signingProfile, leafCertProfile, requestProfiles,
            acmeAllowPrivateAddressValidation, pqcOnly);
        if (publicBaseUrl != null)
        {
            var row = db.Certificates.First(c => c.CertificateId == ca.CertificateId);
            BootstrapProfileSeeder.SeedCaServiceUrls(db, row, publicBaseUrl, CaLabelRules.RequiredLabel(ca));
        }
    }

    /// <summary>
    /// Writes the rows of the Issuing CA's timestamp signer and OCSP responder and points the CA
    /// at them (<see cref="BootstrapCertCreator.StoreTsaCertificate"/>,
    /// <see cref="BootstrapCertCreator.StoreOcspResponderCertificate"/>).
    /// </summary>
    /// <param name="db">The bootstrap context.</param>
    /// <param name="material">What <see cref="Create"/> made.</param>
    /// <param name="ca">The Issuing CA's row.</param>
    /// <param name="signingProfile">Its signing profile.</param>
    /// <param name="leafCertProfile">The main end-entity certificate profile.</param>
    public static void StoreInfrastructureCertificates(ModularCADbContext db, IssuingCaMaterial material, CertificateAuthorityEntity ca,
        SigningProfileEntity signingProfile, CertProfileEntity leafCertProfile)
    {
        ArgumentNullException.ThrowIfNull(material);
        BootstrapCertCreator.StoreTsaCertificate(material.TsaCertificate, material.TsaKeyPair, db, signingProfile, leafCertProfile, ca);
        BootstrapCertCreator.StoreOcspResponderCertificate(material.OcspCertificate, material.OcspKeyPair, db, signingProfile, leafCertProfile, ca);
    }

    /// <summary>
    /// Records the Issuing CA's creation in the bootstrap audit log as <c>CaCreated</c> against the
    /// CA (<see cref="BootstrapAuditLog.LogSetupDecision"/>), with its name, label, type, parent,
    /// space, algorithm, validity and certificate fingerprints, and says on the console that it
    /// was made and that it is the default CA. No property name contains "key", which the audit
    /// scrubber would blank, and no key material is recorded.
    /// </summary>
    /// <param name="material">What <see cref="Create"/> made.</param>
    /// <param name="ca">The Issuing CA's row.</param>
    /// <param name="rootCa">The root's row.</param>
    public static void RecordCreation(IssuingCaMaterial material, CertificateAuthorityEntity ca, CertificateAuthorityEntity rootCa)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(ca);
        ArgumentNullException.ThrowIfNull(rootCa);
        BootstrapAuditLog.LogSetupDecision(
            ModularCA.Shared.Enums.AuditActionType.CaCreated, "CertificateAuthority", ca.Id.ToString(),
            new
            {
                SetupChoice = "IssuingCa",
                ca.Name,
                ca.Label,
                Type = ca.Type,
                IsDefault = ca.IsDefault,
                ParentCaId = rootCa.Id,
                ParentName = rootCa.Name,
                ca.SpaceId,
                Algorithm = material.Plan.KeyAlgorithm,
                AlgorithmSize = material.Plan.KeySize,
                material.Plan.ValidityYears,
                Subject = material.Certificate.SubjectDN.ToString(),
                SerialNumber = CertificateUtil.FormatSerialNumber(material.Certificate.SerialNumber),
                material.Certificate.NotBefore,
                material.Certificate.NotAfter,
                SpkiSha256 = KeystoreService.ComputeSpkiSha256Hex(material.Certificate),
            });
        Console.WriteLine($"✓ Issuing CA '{ca.Name}' (label {ca.Label}) created under '{rootCa.Name}'. It signs the Web TLS certificate "
            + "and is the default CA for certificates and the enrollment protocols.");
    }
}
