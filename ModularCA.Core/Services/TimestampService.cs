using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.X509;
using System.Security.Cryptography;

namespace ModularCA.Core.Services;

/// <summary>
/// RFC 3161-compliant timestamping service that signs timestamp requests using a dedicated TSA
/// certificate. The TSA key stays with the signer: the service holds a <see cref="KeyRef"/> to
/// the TSA certificate and a context naming the CA that owns it, and the signer holds the key
/// to timestamp tokens for that CA only.
/// </summary>
public class TimestampService : ITimestampService
{
    private readonly ModularCADbContext _db;
    private readonly ILogger<TimestampService> _logger;
    private readonly ISigningService _signer;

    /// <summary>The caller identity the TSA signs under; the signer audits it with every decision.</summary>
    private const string SignerCaller = nameof(TimestampService);

    /// <summary>
    /// Message-imprint hash algorithms the TSA timestamps. SHA-1 is refused with badAlg: a token
    /// over a SHA-1 imprint attests to every document that collides with it, and chosen-prefix
    /// SHA-1 collisions are practical.
    /// </summary>
    private static readonly HashSet<string> AcceptedAlgorithms = new()
    {
        TspAlgorithms.Sha256,
        TspAlgorithms.Sha384,
        TspAlgorithms.Sha512,
    };

    private readonly SystemConfig _config;

    /// <summary>
    /// What a request is refused with when the TSA certificate's key is Ed448. A timestamp token
    /// is a CMS SignedData, and RFC 8419 section 3.1 requires an Ed448 SignerInfo to use the
    /// SHAKE256 digest with a 512-bit output, which the CMS generator of the BouncyCastle
    /// version in use cannot compute. A CA takes its TSA key from its own key family
    /// (<see cref="CaCreationService.InfrastructureKeyFor"/>), so this is the TSA of an Ed448 CA.
    /// </summary>
    public const string Ed448TokenRefusal =
        "This timestamp authority's key is Ed448, and timestamp tokens cannot be signed with Ed448 on this server. "
        + "Use the timestamp authority of a CA with an RSA, ECDSA or Ed25519 key.";

    /// <summary>
    /// Constructs the service over the database, the signer that holds the TSA key, and the
    /// configuration whose <see cref="TsaConfig.PolicyOid"/> names the TSA policy, read per request.
    /// </summary>
    public TimestampService(ModularCADbContext db, ILogger<TimestampService> logger, ISigningService signer, SystemConfig config)
    {
        _db = db;
        _logger = logger;
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
        _config = config ?? throw new ArgumentNullException(nameof(config));
    }

    /// <summary>
    /// Answers a DER TimeStampReq with a DER TimeStampResp. The token names the policy in
    /// <see cref="TsaConfig.PolicyOid"/>. Refused with status rejection: an undecodable request
    /// (systemFailure), a SHA-1 or unknown imprint algorithm (badAlg), a reqPolicy other than the
    /// TSA policy (unacceptedPolicy, RFC 3161 section 2.4.2), a policy setting that is not an
    /// object identifier, a CA with no usable TSA signer, and a TSA whose key is Ed448
    /// (<see cref="Ed448TokenRefusal"/>; systemFailure for both).
    /// </summary>
    public async Task<byte[]> ProcessTimestampRequestAsync(byte[] tsqBytes, string? caLabel = null)
    {
        TimeStampRequest tsRequest;
        try
        {
            tsRequest = new TimeStampRequest(tsqBytes);
        }
        catch (Exception)
        {
            return BuildRejection("Invalid timestamp request encoding");
        }

        var hashAlgOid = tsRequest.MessageImprintAlgOid;
        if (!AcceptedAlgorithms.Contains(hashAlgOid))
        {
            return BuildRejection($"Hash algorithm {hashAlgOid} not supported; use SHA-256, SHA-384 or SHA-512",
                Org.BouncyCastle.Asn1.Cmp.PkiFailureInfo.BadAlg);
        }

        var policyOid = _config.Tsa?.PolicyOid?.Trim() ?? string.Empty;
        if (ConfigInputRules.ObjectIdentifierError(policyOid, "Tsa.PolicyOid") is { } policyError)
        {
            _logger.LogError("TSA: {Problem} Every request is refused until it is corrected.", policyError);
            return BuildRejection("The TSA policy is not configured correctly");
        }

        // BouncyCastle's token generator writes the request's reqPolicy into the token when there
        // is one, so a policy this TSA does not issue under has to be refused before it.
        var requestedPolicy = tsRequest.ReqPolicy;
        if (requestedPolicy != null && requestedPolicy != policyOid)
        {
            return BuildRejection($"Requested policy {requestedPolicy} is not supported; this TSA issues under {policyOid}",
                Org.BouncyCastle.Asn1.Cmp.PkiFailureInfo.UnacceptedPolicy);
        }

        var (tsaCert, tsaKey, signingContext) = await ResolveTsaSignerAsync(caLabel);
        if (tsaCert == null || tsaKey == null || signingContext == null)
        {
            return BuildRejection("No TSA signer available");
        }

        if (KeyCodec.PublicKeyOf(tsaCert) is Ed448PublicKeyParameters)
        {
            // Asked before the signer is, so nothing is signed and the cause is named once here
            // instead of surfacing as "Digest OID not recognised" from inside the token generator.
            _logger.LogError("TSA: {Reason} (CA {CaLabel})", Ed448TokenRefusal, caLabel ?? "default");
            return BuildRejection(Ed448TokenRefusal);
        }

        try
        {
            // Generate 128-bit random serial number (CA/BF BR §7.1 requires ≥64 bits from CSPRNG)
            var serialBytes = new byte[16];
            RandomNumberGenerator.Fill(serialBytes);
            serialBytes[0] &= 0x7F; // Ensure positive (MSB = 0)
            var serialNumber = new BigInteger(1, serialBytes);

            // The same token the key-based generator produced: the SignerInfo signed with
            // "<digest>with<key type>", an ESSCertID over SHA-1 naming the TSA certificate, no
            // issuer-serial. Only the signature now comes from the signer.
            var sigAlg = SignatureAlgorithm.FromName(ResolveTokenSignatureAlgorithm(tsaCert));
            var signatureFactory = new SigningServiceSignatureFactory(_signer, tsaKey, sigAlg, signingContext);
            var signerInfoGenerator = new SignerInfoGeneratorBuilder().Build(signatureFactory, tsaCert);
            var tokenGen = new TimeStampTokenGenerator(
                signerInfoGenerator,
                Asn1DigestFactory.Get(OiwObjectIdentifiers.IdSha1),
                new DerObjectIdentifier(policyOid),
                isIssuerSerialIncluded: false);
            // RFC 3161 §2.4.1: a request with certReq set is answered with the TSA certificate in
            // the token, and one without it gets none. The generator puts these in only for the
            // first kind.
            tokenGen.SetCertificates(Org.BouncyCastle.Utilities.Collections.CollectionUtilities.CreateStore(new[] { tsaCert }));

            var respGen = new TimeStampResponseGenerator(tokenGen, TspAlgorithms.Allowed);
            var tsResponse = respGen.Generate(tsRequest, serialNumber, DateTime.UtcNow);

            _logger.LogInformation("TSA: timestamp token generated (serial={Serial}, hashAlg={HashAlg})",
                ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(serialNumber), hashAlgOid);

            return tsResponse.GetEncoded();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "TSA: failed to generate timestamp token");
            return BuildRejection("Internal TSA error");
        }
    }

    /// <summary>
    /// The algorithm the token is signed with, as the key-based generator chose it: the digest
    /// of the algorithm the TSA certificate was signed with, paired with the TSA key's own type.
    /// Keys with no separate digest (EdDSA, ML-DSA, SLH-DSA) sign with their own algorithm name.
    /// </summary>
    private static string ResolveTokenSignatureAlgorithm(X509Certificate tsaCert)
    {
        var publicKey = KeyCodec.PublicKeyOf(tsaCert);
        var digest = CertificateUtil.GetDigestOidFromSigAlg(tsaCert.SigAlgName) switch
        {
            "2.16.840.1.101.3.4.2.3" => "SHA512",
            "2.16.840.1.101.3.4.2.2" => "SHA384",
            "1.3.14.3.2.26" => "SHA1",
            _ => "SHA256",
        };
        return publicKey switch
        {
            RsaKeyParameters => digest + "withRSA",
            ECPublicKeyParameters => digest + "withECDSA",
            _ => KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(publicKey),
        };
    }

    /// <summary>
    /// Resolves the TSA certificate of the addressed CA together with the reference the signer
    /// knows its key by and the context holding that key to the CA. Whether the key is present
    /// is asked of the signer here, so a TSA certificate without its key is reported as it was
    /// when the keystore was consulted directly. With no label the CA is the default one, the
    /// first of <see cref="CaResolverService.DefaultCandidates"/> that is marked default; with
    /// none marked the request is rejected rather than answered by whichever CA sorts first, since
    /// a timestamp token is evidence signed under a TSA the operator should have chosen. A CA out
    /// of service (disabled, in a disabled space or beneath a disabled CA, <see cref="CaServiceRule"/>)
    /// signs no timestamp: a token is new evidence, which the rule counts as issuing.
    /// </summary>
    private async Task<(X509Certificate? cert, KeyRef? key, SigningContext? context)> ResolveTsaSignerAsync(string? caLabel)
    {
        var caEntity = caLabel != null
            ? await _db.CertificateAuthorities.FirstOrDefaultAsync(ca => ca.Label == caLabel && ca.IsEnabled)
            : await CaResolverService.DefaultCandidates(_db.CertificateAuthorities.Where(ca => ca.IsDefault)).FirstOrDefaultAsync();

        if (caEntity == null || await CaServiceRule.OutOfServiceAsync(_db, caEntity)) return (null, null, null);

        // Use dedicated TSA signer cert if available (has critical id-kp-timeStamping EKU per RFC 3161)
        if (caEntity.TsaCertificateId != null)
        {
            var tsaCertEntity = await _db.Certificates.FindAsync(caEntity.TsaCertificateId);
            if (tsaCertEntity != null)
            {
                var tsaCert = CertificateUtil.ParseFromPem(tsaCertEntity.Pem);
                var context = SigningContext.ForCa(SignerCaller, SigningPurpose.Tsa, caEntity.Id, caEntity.SpaceId);
                var held = await _signer.ListKeysAsync(context);
                var tsaKey = Helpers.X509SignerKeys.Find(held, tsaCertEntity.CertificateId);
                if (tsaKey != null)
                {
                    if (tsaKey.Backend == SignerHealth.Pkcs11Backend)
                    {
                        // The token is built from a SignerInfoGenerator over the signer, which
                        // could sign on-device; keep the refusal the node made before until an
                        // HSM-backed TSA has been proven end to end.
                        _logger.LogWarning("TSA: HSM-backed TSA keys not yet supported for timestamping");
                        return (null, null, null);
                    }
                    return (tsaCert, tsaKey.Key, context);
                }
                _logger.LogWarning("TSA: dedicated TSA cert found but private key not available in keystore");
            }
        }

        _logger.LogWarning("TSA: no dedicated TSA signer certificate configured. " +
            "Re-run bootstrap to generate one, or issue a cert with critical id-kp-timeStamping EKU.");
        return (null, null, null);
    }

    /// <summary>
    /// A TimeStampResp with status rejection, the given text and failInfo (RFC 3161 section
    /// 2.4.2), <c>systemFailure</c> unless another is named.
    /// </summary>
    /// <param name="statusString">The statusString the client receives.</param>
    /// <param name="failInfo">A BouncyCastle <c>PkiFailureInfo</c> mask, e.g. <c>PkiFailureInfo.BadAlg</c>.</param>
    private static byte[] BuildRejection(string statusString,
        int failInfo = Org.BouncyCastle.Asn1.Cmp.PkiFailureInfo.SystemFailure)
    {
        try
        {
            var respGen = new TimeStampResponseGenerator(null, TspAlgorithms.Allowed);
            var resp = respGen.GenerateFailResponse(
                Org.BouncyCastle.Asn1.Cmp.PkiStatus.Rejection,
                failInfo,
                statusString);
            return resp.GetEncoded();
        }
        catch
        {
            return Array.Empty<byte>();
        }
    }

}
