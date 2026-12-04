using System.Text.Json;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// One test vector of RFC 10073 (Appendix E): the algorithm name and the base64 fields the
/// document publishes for it, decoded.
/// </summary>
/// <param name="TcId">The algorithm name, from <c>tcId</c>.</param>
/// <param name="PublicKey">The serialized composite public key, from <c>pk</c>.</param>
/// <param name="PrivateKey">The serialized composite private key, from <c>sk</c>.</param>
/// <param name="Pkcs8">The PKCS#8 structure, from <c>sk_pkcs8</c>.</param>
/// <param name="Signature">The signature made with the empty context, from <c>s</c>.</param>
/// <param name="SignatureWithContext">The signature made with a context, from <c>sWithContext</c>, or null.</param>
/// <param name="Certificate">The certificate, from <c>x5c</c>.</param>
internal sealed record RfcVector(
    string TcId,
    byte[] PublicKey,
    byte[] PrivateKey,
    byte[] Pkcs8,
    byte[] Signature,
    byte[]? SignatureWithContext,
    byte[] Certificate);

/// <summary>
/// The test vector file of RFC 10073, as the tests read it. The file is a JSON array of vectors,
/// or a JSON object with the array under <c>tests</c>. In the object form the signed message may
/// be given under <c>m</c> (or <c>message</c>) and the context of <c>sWithContext</c> under
/// <c>ctx</c> (or <c>context</c>), both base64; the signatures are verified only when the
/// message is given.
/// </summary>
/// <param name="Message">The message every vector signs, or null when the file does not give it.</param>
/// <param name="Context">The context of <c>sWithContext</c>, or null when the file does not give it.</param>
/// <param name="Vectors">The vectors in file order.</param>
internal sealed record RfcVectorFile(byte[]? Message, byte[]? Context, IReadOnlyList<RfcVector> Vectors)
{
    /// <summary>The reason the vector tests report when the file is absent.</summary>
    public const string MissingReason = "RFC 10073 vectors not in the repository";

    /// <summary>Where the build copies the file: next to the test assembly, under the same folders as in the repository.</summary>
    public static string FilePath { get; } = Path.Combine(
        AppContext.BaseDirectory, "PostQuantum", "Composite", "Vectors", "rfc10073-testvectors.json");

    /// <summary>True when the vector file is present.</summary>
    public static bool Exists => File.Exists(FilePath);

    /// <summary>Reads and parses the vector file.</summary>
    public static RfcVectorFile Load() => Parse(File.ReadAllText(FilePath));

    /// <summary>Parses the JSON text of a vector file.</summary>
    public static RfcVectorFile Parse(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        byte[]? message = null;
        byte[]? context = null;
        JsonElement tests = root;
        if (root.ValueKind == JsonValueKind.Object)
        {
            message = OptionalBase64(root, "m") ?? OptionalBase64(root, "message");
            context = OptionalBase64(root, "ctx") ?? OptionalBase64(root, "context");
            tests = root.GetProperty("tests");
        }

        var vectors = new List<RfcVector>();
        foreach (JsonElement test in tests.EnumerateArray())
        {
            vectors.Add(new RfcVector(
                test.GetProperty("tcId").GetString()!,
                RequiredBase64(test, "pk"),
                RequiredBase64(test, "sk"),
                RequiredBase64(test, "sk_pkcs8"),
                RequiredBase64(test, "s"),
                OptionalBase64(test, "sWithContext"),
                CertificateBase64(test)));
        }
        return new RfcVectorFile(message, context, vectors);
    }

    /// <summary>
    /// Checks one vector against the library. Without the message it checks everything that
    /// needs no message: the keys parse and serialize back to the same bytes, the private key
    /// yields the public key, the certificate carries the public key and, when it is
    /// self-signed, its signature verifies. With the message it also verifies <c>s</c>, and with
    /// the context as well, <c>sWithContext</c>.
    /// </summary>
    public static void Check(RfcVector vector, byte[]? message, byte[]? context)
    {
        CompositeMlDsaAlgorithm? algorithm = CompositeMlDsaAlgorithm.FindByName(vector.TcId);
        Assert.True(algorithm is not null, $"{vector.TcId}: not an algorithm of the table.");

        Assert.True(
            CompositeMlDsaPublicKey.TryDecode(algorithm, vector.PublicKey, out CompositeMlDsaPublicKey? publicKey),
            $"{vector.TcId}: pk does not decode.");
        Assert.Equal(vector.PublicKey, publicKey.GetEncoded());

        Assert.True(
            CompositeMlDsaPrivateKey.TryDecode(algorithm, vector.PrivateKey, out CompositeMlDsaPrivateKey? privateKey),
            $"{vector.TcId}: sk does not decode.");
        Assert.Equal(vector.PrivateKey, privateKey.GetEncoded());
        Assert.Equal(vector.PublicKey, privateKey.PublicKey.GetEncoded());

        Assert.True(
            CompositeMlDsaPrivateKey.TryDecodePkcs8(vector.Pkcs8, out CompositeMlDsaPrivateKey? fromPkcs8),
            $"{vector.TcId}: sk_pkcs8 does not decode.");
        Assert.Same(algorithm, fromPkcs8.Algorithm);
        Assert.Equal(vector.PrivateKey, fromPkcs8.GetEncoded());
        Assert.Equal(vector.Pkcs8, fromPkcs8.GetPkcs8());

        X509CertificateStructure certificate = X509CertificateStructure.GetInstance(vector.Certificate);
        byte[] subjectPublicKeyInfo = certificate.SubjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der);
        Assert.True(
            CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(subjectPublicKeyInfo, out CompositeMlDsaPublicKey? fromCertificate),
            $"{vector.TcId}: the SubjectPublicKeyInfo of x5c does not decode.");
        Assert.Same(algorithm, fromCertificate.Algorithm);
        Assert.Equal(vector.PublicKey, fromCertificate.GetEncoded());
        Assert.Equal(publicKey.GetSubjectPublicKeyInfo(), subjectPublicKeyInfo);

        bool selfSigned =
            certificate.SignatureAlgorithm.Algorithm.Id == algorithm.Oid
            && certificate.Subject.Equivalent(certificate.Issuer);
        if (selfSigned)
        {
            Assert.Null(certificate.SignatureAlgorithm.Parameters);
            Assert.True(
                CompositeMlDsaSigner.Verify(
                    publicKey,
                    certificate.TbsCertificate.GetEncoded(Asn1Encodable.Der),
                    null,
                    certificate.Signature.GetOctets()),
                $"{vector.TcId}: the self-signature of x5c does not verify.");
        }

        Assert.True(
            CompositeMlDsaSignature.TryDecode(algorithm, vector.Signature, out _),
            $"{vector.TcId}: s does not have the shape of a signature.");
        if (vector.SignatureWithContext is not null)
        {
            Assert.True(
                CompositeMlDsaSignature.TryDecode(algorithm, vector.SignatureWithContext, out _),
                $"{vector.TcId}: sWithContext does not have the shape of a signature.");
        }

        if (message is null)
            return;

        Assert.True(
            CompositeMlDsaSigner.Verify(publicKey, message, null, vector.Signature),
            $"{vector.TcId}: s does not verify.");
        Assert.True(
            CompositeMlDsaSigner.Verify(publicKey, message, null, CompositeMlDsaSigner.Sign(privateKey, message, null)),
            $"{vector.TcId}: a signature made with sk does not verify under pk.");

        if (context is not null && vector.SignatureWithContext is not null)
        {
            Assert.True(
                CompositeMlDsaSigner.Verify(publicKey, message, context, vector.SignatureWithContext),
                $"{vector.TcId}: sWithContext does not verify.");
        }
    }

    private static byte[] RequiredBase64(JsonElement element, string property)
        => Convert.FromBase64String(element.GetProperty(property).GetString()!);

    private static byte[]? OptionalBase64(JsonElement element, string property)
        => element.TryGetProperty(property, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? Convert.FromBase64String(value.GetString()!)
            : null;

    /// <summary>Reads <c>x5c</c>, which is one base64 certificate or an array whose first entry is the certificate.</summary>
    private static byte[] CertificateBase64(JsonElement test)
    {
        JsonElement value = test.GetProperty("x5c");
        if (value.ValueKind == JsonValueKind.Array)
            value = value[0];
        return Convert.FromBase64String(value.GetString()!);
    }
}

/// <summary>A theory over the vectors of RFC 10073 that is reported as skipped while the vector file is absent.</summary>
public sealed class RfcVectorsTheoryAttribute : TheoryAttribute
{
    /// <summary>Skips the theory when the vector file is not next to the test assembly.</summary>
    public RfcVectorsTheoryAttribute()
    {
        if (!RfcVectorFile.Exists)
            Skip = RfcVectorFile.MissingReason;
    }
}

/// <summary>A test over the vectors of RFC 10073 that is reported as skipped while the vector file is absent.</summary>
public sealed class RfcVectorsFactAttribute : FactAttribute
{
    /// <summary>Skips the test when the vector file is not next to the test assembly.</summary>
    public RfcVectorsFactAttribute()
    {
        if (!RfcVectorFile.Exists)
            Skip = RfcVectorFile.MissingReason;
    }
}
