using System.Text;
using System.Text.Json;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Xunit;
using Xunit.Sdk;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// The test vectors of RFC 10073 (Appendix E) against the library. The vector file is
/// <c>PostQuantum/Composite/Vectors/rfc10073-testvectors.json</c>; while it is not in the
/// repository the vector tests are reported as skipped. The signatures <c>s</c> and
/// <c>sWithContext</c> are verified once the message and the context are known: from the file's
/// <c>m</c> and <c>ctx</c> fields, or from the two constants at the top of this class. The
/// reader and the checks are also run on vectors this class makes itself, so they are known to
/// work before the file arrives.
/// </summary>
public sealed class CompositeMlDsaRfcVectorTests
{
    /// <summary>
    /// The message the vectors sign, for a vector file that does not give it under <c>m</c>.
    /// Null until it is read from the document.
    /// </summary>
    private static readonly byte[]? MessageWhenTheFileGivesNone = null;

    /// <summary>
    /// The context of <c>sWithContext</c>, for a vector file that does not give it under
    /// <c>ctx</c>. Null until it is read from the document.
    /// </summary>
    private static readonly byte[]? ContextWhenTheFileGivesNone = null;

    private static readonly Lazy<RfcVectorFile> VectorFile = new(RfcVectorFile.Load);

    private static byte[]? Message => VectorFile.Value.Message ?? MessageWhenTheFileGivesNone;

    private static byte[]? Context => VectorFile.Value.Context ?? ContextWhenTheFileGivesNone;

    /// <summary>The position and name of every vector whose name is in the algorithm table, as theory data.</summary>
    public static IEnumerable<object[]> VectorsOfTheTable()
    {
        if (!RfcVectorFile.Exists)
            yield break;

        IReadOnlyList<RfcVector> vectors = VectorFile.Value.Vectors;
        for (int i = 0; i < vectors.Count; i++)
        {
            if (CompositeMlDsaAlgorithm.FindByName(vectors[i].TcId) is not null)
                yield return new object[] { i, vectors[i].TcId };
        }
    }

    [RfcVectorsTheory]
    [MemberData(nameof(VectorsOfTheTable))]
    public void A_vector_of_the_document_checks_out(int position, string tcId)
    {
        RfcVectorFile file = VectorFile.Value;
        RfcVector vector = file.Vectors[position];
        Assert.Equal(tcId, vector.TcId);

        RfcVectorFile.Check(vector, Message, Context);
    }

    [RfcVectorsFact]
    public void The_vectors_of_the_document_cover_every_algorithm_and_give_the_message()
    {
        RfcVectorFile file = VectorFile.Value;

        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
            Assert.Contains(file.Vectors, vector => string.Equals(vector.TcId, algorithm.Name, StringComparison.OrdinalIgnoreCase));

        // Without the message the signatures s and sWithContext are not verified at all.
        Assert.True(Message is not null, $"The vector file gives no message under \"m\"; set {nameof(MessageWhenTheFileGivesNone)} so that s is verified.");
        Assert.True(Context is not null, $"The vector file gives no context under \"ctx\"; set {nameof(ContextWhenTheFileGivesNone)} so that sWithContext is verified.");
    }

    [Theory]
    [InlineData("id-MLDSA44-ECDSA-P256-SHA256")]
    [InlineData("id-MLDSA65-Ed25519-SHA512")]
    [InlineData("id-MLDSA87-Ed448-SHAKE256")]
    [InlineData("id-MLDSA44-RSA2048-PSS-SHA256")]
    public void The_reader_and_the_checks_pass_on_a_vector_made_here(string name)
    {
        byte[] message = Encoding.ASCII.GetBytes("A message for a vector made by the tests.");
        byte[] context = Encoding.ASCII.GetBytes("example context");
        Dictionary<string, string> vector = MakeVector(CompositeTestKeys.For(name), message, context);

        string asArray = JsonSerializer.Serialize(new[] { vector });
        RfcVectorFile fromArray = RfcVectorFile.Parse(asArray);
        Assert.Null(fromArray.Message);
        Assert.Null(fromArray.Context);
        RfcVectorFile.Check(Assert.Single(fromArray.Vectors), fromArray.Message, fromArray.Context);

        string asObject = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["m"] = Convert.ToBase64String(message),
            ["ctx"] = Convert.ToBase64String(context),
            ["tests"] = new[] { vector },
        });
        RfcVectorFile fromObject = RfcVectorFile.Parse(asObject);
        Assert.Equal(message, fromObject.Message);
        Assert.Equal(context, fromObject.Context);
        RfcVectorFile.Check(Assert.Single(fromObject.Vectors), fromObject.Message, fromObject.Context);
    }

    [Fact]
    public void The_checks_fail_on_a_vector_that_is_wrong()
    {
        byte[] message = Encoding.ASCII.GetBytes("A message for a vector made by the tests.");
        byte[] context = Encoding.ASCII.GetBytes("example context");
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For("id-MLDSA65-ECDSA-P384-SHA512");
        CompositeMlDsaPrivateKey otherKey = CompositeMlDsaPrivateKey.Generate(key.Algorithm);
        RfcVector good = Assert.Single(RfcVectorFile.Parse(JsonSerializer.Serialize(new[] { MakeVector(key, message, context) })).Vectors);
        RfcVectorFile.Check(good, message, context);

        byte[] tamperedSignature = (byte[])good.Signature.Clone();
        tamperedSignature[10] ^= 0x01;
        byte[] tamperedCertificate = (byte[])good.Certificate.Clone();
        tamperedCertificate[^1] ^= 0x01;

        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { TcId = "id-MLDSA87-ECDSA-P384-SHA512" }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { PublicKey = otherKey.PublicKey.GetEncoded() }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { PrivateKey = otherKey.GetEncoded() }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { Pkcs8 = otherKey.GetPkcs8() }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { Certificate = SelfSignedCertificate(otherKey) }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { Certificate = tamperedCertificate }, null, null));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { Signature = tamperedSignature }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good with { SignatureWithContext = good.Signature }, message, context));
        Assert.ThrowsAny<XunitException>(() => RfcVectorFile.Check(good, Encoding.ASCII.GetBytes("Another message."), context));

        // Without the message a wrong signature of the right shape goes unnoticed, which is why
        // the coverage test insists on the message.
        RfcVectorFile.Check(good with { Signature = tamperedSignature }, null, null);
    }

    /// <summary>Makes a vector with the fields of the document for a key of the tests.</summary>
    private static Dictionary<string, string> MakeVector(CompositeMlDsaPrivateKey key, byte[] message, byte[] context) => new()
    {
        ["tcId"] = key.Algorithm.Name,
        ["pk"] = Convert.ToBase64String(key.PublicKey.GetEncoded()),
        ["x5c"] = Convert.ToBase64String(SelfSignedCertificate(key)),
        ["sk"] = Convert.ToBase64String(key.GetEncoded()),
        ["sk_pkcs8"] = Convert.ToBase64String(key.GetPkcs8()),
        ["s"] = Convert.ToBase64String(CompositeMlDsaSigner.Sign(key, message, null)),
        ["sWithContext"] = Convert.ToBase64String(CompositeMlDsaSigner.Sign(key, message, context)),
    };

    /// <summary>
    /// A self-signed certificate over the composite key, put together by hand: the signature
    /// algorithm has no parameters and the signature is made with the empty context.
    /// </summary>
    private static byte[] SelfSignedCertificate(CompositeMlDsaPrivateKey key)
    {
        var algorithmIdentifier = new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid));
        var name = new X509Name("CN=Composite test vector");

        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(new DerInteger(BigInteger.One));
        generator.SetIssuer(name);
        generator.SetSubject(name);
        generator.SetStartDate(new Time(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)));
        generator.SetEndDate(new Time(new DateTime(2036, 1, 1, 0, 0, 0, DateTimeKind.Utc)));
        generator.SetSignature(algorithmIdentifier);
        generator.SetSubjectPublicKeyInfo(SubjectPublicKeyInfo.GetInstance(key.PublicKey.GetSubjectPublicKeyInfo()));
        TbsCertificateStructure tbsCertificate = generator.GenerateTbsCertificate();

        byte[] signature = CompositeMlDsaSigner.Sign(key, tbsCertificate.GetEncoded(Asn1Encodable.Der), null);
        return new X509CertificateStructure(tbsCertificate, algorithmIdentifier, new DerBitString(signature))
            .GetEncoded(Asn1Encodable.Der);
    }
}
