using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;

namespace ModularCA.Core.Services;

/// <summary>How a stored request carries the key it asks to have certified.</summary>
public enum CertificateRequestKeyKind
{
    /// <summary>No key at all: an empty <c>CSR</c> and no SubjectPublicKeyInfo.</summary>
    None,

    /// <summary>A PKCS#10 in <c>CSR</c>, signed by the key it asks to certify.</summary>
    Pkcs10,

    /// <summary>A SubjectPublicKeyInfo with how possession of it was proved, and no PKCS#10 (an ML-KEM key).</summary>
    PublicKey,

    /// <summary>A CMP request's key, as CMP has stored it: a marker and the SubjectPublicKeyInfo in base64 in <c>CSR</c>.</summary>
    LegacyCmp,
}

/// <summary>
/// The one reader of "what key does this request ask to have certified": the PKCS#10 when the row
/// holds one, otherwise the public key and how its possession was proved. It reads the three
/// shapes a request row has: a PKCS#10 in <c>CSR</c>; the CMP marker in <c>CSR</c>
/// (<c>-----CMP-PUBKEY-----</c> and the SubjectPublicKeyInfo in base64), whose possession CMP
/// proved before the row was written; and <see cref="CertRequestEntity.SubjectPublicKeyInfo"/>
/// with <see cref="CertRequestEntity.ProofOfPossession"/> and an empty <c>CSR</c>, a request for
/// an ML-KEM key. Nothing is parsed until it is asked for, so reading the kind of a row costs
/// nothing.
/// </summary>
public sealed class CertificateRequestKey
{
    /// <summary>The first line of a CMP request's key in the <c>CSR</c> column.</summary>
    public const string CmpMarker = "-----CMP-PUBKEY-----";

    private readonly CertRequestEntity _request;

    private CertificateRequestKey(CertRequestEntity request, CertificateRequestKeyKind kind)
    {
        _request = request;
        Kind = kind;
    }

    /// <summary>How the row carries its key.</summary>
    public CertificateRequestKeyKind Kind { get; }

    /// <summary>
    /// How possession of the key was proved, when the row says: a <see cref="RequestKeyProof"/>
    /// value for a <see cref="CertificateRequestKeyKind.PublicKey"/> row; null for every other.
    /// </summary>
    public string? Proof => Kind == CertificateRequestKeyKind.PublicKey ? _request.ProofOfPossession : null;

    /// <summary>Whether the row holds a key at all.</summary>
    public bool HasKey => Kind != CertificateRequestKeyKind.None;

    /// <summary>Whether the row holds a key and no PKCS#10: a CMP key or an ML-KEM key.</summary>
    public bool IsPublicKeyOnly => Kind is CertificateRequestKeyKind.PublicKey or CertificateRequestKeyKind.LegacyCmp;

    /// <summary>Reads how <paramref name="request"/> carries its key, parsing nothing.</summary>
    public static CertificateRequestKey Read(CertRequestEntity request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return new CertificateRequestKey(request, KindOf(
            !string.IsNullOrWhiteSpace(request.CSR),
            request.CSR?.Contains(CmpMarker, StringComparison.Ordinal) == true,
            request.SubjectPublicKeyInfo is { Length: > 0 }));
    }

    /// <summary>
    /// The kind of a row from what a query can project without loading it: whether <c>CSR</c> has
    /// text, whether that text is the CMP marker, and whether the row has a SubjectPublicKeyInfo.
    /// The rule <see cref="Read"/> applies; a projection that cannot load the whole row asks this.
    /// </summary>
    public static CertificateRequestKeyKind KindOf(bool csrHasText, bool csrIsCmpMarker, bool hasSubjectPublicKeyInfo)
    {
        if (csrHasText)
            return csrIsCmpMarker ? CertificateRequestKeyKind.LegacyCmp : CertificateRequestKeyKind.Pkcs10;
        return hasSubjectPublicKeyInfo ? CertificateRequestKeyKind.PublicKey : CertificateRequestKeyKind.None;
    }

    /// <summary>The PKCS#10, parsed as <see cref="CsrParserService.ParseFromPem"/> parses it.</summary>
    /// <exception cref="FormatException">The row holds no PKCS#10 (a CMP or ML-KEM key, or nothing), or it does not parse.</exception>
    public Pkcs10CertificationRequest Pkcs10() => new CsrParserService().ParseFromPem(_request.CSR);

    /// <summary>The DER SubjectPublicKeyInfo of the key, whichever way the row holds it.</summary>
    /// <exception cref="FormatException">The row holds no key, or the CMP marker's base64 does not decode.</exception>
    public byte[] SubjectPublicKeyInfoDer() => Kind switch
    {
        CertificateRequestKeyKind.PublicKey => (byte[])_request.SubjectPublicKeyInfo!.Clone(),
        CertificateRequestKeyKind.LegacyCmp => Convert.FromBase64String(CmpBase64(_request.CSR)),
        CertificateRequestKeyKind.Pkcs10 => KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(Pkcs10())).GetDerEncoded(),
        _ => throw new FormatException("The request holds no key."),
    };

    /// <summary>The public key the request asks to have certified, decoded by <see cref="KeyCodec"/>.</summary>
    /// <exception cref="FormatException">The row holds no key.</exception>
    public AsymmetricKeyParameter PublicKey() => Kind == CertificateRequestKeyKind.Pkcs10
        ? KeyCodec.PublicKeyOf(Pkcs10())
        : KeyCodec.PublicKey(SubjectPublicKeyInfoDer());

    /// <summary>Whether the key is one that cannot sign (ML-KEM), by the algorithm the row records.</summary>
    public bool IsKeyEstablishmentOnly => KeyAlgorithmPolicy.IsKeyEstablishmentOnly(_request.KeyAlgorithm);

    /// <summary>
    /// Copies the key of <paramref name="original"/> onto <paramref name="next"/>, a request that
    /// asks for the same key again (a reissue's link row, a renewal that keeps the key): the
    /// <c>CSR</c> column, the SubjectPublicKeyInfo and how its possession was proved. No new proof
    /// is made: the key is certified to this subject already. With no original, <c>CSR</c> is empty.
    /// </summary>
    public static void CarryTo(CertRequestEntity? original, CertRequestEntity next)
    {
        ArgumentNullException.ThrowIfNull(next);
        next.CSR = original?.CSR ?? string.Empty;
        next.SubjectPublicKeyInfo = original?.SubjectPublicKeyInfo is { } spki ? (byte[])spki.Clone() : null;
        next.ProofOfPossession = original?.ProofOfPossession;
    }

    /// <summary>The base64 line of a CMP marker, as issuance has always read it: the second line.</summary>
    private static string CmpBase64(string csr)
    {
        var lines = csr.Split('\n');
        return lines.Length >= 2 ? lines[1].Trim() : string.Empty;
    }
}
