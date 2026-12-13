using System.Security.Cryptography;
using ModularCA.Core.Services.Acme;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// An account is found by its key's RFC 7638 thumbprint, which hashes the JWK members as they
/// were sent. One RSA key sent with a leading zero octet in <c>n</c> or <c>e</c>, or any key whose
/// base64url has its unused trailing bits set, decoded to the same key and hashed to a second
/// thumbprint, so it registered as a second account. A key a client presents must now be in its
/// one canonical form; a key already stored is read as stored.
/// </summary>
public class AcmeJwsCanonicalFormTests
{
    /// <summary>RFC 7638 §3.1: the example RSA key and its thumbprint.</summary>
    private const string Rfc7638N =
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
    private const string Rfc7638Thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    private static readonly AcmeJwsService Service = new(null!, null!);

    private static string RsaJwk(string n, string e) => $$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""";

    private static string WithLeadingZero(string b64)
        => AcmeTestClient.B64([0, .. AcmeTestClient.FromB64(b64)]);

    /// <summary>
    /// <paramref name="b64"/> with one of the unused low bits of its last character set: base64url
    /// that decodes to the same octets but is not the canonical encoding of them. The value's
    /// length must leave unused bits (its octet count not a multiple of three).
    /// </summary>
    internal static string WithTrailingBitSet(string b64)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        Assert.NotEqual(0, b64.Length % 4);
        var last = alphabet.IndexOf(b64[^1]);
        Assert.Equal(0, last & 1);
        var altered = b64[..^1] + alphabet[last | 1];
        Assert.Equal(AcmeTestClient.FromB64(b64), AcmeTestClient.FromB64(altered));
        return altered;
    }

    [Fact]
    public void The_rfc_7638_example_keeps_its_thumbprint()
    {
        Assert.Equal(Rfc7638Thumbprint, Service.ComputeThumbprint(RsaJwk(Rfc7638N, "AQAB")));
        Assert.Equal(Rfc7638Thumbprint, Service.ComputeStoredThumbprint(RsaJwk(Rfc7638N, "AQAB")));
    }

    [Theory]
    [InlineData("n")]
    [InlineData("e")]
    public void An_rsa_member_with_a_leading_zero_octet_is_refused(string member)
    {
        var jwk = member == "n" ? RsaJwk(WithLeadingZero(Rfc7638N), "AQAB") : RsaJwk(Rfc7638N, WithLeadingZero("AQAB"));

        var refusal = Assert.Throws<InvalidOperationException>(() => Service.ComputeThumbprint(jwk));

        Assert.StartsWith("badPublicKey:", refusal.Message);
        Assert.Contains("leading zero", refusal.Message);
    }

    [Fact]
    public void An_rsa_member_with_a_set_trailing_bit_is_refused()
    {
        // 256 octets: 342 characters, two unused bits.
        var refusal = Assert.Throws<InvalidOperationException>(() => Service.ComputeThumbprint(RsaJwk(WithTrailingBitSet(Rfc7638N), "AQAB")));
        Assert.StartsWith("badPublicKey:", refusal.Message);
    }

    [Theory]
    [InlineData("x")]
    [InlineData("y")]
    public void An_ec_coordinate_with_a_set_trailing_bit_is_refused(string member)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        var x = AcmeTestClient.B64(p.Q.X!);
        var y = AcmeTestClient.B64(p.Q.Y!);
        var canonical = $$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}""";
        var altered = member == "x"
            ? $$"""{"crv":"P-256","kty":"EC","x":"{{WithTrailingBitSet(x)}}","y":"{{y}}"}"""
            : $$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{WithTrailingBitSet(y)}}"}""";

        Service.ComputeThumbprint(canonical);
        var refusal = Assert.Throws<InvalidOperationException>(() => Service.ComputeThumbprint(altered));
        Assert.StartsWith("badPublicKey:", refusal.Message);
    }

    /// <summary>A P-256 coordinate is 32 octets; one with a leading zero octet added is the same point and a second thumbprint.</summary>
    [Fact]
    public void An_ec_coordinate_of_the_wrong_width_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        var jwk = $$"""{"crv":"P-256","kty":"EC","x":"{{AcmeTestClient.B64([0, .. p.Q.X!])}}","y":"{{AcmeTestClient.B64(p.Q.Y!)}}"}""";

        var refusal = Assert.Throws<InvalidOperationException>(() => Service.ComputeThumbprint(jwk));
        Assert.StartsWith("badPublicKey:", refusal.Message);
    }

    /// <summary>An ML-DSA public key's length is a multiple of neither three nor four octets' worth of padding; it is held to canonical base64url too.</summary>
    [Fact]
    public void An_akp_public_key_with_a_set_trailing_bit_is_refused()
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-44");
        var pub = AcmeTestClient.FromB64(System.Text.Json.JsonDocument.Parse(client.Jwk).RootElement.GetProperty("pub").GetString()!);
        Assert.NotEqual(0, pub.Length % 3);
        var altered = AcmeTestClient.AkpJwk("ML-DSA-44", pub).Replace(AcmeTestClient.B64(pub), WithTrailingBitSet(AcmeTestClient.B64(pub)));

        Service.ComputeThumbprint(client.Jwk);
        var refusal = Assert.Throws<InvalidOperationException>(() => Service.ComputeThumbprint(altered));
        Assert.StartsWith("badPublicKey:", refusal.Message);
    }

    /// <summary>
    /// A key stored before the check keeps working: the stored form is hashed as it is, which is
    /// the thumbprint its account was registered under.
    /// </summary>
    [Fact]
    public void A_stored_key_is_thumbprinted_as_stored()
    {
        var paddedN = WithLeadingZero(Rfc7638N);

        var stored = Service.ComputeStoredThumbprint(RsaJwk(paddedN, "AQAB"));

        Assert.NotEqual(Rfc7638Thumbprint, stored);
        var asSent = $$"""{"e":"AQAB","kty":"RSA","n":"{{paddedN}}"}""";
        Assert.Equal(AcmeTestClient.B64(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(asSent))), stored);
    }
}
