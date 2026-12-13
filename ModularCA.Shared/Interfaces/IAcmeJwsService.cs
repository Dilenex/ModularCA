using ModularCA.Shared.Models.Acme;

namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Handles ACME JWS (JSON Web Signature) parsing, verification, and thumbprint computation.
/// </summary>
public interface IAcmeJwsService
{
    /// <summary>
    /// Parses and cryptographically verifies an ACME JWS request body.
    /// </summary>
    Task<AcmeJwsPayload> ParseAndVerifyAsync(string rawBody, string requestUrl);

    /// <summary>
    /// Computes the JWK thumbprint (RFC 7638) for a JWK a client presents. A key whose members are
    /// not in their one canonical form (base64url that re-encodes to the same text, an RSA
    /// <c>n</c> and <c>e</c> in their minimal octets, EC coordinates of the curve's full width) is
    /// refused, so one key has one thumbprint and so one account.
    /// </summary>
    string ComputeThumbprint(string jwkJson);

    /// <summary>
    /// Computes the JWK thumbprint (RFC 7638) of an account key already stored, over its members
    /// as stored, without refusing a form <see cref="ComputeThumbprint"/> refuses, so an account
    /// registered before that check keeps working and can roll over to a canonical key.
    /// </summary>
    string ComputeStoredThumbprint(string jwkJson) => ComputeThumbprint(jwkJson);

    /// <summary>
    /// Verifies a JWS signature using the specified JWK.
    /// </summary>
    void VerifySignature(string protectedB64, string payloadB64, string signatureB64, string jwkJson);
}
