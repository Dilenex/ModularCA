using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services.Acme;

/// <summary>
/// The HMAC key of an ACME external account binding key, kept the way a CMP shared secret is:
/// sealed by the signer (<see cref="ISigningService.WrapSecretAsync"/>, kind
/// <see cref="SecretKind.AcmeEabKey"/>, purpose <see cref="SigningPurpose.AcmeExternalAccount"/>)
/// under a key derived from the keystore, so the node holds a blob it cannot open on its own. The
/// binding a client presents is a MAC, so the key has to be recovered to verify it; that is a
/// call to the signer, and the key is in the node's memory only for as long as the MAC takes.
/// Each envelope is bound to its row (<see cref="Binding"/>), so an envelope copied to another
/// key's row, a key bound to another CA say, does not open there.
/// </summary>
public static class AcmeEabKeyMaterial
{
    /// <summary>The caller identity the node asks the signer under for an EAB key.</summary>
    public const string SignerCaller = "acme-eab";

    /// <summary>The length of a new key, in bytes: 256 bits, the HS256 key size.</summary>
    public const int KeyLength = 32;

    /// <summary>The shortest key that is sealed or used, in bytes; a shorter one is refused as unreadable.</summary>
    public const int MinimumKeyLength = 16;

    /// <summary>The place an EAB key's envelope is bound to: its row.</summary>
    /// <param name="keyRowId">The id of the key's row (<see cref="AcmeEabKeyEntity.Id"/>).</param>
    public static string Binding(Guid keyRowId) => $"acme-eab:{keyRowId:D}";

    /// <summary>The signing context an EAB key is sealed and opened under, naming the CA it is bound to, if any.</summary>
    /// <param name="caId">The CA the key is bound to; null for a key accepted at every CA.</param>
    /// <param name="spaceId">The space of that CA; null for an instance CA or an unbound key.</param>
    public static SigningContext Context(Guid? caId, Guid? spaceId)
        => new(SignerCaller, SigningPurpose.AcmeExternalAccount, spaceId, caId);

    /// <summary>
    /// Seals <paramref name="key"/>, bound to the row <paramref name="keyRowId"/>, and returns the
    /// base64 text of the envelope, for <see cref="AcmeEabKeyEntity.HmacKeyWrapped"/>. Throws
    /// <see cref="SigningRefusedException"/> when the signer refuses or cannot be reached, and
    /// <see cref="ArgumentException"/> for a key shorter than <see cref="MinimumKeyLength"/>;
    /// nothing is ever stored in the clear instead.
    /// </summary>
    /// <param name="signer">The signer.</param>
    /// <param name="key">The HMAC key's bytes.</param>
    /// <param name="keyRowId">The id of the row the envelope is kept on.</param>
    /// <param name="caId">The CA the key is bound to, recorded in the signer's audit.</param>
    /// <param name="spaceId">The space of that CA.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<string> SealAsync(ISigningService signer, byte[] key, Guid keyRowId, Guid? caId, Guid? spaceId, CancellationToken ct = default)
    {
        if (key.Length < MinimumKeyLength)
            throw new ArgumentException($"An account key is at least {MinimumKeyLength} bytes.", nameof(key));
        return Convert.ToBase64String(await signer.WrapBoundSecretAsync(SecretKind.AcmeEabKey, Binding(keyRowId), key, Context(caId, spaceId), ct));
    }

    /// <summary>
    /// The HMAC key of <paramref name="eabKey"/>: opened by the signer when the key is sealed, or
    /// read from <see cref="AcmeEabKeyEntity.HmacKey"/> when it is an unused key of an older build
    /// the start-time pass has not sealed yet. Null when the row holds no material (the key has
    /// bound an account). Throws <see cref="SigningRefusedException"/> when the signer refuses to
    /// open it, and <see cref="FormatException"/> when what is stored is not base64 or the key is
    /// shorter than <see cref="MinimumKeyLength"/>. The caller zeroes the bytes.
    /// </summary>
    /// <param name="signer">The signer; needed only for a sealed key.</param>
    /// <param name="eabKey">The key's row.</param>
    /// <param name="spaceId">The space of the CA the key is bound to, recorded in the signer's audit.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<byte[]?> OpenAsync(ISigningService? signer, AcmeEabKeyEntity eabKey, Guid? spaceId, CancellationToken ct = default)
    {
        byte[]? key;
        if (!string.IsNullOrEmpty(eabKey.HmacKeyWrapped))
        {
            if (signer == null)
                throw new SigningRefusedException(SigningRefusalReason.SignerUnavailable, "No signer is available to open the external account binding key.");
            key = await signer.UnwrapBoundSecretAsync(Convert.FromBase64String(eabKey.HmacKeyWrapped), Binding(eabKey.Id),
                Context(eabKey.CertificateAuthorityId, spaceId), ct);
        }
        else
        {
            key = string.IsNullOrEmpty(eabKey.HmacKey) ? null : Base64UrlDecode(eabKey.HmacKey);
        }

        if (key != null && key.Length < MinimumKeyLength)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
            throw new FormatException($"The account key is shorter than {MinimumKeyLength} bytes.");
        }
        return key;
    }

    /// <summary>Encodes bytes as base64url without padding, the form a key is handed to a client in.</summary>
    public static string Base64UrlEncode(byte[] input)
        => Convert.ToBase64String(input).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    /// <summary>Decodes base64url, padded or not. Throws <see cref="FormatException"/> for anything else.</summary>
    public static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}
