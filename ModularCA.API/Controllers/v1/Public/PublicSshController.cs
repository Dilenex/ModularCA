using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// Public (unauthenticated) endpoints for downloading SSH CA public keys and KRLs.
/// Accessible via both /api/v1/public/ssh and the shorter /ssh route prefix.
/// </summary>
[ApiController]
[Route("api/v1/public/ssh")]
[Route("ssh")]
[AllowAnonymous]
[NodeRole(ProcessRole.Validation)]
public class PublicSshController(ISshCaService sshCaService, ModularCA.Shared.Models.Config.SystemConfig config) : ControllerBase
{
    /// <summary>
    /// Lists all SSH CA keys with their public metadata, including KRL and public key URLs.
    /// Useful for discovering available CA keys to trust.
    /// </summary>
    [HttpGet("ca-keys")]
    [ProducesResponseType(typeof(List<PublicSshCaKeyItem>), 200)]
    public async Task<IActionResult> ListCaKeys()
    {
        var baseUrl = !string.IsNullOrWhiteSpace(config.Https.PublicDomain)
            ? config.Https.GetPublicHttpsBaseUrl()
            : $"{Request.Scheme}://{Request.Host}";

        var keys = await sshCaService.GetCaKeysAsync();
        return Ok(keys.Select(k => new
        {
            k.Id,
            k.Name,
            k.KeyType,
            k.IsUserCa,
            k.IsHostCa,
            k.PublicKey,
            k.CreatedAt,
            KrlUrl = $"{baseUrl}/ssh/ca-keys/{k.Id}/krl",
            PublicKeyUrl = $"{baseUrl}/ssh/ca-keys/{k.Id}/public-key",
        }));
    }

    /// <summary>
    /// Returns the public key of an SSH CA key as one line of OpenSSH text.
    /// </summary>
    /// <remarks>
    /// No sign-in needed. The answer is <c>text/plain</c>, ready for a host or a client to trust:
    /// for a CA key that signs user certificates, put it in the file the SSH server's
    /// <c>TrustedUserCAKeys</c> option names; for one that signs host certificates, add it to
    /// <c>known_hosts</c> on a line that starts with <c>@cert-authority</c> and the host names it
    /// vouches for. 404 when there is no such key.
    /// </remarks>
    /// <param name="id">The SSH CA key, as <c>GET /ssh/ca-keys</c> lists it.</param>
    [HttpGet("ca-keys/{id:guid}/public-key")]
    [ProducesResponseType(typeof(string), 200, "text/plain")]
    public async Task<IActionResult> GetCaPublicKey(Guid id)
    {
        try
        {
            var pubKey = await sshCaService.GetPublicKeyAsync(id);
            return Content(pubKey, "text/plain");
        }
        catch
        {
            return NotFound();
        }
    }

    /// <summary>
    /// Returns the public key of an SSH CA key as one line of OpenSSH text, at a second address.
    /// </summary>
    /// <remarks>
    /// No sign-in needed. Answers exactly as <c>GET /ssh/ca-keys/{id}/public-key</c>, the address
    /// to use in new configuration: <c>text/plain</c>, or 404 when there is no such key.
    /// </remarks>
    /// <param name="id">The SSH CA key.</param>
    [HttpGet("ca/{id:guid}/public-key")]
    [ProducesResponseType(typeof(string), 200, "text/plain")]
    public async Task<IActionResult> GetCaPublicKeyLegacy(Guid id)
    {
        try
        {
            var pubKey = await sshCaService.GetPublicKeyAsync(id);
            return Content(pubKey, "text/plain");
        }
        catch
        {
            return NotFound();
        }
    }

    /// <summary>
    /// Downloads the key revocation list (KRL) of an SSH CA key, for SSH servers to refuse revoked certificates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in needed. The answer is an OpenSSH binary KRL (<c>application/octet-stream</c>,
    /// named <c>revoked_keys.krl</c>) listing the serials of the key's revoked certificates; with
    /// nothing revoked it is a list with no entries. Point the SSH server's <c>RevokedKeys</c>
    /// option at a copy fetched from here, and fetch it again on a schedule. A KRL is not
    /// signed; it is built from the key's public key and the revocations on record.
    /// </para>
    /// <para>
    /// The bytes stay the same until a certificate of the key is revoked. The answer carries a
    /// strong <c>ETag</c> and <c>Cache-Control: no-cache</c>; a request whose
    /// <c>If-None-Match</c> names the current ETag is answered 304 with no body, so a host can
    /// poll often. 404 when there is no such key or its public key cannot be read.
    /// </para>
    /// </remarks>
    /// <param name="id">The SSH CA key, as <c>GET /ssh/ca-keys</c> lists it.</param>
    [HttpGet("ca-keys/{id:guid}/krl")]
    [ProducesResponseType(typeof(FileResult), 200, "application/octet-stream")]
    public async Task<IActionResult> DownloadKrl(Guid id)
    {
        try
        {
            return await SshKrlHttp.ServeAsync(this, sshCaService, id, NoContent);
        }
        catch (InvalidOperationException)
        {
            return NotFound();
        }
    }
}

/// <summary>
/// How both KRL routes answer: the list with a strong <c>ETag</c> and
/// <c>Cache-Control: no-cache</c>, or 304 for a request that already has it.
/// </summary>
internal static class SshKrlHttp
{
    /// <summary>The <c>Cache-Control</c> of every KRL answer: it may be kept, and must be checked with the server before each use.</summary>
    public const string CacheControl = "no-cache";

    /// <summary>
    /// Answers a KRL request. When the request carries <c>If-None-Match</c>, the list's state is
    /// read first, without building it, and a match is 304 with the ETag. Otherwise the list is
    /// built and sent with the ETag computed from the rows it was built from.
    /// </summary>
    /// <param name="controller">The controller answering, for its request headers and results.</param>
    /// <param name="service">The SSH CA service that builds the list and reports its state.</param>
    /// <param name="id">The SSH CA key whose revocation list is asked for.</param>
    /// <param name="nothingServed">The answer when no list is served for a key with nothing revoked.</param>
    /// <exception cref="InvalidOperationException">There is no such key, or its public key cannot be read.</exception>
    public static async Task<IActionResult> ServeAsync(ControllerBase controller, ISshCaService service, Guid id, Func<IActionResult> nothingServed)
    {
        var ifNoneMatch = controller.Request.Headers.IfNoneMatch;
        if (ifNoneMatch.Count > 0)
        {
            var state = await service.GetKrlStateAsync(id);
            var served = ModularCA.Core.Services.SshCaService.ServeKrlWithNoEntries || state.RevokedCertificates > 0;
            if (served && Matches(ifNoneMatch, state.ETag))
            {
                SetHeaders(controller.Response, state.ETag);
                return controller.StatusCode(StatusCodes.Status304NotModified);
            }
        }

        var krl = await service.BuildKrlAsync(id);
        if (krl.State == null)
            return nothingServed();

        SetHeaders(controller.Response, krl.State.ETag);
        return controller.File(krl.Bytes, "application/octet-stream", "revoked_keys.krl");
    }

    /// <summary>
    /// Whether an <c>If-None-Match</c> value names <paramref name="etag"/>: <c>*</c>, or a list
    /// with the same opaque tag. The comparison is the weak one RFC 9110 gives this header, so
    /// a proxy that turned the tag into a weak one still gets its 304.
    /// </summary>
    public static bool Matches(Microsoft.Extensions.Primitives.StringValues ifNoneMatch, string etag)
    {
        if (!Microsoft.Net.Http.Headers.EntityTagHeaderValue.TryParse(etag, out var current)
            || !Microsoft.Net.Http.Headers.EntityTagHeaderValue.TryParseList(ifNoneMatch, out var asked))
            return false;
        return asked.Any(tag => tag.Equals(Microsoft.Net.Http.Headers.EntityTagHeaderValue.Any) || tag.Compare(current, useStrongComparison: false));
    }

    /// <summary>Sets the two headers every KRL answer carries, the 304 included.</summary>
    private static void SetHeaders(HttpResponse response, string etag)
    {
        response.Headers.ETag = etag;
        response.Headers.CacheControl = CacheControl;
    }
}

/// <summary>One SSH CA key in the public list, with the addresses of its public key and KRL.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="KeyType">The key's algorithm, such as <c>ed25519</c>.</param>
/// <param name="IsUserCa">Whether the key signs user certificates.</param>
/// <param name="IsHostCa">Whether the key signs host certificates.</param>
/// <param name="PublicKey">The public key as one line of OpenSSH text.</param>
/// <param name="CreatedAt"/>
/// <param name="KrlUrl">The address of the key's revocation list (KRL).</param>
/// <param name="PublicKeyUrl">The address of the key's public key as text.</param>
public sealed record PublicSshCaKeyItem(
    Guid Id,
    string Name,
    string KeyType,
    bool IsUserCa,
    bool IsHostCa,
    string PublicKey,
    DateTime CreatedAt,
    string KrlUrl,
    string PublicKeyUrl);
