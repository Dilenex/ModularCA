namespace ModularCA.Shared.Utils;

/// <summary>
/// What a CA's public base URL may be. Every certificate the CA issues carries
/// <c>{base}/crl/{label}</c>, <c>{base}/ocsp</c> and <c>{base}/ca/{label}</c>, so the base must
/// be an absolute http or https URL with a host, and may have a path but no query, fragment or
/// user name: anything after the path would end up in the middle of each derived URL.
/// </summary>
public static class PublicBaseUrlRules
{
    /// <summary>
    /// Why <paramref name="url"/> cannot be a public base URL, or null when it can. Empty means
    /// "no service URLs" and is accepted; a trailing slash is trimmed by the caller.
    /// </summary>
    public static string? Error(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return null;
        var text = url.Trim();
        // A rooted path parses as a file URI on Unix; without "://" it is no absolute URL anywhere.
        if (!text.Contains("://") || !Uri.TryCreate(text, UriKind.Absolute, out var uri))
            return $"The public base URL '{text}' is not an absolute URL. Enter one like http://pki.example.com.";
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return $"The public base URL must start with http:// or https://, not {uri.Scheme}://.";
        if (string.IsNullOrEmpty(uri.Host))
            return "The public base URL has no host name. Enter one like http://pki.example.com.";
        if (!string.IsNullOrEmpty(uri.UserInfo))
            return "The public base URL must not carry a user name or password.";
        if (!string.IsNullOrEmpty(uri.Query) || text.Contains('?'))
            return "The public base URL must not have a query (?...). The CRL, OCSP and CA paths are added after it.";
        if (!string.IsNullOrEmpty(uri.Fragment) || text.Contains('#'))
            return "The public base URL must not have a fragment (#...). The CRL, OCSP and CA paths are added after it.";
        return null;
    }
}
