using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Removes from the Windows intermediate CA stores (CurrentUser and LocalMachine) the test's own
/// CA certificates that were not there when the guard was made. On Windows,
/// <see cref="System.Net.Security.SslStreamCertificateContext"/> adds intermediates it cannot
/// find to those stores so that Schannel can send them, and leftovers later break TLS on the
/// host. A no-op on other platforms.
/// </summary>
internal sealed class WindowsCaStoreGuard : IDisposable
{
    private static readonly StoreLocation[] Locations = [StoreLocation.LocalMachine, StoreLocation.CurrentUser];
    private readonly Dictionary<StoreLocation, HashSet<string>> _before = [];
    private readonly HashSet<string> _own;

    /// <summary>Records what the stores hold now; <paramref name="own"/> are the certificates this guard may remove.</summary>
    public WindowsCaStoreGuard(IEnumerable<X509Certificate2> own)
    {
        _own = own.Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows())
            return;
        foreach (var location in Locations)
            _before[location] = Thumbprints(location);
    }

    /// <summary>The test's own certificates that are in a store now and were not before, with the store they are in.</summary>
    public IReadOnlyList<string> Added()
    {
        if (!OperatingSystem.IsWindows())
            return [];
        return Locations
            .SelectMany(l => Thumbprints(l).Where(t => _own.Contains(t) && !_before[l].Contains(t)).Select(t => $"{l}\\CA {t}"))
            .ToList();
    }

    /// <summary>Removes the test's own certificates that were added since the guard was made.</summary>
    public void Dispose()
    {
        if (!OperatingSystem.IsWindows())
            return;
        foreach (var location in Locations)
        {
            try
            {
                using var store = new X509Store(StoreName.CertificateAuthority, location);
                store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
                foreach (var cached in store.Certificates)
                {
                    if (_own.Contains(cached.Thumbprint) && !_before[location].Contains(cached.Thumbprint))
                        store.Remove(cached);
                    cached.Dispose();
                }
            }
            catch (CryptographicException)
            {
                // Not writable here: nothing could have been added by this process either.
            }
        }
    }

    private static HashSet<string> Thumbprints(StoreLocation location)
    {
        try
        {
            using var store = new X509Store(StoreName.CertificateAuthority, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var thumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var certificate in store.Certificates)
            {
                thumbprints.Add(certificate.Thumbprint);
                certificate.Dispose();
            }
            return thumbprints;
        }
        catch (CryptographicException)
        {
            return [];
        }
    }
}
