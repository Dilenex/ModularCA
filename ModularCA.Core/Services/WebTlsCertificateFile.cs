using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Core.Services;

/// <summary>
/// A new Web TLS certificate could not be checked, or could not be saved. Nothing on disk was
/// changed and the certificate in service is the one that was there before. The message names no
/// path and no secret, so a caller may show it.
/// </summary>
public sealed class WebTlsCertificateFileException(string message, Exception? innerException = null)
    : Exception(message, innerException);

/// <summary>
/// A new Web TLS certificate that has been built into a PKCS#12 file in memory, loaded from those
/// bytes and checked (<see cref="WebTlsCertificateFile.Prepare"/>), and not yet written anywhere.
/// </summary>
/// <param name="Pfx">The PKCS#12 file, as it will be written.</param>
/// <param name="Password">The password the file is protected with.</param>
/// <param name="Certificate">The certificate with its private key, as loaded from <paramref name="Pfx"/>; this is the object put in service.</param>
public sealed record WebTlsCertificateReplacement(byte[] Pfx, string Password, X509Certificate2 Certificate)
{
    /// <summary>
    /// The context the HTTPS listener presents <see cref="Certificate"/> with, made for a
    /// certificate issued under an intermediate CA or of a post-quantum chain
    /// (<see cref="WebTlsCertificateFile.ServerContextFor"/>); null for every other certificate.
    /// </summary>
    public SslStreamCertificateContext? ServerContext { get; init; }
}

/// <summary>
/// How the three paths that replace the Web TLS certificate (the reissue endpoint, the scheduled
/// renewal and the provisioning at start) write <c>config/api-tls.pfx</c>, in one place.
/// </summary>
/// <remarks>
/// <para>
/// The order is: build the PKCS#12 file in memory, load it from those bytes, check that it is
/// usable (<see cref="Prepare"/>); only then write it to a temporary file in the same folder and
/// rename that over <c>api-tls.pfx</c>, which replaces the file in one step; then save the
/// password if it changed; then put the certificate in service. A failure at any step leaves
/// <c>api-tls.pfx</c>, the configuration and the certificate in service as they were: a failure
/// after the rename puts the earlier file back.
/// </para>
/// <para>
/// The paths used to differ. The reissue endpoint deleted the file and wrote the new one in
/// place, under a new password, before it had loaded it once, so a certificate that did not load
/// stayed on disk for the next start to fail on. The other two wrote a temporary file first, but
/// loaded the certificate from that file, and only the renewal checked the chain or kept more
/// than one backup.
/// </para>
/// <para>
/// The password is kept when the file in place opens with the configured one
/// (<see cref="PasswordFor"/>), as the scheduled renewal always kept it. The replacement is then
/// one rename of one file, and <c>config.yaml</c> is not written at all. <c>config.yaml</c>
/// itself is always rewritten in place and never renamed over, so that it keeps its owner, group
/// and mode (<see cref="ConfigYamlWriter"/>); when the password does have to be saved there and
/// the save fails, the earlier certificate file is put back.
/// </para>
/// </remarks>
public static class WebTlsCertificateFile
{
    /// <summary>The certificate file's path as <c>Https.CertificatePath</c> records it.</summary>
    public const string ConfiguredPath = "config/api-tls.pfx";

    /// <summary>How many earlier files are kept: <c>.bak</c>, <c>.bak.1</c> and <c>.bak.2</c>.</summary>
    internal const int BackupRetainCount = 3;

    // One replacement at a time in this process: a manual "Run Now" of the renewal, a cron tick
    // and a reissue from the console would otherwise share the temporary file.
    private static readonly SemaphoreSlim Gate = new(1, 1);

    /// <summary>The certificate file under <paramref name="baseDirectory"/> (the application directory in the product).</summary>
    public static string PathUnder(string baseDirectory) => Path.Combine(baseDirectory, "config", "api-tls.pfx");

    /// <summary>
    /// The password a replacement is written under: the configured one when the file in place is
    /// the configured file and opens with it, so that nothing but the certificate file changes;
    /// otherwise a new random one, which the caller then has to save.
    /// </summary>
    public static string PasswordFor(HttpsConfig https, string baseDirectory)
    {
        var pfxPath = PathUnder(baseDirectory);
        if (!string.IsNullOrEmpty(https.CertificatePassword) && IsConfiguredPath(https, baseDirectory) && File.Exists(pfxPath))
        {
            try
            {
                using var probe = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, https.CertificatePassword, X509KeyStorageFlags.EphemeralKeySet);
                return https.CertificatePassword;
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
            {
                // Not this password's file: a new password, below.
            }
        }
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    }

    /// <summary>Whether <c>Https.CertificatePath</c> names the file <see cref="PathUnder"/> returns.</summary>
    private static bool IsConfiguredPath(HttpsConfig https, string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(https.CertificatePath))
            return false;
        try
        {
            var configured = Path.GetFullPath(Path.Combine(baseDirectory, https.CertificatePath));
            return string.Equals(configured, Path.GetFullPath(PathUnder(baseDirectory)),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>
    /// The issuing CA's certificate and those above it, the issuer first and the root last, read
    /// from the database by following each certificate's issuer. Empty when
    /// <paramref name="issuerCertificateId"/> is null or not stored.
    /// </summary>
    public static async Task<IReadOnlyList<BcCertificate>> IssuerChainAsync(
        ModularCADbContext db, Guid? issuerCertificateId, CancellationToken cancellationToken = default)
    {
        var chain = new List<BcCertificate>();
        var seen = new HashSet<Guid>();
        var next = issuerCertificateId;
        while (next is Guid id && seen.Add(id) && chain.Count < 16)
        {
            var row = await db.Certificates.AsNoTracking()
                .Where(c => c.CertificateId == id)
                .Select(c => new { c.Pem, c.IssuerCertificateId })
                .FirstOrDefaultAsync(cancellationToken);
            if (row == null)
                break;
            chain.Add(CertificateUtil.ParseFromPem(row.Pem));
            next = row.IssuerCertificateId;
        }
        return chain;
    }

    /// <summary>
    /// Builds the PKCS#12 file for <paramref name="certificate"/> and <paramref name="privateKey"/>
    /// in memory (with every intermediate CA certificate above it, or, when a root issued it
    /// directly, that root's certificate; see <see cref="FileEntries"/>), loads it from those bytes
    /// and checks that what loaded is usable: it is the certificate that was issued, it has its
    /// private key, an RSA or ECDSA key signs something the certificate's public key verifies, and
    /// the certificate chains to its issuing CA (the check the scheduled renewal always made;
    /// by the platform's chain engine, or by <see cref="ManagedChainValidator"/> when a
    /// certificate of the chain is post-quantum), and that this server's TLS stack can present the
    /// certificate with the context <see cref="ServerContextFor"/> makes for it, which for a
    /// post-quantum key of the certificate's own presents it in a test handshake over loopback.
    /// Nothing is written.
    /// </summary>
    /// <param name="certificate">The certificate that was issued.</param>
    /// <param name="privateKey">Its private key.</param>
    /// <param name="issuers">The issuing CA's certificate and those above it (<see cref="IssuerChainAsync"/>); empty skips the chain check.</param>
    /// <param name="password">The password to protect the file with (<see cref="PasswordFor"/>).</param>
    /// <exception cref="WebTlsCertificateFileException">The file does not load, or what loads is not usable.</exception>
    public static WebTlsCertificateReplacement Prepare(
        BcCertificate certificate, AsymmetricKeyParameter privateKey, IReadOnlyList<BcCertificate> issuers, string password)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(issuers);

        byte[] pfx = Pkcs12Codec.Write("api-tls", privateKey, FileEntries(certificate, issuers), password);

        X509Certificate2 loaded;
        try
        {
            loaded = X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.MachineKeySet);
        }
        catch (CryptographicException ex)
        {
            throw new WebTlsCertificateFileException(
                $"The new certificate and its key do not load on this server ({ex.Message}), so nothing was written and the current certificate stays in use.", ex);
        }

        try
        {
            EnsureUsable(loaded, certificate, issuers);
            var known = issuers.Select(i => X509CertificateLoader.LoadCertificate(i.GetEncoded())).ToList();
            SslStreamCertificateContext? serverContext;
            string? cannotPresent;
            try
            {
                serverContext = ServerContextFor(loaded, known, out cannotPresent);
            }
            finally
            {
                known.ForEach(c => c.Dispose());
            }
            if (cannotPresent != null)
                throw new WebTlsCertificateFileException(cannotPresent + " Nothing was written and the current certificate stays in use.");
            return new WebTlsCertificateReplacement(pfx, password, loaded) { ServerContext = serverContext };
        }
        catch
        {
            loaded.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The context the HTTPS listener presents <paramref name="certificate"/> with, made once and
    /// offline with the intermediate CA certificates among <paramref name="issuers"/> (each one
    /// that is not self-issued), so that clients receive the certificate and its intermediates
    /// and never the root. Null, with no failure, for a classical certificate with no
    /// intermediate (a root issued it), which the listener presents as before.
    /// <para>
    /// How the platform sends what the context holds differs. Elsewhere than on Windows, the TLS
    /// stack sends the context's intermediates as they are, and the platform leaves out a root it
    /// finds at the top of the chain. On Windows, Schannel sends the chain it builds from the
    /// certificate stores and leaves out the root, so .NET adds an intermediate it cannot find
    /// there to the machine's intermediate CA store (the user's when that is not writable) when
    /// the context is made. The context keeps none of the objects in <paramref name="issuers"/>.
    /// </para>
    /// <para>
    /// Left with the certificate alone, <see cref="SslStream"/> asks the platform's chain engine
    /// about it on every connection, and lets the engine fetch the issuer the certificate names.
    /// An engine that does not know an algorithm of a post-quantum chain throws once it holds a
    /// certificate signed with it. Where making the context with the intermediates throws, or the
    /// test handshake below then fails, a classical certificate gets no context and is presented
    /// as before, and a certificate of a post-quantum chain gets a context made with no other
    /// certificate offered, so that it alone is sent and clients do not receive the chain. Where
    /// even that throws, this server cannot present the certificate at all: the context is null
    /// and <paramref name="failure"/> says so.
    /// </para>
    /// <para>
    /// A certificate whose own key is post-quantum (an ML-DSA console certificate) is presented
    /// once in a test handshake over loopback (<see cref="LoopbackHandshakeFailure"/>): making the
    /// context does not use the key, and a TLS stack that makes it may still be unable to sign a
    /// handshake with it, as on Windows, where every client is then refused. Where the test
    /// handshake fails with the certificate alone too, the context is null and
    /// <paramref name="failure"/> says so.
    /// </para>
    /// </summary>
    /// <param name="certificate">The certificate, with its private key.</param>
    /// <param name="issuers">The certificates above it that are known, the root included or not; they are read and not kept.</param>
    /// <param name="failure">Why the certificate cannot be presented here, as a sentence; null when it can.</param>
    public static SslStreamCertificateContext? ServerContextFor(X509Certificate2 certificate, IReadOnlyCollection<X509Certificate2> issuers, out string? failure)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(issuers);
        failure = null;
        var intermediates = issuers.Where(i => !IsSelfIssued(i.SubjectName.RawData, i.IssuerName.RawData)).ToArray();
        bool postQuantum;
        try
        {
            postQuantum = PlatformChainBuild.IsPostQuantumChain(certificate, issuers);
        }
        catch (CryptographicException ex)
        {
            failure = CannotProcess(ex);
            return null;
        }
        if (intermediates.Length == 0 && !postQuantum)
            return null;

        if (intermediates.Length > 0)
        {
            if (WithIntermediates(certificate, intermediates, out var withoutChain) is { } withChain)
                return withChain;
            if (!postQuantum)
            {
                Serilog.Log.Warning("Web TLS: the certificate {Subject} is presented without its intermediate CA certificates, so clients that do not hold them cannot build its chain ({Reason}).",
                    certificate.Subject, withoutChain);
                return null;
            }
            Serilog.Log.Warning("Web TLS: the certificate {Subject} of a post-quantum chain cannot be presented with its intermediate CA certificates ({Reason}); the certificate alone is tried instead, and clients then do not receive the chain.",
                certificate.Subject, withoutChain);
        }

        SslStreamCertificateContext context;
        try
        {
            context = SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true);
        }
        catch (CryptographicException ex)
        {
            failure = CannotProcess(ex);
            return null;
        }

        if (HasPostQuantumKey(certificate) && LoopbackHandshakeFailure(context) is { } handshake)
        {
            failure = $"The Web TLS certificate has a post-quantum key ({certificate.PublicKey.Oid.FriendlyName ?? certificate.PublicKey.Oid.Value}) "
                + $"and this server's TLS stack cannot present it: a test handshake over loopback failed ({handshake.Trim().TrimEnd('.')}).";
            return null;
        }
        return context;

        static string CannotProcess(CryptographicException ex)
            => $"The Web TLS certificate has a post-quantum key or is issued under a post-quantum CA, and this server's TLS stack cannot present it ({ex.Message.Trim().TrimEnd('.')}): "
                + "the operating system does not process an algorithm of its chain.";
    }

    /// <summary>
    /// The context of <see cref="ServerContextFor"/> made offline with <paramref name="intermediates"/>
    /// as the certificates to send after <paramref name="certificate"/>; null, with the reason in
    /// <paramref name="reason"/>, when the platform cannot make it, when a platform whose TLS stack
    /// sends the context's intermediates as they are has put a root among them, or when a
    /// post-quantum key of the certificate's own fails the test handshake with it.
    /// </summary>
    private static SslStreamCertificateContext? WithIntermediates(X509Certificate2 certificate, X509Certificate2[] intermediates, out string? reason)
    {
        SslStreamCertificateContext context;
        try
        {
            context = SslStreamCertificateContext.Create(certificate, new X509Certificate2Collection(intermediates), offline: true);
        }
        catch (CryptographicException ex)
        {
            reason = ex.Message.Trim().TrimEnd('.');
            return null;
        }
        // Schannel builds what it sends from the stores and leaves the root out, whatever this holds.
        if (!OperatingSystem.IsWindows() && context.IntermediateCertificates.Any(c => IsSelfIssued(c.SubjectName.RawData, c.IssuerName.RawData)))
        {
            reason = "the platform put a root certificate among the certificates it would send";
            return null;
        }
        if (HasPostQuantumKey(certificate) && LoopbackHandshakeFailure(context) is { } handshake)
        {
            reason = $"a test handshake over loopback failed: {handshake.Trim().TrimEnd('.')}";
            return null;
        }
        reason = null;
        return context;
    }

    /// <summary>Whether a certificate with these encoded subject and issuer names is self-issued (a root, by the names it carries).</summary>
    private static bool IsSelfIssued(ReadOnlySpan<byte> subject, ReadOnlySpan<byte> issuer) => subject.SequenceEqual(issuer);

    /// <summary>
    /// The certificates the PKCS#12 file holds: <paramref name="certificate"/>, then each of
    /// <paramref name="issuers"/> that is not self-issued (the intermediates the HTTPS listener
    /// sends with it, which <see cref="ServerContextForFile"/> reads back at start); when there is
    /// none, the issuing root's certificate, as the file always held.
    /// </summary>
    internal static BcCertificate[] FileEntries(BcCertificate certificate, IReadOnlyList<BcCertificate> issuers)
    {
        var intermediates = issuers.Where(i => !IsSelfIssued(i.SubjectDN.GetEncoded(), i.IssuerDN.GetEncoded())).ToList();
        if (intermediates.Count > 0)
            return [certificate, .. intermediates];
        return issuers.Count > 0 ? [certificate, issuers[0]] : [certificate];
    }

    /// <summary>
    /// Whether the key <paramref name="certificate"/> certifies is post-quantum: pure ML-DSA or
    /// SLH-DSA (<see cref="KeyAlgorithmPolicy.PostQuantumOids"/>) or Composite ML-DSA.
    /// </summary>
    internal static bool HasPostQuantumKey(X509Certificate2 certificate)
    {
        var oid = certificate.PublicKey.Oid.Value;
        return oid != null && (KeyAlgorithmPolicy.PostQuantumOids.Contains(oid)
            || ModularCA.Shared.Signing.Composite.CompositeMlDsaAlgorithm.FindByOid(oid) != null);
    }

    /// <summary>How long the test handshake of <see cref="LoopbackHandshakeFailure"/> may take before it counts as failed.</summary>
    internal static readonly TimeSpan LoopbackHandshakeTimeout = TimeSpan.FromSeconds(15);

    /// <summary>
    /// One TLS 1.3 handshake over loopback: this server's TLS stack (<see cref="SslStream"/>, as the
    /// HTTPS listener uses it) presents <paramref name="context"/>, and a BouncyCastle client that
    /// offers the ML-DSA signature schemes as well as the classical ones, and accepts any
    /// certificate, completes the handshake and reads one byte. The client is not the platform's,
    /// so what is tested is whether this server can present the certificate, not whether this
    /// host's own client would take it. Null when the handshake completed; otherwise what failed,
    /// as a phrase.
    /// </summary>
    /// <param name="context">The context to present.</param>
    internal static string? LoopbackHandshakeFailure(SslStreamCertificateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        try
        {
            listener.Start();
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            return $"no loopback port could be opened for it: {ex.Message}";
        }
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        using var cancel = new CancellationTokenSource(LoopbackHandshakeTimeout);

        var serving = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync(cancel.Token);
            await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = context }, cancel.Token);
            await tls.WriteAsync(new byte[] { 1 }, cancel.Token);
            await tls.FlushAsync(cancel.Token);
        }, cancel.Token);
        var calling = Task.Run(() =>
        {
            var timeout = (int)LoopbackHandshakeTimeout.TotalMilliseconds;
            using var tcp = new System.Net.Sockets.TcpClient { ReceiveTimeout = timeout, SendTimeout = timeout };
            tcp.Connect(System.Net.IPAddress.Loopback, port);
            var protocol = new Org.BouncyCastle.Tls.TlsClientProtocol(tcp.GetStream());
            protocol.Connect(new LoopbackProbeClient());
            if (protocol.Stream.ReadByte() != 1)
                throw new IOException("the server closed the connection after the handshake");
            protocol.Close();
        }, cancel.Token);

        try
        {
            if (!Task.WaitAll([serving, calling], LoopbackHandshakeTimeout + TimeSpan.FromSeconds(5)))
            {
                cancel.Cancel();
                return "it did not complete in time";
            }
            return null;
        }
        catch (AggregateException ex)
        {
            cancel.Cancel();
            // The server's reason first: the client's alert only echoes it.
            var reasons = new[] { serving, calling }
                .Where(t => t.IsFaulted)
                .Select(t => Innermost(t.Exception!).Message.Trim().TrimEnd('.'))
                .Where(m => m.Length > 0)
                .Distinct();
            var text = string.Join("; ", reasons);
            return text.Length > 0 ? text : Innermost(ex).Message;
        }
    }

    private static Exception Innermost(Exception exception)
    {
        var e = exception;
        while (e.InnerException != null)
            e = e.InnerException;
        return e;
    }

    /// <summary>
    /// The client of <see cref="LoopbackHandshakeFailure"/>: TLS 1.3, BouncyCastle's default
    /// signature schemes with ML-DSA-44, ML-DSA-65 and ML-DSA-87 added, and any server
    /// certificate accepted, since only whether the server can present it is tested.
    /// </summary>
    internal sealed class LoopbackProbeClient()
        : Org.BouncyCastle.Tls.DefaultTlsClient(new Org.BouncyCastle.Tls.Crypto.Impl.BC.BcTlsCrypto(new Org.BouncyCastle.Security.SecureRandom()))
    {
        /// <inheritdoc />
        protected override Org.BouncyCastle.Tls.ProtocolVersion[] GetSupportedVersions()
            => [Org.BouncyCastle.Tls.ProtocolVersion.TLSv13];

        /// <inheritdoc />
        protected override IList<Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms()
        {
            var schemes = new List<Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>
            {
                Org.BouncyCastle.Tls.SignatureAndHashAlgorithm.mldsa44,
                Org.BouncyCastle.Tls.SignatureAndHashAlgorithm.mldsa65,
                Org.BouncyCastle.Tls.SignatureAndHashAlgorithm.mldsa87,
            };
            schemes.AddRange(base.GetSupportedSignatureAlgorithms().Where(s => !schemes.Contains(s)));
            return schemes;
        }

        /// <inheritdoc />
        public override Org.BouncyCastle.Tls.TlsAuthentication GetAuthentication() => new AnyServerCertificate();

        private sealed class AnyServerCertificate : Org.BouncyCastle.Tls.TlsAuthentication
        {
            public void NotifyServerCertificate(Org.BouncyCastle.Tls.TlsServerCertificate serverCertificate) { }

            public Org.BouncyCastle.Tls.TlsCredentials? GetClientCredentials(Org.BouncyCastle.Tls.CertificateRequest certificateRequest) => null;
        }
    }

    /// <summary>
    /// <see cref="ServerContextFor"/> for a certificate loaded from a PKCS#12 file at start, with
    /// the other certificates of that file as its known issuers: for a file <see cref="Prepare"/>
    /// wrote, the same context the replacement was put in service with. A file that cannot be
    /// read for them gives the certificate alone.
    /// </summary>
    /// <param name="certificate">The certificate loaded from the file, with its private key.</param>
    /// <param name="pfxPath">The file it was loaded from.</param>
    /// <param name="password">The file's password.</param>
    /// <param name="failure">Why the certificate cannot be presented here, as a sentence; null when it can.</param>
    public static SslStreamCertificateContext? ServerContextForFile(X509Certificate2 certificate, string pfxPath, string? password, out string? failure)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var others = new List<X509Certificate2>();
        try
        {
            foreach (var entry in X509CertificateLoader.LoadPkcs12CollectionFromFile(pfxPath, password, X509KeyStorageFlags.EphemeralKeySet))
            {
                if (entry.RawData.AsSpan().SequenceEqual(certificate.RawData))
                    entry.Dispose();
                else
                    others.Add(entry);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // The certificate itself loaded; what else the file holds is not known.
        }
        try
        {
            return ServerContextFor(certificate, others, out failure);
        }
        finally
        {
            others.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// The checks <see cref="Prepare"/> makes of the certificate as it loaded: it is the one that
    /// was issued, its key is its own, and it chains to its issuing CA. A chain with a
    /// post-quantum certificate in it is checked by <see cref="ManagedChainValidator"/> against
    /// the topmost of <paramref name="issuers"/>, through the ones between; every other chain by
    /// the platform's engine, as before.
    /// </summary>
    /// <exception cref="WebTlsCertificateFileException">A check failed; the message says which.</exception>
    internal static void EnsureUsable(X509Certificate2 loaded, BcCertificate issued, IReadOnlyList<BcCertificate> issuers)
    {
        const string Unchanged = "Nothing was written and the current certificate stays in use.";
        if (!loaded.RawData.AsSpan().SequenceEqual(issued.GetEncoded()))
            throw new WebTlsCertificateFileException("The certificate that loads from the new file is not the one that was issued. " + Unchanged);
        if (!loaded.HasPrivateKey)
            throw new WebTlsCertificateFileException("The new certificate loads without its private key. " + Unchanged);

        try
        {
            var probe = RandomNumberGenerator.GetBytes(32);
            using var rsaPrivate = loaded.GetRSAPrivateKey();
            using var rsaPublic = loaded.GetRSAPublicKey();
            using var ecPrivate = loaded.GetECDsaPrivateKey();
            using var ecPublic = loaded.GetECDsaPublicKey();
            var verified = (rsaPrivate, ecPrivate) switch
            {
                (not null, _) => rsaPublic!.VerifyData(probe,
                    rsaPrivate.SignData(probe, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                (_, not null) => ecPublic!.VerifyData(probe, ecPrivate.SignData(probe, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256),
                // Another key type has no such accessor here; that it loaded with its key is what there is to check.
                _ => true,
            };
            if (!verified)
                throw new WebTlsCertificateFileException("The private key in the new file is not the key of the certificate in it. " + Unchanged);
        }
        catch (CryptographicException ex)
        {
            throw new WebTlsCertificateFileException($"The private key in the new file cannot be used ({ex.Message}). " + Unchanged, ex);
        }

        if (issuers.Count == 0)
            return;
        // The check the scheduled renewal made before it swapped: the certificate chains to its
        // issuing CA. The topmost stored certificate is the trust anchor and the ones between are
        // supplied, so a certificate issued by an intermediate CA is checked against its root.
        // A post-quantum chain is checked in managed code: the platform's engine may not know the
        // CA's algorithm, and then throws for a chain that is good.
        var held = issuers.Select(i => X509CertificateLoader.LoadCertificate(i.GetEncoded())).ToList();
        using var leaf = X509CertificateLoader.LoadCertificate(issued.GetEncoded());
        try
        {
            if (PlatformChainBuild.IsPostQuantumChain(leaf, held))
            {
                var managed = ManagedChainValidator.Validate(issued, issuers[^1], issuers.Take(issuers.Count - 1), DateTime.UtcNow);
                if (!managed.IsValid)
                    throw new WebTlsCertificateFileException($"The new certificate does not chain to its issuing CA ({managed.Reason}). " + Unchanged);
                return;
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(held[^1]);
            foreach (var intermediate in held.Take(held.Count - 1))
                chain.ChainPolicy.ExtraStore.Add(intermediate);
            if (!PlatformChainBuild.Build(chain, leaf))
            {
                var why = string.Join(", ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct());
                throw new WebTlsCertificateFileException($"The new certificate does not chain to its issuing CA ({why}). " + Unchanged);
            }
        }
        catch (CryptographicException ex)
        {
            throw new WebTlsCertificateFileException($"The new certificate's chain could not be checked ({ex.Message}). " + Unchanged, ex);
        }
        finally
        {
            foreach (var certificate in held)
                certificate.Dispose();
        }
    }

    /// <summary>
    /// Writes <paramref name="replacement"/> to <c>config/api-tls.pfx</c> under
    /// <paramref name="baseDirectory"/> and puts it in service. The file is written owner-only to
    /// a temporary file in the same folder and renamed over the certificate file, which replaces
    /// it in one step. When the password or the path differs from what <paramref name="https"/>
    /// holds, or <paramref name="alsoSet"/> has more to record, the configuration is changed in
    /// memory and saved with <paramref name="writeConfigFile"/>. Then the certificate is given to
    /// <paramref name="provider"/>, and the file that was replaced is kept as <c>.bak</c>, with
    /// the two before it.
    /// </summary>
    /// <param name="baseDirectory">The directory whose <c>config</c> folder holds the file.</param>
    /// <param name="replacement">A certificate <see cref="Prepare"/> has checked.</param>
    /// <param name="https">The HTTPS settings in memory.</param>
    /// <param name="alsoSet">Further changes to save with the password, or null.</param>
    /// <param name="writeConfigFile">Writes <c>config.yaml</c> from the configuration in memory. Null leaves the configuration alone, in memory and on disk, whatever the password.</param>
    /// <param name="configMustBeSaved">
    /// True: a save that fails undoes the replacement and throws. False: it is logged as a warning
    /// and the new certificate goes into service with its password held in memory only, so the
    /// next start issues the certificate again; for the provisioning at start, where the
    /// alternative is to leave the console on its temporary certificate.
    /// </param>
    /// <param name="configFilePath">The file <paramref name="writeConfigFile"/> writes, so that a save that failed part-way can be undone; null when not known.</param>
    /// <param name="provider">Where the HTTPS listener reads the certificate from.</param>
    /// <param name="logger">Receives the warnings.</param>
    /// <param name="cancellationToken">Stops the wait for another replacement in progress; a replacement that has started is finished.</param>
    /// <exception cref="WebTlsCertificateFileException">A file could not be written. The certificate file, the configuration and the certificate in service are as they were.</exception>
    public static async Task ReplaceAsync(
        string baseDirectory, WebTlsCertificateReplacement replacement, HttpsConfig https,
        Action<HttpsConfig>? alsoSet, Action? writeConfigFile, bool configMustBeSaved, string? configFilePath,
        ApiCertificateProvider provider, ILogger logger, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        var pfxPath = PathUnder(baseDirectory);
        var tempPath = pfxPath + ".new";

        await Gate.WaitAsync(cancellationToken);
        try
        {
            byte[]? previous;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(pfxPath)!);
                previous = File.Exists(pfxPath) ? File.ReadAllBytes(pfxPath) : null;
                // Owner-only from creation; the rename carries the temporary file's mode over. A
                // temporary file left by a start that crashed is replaced.
                FileSecurityUtil.CreateOwnerOnly(tempPath, replacement.Pfx, replaceExisting: true);
                File.Move(tempPath, pfxPath, overwrite: true);
                DurableFile.FlushDirectory(Path.GetDirectoryName(pfxPath)!);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                DeleteQuietly(tempPath, logger);
                throw new WebTlsCertificateFileException(
                    "The new certificate file could not be written, so the current file was left as it is and the current certificate stays in use.", ex);
            }

            var settingsBefore = HttpsSnapshot.Of(https);
            var saved = false;
            try
            {
                var save = writeConfigFile != null
                    && (alsoSet != null || https.CertificatePassword != replacement.Password || !IsConfiguredPath(https, baseDirectory));
                if (save)
                {
                    https.CertificatePassword = replacement.Password;
                    https.CertificatePath = ConfiguredPath;
                    alsoSet?.Invoke(https);
                    saved = SaveConfiguration(writeConfigFile!, configMustBeSaved, configFilePath, logger);
                }
                provider.SetCertificate(replacement.Certificate, replacement.ServerContext);
            }
            catch
            {
                settingsBefore.RestoreTo(https);
                PutBack(pfxPath, previous, logger);
                if (saved)
                {
                    // The configuration was saved before the failure: save it again as it was.
                    try { writeConfigFile!(); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        logger.LogError(ex, "Web TLS: config.yaml could not be put back as it was after the replacement failed; check the file by hand.");
                    }
                }
                throw;
            }

            KeepBackup(pfxPath, previous, logger);
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>
    /// Writes <c>config.yaml</c>. A failure is a warning when the save may fail; otherwise the
    /// file is put back as it was, in place, and the failure thrown, as a
    /// <see cref="WebTlsCertificateFileException"/> when it is a file that could not be written.
    /// </summary>
    /// <returns>Whether the file was written.</returns>
    private static bool SaveConfiguration(Action writeConfigFile, bool mustBeSaved, string? configFilePath, ILogger logger)
    {
        byte[]? before = null;
        try
        {
            if (mustBeSaved && configFilePath != null && File.Exists(configFilePath))
                before = File.ReadAllBytes(configFilePath);
            writeConfigFile();
            return true;
        }
        catch (Exception ex) when (!mustBeSaved)
        {
            logger.LogWarning(ex, "Failed to persist config.yaml after replacing the Web TLS certificate. "
                + "The configuration in memory is updated; the next start will issue the certificate again.");
            return false;
        }
        catch (Exception ex)
        {
            // config.yaml is rewritten in place, so a write that failed part-way may have left it short.
            if (before != null)
            {
                try
                {
                    if (!File.Exists(configFilePath) || !File.ReadAllBytes(configFilePath!).AsSpan().SequenceEqual(before))
                        File.WriteAllBytes(configFilePath!, before);
                }
                catch (Exception restoreEx) when (restoreEx is IOException or UnauthorizedAccessException)
                {
                    logger.LogError(restoreEx, "Web TLS: config.yaml could not be put back as it was after a save of it failed; check the file by hand.");
                }
            }
            if (ex is IOException or UnauthorizedAccessException)
                throw new WebTlsCertificateFileException(
                    "The new certificate file's password could not be saved to config.yaml, so the earlier certificate file was put back and the current certificate stays in use.", ex);
            throw;
        }
    }

    /// <summary>Puts the certificate file back as it was before the rename: its earlier bytes, or no file.</summary>
    private static void PutBack(string pfxPath, byte[]? previous, ILogger logger)
    {
        var rollbackPath = pfxPath + ".rollback";
        try
        {
            if (previous == null)
            {
                File.Delete(pfxPath);
                return;
            }
            FileSecurityUtil.CreateOwnerOnly(rollbackPath, previous, replaceExisting: true);
            File.Move(rollbackPath, pfxPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            DeleteQuietly(rollbackPath, logger);
            logger.LogError(ex, "Web TLS: the earlier certificate file could not be put back after the replacement failed. "
                + "The file on disk holds the new certificate and the server is serving the earlier one; recover by hand.");
        }
    }

    /// <summary>
    /// Keeps the file that was replaced as <c>.bak</c>, moving the earlier backups up one place and
    /// dropping the oldest. Best effort: the replacement is done, and a backup that cannot be
    /// written is a warning.
    /// </summary>
    private static void KeepBackup(string pfxPath, byte[]? previous, ILogger logger)
    {
        if (previous == null)
            return;
        var backupPath = pfxPath + ".bak";
        try
        {
            var oldest = $"{backupPath}.{BackupRetainCount - 1}";
            if (File.Exists(oldest))
                File.Delete(oldest);
            for (var slot = BackupRetainCount - 1; slot >= 1; slot--)
            {
                var from = slot == 1 ? backupPath : $"{backupPath}.{slot - 1}";
                if (File.Exists(from))
                    File.Move(from, $"{backupPath}.{slot}", overwrite: true);
            }
            FileSecurityUtil.CreateOwnerOnly(backupPath, previous, replaceExisting: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Web TLS: the replaced certificate file could not be kept as a backup.");
        }
    }

    private static void DeleteQuietly(string path, ILogger logger)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Web TLS: a temporary certificate file could not be removed.");
        }
    }

    /// <summary>The HTTPS settings a replacement may change, to put back when it fails.</summary>
    private sealed record HttpsSnapshot(
        string Mode, string CertificatePath, string CertificatePassword, string? PendingSubjectDn,
        List<string>? PendingSans, int? PendingValidityDays, string? PendingKeyAlgorithm, int? PendingKeySize)
    {
        public static HttpsSnapshot Of(HttpsConfig https) => new(
            https.Mode, https.CertificatePath, https.CertificatePassword, https.PendingSubjectDn,
            https.PendingSans, https.PendingValidityDays, https.PendingKeyAlgorithm, https.PendingKeySize);

        public void RestoreTo(HttpsConfig https)
        {
            https.Mode = Mode;
            https.CertificatePath = CertificatePath;
            https.CertificatePassword = CertificatePassword;
            https.PendingSubjectDn = PendingSubjectDn;
            https.PendingSans = PendingSans;
            https.PendingValidityDays = PendingValidityDays;
            https.PendingKeyAlgorithm = PendingKeyAlgorithm;
            https.PendingKeySize = PendingKeySize;
        }
    }
}
