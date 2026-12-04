using System.Reflection;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The start-time re-wrap of stored end-entity keys (<see cref="StoredKeyRewrap"/>) over the
/// real in-process signer: rows as 0.2.0 and earlier wrote them are moved and still export to
/// the key they held, a second pass changes nothing, a pass that stops is resumed, and a row
/// that cannot be moved is left, counted and reported without stopping the rest.
/// </summary>
public class StoredKeyRewrapTests
{
    private sealed class Lines : ILogger<StoredKeyRewrap>
    {
        public List<(LogLevel Level, string Text)> All { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => All.Add((logLevel, formatter(state, exception) + (exception == null ? string.Empty : " " + exception)));
    }

    /// <summary>A world, the signer over it, and what a pass logged and audited.</summary>
    private sealed class Bench
    {
        public SignerTestWorld World { get; } = SignerTestWorld.Create();
        public ISigningService Signer { get; set; }
        public RecordingAuditService Audit { get; } = new();
        public Lines Log { get; } = new();

        public Bench() => Signer = World.CreateInProcessSigner();

        public AsymmetricKeyParameter LeafKey => KeyCodec.PrivateKey(World["leaf"].PrivateKeyPkcs8);
        public string CaRsaSerial => CertificateUtil.FormatSerialNumber(World["ca-rsa"].Certificate.SerialNumber);
        public string CaEcSerial => CertificateUtil.FormatSerialNumber(World["ca-ec"].Certificate.SerialNumber);

        public async Task<StoredKeyRewrapReport> RunAsync(int batchSize = StoredKeyRewrap.DefaultBatchSize, ISigningService? signer = null, CancellationToken cancellationToken = default)
        {
            await using var db = World.OpenDb();
            return await new StoredKeyRewrap(db, signer ?? Signer, Audit, Log, batchSize).RunAsync(cancellationToken);
        }

        /// <summary>Another end-entity certificate row holding the leaf's key as an early version stored it, RSA-OAEP under <c>ca-rsa</c>.</summary>
        public Guid AddCertificate(bool sha1 = false, Action<CertificateEntity>? change = null)
        {
            var wrap = LegacyStoredKeyWrap.RsaOaep(World["ca-rsa"].PublicKey, LeafKey, sha1);
            var leaf = World["leaf"].Certificate;
            var row = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = Convert.ToHexString(Guid.NewGuid().ToByteArray()),
                SubjectDN = leaf.SubjectDN.ToString(), Issuer = leaf.IssuerDN.ToString(), IsCA = false,
                Pem = CertificateUtil.ConvertDerToPem(leaf.GetEncoded(), "CERTIFICATE"), RawCertificate = leaf.GetEncoded(),
                NotBefore = leaf.NotBefore, NotAfter = leaf.NotAfter,
                EncryptedAesForPrivateKey = wrap.WrappedKey, AesKeyEncryptionIv = wrap.Iv, EncryptedPrivateKey = wrap.Ciphertext,
                EncryptionCertSerialNumber = CaRsaSerial,
            };
            change?.Invoke(row);
            using var db = World.OpenDb();
            db.Certificates.Add(row);
            db.SaveChanges();
            return row.CertificateId;
        }

        public Guid AddRequest()
        {
            var wrap = LegacyStoredKeyWrap.RsaOaep(World["ca-rsa"].PublicKey, LeafKey);
            var row = new CertRequestEntity
            {
                CSR = "stored-request", Subject = "CN=stored.request.test", Status = "Pending",
                EncryptedAesForPrivateKey = wrap.WrappedKey, AesKeyEncryptionIv = wrap.Iv, EncryptedPrivateKey = wrap.Ciphertext,
                EncryptionCertSerialNumber = CaRsaSerial,
            };
            using var db = World.OpenDb();
            db.CertificateRequests.Add(row);
            db.SaveChanges();
            return row.Id;
        }

        public CertificateEntity Certificate(Guid id)
        {
            using var db = World.OpenDb();
            return db.Certificates.AsNoTracking().Single(c => c.CertificateId == id);
        }

        public CertRequestEntity Request(Guid id)
        {
            using var db = World.OpenDb();
            return db.CertificateRequests.AsNoTracking().Single(r => r.Id == id);
        }

        /// <summary>Every stored wrap in the database, by row, for comparing before and after.</summary>
        public Dictionary<Guid, (string Wrapped, string Iv, string Ciphertext, string? Marker)> Snapshot()
        {
            using var db = World.OpenDb();
            var rows = db.Certificates.AsNoTracking().Where(c => c.EncryptedAesForPrivateKey != null).ToList()
                .Select(c => (c.CertificateId, c.EncryptedAesForPrivateKey, c.AesKeyEncryptionIv, c.EncryptedPrivateKey, c.PrivateKeyWrap))
                .Concat(db.CertificateRequests.AsNoTracking().Where(r => r.EncryptedAesForPrivateKey != null).ToList()
                    .Select(r => (r.Id, r.EncryptedAesForPrivateKey, r.AesKeyEncryptionIv, r.EncryptedPrivateKey, r.PrivateKeyWrap)));
            return rows.ToDictionary(r => r.Item1, r => (Hex(r.Item2), Hex(r.Item3), Hex(r.Item4), r.Item5));
        }

        public int SignerAuditRows()
        {
            using var db = World.OpenDb();
            return db.SignerAudit.Count();
        }

        /// <summary>Whether the row's stored key opens, with the passphrase and the CA's public key alone, to the leaf's key.</summary>
        public bool OpensToTheLeafKey(byte[] wrapped, byte[] iv, byte[] ciphertext, string ca = "ca-rsa")
            => KeyCodec.PrivateKeyInfoOf(KeyEncryptionUtil.DecryptPrivateKey(wrapped, iv, ciphertext, World[ca].PublicKey, SignerTestWorld.KeyWrappingPassphrase))
                .GetDerEncoded().AsSpan().SequenceEqual(World["leaf"].PrivateKeyPkcs8);

        private static string Hex(byte[]? bytes) => bytes == null ? "" : Convert.ToHexString(bytes);
    }

    private static JsonElement Details(object? details) => JsonSerializer.SerializeToElement(details);

    [Fact]
    public async Task Old_rows_are_moved_and_export_to_the_same_key_and_a_second_pass_changes_nothing()
    {
        var bench = new Bench();
        var leaf = bench.World["leaf"].Ref.CertificateId;
        var sha1 = bench.AddCertificate(sha1: true);
        var request = bench.AddRequest();
        var ecWrap = KeyEncryptionUtil.EncryptPrivateKey(bench.World["ca-ec"].PublicKey, bench.LeafKey, SignerTestWorld.KeyWrappingPassphrase);
        var underEc = bench.AddCertificate(change: row =>
        {
            row.EncryptedAesForPrivateKey = ecWrap.aesKeyEncrypted;
            row.AesKeyEncryptionIv = ecWrap.iv;
            row.EncryptedPrivateKey = ecWrap.encryptedPrivateKey;
            row.EncryptionCertSerialNumber = bench.CaEcSerial;
        });

        var report = await bench.RunAsync();

        Assert.Equal(3, report.Rewrapped);
        Assert.Equal(1, report.Confirmed);
        Assert.Empty(report.Left);
        Assert.Equal(0, report.Awaiting);
        Assert.False(report.RunAgain);
        foreach (var id in new[] { leaf, sha1 })
        {
            var row = bench.Certificate(id);
            Assert.Equal(StoredKeyWrap.Passphrase, row.PrivateKeyWrap);
            Assert.True(bench.OpensToTheLeafKey(row.EncryptedAesForPrivateKey!, row.AesKeyEncryptionIv!, row.EncryptedPrivateKey!));
        }
        var requestRow = bench.Request(request);
        Assert.Equal(StoredKeyWrap.Passphrase, requestRow.PrivateKeyWrap);
        Assert.True(bench.OpensToTheLeafKey(requestRow.EncryptedAesForPrivateKey!, requestRow.AesKeyEncryptionIv!, requestRow.EncryptedPrivateKey!));
        Assert.Equal(StoredKeyWrap.Passphrase, bench.Certificate(underEc).PrivateKeyWrap);
        Assert.Equal(ecWrap.aesKeyEncrypted, bench.Certificate(underEc).EncryptedAesForPrivateKey);

        // The real export path, after the move, hands out the key the row held before it.
        var pkcs12 = await bench.Signer.ExportKeyAsync(bench.World["leaf"].Ref, new ExportWrap(ExportWrap.Pkcs12, "pw"),
            new SigningContext("export-test", SigningPurpose.Export, null, null));
        var store = new Org.BouncyCastle.Pkcs.Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(pkcs12), "pw".ToCharArray());
        var exported = store.GetKey(store.Aliases.Single(store.IsKeyEntry)).Key;
        Assert.Equal(bench.World["leaf"].PrivateKeyPkcs8, Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(exported).GetDerEncoded());

        var entry = Assert.Single(bench.Audit.Entries);
        Assert.Equal(AuditActionType.StoredKeyRewrapRun, entry.Action);
        var details = Details(entry.Details);
        Assert.Equal(3, details.GetProperty("Rewrapped").GetInt32());
        Assert.Equal(1, details.GetProperty("Confirmed").GetInt32());
        Assert.Equal(0, details.GetProperty("AwaitingCertificates").GetInt32());
        Assert.Equal(0, details.GetProperty("AwaitingRequests").GetInt32());
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Information
            && l.Text == "Stored keys: 3 moved off RSA-OAEP to the passphrase-derived wrap, 1 already on it and now marked, 0 left as they are.");
        Assert.Contains(bench.Log.All, l => l.Text == "Stored keys: every stored key is on the passphrase-derived wrap.");

        var afterFirst = bench.Snapshot();
        var signerRows = bench.SignerAuditRows();
        var again = await bench.RunAsync();

        Assert.Equal(0, again.Examined);
        Assert.Equal(0, again.Awaiting);
        Assert.Equal(afterFirst, bench.Snapshot());
        Assert.Equal(signerRows, bench.SignerAuditRows());
        Assert.Single(bench.Audit.Entries);
    }

    /// <summary>A signer that serves a number of re-wraps and then answers what the test says, for a pass that stops midway.</summary>
    public class StoppingSigner : DispatchProxy
    {
        private ISigningService _inner = null!;
        private int _left;
        private Func<Task<StoredKeyRewrapOutcome>> _then = null!;

        /// <summary>A signer over <paramref name="inner"/> that answers every re-wrap after the first <paramref name="serve"/> with <paramref name="then"/>.</summary>
        public static ISigningService Over(ISigningService inner, int serve, Func<Task<StoredKeyRewrapOutcome>> then)
        {
            var proxy = Create<ISigningService, StoppingSigner>();
            var self = (StoppingSigner)(object)proxy;
            (self._inner, self._left, self._then) = (inner, serve, then);
            return proxy;
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ISigningService.RewrapStoredKeyAsync) && _left-- <= 0
                ? _then()
                : targetMethod.Invoke(_inner, args);
    }

    [Fact]
    public async Task A_pass_that_is_interrupted_is_resumed_by_the_next()
    {
        var bench = new Bench();
        var ids = new List<Guid> { bench.World["leaf"].Ref.CertificateId };
        for (var i = 0; i < 5; i++)
            ids.Add(bench.AddCertificate());
        using var stop = new CancellationTokenSource();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => bench.RunAsync(batchSize: 2, cancellationToken: stop.Token, signer: StoppingSigner.Over(bench.Signer, serve: 3, () =>
            {
                stop.Cancel();
                return Task.FromCanceled<StoredKeyRewrapOutcome>(stop.Token);
            })));

        var moved = ids.Where(id => bench.Certificate(id).PrivateKeyWrap == StoredKeyWrap.Passphrase).ToList();
        Assert.Equal(3, moved.Count);
        foreach (var id in ids.Except(moved))
        {
            var row = bench.Certificate(id);
            Assert.Null(row.PrivateKeyWrap);
            Assert.Equal(256, row.EncryptedAesForPrivateKey!.Length);
        }

        var resumed = await bench.RunAsync(batchSize: 2);

        Assert.Equal(3, resumed.Rewrapped);
        Assert.Equal(0, resumed.Awaiting);
        Assert.All(ids, id =>
        {
            var row = bench.Certificate(id);
            Assert.Equal(StoredKeyWrap.Passphrase, row.PrivateKeyWrap);
            Assert.True(bench.OpensToTheLeafKey(row.EncryptedAesForPrivateKey!, row.AesKeyEncryptionIv!, row.EncryptedPrivateKey!));
        });
    }

    [Fact]
    public async Task A_signer_that_goes_away_stops_the_pass_which_is_to_be_run_again()
    {
        var bench = new Bench();
        for (var i = 0; i < 3; i++)
            bench.AddCertificate();

        var report = await bench.RunAsync(signer: StoppingSigner.Over(bench.Signer, serve: 2,
            () => Task.FromException<StoredKeyRewrapOutcome>(new SigningRefusedException(SigningRefusalReason.SignerUnavailable, "The signer is unreachable."))));

        Assert.Equal(2, report.Rewrapped);
        Assert.True(report.WaitingOnSigner);
        Assert.True(report.RunAgain);
        Assert.Equal(2, report.Awaiting);
        Assert.Empty(report.Left);
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text == "Stored keys: 2 stored key(s) await the re-wrap and the signer cannot be reached; the pass runs again when it answers.");

        Assert.Equal(2, (await bench.RunAsync()).Rewrapped);
    }

    [Fact]
    public async Task A_locked_signer_is_asked_for_nothing_and_the_pass_is_to_be_run_again()
    {
        var bench = new Bench();
        var locked = new InProcessSigningService(bench.World.Keystore, bench.World.Scopes, new DatabaseSignerAuditSink(bench.World.Scopes),
            bench.World.Persistence, NullLogger<InProcessSigningService>.Instance, unlocked: false, keyWrapping: SignerTestWorld.KeyWrapping);
        var before = bench.Snapshot();

        var report = await bench.RunAsync(signer: locked);

        Assert.True(report.WaitingOnSigner);
        Assert.Equal("the signer is locked", report.SignerState);
        Assert.Equal(0, report.Examined);
        Assert.Equal(1, report.Awaiting);
        Assert.Equal(1, report.AwaitingRsaWrapped);
        Assert.Equal(before, bench.Snapshot());
        Assert.Equal(0, bench.SignerAuditRows());
        Assert.Empty(bench.Audit.Entries);
    }

    /// <summary>
    /// A corrupt wrap, a ciphertext that does not authenticate, a row naming a CA the signer
    /// holds no key for, a row naming no CA, and a CA certificate's row that carries a wrap:
    /// each is left as it was, counted under its reason and reported, and the good row beside
    /// them is moved. Nothing of any wrap is in a log line or in the audit entry.
    /// </summary>
    [Fact]
    public async Task A_row_that_cannot_be_moved_is_left_counted_and_reported_and_the_rest_are_moved()
    {
        var bench = new Bench();
        var good = bench.World["leaf"].Ref.CertificateId;
        var corruptWrap = bench.AddCertificate(change: row => row.EncryptedAesForPrivateKey![40] ^= 0x10);
        var corruptKey = bench.AddCertificate(change: row => row.EncryptedPrivateKey![9] ^= 0x10);
        var noCaKey = bench.AddCertificate(change: row => row.EncryptionCertSerialNumber = "0FEE");
        var noSerial = bench.AddCertificate(change: row => row.EncryptionCertSerialNumber = null);
        var caRow = bench.World["ca-ec"].Ref.CertificateId;
        using (var db = bench.World.OpenDb())
        {
            var wrap = LegacyStoredKeyWrap.RsaOaep(bench.World["ca-rsa"].PublicKey, bench.LeafKey);
            var row = db.Certificates.Single(c => c.CertificateId == caRow);
            (row.EncryptedAesForPrivateKey, row.AesKeyEncryptionIv, row.EncryptedPrivateKey, row.EncryptionCertSerialNumber)
                = (wrap.WrappedKey, wrap.Iv, wrap.Ciphertext, bench.CaRsaSerial);
            db.SaveChanges();
        }
        var before = bench.Snapshot();

        var report = await bench.RunAsync();

        Assert.Equal(1, report.Rewrapped);
        Assert.Equal(StoredKeyWrap.Passphrase, bench.Certificate(good).PrivateKeyWrap);
        Assert.Equal(2, report.Left[nameof(SigningRefusalReason.IntegrityFailure)]);
        Assert.Equal(2, report.Left[nameof(SigningRefusalReason.UnknownKey)]);
        Assert.Equal(1, report.Left[nameof(SigningRefusalReason.PurposeNotPermitted)]);
        Assert.Equal(5, report.AwaitingCertificates);
        Assert.Equal(0, report.AwaitingRequests);
        // Three name ca-rsa by serial, whose key is RSA; one names no CA and one a CA the database does not hold.
        Assert.Equal(3, report.AwaitingRsaWrapped);
        Assert.Equal(2, report.AwaitingWrapNotKnown);
        Assert.False(report.RunAgain);
        Assert.Equal(5, report.Examples.Count);

        var after = bench.Snapshot();
        foreach (var id in new[] { corruptWrap, corruptKey, noCaKey, noSerial, caRow })
            Assert.Equal(before[id], after[id]);

        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Information
            && l.Text == "Stored keys: 1 moved off RSA-OAEP to the passphrase-derived wrap, 0 already on it and now marked, 5 left as they are.");
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text.StartsWith("Stored keys: 2 left as they are because the stored key is incomplete or does not open. The first: Certificate:", StringComparison.Ordinal));
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text.StartsWith("Stored keys: 2 left as they are because the CA that wrapped them is not one the signer holds a key for. The first: Certificate:", StringComparison.Ordinal));
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text.StartsWith("Stored keys: 1 left as they are because the row does not hold an end-entity key. The first: Certificate:", StringComparison.Ordinal));
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text == "Stored keys: 5 stored key(s) are not on the passphrase-derived wrap (5 on certificates, 0 on requests): "
                + "3 still wrapped with RSA-OAEP, which opens with the CA's private key alone, and 2 under a CA the database does not name.");

        var entry = Assert.Single(bench.Audit.Entries);
        var details = Details(entry.Details);
        Assert.Equal(1, details.GetProperty("Rewrapped").GetInt32());
        Assert.Equal(2, details.GetProperty("Left").GetProperty("IntegrityFailure").GetInt32());
        Assert.Equal(2, details.GetProperty("Left").GetProperty("UnknownKey").GetInt32());
        Assert.Equal(1, details.GetProperty("Left").GetProperty("PurposeNotPermitted").GetInt32());
        Assert.Equal(5, details.GetProperty("AwaitingCertificates").GetInt32());
        Assert.Equal(3, details.GetProperty("AwaitingRsaWrapped").GetInt32());
        Assert.Equal(2, details.GetProperty("AwaitingWrapNotKnown").GetInt32());

        // Nothing of a wrap, old or new, is logged or audited.
        var said = string.Join("\n", bench.Log.All.Select(l => l.Text)) + "\n" + details.GetRawText();
        foreach (var (wrapped, iv, ciphertext, _) in before.Values.Concat(after.Values))
        {
            foreach (var hex in new[] { wrapped, iv, ciphertext }.Where(h => h.Length > 0))
            {
                Assert.DoesNotContain(hex, said, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(Convert.ToBase64String(Convert.FromHexString(hex)), said, StringComparison.Ordinal);
            }
        }

        // The rows left are found again at the next pass, and are left again.
        var again = await bench.RunAsync();
        Assert.Equal(0, again.Rewrapped);
        Assert.Equal(5, again.Left.Values.Sum());
        Assert.Equal(after, bench.Snapshot());
    }

    /// <summary>A stand-in for a key on a PKCS#11 token: it signs and does nothing else.</summary>
    private sealed class TokenKey : ModularCA.Keystore.IPrivateKeyHandle
    {
        public bool CanExport => false;
        public byte[]? ExportPrivateKeyDer() => throw new NotSupportedException("A token key does not leave its token.");
        public byte[] Sign(byte[] data, string algorithm) => new byte[64];
    }

    /// <summary>
    /// An RSA CA whose key is on a PKCS#11 token: the token adapter has no decrypt, so its rows
    /// are not moved. They are reported as still wrapped with RSA-OAEP, with the reason.
    /// </summary>
    [Fact]
    public async Task A_stored_key_wrapped_under_a_ca_key_on_a_token_is_left_and_reported()
    {
        var bench = new Bench();
        var keystore = new TestKeystore((bench.World["ca-rsa"].Certificate, new TokenKey()));
        var onToken = new InProcessSigningService(keystore, bench.World.Scopes, new DatabaseSignerAuditSink(bench.World.Scopes),
            bench.World.Persistence, NullLogger<InProcessSigningService>.Instance, unlocked: true, backend: SignerHealth.Pkcs11Backend,
            keyWrapping: SignerTestWorld.KeyWrapping);
        var before = bench.Snapshot();

        var report = await bench.RunAsync(signer: onToken);

        Assert.Equal(0, report.Rewrapped);
        Assert.Equal(1, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.Contains("held on a token", Assert.Single(report.Examples).Detail);
        Assert.Equal(1, report.AwaitingRsaWrapped);
        Assert.Equal(before, bench.Snapshot());
    }

    [Fact]
    public async Task A_signer_with_no_key_wrapping_passphrase_moves_nothing()
    {
        var bench = new Bench();
        var withoutPassphrase = new InProcessSigningService(bench.World.Keystore, bench.World.Scopes, new DatabaseSignerAuditSink(bench.World.Scopes),
            bench.World.Persistence, NullLogger<InProcessSigningService>.Instance, unlocked: true);
        var before = bench.Snapshot();

        var report = await bench.RunAsync(signer: withoutPassphrase);

        Assert.Equal(1, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.Contains("no key-wrapping passphrase", Assert.Single(report.Examples).Detail);
        Assert.Equal(before, bench.Snapshot());
    }

    /// <summary>A signer from before the re-wrap, as the node sees one: the call is answered as the default interface member answers it.</summary>
    public class SignerBeforeTheRewrap : DispatchProxy
    {
        private ISigningService _inner = null!;
        public int Asked;

        /// <summary>An older signer over <paramref name="inner"/>.</summary>
        public static (ISigningService Signer, SignerBeforeTheRewrap Proxy) Over(ISigningService inner)
        {
            var proxy = Create<ISigningService, SignerBeforeTheRewrap>();
            var self = (SignerBeforeTheRewrap)(object)proxy;
            self._inner = inner;
            return (proxy, self);
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ISigningService.RewrapStoredKeyAsync))
                return targetMethod.Invoke(_inner, args);
            Asked++;
            return Task.FromException<StoredKeyRewrapOutcome>(new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The signer predates the re-wrap of stored keys. Upgrade the signer; the keys stay as they are until then."));
        }
    }

    [Fact]
    public async Task A_signer_that_predates_the_rewrap_is_asked_for_one_batch_and_no_more()
    {
        var bench = new Bench();
        for (var i = 0; i < 6; i++)
            bench.AddCertificate();
        bench.AddRequest();
        var before = bench.Snapshot();
        var (older, proxy) = SignerBeforeTheRewrap.Over(bench.Signer);

        var report = await bench.RunAsync(batchSize: 3, signer: older);

        Assert.True(report.StoppedEarly);
        Assert.Equal(3, proxy.Asked);
        Assert.Equal(3, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.Equal(7, report.AwaitingCertificates);
        Assert.Equal(1, report.AwaitingRequests);
        Assert.Equal(8, report.AwaitingRsaWrapped);
        Assert.False(report.RunAgain);
        Assert.Equal(before, bench.Snapshot());
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text == "Stored keys: the signer answered \"unsupported\" for every key of a batch of 3, so the rest were not offered to it in this pass.");
    }

    [Fact]
    public async Task An_install_with_no_stored_key_awaiting_is_asked_nothing()
    {
        var bench = new Bench();
        await bench.RunAsync();
        var (older, proxy) = SignerBeforeTheRewrap.Over(bench.Signer);
        var audited = bench.Audit.Entries.Count;
        bench.Log.All.Clear();

        var report = await bench.RunAsync(signer: older);

        Assert.Equal(StoredKeyRewrapReport.Nothing, report);
        Assert.Equal(0, proxy.Asked);
        Assert.Equal(audited, bench.Audit.Entries.Count);
        Assert.Equal("Stored keys: none awaits a re-wrap.", Assert.Single(bench.Log.All).Text);
    }

    /// <summary>
    /// The readiness answer says how many stored keys are not yet on the passphrase-derived wrap,
    /// on certificates and on requests, and is no less healthy for any.
    /// </summary>
    [Fact]
    public async Task The_readiness_answer_counts_the_stored_keys_awaiting_the_rewrap()
    {
        var bench = new Bench();
        bench.AddRequest();

        async Task<(Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus Status, JsonElement StoredKeys)> ReadinessAsync()
        {
            await using var db = bench.World.OpenDb();
            var check = (Microsoft.Extensions.Diagnostics.HealthChecks.IHealthCheck)Activator.CreateInstance(
                ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.ModularCAHealthCheck"),
                db, bench.World.Keystore, bench.Signer, new ApiCertificateProvider(), new ModularCA.Shared.Models.Config.SystemConfig(), null, null, null, null)!;
            var result = await check.CheckHealthAsync(new Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckContext());
            return (result.Status, JsonSerializer.SerializeToElement(result.Data["storedKeys"]));
        }

        var (statusBefore, before) = await ReadinessAsync();
        Assert.Equal(2, before.GetProperty("awaitingRewrap").GetInt32());
        Assert.Equal(1, before.GetProperty("onCertificates").GetInt32());
        Assert.Equal(1, before.GetProperty("onRequests").GetInt32());

        await bench.RunAsync();

        var (statusAfter, after) = await ReadinessAsync();
        Assert.Equal(0, after.GetProperty("awaitingRewrap").GetInt32());
        Assert.Equal(statusBefore, statusAfter);
    }

    /// <summary>
    /// A stored key carried from its request to its certificate at issuance takes its wrap marker
    /// with it: the certificate store writes what the model carries.
    /// </summary>
    [Fact]
    public async Task The_certificate_store_writes_the_wrap_marker_the_model_carries()
    {
        var bench = new Bench();
        var leaf = bench.World["leaf"].Certificate;
        await using var db = bench.World.OpenDb();
        var store = new CertificateStore(db);
        var wrap = KeyEncryptionUtil.EncryptPrivateKey(bench.World["ca-rsa"].PublicKey, bench.LeafKey, SignerTestWorld.KeyWrappingPassphrase);

        await store.SaveCertificateAsync(leaf.GetEncoded(), new ModularCA.Shared.Models.CertificateInfoModel
        {
            SerialNumber = "0A0B0C", SubjectDN = "CN=carried.example.test", Issuer = leaf.IssuerDN.ToString(), Pem = "",
            NotBefore = leaf.NotBefore, NotAfter = leaf.NotAfter,
            Iv = wrap.iv, EncryptedAesKey = wrap.aesKeyEncrypted, EncryptedPrivateKey = wrap.encryptedPrivateKey,
            PrivateKeyWrap = StoredKeyWrap.Passphrase, EncryptionCertSerialNumber = bench.CaRsaSerial,
        });

        var row = db.Certificates.AsNoTracking().Single(c => c.SerialNumber == "0A0B0C");
        Assert.Equal(StoredKeyWrap.Passphrase, row.PrivateKeyWrap);
        Assert.Empty(StoredKeyRewrap.Awaiting(db.Certificates.AsNoTracking().Where(c => c.SerialNumber == "0A0B0C")));
    }

    /// <summary>
    /// Issuance carries a request's stored key to the certificate row as it is. The marker goes
    /// with the wrap: a request already moved issues a certificate row that is not awaited, and
    /// one not yet moved issues a row the next pass finds.
    /// </summary>
    [Theory]
    [InlineData(StoredKeyWrap.Passphrase)]
    [InlineData(null)]
    public async Task Issuance_carries_the_wrap_marker_of_a_request_to_its_certificate(string? marker)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("Stored Key Root", null, null);
        await w.IssueLeafAsync(ca, "CN=leaf", ["DNS:host.acme.test"]);
        var original = w.Db.CertificateRequests.AsNoTracking().Single(r => r.CertProfileId == w.LeafProfileId);
        var request = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = original.CSR, Subject = original.Subject, SubjectAlternativeNames = original.SubjectAlternativeNames,
            Status = "Approved", KeyAlgorithm = original.KeyAlgorithm, KeySize = original.KeySize, SignatureAlgorithm = original.SignatureAlgorithm,
            CertProfileId = original.CertProfileId, SigningProfileId = original.SigningProfileId, RenewalOfCertificateId = original.IssuedCertificateId,
            EncryptedPrivateKey = [1, 2, 3], AesKeyEncryptionIv = [4, 5, 6], EncryptedAesForPrivateKey = [7, 8, 9],
            EncryptionCertSerialNumber = "01", PrivateKeyWrap = marker,
        };
        w.Db.CertificateRequests.Add(request);
        await w.Db.SaveChangesAsync();

        await w.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));

        var issuedId = w.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == request.Id).IssuedCertificateId!.Value;
        var certificate = w.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == issuedId);
        Assert.Equal(new byte[] { 7, 8, 9 }, certificate.EncryptedAesForPrivateKey);
        Assert.Equal(new byte[] { 1, 2, 3 }, certificate.EncryptedPrivateKey);
        Assert.Equal("01", certificate.EncryptionCertSerialNumber);
        Assert.Equal(marker, certificate.PrivateKeyWrap);
        Assert.Equal(marker == null, StoredKeyRewrap.Awaiting(w.Db.Certificates.AsNoTracking()).Any(c => c.CertificateId == issuedId));
    }
}
