using System.Security;
using System.Security.Cryptography;
using System.Text;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.KeystoreFormat;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// Covers <see cref="KeystoreService.LoadVerifiedPinnedSpki"/>, the authenticated way to read a
/// keystore's pinned signer SPKI.
/// <para>
/// The pin says which CA is allowed to have signed a keystore file. Verifying a file signature
/// against a pin that nobody authenticated only proves the file agrees with the database — which
/// is worth nothing when the database is what an attacker can write to. That is why the pin
/// carries its own MAC, keyed by the secondary passphrase, which lives outside the database.
/// </para>
/// <para>
/// Every bootstrap from 0.1.0 on writes the pin and its MAC, so a row without either is refused
/// and the refusal names the backfill. A MAC that does not match is told apart: a secondary
/// passphrase that does not open the row either is a wrong passphrase, not tampering.
/// </para>
/// </summary>
public class PinnedSpkiMacTests
{
    private const string Keystore = "ca-certs.keystore";
    private const string Secondary = "secondary-passphrase-for-test";

    /// <summary>Arbitrary but well-formed SPKI SHA-256 hex.</summary>
    private const string Spki = "9f2c4a1b8e7d6350f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708";

    /// <summary>
    /// A row whose wrapped main passphrase opens under <see cref="Secondary"/>, at the lowest
    /// scrypt cost the loader accepts.
    /// </summary>
    private static KeystoreEntryEntity Row(string? spki, byte[]? mac)
    {
        var wrap = new KeystoreFile { ScryptSalt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)), ScryptN = 1 << 14, ScryptR = 8, ScryptP = 1 };
        var kek = ScryptKeyDeriver.DeriveFileKey(KeystorePasswordWrapping.WrapDomainTag, Secondary, wrap);
        var (nonce, ciphertext, tag) = AesGcmEncryptor.Encrypt(Encoding.UTF8.GetBytes("main-passphrase-for-test"), kek);
        return new KeystoreEntryEntity
        {
            Name = Keystore,
            Passblob = nonce.Concat(ciphertext).Concat(tag).ToArray(),
            Salt = wrap.ScryptSalt,
            ScryptN = wrap.ScryptN,
            ScryptR = wrap.ScryptR,
            ScryptP = wrap.ScryptP,
            CreatedAt = DateTime.UtcNow,
            Enabled = true,
            SigningCaSpkiSha256 = spki,
            SigningCaSpkiSha256Mac = mac,
        };
    }

    [Fact]
    public void Returns_the_pin_when_the_mac_matches()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Keystores.Add(Row(Spki, KeystoreService.ComputeLegacySpkiPinMac(Spki, Secondary)));
        db.SaveChanges();

        var pinned = KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary);

        Assert.Equal(Spki, pinned);
    }

    [Fact]
    public void Returns_the_pin_when_a_version_2_mac_matches_and_refuses_it_under_another_name()
    {
        using var db = InMemoryDbContextFactory.Create();
        var row = Row(Spki, mac: null);
        row.EntryCount = 3;
        row.SigningCaSpkiSha256Mac = KeystoreService.ComputeKeystoreRowMac(row, Secondary);
        db.Keystores.Add(row);
        db.SaveChanges();
        Assert.Equal(Spki, KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary));

        // The same row under the name of a keystore that shares the secondary.
        row.Name = "journal.keystore";
        db.SaveChanges();
        var ex = Assert.Throws<SecurityException>(() => KeystoreService.LoadVerifiedPinnedSpki(db, "journal.keystore", Secondary));
        Assert.Contains("MAC mismatch", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Throws_when_the_pin_was_swapped_under_a_stale_mac()
    {
        // The attack this exists to stop: write access to the app DB, no access to the secondary
        // passphrase. The attacker repoints the pin at their own CA but cannot recompute the MAC.
        const string attackerSpki = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

        using var db = InMemoryDbContextFactory.Create();
        db.Keystores.Add(Row(attackerSpki, KeystoreService.ComputeLegacySpkiPinMac(Spki, Secondary)));
        db.SaveChanges();

        var ex = Assert.Throws<SecurityException>(
            () => KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary));
        Assert.Contains("MAC mismatch", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_wrong_secondary_passphrase_is_a_decrypt_failure_and_not_tampering()
    {
        // The MAC does not match, and the wrong passphrase does not open the row's wrapped main
        // passphrase either: that is a wrong passphrase, reported as one, never as a swapped pin.
        using var db = InMemoryDbContextFactory.Create();
        db.Keystores.Add(Row(Spki, KeystoreService.ComputeLegacySpkiPinMac(Spki, Secondary)));
        db.SaveChanges();

        var ex = Assert.ThrowsAny<CryptographicException>(
            () => KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, "a-different-secondary"));
        Assert.Contains("does not open its Keystores row", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("a-different-secondary", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_row_with_a_pin_and_no_mac_is_refused_and_the_message_names_the_backfill()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Keystores.Add(Row(Spki, mac: null));
        db.SaveChanges();

        var ex = Assert.Throws<SecurityException>(() => KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary));
        Assert.Contains(KeystoreService.BackfillCommand, ex.Message, StringComparison.Ordinal);
        Assert.Contains("SPKI pin MAC", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_row_with_no_pin_is_refused_and_the_message_names_the_backfill()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Keystores.Add(Row(spki: null, mac: null));
        db.SaveChanges();

        var ex = Assert.Throws<SecurityException>(() => KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary));
        Assert.Contains(KeystoreService.BackfillCommand, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_keystore_with_no_row_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();

        var ex = Assert.Throws<SecurityException>(() => KeystoreService.LoadVerifiedPinnedSpki(db, "never-seen.keystore", Secondary));
        Assert.Contains("no Keystores row", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_database_that_cannot_be_read_fails_as_itself_and_not_as_a_missing_pin()
    {
        var db = InMemoryDbContextFactory.Create();
        db.Dispose();

        Assert.Throws<ObjectDisposedException>(() => KeystoreService.LoadVerifiedPinnedSpki(db, Keystore, Secondary));
        Assert.Throws<ObjectDisposedException>(() => KeystoreService.GetPinnedSignerSpki(db, Keystore));
    }

    [Fact]
    public void Mac_is_bound_to_both_the_pin_and_the_passphrase()
    {
        // Guards the derivation itself: a MAC that ignored either input would let one of the two
        // tampering routes above through, and neither test above would catch it on its own.
        var baseline = KeystoreService.ComputeLegacySpkiPinMac(Spki, Secondary);

        Assert.NotEqual(baseline, KeystoreService.ComputeLegacySpkiPinMac(Spki, "other-secondary"));
        Assert.NotEqual(
            baseline,
            KeystoreService.ComputeLegacySpkiPinMac("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", Secondary));
        Assert.Equal(baseline, KeystoreService.ComputeLegacySpkiPinMac(Spki, Secondary));
    }
}
