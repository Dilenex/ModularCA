using ModularCA.Shared.Utils;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using System.Security.Cryptography;
using System.Text;

namespace ModularCA.Core.Services;

/// <summary>
/// Manages one-time-use enrollment tokens for authenticating certificate enrollment requests.
/// </summary>
public interface IEnrollmentTokenService
{
    /// <summary>
    /// Stores <paramref name="row"/> as a new enrollment token under the hash of a fresh token
    /// value, and returns that value: the only time it exists outside the caller's request. The
    /// row's <c>Token</c> and <c>CreatedAt</c> are set here, and it is marked
    /// <see cref="EnrollmentTokenEntity.NamedTarget"/>; every other field is the caller's, and
    /// <c>row.Id</c> names the token afterwards. A token the public enrollment page accepts
    /// (protocol QR or none) must name its CA and its signing, certificate and request profiles,
    /// or <see cref="ArgumentException"/> is thrown: no token made now takes the earlier
    /// resolution.
    /// </summary>
    Task<string> IssueTokenAsync(EnrollmentTokenEntity row);
    /// <summary>
    /// Validates a presented enrollment token for an enrollment at <paramref name="ca"/>, the CA
    /// that will issue, and consumes one use when every check passes, including the token's
    /// scope (<see cref="EnrollmentTokenService.ScopeRefusal"/>).
    /// </summary>
    /// <param name="ca">The CA the enrollment addresses: its id and its space.</param>
    /// <param name="sans">
    /// SAN entries in <c>CertificateUtil.ParseCsr</c>'s <c>TYPE:value</c> form. Optional so
    /// callers that have not parsed them yet keep compiling; when supplied, the token's
    /// SANRestriction is enforced against them.
    /// </param>
    Task<(bool IsValid, string? Error)> ValidateAndConsumeAsync(string token, string? subject, string? protocol,
        CertificateAuthorityEntity ca, IEnumerable<string>? sans = null);
    /// <summary>
    /// Retrieves a valid (non-revoked, non-expired, uses remaining) enrollment token by its token string.
    /// Returns null if the token is invalid or exhausted. A token made before 0.4.7 that names no CA
    /// (<see cref="CaLessEnrollmentTokens"/>) counts as expired.
    /// </summary>
    Task<EnrollmentTokenEntity?> GetByTokenAsync(string token);
    /// <summary>Revokes the token or credential <paramref name="id"/>, recording when; false when there is none.</summary>
    Task<bool> RevokeTokenAsync(Guid id);
    /// <summary>
    /// Retrieves a token by ID for per-call space enforcement in the
    /// admin revoke path. Returns null when the id does not exist.
    /// </summary>
    Task<EnrollmentTokenEntity?> GetByIdAsync(Guid id);

    /// <summary>
    /// Provisions a CMP PBMAC shared secret bound to the given
    /// <paramref name="referenceValue"/> (CMP <c>senderKID</c>). Returns the plaintext
    /// secret exactly once — the caller must hand it to the CMP client out of band.
    /// The secret hash is stored in <see cref="EnrollmentTokenEntity.CmpSecretHashBase64"/>
    /// and never returned again. Throws <c>ResourceConflictException</c>
    /// (<c>MCA-RES-025</c>) while a usable credential of the same CA has the same reference
    /// value (of any CA, for a credential bound to none); an expired, used-up or revoked one does
    /// not stand in the way, and neither does one of another CA.
    /// </summary>
    Task<(EnrollmentTokenEntity Entity, string PlaintextSecret)> GenerateCmpSharedSecretAsync(
        Guid userId, string referenceValue, TimeSpan expiresIn, int maxUses,
        Guid? certificateAuthorityId, Guid? spaceId, string? name = null);

    /// <summary>
    /// Looks up and atomically consumes a usable CMP PBMAC credential of
    /// <paramref name="referenceValue"/> (<see cref="EnrollmentTokenService.UsableCmpCredential"/>)
    /// whose stored hash the caller's shared secret matches, trying each usable one. Returns the
    /// owning token entity on success (for audit attribution) or null on failure.
    /// </summary>
    Task<EnrollmentTokenEntity?> ValidateAndConsumeCmpSecretAsync(string referenceValue, byte[] sharedSecret);
}

/// <summary>
/// Database-backed implementation for generating, validating, and revoking enrollment tokens.
/// </summary>
public class EnrollmentTokenService : IEnrollmentTokenService
{
    /// <summary>The caller the signer's audit records for the secrets this service wraps.</summary>
    public const string SignerCaller = "enrollment-token-service";

    /// <summary>
    /// The protocol the public enrollment page (the QR code and its link) presents a token
    /// under: what <c>PublicEnrollmentController</c> passes to <see cref="ValidateAndConsumeAsync"/>.
    /// </summary>
    public const string QrProtocol = "QR";

    /// <summary>
    /// The protocol a SCEP challenge password is presented under: what
    /// <c>EnrollmentAuthorizationService</c> passes to <see cref="ValidateAndConsumeAsync"/>.
    /// </summary>
    public const string ScepProtocol = "SCEP";

    /// <summary>
    /// Every protocol something presents a bearer enrollment token under, and so every protocol
    /// a new token may be restricted to. The two consumers above name themselves by these
    /// constants; a protocol that is not here has no reader, and a token restricted to it could
    /// never be redeemed. EST is not here: it authenticates with a client certificate or HTTP
    /// Basic. CMP is not here either: its credential is a shared secret with its own endpoint
    /// and its own lookup (<see cref="ValidateAndConsumeCmpSecretAsync"/>).
    /// </summary>
    public static IReadOnlyList<string> ConsumedProtocols { get; } = [QrProtocol, ScepProtocol];

    /// <summary>
    /// Whether a new token may carry <paramref name="requested"/> as its protocol restriction,
    /// and what is stored for it. Null, empty or white space is no restriction (the token is
    /// accepted by every consumer) and is stored as null. A name in
    /// <see cref="ConsumedProtocols"/>, compared without case as <see cref="ProtocolAccepts"/>
    /// compares it, is stored in the spelling used there. Anything else is refused.
    /// </summary>
    /// <param name="requested">The protocol the request names.</param>
    /// <param name="stored">The value to store when the method returns true.</param>
    public static bool TryNormalizeProtocol(string? requested, out string? stored)
    {
        stored = null;
        if (string.IsNullOrWhiteSpace(requested))
            return true;
        var name = requested.Trim();
        stored = ConsumedProtocols.FirstOrDefault(p => string.Equals(p, name, StringComparison.OrdinalIgnoreCase));
        return stored != null;
    }

    /// <summary>
    /// Whether a token whose stored restriction is <paramref name="tokenProtocol"/> is accepted
    /// when presented under <paramref name="presentedAs"/>: a token with no restriction (null,
    /// empty or white space) is accepted under any protocol; otherwise the names must be equal,
    /// compared without case.
    /// </summary>
    public static bool ProtocolAccepts(string? tokenProtocol, string? presentedAs)
        => string.IsNullOrWhiteSpace(tokenProtocol)
            || string.Equals(tokenProtocol, presentedAs, StringComparison.OrdinalIgnoreCase);

    private readonly ModularCADbContext _db;
    private readonly ISigningService? _signer;

    /// <summary>
    /// Creates the service.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="signer">
    /// The signer that wraps a CMP shared secret so the node does not hold the key protecting it.
    /// Optional only so the paths that have nothing to do with CMP can be constructed without
    /// one; <see cref="GenerateCmpSharedSecretAsync"/> refuses outright when it is absent rather
    /// than falling back to storing the secret in the clear.
    /// </param>
    public EnrollmentTokenService(ModularCADbContext db, ISigningService? signer = null)
    {
        _db = db;
        _signer = signer;
    }

    /// <summary>
    /// Hashes an enrollment token for storage and for lookup. SHA-256, uppercase hex — the same
    /// scheme <c>JwtTokenService.HashRefreshToken</c> uses for refresh tokens, deliberately, so
    /// there is one way to treat a bearer credential in this product rather than two.
    /// <para>
    /// A fast digest is the right primitive here and a slow password hash is not: lookup is by
    /// exact value against the unique index on <c>EnrollmentTokens.Token</c>, which a per-row
    /// salt would make impossible, and the input is 32 bytes from
    /// <see cref="RandomNumberGenerator"/>, so there is no guessable space for a work factor to
    /// defend.
    /// </para>
    /// </summary>
    /// <param name="plaintextToken">The token as issued to the operator.</param>
    /// <returns>The hex digest stored in <see cref="EnrollmentTokenEntity.Token"/>.</returns>
    public static string HashEnrollmentToken(string plaintextToken)
    {
        if (plaintextToken == null) return string.Empty;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(plaintextToken)));
    }

    /// <inheritdoc />
    public async Task<string> IssueTokenAsync(EnrollmentTokenEntity row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (ProtocolAccepts(row.Protocol, QrProtocol)
            && (row.CertificateAuthorityId == null || row.SigningProfileId == null || row.CertProfileId == null || row.RequestProfileId == null))
            throw new ArgumentException("A token the public enrollment page accepts names its CA and its signing, certificate and request profiles.", nameof(row));
        row.NamedTarget = true;
        var tokenValue = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

        row.Token = HashEnrollmentToken(tokenValue); // DB stores hash
        row.CreatedAt = DateTime.UtcNow;
        _db.EnrollmentTokens.Add(row);
        await _db.SaveChangesAsync();
        return tokenValue;
    }

    /// <inheritdoc />
    public async Task<EnrollmentTokenEntity?> GetByIdAsync(Guid id)
    {
        return await _db.EnrollmentTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Id == id);
    }

    /// <summary>
    /// Retrieves a valid enrollment token entity by its plaintext token string without consuming
    /// a use. The lookup is by hash: the stored column holds no value a caller could present. A
    /// token made before 0.4.7 that names no CA (<see cref="CaLessEnrollmentTokens"/>) is expired
    /// and is not returned.
    /// </summary>
    public async Task<EnrollmentTokenEntity?> GetByTokenAsync(string token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        var hashed = HashEnrollmentToken(token);

        var entity = await _db.EnrollmentTokens
            .FirstOrDefaultAsync(t => t.Token == hashed && !t.IsRevoked);

        if (entity == null) return null;
        if (entity.ExpiresAt < DateTime.UtcNow) return null;
        if (entity.MaxUses > 0 && entity.UsesRemaining <= 0) return null;
        if (CaLessEnrollmentTokens.Is(entity)) return null;

        return entity;
    }

    /// <summary>
    /// Validates a presented plaintext enrollment token against the stored hash and, if every
    /// restriction holds, consumes one use of it. The token must be scoped to <paramref name="ca"/>,
    /// the CA that will issue (<see cref="ScopeRefusal"/>). A token made before 0.4.7 that names no
    /// CA (<see cref="CaLessEnrollmentTokens"/>) is refused with the words of an expired token.
    /// </summary>
    public async Task<(bool IsValid, string? Error)> ValidateAndConsumeAsync(string token, string? subject, string? protocol,
        CertificateAuthorityEntity ca, IEnumerable<string>? sans = null)
    {
        ArgumentNullException.ThrowIfNull(ca);
        if (string.IsNullOrEmpty(token))
            return (false, "Invalid enrollment token");
        var hashed = HashEnrollmentToken(token);

        var entity = await _db.EnrollmentTokens
            .FirstOrDefaultAsync(t => t.Token == hashed && !t.IsRevoked);

        if (entity == null)
            return (false, "Invalid enrollment token");

        if (entity.ExpiresAt < DateTime.UtcNow)
            return (false, "Enrollment token has expired");

        if (entity.MaxUses > 0 && entity.UsesRemaining <= 0)
            return (false, "Enrollment token has been used the maximum number of times");

        // The same words as an expired token, which this is: the caller learns nothing more.
        if (CaLessEnrollmentTokens.Is(entity))
        {
            Serilog.Log.Information("Enrollment token {TokenId} refused: {Reason}", entity.Id, CaLessEnrollmentTokens.Reason);
            return (false, "Enrollment token has expired");
        }

        if (ScopeRefusal(entity, ca.Id, ca.SpaceId) is string scopeRefusal)
            return (false, scopeRefusal);

        // Protocol restriction
        if (!ProtocolAccepts(entity.Protocol, protocol))
            return (false, $"Enrollment token is restricted to protocol '{entity.Protocol}'");

        // Name restrictions, through the shared resolver. This was a raw substring test against
        // the whole DN that also skipped itself when the subject was empty — the same pair of
        // holes fixed on the public QR path, still live here. It matters more here: this method
        // is what the SCEP challenge-password path (EnrollmentAuthorizationService) relies on,
        // where it is the ONLY name check.
        if (!EnrollmentNameRestriction.SubjectSatisfies(subject, entity.SubjectRestriction, out var subjectFailure))
            return (false, subjectFailure);

        if (sans != null &&
            !EnrollmentNameRestriction.SansSatisfy(sans, entity.SANRestriction, out var sanFailure))
            return (false, sanFailure);

        // Consume a use LAST, atomically, and only if every other check passed.
        if (!await TryConsumeUseAsync(_db, entity))
            return (false, "Enrollment token has been used the maximum number of times");

        return (true, null);
    }

    /// <summary>
    /// Why <paramref name="token"/> may not be used at the CA <paramref name="caId"/> in space
    /// <paramref name="caSpaceId"/>, or null when it may: a token bound to a CA works at that CA
    /// only; a token bound only to a space works at that space's CAs only; a token bound to
    /// neither is an instance token and works at instance CAs (no space) only, never inside a space.
    /// </summary>
    public static string? ScopeRefusal(EnrollmentTokenEntity token, Guid caId, Guid? caSpaceId)
    {
        if (token.CertificateAuthorityId != null)
            return token.CertificateAuthorityId == caId ? null : "Enrollment token is not valid at this CA";
        if (token.SpaceId != null)
            return token.SpaceId == caSpaceId ? null : "Enrollment token is not valid at this CA's space";
        return caSpaceId == null ? null : "Enrollment token is an instance token and is not valid at a space's CA";
    }

    /// <summary>
    /// Consumes one use of an enrollment token, atomically. Returns false when the token was
    /// already exhausted — including when a concurrent request took the last use. On success the
    /// token's id is noted against <paramref name="db"/>, so the request row the enrollment makes
    /// records which token let it in (<c>IssuanceNotes.NoteEnrollmentTokenUsed</c>).
    /// <para>
    /// The three call sites that decrement a token used to read <c>UsesRemaining</c>, compare it,
    /// decrement in memory and save — one of them under a comment reading "Atomically decrement
    /// remaining uses". Two concurrent enrollments presenting the same single-use token both read
    /// 1, both pass the check, both write 0, and both get a certificate. On an anonymous
    /// enrollment endpoint that is a duplicate-issuance vector, and the window is exactly the
    /// round trip between the read and the write.
    /// </para>
    /// <para>
    /// This is a single <c>UPDATE ... WHERE UsesRemaining &gt; 0</c>; the database decides the
    /// winner and rows-affected reports it. No <c>RowVersion</c> column and no retry loop: there
    /// is nothing to retry, since losing the race means the token is genuinely spent.
    /// </para>
    /// </summary>
    /// <param name="db">Context to issue the update on.</param>
    /// <param name="token">
    /// The token being consumed. Its <c>MaxUses</c> is read locally — that value never changes
    /// for a token's lifetime, so it is not part of the race.
    /// </param>
    public static async Task<bool> TryConsumeUseAsync(ModularCADbContext db, EnrollmentTokenEntity token)
    {
        // MaxUses <= 0 means unlimited: nothing to consume, nothing to race on.
        if (token.MaxUses <= 0)
        {
            ModularCA.Core.Services.Journal.IssuanceNotes.NoteEnrollmentTokenUsed(db, token.Id);
            return true;
        }

        var affected = await db.EnrollmentTokens
            .Where(t => t.Id == token.Id && t.UsesRemaining > 0)
            .ExecuteUpdateAsync(setters => setters.SetProperty(t => t.UsesRemaining, t => t.UsesRemaining - 1));

        // The tracked copy is deliberately NOT updated. ExecuteUpdateAsync bypasses the change
        // tracker, so writing to the entity here would make a later SaveChanges re-issue a stale
        // absolute value and undo the atomicity this method exists to provide.
        if (affected == 1)
        {
            // For the signer's journal: the issuance this request goes on to make records that
            // it spent this token. The row id is noted, never the token.
            ModularCA.Core.Services.Journal.IssuanceNotes.NoteSpent(db,
                token.UsedForCmp ? ModularCA.Journal.TokenKind.CmpSharedSecret : ModularCA.Journal.TokenKind.EnrollmentToken,
                token.Id.ToString("D"), (ulong)Math.Max(1, token.MaxUses - token.UsesRemaining + 1));
            ModularCA.Core.Services.Journal.IssuanceNotes.NoteEnrollmentTokenUsed(db, token.Id);
        }
        return affected == 1;
    }

    /// <inheritdoc />
    public async Task<bool> RevokeTokenAsync(Guid id)
    {
        var entity = await _db.EnrollmentTokens.FindAsync(id);
        if (entity == null) return false;
        if (!entity.IsRevoked)
        {
            entity.IsRevoked = true;
            entity.RevokedAt = DateTime.UtcNow;
        }
        await _db.SaveChangesAsync();
        return true;
    }

    /// <summary>
    /// The CMP credentials of <paramref name="referenceValue"/> that can still authenticate at
    /// <paramref name="nowUtc"/>: not revoked, not expired, uses remaining, newest first. At most
    /// one per CA is made at a time (<see cref="GenerateCmpSharedSecretAsync"/>), though two made
    /// at the same moment can both stand, so a lookup tries each. An expired, used-up or revoked
    /// credential of the same reference value stays in the table for the record and is never one
    /// a lookup finds.
    /// </summary>
    public static IQueryable<EnrollmentTokenEntity> UsableCmpCredential(IQueryable<EnrollmentTokenEntity> tokens, string referenceValue, DateTime nowUtc)
        => tokens.Where(t => t.CmpReferenceValue == referenceValue && t.UsedForCmp && !t.IsRevoked
                && t.ExpiresAt >= nowUtc && (t.MaxUses <= 0 || t.UsesRemaining > 0))
            .OrderByDescending(t => t.CreatedAt);

    // PBKDF2-SHA256 secret hashing mirroring the password-hash format string
    // (versioned so future iteration-count bumps can be
    // rolled forward without a DB migration).
    private const int Pbkdf2Iterations = 100_000;
    private const int Pbkdf2SaltLen = 16;
    private const int Pbkdf2HashLen = 32;
    private const string Pbkdf2Prefix = "pbkdf2-sha256-v1";

    /// <inheritdoc />
    public async Task<(EnrollmentTokenEntity Entity, string PlaintextSecret)> GenerateCmpSharedSecretAsync(
        Guid userId, string referenceValue, TimeSpan expiresIn, int maxUses,
        Guid? certificateAuthorityId, Guid? spaceId, string? name = null)
    {
        if (string.IsNullOrWhiteSpace(referenceValue))
            throw new ArgumentException("CMP reference value must be non-empty", nameof(referenceValue));
        referenceValue = referenceValue.Trim();

        var usable = UsableCmpCredential(_db.EnrollmentTokens, referenceValue, DateTime.UtcNow);
        if (certificateAuthorityId != null)
            usable = usable.Where(t => t.CertificateAuthorityId == certificateAuthorityId);
        if (await usable.AnyAsync())
            throw new ModularCA.Shared.Errors.ResourceConflictException(
                $"A usable CMP credential already has the reference value '{referenceValue}'. Revoke it first, or choose another reference value.",
                ModularCA.Shared.Errors.ErrorCodes.CmpReferenceValueInUse);

        var secretBytes = RandomNumberGenerator.GetBytes(32);
        var plaintext = Convert.ToBase64String(secretBytes)
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

        if (_signer == null)
            throw new InvalidOperationException(
                "A CMP PBMAC credential cannot be provisioned without the signer: its shared secret is stored wrapped under a key the node does not hold, and storing it any other way is what this replaced.");

        var salt = RandomNumberGenerator.GetBytes(Pbkdf2SaltLen);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(plaintext), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, Pbkdf2HashLen);

        // The "Token" column is required and unique, so a CMP row still needs one: it gets the
        // hash of its own secret, like every other row. The secret itself has to be recoverable,
        // because PBMAC verification recomputes a MAC and therefore holds the key — so it goes to
        // the signer, which returns it wrapped under a key derived from the keystore. The node
        // stores the blob and cannot open it on its own.
        var wrapped = await _signer.WrapSecretAsync(
            SecretKind.CmpSharedSecret,
            Encoding.UTF8.GetBytes(plaintext),
            new SigningContext(SignerCaller, SigningPurpose.Cmp, spaceId, certificateAuthorityId));

        var entity = new EnrollmentTokenEntity
        {
            Token = HashEnrollmentToken(plaintext),
            CmpSecretWrapped = Convert.ToBase64String(wrapped),
            CmpSecretLastFour = plaintext.Length >= 4 ? plaintext[^4..] : null,
            CreatedByUserId = userId,
            ExpiresAt = DateTime.UtcNow.Add(expiresIn),
            MaxUses = maxUses,
            UsesRemaining = maxUses,
            Protocol = "CMP",
            Name = name,
            NamedTarget = true,
            CertificateAuthorityId = certificateAuthorityId,
            SpaceId = spaceId,
            UsedForCmp = true,
            CmpReferenceValue = referenceValue,
            CmpSecretHashBase64 =
                $"{Pbkdf2Prefix}${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}"
        };

        _db.EnrollmentTokens.Add(entity);
        await _db.SaveChangesAsync();

        // Zero the raw byte buffer now that we've base64-encoded the plaintext into a string.
        CryptographicOperations.ZeroMemory(secretBytes);

        return (entity, plaintext);
    }

    /// <summary>Whether <paramref name="sharedSecret"/> matches a stored <c>pbkdf2-sha256-v1$iter$salt$hash</c>.</summary>
    private static bool SecretMatches(string? stored, byte[] sharedSecret)
    {
        if (string.IsNullOrEmpty(stored)) return false;
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != Pbkdf2Prefix) return false;
        if (!int.TryParse(parts[1], out var iter)) return false;

        byte[] salt, storedHash;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            storedHash = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException) { return false; }

        var computed = Rfc2898DeriveBytes.Pbkdf2(sharedSecret, salt, iter, HashAlgorithmName.SHA256, storedHash.Length);
        var matches = CryptographicOperations.FixedTimeEquals(computed, storedHash);
        CryptographicOperations.ZeroMemory(computed);
        return matches;
    }

    /// <inheritdoc />
    public async Task<EnrollmentTokenEntity?> ValidateAndConsumeCmpSecretAsync(string referenceValue, byte[] sharedSecret)
    {
        if (string.IsNullOrWhiteSpace(referenceValue) || sharedSecret == null)
            return null;

        var entity = (await UsableCmpCredential(_db.EnrollmentTokens, referenceValue, DateTime.UtcNow).ToListAsync())
            .FirstOrDefault(t => SecretMatches(t.CmpSecretHashBase64, sharedSecret));
        if (entity == null) return null;

        // Consume atomically. The comment here used to promise this while the code below it did
        // a read-modify-write, which is the shape that let two concurrent CMP requests spend the
        // same single-use shared secret.
        if (!await TryConsumeUseAsync(_db, entity))
            return null;
        return entity;
    }
}
