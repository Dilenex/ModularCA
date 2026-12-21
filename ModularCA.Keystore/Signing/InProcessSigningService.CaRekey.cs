using System.Collections.Concurrent;
using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The signer's half of re-keying a CA (<c>docs/plans/ca-rekey-design.md</c>, sections 2, 6 and
/// 7): the new key (<see cref="KeySpec.RekeyUsage"/>), the parent's signature over it
/// (<see cref="SigningPurpose.CaRekey"/>) or, for a root, its own self-signature and the two link
/// certificates between its keys, its commit, its activation
/// (<see cref="ActivateCaKeyAsync"/>) or abandonment, and the state the signer applies to each key
/// of a CA from then on.
/// </summary>
/// <remarks>
/// <para>
/// <b>Which state a key is in.</b> The database records a state for each key generation
/// (<see cref="CaKeyGenerationEntity"/>), and the signer records what it did itself: a key
/// operation in its journal (type 48, <see cref="KeyOperationPayload"/>) and in memory for this
/// run. The signer applies the more restrictive of the two (<see cref="AppliedStateAsync"/>), so a
/// node that rewrites a generation's state, or a database taken back, does not give a key back
/// what the signer took from it. It never applies the wider of the two: a key the signer activated
/// before the database recorded it issues nothing until the database follows. What it reports
/// (<see cref="ReportedState"/>, on <see cref="KeyInfo.State"/>) is the later of the two, so the
/// node can see that it is behind and complete the change. A restore explains a journal ahead of
/// the database only as <see cref="SignerJournal.KeyStateAsync"/> says.
/// </para>
/// <para>
/// <b>What a key signs in each state</b> (<see cref="JudgeKeyState"/>): an active key, as a CA key
/// always did; a revocation-only key, CRLs, OCSP answers and the certificate of an OCSP responder
/// of its own CA the signer generated and holds uncommitted; its OCSP responder, OCSP answers, and
/// still once the key is retired; its timestamp and CMP signers, nothing; a staged key of a root,
/// its one link certificate (<c>OldWithNew</c>); and a pending, abandoned or retired key, nothing.
/// Retirement is <see cref="RetireCaKeyAsync"/>'s.
/// </para>
/// </remarks>
public sealed partial class InProcessSigningService
{
    /// <summary>The one ceremony that licenses the new key of a re-key; no other ceremony does, and it licenses no other key.</summary>
    private static readonly HashSet<string> RekeyKeyCeremonies = new(StringComparer.Ordinal) { RekeyCaCeremonyParameters.OperationType };

    /// <summary>The key operations this run made, by key id: the state after each and the other key it named.</summary>
    private readonly ConcurrentDictionary<string, (string State, string? RelatedKey)> _keyStates = new(StringComparer.Ordinal);

    /// <summary>Serializes activations and abandonments, so two cannot interleave their records.</summary>
    private readonly SemaphoreSlim _keyOperationGate = new(1, 1);

    /// <summary>The public keys of generation heads, kept like a classification.</summary>
    private readonly ConcurrentDictionary<Guid, (byte[] Spki, DateTime ExpiresAt)> _headKeys = new();

    /// <summary>One generation as <see cref="ListKeysAsync"/> lists its keys: the number, the database's state and the CA key's id.</summary>
    private sealed record ListedGeneration(int Number, string State, string KeyId);

    // ── States ─────────────────────────────────────────────────────────────────────────────

    /// <summary>How much a state restricts what a key signs: higher restricts more. Null for a state that is not one.</summary>
    private static int? Restriction(string? state) => state switch
    {
        CaKeyGenerationEntity.StateActive => 0,
        CaKeyGenerationEntity.StateRevocationOnly => 1,
        CaKeyGenerationEntity.StatePending or CaKeyGenerationEntity.StateStaged => 2,
        CaKeyGenerationEntity.StateRetired or CaKeyGenerationEntity.StateAbandoned => 3,
        _ => null,
    };

    /// <summary>Where a state is in a key's life: higher is later. Null for a state that is not one.</summary>
    private static int? Lifecycle(string? state) => state switch
    {
        CaKeyGenerationEntity.StatePending => 0,
        CaKeyGenerationEntity.StateStaged => 1,
        CaKeyGenerationEntity.StateActive => 2,
        CaKeyGenerationEntity.StateRevocationOnly => 3,
        CaKeyGenerationEntity.StateRetired => 4,
        CaKeyGenerationEntity.StateAbandoned => 5,
        _ => null,
    };

    /// <summary>The state the signer applies: the more restrictive of the database's and its own record; either alone when the other is unknown.</summary>
    private static string? AppliedState(string? database, string? recorded)
        => Restriction(recorded) is int r && (Restriction(database) is not int d || r > d) ? recorded : database;

    /// <summary>The state the signer reports: the later of the database's and its own record; either alone when the other is unknown.</summary>
    private static string? ReportedState(string? database, (string? State, string? RelatedKey) recorded)
        => Lifecycle(recorded.State) is int r && (Lifecycle(database) is not int d || r > d) ? recorded.State : database;

    /// <summary>
    /// What the signer itself recorded last about the key <paramref name="keyId"/>: in its journal
    /// (<see cref="SignerJournal.KeyStateAsync"/>) and in this run, the later of the two. Null when
    /// it recorded nothing, which is every key no re-key touched.
    /// </summary>
    private async Task<(string? State, string? RelatedKey)> RecordedStateAsync(string keyId)
    {
        (string? State, string? RelatedKey) journaled = (null, null);
        if (_journal != null)
            journaled = await _journal.KeyStateAsync(keyId, HoldsKeyId);
        if (!_keyStates.TryGetValue(keyId, out var mine))
            return journaled;
        return Lifecycle(journaled.State) is int j && j > Lifecycle(mine.State) ? journaled : (mine.State, mine.RelatedKey);
    }

    /// <summary>Whether the signer holds the private key whose public key has the id <paramref name="keyId"/>.</summary>
    private bool HoldsKeyId(string keyId)
    {
        foreach (var signer in _keystore.GetSigners())
        {
            if (string.Equals(KeyIdOf(signer.PublicCertificate), keyId, StringComparison.Ordinal)
                && _keystore.GetPrivateKeyFor(signer.PublicCertificate) != null)
                return true;
        }
        return false;
    }

    /// <summary>SHA-256 of a certificate's SubjectPublicKeyInfo, lower-case hex: the id of its key; null when it cannot be read.</summary>
    private static string? KeyIdOf(X509Certificate certificate)
        => SpkiDigest(certificate) is { } digest ? Convert.ToHexStringLower(digest) : null;

    /// <summary>
    /// The state the signer applies to the key of a classified certificate: for a CA key or a CA's
    /// helper, the more restrictive of its generation's database state (the active one for a
    /// certificate a CA row names) and the signer's own record of the generation's CA key; null
    /// for any other key. <c>Settled</c> is false while the two disagree (the signer is ahead of
    /// the database, which is about to follow): such a classification is not kept, so the key
    /// serves as the database says the moment it says it.
    /// </summary>
    private async Task<(string? State, bool Settled)> AppliedStateAsync(KeyOwner owner, X509Certificate certificate, SignerKeyGeneration? generation,
        string? generationKeyId, CertificateAuthorityEntity? ca)
    {
        if (owner.Kind is not (KeyKind.Ca or KeyKind.OcspResponder or KeyKind.Tsa or KeyKind.CmpSigner))
            return (null, true);
        string? database;
        string? keyId;
        if (generation != null)
            (database, keyId) = (generation.State, generationKeyId);
        else if (ca != null)
            (database, keyId) = (CaKeyGenerationEntity.StateActive, owner.Kind == KeyKind.Ca
                ? KeyIdOf(certificate)
                : await CaPublicKeyAsync(ca.Id, CancellationToken.None) is { } spki ? Convert.ToHexStringLower(SHA256.HashData(spki)) : null);
        else
            return (null, true);
        if (string.IsNullOrEmpty(keyId))
            return (database, true);
        var recorded = (await RecordedStateAsync(keyId)).State;
        return (AppliedState(database, recorded), recorded == null || recorded == database);
    }

    /// <summary>
    /// The kind and owner of a certificate no CA row names that is the head or a helper of a key
    /// generation of a CA that is not active (<paramref name="generation"/>): the head is a CA key,
    /// the helpers their kinds. <paramref name="fallback"/> when the generation or its CA is gone.
    /// </summary>
    private static async Task<KeyOwner> NonActiveOwnerAsync(ModularCADbContext db, SignerKeyGeneration generation, Guid certificateId, KeyOwner fallback, CancellationToken cancellationToken)
    {
        var row = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == generation.CaId && g.Generation == generation.Number, cancellationToken);
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == generation.CaId && !c.IsSshCa)
            .Select(c => new { c.Id, c.SpaceId })
            .FirstOrDefaultAsync(cancellationToken);
        if (row == null || ca == null)
            return fallback;
        var kind = row.HeadCertificateId == certificateId ? KeyKind.Ca
            : row.OcspResponderCertificateId == certificateId ? KeyKind.OcspResponder
            : row.TsaCertificateId == certificateId ? KeyKind.Tsa
            : row.CmpSigningCertificateId == certificateId ? KeyKind.CmpSigner
            : fallback.Kind;
        return new KeyOwner(kind, ca.Id, ca.SpaceId);
    }

    /// <summary>The key generations of <paramref name="caIds"/>, every state; empty for a schema without the table.</summary>
    private static async Task<List<CaKeyGenerationEntity>> ListedGenerationsAsync(ModularCADbContext db, List<Guid> caIds, CancellationToken cancellationToken)
    {
        if (caIds.Count == 0 || db.Model.FindEntityType(typeof(CaKeyGenerationEntity)) == null)
            return [];
        try
        {
            return await db.CaKeyGenerations.AsNoTracking().Where(g => caIds.Contains(g.CertificateAuthorityId)).ToListAsync(cancellationToken);
        }
        catch (DbException ex) when (ex.SqlState is "42P01" or "42703")
        {
            // undefined_table, undefined_column: the database is not yet at the schema with generations.
            return [];
        }
    }

    /// <summary>The public key (SubjectPublicKeyInfo) of a generation's head certificate, kept like a classification; null when it cannot be read.</summary>
    private async Task<byte[]?> HeadPublicKeyAsync(Guid headCertificateId, CancellationToken cancellationToken)
    {
        if (_headKeys.TryGetValue(headCertificateId, out var kept) && kept.ExpiresAt > DateTime.UtcNow)
            return kept.Spki;
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var row = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == headCertificateId, cancellationToken);
        var parsed = row == null ? null : TryParse(row);
        if (parsed == null)
            return null;
        var spki = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(parsed)).GetDerEncoded();
        _headKeys[headCertificateId] = (spki, DateTime.UtcNow + ClassificationTtl);
        return spki;
    }

    /// <summary>
    /// The public key (SubjectPublicKeyInfo) of the key of CA <paramref name="caId"/> that
    /// <paramref name="keyId"/> names (lower-case hex of its SHA-256): the CA's current key, the
    /// head of a key generation of the CA with that key, or a certificate of the CA's history
    /// attributed to it. The key read is the certificate's, and it must hash to
    /// <paramref name="keyId"/>. Null when no certificate of the CA carries that key.
    /// </summary>
    private async Task<byte[]?> CaKeyOfIdAsync(Guid caId, string keyId, CancellationToken cancellationToken)
    {
        if (await CaPublicKeyAsync(caId, cancellationToken) is { } current && Names(current))
            return current;
        var candidates = new List<Guid>();
        using (var scope = _scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            candidates.AddRange((await ListedGenerationsAsync(db, [caId], cancellationToken)).Where(g => g.KeyId == keyId).Select(g => g.HeadCertificateId));
            candidates.AddRange(await db.CaCertificates.AsNoTracking()
                .Where(c => c.CertificateAuthorityId == caId && c.KeyId == keyId)
                .Select(c => c.CertificateId)
                .ToListAsync(cancellationToken));
        }
        foreach (var head in candidates.Distinct())
            if (await HeadPublicKeyAsync(head, cancellationToken) is { } spki && Names(spki))
                return spki;
        return null;

        bool Names(byte[] spki) => Convert.ToHexStringLower(SHA256.HashData(spki)) == keyId;
    }

    /// <summary>
    /// The policy over a key's state, after the policy over its kind: an active key (or one no
    /// generation records) as before; a revocation-only CA key signs CRLs, OCSP answers and, under
    /// <see cref="SigningPurpose.Certificate"/>, what <see cref="JudgeCertificate"/> allows it (its
    /// own OCSP responder); its OCSP responder signs OCSP answers; a staged CA key signs under
    /// <see cref="SigningPurpose.CaRekey"/> only, where <see cref="JudgeCaRekeyAsync"/> allows it
    /// the one link certificate of a root re-key that it signs (<c>OldWithNew</c>); the OCSP
    /// responder of a retired key signs OCSP answers, the retired CA key itself nothing; and nothing
    /// else signs, decrypts or certifies, each refused as <see cref="SigningRefusalReason.PurposeNotPermitted"/>.
    /// </summary>
    private static SigningRefusedException? JudgeKeyState(CachedOwner owner, SigningPurpose purpose, KeyRef key)
    {
        var state = owner.AppliedState;
        if (state is null or CaKeyGenerationEntity.StateActive)
            return null;
        if (state == CaKeyGenerationEntity.StateStaged && owner.Kind == KeyKind.Ca && purpose == SigningPurpose.CaRekey)
            return null;
        if (state == CaKeyGenerationEntity.StateRevocationOnly)
        {
            var allowed = owner.Kind switch
            {
                KeyKind.Ca => purpose is SigningPurpose.Crl or SigningPurpose.Ocsp or SigningPurpose.Certificate,
                KeyKind.OcspResponder => purpose is SigningPurpose.Ocsp,
                _ => false,
            };
            return allowed ? null : new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                owner.Kind == KeyKind.Ca
                    ? $"The key {key} of CA {owner.CaId} was replaced by a re-key and is revocation-only: it signs CRLs and OCSP answers for what it issued, not {purpose}. Use the CA's active key."
                    : $"The {owner.Kind} key {key} belongs to a key of CA {owner.CaId} that a re-key replaced; it signs nothing now ({purpose} refused). The CA's active key has its own.");
        }
        // A retired key's OCSP responder keeps answering until its certificate expires; the
        // journal refuses "good" for anything the key's final CRL lists.
        if (state == CaKeyGenerationEntity.StateRetired && owner.Kind == KeyKind.OcspResponder && purpose == SigningPurpose.Ocsp)
            return null;
        return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, state switch
        {
            CaKeyGenerationEntity.StatePending or CaKeyGenerationEntity.StateStaged =>
                $"The key {key} is the staged new key of CA {owner.CaId}; it signs nothing until the re-key is activated ({purpose} refused).",
            CaKeyGenerationEntity.StateAbandoned =>
                $"The key {key} is the new key of a re-key of CA {owner.CaId} that was abandoned; it signs nothing ({purpose} refused). Start a new re-key for a new key.",
            CaKeyGenerationEntity.StateRetired when owner.Kind == KeyKind.Ca =>
                $"The key {key} of CA {owner.CaId} was retired: it signs nothing ever again ({purpose} refused). Its last CRL is final.",
            CaKeyGenerationEntity.StateRetired =>
                $"The {owner.Kind} key {key} belongs to a key of CA {owner.CaId} that was retired; it signs nothing ({purpose} refused).",
            _ => $"The key {key} of CA {owner.CaId} is {state} and signs nothing ({purpose} refused).",
        });
    }

    // ── The new key ────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// What a key with <see cref="KeySpec.RekeyUsage"/> needs before it is generated: a ceremony
    /// context naming an existing, undeleted X.509 CA, a root or an intermediate, whose key the
    /// signer holds in software (for the system signing CA, a new key that is not a Composite
    /// ML-DSA one, which neither the keystore files nor the journal take); and, when the context names a
    /// ceremony that is a <c>RekeyCa</c> one, its
    /// parameters must be for that CA and name exactly the algorithm and size asked for. Whether
    /// that ceremony is approved, unexpired and of the CA's scope, or the scope waives one, is
    /// <see cref="JudgeCeremonyAsync"/>'s, which runs next with <see cref="RekeyKeyCeremonies"/>.
    /// </summary>
    private async Task<SigningRefusedException?> JudgeRekeyKeySpecAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken)
    {
        if (context.Purpose != SigningPurpose.Ceremony)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The new key of a CA is generated only under a ceremony context, not {context.Purpose}.");
        if (context.CaId is not Guid caId)
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "The new key of a CA is generated under a context that names the CA being re-keyed; this one names none.");

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => new { c.Id, c.IsSshCa, c.Label, c.KeyStorageType, c.HsmKeyLabel, c.CertificateId })
            .FirstOrDefaultAsync(cancellationToken);
        if (ca == null || ca.IsSshCa || ca.CertificateId == null)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The context names CA {caId}, which is no X.509 CA of this instance with a certificate; only an existing CA is re-keyed.");
        if (IsSystemSigningCa(ca.Label) && CompositeMlDsaAlgorithm.FindByName(spec.Algorithm.Trim()) != null)
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"CA {caId} is the system signing CA, whose key signs the keystore files and the journal's key block; neither takes a Composite ML-DSA key ({spec.Algorithm}).");
        if (!string.Equals(ca.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase) || ca.HsmKeyLabel != null)
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The key of CA {caId} is held on a PKCS#11 token. Re-keying a CA whose key is on a token is not built in this version.");

        if (context.CeremonyId is not Guid ceremonyId)
            return null;
        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == ceremonyId, cancellationToken);
        if (ceremony == null || !string.Equals(ceremony.OperationType, RekeyCaCeremonyParameters.OperationType, StringComparison.Ordinal))
            return null;
        var parameters = ReadRekeyParameters(ceremony.ParametersJson);
        if (parameters == null || parameters.CaId != caId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} carries no readable re-key of CA {caId}.");
        if (!SameKeyAlgorithm(parameters.KeyAlgorithm, spec.Algorithm)
            || !string.Equals(KeyAlgorithmPolicy.FormatKeySizeForProfile(parameters.KeyAlgorithm, parameters.KeySize), spec.SizeOrCurve, StringComparison.OrdinalIgnoreCase))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} approved a new {parameters.KeyAlgorithm} key ({KeyAlgorithmPolicy.FormatKeySizeForProfile(parameters.KeyAlgorithm, parameters.KeySize)}); this asks for {spec.Algorithm} ({spec.SizeOrCurve}).");
        return null;
    }

    /// <summary>Whether a CA label is the system signing CA's, whose key the keystore pins, the instance identifier and the journal are bound to.</summary>
    private static bool IsSystemSigningCa(string? label) => string.Equals(label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);

    /// <summary>The refusal of a link certificate of the system signing CA, which issues nothing, so no relying party needs one (<c>docs/plans/ca-rekey-design.md</c>, section 9.1 A).</summary>
    private static string SystemSigningCaLinkRefusal(Guid caId)
        => $"CA {caId} is the system signing CA. It issues nothing, so no relying party holds its certificate and its re-key signs no link certificates.";

    /// <summary>Whether two key algorithm names name the same algorithm: equal ignoring case, or the same Composite ML-DSA algorithm by either of its names.</summary>
    private static bool SameKeyAlgorithm(string a, string b)
    {
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
            return true;
        var compositeA = CompositeMlDsaAlgorithm.FindByName(a.Trim());
        return compositeA != null && ReferenceEquals(compositeA, CompositeMlDsaAlgorithm.FindByName(b.Trim()));
    }

    /// <summary>The re-key parameters a ceremony carries, or null when they do not read.</summary>
    private static RekeyCaCeremonyParameters? ReadRekeyParameters(string? json)
    {
        try
        {
            return string.IsNullOrEmpty(json) ? null : CeremonyParametersJson.Read<RekeyCaCeremonyParameters>(json);
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    // ── The parent's signature ─────────────────────────────────────────────────────────────

    /// <summary>
    /// What a CA key signs under <see cref="SigningPurpose.CaRekey"/>: the certificate that gives
    /// its child a new key, and nothing else. The key and the context have passed
    /// <see cref="JudgeSign"/> (the signing key is an active CA key of the CA the context names).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The subject key must be a key this signer generated for a re-key
    /// (<see cref="KeySpec.RekeyUsage"/>) and still holds uncommitted, not yet certified; the CA it
    /// was generated for is the CA being re-keyed. Anything else is
    /// <see cref="SigningRefusalReason.EvidenceRequired"/>: this is what keeps the purpose from
    /// certifying a key from outside the signer.
    /// </para>
    /// <para>
    /// The signing CA must be the parent that CA's row names, and the CA's current certificate
    /// must name the signing CA's subject as its issuer (<see cref="SigningRefusalReason.CaMismatch"/>).
    /// The certificate must repeat the current one: the same subject, byte for byte
    /// (<see cref="SigningRefusalReason.EvidenceRequired"/>); <c>cA=TRUE</c>; a path length no wider
    /// than the current one and below the parent's; every extension of the current certificate
    /// with the same criticality and value, and no other, except the authority key identifier, CRL
    /// distribution points and authority information access, which may differ, and the subject
    /// key identifier, which must be there exactly when the current certificate has one and must
    /// identify the new key; a serial other than the current one; a validity that ends after the
    /// signer's clock, starts no later than a few minutes after it, and lies within the parent's.
    /// Those are <see cref="SigningRefusalReason.PurposeNotPermitted"/>.
    /// </para>
    /// <para>
    /// Then PQC Only (<see cref="JudgePqcOnlyRekeyAsync"/>) and the ceremony
    /// (<see cref="JudgeRekeyCeremonyAsync"/>). Allowed, the key is recorded as certified, once.
    /// </para>
    /// <para>
    /// A subject key that is not pending is judged as a link certificate of a root re-key
    /// (<see cref="JudgeRekeyLinkAsync"/>), and a staged key signs nothing else here.
    /// </para>
    /// </remarks>
    private async Task<SigningRefusedException?> JudgeCaRekeyAsync(
        CachedOwner owner, KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken)
    {
        var tbs = SignedDataTypes.TbsCertificate(data);
        if (tbs == null)
            return Untyped(SigningPurpose.CaRekey, "a DER TBSCertificate");
        var refusal = JudgeCertificateShape(tbs, algorithm, out var shape);
        if (refusal != null)
            return refusal;
        if (!shape!.IsCa)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A re-key signs a CA certificate only; this certificate does not assert cA=TRUE.");
        if (!tbs.Issuer.Equivalent(owner.Certificate.SubjectDN, true))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The certificate names issuer '{tbs.Issuer}', not '{owner.Certificate.SubjectDN}', the CA whose key would sign it.");

        var subject = FindPending(shape.SubjectPublicKeyInfo);
        if (subject == null)
            return await JudgeRekeyLinkAsync(owner, tbs, shape, context, cancellationToken);
        if (subject.RekeyOfCaId is not Guid rekeyedId)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                "A re-key certificate is signed only for a key this signer generated for that re-key and still holds uncommitted; the subject key of this certificate is not one.");
        if (owner.AppliedState == CaKeyGenerationEntity.StateStaged)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key {key} is the staged new key of CA {owner.CaId}; it certifies no other key until it is activated.");

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var rekeyed = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == rekeyedId && !c.IsSshCa, cancellationToken);
        var currentRow = rekeyed?.CertificateId is Guid currentId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == currentId, cancellationToken)
            : null;
        var current = currentRow == null ? null : TryParse(currentRow);
        if (rekeyed == null || current == null)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The generated key {subject.Ref} was generated for CA {rekeyedId}, which no longer exists or has no certificate; nothing is certified for it.");
        if (rekeyed.ParentCaId != owner.CaId)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"CA {owner.CaId} is not the parent of CA {rekeyed.Id}; the new key of a CA is certified by the parent its row names.");
        if (!current.IssuerDN.Equivalent(owner.Certificate.SubjectDN, true))
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The current certificate of CA {rekeyed.Id} names issuer '{current.IssuerDN}', not '{owner.Certificate.SubjectDN}'; the new key is certified by the CA that issued the current certificate.");
        if (!tbs.Subject.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(current.SubjectDN.GetEncoded(Asn1Encodable.Der)))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A re-key keeps the CA's subject: the certificate names '{tbs.Subject}', and CA {rekeyed.Id} is '{current.SubjectDN}'.");

        var currentPathLength = current.GetBasicConstraints();
        if (currentPathLength >= 0 && currentPathLength != int.MaxValue
            && (shape.PathLength == null || shape.PathLength.CompareTo(Org.BouncyCastle.Math.BigInteger.ValueOf(currentPathLength)) > 0))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A re-key does not widen the path length: CA {rekeyed.Id} has {currentPathLength}, and the certificate carries {(shape.PathLength == null ? "none" : shape.PathLength.ToString())}.");
        var issuerPathLength = owner.Certificate.GetBasicConstraints();
        if (issuerPathLength >= 0 && issuerPathLength != int.MaxValue
            && (issuerPathLength == 0 || shape.PathLength == null || shape.PathLength.IntValue >= issuerPathLength))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"CA {owner.CaId} has a path length of {issuerPathLength}; a CA certificate it signs must carry a path length below it.");

        if (JudgeRekeyedExtensions(tbs.Extensions, current.CertificateStructure.TbsCertificate.Extensions, rekeyed.Id, tbs.SubjectPublicKeyInfo) is { } extensionRefusal)
            return extensionRefusal;
        if (tbs.SerialNumber.Value.Equals(current.SerialNumber))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "The certificate over the new key has a serial of its own; this one repeats the serial of the CA's current certificate.");

        var now = DateTime.UtcNow;
        var notBefore = tbs.StartDate.ToDateTime().ToUniversalTime();
        var notAfter = tbs.EndDate.ToDateTime().ToUniversalTime();
        if (notAfter <= notBefore || notAfter <= now)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The certificate over the new key would be valid from {notBefore:O} to {notAfter:O}, which is no validity at {now:O}.");
        if (notBefore > now + RenewalStartSkew)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The certificate over the new key would start at {notBefore:O}, after the signer's clock ({now:O}); it starts now.");
        var parentNotBefore = owner.Certificate.NotBefore.ToUniversalTime();
        var parentNotAfter = owner.Certificate.NotAfter.ToUniversalTime();
        if (notBefore < parentNotBefore || notAfter > parentNotAfter)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The certificate over the new key would be valid from {notBefore:O} to {notAfter:O}, outside its parent's validity ({parentNotBefore:O} to {parentNotAfter:O}).");

        refusal = await JudgePqcOnlyRekeyAsync(db, owner, key, rekeyed, KeyCodec.PublicKey(subject.PublicKeyDer), cancellationToken)
            ?? await JudgeRekeyCeremonyAsync(db, rekeyed, notAfter, context, subject, cancellationToken);
        if (refusal != null)
            return refusal;
        return subject.TryCertify(tbs.Subject, key.CertificateId)
            ? null
            : new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The generated key {subject.Ref} is already certified; a key is certified as a CA once. Abort the re-key and start again for a new key.");
    }

    /// <summary>
    /// Holds a re-key certificate's extensions to those of the CA's current certificate: each
    /// present with the same criticality and value, and none added, except that the three
    /// extensions that locate the issuer (<see cref="IssuerLocatorExtensions"/>) may differ, be
    /// added or be left out, and the subject key identifier, present exactly when the current
    /// certificate has one with the same criticality, must identify the new key
    /// (<paramref name="subjectKey"/>, by the product's method: the SHA-1 of the key's bits).
    /// With <paramref name="issuerKey"/> (the self-signed certificate of a root's new key, and the
    /// link certificates) every extension is compared but the two key identifiers, and the
    /// authority key identifier must identify <paramref name="issuerKey"/>: present exactly when
    /// the current certificate has one, or always with <paramref name="requireAuthorityKeyIdentifier"/>.
    /// </summary>
    private static SigningRefusedException? JudgeRekeyedExtensions(X509Extensions? offered, X509Extensions? current, Guid caId, SubjectPublicKeyInfo subjectKey,
        SubjectPublicKeyInfo? issuerKey = null, bool requireAuthorityKeyIdentifier = false)
    {
        var ski = X509Extensions.SubjectKeyIdentifier;
        var aki = X509Extensions.AuthorityKeyIdentifier;
        bool Compared(DerObjectIdentifier oid) => issuerKey != null
            ? !oid.Equals(ski) && !oid.Equals(aki)
            : !IssuerLocatorExtensions.Contains(oid.Id) && !oid.Equals(ski);

        foreach (var oid in current?.GetExtensionOids() ?? [])
        {
            if (!Compared(oid))
                continue;
            var was = current!.GetExtension(oid);
            var now = offered?.GetExtension(oid);
            if (now == null)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A re-key carries every extension of the CA's current certificate: extension {oid.Id} of CA {caId} is missing.");
            if (now.IsCritical != was.IsCritical || !now.Value.GetOctets().AsSpan().SequenceEqual(was.Value.GetOctets()))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A re-key changes the key and its identifiers only: extension {oid.Id} differs from the one CA {caId} has.");
        }
        foreach (var oid in offered?.GetExtensionOids() ?? [])
        {
            if (Compared(oid) && current?.GetExtension(oid) == null)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A re-key adds no extension: {oid.Id} is not in the certificate CA {caId} has.");
        }

        var hadSki = current?.GetExtension(ski);
        var hasSki = offered?.GetExtension(ski);
        if ((hadSki == null) != (hasSki == null) || (hadSki != null && hadSki.IsCritical != hasSki!.IsCritical))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A re-key keeps the subject key identifier as the current certificate of CA {caId} has it: {(hadSki == null ? "absent" : "present")}, and of the same criticality.");
        if (hasSki != null)
        {
            var expected = X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectKey).GetKeyIdentifier();
            byte[]? carried;
            try
            {
                carried = SubjectKeyIdentifier.GetInstance(Asn1Object.FromByteArray(hasSki.Value.GetOctets())).GetKeyIdentifier();
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
            {
                carried = null;
            }
            if (carried == null || !carried.AsSpan().SequenceEqual(expected))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"The subject key identifier of the certificate does not identify its new key; a re-key of CA {caId} names the new key by the SHA-1 of its bits.");
        }
        if (issuerKey == null)
            return null;

        var hadAki = current?.GetExtension(aki);
        var hasAki = offered?.GetExtension(aki);
        var akiPresence = requireAuthorityKeyIdentifier ? hasAki != null : (hadAki == null) == (hasAki == null);
        if (!akiPresence || (hadAki != null && hasAki != null && hadAki.IsCritical != hasAki.IsCritical))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                requireAuthorityKeyIdentifier
                    ? $"A link certificate of CA {caId} carries an authority key identifier that names the key signing it{(hadAki == null ? "" : ", of the criticality the CA's certificate has")}."
                    : $"A root's new certificate keeps the authority key identifier as the current certificate of CA {caId} has it: {(hadAki == null ? "absent" : "present")}, and of the same criticality.");
        if (hasAki != null)
        {
            byte[]? carried;
            try
            {
                carried = AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(hasAki.Value.GetOctets())).KeyIdentifier?.GetOctets();
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
            {
                carried = null;
            }
            if (carried == null || !carried.AsSpan().SequenceEqual(X509ExtensionUtilities.CreateSubjectKeyIdentifier(issuerKey).GetKeyIdentifier()))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"The authority key identifier of the certificate does not identify the key that signs it; for CA {caId} it names that key by the SHA-1 of its bits.");
        }
        return null;
    }

    // ── A root's new certificate and its link certificates ─────────────────────────────────

    /// <summary>
    /// What the new key of a re-key signs while it is pending: the self-signed certificate of a
    /// root over it, once, and nothing else (the new key of an intermediate is certified by the
    /// parent and signs no certificate, <see cref="SigningRefusalReason.PurposeNotPermitted"/>).
    /// </summary>
    /// <remarks>
    /// The certificate must be <c>cA=TRUE</c> over the pending key itself, for a root of this
    /// instance (the system signing CA included), with the root's subject as both subject and
    /// issuer, byte for byte; every extension of the root's current certificate with the same
    /// criticality and value, and no other, except the subject and authority key identifiers,
    /// which must be there exactly when the current certificate has them and identify the new key;
    /// a path length no wider; a serial other than the current one; a validity that ends after the
    /// signer's clock and starts no later than a few minutes after it. In PQC Only mode the new
    /// key must be post-quantum. Then the ceremony (<see cref="JudgeRekeyCeremonyAsync"/>), as for
    /// an intermediate's. Allowed, the key is recorded as certified by itself, once.
    /// </remarks>
    private async Task<SigningRefusedException?> JudgeRekeyKeyCertificateAsync(
        PendingKey pending, KeyRef key, SignatureAlgorithm algorithm, TbsCertificateStructure tbs, SigningContext context, CancellationToken cancellationToken)
    {
        var notItself = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
            $"The generated key {key} is the new key of a re-key of CA {pending.RekeyOfCaId}: an intermediate's is certified by its parent and a root's by itself, and it signs no other certificate until it is committed and activated.");
        var refusal = JudgeCertificateShape(tbs, algorithm, out var shape);
        if (refusal != null)
            return refusal;
        if (!shape!.IsCa || !shape.SubjectPublicKeyInfo.AsSpan().SequenceEqual(pending.PublicKeyDer))
            return notItself;

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var rekeyed = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == pending.RekeyOfCaId && !c.IsSshCa, cancellationToken);
        var currentRow = rekeyed?.CertificateId is Guid currentId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == currentId, cancellationToken)
            : null;
        var current = currentRow == null ? null : TryParse(currentRow);
        if (rekeyed == null || current == null)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The generated key {key} was generated for CA {pending.RekeyOfCaId}, which no longer exists or has no certificate; nothing is certified for it.");
        if (rekeyed.ParentCaId != null)
            return notItself;
        var subjectDer = current.SubjectDN.GetEncoded(Asn1Encodable.Der);
        if (!tbs.Subject.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(subjectDer))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A re-key keeps the CA's subject: the certificate names '{tbs.Subject}', and CA {rekeyed.Id} is '{current.SubjectDN}'.");
        if (!tbs.Issuer.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(subjectDer))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The new certificate of root CA {rekeyed.Id} is self-signed: it names the root's subject as its issuer, not '{tbs.Issuer}'.");

        var currentPathLength = current.GetBasicConstraints();
        if (currentPathLength >= 0 && currentPathLength != int.MaxValue
            && (shape.PathLength == null || shape.PathLength.CompareTo(Org.BouncyCastle.Math.BigInteger.ValueOf(currentPathLength)) > 0))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A re-key does not widen the path length: CA {rekeyed.Id} has {currentPathLength}, and the certificate carries {(shape.PathLength == null ? "none" : shape.PathLength.ToString())}.");
        var newSpki = tbs.SubjectPublicKeyInfo;
        if (JudgeRekeyedExtensions(tbs.Extensions, current.CertificateStructure.TbsCertificate.Extensions, rekeyed.Id, newSpki, issuerKey: newSpki) is { } extensionRefusal)
            return extensionRefusal;
        if (tbs.SerialNumber.Value.Equals(current.SerialNumber))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "The certificate over the new key has a serial of its own; this one repeats the serial of the CA's current certificate.");

        var now = DateTime.UtcNow;
        var notBefore = tbs.StartDate.ToDateTime().ToUniversalTime();
        var notAfter = tbs.EndDate.ToDateTime().ToUniversalTime();
        if (notAfter <= notBefore || notAfter <= now)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The certificate over the new key would be valid from {notBefore:O} to {notAfter:O}, which is no validity at {now:O}.");
        if (notBefore > now + RenewalStartSkew)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The certificate over the new key would start at {notBefore:O}, after the signer's clock ({now:O}); it starts now.");

        var newKey = KeyCodec.PublicKey(pending.PublicKeyDer);
        if (await InPqcOnlyModeAsync(db, [rekeyed.SpaceId], cancellationToken) is { } mode && !PqcOnlyPolicy.IsPostQuantum(newKey))
            return PqcOnlyRefusal(mode, $"the new key of CA {rekeyed.Id} ({AlgorithmFamily.Describe(newKey)}) is not post-quantum");
        refusal = await JudgeRekeyCeremonyAsync(db, rekeyed, notAfter, context, pending, cancellationToken);
        if (refusal != null)
            return refusal;
        return pending.TryCertify(tbs.Subject)
            ? null
            : new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The generated key {pending.Ref} is already certified; a key is certified as a CA once. Abort the re-key and start again for a new key.");
    }

    /// <summary>
    /// A link certificate of a root re-key (RFC 4210, section 4.4) under
    /// <see cref="SigningPurpose.CaRekey"/>: one key of a root certifies the other, while one is
    /// the root's active key and the other its staged new key. <c>NewWithOld</c> is the new key
    /// certified by the active one; <c>OldWithNew</c> the active key certified by the new one.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The subject key must be a key generation of the signing key's CA, which the signer holds,
    /// and other than the signing key (<see cref="SigningRefusalReason.EvidenceRequired"/>: this is
    /// what keeps the purpose from certifying a key from outside the signer). The CA must be a
    /// root and not the system signing CA. Of the two generations one must be active and the
    /// other staged, by the database and by what the signer applies.
    /// </para>
    /// <para>
    /// The certificate names the root's subject as subject and issuer, byte for byte; carries
    /// every extension of the root's current certificate with the same criticality and value
    /// and no other, but a subject key identifier (present exactly when the current certificate
    /// has one) that identifies the subject key and an authority key identifier that identifies
    /// the signing key; a serial of its own; and a validity within the current certificate's, no
    /// later than the link end the re-key's plan or ceremony approved, which also says whether
    /// that link is issued at all. The context must name the ceremony the new key was staged
    /// under, approved or executed, or none under the scope's waiver. Each link is signed once
    /// per staging: a link of that kind over that key already on record is refused.
    /// </para>
    /// <para>
    /// PQC Only (<c>docs/plans/pqc-only-design.md</c>, section 3): in a scope in the mode, a link
    /// signed by a classical key, and a link over a classical key, are refused.
    /// </para>
    /// </remarks>
    private async Task<SigningRefusedException?> JudgeRekeyLinkAsync(
        CachedOwner owner, TbsCertificateStructure tbs, SignedDataTypes.CertificateShape shape, SigningContext context, CancellationToken cancellationToken)
    {
        var neither = new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
            "A re-key certificate is signed only for a key this signer generated for that re-key and still holds uncommitted, or as a link certificate between "
            + "a root's active key and its staged new key; the subject key of this certificate is neither.");
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == owner.CaId && !c.IsSshCa, cancellationToken);
        if (ca == null)
            return neither;
        var subjectKeyId = Convert.ToHexStringLower(SHA256.HashData(shape.SubjectPublicKeyInfo));
        var signingKeyId = KeyIdOf(owner.Certificate);
        var generations = await ListedGenerationsAsync(db, [ca.Id], cancellationToken);
        var subjectGeneration = generations.FirstOrDefault(g => g.KeyId == subjectKeyId);
        var signingGeneration = generations.FirstOrDefault(g => g.KeyId == signingKeyId);
        if (subjectGeneration == null || signingGeneration == null || subjectKeyId == signingKeyId)
            return neither;
        if (ca.ParentCaId != null)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"CA {ca.Id} is an intermediate; its parent certifies its new key, and link certificates are a root's.");
        if (IsSystemSigningCa(ca.Label))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported, SystemSigningCaLinkRefusal(ca.Id));

        string kind;
        CaKeyGenerationEntity staged;
        CaKeyGenerationEntity active;
        if (signingGeneration.State == CaKeyGenerationEntity.StateActive && subjectGeneration.State == CaKeyGenerationEntity.StateStaged)
            (kind, active, staged) = (CaCertificateEntity.KindLinkNewWithOld, signingGeneration, subjectGeneration);
        else if (signingGeneration.State == CaKeyGenerationEntity.StateStaged && subjectGeneration.State == CaKeyGenerationEntity.StateActive)
            (kind, active, staged) = (CaCertificateEntity.KindLinkOldWithNew, subjectGeneration, signingGeneration);
        else
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A link certificate joins a root's active key and its staged new key; key generations {signingGeneration.Generation} ({signingGeneration.State}) "
                + $"and {subjectGeneration.Generation} ({subjectGeneration.State}) of CA {ca.Id} are not those.");
        if ((owner.AppliedState ?? CaKeyGenerationEntity.StateActive) != signingGeneration.State
            || AppliedState(subjectGeneration.State, (await RecordedStateAsync(subjectKeyId)).State) != subjectGeneration.State)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer recorded a key of CA {ca.Id} in another state than the database's, so no link certificate is signed between them now. Reconcile the re-key first.");
        if (!HoldsKeyId(subjectKeyId))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The signer does not hold key generation {subjectGeneration.Generation} of CA {ca.Id}; a link certificate certifies only a key of the root that it holds.");

        var currentRow = ca.CertificateId is Guid currentId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == currentId, cancellationToken)
            : null;
        var current = currentRow == null ? null : TryParse(currentRow);
        if (current == null || KeyIdOf(current) != active.KeyId)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The certificate CA {ca.Id} names is not over its active key generation {active.Generation}; no link certificate is signed until they agree.");
        var subjectDer = current.SubjectDN.GetEncoded(Asn1Encodable.Der);
        if (!tbs.Subject.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(subjectDer) || !tbs.Issuer.GetEncoded(Asn1Encodable.Der).AsSpan().SequenceEqual(subjectDer))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A link certificate names the root's own subject, '{current.SubjectDN}', as both its subject and its issuer, byte for byte.");
        var signingSpki = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate));
        if (JudgeRekeyedExtensions(tbs.Extensions, current.CertificateStructure.TbsCertificate.Extensions, ca.Id, tbs.SubjectPublicKeyInfo,
                issuerKey: signingSpki, requireAuthorityKeyIdentifier: true) is { } extensionRefusal)
            return extensionRefusal;
        var stagedHead = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == staged.HeadCertificateId, cancellationToken);
        var stagedCertificate = stagedHead == null ? null : TryParse(stagedHead);
        if (tbs.SerialNumber.Value.Equals(current.SerialNumber) || (stagedCertificate != null && tbs.SerialNumber.Value.Equals(stagedCertificate.SerialNumber)))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A link certificate has a serial of its own; this one repeats the serial of one of the root's certificates.");

        var plan = await RekeyPlanOfAsync(db, staged, cancellationToken);
        if (plan?.LinkNotAfter is not DateTime planned)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The re-key of CA {ca.Id} (key generation {staged.Generation}) planned no link certificates.");
        if (kind == CaCertificateEntity.KindLinkNewWithOld ? !plan.IssueNewWithOld : !plan.IssueOldWithNew)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The re-key of CA {ca.Id} (key generation {staged.Generation}) did not plan a {kind} link certificate.");
        var now = DateTime.UtcNow;
        var notBefore = tbs.StartDate.ToDateTime().ToUniversalTime();
        var notAfter = tbs.EndDate.ToDateTime().ToUniversalTime();
        var linkEnd = DateTime.SpecifyKind(planned, DateTimeKind.Utc);
        var currentNotBefore = current.NotBefore.ToUniversalTime();
        var currentNotAfter = current.NotAfter.ToUniversalTime();
        if (notAfter <= notBefore || notAfter <= now || notBefore > now + RenewalStartSkew)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The link certificate would be valid from {notBefore:O} to {notAfter:O}; a link starts now and ends after the signer's clock ({now:O}).");
        if (notBefore < currentNotBefore || notAfter > currentNotAfter || (notAfter - linkEnd).TotalSeconds >= 1)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The link certificate would be valid from {notBefore:O} to {notAfter:O}; it lies within the root's current certificate ({currentNotBefore:O} to {currentNotAfter:O}) and ends no later than {linkEnd:O}, as the re-key planned.");

        if (await JudgeActivationCeremonyAsync(db, ca, staged, context, cancellationToken) is { } ceremonyRefusal)
            return ceremonyRefusal;
        if (await db.CaCertificates.AsNoTracking().AnyAsync(h => h.CertificateAuthorityId == ca.Id && h.Kind == kind && h.KeyId == subjectKeyId && h.SignerKeyId == signingKeyId, cancellationToken))
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The {kind} link certificate of CA {ca.Id} for key generation {staged.Generation} is already on record; each link is signed once per staging.");

        if (await InPqcOnlyModeAsync(db, [ca.SpaceId], cancellationToken) is { } mode)
        {
            var signingKey = KeyCodec.PublicKeyOf(owner.Certificate);
            if (!PqcOnlyPolicy.IsPostQuantum(signingKey))
                return PqcOnlyRefusal(mode, $"the {kind} link certificate of CA {ca.Id} would be signed by a classical key ({AlgorithmFamily.Describe(signingKey)})");
            var subjectKey = KeyCodec.PublicKey(shape.SubjectPublicKeyInfo);
            if (!PqcOnlyPolicy.IsPostQuantum(subjectKey))
                return PqcOnlyRefusal(mode, $"the {kind} link certificate of CA {ca.Id} would certify a classical key ({AlgorithmFamily.Describe(subjectKey)})");
        }
        return null;
    }

    /// <summary>
    /// The plan a staged generation was made under: the parameters of its <c>RekeyCa</c> ceremony
    /// when it has one (what the approvers agreed to), else the plan the node kept on the
    /// generation. Null when neither reads.
    /// </summary>
    private static async Task<RekeyCaCeremonyParameters?> RekeyPlanOfAsync(ModularCADbContext db, CaKeyGenerationEntity generation, CancellationToken cancellationToken)
    {
        if (generation.RekeyCeremonyId is Guid ceremonyId)
        {
            var json = await db.KeyCeremonies.AsNoTracking().Where(c => c.Id == ceremonyId).Select(c => c.ParametersJson).FirstOrDefaultAsync(cancellationToken);
            return ReadRekeyParameters(json);
        }
        return ReadRekeyParameters(generation.PlanJson);
    }

    /// <summary>
    /// Refuses a re-key in a scope in PQC Only mode (the re-keyed CA's or its parent's) when the
    /// new key, the signing key or the signing CA's verified path is not post-quantum
    /// (<c>docs/plans/pqc-only-design.md</c>, section 3: a new key that is not post-quantum). A
    /// classical CA in the mode may be re-keyed to a post-quantum key.
    /// </summary>
    private async Task<SigningRefusedException?> JudgePqcOnlyRekeyAsync(ModularCADbContext db, CachedOwner owner, KeyRef key,
        CertificateAuthorityEntity rekeyed, AsymmetricKeyParameter newKey, CancellationToken cancellationToken)
    {
        if (await InPqcOnlyModeAsync(db, [rekeyed.SpaceId, owner.SpaceId], cancellationToken) is not { } mode)
            return null;
        if (!PqcOnlyPolicy.IsPostQuantum(newKey))
            return PqcOnlyRefusal(mode, $"the new key of CA {rekeyed.Id} ({AlgorithmFamily.Describe(newKey)}) is not post-quantum");
        var signingKey = KeyCodec.PublicKeyOf(owner.Certificate);
        if (!PqcOnlyPolicy.IsPostQuantum(signingKey))
            return PqcOnlyRefusal(mode, $"the key that would certify the new key ({AlgorithmFamily.Describe(signingKey)}) is not post-quantum");
        return await ClassicalPathAsync(db, key.CertificateId, cancellationToken) is { } finding ? PqcOnlyRefusal(mode, finding) : null;
    }

    /// <summary>
    /// The ceremony a re-key certificate is signed under. The context must name the ceremony the
    /// new key was generated under, and that one only. A ceremony it names must exist, be
    /// approved and unexpired, be a <c>RekeyCa</c> ceremony of the re-keyed CA's scope, target that
    /// CA, and have agreed to its current certificate and exactly <paramref name="notAfter"/>;
    /// anything else is <see cref="SigningRefusalReason.CeremonyNotApproved"/>. With none named,
    /// the scope's policy decides (<see cref="JudgeCeremonyRequirementAsync"/>).
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeRekeyCeremonyAsync(
        ModularCADbContext db, CertificateAuthorityEntity rekeyed, DateTime notAfter, SigningContext context, PendingKey subject, CancellationToken cancellationToken)
    {
        if (subject.CeremonyId != context.CeremonyId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                subject.CeremonyId is Guid generatedUnder
                    ? $"The new key of CA {rekeyed.Id} was generated under ceremony {generatedUnder}; its certificate is signed under that ceremony only."
                    : $"The new key of CA {rekeyed.Id} was generated under no ceremony; its certificate names none either.");
        if (context.CeremonyId is not Guid ceremonyId)
            return await JudgeCeremonyRequirementAsync(db, rekeyed.SpaceId, cancellationToken);

        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == ceremonyId, cancellationToken);
        if (ceremony == null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"No ceremony {ceremonyId} exists; the signer certifies a CA's new key under a ceremony it can verify.");
        if (!string.Equals(ceremony.Status, "Approved", StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} is {ceremony.Status}, not Approved.");
        if (ceremony.ExpiresAt <= DateTime.UtcNow)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} expired at {ceremony.ExpiresAt:O}; its approval no longer stands.");
        if (!string.Equals(ceremony.OperationType, RekeyCaCeremonyParameters.OperationType, StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is a {ceremony.OperationType} ceremony; a CA's new key is certified only under a {RekeyCaCeremonyParameters.OperationType} ceremony.");
        if (ceremony.SpaceId != rekeyed.SpaceId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved for {DescribeScope(ceremony.SpaceId)}, not {DescribeScope(rekeyed.SpaceId)}.");
        if (!Guid.TryParse(ceremony.TargetEntityId, out var target) || target != rekeyed.Id)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} does not target CA {rekeyed.Id}.");
        var parameters = ReadRekeyParameters(ceremony.ParametersJson);
        if (parameters == null || parameters.CaId != rekeyed.Id)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} carries no readable re-key of CA {rekeyed.Id}.");
        if (parameters.CurrentCertificateId != rekeyed.CertificateId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved to re-key CA {rekeyed.Id} from certificate {parameters.CurrentCertificateId}, which is no longer its current certificate.");
        var approved = DateTime.SpecifyKind(parameters.NotAfter, DateTimeKind.Utc);
        if (Math.Abs((approved - notAfter).TotalSeconds) >= 1)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} approved a certificate valid until {approved:O}; this one would be valid until {notAfter:O}.");
        return null;
    }

    // ── Commit ─────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Holds the commit of a re-key key to the head certificate of its CA's pending key
    /// generation: <paramref name="certificateId"/> must be that head, the generation must still
    /// be pending and, when it records the generated key it expects, it must be this one; and the
    /// key must have been certified by the CA's parent in this run.
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeRekeyCommitOwnerAsync(ModularCADbContext db, PendingKey pending, Guid caId, Guid certificateId,
        KeyRef key, CancellationToken cancellationToken)
    {
        var generation = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.HeadCertificateId == certificateId, cancellationToken);
        if (generation == null)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The generated key {key} is the new key of CA {caId}; certificate {certificateId} heads no key generation of that CA.");
        if (generation.State != CaKeyGenerationEntity.StatePending)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Key generation {generation.Generation} of CA {caId} is {generation.State}; a new key is committed only to a pending generation.");
        if (generation.PendingKeyRef is Guid expected && expected != pending.Ref.CertificateId)
            return new SigningRefusedException(SigningRefusalReason.CertificateMismatch,
                $"Key generation {generation.Generation} of CA {caId} was recorded for generated key {expected}, not {pending.Ref}.");
        if (pending.CertifiedSubject == null)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"The generated key {key} was not certified by the parent of CA {caId}; it is committed only once it is.");
        return null;
    }

    /// <summary>
    /// Records the commit of a re-key key in the journal (<see cref="KeyOperationKind.Committed"/>),
    /// naming the CA's active key as the related key. The key is already durable: a journal that
    /// cannot take the record is logged, since a committed key is staged and signs nothing.
    /// </summary>
    private async Task RecordRekeyCommitAsync(Guid caId, byte[] publicKeyDer, SigningContext context, CancellationToken cancellationToken)
    {
        try
        {
            var active = await CaPublicKeyAsync(caId, cancellationToken);
            await RecordKeyOperationAsync(caId, SHA256.HashData(publicKeyDer), KeyOperationKind.Committed,
                active == null ? null : SHA256.HashData(active), context.CeremonyId, context);
        }
        catch (SigningRefusedException ex)
        {
            _logger.LogError("Signer: the commit of the new key of CA {CaId} could not be journaled: {Message} The key is staged and signs nothing until it is activated.", caId, ex.Message);
        }
    }

    /// <summary>
    /// Writes a key operation to the journal, when the signer keeps one, and to this run's
    /// record; a retirement carries the number of the key's final CRL (<paramref name="crlNumber"/>).
    /// Throws <see cref="SigningRefusedException"/> with
    /// <see cref="SigningRefusalReason.JournalUnavailable"/> when the journal cannot take it, and
    /// records nothing then.
    /// </summary>
    private async Task RecordKeyOperationAsync(Guid caId, byte[] keyHash, ulong operation, byte[]? relatedKeyHash, Guid? ceremonyId, SigningContext context,
        ulong? crlNumber = null)
    {
        if (_journal != null)
        {
            try
            {
                await _journal.RecordKeyOperationAsync(new KeyOperationPayload(caId.ToString("D"), keyHash, operation,
                    JournalFormat.ToMicros(DateTimeOffset.UtcNow), relatedKeyHash, ceremonyId?.ToString("D"),
                    new SigningContextInfo(context.Purpose.ToString(), context.Issuance?.Protocol, context.Issuance?.Requester), _journal.Settings.Version,
                    crlNumber));
            }
            catch (JournalUnavailableException ex)
            {
                throw new SigningRefusedException(SigningRefusalReason.JournalUnavailable,
                    $"The signer records every change of a CA key's state in its journal and could not: {ex.Message}");
            }
        }
        if (KeyOperationKind.StateAfter(operation) is { } state)
            _keyStates[Convert.ToHexStringLower(keyHash)] = (state, relatedKeyHash == null ? null : Convert.ToHexStringLower(relatedKeyHash));
    }

    /// <summary>Forgets every classification and CA key kept, so the next decision reads a key's state afresh.</summary>
    private void ForgetClassifications()
    {
        _owners.Clear();
        _caKeys.Clear();
        _headKeys.Clear();
    }

    // ── Activation ─────────────────────────────────────────────────────────────────────────

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// Under a ceremony context naming the CA. <paramref name="newKey"/> must be the head of a key
    /// generation of that CA that the database records as staged, whose key the signer holds; the
    /// key its row names must be the one active until
    /// now. The ceremony: the generation's <c>RekeyCa</c> ceremony (approved or executed, of the
    /// CA's scope, targeting it) when it was staged under one, else the scope's waiver. In PQC Only
    /// mode the new key must be post-quantum. A root other than the system signing CA also needs
    /// its <c>NewWithOld</c> link certificate on record (<see cref="JudgeRootBridgeAsync"/>); the
    /// system signing CA issues nothing and has no links. Activating its new key moves nothing
    /// else: the keystore pin moves only by <see cref="DesignateSystemKeyAsync"/>.
    /// </para>
    /// <para>
    /// The signer records the earlier key revocation-only first, then the new key active, each
    /// as a key operation in its journal before it answers; a journal that cannot take them
    /// refuses the activation. A stop between the two leaves the CA with no key that issues,
    /// never two: calling again completes it. A call once both are recorded succeeds and records
    /// nothing more. Every classification is dropped, so the next decision reads the new states.
    /// A CA out of service (<see cref="JudgeCaServiceAsync"/>) has no key activated until it issues
    /// again; an activation already recorded still answers as done.
    /// </para>
    /// </remarks>
    public async Task ActivateCaKeyAsync(KeyRef newKey, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newKey);
        ArgumentNullException.ThrowIfNull(context);

        await _keyOperationGate.WaitAsync(cancellationToken);
        try
        {
            var (refusal, plan) = await JudgeActivationAsync(newKey, context, cancellationToken);
            if (refusal == null && plan is { AlreadyDone: false })
                refusal = await CaNotIssuingActivationAsync(plan.CaId, cancellationToken);
            if (refusal == null && plan is { AlreadyDone: false })
            {
                try
                {
                    if (plan.OldKeyRecorded != CaKeyGenerationEntity.StateRevocationOnly)
                        await RecordKeyOperationAsync(plan.CaId, plan.OldKey, KeyOperationKind.RevocationOnly, plan.NewKey, plan.CeremonyId, context);
                    await RecordKeyOperationAsync(plan.CaId, plan.NewKey, KeyOperationKind.Activated, plan.OldKey, plan.CeremonyId, context);
                }
                catch (SigningRefusedException recordRefusal)
                {
                    refusal = recordRefusal;
                }
                ForgetClassifications();
            }
            if (refusal != null)
            {
                await RecordAsync("ActivateCaKey", context, newKey, null, allowed: false, refusal.Message, null, cancellationToken);
                throw refusal;
            }
            await RecordAsync("ActivateCaKey", context, newKey, null, allowed: true,
                plan!.AlreadyDone ? "The key was already active; nothing was recorded again." : null, null, cancellationToken);
            if (!plan.AlreadyDone)
                _logger.LogInformation("Signer: key {NewKey} is now the active key of CA {CaId}; the key it replaced is revocation-only.", newKey, plan.CaId);
        }
        finally
        {
            _keyOperationGate.Release();
        }
    }

    /// <summary>What an allowed activation records: the CA, both keys' hashes, the ceremony, what the signer already recorded of the earlier key, and whether nothing is left to record.</summary>
    private sealed record ActivationPlan(Guid CaId, byte[] NewKey, byte[] OldKey, Guid? CeremonyId, string? OldKeyRecorded, bool AlreadyDone);

    /// <summary>Judges an activation (see <see cref="ActivateCaKeyAsync"/>) and works out what it records.</summary>
    private async Task<(SigningRefusedException? Refusal, ActivationPlan? Plan)> JudgeActivationAsync(KeyRef newKey, SigningContext context, CancellationToken cancellationToken)
    {
        if (JudgeKeyManagement(context) is { } management)
            return (management, null);
        if (context.Purpose != SigningPurpose.Ceremony)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A CA's new key is activated only under a ceremony context, not {context.Purpose}."), null);
        if (context.CaId is not Guid caId)
            return (new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "An activation names the CA whose key it activates; this context names none."), null);

        _owners.TryRemove(newKey.CertificateId, out _);
        var owner = await ClassifyAsync(newKey.CertificateId, cancellationToken);
        if (owner is not { Kind: KeyKind.Ca, Generation: { } generation } || generation.CaId != caId || generation.HeadCertificateId != newKey.CertificateId)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"Certificate {newKey} is the head of no key generation of CA {caId} that is not active; only a staged new key of that CA is activated."), null);
        if (_keystore.GetPrivateKeyFor(owner.Certificate) == null)
            return (new SigningRefusedException(SigningRefusalReason.UnknownKey,
                $"The signer holds no key for {newKey}; a new key is activated only once it is committed."), null);
        if (HoldToOwner(owner, context, newKey) is { } scopeRefusal)
            return (scopeRefusal, null);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, cancellationToken);
        var currentRow = ca?.CertificateId is Guid currentId
            ? await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == currentId, cancellationToken)
            : null;
        var current = currentRow == null ? null : TryParse(currentRow);
        var row = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.HeadCertificateId == newKey.CertificateId, cancellationToken);
        if (ca == null || current == null || row == null)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch, $"CA {caId}, its current certificate or the key generation of {newKey} is not on record."), null);
        var systemCa = IsSystemSigningCa(ca.Label);

        var newHash = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate)).GetDerEncoded());
        var oldHash = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(current)).GetDerEncoded());
        var newId = Convert.ToHexStringLower(newHash);
        var oldId = Convert.ToHexStringLower(oldHash);
        if (newId == oldId)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"Certificate {newKey} carries the key CA {caId} already issues with; there is nothing to activate."), null);
        var newRecorded = await RecordedStateAsync(newId);
        var oldRecorded = await RecordedStateAsync(oldId);
        var plan = new ActivationPlan(caId, newHash, oldHash, row.RekeyCeremonyId, oldRecorded.State, AlreadyDone: false);
        if (newRecorded.State == CaKeyGenerationEntity.StateActive && oldRecorded.State == CaKeyGenerationEntity.StateRevocationOnly
            && oldRecorded.RelatedKey == newId)
            return (null, plan with { AlreadyDone = true });

        if (row.State != CaKeyGenerationEntity.StateStaged)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Key generation {row.Generation} of CA {caId} is {row.State}, not Staged; only a staged key is activated."), null);
        if (newRecorded.State is CaKeyGenerationEntity.StateAbandoned or CaKeyGenerationEntity.StateRetired or CaKeyGenerationEntity.StateRevocationOnly)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer recorded the key {newKey} as {newRecorded.State}; it is not activated."), null);
        var oldReplacedByThis = oldRecorded.State == CaKeyGenerationEntity.StateRevocationOnly && oldRecorded.RelatedKey == newId;
        if (oldRecorded.State != null && oldRecorded.State != CaKeyGenerationEntity.StateActive && !oldReplacedByThis)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer recorded the key CA {caId} issues with as {oldRecorded.State}; a re-key replaces only the active key."), null);

        if (await JudgeActivationCeremonyAsync(db, ca, row, context, cancellationToken) is { } ceremonyRefusal)
            return (ceremonyRefusal, null);
        var mode = await InPqcOnlyModeAsync(db, [ca.SpaceId], cancellationToken);
        if (mode != null && !PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(owner.Certificate)))
            return (PqcOnlyRefusal(mode, $"the new key of CA {caId} ({AlgorithmFamily.Describe(KeyCodec.PublicKeyOf(owner.Certificate))}) is not post-quantum, so it is not made the key the CA issues with"), null);
        if (ca.ParentCaId == null && !systemCa && await JudgeRootBridgeAsync(db, ca, row, newId, oldPostQuantum: PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(current)), mode != null, cancellationToken) is { } bridge)
            return (bridge, null);
        return (null, plan);
    }

    /// <summary>
    /// What a root's activation needs beyond an intermediate's (section 2.3, R3): the link
    /// certificate that certifies the new key under the earlier one (<c>NewWithOld</c>), on record,
    /// in service and not revoked, so a relying party that trusts only the earlier root still
    /// reaches what the new key signs. The one exception is a root in a scope in PQC Only mode
    /// whose earlier key is classical, where that link is refused (a link signed by a classical
    /// key) and the root is activated without it.
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeRootBridgeAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CaKeyGenerationEntity staged,
        string newKeyId, bool oldPostQuantum, bool inPqcOnly, CancellationToken cancellationToken)
    {
        if (inPqcOnly && !oldPostQuantum)
            return null;
        var link = await (from h in db.CaCertificates.AsNoTracking()
                          join c in db.Certificates.AsNoTracking() on h.CertificateId equals c.CertificateId
                          where h.CertificateAuthorityId == ca.Id && h.Kind == CaCertificateEntity.KindLinkNewWithOld && h.KeyId == newKeyId
                                && h.WithdrawnAt == null && !c.Revoked && c.NotAfter > DateTime.UtcNow
                          select h.Id).AnyAsync(cancellationToken);
        return link
            ? null
            : new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"CA {ca.Id} is a root, and key generation {staged.Generation} has no link certificate signed by the earlier key (NewWithOld) in service. "
                + "It is activated once that link is on record, so relying parties that trust only the earlier root reach the new key.");
    }

    /// <summary>
    /// The ceremony an activation runs under: the <c>RekeyCa</c> ceremony that staged the
    /// generation, named by the context, approved or executed, of the CA's scope and targeting it;
    /// with none, a context that names none and the scope's waiver
    /// (<see cref="JudgeCeremonyRequirementAsync"/>). The approvers agreed to the re-key, which
    /// activation completes, so no second approval is asked.
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeActivationCeremonyAsync(ModularCADbContext db, CertificateAuthorityEntity ca,
        CaKeyGenerationEntity generation, SigningContext context, CancellationToken cancellationToken)
    {
        if (generation.RekeyCeremonyId is not Guid staged)
        {
            if (context.CeremonyId is Guid named)
                return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                    $"Key generation {generation.Generation} of CA {ca.Id} was staged under no ceremony; ceremony {named} does not activate it.");
            return await JudgeCeremonyRequirementAsync(db, ca.SpaceId, cancellationToken);
        }
        if (context.CeremonyId != staged)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Key generation {generation.Generation} of CA {ca.Id} was staged under ceremony {staged}; it is activated under that ceremony only.");
        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == staged, cancellationToken);
        if (ceremony == null || !string.Equals(ceremony.OperationType, RekeyCaCeremonyParameters.OperationType, StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {staged} is no {RekeyCaCeremonyParameters.OperationType} ceremony the signer can verify.");
        if (ceremony.Status is not ("Approved" or "Executed"))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {staged} is {ceremony.Status}; a re-key is activated under an approved or executed one.");
        if (ceremony.SpaceId != ca.SpaceId || !Guid.TryParse(ceremony.TargetEntityId, out var target) || target != ca.Id)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {staged} is not a re-key of CA {ca.Id} in {DescribeScope(ca.SpaceId)}.");
        return null;
    }

    // ── Abandonment ────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Abandons the committed key of a re-key that was never activated: under a ceremony context
    /// naming its CA, the signer records <see cref="KeyOperationKind.Abandoned"/> (in its journal,
    /// failing closed), and the key signs nothing from then on. A key the signer recorded as
    /// activated is refused: it is not abandoned, it is retired later. The key stays in the keystore.
    /// </summary>
    private async Task AbandonStagedKeyAsync(CachedOwner owner, KeyRef key, SigningContext context, CancellationToken cancellationToken)
    {
        await _keyOperationGate.WaitAsync(cancellationToken);
        try
        {
            SigningRefusedException? refusal = null;
            if (context.Purpose != SigningPurpose.Ceremony)
                refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"A CA's new key is abandoned only under a ceremony context, not {context.Purpose}.");
            else if (context.CaId != owner.CaId)
                refusal = new SigningRefusedException(SigningRefusalReason.CaMismatch,
                    $"The key {key} is the new key of CA {owner.CaId}, not CA {context.CaId}.");
            var keyHash = SpkiDigest(owner.Certificate);
            if (refusal == null && keyHash == null)
                refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported, $"The public key of {key} cannot be read.");
            if (refusal == null)
            {
                var recorded = await RecordedStateAsync(Convert.ToHexStringLower(keyHash!));
                if (recorded.State is CaKeyGenerationEntity.StateActive or CaKeyGenerationEntity.StateRevocationOnly)
                    refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                        $"The signer has already made {key} the active key of CA {owner.CaId}; an activated key is not abandoned. Complete the re-key instead.");
            }
            if (refusal == null)
            {
                try
                {
                    var active = await CaPublicKeyAsync(owner.CaId, cancellationToken);
                    await RecordKeyOperationAsync(owner.CaId!.Value, keyHash!, KeyOperationKind.Abandoned,
                        active == null ? null : SHA256.HashData(active), context.CeremonyId, context);
                }
                catch (SigningRefusedException recordRefusal)
                {
                    refusal = recordRefusal;
                }
                ForgetClassifications();
            }
            if (refusal != null)
            {
                await RecordAsync("RetireKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
                throw refusal;
            }
            await RecordAsync("RetireKey", context, key, null, allowed: true, "The staged new key of a re-key was abandoned; it signs nothing.", keyHash, cancellationToken);
        }
        finally
        {
            _keyOperationGate.Release();
        }
    }
}
