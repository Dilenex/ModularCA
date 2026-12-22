using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Database.Conventions;

namespace ModularCA.Database;

/// <summary>
/// Primary EF Core database context for the ModularCA application data (certificates, profiles, ACME, users, etc.).
/// <para>
/// The only global query filters are soft-delete ones (spaces, CAs, users). Spaces are an
/// access scope, not a partition of data: every read sees every space, and callers that list
/// rows for a user apply <c>SpaceFence</c> explicitly.
/// </para>
/// </summary>
public partial class ModularCADbContext : DbContext
{
    /// <summary>
    /// Name of the shadow property that carries the PostgreSQL <c>xmin</c> optimistic-concurrency
    /// token. Shadow, because no entity needs to see it: EF reads it back after every write and
    /// compares it on the next one, which is the whole of the contract. Named rather than
    /// repeated as a literal so the seven registrations below cannot drift apart.
    /// </summary>
    private const string XminShadowProperty = "xmin";

    /// <summary>
    /// The rows of <c>Certificates</c> and <c>CertificateRequests</c> that hold a stored key
    /// whose wrap has no marker: what the two partial indexes cover and the start-time re-wrap
    /// asks for.
    /// </summary>
    private const string StoredKeyAwaitingRewrapFilter = "\"EncryptedAesForPrivateKey\" IS NOT NULL AND \"PrivateKeyWrap\" IS NULL";

    /// <summary>The bulk reissue runs that hold their source CA (<see cref="BulkReissueStates.Active"/>).</summary>
    private const string BulkReissueActiveFilter = "\"State\" IN ('Running', 'Canceling')";

    /// <summary>The bulk reissue rows a worker has something to do for: a plan to compute, a run to continue or to end.</summary>
    private const string BulkReissueWorkFilter = "\"State\" IN ('Planning', 'Running', 'Canceling')";

    /// <summary>The certificates of a bulk reissue its run has not reached yet.</summary>
    private const string BulkReissuePendingFilter = "\"Plan\" = 'WouldReissue' AND \"Outcome\" IS NULL";

    /// <summary>The key generation of a CA that issues (<see cref="CaKeyGenerationEntity.StateActive"/>): one per CA.</summary>
    private const string CaKeyGenerationActiveFilter = "\"State\" = 'Active'";

    /// <summary>The key generations of a re-key under way (<see cref="CaKeyGenerationEntity.StatePending"/>, <see cref="CaKeyGenerationEntity.StateStaged"/>): one per CA.</summary>
    private const string CaKeyGenerationInFlightFilter = "\"State\" IN ('Pending', 'Staged')";

    /// <summary>The name of the check constraint that holds a key generation's state to <see cref="CaKeyGenerationEntity.States"/>.</summary>
    public const string CaKeyGenerationStateCheck = "CK_CaKeyGenerations_State";

    /// <summary>Constructs the context over <paramref name="options"/>.</summary>
    public ModularCADbContext(DbContextOptions<ModularCADbContext> options) : base(options)
    {
    }

    public DbSet<CrlEntity> Crls { get; set; }
    public DbSet<LdapConfigurationEntity> LdapConfigurations { get; set; }
    public DbSet<CertProfileEntity> CertProfiles { get; set; }
    public DbSet<SigningProfileEntity> SigningProfiles { get; set; }
    public DbSet<CertRequestEntity> CertificateRequests { get; set; }
    public DbSet<CertificateEntity> Certificates { get; set; }

    /// <summary>The components of composite certificate keys, by fingerprint (<see cref="CertificateKeyComponentEntity"/>).</summary>
    public DbSet<CertificateKeyComponentEntity> CertificateKeyComponents { get; set; }
    public DbSet<KeystoreEntryEntity> Keystores { get; set; }
    public DbSet<OIDOptionEntity> OIDOptions { get; set; }

    public DbSet<FeatureFlagEntity> FeatureFlags { get; set; }
    public DbSet<CrlConfigurationEntity> CrlConfigurations { get; set; }
    public DbSet<CertificateAccessListEntity> CertificateAccessLists { get; set; }
    public DbSet<UserEntity> Users { get; set; }

    public DbSet<CaGroupEntity> CaGroups { get; set; }
    public DbSet<CaGroupMemberEntity> CaGroupMembers { get; set; }
    public DbSet<CapabilityGrantEntity> CapabilityGrants { get; set; }
    public DbSet<RoleEntity> Roles { get; set; }
    public DbSet<RoleCapabilityEntity> RoleCapabilities { get; set; }
    public DbSet<RoleAssignmentEntity> RoleAssignments { get; set; }
    public DbSet<UserCapabilityGrantEntity> UserCapabilityGrants { get; set; }

    public DbSet<SpaceEntity> Spaces { get; set; }
    public DbSet<CertificateAuthorityEntity> CertificateAuthorities { get; set; }

    public DbSet<RefreshTokenEntity> RefreshTokens { get; set; }

    /// <summary>Access badges: named subsets of a user's own grant sources a session can wear.</summary>
    public DbSet<AccessBadgeEntity> AccessBadges { get; set; }
    public DbSet<AccessBadgeSourceEntity> AccessBadgeSources { get; set; }

    /// <summary>Kerberos realm bindings for Windows autoenrollment: one forest to one space, with its service keys.</summary>
    public DbSet<KerberosRealmEntity> KerberosRealms { get; set; }
    public DbSet<KerberosRealmKeyEntity> KerberosRealmKeys { get; set; }

    // CA Service URLs (CDP, OCSP, AIA)
    public DbSet<CaServiceUrlEntity> CaServiceUrls { get; set; }

    // Per-CA Protocol Configuration
    public DbSet<CaProtocolConfigEntity> CaProtocolConfigs { get; set; }
    /// <summary>What each protocol starts with on a new CA, for the instance and for a space.</summary>
    public DbSet<ProtocolDefaultEntity> ProtocolDefaults { get; set; }

    // ACME Protocol
    public DbSet<AcmeAccountEntity> AcmeAccounts { get; set; }
    public DbSet<AcmeOrderEntity> AcmeOrders { get; set; }
    public DbSet<AcmeAuthorizationEntity> AcmeAuthorizations { get; set; }
    public DbSet<AcmeChallengeEntity> AcmeChallenges { get; set; }
    public DbSet<AcmeNonceEntity> AcmeNonces { get; set; }
    public DbSet<AcmeEabKeyEntity> AcmeEabKeys { get; set; }

    public DbSet<PasswordPolicyEntity> PasswordPolicies { get; set; }

    /// <summary>
    /// Per-user rotating password history used
    /// to enforce the "no reuse of the last N passwords" rule. Populated by
    /// <c>IPasswordPolicyService.RecordPasswordHistoryAsync</c> after every
    /// successful password change.
    /// </summary>
    public DbSet<PasswordHistoryEntity> PasswordHistory { get; set; }

    /// <summary>
    /// One-time account claims: the SHA-256 of a token that sets an account's password once, before
    /// it expires. Written by the headless bootstrap (<c>Administration.ClaimTokenSha256</c>) and by
    /// <c>--issue-claim-token</c>; redeemed by <c>POST /api/v1/auth/claim</c>.
    /// </summary>
    public DbSet<UserClaimTokenEntity> UserClaimTokens { get; set; }

    // Runtime-tunable policy tables (moved out of config.yaml so admins can
    // change them via the admin API without a restart).
    public DbSet<SecurityPolicyEntity> SecurityPolicies { get; set; }

    /// <summary>The named API keys of the integrations, each as the hash of a key shown once.</summary>
    public DbSet<ApiKeyEntity> ApiKeys { get; set; }

    /// <summary>The instance-wide settings that have been set, one row each. See <c>docs/architecture/settings-store.md</c>.</summary>
    public DbSet<SettingEntity> Settings { get; set; }
    /// <summary>The secret settings that have been set, each wrapped by the signer or hashed.</summary>
    public DbSet<SettingSecretEntity> SettingsSecrets { get; set; }
    /// <summary>Every change to a setting, append-only.</summary>
    public DbSet<SettingHistoryEntity> SettingsHistory { get; set; }
    /// <summary>The one row that orders settings writes.</summary>
    public DbSet<SettingsStateEntity> SettingsState { get; set; }
    public DbSet<LdapPublisherPolicyEntity> LdapPublisherPolicies { get; set; }
    public DbSet<ProtocolRateLimitEntity> ProtocolRateLimits { get; set; }
    public DbSet<EnrollmentTokenEntity> EnrollmentTokens { get; set; }
    public DbSet<CtLogEntity> CtLogs { get; set; }
    public DbSet<SshCaKeyEntity> SshCaKeys { get; set; }
    /// <summary>The SSH CA keys that were plaintext files on the node and have been imported into the signer.</summary>
    public DbSet<SshKeyImportEntity> SshKeyImports { get; set; }
    public DbSet<SshCertificateEntity> SshCertificates { get; set; }
    /// <summary>The login names granted on SSH CA keys to users and to groups.</summary>
    public DbSet<SshLoginNameGrantEntity> SshLoginNameGrants { get; set; }
    public DbSet<SshSigningProfileEntity> SshSigningProfiles { get; set; }
    public DbSet<SshCertProfileEntity> SshCertProfiles { get; set; }
    public DbSet<SshRequestProfileEntity> SshRequestProfiles { get; set; }
    public DbSet<NotificationPreferenceEntity> NotificationPreferences { get; set; }
    public DbSet<AllowedCertProfileSigningProfileEntity> AllowedCertProfileSigningProfiles { get; set; }

    // Certificate Tags (key-value dependency/service metadata)
    public DbSet<CertificateTagEntity> CertificateTags { get; set; }

    // CSR Approvals
    public DbSet<CsrApprovalEntity> CsrApprovals { get; set; }

    // Request Profiles
    public DbSet<RequestProfileEntity> RequestProfiles { get; set; }

    // Certificate Templates
    public DbSet<CertificateTemplateEntity> CertificateTemplates { get; set; }

    // SSH Certificate Templates
    public DbSet<SshCertificateTemplateEntity> SshCertificateTemplates { get; set; }

    // Trust Anchors (cross-certification)
    public DbSet<TrustAnchorEntity> TrustAnchors { get; set; }

    // FIDO2/WebAuthn credentials for 2FA
    public DbSet<Fido2CredentialEntity> Fido2Credentials { get; set; }

    // TOTP (RFC 6238) secrets for authenticator-app 2FA
    public DbSet<TotpSecretEntity> TotpSecrets { get; set; }

    /// <summary>One-time TOTP recovery codes (SHA-256 hashed at rest).</summary>
    public DbSet<TotpRecoveryCodeEntity> TotpRecoveryCodes { get; set; }

    // mTLS client certificate credentials for MFA
    public DbSet<MtlsCredentialEntity> MtlsCredentials { get; set; }

    // Certificate compliance scan findings
    public DbSet<CertComplianceFindingEntity> CertComplianceFindings { get; set; }

    // Key ceremony workflows for catastrophic CA operations
    public DbSet<KeyCeremonyEntity> KeyCeremonies { get; set; }

    // IP allow-list rules for gated paths (System/Setup/Auth/Api/ShortUrl/Ca/Protocol scopes)
    public DbSet<WhitelistEntity> Whitelists { get; set; }

    /// <summary>Database-backed scheduler leader-election lease.</summary>
    public DbSet<SchedulerLeaseEntity> SchedulerLeases { get; set; }

    /// <summary>Persistent per-job scheduler state.</summary>
    public DbSet<SchedulerJobStateEntity> SchedulerJobStates { get; set; }

    /// <summary>Atomic de-dup log for notification jobs.</summary>
    public DbSet<NotificationLogEntity> NotificationLogs { get; set; }

    /// <summary>Persistent SCEP transaction state for GetCertInitial + replay protection.</summary>
    public DbSet<ScepTransactionEntity> ScepTransactions { get; set; }

    /// <summary>Persistent CMP transaction/nonce state for replay protection + certConf correlation.</summary>
    public DbSet<CmpTransactionEntity> CmpTransactions { get; set; }

    /// <summary>Per-user UI preferences (table column layouts, etc.), keyed by user + namespaced key.</summary>
    public DbSet<UserPreferenceEntity> UserPreferences { get; set; }

    /// <summary>
    /// The signer's own record of every decision about a private key, allowed or refused. Kept
    /// apart from the node's audit so a lost node audit still leaves the signer's account.
    /// </summary>
    public DbSet<SignerAuditEntity> SignerAudit { get; set; }

    /// <summary>Revoked serials with no certificate row: what the CRL and OCSP say about a certificate known only from outside.</summary>
    public DbSet<RevokedSerialTombstoneEntity> RevokedSerialTombstones { get; set; }

    /// <summary>The certificates each CA has had over time (<c>docs/architecture/ca-certificate-renewal.md</c>).</summary>
    public DbSet<CaCertificateEntity> CaCertificates { get; set; }

    /// <summary>The keys each CA has had, one row per key (<c>docs/plans/ca-rekey-design.md</c>, section 1.2).</summary>
    public DbSet<CaKeyGenerationEntity> CaKeyGenerations { get; set; }

    /// <summary>The once-only steps that follow a migration, completed or tried and failed; see <see cref="PostMigrationSteps"/>.</summary>
    public DbSet<PostMigrationStepEntity> PostMigrationStepRecords { get; set; }

    /// <summary>The incarnation this database last saw; one row. See <c>docs/architecture/rollback-continuity.md</c>.</summary>
    public DbSet<InstanceIncarnationEntity> InstanceIncarnation { get; set; }

    /// <summary>The times this instance found itself running from an earlier or copied state; the unacknowledged ones are the standing notice.</summary>
    public DbSet<InstanceContinuityEventEntity> InstanceContinuityEvents { get; set; }

    /// <summary>The bulk reissues of a CA's certificates: each row is a plan and, once started, its run.</summary>
    public DbSet<BulkReissueRunEntity> BulkReissueRuns { get; set; }

    /// <summary>What a bulk reissue's plan said about each certificate and what its run did with it.</summary>
    public DbSet<BulkReissueItemEntity> BulkReissueItems { get; set; }

    /// <summary>
    /// Applies the model-wide conventions that are not entity-specific.
    /// <para>
    /// Every <see cref="DateTime"/> and <see cref="DateTime"/>? property is routed through
    /// <see cref="UtcDateTimeConverter"/>. PostgreSQL columns are <c>timestamp with time
    /// zone</c>, and Npgsql rejects a value whose <see cref="DateTimeKind"/> is not UTC rather
    /// than silently storing a local wall-clock reading the way MySQL's <c>datetime(6)</c> did.
    /// Registering the conversion once here rather than per-property is what keeps that
    /// guarantee true of properties added later.
    /// </para>
    /// </summary>
    /// <param name="configurationBuilder">The convention builder EF Core supplies.</param>
    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        base.ConfigureConventions(configurationBuilder);
        configurationBuilder.Properties<DateTime>().HaveConversion<UtcDateTimeConverter>();
        configurationBuilder.Properties<DateTime?>().HaveConversion<NullableUtcDateTimeConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<CrlEntity>().HasIndex(c => new { c.IssuerName, c.CrlNumber }).IsUnique();
        // One preference row per (user, key); ValueJson holds an opaque client-owned blob.
        modelBuilder.Entity<UserPreferenceEntity>().HasIndex(p => new { p.UserId, p.Key }).IsUnique();

        // The signer's audit is queried by time, by key and by CA; it carries no foreign keys so a
        // row outlives whatever it names.
        modelBuilder.Entity<SignerAuditEntity>(entity =>
        {
            entity.HasIndex(e => e.At);
            entity.HasIndex(e => e.KeyCertificateId);
            entity.HasIndex(e => e.CaId);
        });
        modelBuilder.Entity<LdapConfigurationEntity>(entity =>
        {
            entity.HasIndex(s => s.Name).IsUnique();
            entity.HasOne<CertificateAuthorityEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.Restrict);
        });
        // Deliberately GLOBAL, not per-space — and knowingly so.
        //
        // CertProfiles, CaGroups and Roles all carry a SpaceId, so a per-space unique name
        // would be the natural multi-space shape (and CertificateAuthorityEntity was moved to
        // it). They are left global because the CODE still resolves them by bare name:
        //   CaCreationService: CertProfiles.FirstOrDefault(cp => cp.Name == "Main CA Certificate Profile")
        //   BootstrapProfileSeeder / BootstrapService: CaGroups.First(g => g.Name == "system-super")
        //   RoleAssignmentHelper: Roles.FirstOrDefault(r => r.Name == templateName && r.IsBuiltIn)
        //
        // The unique index is what makes those lookups deterministic. Relaxing it without
        // rewriting every one of them would turn "two spaces cannot reuse a profile name" —
        // an inconvenience — into "a CA creation silently picked up another space's profile",
        // which is a cross-space correctness bug. The index is not the defect here; the
        // space-blind lookups are, and they have to move first.
        modelBuilder.Entity<CertProfileEntity>().HasIndex(c => c.Name).IsUnique();
        modelBuilder.Entity<CertProfileEntity>(entity =>
        {
            entity.HasOne(e => e.CertificateAuthority)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.InheritsFrom)
                  .WithMany()
                  .HasForeignKey(e => e.InheritsFromId)
                  .OnDelete(DeleteBehavior.SetNull);
            // Space-scoped profile index for fast per-space lookups.
            entity.HasIndex(e => e.SpaceId);
        });
        modelBuilder.Entity<CertRequestEntity>(entity =>
        {
            entity.HasIndex(c => c.SubmittedAt);
            // The lifecycle checks join requests to the certificates they renew
            // (CertificateLifecycle.ResolveReplacementsAsync, PendingRenewalsAsync).
            entity.HasIndex(c => c.RenewalOfCertificateId);
            // The enrollment page lists the requests made with one token.
            entity.HasIndex(c => c.EnrollmentTokenId);
            // An open reissue waiting for approval is looked up by the certificate it replaces.
            entity.HasIndex(c => c.SupersedesCertificateId);
            entity.HasOne(c => c.IssuedCertificate)
                  .WithMany()
                  .HasForeignKey(c => c.IssuedCertificateId)
                  .OnDelete(DeleteBehavior.SetNull);
            // ProfileUsage refuses to delete a profile any request was made under, so this
            // SET NULL is reached only by a delete that goes around it.
            entity.HasOne<RequestProfileEntity>()
                  .WithMany()
                  .HasForeignKey(c => c.RequestProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
            // The stored keys the start-time re-wrap has still to look at: empty on an install
            // that has none, so the query every start makes costs nothing.
            entity.HasIndex(c => c.Id)
                  .HasFilter(StoredKeyAwaitingRewrapFilter)
                  .HasDatabaseName("IX_CertificateRequests_StoredKeyAwaitingRewrap");
        });
        modelBuilder.Entity<CertificateEntity>(c =>
        {
            c.HasIndex(c => new { c.SerialNumber, c.Issuer }).IsUnique();

            // As on CertificateRequests: the rows whose stored key has no wrap marker yet.
            c.HasIndex(c => c.CertificateId)
                .HasFilter(StoredKeyAwaitingRewrapFilter)
                .HasDatabaseName("IX_Certificates_StoredKeyAwaitingRewrap");

            // Full-column index. This was a 255-character prefix index under MySQL, because
            // SubjectDN was widened from 255 to 1024 (see CertificateEntity.SubjectDnMaxLength)
            // and InnoDB caps an index key at 3072 bytes — 768 characters under utf8mb4 — which
            // put the whole column out of reach.
            //
            // PostgreSQL has no prefix index, and does not need one here: its btree limit is
            // roughly 2704 bytes per index entry, which a 1024-character DN fits inside for any
            // DN this application will issue. The expression-index alternative,
            // left("SubjectDN", 255), would only be used by a query written against that same
            // expression, so it would silently stop serving the lookups this index exists for.
            c.HasIndex(c => c.SubjectDN);

            // Index for CRL revoked-cert lookup by issuer FK.
            c.HasIndex(c => c.IssuerCertificateId);

            // Composite index that scopes OCSP status lookup
            // to the resolved issuer. Serials are only unique within an issuer,
            // so the responder MUST filter by IssuerCertificateId to avoid
            // cross-CA serial collisions returning the wrong status.
            c.HasIndex(c => new { c.IssuerCertificateId, c.SerialNumber });

            // Expiry: the lifecycle summary's band, the list's status, date-range and replaced
            // filters, its NotAfter sort and the expiry chart all bound or order by NotAfter.
            // NotAfter alone rather than (Revoked, NotAfter): several of those carry no Revoked
            // predicate, which a Revoked-led index would not serve, and Revoked selects little.
            c.HasIndex(c => c.NotAfter);

            // The expiry warning: the summary, the list's expiring status, the chart and the
            // notification job ask for ExpiryWarningAt <= now alongside NotAfter >= now.
            c.HasIndex(c => c.ExpiryWarningAt);

            // The key fingerprint: the compromised-key check and the flags a compromise raises find
            // a key among every certificate with one lookup, and the backfill its unfilled rows
            // (a btree index holds NULLs, so IS NULL is served too).
            c.Property(c => c.SubjectPublicKeySha256).HasMaxLength(Shared.Signing.KeyFingerprint.Length);
            c.HasIndex(c => c.SubjectPublicKeySha256);

            c.HasOne(c => c.SigningProfile)
                .WithMany()
                .HasForeignKey(c => c.SigningProfileId)
                .OnDelete(DeleteBehavior.SetNull);

            c.HasOne(c => c.CertProfile)
                .WithMany()
                .HasForeignKey(c => c.CertProfileId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<CertificateTagEntity>(t =>
        {
            t.HasIndex(t => t.CertificateId);
            t.HasIndex(t => new { t.CertificateId, t.Key }).IsUnique();

            t.HasOne(t => t.Certificate)
                .WithMany(c => c.Tags)
                .HasForeignKey(t => t.CertificateId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<SigningProfileEntity>(s =>
        {
            s.HasIndex(s => s.Name).IsUnique();

            s.HasOne(s => s.Issuer)
                .WithMany()
                .HasForeignKey(s => s.IssuerId)
                .OnDelete(DeleteBehavior.SetNull);

            s.HasOne(s => s.InheritsFrom)
                .WithMany()
                .HasForeignKey(s => s.InheritsFromId)
                .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<AllowedCertProfileSigningProfileEntity>(entity =>
        {
            entity.HasIndex(e => new { e.CertProfileId, e.SigningProfileId }).IsUnique();

            entity.HasOne(e => e.CertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.CertProfileId)
                  .OnDelete(DeleteBehavior.Cascade);

            entity.HasOne(e => e.SigningProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SigningProfileId)
                  .OnDelete(DeleteBehavior.Cascade);
        });
        modelBuilder.Entity<KeystoreEntryEntity>().HasIndex(k => k.Name).IsUnique();
        modelBuilder.Entity<OIDOptionEntity>().HasIndex(o => o.OID).IsUnique();

        modelBuilder.Entity<FeatureFlagEntity>().HasIndex(f => f.Name).IsUnique();

        modelBuilder.Entity<ApiKeyEntity>(entity =>
        {
            entity.HasIndex(k => k.KeyHash).IsUnique();
            entity.HasIndex(k => k.Integration);
        });

        modelBuilder.Entity<SettingHistoryEntity>(entity =>
        {
            entity.HasIndex(h => new { h.Key, h.Version }).IsUnique();
            entity.HasIndex(h => h.Revision);
        });
        modelBuilder.Entity<CrlConfigurationEntity>().HasIndex(c => c.Name).IsUnique();

        // CRL history must not be deletable as a side effect.
        //
        // Neither of these relationships was configured, so EF's convention for a required FK
        // applied: Cascade. Deleting one CA certificate therefore removed its CrlConfigurations,
        // which removed every Crl generated under them. That is worse than losing records — the
        // configuration row carries LastCrlNumber, and RFC 5280 §5.2.3 requires CRL numbers to
        // increase monotonically for an issuer. Recreating the configuration restarts the counter
        // at 0, so the next CRL published reuses numbers already in circulation, and relying
        // parties holding a cached higher-numbered CRL can reasonably ignore it.
        //
        // Restrict makes the delete fail instead, so an operator removing a CA has to deal with
        // its CRL configuration deliberately. LdapConfigurationEntity above already takes this
        // approach for its CA foreign key.
        modelBuilder.Entity<CrlConfigurationEntity>()
            .HasOne(c => c.CaCertificate)
            .WithMany()
            .HasForeignKey(c => c.CaCertificateId)
            .OnDelete(DeleteBehavior.Restrict);

        // A tombstone belongs to the CA certificate whose CRL lists it. Restrict, as for the CRL
        // configuration: deleting a CA certificate must not quietly take revocations off its CRL.
        modelBuilder.Entity<RevokedSerialTombstoneEntity>(entity =>
        {
            entity.HasIndex(e => new { e.CaCertificateId, e.SerialNumber }).IsUnique();
            entity.HasIndex(e => e.CertificateAuthorityId);
            entity.HasOne(e => e.CaCertificate)
                  .WithMany()
                  .HasForeignKey(e => e.CaCertificateId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        // A certificate belongs to one CA. Restrict: a CA certificate that is part of a CA's
        // history is not deleted from under it.
        modelBuilder.Entity<CaCertificateEntity>(entity =>
        {
            entity.HasIndex(e => e.CertificateId).IsUnique();
            entity.HasIndex(e => e.CertificateAuthorityId);
            entity.HasOne(e => e.Certificate)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateId)
                  .OnDelete(DeleteBehavior.Restrict);
            // Every row written before the column existed is a certificate the CA signs under.
            entity.Property(e => e.Kind).HasDefaultValue(CaCertificateEntity.KindPrimary);
        });

        // One row per key a CA has had. A number and a key appear once per CA; one generation of
        // a CA is active and at most one re-key is under way, each decided by the database. The
        // rows go with their CA.
        modelBuilder.Entity<CaKeyGenerationEntity>(entity =>
        {
            entity.ToTable(t => t.HasCheckConstraint(CaKeyGenerationStateCheck,
                "\"State\" IN (" + string.Join(", ", CaKeyGenerationEntity.States.Select(s => $"'{s}'")) + ")"));
            entity.HasIndex(e => new { e.CertificateAuthorityId, e.Generation }).IsUnique();
            entity.HasIndex(e => new { e.CertificateAuthorityId, e.KeyId }).IsUnique();
            entity.HasIndex(e => e.CertificateAuthorityId, "IX_CaKeyGenerations_OneActivePerCa")
                  .IsUnique()
                  .HasFilter(CaKeyGenerationActiveFilter);
            entity.HasIndex(e => e.CertificateAuthorityId, "IX_CaKeyGenerations_OneRekeyInFlightPerCa")
                  .IsUnique()
                  .HasFilter(CaKeyGenerationInFlightFilter);
            // The sentinel is true, so a row inserted with false keeps false instead of the default.
            entity.Property(e => e.LinkInChains).HasDefaultValue(true).HasSentinel(true);
            entity.HasOne<CertificateAuthorityEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<BulkReissueRunEntity>(entity =>
        {
            entity.HasIndex(e => new { e.SourceCaId, e.CreatedAt });
            // One run at a time for a source CA, decided by the database whichever node asks.
            entity.HasIndex(e => e.SourceCaId)
                  .IsUnique()
                  .HasFilter(BulkReissueActiveFilter)
                  .HasDatabaseName("IX_BulkReissueRuns_OneActivePerSourceCa");
            // What the worker looks for at every poll: empty unless a plan or a run is under way.
            entity.HasIndex(e => e.CreatedAt)
                  .HasFilter(BulkReissueWorkFilter)
                  .HasDatabaseName("IX_BulkReissueRuns_Work");
        });
        modelBuilder.Entity<BulkReissueItemEntity>(entity =>
        {
            entity.HasKey(e => new { e.RunId, e.CertificateId });
            entity.HasOne(e => e.Run)
                  .WithMany(r => r.Items)
                  .HasForeignKey(e => e.RunId)
                  .OnDelete(DeleteBehavior.Cascade);
            // The rows a run has still to reach, in the order it reaches them.
            entity.HasIndex(e => new { e.RunId, e.CertificateId })
                  .HasFilter(BulkReissuePendingFilter)
                  .HasDatabaseName("IX_BulkReissueItems_Pending");
        });

        modelBuilder.Entity<InstanceContinuityEventEntity>().HasIndex(e => e.AcknowledgedAt);

        modelBuilder.Entity<CrlEntity>()
            .HasOne(c => c.Task)
            .WithMany()
            .HasForeignKey(c => c.TaskId)
            .OnDelete(DeleteBehavior.Restrict);

        modelBuilder.Entity<CertificateAccessListEntity>()
            .HasIndex(x => new { x.UserId, x.CertificateId })
            .IsUnique();

        modelBuilder.Entity<CertificateAccessListEntity>()
            .HasOne(x => x.User)
            .WithMany(u => u.CertificateAccess)
            .HasForeignKey(x => x.UserId)
            .OnDelete(DeleteBehavior.Restrict);

        modelBuilder.Entity<CertificateAccessListEntity>()
            .HasOne(x => x.Certificate)
            .WithMany(c => c.AccessList)
            .HasForeignKey(x => x.CertificateId)
            .OnDelete(DeleteBehavior.Cascade);

        // GrantedByUser was Restrict — that blocked deletion of any user
        // who had ever issued an ACL grant, effectively preventing admin offboarding. Switch
        // to SetNull so the grant-history record survives with a null grantor.
        modelBuilder.Entity<CertificateAccessListEntity>()
            .HasOne(c => c.GrantedByUser)
            .WithMany(u => u.GrantedAccess)
            .HasForeignKey(c => c.GrantedByUserId)
            .OnDelete(DeleteBehavior.SetNull);
        modelBuilder.Entity<CaGroupEntity>()
            .HasIndex(g => g.Name).IsUnique();
        modelBuilder.Entity<CaGroupEntity>()
            .HasOne(g => g.CertificateAuthority)
            .WithMany()
            .HasForeignKey(g => g.CertificateAuthorityId)
            .OnDelete(DeleteBehavior.SetNull);
        modelBuilder.Entity<CaGroupEntity>()
            .HasIndex(g => g.SpaceId);
        modelBuilder.Entity<CaGroupMemberEntity>()
            .HasIndex(gm => new { gm.GroupId, gm.UserId }).IsUnique();
        modelBuilder.Entity<CaGroupMemberEntity>()
            .HasOne(gm => gm.Group)
            .WithMany(g => g.Members)
            .HasForeignKey(gm => gm.GroupId)
            .OnDelete(DeleteBehavior.Cascade);
        modelBuilder.Entity<CaGroupMemberEntity>()
            .HasOne(gm => gm.User)
            .WithMany(u => u.GroupMemberships)
            .HasForeignKey(gm => gm.UserId)
            .OnDelete(DeleteBehavior.Cascade);
        modelBuilder.Entity<UserEntity>()
            .HasIndex(ur => ur.Username).IsUnique();
        modelBuilder.Entity<UserEntity>()
            .HasIndex(ur => ur.Id).IsUnique();
        modelBuilder.Entity<UserEntity>()
            .HasIndex(ur => ur.Email).IsUnique();
        // Space Name and Slug are unique over all rows, soft-deleted ones included.
        modelBuilder.Entity<SpaceEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasIndex(e => e.Slug).IsUnique();
            entity.HasIndex(e => e.IsDeleted);
            entity.Property(e => e.IsDeleted).HasDefaultValue(false);
        });

        modelBuilder.Entity<CertificateAuthorityEntity>(entity =>
        {
            // Label and Name are unique across the instance, soft-deleted CAs included: a label is
            // the path in the CRL, OCSP, AIA and enrollment URLs of every certificate the CA issued.
            entity.HasIndex(e => e.Label).IsUnique();
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasIndex(e => e.IsDeleted);
            entity.Property(e => e.IsDeleted).HasDefaultValue(false);
            entity.HasOne(e => e.ParentCa)
                  .WithMany(e => e.ChildCAs)
                  .HasForeignKey(e => e.ParentCaId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Restrict);
            // A profile a CA issues its own signers from stays until the CA names another.
            entity.HasOne<CertProfileEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.TsaCertProfileId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne<CertProfileEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.OcspResponderCertProfileId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne<CertProfileEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.CmpSignerCertProfileId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<CaServiceUrlEntity>(entity =>
        {
            entity.HasIndex(s => s.CaCertificateId).IsUnique();
            entity.HasOne(s => s.CaCertificate)
                  .WithMany()
                  .HasForeignKey(s => s.CaCertificateId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<CaProtocolConfigEntity>(entity =>
        {
            entity.HasIndex(e => new { e.CaId, e.Protocol }).IsUnique();
            entity.HasOne(e => e.Ca)
                  .WithMany()
                  .HasForeignKey(e => e.CaId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.SigningProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SigningProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.CertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.CertProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.RequestProfile)
                  .WithMany()
                  .HasForeignKey(e => e.RequestProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ProtocolDefaultEntity>(entity =>
        {
            // One row for a protocol in a space, and one for the instance. Two indexes, because
            // a unique index treats every null space as different from every other.
            entity.HasIndex(e => new { e.SpaceId, e.Protocol }).IsUnique().HasFilter("\"SpaceId\" IS NOT NULL");
            entity.HasIndex(e => e.Protocol).IsUnique().HasFilter("\"SpaceId\" IS NULL")
                  .HasDatabaseName("IX_ProtocolDefaults_Protocol_Instance");
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.CertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.CertProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
            // RESTRICT, not SET NULL: deleting the profile must not quietly leave new CAs open.
            entity.HasOne(e => e.RequestProfile)
                  .WithMany()
                  .HasForeignKey(e => e.RequestProfileId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<CsrApprovalEntity>(entity =>
        {
            entity.HasIndex(e => e.CertRequestId);
            entity.HasOne(e => e.CertRequest)
                  .WithMany(c => c.Approvals)
                  .HasForeignKey(e => e.CertRequestId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Approver)
                  .WithMany()
                  .HasForeignKey(e => e.ApproverId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<RequestProfileEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasOne(e => e.DefaultCertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.DefaultCertProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.CertificateAuthority)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.InheritsFrom)
                  .WithMany()
                  .HasForeignKey(e => e.InheritsFromId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<CertificateTemplateEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            // A Windows client names a template by OID, so two templates must never share one.
            // Nulls (templates not offered to Windows) are exempt from the uniqueness check.
            entity.HasIndex(e => e.MsaeTemplateOid).IsUnique();
            entity.HasOne(e => e.Ca)
                  .WithMany()
                  .HasForeignKey(e => e.CaId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.SigningProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SigningProfileId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.CertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.CertProfileId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.RequestProfile)
                  .WithMany()
                  .HasForeignKey(e => e.RequestProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // ACME Protocol
        modelBuilder.Entity<AcmeAccountEntity>(entity =>
        {
            entity.HasIndex(a => a.JwkThumbprint).IsUnique();
            entity.HasIndex(a => a.CertificateAuthorityId);
            entity.HasOne<CertificateAuthorityEntity>()
                  .WithMany()
                  .HasForeignKey(a => a.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<AcmeOrderEntity>(entity =>
        {
            entity.HasIndex(o => o.AccountId);
            entity.HasIndex(o => o.ExpiresAt);
            entity.HasOne(o => o.Account)
                  .WithMany()
                  .HasForeignKey(o => o.AccountId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(o => o.Certificate)
                  .WithMany()
                  .HasForeignKey(o => o.CertificateId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(o => o.FinalizedCsr)
                  .WithMany()
                  .HasForeignKey(o => o.FinalizedCsrId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<AcmeAuthorizationEntity>(entity =>
        {
            entity.HasIndex(a => a.OrderId);
            entity.HasOne(a => a.Order)
                  .WithMany()
                  .HasForeignKey(a => a.OrderId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AcmeChallengeEntity>(entity =>
        {
            entity.HasIndex(c => c.AuthorizationId);
            entity.HasIndex(c => c.Token);
            entity.HasOne(c => c.Authorization)
                  .WithMany()
                  .HasForeignKey(c => c.AuthorizationId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AcmeNonceEntity>()
            .HasIndex(n => n.Value).IsUnique();

        modelBuilder.Entity<AcmeEabKeyEntity>(entity =>
        {
            entity.HasIndex(e => e.KeyId).IsUnique();
            entity.HasIndex(e => e.CertificateAuthorityId);
            // A key bound to a CA goes with it: left behind it would be accepted nowhere, and
            // unbinding it would widen it to every CA.
            entity.HasOne<CertificateAuthorityEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<EnrollmentTokenEntity>(entity =>
        {
            entity.HasIndex(t => t.Token).IsUnique();
            entity.HasIndex(t => t.ExpiresAt);
        });

        modelBuilder.Entity<TrustAnchorEntity>(entity =>
        {
            // Unique per ISSUER, not globally. A serial number is only unique within the CA that
            // assigned it — X.509 says nothing about serials being unique across issuers, and
            // small values are commonplace (a self-signed root is very often serial 1). A global
            // unique index therefore made importing two unrelated roots fail with a constraint
            // violation that reads like a duplicate-import error rather than what it is.
            //
            // The Certificates table already gets this right — see its
            // HasIndex(new { SerialNumber, Issuer }) above. This is the sibling that did not.
            entity.HasIndex(t => new { t.SerialNumber, t.Issuer }).IsUnique();
        });

        // FIDO2/WebAuthn credentials
        modelBuilder.Entity<Fido2CredentialEntity>(entity =>
        {
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.CredentialId).IsUnique();
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // TOTP secrets
        modelBuilder.Entity<TotpSecretEntity>(entity =>
        {
            entity.HasIndex(e => e.UserId);
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // TOTP one-time recovery codes.
        modelBuilder.Entity<TotpRecoveryCodeEntity>(entity =>
        {
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => new { e.UserId, e.CodeHash }).IsUnique();
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // Rotating per-user password history.
        // Composite index on (UserId, ChangedAt DESC) supports the "load most
        // recent N hashes for this user" lookup that PasswordPolicyService
        // performs on every password change.
        modelBuilder.Entity<PasswordHistoryEntity>(entity =>
        {
            entity.HasIndex(e => new { e.UserId, e.ChangedAt })
                  .IsDescending(false, true)
                  .HasDatabaseName("IX_PasswordHistory_UserId_ChangedAt");
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.Property(e => e.PasswordHash).HasMaxLength(500);
        });

        // One claim per account, deleted with it. TokenHash is not indexed: redemption compares
        // the presented hash with every claim in constant time rather than looking it up.
        modelBuilder.Entity<UserClaimTokenEntity>(entity =>
        {
            entity.HasIndex(e => e.UserId).IsUnique();
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // mTLS credentials
        modelBuilder.Entity<MtlsCredentialEntity>(entity =>
        {
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Thumbprint);
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Certificate)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.SigningCa)
                  .WithMany()
                  .HasForeignKey(e => e.SigningCaId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        // CaGroup -> MtlsSigningCa relationship
        modelBuilder.Entity<CaGroupEntity>()
            .HasOne(g => g.MtlsSigningCa)
            .WithMany()
            .HasForeignKey(g => g.MtlsSigningCaId)
            .OnDelete(DeleteBehavior.SetNull);

        // Capability grants — relational authorization model
        modelBuilder.Entity<CapabilityGrantEntity>(entity =>
        {
            entity.HasIndex(e => new { e.GroupId, e.Capability });
            entity.HasIndex(e => new { e.ResourceType, e.ResourceId });
            entity.HasOne(e => e.Group)
                  .WithMany(g => g.Grants)
                  .HasForeignKey(e => e.GroupId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.GrantedByUser)
                  .WithMany()
                  .HasForeignKey(e => e.GrantedByUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // Roles — named bundles of capabilities
        modelBuilder.Entity<RoleEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasIndex(e => e.SpaceId);
            // Restrict, not SetNull: a null space means instance scope.
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.CreatedByUser)
                  .WithMany()
                  .HasForeignKey(e => e.CreatedByUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // Role capabilities — bindings inside a role
        modelBuilder.Entity<RoleCapabilityEntity>(entity =>
        {
            entity.HasIndex(e => new { e.RoleId, e.Capability });
            entity.HasOne(e => e.Role)
                  .WithMany(r => r.Capabilities)
                  .HasForeignKey(e => e.RoleId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // Role assignments — assigns a role to a user or group with scope
        modelBuilder.Entity<RoleAssignmentEntity>(entity =>
        {
            entity.HasIndex(e => new { e.UserId, e.RoleId });
            entity.HasIndex(e => new { e.GroupId, e.RoleId });
            entity.HasIndex(e => new { e.SpaceId, e.CertificateAuthorityId });
            entity.HasOne(e => e.Role)
                  .WithMany(r => r.Assignments)
                  .HasForeignKey(e => e.RoleId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.User)
                  .WithMany(u => u.RoleAssignments)
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Group)
                  .WithMany(g => g.RoleAssignments)
                  .HasForeignKey(e => e.GroupId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.CertificateAuthority)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.AssignedByUser)
                  .WithMany()
                  .HasForeignKey(e => e.AssignedByUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // User capability grants — direct one-off grants on users
        modelBuilder.Entity<AccessBadgeEntity>(entity =>
        {
            entity.HasIndex(e => new { e.UserId, e.Name }).IsUnique();
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AccessBadgeSourceEntity>(entity =>
        {
            entity.HasIndex(e => new { e.BadgeId, e.Kind, e.SourceId }).IsUnique();
            entity.HasOne(e => e.Badge)
                  .WithMany(b => b.Sources)
                  .HasForeignKey(e => e.BadgeId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<UserEntity>(entity =>
        {
            // Stored by member name, like the other enums here. The database default is what
            // every existing row gets on upgrade and what a raw insert that omits it gets: Inherit,
            // the rule accounts followed before the column existed.
            entity.Property(e => e.PasswordSource)
                  .HasConversion<string>()
                  .HasMaxLength(16)
                  .HasDefaultValue(ModularCA.Shared.Enums.PasswordSource.Inherit);
            entity.HasIndex(e => e.IsServiceIdentity);
            entity.HasIndex(e => e.ServiceScopeSpaceId);
            entity.HasIndex(e => e.ServiceScopeCaId);
        });

        modelBuilder.Entity<KerberosRealmEntity>(entity =>
        {
            entity.HasIndex(e => e.Realm).IsUnique();
            entity.HasIndex(e => e.SpaceId);
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.EnrollmentUser)
                  .WithMany()
                  .HasForeignKey(e => e.EnrollmentUserId)
                  .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<KerberosRealmKeyEntity>(entity =>
        {
            entity.HasIndex(e => new { e.RealmId, e.Kvno, e.EncryptionType }).IsUnique();
            entity.Property(e => e.Source).HasConversion<string>().HasMaxLength(16);
            entity.HasOne(e => e.Realm)
                  .WithMany(r => r.Keys)
                  .HasForeignKey(e => e.RealmId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<UserCapabilityGrantEntity>(entity =>
        {
            entity.HasIndex(e => new { e.UserId, e.Capability });
            entity.HasIndex(e => new { e.SpaceId, e.CertificateAuthorityId });
            entity.HasOne(e => e.User)
                  .WithMany(u => u.UserGrants)
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Space)
                  .WithMany()
                  .HasForeignKey(e => e.SpaceId)
                  .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne(e => e.CertificateAuthority)
                  .WithMany()
                  .HasForeignKey(e => e.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.SetNull);
            entity.HasOne(e => e.GrantedByUser)
                  .WithMany()
                  .HasForeignKey(e => e.GrantedByUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // SSH CA keys: a row that names no storage is a key the signer holds.
        modelBuilder.Entity<SshCaKeyEntity>()
            .Property(e => e.KeyStorage).HasDefaultValue(SshCaKeyStorage.Signer);
        modelBuilder.Entity<SshCaKeyEntity>()
            .Property(e => e.AllowOwnUsername).HasDefaultValue(true);

        // SSH certificates: the subject goes null when its user is deleted; the row stays. The
        // partial index is what a KRL's version and newest revocation are read from on every poll;
        // the index on the key alone is named so that the partial one does not stand in for it.
        modelBuilder.Entity<SshCertificateEntity>(entity =>
        {
            entity.HasIndex(e => e.SubjectUserId);
            entity.HasIndex(e => e.SshCaKeyId);
            entity.HasIndex(e => new { e.SshCaKeyId, e.RevokedAt }).HasFilter("\"IsRevoked\"");
            entity.HasOne<UserEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.SubjectUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // SSH login name grants: to one user or one group, once per key and name; a grant goes
        // with its user, its group or its key.
        modelBuilder.Entity<SshLoginNameGrantEntity>(entity =>
        {
            entity.ToTable(t => t.HasCheckConstraint(
                SshLoginNameGrantConstraints.ExactlyOneTarget, "(\"UserId\" IS NULL) <> (\"GroupId\" IS NULL)"));
            entity.HasIndex(e => new { e.SshCaKeyId, e.LoginName, e.UserId }).IsUnique().HasFilter("\"UserId\" IS NOT NULL");
            entity.HasIndex(e => new { e.SshCaKeyId, e.LoginName, e.GroupId }).IsUnique().HasFilter("\"GroupId\" IS NOT NULL");
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.GroupId);
            entity.HasOne(e => e.SshCaKey)
                  .WithMany()
                  .HasForeignKey(e => e.SshCaKeyId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.User)
                  .WithMany()
                  .HasForeignKey(e => e.UserId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.Group)
                  .WithMany()
                  .HasForeignKey(e => e.GroupId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne<UserEntity>()
                  .WithMany()
                  .HasForeignKey(e => e.GrantedByUserId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // SSH Signing Profiles
        modelBuilder.Entity<SshSigningProfileEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasOne(e => e.SshCaKey)
                  .WithMany()
                  .HasForeignKey(e => e.SshCaKeyId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // SSH Cert Profiles
        modelBuilder.Entity<SshCertProfileEntity>()
            .HasIndex(e => e.Name).IsUnique();

        // SSH Request Profiles
        modelBuilder.Entity<SshRequestProfileEntity>()
            .HasIndex(e => e.Name).IsUnique();

        // SSH Certificate Templates
        modelBuilder.Entity<SshCertificateTemplateEntity>(entity =>
        {
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasOne(e => e.SshCaKey)
                  .WithMany()
                  .HasForeignKey(e => e.SshCaKeyId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.SshSigningProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SshSigningProfileId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.SshCertProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SshCertProfileId)
                  .OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(e => e.SshRequestProfile)
                  .WithMany()
                  .HasForeignKey(e => e.SshRequestProfileId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // The components of composite certificate keys, matched by fingerprint.
        modelBuilder.Entity<CertificateKeyComponentEntity>(entity =>
        {
            entity.HasKey(e => new { e.CertificateId, e.KeySha256 });
            entity.Property(e => e.KeySha256).HasMaxLength(Shared.Signing.KeyFingerprint.Length);
            entity.HasIndex(e => e.KeySha256);
            entity.HasOne<CertificateEntity>()
                .WithMany()
                .HasForeignKey(e => e.CertificateId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        // Certificate compliance findings
        modelBuilder.Entity<CertComplianceFindingEntity>(entity =>
        {
            entity.HasIndex(e => e.CertificateId);
            entity.HasIndex(e => e.SourceCertificateId);
            entity.HasIndex(e => e.IsResolved);
            entity.HasIndex(e => new { e.CertificateId, e.Type, e.IsResolved });
        });

        // Key Ceremony workflows
        modelBuilder.Entity<KeyCeremonyEntity>(entity =>
        {
            entity.HasIndex(e => e.Status);
            entity.HasIndex(e => e.ExpiresAt);
            entity.HasIndex(e => e.InitiatedByUserId);
        });

        // RefreshToken lookup/expiry indexes and
        // HasMaxLength on the opaque-token columns to bring them off longtext and allow a
        // unique index on Token. JWT refresh tokens are base64url; 512 chars is a generous
        // upper bound that accommodates every signing algorithm we allow. CreatedByIp is
        // an IPv4/IPv6 string; 45 covers IPv6 including scope. UserAgentHash is SHA-256 hex.
        modelBuilder.Entity<RefreshTokenEntity>(entity =>
        {
            entity.Property(t => t.Token).HasMaxLength(512);
            entity.Property(t => t.CreatedByIp).HasMaxLength(45);
            entity.Property(t => t.ReplacedByToken).HasMaxLength(512);
            entity.Property(t => t.UserAgentHash).HasMaxLength(64);
            entity.HasIndex(t => t.Token).IsUnique();
            entity.HasIndex(t => t.ExpiresAt);
        });

        // Bring User.PasswordHash / SecurityStamp / name columns
        // off longtext with sensible maxes. Argon2id/BCrypt output is always under 256 bytes;
        // SecurityStamp is a Guid string; FirstName/LastName are display fields.
        modelBuilder.Entity<UserEntity>(entity =>
        {
            entity.Property(u => u.PasswordHash).HasMaxLength(256);
            entity.Property(u => u.SecurityStamp).HasMaxLength(64);
            entity.Property(u => u.FirstName).HasMaxLength(100);
            entity.Property(u => u.LastName).HasMaxLength(100);
            // Soft-delete flag indexed.
            entity.HasIndex(u => u.IsDeleted);
            entity.Property(u => u.IsDeleted).HasDefaultValue(false);
        });

        // Add ExpiresAt indexes on the high-churn ACME tables. Cleanup
        // jobs filter exclusively by ExpiresAt and were full-scanning the tables. Value is
        // ASCII base64url so we also cap it at 64 to keep the unique index compact.
        modelBuilder.Entity<AcmeNonceEntity>(entity =>
        {
            entity.Property(n => n.Value).HasMaxLength(64);
            entity.HasIndex(n => n.ExpiresAt);
        });
        modelBuilder.Entity<AcmeAuthorizationEntity>(entity =>
        {
            entity.HasIndex(a => a.ExpiresAt);
        });
        modelBuilder.Entity<AcmeChallengeEntity>(entity =>
        {
            entity.HasIndex(c => c.ValidatedAt);
        });

        // Concurrency tokens on the high-risk entities that get mutated by multi-step admin
        // workflows. Controllers that mutate these entities catch DbUpdateConcurrencyException
        // and return 409 Conflict.
        //
        // These used to be a `byte[] RowVersion` property marked IsRowVersion(), which the MySQL
        // provider implemented as a TIMESTAMP(6) column it stamped on every UPDATE. PostgreSQL
        // has no such column type and no such provider behaviour, but it does not need one: every
        // row already carries a system column, `xmin`, holding the id of the transaction that
        // last wrote it. Npgsql maps it through UseXminAsConcurrencyToken(), which gives exactly
        // the same optimistic-concurrency semantics with no application-maintained counter, no
        // schema column, and — because xmin is maintained by the storage engine rather than by a
        // trigger or a provider convention — no way for a writer that bypasses EF to forget it.
        // The now-unused `byte[] RowVersion` property has been removed from all seven entities;
        // nothing outside this file ever read it.
        //
        // The mapping is a shadow `uint` property marked IsRowVersion(). Npgsql's model-
        // finalizing convention recognises exactly that shape — uint, generated on add or
        // update, concurrency token — and rewrites it onto the `xmin` system column of type
        // `xid`; its migrations generator then excludes system columns, so nothing appears in
        // the schema. (The older, more obvious `UseXminAsConcurrencyToken()` helper was removed
        // in Npgsql 9; this is its replacement, not a workaround for it.)
        //
        // Guarded by provider because none of this is meaningful to the InMemory and SQLite
        // providers the unit suite runs against, where a uint shadow property would become a
        // real column rather than a system one.
        if (Database.IsNpgsql())
        {
            modelBuilder.Entity<CertificateAuthorityEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<UserEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<CaGroupEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<CertRequestEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<CsrApprovalEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<SigningProfileEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
            modelBuilder.Entity<KeyCeremonyEntity>().Property<uint>(XminShadowProperty).IsRowVersion();
        }

        // Soft-delete filters only. Spaces are fenced explicitly by the callers (SpaceFence).
        modelBuilder.Entity<SpaceEntity>().HasQueryFilter(t => !t.IsDeleted);
        modelBuilder.Entity<CertificateAuthorityEntity>().HasQueryFilter(ca => !ca.IsDeleted);
        modelBuilder.Entity<UserEntity>().HasQueryFilter(u => !u.IsDeleted);

        // IP allow-list rules (Whitelists)
        modelBuilder.Entity<WhitelistEntity>(entity =>
        {
            // Unique composite index on the (Scope, CA, Protocol) triple. PostgreSQL
            // treats NULLs as distinct in a unique index, so area rules (null CA and
            // null Protocol) are not limited to one per Scope; the matcher takes the
            // first enabled one it finds.
            entity.HasIndex(w => new { w.Scope, w.CertificateAuthorityId, w.Protocol }).IsUnique();

            // Switched from Cascade to Restrict. Silent CASCADE deletion
            // of per-CA network allow-list rules on CA removal was a silent widening/narrowing
            // of production protocol access. Admins must now explicitly clear whitelist rows
            // before retiring a CA — surfaces the intent in the audit trail.
            entity.HasOne<CertificateAuthorityEntity>()
                  .WithMany()
                  .HasForeignKey(w => w.CertificateAuthorityId)
                  .OnDelete(DeleteBehavior.Restrict);

            // Store the scope enum as a string column for readability + forward compat.
            entity.Property(w => w.Scope)
                  .HasConversion<string>()
                  .HasMaxLength(20);
        });

        // Scheduler leader-election lease table. Primary-key is the
        // well-known name column so the atomic "take the lease" UPDATE predicate can
        // target a single row without any race window.
        modelBuilder.Entity<SchedulerLeaseEntity>(entity =>
        {
            entity.HasKey(e => e.Name);
            entity.Property(e => e.Name).HasMaxLength(100);
            entity.Property(e => e.OwnerInstanceId).HasMaxLength(64);
            entity.HasIndex(e => e.ExpiresAtUtc);
        });

        // Persistent per-job state (last/next run, outcome, duration).
        modelBuilder.Entity<SchedulerJobStateEntity>(entity =>
        {
            entity.HasKey(e => e.JobName);
            entity.Property(e => e.JobName).HasMaxLength(100);
            entity.Property(e => e.LastResult).HasMaxLength(32);
            entity.Property(e => e.LastError).HasMaxLength(2048);
            entity.HasIndex(e => e.NextRunUtc);
        });

        // Notification de-dup log. Unique composite index on
        // (EventType, TargetEntityId, NotificationDate) makes duplicate sends within
        // the same UTC day an atomic DB-level constraint instead of a string hack.
        modelBuilder.Entity<NotificationLogEntity>(entity =>
        {
            entity.HasIndex(e => new { e.EventType, e.TargetEntityId, e.NotificationDate })
                  .IsUnique()
                  .HasDatabaseName("IX_NotificationLogs_EventType_Target_Date");
            entity.Property(e => e.EventType).HasMaxLength(100);
            entity.Property(e => e.TargetEntityId).HasMaxLength(200);
        });

        // SCEP transaction state with unique (CaId, TransactionId)
        // so a duplicate PKCSReq insert raises a DbUpdate exception the service catches and
        // translates to FailInfoBadRequest.
        modelBuilder.Entity<ScepTransactionEntity>(entity =>
        {
            entity.HasIndex(e => new { e.CaId, e.TransactionId }).IsUnique();
            entity.HasIndex(e => e.ExpiresAt);
            entity.HasIndex(e => e.CreatedAt);

            // The request row an approval-gated PKCSReq created, so GetCertInitial can follow the
            // approval to its certificate. SetNull like the ACME order's FinalizedCsr, the same
            // kind of optional link onto the same table: a request row removed under a transaction
            // leaves the transaction to expire on its TTL rather than taking it with it.
            entity.HasOne(e => e.CertRequest)
                  .WithMany()
                  .HasForeignKey(e => e.CertRequestId)
                  .OnDelete(DeleteBehavior.SetNull);
        });

        // CMP transaction state. Unique (CaId, TransactionId) rejects
        // replayed ir/cr/kur. SenderNonce/MessageTime indexed for sweep.
        modelBuilder.Entity<CmpTransactionEntity>(entity =>
        {
            entity.HasIndex(e => new { e.CaId, e.TransactionId }).IsUnique();
            entity.HasIndex(e => e.CreatedAt);
        });

        // Index the CMP reference value so senderKID lookups don't
        // full-scan the enrollment token table.
        modelBuilder.Entity<EnrollmentTokenEntity>(entity =>
        {
            entity.HasIndex(e => e.CmpReferenceValue);
        });

        // Last, because it reads the indexes and the max lengths every block above declared:
        // decide per column whether case matters, rather than letting the server collation decide
        // for all of them the way MySQL did. See TextCaseSensitivity for the reasoning per column.
        TextCaseSensitivity.Apply(modelBuilder);
    }

    // ===========================================================================================
    // TEMPORARY DIAGNOSTIC (CERT-FK-DIAG): trace the source of CA / signing-profile FK corruption.
    //
    // Background: CertificateAuthorities.CertificateId and SigningProfiles.IssuerId are both
    // OnDelete(SetNull) FKs onto Certificates. Deleting a CA's certificate row therefore silently
    // nulls the CA's cert link AND its signing profile's issuer link, orphaning the CA (no cert, no
    // signing profile resolvable via IssuerId == CertificateId). We could not find the offending
    // delete by static analysis, so this trap logs — with a full stack trace — every mutation that
    // can produce that state, the moment it is about to hit the database. Remove once the culprit
    // is identified.
    // ===========================================================================================

    /// <summary>
    /// Whether this context queues no facts for the signer's journal from its tracked changes.
    /// Set by code that writes a database whose schema may be older than this build, which is
    /// what a restore does to the database it has just restored: the queue's table may not be
    /// there yet.
    /// </summary>
    public bool SuppressSignerFacts { get; set; }

    /// <summary>
    /// Saves, after <see cref="StampDefaultExpiryWarnings"/>, <see cref="StampKeyFingerprints"/>, the CERT-FK-DIAG trace and the
    /// facts the changes amount to for the signer's journal
    /// (<see cref="QueueSignerFactsForTrackedChanges"/>), which are written in this same save.
    /// </summary>
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        StampDefaultExpiryWarnings();
        var unfilledRevoked = StampKeyFingerprints();
        LogCertFkCorruptionDiagnostics();
        var queued = !SuppressSignerFacts && QueueSignerFactsForTrackedChanges();
        if (unfilledRevoked)
            Interlocked.Increment(ref _unfilledRevokedVersion);
        var saved = base.SaveChanges(acceptAllChangesOnSuccess);
        if (unfilledRevoked)
            Interlocked.Increment(ref _unfilledRevokedVersion);
        if (queued)
            SignalSignerFactQueued();
        return saved;
    }

    /// <summary>
    /// Saves, after <see cref="StampDefaultExpiryWarnings"/>, <see cref="StampKeyFingerprints"/>, the CERT-FK-DIAG trace and the
    /// facts the changes amount to for the signer's journal
    /// (<see cref="QueueSignerFactsForTrackedChanges"/>), which are written in this same save.
    /// </summary>
    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        StampDefaultExpiryWarnings();
        var unfilledRevoked = StampKeyFingerprints();
        LogCertFkCorruptionDiagnostics();
        var queued = !SuppressSignerFacts && QueueSignerFactsForTrackedChanges();
        if (unfilledRevoked)
            Interlocked.Increment(ref _unfilledRevokedVersion);
        var saved = await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
        if (unfilledRevoked)
            Interlocked.Increment(ref _unfilledRevokedVersion);
        if (queued)
            SignalSignerFactQueued();
        return saved;
    }

    /// <summary>
    /// Gives every certificate being added without its expiry warning instants the ones
    /// <see cref="ExpiryWarningRule"/> computes: from its certificate profile's own settings when
    /// that profile is tracked by this context (inheritance is not resolved here), the defaults
    /// otherwise. Issuance computes them from the effective profile; this covers the rows written
    /// elsewhere: bootstrap, a root CA, mTLS login certificates and test fixtures. An instant
    /// already set is kept.
    /// </summary>
    private void StampDefaultExpiryWarnings()
    {
        foreach (var entry in ChangeTracker.Entries<CertificateEntity>())
        {
            if (entry.State != EntityState.Added)
                continue;
            var c = entry.Entity;
            if (c.ExpiryWarningAt != default && c.ExpiryAlertAt != default)
                continue;
            var profile = c.CertProfile ?? (c.CertProfileId is Guid profileId
                ? ChangeTracker.Entries<CertProfileEntity>().FirstOrDefault(p => p.Entity.Id == profileId)?.Entity
                : null);
            var settings = profile == null ? null : ExpiryWarningSettings.Of(profile);
            var (warningAt, alertAt) = ExpiryWarningRule.Compute(c.NotBefore, c.NotAfter, c.IsCA, settings);
            if (c.ExpiryWarningAt == default)
                c.ExpiryWarningAt = warningAt;
            if (c.ExpiryAlertAt == default)
                c.ExpiryAlertAt = c.ExpiryWarningAt > alertAt ? c.ExpiryWarningAt : alertAt;
        }
    }

    /// <summary>
    /// Counts the saves of a revoked certificate row with no key fingerprint, before and after
    /// each such save commits, so a cached "no unfilled revoked row is left" in this process is
    /// dropped the moment one appears (<c>CompromisedKeyGuard</c>).
    /// </summary>
    public static long UnfilledRevokedVersion => Interlocked.Read(ref _unfilledRevokedVersion);

    private static long _unfilledRevokedVersion;

    /// <summary>
    /// Gives every certificate row being added, or whose certificate is being changed, the
    /// fingerprint of its key (<see cref="CertificateEntity.SubjectPublicKeySha256"/>), and the
    /// component rows of a composite key (<see cref="CertificateKeyComponentEntity"/>) for every
    /// row it reads: an added row (one with a fingerprint already set keeps it and still gets its
    /// components) and a row whose certificate changed (its earlier component rows are replaced).
    /// A row with no certificate yet is left null; one whose certificate cannot be read gets
    /// <see cref="Shared.Signing.KeyFingerprint.Unreadable"/>. Returns whether a revoked row is
    /// saved with no fingerprint, which the caller counts in <see cref="UnfilledRevokedVersion"/>.
    /// </summary>
    private bool StampKeyFingerprints()
    {
        var unfilledRevoked = false;
        foreach (var entry in ChangeTracker.Entries<CertificateEntity>().ToList())
        {
            var c = entry.Entity;
            if (entry.State is not (EntityState.Added or EntityState.Modified))
                continue;
            var changed = entry.State == EntityState.Modified
                && (entry.Property(nameof(CertificateEntity.RawCertificate)).IsModified || entry.Property(nameof(CertificateEntity.Pem)).IsModified);
            var hasCertificate = c.RawCertificate is { Length: > 0 } || !string.IsNullOrWhiteSpace(c.Pem);
            if ((entry.State == EntityState.Added || changed) && hasCertificate)
            {
                var stored = Shared.Signing.KeyFingerprint.TryOfStored(c.RawCertificate, c.Pem);
                if (changed || c.SubjectPublicKeySha256 == null)
                    c.SubjectPublicKeySha256 = stored?.Key ?? Shared.Signing.KeyFingerprint.Unreadable;
                StampComponents(c.CertificateId, stored?.Components ?? [], replace: changed);
            }
            if (c.SubjectPublicKeySha256 == null && c.Revoked)
                unfilledRevoked = true;
        }
        return unfilledRevoked;
    }

    /// <summary>
    /// Tracks the component rows of certificate <paramref name="certificateId"/> as
    /// <paramref name="components"/>: adds those not yet there and, when
    /// <paramref name="replace"/> (its certificate changed), removes the stored ones that are not
    /// among them.
    /// </summary>
    private void StampComponents(Guid certificateId, IReadOnlyList<byte[]> components, bool replace)
    {
        var present = ChangeTracker.Entries<CertificateKeyComponentEntity>()
            .Where(k => k.Entity.CertificateId == certificateId && k.State != EntityState.Deleted)
            .Select(k => k.Entity)
            .ToList();
        if (replace)
        {
            foreach (var stale in CertificateKeyComponents.Where(k => k.CertificateId == certificateId).ToList())
            {
                if (components.Any(n => n.AsSpan().SequenceEqual(stale.KeySha256)))
                {
                    if (!present.Contains(stale))
                        present.Add(stale);
                    continue;
                }
                CertificateKeyComponents.Remove(stale);
                present.Remove(stale);
            }
        }
        foreach (var component in components)
        {
            if (present.Any(k => k.KeySha256.AsSpan().SequenceEqual(component)))
                continue;
            var row = new CertificateKeyComponentEntity { CertificateId = certificateId, KeySha256 = component };
            CertificateKeyComponents.Add(row);
            present.Add(row);
        }
    }

    /// <summary>
    /// CERT-FK-DIAG: scans the change tracker for the three mutations that corrupt a CA's identity
    /// — (1) a Certificate row being deleted (cascades SET NULL onto any referencing CA / signing
    /// profile), (2) CertificateAuthorities.CertificateId being set to null, (3) SigningProfiles.IssuerId
    /// being set to null — and logs each with the originating stack trace. Wrapped in try/catch so a
    /// diagnostic failure can never break a real persistence operation.
    /// </summary>
    private void LogCertFkCorruptionDiagnostics()
    {
        try
        {
            var logger = this.GetService<ILoggerFactory>()
                ?.CreateLogger("ModularCA.Database.CertFkDiagnostics");
            if (logger == null)
                return;

            foreach (var entry in ChangeTracker.Entries<CertificateEntity>())
            {
                if (entry.State != EntityState.Deleted)
                    continue;
                var c = entry.Entity;
                logger.LogWarning(
                    "[CERT-FK-DIAG] Certificate being DELETED — CertificateId={CertId} Serial={Serial} Subject={Subject} IsCA={IsCA}. " +
                    "This SET NULLs any CertificateAuthorities.CertificateId / SigningProfiles.IssuerId referencing it.\nOrigin stack:\n{Stack}",
                    c.CertificateId, c.SerialNumber, c.SubjectDN, c.IsCA, Environment.StackTrace);
            }

            foreach (var entry in ChangeTracker.Entries<CertificateAuthorityEntity>())
            {
                if (entry.State != EntityState.Modified)
                    continue;
                var prop = entry.Property(nameof(CertificateAuthorityEntity.CertificateId));
                if (prop.IsModified && prop.CurrentValue == null && prop.OriginalValue != null)
                {
                    logger.LogWarning(
                        "[CERT-FK-DIAG] CertificateAuthority.CertificateId being NULLED — CaId={CaId} Name={Name} previousCertId={Old}.\nOrigin stack:\n{Stack}",
                        entry.Entity.Id, entry.Entity.Name, prop.OriginalValue, Environment.StackTrace);
                }
            }

            foreach (var entry in ChangeTracker.Entries<SigningProfileEntity>())
            {
                if (entry.State == EntityState.Deleted)
                {
                    logger.LogWarning(
                        "[CERT-FK-DIAG] SigningProfile being DELETED — ProfileId={Pid} Name={Name} IssuerId={Issuer}.\nOrigin stack:\n{Stack}",
                        entry.Entity.Id, entry.Entity.Name, entry.Entity.IssuerId, Environment.StackTrace);
                    continue;
                }
                if (entry.State != EntityState.Modified)
                    continue;
                var prop = entry.Property(nameof(SigningProfileEntity.IssuerId));
                if (prop.IsModified && prop.CurrentValue == null && prop.OriginalValue != null)
                {
                    logger.LogWarning(
                        "[CERT-FK-DIAG] SigningProfile.IssuerId being NULLED — ProfileId={Pid} Name={Name} previousIssuerId={Old}.\nOrigin stack:\n{Stack}",
                        entry.Entity.Id, entry.Entity.Name, prop.OriginalValue, Environment.StackTrace);
                }
            }
        }
        catch
        {
            // A diagnostic must never break a real save.
        }
    }
}