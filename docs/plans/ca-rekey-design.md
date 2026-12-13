# CA re-key, cross-certification and system key re-key: design

Status: **decided** (2026-12-05; the owner accepted the recommendation of each of D1 to D6,
section 11). Roadmap items Q1.1, Q1.2 and Q1.3 of `docs/plans/post-quantum-roadmap.md`. The build
order is section 10. Written from a read of the code on `0.4.7-dev`; where it
says how the code works today it names the type and method, and what could not be determined is
marked "not verified".

## 0. What the code does today (the facts the design rests on)

| # | Fact | Where |
|---|---|---|
| F1 | A CA is a `CertificateAuthorities` row; `CertificateId` names its one current certificate. `CaCertificates` records every certificate a CA has had with `KeyId` (SHA-256 of SPKI), `Origin` (`Initial`, `Renewal`), `SupersededAt`. | `ModularCA.Shared/Entities/CertificateAuthorityEntity.cs`, `ModularCA.Shared/Entities/CaCertificateEntity.cs` |
| F2 | Renewal moves, in one transaction, `CertificateAuthorities.CertificateId`, `SigningProfiles.IssuerId`, `CrlConfigurations.CaCertificateId`, `CaServiceUrls.CaCertificateId` to the new certificate. | `CaCertificateRenewalService.RenewAsync` in `ModularCA.Core/Services/CaCertificateRenewalService.cs` |
| F3 | Issuance chooses the CA key through the signing profile: `SigningProfiles.IssuerId` is a certificate id, and the key reference is `new KeyRef(thatCertificateId)`. | `CertificateIssuanceService.ResolveCaAsync` and the caller above it, `ModularCA.Core/Services/CertificateIssuanceService.cs` |
| F4 | The signer classifies a key as `KeyKind.Ca` only when a CA row's `CertificateId` is that certificate; any other `IsCA` certificate is `KeyKind.Unknown` and signs nothing. `ListKeysAsync` lists only what CA rows name. Classification is cached 60 s. | `InProcessSigningService.ClassifyAsync`, `ListKeysAsync`, `JudgeSign` in `ModularCA.Keystore/Signing/InProcessSigningService.cs` |
| F5 | A generated key is held in memory only (`_pending`) until `CommitKeyAsync`; a signer restart loses it. `PendingKey.MayBecomeCa => Purpose == Ceremony && CaId == null`. A `cA=TRUE` certificate is signed only for such a pending key (`JudgeCertificate`, `JudgePendingData`). `RetireKeyAsync` refuses a committed key (`OperationUnsupported`). | same file |
| F6 | Ceremonies that license an X.509 key are the fixed sets `KeyManagementCeremonies` / `X509KeyCeremonies` (`CreateRootCA`, `CreateIntermediateCA`). | `InProcessSigningService.JudgeCeremonyAsync` |
| F7 | The renewal judgment requires the subject key to be the key of a CA's current certificate and "the signing key signed the certificate being renewed". | `InProcessSigningService.JudgeCaCertificateRenewalAsync` in `ModularCA.Keystore/Signing/InProcessSigningService.CaRenewal.cs` |
| F8 | A CRL lists what was issued under the certificates of one CA over one key (`IssuerChainResolver.SameKeyCaCertificateIdsAsync`). The CRL number is the maximum over `Crls.IssuerName` plus one, so it is one sequence per issuer name already. Each CRL carries AKI and, whenever the CA has a base URL, a critical IssuingDistributionPoint whose `distributionPoint` is the CDP URL. One `Crls` row per schedule is updated in place. `ResolveCaKeyAsync` throws when no CA row names the certificate. No CRL carries an AIA extension. | `CrlService.GenerateCrlOnceAsync`, `AddIssuingDistributionPoint`, `ResolveCaKeyAsync` in `ModularCA.Core/Services/CrlService.cs` |
| F9 | CDP, AIA and OCSP URLs are `{base}/crl/{label}`, `{base}/ca/{label}`, `{base}/ocsp`; the label is found by `CertificateAuthorities.CertificateId == caCertificateId` and falls back to the serial when no CA row names the certificate. `/ca/{x}` and `/crl/{x}` resolve `x` as a serial first, then a label; `/crl/{x}/delta` exists. Labels match `^[a-z0-9][a-z0-9-]{0,62}$`. | `CaServiceUrlService.ResolveForCaAsync` (`ModularCA.Core/Services/CaServiceUrlService.cs`), `PublicShortUrlController.ResolveCaCertAsync` (`ModularCA.API/Controllers/v1/Public/PublicShortUrlController.cs`), `CaLabelRules` |
| F10 | The signer's journal keeps one CRL stream per `caKey`: the number must rise and a dropped serial must be shown expired by a certificate that verifies under that same key. Revocation facts name the issuer key of the leaf's `IssuerCertificateId`. | `SignerJournal.JudgeCrlAsync`, `InProcessSigningService.UnprovenDropsAsync`, `ModularCADbContext.SignerFacts` |
| F11 | OCSP finds the CA by issuer name hash and key hash over `IKeystoreCertificates.GetSigners()`; the responder is the CA row's single `OcspResponderCertificateId` and must be issued and signed by the matched CA certificate (`OcspResponderRules.IssuerProblem`). With a remote signer `GetSigners()` is only each CA row's current certificate. | `OcspResponderService.ResolveSigningCaAsync`, `TryResolveDelegatedResponderAsync` (`ModularCA.Core/Services/Ocsp/OcspResponderService.cs`); `DatabaseKeystoreCertificates.Refresh` |
| F12 | Every product validator that proves "issued by this CA" takes the CA's one current certificate as the only anchor: `MtlsChainValidator.ValidateAgainstCredentialCaAsync`, the EST re-enroll issuer proof in `EstService` (the signing profile's issuer), SCEP renewal, and `MtlsTrustAnchors.SeedFromDatabase` (read once at start). `MtlsCredentials.SigningCaId` is a CA id. | `ModularCA.API/Services/MtlsChainValidator.cs`, `ModularCA.Core/Services/Est/EstService.cs`, `ModularCA.API/Startup/MtlsTrustAnchors.cs` |
| F13 | `ManagedChainValidator` decides issuance by name and signature (a key identifier decides nothing), searches a caller-supplied pool, and treats self-issued certificates as RFC 5280 does for path length and name constraints. | `ModularCA.Shared/Signing/ManagedChainValidator.cs` (`Search.Issued`, `NotAnIssuer`, `NameConstraintFailure`) |
| F14 | The product writes AKI as the key identifier only (`X509ExtensionUtilities.CreateAuthorityKeyIdentifier(SubjectPublicKeyInfo)`), in leaves, CA certificates and CRLs. | `CertificateBuilderService`, `CaCreationService.SelfSignRootAsync`, `CrlService` |
| F15 | EST `cacerts` walks the signing profile's issuer upward; CMP `genm` always answers `id-it-caCerts` with every signer of the instance. I found no ACME alternate-chain support. | `EstService.GetCaCertsAsync`, `CmpService.HandleGeneralMessage`, `EnrollmentPipeline.ChainAsync` |
| F16 | A committed key is appended to `ca-certs.keystore` and its certificate to `ca-trust.keystore`; each file is rewritten whole and signed by the key whose SPKI is pinned in `Keystores.SigningCaSpkiSha256` (MAC under the secondary passphrase). A keystore only grows (`EntryCount`); there is no entry removal; entries are untyped payloads read as PKCS#8 or certificates. | `FileKeystorePersistence.Append`, `ResolveSigner`; `KeystoreService.AppendEntries`; `ModularCA.Shared/Entities/KeystoreEntryEntity.cs` |
| F17 | "The system key" is defined by that pin, not by the CA row. The journal's system key, the checkpoint key family and the secret-wrap key all follow the pin. At a segment start `JournalWriter.ReconcileKey` writes `CheckpointKeyChanged`; when the signer still holds the old system key it adds the old key's signature over the new one (payload keys 21, 22). | `SignerJournalKeys.Options` (`ModularCA.Keystore/Signing/SignerJournalKeys.cs`), `ModularCA.Journal/JournalWriter.cs`, `InProcessSigningService.ResolveWrappingKey` |
| F18 | The signer channel never validates a chain: each side pins the other's leaf SPKI, one pin per side (`SignerConfig.PinnedServerSpki`, `PinnedClientSpki`). The identity CA and both leaves are ECDSA P-256, made with the .NET request API, kept as PKCS#12 files outside the keystore. | `ModularCA.Signer/Identity/SignerIdentity.cs`, `ModularCA.API/Startup/SignerIdentityCommands.cs` |
| F19 | An intermediate created by the product has `pathLenConstraint = 0` (`CaCreationService.CreateIntermediateAsync` stamps `MaxPathLength = 0`), so only roots have subordinate CAs unless bootstrap made a deeper tree. | `ModularCA.Core/Services/CaCreationService.cs` |
| F20 | Journal record types 1-7, 16-21, 32-37 have fixed meaning. 5, 18, 19, 48 (key operations), 49, 50, 51, 64, 80 are reserved and unwritten. A reader skips an unknown type after checking its hash. `JournalSignatures.IsKnownAlgorithm` has no composite name. | `ModularCA.Journal/JournalFormat.cs`, `JournalSignatures.cs`, `docs/architecture/signer-journal.md` §5-6 |

Consequence of F4, F8, F9, F11, F12 taken together: if re-key were built as "renewal with another key", then at the moment the CA row moved, the old key would sign nothing (no more CRLs), the old key's CRL would change its distribution-point name from the label to a serial (breaking RFC 5280 §6.3.3(b)(2)(i) for every certificate already issued), OCSP for old-key certificates would answer unauthorized, and every certificate sign-in, mTLS handshake and EST re-enrollment with a certificate issued before the re-key would be refused. The design below is mostly about not doing that.

## 1. Data model

### 1.1 What identifies a CA across a re-key

`CertificateAuthorities.Id` (the journal's `ca`, payload key 1), with `Name`, `Label` and the subject DN. Never a certificate id, a serial or a key. Tables that mean "the CA" already use the CA id (`MtlsCredentials.SigningCaId`, `CaGroups.MtlsSigningCaId`, `CaProtocolConfigs.CaId`, `RevokedSerialTombstones.CertificateAuthorityId`). Tables that mean "this key of the CA" use a certificate id (`SigningProfiles.IssuerId`, `CrlConfigurations.CaCertificateId`, `CaServiceUrls.CaCertificateId`, `Certificates.IssuerCertificateId`, `RevokedSerialTombstones.CaCertificateId`); they stay as they are and gain a defined owner, the key generation.

### 1.2 New table `CaKeyGenerations` (entity `CaKeyGenerationEntity`)

One row per key a CA has had. The name avoids the existing static class `CaKeys` in `IssuanceNotes.cs`.

| Column | Type | Meaning |
|---|---|---|
| `Id` | Guid (v7) | |
| `CertificateAuthorityId` | Guid FK | the CA |
| `Generation` | int | 1 for the key the CA was created with, then 2, 3 |
| `KeyId` | varchar(64) | SHA-256 of SPKI, lower hex: the journal's `caKey` |
| `KeyAlgorithm` | varchar(64) | product name, for display and the readiness report |
| `State` | varchar(20) | `Pending`, `Staged`, `Active`, `RevocationOnly`, `Retired`, `Abandoned` |
| `HeadCertificateId` | Guid | the certificate of this key under which its CRL schedules and service URLs are kept (and, while `Active`, the signing profiles). Renewal moves it. |
| `OcspResponderCertificateId`, `TsaCertificateId`, `CmpSigningCertificateId` | Guid? | the helper certificates issued under this key |
| `KeyStorageType`, `HsmKeyLabel` | as on the CA row | per key, because a re-key may change the backend |
| `PendingKeyRef` | Guid? | the signer's reference to the generated key until it is committed |
| `PlanJson` | text | the approved parameters (algorithm, validity, link validity, options), so a run without a ceremony row is still resumable |
| `RekeyCeremonyId`, `RetireCeremonyId` | Guid? | |
| `StagedAt`, `ActivatedAt`, `SupersededAt`, `RetiredAt` | timestamp? | |
| `FinalCrlNumber`, `FinalCrlNextUpdate` | bigint?, timestamp? | the last CRL of a retired key |
| `Actor` | varchar(255) | |

Indexes: unique (`CertificateAuthorityId`, `Generation`); unique (`CertificateAuthorityId`, `KeyId`); filtered unique on `CertificateAuthorityId` where `State = 'Active'`; filtered unique on `CertificateAuthorityId` where `State in ('Pending','Staged')` (one re-key in flight per CA).

The CA row keeps `CertificateId`, `OcspResponderCertificateId`, `TsaCertificateId`, `CmpSigningCertificateId`, `KeyStorageType`, `HsmKeyLabel`: they always mirror the `Active` generation, so every existing reader stays correct. Rejected alternative: state columns on `CaCertificates`. State belongs to a key, and a renewed key has several certificate rows; duplicating state across them invites disagreement.

### 1.3 `CaCertificates` changes

- `Kind` varchar(20), default `Primary`: `Primary` (a certificate the CA is known by: self-signed for a root, parent-issued for an intermediate), `LinkOldWithNew`, `LinkNewWithOld`, `Cross`.
- `SignerKeyId` varchar(64), nullable: SHA-256 of the SPKI of the key that signed it.
- `IssuerCertificateAuthorityId` Guid?, for `Cross` rows (Q1.2): the CA whose key signed.
- `WithdrawnAt` timestamp?: when a link or cross certificate stopped being served.
- `Origin` gains `Rekey` and `Recertification` (a new certificate for an unchanged key from the parent's new key).

Readers that mean "certificates the CA signs under" (`IssuerChainResolver.CaCertificateIdsAsync`, `SameKeyCaCertificateIdsAsync`, `CaCertificateHistory.RegisterRenewedAsync`) filter `Kind = Primary`. Ownership readers (`OwnerOf`, `RecordedOwner`) take every kind.

### 1.4 What a certificate row records about the key that signed it

Nothing new. `Certificates.IssuerCertificateId` already names the issuer certificate current at issuance, and that row's `CaCertificates.KeyId` is the key. The invariant to state and test: `IssuerCertificateId` always names a `Primary` certificate of the generation whose key signed. For the new certificates: `OldWithNew.IssuerCertificateId` = the new generation's head; `NewWithOld.IssuerCertificateId` = the old generation's head; a `Primary` root certificate links to itself (as `IssuerChainResolver.IsRoot` expects); a cross-certificate links to the issuing CA's head.

One precondition follows. Rows with a null `IssuerCertificateId` are attributed by issuer DN (`CrlService`, `ModularCADbContext.SignerFacts.IssuerByName`, `IssuerChainResolver.UnambiguousIssuerDnAsync`), which is ambiguous once a name has two keys. Re-key is refused while the CA has any such row; `IssuerCertificateBackfill` (which adopts by issuer signature) is run first. After a re-key the DN fallback applies to generation 1 only.

### 1.5 Other tables

- `CrlConfigurations`, `CaServiceUrls`: unchanged shape; rows exist per generation, keyed by that generation's `HeadCertificateId`. `Crls.IssuerName` and its unique index (`IssuerName`, `CrlNumber`) are unchanged: both keys draw numbers from the one sequence (F8).
- `KeyCeremonies`: new operation types `RekeyCa`, `RetireCaKey`, `CrossCertifyCa` with parameter classes `RekeyCaCeremonyParameters`, `RetireCaKeyCeremonyParameters`, `CrossCertifyCeremonyParameters` in `ModularCA.Shared/Models`, beside `RenewCaCertificateCeremonyParameters`.
- `Keystores` (Q1.3): `NextSigningCaSpkiSha256` varchar(64) nullable, covered by a version 3 row MAC.

### 1.6 Migration

One additive EF migration: the table, the columns, defaults (`Kind = 'Primary'`). The generation-1 rows cannot be written in SQL (the key id is a hash of the public key, as the `CaCertificates` migration already found), so `CaCertificateHistory.EnsureInitialRowsAsync` gains `EnsureGenerationRowsAsync`: for each X.509 CA, one row `Generation = 1`, `State = Active`, `HeadCertificateId = CertificateAuthorities.CertificateId`, helper ids and storage copied from the CA row, `SignerKeyId` filled on its `CaCertificates` rows. It runs under the same rule as today (`ModeOperation.Fact`, not in DR mode). While a CA has no generation row every reader behaves as now: one key, the CA row's.

## 2. The procedure (Q1.1)

### 2.1 States

`Pending` (rows written, key not yet durable) → `Staged` (key committed; signs only `OldWithNew`) → `Active` (the issuing key) → `RevocationOnly` (signs CRLs and its own responder certificates) → `Retired` (signs nothing). `Abandoned` is the end of a re-key that was aborted before activation.

### 2.2 Who acts

As renewal (`AdminCaController.RenewCertificate`): `POST /api/v1/admin/authorities/{caId}/rekey`, frozen outside full mode (`ModeOperation.Frozen`, asked again inside the service), step-up bound to the CA (new `StepUpOps.RekeyCa`), a system administrator for a root or an instance CA, `ca.manage` in the space for an intermediate. Where the CA's scope has `RequireKeyCeremony`, the call opens a `RekeyCa` ceremony; quorum is the stricter of the scope's `CeremonyRequiredApprovals` and the CA administrator group's `RequiredQuorum` (add `RekeyCa` and `RetireCaKey` to the renewal branch of `KeyCeremonyService.ResolveQuorumAsync`). For an intermediate the ceremony is the child's scope's, as for renewal; the parent's key signs under it. Where the scope waives ceremonies the call runs directly and `CaKeyGenerations.PlanJson` is the durable record. Rejected alternative: always require a ceremony. With one administrator no ceremony can be opened (`SingleAdministratorCeremonyTests`), and such an install would have no migration path at all.

### 2.3 Steps

New node service `CaRekeyService` (`ModularCA.Core/Services/CaRekeyService.cs`): `PlanAsync`, `StageAsync`, `ActivateAsync`, `AbortAsync`, `RetireOldKeyAsync`, `ReconcileAsync`. New signer partial `InProcessSigningService.CaRekey.cs`.

**R0 Plan.** Refuses: an SSH CA; a revoked or disabled CA; a generation already `Pending` or `Staged`; a parent that is not `Active`, enabled and able to sign a CA (`CaCreationService.MaySignSubordinateCa`); a key the rule for a new CA refuses (`CaKeyPolicy.RefusalForNewCa`); for an intermediate, a key the parent's signing profile or the CA's certificate profile does not list (`CaCreationService.EnsureProfilesAdmitCaKey`, with the profile of the current certificate row, else `SystemCertProfiles.MainCa`); a CA with no public base URL (without it certificates carry no CDP and CRLs no IDP, and two CRLs of one name could not be told apart); rows with null `IssuerCertificateId` (1.4); a PKCS#11 key (first version). Returns advisories that must be acknowledged, kept in the ceremony like `RenewalAdvisory`: SCEP enabled on the CA and the new key not RSA (SCEP stops at activation); the CA is a group's mTLS signing CA or serves EST with client certificates and the new key is post-quantum (the roadmap's measured TLS failure applies to every certificate issued afterwards); the CA or one below it issues the console's Web TLS certificate (Q1.6); validity advisories from `CaKeyPolicy.ValidityAdvisories`.

**R1 Stage** (the ceremony's Execute; `StageAsync(caId, plan, ceremonyId, actor)`), all inside one signer session because of F5:

| Step | Node | Signer | Written |
|---|---|---|---|
| G1 | `GenerateKeyAsync(KeySpec(alg, size, Usage: "ca-rekey"), Ceremony context naming the CA and the ceremony)` | generates K2, holds it pending, bound to the CA being re-keyed | signer audit |
| G2 root | builds the new self-signed certificate from the current one: same subject bytes, every extension repeated except SKI and AKI, new serial, validity from the plan; signs with the pending key | `JudgePendingData`: a re-key pending key self-signs once a `cA=TRUE` certificate whose subject is the CA's current subject byte for byte, whose extensions repeat the current certificate's (reuse `JudgeRenewedExtensions` with SKI and AKI exempt), ending when the ceremony says | journal `Certificate` (16) |
| G2 intermediate | builds the same from the current certificate, with AKI, CDP and AIA from the parent's current URLs; signs with the parent's `Active` key under purpose `CaRekey` | `JudgeCaRekeyAsync`: subject key is a re-key pending key for CA X; X's row names the signing CA as parent; subject equals X's; extensions as renewal allows for an intermediate; path length below the parent's; validity inside the parent's; the ceremony binds CA, current certificate id, algorithm and end of validity | journal `Certificate` |
| G3 | transaction 1: `Certificates` row; `CaCertificates` (`Kind = Primary`, `Origin = Rekey`); `CaKeyGenerations` (`State = Pending`, `PendingKeyRef`, `PlanJson`, `Generation = n+1`) | | DB |
| G4 | `CommitKeyAsync(pendingRef, newCertificateId, ceremony)` | `JudgeCommitOwnerAsync` finds the owning CA through `CaCertificates` as well as the CA row; appends key and certificate to the keystore files; journals `KeyOperation` committed | keystore, journal 48 |
| G5 | transaction 2: `State = Staged`, `StagedAt` | | DB |
| G6 root only | builds `NewWithOld` (subject key K2, signed by K1) and, when the plan asks for it, `OldWithNew` (subject key K1, signed by K2), both under purpose `CaRekey`; rows with `Kind = LinkNewWithOld` / `LinkOldWithNew` | both keys are committed keys of the same CA: the signing key's generation and the subject key's generation must be adjacent, one `Active` and one `Staged`; issuer = subject = the CA's subject; extensions repeat the CA's; validity as section 5.3; each link is signed once per staging | journal `Certificate` ×2 |
| G7 | `MarkExecutedAsync`; audit `CaRekeyStaged` | | |

The link certificates are signed after the commit, by two durable keys, deliberately. Rejected alternative: sign them while K2 is pending, as RFC 4210's list order suggests. Then a crash between signing and commit would leave certificates for a key that no longer exists, and they could not be made again.

**R2 Distribute** (the operator, no deadline). From `Staged` on, `NewWithNew` and the links are served by serial at `/ca/{serial}`, in EST `cacerts`, and as a downloadable bundle on the CA's page. The old key still issues. This is the period in which relying parties are given the new anchor.

**R3 Activate** (`ActivateAsync`; step-up, the same role; no second quorum, the ceremony approved the change and its parameters may say `ActivateOnExecute`):

1. Signer: `ActivateCaKeyAsync(new KeyRef(newHead), context)`. The signer checks the new generation is `Staged` and held, the old is `Active`, for a root that `NewWithOld` exists, journals `KeyOperation` activated (K2) and revocation-only (K1), and drops its classification cache for both.
2. Node, one transaction: `CertificateAuthorities.CertificateId` and the three helper ids move; the old generation row keeps the old helper ids and becomes `RevocationOnly`; the new becomes `Active`; `SigningProfiles.IssuerId` moves to the new head; `CrlConfigurations` rows are copied for the new head (same schedule; `LastCrlNumber` carried); `CaServiceUrls` row copied; the old `CaCertificates` head row gets `SupersededAt`.
3. Afterwards, each repeatable: `CaCreationService.ReissueInfrastructureCertsAsync` for the new key with `revokeSuperseded: false` for the OCSP responder (the old responder keeps answering for the old key) and superseded for the timestamp and CMP signers; first full CRL of the new key; `IKeystoreCertificates` and the mTLS and EST anchor sets told at once.

Signer first, database second, because the signer's state never goes back and the database follows it. If the process stops between 1 and 2, issuance is refused (the profile still names the old key, which no longer signs certificates) until `ReconcileAsync`, run at node start and from the CA's page, reads the states from `ListKeysAsync` and completes step 2. Nothing wrong can be signed in that gap.

**R4 Re-certify subordinates** (a root only; one action per child, or all). Each child gets a new certificate over its unchanged key from the root's new key: `CaCertificateRenewalService` gains `RecertifyAsync(childCaId, ...)`, `Origin = Recertification`, the same validity end by default (the "must end later" rule of `EnsureExtends` does not apply). The signer's renewal judgment (F7) changes one check: the current certificate must have been signed by a key of the parent the CA row names, any generation, and the signing key must be that parent's `Active` key. After this, a client that trusts only `NewWithNew` validates every leaf below a child without `OldWithNew`, and a client that trusts only `OldWithOld` keeps the child's earlier certificate.

**R5 Reissue leaves.** Q1.5; nothing here depends on it except retirement.

**R6 Retire the old key.** Section 6.

### 2.4 Stopping between steps

| Stops after | State found | Resume | Abort |
|---|---|---|---|
| G1 or G2 | nothing in the database; a pending key in the signer, or none after a signer restart | execute again: a new key | `RetireKeyAsync` on the pending key (as `CaCreationService.RetireQuietlyAsync`) |
| G3 | `Pending` row | execute again: `CommitKeyAsync(PendingKeyRef)`. If the signer answers `UnknownKey` (it restarted), the row becomes `Abandoned` and staging starts over under the same ceremony, still approved | `AbortAsync` |
| G4 | `Pending` row, key durable | transaction 2 | `AbortAsync` |
| G5, G6 | `Staged`, links missing or partial | G6 is idempotent per `Kind` | `AbortAsync` |
| R3 step 1 | signer ahead of the database | `ReconcileAsync` | not abortable: the old key no longer issues |
| R3 step 2 | `Active` / `RevocationOnly`, helpers or CRL missing | repeat step 3 | - |

`AbortAsync` (before activation only): the generation becomes `Abandoned`; the signer journals `KeyOperation` abandoned and the key signs nothing from then on; `NewWithOld` is revoked and appears on the old key's CRL; the new self-signed certificate and `OldWithNew` are marked withdrawn and are no longer served (their issuer key will never sign a CRL). The key stays in the keystore (F16). A ceremony executes once; a new re-key needs a new ceremony.

A restore of an archive from before the re-key onto the same host is the one case where state must go back: the database says K1 is `Active`, the journal says `RevocationOnly`, and K2 is not in the restored keystore. Rule: the signer accepts the lower database state for a key only when the journal's newest `RestoreMarker` (35) is later than the key's last `KeyOperation` record and the keystore does not hold the later generation's key. A `Retired` key is never brought back.

### 2.5 Q1.2 and Q1.3 procedures

Sections 8 and 9.

## 3. Which key signs what

| What | Before activation | After activation, old key `RevocationOnly` | After retirement |
|---|---|---|---|
| New end-entity and CA certificates | K1 | K2 only. K1 is refused by the signer. | K2 |
| Full and delta CRL for certificates K1 issued | K1 | **K1**, at the address those certificates carry (`{base}/crl/{label}` and `/delta`), same IDP name, same schedule | K1's last CRL, static, until its `nextUpdate` |
| Full and delta CRL for certificates K2 issues | - | K2, at `{base}/crl/{label}.g2` | K2 |
| CRL numbers | one sequence for the issuer name (F8). Each key's own stream rises, which is all the journal checks (F10). | | |
| OCSP for K1's certificates | K1's responder | K1's responder (its certificate was issued by K1); K1 may issue its responder a new certificate | K1's last responder certificate, until it expires |
| OCSP for K2's certificates | - | a responder issued by K2 | same |
| Timestamps | K1's TSA | K2's TSA; K1's TSA certificate is revoked as superseded and its key signs nothing | K2's |
| CMP protection | K1's CMP signer (or K1) | K2's CMP signer | K2's |
| SCEP | K1 | K2 if RSA, else refused (`ScepRequiresRsaKey`) | |
| Helper keys under K2 | - | by the existing rule, `CaCreationService.ResolveTsaKeyAlgorithmForParent` (ML-DSA of the composite's level under a composite key; the F6 finding of the roadmap still applies) | |

**Why two CRLs and not one taken over by the new key.** RFC 5280 does not require a CRL to be signed with the key that signed the certificate (§5.2.1 and §4.2.1.1 foresee an issuer with several keys "due to changeover"), and §6.3.3(f) lets a relying party build a path to the CRL signer from the same trust anchor. So a takeover is legal. It fails in practice for this release's purpose: a relying party that cannot verify ML-DSA or a composite cannot verify a CRL signed by the new key, nor a responder certificate signed by it, however the path is built; and OpenSSL, unless extended CRL support is switched on, only accepts a CRL signer found in the certificate's own chain (from my knowledge of OpenSSL, not verified here). RFC 6960 §4.2.2.2 is stricter still for OCSP: a delegated responder's certificate is "issued directly by the CA that issued the certificate in question", which clients check against the issuing key. So during the overlap the old key keeps serving revocation for what it issued, and nothing else. This is also what the code was prepared for: the journal's stream per `caKey`, `SameKeyCaCertificateIdsAsync` leaving out other keys, and the "Re-key, later" section of `docs/architecture/ca-certificate-renewal.md`.

**Why the two CRLs cannot be confused.** Each carries the critical IDP with its own distribution-point URL (F8), and each certificate's CDP names the URL of the key that signed it, so §6.3.3(b)(2)(i) binds a CRL to its own population. This is why R0 requires a base URL.

**What "the old key signs only its last CRL" means precisely.** Between activation and retirement the old key signs CRLs for its own certificates (and its responder's certificate). Its last CRL is the one signed at retirement (section 6): it lists every certificate the key issued that is not expired, all of them revoked by then, and its `nextUpdate` is the latest `notAfter` among them. Being complete and final, it needs no successor, and a relying party holding an old-key certificate uses it (or the old responder) for as long as that certificate could matter.

**URL forms.** `CaServiceUrlService.ResolveForCaAsync` resolves the generation of the certificate id it is given: generation 1 uses `{label}` (it must: issued certificates carry it), generation n uses `{label}.g{n}`. A dot cannot occur in a label or a hex serial (F9), so `PublicShortUrlController.ResolveCaCertAsync` needs one more rule and no new route. `/ca/{label}` therefore keeps serving the generation-1 certificate, as the AIA of every certificate that key signed requires (RFC 5280 §4.2.2.1). `IssuerChainResolver.CurrentSameKeyCertificateIdAsync` becomes "the head of the generation that owns this certificate's key", which also repairs the case it declines today.

## 4. Relying parties and the product's own validators

**AKI and SKI.** With key-identifier-only AKI (F14), the four root certificates sort themselves: `OldWithOld` SKI=K1 AKI=K1; `NewWithNew` SKI=K2 AKI=K2; `OldWithNew` SKI=K1 AKI=K2; `NewWithOld` SKI=K2 AKI=K1. A leaf from K2 leads by AKI to `NewWithNew` or `NewWithOld`. Nothing in the product may start writing issuer-and-serial into AKI; a re-certified child would stop matching.

**The product's validators.** New helper `CaKeyRing` (`ModularCA.Core/Helpers/CaKeyRing.cs`): `InServiceAnchorsAsync(caId)` returns the head certificate of every generation in `Active` or `RevocationOnly`; `GenerationOfCertificateAsync`; `HeadOfAsync`. "Issued by this CA" becomes "chains to one of its in-service heads":

- `MtlsChainValidator.ValidateAgainstCredentialCaAsync`, the EST re-enroll proof in `EstService`, SCEP and MSAE renewal: validate against each in-service head in turn (a new `X509ChainValidationUtil.ValidateAgainstAnyAnchor` overload); the revocation scope afterwards is the same-key scope of the anchor that matched. Without this, the clients that most need to re-enroll are the ones refused.
- `MtlsTrustAnchors.SeedFromDatabase` and `EstTrustAnchorCache`: load every in-service head. `MtlsTrustAnchors` is read once at start today; activation must refresh it (or the release note says restart). An operator-supplied `Mtls.TrustedCaCertPaths` list naming the old certificate is the operator's to extend; the readiness check reports a re-keyed CA whose new head is not among the loaded anchors.
- `DatabaseKeystoreCertificates.GetSigners`: every in-service head, so OCSP finds the old key with a remote signer too.
- `ManagedChainValidator`: no change. It already walks `leaf → NewWithOld → OldWithOld` when `NewWithOld` is in the pool, and exempts self-issued certificates from path length and name constraints (RFC 5280 §6.1.4(l), §6.1.3(b)). Tests must pin this.
- Revocation "adoption by issuer signature" (`IssuerCertificateBackfill`): verifies a signature, so it picks the right generation; it must try every generation head of the name.
- A bare-serial revocation (`RevokedSerialService`) for a CA with two in-service generations writes a tombstone under each; listing a serial a key never issued is harmless.

**What each endpoint serves.**

| Endpoint | Staged | Active with old `RevocationOnly` | After retirement |
|---|---|---|---|
| `/ca/{label}` | generation-1 head | generation-1 head | same |
| `/ca/{label}.g2` | new head | new head | same |
| `/ca/{serial}` | any CA certificate, links included | same | withdrawn links answer 404 |
| EST `cacerts` (`EstService.GetCaCertsAsync`), root in rollover | `OldWithOld`, `NewWithNew`, `OldWithNew`, `NewWithOld`, then the chain | the same set (RFC 7030 §4.1.3) | `NewWithNew` and the chain |
| EST `cacerts`, intermediate re-keyed | chain with the current head; the new head by serial | chain with the new head | same |
| Enrollment chains (`EnrollmentPipeline.ChainAsync`: ACME, EST, CMP, SCEP, MSAE) | as today | the issuer chain, plus `NewWithOld` appended while it is valid and not withdrawn (a per-CA switch, default on) | the issuer chain |
| CMP `extraCerts` | as today | signer certificate, issuer, `NewWithOld` | as today |
| PKCS#12 export, admin and user chain download (`IssuerChainResolver.ResolveAsync`) | by the leaf's `IssuerCertificateId`: the certificate of the key that signed it. No change. | | |
| Console | a Keys panel on the CA page: generations, states, heads, links, with the bundle download | | |

Appending `NewWithOld` gives one chain that both anchor populations accept: a client with the new anchor finds it in its trust store first and ignores the extra certificate; a client with the old anchor reaches `OldWithOld` through it. The self-signed `NewWithNew` is never sent in a chain. ACME `Link: rel="alternate"` (RFC 8555 §7.4.2) for the plain chain, and the CMP root update message (`id-it-rootCaCert` request, `id-it-rootCaKeyUpdate` answer, RFC 9480/9483), are later slices; `CmpService.HandleGeneralMessage` answers every `genm` with `id-it-caCerts` today and would need to read the request's info type first.

**OS engines with two certificates of one name.** Windows builds and ranks several paths; OpenSSL does not backtrack, which is why exactly one bridging certificate is sent and never the self-signed one. Not verified here; `ChainEngineDifferentialTests` is the place to pin the classical cases on Windows.

## 5. Algorithm change

### 5.1 Who can validate what (old key classical, new key ML-DSA, SLH-DSA or composite)

| Relying party | Old-key certificates | New-key certificates |
|---|---|---|
| Trusts `OldWithOld`, cannot verify the new algorithm | yes, with K1's CRL and responder | **no**, by any path. For a composite this is the RFC's own statement. They keep their existing certificates until expiry and cannot be issued new ones by this CA after activation. |
| Trusts `OldWithOld`, can verify the new algorithm | yes | yes, through `NewWithOld` |
| Trusts `NewWithNew` only | through a re-certified child certificate (R4) for everything below a child; through `OldWithNew` only for what the root's old key signed directly | yes |

The first row is the reason for the `Staged` state (issue classical for as long as needed, then switch) and for Q1.2 (two hierarchies issuing at once). Re-key does not create an overlap in which one CA issues under both algorithms.

### 5.2 The classical-is-broken assumption

- `NewWithOld` (post-quantum key, classical signature) gives an attacker nothing they lack. Whoever can forge under K1 can make their own certificate for any key; the exposure is that a relying party still trusts the old anchor, and that ends only when the anchor is removed. `NewWithOld` is a convenience for the second row above and is bounded so it cannot outlive its purpose.
- `OldWithNew` (classical key, post-quantum signature) is the dangerous one: it makes K1 a CA under the new anchor, so after the classical algorithm falls, anything forged under K1 validates for a relying party that trusts only `NewWithNew`. It is the certificate that must be bounded and withdrawn.

### 5.3 Bounds

- `NewWithOld.notAfter = min(OldWithOld.notAfter, plan.LinkNotAfter)`; `OldWithNew.notAfter = min(OldWithOld.notAfter, plan.LinkNotAfter)`, `notBefore` not earlier than `OldWithOld.notBefore` (RFC 4210 §4.4.1's rules, tightened by the plan). `LinkNotAfter` defaults to one year after staging, at most three, and never past a sunset date the algorithm policy holds for the old key's algorithm (I did not read the sunset rule's code; Q1.4a builds on it).
- "Withdraw link certificate" is an action available at any time on either link: it is revoked (reason `cessationOfOperation`), listed on its issuer key's CRL, dropped from every bundle and chain, and stops being served by serial. This is the switch for the day the classical algorithm falls: withdraw `OldWithNew`, then retire K1.
- Withdrawing revokes that one certificate. `CertificateRevocationService` today revokes every certificate of a CA over the same key (`SameKeyScopeAsync`); that cascade applies to `Kind = Primary` targets only, and to any kind when the reason is a compromise.
- Both links are withdrawn at retirement at the latest.
- When the old key is classical and the new is not, the plan's `IssueOldWithNew` is shown as a choice with this explanation; see decision D2.

### 5.4 Profiles

`EnsureProfilesAdmitCaKey` covers an intermediate (parent's signing profile `AllowedAlgorithms`; the CA certificate profile's `AllowedKeyAlgorithms` and `AllowedSignatureAlgorithms`, the latter being the signature the key puts on its own request). A root needs none. I found no profile list that restricts the algorithm a CA signs with, so end-entity profiles need no change at re-key; not verified against issuance-time enforcement. The new key's helper keys follow `ResolveTsaKeyAlgorithmForParent`.

## 6. The old key's end of life

**Where it is.** In `ca-certs.keystore`, untouched; its certificates in `ca-trust.keystore`. The keystore has no removal and a shrinking file is refused (F16).

**What the signer lets it do**, by a state the policy table gains beside `KeyKind` (`CachedOwner.State`):

| State | Signs |
|---|---|
| `Staged` | under `CaRekey`: `OldWithNew` only |
| `Active` | as a CA key today, plus `CaRekey` (its own `NewWithOld`; a child's new-key certificate) and `CaCrossCertification` |
| `RevocationOnly` | `Crl`; `Ocsp` (CA-direct, where policy allows); under `Certificate`, only a certificate with the OCSP-signing EKU for a pending infrastructure key of its own CA. No leaf, no CA certificate, no renewal, no SCEP, no CMP. |
| `Retired`, `Abandoned` | nothing |

A responder key belongs to a generation: under `RevocationOnly` or `Retired` it still signs OCSP (the journal's existing check, `SignerJournal.JudgeOcspAsync`, already refuses "good" for a serial on the newest journaled CRL, and the last CRL lists everything). A timestamp or CMP signer key of a generation that is not `Active` signs nothing.

**How it is enforced inside the signer.** The signer records every transition it makes in its journal (type 48, section 7) and rebuilds a key-state index from the verified journal at start, as it does for CRL streams. The state it applies is the later of the journal's and the database's. A node that rewrites `CaKeyGenerations.State`, or a database taken back, cannot return a key to an earlier state (the one restore exception is in 2.4). Without a journal (a new host, tests) the database row decides, which is today's trust level for everything else the signer classifies. Rejected alternatives: a tombstone entry in the keystore file (survives a backup, but an older signer reads every entry as a key and would fail to unlock: a format change for a narrow gain); deleting the entry (no removal exists, `EntryCount` forbids it, and backups keep the key anyway).

**Retirement** (`RetireCaKey` ceremony at the same quorum as `RekeyCa`; `CaRekeyService.RetireOldKeyAsync`):

1. Precondition: R4 done for every enabled child; the operator has seen the list of certificates still valid under the old key (a dry run, the same report Q1.5 needs). Two more, from the 0.4.7 review (owner decision, 2026-12-07: root retirement blocks on stranded chains):
   - No stranded child key generation. A child's key generation (Active or RevocationOnly) whose only unexpired, not permanently revoked certificates were signed by the old key blocks while it has issued anything that has not expired and is not revoked for good. The blocker names the child, the generation, the count and the remedy: re-certify the child's current key, or retire the child's earlier key first (or wait until what it issued expires).
   - Old chains acknowledged. For each child certificate the retirement revokes, the dry run counts what names it as issuer (`IssuerCertificateId`, recursively, bounded depth) and has not expired and is not revoked for good. A non-zero count refuses the retirement unless the operator acknowledges it; the ceremony carries the count and the acknowledgment, execution counts again and records both when they differ. A resumed retirement (the signer already retired the key) is not asked again.

   Every revocation in steps 2 and 6 takes the certificate's row lock, reloads the row and judges it again, so a revocation another writer committed meanwhile keeps its reason and date.
2. Every certificate the old key issued that is neither expired nor revoked is revoked: leaves and helper certificates as `superseded`, the children's earlier certificates and `NewWithOld` as `cessationOfOperation`, each as a single-certificate withdrawal (no same-key cascade: the child's key is not being revoked, only that certificate). Never a compromise reason: for the old timestamp signer RFC 3161 §4 keeps earlier tokens valid exactly when the reason is one of these. `OldWithNew` is revoked on the new key's CRL.
3. The old key issues its responder one last certificate, valid to the date in step 4 (bounded by the old CA certificate's end).
4. The old key signs its last CRL: every unexpired revoked serial, `nextUpdate` = the latest `notAfter` among them. The node passes a marker in the context; the signer records the CRL as final.
5. `RetireKeyAsync(new KeyRef(oldHead), ceremony context)`: the signer requires a final CRL in the key's stream, journals `KeyOperation` retired with that CRL's number, and from then on refuses the key for everything.
6. Database: `State = Retired`, `FinalCrlNumber`, `FinalCrlNextUpdate`; for an intermediate, its own certificates over the key that have not expired are revoked in the same transaction (cessation of operation) and the parent's CRL is generated (owner decision, 2026-12-05); the old schedules are disabled; `/crl/{label}` keeps serving the stored last CRL.

Each step is repeatable; a stop before step 5 leaves a `RevocationOnly` key with more revocations, which is safe.

**Destruction.** Not built, and not recommended for this release. For a classical key under the release's own assumption the private key is derivable from the certificate, so deleting the file entry buys nothing; for any key the backups hold it. If the owner wants it later it is a ceremony that rewrites the file without the entry and lowers the MAC-covered count, for software keys only.

## 7. Signer contract and journal

**Purposes** (`SigningPurpose`): `CaRekey` (a `cA=TRUE` certificate that gives an existing CA of this instance a certificate over another key the signer holds for it: the parent-signed new-key certificate, `NewWithOld`, `OldWithNew`), `CaCrossCertification` (Q1.2), `SystemKeyChange` (Q1.3). Each permits its one structure and nothing else, as `CaCertificateRenewal` does. Evidence is always a key the signer holds for a CA it knows; nothing here signs for a key from outside, so the `ISigningService` remark that cross-certification of an outside key waits for verified approvals stays true.

**Key generation.** `KeySpec.Usage = "ca-rekey"`: a key generated under a ceremony context that names the CA being re-keyed. `PendingKey` gains `RekeyOfCaId`; `MayBecomeCa` becomes `Purpose == Ceremony && (CaId == null || RekeyOfCaId != null)`. `KeyManagementCeremonies` and `X509KeyCeremonies` gain `RekeyCa`; the ceremony check for these operations follows `JudgeRenewalCeremonyAsync` (target CA, current certificate id, algorithm, validity ends).

**New operations** (interface methods with a default that refuses `OperationUnsupported`, as `RewrapStoredKeyAsync` has; new RPCs in `signer.proto`):

- `Task ActivateCaKeyAsync(KeyRef newKey, SigningContext context, CancellationToken ct)` → `rpc ActivateCaKey`.
- `RetireKeyAsync` extended: a committed CA key in `RevocationOnly`, under a `RetireCaKey` ceremony. No new RPC.
- `Task DesignateSystemKeyAsync(KeyRef newSystemKey, SigningContext context, CancellationToken ct)` → `rpc DesignateSystemKey` (Q1.3).
- `KeyInfo` gains optional `Generation` and `State` (proto fields 7, 8); `ListKeysAsync` lists every generation's head and helper keys. `KeyKind` gains no value: `WireMapping.FromWire(KeyInfo)` throws on a kind it does not know, so a new kind would break an older node.
- Refusals reuse `PurposeNotPermitted`, `EvidenceRequired`, `CeremonyNotApproved`, `CaMismatch`. I did not check how `WireMapping` reads a refusal reason it does not know (around line 490), so no new reason is proposed.

**Journal.** Certificates signed during a re-key are ordinary `Certificate` records (16) with `isCa` true and `context.protocol = "CaRekey"`. One reserved type gets its payload:

- Type **48 `KeyOperation`**, flags 0 (the signer did it): keys 1 `ca`, 2 `caKey` (the key operated on), 4 `context`, 5 `version`, 61 `time`, 42 `crlNumber` (the final CRL, at retirement), and three new key numbers: 72 `keyOp` (1 committed, 2 activated, 3 revocation-only, 4 retired, 5 abandoned, 6 system key designated, 7 channel identity changed), 73 `relatedKey` (the other generation's key hash), 74 `ceremony` (the ceremony id as text).
- Frozen and reused as they are: 7 `CheckpointKeyChanged` with keys 19-22 and 25 for Q1.3; 16; 17; 35.
- Still free after this: types 8-15, 22-31, 38-47, 52-63, 65-79, 81 up; reserved and untouched: 5, 18, 19, 49, 50, 51, 64, 80. Payload keys free: 6-9, 27-29, 31, 41, 48, 49, 52-59, 75 up.
- An older reader skips type 48 (F20). `JournalFormatTests` gets a golden vector for it.

**Keystore format.** Unchanged for Q1.1 and Q1.2. Q1.3 adds a database column and a MAC version, not a file format.

**Compatibility.**

- New node, old signer: G1 is refused (`OperationUnsupported` for the unknown usage, or `InvalidArgument` for the unknown purpose string in `WireMapping`), before anything is written. Re-key is unavailable until the signer is upgraded; the refusal says so. This is the rule the Q2.1 note already sets: the signer first.
- New signer, old node: nothing new is asked. The signer must run against a schema without `CaKeyGenerations` (the node migrates the database): a missing relation is read as "no generations", today's classification. A re-keyed CA with an old node can only arise from a downgrade, which is already "restore the database from before".

## 8. Q1.2 Cross-certification

**What it is here.** Two CAs of this instance, A (existing) and B (new), each a row of its own with its own name. A's key signs a certificate for B's subject and key; B's key signs one for A's. Same name with another key is Q1.1 by definition: two CA rows cannot share a name (`CaLabelRules.EnsureUniqueAsync`, the unique indexes the CA entity describes).

**Data.** Each cross-certificate is a `Certificates` row (`IsCA`, `IssuerCertificateId` = the issuing CA's head, so it lands on the issuer's CRL by the existing scope) and a `CaCertificates` row owned by the subject CA with `Kind = Cross`, `KeyId` = subject key, `SignerKeyId` and `IssuerCertificateAuthorityId` = the issuer. Revoking a cross-certificate is a single-certificate withdrawal (5.3); revoking the subject CA for compromise cascades to the cross-certificates over its key.

**Procedure.** `POST /api/v1/admin/authorities/{subjectCaId}/cross-certify` with the issuer CA, the direction (one or both), the end of validity, a path length; system administrator; step-up; a `CrossCertifyCa` ceremony at the stricter quorum of the two CAs' scopes where either requires one. One signature per direction, each idempotent, no key is generated, so there is no pending state: a stop between the two leaves one valid cross-certificate and a repeatable second step. `CaCrossCertificationService.IssueAsync(issuerCaId, subjectCaId, plan, ceremonyId, actor)`.

**The signer's judgment** (`CaCrossCertification`, the issuer's `Active` key): `cA=TRUE`; issuer is the signing CA's subject; subject is the other CA's current subject byte for byte; subject key is that CA's `Active` key and one the signer holds (else `EvidenceRequired`); SKI the subject's; AKI, CDP and AIA the issuer's; key usage as the subject's; the subject CA's name constraints repeated exactly when it has any; path length present, not wider than the subject's own and below the issuer's; no policy mappings or constraints (`ManagedChainValidator` refuses `policyConstraints` and critical `policyMappings`); validity inside the issuer's certificate and not past the subject's; the ceremony binds both CA ids, both head certificate ids and the end of validity.

**Path length and name constraints.** In the path through A, B is one CA below A, so the cross-certificate's path length must cover B's own depth (B's subordinate levels) and A must allow one more. B's name constraints are copied so the A population gets the same limits; A's own apply by themselves.

**Serving.** By serial at `/ca/{serial}`; in B's EST `cacerts` as an additional certificate; appended to enrollment chains under B as the bridge to A (the same per-CA switch as `NewWithOld`; with both a link and a cross available, the operator picks one); the console bundle. ACME alternates and LDAP `crossCertificatePair` later (I did not read the LDAP publisher).

**Path building.** `ManagedChainValidator` needs no change: with A as anchor and the cross-certificate in the pool it finds `leaf → B's issuing CA → cross(B by A) → A`; with both anchors offered it returns the first valid one. OS engines get the bridge in the served chain and never B's self-signed certificate beside it.

**When an operator chooses which.**

| | Q1.1 re-key in place | Q1.2 new root, cross-certified |
|---|---|---|
| Name, label, URLs, profiles, permissions, protocol settings | kept | new for the new hierarchy |
| Issuing under both algorithms at once | no: one issuing key at a time | yes: both hierarchies issue for as long as wanted |
| Moving leaves | renewal at the same CA | enrollment at the new CA (Q1.5 "or a new CA") |
| Fits | the name must stay; clients can verify the new algorithm before activation | clients that cannot verify the new algorithm still need new certificates; the name or constraints must change; the old root should live on unchanged |

**Is it needed?** Not for "a root whose key must change": Q1.1 covers roots, and the roadmap sentence that calls cross-certification "the route" for that is superseded. It is needed for the first row of table 5.1 when those clients still enroll. Even then two unrelated roots with both distributed work; the cross-certificates only spare relying parties the second anchor. Recommendation: build it last, in this reduced form (two CAs of the instance, no outside key), on the pieces Q1.1 leaves behind (`Kind`, single-certificate withdrawal, the bridge switch, the typed judgment). It is roughly a week once Q1.1 exists. Cross-certifying a CA outside the instance (request in, certificate out) stays unbuilt until the signer can verify approvals (`docs/architecture/signer-hardening.md`, Item 1, kind `ca.cross-certify`).

**As built (slice 6, 2026-12-05).** As above, with these differences. The request names one end of validity for both directions and a path length for each; the default path length is the depth of the certified root's hierarchy, capped by its own limit and below the signing root's, and a shorter one is a warning to acknowledge (`CaCrossPathLengthShort`). Outside PQC Only, joining a classical key to a post-quantum root is a warning to acknowledge (`CaCrossMixedKeyFamilies`); in a scope in the mode, nothing is signed by or over a classical key, on the node and in the signer (strict reading). The signer leaves CDP and AIA free, as for a re-key; the node writes the signing root's, and leaves the certified root's out when the signing root has none. The signer checks that the AKI names the signing key, not that it equals the issuer's AKI, and does not check the certified root's hierarchy depth. Policy mappings, policy constraints and inhibit any-policy are refused even when the certified root's certificate has them, and the node leaves them out. The ceremony is one of the instance (`SpaceId` null), targets the certified root, and is approved as other instance ceremonies are (system administrators and system operators); executing it needs a system administrator. Step-up reuses `rekey-ca`, bound to the CA in the path. `CaCertificates.InChains` is the cross-certificate's own switch, off when issued; turning one on turns off the root's other cross-certificates and its generations' `LinkInChains`, and turning a link on turns the cross-certificates off. EST `cacerts` carries every cross-certificate in service whatever the switch. A cross-certificate stops being served when it is withdrawn, revoked or expired, when the signing root is deleted or its signing certificate revoked, when the certified root's current certificate is revoked, or when the certified root moves to another key. Not built: the cascade from revoking a root's own certificate to the cross-certificates over its key; ACME alternate chains (the product has none) and LDAP `crossCertificatePair`; a CA outside the instance. A stop after the signer signed and before the rows were written leaves the certificate in the journal only; the rerun signs another, since the signer's once-only check reads the rows.

## 9. Q1.3 System signing CA and signer identity CA

### 9.1 The system signing CA

**What rests on the system key** (F16, F17, and the table in `ca-certificate-renewal.md`): the signature and per-entry signatures of every keystore file (`ca-certs`, `ca-trust`, `ssh-ca`, `journal`), through the pin and MAC in `Keystores`; the journal's key block (the checkpoint key is signed by it and is of its family); the KEK of every wrapped secret (HKDF over its PKCS#8, the blob naming the key id); the hub's `hello.systemKey`. Not the instance identifier, which is stored once (but see precondition 2). The system CA issues nothing, so no relying party holds its certificate and it needs no link certificates.

**Two separate changes, in this order.**

A. *The CA row gets a new key*: the Q1.1 root flow on the CA labelled `system-signing-ca`, without G6. Allowed algorithms are what setup allows for it (`BootstrapCertCreator.SystemSigningKeyFor`): never a composite, since neither the keystore signature path nor `JournalSignatures.IsKnownAlgorithm` takes one. After activation K2 is the system CA's key and nothing else has changed: the files are still signed by K1, because the system key is the pin.

B. *The pin moves* (`DesignateSystemKeyAsync`, purpose `SystemKeyChange`, system administrator, step-up, the instance's ceremony where required). Preconditions the signer checks: (1) the new key is the `Active` key of the same CA whose earlier key is pinned now; (2) the `Instance_Id` setting is stored (`SignerJournalKeys.InstanceId` falls back to the first pin when it is not, and a changed identifier would make the signer set its own journal aside as another instance's); (3) both keys are software keys (`ResolveSigner` already refuses a non-exportable system key for runtime writes); (4) the journal is available and not waiting for a restore marker.

- B1, one transaction: every `Keystores` row gets `NextSigningCaSpkiSha256 = K2` with a version 3 MAC. From here a loader accepts a file signed by the current or the next pin.
- B2, **at the signer's next start**, before it serves: load `ca-certs.keystore` under the current pin (it holds K2); append a new checkpoint key of K2's family to `journal.keystore`; rewrite each file signed by K2 (`journal`, `ssh-ca`, `ca-trust`, then `ca-certs`), each by the existing atomic replace that keeps a `.bak`; then one transaction promotes the pin on every row and clears the next pin.
- B3, same start: `SignerJournalKeys.Options` now resolves K2 as the system key and the new checkpoint key; `JournalWriter.ReconcileKey` finds both changed and both old keys held (K1 is in the registry, the old checkpoint key in `journal.keystore`) and writes one `CheckpointKeyChanged` with keys 19-22: the existing vouched form. No wait for a restore marker, nothing reported as unexplained. A `KeyOperation` (48, op 6) records the designation.

Doing B2 at start, and only there, makes the recovery path the only path: a stop anywhere leaves each file signed by one of two admitted keys, and the next start finishes. Rejected alternative: re-sign while running; it races with `FileKeystorePersistence.Append` and needs the journal writer reopened in place (I did not verify that the writer can be).

- B4, secrets. After the promote, new wraps name K2 (`ResolveWrappingKey`); old blobs open under K1 for as long as the keystore holds it, which is always. But a blob that names a classical K1 is exactly the exposure Q2.5 describes. If Q2.5 lands first (seal from the secondary passphrase, re-sealed at start), nothing remains to do here. If not, Q1.3 needs a `RewrapSecret` signer operation and a sweep, because the node may wrap a held private key but not unwrap one (`WrapRights` and `UnwrapRights`). Recommendation: Q2.5 before Q1.3.
- B5, K1's end: `RevocationOnly` since A; retired (section 6) only when no stored blob names K1 and the change record is checkpointed. It stays in the keystore.

**What else changes.** The hub sees a new `systemKey` at `hello`; the journal it reads carries the old key's signature over it, which the journal document already treats as accepted. `JournalCommands` passes `ExpectedSystemKey`, which is the key the journal *begins* under: after a re-key an operator verifying from the start passes the first key, and the command should gain a check of the key in force at the head. A restore of an archive from before B puts K1's pin back with K1-signed files; the journal then sees the system key go back without holding K2 and follows its existing restore-marker path.

**As built (slice 5, 2026-12-05).** A and B1-B3 as above, with these differences. The designation is not a separate endpoint: activation of the system CA's new key asks the signer to designate it (`DesignateSystemKeyAsync`, purpose `Ceremony`, under the re-key's ceremony and rights), and reconcile asks again after a stop; a distinct `SystemKeyChange` purpose was not added. The journal keeps earlier records believed after the move through the earlier checkpoint key's signature over the new one (`SignerJournal.VouchThroughEarlierKeys`). B4: Q2.5 had landed, so no `RewrapSecret` was built; sealed secrets keep naming K1 (a v3 blob is not re-sealed when the key it names changes), K1 stays in the keystore and opens them. B5: because of that, retirement of the system CA's keys stays refused in this version. `JournalCommands` does not yet check the key in force at the head.

**A split deployment.** Everything in B happens inside the signer process and its own directory. The node only calls A's operations and `DesignateSystemKeyAsync`, and reads `Keystores` for `hello`. The channel's pins are unrelated to the system key, so the channel is not touched; the signer restart in B2 is an ordinary one.

**An HA pair** (not built; `signer-hardening.md` "How this fits the HA plan"). The two-pin window is what a pair needs: the database row is shared by replication while each member's files are its own, so each signer re-signs its files at its own next start and either order works. In addition K2 has to reach the standby's signer before the promote (the planned `WrapKeyTo`), only the lease holder may call `DesignateSystemKeyAsync`, the promote waits until both members report their files re-signed, and each member's journal records its own change.

### 9.2 The signer identity CA

**What rests on it.** Nothing but the making of the two leaf certificates. Trust on the channel is the SPKI pin of each leaf (F18). Replacing the identity CA's key breaks nothing by itself; replacing a leaf key breaks the channel unless the other side already pins the new one. Today a reissue is `--init-identity --force` then `--issue-node-identity --apply`, which is safe only where both processes start together (the pod's init container).

**The change.**

1. Pins become sets: `Signer.PinnedServerSpki` and `Signer.PinnedClientSpki` accept several values; `SpkiPin.Matches` takes the set.
2. `--role signer --rekey-identity` in three repeatable steps:
   - *prepare*: a new identity CA, server certificate and node client certificate are written beside the current ones (`.next` files); with `--apply` the new server pin is added to the node's set and the new client pin to the signer's. Each process, restarted in any order, still presents its old certificate and now also accepts the other's new one.
   - *promote*: the `.next` files take the live names (the old ones kept as `.bak`). Each process, restarted in any order, presents its new certificate, which the other already accepts.
   - *finish*: the old pins are removed.
   At every point each side accepts whatever the other can present, so the channel is never lost and each step can be left for days.
3. The journal: the offline command writes a tool event (`SignerToolJournal`), and the signer role, at start, writes a `KeyOperation` (48, op 7) when its server SPKI or its admitted client pins differ from the last such record, carrying the hashes. That gives the journal the history of which peer was admitted when, beside the `PeerIdentity` already recorded on decisions.
4. Algorithm: `SignerIdentity` takes the key algorithm as a parameter. Only ECDSA P-256 and P-384 are accepted now. The roadmap's own measurement (a handshake fails inside Schannel when a certificate is ML-DSA-signed, before any callback) means a post-quantum identity cannot be offered until Q5.1; the rotation above is the mechanism Q5.1 will use.

An HA pair has one channel per member; each rotates on its own.

## 10. What can be cut, and the order to build

**The smallest Q1.1 that is correct and useful.** Roots and intermediates; software keys; the new key of any allowed algorithm; `Staged` then `Active`; for a root `NewWithOld` (and `OldWithNew` by choice) with EST `cacerts` and the appended bridge; children re-certified; the old key `RevocationOnly`, serving CRL and OCSP for its own certificates until its certificate expires. Cut from that first version: retirement and the last CRL (slice 4; until then the old key stays `RevocationOnly`, which is safe and is the decision D1 reading), a PKCS#11 old or new key, the CMP root update message, ACME alternates, LDAP publication of links, key destruction, renewal of link certificates.

| Slice | Content | Product state after | Tests |
|---|---|---|---|
| 1 Generations, no behavior change | Migration; `CaKeyGenerationEntity`; backfill pass; `CaKeyRing`; generation-aware `CurrentSameKeyCertificateIdAsync`, `CaServiceUrlService.ResolveForCaAsync`, `PublicShortUrlController`, `CrlService.ResolveCaKeyAsync`, `OcspResponderService` (responder by generation), `DatabaseKeystoreCertificates`, the anchor sites of F12, signer `ClassifyAsync` / `ListKeysAsync` / `CaPublicKeyAsync` with state; renewal moves `HeadCertificateId` | every CA has one `Active` generation; identical behavior | all existing suites unchanged, in particular `CaCertificateRenewalTests`, `PostgresCaCertificateRenewalTests`, `CaRenewalRelyingPartyTests`, `SystemCaRenewalTests`; extend `IssuerChainResolverTests`; new `CaKeyRingTests` over hand-written two-generation rows; a PostgreSQL migration test for the backfill |
| 2 Intermediate re-key | `CaRekeyService` plan, stage, activate, abort, reconcile; `RekeyCa` ceremony and endpoint; signer `CaRekey` purpose, `ca-rekey` usage, `ActivateCaKey`, journal type 48; per-key CRL and OCSP live | an intermediate moves to a new key; both populations validate under the unchanged root | new `CaRekeyTests` (signer refusals mirroring the renewal ones: other subject, widened path length, changed extension, wrong parent, wrong ceremony; old key refused for a leaf after activation; stop-and-resume at each row of 2.4); `CompositeCaLifecycleTests` gains classical to ML-DSA and to composite (its `A_renewal_over_another_composite_key_is_refused_by_the_signer` stays true: the renewal purpose still refuses another key); `CompositeRemoteSignerLifecycleTests` the same over gRPC; `PostQuantumSignerContractTests` / `CompositeSignerContractTests` for the new wire fields; `JournalFormatTests`, `SignerJournalTests` for type 48 and the state index; `CaRenewalEndpointTests` pattern for `CaRekeyEndpointTests`; `SingleAdministratorCeremonyTests`, `CeremonyQuorumGuardTests`, `CeremonyParametersFixtureTests`, `CeremonyRouteAuthorizationTests`; `KeyAndSignatureSeamGuardTests` stays green. PostgreSQL end to end, new `PostgresCaRekeyTests`: CRL bytes and IDP name at `/crl/{label}` and `/crl/{label}.g2`, numbers from one sequence, two journal streams, OCSP for a leaf of each key by its own responder, a revocation under each key after activation |
| 3 Root re-key | link certificates; `RecertifyAsync` and the relaxed renewal judgment; EST `cacerts` set; bridge in `EnrollmentPipeline.ChainAsync`; withdrawal of a single certificate; console Keys panel | a whole hierarchy moves | `ManagedChainValidatorTests` (the four-certificate set, both anchors, path length and name constraints through a self-issued link); `ChainEngineDifferentialTests` (classical two-key root on the Windows engine); new `CaRekeyRelyingPartyTests` after `CaRenewalRelyingPartyTests` (mTLS middleware and sign-in with old-key and new-key client certificates, EST re-enroll with an old-key certificate, a revoked one refused, SCEP refusal); `PostgresCaRekeyTests` adds a root classical to `MLDSA65-ECDSA-P384-SHA512` with a child re-certified, and the restore case of 2.4 |
| 4 Retirement | `RetireCaKey` ceremony; steps of section 6; `RetireKeyAsync` for a committed key | the old key ends | signer refuses everything after retirement including after a database taken back; last CRL content and `nextUpdate`; the timestamp signer revoked as superseded; PostgreSQL: retire, restart, `/crl/{label}` still serves the last CRL |
| 5 Q1.3 | A is slice 3 applied to the system CA; `NextSigningCaSpkiSha256`, start-time transition, `DesignateSystemKey`; identity pin sets and `--rekey-identity` | system key and channel identity can change | `SystemCaRenewalTests` pattern for new `SystemKeyRekeyTests` (every row of the dependency table before and after; a stop after each file); `JournalWriterTests` / `JournalVerifierTests` (the vouched double change exists in the verifier tests around the `OldSystemKeySignature` assertions; add the keystore-driven path); `JournalKeystoreAndHubTests`; `SignerIdentityInitTests`, `SignerDirectoryTests` for the three steps with a live loopback channel; PostgreSQL: setup with an ECDSA system key, re-key to ML-DSA-65, restart twice, backup and restore |
| 6 Q1.2 | section 8 | two roots bridged | signer judgment tests; `ManagedChainValidatorTests` cross paths; PostgreSQL: classical root and ML-DSA root, both directions, EST and ACME chains |
| 7 Later | CMP root update, ACME alternates, PKCS#11 old key, LDAP | | |

Slice 1 is the largest risk reducer: it changes the many single-certificate assumptions while there is still only one key to be wrong about.

## 11. Risks and decisions for the owner

Decided by the owner on 2026-12-05: "1: agreed. 2: agreed. 3: agreed. 4: agreed. 5: agreed. 6:
agreed". Each row's recommendation is what is built. D6's condition "after Q2.5" is already met:
the sealed-secret work is in.

| # | Decision | Recommendation | Cost of the alternative |
|---|---|---|---|
| D1 | What the old key does between activation and retirement. The roadmap's sentence can be read as "one last CRL at activation, then retired". | It keeps signing CRLs, and its responder's certificate, for what it issued, until an explicit retirement signs the last CRL (section 3). | The literal reading hands the name's CRL to the new key at once. Every relying party that cannot verify the new algorithm, or whose library will not accept a CRL signer outside the certificate's chain, loses revocation for the old population at the first `nextUpdate`: an outage where they fail closed, silent loss of revocation where they do not. It only works for a same-algorithm re-key with fully RFC 5280 §6.3.3 clients. |
| D2 | Whether `OldWithNew` is issued when the old key is classical and the new is not. | Issue it (RFC 4210 §4.4 and RFC 7030 §4.1.3 expect all three), bounded to a year by default, with the one-action withdrawal. Show the choice in the plan. | Omitting it removes the one path by which a broken classical key could speak under the new anchor, at the price of an EST answer that departs from RFC 7030 and of new-anchor-only clients failing on anything the root's old key signed directly. With children re-certified that is little; an owner who weighs the classical break as near should default it off. |
| D3 | At retirement, revoke what is still valid under the old key. | Yes: the last CRL is then complete and final. | Leaving them valid with a frozen CRL means they can never be revoked for a client that cannot verify the new key. Operators who need more time simply do not retire yet. |
| D4 | Where a retired state is anchored. | Signer journal plus the database row (section 6). | A keystore tombstone survives a restore onto a new host but is a file-format change that an older signer cannot read; deletion is not possible with the keystore as it is and does not reach backups. |
| D5 | Scope of Q1.2. | The reduced form, last; say in the roadmap that Q1.1 is the route for a root. | Dropping it leaves installs whose clients cannot verify post-quantum signatures to run two unrelated roots and distribute both; building the external form now would put a `cA=TRUE` signature for an outside key on a database row's word. |
| D6 | Order and limits of Q1.3. | After Q2.5; the pin transition completes at the signer's next start; the identity work delivers rotation only, post-quantum identity waits for Q5.1. | Before Q2.5, a secret re-wrap operation and sweep must be built and will be thrown away; a transition without restart needs the journal writer reopened in place, unverified. |

Risks that are not decisions:

- **Interoperability is asserted from the RFCs and from memory of OpenSSL and Windows, not measured here**: a CRL per key under one name with distinct distribution points; a chain carrying `NewWithOld`; two same-name CA certificates in a Windows store. Slice 3's differential tests and one manual run with `openssl verify -crl_check` should precede any promise to a customer.
- **Slice 1 touches about twenty call sites** that equate a CA with its current certificate (the same-key helpers alone are used in seventeen files). The existing renewal suites are the safety net; nothing should be merged from slice 2 before they pass unchanged on slice 1.
- **A post-quantum re-key of a CA that signs sign-in or EST client certificates can lock people out** on the measured platform. The plan's advisory must be impossible to miss, and the `Staged` state is the mitigation: nothing changes for clients until activation.
- **The 60-second classification cache** matters more now; the activation and retirement calls clear it inside the signer, and no other path may change a generation's state.
- **HSM-held CAs are refused in the first version.** `KeyStorageType` per generation is in the model so that an old key on a token with a new software key can follow without another migration.

### Critical Files for Implementation

- `ModularCA.Keystore/Signing/InProcessSigningService.cs` (classification, policy table, pending keys, commit and retire; with `InProcessSigningService.CaRenewal.cs` beside it as the pattern for the new `InProcessSigningService.CaRekey.cs`)
- `ModularCA.Core/Services/CaCertificateRenewalService.cs` (the pattern and the transaction the new `CaRekeyService` generalizes; gains `RecertifyAsync`)
- `ModularCA.Core/Helpers/IssuerChainResolver.cs` (every "same key" and "current certificate" rule that becomes generation-aware; with `CaCertificateHistory.cs` for the backfill)
- `ModularCA.Core/Services/CrlService.cs` (per-key CRL, key resolution, IDP; with `CaServiceUrlService.cs` for the generation URL)
- `ModularCA.Shared/Entities/CaCertificateEntity.cs` (and the new `CaKeyGenerationEntity.cs` beside it, plus `ModularCA.Database/ModularCADbContext.cs` and a migration)

Also central: `ModularCA.Shared/Signing/ISigningService.cs` and `ModularCA.Signer/Protos/signer.proto` (contract), `ModularCA.Journal/JournalFormat.cs` and `JournalPayloads.cs` (type 48), `ModularCA.Core/Services/Ocsp/OcspResponderService.cs`, `ModularCA.API/Services/MtlsChainValidator.cs`, `ModularCA.Core/Services/Est/EstService.cs`, `ModularCA.Keystore/Signing/FileKeystorePersistence.cs` and `ModularCA.Keystore/Signing/SignerJournalKeys.cs` (Q1.3), `ModularCA.API/Startup/SignerIdentityCommands.cs` (identity rotation), `ModularCA.API/Controllers/v1/Admin/AdminKeyCeremonyController.cs` and `ModularCA.Core/Services/KeyCeremonyService.cs` (ceremony types and quorum), `docs/architecture/ca-certificate-renewal.md` (its last section is the starting point this design follows and extends).