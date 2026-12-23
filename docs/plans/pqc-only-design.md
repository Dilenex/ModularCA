# PQC Only mode: design

Status: **decided** (2026-12-04; the owner answered D1 to D7, section 11). Roadmap item Q1.7 of
`docs/plans/post-quantum-roadmap.md`. The build order is section 10. Where the body below still
describes both choices of a decision, section 11 says which one is built. Written
from a read of the code on `0.4.7-dev`; it assumes the ML-KEM work of `docs/plans/ml-kem-design.md`
has landed and does not collide with `docs/plans/ca-rekey-design.md`.

The owner's words: "Let's call it 'PQC Only' instead, which forces future CA certificates and
configurations to abide by pqc algorithms. Enabled per space or overall instance. Then an org can
have a classical encryption CA in non-PQC mode within a space and another space with
guaranteed-to-be PQC compliant CA and leaf certs."

## 0. Facts from the code that shape the design

1. **Most certificates pass through one node chokepoint, but not all.**
   `CertificateIssuanceService.BuildSignedAsync` is the only caller of
   `CertificateBuilderService.BuildCertificateAsync`; it serves `IssueCertificateInternalAsync`
   (every protocol, infrastructure certificates, intermediates through `IssueCaCertificateAsync`)
   and `ReissueCoreAsync`. Four other places sign a TBSCertificate directly through
   `SigningServiceSignatureFactory`: `CaCreationService.SelfSignRootAsync`,
   `CaCertificateRenewalService.RenewAsync`, `MtlsController.Enroll` (a sign-in credential, with an
   RSA-2048 key it generates itself) and bootstrap's `BootstrapCertCreator`. A check placed only in
   the pipeline would miss sign-in certificates: hence the signer check of slice 5 and a guard test.
2. **The signer already reads scope policy from the database**
   (`InProcessSigningService.JudgeCeremonyRequirementAsync` uses `EffectivePolicyResolver`), and
   `JudgeCertificate` parses every TBSCertificate, its subject key included. A check in the signer
   is possible.
3. **Policy scopes are independent today.** `EffectivePolicyResolver` says "Nothing merges", and
   `docs/architecture/instance-tenancy.md` (S3) records that as an owner decision. "Instance on
   means every space" is the first deliberate merge, and the docs must say so.
4. **An empty allow-list means unrestricted** (`IssuanceValidationService.ValidateAgainstCertProfile`
   and `ValidateAgainstSigningProfile` check `Count > 0` before comparing).
5. **Every new CA's own signing profile gets classical algorithms**
   (`CaCreationService.PersistAndRegisterAsync` seeds it with `KeyAlgorithmPolicy.SeededKeyAlgorithms`).
6. **Roots, SSH CAs and moves.** A root can belong to a space (`AdminCaController.CreateRoot` takes
   `SpaceId`; system administrators only). Intermediates are open to space administrators, with a
   parent that may be in another space (`CaCreationAccess.MayCreateIntermediateAsync`). SSH CAs are
   always instance CAs (`AdminSshController.GenerateCaKey` refuses a `spaceId`). No code moves a CA
   between spaces after creation.
7. **Space settings are system-administrator business** (`AdminSpaceController`). Tightenings
   apply at once with step-up; downgrades of ceremony thresholds go through a `SpacePolicyChange`
   or `InstancePolicyChange` ceremony unless the caller is system-super.
8. **Web TLS.** `WebTlsProvisioningService.ResolveSigningProfileAsync` issues the console
   certificate only from an instance CA or a CA of the primary space; `WebTlsKeyPolicy` allows only
   RSA or ECDSA; `TlsRenewalJob` renews only when `Https.Mode` is `SelfIssued` (the other modes are
   `Custom` and `Pending`; the mode is a host-local setting).
9. **System signing CA.** Self-signed for 100 years, on the root's algorithm (ML-DSA when the root
   is composite). Issuance refuses it outright (`ErrorCodes.SystemSigningCaReserved`).
10. **Bulk reissue keeps the key**, so it cannot bring classical-key certificates into a PQC Only
    scope.
11. **The settings store can be changed around the console** (`--settings set` writes any
    instance-wide key with no step-up and no ceremony); the `SettingsChange` ceremony is not built.
12. **The roadmap's Principle 4 says "no PQC mode".** This design keeps one code path: a predicate
    and refusals, no forked behavior.

## 1. What "post-quantum" means for the mode

One predicate, `ModularCA.Shared/Utils/PqcOnlyPolicy.cs`, pure, used by the node, the signer,
bootstrap and the reports; mirrored for the console in `shared/common/src/pqcOnly.ts` and kept equal
by a list test.

```csharp
public static class PqcOnlyPolicy {
    public const bool AdmitsComposite = true;                       // the one switch point (D1)
    public static bool IsPostQuantum(string? algorithm);            // PostQuantum → true; Composite → AdmitsComposite; else false
    public static bool IsPostQuantum(AsymmetricKeyParameter? key);
    public static bool IsSignedPostQuantum(X509Certificate cert);
    public static IReadOnlyList<string> Narrow(IEnumerable<string>? allowList);    // keeps the post-quantum entries
    public static IReadOnlyList<string> Classical(IEnumerable<string>? allowList); // the entries Narrow drops
}
```

Admitted: ML-DSA-44, -65, -87; the twelve SLH-DSA sets; ML-KEM-512, -768, -1024 (subject keys
only); the Composite ML-DSA algorithms. Not admitted: anything classical, and any unknown or
symmetric name: the rule fails closed. ML-KEM can never be a CA key, by the unchanged
`KeyAlgorithmPolicy.IsAllowed`.

Composite counts (recommended): RFC 10073 requires both halves to verify, the product already
treats it as post-quantum, and it is the roadmap's main line. It is a code constant, not a
setting: a setting that can flip would change the meaning of periods already passed.

A certificate is **in scope S** when it is signed by a CA of S, or it is the certificate of a CA of
S (roots, a new intermediate under a parent from another scope, renewals, link certificates).

**The guarantee.** For a scope S continuously in PQC Only since time T: every certificate in scope
S that this instance issued at or after T has a post-quantum subject key, and every certificate on
its recorded issuer path (`CertificateEntity.IssuerCertificateId`, walked by
`IssuerChainResolver.ResolveIssuerPathAsync` to the self-signed root) has a post-quantum key, so
every signature on that path is post-quantum. It speaks about the path the product records and
serves, not a path a client builds through a cross-certificate made elsewhere.

## 2. Where the mode lives

- **Per space:** new column `SpaceEntity.PqcOnlySince` (`DateTime?`; null means off).
- **Instance:** new column `SecurityPolicyEntity.PqcOnlySince` (`DateTime?`). Recommended over a
  settings-store key: the instance's CA policy already lives there and the node and the signer
  both read it through `EffectivePolicyResolver`; the downgrade ceremony (`InstancePolicyChange`)
  exists for it; `--settings set` and environment overrides could hold a store key differently
  per host, and a per-host mode breaks a guarantee; and the value is a start date.
- **Resolution.** `EffectivePolicy` gains `DateTime? PqcOnlySince` and `string PqcOnlySource`
  (`instance`, `space`, `both`, null). For a space the resolver also reads the instance row and
  takes the earlier date. `EffectivePolicy.Unknown` reports the mode as on (fails closed).
- **Inheritance.** Instance on: every space and every instance CA is in the mode; a space flag can
  be set (to stay in the mode if the instance leaves it) but not cleared (`MCA-CFG-028`). Instance
  off: each space decides.

| Change | Who | Gate | Audit |
|---|---|---|---|
| Space on | System administrator; space administrators read the state | Step-up bound to the space; the preview must be acknowledged (409 until it is). No ceremony: it tightens | `PqcOnlyTurnedOn` |
| Space off | System administrator | A `SpacePolicyChange` ceremony, or directly by system-super with step-up | `PqcOnlyTurnOffRequested`, `PqcOnlyTurnedOff` |
| Instance on | System administrator | Step-up bound to the instance, plus the preview acknowledgment | `PqcOnlyTurnedOn` |
| Instance off | System administrator | An `InstancePolicyChange` ceremony, or system-super | as for a space |

Reversible (recommended): turning it off is audited and ends the period; a later turn-on starts a
new "since". The readiness report shows "since" as the start of the current continuous period.

## 3. Enforcement points

A guard in `ModularCA.Core/Services/PqcOnly/`:

```csharp
public sealed class PqcOnlyGuard(ModularCADbContext db, IEffectivePolicyResolver policies) {
  Task EnsureNewCaAsync(Guid? spaceId, string keyAlgorithm, int keySize, CertificateEntity? parentCert, CancellationToken ct);
  Task EnsureIssuanceAsync(CertificateEntity issuerRow, CertificateAuthorityEntity? issuerCa, Guid? subjectScopeSpaceId,
                           AsymmetricKeyParameter subjectKey, CancellationToken ct);
  Task<PqcOnlyChainFinding?> ChainFindingAsync(CertificateEntity issuerRow, CancellationToken ct);
}
```

A key refusal is a `CertificatePolicyViolationException` with `PqcOnlyKeyNotPostQuantum`; a chain
refusal (a classical issuing CA included) with `PqcOnlyChainNotPostQuantum`. It writes no forbidden
entries: the algorithm policy stays separate (instance-wide, the leaf key only) and both can be on.

| Operation | Where the check goes | Refused | Code |
|---|---|---|---|
| Create root (direct and ceremony execution) | `CaCreationService.CreateRootAsync`, next to `EnsureCertPolicyAdmitsCaKey` | A non-post-quantum key in an in-mode scope | MCA-POL-002 |
| Create intermediate | `CaCreationService.CreateIntermediateAsync`, before key generation | A classical key; a classical parent, root or anything between, another space's or an instance root included | MCA-POL-002 / 003 |
| Key ceremony initiation | `AdminKeyCeremonyController.RefuseCaCreationParametersAsync` | as above | as above |
| Key ceremony execution | The same `CaCreationService` methods check again, so a mode turned on in between is caught | as above | as above |
| CA certificate renewal | `CaCertificateRenewalService.PlanAsync` and `RenewAsync` | Renewal of a classical CA in scope (D5); a classical parent chain | MCA-POL-002 / 003 |
| Re-key and cross-certification (future) | The `CaRekeyService` plan step and the signer's `CaRekey` purpose | A new key that is not post-quantum; a link certificate signed by a classical key | MCA-POL-002 / 003 |
| Move a CA into a scope | No such path exists; a test pins that `SpaceId` is not written after creation | n/a | n/a |
| Enable a disabled classical CA in scope | `AdminCaController.UpdateCa`: allowed, with an advisory | Nothing | n/a |
| Leaf issuance, every pipeline path | `CertificateIssuanceService.BuildSignedAsync`, first statement | A classical subject key; a classical issuer or chain | MCA-POL-002 / 003 |
| Request intake | `CsrService`, where `IsValidKeyParameters` runs | The same, before a request row exists | MCA-POL-002 |
| Sign-in credential | `MtlsController.Enroll`, before key generation | Everything in scope (the key is always RSA-2048) | MCA-POL-002 |
| Infrastructure reissue | `CaCreationService.ReissueInfrastructureCertsAsync` | A classical CA in scope (D5) | MCA-POL-002 |
| Bulk reissue | The plan's dry run hits `BuildSignedAsync`; a new `BulkReissueReasons.PqcOnly` | Every classical-key certificate | MCA-POL-002 / 003 |
| Auto-renewal | Through the pipeline; recorded per certificate | Classical certificates in scope | MCA-POL-002 |
| Profile save (certificate and signing) | `CertProfileService` and the signing-profile save, for profiles owned by an in-mode scope | Adding a classical entry; a new profile in scope with an empty key list; moving a profile into scope with classical entries. Existing classical entries are tolerated and marked unused | MCA-POL-006 |
| Instance-wide profile used from an in-mode space | Not stored: the effective list is `PqcOnlyPolicy.Narrow(list)` where the key is judged and where options are offered | Nothing at save | n/a |
| Request profiles | They name certificate profiles, not algorithms | Nothing; a notice | n/a |
| Server-generated key options | `ServerKeyOptionsResolver.Resolve(..., pqcOnly)` | Classical entries move to "refused" | n/a |
| Default key family | `InstanceKeyDefault.Of`, scope-aware | Forced to post-quantum in scope | n/a |
| Per-CA signing profile at CA creation | `CaCreationService.PersistAndRegisterAsync` | Seeded with the narrowed list in scope | n/a |
| Protocol configuration | `AdminProtocolConfigController.Upsert` | Turning on SCEP refused; MSAE starts off with an advisory; ACME, EST, CMP stay | MCA-POL-004 |
| Protocol answers to a refusal | ACME `badPublicKey` (key) or `unauthorized` (chain); EST 400; CMP rejection; the others their failure status. Each mapping beyond ACME and the public page was not traced | n/a | n/a |
| SSH CA create and SSH signing | `AdminSshController.GenerateCaKey`, `SshCaService` | Instance in mode (SSH CAs are always instance CAs) (D7) | MCA-POL-005 |
| Web TLS (D4, W1) | `WebTlsProvisioningService` issues and renews the console certificate as today; the pipeline carries a named Web TLS exemption to the guard, and the certificate is listed in the preview and the readiness report | Nothing: the one exception (section 5) | n/a |
| Last line (slice 5) | `InProcessSigningService`: key generation for an in-mode scope, `JudgeCertificate`, `JudgePendingData`, CA renewal | Anything the node missed | `SigningRefusalReason.PqcOnly` |

## 4. What already exists in a scope when the mode is turned on

Recommended: stop issuing, with a preview and acknowledgment.

- **Classical CAs in scope** issue nothing. They keep signing CRLs and OCSP (those speak only of
  certificates issued before) and timestamps (signatures, not certificates). They can be revoked,
  disabled and deleted. They are not renewed (D5): issuance clamps every leaf to the CA's
  `NotAfter`, so no existing leaf outlives the CA. The real cost is the delegated OCSP responder
  certificate, which cannot be reissued: once it expires that CA answers `unauthorized` unless
  `SecurityPolicy.AllowCaDirectSigning` is on; CRLs carry on. The preview lists each responder's
  expiry.
- **Post-quantum CAs in scope whose chain is classical** (a post-quantum intermediate under a
  classical instance root) also stop. The preview lists these separately.
- **Existing classical leaves** stay valid until they expire or are revoked; same-key reissue or
  renewal is refused; re-enrolling with a post-quantum key works.
- **Profiles** are not rewritten: they are read through the mode, and the save rule refuses only
  additions.
- **SSH CAs** are affected only by instance-wide mode, under which they stop signing.
- **Pending work**: requests with classical keys are refused at issuance; open CA-creation
  ceremonies with classical keys fail at execution; bulk-reissue runs record `PqcOnly` rows.

The preview (`PqcOnlyImpactService.PreviewAsync`) lists all of the above, plus auto-renewals due
within 90 days that will fail and the console certificate. Turning on answers 409 (`MCA-CFG-030`)
until the request's `acknowledge` names each listed reason code.

Rejected: refuse to turn on until the scope is clean. No CA re-key exists yet, so "clean" means
revoking or deleting every classical CA, ending status service for certificates still valid, or
starting a new space.

## 5. Instance-level cases that cannot be post-quantum

| Item | Under instance-wide PQC Only |
|---|---|
| Console Web TLS (Q1.6 stays open) | **W1 (decided, D4)**: the Web TLS certificate is outside the mode by definition: it stays RSA or ECDSA, is issued and renewed as it is today, and is reported as the one certificate exception, until post-quantum TLS is supported. It is the only exemption the guard, the signer backstop and the breach finding know, and it is named, not inferred from the key. W2 (not chosen): refuse the mode until the operator supplies the console certificate from outside |
| System signing CA and journal checkpoint key | Allowed and reported as instance keys outside the certificate guarantee; they move with Q1.3. It issues no certificates and runs 100 years (D6) |
| Signer channel identity | Outside the mode; reported |
| Helper keys (OCSP, timestamp, CMP signer) | Follow the CA, so post-quantum under a post-quantum CA |
| TLS key exchange, ACME account keys, DPoP, passkeys | Outside the mode, which covers CA keys and certificates; stated in the console |
| SSH CAs | Stop (D7) |

## 6. Setup

Inputs: `SetupRequest.PqcOnly` in the wizard and `CA.PqcOnly` in bootstrap.yaml. When true: an
explicit classical default key family is refused; ML-DSA-65 is pre-selected; a classical root is
refused; `SecurityPolicy.PqcOnlySince` is set to setup time; the system signing CA and the helper
keys follow the existing post-quantum rules.

Seeds:

- Certificate profiles (CA, infrastructure, Web TLS and end-entity): the lists of a setup outside
  the mode, classical algorithms and key sizes included. The mode refuses the classical entries
  and the console shows them grayed out, so turning it off brings them back.
- Per-CA signing profiles, derived with `PqcOnlyPolicy.Narrow`: the three ML-DSA sets, the twelve
  SLH-DSA sets and the six composites; the one that issues leaves adds ML-KEM-768, ML-KEM-1024
  and, for the console certificate, RSA and ECDSA.
- The SCEP request profile and protocol row are not seeded; MSAE starts off.
- **Encryption profile** (after ML-KEM slice 1): certificate profile "Encryption (ML-KEM)" with
  key usage keyEncipherment, extended key usage Email Protection, key algorithms ML-KEM-768 and
  ML-KEM-1024, validity one year; and a request profile "Encryption Key (ML-KEM)" defaulting to
  it, console and API only.

Web TLS at setup (D4, W1): setup in the mode issues the console certificate as it does today,
with an RSA or ECDSA key, and the wizard and the readiness report name it as the one exception.
Who signs it under a post-quantum root is Q1.6, which stays open.

## 7. Spaces

- Creating a space already in the mode: `CreateSpaceRequest.PqcOnly`; no preview (the space is
  empty).
- A post-quantum root for a space whose CAs chain to a classical root: a system administrator
  creates a post-quantum root in the space, or a post-quantum instance root; space administrators
  then create intermediates under it; holders re-enroll with post-quantum keys.
- Spaces have no seeded profiles; instance profiles are read narrowed.
- A space administrator sees a PQC Only badge and notices, the scope-aware key defaults, and their
  spaces' rows in the readiness report; they cannot change the mode.
- Fence tests to extend: `SpaceFenceGuardTests`, `SpaceIsolationMatrixTests`, `SpaceFenceTests`.

## 8. Reporting

- **Readiness report** (schema version 2): a PQC Only group for the instance and each space: on,
  since, source; the CAs that stopped (classical key or classical chain) with their live
  certificates, last expiry and responder expiry; the classical certificates issued before the
  mode; breaches. This group walks the full chain.
- **Compliance**: a finding `PqcOnlyBreach` (critical, raises an alert) for a certificate in scope
  issued at or after "since" that is not post-quantum. It parses each certificate and its recorded
  path itself and does not trust a stored column. It should be impossible; it is the check that
  proves the guarantee, and the property test of section 10.
- **Spaces list**: a PQC Only column with the "since" date.

## 9. Data model, API and text

Migration `PqcOnlyMode`: `Spaces.PqcOnlySince` and `SecurityPolicy.PqcOnlySince`, both nullable; no
data change.

| Code | Name |
|---|---|
| MCA-POL-002 | `PqcOnlyKeyNotPostQuantum` |
| MCA-POL-003 | `PqcOnlyChainNotPostQuantum` |
| MCA-POL-004 | `PqcOnlyProtocolUnavailable` |
| MCA-POL-005 | `PqcOnlySshUnavailable` |
| MCA-POL-006 | `PqcOnlyProfileClassical` |
| MCA-CFG-028 | `PqcOnlyInheritedFromInstance` |
| MCA-CFG-030 | `PqcOnlyImpactNotAcknowledged` |

(Check each number against `ErrorCodes` when building: bulk reissue has since taken some
`MCA-CFG` numbers.)

Endpoints (new `AdminPqcOnlyController`, system administrators): `GET /api/v1/admin/pqc-only`;
`POST .../pqc-only/preview` and `POST .../pqc-only/spaces/{spaceId}/preview`; `PUT .../pqc-only` and
`PUT .../pqc-only/spaces/{spaceId}` with `{ on, acknowledge[] }`, answering 200, 202 (ceremony) or
409 with the impact.

Console: `Settings.tsx`, `SpaceDetail.tsx`, `SpacesAndQuotas.tsx`, `CaManagement.tsx`, the three
profile detail pages, `ProtocolConfig.tsx`, `CertificateRequestForm.tsx`,
`PostQuantumReadiness.tsx`, `SshCaKeyDetail.tsx`, `policyPresets.ts`, and the setup pages.

Text (N = notice, cyan; W = warning, amber; C = critical, red):

- **N1** (space card, off): "PQC Only makes this space issue only post-quantum certificates from
  post-quantum CAs. Certificates issued before it stay valid. TLS key exchange, ACME account keys
  and passkeys are outside it."
- **W2** (preview): "Turning on PQC Only stops {n} classical CAs in this space from issuing, leaves
  {p} profiles with no usable key and makes {m} enabled protocols refuse classical requests.
  Certificates already issued stay valid until they expire."
- **N3** (inherited): "PQC Only is on for the whole instance since {date}, so this space is in it
  and cannot leave it. A system administrator can change the instance setting."
- **C4** (turn off): "Turning PQC Only off ends the guarantee for this space: its CAs may then
  issue classical certificates. The change needs a ceremony, is recorded, and the readiness report
  restarts the 'since' date when it is turned on again."
- **N5** (CA form): "This space is PQC Only. The new CA's key must be ML-DSA, SLH-DSA or Composite
  ML-DSA, and every CA above it must be post-quantum too."
- **W6** (CA form, parent): "The parent '{name}' or a CA above it has a classical key, so it
  cannot sign a CA in a PQC Only space. Choose a post-quantum parent, or create a post-quantum
  root in this space."
- **W7** (classical CA page): "This CA has a classical key and its space is PQC Only, so it issues
  nothing new. It still publishes CRLs and answers OCSP for the certificates it issued before."
- **N8** (profile in scope): "PQC Only applies here: classical algorithms in these lists are not
  used, and new ones cannot be added. An empty list means post-quantum algorithms only."
- **N9** (instance-wide profile): "Spaces in PQC Only ({names}) read this profile through the mode
  and use only its post-quantum algorithms. Other spaces use it as written, classical entries
  included."
- **N10** (Settings, instance off): "PQC Only for the instance puts every space and every instance
  CA in the mode, and spaces cannot opt out. The console's own TLS certificate stays RSA or
  ECDSA, because no browser accepts another; it is the one exception."
- **N11** (console certificate, in the preview and the readiness report): "The console's TLS
  certificate stays RSA or ECDSA under PQC Only, because no browser accepts a post-quantum one
  yet. It is the one certificate outside the mode and is listed here."
- **W12** (SSH page): "PQC Only is on for the instance. No post-quantum SSH key type exists yet,
  so SSH CAs sign nothing new and none can be created. Existing SSH certificates stay valid until
  they expire."
- **N13** (readiness page): "PQC Only covers CA keys and certificates. TLS key exchange, ACME
  account keys, DPoP, passkeys and the signer channel are classical by protocol and are reported
  separately below."
- **C14** (breach): "{n} certificates issued in {scope} since PQC Only was turned on are not
  post-quantum. This should not happen: report it, and revoke them unless you know why they
  exist."
- **N15** (space create): "Create this space in PQC Only: from the start, its CAs must be
  post-quantum, sit under post-quantum CAs, and issue only post-quantum certificates. A
  post-quantum parent or root is needed first."

## 10. Build order

Each slice leaves the product working.

| Slice | Content | Tests | Effort |
|---|---|---|---|
| 0 Predicate and state | `PqcOnlyPolicy`, the TypeScript mirror, the migration, `EffectivePolicy` fields and resolver merge, error codes. No behavior change | Predicate theory over every seeded name, the composites, ML-KEM, unknown and symmetric names; resolver tests (instance, space, both, earlier date, unknown fails closed); migration on PostgreSQL | S |
| 1 Enforcement (node) | `PqcOnlyGuard`; `BuildSignedAsync`; `CaCreationService`; ceremony initiation; CA renewal; `MtlsController.Enroll`; `CsrService` intake; SSH; Web TLS resolver exclusion; protocol answers; bulk reissue reason. State is set only by tests | **Enforcement matrix theory**: path × scope (instance on, this space on, space off, another space on) × subject family × issuer (post-quantum under a post-quantum root, classical, post-quantum under a classical root). **`PqcOnlyChokepointGuardTests`**: every `SigningServiceSignatureFactory` that signs a TBSCertificate sits in an allow-listed method that calls the guard | M+ |
| 2 Switch | `AdminPqcOnlyController`, `PqcOnlyImpactService`, ceremony parameters and apply, audit, `CreateSpaceRequest.PqcOnly`, console cards | Step-up; 409 until acknowledged; 202 ceremony for a non-super turn-off; drift guard; fence matrix rows | M |
| 3 Configuration | Profile save rule and notices, `ServerKeyOptionsResolver`, scope-aware key defaults, protocol compatibility and defaults, CA form and editors | Save tests; resolver tests; protocol advisory tests; console model tests | M |
| 4 Reporting and proof | Readiness group (schema v2), `PqcOnlyBreach`, readiness page | **`PqcOnlyGuaranteeTests`**: a world with a classical instance root, a post-quantum root in space B (on), space A (off), and a post-quantum intermediate in B under the classical root; every path with every family; zero breaches from the real scan query; a row written behind the guard's back is found | M |
| 5 Signer backstop | `SigningRefusalReason.PqcOnly`; key generation, `JudgeCertificate`, `JudgePendingData`, renewal; the wire mapping; the signer is upgraded first | Signer contract tests in process and over gRPC: a classical subject, signing key or path in an in-mode scope is refused even when the node skips its guard | M |
| 6 Setup | Wizard and bootstrap.yaml `PqcOnly`, post-quantum seeds, "Encryption (ML-KEM)", Web TLS per D4, docs | `PostgresPqcOnlySetupTests`: install with an ML-DSA-65 root; the node starts; seeded certificate profiles list what a classical setup lists; the ML-KEM profile exists; an ECDSA leaf is refused; an ML-DSA leaf is issued; zero breaches | M |

## 11. Owner decisions

Decided by the owner on 2026-12-04: "1: Yes. 2: Yes. 3: Agreed. 4: Leave it classical until
post-quantum TLS is supported. 5: No. 6: Agreed. 7: Agreed".

| # | Decision | Decided | What was not chosen |
|---|---|---|---|
| D1 | Does composite count? | **Yes**, as the code constant `PqcOnlyPolicy.AdmitsComposite` | Excluding it |
| D2 | One-way or reversible | **Reversible**: a ceremony (or super), audited, "since" restarts | One-way |
| D3 | Stop issuing, or refuse until clean | **Stop issuing**, with a preview and acknowledgment | Refusing the mode until every classical CA is revoked or deleted |
| D4 | Web TLS under instance-wide (or primary-space) mode | **W1: the console certificate stays classical** until post-quantum TLS is supported, as the one named exception, reported. The recommendation was W2 | W2: refuse the mode until the console certificate is supplied from outside |
| D5 | May a classical CA in scope renew its CA or responder certificates? | **No**. The OCSP responder gap is shown in the preview | An exception clause and an exemption list |
| D6 | Instance-wide mode while the system signing CA is classical | **Allowed**; reported as outside the guarantee | Refusing until Q1.3 is built |
| D7 | SSH under instance-wide mode | **SSH CAs stop** | A guarantee that reads "X.509 certificates only" |

**D4 refined, 2026-12-05.** The owner's instance showed that post-quantum TLS is supported by
some browsers: Edge 158 on Windows 11 build 26300.9974 opens the console over an ML-DSA-65
certificate under an ML-DSA-87 root; Firefox 161 fails the handshake. The owner's answers: the
console certificate may keep (and be reissued with) a post-quantum key; the product's "no browser"
text is reworded to what was measured; and the exemption stays, "if others still need to use
Firefox/non-supported TLS routes". So the exemption covers a console certificate with an RSA or
ECDSA key only (`WebTlsKeyPolicy.IsClassical`); one with an ML-DSA key needs none and is judged
like any other certificate, and texts N10 and N11 say so.

What D4 leaves open: a console certificate with a classical key under a post-quantum CA is still
signed by a post-quantum algorithm, which no browser accepts; that is Q1.6, not this mode. And
because D5 refuses renewal of a classical CA in scope, a classical CA that signs the console
certificate today does so only until that CA expires.

Also: Principle 4 of the roadmap ("no PQC mode") is reworded to "no second code path; PQC Only is a
policy over the same path", and the merge exception of section 0 is recorded in
`docs/architecture/instance-tenancy.md` when the mode is built.

Not determined from the code: whether a disabled CA stops publishing CRLs and OCSP; whether the
setup wizard can take a supplied certificate, and whether the temporary certificate persists; the
exact refusal rendering in EST, CMP, SCEP, MSAE and cert-manager; whether environment overrides of
instance-wide settings are implemented.
