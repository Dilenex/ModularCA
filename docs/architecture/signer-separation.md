# Signer separation

Status: design accepted 2026-09-17; stages 1 and 2 are the 0.3.0 work that precedes the first
published container image. Stages 3 and 4 follow it.

## Why

Today one process holds every private key ModularCA has: the CA keys, the OCSP responder keys,
the timestamp key, the keys of end-entity certificates the CA generated for export. The keystore
file is scrypt-protected, signed and pinned, and the API process decrypts it at startup and keeps
the keys in memory for as long as it runs. Every code path that needs a signature reaches those
keys through `IPrivateKeyHandle`, and several reach past it to the raw key.

That makes the API process the thing an attacker wants, and it is also the process with the
largest attack surface: five enrollment protocols, a console, an admin API, Kerberos parsing,
CMS parsing, and every dependency those bring. A bug in any of them is a bug in the room where
the keys are.

Separation moves key custody into a small process with a narrow contract. The node still asks
for signatures, so a compromised node can still get certificates signed while it is compromised,
and that is answered by policy, rate limits and audit at the signer, and by an HSM behind it for
anyone who needs extraction resistance. What a compromised node can no longer do is read a key,
copy the keystore, or sign after the incident is over. That is the property this buys.

## Roles

The binary gains roles. A process runs any subset; all of them by default, so a single-server
install is unchanged.

| Role | Holds | Talks to |
|---|---|---|
| **signer** | the keystore, the keystore passwords, the PKCS#11 session | nothing outbound; answers the node |
| **enrollment** | protocol handlers (ACME, EST, SCEP, CMP, MSAE), the issuance pipeline | database, signer |
| **validation** | CRL and OCSP serving; the delegated OCSP responder keys only | database (read), signer for responder keys |
| **control plane** | console, admin API, spaces, principals, ceremonies, audit, the fleet module | database, signer for ceremonies |
| **ingress** | TLS termination for every hostname, routing by name (YARP) | the other roles over loopback |

Only the signer is separated in stages 1 and 2. Enrollment and control plane stay one process
until there is a reason to split them; validation and ingress are stages 3 and 4.

## Where keys are touched today

Every path that reaches a private key, from the code as of `a4f492c`. This is the migration
list for stage 1; when it is done, nothing outside `ModularCA.Keystore` holds an
`AsymmetricKeyParameter` for a stored key.

| Caller | Key | Operation |
|---|---|---|
| `CertificateBuilderService` | CA | sign a certificate |
| `CertificateIssuanceService` | CA | sign; also generates end-entity keys for server-side key generation |
| `CrlService` | CA | sign a CRL |
| `OcspResponderService` | delegated responder key, or the CA key when none | sign an OCSP response |
| `ScepService` | CA (RA) | sign and decrypt SCEP envelopes |
| `CmpService` | CA | sign CMP responses |
| `TimestampService` | TSA | sign timestamp tokens |
| `CaCreationService` | new CA | generate a key, self-sign or produce a CSR, store |
| `CertificateExportService` | end-entity | export a private key as PKCS#12 |
| `AdminCaController` | CA | infrastructure certificate reissue (OCSP, CMP signers) |
| `MtlsController` | CA | sign client certificates used for console sign-in |
| ceremonies | CA | key generation and cross-certification through `CaCreationService` |
| backup | all | export the keystore files |
| `StartModularCA` | all | unlock the keystore at startup with the main and secondary passwords |

Not in scope, because they are not signing keys: the console's own TLS key and the tenant
hostname keys (PKCS#12 files owned by the ingress/TLS layer, retired in 0.4.0), the Kerberos realm keys (symmetric,
protected by data protection, used by the acceptor), and DPoP or session secrets.

## The contract

One service, `ISigningService`, is the only door to a stored private key. Callers hold a key
reference, never a key.

```
SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext ctx) -> byte[]
DecryptAsync(KeyRef key, byte[] enveloped, SigningContext ctx) -> byte[]        // SCEP only
GenerateKeyAsync(KeySpec spec, SigningContext ctx) -> KeyRef + public key
ImportKeyAsync(KeyMaterial wrapped, SigningContext ctx) -> KeyRef                // migration, HSM import
ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext ctx) -> byte[]      // PKCS#12: end-entity keys under Export only; Backup: whole keystore files only
ListKeysAsync(SigningContext ctx) -> KeyRef[] with public keys and attributes
RetireKeyAsync(KeyRef key, SigningContext ctx)
HealthAsync() -> unlocked, key count, backend (software | pkcs11)
```

`KeyRef` is the certificate id the key belongs to plus the keystore name, which is how the
keystore already addresses entries. `SigningContext` names the caller's identity, the purpose
(certificate, CRL, OCSP, SCEP, CMP, TSA, ceremony, backup, export) and the space and CA the
operation is for. The signer decides from that whether the operation is allowed: a CA key signs
certificates, CRLs and protocol responses for its own CA; a responder key signs OCSP responses
only; export is allowed only for end-entity keys and only for a caller holding the export right;
key generation and import are allowed only under a ceremony or bootstrap context. Every decision
is audited at the signer with the context, so the signer's audit is the record of what was
signed even if the node's audit is lost.

Since 2026-10-05 the signer also parses what it signs: `SignAsync` takes bytes, but only bytes
that are the one structure the key and purpose sign. See "Typed signing as built".

End-entity keys generated for server-side key generation are not CA keys and do not need custody;
they are handed to the customer. They are generated in the node, used once to build the PKCS#12,
and never enter the keystore. This is a change from today, where they are stored; the export
service reads its keys from the keystore because they are there, not because they need to be.
Existing stored end-entity keys stay readable through `ExportKeyAsync` until they expire.

## Stage 1: the seam, in process

- `ISigningService` in `ModularCA.Shared`; `InProcessSigningService` in `ModularCA.Keystore`
  wrapping the keystore, the PKCS#11 session manager and the unlock state.
- `IPrivateKeyHandle` becomes an implementation detail of the keystore project. Every caller in
  the table above is migrated to `ISigningService` with a `KeyRef`. `PrivateKeyHandleSignatureFactory`
  becomes a `SigningServiceSignatureFactory` so BouncyCastle generators keep working unchanged.
- `KeystoreService.LoadCertKeys` and `CertKey(AsymmetricKeyParameter)` are removed from the
  public surface; the API process no longer receives key parameters at startup.
- The startup unlock moves behind the signer: the node asks `HealthAsync` and refuses to serve
  enrollment until the signer reports unlocked.
- Policy and audit as above, evaluated in process for now.
- Tests: a contract test suite runs every operation against `InProcessSigningService`; the
  existing issuance, CRL, OCSP, SCEP, CMP, TSA, ceremony and backup tests stay green with no
  behaviour change; mutation checks on the policy table.

No schema change, no configuration change, no change to the keystore file format. A 0.2.0
install upgraded to a stage-1 build behaves identically.

## Stage 2: the signer out of process

- The same contract as a gRPC service over mutual TLS: `RemoteSigningService` on the node,
  `--role signer` running `InProcessSigningService` behind a Kestrel gRPC endpoint on loopback by
  default. Loopback today; a sidecar container, another host or an HSM front tomorrow, without
  the contract changing. This is why gRPC over a local socket was not chosen.
- Identity: at bootstrap the node creates a local **node identity CA**, self-signed, held by the
  signer, which issues one client certificate to the node and one server certificate to the
  signer. Each side pins the other's certificate; there is no trust store lookup. When the
  controller exists, its mutual-TLS CA can issue these instead; the pinning stays.
- The signer holds the keystore passwords. The node's configuration loses them. On a single
  server this means the passwords move from the node's environment to the signer's; in a pod they
  are the signer container's secret only.
- Ceremonies: approval and quorum stay in the control plane; execution sends the signer a
  request carrying the ceremony's id and the approvals, which the signer verifies against the
  database before generating or importing a key. The signer has read access to the ceremony
  tables for this and nothing else.
- Backup: `ExportKeyAsync` with the backup wrap replaces the node reading keystore files; the
  backup archive carries the signer's export, encrypted as backups are today. Restore imports
  through `ImportKeyAsync` under the restore context.
- Failure: the node caches nothing signable. If the signer is down, issuance, CRL, OCSP and
  protocol responses return a service-unavailable error with a clear message, the readiness page
  shows the signer's health as a step, and validation serving continues from the last published
  CRL. Reconnection is automatic.
- Configuration: `Signer.Mode: InProcess | Remote`, `Signer.Endpoint`, `Signer.ClientCertificate`,
  `Signer.PinnedServerSpki`; for the signer role, `Signer.Listen`, `Signer.ServerCertificate`,
  `Signer.PinnedClientSpki`. Defaults keep a single process in-process.
- Tests: the contract suite runs a second time against `RemoteSigningService` talking to an
  in-test signer over loopback; refusal cases (wrong purpose, wrong CA, unpinned peer, unlocked
  false) are asserted at the wire; the live proof on ca4 issues a certificate, publishes a CRL,
  answers OCSP, runs SCEP and CMP, executes a ceremony and takes a backup with the signer as a
  second systemd unit.

## Deployment shapes

| Shape | Processes | Signer transport |
|---|---|---|
| Single server, as today | one, all roles | in process |
| Single server, hardened | node + signer as two units, signer under its own OS user | gRPC over loopback, mutual TLS |
| Container tier | node container + signer sidecar in one pod, sharing only the channel | gRPC over the pod's loopback |
| HSM | signer alone in front of PKCS#11; node anywhere it can reach it | gRPC, mutual TLS |

The image published after stage 2 is one image with both roles; the pod definition runs it
twice.

## What this does not fix

- A compromised node can request signatures for as long as it is compromised. Policy narrows
  what it can ask for, rate limits bound how much, the signer's audit records all of it.
- The signer's own memory holds keys when the backend is software. Extraction resistance is the
  HSM's job, and the signer is where PKCS#11 lives so that an HSM is a configuration change.
- The database is shared, and the signer's ceremony check reads rows the node writes. What the
  signer verifies today is that the `KeyCeremonies` row a context names exists, is `Approved`,
  is unexpired, is of an operation type that licenses the operation, and names the same scope
  and CA; with no ceremony named, that the scope's policy row waives ceremonies. It does not
  verify who approved: the approvals are JSON in that row, the policy is a row, and a node with
  database access can write all of them. There are no signed audit rows; the audit chain is an
  unkeyed hash chain in the same database. An earlier version of this section claimed otherwise.
  So a ceremony today stops a node that is merely asked to skip one, and does not stop a
  compromised node that forges one. Approvals the signer can verify (WebAuthn assertions over a
  statement the signer mints, checked against a registry the signer holds), a journal on the
  signer's own disk, and policy held by the signer are stages B and C of
  `signer-hardening.md`.
- Since typed signing (see "Typed signing as built"), what a compromised node cannot do even
  with a forged row is obtain a CA certificate, or a delegated OCSP certificate, for a key
  that is outside the signer. A forged row still gets it a CA key generated and held inside
  the signer, and a CA certificate for that key.

## Order of work

1. `ISigningService` and `InProcessSigningService`; contract tests.
2. Migrate callers in the order of blast radius: issuance and CRL, OCSP, SCEP and CMP, TSA,
   CA creation and ceremonies, export, backup, startup unlock. Each migration is one commit with
   the existing tests green.
3. Remove raw key access from the public surface; the build proves nothing outside the keystore
   project references `AsymmetricKeyParameter` for stored keys.
4. gRPC contract and `RemoteSigningService`; the signer role; identity bootstrap; configuration.
5. Live proof on ca4 with the signer as a second unit.
6. The container image and pod definition, then stage 3.

## Decisions on the open questions (2026-09-17)

- The timestamp key stays a signer key.
- Re-download of server-generated private keys ends. A key the CA generates is held on its
  request row under Data Protection, never in the keystore or the signer, until the certificate
  is issued and the holder downloads certificate, chain and key as one PKCS#12; it is deleted
  on delivery, and undelivered when the request is rejected or cancelled or its certificate is
  revoked or expires. The console's key-generation form says so. Keys already stored expire in
  place behind the signer's export policy and are not migrated.
- The signer's audit is its own table in the shared database.

## Stage 1 as built (2026-09-17)

Stage 1 is complete on `0.3.0-dev`: seventeen commits from `6c0c8fc` to `fad9d08`, the suite at
1549 tests, and an architecture test that fails the build if any type in Core, API, Auth or
Bootstrap references a key handle, the key registry, the keystore persistence, or any keystore
member returning key parameters. Where the code differs from the design above, the code is right
and this section records why.

- **`CommitKeyAsync` joined the contract.** A generated key is held pending in the signer's memory
  under a signer-minted reference and signs only under the purpose, space and CA it was generated
  for. It is written to the keystore and bound to its certificate row by an explicit, audited
  commit after the CA's database transaction succeeds; any failure before that retires it, so a
  failed creation leaves nothing usable on disk. The keystore format has no entry removal, which
  is why the write waits for the commit. Each commit rewrites the keystore file, so creating a CA
  costs three rewrites today; a batched commit is a later convenience.
- **Server-generated keys are held briefly, then delivered once as PKCS#12.** Every server-side
  key-generation flow is approval-gated, so the certificate does not exist when the key is made.
  The node keeps the key wrapped under data protection on the request row, bound to that row,
  never in the keystore or the signer; when the certificate issues, one download returns a
  PKCS#12 with certificate, chain and key under the requester's password, and the key is deleted
  in the same transaction. A rejected or cancelled request, a permanently revoked certificate, or
  an expired one drops its key on the next cleanup sweep. Keys stored before this change are
  carried on their rows as ciphertext and exportable until they expire; renewals never carry a
  key forward. The clear-text PEM export is withdrawn.
- **Backups carry whole keystore files.** The signer exports and imports keystore files as units
  (`SigningPurpose.Backup` and `Restore`), verified on import against the pinned signer. Per-key
  restore was rejected because the key that signs the keystore file is one of the keys being
  restored. Backup never exports a single key as PKCS#12: that wrap is refused under Backup for
  every key, so no CA, responder, TSA, CMP or system key can leave under a password the caller
  chooses. These two operations are permitted while the signer is locked, since they hand out no
  usable key and restoring into an empty node is how a signer comes to hold keys.
- **Locked means unavailable, visibly.** Enrollment protocol controllers and admin issuance answer
  503 with a retry hint until the signer reports unlocked; the health endpoint and the MSAE
  readiness page both show the signer's state.
- **Stricter than the table.** Every key is held to its owning CA and, when named, its space; a
  CA certificate without a CA row cannot sign; an audit-write failure does not withhold a
  signature in process, which stage 2 must change to fail closed at the signer.

Follow-ups found on the way, not part of stage 1: the automatic renewal job's rekey path
generates a key it then discards; bootstrap still writes CA-key wraps onto certificate rows.

## Stage 2 as built (2026-09-17)

Stage 2 is complete on `0.3.0-dev`: commits `e088697` to `2049172`, the suite at 1783 tests,
the contract suite run a second time over the wire against a real signer host on loopback, and
five deliberate breaks (either pin removed, fail-closed made fail-open, the ceremony check
removed, the refusal reason dropped from the wire) each caught by a test.

- **One project, `ModularCA.Signer`**, holding the proto, the client and the host, referencing
  only `ModularCA.Shared`; the seam test seals it with the other four assemblies. Refusals cross
  the wire as a permission-denied status with the reason name in a trailer, so the node rethrows
  the same `SigningRefusedException`; transport failures become `SignerUnavailable`, which the
  unlocked-signer filter and the readiness page report as "the signer is unreachable".
- **Roles.** `--role signer` hosts only the gRPC service and a health route on the same
  mutual-TLS listener; `--role node` with `Signer.Mode: Remote` loads no keystore and needs no
  keystore password; the default, all roles in one process, is stage 1 unchanged. A node in
  remote mode reads the CA certificates it used to get from the keystore from the database
  instead (`DatabaseKeystoreCertificates`), which the design had not covered.
- **Identity.** `--init-identity` creates the identity CA (ECDSA P-256, ten years) and the
  signer's server certificate; `--issue-node-identity` issues the node's client certificate (one
  year) and writes the server pin. Both sides check the SPKI pin and nothing else: no trust
  store, no chain, no dates. Rotation was reissue and re-pin until 0.5.0; see "Rotating the
  channel identity (0.5.0)" below.
- **Fail closed in the signer role**: an audit row that cannot be written refuses the operation
  before any result leaves; key generation records before the pending key becomes reachable. In
  process the stage 1 behaviour stays.
- **Ceremony at the signer.** When a context names a ceremony, the signer verifies the row
  exists, is approved and names the same CA and space before generating, committing or
  importing a key. Contexts without a ceremony id are still allowed, because spaces that do not
  require ceremonies create CAs directly; the follow-up is for the signer to read the space's
  requirement and refuse id-less key management where a ceremony is required. Ceremony expiry
  is not checked, matching the controller.
- **Operations.** The gRPC channel's reconnect backoff is bounded to five seconds, found by the
  reconnect test; the default would have left a node refusing enrollment two minutes after its
  signer returned. The command-line backup and restore read keystore files locally, so on a
  split install they run on the signer's host; the scheduled backup goes through the signer. The
  first install completes as a single process before splitting, because bootstrap writes the
  keystore locally.
- **Deployment.** `deploy/modularca-signer.service` runs the signer under its own user with the
  node unit's sandboxing; the deploy readme carries the two-unit steps.

Follow-ups: the signer audit row does not carry the ceremony id or the client certificate's
identity; the pod definition for the container tier needs the signer as a sidecar.

## Roles as built (2026-09-17)

Enrollment, validation and control plane are real roles on `0.3.0-dev`, in any combination,
the default still every role in one process. A process hosts only its own controllers and
background work; an inactive role's paths do not exist. Where the code differs from the roles
table above, this section records it.

- **One declaration per controller.** `[NodeRole(ProcessRole.X)]` on every controller; an
  application-model convention removes the controllers of the roles the process does not run
  before routing exists, so their paths answer 404 with no authentication challenge. A
  controller with no role, or with more than one, stops startup; the architecture test over the
  API assembly fails first. Validation: OCSP, the CRL and CA certificate controllers, the SSH
  CA keys, the short URLs (`/ca`, `/crl`, `/ocsp`), and the plain-HTTP listener, which only
  validation opens. Enrollment: ACME, EST, SCEP, CMP, MSAE, token enrollment, the public
  template list, the integration API (cert-manager, infrastructure), and the TSA, whose `/tsa`
  alias moved off the short-URL controller for that reason. Control: everything admin, auth,
  user, account, the setup wizard, version, the portal's info endpoint and the CSP report,
  with the SPAs and static files, the setup redirect, the CSRF cookie, the docs gate and the
  console CSP applied only there.
- **One declaration per job.** `SchedulerJobRoles` names the owner of every scheduled job.
  Enrollment owns the two protocol sweeps (ACME cleanup, protocol cleanup). Control owns
  CRL export, LDAP publishing and group sync, expiry notification, compliance, auto-renewal,
  certificate expiry, backup creation and verification, audit retention, TLS renewal and,
  from 0.4.2, the SSH login name sweep. A validation-only process hosts no scheduler.
  Migrations, the startup repairs, the policy
  sync, the bootstrap audit replay and the pending web TLS provisioning run where control
  runs; the OCSP responder warning runs where validation runs.
- **Two leases, not one.** The lease logic is unchanged, but a process without the control
  role contends for `scheduler:enrollment` rather than `scheduler`; two processes with
  different job sets on one lease would leave the loser's jobs unrun for as long as the winner
  refreshed it. A single process, and any process with control, keeps the name every install
  has used.
- **Health.** `/health` lists the roles a process runs; `/health/ready` carries a `roles`
  entry with what each active role needs and whether it has it: validation the signer
  reachable, enrollment the signer unlocked, control the database.
- **Configuration.** `--role enrollment,validation` and the like on the command line, or
  `Roles` in `config.yaml` when the command line names none; the command line wins, so the
  drop-ins under `deploy/dropins/` select the role per host over a shared file. A process
  without control refuses an unconfigured install, since the wizard is control's. Two node
  processes need two installs (they would bind the same ports), so the three-process layout in
  the deploy readme is one node process per host.

Follow-ups: the ingress role (stage 4) is what makes the split reachable under one name
(done, see "Ingress as built"); the plain-HTTP TSA alias is lost on a validation-only host,
since the listener is validation's and the TSA is enrollment's.

## Signer follow-ups done (2026-09-17)

The two follow-ups stage 2 left on the signer are closed, in three commits after `2049172`,
with the contract suite at 440 tests over both bindings and four deliberate breaks (the
requirement check removed, the expiry check removed, the ceremony id not recorded, the peer
not recorded) each caught.

- **The space's ceremony requirement is enforced at the signer.** A ceremony context that
  names no ceremony is held to the space's own row: the space it names, or the space of the
  CA it names. `RequireKeyCeremony` set, or a space the signer cannot find, refuses generate,
  commit and import as `CeremonyRequired`; a context naming neither space nor CA is
  `ContextRequired`. Bootstrap and retire are exempt as before, and a space that waives
  ceremonies is unchanged. A ceremony that is named is also held to its `ExpiresAt`. One
  consequence to weigh: infrastructure reissue (`ReissueInfrastructureCertsAsync`) sends a
  ceremony context with no ceremony id, so for a space that requires ceremonies the signer now
  refuses it until the node either gates reissue behind a ceremony or carries one.
- **The audit row names the ceremony and the peer.** `SignerAudit.CeremonyId` is the ceremony
  the context named, on every decision including refusals of ceremonies the signer could not
  verify. `SignerAudit.PeerIdentity` is the SPKI pin of the client certificate on the
  connection, computed by the gRPC host from the certificate Kestrel admitted and stamped on
  the context as a server-set property that the wire has no field for; null in process.

## Typed signing as built (2026-10-05)

Stage A of Item 1 in `signer-hardening.md`. Before it, the signer checked the key's kind, the
purpose label and the owning CA, and signed whatever bytes came with them: a CA key signed a
`cA=TRUE` certificate for any key under `Certificate`, and a certificate's TBS under `Ocsp`. Now
`SignAsync` parses the bytes (`SignedDataTypes`, `InProcessSigningService.JudgeData`) and refuses
anything that is not the structure the key and purpose sign. No wire change: `SignRequest`
already carries the key, the algorithm, the data and the context, which is all the signer needs.

The bytes must be exactly one DER object with nothing after it (they are re-encoded and
compared), so what the signer judges is what a verifier reads.

| Key | Purpose | The data must be | And |
|---|---|---|---|
| CA | `Certificate` | a v3 `TBSCertificate` | issuer is the CA's subject; `signature` names the requested algorithm; the certificate rules below |
| CA | `Crl` | a `TBSCertList`, full or delta | issuer is the CA's subject; `signature` names the requested algorithm |
| CA, OCSP responder | `Ocsp` | an OCSP `ResponseData` | the responder id is the signing key's own certificate, by name or by key hash |
| CA | `Scep` | CMS signed attributes (a DER `SET OF Attribute`) | content type `id-data`, a message digest, a SCEP `messageType` |
| CA, CMP signer | `Cmp` | a CMP `ProtectedPart` (header and body) | the header's `protectionAlg` is the requested algorithm |
| TSA | `Tsa` | CMS signed attributes | content type `id-ct-TSTInfo`, a message digest |
| pending (generated, uncommitted) | `Ceremony`, `Infrastructure` | a PKCS#10 `CertificationRequestInfo` | for the key's own public key |
| pending, generated for a new CA | `Ceremony` | its own self-signed `cA=TRUE` `TBSCertificate`, once | issuer equals subject; subject key is the key itself |
| pending, certified as a CA | `Ceremony` | a non-CA `TBSCertificate` | issuer is the subject it was certified under; the subject key is a delegated key generated under the same ceremony and scope |
| SSH CA (`ssh-ca.keystore`, `KeyKind.SshCa`) | any | nothing | a raw signature is always refused; stage 2 of `ssh-keystore.md` adds `SignSshCertificate` |

Every purpose is typed positively. The design proposed typing `Scep` and `Cmp` negatively
(anything that is not a TBS); that would have let a CA key sign an OCSP `ResponseData`, or the
payload of a keystore-file signature (the system signing CA's key signs those, inside the
keystore project, with the same ECDSA and EdDSA schemes), under the `Cmp` label.

**The certificate rules**, for any `TBSCertificate`:

- keyCertSign, cRLSign, a path length and name constraints are refused without `cA=TRUE`;
- a `cA=TRUE` certificate carries no OCSP-signing EKU;
- a CA signs a `cA=TRUE` certificate only within its own path length: a CA with a path length
  must give the new CA a smaller one, and a CA whose path length is zero certifies no CA. CA
  creation gives every intermediate a path length of zero, so an intermediate under an
  intermediate, which never validated, is now refused when it is created.

**Who may be a CA.** A `cA=TRUE` certificate is signed only for a key that this signer generated
under a ceremony context for a new CA (`GenerateKey`, which is where the ceremony row or the
scope's waiver is checked), still holds uncommitted, and has not yet certified as a CA. The
signature marks the key certified, under that subject, and it is certified once. That covers
root creation (the key self-signs) and intermediate creation with or without a ceremony (the
parent signs, for a parent in the same space or another). It is deliberately not "the context
names an approved ceremony": the node writes that row. There is no cross-certification flow
today (trust anchors are imported, not signed), and none is possible under this rule.

**Who may be a responder.** A certificate carrying `id-kp-OCSPSigning` is signed only for a
delegated key this signer generated and still holds uncommitted: under the creating ceremony
when the CA is new, or under the CA's infrastructure context on reissue, for that CA. An
external delegated responder is allowed by the owner's decision of 2026-10-05 only with
verified evidence, which arrives in stage B, so in this stage it is refused.

**What it protects against, and what it does not.**

- A compromised node cannot get a CA key to certify a key the node holds as a CA, with or
  without a ceremony row, forged or real. It cannot get a delegated OCSP certificate for a key
  it holds. It cannot use one purpose's label to sign another purpose's structure, and it
  cannot have an X.509 key sign an SSH certificate, an `SSHSIG` blob or a keystore file.
- A compromised node can still have the signer generate a CA key (by forging a ceremony row, or
  with none where the scope waives ceremonies) and have an existing CA certify it. That CA
  exists and chains, but its key never leaves the signer, every signature it makes is typed
  and audited, and it stops with the signer. Stage B (verified approvals) closes the forged
  row; stage C moves the waiver out of the database.
- Leaf certificates are signed as before. A compromised node can issue any leaf: any name, any
  EKU except OCSP-signing, any validity. `anyExtendedKeyUsage` is treated as a leaf EKU.
- OCSP content is not judged: a node can have a responder sign "good" for a revoked serial of
  its own CA. The journal's OCSP consistency check (Item 2, stage 3) is what answers that.
- A single-process install gains the typing as a guard against bugs, not against a compromised
  process, which holds the keys.

**Refusals.** `UntypedData` (not the structure, not DER, trailing bytes, not v3),
`AlgorithmMismatch`, `IssuerMismatch`, `EvidenceRequired` (a `cA=TRUE` or OCSP-signing
certificate for a key the signer does not vouch for) and `PurposeNotPermitted` (a CA-only
extension without `cA`, a path length exceeded, an SSH key). Each is audited like any other
refusal, with the hash of the bytes offered. The reason crosses the wire by name, so a node
older than the signer reports a reason it does not know as a transport failure; node and signer
are upgraded together.

**Tests.** The contract suite signs well-formed data for every row of the policy table and
offers every structure under every other purpose, on both bindings. The end-to-end tests
create a root and an intermediate with and without ceremonies through the real creation
service, and have each CA issue its responder and TSA certificates, a leaf, CRLs, an OCSP
response through the responder service and a CMP protection signature. The CRL service itself
runs against the typed signer on PostgreSQL (`PostgresTypedCrlTests`), since its counter lock
is raw SQL.

## Ingress as built (2026-09-17)

The ingress role is real on `0.3.0-dev`, in five commits after the signer follow-ups, the
suite at 1924 tests, and four deliberate breaks (merge precedence inverted, the local
fallthrough removed, the Kerberos headers stripped in the proxy, the dangerous flag accepted
off loopback) each caught by a test, the last one twice (at configuration validation and in
the trust policy). Where the code differs from the roles table above, this section records
it.

- **A role, not a node role.** `ProcessRole.Ingress = 16`; `All` includes it, `Node` stays
  the three. The default single process therefore runs the ingress with no route and routes
  nothing: every name is served by its own roles, which is the behaviour every install had.
  An ingress-only process holds a locked, empty in-process signer as setup mode does (no
  keystore, no keystore password, no signer client certificate on that host), the role
  convention leaves it no controller, the scheduler is not hosted, the console is control's;
  it serves `/health` and the health probes. The TLS handshake is the node's, unchanged: the
  same SNI selection over the same tenant hostname certificate cache, so the ingress and a
  node present exactly the same certificates.
- **Two sources, one table, pure rules.** `IngressRouteTable.Merge` in Core: `Ingress.Routes`
  and the tenant hostnames whose new `NodeUpstream` column is set; configuration wins for the
  same host; no upstream is not a route; a value that does not parse is dropped and logged
  rather than routed somewhere odd. `IngressRouteTableService` serves a dictionary snapshot,
  rebuilds on `Ingress.RouteRefreshSeconds` and after every change the hostname service
  makes, keeps the last database rows when the database is unreachable, and raises a change
  only when the set differs; `IngressProxyConfigProvider` in the API turns each entry into
  one YARP route (host match, any path) and one cluster.
- **A branch, not an endpoint.** The design said YARP before the local endpoints; the proxy
  is a `MapWhen` branch right after the forwarded-headers step instead. Endpoint routing
  would have run every local middleware first, and `HttpSchemeEnforcementMiddleware` would
  have redirected a tenant's plain-HTTP revocation request to HTTPS before YARP saw it. The
  branch meets no local redirect, security header, rate limit or authentication; the node
  applies its own. A host with no upstream, the public domain included, never enters the
  branch and continues down the local pipeline as before.
- **Two destinations per cluster, chosen by arrival.** The plain-HTTP listener is the
  ingress's as well as validation's. A cluster holds the HTTPS upstream and, when the route
  names one, the node's own plain-HTTP listener; the pipeline step picks the destination by
  which listener the request arrived on, so `http://tenant/crl/...` reaches that node's plain
  listener and its CRL, with no redirect. When the chosen destination is withheld by the
  active probe (`/health/live` on every upstream, consecutive failures), the step answers 503
  with a body naming the host rather than sending the request to a node known to be down.
  YARP's default answer would have been an empty 503 or a 502 from the failed connection.
- **Upstream trust, in a fixed order.** Per cluster: a route's SPKI pin; else the shared
  upstream CA (chain only, the name is not checked, since a node is reached by address and
  its certificate names its public name); else, for loopback destinations only, anything
  under `DangerousAcceptAnyUpstreamCertificate`; else the system store. A non-loopback
  `https://` route under the flag stops startup, and a database route that is not loopback
  never gets the exception whatever the flag says. The client factory replaces a cluster's
  client when its metadata changes, so a new pin is not served by the old callback.
- **Headers.** `X-Forwarded-For`, `-Proto` and `-Host` are set on the way to the node (YARP's
  default), which the node honours from loopback and `Http.TrustedProxyCidrs`; the Host
  header sent to the node is the upstream's, as YARP does by default, and the node takes the
  original from `X-Forwarded-Host`. `Authorization: Negotiate` and `WWW-Authenticate` pass
  through untouched, held by a test that hosts the real wiring in front of a stub node.
- **Health.** `/health/ready` gains an `ingress` entry: the table built, the database
  reachable, the routes by source, and per upstream what the probe last found. A node that is
  down is reported, not made the whole ingress's failure, since the other hosts are still
  served; the design's "routes loaded, upstream health summary" is read that way.

Limits, recorded rather than hidden: the ingress terminates TLS, so a client certificate
presented to it is not forwarded; the mTLS sign-in name and the EST client-certificate name
must stay on the process that hosts control and enrollment (no upstream for them). The
public domain is proxied only when a route names it; the design's "served locally when it
has no route" holds. Kestrel's 10 MB request body limit applies on the ingress as on a node.

Follow-ups: a console field for `NodeUpstream` (the API and the audit row exist); HTTP/2
and gRPC to upstreams are not needed today and not configured; the pod definition for the
container tier with the ingress as its own container.

**Since 0.4.0 S2 (2026-09-28)** tenant hostnames are gone (see `instance-tenancy.md`), and with
them the database source above. `Ingress.Routes` is the only source, built once at startup:
no refresh, no `RouteRefreshSeconds`, no `NodeUpstream`, no route source in the cluster
metadata. Every name, on the ingress and on a node, is presented the instance's web TLS
certificate. The `ingress` health entry carries the route count and the probe results. The
branch, the destinations chosen by arrival, the upstream trust order and the header handling
are unchanged.

## The pod as built (2026-09-19)

Step 6 of the order of work: `deploy/container/modularca-pod.yaml`, a Kubernetes pod manifest
that Podman runs as written and Kubernetes runs as a Pod. One image, run twice — `--role signer`
and `--role node` — sharing the pod's network namespace and nothing else that matters. The
signer alone mounts the keystores volume; the node never does. The config volume is shared and
the signer mounts it read-only. The signer publishes no port.

What the design left to the operator's hands, the pod does with init containers, and that needed
one addition to the product. The identity commands printed two config sections for an operator
to transcribe onto two hosts. `--issue-node-identity --apply <config.yaml>` now writes both halves
into the one `Signer:` section of a shared file — the node reads `Mode`, `Endpoint`,
`ClientCertificate` and `PinnedServerSpki`; the signer reads `Listen`, `ServerCertificate` and
`PinnedClientSpki`; `SignerConfig` was already one class carrying both — splicing that section
and leaving every other byte of the file alone, then loading it back and restoring the backup if
it did not read as written. It is idempotent, which is what makes it an init container: a file
that already names a remote signer with both pins set is not touched. `--init-identity` already
refused to replace an existing CA, and the entrypoint gained a `--bootstrap-only` mode so the
first-install bootstrap runs once, by one process, before anything else from the image starts.
The entrypoint also refuses to bootstrap for a signer or ingress role: two processes from one
volume racing to create the keystore was the failure that check exists to prevent.

The image is unchanged from stage 2. Both systemd units now order after `postgresql.service`
rather than the MySQL units they still named.

Not done here, and recorded: the ingress as its own container in the pod (its follow-up above
still stands — the pod is the "node container + signer sidecar" row of the deployment table, not
the multi-tenant shape), and a live proof of the pod on ca4, which needs Podman on a host that
has it. Stage 3 follows that proof.

**Later (2026-11-09), after a run of the pod under rootless Podman and Quadlet.** Three things
above no longer hold. `--init-identity` refused an existing CA with exit 1, so the pod failed at
its second start; it now exits 0 for an identity that is whole and still fails for a partial or
inconsistent one. The shared config volume let the node write what the signer loads
(`Hsm.ModulePath` above all); the signer now has its own volume, mounted as its `--signer-dir`,
filled once by `--migrate-signer-dir` as an init container, and `--issue-node-identity --apply`
with `--signer-dir` writes the node's half into the node's `config.yaml` and the signer's into
`signer.yaml`. And the config volume is not written only by the init containers: the node writes
`config.yaml`, the web TLS certificate and the Data Protection key ring there while it runs. The
node also no longer depends on starting after the signer: it reads the wrapped secrets in the
background once the signer answers, and `--role signer --check-ready` gives a container manager
something to probe. `packaging/README-DEPLOY.md`, "The pod", is the current description.

**Later the same day: the node's volume is cleaned.** The config volume still held what the node
never reads once the signer had its own directory: `keystore.yaml` as bootstrap left it, and after
an upgrade from 0.4.3 the identity files and the signer's half of `Signer:` and `Hsm:` in
`config.yaml`. `--issue-node-identity --apply` with `--signer-dir`, the `node-identity` init
container and the only one that mounts both volumes read-write, now removes each once the signer's
copy checks out (`NodeSideSignerCleanup`): the passphrases byte-identical or equal, the identity
whole and the one both pins match. One line-based redaction, checked by deserialising the result,
takes the signer's keys out of `config.yaml` (keeping the node's half and every other line), out
of the `config.yaml.*.bak` copies beside it (which are kept), and out of every new copy `--apply`
and the clean-up write. A file that does not check out is
left with a warning and never fails the pod. The keystore passphrases then exist only in the
signer's volume, which therefore has to be in the volume backups. The two-unit install keeps its
manual step, since there the two directories belong to two accounts and `--apply` is not used.

## Keystore events from a separate signer (2026-11-09)

The keystore service records what happens to a keystore file from static code with no audit
service at hand (`KeystoreService.EmitKeystoreAudit`): `KeystoreLoaded` for `ca-certs.keystore`,
`ca-trust.keystore` and `ssh-ca.keystore` at every unlock, `KeystoreInitialized` when
`ssh-ca.keystore` is first created, `KeystoreAppended` when a key is committed or imported (a new
CA and its responder keys, an SSH CA key, a restore), and `KeystoreSignatureFailed` or
`KeystorePinMacFailed` when a file, an entry or a pin does not verify, on load and on append. It
appends them to a JSON-lines file. A wrong passphrase was not among them when this was written:
only verification failures were recorded. The follow-ups below add `KeystoreUnlockFailed`.

In one process that file is `logs/bootstrap-audit-*.jsonl`, which the node replays into the audit
trail at its next start (`BootstrapAuditReplayService`). With the signer apart it was the signer's
own `logs/` (`<signer-dir>/logs`), which nothing read: on two units the events piled up there, and
in the pod that directory is an `emptyDir`, so they were discarded at every restart. None reached
the audit trail.

**What the signer can write.** The signer's `db.yaml` holds the application database only; it has
no credential for the audit database, and the audit trail (`AuditLogs`, the hash chain) is written
by the control plane as the audit role. The signer does write `SignerAudit`, itself, in the
application database, as the same database role the node uses: one row per decision before it
answers. Nothing reads that table into the console's audit views and it is not on the hash chain;
it is the signer's record, and the node, sharing the role, can rewrite it (see "What this does not
fix").

**The choice.** The signer keeps its keystore events in a journal on its own disk and the node
reads them over the existing channel:

- The signer role with `--signer-dir` points the keystore service at `<signer-dir>/audit-journal/`
  (`keystore-audit-yyyyMMdd.jsonl`, owner-only), not at `logs/`, so the pod keeps it in the
  `modularca-signer-config` volume. Files an earlier build left in `<signer-dir>/logs` are moved
  in at the first start. Nothing in the product prunes the journal.
- One call is added to the wire, `ReadKeystoreEvents(after_file, after_line, max)`, which returns
  the events after a position, oldest first, the event at the position itself (`anchor_json`) and
  whether there are more. It takes no signing context and is not a signer decision: it reads a
  file. It is the only thing the node can do with the journal. `after_file` is compared with the
  journal's file names and never opened. The signer rebuilds each line from the six fields a
  keystore event has (timestamp, action, keystore name, success, detail, instance id), each held
  to a length, so nothing else a line might hold crosses the wire.
- The control role polls it (five seconds after start, then every minute;
  `SignerKeystoreEventDelivery`) and writes each event through `AuditService` and
  `AuditHashChainService`, as a `Keystore` row by `system-signer` (at first `system-bootstrap`;
  see the follow-ups below) marked `DeliveredBySigner`,
  with the `BootstrapEntryId` the file replay uses (a hash of file, line and text). An event the
  trail holds is passed over. Each event is looked for in the audit database after it is logged,
  and the first that is missing ends the pass, so the order of the journal is the order of the
  trail and the position never passes an event that is not recorded.
- The position is the node's own, `config/signer-audit-cursor.json`: file, line and the id of the
  last event recorded. It is kept in a file and not derived from the trail because audit
  retention removes old rows, and a node that then read from the beginning would record them
  again. When the event the signer returns at that position is not the one the node recorded
  (the signer's directory was restored from a copy, or replaced), the node reads from the
  beginning; the ids keep what is still in the trail from being recorded twice.

**What a compromised node can and cannot do.** It can withhold: stop polling, or write nothing.
It can delete audit rows it can reach through the audit role, as before. It cannot remove,
reorder or alter an event on the signer, because no call does that and the journal's files are
the signer's account's alone; after the incident the journal is the record to compare the trail
with. It cannot forge a signer event's id into suppressing a later one except by writing audit
rows, which it could always do. Events the signer raises while the node is down wait in the
journal for as long as it takes.

**Alternatives weighed.**

- *Record keystore events in `SignerAudit`, where the signer already writes.* No new call and no
  file, but the table is not the audit trail: no view reads it and it is not chained, so the
  events would still not be where auditors look, and getting them there means the node copying
  rows from a table it can rewrite as the same database role. An event raised while the database
  is down would also be lost, and the loudest ones are raised exactly then.
- *Give the signer the audit database.* It would write the trail directly, with a credential and
  a database right it does not have today, on a process whose point is to hold as little as
  possible, and two writers would contend for one hash chain. Rejected.
- *Have the signer push to the node.* The signer talks to nothing outbound, by design.
- *An acknowledgement call, so the signer can prune.* It would let the node change what the
  signer keeps. The journal is a few lines per start and per key; it is kept.

The shared layout (a signer without `--signer-dir`) has no journal: its events go to `logs/` as
before, where the node replays them if the signer's account can write there. A single process
was left unchanged by this work, including that its runtime events were replayed at the next
start, not sooner; the follow-ups below change that.

## Follow-ups to the keystore event journal (2026-11-10)

Four things the journal work left open, each built on it and none changing what it decided.

**An actor of their own.** Rows written from the signer's journal were by `system-bootstrap`, the
actor of the file replay, and could be told from the node's own only by `DeliveredBySigner` in the
details. They are now by `system-signer` (`BootstrapAuditReplayService.SignerActor`) and keep the
mark. The ids that keep an event from being recorded twice are read from the rows of both actors,
so a node that delivered events on the earlier build and is then upgraded records none of them
again, whether it reads on from `config/signer-audit-cursor.json` or, having lost it, reads the
journal from the beginning. The old rows are not rewritten: the trail is append-only and they are
on the hash chain.

**A failed unlock is an event.** `KeystoreSignatureFailed` and `KeystorePinMacFailed` covered a
file, entry or pin that did not verify. A keystore that verified and then could not be decrypted
(the secondary passphrase does not unwrap the main one; the main one opens no entry; the file,
the wrapped passphrase or `keystore.yaml` cannot be read as what it is) raised nothing. The three
load paths now record `KeystoreUnlockFailed` for the keystore and rethrow. What counts is a
`CryptographicException`, which an AES-GCM tag mismatch is, or an `InvalidDataException`; a
missing passphrase file or a database that cannot be reached is not recorded as one, because
nothing was tried against the keystore, and because the node of a split install runs the
command-line backup without a passphrase file and falls back to a locked signer, which must not
look like an attack. The event's detail is fixed text and the exception's type name. The message
is left out on purpose, and where the event is written no passphrase is in scope: nothing of one,
or derived from one, can reach the journal, the replayed file, the wire, the audit row or the
console. A wrong secondary passphrase on a keystore whose pin has a MAC is still caught earlier,
as `KeystorePinMacFailed`, which is what a changed secondary passphrase looks like from the pin.

**The signer's command-line tools.** `--backup` and `--restore` with `--role signer --signer-dir`
are a process beside the signer. They did not open the journal, so the keystore service in that
process wrote its events to `logs/` under the application directory, which on a split install is
the node's and not the signer's to write, and the run itself was recorded nowhere. Both now open
the journal first (`SignerToolJournal.Open`, the same `KeystoreAuditJournal.Open` the signer role
calls) and append one event when they end: `BackupCreated` or `BackupRestored`, a failure when
the exit code is not 0 or an exception stopped the run, with the exit code and the archive's file
name. The node writes these two as `Backup` rows, as the console's are; every other journal event
stays a `Keystore` row. The wire is unchanged: the event uses the six fields, with no keystore
name. The signer and the tool append to the same day's file from two processes, so the writer
tries again a few times when the other holds the file. `Append` is on the journal class and not on
`ISignerEventJournal`: the node still has no call that writes.

**A single process records as it goes.** With the signer in process the events of a running node
(a key appended, `ssh-ca.keystore` created, a verification failure during an append) sat in
`logs/bootstrap-audit-*.jsonl` until the next start. The keystore service now raises
`KeystoreService.AuditEventWritten` after it appends a line, and the control role runs
`LocalKeystoreEventRecorder`, which on that signal, a moment later, has
`BootstrapAuditReplayService.RecordNewLinesAsync` record every whole line the trail lacks. Two
things keep this from duplicating what the drain replays. The row is the replay's row with the
replay's `BootstrapEntryId` (file name, line position, text), so the drain at the next start, or
a bootstrap's, finds each line recorded and writes none. And the recorder never renames or
removes the file: the keystore service may be appending to it, and a line written between a read
and a rename would be lost, so the rename stays with the drain, which runs before the node
serves anything. Each line is looked for in the audit database after it is logged and the first
that is missing ends the pass; a pass that could not finish is tried again every minute, and the
lines are in the file for the next start if the node stops first. It runs only with an audit
database, since without one a line cannot be told from one already recorded. A node whose signer
is remote does not run it; it reads the journal instead.

What this does not do: a signer on the shared layout that runs as its own process still has its
events replayed only at the node's next start, and the journal is still never pruned.

## The signer's HSM settings in its health answer (2026-11-09)

`HealthAsync` answered unlocked, key count and backend. As a role the signer now adds what it
loaded from `Hsm:` at start: enabled, the module path, the slot and each CA label with its key
label (`HealthResponse.hsm`, `SignerHealth.Hsm`). The signer role registers that status and the
gRPC host attaches it; the in-process signer reports none, since a node that hosts the signer
reads its own file. The console's Settings page shows it for a remote signer
(`HsmSettingsSummary.From(config, signerHsm)`), and never the node's own stale `Hsm:` section.
The types have no field for the PIN or a mapping's key id, so neither can be asked for. No call
was added and nothing the node sends changes the answer. What it costs: a node, and so a
compromised node, learns the module path, the slot and the key labels of its signer; it could
already see the backend and, through `ListKeys`, which keys are on the token.

## Rotating the channel identity (0.5.0)

`docs/plans/ca-rekey-design.md`, section 9.2, as built. Before it, replacing the channel's keys
meant `--init-identity --force` and `--issue-node-identity --apply`, which is safe only where both
processes start together.

- **Pin sets.** `Signer.PinnedServerSpki` and `Signer.PinnedClientSpki` hold a set
  (`SpkiPin.NormalizeSet`): pins separated by commas, semicolons or line breaks, or by spaces when
  an entry is not one pin as a whole. A single pin is a set of one, so every existing configuration
  reads as before. A set with any entry that is not a pin matches nothing and the process refuses
  to start, as a bad single pin did. The listener and the node's channel compare the peer with
  every pin of the set, each in constant time. `SpkiPin.Matches(certificate, string)` keeps its
  single-pin meaning (the ingress's upstream pin uses it).
- **Three steps**, `--role signer --rekey-identity prepare|promote|finish --apply <node config.yaml>`
  (`SignerIdentityRotation`). `prepare` writes the three `.next` files, each through a temporary
  file and one rename, then adds the new server pin to the node's set and the new client pin to the
  signer's, changing only that line of each file (`YamlSectionSplicer.SetKey`). `promote` replaces
  each live file by its `.next` file with `File.Replace`, which keeps the old one as `.bak`: the
  identity CA, then the server certificate, then the client certificate. `finish` cuts each set to
  the live certificate's pin. Both processes restart after each step.
- **Stopped part way.** Every state between two file writes leaves each process's live certificate
  in the other's set, so both start and admit each other, and running the step again completes it.
  A promote stopped after the identity CA took its new name leaves a server certificate issued by
  the CA's `.bak` file; `--init-identity`, which the pod runs at every start, accepts that while a
  `.next` file remains. `--issue-node-identity --apply` counts a channel as applied when each set
  holds the live certificate's pin, so the pod's init container leaves a rotation alone.
- **Order.** `promote` with no `.next` file is refused (or reported done when an old pin is still
  in a set); `finish` while a `.next` file remains is refused; `prepare` while a set holds more
  than the live pin and nothing is prepared is refused, since a rotation is promoted and not
  finished.
- **Records.** Each step appends `SignerIdentityRotated` to the signer's audit journal
  (`SignerToolJournal.IdentityRotationStep`). At start the signer role writes a `KeyOperation`
  (type 48, `keyOp` 7) to its issuance journal when its server key or admitted client keys differ
  from the newest such record (`SignerChannelIdentityRecord`): `caKey` is the SHA-256 of the
  server certificate's SubjectPublicKeyInfo and `admittedKeys` (key 75) the sorted SHA-256 values
  of the admitted client keys; no `ca`. The newest record is found by reading the journal's
  segments newest first, not through the key state index, which these records do not enter.
- **Keys.** `SignerIdentity` takes the algorithm: ECDSA P-256 (the default) or P-384, chosen with
  `--identity-key` on `--init-identity` and `--rekey-identity`; a rotation otherwise keeps the
  current server certificate's. Nothing else is accepted, because Schannel fails the handshake on
  an ML-DSA-signed certificate before the pin callback runs. To offer ML-DSA later: a TLS stack
  that completes an ML-DSA (or composite) handshake on every supported platform (Q5.1), a value
  in `SignerIdentityKeyAlgorithm` with its key generation and signer in `SignerIdentity` (the
  `CertificateRequest` path is ECDSA-only), `KeyAlgorithmOf` reading the new key, and
  `IssuedBy`, which builds a chain with the platform engine, judged by the managed validator for
  such a certificate. The rotation itself does not change: it is how such an identity would be
  introduced.
- **Not done.** `--apply` is required; there is no print-only form for a node on another host.
  On the packaged install the two directories belong to two accounts, so the steps run as root
  and the `.next` files are given to their accounts before `promote`. The configuration files are
  rewritten in place, as `--issue-node-identity --apply` does, not through a rename, so that they
  keep their owners and modes.

## Secrets the node must keep, wrapped behind the signer (2026-09-18)

The signer holds every private key, and a node in remote mode holds none. Three database columns
are not covered by that, because what they hold is not a signing key: `KerberosRealmEntity.ProtectedKey`
(symmetric Kerberos keys), `CertRequestEntity.HeldPrivateKey` (a requester's key held between
request and collection) and `EnrollmentTokenEntity`'s CMP shared secret, which the authority has
to be able to recover because password-based message authentication is symmetric. All three are
wrapped with ASP.NET Data Protection, whose keys live on the node. A stolen database plus a stolen
node therefore yields all three in the clear, which is weaker at rest than the separation suggests.

The wrapping key moves behind the signer, so that recovering those columns needs the keystore as
well. The contract gains two operations over opaque bytes, distinct from `ExportKeyAsync`, which
is about keys the signer already holds:

```
WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext ctx) -> byte[] wrapped
UnwrapSecretAsync(byte[] wrapped, SigningContext ctx) -> byte[] secret
```

`kind` is not a key reference: the caller never chooses which key wraps for it. A wrap names what
the secret **is**, and the signer decides what may wrap and unwrap that kind.

### Which key wraps, and where it lives

The wrapping key is derived, per blob, from a private key the keystore already holds — the key
pinned for `ca-certs.keystore`, which is the system signer `FileKeystorePersistence` already
resolves and which the legacy end-entity wrap already unwraps under:

```
kek = HKDF-SHA256(ikm = PKCS#8 of the designated keystore key,
                  salt = 32 random bytes, per blob,
                  info = "ModularCA.SecretWrap.v1" || kind || key id)
```

and the secret is then AES-256-GCM under that KEK, with the blob's own header as associated data.
The KEK exists only where that private key exists, which is the keystore, which is behind the
signer. A node in remote mode cannot derive it.

A dedicated wrapping key pair, generated by the signer and appended to the keystore as its own
entry, was the first design and was dropped. A keystore entry is a private key **paired with a
certificate**; the certificate goes into `ca-trust.keystore`, and everything loaded from there is
a trusted authority, which EST `/cacerts`, SCEP, the CRL service and the trust bundle publish. A
wrapping key is not a trust anchor and has no business in any of them. Deriving avoids inventing a
second keystore format, avoids a runtime keystore rewrite, and works whatever algorithm the
designated key is — RSA, ECDSA, Ed25519 or ML-DSA — because the key is HKDF input material, not an
encryption key. It is worth saying plainly that this is key reuse: the same private key signs and
seeds a KEK. It is a one-way derivation from the private key, not an encryption under it, so there
is no chosen-ciphertext interaction between the two uses; it is still reuse, and an HSM-held key
cannot do it at all (below).

### How a blob names the key that wrapped it

The blob is self-describing, so a key can be rotated:

```
"MCAW" | version (1) | kind (1) | key id (32) | salt (32) | nonce (12) | ciphertext+tag
AAD  = "MCAW" | version | kind | key id          (the first 38 bytes)
```

The **key id** is SHA-256 over the DER `SubjectPublicKeyInfo` of the designated key's certificate:
the same SPKI digest the keystore pins, the signer's identity pins and the registry matches on.
Unwrapping resolves the key by that id and by nothing else. So:

- new secrets are wrapped under whichever key is designated now;
- old blobs keep unwrapping under the key their id names, for as long as the keystore holds it —
  and the keystore has no entry removal, so it does;
- rotation is: designate a new key, and let each column's owner re-wrap its rows on its own sweep.
  Nothing has to be re-wrapped at once, and nothing breaks if nothing ever is.
- a blob whose key id the signer does not hold is `UnknownKey`, not a decryption failure.

The **kind** is in the associated data, so the separation below is not only a policy check: a blob
wrapped as a held private key does not authenticate as a CMP secret even if the policy were
bypassed, because the AAD would differ and AES-GCM would refuse.

### Version 3: the passphrase and the key together (0.5.0)

The derivation above takes one input, the PKCS#8 encoding of the designated key, and that encoding
holds nothing its public key does not determine: for an RSA or ECDSA key it is rebuilt byte for
byte from the private values (`SystemKeyReconstructionTests`). The key's certificate is in the
database. Whoever can compute a classical private key from its public key therefore opens every
version 1 and version 2 blob with a copy of the database alone.

A signer that has the secondary passphrase of `ca-certs.keystore` writes version 3 instead. One
layout serves a secret with a binding and one without:

```
"MCAW" | version 3 | kind (1) | key id (32) | binding length (u16, 0 for none) | binding (UTF-8) | salt (32) | nonce (12) | ciphertext+tag
AAD  = everything before the salt
ikm  = u32be(len(passphrase)) || passphrase || u32be(len(PKCS#8)) || PKCS#8
kek  = HKDF-SHA256(ikm, salt = 32 random bytes per blob, info = "ModularCA.SecretSeal.v3" || AAD)
```

The passphrase is in no database and no certificate; the PKCS#8 encoding is in the keystore only.
The key needs both, so a copy of the passphrase without the keystore opens nothing either, as
before. The version byte says which derivation sealed a blob, and a blob is opened that one way:
a version 1 or 2 blob by the legacy derivation, which stays as a read path, a version 3 blob by
this one, and neither is tried for the other. A signer with no secondary passphrase still seals
the legacy way and says so in its log; it does not open a version 3 blob.

`ResealSecretAsync(wrapped, binding, ctx)` under the purpose `SecretReseal` takes a legacy blob and
returns the same secret in a version 3 blob, checked by opening it before it is returned. The
secret does not leave the signer and the signer writes no row. It re-seals the two kinds the node
keeps in its database, `CmpSharedSecret` and `SettingSecret`, and the purpose permits nothing
else. The control role runs `SealedSecretReseal` at every start, in the background, after the
settings step has read the secrets: each legacy blob in `SettingsSecrets.Value` and
`EnrollmentTokens.CmpSecretWrapped` is offered to the signer and replaced by one statement that
changes the row only while it still holds the blob that was read. A secret setting keeps its
version and revision. What is left is counted in the log, in a `SealedSecretResealRun` audit
record and under `sealedSecrets` in the health check's data. A backup archive seals its
`secrets/*.wrapped` under version 3; an older archive restores through the legacy read path.
Backups, replicas and database copies made before the re-seal keep the legacy blobs.

### Who may wrap and unwrap what

| `SigningPurpose` | may wrap | may unwrap |
|---|---|---|
| `Cmp` | `CmpSharedSecret` | `CmpSharedSecret` |
| `Certificate` | `HeldPrivateKey` | — |
| `Export` | — | `HeldPrivateKey` |
| every other purpose | nothing | nothing |

`KerberosRealmKey` is a kind the format knows and the policy permits to no purpose, so today it
cannot be wrapped or unwrapped at all; adopting it means adding its purpose and its row, and the
availability question below has to be answered first.

A CMP caller therefore cannot unwrap a held private key, and the issuance path that wraps a held
key cannot read one back — reading it back is the export path's right, which is already the
right a person holds. Wrap and unwrap are separately permitted for that reason. Neither is held
to a CA or a space: the wrapping key is the signer's, not a CA's, so there is no owner to hold it
to. The context still names them and the audit still records them.

Neither operation runs while the signer is locked, and neither runs when the designated key is on
a PKCS#11 token, since the token will not hand out the key material HKDF needs. An HSM install
therefore keeps Data Protection for these columns until the signer gains a token-side wrap
(PKCS#11 C_WrapKey), which is the same shape and a later change.

### What the audit row says

One row per call, allowed or refused, as for every other decision. `Operation` is `WrapSecret` or
`UnwrapSecret`; `Purpose`, `Caller`, `CaId`, `SpaceId` and `PeerIdentity` as usual; `SecretKind`
names what kind of secret it was, and `WrappingKeyId` the key id the blob names, so the record
shows which key a rotation has left in use. `DataHash` is SHA-256 **of the wrapped blob**, on both
operations and in both directions — never of the plaintext, which would make the audit a
verification oracle for the secret it is protecting. A refusal records the kind and the key id it
was told, the way a refused ceremony records the ceremony it was told.

### The CMP secret, first

`EnrollmentTokenEntity.CmpSecretPlaintext` becomes `CmpSecretWrapped`: base64 of the blob above,
written by `EnrollmentTokenService.GenerateCmpSharedSecretAsync` and read by
`CmpService.TryVerifyPbmAsync`, which is the only consumer. The column has never been deployed, so
the rename and the widening fold into `InitialCreate` rather than arriving as a migration. The
console's "last four characters" hint moves to its own `CmpSecretLastFour` column, because it can
no longer be taken from a column that is now ciphertext, and four characters of a 43-character
random secret was already what that screen showed.

The other two columns are not migrated yet. For `CertRequestEntity.HeldPrivateKey` it is the same
shape and a bigger blast radius: `HeldKeyService` binds its ciphertext to the request id through
the Data Protection purpose string, which the wrap does not do, so adopting it means either
accepting that a blob moved between rows still unwraps, or binding the row id into the AAD — the
latter, and it is a format the envelope already has room for. For `KerberosRealmEntity.ProtectedKey`
see the next paragraph, which is the reason it is last.

### Availability, honestly

These secrets become unreadable when the signer is unreachable. For CMP that is the right
coupling: CMP cannot issue anything without the signer either, so the protocol was already down,
and one extra round trip per CMP transaction is nothing beside the signing round trips in the
same transaction.

Kerberos realm keys are not like that. They are read on **every** MSAE authentication — every
Windows autoenrollment request, at machine-account scale, on a schedule the domain sets and not
us. Putting the signer in that path makes an unreachable signer into a domain-wide authentication
outage rather than an issuance outage, and makes the signer's throughput the ceiling on
autoenrollment. So the caching story has to be decided before that column moves, and this is what
it should be: the realm key is unwrapped once and held in the node's memory, per realm, with a
bounded lifetime (minutes) and a refresh that fails soft — an unreachable signer keeps serving
from the cached key until the entry expires, and only then does authentication stop. That is the
opposite of the fail-closed rule for signing, deliberately: a signature is a new artifact the
world will trust, and a Kerberos acceptor check is a door that was already open.

And the part that cannot be engineered away: **caching a decrypted secret puts plaintext back in
the node's memory.** So does using it once without caching. The node has to compute a MAC, so the
node has to hold the key, so an attacker with code execution on a running node gets every secret
that node uses while they are there. Caching only widens the window from "during the request" to
"for the cache's lifetime". It is a real cost and it is chosen, not overlooked.

### What this buys, and what it does not

Wrapping protects these columns **at rest**, and only at rest. A stolen database is now useless
without the keystore; a stolen database plus a stolen node is now useless too, where before it was
enough. What it does not buy: a live compromised node can ask the signer to unwrap anything its
purpose permits, for as long as it is compromised, exactly as it can ask for signatures — bounded
by the policy table, recorded in the signer's audit, and not prevented. And once unwrapped, the
secret is plaintext in the node's memory because that is the only place it can be used. This moves
a class of offline attack out of reach. It does nothing about online ones.
