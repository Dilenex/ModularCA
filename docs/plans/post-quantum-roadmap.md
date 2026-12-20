# Post-quantum roadmap

Status: **agreed 2026-12-03; partly built.** The release this plan is for is 0.5.0 (developed
as 0.4.7 until the owner renamed it on 2026-12-19). What is built is in `CHANGELOG.md` under its
`0.4.7-dev` test builds; a phase that is not named there is not built. Written on `0.4.7-dev`
(opened from `0.4.6-dev` at `8064ca67`). The owner's decisions are under "Decisions" below: every
phase is in scope for 0.5.0, and composite certificates are the main focus. The inventory comes from a search of the
code, not from running each path; Phase 0 exists to replace that with tests.

## The assumption

Plan as if RSA, ECDSA, EdDSA and (EC)DH are broken: a signature under any of them can be forged and
anything encrypted to them can be read, including traffic and files recorded earlier. Symmetric
cryptography and hashes stand: AES-256, SHA-2, HMAC, HKDF, scrypt.

Two different deadlines follow from that:

- **Confidentiality is already late.** Whatever is encrypted to a classical key today can be
  stored now and read later. This covers TLS sessions without a post-quantum key exchange and
  private keys wrapped under RSA.
- **Authenticity breaks on the day.** A signature only has to hold until it is checked, so
  signing can move later, but every long-lived signature (a root certificate, a timestamp, the
  signer journal) has to be re-anchored before that day, not after.

Outside dates to plan against: NIST IR 8547 puts quantum-vulnerable public-key algorithms at
deprecated after 2030 and disallowed after 2035 (the final text is reported as published in
October 2026; confirm against NIST's own page before quoting it to a customer).

## Where the product stands

| Area | Today | If classical is dead |
|---|---|---|
| CA keys and certificate signing | RSA, ECDSA, Ed25519/Ed448, ML-DSA-44/65/87, twelve SLH-DSA sets (`PqcKeyGenerationService`, `CaCreationService`, `CsrService`) | **Holds** for a CA created with ML-DSA or SLH-DSA |
| Timestamp signer of a post-quantum CA | Gets a post-quantum key (`CaCreationService`) | Holds; not tested by name |
| Signer journal signatures | Accepts ML-DSA and SLH-DSA (`JournalSignatures.IsKnownAlgorithm`) | Holds only if the system key is post-quantum; a classical journal already written is forgeable |
| Keystore files, row MAC, backup passwords, session tokens, webhooks | scrypt, AES-GCM, HMAC-SHA256 | **Holds** |
| Stored private keys, non-RSA | AES key derived by HKDF from the secondary passphrase (`KeyEncryptionUtil`) | Holds |
| Stored private keys, RSA | AES key wrapped with RSA-OAEP (`KeyEncryptionUtil`) | **Readable** from any old copy of the database |
| CA certificate renewal | Same key only; a new key is "Not built" (`CaCertificateRenewalService`) | **No migration path** for an existing hierarchy |
| Hybrid certificates | None; noted as not available | No overlap period for old and new clients |
| Encryption and key-agreement certificates | No ML-KEM anywhere (0.4.6); ML-KEM certificates in the console and the API since 0.4.7 | Cannot issue one through a protocol yet |
| Console web TLS certificate | RSA or ECDSA only, by rule (`WebTlsKeyPolicy`), because no browser accepts another | **Forgeable**; depends on browsers |
| TLS key exchange (console, signer, database, LDAP, SMTP) | Not set by the product; the operating system's TLS library decides | **Unknown**; to be measured |
| Node to signer mutual TLS | TLS 1.2 or 1.3 with certificates from the signer identity CA | Forgeable if that CA is classical; post-quantum certificates in `SslStream` untested |
| ACME account signatures | RS256, PS256, ES256, ES384; ML-DSA-44/65/87 (RFC 9964) accepted since 0.4.7 (`AcmeJwsService`) | **Forgeable** for every account whose client signs classically, which is nearly all; depends on clients |
| DPoP and passkeys | ES256 (`DpopProofService`, WebAuthn) | Forgeable; depends on browsers and authenticators |
| SCEP | RSA only, by the protocol | **Dead**; no fix exists |
| SSH CA | RSA, ECDSA, Ed25519 (`SshAlgorithms`) | Forgeable; depends on OpenSSH |
| HSM | RSA, ECDSA, EdDSA mechanisms (`Pkcs11AlgorithmMapper`) | A post-quantum CA key cannot live in an HSM |
| Windows autoenrollment (MSAE) | RSA and ECC templates | Depends on Windows |
| Tests | Post-quantum cases for CA creation, key policy, the journal format, web TLS refusal, one SLH-DSA intermediate | No test names a post-quantum CA for OCSP, CRL, timestamping, ACME, EST or CMP |

## Principles

1. **Measure before building.** A test lane with a post-quantum hierarchy comes first; it decides
   what the later phases really contain.
2. **Migration over features.** An installed CA that cannot move is the largest gap. A way to
   move an existing hierarchy outranks any new algorithm.
3. **Confidentiality first among fixes,** because it is the part that is already being lost.
4. **Algorithm agility, not a second fork.** One code path that takes an algorithm name; no
   second code path for post-quantum. PQC Only (Q1.7) is a policy over that one path, a predicate
   and refusals, not a fork. The post-quantum algorithms are FIPS 203, 204 and 205 only.
5. **Say what depends on others.** Where a browser, OpenSSH, an ACME client or an HSM has to move
   first, the product reports it and is ready, and does not pretend.
6. **Composite is the main line, and it is the IETF's composite, not ours.** Composite ML-DSA
   is built to RFC 10073 (November 2026), byte for byte, and checked against the RFC's test
   vectors and a second implementation. It is labeled experimental in the console until those
   checks pass. No combination the RFC does not define.

## Phases

Effort: S is days, M is one to two weeks, L is longer. Every phase is in scope for 0.5.0; the
order is under "Order of work".

### Phase 0: know what works

| # | Item | Effort |
|---|---|---|
| Q0.1 | **Post-quantum test lane.** One fixture: an ML-DSA-65 root, an ML-DSA-65 issuing CA and an SLH-DSA issuing CA. Run it through leaf issuance, CRL and delta CRL, OCSP (direct and delegated), timestamping, EST, CMP, ACME, the signer over gRPC, backup and restore, and the journal. Each protocol either passes or gets a refusal with an error code and a line in this document. | M |
| Q0.2 | **Measure TLS.** A test and a startup log line that say which key-exchange group each listener and outgoing connection negotiates (console, signer, PostgreSQL, LDAP, SMTP), on Linux with OpenSSL 3.5 or later and on Windows. | S |
| Q0.3 | **Readiness report.** Extend the compliance scan and health score to count what is classical: CAs, live certificates by algorithm and expiry, RSA-wrapped stored keys, SSH CA keys, the system key, the web TLS key. One page in the console and one API read. | M |
| Q0.4 | **Sizes.** ML-DSA and SLH-DSA signatures and keys are kilobytes. Check column sizes, request size limits, OCSP over GET, the CRL size on a large CA, the journal segment size and the audit row. | S |

**Built (Q0.2):** the first TLS session of each kind of connection is recorded in the log, the
health data and the readiness report, with its key-exchange group read from the ServerHello where
the product owns the transport (the HTTPS listener, the signer channel, outgoing HTTPS). .NET
names the group nowhere. Measured on Windows 11 with .NET 10: Schannel offers x25519, secp256r1
and secp384r1, negotiates secp384r1, and neither offers nor accepts `X25519MLKEM768`; .NET has no
API to choose or restrict groups. (Microsoft's notes, read 2026-12-05: the hybrid groups shipped
in Schannel with the July 14, 2026 updates for Windows 11 24H2 and 25H2 and Windows Server 2025,
configured like any other curve by Group Policy or the TLS cmdlets; and MS-TLSP of September 2026
adds ML-DSA certificate authentication and pure ML-KEM groups in TLS 1.3 on Windows Server 2025.
Our measurement was of the default configuration on a preview build and should be repeated with
the group enabled.) The database's group cannot be read from either side (Npgsql
exposes no session; `pg_stat_ssl` has no group), the directory library reports nothing, and mail
reports protocol and suite only. Linux with OpenSSL 3.5 is unmeasured: the loopback test prints
`TLSFACT` lines for the CI log. What this means for Q2.4: requiring a post-quantum key exchange
by observation is possible on the signer channel and the listener and would refuse every
connection on Windows today; for the database it is not possible by observation at all, only by
the server's or the operating system's configuration. Making the signer channel TLS 1.3 only is
the one step that costs nothing now.

**Built (Q0.3):** the readiness report is `GET /api/v1/admin/post-quantum/readiness` and the console
page Post-Quantum Readiness. Its limits: a certificate's key algorithm is the one its request
row records (the certificate table has no such column), so a certificate with no request row is
"not recorded"; a post-quantum leaf under a post-quantum intermediate under a classical root
counts as post-quantum (only the direct signer is looked at); TLS key exchange is not measured
(Q0.2); performance on a large certificate table is unmeasured. The compliance scan raises
`OutlivesAlgorithmSunset` where a sunset rule is set.

#### Q0.1 and Q0.4 results (2026-12-03)

The lane is `tests/ModularCA.Tests/PostQuantum/`: 62 tests when written, 56 passing with PostgreSQL and 6 skipped
with their finding; after the fixes below only the two in-memory CRL rows (F3) stay skipped. Under an ML-DSA-65 and an SLH-DSA-SHA2-128F issuing CA these already work:
leaf issuance (classical and ML-DSA-65 subject keys), full and delta CRL (the CRL service on
PostgreSQL), OCSP by a delegated responder and by the CA key, timestamp tokens, EST, ACME, CMP
with a classical device key, the signer in process and over gRPC, keystore files with backup and
restore, and the journal under a post-quantum system key. SCEP is refused with
`ScepRequiresRsaKey`, as intended.

| # | Finding | Where | Fix |
|---|---|---|---|
| F1 | CMP refuses an ML-DSA or SLH-DSA subject key: "Unsupported key algorithm OID" | `CmpService.MapKeyAlgorithm` | **Fixed** 2026-12-03 |
| F2 | CMP refuses signature protection made with ML-DSA or SLH-DSA | `CmpService`, the protection allow-list | **Fixed** 2026-12-03 |
| F3 | The CRL service runs only on a relational database, so the in-memory lane skips it; the PostgreSQL rows cover it | `CrlService` | None; a limit of the test world |
| F4 | A timestamp token carries no certificate even when the request asks for one (RFC 3161 §2.4.1). Not a post-quantum fault | `TimestampService` | **Fixed** 2026-12-03 |
| F5 | `DetectKeyAlgorithm` names every ML-DSA key ML-DSA-65 and every SLH-DSA key SLH-DSA-SHA2-128F (read, not run) | `KeyAlgorithmPolicy` | **Fixed** 2026-12-03: named by parameter set |
| F6 | An ML-DSA CA of any level gets ML-DSA-65 OCSP and timestamp keys; an SLH-DSA CA gets SHA2-128F ones (read, not run) | `CaCreationService` | With Q1.4 |
| S1 | The OCSP request limit is 8 kB. A request signed with an ML-DSA-65 certificate is 9 kB under an ML-DSA CA and 23 kB under an SLH-DSA CA (the service accepts it; the controller's refusal is read, not run) | `OcspController` | **Fixed** 2026-12-03: 128 kB on both POST routes |
| S2 | No other limit or column is too small: EST 256 kB, CMP 512 kB, the signer channel 64 MB, the keystore field 1 MiB; certificate and CRL columns are unbounded. `SshCaKeys.KeyType` is 20 characters, which matters for Q4.3 | | None now |
| S3 | Sizes to expect: an OCSP response is 9 to 15 kB (ML-DSA-65) and 21 to 39 kB (SLH-DSA-128F); a CRL starts at 3.6 kB and 17 kB; a journal certificate record is 4 kB and 18 kB | | Docs |

Not covered yet: setup with a post-quantum system CA, a full backup archive restore, node to
signer mutual TLS on post-quantum certificates (Q5.1), the HTTP controllers, EST with a
post-quantum client certificate, and the HSM.

**Built (outside validation, 2026-12-09):** the "Outside validators" workflow
(`.github/workflows/interop-validators.yml`, `tests/interop-validators/`) has implementations
other than BouncyCastle check what the product signs. The fixtures come from the product's own
services in process (`Category=InteropExport`), for each CA algorithm the product offers: the two
classical controls, ML-DSA-44/65/87, the twelve SLH-DSA sets, the six composites the console
offers, and a classical root over an ML-DSA issuing CA and the reverse. Each case has:

- a root and an issuing CA;
- a TLS server certificate;
- two revoked certificates;
- a CRL from each CA;
- delegated OCSP responses for a good and a revoked certificate;
- a timestamp token;
- a `.p7b` chain bundle.

Two more cases carry an ML-KEM-768 and an ML-KEM-1024 holder certificate under the ML-DSA-65 CA,
each with a CMS key delivery to it. The CRLs are assembled as `CrlService` assembles them and
signed through the signer (F3).

The validators and what they cover:

- **OpenSSL 3.5 LTS** checks the chains, also with `-x509_strict`, the CRLs (signature,
  listing, `-crl_check_all`), OCSP, timestamps, the bundle, and the ML-KEM certificates and keys.
  `ts -verify` cannot check a post-quantum token, because it goes through PKCS#7 (OpenSSL issue
  #27339). Such a token is checked with `cms -verify` instead, without the ESSCertID binding.
- **OpenSSL 3.6** (Debian forky) runs the same checks and also opens the key deliveries with
  `cms -decrypt`. 3.6.0 is the first release that reads KEMRecipientInfo.
- **The JDK** (Temurin 25) checks the ML-DSA and classical chains, the CRLs, CRL path checking,
  OCSP (as stapled responses) and the bundle. It has no SLH-DSA.
- **Go 1.27 `crypto/x509`** checks the ML-DSA and classical chains and the CRL signatures. It has
  no SLH-DSA, no OCSP and no CMS.
- **BouncyCastle for Java 1.87** is the only outside implementation found of RFC 10073 as
  published, and it checks the composite cases. It is the same project as BouncyCastle for .NET,
  though a separate code base.

A check a validator cannot do is reported as SKIP with the reason, and a run where nothing
post-quantum passes fails.

Run on the development machine on 2026-12-09, outside the containers, two of the validators
passed every check they made, with no failure:

- OpenSSL 3.5.5 made 206 checks. It skipped the composite cases and the KEM decryption.
- Go 1.27.4 made 52 checks.

The containers, the JDK, BouncyCastle for Java and OpenSSL 3.6 have not run yet. Their first
result is the workflow's.

### Phase 1: a way to move

| # | Item | Effort |
|---|---|---|
| Q1.1 | **CA re-key.** A CA gets a new key, of any allowed algorithm, under the same subject, by a key ceremony. Issue the rollover certificates of RFC 4210 §4.4 (old signed by new, new signed by old) so both populations validate during the change. The old key signs only its last CRL and is then retired, not deleted. **Decided 2026-12-05 (`docs/plans/ca-rekey-design.md`, D1 to D6 as recommended). Slice 1 built:** every CA has one active key generation (`CaKeyGenerations`, `CaKeyRing`), with no change in behavior. **Slice 2 built:** an intermediate CA is re-keyed (`CaRekeyService`: plan, stage, activate, abort, reconcile; `RekeyCa` ceremony; signer purpose `CaRekey`, `ActivateCaKey`, journal type 48); the earlier key is revocation-only with its own CRL address and OCSP responder. Open from slice 2: no Web TLS advisory (Q1.6); the earlier key's CRL is not published to LDAP; the console shows a re-key only in the ceremony detail. **Slice 3 built:** a root is re-keyed with its two link certificates, subordinates are re-certified under the new key, served chains and EST `cacerts` carry the rollover set, and the console has a Keys section. Open from slice 3: under PQC Only a classical root gets no link certificates (strict reading, accepted by the owner 2026-12-05 until it becomes an issue); the Keys panel was not exercised in a browser. **Slice 4 built:** a replaced key is retired (what it issued revoked, a last CRL, the signer refusing it for good; `RetireCaKey` ceremony). Open from slice 4: no new OCSP responder is issued at retirement, so OCSP for the key ends with its responder certificate. An intermediate's own certificates over the retired key are revoked at retirement and listed on the parent's CRL (owner decision, 2026-12-05). | L |
| Q1.2 | **Cross-certification.** A new post-quantum root and the existing root certify each other, so a client that trusts either builds a path. This is the route for a root whose key must change. **Slice 6 built (2026-12-05, `docs/plans/ca-rekey-design.md` section 8):** two roots of this instance cross-certify, one direction or both (`CaCrossCertificationService`; signer purpose `CaCrossCertification`; `CrossCertifyCa` ceremony of the instance at the strictest quorum of both scopes and both roots' administrators; system administrator only). A cross-certificate is served in the certified root's EST `cacerts` and at `/ca/{serial}`, and in enrollment chains once turned on (one bridge per root: a cross-certificate or the re-key link). Withdrawn on its own, it is revoked and listed on the signing root's CRL. Under PQC Only nothing is cross-certified by or over a classical key, in either scope (strict reading, owner to confirm). **Hardening built (2026-12-06):** cross-certificates are withdrawn and revoked when a key they involve is retired or a root's certificate is revoked for good; serial-only revocation is refused for a certificate of an earlier key (a retired key's with MCA-RES-015); database-seeded mTLS trust anchors are read again after an activation, renewal or re-certification; CMP `extraCerts` carry the served chain with its bridge; the Keys form offers only post-quantum algorithms under PQC Only. Open from slice 6: a stop after the signer signed and before the row was written leaves a journaled certificate that the rerun signs again; ACME alternate chains and LDAP `crossCertificatePair` are not built; a CA outside the instance is not cross-certified; the console section was not exercised in a browser. | L |
| Q1.3 | **System signing CA and signer identity CA re-key,** with the journal recording the change (the journal already has "old system key signs the new one"). **Slice 5 built:** the system signing CA is re-keyed as a root without links; activation designates the new key the system key, and the signer's next start re-signs every keystore file and moves the pins, with the journal recording the change vouched by both earlier keys. The signer channel identity rotates (`--rekey-identity prepare/promote/finish`, pin sets, ECDSA P-256/P-384). Open from slice 5: the system CA's earlier key is not retired (sealed secrets keep naming it); `--journal-verify` does not check the key in force at the head; post-quantum channel identity waits for Q5.1. | M |
| Q1.4 | **ML-DSA-65 is the default.** The setup wizard, `bootstrap.yaml.example`, a new CA in the console and the seeded profiles default to ML-DSA-65. ML-DSA (44, 65, 87) and SLH-DSA (all twelve sets) are both offered at every level; the classical algorithms stay selectable, marked as such. | M |
| Q1.4a | **Policy presets.** Add "post-quantum only" and "post-quantum for CAs, classical leaves allowed until a date" to the algorithm policy, built on the existing forbidden-algorithm and sunset rules. | M |
| Q1.6 | **The console's own certificate under a post-quantum root.** No browser validates a chain that ends in, or passes through, an ML-DSA or SLH-DSA signature, composite included. With ML-DSA-65 as the default root, a default install's console certificate cannot be verified by any browser even after the root is installed. Needs one of: a small classical CA kept only for the console certificate, an operator-supplied certificate as the documented default, or an ACME-issued public certificate. **Open decision; blocks turning the default on, not building it.** **Field report, 2026-12-05 (the owner, 0.4.7-dev.1.0 installed on Linux):** with the instance's ML-DSA-87 root in the Windows root store, Edge 158 on Windows 11 build 26300.9974 opens the console over a certificate whose own key is ML-DSA-65; Firefox 161 fails the handshake with `SSL_ERROR_NO_CYPHER_OVERLAP`. So "no browser" above is wrong as of that build: it holds for Firefox 161 and is unmeasured for Chrome, Safari, phones and released Windows builds. The question changes shape: a post-quantum console certificate works for some clients, setup offers one, and the Web TLS key rule (RSA or ECDSA only at reissue and at renewal, `WebTlsKeyPolicy`) would replace such a key with the ECDSA default at the next renewal. | M |
| Q1.5 | **Bulk reissue.** Reissue every live certificate of a CA under its new key or a new CA, by profile, with a dry run and a report. Auto-renewal already exists; this drives it on demand. | M |
| Q1.7 | **PQC Only mode** (owner, 2026-12-04). A mode for the whole instance or for one space: where it is on, every CA certificate made from then on, every configuration that names algorithms and every leaf certificate issued must be post-quantum, so a space in the mode holds only post-quantum-compliant CAs and leaves issued after it was turned on, while another space of the same instance stays classical. It looks at the issuing CA and its chain, which the algorithm policy does not. Designed in `docs/plans/pqc-only-design.md`; the owner decided D1 to D7 on 2026-12-04 (composite counts; reversible; classical CAs in scope stop issuing; the console's TLS certificate stays classical as the one exception; no renewal of a classical CA in scope; allowed under a classical system signing CA; SSH CAs stop under instance-wide mode). Being built, slice by slice: slices 0 and 1 are in (the rule `PqcOnlyPolicy`, the `PqcOnlySince` state on spaces and the security policy, and `PqcOnlyGuard` at every place a certificate is signed, with the console's TLS certificate as the one named exception); slices 2 and 3 are in too (the switch with its impact preview and acknowledgment, the turn-off ceremony, a space created in the mode, the profile save rule, key options and defaults, protocol rules, and the console's card and notices). Not covered: a policy import can still add classical entries to a profile in scope (issuance refuses the keys all the same). Slices 4 and 5 are in as well: the readiness report's PQC Only group (schema version 2), the critical compliance finding `PqcOnlyBreach` from a scan that reads every key from the certificate itself, and the signer's own refusal (`SigningRefusalReason.PqcOnly`) with a verified path walk. The console certificate may now have an ML-DSA key (reissue chooses it, renewal keeps it, a test handshake runs before it is put in service), and the exemption covers a console certificate with an RSA or ECDSA key only. Slice 6 is in: an install can start in the mode from the wizard or bootstrap.yaml, with post-quantum seeds and the "Encryption (ML-KEM)" profile; the certificate profile and the root's signing profile that issue the console certificate keep RSA and ECDSA for the exemption. All seven slices are built. Known and left as it is: profiles seeded in the mode stay narrowed after the mode is turned off, until an administrator widens them. | L |

**Built (Q1.4, off by default, and Q1.4a):** the setting `CertPolicy.DefaultKeyFamily` (Classical
unless set) pre-selects ML-DSA-65 for a new CA, the wizard's root and a server-generated key where
its profile allows it; it changes no profile, CA, certificate, Web TLS key or SSH key. It stays
off until Q1.6 is decided. The algorithm policy gained a rule scope (`CA:`, `EndEntity:`), matches
key algorithms as well as request signatures, and applies to a new root and to a ceremony when it
is opened; the two presets fill it. The policy does not look at the issuing CA's key, so
"post-quantum only" stops classical keys being certified and does not stop a classical CA
signing a post-quantum key; under it the console's Web TLS certificate and a classical CA's
OCSP and timestamp certificates can no longer be renewed, and the console says so before the
save. F6 is fixed: helper keys are of the CA's own parameter set (an SLH-DSA "S" CA's
responder then signs as slowly as the CA does: the fast set of the same level is the
alternative, not taken). The six SLH-DSA SHAKE sets are offered. For the release note: a
forbidden entry that names a key algorithm (`RSA`), inert before, now refuses; an install whose
infrastructure profiles predate an SLH-DSA set must add it before a CA of that set can be made.

**Built (Q1.5):** bulk reissue from a CA's page: a plan (a dry run through the real issuance
checks), then a background run of that stored plan with a per-certificate report. It keeps each
certificate's key, so it moves certificates to another CA or, once re-key exists, to a CA's new
key; it does not give a holder a post-quantum key. A server-side reissue reaches the holder only
where an account holds the certificate: one enrolled over ACME, EST, SCEP, CMP or Windows
autoenrollment, a sign-in certificate, and one with no holder account are reported as left to
the client and not reissued. When re-key lands it needs one more filter, "issued under an
earlier key". Found while building it and not fixed: `AutoRenewalJob` with key rotation (its
default; the job is off by default) generates a new key and discards the private half, so the
renewed certificate certifies a key nobody holds; a single reissue does not refuse an
infrastructure certificate and does not check a profile's approval requirement.

### Phase 2: confidentiality

| # | Item | Effort |
|---|---|---|
| Q2.1 | **Re-wrap RSA-wrapped stored keys** under the symmetric path the other key types already use, by a migration at start, and drop the RSA-OAEP write path. Old backups keep the old wrap: say so in the release note. | M |
| Q2.2 | **ML-KEM certificates.** Issue end-entity certificates for ML-KEM-512/768/1024 public keys. A KEM key cannot sign its own request, so proof of possession needs another route (a challenge the holder decapsulates, or server-side key generation). | L |
| Q2.3 | **Key delivery with ML-KEM.** Where the product returns a server-generated private key, wrap it with CMS KEMRecipientInfo (RFC 9629) when the requester has an ML-KEM key. | M |
| Q2.4 | **Require a post-quantum key exchange** where Q0.2 shows the platform can do it: a setting that refuses a signer or database connection negotiated on a classical group. Off by default until the supported platforms all offer it. | M |
| Q2.5 | **Secrets wrapped under a key derived from the signer's private key.** Secret settings, CMP shared secrets and the secrets inside a backup archive are sealed with AES-256-GCM under HKDF of the PKCS#8 of the pinned keystore signer key. If that key is classical, breaking it from its certificate gives the PKCS#8 and with it every such secret, from the database alone. Derive the seal from the secondary passphrase as well, and re-seal at start as Q2.1 does. Found while building Q2.1. **Built.** | M |

**Built (Q2.1):** a stored key wrapped with RSA-OAEP is moved to the passphrase-derived wrap by the
signer, at every start, in the background (`RewrapStoredKey` in the signer contract,
`StoredKeyRewrap`, the `PrivateKeyWrap` column). Versions 0.1.0 and 0.2.0 wrote such rows, for every
key the CA generated, on the request row (under the System Signing CA) and the certificate row
(under the issuing CA); nothing since writes them, and nothing can now. A row that cannot be
opened is left and counted by reason: the CA key is on a PKCS#11 token (the adapter signs and
does not decrypt), the CA key is no longer in the keystore, the row is corrupt, or it is not an
end-entity key. The release note must say: old backups, replicas and database copies keep the
old wrap, and the remedy for a copy that already left is to replace those certificates; a
restore of an older backup is moved again at the next start; in a split deployment the signer
is upgraded first; going back to 0.4.6 means restoring the database from before the upgrade.

What the passphrase-derived wrap rests on: the keystore's secondary passphrase through HKDF,
with no work factor. Setup generates 24 random alphanumerics (about 143 bits); an operator who
supplies a weaker one weakens every stored key.

**Built (Q2.5):** a sealed secret needs the secondary passphrase and the system key together
(envelope version 3, `SealedSecretKey`). That the old seal was open to whoever could compute a
classical system key is shown by test: the PKCS#8 of an RSA or ECDSA key is rebuilt byte for byte
from its private values. Secret settings and CMP shared secrets are sealed again at every start
by the signer (`ResealSecret`); new backup archives use the new seal and old ones restore. The
release note must say: copies made before the upgrade keep the old envelopes and re-sealing
rotates nothing, so an install that wants its secrets out of reach of an old copy rotates the
JWT secret, the LDAP bind password, the mail credentials, the webhook secrets and the CMP shared
secrets after upgrading; the signer is upgraded with the node, because an older signer cannot
read a version 3 envelope; a restore needs nothing new. The product has no command to change
the secondary passphrase or to re-key the keystore; one changed by hand strands every sealed
secret and every stored key.

Also found, not post-quantum and not fixed: ACME external account binding keys
(`AcmeEabKeys.HmacKey`) are stored in the clear.

**Built (Q2.2, first part):** an ML-KEM encryption certificate for a key the CA generates, from the
console and the API, delivered once as PKCS#12 in the modern form. A request row can hold a public
key and how its possession was proven in place of a PKCS#10; the only proof accepted so far is
that the CA generated the key. A profile offers ML-KEM only where an administrator lists it by
name and its usages fit (keyEncipherment, no usage that authenticates by signing); nothing seeds
it. Every other entry point refuses an ML-KEM key in its own terms (`MCA-REQ-006`). Checked
against the NIST ACVP vectors for FIPS 203 (240 of 240), RFC 9935 Appendix C and the .NET
runtime's ML-KEM. Found: BouncyCastle does not run a pairwise-consistency check on an
expanded-only private key (the product never reads one from outside); and its SLH-DSA branch
for an octet-string-wrapped private key decodes through the ML-KEM class, so such a key reads
as invalid (read in the decompiler, not run).

**Built (Q2.2, second part; Q2.3):** a holder's own ML-KEM key, proven by a decapsulation
challenge (`POST user/requests/kem/challenge`, then `POST user/requests/kem` with
HMAC-SHA-256 under the shared secret over the token; refusals `MCA-REQ-007`). The challenge is
the product's own: no standard defines one outside CMP, and it uses the holder's key in a second
scheme beside CMS, which RFC 9936 section 4 advises against. A key the CA generated can be
delivered, once, as CMS AuthEnvelopedData with one KEMRecipientInfo (RFC 5083, RFC 9629,
RFC 9936) to an ML-KEM-768 or ML-KEM-1024 certificate the caller holds and proved by challenge
(`POST {user|admin}/requests/{id}/key-cms`). The envelope opens the RFC 9936 Appendix C example
and reproduces its intermediate values; the rule for the authenticated attributes was checked
against the text of RFC 5083 section 2.2. Not done: no independent CMS reader has yet opened a
message the product sealed. OpenSSL 3.5 does not read KEMRecipientInfo; 3.6.0 added it, and the
outside validators' OpenSSL 3.6 run opens a delivery with `cms -decrypt`, but that run has not
reported yet. The product also ships no opener for the holder. Still to build: CMP (slice 4) and EST server key generation (slice 5).

**Designed, not built (Q2.2, Q2.3):** `docs/plans/ml-kem-design.md`. What it found: BouncyCastle
2.7.0 has the ML-KEM primitives and encodings but no CMS KEM recipient generator or reader (only
the ASN.1 type), so the envelope of Q2.3 is ours to assemble; and today's key delivery sends the
PKCS#12 and its password in the same TLS session, so a recorded session with a classical key
exchange yields the private key, which is what Q2.3 is for. Its decisions K1 to K7 are the
owner's.

### Phase 3: composite certificates (the main focus)

One certificate, one signature field, two signatures inside it: ML-DSA and a classical algorithm.
A verifier that knows the composite algorithm checks both; the certificate stays sound if either
one breaks. BouncyCastle 2.7.0 carries the composite object identifiers
(`id_MLDSA65_ECDSA_P384_SHA512` and the rest) but no composite signer, so the signing and
verification are ours to write, to RFC 10073.

**Built (Q3.1 to Q3.3):** the library is `ModularCA.Shared/Signing/Composite/`, all eighteen
algorithms. It passes the RFC's own test vectors for every one of them (keys, PKCS#8, the
self-signed certificate, and the signature without and with a context), and thirteen are also
cross-checked against the .NET runtime's implementation.

The second implementation for certificates the product issues is BouncyCastle for Java. It is in
the outside validators (Phase 0), for the six composites the console offers: chains, CRLs, CRL
path checking, OCSP and the chain bundle. It is not independent in authorship.

**Built (Q3.5, first slice):** a composite key travels as a key like any other. `KeyCodec` reads
and writes it (SubjectPublicKeyInfo, PKCS#8), `SignatureVerification` checks certificates, CRLs
and requests signed with it, and the signer's key handle signs whole under the key's own
algorithm name, `MLDSA65-ECDSA-P384-SHA512` (the RFC name without `id-`). Through
`CaCreationService` a composite root, a composite intermediate and leaves with classical, ML-DSA
and composite keys are issued and verify; the signer contract holds in process and over gRPC;
the keystore keeps a composite key as one entry; a PKCS#11 token refuses one. The CA's OCSP and
timestamp keys are ML-DSA of the matching level.

**Built (Q3.6, second slice):** nothing in the product calls BouncyCastle's key or signature
factories directly any more; about 130 call sites moved to `KeyCodec` and
`SignatureVerification`, and `KeyAndSignatureSeamGuardTests` fails on a new direct call (fifteen
are allowed by name, each with its reason). Under a composite CA, by test: full and delta CRLs
(the CRL service on PostgreSQL), OCSP by the delegated responder and by the CA key, an OCSP
request signed with a composite certificate, reissue of a composite-key certificate, CA
certificate renewal of a root and an intermediate, revocation with back-fill and adoption by
issuer signature, the journal's records, and the views that name an algorithm.

**Built (Q3.7, third slice):**

- *Requests.* A request over a composite key is verified, both halves, at ACME finalization, EST
  enroll and re-enroll, CMP (ir, cr, kur, and a message protected by a composite signature) and
  upload, at a composite, an ML-DSA and a classical CA. A request with either half spoiled gets
  the protocol's own refusal (`badCSR`, 400, `badPOP`), not a fault. CMC refuses a composite key
  by name: no standard defines a composite signature in CMS. SCEP refuses a composite CA.
- *Profiles.* A composite name is one algorithm with no size. A certificate profile's smallest
  RSA size and the certificate policy's `MinRsaKeySize` hold for the RSA half.
- *Keys the server generates.* A composite subject key is generated whole, signs its own request
  and is delivered once as PKCS#12; a renewal with a new key takes the same path.
- *PKCS#12.* `Pkcs12Codec` writes and reads a post-quantum private key (ML-DSA, SLH-DSA or
  composite): PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC, an HMAC-SHA-256 MAC, 200,000
  iterations. The .NET runtime reads the file and `Pkcs12Codec` reads one .NET wrote. A
  classical key is written as before (BouncyCastle's defaults: 3DES, RC2-40 and a SHA-1 MAC),
  for the clients that read nothing newer.
- *The seam.* Eighteen more direct BouncyCastle calls moved (`PrivateKeySignatureFactory`,
  `CertificationRequests`, `Pkcs12Codec`); the guard now also catches `Asn1SignatureFactory`,
  `SetPublicKey`, a request built by algorithm name and `Pkcs12Store`.
- *Setup.* Under a composite root the system signing CA, the timestamp key and the OCSP key are
  ML-DSA of the composite's level, so the keystore signature and the journal stay ML-DSA.
- *Remote signer.* CRLs, OCSP, renewal, reissue and revocation for a composite CA run over gRPC;
  the contract did not change.

**Built (chain validation):** `ManagedChainValidator` checks a post-quantum chain in managed code
on every platform: every signature through `SignatureVerification` (both halves of a composite
link), validity, basicConstraints, keyCertSign, pathLenConstraint, name constraints (the
anchor's included), unknown critical extensions and the required extended key usage, with a
bounded search. It agrees with the Windows engine on 127 classical chains per key type except
where the engine is looser than RFC 5280 (a self-signed anchor with no basicConstraints; the
name constraints of an intermediate CA used as the anchor, which the engine does not apply: a
weakness of today's classical path, not yet fixed there). A chain is post-quantum when the
certificate or a trusted CA certificate is; what a peer sends does not choose the engine. Wired
at certificate sign-in, EST, SCEP renewal, the mutual TLS handshake and middleware, the upstream
trust policy and the Web TLS check. Revocation of such a chain is this instance's records; a
caller that requires an online check and has none is refused. A Web TLS certificate the
platform cannot present is refused before it is written.

**Built (Q3.8, and the refusal lifted):** a new CA may have a composite key; the floor of 3072
bits for the RSA half stays. The console's CA form, the profile editor, the settings lists, the
sunset rules, the certificate filter and the detail pages know the algorithm, the setup wizard
offers a composite root, and the docs say what is true of it. The console offers six
(`KeyAlgorithmPolicy.ConsoleCompositeAlgorithms`; ML-DSA-65 with ECDSA P-384 is the one
pre-selected in setup) and the API takes every supported one by name. The six join the seeded
key algorithms a CA may hold and the seeded signature algorithms, as the SLH-DSA sets do; seeded
end-entity key lists are unchanged. An install whose profiles predate this is told which
profile and list to change before a composite intermediate can be made; a composite root needs
nothing. Setup runs end to end on PostgreSQL with an `MLDSA65-ECDSA-P384-SHA512` root: the node
starts, serves the root and a CRL, and provisions its web certificate. SCEP is marked classical
only (Q4.4).

**Still open for composite:**

- **The operating system's TLS stack.** Measured on the development machine (Windows 11, Schannel,
  .NET 10) with loopback handshakes: a client or server that receives a P-256 certificate signed
  with ML-DSA-65 or a composite fails the handshake inside the TLS stack, before any callback of
  ours runs; and .NET cannot present a certificate issued under `MLDSA65-Ed25519-SHA512` or
  `MLDSA65-RSA3072-PSS-SHA512` at all. So under a post-quantum CA, on that platform, mutual TLS,
  certificate sign-in and EST with a client certificate cannot complete a handshake, and the
  console's own certificate cannot be one a browser accepts (Q1.6). On Linux with OpenSSL, a
  0.4.7-dev.1.0 server presents an ML-DSA-65 console certificate and completes handshakes with
  Edge 158, which has its own TLS stack (the owner's field report under Q1.6); mutual TLS,
  certificate sign-in and EST with a client certificate on Linux remain unmeasured.
- CMS signed by a composite key (no published standard; the CA's timestamp signer is ML-DSA).
- The console pages have not been looked at in a browser; the controllers are not driven over
  HTTP by a test.
- The setup wizard's own path (`RunFromSetupRequest`) is not run end to end by a test; the
  PostgreSQL test installs from `bootstrap.yaml`.
- The compliance scan's weak-RSA check does not look at a composite's RSA half.
- The classical half of the default composite (P-384 today; the RFC's general recommendation is
  P-256) and whether the Ed448 refusal for a CA should reach `MLDSA87-Ed448-SHAKE256` are the
  owner's to decide.

What the RFC fixes:

- The message both halves sign is `M' = Prefix || Label || len(ctx) || ctx || PH(M)`: the prefix
  is the 32 ASCII bytes `CompositeAlgorithmSignatures2025`, the label is the algorithm's own
  (`COMPSIG-MLDSA65-ECDSA-P384-SHA512`), the context length is one byte, and the pre-hash is
  SHA-256, SHA-512 or SHAKE256 by algorithm.
- ML-DSA signs `M'` with the label as its context; the classical half signs `M'`. Verification
  succeeds only when both do.
- Keys and signatures are plain concatenation, ML-DSA first: public key `mldsaPK || tradPK`,
  private key `mldsaSeed (32 bytes) || tradSK`, signature `mldsaSig || tradSig`.
- In a certificate the algorithm identifier has no parameters and the raw bytes sit in the bit
  string. A composite key may sign and nothing else, and neither half may be used on its own or
  in another composite.
- The RFC states it gives no backward compatibility: a client that does not know the object
  identifier cannot validate the certificate at all.

| # | Item | Effort |
|---|---|---|
| Q3.1 | **Pin the document.** RFC 10073: its eighteen object identifiers (`1.3.6.1.5.5.7.6.37` to `.54`), labels, prefix and test vectors are recorded in the repository; a test fails when a constant drifts. | S |
| Q3.2 | **Composite keys.** Generate, encode and parse composite public and private keys (the ML-DSA part and the classical part, as the document lays them out). The keystore holds the pair as one entry, so the two halves cannot be separated or rolled back apart. | M |
| Q3.3 | **Sign and verify.** The document's construction: the prefix, the label, the context and the pre-hash, then both component signatures, concatenated. Verification requires both. Checked against the document's vectors and against a second implementation (BouncyCastle for Java or OpenSSL with a provider) in a test that can run offline from stored samples. | L |
| Q3.4 | **Which combinations.** The library implements every RFC 10073 combination BouncyCastle can carry; the console offers a short list. Proposed: ML-DSA-65 with ECDSA P-256 (the RFC's general recommendation, §10.4) or P-384, ML-DSA-87 with ECDSA P-384, ML-DSA-65 with Ed25519, and ML-DSA-65 with RSA-3072-PSS or RSA-4096-PSS for estates that are RSA only. | S |
| Q3.5 | **Through the signer.** `SignatureAlgorithm`, the signing service contract, the gRPC signer and the journal's known-algorithm list take the composite names; one signing call produces the whole composite signature inside the signer, so no half ever leaves it. | M |
| Q3.6 | **Everything a CA signs.** Certificates, CRLs and delta CRLs, OCSP responses, timestamp tokens, CMP protection, the keystore file signature and journal checkpoints under a composite CA. Each is a row in the Q0.1 lane. | L |
| Q3.7 | **Requests.** A certificate request signed with a composite key is verified (both halves) at every entry point: the console, the API, EST, CMP and ACME finalization. | M |
| Q3.8 | **Console and docs.** Composite in the CA creation form, the profile key lists, the algorithm policy and the certificate detail view (both component algorithms shown), with the experimental label and the client-support warning. | M |
| Q3.9 | **Migration with composite.** Q1.1 and Q1.2 accept a composite key as the new key, so an existing classical CA can re-key straight to composite. Only clients that know the composite algorithm validate under the new key; the rollover certificates carry the others until they are updated. | (in Q1.1) |

### Phase 4: protocols at the edge (as each ecosystem moves)

| # | Item | Waits on |
|---|---|---|
| Q4.1 | ACME account keys with ML-DSA. **Built 2026-12-06 (server side).** The registration is RFC 9964 (May 2026, was draft-ietf-cose-dilithium). The ACME server accepts `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` account keys as `AKP` JWKs (`kty`, `alg`, `pub`): the JWK's `alg` must equal the header's, `pub` must be exactly the parameter set's length, `priv` is refused; the signature is pure ML-DSA with the empty context (§5), verified with BouncyCastle; the thumbprint hashes `alg`, `kty`, `pub` in that order (§6), checked against the RFC's Appendix A.1 examples. New-account, the lookup of an existing key, key rollover both ways, challenge key authorizations, EAB, deactivation and revocation work with such a key; a `badSignatureAlgorithm` problem now lists the accepted algorithms (RFC 8555 §6.2). PQC Only does not refuse classical account keys. **Clients, searched 2026-12-06:** none of certbot, acme.sh, lego or Caddy is known to sign with ML-DSA (certbot 5.8.0 offers RSA and ECDSA keys); the Rust library instant-acme says it supports ML-DSA-44 account keys with aws-lc-rs. No client has been tried against ModularCA. Google Trust Services accepts ML-DSA account keys in production from the week of 2026-12-07 | ACME clients that sign with ML-DSA |
| Q4.2 | DPoP with ML-DSA; passkeys with a post-quantum COSE algorithm | Browsers (WebCrypto) and authenticators |
| Q4.3 | SSH CA with `ssh-mldsa-*` or the composite key type | An OpenSSH release that ships one; the IETF drafts are active |
| Q4.4 | **SCEP end of life.** Mark SCEP as classical-only in the console and the docs now, refuse it under a post-quantum CA with a clear error (it is refused for non-RSA CAs already), and point devices to EST or CMP | Nothing |
| Q4.5 | EST and CMP with post-quantum client certificates and signature protection | Q0.1 says what already works |
| Q4.6 | Windows autoenrollment templates with post-quantum keys | Windows clients. **Researched 2026-12-05:** AD CS issues ML-DSA-44/65/87 since the May 2026 update of Windows Server 2025 (KB5087539; new CAs only), with templates that name a key storage provider, purpose Signature and the algorithm `ML-DSA:65`; enrolling clients are Windows 11 24H2 and 25H2 with KB5067036 or later; Microsoft's template guide grants Enroll and Autoenroll. Microsoft lists its own CEP and CES role services, NDES and the Online Responder as planned, not done (overview page of 2026-05-20), and MS-XCEP and MS-WSTEP show no post-quantum change through 2026-11-24. Our MSAE speaks those two protocols and advertises RSA only (`XcepPolicyService` skips a template whose profile has no RSA; `keySpec` is key exchange). Not known: whether the Windows client enrolls for an ML-DSA template offered over XCEP by a server that is not Microsoft's. That is one lab test, then a build |

### Phase 5: the product's own trust

| # | Item | Waits on |
|---|---|---|
| Q5.1 | Node to signer mutual TLS on post-quantum certificates | `SslStream` support on the bundled runtime; Q0.1 measures it |
| Q5.2 | Console web TLS: keep RSA or ECDSA while browsers require it; shorten its lifetime and add a post-quantum certificate the day one browser accepts it | Browsers |
| Q5.3 | HSM: ML-DSA, SLH-DSA and ML-KEM through PKCS#11 3.2 mechanisms | HSMs that implement 3.2; test with a software token that does |
| Q5.4 | **Re-anchor the journal.** A post-quantum checkpoint key countersigns the chain written under a classical key, so history before the change stays provable | Q1.3 |
| Q5.5 | **Long-lived signatures.** A way to re-timestamp existing timestamp tokens and to archive-timestamp audit exports under a post-quantum TSA | Q0.1 |
| Q5.6 | Signed backups and keystore files under the new system key | Q1.3 |

## Order of work

All of it is 0.5.0. The order, each step building on the one before:

1. **Q0.1 and Q0.4**, the test lane and the size check, with ML-DSA and SLH-DSA hierarchies.
2. **Phase 3, composite:** Q3.1 to Q3.5, then Q3.6 to Q3.8 as rows of the lane.
3. **Q2.1**, the re-wrap of RSA-wrapped stored keys: small, and the one place data is exposed now.
4. **Phase 1, migration:** re-key and cross-certification, taking composite keys from the start,
   then the ML-DSA-65 default once Q1.6 is decided.
5. **Q0.2 and Q0.3**, the TLS measurement and the readiness report.
6. **The rest of Phase 2:** ML-KEM certificates and key delivery, the key-exchange requirement.
7. **Q4.4 and Q4.5:** SCEP marked classical-only; EST and CMP under post-quantum and composite.
8. **Phase 5:** the journal re-anchor, long-lived signatures, signed backups, PKCS#11 3.2.
9. **Phase 4 items that wait on others** ship when their ecosystem does; until then the product
   reports them as classical in the readiness report.

## Outside dependencies to watch

| What | State when written | Check |
|---|---|---|
| ML-DSA in X.509 | RFC 9881, October 2025 | Done |
| SLH-DSA and ML-KEM in X.509 | Believed published as RFCs; numbers not confirmed here | rfc-editor.org |
| Composite ML-DSA | **RFC 10073**, November 2026 (was `draft-ietf-lamps-pq-composite-sigs-19`); object identifiers present in BouncyCastle 2.7.0, no signer | The RFC's errata page; Q3.1 pins it |
| .NET 10 | `MLKem` is stable; `MLDsa`, `SlhDsa` and `CompositeMLDsa` are marked experimental; Linux needs OpenSSL 3.5 or later, Windows needs a CNG with post-quantum support | Each runtime update |
| TLS hybrid key exchange | Offered by OpenSSL 3.5 and by recent Windows updates; behavior under `SslStream` not confirmed | Q0.2 |
| PKCS#11 3.2 | Defines ML-DSA, SLH-DSA and ML-KEM mechanisms; HSM support is arriving unevenly | Vendor release notes |
| OpenSSH | Drafts for `ssh-mldsa-44/65/87` and for composite keys; no shipped release confirmed | OpenSSH release notes |
| BouncyCastle | 2.7.0 in use; provides ML-DSA, SLH-DSA, ML-KEM (engine, encapsulation, `KemRecipientInfo`) and the composite object identifiers | Each update, for a composite signer to check ours against |

## Decisions

Made by the owner on 2026-12-03:

1. **Scope of 0.4.7 (now 0.5.0): all of it.** Every phase above.
2. **ML-DSA-65 is the standard default** for new installs and new CAs. **Built, not forced yet:**
   the default ships behind a setting that is off, so an install keeps today's classical default
   until the owner turns it on. Q1.6 no longer blocks the work, only the switch.
3. **ML-DSA and SLH-DSA are both options,** at every level of a hierarchy.
4. **Composite is the main focus,** and the composite signer is ours to build (BouncyCastle
   2.7.0 has none). Parallel issuance (two certificates per request) is not built.
5. **0.4.6 stays separate.** Its changelog sections remain as they are, apart from 0.4.7's.

Still open:

- **Q1.6, the console's certificate under a post-quantum root:** a classical CA kept for the
  console only, an operator-supplied certificate by default, or a public ACME certificate.
- **Whether composite becomes the default later** in place of ML-DSA-65, once clients validate
  it.
- **A composite CA's timestamp signer.** A timestamp token is a CMS signed message, and RFC 10073
  covers X.509 only; composite in CMS is a separate IETF document that is not yet an RFC. Until
  it is, a composite CA's timestamp signer (and anything else that signs CMS) would use ML-DSA of
  the matching level. To confirm.
- **The classical half of the default composite:** ECDSA P-256 (the RFC's recommendation) or
  P-384 (Q3.4).

## Not planned

- A hybrid or combined scheme of our own, or a composite combination the IETF document does not
  define.
- Parallel issuance of a classical and a post-quantum certificate for one request.
- Stateful hash-based signatures (LMS, XMSS): the state handling does not fit a CA that restores
  from backup.
- Algorithms outside FIPS 203, 204 and 205 until a standard and a library exist.
