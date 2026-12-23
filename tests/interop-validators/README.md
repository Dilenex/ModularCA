# Outside validators

What the product signs, checked by implementations that are not the one that made it.

Every certificate, CRL, OCSP response, timestamp token, chain bundle and key delivery the product
writes is made with BouncyCastle for .NET, and the product's own tests verify it with the same
library. A mistake both sides share would pass those tests. Here the output goes to other
implementations instead.

`run.sh` does two things:

1. It runs the exporter, `tests/ModularCA.Tests/PostQuantum/Interop/InteropFixtureExportTests.cs`
   (`Category=InteropExport`). The exporter writes one directory per case and a manifest.
2. It runs each validator in a public container image, over those files mounted read-only.

## What the exporter writes

The exporter builds each hierarchy through `CaCreationService` and the in-process signer, as the
node does:

- a root CA;
- an issuing CA under the root (each CA issues itself an OCSP responder certificate and a TSA
  certificate);
- a TLS server certificate for `leaf.interop.test` (serverAuth, digitalSignature);
- a second end-entity certificate under the issuing CA, revoked;
- an end-entity certificate under the root, revoked.

Each case also gets:

- **CRLs.** A full CRL from each CA, listing its revoked certificate.
- **OCSP.** Requests and responses for the good and the revoked certificate, answered by
  `OcspResponderService` and signed by the delegated responder.
- **A timestamp.** An RFC 3161 request and response from `TimestampService`, over `ts.data`.
- **A chain bundle.** `chain.p7b`, built by `Pkcs7Util`, which also builds the EST, MS-WSTEP and
  console downloads.

The CRLs are the one part not made by a node service. `CrlService` runs only on PostgreSQL (it
locks its row with `SELECT ... FOR UPDATE`). So the exporter assembles each CRL the way that
service does (number, AKI, entries, reason), and it is signed through the signer under the CRL
purpose. This is `CompositeCrlTests.Sign`.

| Case | Root | Issuing CA | TLS certificate key |
|---|---|---|---|
| `control-rsa-3072` | RSA 3072 (RSASSA-PSS) | RSA 3072 | ECDSA P-256 |
| `control-ecdsa-p256` | ECDSA P-256 | ECDSA P-256 | ECDSA P-256 |
| `ml-dsa-44`, `-65`, `-87` | ML-DSA | the same | the same ML-DSA set |
| `slh-dsa-*` (12) | each SLH-DSA set the product offers | the same | ECDSA P-256 |
| `composite-*` (6) | each composite the console offers | the same | ECDSA P-256 |
| `mixed-ecdsa-p384-root-ml-dsa-65-issuing` | ECDSA P-384 | ML-DSA-65 | ML-DSA-65 |
| `mixed-ml-dsa-65-root-ecdsa-p384-issuing` | ML-DSA-65 | ECDSA P-384 | ECDSA P-256 |
| `ml-kem-768-under-ml-dsa-65`, `ml-kem-1024-under-ml-dsa-65` | ML-DSA-65 | ML-DSA-65 | none |

### The two ML-KEM cases

Each ML-KEM case runs under the `ml-dsa-65` hierarchy:

1. A holder's own ML-KEM key is certified after the decapsulation challenge (`kem.pem`).
2. The CA generates an ML-KEM-1024 key and certifies it (`held.pem`).
3. `HeldKeyService` delivers that key to the holder's certificate. The delivery is CMS
   AuthEnvelopedData with one KEMRecipientInfo: HKDF-SHA-256, AES-256 key wrap and AES-256-GCM
   (`delivery.p7m`).

The case also holds:

- `kem-recipient.key.pem`, the holder's test key;
- `delivery.expected.bin`, the content the message must open to (an RFC 5958 asymmetric key
  package);
- `held-key.der`, the delivered key.

The mixed chains are made by `CaCreationService.CreateIntermediateAsync` under a parent of the
other kind. The re-key and cross-certification paths are not exported.

### The four SCEP cases

`scep-certrep-rsa-2048`, `scep-certrep-p-256`, `scep-certrep-p-384` and `scep-certrep-p-521`
(family `scep`) are what a SCEP client receives. `ScepService` answers a PKCSReq and then a poll
from a requester whose key is RSA, P-256, P-384 or P-521, at an RSA CA. Each case holds:

- `ca.pem`, the CA certificate the CertReps are signed under;
- `requester.pem` and `requester.key.pem`, the requester's self-signed certificate and test key;
- `issued.pem`, the certificate issued;
- `certrep-pkcsreq.der` and `certrep-poll.der`, the two CertReps. Each carries its certificates
  as a certs-only PKCS#7 inside an EnvelopedData encrypted to the requester (RFC 8894 section
  3.3.2): RSA key transport for the RSA requester, ECDH key agreement (RFC 5753) for the others,
  with AES-128-CBC.

The EC cases matter most. The unit tests cannot open an ECDH envelope with BouncyCastle for .NET,
which opens neither OpenSSL's nor the product's. They use their own receiver, checked against
envelopes OpenSSL made. Before `ScepResponseEnvelope` built its own key agreement recipient,
BouncyCastle's generator made envelopes that round-tripped in BouncyCastle and failed here.

**The `scep-client` validator** reads the RSA case with the code a real client reads it with:
`github.com/smallstep/scep` at the revision `scepclient` 2.3.0 (micromdm, the version in
Debian 13) requires, fetched through the Go module proxy and pinned by `SCEP_LIB` in `run.sh`. It
parses the CertRep and verifies its signature, opens the envelope with the requester's key, and
compares the certificate the client would save with `issued.pem`. It skips the EC cases, because
that client enrolls RSA keys only. It checks nothing else, so it is not asked for the control
cases.

It is there because the unit tests and OpenSSL both accepted three answers this client could not
use: a CertRep signed with RSASSA-PSS, a certificate bundle in indefinite-length BER, and a
bundle whose first certificate was the CA's. It reads stored answers; it does not run the
`scepclient` binary against a running server.

`manifest.json` describes each case:

- its algorithms, with key and signature OIDs, and whether their parameters are absent;
- every signature OID in the case;
- its files;
- the checks it asks for;
- the revoked serials;
- for ML-KEM, which RFC 9935 private-key form each key is written in;
- anything the product refused to produce (the export fails if that list is not empty).

`manifest.tsv` carries the same cases, one line each, for the shell and Java validators.

## The validators

| Validator | Image | What it is |
|---|---|---|
| `openssl` | `alpine/openssl:3.5.10` | OpenSSL 3.5 LTS, the first with ML-DSA, SLH-DSA and ML-KEM in the default provider |
| `openssl-3.6` | `buildpack-deps:forky-curl`, pinned by digest | OpenSSL 3.6 from Debian forky (testing), for KEMRecipientInfo, which `openssl cms` reads from 3.6.0. The tag moves, so the digest pins it. |
| `jdk` | `eclipse-temurin:25.0.5.1_2-jdk-noble` | The JDK's own providers: ML-DSA from JDK 24 (JEP 497). `Validate.java` runs with the single-file launcher. |
| `go` | `golang:1.27.4-trixie` | Go's standard library: `crypto/x509` verifies ML-DSA from Go 1.27. `validate.go` runs with `go run`. |
| `bc-java` | the JDK image, with `bcprov-jdk18on` 1.87 | BouncyCastle for Java, for Composite ML-DSA. It also runs the two controls. |

Each validator prints `openssl version`, or the Java, Go or BouncyCastle version, first. The
OpenSSL script fails on anything older than 3.5. The `openssl-3.6` run also fails on anything
older than 3.6 (`OPENSSL_REQUIRE_KEMRI=1`). The Java program fails on anything older than 24.

Override an image with `OPENSSL_IMAGE`, `OPENSSL36_IMAGE`, `JDK_IMAGE` or `GO_IMAGE`.

The BouncyCastle jar is downloaded from Maven Central. It is checked against `BC_JAR_SHA256`,
the value Maven Central publishes for 1.87. `BC_JAR` names a local copy instead.

### About `bc-java` and independence

**BouncyCastle for Java is not independent of BouncyCastle for .NET in authorship.** One project
writes both, and both follow the same drafts. It is a separate code base. The product does not
use BouncyCastle for .NET's composite code at all (2.7.0 has none), so the product's composite
signer and verifier are its own (`ModularCA.Shared/Signing/Composite/`).

BouncyCastle for Java follows the final RFC 10073 from 1.83 (November 2025):

- OIDs `1.3.6.1.5.5.7.6.37` to `.54`;
- the prefix `CompositeAlgorithmSignatures2025`;
- the `COMPSIG-` labels.

No other implementation that a container image or a single jar can bring does:

- OpenSSL has no composite through 4.1, and oqs-provider dropped composite in 0.10.0.
- wolfSSL, Botan and Go have none released.
- strongSwan 6.2.0 has keys and signatures, but no verifier usable here.

So composite chains are checked by one outside implementation, and that one is related to ours.

## Which check is done by whom

`PASS`: the check ran and accepted. `SKIP`: not checked, with the reason in the line. The table
says what a validator does for each check where it implements every signature algorithm in the
case.

| Check | openssl, openssl-3.6 | jdk, bc-java | go |
|---|---|---|---|
| `parse` | `x509`/`crl`/`pkey` reads every PEM. Structure only. | `CertificateFactory` reads every certificate and CRL | `crypto/x509` reads every certificate and CRL |
| `chain` | `verify -purpose sslserver` of the TLS certificate; `verify` of the responder, TSA and ML-KEM certificates | PKIX `CertPathValidator` with no revocation | `Certificate.Verify` (serverAuth, DNS name) |
| `chain-strict` | the same with `-x509_strict` | SKIP | SKIP |
| `crl-signature` | `crl -CAfile`, "verify OK" | `X509CRL.verify` | `CheckSignatureFrom` |
| `crl-lists-revoked` | the serial in `crl -text` | `getRevokedCertificate` | `RevokedCertificateEntries` |
| `crl-check` | `verify -crl_check_all`: the TLS certificate is OK, the two revoked ones are "certificate revoked" | PKIX with CRLs only: the same outcomes | SKIP: no CRL path checking in the library |
| `ocsp-good`, `ocsp-revoked` | `ocsp -respin`: the signature, the delegated responder chained to the root, and the status | PKIX with the response as a stapled OCSP response | SKIP: OCSP is not in the standard library |
| `timestamp` | see below | SKIP: no RFC 3161 in the JDK; `bc-java` loads `bcprov` only | SKIP |
| `p7b` | `pkcs7 -print_certs`: three certificates, and the TLS certificate verifies with them | `generateCertificates`: the three certificates | SKIP |
| `kem-cert` | an ML-KEM key of the right set, key usage keyEncipherment alone | the key reads as ML-KEM; key usage keyEncipherment alone | key usage keyEncipherment alone |
| `kem-key` | `pkey` reads the holder's PKCS#8 and derives the certificate's public key | SKIP | SKIP |
| `cms-decrypt` | 3.6 or later: `cms -decrypt` opens `delivery.p7m` to `delivery.expected.bin`. 3.5 skips it. | SKIP: no CMS in the JDK | SKIP |
| `delivered-key` | 3.6 or later: `pkey` reads the delivered key and derives `held.pem`'s public key | SKIP | SKIP |
| `scep-certrep` | for each CertRep: `cms -verify` of its signature under `ca.pem` (`-purpose any`); the content is an EnvelopedData with one recipient, `ktri` (RSA) or `kari` (EC), and AES-CBC; `cms -decrypt` with the requester's key; `pkcs7 -print_certs` finds `issued.pem` | SKIP: no CMS in the JDK | SKIP |

**Timestamps.** `openssl ts -verify` checks the token through OpenSSL's PKCS#7 code. That code
does not verify ML-DSA, SLH-DSA or RSA-PSS signatures (openssl issue #27339). So where
`ts -verify` refuses a token, the script logs the refusal and checks the token as CMS instead:

- `cms -verify` of the signature, with the TSA certificate chained to the root under purpose
  `timestampsign`;
- the content type is TSTInfo;
- the TSTInfo carries the SHA-256 of `ts.data`.

That path does not check the ESSCertID binding. The `PASS` line says which path was taken.

**Skipped by algorithm.** A validator skips every check except `parse` in a case with a signature
algorithm it does not implement. It decides that from the algorithm, not the case name:

- OpenSSL: `openssl list -signature-algorithms`, for composite.
- JDK and BouncyCastle: `Signature.getInstance` on the OID.
- Go: `UnknownSignatureAlgorithm`.

So a later release that adds the algorithm starts checking it without a change here. As of these
images:

- SLH-DSA and composite are skipped by the JDK and by Go.
- Composite is skipped by OpenSSL.
- `bc-java` runs only the composite cases and the controls.

### What passes the run

`run.sh` prints a pass/fail/skip count for each case and validator. It exits non-zero when any of
these happens:

- any check fails;
- a validator exits non-zero without reporting a failed check;
- a control case (`control-*`) has no pass or has a failure in any validator;
- with an OpenSSL validator in the run, one of the four SCEP cases is missing from the manifest,
  or has no pass or a failure in an OpenSSL validator;
- no post-quantum check other than `parse` passed in any validator, so a run where everything
  skipped cannot look green;
- the export failed.

## Run it

The run needs:

- Docker;
- curl and `sha256sum`, for the BouncyCastle jar;
- the .NET SDK, unless `FIXTURES` is set.

```sh
tests/interop-validators/run.sh                        # export, then every validator
tests/interop-validators/run.sh openssl go             # export, then only these
FIXTURES=/tmp/fx tests/interop-validators/run.sh       # validate an earlier export
```

To export without validating, with the directory outside the repository:

```sh
MODULARCA_INTEROP_OUT=/tmp/fx dotnet test tests/ModularCA.Tests --filter "Category=InteropExport"
```

Without `MODULARCA_INTEROP_OUT` the exporter is skipped. The fast tier (`Tier!=Slow`) leaves it
out as well. The export took about seven minutes on a development machine, mostly the SLH-DSA
"s" sets and the RSA keys.

A validator can be run without Docker where the tool is installed:

```sh
sh tests/interop-validators/openssl.sh /tmp/fx
go run tests/interop-validators/validate.go /tmp/fx
java tests/interop-validators/Validate.java /tmp/fx
```

In CI this is the "Outside validators" workflow, `.github/workflows/interop-validators.yml`.

## Add a case or a check

**To add a case**, add a `Case` to `InteropFixtureExportTests.Cases()`: a name, which is also its
directory; a family; and the algorithm and size of each CA and of the TLS certificate. The family
decides what the validators do:

- `classical` makes it a control;
- `composite` is skipped by OpenSSL unless it lists the OIDs;
- `bc-java` runs only `composite` and `classical`;
- `scep` is checked by the OpenSSL validators and, for the RSA requester, by `scep-client`; it
  must pass in each, and does not count as post-quantum. Its cases are added by `ExportScepCaseAsync`, not `Cases()`.

**To add a check:**

1. Name it in the case's check list in the exporter.
2. Add it to each validator's dispatch. A validator that cannot do it prints `SKIP` with the
   reason.
3. Add a row to the table above.
