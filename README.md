# ModularCA

ModularCA is a certificate authority written in C# that aims to provide common CA features in a free package. It issues X.509 and SSH certificates, serves ACME, EST, SCEP, CMP and Windows autoenrollment so that machines can enroll and renew by themselves, and runs as one instance per organization, with spaces to delegate administration within it. The web consoles are written in React with TypeScript.

This page describes the 0.5.0 development line; the latest release is 0.4.5. [CHANGELOG.md](CHANGELOG.md) lists what each version changed.

> **Status:** Active development — not ready for production use. Versions are released and listed in the changelog, but none is a production release yet, and the project is currently maintained by a single person. The speed and feasibility of a release depend on contributions. The goal is to provide a strong foundation to attract further development support.

## Features

#### Enrollment Protocols
Each CA has its own ACME, EST, SCEP, CMP and Windows autoenrollment (MSAE) endpoints, switched on and configured per CA on the Protocol Config page of the console. A map on that page shows which CA runs which protocol, and a default for each protocol says what a CA created later starts with. ACME serves the `http-01` and `dns-01` challenges; `tls-alpn-01` is not served. SCEP runs only on a CA whose key is RSA, and a CA with any other key starts with SCEP off.

#### CA URL Endpoint Generation
Each CA has URL endpoints from which to retrieve its certificate and its CRLs, an OCSP responder and an RFC 3161 timestamp service. The public pages, which need no sign-in, list the CA certificates with their SHA-256 fingerprints and the CRLs. They do not say which enrollment protocols the instance runs.

#### Functionality-Focused
Designed around the functionality the average administrator will appreciate — from quotas to delegated administration in spaces, ModularCA focuses on providing the core feature set.

## Current Features
- Root CAs and the intermediate CAs they sign. A CA's certificate can be renewed over the key it has, and from 0.5.0 a CA can be re-keyed: a new key staged, activated and the earlier one retired, with link certificates for a root.
- Cross-certification between two roots of the instance (0.5.0).
- CA keys: RSA (3072 to 8192 bits), ECDSA (P-256, P-384, P-521), Ed25519, ML-DSA-44/65/87 and the six SHA2 parameter sets of SLH-DSA. From 0.5.0 a new CA is not made with an Ed448 key; a CA that has one keeps issuing. The console marks the three SLH-DSA "s" sets as high compute.
- Certificate requests from the console, from self-service and through the REST API, checked against request, signing and certificate profiles, with approval where a profile requires it.
- Revocation with CRLs, delta CRLs and OCSP. A serial can be revoked without its certificate.
- Serial numbers are stored and shown in whole octets of upper-case hex, as `openssl x509 -serial` prints them (`02C06F`). Every input also takes the form without the leading zero.
- SSH user and host certificates.
- A management console (`/admin`), a self-service console (`/user`), public pages (`/public`) and a setup wizard. The consoles have a phone layout, and walkthroughs and a crash course that point out the parts of a page.
- Documentation served by the instance at `/docs`. It needs sign-in, and an account reads the pages for its role.
- Groups and roles scoped to a CA, a space or the instance, and sign-in against LDAP.
- Quotas per CA. Each is a total, not a number per hour or day: the most certificates the CA may have active at one time, which issuance enforces, and a limit on the requests that wait for a decision at one time, which is stored and shown but not yet enforced. Neither resets with time; room under the certificate limit comes back when a certificate expires or is revoked.
- An audit log in its own database, with hash chains that can be verified.
- Encrypted backups and restore, from the console or the command line.
- A journal of everything the signer signs, which brings back certificates and revocations a restored or rolled-back database lost (from 0.4.5; certificates from 0.5.0).
- IP access lists per area of the instance, per CA and per protocol.
- PQC Only mode, for the instance or a space, and a Post-Quantum Readiness page that lists what is still classical (0.5.0).
- Software update from the console with a package signed by the release key, installed on the host by a helper (0.5.0, Linux tarball installs).
- A setup wizard, or `--bootstrap` from a file, that creates the databases, the first space, the groups, roles and profiles, the first root CA, an Issuing CA under it, the system signing CA and the keystores. The Issuing CA signs the console's certificate and is the default CA; setup can be told not to make it. Clients install and trust the root only: the server sends its certificate with the Issuing CA's.

Known limits:
- On Windows the platform cannot check a certificate chain signed with Ed25519 or Ed448, so certificate sign-in, mTLS, EST re-enrollment and SCEP renewal refuse certificates of such a CA. The console says so where such a CA is chosen.
- The timestamp service of a CA that has an Ed448 key, made by 0.4.5 or earlier, refuses every request.
- An end-entity certificate carries only the key usages its key can perform: keyEncipherment and dataEncipherment are left out for every key but RSA.
- The console's own TLS certificate can be reissued with an RSA, ECDSA or ML-DSA key, and only some browsers open the console over an ML-DSA one. If none can, `packaging/README-DEPLOY.md` ("Upgrading from 0.4.5 to 0.5.0", note 6 of the second part) says how to get an ECDSA certificate back.

## Secure By Design Principles
A number of features are aimed at a secure-by-design format:
- In-memory private key processing without storing the plain private key in the filesystem.
- Two-layer keystore unlocking: a keystore opens with a passphrase that is stored in the database, wrapped under a second passphrase kept on the host. Neither the database alone nor the files alone open it.
- A private key the server generates for a certificate request is held encrypted with the request, handed over once as a PKCS#12 file after the certificate is issued, and deleted with that download.
- Keystore anti-tampering via entry and file signing, under the system signing CA.
- A second-factor confirmation (step-up) for each sensitive operation, good for one action on one target.
- Refresh tokens bound to a key the browser holds (DPoP). A proof is accepted for 60 seconds.
- Configurable ceremonies for high-impact CA actions: the person who starts one cannot approve it.

Planned for exploration:
- Keystore loading only when in use, with unloading after use.
- Database connection creation on use and destruction after use.

## Quick start

With Docker or Podman, one host runs ModularCA and its PostgreSQL from [`deploy/compose`](deploy/compose):

```
cd deploy/compose
cp .env.example .env          # set POSTGRES_PASSWORD in it
docker compose up -d
docker compose logs modularca | grep -i "setup token"
```

Open `https://<host>:8443`, accept the temporary certificate, and finish the setup wizard with
that token. On the database step enter host `db`, superuser `postgres` and the password from
`.env`. When it is done, install the root CA certificate the wizard names on the computers that
will use the instance; the Issuing CA's certificate does not need to be installed.
`packaging/README-DEPLOY.md`, "Compose: one host, one process", has the details,
including backups. For a Linux host install without containers, see the same file; its section
"Upgrading from 0.4.5 to 0.5.0" has the steps for an instance that already runs. Every release
also ships a Windows zip: `packaging/README-WINDOWS.md` says what it holds and how to install,
upgrade and back it up.

After the first sign-in, the dashboard offers a crash course, and the book icon in the top bar
opens the documentation, which has a Quick Start for a running instance.

## Build

#### Requirements
- **.NET 10** for the API backend — https://learn.microsoft.com/en-us/dotnet/core/install/
- **dotnet ef migrations** tool (after .NET 10 is installed): `dotnet tool install --global dotnet-ef`
- **npm + Node.js** for the web frontend — https://nodejs.org/en/download
- **PostgreSQL 14+** for the database backend — https://www.postgresql.org/download/
  (`pg_dump` and `pg_restore` from the same distribution are required for backup and restore)

1. Clone the repository
```
git clone https://github.com/Dilenex/ModularCA.git
cd ModularCA
```

2. Restore and build the application
```
dotnet restore
dotnet build ModularCA.API/ModularCA.API.csproj -c Release   # or Staging / Debug
```
A Release or Staging build also builds the web consoles, which runs `npm install` in each. Staging is Release with JavaScript source maps. A Debug build does not build the consoles.

3. Run
```
dotnet run --project ModularCA.API -c Release   # or Staging / Debug
```

##### Command line

Every flag below is read by the one binary, `ModularCA.API`. With none, it starts the instance, or the setup wizard when nothing is installed yet. Each command in the groups after "Running" does its task and exits. The commands that read `config/db.yaml` run on the host as the service account, never as root.

**Running**

| Flag | Value | Description |
|------|-------|-------------|
| `--role` | `signer`, `enrollment`, `validation`, `control`, `ingress`, `node` or `all` | The roles this process runs, comma-separated or repeated. Without it the `Roles` key of `config.yaml` decides, and without that the process runs every role. |
| `--signer-dir` | directory | With `--role signer` only: the signer reads its configuration, credentials and identity files from this directory instead of `config/`. |
| `--check-ready` | — | The health command for a container: exits 0 when the local node is ready, or with `--role signer` when the local signer answers, 7 when the node serves but is degraded, and 1 otherwise. It writes nothing. |
| `--live` | — | With `--check-ready` on a node: asks whether the node is alive rather than ready. |
| `--config-dir` | directory | With `--check-ready` on a node or with `--upgrade-check`: the configuration directory to read instead of `config/` beside the binary. |
| `--setup-loopback-only` | — | Restricts the setup wizard to callers on this machine. Without it the wizard accepts private-network addresses. |
| `--setup-local` | — | Does nothing: it asked for private-network access to the setup wizard, which is now the default. Accepted so that old scripts still run. |
| `--setup-bind` | IP address | The address the setup wizard listens on. The default is every address; a value that is not an address falls back to that with a warning. |
| `--allow-dev-mode` | — | Required to start when `ASPNETCORE_ENVIRONMENT=Development`, because the developer exception page shows stack traces, file paths and SQL. The same as setting `MODULARCA_ALLOW_DEV_MODE=1`. |

**Setup and reset**

| Flag | Value | Description |
|------|-------|-------------|
| `--bootstrap` | — | Installs from `bootstrap.yaml` and `setup-database.yaml` what the setup wizard would: the databases, the first space, the groups, roles and profiles, the first root CA, the Issuing CA under it (unless `IssuingCA.Create` is `false`), the system signing CA and the keystores. |
| `--wipe-audit` | — | With `--bootstrap`: drops and recreates the audit database. Without it the audit history of an earlier install is kept. |
| `--new-claim-token` | — | Prints a one-time account claim token and the `bootstrap.yaml` line that holds its hash. It needs nothing installed. |
| `--reset` | — | **Destructive.** Factory reset: empties the application database (drops its tables) and deletes the keystores and configuration so the instance can be set up again. The audit database is kept, and `config/backup.key` is renamed to `backup.key.pre-reset-<time>`. On Windows the old Issuing CA's certificate stays in the machine's intermediate CA store, where .NET put it; remove it there on a test machine that is set up again and again. |
| `--force` | — | Required with `--reset`. |
| `--confirm-db-name` | database name | Required with `--reset --force` unless `--ci-no-confirm` is given: the name of the database that is about to be destroyed. |
| `--expected-db` | database name | An older name for `--confirm-db-name`. |
| `--ci-no-confirm` | — | With `--reset --force`: waives `--confirm-db-name`, for an unattended pipeline. |

**Backup and restore**

| Flag | Value | Description |
|------|-------|-------------|
| `--backup` | output path (optional) | Writes an encrypted backup archive, `modularca-backup-<timestamp>.enc`, to the configured backup location (`backups/` beside the binary by default). A path, when given, names the plain archive: it must end in `.zip` and lie inside the binary's directory, and the encrypted archive is written beside it with `.enc`. |
| `--backup-manifest` | archive path | Prints one line of JSON that says what a backup archive is, and changes nothing. Takes `--key-file` and `--password-file`. Exits 3 when the archive cannot be read. |
| `--restore` | archive path | Restores from an encrypted backup archive. It is refused while a node or signer runs on the same database. |
| `--restore-audit` | — | With `--restore`: replaces this host's audit database with the archive's. Without it the audit database is kept. |
| `--unattended` | — | With `--restore`: asks nothing, neither the confirmation nor a password. For an orchestrator. |
| `--key-file` | file | With `--restore` or `--backup-manifest`: the archive's key file (`backup.key` or `backup-password.key`) when it is not this host's. |
| `--password-file` | file | With `--restore` or `--backup-manifest`: a file that holds the backup password, for an archive protected by one. |
| `--password` | password | With `--restore`: the backup password as an argument, for a person at a terminal. It is refused with `--unattended`; use `--password-file`. |
| `--accept-keys-set-aside` | — | With `--restore --unattended`: accepts that the restore sets aside the keys this host holds and the archive does not. Without it such a restore is refused. |
| `--snapshot-without-database` | — | With `--restore`: leaves the databases out of the pre-restore snapshot when there is no room for them. The snapshot then cannot be restored. |
| `--allow-unencrypted-archive` | — | With `--restore`: restores a plain, unencrypted ZIP, which is otherwise refused. |
| `--allow-unauthenticated-keystore-pin` | — | With `--restore`: restores the keystore files with the signature check only, when the secondary passphrases are not at hand to check the pin's MAC. |
| `--queue-restore-marker` | archive path | Queues the restore marker for the signer's journal after a restore that ended with status 6, before the node starts. Takes the same key options as the restore. |

A restore exits 0 when done, 3 when refused with nothing changed, 4 when it failed after something was changed, and 75 when a database could not be reached. `packaging/README-DEPLOY.md`, "Backup and recovery", has the procedures, and its section "Restoring with nobody at the instance (for an orchestrator)" has the statuses and the last line of output in full.

**Upgrade and database checks**

| Flag | Value | Description |
|------|-------|-------------|
| `--upgrade-check` | — | Says whether this build would refuse to upgrade the installed instance. It rehearses the migrations in a dry run that it rolls back. Run it with the new build before installing it. Exits 0 when clean, 3 when refused, 75 when a database could not be reached. |
| `--read-only` | — | With `--upgrade-check`: no dry run and no migration lock, for a check beside a node that is still serving. Exits 5 when migrations are pending and were not rehearsed. |
| `--db-ownership` | `check` | Reports who owns the database schemas and prints the repair where one is needed. It changes nothing. |
| `--backfill-keystore-pins` | — | Reports the keystores whose signing CA pin or pin MAC is missing, and with `--write` stores both. Needs the secondary passphrases. |
| `--write` | — | With `--backfill-keystore-pins`: saves the pins. Without it the run is a report only. |
| `--run-maintenance` | — | Runs the once-only maintenance a migration left outstanding (the `Certificates` table rewrite after 0.5.0's key-copy removal), with every process of the instance stopped. Its last line starts `MAINTENANCE:`; exits 0 done or nothing to do, 3 refused or failed, 75 try again. |

**Checking a release**

| Flag | Value | Description |
|------|-------|-------------|
| `--verify-release` | `SHA256SUMS`, then one or more archives | Checks that `SHA256SUMS` is signed by the release key built into this binary and that each archive matches it. Exits 0 only when both hold. Reads nothing of the installation. |
| `--verify-package` | the Linux tarball | Checks the package signature at the end of a release tarball and prints its version, platform and hashes. Exits 0 signed and unchanged, 2 no signature, 3 refused, 1 a usage error. |
| `--public-key` | PEM file | With either: checks against the key in this file instead of the built-in one. |

`--sign-release`, `--sign-package`, `--version`, `--platform` and `--out` are the release workflow's and are not described here.

**Accounts and settings, from the host**

| Flag | Value | Description |
|------|-------|-------------|
| `--unlock-user` | username | Unlocks an account that nobody can unlock in the console, and ends its sessions. Audited. |
| `--set-password-source` | username, then `Inherit`, `Local` or `Directory` | Sets where an account's password is checked, for the change an administrator cannot make to their own account in the console. Audited. |
| `--issue-claim-token` | username | Gives an existing account a one-time claim token, replacing any it has, and prints the token once. Audited. |
| `--claim-lifetime-hours` | hours, 1 to 8760 | With `--issue-claim-token`: how long the claim is good for. |
| `--settings` | `list`, `get <Key>`, `set <Key> <value>`, `clear <Key>` or `history <Key>` | Reads or changes a stored instance setting without the console. A running service takes a change at its next start. |
| `--reason` | text | With `--settings set` or `--settings clear`: the reason recorded with the change. |
| `--new-hub-token` | — | For the experimental hub connection: prints an affiliation token, its hash and the `bootstrap.yaml` line that holds the hash. It needs nothing installed. |
| `--set-hub-token-hash` | 64 hex digits, or `none` | For the experimental hub connection: sets the affiliation token hash the instance holds, or removes it. Restart the node afterwards. Audited. |

**Split install: the signer apart from the node**

Each of these is given with `--role signer`. `packaging/README-DEPLOY.md`, "Two units: the signer apart from the node" and "The signer's issuance journal", describes them.

| Flag | Value | Description |
|------|-------|-------------|
| `--init-identity` | — | Creates the identity CA and the signer's server certificate for the channel between node and signer. An identity already in place is left alone. |
| `--host` | name or address | With `--init-identity`: the name or address the node dials, for the server certificate, when it is not the host of `Signer.Listen`. With `--rekey-identity prepare`: in place of the name the current server certificate carries. |
| `--issue-node-identity` | output directory | Issues a node's client certificate into the directory, with the signer's pin beside it. |
| `--client-password` | password | With `--issue-node-identity` or `--rekey-identity`: the password of the node's certificate file, when it is not `Signer.ClientCertificatePassword`. |
| `--apply` | path to the node's `config.yaml` | With `--issue-node-identity`: writes the result into the configuration files instead of printing it. It does nothing when everything is already in place. Required with `--rekey-identity`. |
| `--rekey-identity` | `prepare`, `promote` or `finish` | Replaces the channel identity in three steps, restarting both processes after each, without a moment in which either refuses the other. Each step repeated changes nothing; a step out of order is refused. |
| `--identity-key` | `ecdsa-p256` or `ecdsa-p384` | With `--init-identity` or `--rekey-identity`: the key of the identity CA and its certificates. Nothing else is accepted. |
| `--force` | — | With `--init-identity`: replaces an existing identity CA, which invalidates every node identity it issued. With `--issue-node-identity --apply`: reissues regardless. |
| `--migrate-signer-dir` | — | With `--signer-dir`: copies the signer's files of an existing split install into the signer's own directory. It changes nothing under `config/`. |
| `--journal-head` | — | Prints the head of the signer's issuance journal as one line of JSON. It reads only. |
| `--journal-verify` | — | Verifies the whole issuance journal and reports the first fault. Exits 0 when it holds, 3 when there is no journal, 4 when the chain is broken. |
| `--journal-directory` | path | With either journal command: the directory to read instead of the one the signer's settings name. |
| `--sealed` | — | With `--journal-head`: also lists every sealed segment. |
| `--sealed-from` | sequence number | With `--journal-head`: also lists the sealed segments that start at or after this sequence. |
| `--system-key` | 64 hex digits | With `--journal-verify`: the SHA-256 of the system key the journal is expected to begin under. |

##### Examples

```bash
# Provision a fresh install
dotnet run --project ModularCA.API -- --bootstrap

# Factory reset (destroys all data; audit DB is retained)
dotnet run --project ModularCA.API -- --reset --force --confirm-db-name modularca

# Unattended reset in CI
dotnet run --project ModularCA.API -- --reset --force --ci-no-confirm

# Back up: writes backups/modularca-backup-<timestamp>.enc under the build's output
# directory (ModularCA.API/bin/<configuration>/net10.0/), not under the repository root
dotnet run --project ModularCA.API -c Release -- --backup

# Restore it, with the instance stopped
dotnet run --project ModularCA.API -c Release -- --restore ModularCA.API/bin/Release/net10.0/backups/modularca-backup-<timestamp>.enc
```

#### Installation Notes
Releases are made at an arbitrary rate, determined by the changes made, and each is listed in `CHANGELOG.md`. Test builds between releases are not published. No release of ModularCA will be considered production-ready until the frontend functionality is complete.

## Roadmap
- Get another person to review the project for functionality and frontend design.
- Achieve a stable, non-production usability state.
- High availability is not built. The direction is revocation continuity first, then a warm standby.
- Fleets of instances are to be managed by a separate hub. Today an instance has only an experimental local connection for one.
- Kept for later: a sessions list in My Security, and rate limits as settings with allow-list overrides.

## Reasoning
There is a low number of open-source CA projects. Many of the best CA features are only available in commercial or paid-subscription products. By developing a new application with those features free in mind, ModularCA aims to provide a product that can compare with commercial solutions. The free product is one instance with unlimited spaces.

## Feedback Wanted
Some things, done or planned, may not make sense. Please share input on any processes that seem unnecessary, insecure, or confusing.

## Contributing
Contributors are welcome, and feature requests are too.

Contributions require a signed Contributor License Agreement — see
[CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md).

## Licensing
ModularCA is free software under the **GNU Affero General Public License v3.0**
(SPDX: `AGPL-3.0-only`). The full text is in [LICENSE](LICENSE).

The AGPL's section 13 matters for this project specifically: if you modify ModularCA
and let others interact with it over a network — running a CA for client
organizations, for example — you must offer those users the source of your modified
version. Running an unmodified copy places no such obligation on you.

Some enterprise capabilities ship from a separate private repository and require a
commercial license. The core is complete and usable on its own: every enrollment
protocol, the full certificate and CRL/OCSP lifecycle, SSH certificates, the key
ceremony and quorum model, HSM support via PKCS#11, and the complete audit trail are
all free, permanently, and are not gated behind any license.

A commercial license for the core is available for organizations that cannot accept
the AGPL's terms.

## AI-Generated Content Disclaimer
Initial development was guided by AI, with the majority of code human-oriented. Toward the second half of the project, reliance on AI increased to develop functionality and frontend pages. AI is a tool and human input is still necessary to review it. I am looking towards getting more humans to review the program.
