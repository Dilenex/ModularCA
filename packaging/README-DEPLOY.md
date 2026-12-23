# ModularCA — Linux x64 distribution

Self-contained `linux-x64` build. No .NET runtime is required on the target. For the Windows
zip, see `packaging/README-WINDOWS.md` in the source repository.

    sudo ./install.sh

## What is in here

| Path | |
|---|---|
| `ModularCA.API` | The service. Native ELF apphost; the systemd unit runs it directly. |
| `ModularCA.Keystore.Unlocker` | Break-glass keystore CLI. Separate binary on purpose — it exists for when the service will not start, so it must not depend on the service's hosting or configuration. |
| `modularca-migrate` | Copies a ModularCA 0.3.0 MariaDB database into a new PostgreSQL one, once. `install.sh` links it onto the PATH as `/usr/local/bin/modularca-migrate`. |
| `wwwroot/` | The four built apps: the console (`/admin` and `/user`), the public pages, the setup wizard and the documentation. |
| `README-DEPLOY.md` | This guide. It stays in the extracted archive: `install.sh` does not copy it into `/opt/modularca`. |
| `password-blocklist/bundled-blocklist.txt` | The password blocklist shipped with the product: a starter list of the most common passwords, checked when the password policy has "Check the bundled blocklist" on. A program file: installed root-owned into `/opt/modularca` and replaced by every upgrade. See "The password blocklist". |
| `config/*.example` | Templates. `install.sh` copies them in only on a first install and never over a real config. |
| `deploy/` | systemd units, per-role unit drop-ins (`dropins/`), plus nginx and nftables templates. `install.sh` installs the units in `/etc/systemd/system/` (`modularca-signer.service` is not enabled; `modularca-update.path` is, unless you turned it off); the rest are examples to apply by hand from the extracted archive. `nginx-modularca.conf` passes TLS through to one process and sends the PROXY protocol, which the node must be set to read first (its header says how, and "Behind a passthrough proxy: the PROXY protocol"); without it the node sees every client as `127.0.0.1`, which the internal-only IP access rules admit. `nginx-modularca-split.conf` routes by path for the three-process layout ("Three processes", step 3). |
| `share/sql/adopt-ownership.sql` | The one-time schema-ownership repair for installs made before 0.4.0, run as the PostgreSQL superuser. `install.sh` installs it root-owned to `/usr/share/modularca/sql/`, never into `/opt/modularca`. |
| `VERSION` | The version of this build. `install.sh` installs it root-owned as `/opt/modularca/VERSION`; the update helper compares a new package's version with it. |
| `share/update/modularca-apply-update.sh` | The host update helper, which installs a signed package: the one the console staged, or one you name. `install.sh` installs it root-owned to `/usr/local/sbin/`, with its units `deploy/modularca-update.path` and `deploy/modularca-update.service`; see "Upgrading from the console". |
| `share/ssh-krl/` | The KRL fetcher for SSH servers: `modularca-krl-fetch.sh`, its systemd service and timer, and an example of its settings. Nothing here runs on the CA. `install.sh` installs it root-owned to `/usr/share/modularca/ssh-krl/`; see "SSH servers: fetching the revocation list". |

## Permissions are set by the installer, not the archive

This archive is **built on Windows**, so it carries no Unix permission bits and no executable
flags. `install.sh` sets them explicitly (the `.deb`'s `postinst` sets the same):

- **Program files belong to root.** `/opt/modularca` itself and everything the build ships into
  it (binaries, libraries, `wwwroot/`) are `root:root`, directories and the three executables
  (`ModularCA.API`, `ModularCA.Keystore.Unlocker`, `modularca-migrate`) `0755`, everything else
  `0644`. No service account can replace a binary, which matters most on a split install, where the
  signer runs the same binaries as the node.
- **The service account owns only the runtime directories**, the five the service writes:
  `config/` (`0700`; configuration, credentials, the web TLS certificate, the data-protection keys
  in `config/dp-keys/`, backup keys), `keystores/` (`0700`; the CA private keys, and the SSH CA
  keys in `ssh-ca.keystore`),
  `logs/` (`0750`), `backups/` (`0700`; scheduled backups and the audit archive) and `updates/`
  (`0700`; a software update package the console staged, and the request and result files it
  shares with the host update helper). The unit's `ReadWritePaths=` names the same five, and
  everything else under `/opt/modularca` is read-only to the service.
- **A runtime directory is set up once.** The installer creates one that is missing, owned by
  `modularca` with the mode above, and hands over one still owned by root. After that it never
  changes its ownership, its mode or anything in it, on any run; the service writes its secrets
  there owner-only itself. Both units set `UMask=0077`, so every file the service creates is its
  own alone, the log files in `logs/` included; a file it rewrites in place keeps its mode. To let
  members of the `modularca` group read new log files directly, give the unit a drop-in with
  `UMask=0027`; `journalctl -u modularca` needs nothing. On a split install the signer keeps `keystores/` and `keystore.yaml` across every
  upgrade (see "Two units" below).
- **The signer's own directory, `signer/`, is never the installer's.** On a split install the
  operator creates it for `modularca-signer`; `install.sh` and the `.deb` never create it, copy into
  it, chown or chmod it, and warn when it belongs to anyone else. It is not in the node unit's
  `ReadWritePaths=`.
- `/usr/share/modularca/sql/adopt-ownership.sql` → `root:root 0644`. It is run as the PostgreSQL
  superuser, so it must not live where the service account can rewrite it.
- `/usr/share/modularca/ssh-krl/` → `root:root`, the script `0755` and the rest `0644`. It is
  copied from here to SSH servers and run there as root, so the service account must not be able
  to rewrite it either.
- `/usr/local/sbin/modularca-apply-update.sh` → `root:root 0755`, and `/opt/modularca/VERSION` →
  `root:root 0644`. The update helper runs as root, so neither lives where the service account can
  write.

If you point `Backup.OutputPath`, `AuditRetention.ArchivePath` or
`Logging.FilePath` at a directory outside these five, create it owned by `modularca` and add it to
`ReadWritePaths=` in a drop-in (`/etc/systemd/system/modularca.service.d/paths.conf`). Where the
unit in place does not list `updates/`, as on a host upgraded from 0.4.5 or earlier with a unit
it kept, `install.sh` adds the drop-in `10-modularca-updates.conf` for it itself ("The systemd
unit a tarball upgrade keeps", below). `install.sh`
warns about any top-level entry in `/opt/modularca` that `modularca` owns and the build does not
ship, and leaves it as it is. The command-line `--backup` writes its archive to `Backup.OutputPath`
(`backups/` by default), as the console and the scheduler do; a path given on the command line
must also lie inside `/opt/modularca`. A restore writes its pre-restore snapshot
(`pre-restore-<timestamp>.enc`, which the backup retention never deletes) to the same directory:

    sudo -u modularca /opt/modularca/ModularCA.API --backup

Extracting the tarball and running the binary directly, without the installer, gives you a
non-executable apphost and world-readable secrets. Use the installer.

## Checking a download

A release carries `SHA256SUMS`, the SHA-256 of each archive, and `SHA256SUMS.sig`, a signature
over that list made with the ModularCA release key. The key is ML-DSA-65. Its public half is
`packaging/release-signing/modularca-release-2026.pub.pem` in the source repository and is built
into every binary from 0.5.0. The SHA-256 of its DER SubjectPublicKeyInfo is:

    265629edf89e602c55fb4e9c5d6cf6d61d0001fb409bec306204323c06079610

Check an archive before you extract it, in either way:

- **With OpenSSL 3.5 or later**, and the public key file from the repository:

      openssl pkeyutl -verify -pubin -inkey modularca-release-2026.pub.pem -in SHA256SUMS -sigfile SHA256SUMS.sig
      sha256sum -c SHA256SUMS --ignore-missing

- **With a ModularCA binary already installed** (0.5.0 or later), which needs no OpenSSL and
  checks the signature and the archive in one step:

      /opt/modularca/ModularCA.API --verify-release SHA256SUMS modularca-<version>-linux-x64.tar.gz

  It exits 0 only when the list is signed by the built-in key and the archive matches the list.
  It reads the named files and nothing of the installation, so any user may run it.

A first install on a host without OpenSSL 3.5 has neither. Check the archive on another machine,
or compare its SHA-256 with the release page over a connection you trust. The signature says the
files are the ones the release workflow built. It says nothing about a tarball built from source.

If the release key is ever replaced, a binary from before knows only the old one:
`--verify-release ... --public-key <pem>` checks against a key file you name, and then you vouch
for that file.

From 0.5.0, the Linux archive is also a **signed package**: it carries its own
signature at its end, in a second gzip member that `tar` and `gzip` ignore, so it still opens
with `tar -xzf`. The signature is the release key's, over the archive's length, SHA-256, version
and platform. An installed build checks it with:

    /opt/modularca/ModularCA.API --verify-package modularca-<version>-linux-x64.tar.gz

It prints `version=`, `platform=`, `sha256=` (of the whole file), `archive-sha256=`,
`archive-length=` and `key=` lines, and exits 0 when the package is signed by the built-in key and
unchanged, 2 when the file carries no signature, 3 when it is refused (another key, a bad
signature, a changed archive, bytes added after the signature), and 1 on a usage error or a file it
cannot read. `--public-key <pem>` checks against a key file you name, as for `--verify-release`.
`SHA256SUMS` lists the signed file, so both checks hold for the same download.

## First install

1. Create the PostgreSQL cluster (14 or later) and a superuser credential for setup. It must be a
   real `SUPERUSER`: bootstrap checks this first and refuses a role that only has `CREATEDB` and
   `CREATEROLE`. It is used only during setup, and `setup-database.yaml` is deleted afterwards.
   Bootstrap creates the app and audit roles and then logs in as them to build the schema, so
   `pg_hba.conf` must allow password logins for both from this host, as the service needs anyway.
   It also revokes PUBLIC's rights on both databases. A monitoring role needs its own
   `GRANT CONNECT ON DATABASE`.
2. Fill in `/opt/modularca/config/setup-database.yaml` from the `.example`.
3. `sudo systemctl enable --now modularca`
4. Complete the setup wizard. It is reachable only while the install is unconfigured and closes
   itself when finished.

The wizard prints a one-time setup token to the service log:

    journalctl -u modularca | grep -i "setup token"

### The Issuing CA

Setup makes two CAs for certificates: the root, and an Issuing CA under it. The Issuing CA is an
intermediate CA with path length 0. It signs the console's certificate at the first start and is
the default CA for new certificates and for ACME, EST and the other protocols reached without a CA
label. This is on by default, in the wizard and in an unattended `bootstrap.yaml` or setup API
request that does not mention it. To set up the earlier layout, where the root signs everything,
clear the box in the wizard, or give `IssuingCA: Create: false` in `bootstrap.yaml` or
`"issuingCa": { "create": false }` in the request.

- **Trust the root only.** Install the root CA certificate on the computers and clients that will
  use the instance. The server sends its certificate with the intermediate CA certificates above
  it and never the root, so the Issuing CA's certificate does not need to be installed. With some
  post-quantum chains the platform cannot send the intermediate; the certificate is then sent
  alone and a warning is logged. Another server that uses a certificate from the Issuing CA must
  send the Issuing CA's certificate with it in the same way.
- **Compare the root's fingerprint before installing it.** The wizard's last page shows the root
  certificate's SHA-256 fingerprint with a Copy button, an unattended bootstrap prints it as
  `Root CA certificate SHA-256 fingerprint`, and the setup API returns it as
  `rootCaSha256Fingerprint`. It is in the form `openssl x509 -noout -fingerprint -sha256 -in <file>`
  prints and the console's Trusted CAs page shows (`AB:CD:...`). The download link on the
  wizard's last page is plain HTTP, so check the file you fetched against it.
- **The Issuing CA's certificate holds the root's URLs.** It carries the root's CRL, OCSP and CA
  certificate URLs as they were at setup, or none when plain HTTP was off. If you add or correct
  the root's service URLs afterwards (no public name at setup, or HTTP port 0), renew the Issuing
  CA as well (Renew certificate on its page): a renewal writes those URLs from the root's current
  ones.
- **The root's enrollment protocols start off.** Its ACME, EST, SCEP, CMP and Windows
  autoenrollment rows exist and can be turned on in the console under Protocol Config. Its OCSP
  responder stays on.
- **Scripts that use the root's ACME or EST path** (`/acme/<root-label>/directory`,
  `/.well-known/est/<root-label>/...`) are refused on a new install. Point them at the Issuing
  CA's label or at the path without a label, or set up with `Create: false`.
- **Names.** A CA name may not hold a comma; an organization may (`O: "Example, Inc."` works).
  The Issuing CA's name defaults to the organization's followed by "Issuing CA 1", with commas left
  out. Its key follows the root's, and its validity defaults to 10 years, never past the root's end.
- **Windows hosts.** .NET puts the Issuing CA's certificate in the machine's intermediate CA store.
  A test machine that is set up again and again keeps the old ones there; remove them by hand.

An upgrade does not change an existing install: its CAs, its default CA and the issuer of its
console certificate stay as they are.

## Upgrading

There are three ways to upgrade a tarball install, and the first two check the package's signature
before anything is unpacked:

- **From the console**: upload the signed package on the Software Update page and apply it (see
  "Upgrading from the console" below).
- **On the host, from the package file**, with the update helper that `install.sh` installs:

      sudo modularca-apply-update.sh modularca-<version>-linux-x64.tar.gz

  It verifies the package with the installed build's `--verify-package` in an isolated transient
  unit (it needs `systemd-run`), refuses a version that is not newer than `/opt/modularca/VERSION`, unpacks it into a root-owned directory and runs the new
  archive's `install.sh`, which does everything described below.
- **From an unpacked archive**: `tar -xzf` it and run its `install.sh`. This checks **no
  signature**: once the archive is unpacked there is no package left to check. Verify the file
  first with `--verify-package` (or with `SHA256SUMS`, as in "Checking a download"), or use one of
  the two ways above. A first install, and an upgrade from 0.4.5 or earlier, which has no helper
  and no `--verify-package` yet, are done this way.

Whichever way, `install.sh` does the same: it stops `modularca` and `modularca-signer` if they are
running, then runs the **new** build's `--upgrade-check` (below) as the service account against the installed
`config/`, before it replaces anything. If the check does not pass, it prints the check's report
and "the upgrade would be refused; nothing was changed", starts again the units it stopped, on
the build still installed, and exits with the check's status (3 refused, 75 a database could not
be reached). If it passes, it replaces binaries and `wwwroot`, gives them to root, leaves the
runtime directories (`config/`, `keystores/`, `logs/`, `backups/`, `updates/`) exactly as they are,
ownership and modes included, and starts again the units that were running. Database migrations are applied by the
service when it starts. A fresh install (no `config/db.yaml`) has nothing to check.

If `install.sh` fails partway, it says the install is INCOMPLETE. Before it began replacing files
it starts the stopped units again on the installed build. Once it has begun, it leaves them
stopped, since `/opt/modularca` may hold a partly copied build: restore `/opt/modularca` from your
backup, or fix the cause and run `install.sh` again, then start the units it names yourself (a
re-run finds them stopped and leaves them stopped).

`sudo ./install.sh --skip-upgrade-check` installs without the check, with a warning. Use it only in
an emergency, such as a database you cannot reach from this host during the install. The service
still dry-runs every pending migration when it starts and applies nothing if one refuses, but it
then exits 3 on the new build, and going back means reinstalling the previous tarball.

Take a backup first — the CA private keys are the part you cannot recreate. Dump both databases
too (`pg_dump -Fc`); the dump is how you go back if a migration cannot be completed.

### The systemd unit a tarball upgrade keeps

`install.sh` installs `modularca.service` and `modularca-signer.service` in
`/etc/systemd/system/`. What it does with a unit it finds there:

- **A unit it recognizes is replaced** with this release's: one that is byte for byte the packaged
  unit, or the unit an earlier release shipped, unedited. The installer keeps the SHA-256 of every
  unit a release has shipped and says which it found:
  `<path> is the unit ModularCA <release> shipped, unedited; replacing it with the packaged one`.
- **A unit you edited is left in place.** The installer says so and names the packaged copy, so
  that you can compare the two.
- **A drop-in fills the gaps it knows about.** Where the `modularca.service` in force does not let
  the service write `/opt/modularca/updates` (the console's update staging) or
  `/opt/modularca/signer/journal` (the signer's issuance journal, where one process holds the
  keys), the installer adds a drop-in under `/etc/systemd/system/modularca.service.d/` that adds
  the path to `ReadWritePaths=`: `10-modularca-updates.conf` and `10-modularca-journal.conf`. It
  says `the unit in place (<unit>) does not let the service write <path>; adding <drop-in>`, and
  removes a drop-in again once the unit lists the path itself. On a split install the journal is
  the signer's: the node's unit gets no journal drop-in, and an edited `modularca-signer.service`
  that cannot write `journal/` under its `--signer-dir` gets
  `modularca-signer.service.d/10-modularca-journal.conf`.
- **A drop-in adds the exit statuses that must not be retried.** Where the files in force do not
  list them in `RestartPreventExitStatus=` (`3 4` for `modularca.service`, `3` for
  `modularca-signer.service`), the installer adds `10-modularca-restart.conf` with the packaged
  unit's list and says `the unit in place (<unit>) does not list <statuses> in
  RestartPreventExitStatus=, so it restarts a start only an operator can fix; adding <drop-in>`.
  The setting is a list, so the drop-in only adds to yours. Status 3 is a refusal only an operator
  can fix (with an HSM, each restart tries its PIN again); status 4 is the same after a migration
  was applied. The node's units before 0.4.0 list neither, those of 0.4.0 to 0.4.3 only `3`; the
  signer's units of 0.3.x list neither. If one of your files clears the list with an empty
  `RestartPreventExitStatus=`, that is taken as your choice: no drop-in, and a warning instead.
- **It warns about what a drop-in should not decide for you.** A value in a drop-in would
  override one you set in the unit later, so for these the install ends with a warning naming the
  setting, why it matters and the line to add, and changes nothing:

  | Setting | Missing from | Warning |
  |---|---|---|
  | `UMask=0077` | the node's and the signer's units before 0.4.3 | `<unit> sets no UMask=, so the files it creates (keys, configuration, backups, logs) can be readable by other accounts.` |
  | `Restart=always` | the node's unit of 0.1.0-rc4 (`on-failure`) | `<unit> has Restart=<value>, not always, so it stays stopped after the setup wizard or the console's Restart stops it cleanly.` |
  | `StartLimitIntervalSec=300`, `StartLimitBurst=5` under `[Unit]` | the node's unit of 0.1.0-rc4 (under `[Service]`, where systemd ignores them) | `<unit> has no start limit under [Unit] (systemd ignores one under [Service]), so a start that fails on its configuration is retried every few seconds without end.` |
  | `--signer-dir` in the signer's `ExecStart=` (split install only) | the signer's units before 0.4.0 | `modularca-signer.service runs without --signer-dir, so the signer reads its settings and keystore.yaml from config/, which the node's account can change.` |
  | `After=modularca.service`, not `Before=` (split install only) | the signer's units of 0.3.x | `modularca-signer.service is ordered before modularca.service, so on an upgrade the node's start waits for a signer that waits for the node's migrations.` |

  Each is followed by its fix, for example `fix: systemctl edit modularca, add [Service] and
  UMask=0077, then systemctl restart modularca`. A value you set yourself, such as `UMask=0027`
  for a log reader, is yours and is not warned about. The signer's unit is checked only on a split
  install, where it runs.
- **It warns when the journal still cannot be written.** If, after all that, the unit in force
  does not allow the journal's home, the install ends with
  `WARNING: modularca.service cannot write the signer's journal at /opt/modularca/signer/journal,
  so this instance issues no certificates until it can.` and the fix. A journal directory set
  elsewhere with `Signer.Journal.Directory` is not seen by the installer: add that path yourself.

Other differences between an old unit and today's need nothing: `After=` naming
`mysql.service` (before 0.3.2) is ordering only, and the start waits for the database itself;
`ReadWritePaths=/opt/modularca` (before 0.4.0) already covers every runtime directory, and the
program files under it are root's.

After every tarball upgrade, see what is in force, the unit and every drop-in in the order systemd
reads them, and read the install's closing warnings:

    systemctl cat modularca
    systemctl cat modularca-signer

Check, in a unit you edited:

- **`ExecStart=`** still runs the roles you chose: a role drop-in (`role.conf`) is yours and is
  kept.
- **Anything you added for a path outside `/opt/modularca`** (a `Backup.OutputPath`, a log path)
  is still in `ReadWritePaths=`.

**If the journal cannot be written**, the signer issues nothing: certificate and CRL requests are
refused with the reason in the answer and in the log, a revocation, hold or release is refused
with 503 (`MCA-SGN-001`), `/health/ready` answers 503 with `checks.journal.status`
`unavailable`, `--check-ready` exits 7, and the dashboard lists it under Needs attention. Add the
path with a drop-in of your own, then restart:

    sudo mkdir -p /etc/systemd/system/modularca.service.d
    printf '[Service]\nReadWritePaths=-/opt/modularca/signer/journal\n' \
        | sudo tee /etc/systemd/system/modularca.service.d/journal.conf
    sudo systemctl daemon-reload && sudo systemctl restart modularca

A `ReadWritePaths=` line in a drop-in adds to the unit's list; it does not replace it.

### Upgrading from the console

A system administrator can upload a release package on the console's **Software Update** page
(Administration). The service checks it and keeps it in `updates/`; installing it is done by a
helper on the host that runs as root. The service itself never replaces its program files and
cannot: they belong to root.

What the console can and cannot do:

- It accepts only a package signed with the ModularCA release key **built into the running
  build**, unchanged since it was signed, for `linux-x64`, of a version **newer** than the one
  that runs. The version is the one in the signed trailer; the file name is not relied on. No
  setting, upload or request names another key or switches the check off.
- Uploading, discarding and applying each take step-up MFA and are in the audit log
  (`UpdateStaged`, `UpdateStagingRefused` with its reason code, `UpdateDiscarded`,
  `UpdateRequested`). The outcome is recorded at the next start, or when the page is next opened,
  as `UpdateApplied` or `UpdateFailed`.
- Applying writes `updates/apply.request`. `modularca-update.path` sees it and starts
  `modularca-update.service`, which runs `modularca-apply-update.sh --from-request` as root. The
  helper treats everything in `updates/` as untrusted: it reads the request and the package as the
  service account, refuses links and anything but the expected file name, copies the package into
  a fresh root-owned directory under `/opt` and uses only the copy. It verifies the copy with the
  installed build's `--verify-package` (the build's own ML-DSA check, which needs no OpenSSL, so a
  host with an OpenSSL older than 3.5 updates the same way), run with `systemd-run` in a transient unit under a dynamic
  user with no network: never as root, and never as the service account, which could otherwise
  tamper with the check through `/proc`. Without `systemd-run`, or when that unit cannot start, it
  refuses. It refuses a version that is not newer than `/opt/modularca/VERSION`, lists the archive and refuses absolute
  paths, `..` and links of any kind, unpacks it without its owners or modes, and runs the new
  archive's `install.sh`. Its outcome goes to `updates/last-result.json`, which the page shows,
  and to the journal (`journalctl -u modularca-update`).
- The installer runs the new build's upgrade check first, so a migration that would fail changes
  nothing and the current build keeps running. The service restarts, and sessions on the node
  drop for about a minute.

`install.sh` installs the helper and **turns `modularca-update.path` on**, on a first install and on
every upgrade, unless you turned it off. To turn it off, so the console only stages and verifies
packages and you install them from the host:

    sudo systemctl disable --now modularca-update.path

A later `install.sh` leaves it off (it notes the first time it turned the unit on in
`/var/lib/modularca-update/`), and leaves a masked unit masked. Turn it back on with
`sudo systemctl enable --now modularca-update.path`. The page says when the helper is off and shows
the command to run instead.

The console cannot install on an install from a `.deb` (upgrade it with a `.deb` built from the
new release's tarball: `scripts/build-deb.sh --from-tarball` in a checkout of that release, with
the tarball in its `dist/`; no release publishes a `.deb`), in a container (replace the image), or where the service does not run from `/opt/modularca` under
systemd as `install.sh` sets it up; there it still verifies and stages a package, and the page
shows the host commands. On a split install the signer's host is upgraded on that host: the
console updates only the node it runs on, and staging is that node's alone.

The helper's own flags are for an operator at the host, never for the console: the console's run
is `--from-request`, which takes no other flag, and nothing in the request file can set one.

- `--no-verify-package` installs a package without checking its signature: a package you built
  yourself, which has none. Every other check still runs, the helper prints a warning, and the
  result says the signature was not verified; the audit log's `UpdateApplied` carries
  `signatureVerified: false`.
- `--allow-downgrade` installs a version that is not newer than the installed one. Going back
  across a migration needs a restore; see the upgrade notes of the version you leave.

The console takes packages of up to 512 MiB. Every other request body is capped at 10 MB, and so
is everything a ModularCA ingress proxies except a POST to `/api/v1/admin/update/upload` over
HTTPS, which it passes up to the node's own cap. Another reverse proxy in front of the service must
allow a body that large on that path (nginx: `client_max_body_size 520m;` in that location). The
volume holding `/opt/modularca` needs about three times the package's size free.

### Checking an upgrade before installing it

    sudo -u modularca <new build>/ModularCA.API --upgrade-check --config-dir /opt/modularca/config

`install.sh` runs exactly this. Run it as the service account, never as root, from a directory
that account can read. The tarball carries no executable bits, so `install.sh` copies the build
into a root-owned directory beside `/opt/modularca` first. `--config-dir` names the installed
configuration; without it the binary reads the `config/` beside itself. The check uses `db.yaml`'s
runtime roles, as the service does, and the `Schema` time budgets in `config.yaml`. For each
database it reports the schema (current, pending migrations, newer than the build, no history,
missing), the ownership probe and its warnings, and a **dry run**: every pending migration, history
inserts included, in one transaction that is then rolled back. The last line is the verdict:

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `UPGRADE CHECK: PASS` | every pending migration would apply cleanly, or nothing is pending |
| 3 | `UPGRADE CHECK: REFUSED` | a migration refuses (each refusal named, with its message), the schema is newer than the build, ownership is not sound, or the configuration cannot be used |
| 75 | `UPGRADE CHECK: UNREACHABLE` | a database could not be reached, or was locked; try again |

It applies nothing. While its dry run runs, it holds the locks the migrations take, as the upgrade
itself would, so run it with the units stopped, as `install.sh` does, on a large database.

#### Checking beside a running service: `--read-only`

    sudo -u modularca <new build>/ModularCA.API --upgrade-check --read-only --config-dir /opt/modularca/config

With `--read-only` the check reads and never rehearses, so it is safe while the service is
serving. It opens no migration connection and takes no migration lock; the server refuses any
write on its connections; and a read gives up after half a second if its table is locked, instead
of queueing. It does everything else the check does: it proves the build can start, reads the
schema and the ownership of both databases, and refuses what needs no rehearsal (a schema newer
than the build, tables with no history, ownership that is not sound, PostgreSQL older than 14, a
database that cannot be read, a configuration the build cannot use, a defective build, an
integration key scoped to no space, a missing SSH CA key file).

| Exit | Last line | Meaning |
|---|---|---|
| 0 | `UPGRADE CHECK: PASS (nothing to apply). Nothing was changed.` | nothing is pending: the upgrade applies no migration |
| 5 | `UPGRADE PENDING, NOT REHEARSED (application: <ids>; audit: <ids>). ...` | migrations are pending, listed for each database that has any, and **were not rehearsed** |
| 3 | `UPGRADE CHECK: REFUSED (...)` | refused, in the same words as without `--read-only` |
| 75 | `UPGRADE CHECK: UNREACHABLE (...)` | a database could not be reached, or was locked; try again |

Status 5 is not a pass. Whether the pending migrations apply cleanly on this data is only known
from the dry run: stop the units and run the check again without `--read-only`. What only the dry
run finds is a migration's own precondition refusing the data, and a statement that fails or runs
out of time. `install.sh` does not use `--read-only`: it has already stopped the units. The flag
is for an orchestrator that wants to know, before it stops anything, whether an upgrade is refused
outright or has nothing to apply. No unit needs to know status 5: only this command returns it,
never a starting service.

The dry run does not stop at the first refusal. It runs each statement under its own savepoint,
so one run lists every precondition that refuses, in every pending migration, and you can fix them
all before checking again. The report numbers them ("1 of 3") and quotes each message as the
migration raises it. Exit 0 means every statement of every pending migration ran; if the check
had to skip a statement or could not reach one, it exits 3. The other wording:

- **"also found"** marks every refusal after the first. Each is real on the data as it is now, but
  its outcome may change once the earlier ones are fixed. For example, two CAs with the same label
  also share it up to case, so `InstanceUniqueCaNames` P1 and P2 both list them; renaming one CA
  fixes both.
- **"Skipped: the rest of migration X"** follows a refusal whose migration then failed on a later
  statement, typically because that statement needs the refusal fixed, as a unique index needs the
  duplicates gone. Those steps are checked once the refusal is fixed.
- **"Stopped: ... The checks after this point could not run"** is an error that is not a refusal.
  The check cannot go on past it, so migrations after it were not checked; "which may follow from
  the steps skipped above" says it is likely a consequence of a skip. Fix what is listed and check
  again to see the rest.

The service's own dry run at start (below) lists the same, in the journal.

The check also prints notes, which never change the verdict. One of them, **Request profiles**,
replays the certificates each enrollment protocol (ACME, EST, SCEP, CMP, Windows autoenrollment)
issued in the last 90 days against the request profile that protocol uses on its CA now, with the
rules issuance applies from 0.4.2, and lists the ones whose next request would be refused: by
protocol, CA and request profile, with a few examples and the reason. Before 0.4.2 the subject
alternative name rules of the seeded request profiles were not read, so every profile allowed DNS
and IP names and required none; a client that relied on that is refused from its next request.
A refusal stops a renewal, not a certificate already issued. Which protocol issued a certificate is
known only from the audit database, so without one the note is left out.

### What the service checks when it starts

Before it serves anything, the service reads both databases as its own roles and decides; see
"At startup" in `docs/architecture/postgresql-migration.md` for the full sequence. What an
operator sees:

| Outcome | Exit status | What happens |
|---|---|---|
| Everything current, or the control role dry-ran and then applied the pending migrations | — | starts |
| A restore is running on the application database (`--restore`, or the console's restore on another node) | — then **75** | waits up to `Schema.RestoreWaitSeconds` (60 s) for the restore to finish and then starts; if it is still running, exits and systemd retries. The service never starts beside a running restore. See "A restore and a running node keep each other out" |
| Database unreachable, locked by a migration, or (enrollment, validation, signer) waiting for the control role's migrations | — then **75** | waits up to `Schema.WaitSeconds` (900 s), then exits and systemd retries |
| The dry run or a migration failed on a lock timeout, a deadlock or a lost connection | — then **75** | retried in the service with backoff for up to `Schema.WaitSeconds`, then exits and systemd retries |
| A pending migration refuses in the dry run | **3** | nothing applied to either database; the journal lists every refusal of both databases, each with its migration and message |
| Schema newer than this build, tables without history, wrong password, `pg_hba.conf` refusal, TLS failure, tables the runtime role does not own, a migration that failed for good, PostgreSQL older than 14 | **3** | not retried (`RestartPreventExitStatus=3`); the journal says why and prints the fix |
| The start stopped for good after it had applied a migration: one failed during the apply, or the check afterwards did not match | **4** | not retried (`RestartPreventExitStatus=3 4`). The databases are no longer as the previous release left them: fix the cause and start this release again, or restore both databases before running the previous one. Status 3 from the schema check promises that it applied nothing |
| `Hsm.Enabled: true` and the HSM cannot be initialized (module, slot, PIN or token) | **3** | not retried, so a wrong PIN is not tried again until the token locks |
| Another setting that cannot work (see "Some settings stop the start") | **1** | retried every 5 s until the unit's start limit (5 starts in 300 s) |

The control role applies nothing it has not rehearsed. Before the first migration it runs every
pending migration of both databases in one transaction per database and rolls it back. One refusal
anywhere stops the start with nothing applied, so a precondition in the fourth migration can no
longer leave the first three applied and the database half-upgraded. The dry run still reports
every refusal it finds, as `--upgrade-check` does; the apply, when it runs, stops at its first
error. PostgreSQL DDL is
transactional, so the rehearsal runs the same statements as the real apply. A migration that would
have to run outside a transaction cannot be rehearsed. The service refuses it as a defective build,
and the migration lint keeps one from being written.

    journalctl -u modularca -n 100

After fixing the cause, `sudo systemctl start modularca`. A failed start also counts against the
unit's start limit, so reset it first with `sudo systemctl reset-failed modularca` if systemd
says the start request was repeated too quickly.

To check schema ownership read-only at any time, as the service user and never as root:

    sudo -u modularca /opt/modularca/ModularCA.API --db-ownership check

It exits 0 when both databases are sound and 3 when not, and prints what it found and the repair.

### Upgrading from 0.4.5 to 0.5.0

0.4.5 is the release before 0.5.0. The work in 0.5.0 went to test hosts in two parts, first as
0.4.6 test builds and then as 0.4.7 ones; neither was released, so an upgrade to 0.5.0 starts
from 0.4.5 or earlier and brings the changes of both. Both lists of notes below apply. From a
release before 0.4.5, read the notes of every release from yours onward too ("Upgrading to
0.4.5" and the sections after it); the service applies all the pending migrations at one start.
What the release adds, for the people who run the instance, is the documentation's What's New
in 0.5.0 (`/docs/whats-new`); this section is what the upgrade does.

**How.** 0.4.5 has no update helper and no `--verify-package`, so this upgrade is made from an
unpacked archive. Check the download first, with OpenSSL 3.5 or later or on another machine
("Checking a download"), then:

    tar -xzf modularca-0.5.0-linux-x64.tar.gz
    cd modularca-0.5.0-linux-x64
    sudo ./install.sh

`install.sh` stops the units, runs the new build's upgrade check and installs only when it passes
("Upgrading", above). From 0.5.0 on, later releases can be installed from the console or with the
update helper.

#### The migrations

The application database gets 30 migrations, the first five from the first part. The audit
database gets none. Twelve change data on an upgraded install; the rest add tables, columns or
indexes, and a new column is empty or holds its default.

| Migration | What it does to existing data |
|---|---|
| `SerialNumbersInWholeOctets` | Rewrites every X.509 serial number in the application database in whole octets (`2C06F` becomes `02C06F`). It refuses, writing nothing, when one serial is recorded twice in different text under the same issuer, and names the table and the rows (note 1 of the first part's list). |
| `GroupMemberOrigin` | Marks as LDAP sync's own the memberships of directory accounts in groups sync manages that nobody is recorded as giving. Sync from now on removes only those (note 5 of the first part's list). |
| `ProtocolDefaults` | Adds the table of protocol defaults for new CAs, empty. |
| `RemoveBootstrapCaKeyCopies` | Clears the unused copy of the Root and System Signing CA keys from their `Certificates` rows. The first start then rewrites the table once (note 13 of the first part's list). |
| `KeystoreEntryCount` | Adds a column. The signer fills it, and rewrites each keystore's pin MAC, at its first start. |
| `StoredKeyWrapMarker`, `BulkReissue`, `RequestSubjectPublicKey`, `PqcOnlyMode`, `CaKeyGenerations`, `RekeyLinkCertificates`, `SystemKeyNextPin`, `CrossCertificates`, `CertificatesRestoredFromJournal`, `PostMigrationStepAttempts`, `ComplianceFindingAcceptance`, `ProtocolDefaultRequestProfile`, `EnrollmentCredentialTargets` | Schema only. |
| `PostMigrationStepRecords` | Adds the record of once-only maintenance. On a database with no certificate it records the table rewrite above as done; on an upgraded install it writes nothing. |
| `IpAccessAreasKeptOpen` | Gives each IP access area (admin console, sign-in, setup wizard, public portal) that has no enabled rule one that admits every address, as it did before (note 2 of the second part's list). |
| `RestartFlagsAndAccessRuleWording` | Marks the syslog, Event Log and metrics feature flags as taking effect at the next start, renames the built-in catch-all IP access rule from `System Default` to `Default`, and shortens the descriptions of the built-in rules. A name or description an administrator changed is kept. |
| `AcmeEabKeySealAndCa` | Erases the key of every ACME external account binding key that has been used; an unused key keeps working and is sealed by the signer at the first start (note 13 of the second part's list). |
| `OperatorApprovesWithoutManaging` | Gives `cert.approve` wherever `cert.revoke` is held, deletes a `cert.approve` held without it, gives `ca.approve` wherever `ca.manage` is held, then takes `ca.manage` from the built-in Operator role and from every group made from the Operator template (note 1 of the second part's list). |
| `BuiltInGroupsHoldTheirRole` | Gives each built-in group whose grants are exactly its template role's capabilities that role, as a role assignment. Nothing is taken from a group. |
| `TlsServerAndClientAndDefaultValidity` | Adds the certificate profile TLS Server and Client, unless a profile of that name exists, and a default-validity column that is empty on every profile (note 11 of the second part's list). |
| `CertificateKeyFingerprints` | Adds to certificates the fingerprint of their key, a table of the fingerprints of a composite key's two parts, and to compliance findings the revoked certificate that raised one, all empty, with an index on each. Building the index on certificates reads the table once and holds back writes to it, not reads, while it does. Each start then fills the fingerprints in the background; until a certificate's is filled, the compromised-key check reads the certificate itself. |
| `SessionsNotValidBefore` | Adds to accounts the time all their sessions were last ended, empty on every account. An empty value refuses nothing; from now on, ending every session of an account refuses a refresh token from a session that began before then. |
| `RequestSupersedesCertificate` | Adds to requests the certificate a reissue waiting for approval replaces, empty, and to certificates a mark that a reissue kept the certificate valid. The mark is set on every certificate already marked reissued and not revoked, so each can still be renewed as before the upgrade; every other certificate reads false. From now on a reissued certificate is renewed only when its reissue kept it valid. |
| `WebTlsRequestsLeaveTheSystemProfile` | 0.4.5's request profile "Web TLS (Internal)" issued under "Web TLS Certificate Profile", which 0.5.0 keeps for the console's own certificate. Request profiles that used it, their open requests and the certificates people requested under it now name "TLS Server", so they can still be requested, reissued and renewed: a renewal follows the "TLS Server" rules. Issued certificates are not altered, the console's own certificate keeps its profile, and nothing moves where the instance has no instance-wide "TLS Server" profile. |
| `WebTlsInternalDescription` | Replaces the description 0.4.5 gave "Web TLS (Internal)", which called it the console's own certificate, where nobody edited it. |

Going back to 0.4.5 means restoring the 0.4.5 backup taken before the upgrade ("Going back to
0.4.5", below).

#### Before and after

1. **Back up with 0.4.5, and dump both databases** (`pg_dump -Fc`). Copy the archive, the backup
   key and `keystore.yaml` off the host.
2. **Run the upgrade check with the new build** and read its notes, not only its last line
   ("Checking an upgrade before installing it"). `install.sh` runs the same check and stops on a
   refusal.
3. **Split installs: upgrade the signer first.** A signer older than 0.5.0 cannot seal ACME
   account keys, refuses a CA re-key ("Upgrade the signer first") and reports a PQC Only refusal
   as a permission error.
4. **After it starts,** check the units in force ("The systemd unit a tarball upgrade keeps"),
   then that `/health/ready` shows `checks.journal.status` `ok`. In the background the first
   start moves stored private keys wrapped with RSA-OAEP to the passphrase-derived wrap, and
   reseals the instance's sealed secrets in a form that needs the keystore's secondary passphrase
   as well as the system key. 0.4.5 cannot read either.

#### What changes in 0.5.0: the second part

1. **The Operator role no longer manages CAs.** The built-in Operator role loses `ca.manage` and
   gains `ca.approve`: it approves, rejects and executes ceremonies about CA keys, and keeps
   requests, revocation, enrollment credentials and Ceremonies. It no longer sees Compliance,
   Authorities, Profiles, CA Distribution, Protocol Config, Windows Autoenrollment, ACME or
   Notifications. Approving or rejecting a certificate request needs `cert.approve` on the
   request's CA; the migration gives it to exactly those who held `cert.revoke`. A grant of
   `ca.manage` that operators approved before the upgrade expires when it is executed and must be
   opened again. Roles are held through groups only, and a built-in group's roles are fixed.
   **Before the upgrade, list who works through an Operator group** and must keep changing CAs,
   profiles, protocol settings or CRL schedules: give them a custom role that holds `ca.manage`,
   through a custom group.
2. **IP access areas fall back to the Default rule.** An area (admin console, sign-in, setup
   wizard, public portal) with no enabled rule of its own now falls back to the Default rule
   (Everything else); before, it let every address in. So that nothing closes on upgrade,
   `IpAccessAreasKeptOpen` gives each such area an enabled rule that admits every address, and
   the IP Access Lists page marks an open admin, setup or Everything else rule in amber. Review
   those rules after the upgrade. If a change shuts you out, see "Locked out by the IP access
   lists" under "Break-glass".
3. **Algorithm policy.** A forbidden entry now matches key algorithms as well as signature
   algorithms, and a new root or a key ceremony for one is held to the policy. Read the policy
   before the upgrade if it forbids an algorithm a CA still uses.
4. **Post-quantum chains** are validated in managed code on every platform. A TLS handshake
   that presents a certificate signed with ML-DSA, SLH-DSA or a composite still depends on the
   platform's TLS library, which may not accept it.
5. **After the upgrade, read Post-Quantum Readiness** in the console: it lists what on the
   instance is still classical.
6. **The console certificate may have an ML-DSA key.** Only some browsers open the console over
   one. If a reissue leaves no browser able to open it, move `config/api-tls.pfx` aside on the
   host and restart: the instance issues an ECDSA replacement (HTTPS mode SelfIssued only).
7. **PQC Only is off after an upgrade.** Turning it on, for the instance or a space, is under
   Settings; read its preview first, since classical CAs in scope stop issuing.
8. **A CA can be re-keyed, and two roots can be cross-certified.** See "Re-keying a CA" below.
   Neither happens by itself.
9. **A CRL is valid past its next scheduled run by the schedule's overlap.** The overlap was
   stored and not applied before; it now sets how long the CA can be down before clients that
   insist on a current CRL fail ("While the CA is down").
10. **A revocation waits for the signer's journal.** A revocation, hold or release someone asks
   for takes effect only once the journal has recorded it; while the journal cannot, it is
   refused with 503 (`MCA-SGN-001`) and nothing changes. A script that revokes should retry
   after `Retry-After`. A new journal status, `revocations_waiting`, makes `--check-ready` exit 7
   ("A full volume stops issuance").
11. **TLS Server and Client is added; a profile can name a default validity.** Migration
   `TlsServerAndClientAndDefaultValidity` adds the certificate profile TLS Server and Client
   (server and client authentication, with TLS Server's validity, key and signature limits),
   unless a profile of that name exists. Nothing points at it: no request profile, protocol
   configuration, protocol default, enrollment token or Windows template changes. An upgraded
   install therefore keeps the limitation that an EST certificate allows server
   authentication only and cannot re-enroll its device (`simplereenroll`): to lift it, set the
   default of the request profile Enterprise Server (EST), or a CA's EST certificate profile, to
   TLS Server and Client. A certificate profile's new default validity is empty after the
   upgrade, so no certificate is issued for longer than before; a new install sets 365 days on
   each built-in end-entity profile that allows it.
12. **Access tokens last 7 minutes; the idle timeout is the one session setting.** The access
   token's lifetime (`JWT.ExpirationMinutes`) is no longer a setting: a stored value is cleared at
   the control role's first start, which logs "JWT.ExpirationMinutes is no longer a setting;
   access tokens last 7 minutes.", and a leftover key in `config.yaml` is ignored. The console
   renews the access token from minute 5 and signs out at the idle timeout itself, after a
   one-minute warning, ending only that browser's session. The idle timeout's minimum is 5
   minutes; a stored 1 to 4 is in force as 5 until it is saved again. A script that signs in with
   a password gets 7-minute access tokens too: it refreshes before `expiresAt`, signs in again,
   or uses an API key. Allow `POST /api/v1/auth/session/end` through any proxy rule that lists
   the sign-in paths; it ends a session bound to a DPoP key only with a proof from that key. A
   refresh answered again inside its 30-second second chance is logged at Information level
   ("Refresh second chance granted").
13. **ACME account keys (EAB) are sealed by the signer** and erased once they have registered an
   account. A new key is bound to one CA and can expire; keys made before the upgrade stay
   accepted at every CA, and the ACME page marks them "Any CA".
14. **Some settings moved in the console.** Nothing stored changes. The instance mode is set at the
   top of System Health. Key ceremonies, the maximum validity of instance CAs and the user quorum
   are on Spaces Policy, formerly Spaces & Quotas. The ACME policies are on the ACME page, the
   backup settings on Backup & Restore, CA Lifecycle Notices and the OCSP responder rules on the
   Certificates tab of Settings. Settings leaves a pointer where each one was.
15. **New installs get an Issuing CA; existing ones do not change.** The upgrade adds no CA and
   moves no default. A script or orchestrator that sets up new instances gets the root and an
   Issuing CA unless its `bootstrap.yaml` says `IssuingCA: Create: false` (see "The Issuing CA"
   under "First install"); one that enrolls at the root's ACME or EST label must change its path.
   The console's certificate is now sent with its intermediate CA certificates, so an instance
   whose console certificate was reissued under an intermediate starts sending that intermediate.
16. **Software update from the console.** `install.sh` installs the host update helper and turns
   `modularca-update.path` on ("Upgrading from the console"); turn it off if you install only
   from the host. The service stages packages in `updates/`, which the installer makes writable.
17. **Enrollment tokens made before 0.5.0 without a CA no longer work.** A public enrollment page
   token made before 0.5.0 without a CA (it names neither a CA nor both a signing and a
   certificate profile) used to go to the default CA, or to the next enabled CA. From 0.5.0 it is expired: it is refused as an
   expired token is, and the audit records why. Nothing in the database changes. The Enrollment
   Credentials page lists such tokens as expired, "Made before 0.5.0 without a CA; no longer
   valid. Create a new token.", and the Dashboard warns whoever manages enrollment tokens while
   one would otherwise still work. Revoke them and give their holders new tokens that name a CA.
18. **Disabling a CA stops the CAs beneath it.** "A disabled CA stops issuing, but continues
   responding and revoking through the protocols it has enabled." That now cascades to the CAs it
   issued, in any space: a CA beneath a disabled CA, or beneath one in a disabled space, issues
   nothing until that CA or space is enabled again, while its CRLs, OCSP, protocol revocation and
   status requests keep working. Nothing stored changes: the CAs beneath keep their own setting,
   and the console shows them as "Not issuing" with the reason. A CA's certificate stays
   downloadable at its public addresses, EST cacerts and AIA in every state. A CA that is not
   issuing still has its own OCSP responder certificate reissued and renewed while OCSP is on for
   the instance and for it, so it keeps answering; every other certificate is refused. A CA that
   is not issuing has no CA certificate renewed or re-certified, whoever would sign it: a
   disabled intermediate is not renewed by its parent, and its expiry alerts and System Health
   say so. A staged re-key is not activated while the CA is not issuing. A client certificate
   issued beneath a CA that is not issuing, a CA in a disabled space included, no longer signs
   in by mTLS, steps up or counts as a sign-in factor. Disabling a CA or a space also ends every
   session of each account whose client certificate it stops, as revoking the certificate does;
   so does revoking or holding a CA certificate above it. Enabling the CA or space again, or
   releasing the hold, lets the certificate sign in again and restores no session. An account
   whose only second factor is such a certificate, in a system group or not, signs in with its
   password into a session confined to setting up an authenticator app or a security key; it
   reaches nothing else, cannot step up, and cannot enroll or remove a client certificate or
   remove a security key. Setting up the new factor ends every session of the account, and the
   account signs in again with it; a refresh never widens the confined session, even after the
   CA is enabled again. Each such sign-in is audited as a sign-in with reason
   `factor_setup_after_stopped_certificate`, and the new factor's enrollment and the end of the
   sessions are audited too: check them when you disable a CA that signs client certificates.
   This means anyone who holds only the password of such an account can enroll a factor of their
   own, so treat its password as its only factor until it has a new one. The stopped certificate
   signs no one in. This takes effect at the upgrade for certificates beneath a CA that was already disabled,
   deleted or revoked. A sign-in half done with a client certificate also fails at its second
   factor if the certificate stopped in between. Before disabling a
   space, check that no administrator relies on a client certificate from its CAs, above all where
   `Mtls.RequiredPaths` requires one.
19. **A protocol whose request profile does not allow its certificate profile refuses every
   enrollment.** An upgraded install with such a pair (ACME, EST, SCEP or CMP) must choose an
   allowed certificate profile for it under Protocol Config; System Health names each one.

The changelog lists the rest.

#### What changes in 0.5.0: the first part

1. **Serial numbers recorded twice.** The upgrade check and the migration refuse when one serial
   number is recorded twice in different text, for example `2C06F` and `02C06F`, and name the
   table and the row ids. Nothing is written. Remove or correct the extra row, then run the check
   again.
2. **Serial numbers come back in whole octets,** upper-case hex, as `openssl x509 -serial`
   prints them. About one in sixteen gains a leading `0`. A script that compares serials as
   text must compare this form; every input still takes the old one.
3. **A log collector that matches the audit action `KeyCeremonyCancelled`** must also match
   `KeyCeremonyCanceled`, which is what new rows carry.
4. **Clients.** A DPoP proof older than 60 seconds is refused (it was 300), so keep client
   clocks in step. `GET /api/v1/public/templates` is gone. An enrollment token can be made for
   QR and SCEP only. A Web TLS reissue takes RSA, ECDSA and ML-DSA keys (note 6
   of the second part, above).
5. **LDAP group sync** from now on removes only memberships it wrote. Check the members of the
   groups it manages after the first sync: a membership it wrote for an account that does not
   sign in through the directory is no longer removed by it.
6. **Split installs.** A factory reset given `--role signer --signer-dir <dir>` deletes
   `keystore.yaml` and `db.yaml` there; see "A factory reset on a split install".
7. **After the upgrade, read the Enrollment Protocols card on System Health.** A CA created
   after setup by 0.4.5 or earlier issues over its protocols under the CMP Signer Certificate
   Profile. The upgrade rewrites nothing: for each CA listed, choose a profile for end-entity
   certificates under Protocol Config and save.
8. **Anonymous readers.** `GET /api/v1/public/info` no longer returns `enabledProtocols`, a CA
   in `GET /api/v1/public/ca` no longer carries `protocols`, and the documentation needs
   sign-in.
9. **Devices that renew with a certificate.** EST, SCEP renewal and a CMP message protected by
   a signature refuse a certificate the CA has no record of, or whose serial is recorded as
   revoked. After a restore from an older backup, a device whose certificate was issued after
   that backup enrolls again with another credential.
10. **Key usages and CA keys.** An end-entity certificate leaves out the key usages its key
    cannot perform: an ECDSA certificate under a seeded profile no longer carries
    keyEncipherment. A new CA cannot be made with an Ed448 key; one that has such a key keeps
    issuing.
11. **`MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE`** must be a JSON object naming each keystore,
    `{"ca-certs.keystore":"...","ca-trust.keystore":"..."}`. A single value, a blank value or JSON
    that does not parse now stops the start with a message naming this form.
12. **Keystore rows.** A keystore whose `Keystores` row has no signer pin or no pin MAC stops the
    signer; the message names `--backfill-keystore-pins --write`, which repairs it. The
    `KeystoreEntryCount` migration adds a column, and at the first start the signer records each
    keystore's entry count and rewrites its pin MAC. From then on a keystore file with fewer
    entries than its row records (an older `.bak`, snapshot or copy) is refused: restore the
    database and the keystore files of one archive together. 0.4.5 cannot read the new pin MAC.
13. **Old copies of the CA keys.** Earlier builds stored an unused copy of the Root and System
    Signing CA keys in the database; the `RemoveBootstrapCaKeyCopies` migration clears it. The
    control role's first start after the upgrade then runs `VACUUM (FULL) "Certificates";`
    itself, once, right after the schema check and before it serves, so the cleared bytes leave
    the table's files. A new install has nothing to rewrite and skips it.
    - **Before the upgrade.** `--upgrade-check` names this maintenance and the size of the table
      with its indexes. The rewrite needs about that much free disk space again, plus WAL, and
      holds an exclusive lock on the table while it runs: another process of the same instance
      waits for it. The start logs the size before it begins.
    - **When it is put off.** A session, a standby with `hot_standby_feedback`, a replication
      slot or a prepared transaction that still holds a snapshot older than the migration would
      make the rewrite keep the cleared rows. The start then leaves the maintenance unrecorded,
      logs which kind of holder it was, and the next start tries again.
    - **When it fails.** A run that fails, runs past `Schema.MigrationCommandTimeoutSeconds` (0
      is no limit) or is stopped is recorded, the start goes on without it, and no later start
      tries again by itself: each start warns that the maintenance is outstanding. Stop every
      process of the instance and run
      `sudo -u modularca /opt/modularca/ModularCA.API --run-maintenance`. Its last line starts
      `MAINTENANCE:`. It exits 0 when done or when there is nothing to do; 3 when refused
      (migrations pending, a node serving, a configuration fault) or failed with the table
      unchanged; 75 when the database is unreachable, the rewrite was put off for an older
      snapshot, or the command was stopped.
    - **Stopping a start.** A stop during the schema step cancels the statement on the server
      and the process exits 0. A rewrite stopped this way is recorded as failed.
    - Backups, WAL archives and replicas made before the upgrade still hold the copy: protect or
      retire them.

#### Going back to 0.4.5

0.5.0 refuses to restore a 0.4.5 archive, with nothing changed: an archive whose migrations are
not this build's is refused. 0.4.5 refuses to start on a database 0.5.0 has migrated, and cannot
read the reseal, the key wrap or the pin MACs 0.5.0 writes. Going back means restoring the 0.4.5
archive taken before the upgrade, with 0.4.5, onto an empty application database:

1. Stop the units: `sudo systemctl stop modularca modularca-signer`.
2. Install the 0.4.5 tarball with `sudo ./install.sh --skip-upgrade-check` from its unpacked
   archive (0.4.5's check refuses a database newer than the build).
3. As the PostgreSQL superuser, drop the application database and create it again, empty and
   owned by its runtime role, as at install (`config/db.yaml` names both). Keep the audit
   database: 0.5.0 adds no audit migration.
4. Move `config/config.yaml` aside. With it in place, 0.4.5's restore compares the archive's
   schema with the empty database and refuses; without it, it skips that comparison, as on a new
   host. If `Backup.EncryptionKeyPath` pointed somewhere other than `config/backup.key`, give the
   key with `--key-file`.
5. Run 0.4.5's restore of the 0.4.5 archive, then start the units. On one process:
   `sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/<archive>.enc`.

As after any restore, what was issued, revoked or changed after the archive was taken is lost
("What a restore brings back, and what it does not"). Leave `signer/journal/` where it is.
0.4.5's installer leaves 0.5.0's update helper and its units, `updates/` and
`/opt/modularca/VERSION` in place, and 0.4.5 uses none of them; to return to 0.5.0, install from
the unpacked archive again. These steps follow what the 0.4.5 restore checks; they have not been
run on a real machine.

### Upgrading to 0.4.5

0.4.5 adds five migrations. One of them renames a column (the session maximum is stored in
hours), so going back to 0.4.4 means restoring the backup: take it first.

1. **Run the upgrade check with the new build** and read its notes, not only its last line (see
   "Checking an upgrade before installing it" above). `install.sh` runs the same check and stops
   on a refusal.
2. **The signer's journal needs a directory it can write, with disk space.** The installer and
   the `.deb` make `/opt/modularca/signer/journal`. The unit in force needs
   `-/opt/modularca/signer/journal` in `ReadWritePaths=`: check a tarball install's with
   `systemctl cat modularca`, since a unit first installed by 0.4.4 or earlier lacks it ("The
   systemd unit a tarball upgrade keeps"); a pod or a compose file needs a volume
   there on the signer only. The signer issues nothing while the journal cannot be written.
   **Split installs** upgrade the signer first, and a signer that still reads the node's
   `config/` is moved onto its own directory first ("Two units").
3. **Stop the node before a restore.** A restore beside a running node is refused (exit status
   3), and a node started beside a running restore waits, then exits 75; the packaged units start
   it again. A script that reads `--restore` exit statuses must change: 0 done, 3 refused, 4
   failed after changes, 75 unreachable.
4. **After it starts,** check that `/health/ready` shows `checks.journal.status` `ok`. No setting
   changed: the console offers the tighter session and password defaults under System Health,
   Security Baseline. An expiring CA certificate no longer makes `/health/ready` answer 503; read
   `checks.caLifecycle.status`. Leave `signer/journal` out of snapshots that are rolled back. The
   changelog's "Upgrading from 0.4.4" lists the rest.

The rest of this section says what changes, in detail.

0.4.5 tightens three sets of defaults (session lifetime, password policy, CA key size) for **new
installs**. An upgraded instance keeps every setting it has stored: nobody is signed out or locked
out, and no password that worked before is refused at sign-in.

- **Session lifetime.** The maximum session lifetime is now stored in hours. The `TighterDefaults`
  migration keeps your value at the same length (the default 14 days becomes 336 hours; 0 stays
  "no maximum"). A new install starts with 12 hours. To adopt that: Settings, Security, Sessions,
  "Set to 12 hours", then save the session limits. The maximum wins over the refresh token lifetime, so with
  12 hours the 7-day refresh token lifetime no longer decides anything. Scripts that send
  `maxSessionLifetimeDays` to `PUT /api/v1/admin/security-policy` keep working; the value is stored
  as hours.
- **Password policy.** Your stored policy is unchanged and the bundled blocklist is off for it. A
  new install starts with the NIST SP 800-63B preset (15 characters, no character classes, no
  expiry, bundled blocklist on). To adopt it: Settings, Security, Password Policy, "Apply NIST SP
  800-63B preset". Passwords already in use keep working; the policy applies when a password is
  next set or changed.
- **"Never expires" is now honored everywhere.** With a maximum password age of 0, no account is
  treated as expired, including one whose expiry date was stamped earlier. Before 0.4.5 such an
  account, and every account an administrator created or reset (stamped with a fixed 90 days),
  could still be asked to change its password. If you rely on rotation, check that the maximum age
  in your policy is the number you mean.
- **CA keys.** A new CA, X.509 or SSH, can no longer be created with an RSA key under 3072 bits,
  in the console, the API, a key ceremony (including one approved before the upgrade and executed
  after it), the setup wizard or `bootstrap.yaml`. Existing CAs are untouched and keep issuing. One
  with an RSA 2048 key shows a notice on its page and under System Health, Security Baseline: plan
  its replacement before 2031. Automation that creates RSA 2048 CAs must ask for 3072 or larger,
  or ECDSA.
- **CA lifetime notices.** Each CA now shows, on its page and under System Health, Security
  Baseline, when its certificate nears its end: two years ahead for a root and one year ahead for
  an intermediate, becoming a warning 30 days before and critical 7 days before (the windows the
  certificate itself already had). It also says when an end-entity certificate profile allows a
  validity longer than its own certificate has left by a tenth of the profile's maximum or more,
  in which case issued certificates are shortened to end with it, as they always were. (A request
  that names no validity gets the maximum, or from 0.5.0 the profile's default validity when it
  has one; without the tenth, a 10-year profile on
  a 10-year CA would raise the notice on the CA's first day. The CA's own OCSP responder,
  timestamp and CMP signer profiles never raise it.) A notice is shown in blue, a warning in
  amber, and only something critical in red. The dashboard lists a CA under Needs attention once its
  certificate is within its 30-day warning or has expired. These are notices: nothing is refused,
  and `/health/ready` reports them under `checks.caLifecycle` without becoming not ready. The
  windows are under Settings, Certificates, CA Lifecycle Notices, and are the same on a new install
  and an upgraded one. A third setting there, the CA key usage period, is off: NIST SP 800-57
  Part 1 leaves how long a CA key may sign to your policy, so set the number of days your policy
  names if you want a notice when a key passes it.
- **An expiring CA certificate no longer answers 503.** Until 0.4.5 a CA certificate within 30
  days of its end made `/health/ready` answer 503 (`checks.keystore.status` was `degraded`). It
  no longer does, and an expired one does not either: the node still serves the CRLs and OCSP
  answers that everything the CA issued depends on, and a load balancer that removed it would
  take those away. **Monitoring that relied on the 503 must read the data instead:**
  `checks.caLifecycle.status` is `attention` when a CA is within its 30-day warning, within its
  7-day alert or expired (`casNeedingAttention` counts them, and each CA's `keyAdvisories` carry
  a `severity` of `warning` or `critical`), and `checks.keystore.expiringCaCerts` and
  `expiredCaCerts` count the certificates. The expiry notification job also raises a security
  alert for each such CA on every run (`CaCertificateExpiring`, a warning from 30 days and
  critical from 7; `CaCertificateExpired`, critical), through the channels security alerts
  already use. What an expired CA certificate stops: that CA issues nothing, and what it issued
  no longer validates. What goes on: every other CA, sign-in, revocation, CRLs and OCSP for the
  expired CA too, and the renewal that mends it.
- **The signer's issuance journal.** The first start begins a journal of every certificate and
  CRL the signer signs from then on, in `signer/journal/` under the install directory
  (`/opt/modularca/signer/journal`). Nothing issued before that start is in it. The start also
  makes a key for the journal's checkpoints, in `keystores/journal.keystore`. To know before
  the upgrade:
  - **The installer makes the journal's home.** Where one process holds the keys, `install.sh`
    and the `.deb` create `/opt/modularca/signer/journal` for `modularca`, mode `0700`, in a
    `signer/` that is root's, and the packaged `modularca.service` lists it in
    `ReadWritePaths=`. **The unit in force must list `-/opt/modularca/signer/journal`**:
    without it the journal cannot be written and the instance issues nothing. A tarball install
    first made with 0.4.0 to 0.4.4 keeps the unit of that release, which does not list it, and so
    does a unit you edited: check with `systemctl cat modularca` ("The systemd unit a tarball
    upgrade keeps").
  - **On a split install the journal is in the signer's own directory**,
    `/opt/modularca/signer/journal`, which the signer makes itself. **A split install whose
    signer still reads the shared `config/` (no `/opt/modularca/signer` yet) must be moved onto
    its own directory first** ("Moving an existing split install onto the signer's directory"): its signer cannot create
    `signer/journal`, and refuses to issue until it can. Alternatively name another home with
    `Signer.Journal.Directory`, created for `modularca-signer` and listed in the signer unit's
    `ReadWritePaths=` with a drop-in.
  - **It needs disk space, and a full volume stops issuance.** Give the home a volume of its
    own when you can ("The signer's issuance journal"); it may be mounted on the directory.
  - **On a split install, upgrade the signer first**, as for any release that adds to its
    contract. A signer that cannot create its journal starts, and refuses to issue until it
    can.
  - **In a pod or under compose, add the journal's volume**, mounted on
    `/opt/modularca/signer/journal` in the container that holds the keys: the shipped
    `modularca-pod.yaml` names the claim `modularca-journal`, and `compose.yaml` the volume
    `journal`, which Compose creates as `modularca_journal`. Without it the journal is lost with the
    container.
  - **After a restore or a roll-back, revocations come back by themselves.** The node makes
    again the revocations the journal holds and the database has lost, and says so in a notice
    ("After a database went back: the merge"). From 0.5.0 it writes back the certificates the
    journal holds and the database has lost too.
  - **A hub must speak contract `1.2` only if it wants what `1.2` adds**; a hub that states
    `1.0` or `1.1` is served as before.
  The `SignerFactQueue` migration adds one empty table, the queue of facts that wait for the
  journal.
- **Going back to 0.4.4** means restoring the backup taken before the upgrade, as for any release
  that adds a migration. 0.4.4 cannot run on a database this release has migrated. 0.4.4 does not read
  `signer/journal/`; leave it where it is.

### Upgrading to 0.4.4

0.4.4 adds four migrations. One of them drops two setting columns that nothing read, so going back
to 0.4.3 means restoring the backup: take it first.

1. **Run the upgrade check with the new build** and read its notes, not only its last line (see
   "Checking an upgrade before installing it" above). They name what on this instance the release
   changes, such as enrollment clients whose next request would be refused. `install.sh` runs the
   same check and stops on a refusal.
2. **Review who holds the Operator and Administrator roles on a CA or a space.** Those roles now
   approve and issue with the profiles of their scope, and a scoped administrator administers the
   users of its scope. Adding a member to a CA's operator group needs a second person, and an LDAP
   group mapping no longer adds members to it.
3. **The backup directory** must be reachable by the service account alone. **Split installs**
   upgrade the signer with the node; **a pod's signer** has its own configuration volume.
4. **After it starts,** check that `ModularCA.API.runtimeconfig.json` in the install directory
   names 10.0.16 and that `logs/` holds a file for today. Expect SCEP's GetCACaps to answer 400 or
   409 where SCEP is not served, CMP and EST audit rows under new names (`CR`, `KUR`,
   `SimpleReenroll`), and an account to be signed out everywhere when it logs out or removes a
   second factor. The changelog's "Upgrading from 0.4.3" lists the rest.

### Upgrading to 0.4.3

0.4.3 adds one migration, which gives every certificate its expiry warning and alert instants.
Nothing it does needs a restore to undo, but take the usual backup first.

1. **On every host, check `config/config.yaml`** for the two settings that now stop the start:
   each `Http.TrustedProxyCidrs` entry must be `address/prefix` with no bits after the prefix,
   and `Security.BehindReverseProxy: true` needs at least one entry, even when the proxy runs on
   the same host: list it as `127.0.0.1/32,::1/128` (see "Things worth knowing before the first
   production start"). These are per-host settings, so a host that refuses is fixed in that file
   and started again; the console is not needed. With `Hsm.Enabled: true`, make sure the module,
   slot and PIN work: a failing HSM now stops the start too, with status 3, which systemd does not
   retry.
2. **Execute approved ceremonies** before upgrading; approvals now lapse after 7 days, and one
   approved earlier keeps its old 24-hour expiry.
3. **Log readers:** both units now set `UMask=0077`. Give a group that reads `logs/` directly a
   drop-in with `UMask=0027`.
4. **After it starts,** expect the dashboard's Needs attention list to change (warnings now
   follow 30 % of each certificate's lifetime), one more expiry e-mail for each certificate
   already in its new window and not yet replaced, ACME clients still configured with an
   `http://` directory to be redirected to HTTPS, and timestamp tokens to name the policy
   `1.3.6.1.4.1.66874.1.5.1` instead of `1.2.3.4.1` (Settings → Certificates → Time-Stamp
   Authority sets another). The changelog's "Upgrading from 0.4.2" lists the client-visible
   changes.

### Upgrading to 0.4.2

0.4.2 is the first release after 0.4.0; the 0.4.1 work ships in it. It adds thirteen migrations to
the application database, moves the instance-wide settings and the node's secrets into the
database, and moves SSH CA keys into the signer. The last two cannot be undone except by restoring
a backup.

1. **Back up**, and dump both databases (`pg_dump -Fc`). Going back means restoring them.
2. **Run the new build's `--upgrade-check`** (above), or let `install.sh` run it. Besides the
   migrations it lists the SSH CA keys the first start will import, and refuses when the key file
   of an enabled SSH CA is missing or is not its key. Read its notes: **Request profiles** lists the
   enrollment clients of the last 90 days whose next request will be refused, and the SSH note
   lists profiles that will issue fewer permits than `ssh-keygen` added.
3. **Upgrade the signer first.** On one host `install.sh` upgrades both units and the node waits
   for the signer. On an install split across hosts, upgrade and start the signer's host before
   any node.
4. **At the control role's first start:**
   - each SSH CA key file under `config/ssh-ca-keys` is imported into `keystores/ssh-ca.keystore`,
     once the signer is unlocked, then overwritten and deleted. The console shows a notice that
     these keys were stored in plaintext; archives made before still hold them;
   - the instance-wide settings and the node's secrets move into the database, and `config.yaml`
     is rewritten with this host's settings. The old file is kept as
     `config.yaml.pre-settings-<time>.bak` with its secrets in the clear: delete it, and any
     backup archive made before the upgrade that may have left your hands is a reason to rotate
     those secrets. From now on change instance-wide settings in the console or with `--settings`.
     Webhook endpoints and their signing secrets are edited on Notifications, Delivery; an endpoint
     list typed back into `config.yaml` afterwards is not used, and each start warns that it differs.
5. **After it starts:**
   - check each enrollment client against its request profile
     (`scripts/test-enrollment-protocols.sh --enforcement`), and widen a profile where a client
     legitimately needs what it now refuses;
   - with one administrator, turn on Settings, Security, Self-approval, Allow System Super Self-Approval, or
     requests under profiles that require approval cannot be completed;
   - give SSH users the login names they use before their certificates are due again, and copy
     each SSH CA key's KRL to each SSH server, where `RevokedKeys` names it, so hosts follow
     revocation.

### Upgrading to 0.4.0

0.4.0 renames tenants to spaces in the schema, and every role reads those tables. A node, ingress
or signer still running an older build queries the old names: it fails as soon as the control role
has migrated, and while it runs it can hold the locks a migration waits for. **Stop every node and
the signer, on every host, before the control role upgrades**, and start the others only once it
has.

#### Checklist

Follow it in order, on staging first and then on production. Nothing in it changes the database
until the control role starts on 0.4.0, and even that applies nothing unless every migration
passes its dry run. `install.sh` runs the same dry run before it replaces anything
(`--upgrade-check`, above), so the SQL in step 2 is an optional preview: it needs only the build
you run now, and can be run before the tarball is even copied to the host. An install already on a
0.4.0 pre-release has passed the checks of the stages it has.

1. **Back up.** Take the usual backup (the keystores and `config/` are what you cannot recreate),
   then dump both databases. The dumps are the only way back: no 0.4.0 migration has a downgrade.

       sudo -u postgres pg_dump -Fc -d '<app database>' -f ~postgres/modularca-app-pre-0.4.0.dump
       sudo -u postgres pg_dump -Fc -d '<audit database>' -f ~postgres/modularca-audit-pre-0.4.0.dump

2. **Optionally, preview with the read-only pre-checks** in `sudo -u postgres psql -X -d '<app database>'`. Each one
   mirrors a migration precondition, named in its label, and passes when it returns no rows; check
   n passes when it prints no notice. The first line makes the session read-only. What each one
   guards is under "What changes" below. On an install already on a 0.4.0 pre-release, a check
   that names `Tenants`, `TenantHostnames` or `IsSystemTenant` fails with "does not exist" once its
   migration has run, and can be skipped.

   ```sql
   SET default_transaction_read_only = on;
   -- a. RetireTenantHostnames: tenant hostnames
   SELECT "Hostname" FROM "TenantHostnames";
   -- b. FoldSystemTenant P1: exactly one system tenant, soft-deleted ones counted, unless there are no tenants
   SELECT (SELECT count(*) FROM "Tenants" WHERE "IsSystemTenant") AS system_tenants
    WHERE (SELECT count(*) FROM "Tenants" WHERE "IsSystemTenant") > 1 OR ((SELECT count(*) FROM "Tenants" WHERE "IsSystemTenant") = 0 AND EXISTS (SELECT 1 FROM "Tenants"));
   -- d. FoldSystemTenant P3: at most one security policy row
   SELECT "Id", "UpdatedAt" FROM "SecurityPolicy" WHERE (SELECT count(*) FROM "SecurityPolicy") > 1;
   -- e. FoldSystemTenant P4: open ceremonies naming the system tenant
   SELECT "Id", "OperationType", "Status" FROM "KeyCeremonies"
    WHERE "Status" IN ('Pending', 'Approved') AND ("TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant")
       OR strpos(lower("ParametersJson"), (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant")::text) > 0);
   -- f. FoldSystemTenant P5: capability grants and role assignments held directly across the whole system tenant
   SELECT 'grant' AS kind, "Id" FROM "UserCapabilityGrants"
    WHERE "TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND "CertificateAuthorityId" IS NULL
   UNION ALL SELECT 'role assignment', "Id" FROM "RoleAssignments"
    WHERE "GroupId" IS NULL AND "TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND "CertificateAuthorityId" IS NULL;
   -- g. FoldSystemTenant P6: service identities scoped to the whole system tenant
   SELECT "Username" FROM "Users"
    WHERE "ServiceScopeTenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND "ServiceScopeCaId" IS NULL;
   -- h. FoldSystemTenant P7: members and badge sources of the system tenant's tenant-wide groups
   SELECT g."Name", count(DISTINCT m."UserId") AS members, count(DISTINCT s."Id") AS badge_sources
     FROM "CaGroups" g LEFT JOIN "CaGroupMembers" m ON m."GroupId" = g."Id"
     LEFT JOIN "AccessBadgeSources" s ON s."SourceId" = g."Id"
    WHERE g."TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND NOT g."IsSystemGroup" AND g."CertificateAuthorityId" IS NULL
    GROUP BY g."Id", g."Name" HAVING count(m."Id") + count(s."Id") > 0;
   -- i. FoldSystemTenant P8: groups whose tenant does not exist, or whose tenant differs from their CA's, next to the system tenant
   SELECT g."Name" FROM "CaGroups" g LEFT JOIN "CertificateAuthorities" ca ON ca."Id" = g."CertificateAuthorityId"
    WHERE NOT EXISTS (SELECT 1 FROM "Tenants" t WHERE t."Id" = g."TenantId")
       OR (g."TenantId" <> ca."TenantId" AND (g."TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") OR ca."TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant")));
   -- j. FoldSystemTenant P9: certificate profiles on the system tenant bound to no CA
   SELECT "Name" FROM "CertProfiles"
    WHERE "TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND "CertificateAuthorityId" IS NULL AND NOT "IsCaProfile";
   -- k. InstanceUniqueCaNames P1, P2, P3: CA labels shared exactly or up to case, or names shared, deleted CAs included
   SELECT 'label' AS clash, ca."Label"::text AS value, string_agg(ca."Name"::text, ', ') AS cas
     FROM "CertificateAuthorities" ca WHERE ca."Label" IS NOT NULL GROUP BY ca."Label"::text HAVING count(*) > 1
   UNION ALL SELECT 'label, any case', lower(ca."Label"), string_agg(ca."Label"::text || ' (' || ca."Name"::text || ')', ', ')
     FROM "CertificateAuthorities" ca WHERE ca."Label" IS NOT NULL GROUP BY lower(ca."Label") HAVING count(*) > 1
   UNION ALL SELECT 'name', min(ca."Name"::text), string_agg(coalesce(ca."Label"::text, '-'), ', ')
     FROM "CertificateAuthorities" ca WHERE ca."Name" IS NOT NULL GROUP BY ca."Name" HAVING count(*) > 1;
   -- l. InstanceUniqueCaNames P4: protocol configurations signing with another CA's profile
   SELECT ca."Label", pc."Protocol", sp."Name" FROM "CaProtocolConfigs" pc
     JOIN "CertificateAuthorities" ca ON ca."Id" = pc."CaId" JOIN "SigningProfiles" sp ON sp."Id" = pc."SigningProfileId"
    WHERE pc."IsEnabled" AND NOT ca."IsDeleted" AND NOT ca."IsSshCa"
      AND (sp."IssuerId" IS NULL OR sp."IssuerId" <> ca."CertificateId");
   -- m. InstanceUniqueCaNames P5: certificate templates signing with another CA's profile
   SELECT ct."Name", ca."Label", sp."Name" FROM "CertificateTemplates" ct
     JOIN "CertificateAuthorities" ca ON ca."Id" = ct."CaId" JOIN "SigningProfiles" sp ON sp."Id" = ct."SigningProfileId"
    WHERE ct."IsEnabled" AND NOT ca."IsDeleted" AND NOT ca."IsSshCa"
      AND (sp."IssuerId" IS NULL OR sp."IssuerId" <> ca."CertificateId");
   -- n. RenameTenantToSpace P1: ceremonies whose stored parameters name a tenant but are not a JSON object
   --    with one tenant key each; a NOTICE lists them, and nothing prints when there are none
   DO $$
   DECLARE
       r record;
       t text;
       n text;
       j jsonb;
       bad text := '';
   BEGIN
       FOR r IN SELECT k."Id", k."Status", k."ParametersJson" FROM "KeyCeremonies" k
                WHERE strpos(lower(k."ParametersJson"), 'tenantid') > 0 ORDER BY k."Id"
       LOOP
           t := r."ParametersJson";
           LOOP
               n := regexp_replace(t, '(^|[^\\])((\\\\)*)\\u0000', '\1\2\\ufffd', 'g');
               EXIT WHEN n = t;
               t := n;
           END LOOP;
           BEGIN
               j := t::jsonb;
           EXCEPTION WHEN data_exception THEN
               j := NULL;
           END;
           IF j IS NULL OR jsonb_typeof(j) <> 'object'
              OR (SELECT count(*) FROM jsonb_object_keys(j) jk WHERE lower(jk) IN ('tenantid', 'spaceid')) > 1
              OR (SELECT count(*) FROM jsonb_object_keys(j) jk WHERE lower(jk) IN ('mintedtiertenantid', 'mintedtierspaceid')) > 1 THEN
               bad := bad || CASE WHEN bad = '' THEN '' ELSE ', ' END || r."Id"::text || ' (' || r."Status" || ')';
           END IF;
       END LOOP;
       IF bad <> '' THEN
           RAISE NOTICE 'Ceremonies whose parameters 0.4.0 cannot rename: %', bad;
       END IF;
   END $$;
   -- o. RenameTenantToSpace P2: org-<slug>-* groups whose space-<slug>-* name is taken or too long; the
   --    system tenant is left out, and so are its tenant-wide groups, which FoldSystemTenant deletes first
   SELECT r."Name", r.new_name FROM (
     SELECT g."Id", g."Name", 'space-' || s."Slug"::text || '-' || x.suffix AS new_name,
            regexp_replace(g."DisplayName", '^(Org|Organisation|Organization) ', 'Space ') AS new_display
       FROM "CaGroups" g
       JOIN "Tenants" s ON s."Id" = g."TenantId" AND NOT s."IsSystemTenant"
       CROSS JOIN (VALUES ('admin'), ('operator'), ('auditor'), ('user')) AS x(suffix)
      WHERE g."CertificateAuthorityId" IS NULL
        AND lower(g."Name"::text) = lower('org-' || s."Slug"::text || '-' || x.suffix)) r
    WHERE length(r.new_name) > 200 OR length(r.new_display) > 300
       OR EXISTS (SELECT 1 FROM "CaGroups" o WHERE lower(o."Name"::text) = lower(r.new_name)
          AND o."Id" NOT IN (SELECT g."Id" FROM "CaGroups" g WHERE g."TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant") AND NOT g."IsSystemGroup" AND g."CertificateAuthorityId" IS NULL));
   ```

   Then, on every host, look for the configuration keys 0.4.0 renames or retires:

       sudo grep -nE '^\s*(TenantId|AllowMultipleOrganizations)\s*:' /opt/modularca/config/config.yaml
       sudo grep -n 'org-' /opt/modularca/config/config.yaml

   Leave a `TenantId` under `IntegrationApi` or `CertManager` that names an organization tenant
   as it is until after the upgrade: the build you run now ignores `SpaceId`, so renaming it first
   would leave that API key unscoped. 0.4.0 reads it as `SpaceId`, and the organization keeps its
   id as a space.

   A `TenantId` that names the **system tenant** is different. 0.4.0 folds the system tenant into
   the instance and deletes it, so its id names nothing and the key would reach no CA: every
   request it makes would fail, with no error at start. `--upgrade-check` refuses while one is
   configured, naming the key. The system tenant's id is what this prints (in the same psql
   session):

   ```sql
   SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant";
   ```

   For such a key, replace `TenantId: <id>` with `SpaceId: instance` in step 3, once the units are
   stopped. From 0.4.0, `SpaceId` takes a space's id (that space's CAs), `instance` (the instance's
   CAs, which the system tenant's CAs become) or nothing (every space and the instance); any other
   value reaches no CA. Do not set both keys: differing values stop the service. Do not make the
   change earlier: the build you run now ignores `SpaceId`, so while it runs that key is unscoped.
   If the upgrade is refused and the previous build is started again, the key stays unscoped until
   the upgrade succeeds; set that section's `Enabled: false` meanwhile if that matters.

   Note the `org-<slug>-*` names in `LdapAuth.GroupToRoleMappings` for step 7. A mapping to an
   `org-system-*` group must be removed or repointed before upgrading (see "The `org-system-*`
   groups are empty" under "What changes").

3. **Stop every unit, on every host**: control, enrollment and validation, ingress, and the signer.

       sudo systemctl stop modularca modularca-signer
       systemctl is-active modularca modularca-signer     # both inactive

   Then, on each host whose `config.yaml` scopes an integration key to the system tenant, replace
   that `TenantId` with `SpaceId: instance` (step 2).

4. **Install on the control host and start the control role alone.** `install.sh` first runs the
   new build's `--upgrade-check`, which dry-runs all four migrations; if any refuse, it lists every
   precondition that refuses and what each found, changes nothing and exits 3. Fix the data with
   the build you run now and run `install.sh` again; if the report says checks could not run, the
   next run may find more. `install.sh` starts nothing when nothing was running; the
   `.deb` upgrade from 0.3.x starts `modularca` itself (see below), which on the control host is
   this step.

       sudo systemctl start modularca
       journalctl -u modularca -n 200 --no-pager

   The journal reports the dry run, then names each migration applied: `RetireTenantHostnames`,
   `FoldSystemTenant`, `InstanceUniqueCaNames` and `RenameTenantToSpace` on a 0.3.x database. A
   refusal stops the service with status 3, and the journal lists every refusal, each with the
   migration, the precondition and what it found. Nothing is applied to either database: the dry run catches a refusal in any of the four
   before the first is applied. Fix it and start again, or run the previous release.
   An install made by the wizard or `--bootstrap` before 0.4.0 is refused for ownership first;
   repair it as below. Expect warnings for a legacy `TenantId` key, a retired
   `AllowMultipleOrganizations` and each LDAP mapping to an `org-*` group.

5. **Start the other units** once the control role is up: the signer, then each enrollment,
   validation and ingress host, upgraded the same way.

       sudo systemctl start modularca-signer

6. **Verify.** `/health/ready` on every process reports ready. As a system admin, check the audit
   chains:

       curl -s -H "Authorization: Bearer <access token>" https://<host>/api/v1/admin/audit/verify/chains

   The instance chain reports `Integrity` `Valid` (or `PartiallyVerifiable` for records written
   before the hash was versioned) and `BreakCount` 0. Each retired chain reports `Sealed` true and
   `TailState` `Sealed`; nothing else is acceptable. Audit retention never deletes a seal, and it
   carries each succession record forward before pruning the instance chain, so `TailMissing` or
   `TailAltered` means the retired chain was tampered with: stop and investigate before going on.
   `Unsealed` means the control role has not sealed the retired chains yet; check its start log.
   Under Spaces, each space is listed, and its groups are named `space-<slug>-*`.

7. **Tidy the configuration**, on every host, then restart that host's units. Rename
   `IntegrationApi.TenantId` and `CertManager.TenantId` to `SpaceId`, delete
   `Features.AllowMultipleOrganizations` and `Ingress.RouteRefreshSeconds`, and change each
   mapping to an organization's `org-<slug>-*` group to its `space-<slug>-*` name. There is no
   `space-system-*` group, and the slug `system` is reserved, so no space can have one: a mapping
   to an `org-system-*` group was removed or repointed before the upgrade (step 2), and one still
   there maps to nothing. On the control host, saving the
   settings in the console writes `SpaceId` and drops the retired key, and a super's save of the
   LDAP settings rewrites the group mappings. The warnings stop once nothing is left. Then delete
   `config/tenant-tls/`.

#### What changes

- **Installs built by `modularca-migrate`**, which is every install that came from MariaDB 0.3.0,
  and production and staging: nothing to do. The runtime roles already own their schemas, and the
  service confirms it on every start.
- **PostgreSQL installs made by the setup wizard or `--bootstrap` before 0.4.0.** The superuser owns
  their tables, and the service refuses to start (status 3) until ownership is repaired once. The
  `.deb` does the repair itself when PostgreSQL is local: see `README-PACKAGING.md`. For a tarball
  install, or a database on another host, run the commands the refusal prints on the database host,
  with both units stopped. They are also in `docs/architecture/postgresql-migration.md`:

      sudo systemctl stop modularca modularca-signer
      sudo -u postgres psql -X -d '<app database>' -v kind=app -v target='<app role>' -f /usr/share/modularca/sql/adopt-ownership.sql
      sudo -u postgres psql -X -d '<audit database>' -v kind=audit -v target='<audit role>' -f /usr/share/modularca/sql/adopt-ownership.sql
      sudo systemctl start modularca

  Run the file from `/usr/share/modularca/sql`, or from the tarball's `share/sql` on a host
  without the install. Never run it from a copy under `/opt/modularca`, which the service account
  can rewrite.
- **Program files are root's.** Before 0.4.0 the installer and `postinst` gave all of
  `/opt/modularca` to `modularca`; from 0.4.0 they give the program files to root and leave the
  service account only `config/`, `keystores/`, `logs/` and `backups/` (see "Permissions are set by
  the installer"). The packaged unit's `ReadWritePaths=` is narrowed to those four. A tarball
  install keeps an `/etc/systemd/system/modularca.service` that differs from the packaged one, so it
  keeps `ReadWritePaths=/opt/modularca`, which still works; replace it with the packaged copy to
  narrow it. A configured path outside the four needs a drop-in, as described there.
- **The `.deb` upgrade from 0.3.x, once.** The 0.3.x package's `prerm` stops `modularca` and records
  nothing, and dpkg runs it before any script of the new package, so not even the new `preinst`
  can see whether the node was running. On this one upgrade `postinst` therefore starts `modularca`
  whenever it is enabled, even if an operator had stopped it, and restarts `modularca-signer` only
  if it was running. If the node was stopped on purpose, stop it again afterwards
  (`sudo systemctl stop modularca`), or `systemctl disable modularca` before upgrading. From 0.4.0
  on, `prerm` records which units were running and the upgrade starts exactly those.
- **The `.deb` has no installer-side upgrade check.** Its `preinst` runs before the new binary is
  unpacked, and by `postinst` dpkg has already replaced the old one, so a refusal there could not
  keep the installed build. The `.deb` relies on the service's own dry run when it starts, which
  applies nothing on a refusal. `postinst` does not run `--upgrade-check` either: it would hold the
  migrations' locks for a second full rehearsal inside dpkg, moments before the service's own,
  and could change nothing. To check before installing, unpack the package and run the check from
  the unpacked copy. **Stop the `modularca` units first, on this host and on every other host that
  shares the database** (step 3): the dry run takes `ACCESS EXCLUSIVE` locks on tables every unit
  uses, and holds them until it rolls back, so running units stall behind it, or hold locks it
  then waits on. `install.sh` stops its own host's units before its check for the same reason;
  the other hosts are yours to stop.

      sudo systemctl stop modularca modularca-signer      # here and on every host sharing the database
      d=$(sudo mktemp -d /opt/.modularca-deb-check.XXXXXX) && sudo dpkg-deb -x modularca_<version>_amd64.deb "$d"
      sudo chmod -R go+rX "$d" && sudo chmod 0755 "$d/opt/modularca/ModularCA.API"
      sudo -u modularca "$d/opt/modularca/ModularCA.API" --upgrade-check --config-dir /opt/modularca/config
      sudo rm -rf "$d"

  If the check passes, install the package. It starts only the units it found running (on the
  upgrade from 0.3.x, `modularca` whenever it is enabled, above), and you stopped them for the
  check, so afterwards start each unit you stopped by hand that is not running, here and on every
  other host, the node before the signer:

      sudo systemctl start modularca
      sudo systemctl start modularca-signer      # where this host runs it

  If it refuses, start the units again on the installed build, fix what it names, and check again.
- **Tenant hostnames are gone.** 0.4.0 serves only the instance's own names, under its web TLS
  certificate. Its first migration, `RetireTenantHostnames`, drops the `TenantHostnames` table and
  refuses (status 3, nothing applied) while the table has any row (check a); the journal says how
  many. Before upgrading, delete every name under Tenants, Hostnames with the build you run now, or
  serve those names through the instance's public domain or a reverse proxy in front of it. The
  `Ingress.Routes` in `config.yaml` are unaffected; `Ingress.RouteRefreshSeconds` is no longer
  read and can be removed.

  The certificates those names were served under stay on disk, one PKCS#12 file per name under
  `config/tenant-tls/` in the install directory (`/opt/modularca/config/tenant-tls/*.pfx`),
  protected by `Https.CertificatePassword`. Nothing reads them any more, and neither the upgrade
  nor the package removes them. Once the upgrade has succeeded they can be deleted:

      sudo rm -r /opt/modularca/config/tenant-tls

- **The system tenant is folded into the instance.** The `FoldSystemTenant` migration moves the
  system signing CA, SSH CAs, the system groups and those CAs' groups to the instance (no space),
  copies the system tenant's CA policy to the security policy as it is, and deletes the tenant and
  its four tenant-wide `org-system-*` groups. Every organization tenant becomes a space, however
  many there are, with its CAs, groups, profiles and policy as they were. It changes nothing and
  stops the service (status 3, the journal names the precondition and what it found) unless all of
  these hold (checks b and d to j; there is no check c):
  - **No open ceremony names the system tenant.** Execute or cancel every Pending or Approved
    ceremony on a system CA (the system signing CA, an SSH CA) or on the System tenant's policy,
    and every controlled-user ceremony on those. The migration never rewrites a ceremony.

    0.3.x cancels only a Pending ceremony, and only for its initiator. An **Approved** ceremony
    that can no longer be executed (its target is gone, or executing it fails) therefore keeps
    check e refusing, with no way out in the console. Find those with this read-only query, in a
    `psql` session on the application database (`SET default_transaction_read_only = on;` first,
    as in step 2):

    ```sql
    SELECT "Id", "OperationType", "TargetEntityId", "InitiatedByUsername", "CreatedAt", "CurrentApprovals"
      FROM "KeyCeremonies"
     WHERE "Status" = 'Approved' AND ("TenantId" = (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant")
        OR strpos(lower("ParametersJson"), (SELECT "Id" FROM "Tenants" WHERE "IsSystemTenant")::text) > 0);
    ```

    Try to execute each one first. For one that cannot be executed, and only then, mark it
    Cancelled by hand. **Take the dumps of step 1 first**, stop every unit (step 3), and change
    one ceremony at a time, by id, in a session that is not read-only:

    ```sql
    BEGIN;
    UPDATE "KeyCeremonies" SET "Status" = 'Cancelled' WHERE "Id" = '<ceremony id>' AND "Status" = 'Approved';
    -- expect UPDATE 1; anything else: ROLLBACK;
    COMMIT;
    ```

    `Cancelled` is the status 0.3.x gives a cancelled ceremony, and nothing else changes. Unlike a
    cancel in the console, this writes no `KeyCeremonyCancelled` audit record: note who did it,
    when and why in your change record.
  - **The `org-system-*` groups are empty.** Move each member of `org-system-admin`,
    `org-system-operator`, `org-system-auditor` and `org-system-user` to the system group that
    fits (`system-admin`, `system-operator`, `system-auditor`) or to a CA's group, and edit any
    access badge that names one of them. Their grants and roles are deleted with them.

    With LDAP login on, check `LdapAuth.GroupToRoleMappings` first (step 2's `grep -n 'org-'`). A
    0.3.x mapping from a directory group to an `org-system-*` group adds its members back at their
    next login, so check h keeps refusing however often the group is emptied. Remove each such
    mapping, or point it at the `system-*` group or CA group the members were moved to, in
    `config.yaml` on every host or in the console's LDAP settings, and only then empty the
    groups. If the `org-system-*` mappings are the only ones, repoint them rather than remove
    them: with no mapping left, 0.3.x matches directory group names to ModularCA group names
    directly, which changes who gets which group at the next login. There is no `space-system-*` group to rename such a mapping to after the upgrade.
  - **Nothing on the system tenant would become instance-wide.** Remove capability grants and
    role assignments given to users directly across the whole System tenant (grants on one of
    its CAs are fine), service identities scoped to the whole System tenant (scope them to a CA),
    and certificate profiles on the System tenant that are bound to no CA.
  - **One security policy row.**
  - **Every group is in an existing tenant, and a CA's group is in its CA's tenant**, wherever the
    system tenant is involved. Correct each group listed.

  After the upgrade, the instance's policy (the Instance card of Spaces Policy) governs
  the instance CAs only and each space keeps its own; nothing is merged. Pre-releases of 0.4.0
  also refused an instance with more than one organization tenant. That refusal was dropped: with
  independent scopes and several spaces per instance it guarded nothing, and staging had two
  organizations. At its first start
  the control role seals each per-tenant audit chain and anchors its final hash in the instance
  chain, where every new record now goes; `GET /api/v1/admin/audit/verify/chains` reports them.
  Bookmarks with `?tenant=system` no longer resolve. There is no downgrade: to go back, restore the
  dumps taken before the upgrade.
- **CA labels and names are unique across the instance.** A label is the path of a CA's CRL,
  OCSP, AIA and enrollment URLs. The `InstanceUniqueCaNames` migration refuses (status 3, nothing
  applied) while two CAs, counting soft-deleted ones, share a label, have labels that differ only in
  case, or share a name (check k); the journal lists each, with its space or "instance" and
  whether it is deleted.

  Rename all but one of each under Certificate Authorities (edit the CA's label or name), or with
  `PUT /api/v1/admin/authorities/{id}`. Prefer the SSH CA, or a CA that has issued nothing:
  renaming the label of an X.509 CA changes its CRL, OCSP and AIA URLs, and certificates it already
  issued keep pointing at the old ones. A name is a display name; renaming it changes no
  certificate. A soft-deleted CA still holds its label and name; rename it with SQL
  (`UPDATE "CertificateAuthorities" SET "Label" = '<label>-old', "Name" = '<name> (old)' WHERE "Id" = '<id>';`,
  with the service stopped and a dump taken) only when nothing it issued is still in use.
  The same migration drops the space-level quota columns (maximum CAs, certificates and users)
  whatever they hold; per-CA quotas are unchanged.
- **A protocol must sign with its own CA's signing profile.** 0.3.x let a CA's EST, CMP, SCEP,
  ACME, XCEP or MSAE configuration name any signing profile. From 0.4.0 a configuration whose
  signing profile issues from no CA, from another CA, or from a superseded certificate of the
  same CA makes every request to that CA's endpoints fail, so `InstanceUniqueCaNames` refuses
  (status 3, nothing applied) while any enabled configuration of a live X.509 CA is like that
  (check l); the journal lists each CA label, protocol and profile. For each, open Protocol Config
  for that CA in the 0.3.x console and choose that CA's own signing profile, or disable the
  protocol, then upgrade. The same holds for the certificate templates MSAE enrolls against
  (check m): fix each under Certificate Templates (`/admin/templates`), or disable the template.
- **Tenants are now spaces, and each space's groups are renamed.** The `RenameTenantToSpace`
  migration renames the `Tenants` table to `Spaces` and every `TenantId` column to `SpaceId` in
  place; no data is copied. In the same step it renames each space's space-wide groups
  `org-<slug>-admin`, `-operator`, `-auditor` and `-user` to `space-<slug>-*`, the names new
  spaces get, and a display name starting `Org` or `Organisation` to start `Space`. Members,
  grants, roles and badges follow, because they refer to groups by id. It refuses (status 3,
  nothing applied) when a `space-<slug>-*` name is already taken by another group, or would be too
  long (check o); rename that group first. Scripts that call the API or query the database by an `org-*` group
  name must use the new name, and scripts that call the admin API must use the space paths and
  members (see the changelog). The same migration renames the scope keys in stored ceremony
  parameters, so open ceremonies carry over, and refuses parameters it cannot read as one JSON
  object (check n). Every process reads the new names, which is why every unit is stopped before control
  upgrades.

  `LdapAuth.GroupToRoleMappings` in config.yaml names groups, and the migration cannot edit it.
  Until it is updated, a mapping to an `org-<slug>-*` group that no longer exists, whose
  `space-<slug>-*` group does, is read as the new name, at every sync and when the mappings are
  validated, with a warning in the journal naming both. Change the mapping to the new name, in
  config.yaml or in the console's LDAP settings, to silence it. Only that pattern is translated;
  no other group name is guessed.
- **Configuration keys say space.** `IntegrationApi.TenantId` and `CertManager.TenantId` are
  `IntegrationApi.SpaceId` and `CertManager.SpaceId`. The old key is read as the new one, with a
  warning naming the file, so an integration API key scoped to an organization keeps its scope:
  the organization is a space with the same id. A key scoped to the system tenant does not, since
  that tenant is deleted: set it to `instance`, which scopes the key to the instance's CAs, where
  the system tenant's CAs go (step 2). `--upgrade-check`, and so `install.sh`, refuses while one is
  configured, naming the key; the `.deb` has no such check, so run it by hand (above). `SpaceId`
  takes a space's id, `instance`, or nothing for every space and the instance; any other value
  reaches no CA. Each 0.4.0 process that serves the integration endpoints warns at every start,
  naming the key, when a configured `SpaceId` names no existing space or is not a value it reads.
  When both keys are set and differ, the process refuses to start (status 3) and names the file
  and both keys; keep the one with the intended value. `Features.AllowMultipleOrganizations` is retired and ignored, with a
  warning while it is present: creating a space always succeeds. (0.4.0 to 0.4.4 recommended a
  license from the fifth space; from 0.4.5 spaces are not counted, limited or licensed.)

The audit role owns the audit tables on every install. The audit trail is tamper-evident through its
hash chain, not tamper-proof: see "The audit trail is tamper-evident, not tamper-proof" in
`docs/architecture/postgresql-migration.md`.

## Backup and recovery

This is the whole procedure for losing the CA host and getting the CA back. It is exercised by a
test that runs the real program: it installs an instance, backs it up, destroys the host and
both databases, restores onto a second host and checks the result
(`tests/ModularCA.Tests/DisasterRecovery`).

### What to keep off the host

Three things, and a restore needs all three. Losing any one of them loses the CA.

| What | Where it is | When it changes |
|---|---|---|
| A backup archive, `modularca-backup-<timestamp>.enc` | `backups/` | Every backup |
| The backup key, `backup.key` (or the backup password you set) | `config/` | Never, unless you reset the instance or change the password |
| The keystore passphrases, `keystore.yaml` | `config/`; with the signer apart, the signer's directory (`signer/`, or the pod's `modularca-signer-config` volume) | Never |

Copy the key and the passphrases off the host once, when you install, and keep them apart from
the archives: an archive with its key and the passphrases is the CA. The same holds for the live
host: each keystore's main passphrase is kept in the database, wrapped under the secondary
passphrase in `keystore.yaml`, so whoever can read the database, `keystore.yaml` and the keystore
files can open the keystores; the two passphrases are not two independent secrets. Protect `keystore.yaml` (on a split install, the signer's directory) as you would
the keys themselves. Copy each new archive off
the host as it is made. Nothing does this for you; `backups/` is on the same disk as everything
else. The console's Backup & Restore page can download an encrypted archive (with step-up MFA) as one way
to do it.

An archive holds both databases, the keystores, `config/` and the secrets that protect stored
data. It does not hold its own key, the keystore passphrases, the database credentials
(`db.yaml`) or the web certificate's key (`api-tls.pfx`).

### Taking backups

The node takes one every day at 02:00 UTC and keeps the last ten (`Backup.Schedule`,
`Backup.RetentionCount`), never deleting one younger than `Backup.MinimumRetentionDays` (3). The
console's Backup & Restore page takes one on demand and prunes by the same rule; a backup a hub asks for
over its local connection does not prune, and the hub's `backup.prune` request does, by the same
rule again. From the command line:

    sudo -u modularca /opt/modularca/ModularCA.API --backup

`pg_dump` and `pg_restore` must be on the PATH of the account that runs ModularCA, at the
server's major version. A newer `pg_dump` writes archives an older `pg_restore` cannot read,
and a `pg_restore` of 17 or later cannot restore into a server older than 17 (it sets
`transaction_timeout`, which the server refuses). On Debian and Ubuntu with PGDG packages,
`postgresql-client-<major>` installs the tools under `/usr/lib/postgresql/<major>/bin`; put that
directory first on the service account's PATH if a newer client is also installed. A backup
that cannot dump a database stops and writes no
archive; the scheduled job raises a `BackupFailed` alert. One `pg_dump` or `pg_restore` run may
take up to `Backup.DatabaseTimeoutMinutes` (60).

### What a restore brings back, and what it does not

A restored CA is the CA as it was when the archive was taken.

- **Certificates issued after the backup are unknown to it.** They still chain to the CA, but
  they are not in its records: they cannot be renewed from the console, they are not on its CRL,
  and its OCSP responder answers "revoked" for them, because it answers that for any serial it
  never issued. A client that checks only the CRL goes on accepting them. Reissue them, and
  revoke the old ones: see "Revoking a certificate the CA does not hold" below.
- **Revocations made after the backup are forgotten.** Those certificates are valid again as far
  as the CA knows. Revoke them again; the old host's last CRL, if you still have it, lists them.
  A kept audit database lists them too (`CertificateRevoked`). On a host that kept its journal
  ("The signer's issuance journal") the signer refuses the next CRL until they are revoked
  again, and names them.
- **The first start publishes a new CRL**, numbered above every CRL the old host published, so a
  client that has seen a later CRL does not treat the new one as a rollback.
- **The web certificate is new.** Its key is in no archive, so the node issues itself a
  replacement at its first start, with the same names. Clients that trust the root are
  unaffected; anything that pinned the old certificate is not. If the old host's disk may be in
  someone else's hands, revoke the old web certificate from the console.
- **Users, passwords, authenticator secrets and passkeys come back as they were.** Passkeys keep
  working only under the same public name.
- **Accounts, API keys and mTLS sign-in credentials disabled after the backup come back
  enabled.** The restore does not replay those changes; it says so as it ends. Disable them again
  once the node serves; a kept audit database lists them.
- **Every session ends.** As its last database step the restore rotates every account's security
  stamp and revokes every refresh token, so a session ended or a token revoked after the backup
  does not work again. Everyone signs in again. After a restore from the console, an access token
  the running node checked in the last 30 seconds may work until its cached stamp expires.

How much you lose is set by how often you back up and how quickly the archive leaves the host.

**While the CA is down** nothing is issued or revoked and OCSP does not answer. Each CRL is valid
until its schedule's next run plus the schedule's overlap (CA Distribution, the CRL schedule,
Overlap); an overlap under 10 minutes counts as 10 minutes, and the longest is 30 days. After that,
clients that insist on a current CRL fail until the CA is back. With the defaults:

| CA | Schedule | Overlap | The last CRL stays valid for |
|---|---|---|---|
| Made by setup (the root, the Issuing CA) | every 30 minutes | 1 hour | 1 to 1.5 hours after the CA stops, depending on when the last run was |
| Created later | every 6 hours | 1 hour | 1 to 7 hours |

A longer overlap buys a longer outage without slowing revocation for clients that fetch each new
CRL: they get a new one at every run as before. A client that caches a CRL until its
`nextUpdate` learns of a revocation that much later.

### Restoring onto the same host

`--restore` puts back the application database, the keystores and `config/` from an archive;
the console's Backup & Restore page does the same for an archive in `backups/`, including one uploaded from
the page, which keeps it as `modularca-upload-<stem>.enc` (at most 2 GiB; retention never deletes
it). A restore from the console pauses its own node; stop any other node first. From the command
line, with the service stopped:

    sudo systemctl stop modularca
    sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/<archive>.enc
    sudo systemctl start modularca

**The audit database is kept.** Audit history survives a restore as it survives a reset: the
live audit database is left as it is, and the restore is recorded in it. To replace it with the
archive's audit trail instead, add `--restore-audit` (on the Backup & Restore page, tick *Also replace the
audit history with the backup's*). Every audit record made since the backup was taken is then
lost, so do that only when this host's own audit history is empty or gone.

**What a restore destroys.** It replaces, with the archive's: the application database (and the
audit database with `--restore-audit`), the keystore files and the files under `config/` the
archive holds. It never touches `db.yaml`, `keystore.yaml`, the backup key files or
`api-tls.pfx`. A CA, key generation or SSH CA key made after the archive was taken is no longer
named by the restored database: the restore **sets it aside**. Before it asks anything it prints
what it replaces and lists every key it would set aside; `--unattended` refuses, with nothing
changed, unless `--accept-keys-set-aside` is given.

**Nothing is lost while the snapshot is kept.** Before the first change the restore writes
`backups/pre-restore-<timestamp>.enc`, owner-only and flushed to the disk. It is an archive in
the backup format, encrypted under this host's backup key (or, on a host without one, the key
that opened the archive), and holds the databases the restore replaces, the keystore files and
`config/` without the files no backup carries (it names them). If it cannot be written, the
restore is refused. The replaced keystore files also stay beside the restored ones as
`keystores/<name>.bak.<timestamp>`; a key in an HSM stays in the HSM.

**To go back**, restore the snapshot, with the service stopped:

    sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/pre-restore-<timestamp>.enc

A snapshot is as large as a backup and holds what a backup holds. Keep it until the restored node
has run long enough to trust, then delete it, and the `keystores/*.bak.*` files the restore left,
as you would an old archive. `--snapshot-without-database` (command line only) leaves the
databases out when there is no room for them; the snapshot then cannot be restored, and the
restore's last line says so.

It asks you to type `RESTORE`; `--unattended` restores without asking ("Restoring with nobody at
the instance", below). It restores only an encrypted archive: a plain ZIP is refused unless the
command line gives `--allow-unencrypted-archive`, which the console cannot.

The last line it prints says how it ended, and the exit status says the same: `RESTORE: DONE`
(0), `RESTORE: REFUSED ... Nothing was changed.` (3), `RESTORE: UNREACHABLE` (75, a database did
not answer and nothing was changed), `RESTORE: FAILED AFTER CHANGES` (4, the line names the
snapshot to go back with) or `RESTORE: APPLIED, MARKER NOT QUEUED` (6, below). Before 0.4.5 every
failure exited 1, and a restore that could not raise the CRL numbers exited 2; a script that
tested for those must test for the new ones.

**Status 6.** Everything was restored, but the restore marker for the signer's journal could not
be queued. Without it the signer waits ten minutes at the node's first start on a system key it
cannot explain, then records the change unexplained. Before starting the node, run the command
the line gives, with the same key options:

    sudo -u modularca /opt/modularca/ModularCA.API --queue-restore-marker <archive>

It exits 0 when the marker is queued, 3 when it is refused (a node is running, or a marker is
queued already) and 75 when the database does not answer.

A database that cannot be restored stops the restore before a keystore or a config file is
replaced. Each database is restored in one transaction, so one that fails is left as it was.

**A restore is not reported as a rollback.** The restore raises the CRL numbers and records
itself, and it stores this machine's incarnation in the restored database, so the next start
does not raise the notice described under "Snapshots, rollbacks and copies of the machine". It
tries that store four times over seven seconds. If it still cannot, the restore is done all the
same and says so in its last line, `RESTORE: DONE (the audit database was kept; the incarnation
was not stored, so the next start shows a roll-back notice)`: start the node and acknowledge the
notice.

#### A restore and a running node keep each other out

Stopping the service first is no longer only an instruction. From 0.4.5:

- **A restore is refused while a node is serving from the database.** `--restore` exits **3**
  before it asks or changes anything, and its last line says why: `RESTORE: REFUSED (a node is
  serving from this application database, or another restore is running on it: stop the node,
  every process of it on every host, or wait for the other restore, then restore again). Nothing
  was changed.` On a split install a running signer service refuses it the same way (`the signer
  service is running on this application database: stop the signer, then restore again`). Two
  restores at once: the second is refused.
- **A node does not start while a restore is running.** It logs once that it is waiting for a
  restore, waits up to `Schema.RestoreWaitSeconds` (60 s by default, in `config.yaml`; `0` does
  not wait; it is read from `config.yaml` only, not from the environment, and a restore puts
  `config.yaml` back from the archive, so a value changed by hand does not outlive one), and starts when the restore has finished. If the restore is still running it exits
  with status **75**, the status that already means "try again", so `Restart=always` brings
  it back and it starts once the restore is done. A signer-only process (`--role signer`) does
  the same.
- **The console's restore** runs inside the node and is not stopped by that node. It is refused,
  with the same reason, while *another* node serves from the same database: stop the other
  nodes first. While it runs, no other node starts, and that node answers nothing but its health
  and the console's files (503, OCSP `tryLater`). A restore that changed the instance ends the
  node with status **75** a second after it answers, and the service manager starts it on the
  restored state; on a split install, restart the signer service too. After one that failed part
  way the node exits **4** and stays stopped.
- **Nothing else is affected.** `--upgrade-check` in both forms, `--backup`,
  `--backup-manifest`, `--db-ownership`, `--settings` and the other one-off commands run beside
  a serving node and beside a restore as before.

How: each side holds a PostgreSQL advisory lock in the application database, on a connection of
its own, for as long as it runs: `pg_advisory_lock(1296253266, 1)` for a node and
`(1296253266, 2)` for a signer-only process, shared by the services and exclusive for a restore.
Nothing is stored; a process that dies releases its lock with its connection. To see who holds
it:

    SELECT a.pid, a.usename, a.client_addr, a.backend_start, l.objid AS key, l.mode
      FROM pg_locks l JOIN pg_stat_activity a USING (pid)
     WHERE l.locktype = 'advisory' AND l.classid = 1296253266;

A session listed there with no process behind it (a host that lost power while the database is
elsewhere) goes when the server's TCP keepalive gives up; `SELECT pg_terminate_backend(<pid>)`
ends it at once. The lock needs a direct connection to PostgreSQL or a pooler in *session* mode:
through a pooler in transaction mode a session lock means nothing.

**If the node's lock connection drops** (the database restarts) the node takes the lock again
within seconds of the database answering, and nothing else happens. If a restore got in while
the lock was gone, the node is running beside a restore, on what it read before it: it logs an
error and exits with status **75**, and so does a signer-only process. The packaged units
(`Restart=always`, no restart on 3 and 4 only) start it again; that start waits for the restore
to finish and exits 75 again until it has. A node that nothing restarts, one started by hand for
instance, stays stopped until you start it. The windows that remain are listed in
`docs/architecture/restore-exclusion.md`.

**The databases are this host's.** A restore writes into the databases this host's own
`config/db.yaml` names, with its credentials and any of the four overrides the service reads
from its environment (`MODULARCA__DB__APP__PASSWORD`, `MODULARCA__DB__AUDIT__PASSWORD`,
`MODULARCA__DB__APP__SSLMODE`, `MODULARCA__DB__AUDIT__SSLMODE`). No archive carries `db.yaml`, and the restore ignores a `DB:` section in
the archived `config.yaml`: archives taken by earlier builds can have one, and it names the host
the backup was taken on, which may still be running. The restored `config.yaml` is written
without it. A host with no `db.yaml` is refused before anything changes.

#### On a split install

With the signer apart, no one account on the host can do everything a command-line restore does:
it reads `keystore.yaml` in the signer's directory and writes `keystores/`, which are
`modularca-signer`'s, and it writes `config/` and the snapshot in `backups/`, which are
`modularca`'s. Run as either account it is refused, or fails part way.

**Restore from the console.** On Backup & Restore, choose an archive in `backups/` or upload one,
with the node and the signer both running. The node takes the restore lock and leaves the signer's
alone, because it restores the keystores through the running signer, which holds them and the
keystore passphrases; it writes `config/` and the snapshot itself. Stop any other node first. When
it is done the node exits 75 and systemd starts it on the restored state; then restart the signer:

    sudo systemctl restart modularca-signer

The console's restore needs a node that starts. For a node that cannot start, the guide has no
command-line procedure on one host: it would need one account that can do all of the above, and
the steps in "Two units" set up none. A restore on a split install has not been run on a real
machine.

### Restoring onto a new host

1. **Install the build the archive was taken with**, with `install.sh`, and PostgreSQL with its
   client tools.
2. **Give the host databases.** Either way works:
   - Complete the setup wizard, or run an unattended install, as for a first install. This
     makes a new, empty CA that the restore then replaces. Stop the service afterwards.
   - Or create two login roles and two empty databases yourself, each database owned by its
     role, and write `config/db.yaml` from `config/db.yaml.example`, owned by `modularca`,
     `0600`. Do not start the service.
3. **Put the kit in place**, owned by `modularca`, `0600`: `keystore.yaml` and `backup.key` in
   `config/`, replacing the ones a fresh install made, and the archive in `backups/`.
4. **Restore**, as above, adding `--restore-audit` so the new host gets the archive's audit
   trail; its own audit database is empty. For an archive protected by a password, give the
   password in a file with `--password-file <file>`, or answer the prompt. After the wizard, the
   new host's own CA is listed as set aside: confirm, or add `--accept-keys-set-aside` with
   `--unattended`.
5. **Start the service.** At this start it unwraps the stored-data secrets the restore staged in
   `config/restore-pending/`, issues its web certificate and publishes a new CRL.
6. **Check it**, from another machine:
   - `http://<name>:<http port>/ca/<label>` returns the root you already trust.
   - `https://<name>:<port>/` presents a certificate that root signed.
   - `http://<name>:<http port>/crl/<label>` returns a CRL dated today.
   - Sign in. The audit trail's integrity check is `GET /api/v1/admin/audit/verify`, as an
     administrator; it should report no breaks.
7. **Deal with the gap**: reissue what was issued after the backup and revoke the certificates
   it replaces ("Revoking a certificate the CA does not hold", below), revoke again what was
   revoked after it, disable again what was disabled after it, and take a new backup. Then
   delete `backups/pre-restore-*.enc` and `keystores/*.bak.*`: on a new host they hold only the
   empty CA the wizard made.

The restore refuses an archive whose migrations are not this build's, newer or older, with
nothing changed; where the host has a `config.yaml` (after the wizard), it also compares the
archive's schema with the database's and refuses a difference. That is why step 1 asks for the
same build. Upgrade after the restore, not before. To restore an archive from an older build,
install that build, restore, then upgrade; going back from 0.5.0 to 0.4.5 is under "Upgrading
from 0.4.5 to 0.5.0".

With compose, step 2 is `docker compose up -d` and the wizard, and the rest is:

    docker compose stop modularca
    docker compose cp keystore.yaml modularca:/opt/modularca/config/keystore.yaml
    docker compose cp backup.key modularca:/opt/modularca/config/backup.key
    docker compose cp <archive>.enc modularca:/opt/modularca/backups/
    docker compose run --rm --user root --entrypoint chown modularca modularca:modularca \
        /opt/modularca/config/keystore.yaml /opt/modularca/config/backup.key /opt/modularca/backups/<archive>.enc
    docker compose run --rm --user root --entrypoint chmod modularca 0600 \
        /opt/modularca/config/keystore.yaml /opt/modularca/config/backup.key /opt/modularca/backups/<archive>.enc
    docker compose run --rm modularca --restore /opt/modularca/backups/<archive>.enc
    docker compose up -d modularca

`docker compose cp` writes the files as `root`, and the image runs as `modularca`, so the two
`run` lines give them to the image's account before the restore reads them. The host procedure
is what the test runs. The compose commands have not been run yet.

### Restoring with nobody at the instance (for an orchestrator)

Everything above works without a person: a runner that stops the node, copies the volumes aside
and runs the restore as a one-off process or container reads the outcome from the exit status and
the last line of output, and is asked nothing.

#### What an archive is, before anything is stopped: `--backup-manifest`

    ModularCA.API --backup-manifest <archive> [--key-file <file>] [--password-file <file>]

It reads the archive and its key file and nothing else: no database, no keystore, no log file. It
writes nothing anywhere, so the archive may be on a read-only mount under any name. Standard
output carries exactly one line, and only on exit 0:

    {"archive":"archive.enc","manifestVersion":"1.0","instanceId":"2185444fcf8b17fa897a185bb2a39859e43f4f071873b5e0058b186db090c311","productVersion":"0.4.5","schemaVersion":"tables:80:6394f35757420abb:migrations:27:3eb08c27186aeda3","latestMigration":"20261112030001_InstanceIncarnation","newerThanThisBuild":false,"createdAtUtc":"2026-11-12T19:35:05.5927388Z","machineName":"ca-pod-7","appDatabase":"modularca","auditDatabase":"modularca-audit","hasAuditDatabase":true,"caCount":2,"certificateCount":41,"encryption":"RandomKey","sizeBytes":50113,"readByVersion":"0.4.5"}

| Field | Meaning |
|---|---|
| `instanceId` | The instance that wrote the archive: its identifier, 64 hex digits. The instance stores it once with its data (the first start of a build that keeps it writes the SHA-256 of the public key of its system signing CA as it is then) and never changes it afterwards, so the value is the same on every host the instance is restored onto, stays the same if that CA is ever re-keyed, and differs between two installs. An archive taken before the identifier was stored carries the same value, derived. The hub's `hello` answers the same value. It is not a secret. **`null` for an archive taken before 0.4.5**, which did not record it. |
| `productVersion` | The version that took the backup. `null` before 0.4.5. |
| `schemaVersion` | The fingerprint of the application database's tables and migration history. A restore onto a host that has a `config.yaml` requires it to equal the database's. |
| `latestMigration` | The newest migration applied to the application database. `null` before 0.4.5. |
| `newerThanThisBuild` | `true` when `latestMigration` is one the build reading the archive does not have: a restore with this build is refused. `null` when the archive does not say. |
| `createdAtUtc` | When the backup was taken. |
| `hasAuditDatabase` | Whether the archive holds an audit database, which `--restore-audit` needs. |
| `encryption` | `RandomKey`, `StoredPassword` or `none`. A restore refuses `none` unless the command line gives `--allow-unencrypted-archive`. |
| `readByVersion` | The version of the build that read the archive. |

Every field is always present; one the archive does not record is `null`. The counts of users a
manifest carries are not printed. A refusal exits **3** with the reason on standard error and
nothing on standard output: the file is missing, is not a ModularCA archive, or does not open
with the key given.

The manifest lies inside the archive's encryption, so the command needs the archive's key.
Nothing that names the instance is kept outside the encryption: whoever holds only the file
learns nothing of where it came from.

**Another instance's archive is not refused by the restore.** Restoring onto a new host is
exactly that case. A runner that must not put instance A's archive over instance B compares
`instanceId` itself: with the `instanceId` of an archive it knows to be this instance's (the one
`backup.create` just wrote, for example).

#### The restore: `--restore ... --unattended`

    ModularCA.API --restore <archive> --unattended [--restore-audit] [--key-file <file>] [--password-file <file>] [--allow-unauthenticated-keystore-pin]
                  [--accept-keys-set-aside] [--snapshot-without-database] [--allow-unencrypted-archive]

With `--unattended` nothing is asked: not the word `RESTORE`, and not the backup password. The
node must be stopped, and on a split install the signer too. The restore checks: while either is
running it exits 3 with nothing changed ("A restore and a running node keep each other out",
above). It still prints, before it changes anything, what it replaces, the keys it would set
aside and what the snapshot will hold; a restore that would set keys aside is refused without
`--accept-keys-set-aside`.

| Exit | Last line of standard output starts with | Meaning | What the runner does |
|---|---|---|---|
| 0 | `RESTORE: DONE` | The restore completed. The line says whether the audit database was kept, and whether the incarnation could not be stored. | Start the node. |
| 3 | `RESTORE: REFUSED` | Refused, and **nothing was changed**: the line ends `Nothing was changed.` | Start the node again as it was; or, when the line says a node or the signer is using the database, stop it and run the restore again. |
| 75 | `RESTORE: UNREACHABLE` | A database could not be reached; nothing was changed. | Try again, or start the node again as it was. |
| 4 | `RESTORE: FAILED AFTER CHANGES` | Something was changed, or may have been, and the restore did not complete. The line ends `To go back: --restore <snapshot>`. | Put the copied volumes back, or restore the snapshot. |
| 6 | `RESTORE: APPLIED, MARKER NOT QUEUED` | Everything was restored but the restore marker for the signer's journal. The line ends with the command that queues it. | Run that command (`--queue-restore-marker <archive>`, exit 0), then start the node. |

These are the numbers the schema check uses, with the same meanings (3 nothing applied, 4 failed
after applying, 75 try again); 6 is the restore's own. The reason is in brackets after the
phrase, and in full in the lines above it. **Any other status, or no such last line** (the
process was killed, the host ran out of memory) says nothing about what was changed: treat it as 4.

"Changed" means the application database, the audit database, the keystores or `config/`. Two
things a refused restore may leave behind are not counted, because the instance does not run
from them: the pre-restore snapshot `backups/pre-restore-<timestamp>.enc`, written once the
archive has passed every check and the restore was confirmed, and the records of the attempt (the
log, the signer's audit rows for reading the live keystores, the signer's journal entry).

What is refused with status 3, before anything is touched:

- no archive named, or a flag without its value; `--password` together with `--unattended`;
- the archive is missing, is not a ModularCA archive, or does not open with the key or password
  given; **the archive is a plain, unencrypted ZIP** and `--allow-unencrypted-archive` was not
  given;
- the archive is from a MySQL/MariaDB installation, holds no application database, or carries a
  file no archive may hold;
- **the archive was taken by another build**: its application database (or, with
  `--restore-audit`, its audit database) holds a migration this build does not have, or lacks one
  this build has. This is read from the dump itself, so it holds for archives of any age;
- the archive's schema is not the schema of this host's database, where the host has a
  `config.yaml` (above, "Restoring onto a new host");
- this host has no usable `db.yaml`, or a database refuses the role it names (the database does
  not exist, the password is wrong);
- **a node is serving from the application database, the signer service is running on it, or
  another restore is running**: the line names which and says to stop it. A runner whose
  orchestrator may have restarted the node around the restore gets this status instead of two
  processes writing over each other; it stops the node and runs the restore again. A node that
  the orchestrator starts *while* the restore runs waits for it, or exits 75 and is started
  again;
- **the restore would set aside keys** this host holds and the archive does not (they are
  listed), and neither `--accept-keys-set-aside` nor a person's `RESTORE` accepted it; or what it
  would set aside cannot be worked out (`pg_restore` cannot read the archive's tables), without
  `--accept-keys-set-aside`;
- the pre-restore snapshot cannot be written: a database cannot be dumped into it, this host has
  no backup key and the archive is not encrypted, or the backup directory cannot be written; or
  no owner-only staging directory can be made;
- without `--unattended`: standard input is closed, or something other than `RESTORE` was typed.

And one refusal that comes later: **a database restore that fails is rolled back.** Each database
is restored by one `pg_restore --single-transaction`, which commits only after every statement
succeeded. When the first database restored fails that way, it is as it was, nothing else has
been touched, and the status is 3 with `its one transaction was rolled back` in the line.

Status 4 is everything from the first database that committed onward: with `--restore-audit`,
the audit database was replaced and the application database then failed; the application
database was replaced and the signer then refused a keystore from the archive, the CRL numbers
could not be raised, the sessions could not be ended (the lines above give the two statements
that end them by hand), or a config file could not be written; or a `pg_restore` was stopped for
running past `Backup.DatabaseTimeoutMinutes`, which leaves it unknown whether it had committed.
Config files are replaced whole: each is written to a temporary file with the access of the one it
replaces, flushed to the disk and renamed over it.

**The audit database is kept**, with or without `--unattended`, unless `--restore-audit` is
given. The `RESTORE: DONE` line says which: `(the audit database was kept)` or `(the audit
database was replaced with the archive's)`. When the restore could not store the incarnation in
the restored database, after four attempts over seven seconds, the same brackets say so, and the
status is still 0: `RESTORE: DONE (the audit database was kept; the incarnation was not stored,
so the next start shows a roll-back notice)`. The restore is complete; the next start raises the
notice described under "Snapshots, rollbacks and copies of the machine", which an administrator
acknowledges.

#### Every secret comes from a file

| Secret | Read from | Given explicitly with |
|---|---|---|
| The archive's key, for an archive made under the backup key | `config/backup.key`, or the path `Backup.EncryptionKeyPath` names in this host's `config.yaml` | `--key-file <file>` |
| The archive's key, for an archive made under a backup password | `config/backup-password.key` (the stored key the password was turned into), or the path `Backup.PasswordFilePath` names | `--key-file <file>`, or the password itself in a file: `--password-file <file>` |
| The database credentials | `config/db.yaml` | |
| The keystore passphrases | `keystore.yaml`: `config/keystore.yaml`, or the signer's directory with `--role signer --signer-dir` | |

The restore verifies each keystore file against the restored database's pin, and the pin's MAC
needs the secondary passphrases. Without them the restore exits 3 with nothing changed.
`--allow-unauthenticated-keystore-pin` restores the files with the signature check only; the
keystores still cannot be unlocked until `keystore.yaml` is in place.

No key and no password is read from an environment variable. `--password <password>` still works
for a person at a terminal and is refused with `--unattended`: an argument can be read by every
process on the host. A password file is the password on one line; a line break at its end is
ignored. The archive says in its header which kind of key it needs, so one `--key-file` flag
serves both. The database password is handed to `pg_restore` in a temporary `pgpass` file only
this account can read, deleted when the tool exits, never on its command line.

Four variables in the environment still override `db.yaml`, as they do for the service:
`MODULARCA__DB__APP__PASSWORD`, `MODULARCA__DB__AUDIT__PASSWORD`, `MODULARCA__DB__APP__SSLMODE`
and `MODULARCA__DB__AUDIT__SSLMODE`. The host, port, database and user come from `db.yaml` only. A runner that wants no secret in an environment sets none and mounts `db.yaml`.

#### Where the restore writes

It never writes beside the archive. The archive is read where it lies and decrypted in memory;
its contents are unpacked into a new directory `modularca-restore-<random>` under the temporary
directory (`TMPDIR`, `/tmp` in the image), mode `0700`, removed when the restore ends, whatever
the outcome. That directory holds the keystore files and both database dumps for the length of
the restore, and the restore needs about twice the archive's size in memory and its unpacked
size on that disk: give a one-off container a `/tmp` that is not a small `tmpfs`. The
pre-restore snapshot goes to `backups/`. It holds the databases the restore replaces, so it is
about as large as a backup; it is staged in the temporary directory and encrypted in memory before
it is written.

#### As a one-off container

The image's entrypoint runs `--restore`, `--backup-manifest` and `--queue-restore-marker` exactly
as given and exits with their status: nothing is bootstrapped, no wizard starts and nothing is waited for, whatever the
volumes hold.

The manifest, with the archive and the key as the only mounts:

    podman run --rm --network none \
      --secret modularca-backup-key \
      -v /srv/archives/<archive>.enc:/restore/archive.enc:ro \
      ghcr.io/dilenex/modularca:<version> \
      --backup-manifest /restore/archive.enc --key-file /run/secrets/modularca-backup-key

The restore, for the pod of "The pod: node and signer as two containers", with the node and the
signer stopped and the database running. It needs every volume of the instance, because it
writes all of them, and the signer's directory, because the keystore passphrases are there:

    podman run --rm --pod modularca \
      -v modularca-config:/opt/modularca/config \
      -v modularca-signer-config:/opt/modularca/signer \
      -v modularca-keystores:/opt/modularca/keystores \
      -v modularca-data:/opt/modularca/backups \
      -v /srv/archives/<archive>.enc:/restore/archive.enc:ro \
      --secret modularca-backup-key \
      ghcr.io/dilenex/modularca:<version> \
      --role signer --signer-dir /opt/modularca/signer \
      --restore /restore/archive.enc --unattended --key-file /run/secrets/modularca-backup-key

| Mount | Mode | Why |
|---|---|---|
| the archive | read-only | read where it lies |
| `/run/secrets/modularca-backup-key` (a Podman secret) | read-only | the archive's key; leave `--key-file` out to use the `backup.key` in the config volume |
| `modularca-config` at `/opt/modularca/config` | read-write | `db.yaml` is read; the archive's `config/` is written |
| `modularca-signer-config` at `/opt/modularca/signer` | read-write | `keystore.yaml` is read; the restore records itself in `audit-journal/` |
| `modularca-keystores` at `/opt/modularca/keystores` | read-write | the keystores are replaced |
| `modularca-data` at `/opt/modularca/backups` | read-write | the pre-restore snapshot, about as large as a backup; it is encrypted under the `backup.key` in the config volume, or under the archive's key when there is none |

For an image run as one process (compose), leave out `--role signer --signer-dir` and the
signer's volume: `keystore.yaml` is in `config/`. Add `--restore-audit` only for a host whose
own audit database is empty or lost. An archive under a backup password takes
`--secret modularca-backup-password` and `--password-file /run/secrets/modularca-backup-password`
in place of the key.

Give the one-off container the `MODULARCA__INSTANCE__INCARNATION` value the node will be started
with afterwards, or none at all. The restore stores the incarnation it is given in the restored
database, so that the next start is not reported as a rollback; started with another value than
the restore had, the node raises the notice described under "Snapshots, rollbacks and copies of
the machine" once more.

Then, by status: on 0 start the signer and the node; on 3 or 75 start them as they were; on 4,
or anything else, put the copied volumes back first.

The one-off container must find the node and the signer stopped. If the pod's manager restarts
either while the restore runs, the restarted container waits for the restore
(`Schema.RestoreWaitSeconds`, 60 s) and then exits 75 to be started again, so give the pod a
restart policy that retries; if either was still running when the restore began, the restore
exits 3 with nothing changed.

What has been run: the command lines `--backup-manifest` and `--restore --unattended`, every
status above, the read-only archive and the closed standard input are exercised by a drill that
runs the real program on Windows (`tests/ModularCA.Tests/DisasterRecovery`), and so are a
restore refused beside a running node, a second restore refused beside the first, and a node
that waits for a restore or exits 75. The container
commands, the Podman secret, Linux file modes and the split layout with `--signer-dir` in a
one-off container have not been run.

### Rehearse it

A backup you have not restored is a guess. Restore your latest archive onto a spare machine or a
second compose project now and again, with the kit you actually keep, and do step 6. Do not
give the rehearsal the production name: it would answer OCSP and publish CRLs as the CA.

### Snapshots, rollbacks and copies of the machine

`--restore` is the one way back in time the product is told about. Reverting a VM snapshot,
restoring a backup of the whole VM, putting archived volumes back, cloning the machine, or
failing over to a standby that was a little behind all take the database back, or copy it,
without telling it. What is lost is the same as after a restore (above): certificates issued and
revocations made in the lost time are unknown, and the CRL numbers go backwards.

**Take a snapshot with the service stopped, or accept that a rollback forgets whatever was
issued or revoked after it.** Prefer the product's backup and restore for anything but an
upgrade that failed at once.

What the instance does about it, from 0.4.5:

- **It compares an incarnation ID at every start.** Whatever restores or copies the instance
  says so by setting the environment variable `MODULARCA__INSTANCE__INCARNATION` to a new value:
  any text, for example a timestamp or a UUID. It is not a secret, and only its SHA-256 is
  stored. An orchestrator sets a new value at every volume restore and every promotion of a
  standby, and leaves it alone otherwise. Set it for the process that runs the control role;
  with systemd, in a drop-in (`Environment=MODULARCA__INSTANCE__INCARNATION=...`); in a pod or
  compose file, in the container's environment. Two control processes on one database must be
  given the same value.
- **A machine that sets none is not covered by this check.** A hypervisor's own generation ID is
  not read yet, so a snapshot rollback on a home lab is detected only by the published-CRL check
  below, or not at all. Changing the variable yourself after a rollback gets you the repair.
- **When the value differs from the one the database last saw**, the instance starts as usual
  and: raises every CRL number counter, as a restore does, so no published number is used again
  and a new CRL is published at once; writes one audit row, `InstanceIncarnationChanged`; and
  shows a notice at the top of the admin console until a system administrator acknowledges it
  with step-up. The notice gives the time of the newest record the database holds: certificates
  issued and revocations made after it on the earlier timeline are not known here. The
  revocations come back by themselves from the signer's journal, where the journal did not go
  back with the database ("After a database went back: the merge", below). Certificates issued
  in the lost time do not; deal with them as described below.
- **`/health/ready` carries the notice** under `checks.continuity`: `status` is `notice` while
  one stands, with the events and their text. The node stays healthy; a rolled-back CA that
  refused traffic would be an outage on top of a gap. Two things are reported there and are
  not the same: `incarnationCheck` (with `incarnationCheckedAt`) is the comparison *this process*
  made at *its* start, and `events` are the events still waiting to be acknowledged, whichever
  start recorded them. Each event carries `detectedAt`, when it was recorded, and
  `recordedAtThisStart`; `eventsFromThisStart` and `eventsFromEarlierStarts` count them. So
  `"incarnationCheck": "Same"` beside an event with `"recordedAtThisStart": false` means this
  start found nothing new and an earlier notice has not been acknowledged yet.
- **A value that disappears** (the instance moved to a host that sets none) is reported once,
  as `InstanceIncarnationSourceLost`, and "none" is stored. The CRL numbers are not raised for
  it. The first start after an upgrade to 0.4.5 stores what it sees and reports nothing.
- **Where an LDAP publisher publishes CRLs**, the control process reads its own CRL back from
  each directory at start, whatever the incarnation says. A CRL there with a higher number than
  the database knows, signed by the CA, proves the database went back, and is handled like a
  changed incarnation. A directory that does not answer within ten seconds is skipped.

After a rollback: read the notice, look in the audit trail for `CertificateIssued` and
`CertificateRevoked` after the time it names, revoke what must be revoked, then acknowledge the
notice. The audit trail helps only where the audit database did not go back. **Where both
databases share a server or a volume**, as in a pod or a compose file with one PostgreSQL, the
audit trail went back with the rest and holds nothing from the lost time. The signer's journal
is then the only record of the certificates issued in it. Both those certificates and the
revocations of the lost time come back from the journal ("After a database went back: the
merge", below), as long as the journal itself did not go back (a snapshot of the whole machine
takes it back too).

### Renewing a CA certificate

A CA certificate that nears its end is renewed from the CA's page in the console (Certificate
History and Renewal, Renew certificate), or with
`POST /api/v1/admin/authorities/{caId}/renew-certificate`. The CA keeps its key, its subject and
every extension; it gets a new serial and a new validity, which is the only thing you choose.
The design is in `docs/architecture/ca-certificate-renewal.md`.

- **Who and how.** A system administrator for a root, `ca.manage` in the space for an
  intermediate, with step-up. Where the CA's scope requires a key ceremony the action opens one,
  and the renewal happens when the approved ceremony is executed. It is refused outside full
  mode.
- **What stays.** The earlier certificate is not revoked: it stays valid until it expires and is
  still served at `/ca/{serial}`. Certificates issued before and after the renewal validate
  under either CA certificate. The CRL and OCSP addresses are the same, and one CRL covers both.
  Subordinate CAs are untouched. Nothing is written to the keystore files, so no new backup is
  needed for the keys; the new certificate is in the database, so take a backup as after any
  change you would not want to lose.
- **A root: distribute the new certificate.** Everyone who trusts the old root certificate has
  to be given the new one before the old one expires: operating system and browser trust
  stores, devices, anything that pins the root. The product cannot do this. Download both from the CA's page. Until a
  relying party has the new one, it keeps validating everything under the old one.
- **An intermediate.** Its parent signs the new certificate, which cannot end after the
  parent's: renew the parent first when it is the one running out. Nothing has to be
  redistributed to those who trust the root.
- **Afterwards.** Reissue the CA's OCSP responder, TSA and CMP certificates (Service
  Certificates on the CA's page): they were issued to end no later than the earlier certificate.
  The instance's own TLS certificate keeps the chain it was issued with until it next renews.
- **Revoking a renewed CA.** Revoking a CA certificate revokes every certificate that CA has over
  the same key, with one reason and one date, and the console lists them before you confirm: a
  key that is no longer trusted is not trusted under any of them. A hold, and its release, reach
  all of them too. An intermediate's certificates are listed on its parent's CRL; a root's on
  its own CRL, which is all a self-signed certificate can have, so a relying party learns of a
  revoked root by having it removed from its trust store, as before.
- **The system signing CA** is renewed the same way, by a system administrator. Nothing else
  changes: the keystore files are not rewritten, their pins and signatures, the instance
  identifier, the key the hub knows the instance by, the signer journal's checkpoint key and the
  wrapped settings are all tied to its key, which stays. No restart is needed, on a single host
  or with a separate signer. The certificate bootstrap gives it is valid for 100 years and a
  renewal has to end after the current certificate, so on an install as bootstrap made it there
  is nothing to renew yet, and its page says so with the date instead of offering the action.
- **The certificate history after an upgrade.** Each CA made before 0.4.5 gets the first entry
  of its certificate history in the background after the first start, not during it. In DR mode
  nothing is written: it is written when the mode is left. Until then the CA's page shows its
  one certificate as before.
- **Restoring an archive taken before a renewal** brings the database back to the earlier
  certificate; the key is the same, so the CA signs under it as it did, and the renewal can be
  made again. The renewed certificate is gone from the database (it stays in the signer's
  journal); anything issued under it between the backup and the restore still validates, since
  the earlier certificate has the same name and key.
- **Validity.** 1 to 50 years. No standard that binds a private PKI caps a CA certificate's
  validity; common practice is a root of 10 to 25 years and an intermediate of 5 to 10, and the
  dialogs say so when you go beyond that, without refusing. Renewing a CA whose key is RSA under
  3072 bits to past 2030 needs an acknowledgment, because NIST SP 800-57 accepts such keys only
  through 2030. These are notices of practice, not a claim of compliance with any standard.
- **Not in this version.** A changed subject, renewal by a CA outside this instance, and renewal
  on a schedule. A new key for an existing CA is a re-key (next section).

### Re-keying a CA, and cross-certification

From 0.5.0 a CA can be given a new key without becoming a new CA: same name, same label, a new
key and certificate. It is done on the CA's page, under **Keys**, or with
`POST /api/v1/admin/authorities/{caId}/rekey` and the calls after it. The design is in
`docs/plans/ca-rekey-design.md`.

- **Who and how.** The same as a renewal: a system administrator for a root or an instance CA,
  `ca.manage` in the space for an intermediate there, each step with step-up, and only in full
  mode. Where the CA's scope requires a key ceremony, staging opens one, and the key is staged
  when the approved ceremony is executed; activation needs no second ceremony. Warnings the
  console shows (SCEP stops for a key that is not RSA, post-quantum client certificates, a
  restart for sign-in certificates) must be acknowledged before it goes on.
- **First:** the CA needs a public base URL (its service URLs), because after a re-key each key has
  a CRL of its own under the one issuer name, and only the CRL address tells them apart. On a
  split install, upgrade the signer first: an older one refuses ("Upgrade the signer first").
- **Steps.**
  1. **Stage a new key.** The signer generates it, the parent signs its certificate (a root signs
     its own), and the signer keeps it. The CA goes on issuing with its current key. For a root,
     the console also offers link certificates (the new key signed by the old one, and optionally
     the reverse) and a rollover bundle to download.
  2. **Give relying parties what they need** while the key is staged (below).
  3. **Activate the new key.** The console's own words: "The new key becomes the CA's active key.
     The earlier key then signs only CRLs and OCSP answers for what it issued. This is not
     undone." The CA, its signing profiles, CRL schedules and service URLs move to the new key,
     which gets its own OCSP responder, timestamp and CMP signer certificates, and both keys sign
     a CRL.
  4. **For a root, re-certify each subordinate CA** (Re-certify on the subordinate's page). Until
     then they chain to the earlier root key.
  5. **Retire the earlier key** once nothing depends on it. This is permanent: every certificate it
     issued that is still valid is revoked, its link certificates are withdrawn, it signs one last
     CRL, valid until the latest of their expiry dates, and the signer then refuses it for
     everything. The system signing CA's earlier key cannot be retired.
- **Abandon** a staged key before activation: it signs nothing, its certificate is revoked, and it
  stays in the keystore. **Reconcile** completes a re-key that stopped part way (the node also does
  this at start); it changes nothing when there is nothing to complete.
- **CRLs per key.** The first key keeps its CRL at `/crl/<label>`; a later key's is
  `/crl/<label>.g<N>`. An earlier key signs its CRL until it is retired, and its last CRL stays
  served. Each key has its own OCSP responder. After a database went back in time, the journal
  merge restores each key's revocations under that key ("After a database went back: the merge").
- **Back up before and after.** Staging writes the new private key into
  `keystores/ca-certs.keystore` and its certificate into `ca-trust.keystore`. An archive taken
  before staging does not have the new key: restoring it sets the key aside and brings the CA back
  to its earlier key. Take a backup once the key is staged, and again after activation, and copy
  them off the host. For the **system signing CA**, every keystore file and the journal move to
  the new key at the signer's next restart, which must follow activation; the console says "Back
  up first, and restart soon after activation", and an archive from before that restart puts the
  earlier key back.
- **Relying parties.**
  - **A root:** "Give the new root certificate to relying parties before activation, then
    withdraw the links once they have it" (the console's notice). Clients that trust only one of
    the root's keys accept what the other signed through the link certificates; under PQC Only with
    a classical earlier key no links are issued, so the new root must reach them before
    activation.
  - **An intermediate:** its new certificate is signed by its parent, so clients that trust the
    root need nothing new; servers that send the chain must send the new intermediate certificate.
  - **Either:** SCEP stops at activation when the new key is not RSA. A CA that signs sign-in
    certificates needs the node restarted after activation, because the sign-in handshake reads
    its trust anchors at start.

**Cross-certification** joins two roots of this instance: the other root's active key signs a CA
certificate over this root's key, valid 1 to 10 years and never past either root certificate, in
one direction or both. A system administrator does it on the root's page, under
Cross-certificates (`POST /api/v1/admin/authorities/{caId}/cross-certify`), with step-up and a
ceremony where either scope requires one. The console warns: "Cross-certification joins two roots:
clients that trust the other root will accept everything this root and its CAs issue, within the
path length. Withdraw it at once if either root is compromised." A cross-certificate is served in
EST `cacerts` and at `/ca/<serial>`; enrollment chains carry it only once that is turned on.
Withdrawing it revokes it on the signing root's CRL and stops serving it; nothing else is revoked.

### Revoking a certificate the CA does not hold

A certificate that the CA signed but has no record of cannot be revoked from the certificate
list: there is nothing to select. On the CA's own page, under *Certificates This CA Does Not
Hold*, an administrator with `cert.revoke` on that CA can do one of two things, both with
step-up and both audited:

- **Adopt the certificate**, if the subscriber, an ACME client or a log can produce it. Paste
  it as PEM. It is adopted only if its issuer is the CA and its signature verifies under one of
  the CA's keys: the current one, or an earlier one after a re-key. A certificate of an earlier
  key is filed under that key, so that key's CRL lists it when it is revoked. It then appears
  with the CA's other certificates, marked as adopted, with no known requester, and can be
  revoked, held and released like any other; the dialog can revoke it in the same step. This is
  the better way: the CRL entry leaves the CRL when the certificate expires. A certificate of a
  retired key is adopted only as it is, not revoked: that key signs no CRL any more
  (`MCA-RES-015`).
- **Revoke the serial**, if all you have is the serial number. The serial goes on the CRL with
  the reason you give, and OCSP answers "revoked" with that date and reason. The revocation is
  permanent, and nothing checks that the CA ever issued the serial. With no certificate there is
  no expiry date, so the entry stays on the CRL for the longest validity the CA's certificate
  profiles allow, counted from the day it was recorded (one year when no profile states a
  maximum; never past the end of the CA certificate). There is no setting for this.

A serial the CA does hold is refused: revoke the certificate. Adopting a certificate whose
serial was revoked earlier moves the revocation onto the certificate and removes the serial's
own entry. A CA certificate is not adopted; revoke a subordinate CA's serial instead.

The API is `POST /api/v1/admin/authorities/{caId}/adopted-certificates` and
`POST /api/v1/admin/authorities/{caId}/revoked-serials`.

## The signer's issuance journal

From 0.4.5 the process that holds the keys keeps a journal of what it signs: every certificate,
every CRL and every SSH certificate, each chained to the one before, with what the node tells it
of revocations, released holds, spent tokens, restores and things disabled. It is files in one
directory. A database that goes back in time no longer takes the knowledge of what was issued
and revoked with it: the journal still has it.

**The journal is read back into a database that went back in time.** After a restore the
instance writes back the certificates and makes again the revocations the journal holds and the
database has lost ("After a database went back: the merge", below). A journal that was lost or
went back with the database gives nothing back. `docs/architecture/signer-journal.md` has the
format and what is and is not built.

### The home

| | |
|---|---|
| Setting | `Signer.Journal.Directory`, in the settings of whichever process holds the keys: `config/config.yaml` on one process, `signer.yaml` on a split install |
| Environment | `MODULARCA__SIGNER__JOURNAL__DIRECTORY` overrides it |
| Default | `signer/journal`: `/opt/modularca/signer/journal` on a packaged install, whichever process holds the keys. A relative path is taken from the install directory, or from the signer's own directory when it has one (`--signer-dir`), where a leading `signer/` names that directory; an absolute path is used as it is |
| Owner | the account that holds the keys: `modularca` on one process (the installer makes the home for it), `modularca-signer` on a split install (the signer makes it in its own directory). Mode `0700`, files `0600` |
| Contents | `current/`, with the segment files `<20 digits>.mcaj` and one `<20 digits>.open.mcaj`; and any journal that was set aside, `set-aside-instance-<id>-<time>/` or `set-aside-reset-<time>/`. Nothing else belongs there |

- **It is not in `keystores/`**, and must not go back in time with it: a journal that is rolled
  back or copied back with the keystores or the database protects nothing.
- **Give it a volume of its own when you can, mounted on the home itself.** The signer never
  renames the home: it makes `current/` in an empty one, and sets a journal aside by renaming
  `current` inside it. On one machine with one disk the journal survives `--restore` and a lost
  database. It does not survive a snapshot roll-back of the whole machine, which takes it back
  with everything else.
- **A home elsewhere**: create it (or its parent) for the account that holds the keys, name it
  with `Signer.Journal.Directory`, and on a packaged install add it to `ReadWritePaths=` with a
  drop-in for the unit that holds the keys. To keep the journal already written, stop the
  service and move the whole home; started over an empty home the signer begins a new journal
  from sequence 1, which is a different journal.
- **On a split install or a pod it belongs to the signer.** The node never needs the path, and
  should not be able to reach it: that is what keeps a node that was taken over from rewriting
  what the signer recorded. In a pod, keep it on the signer's volume and do not put that volume
  back when the database's volume is put back.
- **On one process it is no defense against the process itself**: the same process holds the
  keys and the files.
- **Do not edit, truncate, compress or delete the files.** The signer only ever creates,
  appends and renames there. A file removed or changed is found by `--journal-verify`.
- **It is not in a backup**, and a restore neither writes nor removes it. A backup's manifest
  records the journal's head (sequence and hash) as it was just before the database was dumped.
  To keep the journal off the host, copy the sealed segments (the files without `.open`): they
  never change once they have their name.
- **Size.** About 1.5 to 3 KB for a certificate, 132 bytes and its entries for a CRL whose
  revoked set changed, some 300 bytes for one that did not, and about 250 bytes for a
  checkpoint, of which there is at most one a second while something is being signed. An
  instance issuing 10,000 certificates a day writes about 30 MB a day. Nothing prunes it yet.

### A full volume stops issuance

The signer returns no certificate, CRL or SSH certificate whose record it could not write and
flush to disk. When the directory is missing, unwritable or full:

- issuance and CRL signing are refused, with the reason in the answer and in the signer's log;
- OCSP, timestamps, SCEP and CMP protection, sign-in and the console go on;
- from 0.5.0, a revocation, hold or release someone asks for is refused (503, code
  `MCA-SGN-001`) and nothing changes: it takes effect only once the journal has recorded it. Ask
  again once the journal is writable. A revocation the product makes by itself (a certificate
  superseded by its renewal) is made, and its record waits in a queue in the database until the
  journal takes it. A signer that keeps no journal refuses nothing.

It is seen coming. `/health/ready` reports the journal under `checks.journal`: its size, the free
space on its volume and the age of its last checkpoint. The dashboard shows an entry under
"Needs attention" for each of these:

| `status` | When | The node |
|---|---|---|
| `low_space` | less free space than `Signer.Journal.LowSpaceMiB`: 1024 (1 GiB) by default | stays ready |
| `critical_space` | less than `Signer.Journal.CriticalSpaceMiB`: 128 by default | stays ready |
| `unavailable` | a record could not be written | degraded: `/health/ready` answers 503 |
| `revocations_waiting` | a revocation or a release has waited more than 5 minutes in the queue for the journal (0.5.0) | degraded: `/health/ready` answers 503 |

- **The two levels warn and do nothing else.** At `critical_space` the signer goes on issuing
  until a write to the journal actually fails. 0 turns a warning off. They are settings of the
  process that holds the keys, read at its start.
- The two warnings leave `--check-ready` at 0. With `unavailable` or `revocations_waiting` it
  exits 7, the code for a degraded node, not 1: OCSP and CRL distribution go on, and whoever
  runs the check decides whether a degraded node stays behind a load balancer or passes an
  upgrade's wait for ready.
- Give the volume space; the signer goes on by itself with the next request.

### What the signer now refuses

- **A CRL that drops a revoked serial.** The signer holds each CRL to the newest one in its
  journal for that CA key: the number must rise, and a serial may leave the list only when its
  certificate has expired, when it was on hold and the hold was released, or when it was
  revoked without a certificate and its listing has run out.
- **"Good" for a revoked serial.** An OCSP response that says "good" for a serial on the newest
  journaled CRL is refused; the client gets an error for that request.

Neither is met in ordinary running. Both are met **after a database was taken back** on a host
whose journal was not: the database has forgotten revocations the journal remembers, so the next
CRL would drop them. **The instance cures that itself** ("After a database went back: the
merge", below), and the CRL is signed. What follows is for when it cannot.

**What you see when it cannot.** The instance goes on issuing, serving and answering OCSP. The
CRL already published stays in force until its `nextUpdate`; no new one is signed for that CA.

- The dashboard's "Needs attention" says that the signer refuses a CRL, with each CA, how many
  serials are missing, and when its published CRL runs out. That time is the deadline.
- `/health/ready` has the same under `checks.journal`: `status` is `crl_refused`, and
  `refusedCrls` lists the CAs. The node stays ready.
- The CRL job for that CA fails, and its error names the first five serials.

**What to do.**

1. Open the CA's page in the console (Authorities, the CA, "Certificates This CA
   Does Not Hold"; the dashboard's entry links to it, and its address is
   `/admin/authorities/manage/{caId}#missing-from-crl`). While the signer refuses the CA's CRL
   it lists every missing serial with its reason and date. The same list is

       GET /api/v1/admin/authorities/{caId}/revoked-serials/missing-from-crl

   Both need the capability to revoke on that CA.
2. Revoke each again. Where the CA still has the certificate, the page links to it: revoke it
   there. Where it does not, use "Revoke serial" on its row, or tick several and "Revoke the
   selected serials": one note and one second-factor prompt for them. By API:
   `POST …/revoked-serials` for one, or `POST …/revoked-serials/bulk` with
   `{ "serials": [{ "serialNumber", "reason" }], "note" }` for up to 5,000.

   **"Revoke all" is a separate, heavier action**, below the list. It shows the certificate
   authority and the exact number of serials, and its button stays disabled until you type
   the certificate authority's name. It asks for a second-factor prompt of its own. If the
   list changed after you read it, nothing is revoked and you are told to read it again. By
   API: `POST …/revoked-serials/missing-from-crl/revoke-all` with
   `{ "confirmedCount", "journaledCrlNumber", "note" }` (the number of listed serials with
   `certificateHeld` false, and the list's `journaledCrlNumber`), under the step-up
   operation `revoke-all-missing-serials`. The bulk call refuses a request that names the
   whole list.
3. Generate the CRL. When it lists every serial again, the signer signs it and the entry goes.
   If some are still missing, the entry stays with the smaller number.

- CRL numbers need nothing: the node raises its counters past the journal by itself.
- The list is as of the last CRL the signer refused, and the signer holds it in memory: after a
  restart of the signer it is empty until the CRL schedule next runs for that CA.
- **If CRLs must be published before that is done**, set `Signer.Journal.Checks: warn` in the
  signer's settings and restart it: both findings are then logged and signed, and the CRL
  leaves out the lost revocations. Set it back to `enforce` afterwards. `enforce` is the
  default, with or without a hub.

### After a database went back: the merge

When the database has gone back in time (a restore, a snapshot roll-back) and the journal has
not, the instance makes again every revocation the journal holds and the database has lost,
and writes back every certificate it holds and the database has lost. A failover to a standby
whose database lags is the same case: it is a roll-back. You do not have to do anything, and
nothing asks for a second factor.

- **What comes back.** Every revocation on the last CRL the signer signed for the CA, and
  every revocation made after that CRL, each with its original date and reason. A hold that
  still stood comes back as a hold. A certificate the database still has is revoked again; a
  serial it no longer has (the certificate was issued in the lost time) is recorded as revoked
  with no certificate.
- **Every key of a re-keyed CA.** Each key the CA has had keeps its own CRLs, and the merge
  takes each one's: the current key's, and those of every earlier key that is staged,
  revocation-only or retired. Each key's last CRL counts only if its signature verifies under
  that key. A serial is restored under the key that issued it, so it goes back on that key's
  CRL. If the signer does not vouch for one key's CRL, nothing is taken for that key and the CA
  shows `not_trusted` naming the key generation; the other keys are restored all the same. A
  key the database does not know is not asked about: after going back to before a re-key, the
  later key's revocations are not restored. A signer older than 0.5.0 answers for the current
  key only; the other keys are restored once the signer is upgraded, and the status says which
  were not asked.
- **What does not.** A hold that was released, a certificate that has expired, and everything
  that is neither a revocation nor a certificate (below): accounts, settings, one-time tokens.
- **A revocation cannot be undone by going back.** If a certificate was revoked by mistake,
  restoring an older database does not un-revoke it.
- **When.** In the background after every start, for every CA, and before a CA's next CRL. The
  instance is ready meanwhile. Until a serial is restored, OCSP does not answer "good" for it:
  the client gets an error for that request.
- **It is recorded.** One audit entry for each revocation restored
  (`RevocationMergedFromJournal`, by `journal-merge`, with the CRL or the journal record it
  came from). When more than 1,000 are restored for a CA at once, one entry for each 500
  instead (`RevocationsMergedFromJournalBatch`), which carries the serials with their dates,
  reasons and sources in its details: find a serial with the audit list's "Revoked serial"
  filter, or `GET /api/v1/admin/audit?revokedSerial=<hex>`. One summary for each CA
  (`JournalRevocationMergeCompleted`), which says which of the two forms was used, and a notice in the
  console, "N revocation(s) were restored from the signer's journal for CA X after the database
  went back in time", which stays until an administrator acknowledges it. For a re-keyed CA,
  each entry names the key generation it came from, and the summary lists every key asked with
  what it gave.
- **In DR mode nothing is changed**, so the merge waits: `/health/ready` says `merge_pending`
  with how many revocations wait, and they are made when the mode is changed.
- **Why it needs no approval.** It only adds revocations, and only ones this CA's own signer
  signed onto a CRL or the instance itself recorded at the time. It takes them from the signer,
  and the signer believes a record of its journal only when a checkpoint signed with a key of
  its own, one its system key signed for, follows it. What somebody wrote into the journal's
  files without that key restores nothing.
- **After the keystores were put back to another system key**, revocations recorded before
  that are not restored from the journal (the signer's present key never signed for them);
  those recorded afterwards are. You then have the list and the steps above for the CRL the
  signer refuses.
- **Certificates come back too.** Each certificate the signer signed and recorded, for a CA's
  key of any generation, that the database no longer holds is rebuilt from the journal's record
  and written back after the node has verified it under the key of the CA certificate the record
  names. A record that does not verify, or names a CA certificate the database lacks, is not
  used and is listed in the summary. Each certificate restored is audited as
  `CertificateRestoredFromJournal` (above 1,000 for a CA at once, one
  `CertificatesRestoredFromJournalBatch` for each save), each CA's pass that did anything as
  `JournalCertificateMergeCompleted`, and a notice says how many came back for which CA.
  `/health/ready` gives the counts under `checks.journal` (`certificatesRestored`, and for each
  CA in `merge[]`) and under `checks.continuity` (`certificatesRestoredFromJournal`).
- **What a restored certificate lacks.** No escrowed private key: a key the database kept for
  it is lost with it. Its profile, request, ACME order and the certificate it replaced are
  linked only when the journal vouches for the record (a signed checkpoint follows it) and the
  row still exists; otherwise the certificate comes back bare. A request that is still pending
  or approved, asks for the same key and has no certificate is marked issued; an ACME order
  that is pending, ready or processing, has not expired, has no certificate and names only what
  the certificate names is made valid. Anything else (a request rejected or canceled meanwhile,
  an order made invalid, a SCEP or CMP transaction) is left as it is and listed. Space, owner and
  template, which a certificate row has no column for, are named in the row's note. The console
  marks it "restored", on its page and in the certificate list, whose Origin filter finds them
  (`GET /api/v1/admin/certificates?restored=yes`).
- **What is not restored.** CA certificates (a subordinate CA is passed over and listed), SSH
  certificates, and a certificate that has expired.
- **A young record waits**, so a certificate whose save is still under way is not written
  twice. One recorded before this start waits until it is 60 seconds old; the node comes back
  to it every 15 seconds, so a certificate lost in a failover is back about a minute after it
  was issued. One recorded after this start waits ten minutes and is then left to the next
  start. Until its row is back, OCSP answers as it does for a serial the CA does not know.
- **Revocations and certificates in either order.** A serial recorded as revoked with no
  certificate becomes the restored certificate's revocation, and a revocation the journal holds
  for it is given to it; whichever pass runs first, the certificate ends revoked.
- **A large journal.** At every start the signer verifies its whole journal in the background.
  It signs meanwhile; only the merge waits. `/health/ready` shows how far it is
  (`verifiedBytes` of `verifyTotalBytes`).

### Reading it: two commands

Both read the files and nothing else. They need no database, no keystore, no settings and no
running service, write nothing, and may be run beside a running signer, as any user that can
read the directory, on a read-only mount or on a copy.

    ./ModularCA.API --role signer --journal-head [--journal-directory <path>] [--sealed | --sealed-from <sequence>]

prints the journal's head as one line of JSON: the sequence and hash of its last record, the
open segment and how many bytes of it are whole records, the newest checkpoint with its
signature, and the checkpoint key with the system public key and its signature over it. It
reads the newest segment only, so it can be called every second. `--sealed` lists every sealed
segment as well, and reads them all. `--sealed-from <sequence>` lists the sealed segments whose
first sequence is at or after the one given and reads no older one: for a copy that already
has the segments before it. Exit status **0** with the line, **3** when the directory holds no
journal, **4** when what it read does not chain, with the reason on standard error, **1** for a
command line it cannot read.

    ./ModularCA.API --role signer --journal-verify [--journal-directory <path>] [--system-key <hex>]

checks the whole journal: every record's hash, the chain from the first record, every
checkpoint's signature and the system key's signature over each checkpoint key. It prints one
line of JSON and exits **0**, or **4** naming the segment and sequence of the first fault,
**3** when the directory holds no journal, **1** for a command line it cannot read. Like the
head command it creates and locks nothing, and works on a read-only mount, on read-only files
and on a bare copy of the directory. With `--system-key` (the `systemKey` of the hub's
`hello`, or the SHA-256 of the system signing CA's public key) the journal must begin under
that key. Without `--journal-directory` both read the directory the signer's settings name; on
a split install add `--signer-dir`.

`--journal-directory` takes the journal's home, which is read through its `current/`, or a
directory that holds segment files itself: `current/`, a set-aside journal, or a copy of the
segments. A home with no `current/`, or an empty one, has no journal (exit 3).

Neither command, nor any other one-off command (`--upgrade-check`, `--check-ready`,
`--backup-manifest`, `--backup`, `--restore`), writes to the journal directory. Only the
running service does, and a start of it that signs nothing writes nothing either: a service
that restarts in a loop leaves the directory as it was.

### After a restore

- The restore leaves a marker for the journal in the restored database; the node hands it to
  the signer at its next start, and the journal records that a restore ran and from which
  archive.
- **Restoring onto a host that ran another instance** (a fresh install, then `--restore`):
  the journal and the checkpoint key there are the other instance's. At its first start the
  signer keeps both and sets them aside, and begins this instance's journal. It says so in
  its log. Nothing needs doing.
  - `current` in the journal's home is renamed, inside the home, to
    `set-aside-instance-<first 16 letters and digits of that instance's identifier>-<yyyyMMdd-HHmmss-fff>`,
    and a new `current/` is made. The checkpoint key becomes
    `keystores/journal.keystore.bak.<time>`.
  - **Nothing removes a set-aside journal.** It takes space on the journal's volume until you
    delete it. `checks.journal` counts them (`setAsideJournals`, `setAsideBytes`).
    `--journal-head --journal-directory <that directory>` reads one as the other instance's
    journal, if you want to keep a copy elsewhere first.
- A factory reset (`--reset`, or bootstrapping again) makes another instance. The old one's
  journal is kept: `current` in `signer/journal` is renamed `set-aside-reset-<yyyyMMdd-HHmmss-fff>`
  there, and the new instance begins its own. A home placed elsewhere with
  `Signer.Journal.Directory`, or in a signer directory elsewhere, is not known to the reset: the
  new instance's signer sets the old journal aside at its first start, as after a restore.
- **A changed system key that no restore explains.** When the keystores are put back to a
  state with another system signing CA key (a roll-back of the volume, not `--restore`), the
  journal waits up to ten minutes for a restore's marker. The instance is ready and signs
  throughout; `checks.journal` says `awaiting_restore_marker` with the time left. With no
  marker the change is recorded unexplained, which `--journal-verify` reports as a fault: it
  is yours to explain.
- **A `keystores/` put back to an older state with the same system key** needs nothing: the
  signer's checkpoint key is then not the journal's current one, and the journal records the
  change, signed for by the system signing CA's key.
- The checkpoint key is in `keystores/journal.keystore`, which the signer makes at its first
  start. It is not in an archive. A database restored from before that start has no record of
  the file: the signer moves it aside as `journal.keystore.bak.<time>` and makes a new key, and
  the journal records the change, signed for by the system signing CA's key as the first was.
  Nothing needs doing.

## Firewall and ports

The installer does not touch your firewall. Nothing in the package opens a port, so a fresh
install on a host with a default-deny firewall starts cleanly, listens correctly, and is
unreachable — with no error anywhere, because the packets never reach the socket.

Permit whichever ports you configured:

    sudo ufw allow 80/tcp && sudo ufw allow 443/tcp      # if you set Http.Port 80 / Https.Port 443
    sudo ufw allow 8080/tcp && sudo ufw allow 8443/tcp   # if you kept the defaults

**Do not also apply `deploy/nftables-modularca.conf` unless you kept the unprivileged
defaults.** That file redirects 80 to 8080 and 443 to 8443, for deployments where the ports must
stay unprivileged. Applied while ModularCA listens on 80/443 directly it rewrites every inbound
connection to a port nothing is listening on, and the symptoms are misleading: the service is
active, `ss` shows it bound, the firewall shows the ports allowed, and the application logs
nothing at all. Read the header of that file before installing it.

If the service is running and you cannot reach it, this settles it in one command — run it on the
server while a client tries to connect:

    sudo tcpdump -ni any tcp port 443 -c 20

Nothing at all means the packets are not reaching the machine, so look outside it (hypervisor
firewall, routing, VLAN). A SYN arriving with no SYN-ACK in reply means they reach the machine and
something on it is dropping them — a firewall rule, or the redirect above. A completed handshake
followed by silence means the network is fine and the problem is TLS.

## Things worth knowing before the first production start

**`config/OIDSeed.yaml` is not shipped.** When it is absent the OID catalog falls back to
built-in camelCase defaults. That is a supported configuration and the usage resolution handles
every spelling, but if you have a curated OID catalog, place it at `/opt/modularca/config/OIDSeed.yaml`
*before* running the wizard — the seeded certificate profiles are built from it.

**Audit history survives a reinstall.** The audit database is preserved by default; wiping it is
opt-in (`--wipe-audit` on a CLI bootstrap, or the "Erase existing audit history" checkbox in the
wizard, which its recovery from a previous install's database also offers). If you are
rehearsing installs on one host, expect audit rows to carry across.

**Some settings stop the start when they cannot work.** These exit with status 1 and say why in
the journal; fix the named setting in that host's `config/config.yaml` and start again:

- `Http.TrustedProxyCidrs` with an entry that is not `address/prefix`, or with bits set after the
  prefix (`10.0.1.5/24`; write `10.0.1.0/24`, or `10.0.1.5/32` for one proxy).
- `Security.BehindReverseProxy: true` with no `Http.TrustedProxyCidrs`. Forwarded headers would
  be honored from loopback only, every request would appear to come from the proxy, and an
  internal proxy address would pass the internal-only IP access list rules. Name the proxy (for a
  proxy on the same host, `TrustedProxyCidrs: "127.0.0.1/32,::1/128"`), or set
  `BehindReverseProxy: false` if nothing is in front of the host.
- `Https.ProxyProtocol` or `Http.ProxyProtocol` on with no `Http.ProxyProtocolTrustedCidrs`, or an
  entry there that does not parse or trusts every address (`/0`). See "Behind a passthrough
  proxy: the PROXY protocol".

An enabled HSM that cannot be initialized stops the start with status **3** instead, which systemd
does not retry: each restart would try the PIN again, and a token locks after a few wrong ones.
That is `Hsm.Enabled: true` with a module, slot, PIN or token that does not work, or with no
`Hsm.ModulePath`. Earlier releases fell back to the software keystore. On a split install the
setting is in the signer's `signer/signer.yaml`. Fix it and start the unit again.

**A missing custom Web TLS certificate is served around, not fatal.** With `Https.Mode: Custom`
and the PFX gone, the service starts on a temporary self-signed certificate, logs a warning with
its SHA-256 fingerprint and writes a `WebTlsTemporaryCertificateServed` audit entry. Put the file
back at `Https.CertificatePath` or reissue the Web TLS certificate from the console.

**The headless bootstrap never prints the initial administrator's password.** Standard output is
the journal under systemd and Podman, where anyone who can read the journal would keep a copy. The
bootstrap hands over `superadmin` in one of two ways, chosen in `bootstrap.yaml`:

- **By default** it generates a password and writes it to `config/initial-admin-password`,
  readable by the service account only, and prints only the file's path. Read it
  (`sudo -u modularca cat /opt/modularca/config/initial-admin-password`), sign in, and change the
  password when asked: the account is flagged `PasswordChangeOnNextLogon`, so the first login
  returns 403 and directs you through the change. The file is deleted when the change replaces
  the password in it; if it is still there afterwards (the warning in the log says why), delete it.
- **With a claim token**, nothing secret exists on the instance at all, which is what a party that
  must never hold the password (a hub provisioning the instance for someone else) needs. Generate a
  token and its hash, give the token to the person who will administer the instance, and put only
  the hash in `bootstrap.yaml`:

      ./ModularCA.API --new-claim-token

  prints the token and the line `ClaimTokenSha256: "<hex>"` to put under `Administration:`. Any
  32 random bytes in base64url work too; the hash is `printf %s "$token" | sha256sum`.
  `superadmin` is created with no password, and the bootstrap prints only that it is waiting to be
  claimed and when the claim expires (`Administration.ClaimTokenLifetimeHours`, seven days by
  default). The person with the token opens the console's sign-in page, chooses
  **Have a claim token?** (`/claim`), and sets the password. The token works once. The bootstrap
  writes the claim to the audit trail as `UserClaimTokenIssuedAtBootstrap` by `bootstrap`, with
  the account and the expiry and without the token or its hash.

A claim that expired unused, or a handover of any local account, is issued on the host:

    sudo -u modularca /opt/modularca/ModularCA.API --issue-claim-token <username> [--claim-lifetime-hours <hours>]

It prints the new token once, replaces any claim the account had, and is written to the audit trail
as `UserClaimTokenIssuedOnHost` by `host:break-glass`, without the token. The account's current
password, if it has one, keeps working until the claim is used. A claim used is audited as
`UserAccountClaimed`.

The setup wizard is unchanged: you choose the administrator's password there, or it shows a
generated one in the browser and the first login makes you change it.

**The initial administrator signs in with its local password, never LDAP.** From 0.4.4 every
account has a password source: `Inherit` (the instance `LdapAuth` setting, the default), `Local`
(the local password only; the directory is never asked) or `Directory` (LDAP only; the local
password is never used). Setup creates the first administrator as `Local`, so break-glass sign-in
works through an LDAP outage and in direct-bind mode (no `BindDn`). An `Inherit` account becomes
`Directory` the first time the directory accepts its password. Upgrading does not change existing
accounts: all start as `Inherit`, the bootstrap administrator of an existing install included. To
make it a break-glass account, have another administrator open it under Users, switch to Edit and
set Password source to `Local`. Nobody can change their own source in the console; on an install
with a single administrator, set it on the host instead:

    sudo -u modularca /opt/modularca/ModularCA.API --set-password-source <username> Local

Like `--unlock-user` it connects with the credentials in `config/db.yaml`, never over HTTP, ends the
account's sessions, and is written to the audit trail as `UserPasswordSourceSetOnHost` by
`host:break-glass` (or warns that it could not be). Turning LDAP sign-in off
refuses password sign-in for `Directory` accounts until they are set back to `Local` or `Inherit`.

**Privileged ports** are granted by `AmbientCapabilities=CAP_NET_BIND_SERVICE` in the unit. Do
not also `setcap` the binary — the unit already covers it, and a stale file capability survives
upgrades in ways the unit does not.

### The password blocklist

When the password policy has **Check the bundled blocklist** on (it is on for a new install, and
off after an upgrade until an administrator turns it on or applies the NIST SP 800-63B preset), a
new password is refused when it is on the list in
`/opt/modularca/password-blocklist/bundled-blocklist.txt`. The check happens in the service's own
process: no password and no hash of one leaves the host, and nothing is fetched.

- **What ships is a starter list**, about 2,600 of the most common choices (number and keyboard
  runs, "password" and its variants, account names and defaults, seasons and years, the product's
  name, stock phrases). It is not a corpus of compromised passwords.
- **Matching** ignores case and Unicode compatibility forms. A password is refused when it equals
  an entry, or is one entry, or any one or two characters, repeated end to end.
- **The file is read once**, on first use after a start, into memory. It is a program file:
  root-owned, replaced by every upgrade. Do not edit it; your edits would be lost and a restart
  would be needed to see them.
- **To add your own list**, put a file in `/opt/modularca/config/password-dictionaries/` (one
  password per line, or one hex SHA-256 per line with `dictionaryIsHashed`), readable by the
  service account, and name it with `PUT /api/v1/admin/password-policy` (`dictionaryPath`, the
  file name only). It is checked **in addition to** the bundled list, not instead of it, and it
  survives upgrades and travels in backups with the rest of `config/`. This is the place for a
  large list of compromised passwords.
- **To use only your own list**, turn "Check the bundled blocklist" off and keep `dictionaryPath`.
- **If the bundled file is missing** (a damaged install), passwords can still be set, nothing is
  checked against it, and the console says so on the password policy card and under System
  Health. Reinstalling the release puts it back.

## Two units: the signer apart from the node

By default one process holds everything, keys included. The hardened shape runs the keys in a
second unit, `modularca-signer.service`, under its own user: it holds `keystores/`, the keystore
passwords and any PKCS#11 session, and answers the node over gRPC with mutual TLS on loopback.
The node (`modularca.service` with `--role node`) then holds no key and no keystore password;
each side pins the other's public key, and there is no trust-store lookup.

The signer reads its settings from its own directory, `/opt/modularca/signer/`, which belongs to
`modularca-signer` and which the node can neither read nor write. The packaged unit says so:
`--signer-dir /opt/modularca/signer`. From there it reads `signer.yaml` (its settings only),
`db.yaml`, `keystore.yaml` and its identity files, and writes its logs to `signer/logs/`. It reads
nothing under `config/`. The node keeps `config/` to itself, and nothing the node writes, its
console's settings pages included, can change what the signer loads.

**The signer's keystore events reach the audit trail through the node.** The signer cannot write
to the audit database (its `db.yaml` holds the application database only), so it records what
happens to its keystores (loaded at each start, a keystore created, a key appended for a new CA
or SSH CA key, a signature or pin that did not verify) in `signer/audit-journal/`, one
`keystore-audit-<date>.jsonl` per day, owner-only. The node's control role reads that journal
over the signer channel, a few seconds after it starts and then every minute, and writes each
event into the audit trail as a `Keystore…` row by `system-signer` marked `DeliveredBySigner`
(rows replayed from the node's own `logs/` are by `system-bootstrap`). A keystore the signer
could not decrypt at unlock, because a passphrase is wrong or a file is damaged, is among them as
`KeystoreUnlockFailed`; it names the keystore and never a passphrase. A command-line `--backup` or
`--restore` run as the signer with `--signer-dir` writes to the same journal, and arrives as a
`BackupCreated` or `BackupRestored` row by `system-signer` with its exit code and archive name.
While the node, the signer or the audit database is away the events wait in the journal and are
recorded afterwards, in order, each once. The call only reads: the node cannot remove or change
a journal line, and keeps its own note of how far it has read in `config/signer-audit-cursor.json`
(delete it and the node reads the journal again from the beginning, recording nothing twice).
The journal is never pruned by the product and holds no secret; it grows by a few lines per
signer start and per key, so leave it, or archive files older than your audit retention if you
must. Events an earlier build wrote to `signer/logs/bootstrap-audit-*.jsonl`, which nothing read,
are moved into the journal at the signer's first start on this version and delivered with the
rest. A signer still on the shared layout (no `--signer-dir`) has no journal: its events go to
`logs/` as before, where the node replays them at its next start if the signer's account can
write there. A single process (no separate signer) writes its keystore events to
`logs/bootstrap-audit-*.jsonl` and, given an audit database, records each in the audit trail as
it happens, by `system-bootstrap`; the file is renamed `.replayed` at the next start, when
nothing in it is recorded a second time.

Do this after the first install has completed its wizard as a single process, so the keystores
and `config/keystore.yaml` exist.

1. Create the signer's user and its directory, and give it the keys and its files. The node keeps
   everything else, and `config/` stays `modularca`'s alone.

       sudo useradd --system --home /opt/modularca --shell /usr/sbin/nologin modularca-signer
       sudo systemctl stop modularca
       cd /opt/modularca
       sudo chown -R modularca-signer:modularca-signer keystores
       sudo chmod 0700 keystores
       sudo install -d -o modularca-signer -g modularca-signer -m 0700 signer
       sudo install -o modularca-signer -g modularca-signer -m 0600 config/keystore.yaml signer/keystore.yaml
       sudo install -o modularca-signer -g modularca-signer -m 0600 config/db.yaml signer/db.yaml
       sudo rm config/keystore.yaml

   The signer uses only the `App:` section of its `db.yaml`; you may delete `Audit:` from its copy.
   If the database password later changes (`modularca-migrate`, a rotation), update both copies.

2. Write the signer's settings, `signer/signer.yaml`. It has the shape of `config.yaml` and holds
   only what the signer reads; relative paths resolve against `signer/`:

       sudo -u modularca-signer tee signer/signer.yaml >/dev/null <<'EOF'
       Signer:
         Listen: "127.0.0.1:8446"
         ServerCertificate: "signer-server.pfx"
         IdentityCa: "signer-identity-ca.pfx"
       EOF
       sudo chmod 0600 signer/signer.yaml

   An HSM is configured here, not in the node's `config.yaml`: move any `Hsm:` section (and a
   `Schema:` or `Logging:` you changed) from `config.yaml` into `signer.yaml`, and delete it from
   `config.yaml`. The node with a remote signer never reads `Hsm:`, and the PIN then lives only in
   the signer's directory. The console's Settings page still shows the signer's HSM settings: the
   signer reports whether its HSM is on, the module path, the slot and the key labels in its
   health answer (the pod's signer does the same), and never the PIN or a key id.

3. On the signer, create the identity CA and the signer's server certificate, then issue the
   node its client certificate:

       cd /opt/modularca
       sudo -u modularca-signer ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --init-identity
       sudo -u modularca-signer ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --issue-node-identity /tmp/node-identity

   The first writes `signer/signer-identity-ca.pfx` and `signer/signer-server.pfx`, owner-only. The
   second writes `/tmp/node-identity/signer-client.pfx` and `signer-pin.txt` and prints two things:
   the `PinnedClientSpki` for the signer, and the `Signer:` section for the node. (`--apply`, which
   writes the two halves into the two files itself, is the pod's: it needs one account that can
   write both `config/` and `signer/`, and here they belong to two.)

4. Configure both sides. The signer side, in `signer/signer.yaml` (`sudo -e` keeps its owner and
   mode):

       Signer:
         Listen: "127.0.0.1:8446"
         ServerCertificate: "signer-server.pfx"
         IdentityCa: "signer-identity-ca.pfx"
         PinnedClientSpki: "<printed by --issue-node-identity>"

   The node side, in `config/config.yaml`, after moving the node's certificate into place. This is
   everything the node needs to know about the signer, the address it dials and the server key it
   pins, and it stays in the node's own file:

       sudo install -o modularca -g modularca -m 0600 /tmp/node-identity/signer-client.pfx /opt/modularca/config/
       sudo rm -rf /tmp/node-identity

       Signer:
         Mode: "Remote"
         Endpoint: "https://127.0.0.1:8446"
         ClientCertificate: "config/signer-client.pfx"
         PinnedServerSpki: "<the contents of signer-pin.txt>"

5. Point the node's unit at the node role, then start the node and the signer. The signer's unit
   is already installed, not enabled, with `--signer-dir /opt/modularca/signer` on its `ExecStart=`
   and `ReadWritePaths=` naming `keystores/` and `signer/` only: `install.sh` puts it in
   `/etc/systemd/system/`, the `.deb` in `/lib/systemd/system/` (its source is
   `deploy/modularca-signer.service` in the archive). Do not copy it into `/etc/systemd/system/` on
   a `.deb` install; a copy there overrides the packaged one.

       sudo mkdir -p /etc/systemd/system/modularca.service.d
       printf '[Service]\nExecStart=\nExecStart=/opt/modularca/ModularCA.API --role node\n' \
           | sudo tee /etc/systemd/system/modularca.service.d/role.conf
       sudo systemctl daemon-reload
       sudo systemctl start modularca
       sudo systemctl enable --now modularca-signer

   The signer unit is ordered after the node. At boot and after an upgrade, the node's control role
   applies migrations before it reports ready, and the signer starts after that. A signer started
   on its own waits for those migrations in-process.

   `journalctl -u modularca-signer` shows where the signer read its settings from, the listener
   and the pins it holds; `/health/ready` on the node shows the signer as a step. While the signer
   is down the node answers 503 on every enrollment endpoint with "The signer is unreachable" and
   reconnects on its own. Because the signer starts after the node, the node starts without the
   secrets the signer wraps and reads them once the signer answers, reporting itself not ready
   until then; "The pod", below, says what that means.

Backups taken by the node's scheduled job go through the signer and keep working. The
command-line `--backup` and `--restore` read the keystore files directly, so on a split
install run them on the signer host as the signer's user, with `--role signer --signer-dir
/opt/modularca/signer` so they find its `keystore.yaml`. Run that way they record themselves in
`signer/audit-journal/`, and the node writes a `BackupCreated` or `BackupRestored` audit row by
`system-signer` when it next reads the journal. On one host that user can neither
read the node's backup key (`config/backup.key` or `config/backup-password.key`) nor write
`backups/`, so there the scheduled or console backup is the one that works as installed, and
the console's restore is the one restore that does ("On a split install" under "Restoring onto
the same host"). The node's client certificate lives one year; reissue it with `--issue-node-identity` and replace the
file and the pin, or rotate the whole identity as the next section describes.

### Rotating the channel identity

`--rekey-identity` replaces the identity CA, the signer's server certificate and the node's client
certificate without a moment in which one process refuses what the other presents. It is the way
to replace the channel's keys on an install where the node and the signer do not start together
(`--init-identity --force` followed by `--issue-node-identity --apply` is safe only where they do,
as in the pod). Each side's pin setting holds a set during the rotation: `Signer.PinnedServerSpki`
and `Signer.PinnedClientSpki` take several pins separated by commas, and a single pin, the form
every existing configuration holds, is a set of one.

It runs in three steps. Restart both processes, in either order, after each step and before the
next. A step can be left for days.

1. `prepare` writes a new identity CA, server certificate and client certificate beside the live
   ones, as `signer-identity-ca.pfx.next`, `signer-server.pfx.next` and `signer-client.pfx.next`,
   then adds the new server pin to the node's `PinnedServerSpki` and the new client pin to the
   signer's `PinnedClientSpki`. After the restarts each process still presents its old certificate
   and also accepts the other's new one.
2. `promote` gives each `.next` file the live name in one replace and keeps the file it replaces
   as `.bak`. After the restarts each process presents its new certificate, which the other
   already accepts.
3. `finish` removes the old pins from both sets. After the restarts the old certificates are
   refused.

Each step writes both sides, so it is given the node's `config.yaml` with `--apply`, and is run by
an account that can write `config/` and `signer/`:

    cd /opt/modularca
    sudo ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --rekey-identity prepare --apply /opt/modularca/config/config.yaml
    sudo chown modularca-signer:modularca-signer signer/signer-identity-ca.pfx.next signer/signer-server.pfx.next
    sudo chown modularca:modularca config/signer-client.pfx.next
    sudo systemctl restart modularca-signer modularca

    sudo ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --rekey-identity promote --apply /opt/modularca/config/config.yaml
    sudo systemctl restart modularca-signer modularca

    sudo ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --rekey-identity finish --apply /opt/modularca/config/config.yaml
    sudo systemctl restart modularca-signer modularca

On the packaged install the two directories belong to two accounts, so the steps run as root, and
the `.next` files root wrote are given to their accounts before `promote` makes them the live files
(the `chown` lines above). The configuration files are rewritten in place and keep their owners.
In the pod, where one account writes both volumes, run the steps in a one-off container with the
same mounts as the `node-identity` init container, then restart the pod.

- **Repeating a step** that is done changes nothing and says so. A step stopped part way (a crash,
  a kill) leaves both processes able to start and admit each other; run it again to complete it.
- **Out of order** is refused and changes nothing: `promote` with nothing prepared, `finish` while
  `.next` files remain, `prepare` while a promoted rotation is not finished.
- **Keys.** The new identity keeps the algorithm of the current server certificate.
  `--identity-key ecdsa-p256` or `--identity-key ecdsa-p384` chooses (also with `--init-identity`);
  nothing else is accepted. A post-quantum (ML-DSA) identity is not offered yet: the Windows TLS
  stack fails the handshake on an ML-DSA-signed certificate before the pin can be checked.
- **The record.** Each step leaves a `SignerIdentityRotated` event in `signer/audit-journal/`, which
  the node writes into the audit trail. At each start the signer also writes a `KeyOperation`
  record to its issuance journal when the key of its server certificate or the set of client keys
  it admits differs from the last such record, so the journal says which peer was admitted when.
- Run `finish` only once both processes have restarted after `promote`: a process still running
  on its old certificate is refused by a peer that restarts after `finish`.

### Moving an existing split install onto the signer's directory

A split install made before `--signer-dir` reads `config/config.yaml`, `config/db.yaml`,
`config/keystore.yaml` and `config/signer-*.pfx`, in the directory the node owns. Until it moves,
the signer says so in a warning at every start. The packaged unit already names
`/opt/modularca/signer`: while that directory does not exist the signer reads `config/` as before
(and warns that the directory is missing), so an upgrade does not stop it. To move it:

1. Create the directory and let the signer copy what it reads into it. The signer's account can
   still read the shared files; the copy writes `signer.yaml` with only the signer's sections (its
   half of `Signer:`, `Hsm:`, `Schema:`, the logging levels), `db.yaml` with only the application
   database, `keystore.yaml` and the identity files, all owner-only, and changes nothing in
   `config/`:

       cd /opt/modularca
       sudo install -d -o modularca-signer -g modularca-signer -m 0700 signer
       sudo -u modularca-signer ./ModularCA.API --role signer --signer-dir /opt/modularca/signer --migrate-signer-dir

2. Read `signer/signer.yaml` before the signer does (`sudo cat`). It was copied from a file the
   node could write, so check `Hsm.ModulePath`, `Signer.PinnedClientSpki` and `Signer.Listen`
   against what you set.

3. Point the unit at the directory. A `.deb` install has the flag once upgraded to this build
   (`systemctl cat modularca-signer` shows it). A tarball install keeps a unit you edited ("The systemd
   unit a tarball upgrade keeps"); give it the flag with a drop-in, which is harmless where the
   flag is already there:

       sudo mkdir -p /etc/systemd/system/modularca-signer.service.d
       printf '[Service]\nExecStart=\nExecStart=/opt/modularca/ModularCA.API --role signer --signer-dir /opt/modularca/signer\nReadWritePaths=-/opt/modularca/signer\n' \
           | sudo tee /etc/systemd/system/modularca-signer.service.d/signer-dir.conf
       sudo systemctl daemon-reload
       sudo systemctl restart modularca-signer

   `journalctl -u modularca-signer` now names `signer/signer.yaml` and no longer warns.

4. Take the signer's files and access away from the node's directory:

       cd /opt/modularca
       sudo rm config/keystore.yaml config/signer-server.pfx config/signer-identity-ca.pfx
       sudo chgrp modularca config config/config.yaml config/db.yaml
       sudo chmod 0700 config
       sudo chmod 0600 config/config.yaml config/db.yaml

   Remove `Hsm:` and the signer's half of `Signer:` (`Listen`, `ServerCertificate`,
   `PinnedClientSpki`, `IdentityCa` and their passwords) from `config/config.yaml`; the node never
   reads them. Restart the node. (The pod does all of this itself, in `--issue-node-identity
   --apply`, because there one account can write both directories. Here they belong to two
   accounts and you do it by hand; `signer/keystore.yaml` is then the only copy of the keystore
   passphrases, so keep `signer/` in your backups.)

To go back, stop the signer, remove `--signer-dir` from its unit (or the drop-in) and restore the
files and the group read of step 1 above as they were.

### Ownership on a split install, and what upgrades keep

| Path | Owner | Mode | |
|---|---|---|---|
| `/opt/modularca` and the program files | `root:root` | `0755` / `0644` | neither account can replace a binary |
| `keystores/` and its files | `modularca-signer` | `0700` / `0600` | the node cannot read them |
| `signer/` and everything in it | `modularca-signer` | `0700` / `0600` | the signer's settings, identity and logs; the node can neither read nor write them |
| `config/`, `logs/`, `backups/`, `updates/` and their files | `modularca` | `0700`, `0750`, `0700`, `0700`, owner-only | the node's alone, as for a single process |

`install.sh` and the `.deb` keep all of it on every run: they give the program files to root and
never change the ownership, mode or contents of `config/`, `keystores/`, `logs/`, `backups/` or `updates/` once
they exist. They never create, copy into, chown or chmod `signer/`, and warn when it belongs to
anyone but `modularca-signer`. Each says so when it finds `keystores/` owned by `modularca-signer`.
An install upgraded by a 0.4.0 pre-release installer before this was fixed had all of it handed
back to `modularca`: check with `ls -la /opt/modularca/keystores /opt/modularca/signer` and repeat
step 1 if so.

**What the node can still reach on one host.** It cannot read the keys or anything in `signer/`,
cannot write anything the signer reads, and cannot replace the binaries the signer runs. It shares
the application database with the signer, as the same role: it can change the rows the signer
reads there (keystore rows, which the keystore's pin MAC and file signatures guard, ceremonies,
which the signer verifies) and the signer's audit rows. It can make itself unreachable to the
signer or fill the disk the two share. And a signer still on the shared layout (one that warns at
start) reads the node's `config/`, where the node can change `Hsm.ModulePath` (a library the
signer loads), `Signer.PinnedClientSpki` and `Signer.Listen` and so get code run in the signer at
its next start: move it as above.

### A factory reset on a split install

`--reset --force --confirm-db-name <database-name>` drops the application database's tables and
then deletes the files that belonged to them. With the signer apart, some of those files are the
signer's, and the reset removes only what the account running it can reach and was told about:

| File | Removed by the reset when |
|---|---|
| `keystores/ca-certs.keystore`, `ca-trust.keystore`, `ssh-ca.keystore` (and `ssh-ca.keystore.creating`) | the account running it can read and write `keystores/` |
| `keystore.yaml` and `db.yaml` in the signer's directory | the reset is run with `--role signer --signer-dir <dir>`, the directory exists and the account can write it. Nothing else in that directory is touched |
| everything `--reset` removes from `config/` on any install | always |

Stop both units first. The node's user (`modularca`) can read `config/db.yaml` but neither
`keystores/` nor `signer/`; the signer's user can read those but not `config/`. Run as the node's
user, the reset therefore drops the tables, cleans `config/`, and ends by listing the signer's
files it left under **ACTION REQUIRED**:

    sudo systemctl stop modularca modularca-signer
    sudo -u modularca /opt/modularca/ModularCA.API --reset --force --confirm-db-name <database-name>
    sudo rm -f /opt/modularca/keystores/ca-certs.keystore /opt/modularca/keystores/ca-trust.keystore \
               /opt/modularca/keystores/ssh-ca.keystore /opt/modularca/keystores/ssh-ca.keystore.creating \
               /opt/modularca/signer/keystore.yaml /opt/modularca/signer/db.yaml

Remove exactly those and nothing else. A keystore file left without its database row keeps the
next signer locked. The signer's `db.yaml` is its copy of the application database's connection
settings: it holds the old application role's password, which the next install replaces, so a
copy left there is of no use to the next signer and goes the way `config/db.yaml` does.
**Leave `signer/journal/` and `keystores/journal.keystore` where they are**:
the old instance's journal is kept on purpose, and the next instance's signer sets both aside
itself at its first start (see "The signer's issuance journal"). `signer.yaml`, the signer's
identity files and `audit-journal/` belong to the host and not to the instance, and are left too.

An account that can reach both sides (a container that mounts the node's and the signer's
volumes, for instance) may add `--role signer --signer-dir <dir>` to the reset instead: it then
deletes `<dir>/keystore.yaml` and `<dir>/db.yaml` itself and says so. The reset still reads its
own database connection from `config/db.yaml`. A signer directory the reset was not given is
never touched, even at the default path, and one on another host or in a volume that is not
mounted cannot be: the closing list names what to remove there by hand.

The next install is made as a single process (the wizard writes `keystores/` and
`config/keystore.yaml` as the node's user, so give `keystores/` back to `modularca` first), and is
split again by the steps at the top of this section. The signer's directory still holds
`signer.yaml` and the identity files, so only part of those steps is left to do: give
`keystores/` to the signer again and put the new `keystore.yaml` and `db.yaml` into `signer/`
(step 1, or the command below), skip step 2 unless the new install's HSM settings differ (then
edit `Hsm:` in `signer/signer.yaml` to match), and issue the node its identity again and pin it on
both sides (steps 3 and 4: `--init-identity` finds the identity it made before and changes
nothing, and the node's client certificate went with `config/`).

`--migrate-signer-dir` writes the two missing files itself, as the signer's account, while it can
still read `config/`:

    sudo -u modularca-signer /opt/modularca/ModularCA.API --role signer --signer-dir /opt/modularca/signer --migrate-signer-dir

A directory that holds `signer.yaml` and lacks `keystore.yaml`, `db.yaml` or both is completed:
the missing files are written from `config/`, and `signer.yaml` and everything else there is left
byte for byte as it was. The command first reads the existing `signer.yaml` and refuses, having
written nothing and naming what disagrees, when completing the directory would leave a signer
that cannot work:

- `Hsm:` in `signer.yaml` (`Enabled`, `ModulePath`, `SlotId`, `Pin`, `KeyMappings`) differs from
  `config/config.yaml`: the signer would look for the new install's keys somewhere else. The
  message names the keys that differ and never a value.
- A `keystore.yaml` or `db.yaml` still in the directory differs from the one it would write: it is
  the old install's, and is never overwritten. Remove it.
- An identity file under `config/` (`signer-server.pfx`, `signer-identity-ca.pfx`) is not the file
  of that name in the directory, or `signer.yaml` names another file for it.
- `signer.yaml` cannot be read.

`Signer.Listen`, `Signer.PinnedClientSpki`, `Schema:` and the logging levels in the kept
`signer.yaml` may differ from `config/config.yaml`; the signer goes on reading its own file and the
command lists which differ. The old node's pin is replaced when the node's identity is issued
again. A directory that holds some of the files and no `signer.yaml` is still refused.

## Three processes: signer, control, enrollment and validation

The node itself splits into roles, and a process runs any subset: `--role control`,
`--role enrollment,validation`, `--role node` (the three together, the two-unit shape above).
Each role hosts only its own controllers, so an inactive role's paths do not exist on that
process (404, no sign-in prompt), and only its own background work:

| Role | Serves | Runs |
|---|---|---|
| `control` | the console and setup wizard, the admin, auth, user and account API, `/health` | every scheduled job that mutates (CRL publishing, LDAP, renewals, backups, audit retention, TLS renewal) and every startup write (migrations, repairs, policy sync) |
| `enrollment` | ACME, EST, SCEP, CMP, MSAE, token and integration enrollment, the TSA, `/health` | the protocol cleanup jobs, under their own scheduler lease |
| `validation` | CRL, OCSP, AIA and CA certificates on HTTPS and on the plain-HTTP port, `/health` | nothing scheduled; OCSP is signed through the signer |

The layout this is for is three processes: the signer, the control plane, and one process
running enrollment and validation. Why one would do it: the enrollment process parses five
protocols, CMS and Kerberos from the network, and is the one most likely to be reached by an
attacker; on its own it holds no console, no admin API and no key, and a compromise there
cannot reach the ceremonies, the backups or the user database except through the database
permissions it has. The control plane can then sit on the admin network only, be restarted
for maintenance without interrupting issuance or OCSP, and be the one place migrations and
scheduled writes happen. Validation can be scaled on its own for CRL and OCSP load, since it
needs only the database and the signer.

Every node process reads the same `config.yaml` shape, so each host gets its own install with
the same database, which holds the wrapped `JWT.Secret` (a token the console issued must verify
on every host's `/health/ready`; `MODULARCA__JWT__SECRET` in one host's environment overrides it
there, so set it on no host or the same on every host), and a `Signer:` section pointing at the
signer. Two
node processes cannot share one install directory on one host: they would bind the same
ports. The signer's `Signer.Listen` (in `signer/signer.yaml`) must then be reachable from the enrollment and validation
hosts (not loopback), and each of them needs its own client certificate from
`--issue-node-identity`; the pinning works the same.

1. Complete the first install as a single process and split the signer out as above.

2. On each node host, select the role with a unit drop-in. The examples are in
   `/opt/modularca/deploy/dropins/`; `--role` on the command line wins over `Roles:` in
   `config.yaml`, so the config file can be shared across hosts unchanged.

       # control host
       sudo mkdir -p /etc/systemd/system/modularca.service.d
       sudo cp /opt/modularca/deploy/dropins/role-control.conf /etc/systemd/system/modularca.service.d/role.conf

       # enrollment + validation host
       sudo mkdir -p /etc/systemd/system/modularca.service.d
       printf '[Service]\nExecStart=\nExecStart=/opt/modularca/ModularCA.API --role enrollment,validation\n' \
           | sudo tee /etc/systemd/system/modularca.service.d/role.conf

       sudo systemctl daemon-reload && sudo systemctl restart modularca

   `role-enrollment.conf` and `role-validation.conf` are there for a host that runs one of
   the two alone.

3. Route by path in front of them, or by name with the ingress role (next section).
   `deploy/nginx-modularca-split.conf` is an nginx example of this table; it ends TLS, so read
   its header for what that means for client certificates and the nodes' trusted proxies.

   | Host | Path prefixes |
   |---|---|
   | control | `/` (it redirects to `/public/`), `/admin`, `/user`, `/public`, `/docs`, `/setup`; the console's sign-in pages `/login`, `/banner`, `/claim`, `/mfa-setup`, `/mfa-verify`, `/mfa-callback`; `/auth` (sign-in, refresh, step-up, TOTP, passkeys and mTLS sign-in, which the console calls without `/api/v1`); `/api/v1/auth`, `/api/v1/admin`, `/api/v1/user`, `/api/v1/account`, `/api/v1/me`, `/api/v1/setup`, `/api/v1/version`, `/api/v1/public/info`, `/api/v1/public/csp-report` |
   | enrollment | `/acme`, `/est`, `/.well-known/est`, `/scep`, `/cmp`, `/msae`, `/tsa`, `/api/v1/acme`, `/api/v1/est`, `/api/v1/scep`, `/api/v1/cmp`, `/api/v1/msae`, `/api/v1/public/enroll`, `/api/v1/public/tsa`, `/api/v1/integration` |
   | validation | `/ca`, `/crl`, `/ocsp`, `/ssh`, `/api/v1/public/ca`, `/api/v1/public/crl`, `/api/v1/public/ocsp`, `/api/v1/public/ssh` |

   `/health` and `/metrics` are on every process: route them to the one you mean to ask. A
   path sent to a process that does not run its role answers 404. The CDP and AIA URLs already
   in issued certificates point at the public domain, so the validation host is the one that
   must answer there on plain HTTP. The mTLS sign-in name and the EST client-certificate name
   are served by the process that hosts control and enrollment ("The ingress in front of nodes"
   says why).

`/health` on any process lists the roles it runs; `/health/ready` reports, per role, what it
needs and whether it has it: validation the signer reachable, enrollment the signer unlocked,
control the database. A process without the control role refuses to start an unconfigured
install, because the wizard is the control plane's.

## Compose: one host, one process

`deploy/compose/compose.yaml`, in the source repository, runs ModularCA and a PostgreSQL 16
server on one host, with every role in one process. It is the shortest way to a working CA, and enough for a small install. It
works with Docker Compose and with `podman compose`.

    cd deploy/compose
    cp .env.example .env        # set POSTGRES_PASSWORD in it
    docker compose up -d
    docker compose logs modularca | grep -i "setup token"

Then open `https://<host>:8443`. The certificate is a temporary one made for setup: compare its
fingerprint with the one in the log before going on. The wizard asks for:

- **The token** from the log.
- **The database.** Host `db`, port 5432, superuser `postgres`, the password from `.env`, TLS
  left on "Require". The superuser is used once, to create the two databases and their roles.
- **The public name** clients will use for this host. ACME, passkeys and the web certificate are
  all bound to it, so choose the real one.
- **Whether more than one person will administer the CA.** "Just me" starts key ceremonies off
  and lets you approve your own certificate requests, since a lone administrator could never get
  either approved by someone else. Settings and the dashboard say so once a second system
  super-administrator exists.
- **Ports.** Keep 8443 and 8080, or change the `ports:` mappings in `compose.yaml` to match.

The wizard stops the process after the database step and again at the end. The `restart:` line
in `compose.yaml` brings it back each time; wait a few seconds and reload the page.

Things to know:

- **The instance is the six named volumes**: `db`, `config`, `keystores`, `logs`, `backups` and
  `journal`, which Compose creates as `modularca_db` and so on. `docker compose down` keeps them.
  `docker compose down -v` deletes the CA. `journal` is the signer's issuance journal, mounted on
  `/opt/modularca/signer/journal`: copy it off on its own, and never put it back with the others
  when you put the database back ("The signer's issuance journal").
- **Which build runs** is `MODULARCA_IMAGE` in `.env`. Unset, it is the version `compose.yaml`
  is written for, `ghcr.io/dilenex/modularca:<version>`, whose healthcheck and volumes the file
  matches; not `latest`. Only a release tagged on GitHub publishes an image, release candidates
  included (`0.5.0-rc.1` publishes `:0.5.0-rc.1`); a development build has none, so build it as
  "Check the image first" under the pod below says and set `MODULARCA_IMAGE` to your tag. Set
  `MODULARCA_IMAGE=ghcr.io/dilenex/modularca:<version>` to run another.
- **Backups land in the `backups` volume**, on the same host as everything else. Copy them off
  it. A restore on another host also needs the backup key or password and the keystore's
  secondary passphrase, both of which live in the `config` volume: keep a copy of those too, or
  the archives cannot be opened.
- **Keep the database and the image's client tools at the same major version.** The image
  carries `pg_dump` 16 to match `postgres:16`. For a newer server, build the image with
  `--build-arg PG_MAJOR=17`.
- **The database connection is encrypted but not verified.** It never leaves the private network
  compose creates. Give PostgreSQL its own certificate if you move it to another host.
- **ACME clients on a private network need one switch turned on.** http-01 validation refuses
  private addresses by default, and a request for one fails with "Refusing to validate challenge
  against private address". The wizard asks when you tick ACME: answer "Yes, on a private
  network". Unattended, set `Acme.AllowPrivateAddressValidation: true` in `bootstrap.yaml`.
  Afterwards, and for any CA created later, open the CA's ACME cell on the Protocol Config
  page of the console (`/admin/authorities/protocols`) and turn on "Allow Private Address Validation
  (HTTP-01)". Leave it off for a CA that validates names on the public internet: with it on,
  whoever can request a certificate can make the server fetch from addresses inside your network.
- **To install unattended**, put a `bootstrap.yaml` and a `setup-database.yaml` in the `config`
  volume before the first start (each has an `.example` under `config/`). The container then
  bootstraps without the wizard. The first administrator's password is not printed: read it with
  `docker compose exec modularca cat config/initial-admin-password`, or give `bootstrap.yaml` a
  claim token hash instead (see "Things worth knowing before the first production start").
  A file without an `IssuingCA` section still gets an Issuing CA (see "The Issuing CA").
  Set `HttpsApi.PublicDomain` in `bootstrap.yaml` to the name clients will use. Left out, it is
  the first DNS name under `HttpsApi.SANs` that is not `localhost`, and `localhost` when there
  is none, which only works from the host itself.
- **To upgrade**, take a backup first; going back means restoring it. Set `MODULARCA_IMAGE` in
  `.env` to the new version, then run the new version's check with the node stopped, since its
  dry run holds the migrations' locks; it changes nothing:

      docker compose stop modularca
      docker compose run --rm modularca --upgrade-check

  If it ends `UPGRADE CHECK: PASS`, `docker compose up -d`: migrations run when the new version
  starts. If it refuses, set `MODULARCA_IMAGE` back and `docker compose up -d` the old version.
  `docker compose run --rm modularca --upgrade-check --read-only` runs beside the serving node
  and does not rehearse ("Checking beside a running service").
- **`docker compose ps` says whether the node is up.** The `modularca` service has a healthcheck,
  the node's own exec check (the image has no `curl`): `--role node --check-ready --live`, every
  30 seconds with a 10 second timeout, three failures to "unhealthy", and a 16 minute start
  period that covers `Schema.WaitSeconds`. It asks the loopback-only health port that
  `compose.yaml` sets with `MODULARCA__HEALTH__LOOPBACKPORT` (8081, inside the container and
  published by nothing; "The health port" under the pod below describes it), so it keeps working
  if the main listeners take the PROXY protocol. "healthy" means the process is up and
  answering, not that every check passes. For that, run the readiness check, which exits 0 only
  when the database answers and the keys are unlocked:
  `docker compose exec modularca /opt/modularca/ModularCA.API --role node --check-ready`.
  Until setup is finished (the wizard, or a headless bootstrap) there is no node to ask, so the
  service shows "starting" and, once the start period is over, "unhealthy"; that is expected, and
  nothing restarts the container for it. Keep 8081 clear of the ports you give the wizard, or
  change the variable.

For the signer in its own container, holding the keys where the node cannot read them, use the
pod below.

## The pod: node and signer as two containers

The container tier is the two-unit shape above with the units as containers from one image,
sharing only the pod's loopback. `deploy/container/modularca-pod.yaml` is a Kubernetes pod
manifest that Podman runs directly:

    podman kube play deploy/container/modularca-pod.yaml
    podman kube play --down deploy/container/modularca-pod.yaml

The same file is a plain Pod on Kubernetes, or the template of a one-replica Deployment: the
signer is a sidecar and scales with the node, not apart from it.

**Check the image first.** Every container in the file names the version the file is written
for, `ghcr.io/dilenex/modularca:<version>`, the VERSION of the tree you took it from. Only a
release tagged on GitHub publishes an image, release candidates included (`0.5.0-rc.1` publishes
`:0.5.0-rc.1`). A development build publishes none: build the image from the Linux archive of the
same build, from the repository root,

    podman build -f deploy/container/Containerfile --build-arg DIST=dist/modularca-<version>-linux-x64.tar.gz -t modularca:<version> .

and put your tag on every `image:` line (for compose, in `MODULARCA_IMAGE`). To run another
version, change every `image:` line to it, the same for all, before the first `podman kube play`,
and again for each upgrade.

Before the first start, put into the `modularca-config` volume what a headless bootstrap needs:
`bootstrap.yaml` and `setup-database.yaml` (each has an `.example` under `config/`). Nothing
else is ever needed. Name the node in `bootstrap.yaml` with `HttpsApi.PublicDomain`, the
hostname clients will use; bootstrap writes `config.yaml` itself and replaces one that is
already there. If one person will administer the
instance, set `Administration.MultipleAdministrators: false` in `bootstrap.yaml`: key ceremonies
then start off for the instance and the first space, where a lone administrator could never get
one approved, and a system super-administrator may approve their own certificate requests. Left
out, ceremonies start on and self-approval off. To hand the first administrator over by claim token
rather than a generated password, set `Administration.ClaimTokenSha256`. Four init containers run every start and find their
work done after the first:

1. **bootstrap** completes the first install as a single process, because bootstrap writes the
   keystore locally and there is nothing to split until it exists. It does not print the initial
   administrator's password, since under Quadlet this container's log is the journal. By default
   the password is in the config volume, readable by the image's account only:
   `podman exec modularca-node cat /opt/modularca/config/initial-admin-password`. Sign in, change
   it when asked, and the node deletes the file. To provision an instance without anyone on the
   host ever seeing a password, put `Administration.ClaimTokenSha256` in `bootstrap.yaml` instead
   and give the token to its administrator, who claims the account at `/claim` (see "Things worth
   knowing before the first production start"). For a claim that expired unused:
   `podman exec modularca-node /opt/modularca/ModularCA.API --issue-claim-token superadmin`.
   Before it exits it writes its audit records (the keystore writes, the setup choices, the
   claim) into the audit database itself, as every bootstrap does on any install type, so they
   do not depend on its `logs/`, which this container does not keep. If the audit database
   refuses the write, it prints a `[WARNING]` and moves the queued file into
   `config/audit-pending/` in the config volume (owner-only; it holds names and choices, never a
   secret), and the node writes those records into the audit trail when it starts, each once.
   The same holds on every install type: a bootstrap whose audit write is refused leaves the
   records in `config/audit-pending/`, not in `logs/`.
2. **signer-dir** fills the signer's own directory, the `modularca-signer-config` volume mounted
   at `/opt/modularca/signer`, from what bootstrap wrote: `signer.yaml` with only the sections
   the signer reads (its half of `Signer:`, `Hsm:`, `Schema:`, the logging levels), `db.yaml`
   with only the application database, and `keystore.yaml`. It is `--role signer --signer-dir
   /opt/modularca/signer --migrate-signer-dir`, the command "Two units" uses. Once the directory
   holds those files it exits without reading them from `config/` again, so nothing the node
   later writes there reaches the signer. After a factory reset given the signer's directory
   (which deletes `keystore.yaml` and `db.yaml` there and keeps `signer.yaml`), it writes those
   two again from the new install and leaves `signer.yaml` untouched; **node-identity** then pins
   the new node. It stops the pod, having written nothing, when the kept `signer.yaml` names other
   HSM settings than the new install, when a file still there is another install's, or when the
   directory holds some of the files and no `signer.yaml` ("A factory reset on a split install"
   lists the cases).
3. **signer-init** creates the signer's identity CA and server certificate in its directory. On
   later starts it finds them, checks that they belong together, and exits without changing
   anything. It never replaces an existing CA (only `--force` does), and it stops the pod when
   what it finds is partial or inconsistent: one file without the other, a file it cannot open,
   or a server certificate the CA did not issue, that has expired, or that names another host.
4. **node-identity** issues the node its client certificate into the config volume and writes
   each half of the channel where its process reads it: the node's (`Mode`, `Endpoint`,
   `ClientCertificate`, `PinnedServerSpki`) into `config/config.yaml`, the signer's
   (`PinnedClientSpki`) into `signer.yaml`, each file copied beside itself first. It is the one
   container that mounts both volumes. On later starts it checks that the node pins the signer's
   server certificate and the signer pins the node's client certificate, and exits without
   touching either file; after an identity CA was replaced with `--force` it issues and pins the
   node again. Once the pins are in place it also cleans the config volume of what the node never
   reads, each file only after checking the signer's copy: `config/keystore.yaml`, once the
   signer's `keystore.yaml` is byte-identical or holds the same passphrases; and, after an upgrade
   from 0.4.3, `config/signer-server.pfx`, `config/signer-identity-ca.pfx` and, in
   `config/config.yaml`, the signer's half of `Signer:` (`Listen`, `ServerCertificate`,
   `PinnedClientSpki`, `IdentityCa` and their passwords) and `Hsm:`, once the identity in the
   signer's directory opens and is the one both pins match. `config.yaml` keeps the node's half
   (`Mode`, `Endpoint`, `ClientCertificate` and its password, `PinnedServerSpki`) and every other
   section as it was, and is copied beside itself first as `config.yaml.pre-signer-cleanup-*.bak`.
   On the same evidence it scrubs the copies of `config.yaml` kept beside it
   (`config.yaml.*.bak`: `.pre-signer-*`, `.pre-settings-*`, `.mariadb-*`): the same keys go, and
   `Hsm:` too when the signer's `signer.yaml` has its own, or else only `Hsm.Pin`. Everything else
   in each copy stays byte for byte, the copies are written back owner-only, and none is deleted:
   they are your way back to an earlier configuration. The copies `--apply` and the clean-up write
   are made the same way, so no copy in the config volume holds the signer's passwords or the HSM
   PIN. A file that does not check out is left where it is, with a `[WARNING]` in the container's
   log saying why (never what it holds); the pod starts regardless. Later starts find nothing to
   remove and say nothing about it.

Then the two containers start: `signer` with `--role signer --signer-dir /opt/modularca/signer`,
`node` with `--role node`.

The volumes are the security division, not housekeeping:

| Volume | Mounted by | Holds |
|---|---|---|
| `modularca-config` | the node; the init containers | `config.yaml`, `db.yaml` and the node's client certificate. Bootstrap leaves `keystore.yaml` here too, and `node-identity` removes it at the first start once the signer holds its copy. The node writes here while it runs: `config.yaml` when settings are saved or moved into the database (each time with a `config.yaml.pre-settings-*.bak` copy), the web TLS certificate (`api-tls.pfx`) when it is provisioned or renewed, the Data Protection key ring (`dp-keys/`), made at start and rotated, and `signer-audit-cursor.json`, its note of how far it has read the signer's keystore events. Copy it as often as anything else that changes. |
| `modularca-signer-config` | the signer; the init containers | `signer.yaml`, the signer's `db.yaml` and `keystore.yaml`, the identity CA and the server certificate. **The node never mounts it**, so it cannot change what the signer loads (`Hsm.ModulePath`, `Signer.PinnedClientSpki`, `Signer.Listen`). Only the init containers write its settings; the signer's logs go to an `emptyDir` mounted over its `logs/`. The signer writes one thing here, `audit-journal/`: its keystore events (loaded, created, a key appended, a verification failure) wait there, across restarts of the pod, until the node has read them over the signer channel and written them into the audit trail (see "Two units"). **It MUST be in your volume backups**: after the first start the keystore passphrases (`keystore.yaml`) live in this volume and nowhere else, and no backup archive carries them, so losing it loses every keystore. |
| `modularca-keystores` | the signer; bootstrap | The keystores. **The node never sees them**, which is the whole point of the split. |
| `modularca-journal` | the signer | The signer's issuance journal, mounted on `/opt/modularca/signer/journal`. **Never roll it back or restore it with the others**: it is what remembers the revocations a roll-back loses. |
| `modularca-data` | the node | Its backup archives. |

The signer listens on the pod's loopback, publishes no port, and cannot be reached from outside
the pod at all.

Things to know about the signer's directory:

- **Change the signer's settings in `signer.yaml`**, in the `modularca-signer-config` volume: an
  HSM (`Hsm:`), the listen address, the logging levels. The node's `config.yaml` no longer
  decides them; `signer-dir` copied them once, at the first start.
- **When the database password changes** (`modularca-migrate`, a rotation), update the signer's
  `db.yaml` as well as the node's.
- **Back up `modularca-signer-config` with the other volumes.** The keystore passphrases are in its
  `keystore.yaml` and, once `node-identity` has removed the node's copy, nowhere else: backup
  archives never carry them. A restore onto a new pod needs that file as well as the backup key
  from the `config` volume; without it the keystores cannot be opened.
- **The node's volume holds nothing of the signer's** after the first start: `node-identity`
  removes `config/keystore.yaml` once the signer has its copy. The node with a remote signer never
  reads it.

**Upgrading a pod from 0.4.3**, where the signer read the shared `config` volume: create the
`modularca-signer-config` volume, empty, and start the pod from this file. `signer-dir` copies the
signer's settings and its identity files across, and `signer-init` and `node-identity` find the
identity and the pins as they were, so nothing is reissued. `node-identity` then removes from the
node's volume what it no longer needs, as described above: `config/keystore.yaml`,
`config/signer-server.pfx`, `config/signer-identity-ca.pfx`, and the `Hsm:` section and the
signer's half of `Signer:` from `config/config.yaml` and from the copies of it that 0.4.3 left
beside it (`config.yaml.pre-signer-*.bak`, `config.yaml.pre-settings-*.bak`), which are kept
otherwise as they were. Its log lists what it removed, and a
`[WARNING]` names anything it left and why. Read `signer.yaml` once afterwards: it was copied from
a file the node could write, so check `Hsm.ModulePath`, `Signer.PinnedClientSpki` and
`Signer.Listen`. **From then on the keystore passphrases are only in `modularca-signer-config`**:
add that volume to your volume backups before you rely on the upgraded pod. Copies of the config
volume taken before the upgrade (volume snapshots, `cp -a`) still hold the signer's settings and
the HSM PIN; the clean-up cannot reach those.

**Is the signer up?** `--role signer --check-ready` (with the signer's `--signer-dir`, when it has
one) exits 0 when the local signer is listening and answering, and 1 otherwise, saying why on one
line. It connects to `Signer.Listen` and completes a TLS 1.3 handshake, succeeding only when the
server answers with the signer's own server certificate, the one `Signer.ServerCertificate`
names. It makes no gRPC call, since the signer admits only the node's client certificate, which
the signer's container does not hold; it reads the signer's settings file and server certificate
and writes nothing, not even a log line. A signer whose keystore is locked still counts as ready:
it is up, and the node's `/health/ready` reports the lock. The pod file uses it as the signer's
startup and liveness probes. Under Quadlet, put it on the signer's `.container` unit:

    [Container]
    HealthCmd=/opt/modularca/ModularCA.API --role signer --signer-dir /opt/modularca/signer --check-ready
    HealthInterval=30s
    HealthStartPeriod=15m
    HealthOnFailure=restart

The long start period covers an upgrade: a new version's signer waits for the node to apply the
migrations (up to `Schema.WaitSeconds`) before it listens. For the same reason, do not hold the
node back until the signer is healthy (no `Requires=` or `After=` on the signer's health, no
`Notify=healthy` that the node's unit waits for): after an upgrade the signer waits for the node,
and the two would wait for each other. Start them together; the node copes with a signer that is
not there yet, as described next.

**Is the node up, and is it ready?** The image has no `curl`, and Podman runs an `httpGet` probe
as `curl` inside the container, so the node has an exec check of its own, the same command with
the node's role: `--role node --check-ready` (the roles the node runs; any role set but the
signer alone, or none on a single-process install). It reads `config/config.yaml`, finds the
node's listener there and asks it over loopback, writing nothing, not even a log line:

- `--check-ready --live` asks `/health`, which runs no health check, and exits 0 on 200: the
  process accepts connections and answers. This is the liveness check. A node waiting for its
  signer or for its database still passes, since a restart would fix neither.
- `--check-ready` asks `/health/live` and exits 0 only on 200 with every health check passing.
  It is 1, with the status on one line, while the signer's secrets are unread (the 503 below),
  the signer is locked or unreachable, or the database is down. It is 7 when the node answers
  200 with the status `degraded`: it serves, but a check reports a fault, and `/health/ready`
  answers 503 for it. No other outcome uses 7, so a script can treat a degraded node as ready,
  as not ready, or as its own case. This is the readiness check: run it
  as `podman exec modularca-node /opt/modularca/ModularCA.API --role node --check-ready` to
  know when the instance can take traffic. (`/health/ready` reports the same checks in full but
  needs a SystemAuditor token, which a probe should not hold.)

Either exits 1 when nothing answers within 5 seconds, saying why.

**The health port.** The check asks the node's loopback-only health listener when the host has
one: `Health.LoopbackPort` in `config.yaml`, or the environment variable
`MODULARCA__HEALTH__LOOPBACKPORT`, which overrides it and is never written to the file. The pod
file sets the variable to 8081 on the node container, so every start of the pod has it, a first
install and an upgraded one alike, and the check (a probe runs with the container's
environment) finds it there. The listener is:

- plain HTTP on `127.0.0.1` only, never `::1` (the check uses IPv4, and binding `::1` would stop
  the start where IPv6 is off) and never another address;
- never the PROXY protocol, whatever `Https.ProxyProtocol` and `Http.ProxyProtocol` say;
- `/health`, `/health/live` and `/health/ready` only, by GET or HEAD. Every other path, and every
  other method, is answered 404 before any other step of the node runs: no console, no API, no
  enrollment protocol, no ingress route. The health paths then go through the node as a loopback
  health request on the HTTPS listener does (the IP allow-list, which lets loopback in by
  default; the request audit, which leaves `/health` out), and `/health/ready` still needs its
  SystemAuditor token.

Inside a pod, loopback is shared only by the pod's own containers, this node and its signer, and
nothing publishes the port, so nothing outside the pod reaches it. The setting is per host and
applies at restart; 0, the default, opens nothing. The start is refused when it is not a port or
is `Https.Port`, `Http.Port` or the signer's port (`Signer.Listen`, or `Signer.Endpoint` when that
is loopback, as in the pod, where the signer has 8446).

Without a health port the check asks a main listener: `Https.Port`, or `Http.Port` where the
process opens the plain-HTTP listener (the validation or ingress role); a wildcard
`Https.ListenAddress` is reached at `127.0.0.1`, and a list with neither a wildcard nor a
loopback address is refused rather than probed across the network. The web TLS certificate is
not checked: the connection is to loopback, where only this host (this pod) can answer, the
probe sends nothing secret, and the certificate is often the temporary one or names the public
hostname, not `127.0.0.1`; the health checks report its expiry. The IP allow-list lets loopback
reach the health endpoints by default (the System rule); a node whose System rule leaves
loopback out fails the check. For a main listener that takes the PROXY protocol, see "Behind a
passthrough proxy" below.

The pod file uses `--check-ready --live` as the node's startup and liveness probes. There is no
readiness probe in it: Podman does not run one, and on Kubernetes it would take the whole node,
console included, out of its Service whenever the signer is locked or away. Under Quadlet, on
the node's `.container` unit:

    [Container]
    Environment=MODULARCA__HEALTH__LOOPBACKPORT=8081
    HealthCmd=/opt/modularca/ModularCA.API --role node --check-ready --live
    HealthInterval=30s
    HealthTimeout=10s
    HealthStartPeriod=16m
    HealthOnFailure=restart

Every run starts a .NET process, so keep the interval at 30 seconds or more. The start period
covers `Schema.WaitSeconds` (900 seconds by default), the longest the node waits for its database
or another process's migration before it exits 75; lengthen it with that setting, or ahead of an
upgrade whose migrations take longer.

**A node that starts before its signer listens.** The signer needs a few seconds before it
listens (it derives keys with scrypt and checks both keystore files first), so in the pod the node
usually starts first. The secrets the node keeps wrapped by the signer (`JWT.Secret`, the
directory bind password, the mail passwords and tokens, the webhook endpoints) then cannot be
read, or, on the first start, moved out of `config.yaml`. The node says so in its log ("the signer
at ... does not answer yet"), starts anyway, and asks the signer again in the background, after
2 seconds and then twice as long each time up to once a minute. As soon as the signer answers it
reads the secrets onto the running configuration and, on the control role, moves those still in
`config.yaml` into the database and rewrites the file, as a start would; no restart is needed.
Until then:

- `/health/live` and `/health/ready` answer 503, with a `signerSecrets` entry saying what waits,
  so a load balancer or a probe treats the node as not ready rather than whole. `--check-ready`
  exits 1; `--check-ready --live`, the pod's liveness probe, still passes, so the node is not
  restarted while it waits.
- Sign-in works with a temporary JWT secret. Sessions signed with it end when the stored secret
  is read; a refresh or a new sign-in gets a session under the stored one.
- Directory sign-in, mail and webhooks that need one of those secrets fail, and enrollment answers
  503 because the signer is unreachable.

The two units on one host behave the same way, since the signer's unit is ordered after the
node's.

The command the fourth init container runs, `--role signer --signer-dir <dir> --issue-node-identity
--apply config/config.yaml`, writes what "Two units" has you transcribe, copies both files
beside themselves first, and then does the clean-up "Two units" step 4 does by hand, with the
checks described above. It needs one account that can write both the node's `config/` and the
signer's directory, which is how the pod runs it; on a host where the two belong to two accounts,
follow the steps in "Two units" instead. Without `--signer-dir`, `--apply` writes both halves into
the one named `config.yaml`, for a layout where both processes read that file, and removes
nothing.

## The ingress in front of nodes

The ingress role is what makes a split install reachable under its names: one process
terminates TLS for every hostname under the instance's web TLS certificate and forwards each
name listed in `Ingress.Routes` in `config.yaml` to the node that serves it. Plain HTTP on
port 80 is routed by Host as well, so a routed name's CRL and OCSP URLs reach its node without
a redirect. The route table is read at startup; a name with no route is served by the ingress
process's own roles, which is why a single process with every role and no route behaves
exactly as before the role existed.

The layout this is for is the ingress on 443 and 80, each node on a loopback port of its own
with `--role node`, the signer as a separate unit, and a route per name naming its node.

    ingress (--role ingress)         443, 80          Ingress.Routes
    node A (--role node)             127.0.0.1:8443   Https.Port 8443, Http.Port 8080, Signer: Remote
    node B (--role node)             127.0.0.1:8453   Https.Port 8453, Http.Port 8090, Signer: Remote
    signer (--role signer)           127.0.0.1:8446   one client certificate per node

Every node is its own install directory (two node processes cannot share one: they would
bind the same ports), each with the same database, which holds `JWT.Secret`, and a `Signer:`
section naming the signer with its own client certificate from `--issue-node-identity`. The
ingress is one more install directory on the same or another host; it needs the database
(the startup schema check and the listener's trust anchors read it) and the web TLS
certificate, whose names must cover every routed name, but no keystore, no keystore password
and no signer client certificate.

1. Complete the first install as a single process and split the signer out as above.

2. Install each node in its own directory with its own ports, `--role node` in the unit
   drop-in, and `Signer.Mode: Remote`. The node trusts forwarded headers from loopback by
   default; an ingress on another host must be listed in `Http.TrustedProxyCidrs` on the
   node, or the node records the ingress as the client.

3. Tell the ingress where each name goes, in its `config.yaml`:

         Ingress:
           Routes:
             - Host: "ca-a.example"
               Upstream: "https://127.0.0.1:8443"
               PlainHttpUpstream: "http://127.0.0.1:8080"
             - Host: "ca-b.example"
               Upstream: "https://127.0.0.1:8453"
               PlainHttpUpstream: "http://127.0.0.1:8090"
           DangerousAcceptAnyUpstreamCertificate: true   # loopback upstreams only; refused otherwise

   A change to the routes takes effect when the ingress restarts.

   Upstream TLS: a node reached by address presents a certificate for its public name, so
   the ingress cannot validate it as a browser would. Pin it (`PinnedSpki` on the route: the
   SHA-256 of the node's web TLS certificate SubjectPublicKeyInfo, hex, which changes when
   that certificate is reissued), or name the CA that issued every node's web TLS certificate
   in `Ingress.UpstreamCaCertificatePath`. That may be the root: the ingress builds the chain
   through the intermediate CA certificates the node sends, but trusts only the file. Or, for
   loopback upstreams only, accept any
   certificate with `DangerousAcceptAnyUpstreamCertificate`. A non-loopback `https://`
   upstream under that flag stops the ingress at startup. A plain `http://` upstream on
   loopback needs none of this.

4. Point the ingress unit at the role and start it:

       sudo mkdir -p /etc/systemd/system/modularca.service.d
       sudo cp /opt/modularca/deploy/dropins/role-ingress.conf /etc/systemd/system/modularca.service.d/role.conf
       sudo systemctl daemon-reload && sudo systemctl restart modularca

   The startup log lists every route (`[INGRESS] 2 route(s): ...`). `/health/ready` on the
   ingress carries an `ingress` entry: the number of routes, and per upstream what the active
   probe (`/health/live` every `HealthCheckIntervalSeconds`) last found. A node that stops answering is marked down
   and every request for its hostname is answered 503 with a body naming the host until it
   is back; the other hostnames are unaffected.

What the ingress does not do: it terminates TLS, so a client certificate presented to it is
not forwarded. The mTLS sign-in name and the EST client-certificate name are answered by
the process that hosts control and enrollment, so those names must stay on that process (no
upstream for them, and the ingress running in the same process as control), or that
process must be reached directly. `X-Forwarded-For`, `-Proto` and `-Host` are added on the
way to a node; `Authorization: Negotiate` and `WWW-Authenticate` pass through untouched.

## Behind a passthrough proxy: the PROXY protocol

A proxy that passes TLS through without opening it (HAProxy in `mode tcp`, routing by SNI, as
ModularCA Hub does in front of every instance; nginx `stream`; a cloud network load balancer)
cannot add `X-Forwarded-For`: it never sees the HTTP request. The node then sees every client
as the proxy. Under rootless Podman (pasta) it is worse: every connection through a published
port appears to come from the host's own LAN address. The audit then records the server, the IP
allow-list lets in everyone or no one, one client's failed sign-ins lock out every user, and
JWT IP binding checks nothing.

**Do not list a passthrough proxy in `Http.TrustedProxyCidrs`.** That list trusts the
`X-Forwarded-For` header, and behind a passthrough proxy the header the node reads arrives inside
the client's own TLS: the client writes it, so any client could pick its own address, past the
allow-list and the rate limits. Keep `Http.TrustedProxyCidrs` for proxies that end TLS.

Use the PROXY protocol instead. The proxy writes a short header before the client's first byte,
before TLS, carrying the client's address and port as it saw them on the TCP connection; the
client cannot choose it. The node accepts it on the listeners you mark, in `config.yaml`:

    Https:
      Port: 8443
      ProxyProtocol: true                       # the HTTPS listener (and the setup wizard's)
    Http:
      Port: 8080
      ProxyProtocol: true                       # the plain-HTTP listener (CRL, OCSP, ACME http-01)
      ProxyProtocolTrustedCidrs: "192.0.2.22/32"      # the proxy, as this node sees it

All three are per host and take effect at the next restart. A standalone install leaves them
off and nothing changes.

In a container, set them from the environment instead of editing the file, so that every
instance behind one ingress gets the same values from its unit or manifest:

    MODULARCA__HTTPS__PROXYPROTOCOL=true
    MODULARCA__HTTP__PROXYPROTOCOL=true
    MODULARCA__HTTP__PROXYPROTOCOLTRUSTEDCIDRS=127.0.0.1/32

A variable that is set overrides the file's value and is never written to the file. The two
switches take `true` or `false`; anything else stops the start, naming the variable. The list
is checked like the file's. `--role node --check-ready` reads the same variables, so run it in
the node's container (as the pod's probes and Quadlet's `HealthCmd=` do).

On a listener marked this way:

- A connection from an address outside `Http.ProxyProtocolTrustedCidrs` is closed before a byte
  is read.
- From a trusted address the header is required. A connection that sends anything else, a
  malformed header, or nothing within 5 seconds, is closed, and its bytes are never read as TLS
  or HTTP. (If the header were optional, a client reaching the node directly could send one and
  choose its address.) So mark a listener only when every client reaches it through the proxy.
- The header's client address becomes the connection's address for everything: the audit, the
  IP allow-list, the per-IP rate limits and JWT IP binding. TLS, the SNI-gated client
  certificates (mTLS sign-in, EST) and ALPN work as before on the bytes after the header.
- `X-Forwarded-For`, `-Proto` and `-Host` are ignored on those connections, whatever
  `Http.TrustedProxyCidrs` and `Security.BehindReverseProxy` say. Other listeners treat them as
  before.
- A health check that connects and closes, or sends a v2 `LOCAL` header, is fine: it keeps the
  proxy's own address.
- The node's own check, `--role node --check-ready` (the pod's probes, Quadlet's `HealthCmd=`),
  connects from loopback, which a listener taking the protocol from a proxy elsewhere closes.
  **Give the node a health port** (`Health.LoopbackPort`, or `MODULARCA__HEALTH__LOOPBACKPORT`,
  which the pod file already sets to 8081): the loopback-only health listener never takes the
  protocol, serves the health paths and nothing else, and the check asks it first, so both
  listeners can take the protocol and the probes keep working, with no new trust given to
  anyone ("The pod", "The health port"). Inside a pod that loopback is shared only by the pod's
  own containers. Without a health port the check asks a main listener without the protocol, or,
  where loopback is already in `Http.ProxyProtocolTrustedCidrs`, sends a v2 `LOCAL` header, which
  names no client and keeps `127.0.0.1` as the peer; with both listeners taking the protocol from
  another proxy only and no health port, it fails and says to set one. Do not add loopback to
  `Http.ProxyProtocolTrustedCidrs` for the check's sake: every trusted address may name any client.

The start is refused when a listener takes the protocol and `Http.ProxyProtocolTrustedCidrs` is
empty, when an entry is not `address/prefix` with no bits after the prefix, and when an entry
trusts every address (`0.0.0.0/0`, `::/0`).

Name the proxy as the node sees it, which is not always the proxy's own address. Under rootless
Podman with pasta, a proxy on the host connecting to a port published on the host appears inside
the pod as the host's LAN address (read it from `/proc/net/tcp6` in the node container while a
connection is open, or from the `[PROXY]` warning the node logs when it closes a connection from
an untrusted peer). Anything else on the host that connects to the published port appears from
the same address and is trusted to send a header too, so publish the node's ports on loopback
only and keep other services off them.

HAProxy sends version 2 with `send-proxy-v2` on the server line:

    frontend tls_in
        mode tcp
        bind :443
        tcp-request inspect-delay 5s
        tcp-request content accept if { req_ssl_hello_type 1 }
        use_backend ca_a if { req_ssl_sni -i ca-a.example }

    backend ca_a
        mode tcp
        server node 127.0.0.1:18443 send-proxy-v2 check

    frontend http_in
        mode tcp
        bind :80
        default_backend ca_a_http

    backend ca_a_http
        mode tcp
        server node 127.0.0.1:18080 send-proxy-v2 check

nginx's `stream` module sends version 1, which the node also accepts. The template shipped in
`deploy/nginx-modularca.conf` sends it on both servers; set the node as above before using it:

    stream {
        server {
            listen 443;
            proxy_pass 127.0.0.1:8443;
            proxy_protocol on;
        }
    }

The node accepts version 2 (TCP over IPv4 or IPv6, `LOCAL`, and UNSPEC, with TLVs up to 1024
bytes in all, which it skips) and version 1 (`TCP4`, `TCP6`, `UNKNOWN`). A version 2 header for
UDP or a UNIX socket is refused rather than treated as UNSPEC, since on a TCP listener it means
the proxy is misconfigured and the client's address would be lost without a trace.

## Under a ModularCA Hub: the local connection and the instance mode

An instance with no hub needs none of this section. With none of the variables below set, the
node opens nothing for a hub and its mode is full, as before.

The full contract is in `docs/architecture/hub-local-connection.md`. This section is what to put
in a unit or a pod.

### The variables

| Variable | Value | Default |
|---|---|---|
| `MODULARCA__HUB__SOCKET` | Path of a Unix domain socket the node's control role listens on for its hub. At most 100 bytes. | unset: no listener, no socket file |
| `MODULARCA__HUB__SOCKETMODE` | The socket file's mode in octal, read and write bits only: `0660`, `0600`, `0666`. | `0660` |
| `MODULARCA__HUB__STARTMODE` | `full`, `restricted` or `dr`: the mode of a node that has a hub socket and no recorded mode yet. | `restricted` |

    Environment=MODULARCA__HUB__SOCKET=/run/modularca-hub/hub.sock
    Environment=MODULARCA__HUB__STARTMODE=restricted

- **Give the socket a directory of its own**, mounted into the node and nowhere else in the pod.
  The node also keeps two small files there: `instance-mode.json` (the mode) and
  `hub-requests.json` (the request identifiers already carried out). The directory must be
  writable by the node's user and must not be shared between copies of an instance: a copy that a
  failover starts is meant to find no mode there and begin in its start mode.
- **Who may connect** is the socket file's owner and mode. The node creates it as its own user.
  A process that connects needs write permission on the file and search permission on the
  directory. A runner that connects from outside the pod's user namespace needs a user or group
  that maps to one the mode admits; that mapping is the deployment's and has not been tested by
  this project.
- **A value that is not a mode, or a mode with other than read and write bits, stops the start**
  with a message naming the variable. So does a socket that cannot be bound.
- **Only the control role listens.** A process started with `--role validation` or
  `--role enrollment` ignores `MODULARCA__HUB__SOCKET` for listening. It still reads the mode from
  the file beside that socket, so give every process of one instance the same directory.

### The affiliation token

The hub proves itself with a token it makes and keeps. The instance holds only the token's
SHA-256.

    ModularCA.API --new-hub-token

prints a token, its hash and these lines for `bootstrap.yaml`:

    Hub:
      AffiliationTokenSha256: "<64 hex digits>"

For an instance that already exists, as the service user:

    ModularCA.API --set-hub-token-hash <64 hex digits>
    ModularCA.API --set-hub-token-hash none

The second removes it. Restart the node afterwards: it reads the hash when it starts. The hub can
also replace the token itself over the connection, which takes effect at once.

While an instance holds no hash, the token check is off and anything that can reach the socket
is taken for the hub. The node says so in its log at every start
(`the token check on the hub's local connection is OFF`) and in the health answer it gives the
hub.

### The mode

| Mode | What stops |
|---|---|
| `full` | Nothing. |
| `restricted` | Users, groups, roles, grants, profiles, policy, settings, new CAs, key operations, ceremonies, releasing a hold and un-revoking. Issuing and revoking go on. |
| `maintenance` | For an instance being updated or audited. Everything `restricted` stops, and issuing, renewing, approving requests, enrollment over every protocol and scheduled renewal. Revoking (a serial with no certificate included), signing CRLs and OCSP go on. |
| `dr` | Everything `restricted` stops, and issuing, revoking, enrollment over every protocol, signing new CRLs and OCSP, which answers `tryLater`. Signing in, backups, a restore and changing the mode still work; CRLs already signed are still served, and so is what the enrollment protocols only read (the ACME directory, SCEP GetCACert and GetCACaps, EST `cacerts`, the MSAE policy), so a client still finds the CA and is told to try again when it asks for a certificate. |

- The hub sets the mode over the connection. An administrator sets it in the console at the top of
  System Health, under Change mode. Whoever sets it last wins, and the console shows who that was.
- **An instance whose hub has gone silent** stays in the mode it was last given. An administrator
  with `system.manage` signs in and sets the mode by hand; that is allowed in every mode.
- **A node with a hub socket and no recorded mode starts restricted** unless
  `MODULARCA__HUB__STARTMODE` says otherwise. If you set `MODULARCA__HUB__SOCKET` on an instance by
  hand to try the connection, expect the console to show "Restricted mode" until a mode is set.
- **Without a hub** the mode can still be set by hand, for a maintenance window. It is then kept
  in `config/instance-mode.json` and survives a restart. Deleting that file while the node is
  stopped returns the instance to full mode.
- `/health/ready` reports the mode under `checks.instanceMode`. It does not turn readiness
  to 503: restricted and DR mode are states somebody chose.

## SSH servers: fetching the revocation list

A certificate revoked at the CA is refused by an SSH server only once that server has the SSH CA
key's new key revocation list (KRL). `sshd` reads the list from the file `RevokedKeys` names, and
nothing in OpenSSH fetches it. The fetcher in `/usr/share/modularca/ssh-krl/` (the tarball's
`share/ssh-krl/`) does, once a minute. It runs on each SSH server, not on the CA.

| File | Goes on the server as |
|---|---|
| `modularca-krl-fetch.sh` | `/usr/local/sbin/modularca-krl-fetch`, mode `0755` |
| `modularca-krl-fetch.service`, `modularca-krl-fetch.timer` | `/etc/systemd/system/` |
| `modularca-krl-fetch.env.example` | `/etc/default/modularca-krl-fetch`, with the key's KRL URL |

The server needs `curl`, `ssh-keygen` from OpenSSH 8.0 or later, and coreutils. Copy the four files
to it (for example `scp /usr/share/modularca/ssh-krl/* root@server:/root/ssh-krl/`), then, on the
server, in this order:

    cd /root/ssh-krl
    install -m 0755 modularca-krl-fetch.sh /usr/local/sbin/modularca-krl-fetch
    install -m 0644 modularca-krl-fetch.service modularca-krl-fetch.timer /etc/systemd/system/
    install -m 0644 modularca-krl-fetch.env.example /etc/default/modularca-krl-fetch
    # set MODULARCA_KRL_URL in /etc/default/modularca-krl-fetch: the KRL URL on the key's console page
    systemctl daemon-reload
    systemctl start modularca-krl-fetch.service      # the first fetch; it must succeed
    ssh-keygen -Q -l -f /etc/ssh/revoked_keys.krl    # prints the list's version
    systemctl enable --now modularca-krl-fetch.timer
    # only now, in /etc/ssh/sshd_config:  RevokedKeys /etc/ssh/revoked_keys.krl
    sshd -t && systemctl reload ssh                  # the unit is named sshd on some distributions

**Fetch first, then name the file.** `sshd` refuses every public-key login while the file
`RevokedKeys` names is missing or cannot be read, so the list has to be in place before
`sshd_config` names it. Keep a session open while you reload.

What the fetcher does, and will not do:

- It sends the ETag of the installed list, and the CA answers `304 Not Modified` while nothing was
  revoked. A minute's poll of an unchanged list costs the CA one small query.
- A new list is downloaded to a temporary file beside the destination. An empty answer is refused,
  and so is anything `ssh-keygen -Q -l` does not read as a KRL. Only then is the file given mode
  `0644` and renamed over the installed one.
- On any failure the installed file is not removed, truncated or replaced, the script exits
  non-zero and the unit is left failed: `systemctl --failed`, `journalctl -u modularca-krl-fetch`.
  The timer tries again the next minute. A server that cannot reach the CA keeps the last list it
  fetched, so revocations made meanwhile do not reach it; watch for the failed unit.
- It refuses a list whose version is lower than the installed one's, since that is normally an
  older list. **After the CA's database is restored from a backup** the version can legitimately
  be lower (it is the number of revoked certificates, and the restored database may hold fewer).
  Run it once on each server with `--allow-lower-version`, or with
  `MODULARCA_KRL_ALLOW_LOWER_VERSION=1` in the settings file for one run. Know what that drops:
  the restored list does not name the certificates revoked after the backup was taken. One that
  was issued before the backup can be revoked again at the CA. One issued after it is unknown to
  the restored CA and stays valid until it expires. Until the lower version is allowed the
  server keeps its old list, and learns of no revocation made since the restore.
- The URL must be `https`. A KRL is not signed, so TLS is all that protects it. When the server's
  trust store does not hold the issuer of the CA's web certificate, name a PEM bundle in
  `MODULARCA_KRL_CACERT`.
- `sshd` reads the file at each login, so a new list needs no reload.

`RevokedKeys` takes one file, so one server follows one SSH CA key's list this way. The unit may
write only under `/etc/ssh` (`ProtectSystem=strict`); another destination needs its directory in
`ReadWritePaths=`, in a drop-in. The script has no systemd dependency of its own: on a host
without systemd, run it from cron with the same variables or with `--url`, `--dest` and `--cacert`.

## Break-glass

    cd /opt/modularca
    sudo -u modularca ./ModularCA.Keystore.Unlocker \
        --keystore keystores/ca-certs.keystore --print

It opens `ca-certs.keystore`, `ca-trust.keystore`, `ssh-ca.keystore` (only on an install that has
an SSH CA) and `journal.keystore`, each under its own file name. It verifies the keystore's file
signature and each entry's signature against the pinned signing CA, then prints the entries as
PEM. `--output <file>` writes them to a file instead. `--insecure-no-verify` skips those
signature checks; it is also required before the tool will write decrypted keys to disk, with
`--output` or a redirected standard output, which counts as a write.

The tool asks for no passphrase. It needs two things besides the file:

- **The secondary passphrase**, from `MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE` or
  `config/keystore.yaml` (`--yaml` names another file). `ssh-ca.keystore` and `journal.keystore`
  share the one of `ca-certs.keystore`.
- **The application database** named in `config/db.yaml`. Every keystore's main passphrase was
  generated at random, by the bootstrap or the signer, and was never shown to anyone. It is kept
  only in the file's `Keystores` row, wrapped under the secondary passphrase, and the tool reads it
  from there.

No keystore can be opened without that database, by this tool or any other, and
`--insecure-no-verify` does not change this. This is deliberate: the database is one of the
factors that opens a keystore, and a tested backup is the recovery path. If the database is lost,
restore the latest backup with `--restore` (which needs the backup key or password and
`keystore.yaml`), or restore its database dump into a scratch PostgreSQL and pass
`--db-config <dir>`, a directory holding a `config.yaml` and a `db.yaml` that names the scratch
database. A copy of the keystore files is only as good as the database dump taken with them.

**On a split install** `keystores/` and `keystore.yaml` are the signer's, and the signer's
directory holds `signer.yaml`, not the `config.yaml` the tool looks for beside `db.yaml`. Run it
as `modularca-signer`, name the passphrase file, and give it a directory with the two files:

    cd /opt/modularca
    d=$(sudo -u modularca-signer mktemp -d)
    sudo -u modularca-signer cp signer/signer.yaml "$d/config.yaml"
    sudo -u modularca-signer cp signer/db.yaml "$d/db.yaml"
    sudo -u modularca-signer ./ModularCA.Keystore.Unlocker \
        --keystore keystores/ca-certs.keystore --yaml signer/keystore.yaml --db-config "$d" --print
    sudo rm -rf "$d"

`ssh-ca.keystore` and its `Keystores` row exist together. A restore keeps them together: an archive
without an SSH keystore moves the live file aside as `ssh-ca.keystore.bak.<timestamp>`, and a reset
deletes it. If the signer ever reports the file without its row (a database restored by other
means than `--restore`), it stays locked and says so; move the file aside and start it again.

### A locked account no one can unlock

With `LockoutMinutes` at 0, enough wrong passwords lock an account until an administrator unlocks
it. If that account is the only system-super, or every administrator who could unlock it is
locked too, unlock it on the host:

    sudo -u modularca /opt/modularca/ModularCA.API --unlock-user <username>

It connects with the application credentials in `config/db.yaml`, clears the lock, any temporary
lockout and the failed-login count, rotates the account's security stamp, and exits. It does not
re-enable a disabled account, or change its password or MFA. It runs only on the host, as the
service user, never over HTTP, so it grants nothing that reading `db.yaml` does not already give.
Each use is logged to `logs/modularca-bootstrap-<date>.log` and written to the audit trail, with the
audit credentials in `db.yaml`, as `UserUnlockedOnHost` by `host:break-glass`. If the audit
database cannot be reached the account is still unlocked, and the command prints a warning that
no audit record was written: record that use by hand.

### Locked out by the IP access lists

The IP Access Lists page refuses a change that would shut out your own address from the console
or sign-in (409, `IP_ACCESS_SELF_LOCKOUT`) unless you acknowledge it. A lockout can still come
from a change made from another address, an address that changed, or a proxy: without the proxy
in `Http.TrustedProxyCidrs`, every caller appears as the proxy's address, and loopback is always
trusted to forward. A refused request gets a plain-text 403.

The access lists are instance settings in the database, not `config.yaml`, so editing that file
does nothing. The way back in is the host's `--settings` command, which connects with
`config/db.yaml` as the service account:

    sudo -u modularca /opt/modularca/ModularCA.API --settings set IpWhitelist.Enabled false --reason "locked out by the IP access lists"
    sudo systemctl restart modularca

With the switch off every address is let in, so do this only for as long as the repair takes. A
running process reads the switch at its next start, so restart every node process of the
instance, on every host. Then sign in, correct the rules on IP Access Lists, turn the switch back
on, and restart again:

    sudo -u modularca /opt/modularca/ModularCA.API --settings set IpWhitelist.Enabled true --reason "rules corrected"
    sudo systemctl restart modularca

Both changes are recorded in the audit trail as `ConfigUpdated`, by `host:<machine>:<user>`.

Loopback is not let in by the code itself: the built-in rules admit `127.0.0.0/8` and `::1/128`
among the private ranges, so an SSH tunnel to the node's HTTPS port gets in only while the rule
that decides still lists loopback. No environment variable turns the access lists off.
