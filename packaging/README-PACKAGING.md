# Packaging ModularCA for Ubuntu

Target: **Ubuntu 24.04 (noble)**, as a **bare `.deb`** — no apt repository, no PPA. No release
publishes the `.deb`: a release carries the Linux tarball, the Windows zip, `SHA256SUMS` and
`SHA256SUMS.sig`. Build the package from a release's tarball with `--from-tarball`.

```
./scripts/build-deb.sh                 # publish, then package
./scripts/build-deb.sh --from-tarball  # repackage an existing dist/*.tar.gz
```

The tarball it packages comes from `./scripts/build-linux-dist.sh`, which can be run on its own.

## Release and Staging

```
./scripts/build-linux-dist.sh                          # dist/modularca-<VERSION>-linux-x64.tar.gz
./scripts/build-linux-dist.sh --configuration Staging  # ...-linux-x64-staging.tar.gz
```

Staging is Release **plus JavaScript sourcemaps** — roughly 90 `.map` files and about 2 MB. It is
the configuration to deploy to a box you expect to debug on: a minified stack like
`te.map is not a function` at `index-DbKwh5kT.js:14` costs most of a day to trace on a deployed
host, and a filename with a line number costs minutes. The IL is identical, because
`Directory.Build.props` sets `Optimize=true` for Staging — without it the SDK would fall through to
its Debug-side defaults for any configuration it does not recognize by name, and the artifact would
quietly carry unoptimized code while looking like a release build.

The two archives are named differently on purpose. Knowing which one is on a host is the entire
point of shipping maps to it, and two files that differ in what they contain must not be
indistinguishable on disk. `build-deb.sh` always builds Release; the `.deb` is a release artifact
and there is no staging variant of it.

Anything other than `Release` or `Staging` is rejected. `Debug` in particular skips the
`BuildWebUIs` target entirely, so it would publish a full self-contained payload and only then fail
the `wwwroot` check at the end.

Requires [nfpm](https://nfpm.goreleaser.com/install/), a single static binary. No Debian
toolchain is needed, which is what lets this run from Windows git-bash as well as from Linux.

```
sudo apt install ./dist/modularca_<deb version>-1_amd64.deb    # for VERSION 0.4.7-dev.1.16: modularca_0.4.7~dev.1.16-1_amd64.deb
```

---

## Layout, and why it is not FHS

Everything lives under `/opt/modularca`, with `/etc/modularca` and `/var/log/modularca` as
symlinks into it. The exception is `/usr/share/modularca`: the schema-ownership repair SQL and the
script that runs it, which run as the PostgreSQL superuser and as root, so they stay root-owned
and outside `/opt/modularca`, where the service account owns the runtime directories.

`/usr/share/modularca/ssh-krl/` is there for the same reason. It holds the KRL fetcher for SSH
servers (`modularca-krl-fetch.sh`, its systemd service and timer, and an example of its settings),
whose source is `deploy/ssh-krl/`. Nothing in it runs on the CA and the package enables none of
it: an administrator copies it to each SSH server, where it runs as root. `build-linux-dist.sh`
stages it under `share/ssh-krl/` and refuses a file with a carriage return; `install.sh` and
`nfpm.yaml` install the same four files. "SSH servers: fetching the revocation list" in
`README-DEPLOY.md` is the operator's page.

Inside `/opt/modularca` the program files are root's: dpkg writes them `root:root`, and `postinst`
gives back to root any directory of the package an older `postinst` had given to the service
account. The service account owns only the runtime directories, `config/`, `keystores/`, `logs/`,
`backups/` and `updates/` (`RUNTIME_DIRS` in `postinst` and `install.sh`). `postinst` creates one that is
missing and hands over one dpkg left root-owned, and otherwise never changes them, so a split
install's `modularca-signer` keeps `keystores/` and `keystore.yaml` across upgrades.

That is a consequence of the application, not a packaging preference. Config, keystores, logs and
backups all resolve from `AppContext.BaseDirectory` — **84 call sites**, with no override — and the
systemd unit's `ProtectSystem=strict` plus `ReadWritePaths=` naming those five directories and
the signer journal's home, `signer/journal`, is built around that.
A genuine `/etc` + `/var/lib` + `/usr/lib` split needs the application to learn a base-path
override first; it is not something the package can impose from outside.

Debian Policy §9.1.1 explicitly permits `/opt/<package>` for software that is not part of the
distribution, so this is a legal layout rather than a workaround. It would need revisiting before
any attempt at a PPA or archive inclusion.

## Configuration is deliberately not a dpkg conffile

The package ships only the `*.yaml.example` files. `postinst` copies each to its real name **only
where no file exists**, and never overwrites.

Conffiles were rejected on purpose. `config.yaml` and `db.yaml` hold the database password and the
JWT signing secret, and dpkg keeps hashes and backup copies of every conffile in its own
bookkeeping under `/var/lib/dpkg`. Worse, the upgrade prompt — *keep the local version or take the
maintainer's?* — offers, in one keystroke, to replace a working CA's identity with defaults. The
seed-if-absent behavior gives the useful half of conffiles with none of that.

The consequence: the real config is not a package file at all. dpkg does not track it, diff it,
prompt about it, or remove it.

## systemd

The unit ships to `/lib/systemd/system/modularca.service`. `/etc/systemd/system` belongs to the
administrator; local changes go in `/etc/systemd/system/modularca.service.d/*.conf` drop-ins.

**Upgrading from a tarball install:** `packaging/install.sh` writes the unit to
`/etc/systemd/system/modularca.service`, which takes precedence over the packaged one and does so
silently — the old unit keeps running and every change to the new one appears to do nothing.
`postinst` detects this and prints instructions rather than leaving it as a puzzle.

On **first install** the service is enabled but **not started**: there is no database, keystore or
configuration yet, so starting would fail-loop and `StartLimitBurst` would then block the
operator's own first start.

On **upgrade**, `prerm` records in `/run/modularca-upgrade` which of `modularca.service` and
`modularca-signer.service` were running, then stops both. `postinst` starts exactly those again,
the node before the signer, without waiting for them to become ready. A unit the operator had
stopped stays stopped. An upgrade from a version whose `prerm` recorded nothing starts the node if
it is enabled, and restarts a signer that was left running. Earlier versions left the CA stopped
after every upgrade: `prerm` stopped it, and `postinst`'s `try-restart` then found nothing to
restart. The signer was never stopped at all.

## Migrations happen in the service, not the package

The service's control role checks both databases and applies pending migrations when it starts
(`SchemaStartup`; see "At startup" in `docs/architecture/postgresql-migration.md`). `postinst`
never runs migrations.

The consequence is worth knowing: `apt upgrade` reports success, then the schema changes when the
service starts. A migration failure or a refusal appears in `journalctl -u modularca`, not in apt's
output. A refusal exits with status 3 and is not retried (`RestartPreventExitStatus=3 4`); status 4 is the same after a migration had already been applied, so going back needs a restore; status 75
is a wait, or in-process retries of a migration that failed on a transient error, that ran out
after `Schema.WaitSeconds`, and systemd retries it. `preinst` warns about this on upgrade and tells you
to back up first.

Unlike `install.sh`, the package runs no upgrade check before it replaces the binary: `preinst`
runs before the new build is unpacked, and a refusal in `postinst` would come after dpkg has
replaced the old one. This is a decision, not a gap. The service dry-runs every pending migration
of both databases in one rolled-back transaction before it applies the first. A refusal therefore
exits 3 with nothing applied, and the database stays on the old schema, ready for the old package.
`postinst` does not run `--upgrade-check` for information either: it would run a second full
rehearsal, holding the migrations' locks inside dpkg, moments before the service's own, and could
change nothing. To check first, run the check from an unpacked copy of the package: see "Upgrading
to 0.4.0" in `README-DEPLOY.md`.

## The one database step the package takes: schema ownership

Before 0.4.0 the setup wizard and `--bootstrap` built PostgreSQL installs whose tables the
superuser owns. The runtime roles cannot migrate those tables, and the app role cannot even read
them, so 0.4.0's service refuses to start on them. On a local PostgreSQL, `postinst` repairs this
itself on every configure, with `/usr/share/modularca/db-ownership.sh repair`. The script is
root-owned and shipped by this package.

It acts on a database only when all of these hold:

- the database's `Host` in `db.yaml` is local: `localhost`, `127.0.0.1`, `::1`, or one of the
  socket directories `/var/run/postgresql`, `/run/postgresql` and `/tmp` (no other directory:
  `db.yaml` is writable by the service account);
- the database and role names and the port read from `db.yaml` match a strict pattern (letters,
  digits, `_` and `-`, at most 63, not starting with `-`);
- a read-only probe, run first as the `postgres` OS user over peer authentication, finds objects
  the runtime role cannot alter that a superuser, a CREATEDB or CREATEROLE role, or the database
  owner created.

When they hold, it stops whichever ModularCA units are running and runs the root-owned
`/usr/share/modularca/sql/adopt-ownership.sql` as `postgres` for each such database. It then probes
again and starts the units it stopped. Where systemd is not running (a container, say) it cannot
stop anything, so it repairs only when `pgrep` confirms no `ModularCA.API` process is running;
otherwise it skips the repair, prints the command to run by hand, and the install continues. The SQL carries its own guards, listed under "Installs made
by the wizard or `--bootstrap` before 0.4.0" in `docs/architecture/postgresql-migration.md`.

Why it is safe to run as root, given that `db.yaml` is writable by the service account:

- `db.yaml` is read as the service account, never opened by root;
- no value from it is evaluated or put into a shell command or SQL text; each reaches `psql` only
  as a `-v` variable (`\connect :"db"`, `:'role'`);
- `psql` runs with an empty environment and a timeout, and connects first to the `postgres`
  maintenance database;
- nothing under `/opt/modularca` is executed;
- no credential is read or stored;
- the only log output goes to the terminal and the journal (`journalctl -t modularca-db-ownership`),
  never to `/var/log/modularca`, which is a symlink into the service account's tree.

On a Migrate-built host, such as production or staging, the probe finds nothing and the step only
logs that both databases are sound.

It never fails the package install. If the repair cannot run or does not complete, it prints the
manual command, and the service keeps refusing to start with the same command until someone runs
it. `sh /usr/share/modularca/db-ownership.sh check` reports without changing anything.
`MODULARCA_SKIP_DB_REPAIR=1` in the environment of `apt` or `dpkg` turns the step off
(`sudo MODULARCA_SKIP_DB_REPAIR=1 apt install ./modularca_<version>_amd64.deb`). A remote
or managed PostgreSQL is never touched: the service's refusal prints the command to run on the
database host.

## Uninstall: purge does not delete the CA

This is the one place the package deviates from what dpkg conventionally means.

| Command | Effect |
|---|---|
| `apt remove modularca` | stops the service, removes binaries; **all data kept** |
| `apt purge modularca` | also removes the seeded `.example` files and empty directories; **keys, config and database still kept** |

`purge` normally means "remove configuration too", and for most software that is right. For a
certificate authority it is not. The keystores hold the CA private keys: without them every
certificate this CA has issued becomes unverifiable and unrevocable — no CRL can be signed, no OCSP
response produced, and no replacement CA can adopt the existing chain. The database holds the
issuance record, revocation state and audit trail. None of it survives a mistake, and `apt purge`
looks routine enough to be made by mistake.

So purge removes what the package created and can recreate, names precisely what it is leaving
behind, and prints the commands to remove it deliberately. The `postgresql` packages take the same
position on `/var/lib/postgresql`.

For lab and CI teardown there is an opt-in:

```
sudo touch /opt/modularca/config/purge-keys    # next purge removes everything
```

A sentinel file, not a debconf prompt — a prompt gets answered by reflex, and an unattended
`apt purge` answers it with no human present at all.

The service account is removed on purge **only if nothing it owns remains**. Deleting it while
files survive would orphan them to a bare uid that the system may later reassign to a different
service, quietly granting that service access to whatever was left behind.

## Dependencies

Derived by parsing `DT_NEEDED` from every shipped ELF, then confirming the two libraries .NET
loads with `dlopen` (and which therefore never appear as linked dependencies) from the soname
strings embedded in the runtime:

| Kind | Libraries | Package |
|---|---|---|
| Linked | `libc`, `libdl`, `libm`, `libpthread`, `librt` | `libc6` |
| Linked | `libgcc_s.so.1` | `libgcc-s1` |
| Linked | `libstdc++.so.6` | `libstdc++6` |
| dlopen | `libssl.so.3`, `libcrypto.so.3` | `libssl3t64` (noble; `libssl3` pre-t64) |
| dlopen | `libicuuc`, `libicui18n` | `libicu74` (noble) |
| Bundled | `libsodium`, zlib | — none |

`liblttng-ust` is **not** declared. It is referenced only by `libcoreclrtraceptprovider.so`, which
the runtime dlopens for optional tracing and does without silently.

`ca-certificates` is a functional dependency rather than a linked one: without it, outbound TLS for
ACME, LDAPS and OCSP fetching fails in ways that are hard to diagnose.

Alternatives are listed for the t64-renamed and older ICU packages so the same `.deb` also
installs on 22.04.

## Version ordering

A pre-release `VERSION` such as `0.4.7-dev.1.16` would compare as **greater** than `0.4.7` in
dpkg, so shipping it unchanged would make the eventual release look like a downgrade and apt would
decline to install over the candidate. `build-deb.sh` rewrites the first hyphen to a tilde,
`0.4.7~dev.1.16`; a tilde sorts before everything, including the empty string, which is exactly
what a pre-release means. The output is `dist/modularca_<deb version>-1_amd64.deb`.

## The tarball is still the other path

`scripts/build-linux-dist.sh` and `packaging/install.sh` remain, for non-Ubuntu hosts and for
operators who would rather not involve a package manager. `build-deb.sh` unpacks that same tarball
rather than publishing a second time, so the two cannot drift.
