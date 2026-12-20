# A restore and a running node never meet

A restore replaces the application database. The deploy guide has always said to stop the node
first; since 0.4.5 the instance enforces it. A restore refuses while a node is serving from the
database, and a node does not start while a restore is running.

Why: on a test bed an orchestrator restarted a pod around a restore. The node started while its
database was being replaced, read a half-way state and wrote over a value the restore had just
stored. Neither process noticed the other. What showed was a spurious "this instance runs from an
earlier or copied state" notice; a node starting in that window could as well have started its
scheduler, or signed a CRL from counters the restore was about to raise.

## The mechanism

PostgreSQL advisory locks in the application database, session-level, under two fixed keys
(`ModularCA.Database.RestoreLock`). No table and no migration: a lock lives in the server's
memory and ends with the connection that took it, so a process that dies releases it.

| Key | Held shared by, for as long as it runs | Taken exclusively by |
|---|---|---|
| `pg_advisory_lock(1296253266, 1)`, the node key | every node process: any of the roles control, enrollment, validation and ingress, with or without the signer in process | a command-line restore; a restore from the console |
| `pg_advisory_lock(1296253266, 2)`, the signer key | a process that is the signer and nothing else (`--role signer`) | a command-line restore |

1296253266 is the ASCII bytes of `MCAR`. Advisory locks are per database, so two instances on one
server never meet. `pg_restore` runs as a child process on connections of its own and is not
affected by them.

Each holder keeps its lock on one **dedicated, unpooled connection** (application name
`ModularCA restore lock`) that no other code is handed. Nothing else in the product takes these
keys: `--upgrade-check` in both forms, `--backup`, `--backup-manifest`, `--db-ownership`,
`--settings`, the claim and token commands and every other one-off command run beside either
kind of holder. A test lists the source files that name the lock.

### Why two keys

The signer service reads its pins from the application database and writes every decision to
`SignerAudit` there, so it must not run through a command-line restore, which also replaces the
keystore files under it: the deploy guide says "the node must be stopped, and on a split install
the signer too". But a restore from the console of a split install goes *through* the running
signer. One key for both would refuse every console restore there. So the signer has a key of its
own, which the command-line restore asks for and the console's restore does not.

## A restore

`BackupRestore.RestoreCoreAsync` takes the lock once the archive has passed its checks and the
databases have answered, and before the keys it would set aside are worked out, the confirmation
is asked, the encrypted pre-restore snapshot (`pre-restore-<timestamp>.enc`, the databases
included) is written, or anything is changed. It keeps it until the restore ends, however it ends.
`--queue-restore-marker`, which queues a restore marker a restore could not, takes it the same way
on a connection of its own.

- **Command line** (`--restore`): a connection of its own; the node key, then the signer key,
  both exclusive, without waiting. A key that is not granted is asked for again for two seconds,
  which covers a node stopped a moment ago whose session the server has not closed yet, and then
  the restore is refused: exit status **3**, and the last line is one of

      RESTORE: REFUSED (a node is serving from this application database, or another restore is running on it: stop the node, every process of it on every host, or wait for the other restore, then restore again). Nothing was changed.
      RESTORE: REFUSED (the signer service is running on this application database: stop the signer, then restore again). Nothing was changed.

- **Console** (`POST /api/v1/admin/backup/restore`): the restore runs inside a node that holds
  the node key shared. It asks for the same key exclusively *on that same connection*. A session
  never conflicts with itself, so PostgreSQL grants it exactly when no other session holds the
  key: the node does not block itself, and the restore is refused, with HTTP 409 and the reason,
  while another node serves from the same database or another restore runs. When the restore
  ends the exclusive lock is released and the shared one stays. The lock keeps other processes
  out; what the node itself does around the restore is in "A restore from the console" below.

- **Two restores at once**: the second cannot have the node key and is refused with 3.

- **The restore's own connection drops**: looked at once more just before the first database is
  replaced; a lock that was lost by then refuses the restore with 3 (`the restore's lock on the
  application database was lost before anything was changed`). After that point the restore goes
  on, and says in its output that the lock was lost and that any node that started meanwhile
  must be checked and restarted.

A database that does not answer when the lock is asked for is `RESTORE: UNREACHABLE`, 75, as it
is everywhere else in the restore.

## A restore from the console

The restore runs inside the node that serves the console, so the lock alone would leave that
node answering requests, running jobs and taking backups from a database being replaced under
it, and serving on afterwards from memory that predates the restore. The node's restore gate
(`ModularCA.Core/Services/NodeRestoreGate.cs`) closes that gap.

**Before anything changes.** The restore takes the lock through the gate
(`NodeRestoreGate.Around`). Once the lock is granted the gate closes: every new request outside
the exempt set below is refused. The restore then waits for the work already running to end:
requests, operations from the hub, a scheduler cycle, a backup or a manual job run, each of which
holds a ticket of the gate while it runs. Work still running after 30 s refuses the restore, with
HTTP 409 and nothing changed; the lock is given back and the node serves on. A refusal does not
wait longer or go ahead regardless: a write that lands in a database while it is replaced is the
failure this document exists to prevent. A second console restore on the same node is refused at
once (the lock alone would grant it, on the same session).

**While it runs**, a refused request gets:

| Request | Answer |
|---|---|
| OCSP (`/ocsp`, `/api/v1/public/ocsp`) | HTTP 200, the unsigned OCSP response `tryLater`, as in DR mode |
| everything else: the API, the console's API, CRL and CA certificate downloads, ACME, EST, SCEP, CMP, `/metrics` | HTTP 503, `Retry-After: 60`, a problem body with `code` = `restore_running` |

CRLs and CA certificates are refused too: both are read from the database the restore replaces,
and a client that retries a 503 is better served than one given a half-restored answer. The
exempt set, answered as usual:

- `/health`, the liveness probe of the packaged units and of the pod (`--check-ready --live`). It
  runs no check, so it answers during a restore of any length and the probe does not kill the
  restore. It adds `"restore": "running"`, which the console follows.
- `/health/live` and `/health/ready`, which run only the restore lock's check while the gate is
  closed (the others read tables the restore holds) and answer 503 with `restoring`.
- `GET` and `HEAD` under `/admin` and `/user`: the console's files, read from disk, so a console
  reloaded meanwhile can show what is happening.

The restore request itself is past the gate when it closes. Signing out is not exempt: it writes
to the database, and the console clears its tokens anyway. The hub's `health.read` and
`mode.read` are answered; its other operations fail, and `health.read` says why. The scheduler
holds every job (`scheduledJobsHeld`), and a scheduled or manual backup does not start.

**When it ends.** A restore that changed nothing (refused, exit 3, or the database unreachable,
75) opens the gate and the node serves as before. One that changed anything:

- The node is `restart_needed` for the rest of its life: `/health` too now answers 503, with
  `code` = `restore_restarting` and `Retry-After: 15`, so the console can tell this process from
  the one that replaces it. Only `/health/live`, `/health/ready` and the console's files are
  answered.
- The restore's answer says `restarting: true` (and `signerRestartRequired: true` on a split
  install, whose signer service runs on keystores the restore replaced and must be restarted by
  the operator). Once that answer has been sent, or 30 s have passed, and one second more, the
  node exits the way a node that finds a restore beside it does: the log flushed, the process
  ended at once, no hosted service writing what it holds into the restored database on its way
  out.
- A restore that completed exits with **75**, and the service manager starts the node on the
  restored state. One that failed after it changed something (exit 4 of the restore, the
  instance part restored) exits with **4**, which the packaged units do not restart on: the
  restore's verdict says to put back the copy taken before it or restore again, and the node must
  not start in between. A pod restarts it all the same; its start then finds the state the
  verdict describes.

`/health/live` and `--check-ready` answer 503 and exit 1 from the moment the gate closes until the
process ends. `--check-ready --live` stays 0 while the restore runs, so a liveness probe never
kills it, and fails once the restore changed the instance, which is when the process ends anyway.

## A start

The lock is the first thing a start does with the application database
(`SchemaStartup.TakeServingLockAsync`): before the schema check, so before any migration, the
settings, the incarnation comparison and the instance identifier. The signer-only process does
the same with its key before its schema check and before it reads its pins.

| What it finds | What it does |
|---|---|
| The key is free | takes it shared and goes on |
| A restore holds it | logs once that it waits for a restore, asks again every second for up to `Schema.RestoreWaitSeconds` (60), and goes on when the restore ends in that time |
| The restore is still running when the wait is over | exits with status **75**. The last line: `A restore of the application database '<name>' was still running after 60 s (Schema.RestoreWaitSeconds), so this process did not start. Exiting with status 75 so the service manager starts it again; it starts once the restore has finished.` |
| The server does not answer | waits, as the schema check does, for up to `Schema.WaitSeconds`, then exits 75 |
| The database is missing, or refuses the role | goes on without the lock; the schema check, which follows at once, refuses what an operator must fix (status 3) or leaves a missing database to setup recovery. The lock is taken in the background once the database answers |

Status 75 keeps its one meaning: starting the same thing again cures it. `Schema.RestoreWaitSeconds`
is a setting of the host (`config.yaml`, or the signer's `signer.yaml`), read at start; 0 means
do not wait. Setup mode takes no lock: there is no database yet.

## While it runs

Every five seconds the holder checks its connection. This is what makes the lock safe to rely
on, and what it costs when the connection is lost.

- **The connection dropped** (the database restarted, the network blinked). The server released
  the lock with the session. The process logs a warning, and takes the lock again as soon as the
  database answers. `/health/ready` shows `checks.restoreLock.status` = `reconnecting` meanwhile
  and stays healthy on this account: an ordinary database restart does not take a node down.
- **A restore took the key while it was free.** The process is now running beside a restore, and
  what it holds in memory is from before it. It logs an error and **exits with status 75**, node
  and signer alike. It does not wait for a health probe to notice: an install without one would
  go on serving. The packaged units restart on every status but 3 and 4, and a pod's units
  restart always, so it comes back by itself, and that start waits for the restore to finish
  (`Schema.RestoreWaitSeconds`), then exits 75 again until it has.
  - **Where nothing restarts the process** (a node started by hand, or a Windows host with no
    service wrapper that restarts it) it stays stopped until someone starts it. Stopped is the
    safe state here.
  - Between finding the restore and the process ending, `checks.restoreLock.status` is
    `restore_running`, `/health/live` and `/health/ready` answer 503 and the scheduler holds
    every job. `restart_needed` (the restore has finished, the process has not been restarted)
    is the same with the restore over. Both are seen only for a moment in the shipped program;
    they remain for a host that embeds the lock without the exit.

`checks.restoreLock` in `/health/ready`:

    "restoreLock": { "status": "held", "since": "2026-11-13T09:12:04.1Z", "scheduledJobsHeld": false, "detail": null }

`status` is one of `held`, `not_taken` (setup mode, or the database has not answered since the
start), `reconnecting`, `restoring` (a restore started from this node's console is running),
`restore_running` and `restart_needed` (also after this node's own console restore changed the
instance). The last three are unhealthy: `/health/live` and `/health/ready` answer 503, the hub's
`health.read` says `unhealthy`, and `--check-ready` exits 1. `restoring` was healthy before
0.5.0: the node answers nothing else while it restores, so it is not ready.

The signer-only process logs the same events and exits the same way. It has no scheduler and its
health answer does not carry the lock.

## What is not protected

- **Before the node can reach the database.** A node that starts while the database is down, or
  does not exist yet, has no lock until the database answers. It waits for a database that is
  down, so the window is a database that is *missing* or *refuses the role*, where the schema
  check stops the start anyway or setup recovery is about to make the database.
- **Between a dropped connection and the next check**, at most five seconds plus the time the
  database is away. A restore that starts in that gap is not refused. It is noticed while it
  runs (`restore_running`). One that starts *and finishes* inside the gap is not noticed at all.
  A full restore takes longer than the gap on anything but an empty database.
- **A node that is killed without its connection closing**, for instance a host that loses power
  while the database is on another host: the server keeps the session, and the lock, until its
  TCP keepalive gives up. A restore is refused meanwhile, which is the safe side; end the
  session on the server (`pg_terminate_backend`) to go on.
- **A connection pooler in transaction mode** between the product and PostgreSQL gives every
  statement another server session, and a session-level lock means nothing there. The lock's
  connection must reach PostgreSQL directly or through a pooler in session mode.
- **Work already in flight beside a restore from elsewhere.** The scheduler's hold stops jobs
  from starting; a job or a request that is running when a restore is found is not interrupted.
  A restore from a node's own console waits for that node's running work first (above).
- **Background services of the restoring node.** The gate stops requests, hub operations,
  scheduler cycles and backups. The node's other hosted services (the journal merge, the bulk
  reissue worker, the audit drains, the key rewrap and reseal services) are not stopped while its
  console restore runs; they end with the process when the restore changed anything.
- **Anything that is not ModularCA.** `pg_restore`, `psql` or a volume snapshot run by hand
  against the database take no lock. The incarnation comparison at the next start is what
  notices those (`rollback-continuity.md`).
- **Bootstrap and reset** (`--bootstrap`, the setup wizard) neither take nor respect the lock.

## The restore's last line, and the incarnation

After the database is restored the restore stores this machine's incarnation in it, so that the
next start is not reported as a rollback. That store is tried four times over seven seconds (1 s,
2 s and 4 s between attempts), each on a new connection. If it still fails the restore is done
all the same, exit status 0, and its last line says so:

    RESTORE: DONE (the audit database was kept; the incarnation was not stored, so the next start shows a roll-back notice). Start the node to apply the restored state.

## Code

`ModularCA.Database/RestoreLock.cs` (the keys, `ServingDatabaseLock`, the command line's
`OwnConnectionRestoreExclusion`), `ModularCA.API/Startup/SchemaStartup.RestoreLock.cs` (the
start), `ModularCA.API/Startup/SignerRole.cs`, `ModularCA.Bootstrap/BackupRestore.cs`
(`TakeExclusionAsync`), `ModularCA.API/HealthChecks/RestoreLockHealthCheck.cs`,
`ModularCA.Core/Services/SchedulerService.cs` (the hold), `ModularCA.Core/Services/NodeRestoreGate.cs`
and `ModularCA.API/Middleware/RestoreGateMiddleware.cs` (a restore from the console), and
`modularca.adminui/src/pages/restoreFollow.ts` (the console following it). Tests:
`tests/ModularCA.Tests/Database/PostgresRestoreLockTests.cs` on real connections,
`tests/ModularCA.Tests/Bootstrap/RestoreExclusionTests.cs`,
`tests/ModularCA.Tests/Bootstrap/NodeRestoreGateTests.cs`, and the restore drills under
`tests/ModularCA.Tests/DisasterRecovery` with the real program.
