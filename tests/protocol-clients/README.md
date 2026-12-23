# EST, CMP and SCEP clients

Outside clients taking certificates from a fresh ModularCA over EST, CMP and SCEP.

`run.sh` installs ModularCA unattended in a container, from `bootstrap.yaml`, next to a
PostgreSQL. `setup.mjs` then sets it up through its admin API, and `clients.sh` enrolls with each
client and checks every certificate against the instance's root.

| Protocol | Client | What is checked |
|---|---|---|
| EST | curl and openssl | `cacerts`, the `/.well-known/est` path and `simpleenroll` with HTTP Basic; a wrong password is refused; the request profile refuses a missing and an email SAN |
| CMP | `openssl cmp` | `ir` with a shared secret, then `kur` signed with the certificate it got; a wrong secret is refused; the request profile refuses a DNS SAN |
| SCEP | micromdm `scepclient` | Enrollment with a challenge password, then a renewal signed with the certificate it got; a wrong challenge password is refused |

Each certificate issued must be for the name asked for, must not be a CA certificate, and must
chain to the root. A renewed one must have a serial number of its own. The EST and CMP requests are
made by `scripts/test-enrollment-protocols.sh`, which also runs by hand against any instance.

Every check prints a PASS or FAIL line. The run fails when a check fails, and when a protocol
passed no check at all.

## Run it

It needs Docker with the compose plugin, `sha256sum`, and a ModularCA image:

```sh
bash scripts/build-linux-dist.sh
docker build -f deploy/container/Containerfile \
  --build-arg DIST="$(ls dist/modularca-*-linux-x64.tar.gz)" -t modularca:ci .

MODULARCA_IMAGE=modularca:ci tests/protocol-clients/run.sh
KEEP=1 MODULARCA_IMAGE=modularca:ci tests/protocol-clients/run.sh     # leave it up afterwards
```

`scepclient` is built during the run, through the Go module proxy, at the version
`SCEPCLIENT_VERSION` names. `NODE_IMAGE` and `GO_IMAGE` choose other images. The second needs
bash, curl, Go and OpenSSL 3.0 or later.

In CI it is the "Protocol clients" workflow, `.github/workflows/protocol-clients.yml`.

## How it is set up

Setup makes two CAs. The root has an ECDSA key. "CI Issuing CA" has an RSA key, which SCEP needs,
and serves all three protocols.

Nothing in the product is switched off for the run. `setup.mjs` does what an administrator does:

1. `run.sh` makes a claim token and puts its SHA-256 in `bootstrap.yaml`. `setup.mjs` claims the
   `superadmin` account with the token and sets a random password.
2. It signs in, sets up an authenticator app, and signs in again with a code.
3. It steps up with a new code before each change. A code works once and a new one comes every 30
   seconds, so this takes about two and a half minutes.
4. It turns on HTTP Basic for EST, creates an account in the CA's Requester group for the EST
   client, and creates a CMP shared secret and a SCEP challenge password.

The claim token and the credentials are in two volumes, and the clients container sees only the
second. None is printed. `run.sh` removes the volumes when it ends, unless `KEEP=1`.

**This is a test arrangement.** A script that holds an administrator's password and authenticator
secret together has one factor, not two. Do not run a real instance that way.

## What it does not cover

- **EST `simplereenroll` and enrollment with a client certificate.** Both need `Est.AuthSubdomain`,
  a second host name on which the server asks for a client certificate.
- **CMP `cr`, `rr` and a dedicated CMP signer.** Here the Issuing CA signs its own CMP responses.
- **SCEP polling** for a request that waits for approval, and SCEP clients other than `scepclient`.
- **SCEP's choice of CA certificate.** `scepclient` is told the Issuing CA's fingerprint. Without
  it, it encrypts its request to every CA certificate the server returns, which fails on the ECDSA
  root.
- **Post-quantum keys, and a CA that signs with one.**

## Add a client

Put its section in `clients.sh`: set `section` to the protocol, call `pass` or `fail` once per
check, and use `check_certificate` on what it was issued. A new protocol also goes in the list the
summary loops over, so that a run in which it did nothing fails. A client that needs a credential
gets it from `setup.mjs`: create it there and return it from a function that `main` passes to
`writeCredentials`, then add its value to `credentials` in `clients.sh`, which keeps it out of the
log.
