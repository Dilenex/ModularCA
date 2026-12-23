#!/usr/bin/env bash
#
# Runs EST, CMP and SCEP with outside clients: installs ModularCA unattended in a container, sets
# it up through its admin API (setup.mjs), then enrolls with curl, openssl cmp and scepclient and
# checks every certificate against the root (clients.sh).
#
#   MODULARCA_IMAGE=modularca:ci tests/protocol-clients/run.sh
#
# Needs docker with the compose plugin, and sha256sum. KEEP=1 leaves the containers and volumes up
# afterwards for a look around, the run's credentials included;
# "docker compose -p protocol-clients --profile clients down -v" removes them.
#
# The exit code is 0 only when every check passed and every protocol ran at least one.
set -euo pipefail

cd "$(dirname "$0")"
repo="$(cd ../.. && pwd)"

: "${MODULARCA_IMAGE:?set MODULARCA_IMAGE to the image under test}"
export MODULARCA_IMAGE

CA=ca.protocol.test

work="$(mktemp -d)"
SEED_DIR="$work/seed"
mkdir -p "$SEED_DIR"

# The database lives only as long as this run, so its superuser password is made here and
# written nowhere but the two places that need it.
POSTGRES_PASSWORD="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
export POSTGRES_PASSWORD

# The first administrator's claim token. bootstrap.yaml gets only its SHA-256; the token goes to
# the setup container through a volume of its own.
(umask 077; head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$work/claim-token")
claim_hash="$(sha256sum < "$work/claim-token" | cut -d ' ' -f 1)"
sed "s/@CLAIM_TOKEN_SHA256@/$claim_hash/" bootstrap.yaml > "$SEED_DIR/bootstrap.yaml"
cat > "$SEED_DIR/setup-database.yaml" <<YAML
SqlRoot:
  Host: db
  Port: 5432
  Username: postgres
  Password: "$POSTGRES_PASSWORD"

SqlApp:
  Database: modularca-app
  Username: modularca_app

SqlAudit:
  Database: modularca-audit
  Username: modularca_audit
YAML
chmod 0644 "$SEED_DIR"/*.yaml

compose() { docker compose --profile clients "$@"; }
tools() { compose exec -T tools "$@"; }

cleanup() {
    if [[ "${KEEP:-}" == 1 ]]; then
        echo "KEEP=1: leaving the project up. Remove it with: docker compose -p protocol-clients --profile clients down -v"
    else
        compose down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# give_up <what>: says what failed, shows the end of the server's log, and ends the run.
give_up() {
    echo
    echo "== FAILED: $1" >&2
    echo "== ModularCA log (last 80 lines)"
    compose logs --no-color --tail 80 modularca || true
    exit 1
}

# wait_for <seconds> <command...>: retries the command every 3 seconds.
wait_for() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        (( SECONDS < deadline )) || return 1
        sleep 3
    done
}

# A run that was cancelled never reached its cleanup, and its database would refuse this run's
# claim token.
compose down -v --remove-orphans >/dev/null 2>&1 || true

echo "== Installing ModularCA unattended ($MODULARCA_IMAGE)"
# The files the containers read are copied into volumes through the tools container, not mounted
# from here: where docker is an engine reached over a socket, it cannot see this directory.
compose up -d tools
compose cp "$SEED_DIR/." tools:/seed/
compose cp setup.mjs tools:/scripts/setup.mjs
compose cp clients.sh tools:/scripts/clients.sh
compose cp "$repo/scripts/test-enrollment-protocols.sh" tools:/scripts/test-enrollment-protocols.sh
compose cp "$work/claim-token" tools:/admin/claim-token
tools sh -c 'chown -R 0:0 /admin && chmod 0700 /admin && chmod 0600 /admin/claim-token'
compose up -d db modularca || { compose logs --no-color --tail 80 db seed || true; give_up "the containers did not start"; }

# Bootstrap runs first and serves nothing; the CA certificates are downloadable once the node is up.
fetch_cas() {
    tools sh -ec "
        curl -fsS -H 'Accept: application/x-pem-file' -o /trust/root.pem http://$CA:8080/ca/ci-root
        curl -fsS -H 'Accept: application/x-pem-file' -o /trust/issuing.pem http://$CA:8080/ca/ci-issuing-ca
        { cat /trust/root.pem; echo; cat /trust/issuing.pem; } > /trust/bundle.pem"
}
wait_for 300 fetch_cas || give_up "ModularCA did not serve its CA certificates within 300 seconds"

# The node starts on a temporary certificate and replaces it with one from its own CA a moment
# later. Every client verifies the server, so wait until it verifies.
wait_for 180 tools curl -fsS --cacert /trust/bundle.pem "https://$CA:8443/api/v1/public/info" \
    || give_up "the HTTPS listener did not verify against the instance's CAs within 180 seconds"

echo
echo "== Setting up the instance through its admin API"
compose run --rm -T --no-deps setup || give_up "the instance was not set up; the call that failed is above"

echo
compose run --rm -T --no-deps clients || give_up "a client check failed; the FAIL lines are above"
