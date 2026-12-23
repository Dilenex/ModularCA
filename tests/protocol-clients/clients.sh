#!/usr/bin/env bash
#
# The client checks, run by run.sh inside the clients container once setup.mjs has left its
# credentials in /creds. EST and CMP go through scripts/test-enrollment-protocols.sh (curl and
# openssl cmp), SCEP through micromdm's scepclient; each certificate is then checked against the
# instance's root.
#
# Every check prints one PASS or FAIL line. The exit code is 0 only when none failed and each
# protocol passed at least one.
set -uo pipefail

: "${BASE_URL:?}" "${CA_LABEL:?}" "${SCEPCLIENT_VERSION:?}"

ROOT=/trust/root.pem
ISSUING=/trust/issuing.pem
BUNDLE=/trust/bundle.pem
export SSL_CERT_FILE="$BUNDLE"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

declare -A passed=() failed=()
section=setup
pass() { printf '  PASS  %s\n' "$1"; passed[$section]=$(( ${passed[$section]:-0} + 1 )); }
fail() { printf '  FAIL  %s\n' "$1"; failed[$section]=$(( ${failed[$section]:-0} + 1 )); }

# show <file>: the end of a client's output, with the run's credentials taken out.
show() {
    local text value
    text="$(tail -n 15 "$1" 2>/dev/null)"
    for value in "${credentials[@]}"; do
        [[ -z "$value" ]] || text="${text//"$value"/[redacted]}"
    done
    printf '%s\n' "$text" | sed 's/^/        /'
}

subject_cn() { openssl x509 -in "$1" -noout -subject -nameopt multiline,utf8 2>/dev/null | sed -n 's/^ *commonName *= //p'; }
serial() { openssl x509 -in "$1" -noout -serial 2>/dev/null; }

# check_certificate <what> <pem file> <common name>: an end-entity certificate for the name that
# chains to the root through the Issuing CA.
check_certificate() {
    local what="$1" pem="$2" cn="$3" problem=""
    if [[ ! -s "$pem" ]]; then
        problem="no certificate was saved"
    elif [[ "$(subject_cn "$pem")" != "$cn" ]]; then
        problem="its common name is '$(subject_cn "$pem")', not '$cn'"
    elif openssl x509 -in "$pem" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE'; then
        problem="it is a CA certificate"
    elif ! openssl verify -CAfile "$ROOT" -untrusted "$ISSUING" "$pem" > "$work/verify.log" 2>&1; then
        problem="it does not chain to the root"
    fi
    if [[ -z "$problem" ]]; then
        pass "$what: the certificate is for $cn and chains to the root"
        return 0
    fi
    fail "$what: $problem"
    [[ "$problem" != *chain* ]] || show "$work/verify.log"
    return 1
}

# check_new_serial <what> <old pem> <new pem>
check_new_serial() {
    if [[ -s "$2" && -s "$3" && "$(serial "$2")" != "$(serial "$3")" ]]; then
        pass "$1: the new certificate has a serial number of its own"
    else
        fail "$1: there is no new certificate with a serial number of its own"
    fi
}

credentials=()
for file in est.netrc cmp.secret cmp.ref scep.challenge; do
    [[ -s "/creds/$file" ]] || { echo "  FAIL  /creds/$file is missing: setup.mjs did not finish"; exit 1; }
done
est_user="$(awk '{ print $4 }' /creds/est.netrc)"
cmp_ref="$(cat /creds/cmp.ref)"
credentials=("$(awk '{ print $6 }' /creds/est.netrc)" "$(cat /creds/cmp.secret)" "$(cat /creds/scep.challenge)")

for tool in curl openssl awk base64 go; do
    command -v "$tool" >/dev/null || { echo "  FAIL  the clients image has no $tool"; exit 1; }
done
echo "== Clients: $(openssl version), $(curl --version | head -n 1 | cut -d ' ' -f 1,2), scepclient $SCEPCLIENT_VERSION"

# ── EST and CMP ──────────────────────────────────────────────────────────────
issued="$work/issued"
mkdir -p "$issued"
bash /scripts/test-enrollment-protocols.sh "$BASE_URL" "$CA_LABEL" \
    --cacert "$BUNDLE" --save-dir "$issued" --enforcement \
    --basic-netrc /creds/est.netrc --cmp-secret-file /creds/cmp.secret --cmp-ref "$cmp_ref" 2>&1 \
    | tee "$work/protocols.log"
script_status=${PIPESTATUS[0]}

# Its PASS and FAIL lines count here, under the heading each stands below.
while read -r name good bad; do
    passed[$name]=$good
    failed[$name]=$bad
done < <(sed 's/\x1b\[[0-9;]*m//g' "$work/protocols.log" | awk '
    BEGIN { name = "setup" }
    /^== EST/ { name = "EST" }
    /^== CMP/ { name = "CMP" }
    /^  PASS  / { good[name]++ }
    /^  FAIL  / { bad[name]++ }
    END { n = split("setup EST CMP", names, " "); for (i = 1; i <= n; i++) print names[i], good[names[i]] + 0, bad[names[i]] + 0 }')
if (( script_status != 0 && ${failed[setup]} + ${failed[EST]} + ${failed[CMP]} == 0 )); then
    section=setup
    fail "test-enrollment-protocols.sh ended with status $script_status and no FAIL line"
fi

echo
echo "== EST: what was issued, and a wrong password"
section=EST
check_certificate "EST simpleenroll" "$issued/est.pem" "$est_user"

# The request that was just answered with a certificate, with nothing changed but the password.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/est.key" \
    -subj "/CN=$est_user" -addext "subjectAltName=DNS:$est_user" -outform DER -out "$work/est.der" 2>/dev/null
base64 -w 0 "$work/est.der" > "$work/est.b64"
awk '{ $6 = "not-the-password"; print }' /creds/est.netrc > "$work/wrong.netrc"
code="$(curl -sS --max-time 30 --cacert "$BUNDLE" --netrc-file "$work/wrong.netrc" -o "$work/est.body" -w '%{http_code}' \
    -H 'Content-Type: application/pkcs10' -H 'Content-Transfer-Encoding: base64' --data-binary "@$work/est.b64" \
    "$BASE_URL/est/$CA_LABEL/simpleenroll" 2> "$work/est.log")"
case "$code" in
    # RFC 7030 section 3.2.3: 401, which a client that waits for the challenge needs.
    401) pass "EST simpleenroll with the account's name and a wrong password: refused (HTTP $code)" ;;
    *) fail "EST simpleenroll with the account's name and a wrong password: HTTP $code"
       show "$work/est.log"; show "$work/est.body" ;;
esac

echo
echo "== CMP: what was issued, and a wrong secret"
section=CMP
check_certificate "CMP ir" "$issued/cmp-ir.pem" cmp-probe.example.test
check_certificate "CMP kur" "$issued/cmp-kur.pem" cmp-probe.example.test
check_new_serial "CMP kur" "$issued/cmp-ir.pem" "$issued/cmp-kur.pem"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/cmp.key" 2>/dev/null
if openssl cmp -cmd ir -server "$BASE_URL/cmp/$CA_LABEL" -tls_used -tls_trusted "$BUNDLE" -trusted "$BUNDLE" \
    -ref "$cmp_ref" -secret pass:not-the-secret -unprotected_errors -subject /CN=cmp-probe.example.test \
    -newkey "$work/cmp.key" -certout "$work/cmp-wrong.pem" > "$work/cmp.log" 2>&1 || [[ -s "$work/cmp-wrong.pem" ]]; then
    [[ -s "$work/cmp-wrong.pem" ]] && fail "CMP ir with a wrong secret: a certificate was issued" \
        || fail "CMP ir with a wrong secret: openssl reported success"
elif grep -q 'received ERROR' "$work/cmp.log"; then
    pass "CMP ir with a wrong secret: refused by the server, no certificate"
else
    fail "CMP ir with a wrong secret: it failed, but not on an answer from the server"
    show "$work/cmp.log"
fi

# ── SCEP ─────────────────────────────────────────────────────────────────────
echo
echo "== SCEP (RFC 8894)"
section=SCEP
device=scep-device.protocol.test

# scepclient encrypts its request to every certificate GetCACert returns unless told which one is
# the CA. Here that is the Issuing CA and the root, whose ECDSA key nothing can be encrypted to.
fingerprint="$(openssl x509 -in "$ISSUING" -noout -fingerprint -sha256 | cut -d = -f 2)"

# scep <directory> <challenge>: one run of scepclient, which keeps its key, request and
# certificate in the directory. It retries a pending answer for ever, hence the limit.
scep() {
    timeout 120 "$work/bin/scepclient" -server-url "$BASE_URL/scep/$CA_LABEL" -ca-fingerprint "$fingerprint" \
        -private-key "$1/device.key" -certificate "$1/device.pem" -cn "$device" -organization "ModularCA CI" \
        -challenge "$2" > "$1/client.log" 2>&1
}

if ! GOBIN="$work/bin" go install "github.com/micromdm/scep/v2/cmd/scepclient@$SCEPCLIENT_VERSION" > "$work/go.log" 2>&1; then
    fail "scepclient $SCEPCLIENT_VERSION could not be built"
    show "$work/go.log"
else
    mkdir -p "$work/scep" "$work/scep-wrong"

    if scep "$work/scep" "$(cat /creds/scep.challenge)"; then
        pass "scepclient enrolled with the challenge password"
        cp "$work/scep/device.pem" "$work/scep/first.pem"
        check_certificate "SCEP enrollment" "$work/scep/device.pem" "$device"
        if [[ "$(openssl x509 -in "$work/scep/device.pem" -noout -pubkey)" == "$(openssl pkey -in "$work/scep/device.key" -pubout 2>/dev/null)" ]]; then
            pass "SCEP enrollment: the certificate is for the device's key"
        else
            fail "SCEP enrollment: the certificate is not for the device's key"
        fi

        # The same command again. It finds its certificate, so it sends a RenewalReq signed with it.
        if scep "$work/scep" "$(cat /creds/scep.challenge)"; then
            pass "scepclient renewed, signing with the certificate it holds"
            check_certificate "SCEP renewal" "$work/scep/device.pem" "$device"
            check_new_serial "SCEP renewal" "$work/scep/first.pem" "$work/scep/device.pem"
        else
            fail "scepclient could not renew"
            show "$work/scep/client.log"
        fi
    else
        fail "scepclient could not enroll with the challenge password"
        show "$work/scep/client.log"
    fi

    if scep "$work/scep-wrong" not-the-challenge || [[ -e "$work/scep-wrong/device.pem" ]]; then
        fail "scepclient with a wrong challenge password: it was given a certificate"
    elif grep -q failInfo "$work/scep-wrong/client.log"; then
        pass "scepclient with a wrong challenge password: refused by the server, no certificate"
    else
        fail "scepclient with a wrong challenge password: it failed, but not on an answer from the server"
        show "$work/scep-wrong/client.log"
    fi
fi

# ── summary ──────────────────────────────────────────────────────────────────
echo
echo "== Result"
status=0
for section in setup EST CMP SCEP; do
    good=${passed[$section]:-0} bad=${failed[$section]:-0} verdict=pass
    if (( bad > 0 )); then
        verdict=FAIL
    elif (( good == 0 )); then
        verdict="FAIL (no check ran)"
    fi
    [[ "$verdict" == pass ]] || status=1
    printf '  %-6s %2d passed, %d failed  %s\n' "$section" "$good" "$bad" "$verdict"
done
exit "$status"
