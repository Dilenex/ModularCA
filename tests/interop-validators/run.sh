#!/usr/bin/env bash
#
# Runs the outside validators: exports what the product signs, for every algorithm a CA may
# hold, then has implementations other than BouncyCastle check it, each in a container of its
# own, and prints a table of what passed.
#
#   tests/interop-validators/run.sh                       # export, then every validator
#   tests/interop-validators/run.sh openssl               # only the validators named
#   FIXTURES=/some/dir tests/interop-validators/run.sh    # validate an earlier export as it is
#
# Needs docker, curl and sha256sum and, unless FIXTURES is given, the .NET SDK. Every tool outside
# .NET runs in a public image, pinned by tag (and the one moving tag by digest); override one with
# OPENSSL_IMAGE, OPENSSL36_IMAGE, JDK_IMAGE or GO_IMAGE. The BouncyCastle jar is fetched from Maven
# Central and checked against BC_JAR_SHA256; BC_JAR names a local copy instead. The scep-client
# validator fetches the SCEP library of the micromdm client through the Go module proxy, at the
# version SCEP_LIB pins, which the Go checksum database verifies.
#
# Exits 0 only when no check failed, every validator passed at least one check of each control
# case (RSA, ECDSA) and failed none, the SCEP cases passed, and at least one post-quantum
# signature check passed. A run
# in which everything was skipped is a failure.
set -euo pipefail

cd "$(dirname "$0")"
here="$(pwd)"
repo="$(cd ../.. && pwd)"

ALL_VALIDATORS=(openssl openssl-3.6 jdk go bc-java scep-client)
validators=("$@")
[[ ${#validators[@]} -gt 0 ]] || validators=("${ALL_VALIDATORS[@]}")
for v in "${validators[@]}"; do
    case " ${ALL_VALIDATORS[*]} " in
        *" $v "*) ;;
        *) echo "unknown validator: $v (expected one of: ${ALL_VALIDATORS[*]})" >&2; exit 2 ;;
    esac
done

# OpenSSL 3.5, the long-term support release: the first with ML-DSA, SLH-DSA and ML-KEM.
OPENSSL_IMAGE="${OPENSSL_IMAGE:-docker.io/alpine/openssl:3.5.10}"
# OpenSSL 3.6 or later, for KEMRecipientInfo, which openssl cms reads from 3.6.0. Debian forky
# (testing) is the one public image found that carries it; its tag moves, so it is pinned by digest.
OPENSSL36_IMAGE="${OPENSSL36_IMAGE:-docker.io/library/buildpack-deps:forky-curl@sha256:44dbd930448e6c77881037c80d0d3c722bee5f0d8616f67dc16367de4a74ce87}"
JDK_IMAGE="${JDK_IMAGE:-docker.io/library/eclipse-temurin:25.0.5.1_2-jdk-noble}"
GO_IMAGE="${GO_IMAGE:-docker.io/library/golang:1.27.4-trixie}"
# What scepclient 2.3.0 (github.com/micromdm/scep/v2, the version Debian 13 ships) reads a reply
# with: its go.mod requires this revision.
SCEP_LIB="${SCEP_LIB:-github.com/smallstep/scep@v0.0.0-20241223071629-a37a330173bc}"
BC_VERSION="${BC_VERSION:-1.87}"
BC_JAR_SHA256="${BC_JAR_SHA256:-12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa}"

work="$(mktemp -d)"
volume="interop-validators-$$-$RANDOM"
cleanup() {
    docker rm -f "$volume-copy" >/dev/null 2>&1 || true
    docker volume rm -f "$volume" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

export_failed=0
if [[ -n "${FIXTURES:-}" ]]; then
    fixtures="$(cd "$FIXTURES" && pwd)"
    echo "== Validating the export in $fixtures"
else
    fixtures="$work/fixtures"
    echo "== Exporting the fixtures (Category=InteropExport)"
    if ! MODULARCA_INTEROP_OUT="$fixtures" dotnet test "$repo/tests/ModularCA.Tests/ModularCA.Tests.csproj" -c Debug \
        --filter "Category=InteropExport" --logger "console;verbosity=normal"; then
        export_failed=1
        echo "== The export failed; validating what it wrote" >&2
    fi
fi
if [[ ! -s "$fixtures/manifest.tsv" ]]; then
    echo "no manifest.tsv in $fixtures: nothing to validate" >&2
    exit 1
fi

# The fixtures and the validators reach the containers through a volume, not a bind mount:
# where the job itself runs in a container and docker is an engine reached over a socket, the
# engine cannot see this directory. The copy container is created and never started.
echo "== Copying the fixtures into volume $volume"
docker volume create "$volume" >/dev/null
docker container create --name "$volume-copy" -v "$volume:/work" "$OPENSSL_IMAGE" true >/dev/null
docker cp "$fixtures" "$volume-copy:/work/fixtures"
for f in openssl.sh Validate.java validate.go scepclient.go; do
    docker cp "$here/$f" "$volume-copy:/work/$f"
done
if [[ " ${validators[*]} " == *" bc-java "* ]]; then
    jar="${BC_JAR:-}"
    if [[ -z "$jar" ]]; then
        jar="$work/bcprov-jdk18on-$BC_VERSION.jar"
        curl -fsSL -o "$jar" "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/$BC_VERSION/bcprov-jdk18on-$BC_VERSION.jar"
    fi
    echo "$BC_JAR_SHA256  $jar" | sha256sum -c -
    docker cp "$jar" "$volume-copy:/work/bcprov.jar"
fi
docker rm "$volume-copy" >/dev/null

# run_validator <name>: one validator in its container, over the volume mounted read-only.
run_validator() {
    local mount=(--rm -v "$volume:/work:ro")
    case "$1" in
        openssl) docker run "${mount[@]}" --entrypoint sh "$OPENSSL_IMAGE" /work/openssl.sh /work/fixtures ;;
        openssl-3.6) docker run "${mount[@]}" -e OPENSSL_REQUIRE_KEMRI=1 --entrypoint sh "$OPENSSL36_IMAGE" /work/openssl.sh /work/fixtures ;;
        jdk) docker run "${mount[@]}" --entrypoint java "$JDK_IMAGE" /work/Validate.java /work/fixtures ;;
        bc-java) docker run "${mount[@]}" --entrypoint java "$JDK_IMAGE" -cp /work/bcprov.jar /work/Validate.java /work/fixtures bc ;;
        # The build cache is in the container's own file system; GOTOOLCHAIN=local keeps the go
        # command from fetching another toolchain.
        go) docker run "${mount[@]}" -e GOTOOLCHAIN=local --entrypoint go "$GO_IMAGE" run /work/validate.go /work/fixtures ;;
        # A module of its own in the container's file system, since the volume is read-only.
        scep-client) docker run "${mount[@]}" -e GOTOOLCHAIN=local -e SCEP_LIB="$SCEP_LIB" --entrypoint sh "$GO_IMAGE" -c \
            'mkdir /tmp/scepcheck && cp /work/scepclient.go /tmp/scepcheck/main.go && cd /tmp/scepcheck && go mod init scepcheck && go get "$SCEP_LIB" && go run . /work/fixtures' ;;
    esac
}

image_of() {
    case "$1" in
        openssl) echo "$OPENSSL_IMAGE" ;;
        openssl-3.6) echo "$OPENSSL36_IMAGE" ;;
        jdk) echo "$JDK_IMAGE" ;;
        bc-java) echo "$JDK_IMAGE + bcprov-jdk18on $BC_VERSION" ;;
        go) echo "$GO_IMAGE" ;;
        scep-client) echo "$GO_IMAGE + ${SCEP_LIB##*/}" ;;
    esac
}

for v in "${validators[@]}"; do
    echo
    echo "== $v ($(image_of "$v"))"
    set +e
    run_validator "$v" 2>&1 | tee "$work/$v.out"
    status=${PIPESTATUS[0]}
    set -e
    if (( status != 0 )) && ! grep -q '^FAIL ' "$work/$v.out"; then
        echo "FAIL - $v-exit the validator exited $status without reporting a failed check" | tee -a "$work/$v.out"
    fi
done

# The summary: per case and validator, the number of checks that passed, failed and were skipped.
echo
echo "== Summary (pass/fail/skip per case and validator)"
families="$work/families"
awk -F'\t' '!/^#/ && NF { print $1, $2 }' "$fixtures/manifest.tsv" > "$families"
printf '%-46s' case
for v in "${validators[@]}"; do printf ' %-12s' "$v"; done
printf '\n'
failed=0
while read -r name family; do
    printf '%-46s' "$name"
    for v in "${validators[@]}"; do
        counts="$(awk -v c="$name" '$2 == c && ($1 == "PASS" || $1 == "FAIL" || $1 == "SKIP") { n[$1]++ }
            END { printf "%d/%d/%d", n["PASS"], n["FAIL"], n["SKIP"] }' "$work/$v.out")"
        printf ' %-12s' "$counts"
    done
    printf '\n'
done < "$families"

echo
any_fail=0
for v in "${validators[@]}"; do
    if grep -q '^FAIL ' "$work/$v.out"; then
        any_fail=1
        echo "== $v: failed checks"
        grep '^FAIL ' "$work/$v.out" | sed 's/^/  /'
    fi
done
(( any_fail == 0 )) || failed=1

# Every validator must have checked each control case and passed it: a harness that cannot
# verify an RSA or ECDSA chain says nothing about the post-quantum cases.
while read -r name family; do
    [[ "$family" == classical ]] || continue
    for v in "${validators[@]}"; do
        [[ "$v" == scep-client ]] && continue
        passes="$(awk -v c="$name" '$1 == "PASS" && $2 == c' "$work/$v.out" | wc -l)"
        fails="$(awk -v c="$name" '$1 == "FAIL" && $2 == c' "$work/$v.out" | wc -l)"
        if (( passes == 0 || fails > 0 )); then
            echo "== control case $name did not pass in $v ($passes passed, $fails failed)" >&2
            failed=1
        fi
    done
done < "$families"

# The SCEP answers are CMS, which only the OpenSSL validators read here: each OpenSSL validator in
# the run must have passed each of the four SCEP cases and failed none. The cases are named here,
# not taken from the manifest, so a manifest without them fails rather than passing with nothing
# checked, and a skipped check is not a pass.
scep_cases=(scep-certrep-rsa-2048 scep-certrep-p-256 scep-certrep-p-384 scep-certrep-p-521)
openssl_in_run=0
for v in "${validators[@]}"; do if [[ "$v" == openssl* ]]; then openssl_in_run=1; fi; done
(( openssl_in_run )) || scep_cases=()
for name in "${scep_cases[@]}"; do
    if ! awk -v c="$name" '$1 == c && $2 == "scep" { found = 1 } END { exit !found }' "$families"; then
        echo "== SCEP case $name is not in the manifest" >&2
        failed=1
    fi
    for v in "${validators[@]}"; do
        [[ "$v" == openssl* ]] || continue
        passes="$(awk -v c="$name" '$1 == "PASS" && $2 == c' "$work/$v.out" | wc -l)"
        fails="$(awk -v c="$name" '$1 == "FAIL" && $2 == c' "$work/$v.out" | wc -l)"
        if (( passes == 0 || fails > 0 )); then
            echo "== SCEP case $name did not pass in $v ($passes passed, $fails failed)" >&2
            failed=1
        fi
    done
done

# The SCEP client's own code must have accepted the answer to an RSA requester, the only kind
# that client enrolls: the signature, the envelope, and the certificate it would save.
for v in "${validators[@]}"; do
    [[ "$v" == scep-client ]] || continue
    passes="$(awk '$1 == "PASS" && $2 == "scep-certrep-rsa-2048"' "$work/$v.out" | wc -l)"
    fails="$(awk '$1 == "FAIL"' "$work/$v.out" | wc -l)"
    if (( passes == 0 || fails > 0 )); then
        echo "== SCEP case scep-certrep-rsa-2048 did not pass in $v ($passes passed, $fails failed)" >&2
        failed=1
    fi
done

# At least one post-quantum signature was verified by something other than BouncyCastle. A parse
# checks structure only and does not count, and neither does a SCEP case, which is classical.
pq_passes=0
while read -r name family; do
    [[ "$family" == classical || "$family" == scep ]] && continue
    for v in "${validators[@]}"; do
        n="$(awk -v c="$name" '$1 == "PASS" && $2 == c && $3 != "parse"' "$work/$v.out" | wc -l)"
        pq_passes=$((pq_passes + n))
    done
done < "$families"
echo "== Post-quantum checks passed (parse excluded): $pq_passes"
if (( pq_passes == 0 )); then
    echo "== no post-quantum check passed: an all-skip run is not a pass" >&2
    failed=1
fi

if (( export_failed )); then
    echo "== the export itself failed; see the dotnet test output above" >&2
    failed=1
fi
exit "$failed"
