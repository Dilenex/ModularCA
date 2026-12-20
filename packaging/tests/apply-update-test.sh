#!/bin/bash
# Runs deploy/update/modularca-apply-update.sh, the root host update helper, against a fake
# /opt/modularca. The script is sourced and its directories and seams overridden, as the install.sh
# tests do; the unit sets none of these. runuser, systemd-run, dpkg and systemd-detect-virt are
# stubs, and the installed build's --verify-package is a stub that accepts only the packages this test "signed"
# (the real check is tested in C#). tar, gzip and sha256sum are the real ones. Needs no root.
#
#   bash packaging/tests/apply-update-test.sh
#
# Asserts: a request the console could write installs the staged package exactly once, by the new
# archive's install.sh from a root-owned copy, consumes the request and writes the result; every
# hostile request or package is refused with nothing executed; a request cannot switch the
# signature check off; the manual mode verifies by default, and --no-verify-package skips only the
# signature (structure and version still checked) and says so in the result. Also: a package with
# a trailer member appended is still listed by tar, and install.sh's handling of the path unit.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
HELPER="$HERE/../../deploy/update/modularca-apply-update.sh"
INSTALL_SH="$HERE/../install.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PASSES=0
FAILS=0
OUT=

A="$WORK/opt/modularca"
U="$A/updates"
BIN="$WORK/bin"
RUNS="$WORK/installer-runs"
TRUSTED="$WORK/trusted"
mkdir -p "$BIN"

cat > "$BIN/runuser" <<'STUB'
#!/bin/bash
# runuser -u USER -- COMMAND...: runs COMMAND as this user.
[[ $1 == -u && $3 == -- ]] || { echo "runuser stub: unexpected $*" >&2; exit 2; }
printf '%s\n' "$*" >> "$RUNUSER_LOG"
shift 3
exec "$@"
STUB
cat > "$BIN/systemd-run" <<'STUB'
#!/bin/bash
# systemd-run OPTIONS... -- COMMAND...: records the call, then runs COMMAND with only the -E
# variables, as the transient unit would. SYSTEMD_RUN_FAIL=1 fails as a unit that cannot start.
printf '%s\n' "$*" >> "$SYSTEMD_RUN_LOG"
if [[ ${SYSTEMD_RUN_FAIL:-0} == 1 ]]; then
    echo "Failed to start transient service unit: Access denied" >&2
    exit 1
fi
envs=()
while [[ $# -gt 0 && $1 != -- ]]; do
    if [[ $1 == -E ]]; then envs+=("$2"); shift; fi
    shift
done
[[ $1 == -- ]] || { echo "systemd-run stub: no --" >&2; exit 2; }
shift
exec env -i PATH=/usr/bin:/bin "${envs[@]}" "$@"
STUB
cat > "$BIN/dpkg" <<'STUB'
#!/bin/bash
[[ ${DPKG_OWNS:-0} == 1 ]]
STUB
cat > "$BIN/systemd-detect-virt" <<'STUB'
#!/bin/bash
[[ ${IN_CONTAINER:-0} == 1 ]]
STUB
chmod +x "$BIN"/*
export RUNUSER_LOG="$WORK/runuser-log"
export SYSTEMD_RUN_LOG="$WORK/systemd-run-log"

check() {
    if eval "$2"; then
        PASSES=$((PASSES + 1))
    else
        FAILS=$((FAILS + 1))
        printf 'FAIL: %s\n  (%s)\n' "$1" "$2"
        printf '  output: %s\n' "$OUT"
    fi
}

# The installed build: VERSION and a ModularCA.API whose --verify-package accepts a package whose
# SHA-256 is listed in $TRUSTED with its version, like the real one prints it. It runs under env -i,
# so the paths are written into it.
installed() {
    rm -rf "$A"
    mkdir -p "$U"
    echo "$1" > "$A/VERSION"
    cat > "$A/ModularCA.API" <<STUB
#!/bin/bash
[[ \$1 == --verify-package && -n \$2 ]] || { echo "unexpected \$*" >&2; exit 1; }
sha=\$(sha256sum -- "\$2" | cut -d' ' -f1)
line=\$(grep "^\$sha " "$TRUSTED") || { echo "NOT VERIFIED (unsigned): no trailer" >&2; exit 2; }
echo "verified: \$2 is signed by the ModularCA release key 00."
echo "version=\${line#* }"
echo "platform=linux-x64"
echo "sha256=\$sha"
STUB
    chmod +x "$A/ModularCA.API"
    : > "$RUNS"
    : > "$TRUSTED"
    : > "$RUNUSER_LOG"
    : > "$SYSTEMD_RUN_LOG"
}

# package FILE VERSION [TOP] [VERSION_FILE]: a release archive whose install.sh records the
# directory it ran from.
package() {
    local file=$1 version=$2 top=${3:-modularca-$2-linux-x64} content=${4:-$2} dir
    dir=$(mktemp -d "$WORK/pkg.XXXXXX")
    mkdir -p "$dir/$top"
    printf '#!/bin/bash\necho "$PWD" >> "%s"\necho "installer ran"\n' "$RUNS" > "$dir/$top/install.sh"
    echo "$content" > "$dir/$top/VERSION"
    : > "$dir/$top/ModularCA.API"
    tar -czf "$file" -C "$dir" "$top"
    rm -rf "$dir"
}

# trust FILE VERSION: the stub verifier accepts FILE as a signed package of VERSION.
trust() { echo "$(sha256sum -- "$1" | cut -d' ' -f1) $2" >> "$TRUSTED"; }

# stage FILE: puts FILE where the console stages it, under the name its version gives.
stage() {
    mkdir -p "$U/staged"
    cp "$1" "$U/staged/$2"
}

sha_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# request JSON: writes updates/apply.request.
request() { printf '%s' "$1" > "$U/apply.request"; }

good_request() {
    local name=$1 sha=$2 version=$3
    request "{\"requestId\":\"0123456789abcdef0123456789abcdef\",\"fileName\":\"$name\",\"sha256\":\"$sha\",\"version\":\"$version\",\"requestedBy\":\"admin\",\"requestedAt\":\"2026-12-14T10:00:00\\u002B00:00\"}"
}

# run ARGS...: sources the helper, points it at the fake root and runs main.
run() {
    local test_root=$WORK
    (
        # The helper has a WORK of its own.
        . "$HELPER"
        PATH="$BIN:$PATH"
        APP_DIR="$A"
        UPDATES_DIR="$U"
        WORK_PARENT="$test_root/opt"
        CONTAINER_MARKERS=("$test_root/no-such-marker")
        SYSTEMD_RUN=${SYSTEMD_RUN_AT:-$test_root/bin/systemd-run}
        is_root() { return 0; }
        take_lock() { return 0; }
        owner_of() { echo "${FAKE_OWNER:-root}"; }
        main "$@"
    ) 2>&1
    RC=$?
}

result() { cat "$U/last-result.json" 2>/dev/null; }
ran_never() { [ ! -s "$RUNS" ]; }
no_work_left() { [ -z "$(find "$WORK/opt" -maxdepth 1 -name '.modularca-update.*' 2>/dev/null)" ]; }
outcome_is() { result | grep -q "\"outcome\":\"$1\""; }

NAME=modularca-1.2.0-linux-x64.tar.gz

# ── the console's request: a good one ──────────────────────────────────────────────────────────
installed 1.1.0
package "$WORK/good.tar.gz" 1.2.0
trust "$WORK/good.tar.gz" 1.2.0
stage "$WORK/good.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/good.tar.gz")" 1.2.0
OUT=$(run --from-request; echo "RC=$RC")
check "request: a good request installs and exits 0" 'printf "%s" "$OUT" | grep -q "RC=0" && outcome_is applied'
check "request: the new install.sh ran exactly once" '[ "$(grep -c "" "$RUNS")" = 1 ]'
check "request: it ran from the root-owned copy, not from updates/" 'grep -q "^$WORK/opt/.modularca-update\.[^/]*/unpacked/modularca-1.2.0-linux-x64$" "$RUNS" && ! grep -q "/updates/" "$RUNS"'
check "request: the request is consumed" '[ ! -e "$U/apply.request" ] && [ ! -e "$U/.apply.request.taken" ]'
check "request: the result carries the request id, the versions and a verified signature" 'result | grep -q "\"requestId\":\"0123456789abcdef0123456789abcdef\"" && result | grep -q "\"fromVersion\":\"1.1.0\"" && result | grep -q "\"toVersion\":\"1.2.0\"" && result | grep -q "\"signatureVerified\":true"'
check "request: the installer output reaches the result" 'result | grep -q "installer ran"'
check "request: the staged package is removed and the work directory cleaned up" '[ ! -e "$U/staged" ] && no_work_left'
check "request: the request, the package and the result are handled as the service account" 'grep -q -- "-u modularca -- env -i .* mv -f -- $U/apply.request" "$RUNUSER_LOG" && grep -q -- "-u modularca -- env -i .* head -c [0-9]* -- $U/staged/$NAME" "$RUNUSER_LOG" && grep -q -- "-u modularca -- env -i .*/bin/sh -c" "$RUNUSER_LOG"'
check "request: the verifier is the installed build, run in a transient unit" 'grep -q -- "-- $A/ModularCA.API --verify-package $WORK/opt/.modularca-update" "$SYSTEMD_RUN_LOG"'
check "request: the transient unit has a dynamic user, no network and a time limit" 'grep -q -- "--wait --pipe --collect" "$SYSTEMD_RUN_LOG" && grep -q -- "-p DynamicUser=yes" "$SYSTEMD_RUN_LOG" && grep -q -- "-p PrivateNetwork=yes" "$SYSTEMD_RUN_LOG" && grep -q -- "-p NoNewPrivileges=yes" "$SYSTEMD_RUN_LOG" && grep -q -- "-p ProtectSystem=strict" "$SYSTEMD_RUN_LOG" && grep -q -- "-p RuntimeMaxSec=[0-9]" "$SYSTEMD_RUN_LOG" && grep -q -- "-E DOTNET_EnableDiagnostics=0" "$SYSTEMD_RUN_LOG"'
check "request: the verifier never runs as the service account" '! grep -q -- "ModularCA.API" "$RUNUSER_LOG"'

# ── the console's request: hostile ones, each refused with nothing run ─────────────────────────
# hostile LABEL REASON: runs the request mode and checks it was refused for REASON (a pattern),
# nothing ran, and the request is gone.
hostile() {
    local want=$2
    OUT=$(run --from-request; echo "RC=$RC")
    check "hostile: $1: refused" 'printf "%s" "$OUT" | grep -q "RC=1" && outcome_is refused && result | grep -q "\"reason\":\"[^\"]*$want"'
    check "hostile: $1: nothing ran and the request is consumed" 'ran_never && [ ! -e "$U/apply.request" ] && no_work_left'
}
fresh() {
    installed 1.1.0
    package "$WORK/good.tar.gz" 1.2.0
    trust "$WORK/good.tar.gz" 1.2.0
    stage "$WORK/good.tar.gz" "$NAME"
    SHA=$(sha_of "$WORK/good.tar.gz")
}

fresh; good_request "../$NAME" "$SHA" 1.2.0
hostile "a fileName with a path" "fileName is not modularca"
fresh; good_request "evil.sh" "$SHA" 1.2.0
hostile "a fileName not of the pattern" "fileName is not modularca"
fresh; good_request "modularca-1.2.0-linux-x64.tar.gz/../../x" "$SHA" 1.2.0
hostile "a fileName with .. after the pattern" "fileName is not modularca"
fresh; good_request "$NAME" "ABC" 1.2.0
hostile "a sha256 that is not 64 hex digits" "no valid sha256"
fresh; good_request "$NAME" "$(printf '0%.0s' {1..64})" 1.2.0
hostile "a sha256 that is not the staged package's" "SHA-256 differs"
fresh; request "{\"requestId\":\"0123456789abcdef0123456789abcdef\",\"fileName\":\"$NAME\",\"fileName\":\"other\",\"sha256\":\"$SHA\",\"version\":\"1.2.0\"}"
hostile "a fileName given twice" "no valid fileName"
fresh; request "{\"fileName\":\"$NAME\",\"sha256\":\"$SHA\",\"version\":\"1.2.0\"}"
hostile "no requestId" "no valid requestId"
fresh; request "{\"requestId\":\"0123456789abcdef0123456789abcdef\",\"fileName\":\"$NAME\",\"sha256\":\"$SHA\",\"version\":\"1.2.0\",\"pad\":\"$(head -c 5000 /dev/zero | tr '\0' a)\"}"
hostile "a request over 4 KB" "larger than 4096 bytes"
fresh; request 'fileName=x; rm -rf /'
hostile "a request that is not JSON" "not a JSON object"
fresh; rm -rf "$U/staged"; good_request "$NAME" "$SHA" 1.2.0
hostile "nothing staged" "nothing is staged"
fresh; rm -f "$U/staged/$NAME"; mkdir -p "$U/staged/$NAME"; good_request "$NAME" "$SHA" 1.2.0
hostile "a staged package that is a directory" "not a regular file"
fresh; rm -f "$U/staged/$NAME"; ln -s "$WORK/good.tar.gz" "$U/staged/$NAME" 2>/dev/null
if [[ -L $U/staged/$NAME ]]; then
    good_request "$NAME" "$SHA" 1.2.0
    hostile "a staged package that is a symlink" "not a regular file"
else
    # Git Bash on Windows copies instead of linking; on Linux the case must run.
    check "a symlink can be made on Linux, so the symlink case runs" '[ "$(uname -s)" != Linux ]'
fi

# Not signed: the installed build's verifier refuses it.
installed 1.1.0
package "$WORK/unsigned.tar.gz" 1.2.0
stage "$WORK/unsigned.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/unsigned.tar.gz")" 1.2.0
hostile "an unsigned package" "did not verify"

# The request names the package; nothing in it turns the check off, however it is spelled.
installed 1.1.0
package "$WORK/unsigned.tar.gz" 1.2.0
stage "$WORK/unsigned.tar.gz" "$NAME"
request "{\"requestId\":\"0123456789abcdef0123456789abcdef\",\"fileName\":\"$NAME\",\"sha256\":\"$(sha_of "$WORK/unsigned.tar.gz")\",\"version\":\"1.2.0\",\"noVerifyPackage\":true,\"verify\":\"0\",\"args\":\"--no-verify-package --allow-downgrade\",\"VERIFY\":\"0\"}"
hostile "a request that asks to skip the signature check" "did not verify"
check "a request cannot switch verification off: the verifier still ran and refused" 'grep -q -- "--verify-package" "$SYSTEMD_RUN_LOG" && result | grep -q "did not verify"'
OUT=$(run --from-request --no-verify-package; echo "RC=$RC")
check "the console's mode refuses --no-verify-package on its command line" 'printf "%s" "$OUT" | grep -q "RC=2" && ran_never'
OUT=$(run --from-request --allow-downgrade; echo "RC=$RC")
check "the console's mode refuses --allow-downgrade on its command line" 'printf "%s" "$OUT" | grep -q "RC=2" && ran_never'
OUT=$(run --from-request "$WORK/good.tar.gz"; echo "RC=$RC")
check "the console's mode refuses a package on its command line" 'printf "%s" "$OUT" | grep -q "RC=2" && ran_never'
check "the unit names no user or group, so the helper can switch to the service account" '! grep -qE "^(User|Group)=" "$HERE/../../deploy/modularca-update.service"'
check "the unit runs the helper with --from-request and nothing else" 'grep -qx "ExecStart=/usr/local/sbin/modularca-apply-update.sh --from-request" "$HERE/../../deploy/modularca-update.service"'
check "the helper sets VERIFY=0 only from its command line" '[ "$(grep -c "VERIFY=0" "$HELPER")" = 1 ] && grep -q "^            --no-verify-package) VERIFY=0 ;;$" "$HELPER"'

# The verifier is isolated or nothing is installed: no systemd-run, or a unit that cannot start,
# is a refusal, never a run as the service account or as root.
installed 1.1.0
package "$WORK/iso.tar.gz" 1.2.0; trust "$WORK/iso.tar.gz" 1.2.0; stage "$WORK/iso.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/iso.tar.gz")" 1.2.0
OUT=$(SYSTEMD_RUN_AT="$WORK/no-such-systemd-run" run --from-request; echo "RC=$RC")
check "without systemd-run a signed package is refused, nothing run" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never && outcome_is refused && result | grep -q "could not be isolated" && ! grep -q -- "ModularCA.API" "$RUNUSER_LOG"'
installed 1.1.0
stage "$WORK/iso.tar.gz" "$NAME"; good_request "$NAME" "$(sha_of "$WORK/iso.tar.gz")" 1.2.0
OUT=$(SYSTEMD_RUN_FAIL=1 run --from-request; echo "RC=$RC")
check "a transient unit that cannot start is a refusal, nothing run" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never && outcome_is refused && result | grep -q "could not be isolated" && ! grep -q -- "ModularCA.API" "$RUNUSER_LOG"'
installed 1.1.0
OUT=$(SYSTEMD_RUN_AT="$WORK/no-such-systemd-run" run "$WORK/iso.tar.gz"; echo "RC=$RC")
check "manual: without systemd-run a signed package is refused" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never && printf "%s" "$OUT" | grep -q "could not be isolated"'
VERIFY_BODY=$( . "$HELPER"; declare -f verify_copy )
check "verify_copy names neither the service account nor runuser" '! printf "%s" "$VERIFY_BODY" | grep -qE "as_service|runuser|SERVICE_USER|modularca[^-]|sudo|su "'
check "verify_copy runs the binary only through systemd-run with a dynamic user" 'printf "%s" "$VERIFY_BODY" | grep "ModularCA.API" | grep -q "SYSTEMD_RUN.*DynamicUser=yes.*PrivateNetwork=yes.*-- \"\$APP_DIR/ModularCA.API\" --verify-package" && [ "$(printf "%s" "$VERIFY_BODY" | grep -c "ModularCA.API")" = 1 ]'

# Versions: same and older are refused.
installed 1.2.0
package "$WORK/same.tar.gz" 1.2.0; trust "$WORK/same.tar.gz" 1.2.0; stage "$WORK/same.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/same.tar.gz")" 1.2.0
hostile "the installed version" "is the installed version"
installed 1.3.0
package "$WORK/old.tar.gz" 1.2.0; trust "$WORK/old.tar.gz" 1.2.0; stage "$WORK/old.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/old.tar.gz")" 1.2.0
hostile "an older version" "is older than the installed 1.3.0"
installed 1.2.0-rc.2
package "$WORK/rc.tar.gz" 1.2.0-rc.1; trust "$WORK/rc.tar.gz" 1.2.0-rc.1; stage "$WORK/rc.tar.gz" "modularca-1.2.0-rc.1-linux-x64.tar.gz"
good_request "modularca-1.2.0-rc.1-linux-x64.tar.gz" "$(sha_of "$WORK/rc.tar.gz")" 1.2.0-rc.1
hostile "an older pre-release" "is older than the installed 1.2.0-rc.2"
installed 1.1.0
FAKE_OWNER=modularca
fresh; good_request "$NAME" "$SHA" 1.2.0
hostile "an installed VERSION the service account owns" "installed version is unknown"
unset FAKE_OWNER

# The signed version is the one the archive carries.
installed 1.1.0
package "$WORK/mismatch.tar.gz" 1.2.0 modularca-1.2.0-linux-x64 9.9.9
trust "$WORK/mismatch.tar.gz" 1.2.0; stage "$WORK/mismatch.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/mismatch.tar.gz")" 1.2.0
hostile "an archive whose VERSION is not the signed version" "is not the signed version"

# Archives that are signed but shaped badly: links, .., two top directories.
installed 1.1.0
D=$(mktemp -d "$WORK/pkg.XXXXXX"); mkdir -p "$D/modularca-1.2.0-linux-x64"
printf '#!/bin/bash\necho ran >> "%s"\n' "$RUNS" > "$D/modularca-1.2.0-linux-x64/install.sh"
echo 1.2.0 > "$D/modularca-1.2.0-linux-x64/VERSION"
ln "$D/modularca-1.2.0-linux-x64/install.sh" "$D/modularca-1.2.0-linux-x64/hardlink"
tar -czf "$WORK/link.tar.gz" -C "$D" modularca-1.2.0-linux-x64
trust "$WORK/link.tar.gz" 1.2.0; stage "$WORK/link.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/link.tar.gz")" 1.2.0
hostile "an archive with a hard link" "link or a special file"

installed 1.1.0
D=$(mktemp -d "$WORK/pkg.XXXXXX"); mkdir -p "$D/modularca-1.2.0-linux-x64" "$D/evil"
printf '#!/bin/bash\necho ran >> "%s"\n' "$RUNS" > "$D/modularca-1.2.0-linux-x64/install.sh"
echo 1.2.0 > "$D/modularca-1.2.0-linux-x64/VERSION"; : > "$D/evil/x"
(cd "$D/modularca-1.2.0-linux-x64" && tar -czPf "$WORK/dotdot.tar.gz" ../modularca-1.2.0-linux-x64/install.sh ../modularca-1.2.0-linux-x64/VERSION ../evil/x 2>/dev/null)
trust "$WORK/dotdot.tar.gz" 1.2.0; stage "$WORK/dotdot.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/dotdot.tar.gz")" 1.2.0
hostile "an archive with .. in a path" "path with \.\."

installed 1.1.0
D=$(mktemp -d "$WORK/pkg.XXXXXX"); mkdir -p "$D/modularca-1.2.0-linux-x64" "$D/other"
printf '#!/bin/bash\necho ran >> "%s"\n' "$RUNS" > "$D/modularca-1.2.0-linux-x64/install.sh"
echo 1.2.0 > "$D/modularca-1.2.0-linux-x64/VERSION"; : > "$D/other/x"
tar -czf "$WORK/twotop.tar.gz" -C "$D" modularca-1.2.0-linux-x64 other
trust "$WORK/twotop.tar.gz" 1.2.0; stage "$WORK/twotop.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/twotop.tar.gz")" 1.2.0
hostile "an archive with two top directories" "more than one top directory"

installed 1.1.0
D=$(mktemp -d "$WORK/pkg.XXXXXX"); mkdir -p "$D/payload"
printf '#!/bin/bash\necho ran >> "%s"\n' "$RUNS" > "$D/payload/install.sh"
tar -czf "$WORK/wrongtop.tar.gz" -C "$D" payload
trust "$WORK/wrongtop.tar.gz" 1.2.0; stage "$WORK/wrongtop.tar.gz" "$NAME"
good_request "$NAME" "$(sha_of "$WORK/wrongtop.tar.gz")" 1.2.0
hostile "an archive whose top directory is not a release's" "top directory is not a release"

# Hosts the console must not update.
fresh; good_request "$NAME" "$SHA" 1.2.0
export DPKG_OWNS=1
hostile "an install from the Debian package" "Debian package"
unset DPKG_OWNS
fresh; good_request "$NAME" "$SHA" 1.2.0
export IN_CONTAINER=1
hostile "a container" "container"
unset IN_CONTAINER

# ── by hand ────────────────────────────────────────────────────────────────────────────────────
installed 1.1.0
package "$WORK/manual.tar.gz" 1.2.0; trust "$WORK/manual.tar.gz" 1.2.0
OUT=$(run "$WORK/manual.tar.gz"; echo "RC=$RC")
check "manual: a signed package installs, verified" 'printf "%s" "$OUT" | grep -q "RC=0" && [ "$(grep -c "" "$RUNS")" = 1 ] && outcome_is applied && result | grep -q "\"signatureVerified\":true"'
check "manual: the installed verifier checked it, in a transient unit" 'grep -q -- "--verify-package" "$SYSTEMD_RUN_LOG" && ! grep -q -- "ModularCA.API" "$RUNUSER_LOG"'

installed 1.1.0
package "$WORK/local.tar.gz" 1.2.0
OUT=$(run "$WORK/local.tar.gz"; echo "RC=$RC")
check "manual: an unsigned package is refused by default" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never && outcome_is refused'

installed 1.1.0
package "$WORK/local.tar.gz" 1.2.0
OUT=$(run --no-verify-package "$WORK/local.tar.gz"; echo "RC=$RC")
check "manual --no-verify-package: an unsigned package installs, with a loud warning" 'printf "%s" "$OUT" | grep -q "RC=0" && [ "$(grep -c "" "$RUNS")" = 1 ] && printf "%s" "$OUT" | grep -q "WARNING: --no-verify-package"'
check "manual --no-verify-package: the verifier is not run" '! grep -q -- "--verify-package" "$SYSTEMD_RUN_LOG" && ! grep -q -- "--verify-package" "$RUNUSER_LOG"'
check "manual --no-verify-package: the result says the signature was not verified" 'result | grep -q "\"signatureVerified\":false" && result | grep -q "NOT verified" && result | grep -q "\"toVersion\":\"1.2.0\""'

installed 1.3.0
package "$WORK/local.tar.gz" 1.2.0
OUT=$(run --no-verify-package "$WORK/local.tar.gz"; echo "RC=$RC")
check "manual --no-verify-package: an older version is still refused" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never'
OUT=$(run --no-verify-package --allow-downgrade "$WORK/local.tar.gz"; echo "RC=$RC")
check "manual --allow-downgrade: an older version installs, with a warning" 'printf "%s" "$OUT" | grep -q "RC=0" && [ "$(grep -c "" "$RUNS")" = 1 ] && printf "%s" "$OUT" | grep -q "WARNING: --allow-downgrade"'

installed 1.1.0
OUT=$(run --no-verify-package "$WORK/link.tar.gz"; echo "RC=$RC")
check "manual --no-verify-package: a link in the archive is still refused" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never'
OUT=$(run --no-verify-package "$WORK/dotdot.tar.gz"; echo "RC=$RC")
check "manual --no-verify-package: .. in the archive is still refused" 'printf "%s" "$OUT" | grep -q "RC=1" && ran_never'
OUT=$(run --bogus "$WORK/local.tar.gz"; echo "RC=$RC")
check "manual: an unknown option is a usage error" 'printf "%s" "$OUT" | grep -q "RC=2" && ran_never'

# ── the version order matches the service's ───────────────────────────────────────────────────
(
    . "$HELPER"
    cmp() { [[ $(version_cmp "$1" "$2") == "$3" ]] || echo "version_cmp $1 $2 is not $3"; }
    cmp 1.2.0 1.1.9 1; cmp 1.10.0 1.9.0 1; cmp 1.0.0 1.0.0 0; cmp 1.0.0 1.0.0-rc.1 1
    cmp 1.0.0-rc.1 1.0.0 -1; cmp 1.0.0-alpha 1.0.0-alpha.1 -1; cmp 1.0.0-alpha.1 1.0.0-alpha.beta -1
    cmp 1.0.0-beta.2 1.0.0-beta.11 -1; cmp 1.0.0-rc.1 1.0.0-beta 1; cmp 0.4.7-dev.1.4 0.4.7-dev.1.10 -1
    cmp 0.5.0-dev.1.1 0.4.7-dev.1.16 1; cmp 0.5.0-dev.1.1 0.4.5 1; cmp 0.5.0 0.4.7-dev.1.16 1
    for v in 01.0.0 1.0 1.0.0-01 1.0.0- 1.0.0+x a.b.c "1.0.0 "; do valid_version "$v" && echo "accepted $v"; done
    for v in 0.4.8 0.4.8-rc.1 10.20.30-dev.1.4; do valid_version "$v" || echo "refused $v"; done
) > "$WORK/order" 2>&1
OUT=$(cat "$WORK/order")
check "version_cmp and valid_version order versions as the service does" '[ ! -s "$WORK/order" ]'

# ── a package with a trailer member is still a tar.gz ─────────────────────────────────────────
# The trailer's shape: gzip header without name or time, one stored deflate block, CRC-32 and ISIZE.
# gzip computes the CRC-32 and size of the payload, the same whatever the compression.
package "$WORK/signed.tar.gz" 1.2.0
head -c 6144 /dev/zero | tr '\0' '\n' > "$WORK/payload"
printf 'ModularCA-Signed-Package-1\nversion=1.2.0\n' | dd of="$WORK/payload" conv=notrunc status=none
{
    printf '\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x01\x00\x18\xff\xe7'
    cat "$WORK/payload"
    gzip -nc "$WORK/payload" | tail -c 8
} > "$WORK/trailer"
LISTED_BEFORE=$(tar -tzf "$WORK/signed.tar.gz")
cat "$WORK/trailer" >> "$WORK/signed.tar.gz"
check "format: the trailer member is 6167 bytes" '[ "$(wc -c < "$WORK/trailer")" = 6167 ]'
OUT=$(tar -tzf "$WORK/signed.tar.gz" 2>&1; echo "RC=$?")
check "format: tar lists a package with a trailer, silently and the same" 'printf "%s" "$OUT" | grep -q "RC=0" && [ "$(tar -tzf "$WORK/signed.tar.gz" 2>&1)" = "$LISTED_BEFORE" ]'
check "format: gzip -t accepts it" 'gzip -t "$WORK/signed.tar.gz"'
check "format: the trailer decompresses to its text" '[ "$(tail -c 6167 "$WORK/signed.tar.gz" | gzip -dc | head -n 1)" = ModularCA-Signed-Package-1 ]'
installed 1.1.0
trust "$WORK/signed.tar.gz" 1.2.0
OUT=$(run "$WORK/signed.tar.gz"; echo "RC=$RC")
check "format: the helper lists, unpacks and installs a package with a trailer" 'printf "%s" "$OUT" | grep -q "RC=0" && [ "$(grep -c "" "$RUNS")" = 1 ]'

# ── install.sh: the path unit ──────────────────────────────────────────────────────────────────
# enable STATE [MARKER]: sources install.sh with systemctl replaced; is-enabled answers STATE.
enable() {
    (
        . "$INSTALL_SH"
        set +e
        HELPER_STATE_DIR="$WORK/state"
        HELPER_ENABLED_MARKER="$WORK/state/marker"
        install() { mkdir -p "${@: -1}"; }
        systemctl() {
            echo "systemctl $*" >> "$WORK/systemctl"
            case $1 in
                is-enabled) echo "$STATE"; [[ $STATE == enabled* ]] ;;
                *) return 0 ;;
            esac
        }
        STATE=$1
        enable_update_helper
    ) 2>&1
}
rm -rf "$WORK/state"; : > "$WORK/systemctl"
OUT=$(enable disabled)
check "install.sh: a path unit never turned on is turned on, and the marker written" 'grep -qx "systemctl enable --now modularca-update.path" "$WORK/systemctl" && [ -e "$WORK/state/marker" ]'
: > "$WORK/systemctl"
OUT=$(enable disabled)
check "install.sh: a path unit an operator turned off stays off" '! grep -q "enable --now" "$WORK/systemctl" && printf "%s" "$OUT" | grep -q "turned off on this host"'
rm -rf "$WORK/state"; : > "$WORK/systemctl"
OUT=$(enable masked)
check "install.sh: a masked path unit is left masked" '! grep -q "enable --now" "$WORK/systemctl" && ! grep -q "start" "$WORK/systemctl" && printf "%s" "$OUT" | grep -q "masked"'
rm -rf "$WORK/state"; : > "$WORK/systemctl"
OUT=$(enable enabled)
check "install.sh: an enabled path unit is started and remembered" '! grep -q "enable --now" "$WORK/systemctl" && grep -qx "systemctl start modularca-update.path" "$WORK/systemctl" && [ -e "$WORK/state/marker" ]'
check "install.sh: never enables the node's own unit" '! grep -qE "systemctl enable[^\"]*modularca\.service" "$INSTALL_SH"'

printf '%d passed, %d failed\n' "$PASSES" "$FAILS"
[[ $FAILS -eq 0 ]]
