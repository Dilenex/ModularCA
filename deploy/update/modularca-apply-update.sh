#!/usr/bin/env bash
#
# ModularCA host update helper. Runs as root and installs a signed release package.
#
#   modularca-apply-update.sh --from-request
#       What modularca-update.service runs when the console asks for an update: it reads
#       /opt/modularca/updates/apply.request and installs the package staged beside it.
#
#   sudo modularca-apply-update.sh [--no-verify-package] [--allow-downgrade] <package.tar.gz>
#       An upgrade by hand from a package file.
#
# Everything in /opt/modularca/updates belongs to the service account, so this script treats it as
# untrusted: it reads the request and the staged package as that account, never follows a link
# there as root, copies the package into a fresh root-owned directory, and uses only that copy.
# The copy is verified by the INSTALLED build's --verify-package, run in a transient systemd unit
# under a dynamic user with no network, never as the service account (whose processes could write
# the verifier's memory) and never as root: the signature under the release key built into that
# binary, the archive against its signed trailer, and the platform. Without systemd-run it refuses. The version is the one the signed trailer carries and must be newer than the
# installed one (/opt/modularca/VERSION, root-owned). The archive is listed first: one top
# directory, no absolute path, no "..", no link of any kind. It is unpacked without its owners or
# modes, and the NEW archive's install.sh runs from the root-owned copy. The outcome goes to
# updates/last-result.json, which the console reads, and to the journal.
#
# --no-verify-package skips the signature check, for a locally built, unsigned package; every other
# check still runs, the result says the signature was not verified, and the console's audit trail
# shows it. --allow-downgrade allows a version that is not newer. Both are for an operator at the
# host: the run the console triggers is --from-request, which takes neither, and nothing in the
# request file can set them.
#
# Refuses on an install from the Debian package (upgrade it with the .deb) and in a container
# (replace the image). Exit status: 0 installed, 1 refused or failed, 2 usage.
#
set -uo pipefail
umask 022

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

APP_DIR=/opt/modularca
SERVICE_USER=modularca
UPDATES_DIR=$APP_DIR/updates
WORK_PARENT=/opt
LOCK_FILE=/run/modularca-update/lock
CONTAINER_MARKERS=(/.dockerenv /run/.containerenv)
# The trailer is 6167 bytes; the archive before it at most 512 MiB.
MAX_PACKAGE_BYTES=$((512 * 1024 * 1024 + 6167))
MAX_REQUEST_BYTES=4096
VERIFY_TIMEOUT=300
SYSTEMD_RUN=systemd-run
PLATFORM=linux-x64

FROM_REQUEST=0
VERIFY=1
ALLOW_DOWNGRADE=0
PACKAGE_ARG=
REQUEST_ID=
FROM_VERSION=
TO_VERSION=
SIGNATURE_VERIFIED=false
WORK=
LOG_TAIL=

VERSION_RE='^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'

log() { printf 'modularca-update: %s\n' "$*" >&2; }

usage() {
    cat >&2 <<'USAGE'
Usage: modularca-apply-update.sh --from-request
       sudo modularca-apply-update.sh [--no-verify-package] [--allow-downgrade] <package.tar.gz>

  --no-verify-package  Install a package whose signature is not checked: a locally built,
                       unsigned one. Every other check still runs, and the result says so.
  --allow-downgrade    Install a version that is not newer than the installed one.
USAGE
}

# ── seams a test replaces ─────────────────────────────────────────────────────────────────────

# Runs a command as the service account, from /, with a clean environment.
as_service() {
    (cd / && runuser -u "$SERVICE_USER" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 "$@")
}

# The owner of a path.
owner_of() { stat -c %U -- "$1"; }

# True when this runs as root.
is_root() { [[ $EUID -eq 0 ]]; }

# Takes the lock that keeps two runs apart; false when another run holds it.
take_lock() {
    mkdir -p -- "${LOCK_FILE%/*}" || return 1
    exec 9>"$LOCK_FILE" || return 1
    flock -n 9
}

# True on a host where the Debian package owns the install.
is_debian_install() {
    command -v dpkg >/dev/null 2>&1 && dpkg -S "$APP_DIR/ModularCA.API" >/dev/null 2>&1
}

# True inside a container.
in_container() {
    local marker
    for marker in "${CONTAINER_MARKERS[@]}"; do
        [[ -e $marker ]] && return 0
    done
    command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet
}

# Runs the installed build's --verify-package on a copy in a transient unit under a dynamic user,
# with no network and nothing writable: an identity the service account cannot ptrace or write to
# through /proc. The service account cannot start, stop or change a system unit (systemd refuses
# an unprivileged caller without a polkit rule). Status 125 when systemd-run is missing.
verify_copy() {
    command -v "$SYSTEMD_RUN" >/dev/null 2>&1 || return 125
    "$SYSTEMD_RUN" --quiet --wait --pipe --collect \
        -p DynamicUser=yes -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes \
        -p PrivateNetwork=yes -p PrivateTmp=yes -p PrivateDevices=yes -p RuntimeMaxSec="$VERIFY_TIMEOUT" \
        -E HOME=/tmp -E TMPDIR=/tmp -E LANG=C.UTF-8 -E DOTNET_EnableDiagnostics=0 -E DOTNET_gcServer=0 \
        -E DOTNET_CLI_TELEMETRY_OPTOUT=1 \
        -- "$APP_DIR/ModularCA.API" --verify-package "$1" < /dev/null
}

# Runs the new archive's install.sh from the unpacked copy. The database settings an operator may
# export for its upgrade check are passed on; nothing else of this environment is.
run_installer() {
    local name env=(PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 TERM=dumb)
    for name in MODULARCA__DB__APP__PASSWORD MODULARCA__DB__AUDIT__PASSWORD MODULARCA__DB__APP__SSLMODE MODULARCA__DB__AUDIT__SSLMODE; do
        if [[ -n ${!name:-} ]]; then env+=("$name=${!name}"); fi
    done
    (cd "$1" && env -i "${env[@]}" bash ./install.sh)
}

# ── checks ────────────────────────────────────────────────────────────────────────────────────

valid_version() {
    local part
    [[ $1 =~ $VERSION_RE ]] || return 1
    if [[ $1 == *-* ]]; then
        IFS=. read -r -a parts <<< "${1#*-}"
        for part in "${parts[@]}"; do
            [[ $part =~ ^0[0-9]+$ || $part =~ ^[0-9]{10,}$ ]] && return 1
        done
    fi
    return 0
}

# Prints -1, 0 or 1 as version $1 is lower than, equal to or higher than $2: the core numerically,
# a release above its pre-releases, pre-release parts numerically when both are numbers, a number
# below a word, words in byte order, a shorter list of parts below a longer one it begins.
version_cmp() {
    local a=$1 b=$2 i x y
    local -a ac bc ap bp
    IFS=. read -r -a ac <<< "${a%%-*}"
    IFS=. read -r -a bc <<< "${b%%-*}"
    for i in 0 1 2; do
        x=$((10#${ac[i]})) y=$((10#${bc[i]}))
        if (( x < y )); then echo -1; return; fi
        if (( x > y )); then echo 1; return; fi
    done
    local apre= bpre=
    [[ $a == *-* ]] && apre=${a#*-}
    [[ $b == *-* ]] && bpre=${b#*-}
    if [[ $apre == "$bpre" ]]; then echo 0; return; fi
    if [[ -z $apre ]]; then echo 1; return; fi
    if [[ -z $bpre ]]; then echo -1; return; fi
    IFS=. read -r -a ap <<< "$apre"
    IFS=. read -r -a bp <<< "$bpre"
    for ((i = 0; i < ${#ap[@]} && i < ${#bp[@]}; i++)); do
        x=${ap[i]} y=${bp[i]}
        [[ $x == "$y" ]] && continue
        if [[ $x =~ ^[0-9]+$ && $y =~ ^[0-9]+$ ]]; then
            if (( 10#$x < 10#$y )); then echo -1; else echo 1; fi
            return
        fi
        if [[ $x =~ ^[0-9]+$ ]]; then echo -1; return; fi
        if [[ $y =~ ^[0-9]+$ ]]; then echo 1; return; fi
        if [[ $x < $y ]]; then echo -1; else echo 1; fi
        return
    done
    if (( ${#ap[@]} < ${#bp[@]} )); then echo -1; elif (( ${#ap[@]} > ${#bp[@]} )); then echo 1; else echo 0; fi
}

# The installed version, from a root-owned VERSION file; empty when there is none.
installed_version() {
    local file=$APP_DIR/VERSION v
    [[ -f $file && ! -L $file ]] || return 0
    [[ $(owner_of "$file") == root ]] || return 0
    v=$(head -c 64 -- "$file" | tr -d ' \r\n')
    valid_version "$v" && printf '%s' "$v"
}

# Prints the value of the string field $2 of the JSON object $1. Fails unless the field occurs
# exactly once and its value is a plain string with no escapes.
json_field() {
    local json=$1 key=$2 rest count=0 value=
    local re="\"$key\"[[:space:]]*:[[:space:]]*\"([^\"\\\\]*)\""
    rest=$json
    while [[ $rest =~ $re ]]; do
        count=$((count + 1))
        value=${BASH_REMATCH[1]}
        rest=${rest#*"${BASH_REMATCH[0]}"}
    done
    [[ $count -eq 1 ]] || return 1
    # The key must not also appear in another form, such as with an escaped value.
    [[ $(grep -o "\"$key\"" <<< "$json" | wc -l) -eq 1 ]] || return 1
    printf '%s' "$value"
}

json_escape() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=${s//$'\r'/}
    s=${s//$'\n'/\\n}
    printf '%s' "$s" | tr -d '\000-\010\013-\037\177'
}

# ── result ────────────────────────────────────────────────────────────────────────────────────

# Writes updates/last-result.json as the service account (a temporary file renamed over it), so
# the service can read it and this script never writes into updates/ as root. Also to the journal.
write_result() {
    local outcome=$1 reason=$2 json
    log "$outcome: $reason"
    [[ -d $UPDATES_DIR && ! -L $UPDATES_DIR ]] || return 0
    json=$(printf '{"requestId":"%s","fromVersion":"%s","toVersion":"%s","outcome":"%s","reason":"%s","finishedAt":"%s","signatureVerified":%s,"log":"%s"}\n' \
        "$(json_escape "$REQUEST_ID")" "$(json_escape "$FROM_VERSION")" "$(json_escape "$TO_VERSION")" "$outcome" \
        "$(json_escape "$reason")" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SIGNATURE_VERIFIED" "$(json_escape "$LOG_TAIL")")
    printf '%s' "$json" | as_service /bin/sh -c 'umask 077; t=$(mktemp "$1/.last-result.XXXXXX") && cat > "$t" && mv -f "$t" "$1/last-result.json"' sh "$UPDATES_DIR" \
        || log "could not write $UPDATES_DIR/last-result.json"
}

refuse() { write_result refused "$1"; exit 1; }

cleanup() {
    if [[ -n $WORK && -d $WORK ]]; then
        rm -rf -- "$WORK"
    fi
}

# ── the run ───────────────────────────────────────────────────────────────────────────────────

parse_args() {
    local arg
    for arg in "$@"; do
        case $arg in
            --from-request) FROM_REQUEST=1 ;;
            --no-verify-package) VERIFY=0 ;;
            --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
            -h|--help) usage; exit 0 ;;
            -*) usage; log "unknown option: $arg"; exit 2 ;;
            *) [[ -z $PACKAGE_ARG ]] || { usage; exit 2; }; PACKAGE_ARG=$arg ;;
        esac
    done
    if [[ $FROM_REQUEST -eq 1 ]]; then
        # The console's run: the package comes from the request, and the signature and version
        # checks cannot be switched off.
        if [[ -n $PACKAGE_ARG || $VERIFY -ne 1 || $ALLOW_DOWNGRADE -ne 0 ]]; then
            usage
            log "--from-request takes no package, --no-verify-package or --allow-downgrade"
            exit 2
        fi
    elif [[ -z $PACKAGE_ARG ]]; then
        usage
        exit 2
    fi
}

# Takes the console's request: renames it as the service account (which consumes the path unit's
# trigger), reads at most a few KB of it as that account, deletes it, and checks every field.
# Prints the staged package's path; sets REQUEST_ID and the expected SHA-256.
take_request() {
    local request=$UPDATES_DIR/apply.request taken content name sha version requested_by
    taken=$UPDATES_DIR/.apply.request.taken
    [[ -d $UPDATES_DIR && ! -L $UPDATES_DIR ]] || { log "$UPDATES_DIR is not a directory; nothing to do"; exit 1; }
    as_service mv -f -- "$request" "$taken" || { log "no request to take"; exit 1; }
    content=$(as_service head -c $((MAX_REQUEST_BYTES + 1)) -- "$taken")
    as_service rm -f -- "$taken"
    (( ${#content} <= MAX_REQUEST_BYTES )) || refuse "the request is larger than $MAX_REQUEST_BYTES bytes"
    [[ $content =~ ^[[:space:]]*\{.*\}[[:space:]]*$ ]] || refuse "the request is not a JSON object"

    REQUEST_ID=$(json_field "$content" requestId) && [[ $REQUEST_ID =~ ^[0-9a-f]{32}$ ]] \
        || { REQUEST_ID=; refuse "the request has no valid requestId"; }
    name=$(json_field "$content" fileName) || refuse "the request has no valid fileName"
    [[ $name =~ ^modularca-([0-9A-Za-z.-]+)-linux-x64\.tar\.gz$ ]] && valid_version "${BASH_REMATCH[1]}" \
        || refuse "the request's fileName is not modularca-<version>-linux-x64.tar.gz"
    sha=$(json_field "$content" sha256) && [[ $sha =~ ^[0-9a-f]{64}$ ]] || refuse "the request has no valid sha256"
    version=$(json_field "$content" version) && valid_version "$version" || refuse "the request has no valid version"
    requested_by=$(json_field "$content" requestedBy 2>/dev/null | tr -cd 'A-Za-z0-9@._-' | head -c 64)
    log "request $REQUEST_ID from ${requested_by:-unknown}: $name"

    [[ -d $UPDATES_DIR/staged && ! -L $UPDATES_DIR/staged ]] || refuse "nothing is staged"
    [[ -f $UPDATES_DIR/staged/$name && ! -L $UPDATES_DIR/staged/$name ]] || refuse "the staged package is missing or not a regular file"
    EXPECTED_SHA=$sha
    PACKAGE=$UPDATES_DIR/staged/$name
}

# Copies the package into the work directory: as the service account from updates/, as root from
# a path an operator named. At most MAX_PACKAGE_BYTES are read.
copy_package() {
    local copy=$WORK/package.tar.gz size
    if [[ $FROM_REQUEST -eq 1 ]]; then
        as_service head -c $((MAX_PACKAGE_BYTES + 1)) -- "$PACKAGE" > "$copy" || refuse "the staged package could not be read"
    else
        [[ -f $PACKAGE ]] || refuse "$PACKAGE is not a regular file"
        head -c $((MAX_PACKAGE_BYTES + 1)) -- "$PACKAGE" > "$copy" || refuse "$PACKAGE could not be read"
    fi
    size=$(wc -c < "$copy")
    (( size <= MAX_PACKAGE_BYTES )) || refuse "the package is larger than $MAX_PACKAGE_BYTES bytes"
    chmod 0644 "$copy"
    COPY=$copy
    COPY_SHA=$(sha256sum -- "$copy" | cut -d' ' -f1)
}

# Verifies the copy with the installed build and takes the version from its output.
verify_package() {
    local out rc line version= platform= sha=
    out=$(verify_copy "$COPY" 2>&1)
    rc=$?
    if [[ $rc -ne 0 ]]; then
        LOG_TAIL=$(printf '%s' "$out" | tail -c 2048)
        [[ $rc -ne 125 || -n $out ]] || refuse "the verifier could not be isolated: systemd-run is not available"
        # The verifier's own refusals start with one of these; anything else means the transient
        # unit did not start or the verifier did not run in it.
        if ! grep -qE '^(NOT VERIFIED|not verified:|Usage:)' <<< "$out"; then
            refuse "the verifier could not be isolated in a transient unit (status $rc)"
        fi
        refuse "the package's signature did not verify (status $rc)"
    fi
    while IFS= read -r line; do
        case $line in
            version=*) [[ -z $version ]] || refuse "the verifier printed two versions"; version=${line#version=} ;;
            platform=*) platform=${line#platform=} ;;
            sha256=*) sha=${line#sha256=} ;;
        esac
    done <<< "$out"
    valid_version "$version" || refuse "the verifier printed no valid version"
    [[ $platform == "$PLATFORM" ]] || refuse "the package is for ${platform:-no platform}, not $PLATFORM"
    [[ $sha == "$COPY_SHA" ]] || refuse "the verifier's SHA-256 is not the copy's"
    TO_VERSION=$version
    SIGNATURE_VERIFIED=true
}

# Lists the archive and refuses anything but regular files and directories under one top
# directory named for a release, with no absolute path and no "..".
check_listing() {
    local names types line top= count_names count_types
    names=$(tar -tzf "$COPY" 2>/dev/null) || refuse "the package is not a readable .tar.gz"
    types=$(tar -tvzf "$COPY" 2>/dev/null) || refuse "the package is not a readable .tar.gz"
    [[ -n $names ]] || refuse "the archive is empty"
    while IFS= read -r line; do
        [[ $line == /* ]] && refuse "the archive holds an absolute path"
        [[ /$line/ == */../* ]] && refuse "the archive holds a path with .."
        [[ $line == *\\* ]] && refuse "the archive holds a path with a backslash"
        if [[ -z $top ]]; then
            top=${line%%/*}
            [[ $top =~ ^modularca-[0-9A-Za-z.-]+-linux-x64$ ]] || refuse "the archive's top directory is not a release's"
        fi
        [[ $line == "$top" || $line == "$top/" || $line == "$top/"* ]] || refuse "the archive has more than one top directory"
    done <<< "$names"
    while IFS= read -r line; do
        case ${line:0:1} in
            -|d) ;;
            *) refuse "the archive holds a link or a special file" ;;
        esac
    done <<< "$types"
    count_names=$(grep -c '' <<< "$names")
    count_types=$(grep -c '' <<< "$types")
    [[ $count_names -eq $count_types ]] || refuse "the archive's listings do not agree"
    TOP=$top
}

# Unpacks the copy without its owners or modes and checks what install.sh will need.
unpack() {
    local unpacked=$WORK/unpacked version
    mkdir -m 0755 "$unpacked" || refuse "could not make $unpacked"
    tar -xzf "$COPY" -C "$unpacked" --no-same-owner --no-same-permissions 2>/dev/null || refuse "the archive could not be unpacked"
    NEW=$unpacked/$TOP
    [[ -d $NEW && ! -L $NEW ]] || refuse "the archive has no $TOP directory"
    [[ -f $NEW/install.sh && ! -L $NEW/install.sh ]] || refuse "the archive has no install.sh"
    [[ -f $NEW/VERSION && ! -L $NEW/VERSION ]] || refuse "the archive has no VERSION"
    version=$(head -c 64 -- "$NEW/VERSION" | tr -d ' \r\n')
    if [[ $SIGNATURE_VERIFIED == true ]]; then
        [[ $version == "$TO_VERSION" ]] || refuse "the archive's VERSION ($version) is not the signed version ($TO_VERSION)"
    else
        valid_version "$version" || refuse "the archive's VERSION is not a valid version"
        TO_VERSION=$version
    fi
}

check_newer() {
    if [[ -z $FROM_VERSION ]]; then
        [[ $ALLOW_DOWNGRADE -eq 1 ]] || refuse "the installed version is unknown ($APP_DIR/VERSION is missing or not root's), so nothing can be compared"
        log "WARNING: the installed version is unknown; --allow-downgrade installs $TO_VERSION anyway"
        return 0
    fi
    case $(version_cmp "$TO_VERSION" "$FROM_VERSION") in
        1) return 0 ;;
        0) [[ $ALLOW_DOWNGRADE -eq 1 ]] || refuse "$TO_VERSION is the installed version" ;;
        *) [[ $ALLOW_DOWNGRADE -eq 1 ]] || refuse "$TO_VERSION is older than the installed $FROM_VERSION; going back is a restore" ;;
    esac
    log "WARNING: --allow-downgrade: installing $TO_VERSION over $FROM_VERSION"
}

install_new() {
    local rc
    log "installing $TO_VERSION over ${FROM_VERSION:-an unknown version} with the new install.sh"
    (umask 077; : > "$WORK/install.log")
    run_installer "$NEW" > "$WORK/install.log" 2>&1
    rc=$?
    cat "$WORK/install.log" >&2
    LOG_TAIL=$(sed 's/\x1b\[[0-9;]*[A-Za-z]//g' "$WORK/install.log" | tr -cd '\11\12\40-\176' | tail -c 4096)
    if [[ $rc -ne 0 ]]; then
        write_result failed "install.sh exited with status $rc; the journal and the log say why"
        exit 1
    fi
    if [[ $FROM_REQUEST -eq 1 ]]; then
        as_service rm -rf -- "$UPDATES_DIR/staged" || log "could not remove the staged package"
    fi
    if [[ $SIGNATURE_VERIFIED == true ]]; then
        write_result applied "installed $TO_VERSION"
    else
        write_result applied "installed $TO_VERSION; the package's signature was NOT verified (--no-verify-package)"
    fi
}

main() {
    parse_args "$@"
    is_root || { log "run as root"; exit 2; }
    take_lock || { log "another update is running"; exit 1; }
    trap cleanup EXIT

    if [[ $FROM_REQUEST -eq 1 ]]; then
        take_request
    else
        PACKAGE=$PACKAGE_ARG
        if [[ $VERIFY -eq 0 ]]; then
            log "WARNING: --no-verify-package: the package's signature is NOT checked. Install only a package you built yourself."
        fi
    fi
    FROM_VERSION=$(installed_version)
    is_debian_install && refuse "this install belongs to the Debian package; upgrade it with the release's .deb"
    in_container && refuse "this is a container; upgrade it by replacing the image"

    WORK=$(mktemp -d "$WORK_PARENT/.modularca-update.XXXXXX") || refuse "could not make a work directory in $WORK_PARENT"
    chmod 0755 "$WORK"
    copy_package
    if [[ $FROM_REQUEST -eq 1 && $COPY_SHA != "$EXPECTED_SHA" ]]; then
        refuse "the staged package is not the one the console checked (SHA-256 differs)"
    fi
    if [[ $VERIFY -eq 1 ]]; then
        verify_package
    fi
    check_listing
    unpack
    check_newer
    install_new
    exit 0
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    return 0
fi
main "$@"; exit $?
