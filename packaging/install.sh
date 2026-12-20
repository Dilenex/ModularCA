#!/usr/bin/env bash
#
# ModularCA install / upgrade for a systemd Linux host.
#
# This archive is built on Windows, so it carries NO Unix permission bits or executable flags —
# tar records them, but the source filesystem has nothing meaningful to record. Everything this
# script does about ownership and mode is therefore mandatory, not cosmetic: without it the
# apphost is not executable and the secret-bearing config files are world-readable.
#
# Idempotent. Safe to re-run for an upgrade. The program files belong to root; the service account
# owns only the runtime directories (RUNTIME_DIRS), and once one exists the script never changes
# its ownership, its mode or its contents, so a split install's signer keeps what it was given.
# The signer's own directory ($APP_DIR/signer) is never created, copied into or changed.
#
# On an upgrade (an existing config/db.yaml) the NEW build's --upgrade-check runs first, as the
# service account against the installed config: it dry-runs every pending migration and rolls
# back. If it does not pass, nothing in /opt/modularca is changed and the stopped units are
# started again on the installed build. If the script dies after stopping the units and before it
# finishes, it says the install is incomplete; it starts the units again only when nothing in
# /opt/modularca was replaced yet, and otherwise leaves them stopped and says how to recover.
#
# A systemd unit in /etc/systemd/system that an operator edited is kept, with drop-ins for any
# directory a newer build writes and any exit status it must not restart on that it does not
# list, and a closing warning for each other setting of today's unit it lacks; one unedited from
# an earlier build (KNOWN_UNITS) is replaced with the packaged one.
#
# It also installs the host update helper (modularca-apply-update.sh and its two units) and turns
# its path unit on, unless an operator turned it off: see enable_update_helper. Run from an unpacked
# archive, this script checks no signature; the helper checks the package's before it unpacks one.
#
#   sudo ./install.sh [--skip-upgrade-check]
#
set -euo pipefail

APP_DIR=/opt/modularca
SERVICE_USER=modularca
SERVICE_GROUP=modularca
SIGNER_USER=modularca-signer
UNIT=/etc/systemd/system/modularca.service
SIGNER_UNIT=/etc/systemd/system/modularca-signer.service
# The host update helper: a root script on root's PATH, outside $APP_DIR so nothing the service
# account can write is ever run as root, and its path and service units.
HELPER=/usr/local/sbin/modularca-apply-update.sh
HELPER_PATH_UNIT=/etc/systemd/system/modularca-update.path
HELPER_SERVICE_UNIT=/etc/systemd/system/modularca-update.service
# Written the first time this script turns the path unit on. Once it exists, a path unit found off
# was turned off by an operator and is left off.
HELPER_STATE_DIR=/var/lib/modularca-update
HELPER_ENABLED_MARKER=$HELPER_STATE_DIR/path-unit-enabled-by-install
# The directories under $APP_DIR the service writes at run time. Everything else there is program
# files, owned by root. packaging/debian/postinst keeps the same list, and ReadWritePaths= in
# deploy/modularca.service names the same directories.
RUNTIME_DIRS=(config keystores logs backups updates)
# Parts of the archive that are not copied into $APP_DIR.
NOT_INSTALLED=(deploy share install.sh README-DEPLOY.md)
# The split signer's own directory (--signer-dir in modularca-signer.service). The operator creates
# it for modularca-signer; this script never copies into, chowns or chmods it, and on a split
# install never creates it.
SIGNER_DIR=signer
# The home of the signer's issuance journal, under the signer's directory in every layout. On a
# split install it is the signer's to make. Where one process holds the keys, prepare_journal_home
# makes it for the service account.
JOURNAL_HOME=$SIGNER_DIR/journal
# The drop-in that lets the unit writing the signer's journal write its home: see ensure_journal_writable.
JOURNAL_DROPIN=10-modularca-journal.conf
# The drop-in that keeps a start only an operator can fix from being restarted, and the exit
# statuses each packaged unit lists in RestartPreventExitStatus=: see ensure_restart_prevented.
RESTART_DROPIN=10-modularca-restart.conf
NODE_PREVENT="3 4"
SIGNER_PREVENT=3
# Every modularca.service and modularca-signer.service a ModularCA build has shipped, the current
# ones included, as "SHA-256 unit release". A unit in /etc/systemd/system byte-identical to one of
# these was never edited, so install_unit replaces it with the packaged one; any other is kept.
# Every build checked out the units with LF endings (.gitattributes: *.service text eol=lf), so
# the digests are exact. When a packaged unit changes, add a line for its new digest, with the
# version it first ships in, and never remove one: packaging/tests/install-ownership-test.sh and
# scripts/build-linux-dist.sh refuse a packaged unit that is not listed.
KNOWN_UNITS=(
    "9e9b6225a87659fde832aaaf83ec8adce9642eaea5d81fd76e95549c08e8fa22 modularca.service 0.1.0-rc4"
    "adddbea9aea73d569233a8dc79674b671aa1a0a9d021b6d368ea12bf16ce7ee8 modularca.service 0.1.0 to 0.3.1"
    "dd2016e515d3eb32a7199c453f6ecdf281232272132f04f818fa326e566ade4b modularca.service 0.3.2-dev"
    "96bc1116fa663978afb0aa7cabe2cd4a2ebd33b920a693bc366f8d6f0ba6f490 modularca.service 0.4.0-dev"
    "7f512c155ef3554b0b687e10d07815434bd208a427eeab9217ec360749b4b202 modularca.service 0.4.0 to 0.4.2"
    "ddc66d1beb6e3eb8ba4c292905dfd7b2d28280fde7fb59f1adb822ce4fd8ebe0 modularca.service 0.4.3-dev"
    "3eefe091feed60eba30ef2b9b0df50804ca0f8b95b66450ad4765ec19c9fa853 modularca.service 0.4.3"
    "c4a3c32ab5c03264d8b61edd2f72a3d2bd52c158148ccce57d22717006fd7fae modularca.service 0.4.4"
    "3523f2346e246703a2e8685f5dda2f6d2dcdb500bc071da8a11d635a5b232f39 modularca.service 0.4.5 to 0.4.7-dev.1.3"
    "f2cdde46c57a1dfc27a8692034633dfcf7f5e05a496f59b2da2374f860046413 modularca.service 0.4.7-dev.1.4 to 0.4.7-dev.1.16"
    "4c2d753bf1b99e704ba4ca15ad30da65640dfae84bd5008c575470d0e759504b modularca.service 0.5.0-dev"
    "fcab6df75f10d9c5d791a9639a60dfa0a7751993f2dafaf6335b33a82d593400 modularca-signer.service 0.3.0 to 0.3.1"
    "e39675c7786222ec95af7537416614802c8be30e2d212b5b2c6894e8f1a5f1de modularca-signer.service 0.3.2-dev"
    "8a0200096c5c9b46847287026e0f245f78e1e1fb2815c79a1ada2d2ee9e9f262 modularca-signer.service 0.4.0-dev"
    "031e0c7bfd20fcf31d46780282ff99fef16224a8dad19383f8b687243abf3172 modularca-signer.service 0.4.0-dev"
    "9334bb07965ff7bdf775171846714f8c9d27e5e2d422d6c5c49072d21224045e modularca-signer.service 0.4.0 to 0.4.2"
    "804f12602eb97088bf8ae363d5784d81c6fe14a646715d9854084ee0895bcb2a modularca-signer.service 0.4.3-dev"
    "166540f5dd48f6086c0a67da5c0ee12dedd4e2798ed443a53986cd55cc835f90 modularca-signer.service 0.4.3"
    "420ac606be85a40553a3123cd5ea72f9e2d727b6a4ac8515ad6a1408a3385606 modularca-signer.service 0.4.4"
    "930c6eb9883af99a8f51d8dae7f99265496068640bf2d8222dee860e89ac5ac5 modularca-signer.service 0.4.5 to 0.4.7-dev.1.16"
    "d8dc3ea85054dce6c24a2b97176e6a9d7abe34c9c954210f65f2ca0650bdcf01 modularca-signer.service 0.5.0-dev"
)
STAGE_PARENT=${APP_DIR%/*}
SKIP_UPGRADE_CHECK=0
STAGE=
RESTART=()
STOPPED=0          # the units were stopped (or found stopped) for this run
STARTED=0          # start_units has run
TOUCHED=0          # something in $APP_DIR was replaced
DONE=0             # the install finished
FAILED_LINE=

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
note() { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mWARNING:\033[0m %s\n' "$*" >&2; }

usage() {
    cat <<'USAGE'
Usage: sudo ./install.sh [--skip-upgrade-check]

  --skip-upgrade-check   Install without first running the new build's --upgrade-check. For
                         emergencies only: the service still dry-runs every migration when it
                         starts and applies nothing if one refuses, but it then refuses to start
                         on the new build.
USAGE
}

parse_args() {
    local arg
    for arg in "$@"; do
        case $arg in
            --skip-upgrade-check) SKIP_UPGRADE_CHECK=1 ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $arg" ;;
        esac
    done
}

# Starts the units this run stopped, the node before the signer, without waiting: the node checks
# both databases and applies migrations before it reports ready.
start_units() {
    local unit
    STARTED=1
    for unit in ${RESTART[@]+"${RESTART[@]}"}; do
        note "starting $unit"
        systemctl start --no-block "$unit" || warn "could not start $unit; start it with: systemctl start $unit"
    done
}

remove_stage() {
    if [[ -n $STAGE && -d $STAGE ]]; then
        rm -rf -- "$STAGE"
    fi
    STAGE=
}

# Every part of the archive the install copies or installs, checked before any unit is stopped
# and before anything in $APP_DIR is touched. The systemd unit is one of them: an archive built
# from a tree without deploy/ would otherwise install a build that is never registered with systemd.
precheck_archive() {
    local item
    for item in ModularCA.API ModularCA.Keystore.Unlocker modularca-migrate wwwroot share/sql/adopt-ownership.sql \
                deploy/modularca.service deploy/modularca-signer.service VERSION \
                deploy/modularca-update.path deploy/modularca-update.service share/update/modularca-apply-update.sh; do
        [[ -e "$SRC/$item" ]] || die "missing from archive: $item; nothing was changed"
    done
}

# Prints the name of each top-level entry of the archive that is copied into $APP_DIR: the program
# files.
program_entries() {
    local name skip
    while IFS= read -r name; do
        for skip in "${RUNTIME_DIRS[@]}" "${NOT_INSTALLED[@]}" "$SIGNER_DIR"; do
            [[ $name == "$skip" ]] && continue 2
        done
        printf '%s\n' "$name"
    done < <(find "$SRC" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
}

runtime_mode() {
    case $1 in
        logs) echo 0750 ;;
        *) echo 0700 ;;
    esac
}

# True on a split install: the signer's account exists and owns keystores/.
is_split_install() {
    getent passwd "$SIGNER_USER" >/dev/null 2>&1 \
        && [[ -d $APP_DIR/keystores && $(stat -c %U "$APP_DIR/keystores") == "$SIGNER_USER" ]]
}

# Copies the program files into $APP_DIR. wwwroot is removed first rather than merged into: Vite
# names every chunk by content hash, so a merge keeps serving the old chunks to any browser that
# cached an old index.html. Everything under it is build output shipped in this archive.
install_payload() {
    local name
    rm -rf "$APP_DIR/wwwroot"
    while IFS= read -r name; do
        cp -a "$SRC/$name" "$APP_DIR/"
    done < <(program_entries)
}

# Program files belong to root: directories and the executables 0755, everything else 0644. The
# signer runs these binaries too, so the node's account must not be able to replace them.
set_program_ownership() {
    local name
    chown root:root "$APP_DIR"
    chmod 0755 "$APP_DIR"
    while IFS= read -r name; do
        chown -R root:root "$APP_DIR/$name"
        find "$APP_DIR/$name" -type d -exec chmod 0755 {} +
        find "$APP_DIR/$name" -type f -exec chmod 0644 {} +
    done < <(program_entries)
    chmod 0755 "$APP_DIR/ModularCA.API" "$APP_DIR/ModularCA.Keystore.Unlocker" "$APP_DIR/modularca-migrate"
}

# Creates each missing runtime directory for the service account, and hands over one that is
# still root's (a run that stopped part way). One that belongs to anyone else, or is a symlink, is
# left exactly as it is, contents included: on a split install the signer owns keystores/ and
# config/keystore.yaml, and the operator set config/'s group and mode.
prepare_runtime_dirs() {
    local dir path
    for dir in "${RUNTIME_DIRS[@]}"; do
        path=$APP_DIR/$dir
        [[ -L $path ]] && continue
        if [[ ! -d $path ]]; then
            install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m "$(runtime_mode "$dir")" "$path"
        elif [[ $(stat -c %U "$path") == root ]]; then
            chown "$SERVICE_USER:$SERVICE_GROUP" "$path"
            chmod "$(runtime_mode "$dir")" "$path"
        fi
    done
}

# Where one process holds the keys, makes the journal's home, $APP_DIR/signer/journal, for the
# service account, owner-only; the unit lists it in ReadWritePaths=. signer/ around it is made
# root's, so the service can write the journal's home and nothing else there. A home that exists,
# whoever owns it, is left exactly as it is: a volume may be mounted on it. On a split install
# nothing is made: signer/ is the signer's own directory, and its signer makes journal/ in it.
prepare_journal_home() {
    local parent=$APP_DIR/$SIGNER_DIR home=$APP_DIR/$JOURNAL_HOME
    is_split_install && return 0
    [[ -L $parent || -L $home ]] && return 0
    [[ -e $parent ]] || install -d -o root -g root -m 0755 "$parent"
    [[ -d $parent ]] || return 0
    [[ -e $home ]] || install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0700 "$home"
}

# Config examples are only seeded where absent, never over an operator's real config.
seed_examples() {
    local f dest
    for f in "$SRC"/config/*.example; do
        [[ -e "$f" ]] || continue
        dest="$APP_DIR/config/$(basename "$f")"
        [[ -e "$dest" ]] || install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0600 "$f" "$dest"
    done
}

# Says which top-level entries of $APP_DIR the service account owns that are neither program files
# nor runtime directories: files an older build shipped, or a directory a configured path names.
# They are left as they are.
warn_leftovers() {
    local path name skip found=()
    for path in "$APP_DIR"/* "$APP_DIR"/.[!.]*; do
        [[ -e $path || -L $path ]] || continue
        name=${path##*/}
        for skip in "${RUNTIME_DIRS[@]}" "$SIGNER_DIR"; do
            [[ $name == "$skip" ]] && continue 2
        done
        [[ -e "$SRC/$name" ]] && continue
        [[ $(stat -c %U "$path") == "$SERVICE_USER" ]] && found+=("$name")
    done
    if [[ ${#found[@]} -gt 0 ]]; then
        warn "not part of this build and still owned by $SERVICE_USER, left as they are: ${found[*]}"
        warn "remove what an older build left; a path in config.yaml needs ReadWritePaths= in a drop-in"
    fi
}

# Says what it finds of the signer's own directory, and changes nothing in it: one that is not
# $SIGNER_USER's is warned about, since whoever owns it can change what the signer reads.
check_signer_dir() {
    local path=$APP_DIR/$SIGNER_DIR owner
    [[ -e $path || -L $path ]] || return 0
    if [[ -L $path || ! -d $path ]]; then
        warn "$path is not a directory; the signer reads the shared config/ until it is"
        return 0
    fi
    owner=$(stat -c %U "$path")
    # Where one process holds the keys, signer/ is root's and holds only the journal's home.
    if [[ $owner == root ]] && ! is_split_install; then
        return 0
    fi
    if [[ $owner == "$SIGNER_USER" ]]; then
        note "signer directory: $path belongs to $SIGNER_USER and is left as it is"
    else
        warn "$path belongs to $owner, not $SIGNER_USER: $owner can change what the signer reads; left as it is"
        warn "  fix: chown -R $SIGNER_USER:$SIGNER_USER $path && chmod 0700 $path"
    fi
}

# Every ownership and mode the install sets, after the payload is copied.
set_ownership() {
    if is_split_install; then
        note "split install: keystores/ belongs to $SIGNER_USER; the runtime directories are left as they are"
    fi
    set_program_ownership
    prepare_runtime_dirs
    prepare_journal_home
    seed_examples
    warn_leftovers
    check_signer_dir
}

# Prints the release that shipped the unit file $1, by its name and SHA-256 (KNOWN_UNITS); fails
# for a unit no build shipped, such as one an operator edited.
shipped_in() {
    local name=${1##*/} digest entry d u label
    digest=$(sha256sum < "$1" 2>/dev/null) || return 1
    digest=${digest%% *}
    for entry in "${KNOWN_UNITS[@]}"; do
        read -r d u label <<<"$entry"
        if [[ $d == "$digest" && $u == "$name" ]]; then
            printf '%s\n' "$label"
            return 0
        fi
    done
    return 1
}

# Installs a packaged systemd unit. One there that differs from it is kept, as an operator's edit,
# unless it is byte-identical to a unit an earlier build shipped: nobody edited that one, so the
# packaged unit replaces it.
install_unit() {
    local shipped
    if [[ -f $2 ]] && ! cmp -s "$1" "$2" && shipped=$(shipped_in "$2"); then
        note "$2 is the unit ModularCA $shipped shipped, unedited; replacing it with the packaged one"
        install -m 0644 "$1" "$2"
    elif [[ -f $2 ]] && ! cmp -s "$1" "$2"; then
        note "unit file differs from the packaged one; leaving yours in place at $2"
        note "  packaged copy: $1"
    else
        note "installing systemd unit $2"
        install -m 0644 "$1" "$2"
    fi
}

# Installs a unit that is this product's alone and not meant to be edited: always the packaged copy.
install_owned_unit() {
    if [[ -f $2 ]] && ! cmp -s "$1" "$2"; then
        note "replacing systemd unit $2 with the packaged one"
    else
        note "installing systemd unit $2"
    fi
    install -m 0644 "$1" "$2"
}

# Prints the unit file $1, then each of its drop-ins in the order systemd reads them.
unit_files() {
    local f
    printf '%s\n' "$1"
    for f in "$1".d/*.conf; do
        [[ -f $f ]] && printf '%s\n' "$f"
    done
    return 0
}

# Prints the value the files after $1 (a unit and its drop-ins) leave for the setting $1: the last
# one given.
unit_setting() {
    local key=$1 file line value=
    shift
    for file in "$@"; do
        [[ -f $file ]] || continue
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%$'\r'}
            if [[ $line =~ ^[[:space:]]*$key[[:space:]]*=[[:space:]]*(.*)$ ]]; then
                value=${BASH_REMATCH[1]}
            fi
        done < "$file"
    done
    printf '%s' "$value"
}

# True when the files after $1 (a unit and its drop-ins) let the service write the path $1: a
# ReadWritePaths= entry names it or a directory above it. An empty ReadWritePaths= clears the
# list, as systemd does.
unit_lists_path() {
    local path=${1%/} file line entry listed=() more
    shift
    for file in "$@"; do
        [[ -f $file ]] || continue
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%$'\r'}
            [[ $line =~ ^[[:space:]]*ReadWritePaths[[:space:]]*=(.*)$ ]] || continue
            read -ra more <<<"${BASH_REMATCH[1]}"
            if [[ ${#more[@]} -eq 0 ]]; then
                listed=()
            else
                listed+=("${more[@]}")
            fi
        done < "$file"
    done
    for entry in ${listed[@]+"${listed[@]}"}; do
        entry=${entry#-}
        entry=${entry#+}
        entry=${entry%/}
        [[ $path == "$entry" || $path == "$entry"/* ]] && return 0
    done
    return 1
}

# Removes a drop-in this script installed, and its directory once nothing else is in it.
remove_dropin() {
    rm -f "$1"
    rmdir "${1%/*}" 2>/dev/null || true
}

# Lets the unit $1 write the path $2 where the unit file does not list it, with the drop-in $3
# (first line the comment $4); removes that drop-in once the unit file lists the path itself.
ensure_unit_writes() {
    local unit=$1 path=$2 dropin=$3 comment=$4
    if unit_lists_path "$path" "$unit"; then
        remove_dropin "$dropin"
        return 0
    fi
    note "the unit in place ($unit) does not let the service write $path; adding $dropin"
    install -d -o root -g root -m 0755 "${dropin%/*}"
    printf '%s\n' "$comment" '[Service]' "ReadWritePaths=-$path" > "$dropin"
    chown root:root "$dropin"
    chmod 0644 "$dropin"
}

# Lets the service write $APP_DIR/updates where the unit in place does not list it: a unit an
# operator edited. A drop-in adds the path; it is removed once the unit lists the path itself.
ensure_updates_writable() {
    ensure_unit_writes "$UNIT" "$APP_DIR/updates" "$UNIT.d/10-modularca-updates.conf" \
        '# Installed by install.sh: the console stages update packages here.'
}

# The home of a split signer's journal: journal/ in the directory --signer-dir names in its unit,
# or in $APP_DIR/signer without one. A Signer.Journal.Directory set in its settings is not seen here.
signer_journal_home() {
    local files exec dir=$APP_DIR/$SIGNER_DIR
    mapfile -t files < <(unit_files "$SIGNER_UNIT")
    exec=$(unit_setting ExecStart "${files[@]}")
    if [[ $exec =~ --signer-dir[[:space:]]+([^[:space:]]+) ]]; then
        dir=${BASH_REMATCH[1]%/}
    fi
    printf '%s/journal\n' "$dir"
}

# Lets the service that keeps the signer's issuance journal write the journal's home where the
# unit in place does not list it: a unit an operator edited (install_unit replaced one unedited
# from an earlier build). An instance that cannot write its journal issues nothing. Where one
# process holds the keys that is modularca.service and $APP_DIR/signer/journal, which
# prepare_journal_home makes. On a split install the journal is the signer's: its home is in the
# signer's own directory, the drop-in goes on modularca-signer.service, and the node's unit gets none.
ensure_journal_writable() {
    local comment='# Installed by install.sh: the signer keeps its issuance journal here.'
    if is_split_install; then
        remove_dropin "$UNIT.d/$JOURNAL_DROPIN"
        ensure_unit_writes "$SIGNER_UNIT" "$(signer_journal_home)" "$SIGNER_UNIT.d/$JOURNAL_DROPIN" "$comment"
    else
        ensure_unit_writes "$UNIT" "$APP_DIR/$JOURNAL_HOME" "$UNIT.d/$JOURNAL_DROPIN" "$comment"
    fi
}

# Prints "UNIT HOME" when the unit that keeps the signer's journal, with its drop-ins, still runs
# with ProtectSystem=strict and does not list the journal's home; prints nothing otherwise.
journal_blocked() {
    local unit=$UNIT home=$APP_DIR/$JOURNAL_HOME files
    if is_split_install; then
        unit=$SIGNER_UNIT
        home=$(signer_journal_home)
    fi
    mapfile -t files < <(unit_files "$unit")
    [[ $(unit_setting ProtectSystem "${files[@]}") == strict ]] || return 0
    unit_lists_path "$home" "${files[@]}" && return 0
    printf '%s %s\n' "${unit##*/}" "$home"
}

# Warns, with the fix, when the unit that keeps the signer's journal still cannot write its home
# after the install: a drop-in that could not be written, or a layout this script does not know.
warn_journal_blocked() {
    local name home
    read -r name home < <(journal_blocked) || return 0
    warn "$name cannot write the signer's journal at $home, so this instance issues no certificates until it can."
    warn "  fix: systemctl edit ${name%.service}, add [Service] and ReadWritePaths=-$home, then systemctl restart ${name%.service}"
}

# Prints, one per line, every value the files after $2 (a unit and its drop-ins) assign to the
# setting $2 in the section $1 ("[Unit]" or "[Service]"), in the order systemd reads them. An
# empty assignment prints an empty line.
unit_assignments() {
    local section=$1 key=$2 file line current value header='^[[:space:]]*(\[[^]]+\])'
    shift 2
    for file in "$@"; do
        [[ -f $file ]] || continue
        current=
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line%$'\r'}
            if [[ $line =~ $header ]]; then
                current=${BASH_REMATCH[1]}
            elif [[ $current == "$section" && $line =~ ^[[:space:]]*$key[[:space:]]*=[[:space:]]*(.*)$ ]]; then
                value=${BASH_REMATCH[1]}
                printf '%s\n' "${value%"${value##*[![:space:]]}"}"
            fi
        done < "$file"
    done
}

# Prints the value the files after $2 leave for the setting $2 of the section $1: the last one
# given; nothing where none is, or the last is empty.
section_setting() {
    local value
    value=$(unit_assignments "$@" | tail -n 1)
    printf '%s' "$value"
}

# Prints the entries the files after $2 leave in the list setting $2 of the section $1, one per
# line: each assignment adds to the list and an empty one clears it, as systemd does.
section_list() {
    local value more entries=()
    while IFS= read -r value; do
        read -ra more <<<"$value"
        if [[ ${#more[@]} -eq 0 ]]; then
            entries=()
        else
            entries+=("${more[@]}")
        fi
    done < <(unit_assignments "$@")
    [[ ${#entries[@]} -eq 0 ]] || printf '%s\n' "${entries[@]}"
}

# Prints the unit file $1 and each of its drop-ins, the drop-in $RESTART_DROPIN aside: the files
# an operator wrote or kept.
operator_files() {
    local f
    while IFS= read -r f; do
        [[ $f == "$1.d/$RESTART_DROPIN" ]] || printf '%s\n' "$f"
    done < <(unit_files "$1")
}

# Prints the first of the files after $2 that clears the list setting $2 of [Service] with an
# empty assignment; nothing where none does.
list_cleared_in() {
    local key=$1 file
    shift
    for file in "$@"; do
        if unit_assignments '[Service]' "$key" "$file" | grep -qx ''; then
            printf '%s\n' "$file"
            return 0
        fi
    done
}

# Prints those of the exit statuses $2 that the files after $2 leave out of RestartPreventExitStatus=.
unprevented() {
    local want=$1 listed s missing=()
    shift
    listed=$(section_list '[Service]' RestartPreventExitStatus "$@")
    for s in $want; do
        grep -qx -- "$s" <<<"$listed" || missing+=("$s")
    done
    printf '%s' "${missing[*]}"
}

# Keeps the unit $1 from restarting after a start that exited with one of the statuses $2, which
# only an operator can fix (3: the schema check or the HSM refused; 4: refused after a migration
# was applied), where the unit and the drop-ins in force do not list them: a unit an operator
# edited from one of before 0.4.4 (none before 0.4.0). RestartPreventExitStatus= is a list, so the
# drop-in only adds to what is there. It is removed once the files in force list every status, and
# also where one of them clears the list with an empty RestartPreventExitStatus=: an operator's
# choice, which warn_unit_gaps names at the end instead.
ensure_restart_prevented() {
    local unit=$1 want=$2 dropin=$1.d/$RESTART_DROPIN files missing
    mapfile -t files < <(operator_files "$unit")
    missing=$(unprevented "$want" "${files[@]}")
    if [[ -z $missing || -n $(list_cleared_in RestartPreventExitStatus "${files[@]}") ]]; then
        remove_dropin "$dropin"
        return 0
    fi
    note "the unit in place ($unit) does not list $missing in RestartPreventExitStatus=, so it restarts a start only an operator can fix; adding $dropin"
    install -d -o root -g root -m 0755 "${dropin%/*}"
    printf '%s\n' '# Installed by install.sh: a start that only an operator can fix is not restarted.' \
        '[Service]' "RestartPreventExitStatus=$want" > "$dropin"
    chown root:root "$dropin"
    chmod 0644 "$dropin"
}

# Prints, two lines each, a warning and its fix for every setting of today's packaged unit that the
# unit $1 with its drop-ins lacks and that the install does not add: a drop-in would override the
# operator's own value for these, or cannot express the fix. $2 is the unit's exit statuses not to
# restart on. Prints nothing for a unit as packaged.
unit_gaps() {
    local unit=$1 want=$2 name=${1##*/} short files value missing cleared
    short=${name%.service}
    mapfile -t files < <(unit_files "$unit")
    missing=$(unprevented "$want" "${files[@]}")
    if [[ -n $missing ]]; then
        printf '%s\n' "$name does not list $missing in RestartPreventExitStatus=, so a start refused for a reason only an operator can fix is restarted until the start limit stops it; with an HSM, each restart tries its PIN again."
        cleared=$(list_cleared_in RestartPreventExitStatus "${files[@]}")
        if [[ -n $cleared ]]; then
            printf '%s\n' "  an empty RestartPreventExitStatus= in $cleared clears the list; fix: remove that line, then systemctl daemon-reload"
        else
            printf '%s\n' "  fix: systemctl edit $short, add [Service] and RestartPreventExitStatus=$want"
        fi
    fi
    if [[ -z $(section_setting '[Service]' UMask "${files[@]}") ]]; then
        printf '%s\n' "$name sets no UMask=, so the files it creates (keys, configuration, backups, logs) can be readable by other accounts." \
            "  fix: systemctl edit $short, add [Service] and UMask=0077, then systemctl restart $short"
    fi
    value=$(section_setting '[Service]' Restart "${files[@]}")
    if [[ $value != always ]]; then
        printf '%s\n' "$name has Restart=${value:-no}, not always, so it stays stopped after the setup wizard or the console's Restart stops it cleanly." \
            "  fix: systemctl edit $short, add [Service] and Restart=always"
    fi
    if [[ -z $(section_setting '[Unit]' StartLimitIntervalSec "${files[@]}") || -z $(section_setting '[Unit]' StartLimitBurst "${files[@]}") ]]; then
        printf '%s\n' "$name has no start limit under [Unit] (systemd ignores one under [Service]), so a start that fails on its configuration is retried every few seconds without end." \
            "  fix: systemctl edit $short, add [Unit], StartLimitIntervalSec=300 and StartLimitBurst=5"
    fi
}

# Prints, two lines each, a warning and its fix for every setting of today's packaged signer unit
# that the signer's unit lacks and that only the unit's own ExecStart= or ordering can carry.
signer_gaps() {
    local files exec
    mapfile -t files < <(unit_files "$SIGNER_UNIT")
    exec=$(section_setting '[Service]' ExecStart "${files[@]}")
    if [[ ! $exec =~ --signer-dir ]]; then
        printf '%s\n' "modularca-signer.service runs without --signer-dir, so the signer reads its settings and keystore.yaml from config/, which the node's account can change." \
            "  fix: README-DEPLOY.md, \"Moving an existing split install onto the signer's directory\""
    fi
    if unit_assignments '[Unit]' Before "${files[@]}" | tr ' ' '\n' | grep -qx modularca.service; then
        printf '%s\n' "modularca-signer.service is ordered before modularca.service, so on an upgrade the node's start waits for a signer that waits for the node's migrations." \
            "  fix: systemctl edit --full modularca-signer, replace Before=modularca.service with After=modularca.service"
    fi
}

# Warns, each with its fix, about the settings of today's packaged units that the units in force
# lack: the node's always, the signer's on a split install, where it runs.
warn_unit_gaps() {
    local line gaps
    gaps=$(unit_gaps "$UNIT" "$NODE_PREVENT")
    if is_split_install; then
        gaps+=${gaps:+$'\n'}$(unit_gaps "$SIGNER_UNIT" "$SIGNER_PREVENT")
        gaps+=${gaps:+$'\n'}$(signer_gaps)
    fi
    while IFS= read -r line; do
        [[ -n $line ]] && warn "$line"
    done <<<"$gaps"
    return 0
}

# Installs the host update helper's script root-owned, 0755. A copy beside it is renamed over it,
# so a helper running this installer keeps reading its own file and never a half-written one.
install_helper() {
    local tmp
    install -d -o root -g root -m 0755 "${HELPER%/*}"
    tmp=$(mktemp "${HELPER%/*}/.modularca-apply-update.XXXXXX")
    install -o root -g root -m 0755 "$SRC/share/update/modularca-apply-update.sh" "$tmp"
    mv -f "$tmp" "$HELPER"
}

# Turns the helper's path unit on, on a first install and on every upgrade, unless an operator
# turned it off: a masked unit is left masked, and a disabled one is left off once this script has
# turned it on before (the marker). An enabled one is started, in case it was stopped. A failure is
# a warning: the install itself is done, and the console then only stages.
enable_update_helper() {
    local unit=${HELPER_PATH_UNIT##*/} state
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case $state in
        masked|masked-runtime)
            note "the update helper ($unit) is masked; left as it is, so the console only stages updates"
            return 0 ;;
        enabled|enabled-runtime)
            install -d -o root -g root -m 0755 "$HELPER_STATE_DIR" && : > "$HELPER_ENABLED_MARKER" || true
            systemctl start "$unit" || warn "could not start $unit; start it with: systemctl start $unit"
            return 0 ;;
    esac
    if [[ -e $HELPER_ENABLED_MARKER ]]; then
        note "the update helper ($unit) was turned off on this host; left off, so the console only stages updates"
        note "  turn it on with: systemctl enable --now $unit"
        return 0
    fi
    note "turning on the update helper ($unit): the console can now install signed updates"
    if systemctl enable --now "$unit"; then
        install -d -o root -g root -m 0755 "$HELPER_STATE_DIR" && : > "$HELPER_ENABLED_MARKER" \
            || warn "could not write $HELPER_ENABLED_MARKER; a later upgrade turns the helper on again even if you turn it off"
        note "  turn it off with: systemctl disable --now $unit"
    else
        warn "could not turn on $unit; the console only stages updates until: systemctl enable --now $unit"
    fi
}

# ERR trap: remembers where the script failed, for the EXIT trap's message.
on_err() { FAILED_LINE=$1; }

# EXIT trap: removes the staged copy and, when the script dies after stopping the units and before
# it finished (and nothing has started them again), says the install is incomplete. Before anything
# in $APP_DIR was replaced it starts the stopped units again on the installed build; after, it
# leaves them stopped, since they would run a partly copied build, and says how to recover. Runs
# without errexit, so one failing step cannot cut the report short. The exit status is kept.
on_exit() {
    local rc=$? line=$FAILED_LINE units
    set +e
    trap - ERR
    units=${RESTART[*]+"${RESTART[*]}"}
    remove_stage
    if [[ $STOPPED -eq 1 && $DONE -eq 0 && $STARTED -eq 0 ]]; then
        printf '\n\033[31mThe install is INCOMPLETE:\033[0m it stopped with status %s%s.\n' "$rc" "${line:+ at line $line}" >&2
        if [[ -n $units ]]; then
            printf 'It had stopped %s.\n' "$units" >&2
        else
            printf 'No ModularCA unit was running, so none was stopped.\n' >&2
        fi
        if [[ $TOUCHED -eq 1 ]]; then
            printf '%s may hold a partly copied build, so nothing was started on it.\n' "$APP_DIR" >&2
            printf 'Restore %s from your backup, or fix the cause and run install.sh again.\n' "$APP_DIR" >&2
            if [[ -n $units ]]; then
                printf 'Either way, then start them yourself (a re-run finds them stopped and leaves them so), node first:\n' >&2
                printf '  systemctl start %s\n' "$units" >&2
            fi
        else
            printf 'Nothing in %s was changed.\n' "$APP_DIR" >&2
            start_units
        fi
    fi
    return "$rc"
}

# True when the service account can run the new build where it was unpacked.
can_run_in_place() {
    runuser -u "$SERVICE_USER" -- test -x "$1/ModularCA.API" -a -r "$1/ModularCA.API.dll" 2>/dev/null
}

# Copies the new build, without wwwroot or anything the install leaves alone, into a root-owned
# directory beside $APP_DIR (same filesystem, so it is not noexec) that the service account can
# read and run but not write.
stage_build() {
    local name
    STAGE=$(mktemp -d "$STAGE_PARENT/.modularca-upgrade-check.XXXXXX") || return 1
    chmod 0755 "$STAGE" || return 1
    while IFS= read -r name; do
        [[ $name == wwwroot ]] && continue
        cp -R -t "$STAGE" -- "$SRC/$name" || return 1
    done < <(program_entries)
    chmod -R u=rwX,go=rX "$STAGE" || return 1
    chmod 0755 "$STAGE/ModularCA.API" || return 1
    can_run_in_place "$STAGE"
}

# Runs DIR's --upgrade-check as the service account, with a clean environment and the installed
# config directory named explicitly. Only the database settings an operator may export are passed on.
run_upgrade_check() {
    local name env=(PATH=/usr/sbin:/usr/bin:/sbin:/bin "HOME=$APP_DIR" LANG=C.UTF-8 DOTNET_ENVIRONMENT=Production
                    DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_EnableDiagnostics=0)
    for name in MODULARCA__DB__APP__PASSWORD MODULARCA__DB__AUDIT__PASSWORD MODULARCA__DB__APP__SSLMODE MODULARCA__DB__AUDIT__SSLMODE; do
        if [[ -n ${!name:-} ]]; then env+=("$name=${!name}"); fi
    done
    (cd / && runuser -u "$SERVICE_USER" -- env -i "${env[@]}" "$1/ModularCA.API" --upgrade-check --config-dir "$APP_DIR/config")
}

# On an upgrade, checks it with the new build before anything in $APP_DIR is replaced. Returns on
# a pass, a fresh install or --skip-upgrade-check; otherwise starts the stopped units again and
# exits with the check's status, having changed nothing.
upgrade_check() {
    if [[ ! -e "$APP_DIR/config/db.yaml" ]]; then
        note "no $APP_DIR/config/db.yaml: a fresh install, so there is no upgrade to check"
        return 0
    fi
    if [[ $SKIP_UPGRADE_CHECK -eq 1 ]]; then
        warn "--skip-upgrade-check: this upgrade was NOT checked before the installed build is replaced."
        warn "The service still dry-runs every pending migration when it starts and applies nothing if one"
        warn "refuses, but it then exits with status 3 on the NEW build; the fix is in the journal."
        return 0
    fi

    local dir=$SRC rc=0
    if ! can_run_in_place "$SRC"; then
        if ! stage_build; then
            remove_stage
            start_units
            die "could not stage the new build for the upgrade check; nothing was changed"
        fi
        dir=$STAGE
    fi
    note "checking the upgrade with the new build, as $SERVICE_USER, against $APP_DIR/config (its dry run is rolled back)"
    run_upgrade_check "$dir" || rc=$?
    remove_stage
    if [[ $rc -eq 0 ]]; then
        note "upgrade check passed"
        return 0
    fi

    case $rc in
        3) printf '\n\033[31mThe upgrade would be refused; nothing was changed.\033[0m The check above lists every problem it found and how to fix each.\n' >&2 ;;
        75) printf '\n\033[31mThe upgrade could not be checked: a database could not be reached or was locked; nothing was changed.\033[0m Try again.\n' >&2 ;;
        *) printf '\n\033[31mThe upgrade check failed (exit status %s); nothing was changed.\033[0m\n' "$rc" >&2 ;;
    esac
    printf 'The installed build in %s is untouched. --skip-upgrade-check overrides this check (emergencies only).\n' "$APP_DIR" >&2
    start_units
    exit "$rc"
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    return 0
fi

parse_args "$@"
set -E
trap 'on_err $LINENO' ERR
trap on_exit EXIT

[[ $EUID -eq 0 ]] || die "run as root (sudo ./install.sh)"
[[ -f "$SRC/ModularCA.API" ]] || die "ModularCA.API not found next to this script — run it from inside the extracted archive"
precheck_archive

# ── Service account ────────────────────────────────────────────────────────────
if ! getent group "$SERVICE_GROUP" >/dev/null; then
    note "creating group $SERVICE_GROUP"
    groupadd --system "$SERVICE_GROUP"
fi
if ! getent passwd "$SERVICE_USER" >/dev/null; then
    note "creating system user $SERVICE_USER"
    useradd --system --gid "$SERVICE_GROUP" --home-dir "$APP_DIR" \
            --shell /usr/sbin/nologin --comment "ModularCA service account" "$SERVICE_USER"
fi

# ── Stop what is running before replacing binaries ─────────────────────────────
# Both units run the binary in $APP_DIR. Each one running now is started again at the end, the
# node before the signer; one that was stopped stays stopped.
for unit in modularca.service modularca-signer.service; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
        RESTART+=("$unit")
    fi
done
# From here until the install finishes, a failure is reported as incomplete (on_exit): before the
# payload is touched it starts these units again; after, it leaves them stopped.
STOPPED=1
if [[ ${#RESTART[@]} -gt 0 ]]; then
    note "stopping ${RESTART[*]}"
    systemctl stop "${RESTART[@]}"
fi

# ── Upgrade check ──────────────────────────────────────────────────────────────
upgrade_check

# ── Payload ────────────────────────────────────────────────────────────────────
note "installing to $APP_DIR"
TOUCHED=1
mkdir -p "$APP_DIR"

# The program files are replaced; the runtime directories are never copied into. Every part
# copied was checked present by precheck_archive before anything was stopped. The copy merges, so
# a top-level file the new build no longer ships survives; warn_leftovers names any the service
# account owns.
install_payload

# The schema-ownership repair SQL is run as the PostgreSQL superuser, so it goes root-owned under
# /usr/share rather than into $APP_DIR.
install -d -o root -g root -m 0755 /usr/share/modularca /usr/share/modularca/sql
install -o root -g root -m 0644 "$SRC/share/sql/adopt-ownership.sql" /usr/share/modularca/sql/adopt-ownership.sql

# The KRL fetcher for SSH servers (a script, its systemd service and timer, its settings). None of
# it runs on this host: an administrator copies it from here to each server. The .deb ships the
# same four files to the same place.
if [[ -d "$SRC/share/ssh-krl" ]]; then
    install -d -o root -g root -m 0755 /usr/share/modularca/ssh-krl
    install -o root -g root -m 0755 "$SRC/share/ssh-krl/modularca-krl-fetch.sh" /usr/share/modularca/ssh-krl/modularca-krl-fetch.sh
    install -o root -g root -m 0644 "$SRC/share/ssh-krl/modularca-krl-fetch.service" "$SRC/share/ssh-krl/modularca-krl-fetch.timer" \
        "$SRC/share/ssh-krl/modularca-krl-fetch.env.example" /usr/share/modularca/ssh-krl/
fi

# The host update helper. It runs as root, so it goes root-owned outside $APP_DIR.
install_helper

# ── Ownership and modes ────────────────────────────────────────────────────────
# The archive carries none of this; see the header.
note "setting ownership and permissions"
set_ownership

# On the path, so the MariaDB-to-PostgreSQL migration is one word from anywhere. The .deb
# ships the same link; this is the tarball doing it by hand.
ln -sf "$APP_DIR/modularca-migrate" /usr/local/bin/modularca-migrate

# ── systemd ────────────────────────────────────────────────────────────────────
# Both units were checked present by precheck_archive, before anything was stopped or replaced.
# The signer's unit is installed for a split install and never enabled here.
install_unit "$SRC/deploy/modularca.service" "$UNIT"
install_unit "$SRC/deploy/modularca-signer.service" "$SIGNER_UNIT"
install_owned_unit "$SRC/deploy/modularca-update.path" "$HELPER_PATH_UNIT"
install_owned_unit "$SRC/deploy/modularca-update.service" "$HELPER_SERVICE_UNIT"
ensure_updates_writable
# A failure here is reported by warn_journal_blocked at the end, not as an incomplete install.
ensure_journal_writable || true
# So are these: a failure leaves a status missing, which warn_unit_gaps names at the end.
ensure_restart_prevented "$UNIT" "$NODE_PREVENT" || true
ensure_restart_prevented "$SIGNER_UNIT" "$SIGNER_PREVENT" || true
systemctl daemon-reload
enable_update_helper

# ── Ports below 1024 ───────────────────────────────────────────────────────────
# The unit grants CAP_NET_BIND_SERVICE, which is the right mechanism. Nothing to do here, but
# say so, because the usual reflex is to reach for setcap and that would be redundant.
note "privileged ports are handled by AmbientCapabilities=CAP_NET_BIND_SERVICE in the unit"

# The node checks both databases and applies migrations before it reports ready, which can take
# longer than an installer should sit waiting. The signer is ordered after it.
DONE=1
start_units

cat <<'NEXT_STEPS'

Installed.

Next steps on a FIRST install:
  1. Create the database (PostgreSQL 14 or later) and a SUPERUSER credential, then populate:
       /opt/modularca/config/setup-database.yaml   (from the .example)
  2. Start the service:  sudo systemctl enable --now modularca
  3. Open the setup wizard and complete it. It runs only while the install is
     unconfigured, and closes itself afterwards.

For an UPGRADE: config/ and keystores/ were left untouched, and unless --skip-upgrade-check
was given, the new build's --upgrade-check passed before anything was replaced. The service
checks both databases,
dry-runs every pending migration and then applies them itself on start. If it refuses
(exit status 3), it has applied nothing, and the journal says why and prints the fix; for
an install made by the setup wizard or --bootstrap before 0.4.0, that is a one-time
ownership repair run as postgres.

Later upgrades: upload the signed package on the console's Software Update page, or run
  sudo modularca-apply-update.sh modularca-<version>-linux-x64.tar.gz
Both check the package's signature first. Running install.sh from an unpacked archive checks none.

Verify:
  systemctl status modularca
  journalctl -u modularca -f
NEXT_STEPS

# Last, so they are not lost above the next steps.
warn_journal_blocked || true
warn_unit_gaps || true
