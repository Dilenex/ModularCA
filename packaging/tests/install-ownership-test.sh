#!/bin/bash
# Runs the ownership steps of packaging/install.sh and packaging/debian/postinst against a fake
# /opt/modularca. chown, chmod, install, stat, getent and dpkg-query are replaced by stubs that
# keep each path's owner, group and mode in a side table, so nothing needs root and every change
# the scripts make is recorded. Needs no root, no dpkg and no systemd.
#
#   bash packaging/tests/install-ownership-test.sh
#
# Asserts, for install.sh and for postinst: a fresh install gives the program files to root (0755
# directories and executables, 0644 the rest) and creates the runtime directories for modularca;
# an upgrade of a single-process install gives back to root what an older installer gave to
# modularca and touches nothing in config/, keystores/ or logs/; an upgrade of a split install
# leaves the signer's keystores/, keystore.yaml and identity and the config/ group and modes
# exactly as they were; the signer's own directory (signer/) is never created, copied into, chowned
# or chmodded, and one the node owns is warned about. Also: one list of runtime directories in both
# scripts and the node's unit, which cannot write signer/, and the signer's unit pointed at it.
# The systemd units: one unedited from an earlier build (0.4.4's and 0.4.5's, fixtures from their
# tags) is replaced; an edited one is kept, with a drop-in for the signer's journal where it does
# not list it (on the signer's unit on a split install, never on the node's), removed once it does;
# a drop-in that cannot be written is warned about at the end; every packaged unit is in KNOWN_UNITS.
# An edited unit from an older release (fixtures from 0.1.0-rc4, 0.3.0 and 0.4.2) gets a drop-in
# for the exit statuses it does not list in RestartPreventExitStatus=, unless an operator's file
# clears that list, and a closing warning with the fix for UMask=, Restart=, the start limit and,
# on a split install, the signer's --signer-dir and ordering; an operator's own value is kept.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
INSTALL_SH="$HERE/../install.sh"
POSTINST="$HERE/../debian/postinst"
UNIT_FILE="$HERE/../../deploy/modularca.service"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PASSES=0
FAILS=0
OUT=

export META="$WORK/meta" CALLS="$WORK/calls" ACCOUNTS="$WORK/accounts" DPKG_LIST="$WORK/dpkg-list"
export STUBLIB="$WORK/stublib.sh"
mkdir -p "$WORK/bin"

cat > "$STUBLIB" <<'LIB'
# The side table: one file per path under $META, holding "owner group mode".
meta_key() {
    local p=$1
    [[ $p == /* ]] || p=$PWD/$p
    while [[ $p == */ && $p != / ]]; do p=${p%/}; done
    printf '%s' "${p//\//%}"
}
meta_get() { cat "$META/$(meta_key "$1")" 2>/dev/null || echo "? ? ?"; }
meta_put() { echo "$2 $3 $4" > "$META/$(meta_key "$1")"; }
meta_owner() {
    local o g m
    read -r o g m < <(meta_get "$1")
    meta_put "$1" "$2" "${3:-$g}" "$m"
}
meta_mode() {
    local o g m
    read -r o g m < <(meta_get "$1")
    meta_put "$1" "$o" "$g" "$(printf '%04o' "$((8#$2))")"
}
log_call() { printf '%s\n' "$*" >> "$CALLS"; }
LIB

cat > "$WORK/bin/chown" <<'STUB'
#!/bin/bash
. "$STUBLIB"
log_call chown "$@"
rec=0 args=()
while [[ $# -gt 0 ]]; do
    case $1 in
        -R) rec=1 ;;
        -h) ;;
        --) shift; args+=("$@"); break ;;
        *) args+=("$1") ;;
    esac
    shift
done
spec=${args[0]} owner=${spec%%:*} group=
[[ $spec == *:* ]] && group=${spec#*:}
for p in "${args[@]:1}"; do
    if [[ $rec == 1 ]]; then
        while IFS= read -r q; do meta_owner "$q" "$owner" "$group"; done < <(find "$p")
    else
        meta_owner "$p" "$owner" "$group"
    fi
done
STUB

cat > "$WORK/bin/chmod" <<'STUB'
#!/bin/bash
. "$STUBLIB"
log_call chmod "$@"
[[ $1 =~ ^[0-7]+$ ]] || { echo "chmod stub: only octal modes: $1" >&2; exit 2; }
mode=$1
shift
for p in "$@"; do meta_mode "$p" "$mode"; done
STUB

cat > "$WORK/bin/install" <<'STUB'
#!/bin/bash
. "$STUBLIB"
log_call install "$@"
dir=0 owner=root group=root mode=0755 args=()
while [[ $# -gt 0 ]]; do
    case $1 in
        -d) dir=1 ;;
        -o) owner=$2; shift ;;
        -g) group=$2; shift ;;
        -m) mode=$2; shift ;;
        *) args+=("$1") ;;
    esac
    shift
done
if [[ $dir == 1 ]]; then
    for p in "${args[@]}"; do
        mkdir -p "$p" && meta_put "$p" "$owner" "$group" "$(printf '%04o' "$((8#$mode))")"
    done
else
    dest=${args[1]}
    [[ -d $dest ]] && dest=$dest/${args[0]##*/}
    cp "${args[0]}" "$dest" && meta_put "$dest" "$owner" "$group" "$(printf '%04o' "$((8#$mode))")"
fi
STUB

cat > "$WORK/bin/stat" <<'STUB'
#!/bin/bash
. "$STUBLIB"
[[ $1 == -c && $2 == %U ]] || { echo "stat stub: only -c %U" >&2; exit 2; }
read -r o g m < <(meta_get "$3")
echo "$o"
STUB

cat > "$WORK/bin/getent" <<'STUB'
#!/bin/bash
grep -qx "$1:$2" "$ACCOUNTS"
STUB

cat > "$WORK/bin/dpkg-query" <<'STUB'
#!/bin/bash
[[ $1 == -L && $2 == modularca ]] || exit 2
cat "$DPKG_LIST"
STUB
chmod +x "$WORK/bin/"* 2>/dev/null
. "$STUBLIB"

check() {
    if eval "$2"; then
        PASSES=$((PASSES + 1))
    else
        FAILS=$((FAILS + 1))
        printf 'FAIL: %s\n  (%s)\n' "$1" "$2"
        printf '  output: %s\n' "$OUT"
    fi
}

# is PATH "OWNER GROUP MODE": the side table holds exactly that for PATH.
is() { [[ $(meta_get "$1") == "$2" ]] || { printf '  %s is [%s], expected [%s]\n' "$1" "$(meta_get "$1")" "$2"; return 1; }; }

# untouched DIR: no stub call named DIR or anything under it.
untouched() { ! grep -qF "$1" "$CALLS"; }

# put PATH OWNER GROUP MODE: creates PATH (a directory when it ends in /) with that metadata.
put() {
    local p=${1%/}
    if [[ $1 == */ ]]; then mkdir -p "$p"; else mkdir -p "$(dirname "$p")"; : > "$p"; fi
    meta_put "$p" "$2" "$3" "$4"
}

reset() {
    rm -rf "$WORK/root" "$META" "$WORK/src"
    mkdir -p "$WORK/root" "$META"
    : > "$CALLS"
    printf 'passwd:modularca\ngroup:modularca\n' > "$ACCOUNTS"
}

# The archive as build-linux-dist.sh lays it out.
make_src() {
    local s="$WORK/src"
    mkdir -p "$s/runtimes/linux-x64/native" "$s/wwwroot/admin" "$s/config" "$s/keystores" "$s/logs" \
             "$s/deploy" "$s/share/sql"
    : > "$s/ModularCA.API"; : > "$s/ModularCA.Keystore.Unlocker"; : > "$s/modularca-migrate"
    : > "$s/ModularCA.API.dll"; : > "$s/runtimes/linux-x64/native/libx.so"
    : > "$s/wwwroot/admin/index.html"
    : > "$s/config/config.yaml.example"; : > "$s/config/db.yaml.example"
    : > "$s/deploy/modularca.service"; : > "$s/deploy/modularca-signer.service"
    : > "$s/share/sql/adopt-ownership.sql"; : > "$s/install.sh"; : > "$s/README-DEPLOY.md"
    mkdir -p "$s/share/update"
    : > "$s/share/update/modularca-apply-update.sh"; echo 9.9.9 > "$s/VERSION"
    : > "$s/deploy/modularca-update.path"; : > "$s/deploy/modularca-update.service"
}

# run_install: sources install.sh and runs the payload and ownership steps of its main path, in
# its order, against the fake root with the stubs.
run_install() {
    (
        . "$INSTALL_SH"
        set +e
        PATH="$WORK/bin:$PATH"
        APP_DIR="$WORK/root/opt/modularca"
        SRC="$WORK/src"
        mkdir -p "$APP_DIR"
        install_payload
        set_ownership
        echo "RETURNED"
    ) 2>&1
}

# run_postinst: sources postinst and runs its ownership step against the fake root.
run_postinst() {
    (
        MODULARCA_POSTINST_SOURCED=1 . "$POSTINST"
        set +e
        PATH="$WORK/bin:$PATH"
        APP_DIR="$WORK/root/opt/modularca"
        set_ownership
        echo "RETURNED"
    ) 2>&1
}

A="$WORK/root/opt/modularca"

# ── install.sh: fresh install ──────────────────────────────────────────────────────────────────
reset; make_src
OUT=$(run_install)
check "install: a fresh install runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "install: the application directory is root's, 0755" 'is "$A" "root root 0755"'
check "install: the executables are root's, 0755" 'is "$A/ModularCA.API" "root root 0755" && is "$A/ModularCA.Keystore.Unlocker" "root root 0755" && is "$A/modularca-migrate" "root root 0755"'
check "install: other program files are root's, 0644" 'is "$A/ModularCA.API.dll" "root root 0644" && is "$A/runtimes/linux-x64/native/libx.so" "root root 0644" && is "$A/wwwroot/admin/index.html" "root root 0644"'
check "install: program directories are root's, 0755" 'is "$A/runtimes" "root root 0755" && is "$A/runtimes/linux-x64/native" "root root 0755" && is "$A/wwwroot" "root root 0755"'
check "install: the runtime directories are created for modularca" 'is "$A/config" "modularca modularca 0700" && is "$A/keystores" "modularca modularca 0700" && is "$A/logs" "modularca modularca 0750" && is "$A/backups" "modularca modularca 0700" && is "$A/updates" "modularca modularca 0700"'
check "install: VERSION is a program file, root's, 0644" 'is "$A/VERSION" "root root 0644" && [ "$(cat "$A/VERSION")" = 9.9.9 ]'
check "install: the examples are seeded owner-only for modularca" 'is "$A/config/config.yaml.example" "modularca modularca 0600" && is "$A/config/db.yaml.example" "modularca modularca 0600"'
check "install: deploy, share and the installer are not copied in" '[ ! -e "$A/deploy" ] && [ ! -e "$A/share" ] && [ ! -e "$A/install.sh" ] && [ ! -e "$A/README-DEPLOY.md" ]'
check "install: a fresh install warns about nothing" '! printf "%s" "$OUT" | grep -q -e WARNING -e "split install"'

# ── install.sh: upgrade of a single-process install, as a pre-0.4.0 installer left it ───────────
reset; make_src
put "$A/" modularca modularca 0750
put "$A/ModularCA.API" modularca modularca 0755
put "$A/ModularCA.API.dll" modularca modularca 0644
put "$A/old-only.dll" modularca modularca 0644
put "$A/runtimes/" modularca modularca 0750
put "$A/runtimes/linux-x64/native/libx.so" modularca modularca 0644
put "$A/wwwroot/admin/index-OLD.js" modularca modularca 0644
put "$A/config/" modularca modularca 0700
put "$A/config/config.yaml" modularca modularca 0600
put "$A/config/db.yaml" modularca modularca 0600
put "$A/config/keystore.yaml" modularca modularca 0600
put "$A/config/config.yaml.example" modularca modularca 0600
put "$A/config/db.yaml.example" modularca modularca 0600
put "$A/config/dp-keys/key-1.xml" modularca modularca 0600
put "$A/keystores/" modularca modularca 0700
put "$A/keystores/ca-certs.keystore" modularca modularca 0600
put "$A/logs/" modularca modularca 0750
put "$A/logs/modularca-20261001.log" modularca modularca 0640
BEFORE_CONFIG=$(meta_get "$A/config/config.yaml")
OUT=$(run_install)
check "upgrade: runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "upgrade: the application directory goes back to root, 0755" 'is "$A" "root root 0755"'
check "upgrade: the program files go back to root" 'is "$A/ModularCA.API" "root root 0755" && is "$A/ModularCA.API.dll" "root root 0644" && is "$A/runtimes" "root root 0755" && is "$A/runtimes/linux-x64/native/libx.so" "root root 0644"'
check "upgrade: the old wwwroot is replaced, not merged" '[ ! -e "$A/wwwroot/admin/index-OLD.js" ] && is "$A/wwwroot/admin/index.html" "root root 0644"'
check "upgrade: config/, keystores/ and logs/ are never chowned or chmodded" 'untouched "$A/config" && untouched "$A/keystores" && untouched "$A/logs"'
check "upgrade: config/, keystores/ and logs/ keep their ownership and modes" 'is "$A/config" "modularca modularca 0700" && is "$A/config/config.yaml" "$BEFORE_CONFIG" && is "$A/config/keystore.yaml" "modularca modularca 0600" && is "$A/keystores" "modularca modularca 0700" && is "$A/keystores/ca-certs.keystore" "modularca modularca 0600" && is "$A/logs" "modularca modularca 0750"'
check "upgrade: a missing backups/ is created for modularca" 'is "$A/backups" "modularca modularca 0700"'
check "upgrade: a leftover the service account owns is named and left alone" 'printf "%s" "$OUT" | grep -q "left as they are: old-only.dll" && is "$A/old-only.dll" "modularca modularca 0644"'
check "upgrade: a single-process install is not taken for a split one" '! printf "%s" "$OUT" | grep -q "split install"'

# ── install.sh: upgrade of a split install ─────────────────────────────────────────────────────
split_state() {
    put "$A/" root root 0755
    put "$A/ModularCA.API" root root 0755
    put "$A/config/" modularca modularca-signer 0750
    put "$A/config/config.yaml" modularca modularca-signer 0640
    put "$A/config/db.yaml" modularca modularca-signer 0640
    put "$A/config/keystore.yaml" modularca-signer modularca-signer 0600
    put "$A/config/signer-identity-ca.pfx" modularca-signer modularca-signer 0600
    put "$A/config/signer-server.pfx" modularca-signer modularca-signer 0600
    put "$A/config/signer-client.pfx" modularca modularca 0600
    put "$A/config/config.yaml.example" modularca modularca 0600
    put "$A/config/db.yaml.example" modularca modularca 0600
    put "$A/keystores/" modularca-signer modularca-signer 0700
    put "$A/keystores/ca-certs.keystore" modularca-signer modularca-signer 0600
    put "$A/keystores/ca-trust.keystore" modularca-signer modularca-signer 0600
    put "$A/logs/" modularca modularca 0750
    put "$A/backups/" modularca modularca 0700
    printf 'passwd:modularca-signer\ngroup:modularca-signer\n' >> "$ACCOUNTS"
}
split_kept() {
    is "$A/config" "modularca modularca-signer 0750" \
        && is "$A/config/config.yaml" "modularca modularca-signer 0640" \
        && is "$A/config/db.yaml" "modularca modularca-signer 0640" \
        && is "$A/config/keystore.yaml" "modularca-signer modularca-signer 0600" \
        && is "$A/config/signer-identity-ca.pfx" "modularca-signer modularca-signer 0600" \
        && is "$A/config/signer-server.pfx" "modularca-signer modularca-signer 0600" \
        && is "$A/config/signer-client.pfx" "modularca modularca 0600" \
        && is "$A/keystores" "modularca-signer modularca-signer 0700" \
        && is "$A/keystores/ca-certs.keystore" "modularca-signer modularca-signer 0600" \
        && is "$A/keystores/ca-trust.keystore" "modularca-signer modularca-signer 0600"
}
reset; make_src; split_state
OUT=$(run_install)
check "split: runs to the end and says it is a split install" 'printf "%s" "$OUT" | grep -q RETURNED && printf "%s" "$OUT" | grep -q "split install: keystores/ belongs to modularca-signer"'
check "split: the signer keeps keystores/, keystore.yaml and its identity; config/ keeps its group and modes" 'split_kept'
check "split: no runtime directory is chowned or chmodded" 'untouched "$A/config" && untouched "$A/keystores" && untouched "$A/logs" && untouched "$A/backups"'
check "split: the binaries the signer runs are root's" 'is "$A" "root root 0755" && is "$A/ModularCA.API" "root root 0755" && is "$A/ModularCA.API.dll" "root root 0644"'

# ── install.sh: a split install with the signer's own directory ────────────────────────────────
signer_dir_state() {
    put "$A/signer/" modularca-signer modularca-signer 0700
    put "$A/signer/signer.yaml" modularca-signer modularca-signer 0600
    put "$A/signer/db.yaml" modularca-signer modularca-signer 0600
    put "$A/signer/keystore.yaml" modularca-signer modularca-signer 0600
    put "$A/signer/signer-server.pfx" modularca-signer modularca-signer 0600
    put "$A/signer/signer-identity-ca.pfx" modularca-signer modularca-signer 0600
    put "$A/signer/logs/" modularca-signer modularca-signer 0700
    put "$A/signer/logs/modularca-20261005.log" modularca-signer modularca-signer 0600
}
signer_dir_kept() {
    is "$A/signer" "modularca-signer modularca-signer 0700" \
        && is "$A/signer/signer.yaml" "modularca-signer modularca-signer 0600" \
        && is "$A/signer/db.yaml" "modularca-signer modularca-signer 0600" \
        && is "$A/signer/keystore.yaml" "modularca-signer modularca-signer 0600" \
        && is "$A/signer/signer-server.pfx" "modularca-signer modularca-signer 0600" \
        && is "$A/signer/signer-identity-ca.pfx" "modularca-signer modularca-signer 0600" \
        && is "$A/signer/logs" "modularca-signer modularca-signer 0700" \
        && is "$A/signer/logs/modularca-20261005.log" "modularca-signer modularca-signer 0600"
}
reset; make_src; split_state; signer_dir_state
mkdir -p "$WORK/src/signer"; : > "$WORK/src/signer/from-the-archive"
OUT=$(run_install)
check "signer dir: runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "signer dir: never chowned or chmodded, nor anything in it" 'untouched "$A/signer"'
check "signer dir: keeps its owner and modes, contents included" 'signer_dir_kept'
check "signer dir: nothing from the archive is copied into it" '[ ! -e "$A/signer/from-the-archive" ]'
check "signer dir: said to belong to the signer, and not named as a leftover" 'printf "%s" "$OUT" | grep -q "signer directory: .*/signer belongs to modularca-signer" && ! printf "%s" "$OUT" | grep -q "left as they are: .*signer"'
check "signer dir: the rest of the split is kept as before" 'split_kept && untouched "$A/config" && untouched "$A/keystores"'

reset; make_src; split_state
put "$A/signer/" modularca modularca 0700
put "$A/signer/signer.yaml" modularca modularca 0600
OUT=$(run_install)
check "signer dir owned by the node: warned about and left as it is" 'printf "%s" "$OUT" | grep -q "signer belongs to modularca, not modularca-signer" && untouched "$A/signer" && is "$A/signer" "modularca modularca 0700" && is "$A/signer/signer.yaml" "modularca modularca 0600"'

reset; make_src
OUT=$(run_install)
check "no signer dir: only the journal's home is made, for modularca, in a signer/ that is root's" 'is "$A/signer" "root root 0755" && is "$A/signer/journal" "modularca modularca 0700" && ! printf "%s" "$OUT" | grep -q -e "signer directory" -e WARNING'

reset; make_src; split_state
OUT=$(run_install)
check "split with no signer dir: none is created, nor a journal home" '[ ! -e "$A/signer" ]'

# ── install.sh: a run that stopped part way, and a symlinked runtime directory ──────────────────
reset; make_src
put "$A/config/" root root 0755
mkdir -p "$WORK/elsewhere"
ln -s "$WORK/elsewhere" "$A/logs"
OUT=$(run_install)
check "partial: a runtime directory still root's is handed to modularca" 'is "$A/config" "modularca modularca 0700"'
if [ -L "$A/logs" ]; then
    check "partial: a symlinked runtime directory is left alone" 'untouched "$A/logs" && untouched "$WORK/elsewhere"'
else
    # Git Bash on Windows copies instead of linking; on Linux the case must run.
    check "partial: a symlink can be made on Linux, so the symlinked runtime directory is checked" '[ "$(uname -s)" != Linux ]'
    echo "skipped: this filesystem made no symlink, so the symlinked runtime directory is not checked"
fi

# ── postinst: first install, as dpkg unpacked it ───────────────────────────────────────────────
deb_payload() {
    put "$A/" root root 0755
    put "$A/ModularCA.API" root root 0755
    put "$A/ModularCA.API.dll" root root 0644
    put "$A/runtimes/" root root 0755
    put "$A/runtimes/libx.so" root root 0644
    put "$A/config/config.yaml.example" root root 0644
    put "$A/config/db.yaml.example" root root 0644
    printf '%s\n' /. /opt "$A" "$A/ModularCA.API" "$A/ModularCA.API.dll" "$A/runtimes" "$A/runtimes/libx.so" \
        "$A/config" "$A/config/config.yaml.example" "$A/config/db.yaml.example" "$A/keystores" "$A/logs" \
        /usr/share/doc/modularca/copyright /etc/modularca > "$DPKG_LIST"
}
reset; deb_payload
put "$A/config/" root root 0755
put "$A/keystores/" root root 0700
put "$A/logs/" root root 0750
OUT=$(run_postinst)
check "postinst: a first install runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "postinst: the runtime directories dpkg created go to modularca" 'is "$A/config" "modularca modularca 0700" && is "$A/keystores" "modularca modularca 0700" && is "$A/logs" "modularca modularca 0750" && is "$A/backups" "modularca modularca 0700"'
check "postinst: the configuration is seeded owner-only for modularca" 'is "$A/config/config.yaml" "modularca modularca 0600" && is "$A/config/db.yaml" "modularca modularca 0600"'
check "postinst: the program files stay root's" 'is "$A" "root root 0755" && is "$A/ModularCA.API" "root root 0755" && is "$A/ModularCA.API.dll" "root root 0644" && is "$A/runtimes" "root root 0755"'
check "postinst: nothing outside the application directory is touched" '! grep -qF "/usr/share" "$CALLS" && ! grep -qF "/etc/modularca" "$CALLS"'

# ── postinst: upgrade from 0.3.x, whose postinst gave the whole tree to modularca ──────────────
reset; deb_payload
put "$A/" modularca modularca 0750
put "$A/runtimes/" modularca modularca 0750
put "$A/config/" modularca modularca 0700
put "$A/config/config.yaml" modularca modularca 0600
put "$A/config/db.yaml" modularca modularca 0600
put "$A/keystores/" modularca modularca 0700
put "$A/keystores/ca-certs.keystore" modularca modularca 0600
put "$A/logs/" modularca modularca 0750
OUT=$(run_postinst)
check "postinst upgrade: the application directory and the package's directories go back to root" 'is "$A" "root root 0755" && is "$A/runtimes" "root root 0755"'
check "postinst upgrade: config/, keystores/ and logs/ are never chowned or chmodded" 'untouched "$A/config" && untouched "$A/keystores" && untouched "$A/logs"'
check "postinst upgrade: they keep their ownership and modes" 'is "$A/config" "modularca modularca 0700" && is "$A/config/config.yaml" "modularca modularca 0600" && is "$A/keystores/ca-certs.keystore" "modularca modularca 0600"'

# ── postinst: upgrade of a split install ───────────────────────────────────────────────────────
reset; deb_payload; split_state
OUT=$(run_postinst)
check "postinst split: runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "postinst split: the signer keeps keystores/, keystore.yaml and its identity; config/ keeps its group and modes" 'split_kept'
check "postinst split: no runtime directory is chowned or chmodded" 'untouched "$A/config" && untouched "$A/keystores" && untouched "$A/logs" && untouched "$A/backups"'

reset; deb_payload; split_state; signer_dir_state
OUT=$(run_postinst)
check "postinst signer dir: runs to the end" 'printf "%s" "$OUT" | grep -q RETURNED'
check "postinst signer dir: never chowned or chmodded, and keeps everything" 'untouched "$A/signer" && signer_dir_kept && ! printf "%s" "$OUT" | grep -q WARNING'

reset; deb_payload; split_state
put "$A/signer/" modularca modularca 0700
OUT=$(run_postinst)
check "postinst signer dir owned by the node: warned about and left as it is" 'printf "%s" "$OUT" | grep -q "signer belongs to modularca, not modularca-signer" && untouched "$A/signer" && is "$A/signer" "modularca modularca 0700"'

# ── install.sh: the signer's unit ──────────────────────────────────────────────────────────────
reset; make_src
echo packaged > "$WORK/src/deploy/modularca-signer.service"
mkdir -p "$WORK/root/etc"
OUT=$(
    (
        . "$INSTALL_SH"
        set +e
        PATH="$WORK/bin:$PATH"
        install_unit "$WORK/src/deploy/modularca-signer.service" "$WORK/root/etc/modularca-signer.service"
        echo local > "$WORK/root/etc/modularca.service"
        install_unit "$WORK/src/deploy/modularca-signer.service" "$WORK/root/etc/modularca.service"
    ) 2>&1
)
check "install: the signer's unit is installed where there is none" '[ "$(cat "$WORK/root/etc/modularca-signer.service")" = packaged ] && is "$WORK/root/etc/modularca-signer.service" "root root 0644"'
check "install: a unit that differs is left in place" '[ "$(cat "$WORK/root/etc/modularca.service")" = local ] && printf "%s" "$OUT" | grep -q "leaving yours in place"'
check "install: the main path installs the signer's unit and enables only the update helper's path unit" 'grep -q "^install_unit \"\$SRC/deploy/modularca-signer.service\" \"\$SIGNER_UNIT\"$" "$INSTALL_SH" && ! grep -qE "^[[:space:]]*systemctl enable" "$INSTALL_SH" && [ "$(grep -cE "^[[:space:]]*if systemctl enable" "$INSTALL_SH")" = 1 ] && grep -qE "^[[:space:]]*if systemctl enable --now \"\\\$unit\"; then$" "$INSTALL_SH"'

# ── install.sh: the helper's units are always the packaged ones ───────────────────────────────
OUT=$(
    (
        . "$INSTALL_SH"
        set +e
        PATH="$WORK/bin:$PATH"
        echo packaged > "$WORK/src/deploy/modularca-update.service"
        echo old > "$WORK/root/etc/modularca-update.service"
        install_owned_unit "$WORK/src/deploy/modularca-update.service" "$WORK/root/etc/modularca-update.service"
    ) 2>&1
)
check "install: a helper unit that differs is replaced with the packaged one" '[ "$(cat "$WORK/root/etc/modularca-update.service")" = packaged ] && printf "%s" "$OUT" | grep -q "replacing systemd unit"'

# ── install.sh: the updates directory in a unit kept from an earlier install ───────────────────
OUT=$(
    (
        . "$INSTALL_SH"
        set +e
        PATH="$WORK/bin:$PATH"
        UNIT="$WORK/root/etc/modularca.service"
        APP_DIR=/opt/modularca
        printf '%s\n' '[Service]' 'ReadWritePaths=/opt/modularca/config /opt/modularca/logs' > "$UNIT"
        ensure_updates_writable
        cat "$UNIT.d/10-modularca-updates.conf"
        printf '%s\n' '[Service]' 'ReadWritePaths=/opt/modularca/config -/opt/modularca/updates -/opt/modularca/signer/journal' > "$UNIT"
        ensure_updates_writable
        [ -e "$UNIT.d/10-modularca-updates.conf" ] && echo STILL-THERE
    ) 2>&1
)
check "install: a unit that does not list the updates directory gets a drop-in for it" 'printf "%s\n" "$OUT" | grep -qx "ReadWritePaths=-/opt/modularca/updates" && printf "%s\n" "$OUT" | grep -qx "\[Service\]"'
check "install: the drop-in goes once the unit lists the directory" '! printf "%s" "$OUT" | grep -q STILL-THERE'

# ── install.sh: units unedited from an earlier build, and the signer's journal ─────────────────
# The packaged units of 0.4.4 and 0.4.5 are fixtures, byte for byte from their tags. 0.4.4's lets
# the service write no journal; 0.4.5's lets it write the journal but not updates/.
FIX="$HERE/fixtures"
E="$WORK/root/etc"
NODE_DROPIN="$E/modularca.service.d/10-modularca-journal.conf"
SIGNER_DROPIN="$E/modularca-signer.service.d/10-modularca-journal.conf"
UPDATES_DROPIN="$E/modularca.service.d/10-modularca-updates.conf"
units_reset() {
    rm -rf "$E" "$WORK/src"
    mkdir -p "$E" "$WORK/src/deploy"
    cp "$HERE/../../deploy/modularca.service" "$HERE/../../deploy/modularca-signer.service" "$WORK/src/deploy/"
}
# run_units SPLIT: the systemd steps of install.sh's main path, in its order, against units in the
# fake /etc; SPLIT=1 makes it a split install.
run_units() {
    (
        . "$INSTALL_SH"
        set +e
        PATH="$WORK/bin:$PATH"
        APP_DIR=/opt/modularca
        UNIT="$E/modularca.service"
        SIGNER_UNIT="$E/modularca-signer.service"
        split=$1
        is_split_install() { [[ $split == 1 ]]; }
        install_unit "$WORK/src/deploy/modularca.service" "$UNIT"
        install_unit "$WORK/src/deploy/modularca-signer.service" "$SIGNER_UNIT"
        ensure_updates_writable
        ensure_journal_writable || true
        ensure_restart_prevented "$UNIT" "$NODE_PREVENT" || true
        ensure_restart_prevented "$SIGNER_UNIT" "$SIGNER_PREVENT" || true
        warn_journal_blocked || true
        warn_unit_gaps || true
        echo "RETURNED"
    ) 2>&1
}
# edited FILE: a copy of FILE an operator changed.
edited() { sed 's/^LimitNOFILE=.*/LimitNOFILE=4096/' "$1"; }
packaged_node() { cmp -s "$E/modularca.service" "$WORK/src/deploy/modularca.service"; }
packaged_signer() { cmp -s "$E/modularca-signer.service" "$WORK/src/deploy/modularca-signer.service"; }
node_lists_journal() { grep "^ReadWritePaths=" "$E/modularca.service" | tr " " "\n" | grep -qx -- "-/opt/modularca/signer/journal"; }

units_reset
cp "$FIX/modularca-0.4.4.service" "$E/modularca.service"
mkdir -p "$E/modularca.service.d"
printf '%s\n' '[Service]' 'ReadWritePaths=-/opt/modularca/updates' > "$UPDATES_DROPIN"
OUT=$(run_units 0)
check "0.4.4's unit: replaced with the packaged one, and said so" 'printf "%s" "$OUT" | grep -q RETURNED && packaged_node && printf "%s" "$OUT" | grep -qF "$E/modularca.service is the unit ModularCA 0.4.4 shipped, unedited; replacing it with the packaged one"'
check "0.4.4's unit: the unit in place now lets the service write the journal itself" 'node_lists_journal && [ ! -e "$NODE_DROPIN" ]'
check "0.4.4's unit: the updates drop-in an earlier install added is gone, and nothing is warned" '[ ! -e "$UPDATES_DROPIN" ] && [ ! -e "$E/modularca.service.d" ] && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
cp "$FIX/modularca-0.4.5.service" "$E/modularca.service"
OUT=$(run_units 0)
check "0.4.5's unit: replaced with the packaged one, and said so" 'packaged_node && printf "%s" "$OUT" | grep -qF "is the unit ModularCA 0.4.5 to 0.4.7-dev.1.3 shipped, unedited" && [ ! -e "$E/modularca.service.d" ] && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
cp "$FIX/modularca-0.4.7-dev.1.4.service" "$E/modularca.service"
OUT=$(run_units 0)
check "0.4.7-dev's unit: replaced with the packaged one, and said so" 'packaged_node && printf "%s" "$OUT" | grep -qF "is the unit ModularCA 0.4.7-dev.1.4 to 0.4.7-dev.1.16 shipped, unedited" && [ ! -e "$E/modularca.service.d" ] && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
cp "$FIX/modularca-0.4.7-dev.1.4.service" "$E/modularca.service"
cp "$FIX/modularca-signer-0.4.5.service" "$E/modularca-signer.service"
OUT=$(run_units 1)
check "split: the signer's unit unedited from 0.4.5 is replaced" 'packaged_signer && printf "%s" "$OUT" | grep -qF "$E/modularca-signer.service is the unit ModularCA 0.4.5 to 0.4.7-dev.1.16 shipped, unedited" && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
edited "$FIX/modularca-0.4.4.service" > "$E/modularca.service"
cp "$E/modularca.service" "$WORK/edited"
OUT=$(run_units 0)
check "an edited unit without the journal: kept" 'cmp -s "$E/modularca.service" "$WORK/edited" && printf "%s" "$OUT" | grep -q "leaving yours in place at $E/modularca.service"'
check "an edited unit without the journal: a drop-in for the journal, root's, 0644" '[ "$(cat "$NODE_DROPIN")" = "$(printf "%s\n" "# Installed by install.sh: the signer keeps its issuance journal here." "[Service]" "ReadWritePaths=-/opt/modularca/signer/journal")" ] && is "$NODE_DROPIN" "root root 0644" && printf "%s" "$OUT" | grep -qF "does not let the service write /opt/modularca/signer/journal; adding $NODE_DROPIN"'
check "an edited unit without the journal: a drop-in for updates too, and nothing is warned" '[ -e "$UPDATES_DROPIN" ] && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
edited "$HERE/../../deploy/modularca.service" > "$E/modularca.service"
cp "$E/modularca.service" "$WORK/edited"
mkdir -p "$E/modularca.service.d"
printf '%s\n' '[Service]' 'ReadWritePaths=-/opt/modularca/signer/journal' > "$NODE_DROPIN"
OUT=$(run_units 0)
check "an edited unit with the journal: kept, and the old drop-in removed" 'cmp -s "$E/modularca.service" "$WORK/edited" && [ ! -e "$NODE_DROPIN" ] && [ ! -e "$E/modularca.service.d" ] && ! printf "%s" "$OUT" | grep -q -e WARNING -e adding'

# A split install: the journal is the signer's, so the node's unit gets no drop-in for it.
units_reset
edited "$FIX/modularca-0.4.4.service" > "$E/modularca.service"
cp "$FIX/modularca-signer-0.4.4.service" "$E/modularca-signer.service"
mkdir -p "$E/modularca.service.d"
printf '%s\n' '[Service]' 'ReadWritePaths=-/opt/modularca/signer/journal' > "$NODE_DROPIN"
OUT=$(run_units 1)
check "split: the signer's unit unedited from 0.4.4 is replaced" 'packaged_signer && printf "%s" "$OUT" | grep -qF "$E/modularca-signer.service is the unit ModularCA 0.4.4 shipped, unedited"'
check "split: the node's unit gets no journal drop-in, and an old one is removed" '[ ! -e "$NODE_DROPIN" ] && [ -e "$UPDATES_DROPIN" ]'
check "split: the signer's packaged unit writes its own directory, so it needs no drop-in, and nothing is warned" '[ ! -e "$SIGNER_DROPIN" ] && ! printf "%s" "$OUT" | grep -q WARNING'

units_reset
cp "$FIX/modularca-0.4.4.service" "$E/modularca.service"
sed -e 's|^ReadWritePaths=.*|ReadWritePaths=/opt/modularca/keystores|' \
    -e 's|--signer-dir /opt/modularca/signer|--signer-dir /srv/modularca-signer/|' \
    "$FIX/modularca-signer-0.4.4.service" > "$E/modularca-signer.service"
OUT=$(run_units 1)
check "split: an edited signer's unit that cannot write its directory gets a drop-in for the journal there" '[ "$(sed -n "s/^ReadWritePaths=//p" "$SIGNER_DROPIN")" = "-/srv/modularca-signer/journal" ] && printf "%s" "$OUT" | grep -q "leaving yours in place at $E/modularca-signer.service"'
check "split: the node's unit, replaced, gets no drop-in, and nothing is warned" 'packaged_node && [ ! -e "$NODE_DROPIN" ] && ! printf "%s" "$OUT" | grep -q WARNING'

# A drop-in that cannot be written: the closing warning says so, with the fix.
units_reset
edited "$FIX/modularca-0.4.4.service" > "$E/modularca.service"
: > "$E/modularca.service.d"
OUT=$(run_units 0)
check "a journal drop-in that cannot be written is warned about at the end, with the fix" 'printf "%s" "$OUT" | grep -q RETURNED && printf "%s" "$OUT" | grep -q "WARNING:.* modularca.service cannot write the signer" && printf "%s" "$OUT" | grep -qF "modularca.service cannot write the signer'"'"'s journal at /opt/modularca/signer/journal, so this instance issues no certificates until it can." && printf "%s" "$OUT" | grep -qF "fix: systemctl edit modularca, add [Service] and ReadWritePaths=-/opt/modularca/signer/journal, then systemctl restart modularca"'

# ── install.sh: older settings in a unit it keeps ──────────────────────────────────────────────
# Fixtures, byte for byte: the node's units of 0.1.0-rc4 (Restart=on-failure, the start limit
# under [Service]), 0.3.0 (no RestartPreventExitStatus=, no UMask=) and 0.4.2
# (RestartPreventExitStatus=3, no UMask=); the signer's units of 0.3.0 (no --signer-dir, ordered
# Before= the node, no RestartPreventExitStatus=, no UMask=) and 0.4.2 (no UMask=).
NODE_RESTART="$E/modularca.service.d/10-modularca-restart.conf"
SIGNER_RESTART="$E/modularca-signer.service.d/10-modularca-restart.conf"
restart_dropin() { printf '%s\n' '# Installed by install.sh: a start that only an operator can fix is not restarted.' '[Service]' "RestartPreventExitStatus=$1"; }
# plain: $OUT without its color codes. has TEXT: a line holds TEXT. warned TEXT: a warning starts
# with TEXT. warnings: how many warning lines there are, fix lines included.
plain() { printf '%s\n' "$OUT" | sed 's/\x1b\[[0-9;]*m//g'; }
has() { plain | grep -qF -- "$1"; }
warned() { plain | grep -qF -- "WARNING: $1"; }
warnings() { plain | grep -c '^WARNING:'; }
UMASK_WARNING="WARNING: modularca.service sets no UMask=, so the files it creates (keys, configuration, backups, logs) can be readable by other accounts."
UMASK_FIX="WARNING:   fix: systemctl edit modularca, add [Service] and UMask=0077, then systemctl restart modularca"

units_reset
edited "$FIX/modularca-0.4.2.service" > "$E/modularca.service"
cp "$E/modularca.service" "$WORK/edited"
OUT=$(run_units 0)
check "0.4.2's unit, edited: kept, and a drop-in adds the exit statuses not to restart on, root's, 0644" 'cmp -s "$E/modularca.service" "$WORK/edited" && [ "$(cat "$NODE_RESTART")" = "$(restart_dropin "3 4")" ] && is "$NODE_RESTART" "root root 0644" && has "the unit in place ($E/modularca.service) does not list 4 in RestartPreventExitStatus=, so it restarts a start only an operator can fix; adding $NODE_RESTART"'
check "0.4.2's unit, edited: the missing UMask=0077 is warned about at the end, with the fix" 'has "$UMASK_WARNING" && has "$UMASK_FIX"'
check "0.4.2's unit, edited: nothing else is warned" '[ "$(warnings)" -eq 2 ]'

units_reset
edited "$FIX/modularca-0.3.0.service" > "$E/modularca.service"
OUT=$(run_units 0)
check "0.3.0's unit, edited: the drop-in adds both statuses" '[ "$(cat "$NODE_RESTART")" = "$(restart_dropin "3 4")" ] && has "does not list 3 4 in RestartPreventExitStatus=, so it restarts a start only an operator can fix; adding"'
check "0.3.0's unit, edited: ReadWritePaths=/opt/modularca covers updates/ and the journal, so no drop-in for them" '[ ! -e "$UPDATES_DROPIN" ] && [ ! -e "$NODE_DROPIN" ]'
check "0.3.0's unit, edited: only UMask= is warned about" 'has "$UMASK_WARNING" && [ "$(warnings)" -eq 2 ]'

units_reset
edited "$FIX/modularca-0.1.0-rc4.service" > "$E/modularca.service"
OUT=$(run_units 0)
check "0.1.0-rc4's unit, edited: Restart=on-failure is warned about, with the fix" 'has "WARNING: modularca.service has Restart=on-failure, not always, so it stays stopped after the setup wizard or the console'"'"'s Restart stops it cleanly." && has "WARNING:   fix: systemctl edit modularca, add [Service] and Restart=always"'
check "0.1.0-rc4's unit, edited: a start limit under [Service] does not count, and is warned about" 'has "WARNING: modularca.service has no start limit under [Unit] (systemd ignores one under [Service]), so a start that fails on its configuration is retried every few seconds without end." && has "WARNING:   fix: systemctl edit modularca, add [Unit], StartLimitIntervalSec=300 and StartLimitBurst=5"'
check "0.1.0-rc4's unit, edited: the statuses get the drop-in, and UMask= is warned about" '[ -e "$NODE_RESTART" ] && has "$UMASK_WARNING" && [ "$(warnings)" -eq 6 ]'

# An operator's own values are kept: a drop-in that clears the list, and a UMask of their choosing.
units_reset
edited "$HERE/../../deploy/modularca.service" | grep -v '^UMask=' > "$E/modularca.service"
mkdir -p "$E/modularca.service.d"
restart_dropin "3 4" > "$NODE_RESTART"
printf '%s\n' '[Service]' 'RestartPreventExitStatus=' 'UMask=0027' > "$E/modularca.service.d/20-mine.conf"
OUT=$(run_units 0)
check "a list an operator cleared: no drop-in, and an earlier one is removed" '[ ! -e "$NODE_RESTART" ] && ! has "only an operator can fix; adding"'
check "a list an operator cleared: warned about, naming the file that clears it" 'has "WARNING: modularca.service does not list 3 4 in RestartPreventExitStatus=, so a start refused for a reason only an operator can fix is restarted until the start limit stops it; with an HSM, each restart tries its PIN again." && has "WARNING:   an empty RestartPreventExitStatus= in $E/modularca.service.d/20-mine.conf clears the list; fix: remove that line, then systemctl daemon-reload"'
check "a UMask= in an operator's drop-in is theirs: not warned about" '! has "sets no UMask=" && [ "$(warnings)" -eq 2 ]'

# A drop-in an earlier install added goes once the unit lists the statuses itself.
units_reset
edited "$HERE/../../deploy/modularca.service" > "$E/modularca.service"
mkdir -p "$E/modularca.service.d"
restart_dropin "3 4" > "$NODE_RESTART"
OUT=$(run_units 0)
check "an edited unit that lists the statuses: an earlier drop-in is removed, and nothing is warned" '[ ! -e "$NODE_RESTART" ] && [ ! -e "$E/modularca.service.d" ] && ! has WARNING'

# A drop-in that cannot be written: the closing warning gives the fix.
units_reset
edited "$FIX/modularca-0.4.2.service" > "$E/modularca.service"
: > "$E/modularca.service.d"
OUT=$(run_units 0)
check "a restart drop-in that cannot be written is warned about at the end, with the fix" 'has RETURNED && has "WARNING: modularca.service does not list 4 in RestartPreventExitStatus=" && has "WARNING:   fix: systemctl edit modularca, add [Service] and RestartPreventExitStatus=3 4"'

# The signer's unit: its statuses get the drop-in on any host; what only its ExecStart= and
# ordering carry, and its UMask=, are warned about where it runs, on a split install.
units_reset
cp "$FIX/modularca-0.4.4.service" "$E/modularca.service"
edited "$FIX/modularca-signer-0.3.0.service" > "$E/modularca-signer.service"
OUT=$(run_units 1)
check "split, 0.3.0's signer unit, edited: a drop-in adds status 3, and the journal gets its drop-in" '[ "$(cat "$SIGNER_RESTART")" = "$(restart_dropin 3)" ] && [ "$(sed -n "s/^ReadWritePaths=//p" "$SIGNER_DROPIN")" = "-/opt/modularca/signer/journal" ]'
check "split, 0.3.0's signer unit, edited: --signer-dir is warned about, with where to read" 'has "WARNING: modularca-signer.service runs without --signer-dir, so the signer reads its settings and keystore.yaml from config/, which the node'"'"'s account can change." && has "WARNING:   fix: README-DEPLOY.md, \"Moving an existing split install onto the signer'"'"'s directory\""'
check "split, 0.3.0's signer unit, edited: Before=modularca.service is warned about, with the fix" 'has "WARNING: modularca-signer.service is ordered before modularca.service, so on an upgrade the node'"'"'s start waits for a signer that waits for the node'"'"'s migrations." && has "WARNING:   fix: systemctl edit --full modularca-signer, replace Before=modularca.service with After=modularca.service"'
check "split, 0.3.0's signer unit, edited: its UMask= too, and nothing about the node's replaced unit" 'has "WARNING: modularca-signer.service sets no UMask=" && has "WARNING:   fix: systemctl edit modularca-signer, add [Service] and UMask=0077, then systemctl restart modularca-signer" && ! warned "modularca.service " && [ "$(warnings)" -eq 6 ]'

units_reset
cp "$FIX/modularca-0.4.4.service" "$E/modularca.service"
edited "$FIX/modularca-signer-0.3.0.service" > "$E/modularca-signer.service"
OUT=$(run_units 0)
check "single process, 0.3.0's signer unit, edited: the drop-in still adds status 3, and nothing is warned about a unit that does not run" '[ "$(cat "$SIGNER_RESTART")" = "$(restart_dropin 3)" ] && ! has WARNING'

units_reset
cp "$FIX/modularca-0.4.4.service" "$E/modularca.service"
edited "$FIX/modularca-signer-0.4.2.service" > "$E/modularca-signer.service"
OUT=$(run_units 1)
check "split, 0.4.2's signer unit, edited: only UMask= is warned about, and no restart drop-in" '[ ! -e "$SIGNER_RESTART" ] && has "WARNING: modularca-signer.service sets no UMask=" && [ "$(warnings)" -eq 2 ]'

# The packaged units have nothing to warn about, and list what the installer adds.
gaps() { ( . "$INSTALL_SH"; is_split_install() { true; }; UNIT=$1; SIGNER_UNIT=$2; unit_gaps "$UNIT" "$NODE_PREVENT"; unit_gaps "$SIGNER_UNIT" "$SIGNER_PREVENT"; signer_gaps ); }
check "the packaged units lack nothing the installer warns about" '[ -z "$(gaps "$UNIT_FILE" "$HERE/../../deploy/modularca-signer.service")" ]'
prevent() { ( . "$INSTALL_SH"; section_list "[Service]" RestartPreventExitStatus "$1" | tr "\n" " " | sed "s/ $//" ); }
check "NODE_PREVENT and SIGNER_PREVENT are the packaged units' RestartPreventExitStatus=" '[ "$(prevent "$UNIT_FILE")" = "$( . "$INSTALL_SH"; echo "$NODE_PREVENT")" ] && [ "$(prevent "$HERE/../../deploy/modularca-signer.service")" = "$( . "$INSTALL_SH"; echo "$SIGNER_PREVENT")" ]'
check "the restart drop-ins are written before systemd reloads" '[ "$(grep -n "^ensure_restart_prevented \"\$SIGNER_UNIT\"" "$INSTALL_SH" | cut -d: -f1)" -lt "$(grep -n "^systemctl daemon-reload$" "$INSTALL_SH" | cut -d: -f1)" ]'
check "the closing warnings come after the next steps" '[ "$(grep -n "^warn_unit_gaps || true$" "$INSTALL_SH" | cut -d: -f1)" -gt "$(grep -n "^NEXT_STEPS$" "$INSTALL_SH" | cut -d: -f1)" ]'

# What counts as listing a path.
lists() { ( . "$INSTALL_SH"; unit_lists_path "$@" ); }
printf '%s\n' '[Service]' 'ReadWritePaths=/opt/modularca' > "$WORK/u1"
printf '%s\n' '[Service]' 'ReadWritePaths=/opt/modularca/config -/opt/modularca/signer/' > "$WORK/u2"
printf '%s\n' '[Service]' 'ReadWritePaths=' 'ReadWritePaths=/opt/modularca/logs' > "$WORK/u3"
check "a directory above the path lists it" 'lists /opt/modularca/signer/journal "$WORK/u1" && lists /opt/modularca/signer/journal "$WORK/u2"'
check "a sibling with the same prefix does not" '! lists /opt/modularca/configs "$WORK/u2" && ! lists /opt/modularca/signerx/journal "$WORK/u2"'
check "an empty ReadWritePaths= in a later file clears the list" '! lists /opt/modularca/signer/journal "$WORK/u2" "$WORK/u3" && lists /opt/modularca/logs "$WORK/u2" "$WORK/u3"'
printf '%s\n' '[Service]' 'ProtectSystem=full' 'ReadWritePaths=/opt/modularca/config' > "$WORK/u4"
check "no warning where ProtectSystem is not strict" '[ -z "$( . "$INSTALL_SH"; UNIT="$WORK/u4"; is_split_install() { false; }; journal_blocked)" ]'

# ── install.sh: every packaged unit is one it knows as shipped ─────────────────────────────────
known() { ( . "$INSTALL_SH"; shipped_in "$1" ); }
for u in modularca.service modularca-signer.service; do
    check "deploy/$u is listed in KNOWN_UNITS (add its digest when it changes: $(sha256sum < "$HERE/../../deploy/$u" | cut -d" " -f1) $u <version>)" 'known "$HERE/../../deploy/'"$u"'" >/dev/null'
done
KNOWN=$( . "$INSTALL_SH"; printf '%s\n' "${KNOWN_UNITS[@]}")
check "every KNOWN_UNITS line is a digest, a unit and a release" '! printf "%s\n" "$KNOWN" | grep -vE "^[0-9a-f]{64} modularca(-signer)?\.service [^ ].*$"'
check "no digest is listed twice" '[ -z "$(printf "%s\n" "$KNOWN" | cut -d" " -f1 | sort | uniq -d)" ]'
# known_as FILE NAME: the release KNOWN_UNITS names for FILE installed as the unit NAME.
known_as() { rm -rf "$WORK/k"; mkdir -p "$WORK/k"; cp "$1" "$WORK/k/$2"; known "$WORK/k/$2"; }
check "the fixtures are the units 0.4.4, 0.4.5 and 0.4.7-dev shipped" '[ "$(known_as "$FIX/modularca-0.4.4.service" modularca.service)" = 0.4.4 ] && [ "$(known_as "$FIX/modularca-0.4.5.service" modularca.service)" = "0.4.5 to 0.4.7-dev.1.3" ] && [ "$(known_as "$FIX/modularca-0.4.7-dev.1.4.service" modularca.service)" = "0.4.7-dev.1.4 to 0.4.7-dev.1.16" ] && [ "$(known_as "$FIX/modularca-signer-0.4.4.service" modularca-signer.service)" = 0.4.4 ] && [ "$(known_as "$FIX/modularca-signer-0.4.5.service" modularca-signer.service)" = "0.4.5 to 0.4.7-dev.1.16" ]'
check "a unit is known only under its own name" '[ -z "$(known_as "$FIX/modularca-0.4.4.service" modularca-signer.service)" ]'
check "the journal drop-in is written before systemd reloads" '[ "$(grep -n "^ensure_journal_writable || true$" "$INSTALL_SH" | cut -d: -f1)" -lt "$(grep -n "^systemctl daemon-reload$" "$INSTALL_SH" | cut -d: -f1)" ]'

# ── One list ───────────────────────────────────────────────────────────────────────────────────
INSTALL_LIST=$(sed -n 's/^RUNTIME_DIRS=(\(.*\))$/\1/p' "$INSTALL_SH")
POSTINST_LIST=$(sed -n 's/^RUNTIME_DIRS="\(.*\)"$/\1/p' "$POSTINST")
# A leading "-" only lets the unit start without the directory. signer/journal is the journal's
# home, made by prepare_journal_home rather than from the list.
UNIT_LIST=$(sed -n 's/^ReadWritePaths=//p' "$UNIT_FILE" | tr ' ' '\n' | sed 's|^-||; s|^/opt/modularca/||' | grep -vx 'signer/journal' | tr '\n' ' ' | sed 's/ $//')
check "install.sh, postinst and the unit's ReadWritePaths name the same runtime directories" '[ -n "$INSTALL_LIST" ] && [ "$INSTALL_LIST" = "$POSTINST_LIST" ] && [ "$INSTALL_LIST" = "$UNIT_LIST" ]'
SIGNER_UNIT_FILE="$HERE/../../deploy/modularca-signer.service"
check "the node's unit cannot write the signer's directory, only the journal's home in it" '[ "$(grep "^ReadWritePaths=" "$UNIT_FILE" | tr " " "\n" | grep signer)" = "-/opt/modularca/signer/journal" ]'
check "the signer's unit runs with --signer-dir /opt/modularca/signer and may write only there and keystores/" 'grep -qx "ExecStart=/opt/modularca/ModularCA.API --role signer --signer-dir /opt/modularca/signer" "$SIGNER_UNIT_FILE" && grep -qx "ReadWritePaths=/opt/modularca/keystores -/opt/modularca/signer" "$SIGNER_UNIT_FILE"'
check "neither script names the signer's directory in a chown, chmod or install" '! grep -E "^[[:space:]]*(chown|chmod|install)\b.*SIGNER_DIR" "$INSTALL_SH" "$POSTINST" >/dev/null'
check "neither script hands the whole tree to the service account" '! grep -qE "chown -R \"?\\\$SERVICE_USER" "$INSTALL_SH" "$POSTINST"'
check "install.sh sets ownership after copying the payload" '[ "$(grep -n "^install_payload$" "$INSTALL_SH" | cut -d: -f1)" -lt "$(grep -n "^set_ownership$" "$INSTALL_SH" | cut -d: -f1)" ]'
check "postinst runs its ownership step on configure" 'sed -n "/^configure)/,/^    ;;/p" "$POSTINST" | grep -qx "    set_ownership"'

printf '%d passed, %d failed\n' "$PASSES" "$FAILS"
[ "$FAILS" -eq 0 ]
