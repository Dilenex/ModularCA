#!/usr/bin/env bash
#
# Publishes the release artifacts of dist/ as a release on a Forgejo (or Gitea) host, tagging the
# built commit with the version. The release is made as a draft, the files are attached, and only
# then is it published, which is when the host creates the tag: a failed upload leaves no tag.
#
#   scripts/forgejo-release.sh [--dry-run]
#
# Environment (the workflow sets these):
#   FORGEJO_SERVER_URL   https://forgejo.example
#   FORGEJO_REPOSITORY   owner/name
#   FORGEJO_SHA          the built commit
#   FORGEJO_TOKEN        a token that may write releases (not needed with --dry-run)
#
# The version is VERSION's, and it is the tag. A version with a hyphen is a pre-release. The notes
# are this version's section of CHANGELOG.md. Refuses when the artifacts are not all there and
# signed, when a release of this version exists, or when the tag exists on another commit.

set -euo pipefail

dry=0
[ "${1:-}" = "--dry-run" ] && dry=1

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist="${DIST_DIR:-$root/dist}"
version="$(tr -d ' \r\n' < "$root/VERSION")"

fail() { echo "forgejo-release: $*" >&2; exit 1; }

case "$version" in
  ''|*[!0-9A-Za-z.+-]*) fail "VERSION is not a version: '$version'" ;;
esac

files=(
  "$dist/modularca-$version-linux-x64.tar.gz"
  "$dist/modularca-$version-win-x64.zip"
  "$dist/SHA256SUMS"
  "$dist/SHA256SUMS.sig"
)
for f in "${files[@]}"; do
  [ -s "$f" ] || fail "missing $(basename "$f"); a release is published only whole and signed"
done
(cd "$dist" && sha256sum -c --quiet SHA256SUMS) || fail "SHA256SUMS does not match the artifacts"

# This version's section: "### <version>" for a build under Unreleased, "## [<version>]" for a release.
notes_of() {
  awk -v v="$1" '
    function starts(s, p) { return index(s, p) == 1 }
    !grab && (starts($0, "### " v " ") || $0 == "### " v || starts($0, "## [" v "]")) { grab = 1; next }
    grab && (starts($0, "### ") || starts($0, "## ")) { exit }
    grab { print }
  ' "$root/CHANGELOG.md" | sed -e '/./,$!d'
}
notes="$(notes_of "$version")"
[ -n "$notes" ] || notes="See CHANGELOG.md."

prerelease=false
case "$version" in *-*) prerelease=true ;; esac

if [ "$dry" = 1 ]; then
  echo "tag and name: $version"
  echo "pre-release:  $prerelease"
  echo "files:"
  for f in "${files[@]}"; do echo "  $(basename "$f")"; done
  echo "notes:"
  printf '%s\n' "$notes"
  exit 0
fi

: "${FORGEJO_SERVER_URL:?}" "${FORGEJO_REPOSITORY:?}" "${FORGEJO_SHA:?}" "${FORGEJO_TOKEN:?}"
api="${FORGEJO_SERVER_URL%/}/api/v1/repos/$FORGEJO_REPOSITORY"

curl_bin=curl
[ -x /opt/pq/bin/curl ] && curl_bin=/opt/pq/bin/curl

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077
printf 'header = "Authorization: token %s"\n' "$FORGEJO_TOKEN" > "$work/auth"

# call METHOD URL [curl args...]: the body goes to $work/body, the status code to stdout.
call() {
  local method="$1" url="$2"; shift 2
  "$curl_bin" -sS -K "$work/auth" -X "$method" -o "$work/body" -w '%{http_code}' \
    -H 'Accept: application/json' "$@" "$url"
}

json_field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$work/body" "$1"; }

code="$(call GET "$api/releases/tags/$version")"
[ "$code" = 404 ] || { [ "$code" = 200 ] && fail "a release of $version exists already"; fail "looking for the release answered $code"; }

code="$(call GET "$api/tags/$version")"
case "$code" in
  404) ;;
  200)
    at="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("commit", {}).get("sha", ""))' "$work/body")"
    [ "$at" = "$FORGEJO_SHA" ] || fail "the tag $version exists on $at, not on the built commit $FORGEJO_SHA"
    ;;
  *) fail "looking for the tag answered $code" ;;
esac

python3 - "$version" "$FORGEJO_SHA" "$prerelease" > "$work/request" <<'PY' 3<<<"$notes"
import json, os, sys
version, sha, prerelease = sys.argv[1:4]
notes = os.fdopen(3).read()
json.dump({"tag_name": version, "target_commitish": sha, "name": version, "body": notes,
           "draft": True, "prerelease": prerelease == "true"}, sys.stdout)
PY

code="$(call POST "$api/releases" -H 'Content-Type: application/json' --data-binary "@$work/request")"
[ "$code" = 201 ] || { cat "$work/body" >&2; echo >&2; fail "creating the release answered $code"; }
id="$(json_field id)"
[ -n "$id" ] || fail "the host returned no release id"

discard() { call DELETE "$api/releases/$id" > /dev/null || true; }

for f in "${files[@]}"; do
  name="$(basename "$f")"
  code="$(call POST "$api/releases/$id/assets?name=$name" -F "attachment=@$f;type=application/octet-stream")"
  if [ "$code" != 201 ]; then
    cat "$work/body" >&2; echo >&2
    discard
    fail "attaching $name answered $code; the draft was removed and nothing was tagged"
  fi
  echo "attached $name"
done

code="$(call PATCH "$api/releases/$id" -H 'Content-Type: application/json' --data-binary '{"draft": false}')"
if [ "$code" != 200 ]; then
  cat "$work/body" >&2; echo >&2
  discard
  fail "publishing the release answered $code; the draft was removed"
fi
echo "published $version: $(json_field html_url | sed -E 's#^https?://[^/]+##')"
