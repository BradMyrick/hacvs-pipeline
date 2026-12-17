#!/usr/bin/env bash
# The build-time proof for every compiler the pin lists. It runs in `make build`, with no
# network, on the copy of docker/pins.env the image definition mounts.
#
#   usage: prove-all.sh PINS_ENV [PROVE_SCRIPT]
#
# PROVE_SCRIPT names the proof of one compiler: prove.sh for the tools image, and
# prove-kontrol.sh for the Kontrol image.
#
# Every compiler SOLC_VERSIONS lists is checked, in the pin's order. A compiler a tool cannot
# follow stops the build. A name that is not a release stops it before any is checked: the
# list at binaries.soliditylang.org holds pre-releases beside releases of the same version.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PROVE="${2:-prove.sh}"
versions="$(sed -n 's/^SOLC_VERSIONS=//p' "$1" | tr -d '"')"
[ -n "$versions" ] || { echo "!! SOLC_VERSIONS lists no compiler in $1"; exit 1; }
for v in $versions; do
  printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' \
    || { echo "!! SOLC_VERSIONS names '$v' in $1: a compiler is named by three numbers"; exit 1; }
done
failed=()
for v in $versions; do
  bash "$HERE/$PROVE" "$v" || failed+=("$v")
done
if [ ${#failed[@]} -ne 0 ]; then
  echo "!! a tool could not follow solc ${failed[*]}: the image is not built"
  exit 1
fi
echo "== every tool did its work with each of: $versions"
