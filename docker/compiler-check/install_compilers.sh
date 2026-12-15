#!/usr/bin/env bash
# Installs every compiler docker/pins.env lists, for docker/hacvsp-tools.Dockerfile.
#
#   usage: install_compilers.sh PINS_ENV [ROOT]
#
# For each compiler SOLC_VERSIONS lists, in order: downloads the release's own build from
# binaries.soliditylang.org, stops unless the binary's sha256 is the pin's, stops unless the
# binary names the version and build it is listed by, and installs it where forge
# (ROOT/root/.svm/<v>/) and Mythril (ROOT/root/.solcx/) look for a compiler, so that neither
# downloads one. The default, SOLC_VERSION, also goes to ROOT/usr/local/bin/solc.
#
# The whole table is read before anything is downloaded, and no path skips a check. The list
# at binaries.soliditylang.org holds pre-releases beside releases of the same version string
# (on 2026-12-15 its first entry named 0.9.0 is 0.9.0-pre.1), which is why a binary is made
# to name its version and build before it is installed.
set -euo pipefail
pins="$1"
root="${2:-}"
mirrors="https://binaries.soliditylang.org/linux-amd64"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

value() { sed -n "s/^$1=//p" "$pins" | tr -d '"'; }

default="$(value SOLC_VERSION)"
[ -n "$default" ] || { echo "!! $pins names no default compiler in SOLC_VERSION"; exit 1; }

table=()
lists_default=0
for v in $(value SOLC_VERSIONS); do
  key="SOLC_$(echo "$v" | tr . _)"
  commit="$(value "${key}_COMMIT")"
  sha="$(value "${key}_SHA256")"
  [ -n "$commit" ] || { echo "!! $pins lists solc $v and has no line ${key}_COMMIT for it"; exit 1; }
  [ -n "$sha" ] || { echo "!! $pins lists solc $v and has no line ${key}_SHA256 for it"; exit 1; }
  table+=("$v $commit $sha")
  [ "$v" != "$default" ] || lists_default=1
done
[ "${#table[@]}" -ne 0 ] || { echo "!! $pins lists no compiler in SOLC_VERSIONS"; exit 1; }
[ "$lists_default" = 1 ] || { echo "!! SOLC_VERSION is $default, and SOLC_VERSIONS does not list it"; exit 1; }

mkdir -p "$root/root/.solcx" "$root/usr/local/bin"
for entry in "${table[@]}"; do
  read -r v commit sha <<< "$entry"
  binary="$work/solc-$v"
  curl -fsSL "$mirrors/solc-linux-amd64-v${v}+${commit}" -o "$binary"
  echo "$sha  $binary" | sha256sum -c -
  chmod +x "$binary"
  "$binary" --version | grep -F "Version: ${v}+${commit}" \
    || { echo "!! solc $v: the binary named by $pins does not print Version: ${v}+${commit}"; exit 1; }
  mkdir -p "$root/root/.svm/$v"
  cp "$binary" "$root/root/.svm/$v/solc-$v"
  cp "$binary" "$root/root/.solcx/solc-v$v"
  if [ "$v" = "$default" ]; then cp "$binary" "$root/usr/local/bin/solc"; fi
done
"$root/usr/local/bin/solc" --version
