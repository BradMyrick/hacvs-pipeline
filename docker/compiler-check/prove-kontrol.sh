#!/usr/bin/env bash
# The build-time proof of one compiler against the tools of the Kontrol image: its forge,
# kontrol build and kontrol prove. It runs in `make build`, with no network, as the account
# the stage runs as, after the image has installed the compiler where its forge looks
# (/home/user/.svm/<v>/).
#
#   usage: prove-kontrol.sh VERSION [FORGE_STD_SRC]
#
# Every tool must do its work, not only exit 0. check_outputs.py says what each log must
# show, reading the last two through the pipeline's own reader. forge-std comes from
# FORGE_STD_SRC, the clone the image definition keeps in the builder's cache.
set -u
v="$1"
FORGE_STD_SRC="${2:-/forge-std}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export HACVSP_LIB="${HACVSP_LIB:-$HERE/hacvsp-lib}"   # the pipeline's lib/, mounted in for this step
WORK="$(mktemp -d)"
fail=0
ok()    { printf '  ok    %s\n' "$1"; }
bad()   { printf '  FAIL  %s: %s\n' "$1" "$2"; fail=1; }
need()  { local what="$1" cond="$2"; if [ "$cond" = 0 ]; then ok "$what"; else bad "$what" "$3"; fi; }
judge() { python3 -B "$HERE/check_outputs.py" "$@"; }
export PYTHONDONTWRITEBYTECODE=1
# Kontrol's profile fetch fails with no network and prints a traceback. Stage 12 turns it
# off, and so does this proof.
export KPROFILE_TELEMETRY_DISABLED=true
cp -r "$HERE/." "$WORK/"; cd "$WORK"
# The working tree alone: the clone's .git is not the stage's account's to read.
mkdir -p lib/forge-std; (cd "$FORGE_STD_SRC" && tar --exclude=.git -cf - .) | tar -xf - -C lib/forge-std
# The scaffold's own build settings (templates/workstation/foundry.toml), with this compiler.
printf '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\nsolc_version = "%s"\nvia_ir = true\noptimizer = true\noptimizer_runs = 200\nbytecode_hash = "ipfs"\ncbor_metadata = true\nfs_permissions = [{ access = "read", path = "./" }]\n' "$v" > foundry.toml
echo "== solc $v"
forge build --build-info --force > build.log 2>&1; need "forge build" $? "$(grep -m1 -i error build.log | cut -c1-120)"
why="$(judge build-info out/build-info "$v")"; need "the build-info names $v" $? "$why"
kontrol build > kontrol-build.log 2>&1; rc=$?
why="$(judge kontrol-build kontrol-build.log)"; [ "$rc" = 0 ] || why="kontrol build exited $rc. $why"
need "kontrol build (exit $rc)" $? "$why"
timeout 900 kontrol prove --match-test "test_Proof*" --workers 1 > kontrol-prove.log 2> kontrol-prove.err; rc=$?
why="$(judge kontrol-prove kontrol-prove.log)"; judged=$?
[ "$rc" = 0 ] || why="kontrol prove exited $rc. $why"
if grep -q 'Traceback (most recent call last)' kontrol-prove.err; then why="$why; a traceback on stderr: $(grep -v '^$' kontrol-prove.err | tail -1 | cut -c1-120)"; judged=1; fi
[ "$rc" = 0 ] && [ "$judged" = 0 ]; need "kontrol prove on the proof (exit $rc)" $? "$why"
# What the tools wrote beside the project: kore's booster leaves a directory in /tmp on each
# call, and forge writes its list of compiler checksums into ~/.foundry/cache/. The proof
# removes both, so that nothing it ran wrote stays in the image. ~/.foundry itself is the
# base image's (foundry's own install) and stays.
cd /; rm -rf "$WORK" /tmp/kore-rpc-booster-*
rm -f "$HOME/.foundry/cache/signatures"; rmdir "$HOME/.foundry/cache" 2>/dev/null || true
if [ $fail -eq 0 ]; then echo "== solc $v: forge, kontrol build and kontrol prove did their work"; else echo "== solc $v: FAILED"; exit 1; fi
