#!/usr/bin/env bash
# The build-time proof of one compiler against every tool of the tools image. It runs in
# `make build`, with no network, after the image has installed the compiler where forge
# (/root/.svm/<v>/) and Mythril (/root/.solcx/) look for one.
#
#   usage: prove.sh VERSION
#
# Every tool must do its work, not only exit 0. Each check refuses an output that would
# read as success while saying nothing, and asks for what only a real run writes: the
# compiler's name in the build-info, a test that ran, a finding the project planted.
# check_outputs.py says what each report must show. README.md lists the checks and what
# showed the need for each.
set -u
v="$1"
HERE="$(cd "$(dirname "$0")" && pwd)"
export HACVSP_LIB="${HACVSP_LIB:-$HERE/hacvsp-lib}"   # the pipeline's lib/, mounted in for this step
WORK="$(mktemp -d)"
fail=0
ok()    { printf '  ok    %s\n' "$1"; }
bad()   { printf '  FAIL  %s: %s\n' "$1" "$2"; fail=1; }
need()  { local what="$1" cond="$2"; if [ "$cond" = 0 ]; then ok "$what"; else bad "$what" "$3"; fi; }
judge() { python3 -B "$HERE/check_outputs.py" "$@"; }
export PYTHONDONTWRITEBYTECODE=1
# forge 1.9.0's dynamic test linking rewrites a test's `new X()` into a call to vm.deployCode,
# which hevm 0.58.0 does not know: a proof that holds then fails with "all branches reverted".
# Stage 11 builds with it off for hevm, and so does this proof.
export FOUNDRY_DYNAMIC_TEST_LINKING=false
cp -r "$HERE/." "$WORK/"; cd "$WORK"
# The scaffold's own build settings (templates/workstation/foundry.toml), with this compiler.
printf '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\nsolc_version = "%s"\nvia_ir = true\noptimizer = true\noptimizer_runs = 200\nbytecode_hash = "ipfs"\ncbor_metadata = true\nfs_permissions = [{ access = "read", path = "./" }]\n' "$v" > foundry.toml
echo "== solc $v"
forge build --build-info --ast --force > build.log 2>&1; need "forge build" $? "$(grep -m1 -i error build.log)"
why="$(judge build-info out/build-info "$v")"; need "the build-info names $v" $? "$why"
forge test > test.log 2>&1; need "forge test" $? "$(grep -m1 -i error test.log)"
grep -qE 'Suite result: ok\. [1-9][0-9]* passed' test.log; need "forge test ran tests, and they passed" $? "$(grep -m1 'Suite result' test.log)"
forge inspect Counter storage-layout --json > layout.json 2> layout.err; rc=$?
why="$(judge storage-layout layout.json)"; judged=$?
[ "$rc" = 0 ] || why="forge inspect exited $rc. $(head -1 layout.err)"
[ "$rc" = 0 ] && [ "$judged" = 0 ]; need "forge inspect storage-layout, and the layout lists Counter's number" $? "$why"
printf '{}\n' > slither-empty.json
timeout 300 slither . --config-file slither-empty.json --json slither.json > slither.txt 2>&1; rc=$?
why="$(judge slither slither.json)"; need "slither analysed the build and reported the planted fault (exit $rc)" $? "$why"
rm -f slither.json   # 405 MB on 2026-12-15, holding more than its findings
timeout 300 myth analyze src/Probe.sol --solv "$v" -o json --execution-timeout 60 --solver-timeout 30000 --strategy bfs > mythril.json 2> mythril.err; rc=$?
why="$(judge mythril mythril.json "$rc")"; need "mythril with --solv $v found both planted faults (exit $rc)" $? "$why"
python3 -B "$HERE/smt_input.py" > smt.in.json
timeout 300 "/root/.svm/$v/solc-$v" --standard-json --base-path . --allow-paths . < smt.in.json > smt.out.json 2> smt.err; rc=$?
why="$(judge smtchecker smt.out.json)"; need "the SMTChecker with solc $v and z3 reported the counter's overflow (exit $rc)" $? "$why"
timeout 300 echidna . --contract PropertyCounter --config fuzz/echidna.yaml --format json > echidna.json 2> echidna.err; rc=$?
python3 -B - "$HACVSP_LIB" <<'PY' 2> echidna-read.err; need "echidna (exit $rc)" $? "$(head -c 200 echidna-read.err)"
import json, sys
sys.path.insert(0, sys.argv[1])
from hacvsp import echidna
r = echidna.parse_report(open("echidna.json").read())
calls = r["counts"][2]
# A property held after zero calls has not been tested.
sys.exit(0 if r["held"] >= 1 and not r["failed"] and not r["error"] and calls > 0 else 1)
PY
python3 -B - "$WORK" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path("fuzz/medusa.json").read_text())
config["compilation"]["platformConfig"]["target"] = sys.argv[1]
pathlib.Path("medusa.json").write_text(json.dumps(config))
PY
timeout 300 medusa fuzz --config medusa.json > medusa.txt 2>&1; rc=$?
sed 's/\x1b\[[0-9;]*m//g' medusa.txt > medusa.clean
grep -qE 'Test summary: [1-9][0-9]* test\(s\) passed, 0 test\(s\) failed' medusa.clean && grep -qE 'calls: +[1-9][0-9]*' medusa.clean
need "medusa (exit $rc)" $? "$(grep -m1 -iE 'error|summary' medusa.clean)"
forge build --build-info --ast --force > /dev/null 2>&1   # the fuzzers rebuilt the project their own way
timeout 300 hevm test --prefix test_Proof > hevm.txt 2>&1; rc=$?
passes=$(sed 's/\x1b\[[0-9;]*m//g' hevm.txt | grep -cE '\[PASS\] test_Proof_setThenRead'); [ "$passes" -eq 1 ]
need "hevm on the proof (exit $rc)" $? "$(sed 's/\x1b\[[0-9;]*m//g' hevm.txt | grep -m1 -iE 'FAIL|Error|WARNING|reverted' | cut -c1-120)"
cd /; rm -rf "$WORK"
if [ $fail -eq 0 ]; then echo "== solc $v: every tool did its work"; else echo "== solc $v: FAILED"; exit 1; fi
