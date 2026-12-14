#!/usr/bin/env bash
# Stage 2: deterministic build and bytecode size validation (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 02

cd "$TARGET" || fail "target/ missing"

TMP_BUILD="$(mktemp -d /tmp/hacvsp-s02.XXXXXX)" || fail "could not create scratch build dir"
cleanup_build() { rm -rf "$TMP_BUILD"; }
# Keep _lib.sh EXIT seal trap intact by cleaning scratch before exit
OUT_A="$TMP_BUILD/out-a"
OUT_B="$TMP_BUILD/out-b"
CACHE_A="$TMP_BUILD/cache-a"
CACHE_B="$TMP_BUILD/cache-b"

note "build #1 (out-a)"
run_tool forge-build-a forge build --build-info --force --out "$OUT_A" --cache-path "$CACHE_A" \
  || { cleanup_build; fail "forge build #1 failed"; }

note "build #2 (out-b)"
run_tool forge-build-b forge build --build-info --force --out "$OUT_B" --cache-path "$CACHE_B" \
  || { cleanup_build; fail "forge build #2 failed"; }

note "comparing out-a vs out-b byte-for-byte"
IDENTICAL=true
if diff -r "$OUT_A" "$OUT_B" > "$ART/reproducibility.diff" 2>&1; then
  note "builds are bit-for-bit identical"
else
  IDENTICAL=false
  note "builds differ (recorded in reproducibility.diff for the gate)"
fi

# Seal build-info JSON files from build #1
mkdir -p "$ART/out/build-info"
cp "$OUT_A"/build-info/*.json "$ART/out/build-info/" 2>/dev/null \
  || { cleanup_build; fail "no build-info JSON produced by forge build"; }

# Measure bytecode sizes, build counts, canonical AST, and compiler settings
python3 -B - "$TARGET" "$OUT_A" "$OUT_B" "$ART" "$IDENTICAL" <<'PY' || { cleanup_build; fail "failed to summarize build artifacts"; }
import json, pathlib, sys
target = pathlib.Path(sys.argv[1])
out_a, out_b, art = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4])
identical = sys.argv[5] == "true"

def count_build(root: pathlib.Path) -> dict:
    files = [p for p in root.rglob("*") if p.is_file()]
    contracts = 0
    for f in files:
        if f.suffix != ".json" or "build-info" in f.parts or f.stem == ".solidity_metadata":
            continue
        try:
            data = json.loads(f.read_text())
        except ValueError:
            continue
        if isinstance(data, dict) and ("bytecode" in data or "deployedBytecode" in data):
            contracts += 1
    return {"files": len(files), "contracts": contracts}

builds = {
    "builds": {"out-a": count_build(out_a), "out-b": count_build(out_b)},
    "identical": identical,
}
(art / "builds.json").write_text(json.dumps(builds, indent=2, sort_keys=True) + "\n")

contracts = []
for f in sorted(out_a.rglob("*.json")):
    if "build-info" in f.parts or f.stem == ".solidity_metadata":
        continue
    try:
        data = json.loads(f.read_text())
    except ValueError:
        continue
    if not isinstance(data, dict):
        continue
    rt = ((data.get("deployedBytecode") or {}).get("object") or "").replace("0x", "")
    ic = ((data.get("bytecode") or {}).get("object") or "").replace("0x", "")
    if not rt and not ic:
        continue
    rel = "out-a/" + f.relative_to(out_a).as_posix()
    on_chain = ("/src/" in rel or rel.startswith("out-a/src/")) and "/mocks/" not in rel
    contracts.append({
        "name": f.stem,
        "artifact": rel,
        "on_chain": on_chain,
        "runtime_bytes": len(rt) // 2,
        "initcode_bytes": len(ic) // 2,
    })
(art / "bytecode-sizes.json").write_text(json.dumps({"contracts": contracts}, indent=2) + "\n")

canon = {"sources": {}}
settings = None
for bi in sorted((art / "out" / "build-info").glob("*.json")):
    data = json.loads(bi.read_text())
    for name, src in (data.get("output", {}).get("sources") or {}).items():
        rel = str(pathlib.Path(name).relative_to(target)) if str(name).startswith(str(target)) else name
        canon["sources"][rel] = src.get("ast", {})
    if settings is None:
        raw_s = (data.get("input") or {}).get("settings") or {}
        opt = raw_s.get("optimizer") or {}
        meta = raw_s.get("metadata") or {}
        settings = {
            "optimizer": opt.get("enabled"),
            "runs": opt.get("runs"),
            "via_ir": raw_s.get("viaIR"),
            "bytecode_hash": meta.get("bytecodeHash"),
            "evm_version": raw_s.get("evmVersion"),
        }
if not canon["sources"]:
    print("no AST sources found in build-info", file=sys.stderr)
    sys.exit(1)
(art / "canonical-ast.json").write_text(json.dumps(canon, sort_keys=True, indent=1) + "\n")
if settings is not None:
    (art / "compiler-settings.json").write_text(json.dumps(settings, indent=2, sort_keys=True) + "\n")
PY

note "generating reproducible manifest"
(cd "$TMP_BUILD" && find out-a -type f | sort | xargs sha256sum) > "$ART/reproducible-manifest.sha256" \
  || { cleanup_build; fail "manifest generation failed"; }

cleanup_build
note "stage 2 run artifacts written to $ART"
exit 0
