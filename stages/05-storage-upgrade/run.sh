#!/usr/bin/env bash
# Stage 5: storage layout and upgradeability verification (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 05

cd "$TARGET" || fail "target/ missing"

BASELINE_COMMIT="$(python3 -B -c "import json, sys; print(json.load(open(sys.argv[1])).get('baseline_commit') or '')" "$ENG/engagement.json")"
ARCH="$(python3 -B -c "import json, sys; print(','.join((json.load(open(sys.argv[1])).get('applicability') or {}).get('proxy_architectures', [])))" "$ENG/engagement.json")"
note "applicable architectures: ${ARCH:-none declared}"
note "baseline commit: ${BASELINE_COMMIT:-none}"

TMP_WORK="$(mktemp -d /tmp/hacvsp-s05.XXXXXX)" || fail "could not create scratch work dir"
cleanup_s05() {
  if [ -d "$TMP_WORK/baseline" ]; then
    git -C "$TARGET" worktree remove --force "$TMP_WORK/baseline" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_WORK"
}

note "building fresh build-info"
run_tool forge-build forge build --build-info --force --out "$TMP_WORK/out" --cache-path "$TMP_WORK/cache" \
  || { cleanup_s05; fail "forge build failed"; }

# --- Extract current storage layouts for every src contract
note "extracting current storage layouts (forge inspect)"
CURRENT_LAYOUTS="$ART/storage-layouts-current"
mkdir -p "$CURRENT_LAYOUTS"
for sol in $(find src -name '*.sol' 2>/dev/null | sort); do
  for contract in $(grep -oE "contract [A-Za-z0-9_]+" "$sol" | awk '{print $2}'); do
    if forge inspect "$contract" storage-layout --json > "$CURRENT_LAYOUTS/${contract}.json" 2>/dev/null; then
      note "layout: $contract"
    else
      rm -f "$CURRENT_LAYOUTS/${contract}.json"
    fi
  done
done
[ -n "$(ls -A "$CURRENT_LAYOUTS" 2>/dev/null)" ] || { cleanup_s05; fail "no storage layouts extracted"; }

# --- Baseline comparison (worktree in scratch so target/ stays clean)
if [ -n "$BASELINE_COMMIT" ] && [ "$BASELINE_COMMIT" != "none" ]; then
  note "checking out baseline worktree at $BASELINE_COMMIT"
  run_tool git-worktree git worktree add --detach --force "$TMP_WORK/baseline" "$BASELINE_COMMIT" >/dev/null 2>&1 \
    || { cleanup_s05; fail "cannot create baseline worktree for $BASELINE_COMMIT"; }
  BASELINE_LAYOUTS="$ART/storage-layouts-baseline"
  mkdir -p "$BASELINE_LAYOUTS"
  run_tool forge-build-baseline bash -c 'cd "$1" && forge build --build-info --force --out "$2" --cache-path "$3" >/dev/null 2>&1' \
    _ "$TMP_WORK/baseline" "$TMP_WORK/out-base" "$TMP_WORK/cache-base" \
    || { cleanup_s05; fail "baseline build failed"; }
  CONTRACTS_MAP="{}"
  for f in "$CURRENT_LAYOUTS"/*.json; do
    name="$(basename "$f")"
    contract="${name%.json}"
    if (cd "$TMP_WORK/baseline" && forge inspect "$contract" storage-layout --json > "$BASELINE_LAYOUTS/$name" 2>/dev/null); then
      run_tool_tolerate "layout-diff-${contract}" "diff judged by stage 5 gate" \
        python3 "$PIPELINE/tools/layout-diff/layout_diff.py" \
          --baseline "$BASELINE_LAYOUTS/$name" \
          --current "$f" \
          --contract "$contract" \
          --baseline-src "$TMP_WORK/baseline/src" \
          --current-src "$TARGET/src" \
          --out "$ART/storage-layout-diff-${contract}.json" \
        || note "layout-diff reported issues for $contract (gate evaluates)"
      STATUS="diffed"
    else
      rm -f "$BASELINE_LAYOUTS/$name"
      STATUS="new"
    fi
    CONTRACTS_MAP="$(python3 -B -c "import json,sys; d=json.loads(sys.argv[1]); d[sys.argv[2]]={'status':sys.argv[3]}; print(json.dumps(d))" "$CONTRACTS_MAP" "$contract" "$STATUS")"
  done
  python3 -B -c "import json,pathlib,sys; pathlib.Path(sys.argv[1]).write_text(json.dumps({'baseline_commit':sys.argv[2],'contracts':json.loads(sys.argv[3])},indent=2)+'\n')" \
    "$ART/storage-baseline-manifest.json" "$BASELINE_COMMIT" "$CONTRACTS_MAP"
else
  printf '{"baseline_commit": null, "contracts": {}}\n' > "$ART/storage-baseline-manifest.json"
fi

# --- Initializer protection
note "checking initializer lock on logic contracts"
python3 -B - "$TMP_WORK/out" "$ART/initializer-check.json" <<'PY' || { cleanup_s05; fail "initializer check failed"; }
import json, pathlib, re, sys
out_dir, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
issues, initializable, checked = [], [], 0
for bi in sorted(out_dir.glob("build-info/*.json")):
    data = json.loads(bi.read_text())
    for src, payload in (data.get("output", {}).get("sources") or {}).items():
        text = (data.get("input", {}).get("sources", {}).get(src, {}) or {}).get("content", "")
        if not text:
            continue
        for m in re.finditer(r"contract\s+(\w+)[^{]*\{", text):
            name = m.group(1)
            is_init = ("Initializable" in text or "initializer" in text)
            if is_init and name not in initializable:
                initializable.append(name)
            cm = re.search(r"constructor\s*\([^)]*\)\s*(?:\w+\s*)*\{", text[m.start():])
            if cm:
                checked += 1
                start = m.start() + cm.end() - 1
                depth, i = 0, start
                while i < len(text):
                    if text[i] == "{": depth += 1
                    elif text[i] == "}":
                        depth -= 1
                        if depth == 0: break
                    i += 1
                body = text[start:i]
                if is_init and "_disableInitializers" not in body:
                    issues.append(f"{name}: Initializable contract without _disableInitializers() in constructor")
dest.write_text(json.dumps({
    "checked": checked,
    "issues": issues,
    "initializable_contracts": sorted(initializable),
}, indent=2) + "\n")
PY

# --- 4-byte function selector scan
note "scanning function selectors"
python3 -B - "$TMP_WORK/out" "$ART/diamond-selector-check.json" <<'PY' || { cleanup_s05; fail "selector scan failed"; }
import json, pathlib, subprocess, sys
out_dir, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sig_map = {}
contracts_scanned = 0
for bi in sorted(out_dir.glob("build-info/*.json")):
    data = json.loads(bi.read_text())
    for path, contracts in (data.get("output", {}).get("contracts") or {}).items():
        if not str(path).startswith("src/"):
            continue
        for name, meta in contracts.items():
            contracts_scanned += 1
            for fn in meta.get("abi", []):
                if fn.get("type") == "function":
                    sig = fn["name"] + "(" + ",".join(i["type"] for i in fn.get("inputs", [])) + ")"
                    sig_map.setdefault(sig, set()).add(f"{path}::{name}")

selectors = {}
for sig, impls in sorted(sig_map.items()):
    res = subprocess.run(["cast", "sig", sig], capture_output=True, text=True)
    sel = res.stdout.strip() if res.returncode == 0 else sig
    selectors.setdefault(sel, []).append({"signature": sig, "contracts": sorted(impls)})

collisions = [
    {"selector": sel, "entries": entries}
    for sel, entries in selectors.items()
    if len(entries) > 1 or any(len(e["contracts"]) > 1 for e in entries)
]
dest.write_text(json.dumps({
    "contracts_scanned": contracts_scanned,
    "selectors": selectors,
    "collisions": collisions,
}, indent=2) + "\n")
PY

cleanup_s05
note "stage 5 run artifacts written to $ART"
exit 0
