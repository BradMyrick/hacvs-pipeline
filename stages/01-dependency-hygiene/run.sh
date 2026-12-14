#!/usr/bin/env bash
# Stage 1: dependency hygiene and supply-chain verification (PR tier)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/_lib.sh"
hacvsp_init 01 copy

# Tools scan the copy. The one git command reads the checkout itself, which
# knows its submodules; the copy has no .git.
cd "$WORK" || fail "work copy missing"

note "tool versions"
syft version 2>/dev/null | head -2 || fail "syft unavailable"
trivy --version 2>/dev/null | head -1 || fail "trivy unavailable"

# --- Submodule status (always written). Git is asked from the project directory and
# lists the submodules under it. A look for .gitmodules in the project directory
# found none in a repository whose project is one directory of it, where the file is
# at the root, and Stage 1 then passed a project that depends on a submodule
# (captured 2026-12-14). The checkout is read-only, so git takes no optional lock.
note "recording git submodule status"
run_tool git-submodule env GIT_OPTIONAL_LOCKS=0 git -C "$TARGET" submodule status \
  > "$ART/submodule-status.txt" || fail "git submodule status failed"
SUBMODULE_COUNT="$(grep -c '[^[:space:]]' "$ART/submodule-status.txt" || true)"
[ "$SUBMODULE_COUNT" -gt 0 ] || note "git lists no submodule under the project directory"

# --- SBOM generation (CycloneDX + SPDX)
note "generating CycloneDX and SPDX SBOMs"
run_tool syft-cyclonedx syft scan "dir:$WORK" -o "cyclonedx-json=$ART/sbom.cyclonedx.json" \
  || fail "syft cyclonedx scan failed"
run_tool syft-spdx syft scan "dir:$WORK" -o "spdx-json=$ART/sbom.spdx.json" \
  || fail "syft spdx scan failed"

# --- Vulnerability scan of the SBOM
note "trivy SBOM vulnerability scan"
run_tool trivy trivy sbom --scanners vuln --format json --output "$ART/trivy-results.json" \
  "$ART/sbom.cyclonedx.json" || fail "trivy sbom scan failed"

# --- Ecosystem audits (advisories judged by the Stage 1 gate)
if [ -f package.json ]; then
  note "npm audit"
  run_tool_tolerate npm-audit "advisories judged by stage 1 gate" \
    bash -c 'cd "$1" && npm audit --json > "$2" 2>/dev/null' _ "$WORK" "$ART/npm-audit.json" \
    || note "npm audit exited non-zero (recorded in npm-audit.json)"
fi
if [ -f Cargo.toml ] && command -v cargo-audit >/dev/null 2>&1; then
  note "cargo audit"
  run_tool_tolerate cargo-audit "advisories judged by stage 1 gate" \
    bash -c 'cd "$1" && cargo audit --json > "$2" 2>/dev/null' _ "$WORK" "$ART/cargo-audit.json" \
    || note "cargo audit exited non-zero (recorded in cargo-audit.json)"
fi

# --- Dependency checksums (lib/, lockfiles, remappings, foundry.toml, .gitmodules)
note "generating dependency checksums"
{
  find lib -type f -print0 2>/dev/null | xargs -0 -r sha256sum 2>/dev/null || true
  for f in package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb Cargo.lock foundry.toml remappings.txt .gitmodules; do
    if [ -f "$f" ]; then sha256sum "$f"; fi
  done
  true
} | sort -k2 > "$ART/dependency-checksums.sha256" || fail "checksum generation failed"

# --- Manifests facts for the Stage 1 gate
python3 -B - "$WORK" "$ART/manifests.json" "$SUBMODULE_COUNT" <<'PY' || fail "could not write manifests.json"
import json, pathlib, sys
target, out, submodules = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
pkg = target / "package.json"
has_npm = pkg.is_file()
npm_deps = 0
if has_npm:
    data = json.loads(pkg.read_text())
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            npm_deps += len(section)
has_cargo = (target / "Cargo.toml").is_file()
lock_candidates = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lock", "bun.lockb", "Cargo.lock", "foundry.toml",
)
lockfiles = [name for name in lock_candidates if (target / name).is_file()]
dep_roots = bool(
    has_npm or has_cargo or submodules > 0
    or (target / "lib").is_dir() or (target / "foundry.toml").is_file()
)
manifests = {
    "npm": has_npm,
    "npm_dependencies": npm_deps,
    "cargo": has_cargo,
    "submodules": submodules,
    "lockfiles": lockfiles,
    "dependency_roots": dep_roots,
}
out.write_text(json.dumps(manifests, indent=2, sort_keys=True) + "\n")
PY

note "stage 1 run artifacts written to $ART"
exit 0
