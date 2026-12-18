"""Every migrated gate, on a good fixture, a missing artifact and an unparseable
artifact, plus the paths a stage takes before its own commit.

`parsed` lists the artifacts a gate reads. `optional` lists fixture artifacts
the gate does not read. `eng` is written into the engagement before the run.
Each evaluator that lands extends its entry here.
"""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import gatecore, governance, main as cli, sig, signing
from support import COMMIT, TOOLCHAIN, Engagement, evaluate, failed_ids
from test_sig import ANVIL, FakeCast, SIGNATURE, registry_file

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
FORGE = ROOT / "tests" / "fixtures" / "forge-1.9.0"

SHA = "a" * 64
NO_DEPENDENCIES = {"npm": False, "npm_dependencies": 0, "cargo": False, "submodules": 0,
                   "lockfiles": [], "dependency_roots": False}
# What the real build-info records in input.settings, under flat names.
LIMITS = {"optimizer": True, "runs": 200, "via_ir": True, "bytecode_hash": "ipfs",
          "evm_version": "osaka"}


def forge_text(name: str) -> str:
    """Real output of Foundry 1.9.0. See tests/fixtures/forge-1.9.0/README.md."""
    return (FORGE / name).read_text()


def forge_json(name: str):
    return json.loads(forge_text(name))


FIXTURES_DIR = ROOT / "tests" / "fixtures"


def fixture_text(folder: str, name: str) -> str:
    """Real output of a pinned tool. See tests/fixtures/<tool>-<version>/README.md."""
    return (FIXTURES_DIR / folder / name).read_text()


# Stage 11: one source solc's checker confirms, one proof that holds, Mythril's clean report.
SOURCE_11 = "src/CleanProbe.sol"
HEVM_ASKED_11 = ["hevm", "test", "--prefix", "test_Proof"]
MYTHRIL_ASKED_11 = ["myth", "analyze", SOURCE_11, "--solv", "0.8.38", "-o", "json",
                    "--execution-timeout", "600", "--solver-timeout", "30000", "--strategy", "bfs"]
# The build-info of this evidence names 0.8.38, so both analyses name 0.8.38: the compiler
# the client's build used, which is what the gate holds them to.
SOLC_ASKED_11 = ["/root/.svm/0.8.38/solc-0.8.38", "--standard-json", "--base-path", ".", "--allow-paths", "/work"]
FORGE_BUILD_ASKED_11 = ["env", "FOUNDRY_DYNAMIC_TEST_LINKING=false", "forge", "build", "--build-info", "--ast", "--force"]


def stage11_files() -> dict:
    return {
        "out/build-info/probe.json": forge_text("build-info-proofs-holds.json"),
        "forge-build-command.json": list(FORGE_BUILD_ASKED_11),
        f"smt/{SOURCE_11}.in.json": fixture_text("solc-0.8.38", "cleanprobe-chc-assert.in.json"),
        f"smt/{SOURCE_11}.out.json": fixture_text("solc-0.8.38", "cleanprobe-chc-assert.json"),
        f"smt/{SOURCE_11}.command.json": list(SOLC_ASKED_11),
        "hevm-report.txt": fixture_text("hevm-0.58.0", "holds-only.txt"),
        "hevm-command.json": list(HEVM_ASKED_11),
        f"mythril/{SOURCE_11}.json": fixture_text("mythril-0.24.8", "clean-probe.json"),
        f"mythril/{SOURCE_11}.command.json": list(MYTHRIL_ASKED_11),
    }


def stage11_tools() -> list[dict]:
    return [dict(FORGE_TOOL, name=name) for name in (
        "z3", f"solc {SOURCE_11}", "hevm", f"mythril {SOURCE_11}")]


# Stage 12: Kontrol's record of one proof that holds, from the run that selected it.
VACUITY_DOC_12 = ("# Kontrol vacuity\n\n## test_Proof_setThenRead\n\n"
                  "`value` is the proof's argument and nothing constrains it.\n")


def stage12_files() -> dict:
    return {
        "out/build-info/probe.json": forge_text("build-info-proofs-holds.json"),
        "kontrol-build.log": fixture_text("kontrol-1.0.255", "build.log"),
        "kontrol-prove.log": fixture_text("kontrol-1.0.255", "prove-holds.log"),
        "kontrol-prove.err": fixture_text("kontrol-1.0.255", "prove-holds.err"),
        "kontrol-list.txt": fixture_text("kontrol-1.0.255", "list-holds.txt"),
    }


def stage12_tools(prove_exit: int = 0) -> list[dict]:
    return [dict(FORGE_TOOL, name=name, exit=prove_exit if name == "kontrol prove" else 0)
            for name in ("kontrol build", "kontrol prove", "kontrol list")]


THREAT_MODEL_13 = ("# Threat Model\n\n## Actor Matrix\n\nok\n\n## Trust Boundaries\n\nok\n\n"
                   "## Economic Vectors\n\nok\n\n## MEV Exposure\n\nok\n")
SPEC_AUDIT_13 = "# Spec Audit\n\n## Invariant Completeness\n\nok\n\n## Whitepaper Concordance\n\nok\n"
SIGNOFF_DOC_13 = ("# Manual Review Sign-Off\n\n## High-Risk Assembly\n\nok\n\n"
                  "## Internal Accounting\n\nok\n\n## Suppression Audit\n\nok\n\n## Signature\n\nok\n")
ACCESS_MATRIX_13 = json.dumps({"rows": [], "summary": {"entry_points": 0}}, indent=2) + "\n"


def stage13_eng() -> dict:
    """The Stage 13 fixture: the review documents, the access matrix, a passing AiWrangler
    trail (support.trail_files), and a sign-off whose aiwranglerAcks is the digest of that
    trail's export."""
    trail = support.trail_files()
    fields = {
        "engagement": "demo",
        "repo": "https://example.invalid/demo",
        "commit": sig.commit32(COMMIT),
        "threatModel": sig.digest(THREAT_MODEL_13.encode()),
        "specAudit": sig.digest(SPEC_AUDIT_13.encode()),
        "signoffDoc": sig.digest(SIGNOFF_DOC_13.encode()),
        "suppressionRoot": governance.root_of([]),
        "exceptionsRoot": governance.root_of([], "exception"),
        "accessMatrix": sig.digest(ACCESS_MATRIX_13.encode()),
        "aiwranglerAcks": sig.digest(trail[signing.ACKS].encode()),
        "toolchain": sig.digest(sig.canonical(TOOLCHAIN)),
        "issuedAt": 1700000000,
    }
    return {
        "review/THREAT_MODEL.md": THREAT_MODEL_13,
        "review/SPEC_AUDIT.md": SPEC_AUDIT_13,
        "review/MANUAL_REVIEW_SIGNOFF.md": SIGNOFF_DOC_13,
        "artifacts/ACCESS_CONTROL_MATRIX.json": ACCESS_MATRIX_13,
        **trail,
        "signatures/signoff.eip712.json": sig.typed_data(sig.SIGNOFF, fields),
        "signatures/signoff.sig": SIGNATURE + "\n",
    }


def stage14_eng(commit: str = COMMIT, spec_version: str | None = None) -> dict:
    """Complete synthetic Stage 14 engagement bundle with recomputed digests and EIP-712 attestation."""
    spec_ver = spec_version or TOOLCHAIN["spec_version"]
    report_file, sections, required_files = signing.stage14_spec()
    report_lines = [f"# {report_file}", "", f"Target commit: `{commit}`", ""]
    for heading in sections:
        report_lines += [f"## {heading}", "", "recorded", ""]
    report_text = "\n".join(report_lines)
    # The statement one assembly writes (lib/hacvsp/signing.py), written out by hand
    # rather than by that function: an in-toto Statement whose subject is this report and
    # whose SLSA provenance v0.2 predicate names the repository at the pinned commit. The
    # engagement holds no ledger, so no stage run is listed. Until 2026-12-18 the
    # fixture's subject was "a" * 64, it carried no buildType, and the gate said GO.
    provenance = json.dumps({
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": "demo",
                     "digest": {"sha256": hashlib.sha256(report_text.encode()).hexdigest()}}],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {
            "builder": {"id": f"https://kodr.pro/hacvsp@{spec_ver}"},
            "buildType": "https://kodr.pro/hacvsp/build-types/audit-report",
            "invocation": {
                "configSource": {"uri": "https://kodr.pro/hacvsp", "entryPoint": "hacvsp stage 14"},
                "parameters": {"commit": commit, "engagement": "demo"},
            },
            "buildConfig": {"stages": []},
            "metadata": {
                "buildStartedOn": "2026-12-18T00:00:00+00:00",
                "buildFinishedOn": "2026-12-18T00:00:01+00:00",
                "completeness": {"parameters": False, "environment": False, "materials": False},
                "reproducible": False,
            },
            "materials": [{"uri": "https://example.invalid/demo", "digest": {"sha1": commit}}],
        },
    }) + "\n"

    bundle_files: dict[str, str] = {}
    for rel in required_files:
        if rel == report_file:
            bundle_files[rel] = report_text
        elif rel == signing.PROVENANCE:
            bundle_files[rel] = provenance
        else:
            bundle_files[rel] = json.dumps({"ok": True}) + "\n"

    digests = {rel: hashlib.sha256(content.encode()).hexdigest() for rel, content in bundle_files.items()}
    bundle_digest = hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
    manifest = {
        "engagement": "demo",
        "target_commit": commit,
        "spec_version": spec_ver,
        "files": digests,
        "bundle_digest": bundle_digest,
        "missing": [],
    }
    fields = {
        "engagement": "demo",
        "repo": "https://example.invalid/demo",
        "commit": sig.commit32(commit),
        "bundleDigest": "0x" + bundle_digest,
        "toolchain": sig.digest(sig.canonical(TOOLCHAIN)),
        "specVersion": spec_ver,
        "issuedAt": 1700000000,
    }
    return {
        **bundle_files,
        signing.BUNDLE_MANIFEST: json.dumps(manifest, indent=2) + "\n",
        "signatures/bundle-attestation.eip712.json": sig.typed_data(sig.BUNDLE, fields),
        "signatures/bundle-attestation.sig": SIGNATURE + "\n",
    }


def fully_covered_lcov() -> str:
    """The real lcov with every line and branch taken, and the record's totals
    recomputed the way lcov defines them."""
    out, lines, branches = [], 0, 0
    for line in forge_text("coverage.lcov").splitlines():
        if line.startswith("DA:"):
            line, lines = f"{line.split(',')[0]},1", lines + 1
        elif line.startswith("BRDA:"):
            line, branches = f"{','.join(line.split(',')[:3])},1", branches + 1
        elif line.startswith("LH:"):
            line = f"LH:{lines}"
        elif line.startswith("BRH:"):
            line = f"BRH:{branches}"
        out.append(line)
    return "\n".join(out) + "\n"


def scribble_annotations(found: list[dict] | None = None) -> dict:
    """scribble-annotations.json as stages/03-static-analysis/annotations.py writes it:
    the lines that hold `#if_succeeds`, and the count and the files derived from them."""
    found = found or []
    return {"source_dir": "src", "annotations": len(found),
            "files": sorted({a["file"] for a in found}), "found": found}


def solhint_directives(files: list[str], directives: list[dict] | None = None) -> dict:
    """solhint-directives.json as solhint_copy.py writes it. `files` are relative to
    `src/`, matching solhint_copy.py's schema."""
    rewritten = {d["file"] for d in (directives or [])}
    return {"source_dir": "src", "files_copied": len(files),
            "files_rewritten": len(rewritten),
            "files": [{"file": f, "sha256": "0" * 64,
                       "copy_sha256": ("1" * 64 if f in rewritten else "0" * 64)}
                      for f in files],
            "directives": directives or []}


def slither_finding(check: str, impact: str, file: str = "src/Flawed.sol",
                    lines: tuple[int, ...] = (24, 25, 26, 27, 28), function: str | None = None) -> dict:
    """A detector result in the shape tests/fixtures/slither-0.11.6/findings.json has."""
    element = {"type": "function" if function else "variable", "name": function or "v",
               "source_mapping": {"filename_relative": file, "lines": list(lines)}}
    return {"check": check, "impact": impact, "confidence": "Medium", "description": f"{check} description",
            "elements": [element]}


def slither_report(*detectors: dict) -> str:
    """A slither --json report: {"success": true, "error": null, "results": {...}}."""
    return json.dumps({"success": True, "error": None,
                       "results": {"detectors": list(detectors)} if detectors else {}})


def erc20_results() -> str:
    """The one compliance suite from the real mixed run, as forge wrote it."""
    mixed = forge_json("results-mixed.json")
    return json.dumps({k: v for k, v in mixed.items() if k.endswith(":ERC20Conformance")})


def matrix_row(function, roles, state_changing=True, contract="Vault", **extra):
    return {"contract": contract, "source": "src/Vault.sol", "function": function,
            "function_signature": f"{function}(uint256)", "param_types": ["uint256"],
            "allowed_roles": roles, "state_changing": state_changing, "is_pausable": False,
            "timelock_delay_seconds": None, "modifiers": [], "guards": [],
            "uses_tx_origin": False, **extra}


def forge_results(passing=(), failing=(), skipped=(), contract="GeneratedAccessMatrix",
                  file="test/access-control/GeneratedAccessMatrix.t.sol"):
    """A results object in the shape `forge test --json` writes. Every test
    carries its `kind`; forge writes it for a skipped test too (results-skipped.json)."""
    results = {}
    for names, status in ((passing, "Success"), (failing, "Failure"), (skipped, "Skipped")):
        for name in names:
            results[f"{name}()"] = {"status": status, "kind": {"Unit": {"gas": 0}}}
    return json.dumps({f"{file}:{contract}": {"duration": "1µs", "test_results": results,
                                              "warnings": []}}) + "\n"


NOT_REQUIRED = {"fork_tests_required": False, "differential_tests_required": False}

FORGE_TOOL = {"name": "forge", "exit": 0, "seconds": 1.0, "tolerated": False, "reason": ""}

# The first test of the real baseline (results-pass.json).
KILLER = "test/Counter.t.sol:CounterTest.test_increment"
CORE_FILE = "src/Counter.sol"


def mutation(killed=95, compile_errors=5, timed_out=0, survivors=0, file=CORE_FILE):
    """(corpus, results) for a run of the Stage 9 contract, as text. The
    runner records what forge reported on each mutant. It writes no class:
    the gate works that out. Mutants that did not compile or timed out are
    never a kill, and a survivor reports every baseline test passing."""
    from hacvsp.gates.stage_09 import stable_id
    corpus, results = [], []
    facts = {
        "killed": {"passed": 3, "failing": [KILLER], "exit": 1, "timed_out": False, "error_kind": ""},
        "survived": {"passed": 4, "failing": [], "exit": 0, "timed_out": False, "error_kind": ""},
        "compile_error": {"passed": 0, "failing": [], "exit": 1, "timed_out": False,
                          "error_kind": "compile"},
        "timed_out": {"passed": 0, "failing": [], "exit": None, "timed_out": True, "error_kind": ""},
    }
    for cls, n in (("killed", killed), ("compile_error", compile_errors),
                   ("timed_out", timed_out), ("survived", survivors)):
        for _ in range(n):
            i = len(corpus)
            mutant = {"op": f"op{i}", "file": file, "loc": f"{i}:{i}:{i}:{i + 1}",
                      "from": "x", "to": "y"}
            corpus.append(json.dumps(mutant))
            results.append(json.dumps(dict(mutant, id=stable_id(mutant), **facts[cls])))
    return "\n".join(corpus) + "\n", "\n".join(results) + "\n"


MUTANTS, MUTANT_RESULTS = mutation()

FIXTURES = {
    1: {
        "run": {
            "sbom.cyclonedx.json": {"bomFormat": "CycloneDX", "specVersion": "1.5",
                                    "version": 1, "components": []},
            # Real: trivy 0.76.2 on a bill of materials with no components. It has no
            # Results key at all.
            "trivy-results.json": json.loads(fixture_text("trivy-0.76.2", "empty.json")),
            "submodule-status.txt": "",
            "manifests.json": dict(NO_DEPENDENCIES, dependency_roots=True,
                                   lockfiles=["foundry.toml"]),
            "dependency-checksums.sha256": f"{SHA}  foundry.toml\n",
        },
        "parsed": ["trivy-results.json", "manifests.json", "sbom.cyclonedx.json"],
    },
    2: {
        "run": {
            "bytecode-sizes.json": {"contracts": [
                # As measure_build.py writes it for the build-info sealed below: forge 1.9.0
                # names the artifact by the source file's name alone, so the entry carries
                # the source path. One entry for each contract the build-info holds under src/.
                {"name": "Counter", "artifact": "out-a/Counter.sol/Counter.json",
                 "source": "src/Counter.sol", "on_chain": True,
                 "runtime_bytes": 1200, "initcode_bytes": 900},
                {"name": "IRegistry", "artifact": "out-a/Counter.sol/IRegistry.json",
                 "source": "src/Counter.sol", "on_chain": True, "runtime_bytes": 0, "initcode_bytes": 0},
                {"name": "MathLib", "artifact": "out-a/Counter.sol/MathLib.json",
                 "source": "src/Counter.sol", "on_chain": True, "runtime_bytes": 0, "initcode_bytes": 0}]},
            "builds.json": {"builds": {"out-a": {"files": 5, "contracts": 1},
                                       "out-b": {"files": 5, "contracts": 1}}, "identical": True},
            "reproducibility.diff": "",
            "canonical-ast.json": {"sources": {"src/Vault.sol": {"id": 1}}},
            "reproducible-manifest.sha256": f"{SHA}  out-a/src/Vault.sol/Vault.json\n",
            "compiler-settings.json": LIMITS,
            # Real: forge build --build-info, with input.settings.
            "out/build-info/abc.json": forge_text("build-info.json"),
        },
        # The settings are read from build-info. The runner's file is only cross-checked.
        "optional": ["compiler-settings.json"],
        "parsed": ["bytecode-sizes.json", "builds.json", "canonical-ast.json",
                   "compiler-settings.json", "out/build-info/abc.json"],
    },
    3: {
        # Real: slither 0.11.6 on a clean project, solhint 6.2.5 on a clean one.
        "run": {
            "slither-report.json": fixture_text("slither-0.11.6", "clean.json"),
            "solhint-report.json": fixture_text("solhint-6.2.5", "clean.json"),
            "solhint-directives.json": solhint_directives(["CleanProbe.sol"]),
            "scribble-annotations.json": scribble_annotations(),
            "static-analysis-summary.json": {"totals": {"unsuppressed": {"high": 99}}},
        },
        "optional": ["static-analysis-summary.json"],
        "parsed": ["slither-report.json", "solhint-report.json", "solhint-directives.json",
                   "scribble-annotations.json"],
    },
    4: {
        "run": {
            "EVENT_EMISSION_AUDIT.json": {
                "summary": {"contracts": 1, "functions_checked": 3, "critical_writes": 1,
                            "missing_event_failures": 0, "indexing_warnings": 0, "suppressed": 0},
                "missing_events": [], "indexing_warnings": [],
                "mutation_graph": {"src/Vault.sol::Vault": {}}, "suppressed": []},
            # What the runner writes beside the audit (lib/hacvsp/handoff.py), for an audit
            # with no finding.
            "TRIAGE_HANDOFF.json": {
                "stage": 4, "tool": "event-audit", "audit": "EVENT_EMISSION_AUDIT.json",
                "engagement": "demo", "counts": {"missing_events": 0, "indexing_warnings": 0},
                "findings": [], "inbox": "hacvsp findings --engagement demo"},
        },
        "parsed": ["EVENT_EMISSION_AUDIT.json", "TRIAGE_HANDOFF.json"],
    },
    5: {
        "run": {
            "storage-layouts-current/Vault.json": {"storage": []},
            "initializer-check.json": {"checked": 0, "issues": [], "initializable_contracts": []},
            "diamond-selector-check.json": {"contracts_scanned": 1, "selectors": {},
                                            "collisions": []},
            "storage-baseline-manifest.json": {"baseline_commit": None, "contracts": {}},
        },
        "parsed": ["initializer-check.json", "diamond-selector-check.json",
                   "storage-baseline-manifest.json"],
    },
    6: {
        "run": {"compliance-results.ndjson": erc20_results()},
        "eng": {"engagement.json": support.config(applicability={"erc_standards": ["ERC20"]})},
        "parsed": ["compliance-results.ndjson"],
    },
    7: {
        "run": {
            "unit-results.ndjson": forge_text("results-pass.json"),
            "unit-results.txt": "Ran 4 tests: 4 passed\n",
            "suites.json": {"unit": True, "differential": False, "fork": False},
            "coverage.lcov": fully_covered_lcov(),
            # The runner's summary says whatever it says. The gate does not read it.
            "coverage-summary.json": {"line_pct": 1.0, "branch_pct": 1.0},
        },
        "eng": {"engagement.json": support.config(applicability=dict(NOT_REQUIRED))},
        "optional": ["coverage-summary.json"],
        "parsed": ["unit-results.ndjson", "suites.json", "coverage.lcov"],
    },
    9: {
        "run": {"baseline-results.ndjson": forge_text("results-pass.json"),
                "mutants.ndjson": MUTANTS, "mutant-results.ndjson": MUTANT_RESULTS,
                "out/build-info/bi.json": forge_text("build-info.json")},
        "eng": {"engagement.json": support.config(applicability={"core_contracts": ["Counter"]})},
        "params": {"mutation_limit": 0},
        "parsed": ["baseline-results.ndjson", "mutants.ndjson", "mutant-results.ndjson",
                   "out/build-info/bi.json"],
    },
    10: {
        # A real campaign at the target SPEC sets: 100000 runs, 500 calls a run.
        "run": {"invariant-results.ndjson": forge_text("results-invariant-100000.json"),
                "out/build-info/bi.json": forge_text("build-info-invariant.json")},
        "eng": {"engagement.json": support.config(applicability={"fuzz_engines": ["forge"]})},
        "tools": [dict(FORGE_TOOL)],
        "parsed": ["invariant-results.ndjson", "out/build-info/bi.json"],
    },
    8: {
        "run": {
            "ACCESS_CONTROL_MATRIX.json": {
                "rows": [matrix_row("setFee", ["OWNER"]),
                         matrix_row("peek", ["PUBLIC"], state_changing=False)],
                "summary": {"entry_points": 2}},
            "ACCESS_CONTROL_MATRIX.md": "# ACCESS CONTROL MATRIX\n",
            "access-control-results.ndjson": forge_results(passing=["test_matrix_Vault_setFee"]),
        },
        "parsed": ["ACCESS_CONTROL_MATRIX.json", "access-control-results.ndjson"],
    },
    11: {
        "run": stage11_files(),
        "tools": stage11_tools(),
        "parsed": ["out/build-info/probe.json", f"smt/{SOURCE_11}.in.json", f"smt/{SOURCE_11}.out.json",
                   "hevm-command.json", f"mythril/{SOURCE_11}.json",
                   f"mythril/{SOURCE_11}.command.json"],
    },
    12: {
        "run": stage12_files(),
        "tools": stage12_tools(),
        "eng": {"review/KONTROL_VACUITY.md": VACUITY_DOC_12},
        "parsed": ["out/build-info/probe.json", "kontrol-build.log", "kontrol-prove.log",
                   "kontrol-list.txt"],
    },
    13: {
        "run": {},
        "eng": stage13_eng(),
        "parsed": [],
        "needs_cast": True,
    },
    14: {
        "run": {},
        "eng": stage14_eng(),
        "parsed": [],
        "needs_cast": True,
    },
}
MIGRATED = sorted(FIXTURES)
UNMIGRATED = [n for n in range(1, 15) if n not in FIXTURES]

# Evidence in today's layout, each with a defect that used to pass: fixed paths,
# no run record, a summary in place of a tool report, and no test results at all.
LEGACY = {
    1: {"sbom.cyclonedx.json": {}, "dependency-checksums.sha256": "x\n",
        "dependency-summary.json": {"submodule_issues": 0, "floating_dependencies": 0,
                                    "trivy": {"critical": 0, "high": 0, "medium": 0, "total": 0},
                                    "suppressed": []}},
    2: {
        "bytecode-sizes.json": {
            "sizes": {"out-a/src/Vault.sol/Vault.json": {
                "runtime_bytes": 30000, "initcode_bytes": 100,
                "eip170_violation": True, "eip3860_violation": False}},
            "on_chain_violations": {"out-a/src/Vault.sol/Vault.json": {}},
            "test_artifact_violations_informational": {}},
        "canonical-ast.json": {"sources": {"src/Vault.sol": {"id": 1}}},
        "reproducible-manifest.sha256": "x\n", "reproducibility.diff": "",
    },
    3: {"slither-report.json": {"results": {"detectors": []}},
         "solhint-report.json": [],
         "solhint-directives.json": {"source_dir": "src", "files_copied": 1, "files_rewritten": 0,
                                     "files": [], "directives": []},
         "static-analysis-summary.json": {"totals": {"unsuppressed": {"critical": 0, "high": 0,
                                                                     "medium": 0}},
                                          "invalid_suppressions": []}},
    4: {"EVENT_EMISSION_AUDIT.json": {"summary": {"missing_event_failures": 0,
                                                 "indexing_warnings": 0},
                                     "missing_events": [], "indexing_warnings": []}},
    5: {"storage-layouts-current/Vault.json": {"storage": []},
        "initializer-check.json": {"checked": 0, "issues": []},
        "diamond-selector-check.json": {"duplicates": []}},
    6: {"compliance-summary.json": {"applicable": [], "passed": False,
                                    "skipped_reason": "declared NONE at intake"}},
    7: {"coverage-summary.json": {"line_pct": 96.0, "branch_pct": 95.5},
        "unit-results.txt": "Ran 10 tests: 3 FAILED, 7 passed\n"},
    8: {"ACCESS_CONTROL_MATRIX.json": {"rows": [matrix_row("setFee", ["OWNER"])], "summary": {}},
        "ACCESS_CONTROL_MATRIX.md": "# m\n",
        "access-concordance.json": {"rows": 1, "uncovered": [], "concordant": True}},
    9: {"mutation-report.json": {"total": 5, "killed": 5, "survived": 0, "kill_rate_pct": 100.0,
                                 "survivors": [], "core_survivors": []}},
    10: {"fuzzing-summary.json": {"engines": {"forge": {"present": True, "failed": 0}},
                                 "violations": []}},
    11: {"symbolic-summary.json": {"smtchecker": {"counterexamples": 0, "solver_unavailable": False},
                                   "hevm": {"passing": 2, "failing": 0}},
         "mythril-summary.json": {"total_issues": 0, "unmitigated_high_critical": []}},
    12: {"kontrol-proofs.json": {"passed": [], "failed": ["Proof*"], "failed_count": 1, "total": 1,
                                 "coverage_pct": None, "coverage_min_pct": 90, "ok": False},
         "kontrol-coverage.json": {"coverage_pct": None, "min_required": 90}},
    13: {"expert-review-summary.json": {
             "deliverables": {"THREAT_MODEL.md": True, "SPEC_AUDIT.md": True,
                              "MANUAL_REVIEW_SIGNOFF.md": True}, "signature_verified": True},
         "suppression-ratification.json": {"unratified_prefixes": []}},
    14: {"bundle-manifest.json": {"bundle_digest": "0" * 64, "files": {}, "missing": []}},
}


def evaluate_fixture(eng: Engagement, stage: int, run_id: str | None = None):
    """Evaluate a fixture run, patching review/REVIEWERS.json and cast for stages
    whose fixture requires an EIP-712 wallet signature."""
    if FIXTURES.get(stage, {}).get("needs_cast"):
        with support.tmpdir() as reg_dir:
            reg = registry_file(reg_dir)
            cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
            with mock.patch.object(sig, "REVIEWERS", reg), \
                    mock.patch.object(sig.subprocess, "run", cast):
                return evaluate(eng, stage, run_id)
    return evaluate(eng, stage, run_id)


class GateFixtures(support.FixtureCase):
    def engagement(self, stage: int, files: dict | None = None):
        fixture = FIXTURES[stage]
        return self.build(stage, files if files is not None else fixture["run"],
                            tools=fixture.get("tools"), params=fixture.get("params"),
                            **fixture.get("eng", {}))

    def test_good_fixture_is_go(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                eng, run_id = self.engagement(stage)
                verdict = evaluate_fixture(eng, stage, run_id)
                self.assertEqual(verdict.decision(), "GO", verdict.failures)
                self.assertEqual(verdict.run_id, run_id)

    def test_missing_artifact_is_no_go(self):
        for stage in MIGRATED:
            for rel in FIXTURES[stage]["run"]:
                if rel in FIXTURES[stage].get("optional", ()):
                    continue
                with self.subTest(stage=stage, missing=rel):
                    files = {k: v for k, v in FIXTURES[stage]["run"].items() if k != rel}
                    eng, run_id = self.engagement(stage, files)
                    verdict = evaluate(eng, stage, run_id)
                    self.assertEqual(verdict.decision(), "NO_GO", rel)
                    # a directory artifact is reported under its prefix
                    named = " ".join(verdict.failures)
                    self.assertTrue(rel in named or rel.rsplit("/", 1)[0] + "/" in named,
                                    verdict.failures)

    def test_unparseable_artifact_is_no_go(self):
        for stage in MIGRATED:
            for rel in FIXTURES[stage]["parsed"]:
                with self.subTest(stage=stage, corrupt=rel):
                    files = dict(FIXTURES[stage]["run"])
                    files[rel] = b"{not json"
                    eng, run_id = self.engagement(stage, files)
                    verdict = evaluate(eng, stage, run_id)
                    self.assertEqual(verdict.decision(), "NO_GO", rel)
                    self.assertTrue(any(rel in f for f in verdict.failures), verdict.failures)

    def test_a_results_file_with_a_non_json_line_is_no_go(self):
        """The skipped line could be the one that reported a failure."""
        files = dict(FIXTURES[4]["run"])
        files["indexing.ndjson"] = '{"ok": true}\nwarning\n'
        eng, run_id = self.build(4, files)
        with self.assertRaises(support.ev.EvidenceError) as caught:
            support.ev.open_run(eng.dir, 4, run_id).ndjson("indexing.ndjson")
        self.assertIn("line 2 is not JSON", str(caught.exception))

    def test_a_missing_summary_field_is_no_go(self):
        """A field the gate reads must be there. None of its defaults may stand in."""
        shapes = [
            (1, "manifests.json", ("submodules",)),
            (1, "trivy-results.json", ("Trivy",)),
            (2, "builds.json", ("builds", "out-b")),
            (2, "bytecode-sizes.json", ("contracts",)),
            (4, "EVENT_EMISSION_AUDIT.json", ("missing_events",)),
            (5, "initializer-check.json", ("initializable_contracts",)),
        ]
        for stage, rel, path in shapes:
            with self.subTest(stage=stage, field=".".join(path)):
                files = copy.deepcopy(FIXTURES[stage]["run"])
                node = files[rel]
                for key in path[:-1]:
                    node = node[key]
                del node[path[-1]]
                self.assertEqual(self.decision(stage, files), "NO_GO")

    def test_no_run_is_no_go(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                eng = Engagement(self.root / f"none-{stage}")
                verdict = evaluate(eng, stage)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertEqual(verdict.checks[0].id, "run.open")

    def test_legacy_fixed_path_evidence_is_no_go(self):
        """The reproduction: hand-written files at the old fixed paths, no tool run,
        no run record. On main these pass. A migrated gate must refuse every one."""
        eng = Engagement(self.root / "legacy")
        for files in LEGACY.values():
            for rel, content in files.items():
                eng.write(f"artifacts/{rel}", content)
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                verdict = evaluate(eng, stage)
                self.assertEqual(verdict.decision(), "NO_GO")
                self.assertEqual(verdict.checks[0].id, "run.open")

    def test_all_fourteen_stages_have_evaluators_and_legacy_common_is_gone(self):
        """All 14 stages now run through gatecore; stages/_lib/gate_common.py is retired."""
        self.assertEqual(MIGRATED, list(range(1, 15)))
        self.assertEqual(UNMIGRATED, [])
        for stage in range(1, 15):
            self.assertTrue(gatecore.has_evaluator(stage), f"stage {stage} lacks evaluator")
        self.assertFalse((ROOT / "stages" / "_lib" / "gate_common.py").exists())
        self.assertFalse(hasattr(cli, "_legacy_gate"))

    def test_a_stage_without_an_evaluator_still_fails_closed(self):
        eng, run_id = self.build(99, {"x.json": {}})
        self.assertFalse(gatecore.has_evaluator(99))
        verdict = evaluate(eng, 99, run_id)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("stage.99.evaluator", failed_ids(verdict))

    def test_every_migrated_stage_has_one_gate(self):
        """A stage with an evaluator must not keep a second, older gate on disk.
        Running stages/NN/gate.py directly has to give the same verdict as the CLI."""
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                entry = next((ROOT / "stages").glob(f"{stage:02d}-*/gate.py"))
                src = entry.read_text()
                self.assertIn(f"gatecli.main({stage})", src)
                self.assertNotIn("failures.append", src, f"{entry} still holds a gate of its own")

    def test_gate_entry_point_prints_the_verdict(self):
        for stage in MIGRATED:
            with self.subTest(stage=stage):
                eng, run_id = self.engagement(stage)
                entry = next((ROOT / "stages").glob(f"{stage:02d}-*/gate.py"))
                res = subprocess.run([PY, "-B", str(entry), "--engagement-dir", str(eng.dir),
                                      "--run", run_id], capture_output=True, text=True)
                self.assertEqual(res.stderr, "")
                out = json.loads(res.stdout)
                self.assertEqual(out["run_id"], run_id)
                self.assertEqual(sorted(out), ["checks", "decision", "details", "dry_run",
                                              "evidence", "failures", "run_id", "warnings"])
                self.assertEqual(res.returncode, 0 if out["decision"] == "GO" else 1)
        eng, _ = self.engagement(4)
        entry = next((ROOT / "stages").glob("04-*/gate.py"))
        missing = subprocess.run([PY, "-B", str(entry), "--engagement-dir", str(eng.dir),
                                  "--run", "19990101T000000Z-s04-000000"],
                                 capture_output=True, text=True)
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(json.loads(missing.stdout)["decision"], "NO_GO")

if __name__ == "__main__":
    unittest.main()
