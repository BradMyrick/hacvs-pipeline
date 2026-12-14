"""Stage 1 gate: supply chain and dependency hygiene.

Every count comes from the tool's own report. The runner records what it found
(manifests.json) and exits; this gate applies the rules. A finding is waived only
by a suppression the auditor ratified for this commit, and only when that
suppression names the tool, the finding and the file.

Trivy's report is read in the shape trivy writes (tests/fixtures/trivy-0.76.2):
`Results` is there with findings and absent without, so the report is known by
its other keys and by the trivy version that wrote it, which must be the pin.
"""
from __future__ import annotations

from .. import evidence as ev
from .. import spec
from .. import governance
from ..gatecore import Collector

REQUIRED = ("sbom.cyclonedx.json", "trivy-results.json", "submodule-status.txt",
            "manifests.json", "dependency-checksums.sha256")
BLOCKING = ("critical", "high", "medium")
NPM_SEVERITIES = ("critical", "high", "moderate")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "bun.lock", "bun.lockb")


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _submodules(c: Collector, run: ev.Run, m: dict) -> None:
    count = m.get("submodules")

    def recorded():
        if not _int(count):
            raise ev.EvidenceError(f"submodules count is {count!r}")
        return True

    if not c.check("manifests.submodules", recorded):
        return
    work = run.meta.get("work")
    listed = work.get("submodules") if isinstance(work, dict) else None
    if isinstance(listed, list):
        # The CLI asked git the same question for the run's copy
        # (lib/hacvsp/workcopy.py), and its record names every submodule under the
        # project directory. The count the runner wrote is held against that record.
        paths = [str(s.get("path")) for s in listed if isinstance(s, dict)]
        top = [p for p in paths if not any(p != q and p.startswith(q + "/") for q in paths)]
        c.add("submodules.counted", count == len(top),
              f"manifests.json counts {count} submodule(s); the run's copy record lists "
              f"{len(top)} under the project directory: {top[:5]}")
    if count == 0:
        c.add("submodules.pinned", True, passed="no git submodules are declared")
        return
    lines = [ln for ln in run.text("submodule-status.txt").splitlines() if ln.strip()]
    # `git submodule status` starts a clean line with a space; -, + and U are faults.
    bad = [ln for ln in lines if ln[:1] != " "]
    c.add("submodules.pinned", len(lines) == count and not bad,
          f"{count} submodules declared, {len(lines)} status lines, {len(bad)} not at the "
          f"recorded commit: {[ln.split()[-1] for ln in bad[:3]]}")


def _lockfiles(c: Collector, m: dict) -> None:
    found = m.get("lockfiles")
    if not c.is_list("manifests.lockfiles", found):
        return
    required = []
    if m.get("npm") and (m.get("npm_dependencies") or 0) > 0:
        required.append(("package.json", NPM_LOCKS))
    if m.get("cargo"):
        required.append(("Cargo.toml", ("Cargo.lock",)))
    missing = [f"{manifest} without any of {', '.join(locks)}"
               for manifest, locks in required if not any(lock in found for lock in locks)]
    c.add("deps.locked", not missing, "; ".join(missing))
    c.note("lockfiles", found)


def trivy_results(data, pinned: str) -> list[dict]:
    """The `Results` of a trivy report, after checking that it is one.

    trivy 0.76.2 leaves `Results` out when it found nothing, so an absent key is
    no results and not a broken report (tests/fixtures/trivy-0.76.2). What makes
    an object a report is what trivy always writes: SchemaVersion 2, an
    ArtifactType, and its own version, which has to be the pinned one. An empty
    object, or a report by another trivy, is refused.
    """
    if not isinstance(data, dict):
        raise ev.EvidenceError("trivy-results.json is not a JSON object")
    if data.get("SchemaVersion") != 2:
        raise ev.EvidenceError(
            f"trivy-results.json has SchemaVersion {data.get('SchemaVersion')!r}, not 2")
    if not isinstance(data.get("ArtifactType"), str) or not data["ArtifactType"].strip():
        raise ev.EvidenceError("trivy-results.json names no ArtifactType")
    trivy = data.get("Trivy")
    version = trivy.get("Version") if isinstance(trivy, dict) else None
    if version != pinned:
        raise ev.EvidenceError(
            f"trivy-results.json was written by trivy {version!r}, and the pin is {pinned!r}")
    if "Results" not in data:
        return []
    results = data["Results"]
    if not isinstance(results, list) or any(not isinstance(r, dict) for r in results):
        raise ev.EvidenceError("trivy-results.json: Results is not a list of objects")
    return results


def _trivy(c: Collector, run: ev.Run, waived) -> None:
    def unreviewed():
        pinned = spec.load_pins().get("TRIVY_VERSION")
        results = trivy_results(run.json("trivy-results.json"), pinned)
        seen, bad, open_ = 0, {}, []
        for result in results:
            for vuln in (result.get("Vulnerabilities") or []):
                seen += 1
                severity = str(vuln.get("Severity") or "").lower()
                if severity in BLOCKING and not waived(
                        "trivy", str(vuln.get("VulnerabilityID")),
                        package=str(vuln.get("PkgName") or "")):
                    bad[severity] = bad.get(severity, 0) + 1
                    open_.append(f"{vuln.get('VulnerabilityID')} ({vuln.get('PkgName')}, {severity})")
        return seen, bad, open_

    def check():
        seen, bad, open_ = unreviewed()
        found = f"unreviewed CVEs: {bad} of {seen} reported by trivy"
        # A failure names the advisories, so nobody has to open the report to act.
        return not bad, found + ": " + "; ".join(open_[:5]), found

    c.check("cve.unreviewed", check)


def _npm(c: Collector, run: ev.Run, m: dict, waived) -> None:
    if not m.get("npm"):
        c.add("npm.unreviewed", True, passed="no npm project")
        return
    audit = c.json("npm-audit.json")
    if audit is None or not c.is_dict("npm.shape", audit):
        return
    vulns = audit.get("vulnerabilities")
    if not c.is_dict("npm.vulnerabilities", vulns):
        return
    bad = {}
    for name, info in vulns.items():
        severity = str(info.get("severity") or "").lower() if isinstance(info, dict) else ""
        if severity in NPM_SEVERITIES and not waived("npm-audit", name, package=name):
            bad[severity] = bad.get(severity, 0) + 1
    c.add("npm.unreviewed", not bad,
          f"unreviewed npm advisories: {bad} of {len(vulns)} packages reported")


def _cargo(c: Collector, run: ev.Run, m: dict, waived) -> None:
    if not m.get("cargo"):
        c.add("cargo.unreviewed", True, passed="no Cargo project")
        return
    audit = c.json("cargo-audit.json")
    if audit is None or not c.is_dict("cargo.shape", audit):
        return
    listed = (audit.get("vulnerabilities") or {}).get("list") \
        if isinstance(audit.get("vulnerabilities"), dict) else None
    if not c.is_list("cargo.list", listed):
        return
    open_ids = []
    for item in listed:
        advisory = item.get("advisory") if isinstance(item, dict) else None
        if not isinstance(advisory, dict):
            open_ids.append("?");
            continue
        advisory_id = str(advisory.get("id") or "?")
        package = str(advisory.get("package") or "")
        if not waived("cargo-audit", advisory_id, package=package):
            open_ids.append(advisory_id)
    # Every listed RustSec advisory is a vulnerability or an unsound crate.
    # Unmaintained crates are reported separately, under warnings, and do not count.
    c.add("cargo.unreviewed", not open_ids,
          f"unreviewed RustSec advisories: {open_ids[:5]}")


def _sbom(c: Collector, run: ev.Run) -> None:
    def ok():
        sbom = run.json("sbom.cyclonedx.json")
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("specVersion"):
            raise ev.EvidenceError("sbom.cyclonedx.json is not a CycloneDX bill of materials")
        if not isinstance(sbom.get("components"), list):
            raise ev.EvidenceError("sbom.cyclonedx.json has no components list")
        return True

    c.check("sbom.cyclonedx", ok)


def _checksums(c: Collector, run: ev.Run, m: dict) -> None:
    def ok():
        lines = [ln for ln in run.text("dependency-checksums.sha256").splitlines() if ln.strip()]
        if m.get("dependency_roots"):
            if not lines:
                raise ev.EvidenceError("dependencies exist but none is checksummed")
        malformed = [ln for ln in lines if not _is_checksum_line(ln)]
        if malformed:
            raise ev.EvidenceError(f"malformed checksum lines: {malformed[:2]}")
        return True

    c.check("deps.checksummed", ok)
    c.note("checksummed_files", len(run.text("dependency-checksums.sha256").splitlines()))


def _is_checksum_line(line: str) -> bool:
    digest, _, path = line.partition("  ")
    return len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest) and bool(path.strip())


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    entries = governance.load_suppressions(c, run)
    manifests = c.json("manifests.json")
    if manifests is None or not c.is_dict("manifests.shape", manifests):
        return
    if not c.check("manifests.npm_dependencies", lambda: _int(manifests.get("npm_dependencies"))):
        return
    ratified = governance.ratified(c, run, entries or [])

    def waived(tool: str, finding_id: str, file: str | None = None,
               package: str | None = None) -> bool:
        return ratified and any(
            governance.covers(e, tool=tool, finding_id=finding_id, file=file, package=package)
            for e in entries)

    _submodules(c, run, manifests)
    _lockfiles(c, manifests)
    _trivy(c, run, waived)
    _npm(c, run, manifests, waived)
    _cargo(c, run, manifests, waived)
    _sbom(c, run)
    _checksums(c, run, manifests)
