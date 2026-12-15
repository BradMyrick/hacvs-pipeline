"""What the build-time proof asks of a tool's report, beyond its exit code.

    usage: check_outputs.py WHAT FILE [ARG]

WHAT is build-info (ARG: the compiler), storage-layout, slither, mythril (ARG: the exit code),
smtchecker, kontrol-build or kontrol-prove. Exits 0, printing nothing, when the report shows the
tool did its work with the compiler under proof; else prints why not and exits 1. The last four
read the report through the pipeline's own readers, from the lib/ that HACVSP_LIB names, as the
gates do.

A clean report and a tool that did nothing can look alike. Mythril writes the same 47 bytes for
a clean contract, for one analysed with a solver given a millisecond, and for an analysis
stopped at once, and writes nothing to its log at any level (both captured 2026-12-15). Slither
exits non-zero when it finds something, and every result of its report carries elements. So each
check asks for what only a real run writes: the compiler's name, a state variable's slot, a
finding the project planted (src/Probe.sol, src/Counter.sol).
"""
import json
import os
import sys
from pathlib import Path

PLANTED_FILE = "src/Probe.sol"
PLANTED_FUNCTIONS = {"destroy", "addUnchecked"}


def build_info(directory: Path, version: str) -> str:
    files = sorted(Path(directory).glob("*.json"))
    if not files:
        return f"no build-info JSON under {directory}"
    other = [f.name for f in files if json.loads(f.read_text()).get("solcVersion") != version]
    if other:
        return f"the build-info of {', '.join(other)} names another compiler than {version}"
    return ""


def storage_layout(report: dict) -> str:
    if not any(slot.get("label") == "number" for slot in report.get("storage") or []):
        return "the layout lists no `number` of Counter"
    return ""


def slither_reported(report: dict) -> str:
    if report.get("success") is not True:
        return "the report does not say success"
    for finding in (report.get("results") or {}).get("detectors") or []:
        if finding.get("check") == "suicidal" and finding.get("impact") == "High" and any(
                element.get("type") == "function" and element.get("name") == "destroy"
                and (element.get("source_mapping") or {}).get("filename_relative") == PLANTED_FILE
                for element in finding.get("elements") or []):
            return ""
    return f"slither did not report Probe.destroy() ({PLANTED_FILE}) as suicidal"


def mythril_reported(report: dict, exit_code: int | None) -> str:
    """`report` is what hacvsp.mythril.parse_report returns."""
    if not report["success"]:
        return f"the report says success is false: {report['error']}"
    found = {issue["function"].split("(")[0] for issue in report["issues"] if issue.get("file") == PLANTED_FILE}
    missing = PLANTED_FUNCTIONS - found
    if missing:
        return "mythril reported nothing in " + ", ".join(f"{name}()" for name in sorted(missing))
    if exit_code is not None and exit_code != 1:
        return (f"mythril exited {exit_code} with {len(report['issues'])} issue(s): "
                "it exits 1 when it reports one")
    return ""


def smtchecker_reported(report: dict) -> str:
    """`report` is what hacvsp.smtchecker.parse_output returns."""
    if report["solver_unavailable"] or report["misconfigured"]:
        return "no solver was found, or the checker was misconfigured"
    if not [v for v in report["violations"]
            if v.get("file") == "src/Counter.sol" and v.get("what", "").startswith("Overflow")]:
        return "the SMTChecker reported no overflow in src/Counter.sol"
    return ""


def kontrol_built(report: str | None) -> str:
    """`report` is what hacvsp.kontrol.parse_build returns."""
    return "" if report is None else f"kontrol build did not succeed: {report}"


def kontrol_proved(report: dict) -> str:
    """`report` is what hacvsp.kontrol.parse_prove returns."""
    if report["failures"] is not None:
        return f"kontrol prove counted failure nodes: {report['failures']}"
    markers = report["markers"]
    passed = [proof for verdict, proof in markers if verdict == "PASSED" and ".test_Proof_setThenRead(" in proof]
    if len(markers) != 1 or len(passed) != 1:
        said = "; ".join(f"{verdict} {proof}" for verdict, proof in markers) or "nothing"
        return f"kontrol prove printed no single passing line for test_Proof_setThenRead: {said}"
    return ""


PLAIN = {"storage-layout": storage_layout, "slither": slither_reported}
READ = ("mythril", "smtchecker", "kontrol-build", "kontrol-prove")


def through_the_pipeline(what: str, path: Path, arg: str | None) -> str:
    lib = os.environ.get("HACVSP_LIB")
    if not lib:
        raise ValueError("HACVSP_LIB does not name the pipeline's lib/, so the report cannot be read")
    sys.path.insert(0, lib)
    from hacvsp.evidence import EvidenceError
    try:
        text = path.read_text()
        if what == "mythril":
            from hacvsp import mythril
            return mythril_reported(mythril.parse_report(text), None if arg is None else int(arg))
        if what == "smtchecker":
            from hacvsp import smtchecker
            return smtchecker_reported(smtchecker.parse_output(text))
        from hacvsp import kontrol
        if what == "kontrol-build":
            return kontrol_built(kontrol.parse_build(text))
        return kontrol_proved(kontrol.parse_prove(text))
    except EvidenceError as exc:
        return str(exc)


def main(argv: list[str]) -> int:
    what, path = argv[1], Path(argv[2])
    arg = argv[3] if len(argv) > 3 else None
    try:
        if what == "build-info":
            why = build_info(path, arg)
        elif what in PLAIN:
            why = PLAIN[what](json.loads(path.read_text()))
        elif what in READ:
            why = through_the_pipeline(what, path, arg)
        else:
            print(f"check_outputs.py knows no check named {what!r}")
            return 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        why = f"the report could not be read as {what}: {type(exc).__name__}: {exc}"
    if why:
        print(why)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
