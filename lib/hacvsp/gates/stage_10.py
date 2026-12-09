"""Stage 10 gate: stateful fuzzing.

forge is read from its own JSON. For each invariant test: Success, at least
the runs and depth SPEC sets for it (a shorter campaign is a dry run), and
the handlers must have worked. Every function forge lists must have gone
through at least once, not only reverted. Every handler function a listed
contract declares must have been called.

forge lists only the handlers it was bound to, so a contract that was never
bound is not in its report. One under the tests whose name says handler is
named in a warning when forge never called it.

medusa is read from its report text. It has no JSON: each test it announced
must have one verdict after its stop marker, none may be [FAILED] anywhere in
the report, its summary line must agree with the verdicts, at least one test
must be a Property Test, and the report must say the test limit was reached
(without that line the campaign stopped early, which is a dry run).

echidna is refused by name. echidna 2.4.0 will not run without
crytic-compile on the PATH, and it wrote nothing here, so none of its output
has been captured and there is no reader for its report. An intake that declares it
is NO_GO (tests/fixtures/echidna-2.4.0).

Not checked here, because no artifact can show it: ghost variable trackers,
ghost actors and reentrancy sets. Those are the reviewer's to assess.

Artifacts the runner must seal for this gate (names are this gate's contract).
The runner on this branch does not do any of this yet:
  invariant-results.ndjson  forge test --match-contract Invariant ... --json
  out/build-info/*.json     from the same invocation, with --build-info
  medusa-report.txt         the text medusa writes to stdout
and tools.ndjson names the tools "forge" and "medusa".

In Foundry 1.9.0 a campaign's run count is the `invariant.runs` config key.
No command-line flag sets it: `--fuzz-runs` leaves the campaign at its
default of 256 runs. The runner must set FOUNDRY_INVARIANT_RUNS, which changes
nothing in the client's checkout. forge reports the runs it made, and this gate
reads that number, not what the runner asked for.
"""
from __future__ import annotations

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import forge
from .. import medusa
from .. import solast
from .. import spec
from ..gatecore import Collector

ENGINES = ("forge", "echidna", "medusa")
# The engines whose report this evaluator reads from captured output, and why
# each of the others is refused.
READ = ("forge", "medusa")
NO_READER = {
    "echidna": "echidna 2.4.0 will not run without crytic-compile on the PATH, and it "
               "wrote nothing here, so no output of it has been captured",
}
FORGE_RESULTS = "invariant-results.ndjson"
MEDUSA_REPORT = "medusa-report.txt"
# SPEC stage 10 gives the forge engine's runs and depth under this entry.
FORGE_IN_SPEC = "Foundry Invariant Engine"


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def targets() -> tuple[int, int]:
    """(runs, depth) SPEC sets for the forge invariant engine."""
    for tool in spec.stage_by_order(10)["software"]:
        if tool.get("name") == FORGE_IN_SPEC:
            runs, depth = (tool.get("config") or {}).get("runs"), (tool.get("config") or {}).get("depth")
            if _count(runs) and _count(depth) and runs > 0 and depth > 0:
                return runs, depth
            raise ev.EvidenceError(
                f"SPEC.json stage 10 gives {FORGE_IN_SPEC} runs {runs!r} and depth {depth!r}")
    raise ev.EvidenceError(f"SPEC.json stage 10 lists no software named {FORGE_IN_SPEC}")


def _ran(c: Collector, run: ev.Run, engine: str) -> None:
    """The engine ran in this run and every call of it exited 0. A tolerated
    failure does not count: a fuzzer that crashed fuzzed nothing."""
    calls = [t for t in run.tools() if str(t.get("name", "?")) == engine]
    bad = [t.get("exit") for t in calls if t.get("exit") != 0]
    c.add(f"fuzz.{engine}.ran", bool(calls) and not bad,
          f"{engine} did not run in this run" if not calls
          else f"{engine} exited {bad[:3]} on {len(bad)} of {len(calls)} call(s)")


def _unwired(c: Collector, build: solast.Build, listed: dict) -> None:
    """Name, as a warning, each contract under the tests whose name says
    handler, that declares handler functions and that forge never called."""
    quiet = []
    for source, node in build.items():
        name = str(node.get("name") or "")
        if "handler" not in name.lower() or source.split("/", 1)[0] not in ("test", "tests"):
            continue
        if (source, name) in listed or not solast.handler_functions(node, build):
            continue
        quiet.append(f"{name} ({source})")
    if quiet:
        c.add("fuzz.forge.handlers_bound", False,
              "forge called no function of " + "; ".join(quiet[:3])
              + ". If these are handlers, they are not bound", blocking=False)


def _campaigns(c: Collector, campaigns: list[dict], build: solast.Build,
               min_runs: int, min_depth: int) -> None:
    """Judge each campaign's effort and the handlers forge lists."""
    problems = []
    through_total = 0
    listed: dict[tuple[str, str], set[str]] = {}
    for record in campaigns:
        name = f"{record['contract']}.{record['test']}"
        campaign = c.parse(f"fuzz.forge.campaign:{name}",
                           lambda record=record, name=name: forge.invariant_campaign(
                               record, f"{FORGE_RESULTS}: {name}"))
        if campaign is None:
            continue
        runs, calls = campaign["runs"], campaign["calls"]
        depth = calls / runs if runs else 0.0
        c.note(f"campaign:{name}", {"runs": runs, "calls": calls, "reverts": campaign["reverts"],
                                    "depth": depth})
        if runs < min_runs or depth < min_depth:
            c.dry_run.append(
                f"the invariant campaign {name} ran {runs} runs at depth {depth:g}; "
                f"SPEC stage 10 asks for {min_runs} at {min_depth}")
        for key, counts in campaign["metrics"].items():
            path, _, rest = key.rpartition(":")
            contract, _, function = rest.partition(".")
            through = counts["calls"] - counts["reverts"] - counts["discards"]
            if through <= 0:
                problems.append(
                    f"{key}: called {counts['calls']} time(s) and never gone through "
                    f"({counts['reverts']} reverted, {counts['discards']} discarded)")
            through_total += max(through, 0)
            listed.setdefault((solast.normalize(path), contract), set()).add(function)
    for (path, contract), functions in sorted(listed.items()):
        node = build.resolve(contract, path)
        if node is None:
            problems.append(f"handler contract {contract} ({path}) is not in the sealed build-info")
            continue
        never = [f for f in solast.handler_functions(node, build) if f not in functions]
        if never:
            problems.append(f"{contract} declares handler(s) forge never called: {never}")
    c.add("fuzz.forge.handlers", not problems and through_total > 0,
          "; ".join(problems[:3]) if problems
          else "no handler call went through in any campaign")
    _unwired(c, build, listed)


def _forge(c: Collector, run: ev.Run) -> None:
    raw = c.text(FORGE_RESULTS)
    if raw is None:
        return
    records = c.parse("fuzz.forge.results",
                      lambda: forge.parse_results_full(raw, FORGE_RESULTS))
    if records is None:
        return
    c.add("fuzz.forge.tests", *forge.suite_ok(records, "invariant"))
    campaigns = [r for r in records if r["kind"] == "Invariant"]
    c.add("fuzz.forge.invariants", bool(campaigns),
          f"no invariant test among the {len(records)} test(s) forge ran")
    if not campaigns or not c.files(solast.BUILD_INFO):
        return
    build = c.parse("fuzz.forge.build_info", lambda: solast.Build(solast.load_build_infos(run)))
    target = c.parse("fuzz.forge.targets", targets)
    if build is None or target is None:
        return
    _campaigns(c, campaigns, build, *target)


def _medusa(c: Collector, run: ev.Run) -> None:
    raw = c.text(MEDUSA_REPORT)
    if raw is None:
        return
    report = c.parse("fuzz.medusa.report", lambda: medusa.parse_report(raw, MEDUSA_REPORT))
    if report is None:
        return
    c.add("fuzz.medusa.no_error", not report["errors"], "; ".join(report["errors"][:3]))
    c.add("fuzz.medusa.stopped", report["stopped"],
          f'the report has no "{medusa.STOP}" line: the campaign did not finish')
    announced, final = report["announced"], report["final"]
    c.add("fuzz.medusa.tests", bool(announced), "medusa announced no test")
    judged = [named for _, named in final]
    missing = [t for t in dict.fromkeys(announced) if t not in judged]
    unannounced = sorted({t for t in judged if t not in announced})
    twice = sorted({t for t in judged if judged.count(t) > 1})
    c.add("fuzz.medusa.verdicts", bool(announced) and not missing and not unannounced and not twice,
          f"{len(missing)} test(s) medusa announced have no verdict, for example {missing[:2]}; "
          f"{len(unannounced)} verdict(s) go to a test it never announced, for example "
          f"{unannounced[:2]}; {len(twice)} test(s) have more than one verdict")
    failed = sorted(set(report["failed_anywhere"]))
    c.add("fuzz.medusa.none_failed", bool(announced) and not failed and not report["other_failures"],
          f"{len(failed)} medusa test(s) failed: " + "; ".join(failed[:3])
          + ("" if not report["other_failures"] else
             "; [FAILED] lines that are not about a test: " + "; ".join(report["other_failures"][:2])))
    # The summary line counts the final block, so it is compared with that.
    passed = sum(1 for verdict, _ in final if verdict == "PASSED")
    failed_final = sum(1 for verdict, _ in final if verdict == "FAILED")
    counted = (passed, failed_final)
    c.add("fuzz.medusa.summary", bool(announced) and report["summary"] == counted,
          f"the summary line counts {report['summary']} (passed, failed); the final "
          f"verdicts count {counted}")
    properties = [t for t in announced if t.startswith("Property Test: ")]
    c.add("fuzz.medusa.property", bool(properties),
          f"no property test among the {len(announced)} test(s) medusa ran. An assertion "
          f"test shows that no call tripped an assertion. It is not a stated invariant")
    if report["stopped"] and not report["at_limit"]:
        c.dry_run.append("medusa stopped before reaching its test limit: its report has no "
                         f'"{medusa.AT_LIMIT}" line')
    c.note("medusa", {"tests": len(announced), "properties": len(properties),
                      "passed": passed, "failed": len(failed),
                      "calls": report["calls"], "elapsed_s": report["elapsed_s"]})


def evaluate(c: Collector, run: ev.Run) -> None:
    declared = (eng_mod.load_meta(run.eng).get("applicability") or {}).get("fuzz_engines")
    if not c.is_list("intake.fuzz_engines", declared):
        return
    c.add("intake.fuzz_engines_declared", bool(declared), "no fuzzing engine is declared")
    unknown = [e for e in declared if e not in ENGINES]
    c.add("intake.fuzz_engines_known", not unknown, f"unknown fuzzing engines: {unknown}")
    ran = sorted({str(t.get("name", "?")) for t in run.tools()} & set(ENGINES))
    undeclared = [e for e in ran if e not in declared]
    c.add("intake.fuzz_engines_ran_are_declared", not undeclared,
          f"{undeclared} ran but the intake does not declare it, so nothing it found is judged")
    unread = [e for e in declared if e in ENGINES and e not in READ]
    c.add("fuzz.engines.read", not unread,
          "declared and not read: " + "; ".join(f"{e}: {NO_READER[e]}" for e in unread)
          + ". This evaluator cannot judge what they found")
    c.note("engines", {"declared": declared, "ran": ran,
                       "read": [e for e in declared if e in READ]})
    if "forge" in declared:
        _forge(c, run)
        _ran(c, run, "forge")
    if "medusa" in declared:
        _medusa(c, run)
        _ran(c, run, "medusa")
