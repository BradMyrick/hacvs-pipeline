"""Stage 10 gate: stateful fuzzing.

forge is read from its own JSON. For each invariant test: Success, at least
the runs and depth SPEC sets for it (a shorter campaign is a dry run), and
the handlers must have worked. Every function forge lists must have gone
through at least once, not only reverted. Every handler function a listed
contract declares must have been called.

forge lists only the handlers it was bound to, so a contract that was never
bound is not in its report. One under the tests whose name says handler is
named in a warning when forge never called it.

medusa is read from its report text and from the config it ran with. The
report has no JSON: each test it announced must have one verdict after its
stop marker, none may be [FAILED] anywhere in the report, its summary line
must agree with the verdicts, at least one test must be a Property Test, and
the report must say the test limit was reached (without that line the
campaign stopped early, which is a dry run). The report shows neither the
limit medusa was given nor its targets, so the config carries those: a
platform medusa 1.5.1 supports, at least one target contract, every contract
the report names among the targets, and a test limit at least SPEC's.

SPEC sets the least number of tests a campaign of echidna or medusa may run
and still be evidence (minimum_limit). A config below it makes the run a dry
run.

echidna is read from what --format json writes, which is not JSON alone: a
run of log lines, one JSON object, and sometimes a WARNING after it. The JSON
carries no verdict. Its `success` is true when a property was falsified. Every
test is named "name". A falsified property ends as status "shrinking", and its
name is in one log line. So: each test must end "fuzzing" with no reason and
no call sequence; the last log line must count the same tests and failures as
the JSON; the config must say property mode and the same test limit as the
report ran; and the report must say the test limit was reached. A campaign
stopped by its clock is a dry run. echidna exits 0 and writes `success: true`
for one of those. A status other than "fuzzing" and "shrinking" is refused
until it has been captured.

Not checked here, because no artifact can show it: ghost variable trackers,
ghost actors and reentrancy sets. Those are the reviewer's to assess.

Artifacts the runner seals for this gate (names are this gate's contract). The first
two always; the rest for each engine engagement.json declares in fuzz_engines:
  invariant-results.ndjson  forge test --match-contract Invariant ... --json
  out/build-info/*.json     from the same invocation, with --build-info
  medusa-report.txt         the text medusa writes to stdout
  medusa-config.json        the config medusa ran with
  echidna-report.txt        what echidna writes to stdout with --format json
  echidna-config.yaml       the config echidna ran with
and tools.ndjson names the tools "forge", "medusa" and "echidna".

In Foundry 1.9.0 a campaign's run count is the `invariant.runs` config key.
No command-line flag sets it: `--fuzz-runs` leaves the campaign at its
default of 256 runs. The runner must set FOUNDRY_INVARIANT_RUNS, which changes
nothing in the client's checkout. forge reports the runs it made, and this gate
reads that number, not what the runner asked for.
"""
from __future__ import annotations

import json

from .. import engagement as eng_mod
from .. import echidna
from .. import evidence as ev
from .. import forge
from .. import medusa
from .. import solast
from .. import spec
from ..gatecore import Collector

ENGINES = ("forge", "echidna", "medusa")
# Every engine this evaluator knows is read from captured output. One added to
# ENGINES without a reader is refused by name, so it goes in READ with a reader.
READ = ("forge", "medusa", "echidna")
NO_READER: dict[str, str] = {}
FORGE_RESULTS = "invariant-results.ndjson"
MEDUSA_REPORT = "medusa-report.txt"
MEDUSA_CONFIG = "medusa-config.json"
# The compilation platforms medusa 1.5.1 has (`medusa init` names them).
PLATFORMS = ("solc", "crytic-compile")
# Engine, and the name SPEC's stage 10 gives its software entry.
IN_SPEC = {"echidna": "Echidna", "medusa": "Medusa"}
ECHIDNA_REPORT = "echidna-report.txt"
ECHIDNA_CONFIG = "echidna-config.yaml"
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


def minimum_limit(engine: str) -> int:
    """The least number of tests SPEC lets a campaign of `engine` run."""
    named = IN_SPEC[engine]
    for tool in spec.stage_by_order(10)["software"]:
        if tool.get("name") == named:
            limit = (tool.get("config") or {}).get("testLimit")
            if _count(limit) and limit > 0:
                return limit
            raise ev.EvidenceError(f"SPEC.json stage 10 gives {named} a test limit of {limit!r}")
    raise ev.EvidenceError(f"SPEC.json stage 10 lists no software named {named}")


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


def _asked_of_medusa(c: Collector, run: ev.Run):
    """What medusa was asked to do, from the config it ran with. Its report
    shows neither the limit it was given nor its targets."""
    raw = c.text(MEDUSA_CONFIG)
    if raw is None:
        return None

    def parsed():
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise ev.EvidenceError(f"{MEDUSA_CONFIG} is not JSON: {exc}") from exc
        fuzzing = data.get("fuzzing") if isinstance(data, dict) else None
        compilation = data.get("compilation") if isinstance(data, dict) else None
        if not isinstance(fuzzing, dict) or not isinstance(compilation, dict):
            raise ev.EvidenceError(f"{MEDUSA_CONFIG} has no fuzzing and compilation objects")
        limit, targets = fuzzing.get("testLimit"), fuzzing.get("targetContracts")
        if not _count(limit) or limit <= 0:
            raise ev.EvidenceError(
                f"{MEDUSA_CONFIG}: fuzzing.testLimit is {limit!r}, not a positive count")
        if not isinstance(targets, list) or not targets or any(
                not isinstance(t, str) or not t.strip() for t in targets):
            raise ev.EvidenceError(
                f"{MEDUSA_CONFIG}: fuzzing.targetContracts is not a list of contract names")
        platform = compilation.get("platform")
        if not isinstance(platform, str) or not platform:
            raise ev.EvidenceError(f"{MEDUSA_CONFIG}: compilation.platform is {platform!r}")
        return {"test_limit": limit, "targets": [t.strip() for t in targets], "platform": platform}

    return c.parse("fuzz.medusa.config", parsed)


def _medusa(c: Collector, run: ev.Run) -> None:
    raw, asked = c.text(MEDUSA_REPORT), _asked_of_medusa(c, run)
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
    if asked is not None:
        _medusa_asked(c, asked, announced)
    if report["stopped"] and not report["at_limit"]:
        c.dry_run.append("medusa stopped before reaching its test limit: its report has no "
                         f'"{medusa.AT_LIMIT}" line')
    c.note("medusa", {"tests": len(announced), "properties": len(properties),
                      "passed": passed, "failed": len(failed),
                      "calls": report["calls"], "elapsed_s": report["elapsed_s"],
                      "test_limit": asked["test_limit"] if asked else None,
                      "targets": asked["targets"] if asked else None,
                      "platform": asked["platform"] if asked else None})


def _medusa_asked(c: Collector, asked: dict, announced: list) -> None:
    """The config against SPEC and against the report."""
    c.add("fuzz.medusa.platform", asked["platform"] in PLATFORMS,
          f"medusa 1.5.1 compiles through {' and '.join(PLATFORMS)}, not {asked['platform']!r}")
    minimum = c.parse("fuzz.medusa.target", lambda: minimum_limit("medusa"))
    if minimum is not None and asked["test_limit"] < minimum:
        c.dry_run.append(f"medusa was configured for {asked['test_limit']} test(s); SPEC stage 10 "
                         f"asks for at least {minimum}")
    # A test is "<Kind> Test: <Contract>.<signature>".
    contracts = {named.split(": ", 1)[1].split(".", 1)[0] for named in announced}
    strangers = sorted(contracts - set(asked["targets"]))
    c.add("fuzz.medusa.targets", bool(announced) and not strangers,
          f"the report names contract(s) that are not targets in {MEDUSA_CONFIG}: {strangers[:3]}")


def _echidna(c: Collector, run: ev.Run) -> None:
    raw, config = c.text(ECHIDNA_REPORT), c.text(ECHIDNA_CONFIG)
    if raw is None or config is None:
        return
    report = c.parse("fuzz.echidna.report", lambda: echidna.parse_report(raw, ECHIDNA_REPORT))
    settings = c.parse("fuzz.echidna.config", lambda: echidna.parse_config(config, ECHIDNA_CONFIG))
    if report is None or settings is None:
        return
    error = report["error"]
    c.add("fuzz.echidna.no_error", error is None,
          f"echidna reported an error: {json.dumps(error)[:200]}")
    failed, names, counts = report["failed"], report["falsified"], report["counts"]
    total = report["held"] + len(failed)
    c.add("fuzz.echidna.tests", total > 0, "echidna ran no test")
    c.add("fuzz.echidna.property_mode", settings["testMode"] == "property",
          f"echidna ran in {settings['testMode']!r} mode. There its tests are the compiler's "
          f"inserted checks, which carry no name. Stage 10 needs property mode")
    for n, how in enumerate(failed):
        how["name"] = names[n] if n < len(names) else "an unnamed test"
    c.add("fuzz.echidna.none_failed", total > 0 and not failed and not names,
          "; ".join(f"{how['name']} ({how['reason']}, first call {how['first_call']})"
                    for how in failed[:3])
          or f"{len(names)} test(s) were falsified: {names[:3]}")
    # The log line and the JSON are two accounts of one run. They must agree.
    c.add("fuzz.echidna.counts_agree",
          counts is not None and counts[1] == total and counts[0] == len(failed),
          f"the last status line counts {counts} (failed, tests, ran, limit); the JSON holds "
          f"{len(failed)} failed of {total}")
    ran, limit = (counts[2], counts[3]) if counts else (0, 0)
    c.add("fuzz.echidna.config_agrees", counts is not None and limit == int(settings["testLimit"]),
          f"the report ran against a test limit of {limit}; the config says {settings['testLimit']}")
    minimum = c.parse("fuzz.echidna.target", lambda: minimum_limit("echidna"))
    if minimum is not None and int(settings["testLimit"]) < minimum:
        c.dry_run.append(f"echidna was configured for {settings['testLimit']} test(s); SPEC "
                         f"stage 10 asks for at least {minimum}")
    if counts is not None and (ran < limit or not report["at_limit"]):
        c.dry_run.append(f"echidna stopped at {ran} of its {limit} test(s)"
                         + (" (time limit)" if report["stopped_by_clock"] else ""))
    if report["warnings"]:
        c.add("fuzz.echidna.assertions_reached", False,
              f"{len(report['warnings'])} assertion(s) were never reached: "
              + "; ".join(report["warnings"][:2]), blocking=False)
    c.note("echidna", {"tests": total, "held": report["held"], "failed": len(failed),
                       "ran": ran, "test_limit": limit, "test_mode": settings["testMode"],
                       "success_as_written": report["success"]})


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
    if "echidna" in declared:
        _echidna(c, run)
        _ran(c, run, "echidna")
