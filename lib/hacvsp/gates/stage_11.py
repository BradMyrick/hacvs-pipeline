"""Stage 11 gate: solc's SMTChecker, hevm and Mythril, each read from what it wrote.

The files are the protocol's own sources, as the sealed build-info lists them: under
a source directory the intake names (src by default), mocks left out. That is the
rule Stage 7's coverage uses.

SMTChecker is read from solc's standard-JSON output, one file at a time, and from the
input beside it. The input says what was asked: SPEC's engine and targets, a solver
timeout at least SPEC's, z3 among the solvers, and no limit on the contracts checked,
because pointed at a contract that is not there solc checks nothing and only warns.
solc always exits 0, and a run with no solver still compiles and reports no violation,
so the entries that say no analysis was possible fail the file. A run killed by its
clock or its memory bound writes nothing: its exit code says so. Across the files at
least one verification condition must have been evaluated, because a checker that was
off leaves no other trace. A violation blocks unless a ratified suppression names its
engine and kind, its file and its line. One in a file the protocol imports is named in
a warning and blocks nothing.

hevm is read from its report and from the arguments it was given. [PASS] on its own is
not evidence: with a solver that is not installed, a proof that holds prints [PASS]
and nothing else. So z3 must be recorded with exit 0, every [WARNING] line fails the
run (it is the only place hevm says it could not finish), and the command must be the
one this gate has read, `hevm test --prefix test_Proof`. The corpus is every function
in the sealed build-info whose name starts with test_Proof. Each must be announced and
judged PASS as many times as it was announced, hevm must announce nothing else, and a
report with no line, which is what hevm writes when nothing matched, fails.

Mythril is read from its -o json report, one file at a time, and from the arguments it
was given. Mythril exits 0 when it could not run, and a run stopped at once writes the
same report as a clean contract. So the command must carry SPEC's execution timeout
and solver timeout, SPEC's strategy, the pinned compiler and the json format; the exit
must be 1 with issues and 0 without, as Mythril's own code has it; and the report must
say success. Every issue blocks unless a ratified suppression names its SWC id, its
file and its function or its line: SPEC asks for zero unmitigated issues and names no
severity.

A run that did not finish counts as failed, for solc as for Mythril. A file Mythril
could not analyze passes only through an exception of kind `analysis` that names it,
and only when that is ratified.

Not checked here, because no artifact can show it: how far a Mythril analysis went,
and whether a proof's symbolic inputs are the ones its property is about.

Artifacts the runner must seal for this gate (names are this gate's contract). The
runner on this branch does not do any of this yet:
  out/build-info/*.json          forge build --build-info --force: the build all of this is about
  forge-build-command.json       the forge build the runner ran, with forge's dynamic test
                                 linking off (build.forge_command reads it)
  smt/<source>.in.json           the standard-JSON input solc was given for that source
  smt/<source>.out.json          what solc wrote
  smt/<source>.command.json      the command solc was given: the binary of the compiler the
                                 client's build used, which the output does not name
  hevm-report.txt                hevm test --prefix test_Proof, its stdout
  hevm-command.json              the arguments hevm was given, as a JSON list
  mythril/<source>.json          myth analyze <source> ... -o json, its stdout
  mythril/<source>.command.json  the arguments Mythril was given, as a JSON list
hevm reads the artifacts of a build made with --ast, which is the runner's to make.
Mythril needs the project's remappings in a settings file given to --solc-json, and
needs the pinned solc where it looks for compilers (/root/.solcx), which the tools
image's build puts there. tools.ndjson names the tools "z3", "hevm",
"solc <source>" and "mythril <source>", one record for each.

The SMTChecker cannot be run as the old runner ran it, through `forge build` under a
model-checker profile: that gives solc every file of the project in one input, it did
not finish on the scaffold in an hour, and its memory had no bound. One file at a
time, under a clock and a memory bound, is what the artifacts above describe.
"""
from __future__ import annotations

import json

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import governance
from .. import hevm
from .. import mythril
from .. import smtchecker
from .. import solast
from .. import spec
# Stage 7's rule for which files are the protocol's own, used as it stands.
from .stage_07 import DEFAULT_SOURCE_DIRS, _protocol
from ..gatecore import Collector, compilers_of

STAGE = 11
SPEC_SMT = "solc SMTChecker"
SPEC_MYTHRIL = "Mythril"
SMT_DIR, MYTHRIL_DIR = "smt/", "mythril/"
HEVM_REPORT, HEVM_COMMAND = "hevm-report.txt", "hevm-command.json"
HEVM_ASKED = ["hevm", "test", "--prefix", solast.PROOF_PREFIX]
BUILD_COMMAND = "forge-build-command.json"
# forge 1.9.0's dynamic test linking rewrites a test's `new X()` into a call to vm.deployCode,
# which hevm 0.58.0 does not know: a proof that holds then fails with "all branches reverted"
# (captured 2026-12-15). Stage 11 builds with the linking off, and this is the command.
FORGE_BUILD_ASKED = ["env", "FOUNDRY_DYNAMIC_TEST_LINKING=false", "forge", "build", "--build-info",
                     "--ast", "--force"]
SOLVER = "z3"
SMT_TOOL, MYTHRIL_TOOL = "solc-smtchecker", "mythril"
# myth exits 1 when its report holds an issue and 0 when it holds none. That exit
# is the finding and not a failed run, so the runner records it as tolerated with
# these words, and only an exit of 1 with these words and a report that holds an
# issue is accepted here. Any other tolerated run did not finish.
MYTHRIL_ISSUES_EXIT = "myth exited 1 because its report holds an issue"
# The one thing an exception of kind `analysis` names: a file Mythril could not analyze.
ANALYSIS_ERROR = "analysis-error"
KIND = "analysis"
# The exit codes of a run killed under its bound: timeout's 124, and 137 for SIGKILL.
KILLED = (124, 137)
# The options of `myth analyze` that take a value, as the runner spells them.
MYTHRIL_OPTIONS = ("-o", "--solv", "--execution-timeout", "--solver-timeout", "--strategy",
                   "--solc-json")


def _spec_flags(name: str) -> list[str]:
    """The flags SPEC gives one tool of this stage."""
    for tool in spec.stage_by_order(STAGE)["software"]:
        if tool.get("name") == name:
            flags = tool.get("flags")
            if isinstance(flags, list) and flags and all(isinstance(f, str) for f in flags):
                return list(flags)
            raise ev.EvidenceError(f"SPEC.json stage {STAGE} gives {name} no flags")
    raise ev.EvidenceError(f"SPEC.json stage {STAGE} lists no software named {name}")


def _value(flags: list[str], option: str) -> str:
    """The value that follows `option` in a list of flags."""
    if option not in flags or flags.index(option) + 1 >= len(flags):
        raise ev.EvidenceError(f"SPEC.json stage {STAGE} gives no value after {option}")
    return flags[flags.index(option) + 1]


def _count(text: str) -> bool:
    return isinstance(text, str) and text.isdigit() and int(text) > 0


def smt_target() -> tuple[str, list[str], int]:
    """(engine, targets, solver timeout in ms) SPEC sets for solc's SMTChecker."""
    flags = _spec_flags(SPEC_SMT)
    timeout = _value(flags, "--model-checker-timeout")
    if not _count(timeout):
        raise ev.EvidenceError(f"SPEC.json stage {STAGE} gives --model-checker-timeout {timeout!r}")
    return (_value(flags, "--model-checker-engine"),
            _value(flags, "--model-checker-targets").split(","), int(timeout))


def mythril_target() -> tuple[int, int, str]:
    """(execution timeout in s, solver timeout in ms, strategy) SPEC sets for Mythril."""
    flags = _spec_flags(SPEC_MYTHRIL)
    if "analyze" not in flags:
        raise ev.EvidenceError(f"SPEC.json stage {STAGE} does not have Mythril run analyze")
    execution, solver = _value(flags, "--execution-timeout"), _value(flags, "--solver-timeout")
    if not (_count(execution) and _count(solver)):
        raise ev.EvidenceError(f"SPEC.json stage {STAGE} gives Mythril an execution timeout of "
                               f"{execution!r} and a solver timeout of {solver!r}")
    return int(execution), int(solver), _value(flags, "--strategy")


def _command(text: str, name: str) -> list[str]:
    """The arguments a tool was given, as the runner wrote them."""
    try:
        argv = json.loads(text)
    except ValueError as exc:
        raise ev.EvidenceError(f"{name} is not JSON: {exc}") from exc
    if not isinstance(argv, list) or not argv or any(not isinstance(a, str) or not a for a in argv):
        raise ev.EvidenceError(f"{name} is not a list of arguments")
    return argv


def _tolerated(c: Collector, tool: str, id: str, record: dict) -> bool:
    """Whether the invocation was tolerated, which this stage never reads as evidence."""
    if record.get("tolerated") is True:
        c.add(f"{id}.exit", False,
              f"{tool} was tolerated ({record.get('reason')}); an invocation that did not "
              f"finish is not evidence for this stage")
        return True
    return False


def _first(message: str) -> str:
    return (message.splitlines() or [""])[0][:160]


def _named(items: list, show) -> str:
    return f"{len(items)}: " + "; ".join(show(item) for item in items[:3])


def _excepted(c: Collector, run: ev.Run, items: list[dict]) -> list[dict]:
    """The files among `items` that no exception of kind `analysis` names. Each item
    names a file and what happened to it. An exception that is used must be ratified."""
    exceptions = governance.load_exceptions(c, run, KIND) or []

    def names(entry: dict, item: dict) -> bool:
        return entry["finding_id"] == item["finding_id"] and entry["file"] == item["file"]

    open_ = [item for item in items if not any(names(e, item) for e in exceptions)]
    used = [e for e in exceptions if any(names(e, item) for item in items)]
    if used:
        governance.ratified(c, run, used, kind="exception")
    return open_


# ---------------------------------------------------------------- SMTChecker --

def _asked_wrongly(given: dict, file: str, engine: str, targets: list[str], timeout: int) -> list[str]:
    """Why the input solc was given is not one this gate reads."""
    wrong = []
    if given["sources"] != [file]:
        wrong.append(f"it holds {given['sources']}, not {file} alone")
    if given["engine"] != engine:
        wrong.append(f"its engine is {given['engine']!r}, and SPEC asks for {engine!r}")
    if sorted(given["targets"]) != sorted(targets):
        wrong.append(f"its targets are {given['targets']}, and SPEC asks for {targets}")
    if given["timeout"] < timeout:
        wrong.append(f"its solver timeout is {given['timeout']} ms, and SPEC asks for at least {timeout}")
    if SOLVER not in given["solvers"]:
        wrong.append(f"its solvers are {given['solvers']}, with no {SOLVER}")
    if given["contracts"] is not None:
        wrong.append(f"it limits the checker to {given['contracts']}, and a limit can point it at nothing")
    return wrong


def _smt_command_wrongly(argv: list[str], compiler: str) -> list[str]:
    """Why the command the SMTChecker was given is not one this gate reads. The SMTChecker's
    output says nothing of its compiler, so the command is what the gate has: the binary of
    the compiler the client's build used, where the tools image carries it, and the runner's
    flags."""
    where = spec.solc_path(compiler)
    wrong = []
    if argv[0] != where:
        wrong.append(f"it runs {argv[0]}, not solc {compiler} at {where}, the compiler the "
                     "client's build used")
    if argv[1:4] != ["--standard-json", "--base-path", "."]:
        wrong.append(f"its arguments begin {argv[1:4]}, not --standard-json --base-path .")
    if "--allow-paths" not in argv[4:]:
        wrong.append("it names no --allow-paths")
    return wrong


def _smt(c: Collector, run: ev.Run, files: list[str], entries, ratified: bool, compiler) -> None:
    asked = c.parse("smt.spec", smt_target)
    if asked is None:
        return
    engine, targets, timeout = asked
    evaluated, checked_files, violations, imported, unfinished = 0, 0, [], [], []
    for file in files:
        id = f"smt:{file}"
        in_path, out_path = f"{SMT_DIR}{file}.in.json", f"{SMT_DIR}{file}.out.json"
        if not (c.artifact(in_path) and c.artifact(out_path)):
            continue
        record = c.parse(f"{id}.ran", lambda file=file: run.tool(f"solc {file}"))
        if record is None or _tolerated(c, "solc", id, record):
            continue
        if record.get("exit") in KILLED:
            unfinished.append({"file": file, "what": f"solc was killed with exit {record.get('exit')}"})
            continue
        if record.get("exit") != 0:
            c.add(f"{id}.exit", False, f"solc exited {record.get('exit')}")
            continue
        command_path = f"{SMT_DIR}{file}.command.json"
        if not c.artifact(command_path):
            c.add(f"{id}.command", False,
                  f"{command_path} is missing: the run does not say which compiler ran the "
                  "SMTChecker")
        else:
            command = c.parse(f"{id}.command",
                              lambda: _command(run.text(command_path), command_path))
            if command is not None:
                wrong = ([] if compiler is None else _smt_command_wrongly(command, compiler))
                c.add(f"{id}.command", compiler is not None and not wrong, "; ".join(wrong))
        given = c.parse(f"{id}.input",
                        lambda: smtchecker.parse_input(run.text(in_path), in_path))
        result = c.parse(f"{id}.output",
                         lambda: smtchecker.parse_output(run.text(out_path), out_path))
        if given is None or result is None:
            continue
        wrong = _asked_wrongly(given, file, engine, targets, timeout)
        c.add(f"{id}.asked", not wrong, "; ".join(wrong))
        if result["compile_errors"]:
            c.add(f"{id}.compiled", False, f"{file} did not compile: {_first(result['compile_errors'][0])}")
        elif result["solver_unavailable"]:
            c.add(f"{id}.solver", False, f"no analysis was possible for {file}: "
                                         f"{_first(result['solver_unavailable'][0])}")
        elif result["misconfigured"]:
            c.add(f"{id}.configured", False, f"the checker had nothing to check in {file}: "
                                             f"{_first(result['misconfigured'][0])}")
        elif file not in result["sources"]:
            c.add(f"{id}.about", False, f"the output is about {result['sources']}, not {file}")
        elif not wrong:
            checked_files += 1
            evaluated += result["proved_safe"] + len(result["violations"])
            violations += [v for v in result["violations"] if v["file"] == file]
            imported += [v for v in result["violations"] if v["file"] != file]
    if evaluated == 0 and targets == ["assert"] and checked_files == len(files) and files:
        # Q12 (confirmed 2026-12-13): under assert-only targets, a repository with no
        # assert statements compiles cleanly with z3 and passes as "none to check".
        c.add("smt.evaluated", True,
              passed=f"no assert statements in the {len(files)} protocol file(s) checked; none to check")
    else:
        c.add("smt.evaluated", evaluated > 0,
              f"the SMTChecker evaluated no verification condition in the {len(files)} file(s) it was given")
    uncovered = [v for v in violations if not (ratified and any(
        governance.covers(e, tool=SMT_TOOL, finding_id=f"{v['engine']}: {v['what']}",
                          file=v["file"], line_range=str(v["line"])) for e in entries))]
    c.add("smt.violations", not uncovered,
          _named(uncovered, lambda v: f"{v['file']}:{v['line']} {v['engine']}: {v['what']}"))
    if imported:
        c.add("smt.imported", False,
              _named(imported, lambda v: f"{v['file']}:{v['line']} {v['engine']}: {v['what']}")
              + ". These are in files the protocol imports", blocking=False)
    if unfinished:
        # A run that did not finish counts as failed, and nothing excuses it.
        c.add("smt.finished", not unfinished, _named(unfinished, lambda i: f"{i['file']}: {i['what']}"))
    c.note("smtchecker", {"files": len(files), "evaluated": evaluated, "violations": len(violations),
                          "in_imported_files": len(imported),
                          "did_not_finish": [i["file"] for i in unfinished]})


# --------------------------------------------------------------------- hevm --

def _hevm(c: Collector, run: ev.Run, proofs: list[str]) -> None:
    c.artifact(HEVM_REPORT)
    c.artifact(HEVM_COMMAND)
    solver = c.parse("hevm.solver.ran", lambda: run.tool(SOLVER))
    ran = c.parse("hevm.ran", lambda: run.tool("hevm"))
    command = c.parse("hevm.command", lambda: _command(run.text(HEVM_COMMAND), HEVM_COMMAND)) \
        if run.has(HEVM_COMMAND) else None
    raw = run.text(HEVM_REPORT) if run.has(HEVM_REPORT) else None
    report = c.parse("hevm.report", lambda: hevm.parse_report(raw, HEVM_REPORT)) if raw is not None else None
    if solver is not None:
        c.add("hevm.solver", solver.get("exit") == 0,
              f"z3 exited {solver.get('exit')}: hevm has no solver it can reach")
    if ran is not None:
        code = ran.get("exit")
        c.add("hevm.exit", code == 0 and ran.get("tolerated") is not True,
              f"hevm exited {code}" + ("" if ran.get("tolerated") is not True else ", tolerated"))
    if command is not None:
        c.add("hevm.options", command == HEVM_ASKED,
              f"hevm was given {command[1:]}, and this gate has read {HEVM_ASKED[1:]} only")
    if report is None:
        return
    announced = report["announced"]
    judged = [named for _, named in report["verdicts"]]
    missing = sorted(set(proofs) - set(announced))
    strangers = sorted(set(announced) - set(proofs))
    c.add("hevm.corpus", bool(proofs),
          f"the build has no function named {solast.PROOF_PREFIX}*: there is no proof to check")
    c.add("hevm.every_proof_ran", bool(announced) and not missing and not strangers,
          (f"hevm announced no test; the build has {len(proofs)}" if not announced else "")
          + (f"; never announced: {missing[:3]}" if missing else "")
          + (f"; announced and not in the build: {strangers[:3]}" if strangers else ""))
    unjudged = sorted(n for n in set(announced) if judged.count(n) != announced.count(n))
    unsourced = sorted(n for n in set(judged) if n not in announced)
    c.add("hevm.verdicts", bool(announced) and not unjudged and not unsourced,
          f"{len(unjudged)} test(s) hevm announced have a different number of verdicts, "
          f"for example {unjudged[:2]}; {len(unsourced)} verdict(s) go to a test it never "
          f"announced, for example {unsourced[:2]}")
    counted = sum(n for n, _ in report["checking"])
    c.add("hevm.announced", bool(announced) and counted == len(announced),
          f"hevm said it would check {counted} function(s) and announced {len(announced)}")
    c.add("hevm.none_failed", not report["failed"],
          _named(report["failed"], lambda n: f"{n}, {report['counterexamples'].get(n, 'no counterexample line')}"))
    c.add("hevm.finished", not report["warnings"],
          _named(report["warnings"], lambda w: w.replace("\n", " ")[:200]))
    c.note("hevm", {"corpus": proofs, "announced": announced, "passed": report["passed"],
                    "failed": report["failed"], "warnings": len(report["warnings"])})


# ------------------------------------------------------------------ Mythril --

def _command_wrongly(argv: list[str], file: str, execution: int, solver: int, strategy: str,
                     compiler: str) -> list[str]:
    """Why the command Mythril was given is not one this gate reads."""
    wrong = []
    if argv[:3] != ["myth", "analyze", file]:
        wrong.append(f"it runs {argv[:3]}, not myth analyze {file}")
    options, rest = {}, argv[3:]
    while rest:
        if rest[0] not in MYTHRIL_OPTIONS or len(rest) < 2:
            wrong.append(f"the option {rest[0][:40]} is not one this gate has read")
            break
        options[rest[0]], rest = rest[1], rest[2:]
    for flag, want in (("-o", "json"), ("--strategy", strategy)):
        if options.get(flag) != want:
            wrong.append(f"{flag} is {options.get(flag)!r}, and this gate reads {want!r}")
    for flag, least in (("--execution-timeout", execution), ("--solver-timeout", solver)):
        value = options.get(flag)
        if not (_count(value) and int(value) >= least):
            wrong.append(f"{flag} is {value!r}, and SPEC asks for at least {least}")
    if options.get("--solv") != compiler:
        wrong.append(f"--solv is {options.get('--solv')!r}, and the build was made with {compiler}")
    return wrong


def _mythril(c: Collector, run: ev.Run, files: list[str], entries, ratified: bool, compiler) -> None:
    asked = c.parse("mythril.spec", mythril_target)
    if asked is None:
        return
    execution, solver, strategy = asked
    analyzed, issues, errored, unfinished = 0, [], [], []
    for file in files:
        id = f"mythril:{file}"
        report_path, command_path = f"{MYTHRIL_DIR}{file}.json", f"{MYTHRIL_DIR}{file}.command.json"
        if not (c.artifact(report_path) and c.artifact(command_path)):
            continue
        record = c.parse(f"{id}.ran", lambda file=file: run.tool(f"mythril {file}"))
        if record is None:
            continue
        # The exit code is read before the report: a run killed by its clock wrote none.
        if record.get("exit") in KILLED:
            unfinished.append(f"{file}: myth was killed with exit {record.get('exit')}")
            continue
        command = c.parse(f"{id}.command", lambda: _command(run.text(command_path), command_path))
        report = c.parse(f"{id}.report", lambda: mythril.parse_report(run.text(report_path), report_path))
        if command is None or report is None:
            continue
        code = record.get("exit")
        if record.get("tolerated") is True and not (
                code == 1 and record.get("reason") == MYTHRIL_ISSUES_EXIT and report["issues"]):
            c.add(f"{id}.exit", False,
                  f"myth was tolerated ({record.get('reason')}); an invocation that did not "
                  f"finish is not evidence for this stage")
            continue
        if compiler is None:
            c.add(f"{id}.asked", False, "the sealed build names no single compiler to analyse with")
        else:
            wrong = _command_wrongly(command, file, execution, solver, strategy, compiler)
            c.add(f"{id}.asked", not wrong, "; ".join(wrong))
        if code not in (0, 1):
            c.add(f"{id}.exit", False, f"myth exited {code}")
        elif not report["success"]:
            errored.append({"file": file, "finding_id": ANALYSIS_ERROR, "what": _first(report["error"])})
        elif (code == 1) != bool(report["issues"]):
            c.add(f"{id}.exit", False,
                  f"myth exited {code} with {len(report['issues'])} issue(s): a shape this gate has not captured")
        elif not wrong:
            analyzed += 1
            issues += report["issues"]
    # A run that did not finish counts as failed, and nothing excuses it.
    c.add("mythril.finished", not unfinished, "; ".join(unfinished[:3]))
    # A file Mythril could not analyze passes only through an exception that names it.
    still = _excepted(c, run, errored) if errored else []
    c.add("mythril.analyzed", not still,
          _named(still, lambda i: f"{i['file']}: {i['what']}"),
          passed=f"{analyzed} file(s) analyzed" + (f", {len(errored)} excepted" if errored and not still else ""))
    # SPEC asks for zero unmitigated issues. Each one blocks unless a suppression covers it.
    uncovered = [i for i in issues if not (ratified and any(
        governance.covers(e, tool=MYTHRIL_TOOL, finding_id=i["id"], file=i["file"],
                          function=i["function"], line_range=str(i["line"])) for e in entries))]
    c.add("mythril.issues", not uncovered,
          _named(uncovered, lambda i: f"{i['file']}:{i['line']} {i['id']} ({i['severity']}) "
                                      f"in {i['contract']}.{i['function']}"))
    c.note("mythril", {"files": len(files), "analyzed": analyzed, "unsuppressed": len(uncovered),
                       "not_analyzed": [i["file"] for i in errored], "did_not_finish": unfinished})


# ------------------------------------------------------------------- the gate --

def _sources(files: list[tuple[str, dict]]) -> list[str]:
    """Every source of the build."""
    return sorted({solast.normalize(source) for _, data in files for source in data["output"]["sources"]})


def evaluate(c: Collector, run: ev.Run) -> None:
    applicability = eng_mod.load_meta(run.eng).get("applicability") or {}
    declared = applicability.get("source_dirs")
    if declared is not None and not c.is_list("intake.source_dirs", declared):
        return
    source_dirs = tuple(str(d).strip("/") for d in declared) if declared else DEFAULT_SOURCE_DIRS
    if not source_dirs or not all(source_dirs):
        c.add("intake.source_dirs", False, "source_dirs is empty")
        return
    if not c.files(solast.BUILD_INFO):
        return
    if not c.artifact(BUILD_COMMAND):
        c.add("build.forge_command", False,
              f"{BUILD_COMMAND} is missing: the run does not say how its build was made")
    else:
        argv = c.parse("build.forge_command", lambda: _command(run.text(BUILD_COMMAND), BUILD_COMMAND))
        if argv is not None:
            c.add("build.forge_command", argv == FORGE_BUILD_ASKED,
                  f"the build ran {argv}, and this gate reads {FORGE_BUILD_ASKED}: with forge's "
                  "dynamic test linking on, hevm cannot follow a proof's own `new`")
    files = c.parse("build.sources", lambda: solast.load_build_info_files(run))
    if files is None:
        return
    sources = [s for s in _sources(files) if _protocol(s, source_dirs)]
    c.add("build.protocol_sources", bool(sources),
          f"the sealed build-info lists no protocol source under {', '.join(source_dirs)}, mocks left out")
    entries = governance.load_suppressions(c, run)
    ratified = governance.ratified(c, run, entries or [])
    if sources:
        try:
            used = compilers_of(run)
        except ev.EvidenceError as exc:
            compiler = None
            c.add("analysis.compiler", False, f"the sealed build-info cannot be read, so its "
                                             f"compilers are unknown: {exc}")
        else:
            compiler = used[0] if len(used) == 1 else None
            c.add("analysis.compiler", compiler is not None,
                  (f"the sealed build-info names {len(used)} compiler(s) "
                   f"({', '.join(used) or 'none'}); this stage analyses with the one the "
                   "client's build used") if compiler is None else
                  f"the client's build used solc {compiler}, and every analysis names it")
        _smt(c, run, sources, entries, ratified, compiler)
        _mythril(c, run, sources, entries, ratified, compiler)
    _hevm(c, run, solast.functions_named([data for _, data in files], solast.PROOF_PREFIX))
