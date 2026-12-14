"""Stage 12 gate: Kontrol, read from `kontrol list` and from what `kontrol prove` printed.

The corpus is every function in the sealed build-info whose name starts with
test_Proof, the corpus Stage 11 checks with hevm. Each one lands in exactly one of
four buckets, and the buckets are built here from `kontrol list`:

  passed      one record, PASSED, with no node pending, failing, stuck, refuted or
              bounded, at least one terminal node, not admitted, no subproof, and
              `PROOF PASSED` printed for it
  failed      one record, FAILED
  errored     no record or two; a record PENDING where no call was killed; a record
              that disagrees with its status; a function the run selected twice or
              not at all; a proof `kontrol prove` printed no result for; a call that
              crashed, was tolerated or exited anything but 0 and 1
  timed_out   a record PENDING where a `kontrol prove` call was killed by its clock

`kontrol list` lists every proof on disk, from any run, and `kontrol prove` reports a
proof that is already there without running it. So a record for a function no call of
this run selected, other than the setUp of a contract whose tests were selected,
fails the run: the proof directory held something, and a PASSED record in it may be a
stored result. A setUp record has to pass. A function the run selected that is not in
the corpus needs a record like any other, and one that is not a test (its name starts
with none of test, prove and check) is named in a warning, because Kontrol lets it pass
where it reverts.

The exit of each `kontrol prove` call is read: 0, or 1 with a FAILED or PENDING record
among the selected functions. `kontrol build` must have exited 0 and printed its
success line. The compiler every sealed build-info records is put in the details, and
one other than the pin is reported in a warning (plan D20: record what was compiled
and report the deviation). forge in the Kontrol image picks a compiler by itself where
foundry.toml names none, and on 2026-12-11 it picked 0.8.33, where the pin is 0.8.38.

Non-vacuity: Kontrol 1.0.255 has no command that measures coverage, so none is read.
Each record's `vacuous` is how many nodes the engine found no state reaches, and a
proof with such nodes is named in a warning. review/KONTROL_VACUITY.md has to exist
and to name every proof that passed, and its sha256 goes into the details for the
Stage 13 signature to bind. Whether its argument holds is the auditor's statement: the
gate checks that the document is there and names each proof that passed.

Not checked here, because no artifact can show it: whether a proof's symbolic inputs
are the ones its property is about, and whether a proof that passed says anything.

Artifacts the runner must seal for this gate (names are this gate's contract). The
runner on this branch does not do any of this yet:
  kontrol-build.log          kontrol build, its stdout
  kontrol-prove.log          every kontrol prove call of the run, its stdout appended
  kontrol-prove.err          the same, its stderr appended
  kontrol-list.txt           kontrol list, after the last prove call
  out/build-info/*.json      forge build --build-info in the Kontrol image
and tools.ndjson names the tools "kontrol build", "kontrol prove" (one record for each
call) and "kontrol list". The build and the proofs start from an empty out/. forge
build --force clears out/, and with it the semantics Kontrol compiled into out/kompiled,
so the build-info is taken into another output directory, or before `kontrol build`.
"""
from __future__ import annotations

import re

from .. import evidence as ev
from .. import kontrol
from .. import solast
from ..gatecore import Collector

STAGE = 12
BUILD_LOG, PROVE_LOG, PROVE_ERR = "kontrol-build.log", "kontrol-prove.log", "kontrol-prove.err"
LISTING = "kontrol-list.txt"
VACUITY_DOC = "review/KONTROL_VACUITY.md"
BUILD_TOOL, PROVE_TOOL, LIST_TOOL = "kontrol build", "kontrol prove", "kontrol list"
SET_UP, INIT = "setUp", "init"
KILLED = (124, 137)
PASSED, FAILED, PENDING = "PASSED", "FAILED", "PENDING"
BUCKETS = ("passed", "failed", "errored", "timed_out")
# A record that says PASSED with one of these above zero says something else too.
OPEN = ("pending", "failing", "stuck", "refuted", "bounded")


def _named(items: list) -> str:
    return f"{len(items)}: " + "; ".join(str(item)[:160] for item in items[:3])


def _build(c: Collector, run: ev.Run) -> None:
    record = c.parse("build.ran", lambda: run.tool(BUILD_TOOL))
    if record is not None:
        code = record.get("exit")
        c.add("build.ran", code == 0 and record.get("tolerated") is not True,
              f"kontrol build exited {code}" + (", tolerated" if record.get("tolerated") is True else ""))

    def built():
        why = kontrol.parse_build(run.text(BUILD_LOG), BUILD_LOG)
        if why is None:
            return True, "", "the build printed its success line"
        return False, f"{BUILD_LOG}: kontrol build did not build the project: {why}"

    if c.artifact(BUILD_LOG):
        c.check("build.succeeded", built)


def _compiler(c: Collector, files: list) -> None:
    """The compiler every sealed build-info records. One other than the pin fails the
    gate: plan D58 has Stage 12 block on it once Stage 2 records the compiler of the
    build, which Stage 2 does since D63. forge 1.5.1 in the Kontrol image picked
    0.8.33 and downloaded it where foundry.toml named no compiler. The compiler
    stays in the details, as D20 ruled."""

    def versions():
        found = []
        for name, data in files:
            version = data.get("solcVersion")
            if not isinstance(version, str) or not version:
                raise ev.EvidenceError(f"{name}: build-info does not record solcVersion")
            found.append(version)
        return sorted(set(found))

    used = c.parse("build.compiler", versions)
    if used is None:
        return
    pinned = ev.toolchain()["solc"]
    c.note("compiler", {"used": used, "pinned": pinned})
    if used != [pinned]:
        c.add("build.compiler", False,
              f"Stage 12 compiled with solc {', '.join(used)}; the pin is {pinned}")


def _prove(c: Collector, run: ev.Run) -> tuple:
    """(log, stderr, what is wrong with the calls, whether one was killed, their exits)."""
    calls = run.tools_named(PROVE_TOOL)
    c.add("prove.ran", bool(calls), "no kontrol prove call is recorded")
    wrong, killed, exits = [], False, []
    for n, call in enumerate(calls, 1):
        code = call.get("exit")
        exits.append(code)
        if call.get("tolerated") is True:
            wrong.append(f"call {n} was tolerated ({call.get('reason')})")
        elif code in KILLED:
            killed = True
            wrong.append(f"call {n} was killed with exit {code}")
        elif code not in (0, 1):
            wrong.append(f"call {n} exited {code}")
    log = c.parse("prove.log", lambda: kontrol.parse_prove(run.text(PROVE_LOG), PROVE_LOG)) \
        if c.artifact(PROVE_LOG) else None
    stderr = c.parse("prove.stderr", lambda: kontrol.parse_stderr(run.text(PROVE_ERR), PROVE_ERR)) \
        if c.artifact(PROVE_ERR) else None
    if stderr is not None:
        c.add("prove.no_crash", stderr["error"] is None, f"kontrol prove crashed: {stderr['error']}")
    if log is not None:
        # A match that selects nothing prints no such line, and so does a log that is not one.
        c.add("prove.selected_functions", bool(log["selected"]),
              f"{PROVE_LOG} names no function under Selected functions")
    return log, stderr, wrong, killed, exits


def _verdict(record: dict, printed: str | None, killed: bool) -> tuple[str, str]:
    """(bucket, why) for the record of a function the run selected."""
    if record["status"] == FAILED:
        return "failed", f"its record is FAILED with {record['failing']} node(s) failing"
    if record["status"] == PENDING:
        if killed:
            return "timed_out", f"a prove call was killed, and its record is PENDING with {record['pending']} node(s) pending"
        return "errored", f"its record is PENDING with {record['pending']} node(s) pending, and no call was killed"
    if record["admitted"]:
        return "errored", "its record says admitted: it was accepted without a proof"
    if record["subproofs"]:
        return "errored", f"it has {record['subproofs']} subproof(s), which this gate has not read"
    open_ = [f"{record[k]} {k}" for k in OPEN if record[k]]
    if open_:
        return "errored", "a record that says PASSED with " + ", ".join(open_)
    if record["terminal"] < 1:
        return "errored", "a record that says PASSED with no terminal node"
    if printed is None:
        return "errored", "kontrol prove printed no result for it"
    if printed != PASSED:
        return "errored", f"kontrol prove printed {printed} where its record says PASSED"
    return "passed", ""


def _judge(c: Collector, run: ev.Run, log: dict, stderr: dict, wrong: list, killed: bool,
           exits: list, records: list, proofs: list[str]) -> None:
    chosen = c.parse("prove.selected", lambda: [(proof_id, kontrol.split_id(proof_id))
                                                 for proof_id in log["selected"]])
    if chosen is None:
        return
    chosen_ids = {proof_id for proof_id, _ in chosen}
    contracts = {part["contract"] for _, part in chosen}
    markers = {proof_id.rsplit(":", 1)[0]: verdict for verdict, proof_id in log["markers"]}
    buckets = {bucket: [] for bucket in BUCKETS}
    why: dict[str, str] = {}

    def put(name: str, bucket: str, because: str) -> None:
        buckets[bucket].append(name)
        if because:
            why[name] = because

    for name in proofs:
        picks = [proof_id for proof_id, part in chosen if part["function"] == name]
        mine = [r for r in records if r["function"] == name]
        if len(picks) != 1:
            put(name, "errored", f"the run selected it {len(picks)} time(s)")
        elif len(mine) != 1:
            put(name, "errored", f"kontrol list holds {len(mine)} record(s) of it")
        elif mine[0]["id"].rsplit(":", 1)[0] != picks[0]:
            put(name, "errored", "its record and its selection name different contracts or arguments")
        else:
            bucket, because = _verdict(mine[0], markers.get(picks[0]), killed)
            put(name, bucket, because)

    # Functions the run selected that are not in the corpus.
    others = {bucket: [] for bucket in BUCKETS}
    for proof_id, part in chosen:
        if part["function"] in proofs or part["function"] == INIT:
            continue
        mine = [r for r in records if r["id"].rsplit(":", 1)[0] == proof_id]
        if len(mine) != 1:
            others["errored"].append(part["function"])
            continue
        bucket, _ = _verdict(mine[0], markers.get(proof_id), killed)
        others["passed" if bucket == "passed" else "failed" if bucket == "failed" else "errored"].append(
            part["function"])
    # Records nothing in this run selected, setUp of a selected contract aside.
    stale = [r["id"] for r in records
             if r["id"].rsplit(":", 1)[0] not in chosen_ids
             and not (r["function"] == SET_UP and r["contract"] in contracts)]
    set_ups = [r for r in records if r["function"] == SET_UP and r["id"] not in stale]
    bad_set_ups = [f"{r['contract'].rsplit('%', 1)[-1]}: {r['status']}" for r in set_ups
                   if _verdict(r, PASSED, killed)[0] != "passed"]
    selected_records = [r for r in records if r["id"].rsplit(":", 1)[0] in chosen_ids]
    undecided = [n for n, code in enumerate(exits, 1) if code == 1
                 and not any(r["status"] in (FAILED, PENDING) for r in selected_records)]

    c.add("proofs.none_failed", not buckets["failed"], _named(buckets["failed"]))
    c.add("proofs.none_errored", not buckets["errored"],
          "; ".join(f"{name}: {why.get(name, '')}" for name in buckets["errored"][:3]))
    c.add("proofs.none_timed_out", not buckets["timed_out"],
          "; ".join(f"{name}: {why.get(name, '')}" for name in buckets["timed_out"][:3]))
    c.add("proofs.selected_failed", not others["failed"],
          "a function the run selected is FAILED: " + _named(others["failed"]))
    c.add("proofs.selected_ended", not others["errored"],
          "a function the run selected has no sound record: " + _named(others["errored"]))
    c.add("proofs.no_stale_record", not stale,
          "kontrol list holds a proof this run did not select, so its directory was not "
          "empty: " + _named(stale))
    c.add("proofs.set_up_passed", not bad_set_ups, "setUp did not pass: " + _named(bad_set_ups))
    c.add("prove.exits", not wrong and not undecided,
          "; ".join(wrong[:3] + [f"call {n} exited 1 and no selected proof is FAILED or PENDING"
                                 for n in undecided[:2]]))
    if stderr is not None and stderr["not_tests"]:
        c.add("prove.not_tests", False,
              f"the match selected {stderr['not_tests']} function(s) that are not tests. Kontrol "
              f"lets those pass where they revert: narrow kontrol_match", blocking=False)
    c.note("kontrol", {"expected": proofs, **buckets,
                       "other_selected": {"passed": len(others["passed"]),
                                          "failed": others["failed"], "errored": others["errored"]},
                       "records": len(records), "prove_calls": len(exits)})
    return buckets


def _vacuity(c: Collector, run: ev.Run, records: list, proofs: list, buckets: dict) -> None:
    if c.eng_exists(VACUITY_DOC):
        text = c.eng_text(VACUITY_DOC)
        missing = [name for name in proofs if name in buckets["passed"]
                   and re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", text) is None]
        c.add("vacuity.doc", not missing, f"KONTROL_VACUITY.md does not name {_named(missing)}")
        path = c.eng_path(VACUITY_DOC)
        c.note("vacuity_doc", {"path": VACUITY_DOC, "sha256": ev.sha256_file(path),
                               "bytes": path.stat().st_size})
    vacuous = [f"{r['contract'].rsplit('%', 1)[-1]}.{r['function']} ({r['vacuous']})"
               for r in records if r["vacuous"]]
    if vacuous:
        c.add("vacuity.nodes", False,
              "nodes no state reaches, which the vacuity document has to account for: "
              + _named(vacuous), blocking=False)


def evaluate(c: Collector, run: ev.Run) -> None:
    if not c.files(solast.BUILD_INFO):
        return
    files = c.parse("build.sources", lambda: solast.load_build_info_files(run))
    if files is None:
        return
    proofs = solast.functions_named([data for _, data in files], solast.PROOF_PREFIX)
    c.add("corpus.proofs", bool(proofs),
          f"the build has no function named {solast.PROOF_PREFIX}*: there is no proof to check")
    _build(c, run)
    _compiler(c, files)
    log, stderr, wrong, killed, exits = _prove(c, run)
    listed = c.parse("list.ran", lambda: run.tool(LIST_TOOL))
    if listed is not None:
        c.add("list.ran", listed.get("exit") == 0 and listed.get("tolerated") is not True,
              f"kontrol list exited {listed.get('exit')}")
    records = c.parse("list.records", lambda: kontrol.parse_list(run.text(LISTING), LISTING)) \
        if c.artifact(LISTING) else None
    if log is None or records is None:
        return
    buckets = _judge(c, run, log, stderr, wrong, killed, exits, records, proofs)
    if buckets is not None:
        _vacuity(c, run, records, proofs, buckets)
