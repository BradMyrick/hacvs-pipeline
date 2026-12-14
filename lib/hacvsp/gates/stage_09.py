"""Stage 9 gate: mutation testing.

What the runner must produce for this gate (the runner on this branch does
not do any of this yet). It records facts and decides nothing:

  baseline-results.ndjson  `forge test --json` on the unmutated tree
  mutants.ndjson           every mutant the mutation tool generated, one JSON
                           object per mutant, each naming op, file, loc, from, to
  mutant-results.ndjson    one record per mutant the run used: the same fields,
                           its id (see stable_id), and what forge reported on it:
                           passed, failing, exit, timed_out, error_kind
  out/build-info/*.json    the baseline build, which says which file defines
                           each core contract
  RUN.json params          mutation_limit, 0 for the whole corpus

So nothing can be dropped without a word: every mutant the tool generated has
a record, or the gate says which are missing. With params.mutation_limit above
0 the run used part of the corpus. That is a dry run whatever its rate.

This gate classes every mutant itself, from those facts, and reads no class a
runner wrote:

  killed        at least one test reported Failure and forge exited non-zero,
                and every failing test passes on the unmutated tree
  survived      every test of the baseline passed on the mutant, forge exit 0
  compile_error the mutant does not compile: error_kind "compile", no result
  timed_out     the suite did not finish in time

A mutant that fits no class is evidence this gate cannot read, and fails the
gate by name. A compile error and a timeout are never a kill: neither shows
that any test noticed the mutant.

The rate is SPEC's: killed over killed plus survived, across the core
contracts the intake names. A file is one of theirs when the sealed
build-info says it defines one of them, not when its name contains theirs.
Every one of them must have a runnable mutant. Compile errors and timeouts
are counted and listed, and together they may be no more than
NON_RUNNABLE_CAP of the core corpus. A timeout in a core contract is a live
mutant nobody has addressed, so it is triaged like a survivor.

Triage is an entry in governance/EXCEPTIONS.json of kind "mutation" whose
finding_id is the mutant's id and whose file is the mutant's file. It counts
only once a ratification of it can be verified.
"""
from __future__ import annotations

import hashlib
from collections import Counter

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import forge
from .. import governance
from .. import solast
from ..gatecore import Collector

BASELINE = "baseline-results.ndjson"
CORPUS = "mutants.ndjson"
RESULTS = "mutant-results.ndjson"
REQUIRED = (BASELINE, CORPUS, RESULTS)
# What a mutant is. Its id is a digest of these five.
WHAT = ("op", "file", "loc", "from", "to")
# What forge reported on one mutant's run.
FACTS = ("passed", "failing", "exit", "timed_out", "error_kind")
RECORD_KEYS = WHAT + ("id",) + FACTS

KILLED, SURVIVED, COMPILE_ERROR, TIMED_OUT = "killed", "survived", "compile_error", "timed_out"
CLASSES = (KILLED, SURVIVED, COMPILE_ERROR, TIMED_OUT)
RUNNABLE = (KILLED, SURVIVED)
NOT_RUNNABLE = (COMPILE_ERROR, TIMED_OUT)
# SPEC stage 9, requirements.mutation_score_threshold: ">= 90% mutant kill
# rate across declared core contracts." A whole number of percent.
THRESHOLD = 90
# The plan asks that compile errors and timeouts be capped. SPEC gives no
# number. The rate has to describe most of what was generated, so at least
# half of the core corpus must be runnable.
NON_RUNNABLE_CAP = 0.5
# How many compile errors and timeouts the verdict lists by id.
LISTED = 40


def stable_id(mutant: dict) -> str:
    """A mutant's id: a digest of what the mutant is. The same mutant has the
    same id in every run, whatever order the corpus came in, so triage written
    for one run still names it in the next."""
    parts = [str(mutant.get(key, "")) for key in WHAT]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def kill_rate(killed: int, runnable: int) -> float:
    """Killed over runnable, in percent. For display."""
    return round(100.0 * killed / runnable, 2) if runnable else 0.0


def meets_threshold(killed: int, runnable: int) -> bool:
    """Whether the kill rate is at least THRESHOLD. Compared exactly, so a
    rate that only rounds to the threshold does not meet it."""
    return runnable > 0 and killed * 100 >= THRESHOLD * runnable


def _corpus(run: ev.Run) -> list[dict]:
    mutants = []
    for n, mutant in enumerate(run.ndjson(CORPUS), 1):
        if not isinstance(mutant, dict):
            raise ev.EvidenceError(f"{CORPUS} record {n} is not an object")
        missing = [key for key in WHAT if not str(mutant.get(key, "")).strip()]
        if missing:
            raise ev.EvidenceError(f"{CORPUS} record {n}: a mutant needs {missing}")
        mutants.append({key: str(mutant[key]) for key in WHAT})
    seen = Counter(stable_id(m) for m in mutants)
    twice = sorted(i for i, n in seen.items() if n > 1)
    if twice:
        raise ev.EvidenceError(
            f"{CORPUS} lists {len(twice)} mutant(s) more than once, for example {twice[:3]}")
    return mutants


def _results(run: ev.Run) -> list[dict]:
    records = []
    for n, record in enumerate(run.ndjson(RESULTS), 1):
        if not isinstance(record, dict):
            raise ev.EvidenceError(f"{RESULTS} record {n} is not an object")
        missing = [key for key in RECORD_KEYS if key not in record]
        if missing:
            raise ev.EvidenceError(f"{RESULTS} record {n} has no {missing}")
        records.append(record)
    return records


def _fact_problem(record: dict) -> str:
    """Why what a record says forge reported is not something forge reports."""
    if not _count(record["passed"]):
        return f"passed is {record['passed']!r}, not a count"
    failing = record["failing"]
    if (not isinstance(failing, list)
            or any(not isinstance(name, str) or not name.strip() for name in failing)
            or len(set(failing)) != len(failing)):
        return "failing is not a list of distinct test names"
    if not isinstance(record["timed_out"], bool):
        return f"timed_out is {record['timed_out']!r}, not true or false"
    exit_code = record["exit"]
    if exit_code is None and not record["timed_out"]:
        return "exit is missing and the run did not time out"
    if exit_code is not None and (not isinstance(exit_code, int) or isinstance(exit_code, bool)):
        return f"exit is {exit_code!r}, not an exit code"
    if not isinstance(record["error_kind"], str):
        return f"error_kind is {record['error_kind']!r}, not a string"
    return ""


def _passes(records: list[dict]) -> set[str]:
    """`file:Contract.test` for every test that reported Success."""
    return {f"{t['file']}:{t['contract']}.{t['test']}" for t in records
            if t["status"] == forge.SUCCESS}


def _backed(name: str, passes: set[str]) -> bool:
    """Whether a failing test is one that passes on the unmutated tree."""
    if name in passes:
        return True
    # forge reports a setUp that fails as a test of its own, and runs none of
    # that contract's tests. It is a kill when the contract has tests.
    suite, _, test = name.rpartition(".")
    return test == "setUp" and any(p.startswith(suite + ".") for p in passes)


def classify(record: dict, passes: set[str], tests: int) -> tuple[str, str]:
    """(class, why it fits none), from a record's own facts. `tests` is how
    many tests the baseline ran."""
    passed, failing = record["passed"], record["failing"]
    exit_code, error_kind = record["exit"], record["error_kind"]
    if record["timed_out"]:
        if error_kind == "compile":
            return "", "is marked both timed out and a compile error"
        return TIMED_OUT, ""
    if error_kind == "compile":
        if passed or failing or exit_code in (None, 0):
            return "", "is marked a compile error but forge reported results or exited 0"
        return COMPILE_ERROR, ""
    if error_kind:
        return "", f"forge failed with {error_kind!r}, which is neither a kill nor a compile error"
    if failing:
        if exit_code in (None, 0):
            return "", f"lists failing tests but forge exited {exit_code}"
        unbacked = [name for name in failing if not _backed(name, passes)]
        if unbacked:
            return "", ("is failed only by tests that do not pass on the unmutated tree: "
                        + "; ".join(unbacked[:3]))
        return KILLED, ""
    if passed == tests and exit_code == 0:
        return SURVIVED, ""
    if exit_code == 0:
        return "", f"reports {passed} of {tests} test(s) passing, none failing, and exit 0"
    return "", f"reports no failing test and forge exited {exit_code}"


def evaluate(c: Collector, run: ev.Run) -> None:
    for rel in REQUIRED:
        c.artifact(rel)
    build = None
    if c.files(solast.BUILD_INFO):
        build = c.parse("mutation.build_info", lambda: solast.Build(solast.load_build_infos(run)))

    core = (eng_mod.load_meta(run.eng).get("applicability") or {}).get("core_contracts")
    if not c.is_list("intake.core_contracts", core):
        return
    not_names = [name for name in core if not isinstance(name, str) or not name.strip()]
    if not c.add("intake.core_contracts_declared", bool(core) and not not_names,
                 "no core contract is named, so there is nothing to measure the kill rate on"
                 if not core else f"not contract names: {not_names[:3]}"):
        return
    core = [name.strip() for name in core]

    limit = (run.meta.get("params") or {}).get("mutation_limit")

    def recorded() -> bool:
        if not _count(limit):
            raise ev.EvidenceError(f"params.mutation_limit is {limit!r}, not a count")
        return True

    capped = c.check("params.mutation_limit", recorded) and limit > 0

    baseline = c.parse("mutation.baseline",
                       lambda: forge.parse_results_full(run.text(BASELINE), BASELINE))
    if baseline is not None:
        c.add("mutation.baseline", *forge.suite_ok(baseline, "baseline"))
    corpus = c.parse("mutation.corpus", lambda: _corpus(run))
    records = c.parse("mutation.results", lambda: _results(run))
    if baseline is None or corpus is None or records is None:
        return

    # The runner does not name a mutant: its id is the digest of it.
    misnamed = sorted({str(r["id"]) for r in records if r["id"] != stable_id(r)})
    c.add("mutation.ids_stable", not misnamed,
          f"{len(misnamed)} record(s) carry an id that is not the digest of their mutant, "
          f"for example {misnamed[:3]}")
    result_ids = Counter(stable_id(r) for r in records)
    twice = sorted(i for i, n in result_ids.items() if n > 1)
    c.add("mutation.results_unique", not twice,
          f"{len(twice)} mutant(s) have more than one record, for example {twice[:3]}")
    # The corpus is everything the tool generated. A mutant of it with no
    # record was dropped somewhere, unless the run says it was capped.
    corpus_ids = {stable_id(m) for m in corpus}
    missing = sorted(corpus_ids - set(result_ids))
    invented = sorted(set(result_ids) - corpus_ids)
    c.add("mutation.corpus_covered", not invented and (not missing or capped),
          "; ".join(part for part in (
              f"{len(missing)} mutant(s) the tool generated have no record, for example "
              f"{missing[:3]}" if missing and not capped else "",
              f"{len(invented)} record(s) match no mutant of the corpus, for example "
              f"{invented[:3]}" if invented else "") if part))
    if capped:
        c.dry_run.append(
            f"the run was capped at {limit} mutant(s) by params.mutation_limit: it recorded "
            f"{len(records)} of the {len(corpus)} mutant(s) the tool generated")

    unshaped = [f"{r['id']}: {problem}" for r in records
                for problem in [_fact_problem(r)] if problem]
    c.add("mutation.facts", not unshaped, "; ".join(unshaped[:3]))

    passes = _passes(baseline)
    classed = []
    for record in records:
        problem = _fact_problem(record)
        cls, why = ("", problem) if problem else classify(record, passes, len(baseline))
        classed.append((record, stable_id(record), cls, why))
    unreadable = [f"{r['id']} ({r['file']}) {why}" for r, _, _, why in classed if why]
    c.add("mutation.classified", not unreadable, "; ".join(unreadable[:3]))

    core_files = None
    if build is not None:
        problems, files = [], set()
        for name in core:
            where = build.sources(name)
            if not where:
                problems.append(f"{name} is not a contract in the sealed build-info")
            elif len(where) > 1:
                problems.append(f"{name} is defined in more than one file: {', '.join(where)}")
            else:
                files.add(where[0])
        if c.add("intake.core_contracts_in_build", not problems, "; ".join(problems[:3])):
            core_files = files

    def is_core(record: dict) -> bool:
        return core_files is not None and solast.normalize(record["file"]) in core_files

    everything = Counter(cls for _, _, cls, _ in classed)
    in_core = [(r, cls) for r, _, cls, _ in classed if is_core(r)]
    core_counts = Counter(cls for _, cls in in_core)
    runnable = core_counts[KILLED] + core_counts[SURVIVED]
    rate = kill_rate(core_counts[KILLED], runnable)
    all_runnable = everything[KILLED] + everything[SURVIVED]
    c.note("mutation", {
        "total": len(records),
        **{cls: everything[cls] for cls in CLASSES},
        "kill_rate_pct_all": kill_rate(everything[KILLED], all_runnable),
        "core_files": sorted(core_files) if core_files is not None else None,
        "core_total": len(in_core),
        **{f"core_{cls}": core_counts[cls] for cls in CLASSES},
        "core_kill_rate_pct": rate,
        "not_runnable_total": everything[COMPILE_ERROR] + everything[TIMED_OUT],
        "not_runnable": [{"id": r["id"], "file": r["file"], "class": cls}
                         for r, _, cls, _ in classed if cls in NOT_RUNNABLE][:LISTED],
    })

    if build is not None:
        with_mutants = {solast.normalize(r["file"]) for r, cls in in_core if cls in RUNNABLE}
        # A contract the build places in two files already failed above.
        without = sorted(
            name for name in core
            if len(build.sources(name)) == 1 and build.sources(name)[0] not in with_mutants)
        c.add("mutation.core_has_mutants", not without,
              f"core contract(s) with no runnable mutant in the corpus: {without}")

    c.add("mutation.core_rate", meets_threshold(core_counts[KILLED], runnable),
          f"the kill rate over the core contracts is {rate}% of {runnable} runnable mutant(s); "
          f"SPEC asks for {THRESHOLD}%")

    core_total = len(in_core)
    not_runnable = core_counts[COMPILE_ERROR] + core_counts[TIMED_OUT]
    share = not_runnable / core_total if core_total else 0.0
    within = core_total > 0 and not_runnable <= NON_RUNNABLE_CAP * core_total
    found = (f"{not_runnable} of {core_total} core mutant(s) ({share:.1%}) did not compile "
             f"or timed out" if core_total else "the corpus holds no mutant of a core contract")
    c.add("mutation.core_not_runnable_capped", within,
          f"{found}; at most {NON_RUNNABLE_CAP:.0%} is accepted, or the rate describes "
          f"a minority of the core corpus", passed=found)

    needs = [r for r, _, cls, _ in classed
             if cls == SURVIVED or (cls == TIMED_OUT and is_core(r))]
    exceptions = governance.load_exceptions(c, run, "mutation") or []
    triaged = {str(entry["finding_id"]): entry for entry in exceptions}
    untriaged = [r for r in needs if (triaged.get(r["id"]) or {}).get("file") != r["file"]]
    c.add("mutation.triaged", not untriaged,
          f"{len(untriaged)} surviving or timed-out core mutant(s) have no exception entry, "
          f"for example {[(r['id'], r['file']) for r in untriaged[:3]]}")
    stale = sorted(set(triaged) - {r["id"] for r in needs})
    if stale:
        c.add("mutation.triage_current", False,
              f"exception entries name mutants that no longer need one: {stale[:4]}",
              blocking=False)
    used = [triaged[r["id"]] for r in needs if r["id"] in triaged]
    if used:
        governance.ratified(c, run, used, kind="exception")
