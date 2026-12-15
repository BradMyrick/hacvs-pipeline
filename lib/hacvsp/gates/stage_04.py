"""Stage 4 gate: event emission and indexing.

The finding lists are the truth; the summary counts must agree with them. The
runner hands over the audit unfiltered, and this gate honors a suppression only
when the auditor ratified it and it names the file and the function.
"""
from __future__ import annotations

from .. import evidence as ev
from .. import governance
from ..gatecore import Collector

RAW = "EVENT_EMISSION_AUDIT.json"


def evaluate(c: Collector, run: ev.Run) -> None:
    audit = c.json(RAW)
    if audit is None or not c.is_dict("audit.shape", audit):
        return
    summary = audit.get("summary")
    missing = audit.get("missing_events")
    warnings = audit.get("indexing_warnings")
    applied = audit.get("suppressed")
    if not (c.is_dict("audit.summary", summary) and c.is_list("audit.missing_events", missing)
            and c.is_list("audit.indexing_warnings", warnings) and c.is_list("audit.suppressed", applied)):
        return
    c.add("audit.raw", not applied,
          f"the runner suppressed {len(applied)} finding(s) before the gate could check them")
    c.add("events.counts_agree",
          summary.get("missing_event_failures") == len(missing)
          and summary.get("indexing_warnings") == len(warnings),
          "summary counts do not match the finding lists")
    contracts = summary.get("contracts")
    c.check("events.contracts", lambda: _contracts(contracts))
    functions = summary.get("functions_checked")
    if not isinstance(functions, int) or isinstance(functions, bool) or functions < 0:
        # Without the count the gate cannot tell whether any function was checked, and
        # until 2026-12-14 such a summary raised nothing here. An audit written before the
        # count had this name reads the same way, and does not pass.
        c.add("events.functions", False,
              "the event audit's summary does not count the functions it checked (functions_checked)")
    elif functions == 0:
        c.add("events.functions", False, "no public or external state-changing function was found",
              blocking=False)

    entries = governance.load_suppressions(c, run)
    ratified = governance.ratified(c, run, entries or [])

    def uncovered(items: list, finding_id: str):
        out = []
        for item in items:
            if not isinstance(item, dict) or not item.get("source") or not item.get("function"):
                raise ev.EvidenceError(f"an event-audit finding lacks its source or function: {item}")
            covered = ratified and any(
                governance.covers(e, tool="event-audit", finding_id=finding_id,
                                  file=item["source"], function=item["function"])
                for e in entries)
            if not covered:
                out.append(item)
        return out

    c.check("events.missing", lambda: _none(uncovered(missing, "missing-event"),
                                           "mutate critical state without emitting"))
    c.check("events.indexed", lambda: _none(uncovered(warnings, "unindexed-event"),
                                            "emit an event without an indexed identity topic"))


def _contracts(value):
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ev.EvidenceError("the event audit loaded no contract")
    return True


def _none(items: list, what: str):
    return not items, (f"{len(items)} function(s) {what}: "
                       + "; ".join(f"{i.get('contract')}.{i.get('function')}" for i in items[:4]))
