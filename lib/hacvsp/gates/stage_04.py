"""Stage 4 gate: event emission and indexing.

The finding lists are the truth; the summary counts must agree with them. The
runner hands over the audit unfiltered, and this gate honors a suppression only
when the auditor ratified it and it names the file and the function.

The run also carries TRIAGE_HANDOFF.json, the record of what the audit handed to triage
(the plan's section 5.11). It is required, and it is held to the audit: lib/hacvsp/handoff.py
writes it and derives it again here, so an id means one thing in the record, in this gate
and in the inbox.
"""
from __future__ import annotations

from .. import evidence as ev
from .. import governance
from .. import handoff as handoff_mod
from ..gatecore import Collector

RAW = "EVENT_EMISSION_AUDIT.json"
HANDOFF = handoff_mod.FILE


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
    _handoff(c, audit, run.eng.name)


def _handoff(c: Collector, audit: dict, engagement: str) -> None:
    """The record of what the audit handed to triage: required, the audit's own, and
    naming this engagement's inbox."""
    record = c.json(HANDOFF)
    if record is None or not c.is_dict("handoff.shape", record):
        return
    try:
        expected = handoff_mod.from_audit(audit, record.get("engagement"))
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        c.add("handoff.derived", False, f"the audit's findings cannot be given ids: {exc!r}")
        return
    c.add("handoff.counts", record.get("counts") == expected["counts"],
          f"the handoff counts {record.get('counts')} and the audit's lists {expected['counts']}")
    c.add("handoff.findings", record.get("findings") == expected["findings"],
          f"the handoff names {len(record.get('findings') or [])} finding(s) and the audit "
          f"{len(expected['findings'])}: " + "; ".join(f["id"] for f in expected["findings"][:4]))
    c.add("handoff.engagement", record.get("engagement") == engagement,
          f"the handoff names engagement {record.get('engagement')!r} and this is {engagement!r}")
    c.add("handoff.inbox", record.get("inbox") == expected["inbox"],
          f"the handoff names the inbox {record.get('inbox')!r}, not {expected['inbox']!r}")


def _contracts(value):
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ev.EvidenceError("the event audit loaded no contract")
    return True


def _none(items: list, what: str):
    return not items, (f"{len(items)} function(s) {what}: "
                       + "; ".join(f"{i.get('contract')}.{i.get('function')}" for i in items[:4]))
