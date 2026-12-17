"""Stage 4's handoff to triage: what the event audit found, by id.

Section 5.11 of the plan: "Stage 4 records that its findings were handed to triage." The
owner, 2026-12-17 (D68): it lands now. One module holds the shape, so three cannot
disagree about an id. The runner writes the record from the audit it just sealed. The
Stage 4 gate derives it again from that audit and refuses a difference. The triage inbox
(`hacvsp findings`) lists the findings of the latest run's record.

An id is the finding's kind, its file and its function, and for an unindexed event the
event: `missing-event:src/Counter.sol::constructor`. The kinds are the gate's suppression
ids. The audit is the truth: the record names what is in it and nothing else.
"""
from __future__ import annotations

import json
from pathlib import Path

AUDIT = "EVENT_EMISSION_AUDIT.json"
FILE = "TRIAGE_HANDOFF.json"
TOOL = "event-audit"
# The audit's lists, and the kind the gate's suppressions name for each.
KINDS = (("missing_events", "missing-event"), ("indexing_warnings", "unindexed-event"))


def inbox_command(slug: str) -> str:
    return f"hacvsp findings --engagement {slug}"


def _read(audit_path: Path) -> dict:
    audit = json.loads(Path(audit_path).read_text())
    if not isinstance(audit, dict):
        raise ValueError("the audit is not an object")
    return audit


def _lists(audit: dict) -> dict:
    """The audit's two lists, each checked: a list of findings, each with what an id needs."""
    out = {}
    for key, kind in KINDS:
        items = audit[key]  # a list the audit must hold: none is defaulted here
        if not isinstance(items, list):
            raise ValueError(f"{key} is not a list")
        for item in items:
            needed = ("source", "function", "contract") + (("event",) if kind == "unindexed-event" else ())
            for field in needed:
                if not isinstance(item, dict) or field not in item:
                    raise KeyError(f"{key} holds a finding without {field}")
        out[key] = items
    return out


def from_audit(audit: dict, engagement: str | None = None) -> dict:
    """The record of an audit. An audit without its lists, or a finding without what an id
    needs, raises: nothing is defaulted. The gate refuses such an audit, and the runner's
    step fails, before any record is read."""
    lists = _lists(audit)
    findings, counts = [], {}
    for (key, kind), items in zip(KINDS, lists.values()):
        counts[key] = len(items)
        for item in items:
            where = f"{item['source']}::{item['function']}"
            finding = {"kind": kind, "file": item["source"], "contract": item["contract"],
                       "function": item["function"]}
            if kind == "unindexed-event":  # a function may emit several: the id names the event
                finding["event"] = item["event"]
                where += f":{item['event']}"
            finding = {"id": f"{kind}:{where}", **finding}
            findings.append(finding)
    return {"stage": 4, "tool": TOOL, "audit": AUDIT, "engagement": engagement,
            "counts": counts, "findings": findings, "inbox": inbox_command(engagement)}


def render(record: dict) -> str:
    return json.dumps(record, indent=2, sort_keys=True) + "\n"


def write(audit_path: Path, out_path: Path, slug: str) -> Path:
    """The runner's step: the record of the audit at `audit_path`, written beside it. An
    audit that gives no record raises, and the runner fails."""
    out_path = Path(out_path)
    out_path.write_text(render(from_audit(_read(audit_path), slug)))
    return out_path


def write_if_possible(audit_path: Path, out_path: Path, slug: str) -> Path | None:
    """import-legacy's step. A v0.1.0 engagement's audit is imported to be judged, not
    refused at the door: when it gives no record (not JSON, a list missing, a finding
    without what an id needs), none is written and this returns None. The gate then
    refuses that audit for what it is, by name."""
    try:
        record = from_audit(_read(audit_path), slug)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    out_path = Path(out_path)
    out_path.write_text(render(record))
    return out_path
