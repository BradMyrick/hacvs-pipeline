"""Stage 6 gate: standards compliance.

The gate reads forge's own results and the standards the intake declared. A
declared standard with no passing suite is a failure. A skipped test is not a
pass. A run in which nothing matched is not a suite, even though forge exits 0.
"""
from __future__ import annotations

import re

from .. import engagement as eng_mod
from .. import evidence as ev
from .. import forge
from ..gatecore import Collector

RESULTS = "compliance-results.ndjson"


def _norm(value) -> str:
    """ERC-20, ERC20 and erc20 are one token."""
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def evaluate(c: Collector, run: ev.Run) -> None:
    applicability = eng_mod.load_meta(run.eng).get("applicability") or {}
    standards = applicability.get("erc_standards")
    if not c.is_list("intake.erc_standards", standards):
        return
    if not standards:
        c.add("intake.erc_standards_declared", False,
              "no standards are declared: declare the ones that apply, or NONE on purpose")
        return
    if [str(s).upper() for s in standards] == ["NONE"]:
        c.add("compliance.not_applicable", True,
          passed="NONE declared at intake; no suite applies")
        c.note("skipped_reason", "NONE declared at intake")
        return
    raw = c.text(RESULTS)
    if raw is None:
        return
    tests = c.parse("compliance.results", lambda: forge.parse_results(raw, RESULTS))
    if tests is None:
        return
    c.add("compliance.tests", *forge.suite_ok(tests, "compliance"))
    passing = [t for t in tests if t.get("status") == forge.SUCCESS]
    for standard in standards:
        token = _norm(standard)
        covered = any(token and token in _norm(part)
                      for t in passing for part in (t["contract"], t["file"], t["test"]))
        c.add(f"compliance.suite:{standard}", covered,
              f"no passing conformance suite for {standard}")
    c.note("standards", standards)
    c.note("tests", len(tests))
