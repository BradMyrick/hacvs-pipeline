"""The vacuity record that takes a synthetic engagement through Stage 12.

The owner, 2026-12-16: "we should have a test report that passes this for e2e testing", and
"I'm not asking for synthetic real reports to ever pass".

Stage 12's gate reads review/KONTROL_VACUITY.md for two things: that it is there, and that it
names every proof that passed. That record is the auditor's statement, so no synthetic
engagement has one, and the stage could not pass its check without a review.

This writes a record that satisfies the check, naming exactly the proofs the engagement's
latest Stage 12 verdict passed. It is for development on synthetic engagements. The record
begins with a marker and says what it is, and Stage 13's gate refuses it there: it takes a
synthetic engagement through Stage 12 and no further.

    python3 tests/e2e_vacuity.py SLUG
    ./bin/hacvsp gate 12 --engagement SLUG

make test does not collect it: its name does not start with test_. Its tests are in
tests/test_e2e_vacuity.py.
"""
from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))  # noqa: E402

from hacvsp import engagement as eng_mod, ledger  # noqa: E402
from hacvsp.gates import stage_12, stage_13  # noqa: E402

STAMP = "%Y-%m-%dT%H:%M:%SZ"


def passed(eng_dir: Path) -> tuple[str, list[str]]:
    """(run id, the proofs it passed) of the engagement's latest Stage 12 verdict. Each way
    this cannot be had is a refusal that says why."""
    if not (eng_dir / "engagement.json").is_file():
        raise SystemExit(f"{eng_dir} is not an engagement: it has no engagement.json")
    verdict = ledger.latest(ledger.load(eng_dir), stage_12.STAGE)
    if verdict is None:
        raise SystemExit(f"{eng_dir.name}: its ledger holds no Stage 12 verdict. Run the stage first.")
    names = ((verdict.get("details") or {}).get("kontrol") or {}).get("passed")
    if not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
        raise SystemExit(f"{eng_dir.name}: Stage 12's latest verdict, run {verdict.get('run_id')}, "
                         f"passed no proof that a record could name (it says {names!r}).")
    return verdict["run_id"], list(names)


def record(slug: str, run_id: str, names: list[str], written: str) -> str:
    """The synthetic vacuity record of one run."""
    rows = "\n".join(f"| `{name}` | PASSED |" for name in names)
    return f"""{stage_13.SYNTHETIC_VACUITY}

# Kontrol vacuity record, synthetic

Written by `tests/e2e_vacuity.py` on {written} for the end-to-end verification of Stage 12.
It is not an audit document, and it claims nothing about any proof. It names each proof the
run passed, which is the whole of what Stage 12's gate reads in a vacuity record. An
engagement's record is the auditor's statement, and Stage 13's gate refuses this one.

- Engagement: {slug}
- Run: {run_id}

## The proofs this run passed

| Proof | Record |
|---|---|
{rows}
"""


def write(eng_dir: Path, written: str | None = None) -> list[str]:
    """Write the record into an engagement and return the proofs it names. Where a record is
    already there, nothing is written: it may be the auditor's."""
    path = eng_dir / stage_12.VACUITY_DOC
    if path.exists():
        raise SystemExit(f"{path} exists. An engagement's vacuity record may be the auditor's, "
                         "and this tool never replaces one.")
    run_id, names = passed(eng_dir)
    written = written or datetime.datetime.now(datetime.timezone.utc).strftime(STAMP)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(record(eng_dir.name, run_id, names, written))
    return names


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Write the synthetic vacuity record that takes a synthetic engagement "
                    "through Stage 12. Stage 13's gate refuses it.")
    ap.add_argument("engagement", help="the engagement's slug under engagements/")
    args = ap.parse_args(argv)
    try:
        eng_dir = eng_mod.path(args.engagement)
    except FileNotFoundError as exc:
        raise SystemExit(str(exc)) from exc
    names = write(eng_dir)
    print(f"wrote {stage_12.VACUITY_DOC} for {eng_dir.name}, naming {len(names)}: {', '.join(names)}")
    print(f"re-evaluate the stage with: ./bin/hacvsp gate 12 --engagement {eng_dir.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
