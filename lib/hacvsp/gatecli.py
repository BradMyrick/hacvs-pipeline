"""Command line for stages/NN-*/gate.py. The logic lives in hacvsp.gates.

Exit status: 0 when the decision is GO, 1 otherwise. The JSON on stdout is the
whole verdict: decision, failures, warnings, evidence, details and every check.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import gatecore


def main(n: int) -> None:
    ap = argparse.ArgumentParser(description=f"Stage {n} gate")
    ap.add_argument("--engagement-dir", required=True)
    ap.add_argument("--run", default=None,
                    help="run id. Defaults to the latest run of this stage.")
    args = ap.parse_args()
    verdict = gatecore.evaluate_engagement(Path(args.engagement_dir).resolve(), n, args.run)
    print(json.dumps(verdict.to_dict()))
    raise SystemExit(0 if verdict.decision() == gatecore.GO else 1)


if __name__ == "__main__":  # pragma: no cover
    main(int(sys.argv[1]))
