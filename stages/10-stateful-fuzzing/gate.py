#!/usr/bin/env python3
"""Stage 10 gate entry. The evaluator is hacvsp.gates.stage_10."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
from hacvsp import gatecli  # noqa: E402

gatecli.main(10)
