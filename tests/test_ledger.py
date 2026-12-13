"""Ledger binding, cadence rollup equality, repin supersede, DRY_RUN, and status --json."""
import contextlib
import io
import json
import unittest
from unittest import mock

import support
from hacvsp import engagement as eng_mod, ledger, main as cli, spec
from support import COMMIT, TOOLCHAIN, Engagement


def _verdict(stage: int, decision: str = "GO", *, commit: str = COMMIT,
             digest: str = TOOLCHAIN["tools_image_digest"], profile: str = "audit",
             run_id: str | None = None, dry_run: list | None = None) -> dict:
    return {
        "stage": stage,
        "stage_name": spec.stage_by_order(stage)["stage"],
        "cadence": spec.stage_by_order(stage)["cadence"],
        "decision": decision,
        "run_id": run_id or f"20261213T000000Z-s{stage:02d}-aaaaaa",
        "commit": commit,
        "toolchain": {**TOOLCHAIN, "tools_image_digest": digest},
        "profile": profile,
        "mode": "enforce",
        "params": {},
        "checks": [],
        "failures": [] if decision != "NO_GO" else ["failed"],
        "warnings": [],
        "dry_run": dry_run or ([] if decision != "DRY_RUN" else ["capped"]),
    }


class LedgerRollupAndSupersede(support.FixtureCase):
    def _fill_tier(self, eng: Engagement, stages, **kw):
        for n in stages:
            ledger.append(eng.dir, _verdict(n, **kw))
        return ledger.load(eng.dir)

    def test_pr_tier_rolls_up_to_go_only_when_all_stages_share_commit_toolchain_and_profile(self):
        eng = Engagement(self.root / "rollup-go")
        led = self._fill_tier(eng, range(1, 8))
        self.assertEqual(led["overall"]["pr_commit_tier"], "GO")
        self.assertEqual(led["overall"]["release_gate_tier"], "PENDING")
        self.assertEqual(led["rollup_reasons"], {})

    def test_mixed_commit_mixed_toolchain_or_mixed_profile_is_no_go(self):
        cases = [
            ("mixed commit", {"commit": "d" * 40}, "mixed or missing commits"),
            ("mixed toolchain", {"digest": "sha256:" + "f" * 64}, "mixed or missing tools_image_digest"),
            ("mixed profile", {"profile": "scan"}, "mixed or missing profiles"),
        ]
        for label, override, want_reason in cases:
            with self.subTest(case=label):
                eng = Engagement(self.root / f"mix-{label.replace(' ', '-')}")
                self._fill_tier(eng, range(1, 7))
                led = ledger.append(eng.dir, _verdict(7, **override))
                self.assertEqual(led["overall"]["pr_commit_tier"], "NO_GO")
                self.assertIn(want_reason, led["rollup_reasons"]["pr_commit_tier"])

    def test_dry_run_stage_rolls_up_to_dry_run_never_go(self):
        eng = Engagement(self.root / "rollup-dry")
        self._fill_tier(eng, range(1, 7))
        led = ledger.append(eng.dir, _verdict(7, decision="DRY_RUN"))
        self.assertEqual(led["overall"]["pr_commit_tier"], "DRY_RUN")

    def test_supersede_resets_latest_and_rollup_without_rewriting_history(self):
        eng = Engagement(self.root / "sup")
        self._fill_tier(eng, range(1, 8))
        before_count = len(ledger.load(eng.dir)["verdicts"])
        new_commit = "d" * 40
        led = ledger.supersede(eng.dir, COMMIT, new_commit)
        # History preserved + 1 superseded record appended
        self.assertEqual(len(led["verdicts"]), before_count + 1)
        self.assertEqual(led["verdicts"][-1]["kind"], "superseded")
        self.assertEqual(led["verdicts"][-1]["previous_commit"], COMMIT)
        self.assertEqual(led["verdicts"][-1]["commit"], new_commit)
        # Active latest and rollup reset to PENDING
        for n in range(1, 8):
            self.assertIsNone(ledger.latest(led, n))
        self.assertEqual(led["overall"]["pr_commit_tier"], "PENDING")
        # Full stage history still retains prior verdicts
        self.assertEqual(len(ledger.stage_history(led, 1)), 1)

        # New verdicts at the new commit roll up to GO cleanly
        led2 = self._fill_tier(eng, range(1, 8), commit=new_commit)
        self.assertEqual(led2["overall"]["pr_commit_tier"], "GO")

    def test_build_record_binds_run_metadata_and_signatures(self):
        eng = Engagement(self.root / "build-rec")
        run_meta = {
            "run_id": "20261213T000000Z-s13-abcdef",
            "status": "completed",
            "target": {"commit": COMMIT, "tree_clean_before": True},
            "tree_clean_after": True,
            "toolchain": TOOLCHAIN,
            "profile": "audit",
            "mode": "enforce",
            "params": {"mutation_limit": 0},
            "runner_exit": 0,
        }
        verdict = {
            "decision": "GO",
            "run_id": run_meta["run_id"],
            "failures": [],
            "warnings": [],
            "evidence": [],
            "details": {"signer:signoff": {"id": "anvil0", "address": "0x1"}},
            "checks": [{"id": "sig:signoff.valid", "ok": True}],
            "dry_run": [],
        }
        rec = ledger.build_record(eng.dir, 13, verdict, run_meta=run_meta, runner_exit=0)
        self.assertEqual(rec["commit"], COMMIT)
        self.assertEqual(rec["toolchain"], TOOLCHAIN)
        self.assertEqual(rec["profile"], "audit")
        self.assertEqual(rec["mode"], "enforce")
        self.assertEqual(rec["tree_clean"], {"before": True, "after": True})
        self.assertEqual(rec["runner"], {"status": "completed", "exit": 0})
        self.assertEqual(rec["signatures"]["signoff"]["id"], "anvil0")

    def test_status_json_command_emits_structured_status(self):
        eng = Engagement(self.root / "status-json")
        self._fill_tier(eng, range(1, 8))
        buf = io.StringIO()
        with mock.patch.object(eng_mod, "path", return_value=eng.dir), contextlib.redirect_stdout(buf):
            cli.main(["status", "--engagement", "demo", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(data["engagement"], "demo")
        self.assertEqual(data["commit"], COMMIT)
        self.assertEqual(data["overall"]["pr_commit_tier"], "GO")
        self.assertEqual(data["overall"]["release_gate_tier"], "PENDING")
        self.assertEqual(len(data["stages"]), 14)
        self.assertEqual(data["stages"][0]["decision"], "GO")
        self.assertEqual(data["stages"][7]["decision"], "PENDING")


if __name__ == "__main__":
    unittest.main()
