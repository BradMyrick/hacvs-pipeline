"""lib/hacvsp/acks.py: AiWrangler's ledger of one engagement, read, and its export.

PR 4 (the plan's section 5.11). The owner, 2026-12-16: "pr4 is a go".
Every shape here is a real record of @kodr/aiwrangler 0.1.7 (tests/fixtures/aiwrangler-0.1.7/),
changed only where a test says so.
"""
import contextlib
import datetime
import hashlib
import io
import json
import shutil
import unittest
from pathlib import Path
from unittest import mock

import support
import test_stage_13
from hacvsp import acks, engagement as eng_mod, main, sig, signing
from hacvsp.evidence import EvidenceError
from support import Engagement, failed_ids

NOW = "2026-12-16T00:00:00+00:00"
FIX = Path(__file__).resolve().parent / "fixtures" / "aiwrangler-0.1.7"
LEDGER = acks.DEFAULT_LEDGER
ACKED, BLOCKS, VACUOUS, EGRESS_OFF, NOTICE = ("acknowledged.jsonl", "blocks.jsonl", "vacuous.jsonl",
                                              "egress-off.jsonl", "notice.jsonl")
FILES = {ACKED: {"check": 4, "ack": 3}, BLOCKS: {"check": 15, "plan": 4, "ack": 3},
         NOTICE: {"notice": 1}, VACUOUS: {"check": 1}, EGRESS_OFF: {"check": 1}}


def lines(name: str) -> list[str]:
    """The real file, a line a record."""
    return (FIX / name).read_text().splitlines()


A, B = lines(ACKED), lines(BLOCKS)


def hash_of(line: str) -> str:
    """The diff hash a real record carries."""
    return json.loads(line)["diffHash"]


def record(name: str, n: int) -> dict:
    return json.loads(lines(name)[n])


def changed(name: str, n: int, **fields) -> str:
    """Record `n` (counted from 0) of the real file with `fields` set; `...` removes the field."""
    r = record(name, n)
    for key, value in fields.items():
        if value is ...:
            r.pop(key, None)
        else:
            r[key] = value
    return json.dumps(r)


def edited(name: str, n: int, fn) -> str:
    """The real record with `fn` applied to it."""
    r = record(name, n)
    fn(r)
    return json.dumps(r)


class LedgerCase(support.FixtureCase):
    def ledger(self, records: list[str], **config) -> Engagement:
        """An engagement whose ledger holds `records`, and engagement.json from support.config."""
        self._n += 1
        eng = Engagement(self.root / f"ledger-{self._n}")
        eng.write("engagement.json", support.config(**config))
        eng.write(LEDGER, "\n".join(records) + "\n")
        return eng

    def read(self, records: list[str], **config) -> list[dict]:
        return acks.read_ledger(self.ledger(records, **config).dir)

    def judge(self, records: list[str], **config) -> dict:
        return acks.judge(self.read(records, **config))


class TheReader(LedgerCase):
    def test_the_real_records_read_whole(self):
        for name, kinds in FILES.items():
            with self.subTest(file=name):
                got = {}
                for rec in self.read(lines(name)):
                    got[rec["kind"]] = got.get(rec["kind"], 0) + 1
                self.assertEqual(got, kinds)

    def test_a_check_keeps_what_the_export_lists(self):
        (check,) = self.read([A[0]])
        self.assertEqual(check, {
            "kind": "check", "ts": "2026-12-10T15:26:29.727Z", "action": "human",
            "diff_hash": "cddbdeb556699d1d0a731110475030d449b690fceebdf14fa7269b4a893092c8",
            "files": ["docker/pin.sh", "tests/test_pin_script.py"], "examined": 2,
            "findings": [{"rule": "SEVERITY", "severity": "human", "subject": "(super)/(semantic):-"}],
            "reasons": ["SEVERITY changed paths could cause serious-to-severe damage if wrong; "
                        "human review required"],
            "overrides_active": False})

    def test_a_check_with_no_uncommitted_file_has_no_diff_hash(self):
        (check,) = self.read([B[1]])
        self.assertEqual((check["action"], check["diff_hash"], check["files"], check["examined"]),
                         ("pass", None, [], 0))
        self.assertEqual(check["reasons"], ["no dirty files in any tracked repo"])

    def test_an_acknowledgement_keeps_its_channel_and_its_note(self):
        first, second = self.read(A[1:3])
        self.assertEqual((first["ts"], first["diff_hash"], first["rules"], first["by"], first["channel"],
                          first["note"]),
                         ("2026-12-10T15:29:40.692Z", hash_of(A[0]), ["SEVERITY"], "cli", "tty", None))
        self.assertEqual((second["by"], second["channel"]), ("mcp", "elicitation"))
        self.assertEqual(second["note"], record(ACKED, 2)["note"])
        self.assertTrue(second["note"].startswith("Brad, you chose"))

    def test_a_plan_and_a_notice_pass_through(self):
        (plan,) = self.read([B[4]])
        self.assertEqual(plan, {"kind": "plan", "ts": "2026-12-14T19:11:22.366Z"})
        (notice,) = self.read(lines(NOTICE))
        self.assertEqual(notice, {"kind": "notice", "ts": "2026-12-09T20:31:40.122Z",
                                  "message": "loop state reset via mcp"})

    def test_the_tool_closes_a_finding_and_this_reader_agrees(self):
        records = self.read(A)
        judged = acks.judge(records)
        reference = judged["reference"]
        self.assertEqual((reference["action"], reference["diff_hash"]), ("pass", hash_of(A[6])))
        self.assertEqual(judged["open"], {"block": 0, "review": 0, "human": 0})
        self.assertEqual([(f["rule"], f["acknowledged"]) for f in reference["findings"]],
                         [("SEVERITY", True)])
        first = acks.judge(records[:4])
        self.assertEqual((first["reference"]["action"], first["reference"]["diff_hash"]),
                         ("pass", hash_of(A[3])))
        self.assertEqual(first["open"]["human"], 0)

    def test_an_acknowledgement_counts_from_wherever_it_sits(self):
        """The owner acknowledges and the check runs again. The tool reads the latest
        acknowledgement for a hash at each check, so one counts before and after the check."""
        self.assertEqual(self.judge([A[6]])["open"]["human"], 1)
        self.assertEqual(self.judge([A[5], A[6]])["open"]["human"], 0)
        after = self.judge([A[4], A[5]])
        self.assertEqual((after["reference"]["action"], after["open"]["human"]), ("human", 0))

    def test_only_the_latest_acknowledgement_on_a_hash_counts(self):
        """The tool reads one acknowledgement for a hash, the latest. An earlier one is superseded."""
        check, own = A[4], A[5]
        ellipsis = changed(BLOCKS, 9, diffHash=hash_of(check))  # the real one naming an ellipsis, moved
        self.assertEqual(self.judge([check, own, ellipsis])["open"]["human"], 1)
        self.assertEqual(self.judge([check, ellipsis, own])["open"]["human"], 0)
        self.assertEqual(self.judge([check, ellipsis])["open"]["human"], 1)

    def test_a_block_finding_is_never_acknowledged(self):
        """A block finding stays open under an acknowledgement naming its rule and `*`."""
        check = B[6]  # fix: SELFREPORT, a block finding
        ack = changed(BLOCKS, 8, rules=["SELFREPORT", "*"])
        self.assertEqual(hash_of(ack), hash_of(check))
        self.assertEqual(self.judge([check, ack])["open"], {"block": 1, "review": 0, "human": 0})

    def test_a_review_finding_is_held_to_the_same_rule(self):
        """The tool acknowledges no review finding. Section 5.11 holds them to the rule as well."""
        check = B[2]  # fix: RULE-5, a review finding
        named = changed(ACKED, 1, diffHash=hash_of(check), rules=["RULE-5"])
        self.assertEqual(self.judge([check, named])["open"]["review"], 0)
        other = changed(ACKED, 1, diffHash=hash_of(check), rules=["SEVERITY"])
        self.assertEqual(self.judge([check, other])["open"]["review"], 1)
        # In the real span SCOPE stays open under the two real acknowledgements on its hash.
        self.assertEqual(self.judge(B[7:10])["open"], {"block": 1, "review": 1, "human": 0})
        self.assertEqual(self.judge(B[7:11])["open"], {"block": 0, "review": 1, "human": 0})

    def test_an_ellipsis_covers_nothing_and_the_breaker_is_named(self):
        judged = self.judge(B[18:])
        reference = judged["reference"]
        self.assertEqual((reference["action"], reference["diff_hash"]), ("human", hash_of(B[20])))
        self.assertTrue(reference["reasons"][0].startswith("circuit breaker: 3 consecutive"))
        self.assertEqual(judged["open"], {"block": 1, "review": 0, "human": 0})

    def test_the_two_degraded_records(self):
        (vacuous,) = self.read(lines(VACUOUS))
        self.assertEqual((vacuous["action"], vacuous["examined"]), ("degraded", 0))
        self.assertEqual(len(vacuous["reasons"]), 1)
        self.assertIn("vacuous check", vacuous["reasons"][0])
        (off,) = self.read(lines(EGRESS_OFF))
        self.assertEqual((off["action"], off["examined"], off["reasons"]),
                         ("degraded", None, [acks.EGRESS_OFF]))
        self.assertEqual((off["files"], off["findings"]), (["intake.md", "review/triage.md"], []))

    def test_no_ledger_is_no_record(self):
        self._n += 1
        eng = Engagement(self.root / "no-ledger")
        self.assertEqual(acks.read_ledger(eng.dir), [])
        self.assertEqual(acks.judge([])["reference"], None)

    def test_a_blank_line_is_skipped(self):
        self.assertEqual([rec["kind"] for rec in self.read(["", A[6], "  "])], ["check"])


def _file_entry(**fields) -> dict:
    return dict(record(BLOCKS, 12)["files"][0], **fields)


def _finding(fn):
    return lambda r: fn(r["findings"][0])


# Each refusal: what is wrong, the line (a real record changed), where in the line the reader
# stopped, and what it says after that.
REFUSALS = [
    ('a line that is not JSON',
     A[3][:40],
     '', 'is not JSON'),
    ('a line that is not an object',
     json.dumps(record(ACKED, 0)["files"]),
     '', 'is not an object'),
    ('a kind never captured',
     changed(BLOCKS, 4, kind="summary"),
     '', "kind is 'summary', a shape this reader has not captured"),
    ('a kind the tool can write and no real ledger held: override',
     changed(BLOCKS, 4, kind="override"),
     '', "kind is 'override'"),
    ('a kind the tool can write and no real ledger held: loop-reset',
     changed(BLOCKS, 4, kind="loop-reset"),
     '', "kind is 'loop-reset'"),
    ('a record without a time',
     changed(BLOCKS, 12, ts=...),
     '', 'ts is None, not text'),
    ('a time that is not text',
     changed(BLOCKS, 12, ts=17),
     '', 'ts is 17, not text'),
    ('a check without an action',
     changed(BLOCKS, 12, action=...),
     '', 'action is None, a shape this reader has not captured'),
    ('an action never captured',
     changed(BLOCKS, 12, action="skip"),
     '', "action is 'skip'"),
    ('a hash that is not a sha256',
     changed(BLOCKS, 12, diffHash="0" * 16),
     '', "diffHash is '0000000000000000'"),
    ('files that are not a list',
     changed(BLOCKS, 12, files="README.md"),
     '', 'files is not a list'),
    ('no file list at all',
     changed(BLOCKS, 12, files=...),
     '', 'files is not a list'),
    ('a file entry that is not an object',
     changed(BLOCKS, 12, files=["README.md"]),
     ' files[0]', 'is not an object'),
    ('a file of another repository',
     changed(BLOCKS, 12, files=[_file_entry(repo="vendor/lib")]),
     ' files[0]', "is in repository 'vendor/lib'"),
    ('an absolute path',
     changed(BLOCKS, 12, files=[_file_entry(path="/etc/passwd")]),
     ' files[0]', "path is '/etc/passwd'"),
    ('a path that leaves the engagement',
     changed(BLOCKS, 12, files=[_file_entry(path="../x.md")]),
     ' files[0]', "path is '../x.md'"),
    ('a negative count',
     changed(BLOCKS, 12, examinedFiles=-1),
     '', 'examinedFiles is -1, not a count'),
    ('a count that is true or false',
     changed(BLOCKS, 12, examinedFiles=True),
     '', 'examinedFiles is True, not a count'),
    ('no finding list',
     changed(BLOCKS, 12, findings=...),
     '', 'findings is not a list'),
    ('a finding without a rule',
     edited(BLOCKS, 2, _finding(lambda f: f.pop("rule"))),
     ' findings[0]', 'rule is None, not text'),
    ('a severity never captured',
     edited(BLOCKS, 2, _finding(lambda f: f.__setitem__("severity", "critical"))),
     ' findings[0]', "severity is 'critical'"),
    ('a finding without a subject',
     edited(BLOCKS, 2, _finding(lambda f: f.pop("subject"))),
     ' findings[0]', 'subject is None, not text'),
    ('no reason list',
     changed(ACKED, 3, reasons=...),
     '', 'reasons is not a list'),
    ('a reason that is not text',
     changed(ACKED, 3, reasons=[1]),
     ' reasons[0]', 'entry is 1, not text'),
    ('overrides that are not true or false',
     changed(BLOCKS, 12, overridesActive="no"),
     '', "overridesActive is 'no', not true or false"),
    ('overrides not said',
     changed(BLOCKS, 12, overridesActive=...),
     '', 'overridesActive is None, not true or false'),
    ('an acknowledgement without a hash',
     changed(ACKED, 1, diffHash=...),
     '', 'diffHash is None'),
    ('an acknowledgement through a channel never captured',
     changed(ACKED, 1, by="agent"),
     '', "acknowledged by 'agent' through 'tty'"),
    ('a confirmation never captured',
     changed(ACKED, 1, confirmation="email"),
     '', "acknowledged by 'cli' through 'email'"),
    ('an acknowledgement without rules',
     changed(ACKED, 1, rules=...),
     '', 'rules is not a list'),
    ('an acknowledgement naming no rule',
     changed(ACKED, 1, rules=[]),
     '', 'names no rule'),
    ('a rule that is not text',
     changed(ACKED, 1, rules=["SEVERITY", 5]),
     ' rules[1]', 'entry is 5, not text'),
    ('a notice without a message',
     changed(NOTICE, 0, message=...),
     '', 'message is None, not text'),
]
OFF, ON = {"egress": {"semantic": False}}, {"egress": {"semantic": True}}


class TheReaderRefuses(LedgerCase):
    def test_each_names_its_line(self):
        """The tool's own reader skips a line that does not parse. This one refuses it."""
        for about, line, at, said in REFUSALS:
            with self.subTest(about):
                eng = self.ledger([A[0], line])
                with self.assertRaises(EvidenceError) as caught:
                    acks.read_ledger(eng.dir)
                self.assertTrue(str(caught.exception).startswith(f"{LEDGER} line 2{at}: "), caught.exception)
                self.assertIn(said, str(caught.exception))

    def test_a_check_at_the_file_cap_is_still_read_and_says_how_many_it_listed(self):
        """The tool stops a check's file list at 200. The reader keeps the count; the gate
        refuses a reference at the cap, since its list may be cut short."""
        capped = changed(BLOCKS, 12, files=[_file_entry() for _ in range(acks.FILES_CAP)])
        (check,) = self.read([capped])
        self.assertEqual(len(check["files"]), acks.FILES_CAP)


class TheLedgerLocation(LedgerCase):
    def test_without_a_config_the_tool_s_default(self):
        eng = self.ledger([A[6]])
        self.assertEqual(acks.ledger_path(eng.dir), eng.path(LEDGER))
        eng.write(acks.CONFIG, OFF)
        self.assertEqual(acks.ledger_path(eng.dir), eng.path(LEDGER))

    def test_the_config_s_path_decides_where_the_ledger_is_read(self):
        self._n += 1
        eng = Engagement(self.root / "elsewhere")
        eng.write("engagement.json", support.config())
        eng.write(acks.CONFIG, {"ledger": {"path": "trail/ledger.jsonl"}})
        eng.write(LEDGER, "\n".join(lines(NOTICE)) + "\n")
        self.assertEqual(acks.ledger_path(eng.dir), eng.path("trail/ledger.jsonl"))
        eng.write("trail/ledger.jsonl", "\n".join([A[0], A[3][:40]]) + "\n")
        with self.assertRaises(EvidenceError) as caught:
            acks.read_ledger(eng.dir)
        self.assertTrue(str(caught.exception).startswith("trail/ledger.jsonl line 2: is not JSON"),
                        caught.exception)

    def test_a_path_that_leaves_the_engagement_is_refused(self):
        self._n += 1
        eng = Engagement(self.root / "leaving")
        eng.write("engagement.json", support.config())
        for said in ("../ledger.jsonl", "~/ledger.jsonl", "/elsewhere/ledger.jsonl"):
            with self.subTest(said):
                eng.write(acks.CONFIG, {"ledger": {"path": said}})
                with self.assertRaises(EvidenceError) as caught:
                    acks.ledger_path(eng.dir)
                self.assertIn("ledger.path", str(caught.exception))

    def test_a_config_that_cannot_be_read_is_refused(self):
        self._n += 1
        eng = Engagement(self.root / "bad-config")
        eng.write("engagement.json", support.config())
        for text, fragment in [("{oops", "aiwrangler.config.json is not JSON"),
                               ("[]", "aiwrangler.config.json is not an object"),
                               (json.dumps({"ledger": LEDGER}),
                                "aiwrangler.config.json ledger is '.aiwrangler/ledger.jsonl', not an object")]:
            with self.subTest(fragment):
                eng.write(acks.CONFIG, text)
                with self.assertRaises(EvidenceError) as caught:
                    acks.ledger_path(eng.dir)
                self.assertIn(fragment, str(caught.exception))


class TheExport(LedgerCase):
    COUNTS = {ACKED: (4, 3, 0, "pass", {"block": 0, "review": 0, "human": 0}),
              BLOCKS: (15, 3, 0, "human", {"block": 1, "review": 0, "human": 0}),
              NOTICE: (0, 0, 1, None, {"block": 0, "review": 0, "human": 0}),
              VACUOUS: (1, 0, 0, "degraded", {"block": 0, "review": 0, "human": 0}),
              EGRESS_OFF: (1, 0, 0, "degraded", {"block": 0, "review": 0, "human": 0})}

    def test_each_real_file(self):
        for name, (checks, acks_, notices, action, open_) in self.COUNTS.items():
            with self.subTest(file=name):
                eng = self.ledger(lines(name))
                doc = acks.export(eng.dir, NOW)
                records = acks.read_ledger(eng.dir)
                self.assertEqual(sorted(doc), ["acks", "agent_triage", "checks", "egress", "engagement",
                                               "exported", "ledger", "notices", "open", "reference",
                                               "seal", "spec_version"])
                self.assertEqual((len(doc["checks"]), len(doc["acks"]), len(doc["notices"])),
                                 (checks, acks_, notices))
                self.assertEqual((doc["reference"] or {}).get("action"), action)
                self.assertEqual(doc["open"], open_)
                self.assertEqual(doc["reference"], acks.judge(records)["reference"])
                self.assertEqual(doc["checks"], acks.checks(records))
                self.assertEqual(doc["acks"], acks.acknowledgements(records))
                self.assertEqual(doc["notices"], acks.notices(records))

    def test_what_it_says_of_the_engagement(self):
        eng = self.ledger([A[6]], client={"allows_third_party_egress": True})
        doc = acks.export(eng.dir, NOW)
        self.assertEqual((doc["engagement"], doc["ledger"], doc["exported"]),
                         ("demo", LEDGER, NOW))
        self.assertEqual(doc["spec_version"], support.TOOLCHAIN["spec_version"])
        self.assertEqual(doc["egress"], {"allowed_by_client": True, "config": None})
        self.assertTrue(doc["agent_triage"])
        stamped = acks.export(eng.dir)["exported"]
        self.assertNotEqual(stamped, NOW)
        self.assertIsInstance(datetime.datetime.fromisoformat(stamped), datetime.datetime)

    def test_the_seal_leaves_out_what_the_pipeline_writes(self):
        """The export cannot seal itself, and a run rewrites the ledger and the signatures."""
        eng = self.ledger([A[6]])
        reference = {"files": [signing.ACKS, "GATE_LEDGER.json", "signatures/signoff.sig",
                               "artifacts/runs/r/RUN.json", "logs/stage-13.log",
                               *[entry["path"] for entry in record(ACKED, 6)["files"]]]}
        eng.write(signing.ACKS, "{}")
        self.assertEqual(acks.seal(eng.dir, reference), {record(ACKED, 6)["files"][0]["path"]: None})

    def test_the_seal_is_the_content_of_each_listed_file(self):
        listed = record(ACKED, 6)["files"][0]["path"]
        eng = self.ledger([A[6]])
        self.assertEqual(acks.export(eng.dir, NOW)["seal"], {listed: None})  # gone: None
        eng.write(listed, "changed lines\n")
        doc = acks.export(eng.dir, NOW)
        self.assertEqual(doc["seal"], {listed: hashlib.sha256(b"changed lines\n").hexdigest()})
        eng.write(listed, "changed again\n")
        self.assertNotEqual(acks.export(eng.dir, NOW)["seal"], doc["seal"])
        self.assertEqual(acks.export(self.ledger(lines(EGRESS_OFF)).dir, NOW)["seal"],
                         {"intake.md": None, "review/triage.md": None})
        for records in ([B[1]], lines(NOTICE)):  # a check that lists no file, and no check
            self.assertEqual(acks.export(self.ledger(records).dir, NOW)["seal"], {})

    def test_agent_triage_is_a_decision_of_the_engagement(self):
        self.assertTrue(acks.export(self.ledger([A[6]]).dir, NOW)["agent_triage"])
        self.assertFalse(acks.export(self.ledger([A[6]], applicability={"agent_triage": False}).dir,
                                     NOW)["agent_triage"])
        no = self.ledger([A[6]], applicability={"agent_triage": "no"})
        with self.assertRaises(EvidenceError) as caught:
            acks.export(no.dir, NOW)
        self.assertIn("engagement.json applicability.agent_triage is 'no', not true or false",
                      str(caught.exception))
        not_an_object = self.ledger([A[6]])
        not_an_object.write("engagement.json", {**support.config(), "applicability": "all"})
        with self.assertRaises(EvidenceError) as caught:
            acks.export(not_an_object.dir, NOW)
        self.assertIn("engagement.json applicability is 'all', not an object", str(caught.exception))

    def test_egress_is_the_client_s_permission_and_what_the_config_sends(self):
        yes = {"allows_third_party_egress": True}
        for meta, config, said in [({}, None, {"allowed_by_client": False, "config": None}),
                                   ({"client": yes}, None, {"allowed_by_client": True, "config": None}),
                                   ({}, OFF, {"allowed_by_client": False, "config": False}),
                                   ({"client": yes}, ON, {"allowed_by_client": True, "config": True}),
                                   ({}, ON, {"allowed_by_client": False, "config": True}),
                                   ({"client": yes}, OFF, {"allowed_by_client": True, "config": False})]:
            with self.subTest(meta=meta, config=config):
                eng = self.ledger([A[6]], **meta)
                if config is not None:
                    eng.write(acks.CONFIG, config)
                self.assertEqual(acks.export(eng.dir, NOW)["egress"], said)

    def test_egress_it_cannot_read_is_refused(self):
        for meta, config, fragment in [
                ({"client": "acme"}, None, "engagement.json client is 'acme', not an object"),
                ({"client": {"allows_third_party_egress": "yes"}}, None,
                 "engagement.json client.allows_third_party_egress is 'yes', not true or false"),
                ({}, "{oops", "aiwrangler.config.json is not JSON"),
                ({}, "[]", "aiwrangler.config.json is not an object"),
                ({}, {}, "does not say egress.semantic as true or false"),
                ({}, {"egress": {"semantic": "no"}}, "does not say egress.semantic"),
                ({}, {"egress": False}, "does not say egress.semantic")]:
            with self.subTest(fragment, config=config):
                eng = self.ledger([A[6]], **meta)
                if config is not None:
                    eng.write(acks.CONFIG, config)
                with self.assertRaises(EvidenceError) as caught:
                    acks.export(eng.dir, NOW)
                self.assertIn(fragment, str(caught.exception))

    def test_write_puts_the_export_where_the_sign_off_binds_it(self):
        eng = self.ledger(lines(EGRESS_OFF))
        eng.write(acks.CONFIG, OFF)
        shutil.rmtree(eng.dir / "review")
        path, doc = acks.write(eng.dir, NOW)
        self.assertEqual(path, eng.path(signing.ACKS))
        self.assertEqual(path.read_text(), acks.render(doc))
        self.assertEqual(doc, acks.export(eng.dir, NOW))
        self.assertEqual(path.read_text(), json.dumps(doc, indent=2, sort_keys=True) + "\n")
        again, _ = acks.write(eng.dir, "2026-12-17T00:00:00+00:00")
        self.assertIn('"exported": "2026-12-17T00:00:00+00:00"', again.read_text())
class TheCommandLine(LedgerCase):
    def acks(self, records, slug: str = "demo", aiwrangler=None, **config):
        """`hacvsp acks` on an engagement under a fresh root: the exit code (None when it
        returned), stdout, stderr and the engagement."""
        self._n += 1
        root = self.root / f"cli-{self._n}"
        eng = Engagement(root)
        eng.write("engagement.json", support.config(**config))
        if aiwrangler is not None:
            eng.write(acks.CONFIG, aiwrangler)
        if records is not None:
            eng.write(LEDGER, "\n".join(records) + "\n")
        said, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(eng_mod, "ENGAGEMENTS", root / "engagements"), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(errors):
            try:
                code = main.main(["acks", "--engagement", slug])
            except SystemExit as exc:
                code = exc.code
        return code, said.getvalue(), errors.getvalue(), eng

    def test_a_clean_trail_with_a_config_of_its_own(self):
        code, said, errors, eng = self.acks(lines(ACKED), aiwrangler=OFF)
        self.assertEqual((code, errors), (None, ""))
        self.assertEqual(said.splitlines(), [
            "==> wrote review/aiwrangler-acks.json from .aiwrangler/ledger.jsonl for demo",
            "    latest check: 2026-12-11T14:00:45.829Z, pass, 1 file(s) listed, files examined: 1",
            "    open on it after the acknowledgements: block 0, review 0, human 0",
            "    third-party egress: not allowed by the client; the engagement's AiWrangler config has it off"])
        written = json.loads(eng.path(signing.ACKS).read_text())
        self.assertEqual({k: v for k, v in written.items() if k != "exported"},
                         {k: v for k, v in acks.export(eng.dir).items() if k != "exported"})

    def test_egress_off_is_said_in_so_many_words(self):
        code, said, errors, eng = self.acks(lines(EGRESS_OFF), aiwrangler=OFF)
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("file(s) listed, files examined: none, the semantic battery did not run", said)
        self.assertIn("degraded,", said)

    def test_without_a_config_of_its_own_it_says_where_a_check_would_record(self):
        code, said, errors, eng = self.acks(lines(EGRESS_OFF))
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("!! the engagement has no aiwrangler.config.json of its own. A check run here loads "
                      "a config from above it and records to that other corpus's ledger, not this one. "
                      "`hacvsp corpus --engagement <slug>` writes one", said)
        self.assertIn("has it unsaid, as there is no config of its own", said)

    def test_a_ledger_without_a_check_is_exported_and_named(self):
        code, said, errors, eng = self.acks(lines(NOTICE), aiwrangler=OFF)
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("!! the ledger holds no check. Run wrangler_check on the engagement's work first: "
                      "the sign-off binds this file's digest", said)
        self.assertIsNone(json.loads(eng.path(signing.ACKS).read_text())["reference"])

    def test_overrides_and_a_waived_triage_are_named(self):
        code, said, errors, eng = self.acks([changed(BLOCKS, 12, overridesActive=True)], aiwrangler=OFF,
                                            applicability={"agent_triage": False})
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("!! that check ran with runtime overrides active", said)
        self.assertIn("applicability.agent_triage is false in engagement.json", said)

    def test_an_unknown_engagement_is_refused(self):
        code, said, errors, eng = self.acks(None, slug="nope", aiwrangler=OFF)
        self.assertEqual((code, said), (1, ""))
        self.assertEqual(errors, "!! engagement 'nope' not found (engagements/nope)\n")

    def test_a_line_that_does_not_parse_is_refused_and_nothing_is_written(self):
        code, said, errors, eng = self.acks([A[0], A[3][:40]], aiwrangler=OFF)
        self.assertEqual((code, said), (1, ""))
        self.assertTrue(errors.startswith("!! .aiwrangler/ledger.jsonl line 2: is not JSON"), errors)
        self.assertFalse(eng.path(signing.ACKS).exists())


class TheExportInTheSignOff(unittest.TestCase):
    def test_the_export_s_digest_is_what_the_sign_off_binds(self):
        """Stage 13's gate reads the trail since PR 4's gate commit, and
        tests/test_stage_13_trail.py holds that rule. Here is the other half: the digest
        the sign-off binds is the export file's, so one changed after signing fails."""
        case = test_stage_13.Stage13Evaluator("test_valid_docs_matrix_and_signoff_is_go_on_a_passing_trail")
        case.setUp()
        try:
            source = Engagement(case.root / "trail")
            source.write(LEDGER, "\n".join(lines(ACKED)) + "\n")
            doc = acks.export(source.dir, NOW)
            eng, cast = case._signed_eng("signed", acks=doc)  # another engagement's trail: signed, not derived
            verdict = case._eval(eng, cast)
            self.assertTrue(verdict.details["aiwrangler_acks"]["present"])
            self.assertEqual(verdict.details["aiwrangler_acks"]["digest"],
                             sig.digest_file(eng.path(signing.ACKS)))
            self.assertEqual(verdict.decision(), "NO_GO")
            self.assertIn("aiwrangler.acks.derivation", failed_ids(verdict))
            self.assertNotIn("sig:signoff.payload", failed_ids(verdict))
            eng.write(signing.ACKS, {**doc, "open": {"block": 0, "review": 0, "human": 1}})
            again = case._eval(eng, cast)
            self.assertIn("sig:signoff.payload", failed_ids(again))
        finally:
            case.tearDown()
