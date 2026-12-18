"""Wallet signatures: `cast`'s own words decide, the typed data is rebuilt by the gate,
and the registry is the owner's.

`cast` is answered through a fake where no Foundry is needed, so every shape it can
answer in is covered on a machine without it. The tests that need the real `cast` say
so and skip where it is not on the PATH. They sign with Anvil's first public test key,
and never with a reviewer's wallet."""
import hashlib
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, gatecore, governance, sig
from support import evaluate, failed_ids

ROOT = Path(__file__).resolve().parents[1]
CAST = shutil.which("cast")
# Anvil's first account: a public test key, in every Foundry checkout's docs.
ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OTHER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
COMMIT = "c" * 40
FIELDS = {"engagement": "demo", "repo": "https://example.invalid/demo",
          "commit": sig.commit32(COMMIT), "suppressionRoot": "0x" + "11" * 32,
          "exceptionsRoot": "0x" + "22" * 32}
SIGNATURE = "0x" + "ab" * 65


def ratification(issued=1765500000):
    return sig.typed_data(sig.RATIFICATION, {**FIELDS, "issuedAt": issued})


def registry_file(root: Path, address: str = ANVIL, **who) -> Path:
    path = Path(root) / "REVIEWERS.json"
    entry = {"id": "anvil0", "name": "Anvil Account 0, a public test key", "address": address,
             "roles": ["auditor"], "independence": "self", "active_from": "2026-01-01"}
    entry.update(who)
    path.write_text(json.dumps({"schema": 1, "reviewers": [entry]}))
    return path


def anvil_sign(payload: dict) -> str:
    """A signature by Anvil's public test key, through the real cast."""
    with support.temp(payload) as name:
        res = subprocess.run([CAST, "wallet", "sign", "--data", "--from-file", name,
                              "--private-key", ANVIL_KEY], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


REAL_RUN = subprocess.run  # taken at import, before any test patches subprocess.run


class FakeCast:
    """cast as the captures have it answering. Each call is recorded. A command that is
    not cast runs for real."""

    def __init__(self, version="1.9.0", code=0, out="", err="", fail=None):
        self.version, self.code, self.out, self.err, self.fail = version, code, out, err, fail
        self.calls = []

    def __call__(self, argv, **kwargs):
        if argv[0] != "cast":  # a gate that runs another command, git say: it runs for real
            return REAL_RUN(argv, **kwargs)
        self.calls.append(list(argv))
        if self.fail is not None:
            raise self.fail
        if argv[1:] == ["--version"]:
            done = subprocess.CompletedProcess(argv, 0, "", "")
            done.stdout = (f"cast Version: {self.version}\nCommit SHA: x\n" if self.version
                           else "foundry version 1.9.0\n")
            return done
        self.payload = Path(argv[argv.index("--from-file") + 1]).read_text()
        return subprocess.CompletedProcess(argv, self.code, self.out, self.err)

    @property
    def verified(self):
        return self.calls[-1][-2:]


class TypedData(unittest.TestCase):
    def test_the_domain_and_the_four_types_are_the_owners_decision(self):
        """Plan D9. A change to either invalidates every signature, so it is pinned here
        and cannot be made by accident."""
        self.assertEqual(sig.DOMAIN, {"name": "Kodr.pro HACVSP", "version": "1", "chainId": 1})
        self.assertEqual({k: sig.fields_of(k) for k in sig.TYPES}, {
            "HacvspRatification": ["engagement", "repo", "commit", "suppressionRoot",
                                   "exceptionsRoot", "issuedAt"],
            "HacvspStageSignoff": ["engagement", "repo", "commit", "threatModel", "specAudit",
                                   "signoffDoc", "suppressionRoot", "exceptionsRoot",
                                   "accessMatrix", "aiwranglerAcks", "toolchain", "issuedAt"],
            "HacvspBundleAttestation": ["engagement", "repo", "commit", "bundleDigest",
                                        "toolchain", "specVersion", "issuedAt"],
            "HacvspReportSignoff": ["engagement", "repo", "commit", "reportDigest", "findingsRoot",
                                    "reportKind", "toolchain", "issuedAt"]})
        for primary, fields in sig.TYPES.items():
            self.assertEqual([f["type"] for f in fields].count("uint64"), 1, primary)
            self.assertEqual(fields[-1]["name"], "issuedAt", primary)
        self.assertEqual(sig.STEMS, {"HacvspRatification": "ratifications",
                                     "HacvspStageSignoff": "signoff",
                                     "HacvspBundleAttestation": "bundle-attestation",
                                     "HacvspReportSignoff": "report"})

    def test_the_message_is_written_in_the_types_order(self):
        shuffled = {k: FIELDS[k] for k in reversed(list(FIELDS))}
        payload = sig.typed_data(sig.RATIFICATION, {**shuffled, "issuedAt": 7})
        self.assertEqual(list(payload), ["types", "primaryType", "domain", "message"])
        self.assertEqual(list(payload["message"]), sig.fields_of(sig.RATIFICATION))
        self.assertEqual(payload["types"]["EIP712Domain"], sig.DOMAIN_TYPE)
        self.assertEqual(payload["primaryType"], sig.RATIFICATION)

    def test_a_digest_is_written_in_lower_case_whatever_case_it_came_in(self):
        upper = {**FIELDS, "commit": "0x" + "AB" * 32}
        self.assertEqual(sig.typed_data(sig.RATIFICATION, {**upper, "issuedAt": 1})["message"]["commit"],
                         "0x" + "ab" * 32)

    def test_a_field_the_type_does_not_have_or_a_missing_one_is_an_error(self):
        no_repo = {k: v for k, v in FIELDS.items() if k != "repo"}
        for message in ({**FIELDS, "issuedAt": 1, "extra": "x"}, no_repo,
                        {**no_repo, "issuedAt": 1}):
            with self.subTest(message=sorted(message)), self.assertRaises(ev.EvidenceError):
                sig.typed_data(sig.RATIFICATION, message)

    def test_a_digest_that_is_not_32_bytes_or_a_time_that_is_not_a_count_is_an_error(self):
        for bad, why in (({"commit": "0xcccc"}, "commit"), ({"engagement": 5}, "engagement"),
                         ({"suppressionRoot": "not hex"}, "suppressionRoot")):
            with self.subTest(bad=bad), self.assertRaisesRegex(ev.EvidenceError, why):
                sig.typed_data(sig.RATIFICATION, {**FIELDS, **bad, "issuedAt": 1})
        for issued in (-1, "5", True, 1.5, None):
            with self.subTest(issuedAt=issued), self.assertRaisesRegex(ev.EvidenceError, "issuedAt"):
                sig.typed_data(sig.RATIFICATION, {**FIELDS, "issuedAt": issued})

    def test_an_unknown_type_is_an_error(self):
        with self.assertRaisesRegex(ev.EvidenceError, "not one of"):
            sig.typed_data("HacvspSomething", {})

    def test_a_commit_is_left_padded_to_32_bytes(self):
        self.assertEqual(sig.commit32(COMMIT), "0x" + "0" * 24 + COMMIT)
        for bad in ("", "c" * 39, "C" * 40, None):
            with self.subTest(commit=bad), self.assertRaises(ev.EvidenceError):
                sig.commit32(bad)

    def test_digests_are_of_sha256_and_canonical_json_has_one_shape(self):
        self.assertEqual(sig.digest(b""), "0x" + hashlib.sha256(b"").hexdigest())
        self.assertEqual(sig.canonical({"b": 1, "a": [2, 3]}), sig.canonical({"a": [2, 3], "b": 1}))
        self.assertEqual(sig.canonical({"a": 1}), b'{"a":1}')

    def test_what_differs_names_the_field_that_differs(self):
        want = ratification()
        self.assertIsNone(sig.differs(json.loads(json.dumps(want)), want))
        stored = json.loads(json.dumps(want))
        stored["message"]["engagement"] = "another"
        self.assertEqual(sig.differs(stored, want),
                         "its message says engagement 'another', where the engagement gives 'demo'")
        stored = json.loads(json.dumps(want))
        stored["message"]["note"] = "signed on the train"
        self.assertEqual(sig.differs(stored, want),
                         "its message carries ['note'], which the type does not have")
        for part, said in (("domain", "domain"), ("primaryType", "primaryType"), ("types", "types")):
            stored = json.loads(json.dumps(want))
            stored[part] = {}
            with self.subTest(part=part):
                self.assertEqual(sig.differs(stored, want), f"its {part} is not the pipeline's")
        self.assertEqual(sig.differs([], want), "it is not a JSON object")
        head = {k: want[k] for k in ("types", "primaryType", "domain")}
        self.assertEqual(sig.differs({**head, "message": None}, want), "it has no message")
        self.assertEqual(sig.differs({"message": want["message"]}, want),
                         "its primaryType is not the pipeline's")


class Verify(unittest.TestCase):
    def test_success_needs_exit_zero_and_casts_own_line_with_this_address(self):
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        with mock.patch.object(sig.subprocess, "run", cast):
            self.assertEqual(sig.verify(ratification(), ANVIL.lower(), SIGNATURE)[0], True)
        self.assertEqual(cast.calls[0], ["cast", "--version"])
        self.assertEqual(cast.verified, [ANVIL.lower(), SIGNATURE])
        self.assertEqual(cast.calls[-1][:5], ["cast", "wallet", "verify", "--data", "--from-file"])
        self.assertEqual(cast.payload, json.dumps(ratification(), indent=2) + "\n")

    def test_the_payload_file_is_gone_afterwards(self):
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        with mock.patch.object(sig.subprocess, "run", cast):
            sig.verify(ratification(), ANVIL, SIGNATURE)
        self.assertFalse(Path(cast.calls[-1][5]).exists())

    def test_a_cast_of_another_version_verifies_nothing(self):
        cast = FakeCast(version="1.8.0", out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        with mock.patch.object(sig.subprocess, "run", cast):
            self.assertEqual(sig.verify(ratification(), ANVIL, SIGNATURE),
                             (False, "cast is 1.8.0; the pin is 1.9.0"))
        self.assertEqual(len(cast.calls), 1, "only the version was asked")

    def test_each_way_cast_cannot_be_used_names_what_happened(self):
        """Three faults that used to share one sentence. One of them blamed the PATH
        where cast was there and only answered in another shape."""
        out = f"Validation succeeded. Address {ANVIL} signed this message.\n"
        for cast, why in (
                (FakeCast(fail=FileNotFoundError("cast")), "'cast' is not on the PATH; the pin is 1.9.0"),
                (FakeCast(fail=PermissionError("cast")), "'cast' could not be started: cast; the pin is 1.9.0"),
                (FakeCast(fail=subprocess.TimeoutExpired("cast --version", 30)),
                 "'cast' --version did not answer in 30 seconds; the pin is 1.9.0"),
                (FakeCast(version=None),
                 "'cast' --version printed 'foundry version 1.9.0', which names no version; the pin is 1.9.0")):
            with self.subTest(why=why[:40]), mock.patch.object(sig.subprocess, "run", cast):
                self.assertEqual(sig.verify(ratification(), ANVIL, SIGNATURE), (False, why))
            self.assertEqual(len(cast.calls), 1, "nothing else was asked of a cast that cannot be used")

    def test_exit_zero_with_other_words_is_not_a_verification(self):
        for out in (f"Validation succeeded. Address {OTHER} signed this message.\n", "", "ok\n"):
            with self.subTest(out=out), mock.patch.object(sig.subprocess, "run", FakeCast(out=out)):
                self.assertFalse(sig.verify(ratification(), ANVIL, SIGNATURE)[0])

    def test_what_cast_refuses_is_refused_with_its_words(self):
        refused = "Error: Validation failed. Address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 did not sign this message."
        for code, err, why in ((1, refused, "cast exited 1: " + refused),
                               (1, "Error: failed to read from \"x.json\": No such file or directory (os error 2)",
                                "cast exited 1: Error: failed to read from \"x.json\""),
                               (2, "error: invalid value 'zz' for '<SIGNATURE>': invalid string length",
                                "cast exited 2: error: invalid value")):
            with self.subTest(code=code, err=err[:40]), \
                    mock.patch.object(sig.subprocess, "run", FakeCast(code=code, err=err)):
                ok, said = sig.verify(ratification(), ANVIL, SIGNATURE)
            self.assertFalse(ok)
            self.assertIn(why, said)

    def test_a_signature_or_an_address_in_another_shape_never_reaches_cast(self):
        cast = FakeCast()
        with mock.patch.object(sig.subprocess, "run", cast):
            for bad in (SIGNATURE[:-2], SIGNATURE + "ff", "ab" * 65, "", None, 5):
                with self.subTest(signature=bad):
                    self.assertIn("65 bytes of hex", sig.verify(ratification(), ANVIL, bad)[1])
            self.assertIn("not an address", sig.verify(ratification(), "0x1234", SIGNATURE)[1])
        self.assertEqual(cast.calls, [])

    def test_the_captured_line_of_a_success_is_what_cast_prints_for_an_address(self):
        """tests/fixtures/cast-1.9.0: cast printed this for Anvil's address."""
        said = (ROOT / "tests" / "fixtures" / "cast-1.9.0" / "verify-ok.txt").read_text().strip()
        self.assertEqual(said, sig.SUCCEEDED.format(ANVIL))

    def test_the_pinned_cast_is_the_pinned_foundry(self):
        pins = support.spec.load_pins()
        self.assertEqual(sig.pinned_cast(), pins["FOUNDRY_VERSION"].lstrip("v"))
        self.assertEqual(sig.pinned_cast(), "1.9.0")


class Registry(unittest.TestCase):
    def test_the_committed_registry_is_the_owners_first_entry(self):
        """Plan D40. A reviewer is added by the owner, so a change here is one he made."""
        who = sig.registry()
        self.assertEqual(len(who), 1)
        brad = who[0]
        self.assertEqual(brad["id"], "brad")
        self.assertEqual(brad["name"], "Bradley W. Myrick, kodr.pro")
        self.assertEqual(brad["address"], "0xa8F045c97BaB4AEF16B5e2d84DE16f581D1C7654")
        self.assertEqual(brad["roles"], ["auditor"])
        self.assertEqual(brad["independence"], "self")
        self.assertEqual(brad["active_from"], "2026-12-09")
        self.assertEqual(sig.registry(), sig.registry(), "the registry file is read as it is")

    def test_a_registry_in_another_shape_is_refused_naming_the_entry(self):
        with support.tmpdir() as root:
            good = json.loads((ROOT / "review" / "REVIEWERS.json").read_text())
            bad = [
                ({**good, "schema": 2}, "schema 1"),
                ({"schema": 1, "reviewers": []}, "registers no reviewer"),
                ({"schema": 1, "reviewers": [{"id": "x"}]}, "reviewers[0] has no name"),
                ({"schema": 1, "reviewers": [{**good["reviewers"][0], "address": "0x1234"}]}, "has address"),
                ({"schema": 1, "reviewers": [{**good["reviewers"][0], "roles": []}]}, "has roles"),
                ({"schema": 1, "reviewers": [{**good["reviewers"][0], "roles": ["client"]}]}, "has roles"),
                ({"schema": 1, "reviewers": [{**good["reviewers"][0], "active_from": "yesterday"}]}, "active_from"),
                ({"schema": 1, "reviewers": [good["reviewers"][0], good["reviewers"][0]]}, "repeats the address"),
                ({"schema": 1, "reviewers": ["x"]}, "not an object"),
            ]
            for n, (data, why) in enumerate(bad):
                path = root / f"r{n}.json"
                path.write_text(json.dumps(data))
                with self.subTest(why=why), self.assertRaisesRegex(ev.EvidenceError, re.escape(why)):
                    sig.registry(path)
            path.write_text("{not json")
            with self.assertRaisesRegex(ev.EvidenceError, "not JSON"):
                sig.registry(path)
            with self.assertRaisesRegex(ev.EvidenceError, "is missing"):
                sig.registry(root / "none.json")

    def test_a_reviewer_may_sign_from_the_day_the_registry_says(self):
        who = {"roles": ["auditor"], "active_from": "2026-01-01"}
        self.assertTrue(sig.eligible(who, "auditor", today="2026-01-01"))
        self.assertTrue(sig.eligible(who, "auditor", today="2026-12-12"))
        self.assertFalse(sig.eligible(who, "auditor", today="2025-12-31"))
        self.assertFalse(sig.eligible({**who, "roles": []}, "auditor", today="2026-12-12"))


class Signer(unittest.TestCase):
    def payload(self):
        return ratification()

    def test_the_registered_reviewer_whose_address_cast_confirms_is_the_signer(self):
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        with support.tmpdir() as root, mock.patch.object(sig.subprocess, "run", cast):
            who, said = sig.signer(self.payload(), SIGNATURE, path=registry_file(root))
        self.assertEqual((who["id"], who["address"]), ("anvil0", ANVIL))
        self.assertIn("cast 1.9.0 verified it", said)

    def test_a_signature_by_anyone_else_is_no_signature_and_says_who_was_tried(self):
        cast = FakeCast(code=1, err="Error: Validation failed. Address 0xf39 did not sign this message. ")
        with support.tmpdir() as root, mock.patch.object(sig.subprocess, "run", cast):
            who, said = sig.signer(self.payload(), SIGNATURE, path=registry_file(root))
        self.assertIsNone(who)
        self.assertIn("no registered auditor signed this", said)
        self.assertIn("anvil0: cast exited 1: Error: Validation failed", said)

    def test_a_signature_in_another_shape_is_refused_before_cast_runs(self):
        cast = FakeCast()
        with support.tmpdir() as root, mock.patch.object(sig.subprocess, "run", cast):
            who, said = sig.signer(self.payload(), "not a signature", path=registry_file(root))
        self.assertIsNone(who)
        self.assertIn("65 bytes of hex", said)
        self.assertEqual(cast.calls, [])

    def test_a_registry_with_no_active_auditor_signs_nothing(self):
        with support.tmpdir() as root:
            path = registry_file(root, active_from="2999-01-01")
            who, said = sig.signer(self.payload(), SIGNATURE, path=path)
        self.assertIsNone(who)
        self.assertEqual(said, "review/REVIEWERS.json names no active auditor")


class SignedThroughACollector(support.FixtureCase):
    """`signed` is what a gate calls. A missing file is a failing check whoever calls it."""

    def collector(self, **files):
        eng, run_id = self.build(4, {}, **files)
        run = ev.Run(eng.dir, run_id)
        return gatecore.Collector(run), run

    def ids(self, c):
        return {x.id: x.ok for x in c.checks}

    def test_a_missing_file_is_a_failing_check_even_if_the_caller_forgets_to_look(self):
        c, run = self.collector()
        self.assertIsNone(sig.signed(c, run, "ratifications", sig.RATIFICATION, FIELDS))
        self.assertEqual(self.ids(c), {"file:signatures/ratifications.eip712.json": False,
                                      "file:signatures/ratifications.sig": False})

    def test_a_payload_without_its_signature_is_refused_and_both_files_are_named(self):
        c, run = self.collector(**{"signatures/ratifications.eip712.json": ratification()})
        self.assertIsNone(sig.signed(c, run, "ratifications", sig.RATIFICATION, FIELDS))
        self.assertEqual(self.ids(c), {"file:signatures/ratifications.eip712.json": True,
                                      "file:signatures/ratifications.sig": False})

    def test_a_payload_whose_message_differs_is_refused_and_the_field_is_named(self):
        stored = ratification()
        stored["message"]["exceptionsRoot"] = "0x" + "33" * 32
        c, run = self.collector(**{"signatures/ratifications.eip712.json": stored,
                                  "signatures/ratifications.sig": SIGNATURE + "\n"})
        self.assertIsNone(sig.signed(c, run, "ratifications", sig.RATIFICATION, FIELDS))
        named = self.ids(c)
        self.assertEqual(set(named), {"file:signatures/ratifications.eip712.json",
                                      "file:signatures/ratifications.sig",
                                      "sig:ratifications.payload"})
        self.assertIn("exceptionsRoot", next(x.detail for x in c.checks
                                             if x.id == "sig:ratifications.payload"))

    def test_a_payload_with_no_time_or_a_time_that_is_not_a_count_is_refused(self):
        for issued in ("yesterday", -1, None):
            stored = ratification()
            stored["message"]["issuedAt"] = issued
            c, run = self.collector(**{"signatures/ratifications.eip712.json": stored,
                                      "signatures/ratifications.sig": SIGNATURE})
            self.assertIsNone(sig.signed(c, run, "ratifications", sig.RATIFICATION, FIELDS))
            self.assertFalse(self.ids(c)["sig:ratifications.payload"], issued)

    def test_a_malformed_signature_file_is_refused_and_names_the_file(self):
        c, run = self.collector(**{"signatures/ratifications.eip712.json": ratification(),
                                  "signatures/ratifications.sig": "not-a-signature\n"})
        self.assertIsNone(sig.signed(c, run, "ratifications", sig.RATIFICATION, FIELDS))
        self.assertFalse(self.ids(c)["sig:ratifications.valid"])
        detail = next(x.detail for x in c.checks if x.id == "sig:ratifications.valid")
        self.assertIn("signatures/ratifications.sig", detail)
        self.assertIn("65 bytes of hex", detail)


class Roots(unittest.TestCase):
    def entry(self, **change):
        return {"tool": "event-audit", "finding_id": "missing-event", "file": "src/Vault.sol",
                "line_range": "120-134", "commit": COMMIT, "justification": "edge",
                "reviewer": "brad", **change}

    def test_no_entry_gives_the_digest_of_nothing_and_one_entry_gives_its_digest(self):
        self.assertEqual(governance.root_of([]), sig.digest(b""))
        self.assertNotEqual(governance.root_of([self.entry()]), governance.root_of([]))

    def test_every_field_changes_the_root(self):
        base = governance.root_of([self.entry()])
        for change in ({"tool": "slither"}, {"finding_id": "other"}, {"file": "src/Other.sol"},
                       {"line_range": "120-135"}, {"function": "setFee"}, {"package": "left-pad"},
                       {"commit": "d" * 40}, {"justification": "why"}, {"reviewer": "someone"}):
            with self.subTest(change=change):
                self.assertNotEqual(governance.root_of([self.entry(**change)]), base)

    def test_the_root_does_not_depend_on_the_order_of_the_entries_or_their_keys(self):
        a, b = self.entry(), self.entry(finding_id="other")
        self.assertEqual(governance.root_of([a, b]), governance.root_of([b, a]))
        self.assertEqual(governance.root_of([dict(reversed(list(a.items())))]),
                         governance.root_of([a]))

    def test_an_exception_and_a_suppression_with_the_same_fields_have_different_roots(self):
        same = {k: v for k, v in self.entry().items()}
        self.assertNotEqual(governance.root_of([same]), governance.root_of([same], "exception"))

    def test_an_engagement_with_no_name_or_no_repository_cannot_be_ratified(self):
        class Run:
            eng = Path(".")
            meta = {"target": {"commit": COMMIT}}
        for meta in ({"name": "", "target": {"repo": "r"}}, {"name": "demo", "target": {}},
                     {"name": "demo", "target": {"repo": ""}}):
            with support.tmpdir() as root:
                (root / "engagement.json").write_text(json.dumps(meta))
                run = Run()
                run.eng = root
                with self.subTest(meta=meta), self.assertRaisesRegex(ev.EvidenceError, "no engagement or no repository"):
                    governance.ratification_fields(run, [], [])


@unittest.skipUnless(CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class WithCast(unittest.TestCase):
    """The real `cast`. Every signature is Anvil's public test key's."""

    def setUp(self):
        found, problem = sig.cast_status()
        self.assertIsNotNone(found, problem)  # cast did not answer
        self.assertEqual(found, sig.pinned_cast(), "another cast is on the PATH")

    def test_anvil_signs_and_cast_verifies_against_anvils_address(self):
        signature = anvil_sign(ratification())
        self.assertTrue(sig.SIGNATURE.match(signature))
        self.assertTrue(sig.verify(ratification(), ANVIL, signature)[0])

    def test_the_same_payload_and_key_give_the_same_signature(self):
        self.assertEqual(anvil_sign(ratification()), anvil_sign(ratification()))

    def test_no_other_address_did_sign_it(self):
        signature = anvil_sign(ratification())
        for address in (OTHER, "0xa8F045c97BaB4AEF16B5e2d84DE16f581D1C7654"):
            with self.subTest(address=address):
                ok, said = sig.verify(ratification(), address, signature)
                self.assertFalse(ok)
                self.assertIn("Validation failed", said)

    def test_a_tampered_payload_or_a_changed_domain_or_type_fails(self):
        signature = anvil_sign(ratification())
        changed = json.loads(json.dumps(ratification()))
        changed["message"]["engagement"] = "another"
        other = json.loads(json.dumps(ratification()))
        other["domain"]["chainId"] = 5
        typed = json.loads(json.dumps(ratification()))
        typed["types"]["HacvspRatification"][2]["type"] = "string"
        for name, payload in (("message", changed), ("domain", other), ("type", typed)):
            with self.subTest(changed=name):
                self.assertFalse(sig.verify(payload, ANVIL, signature)[0])

    def test_a_field_the_type_does_not_declare_still_verifies_which_is_why_the_gate_rebuilds(self):
        """What the capture showed. It is why `signed` compares the stored payload with
        the one it rebuilt instead of trusting the file."""
        signature = anvil_sign(ratification())
        extra = json.loads(json.dumps(ratification()))
        extra["message"]["note"] = "added later"
        self.assertTrue(sig.verify(extra, ANVIL, signature)[0])
        self.assertIsNotNone(sig.differs(extra, ratification()))

    def test_the_committed_registry_does_not_know_anvils_key(self):
        signature = anvil_sign(ratification())
        who, said = sig.signer(ratification(), signature)
        self.assertIsNone(who)
        self.assertIn("no registered auditor signed this", said)


@unittest.skipUnless(CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class CapturedPair(unittest.TestCase):
    """tests/fixtures/cast-1.9.0/payload.json and signature.txt, with the real cast.
    The README there says the signature is cast's over that payload. Until 2026-12-14
    it was the signature of a payload whose type name was spelled as it is now, while
    the payload beside it had two of its letters the other way round: cast refused the
    pair, and no test had compared them. The owner had the name corrected everywhere."""

    HERE = Path(__file__).resolve().parent / "fixtures" / "cast-1.9.0"

    def cast(self, *args):
        return subprocess.run([CAST, *args], capture_output=True, text=True)

    def test_the_captured_signature_verifies_over_the_captured_payload(self):
        res = self.cast("wallet", "verify", "--data", "--from-file", str(self.HERE / "payload.json"),
                        "--address", ANVIL, (self.HERE / "signature.txt").read_text().strip())
        self.assertEqual(res.returncode, 0, (res.stdout + res.stderr).strip()[:300])

    def test_signing_the_captured_payload_again_gives_the_captured_signature(self):
        res = self.cast("wallet", "sign", "--data", "--from-file", str(self.HERE / "payload.json"),
                        "--private-key", ANVIL_KEY)
        self.assertEqual(res.returncode, 0, res.stderr[:300])
        self.assertEqual(res.stdout.strip(), (self.HERE / "signature.txt").read_text().strip())


if __name__ == "__main__":
    unittest.main()
