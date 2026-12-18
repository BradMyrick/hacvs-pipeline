"""Stage 14 gate evaluator and `hacvsp sign bundle`: manifest digest recomputation,
report commit and section checks, provenance, and EIP-712 bundle attestation."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, ledger as ledger_mod, sig, signing
from support import COMMIT, TOOLCHAIN, Engagement, evaluate, failed_ids
from test_gates import stage14_eng
from test_sig import ANVIL, FakeCast, SIGNATURE, registry_file
from test_signing import FORWARD, REAL_CAST, STUB

STAGE = 14


def _passed_ids(verdict) -> set[str]:
    return {c.id for c in verdict.checks if c.ok}


def _stage_run(stage: int, run_id: str, decision: str, commit: str = COMMIT) -> dict:
    """A stage run as the provenance statement lists it, and as a verdict record names it."""
    return {"stage": stage, "run_id": run_id, "decision": decision, "commit": commit}


def _verdict(eng: Engagement, run: dict) -> None:
    """Append to the ledger a verdict that names `run`, as `hacvsp gate` would."""
    ledger_mod.append(eng.dir, ledger_mod.build_record(
        eng.dir, run["stage"], {"decision": run["decision"], "run_id": run["run_id"], "details": {},
                                "failures": [], "warnings": []},
        run_meta={"run_id": run["run_id"], "target": {"commit": run["commit"]}}))


# The writer, loaded as the other tests load a tool: by its path.
_attest = importlib.util.spec_from_file_location("attest_tool", support.ROOT / "tools" / "attest" / "attest.py")
attest_tool = importlib.util.module_from_spec(_attest)
_attest.loader.exec_module(attest_tool)


def _reassemble_manifest(eng: Engagement, *, commit: str = COMMIT,
                         spec_version: str | None = None,
                         drop_files: tuple[str, ...] = ()) -> dict:
    _, _, required = signing.stage14_spec()
    digests = {}
    for rel in required:
        if rel in drop_files:
            continue
        p = eng.path(rel)
        if p.is_file():
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    bundle_digest = hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
    manifest = {
        "engagement": "demo",
        "target_commit": commit,
        "spec_version": spec_version or TOOLCHAIN["spec_version"],
        "files": digests,
        "bundle_digest": bundle_digest,
        "missing": [],
    }
    eng.write(signing.BUNDLE_MANIFEST, manifest)
    return manifest


def _whole_bundle(eng: Engagement) -> dict:
    """The bundle whole again around whatever a test changed: `_reassemble_manifest`, and
    the signed payload carrying the bundle digest it gives. The gate then judges the one
    change, and not the digest drift and the stale attestation the change would add.
    (`_reassemble_manifest` alone leaves the attestation stale on purpose: the real-cast
    test below stands on that.)"""
    manifest = _reassemble_manifest(eng)
    payload_path = "signatures/bundle-attestation.eip712.json"
    message = json.loads(eng.path(payload_path).read_text())["message"]
    message["bundleDigest"] = "0x" + manifest["bundle_digest"]
    eng.write(payload_path, sig.typed_data(sig.BUNDLE, message))
    return manifest


def _evaluate(eng: Engagement, cast: FakeCast):
    """Stage 14's gate over a fresh sealed run, cast answering as `cast` says and the
    registry holding Anvil's account 0."""
    run_id = eng.run(STAGE, {})
    with support.tmpdir() as reg_dir, mock.patch.object(sig, "REVIEWERS", registry_file(reg_dir)), \
            mock.patch.object(sig.subprocess, "run", cast):
        return evaluate(eng, STAGE, run_id)


class Stage14Evaluator(support.FixtureCase):
    def _eng(self, label: str, **overrides) -> tuple[Engagement, FakeCast]:
        eng = Engagement(self.root / label)
        files = stage14_eng()
        files.update(overrides)
        for rel, content in files.items():
            if content is not None:
                eng.write(rel, content)
        cast = FakeCast(out=f"Validation succeeded. Address {ANVIL} signed this message.\n")
        return eng, cast

    def _eval(self, eng: Engagement, cast: FakeCast):
        return _evaluate(eng, cast)

    def test_complete_bundle_and_valid_attestation_is_go(self):
        eng, cast = self._eng("clean-s14")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertEqual(v.details["signer:bundle-attestation"]["address"], ANVIL)
        self.assertEqual(len(v.details["bundle_digest"]), 64)
        self.assertIn(signing.PROVENANCE, v.details["bundle_files"])

    def test_digest_drift_in_bundled_file_is_no_go(self):
        eng, cast = self._eng("drift")
        eng.write("artifacts/sbom.cyclonedx.json", {"ok": False, "tampered": True})
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("bundle.manifest", failed_ids(v))
        self.assertTrue(any("digest drift" in f and "sbom.cyclonedx.json" in f for f in v.failures), v.failures)

    def test_missing_or_corrupt_manifest_or_bundle_files_is_no_go(self):
        report_file, _, _ = signing.stage14_spec()
        cases = [
            ("manifest missing", {signing.BUNDLE_MANIFEST: None}, "bundle.manifest"),
            ("manifest invalid json", {signing.BUNDLE_MANIFEST: "{bad"}, "bundle.manifest"),
            ("bundled file deleted on disk", {"artifacts/sbom.cyclonedx.json": None}, "bundle.manifest"),
            ("report deleted on disk", {report_file: None}, f"file:{report_file}"),
        ]
        for label, overrides, want_id in cases:
            with self.subTest(case=label):
                eng, cast = self._eng(f"miss-{label.replace(' ', '-')}", **overrides)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO")
                self.assertIn(want_id, failed_ids(v))

    def test_manifest_field_and_path_escapes_are_no_go(self):
        base_manifest = json.loads(stage14_eng()[signing.BUNDLE_MANIFEST])
        bad_manifests = {
            "wrong engagement": {**base_manifest, "engagement": "other"},
            "wrong target_commit": {**base_manifest, "target_commit": "d" * 40},
            "wrong spec_version": {**base_manifest, "spec_version": "v9.9.9"},
            "non-empty missing list": {**base_manifest, "missing": ["artifacts/sbom.cyclonedx.json"]},
            "wrong bundle_digest": {**base_manifest, "bundle_digest": "0" * 64},
            "omitted required file": {
                **base_manifest,
                "files": {k: v for k, v in base_manifest["files"].items() if not k.endswith("sbom.cyclonedx.json")},
            },
            "invalid hex digest": {
                **base_manifest,
                "files": {**base_manifest["files"], "artifacts/sbom.cyclonedx.json": "not-hex"},
            },
            "path traversal": {
                **base_manifest,
                "files": {**base_manifest["files"], "../outside.txt": "0" * 64},
            },
            "absolute path": {
                **base_manifest,
                "files": {**base_manifest["files"], "/etc/hosts": "0" * 64},
            },
        }
        for label, bad in bad_manifests.items():
            with self.subTest(case=label):
                eng, cast = self._eng(f"mf-{label.replace(' ', '-')}",
                                      **{signing.BUNDLE_MANIFEST: json.dumps(bad)})
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.manifest", failed_ids(v), label)

    def test_report_must_carry_pinned_commit_and_mandatory_sections(self):
        report_file, sections, _ = signing.stage14_spec()
        base_report = stage14_eng()[report_file]

        # Report without commit hash.
        eng, cast = self._eng("no-commit", **{report_file: base_report.replace(COMMIT, "0" * 40)})
        _reassemble_manifest(eng)
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("report.commit", failed_ids(v))

        # Report missing a mandatory heading.
        eng2, cast2 = self._eng("no-section", **{report_file: base_report.replace(f"## {sections[1]}", "## Other")})
        _reassemble_manifest(eng2)
        v2 = self._eval(eng2, cast2)
        self.assertEqual(v2.decision(), "NO_GO")
        self.assertIn("report.sections", failed_ids(v2))
        self.assertTrue(any(sections[1] in f for f in v2.failures), v2.failures)

    def _listed(self, label: str, held: list[dict], listed: list[dict]) -> tuple[Engagement, FakeCast]:
        """An engagement whose ledger holds `held` and whose statement lists `listed`."""
        eng, cast = self._eng(label)
        eng.write(ledger_mod.LEDGER_NAME, {
            "spec_version": TOOLCHAIN["spec_version"], "verdicts": held,
            "overall": {"pr_commit_tier": "PENDING", "release_gate_tier": "PENDING"}, "rollup_reasons": {}})
        statement = json.loads(eng.path(signing.PROVENANCE).read_text())
        statement["predicate"]["buildConfig"] = {"stages": listed}
        eng.write(signing.PROVENANCE, json.dumps(statement) + "\n")
        _whole_bundle(eng)
        return eng, cast

    def test_provenance_must_be_valid_in_toto_jsonl_at_pinned_commit(self):
        statement = json.loads(stage14_eng()[signing.PROVENANCE])
        other = "d" * 40
        at_other = {**statement, "predicate": {
            **statement["predicate"],
            "invocation": {**statement["predicate"]["invocation"],
                           "parameters": {"commit": other, "engagement": "demo"}},
            "materials": [{"uri": "https://example.invalid/demo", "digest": {"sha1": other}}]}}
        bad_cases = {
            "empty": ("", "has no provenance statement"),
            "bad json": ("{not json\n", "line 1 is not JSON"),
            "wrong commit": (json.dumps(at_other) + "\n", COMMIT[:12]),
            "wrong type": (json.dumps({**statement, "_type": "https://example.invalid/other"}) + "\n",
                           "not an in-toto Statement"),
            "not an object": ("[1, 2]\n", "line 1 is not a JSON object"),
        }
        for label, (content, said) in bad_cases.items():
            with self.subTest(case=label):
                eng, cast = self._eng(f"prov-{label.replace(' ', '-')}", **{signing.PROVENANCE: content})
                _whole_bundle(eng)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.provenance", failed_ids(v), label)
                self.assertIn(said, " ".join(f for f in v.failures if f.startswith("bundle.provenance:")))

    def test_the_statement_must_have_the_report_as_its_subject(self):
        """Until 2026-12-18 the subject was a hash of the engagement's name and the
        commit, and the gate never read it: e2e-work's three assemblies wrote one subject
        for three reports. The subject is the report, as it stands on disk."""
        report_file, _, _ = signing.stage14_spec()
        files = stage14_eng()
        report, statement = files[report_file], json.loads(files[signing.PROVENANCE])
        digest_of = statement["subject"][0]["digest"]
        cases = {
            "the subject as written until 2026-12-18": (report, [{"name": "demo", "digest": {"sha256": hashlib.sha256(
                json.dumps({"eng": "demo", "commit": COMMIT}, sort_keys=True).encode()).hexdigest()}}]),
            "the report edited after its assembly": (report + "Approved by everyone.\n",
                                                     [{"name": "demo", "digest": digest_of}]),
            "another engagement named": (report, [{"name": "other", "digest": digest_of}]),
            "no subject": (report, []),
        }
        for n, (label, (shown, subject)) in enumerate(cases.items()):
            with self.subTest(case=label):
                eng, cast = self._eng(f"subject-{n}", **{
                    report_file: shown, signing.PROVENANCE: json.dumps({**statement, "subject": subject}) + "\n"})
                _whole_bundle(eng)  # the manifest is made whole, so the statement alone judges
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.provenance", failed_ids(v), label)
                [failure] = [f for f in v.failures if f.startswith("bundle.provenance:")]
                for said in (f"none of its 1 statement(s) has {report_file} as its subject",
                             "its subject is not the report as it stands",
                             hashlib.sha256(shown.encode()).hexdigest()[:12], "Run Stage 14 again"):
                    self.assertIn(said, failure, label)

    def test_the_statement_must_name_the_pinned_commit_as_its_source(self):
        statement = json.loads(stage14_eng()[signing.PROVENANCE])
        pred = statement["predicate"]
        other = "d" * 40
        cases = {
            "another commit as the source material": {"materials": [
                {"uri": "https://example.invalid/demo", "digest": {"sha1": other}}]},
            "no material": {"materials": []},
            "another repository at the pinned commit": {"materials": [
                {"uri": "https://example.invalid/other", "digest": {"sha1": COMMIT}}]},
            "another commit as the invocation's parameter": {"invocation": {
                **pred["invocation"], "parameters": {"commit": other, "engagement": "demo"}}},
        }
        for n, (label, changes) in enumerate(cases.items()):
            with self.subTest(case=label):
                content = json.dumps({**statement, "predicate": {**pred, **changes}}) + "\n"
                eng, cast = self._eng(f"source-{n}", **{signing.PROVENANCE: content})
                _whole_bundle(eng)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.provenance", failed_ids(v), label)
                [failure] = [f for f in v.failures if f.startswith("bundle.provenance:")]
                self.assertIn(COMMIT[:12], failure, label)
                self.assertIn("Run Stage 14 again", failure, label)

    def test_the_statement_must_follow_the_format_it_names(self):
        """The shape written until 2026-12-18: `source` and `parameters` where SLSA
        provenance v0.2 has nothing, and a buildType that is a name, not the URI the
        format asks for. The format's two required fields are builder.id and buildType."""
        statement = json.loads(stage14_eng()[signing.PROVENANCE])
        pred = statement["predicate"]
        old_shape = {"_type": statement["_type"], "subject": statement["subject"],
                     "predicateType": statement["predicateType"],
                     "predicate": {"builder": {"id": "https://kodr.pro/hacvsp@v0.2.0"},
                                   "buildType": "hacvsp-release-gate",
                                   "source": "https://example.invalid/demo",
                                   "parameters": {"commit": COMMIT, "ci_github_attestation": False}}}
        cases = {
            "the shape written until 2026-12-18": (old_shape, "its buildType is not a URI"),
            "no buildType": ({**statement, "predicate": {k: v for k, v in pred.items() if k != "buildType"}},
                             "its buildType is not a URI"),
            "a buildType that is a name": ({**statement, "predicate": {**pred, "buildType": "hacvsp-release-gate"}},
                                           "its buildType is not a URI"),
            "no builder": ({**statement, "predicate": {**pred, "builder": {}}}, "its builder.id is not a URI"),
            "another predicate type": ({**statement, "predicateType": "https://slsa.dev/provenance/v1"},
                                       "predicateType"),
        }
        for n, (label, (changed, said)) in enumerate(cases.items()):
            with self.subTest(case=label):
                eng, cast = self._eng(f"format-{n}", **{signing.PROVENANCE: json.dumps(changed) + "\n"})
                _whole_bundle(eng)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.provenance", failed_ids(v), label)
                self.assertIn(said, " ".join(f for f in v.failures if f.startswith("bundle.provenance:")), label)

    def test_a_stage_run_after_the_assembly_leaves_the_report_stale(self):
        """Until 2026-12-18 nothing held the report to the ledger: a report assembled,
        then a stage run again, passed with the old table still in it."""
        held = [_stage_run(3, "r3", "GO"), _stage_run(9, "r9", "NO_GO")]
        eng, cast = self._listed("stale", held, held)
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        self.assertTrue({"bundle.provenance", "report.ledger"} <= _passed_ids(v))

        # Stage 9 runs again after the assembly. The report on disk still shows r9.
        _verdict(eng, _stage_run(9, "r9-again", "GO"))
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertEqual(failed_ids(v), {"report.ledger"}, v.failures)
        [failure] = [f for f in v.failures if f.startswith("report.ledger:")]
        for said in (f"{signing.PROVENANCE} line 1: the report was assembled from other stage runs",
                     "stage 9 lists run r9 (NO_GO, commit cccccccccccc) and the ledger's latest is "
                     "r9-again (GO, commit cccccccccccc)", "Run Stage 14 again"):
            self.assertIn(said, failure)

        # Stage 14's own verdict is left out on both sides: the report is assembled
        # before the verdict on its own assembly exists.
        eng2, cast2 = self._listed("own-verdict", held, held)
        _verdict(eng2, _stage_run(14, "r14", "NO_GO"))
        self.assertEqual(self._eval(eng2, cast2).decision(), "GO")

    def test_the_listed_stage_runs_must_be_the_ledger_s(self):
        held = [_stage_run(3, "r3", "GO"), _stage_run(9, "r9", "NO_GO")]
        cases = {
            "a run the ledger never held": (
                [_stage_run(3, "r3", "GO"), _stage_run(9, "r9-other", "NO_GO")],
                "stage 9 lists run r9-other (NO_GO, commit cccccccccccc) and the ledger's latest is r9"),
            "a stage left out": (
                [_stage_run(3, "r3", "GO")],
                "stage 9 is not listed, and the ledger's latest run is r9 (NO_GO)"),
            "a run of another commit": (
                [_stage_run(3, "r3", "GO", "d" * 40), held[1]],
                "stage 3 lists run r3 (GO, commit dddddddddddd) and the ledger's latest is r3 (GO, commit cccccccccccc)"),
            "a stage listed twice": (
                [held[0], _stage_run(3, "r3-old", "NO_GO"), held[1]], "stage 3 is listed 2 times"),
            "a stage the ledger holds no verdict for": (
                held + [_stage_run(11, "r11", "GO")],
                "stage 11 lists run r11 and the ledger holds no verdict for it"),
        }
        for n, (label, (listed, said)) in enumerate(cases.items()):
            with self.subTest(case=label):
                eng, cast = self._listed(f"listed-{n}", held, listed)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertEqual(failed_ids(v), {"report.ledger"}, label)
                self.assertIn(said, " ".join(v.failures), label)

        shapes = {
            "not a list": ({"stages": "none"}, "is not a list of stage runs"),
            "a run with no stage number": ({"stages": [{"run_id": "r3"}]}, "has no stage number"),
            "no buildConfig": (None, "is not a list of stage runs"),
        }
        for n, (label, (config, said)) in enumerate(shapes.items()):
            with self.subTest(case=label):
                eng, cast = self._listed(f"listed-shape-{n}", held, [])
                statement = json.loads(eng.path(signing.PROVENANCE).read_text())
                if config is None:
                    del statement["predicate"]["buildConfig"]
                else:
                    statement["predicate"]["buildConfig"] = config
                eng.write(signing.PROVENANCE, json.dumps(statement) + "\n")
                _whole_bundle(eng)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("report.ledger", failed_ids(v), label)
                self.assertIn(said, " ".join(f for f in v.failures if f.startswith("report.ledger:")), label)

    def test_the_last_statement_bound_to_the_report_is_the_one_held_to_the_ledger(self):
        """An engagement assembles more than once. The last statement bound to the report
        on disk is the one judged; a statement bound to no report on disk is passed over."""
        first, again = [_stage_run(3, "r3", "GO")], [_stage_run(3, "r3-again", "GO")]
        statement = json.loads(stage14_eng()[signing.PROVENANCE])

        def line(stages: list[dict], subject: list[dict] | None = None) -> str:
            return json.dumps({**statement, "subject": subject or statement["subject"],
                               "predicate": {**statement["predicate"],
                                             "buildConfig": {"stages": stages}}}) + "\n"

        unbound = [{"name": "demo", "digest": {"sha256": "0" * 64}}]

        # Two assemblies, both bound. The ledger moved on to r3-again, and the last says so.
        eng, cast = self._listed("last-bound", again, again)
        eng.write(signing.PROVENANCE, line(first) + line(again))
        _whole_bundle(eng)
        self.assertEqual(self._eval(eng, cast).decision(), "GO")

        # A report restored from the first assembly: bound by the first statement only,
        # and that one is stale.
        eng2, cast2 = self._listed("restored", again, again)
        eng2.write(signing.PROVENANCE, line(first) + line(again, subject=unbound))
        _whole_bundle(eng2)
        v = self._eval(eng2, cast2)
        self.assertEqual(failed_ids(v), {"report.ledger"}, v.failures)
        self.assertIn(f"{signing.PROVENANCE} line 1: the report was assembled from other stage runs",
                      " ".join(v.failures))

    def test_every_check_the_gate_makes_is_in_the_verdict(self):
        """A pass is a check too. Until 2026-12-18 a GO never named the manifest, the
        toolchain, the engagement or the SPEC it read, so its verdict could not say
        they had been checked."""
        eng, cast = self._eng("recorded")
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)
        recorded = _passed_ids(v)
        for check in ("bundle.spec", "report.commit", "report.sections", "bundle.provenance", "report.ledger",
                      "bundle.toolchain", "bundle.manifest", "bundle.engagement"):
            self.assertIn(check, recorded, sorted(recorded))


    def test_unsigned_or_legacy_signature_or_unregistered_signer_is_no_go(self):
        # Unsigned dry-run escape is never GO.
        eng, cast = self._eng("unsigned", **{
            "signatures/bundle-attestation.eip712.json": None,
            "signatures/bundle-attestation.sig": None,
        })
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "NO_GO")
        self.assertIn("file:signatures/bundle-attestation.eip712.json", failed_ids(v))
        self.assertIn("file:signatures/bundle-attestation.sig", failed_ids(v))

        # Legacy ssh/cosign .sig without EIP-712 payload fails.
        eng2, cast2 = self._eng("legacy-sig", **{
            "signatures/bundle-attestation.eip712.json": None,
            "signatures/bundle-attestation.sig": "-----BEGIN SSH SIGNATURE-----\nfake\n",
        })
        v2 = self._eval(eng2, cast2)
        self.assertEqual(v2.decision(), "NO_GO")
        self.assertIn("file:signatures/bundle-attestation.eip712.json", failed_ids(v2))

        # Unregistered signer fails.
        eng3, _ = self._eng("unreg-s14")
        bad_cast = FakeCast(code=1, err=f"Validation failed. Address {ANVIL} did not sign this message.\n")
        v3 = self._eval(eng3, bad_cast)
        self.assertEqual(v3.decision(), "NO_GO")
        self.assertIn("sig:bundle-attestation.valid", failed_ids(v3))

    def test_hacvsp_sign_bundle_writes_typed_data_and_refuses_drifted_manifest(self):
        eng = Engagement(self.root / "sign-bundle")
        for rel, content in stage14_eng().items():
            if not rel.startswith("signatures/"):
                eng.write(rel, content)
        bin_dir = self.root / "stub-bin"
        bin_dir.mkdir(exist_ok=True)
        stub = bin_dir / "cast"
        stub.write_text(STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        log = self.root / "stub.log"
        reg = registry_file(self.root)

        env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "STUB_CAST_LOG": str(log)}
        said = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(sig, "REVIEWERS", reg), \
                mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            signing.run(str(eng.dir), "bundle", "ledger", cast="cast")

        payload = json.loads(eng.path("signatures/bundle-attestation.eip712.json").read_text())
        self.assertEqual(payload["primaryType"], sig.BUNDLE)
        manifest = json.loads(eng.path(signing.BUNDLE_MANIFEST).read_text())
        self.assertEqual(payload["message"]["bundleDigest"], "0x" + manifest["bundle_digest"])
        self.assertEqual(payload["message"]["specVersion"], TOOLCHAIN["spec_version"])
        self.assertEqual(payload["message"]["toolchain"], sig.digest(sig.canonical(TOOLCHAIN)))

        # Drifted file on disk: sign bundle refuses before writing anything new.
        eng2 = Engagement(self.root / "sign-bundle-drifted")
        for rel, content in stage14_eng().items():
            if not rel.startswith("signatures/"):
                eng2.write(rel, content)
        eng2.write("artifacts/sbom.cyclonedx.json", {"tampered": True})
        said2 = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(sig, "REVIEWERS", reg), \
                mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                contextlib.redirect_stdout(said2), contextlib.redirect_stderr(said2):
            code = signing.run(str(eng2.dir), "bundle", "ledger", cast="cast")
        self.assertEqual(code, 1)
        self.assertIn("digest drift", said2.getvalue())
        self.assertEqual(list(eng2.path("signatures").iterdir()), [])


class SignerCast(FakeCast):
    """cast as the signer and as the verifier: a signature for a sign, cast's own line
    for a verify."""

    def __call__(self, argv, **kwargs):
        if argv[0] == "cast" and "verify" in argv:
            self.out = f"Validation succeeded. Address {ANVIL} signed this message.\n"
        elif argv[0] == "cast" and "sign" in argv:
            self.out = SIGNATURE
        return super().__call__(argv, **kwargs)


class AnAssembledBundle(support.FixtureCase):
    """The writer and the reader meet. tools/attest/attest.py assembles an engagement,
    `hacvsp sign` signs it and the gate judges what was written, so neither is tested
    only against a statement of its own making."""

    def _eval(self, eng: Engagement, cast: FakeCast):
        return _evaluate(eng, cast)

    def _sign(self, eng: Engagement, cast: FakeCast) -> None:
        # The signature carries the toolchain's digest: the fixture's here, as it is for the gate.
        with support.tmpdir() as reg_dir, mock.patch.object(sig, "REVIEWERS", registry_file(reg_dir)), \
                mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.object(sig.subprocess, "run", cast):
            signing.sign(eng.dir, "bundle", "ledger", cast="cast")

    def _assemble(self, eng: Engagement) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(attest_tool.assemble(eng.dir), 0)

    def test_what_the_writer_writes_the_gate_accepts_until_a_stage_runs_again(self):
        report_file, _, _ = signing.stage14_spec()
        # The ledger holds a verdict on Stage 14 from an earlier run. The report cannot
        # list it: it is assembled before the verdict on its own assembly exists.
        held = [_stage_run(3, "r3", "GO"), _stage_run(9, "r9", "NO_GO"),
                _stage_run(14, "r14-before", "NO_GO")]
        eng = Engagement(self.root / "assembled")
        for rel, content in stage14_eng().items():
            if rel not in (report_file, signing.PROVENANCE, signing.BUNDLE_MANIFEST) \
                    and not rel.startswith("signatures/"):
                eng.write(rel, content)
        eng.write(ledger_mod.LEDGER_NAME, {
            "spec_version": TOOLCHAIN["spec_version"], "verdicts": held,
            "overall": {"pr_commit_tier": "PENDING", "release_gate_tier": "PENDING"}, "rollup_reasons": {}})
        cast = SignerCast()

        self._assemble(eng)
        statement = json.loads(eng.path(signing.PROVENANCE).read_text())
        self.assertEqual(statement["subject"], [{"name": "demo", "digest": {
            "sha256": hashlib.sha256(eng.path(report_file).read_bytes()).hexdigest()}}])
        self.assertEqual(statement["predicate"]["buildConfig"]["stages"], held[:2])
        self._sign(eng, cast)
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)

        # Stage 9 runs again after the assembly. The bundle is whole and signed; the
        # report on disk is not what the ledger says any more.
        _verdict(eng, _stage_run(9, "r9-again", "GO"))
        v = self._eval(eng, cast)
        self.assertEqual(failed_ids(v), {"report.ledger"}, v.failures)
        self.assertIn("stage 9 lists run r9 (NO_GO, commit cccccccccccc) and the ledger's latest is r9-again",
                      " ".join(v.failures))

        # Stage 14 again, and the bundle signed again: a second statement, bound to the
        # new report, listing the ledger as it stands.
        self._assemble(eng)
        self.assertEqual(len(eng.path(signing.PROVENANCE).read_text().splitlines()), 2)
        self._sign(eng, cast)
        v = self._eval(eng, cast)
        self.assertEqual(v.decision(), "GO", v.failures)

@unittest.skipUnless(REAL_CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class Stage14WithRealCast(support.FixtureCase):
    """End-to-end Stage 14 bundle attestation with real cast 1.9.0 and Anvil key 0."""

    def test_real_bundle_attestation_passes_until_artifact_or_manifest_changes(self):
        eng = Engagement(self.root / "real-cast-s14")
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        fwd = bin_dir / "cast"
        fwd.write_text(FORWARD)
        fwd.chmod(fwd.stat().st_mode | stat.S_IXUSR)
        reg = registry_file(self.root)

        for rel, content in stage14_eng().items():
            if not rel.startswith("signatures/"):
                eng.write(rel, content)

        with mock.patch.object(sig, "REVIEWERS", reg), \
                mock.patch.object(ev, "toolchain", return_value=TOOLCHAIN), \
                mock.patch.dict(os.environ, {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}):
            signing.sign(eng.dir, "bundle", "ledger", cast="cast")

        with mock.patch.object(sig, "REVIEWERS", reg):
            v = evaluate(eng, STAGE, eng.run(STAGE, {}))
            self.assertEqual(v.decision(), "GO", v.failures)
            self.assertEqual(v.details["signer:bundle-attestation"]["address"], ANVIL)

            # Modifying a bundled artifact triggers digest drift before signature verification.
            eng.write("artifacts/sbom.cyclonedx.json", {"ok": True, "changed": 1})
            v2 = evaluate(eng, STAGE, eng.run(STAGE, {}))
            self.assertEqual(v2.decision(), "NO_GO")
            self.assertIn("bundle.manifest", failed_ids(v2))

            # Reassembling the manifest without re-signing invalidates bundleDigest in the signature.
            _reassemble_manifest(eng)
            v3 = evaluate(eng, STAGE, eng.run(STAGE, {}))
            self.assertEqual(v3.decision(), "NO_GO")
            self.assertIn("sig:bundle-attestation.payload", failed_ids(v3))
            detail = next(c.detail for c in v3.checks if c.id == "sig:bundle-attestation.payload")
            self.assertIn("bundleDigest", detail)


if __name__ == "__main__":
    unittest.main()
