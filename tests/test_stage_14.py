"""Stage 14 gate evaluator and `hacvsp sign bundle`: manifest digest recomputation,
report commit and section checks, provenance, and EIP-712 bundle attestation."""
import contextlib
import hashlib
import io
import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, sig, signing
from support import COMMIT, TOOLCHAIN, Engagement, evaluate, failed_ids
from test_gates import stage14_eng
from test_sig import ANVIL, FakeCast, SIGNATURE, registry_file
from test_signing import FORWARD, REAL_CAST, STUB

STAGE = 14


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
        run_id = eng.run(STAGE, {})
        with support.tmpdir() as reg_dir:
            reg = registry_file(reg_dir)
            with mock.patch.object(sig, "REVIEWERS", reg), mock.patch.object(sig.subprocess, "run", cast):
                return evaluate(eng, STAGE, run_id)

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

    def test_provenance_must_be_valid_in_toto_jsonl_at_pinned_commit(self):
        bad_cases = {
            "empty": "",
            "bad json": "{not json\n",
            "wrong commit": json.dumps({
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicate": {"parameters": {"commit": "d" * 40}},
            }) + "\n",
            "wrong type": json.dumps({
                "_type": "https://example.invalid/other",
                "predicate": {"parameters": {"commit": COMMIT}},
            }) + "\n",
        }
        for label, content in bad_cases.items():
            with self.subTest(case=label):
                eng, cast = self._eng(f"prov-{label.replace(' ', '-')}", **{signing.PROVENANCE: content})
                _reassemble_manifest(eng)
                v = self._eval(eng, cast)
                self.assertEqual(v.decision(), "NO_GO", label)
                self.assertIn("bundle.provenance", failed_ids(v), label)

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
