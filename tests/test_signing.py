"""`hacvsp sign`: what it writes, what it hands `cast`, and what a gate then does with it.

`cast` is a stub on the PATH where no Foundry is needed. The tests that need the real
`cast` say so and skip where it is not on the PATH; they sign with Anvil's first public
test key, through a stub that swaps the wallet flags for that key. No reviewer's wallet
is involved anywhere here."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import evidence as ev, governance, sig, signing
from support import evaluate, failed_ids
from test_sig import ANVIL, ANVIL_KEY, COMMIT, registry_file
from test_stage_04 import RAW, Stage4, finding, with_handoff

REAL_CAST = shutil.which("cast")
SIG = "0x" + "cd" * 65

STUB = f'''#!{sys.executable}
import json, os, sys
with open(os.environ["STUB_CAST_LOG"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1:2] == ["--version"]:
    print("cast Version: 1.9.0"); sys.exit(0)
if os.environ.get("STUB_CAST_FILE"):
    sys.stdout.write(open(os.environ["STUB_CAST_FILE"]).read())
else:
    sys.stdout.write(os.environ.get("STUB_CAST_OUT", {SIG!r}) + "\\n")
sys.exit(int(os.environ.get("STUB_CAST_EXIT", "0")))
'''

# Forwards to the real cast, with the wallet flags replaced by Anvil's public test key.
FORWARD = f'''#!/usr/bin/env bash
REAL={REAL_CAST!r}
a=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ledger|--trezor|--browser) a+=(--private-key {ANVIL_KEY!r});;
    --account) shift;;
    *) a+=("$1");;
  esac
  shift
done
exec "$REAL" "${{a[@]}}"
'''


def entry(file="src/Vault.sol", reviewer="anvil0"):
    return {"tool": "event-audit", "finding_id": "missing-event", "file": file,
            "function": "setFee", "line_range": "", "commit": COMMIT,
            "justification": "view-adjacent edge", "reviewer": reviewer}


class SignCase(support.FixtureCase):
    def setUp(self):
        super().setUp()
        self._n += 1
        self.eng = support.Engagement(self.root / f"sign-{self._n}")
        self.eng.write("governance/suppressions.json", [entry()])
        self.bin = self.root / f"bin-{self._n}"
        self.bin.mkdir()
        self.log = self.root / f"cast-{self._n}.log"
        self.env = {**os.environ, "STUB_CAST_LOG": str(self.log)}

    def stub(self, text=STUB):
        path = self.bin / "cast"
        path.write_text(text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def run_sign(self, what="ratifications", wallet="ledger", account=None):
        said = io.StringIO()
        env = dict(self.env)
        with mock.patch.dict(os.environ, env), mock.patch.object(sig, "REVIEWERS", self.registry), \
                mock.patch.dict(os.environ, {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}), \
                mock.patch.object(ev, "toolchain", return_value=support.TOOLCHAIN), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = signing.run(str(self.eng.dir), what, wallet, account, cast="cast")
        return code, said.getvalue()

    def sign_calls(self):
        """Every call of `cast wallet sign`."""
        return [c for c in self.calls() if c[:2] == ["wallet", "sign"]]

    def signed_call(self):
        """The last call of `cast wallet sign`."""
        return self.sign_calls()[-1]

    def gate(self, files):
        """Stage 4's verdict over a run built in the engagement that was signed."""
        run_id = self.eng.run(4, files)
        return evaluate(self.eng, 4, run_id)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def payload(self, stem="ratifications"):
        return json.loads(self.eng.path(f"signatures/{stem}.eip712.json").read_text())


class WithAStub(SignCase):
    def setUp(self):
        super().setUp()
        self.registry = registry_file(self.root)
        self.stub()

    def test_it_writes_the_typed_data_and_hands_it_to_cast_with_the_wallet(self):
        code, said = self.run_sign()
        self.assertEqual(code, 1, said)
        payload = self.payload()
        self.assertEqual(payload["primaryType"], sig.RATIFICATION)
        self.assertEqual(payload["domain"], sig.DOMAIN)
        message = payload["message"]
        self.assertEqual((message["engagement"], message["repo"], message["commit"]),
                         ("demo", "https://example.invalid/demo", sig.commit32(COMMIT)))
        self.assertEqual(message["suppressionRoot"], governance.root_of([entry()]))
        self.assertEqual(message["exceptionsRoot"], governance.root_of([]))
        self.assertGreater(message["issuedAt"], 1767225600)
        self.assertEqual(self.signed_call(),
                         ["wallet", "sign", "--data", "--from-file",
                          str(self.eng.path("signatures/ratifications.eip712.json")), "--ledger"])
        self.assertEqual(self.eng.path("signatures/ratifications.sig").read_text(), SIG + "\n")
        self.assertIn("no gate will take this signature", said)

    def test_the_gate_then_refuses_a_signature_no_reviewer_made(self):
        self.run_sign()
        verdict = self.gate(with_handoff(Stage4().audit(missing=[finding()])))
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("suppressions.ratified", failed_ids(verdict))
        self.assertIn("sig:ratifications.valid", failed_ids(verdict))

    def test_the_command_names_the_file_and_the_command_that_verifies_it_again(self):
        _, said = self.run_sign()
        self.assertIn("HacvspRatification written: ratifications.eip712.json and ratifications.sig", said)
        self.assertIn("cast wallet verify --data --from-file ", said)

    def test_an_account_needs_a_name_and_cast_gets_it(self):
        code, said = self.run_sign(wallet="account")
        self.assertEqual(code, 1)
        self.assertIn("needs --account <name>", said)
        self.assertEqual(self.sign_calls(), [])
        self.assertEqual(list(self.eng.path("signatures").iterdir()), [])
        self.run_sign(wallet="account", account="kodr")
        self.assertEqual(self.signed_call()[-2:], ["--account", "kodr"])

    def test_a_trezor_and_a_browser_wallet_are_named_as_cast_names_them(self):
        for wallet in ("trezor", "browser"):
            with self.subTest(wallet=wallet):
                shutil.rmtree(self.eng.path("signatures"))
                self.run_sign(wallet=wallet)
                self.assertEqual(self.signed_call()[-1], f"--{wallet}")

    def test_when_cast_refuses_nothing_is_signed_and_its_words_are_shown(self):
        self.env.update(STUB_CAST_EXIT="1", STUB_CAST_OUT="Error: Keystore file does not exist")
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("cast exited 1: Error: Keystore file does not exist", said)
        self.assertFalse(self.eng.path("signatures/ratifications.sig").exists())
        self.assertTrue(self.eng.path("signatures/ratifications.eip712.json").exists(),
                        "the typed data stays, so that the reviewer can read what was to be signed")

    def test_when_cast_prints_something_else_no_signature_is_stored(self):
        self.env.update(STUB_CAST_OUT="0x1234")
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("not 65 bytes of hex", said)
        self.assertFalse(self.eng.path("signatures/ratifications.sig").exists())

    def test_another_cast_on_the_path_signs_nothing(self):
        """Plan D12: one cast version signs. The version is read before the payload is
        handed over, so a cast of another version never sees it."""
        self.stub(STUB.replace("cast Version: 1.9.0", "cast Version: 1.8.0"))
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("cast is 1.8.0, and the pin is 1.9.0. Nothing was signed", said)
        self.assertEqual([c[:2] for c in self.calls()], [["--version"]])
        self.assertFalse(self.eng.path("signatures/ratifications.sig").exists())

    def test_a_signoff_covers_the_documents_the_roots_the_matrix_and_the_toolchain(self):
        docs = {"review/THREAT_MODEL.md": "# Threat model\n", "review/SPEC_AUDIT.md": "# Spec audit\n",
                "review/MANUAL_REVIEW_SIGNOFF.md": "# Sign-off\n",
                "artifacts/ACCESS_CONTROL_MATRIX.json": {"rows": []}}
        self.eng.write_all(docs)
        self.run_sign("signoff")
        message = self.payload("signoff")["message"]
        for name, path in (("threatModel", "review/THREAT_MODEL.md"), ("specAudit", "review/SPEC_AUDIT.md"),
                           ("signoffDoc", "review/MANUAL_REVIEW_SIGNOFF.md"),
                           ("accessMatrix", "artifacts/ACCESS_CONTROL_MATRIX.json")):
            with self.subTest(field=name):
                self.assertEqual(message[name], "0x" + hashlib.sha256(self.eng.path(path).read_bytes()).hexdigest())
        self.assertEqual(message["aiwranglerAcks"], sig.digest(b""))
        self.assertEqual(message["toolchain"], sig.digest(sig.canonical(support.TOOLCHAIN)))
        self.assertEqual(self.signed_call()[-1], "--ledger")

    def test_a_signoff_without_the_acknowledgements_says_so(self):
        """`hacvsp acks` is PR 4's. Until it exports review/aiwrangler-acks.json the field
        is the digest of nothing, and the command says it."""
        self.eng.write_all({
            "review/THREAT_MODEL.md": "# Threat model\n", "review/SPEC_AUDIT.md": "# Spec audit\n",
            "review/MANUAL_REVIEW_SIGNOFF.md": "# Sign-off\n",
            "artifacts/ACCESS_CONTROL_MATRIX.json": {"rows": []}})
        code, said = self.run_sign("signoff")
        self.assertEqual(self.payload("signoff")["message"]["aiwranglerAcks"], sig.digest(b""))
        self.assertIn("review/aiwrangler-acks.json is absent, so aiwranglerAcks is the digest of nothing", said)

    def test_with_the_acknowledgements_exported_their_digest_is_signed(self):
        self.eng.write_all({
            "review/THREAT_MODEL.md": "# Threat model\n", "review/SPEC_AUDIT.md": "# Spec audit\n",
            "review/MANUAL_REVIEW_SIGNOFF.md": "# Sign-off\n",
            "artifacts/ACCESS_CONTROL_MATRIX.json": {"rows": []},
            "review/aiwrangler-acks.json": {"acks": []}})
        _, said = self.run_sign("signoff")
        self.assertEqual(self.payload("signoff")["message"]["aiwranglerAcks"],
                         sig.digest(self.eng.path("review/aiwrangler-acks.json").read_bytes()))
        self.assertNotIn("digest of nothing", said)

    def test_nothing_is_signed_while_an_entry_is_invalid(self):
        """The gate leaves an invalid entry out of the roots. A signature over the rest
        would leave the signer believing every entry was covered."""
        wrong_commit = entry()
        wrong_commit["commit"] = "d" * 40
        self.eng.write("governance/suppressions.json", [entry(), wrong_commit])
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("nothing was signed: suppressions.valid: entry[1] (missing-event): "
                      "commit 'dddddddddddddddddddddddddddddddddddddddd' is not the", said)
        self.assertEqual(self.sign_calls(), [])
        self.assertEqual(list(self.eng.path("signatures").iterdir()), [])

    def test_nothing_is_signed_while_both_suppression_files_exist(self):
        self.eng.write(governance.LEGACY_SUPPRESSIONS, [entry()])
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("nothing was signed: suppressions.single_source", said)
        self.assertEqual(self.sign_calls(), [])

    def test_a_signoff_needs_every_document_and_names_the_one_that_is_missing(self):
        self.eng.write("review/THREAT_MODEL.md", "# Threat model\n")
        code, said = self.run_sign("signoff")
        self.assertEqual(code, 1)
        self.assertIn("review/SPEC_AUDIT.md is missing", said)
        self.assertEqual(self.sign_calls(), [])
        self.assertEqual(list(self.eng.path("signatures").iterdir()), [])

    def test_nothing_is_signed_for_an_engagement_that_is_not_at_a_commit(self):
        broken = self.eng.path("engagement.json")
        broken.write_text(json.dumps({**json.loads(broken.read_text()),
                                      "target": {"repo": "r", "commit": "HEAD", "subdir": None}}))
        code, said = self.run_sign()
        self.assertEqual(code, 1)
        self.assertIn("not pinned at a 40-hex commit", said)
        self.assertEqual(self.sign_calls(), [])
        self.assertEqual(list(self.eng.path("signatures").iterdir()), [])

    def test_the_command_cannot_sign_with_a_raw_key(self):
        """The only wallet flags are the four. `--private-key` is not among the choices."""
        import hacvsp.main as main
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main.main(["sign", "ratifications", "--engagement", "demo", "--wallet", "private-key"])
        self.assertNotIn("private-key", " ".join(signing.WALLETS))
        self.assertNotIn("--private-key", " ".join(sum(signing.WALLET_FLAGS.values(), [])))

    def test_only_ratifications_signoff_and_bundle_can_be_signed(self):
        code, said = self.run_sign("report")
        self.assertEqual(code, 1)
        self.assertIn("'report' is not one of ratifications, signoff, bundle", said)


@unittest.skipUnless(REAL_CAST, "cast is not on the PATH: the real cast is in the tools image, or Foundry 1.9.0 on the host")
class WithCast(SignCase):
    def setUp(self):
        super().setUp()
        self.registry = registry_file(self.root)
        self.stub(FORWARD)

    def test_a_ledger_signature_through_the_whole_command(self):
        code, said = self.run_sign(wallet="ledger")
        self.assertEqual(code, 0, said)
        self.assertIn("signed by Anvil Account 0, a public test key", said)
        self.assertIn("role auditor, self-review", said)
        signature = self.eng.path("signatures/ratifications.sig").read_text().strip()
        self.assertTrue(sig.verify(self.payload(), ANVIL, signature)[0])

    def test_the_gate_takes_the_ratification_until_an_entry_changes(self):
        code, said = self.run_sign(wallet="trezor")
        self.assertEqual(code, 0, said)
        with mock.patch.object(sig, "REVIEWERS", self.registry):
            files = with_handoff(Stage4().audit(missing=[finding()]))
            verdict = self.gate(files)
            self.assertEqual(verdict.decision(), "GO", verdict.failures)
            self.assertEqual(verdict.details["signer:ratifications"]["address"], ANVIL)
            # The entry changes after the ratification: its root is another now.
            self.eng.write("governance/suppressions.json", [entry(reviewer="someone-else")])
            verdict = self.gate(files)
        self.assertEqual(verdict.decision(), "NO_GO")
        self.assertIn("suppressions.ratified", failed_ids(verdict))
        named = next(c.detail for c in verdict.checks if c.id == "sig:ratifications.payload")
        self.assertIn("suppressionRoot", named)
        self.assertIn("events.missing", failed_ids(verdict),
                      "with no ratification the finding is no longer covered")

    def test_an_exception_added_after_the_ratification_voids_it_too(self):
        self.run_sign(wallet="browser")
        self.eng.write("governance/EXCEPTIONS.json", [{
            "tool": "forge", "finding_id": "Vault.withdraw", "file": "src/Vault.sol",
            "function": "withdraw", "kind": "coverage", "commit": COMMIT,
            "justification": "reached only through the proxy", "reviewer": "anvil0"}])
        with mock.patch.object(sig, "REVIEWERS", self.registry):
            verdict = self.gate(with_handoff(Stage4().audit(missing=[finding()])))
        self.assertEqual(verdict.decision(), "NO_GO")
        named = next(c.detail for c in verdict.checks if c.id == "sig:ratifications.payload")
        self.assertIn("exceptionsRoot", named)


if __name__ == "__main__":
    unittest.main()
