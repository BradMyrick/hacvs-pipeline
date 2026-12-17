"""lib/hacvsp/aiwrangler.py and the engagement as a repository of its own.

PR 4 (the plan's section 5.11): the engagement is a git repository with its own AiWrangler
config and corpus, written from the engagement's files and SPEC.json.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import support
from hacvsp import acks, aiwrangler, engagement as eng_mod, governance, ledger as ledger_mod, main, spec

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "engagements" / "_template"
GIT_IDENTITY = {"GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}


def client(root: Path) -> Path:
    """A local repository with one commit, standing in for a client's."""
    repo = root / "client"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Counter.sol").write_text("contract Counter { uint256 public n; }\n")
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "one"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env={**os.environ, **GIT_IDENTITY})
    return repo


def git(eng: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(eng), *args], check=True, capture_output=True, text=True).stdout


_RUN = subprocess.run


def _quiet(cmd, **options):
    """subprocess.run with the clone's progress kept out of the test output."""
    return _RUN(cmd, **{**options, "capture_output": True, "text": True})


class MadeCase(support.FixtureCase):
    """An engagement made by engagement.create from a local client repository is one call away."""

    def make(self, name: str = "demo") -> Path:
        """An engagement made by engagement.create from a local client repository."""
        self._n += 1
        root = self.root / f"made-{self._n}"
        repo = client(root)
        (root / "engagements").mkdir()
        shutil.copytree(TEMPLATE, root / "engagements" / "_template")
        with mock.patch.object(eng_mod, "ENGAGEMENTS", root / "engagements"), \
                mock.patch.object(eng_mod, "TEMPLATE", root / "engagements" / "_template"), \
                mock.patch.object(subprocess, "run", _quiet), contextlib.redirect_stdout(io.StringIO()):
            return eng_mod.create(name, str(repo))

    def allow(self, made: Path, allowed: bool = True) -> None:
        meta = json.loads((made / "engagement.json").read_text())
        meta["client"]["allows_third_party_egress"] = allowed
        (made / "engagement.json").write_text(json.dumps(meta))


class TheRepositoryOfTheEngagement(MadeCase):
    def test_create_makes_a_repository_of_the_engagement_s_own(self):
        made = self.make()
        self.assertEqual(git(made, "symbolic-ref", "HEAD").strip(), "refs/heads/main")
        self.assertEqual(git(made, "rev-list", "--all", "--count").strip(), "0")  # nothing committed by the pipeline
        self.assertEqual(git(made / "target", "rev-parse", "HEAD").strip(),
                         git(made / "repo", "rev-parse", "HEAD").strip())  # the client's, not the engagement's
        listed = git(made, "status", "--porcelain", "--untracked-files=all").split()
        for kept in (".env.example", ".gitignore", "GATE_LEDGER.json", "engagement.json", "intake.md",
                     "aiwrangler.config.json", "aiwrangler/spec.md", "aiwrangler/rules.md",
                     "aiwrangler/divergences.md", "aiwrangler/questions.md", "aiwrangler/plan.md"):
            self.assertIn(kept, listed)
        for out in (".env", "repo", "target"):
            self.assertNotIn(out, listed)
        for made_path in (".aiwrangler/ledger.jsonl", "work/w/run/ART", "logs/stage-01.log"):
            path = made / made_path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")
        listed = git(made, "status", "--porcelain", "--untracked-files=all").split()
        self.assertEqual([p for p in listed if p.startswith((".aiwrangler", "work", "logs"))], [])
        self.assertTrue((made / ".env").exists())

    def test_the_ignore_file_names_what_stays_out(self):
        made = self.make()
        lines = (made / ".gitignore").read_text().splitlines()
        self.assertEqual(lines[2:], list(eng_mod.IGNORED))
        self.assertEqual(eng_mod.IGNORED,
                         (".env*", "!.env.example", "repo/", "target", ".aiwrangler/", "work/", "logs/"))

    def test_create_says_what_it_made(self):
        self._n += 1
        root = self.root / "said"
        repo = client(root)
        (root / "engagements").mkdir()
        shutil.copytree(TEMPLATE, root / "engagements" / "_template")
        said = io.StringIO()
        with mock.patch.object(eng_mod, "ENGAGEMENTS", root / "engagements"), \
                mock.patch.object(eng_mod, "TEMPLATE", root / "engagements" / "_template"), \
                mock.patch.object(subprocess, "run", _quiet), contextlib.redirect_stdout(said):
            eng_mod.create("demo", str(repo))
        self.assertIn("a git repository of its own, branch main, with its AiWrangler config and corpus: "
                      "nothing is committed by the pipeline", said.getvalue())
        self.assertIn("third-party egress: not allowed by the client", said.getvalue())
        self.assertIn("then `hacvsp corpus`, then run stages", said.getvalue())


class TheConfig(MadeCase):
    def test_the_config_is_the_engagement_s_own_and_says_egress_off(self):
        made = self.make()
        config = json.loads((made / aiwrangler.CONFIG).read_text())
        self.assertEqual(config, aiwrangler.config(made))
        self.assertEqual(config["egress"], {"semantic": False, "warnOncePerSession": True})
        self.assertEqual(config["corpus"]["spec"], "aiwrangler/spec.md")
        self.assertEqual(config["corpus"]["whitepaper"], "aiwrangler/whitepaper.pdf")
        self.assertEqual((config["cache"], config["ledger"], config["repos"]),
                         ({"dir": ".aiwrangler"}, {"path": acks.DEFAULT_LEDGER},
                          {"super": ".", "members": [], "reviewed": []}))
        self.assertNotIn("model", config)  # the tool's own default
        self.assertEqual(acks.egress(made), {"allowed_by_client": False, "config": False})
        self.assertEqual(acks.ledger_path(made), made / acks.DEFAULT_LEDGER)

    def test_the_config_follows_the_client_s_permission(self):
        made = self.make()
        self.allow(made)
        self.assertEqual(acks.egress(made), {"allowed_by_client": True, "config": False})  # not yet written again
        written = aiwrangler.write(made)
        self.assertEqual(json.loads((made / aiwrangler.CONFIG).read_text())["egress"]["semantic"], True)
        self.assertEqual(acks.egress(made), {"allowed_by_client": True, "config": True})
        self.allow(made, False)
        aiwrangler.write(made)
        self.assertEqual(acks.egress(made), {"allowed_by_client": False, "config": False})
        self.assertEqual(written[0], made / aiwrangler.CONFIG)
        self.assertEqual([p.name for p in written[1:]],
                         ["spec.md", "rules.md", "divergences.md", "questions.md", "plan.md"])

    def test_the_template_says_no_egress_and_a_triage_to_check(self):
        meta = json.loads((TEMPLATE / "engagement.json").read_text())
        self.assertIs(meta["client"]["allows_third_party_egress"], False)
        self.assertIs(meta["applicability"]["agent_triage"], True)
HEADING = re.compile(r"^#{1,6}\s+(.*)$")
NUMBERED = re.compile(r"^(\d+)\.\s+(.*)$")


def sections(text: str) -> list[tuple[str, str]]:
    """A corpus file as AiWrangler 0.1.7 splits it (splitMarkdown): (title, body) a section.
    Read from its source on 2026-12-16, with the shapes below."""
    out, current = [], None
    for line in text.splitlines():
        heading = HEADING.match(line)
        if heading:
            current = [heading.group(1).strip(), []]
            out.append(current)
        elif current:
            current[1].append(line)
    return [(title, "\n".join(lines).strip()) for title, lines in out]


def numbered(text: str) -> list[int]:
    """The numbers of the lines the tool reads as a rule or a question."""
    return [int(m.group(1)) for line in text.splitlines() if (m := NUMBERED.match(line))]


class TheCorpus(MadeCase):
    """The shapes are the tool's (parseSpec, parseRules, parseDivergences, parseQuestions,
    parsePlan): a spec section is `## N. Title`, a rule or a question a line `N. text`, a
    divergence a line `D-N text` ruled by `**RULED`, a door a section whose heading names a
    one-way door or a launch gate."""

    def read(self, made: Path, name: str) -> str:
        return (made / "aiwrangler" / name).read_text()

    def test_the_tool_reads_each_file_as_ground_truth(self):
        made = self.make()
        self.assertEqual([int(t.split(".")[0]) for t, _ in sections(self.read(made, "spec.md"))
                          if re.match(r"^\d+\.\s", t)], list(range(1, 13)))  # three, then one an intake heading
        self.assertEqual(numbered(self.read(made, "rules.md")), list(range(1, 15)))
        self.assertEqual(re.findall(r"^D-(\d+)\s", self.read(made, "divergences.md"), re.M), [])
        self.assertEqual(numbered(self.read(made, "questions.md")), list(range(1, 16)))
        doors = [t for t, _ in sections(self.read(made, "plan.md")) if re.search(r"one-way door|launch gate", t, re.I)]
        self.assertEqual(doors, ["One-way doors of this audit", "Launch gates of this audit"])

    def test_spec_states_the_scope_and_the_egress_regime(self):
        made = self.make()
        meta = json.loads((made / "engagement.json").read_text())
        by_title = dict(sections(self.read(made, "spec.md")))
        scope = by_title["1. What is under audit"]
        for fragment in (f"- Repository: {meta['target']['repo']}",
                         f"- Commit under audit: {meta['target']['commit']}",
                         "- Subdirectory: none", "- Baseline commit: none", "- ERC standards declared: none",
                         "- Fork tests required: yes", "- Fuzz engines: forge, echidna, medusa",
                         f"- Whitepaper: none given; one goes at {aiwrangler.WHITEPAPER}"):
            self.assertIn(fragment, scope)
        self.assertIn("The client has not allowed third-party egress", by_title["2. Third-party egress"])
        self.assertEqual(by_title["3. What the pipeline is"], spec.load_spec()["official_description"])
        spec_text = self.read(made, "spec.md")
        for line in ("- Repo: _", "- Commit under audit: _", "- Baseline commit (for upgrades; else `null`): _"):
            self.assertIn(line, by_title["5. Intake: Target"])
        self.assertNotIn("\n## Target\n", spec_text)  # the intake's own heading ends nothing
        self.allow(made)
        aiwrangler.write(made)
        self.assertIn("The client has allowed third-party egress",
                      dict(sections(self.read(made, "spec.md")))["2. Third-party egress"])

    def test_rules_hold_each_stage_s_criterion(self):
        made = self.make()
        text = self.read(made, "rules.md")
        for stage in spec.stages():
            self.assertIn(f"{stage['order']}. Stage {stage['order']}, {stage['stage']} ({stage['cadence']}): "
                          f"{stage['gate']['criteria']}", text)

    def test_questions_are_the_unanswered_lines_of_the_intake(self):
        made = self.make()
        intake = (made / "intake.md").read_text().splitlines()
        questions = self.read(made, "questions.md")
        blanks = [n for n, line in enumerate(intake, 1) if aiwrangler.BLANK.search(line)]
        self.assertEqual([int(w) for w in re.findall(r"intake\.md line (\d+): ", questions)], blanks)
        self.assertIn("5. intake.md line 9: - Repo: _", questions)
        (made / "intake.md").write_text("# Engagement Intake\n\nClient: named in engagement.json\n"
                                        "- Repo: pinned\n- [x] HACVSP_FORK_RPC\n")
        aiwrangler.write(made)
        answered = self.read(made, "questions.md")
        self.assertIn("None. Every line of intake.md is answered.", answered)
        self.assertEqual(numbered(answered), [])

    def test_an_absent_intake_is_said(self):
        made = self.make()
        (made / "intake.md").unlink()
        texts = aiwrangler.corpus(made)
        spec_text = texts["aiwrangler/spec.md"]
        self.assertIn("## 4. Intake\n\n    (intake.md is absent)", spec_text)
        self.assertNotIn("Intake:", spec_text)
        self.assertIn("None. Every line of intake.md is answered.", texts["aiwrangler/questions.md"])

    def test_divergences_come_from_governance(self):
        made = self.make()
        self.assertEqual(self.read(made, "divergences.md").count("None recorded."), 2)
        (made / "governance").mkdir()
        (made / governance.EXCEPTIONS).write_text("{oops")
        with self.assertRaises(ValueError) as caught:  # not written around
            aiwrangler.write(made)
        self.assertIn(f"{governance.EXCEPTIONS} is not JSON", str(caught.exception))
        (made / governance.EXCEPTIONS).write_text("[]")
        (made / governance.SUPPRESSIONS).write_text(json.dumps([
            {"tool": "slither", "finding_id": "tx-origin", "file": "src/Vault.sol", "line_range": "20-25",
             "commit": "c" * 40, "justification": "bounded by design", "reviewer": "anvil0"}]))
        aiwrangler.write(made)
        text = self.read(made, "divergences.md")
        self.assertIn("D-1 slither, tx-origin, src/Vault.sol 20-25\n  **RULED (anvil0): bounded by design**", text)
        self.assertNotIn("## Suppressions\n\nNone recorded.", text)
        (made / governance.EXCEPTIONS).write_text(json.dumps([
            {"tool": "forge-coverage", "finding_id": "uncovered-branch", "file": "src/Vault.sol",
             "function": "fallback", "kind": "coverage", "commit": "c" * 40,
             "justification": "unreachable guard", "reviewer": "anvil0"}]))
        aiwrangler.write(made)
        text = self.read(made, "divergences.md")
        self.assertEqual(re.findall(r"^D-(\d+)\s", text, re.M), ["1", "2"])
        self.assertIn("D-2 forge-coverage, uncovered-branch, src/Vault.sol fallback\n"
                      "  **RULED (anvil0): unreachable guard**", text)
        (made / governance.SUPPRESSIONS).write_text(json.dumps({"tool": "slither"}))
        with self.assertRaises(ValueError) as caught:
            aiwrangler.write(made)
        self.assertIn(f"{governance.SUPPRESSIONS} is not a list of entries", str(caught.exception))

    def test_plan_names_the_doors_and_where_each_stage_stands(self):
        made = self.make()
        text = self.read(made, "plan.md")
        doors = dict(sections(text))
        self.assertIn("`hacvsp sign signoff` is a wallet signature", doors["One-way doors of this audit"])
        self.assertIn("`hacvsp repin` moves the engagement to another commit", doors["One-way doors of this audit"])
        thirteenth, fourteenth = spec.stage_by_order(13), spec.stage_by_order(14)
        self.assertEqual(doors["Launch gates of this audit"], "\n".join(
            f"- Stage {s['order']}, {s['stage']} ({s['cadence']}): {s['gate']['criteria']}"
            for s in (thirteenth, fourteenth)))
        rows = [line for line in dict(sections(text))["The stages, and where each stands"].splitlines()
                if line.startswith("| ")][1:]
        self.assertEqual(len(rows), 14)
        self.assertTrue(all(line.endswith("| PENDING |") for line in rows), rows)
        eng, run_id = self.build(13, {})  # the harness's engagement: Stage 13 judged and recorded
        ledger_mod.append(eng.dir, ledger_mod.build_record(
            eng.dir, 13, support.evaluate(eng, 13, run_id).to_dict()))
        after = sections(aiwrangler.plan_text(eng.dir, eng_mod.load_meta(eng.dir)))
        table = dict(after)["The stages, and where each stands"]
        recorded = ledger_mod.latest_map(ledger_mod.load(eng.dir))[13]["decision"]
        self.assertTrue([line for line in table.splitlines() if line.startswith("| 13 |")][0].endswith(f"| {recorded} |"))
        self.assertEqual(table.count(f"| {recorded} |"), 1)


class TheCommandLine(MadeCase):
    def run_(self, made: Path, slug: str, command: str) -> tuple:
        """`hacvsp <command> --engagement <slug>` on the made engagement's root: exit code, stdout, stderr."""
        said, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(eng_mod, "ENGAGEMENTS", made.parents[1] / "engagements"), \
                contextlib.redirect_stdout(said), contextlib.redirect_stderr(errors):
            try:
                code = main.main([command, "--engagement", slug])
            except SystemExit as exc:
                code = exc.code
        return code, said.getvalue(), errors.getvalue()

    def test_corpus_writes_again_and_says_so(self):
        made = self.make()
        self.allow(made)
        code, said, errors = self.run_(made, "demo", "corpus")
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("==> wrote aiwrangler.config.json, aiwrangler/spec.md, aiwrangler/rules.md, "
                      "aiwrangler/divergences.md, aiwrangler/questions.md, aiwrangler/plan.md", said)
        self.assertIn("third-party egress: allowed by the client, and the config says so", said)
        self.assertIn("run this before a check, not after it", said)
        self.assertIs(json.loads((made / aiwrangler.CONFIG).read_text())["egress"]["semantic"], True)
        code, _, errors = self.run_(made, "nope", "corpus")
        self.assertEqual((code, errors), (1, "!! engagement 'nope' not found (engagements/nope)\n"))

    def test_acks_names_a_config_that_is_missing_or_disagrees(self):
        made = self.make()
        (made / aiwrangler.CONFIG).unlink()  # an engagement made before it carried one
        (made / ".aiwrangler").mkdir()
        shutil.copy(ROOT / "tests" / "fixtures" / "aiwrangler-0.1.7" / "egress-off.jsonl",
                    made / ".aiwrangler" / "ledger.jsonl")
        code, said, errors = self.run_(made, "demo", "acks")
        self.assertEqual((code, errors), (None, ""))
        self.assertIn("!! the engagement has no aiwrangler.config.json of its own. A check run here loads a "
                      "config from above it and records to that other corpus's ledger, not this one. "
                      "`hacvsp corpus --engagement <slug>` writes one", said)
        aiwrangler.write(made)
        code, said, errors = self.run_(made, "demo", "acks")
        self.assertEqual((code, errors), (None, ""))
        self.assertNotIn("!!", said)  # written from engagement.json: the two agree
        self.allow(made)
        code, said, errors = self.run_(made, "demo", "acks")
        self.assertIn("!! aiwrangler.config.json has egress off and engagement.json says the client allowed "
                      "it. `hacvsp corpus` writes the config from engagement.json", said)

    def test_corpus_stops_at_a_governance_file_it_cannot_read(self):
        made = self.make()
        self.allow(made)  # a change waiting to be written, which must not be
        files = [made / aiwrangler.CONFIG, *sorted((made / "aiwrangler").iterdir())]
        before = {p: p.read_text() for p in files}
        (made / "governance").mkdir()
        (made / governance.EXCEPTIONS).write_text("{oops")
        code, said, errors = self.run_(made, "demo", "corpus")
        self.assertEqual((code, said), (1, ""))
        self.assertTrue(errors.startswith(f"!! {governance.EXCEPTIONS} is not JSON: "), errors)
        self.assertEqual({p: p.read_text() for p in files}, before)  # nothing written, the config too
