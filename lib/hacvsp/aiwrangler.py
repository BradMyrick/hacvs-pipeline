"""The engagement's own AiWrangler config and corpus, written from its files.

PR 4 (the plan's section 5.11): the engagement is a git repository with its own corpus.

AiWrangler loads the nearest aiwrangler.config.json at or above the directory it is given.
Without one of the engagement's own, a check run in an engagement loads a config from above
it: this repository's, or the user's, each another corpus with egress on (confirmed
2026-12-16). So every engagement carries its own from the day `hacvsp audit` makes it, and
`hacvsp corpus` writes it again. It says what the tool's defaults get wrong for an
engagement: where its corpus is, where a client's whitepaper goes, and egress, which the
tool defaults to on and an engagement takes from the client's permission in engagement.json
(client.allows_third_party_egress). The model and the policy are the tool's own defaults.

The corpus is five files under aiwrangler/, each written from what the engagement already
holds, so it states nothing that is not the engagement's own or the pipeline's public spec.
Each is in the shape the tool's parser reads (0.1.7, groundtruth/parsers.ts). A first draft
in other shapes was read as "spec=0 rule=0 divergence=0 question=0 ... (no ground truth
configured)"; in these the same engagement reads "spec=12 rule=14 divergence=0 question=15
door=2" (both captured 2026-12-16):

  spec.md         the scope: a section a heading `## N. Title` (parseSpec). What is under
                  audit, the egress regime, what the pipeline is (SPEC.json), then a section
                  an intake heading with its lines, indented so the intake's own headings
                  end nothing
  rules.md        what this audit is held to: each stage's gate criterion (SPEC.json), a
                  line `N. ...` a rule (parseRules)
  divergences.md  the rulings: each suppression and each exception in governance/ a line
                  `D-N ...` marked `**RULED` (parseDivergences)
  questions.md    the open questions: each line of intake.md still holding a blank, a line
                  `N. ...` (parseQuestions)
  plan.md         the one-way doors and the launch gates, a section each by heading
                  (parsePlan); and, for the reader, the stages and where each stands

"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import acks, engagement as eng_mod, governance, ledger as ledger_mod, spec

CONFIG = acks.CONFIG
CORPUS = "aiwrangler"
WHITEPAPER = f"{CORPUS}/whitepaper.pdf"
WRITTEN_BY = "Written by `hacvsp corpus` from {sources}. {then}"
BLANK = re.compile(r"(?:^|\s)_(?!\w)|- \[ \]")  # an intake line nobody has answered


def config(eng_dir: Path) -> dict:
    """What the engagement's aiwrangler.config.json holds."""
    return {
        "corpus": {"spec": f"{CORPUS}/spec.md", "rules": f"{CORPUS}/rules.md",
                   "divergences": f"{CORPUS}/divergences.md", "questions": f"{CORPUS}/questions.md",
                   "plan": f"{CORPUS}/plan.md", "docs": [], "whitepaper": WHITEPAPER},
        "egress": {"semantic": acks.permission(eng_dir), "warnOncePerSession": True},
        "cache": {"dir": ".aiwrangler"},
        "ledger": {"path": acks.DEFAULT_LEDGER},
        "repos": {"super": ".", "members": [], "reviewed": []},
    }


def _section(meta: dict, key: str) -> dict:
    value = meta.get(key)
    return value if isinstance(value, dict) else {}


def _listed(values, none: str = "none") -> str:
    if isinstance(values, (list, tuple)):
        return ", ".join(str(value) for value in values) or none
    return none if values in (None, "") else str(values)


def _intake(eng_dir: Path) -> str:
    path = Path(eng_dir) / "intake.md"
    return path.read_text() if path.is_file() else ""


def _intake_parts(eng_dir: Path) -> list[tuple[str, list[str]]]:
    """The intake by its headings: (heading, the lines under it). What stands before the
    first heading is the first part, under the intake's own title."""
    parts: list[tuple[str, list[str]]] = []
    title = "intake.md"
    for line in _intake(eng_dir).splitlines():
        heading = re.match(r"#{1,6}\s+(.*)$", line)
        if heading:
            if line.startswith("# ") and not parts and not any(p[1] for p in parts):
                title = heading.group(1).strip()
                parts.append((title, []))
                continue
            parts.append((heading.group(1).strip(), []))
            continue
        if not parts:
            parts.append((title, []))
        parts[-1][1].append(line)
    return parts


def spec_text(eng_dir: Path, meta: dict) -> str:
    target, client, app = _section(meta, "target"), _section(meta, "client"), _section(meta, "applicability")
    yes_no = {True: "yes", False: "no"}
    scope = [
        ("Repository", _listed(target.get("repo"))),
        ("Commit under audit", _listed(target.get("commit"))),
        ("Subdirectory", target.get("subdir") or "none"),
        ("Baseline commit", meta.get("baseline_commit") or "none"),
        ("Pipeline spec version", _listed(meta.get("spec_version"))),
        ("ERC standards declared", _listed(app.get("erc_standards"))),
        ("Proxy architectures declared", _listed(app.get("proxy_architectures"))),
        ("Core contracts declared", _listed(app.get("core_contracts"))),
        ("Fork tests required", yes_no.get(app.get("fork_tests_required"), "unsaid")),
        ("Differential tests required", yes_no.get(app.get("differential_tests_required"), "unsaid")),
        ("Fuzz engines", _listed(app.get("fuzz_engines"))),
        ("Whitepaper", client.get("whitepaper") or f"none given; one goes at {WHITEPAPER}"),
    ]
    if acks.permission(eng_dir):
        egress = ("The client has allowed third-party egress (engagement.json, client.allows_third_party_egress). "
                  "With it on, a check sends the text of the uncommitted files, the task and this corpus to the "
                  "model's API.")
    else:
        egress = ("The client has not allowed third-party egress (engagement.json, "
                  "client.allows_third_party_egress). With it off, AiWrangler's semantic battery does not run: "
                  "a check is degraded for that one reason, reports deterministic findings only, and the "
                  "sign-off says so.")
    out = [f"# {meta.get('name') or Path(eng_dir).name}: the scope of this audit", "",
           WRITTEN_BY.format(sources="engagement.json and intake.md",
                             then="Change those, then run the command again."),
           "", "## 1. What is under audit",
           *[f"- {name}: {value}" for name, value in scope],
           "", "## 2. Third-party egress", egress, "",
           "## 3. What the pipeline is", spec.load_spec()["official_description"], ""]
    parts = _intake_parts(eng_dir)
    for n, (heading, lines) in enumerate(parts, 4):
        out += [f"## {n}. Intake: {heading}", ""]
        # Indented, so that a heading inside the intake does not end this section.
        out += ["    " + line if line.strip() else "" for line in lines]
        out.append("")
    if not _intake(eng_dir):
        out += ["## 4. Intake", "", "    (intake.md is absent)", ""]
    return "\n".join(out)


def rules_text(eng_dir: Path, meta: dict) -> str:
    out = ["# What this audit is held to", "",
           WRITTEN_BY.format(sources="SPEC.json", then="A criterion changes when SPEC.json does."),
           "", "The tool reads a line that begins with its number as one rule.", ""]
    for stage in spec.stages():
        out.append(f"{stage['order']}. Stage {stage['order']}, {stage['stage']} ({stage['cadence']}): "
                   f"{stage['gate']['criteria']}")
    out.append("")
    return "\n".join(out)


def _entries(eng_dir: Path, rel: str) -> list[dict]:
    """The entries of a governance file, each an object; none when the file is not there.
    A file that is there and cannot be read is an error: the corpus is a check's ground
    truth, and it is not written around a file the gates would refuse."""
    path = Path(eng_dir) / rel
    if not path.is_file():
        return []
    try:
        entries = json.loads(path.read_text())
    except ValueError as exc:
        raise ValueError(f"{rel} is not JSON: {exc}") from exc
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError(f"{rel} is not a list of entries")
    return entries


def divergences_text(eng_dir: Path, meta: dict) -> str:
    """Each suppression and each exception is one ruling, as the tool reads them: `D-n`, and
    `**RULED` in its body."""
    out = ["# The rulings of this audit", "",
           WRITTEN_BY.format(sources="governance/", then="An entry changes here when its file does."), ""]
    n = 0
    for title, rel in (("Suppressions", governance.SUPPRESSIONS), ("Exceptions", governance.EXCEPTIONS)):
        out += [f"## {title}", ""]
        entries = _entries(eng_dir, rel)
        if not entries:
            out += ["None recorded.", ""]
        for entry in entries:
            n += 1
            where = "".join(f" {entry.get(key)}" for key in ("line_range", "function", "package") if entry.get(key))
            out += [f"D-{n} {entry.get('tool')}, {entry.get('finding_id')}, {entry.get('file')}{where}",
                    f"  **RULED ({entry.get('reviewer')}): {entry.get('justification')}**", ""]
    return "\n".join(out)


def questions_text(eng_dir: Path, meta: dict) -> str:
    """Each line of the intake still holding a blank is one open question, as the tool reads
    them: a line that begins with its number."""
    out = ["# Open questions of this audit", "",
           WRITTEN_BY.format(sources="intake.md",
                             then="Each is a line still holding a blank. Answer it there, then run the "
                                  "command again."), ""]
    open_ = [(n, line.strip()) for n, line in enumerate(_intake(eng_dir).splitlines(), 1) if BLANK.search(line)]
    out += [f"{n}. intake.md line {where}: {text}" for n, (where, text) in enumerate(open_, 1)] \
        or ["None. Every line of intake.md is answered."]
    out.append("")
    return "\n".join(out)


def plan_text(eng_dir: Path, meta: dict) -> str:
    """The tool reads a section whose heading names a one-way door or a launch gate, and
    nothing else of this file. The table is for the reader."""
    verdicts = ledger_mod.latest_map(ledger_mod.load(eng_dir))
    thirteenth, fourteenth = spec.stage_by_order(13), spec.stage_by_order(14)
    out = ["# The plan of this audit", "",
           WRITTEN_BY.format(sources="SPEC.json and GATE_LEDGER.json",
                             then="The verdicts move when a stage runs."), "",
           "## One-way doors of this audit", "",
           "Once done, none of these is undone by editing a file.", "",
           "- The ratification. `hacvsp sign ratifications` covers every suppression and every "
           "exception for the pinned commit. An entry added or changed afterwards voids it.",
           "- The sign-off. `hacvsp sign signoff` is a wallet signature over the digests of the three "
           "review documents, both governance roots, the access matrix, the AiWrangler export and the "
           "toolchain. A file changed afterwards no longer matches what was signed.",
           f"- The bundle. Stage {fourteenth['order']}, {fourteenth['stage']}: {fourteenth['objective']} "
           f"{fourteenth['gate']['criteria']}",
           "- A re-pin. `hacvsp repin` moves the engagement to another commit and supersedes every "
           "prior verdict.",
           "", "## Launch gates of this audit", ""]
    for stage in (thirteenth, fourteenth):
        out.append(f"- Stage {stage['order']}, {stage['stage']} ({stage['cadence']}): {stage['gate']['criteria']}")
    out += ["", "## The stages, and where each stands", "",
            "| Stage | Cadence | Objective | Latest verdict |", "|---|---|---|---|"]
    for stage in spec.stages():
        latest = verdicts.get(stage["order"])
        decision = latest.get("decision", "PENDING") if latest else "PENDING"
        out.append(f"| {stage['order']} | {stage['cadence']} | {stage['objective'].replace('|', '/')} | "
                   f"{decision} |")
    out.append("")
    return "\n".join(out)


def corpus(eng_dir: Path) -> dict[str, str]:
    """The five corpus files, by path under the engagement."""
    eng_dir = Path(eng_dir)
    meta = eng_mod.load_meta(eng_dir)
    return {f"{CORPUS}/spec.md": spec_text(eng_dir, meta),
            f"{CORPUS}/rules.md": rules_text(eng_dir, meta),
            f"{CORPUS}/divergences.md": divergences_text(eng_dir, meta),
            f"{CORPUS}/questions.md": questions_text(eng_dir, meta),
            f"{CORPUS}/plan.md": plan_text(eng_dir, meta)}


def write(eng_dir: Path) -> list[Path]:
    """The config and the corpus, written from the engagement's files. What was written.
    All of it is generated before any of it is written, so an engagement.json or a
    governance file that cannot be read leaves every file as it was."""
    eng_dir = Path(eng_dir)
    config_text = json.dumps(config(eng_dir), indent=2, sort_keys=True) + "\n"
    texts = corpus(eng_dir)
    path = eng_dir / CONFIG
    path.write_text(config_text)
    written = [path]
    for rel, text in texts.items():
        path = eng_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        written.append(path)
    return written
