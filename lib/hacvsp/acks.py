"""AiWrangler's ledger of one engagement, read, and the export Stage 13's gate judges.

PR 4 (the plan's section 5.11). The owner, 2026-12-16: "pr4 is a go". The record format is
pinned from real records of @kodr/aiwrangler 0.1.7
(tests/fixtures/aiwrangler-0.1.7/), not from an acknowledgement made for the purpose.

The ledger is one JSON record a line, appended by the tool, never rewritten. Where it is:
the engagement's own aiwrangler.config.json says (`ledger.path`), and without a config the
tool's default, `.aiwrangler/ledger.jsonl`. A check run in an engagement that has no config
of its own loads a config from above it and records to that other corpus's ledger.

The real ledger holds four kinds of record: `check`, `ack`, `plan` and `notice`. This
reader keeps what each holds and lets no other kind through. The tool's source shows it can
also write `override` (a check ran with runtime overrides, or they expired) and `loop-reset`
(the circuit breaker's state was reset). Neither has been captured from a real record, so
either one fails closed and names its line.

What a check record holds, read from 0.1.7's source and its records:

  * `action` is `pass`, `fix`, `human` or `degraded`. `fix` means a review or a block
    finding; `human` means one the owner has to see, or that the circuit breaker tripped.
    A `degraded` check can carry findings of any severity: degradation is about what ran,
    not about what was found.
  * With egress off the semantic battery does not run. The check is `degraded` for one
    reason, `EGRESS_OFF`, and `examinedFiles` is null. D66 (the owner, 2026-12-16): that
    is the most an engagement can show without the client's permission, and the verdict
    says so.
  * `diffHash` is the sha256 of the added lines of the uncommitted files. Only a check has
    one, and a check with no uncommitted file has none. The latest check's is the
    reference. The hash does not see a line that was only deleted, so the export also seals
    each listed file by its content, and the gate compares.
  * `files` stops at `FILES_CAP` entries, and an entry's `repo` is `(super)` when the file
    is the engagement's own. An entry of another repository is a shape this reader has not
    captured: its path would not name a file of the engagement.
  * `overridesActive` is true when the check ran with runtime overrides. The real records
    hold it false.

An acknowledgement is its own record: `ts`, `diffHash`, `rules`, `by` (`cli` or `mcp`),
`confirmation` (`tty` or `elicitation`) and sometimes a `note`. By the tool's rule a
`human` finding is acknowledged when the latest acknowledgement on its check's hash names
its rule or `*`. Where it sits in the ledger does not matter, because the tool reads the
latest for the hash at each check it runs, and an earlier acknowledgement on that hash is
superseded. A block finding never is acknowledged. This reader holds a `review` finding to
the same rule, where the tool holds none, which the plan's section 5.11 asks for.

The tool reads its config as JSON with comments and skips a ledger line that does not
parse. This reader takes the config as plain JSON, which is what `hacvsp audit` writes,
and refuses such a line: a ledger that cannot be read whole is not evidence.

Stage 13's rule on the trail is `assess`, below. D66 (the owner, 2026-12-16,
"Deterministic only, and say so"): where the client has not allowed third-party egress,
the latest check must be degraded for egress alone and must have raised no finding of any
severity, and the verdict and the report say the triage was checked by the deterministic
gates only. Where the client has allowed it, the full rule holds: the latest check is not
degraded, examined files, and is `pass` or has every review and human finding acknowledged.
In both: the export equals what the ledger derives, each listed file is as it was, and
nothing is uncommitted that the latest check did not list and the pipeline did not write.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import subprocess
from pathlib import Path

from . import engagement as eng_mod, sig, signing, spec
from .evidence import GIT_OPTIONAL_LOCKS, EvidenceError, is_count

CONFIG = "aiwrangler.config.json"
DEFAULT_LEDGER = ".aiwrangler/ledger.jsonl"
KINDS = ("check", "plan", "ack", "notice")
ACTIONS = ("pass", "fix", "human", "degraded")
SEVERITIES = ("block", "review", "human")
EGRESS_OFF = "semantic battery unavailable (egress-off); deterministic findings only"
BY = ("cli", "mcp")
CHANNELS = ("tty", "elicitation")
SUPER = "(super)"
HASH = re.compile(r"^[0-9a-f]{64}$")
FILES_CAP = 200
# What the pipeline writes into an engagement after and around a check. It may be
# uncommitted at the sign-off without having been through one.
PIPELINE_DIRS = ("artifacts/", "logs/", "work/", "signatures/", ".aiwrangler/")
PIPELINE_FILES = (signing.ACKS, "GATE_LEDGER.json", "review/AUDIT_REPORT.draft.md",
                  "AUDIT_REPORT.md")
DETERMINISTIC, SEMANTIC = "deterministic", "semantic"


def _fail(where: str, what: str) -> None:
    raise EvidenceError(f"{where}: {what}")


def _text(value, where: str, field: str, optional: bool = False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value:
        _fail(where, f"{field} is {value!r}, not text")
    return value


def _count_field(value, where: str, field: str):
    """A number of files as a record's field: a whole number, or None when the tool
    wrote none; anything else fails naming the field."""
    if value is None:
        return None
    if not is_count(value):
        _fail(where, f"{field} is {value!r}, not a count")
    return value


def _flag(value, where: str, field: str) -> bool:
    if not isinstance(value, bool):
        _fail(where, f"{field} is {value!r}, not true or false")
    return value


def _list(value, where: str, field: str, member, optional: bool = False):
    """A list with each member read by `member`, or None when absent and optional."""
    if value is None and optional:
        return None
    if not isinstance(value, list):
        _fail(where, f"{field} is not a list")
    return [member(n, item, f"{where} {field}[{n}]") for n, item in enumerate(value)]


def _entry(n: int, item, where: str) -> str:
    return _text(item, where, "entry")


def _path(value, where: str) -> str:
    """A path as the tool writes it: relative, and inside the engagement."""
    if (not isinstance(value, str) or not value or not value.strip()
            or Path(value).is_absolute() or ".." in Path(value).parts):
        _fail(where, f"path is {value!r}")
    return value


def _file(n: int, member, where: str) -> str:
    if not isinstance(member, dict):
        _fail(where, "is not an object")
    if member.get("repo") != SUPER:
        _fail(where, f"is in repository {member.get('repo')!r}, a shape this reader has not captured")
    return _path(member.get("path"), where)


def _finding(n: int, member, where: str) -> dict:
    if not isinstance(member, dict):
        _fail(where, "is not an object")
    severity = member.get("severity")
    if severity not in SEVERITIES:
        _fail(where, f"severity is {severity!r}")
    # The tool's own `acknowledged` flag is left out: this reader computes it, in judge().
    return {"rule": _text(member.get("rule"), where, "rule"),
            "severity": severity,
            "subject": _text(member.get("subject"), where, "subject")}


def _check(record: dict, where: str) -> dict:
    action = record.get("action")
    if action not in ACTIONS:
        _fail(where, f"action is {action!r}, a shape this reader has not captured")
    diff = record.get("diffHash")
    if diff is not None and not (isinstance(diff, str) and HASH.match(diff)):
        _fail(where, f"diffHash is {diff!r}")
    return {"kind": "check", "ts": record["ts"], "action": action, "diff_hash": diff,
            "files": _list(record.get("files"), where, "files", _file),
            "examined": _count_field(record.get("examinedFiles"), where, "examinedFiles"),
            "findings": _list(record.get("findings"), where, "findings", _finding),
            "reasons": _list(record.get("reasons"), where, "reasons", _entry),
            "overrides_active": _flag(record.get("overridesActive"), where, "overridesActive")}


def _ack(record: dict, where: str) -> dict:
    diff = record.get("diffHash")
    if not (isinstance(diff, str) and HASH.match(diff)):
        _fail(where, f"diffHash is {diff!r}")
    by, channel = record.get("by"), record.get("confirmation")
    if by not in BY or channel not in CHANNELS:
        _fail(where, f"acknowledged by {by!r} through {channel!r}, a channel this reader has not captured")
    rules = _list(record.get("rules"), where, "rules", _entry)
    if not rules:
        _fail(where, "names no rule")
    return {"kind": "ack", "ts": record["ts"], "diff_hash": diff, "rules": rules,
            "by": by, "channel": channel, "note": _text(record.get("note"), where, "note", optional=True)}


def _notice(record: dict, where: str) -> dict:
    return {"kind": "notice", "ts": record["ts"], "message": _text(record.get("message"), where, "message")}


def _record(line: str, where: str) -> dict:
    try:
        record = json.loads(line)
    except ValueError as exc:
        _fail(where, f"is not JSON ({exc})")
    if not isinstance(record, dict):
        _fail(where, "is not an object")
    kind = record.get("kind")
    if kind not in KINDS:
        _fail(where, f"kind is {kind!r}, a shape this reader has not captured")
    record["ts"] = _text(record.get("ts"), where, "ts")
    if kind == "check":
        return _check(record, where)
    if kind == "ack":
        return _ack(record, where)
    if kind == "notice":
        return _notice(record, where)
    return {"kind": kind, "ts": record["ts"]}


def _config(eng_dir: Path) -> dict | None:
    """The engagement's own AiWrangler config, or None when it has none."""
    path = Path(eng_dir) / CONFIG
    if not path.is_file():
        return None
    try:
        config = json.loads(path.read_text())
    except ValueError as exc:
        raise EvidenceError(f"{CONFIG} is not JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise EvidenceError(f"{CONFIG} is not an object")
    return config


def ledger_path(eng_dir: Path) -> Path:
    """Where the engagement's ledger is. With a config of its own the tool writes where its
    `ledger.path` says, taken from the engagement, and it must stay inside it. Without one
    the tool's default."""
    eng_dir = Path(eng_dir)
    config = _config(eng_dir)
    said = DEFAULT_LEDGER
    if config is not None and config.get("ledger") is not None:
        if not isinstance(config["ledger"], dict):
            raise EvidenceError(f"{CONFIG} ledger is {config['ledger']!r}, not an object")
        said = _path(config["ledger"].get("path", DEFAULT_LEDGER), f"{CONFIG} ledger.path")
    if said.startswith("~") or not (eng_dir / said).resolve().is_relative_to(eng_dir.resolve()):
        raise EvidenceError(f"{CONFIG} ledger.path is {said!r}, which leaves the engagement")
    return eng_dir / said


def read_ledger(eng_dir: Path) -> list[dict]:
    """Every record of the engagement's ledger, in order, each read by its kind. No ledger
    is an empty list, which the gate names. A line that does not parse, or a record in a
    shape this reader has not captured, is an error naming the line."""
    path = ledger_path(eng_dir)
    if not path.is_file():
        return []
    where = path.relative_to(Path(eng_dir)).as_posix()
    return [_record(line, f"{where} line {n}")
            for n, line in enumerate(path.read_text().splitlines(), 1) if line.strip()]


CHECK_KEYS = ("ts", "action", "diff_hash", "files", "examined", "overrides_active")
REFERENCE_KEYS = CHECK_KEYS + ("reasons",)
ACK_KEYS = ("ts", "rules", "note", "channel", "by", "diff_hash")


def checks(records: list) -> list[dict]:
    """The checks in order, as the export lists them."""
    return [{key: record[key] for key in CHECK_KEYS} for record in records if record["kind"] == "check"]


def acknowledgements(records: list) -> list[dict]:
    """The acknowledgements in order: time, rules, note, channel, who by, diff hash."""
    return [{key: record[key] for key in ACK_KEYS} for record in records if record["kind"] == "ack"]


def notices(records: list) -> list[dict]:
    """The notices in order. A real one says the loop state was reset."""
    return [{"ts": record["ts"], "message": record["message"]} for record in records if record["kind"] == "notice"]


def _acknowledged(finding: dict, check: dict, records: list) -> bool:
    """The tool's rule: the latest acknowledgement on the check's hash names the finding's
    rule or `*`. A block finding is never acknowledged. This reader holds a review finding
    to the same rule, where the tool holds none."""
    if finding["severity"] == "block" or check["diff_hash"] is None:
        return False
    latest = next((record for record in reversed(records)
                   if record["kind"] == "ack" and record["diff_hash"] == check["diff_hash"]), None)
    return latest is not None and (finding["rule"] in latest["rules"] or "*" in latest["rules"])


def judge(records: list) -> dict:
    """The latest check, each of its findings marked acknowledged or open, and the open
    counts by severity. With no check, the reference is None."""
    latest = max((n for n, record in enumerate(records) if record["kind"] == "check"), default=None)
    if latest is None:
        return {"reference": None, "open": {severity: 0 for severity in SEVERITIES}}
    check = records[latest]
    findings = [{**finding, "acknowledged": _acknowledged(finding, check, records)}
                for finding in check["findings"]]
    open_ = {severity: sum(1 for finding in findings
                           if finding["severity"] == severity and not finding["acknowledged"])
             for severity in SEVERITIES}
    return {"reference": {**{key: check[key] for key in REFERENCE_KEYS}, "findings": findings},
            "open": open_}


def _decision(meta: dict, section: str, key: str, default: bool) -> bool:
    """A true-or-false decision engagement.json records, `default` when it says nothing."""
    said = meta.get(section)
    if said is None:
        said = {}
    if not isinstance(said, dict):
        raise EvidenceError(f"engagement.json {section} is {said!r}, not an object")
    value = said.get(key, default)
    if not isinstance(value, bool):
        raise EvidenceError(f"engagement.json {section}.{key} is {value!r}, not true or false")
    return value


def permission(eng_dir: Path) -> bool:
    """Whether the client allowed third-party egress, which engagement.json records
    (client.allows_third_party_egress). False when nothing is said."""
    return _decision(eng_mod.load_meta(eng_dir), "client", "allows_third_party_egress", False)


def egress(eng_dir: Path) -> dict:
    """The client's permission, and what the engagement's own AiWrangler config sends:
    None when there is no config."""
    allowed = permission(eng_dir)
    config = _config(eng_dir)
    if config is None:
        return {"allowed_by_client": allowed, "config": None}
    section = config.get("egress")
    said = section.get("semantic") if isinstance(section, dict) else None
    if not isinstance(said, bool):
        raise EvidenceError(f"{CONFIG} does not say egress.semantic as true or false")
    return {"allowed_by_client": allowed, "config": said}


def agent_triage(eng_dir: Path) -> bool:
    """Whether the engagement wants the agent's triage checked at all. The default is true;
    false is a decision engagement.json records (applicability.agent_triage)."""
    return _decision(eng_mod.load_meta(eng_dir), "applicability", "agent_triage", True)


def seal(eng_dir: Path, reference: dict | None) -> dict:
    """Each file the reference check listed that is the engagement's work, by the sha256 of
    its content as it stands; None for one that is gone. The gate compares, so a change
    after the export is caught. What the pipeline writes is left out: the export cannot
    seal itself, and a run rewrites the ledger and the signatures. Those are bound by the
    signature or by the run's own sealing. (The first real run refused every export on
    its own file, which was listed because it was uncommitted when the check ran.)"""
    sealed = {}
    for relative in (reference or {}).get("files") or []:
        if pipeline_written(relative):
            continue
        path = Path(eng_dir) / relative
        sealed[relative] = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    return sealed


def export(eng_dir: Path, now: str | None = None) -> dict:
    """What review/aiwrangler-acks.json holds, derived from the ledger and nothing else
    but the time. The gate derives it again and compares."""
    eng_dir = Path(eng_dir)
    records = read_ledger(eng_dir)
    judged = judge(records)
    return {
        "spec_version": spec.load_spec()["version"],
        "engagement": eng_mod.load_meta(eng_dir).get("name") or eng_dir.name,
        "exported": now or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "ledger": ledger_path(eng_dir).relative_to(eng_dir).as_posix(),
        "agent_triage": agent_triage(eng_dir),
        "egress": egress(eng_dir),
        "reference": judged["reference"],
        "checks": checks(records),
        "acks": acknowledgements(records),
        "notices": notices(records),
        "open": judged["open"],
        "seal": seal(eng_dir, judged["reference"]),
    }


def render(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def write(eng_dir: Path, now: str | None = None) -> tuple[Path, dict]:
    """`hacvsp acks`: the export, written where the Stage 13 signature binds its digest.
    The path written, and the export."""
    doc = export(eng_dir, now)
    path = Path(eng_dir) / signing.ACKS
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(doc))
    return path, doc


def pipeline_written(path: str) -> bool:
    return path in PIPELINE_FILES or path.startswith(PIPELINE_DIRS)


def uncommitted(eng_dir: Path) -> list[str]:
    """Every path git lists as uncommitted in the engagement's own repository. The
    engagement must be the top level of a repository of its own: inside another one
    (`engagements/` is ignored there) it would read clean and verify nothing."""
    eng_dir = Path(eng_dir)

    def git(*args: str) -> str:
        res = subprocess.run(["git", "-C", str(eng_dir), *args],
                             capture_output=True, text=True, env=GIT_OPTIONAL_LOCKS)
        if res.returncode != 0:
            if args[0] == "rev-parse":
                raise EvidenceError(f"{eng_dir} is not a git repository of its own")
            raise EvidenceError(f"git {' '.join(args)} failed in the engagement: {res.stderr.strip()[:200]}")
        return res.stdout

    top = git("rev-parse", "--show-toplevel").strip()
    if not top or Path(top).resolve() != eng_dir.resolve():
        raise EvidenceError(f"{eng_dir} is not a git repository of its own"
                            + (f": its top level is {top}" if top else ""))
    return [entry[3:] for entry in
            git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames").split("\0")
            if entry]


def assess(eng_dir: Path) -> dict:
    """Stage 13's rule on the engagement's AiWrangler trail. Never raises: each refusal is
    a check that names its reason. `checks` go to the gate as they are, `digest` is what
    the sign-off binds, and `note` is what the verdict's details and the report say."""
    eng_dir = Path(eng_dir)
    path = eng_dir / signing.ACKS
    present = path.is_file()
    digest = (sig.digest_file(path) if present else None) or sig.digest(b"")
    checks: list[dict] = []

    def add(id: str, ok, detail: str = "") -> bool:
        ok = bool(ok)
        checks.append({"id": id, "ok": ok, "detail": "" if ok else detail})
        return ok

    def done(regime, reference, decision) -> dict:
        """The result, with the one sentence the verdict and the report say."""
        failing = [check["detail"] for check in checks if not check["ok"]]
        if failing:
            statement = f"The agent's triage did not pass Stage 13's check: {failing[0]}"
        elif regime == "waived":
            statement = ("The agent's triage was not checked: engagement.json records applicability.agent_triage "
                         "false. No AiWrangler check was judged for this sign-off.")
        elif regime == DETERMINISTIC:
            statement = (f"The agent's triage was checked by AiWrangler's deterministic gates only: the client "
                         f"did not allow third-party egress, so its semantic battery did not run. The latest "
                         f"check ({reference['ts']}) listed {len(reference['files'])} file(s) and raised no finding.")
        else:
            found = len(reference["findings"])
            how = "raised no finding" if not found else \
                f"carries {found} finding(s), each acknowledged, and none open"
            statement = (f"The agent's triage was checked by AiWrangler's deterministic gates and semantic "
                         f"battery: the client allowed third-party egress. The latest check ({reference['ts']}) "
                         f"examined {reference['examined']} file(s) and {how}.")
        return {"checks": checks, "digest": digest,
                "note": {"present": present, "digest": digest, "agent_triage": decision,
                         "regime": regime, "statement": statement}}

    try:
        decision = agent_triage(eng_dir)
    except (OSError, ValueError, EvidenceError) as exc:
        add("aiwrangler.decision", False, f"engagement.json cannot say whether the triage is to be checked: {exc}")
        return done(None, None, None)
    if not path.is_file():
        add("aiwrangler.acks", False,
            f"{signing.ACKS} is absent. `hacvsp acks --engagement <slug>` writes it from the engagement's ledger")
        return done(None, None, decision)
    try:
        doc = json.loads(path.read_text())
    except ValueError as exc:
        add("aiwrangler.acks.shape", False, f"{signing.ACKS} is not JSON ({exc})")
        return done(None, None, decision)
    if not isinstance(doc, dict):
        add("aiwrangler.acks.shape", False, f"{signing.ACKS} is not an object")
        return done(None, None, decision)
    exported = doc.get("exported")
    try:
        expected = export(eng_dir, now=exported if isinstance(exported, str) and exported else None)
    except (OSError, ValueError, EvidenceError) as exc:
        add("aiwrangler.ledger", False, f"the engagement's ledger or config cannot be read: {exc}")
        return done(None, None, decision)
    seal = doc.get("seal")
    if isinstance(seal, dict) and seal != expected["seal"]:
        moved = sorted({name for name, digest in expected["seal"].items() if seal.get(name) != digest}
                       | {name for name in seal if name not in expected["seal"]})
        add("aiwrangler.seal", False,
            "since the export, the latest check's listed file(s) changed or went: " + ", ".join(moved))
    if {k: v for k, v in doc.items() if k != "seal"} != {k: v for k, v in expected.items() if k != "seal"}:
        theirs = {k: v for k, v in doc.items() if k != "seal"}
        ours = {k: v for k, v in expected.items() if k != "seal"}
        add("aiwrangler.acks.derivation", False,
            f"{signing.ACKS} differs from what the engagement's ledger derives, in: "
            + ", ".join(sorted(k for k in theirs.keys() | ours.keys() if theirs.get(k) != ours.get(k)))
            + ". `hacvsp acks` writes it again")
    if not all(check["ok"] for check in checks):
        return done(None, None, decision)
    if decision is False:
        return done("waived", None, decision)
    allowed, config = expected["egress"]["allowed_by_client"], expected["egress"]["config"]
    if config is None:
        add("aiwrangler.config", False,
            f"the engagement has no {CONFIG} of its own. A check run here loads a config from above it, with "
            "another corpus and egress on. `hacvsp corpus --engagement <slug>` writes one")
    elif config != allowed:
        add("aiwrangler.config", False,
            f"the engagement's {CONFIG} has egress {'on' if config else 'off'} and engagement.json says the "
            f"client {'allowed' if allowed else 'did not allow'} it. `hacvsp corpus` writes it from engagement.json")
    reference = expected["reference"]
    if reference is None:
        add("aiwrangler.reference", False,
            "the engagement's ledger holds no check. Run wrangler_check on the engagement's work, then "
            "`hacvsp acks`")
        return done(None, None, decision)
    regime = SEMANTIC if allowed else DETERMINISTIC
    files, findings = reference["files"], reference["findings"]
    listed = " ".join(f"{f['rule']} ({f['severity']}, {'acknowledged' if f['acknowledged'] else 'open'})"
                      for f in findings)
    if not files:
        add("aiwrangler.reference.files", False,
            "the latest check lists no file: a check on a clean tree verifies nothing. Leave the work "
            "uncommitted, check it, then `hacvsp acks`")
    elif len(files) >= FILES_CAP:
        add("aiwrangler.reference.files", False,
            f"the latest check lists {FILES_CAP} files, where the tool stops its list, so it may be cut short. "
            "Commit some of the work and check the rest")
    if reference["overrides_active"]:
        add("aiwrangler.reference.overrides", False,
            "the latest check ran with runtime overrides active (overridesActive). Clear them and check again")
    if regime == DETERMINISTIC:
        if reference["action"] != "degraded" or reference["reasons"] != [EGRESS_OFF]:
            add("aiwrangler.reference.degraded", False,
                f"the latest check is {reference['action']}, reasons: "
                f"{'; '.join(reference['reasons']) or 'none'}. With egress off it must be degraded for one "
                f"reason only: {EGRESS_OFF}")
        if reference["examined"]:
            add("aiwrangler.reference.examined", False,
                f"the latest check examined {reference['examined']} file(s) with egress off, where the semantic "
                "battery does not run")
        if findings:
            add("aiwrangler.findings", False,
                f"the latest check raised {len(findings)} finding(s), and with egress off none of any severity "
                f"is accepted: {listed}. Fix them and check again")
    else:
        if reference["action"] == "degraded":
            add("aiwrangler.reference.degraded", False,
                "the latest check is degraded: " + ("; ".join(reference["reasons"]) or "no reason recorded"))
        if not reference["examined"]:
            add("aiwrangler.reference.examined", False,
                f"the latest check examined {reference['examined']} file(s): a vacuous check verifies nothing")
        open_ = expected["open"]
        if open_["block"]:
            add("aiwrangler.findings", False,
                f"{open_['block']} block finding(s) on the latest check: {listed}. A block finding is never "
                "acknowledged: fix it and check again")
        if open_["review"] or open_["human"]:
            add("aiwrangler.open", False,
                f"open on the latest check after the acknowledgements: review {open_['review']}, "
                f"human {open_['human']}: {listed}. Acknowledge a human finding from your terminal, fix a review "
                "finding, then check again and `hacvsp acks`")
    try:
        paths = uncommitted(eng_dir)
    except EvidenceError as exc:
        add("aiwrangler.repository", False, str(exc))
    else:
        stray = [p for p in paths if p not in files and not pipeline_written(p)]
        if stray:
            add("aiwrangler.uncommitted", False,
                f"{len(stray)} uncommitted file(s) that the latest check did not list and the pipeline did not "
                f"write: {', '.join(stray[:8])}{', ...' if len(stray) > 8 else ''}. Commit them, or check again "
                "and `hacvsp acks`")
    return done(regime, reference, decision)
