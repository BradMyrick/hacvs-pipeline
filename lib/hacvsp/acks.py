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
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from pathlib import Path

from . import engagement as eng_mod, signing, spec
from .evidence import EvidenceError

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


def _fail(where: str, what: str) -> None:
    raise EvidenceError(f"{where}: {what}")


def _text(value, where: str, field: str, optional: bool = False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value:
        _fail(where, f"{field} is {value!r}, not text")
    return value


def _count(value, where: str, field: str):
    """A number of files: a whole number, or None when the tool wrote none."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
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
            "examined": _count(record.get("examinedFiles"), where, "examinedFiles"),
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
    """Each file the reference check listed, by the sha256 of its content as it stands;
    None for one that is gone. The gate compares, so a change after the export is caught."""
    sealed = {}
    for relative in (reference or {}).get("files") or []:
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
