"""Wallet signatures: EIP-712 typed data signed and verified through `cast` 1.9.0, and
the reviewers who may sign.

The pipeline has no cryptographic code of its own. `cast` signs, on the reviewer's device
or with the reviewer's keystore, and `cast` verifies. This module builds the typed data
the same way for both, and accepts a verification only in the words `cast` prints for one.

The domain and the four types are the owner's decision (plan D9). A change to either
invalidates every signature ever made, so from the first real signature on it is a
one-way door. Until then the domain is provisional (plan D52). tests/test_sig.py pins
their shape.

What the captures of 2026-12-11 settled about cast 1.9.0 (tests/fixtures/cast-1.9.0):

  * `cast wallet verify --data --from-file <payload> --address <addr> <sig>` prints
    `Validation succeeded. Address <addr> signed this message.` and exits 0, with the
    address in checksummed capitals whatever case it was given in.
  * A wrong address, a changed message, another domain, another chain id and the other
    recovery id each exit 1 with `Validation failed. Address ... did not sign this
    message.` A payload with no primaryType, a bytes32 that is not 32 bytes, a file that
    is not JSON and a missing file exit 1 with the reason. A signature that is not 65
    bytes of hex exits 2 before anything is read.
  * A message field the type does not declare changes nothing: a signature made without
    it still verifies. So a payload file stored beside a signature proves nothing about
    what was signed. `signed` rebuilds the typed data from the engagement's own digests
    and requires the stored payload to equal it, field for field.

A signature is stored as `signatures/<name>.eip712.json` (the typed data the signer
signed) and `signatures/<name>.sig` (65 bytes of hex). A gate reads both through
`signed`, which adds its checks to the collector and never raises.

`issuedAt` is set by the signer's clock. The gate cannot know it, so it takes it from the
stored payload, as a count of seconds, and holds every other field to what it rebuilt.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import spec
from .evidence import EvidenceError

REPO_ROOT = spec.REPO_ROOT
REVIEWERS = REPO_ROOT / "review" / "REVIEWERS.json"
SIGNATURES = "signatures"
TYPED, SIGNED = "{}.eip712.json", "{}.sig"
ROLE = "auditor"
ROLES = (ROLE,)

# The EIP-712 domain (plan D9). Provisional until a real client report is signed (D52).
DOMAIN = {"name": "Kodr.pro HACVSP", "version": "1", "chainId": 1}

RATIFICATION = "HacvspRatification"
SIGNOFF = "HacvspStageSignoff"
BUNDLE = "HacvspBundleAttestation"
REPORT = "HacvspReportSignoff"

# The four types (plan D9, section 5.5). Every one binds the engagement, the repository
# and the full commit. Each bytes32 is a SHA-256 digest, or the commit left-padded to
# 32 bytes. The order of the fields is part of what is signed.
TYPES = {
    RATIFICATION: [
        {"name": "engagement", "type": "string"},
        {"name": "repo", "type": "string"},
        {"name": "commit", "type": "bytes32"},
        {"name": "suppressionRoot", "type": "bytes32"},
        {"name": "exceptionsRoot", "type": "bytes32"},
        {"name": "issuedAt", "type": "uint64"},
    ],
    SIGNOFF: [
        {"name": "engagement", "type": "string"},
        {"name": "repo", "type": "string"},
        {"name": "commit", "type": "bytes32"},
        {"name": "threatModel", "type": "bytes32"},
        {"name": "specAudit", "type": "bytes32"},
        {"name": "signoffDoc", "type": "bytes32"},
        {"name": "suppressionRoot", "type": "bytes32"},
        {"name": "exceptionsRoot", "type": "bytes32"},
        {"name": "accessMatrix", "type": "bytes32"},
        {"name": "aiwranglerAcks", "type": "bytes32"},
        {"name": "toolchain", "type": "bytes32"},
        {"name": "issuedAt", "type": "uint64"},
    ],
    BUNDLE: [
        {"name": "engagement", "type": "string"},
        {"name": "repo", "type": "string"},
        {"name": "commit", "type": "bytes32"},
        {"name": "bundleDigest", "type": "bytes32"},
        {"name": "toolchain", "type": "bytes32"},
        {"name": "specVersion", "type": "string"},
        {"name": "issuedAt", "type": "uint64"},
    ],
    REPORT: [
        {"name": "engagement", "type": "string"},
        {"name": "repo", "type": "string"},
        {"name": "commit", "type": "bytes32"},
        {"name": "reportDigest", "type": "bytes32"},
        {"name": "findingsRoot", "type": "bytes32"},
        {"name": "reportKind", "type": "string"},
        {"name": "toolchain", "type": "bytes32"},
        {"name": "issuedAt", "type": "uint64"},
    ],
}
# What each signature is stored as under signatures/: <stem>.eip712.json and <stem>.sig.
# The bundle's name is the one SPEC's published bundle lists.
STEMS = {RATIFICATION: "ratifications", SIGNOFF: "signoff", BUNDLE: "bundle-attestation",
         REPORT: "report"}
DOMAIN_TYPE = [{"name": "name", "type": "string"},
               {"name": "version", "type": "string"},
               {"name": "chainId", "type": "uint256"}]

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
SIGNATURE = re.compile(r"^0x[0-9a-fA-F]{130}$")
DIGEST = re.compile(r"^0x[0-9a-fA-F]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SUCCEEDED = "Validation succeeded. Address {} signed this message."


# --------------------------------------------------------------- digests --

def digest(data: bytes) -> str:
    """A SHA-256 digest as bytes32: 0x and 64 hex characters."""
    return "0x" + hashlib.sha256(data).hexdigest()


def digest_file(path: Path) -> str | None:
    """The digest of a file, or None where there is no file."""
    path = Path(path)
    if not path.is_file():
        return None
    return digest(path.read_bytes())


def canonical(obj) -> bytes:
    """One way to write a JSON value: sorted keys, no spaces. Two values that mean the
    same give the same bytes, and two that differ never do."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def commit32(commit: str) -> str:
    """A 40-hex commit as bytes32: left-padded with zeros to 32 bytes."""
    if not COMMIT.match(str(commit or "")):
        raise EvidenceError(f"{commit!r} is not a 40-hex commit")
    return "0x" + "0" * 24 + str(commit).lower()


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _hex32(value, name: str) -> str:
    if not isinstance(value, str) or not DIGEST.match(value):
        raise EvidenceError(f"{name} is {value!r}, not a bytes32 digest")
    return value.lower()


# ------------------------------------------------------------- typed data --

def fields_of(primary: str) -> list[str]:
    return [f["name"] for f in TYPES[primary]]


def typed_data(primary: str, message: dict) -> dict:
    """The payload `cast` is given: the domain, the type, and the message in the type's
    order. A field the type does not have, or one missing, is an error."""
    if primary not in TYPES:
        raise EvidenceError(f"{primary!r} is not one of {', '.join(TYPES)}")
    want = fields_of(primary)
    if sorted(message) != sorted(want):
        raise EvidenceError(f"the {primary} message has {sorted(message)}, not {want}")
    out = {"types": {"EIP712Domain": DOMAIN_TYPE, primary: TYPES[primary]},
           "primaryType": primary, "domain": DOMAIN, "message": {}}
    for name in want:
        value = message[name]
        kind = next(f["type"] for f in TYPES[primary] if f["name"] == name)
        if kind == "bytes32":
            value = _hex32(value, name)
        elif kind == "uint64":
            if not _count(value):
                raise EvidenceError(f"{name} is {value!r}, not a count of seconds")
        elif not isinstance(value, str):
            raise EvidenceError(f"{name} is {value!r}, not a string")
        out["message"][name] = value
    return out


def differs(stored, want: dict) -> str | None:
    """Why a stored payload is not the one that was rebuilt, or None where it is. Names
    the first difference, so that a changed field is read in the failure."""
    if not isinstance(stored, dict):
        return "it is not a JSON object"
    for part in ("primaryType", "domain", "types"):
        if stored.get(part) != want[part]:
            return f"its {part} is not the pipeline's"
    theirs, mine = stored.get("message"), want["message"]
    if not isinstance(theirs, dict):
        return "it has no message"
    for name in want["message"]:
        if theirs.get(name) != mine[name]:
            return f"its message says {name} {theirs.get(name)!r}, where the engagement gives {mine[name]!r}"
    extra = sorted(set(theirs) - set(mine))
    if extra:
        return f"its message carries {extra}, which the type does not have"
    return None


# ------------------------------------------------------------ through cast --

def pinned_cast() -> str:
    """The Foundry version docker/pins.env pins, as `cast --version` prints it."""
    return spec.load_pins()["FOUNDRY_VERSION"].lstrip("v")


def cast_status(cast: str = "cast") -> tuple[str | None, str | None]:
    """(version, why cast cannot be used). One of the two is None. The reason names
    what happened: cast that cannot be started, cast that does not answer, and cast that
    answers with no version are three different faults."""
    try:
        res = subprocess.run([cast, "--version"], capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return None, f"{cast!r} is not on the PATH"
    except subprocess.TimeoutExpired:
        return None, f"{cast!r} --version did not answer in 30 seconds"
    except OSError as exc:
        return None, f"{cast!r} could not be started: {exc}"
    out = res.stdout.strip().splitlines()
    err = res.stderr.strip().splitlines()
    found = re.match(r"^cast Version: (\S+)", out[0]) if res.returncode == 0 and out else None
    if found is None:
        said = out[0] if out else (err[0] if err else "nothing")
        return None, f"{cast!r} --version printed {said[:80]!r}, which names no version"
    return found[1], None


def cast_version(cast: str = "cast") -> str | None:
    """The version `cast --version` prints, or None where cast cannot be used."""
    return cast_status(cast)[0]


def verify(payload: dict, address: str, signature: str, cast: str = "cast") -> tuple[bool, str]:
    """Whether `cast` says this address signed this typed data. (ok, why not, or how).

    The version is read first: a cast other than the pinned one verifies nothing here.
    The payload is rebuilt by the caller and handed over as it is, through a file that
    is removed afterwards. Success needs exit 0 and cast's own line, with this address
    in it."""
    if not isinstance(address, str) or not ADDRESS.match(address):
        return False, f"{address!r} is not an address"
    if not isinstance(signature, str) or not SIGNATURE.match(signature):
        return False, "the signature is not 65 bytes of hex"
    pinned = pinned_cast()
    found, problem = cast_status(cast)
    if found is None:
        return False, f"{problem}; the pin is {pinned}"
    if found != pinned:
        return False, f"cast is {found}; the pin is {pinned}"
    fd, name = tempfile.mkstemp(prefix="hacvsp-eip712-", suffix=".json")
    try:
        with open(fd, "w") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
        try:
            res = subprocess.run([cast, "wallet", "verify", "--data", "--from-file", name,
                                  "--address", address, signature],
                                 capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"cast wallet verify did not finish: {type(exc).__name__}"
    finally:
        Path(name).unlink(missing_ok=True)
    if res.returncode == 0:
        line = (res.stdout.strip().splitlines() or [""])[0]
        if line.lower() == SUCCEEDED.format(address).lower():
            return True, f"cast {pinned} verified it"
        return False, f"cast exited 0 and printed {line[:120]!r}, which is not its verification line"
    said = (res.stderr.strip().splitlines() or res.stdout.strip().splitlines() or [""])[0]
    return False, f"cast exited {res.returncode}: {said[:200]}"


# --------------------------------------------------------------- registry --

def registry(path: Path | None = None) -> list[dict]:
    """The reviewers in review/REVIEWERS.json, each checked for its shape. The registry
    is the owner's: a reviewer is added by him, never by the pipeline."""
    path = Path(path) if path is not None else REVIEWERS
    if not path.is_file():
        raise EvidenceError(f"{path} is missing: no reviewer is registered")
    try:
        data = json.loads(path.read_text())
    except ValueError as exc:
        raise EvidenceError(f"{path} is not JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("reviewers"), list):
        raise EvidenceError(f"{path} is not a schema 1 registry with a list of reviewers")
    if not data["reviewers"]:
        raise EvidenceError(f"{path} registers no reviewer")
    seen = set()
    for i, who in enumerate(data["reviewers"]):
        where = f"{path.name} reviewers[{i}]"
        if not isinstance(who, dict):
            raise EvidenceError(f"{where} is not an object")
        for key in ("id", "name", "independence"):
            if not isinstance(who.get(key), str) or not who[key].strip():
                raise EvidenceError(f"{where} has no {key}")
        if not ADDRESS.match(str(who.get("address", ""))):
            raise EvidenceError(f"{where} has address {who.get('address')!r}")
        roles = who.get("roles")
        if not isinstance(roles, list) or not roles or any(r not in ROLES for r in roles):
            raise EvidenceError(f"{where} has roles {roles!r}; a role is one of {ROLES}")
        if not DATE.match(str(who.get("active_from", ""))):
            raise EvidenceError(f"{where} has active_from {who.get('active_from')!r}")
        if who["address"].lower() in seen:
            raise EvidenceError(f"{where} repeats the address {who['address']}")
        seen.add(who["address"].lower())
    return data["reviewers"]


def eligible(who: dict, role: str, today: str | None = None) -> bool:
    """Whether this reviewer may sign as `role` today. `today` is given by the tests."""
    today = today or datetime.now(timezone.utc).date().isoformat()
    return role in who["roles"] and who["active_from"] <= today


def signer(payload: dict, signature: str, role: str = ROLE, cast: str = "cast",
           path: Path | None = None) -> tuple[dict | None, str]:
    """The registered reviewer who signed this typed data, if one did. Every reviewer
    who may sign as `role` is tried; a signature by anyone else gives None and the
    reason. cast is run once for each."""
    if not isinstance(signature, str) or not SIGNATURE.match(signature.strip()):
        return None, "the signature is not 65 bytes of hex"
    signature = signature.strip()
    who = [r for r in registry(path) if eligible(r, role)]
    if not who:
        return None, f"review/REVIEWERS.json names no active {role}"
    refused = []
    for reviewer in who:
        ok, why = verify(payload, reviewer["address"], signature, cast)
        if ok:
            return reviewer, why
        refused.append(f"{reviewer['id']}: {why}")
    return None, f"no registered {role} signed this. " + "; ".join(refused[:2])


def signed(c, run, stem: str, primary: str, fields: dict, role: str = ROLE) -> dict | None:
    """Whether a registered reviewer of `role` signed exactly this typed data, as the
    engagement stores it under signatures/<stem>. `fields` are the message without
    issuedAt, rebuilt by the caller from the engagement. Adds the checks; returns the
    reviewer, or None. A missing file adds its check and nothing else."""
    payload_file, signature_file = f"{SIGNATURES}/{TYPED.format(stem)}", f"{SIGNATURES}/{SIGNED.format(stem)}"
    # Both are asked for, so that a missing one is a failing check whoever calls this.
    if not (c.eng_exists(payload_file) & c.eng_exists(signature_file)):
        return None
    stored = c.eng_json(payload_file)
    if stored is None:
        return None

    def rebuilt():
        if not isinstance(stored, dict) or not isinstance(stored.get("message"), dict):
            raise EvidenceError(f"{payload_file} is not typed data with a message")
        issued = stored["message"].get("issuedAt")
        return typed_data(primary, {**fields, "issuedAt": issued})

    want = c.parse(f"sig:{stem}.payload", rebuilt)
    if want is None:
        return None
    why = differs(stored, want)
    if why is not None:
        c.add(f"sig:{stem}.payload", False, why)
        return None
    raw_sig = c.eng_text(signature_file)
    if raw_sig is None:
        return None
    reviewer, said = signer(want, raw_sig.strip(), role)
    if reviewer is None:
        c.add(f"sig:{stem}.valid", False,
              f"{signature_file}: {said}" if "65 bytes" in said else said)
        return None
    c.add(f"sig:{stem}.valid", True, passed=said)
    c.note(f"signer:{stem}", {"id": reviewer["id"], "name": reviewer["name"],
                              "address": reviewer["address"], "roles": list(reviewer["roles"]),
                              "independence": reviewer["independence"],
                              "issuedAt": want["message"]["issuedAt"]})
    return reviewer


def command_to_verify(payload_file: str, address: str, signature_file: str) -> str:
    """The cast command that verifies a stored signature again, for a report to print."""
    return (f"cast wallet verify --data --from-file {payload_file} --address {address} "
            f"$(cat {signature_file})")
