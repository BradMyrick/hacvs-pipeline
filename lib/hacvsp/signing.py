"""`hacvsp sign`: the reviewer's way to put a wallet signature on an engagement.

Signing is the reviewer's act, on the reviewer's device or with the reviewer's keystore.
This module builds the typed data from the engagement's own files, writes it where the
gate will read it, and hands it to `cast wallet sign` with the wallet the reviewer names.
`cast` does the rest: it asks the device or the keystore, and prints the signature.

The command has no way to sign with a raw private key. `cast` has one (`--private-key`),
and only the tests use it, with Anvil's public test keys.

What each signature covers (lib/hacvsp/sig.py has the types):

  ratifications   this engagement, this commit, the root of every valid suppression and
                  the root of every valid exception in governance/. One signature covers
                  both files. The auditor signs it once the entries are as they will
                  stay: an entry changed afterwards voids it.
  signoff         this engagement, this commit, the three review documents, the two
                  roots, the access matrix, the AiWrangler acknowledgements and the
                  toolchain. It is what Stage 13's gate reads.

After `cast` prints a signature, the command finds who signed it: it asks `cast` about
every registered auditor, and keeps the one whose address `cast` confirms. A signature
no registered reviewer made is kept, and said so, and the command fails, because no gate
will honour it.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from . import engagement as eng_mod
from . import evidence as ev
from . import governance
from . import sig

WHAT = ("ratifications", "signoff")
WALLETS = ("ledger", "trezor", "browser", "account")
# The cast flags of each wallet that needs nothing beside it. `account` is a keystore by
# name, and takes `--account <name>`.
WALLET_FLAGS = {"ledger": ["--ledger"], "trezor": ["--trezor"], "browser": ["--browser"]}
REVIEW_DOCS = (("threatModel", "THREAT_MODEL.md"), ("specAudit", "SPEC_AUDIT.md"),
               ("signoffDoc", "MANUAL_REVIEW_SIGNOFF.md"))
ACCESS_MATRIX = "artifacts/ACCESS_CONTROL_MATRIX.json"
ACKS = "review/aiwrangler-acks.json"


class SigningError(Exception):
    """Why nothing could be signed, or why the gate will not take the signature."""


class _BetweenRuns:
    """The little of a run that loading the governance files needs. A signature is made
    between runs, so there is no sealed run to point at: the engagement's directory and
    the commit it is pinned at."""

    def __init__(self, eng_dir: Path, commit: str):
        self.eng = Path(eng_dir)
        self.meta = {"target": {"commit": commit}}


class _Quiet:
    """A collector that adds no check, because a command is not a gate. It keeps what
    would have failed, so that the command can refuse to go on with it."""

    def __init__(self):
        self.problems: list[str] = []

    def add(self, id, ok, detail="", **kwargs):
        if not ok and detail:
            self.problems.append(f"{id}: {detail}")
        return bool(ok)

    def note(self, *args, **kwargs):
        return None


def _digest(path: Path, what: str) -> str:
    found = sig.digest_file(path)
    if found is None:
        raise SigningError(f"{what} is missing: {path}")
    return found


def ratifications(eng_dir: Path, commit: str) -> dict:
    """The fields of a ratification for this engagement as it stands."""
    run = _BetweenRuns(eng_dir, commit)
    quiet = _Quiet()
    suppressions = governance.load_suppressions(quiet, run)
    exceptions = governance.load_exceptions(quiet, run)
    if suppressions is None or exceptions is None or quiet.problems:
        # An invalid entry is left out of the roots by the gate. Signing over the rest
        # would leave the signer believing it was covered.
        raise SigningError("nothing was signed: " + "; ".join(quiet.problems[:3]))
    return governance.ratification_fields(run, suppressions, exceptions)


def signoff(eng_dir: Path, commit: str) -> dict:
    """The fields of a Stage 13 sign-off for this engagement as it stands."""
    eng_dir = Path(eng_dir)
    fields = ratifications(eng_dir, commit)
    for name, document in REVIEW_DOCS:
        fields[name] = _digest(eng_dir / "review" / document, f"review/{document}")
    fields["accessMatrix"] = _digest(eng_dir / ACCESS_MATRIX, ACCESS_MATRIX)
    # `hacvsp acks` exports the acknowledgements (plan 5.11, PR 4). Until it does there is
    # nothing to sign, and the digest of nothing stands in. That is said, in the command's
    # output and in what a gate notes: it is never passed over in silence.
    fields["aiwranglerAcks"] = sig.digest_file(eng_dir / ACKS) or sig.digest(b"")
    fields["toolchain"] = sig.digest(sig.canonical(ev.toolchain()))
    return fields


def build(eng_dir: Path, what: str) -> tuple[str, str, dict]:
    """(stem, type, fields without issuedAt) for `what` in this engagement."""
    meta = eng_mod.load_meta(eng_dir)
    commit = (meta.get("target") or {}).get("commit")
    if not sig.COMMIT.match(str(commit or "")):
        raise SigningError(f"the engagement is not pinned at a 40-hex commit: {commit!r}")
    if what == "ratifications":
        return sig.STEMS[sig.RATIFICATION], sig.RATIFICATION, ratifications(eng_dir, commit)
    if what == "signoff":
        return sig.STEMS[sig.SIGNOFF], sig.SIGNOFF, signoff(eng_dir, commit)
    raise SigningError(f"{what!r} is not one of {', '.join(WHAT)}")


def write_payload(eng_dir: Path, stem: str, primary: str, fields: dict,
                  issued_at: int | None = None) -> Path:
    """The typed data, under signatures/<stem>.eip712.json."""
    payload = sig.typed_data(primary, {**fields, "issuedAt": issued_at or int(time.time())})
    path = Path(eng_dir) / sig.SIGNATURES / sig.TYPED.format(stem)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n")
    return path


def flags_for(wallet: str, account: str | None, cast: str = "cast") -> list[str]:
    """The cast flags to sign with. Everything that can be checked before the engagement
    is touched is checked here: the wallet, the keystore's name, and that the cast on the
    PATH is the pinned one (plan D12: one cast version signs)."""
    if wallet != "account" and wallet not in WALLET_FLAGS:
        raise SigningError(f"--wallet {wallet!r} is not one of {', '.join(WALLETS)}")
    if wallet == "account":
        if not account:
            raise SigningError("--wallet account needs --account <name>: the keystore's name "
                               "under ~/.foundry/keystores")
        flags = ["--account", account]
    else:
        flags = WALLET_FLAGS[wallet]
    found, problem = sig.cast_status(cast)
    pinned = sig.pinned_cast()
    if found is None:
        raise SigningError(f"{problem}. Nothing was signed; the pin is {pinned}")
    if found != pinned:
        raise SigningError(f"cast is {found}, and the pin is {pinned}. Nothing was signed: a "
                           f"signature is made by one cast version only")
    return flags


def cast_sign(payload: Path, flags: list[str], cast: str = "cast") -> str:
    """The signature `cast` prints, as 65 bytes of hex. cast keeps the terminal, so that
    it can ask the device or the keystore."""
    try:
        res = subprocess.run([cast, "wallet", "sign", "--data", "--from-file", str(payload), *flags],
                             capture_output=True, text=True, timeout=1800)
    except OSError as exc:
        raise SigningError(f"cast could not be started: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SigningError("cast wallet sign did not finish in 30 minutes") from exc
    if res.returncode != 0:
        raise SigningError(f"cast exited {res.returncode}: "
                           f"{(res.stderr.strip() or res.stdout.strip())[:300]}")
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    signature = lines[-1] if lines else ""
    if not sig.SIGNATURE.match(signature):
        raise SigningError(f"cast printed {signature[:80]!r}, which is not 65 bytes of hex")
    return signature


def sign(eng_dir: Path, what: str, wallet: str, account: str | None = None,
         cast: str = "cast") -> dict:
    """Sign `what` for this engagement. Writes signatures/<stem>.eip712.json and
    signatures/<stem>.sig. Returns who signed, as far as the registry can tell. Nothing
    is written before the wallet and the cast on the PATH have been checked."""
    flags = flags_for(wallet, account, cast)
    stem, primary, fields = build(eng_dir, what)
    payload = write_payload(eng_dir, stem, primary, fields)
    signature = cast_sign(payload, flags, cast)
    sig_file = Path(eng_dir) / sig.SIGNATURES / sig.SIGNED.format(stem)
    sig_file.write_text(signature + "\n")
    who, said = sig.signer(json.loads(payload.read_text()), signature, cast=cast)
    return {"stem": stem, "type": primary, "payload": payload, "signature": sig_file,
            "reviewer": who, "said": said, "fields": fields}


def run(engagement: str, what: str, wallet: str, account: str | None = None,
        cast: str = "cast") -> int:
    """The command. Prints what was signed and who signed it. Returns the exit code."""
    try:
        done = sign(eng_mod.path(engagement), what, wallet, account, cast)
    except (SigningError, ev.EvidenceError, OSError) as exc:
        print(f"!! {exc}", file=sys.stderr)
        return 1
    who = done["reviewer"]
    address = who["address"] if who else "<address>"
    print(f"==> {done['type']} written: {done['payload'].name} and {done['signature'].name}")
    print(f"    re-verify it: "
          f"{sig.command_to_verify(str(done['payload']), address, str(done['signature']))}")
    if done["type"] == sig.SIGNOFF and done["fields"]["aiwranglerAcks"] == sig.digest(b""):
        print(f"    {ACKS} is absent, so aiwranglerAcks is the digest of nothing. `hacvsp acks` "
              "exports it (plan 5.11)")
    if who is None:
        print(f"!! {done['said']}", file=sys.stderr)
        print("!! no gate will take this signature. Sign with a wallet whose address is in "
              "review/REVIEWERS.json", file=sys.stderr)
        return 1
    independence = "self-review" if who["independence"] == "self" else who["independence"]
    print(f"    signed by {who['name']}, {who['address']}, role {' and '.join(who['roles'])}, "
          f"{independence}")
    return 0
