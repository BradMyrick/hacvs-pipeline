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
  bundle          this engagement, this commit, the recomputed bundle manifest digest,
                  the toolchain and the spec version. It is what Stage 14's gate reads.

After `cast` prints a signature, the command finds who signed it: it asks `cast` about
every registered auditor, and keeps the one whose address `cast` confirms. A signature
no registered reviewer made is kept, and said so, and the command fails, because no gate
will honour it.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from . import engagement as eng_mod
from . import evidence as ev
from . import governance
from . import ledger
from . import sig
from . import spec

WHAT = ("ratifications", "signoff", "bundle")
WALLETS = ("ledger", "trezor", "browser", "account")
# The cast flags of each wallet that needs nothing beside it. `account` is a keystore by
# name, and takes `--account <name>`.
WALLET_FLAGS = {"ledger": ["--ledger"], "trezor": ["--trezor"], "browser": ["--browser"]}
REVIEW_DOCS = (("threatModel", "THREAT_MODEL.md"), ("specAudit", "SPEC_AUDIT.md"),
               ("signoffDoc", "MANUAL_REVIEW_SIGNOFF.md"))
ACCESS_MATRIX = "artifacts/ACCESS_CONTROL_MATRIX.json"
ACKS = "review/aiwrangler-acks.json"
BUNDLE_MANIFEST = "artifacts/bundle-manifest.json"
PROVENANCE = "artifacts/provenance.intoto.jsonl"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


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


def stage14_spec() -> tuple[str, list[str], list[str]]:
    """(report_file, mandatory_sections, required_bundle_files) from SPEC.json stage 14."""
    req = spec.stage_by_order(14).get("requirements")
    if not isinstance(req, dict):
        raise ev.EvidenceError("SPEC.json stage 14 has no requirements object")
    sa = req.get("report")
    bundle_list = req.get("published_bundle")
    if not isinstance(sa, dict) or not isinstance(sa.get("file"), str) or not sa["file"].strip():
        raise ev.EvidenceError("SPEC.json stage 14 names no report file")
    raw_sections = sa.get("mandatory_sections")
    if not isinstance(raw_sections, list) or not raw_sections or any(not isinstance(s, str) for s in raw_sections):
        raise ev.EvidenceError("SPEC.json stage 14 has no mandatory_sections list")
    if not isinstance(bundle_list, list) or not bundle_list or any(not isinstance(p, str) for p in bundle_list):
        raise ev.EvidenceError("SPEC.json stage 14 has no published_bundle list")
    sections = [s.split(" (", 1)[0].strip() for s in raw_sections]
    required_files = [p for p in bundle_list if not p.endswith("bundle-attestation.sig")]
    return sa["file"].strip(), sections, required_files


def verify_bundle_manifest(eng_dir: Path, commit: str,
                           expected_spec_version: str | None = None) -> tuple[str, dict]:
    """Read artifacts/bundle-manifest.json, recompute every file's SHA-256 from disk,
    verify all required SPEC bundle files are present and match, and recompute
    bundle_digest. Returns ('0x' + bundle_digest, manifest) or raises EvidenceError."""
    eng_dir = Path(eng_dir)
    root = eng_dir.resolve()
    meta = eng_mod.load_meta(eng_dir)
    name = meta.get("name")
    spec_ver = meta.get("spec_version")
    if not isinstance(name, str) or not name.strip():
        raise ev.EvidenceError("engagement.json names no engagement")
    if not isinstance(spec_ver, str) or not spec_ver.strip():
        raise ev.EvidenceError("engagement.json names no spec_version")
    if expected_spec_version is not None and spec_ver != expected_spec_version:
        raise ev.EvidenceError(
            f"engagement.json spec_version {spec_ver!r} does not match toolchain {expected_spec_version!r}")

    manifest_path = eng_dir / BUNDLE_MANIFEST
    if not manifest_path.is_file():
        raise ev.EvidenceError(f"{BUNDLE_MANIFEST} is missing")
    try:
        manifest = json.loads(manifest_path.read_text())
    except ValueError as exc:
        raise ev.EvidenceError(f"{BUNDLE_MANIFEST} is not JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ev.EvidenceError(f"{BUNDLE_MANIFEST} is not a JSON object")

    if manifest.get("engagement") != name:
        raise ev.EvidenceError(
            f"{BUNDLE_MANIFEST} engagement is {manifest.get('engagement')!r}, expected {name!r}")
    if manifest.get("target_commit") != commit:
        raise ev.EvidenceError(
            f"{BUNDLE_MANIFEST} target_commit is {manifest.get('target_commit')!r}, expected {commit!r}")
    if manifest.get("spec_version") != spec_ver:
        raise ev.EvidenceError(
            f"{BUNDLE_MANIFEST} spec_version is {manifest.get('spec_version')!r}, expected {spec_ver!r}")
    missing = manifest.get("missing")
    if not isinstance(missing, list) or missing:
        raise ev.EvidenceError(f"{BUNDLE_MANIFEST} reports missing bundle files: {missing!r}")

    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ev.EvidenceError(f"{BUNDLE_MANIFEST} has no files map")

    _, _, required_files = stage14_spec()
    absent_required = [rel for rel in required_files if rel not in files]
    if absent_required:
        raise ev.EvidenceError(
            f"{BUNDLE_MANIFEST} omits required SPEC bundle file(s): {', '.join(absent_required[:4])}")

    recomputed_files: dict[str, str] = {}
    for rel, recorded in files.items():
        if not isinstance(rel, str) or not rel.strip() or Path(rel).is_absolute():
            raise ev.EvidenceError(f"{BUNDLE_MANIFEST} contains invalid path {rel!r}")
        if not isinstance(recorded, str) or not SHA256_HEX.match(recorded):
            raise ev.EvidenceError(f"{BUNDLE_MANIFEST} has invalid sha256 for {rel}: {recorded!r}")
        target = (root / rel).resolve()
        if root not in target.parents:
            raise ev.EvidenceError(f"{BUNDLE_MANIFEST} path escapes engagement directory: {rel!r}")
        if not target.is_file():
            raise ev.EvidenceError(f"{BUNDLE_MANIFEST} lists missing file on disk: {rel}")
        got = hashlib.sha256(target.read_bytes()).hexdigest()
        if got != recorded:
            raise ev.EvidenceError(f"{BUNDLE_MANIFEST} digest drift for {rel}: disk {got[:12]} != manifest {recorded[:12]}")
        recomputed_files[rel] = got

    recomputed_digest = hashlib.sha256(json.dumps(recomputed_files, sort_keys=True).encode()).hexdigest()
    if manifest.get("bundle_digest") != recomputed_digest:
        raise ev.EvidenceError(
            f"{BUNDLE_MANIFEST} bundle_digest {manifest.get('bundle_digest')!r} != recomputed {recomputed_digest!r}")
    return "0x" + recomputed_digest, manifest


# ---- The provenance statement of the report ------------------------------------------
# An in-toto Statement v0.1 whose predicate follows SLSA provenance v0.2
# (https://slsa.dev/spec/v0.2/provenance): builder, buildType, invocation, buildConfig,
# metadata and materials, and no other field unless its name is a URI. The builder is
# this pipeline, which renders the report from the engagement's ledger. It writes what
# it holds, and Stage 14's gate holds the statement to the report, to the engagement
# and to the ledger. Until 2026-12-18 the statement put `source` and `parameters`
# where the format has nothing, carried no buildType, and its subject was a hash of
# the engagement's name and the commit, which named no file.
STATEMENT_TYPE = "https://in-toto.io/Statement/v0.1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v0.2"
BUILDER = "https://kodr.pro/hacvsp"
BUILD_TYPE = "https://kodr.pro/hacvsp/build-types/audit-report"
STAGE_RUN_FIELDS = ("stage", "run_id", "decision", "commit")


def stage_runs(led: dict) -> list[dict]:
    """The ledger's latest verdict for every stage but Stage 14, in stage order, each as
    the statement lists it. Stage 14 is left out on both sides, the writer's and the
    gate's: the report is assembled before the verdict on its own assembly exists."""
    latest = ledger.latest_map(led)
    return [{k: v.get(k) for k in STAGE_RUN_FIELDS}
            for order, v in sorted(latest.items()) if order != 14]


def provenance_statement(report: bytes, *, name: str, repo: str, commit: str, spec_version: str,
                         led: dict, started: str, finished: str, run_id: str | None = None) -> dict:
    """The statement one assembly of `report` appends to PROVENANCE.

    Every value is one the pipeline holds. What it does not hold, it says so by
    leaving completeness false: the governance files and the review documents also
    shaped the report, the client's dependencies are not listed, and two assemblies
    of one engagement are not promised to be byte for byte the same."""
    predicate = {
        "builder": {"id": f"{BUILDER}@{spec_version}"},
        "buildType": BUILD_TYPE,
        "invocation": {
            "configSource": {"uri": BUILDER, "entryPoint": "hacvsp stage 14"},
            "parameters": {"commit": commit, "engagement": name},
        },
        "buildConfig": {"stages": stage_runs(led)},
        "metadata": {
            "buildStartedOn": started,
            "buildFinishedOn": finished,
            "completeness": {"parameters": False, "environment": False, "materials": False},
            "reproducible": False,
        },
        "materials": [{"uri": repo, "digest": {"sha1": commit}}],
    }
    if run_id:
        predicate["metadata"]["buildInvocationId"] = run_id
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(report).hexdigest()}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def _is_uri(value) -> bool:
    """in-toto's TypeURI: non-empty, with a scheme. `hacvsp-release-gate`, the buildType
    the statement carried until 2026-12-18, is a name and not a URI."""
    return isinstance(value, str) and bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:\S", value))


def statement_problems(stmt: dict, *, name, report_digest: str | None, commit: str, repo) -> list[str]:
    """Why `stmt` does not bind the report to its source. Empty when it does: an in-toto
    Statement whose predicate is SLSA provenance v0.2 with a builder and a build type,
    the report as it stands as its subject, and the pinned commit as its source material
    and as a parameter of its invocation."""
    problems = []
    kind = stmt.get("_type")
    if not (isinstance(kind, str) and kind.startswith(STATEMENT_TYPE)):
        problems.append(f"its _type is {kind!r}, not an in-toto Statement")
    if stmt.get("predicateType") != PREDICATE_TYPE:
        problems.append(f"its predicateType is {stmt.get('predicateType')!r}, not {PREDICATE_TYPE}")

    def says(entry, field: str, algorithm: str, wanted) -> bool:
        digest = entry.get("digest") if isinstance(entry, dict) else None
        return (isinstance(digest, dict) and entry.get(field) == wanted[0]
                and digest.get(algorithm) == wanted[1])

    subject = stmt.get("subject")
    if report_digest is None:
        problems.append("the report is missing, so nothing can be its subject")
    elif not (isinstance(subject, list)
              and any(says(s, "name", "sha256", (name, report_digest)) for s in subject)):
        problems.append(f"its subject is not the report as it stands "
                        f"(name {name!r}, sha256 {str(report_digest)[:12]})")

    pred = stmt.get("predicate")
    if not isinstance(pred, dict):
        problems.append("it has no predicate")
        return problems
    builder = pred.get("builder")
    if not (isinstance(builder, dict) and _is_uri(builder.get("id"))):
        problems.append("its builder.id is not a URI")
    if not _is_uri(pred.get("buildType")):
        problems.append("its buildType is not a URI")
    invocation = pred.get("invocation")
    params = invocation.get("parameters") if isinstance(invocation, dict) else None
    if not (isinstance(params, dict) and params.get("commit") == commit):
        said = params.get("commit") if isinstance(params, dict) else None
        problems.append(f"its invocation names commit {said!r}, not the pinned commit {commit[:12]}")
    materials = pred.get("materials")
    if not (isinstance(materials, list)
            and any(says(m, "uri", "sha1", (repo, commit)) for m in materials)):
        problems.append(f"no material is the repository at the pinned commit {commit[:12]}")
    return problems


def bound_statement(prov_text: str, *, report_file: str, **binding) -> tuple[int, dict]:
    """(line number, statement) of the last statement in the file that binds the report
    to its source. Raises EvidenceError when no line does, saying why the last does not.

    The last, not the first: a report restored from an earlier assembly is bound by
    that assembly's statement, and the ledger then judges how old it is."""
    lines = [ln for ln in prov_text.splitlines() if ln.strip()]
    if not lines:
        raise ev.EvidenceError(f"{PROVENANCE} has no provenance statement")
    bound = last = None
    for idx, line in enumerate(lines, start=1):
        try:
            stmt = json.loads(line)
        except ValueError as exc:
            raise ev.EvidenceError(f"{PROVENANCE} line {idx} is not JSON: {exc}") from exc
        if not isinstance(stmt, dict):
            raise ev.EvidenceError(f"{PROVENANCE} line {idx} is not a JSON object")
        problems = statement_problems(stmt, **binding)
        if problems:
            last = (idx, problems)
        else:
            bound = (idx, stmt)
    if bound is None:
        idx, problems = last
        raise ev.EvidenceError(
            f"{PROVENANCE}: none of its {len(lines)} statement(s) has {report_file} as its subject and the "
            f"pinned commit as its source, as a {PREDICATE_TYPE} predicate. Line {idx}, the last: "
            f"{'; '.join(problems)}. Run Stage 14 again to assemble one")
    return bound


def ledger_problems(stmt: dict, led: dict) -> list[str]:
    """Why the stage runs the statement lists are not the ledger's latest verdicts for
    stages 1 to 13. Empty when they are."""
    pred = stmt.get("predicate")
    config = pred.get("buildConfig") if isinstance(pred, dict) else None
    listed = config.get("stages") if isinstance(config, dict) else None
    if not isinstance(listed, list) or not all(isinstance(e, dict) for e in listed):
        return ["its buildConfig.stages is not a list of stage runs"]
    have = []
    for entry in listed:
        stage = entry.get("stage")
        if isinstance(stage, bool) or not isinstance(stage, int):
            return [f"a listed stage run has no stage number ({str(entry)[:60]})"]
        have.append({k: entry.get(k) for k in STAGE_RUN_FIELDS})
    want = stage_runs(led)
    if have == want:
        return []
    problems = []
    by_stage = {}
    for entry in have:
        by_stage.setdefault(entry["stage"], []).append(entry)
    for w in want:
        got = by_stage.get(w["stage"])
        if got is None:
            problems.append(f"stage {w['stage']} is not listed, and the ledger's latest run is "
                            f"{w['run_id']} ({w['decision']})")
        elif len(got) > 1:
            problems.append(f"stage {w['stage']} is listed {len(got)} times")
        elif got[0] != w:
            problems.append(f"stage {w['stage']} lists run {got[0]['run_id']} ({got[0]['decision']}, "
                            f"commit {str(got[0]['commit'])[:12]}) and the ledger's latest is "
                            f"{w['run_id']} ({w['decision']}, commit {str(w['commit'])[:12]})")
    wanted = {w["stage"] for w in want}
    problems += [f"stage {e['stage']} lists run {e['run_id']} and the ledger holds no verdict for it"
                 for e in have if e["stage"] not in wanted and len(by_stage[e["stage"]]) == 1]
    return problems


def bundle(eng_dir: Path, commit: str) -> dict:
    """The fields of a Stage 14 bundle attestation for this engagement as it stands."""
    eng_dir = Path(eng_dir)
    meta = eng_mod.load_meta(eng_dir)
    name, repo = meta.get("name"), (meta.get("target") or {}).get("repo")
    if not isinstance(name, str) or not name.strip() or not isinstance(repo, str) or not repo.strip():
        raise SigningError("engagement.json names no engagement or no repository")
    tc = ev.toolchain()
    bundle_digest, manifest = verify_bundle_manifest(eng_dir, commit, expected_spec_version=tc.get("spec_version"))
    return {
        "engagement": name,
        "repo": repo,
        "commit": sig.commit32(commit),
        "bundleDigest": bundle_digest,
        "toolchain": sig.digest(sig.canonical(tc)),
        "specVersion": manifest["spec_version"],
    }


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
    if what == "bundle":
        return sig.STEMS[sig.BUNDLE], sig.BUNDLE, bundle(eng_dir, commit)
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
        print(f"    {ACKS} is absent, so aiwranglerAcks is the digest of nothing. "
              "`hacvsp acks --engagement <slug>` exports it, and the sign-off covers it then")
    if who is None:
        print(f"!! {done['said']}", file=sys.stderr)
        print("!! no gate will take this signature. Sign with a wallet whose address is in "
              "review/REVIEWERS.json", file=sys.stderr)
        return 1
    independence = "self-review" if who["independence"] == "self" else who["independence"]
    print(f"    signed by {who['name']}, {who['address']}, role {' and '.join(who['roles'])}, "
          f"{independence}")
    return 0
