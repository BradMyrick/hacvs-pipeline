#!/usr/bin/env python3
"""HACVSP Attestation Engine: assemble and hash the evidence bundle.

Subcommand:
  assemble --engagement DIR   write AUDIT_REPORT.md, bundle-manifest.json and the provenance
                              statement into the engagement (lib/hacvsp/report.py renders
                              the report; hacvsp report writes the same body as a draft)

Verifying a bundle is `hacvsp gate 14`: it recomputes the manifest and verifies the wallet
signature through cast. Nothing here does either.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))


def _now() -> str:
    """The moment, as in-toto's Timestamp writes it (RFC 3339, to the second)."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def assemble(eng: Path) -> int:
    from hacvsp import engagement as eng_mod, ledger as L, report, signing, spec as S  # noqa: E402

    started = _now()
    led = L.load(eng)
    meta = eng_mod.load_meta(eng)
    commit = meta["target"]["commit"]
    report_file, _, required_files = signing.stage14_spec()

    # The report, by the one renderer. The same bytes are written and digested as the
    # statement's subject.
    report_bytes = report.final(eng).encode()
    (eng / report_file).write_bytes(report_bytes)

    # ---- Provenance of the report: the statement signing.provenance_statement defines,
    # appended after the statements of earlier assemblies. Stage 14's gate holds it to
    # the report, to the engagement and to the ledger.
    statement = signing.provenance_statement(
        report_bytes, name=meta["name"], repo=meta["target"]["repo"], commit=commit,
        spec_version=meta.get("spec_version", S.load_spec()["version"]), led=led,
        run_id=os.environ.get("HACVSP_RUN_ID") or None, started=started, finished=_now())
    with open(eng / signing.PROVENANCE, "a") as f:
        f.write(json.dumps(statement) + "\n")

    # ---- bundle manifest (all required SPEC bundle files except the signature itself)
    files = {}
    for rel in required_files:
        p = eng / rel
        files[rel] = sha256_file(p) if p.is_file() else None
    bundle_digest = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode()
    ).hexdigest()
    manifest = {
        "engagement": meta.get("name"),
        "target_commit": commit,
        "spec_version": meta.get("spec_version", S.load_spec()["version"]),
        "files": files,
        "bundle_digest": bundle_digest,
        "missing": [k for k, v in files.items() if v is None],
    }
    (eng / "artifacts" / "bundle-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n")

    print(f"[attest] {report_file} rendered; bundle_digest={bundle_digest[:16]}... "
          f"missing={manifest['missing'] or 'none'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("assemble")
    s.add_argument("--engagement", type=Path, required=True)
    args = ap.parse_args(argv)
    return assemble(args.engagement.resolve())


if __name__ == "__main__":
    sys.exit(main())
