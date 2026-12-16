"""Stage 13 gate: auditor threat model, specification audit, and wallet sign-off.

Checks the three review documents and their mandatory sections directly, checks
artifacts/ACCESS_CONTROL_MATRIX.json, verifies governance ratification when any
suppression or exception is present, rebuilds HacvspStageSignoff from the
engagement's own digests, and verifies the EIP-712 wallet signature through
cast 1.9.0 against review/REVIEWERS.json (role 'auditor').

It refuses the synthetic vacuity record that tests/e2e_vacuity.py writes for development.
Stage 12's gate reads review/KONTROL_VACUITY.md for its presence and for the names of the
proofs that passed, and no signature binds it. So the sign-off is where a synthetic one is
told from an audit's: it takes a synthetic engagement through Stage 12 and no further.

Legacy artifacts/expert-review-summary.json and artifacts/suppression-ratification.json
are not consulted.
"""
from __future__ import annotations

import re

from .. import evidence as ev
from .. import governance
from .. import sig
from .. import signing
from ..gatecore import Collector
from .stage_12 import VACUITY_DOC

REQUIRED_SECTIONS = {
    "THREAT_MODEL.md": ("Actor Matrix", "Trust Boundaries", "Economic Vectors", "MEV Exposure"),
    "SPEC_AUDIT.md": ("Invariant Completeness", "Whitepaper Concordance"),
    "MANUAL_REVIEW_SIGNOFF.md": ("High-Risk Assembly", "Internal Accounting",
                                 "Suppression Audit", "Signature"),
}
ACCESS_MATRIX = signing.ACCESS_MATRIX
ACKS = signing.ACKS
# The first line of the vacuity record tests/e2e_vacuity.py writes. Defined here, where it is
# refused, and imported by the tool that writes it.
SYNTHETIC_VACUITY = "<!-- hacvsp:synthetic-vacuity-record -->"


def _missing_sections(text: str, required: tuple[str, ...]) -> list[str]:
    return [
        heading for heading in required
        if not re.search(rf"^#+\s+.*{re.escape(heading)}", text, re.IGNORECASE | re.MULTILINE)
    ]


def evaluate(c: Collector, run: ev.Run) -> None:
    doc_digests: dict[str, str] = {}
    deliverables: dict[str, bool] = {}

    for field_name, doc in signing.REVIEW_DOCS:
        rel = f"review/{doc}"
        text = c.eng_text(rel)
        deliverables[doc] = text is not None
        if text is None:
            continue
        missing = _missing_sections(text, REQUIRED_SECTIONS[doc])
        c.add(f"review:{doc}.sections", not missing,
              f"{rel} is missing required section heading(s): {', '.join(missing)}")
        digest = sig.digest_file(run.eng / rel)
        if digest is None:
            c.add(f"review:{doc}.digest", False, f"{rel} could not be hashed")
        else:
            doc_digests[field_name] = digest

    c.note("deliverables", deliverables)

    # Read without the collector's eng_text, which would make the record a file this stage
    # requires. Stage 12 requires it; here only a synthetic one is refused.
    vacuity = c.eng_path(VACUITY_DOC)
    if vacuity.is_file() and SYNTHETIC_VACUITY in vacuity.read_text():
        c.add("vacuity.synthetic", False,
              f"{VACUITY_DOC} is the synthetic record tests/e2e_vacuity.py writes for development: "
              "an engagement's vacuity record is the auditor's statement")

    matrix = c.eng_json(ACCESS_MATRIX)
    matrix_digest: str | None = None
    if matrix is not None and c.is_dict("access_matrix.shape", matrix):
        if c.is_list("access_matrix.rows", matrix.get("rows")):
            matrix_digest = sig.digest_file(run.eng / ACCESS_MATRIX)
            if matrix_digest is None:
                c.add("access_matrix.digest", False, f"{ACCESS_MATRIX} could not be hashed")

    suppressions = governance.load_suppressions(c, run)
    exceptions = governance.load_exceptions(c, run)
    if suppressions is not None and exceptions is not None:
        if suppressions:
            governance.ratified(c, run, suppressions, kind="suppression")
        elif exceptions:
            governance.ratified(c, run, exceptions, kind="exception")
        else:
            c.add("ratifications.none", True, passed="no suppression or exception is in play")

    acks_path = run.eng / ACKS
    acks_digest: str | None = None
    if acks_path.is_file():
        acks_obj = c.eng_json(ACKS)
        if acks_obj is not None and c.is_dict("aiwrangler.acks.shape", acks_obj):
            acks_digest = sig.digest_file(acks_path)
            if acks_digest is None:
                c.add("aiwrangler.acks.digest", False, f"{ACKS} could not be hashed")
            else:
                c.note("aiwrangler_acks", {"present": True, "digest": acks_digest})
    else:
        acks_digest = sig.digest(b"")
        c.add("aiwrangler.acks", False,
              f"{ACKS} is absent; aiwranglerAcks signed as digest of empty bytes until hacvsp acks lands",
              blocking=False)
        c.note("aiwrangler_acks", {"present": False, "digest": acks_digest})

    toolchain = run.meta.get("toolchain")
    if not isinstance(toolchain, dict):
        c.add("signoff.toolchain", False, "run metadata carries no toolchain object")
        return

    if (suppressions is None or exceptions is None
            or len(doc_digests) != len(signing.REVIEW_DOCS)
            or matrix_digest is None or acks_digest is None):
        return

    base_fields = c.parse("signoff.fields",
                          lambda: governance.ratification_fields(run, suppressions, exceptions))
    if base_fields is None:
        return

    fields = {
        **base_fields,
        **doc_digests,
        "accessMatrix": matrix_digest,
        "aiwranglerAcks": acks_digest,
        "toolchain": sig.digest(sig.canonical(toolchain)),
    }
    sig.signed(c, run, sig.STEMS[sig.SIGNOFF], sig.SIGNOFF, fields, role=sig.ROLE)
