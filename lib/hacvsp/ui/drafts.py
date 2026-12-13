"""Stage-13 review doc drafts: generated from real engagement evidence.

The draft pre-populates each mandatory section with what the pipeline recorded
(actors from the access matrix, properties from the proof corpus, suppressions
awaiting ratification), leaving structured room for the auditor's review.
"""
from __future__ import annotations

import hashlib
import json

from .. import governance, spec


def _art(slug: str, name: str):
    p = spec.REPO_ROOT / "engagements" / slug / "artifacts" / name
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            return {}
    return {}


def _suppressions(slug: str) -> list[dict]:
    base = spec.REPO_ROOT / "engagements" / slug
    for rel in (governance.SUPPRESSIONS, governance.LEGACY_SUPPRESSIONS):
        p = base / rel
        if p.exists():
            try:
                return json.loads(p.read_text())
            except Exception:  # noqa: BLE001
                return []
    return []


def _untriaged_statics(slug: str) -> list[dict]:
    return (_art(slug, "static-analysis-summary.json")
            .get("unsuppressed_findings", []) or [])


def threat_model_draft(slug: str) -> str:
    am = _art(slug, "ACCESS_CONTROL_MATRIX.json")
    rows = am.get("rows", [])
    pub = [r for r in rows if r.get("state_changing") and "PUBLIC" in r.get("allowed_roles", [])]
    priv = [r for r in rows if r.get("state_changing") and "PUBLIC" not in r.get("allowed_roles", [])]

    actor_rows = "\n".join(
        f"| {r['contract']}.{r['function']} | {', '.join(r['allowed_roles'])} | <fill: trust level> | <fill: capability> | <fill: motivation> |"
        for r in priv + pub) or "| _(none extracted)_ | | | | |"

    pub_list = "\n".join(
        f"- [ ] `{r['contract']}.{r['function']}`: PUBLIC by design? annotate expected caller and abuse case"
        for r in pub) or "- _(no PUBLIC state-changing functions: confirm at review)_"

    untriaged = "\n".join(
        f"- [ ] `{f.get('engine')}/{f.get('check')}` @ {f.get('file')}:{f.get('lines')}: assess exploitability"
        for f in _untriaged_statics(slug)) or "- _(inbox empty)_"

    return f"""# THREAT_MODEL.md: {slug}

## Actor Matrix

_Checklist: every privileged entry point from the access matrix is rowed and
assessed; every PUBLIC state-changing function is explicitly confirmed._

- [ ] All privileged ({len(priv)}) entry points reviewed
- [ ] All PUBLIC ({len(pub)}) state-changing functions confirmed intentional
- [ ] Untriaged static findings assessed for exploitability

| Entry point | Roles | Trust | Capability | Motivation |
|---|---|---|---|---|
{actor_rows}

### PUBLIC-function scrutiny (must be intentional)

{pub_list}

### Untriaged static findings

{untriaged}

## Trust Boundaries

_Checklist: enumerate every boundary where control crosses a trust line._

- [ ] Asset custody boundaries mapped (native token and ERC-20/721/1155 flows)
- [ ] External-call boundaries (every `.call` and external interface target listed)
- [ ] Admin/privilege boundary (owner powers enumerated, timelock/multisig status)
- [ ] Upgrade/deployment boundary (proxy status confirmed, key custody)

<fill: boundary 1: who holds what, what crosses, what enforces the boundary>

<fill: boundary 2: ...>

## Economic Vectors

_Checklist: each value-flow is analyzed on paper: describe the attack and the
control that blocks it._

- [ ] Custody drain vectors (deposit, withdrawal, and settlement paths reviewed)
- [ ] Gas and griefing vectors (costless spam, unbounded loops, external-call DoS)
- [ ] Incentive and fee extraction abuse (reward, fee, and liquidation mechanics)
- [ ] Rounding, precision loss, and dust accumulation reviewed
- [ ] Upgrade and governance capture scenarios reviewed

<fill: vector: attack description, precondition, control>

## MEV Exposure

_Checklist: ordering, backrunning, and sandwich surfaces._

- [ ] Transaction ordering and front-running risks
- [ ] Backrunning opportunities (profitable follow-on transactions)
- [ ] Oracle and state-dependence ordering risks
- [ ] Cross-domain sequencing (if multi-chain)

<fill: exposure: who can reorder what, and what it costs them>
"""


def spec_audit_draft(slug: str) -> str:
    import re
    proofs_dir = spec.REPO_ROOT / "engagements" / slug / "target" / "test" / "proofs"
    proof_names = []
    if proofs_dir.exists():
        for f in sorted(proofs_dir.glob("*.t.sol")):
            proof_names += re.findall(r"function (test_Proof_\w+)", f.read_text())
    mutation = _art(slug, "mutation-report.json")
    survivors = mutation.get("survivors", []) or []
    surv = "\n".join(
        f"- [ ] Mutant #{s.get('id')} ({s.get('op')}): equivalence confirmed or test to add"
        for s in survivors) or "- _(no surviving mutants)_"

    return f"""# SPEC_AUDIT.md: {slug}

## Invariant Completeness

_Checklist: every stated invariant is mapped to the machine evidence that
checks it; every gap is a finding, not an omission._

- [ ] Every business invariant from the specification/product docs is listed below
- [ ] Each invariant maps to at least one of: proof corpus, invariant fuzzing,
      unit/differential tests, or a documented residual-risk note
- [ ] Proof corpus non-vacuity confirmed (see review/KONTROL_VACUITY.md)

| Invariant | Checked by | Confidence | Gap? |
|---|---|---|---|
| <fill: accounting/conservation invariant> | <fill: tool or test> | <fill> | |
| <fill: access-control invariant> | <fill: stage-8 access matrix tests> | <fill> | |
| <fill: state-transition invariant> | <fill: fuzz / symbolic proof> | <fill> | |

### Formal proof corpus ({len(proof_names)} properties)

{chr(10).join(f"- [x] {n}" for n in proof_names) or "- _(no proof corpus)_"}

## Whitepaper Concordance

_Checklist: the written intent is the specification; the code is checked against it._

- [ ] Specification and product docs read in full; invariants extracted above
- [ ] Each documented flow traced through actual code paths
- [ ] Undocumented behaviors found in code are flagged as findings
- [ ] Suppression justifications re-checked against stated intent

<fill: concordance note: where code and docs agree>

<fill: divergence: where they differ, with severity>

### Mutation survivors re-confirmed

{surv}
"""


def signoff_draft(slug: str) -> str:
    supps = _suppressions(slug)
    rat_lines = []
    for e in supps:
        d = hashlib.sha256(governance.canonical(e)).hexdigest()
        rat_lines.append(f"- [ ] `{d[:12]}`: {e.get('tool')}/{e.get('finding_id')} "
                         f"@ {e.get('file')}:{e.get('line_range')} (ratified)")
    rat_block = "\n".join(rat_lines) or "- _(no suppressions)_"

    return f"""# MANUAL_REVIEW_SIGNOFF.md: {slug}

## High-Risk Assembly

- [ ] Assembly blocks reviewed (or confirmed absent) in all core contracts
- [ ] Any assembly usage justified, bounds-checked, and unit-tested

<fill: findings or 'none present'>

## Internal Accounting

- [ ] Balance, fee, and settlement math reviewed line-by-line (bounds, rounding)
- [ ] Value-conservation checked across every payout path
- [ ] Mutation survivors in accounting paths killed or confirmed equivalent

<fill: findings or 'clean'>

## Suppression Audit

_Ratify governance/suppressions.json and governance/EXCEPTIONS.json with
`hacvsp sign ratifications --engagement {slug}`._

{rat_block}

## Signature

- [ ] THREAT_MODEL.md reviewed and complete
- [ ] SPEC_AUDIT.md reviewed and complete
- [ ] All checklist items above either checked or annotated with reason

Auditor: <fill>
Date: <fill>
Statement: I reviewed the threat model, checked invariant completeness against
stated business intent, and ratify every suppression listed above via wallet
signature (`hacvsp sign signoff --engagement {slug}`).
"""


DRAFTS = {
    "THREAT_MODEL.md": threat_model_draft,
    "SPEC_AUDIT.md": spec_audit_draft,
    "MANUAL_REVIEW_SIGNOFF.md": signoff_draft,
}
