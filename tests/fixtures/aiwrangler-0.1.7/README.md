# Real AiWrangler records, captured once

Records of @kodr/aiwrangler 0.1.7 as it wrote them, kept whole and in their original
order. `lib/hacvsp/acks.py` reads them, and `tests/test_acks.py` runs it on them. The
owner, 2026-12-16: "pr4 is a go". The record format is pinned from these rather than from
an acknowledgement made for the purpose.

| File | What it holds |
|---|---|
| `acknowledged.jsonl` | Seven records of this repository's ledger: a check raising a `human` finding (SEVERITY), its acknowledgement from a terminal (`by: cli`, `confirmation: tty`), a second through the editor (`by: mcp`, `confirmation: elicitation`, with a note), and the check after it, `pass` with the finding marked acknowledged; then the same once more. The latest check examined one file and has nothing open. |
| `blocks.jsonl` | Twenty-two records: a `pass` with no `diffHash` at all ("no dirty files in any tracked repo"), checks with a `block` finding (SELFREPORT) and `review` ones (RULE-5, SCOPE), `human` verdicts where the circuit breaker tripped, four `plan` records, and three acknowledgements: one naming SEVERITY and two naming a single rule that is an ellipsis. The latest check is `human` with a block finding open. |
| `notice.jsonl` | One notice: the loop state was reset. |
| `vacuous.jsonl` | One check, `degraded` because the semantic battery examined no eligible file. |
| `egress-off.jsonl` | One check on a synthetic engagement with its own config and egress off (2026-12-16): `degraded`, `examinedFiles` null, the reason `semantic battery unavailable (egress-off); deterministic findings only`, and nothing found. |

## What the records show, with the tool's source where it decides

- A check's `action` is `pass`, `fix`, `human` or `degraded`. A `degraded` check can carry
  findings: degradation says what ran.
- A finding's `severity` is `block`, `review` or `human`. A `review` finding makes the action
  `fix`; the tool lets only a `human` finding be acknowledged.
- `diffHash` is the sha256 of the added lines of the uncommitted files. Only a check has one.
  The file list of a check stops at 200 entries.
- An acknowledgement carries `ts`, `diffHash`, `rules`, `by`, `confirmation` and sometimes
  `note`. It counts for a finding when it is the latest acknowledgement on that hash and
  names the finding's rule or `*`. Where it sits in the ledger does not matter: in
  `acknowledged.jsonl` it comes before the check that reports the finding closed, since the
  owner acknowledges and the check runs again. The two naming an ellipsis cover nothing by
  that rule.
- With egress off there is no examined-file count, and only the one reason.
- Every check here ran with `overridesActive` false.
