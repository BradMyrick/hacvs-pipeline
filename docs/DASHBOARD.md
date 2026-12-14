# hacvsp ui: Operator Dashboard

`hacvsp ui` serves a localhost-only web cockpit over your engagements:
fleet overview, gate ledgers, findings triage (append suppression / reject),
the stage-13 ratification queue and form editors, stage run actions,
and the bundle preview.

```bash
hacvsp ui                 # http://127.0.0.1:8787
hacvsp ui --port 9000     # different port
```

## What it writes

Every action is one atomic file write to the same engagement files the pipeline reads
(plus a line in `engagements/<slug>/activity.log`):

- **Append suppression:** writes a plain governance entry for the pinned commit to
  `governance/suppressions.json` (keeping the client checkout under `target/` read-only).
  Requires typing the engagement slug to confirm. The auditor ratifies entries afterwards
  from a terminal with `hacvsp sign ratifications --engagement <slug> --wallet ledger`.
- **Reject -> fixtask:** appends to `review/FIXTASKS.md`.
- **Review docs:** saves `review/{THREAT_MODEL,SPEC_AUDIT,MANUAL_REVIEW_SIGNOFF}.md`
  and reports missing mandatory sections (the stage-13 gate stays authoritative).
- **Stage run:** launches `hacvsp stage` (`det` checkbox passes `--detach`), logged to
  `logs/ui-actions.log`.

## Wallet signing

Signing runs in a terminal with `hacvsp sign` and pinned `cast 1.9.0` against
`review/REVIEWERS.json`:

```bash
hacvsp sign ratifications --engagement <slug> --wallet ledger
hacvsp sign signoff --engagement <slug> --wallet ledger
hacvsp sign bundle --engagement <slug> --wallet ledger
```

## Localhost boundary

- Binds `127.0.0.1` by default.
- Run `hacvsp ui` on the host holding the engagements and tunnel over SSH when remote:

```bash
ssh -L 8787:localhost:8787 <server>
```

## CLI data emitters (same layer, scriptable)

```bash
hacvsp status --engagement <slug> --json
hacvsp fleet --json
hacvsp findings --engagement <slug> --json
hacvsp pending --engagement <slug> --json
```
