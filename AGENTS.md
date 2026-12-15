# HACVSP: agent rules

## What this repo is

HACVSP is the smart contract audit pipeline behind kodr.pro. It runs 14 stages over an EVM
repository at one pinned commit and produces evidence a client can check. Brad runs it with
OpenCode. Stage 13 is his manual threat model and sign-off. The pipeline prepares evidence.
It does not audit by itself, and it never writes a client report unattended.

`SPEC.json` names the stages and their artifacts. `lib/hacvsp/` is the CLI.
`stages/NN-*/run.sh` runs the tools. `stages/NN-*/gate.py` decides GO or NO_GO.
`engagements/<slug>/` holds one audit.

## Invariants (every change preserves these)

1. The gate is the verdict. A stage is GO only when its gate, reading the artifacts of one
   complete run at the pinned commit, says so. A runner's exit code is evidence, not a verdict.
2. Fail closed. Missing, stale, unparseable, wrong-commit, wrong-toolchain, tool-errored or
   unsigned evidence is never GO. An empty result is not a pass.
3. Signed means a wallet signature (EIP-712) that the gate itself verified against
   `review/REVIEWERS.json`. A length check, a key stored beside a signature, or a boolean a
   runner wrote is not a signature.
4. The client's checkout is read-only. The pipeline writes only under `engagements/<slug>/`.
5. Every verdict names its commit, its toolchain digest and its profile. A rollup mixes none
   of them.
6. No client name, protocol name or finding appears in pipeline code, templates, docs or tests.
   Fixtures are synthetic.
7. Claims match enforcement. Each assurance word in `SPEC.json`, `README.md`, a runbook or a
   report (cryptographic, exhaustive, hermetic, coverage-enforced) names the check and the test
   behind it, or it goes.
8. Dry-run escapes and capped runs never produce GO.
9. Profiles select stages. Never invent or rename a stage.
10. Reports print the commit hash in the header. They never say safe, proven safe, certified,
    covered, audited or guaranteed. An unsigned report says it is unsigned.

Where code and these rules disagree, the rules win. Fix the code, or change the rule with Brad.

## Vocabulary

- The product is a "smart contract audit" or "audit". Never "security review" for an audit.
  Never "audited", "fully audited", "audit-certified", "certified safe".
- An audit is not a warranty, certification or insurance policy.
- OpenCode is how Brad runs HACVSP. Never say AI replaces the auditor.
- HACVSP stands for High Accuracy Contract Verification & Security Pipeline. The README's
  title spells that out, and that is where the long name is written. In prose it is
  "kodr.pro's smart contract audit pipeline", or "a 14-stage gated audit pipeline".
- Say what was checked and by which tool. Never "proven safe". Never "certify" or "certified".
- The person who signs is "the auditor". No titles.
- Say how a thing is used. A sentence that says what a thing is not used for ("not a
  CLI", "does not see") gives the reader nothing to act on. Write what it does.
- No em dashes in anything rendered for a client, and none in files you add or edit.

## Working on the repo

- Branch from `main`. Local commits only. Brad pushes, opens pull requests and merges.
- Never commit secrets or `.env*` files. Never read a `.env` file. `docker/pins.env`, the
  tracked pin file, is the one exception: the pipeline reads it, and a pin change edits it.
  Pin checks run through `hacvsp doctor`.
- Change `SPEC.json` only with Brad's approval, in the same commit as the code that enforces it.
  Then run `make gates`.
- A gate change lands in the same commit as a fixture test that fails on the previous code.
- Nothing of the owner's is deleted outside git. An agent may remove temporary files it made
  itself in the same task. Evidence, engagement data, pins and work directories are never
  deleted: work directories rotate by rename into a timestamped directory. A commit may remove
  a tracked source file that another file supersedes.
- The agent never signs a review, a report, a ratification or a bundle. Signing is a device
  action by a reviewer in `review/REVIEWERS.json`. Test fixtures use public Anvil keys.
- One reader per file. Engagement config through `lib/hacvsp/engagement.py`, ledger through
  `lib/hacvsp/ledger.py`, evidence through the run accessor.

## AiWrangler

- Its config, ground-truth corpus and state live in this repository, untracked:
  `aiwrangler.config.json`, `corpus/`, `.aiwrangler/`. They are gitignored on purpose. Never
  commit them. Change the corpus only with Brad.
- Run `wrangler_config` first. If the corpus is not `hacvsp`, stop and tell Brad.
- Run `wrangler_plan` before writing code and `wrangler_check` before declaring done.
- Decided with Brad, not built yet: an engagement has its own corpus, `hacvsp acks` exports its
  acknowledgements, and the Stage 13 gate requires none to be open. Today the repository's corpus
  and ledger are the only ones, and the Stage 13 gate does not read them.
- Semantic egress is off inside an engagement unless the client allowed it.

## Checks before you stop

```bash
make test            # unit tests and gate fixtures. Needs no Docker and no Foundry.
make verify          # pipeline against SPEC.json.
make brand           # the retired words and phrases, in the files git knows.
./bin/hacvsp gates | diff - gates.json   # gates.json is what SPEC.json derives. No output is good.
git status --short   # only the files you meant to change.
```

`make brand` exits non-zero while retired wording is left in files the rename work has not
reached (101 lines when the check was added, 95 after the documentation commit beside
it). Fix every hit your change caused before stopping, and report the count you leave.

One check is decided and not built: `verify` failing on a stale `gates.json`. The `diff`
line stands in for it.
