# HACVSP Operations Guide

**HACVSP v0.2.0: kodr.pro's smart contract audit pipeline**
Workstation: `/home/kodr/Audits/hacvsp` (override with `HACVSP_ROOT`).

## 1. First-time setup (per machine)

```bash
cd $HACVSP_ROOT
make doctor         # expect: DOCTOR: GO. It needs the two images docker/pins.env names,
                    # and `cast` 1.9.0 on the PATH: Foundry 1.9.0, the version pins.env pins.
make verify         # pipeline <-> SPEC.json concordance: GO
make test           # custom-tool unit tests and gate fixtures
```

The two images come either way. An exported image, loaded with
`docker load`, keeps the id it was built with, so it is used as it is when
`docker/pins.env` already names that id. An image built here with `make build`
gets a new id: set `TOOLS_IMAGE_DIGEST` and `KONTROL_IMAGE_DIGEST` in
`docker/pins.env` to what `docker image inspect <image> --format '{{.Id}}'`
prints, then run `make doctor` again. The tools image builds on a rootful or a
rootless daemon.

`make pin` fills in the hashes that are still `UNPINNED` and leaves a value
that is already set, an image digest among them. While a pin is `UNPINNED`,
`doctor` is NO_GO and stages refuse to run. `./docker/pin.sh --force` rewrites
every pin, the base image digests and the foundryup hash among them: read what
it prints before you commit its result.

## 2. Developing a new contract (workstation flow)

```bash
hacvsp init MyProtocol --dir ~/dev/MyProtocol     # or /hacvsp-init MyProtocol
cd ~/dev/MyProtocol
# pin deps, write contracts, wire test suites (see its README)
git add -A && git commit -m "feat: initial"
hacvsp audit ~/dev/MyProtocol --name myprotocol   # local path is fine
```

## 3. Auditing a repo (engagement flow)

```bash
hacvsp audit https://github.com/client/protocol --commit <sha> --name <slug>
$EDITOR engagements/<slug>/intake.md              # answer with the client
$EDITOR engagements/<slug>/engagement.json        # mirror applicability
hacvsp corpus --engagement <slug>                 # the engagement's AiWrangler config and corpus
hacvsp stage 1 --engagement <slug>                # ... through stage 7
hacvsp status --engagement <slug>
hacvsp findings --engagement <slug>         # the triage inbox, from the sealed runs
hacvsp register --engagement <slug>         # every finding, with its status and commits
# the auditor, when a suppression or an exception is in play (see "Signing"):
hacvsp sign ratifications --engagement <slug> --wallet account --account <keystore-name>
hacvsp stage 8 --engagement <slug>
hacvsp stage 9 --engagement <slug> --detach       # overnight runner
hacvsp stage 10 --engagement <slug> --detach
hacvsp stage 11 --engagement <slug>
hacvsp stage 12 --engagement <slug> --detach
# stage 13: /hacvsp-signoff (the auditor's lane)
hacvsp stage 14 --engagement <slug>               # evidence bundle; its manifest digest signed
```

The `/audit` command automates this conversationally.

### The engagement's own repository and corpus

`hacvsp audit` makes the engagement a git repository of its own, on `main`, and the
pipeline commits nothing in it. Its ignore file keeps out the client's checkout, the
secrets, AiWrangler's own state, and the pipeline's work copies and logs. AiWrangler's
check measures what is uncommitted in that repository.

AiWrangler loads the nearest `aiwrangler.config.json` at or above the directory it is
given. Each engagement carries its own, so a check run in it never loads this
repository's config or the user's, each another corpus with egress on.
`hacvsp corpus --engagement <slug>` writes that config and the engagement's corpus under
`aiwrangler/`: the scope, what the audit is held to, its rulings, its open questions and
its plan, each from the engagement's own files (`engagement.json`, `intake.md`,
`governance/`, `GATE_LEDGER.json`) and from `SPEC.json`. Run it again after any of those
changes, and before a check, since a check reads what is uncommitted.

Third-party egress is the client's to allow. `engagement.json` records it
(`client.allows_third_party_egress`, false when nothing is said) and the config takes it
from there, so the two cannot drift without `hacvsp acks` saying so. With it off,
AiWrangler's semantic battery does not run: a check is degraded for that one reason and
reports deterministic findings only.

### The findings and the register

`hacvsp findings --engagement <slug>` is the triage inbox, and `hacvsp register` the whole
register; both take `--json`. For each stage that reports findings (3, 4, 9, 11 and 12)
they follow the ledger to the latest sealed run and read it through the seal with the
readers the gates use, so the register and the verdicts read the same files the same way.
A finding's id is stable across commits where the tools allow it. Its status is `open`
until `governance/suppressions.json` or `governance/EXCEPTIONS.json` names it (`entered`;
whether the auditor ratified that is `hacvsp pending`'s question), `fixed` when an earlier
run held it and the latest does not, with the commits it was seen at and gone by, `stale`
when the stage's latest verdict is for another commit than the pinned one, and `error`
when the latest run cannot be read. Stage 7 seals no coverage summary, so it lists none.

### Where a stage runs

Before a stage that runs tools (1 to 12) starts, the CLI copies the pinned
commit into `engagements/<slug>/work/<run_id>/` and runs the stage in that
copy. The clone under `target/` is mounted read-only, and the CLI compares it
before and after the run: a run after which it differs is NO_GO. Each run
keeps its own copy, with what the stage kept beside it under
`work/scratch/<run_id>/`. When the CLI stops with `the client checkout is not
clean`, `git -C engagements/<slug>/target status` names what changed in the
clone. For a repository whose project is one directory of it, `hacvsp audit
--subdir <directory>` makes that directory the one the stages run in.

Two stages have a network. Stage 1 (trivy's database, npm audit, cargo audit)
and Stage 7 (the fork RPC) need one. Every other stage runs with
`network_mode: none`. Stage 12's image carries every compiler `docker/pins.env`
lists where its forge looks (`docker/kontrol.Dockerfile`), so a build naming one
it does not carry fails there.
The engagement's `.env` reaches Stage 7's container alone, and it is where
`HACVSP_FORK_RPC` comes from: the variable is read from that file, not from the
shell. A tool in another stage that wants the network has an unpinned dependency,
which is a finding, not a requirement. The run's tuning (`HACVSP_INV_RUNS`,
`HACVSP_INV_DEPTH`, `HACVSP_MUTATION_LIMIT`) is not in that file: it comes from
the shell that runs `hacvsp stage`, and the run records it.

### Signing

Signing is the auditor's act, on the auditor's device or with the auditor's keystore.
`hacvsp sign` builds the typed data from the engagement's own files, writes it under
`signatures/`, and hands it to `cast wallet sign` with the wallet named by `--wallet`:
`ledger`, `trezor`, `browser`, or `account` with `--account <name>` for a keystore under
`~/.foundry/keystores` (`cast wallet import <name> --interactive` makes one, and asks for
its password when it signs). `cast` keeps the terminal. Afterwards the command says who
signed, by asking `cast` about every registered auditor, and prints the `cast` command
that verifies the signature again. A signature by anyone else in `review/REVIEWERS.json`
is kept, named, and refused: no gate takes it.

`hacvsp sign ratifications` covers every valid entry of `governance/suppressions.json`
and `governance/EXCEPTIONS.json` for the pinned commit, through the digest of their
entries. Sign it once they are as they will stay: an entry added, changed or removed
afterwards changes the digest, and the ratification covers nothing then. The gate of every
stage that can honour a suppression or an exception reads this one signature.

Before the sign-off, `hacvsp acks --engagement <slug>` writes
`review/aiwrangler-acks.json` from the engagement's own AiWrangler ledger,
`.aiwrangler/ledger.jsonl`: every check and every acknowledgement, the latest check
with its findings and what is still open, and a seal of the files that check listed.
The sign-off binds the digest of that file (`aiwranglerAcks`). Run it after the last
`wrangler_check` on the engagement's work, and sign after it.

Stage 13's gate requires that file, and judges the trail it exports. The file must equal
what the ledger derives. Where the client has not allowed third-party egress, the latest
check must be degraded for egress alone and must have raised no finding of any severity,
and the verdict and the report say the triage was checked by the deterministic gates only.
Where the client has allowed it, the latest check must not be degraded, must have examined
at least one file, and must have passed or have every review and human finding acknowledged.
In both, every uncommitted file of the engagement must be listed by that check or written
by the pipeline itself: commit work at each milestone, leave the last of it uncommitted
until after the sign-off, and change nothing after `hacvsp acks`. `engagement.json` can
waive the rule (`applicability.agent_triage: false`); the export, the verdict and the
report then say the triage was not checked.

## 4. Laptop <-> server (overnight tier)

Engagements are plain files; git is the transport:

```bash
# laptop
git -C $HACVSP_ROOT push origin main
# server
git -C $path/to/hacvsp pull && make doctor        # the images, as in section 1
hacvsp stage 10 --engagement <slug> --detach
hacvsp logs 10 --engagement <slug>        # tail progress anytime
hacvsp gate 10 --engagement <slug>        # after completion
git add engagements/<slug> && git commit -m "engagement(<slug>): stage 10 evidence"
# laptop
git pull && hacvsp status --engagement <slug>
```

Requirements on the server: docker, git, python3. Nothing else.

## 5. Re-running and history

- Verdicts are append-only; the latest per stage is authoritative.
- `hacvsp gate N` re-evaluates without re-running tools (after fixes).
- `hacvsp stage N --force` bypasses ordering and is recorded in the verdict.
- Each run keeps its own copy of the pinned commit under `work/<run_id>/`. A
  copy the CLI could not complete stays as `work/<run_id>.incomplete-<time>/`.

## 6. Publishing the audit

The engagement directory minus `target/`, `repo/`, `work/` and `.env` is the public audit repo:
`AUDIT_REPORT.md`, `artifacts/`, `signatures/`, `review/`, ledger,
logs. Push it. Stage 14 assembles `artifacts/bundle-manifest.json` and appends the report's
provenance statement to `artifacts/provenance.intoto.jsonl`; the auditor
signs it with `hacvsp sign bundle --engagement <slug> --wallet ...`, writing
`signatures/bundle-attestation.eip712.json` and `signatures/bundle-attestation.sig`.
The gate holds that statement to the report, to the pinned commit and to the ledger, so
after any stage runs again, run Stage 14 again and sign again before `hacvsp gate 14`.

## 7. Maintenance

- Tool version bumps = spec changes: edit SPEC.json + pins.env together;
  `make gates` regenerates gates.json; `make verify` must stay GO.
- A Dockerfile change: `make build`, then the two image digests as in section 1,
  `make doctor`, and commit `docker/pins.env` together with the Dockerfile.
- Solhint's packages are locked in `docker/solhint/`. To move them, generate
  the lock again with the pinned Node's npm (`npm install --package-lock-only`)
  and rebuild.
- solc is in the tools image as every compiler `SOLC_VERSIONS` in
  `docker/pins.env` lists, each the release's own build, checked against its
  `SOLC_<version>_SHA256`. The first listed (`SOLC_VERSION`) is at
  `/usr/local/bin/solc`; each is where Mythril and forge look for a compiler,
  `/root/.solcx/solc-v<version>` and `/root/.svm/<version>/solc-<version>`. To
  carry another compiler, add its version to `SOLC_VERSIONS` there, with a
  `SOLC_<version>_COMMIT` line and a `SOLC_<version>_SHA256` line, and its
  version to `pinned_tool_versions.solc` in SPEC.json, in the same order. The
  build checks every tool against each carried compiler and stops if one cannot
  follow it (`docker/compiler-check/README.md`).
- z3 and Node are artifacts with hashes in `docker/pins.env`, as solc is. z3
  5.5.0 goes in as the wheel of its release: its Linux binary needs glibc 2.43
  and bookworm has 2.36.
- Custom tools are stdlib-Python with unit tests: `make test`.
- `make brand` lists every line that still holds a retired word or phrase.

## 8. Troubleshooting

**`apt-get update` all-`Ign` / `Unable to locate package` during `make build`,
or `Temporary failure in name resolution` in stage containers.**
Hosts running Tailscale (MagicDNS) hand Docker containers resolvers that never
answer from the docker bridge: container DNS fails completely while the host
works. HACVSP mitigates both sides in `docker/compose.yaml`:
- builds run with `network: host` (downloads use host DNS; each artifact's
  hash is checked against `docker/pins.env` during the build, which is what
  makes the result the same whatever network the build ran on)
- the stage containers that have a network, Stages 1 and 7, pin
  `dns: [1.1.1.1, 9.9.9.9]`; the other twelve run with `network_mode: none` and
  need no resolver
The cleaner global fix (all containers, no per-project config) is
`/etc/docker/daemon.json`: `{"dns": ["1.1.1.1", "9.9.9.9"]}` + daemon restart.

**A host where Docker's containers run as another uid than the CLI.** `hacvsp doctor`
detects it: a container of the tools image writes one file, and doctor reads who owns
it. `stat -c %u engagements/<slug>/artifacts/runs/*/*` shows the same on what earlier
runs wrote. Such a container can write only into a directory open to that uid, and two
settings give it those:
1. Start the CLI from a shell with `umask 0` (`umask 0` in the profile of the user
   that runs it). Each run's directory, its copy of the checkout and its scratch
   directory are made under the shell's umask. Doctor fails before a stage when the
   umask closes them, and says which uid the containers write as.
2. Once, after `hacvsp audit`: `chmod a+rwX engagements/<slug>
   engagements/<slug>/artifacts`. The engagement is copied from
   `engagements/_template/` and keeps that directory's modes, and Stage 14 writes
   `AUDIT_REPORT.md` and the bundle manifest there. `hacvsp audit` prints this line
   on such a host, and `hacvsp stage 14` stops before it makes a run record, naming
   the directories and the command, until it has been run.

A `chmod` run after a stage reaches the directories that stage made: the next
run makes its own, under the umask. Before stage 12 the CLI widens the
permissions of the run directory and of the copy itself, because Kontrol runs
as the image's uid 1010.

**`resolve <path> lstat ... docker/docker: no such file`**: compose invoked
without `--project-directory` (paths resolve against the compose file's own
directory). All hacvsp/Makefile invocations pass it; keep it that way.

**Kontrol base digest fails to resolve at build**: drop the `@sha256:` suffix
from `KONTROL_BASE` in compose and verify via `docker image inspect
RepoDigests` recorded by `make pin` instead (doctor enforces it equally).
