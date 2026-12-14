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
hacvsp stage 1 --engagement <slug>                # ... through stage 7
hacvsp status --engagement <slug>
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

## 6. Publishing the audit

The engagement directory minus `target/` and `.env` is the public audit repo:
`AUDIT_REPORT.md`, `artifacts/`, `signatures/`, `review/`, ledger,
logs. Push it. Stage 14 assembles `artifacts/bundle-manifest.json`; the auditor
signs it with `hacvsp sign bundle --engagement <slug> --wallet ...`, writing
`signatures/bundle-attestation.eip712.json` and `signatures/bundle-attestation.sig`.

## 7. Maintenance

- Tool version bumps = spec changes: edit SPEC.json + pins.env together;
  `make gates` regenerates gates.json; `make verify` must stay GO.
- A Dockerfile change: `make build`, then the two image digests as in section 1,
  `make doctor`, and commit `docker/pins.env` together with the Dockerfile.
- Solhint's packages are locked in `docker/solhint/`. To move them, generate
  the lock again with the pinned Node's npm (`npm install --package-lock-only`)
  and rebuild.
- solc is in the tools image at three paths: `/usr/local/bin/solc`, and the copy
  the Dockerfile makes to `/root/.solcx` and `/root/.svm/<version>/`, where
  Mythril and forge look for a compiler. All three come from `SOLC_VERSION` and
  `SOLC_SHA256` in `docker/pins.env`, and the build stops unless each tool finds
  its copy.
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
- runtime stage containers pin `dns: [1.1.1.1, 9.9.9.9]`
The cleaner global fix (all containers, no per-project config) is
`/etc/docker/daemon.json`: `{"dns": ["1.1.1.1", "9.9.9.9"]}` + daemon restart.

**`Permission denied` on `/engagement/artifacts/...` in the first step of a
stage**, on a rootless Docker. The daemon runs as a user of its own, which can
read a `775` directory and not write it. `chmod -R a+rwX engagements/<slug>`,
then run again. The CLI does this itself before stage 12.

**`resolve <path> lstat ... docker/docker: no such file`**: compose invoked
without `--project-directory` (paths resolve against the compose file's own
directory). All hacvsp/Makefile invocations pass it; keep it that way.

**Kontrol base digest fails to resolve at build**: drop the `@sha256:` suffix
from `KONTROL_BASE` in compose and verify via `docker image inspect
RepoDigests` recorded by `make pin` instead (doctor enforces it equally).
