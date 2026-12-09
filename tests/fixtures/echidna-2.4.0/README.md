# echidna 2.4.0: why there is no capture

`Echidna 2.4.0`, the version `docker/pins.env` pins. The tarball is the one
`docker/hacvsp-tools.Dockerfile` downloads, `echidna-2.4.0-x86_64-linux.tar.gz`
from the `v2.4.0` release, and its sha256 matched `ECHIDNA_SHA256` before anything
ran. It produced no report, so there is nothing to read a shape from.

`without-crytic-compile.txt` is what it says for every input tried: a Solidity
file with the scaffold's config, the same with `--solc-args`, and a directory
holding a solc combined-JSON export. It exits 1 and writes nothing on stdout:

    crytic-compile not installed or not found in PATH.

So echidna 2.4.0 will not run without crytic-compile on the PATH. By `docker/hacvsp-tools.Dockerfile`,
the tools image has crytic-compile only inside the slither virtualenv, as a
dependency of `slither-analyzer`, and links `slither` and `slither-*` into the
path but not `crytic-compile`. The image was not run to confirm that.

Until echidna runs and its `--format json` output is captured, the Stage 10 gate
refuses an intake that declares it.
