# HACVSP tools image: every version, and the hash of every artifact its publisher
# gives one for, from docker/pins.env. Solhint and its 95 packages are locked in
# docker/solhint/. The pinned solc is copied to where Mythril and forge look for a
# compiler, so that neither downloads one. Every file this file adds is root's (see
# Node tooling below).
# syntax=docker/dockerfile:1.7
# Build: docker compose --env-file docker/pins.env -f docker/compose.yaml build tools

ARG TOOLS_BASE=python:3.11-bookworm@sha256:815dd89cd46d15d8677cb9ab1101450d5af2a103c2735577ade547b1735416ab
FROM ${TOOLS_BASE}

ARG SOLC_VERSION=0.8.38
ARG SOLC_COMMIT=commit.1835d247
ARG SOLC_SHA256=UNPINNED
ARG Z3_VERSION=5.5.0
ARG Z3_SHA256=UNPINNED
ARG FOUNDRY_VERSION=v1.9.0
ARG FOUNDRYUP_SHA256=UNPINNED
ARG SLITHER_VERSION=0.11.6
ARG CRYTIC_COMPILE_VERSION=0.4.2
ARG SOLHINT_VERSION=6.2.5
ARG NODE_VERSION=v26.15.0
ARG NODE_SHA256=UNPINNED
ARG ECHIDNA_VERSION=2.4.0
ARG ECHIDNA_SHA256=UNPINNED
ARG MEDUSA_VERSION=1.5.1
ARG MEDUSA_SHA256=UNPINNED
ARG MYTHRIL_VERSION=0.24.8
ARG HEVM_VERSION=0.58.0
ARG HEVM_SHA256=UNPINNED
ARG SCRIBBLE_VERSION=0.7.10
ARG GAMBIT_VERSION=1.0.6
ARG GAMBIT_SHA256=UNPINNED
ARG COSIGN_VERSION=3.1.4
ARG COSIGN_SHA256=UNPINNED
ARG SYFT_VERSION=1.57.0
ARG SYFT_SHA256=UNPINNED
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256=UNPINNED

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      git curl xz-utils jq ca-certificates gnupg build-essential \
      libssl-dev pkg-config nodejs npm; \
    rm -rf /var/lib/apt/lists/*

# Container git must accept host-owned engagement checkouts (uid mismatch)
RUN git config --global --add safe.directory '*'

# --- solc (static binary, sha256-pinned from binaries.soliditylang.org) ------
RUN set -eux; \
    curl -fsSL \
      "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v${SOLC_VERSION}+${SOLC_COMMIT}" \
      -o /usr/local/bin/solc; \
    if [ "${SOLC_SHA256}" != "UNPINNED" ]; then \
      echo "${SOLC_SHA256}  /usr/local/bin/solc" | sha256sum -c -; \
    else echo "!! WARN: solc artifact UNPINNED: run make pin"; fi; \
    chmod +x /usr/local/bin/solc; \
    solc --version

# --- z3 (the wheel of its release, sha256-pinned): the solver solc's SMTChecker
#     looks for on the path as `z3`. z3 5.5.0's Linux binary needs glibc 2.43 and
#     bookworm has 2.36, so the wheel goes into its own venv instead. The wheel
#     carries the executable as a data file, which lands in the venv's bin/, and
#     that is linked onto the path. pip installs a wheel only under its whole
#     name, so the file keeps it.
RUN set -eux; \
    WHEEL="z3_solver-${Z3_VERSION}.0-py3-none-manylinux_2_27_x86_64.whl"; \
    curl -fsSL "https://github.com/Z3Prover/z3/releases/download/z3-${Z3_VERSION}/${WHEEL}" \
      -o "/tmp/${WHEEL}"; \
    if [ "${Z3_SHA256}" != "UNPINNED" ]; then \
      echo "${Z3_SHA256}  /tmp/${WHEEL}" | sha256sum -c -; \
    else echo "!! WARN: z3 UNPINNED: run make pin"; fi; \
    python3 -m venv /opt/venv-z3; \
    /opt/venv-z3/bin/pip install --no-cache-dir --no-index "/tmp/${WHEEL}"; \
    test -x /opt/venv-z3/bin/z3; \
    ln -s /opt/venv-z3/bin/z3 /usr/local/bin/z3; \
    z3 --version

# --- Foundry (foundryup bootstrap + pinned stable release) --------------------
# NOTE: foundry.paradigm.xyz is now the foundryup *bootstrap*: it installs only
# the foundryup tool. The pinned toolchain comes from `foundryup --install`.
RUN set -eux; \
    curl -fsSL https://foundry.paradigm.xyz -o /tmp/foundryup.sh; \
    if [ "${FOUNDRYUP_SHA256}" != "UNPINNED" ]; then \
      echo "${FOUNDRYUP_SHA256}  /tmp/foundryup.sh" | sha256sum -c -; \
    else echo "!! WARN: foundryup UNPINNED: run make pin"; fi; \
    bash /tmp/foundryup.sh; \
    export PATH="/root/.foundry/bin:${PATH}"; \
    foundryup --install "${FOUNDRY_VERSION}"; \
    test -x /root/.foundry/bin/forge; \
    test -x /root/.foundry/bin/cast; \
    test -x /root/.foundry/bin/anvil; \
    ln -s /root/.foundry/bin/forge /usr/local/bin/forge; \
    ln -s /root/.foundry/bin/cast  /usr/local/bin/cast; \
    ln -s /root/.foundry/bin/anvil /usr/local/bin/anvil; \
    forge --version

# --- Python tooling (isolated venvs: mythril's pinned legacy deps conflict
#     with slither's modern dependency tree, so each analyzer gets its own env) --
RUN set -eux; \
    python3 -m venv /opt/venv-slither; \
    /opt/venv-slither/bin/pip install --no-cache-dir "slither-analyzer==${SLITHER_VERSION}"; \
    python3 -m venv /opt/venv-mythril; \
    /opt/venv-mythril/bin/pip install --no-cache-dir "mythril==${MYTHRIL_VERSION}"; \
    ln -s /opt/venv-slither/bin/slither /usr/local/bin/slither; \
    for extra in /opt/venv-slither/bin/slither-*; do ln -s "$extra" /usr/local/bin/; done; \
    ln -s /opt/venv-mythril/bin/myth /usr/local/bin/myth; \
    ln -s /opt/venv-mythril/bin/mythril /usr/local/bin/mythril || true; \
    slither --version; myth version || true

# --- The compiler, where Mythril and forge look for one. Each looks for a compiler
#     by version and downloads one where it finds none: Mythril (py-solc-x 1.1.1) in
#     /root/.solcx, forge in /root/.svm/<version>/. Neither checks what it downloads
#     against SOLC_SHA256, and a Mythril that cannot download one reports an empty
#     analysis with exit 0. So the verified binary above is copied to both places.
#     The build stops unless each copy names the pinned version and Mythril's
#     py-solc-x lists it. The step runs with no network, so the forge build at its
#     end can succeed only with the compiler that is already here. forge prints
#     nothing when it installs a compiler, so what it logs would be no evidence.
RUN --network=none set -eux; \
    mkdir -p /root/.solcx "/root/.svm/${SOLC_VERSION}"; \
    cp /usr/local/bin/solc "/root/.solcx/solc-v${SOLC_VERSION}"; \
    cp /usr/local/bin/solc "/root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}"; \
    "/root/.solcx/solc-v${SOLC_VERSION}" --version | grep "Version: ${SOLC_VERSION}+${SOLC_COMMIT}"; \
    "/root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}" --version | grep "Version: ${SOLC_VERSION}+${SOLC_COMMIT}"; \
    /opt/venv-mythril/bin/python -c "import solcx; assert [str(v) for v in solcx.get_installed_solc_versions()] == ['${SOLC_VERSION}']"; \
    mkdir -p /tmp/compiler-check/src; \
    printf 'pragma solidity ^0.8.0;\ncontract CompilerCheck {}\n' > /tmp/compiler-check/src/CompilerCheck.sol; \
    printf '[profile.default]\nsrc = "src"\nsolc_version = "%s"\n' "${SOLC_VERSION}" > /tmp/compiler-check/foundry.toml; \
    (cd /tmp/compiler-check && forge build --force > /tmp/compiler-check.log 2>&1); \
    grep -q "Compiler run successful" /tmp/compiler-check.log; \
    if [ "${SOLC_SHA256}" != "UNPINNED" ]; then \
      echo "${SOLC_SHA256}  /root/.svm/${SOLC_VERSION}/solc-${SOLC_VERSION}" | sha256sum -c -; \
    fi; \
    rm -rf /tmp/compiler-check /tmp/compiler-check.log

# --- crytic-compile (echidna 2.4.0 will not run without it, and it is medusa's
#     other compilation platform. Its own venv and an explicit version, as the
#     two analyzers above have) --
RUN set -eux; \
    python3 -m venv /opt/venv-crytic; \
    /opt/venv-crytic/bin/pip install --no-cache-dir "crytic-compile==${CRYTIC_COMPILE_VERSION}"; \
    ln -s /opt/venv-crytic/bin/crytic-compile /usr/local/bin/crytic-compile; \
    crytic-compile --version

# --- Node tooling (npm, version-pinned) ---------------------------------------
# npm and tar, run as root, keep the owner recorded inside what they unpack, and
# a tarball can name any number (eth-scribble's name 1799927188). A file owned
# outside a daemon's range of IDs makes the image impossible to unpack on a
# rootless daemon. So every npm install below ends by handing its files to
# root, and every tar below runs --no-same-owner. (In a rootless build npm
# warns, for each such owner, that it cannot apply it. The chown is what stays.)
RUN set -eux; \
    npm install -g "eth-scribble@${SCRIBBLE_VERSION}"; \
    chown -R 0:0 /usr/local/lib/node_modules; \
    scribble --version

# --- Node for solhint (the official linux-x64 tarball, sha256-pinned like the
#     binaries below). solhint 6.2.5 needs Node 20 or newer. Debian bookworm's
#     is 18.20.4, which eth-scribble keeps: nothing else changes, because
#     solhint starts on this Node through the launcher written further down.
RUN set -eux; \
    curl -fsSL "https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-x64.tar.xz" \
      -o /tmp/node.tar.xz; \
    if [ "${NODE_SHA256}" != "UNPINNED" ]; then \
      echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c -; \
    else echo "!! WARN: node UNPINNED: run make pin"; fi; \
    mkdir -p /opt/node; \
    tar --no-same-owner -xJf /tmp/node.tar.xz -C /opt/node --strip-components=1; \
    /opt/node/bin/node --version

# --- Solhint, Stage 3's linter. It took the place of Aderyn, which Cyfrin
#     retired on 2026-11-13, withdrawing its release binaries. Installed by the
#     pinned Node's npm with `npm ci`, from the lock in docker/solhint/, which
#     names all 95 packages and the hash of each. That npm is a script that
#     starts with whatever node comes first on the path, so the path is set
#     here first: otherwise it runs on Debian's Node 18, which it does not
#     support. The launcher starts solhint on the pinned Node, and the build
#     stops unless it answers with the pinned version.
COPY docker/solhint/package.json docker/solhint/package-lock.json /opt/solhint/
RUN set -eux; \
    export PATH="/opt/node/bin:${PATH}"; \
    test "$(command -v node)" = /opt/node/bin/node; \
    /opt/node/bin/npm ci --prefix /opt/solhint --no-audit --no-fund; \
    chown -R 0:0 /opt/solhint; \
    printf '%s\n' '#!/bin/sh' 'exec /opt/node/bin/node /opt/solhint/node_modules/solhint/solhint.js "$@"' > /usr/local/bin/solhint; \
    chmod 0755 /usr/local/bin/solhint; \
    test "$(solhint --version)" = "${SOLHINT_VERSION}"

# --- Prebuilt release binaries (sha256-pinned when frozen) ---------------------

# Gambit (prebuilt linux binary)
RUN set -eux; \
    curl -fsSL \
      "https://github.com/Certora/gambit/releases/download/v${GAMBIT_VERSION}/gambit-linux-v${GAMBIT_VERSION}" \
      -o /usr/local/bin/gambit; \
    if [ "${GAMBIT_SHA256}" != "UNPINNED" ]; then \
      echo "${GAMBIT_SHA256}  /usr/local/bin/gambit" | sha256sum -c -; \
    else echo "!! WARN: gambit UNPINNED: run make pin"; fi; \
    chmod +x /usr/local/bin/gambit; \
    gambit --version || true

# hevm (symbolic execution of forge tests; argotorg fork, halmos successor)
RUN set -eux; \
    curl -fsSL \
      "https://github.com/argotorg/hevm/releases/download/release/${HEVM_VERSION}/hevm-x86_64-linux" \
      -o /usr/local/bin/hevm; \
    if [ "${HEVM_SHA256}" != "UNPINNED" ]; then \
      echo "${HEVM_SHA256}  /usr/local/bin/hevm" | sha256sum -c -; \
    else echo "!! WARN: hevm UNPINNED: run make pin"; fi; \
    chmod +x /usr/local/bin/hevm; \
    hevm --help > /dev/null

# Echidna
RUN set -eux; \
    curl -fsSL \
      "https://github.com/crytic/echidna/releases/download/v${ECHIDNA_VERSION}/echidna-${ECHIDNA_VERSION}-x86_64-linux.tar.gz" \
      -o /tmp/echidna.tar.gz; \
    if [ "${ECHIDNA_SHA256}" != "UNPINNED" ]; then \
      echo "${ECHIDNA_SHA256}  /tmp/echidna.tar.gz" | sha256sum -c -; \
    else echo "!! WARN: echidna UNPINNED: run make pin"; fi; \
    tar --no-same-owner -xzf /tmp/echidna.tar.gz -C /tmp; \
    install -m 0755 /tmp/echidna /usr/local/bin/echidna; \
    echidna --version

# Medusa
RUN set -eux; \
    curl -fsSL \
      "https://github.com/crytic/medusa/releases/download/v${MEDUSA_VERSION}/medusa-linux-x64.tar.gz" \
      -o /tmp/medusa.tar.gz; \
    if [ "${MEDUSA_SHA256}" != "UNPINNED" ]; then \
      echo "${MEDUSA_SHA256}  /tmp/medusa.tar.gz" | sha256sum -c -; \
    else echo "!! WARN: medusa UNPINNED: run make pin"; fi; \
    tar --no-same-owner -xzf /tmp/medusa.tar.gz -C /tmp; \
    install -m 0755 /tmp/medusa /usr/local/bin/medusa; \
    medusa --help > /dev/null

# Cosign
RUN set -eux; \
    curl -fsSL \
      "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64" \
      -o /usr/local/bin/cosign; \
    if [ "${COSIGN_SHA256}" != "UNPINNED" ]; then \
      echo "${COSIGN_SHA256}  /usr/local/bin/cosign" | sha256sum -c -; \
    else echo "!! WARN: cosign UNPINNED: run make pin"; fi; \
    chmod +x /usr/local/bin/cosign; \
    cosign version

# Syft
RUN set -eux; \
    curl -fsSL \
      "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
      -o /tmp/syft.tar.gz; \
    if [ "${SYFT_SHA256}" != "UNPINNED" ]; then \
      echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c -; \
    else echo "!! WARN: syft UNPINNED: run make pin"; fi; \
    tar --no-same-owner -xzf /tmp/syft.tar.gz -C /tmp; \
    install -m 0755 /tmp/syft /usr/local/bin/syft; \
    syft version

# Trivy
RUN set -eux; \
    curl -fsSL \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      -o /tmp/trivy.tar.gz; \
    if [ "${TRIVY_SHA256}" != "UNPINNED" ]; then \
      echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c -; \
    else echo "!! WARN: trivy UNPINNED: run make pin"; fi; \
    tar --no-same-owner -xzf /tmp/trivy.tar.gz -C /tmp; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    trivy --version

ENV PATH="/root/.foundry/bin:${PATH}"
WORKDIR /engagement
ENTRYPOINT ["/bin/bash"]
