# HACVSP Kontrol image: EVM-level theorem proving (Stage 12).
# Base is Runtime Verification's official Kontrol image, tag+digest pinned via
# docker/pins.env (BASE_KONTROL_TAG + BASE_KONTROL_DIGEST, Docker Hub API).
# Every compiler docker/pins.env lists is installed from that file's own table where
# this image's forge looks for one, and the build ends by showing forge, kontrol build
# and kontrol prove at work with every listed compiler.
# syntax=docker/dockerfile:1.7
# Build: docker compose --env-file docker/pins.env -f docker/compose.yaml build kontrol

ARG KONTROL_BASE=runtimeverificationinc/kontrol:ubuntu-jammy-1.0.255@sha256:858f004144d61b005997f56bb8b7cd15673850286c96e0e5ec0502d9c9a9e204
FROM ${KONTROL_BASE}

USER root
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends git curl jq ca-certificates; \
    rm -rf /var/lib/apt/lists/*

ARG FORGE_STD_COMMIT=UNPINNED

# --- solc: every compiler docker/pins.env lists (SOLC_VERSIONS), installed by the tools
#     image's installer (docker/compiler-check/install_compilers.sh): each the release's
#     own build, stopped unless its sha256 is the pin's and unless the binary prints the
#     version it is listed by. This image's forge (1.5.1) looks in /home/user/.svm/<v>/ and,
#     finding none there, fetches the release list and the compiler at run time. The copies
#     go where it looks, owned by the account the stage runs as (uid 1010), and the default
#     (SOLC_VERSION) on the PATH. The pin file and the installer are mounted for this step
#     and are in no layer. ---
RUN --mount=type=bind,source=docker/pins.env,target=/tmp/hacvsp-pins.env \
    --mount=type=bind,source=docker/compiler-check/install_compilers.sh,target=/tmp/install_compilers.sh \
    set -eux; \
    bash /tmp/install_compilers.sh /tmp/hacvsp-pins.env /tmp/stage; \
    install -d -m 0755 -o 1010 -g 1010 /home/user/.svm; \
    cp -r /tmp/stage/root/.svm/. /home/user/.svm/; \
    chown -R 1010:1010 /home/user/.svm; \
    install -m 0755 /tmp/stage/usr/local/bin/solc /usr/local/bin/solc; \
    rm -rf /tmp/stage; \
    solc --version; \
    ls /home/user/.svm

# --- forge-std for the compiler check, at FORGE_STD_COMMIT: the check project's tests
#     import forge-std's Test, and the image has none. The clone is kept in the builder's
#     cache, which is in no layer. The build stops while the pin is UNPINNED, and when
#     forge-std has no commit with that name. A commit names its content. ---
RUN --mount=type=cache,target=/forge-std set -eux; \
    test "${FORGE_STD_COMMIT}" != "UNPINNED" \
      || { echo "!! FORGE_STD_COMMIT is UNPINNED: the compiler check needs forge-std at a pinned commit"; exit 1; }; \
    if [ ! -d /forge-std/.git ]; then rm -rf /forge-std/* /forge-std/.git; git clone -q https://github.com/foundry-rs/forge-std /forge-std; fi; \
    git -C /forge-std fetch -q origin; \
    git -C /forge-std checkout -q --detach "${FORGE_STD_COMMIT}" \
      || { echo "!! forge-std has no commit ${FORGE_STD_COMMIT}"; exit 1; }; \
    test "$(git -C /forge-std rev-parse HEAD)" = "${FORGE_STD_COMMIT}"

# foundry/kontrol binaries are preinstalled in the base image and on PATH.
# NOTE: kontrol is a pip --user install under /home/user and ONLY works as the
# base image's `user` account (uid 1010); as root the vendored typing.py
# shadows the stdlib and every invocation tracebacks.
ENV HOME=/home/user
USER root
RUN git config --global --add safe.directory '*' && \
    su user -c 'git config --global --add safe.directory "*"'
USER user
RUN kontrol version || true

# --- The compiler check the plan asks for (D63): forge, kontrol build and kontrol prove
#     against every compiler the pin carries, on the project in docker/compiler-check/, as
#     the account the stage runs as, with no network, the last two read through the
#     pipeline's own reader (lib/, mounted for this step alone). Its README says what each
#     check refuses. The pin file, the project, lib/ and forge-std are in no layer. ---
RUN --network=none \
    --mount=type=bind,source=docker/pins.env,target=/tmp/hacvsp-pins.env \
    --mount=type=bind,source=docker/compiler-check,target=/compiler-check \
    --mount=type=bind,source=lib,target=/hacvsp-lib \
    --mount=type=cache,target=/forge-std \
    set -eux; \
    HACVSP_LIB=/hacvsp-lib bash /compiler-check/prove-all.sh /tmp/hacvsp-pins.env prove-kontrol.sh

WORKDIR /engagement
ENTRYPOINT ["/bin/bash"]
