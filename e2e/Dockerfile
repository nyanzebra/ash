# syntax=docker/dockerfile:1
#
# End-to-end image: all ASH daemons and the client in one container, plus the
# test driver. Build from the repository root:
#
#   docker build -f e2e/Dockerfile -t ash-e2e .
#
# NOT YET BUILT OR RUN by the author (no Docker where it was written); the first
# build is the first test, see e2e/README.md.

# ---- build ------------------------------------------------------------------
FROM rust:1-bookworm AS build

# libacl1-dev: access-control links libacl. clang/llvm/libelf/zlib: the same
# set .devcontainer/Dockerfile installs for the eBPF build.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libacl1-dev clang llvm libelf-dev zlib1g-dev pkg-config zstd \
    && rm -rf /var/lib/apt/lists/*

# ebpf/build.rs compiles the kernel programs with nightly (rust-src) and
# bpf-linker. rust-toolchain.toml makes cargo fetch the pinned stable one.
# bpf-linker comes as the upstream prebuilt release: `cargo install` needs a
# matching system LLVM and upstream advises against it. The release has to match
# the nightly's LLVM; both are "latest" here, pin them if that ever drifts.
RUN rustup toolchain install nightly --profile minimal --component rust-src \
    && curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst" \
    | tar --zstd -xp -C /usr/local/cargo/bin \
    && bpf-linker --version

WORKDIR /src
COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release -p authd -p ashd -p ash-priv -p ash-notify -p ash \
    && cargo build --release -p ash-log --bin ash-log-verify \
    && mkdir /out \
    && cp target/release/authd target/release/ashd target/release/ash-priv \
    target/release/ash-notify target/release/ash target/release/ash-log-verify /out/

# ---- run (shared base) ------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# acl: getfacl. passwd: useradd/usermod/groupadd for ash-priv. procps: pgrep.
# sudo: only so that "no way back to root" is a real test, see below.
# bpftool and iproute2 are for the diagnostics printed when a test fails.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libacl1 acl passwd procps python3 sudo iproute2 bpftool strace ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ /usr/local/bin/

# An unprivileged account for the client side, like a user's laptop.
RUN useradd --create-home --shell /bin/sh tester \
    # Every user may sudo without a password. A session user must still not get
    # root: NoNewPrivs has to stop the setuid sudo binary. THIS IS A TEST IMAGE.
    && echo 'ALL ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/e2e \
    && chmod 0440 /etc/sudoers.d/e2e

COPY e2e/ /e2e/
RUN chmod -R a+rX /e2e

# ---- manual: interactive shell for poking around -----------------------------
#   docker build -f e2e/Dockerfile --target manual -t ash-e2e-manual .
#   docker run -it --rm --init --privileged ash-e2e-manual
FROM runtime AS manual

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash less vim-tiny jq procps htop tcpdump file \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /root
ENTRYPOINT []
CMD ["bash", "-l"]

# ---- e2e: the automated test driver (default target, keep this LAST) ---------
FROM runtime AS e2e

# Needs --privileged: users, cgroups, eBPF and ACLs. See e2e/run.sh.
ENTRYPOINT ["python3", "/e2e/run_tests.py"]
CMD ["--mode", "full"]
