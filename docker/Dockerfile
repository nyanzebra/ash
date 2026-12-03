# syntax=docker/dockerfile:1
#
# Three machines to try ASH with, one image each (see docker/README.md):
#
#   server  authd + ash-notify + ash-priv + ashd, the way the systemd units run
#           them on a host. Needs --privileged (users, cgroups, eBPF, ACLs).
#   admin   the `ash` CLI with the administrator's credentials imported.
#   client  the `ash` CLI of a user: enrol with an invite, then connect.
#
# Build from the repository root, or let docker/compose.yaml do it:
#
#   docker build -f docker/Dockerfile --target server -t ash-server .
#
# NOT BUILT OR RUN where it was written (no Docker there): the scripts were run
# natively, the image build itself is the first real test.

# ---- build ------------------------------------------------------------------
FROM rust:1-bookworm AS build

# libacl1-dev: access-control links libacl. clang/llvm/libelf/zlib: what the
# eBPF build needs.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libacl1-dev clang llvm libelf-dev zlib1g-dev pkg-config zstd \
    && rm -rf /var/lib/apt/lists/*

# ebpf/build.rs compiles the kernel programs with nightly (rust-src, which it
# fails without) and bpf-linker, the upstream prebuilt release: `cargo install`
# needs a matching system LLVM. rust-toolchain.toml makes cargo fetch the
# pinned stable one. Both are "latest" here, pin them if they ever drift.
RUN rustup toolchain install nightly --profile minimal --component rust-src \
    && curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst" \
    | tar --zstd -xp -C /usr/local/cargo/bin \
    && bpf-linker --version

WORKDIR /src
COPY . .

# The binaries get the names they have on a host (`daemon.toml`: ash-authd).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release -p authd -p ashd -p ash-priv -p ash-notify -p ash \
    && cargo build --release -p ash-log --bin ash-log-verify \
    && mkdir /out \
    && cp target/release/authd /out/ash-authd \
    && cp target/release/ashd target/release/ash-priv target/release/ash-notify \
    target/release/ash target/release/ash-log-verify /out/

# ---- client: a user's machine ----------------------------------------------
FROM debian:bookworm-slim AS client

# curl: to read a ntfy topic the way a phone would.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl bash less \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ash /usr/local/bin/ash

# Not root: this is somebody's laptop, `ash` keeps its certificate and key in
# ~/.config/ash (mode 0700).
RUN useradd --create-home --shell /bin/bash --uid 1000 user \
    && mkdir -p -m 0700 /home/user/.config/ash && chown -R user:user /home/user/.config
USER user
WORKDIR /home/user
CMD ["sleep", "infinity"]

# ---- admin: the machine an administrator works from -------------------------
FROM client AS admin

USER root
RUN useradd --create-home --shell /bin/bash --uid 1001 admin \
    && mkdir -p -m 0700 /home/admin/.config/ash && chown -R admin:admin /home/admin/.config
COPY docker/admin/entrypoint.sh /usr/local/bin/admin-entrypoint
RUN chmod 0755 /usr/local/bin/admin-entrypoint
USER admin
WORKDIR /home/admin
# Imports the credentials the server wrote to /shared/admin, then runs CMD.
ENTRYPOINT ["admin-entrypoint"]
CMD ["sleep", "infinity"]

# ---- server: everything that runs on the host --------------------------------
# (last, so it is what a plain `docker build` makes)
FROM debian:bookworm-slim AS server

# libacl1/acl: ACLs on role paths. passwd: useradd/groupadd for ash-priv.
# util-linux: setpriv, which drops privileges like the units' User=. procps:
# ash-priv looks for the processes of a user. iproute2/bpftool for poking
# around in a running container.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libacl1 acl passwd util-linux procps iproute2 bpftool ca-certificates bash \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ /usr/local/bin/
COPY docker/server/roles/ /usr/share/ash/roles/
COPY docker/server/entrypoint.sh /usr/local/bin/ash-server-entrypoint
COPY docker/server/healthcheck.sh /usr/local/bin/ash-server-healthcheck
RUN chmod 0755 /usr/local/bin/ash-server-entrypoint /usr/local/bin/ash-server-healthcheck

# authd (administration and enrolment) and ashd (the shells).
EXPOSE 2223 2222
# Ready once every daemon is listening, see the entrypoint.
HEALTHCHECK --interval=5s --timeout=3s --start-period=60s --retries=12 \
    CMD ["ash-server-healthcheck"]
# Run with --init (compose: init: true) so zombies are reaped.
ENTRYPOINT ["ash-server-entrypoint"]
