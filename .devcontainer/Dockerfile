# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/devcontainers/rust:1-bookworm

# System dependencies: eBPF, systemd, TLS, and the 'mold' linker
USER root
RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
    && apt-get -y install --no-install-recommends \
    clang llvm libelf-dev libz-dev zlib1g-dev \
    libssl-dev openssl ca-certificates \
    libsystemd-dev systemd bpftool libbpf-dev \
    iproute2 pkg-config cmake mold \
    libcap2-bin \
    && apt-get clean -y && rm -rf /var/lib/apt/lists/*

USER vscode

# Use 'mold' as the linker
ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"

# Stable is already in the base image. ebpf/build.rs builds the kernel programs with
# nightly and -Z build-std, which needs rust-src (rust-analyzer reports the build
# script failing without it). rustfmt stays: .zed/settings.json formats with +nightly.
RUN rustup toolchain install nightly --component rust-src

# Tombi (TOML support)
RUN curl -fsSL https://tombi-toml.github.io/tombi/install.sh | sh || true
ENV PATH="${PATH}:/home/vscode/.local/bin"

# Cargo tools that build fine from source
RUN cargo install bindgen-cli cargo-audit --locked

# bpf-linker: use a prebuilt binary via cargo-binstall.
# Building from source needs a very new, matching LLVM that bookworm doesn't ship.
RUN curl -L --proto '=https' --tlsv1.2 -sSf \
    https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash \
    && cargo binstall --no-confirm --strategies crate-meta-data,quick-install bpf-linker

# ---------------------------------------------------------------------------
# Make the toolchain writable by group 'rustlang' so it works no matter what
# UID the dev container tooling remaps 'vscode' to (e.g. 501 on macOS).
# Keep this block LAST so it covers everything installed above.
# ---------------------------------------------------------------------------
USER root
RUN chown -R root:rustlang /usr/local/cargo /usr/local/rustup \
    && chmod -R g+rwX /usr/local/cargo /usr/local/rustup \
    && find /usr/local/cargo /usr/local/rustup -type d -exec chmod g+s {} +

# Group-writable by default for anything created at runtime (cargo install, etc.)
RUN echo 'umask 002' | tee -a /home/vscode/.bashrc /home/vscode/.zshrc \
    && chown vscode: /home/vscode/.bashrc /home/vscode/.zshrc 2>/dev/null || true

USER vscode

WORKDIR /workspaces/ash
CMD ["/bin/bash"]
