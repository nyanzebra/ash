# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/devcontainers/rust:1-bookworm

# Install eBPF, Systemd, TLS dependencies and the 'mold' linker
USER root
RUN apt-get update && export DEBIAN_FRONTEND=noninteractive \
    && apt-get -y install --no-install-recommends \
        # eBPF & Build Tools (Clang/LLVM often included in base, but ensuring dev libs)
        clang llvm libelf-dev libz-dev zlib1g-dev \
        libssl-dev openssl ca-certificates \
        libsystemd-dev systemd bpftool libbpf-dev \
        iproute2 pkg-config cmake \
        # CRITICAL FOR SPEED: Modern high-speed linker
        mold \
    && apt-get clean -y && rm -rf /var/lib/apt/lists/*

USER vscode

# Configure Rust to use 'mold' as the default linker
# This drastically reduces link time for every build
ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"
# ENV CARGO_HOME="/home/vscode/.cargo"
# ENV PATH="${CARGO_HOME}/bin:${PATH}"

RUN rustup toolchain install stable && rustup default stable

# Install Tombi (TOML support)
RUN curl -fsSL https://tombi-toml.github.io/tombi/install.sh | sh || true
ENV PATH="${PATH}:/home/vscode/.local/bin"

# Install bpf-linker (Required for aya_build to link eBPF programs)
RUN cargo install bpf-linker --locked

# Install bindgen-cli (Often required by aya_build or if you generate bindings later)
RUN cargo install bindgen-cli --locked

# Install cargo-audit
RUN cargo install cargo-audit --locked

# Set working directory
WORKDIR /workspaces/ash

CMD ["/bin/bash"]
