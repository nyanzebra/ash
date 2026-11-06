# Not built in CI (there is none yet). `ash-priv` pulls in the `ebpf` crate,
# whose build script needs a nightly toolchain with rust-src and `bpf-linker`;
# see ebpf/README.md.
FROM rust:1 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends libacl1-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release -p ashd -p authd -p ash-priv

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libacl1 passwd && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/ashd /usr/local/bin/ashd
COPY --from=builder /src/target/release/authd /usr/local/bin/authd
COPY --from=builder /src/target/release/ash-priv /usr/local/bin/ash-priv
ENTRYPOINT ["/usr/local/bin/ashd"]
