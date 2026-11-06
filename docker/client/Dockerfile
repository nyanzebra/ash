FROM rust:1 AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p ash

FROM debian:bookworm-slim
COPY --from=builder /src/target/release/ash /usr/local/bin/ash
ENTRYPOINT ["/usr/local/bin/ash"]
