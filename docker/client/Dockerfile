FROM rust:1.91 as builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin ash

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /usr/local/cargo/bin/ash /usr/local/bin/ash
ENTRYPOINT ["/usr/local/bin/ash"]