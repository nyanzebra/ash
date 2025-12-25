FROM rust:1.91 as builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin ashd

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /usr/local/cargo/bin/ashd /usr/local/bin/ashd
ENTRYPOINT ["/usr/local/bin/ashd"]