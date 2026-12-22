FROM rust:1.96.0-slim-trixie AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p webvpnd

FROM debian:trixie-slim
COPY --from=builder /app/target/release/webvpnd /usr/local/bin/webvpnd
USER 65534:65534
EXPOSE 4433/udp 8443/tcp
CMD ["webvpnd"]
