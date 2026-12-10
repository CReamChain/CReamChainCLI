FROM rust:1.93-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/creamchain_cli /usr/local/bin/creamchain-cli
COPY docker/entrypoint.sh /usr/local/bin/creamchain-entrypoint.sh
RUN chmod +x /usr/local/bin/creamchain-entrypoint.sh
EXPOSE 7001
ENTRYPOINT ["/usr/local/bin/creamchain-entrypoint.sh"]
