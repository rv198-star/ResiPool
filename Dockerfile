# Stage 1: Build release binary
FROM rust:1-slim-bookworm AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential cmake pkg-config ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Cache dependencies first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src migrations && \
    echo "fn main() {}" > src/main.rs && \
    echo "" > src/lib.rs && \
    touch migrations/0001_init.sql && \
    cargo build --release || true

COPY migrations ./migrations
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

# Stage 2: Minimal non-root runtime image
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -r -u 10001 -m -s /usr/sbin/nologin resipool && \
    mkdir -p /config /config/lanes /data && \
    chown -R resipool:resipool /config /data

COPY --from=builder /src/target/release/resipool /usr/local/bin/resipool

USER resipool
WORKDIR /data

ENV RESIPOOL_CONFIG=/config/config.toml \
    RESIPOOL_DATA_DIR=/data \
    RESIPOOL_PROXY_BIND_ADDR=0.0.0.0 \
    RESIPOOL_API_BIND_ADDR=0.0.0.0 \
    RESIPOOL_API_PORT=18080 \
    RESIPOOL_PROXY_PORT_BASE=18001 \
    RUST_LOG=resipool=info,warn

EXPOSE 18080 18001-18010

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:18080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/resipool"]
CMD ["daemon"]
