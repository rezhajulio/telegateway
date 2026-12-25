# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Builder: compile the release binary. Dependencies are built in their own
# layer so rebuilds after source-only changes stay fast.
# ---------------------------------------------------------------------------
FROM rust:1.100-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    mkdir -p src benches \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs \
    && printf 'fn main() {}\n' > benches/gateway.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
COPY migrations ./migrations
# COPY preserves host mtimes, which can predate the stub build's artifacts;
# touch so cargo rebuilds the real sources instead of reusing the stub.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && cp target/release/telegateway /usr/local/bin/telegateway

# ---------------------------------------------------------------------------
# Runtime: Debian slim. The binary statically bundles SQLite (sqlx
# `bundled` feature), so only glibc and CA certificates are needed at
# runtime. No compiler, no cargo registry, no build artifacts.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin telegateway \
    && mkdir -p /data \
    && chown telegateway:telegateway /data

COPY --from=builder /usr/local/bin/telegateway /usr/local/bin/telegateway

USER telegateway
WORKDIR /data
EXPOSE 8080

ENV TELEGATEWAY_CONFIG=/data/config.toml

# Probes /healthz using the listen address and HTTP/HTTPS scheme from TELEGATEWAY_CONFIG.
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD ["telegateway", "healthcheck"]

ENTRYPOINT ["telegateway"]
