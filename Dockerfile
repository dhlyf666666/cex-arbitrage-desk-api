FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "" > src/lib.rs && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release --bin arb-desk-api

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 arb
WORKDIR /app
COPY --from=builder /app/target/release/arb-desk-api /usr/local/bin/arb-desk-api
USER arb
EXPOSE 8081
ENV RUST_LOG=info,arb_desk_api=info,cex_arbitrage_desk_api=info
ENTRYPOINT ["arb-desk-api"]
CMD ["--host", "0.0.0.0", "--port", "8081", "--admin-upstream", "http://arb-admin-api:8080"]
