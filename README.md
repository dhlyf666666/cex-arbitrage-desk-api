# ArbitrageOS Observation Desk Backend API (`cex-arbitrage-desk-api`)

**English** | **[简体中文](./README.zh-CN.md)**

Standalone **Physically Isolated Read-Only Observation Desk API & Zero-Lock RCU WebSocket Service** (`arb-desk-api :8081`) written in Rust for the **ArbitrageOS 5-Repository Quantitative Suite**.

### Why Is `cex-arbitrage-desk-api` a Zero-Core-Dependency Repository?
In commercial institutional trading systems, the observation API serving trading-floor wallboards, auditors, and LP portals runs inside an external/DMZ network zone. **`cex-arbitrage-desk-api` has ZERO Cargo dependency on `cex-arbitrage-system` or `cex-arbitrage-worker`** — not a single line of proprietary strategy alpha, exchange order signing, or `AES-256-GCM` vault code exists in this repository or its compiled binary.

---

## ArbitrageOS 5-Repository Commercial Suite

| Repository | Role | Default Port | Security Zone |
|------------|------|--------------|---------------|
| **[`cex-arbitrage-system`](https://github.com/dhlyf666666/cex-arbitrage-system)** | Control-Plane **`arb-admin-api`**, Fleet Scheduler & Encrypted Vault | `:8080` | Private Control Network |
| **[`cex-arbitrage-worker`](https://github.com/dhlyf666666/cex-arbitrage-worker)** | Autonomous Multi-Shard Execution Node (**`arb-worker`**) | `:9091+` | Regional Exchange Colocation |
| **[`cex-arbitrage-desk-api`](https://github.com/dhlyf666666/cex-arbitrage-desk-api)** *(This Repo)* | Physically Isolated Read-Only **`arb-desk-api`** | `:8081` | Observer / Audit DMZ |
| **[`cex-arbitrage-admin-web`](https://github.com/dhlyf666666/cex-arbitrage-admin-web)** | Standalone **Admin Console Web** | `:3000` | Private Control Network |
| **[`cex-arbitrage-desk-web`](https://github.com/dhlyf666666/cex-arbitrage-desk-web)** | Standalone Read-Only **Observation Desk Web** | `:3001` | Observer / Audit DMZ |

---

## Modular Codebase Structure

```text
cex-arbitrage-desk-api/
├── src/
│   ├── main.rs                    # Standalone CLI server entrypoint (--host, --port, --admin-upstream)
│   ├── lib.rs                     # Modular Desk-API library exports
│   ├── config.rs                  # CLI flags & ARB_CLUSTER_SECRET internal token resolver
│   ├── models.rs                  # Read-only RBAC session DTOs, DeskAppState & login payloads
│   ├── auth.rs                    # Bearer / query token session extractor & upstream RBAC login verifier
│   ├── rcu.rs                     # Zero-Lock Arc<String> RCU WebSocket broadcast hub
│   ├── sync.rs                    # Sanitized 450ms upstream telemetry poller & real-time disabled-user session revoker
│   └── handlers.rs                # Strict read-only Axum router (/api/desk/auth/*, /api/desk/state, /ws, /health)
└── tests/
    └── desk_isolation_tests.rs    # Verifies Bearer auth enforcement & 404 rejection of all /api/admin/* & /api/control/* paths
```

---

## Architecture & Security Guarantees

- **Zero Admin / Zero Order / Zero Vault Routes**: Any request to `/api/admin/*` or `/api/control/*` returns `404 Not Found` at the router layer.
- **Sanitized Upstream Telemetry Sync (`src/sync.rs`)**: Pulls read-only cluster snapshots (with `accounts` vault entries and internal `rules` already stripped upstream) over an authenticated `X-Cluster-Node-Token` internal channel.
- **Centralized RBAC Directory Auth & Real-Time Revocation (`src/auth.rs`)**: Validates observer logins (`POST /api/desk/auth/login`) against the central RBAC directory and immediately evicts active Desk sessions if an account is disabled by `SuperAdmin`.
- **Zero-Lock RCU WebSocket Fanout (`src/rcu.rs`, `/ws?token=...`)**: Shares a single pre-serialized `Arc<String>` JSON frame across hundreds of concurrent observer WebSockets with zero per-client serialization overhead.

---

## Quickstart

```bash
git clone https://github.com/dhlyf666666/cex-arbitrage-desk-api.git
cd cex-arbitrage-desk-api

# Run strict clippy & automated route isolation integration tests
cargo clippy --all-targets -- -D warnings
cargo test

# Run standalone arb-desk-api on :8081 pointing to upstream arb-admin-api (:8080)
ARB_CLUSTER_SECRET="arb-cluster-v4-local-hmac-token" \
cargo run --release -- --host 0.0.0.0 --port 8081 --admin-upstream http://127.0.0.1:8080
```

---

## Sponsor & License

- **TRON (TRC20) Sponsor**: `TAyjKbXhFkoiX3LfXjXXyiYJvs6tsq9uzu`
- Released under the [MIT License](./LICENSE).
