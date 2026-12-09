# ArbitrageOS 独立只读观测后端服务 (`cex-arbitrage-desk-api`)

**[English](./README.md)** | **简体中文**

**ArbitrageOS 五仓库商业级量化套利套件**中的 **独立物理只读观测 API 与零锁 RCU WebSocket 推送后端仓库**（默认监听 `:8081`，服务于独立前端 [`cex-arbitrage-desk-web (:3001)`](https://github.com/dhlyf666666/cex-arbitrage-desk-web)）。

### 为什么 `cex-arbitrage-desk-api` 采用「零核心引擎代码依赖」独立建仓？
在正规商业量化机构中，面向财务审计、LP 股东或大厅监控大屏的观测服务通常部署在办公网或 DMZ 隔离区。**本仓库对核心策略引擎仓库 (`cex-arbitrage-system`) 零代码依赖**——仓库源码与编译产物中**不包含任何一行核心套利策略算法、交易所下单签名或 `AES-256-GCM` 密钥金库代码**，即使独立交付给外围运维团队也绝不泄露核心策略机密！

---

## ArbitrageOS 五大物理独立 Git 仓库全景

| 独立仓库 | 服务职责 | 默认端口 | 部署安全分区 |
|----------|---------|---------|-------------|
| **[`cex-arbitrage-system`](https://github.com/dhlyf666666/cex-arbitrage-system)** | Rust 核心量化引擎与 **`arb-admin-api`** 管控调度后端 | `:8080` | 内网核心管控区 |
| **[`cex-arbitrage-worker`](https://github.com/dhlyf666666/cex-arbitrage-worker)** | 跨机房纯血无头高频执行节点 (**`arb-worker`**) | `:9091+` | 交易所就近机房 (东京/香港/新加坡) |
| **[`cex-arbitrage-desk-api`](https://github.com/dhlyf666666/cex-arbitrage-desk-api)** *(本仓库)* | **物理只读脱敏观测后端 (`arb-desk-api`)** | `:8081` | 办公 / 审计隔离区 (DMZ) |
| **[`cex-arbitrage-admin-web`](https://github.com/dhlyf666666/cex-arbitrage-admin-web)** | 独立系统管理后台前端 | `:3000` | 内网核心管控区 |
| **[`cex-arbitrage-desk-web`](https://github.com/dhlyf666666/cex-arbitrage-desk-web)** | 独立只读实时观测台前端 | `:3001` | 办公 / 审计隔离区 (DMZ) |

---

## 核心安全与架构特性

- **物理级零写路由挂载**：二进制仅注册只读观测路由（`/api/desk/*`、`/ws`、`/metrics`），任何访问 `/api/admin/*` 或 `/api/control/*` 的请求均返回 `404 Not Found`。
- **上游脱敏快照同步**：通过 `X-Cluster-Node-Token` 内部认证通道从 `arb-admin-api` 拉取已剔除 `accounts`（交易所账户金库）与 `rules`（内部路由规则）的只读遥测快照。
- **统一账号目录鉴权与实时吊销联动**：支持 `auditor` 只读观察员账号登录（`POST /api/desk/auth/login`）；若超级管理员在管理后台禁用了某员工账号，本服务在下一次请求时自动联动吊销其观测会话。
- **零锁 RCU WebSocket 广播 (`RcuSnapshotBroadcaster`)**：数百个前端并发盯盘连接共享同一份 `Arc<String>` JSON 帧，零重复序列化开销。

---

## 快速编译与启动

```bash
git clone https://github.com/dhlyf666666/cex-arbitrage-desk-api.git
cd cex-arbitrage-desk-api

# 代码规范检查与只读隔离单元测试
cargo clippy --all-targets -- -D warnings
cargo test

# 启动独立只读 Desk-API (:8081 -> 上游管控节点 :8080)
ARB_CLUSTER_SECRET="arb-cluster-v4-local-hmac-token" \
cargo run --release -- --host 0.0.0.0 --port 8081 --admin-upstream http://127.0.0.1:8080
```

---

## 赞助与开源协议

- **TRON (TRC20) 赞助地址**：`TAyjKbXhFkoiX3LfXjXXyiYJvs6tsq9uzu`
- 基于 [MIT License](./LICENSE) 开源发布。
