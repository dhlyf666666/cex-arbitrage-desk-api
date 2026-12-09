# ArbitrageOS 物理隔离只读观测后端 (`cex-arbitrage-desk-api`)

**[English](./README.md)** | **简体中文**

**ArbitrageOS 五仓物理隔离商业量化套件**中的独立只读观测与无锁 RCU WebSocket 推送服务仓库（`arb-desk-api :8081`，纯 Rust 实现）。

### 为什么 `cex-arbitrage-desk-api` 对交易引擎保持“零代码依赖”？
在成熟的机构级量化交易系统中，面向交易大厅大屏、风控审计员与外部 LP 投资人的观测网关往往部署在 DMZ 隔离区。**`cex-arbitrage-desk-api` 对 `cex-arbitrage-system` 和 `cex-arbitrage-worker` 保持 100% 零 Cargo 依赖**——本仓库及其编译产物中不包含任何一行策略 Alpha 逻辑、交易所私钥签名或 `AES-256-GCM` 金库代码，从二进制层面彻底消除越权修改配置或泄露密钥的攻击面。

---

## ArbitrageOS 五仓物理分离架构全景

| 仓库 | 服务职责 | 默认端口 | 安全隔离域 |
|------|----------|----------|------------|
| **[`cex-arbitrage-system`](https://github.com/dhlyf666666/cex-arbitrage-system)** | 控制面 **`arb-admin-api`**、集群租约调度器与 `AES-256-GCM` 密钥金库 | `:8080` | 核心内网控制区 |
| **[`cex-arbitrage-worker`](https://github.com/dhlyf666666/cex-arbitrage-worker)** | 自包含多分片高频执行节点 (**`arb-worker`**) | `:9091+` | 交易所同城机房执行区 |
| **[`cex-arbitrage-desk-api`](https://github.com/dhlyf666666/cex-arbitrage-desk-api)** *(本仓库)* | 物理隔离只读观测后端 (**`arb-desk-api`**) | `:8081` | 交易大厅 / 审计 DMZ 区 |
| **[`cex-arbitrage-admin-web`](https://github.com/dhlyf666666/cex-arbitrage-admin-web)** | 独立企业级**管理控制台前端** | `:3000` | 核心内网控制区 |
| **[`cex-arbitrage-desk-web`](https://github.com/dhlyf666666/cex-arbitrage-desk-web)** | 独立只读**实时监控台前端** | `:3001` | 交易大厅 / 审计 DMZ 区 |

---

## 模块化代码目录结构

```text
cex-arbitrage-desk-api/
├── src/
│   ├── main.rs                    # 独立只读服务 CLI 入口 (--host, --port, --admin-upstream)
│   ├── lib.rs                     # Desk-API 领域模块统一导出
│   ├── config.rs                  # 启动参数定义与 ARB_CLUSTER_SECRET 集群内部令牌解析
│   ├── models.rs                  # 只读 RBAC 会话模型、DeskAppState 与认证请求 DTO
│   ├── auth.rs                    # Bearer / WS Query 会话校验中间件与上游 RBAC 目录登录核验
│   ├── rcu.rs                     # 无锁 Arc<String> RCU 零拷贝 WebSocket 广播总线
│   ├── sync.rs                    # 450ms 脱敏集群快照同步器与禁用账号实时会话吊销器
│   └── handlers.rs                # 纯只读 Axum 路由表（仅挂载 /api/desk/auth/*, /api/desk/state, /ws, /health）
└── tests/
    └── desk_isolation_tests.rs    # 自动化隔离测试：验证未授权 401 拦截及所有 /api/admin/* 与 /api/control/* 物理返回 404
```

---

## 架构与安全隔离保障

- **零管理接口 / 零下单接口 / 零金库路由**：任何访问 `/api/admin/*` 或 `/api/control/*` 的请求在路由层直接返回 `404 Not Found`。
- **上游脱敏遥测快照同步（`src/sync.rs`）**：通过 `X-Cluster-Node-Token` 内部认证通道定期拉取已在控制面剥离 `accounts` 密钥信息与内部规则的只读集群快照。
- **统一 RBAC 目录鉴权与实时会话吊销（`src/auth.rs`）**：观测员登录（`POST /api/desk/auth/login`）对接中央 RBAC 用户目录校验加盐 `PBKDF2-HMAC-SHA256` 密码，且当 `SuperAdmin` 禁用某账号时自动实时踢出该账号在观测端的活跃会话。
- **无锁 RCU WebSocket 扇出广播（`src/rcu.rs`，`/ws?token=...`）**：单次序列化生成 `Arc<String>` 只读快照帧，供数百个并发监控大屏零拷贝共享推送。

---

## 快速启动

```bash
git clone https://github.com/dhlyf666666/cex-arbitrage-desk-api.git
cd cex-arbitrage-desk-api

# 运行严格静态检查与自动化路由物理隔离测试
cargo clippy --all-targets -- -D warnings
cargo test

# 在 :8081 端口启动独立只读观测后端并连接上游控制面 (:8080)
ARB_CLUSTER_SECRET="arb-cluster-v4-local-hmac-token" \
cargo run --release -- --host 0.0.0.0 --port 8081 --admin-upstream http://127.0.0.1:8080
```

---

## 赞助与开源协议

- **TRON (TRC20) 赞助地址**: `TAyjKbXhFkoiX3LfXjXXyiYJvs6tsq9uzu`
- 本项目基于 [MIT License](./LICENSE) 开源。
