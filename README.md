# aiops-trust-kernel

**零依赖、纯 Python 3.10+ 标准库的信任与持久化微内核（Trust & Durability Micro-Kernel）**

`aiops-trust-kernel` 是面向三个旗舰仓库的 **Layer-3 蒸馏产物**：将原本分散重复在多个系统中的鉴权、脱敏、事务性 Outbox、熔断限流、分布式追踪与 Prometheus 指标、以及 SCD Type 2（拉链表）审计引擎统一提炼为一个**零第三方依赖、强类型、可直接 `pip install -e .` 复用**的独立内核包。

| 蒸馏来源仓库 | 原有重复样板代码 | 统一收口模块 |
| --- | --- | --- |
| `ops-lakehouse-platform` | `auth.py` (PBKDF2/JWT/RBAC/Refresh 家族吊销)、`pipeline.py` (Outbox/DLQ/SCD2/审计)、`observability.py` (令牌桶/熔断器/Trace/Prometheus) | `crypto_auth.py`, `outbox.py`, `resilience.py`, `telemetry.py`, `scd2.py` |
| `nexus-agent-os` | `gateway.py` (PII 正则脱敏与可逆映射)、`db.py` (SQLite WAL 事务、死信队列、Webhook 去重) | `pii_guard.py`, `outbox.py` |
| `embodied-patrol-suite` | `webhook_dispatcher.py` (HMAC-SHA256 / 飞书 v2 签名验签、时间窗防重放、指数退避、DLQ)、`store.py` (WAL SQLite 幂等存储) | `crypto_auth.py`, `outbox.py`, `resilience.py` |

---

## 架构总览

```mermaid
flowchart LR
    REQ["Inbound Request / Event"] --> AUTH["crypto_auth (PBKDF2 / HS256 JWT / RBAC / Webhook)"]
    AUTH --> TRACE["telemetry (W3C traceparent / Span ContextVar)"]
    TRACE --> RES["resilience (TokenBucket / Bulkhead / CircuitBreaker / retry)"]
    RES --> PII["pii_guard (Deterministic Scrub / TTL ReversibleVault)"]
    PII --> DB["outbox (KernelDB SQLite WAL / BEGIN IMMEDIATE)"]
    DB --> OBX["TransactionalOutbox + IdempotencyStore + Inbox"]
    DB --> AUD["AuditLog (Commit-safe outside rollback)"]
    DB --> SCD["scd2 (Generic SCD Type 2 + as_of + Auditor)"]
    OBX --> DLQ["DEAD_LETTER -> Manual Replay"]
    TRACE --> PROM["Prometheus 0.0.4 (/metrics WSGI & HTTP Mixin)"]
    RES --> PROM
    PII --> PROM
```

---

## 核心模块

1. **`trust_kernel.crypto_auth`**
   - 加盐 `PBKDF2-HMAC-SHA256` 常量时间密码哈希与校验（默认 `120,000` 轮，最小 `10,000` 轮）。
   - 严格 `HS256 JWT` 编解码：拒绝 `alg=none`、非 `HS256` 算法、错误 `typ`、篡改签名、缺失/过期 `exp`、未来 `nbf`、`issuer` 不匹配、令牌类型不匹配以及已吊销 `jti`。
   - `SessionManager`：基于 SQLite WAL 的 refresh-token 轮换；一旦检测到已轮换/已吊销令牌重放，**先提交整个 session family 的吊销与审计记录，再抛出 `TokenRevokedError`**（防事务回滚丢失吊销状态）。
   - HMAC-SHA256 与飞书 v2（自定义机器人 + 事件回调）签名/验签，内置时间戳防重放窗口与可选 TTL `ReplayWindowCache` nonce 去重缓存。
   - 多租户 RBAC 策略引擎（默认 7 角色矩阵，支持 `*` 与 `domain:*` 通配符、`tenant:cross` 跨租户控制及可选部门隔离）。

2. **`trust_kernel.pii_guard`**
   - 按“最具体 → 最通用”顺序确定性脱敏：`bearer_token` → `api_key`（`sk-...` / `ghp_...` / `github_pat_...` / `AKIA...` / `AIza...` / `xox[baprs]-...`）→ `email` → 18 位中国居民身份证 `id_card`（可选严格 ISO 7064 Mod 11-2 校验位）→ 银行卡 `bank_card`（16–19 位/分段格式，可选严格 Luhn 校验）→ 手机号 `phone`（含可选 `+86` 与分隔符）。
   - 内存级 `ReversibleVault`：线程安全、TTL 自动过期、最大条数淘汰、同作用域相同原值确定性复用占位符；`__repr__` / `__str__` / `audit_summary()` **永不泄漏原文**。
   - `scrub_mapping()` 支持递归脱敏嵌套 `dict` / `list` / `tuple`。

3. **`trust_kernel.outbox`**
   - `KernelDB`：统一 SQLite WAL 连接管理（`PRAGMA journal_mode=WAL`、`synchronous=NORMAL`、`foreign_keys=ON`、`busy_timeout=5000`、`isolation_level=None`），显式 `BEGIN IMMEDIATE` 事务与嵌套 savepoint。
   - `AuditLog`：独立于业务回滚边界的提交安全审计写入器；即使在随后回滚的 `with db.transaction():` 内以 `conn=None` 调用，也会在最外层事务退出后自动以独立事务提交落库，避免 SQLite 自锁与审计丢失。
   - `IdempotencyStore`：原子 `BEGIN IMMEDIATE` 幂等键抢占、载荷 SHA-256 指纹冲突检测、租约超时接管、`execute_once()` 保证并发下严格只执行一次。
   - `TransactionalOutbox`：零双领租约抢占（`claim_batch`）、陈旧 worker 围栏（`lease_owner` 校验）、带抖动上限的指数退避、`DEAD_LETTER` 隔离、人工 `replay_dead_letter()` 重放以及消费端 `apply_inbox_idempotent()`。
   - `optimistic_update()`：乐观锁版本检查辅助函数 + 严格 SQL 标识符白名单校验。

4. **`trust_kernel.resilience`**
   - 线程安全 `TokenBucketLimiter`（按 key 限流、支持 `max_keys` 有界淘汰、可注入时钟）。
   - 线程安全 `CircuitBreaker`（`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`，支持半开探测并发限制与状态变更回调）。
   - `retry` 装饰器（有界指数退避 + 抖动上限 + 指定重试异常元组 + `on_retry` 钩子）。
   - 线程安全 `Bulkhead` 有界并发隔离舱（`BoundedSemaphore` + 活跃/峰值/拒绝统计）。

5. **`trust_kernel.telemetry`**
   - W3C `traceparent` 严格解析与生成（拒绝全零 `trace_id` / `span_id`）。
   - 基于 `contextvars` 的嵌套 `Span` 树记录器 `Tracer`（支持异常标红、跨 `copy_context()` 传播与 `build_trace_tree()`）。
   - 线程安全 Prometheus `0.0.4` 文本格式指标注册表 `MetricsRegistry`（`Counter` / `Gauge` / `Histogram`、指标名与标签名合法性校验、标签转义、累积直方图桶）。
   - 轻量 HTTP 集成：`create_metrics_wsgi_app()` / `MetricsWSGIMixin`（WSGI）与 `MetricsHandlerMixin`（stdlib `BaseHTTPRequestHandler`）。

6. **`trust_kernel.scd2`**
   - 通用、表无关的 SCD Type 2（拉链表）引擎 `SCD2Engine`，支持 `mode="date"`（`YYYY-MM-DD`，开区间上界 `9999-12-31`）与 `mode="timestamp"`（UTC `YYYY-MM-DDTHH:MM:SSZ`，开区间上界 `9999-12-31T23:59:59Z`）。
   - 单键 `upsert()`（哈希去重 + 单调时间校验）、软关闭 `close()`、全量快照合并 `apply_snapshot()` 与左闭右开 `[valid_from, valid_to)` 时点回溯 `as_of(ts)`。
   - 独立函数 `audit_scd2_table()` 可直接审计任意现有 SCD2 表，检测多当前版本、区间重叠、非法区间（`valid_from >= valid_to`）、开闭标志失配及历史断档（gap）。

---

## 快速开始

### 安装（无任何外部依赖）

```bash
pip install -e .
```

### 运行内置端到端演示与审计演示

```bash
# 完整链路：Auth/JWT/Replay/RBAC/Webhook -> W3C Trace -> PII 脱敏/还原 -> 幂等 Outbox -> 限流/熔断/DLQ/重放 -> SCD2 时点审计 -> Prometheus /metrics
PYTHONDONTWRITEBYTECODE=1 python -m trust_kernel.cli demo

# 200 次随机状态迁移 SCD2 Fuzz 审计 + 故意污染表违规检出验证
PYTHONDONTWRITEBYTECODE=1 python -m trust_kernel.cli audit-demo
```

### Python API 示例

```python
from trust_kernel import (
    AuditLog,
    CircuitBreaker,
    KernelDB,
    MetricsRegistry,
    PIIScrubber,
    ReversibleVault,
    SCD2Engine,
    SessionManager,
    TokenBucketLimiter,
    Tracer,
    TransactionalOutbox,
    restore_pii,
)

with KernelDB("app.db") as db:
    audit = AuditLog(db)
    sessions = SessionManager(db, jwt_secret="replace-with-32byte-random-secret", audit_log=audit)
    outbox = TransactionalOutbox(db, audit_log=audit)
    scd2 = SCD2Engine(db, "dim_asset_scd2", key_col="asset_id", mode="timestamp")
    vault = ReversibleVault(ttl_seconds=300.0)
    scrubber = PIIScrubber()
    metrics = MetricsRegistry()
    tracer = Tracer("my-service")
    limiter = TokenBucketLimiter(rate_per_sec=100, burst=200)
    breaker = CircuitBreaker("webhook", failure_threshold=3, recovery_timeout_s=15.0)

    with tracer.span("incident.ingest") as span:
        redacted = scrubber.scrub("联系 13800138000 key=sk-demo0000111122223333", vault=vault)
        assert limiter.allow("tenant-a")[0]
        with db.transaction() as conn:
            outbox.enqueue(
                aggregate_type="incident",
                aggregate_id="INC-1",
                event_type="incident.created",
                idempotency_key="inc:INC-1:v1",
                payload={"text": redacted.text},
                trace_id=span.trace_id,
                conn=conn,
            )
            scd2.upsert("ASSET-1", {"state": "ALERTING"}, effective_at="2026-12-18T10:00:00Z", conn=conn)
        _ = restore_pii(redacted.text, vault, str(redacted.vault_scope_id))
        metrics.inc_counter("incidents_total", labels={"tenant": "tenant-a"})
```

---

## 实测微基准性能

测量环境：Windows / Python `3.11.5` / 单进程本地 SSD / `tests/test_trust_kernel.py::test_latency_micro_benchmark`（原始 `BENCHMARK_JSON` 输出）：

| 操作 | 迭代次数 | 吞吐 (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `token_bucket_allow`（内存令牌桶） | 1,000 | 173,088.2 | 0.0058 | 0.0060 | 0.0097 |
| `trace_span`（ContextVar 嵌套 Span） | 1,000 | 47,618.1 | 0.0168 | 0.0287 | 0.0489 |
| `pii_scrub`（6 类正则脱敏扫描） | 1,000 | 15,127.1 | 0.0649 | 0.0836 | 0.1201 |
| `jwt_sign_verify`（HS256 签发 + 验签） | 1,000 | 7,102.0 | 0.1488 | 0.1767 | 0.2001 |
| `scd2_upsert`（SQLite WAL 文件事务） | 200 | 1,680.3 | 0.5326 | 0.7240 | 1.0416 |
| `outbox_enq_claim_ack`（3 次 WAL `BEGIN IMMEDIATE` 事务/轮） | 200 | 588.7 | 1.5174 | 2.1661 | 3.1478 |

> 注：上述数字为单机微基准观测值，仅用于评估微内核本身开销，不代表分布式 Kafka/PostgreSQL 集群 SLA。

---

## 验证与测试

```bash
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p "test_*.py" -v
```

测试套件共 **22** 项（兼容 `unittest` 与 `pytest`），涵盖：
- 单元验证：PBKDF2、HS256 JWT 严格校验（`alg=none`/篡改/过期/`nbf`/签发者/类型/吊销）、HMAC & 飞书 v2 验签防重放、7 角色多租户 RBAC、6 类 PII/密钥优先级与校验位、TTL 可逆保险库无泄漏、SCD2 日期/时间戳双模式与污染表检出、W3C `traceparent` 与 WSGI/`BaseHTTPRequestHandler` `/metrics` 实测。
- **20 线程并发压测**：refresh-token 重放竞态（严格 1 轮换 / 19 吊销）、`IdempotencyStore` 竞态（严格执行 1 次 / 19 去重）、`TransactionalOutbox` 双领防护（60 事件 20 worker，0 重复领取、0 丢失）、`TokenBucketLimiter` 突发精度（`burst=15` 严格 15 放行 / 5 拒绝）、`Bulkhead` 并发上限（`max=4` 严格 4 放行 / 16 拒绝）。
- **200 次随机状态迁移 SCD2 Fuzz**：对比预言机时间线逐点验证 `as_of()` 并确认 `0 overlaps / 0 multi-current / 0 gaps / 0 invalid intervals / 0 open-flag mismatches`。

---

## 明确边界与适用范围

- **单机 SQLite WAL 范围**：`KernelDB`、`SessionManager`、`TransactionalOutbox`、`IdempotencyStore` 与 `SCD2Engine` 面向单主机进程/多线程场景（共享本地 WAL 文件）。多副本横向扩容部署时，应保留相同接口契约并替换为 PostgreSQL/MySQL（行级锁/`FOR UPDATE SKIP LOCKED`）、Redis（分布式限流与 nonce 缓存）、外部 KMS/Vault 与 OpenTelemetry Collector。
- **进程内状态**：`ReversibleVault` 与 `ReplayWindowCache` 刻意设计为纯内存有界结构，进程重启即清空，不持久化原始敏感信息。
- **标准库定位**：本库不内置异步事件循环框架、ORM 或外部网络客户端，保持极小审计面与零供应链依赖风险。

## 许可证

MIT License © 2026 苏炜炜 (Su Weiwei)
