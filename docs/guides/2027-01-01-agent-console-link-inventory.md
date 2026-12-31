# Agent ↔ Console 全链路实测台账

本文回答一个问题：**Agent 端与 Console 后端 API Server 之间的每一条交互链路，现在到底通不通、有没有被真实两端跑通过。**

不是设计文档，是台账。每一行都给出「谁发、发到哪、节流与缓存现状、实测状态、证据锚点」。
实测状态只有三种取值：

- **已实测（两端）** — 真实 console（Spring Boot + 真 PostgreSQL 容器）与真实 agent（`-javaagent` 起靶场）在同一次
  运行里跑通，脚本退出码 0 并有断言日志。
- **已实测（单端）** — 只有单元测试里的假 HTTP server / 假 console，没有与真 console 对跑。
- **未测** — 有实现、有代码，但没有任何测试或脚本覆盖该路径的行为。

> 证据锚点写法：`脚本/测试类.方法`。所有单元测试都可以用
> `mvn -o -q test -pl <module> -Dtest='<类>' -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0`
> 单独重放；两端联调一律是 `bash scripts/ci/console-e2e.sh`（自建临时 postgres + console，无需外部环境）。

## 一、链路总表

| # | 链路 | 端点 / 方向 | 触发与周期 | 节流 / 缓存现状 | 实测状态 |
|---|---|---|---|---|---|
| 1 | findings 上报 | `POST /api/v1/agent/ingest`（agent → console） | flusher 线程每 1s 一次，有货才发，500 条切批 | 无客户端限流；console 侧 `max-batch-size: 500`、`max-holding-per-agent: 5000`；失败回队头 + spool 落盘 | **已实测（两端）** |
| 2 | 心跳 ping | `GET /api/v1/agent/ping`（agent → console） | `scheduleWithFixedDelay(ping, 10, 20, SECONDS)`：10s 后首跑，之后 20s 一次 | agent 侧无退避、无抖动；console 侧 `AgentAuthService` 进程内 5s key 缓存 + `AgentLivenessWriter` 限频 touch | **已实测（两端）**（`last_seen_at` 前进断言） |
| 3 | 路由上报 | 搭在 #1 的批里（`routes: [...]`） | 类加载时被动收集，随下一批 findings 一起发 | 同上 | **已实测（两端）**（两跑 routes 一致断言） |
| 4 | 切点拉取 | `GET /api/v1/agent/hooks`（agent 拉，反向） | 启动时拉一次，之后 `hookSyncPeriodMs`（默认 30000，`<=0` 只拉一次） | `If-None-Match: hooks-v<version>` → 304 短路；同 host keep-alive 复用（错误应答也 drain 后再断，失败也复用）；失败按 `hookSyncBackoffMaxMs` 指数退避、成功后回落周期；`hookSyncJitterRatio` 可选抖动（默认 0）；console 侧**无缓存**（每次 sync 全表算 version、查 enabled 列表） | **已实测（两端 e2e）**，见下节 #4；节流单元见 `docs/design/2027-01-01-hook-pull-pacing.md` |
| 5 | 切点热更新（应用 / 撤回） | 同上，#4 的 apply 阶段 | 每次拉取后按 id+version diff | 见 #4 | **已实测（两端 e2e）**，见下节 #5 |
| 6 | projectKey 绑定 | 首次 ingest 时由 console 侧 `IngestPipeline.resolveProject` 落 `agent.project_id` | 首次带 `projectKey` 的批 | console 侧无缓存（每次批量查项目） | **已实测（两端）**（首跑即以 projectKey 绑定成功入库） |
| 7 | agent key 认证 / 撤销 | 每个 agent 请求的 `Authorization: Bearer oiak_…` | 每请求 | console 侧 5s 进程内缓存；REVOKED → 403 `AGENT_REVOKED` | **已实测（单端）**（`AgentAuthService` 单测），**未实测（两端撤销后 agent 的真实反应）** |
| 8 | 污点 flow 链上报 | **不存在**（agent 只写本地 `store.flowFile`） | 每 finding 落一行 JSONL | — | **未测（根本没有这条链路）**，见第三节 |
| 9 | 数万台规模的缓存 / 限流 | Redis / 共享缓存 | — | **console 无 Redis、无 Caffeine、无 Spring Cache；ingest 与 hooks 无限流**；过载时 ingest 侧静默丢弃（`dropped_total` 只有 console 自己知道），agents 看到的仍是 200 | **未实现**；实测容量与 Redis 落点见 [ops/2027-01-01-agent-scale-api-capacity.md](../ops/2027-01-01-agent-scale-api-capacity.md) |

## 二、逐条证据

### #1 findings 上报 — 已实测（两端）

`scripts/ci/console-e2e.sh` 跑两次（A：collector 写文件；B：collector 打真 console），比对两侧的
**distinct 指纹元组**数、rule id 集合、per-rule 计数，并核对 console 库里的 `finding` 行数、
`agent.ingested_total`、`dropped_total`、spool 是否为空、有没有失败的 POST。

实测读数（脚本 `--- assertions ---` 段）：

```
19 line(s) -> 10 distinct fingerprint tuple(s)
console distinct findings=10, seen_count sum=16, agent.ingested_total=19, dropped_total=0
api rows=11
all assertions passed        # 12 条断言全过，退出码 0
```

覆盖到的边界（单测，`RemoteChannelTest`）：`findingsAreSplitIntoBatchesTheConsoleAccepts`（500 切批）、
`aFailedPostKeepsTheBatchAndTheDroppedCounter`（失败回队头）、`theBufferDropsTheOldestPastItsBoundAndCountsIt`
（有界缓冲丢最老并计数）、`aSpilledBufferIsReloadedOnTheNextStart`（重启重放 spool）、
`aCorruptSpoolIsDiscardedRatherThanFatal`（坏 spool 不致命）。

### #2 心跳 ping — 已实测（两端）

`scripts/ci/console-e2e.sh` 在 run B 开始前记 `agent.last_seen_at`，之后轮询到它前进才断言：

```
ok   agent last_seen_at moved: <null> -> 2026-12-29 20:39:59.566366+00
```

单测锚点：`RemoteChannelTest.theHeartbeatHitsTheSiblingPingEndpoint`（从 `/ingest` 推出 `/ping` 并真的打过去）。

### #4 切点拉取 — 已实测（两端 e2e，2027-01-01）

代码：`core/.../hooks/ConsoleHookClient.java`（HTTP + `If-None-Match` + 手写 JSON）、
`ConsoleHookSync.java`（diff 与注册）、`OpenIastPlugin.startConsoleHookSync`（接线 + 定时器）。

两端证据：`scripts/ci/console-e2e-hooks.sh`（真 postgres + 真 console + 真 agent，
一条命令，退出码 0 才算过），复现说明见
[`2027-01-01-hooks-hot-reload-e2e.md`](2027-01-01-hooks-hot-reload-e2e.md)。它断言了：
启动那次拉取真的走了网络；`If-None-Match: hooks-v<N>` 命中时 console 回 304 且 body 为空、
agent 不再 apply（多个 tick 过去注册日志仍只有 1 条）；换成旧版本仍回 200 全量。

单测那一层仍只有 `ConsoleHookSyncTest` 三个用例（解析 / 畸形整份拒绝 / attributes 可读）；
非 2xx、连不上、超大响应仍只有 T3 的单测矩阵覆盖。

### #5 切点热更新 — 已实测（两端 e2e，2027-01-01）

同一个脚本：console 里把一条规则从 `enabled=false` 改为启用 → 下一个 tick（5s 周期）agent
注册新切点 → `/search` 的 finding 以规则包不可能产出的 sink kind（`custom-hook-probe`）
入库 console；再禁用 → 下一个 tick 撤下（`Unregistered interceptor`），此后同一请求不再产生
该 finding；删除（墓碑）后也没有被后续 tick 重新注册。

`apply()` 的边界语义（未知 `adviceMode`、非法 pointcut、`withdrawAll` 不动规则包）仍只有
代码，没有测试，归 T3 的矩阵。

### #6 projectKey 绑定 — 已实测（两端）

`console-e2e.sh` 的 console 侧 agent 是用 `POST /api/v1/projects` + `POST /api/v1/agents` 建的，
run B 的配置里带 `projectKey`，首跑没有任何 `UNKNOWN_PROJECT` / `NO_PROJECT`，finding 正常入库 ——
说明 `IngestPipeline.resolveProject` 的绑定路径是通的。

未覆盖：未知 `projectKey`（期望 400 `UNKNOWN_PROJECT`）、未绑项目但 `require-bound-project: true`
（期望 400 `NO_PROJECT`）。这两条是 console 仓库的行为，本仓库只读，记录在案。

### #7 key 撤销后的真实反应 — 未实测（两端）

console 侧 `AgentAuthService` 有单测；本仓库这边**没有**「key 被撤销后 agent 怎么表现」的实测：
collector 收到 403 会把批次回队头重试（`aFailedPostKeepsTheBatchAndTheDroppedCounter` 用的是 500，
不是 403），hooks 客户端收到 403 当 IOException 处理（下一个 tick 继续打）。
这会不会造成**永久重试打一个永远 403 的端点**，目前没有结论。

**待定**：403 应该被当作不可恢复错误（丢弃或停推），与「console 宕机（连不上）应重试」区分开。
这条已在 T2 的 hooks e2e 里留了观察位，实现侧见 T4。

### #8 污点 flow 链 — 没有这条链路

`store.flowFile`（demo 配的是 `target/open-iast-flows.jsonl`，实测 142 行）只落本地：

```json
{"trace":"service.VulnerableServlet","flows":[{"sink":"sql","sources":["http.parameter:q"],"path":"KEEP -> TRIM -> CONCAT -> KEEP"}]}
```

grep 确认 collector 不读它、不上报。console 页面上看到的 `PropagationChain` 是
`PropagationMapper` 从**已入库的列**（source/slice/full_stack）派生的视图，不是 agent 发过去的链。

也就是说：「污点链路」在两端联调的意义上，**目前只到 finding 这一层**（一条 source→sink 的 finding），
逐跳的变形链留在 agent 本地。如果产品要求链可视化严格等于 agent 侧的链，这是一条**要新建**的上报链路，
不是补测能解决的。

### #9 缓存与限流 — 未实现

console 后端（只读审计）现状：

- 依赖里**没有** Redis / Caffeine / Spring Cache；`application.yml` 也没有相关键。
- 唯一缓存是 `AgentAuthService.KEY_CACHE_MS = 5_000`（进程内 `ConcurrentHashMap`），多实例部署时各自为政。
- `lastTouch` 由 `AgentLivenessWriter` 独立线程限频写库。
- 限流只有登录用的 `LoginThrottle`；**ingest 与 hooks 没有任何速率限制**。

agent 侧现状（本仓库可改）：

- 每次拉 hooks / ping 都 `new HttpURLConnection`，无连接复用。
- ping 固定 20s、hooks 固定 30s，**无退避、无抖动** —— 数万台 agent 会同相位打 console。

容量结论与方案见 `docs/ops/2027-01-01-agent-scale-api-capacity.md`（T5）。

## 三、未测项与补齐计划

| 未测项 | 补哪个任务 | 验收形态 |
|---|---|---|
| hooks 下发 / 热改 / 禁用的端到端行为 | T2 | `scripts/ci/console-e2e-hooks.sh`，真 console + 真 agent，断言到 finding 层 |
| `apply()` 全语义、304、非 2xx、定时器 | T3 | `mvn -o -q test -pl core -Dtest='*Hook*Test'` |
| 拉取热路径的连接复用、退避、抖动 | T4 | 同上，含复用计数与抖动范围断言 |
| 数万台规模的 QPS 与 Redis 接入点 | T5 | `docs/ops/2027-01-01-agent-scale-api-capacity.md` 的测算表 |
| console 宕机 → 恢复的 spool 重放与 hooks 保留 | T6 | `scripts/ci/console-e2e-offline.sh` |
| 403（撤销）与连不上（宕机）的区别处理 | T4 的范围内记录，行为待定 | 代码 + 单测 |

## 四、复现

```bash
# 已有的两端链路（#1 #2 #3 #6）
bash scripts/ci/console-e2e.sh

# 单测重放（#1 的批/spool/心跳）
mvn -o -q test -pl collector -Dtest='RemoteChannelTest' \
  -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0
```
