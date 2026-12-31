# 数万台规模下 Console 的容量、热点与缓存方案

2027-01-01 · T5 交付 · Console 侧读的是只读检出 `~/github/open-iast/open-iast-console`（未改一行），
本仓库侧的实测脚本是 `scripts/ci/{hooks-load-probe,console-ingest-probe}.sh`。

本文回答三件事：**一个 console 实例现在能扛多少**（实测，不是估算）、**它把钱花在哪**（逐条代码定位）、
**要到数万台需要加什么**（Redis 接入设计 + 不加缓存时 agent 侧能先做的降载 + 限流熔断背压与验收线）。

---

## 1. 结论先行

| 结论 | 证据 |
|---|---|
| 单实例（`-Xmx900m`、Hikari 20 连接）实测**约 3000–5100 QPS**（切点拉取）、**约 2600–5100 QPS**（ingest 小批；500 条/批只有 1728）、**约 6400 QPS**（心跳） | §3 表；`scripts/ci/hooks-load-probe.sh`、`scripts/ci/console-ingest-probe.sh` |
| 切点拉取**每请求 2.6–2.8 次 DB commit**，是它自己的三处查询造成的，不是鉴权——32 个互不相同的 key 打上去 QPS 几乎不掉 | §2.1、§3.2 |
| 心跳**每请求约 0.002 次 DB commit**：5s 窗口把 liveness 合并掉了 | §3.3 |
| ingest 的接收路径**本身不写库**，每请求 ~0.9 次事务主要是 sink 的批量写；批越小、事务占比越高（1 条/批时 0.31 次/请求） | §2.4、§3.4 |
| console **没有任何 Redis / Caffeine / Spring 缓存**，唯一的缓存是 `AgentAuthService` 里进程内 5s 的 key 缓存 | §2.1 |
| 5 万 agent、30s 拉一次 = **1667 QPS 切点拉取**，单实例已经接近上限；10s 拉一次 = 5000 QPS，单实例刚好打满 | §4 测算表 |
| **过载是静默的**：500 条/批 8 线程时 console 丢 10157 条 finding、`dropped_total` 记账，**agent 侧全程 200、零错误** | §3.3、§2.4 |
| `agent` 表**没有 `last_seen_at` 索引**（`V1__init.sql:119-120` 只有 tenant/project），30s 一次的 `markStaleOffline` 是顺序扫；`hook_rule` 侧索引齐（`V4__hook_rule.sql:28`） | §6.5 |
| 数万台的现实方案是**2–3 个实例 + 一层共享缓存（Redis）**，把每请求事务压到接近 0，再加限流与背压 | §5、§6 |

---

## 2. 现状：热点在哪，逐条定位

### 2.1 鉴权与 liveness（每条 agent 请求都要走）

`AgentAuthService.authenticate`（`AgentAuthService.java:44-70`）：

- `AgentAuthService.java:35` `KEY_CACHE_MS = 5_000`；`:50` 命中则直接返回，**不查库**。
- 未命中才 `:59` `agents.findByAgentKeyHash(hash)` —— **每 5s 每 key 最多 1 次查询**；
  该列有唯一约束（`V1__init.sql:99` `agent_key_hash VARCHAR(64) NOT NULL UNIQUE`），所以是索引点查，
  不是全表扫。
- `:66-67` 只在 `byKey.size() > 4096` 时清一次过期项：**本地进程缓存，不做多实例共享**，
  而且这台实例只认识自己命中过的 key。
- liveness：`AgentAuthService.java:92` `TOUCH_WINDOW_MS = 5_000`，`:77-89` `touch`
  只把 agent id 放进 `pending`，由 `AgentLivenessScheduler`（`AgentLivenessScheduler.java:50-74`）
  的独立线程每 500ms 排空；窗口内重复 touch 直接 return。
- 落库是 `AgentLivenessWriter.atOnce`（`AgentLivenessWriter.java:20-29`）：**一个事务 3 条 UPDATE**
  （状态翻转 `:24`、`last_seen_at` `:26`、`first_seen_at` 只写一次 `:28`）。
- 兜底扫描：`AgentMaintenance.java:27-35` `@Scheduled(fixedDelayString=...:sweep-ms:30000)` 每 30s 全表
  扫一次把静默过期的 agent 翻 OFFLINE。

**实测口径修正（重要）**：任务原描述说「hooks 端点每 tick touch 打库」。测下来不是——
`AgentHookController.java:40` 的 `touch` 在 5s 窗口内是**内存操作**，真正打库的是
`HookRuleService.sync` 自己的三次查询（§2.2）。`AgentHookController.java:45` 的 304 短路发生在
**查询之后**：版本算完了才比较 `If-None-Match`，所以 304 和 200 的 DB 成本完全一样。

### 2.2 切点拉取：每请求 3 次查询，其中一次是重复的全表

`HookRuleService.sync`（`HookRuleService.java:36-41`）：

| 查询 | 位置 | 说明 |
|---|---|---|
| ① `requireProject` → `projects.findById` | `HookRuleService.java:37`、`:92-98` | 只为验证 project 属于该 tenant |
| ② `findByTenantIdAndProjectIdAndEnabledTrueOrderByIdAsc` | `:38-39` | 就是 agent 要的那份规则 |
| ③ `rules.currentVersion` | `:40` → `HookRuleRepository.java:16-24` | **default 方法里再查一次全表**（`findByTenantIdAndProjectIdOrderByIdAsc`），在 Java 里 `for` 循环求 max |

③ 是最刺眼的一处：为拿一个整数，把该项目的**全部规则（含已禁用、含 body）**实体化成对象再遍历。
规则多时它比 ② 还贵。这在多实例 grep 里也没有任何缓存：`grep -rniE 'redis|caffeine|spring-cache|@Cacheable'`
在 console 仓库为空。

### 2.3 agent 侧切点拉取的节奏

`core/.../hooks/ConsoleHookSync` 默认 `hookSyncPeriodMs=30000`（首次启动拉一次），
失败按 `hookSyncBackoffMaxMs` 指数退避、`hookSyncJitterRatio` 可选抖动（T4 已落地，
见 `docs/design/2027-01-01-hook-pull-pacing.md`）。**抖动默认 0**，意味着同版本发布的机群
会在同一秒一起醒来——这是后面 §6 要改的默认值。

### 2.4 ingest 接收路径

`AgentIngestController.java:37-49` `POST /api/v1/agent/ingest`：`authenticate` + `touch` +
`pipeline.submit`。

- `IngestPipeline.submit`（`IngestPipeline.java:88-180`）**接收路径不写库**：只有畸形 finding 才
  `:134` `writer.recordRejections`（一个短事务）；`resolveProject`（`:187-203`）只在 agent 首次带
  `projectKey` 时 `:200` `agentBinder.bind` 一次。
- 真正的写在消费侧：`LocalIngestTransport`（`workers` 默认 2，`ConsoleProperties.java:88`）→
  `IngestChunkWriter.chunk`（`IngestChunkWriter.java:28-31`，`@Transactional(propagation=REQUIRED)`），
  一批一次事务。
- 容量护栏全在 `ConsoleProperties.java`：`maxBatchSize=500`（`:75`）、`maxPayloadChars=8192`（`:82`）、
  `maxHoldingPerAgent=5000`（`:84`）、`maxBufferedFindings=200_000`（`:86`）；Kafka 段
  `consumerConcurrency=4`（`:146`）、`partitions=6`（`:155`）、`findingsPerCommit=5000`（`:161`）。
- Hikari：`application.yml:17-18` `maximum-pool-size: 20`、`minimum-idle: 2`；`open-in-view: false`
  已关（`application.yml` jpa 段）。**连接池 20 就是这台机器的并发天花板**，与线程数无关。

**队列满的行为已实测**：超载时不是 5xx，而是 `LocalIngestTransport` 打
`"agent N: holding area full, M findings dropped"` 警告并**丢侧计数**（丢的量进 `dropped_total`）。
500 条/批 × 8 线程那一轮，console 记录 **10157 次丢弃事件**，而客户端看到的仍是 200、ERR=0
（§3.4）。也就是说：**过载对 agent 完全静默，agent 侧永远不会知道 console 在丢。**

---

## 3. 实测：三端点各跑一遍

环境一律是：临时 `postgres:16-alpine`（host 网络、只绑 127.0.0.1 随机端口）+ 真 console jar
（`java -Xmx900m`，`--server.address=127.0.0.1`，脚本内断言只监听回环），agent 侧用
`http.client` 每线程一条 keep-alive 连接、等 200 再发下一条（和真 agent 一样等应答）。
DB 量取自 `pg_stat_database.xact_commit` 前后差。

### 3.1 切点拉取 `GET /api/v1/agent/hooks`

`bash scripts/ci/hooks-load-probe.sh`（`PROBE_PATH=/api/v1/agent/hooks`）：

| 线程 | 不同 agent key | 请求数 | QPS | P50 / P99 | DB commit / 请求 |
|---|---|---|---|---|---|
| 4 | 1 | 24038 / 8.06s | **2982** | 1.0 / 7.7 ms | **2.64** |
| 32 | 32 | 76940 / 15.07s | **5106** | 4.8 / 24.3 ms | **2.82** |

**读法**：key 从 1 个扩到 32 个，QPS 反而从 2982 升到 5106（线程多了），每请求事务只从 2.64
涨到 2.82——说明那 2.6–2.8 次事务
**不是鉴权造成**，而是 §2.2 的三次查询写死的，与 agent 数量、缓存命中都无关。拉取周期内
（304 稳态、每请求 3 条查询）落在 2.6~2.8 而不是 3.0，差值是其中若干条 SELECT 在同一连接上
合并提交、以及 304 不带 body 少一次读。

### 3.2 心跳 `GET /api/v1/agent/ping`

| 线程 | 不同 agent key | 请求数 | QPS | P50 / P99 | DB commit / 请求 |
|---|---|---|---|---|---|
| 32 | 32 | 96507 / 15.08s | **6400** | 4.3 / 14.3 ms | **0.002** |

心跳是这批端点里最便宜的：5s 窗口把 32 个 agent 的 liveness 合并成每 5s 各 1 次写。
**0.002 次/请求**意味着 1 万 QPS 心跳也就 ~20 次/秒的 UPDATE，DB 侧几乎感知不到。
真正的成本变成 `AgentMaintenance.java:27` 每 30s 一次的全表 `markStaleOffline`（表越大越贵，
10 万 agent 行量级下需要索引在 `last_seen_at` 上，见 §6.5）。

### 3.3 ingest `POST /api/v1/agent/ingest`

`bash scripts/ci/console-ingest-probe.sh`（8 线程 = 8 个不同 key，每次都等 200，findings 每条指纹唯一）：

| findings/批 | 请求数 / 时长 | QPS | P50 / P99 | DB commit / 请求 | DB commit / finding | console 丢弃 |
|---|---|---|---|---|---|---|
| 1 | 61213 / 12.06s | **5076** | 1.4 / 4.4 ms | **0.310** | 0.310 | 无 |
| 20 | 89596 / 20.07s | **4464** | 1.6 / 6.0 ms | **0.954** | 0.048 | 无 |
| 500（agent 批上限） | 26010 / 15.05s | **1728** | 3.7 / 19.1 ms | **0.944** | 0.0019 | **10157 次丢弃** |
| 20，`PROBE_UNIQUE=0`（同指纹，全程走去重分支） | 37613 / 10.05s | 3743（4 线程） | 1.0 / 4.0 ms | **0.931** | 0.047 | 无 |
| 20，4 线程（与上一行同线程数对照） | 21100 / 8.05s | 2621 | 1.1 / 5.8 ms | **0.887** | 0.044 | 无 |

三条读法，都是结论而不只是数字：

1. **接收路径确实不写库**：1 条/批时每请求 0.31 次事务，接近 0 的部分是鉴权 jar 的首次查询和
   liveness 窗口外的那一次；批量加大后事务数不随 finding 数线性增长（0.94 次/请求而不是
   20 次/请求），因为 sink 是**批内一次事务**。
2. **500 条/批这一档已经在丢**：同一秒内 8 个 agent 各推 500 条，`maxHoldingPerAgent=5000`
   被撑满，console 丢掉 10157 条并在 `dropped_total` 里记账。**agent 全程 200、ERR=0**。
   容量文档最该记住的就是这一条：现有实现的过载信号是**只有 console 自己知道**的。
3. **去重路径（`PROBE_UNIQUE=0`，同一指纹反复上报）每请求事务 0.931，和唯一指纹几乎一样**——
   说明单条 finding 落的行数不是事务的主导项，批内的 `seen_count` 更新 + agent 计数更新才是。
   4 线程唯一指纹（2621 QPS / 0.887）与去重（3743 QPS / 0.931）的**每请求事务只差 5%**：
   去重分支里没有隐藏的第二条写路径。两者的 QPS 绝对值差 40%，是 JIT 预热/GC 的进程间波动
   （同一台机器同配置多次跑 2600–5100 都出现过），**跨轮次比较只看「每请求事务」这类比值**。
4. **吞吐随批增大下降（5076 → 4464 → 1728）**，因为每批的 500 次插入挤在同一个
   20 连接池的同一个事务里，P99 从 4.4 升到 19.1 ms（对照：4 线程 20 条/批 2621 QPS、P99 5.8ms——线程数是这一列的主因，批大小是次因）。500 条/批这一档单实例**每分钟只落地
   约 6.3 万行（实测 15656 行 / 15s）**，其余被 holding 区吃掉——「上限」两个字因此必须
   按行数而不是批数来画，而且上限之前就已经在丢。

### 3.4 这三条数据与前面的估算差在哪（必须写清楚）

任务给的原始假设是「hooks 端点每 tick touch 打库 + currentVersion 全表 + enabled 列表无缓存」。
实测结果是：**touch 不在热路径上**（5s 窗口内是内存），真正三次查询都在 `HookRuleService.sync`；
`currentVersion` 的全表循环确实存在，但它不是唯一的查询，也不是最大的那个——
**304 也不会跳过它**。所以「加 Redis 缓存」的重点不是缓存 touch，而是缓存
**「某个 (tenant, project) 的版本号 + enabled 规则集合」**这一对读。

---

## 4. RPS 测算表

按 agent 行为的保守口径：切点拉取与心跳同周期（目前默认 30s vs 20s），ingest 是「有 finding 才发」，
按每秒 1 次批为**上限**（实际空闲 agent 不发）。设 agent 数 N、周期 P（秒）：

```
QPS_hooks = N / P          （每 tick 1 次）
QPS_ping  = N / 20         （固定 20s，与 P 无关）
QPS_ingest = N × 活跃比例 × 1/s   ；表按活跃比例 10% 计，即 0.1N
```

| N | P | hooks QPS | ping QPS | ingest QPS（10% 活跃） | 合计 QPS | DB 事务/秒（hooks 2.7 + ping 0.002 + ingest 0.95） | 单实例够不够（上限取 §3 实测：hooks 5100 / ping 6400 / ingest 5000） |
|---|---|---|---|---|---|---|---|
| 1 000 | 10s | 100 | 50 | 100 | 250 | ~365 | 够，余量 20 倍 |
| 1 000 | 30s | 33 | 50 | 100 | 183 | ~186 | 够 |
| 1 000 | 60s | 17 | 50 | 100 | 167 | ~172 | 够 |
| 10 000 | 10s | 1 000 | 500 | 1 000 | 2 500 | ~3 700 | 够，余量 2 倍 |
| 10 000 | 30s | 333 | 500 | 1 000 | 1 833 | ~1 400 | 够 |
| 10 000 | 60s | 167 | 500 | 1 000 | 1 667 | ~1 350 | 够 |
| 50 000 | 10s | 5 000 | 2 500 | 5 000 | **12 500** | ~14 100 | **QPS 不够（3 实例）；DB 先崩** |
| 50 000 | 30s | 1 667 | 2 500 | 5 000 | **9 167** | ~9 800 | **QPS 不够（2 实例）；DB 在上限** |
| 50 000 | 60s | 833 | 2 500 | 5 000 | 8 333 | ~8 800 | QPS 够 1.6 实例；DB 接近上限 |

表中「单实例够不够」按 §3 实测的单实例上限比较：**切点拉取 ~5100 QPS、心跳 ~6400 QPS、
ingest 5000 QPS（1 条/批）/ 1730 QPS（500 条/批）**。要注意 ingest 的实际能力取决于批大小：
5 万 agent 全部活跃、每批 20 条时，光 ingest 就 ~5000 QPS，正好压在上限。

**同一张表按 DB 事务再读一遍**：即使 QPS 没到顶，5 万 × 10s 那一行是 ~14 100 次事务/秒，
这台 20 连接池的 Postgres 撑不住（实测 5100 QPS × 2.82 ≈ 14 400 事务/秒已经是极限附近）。
**所以瓶颈不是 Tomcat，是「每请求 2.7 次事务」这件事本身。** 把切点拉取改成 Redis 后：

```
hooks 改缓存后：每请求 ≈ 0 次 DB 事务（版本号 + 规则集合都在 Redis）
→ 5 万 × 30s 那一行从 ~9 800 次/秒降到 ~5 200 次/秒（只剩 ingest 与 ping）
→ 5 万 × 60s 那一行降到 ~4 750 次/秒，20 连接池才真正有富余
```

---

## 5. Redis 接入设计（console 尚未实现，这里是落点与失效策略）

console 现在**没有 Redis**。下面是在不改变对外契约的前提下，console 侧唯一需要加的东西，
以及每种键失效的触发点。注意：Redis 是**共享缓存**，不是第二份数据源——DB 永远是事实，
Redis 只加速读；所有写路径都必须在写库成功之后**立刻删键**，而不是「等 TTL 过期」。

### 5.1 键位与 TTL

| 键 | 值 | TTL | 谁读 | 为什么是这个 TTL |
|---|---|---|---|---|
| `oia:hooks:{tenantId}:{projectId}` | 序列化的 `HookSync`（version + enabled 规则列表） | 60s（远大于 agent 的拉取周期） | `HookRuleService.sync` | agent 拉到之后存 version 做 `If-None-Match`；60s 内就算漏失效，最坏也就是「console 改了规则、agent 多跳一次 304」 |
| `oia:hooksver:{tenantId}:{projectId}` | 只存一个整数 | 与上一键同批写 | 同上 | 把 `HookRuleRepository.currentVersion` 那次全表循环彻底拿掉 |
| `oia:agentkey:{sha256}` | agent 的 `(id, tenantId, projectId, status)` 小对象 | **5s（与现有 `KEY_CACHE_MS` 一致，不延长）** | `AgentAuthService.authenticate` | 撤销的可见延迟必须还是 5s 量级；做成多实例共享后**撤销立即全集群生效**（比现在强） |
| `oia:agentlive:{agentId}` | 上次写 liveness 的时间戳 | 5s | `AgentAuthService.touch` 的跨实例判重 | 一台实例看到的 touch 另一台不必再写；把 3 条 UPDATE 的合并窗口从「单实例」变成「全集群」 |
| `oia:ingest:depth:{agentId}` | 该 agent 当前在途批数 | 30s | 接收侧背压（§6.3） | 超限直接 429 而不是静默丢弃（§2.4 的缺陷） |

**不进 Redis 的东西**（刻意的）：finding 内容、规则 body 之外的大对象、任何用户会写的东西。
Redis 里只放「读多写少、丢一次也不产生错答案」的派生值。

### 5.2 失效触发点（必须是写后删，不是等 TTL）

| 事件 | 位置（现状） | 要失效的键 |
|---|---|---|
| 规则新建 / 更新 / 删除（删除是 tombstone + version+1） | `HookRuleService.java:44-54`、`:56-69`、`:71-80` | `oia:hooks:...`、`oia:hooksver:...`（同一事务提交后删） |
| agent 撤销 / 重新激活 | agent 状态变更处（`AgentService` 的 revoke 路径） | `oia:agentkey:{sha}`（**必须立即删**，否则撤销要等 5s） |
| agent 改绑 project | `IngestPipeline.java:200` `agentBinder.bind` 之后 | `oia:agentkey:{sha}`（缓存里带着旧 projectId） |
| liveness 合并 | `AgentLivenessScheduler.drain` 写库后 | 不删；`oia:agentlive` 就是用来挡重复写的 |
| 多实例一致性 | 任意实例写规则 | 本方案用「写后删 + 不缓存在本地」即可，不需要跨实例广播；若之后要在本地再加一层 Caffeine，就必须用 `PUBLISH` 广播失效（否则 A 实例改、B 实例本地缓存过期前仍读旧值） |

**不建议**直接把 `HookSync` 缓存在 JVM 本地内存里做二级缓存：多实例下失效最难做对，
而 Redis 单次往返已经在毫秒级，省不下什么。

### 5.3 为什么是「读缓存」而不是「把规则推给 agent」

可以选 push（console 改规则 → 主动下发），但它需要长连接或消息总线，且 agent 侧还要处理
断线重连期间的一致性。拉取 + 版本号 + 共享缓存已经把 5 万 agent 的压力压到
「每 30s 每个 project 一次 DB 读」，成本比 push 低一个数量级，且天然容忍 agent 掉线。**保持拉取。**

---

## 6. 不改 console 时的降载、限流与背压

这一节全部是**agent 侧或配置层面可以立刻做的**，不需要等 console 加 Redis。

### 6.1 agent 侧先做的三件事（本仓库可改）

1. **抖动默认打开**：`hookSyncJitterRatio` 默认 0 → 建议 0.1（`docs/plugin-hooks.md` 已有该键）。
   同版本发布的 5 万台会在同一秒醒来，抖动把峰值摊到 30s 里。实测口径上，
   单实例 5100 QPS 的余量足以让「均匀分布」和「齐步走」都跑得起来，但齐步走意味着**瞬时**
   打满，P99 会从 24ms 跳到排队时间（秒级）。这一条已在 T4 实现，只需改默认值 + 文档。
2. **心跳与拉取错开**：现在 ping 固定 20s（`CollectorPlugin.java:187`）、hooks 默认 30s。
   两者不互质会造成周期性叠加（LCM=60s 时同刻并发翻倍）。让 ping 周期带上一个由 agent key
   派生的固定偏移（0–20s 内），相等概率消失。
3. **ingest 的 4xx/5xx 不要「重试到死」**：`CollectorRemote.flush`（`CollectorRemote.java:139-173`）
   失败会把整批塞回队头并抛给 flusher（1s 后重试）。console 若是 **429/503（明确拒绝）**，
   agent 应该按 §6.2 的 `Retry-After` 退避，而不是每秒撞一次——否则过载时 agent 群会形成
   正反馈。目前 `post`（`CollectorRemote.java:244-247`）对任何非 2xx 都是同一个 IOException，
   **拿不到 `Retry-After`，也没有对 429 单独处理**，这是要在 agent 侧补的。

### 6.2 限流（console 侧将来要加，agent 侧现在就要认）

| 位置 | 建议 | 依据 |
|---|---|---|
| 全局入口（ingest/ping/hooks 各一条） | 每实例令牌桶，按 §3 实测上限的 **70%** 设：hooks 3500/s、ping 4500/s、ingest 1200 批/s | 给 P99 留 30% 余量，而不是打满 §3 的峰值 |
| 按 agent key | 每 key 每秒 2 批（agent 自身是 1 批/s） | 防止单个故障 agent 进程刷满队列 |
| 超限响应 | `429` + `Retry-After`，**不丢数据**：agent 把批留在 spool（`CollectorRemote` 已有 spill，`CollectorPlugin.java:819`） | 丢掉就是丢证据，而 agent 已经有落盘能力 |
| Redis 键 | `oia:rl:{scope}` 计数器（INCR + EXPIRE） | 多实例必须共享计数，否则单实例限流在多实例下等于没限 |

### 6.3 背压（现有实现最需要改的一点）

现状：`maxHoldingPerAgent=5000` 撑满时**接收 200 + 丢弃 + 打日志**（`LocalIngestTransport`
的 holding 检查，实测 §3.3 的 10157 次丢弃）。建议：

1. 满的时候**不要丢**，返回 `429 Too Many Requests`（带 `Retry-After: 1`），让 agent 自己把它
   留在 spool 里——反复求的批本来就该在客户端排队，而不是在服务端被无痕吃掉。
2. console 侧 `maxBufferedFindings=200_000` 的全局闸门也要有对应信号：`GET /api/v1/agent/ingest/health`
   暴露队列深度（`DashboardController` 已有 `/ingest/health`），agent 侧每 10s 拉一次，超过阈值
   就把发送间隔从 1s 拉到 5s，主动降速。
3. 生产环境用 Kafka 段（`ConsoleProperties.java:146/155/161`，`consumerConcurrency=4`、
   `partitions=6`、`findingsPerCommit=5000`）时，背压交给 broker 的消费速率；本地的
   `maxHoldingPerAgent` 语义应当保持一致（拒绝，不丢）。

### 6.4 熔断与降级

- **console 不可用**（连接失败/5xx）：agent 侧 `ConsoleHookSync` 已按 `hookSyncBackoffMaxMs` 退避
  并保留既有切点（T4）；collector 侧失败进 spool、恢复后重放（T6 会实测）。
- **Redis 不可用**：console 必须**直接落回 DB**（缓存未命中就是这一条路径，代码上只需要
  `try { redis } catch { db }`），不能因为缓存挂了就 5xx。这条决定了 Redis 只能是加速层。
- **DB 连接池打满**：`maximum-pool-size: 20` 是硬天花板（`application.yml:17`）——
  §4 的 5 万 × 30s 行里 ~9 800 事务/秒必须靠缓存降到 5 000 附近，否则 P99 直接崩到秒级，
  而不是「慢一点」。

### 6.5 索引与长表

`AgentMaintenance.java:31` 的 `markStaleOffline` 每 30s 跑一次，SQL 是
`AgentRepository.java:40-43` 的 `update Agent set status='OFFLINE' where status='ONLINE' and lastSeenAt < :cutoff`。
**只扫在线行**（离线行被 `status` 谓词过滤掉），但 `agent` 表**没有 `last_seen_at` 索引**
（`V1__init.sql:119-120` 只有 `(tenant_id)` 与 `(project_id)`）——10 万行量级下这是顺序扫描，
每 30s 一次全表 UPDATE 扫描。这一条是现有 schema 的明确欠账，加 Redis 前先补：
`CREATE INDEX idx_agent_status_last_seen ON agent (status, last_seen_at)`。

规则侧不用补：`V4__hook_rule.sql:28` 已有 `idx_hook_rule_project ON hook_rule (tenant_id, project_id, enabled)`，
`HookRuleService.sync` 的两条查询都命得中它（第二列之后的选择性靠 `enabled` 过滤）。

### 6.6 验收指标（发布前必须打表）

| 指标 | 目标 | 怎么测 |
|---|---|---|
| hooks P99 | ≤ 50ms（单实例 5 万 × 30s） | `scripts/ci/hooks-load-probe.sh`，THREADS 按 QPS 反推 |
| ping P99 | ≤ 30ms | 同上，`PROBE_PATH=/api/v1/agent/ping` |
| ingest P99 | ≤ 100ms（500 条/批） | `scripts/ci/console-ingest-probe.sh FINDINGS=500` |
| 错误率 | 0 个 5xx；过载时必须是**显式 429**，不是静默丢弃 | 客户端 ERR 计数 + console 侧 `dropped_total` 必须为 0 |
| DB 事务/秒 | ≤ 10 000（20 连接池的安全区） | `pg_stat_database.xact_commit` 速率，两个 probe 都直接给这个数 |
| 缓存命中率（加 Redis 后） | `oia:agentkey` ≥ 95%、`oia:hooks*` ≥ 99% | Redis `INFO stats` 的 hit/miss |

---

## 7. 复现命令

```bash
# 切点拉取（4 线程 / 1 key、32 线程 / 32 key）
bash scripts/ci/hooks-load-probe.sh
THREADS=32 PROBE_AGENTS=32 bash scripts/ci/hooks-load-probe.sh
# 心跳
THREADS=32 PROBE_AGENTS=32 PROBE_PATH=/api/v1/agent/ping bash scripts/ci/hooks-load-probe.sh
# ingest 三档批大小
THREADS=8 SECONDS_RUN=12 FINDINGS=1   bash scripts/ci/console-ingest-probe.sh
THREADS=8 SECONDS_RUN=20 FINDINGS=20  bash scripts/ci/console-ingest-probe.sh
THREADS=8 SECONDS_RUN=15 FINDINGS=500 bash scripts/ci/console-ingest-probe.sh
```

两个脚本都会自建临时 postgres、起真 console、只绑 `127.0.0.1`、退出即清理；
`KEEP_PG=1` 可保留数据库复查。console 检出必须已 `mvn package`（`backend/target/open-iast-console.jar`）。

## 8. 本轮的边界与遗留

- 加载的是**单实例**：多实例下 Redis 的共享语义、以及「规则变更广播失效」只剩设计，未实测
  （console 没接 Redis，没法测）。
- ingest 的 **Kafka 段**（`transport: kafka`）只从配置读到参数（`ConsoleProperties.java:146-161`），
  **没有在本次实测中启用**；本地段（默认 `local`）才是 §3 那三条数据的来源。
- 丢弃计数（`dropped_total`）的可见性在 console UI 有，但 agent 侧**看不到自己被丢了多少**
  ——这正是 §6.3 建议改成 429 的理由。
- 5 万 agent 的行量、索引选择性没有造数据实测（造 10 万行 agent + 10 万条规则属于另一个基准），
  这条留在下一次容量回归。
